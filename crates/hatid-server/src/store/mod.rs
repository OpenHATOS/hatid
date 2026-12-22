//! Tenant-scoped storage behind the [`Store`] trait.
//!
//! SQLite (`sqlite:` URLs) and PostgreSQL (`postgres:` URLs) implement the trait and pass the
//! same contract tests. Every method that touches a tenant-scoped table takes the [`TenantId`]
//! it works within. Secrets (codes, refresh tokens, session IDs, setup tokens) are stored only
//! as [`hash_secret`] output.

mod device;
pub use device::*;
mod service;
pub use service::ServiceIssuance;
mod introspection;
pub use introspection::{InspectedToken, Introspection, RefreshFacts};
pub mod issuer_change;
mod lease;
mod postgres;
mod postgres_tls;
mod sqlite;
#[cfg(unix)]
mod sqlite_file;

#[cfg(test)]
mod audit_page_tests;
#[cfg(test)]
mod audit_tests;
#[cfg(test)]
mod code_budget_tests;
#[cfg(test)]
mod consent_tests;
#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod device_confirm_tests;
#[cfg(test)]
mod device_migration_tests;
#[cfg(test)]
mod device_tests;
#[cfg(test)]
mod introspection_tests;
#[cfg(test)]
mod issuer_schema_tests;
#[cfg(test)]
mod key_migration_tests;
#[cfg(test)]
mod password_migration_tests;
#[cfg(test)]
mod password_tests;
#[cfg(test)]
mod service_tests;
#[cfg(test)]
mod signing_key_tests;

use std::fmt::{self, Write as _};
use std::sync::Arc;

use async_trait::async_trait;
use hatid::{ADMIN_SCOPE, GroupId, TenantId, UserId};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::oidc::redirect;

/// Shared handle to whichever backend the database URL selected.
pub type DynStore = Arc<dyn Store>;

/// A SHA-256 digest, as 64 lowercase hex characters. Codes, tokens, session IDs and setup
/// tokens are stored only in this form. The field is private, so the only ways to make one
/// are hashing a raw secret with [`SecretHash::of`] or checking a digest with
/// [`SecretHash::from_hex`].
#[derive(Clone, PartialEq, Eq)]
pub struct SecretHash(String);

// Manual `Debug` so a stored digest never reaches logs or debug output.
impl fmt::Debug for SecretHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretHash([redacted])")
    }
}

impl SecretHash {
    /// Hashes a raw secret.
    #[must_use]
    pub fn of(raw: &str) -> Self {
        let digest = Sha256::digest(raw.as_bytes());
        let mut hex = String::with_capacity(digest.len() * 2);
        for byte in digest {
            write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
        }
        Self(hex)
    }

    /// Accepts an existing digest only if it is 64 lowercase hex characters.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidHash`] for any other input. The input is not echoed.
    pub fn from_hex(hex: &str) -> Result<Self, StoreError> {
        let canonical = hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if canonical {
            Ok(Self(hex.to_owned()))
        } else {
            Err(StoreError::InvalidHash)
        }
    }

    /// The digest as lowercase hex.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Connects to the database named by `database_url` and runs that backend's migrations.
///
/// `sqlite:` URLs select SQLite. `postgres:` and `postgresql:` URLs select PostgreSQL.
///
/// This takes no serving lease and arms no fence. It is for tests. Production code must use
/// [`connect_serving`] or [`connect_shared`], which fence the process against an issuer change.
///
/// # Errors
///
/// Returns [`StoreError::Db`] for an unsupported URL or a database that cannot be opened, and
/// [`StoreError::Migrate`] when a migration fails. Neither error includes the URL.
pub async fn connect(database_url: &str) -> Result<DynStore, StoreError> {
    let store: DynStore = if database_url.starts_with("sqlite:") {
        Arc::new(sqlite::SqliteStore::open(database_url).await?)
    } else if database_url.starts_with("postgres:") || database_url.starts_with("postgresql:") {
        Arc::new(postgres::PgStore::open(database_url).await?)
    } else {
        return Err(unsupported_scheme());
    };
    Ok(store)
}

/// Connects a serving process: takes the serving lease in shared mode before anything else, refuses a
/// stored issuer that differs from `issuer` before any migration runs, and migrates. The caller must then
/// bootstrap and call [`Store::arm_issuer_fence`] with the same issuer before it serves.
///
/// # Errors
///
/// Returns [`StoreError::IssuerMismatch`] for a differing stored issuer, [`StoreError::Lease`] when an
/// issuer change holds the lease, and [`StoreError::Db`] or [`StoreError::Migrate`] otherwise. None of
/// them carries the URL.
pub async fn connect_serving(database_url: &str, issuer: &str) -> Result<DynStore, StoreError> {
    open_fenced(database_url, Some(issuer)).await
}

/// Connects the `setup-link` command. It takes the shared serving lease, so an issuer change cannot run
/// beside it, and it fences its own connections to the issuer the database stores when it connects.
///
/// # Errors
///
/// Returns the same errors as [`connect_serving`], except [`StoreError::IssuerMismatch`], which needs a
/// configured issuer to occur.
pub async fn connect_shared(database_url: &str) -> Result<DynStore, StoreError> {
    open_fenced(database_url, None).await
}

async fn open_fenced(database_url: &str, issuer: Option<&str>) -> Result<DynStore, StoreError> {
    let store: DynStore = if database_url.starts_with("sqlite:") {
        Arc::new(sqlite::SqliteStore::open_serving(database_url, issuer).await?)
    } else if database_url.starts_with("postgres:") || database_url.starts_with("postgresql:") {
        Arc::new(postgres::PgStore::open_serving(database_url, issuer).await?)
    } else {
        return Err(unsupported_scheme());
    };
    Ok(store)
}

/// The refusal for a stored issuer generation that is not the one this process armed with. A different issuer
/// is [`StoreError::IssuerMismatch`]. The same issuer with another epoch means the generation moved during
/// startup, so the process refuses and must be started again. The text never carries an epoch.
pub(super) fn fence_refusal(stored_issuer: &str, configured: &str) -> StoreError {
    if stored_issuer == configured {
        StoreError::Lease("the issuer generation changed during startup; start again")
    } else {
        StoreError::IssuerMismatch {
            stored: stored_issuer.to_owned(),
        }
    }
}

fn unsupported_scheme() -> StoreError {
    StoreError::Db(sqlx::Error::Configuration(
        "unsupported database URL scheme; expected sqlite: or postgres:".into(),
    ))
}

/// Hashes a raw secret. Same as [`SecretHash::of`]; later code calls this name.
#[must_use]
pub fn hash_secret(raw: &str) -> SecretHash {
    SecretHash::of(raw)
}

/// Why a store operation failed. No variant carries a database URL.
#[derive(Debug, Error)]
#[expect(
    clippy::module_name_repetitions,
    reason = "StoreError is the name fixed by the server design"
)]
pub enum StoreError {
    /// The write clashes with an existing row, such as a duplicate username.
    #[error("conflict: {0}")]
    Conflict(String),
    /// A database operation failed.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// The row to change does not exist in this tenant.
    #[error("not found")]
    NotFound,
    /// The acting administrator is not an enabled member of the administrators group at the access
    /// generation the request was authorized under, or the audit event names someone else. Nothing was
    /// written.
    #[error("forbidden: the acting administrator may not make this change")]
    Forbidden,
    /// A digest is not 64 lowercase hex characters.
    #[error("invalid secret hash: expected 64 lowercase hex characters")]
    InvalidHash,
    /// A migration could not be applied.
    #[error("migration failed: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// The database connection would not be encrypted and verified. The text names the rule and
    /// never carries the URL, the host or a credential.
    #[error("insecure database connection refused: {0}")]
    InsecureConnection(&'static str),
    /// The database stores a different issuer from the one this process serves. `stored` is the issuer the
    /// database holds. Issuers are public URLs, so it may be shown.
    #[error("issuer mismatch: the database stores {stored}")]
    IssuerMismatch {
        /// The issuer the database holds.
        stored: String,
    },
    /// A lease could not be taken. The text names the rule and never carries a path or a credential.
    #[error("lease refused: {0}")]
    Lease(&'static str),
}

/// A tenant: an isolated namespace with its own issuer, users, clients and keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantRow {
    /// Tenant identifier.
    pub id: TenantId,
    /// Unique short name. The bootstrap tenant is `default`.
    pub slug: String,
    /// Issuer URL that tokens from this tenant carry.
    pub issuer: String,
    /// Set by the first passkey. It tells first setup from recovery; it does not decide whether the
    /// issuer may change, because startup never changes a stored issuer (see `bootstrap`).
    pub issuer_locked: bool,
    /// Random identifier of the tenant's current issuer generation, or `None` if the issuer has never changed.
    /// The store only reads and writes it; the issuer-change path sets it.
    pub issuer_epoch: Option<Uuid>,
    /// When the tenant was created, in UTC.
    pub created_at: OffsetDateTime,
}

/// Input for [`Store::create_user`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewUser {
    /// Login name, unique within the tenant.
    pub username: String,
    /// Contact address, if one is known.
    pub email: Option<String>,
    /// Whether the address has been verified.
    pub email_verified: bool,
    /// Human-readable name.
    pub display_name: Option<String>,
}

/// A user account. The user's ID is also its principal ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRow {
    /// User identifier.
    pub id: UserId,
    /// Tenant the user belongs to.
    pub tenant_id: TenantId,
    /// Login name, unique within the tenant.
    pub username: String,
    /// Contact address, if one is known.
    pub email: Option<String>,
    /// Whether the address has been verified.
    pub email_verified: bool,
    /// Human-readable name.
    pub display_name: Option<String>,
    /// When the account was created, in UTC.
    pub created_at: OffsetDateTime,
    /// Whether the account may sign in and use its tokens. A disabled account keeps its passkeys and
    /// groups, but holds no live session, code, refresh token or link.
    pub enabled: bool,
    /// Bumped by every disable, by every revoke-all of the user's sessions, and by a credential reset. An
    /// access token carries the generation it was issued under, so a token from before any of these stays
    /// refused by the server's own endpoints after a re-enable.
    pub access_generation: i64,
}

/// Field changes for [`Store::update_user_audited`]. `None` leaves a field alone. For `display_name` and
/// `email`, `Some(None)` clears the field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserPatch {
    /// A new login name, unique within the tenant.
    pub username: Option<String>,
    /// A new display name, or `Some(None)` to clear it.
    pub display_name: Option<Option<String>>,
    /// A new contact address, or `Some(None)` to clear it.
    pub email: Option<Option<String>>,
    /// Whether the address is verified. `None` leaves an unchanged address as it is and verifies a new
    /// one, since an administrator's address is vouched for. `Some(false)` unverifies. Clearing the
    /// address clears verification too, and verifying requires a non-blank address.
    pub email_verified: Option<bool>,
}

impl UserPatch {
    /// Applies the patch to `current` and returns the row it leaves. Both backends call this, so the
    /// email rule is one contract:
    ///
    /// - A blank or whitespace-only address is no address, whether the patch sets it or the row already
    ///   holds it. It is stored as a clear.
    /// - A new, non-blank address is verified unless `email_verified` says otherwise.
    /// - An unchanged address keeps its verification unless `email_verified` says otherwise.
    /// - A cleared or blank address is unverified. Verifying one is refused.
    ///
    /// Returns `None` when the patch verifies a cleared or blank address, which the caller reports as
    /// [`UserWrite::VerifiedWithoutEmail`].
    pub(crate) fn apply(&self, current: &UserRow) -> Option<UserRow> {
        let mut next = current.clone();
        if let Some(name) = &self.username {
            next.username.clone_from(name);
        }
        if let Some(name) = &self.display_name {
            next.display_name.clone_from(name);
        }
        if let Some(address) = &self.email {
            next.email.clone_from(address);
        }
        // The resolved address is checked whether the patch sets it or the row already holds it. The
        // creation path does not check addresses, so a stored blank one is possible. It is no address.
        next.email = next.email.take().filter(|text| !text.trim().is_empty());
        let address_changed = self.email.is_some() && next.email != current.email;
        let has_address = next.email.is_some();
        if has_address {
            next.email_verified = match self.email_verified {
                Some(verified) => verified,
                None if address_changed => true,
                None => current.email_verified,
            };
        } else {
            if self.email_verified == Some(true) {
                return None;
            }
            next.email_verified = false;
        }
        Some(next)
    }
}

/// The outcome of [`Store::update_user_audited`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserWrite {
    /// The user now holds the patched values. No event is written when nothing changed.
    Updated(UserRow),
    /// No user of the tenant has that ID.
    NoSuchUser,
    /// The patch verifies an address the user does not have.
    VerifiedWithoutEmail,
    /// The new username belongs to another user of the tenant.
    UsernameTaken,
}

/// The outcome of [`Store::set_user_enabled_audited`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserState {
    /// The enabled flag changed. A disable has already ended the user's live state.
    Changed(UserRow),
    /// The user already had this state. Nothing was written.
    Unchanged(UserRow),
    /// No user of the tenant has that ID.
    NoSuchUser,
    /// Disabling the user would leave no usable administrator.
    LastAdministrator,
}

/// The outcome of [`Store::delete_user_audited`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserDelete {
    /// The user and everything that depends on it were removed. The principal row stays as a
    /// tombstone, so audit events that name the user still resolve.
    Deleted,
    /// No user of the tenant has that ID.
    NoSuchUser,
    /// Deleting the user would leave no usable administrator.
    LastAdministrator,
}

/// A group of the tenant. Its ID is stable across renames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRow {
    /// Group identifier.
    pub id: GroupId,
    /// Tenant the group belongs to.
    pub tenant_id: TenantId,
    /// Name, unique within the tenant.
    pub name: String,
}

/// The outcome of a group create or rename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupWrite {
    /// The group now holds the name.
    Done(GroupRow),
    /// Another group of the tenant has that name.
    NameTaken,
    /// The name is reserved for the built-in administrators group.
    Reserved,
    /// No group of the tenant has that ID.
    NoSuchGroup,
}

/// The outcome of [`Store::delete_group_audited`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupDelete {
    /// The group and its memberships were removed. The users themselves are untouched.
    Deleted,
    /// No group of the tenant has that ID.
    NoSuchGroup,
    /// The built-in administrators group cannot be deleted.
    Reserved,
}

/// The outcome of [`Store::set_membership_audited`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Membership {
    /// The membership changed.
    Changed,
    /// The user already had that membership. Nothing was written.
    Unchanged,
    /// No group of the tenant has that ID.
    NoSuchGroup,
    /// No user of the tenant has that ID.
    NoSuchUser,
    /// Removing the user from the administrators group would leave no usable administrator.
    LastAdministrator,
}

/// An OAuth client. Its primary key is `(tenant, id)`, so the tenant comes from the method call.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientRow {
    /// Immutable service audience, when present.
    pub target_client_id: Option<String>,
    /// Client identifier, such as `hatid-cli`.
    pub id: String,
    /// Display name.
    pub name: String,
    /// `public` or `confidential`.
    pub client_type: String,
    /// SHA-256 of the client secret. Set only for confidential clients.
    pub secret_hash: Option<String>,
    /// JSON array of allowed redirect URIs.
    pub redirect_uris_json: String,
    /// JSON array of allowed grant types.
    pub grant_types_json: String,
    /// JSON array of allowed scopes.
    pub scopes_json: String,
    /// Whether the consent screen is skipped for this client.
    pub skip_consent: bool,
    /// JSON array of exact post-logout redirect URIs. Empty when none are registered.
    pub post_logout_redirect_uris_json: String,
    /// JWS algorithm for ID tokens: `ES256` (the default) or `RS256`. Access tokens are always ES256.
    pub id_token_signed_response_alg: String,
}

impl ClientRow {
    /// Whether this row is an untargeted confidential resource with no capabilities.
    #[must_use]
    pub fn is_resource_only(&self) -> bool {
        self.client_type == "confidential"
            && self.target_client_id.is_none()
            && [
                &self.redirect_uris_json,
                &self.grant_types_json,
                &self.scopes_json,
                &self.post_logout_redirect_uris_json,
            ]
            .iter()
            .all(|value| serde_json::from_str::<Vec<String>>(value).is_ok_and(|v| v.is_empty()))
    }
}

/// Validate a machine client's explicit application scope allowlist.
#[must_use]
pub fn valid_service_scopes(scopes: &[String]) -> bool {
    let mut seen = std::collections::HashSet::new();
    !scopes.is_empty()
        && scopes.len() <= 32
        && scopes
            .iter()
            .all(|scope| valid_scope_token(scope) && seen.insert(scope))
}

/// Whether one scope name matches the machine scope grammar: at most 64 bytes, starting with an ASCII
/// lower-case letter, continuing with lower-case letters, digits, `:`, `.`, `_` or `-`, never a human
/// scope name and never a `hatid:` scope.
#[must_use]
fn valid_scope_token(scope: &str) -> bool {
    let bytes = scope.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'.' | b'_' | b'-')
        })
        && !matches!(
            scope,
            "openid" | "profile" | "email" | "offline_access" | "groups"
        )
        && !scope.starts_with("hatid:")
}

// Manual `Debug`: the stored secret hash is shown only as present or absent.
impl fmt::Debug for ClientRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientRow")
            .field("id", &self.id)
            .field(
                "target_client_id",
                &redacted_option(self.target_client_id.as_deref()),
            )
            .field("name", &self.name)
            .field("client_type", &self.client_type)
            .field("secret_hash", &redacted_option(self.secret_hash.as_deref()))
            .field("redirect_uris_json", &self.redirect_uris_json)
            .field("grant_types_json", &self.grant_types_json)
            .field("scopes_json", &self.scopes_json)
            .field("skip_consent", &self.skip_consent)
            .field(
                "post_logout_redirect_uris_json",
                &self.post_logout_redirect_uris_json,
            )
            .field(
                "id_token_signed_response_alg",
                &self.id_token_signed_response_alg,
            )
            .finish()
    }
}

/// A stored authorization code. Only its hash is kept.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthCodeRow {
    /// SHA-256 of the code.
    pub code_hash: SecretHash,
    /// Tenant the code was issued in.
    pub tenant_id: TenantId,
    /// Client the code was issued to.
    pub client_id: String,
    /// User who authenticated.
    pub user_id: UserId,
    /// Redirect URI the code is bound to.
    pub redirect_uri: String,
    /// Space-separated granted scopes.
    pub scope: String,
    /// `nonce` from the authorization request, echoed into the ID token.
    pub nonce: Option<String>,
    /// PKCE `code_challenge`, if the client sent one.
    pub code_challenge: Option<String>,
    /// When the user authenticated. The ID token's `auth_time` comes from here.
    pub auth_time: OffsetDateTime,
    /// When the code stops being valid.
    pub expires_at: OffsetDateTime,
    /// When the code was consumed. `None` until then.
    pub used_at: Option<OffsetDateTime>,
    /// The public ID of the session the code was issued in, read from the store. The store writes its
    /// own link and ignores this field on write.
    pub session_public_id: Option<Uuid>,
}

/// A stored refresh token. Only its hash is kept.
#[derive(Clone, PartialEq, Eq)]
pub struct RefreshTokenRow {
    /// SHA-256 of the token.
    pub token_hash: SecretHash,
    /// Tenant the token was issued in.
    pub tenant_id: TenantId,
    /// Client the token was issued to.
    pub client_id: String,
    /// User the token represents.
    pub user_id: UserId,
    /// Family the token belongs to. Every token rotated from one grant shares it, so a replay can
    /// revoke all of them together. A rotation keeps the family of the token it replaces.
    pub family_id: String,
    /// Space-separated granted scopes.
    pub scope: String,
    /// When the user authenticated, carried forward to refreshed ID tokens.
    pub auth_time: OffsetDateTime,
    /// When the token stops being valid.
    pub expires_at: OffsetDateTime,
    /// When the token was rotated away. `None` while it is current.
    pub revoked_at: Option<OffsetDateTime>,
    /// The public ID of the session the token's grant belongs to, read from the store. The store writes its
    /// own link and ignores this field on write.
    pub session_public_id: Option<Uuid>,
}

// Manual `Debug`: the public session ID, the family ID (a legacy row may hold a token hash there),
// the nonce and the PKCE challenge are shown only as present or absent. The hash has its own redaction.
impl fmt::Debug for AuthCodeRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthCodeRow")
            .field("code_hash", &self.code_hash)
            .field("tenant_id", &self.tenant_id)
            .field("client_id", &self.client_id)
            .field("user_id", &self.user_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("scope", &self.scope)
            .field("nonce", &redacted_option(self.nonce.as_deref()))
            .field(
                "code_challenge",
                &redacted_option(self.code_challenge.as_deref()),
            )
            .field("auth_time", &self.auth_time)
            .field("expires_at", &self.expires_at)
            .field("used_at", &self.used_at)
            .field("session_public_id", &redacted_uuid(self.session_public_id))
            .finish()
    }
}

// Manual `Debug`: see `AuthCodeRow`. The family ID is never printed.
impl fmt::Debug for RefreshTokenRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshTokenRow")
            .field("token_hash", &self.token_hash)
            .field("tenant_id", &self.tenant_id)
            .field("client_id", &self.client_id)
            .field("user_id", &self.user_id)
            .field("family_id", &"[redacted]")
            .field("scope", &self.scope)
            .field("auth_time", &self.auth_time)
            .field("expires_at", &self.expires_at)
            .field("revoked_at", &self.revoked_at)
            .field("session_public_id", &redacted_uuid(self.session_public_id))
            .finish()
    }
}

/// A browser session. Only the hash of its ID is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    /// SHA-256 of the session ID.
    pub id_hash: SecretHash,
    /// Tenant the session belongs to.
    pub tenant_id: TenantId,
    /// User the session signs in.
    pub user_id: UserId,
    /// When the session started.
    pub created_at: OffsetDateTime,
    /// When the session stops being valid.
    pub expires_at: OffsetDateTime,
}

/// The stored passkey state a sign-in's assertion was verified against: the row's stable ID and the
/// exact serialized state read from that row. A later write must find both unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPasskey {
    /// The passkey row the assertion was matched to.
    pub id: Uuid,
    /// That row's `passkey_json` at the moment of verification, byte for byte.
    pub passkey_json: String,
}

/// A registered passkey. Its tenant comes from the method call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyRow {
    /// Passkey row identifier.
    pub id: Uuid,
    /// User the passkey belongs to.
    pub user_id: UserId,
    /// WebAuthn credential ID, base64url. Unique across all tenants.
    pub credential_id: String,
    /// Serialized WebAuthn passkey state.
    pub passkey_json: String,
    /// Label the user gave the passkey.
    pub name: String,
    /// When the passkey was registered.
    pub created_at: OffsetDateTime,
    /// When the passkey last signed in. `None` if it never has.
    pub last_used_at: Option<OffsetDateTime>,
}

/// The setup ceremony kind for a password and TOTP pair set by an enrollment link.
pub const ENROLL_PASSWORD_KIND: &str = "enroll-password";
/// The setup ceremony kind for a pair set by an administrator's reset link.
pub const RESET_PASSWORD_KIND: &str = "reset-password";
/// The setup ceremony kind for a pair set from an account page.
pub const ACCOUNT_PASSWORD_KIND: &str = "account-password";
/// Length of a TOTP time step, in seconds. A step is the Unix time divided by this, rounded down.
const TOTP_STEP_SECS: i64 = 30;

/// A new password and TOTP pair, stored together with the setup ceremony that proved it. The pair's ID is
/// that ceremony's ID. The tenant comes from the method call. A pair starts with `last_totp_step` set to
/// `used_step`, so the code that proved the setup cannot also sign in.
#[derive(Clone, PartialEq, Eq)]
pub struct NewPasswordTotp {
    /// The setup ceremony's ID, which becomes the pair's ID.
    pub id: Uuid,
    /// The user the pair belongs to.
    pub user_id: UserId,
    /// The setup kind the ceremony must hold: `enroll-password`, `reset-password` or `account-password`.
    pub ceremony_kind: &'static str,
    /// The Argon2id PHC string.
    pub password_hash: String,
    /// The TOTP key, sealed with the master key.
    pub sealed_totp_key: Vec<u8>,
    /// The time step of the code that proved the setup.
    pub used_step: i64,
    /// When the pair was made.
    pub created_at: OffsetDateTime,
}

// Manual `Debug`: the hash, the sealed key and the step never reach logs or debug output.
impl fmt::Debug for NewPasswordTotp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewPasswordTotp")
            .field("id", &redacted_uuid(Some(self.id)))
            .field("user_id", &self.user_id)
            .field("ceremony_kind", &self.ceremony_kind)
            .field("password_hash", &"[redacted]")
            .field("sealed_totp_key", &"[redacted]")
            .field("used_step", &"[redacted]")
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// A stored password and TOTP pair. Its password hash and sealed key are never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordTotpRow {
    /// The pair's ID, which is the ID of the setup ceremony that made it.
    pub id: Uuid,
    /// The Argon2id PHC string.
    pub password_hash: String,
    /// The TOTP key, sealed with the master key.
    pub sealed_totp_key: Vec<u8>,
    /// The time step of the last accepted code. A code at or before this step is a replay.
    pub last_totp_step: i64,
    /// When the pair was made.
    pub created_at: OffsetDateTime,
    /// When the pair last signed a user in. `None` if it never has.
    pub last_used_at: Option<OffsetDateTime>,
}

// Manual `Debug`, as for `NewPasswordTotp`.
impl fmt::Debug for PasswordTotpRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordTotpRow")
            .field("id", &redacted_uuid(Some(self.id)))
            .field("password_hash", &"[redacted]")
            .field("sealed_totp_key", &"[redacted]")
            .field("last_totp_step", &"[redacted]")
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .finish()
    }
}

/// A password and TOTP proof that has passed verification, before the store commits a session for it. The
/// store checks the pair's identity and the step again under the user's lock.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedPassword {
    /// The pair the password and code were checked against.
    pub id: Uuid,
    /// The time step the code matched.
    pub step: i64,
}

// Manual `Debug`: the step is not printed.
impl fmt::Debug for VerifiedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedPassword")
            .field("id", &redacted_uuid(Some(self.id)))
            .field("step", &"[redacted]")
            .finish()
    }
}

/// The outcome of a password and code sign-in at commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordSession {
    /// The session is stored, and the pair's step and last use are recorded.
    Started,
    /// The step was already used, or an older step, so nothing was written.
    Replayed,
    /// The pair is gone or changed, the user is missing or disabled, the step is outside the window, or the
    /// session has already expired. Nothing was written.
    Rejected,
}

/// Longest key a rate-limit bucket may carry, in bytes. Keys are public identifiers, so a bounded
/// length keeps index entries bounded.
pub const RATE_BUCKET_KEY_MAX: usize = 64;

/// The time a rate-limit charge is judged against. The store calls it after the bucket is locked, so
/// a charge that waited for a lock uses the time it runs at, not the time it was requested.
pub type RateClock = Arc<dyn Fn() -> OffsetDateTime + Send + Sync>;

/// One rate-limit bucket: a fixed scope label and a public key within it. A key is an IP address, a
/// user ID or a similar stable identifier, never a raw username, token, code, secret or credential.
#[derive(Clone, PartialEq, Eq)]
pub struct RateBucket {
    scope: &'static str,
    key: String,
}

impl RateBucket {
    /// Builds a bucket. The scope must be a short lowercase label, and the key 1 to
    /// [`RATE_BUCKET_KEY_MAX`] bytes of ASCII letters, digits, `:`, `.`, `-` or `_`. Returns `None`
    /// for anything else. The check bounds length and alphabet only: it cannot tell a public ID from a
    /// secret that happens to fit. Callers must build keys only from public identifiers, through the
    /// one central request policy, and never from raw tokens, codes, secrets or credential IDs.
    #[must_use]
    pub fn new(scope: &'static str, key: &str) -> Option<Self> {
        let scope_ok = !scope.is_empty()
            && scope.len() <= 16
            && scope.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
        let key_ok = !key.is_empty()
            && key.len() <= RATE_BUCKET_KEY_MAX
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'-' | b'_'));
        (scope_ok && key_ok).then(|| Self {
            scope,
            key: key.to_owned(),
        })
    }

    /// The scope label, such as `ip` or `account`.
    #[must_use]
    pub fn scope(&self) -> &str {
        self.scope
    }

    /// The key within the scope. Only for storage; diagnostics use the redacted `Debug` form.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }
}

// The key is public, but it is still kept out of logs and panic messages by default.
impl fmt::Debug for RateBucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateBucket")
            .field("scope", &self.scope)
            .field("key", &"[redacted]")
            .finish()
    }
}

/// A bucket after one charge: how many attempts its current window has counted, and when that
/// window ends. `count` includes this charge. A charge raises a live count by one only while it is
/// below the caller's cap, so the cap bounds the increments a caller adds. A count that is already at
/// or above the cap is preserved and never lowered, so `count` can exceed a lower cap passed by a later
/// caller. Callers compare `count` with their own limit, not only with their cap. Callers pass
/// `cap = limit.saturating_add(1)`, so a caller over its limit sees `count > limit`. A limit of
/// `u32::MAX` would saturate the cap and make over-limit unreachable, so the policy rejects it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateCharge {
    /// Attempts charged in the current window, including this one. Raised by one only below the caller's
    /// cap, and otherwise preserved, so it may exceed a lower cap passed by this caller.
    pub count: u32,
    /// When the current window ends. A charge at or after this instant starts a new window.
    pub window_end: OffsetDateTime,
}

/// The check a code budget runs at most once, after its charge, under the bucket's lock. It receives the
/// store's clock reading and returns the matched time step, or `None` for a wrong code. It is
/// synchronous: it must not await, hash, or call out. A check that cannot run returns [`CodeCheckFailed`].
pub type CodeMatch<'a> =
    Box<dyn FnOnce(OffsetDateTime) -> Result<Option<i64>, CodeCheckFailed> + Send + 'a>;

/// A code check that could not run. It carries no detail, so no input can reach an error or a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeCheckFailed;

/// What a code budget decided for one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeBudget {
    /// The code matched at this time step. The attempt's charge was rolled back, so it spends nothing.
    Matched(i64),
    /// The code did not match. The attempt stays counted.
    Wrong,
    /// The budget was already used up, so the check was not run. The attempt stays counted.
    Spent,
}

/// Why a code budget did not decide. Both cases roll back the attempt's charge.
#[derive(Debug)]
pub enum CodeBudgetError {
    /// The store failed to charge, check or commit. Nothing was spent.
    Store(StoreError),
    /// The check failed after the charge. The charge was rolled back, so nothing was spent.
    Check(CodeCheckFailed),
}

impl From<StoreError> for CodeBudgetError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<sqlx::Error> for CodeBudgetError {
    fn from(err: sqlx::Error) -> Self {
        Self::Store(StoreError::Db(err))
    }
}

/// An in-flight WebAuthn ceremony, taken exactly once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeremonyRow {
    /// Ceremony identifier.
    pub id: Uuid,
    /// Tenant the ceremony runs in.
    pub tenant_id: TenantId,
    /// What the ceremony does, such as `register` or `authenticate`.
    pub kind: String,
    /// Serialized WebAuthn state the finish step needs.
    pub state_json: String,
    /// User the ceremony is for, if known up front.
    pub user_id: Option<UserId>,
    /// When the ceremony stops being valid.
    pub expires_at: OffsetDateTime,
}

/// A signing key. Its private half is sealed with the master key.
#[derive(Clone, PartialEq, Eq)]
pub struct SigningKeyRow {
    /// Key ID that appears in token headers.
    pub kid: String,
    /// Tenant that owns the key.
    pub tenant_id: TenantId,
    /// JWS algorithm, such as `ES256`.
    pub alg: String,
    /// Sealed private key bytes. Empty once the key has stopped signing and its private bytes are erased.
    pub sealed_private_key: Vec<u8>,
    /// Public key as a JWK JSON object.
    pub public_jwk_json: String,
    /// When the key was created.
    pub created_at: OffsetDateTime,
    /// When the key starts signing. A stored `NULL` reads as `created_at`.
    pub activate_at: OffsetDateTime,
    /// When the key was retired. `None` while it is active.
    pub retired_at: Option<OffsetDateTime>,
    /// The public JWK sealed with the master key, used for verification after the private bytes are erased.
    /// `None` until the store fills it.
    pub sealed_public_jwk: Option<Vec<u8>>,
}

// Manual `Debug` so sealed key bytes, sealed public copies and their presence never reach logs.
impl fmt::Debug for SigningKeyRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeyRow")
            .field("kid", &self.kid)
            .field("tenant_id", &self.tenant_id)
            .field("alg", &self.alg)
            .field("sealed_private_key", &"[redacted]")
            .field("public_jwk_json", &self.public_jwk_json)
            .field("created_at", &self.created_at)
            .field("activate_at", &self.activate_at)
            .field("retired_at", &self.retired_at)
            .field("sealed_public_jwk", &"[redacted]")
            .finish()
    }
}

/// Who asks for a signing key rotation. A manual rotation takes effect at once and is judged under the named
/// administrator's authority. A scheduled rotation has no actor and only follows a key that is already active.
#[derive(Debug, Clone, Copy)]
pub enum RotationMode<'a> {
    /// A manual rotation by this administrator.
    Now(&'a AdminAuthority),
    /// A scheduled rotation, with no administrator.
    Scheduled,
}

/// The outcome of a signing key rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyRotation {
    /// The successor was stored. `key` is the successor as stored, and `replaced` is the named key as it now
    /// ends.
    Rotated {
        /// The successor as stored, with its activation. Boxed so the enum stays small.
        key: Box<SigningKeyRow>,
        /// The named key as it now ends. Boxed so the enum stays small.
        replaced: Box<SigningKeyRow>,
    },
    /// The named key was not one that may be closed now, so nothing changed.
    NotCurrent,
}

/// Conflict message for a successor key that cannot start a rotation in this tenant.
pub const KEY_SUCCESSOR_INVALID: &str = "the successor signing key does not fit this rotation";
/// Conflict message for a key whose sealed public copy is missing. Its private bytes are never erased without
/// that copy, so its tokens stay verifiable.
pub const KEY_PUBLIC_COPY_MISSING: &str =
    "a signing key has no sealed public copy, so its private bytes cannot be erased";
/// Conflict message for storing an empty sealed public copy.
pub const KEY_PUBLIC_COPY_EMPTY: &str = "the sealed public copy of a signing key is empty";
/// Conflict message for a successor whose key ID is already used in the tenant.
pub const KEY_ID_TAKEN: &str = "the successor signing key's ID is already in use";
/// Conflict message for a client whose ID token algorithm is not exactly `ES256` or `RS256`.
pub const ID_TOKEN_ALG_UNSUPPORTED: &str = "the ID token algorithm must be ES256 or RS256";

/// Whether `alg` is a signing algorithm the store accepts for a key row.
pub(super) fn is_signing_alg(alg: &str) -> bool {
    matches!(alg, "ES256" | "RS256")
}

/// The key that signs for `alg` at `at`, judged from `rows` read in one snapshot.
///
/// The signer is the key of `alg` with the latest activation (ties broken by `kid`) whose window holds `at`:
/// it has activated and has not ended. When that key's private bytes were erased by a manual rotation, the
/// open successor committed, so the successor signs even on a lagging clock. A pending key never signs
/// early. A key that ended no later than its activation never signs.
pub(crate) fn signing_row<'a>(
    rows: &'a [SigningKeyRow],
    alg: &str,
    at: OffsetDateTime,
) -> Option<&'a SigningKeyRow> {
    let of_alg = || rows.iter().filter(move |row| row.alg == alg);
    let window = of_alg()
        .filter(|row| row.activate_at <= at && row.retired_at.is_none_or(|end| end > at))
        .max_by(|left, right| (left.activate_at, &left.kid).cmp(&(right.activate_at, &right.kid)));
    let Some(window) = window else {
        return first_start_signer(rows, alg, at);
    };
    if !window.sealed_private_key.is_empty() {
        return Some(window);
    }
    of_alg().find(|row| row.retired_at.is_none())
}

/// Clock skew a replica may show against the one that activated a key, so a lagging replica still signs with
/// its first key. Matches the 5-minute skew the key windows allow.
const FIRST_START_SKEW: time::Duration = time::Duration::minutes(5);

/// The first-start signer of `alg`, used when no key's window holds `at`. A lagging replica may sign with the
/// key that activated first, or with the key that took over from it, but only while that first key is ahead of
/// `at` by at most [`FIRST_START_SKEW`]. Two shapes qualify:
///
/// - A lone bootstrap key: unretired, created at its activation, and holding private bytes.
/// - A handover: see [`handover_signer`].
///
/// A pending scheduled key beside a key that still holds its private bytes signs nothing.
fn first_start_signer<'a>(
    rows: &'a [SigningKeyRow],
    alg: &str,
    at: OffsetDateTime,
) -> Option<&'a SigningKeyRow> {
    let of_alg: Vec<&'a SigningKeyRow> = rows.iter().filter(|row| row.alg == alg).collect();
    match of_alg.as_slice() {
        [only] => {
            let lag = only.activate_at - at;
            let bootstrap = only.retired_at.is_none()
                && only.activate_at == only.created_at
                && !only.sealed_private_key.is_empty();
            (bootstrap && lag > time::Duration::ZERO && lag <= FIRST_START_SKEW).then_some(*only)
        }
        _ => handover_signer(&of_alg, at),
    }
}

/// The open key that a chain of manual rotations handed over to, for a replica whose clock lags the first key's
/// activation by at most [`FIRST_START_SKEW`]. Every earlier key in the chain was erased by a manual rotation and
/// ended exactly where the next one began, and the first key was a bootstrap key that activated at its creation.
/// The last key is unretired, holds its private bytes, and starts within the skew after `at`.
///
/// A cancelled pending key ended no later than it started, so it never signed and is not part of the chain. A
/// scheduled successor that has not yet activated is not the last key, because its predecessor still holds its
/// private bytes, so it never signs early.
fn handover_signer<'a>(
    of_alg: &[&'a SigningKeyRow],
    at: OffsetDateTime,
) -> Option<&'a SigningKeyRow> {
    let mut chain: Vec<&'a SigningKeyRow> = of_alg
        .iter()
        .copied()
        .filter(|row| row.retired_at.is_none_or(|end| end > row.activate_at))
        .collect();
    chain
        .sort_by(|left, right| (left.activate_at, &left.kid).cmp(&(right.activate_at, &right.kid)));
    if chain.len() < 2 {
        return None;
    }
    let first = chain[0];
    let last = chain[chain.len() - 1];
    let first_lag = first.activate_at - at;
    let first_ready = first.activate_at == first.created_at
        && first.sealed_private_key.is_empty()
        && first_lag > time::Duration::ZERO
        && first_lag <= FIRST_START_SKEW;
    let linked = chain.windows(2).all(|pair| {
        pair[0].sealed_private_key.is_empty() && pair[0].retired_at == Some(pair[1].activate_at)
    });
    let last_lag = last.activate_at - at;
    let last_ready = last.retired_at.is_none()
        && !last.sealed_private_key.is_empty()
        && last_lag > time::Duration::ZERO
        && last_lag <= FIRST_START_SKEW;
    (first_ready && linked && last_ready).then_some(last)
}

/// `at` cut to whole microseconds. PostgreSQL stores microseconds and SQLite keeps nanoseconds, so a rotation
/// writes and returns times cut this way, and both backends agree on them.
pub(super) fn cut_micros(at: OffsetDateTime) -> OffsetDateTime {
    at.replace_nanosecond(at.microsecond() * 1_000)
        .expect("a whole microsecond is a valid nanosecond")
}

/// Refuses a key that has no sealed public copy. Its tokens could not be verified once its private bytes are gone.
fn sealed_public_copy(row: &SigningKeyRow) -> Result<(), StoreError> {
    if row
        .sealed_public_jwk
        .as_deref()
        .is_some_and(|sealed| !sealed.is_empty())
    {
        Ok(())
    } else {
        Err(StoreError::Conflict(KEY_PUBLIC_COPY_MISSING.to_owned()))
    }
}

/// Refuses a successor that cannot start a rotation in `tenant`, before any lock is taken. It must belong to
/// the tenant, use a supported algorithm, be unretired, carry both private and public material, and carry a
/// non-empty sealed public copy.
pub(super) fn check_successor(
    successor: &SigningKeyRow,
    tenant: &TenantId,
) -> Result<(), StoreError> {
    let fits = successor.tenant_id == *tenant
        && is_signing_alg(&successor.alg)
        && successor.retired_at.is_none()
        && !successor.kid.is_empty()
        && !successor.sealed_private_key.is_empty()
        && !successor.public_jwk_json.is_empty()
        && sealed_public_copy(successor).is_ok();
    if fits {
        Ok(())
    } else {
        Err(StoreError::Conflict(KEY_SUCCESSOR_INVALID.to_owned()))
    }
}

/// The changes one rotation makes, decided from the rows read under the key lock.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct RotationPlan {
    /// When the successor starts signing, and when every closed key ends.
    pub activate_at: OffsetDateTime,
    /// Kids whose end is set to `activate_at`. These include the named key, and any pending key a manual
    /// rotation cancels.
    pub closed: Vec<String>,
    /// `(kid, alg)` of each closed key whose private bytes a manual rotation erases.
    pub erased: Vec<(String, String)>,
    /// The successor as stored.
    pub successor: SigningKeyRow,
    /// The named key as it now ends.
    pub replaced: SigningKeyRow,
}

/// Plans the rotation of the key `expected_kid` to `successor`, judged at `at`, which the caller cut to whole
/// microseconds. `None` when the named key may not be closed: a manual rotation needs the key that signs at
/// `at`, and a scheduled one needs an unretired key that is already active. A named key of another algorithm
/// than the successor is a [`KEY_SUCCESSOR_INVALID`] conflict.
pub(super) fn plan_rotation(
    rows: &[SigningKeyRow],
    expected_kid: &str,
    successor: &SigningKeyRow,
    scheduled: bool,
    at: OffsetDateTime,
) -> Result<Option<RotationPlan>, StoreError> {
    let Some(expected) = rows.iter().find(|row| row.kid == expected_kid) else {
        return Ok(None);
    };
    if successor.alg != expected.alg {
        return Err(StoreError::Conflict(KEY_SUCCESSOR_INVALID.to_owned()));
    }
    let current = if scheduled {
        expected.retired_at.is_none() && expected.activate_at <= at
    } else {
        signing_row(rows, &expected.alg, at).is_some_and(|row| row.kid == expected_kid)
    };
    if !current {
        return Ok(None);
    }
    let activate_at = if scheduled {
        // The window is measured from the clock read under the lock, not from when the request computed its start,
        // because generation and the wait for the lock come between. A later requested start is kept.
        cut_micros(successor.activate_at).max(at + crate::crypto::signing::KEY_PREPUBLISH)
    } else {
        at.max(cut_micros(expected.activate_at) + time::Duration::microseconds(1))
    };
    let mut closed = Vec::new();
    let mut erased = Vec::new();
    for row in rows.iter().filter(|row| row.alg == expected.alg) {
        if row.retired_at.is_some_and(|end| end <= activate_at) {
            continue;
        }
        closed.push(row.kid.clone());
        if !scheduled && !row.sealed_private_key.is_empty() {
            sealed_public_copy(row)?;
            erased.push((row.kid.clone(), row.alg.clone()));
        }
    }
    let mut ended = expected.clone();
    ended.retired_at = Some(activate_at);
    if erased.iter().any(|(kid, _)| *kid == expected.kid) {
        ended.sealed_private_key = Vec::new();
    }
    Ok(Some(RotationPlan {
        activate_at,
        closed,
        erased,
        successor: SigningKeyRow {
            created_at: cut_micros(successor.created_at),
            activate_at,
            retired_at: None,
            ..successor.clone()
        },
        replaced: ended,
    }))
}

/// The `(kid, alg)` of each key that ended at or before `ended_by` and still holds private bytes. Each needs its
/// sealed public copy, so one key without it refuses the whole erasure.
pub(super) fn plan_erasure(
    rows: &[SigningKeyRow],
    ended_by: OffsetDateTime,
) -> Result<Vec<(String, String)>, StoreError> {
    rows.iter()
        .filter(|row| {
            row.retired_at.is_some_and(|end| end <= ended_by) && !row.sealed_private_key.is_empty()
        })
        .map(|row| sealed_public_copy(row).map(|()| (row.kid.clone(), row.alg.clone())))
        .collect()
}

/// The `key.retire` event for erasing the private bytes of `kid`. It names the key and its algorithm only.
pub(super) fn key_retire_audit(actor: Option<UserId>, kid: &str, alg: &str) -> AuditEvent {
    AuditEvent {
        actor,
        action: "key.retire".to_owned(),
        detail: serde_json::json!({ "kid": kid, "alg": alg }),
    }
}

/// Tenant-scoped persistence. Each method runs in one statement or one transaction.
#[async_trait]
pub trait Store: Send + Sync {
    /// Runs one trivial query to show that the database answers. It reads and writes no rows. The
    /// readiness probe calls it under a time budget.
    async fn ping(&self) -> Result<(), StoreError>;

    /// Test seam: closes the connection pool, so every later query fails at once. Production never
    /// calls it.
    #[cfg(feature = "test-support")]
    async fn close_pool_for_tests(&self) {}

    /// Test seam: takes every pooled connection, so the next query waits for one. Production never
    /// calls it.
    #[cfg(feature = "test-support")]
    async fn hold_every_connection_for_tests(&self) {}

    /// Test seam: returns the connections taken by `hold_every_connection_for_tests`. Production never
    /// calls it.
    #[cfg(feature = "test-support")]
    async fn release_held_connections_for_tests(&self) {}

    /// Returns the tenant with slug `default`, if bootstrap has created it.
    async fn default_tenant(&self) -> Result<Option<TenantRow>, StoreError>;
    /// Creates a tenant with a new ID and an unlocked issuer.
    async fn create_tenant(&self, slug: &str, issuer: &str) -> Result<TenantRow, StoreError>;
    /// Replaces the tenant's issuer URL, whether or not it is locked. Only the explicit, offline
    /// issuer-migration path may call this. Ordinary startup never does: it refuses a differing
    /// issuer instead (see `bootstrap`).
    async fn set_issuer(&self, tenant: &TenantId, issuer: &str) -> Result<(), StoreError>;
    /// Marks the tenant's issuer as locked.
    async fn lock_issuer(&self, tenant: &TenantId) -> Result<(), StoreError>;

    /// Lists the users of the tenant whose passkeys were retired by an issuer change and who have no passkey
    /// now, in ID order. Users are listed only within `tenant`.
    async fn users_awaiting_passkey(&self, tenant: &TenantId) -> Result<Vec<UserId>, StoreError>;

    /// Arms the serving fence on the issuer and epoch this process serves: the pair bootstrap returned, never
    /// a fresh read. The stored pair must equal it exactly, `None` included, and a later read must still equal
    /// it. Each later PostgreSQL connection must then find the same pair, so a process whose issuer or epoch
    /// moved, even back to the same issuer, cannot reconnect and serve. SQLite checks the same pair here, and
    /// its serving lease already keeps a change out.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::IssuerMismatch`] when the stored issuer is not `issuer`, a lease refusal when
    /// the issuer is the same but its epoch is not, and [`StoreError::NotFound`] when no default tenant
    /// exists. A store that was not opened with [`connect_serving`] or [`connect_shared`] has no fence and
    /// refuses.
    async fn arm_issuer_fence(&self, issuer: &str, epoch: Option<Uuid>) -> Result<(), StoreError>;

    /// Creates a user and its principal together.
    async fn create_user(&self, tenant: &TenantId, user: NewUser) -> Result<UserRow, StoreError>;
    /// Creates the user `id` and its principal, and appends `audit`, all in one transaction. A
    /// duplicate username, an audit actor that is not a principal, or any other failure rolls the
    /// whole write back, so no user, principal or audit event is left behind.
    async fn create_user_audited(
        &self,
        tenant: &TenantId,
        id: UserId,
        user: NewUser,
        audit: AuditEvent,
    ) -> Result<UserRow, StoreError>;
    /// Creates the user, its principal, an enrollment link for it, and `audit`, in one transaction.
    /// Any failure rolls all of it back.
    async fn create_user_with_enrollment(
        &self,
        tenant: &TenantId,
        id: UserId,
        user: NewUser,
        enrollment: NewEnrollment,
        audit: AuditEvent,
    ) -> Result<UserRow, StoreError>;
    /// Issues a new enrollment link to an existing user. In one transaction, every earlier unspent
    /// link for the user is revoked and the new one is stored, with `audit`. Nothing is written
    /// unless the outcome is [`EnrollmentIssue::Issued`].
    async fn issue_enrollment(
        &self,
        tenant: &TenantId,
        user: &UserId,
        enrollment: NewEnrollment,
        audit: AuditEvent,
    ) -> Result<EnrollmentIssue, StoreError>;
    /// Returns the user a link enrolls, if the link is unspent, unrevoked and unexpired and the user
    /// has no passkey. Changes nothing.
    async fn peek_enrollment(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<Option<UserRow>, StoreError>;
    /// Spends a link and stores the passkey, in one transaction. The link is spent only if it is
    /// unspent, unrevoked, unexpired (checked after any lock wait), belongs to the passkey's user,
    /// and that user has no passkey. Otherwise this returns `None` and writes nothing. A failure
    /// (such as a credential already registered) rolls back and leaves the link usable.
    async fn complete_enrollment(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        completion: EnrollmentCompletion,
    ) -> Result<Option<UserRow>, StoreError>;
    /// Issues an account-recovery link to a user who has at least one passkey. In one transaction,
    /// every earlier unspent reset link for the user is revoked, the new one is stored, and `audit` is
    /// appended. It removes no passkey and ends no session, so issuing a link never locks the user out
    /// before the link is used. Nothing is written unless the outcome is [`ResetIssue::Issued`].
    async fn issue_reset(
        &self,
        tenant: &TenantId,
        user: &UserId,
        reset: NewEnrollment,
        audit: AuditEvent,
    ) -> Result<ResetIssue, StoreError>;
    /// Returns the user a reset link recovers, if the link is a reset link, unspent, unrevoked and
    /// unexpired, and the user still has a passkey. Changes nothing.
    async fn peek_reset(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<Option<UserRow>, StoreError>;
    /// Spends a reset link and replaces the user's credentials, in one transaction. The link is spent
    /// only if it is a reset link, unspent, unrevoked and unexpired after the user's lock is held, and
    /// the user has a passkey. Then every passkey of the user is deleted, the new passkey is stored, every
    /// session of the user is explicitly revoked (tombstoned, `revoked_at`, never removed, so linked grants keep
    /// a valid reference), the user's access generation is bumped, every current refresh token of the user is revoked, every unused
    /// authorization code of the user is spent, and `audit` is appended. Any failure, including a credential
    /// already registered to another user, rolls back all of it and leaves the link usable. Returns `None`
    /// with nothing written when the link does not qualify.
    async fn complete_reset(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        completion: ResetCompletion,
    ) -> Result<Option<ResetOutcome>, StoreError>;
    /// Stores a passkey added from an account page, if `session` is a recent sign-in of the passkey's user.
    /// The session is checked under the user's lock, so a concurrent reset cannot slip in between.
    async fn add_passkey_recent(
        &self,
        tenant: &TenantId,
        session: &RecentSession<'_>,
        passkey: PasskeyRow,
        audit: AuditEvent,
    ) -> Result<AccountChange, StoreError>;
    /// Deletes one of the session user's passkeys, if `session` is a recent sign-in of that user. The
    /// session check and the count of the user's passkeys run under the user's lock, so the last passkey
    /// cannot be removed, even by two removals racing each other or a reset.
    async fn remove_passkey_recent(
        &self,
        tenant: &TenantId,
        session: &RecentSession<'_>,
        passkey_id: Uuid,
        audit: AuditEvent,
    ) -> Result<FactorRemoval, StoreError>;
    /// Returns the user's password and TOTP pair, or `None` if the user has none. Changes nothing.
    async fn password_credential(
        &self,
        tenant: &TenantId,
        user: &UserId,
    ) -> Result<Option<PasswordTotpRow>, StoreError>;
    /// Looks up a user by exact username, with the user's pair if they have one. `None` means no such
    /// user. The pair is `None` for a user without one. Changes nothing.
    async fn password_for_username(
        &self,
        tenant: &TenantId,
        username: &str,
    ) -> Result<Option<(UserRow, Option<PasswordTotpRow>)>, StoreError>;
    /// Sets the user's password and TOTP pair from an account page, replacing any earlier pair, and
    /// appends `audit`, in one transaction. Nothing is written unless `session` is a recent sign-in of the
    /// pair's user and the setup ceremony of kind `account-password` is live and bound to that user. The
    /// ceremony is deleted in the same transaction. Other sessions are not ended.
    async fn set_password_recent(
        &self,
        tenant: &TenantId,
        session: &RecentSession<'_>,
        new: NewPasswordTotp,
        audit: AuditEvent,
    ) -> Result<AccountChange, StoreError>;
    /// Deletes the session user's password and TOTP pair, if `session` is a recent sign-in of that user, the
    /// pair's ID is `expected`, and the pair is not the user's last usable factor. The checks run under the
    /// user's lock. A pair with another ID, such as one replaced since the page was shown, or another user's,
    /// answers [`FactorRemoval::NotFound`] with nothing deleted and nothing audited.
    async fn remove_password_recent(
        &self,
        tenant: &TenantId,
        session: &RecentSession<'_>,
        expected: Uuid,
        audit: AuditEvent,
    ) -> Result<FactorRemoval, StoreError>;
    /// Returns the user with this ID in this tenant.
    async fn get_user(
        &self,
        tenant: &TenantId,
        user: &UserId,
    ) -> Result<Option<UserRow>, StoreError>;
    /// Lists the tenant's users, ordered by username.
    async fn list_users(&self, tenant: &TenantId) -> Result<Vec<UserRow>, StoreError>;
    /// Lists every audit event of the tenant, oldest first. Unbounded: production reads use
    /// [`Store::list_audit_page`]. This stays for tests and fixtures.
    async fn list_audit(&self, tenant: &TenantId) -> Result<Vec<AuditRow>, StoreError>;
    /// Reads one bounded page of the tenant's audit events, ordered by `(at, id)`, after the query's
    /// cursor when it has one. The page holds at most the query's limit, and carries a next cursor only
    /// when another matching event exists. There is no snapshot across pages: an event committed with an
    /// `(at, id)` position at or before the cursor is not returned by later pages of that traversal.
    async fn list_audit_page(
        &self,
        tenant: &TenantId,
        query: &AuditQuery,
    ) -> Result<AuditPage, StoreError>;
    /// Counts the tenant's users.
    async fn count_users(&self, tenant: &TenantId) -> Result<u64, StoreError>;

    /// Returns the ID of the named group, creating the group if needed.
    async fn ensure_group(&self, tenant: &TenantId, name: &str) -> Result<GroupId, StoreError>;
    /// Adds a principal to a group. Adding an existing member changes nothing.
    async fn add_member(&self, group: &GroupId, user: &UserId) -> Result<(), StoreError>;
    /// Reports whether the user belongs to the named group in this tenant.
    async fn is_member(
        &self,
        tenant: &TenantId,
        group_name: &str,
        user: &UserId,
    ) -> Result<bool, StoreError>;
    /// Lists the names of the groups the user belongs to, ordered by name.
    async fn user_groups(
        &self,
        tenant: &TenantId,
        user: &UserId,
    ) -> Result<Vec<String>, StoreError>;

    /// Applies `patch` to the user's details, and appends `audit` if anything changed, in one transaction.
    /// Nothing is written for a refused patch. A verified address needs an address.
    async fn update_user_audited(
        &self,
        tenant: &TenantId,
        user: &UserId,
        patch: UserPatch,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<UserWrite, StoreError>;
    /// Enables or disables a user, with `audit`, in one transaction. Disabling ends every live credential
    /// of the user at once: sessions are explicitly revoked (tombstoned, not removed); unused authorization codes, live refresh tokens, and
    /// unspent enrollment and reset links are spent or revoked; user-bound ceremonies are deleted; the
    /// access generation is bumped. Passkeys and group memberships are kept. Enabling restores sign-in,
    /// restores no ended credential, and ends any live row a disabled user still holds, so nothing that
    /// was ended can be used again. Disabling the last usable administrator is refused.
    async fn set_user_enabled_audited(
        &self,
        tenant: &TenantId,
        user: &UserId,
        enabled: bool,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<UserState, StoreError>;
    /// Deletes a user and every row that depends on it, with `audit`, in one transaction: passkeys, authorization
    /// codes and refresh tokens (which reference sessions), then sessions, external identities, enrollment and reset links, user-bound
    /// ceremonies, and group memberships. The principal row stays as a tombstone so that audit events
    /// naming the user keep their actor. Deleting the last usable administrator is refused.
    async fn delete_user_audited(
        &self,
        tenant: &TenantId,
        user: &UserId,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<UserDelete, StoreError>;

    /// Creates a group with `id` and `name`, with `audit`, in one transaction. A name already in use is
    /// [`GroupWrite::NameTaken`]; the reserved administrators group name is [`GroupWrite::Reserved`].
    async fn create_group_audited(
        &self,
        tenant: &TenantId,
        id: GroupId,
        name: &str,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<GroupWrite, StoreError>;
    /// Renames a group, with `audit`, in one transaction. The built-in administrators group can be neither
    /// renamed nor renamed to.
    async fn rename_group_audited(
        &self,
        tenant: &TenantId,
        group: &GroupId,
        name: &str,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<GroupWrite, StoreError>;
    /// Deletes a group and its memberships, with `audit`, in one transaction. The users are kept.
    async fn delete_group_audited(
        &self,
        tenant: &TenantId,
        group: &GroupId,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<GroupDelete, StoreError>;
    /// Returns the group with this ID in this tenant.
    async fn get_group(
        &self,
        tenant: &TenantId,
        group: &GroupId,
    ) -> Result<Option<GroupRow>, StoreError>;
    /// Lists the tenant's groups, ordered by name.
    async fn list_groups(&self, tenant: &TenantId) -> Result<Vec<GroupRow>, StoreError>;
    /// Lists the members of a group, ordered by username. An unknown group has no members.
    async fn group_members(
        &self,
        tenant: &TenantId,
        group: &GroupId,
    ) -> Result<Vec<UserRow>, StoreError>;
    /// Adds the user to the group, or removes the user from it, with `audit`, in one transaction. Adding a
    /// member twice or removing a non-member changes nothing and writes no event. Removing the last usable
    /// administrator from the administrators group is refused.
    async fn set_membership_audited(
        &self,
        tenant: &TenantId,
        group: &GroupId,
        user: &UserId,
        present: bool,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<Membership, StoreError>;

    /// Inserts a client, or replaces the client with the same ID in this tenant.
    async fn upsert_client(&self, tenant: &TenantId, client: ClientRow) -> Result<(), StoreError>;
    /// Lists the clients of a tenant, ordered by name and then ID.
    async fn list_clients(&self, tenant: &TenantId) -> Result<Vec<ClientRow>, StoreError>;
    /// Inserts a new client and appends `audit`, in one transaction. A client with the same ID is a
    /// [`StoreError::Conflict`]: nothing is overwritten and no event is written. The built-in
    /// `hatid-cli` client is a [`StoreError::Conflict`] with [`BUILT_IN_CLIENT`], whether or not its row
    /// exists; only [`Store::upsert_client`] (bootstrap and tests) may write it. A client that names a
    /// target is a service caller: under the create's write lock its own identifier, credential and
    /// registration must be a machine caller's shape and its target a current eligible audience,
    /// otherwise [`StoreError::Conflict`] with [`SERVICE_CALLER_SHAPE`] or [`SERVICE_TARGET_CONFLICT`],
    /// with no event written.
    async fn create_client_audited(
        &self,
        tenant: &TenantId,
        client: ClientRow,
        audit: AuditEvent,
    ) -> Result<(), StoreError>;
    /// Applies the fields `patch` sets to a client and appends `audit`, in one transaction. The
    /// client's row is locked while it is read and written, so concurrent patches each keep the other
    /// fields. An unknown client is [`StoreError::NotFound`]. The built-in `hatid-cli` client is a
    /// [`StoreError::Conflict`] with [`BUILT_IN_CLIENT`], and its row is left unchanged.
    async fn update_client_audited(
        &self,
        tenant: &TenantId,
        client_id: &str,
        patch: ClientPatch,
        audit: AuditEvent,
    ) -> Result<ClientRow, StoreError>;
    /// Replaces a confidential client's secret hash and appends `audit`, in one transaction. The old
    /// hash stops matching when the transaction commits. A public client is a
    /// [`StoreError::Conflict`], and an unknown client is [`StoreError::NotFound`]. The built-in
    /// `hatid-cli` client is a [`StoreError::Conflict`] with [`BUILT_IN_CLIENT`].
    async fn rotate_client_secret_audited(
        &self,
        tenant: &TenantId,
        client_id: &str,
        secret_hash: &SecretHash,
        audit: AuditEvent,
    ) -> Result<ClientRow, StoreError>;
    /// Deletes a client, its authorization codes and its refresh tokens, and appends `audit`, in one
    /// transaction. Other clients and users are untouched. An unknown client is
    /// [`StoreError::NotFound`]. The built-in `hatid-cli` client is a [`StoreError::Conflict`] with
    /// [`BUILT_IN_CLIENT`], and nothing is deleted.
    async fn delete_client_audited(
        &self,
        tenant: &TenantId,
        client_id: &str,
        audit: AuditEvent,
    ) -> Result<(), StoreError>;
    /// Administrator-authorized forms of the user and client writes above. Each one checks `admin` under the
    /// tenant's lifecycle lock, before it reads or writes anything: the administrator must be enabled, a
    /// current member of `hatid-admins`, at `admin.access_generation`, and the audit event must name the same
    /// administrator. A refused write returns [`StoreError::Forbidden`] and writes nothing. The admin routes
    /// call only these forms. The unguarded forms above stay for bootstrap, system and test code.
    async fn create_user_with_enrollment_for_admin(
        &self,
        tenant: &TenantId,
        id: UserId,
        user: NewUser,
        enrollment: NewEnrollment,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<UserRow, StoreError>;
    /// The administrator-authorized form of [`Store::issue_enrollment`].
    async fn issue_enrollment_for_admin(
        &self,
        tenant: &TenantId,
        user: &UserId,
        enrollment: NewEnrollment,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<EnrollmentIssue, StoreError>;
    /// The administrator-authorized form of [`Store::issue_reset`].
    async fn issue_reset_for_admin(
        &self,
        tenant: &TenantId,
        user: &UserId,
        reset: NewEnrollment,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<ResetIssue, StoreError>;
    /// The administrator-authorized form of [`Store::create_client_audited`].
    async fn create_client_audited_for_admin(
        &self,
        tenant: &TenantId,
        client: ClientRow,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<(), StoreError>;
    /// The administrator-authorized form of [`Store::update_client_audited`].
    async fn update_client_audited_for_admin(
        &self,
        tenant: &TenantId,
        client_id: &str,
        patch: ClientPatch,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<ClientRow, StoreError>;
    /// The administrator-authorized form of [`Store::rotate_client_secret_audited`].
    async fn rotate_client_secret_audited_for_admin(
        &self,
        tenant: &TenantId,
        client_id: &str,
        secret_hash: &SecretHash,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<ClientRow, StoreError>;
    /// The administrator-authorized form of [`Store::delete_client_audited`].
    async fn delete_client_audited_for_admin(
        &self,
        tenant: &TenantId,
        client_id: &str,
        admin: &AdminAuthority,
        audit: AuditEvent,
    ) -> Result<(), StoreError>;
    /// Returns the client with this ID in this tenant.
    async fn get_client(
        &self,
        tenant: &TenantId,
        client_id: &str,
    ) -> Result<Option<ClientRow>, StoreError>;

    /// Stores a newly registered passkey. Refused for a disabled or missing user, as
    /// [`Store::create_session`] is, so a disabled account gains no credential. The SQLite store enforces
    /// this; the PostgreSQL store does the same under the user's lock.
    async fn add_passkey(&self, tenant: &TenantId, passkey: PasskeyRow) -> Result<(), StoreError>;
    /// Lists one user's passkeys, ordered by registration time.
    async fn passkeys_for_user(
        &self,
        tenant: &TenantId,
        user: &UserId,
    ) -> Result<Vec<PasskeyRow>, StoreError>;
    /// Lists every passkey in the tenant, ordered by registration time.
    async fn all_passkeys(&self, tenant: &TenantId) -> Result<Vec<PasskeyRow>, StoreError>;
    /// The owner of the passkey with this credential ID in the tenant, or `None`. Reads only the owner
    /// column, so a sign-in can charge the owner before the ceremony without loading passkey state.
    async fn passkey_owner(
        &self,
        tenant: &TenantId,
        credential_id: &str,
    ) -> Result<Option<UserId>, StoreError>;
    /// The passkey with this credential ID in the tenant, or `None`. A targeted lookup by the unique
    /// credential ID, so no other credential is read.
    async fn passkey_for_credential(
        &self,
        tenant: &TenantId,
        credential_id: &str,
    ) -> Result<Option<PasskeyRow>, StoreError>;
    /// Replaces the serialized state of the passkey with this credential ID and records
    /// `used_at` as its last use. Returns `NotFound` if no passkey in the tenant matches.
    async fn update_passkey(
        &self,
        tenant: &TenantId,
        credential_id: &str,
        passkey_json: &str,
        used_at: OffsetDateTime,
    ) -> Result<(), StoreError>;
    /// Counts the tenant's passkeys.
    async fn count_passkeys(&self, tenant: &TenantId) -> Result<u64, StoreError>;

    /// Stores an in-flight WebAuthn ceremony.
    async fn put_ceremony(&self, ceremony: CeremonyRow) -> Result<(), StoreError>;
    /// Deletes at most `limit` of the tenant's ceremonies that expired at or before `at`, and
    /// returns how many it deleted. Live ceremonies are never touched.
    async fn delete_expired_ceremonies(
        &self,
        tenant: &TenantId,
        at: OffsetDateTime,
        limit: u32,
    ) -> Result<u64, StoreError>;
    /// Deletes the ceremony of `kind` and returns it. Returns `None` if it is missing, expired, or of
    /// another kind; a row of another kind is left in place.
    async fn take_ceremony(
        &self,
        tenant: &TenantId,
        id: Uuid,
        kind: &str,
    ) -> Result<Option<CeremonyRow>, StoreError>;
    /// Reads a live ceremony of `kind` without spending it. Returns `None` if it is missing, expired, or of
    /// another kind.
    async fn peek_ceremony(
        &self,
        tenant: &TenantId,
        id: Uuid,
        kind: &str,
    ) -> Result<Option<CeremonyRow>, StoreError>;
    /// Lowers the count of the bucket's live window by one, never below zero. The window is the one a
    /// charge returned, identified by `window_end`, which must be the value that charge returned. The store
    /// reads `clock` under the bucket's lock. A window that has ended, a missing bucket, a zero count, or a
    /// window that has since rolled over is left alone.
    async fn refund_rate_limit(
        &self,
        tenant: &TenantId,
        bucket: &RateBucket,
        window_end: OffsetDateTime,
        clock: &RateClock,
    ) -> Result<(), StoreError>;

    /// Charges one code attempt to a bucket, then decides it in one transaction under the bucket's lock.
    /// The charge uses the same window arithmetic as [`Store::charge_rate_limit`], with cap `limit + 1`.
    /// If the count is over `limit`, the result is [`CodeBudget::Spent`]: `check` is not called, and the
    /// charge is kept. Otherwise `check` runs once at the clock reading taken under the lock. A matched
    /// step rolls the charge back, a wrong code keeps it, and a failed check rolls it back and returns
    /// [`CodeBudgetError::Check`]. A store failure, or a commit or rollback that fails, returns
    /// [`CodeBudgetError::Store`].
    ///
    /// Cancellation: dropping the future before the commit is issued rolls the charge back and spends
    /// nothing. Once the commit has been issued, the database decides the outcome, and dropping the future
    /// no longer undoes it. `check` borrows the caller's sealed key and binding, so the callback never
    /// copies them, and its error carries no input.
    async fn check_code_budget(
        &self,
        tenant: &TenantId,
        bucket: &RateBucket,
        window: time::Duration,
        limit: u32,
        clock: &RateClock,
        check: CodeMatch<'_>,
    ) -> Result<CodeBudget, CodeBudgetError>;

    /// Charges one attempt to a bucket. Under the bucket's lock the store reads `clock`, and then either
    /// advances the live window or starts a new one of length `window` when the old one has ended. A live
    /// count below `cap` rises by one, and a live count at or above `cap` is kept as it is, never lowered. A charge never refuses: the caller compares the count with its limit.
    /// Simultaneous first charges and charges that waited for a lock are each judged once, against the
    /// time they run at.
    async fn charge_rate_limit(
        &self,
        tenant: &TenantId,
        bucket: &RateBucket,
        window: time::Duration,
        cap: u32,
        clock: &RateClock,
    ) -> Result<RateCharge, StoreError>;
    /// Deletes at most `limit` of the tenant's rate-limit windows that ended at or before `clock()`, and
    /// returns how many it deleted. A live window is never touched, and a limit of 0 deletes nothing.
    async fn delete_expired_rate_limits(
        &self,
        tenant: &TenantId,
        clock: &RateClock,
        limit: u32,
    ) -> Result<u64, StoreError>;
    /// Stores a new session. A disabled user gets no session: the write fails with
    /// [`StoreError::Conflict`] carrying [`USER_DISABLED`], and a missing user fails with
    /// [`StoreError::NotFound`]. Nothing is stored in either case. Both stores enforce this under the user's lock.
    async fn create_session(&self, session: SessionRow) -> Result<(), StoreError>;
    /// Starts a session for a passkey sign-in, in one transaction under the user's lock. The row
    /// `verified.id` must still belong to the session's user and must still hold exactly
    /// `verified.passkey_json`, the state the assertion was verified against. Only then are `passkey_json`
    /// and `used_at` stored and the session inserted. A reset (which replaces the row) or an overlapping
    /// sign-in (which advanced the state) therefore leaves no session and writes nothing: the call
    /// returns `false`, and a stale assertion can never move a counter backward. `audit` is appended in
    /// the same transaction and only when the session is stored; if it cannot be stored, everything rolls back.
    async fn create_session_with_passkey(
        &self,
        session: SessionRow,
        verified: &VerifiedPasskey,
        passkey_json: &str,
        used_at: OffsetDateTime,
        audit: AuditEvent,
    ) -> Result<bool, StoreError>;
    /// Starts a session for the passkey setup has just registered, in one transaction under the user's
    /// lock. Only the row identity is checked: the row `passkey_id` must still belong to the session's
    /// user. The passkey's state and last use are never written, so a newer state stored by a concurrent
    /// sign-in survives. Returns `false` with nothing written when the row is gone.
    async fn create_session_for_passkey(
        &self,
        session: SessionRow,
        passkey_id: Uuid,
    ) -> Result<bool, StoreError>;
    /// Starts a session for a password and code sign-in, in one transaction under the user's lock. The pair
    /// `verified.id` must belong to the session's user, and the user must be enabled. The session must not
    /// yet have expired by the wall clock. `verified.step` must lie within one step either side of the
    /// current step read from `clock`, and must be newer than the pair's last step. Otherwise nothing is
    /// written and the outcome is [`PasswordSession::Rejected`] or [`PasswordSession::Replayed`]. On success
    /// the pair's step and last use are stored, the session is inserted, and `audit` is appended, all
    /// together. The session and the setup ceremonies use the wall clock, and `clock` judges steps only.
    async fn create_session_with_password(
        &self,
        session: SessionRow,
        verified: &VerifiedPassword,
        audit: AuditEvent,
        clock: &RateClock,
    ) -> Result<PasswordSession, StoreError>;
    /// Returns the session with this ID hash, or `None` if it is missing or expired.
    async fn get_session(
        &self,
        tenant: &TenantId,
        id_hash: &SecretHash,
    ) -> Result<Option<SessionRow>, StoreError>;
    /// Lists the user's sessions that are not explicitly revoked (`revoked_at`) and are either unexpired
    /// or expired but still holding a live linked grant (an unspent code, or a current refresh token, not
    /// yet expired). An expired session with no live grant is omitted. Each listed session reads as
    /// `active` when unexpired. `current` is `true` only when `current` is `Some` with the cookie's hash,
    /// the session is that cookie's, and it is active; an administrator's listing passes `None`, so every
    /// entry is non-current. Returns no hash.
    async fn list_sessions(
        &self,
        tenant: &TenantId,
        user: &UserId,
        current: Option<&SecretHash>,
    ) -> Result<Vec<SessionSummary>, StoreError>;
    /// Whether the session with `public_id` belongs to `user` in `tenant` and has not been explicitly revoked
    /// (`revoked_at`). Expiry is never read, so an expired session that was never revoked is `true`; a
    /// missing, foreign, or revoked session is `false`. Returns no hash. This is the explicit-revocation check
    /// that server bearer checks of a session-linked access token use, independent of browser expiry.
    async fn session_not_revoked(
        &self,
        tenant: &TenantId,
        user: &UserId,
        public_id: Uuid,
    ) -> Result<bool, StoreError>;
    /// Explicitly revokes one session of `user` by public ID, and in the same transaction spends its
    /// unused linked codes and revokes its current linked refresh tokens (not rotated). Runs under the
    /// user's row lock with a fresh clock. A self actor must name a live session of `user`, or the
    /// result is [`SessionRevocation::Refused`]. An admin actor is revalidated under the lifecycle lock:
    /// a stale one is [`StoreError::Forbidden`]. `audit.actor` must name the acting principal, and the
    /// audit row is appended only when a session is ended. Any failure rolls the whole transaction back.
    async fn revoke_session_audited(
        &self,
        tenant: &TenantId,
        user: &UserId,
        public_id: Uuid,
        actor: SessionActor<'_>,
        audit: AuditEvent,
    ) -> Result<SessionRevocation, StoreError>;
    /// Explicitly revokes every session of `user`, spends all of the user's unused codes, revokes all
    /// current refresh tokens regardless of linkage, and bumps `access_generation`. Audited on every
    /// successful call. The same actor rules as [`Store::revoke_session_audited`] apply; a refused self
    /// actor returns `Ok(None)` and writes nothing. The acting session may be among those revoked.
    async fn revoke_user_sessions_audited(
        &self,
        tenant: &TenantId,
        user: &UserId,
        actor: SessionActor<'_>,
        audit: AuditEvent,
    ) -> Result<Option<UserSessionsEnd>, StoreError>;

    /// Stores a setup token by its hash. An `automatic` token is one that startup minted while no
    /// administrator existed. It completes setup only while the issuer is still unlocked. A
    /// deliberate recovery token (`automatic` false) may also complete setup after the issuer is
    /// locked.
    async fn create_setup_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        expires_at: OffsetDateTime,
        automatic: bool,
    ) -> Result<(), StoreError>;
    /// Marks the setup token used. Returns `true` only for the first valid use.
    async fn consume_setup_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<bool, StoreError>;
    /// Reports whether the setup token exists, is unused and is unexpired. Changes nothing.
    async fn peek_setup_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<bool, StoreError>;

    /// Completes first-run setup in one transaction: consumes the setup token if it is unused and
    /// unexpired, creates the user with the passkey's `user_id`, adds the user to the admin group,
    /// stores the passkey, locks the issuer, and appends the audit event. Any failure rolls back
    /// all of it, so the setup token stays usable. Returns `None` with nothing written when the
    /// token is spent or expired, when the tenant's stored issuer is not
    /// [`BootstrapCompletion::expected_issuer`], or when the token is automatic and the issuer is
    /// already locked. The conditional issuer lock is the serialization point for concurrent
    /// completions and issuer changes.
    async fn complete_bootstrap(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        completion: BootstrapCompletion,
    ) -> Result<Option<UserRow>, StoreError>;

    /// Stores a new authorization code. Refused for a disabled or missing user, as [`Store::create_session`]
    /// is. Both stores enforce this under the user's lock.
    async fn create_auth_code(&self, code: AuthCodeRow) -> Result<(), StoreError>;
    /// Stores a new authorization code only if `session` is still a live session of the code's user. The user
    /// is locked first, then the code's client under its row lock, and the session is checked after both
    /// waits with a fresh clock, so a reset that revokes sessions and spends codes under the user's lock
    /// cannot be followed by a code it did not see. The client is checked before the session: if it is gone,
    /// or its registration no longer allows the code's redirect URI, scope or the authorization code grant,
    /// or it no longer skips consent, this returns [`StoreError::Conflict`] with [`CLIENT_CHANGED`] and
    /// stores nothing, whatever the session. Only a client that still admits the code can yield `Ok(false)`,
    /// which stores nothing and means the session has ended.
    async fn create_auth_code_for_session(
        &self,
        code: AuthCodeRow,
        session: &SecretHash,
    ) -> Result<bool, StoreError>;
    /// Stores a pending consent request for `user`'s live session `session` and returns its ID. Under the user's
    /// lock and then the client's shared lock, the store checks the session, the client's registration, the
    /// admin scope and the freshness, and reads the session's public ID and `auth_time` itself. Returns
    /// `Ok(None)` with nothing written when the session is not live for the user. Refuses with
    /// [`StoreError::Conflict`]: [`CLIENT_CHANGED`] when the client does not need consent for this request, and
    /// [`CONSENT_CHANGED`] when the request cannot be granted or is stale. No code and no audit event are written.
    async fn create_consent_request(
        &self,
        tenant: &TenantId,
        user: &UserId,
        session: &SecretHash,
        request: NewConsentRequest,
    ) -> Result<Option<Uuid>, StoreError>;
    /// Decides the pending consent request `pending`. The request must be live, and its user's session must be
    /// the one it was created in. Approval revalidates the client, the granted scope and the admin membership
    /// under the locks, then consumes the request and stores the code in the same transaction. Denial
    /// revalidates the client's existence and the redirect URI, then consumes the request. Denial is allowed
    /// after the request's `max_age` has passed: it issues no code and elevates nothing, and it needs only the
    /// live bound session and the current registration of the exact redirect URI. A refusal is
    /// [`StoreError::Conflict`] with [`CONSENT_CHANGED`] and rolls back, so the request stays pending. An
    /// unavailable request (missing, expired, another session or a disabled user) is [`StoreError::NotFound`]
    /// and writes nothing. A consumed request never yields a second decision.
    async fn decide_consent(
        &self,
        tenant: &TenantId,
        pending: Uuid,
        session: &SecretHash,
        decision: ConsentDecision,
    ) -> Result<ConsentOutcome, StoreError>;
    /// Reads the pending consent request `pending` for display, for the live session `session` only. Read-only:
    /// nothing is written, consumed or reaped. [`StoreError::NotFound`] when the request is unavailable (missing,
    /// expired, of another kind or tenant, its user missing or disabled, or its session not live or not the one it
    /// was made in, including after a revoke or reset). [`StoreError::Conflict`] with [`CONSENT_CHANGED`] when the
    /// current registration, granted scope or freshness no longer matches, so a stale page is not shown. A view is
    /// advisory: approval and denial still decide under their own locks.
    async fn view_consent(
        &self,
        tenant: &TenantId,
        pending: Uuid,
        session: &SecretHash,
    ) -> Result<ConsentView, StoreError>;
    /// Marks the code used and returns it. Returns `None` if it is missing, used or expired.
    async fn consume_auth_code(
        &self,
        tenant: &TenantId,
        code_hash: &SecretHash,
    ) -> Result<Option<AuthCodeRow>, StoreError>;

    /// Stores a new refresh token. Refused for a disabled or missing user, as [`Store::create_session`]
    /// is. Both stores enforce this under the user's lock.
    async fn create_refresh_token(&self, token: RefreshTokenRow) -> Result<(), StoreError>;
    /// Revokes the refresh token (rotation) and returns it. Returns `None` if it is missing,
    /// revoked or expired. It is not a rotation with a successor, so it leaves the family alone.
    async fn consume_refresh_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<Option<RefreshTokenRow>, StoreError>;

    /// Returns the code if it is unused and unexpired. Changes nothing, so a caller can check the
    /// request before it spends the code.
    async fn peek_auth_code(
        &self,
        tenant: &TenantId,
        code_hash: &SecretHash,
    ) -> Result<Option<AuthCodeRow>, StoreError>;
    /// Spends the code and, in the same transaction, stores `successor` (when given) and appends
    /// `audit`. The code is spent only if it is unused, unexpired, and matches `binding` in every
    /// field, and the client row, read under its lock after the user's, still admits the grant, the
    /// secret, the redirect URI and the code's scope (see [`CodeBinding`]). Otherwise this returns
    /// `None` and writes nothing, so a rejected request leaves the code usable. Any failure rolls the
    /// whole transaction back.
    async fn redeem_auth_code(
        &self,
        tenant: &TenantId,
        code_hash: &SecretHash,
        binding: CodeBinding<'_>,
        successor: Option<RefreshTokenRow>,
        audit: AuditEvent,
    ) -> Result<Option<AuthCodeRow>, StoreError>;
    /// Returns the refresh token if it is current: unrevoked and unexpired. Changes nothing.
    async fn peek_refresh_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<Option<RefreshTokenRow>, StoreError>;
    /// Revokes the refresh token and, in the same transaction, stores `successor` (when given) and
    /// appends `audit`. The token is revoked only if it is current and was issued to `client`'s
    /// client, the client still admits `client` under its row lock (see [`ClientCheck`]), the token's
    /// scope is still allowed, and the successor continues it in the same family. Otherwise this
    /// returns `None` and spends nothing. A refusal by the client's current policy or credential is
    /// never a replay, so it revokes nothing. The one replay case is a token that was already rotated
    /// away and is presented again by a client that still admits `client`: the family's current tokens
    /// are then revoked in the same transaction, as [`Store::replay_refresh_token`] does. Any failure
    /// rolls the whole transaction back, so the old token stays usable.
    async fn rotate_refresh_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        client: ClientCheck<'_>,
        successor: Option<RefreshTokenRow>,
        audit: AuditEvent,
    ) -> Result<Option<RefreshTokenRow>, StoreError>;
    /// Handles a presented refresh token that is not current. If it was rotated away, was issued to
    /// `client.client_id`, and has not expired, it is a replay: every current token in its family is
    /// revoked and a `token.reuse_detected` audit event is appended, in one transaction. The replay
    /// is acted on only if `client` still admits the request under the client's row lock, so a stale
    /// or rotated secret, or a client that lost the refresh grant or was deleted, revokes nothing.
    /// Returns `true` when a family was revoked. Any other token (unknown, expired, another client's,
    /// or revoked some other way) changes nothing and returns `false`.
    async fn replay_refresh_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        client: ClientCheck<'_>,
    ) -> Result<bool, StoreError>;

    /// RFC 7009 access-token revocation. The subject user's row is locked first, then the client, and the
    /// client's current credential must still match `client` (a stale or deleted client is
    /// [`Revocation::ClientRefused`]; the grant need not still be allowed). `client.client_id` must equal the
    /// token's client, or nothing changes. Records a JTI tombstone for `(tenant, user, client)`, expiring at
    /// the token's own expiry capped to the access lifetime. Only a newly recorded tombstone writes the
    /// `token.access_revoked` audit event. The JTI is stored only as its domain-separated hash. Expiry is never
    /// read as revocation. An absent client row (deleted after the HTTP layer authenticated it) is
    /// [`Revocation::Unchanged`]; a present client with a stale credential is [`Revocation::ClientRefused`].
    async fn revoke_access_token(
        &self,
        tenant: &TenantId,
        user: &UserId,
        client: ClientCredentialCheck<'_>,
        jti: &str,
        token_expires_at: OffsetDateTime,
    ) -> Result<Revocation, StoreError>;
    /// RFC 7009 refresh-token revocation. Ends the whole family of `token_hash`: every unrevoked token of it
    /// is revoked, and a grant tombstone (keyed by [`grant_ref`]) records that its access tokens are dead.
    /// The token may be current or rotated, but must be unexpired and belong to `client.client_id`; otherwise
    /// nothing changes and the result is [`Revocation::Unchanged`] (no audit). A family that already ended
    /// is also unchanged, with no audit.
    /// For a token of the presenting client, the client's current credential is re-read under its lock before
    /// the token's state is judged, so a stale credential is [`Revocation::ClientRefused`] whether the token is
    /// live, expired or ended. A client row that is absent (deleted after the HTTP layer authenticated it) is
    /// [`Revocation::Unchanged`]: there is no credential left to refuse. A token of another client is unchanged.
    /// Audits `token.family_revoked` only when something ended or a new tombstone was recorded. Lock order:
    /// user, client, then the family.
    async fn revoke_refresh_family(
        &self,
        tenant: &TenantId,
        client: ClientCredentialCheck<'_>,
        token_hash: &SecretHash,
    ) -> Result<Revocation, StoreError>;
    /// Whether a tombstone unexpired at `at` revokes an access token of `(tenant, user, client_id)` with this
    /// `jti` or this public `grant_ref`. Takes no lock and reads only unexpired rows. A token of another
    /// owner, tenant or client matches no row. Callers pass the current time; tests pass an explicit one.
    async fn access_token_revoked(
        &self,
        tenant: &TenantId,
        user: &UserId,
        client_id: &str,
        jti: &str,
        grant_ref: Option<&str>,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError>;
    /// Judges a client-credentials issuance under the tenant's write locks. The caller's row is read
    /// under its lock and must still exist, still match `client`'s credential, and be a confidential
    /// machine caller in its current shape — canonical UUID identifier and usable secret hash
    /// included — whose immutable `target_client_id` is exactly the canonical `target_client_id`;
    /// otherwise [`ServiceIssuance::ClientRefused`] (missing, rotated or wrong type) or
    /// [`ServiceIssuance::Unauthorized`] (wrong shape, another target, or a target that is
    /// missing or not eligible) is returned and nothing is written. `scope` must be a nonempty subset
    /// of the caller's current allowed scopes in the strict grammar, the full allowed set included,
    /// with single ASCII spaces, no duplicates and at most 32 names; otherwise
    /// [`ServiceIssuance::InvalidScope`]. `expires_at` is compared with a fresh clock read under the
    /// locks before audit. An expired window is [`ServiceIssuance::Expired`] and nothing is written.
    /// On success a `token.service_issued` audit
    /// event with no actor and a detail of exactly `{client_id, target_client_id}` is appended in the
    /// same transaction. Commit does not guarantee successful network delivery. The caller must check
    /// remaining lifetime before constructing a response. Any transaction failure rolls everything back.
    async fn issue_service_token_audited(
        &self,
        tenant: &TenantId,
        client: ClientCredentialCheck<'_>,
        target_client_id: &str,
        scope: &str,
        expires_at: OffsetDateTime,
    ) -> Result<ServiceIssuance, StoreError>;
    /// Records a service-token revocation tombstone under the caller's lock. The caller's row must
    /// still exist and match `client`'s current credential; a deleted caller is
    /// [`Revocation::Unchanged`] and a stale one [`Revocation::ClientRefused`], and nothing changes.
    /// `target_client_id` must equal the caller's own immutable target: another audience is not this
    /// caller's token, so nothing changes. An already expired token is unchanged. The JTI is stored
    /// only as its domain-separated hash, expiring at the token's own expiry capped to the access
    /// lifetime. Only a newly recorded tombstone appends a `token.access_revoked` audit event with no
    /// actor and a detail of exactly `{client_id, target_client_id}`, so a repeated call is
    /// idempotent and writes no second event. The target need not still exist or still be eligible.
    async fn revoke_service_token(
        &self,
        tenant: &TenantId,
        client: ClientCredentialCheck<'_>,
        target_client_id: &str,
        jti: &str,
        token_expires_at: OffsetDateTime,
    ) -> Result<Revocation, StoreError>;
    /// Whether an unexpired service-token tombstone for `(tenant, client_id, jti)` exists at `at`.
    /// Takes no lock and reads only live rows: an expired tombstone is not a revocation. A token of
    /// another tenant, client or JTI matches no row.
    async fn service_token_revoked(
        &self,
        tenant: &TenantId,
        client_id: &str,
        jti: &str,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError>;

    /// Judges a token for an RFC 7662 introspection without writing anything. The caller row is read first,
    /// in one read-only snapshot on one connection, and must be a confidential client that still holds its
    /// presented secret; otherwise [`Introspection::ClientRefused`]. An unrelated caller gets
    /// [`Introspection::Inactive`] before any token state is read. Every other read uses the same snapshot,
    /// and tombstones and session revocation are judged at the snapshot time. The transaction then ends and
    /// a fresh clock settles the expiry: a token whose expiry is at or before that clock is
    /// [`Introspection::Inactive`]. Any read or end-of-transaction failure is a [`StoreError`], never an
    /// inactive answer. It requests no write lock and no row lock, and it reads one committed snapshot, so a
    /// write another connection has not committed is not seen. On SQLite the snapshot is a deferred read
    /// transaction. With SQLite in rollback-journal mode, a writer's exclusive lock can make the first read
    /// wait under the connection's busy timeout. If the writer still holds the lock when the timeout expires,
    /// the read fails with a busy error, which is a [`StoreError`]. On PostgreSQL, an ordinary pending UPDATE
    /// of a row the snapshot reads does not block it.
    async fn introspect_token(
        &self,
        tenant: &TenantId,
        caller: ClientCredentialCheck<'_>,
        token: InspectedToken<'_>,
    ) -> Result<Introspection, StoreError>;
    /// Deletes expired tombstones: at most `limit` rows from each of the three tables, oldest first, by the
    /// indexed expiry. The three cleanup statements commit independently and all are attempted. On any
    /// failure the first error is returned after possible partial success. The total is returned only
    /// on full success. The existing caller logs failures. Live rows are never deleted.
    async fn purge_revocation_tombstones(
        &self,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<u64, StoreError>;

    /// Stores a pending device grant (RFC 8628) under the client's row lock, after re-checking the client
    /// with [`DEVICE_CODE_GRANT`]. Refused with `Conflict(CLIENT_CHANGED)` when the client no longer admits it,
    /// or `Conflict(USER_CODE_COLLISION)` when the user code is taken. Writes nothing on error.
    async fn create_device_grant(
        &self,
        tenant: &TenantId,
        grant: NewDeviceGrant<'_>,
    ) -> Result<(), StoreError>;
    /// Read-only view of a live pending grant for the confirmation page. `None` for every other case.
    async fn device_grant_view(
        &self,
        tenant: &TenantId,
        user_code_hash: &SecretHash,
    ) -> Result<Option<DeviceGrantView>, StoreError>;
    /// Approves or denies a pending grant. The actor is the live session whose ID hash is `session`: its
    /// user is read from that session under the write lock, never supplied by the caller (R2 amendment). An
    /// approval also needs the user's access generation to equal `generation`, the one the confirmation page
    /// showed. Every refusal leaves the row unchanged and writes no audit row, and approval writes none either
    /// (policy A4, C5). [`DeviceDecision::ApproveWithoutAdmin`] is refused with
    /// `Conflict(DEVICE_CONFIRMATION_REQUIRED)` here: only the confirmation ceremony can bind that display.
    async fn decide_device_grant(
        &self,
        tenant: &TenantId,
        user_code_hash: &SecretHash,
        session: &SecretHash,
        generation: i64,
        decision: DeviceDecision,
    ) -> Result<DeviceDecisionOutcome, StoreError>;
    /// Confirms a pending grant from its one-use confirmation ceremony (issue #22 CP3). `current_session` is the
    /// request's own live session (hash of the current cookie); it must equal the ceremony's bound session for both
    /// allow and deny. The row is found by the
    /// ceremony's device-code hash, never by user code, so a reissued human code cannot receive a stale decision.
    /// Under the lock it must match the ceremony's client, owner, session public ID and authentication time,
    /// generation and expiry, and the decision must be the displayed variant (or a denial). Every refusal leaves the
    /// row unchanged and writes no audit row. Deny binds the same identity and session, but not the client's
    /// registration (see [`Store::decide_device_grant`]).
    async fn confirm_device_grant(
        &self,
        tenant: &TenantId,
        confirmation: &DeviceConfirmation,
        current_session: &SecretHash,
        decision: DeviceDecision,
    ) -> Result<DeviceDecisionOutcome, StoreError>;
    /// Read-only peek at an approved grant, so the caller can build the tokens and the successor before it
    /// spends the grant (reviewer P1, §15–16). `Some` only when the client, read under its lock, still admits
    /// the device grant and credential, and the approval is still live: the same checks the poll makes. Every
    /// other case is `None`, and nothing is written.
    async fn peek_approved_device_grant(
        &self,
        tenant: &TenantId,
        device_code_hash: &SecretHash,
        client: ClientCheck<'_>,
    ) -> Result<Option<DeviceIssue>, StoreError>;
    /// One poll at `device_code_hash` by `client`. Consumes an approved grant and stores `successor` (when
    /// the granted scope has `offline_access`) in the same transaction, with a `token.issued` audit row.
    /// `expected` is the proof from [`Store::peek_approved_device_grant`]. With `None`, an approved grant
    /// answers [`DevicePoll::Retry`] and writes nothing, whatever its scope (reviewer §17). With `Some`, it
    /// must equal the approval snapshot exactly, or the poll refuses with `Conflict(DEVICE_PROOF_MISMATCH)` and
    /// writes nothing. Uses the store's own clock after each lock wait. See [`DevicePoll`].
    async fn poll_device_grant(
        &self,
        tenant: &TenantId,
        device_code_hash: &SecretHash,
        client: ClientCheck<'_>,
        expected: Option<DeviceIssue>,
        successor: Option<RefreshTokenRow>,
    ) -> Result<DevicePoll, StoreError>;
    /// Deletes device grants whose expiry is at least [`DEVICE_RETENTION`] past (inclusive), oldest first, at most `limit` per call. A zero limit deletes nothing.
    async fn purge_device_grants(&self, limit: u32) -> Result<u64, StoreError>;

    /// Stores a signing key with no audit event. Only test fixtures call it. Production code must not:
    /// key rotation (issue #25) needs an audited form of this insert before it is wired to any route.
    async fn add_signing_key(&self, key: SigningKeyRow) -> Result<(), StoreError>;
    /// Stores the key only if its tenant has no active key of the same algorithm, and appends `audit` in the same transaction,
    /// only when the key is stored. The check and the insert are atomic, so two concurrent bootstraps
    /// cannot both insert, and a refused insert appends no event. If the audit cannot be stored, the
    /// key is not stored either. Returns `true` if the key was stored.
    async fn add_signing_key_if_none(
        &self,
        key: SigningKeyRow,
        audit: AuditEvent,
    ) -> Result<bool, StoreError>;
    /// Lists the tenant's keys whose `retired_at` is null or after `usable_after`, ordered by `created_at, kid`.
    /// `None` lists every row, including keys that ended long ago.
    async fn signing_keys(
        &self,
        tenant: &TenantId,
        usable_after: Option<OffsetDateTime>,
    ) -> Result<Vec<SigningKeyRow>, StoreError>;
    /// Reads the rows that [`Store::signing_keys`] reads with the same filter and order, but only after the
    /// tenant's signing key lock is held, so no rotation of the tenant is uncommitted when they are read. A
    /// rotation that commits after the lock is judged by the caller's clock, which it reads before this call.
    /// The read commits before it returns.
    async fn signing_keys_after_lock(
        &self,
        tenant: &TenantId,
        usable_after: Option<OffsetDateTime>,
    ) -> Result<Vec<SigningKeyRow>, StoreError>;
    /// Rotates the signing key of the algorithm that `expected_kid` names, in one transaction. The
    /// successor must fit the rotation (see [`check_successor`]). Both modes read the rows under the key lock
    /// and judge the named key against the clock read there. A manual rotation ends the signer at once and
    /// erases the private bytes of every key it closes, with one `key.retire` event for each erased key. A
    /// scheduled rotation only ends an already active, unretired key, and erases nothing. Every outcome
    /// writes the rotation and its erasures with `audit`, or nothing. Returns [`KeyRotation::NotCurrent`]
    /// and writes nothing when the named key may not be closed.
    async fn rotate_signing_key(
        &self,
        tenant: &TenantId,
        expected_kid: &str,
        successor: SigningKeyRow,
        mode: RotationMode<'_>,
        audit: AuditEvent,
    ) -> Result<KeyRotation, StoreError>;
    /// Stores the sealed public copy of the key `kid` if it has none. Returns whether this call stored it.
    /// `NotFound` when the tenant has no such key, and `Conflict` for an empty copy.
    async fn seal_signing_key_public(
        &self,
        tenant: &TenantId,
        kid: &str,
        sealed: &[u8],
    ) -> Result<bool, StoreError>;
    /// Erases the private bytes of every key of the tenant whose end is at or before `ended_by` and that still
    /// holds them, with one `key.retire` event each and no actor. Returns the erased kids. A key with no sealed
    /// public copy refuses the whole erasure, and nothing is erased.
    async fn erase_ended_private_keys(
        &self,
        tenant: &TenantId,
        ended_by: OffsetDateTime,
    ) -> Result<Vec<String>, StoreError>;
    /// Lists the tenant's keys that have not been retired, ordered by creation time.
    async fn active_signing_keys(
        &self,
        tenant: &TenantId,
    ) -> Result<Vec<SigningKeyRow>, StoreError>;

    /// Appends an audit event. Events are never updated or deleted.
    async fn append_audit(
        &self,
        tenant: &TenantId,
        actor: Option<UserId>,
        action: &str,
        detail: serde_json::Value,
    ) -> Result<(), StoreError>;
}

/// Conflict message for a username that already exists in the tenant.
pub const USERNAME_TAKEN: &str = "username already exists";
/// Conflict message for a WebAuthn credential ID that is already registered.
pub const CREDENTIAL_REGISTERED: &str = "credential is already registered";
/// Conflict message for a client ID that is already registered in the tenant.
pub const CLIENT_TAKEN: &str = "client ID already exists";
/// Conflict message for a secret rotation aimed at a public client, which has no secret.
pub const PUBLIC_CLIENT_HAS_NO_SECRET: &str = "a public client has no secret to rotate";
/// Conflict message for a create, update, rotation or delete aimed at the built-in `hatid-cli` client.
/// It is refused whether or not the client row exists in the tenant.
pub const BUILT_IN_CLIENT: &str = "the built-in hatid-cli client cannot be changed";
/// Conflict message for a client whose type and secret disagree: a public client with a secret, a
/// confidential client without one, or a type that is neither.
pub const INCONSISTENT_CLIENT: &str =
    "a public client has no secret and a confidential client has one";
/// Conflict message for creating a service caller whose target client is missing or not eligible.
pub const SERVICE_TARGET_CONFLICT: &str = "the service target client is missing or not eligible";
/// Conflict message for creating a client whose target names it as a service caller, but whose
/// registration is not a machine caller's shape.
pub const SERVICE_CALLER_SHAPE: &str =
    "a service caller's registration does not match a machine caller";
/// Conflict message for a patch that would change a service caller's or a resource's kind or shape.
pub const SERVICE_IMMUTABLE: &str = "a service caller or resource registration cannot change kind";
/// Conflict message for a machine caller or resource that asks for any ID token algorithm but the inert ES256
/// default. Such a registration never signs an ID token, so no change to its algorithm is stored.
pub const SERVICE_ID_TOKEN_ALG: &str =
    "a service caller or resource registration keeps the default ID token algorithm";
/// Conflict message for a code issue whose client registration no longer allows it, or whose client is
/// gone. Nothing is stored and no event is written.
pub const CLIENT_CHANGED: &str = "the client's registration changed; start the request again";
/// Conflict message for a consent decision whose pending request no longer matches the current authorization:
/// the registration, the granted scope, the admin membership or the freshness. Nothing is written, and the
/// pending request stays until it expires.
pub const CONSENT_CHANGED: &str =
    "the consent request no longer matches the current authorization; start the request again";
/// The ceremony kind of a pending consent request. Passkey finish refuses any other kind.
pub const CONSENT_KIND: &str = "consent";
/// How long a pending consent request lives: the same as a WebAuthn ceremony.
pub const CONSENT_REQUEST_TTL: time::Duration = time::Duration::minutes(5);
/// The most expired ceremonies one consent creation reaps, so creation stays bounded.
const CONSENT_REAP_BATCH: u32 = 100;

/// A new pending consent request, from validated server code. The store reads the client, the session, the
/// membership and the clock itself. Nothing here is proof of the user's consent.
#[derive(Clone, PartialEq, Eq)]
pub struct NewConsentRequest {
    /// The client that asks for the code.
    pub client_id: String,
    /// The redirect URI, already matched against the client's registration.
    pub redirect_uri: String,
    /// The requested scope, as validated.
    pub requested_scope: String,
    /// The request's `state`, when it had one. Never printed.
    pub state: Option<String>,
    /// The request's `nonce`, when it had one. Never printed.
    pub nonce: Option<String>,
    /// The PKCE challenge, when it had one. Never printed.
    pub code_challenge: Option<String>,
    /// Whether consent is forced (`prompt=consent`) even for a client that skips it.
    pub forced: bool,
    /// The request's `max_age`, in seconds.
    pub max_age: Option<u64>,
    /// Whether the request completed an interactive sign-in for its own continuation.
    pub fresh_login: bool,
}

// Manual `Debug`: only the presence of request data is printed. The client ID, redirect URI (which may carry a
// query), requested scope (untrusted input), state, nonce and PKCE challenge are never printed.
impl fmt::Debug for NewConsentRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewConsentRequest")
            .field("client_id", &redacted_option(Some(self.client_id.as_str())))
            .field(
                "redirect_uri",
                &redacted_option(Some(self.redirect_uri.as_str())),
            )
            .field(
                "requested_scope",
                &redacted_option(Some(self.requested_scope.as_str())),
            )
            .field("state", &redacted_option(self.state.as_deref()))
            .field("nonce", &redacted_option(self.nonce.as_deref()))
            .field(
                "code_challenge",
                &redacted_option(self.code_challenge.as_deref()),
            )
            .field("forced", &self.forced)
            .field("max_age", &self.max_age)
            .field("fresh_login", &self.fresh_login)
            .finish()
    }
}

/// The stored form of a pending consent request, kept as the ceremony's `state_json`. The store writes it
/// once, at creation, and reads it back only under the locks of a decision. It holds no cookie, no session
/// hash and no display name: the session is bound by its public ID.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ConsentSnapshot {
    /// The client the request was made by.
    pub client_id: String,
    /// The validated redirect URI.
    pub redirect_uri: String,
    /// The requested scope, as validated.
    pub requested_scope: String,
    /// The scope the consent is for: `requested_scope` filtered by the client and the membership at creation.
    pub granted_scope: String,
    /// The request's `state`.
    pub state: Option<String>,
    /// The request's `nonce`.
    pub nonce: Option<String>,
    /// The PKCE challenge.
    pub code_challenge: Option<String>,
    /// The session's authentication time, as nanoseconds since the Unix epoch.
    pub auth_time_nanos: i128,
    /// The public ID of the session the request was created in.
    pub session_public_id: Uuid,
    /// The client's `skip_consent` at creation. Approval requires the same value now.
    pub expected_skip_consent: bool,
    /// The request's `max_age`, in seconds.
    pub max_age: Option<u64>,
    /// Whether the request completed an interactive sign-in for its own continuation.
    pub fresh_login: bool,
}

/// The decision on a pending consent request.
pub enum ConsentDecision {
    /// Approve. `code_hash` is the hash of a code the caller generated; the value never reaches the store.
    /// The code's expiry is not an input: the store sets it from the clock read under the lock, so a long wait
    /// for the lock cannot store a code that is already expired.
    Approve {
        /// SHA-256 of the authorization code.
        code_hash: SecretHash,
    },
    /// Deny. Nothing is issued.
    Deny,
}

/// The redirect a decided consent request answers at: the exact redirect URI the request was validated against,
/// and the request's `state`. Never printed with its `state`.
#[derive(Clone, PartialEq, Eq)]
pub struct ConsentRedirect {
    /// The validated redirect URI, still registered for the client.
    pub redirect_uri: String,
    /// The request's `state`, when it had one.
    pub state: Option<String>,
}

// Manual `Debug`: the redirect URI and the state are never printed, only their presence.
impl fmt::Debug for ConsentRedirect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsentRedirect")
            .field(
                "redirect_uri",
                &redacted_option(Some(self.redirect_uri.as_str())),
            )
            .field("state", &redacted_option(self.state.as_deref()))
            .finish()
    }
}

/// The outcome of a decision that the store completed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ConsentOutcome {
    /// The code was stored for the request. The caller returns the code and the redirect.
    Approved(ConsentRedirect),
    /// Nothing was issued. The caller returns `access_denied` to the redirect.
    Denied(ConsentRedirect),
}

/// What a read-only view of a pending consent request shows. Built only from the server-side snapshot after the
/// current registration, grant and session are checked. It holds no state, nonce, PKCE value, session hash or
/// cookie. Never printed with its values: only presence is shown.
#[derive(Clone, PartialEq, Eq)]
pub struct ConsentView {
    /// The client's identifier.
    pub client_id: String,
    /// The client's display name, as registered. Untrusted text: a caller must escape it.
    pub client_name: String,
    /// The validated redirect URI, still registered for the client.
    pub redirect_uri: String,
    /// The granted scopes, space-separated, in request order.
    pub granted_scope: String,
}

// Manual `Debug`: the identifier, name, redirect URI and scope are never printed.
impl fmt::Debug for ConsentView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsentView")
            .field("client_id", &redacted_option(Some(self.client_id.as_str())))
            .field(
                "client_name",
                &redacted_option(Some(self.client_name.as_str())),
            )
            .field(
                "redirect_uri",
                &redacted_option(Some(self.redirect_uri.as_str())),
            )
            .field(
                "granted_scope",
                &redacted_option(Some(self.granted_scope.as_str())),
            )
            .finish()
    }
}

/// How a code issue was admitted. The skip path and the approved-consent path are separate, so a caller can
/// never present one as the other.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CodeAdmission {
    /// The client skips consent. Admitted only while `skip_consent` is true.
    SkipConsent,
    /// The user approved a pending request, which the store verified under the locks. Admitted only while
    /// `skip_consent` still equals the value recorded when the request was created.
    ApprovedConsent {
        /// The client's `skip_consent` when the request was created.
        expected_skip_consent: bool,
    },
}
/// Conflict message for a write that would give a disabled user a live row. Nothing is stored.
pub const USER_DISABLED: &str = "the user is disabled";

/// Refuses a mutation that names the built-in CLI client. The check runs before any lock is taken.
pub(super) fn refuse_built_in(client_id: &str) -> Result<(), StoreError> {
    if client_id == hatid::CLI_CLIENT_ID {
        Err(StoreError::Conflict(BUILT_IN_CLIENT.to_owned()))
    } else {
        Ok(())
    }
}

/// The client a refresh token request acts for, as the request authenticated it. The store reads the
/// client under its row lock before spending anything. It refuses unless the client still exists,
/// still allows `grant`, and still has `secret_hash` (`None` for a public client). A refresh whose
/// token scope the client no longer fully allows is refused as well: nothing is narrowed, so a token
/// signed here always carries the scope stored with it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ClientCheck<'a> {
    /// The client that presents the token.
    pub client_id: &'a str,
    /// The grant the request uses, such as `refresh_token`.
    pub grant: &'a str,
    /// The secret hash the client authenticated with: `None` for a public client.
    pub secret_hash: Option<&'a str>,
}

impl fmt::Debug for ClientCheck<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCheck")
            .field("client_id", &self.client_id)
            .field("grant", &self.grant)
            .field("secret_hash", &redacted_option(self.secret_hash))
            .finish()
    }
}

/// The public grant reference that names a refresh family in access tokens and in revocation tombstones: a
/// domain-separated SHA-256 of the internal family ID, fixed for the family's life. Every token of a family
/// derives the same reference, rotation included. The internal ID never leaves the store. A legacy ID embeds
/// a token hash, so it must not appear in a token, a response or a log.
#[must_use]
pub fn grant_ref(family_id: &str) -> String {
    hash_secret(&format!("hatid:access-grant:v1:{family_id}"))
        .as_str()
        .to_owned()
}

/// The outcome of a revocation the store checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revocation {
    /// The store recorded a tombstone or ended live tokens, and appended its audit event.
    Revoked,
    /// Nothing changed. This covers an unknown, another client's, expired, or already ended token, and
    /// an already recorded tombstone. No audit event is written.
    Unchanged,
    /// The client's current credential no longer matches the one the request authenticated with. Nothing
    /// changed.
    ClientRefused,
}

/// The client a revocation request authenticated as. Unlike [`ClientCheck`], it does not require the client
/// to still allow a grant: an RFC 7009 revocation must still work for a client whose grant was removed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ClientCredentialCheck<'a> {
    /// The client that presents the token.
    pub client_id: &'a str,
    /// The secret hash the client authenticated with: `None` for a public client.
    pub secret_hash: Option<&'a str>,
}

impl fmt::Debug for ClientCredentialCheck<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCredentialCheck")
            .field("client_id", &self.client_id)
            .field("secret_hash", &redacted_option(self.secret_hash))
            .finish()
    }
}

/// The access token an administrator acts with, as the store checks it under its lock. A revoked JTI or a
/// revoked grant refuses the authority, as a revoked session does. So does a token whose own expiry has passed
/// by the time the mutation holds the lock: the expiry is compared with a fresh clock read under the lock, not
/// with the time the request was authorized. Expiry is not revocation, so an expired token that was never
/// revoked is refused only by this expiry check, not by the revocation check.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessIdentity {
    /// The client the access token was issued to.
    pub client_id: String,
    /// The token's `jti`. Never printed.
    pub jti: String,
    /// The token's public grant reference, when it names a refresh family. Never printed.
    pub grant_ref: Option<String>,
    /// The token's verified expiry.
    pub expires_at: OffsetDateTime,
}

/// Redacted: the JTI and the grant reference are never printed, only the client and the expiry.
impl fmt::Debug for AccessIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessIdentity")
            .field("client_id", &self.client_id)
            .field("jti", &"<redacted>")
            .field("grant_ref", &self.grant_ref.as_ref().map(|_| "<redacted>"))
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// The stored form of an access token's `jti`: a domain-separated SHA-256 of it. The raw JTI is never stored,
/// so a tombstone cannot be turned back into a usable token.
pub(super) fn jti_hash(jti: &str) -> String {
    hash_secret(&format!("hatid:access-jti:v1:{jti}"))
        .as_str()
        .to_owned()
}

/// Whether the client row, read under its lock, is the credential's client with the credential's current
/// secret. The grant is not checked: an RFC 7009 revocation must still work after the grant was removed.
pub(super) fn admits_credential(client: &ClientRow, credential: ClientCredentialCheck<'_>) -> bool {
    client.id == credential.client_id && secret_matches(client, credential.secret_hash)
}

/// Whether the client row, read under its lock, still admits a request by `check`: it is the same client,
/// it still allows the grant, and the credential the request authenticated with is still its current one.
pub(super) fn admits_client(client: &ClientRow, check: ClientCheck<'_>) -> bool {
    client.id == check.client_id
        && client_allows_grant(client, check.grant)
        && secret_matches(client, check.secret_hash)
}

/// Whether the client row, read under its lock, still admits the scope: every scope in `scope` is
/// still allowed. A registration that cannot be parsed admits nothing.
pub(super) fn client_allows_scope(client: &ClientRow, scope: &str) -> bool {
    json_list(&client.scopes_json).is_some_and(|allowed| {
        scope
            .split_whitespace()
            .all(|wanted| allowed.iter().any(|item| item == wanted))
    })
}

/// Whether the client still allows `grant`.
pub(super) fn client_allows_grant(client: &ClientRow, grant: &str) -> bool {
    json_list(&client.grant_types_json).is_some_and(|grants| grants.iter().any(|g| g == grant))
}

/// Whether `redirect_uri` is still one of the client's registered redirect URIs, under the same
/// matching rule the authorization endpoint uses, so a loopback registration still accepts any port.
pub(super) fn client_allows_redirect(client: &ClientRow, redirect_uri: &str) -> bool {
    json_list(&client.redirect_uris_json)
        .is_some_and(|registered| redirect::matches(&registered, redirect_uri))
}

/// Whether a consent request may answer at `redirect_uri`: the client still registers it under the authorization
/// endpoint's matching rule, and the URI has a canonical callback origin. This is for consent only. The skip path
/// keeps `client_allows_redirect`, so no skip or token behavior changes.
pub(super) fn consent_redirect_admissible(client: &ClientRow, redirect_uri: &str) -> bool {
    client_allows_redirect(client, redirect_uri)
        && redirect::canonical_origin(redirect_uri).is_some()
}

/// Whether a consent request may be created for `client`: the client allows the authorization code grant and admits
/// the request's redirect URI canonically, and it consents to the request. A client that skips consent is served by
/// the skip path, so only a forced request may ask for its consent. Both stores run this under the client's lock.
pub(super) fn consent_client_admits(client: &ClientRow, request: &NewConsentRequest) -> bool {
    client_allows_grant(client, "authorization_code")
        && consent_redirect_admissible(client, &request.redirect_uri)
        && (!client.skip_consent || request.forced)
}

/// Whether the client row still admits an authorization code issue under `admission`: the client is the
/// code's client, still allows the authorization code grant, the code's redirect URI and every scope in the
/// code, and the consent condition of `admission` still holds.
fn admits_code_issue(client: &ClientRow, code: &AuthCodeRow, admission: CodeAdmission) -> bool {
    let consent_admitted = match admission {
        CodeAdmission::SkipConsent => client.skip_consent,
        CodeAdmission::ApprovedConsent {
            expected_skip_consent,
        } => client.skip_consent == expected_skip_consent,
    };
    client.id == code.client_id
        && client_allows_grant(client, "authorization_code")
        && consent_admitted
        && client_allows_redirect(client, &code.redirect_uri)
        && client_allows_scope(client, &code.scope)
}

/// The scopes a request is granted: the requested scopes the client allows, in request order and without
/// repeats. `hatid:admin` is kept only when `admin` is true. The same rule as the authorization endpoint's
/// `granted_scope`.
pub(crate) fn granted_scopes(allowed: &[String], requested: &str, admin: bool) -> Vec<String> {
    let mut granted: Vec<String> = Vec::new();
    for scope in requested.split_whitespace() {
        let permitted = allowed.iter().any(|item| item == scope) && (scope != ADMIN_SCOPE || admin);
        if permitted && !granted.iter().any(|item| item == scope) {
            granted.push(scope.to_owned());
        }
    }
    granted
}

/// Whether a requested scope names `hatid:admin`, so that the admin membership must be read.
pub(crate) fn requests_admin(requested: &str) -> bool {
    requested
        .split_whitespace()
        .any(|scope| scope == ADMIN_SCOPE)
}

/// Whether a session that authenticated at `auth_time` satisfies a positive `max_age` at `at`: a comparison
/// of exact microseconds, with no grace. `None` and `Some(0)` are not judged here. `max_age = 0` requires a
/// fresh interactive sign-in, which the request records when it is created.
pub(super) fn fresh_for_max_age(
    auth_time: OffsetDateTime,
    max_age: Option<u64>,
    at: OffsetDateTime,
) -> bool {
    match max_age {
        Some(limit) if limit > 0 => {
            (at - auth_time).whole_microseconds() <= i128::from(limit) * 1_000_000
        }
        _ => true,
    }
}

/// Whether the stored secret hash of `client` is the one the request presented. The client's type must
/// agree with its stored hash: a public client has no hash and matches only a request that presented none,
/// and a confidential client has a hash that the request must present. Any other combination, including an
/// unknown type, matches nothing, so a malformed row can never admit a request.
pub(super) fn secret_matches(client: &ClientRow, presented: Option<&str>) -> bool {
    match (
        client.client_type.as_str(),
        client.secret_hash.as_deref(),
        presented,
    ) {
        ("public", None, None) => true,
        ("confidential", Some(stored), Some(presented)) => {
            bool::from(stored.as_bytes().ct_eq(presented.as_bytes()))
        }
        _ => false,
    }
}

/// Refuses a client row whose type and secret disagree, so a registration never stores a public client
/// with a secret or a confidential client without one.
pub(super) fn refuse_inconsistent(client: &ClientRow) -> Result<(), StoreError> {
    let consistent = match client.client_type.as_str() {
        "public" => client.secret_hash.is_none(),
        "confidential" => client.secret_hash.is_some(),
        _ => false,
    };
    if consistent {
        Ok(())
    } else {
        Err(StoreError::Conflict(INCONSISTENT_CLIENT.to_owned()))
    }
}

/// Parses a JSON array of strings. A value that does not parse yields `None`, which callers treat as
/// refusal.
fn json_list(text: &str) -> Option<Vec<String>> {
    serde_json::from_str(text).ok()
}

/// `Some([redacted])` or `None`, for a value that is not printed.
fn redacted_uuid(id: Option<Uuid>) -> &'static str {
    if id.is_some() {
        "Some([redacted])"
    } else {
        "None"
    }
}

/// How a secret hash appears in debug output: its presence only.
fn redacted_option(secret: Option<&str>) -> &'static str {
    if secret.is_some() {
        "Some([redacted])"
    } else {
        "None"
    }
}

/// The fields an update changes. A `None` field is kept as it is. The client's type and ID never change,
/// and its secret changes only through a rotation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientPatch {
    /// A new display name.
    pub name: Option<String>,
    /// A new JSON array of redirect URIs.
    pub redirect_uris_json: Option<String>,
    /// A new JSON array of grant types.
    pub grant_types_json: Option<String>,
    /// A new JSON array of scopes.
    pub scopes_json: Option<String>,
    /// A new consent setting.
    pub skip_consent: Option<bool>,
    /// A new JSON array of post-logout redirect URIs. `None` keeps the stored list.
    pub post_logout_redirect_uris_json: Option<String>,
    /// A new ID token algorithm. `None` keeps the stored one.
    pub id_token_signed_response_alg: Option<String>,
}

/// What an authorization code redemption must match. A redemption that differs in any field spends
/// nothing. The client's registration is checked again under its row lock, so the redemption also
/// spends nothing once the client no longer allows `grant`, its secret, its redirect URI or the code's
/// scope.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CodeBinding<'a> {
    /// The client that presents the code.
    pub client_id: &'a str,
    /// The grant the request uses: `authorization_code`.
    pub grant: &'a str,
    /// The secret hash the client authenticated with: `None` for a public client. The redemption
    /// spends nothing if the client's current secret differs, such as after a rotation.
    pub secret_hash: Option<&'a str>,
    /// The redirect URI the request carries.
    pub redirect_uri: &'a str,
    /// The S256 challenge the request's verifier produces. It must equal the code's stored
    /// challenge exactly: `None` matches only a code issued without a challenge, and a challenge
    /// never matches such a code.
    pub challenge: Option<&'a str>,
}

impl fmt::Debug for CodeBinding<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeBinding")
            .field("client_id", &self.client_id)
            .field("grant", &self.grant)
            .field("secret_hash", &redacted_option(self.secret_hash))
            .field("redirect_uri", &self.redirect_uri)
            .field("challenge", &self.challenge)
            .finish()
    }
}

/// An enrollment link to store. Only its token's hash is kept, and the link stops being usable at
/// `expires_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewEnrollment {
    /// SHA-256 of the link's token.
    pub token_hash: SecretHash,
    /// When the link stops being usable.
    pub expires_at: OffsetDateTime,
}

/// The outcome of issuing an enrollment link to an existing user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentIssue {
    /// The link is stored, and every earlier unspent link for the user is revoked.
    Issued,
    /// No user with that ID exists in the tenant.
    NoSuchUser,
    /// The user already has a passkey. Enrollment never adds a second one: an enrolled user recovers
    /// through an administrator's reset link, and adds passkeys from the account page.
    AlreadyEnrolled,
    /// The user is disabled. Enabling the account comes first; a link is never issued to a disabled user.
    Disabled,
}

/// The credential a completed enrollment or reset stores: one passkey, or one password and TOTP pair. A
/// pair also needs its setup ceremony to be live at commit. A passkey's ceremony is spent by the caller.
#[derive(Debug, Clone, PartialEq)]
pub enum NewCredential {
    /// A registered passkey.
    Passkey(PasskeyRow),
    /// A password and TOTP pair, with its setup ceremony.
    Password(NewPasswordTotp),
}

impl NewCredential {
    /// The user the credential belongs to. The only user a link or reset may change.
    fn user_id(&self) -> &UserId {
        match self {
            Self::Passkey(passkey) => &passkey.user_id,
            Self::Password(pair) => &pair.user_id,
        }
    }
}

/// What completes an enrollment: the credential to store, and the audit event to append in the same
/// transaction. The credential's user is the only user the link may enroll.
#[derive(Debug, Clone, PartialEq)]
pub struct EnrollmentCompletion {
    /// The credential to store.
    pub credential: NewCredential,
    /// The audit event that records the enrollment.
    pub audit: AuditEvent,
}

/// The outcome of issuing a reset link to an existing user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetIssue {
    /// The link is stored, and every earlier unspent reset link for the user is revoked.
    Issued,
    /// No user with that ID exists in the tenant.
    NoSuchUser,
    /// The user has no passkey. Such a user enrolls through issue #12's link instead, so the two
    /// purposes never mix.
    NotEnrolled,
    /// The user is disabled, so no reset link is issued until the account is enabled again.
    Disabled,
}

/// What completes a reset: the credential that replaces the user's factors, and the audit event.
#[derive(Debug, Clone, PartialEq)]
pub struct ResetCompletion {
    /// The credential to store. Its user is the only user the link may recover.
    pub credential: NewCredential,
    /// The audit event that records the recovery.
    pub audit: AuditEvent,
}

/// What a completed reset changed, so callers can report and test it.
#[derive(Debug, Clone, PartialEq)]
pub struct ResetOutcome {
    /// The recovered user.
    pub user: UserRow,
    /// Passkeys deleted because the reset superseded them.
    pub superseded_passkeys: u64,
    /// Whether the reset deleted an existing password and TOTP pair.
    pub superseded_password: bool,
    /// Browser sessions newly and explicitly revoked (tombstoned). Sessions already revoked are not counted,
    /// and no row is removed.
    pub revoked_sessions: u64,
    /// Current refresh tokens revoked.
    pub revoked_refresh_tokens: u64,
    /// Unused authorization codes spent.
    pub revoked_auth_codes: u64,
}

/// The session a sensitive account change must rest on. The session must belong to `user`, be unexpired,
/// and have been created (signed in) no more than `max_age` before the change is committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecentSession<'a> {
    /// SHA-256 of the session ID from the cookie.
    pub id_hash: &'a SecretHash,
    /// The user the change is for.
    pub user: &'a UserId,
    /// How long after sign-in the session may still authorize the change.
    pub max_age: time::Duration,
}

/// The outcome of a passkey added from an account page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountChange {
    /// The credential is stored.
    Applied,
    /// The session is missing, expired, belongs to another user, or is not recent. Nothing was written.
    ReauthRequired,
    /// The setup ceremony is missing, expired, of another kind, or of another user, so nothing was written.
    CeremonyGone,
}

/// The outcome of a factor removed from an account page: a passkey, or the password and TOTP pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactorRemoval {
    /// The factor is deleted.
    Removed,
    /// The session is missing, expired, belongs to another user, or is not recent. Nothing was written.
    ReauthRequired,
    /// No factor of that kind with that ID belongs to the session's user.
    NotFound,
    /// It is the user's only usable factor. A user always keeps one, so nothing was written.
    LastFactor,
}

/// A browser session as its owner or an administrator lists it. It carries no hash and no cookie value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    /// The session's public identifier, the only handle the API and UI use.
    pub public_id: Uuid,
    /// When the session started.
    pub created_at: OffsetDateTime,
    /// When the browser session stops being valid by expiry. Separate from explicit revocation.
    pub expires_at: OffsetDateTime,
    /// Whether this is the session the request's cookie names.
    pub current: bool,
    /// Whether the session is unexpired. An expired session is listed only while it still has a
    /// live linked grant, and then reads as `active: false`.
    pub active: bool,
}

/// What ending one session also ended: the live grants linked to it, spent or revoked in the same
/// transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionEnd {
    /// Unused authorization codes spent.
    pub auth_codes: u64,
    /// Current refresh tokens revoked (not rotated).
    pub refresh_tokens: u64,
}

/// The outcome of revoking one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRevocation {
    /// The session was ended now, and its linked grants with it. An expired but unrevoked session
    /// counts here: expiry is not revocation.
    Revoked(SessionEnd),
    /// The session was already explicitly revoked. Nothing was written and no event was appended.
    AlreadyEnded,
    /// No session with that public ID belongs to the user in this tenant. Nothing was written.
    NotFound,
    /// The acting session is missing, revoked, expired, or belongs to another user, or the user is
    /// disabled. Generic on purpose: nothing was written.
    Refused,
}

/// What ending all of a user's sessions ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserSessionsEnd {
    /// Sessions explicitly revoked now, including the acting one when it was live.
    pub sessions: u64,
    /// Unused authorization codes spent, whether or not linked.
    pub auth_codes: u64,
    /// Current refresh tokens revoked, whether or not linked.
    pub refresh_tokens: u64,
}

/// Who acts on sessions. A signed-in user acts through the cookie whose hash they present. The store
/// checks that hash under the user's lock, so a cookie ended concurrently cannot act. An administrator
/// acts with an [`AdminAuthority`], checked under the lifecycle lock as other lifecycle mutations are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionActor<'a> {
    /// The owner, acting through the session whose ID hash is `current`.
    SelfSession {
        /// SHA-256 of the cookie's session ID.
        current: &'a SecretHash,
    },
    /// An enabled administrator at their current access generation.
    Admin(&'a AdminAuthority),
}

/// The administrator a lifecycle or group mutation acts for. The store checks it under its own lock
/// before it writes anything: the administrator must still be an enabled member of the administrators
/// group, and must still hold `access_generation`. A disable bumps the generation, so authority granted
/// before a disable is refused after a re-enable. The audit event of the mutation must name the same
/// administrator.
#[derive(Clone, PartialEq, Eq)]
pub struct AdminAuthority {
    /// The acting administrator's user ID.
    pub admin: UserId,
    /// The administrator's access generation when the request was authorized.
    pub access_generation: i64,
    /// The public ID of the session the administrator's token was minted in (`sid`), if any. The store
    /// refuses the authority once that session is explicitly revoked.
    pub session: Option<Uuid>,
    /// The access token the administrator acted with, when its JTI or grant may be revoked precisely. The
    /// store refuses the authority once either is revoked for this administrator, client and tenant. `None`
    /// for a token that carries no such identifiers, which keeps the generation-only rule.
    pub access: Option<AccessIdentity>,
}

/// Redacted: the session ID is a credential-linked identifier, so only whether one is present is shown.
impl std::fmt::Debug for AdminAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminAuthority")
            .field("admin", &self.admin)
            .field("access_generation", &self.access_generation)
            .field("session", &self.session.map(|_| "<redacted>"))
            .field("access", &self.access)
            .finish()
    }
}

/// An audit event written in the same transaction as the change it records.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEvent {
    /// The principal the event concerns, if any.
    pub actor: Option<UserId>,
    /// The event name, such as `token.issued`.
    pub action: String,
    /// The event's details.
    pub detail: serde_json::Value,
}

/// The audit event of an account password set, with its `replaced` flag set to `replaced`. The store calls
/// this under its write lock, after it has deleted the user's pair, so the flag records what the store did
/// and never the flag a caller supplied.
#[must_use]
pub(crate) fn password_set_audit(audit: &AuditEvent, replaced: bool) -> AuditEvent {
    let mut detail = audit.detail.clone();
    if let Some(object) = detail.as_object_mut() {
        object.insert("replaced".to_owned(), serde_json::Value::Bool(replaced));
    }
    AuditEvent {
        actor: audit.actor.clone(),
        action: audit.action.clone(),
        detail,
    }
}

/// The `token.issued` audit event for a token issue to `client_id` for `user_id`. The single constructor for
/// that event: the authorization-code path and the device-grant poll both call it, so the two cannot drift.
#[must_use]
pub fn issued_audit_event(user_id: &UserId, client_id: &str) -> AuditEvent {
    AuditEvent {
        actor: Some(user_id.clone()),
        action: "token.issued".to_owned(),
        detail: serde_json::json!({ "client_id": client_id }),
    }
}

/// The largest page [`Store::list_audit_page`] returns.
pub const AUDIT_PAGE_MAX: u32 = 200;
/// The page size a read uses when the caller names none.
pub const AUDIT_PAGE_DEFAULT: u32 = 50;
/// The longest action name a filter may name, in bytes.
pub const AUDIT_ACTION_MAX_BYTES: usize = 64;

/// Why an audit read was refused before it reached the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AuditQueryError {
    /// The page size is outside 1 to 200.
    #[error("the page size must be from 1 to 200")]
    Limit,
    /// A time has finer than microsecond precision, which the stored times cannot hold.
    #[error("audit times have microsecond precision")]
    Precision,
    /// `from` is after `to`.
    #[error("from must not be after to")]
    Range,
    /// The action filter is empty or longer than 64 bytes.
    #[error("the action filter must be from 1 to 64 bytes")]
    Action,
    /// A time's UTC form is outside the years 0000 to 9999, the range the stored times cover.
    #[error("audit times must fall in the UTC years 0000 to 9999")]
    Year,
}

/// A page size, from 1 to [`AUDIT_PAGE_MAX`]. Only [`AuditLimit::new`] builds one, so no read can ask
/// for an unbounded or empty page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditLimit(u32);

impl AuditLimit {
    /// Accepts a page size from 1 to [`AUDIT_PAGE_MAX`].
    ///
    /// # Errors
    ///
    /// [`AuditQueryError::Limit`] when `rows` is 0 or above [`AUDIT_PAGE_MAX`].
    pub fn new(rows: u32) -> Result<Self, AuditQueryError> {
        if (1..=AUDIT_PAGE_MAX).contains(&rows) {
            Ok(Self(rows))
        } else {
            Err(AuditQueryError::Limit)
        }
    }

    /// The page size.
    #[must_use]
    pub fn get(self) -> u32 {
        self.0
    }
}

impl Default for AuditLimit {
    fn default() -> Self {
        Self(AUDIT_PAGE_DEFAULT)
    }
}

/// A position in the chronological order: the `(at, id)` of the last event a page returned. The position is the
/// pair, not the time alone: an event at the same time with a larger ID comes after it, and one with a smaller
/// ID does not. It names no tenant; the read that uses it is always scoped to the tenant it is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCursor {
    at: OffsetDateTime,
    id: Uuid,
}

impl AuditCursor {
    /// A position at `at` and `id`. The time is kept in UTC and must have whole microseconds.
    ///
    /// # Errors
    ///
    /// [`AuditQueryError::Precision`] when `at` has finer than microsecond precision.
    pub fn new(at: OffsetDateTime, id: Uuid) -> Result<Self, AuditQueryError> {
        Ok(Self {
            at: whole_micros(at)?,
            id,
        })
    }

    /// The position of a stored event.
    pub(super) fn of(row: &AuditRow) -> Self {
        Self {
            at: row.at,
            id: row.id,
        }
    }

    /// The time of the position, in UTC.
    #[must_use]
    pub fn at(&self) -> OffsetDateTime {
        self.at
    }

    /// The event ID of the position.
    #[must_use]
    pub fn id(&self) -> Uuid {
        self.id
    }
}

/// The filters an audit read applies. Every filter that is set must match (AND).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFilter {
    /// Earliest time, inclusive.
    pub from: Option<OffsetDateTime>,
    /// Latest time, exclusive.
    pub to: Option<OffsetDateTime>,
    /// Exact action name, such as `user.signin`.
    pub action: Option<String>,
    /// Only events whose actor is this user ID. Events with no actor never match.
    pub actor: Option<UserId>,
}

/// A validated audit read: the filters, the cursor, and the page size. Its fields are private, so a
/// caller cannot skip the checks [`AuditQuery::new`] makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditQuery {
    filter: AuditFilter,
    after: Option<AuditCursor>,
    limit: AuditLimit,
}

impl AuditQuery {
    /// Validates the filters: times must have whole microseconds, `from` must not be after `to`, and the
    /// action must be 1 to 64 bytes. Times are kept in UTC.
    ///
    /// # Errors
    ///
    /// [`AuditQueryError::Precision`] for a time with finer than microsecond precision,
    /// [`AuditQueryError::Range`] when `from` is after `to`, and [`AuditQueryError::Action`] for an
    /// action that is empty or longer than 64 bytes.
    pub fn new(
        filter: AuditFilter,
        after: Option<AuditCursor>,
        limit: AuditLimit,
    ) -> Result<Self, AuditQueryError> {
        let from = filter.from.map(whole_micros).transpose()?;
        let to = filter.to.map(whole_micros).transpose()?;
        if let (Some(from), Some(to)) = (from, to)
            && from > to
        {
            return Err(AuditQueryError::Range);
        }
        if let Some(action) = &filter.action
            && (action.is_empty() || action.len() > AUDIT_ACTION_MAX_BYTES)
        {
            return Err(AuditQueryError::Action);
        }
        Ok(Self {
            filter: AuditFilter {
                from,
                to,
                action: filter.action,
                actor: filter.actor,
            },
            after,
            limit,
        })
    }

    /// The filters.
    #[must_use]
    pub fn filter(&self) -> &AuditFilter {
        &self.filter
    }

    /// The position the page starts after, if any.
    #[must_use]
    pub fn after(&self) -> Option<&AuditCursor> {
        self.after.as_ref()
    }

    /// The lower time bound a read applies as its own predicate. A cursor at or after `from` already implies
    /// `at >= from` through the `(at, id)` position, so the bound is left out and the index seeks past the
    /// cursor. The results are the same either way.
    pub(super) fn lower_bound(&self) -> Option<OffsetDateTime> {
        match (self.filter.from, self.after.as_ref()) {
            (Some(from), Some(after)) if after.at >= from => None,
            (from, _) => from,
        }
    }

    /// The page size.
    #[must_use]
    pub fn limit(&self) -> AuditLimit {
        self.limit
    }
}

/// One page of audit events. `next` is set only when another matching event exists after the last one
/// returned, so a read never reports an empty page of more results.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditPage {
    /// The events, oldest first.
    pub events: Vec<AuditRow>,
    /// The position to continue from, if more events match.
    pub next: Option<AuditCursor>,
}

/// Converts `at` to UTC. Refuses a UTC form outside the years 0000 to 9999, which the stored times and their
/// text form cover, and finer precision than a microsecond. The conversion is checked, so an extreme offset
/// is refused rather than panicking.
fn whole_micros(at: OffsetDateTime) -> Result<OffsetDateTime, AuditQueryError> {
    let utc = at
        .checked_to_offset(time::UtcOffset::UTC)
        .filter(|utc| (0..=9999).contains(&utc.year()))
        .ok_or(AuditQueryError::Year)?;
    if utc.nanosecond().is_multiple_of(1_000) {
        Ok(utc)
    } else {
        Err(AuditQueryError::Precision)
    }
}

/// Builds a page from rows fetched with `limit + 1`. A row beyond the limit proves another event exists:
/// it is dropped, and the cursor is the last row kept.
pub(super) fn audit_page_from(mut rows: Vec<AuditRow>, limit: AuditLimit) -> AuditPage {
    let limit = limit.get() as usize;
    if rows.len() <= limit {
        return AuditPage {
            events: rows,
            next: None,
        };
    }
    rows.truncate(limit);
    let next = rows.last().map(AuditCursor::of);
    AuditPage { events: rows, next }
}

/// A stored audit event, as [`Store::list_audit`] returns it.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditRow {
    /// Event identifier.
    pub id: Uuid,
    /// Tenant the event belongs to.
    pub tenant_id: TenantId,
    /// When the event was recorded, in UTC.
    pub at: OffsetDateTime,
    /// The principal the event concerns, if any.
    pub actor: Option<UserId>,
    /// The event name, such as `user.create`.
    pub action: String,
    /// The event's details.
    pub detail: serde_json::Value,
}

/// Everything first-run setup writes, applied as one unit by [`Store::complete_bootstrap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapCompletion {
    /// The issuer the completing process verified the passkey against. Setup commits only while
    /// the tenant still stores exactly this issuer.
    pub expected_issuer: String,
    /// Login name for the administrator, unique within the tenant.
    pub username: String,
    /// Human-readable name, if one was given.
    pub display_name: Option<String>,
    /// The passkey the administrator registered. Its `user_id` is the administrator's ID, which is
    /// also the WebAuthn user handle the passkey was registered with.
    pub passkey: PasskeyRow,
    /// Group that grants administrative access, such as `hatid-admins`.
    pub admin_group: String,
    /// Audit action to record, such as `admin.bootstrap`.
    pub audit_action: String,
    /// Audit detail for the event.
    pub audit_detail: serde_json::Value,
}

/// The current UTC time at microsecond precision, the finest either backend stores. Rows the
/// store creates therefore read back exactly as they were written.
/// Whether `successor` continues the refresh token `origin` that it replaces: the same tenant,
/// client, user, family, scope and auth time, not revoked, and unexpired at `at`. A rotation whose successor
/// does not continue the token is refused, so the successor can never grant anything the old token
/// did not.
pub(super) fn continues(
    origin: &RefreshTokenRow,
    successor: &RefreshTokenRow,
    at: OffsetDateTime,
) -> bool {
    successor.tenant_id == origin.tenant_id
        && successor.client_id == origin.client_id
        && successor.user_id == origin.user_id
        && successor.family_id == origin.family_id
        && successor.scope == origin.scope
        && successor.auth_time == origin.auth_time
        && successor.revoked_at.is_none()
        && successor.expires_at > at
}

/// Whether `successor` continues the authorization code `origin` that redeems to it: the same
/// tenant, client, user, scope and auth time, not revoked, and unexpired at `at`. A redemption whose
/// successor does not continue the code is refused, so the successor can grant nothing the code did
/// not.
pub(super) fn continues_code(
    origin: &AuthCodeRow,
    successor: &RefreshTokenRow,
    at: OffsetDateTime,
) -> bool {
    successor.tenant_id == origin.tenant_id
        && successor.client_id == origin.client_id
        && successor.user_id == origin.user_id
        && successor.scope == origin.scope
        && successor.auth_time == origin.auth_time
        && successor.revoked_at.is_none()
        && successor.expires_at > at
}

/// The row a new user is stored as, with `id` as both the user and principal ID.
pub(super) fn new_user_row(tenant: &TenantId, id: UserId, user: NewUser) -> UserRow {
    UserRow {
        id,
        tenant_id: tenant.clone(),
        username: user.username,
        email: user.email,
        email_verified: user.email_verified,
        display_name: user.display_name,
        created_at: now(),
        enabled: true,
        access_generation: 0,
    }
}

pub(super) fn now() -> OffsetDateTime {
    let current = OffsetDateTime::now_utc();
    current
        .replace_nanosecond(current.microsecond() * 1_000)
        .expect("a whole microsecond is a valid nanosecond")
}

#[cfg(test)]
thread_local! {
    /// An expiry boundary a device-grant test pinned for its own thread. The pin lives and dies with the
    /// calling test's thread, so concurrent tests never see one another's boundary.
    static PINNED_DEVICE_JUDGMENT: std::cell::Cell<Option<OffsetDateTime>> =
        const { std::cell::Cell::new(None) };
}

/// The instant the post-await device-grant expiry judgment compares against. Production never pins, so this
/// is always a fresh clock reading taken after the awaited database work and the PostgreSQL commit. A test may
/// pin the judgment on its own thread to make the exact boundary deterministic, with no wait on the wall clock.
pub(super) fn device_judgment_at() -> OffsetDateTime {
    #[cfg(test)]
    {
        if let Some(at) = PINNED_DEVICE_JUDGMENT.get() {
            return at;
        }
    }
    now()
}

/// Pins (or clears, with `None`) the post-await device-grant expiry judgment for the calling test thread. The
/// database queries keep their own fresh bound, so a pinned boundary exercises exactly the re-check that follows
/// every awaited read. Tests always clear the pin; a panicked test leaves nothing behind, because the pin dies
/// with its thread.
#[cfg(test)]
pub(crate) fn pin_device_judgment(at: Option<OffsetDateTime>) {
    PINNED_DEVICE_JUDGMENT.set(at);
}

/// Whether a database error is a unique-constraint violation.
pub(super) fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
}

/// Maps a unique-constraint violation to [`StoreError::Conflict`] and passes other errors on.
pub(super) fn unique_violation(err: sqlx::Error, message: &str) -> StoreError {
    if err
        .as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
    {
        StoreError::Conflict(message.to_owned())
    } else {
        StoreError::Db(err)
    }
}

#[cfg(test)]
mod tests {
    use super::{connect, hash_secret};

    #[test]
    fn service_scope_fixture_and_resource_shape() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../hatid/tests/fixtures/api-audiences-v1.json"
        ))
        .expect("fixture");
        for case in fixture["scope_registration"].as_array().expect("cases") {
            let scopes: Vec<String> =
                serde_json::from_value(case["scopes"].clone()).expect("scopes");
            assert_eq!(
                super::valid_service_scopes(&scopes),
                case["valid"].as_bool().expect("valid")
            );
        }
        let mut row = super::ClientRow {
            id_token_signed_response_alg: "ES256".to_owned(),
            target_client_id: None,
            id: String::new(),
            name: String::new(),
            client_type: "confidential".into(),
            secret_hash: None,
            redirect_uris_json: "[]".into(),
            grant_types_json: "[]".into(),
            scopes_json: "[]".into(),
            skip_consent: false,
            post_logout_redirect_uris_json: "[]".into(),
        };
        assert!(row.is_resource_only());
        row.scopes_json = "[null]".into();
        assert!(!row.is_resource_only());
        row.scopes_json = "[]".into();
        row.target_client_id = Some("synthetic".into());
        assert!(!row.is_resource_only());
        row.target_client_id = None;
        row.client_type = "public".into();
        assert!(!row.is_resource_only());
    }

    #[test]
    fn hash_secret_is_sha256_lowercase_hex() {
        assert_eq!(
            hash_secret("abc").as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[tokio::test]
    async fn connect_opens_sqlite_file_and_migrates() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
        let store = connect(&url).await.expect("connect to a new SQLite file");
        assert!(
            store
                .default_tenant()
                .await
                .expect("query a migrated schema")
                .is_none()
        );
    }

    #[tokio::test]
    async fn connect_rejects_unknown_scheme_without_echoing_url() {
        let Err(err) = connect(concat!(
            "mysql://hatid:",
            "fixture-value",
            "@db.example/hatid"
        ))
        .await
        else {
            panic!("an unknown scheme must be rejected");
        };
        assert!(!err.to_string().contains("fixture-value"));
        assert!(!format!("{err:?}").contains("fixture-value"));
    }
}
