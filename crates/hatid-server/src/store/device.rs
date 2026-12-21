//! Device authorization grant store contract (issue #22, RFC 8628): types, constants and the pure helpers both
//! backends share (user-code normalisation and hashing, approval check, successor binding, client check).

use std::fmt::{self, Write as _};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

use super::{ClientCheck, RefreshTokenRow, SecretHash, StoreError};
use hatid::{TenantId, UserId};

/// The grant type string a device client sends at `/token`.
pub const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// How long a device code stays valid. Inside the 5–10 minute bound of the brief.
pub const DEVICE_CODE_TTL: Duration = Duration::seconds(600);
/// The polling interval the server returns and the initial `next_poll_at` gap (controller C1).
pub const DEVICE_INTERVAL_SECS: u32 = 10;
/// The largest interval `slow_down` may raise the polling interval to.
pub const DEVICE_MAX_INTERVAL_SECS: u32 = 120;
/// How much each `slow_down` adds to the interval (RFC 8628 §3.5).
pub const DEVICE_INTERVAL_STEP_SECS: u32 = 5;
/// How long a finished or expired row is kept before purge, so polls still get the RFC error.
pub const DEVICE_RETENTION: Duration = Duration::hours(1);
/// Conflict text when a generated user code is already stored. The caller draws another code.
pub const USER_CODE_COLLISION: &str = "the user code is already in use; draw another";
/// Conflict text when a poll's successor does not match its approval, or is missing or extra for the granted
/// scope. A caller contract error, not an RFC answer: nothing is written.
pub const DEVICE_SUCCESSOR_MISMATCH: &str =
    "the successor does not match the approved device grant";
/// Conflict text when a poll presents a proof that does not equal the approval snapshot. A caller contract error
/// (the proof came from a different grant or an earlier state): nothing is written, and the grant stays approved.
pub const DEVICE_PROOF_MISMATCH: &str =
    "the presented proof does not match the approved device grant";

/// Conflict text for the legacy user-code decision named with [`DeviceDecision::ApproveWithoutAdmin`]. That variant
/// is only meaningful when the browser showed the displayed scope, so it needs the confirmation ceremony, which binds
/// the grant, client, user, session and display. Nothing is written.
pub const DEVICE_CONFIRMATION_REQUIRED: &str =
    "an approval without hatid:admin needs its confirmation ceremony";

/// SHA-256 of the device code under the device-code domain. The raw code is never stored.
#[must_use]
pub fn device_code_hash(code: &str) -> SecretHash {
    SecretHash::of(&format!("hatid:device-code:v1:{code}"))
}

/// The user-code alphabet: Crockford base 32, `0-9A-Z` without `I L O U`.
const USER_CODE_ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// The length of a user code, before the display hyphen.
const USER_CODE_LEN: usize = 8;

/// Canonical form of a typed user code: ASCII upper-case, hyphens and spaces removed, `I` and `L` read
/// as `1`, `O` as `0`. `None` for any other character, and for a length other than 8.
#[must_use]
pub fn normalise_user_code(code: &str) -> Option<String> {
    let mut canonical = String::with_capacity(USER_CODE_LEN);
    for byte in code.bytes() {
        match byte {
            b'-' | b' ' => {}
            b'I' | b'i' | b'L' | b'l' => canonical.push('1'),
            b'O' | b'o' => canonical.push('0'),
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' => {
                canonical.push(char::from(byte.to_ascii_uppercase()));
            }
            _ => return None,
        }
    }
    let valid = canonical.len() == USER_CODE_LEN
        && canonical
            .bytes()
            .all(|byte| USER_CODE_ALPHABET.contains(&byte));
    valid.then_some(canonical)
}

/// Keyed HMAC-SHA-256 of a canonical user code (policy A1). `key` is the subkey derived from the master
/// key by the HTTP layer. `None` when the code is not already canonical.
#[must_use]
pub fn user_code_hash(key: &[u8], canonical_code: &str) -> Option<SecretHash> {
    if normalise_user_code(canonical_code).as_deref() != Some(canonical_code) {
        return None;
    }
    let mut mac = HmacSha256::new_from_slice(key).ok()?;
    mac.update(canonical_code.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(hex, "{byte:02x}").ok()?;
    }
    SecretHash::from_hex(&hex).ok()
}

/// The requested scope in canonical form: whitespace-separated, first occurrence kept, no repeats. Approval
/// compares the recomputed grant with this exact string (reviewer R2).
pub(super) fn canonical_scope(requested: &str) -> String {
    let mut items: Vec<&str> = Vec::new();
    for item in requested.split_whitespace() {
        if !items.contains(&item) {
            items.push(item);
        }
    }
    items.join(" ")
}

/// A new device grant. Neither `created_at` nor `expires_at` is passed: the store reads its own clock under
/// the client's lock and sets `expires_at = now + DEVICE_CODE_TTL` (policy A2 and reviewer R1).
pub struct NewDeviceGrant<'a> {
    /// Hash of the device code, from [`device_code_hash`].
    pub device_code_hash: SecretHash,
    /// Keyed hash of the canonical user code, from [`user_code_hash`].
    pub user_code_hash: SecretHash,
    /// The client that asked. Checked under its row lock with grant [`DEVICE_CODE_GRANT`].
    pub client: ClientCheck<'a>,
    /// Scope the client asked for, already intersected with the client's scopes.
    pub requested_scope: String,
}

impl fmt::Debug for NewDeviceGrant<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewDeviceGrant")
            .field("device_code_hash", &"<redacted>")
            .field("user_code_hash", &"<redacted>")
            .field("client", &self.client)
            .field("requested_scope", &self.requested_scope)
            .finish()
    }
}

/// The internal, redacted identity of a pending grant: the hash of its device code. The confirmation ceremony binds
/// to it, so a decision can only ever reach the grant the page was shown. It is never rendered, logged or put in an
/// error; its `Debug` shows presence only.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceGrantIdentity {
    device_code_hash: SecretHash,
}

impl DeviceGrantIdentity {
    /// Validated factory for the crate's web layer: rebuilds the identity from the 64-character hex device-code hash
    /// stored in a one-use ceremony row. Refuses any other text. It carries no authority by itself: every decision
    /// still requires the live session named by the ceremony, checked under the lock.
    pub(crate) fn from_ceremony_hex(device_code_hash_hex: &str) -> Result<Self, StoreError> {
        Ok(Self {
            device_code_hash: SecretHash::from_hex(device_code_hash_hex)?,
        })
    }

    /// The device-code hash the ceremony is bound to. Internal use only.
    #[must_use]
    pub(crate) fn device_code_hash(&self) -> &SecretHash {
        &self.device_code_hash
    }
}

impl fmt::Debug for DeviceGrantIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceGrantIdentity([redacted])")
    }
}

/// What the human confirmation page may show for a live pending grant. Nothing else is shown; the `identity` is
/// carried only so a confirmation ceremony can bind to this exact grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceGrantView {
    /// Client identifier.
    pub client_id: String,
    /// Client display name, to be escaped by the page.
    pub client_name: String,
    /// Scope the client asked for.
    pub requested_scope: String,
    /// When the grant stops being valid.
    pub expires_at: OffsetDateTime,
    /// The redacted internal identity of this grant. Internal use only.
    pub identity: DeviceGrantIdentity,
}

/// The human's decision on a pending grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceDecision {
    /// Allow the client with exactly the requested scope. Refused unless the approvable scope equals the request.
    Approve,
    /// Allow the client with the requested scope minus `hatid:admin`. Only for a non-member whose request names
    /// `hatid:admin`, and only through the confirmation ceremony that displayed that variant. Nothing else is omitted.
    ApproveWithoutAdmin,
    /// Deny the client. Issues nothing.
    Deny,
}

/// Which approval a confirmation page displayed. A ceremony approves only the variant it showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalVariant {
    /// The full requested scope.
    Strict,
    /// The requested scope without `hatid:admin`, shown to a non-member.
    WithoutAdmin,
}

/// What a decision does: deny, or approve a particular displayed variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Choice {
    /// Deny.
    Deny,
    /// Approve the given variant.
    Approve(ApprovalVariant),
}

/// The choice a decision makes. Pure and shared by both backends.
pub(super) fn choice_of(decision: DeviceDecision) -> Choice {
    match decision {
        DeviceDecision::Approve => Choice::Approve(ApprovalVariant::Strict),
        DeviceDecision::ApproveWithoutAdmin => Choice::Approve(ApprovalVariant::WithoutAdmin),
        DeviceDecision::Deny => Choice::Deny,
    }
}

/// The scope a displayed variant names, or `None` when the variant is not offered for this request. `WithoutAdmin`
/// is offered only when the request names `hatid:admin` and something else remains. Pure and shared by both backends.
pub(super) fn displayed_scope(requested: &str, variant: ApprovalVariant) -> Option<String> {
    match variant {
        ApprovalVariant::Strict => Some(requested.to_owned()),
        ApprovalVariant::WithoutAdmin => {
            if !requested
                .split_whitespace()
                .any(|scope| scope == hatid::ADMIN_SCOPE)
            {
                return None;
            }
            let rest: Vec<&str> = requested
                .split_whitespace()
                .filter(|scope| *scope != hatid::ADMIN_SCOPE)
                .collect();
            (!rest.is_empty()).then(|| rest.join(" "))
        }
    }
}

/// A one-use confirmation ceremony's bound facts, supplied by the browser layer from the grant view and the signed-in
/// session. Every field must still match the grant and the session under the lock, or the decision is refused. The
/// tenant is the `confirm_device_grant` argument. Its `Debug` redacts the session and identity.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceConfirmation {
    /// The grant the page showed, from [`DeviceGrantView::identity`].
    pub identity: DeviceGrantIdentity,
    /// The client the grant belongs to.
    pub client_id: String,
    /// The user the page was shown to, which must own the session.
    pub user_id: UserId,
    /// Hash of the session the page was shown to.
    pub session: SecretHash,
    /// The session's public ID (`sid`), which must still be the session's.
    pub session_public_id: Uuid,
    /// The session's authentication time, which must still be the session's.
    pub auth_time: OffsetDateTime,
    /// The user's access generation the page showed.
    pub generation: i64,
    /// The approval the page displayed. Only this variant may be approved.
    pub displayed: ApprovalVariant,
    /// When the ceremony stops being valid. It must not be later than the grant's expiry.
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for DeviceConfirmation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceConfirmation")
            .field("identity", &self.identity)
            .field("client_id", &self.client_id)
            .field("user_id", &self.user_id)
            .field("session", &"<redacted>")
            .field("session_public_id", &"<redacted>")
            .field("auth_time", &self.auth_time)
            .field("generation", &self.generation)
            .field("displayed", &self.displayed)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// What a decision must find and match. The legacy typed decision finds its row by user code, and its session decides.
/// The confirmation ceremony finds its row by device-code hash and must match the ceremony's client, user, session,
/// generation and display. Both backends run one transaction path for both.
#[derive(Clone, Copy)]
pub(super) enum DecisionBinding<'a> {
    /// The legacy typed decision.
    UserCode(&'a SecretHash),
    /// The confirmation ceremony.
    Ceremony(&'a DeviceConfirmation),
}

/// The refusal that the grant's lifetime and the ceremony's binding give before any session or state check, or `None`
/// when both still hold. A ceremony for another client, or one that outlives its grant, is `Unknown`: it does not
/// name this grant. An expired row or ceremony is `Expired`. Pure, shared by both backends.
pub(super) fn lifetime_refusal(
    binding: DecisionBinding<'_>,
    row_client: &str,
    row_expires_at: OffsetDateTime,
    at: OffsetDateTime,
) -> Option<DeviceDecisionOutcome> {
    if let DecisionBinding::Ceremony(ceremony) = binding {
        if ceremony.client_id != row_client || ceremony.expires_at > row_expires_at {
            return Some(DeviceDecisionOutcome::Unknown);
        }
        if ceremony.expires_at <= at {
            return Some(DeviceDecisionOutcome::Expired);
        }
    }
    (row_expires_at <= at).then_some(DeviceDecisionOutcome::Expired)
}

/// Whether the ceremony's owner, public ID and authentication time are the session's, as read under the lock. A
/// ceremony that names another user, or a session that was replaced, does not match. Pure.
pub(super) fn ceremony_session_matches(
    ceremony: &DeviceConfirmation,
    owner: &str,
    public_id: Uuid,
    auth_time: OffsetDateTime,
) -> bool {
    owner == ceremony.user_id.0.to_string()
        && public_id == ceremony.session_public_id
        && auth_time == ceremony.auth_time
}

/// Whether the request's current session is the session the ceremony was bound to. Another live session of the same
/// user is not enough: the decision must come from the exact session the page was shown to. Pure.
pub(super) fn ceremony_session_is_bound(
    ceremony: &DeviceConfirmation,
    current: &SecretHash,
) -> bool {
    ceremony.session == *current
}

/// Whether a choice is one the ceremony displayed. A denial is always allowed; an approval must be the displayed
/// variant. Pure.
pub(super) fn ceremony_choice_matches(ceremony: &DeviceConfirmation, choice: Choice) -> bool {
    match choice {
        Choice::Deny => true,
        Choice::Approve(variant) => variant == ceremony.displayed,
    }
}

/// Whether an approval may be recorded: the variant is offered for the request, the recomputed grant equals the
/// displayed scope exactly and is not empty, and every requested scope is still registered for the client (including
/// `hatid:admin`). Pure. The caller recomputes `granted` under the user and client locks.
pub(super) fn approval_matches(
    requested: &str,
    variant: ApprovalVariant,
    registered: impl Fn(&str) -> bool,
    granted: &str,
) -> bool {
    let Some(displayed) = displayed_scope(requested, variant) else {
        return false;
    };
    !granted.is_empty() && granted == displayed && requested.split_whitespace().all(registered)
}

/// The outcome of [`super::Store::decide_device_grant`]. Every refusal leaves the row unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceDecisionOutcome {
    /// Approved. `granted_scope` is the exact snapshot the poll will issue.
    Approved {
        /// The approved scope, space separated.
        granted_scope: String,
    },
    /// Denied.
    Denied,
    /// Already approved, denied or consumed. Nothing changed.
    NotPending,
    /// No such live code in this tenant.
    Unknown,
    /// Past its expiry.
    Expired,
    /// The session or user is not valid for this decision.
    SessionChanged,
    /// The client no longer admits the device grant or its credential (approve only).
    ClientChanged,
    /// The approvable scope is empty, or the client no longer admits it.
    ScopeChanged,
}

/// A successful issue, for the HTTP layer to mint tokens from. Keeps the session identifier private.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceIssue {
    /// The approving user.
    pub user_id: UserId,
    /// The public ID of the session that approved, used for the `sid` claim.
    pub session_public_id: Uuid,
    /// When the user authenticated at approval.
    pub auth_time: OffsetDateTime,
    /// The exact approved scope.
    pub scope: String,
    /// The user's access generation at approval, which the access token carries.
    pub generation: i64,
}

impl fmt::Debug for DeviceIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIssue")
            .field("user_id", &self.user_id)
            .field("session_public_id", &"<redacted>")
            .field("auth_time", &self.auth_time)
            .field("scope", &self.scope)
            .field("generation", &self.generation)
            .finish()
    }
}

/// The outcome of one poll. Maps to RFC 8628 §3.5 and §5.2 error names in the HTTP layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DevicePoll {
    /// Keep polling at `interval_secs`.
    Pending {
        /// The interval the client must wait.
        interval_secs: u32,
    },
    /// Too fast. The interval grew by [`DEVICE_INTERVAL_STEP_SECS`], capped at the maximum.
    SlowDown {
        /// The new interval.
        interval_secs: u32,
    },
    /// The human denied the grant, or the approval is no longer valid. Stop.
    AccessDenied,
    /// The code expired. Stop.
    ExpiredToken,
    /// Unknown, consumed, or another client's code. Stop.
    InvalidGrant,
    /// The approved scope no longer matches the client or the user's membership. Nothing issued.
    InvalidScope,
    /// The client's credential or grant changed under the lock. Nothing issued.
    ClientRefused,
    /// The grant is approved, but the poll presented no proof from a peek, whatever its scope (reviewer §17). Nothing
    /// is written and the grant stays approved, so the caller can peek, build its tokens and successor, and poll again
    /// with the proof.
    Retry,
    /// Issued. The row is consumed and the successor refresh row (if any) is stored in the same transaction.
    Issued(DeviceIssue),
}

/// Outcome of the live check on an approval, read under the write lock.
pub(super) enum Approval {
    /// Session, user and generation still match the approval, and the client still admits the exact scope.
    Live,
    /// The session, user or generation no longer matches (`AccessDenied`).
    Refused,
    /// The client scopes or admin membership no longer produce exactly the approved scope (`InvalidScope`).
    ScopeChanged,
}

/// The client check a device grant is made with. The grant checked is always [`DEVICE_CODE_GRANT`], whatever the
/// caller passed as its grant.
pub(super) fn device_check(client: ClientCheck<'_>) -> ClientCheck<'_> {
    ClientCheck {
        client_id: client.client_id,
        grant: DEVICE_CODE_GRANT,
        secret_hash: client.secret_hash,
    }
}

/// Whether a successor continues the approved device grant: same tenant, client, user, scope and start time, not
/// revoked, and unexpired at `at`.
pub(super) fn successor_binds(
    token: &RefreshTokenRow,
    tenant: &TenantId,
    client_id: &str,
    owner: &str,
    granted: &str,
    auth_time: OffsetDateTime,
    at: OffsetDateTime,
) -> bool {
    token.tenant_id == *tenant
        && token.client_id == client_id
        && token.user_id.0.to_string() == owner
        && token.scope == granted
        && token.auth_time == auth_time
        && token.revoked_at.is_none()
        && token.expires_at > at
}
