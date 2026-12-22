//! Request and response types for the admin API.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::ids::{ClientId, GroupId, SessionId, UserId};

/// Whether the fractional seconds of an RFC 3339 time have no nonzero digit past the sixth. `time` keeps only
/// nanoseconds and drops the rest without an error, so this must be checked on the text before parsing. Trailing
/// zeros past the sixth digit name the same microsecond and are accepted. A time with no fraction is accepted.
#[must_use]
pub fn fraction_is_whole_microseconds(text: &str) -> bool {
    let Some((_, fraction)) = text.split_once('.') else {
        return true;
    };
    fraction
        .bytes()
        .take_while(u8::is_ascii_digit)
        .skip(6)
        .all(|digit| digit == b'0')
}

#[cfg(test)]
mod fraction_tests {
    use super::fraction_is_whole_microseconds;

    #[test]
    fn only_nonzero_digits_past_the_sixth_are_refused() {
        assert!(fraction_is_whole_microseconds("2026-01-01T00:00:00Z"));
        assert!(fraction_is_whole_microseconds(
            "2026-01-01T00:00:00.123456Z"
        ));
        assert!(fraction_is_whole_microseconds(
            "2026-01-01T00:00:00.1234560000Z"
        ));
        assert!(fraction_is_whole_microseconds(
            "2026-01-01T00:00:00.123456000+01:00"
        ));
        assert!(!fraction_is_whole_microseconds(
            "2026-01-01T00:00:00.1234560001Z"
        ));
        assert!(!fraction_is_whole_microseconds(
            "2026-01-01T00:00:00.1234567Z"
        ));
        assert!(!fraction_is_whole_microseconds(
            "2026-01-01T00:00:00.123456789012Z"
        ));
    }
}

/// Request body for creating a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
}

/// A user account as the admin API reports it.
///
/// `enabled` and `email_verified` default when an older server omits them: every account before the
/// lifecycle was enabled, and an address without a verification flag is unverified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub username: String,
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub is_admin: bool,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Whether the user must enroll a passkey again. It is sent as a boolean; a reply from a server that predates
    /// this field has none, and it reads as [`PasskeyEnrollment::Unmarked`].
    #[serde(default)]
    pub needs_passkey_enrollment: PasskeyEnrollment,
}

/// Whether a user lost passkeys to an issuer change and has none since. On the wire it is the boolean
/// `needs_passkey_enrollment`: `true` is `Required` and `false` is `Unmarked`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "bool", into = "bool")]
pub enum PasskeyEnrollment {
    /// The user lost passkeys to an issuer change and has none since, so must enroll a new one.
    Required,
    /// No passkey re-enrollment is pending for the user.
    #[default]
    Unmarked,
}

impl From<bool> for PasskeyEnrollment {
    fn from(required: bool) -> Self {
        if required {
            Self::Required
        } else {
            Self::Unmarked
        }
    }
}

impl From<PasskeyEnrollment> for bool {
    fn from(status: PasskeyEnrollment) -> Self {
        status == PasskeyEnrollment::Required
    }
}

/// The legacy default for `enabled`: an account that predates the flag may sign in.
fn enabled_by_default() -> bool {
    true
}

/// Request body for updating a user's details. A field that is omitted is left as it is. For
/// `display_name` and `email`, `null` clears the field, and a string sets it. `username` cannot be
/// cleared, so a null username is refused. `email_verified` is explicit: `true` needs an address
/// after the update, and `false` unverifies it. Omitting it verifies a new address and keeps an
/// unchanged one as it is. The body cannot name any other field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserRequest {
    /// A new login name. It cannot be null.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub username: Option<String>,
    /// A new display name, or `Some(None)` to clear it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub display_name: Option<Option<String>>,
    /// A new address, or `Some(None)` to clear it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "double_option"
    )]
    pub email: Option<Option<String>>,
    /// Whether the address is verified, when the request says so. It cannot be null: omit it instead.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_bool"
    )]
    pub email_verified: Option<bool>,
}

/// A present value that is not null: the field is set, and a null is a parse error.
fn present_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

/// A present boolean that is not null. A null is a parse error, so it is never read as omitted.
fn present_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bool::deserialize(deserializer).map(Some)
}

/// Reads a field that may be omitted, null or a value, as `None`, `Some(None)` or `Some(Some(value))`.
/// Used with `#[serde(default)]`, so an omitted field is `None`.
mod double_option {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[expect(
        clippy::ref_option,
        reason = "serde's `with` hook receives the field by reference, as `&Option<Option<T>>`"
    )]
    #[expect(
        clippy::option_option,
        reason = "the three states are the point: omitted, null and a value"
    )]
    pub fn serialize<S, T>(value: &Option<Option<T>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Serialize,
    {
        match value {
            Some(inner) => inner.serialize(serializer),
            None => serializer.serialize_none(),
        }
    }

    #[expect(
        clippy::option_option,
        reason = "the three states are the point: omitted, null and a value"
    )]
    pub fn deserialize<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        Option::<T>::deserialize(deserializer).map(Some)
    }
}

/// Response body after a user is created. `enrollment_url` is the one-time enrollment link for the new
/// user, which sets up a passkey or a password and authenticator pair. It is always present for a
/// created user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateUserResponse {
    pub user: User,
    pub enrollment_url: Option<String>,
}

/// A fresh one-time enrollment link for an existing user, as the reissue endpoint returns it. The
/// link replaces any earlier one for that user, and it works once before `expires_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentLink {
    pub enrollment_url: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// A fresh one-time account-recovery link for a user with a usable factor, as the reset endpoint returns
/// it. It works once before `expires_at`, and reissuing it revokes the earlier one. Opening it and
/// completing a new passkey or password and authenticator pair replaces every factor of the user and
/// ends the user's sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetLink {
    pub reset_url: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// A browser session of a user, as an administrator lists it. `id` is the session's public ID, the only
/// handle the API uses. The cookie value and its stored hash are never reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSession {
    pub id: SessionId,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When the browser session stops being valid by expiry. Separate from explicit revocation.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Whether the session is unexpired. An expired session with a live linked code or refresh token is
    /// still listed, as `false`, so it can be ended.
    pub active: bool,
    /// Always `false` in an administrator's listing: no session is marked as the caller's own.
    pub current: bool,
}

/// The outcome of ending one session. `revoked` means this call ended it, with its linked grants.
/// `already_ended` means it was already explicitly revoked, so nothing was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionRevokeOutcome {
    Revoked,
    AlreadyEnded,
}

/// Response body of ending one session. The counts are the linked grants this call ended: unused codes spent and
/// current refresh tokens revoked. They are zero for `already_ended`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeSessionResponse {
    pub id: SessionId,
    pub outcome: SessionRevokeOutcome,
    pub auth_codes: u64,
    pub refresh_tokens: u64,
}

/// Response body of ending all of a user's sessions. Every successful call bumps the user's access generation
/// and is audited, even when nothing was live, so `access_generation_bumped` is `true` on every success. The
/// admin API and `/userinfo` then refuse each access token the user holds; a relying party that verifies a
/// token offline keeps accepting it until it expires. A fresh sign-in works.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeAllSessionsResponse {
    /// Sessions explicitly ended by this call.
    pub sessions: u64,
    /// Unused codes spent, whether or not linked to a session.
    pub auth_codes: u64,
    /// Current refresh tokens revoked, whether or not linked to a session.
    pub refresh_tokens: u64,
    pub access_generation_bumped: bool,
}

/// One audit event, as an administrator reads it. `actor_id` is the acting user's ID, `null` for an event with
/// no user (such as key creation at bootstrap). The tenant is the caller's own, so it is not repeated. The
/// detail holds only the safe public IDs and fixed labels the writer recorded.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub actor_id: Option<UserId>,
    pub action: String,
    pub detail: serde_json::Value,
}

/// `Debug` shows only the event's ID, time and action. The actor and the detail stay out of logs and
/// diagnostics.
impl std::fmt::Debug for AuditEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEvent")
            .field("id", &self.id)
            .field("at", &self.at)
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}

/// One page of audit events, oldest first by time and then ID. `next_cursor` is `null` when no further
/// matching event exists; otherwise it is passed back unchanged to read the next page.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPage {
    pub events: Vec<AuditEvent>,
    pub next_cursor: Option<String>,
}

/// `Debug` shows the event count and whether a next cursor exists. The cursor itself is redacted.
impl std::fmt::Debug for AuditPage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditPage")
            .field("events", &self.events.len())
            .field(
                "next_cursor",
                &self.next_cursor.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// The filters and paging of an audit read. Every field is optional, and an omitted field sends no
/// parameter. The filters combine with AND. `from` is inclusive and `to` is exclusive. `actor_id` is a
/// user's immutable ID, never a username. `cursor` is the `next_cursor` of an earlier page, passed back
/// unchanged; it is a position in the time order, so the filters are still sent with it. The server
/// refuses a limit outside 1 to 200, and every value it cannot read.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AuditQuery {
    pub from: Option<OffsetDateTime>,
    pub to: Option<OffsetDateTime>,
    pub action: Option<String>,
    pub actor_id: Option<UserId>,
    pub limit: Option<u16>,
    pub cursor: Option<String>,
}

/// `Debug` shows the times and the limit, and only whether the action, actor and cursor are set.
impl std::fmt::Debug for AuditQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditQuery")
            .field("from", &self.from)
            .field("to", &self.to)
            .field("action", &self.action.as_ref().map(|_| "[set]"))
            .field("actor_id", &self.actor_id.as_ref().map(|_| "[set]"))
            .field("limit", &self.limit)
            .field("cursor", &self.cursor.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

/// Identity of the caller, with the issuer that minted the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoAmI {
    pub user: User,
    pub issuer: String,
}

/// Error body returned by the admin API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
    pub message: String,
}

/// A group of the tenant, as the admin API reports it. Its ID is stable across renames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub id: GroupId,
    /// Name, unique within the tenant.
    pub name: String,
    /// True for the built-in administrators group, which cannot be renamed or deleted.
    pub built_in: bool,
}

/// Request body for creating a group. The name is 1 to 64 characters with no control characters and
/// no leading or trailing whitespace. The built-in name `hatid-admins` is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGroupRequest {
    pub name: String,
}

/// Request body for renaming a group. The same rules as [`CreateGroupRequest`] apply to the new name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameGroupRequest {
    pub name: String,
}

/// The outcome of adding a user to a group, or removing the user from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipChange {
    pub group_id: GroupId,
    pub user_id: UserId,
    /// Whether the user belongs to the group once the call returns.
    pub member: bool,
    /// Whether this call changed the membership. Adding a member twice, or removing a non-member, changes
    /// nothing and writes no audit event.
    pub changed: bool,
}

/// Request body for registering an OAuth client. The server generates the client ID, and for a
/// confidential client the secret. The body cannot name either: an unknown field, including `id`, is
/// refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateClientRequest {
    /// Immutable service audience, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_client_id: Option<String>,
    /// Display name, 1 to 100 characters. It is never the identifier.
    pub name: String,
    /// `public` (no secret, PKCE required) or `confidential` (one secret, shown once).
    pub client_type: String,
    /// Exact redirect URIs. At least one is required.
    pub redirect_uris: Vec<String>,
    /// Grant types, from `authorization_code` and `refresh_token`. Omitted means both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
    /// Scopes the client may request. Omitted means the standard scopes, never `hatid:admin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    /// Whether the consent screen is skipped. Omitted means `true`: a first-party client skips consent
    /// (design §5.4). An explicit `false` is kept, and each authorization of such a client asks the user on a
    /// consent page, which the user allows or denies. Nothing is remembered between authorizations.
    #[serde(default = "skip_consent_by_default")]
    pub skip_consent: bool,
    /// Exact URIs the client may send the browser back to after logout. Omitted means none. An explicit empty
    /// list is the same. The URIs are matched exactly, with no port wildcard, and they are separate from the
    /// sign-in redirects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_logout_redirect_uris: Option<Vec<String>>,
    /// The ID token algorithm, `ES256` or `RS256`. Omitted means `ES256`. A machine or resource client refuses the field,
    /// even `ES256`, so it is omitted for those.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_signed_response_alg: Option<String>,
}

/// The first-party default for `skip_consent` when a registration omits it.
fn skip_consent_by_default() -> bool {
    true
}

/// Request body for updating a client. Only the fields that are present change. The type is fixed:
/// naming another type is refused, and so is an update that names no field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateClientRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Accepted only when it equals the client's current type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_consent: Option<bool>,
    /// A new list of post-logout redirect URIs. An omitted list is kept. An explicit empty list clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_logout_redirect_uris: Option<Vec<String>>,
    /// The ID token algorithm, `ES256` or `RS256`. Omitted keeps the client's current algorithm. A machine or resource
    /// client refuses the field, even `ES256`, so it is omitted for those.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_signed_response_alg: Option<String>,
}

/// An OAuth client as the admin API reports it. It never carries a secret or a secret's hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Client {
    /// Immutable service audience, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_client_id: Option<String>,
    pub id: ClientId,
    pub name: String,
    /// `public` or `confidential`.
    pub client_type: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub scopes: Vec<String>,
    pub skip_consent: bool,
    /// The exact post-logout redirect URIs. Empty when none are registered. A response from a server before
    /// migration 0010 has no such field, so it reads as empty.
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    /// The ID token algorithm. A response from a server before migration 0015 has no such field, so it reads as `ES256`.
    #[serde(default = "es256")]
    pub id_token_signed_response_alg: String,
}

/// The algorithm every client starts with. A machine or resource client stores this value and never names one, and it
/// never signs an ID token.
fn es256() -> String {
    "ES256".to_owned()
}

/// Response body after a client is created. `client_secret` is present only for a confidential client,
/// and it is shown once: the server keeps only its hash. The response is never cached.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateClientResponse {
    pub client: Client,
    pub client_secret: Option<String>,
}

// Manual `Debug`: the one-time secret is never printed.
impl std::fmt::Debug for CreateClientResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateClientResponse")
            .field("client", &self.client)
            .field("client_secret", &redacted(self.client_secret.as_deref()))
            .finish()
    }
}

/// Response body after a confidential client's secret is rotated. The old secret stops working at once.
/// The response is never cached.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateSecretResponse {
    pub client: Client,
    pub client_secret: String,
}

// Manual `Debug`: the one-time secret is never printed.
impl std::fmt::Debug for RotateSecretResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotateSecretResponse")
            .field("client", &self.client)
            .field("client_secret", &"[redacted]")
            .finish()
    }
}

fn redacted(secret: Option<&str>) -> &'static str {
    if secret.is_some() {
        "Some([redacted])"
    } else {
        "None"
    }
}

#[cfg(test)]
mod audit_debug_tests {
    use super::*;

    #[test]
    fn audit_debug_shows_no_actor_detail_or_cursor() {
        let event = AuditEvent {
            id: Uuid::from_u128(1),
            at: OffsetDateTime::UNIX_EPOCH,
            actor_id: Some(UserId(Uuid::from_u128(2))),
            action: "user.signin".to_owned(),
            detail: serde_json::json!({ "marker": "detail-marker" }),
        };
        let page = AuditPage {
            events: vec![event.clone()],
            next_cursor: Some("cursor-marker".to_owned()),
        };
        let shown = format!("{event:?} {page:?}");
        assert!(shown.contains("user.signin"));
        assert!(!shown.contains("detail-marker"), "detail is not in Debug");
        assert!(
            !shown.contains(&Uuid::from_u128(2).to_string()),
            "actor is not in Debug"
        );
        assert!(!shown.contains("cursor-marker"), "cursor is redacted");
    }
}

/// A signing key as the admin API reports it. Times are RFC 3339. `status` is text, not an enum, so an older
/// client prints a status a newer server adds: `pending`, `signing`, `published`, `logout_only` or `retired`.
/// Key material never appears here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKey {
    pub kid: String,
    pub alg: String,
    pub status: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// When the key starts signing.
    #[serde(with = "time::serde::rfc3339")]
    pub activates_at: OffsetDateTime,
    /// When the key stops signing. Absent while the key has no end.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub signing_ends_at: Option<OffsetDateTime>,
    /// When the key leaves the published key set. Absent while the key has no end.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub published_until: Option<OffsetDateTime>,
}

/// Response body after a manual rotation: the key now signing, and the key it replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateKeyResponse {
    pub key: SigningKey,
    pub replaced: SigningKey,
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;
    use uuid::Uuid;

    #[test]
    fn user_roundtrips_json() {
        let user = User {
            id: UserId(Uuid::parse_str("8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d").unwrap()),
            username: "kerry".to_owned(),
            email: Some("kerry@example.test".to_owned()),
            email_verified: true,
            display_name: None,
            is_admin: true,
            enabled: true,
            created_at: datetime!(2026-12-16 0:00 UTC),
            needs_passkey_enrollment: PasskeyEnrollment::Unmarked,
        };

        let json = serde_json::to_value(&user).unwrap();
        assert_eq!(json["created_at"], "2026-12-16T00:00:00Z");
        assert_eq!(json["id"], "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d");

        let back: User = serde_json::from_value(json).unwrap();
        assert_eq!(back, user);
    }

    #[test]
    fn a_user_document_without_the_passkey_status_reads_as_not_awaiting() {
        // The document an older server sends: it has no status field at all.
        let user: User = serde_json::from_value(serde_json::json!({
            "id": "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d",
            "username": "kerry",
            "email": null,
            "email_verified": false,
            "display_name": null,
            "is_admin": false,
            "created_at": "2026-12-16T00:00:00Z"
        }))
        .unwrap();
        assert_eq!(
            user.needs_passkey_enrollment,
            PasskeyEnrollment::Unmarked,
            "a missing status reads as not awaiting a passkey"
        );
    }

    #[test]
    fn a_user_document_carries_the_passkey_status_both_ways() {
        let user: User = serde_json::from_value(serde_json::json!({
            "id": "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d",
            "username": "kerry",
            "email": null,
            "email_verified": false,
            "display_name": null,
            "is_admin": false,
            "created_at": "2026-12-16T00:00:00Z",
            "needs_passkey_enrollment": true
        }))
        .unwrap();
        assert_eq!(user.needs_passkey_enrollment, PasskeyEnrollment::Required);
        let json = serde_json::to_value(&user).unwrap();
        assert_eq!(json["needs_passkey_enrollment"], true);
    }

    fn sample_client() -> Client {
        Client {
            target_client_id: None,
            id_token_signed_response_alg: "ES256".to_owned(),
            id: ClientId("8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d".to_owned()),
            name: "Vault".to_owned(),
            client_type: "confidential".to_owned(),
            redirect_uris: vec!["https://app.example.test/callback".to_owned()],
            grant_types: vec!["authorization_code".to_owned()],
            scopes: vec!["openid".to_owned()],
            skip_consent: true,
            post_logout_redirect_uris: Vec::new(),
        }
    }

    #[test]
    fn secret_bearing_responses_hide_the_secret_in_debug() {
        let created = CreateClientResponse {
            client: sample_client(),
            client_secret: Some("created-secret-value".to_owned()),
        };
        // A failing check names the response it found, never its Debug text, which holds the secret.
        let debug = format!("{created:?}");
        assert!(
            !debug.contains("created-secret-value"),
            "a create response's Debug output shows its secret"
        );
        assert!(
            debug.contains("Some([redacted])"),
            "a create response's Debug output does not show the secret as present"
        );

        let rotated = RotateSecretResponse {
            client: sample_client(),
            client_secret: "rotated-secret-value".to_owned(),
        };
        let debug = format!("{rotated:?}");
        assert!(
            !debug.contains("rotated-secret-value"),
            "a rotate response's Debug output shows its secret"
        );
        assert!(
            debug.contains("[redacted]"),
            "a rotate response's Debug output does not show the secret as redacted"
        );
    }

    #[test]
    fn a_public_create_response_has_no_secret_to_show() {
        let created = CreateClientResponse {
            client: sample_client(),
            client_secret: None,
        };
        assert!(format!("{created:?}").contains("client_secret: \"None\""));
    }

    #[test]
    fn omitted_skip_consent_defaults_to_true_and_false_is_kept() {
        let base = serde_json::json!({
            "name": "Notes",
            "client_type": "public",
            "redirect_uris": ["https://app.example.test/cb"],
        });
        let omitted: CreateClientRequest = serde_json::from_value(base.clone()).unwrap();
        assert!(omitted.skip_consent, "first-party default");

        let mut explicit = base;
        explicit["skip_consent"] = serde_json::json!(false);
        let explicit: CreateClientRequest = serde_json::from_value(explicit).unwrap();
        assert!(!explicit.skip_consent, "an explicit false is kept");
    }

    #[test]
    fn absent_target_is_omitted_from_client_wire_shapes() {
        let client = sample_client();
        assert!(
            serde_json::to_value(&client)
                .unwrap()
                .get("target_client_id")
                .is_none()
        );
        let request: CreateClientRequest = serde_json::from_value(
            serde_json::json!({"name":"App", "client_type":"public", "redirect_uris":[]}),
        )
        .unwrap();
        assert!(
            serde_json::to_value(&request)
                .unwrap()
                .get("target_client_id")
                .is_none()
        );
    }

    #[test]
    fn create_request_refuses_a_caller_chosen_identifier() {
        let body = serde_json::json!({
            "id": "hatid-cli",
            "name": "Mine",
            "client_type": "public",
            "redirect_uris": ["https://app.example.test/cb"],
        });
        assert!(serde_json::from_value::<CreateClientRequest>(body).is_err());
    }

    #[test]
    fn update_request_omits_the_fields_it_does_not_name() {
        let request = UpdateClientRequest {
            id_token_signed_response_alg: None,
            name: Some("Renamed".to_owned()),
            ..UpdateClientRequest::default()
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json, serde_json::json!({"name": "Renamed"}));
    }
}

#[cfg(test)]
mod post_logout_redirect_tests {
    use super::*;

    #[test]
    fn a_client_response_without_the_field_reads_as_no_post_logout_redirects() {
        // A response from a server before migration 0010 has no such field.
        let old = serde_json::json!({
            "id": "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d",
            "name": "Vault",
            "client_type": "confidential",
            "redirect_uris": ["https://app.example.test/callback"],
            "grant_types": ["authorization_code"],
            "scopes": ["openid"],
            "skip_consent": true,
        });
        let client: Client = serde_json::from_value(old).expect("an older response still reads");
        assert_eq!(client.post_logout_redirect_uris, Vec::<String>::new());
    }

    #[test]
    fn a_client_response_carries_its_post_logout_list() {
        let client = Client {
            target_client_id: None,
            id_token_signed_response_alg: "ES256".to_owned(),
            id: ClientId("8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d".to_owned()),
            name: "Vault".to_owned(),
            client_type: "public".to_owned(),
            redirect_uris: vec!["https://app.example.test/callback".to_owned()],
            grant_types: vec!["authorization_code".to_owned()],
            scopes: vec!["openid".to_owned()],
            skip_consent: true,
            post_logout_redirect_uris: vec!["https://app.example.test/bye".to_owned()],
        };
        let json = serde_json::to_value(&client).expect("JSON");
        assert_eq!(
            json["post_logout_redirect_uris"],
            serde_json::json!(["https://app.example.test/bye"])
        );
    }

    #[test]
    fn a_create_request_omits_the_field_unless_it_is_named() {
        let request = CreateClientRequest {
            id_token_signed_response_alg: None,
            target_client_id: None,
            name: "Notes".to_owned(),
            client_type: "public".to_owned(),
            redirect_uris: vec!["https://app.example.test/cb".to_owned()],
            grant_types: None,
            scopes: None,
            skip_consent: true,
            post_logout_redirect_uris: None,
        };
        let json = serde_json::to_value(&request).expect("JSON");
        assert!(json.get("post_logout_redirect_uris").is_none(), "{json}");
    }

    #[test]
    fn an_update_sends_an_explicit_empty_list_so_the_server_clears_it() {
        let clear = UpdateClientRequest {
            id_token_signed_response_alg: None,
            post_logout_redirect_uris: Some(Vec::new()),
            ..UpdateClientRequest::default()
        };
        assert_eq!(
            serde_json::to_value(&clear).expect("JSON"),
            serde_json::json!({"post_logout_redirect_uris": []}),
            "an explicit empty list is sent, not dropped"
        );

        let keep = UpdateClientRequest {
            id_token_signed_response_alg: None,
            name: Some("Renamed".to_owned()),
            ..UpdateClientRequest::default()
        };
        assert_eq!(
            serde_json::to_value(&keep).expect("JSON"),
            serde_json::json!({"name": "Renamed"}),
            "an omitted list is not sent, so the server keeps it"
        );
    }

    #[test]
    fn unknown_fields_are_still_refused_on_create() {
        let body = serde_json::json!({
            "name": "Notes",
            "client_type": "public",
            "redirect_uris": ["https://app.example.test/cb"],
            "post_logout_redirect_uri": ["https://app.example.test/bye"],
        });
        assert!(serde_json::from_value::<CreateClientRequest>(body).is_err());
    }
}

#[cfg(test)]
mod user_lifecycle_tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d";

    #[test]
    fn a_user_from_a_server_without_the_newer_fields_decodes_as_enabled_and_unverified() {
        let legacy = json!({
            "id": ID,
            "username": "kerry",
            "email": "kerry@example.test",
            "display_name": null,
            "is_admin": false,
            "created_at": "2026-12-16T00:00:00Z",
        });
        let user: User = serde_json::from_value(legacy).expect("a legacy user decodes");
        assert!(
            user.enabled,
            "every account before the lifecycle was enabled"
        );
        assert!(
            !user.email_verified,
            "a missing verification flag reads as unverified"
        );
    }

    #[test]
    fn an_update_names_only_the_fields_it_sets_and_null_clears_a_field() {
        let clear_name = UpdateUserRequest {
            display_name: Some(None),
            ..UpdateUserRequest::default()
        };
        assert_eq!(
            serde_json::to_value(&clear_name).expect("serialize"),
            json!({"display_name": null}),
            "a cleared field is sent as null, and an omitted one is not sent"
        );

        let parsed: UpdateUserRequest =
            serde_json::from_value(json!({"email": null})).expect("a null email parses");
        assert_eq!(parsed.email, Some(None));
        assert_eq!(parsed.display_name, None, "an omitted field stays omitted");
    }

    #[test]
    fn an_update_refuses_a_null_username_and_an_unknown_field() {
        assert!(serde_json::from_value::<UpdateUserRequest>(json!({"username": null})).is_err());
        assert!(
            serde_json::from_value::<UpdateUserRequest>(json!({"email_verified": null})).is_err(),
            "a null verification flag is refused, not read as omitted"
        );
        assert!(serde_json::from_value::<UpdateUserRequest>(json!({"role": "admin"})).is_err());
    }
}

#[cfg(test)]
mod signing_key_dto_tests {
    use super::*;
    use serde_json::json;

    fn at(text: &str) -> OffsetDateTime {
        OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
            .expect("fixed RFC 3339 fixture")
    }

    fn client_json(extra: &serde_json::Value) -> serde_json::Value {
        let mut value = json!({
            "id": "hatid-cli",
            "name": "hatid CLI",
            "client_type": "public",
            "redirect_uris": ["http://127.0.0.1/callback"],
            "grant_types": ["authorization_code"],
            "scopes": ["openid"],
            "skip_consent": true,
        });
        value
            .as_object_mut()
            .expect("object fixture")
            .extend(extra.as_object().expect("object extra").clone());
        value
    }

    /// A client from a server before migration 0015 has no algorithm field, so it reads as ES256.
    #[test]
    fn an_older_client_without_the_field_reads_es256() {
        let client: Client =
            serde_json::from_value(client_json(&json!({}))).expect("an older response parses");
        assert_eq!(
            client.id_token_signed_response_alg, "ES256",
            "an omitted algorithm reads as ES256"
        );
    }

    /// RS256 round-trips as written.
    #[test]
    fn an_rs256_client_round_trips() {
        let client: Client = serde_json::from_value(client_json(
            &json!({ "id_token_signed_response_alg": "RS256" }),
        ))
        .expect("an RS256 response parses");
        assert_eq!(client.id_token_signed_response_alg, "RS256");
        let back = serde_json::to_value(&client).expect("serialize the client");
        assert_eq!(back["id_token_signed_response_alg"], "RS256");
    }

    /// An omitted request field is not sent, so an older server never sees a value it did not ask for.
    #[test]
    fn omitted_request_fields_are_not_sent() {
        let create = CreateClientRequest {
            target_client_id: None,
            name: "app".to_owned(),
            client_type: "public".to_owned(),
            redirect_uris: vec!["https://app.example/cb".to_owned()],
            grant_types: None,
            scopes: None,
            skip_consent: true,
            post_logout_redirect_uris: None,
            id_token_signed_response_alg: None,
        };
        let value = serde_json::to_value(&create).expect("serialize create");
        assert!(
            value.get("id_token_signed_response_alg").is_none(),
            "an omitted algorithm is not sent on create"
        );
        let update = UpdateClientRequest::default();
        let value = serde_json::to_value(&update).expect("serialize update");
        assert!(
            value.get("id_token_signed_response_alg").is_none(),
            "an omitted algorithm is not sent on update"
        );
        let set: UpdateClientRequest =
            serde_json::from_value(json!({ "id_token_signed_response_alg": "RS256" }))
                .expect("an explicit algorithm parses");
        assert_eq!(set.id_token_signed_response_alg.as_deref(), Some("RS256"));
    }

    /// A signing key reports RFC 3339 times, and its status is text, so a status added later still reads.
    #[test]
    fn a_signing_key_reads_rfc3339_and_an_unknown_status() {
        let key: SigningKey = serde_json::from_value(json!({
            "kid": "kid-one",
            "alg": "ES256",
            "status": "a-status-added-later",
            "created_at": "2026-12-20T00:00:00Z",
            "activates_at": "2026-12-20T00:00:00Z",
        }))
        .expect("a key with an unknown status parses");
        assert_eq!(key.status, "a-status-added-later");
        assert_eq!(key.created_at, at("2026-12-20T00:00:00Z"));
        assert!(key.signing_ends_at.is_none() && key.published_until.is_none());
        let value = serde_json::to_value(&key).expect("serialize the key");
        assert!(
            value.get("signing_ends_at").is_none(),
            "an absent end is omitted"
        );
        assert_eq!(value["created_at"], "2026-12-20T00:00:00Z");
    }

    /// A rotation response carries the key now signing and the key it replaced, and round-trips.
    #[test]
    fn a_rotation_response_round_trips() {
        let key = SigningKey {
            kid: "kid-new".to_owned(),
            alg: "ES256".to_owned(),
            status: "signing".to_owned(),
            created_at: at("2026-12-22T00:00:00Z"),
            activates_at: at("2026-12-22T00:00:00Z"),
            signing_ends_at: None,
            published_until: None,
        };
        let replaced = SigningKey {
            kid: "kid-old".to_owned(),
            status: "published".to_owned(),
            signing_ends_at: Some(at("2026-12-22T00:00:00Z")),
            published_until: Some(at("2026-12-22T00:15:00Z")),
            ..key.clone()
        };
        let response = RotateKeyResponse { key, replaced };
        let value = serde_json::to_value(&response).expect("serialize the rotation");
        let back: RotateKeyResponse =
            serde_json::from_value(value).expect("the rotation parses back");
        assert_eq!(back, response, "the rotation round-trips unchanged");
    }
}
