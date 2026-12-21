//! Device authorization grant store contract (issue #22, RFC 8628): types, constants and the pure helpers both
//! backends share (user-code normalisation and hashing, approval check, successor binding, client check).

use std::fmt::{self, Write as _};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

use super::{ClientCheck, RefreshTokenRow, SecretHash};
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

/// What the human confirmation page may show for a live pending grant. Nothing else.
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
}

/// The human's decision on a pending grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceDecision {
    /// Allow the client.
    Approve,
    /// Deny the client. Issues nothing.
    Deny,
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
