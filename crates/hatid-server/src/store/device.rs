//! Device authorization grant store contract (issue #22, RFC 8628). CP1 red: types, constants and
//! stubs only. Every method on both backends returns [`device_stub`], so a case that uses the store
//! fails with that reason until the implementation lands. Nothing here is a pass.

use std::fmt;

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{ClientCheck, SecretHash, StoreError};
use hatid::UserId;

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
/// Conflict text every CP1 stub returns.
pub const DEVICE_STUB: &str = "device grant store is not implemented (CP1 red stub)";

/// The conflict a CP1 stub returns.
pub(super) fn device_stub() -> StoreError {
    StoreError::Conflict(DEVICE_STUB.to_owned())
}

/// SHA-256 of the device code under the device-code domain. The raw code is never stored.
pub fn device_code_hash(code: &str) -> SecretHash {
    SecretHash::of(&format!("hatid:device-code:v1:{code}"))
}

/// Canonical form of a typed user code: ASCII upper-case, hyphens and spaces removed, `I` and `L` read
/// as `1`, `O` as `0`. `None` for any other character, and for a length other than 8. CP1 stub.
pub fn normalise_user_code(_code: &str) -> Option<String> {
    None
}

/// Keyed HMAC-SHA-256 of a canonical user code (policy A1). `key` is the subkey derived from the master
/// key. `None` when the code is not canonical. CP1 stub.
pub fn user_code_hash(_key: &[u8], _canonical_code: &str) -> Option<SecretHash> {
    None
}

/// A new device grant. `created_at` is not passed: the store reads its own clock after each wait.
pub struct NewDeviceGrant<'a> {
    /// Hash of the device code, from [`device_code_hash`].
    pub device_code_hash: SecretHash,
    /// Keyed hash of the canonical user code, from [`user_code_hash`].
    pub user_code_hash: SecretHash,
    /// The client that asked. Checked under its row lock with grant [`DEVICE_CODE_GRANT`].
    pub client: ClientCheck<'a>,
    /// Scope the client asked for, already intersected with the client's scopes.
    pub requested_scope: String,
    /// When the code stops being valid.
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for NewDeviceGrant<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewDeviceGrant")
            .field("device_code_hash", &"<redacted>")
            .field("user_code_hash", &"<redacted>")
            .field("client", &self.client)
            .field("requested_scope", &self.requested_scope)
            .field("expires_at", &self.expires_at)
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
    /// Issued. The row is consumed and the successor refresh row (if any) is stored in the same transaction.
    Issued(DeviceIssue),
}
