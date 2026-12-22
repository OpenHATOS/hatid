//! Durable authentication rate limits: the one place that builds rate-limit keys and charges them.
//!
//! Every charge is a fixed window of [`RATE_WINDOW`], judged by `AppState::rate_clock` under the
//! bucket lock in the store. A charge counts even when it is refused, and a success never resets a
//! count. A refusal is `429` with a positive whole-second `Retry-After` and a fixed body. A store
//! failure fails closed with a generic `500`.
//!
//! Keys are built only here, from public identifiers: the client address, the resolved user ID, a
//! digest of a registered OAuth client ID, or a bounded unknown shard. A presented token, code,
//! credential ID, username or client secret never reaches a key. The unknown shard keeps only a
//! decimal index in `0..256`. A repeated unknown value always meets the same shard, so it meets one
//! threshold. Unknown values are spread over the 256 shards, so many distinct values can share a
//! shard, and two flows can collide on one: the flow label is hashed in, but the shards form one
//! shared key space. A collision can refuse an unrelated unknown value, and that is the accepted
//! cost of a bounded key space.

use std::net::IpAddr;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hatid::UserId;
use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::AppState;
use crate::client_ip::{bucket_key, client_ip_of};
use crate::store::{RateBucket, RateCharge, RateClock};
use crate::web::ApiError;

/// The length of one fixed window. A window starts at the first charge that finds none live.
pub const RATE_WINDOW: Duration = Duration::minutes(15);

/// The fixed text of every refusal. It names neither the account nor the limit that was reached.
pub const THROTTLED_MESSAGE: &str = "Too many attempts. Wait before trying again.";

/// The window for password-code attempts. A pair's wrong codes are counted for a day, so a
/// fifteen-minute window cannot be reset by waiting.
pub const CODE_WINDOW: Duration = Duration::hours(24);

/// How many expired windows one protected request removes at most, so cleanup cost stays bounded.
const CLEANUP_BATCH: u32 = 100;

/// Domain separation for the unknown-shard hash, so its output means nothing elsewhere.
const UNKNOWN_DOMAIN: &[u8] = b"hatid:rate-unknown:v1:";

/// Domain separation for the digest that names a registered OAuth client in a bucket key.
const CLIENT_DOMAIN: &[u8] = b"hatid:rate-client:v1:";

/// Domain separation for the digest that names a password pair's code budget in a bucket key.
const CODE_DOMAIN: &[u8] = b"hatid:rate-totp:v1:";

/// The number of unknown-account shards. Each shard is one bucket with the account threshold.
const UNKNOWN_SHARDS: u16 = 256;

/// How many bytes of the client digest a key keeps: 160 bits, written as 40 hex characters.
const CLIENT_DIGEST_BYTES: usize = 20;

/// Why a charge did not let a request through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The bucket is over its limit. The value is whole seconds to the window end, at least 1.
    Throttled(u64),
    /// The charge could not be made, so nothing was counted or spent. The cause was logged where
    /// the charge failed, and the request fails closed.
    Failed,
}

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Throttled(seconds) => ApiError::throttled(seconds),
            Refusal::Failed => ApiError::internal("rate-limit charge failed"),
        }
    }
}

/// Deletes a bounded batch of expired windows. A failure does not refuse the request and does not
/// touch enforcement: a stale window only uses space, and the live charge still runs. The log line
/// is fixed and carries no database detail, so a store error cannot leak through it.
pub async fn purge_expired(state: &AppState) {
    if state
        .store
        .delete_expired_rate_limits(&state.tenant.id, &state.rate_clock, CLEANUP_BATCH)
        .await
        .is_err()
    {
        tracing::warn!("cannot purge expired rate-limit windows; enforcement is unaffected");
    }
}

/// The browser IP gate. It runs before any body or form extractor, so a malformed request is
/// counted like any other. It is attached only to the browser POST routes that authenticate.
pub async fn ip_gate(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let ip = match client_ip_of(request.extensions(), request.headers(), &state) {
        Ok(ip) => ip,
        Err(unavailable) => return unavailable.into_response(),
    };
    purge_expired(&state).await;
    if let Err(refusal) = charge_ip(&state, ip).await {
        return ApiError::from(refusal).into_response();
    }
    next.run(request).await
}

/// Charges one attempt to a client address, against the browser `ip` limit.
///
/// # Errors
///
/// Returns a refusal when the address is over its limit, and `Failed` when the store fails.
pub async fn charge_ip(state: &AppState, ip: IpAddr) -> Result<(), Refusal> {
    let bucket = bucket("ip", &bucket_key(ip))?;
    charge(state, bucket, state.config.rate_limits.ip).await
}

/// Charges one attempt to a client address, against the token-endpoint `token_ip` limit. The gates
/// for `POST /token`, `POST /revoke`, `POST /device_authorization` and `POST /introspect` call this
/// for every request, successful or not.
///
/// # Errors
///
/// Returns a refusal when the address is over its limit, and `Failed` when the store fails.
pub async fn charge_token_ip(state: &AppState, ip: IpAddr) -> Result<(), Refusal> {
    let bucket = bucket("token-ip", &bucket_key(ip))?;
    charge(state, bucket, state.config.rate_limits.token_ip).await
}

/// Charges one attempt to a known user, against the `account` limit.
///
/// # Errors
///
/// Returns a refusal when the user is over its limit, and `Failed` when the store fails.
pub async fn charge_account(state: &AppState, user: &UserId) -> Result<(), Refusal> {
    let bucket = bucket("account", &user.0.to_string())?;
    charge(state, bucket, state.config.rate_limits.account).await
}

/// Charges one attempt to the account a presented value resolved to. A known owner takes its own
/// bucket. An unknown value takes a bounded shard, with the same threshold. `flow` is hashed into
/// the shard choice, but the shards form one shared key space, so flows can collide.
///
/// # Errors
///
/// Returns a refusal when the account is over its limit, and `Failed` when the store fails.
pub async fn charge_resolved_account(
    state: &AppState,
    owner: Option<&UserId>,
    flow: &str,
    presented: &str,
) -> Result<(), Refusal> {
    if let Some(user) = owner {
        return charge_account(state, user).await;
    }
    let bucket = unknown_bucket("account", flow, presented)?;
    charge(state, bucket, state.config.rate_limits.account).await
}

/// Charges one attempt for a registered OAuth client, by its public ID, against the `client` limit.
/// The count is shared across every address that presents the client.
///
/// # Errors
///
/// Returns a refusal when the client is over its limit, and `Failed` when the store fails.
pub async fn charge_known_client(state: &AppState, client_id: &str) -> Result<(), Refusal> {
    let bucket = known_client_bucket(client_id)?;
    charge(state, bucket, state.config.rate_limits.client).await
}

/// Charges one attempt for a client ID that is not registered, or for a request that names no
/// usable client. It takes a bounded shard with the same `client` threshold as a known client, so
/// the answer does not depend on whether the ID exists. `presented` is hashed, never stored, and is
/// empty when the request named no client.
///
/// # Errors
///
/// Returns a refusal when the shard is over its limit, and `Failed` when the store fails.
pub async fn charge_unknown_client(state: &AppState, presented: &str) -> Result<(), Refusal> {
    let bucket = unknown_bucket("client", "token-client", presented)?;
    charge(state, bucket, state.config.rate_limits.client).await
}

/// The bucket of a registered client. The key is a domain-separated digest of the ID, under an
/// `id.` prefix. The raw ID never enters the table. The prefix keeps every such key apart from the
/// `unknown.NNN` shards, even when a registered ID is spelled like one.
fn known_client_bucket(client_id: &str) -> Result<RateBucket, Refusal> {
    bucket("client", &hashed_key(CLIENT_DOMAIN, client_id.as_bytes()))
}

/// The bucket of one password pair's wrong-code budget. Its key is a domain-separated digest of the
/// credential ID under an `id.` prefix, so the raw ID never enters the table.
fn code_bucket(credential: Uuid) -> Result<RateBucket, Refusal> {
    bucket("totp", &hashed_key(CODE_DOMAIN, credential.as_bytes()))
}

/// `id.` and the first [`CLIENT_DIGEST_BYTES`] bytes of a domain-separated SHA-256, in hex.
fn hashed_key(domain: &[u8], input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(input);
    let digest = hash.finalize();
    let mut key = String::from("id.");
    for byte in &digest[..CLIENT_DIGEST_BYTES] {
        key.push(char::from(HEX[usize::from(byte >> 4)]));
        key.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    key
}

/// The unknown bucket for a presented value, in `scope`. The shard index comes from a
/// domain-separated hash of the flow and the value, and only that index is kept: `unknown.NNN`, a
/// decimal index from 000 to 255.
fn unknown_bucket(scope: &'static str, flow: &str, presented: &str) -> Result<RateBucket, Refusal> {
    let mut hash = Sha256::new();
    hash.update(UNKNOWN_DOMAIN);
    hash.update(flow.as_bytes());
    hash.update([0u8]);
    hash.update(presented.as_bytes());
    let digest = hash.finalize();
    let shard = u16::from_be_bytes([digest[0], digest[1]]) % UNKNOWN_SHARDS;
    bucket(scope, &format!("unknown.{shard:03}"))
}

/// Builds a bucket, refusing any key the store's alphabet does not allow. A key that fails its own
/// check is a bug in this module, so it is logged and fails closed.
fn bucket(scope: &'static str, key: &str) -> Result<RateBucket, Refusal> {
    RateBucket::new(scope, key).ok_or_else(|| {
        tracing::error!("a rate-limit key failed its own check");
        Refusal::Failed
    })
}

/// Charges one attempt in the window of `RATE_WINDOW`. A count over `limit` is refused with the time to
/// the window end.
async fn charge(state: &AppState, bucket: RateBucket, limit: u32) -> Result<(), Refusal> {
    let charge = charge_within(state, &bucket, RATE_WINDOW, limit).await?;
    if charge.count <= limit {
        return Ok(());
    }
    Err(refusal(&state.rate_clock, charge))
}

/// Charges one attempt in a window of `window`, and returns the charge as the store counted it. The
/// caller compares the count with its own limit, so a code budget can answer "spent" instead of 429.
async fn charge_within(
    state: &AppState,
    bucket: &RateBucket,
    window: Duration,
    limit: u32,
) -> Result<RateCharge, Refusal> {
    let cap = limit.saturating_add(1);
    state
        .store
        .charge_rate_limit(&state.tenant.id, bucket, window, cap, &state.rate_clock)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "rate-limit charge failed");
            Refusal::Failed
        })
}

/// Charges one password attempt, before the password is checked. A known user takes the `password`
/// bucket of that user, and an unknown name takes a bounded shard under the same threshold. The
/// `account` limit applies, and a password attempt over it is refused. This bucket is separate from
/// `account`, so a password guess cannot block passkey sign-in.
///
/// # Errors
///
/// Returns a refusal when the bucket is over its limit, and `Failed` when the store fails.
pub async fn charge_password(
    state: &AppState,
    owner: Option<&UserId>,
    username: &str,
) -> Result<(), Refusal> {
    let bucket = match owner {
        Some(user) => bucket("password", &user.0.to_string())?,
        None => unknown_bucket("password", "signin-password", username)?,
    };
    charge(state, bucket, state.config.rate_limits.account).await
}

/// Charges one attempt against a password pair's code budget, in a window of [`CODE_WINDOW`], and
/// returns the store's count. The caller decides whether the count is over `limit`. The credential ID
/// is hashed into the key, never stored raw.
///
/// # Errors
///
/// Returns `Failed` when the store fails. Nothing is counted then, and the caller fails closed.
pub async fn charge_code(
    state: &AppState,
    credential: Uuid,
    limit: u32,
) -> Result<RateCharge, Refusal> {
    let bucket = code_bucket(credential)?;
    charge_within(state, &bucket, CODE_WINDOW, limit).await
}

/// Gives back one code attempt that matched, by lowering the count of the window it was charged in.
/// A failure is logged with a fixed line and otherwise ignored: the attempt then costs one unit, which
/// is the safe direction.
pub async fn refund_code(state: &AppState, credential: Uuid, window_end: OffsetDateTime) {
    let refunded = match code_bucket(credential) {
        Ok(bucket) => state
            .store
            .refund_rate_limit(&state.tenant.id, &bucket, window_end, &state.rate_clock)
            .await
            .is_ok(),
        Err(_) => false,
    };
    if !refunded {
        tracing::warn!("a matched code could not be refunded; the attempt stays counted");
    }
}

/// The refusal for a charge over its limit. `Retry-After` is the whole seconds to the window end,
/// rounded up and never below one, measured on a fresh clock read.
fn refusal(clock: &RateClock, charge: RateCharge) -> Refusal {
    Refusal::Throttled(seconds_until(clock(), charge.window_end))
}

/// Whole seconds from `now` to `end`, rounded up, and at least 1.
fn seconds_until(now: OffsetDateTime, end: OffsetDateTime) -> u64 {
    let remaining = end - now;
    let whole = remaining.whole_seconds();
    let rounded = if remaining.subsec_nanoseconds() > 0 {
        whole + 1
    } else {
        whole
    };
    u64::try_from(rounded.max(1)).unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::{code_bucket, known_client_bucket, seconds_until, unknown_bucket};
    use time::{Duration, OffsetDateTime};

    #[test]
    fn retry_after_is_whole_seconds_rounded_up_and_never_zero() {
        let now = OffsetDateTime::UNIX_EPOCH;
        assert_eq!(seconds_until(now, now + Duration::seconds(900)), 900);
        assert_eq!(
            seconds_until(now, now + Duration::milliseconds(1500)),
            2,
            "a partial second rounds up"
        );
        assert_eq!(seconds_until(now, now), 1, "the minimum is one second");
        assert_eq!(seconds_until(now, now - Duration::seconds(5)), 1);
    }

    #[test]
    fn code_budgets_are_per_credential_and_never_raw() {
        let credential = uuid::Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        let key = code_bucket(credential).expect("a bucket");
        assert_eq!(key.scope(), "totp");
        assert!(key.key().starts_with("id."), "{}", key.key());
        assert!(!key.key().contains("0123"), "the raw ID stays out");
        assert_eq!(key, code_bucket(credential).expect("a bucket"));
        assert_ne!(
            key,
            code_bucket(uuid::Uuid::from_u128(1)).expect("a bucket")
        );
    }

    #[test]
    fn known_client_keys_are_digests_that_never_carry_the_raw_id() {
        let key = known_client_bucket("grafana-prod").expect("a bucket");
        assert_eq!(key.scope(), "client");
        assert!(key.key().starts_with("id."), "{}", key.key());
        assert!(!key.key().contains("grafana"), "the raw ID stays out");
        assert_eq!(
            key,
            known_client_bucket("grafana-prod").expect("a bucket"),
            "a client's key is stable"
        );
        assert_ne!(key, known_client_bucket("grafana-dev").expect("a bucket"));
    }

    #[test]
    fn a_registered_client_id_cannot_collide_with_an_unknown_shard() {
        // A registered ID may be spelled like a shard key. Known keys carry the `id.` prefix, so it
        // still lands in its own bucket.
        let known = known_client_bucket("unknown.005").expect("a bucket");
        assert!(known.key().starts_with("id."), "{}", known.key());
        let shard = unknown_bucket("client", "token-client", "unknown.005").expect("a bucket");
        assert!(shard.key().starts_with("unknown."), "{}", shard.key());
        assert_ne!(known, shard);
    }

    #[test]
    fn unknown_client_shards_are_bounded_and_secret_free() {
        let presented = "no-such-client-with-a-secret-looking-part";
        let bucket = unknown_bucket("client", "token-client", presented).expect("a bucket");
        assert_eq!(bucket.scope(), "client");
        assert_eq!(bucket.key().len(), "unknown.000".len());
        let index: u16 = bucket.key()["unknown.".len()..]
            .parse()
            .expect("a decimal shard index");
        assert!(index < 256, "the shard index is bounded");
        assert!(
            !bucket.key().contains("secret"),
            "the key carries no presented text"
        );
    }

    #[test]
    fn unknown_buckets_are_fixed_shaped_repeatable_and_secret_free() {
        let secret = "a-presented-credential-or-token-value";
        let first = unknown_bucket("account", "signin", secret).expect("a bucket");
        let again = unknown_bucket("account", "signin", secret).expect("a bucket");
        assert!(first == again, "a repeated value meets one bucket");
        assert_eq!(first.scope(), "account");
        assert!(first.key().starts_with("unknown."));
        assert_eq!(first.key().len(), "unknown.000".len());
        assert!(
            !first.key().contains("credential") && !first.key().contains("token"),
            "the key carries no presented text"
        );
    }
}
