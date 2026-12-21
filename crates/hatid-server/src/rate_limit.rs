//! Durable authentication rate limits: the one place that builds rate-limit keys and charges them.
//!
//! Every charge is a fixed window of [`RATE_WINDOW`], judged by `AppState::rate_clock` under the
//! bucket lock in the store. A charge counts even when it is refused, and a success never resets a
//! count. A refusal is `429` with a positive whole-second `Retry-After` and a fixed body. A store
//! failure fails closed with a generic `500`.
//!
//! Keys are built only here, from public identifiers: the client address, the resolved user ID, or
//! a bounded unknown shard. A presented token, code, credential ID or username never reaches a key.
//! The unknown shard keeps only a decimal index in `0..256`. A repeated unknown value always meets
//! the same shard, so it meets one threshold. Unknown values are spread over the 256 shards, so
//! many distinct values can share a shard, and two flows can collide on one: the flow label is
//! hashed in, but the shards form one shared key space. A collision can refuse an unrelated unknown
//! value, and that is the accepted cost of a bounded key space.

use std::net::IpAddr;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hatid::UserId;
use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};

use crate::AppState;
use crate::client_ip::{bucket_key, client_ip_of};
use crate::store::{RateBucket, RateCharge, RateClock};
use crate::web::ApiError;

/// The length of one fixed window. A window starts at the first charge that finds none live.
pub const RATE_WINDOW: Duration = Duration::minutes(15);

/// The fixed text of every refusal. It names neither the account nor the limit that was reached.
pub const THROTTLED_MESSAGE: &str = "Too many attempts. Wait before trying again.";

/// How many expired windows one protected request removes at most, so cleanup cost stays bounded.
const CLEANUP_BATCH: u32 = 100;

/// Domain separation for the unknown-shard hash, so its output means nothing elsewhere.
const UNKNOWN_DOMAIN: &[u8] = b"hatid:rate-unknown:v1:";

/// The number of unknown-account shards. Each shard is one bucket with the account threshold.
const UNKNOWN_SHARDS: u16 = 256;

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
        Err(refusal) => return refusal.into_response(),
    };
    purge_expired(&state).await;
    if let Err(err) = charge_ip(&state, ip).await {
        return err.into_response();
    }
    next.run(request).await
}

/// Charges one attempt to a client address, against the `ip` limit.
///
/// # Errors
///
/// Returns a refusal when the address is over its limit, and a generic 500 when the store fails.
pub async fn charge_ip(state: &AppState, ip: IpAddr) -> Result<(), ApiError> {
    let bucket = bucket("ip", &bucket_key(ip))?;
    charge(state, bucket, state.config.rate_limits.ip).await
}

/// Charges one attempt to a known user, against the `account` limit.
///
/// # Errors
///
/// Returns a refusal when the user is over its limit, and a generic 500 when the store fails.
pub async fn charge_account(state: &AppState, user: &UserId) -> Result<(), ApiError> {
    let bucket = bucket("account", &user.0.to_string())?;
    charge(state, bucket, state.config.rate_limits.account).await
}

/// Charges one attempt to the account a presented value resolved to. A known owner takes its own
/// bucket. An unknown value takes a bounded shard, with the same threshold. `flow` is hashed into
/// the shard choice, but the shards form one shared key space, so flows can collide.
///
/// # Errors
///
/// Returns a refusal when the account is over its limit, and a generic 500 when the store fails.
pub async fn charge_resolved_account(
    state: &AppState,
    owner: Option<&UserId>,
    flow: &str,
    presented: &str,
) -> Result<(), ApiError> {
    if let Some(user) = owner {
        return charge_account(state, user).await;
    }
    let bucket = unknown_account_bucket(flow, presented)?;
    charge(state, bucket, state.config.rate_limits.account).await
}

/// The unknown-account bucket for a presented value. The shard index comes from a domain-separated
/// hash of the flow and the value, and only that index is kept: `unknown.NNN`, a decimal index
/// from 000 to 255.
fn unknown_account_bucket(flow: &str, presented: &str) -> Result<RateBucket, ApiError> {
    let mut hash = Sha256::new();
    hash.update(UNKNOWN_DOMAIN);
    hash.update(flow.as_bytes());
    hash.update([0u8]);
    hash.update(presented.as_bytes());
    let digest = hash.finalize();
    let shard = u16::from_be_bytes([digest[0], digest[1]]) % UNKNOWN_SHARDS;
    bucket("account", &format!("unknown.{shard:03}"))
}

/// Builds a bucket, refusing any key the store's alphabet does not allow.
fn bucket(scope: &'static str, key: &str) -> Result<RateBucket, ApiError> {
    RateBucket::new(scope, key)
        .ok_or_else(|| ApiError::internal("a rate-limit key failed its own check"))
}

/// Charges one attempt. A count over `limit` is refused with the time to the window end.
async fn charge(state: &AppState, bucket: RateBucket, limit: u32) -> Result<(), ApiError> {
    let cap = limit.saturating_add(1);
    let charge = state
        .store
        .charge_rate_limit(
            &state.tenant.id,
            &bucket,
            RATE_WINDOW,
            cap,
            &state.rate_clock,
        )
        .await
        .map_err(ApiError::internal)?;
    if charge.count <= limit {
        return Ok(());
    }
    Err(refusal(&state.rate_clock, charge))
}

/// The refusal for a charge over its limit. `Retry-After` is the whole seconds to the window end,
/// rounded up and never below one, measured on a fresh clock read.
fn refusal(clock: &RateClock, charge: RateCharge) -> ApiError {
    ApiError::throttled(seconds_until(clock(), charge.window_end))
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
    use super::{seconds_until, unknown_account_bucket};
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
    fn unknown_buckets_are_fixed_shaped_repeatable_and_secret_free() {
        let secret = "a-presented-credential-or-token-value";
        let first = unknown_account_bucket("signin", secret).expect("a bucket");
        let again = unknown_account_bucket("signin", secret).expect("a bucket");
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
