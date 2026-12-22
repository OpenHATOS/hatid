//! Scheduled signing key rotation, and erasure of the private bytes of keys that have stopped signing.
//!
//! [`spawn`] runs [`run_once`] when the server starts and then once an hour. Only the process that
//! serves HTTP runs it, and it is aborted when that server stops. Each algorithm is judged on its own: a
//! failure for one does not stop the other, and the first failure is returned after every algorithm and
//! the erasure have been tried.
//!
//! A scheduled rotation goes through the same store compare-and-swap as a manual one, so two replicas
//! cannot both succeed. The helpers [`successor_row`] and [`rotation_audit`] are shared with the
//! administrator's route, so a manual and a scheduled rotation write the same shape of record.

use std::time::Duration as StdDuration;

use hatid::UserId;
use serde_json::json;
use time::{Duration, OffsetDateTime};
use tokio::task::JoinHandle;

use crate::AppState;
use crate::crypto::key_material::SigningAlg;
use crate::crypto::signing::{KEY_SKEW, SigningError, next_activation};
use crate::store::{AuditEvent, KeyRotation, RotationMode, SigningKeyRow};

/// How often the scheduler checks for due rotations and ended keys.
pub const CHECK_EVERY: StdDuration = StdDuration::from_hours(1);

/// Runs [`run_once`] at once and then every [`CHECK_EVERY`], until the returned task is aborted. Call it once
/// per serving process. A failed pass is logged with fixed text only and tried again at the next check.
#[must_use]
pub fn spawn(state: AppState) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut checks = tokio::time::interval(CHECK_EVERY);
        checks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            checks.tick().await;
            if run_once(&state, crate::store::now()).await.is_err() {
                tracing::error!(
                    "scheduled signing key maintenance did not finish; it runs again at the next check"
                );
            }
        }
    })
}

/// One scheduled pass judged at `at`. For each algorithm, a rotation is stored when its open key is due, which
/// is when [`next_activation`] says so. Then the private bytes of every key that ended at or before `at` minus
/// [`KEY_SKEW`] are erased. Running it again changes nothing that is not due.
///
/// # Errors
///
/// Returns the first [`SigningError`] after every algorithm and the erasure have been tried. Errors name no key
/// material.
pub async fn run_once(state: &AppState, at: OffsetDateTime) -> Result<(), SigningError> {
    let rotated = run_each(state, at, rotate_if_due).await;
    let erased = erase_ended(state, at).await;
    rotated?;
    erased
}

/// Tries `rotate` for each algorithm in turn. A failure is logged with the algorithm name only. The first
/// failure is returned after the last algorithm, so one algorithm's failure never stops another.
async fn run_each<F>(
    state: &AppState,
    at: OffsetDateTime,
    mut rotate: F,
) -> Result<(), SigningError>
where
    F: AsyncFnMut(&AppState, SigningAlg, OffsetDateTime) -> Result<(), SigningError>,
{
    let mut first: Option<SigningError> = None;
    for alg in SigningAlg::ALL {
        if let Err(err) = rotate(state, alg, at).await {
            tracing::error!(
                alg = alg.as_str(),
                "scheduled signing key rotation did not finish"
            );
            first.get_or_insert(err);
        }
    }
    first.map_or(Ok(()), Err)
}

/// Stores the successor of `alg`'s open key when that key is due at `at`. Nothing happens for a key that is not
/// due, for a pending key, or when another replica has already rotated it.
async fn rotate_if_due(
    state: &AppState,
    alg: SigningAlg,
    at: OffsetDateTime,
) -> Result<(), SigningError> {
    let tenant = &state.tenant.id;
    let rows = state.store.signing_keys(tenant, None).await?;
    let open = rows
        .iter()
        .find(|row| row.alg == alg.as_str() && row.retired_at.is_none())
        .ok_or(SigningError::NoActiveKey)?;
    let period = Duration::days(i64::from(state.config.key_rotation_days));
    let Some(activate_at) = next_activation(open, at, period) else {
        return Ok(());
    };
    let previous = open.kid.clone();
    let successor = successor_row(state, alg, Some(activate_at)).await?;
    let audit = rotation_audit(None, alg, &successor.kid, &previous, "scheduled");
    let outcome = state
        .store
        .rotate_signing_key(tenant, &previous, successor, RotationMode::Scheduled, audit)
        .await?;
    if matches!(outcome, KeyRotation::Rotated { .. }) {
        tracing::info!(alg = alg.as_str(), "scheduled signing key rotation stored");
    }
    Ok(())
}

/// Erases the private bytes of keys whose end is at or before `at` minus [`KEY_SKEW`].
async fn erase_ended(state: &AppState, at: OffsetDateTime) -> Result<(), SigningError> {
    let erased = state
        .store
        .erase_ended_private_keys(&state.tenant.id, at - KEY_SKEW)
        .await?;
    if !erased.is_empty() {
        tracing::info!(
            count = erased.len(),
            "private bytes of ended signing keys erased"
        );
    }
    Ok(())
}

/// A fresh key of `alg` for the successor of a rotation, sealed and ready for the store. `activate_at` is `None` for
/// a manual rotation, which the store starts at once; a scheduled rotation passes the activation [`next_activation`]
/// chose.
///
/// # Errors
///
/// Returns the generation errors of [`crate::crypto::signing::KeyService::generate_row`].
pub(crate) async fn successor_row(
    state: &AppState,
    alg: SigningAlg,
    activate_at: Option<OffsetDateTime>,
) -> Result<SigningKeyRow, SigningError> {
    let mut row = state.keyring.generate_row(alg).await?;
    if let Some(at) = activate_at {
        row.activate_at = at;
    }
    Ok(row)
}

/// The `key.rotate` event for one rotation. A manual rotation names its administrator as the actor, and a scheduled
/// one has none. The detail holds no key material.
pub(crate) fn rotation_audit(
    actor: Option<UserId>,
    alg: SigningAlg,
    kid: &str,
    previous_kid: &str,
    trigger: &str,
) -> AuditEvent {
    AuditEvent {
        actor,
        action: "key.rotate".to_owned(),
        detail: json!({
            "alg": alg.as_str(),
            "kid": kid,
            "previous_kid": previous_kid,
            "trigger": trigger,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The instant `period` after now, whole to the microsecond so the stores agree on it. Every key is due at it.
    fn due_instant(state: &AppState) -> OffsetDateTime {
        let now = OffsetDateTime::now_utc();
        let whole = now
            .replace_nanosecond(now.microsecond() * 1_000)
            .expect("a whole microsecond is a valid nanosecond");
        whole + Duration::days(i64::from(state.config.key_rotation_days))
    }

    #[tokio::test]
    async fn one_algorithm_failing_does_not_stop_the_other() {
        let (state, _dir) = crate::test_state().await;
        let at = due_instant(&state);
        let result = run_each(&state, at, async |state: &AppState, alg, at| {
            if alg == SigningAlg::Rs256 {
                Err(SigningError::CorruptKey)
            } else {
                rotate_if_due(state, alg, at).await
            }
        })
        .await;
        assert!(
            matches!(result, Err(SigningError::CorruptKey)),
            "the first failure is returned after every algorithm was tried"
        );

        let rows = state
            .store
            .signing_keys(&state.tenant.id, None)
            .await
            .expect("read the signing keys");
        let of = |alg: &str| rows.iter().filter(|row| row.alg == alg).count();
        assert!(
            of("ES256") == 2,
            "the ES256 key was rotated: its successor was stored"
        );
        assert!(
            of("RS256") == 1,
            "the RS256 key was not rotated after its failure"
        );
        let open_rs256 = rows
            .iter()
            .filter(|row| row.alg == "RS256" && row.retired_at.is_none())
            .count();
        assert!(open_rs256 == 1, "the RS256 key still has its open key");
    }

    #[tokio::test]
    async fn a_pass_that_is_not_due_changes_no_key() {
        let (state, _dir) = crate::test_state().await;
        let before = state
            .store
            .signing_keys(&state.tenant.id, None)
            .await
            .expect("read the signing keys");
        run_once(&state, OffsetDateTime::now_utc())
            .await
            .expect("a pass that is not due succeeds");
        let after = state
            .store
            .signing_keys(&state.tenant.id, None)
            .await
            .expect("read the signing keys");
        assert!(before == after, "a pass that is not due changes no key");
    }
}
