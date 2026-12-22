//! `/api/v1/keys`: the tenant's signing keys, and a manual rotation of the key that signs now. Every route takes
//! an [`AdminPrincipal`], so only administrators reach them, and the router marks every response `no-store`.
//!
//! The list is the stored rows, newest first, each with its status from [`key_status`] at the moment of the read.
//! A rotation is refused before any key is generated unless the named key is the one that signs at this moment.
//! The store then repeats that check under its own lock, so a race still ends with exactly one refusal or one
//! success. Its erasure and its `key.rotate` event are one transaction.

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use hatid::admin::{RotateKeyResponse, SigningKey};
use time::OffsetDateTime;

use super::Failure;
use super::auth::AdminPrincipal;
use super::users;
use crate::AppState;
use crate::crypto::key_material::SigningAlg;
use crate::crypto::signing::{KEY_PUBLISH_AFTER, key_status};
use crate::key_rotation::{rotation_audit, successor_row};
use crate::store::{KeyRotation, RotationMode, SigningKeyRow, StoreError, signing_row};

/// Shown when a route names no key of the tenant.
const NO_SUCH_KEY: &str = "no signing key of this tenant has that ID";
/// Shown when the named key does not sign now, so it cannot be rotated.
const NOT_CURRENT: &str = "only the key that signs now can be rotated; list the keys and rotate the one whose status is signing";

/// `GET /api/v1/keys`: every signing key of the tenant as stored, newest first by creation time and then by `kid`.
///
/// # Errors
///
/// Returns 401 or 403 for an administrator refusal, and 500 when the keys cannot be read.
pub(crate) async fn list(
    _admin: AdminPrincipal,
    State(state): State<AppState>,
) -> Result<Json<Vec<SigningKey>>, Failure> {
    let rows = state
        .store
        .signing_keys(&state.tenant.id, None)
        .await
        .map_err(Failure::internal)?;
    let at = OffsetDateTime::now_utc();
    let mut newest_first: Vec<&SigningKeyRow> = rows.iter().collect();
    newest_first
        .sort_by(|left, right| (right.created_at, &right.kid).cmp(&(left.created_at, &left.kid)));
    let keys = newest_first
        .into_iter()
        .map(|row| view(row, &rows, at))
        .collect();
    Ok(Json(keys))
}

/// `POST /api/v1/keys/{kid}/rotate`: makes a new key sign at once and ends the named key. The body is empty.
/// The named key must be the one that signs now. The response carries the new key and the key it replaced, built
/// from the rows the store committed. No read follows the commit, so a committed rotation is always answered with
/// its own rows.
///
/// # Errors
///
/// Returns 400 for a malformed path, 401 or 403 for an administrator refusal, 404 for an unknown key, 409 when
/// the key does not sign now (or a concurrent rotation won), and 500 on a storage failure before the commit.
pub(crate) async fn rotate(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<RotateKeyResponse>, Failure> {
    let Path(kid) = path.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    let tenant = state.tenant.id.clone();
    let rows = state
        .store
        .signing_keys(&tenant, None)
        .await
        .map_err(Failure::internal)?;
    let named = rows
        .iter()
        .find(|row| row.kid == kid)
        .ok_or_else(|| Failure::not_found(NO_SUCH_KEY))?;
    let alg = SigningAlg::parse(&named.alg)
        .ok_or_else(|| Failure::internal("a stored signing key has an unknown algorithm"))?;
    let now = OffsetDateTime::now_utc();
    if signing_row(&rows, &named.alg, now).map(|row| row.kid.as_str()) != Some(kid.as_str()) {
        return Err(Failure::conflict(NOT_CURRENT));
    }

    let successor = successor_row(&state, alg, None)
        .await
        .map_err(Failure::internal)?;
    let successor_kid = successor.kid.clone();
    let audit = rotation_audit(
        Some(admin.user_id.clone()),
        alg,
        &successor_kid,
        &kid,
        "manual",
    );
    let outcome = state
        .store
        .rotate_signing_key(
            &tenant,
            &kid,
            successor,
            RotationMode::Now(&admin.authority),
            audit,
        )
        .await
        .map_err(rotate_failure)?;
    // The response comes only from the rows the commit returned. A read after the commit could fail, and it could
    // show a later state than the rotation that was just made, so none is made.
    let KeyRotation::Rotated { key, replaced } = outcome else {
        return Err(Failure::conflict(NOT_CURRENT));
    };
    Ok(Json(committed_response(
        &rows,
        &key,
        &replaced,
        OffsetDateTime::now_utc(),
    )))
}

/// The API view of one stored key at `at`. Its status is judged against every row of the tenant. The end fields are
/// absent while the key has no end, and `published_until` is the end plus the publication window.
fn view(row: &SigningKeyRow, all: &[SigningKeyRow], at: OffsetDateTime) -> SigningKey {
    SigningKey {
        kid: row.kid.clone(),
        alg: row.alg.clone(),
        status: key_status(row, all, at).as_str().to_owned(),
        created_at: row.created_at,
        activates_at: row.activate_at,
        signing_ends_at: row.retired_at,
        published_until: row.retired_at.map(|end| end + KEY_PUBLISH_AFTER),
    }
}

/// The response for a rotation that committed. `before` holds the tenant's rows as read before the rotation, and
/// `key` and `replaced` are the rows the store committed. Statuses are judged at `at` against the rows as the
/// commit left them.
fn committed_response(
    before: &[SigningKeyRow],
    key: &SigningKeyRow,
    replaced: &SigningKeyRow,
    at: OffsetDateTime,
) -> RotateKeyResponse {
    let rows = committed_rows(before, key, replaced);
    RotateKeyResponse {
        key: view(key, &rows, at),
        replaced: view(replaced, &rows, at),
    }
}

/// The tenant's rows as the rotation's transaction left them. The transaction ends every other key of the
/// algorithm that was open or ended after the successor starts, and sets that end to the successor's activation.
/// The rows read before the commit are changed the same way here, and the two committed rows replace their old
/// copies, so the statuses match the store without another read.
fn committed_rows(
    before: &[SigningKeyRow],
    key: &SigningKeyRow,
    replaced: &SigningKeyRow,
) -> Vec<SigningKeyRow> {
    let mut rows: Vec<SigningKeyRow> = before
        .iter()
        .filter(|row| row.kid != key.kid && row.kid != replaced.kid)
        .map(|row| {
            let mut row = row.clone();
            if row.alg == key.alg && row.retired_at.is_none_or(|end| end > key.activate_at) {
                row.retired_at = Some(key.activate_at);
            }
            row
        })
        .collect();
    rows.push(replaced.clone());
    rows.push(key.clone());
    rows
}

/// Maps a store error from a rotation. A conflict keeps the store's fixed message, a missing key is a 404, and a
/// refused administrator authority is a 403 with no store detail.
fn rotate_failure(err: StoreError) -> Failure {
    match err {
        StoreError::Conflict(message) => Failure::conflict(&message),
        StoreError::NotFound => Failure::not_found(NO_SUCH_KEY),
        other => users::lifecycle_failure(other),
    }
}

#[cfg(test)]
mod tests {
    use hatid::TenantId;
    use time::Duration;
    use uuid::Uuid;

    use super::*;

    /// The instant `hours` after the epoch, so every row in a test is at a fixed, readable time.
    fn at(hours: i64) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::hours(hours)
    }

    /// A stored row that holds its private bytes, unless a case clears them the way the commit does.
    fn row(
        kid: &str,
        alg: &str,
        activate: OffsetDateTime,
        retired: Option<OffsetDateTime>,
    ) -> SigningKeyRow {
        SigningKeyRow {
            kid: kid.to_owned(),
            tenant_id: TenantId(Uuid::nil()),
            alg: alg.to_owned(),
            sealed_private_key: vec![1],
            public_jwk_json: "{}".to_owned(),
            created_at: activate,
            activate_at: activate,
            retired_at: retired,
            sealed_public_jwk: Some(vec![2]),
        }
    }

    #[test]
    fn a_committed_rotation_is_judged_without_a_stale_pending_key() {
        // The named key signs until hour 1, and a scheduled key was pending for hour 2. The rotation at hour 1
        // closes that pending key too. Read before the commit it would hold the window at hour 2, so the
        // successor's status must come from the rows as the commit left them.
        let before = vec![
            row("old", "ES256", at(0), None),
            row("pending", "ES256", at(2), None),
            row("rs", "RS256", at(0), None),
        ];
        let key = row("new", "ES256", at(1), None);
        let mut replaced = row("old", "ES256", at(0), Some(at(1)));
        replaced.sealed_private_key = Vec::new();

        let response = committed_response(&before, &key, &replaced, at(2));

        assert_eq!(
            response.key.status, "signing",
            "the committed successor signs at hour 2, even though a stale pending key starts then"
        );
        assert_eq!(
            response.replaced.status, "logout_only",
            "the replaced key has stopped signing for longer than its publication window"
        );
        assert_eq!(
            response.key.signing_ends_at, None,
            "the successor has no end"
        );
        assert!(
            response.replaced.signing_ends_at == Some(at(1)),
            "the replaced key ends when the successor starts"
        );
    }

    #[test]
    fn the_replaced_key_is_published_for_fifteen_minutes_after_it_stops_signing() {
        let before = vec![row("old", "ES256", at(0), None)];
        let key = row("new", "ES256", at(1), None);
        let mut replaced = row("old", "ES256", at(0), Some(at(1)));
        replaced.sealed_private_key = Vec::new();

        let inside = committed_response(&before, &key, &replaced, at(1) + Duration::minutes(14));
        assert_eq!(inside.key.status, "signing", "the successor signs");
        assert_eq!(inside.replaced.status, "published", "inside the window");
        assert!(
            inside.replaced.published_until == Some(at(1) + Duration::minutes(15)),
            "published until fifteen minutes after it stops signing"
        );

        let after = committed_response(&before, &key, &replaced, at(1) + Duration::minutes(15));
        assert_eq!(
            after.replaced.status, "logout_only",
            "after the window only logout hints verify"
        );
    }
}
