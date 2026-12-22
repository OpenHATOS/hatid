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
/// The named key must be the one that signs now. The response carries the new key and the key it replaced, with
/// their statuses read after the rotation committed.
///
/// # Errors
///
/// Returns 400 for a malformed path, 401 or 403 for an administrator refusal, 404 for an unknown key, 409 when
/// the key does not sign now (or a concurrent rotation won), and 500 on a storage failure. A failed read after
/// the rotation committed is also a 500; the rotation is then in the audit trail.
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
    if matches!(outcome, KeyRotation::NotCurrent) {
        return Err(Failure::conflict(NOT_CURRENT));
    }

    let after = state
        .store
        .signing_keys(&tenant, None)
        .await
        .map_err(Failure::internal)?;
    let at = OffsetDateTime::now_utc();
    Ok(Json(RotateKeyResponse {
        key: find_view(&after, &successor_kid, at)?,
        replaced: find_view(&after, &kid, at)?,
    }))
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

/// The view of the key `kid` in `rows`. A key that the same transaction just stored is always present, so its
/// absence is a server error.
fn find_view(rows: &[SigningKeyRow], kid: &str, at: OffsetDateTime) -> Result<SigningKey, Failure> {
    rows.iter()
        .find(|row| row.kid == kid)
        .map(|row| view(row, rows, at))
        .ok_or_else(|| Failure::internal("a rotated signing key is missing after the rotation"))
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
