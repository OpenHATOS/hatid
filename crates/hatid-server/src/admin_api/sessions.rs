//! The session routes: an administrator lists a user's browser sessions, ends one of them, or ends all of
//! them. Every route takes an [`AdminPrincipal`], and each change carries the administrator's
//! [`AdminAuthority`] into the store, which checks it again under the lifecycle lock.
//!
//! Sessions are named by their public ID only. A cookie value and its stored hash are never reported. A
//! user who is disabled can still be listed and ended. No rule stops an administrator from ending her own
//! sessions.

use axum::extract::Request;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use hatid::admin::{
    AdminSession, RevokeAllSessionsResponse, RevokeSessionResponse, SessionRevokeOutcome,
};
use hatid::{SessionId, UserId};
use serde_json::json;
use uuid::Uuid;

use super::auth::AdminPrincipal;
use super::users::{NO_SUCH_USER, lifecycle_failure, user_id_from};
use super::{Failure, no_store_json};
use crate::AppState;
use crate::store::{AuditEvent, SessionActor, SessionRevocation, SessionSummary, StoreError};

/// Shown when a session route names no session of the user, in this tenant.
const NO_SUCH_SESSION: &str = "this user has no session with that ID";

/// `GET /api/v1/users/{id}/sessions`: the user's sessions that are not ended. An expired session that still
/// holds a live code or refresh token is listed as inactive. An unknown user is 404.
///
/// # Errors
///
/// Returns 400 for an ID that is not a UUID, 404 for an unknown user, 403 or 401 for a refused token, and
/// 500 on a storage failure.
pub(crate) async fn list(
    _admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Response, Failure> {
    let user = user_id_from(path)?;
    require_user(&state, &user).await?;
    let rows = state
        .store
        .list_sessions(&state.tenant.id, &user, None)
        .await
        .map_err(Failure::internal)?;
    let sessions: Vec<AdminSession> = rows.iter().map(to_api).collect();
    Ok(no_store_json(StatusCode::OK, sessions))
}

/// `DELETE /api/v1/users/{id}/sessions/{session}`: ends one session of the user, with its unused codes and
/// current refresh tokens. A session that was already ended answers `already_ended` with zero counts and
/// writes no event. Expiry is not an end: an expired session that was never ended answers `revoked`.
///
/// # Errors
///
/// Returns 400 for an ID that is not a UUID, 404 for an unknown user or a session the user does not have, 403
/// when the store refuses the administrator's authority, and 500 on a storage failure.
pub(crate) async fn revoke(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<(Uuid, Uuid)>, PathRejection>,
) -> Result<Response, Failure> {
    let Path((user_id, session_id)) =
        path.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    let user = UserId(user_id);
    let session = SessionId(session_id);
    let audit = AuditEvent {
        actor: Some(admin.user_id.clone()),
        action: "user.session.revoke".to_owned(),
        detail: json!({ "user_id": user.to_string(), "session_id": session.to_string() }),
    };
    let outcome = state
        .store
        .revoke_session_audited(
            &state.tenant.id,
            &user,
            session.0,
            SessionActor::Admin(&admin.authority),
            audit,
        )
        .await
        .map_err(lifecycle_failure)?;
    let (outcome, auth_codes, refresh_tokens) = match outcome {
        SessionRevocation::Revoked(end) => (
            SessionRevokeOutcome::Revoked,
            end.auth_codes,
            end.refresh_tokens,
        ),
        SessionRevocation::AlreadyEnded => (SessionRevokeOutcome::AlreadyEnded, 0, 0),
        SessionRevocation::NotFound => return Err(Failure::not_found(NO_SUCH_SESSION)),
        SessionRevocation::Refused => return Err(lifecycle_failure(StoreError::Forbidden)),
    };
    Ok(no_store_json(
        StatusCode::OK,
        RevokeSessionResponse {
            id: session,
            outcome,
            auth_codes,
            refresh_tokens,
        },
    ))
}

/// `POST /api/v1/users/{id}/sessions/revoke-all`: ends every session of the user, spends every unused code and
/// revokes every current refresh token of the user. It bumps the user's access generation, so the admin API and
/// `/userinfo` refuse each access token the user holds from now on; an offline check still accepts one until it
/// expires. It is audited on every successful call, even when nothing was live. A fresh sign-in works again.
///
/// # Errors
///
/// Returns 400 for an ID that is not a UUID, 404 for an unknown user, 403 when the store refuses the
/// administrator's authority, and 500 on a storage failure.
pub(crate) async fn revoke_all(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Response, Failure> {
    let user = user_id_from(path)?;
    let audit = AuditEvent {
        actor: Some(admin.user_id.clone()),
        action: "user.sessions.revoke_all".to_owned(),
        detail: json!({ "user_id": user.to_string() }),
    };
    let outcome = state
        .store
        .revoke_user_sessions_audited(
            &state.tenant.id,
            &user,
            SessionActor::Admin(&admin.authority),
            audit,
        )
        .await
        .map_err(lifecycle_failure)?;
    let Some(ended) = outcome else {
        return Err(Failure::not_found(NO_SUCH_USER));
    };
    Ok(no_store_json(
        StatusCode::OK,
        RevokeAllSessionsResponse {
            sessions: ended.sessions,
            auth_codes: ended.auth_codes,
            refresh_tokens: ended.refresh_tokens,
            access_generation_bumped: true,
        },
    ))
}

/// Marks every response of the session routes `Cache-Control: no-store`, including refusals made before a
/// handler runs.
pub(crate) async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Refuses a user the tenant does not have, with the same 404 the user routes give.
async fn require_user(state: &AppState, user: &UserId) -> Result<(), Failure> {
    state
        .store
        .get_user(&state.tenant.id, user)
        .await
        .map_err(Failure::internal)?
        .map(|_| ())
        .ok_or_else(|| Failure::not_found(NO_SUCH_USER))
}

fn to_api(row: &SessionSummary) -> AdminSession {
    AdminSession {
        id: SessionId(row.public_id),
        created_at: row.created_at,
        expires_at: row.expires_at,
        active: row.active,
        current: row.current,
    }
}
