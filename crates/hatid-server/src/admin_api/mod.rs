//! The admin API: JSON routes under `/api/v1` for administrators, authenticated by a bearer access
//! token.
//!
//! A request is an administrator's when its access token verifies, its subject is a user of the
//! tenant, it carries the `hatid:admin` scope, and the subject is a current member of `hatid-admins`
//! in the database. Membership is read from the store on every request, never from a claim.
//!
//! Every failure is an [`ApiError`] JSON body. A store failure is logged and reported as a generic
//! 500, so its cause never reaches the client.

pub mod audit;
pub mod auth;
pub mod client_validation;
pub mod clients;
pub mod groups;
pub mod keys;
pub mod sessions;
pub mod users;

use std::fmt::Display;

use axum::Json;
use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use hatid::admin::ApiError;

use crate::AppState;

/// The admin routes. They are merged into the browser router, so they share its state.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/whoami", get(auth::whoami))
        .route("/api/v1/users", get(users::list).post(users::create))
        .route(
            "/api/v1/users/{id}",
            get(users::show).patch(users::update).delete(users::delete),
        )
        .route("/api/v1/users/{id}/disable", post(users::disable))
        .route("/api/v1/users/{id}/enable", post(users::enable))
        .route(
            "/api/v1/users/{id}/enrollment",
            post(users::reissue_enrollment),
        )
        .route("/api/v1/users/{id}/reset", post(users::issue_reset))
        .merge(session_routes())
        .merge(audit_routes())
        .merge(key_routes())
        .route("/api/v1/clients", get(clients::list).post(clients::create))
        .route(
            "/api/v1/clients/{id}",
            get(clients::show)
                .patch(clients::update)
                .delete(clients::delete),
        )
        .route(
            "/api/v1/clients/{id}/rotate-secret",
            post(clients::rotate_secret),
        )
        .route("/api/v1/groups", get(groups::list).post(groups::create))
        .route(
            "/api/v1/groups/{id}",
            get(groups::show)
                .patch(groups::rename)
                .delete(groups::delete),
        )
        .route("/api/v1/groups/{id}/members", get(groups::members))
        .route(
            "/api/v1/groups/{id}/members/{user}",
            put(groups::add_member).delete(groups::remove_member),
        )
}

/// The session routes. Their responses and refusals are marked `Cache-Control: no-store`, including the
/// extractor's 401 and 403, so no cache keeps a user's session list or an end's outcome.
fn session_routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/users/{id}/sessions", get(sessions::list))
        .route(
            "/api/v1/users/{id}/sessions/revoke-all",
            post(sessions::revoke_all),
        )
        .route(
            "/api/v1/users/{id}/sessions/{session}",
            delete(sessions::revoke),
        )
        .route_layer(axum::middleware::from_fn(sessions::no_store))
}

/// The signing-key routes. Their responses and refusals are marked `Cache-Control: no-store`, through the same
/// layer the session routes use, so no cache keeps the key list or a rotation's outcome.
fn key_routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/keys", get(keys::list))
        .route("/api/v1/keys/{kid}/rotate", post(keys::rotate))
        .route_layer(axum::middleware::from_fn(sessions::no_store))
}

/// The audit route. Its responses and refusals are marked `Cache-Control: no-store`, including the extractor's
/// 401 and 403, through the same layer the session routes use.
fn audit_routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/audit", get(audit::list))
        .route_layer(axum::middleware::from_fn(sessions::no_store))
}

/// A failed admin API request: its status, its JSON body, and whether it carries the bearer
/// challenge.
#[derive(Debug)]
pub struct Failure {
    status: StatusCode,
    body: ApiError,
    bearer_challenge: bool,
}

impl Failure {
    /// No usable access token: missing, not a bearer credential, not verifiable as this issuer's
    /// access token, or naming no user of this tenant.
    pub(crate) fn unauthorized() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            body: api_error("unauthorized", "a valid access token is required"),
            bearer_challenge: true,
        }
    }

    /// A valid token that does not grant administration: no `hatid:admin` scope, or a subject who
    /// is not a current member of `hatid-admins`.
    pub(crate) fn forbidden() -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            body: api_error(
                "forbidden",
                "this endpoint needs an administrator token with the hatid:admin scope",
            ),
            bearer_challenge: false,
        }
    }

    /// The request body is not JSON of the expected shape.
    pub(crate) fn invalid_request(message: &str) -> Self {
        Self::with(StatusCode::BAD_REQUEST, "invalid_request", message)
    }

    /// The request is well formed, but a field breaks a rule.
    pub(crate) fn validation(message: &str) -> Self {
        Self::with(StatusCode::UNPROCESSABLE_ENTITY, "validation", message)
    }

    /// The write clashes with existing data.
    pub(crate) fn conflict(message: &str) -> Self {
        Self::with(StatusCode::CONFLICT, "conflict", message)
    }

    /// No user of this tenant has the ID named in the request.
    pub(crate) fn not_found(message: &str) -> Self {
        Self::with(StatusCode::NOT_FOUND, "not_found", message)
    }

    /// A storage failure. The cause is logged, not sent.
    pub(crate) fn internal(err: impl Display) -> Self {
        tracing::error!(error = %err, "admin API request failed");
        Self::with(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "The server could not finish this request. Try again.",
        )
    }

    fn with(status: StatusCode, error: &str, message: &str) -> Self {
        Self {
            status,
            body: api_error(error, message),
            bearer_challenge: false,
        }
    }
}

/// A success response that carries a one-time enrollment link. The body holds a live credential, so
/// it is marked `Cache-Control: no-store` and is never kept by a cache.
pub(crate) fn no_store_json<T: serde::Serialize>(status: StatusCode, body: T) -> Response {
    let mut response = (status, Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Builds an [`ApiError`] body from string slices.
fn api_error(error: &str, message: &str) -> ApiError {
    ApiError {
        error: error.to_owned(),
        message: message.to_owned(),
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(self.body)).into_response();
        if self.bearer_challenge {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}
