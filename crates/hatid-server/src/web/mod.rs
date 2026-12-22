//! Browser routes: first-run setup, passkey sign-in, the home page, and the embedded assets.
//!
//! Pages are askama templates, served under a strict CSP. Passkey ceremonies are JSON endpoints
//! that `assets/passkey.js` drives. Each ceremony's state is stored in the database under a random
//! ID and taken exactly once.

pub mod account;
pub mod assets;
pub mod csp;
pub mod device;
pub mod enroll;
pub mod password;
pub mod reset;
pub mod setup;
pub mod signin;

use std::fmt::Display;

use askama::Template;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router, middleware};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use time::Duration;
use uuid::Uuid;
use webauthn_rs::prelude::{CreationChallengeResponse, RegisterPublicKeyCredential};
use webauthn_rs_proto::extensions::RequestRegistrationExtensions;
use webauthn_rs_proto::options::{AuthenticatorSelectionCriteria, ResidentKeyRequirement};

use axum::http::{HeaderMap, HeaderValue, header};

use crate::AppState;
use crate::session::SessionUser;
use crate::store::CeremonyRow;
use hatid::UserId;

/// Asks the authenticator for a resident (discoverable) credential, and for the `credProps` output
/// so the server can tell whether one was kept. Sign-in finds a passkey without a username, so a
/// credential that is not resident could never sign in.
pub fn require_resident_key(options: &mut CreationChallengeResponse) {
    let key = &mut options.public_key;
    let selection = key
        .authenticator_selection
        .get_or_insert_with(AuthenticatorSelectionCriteria::default);
    selection.resident_key = Some(ResidentKeyRequirement::Required);
    selection.require_resident_key = true;

    let extensions = key.extensions.get_or_insert(RequestRegistrationExtensions {
        cred_protect: None,
        uvm: None,
        cred_props: None,
        min_pin_length: None,
        hmac_create_secret: None,
    });
    extensions.cred_props = Some(true);
}

/// True when the authenticator reported that it did not keep a resident credential. An authenticator
/// that reports nothing is not treated as non-resident: the request already required one.
#[must_use]
pub fn reports_non_resident(credential: &RegisterPublicKeyCredential) -> bool {
    credential
        .extensions
        .cred_props
        .as_ref()
        .and_then(|props| props.rk)
        == Some(false)
}

/// How long a passkey ceremony may run from its start request to its finish request.
const CEREMONY_TTL: Duration = Duration::minutes(5);
/// The most abandoned ceremonies one start request reaps, so cleanup cost stays bounded.
const CEREMONY_CLEANUP_BATCH: u32 = 100;

/// Shown when a setup link is unknown, used, or past its hour.
pub(crate) const SETUP_LINK_INVALID: &str = "This setup link is invalid or expired. Run hatid-server setup-link on the server to get a new one.";

/// Shown when a ceremony is unknown, already finished, or past its five minutes.
pub(crate) const CEREMONY_EXPIRED: &str =
    "That step took too long or was already used. Start again.";

const INTERNAL_MESSAGE: &str = "The server could not finish this request. Try again.";

/// Shown when every password-hashing slot is busy. The request did nothing, so the browser may retry.
const BUSY_MESSAGE: &str = "The server is busy with other sign-ins. Wait a moment and try again.";

/// The complete router for the browser surface, with the CSP and header layer on every response.
pub fn router(state: AppState) -> Router {
    // The browser IP gate. It runs before any extractor, so a malformed attempt is counted too.
    let gate = || middleware::from_fn_with_state(state.clone(), crate::rate_limit::ip_gate);
    Router::new()
        .route("/", get(home))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/setup", get(setup::page).post(setup::form_fallback))
        .route(
            "/setup/passkey/start",
            post(setup::start).route_layer(gate()),
        )
        .route(
            "/setup/passkey/finish",
            post(setup::finish).route_layer(gate()),
        )
        .route("/enroll", get(enroll::page).post(enroll::form_fallback))
        .route(
            "/enroll/passkey/start",
            post(enroll::start).route_layer(gate()),
        )
        .route(
            "/enroll/passkey/finish",
            post(enroll::finish).route_layer(gate()),
        )
        .route("/signin", get(signin::page))
        .route(
            "/signin/passkey/start",
            post(signin::start).route_layer(gate()),
        )
        .route(
            "/signin/passkey/finish",
            post(signin::finish).route_layer(gate()),
        )
        .route("/reset", get(reset::page).post(reset::form_fallback))
        .route(
            "/reset/passkey/start",
            post(reset::start).route_layer(gate()),
        )
        .route(
            "/reset/passkey/finish",
            post(reset::finish).route_layer(gate()),
        )
        .route(
            "/device",
            get(device::page)
                .post(device::submit_code)
                .fallback(device::code_not_allowed)
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    device::gate_posts,
                )),
        )
        .route(
            "/device/decision",
            post(device::decide)
                .fallback(device::decision_not_allowed)
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    device::gate_posts,
                )),
        )
        .route(
            "/signin/password",
            post(password::signin::finish).route_layer(gate()),
        )
        .route(
            "/enroll/password/start",
            post(password::link::enroll_start).route_layer(gate()),
        )
        .route(
            "/enroll/password/finish",
            post(password::link::enroll_finish).route_layer(gate()),
        )
        .route(
            "/reset/password/start",
            post(password::link::reset_start).route_layer(gate()),
        )
        .route(
            "/reset/password/finish",
            post(password::link::reset_finish).route_layer(gate()),
        )
        .route("/account", get(account::page))
        .route(
            "/account/password/start",
            post(password::account::start).route_layer(gate()),
        )
        .route(
            "/account/password/finish",
            post(password::account::finish).route_layer(gate()),
        )
        .route(
            "/account/password/remove",
            post(password::account::remove).route_layer(gate()),
        )
        .route(
            "/account/passkeys/start",
            post(account::add_start).route_layer(gate()),
        )
        .route(
            "/account/passkeys/finish",
            post(account::add_finish).route_layer(gate()),
        )
        .route("/account/passkeys/remove", post(account::remove))
        .route(
            "/account/sessions/revoke-all",
            post(account::revoke_all_sessions),
        )
        .route(
            "/account/sessions/{session}/revoke",
            post(account::revoke_session),
        )
        .route(
            "/signout",
            get(account::sign_out_page).post(account::sign_out),
        )
        .route("/assets/{name}", get(assets::serve))
        .merge(crate::oidc::router(&state))
        .merge(crate::admin_api::router())
        .fallback(not_found)
        .layer(middleware::from_fn(csp::apply))
        .with_state(state)
}

/// Whether a request names this server's own origin in `Origin`. Browsers send `Origin` on every
/// cross-site and same-site POST, so a state-changing request from another page, or one with no origin
/// at all, does not pass. A `SameSite=Lax` session cookie already stays off cross-site POSTs; this check
/// covers the rest, including requests from other browsers' tools.
pub(crate) fn same_origin(state: &AppState, headers: &HeaderMap) -> bool {
    let expected = state.config.issuer.origin().ascii_serialization();
    headers
        .get(axum::http::header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|origin| origin == expected)
}

/// The message page shared by every error and status screen.
#[derive(Template)]
#[template(path = "message.html")]
struct MessagePage {
    title: String,
    heading: String,
    message: String,
}

/// Renders a template as an HTML response with `status`.
pub(crate) fn render<T: Template>(status: StatusCode, page: &T) -> Response {
    match page.render() {
        Ok(html) => (status, Html(html)).into_response(),
        // The template is fixed at build time, so this only happens on a bug. Avoid rendering
        // another template here, which could fail the same way.
        Err(err) => {
            tracing::error!(error = %err, "template failed to render");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// A message page with `heading` as its title and heading.
pub(crate) fn message_page(status: StatusCode, heading: &str, message: &str) -> Response {
    render(
        status,
        &MessagePage {
            title: heading.to_owned(),
            heading: heading.to_owned(),
            message: message.to_owned(),
        },
    )
}

/// An HTML page for an unexpected failure. The cause is logged, not shown.
pub(crate) fn internal_error(err: impl Display) -> Response {
    tracing::error!(error = %err, "request failed");
    message_page(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Something went wrong",
        INTERNAL_MESSAGE,
    )
}

async fn home(user: Option<SessionUser>) -> Response {
    match user {
        Some(user) => render(
            StatusCode::OK,
            &MessagePage {
                title: "hatid".to_owned(),
                heading: "Signed in".to_owned(),
                message: format!("Signed in as {}", user.username),
            },
        ),
        None => Redirect::to("/signin").into_response(),
    }
}

/// Liveness probe for container runtimes and load balancers. It reads no store and needs no
/// session, so it answers even while the database is slow.
async fn healthz() -> &'static str {
    "ok"
}

/// How long the readiness probe waits for the database before it answers not ready.
pub const READY_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// Readiness for load balancers and the container health check. It asks the live database one
/// trivial question, bounded by [`READY_BUDGET`]. It writes nothing, charges no rate limit, and
/// answers 200 with `ready` or 503 with `not ready`, never cached.
async fn readyz(State(state): State<AppState>) -> Response {
    let ready = match tokio::time::timeout(READY_BUDGET, state.store.ping()).await {
        Ok(Ok(())) => true,
        // The error is not logged: a failed query can carry connection or account detail, and
        // probes repeat, so the warning stays fixed.
        Ok(Err(_)) => {
            tracing::warn!("readiness check failed; the database did not answer");
            false
        }
        Err(_) => {
            tracing::warn!("readiness check timed out");
            false
        }
    };
    let (status, body) = if ready {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready")
    };
    (status, [(header::CACHE_CONTROL, "no-store")], body).into_response()
}

async fn not_found() -> Response {
    message_page(
        StatusCode::NOT_FOUND,
        "Not found",
        "There is nothing at this address.",
    )
}

/// A JSON error for the passkey endpoints. `assets/passkey.js` shows `message` to the user.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
    /// Whole seconds before a retry may succeed. Set only on a rate-limit refusal.
    retry_after: Option<u64>,
}

impl ApiError {
    #[must_use]
    pub fn new(status: StatusCode, message: &str) -> Self {
        Self {
            status,
            message: message.to_owned(),
            retry_after: None,
        }
    }

    /// A rate-limit refusal: 429, the fixed message, and a `Retry-After` of `seconds`.
    #[must_use]
    pub fn throttled(seconds: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: crate::rate_limit::THROTTLED_MESSAGE.to_owned(),
            retry_after: Some(seconds),
        }
    }

    /// A busy refusal: 503 with the fixed message and a `Retry-After` of two seconds. Hashing slots are
    /// full, so the request did nothing and may be sent again.
    #[must_use]
    pub fn busy() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: BUSY_MESSAGE.to_owned(),
            retry_after: Some(2),
        }
    }

    /// A generic 500 whose log line is only `label`, a fixed description chosen by the caller. Use it
    /// where the raw error could carry input, stored state or database detail.
    pub fn internal_labeled(label: &'static str) -> Self {
        tracing::error!(failure = label, "request failed");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_MESSAGE)
    }

    /// Logs the cause and returns a generic 500. The cause never reaches the response.
    pub fn internal(err: impl Display) -> Self {
        tracing::error!(error = %err, "request failed");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL_MESSAGE)
    }
}

impl From<crate::store::StoreError> for ApiError {
    fn from(err: crate::store::StoreError) -> Self {
        Self::internal(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(json!({ "error": self.message }))).into_response();
        let headers = response.headers_mut();
        // Every error is for this request only, so no cache may keep it.
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(seconds) = self.retry_after {
            headers.insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

/// The JSON body that starts a ceremony: its ID, and the options the browser needs.
#[derive(Serialize)]
pub struct Started<T> {
    ceremony_id: Uuid,
    options: T,
}

/// Stores a ceremony's state under a fresh random ID that expires after [`CEREMONY_TTL`].
pub(crate) async fn put_ceremony(
    state: &AppState,
    kind: &str,
    value: &impl Serialize,
) -> Result<Uuid, ApiError> {
    let id = Uuid::new_v4();
    store_ceremony(state, id, kind, value, None).await?;
    Ok(id)
}

/// Stores a ceremony under `id` with the same lifetime and reaping as [`put_ceremony`]. A ceremony
/// with a `user` is removed with that user's other ceremonies when the user is reset, disabled or
/// deleted.
pub(crate) async fn store_ceremony(
    state: &AppState,
    id: Uuid,
    kind: &str,
    value: &impl Serialize,
    user: Option<UserId>,
) -> Result<(), ApiError> {
    let state_json = serde_json::to_string(value)
        .map_err(|_| ApiError::internal_labeled("ceremony state could not be encoded"))?;
    // Abandoned ceremonies are never taken, so each start reaps a bounded batch of expired ones.
    // A cleanup failure is logged and does not stop the new ceremony.
    if let Err(err) = state
        .store
        .delete_expired_ceremonies(
            &state.tenant.id,
            crate::store::now(),
            CEREMONY_CLEANUP_BATCH,
        )
        .await
    {
        tracing::warn!(error = %err, "cannot reap expired WebAuthn ceremonies");
    }
    state
        .store
        .put_ceremony(CeremonyRow {
            id,
            tenant_id: state.tenant.id.clone(),
            kind: kind.to_owned(),
            state_json,
            user_id: user,
            expires_at: crate::store::now() + CEREMONY_TTL,
        })
        .await
        .map_err(|_| ApiError::internal_labeled("ceremony could not be stored"))?;
    Ok(())
}

/// Takes a ceremony exactly once. A ceremony that is missing, expired, or of another kind is
/// reported as expired, so a replayed finish request gets nothing.
pub(crate) async fn take_ceremony<T: DeserializeOwned>(
    state: &AppState,
    kind: &str,
    id: Uuid,
) -> Result<T, ApiError> {
    match state
        .store
        .take_ceremony(&state.tenant.id, id, kind)
        .await?
    {
        Some(row) => serde_json::from_str(&row.state_json).map_err(ApiError::internal),
        None => Err(ApiError::new(StatusCode::GONE, CEREMONY_EXPIRED)),
    }
}

/// The text form of a WebAuthn credential ID, as stored in `passkeys.credential_id`.
pub(crate) fn encode_credential_id(id: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(id)
}
