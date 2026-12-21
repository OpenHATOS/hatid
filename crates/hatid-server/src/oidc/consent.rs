//! `GET` and `POST` `/consent/{id}`: the page that asks a signed-in user to allow or deny one validated authorization
//! request, and the decision that answers it.
//!
//! The page only shows the request. It reads the store's read-only view for the browser's own live session, and it
//! approves nothing. The page shows the client's escaped name and identifier and the scopes the user is granted. It
//! carries no state, nonce, PKCE value, redirect URI, cookie or hash. Its form holds one field, `decision`, and it
//! posts to the request's own path, which carries the opaque ID.
//!
//! The decision is a `POST` from this server's own origin, and that check runs before anything is read or changed.
//! It must carry exactly one `decision` of `approve` or `deny`, and it decides the request for the browser's own live
//! session, once. An approval makes its authorization code here, from fresh random bytes, and keeps only the code's
//! hash in the store. The store decides under its own locks, so the code and the redirect are answered only for a
//! request that still matches the current registration. Denial is answered by the same store call, so a changed
//! scope does not block it.
//!
//! Every refusal is a local page with no `Location`, and it never repeats what was sent. `Location` is set only by the
//! store's answer, through the authorization endpoint's own redirect builders. Every answer is `no-store`. The page
//! sends `same-origin` so its form POST keeps the origin the check needs, and its policy admits only the origin of the
//! redirect URI, through [`csp::with_callback_origin`]. Any doubt fails closed to a local page.

use askama::Template;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use uuid::Uuid;

use super::authorize::{code_redirect, error_redirect};
use super::no_store;
use super::redirect::canonical_origin;
use crate::AppState;
use crate::session::{SessionUser, current_user, random_value};
use crate::store::{ConsentDecision, ConsentOutcome, SecretHash, StoreError};
use crate::web::csp;
use crate::web::{internal_error, message_page, render, same_origin};

/// Shown for a request that is unknown, expired, of another session or user, or whose registration changed. It
/// names nothing the browser sent.
const UNAVAILABLE: &str =
    "This sign-in request is no longer available. Start the sign-in again from the application.";
/// Shown for a decision form that is not exactly one `decision` of `approve` or `deny`.
const INVALID: &str = "This decision is not valid. Nothing was changed.";
/// Shown for a decision from another origin, which is refused before anything is read or changed.
const CROSS_ORIGIN: &str =
    "This request did not come from this server's own pages, so it was refused.";
/// The largest decision form read. The form has one short field.
const MAX_FORM: usize = 1024;

/// The consent page. It names the client and the granted scopes, and its form posts back to its own path.
#[derive(Template)]
#[template(path = "consent.html")]
struct ConsentPage {
    action: String,
    client_id: String,
    client_name: String,
    scopes: Vec<String>,
    has_openid: bool,
}

/// The decision the form names.
#[derive(Clone, Copy)]
enum Decision {
    Approve,
    Deny,
}

type Reply = Result<Response, Response>;

/// Handles `GET /consent/{id}`: shows the pending request to the browser's own live session. It never approves.
pub async fn get_consent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    no_store(
        show(&state, &headers, &id)
            .await
            .unwrap_or_else(|response| response),
    )
}

/// Handles `POST /consent/{id}`: decides the pending request for the browser's own live session, once.
pub async fn post_consent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> Response {
    no_store(
        decide(&state, &headers, &id, body)
            .await
            .unwrap_or_else(|response| response),
    )
}

/// Marks every answer on the consent route `no-store`, including the refusals an extractor makes before the handler
/// runs. The layer sits on the route, so it covers the method fallback and the path and body rejections too.
pub async fn no_store_layer(request: Request, next: Next) -> Response {
    no_store(next.run(request).await)
}

/// Any other method on the consent path.
pub async fn method_not_allowed() -> Response {
    no_store(message_page(
        StatusCode::METHOD_NOT_ALLOWED,
        "Method not allowed",
        "This address does not accept that request.",
    ))
}

async fn show(state: &AppState, headers: &HeaderMap, id: &str) -> Reply {
    let pending = parse_id(id)?;
    let user = signed_in(state, headers).await?;
    let view = match state
        .store
        .view_consent(&state.tenant.id, pending, &user.session_hash)
        .await
    {
        Ok(view) => view,
        Err(StoreError::NotFound | StoreError::Conflict(_)) => return Err(unavailable()),
        Err(err) => return Err(internal_error(err)),
    };
    // The page's form may post through a redirect to the redirect URI's origin and to nothing else. A URI whose
    // origin cannot be admitted fails closed to a local page, so no form is shown for it.
    let policy = canonical_origin(&view.redirect_uri)
        .and_then(|origin| csp::with_callback_origin(&origin))
        .ok_or_else(unavailable)?;
    let page = ConsentPage {
        action: consent_path(pending),
        client_id: view.client_id,
        client_name: view.client_name,
        has_openid: view
            .granted_scope
            .split_whitespace()
            .any(|scope| scope == "openid"),
        scopes: view
            .granted_scope
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
    };
    Ok(page_response(render(StatusCode::OK, &page), policy))
}

async fn decide(state: &AppState, headers: &HeaderMap, id: &str, body: Body) -> Reply {
    // The origin is checked before the body, the form, the ID or the session is read, so no other page can decide and
    // no other page's body is buffered.
    if !same_origin(state, headers) {
        return Err(message_page(
            StatusCode::FORBIDDEN,
            "Request refused",
            CROSS_ORIGIN,
        ));
    }
    if !is_form_content(headers) {
        return Err(invalid());
    }
    let Ok(bytes) = to_bytes(body, MAX_FORM).await else {
        return Err(too_large());
    };
    let decision = parse_decision(&bytes)?;
    let pending = parse_id(id)?;
    let user = signed_in(state, headers).await?;
    let (store_decision, code) = decision_for_store(decision);
    match state
        .store
        .decide_consent(
            &state.tenant.id,
            pending,
            &user.session_hash,
            store_decision,
        )
        .await
    {
        Ok(ConsentOutcome::Approved(target)) => match code {
            Some(code) => Ok(code_redirect(
                &target.redirect_uri,
                &code,
                target.state.as_deref(),
            )),
            None => Err(internal_error("an approval was stored for a denial")),
        },
        Ok(ConsentOutcome::Denied(target)) => Ok(error_redirect(
            &target.redirect_uri,
            target.state.as_deref(),
            "access_denied",
            "the user denied the request",
        )),
        Err(StoreError::NotFound | StoreError::Conflict(_)) => Err(unavailable()),
        Err(err) => Err(internal_error(err)),
    }
}

/// The store's decision, and for an approval the code this handler made. Only the code's hash goes to the store.
fn decision_for_store(decision: Decision) -> (ConsentDecision, Option<String>) {
    match decision {
        Decision::Approve => {
            let code = random_value();
            (
                ConsentDecision::Approve {
                    code_hash: SecretHash::of(&code),
                },
                Some(code),
            )
        }
        Decision::Deny => (ConsentDecision::Deny, None),
    }
}

/// Whether the request declares a URL-encoded form. Parameters after the media type are allowed.
fn is_form_content(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

/// The form's single `decision` field. Any other shape, value or repeat is refused locally.
fn parse_decision(body: &[u8]) -> Result<Decision, Response> {
    let mut pairs = url::form_urlencoded::parse(body);
    let value = match (pairs.next(), pairs.next()) {
        (Some((key, value)), None) if key == "decision" => value,
        _ => return Err(invalid()),
    };
    match value.as_ref() {
        "approve" => Ok(Decision::Approve),
        "deny" => Ok(Decision::Deny),
        _ => Err(invalid()),
    }
}

/// The request's ID. A value that is not a UUID is simply unknown.
fn parse_id(id: &str) -> Result<Uuid, Response> {
    Uuid::parse_str(id).map_err(|_| unavailable())
}

/// The browser's own live session. No session, or one the store does not hold, is the local unavailable answer.
async fn signed_in(state: &AppState, headers: &HeaderMap) -> Result<SessionUser, Response> {
    match current_user(headers, state).await {
        Ok(Some(user)) => Ok(user),
        Ok(None) => Err(unavailable()),
        Err(err) => Err(internal_error(err)),
    }
}

fn consent_path(id: Uuid) -> String {
    format!("/consent/{id}")
}

/// The consent page, with the same-origin referrer policy and the policy it was given.
fn page_response(mut response: Response, policy: HeaderValue) -> Response {
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    response
        .headers_mut()
        .insert(header::CONTENT_SECURITY_POLICY, policy);
    response
}

fn unavailable() -> Response {
    message_page(
        StatusCode::BAD_REQUEST,
        "Sign-in request unavailable",
        UNAVAILABLE,
    )
}

fn invalid() -> Response {
    message_page(StatusCode::BAD_REQUEST, "Decision not valid", INVALID)
}

fn too_large() -> Response {
    message_page(
        StatusCode::PAYLOAD_TOO_LARGE,
        "Decision too large",
        "This decision is too large to read. Nothing was changed.",
    )
}
