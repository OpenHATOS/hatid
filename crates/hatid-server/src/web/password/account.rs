//! The account page's password controls: set or replace the pair, and remove it. Each needs a sign-in
//! from the last five minutes, checked when the change starts, when it finishes and again in the store.
//! A setup is bound to the session that started it, so another session or a stale one cannot finish it.

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{
    ACCOUNT_KIND, CROSS_ORIGIN, SetupFor, SetupStart, begin_setup, new_pair, prove_setup,
    read_json, store_fail,
};
use crate::AppState;
use crate::session::{RECENT_SIGN_IN, SessionUser, is_recent};
use crate::store::{AccountChange, AuditEvent, FactorRemoval, RecentSession, now};
use crate::web::setup::no_store;
use crate::web::{ApiError, message_page, same_origin};

/// Shown when a change needs a sign-in from the last five minutes.
const REAUTH_REQUIRED: &str =
    "Sign in again to change your sign-in details. Your last sign-in is older than five minutes.";
/// The sign-in link for an account page that needs a recent sign-in.
const SIGNIN_FOR_ACCOUNT: &str = "/signin?return_to=%2Faccount";
/// The referrer policy of the account page. Its removal form is a same-origin POST.
const ACCOUNT_REFERRER_POLICY: &str = "same-origin";
/// The most bytes a removal request body may hold. The form is empty, so any larger body is refused.
const REMOVE_BODY_LIMIT: usize = 8 * 1024;
/// Shown when a removal request carries a body. The form has no fields, and nothing from the body is shown.
const NO_FIELDS: &str = "The removal form takes no fields, so this request was refused.";

/// The body that finishes a setup from the account page.
#[derive(Deserialize)]
pub struct FinishRequest {
    ceremony_id: Uuid,
    password: String,
    code: String,
}

/// `POST /account/password/start`. The body is read and ignored, so it must still be valid JSON of
/// at most eight kilobytes.
///
/// # Errors
///
/// Returns 403 for another origin, 401 when the sign-in is missing or older than five minutes, 400
/// for an unreadable body, 429 when the account is over its limit, and 500 on a store failure.
pub async fn start(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: Option<SessionUser>,
    body: Body,
) -> Result<Response, ApiError> {
    check_origin(&state, &headers)?;
    let _: serde::de::IgnoredAny = read_json(body).await?;
    let user = recent_user(user)?;
    crate::rate_limit::charge_account(&state, &user.user_id).await?;
    let SetupStart { ceremony_id, key } =
        begin_setup(&state, ACCOUNT_KIND, &user.session_hash, &user.user_id).await?;
    Ok(no_store(
        Json(json!({
            "ceremony_id": ceremony_id,
            "key": key,
            "algorithm": "SHA1",
            "digits": crate::crypto::totp::TOTP_DIGITS,
            "period": crate::crypto::totp::TOTP_PERIOD_SECS,
        }))
        .into_response(),
    ))
}

/// `POST /account/password/finish`: proves the password and first code, then sets the pair, replacing
/// any earlier pair. Other sessions are not ended.
///
/// # Errors
///
/// Returns 403 for another origin, 401 when the sign-in is not recent, 400 for an unreadable body, a
/// password that breaks the rules or a wrong code, 410 for a setup that is gone, bound elsewhere or out
/// of code attempts, and 500 on a store failure.
pub async fn finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: Option<SessionUser>,
    body: Body,
) -> Result<Response, ApiError> {
    check_origin(&state, &headers)?;
    let request: FinishRequest = read_json(body).await?;
    let user = recent_user(user)?;
    crate::rate_limit::charge_account(&state, &user.user_id).await?;

    let setup = SetupFor {
        kind: ACCOUNT_KIND,
        binding: &user.session_hash,
        user: &user.user_id,
        username: &user.username,
        ceremony_id: request.ceremony_id,
    };
    let proof = prove_setup(&state, &setup, request.password, &request.code).await?;
    let replaced = state
        .store
        .password_credential(&state.tenant.id, &user.user_id)
        .await
        .map_err(store_fail)?
        .is_some();
    let pair = new_pair(proof, &user.user_id, ACCOUNT_KIND);
    let session = RecentSession {
        id_hash: &user.session_hash,
        user: &user.user_id,
        max_age: RECENT_SIGN_IN,
    };
    let audit = AuditEvent {
        actor: Some(user.user_id.clone()),
        action: "user.password.set".to_owned(),
        detail: json!({ "user_id": user.user_id.0.to_string(), "replaced": replaced }),
    };
    match state
        .store
        .set_password_recent(&state.tenant.id, &session, pair, audit)
        .await
        .map_err(store_fail)?
    {
        AccountChange::Applied => Ok(account_response(
            Json(json!({ "redirect": "/account?notice=password-set" })).into_response(),
        )),
        AccountChange::ReauthRequired => {
            Err(ApiError::new(StatusCode::UNAUTHORIZED, REAUTH_REQUIRED))
        }
        AccountChange::CeremonyGone => Err(ApiError::new(
            StatusCode::GONE,
            crate::web::CEREMONY_EXPIRED,
        )),
    }
}

/// `POST /account/password/remove`: removes the user's pair. It takes no fields, so an empty form is
/// the whole request. The answer is a redirect back to the account page with a notice, or to sign in
/// again when the sign-in is not recent. The store refuses to remove the last usable factor.
///
/// The body is read to the end, up to [`REMOVE_BODY_LIMIT`] bytes of the actual body, before the sign-in
/// or the store is looked at. A body that is too large is refused with 413, and any other non-empty body
/// with 400. Neither refusal changes the pair, and neither echoes the body.
pub async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: Option<SessionUser>,
    body: Body,
) -> Response {
    if !same_origin(&state, &headers) {
        return no_store(message_page(
            StatusCode::FORBIDDEN,
            "Request refused",
            CROSS_ORIGIN,
        ));
    }
    match axum::body::to_bytes(body, REMOVE_BODY_LIMIT).await {
        Ok(bytes) if bytes.is_empty() => {}
        Ok(_) => return refused_form(StatusCode::BAD_REQUEST),
        Err(_) => return refused_form(StatusCode::PAYLOAD_TOO_LARGE),
    }
    let Some(user) = user else {
        return account_response(Redirect::to(SIGNIN_FOR_ACCOUNT).into_response());
    };
    if !is_recent(user.auth_time, now()) {
        return account_response(Redirect::to(SIGNIN_FOR_ACCOUNT).into_response());
    }
    let audit = AuditEvent {
        actor: Some(user.user_id.clone()),
        action: "user.password.remove".to_owned(),
        detail: json!({ "user_id": user.user_id.0.to_string() }),
    };
    let session = RecentSession {
        id_hash: &user.session_hash,
        user: &user.user_id,
        max_age: RECENT_SIGN_IN,
    };
    let answer = match state
        .store
        .remove_password_recent(&state.tenant.id, &session, audit)
        .await
    {
        Ok(FactorRemoval::Removed) => see_account("password-removed"),
        Ok(FactorRemoval::ReauthRequired) => Redirect::to(SIGNIN_FOR_ACCOUNT).into_response(),
        Ok(FactorRemoval::NotFound) => see_account("missing"),
        Ok(FactorRemoval::LastFactor) => see_account("last"),
        Err(_) => ApiError::internal_labeled("password removal failed").into_response(),
    };
    account_response(answer)
}

/// Marks an account response `no-store` and gives it the account page's referrer policy.
fn account_response(response: Response) -> Response {
    let mut response = no_store(response);
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static(ACCOUNT_REFERRER_POLICY),
    );
    response
}

/// A redirect back to the account page with one notice code.
fn see_account(notice: &str) -> Response {
    Redirect::to(&format!("/account?notice={notice}")).into_response()
}

/// A refusal of a removal body that is not the empty form. It is `no-store` and names no field.
fn refused_form(status: StatusCode) -> Response {
    no_store(message_page(status, "Request refused", NO_FIELDS))
}

/// The session when it is a sign-in from the last five minutes. Anything else asks for a sign-in.
fn recent_user(user: Option<SessionUser>) -> Result<SessionUser, ApiError> {
    match user {
        Some(user) if is_recent(user.auth_time, now()) => Ok(user),
        _ => Err(ApiError::new(StatusCode::UNAUTHORIZED, REAUTH_REQUIRED)),
    }
}

/// Refuses a request from another origin before any charge.
fn check_origin(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    if same_origin(state, headers) {
        Ok(())
    } else {
        Err(ApiError::new(StatusCode::FORBIDDEN, CROSS_ORIGIN))
    }
}
