//! `POST /signin/password`: a username, a password and a code, in one request. The password is checked
//! for every request, the code only after the password matches, and a session starts only when both
//! pass. Every refusal gets the same answer, so no one can tell an unknown name from a wrong code.

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::{
    CodeCheck, SIGN_IN_CODE_LIMIT, SIGN_IN_REFUSED, check_code, hash_error, read_json, six_digits,
    store_fail,
};
use crate::AppState;
use crate::crypto::password::{PASSWORD_MAX_BYTES, Secret};
use crate::crypto::totp::TotpBinding;
use crate::oidc::authorize;
use crate::session::{self, PasswordStart, SessionUser};
use crate::store::{AuditEvent, VerifiedPassword};
use crate::web::signin::safe_return_to;
use crate::web::{ApiError, same_origin};
use hatid::UserId;

/// The action of a successful password sign-in. Its detail is the fixed method only.
const SIGNED_IN: &str = "user.signin";
/// The action of an admitted, parsed sign-in that was refused. Its detail is one fixed reason label.
const SIGN_IN_FAILED: &str = "user.signin.failure";

/// The body. `return_to` is optional and checked before use.
#[derive(Deserialize)]
pub struct SignInRequest {
    username: String,
    password: String,
    code: String,
    #[serde(default)]
    return_to: String,
}

/// Why an admitted sign-in was refused. The label is the only thing the failure event records.
#[derive(Clone, Copy)]
enum Reason {
    UnknownAccount,
    NoPassword,
    InvalidPassword,
    InvalidCode,
    CodeReplayed,
    CodeBudgetSpent,
    Rejected,
}

impl Reason {
    const fn label(self) -> &'static str {
        match self {
            Self::UnknownAccount => "unknown_account",
            Self::NoPassword => "no_password",
            Self::InvalidPassword => "invalid_password",
            Self::InvalidCode => "invalid_code",
            Self::CodeReplayed => "code_replayed",
            Self::CodeBudgetSpent => "code_budget_spent",
            Self::Rejected => "rejected",
        }
    }
}

/// The one refusal every failed sign-in gets.
fn refused() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, SIGN_IN_REFUSED)
}

/// Records a refused sign-in, best effort, then returns the shared refusal. A failed record only logs a
/// fixed line, so the audit write never changes what the caller sees.
async fn refuse(state: &AppState, actor: Option<&UserId>, reason: Reason) -> ApiError {
    let recorded = state
        .store
        .append_audit(
            &state.tenant.id,
            actor.cloned(),
            SIGN_IN_FAILED,
            json!({ "reason": reason.label() }),
        )
        .await;
    if recorded.is_err() {
        tracing::warn!(
            reason = reason.label(),
            "a refused sign-in could not be recorded in the audit log"
        );
    }
    refused()
}

/// `POST /signin/password`.
///
/// # Errors
///
/// Returns 403 for another origin, before any charge. Returns 400 for a body that cannot be read,
/// 429 when the password bucket is over its limit, 503 when every hashing slot is busy, and 401 for
/// every other refusal. A store or decoding failure returns a fixed 500.
pub async fn finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    if !same_origin(&state, &headers) {
        return Err(ApiError::new(StatusCode::FORBIDDEN, super::CROSS_ORIGIN));
    }
    let request: SignInRequest = read_json(body).await?;
    // The shape is checked before any charge or hash. A malformed request tests nothing, so it is not
    // counted, and it gets the same answer as a refusal.
    let Some(code) = six_digits(&request.code) else {
        return Err(refused());
    };
    if request.password.is_empty() || request.password.len() > PASSWORD_MAX_BYTES {
        return Err(refused());
    }
    let return_to = safe_return_to(Some(&request.return_to));

    let found = state
        .store
        .password_for_username(&state.tenant.id, &request.username)
        .await
        .map_err(store_fail)?;
    let (user, pair) = match found {
        Some((user, pair)) => (Some(user), pair),
        None => (None, None),
    };
    crate::rate_limit::charge_password(&state, user.as_ref().map(|u| &u.id), &request.username)
        .await?;

    // The hash runs exactly once, against the stored string or against none, so an unknown name
    // costs the same as a known one.
    let stored = pair.as_ref().map(|p| p.password_hash.clone());
    let matched = state
        .passwords
        .verify(Secret::new(request.password), stored)
        .await
        .map_err(|err| hash_error(&err))?;
    let Some(user) = user else {
        return Err(refuse(&state, None, Reason::UnknownAccount).await);
    };
    let Some(pair) = pair else {
        return Err(refuse(&state, Some(&user.id), Reason::NoPassword).await);
    };
    if !matched {
        return Err(refuse(&state, Some(&user.id), Reason::InvalidPassword).await);
    }

    // The password is right, so the code is charged and then checked. A right code costs nothing.
    let binding = TotpBinding {
        tenant: &state.tenant.id,
        user: &user.id,
        credential: pair.id,
    };
    let step = match check_code(
        &state,
        &binding,
        &pair.sealed_totp_key,
        SIGN_IN_CODE_LIMIT,
        &code,
    )
    .await?
    {
        CodeCheck::Match(step) => step,
        CodeCheck::Wrong => return Err(refuse(&state, Some(&user.id), Reason::InvalidCode).await),
        CodeCheck::Spent => {
            return Err(refuse(&state, Some(&user.id), Reason::CodeBudgetSpent).await);
        }
    };

    let verified = VerifiedPassword { id: pair.id, step };
    let signed_in = AuditEvent {
        actor: Some(user.id.clone()),
        action: SIGNED_IN.to_owned(),
        detail: json!({ "method": "password_totp" }),
    };
    let started = match session::start_with_password(&state, user.id.clone(), &verified, signed_in)
        .await
        .map_err(store_fail)?
    {
        PasswordStart::Started(started) => started,
        PasswordStart::Replayed => {
            return Err(refuse(&state, Some(&user.id), Reason::CodeReplayed).await);
        }
        PasswordStart::Rejected => {
            return Err(refuse(&state, Some(&user.id), Reason::Rejected).await);
        }
    };

    // The session exists before anything is authorized, as passkey sign-in does.
    let just_signed_in = SessionUser {
        user_id: user.id,
        username: user.username,
        auth_time: started.auth_time,
        session_hash: started.session_hash,
    };
    let redirect =
        match authorize::continue_after_signin(&state, &return_to, just_signed_in).await? {
            Some(location) => location,
            None => return_to,
        };
    Ok((
        [
            (header::SET_COOKIE, started.cookie),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        Json(json!({ "redirect": redirect })),
    )
        .into_response())
}
