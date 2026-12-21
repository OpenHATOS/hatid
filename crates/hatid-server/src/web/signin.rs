//! Passkey sign-in. The browser asks for a discoverable-credential challenge, so no username is
//! needed. The server finds the passkey by its credential ID and signs in its user.

use askama::Template;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use webauthn_rs::prelude::{DiscoverableAuthentication, Passkey, PublicKeyCredential};

use crate::AppState;
use crate::oidc::authorize;
use crate::session;
use crate::store::VerifiedPasskey;

use super::{ApiError, Started, encode_credential_id, put_ceremony, render, take_ceremony};

const SIGNIN_FAILED: &str = "That passkey could not sign you in. Try again.";

#[derive(Template)]
#[template(path = "signin.html")]
struct SigninPage {
    return_to: String,
    notice: &'static str,
}

/// The sign-in page's query: `?return_to=`.
#[derive(Deserialize)]
pub struct PageQuery {
    return_to: Option<String>,
    notice: Option<String>,
}

/// The start request. Its `return_to` is checked again before it is kept.
#[derive(Deserialize)]
pub struct StartRequest {
    #[serde(default)]
    return_to: String,
}

/// Server-held state between start and finish. It keeps the checked redirect target.
#[derive(Serialize, Deserialize)]
struct AuthenticateState {
    authentication: DiscoverableAuthentication,
    return_to: String,
}

#[derive(Deserialize)]
pub struct FinishRequest {
    ceremony_id: Uuid,
    credential: PublicKeyCredential,
}

/// `GET /signin`: the sign-in page. `return_to` is checked before it reaches the form.
pub async fn page(Query(query): Query<PageQuery>) -> Response {
    render(
        StatusCode::OK,
        &SigninPage {
            return_to: safe_return_to(query.return_to.as_deref()),
            notice: notice_text(query.notice.as_deref()),
        },
    )
}

/// The message for a notice code that another page sends the user here with. An unknown code shows nothing.
fn notice_text(code: Option<&str>) -> &'static str {
    match code {
        Some("recovered") => "Your passkey was replaced. Sign in with the new passkey.",
        _ => "",
    }
}

/// `POST /signin/passkey/start`: a discoverable-credential challenge and its ceremony.
///
/// # Errors
///
/// Returns 500 when the challenge cannot be built or the ceremony cannot be stored.
pub async fn start(
    State(state): State<AppState>,
    Json(request): Json<StartRequest>,
) -> Result<Json<Started<webauthn_rs::prelude::RequestChallengeResponse>>, ApiError> {
    let (options, authentication) = state
        .webauthn
        .start_discoverable_authentication()
        .map_err(ApiError::internal)?;
    let ceremony_id = put_ceremony(
        &state,
        "authenticate",
        &AuthenticateState {
            authentication,
            return_to: safe_return_to(Some(&request.return_to)),
        },
    )
    .await?;
    Ok(Json(Started {
        ceremony_id,
        options,
    }))
}

/// `POST /signin/passkey/finish`: verifies the assertion, records the use, and starts a session. If
/// the sign-in was started for an authorization request, that request is completed here, as the user
/// just signed in, and the redirect is the client's validated callback.
///
/// # Errors
///
/// Returns 410 for an expired ceremony, 401 when the passkey is unknown or fails verification, and
/// 500 when the store fails or the sign-in's authorization request cannot be completed.
pub async fn finish(
    State(state): State<AppState>,
    Json(request): Json<FinishRequest>,
) -> Result<Response, ApiError> {
    // The presented credential resolves to its stored owner before the ceremony is taken, so the
    // account is charged even when the ceremony later fails. A refused charge spends nothing.
    let rejected = || ApiError::new(StatusCode::UNAUTHORIZED, SIGNIN_FAILED);
    let credential_id = encode_credential_id(request.credential.get_credential_id());
    // Only the owner column is read before the charge, so an invalid ceremony never loads passkey state.
    let owner = state
        .store
        .passkey_owner(&state.tenant.id, &credential_id)
        .await?;
    crate::rate_limit::charge_resolved_account(&state, owner.as_ref(), "signin", &credential_id)
        .await?;
    let pending: AuthenticateState =
        take_ceremony(&state, "authenticate", request.ceremony_id).await?;
    // The full passkey is read by its tenant and credential ID, after the ceremony was taken. The row
    // must exist and still belong to the owner that was charged, or the sign-in is refused.
    let owner = owner.ok_or_else(rejected)?;
    let row = state
        .store
        .passkey_for_credential(&state.tenant.id, &credential_id)
        .await?
        .filter(|row| row.user_id == owner)
        .ok_or_else(rejected)?;

    // The assertion must name the credential's owner in its user handle. Without this check, a
    // valid credential could sign in under an account it was not registered to, or with no handle.
    let (handle_user, _) = state
        .webauthn
        .identify_discoverable_authentication(&request.credential)
        .map_err(|_| rejected())?;
    if handle_user != row.user_id.0 {
        return Err(rejected());
    }

    let mut passkey: Passkey =
        serde_json::from_str(&row.passkey_json).map_err(ApiError::internal)?;
    let result = state
        .webauthn
        .finish_discoverable_authentication_v2(
            &request.credential,
            pending.authentication,
            &passkey,
        )
        .map_err(|_| ApiError::new(StatusCode::UNAUTHORIZED, SIGNIN_FAILED))?;

    passkey.update_credential(&result);
    let passkey_json = serde_json::to_string(&passkey).map_err(ApiError::internal)?;

    let user = state
        .store
        .get_user(&state.tenant.id, &row.user_id)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, SIGNIN_FAILED))?;
    // The assertion was verified against this exact row ID and state. The store stores the new state and
    // the session under the user's lock only if the row still holds that state. A reset that replaced the
    // row, or a concurrent sign-in that advanced the state, leaves no session and writes nothing.
    let verified = VerifiedPasskey {
        id: row.id,
        passkey_json: row.passkey_json.clone(),
    };
    let started = session::start_with_passkey(&state, user.id.clone(), &verified, &passkey_json)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, SIGNIN_FAILED))?;
    // The assertion is verified and the session exists before anything is authorized. The authorization
    // request this sign-in was started for, if any, is completed now, as this user, so no later request
    // has to pass the freshness check again. Any other return path is followed as it is.
    let just_signed_in = session::SessionUser {
        user_id: user.id,
        username: user.username,
        auth_time: started.auth_time,
        session_hash: started.session_hash,
    };
    let cookie = started.cookie;
    let redirect =
        match authorize::continue_after_signin(&state, &pending.return_to, just_signed_in).await? {
            Some(location) => location,
            None => pending.return_to,
        };
    // The redirect may carry an authorization code, so no cache may store this response.
    Ok((
        [
            (header::SET_COOKIE, cookie),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        Json(json!({ "redirect": redirect })),
    )
        .into_response())
}

/// Accepts only a path on this site: a single leading `/`, with no backslash and no control
/// characters, which a browser might read as another host. Anything else becomes `/`.
#[must_use]
pub fn safe_return_to(raw: Option<&str>) -> String {
    match raw {
        Some(path)
            if path.starts_with('/')
                && !path.starts_with("//")
                && !path.contains('\\')
                && !path.chars().any(char::is_control) =>
        {
            path.to_owned()
        }
        _ => "/".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::safe_return_to;

    #[test]
    fn local_paths_are_kept() {
        assert_eq!(safe_return_to(Some("/apps?tab=1")), "/apps?tab=1");
        assert_eq!(safe_return_to(Some("/")), "/");
    }

    #[test]
    fn anything_that_leaves_the_site_becomes_root() {
        for raw in [
            "//evil.example",
            "/\\evil.example",
            "https://evil.example",
            "evil.example",
            "/\nSet-Cookie",
            "",
        ] {
            assert_eq!(safe_return_to(Some(raw)), "/", "{raw:?}");
        }
        assert_eq!(safe_return_to(None), "/");
    }
}
