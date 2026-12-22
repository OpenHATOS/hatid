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
use crate::store::{AuditEvent, PasskeyRow, VerifiedPasskey};
use hatid::UserId;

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
        Some("password-ready") => {
            "Your password and authenticator app are set up. Wait for the next code in your app, then sign in with them."
        }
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

/// The action of a successful passkey sign-in. Its detail is the fixed method, never request data.
const SIGNED_IN: &str = "user.signin";
/// The action of an admitted, parsed sign-in that was refused. Its detail is one fixed reason label.
const SIGN_IN_FAILED: &str = "user.signin.failure";

/// Why an admitted sign-in was refused. The label is the only thing the failure event records about it.
#[derive(Clone, Copy)]
enum FailureReason {
    /// The ceremony is unknown, expired, already used, or of another kind.
    CeremonyExpired,
    /// The presented credential ID matches no passkey in the tenant, or the matched passkey changed owner.
    UnknownCredential,
    /// The assertion could not be read, or it does not verify against this ceremony and state.
    InvalidAssertion,
    /// The assertion's user handle names someone other than the passkey's owner.
    UserHandleMismatch,
    /// The store refused the session: the account is disabled, or the passkey changed after it was verified.
    Rejected,
    /// The matched passkey's owner could not be read.
    UserUnavailable,
}

impl FailureReason {
    const fn label(self) -> &'static str {
        match self {
            Self::CeremonyExpired => "ceremony_expired",
            Self::UnknownCredential => "unknown_credential",
            Self::InvalidAssertion => "invalid_assertion",
            Self::UserHandleMismatch => "user_handle_mismatch",
            Self::Rejected => "rejected",
            Self::UserUnavailable => "user_unavailable",
        }
    }
}

/// Records an admitted sign-in that was refused, then returns `error`, the refusal the browser gets. The
/// record is best effort. When it cannot be stored, only a fixed warning is logged, and the response is
/// still `error`, so the audit write never changes what an attacker sees. `actor` is the owner the
/// presented credential resolved to, or `None` when it resolved to no passkey.
async fn refuse(
    state: &AppState,
    actor: Option<&UserId>,
    reason: FailureReason,
    error: ApiError,
) -> ApiError {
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
    error
}

/// Matches the assertion to the owner's passkey and verifies it against this ceremony. Returns the passkey
/// row and its new serialized state. Each admitted refusal is recorded by `refuse` before it is returned.
async fn verify_assertion(
    state: &AppState,
    request: &FinishRequest,
    credential_id: &str,
    owner: &UserId,
    authentication: DiscoverableAuthentication,
) -> Result<(PasskeyRow, String), ApiError> {
    let rejected = || ApiError::new(StatusCode::UNAUTHORIZED, SIGNIN_FAILED);
    // The full passkey is read by its tenant and credential ID, after the ceremony was taken. It must
    // still belong to the owner that was charged, or the sign-in is refused.
    let Some(row) = state
        .store
        .passkey_for_credential(&state.tenant.id, credential_id)
        .await?
        .filter(|row| row.user_id == *owner)
    else {
        return Err(refuse(
            state,
            Some(owner),
            FailureReason::UnknownCredential,
            rejected(),
        )
        .await);
    };

    // The assertion must name the credential's owner in its user handle. Without this check, a
    // valid credential could sign in under an account it was not registered to, or with no handle.
    let Ok((handle_user, _)) = state
        .webauthn
        .identify_discoverable_authentication(&request.credential)
    else {
        return Err(refuse(
            state,
            Some(owner),
            FailureReason::InvalidAssertion,
            rejected(),
        )
        .await);
    };
    if handle_user != row.user_id.0 {
        return Err(refuse(
            state,
            Some(owner),
            FailureReason::UserHandleMismatch,
            rejected(),
        )
        .await);
    }

    let mut passkey: Passkey =
        serde_json::from_str(&row.passkey_json).map_err(ApiError::internal)?;
    let Ok(result) = state.webauthn.finish_discoverable_authentication_v2(
        &request.credential,
        authentication,
        &passkey,
    ) else {
        return Err(refuse(
            state,
            Some(owner),
            FailureReason::InvalidAssertion,
            rejected(),
        )
        .await);
    };
    passkey.update_credential(&result);
    let passkey_json = serde_json::to_string(&passkey).map_err(ApiError::internal)?;
    Ok((row, passkey_json))
}

/// `POST /signin/passkey/finish`: verifies the assertion, records the use, and starts a session. If
/// the sign-in was started for an authorization request, that request is completed here, as the user
/// just signed in, and the redirect is the client's validated callback.
///
/// An admitted request that is refused records one `user.signin.failure` with a fixed reason. A
/// success records one `user.signin` in the same transaction as the session. A rate-limit refusal, a
/// malformed body and a server failure record nothing.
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
    // account is charged even when the ceremony later fails. A refused charge spends nothing and
    // records nothing: it is an admission refusal, not a sign-in failure.
    let rejected = || ApiError::new(StatusCode::UNAUTHORIZED, SIGNIN_FAILED);
    let credential_id = encode_credential_id(request.credential.get_credential_id());
    // Only the owner column is read before the charge, so an invalid ceremony never loads passkey state.
    let owner = state
        .store
        .passkey_owner(&state.tenant.id, &credential_id)
        .await?;
    crate::rate_limit::charge_resolved_account(&state, owner.as_ref(), "signin", &credential_id)
        .await?;

    // The request is admitted and parsed from here, so each refusal below is a recorded failure. A store
    // or decoding error is not a refusal: it returns its 500 and records nothing.
    // Only a 410 (unknown, expired, used, or wrong-kind ceremony) is an admitted refusal. Any other error is a
    // store or decoding failure, returned as is and not recorded.
    let pending: AuthenticateState =
        match take_ceremony(&state, "authenticate", request.ceremony_id).await {
            Ok(pending) => pending,
            Err(err) if err.status == StatusCode::GONE => {
                return Err(
                    refuse(&state, owner.as_ref(), FailureReason::CeremonyExpired, err).await,
                );
            }
            Err(err) => return Err(err),
        };
    // No owner means no passkey in the tenant has the presented credential ID, so there is no actor.
    let Some(owner) = owner else {
        return Err(refuse(&state, None, FailureReason::UnknownCredential, rejected()).await);
    };
    // The passkey the assertion names must still belong to the owner that was charged, and must verify.
    let (row, passkey_json) = verify_assertion(
        &state,
        &request,
        &credential_id,
        &owner,
        pending.authentication,
    )
    .await?;

    let Some(user) = state.store.get_user(&state.tenant.id, &row.user_id).await? else {
        return Err(refuse(
            &state,
            Some(&owner),
            FailureReason::UserUnavailable,
            rejected(),
        )
        .await);
    };
    // The assertion was verified against this exact row ID and state. The store stores the new state and
    // the session under the user's lock only if the row still holds that state. A reset that replaced the
    // row, or a concurrent sign-in that advanced the state, leaves no session and writes nothing. The
    // success event is stored in that same transaction, or not at all.
    let verified = VerifiedPasskey {
        id: row.id,
        passkey_json: row.passkey_json.clone(),
    };
    let signed_in = AuditEvent {
        actor: Some(user.id.clone()),
        action: SIGNED_IN.to_owned(),
        detail: json!({ "method": "passkey" }),
    };
    let Some(started) =
        session::start_with_passkey(&state, user.id.clone(), &verified, &passkey_json, signed_in)
            .await?
    else {
        return Err(refuse(&state, Some(&owner), FailureReason::Rejected, rejected()).await);
    };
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
