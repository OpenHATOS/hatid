//! Password setup from an enrollment or recovery link. The link's token is the only credential the
//! browser sends, and the account is found from the stored link. A pair is stored in the same
//! transaction that spends the link, exactly as a passkey is. Both steps of the setup are bound to the
//! link's token hash, so a reissued link cannot finish a setup that started under the old one.

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{
    CROSS_ORIGIN, ENROLL_KIND, RESET_KIND, SetupFor, SetupStart, begin_setup, new_pair,
    prove_setup, read_json, store_fail,
};
use crate::AppState;
use crate::crypto::totp::{TOTP_DIGITS, TOTP_PERIOD_SECS};
use crate::store::{
    AuditEvent, EnrollmentCompletion, NewCredential, NewPasswordTotp, ResetCompletion, SecretHash,
    StoreError, UserRow,
};
use crate::web::enroll::ENROLLMENT_LINK_INVALID;
use crate::web::reset::RESET_LINK_INVALID;
use crate::web::setup::no_store;
use crate::web::{ApiError, same_origin};
use hatid::UserId;

/// The body that starts a setup from a link: the token only.
#[derive(Deserialize)]
pub struct TokenRequest {
    token: String,
}

/// The body that finishes a setup from a link.
#[derive(Deserialize)]
pub struct FinishRequest {
    token: String,
    ceremony_id: Uuid,
    password: String,
    code: String,
}

/// The answer to a setup start: the ceremony, and the key with the parameters an app needs.
#[derive(serde::Serialize)]
struct SetupBody {
    ceremony_id: Uuid,
    key: String,
    algorithm: &'static str,
    digits: u32,
    period: i64,
}

impl From<SetupStart> for SetupBody {
    fn from(start: SetupStart) -> Self {
        Self {
            ceremony_id: start.ceremony_id,
            key: start.key,
            algorithm: "SHA1",
            digits: TOTP_DIGITS,
            period: TOTP_PERIOD_SECS,
        }
    }
}

/// Which link a setup runs under. The two links differ only in the lookup, the rate-limit flow, the
/// setup kind, the gone message and the audit action.
#[derive(Clone, Copy)]
enum Link {
    Enroll,
    Reset,
}

impl Link {
    const fn kind(self) -> &'static str {
        match self {
            Self::Enroll => ENROLL_KIND,
            Self::Reset => RESET_KIND,
        }
    }

    const fn flow(self) -> &'static str {
        match self {
            Self::Enroll => "enroll",
            Self::Reset => "reset",
        }
    }

    const fn gone(self) -> &'static str {
        match self {
            Self::Enroll => ENROLLMENT_LINK_INVALID,
            Self::Reset => RESET_LINK_INVALID,
        }
    }

    /// The user the link names, if the link is usable for this purpose.
    async fn peek(
        self,
        state: &AppState,
        token_hash: &SecretHash,
    ) -> Result<Option<UserRow>, StoreError> {
        match self {
            Self::Enroll => {
                state
                    .store
                    .peek_enrollment(&state.tenant.id, token_hash)
                    .await
            }
            Self::Reset => state.store.peek_reset(&state.tenant.id, token_hash).await,
        }
    }

    /// Spends the link and stores the pair in one transaction. `false` means the link no longer
    /// qualifies, and nothing was written.
    async fn commit(
        self,
        state: &AppState,
        token_hash: &SecretHash,
        pair: NewPasswordTotp,
    ) -> Result<bool, StoreError> {
        let user_id = pair.user_id.clone();
        match self {
            Self::Enroll => {
                let completion = EnrollmentCompletion {
                    credential: NewCredential::Password(pair),
                    audit: AuditEvent {
                        actor: Some(user_id.clone()),
                        action: "user.enrollment.complete".to_owned(),
                        detail: json!({ "user_id": user_id.0.to_string(), "method": "password_totp" }),
                    },
                };
                Ok(state
                    .store
                    .complete_enrollment(&state.tenant.id, token_hash, completion)
                    .await?
                    .is_some())
            }
            Self::Reset => {
                let completion = ResetCompletion {
                    credential: NewCredential::Password(pair),
                    audit: AuditEvent {
                        actor: Some(user_id.clone()),
                        action: "user.reset.complete".to_owned(),
                        detail: json!({ "user_id": user_id.0.to_string(), "method": "password_totp" }),
                    },
                };
                Ok(state
                    .store
                    .complete_reset(&state.tenant.id, token_hash, completion)
                    .await?
                    .is_some())
            }
        }
    }
}

/// `POST /enroll/password/start`.
///
/// # Errors
///
/// See [`start`].
pub async fn enroll_start(
    state: State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    start(state, headers, body, Link::Enroll).await
}

/// `POST /reset/password/start`.
///
/// # Errors
///
/// See [`start`].
pub async fn reset_start(
    state: State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    start(state, headers, body, Link::Reset).await
}

/// `POST /enroll/password/finish`.
///
/// # Errors
///
/// See [`finish`].
pub async fn enroll_finish(
    state: State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    finish(state, headers, body, Link::Enroll).await
}

/// `POST /reset/password/finish`.
///
/// # Errors
///
/// See [`finish`].
pub async fn reset_finish(
    state: State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    finish(state, headers, body, Link::Reset).await
}

/// Checks the link, charges it as its passkey twin does, then starts a setup for the user it names.
///
/// # Errors
///
/// Returns 403 for another origin, before any charge. Returns 400 for an unreadable body, 410 when the
/// link is unknown, spent, revoked, expired, or does not qualify, 429 when the link is over its limit,
/// and 500 on a store failure.
async fn start(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Body,
    link: Link,
) -> Result<Response, ApiError> {
    check_origin(&state, &headers)?;
    let request: TokenRequest = read_json(body).await?;
    let token_hash = SecretHash::of(&request.token);
    let owner = link.peek(&state, &token_hash).await.map_err(store_fail)?;
    crate::rate_limit::charge_resolved_account(
        &state,
        owner.as_ref().map(|user| &user.id),
        link.flow(),
        token_hash.as_str(),
    )
    .await?;
    let user = owner.ok_or_else(|| ApiError::new(StatusCode::GONE, link.gone()))?;
    let setup = begin_setup(&state, link.kind(), &token_hash, &user.id).await?;
    Ok(no_store(Json(SetupBody::from(setup)).into_response()))
}

/// Proves the password and first code, then spends the link and stores the pair with its ceremony.
///
/// # Errors
///
/// Returns 403 for another origin, before any charge. Returns 400 for an unreadable body, a password
/// that breaks the rules, or a wrong code; the setup survives those. Returns 410 for a link or setup that
/// is gone, bound elsewhere, or out of code attempts; returns 429 or 503 when the account or the hashing
/// slots refuse, and 500 on a store failure.
async fn finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Body,
    link: Link,
) -> Result<Response, ApiError> {
    check_origin(&state, &headers)?;
    let request: FinishRequest = read_json(body).await?;
    let token_hash = SecretHash::of(&request.token);
    let owner = link.peek(&state, &token_hash).await.map_err(store_fail)?;
    crate::rate_limit::charge_resolved_account(
        &state,
        owner.as_ref().map(|user| &user.id),
        link.flow(),
        token_hash.as_str(),
    )
    .await?;
    let user = owner.ok_or_else(|| ApiError::new(StatusCode::GONE, link.gone()))?;
    let user_id: UserId = user.id.clone();

    let setup = SetupFor {
        kind: link.kind(),
        binding: &token_hash,
        user: &user_id,
        username: &user.username,
        ceremony_id: request.ceremony_id,
    };
    let proof = prove_setup(&state, &setup, request.password, &request.code).await?;
    let pair = new_pair(proof, &user_id, link.kind());
    if !link
        .commit(&state, &token_hash, pair)
        .await
        .map_err(store_fail)?
    {
        return Err(ApiError::new(StatusCode::GONE, link.gone()));
    }
    // No session is made here. The person signs in with both factors after the setup.
    Ok(no_store(
        Json(json!({ "redirect": "/signin?notice=password-ready" })).into_response(),
    ))
}

/// Refuses a request from another origin. Nothing is charged before this check.
fn check_origin(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    if same_origin(state, headers) {
        Ok(())
    } else {
        Err(ApiError::new(StatusCode::FORBIDDEN, CROSS_ORIGIN))
    }
}
