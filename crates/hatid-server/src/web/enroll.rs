//! Passkey enrollment for an administrator-created user. The enrollment link's token is the only
//! credential the browser sends. The server finds the account from the stored link, so the browser
//! can never name a user or a username. A link is spent exactly once, by the passkey it registers.

use askama::Template;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, PasskeyRegistration, RegisterPublicKeyCredential,
};

use super::setup::{DUPLICATE_PASSKEY, NOT_RESIDENT, localhost_issuer_from_elsewhere, no_store};
use super::{
    ApiError, CEREMONY_EXPIRED, Started, encode_credential_id, internal_error, message_page,
    put_ceremony, render, reports_non_resident, require_resident_key, take_ceremony,
};
use crate::AppState;
use crate::store::{
    AuditEvent, CREDENTIAL_REGISTERED, EnrollmentCompletion, NewCredential, PasskeyRow, SecretHash,
    StoreError, now,
};
use hatid::UserId;

/// Shown for an unknown, spent, revoked or expired link, and for a user who already has a passkey.
pub(crate) const ENROLLMENT_LINK_INVALID: &str = "This enrollment link is invalid, expired, or already used. Ask an administrator for a new one.";

/// The label of the passkey an enrollment registers.
const ENROLLED_PASSKEY_NAME: &str = "Enrolled passkey";

#[derive(Template)]
#[template(path = "enroll.html")]
struct EnrollPage {
    username: String,
    display_name: String,
    issuer: String,
    token: String,
    warn_localhost: bool,
    script_needed: bool,
}

/// The page's query: `?token=`.
#[derive(Deserialize)]
pub struct PageQuery {
    token: Option<String>,
}

/// The no-script fallback body: `token` only.
#[derive(Deserialize)]
pub struct TokenForm {
    token: String,
}

/// The start request. Its only field is the token. Any other field is ignored.
#[derive(Deserialize)]
pub struct StartRequest {
    token: String,
}

/// Server-held state between start and finish. It keeps the token's hash, never the token, and the
/// user the link names, so a finish under another link or for another user is refused.
#[derive(Serialize, Deserialize)]
struct EnrollState {
    registration: PasskeyRegistration,
    /// The link's token hash, as its 64 hex characters. The token itself is not kept.
    token_hash: String,
    user_id: Uuid,
}

#[derive(Deserialize)]
pub struct FinishRequest {
    token: String,
    ceremony_id: Uuid,
    credential: RegisterPublicKeyCredential,
}

/// `GET /enroll?token=`: the enrollment page for a usable link, and a 410 page otherwise. The response
/// carries the token, so it is never cached.
pub async fn page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Response {
    let token = query.token.unwrap_or_default();
    no_store(enroll_page(&state, &headers, token, false).await)
}

/// `POST /enroll`: the form's fallback when its script did not run. The token travels in the body.
pub async fn form_fallback(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<TokenForm>,
) -> Response {
    no_store(enroll_page(&state, &headers, form.token, true).await)
}

async fn enroll_page(
    state: &AppState,
    headers: &HeaderMap,
    token: String,
    script_needed: bool,
) -> Response {
    match state
        .store
        .peek_enrollment(&state.tenant.id, &SecretHash::of(&token))
        .await
    {
        Ok(Some(user)) => render(
            StatusCode::OK,
            &EnrollPage {
                username: user.username,
                display_name: user.display_name.unwrap_or_default(),
                issuer: state.config.issuer_str().to_owned(),
                token,
                warn_localhost: localhost_issuer_from_elsewhere(state, headers),
                script_needed,
            },
        ),
        Ok(None) => message_page(
            StatusCode::GONE,
            "Enrollment link unavailable",
            ENROLLMENT_LINK_INVALID,
        ),
        Err(err) => internal_error(err),
    }
}

/// `POST /enroll/passkey/start`: checks the link, then starts a resident-key registration for the
/// account the link names. The browser's other fields are ignored.
///
/// # Errors
///
/// Returns 410 for a link that is unknown, spent, revoked, expired, or whose user already has a
/// passkey, and 500 when the store or the WebAuthn library fails.
pub async fn start(
    State(state): State<AppState>,
    Json(request): Json<StartRequest>,
) -> Result<Json<Started<CreationChallengeResponse>>, ApiError> {
    let token_hash = SecretHash::of(&request.token);
    let owner = state
        .store
        .peek_enrollment(&state.tenant.id, &token_hash)
        .await?;
    crate::rate_limit::charge_resolved_account(
        &state,
        owner.as_ref().map(|user| &user.id),
        "enroll",
        token_hash.as_str(),
    )
    .await?;
    let user = owner.ok_or_else(|| ApiError::new(StatusCode::GONE, ENROLLMENT_LINK_INVALID))?;

    let display_name = user
        .display_name
        .clone()
        .unwrap_or_else(|| user.username.clone());
    let (mut options, registration) = state
        .webauthn
        .start_passkey_registration(user.id.0, &user.username, &display_name, None)
        .map_err(ApiError::internal)?;
    require_resident_key(&mut options);
    let ceremony_id = put_ceremony(
        &state,
        "enroll",
        &EnrollState {
            registration,
            token_hash: token_hash.as_str().to_owned(),
            user_id: user.id.0,
        },
    )
    .await?;
    Ok(Json(Started {
        ceremony_id,
        options,
    }))
}

/// `POST /enroll/passkey/finish`: verifies the passkey, then spends the link and stores the passkey in
/// one transaction. A link that changed or ended while the ceremony ran is refused by the store.
///
/// # Errors
///
/// Returns 410 for an expired ceremony, a ceremony started under another link, or a spent link; 400
/// when the passkey fails verification, is not resident, or is already registered; and 500 when the
/// store fails.
pub async fn finish(
    State(state): State<AppState>,
    Json(request): Json<FinishRequest>,
) -> Result<Response, ApiError> {
    let token_hash = SecretHash::of(&request.token);
    let owner = state
        .store
        .peek_enrollment(&state.tenant.id, &token_hash)
        .await?;
    crate::rate_limit::charge_resolved_account(
        &state,
        owner.as_ref().map(|user| &user.id),
        "enroll",
        token_hash.as_str(),
    )
    .await?;
    let pending: EnrollState = take_ceremony(&state, "enroll", request.ceremony_id).await?;
    if token_hash.as_str() != pending.token_hash {
        return Err(ApiError::new(StatusCode::GONE, CEREMONY_EXPIRED));
    }
    let passkey = state
        .webauthn
        .finish_passkey_registration(&request.credential, &pending.registration)
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "The passkey could not be registered. Start again.",
            )
        })?;
    if reports_non_resident(&request.credential) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, NOT_RESIDENT));
    }

    let credential_id = encode_credential_id(passkey.cred_id().as_slice());
    let duplicate = state
        .store
        .all_passkeys(&state.tenant.id)
        .await?
        .iter()
        .any(|row| row.credential_id == credential_id);
    if duplicate {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, DUPLICATE_PASSKEY));
    }

    let user_id = UserId(pending.user_id);
    let passkey_json = serde_json::to_string(&passkey).map_err(ApiError::internal)?;
    let completion = EnrollmentCompletion {
        credential: NewCredential::Passkey(PasskeyRow {
            id: Uuid::new_v4(),
            user_id: user_id.clone(),
            credential_id,
            passkey_json,
            name: ENROLLED_PASSKEY_NAME.to_owned(),
            created_at: now(),
            last_used_at: None,
        }),
        audit: AuditEvent {
            actor: Some(user_id.clone()),
            action: "user.enrollment.complete".to_owned(),
            detail: json!({ "user_id": user_id.0.to_string() }),
        },
    };
    let outcome = state
        .store
        .complete_enrollment(&state.tenant.id, &token_hash, completion)
        .await;
    match outcome {
        Ok(Some(_)) => Ok((
            [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
            Json(json!({ "redirect": "/signin" })),
        )
            .into_response()),
        Ok(None) => Err(ApiError::new(StatusCode::GONE, ENROLLMENT_LINK_INVALID)),
        Err(StoreError::Conflict(message)) if message == CREDENTIAL_REGISTERED => {
            Err(ApiError::new(StatusCode::BAD_REQUEST, DUPLICATE_PASSKEY))
        }
        Err(other) => Err(other.into()),
    }
}
