//! Account recovery. A user whose passkeys are lost opens a reset link an administrator issued, and
//! registers a replacement passkey. The store spends the link and replaces every credential of the
//! account in one transaction: the old passkeys are deleted, and every session, refresh token and unused
//! authorization code of the user ends. The link is the only credential the browser sends, and the user
//! is found from the stored link, never from the request.

use askama::Template;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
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
    AuditEvent, CREDENTIAL_REGISTERED, NewCredential, PasskeyRow, ResetCompletion, SecretHash,
    StoreError, now,
};
use hatid::UserId;

/// Shown for an unknown, spent, reissued-over, or expired recovery link.
pub(crate) const RESET_LINK_INVALID: &str =
    "This recovery link is invalid, expired, or already used. Ask an administrator for a new one.";

/// The label of the passkey a recovery registers.
const RECOVERED_PASSKEY_NAME: &str = "Recovered passkey";

#[derive(Template)]
#[template(path = "reset.html")]
struct ResetPage {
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

/// Server-held state between start and finish. It keeps the link's token hash and the user the link names,
/// so a finish under another link, or for another user, is refused.
#[derive(Serialize, Deserialize)]
struct ResetState {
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

/// `GET /reset?token=`: the recovery page for a usable link, and a 410 page otherwise. The response carries
/// the token, so it is never cached.
pub async fn page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Response {
    let token = query.token.unwrap_or_default();
    no_store(reset_page(&state, &headers, token, false).await)
}

/// `POST /reset`: the form's fallback when its script did not run. The token travels in the body.
pub async fn form_fallback(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<TokenForm>,
) -> Response {
    no_store(reset_page(&state, &headers, form.token, true).await)
}

async fn reset_page(
    state: &AppState,
    headers: &HeaderMap,
    token: String,
    script_needed: bool,
) -> Response {
    match state
        .store
        .peek_reset(&state.tenant.id, &SecretHash::of(&token))
        .await
    {
        Ok(Some(user)) => render(
            StatusCode::OK,
            &ResetPage {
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
            "Recovery link unavailable",
            RESET_LINK_INVALID,
        ),
        Err(err) => internal_error(err),
    }
}

/// `POST /reset/passkey/start`: checks the link, then starts a resident-key registration for the account
/// the link names.
///
/// # Errors
///
/// Returns 410 for a link that is unknown, spent, reissued over, or expired, and 500 when the store or the
/// WebAuthn library fails.
pub async fn start(
    State(state): State<AppState>,
    Json(request): Json<StartRequest>,
) -> Result<Json<Started<CreationChallengeResponse>>, ApiError> {
    let token_hash = SecretHash::of(&request.token);
    let owner = state
        .store
        .peek_reset(&state.tenant.id, &token_hash)
        .await?;
    crate::rate_limit::charge_resolved_account(
        &state,
        owner.as_ref().map(|user| &user.id),
        "reset",
        token_hash.as_str(),
    )
    .await?;
    let user = owner.ok_or_else(|| ApiError::new(StatusCode::GONE, RESET_LINK_INVALID))?;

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
        "reset",
        &ResetState {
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

/// `POST /reset/passkey/finish`: verifies the passkey, then spends the link and replaces the account's
/// credentials and sessions in one transaction. A link that changed or ended while the ceremony ran is
/// refused by the store, and nothing is written.
///
/// # Errors
///
/// Returns 410 for an expired ceremony, a ceremony started under another link, or a link that is no longer
/// usable; 400 when the passkey fails verification, is not resident, or is already registered to someone
/// else; and 500 when the store fails.
pub async fn finish(
    State(state): State<AppState>,
    Json(request): Json<FinishRequest>,
) -> Result<Response, ApiError> {
    let token_hash = SecretHash::of(&request.token);
    let owner = state
        .store
        .peek_reset(&state.tenant.id, &token_hash)
        .await?;
    crate::rate_limit::charge_resolved_account(
        &state,
        owner.as_ref().map(|user| &user.id),
        "reset",
        token_hash.as_str(),
    )
    .await?;
    let pending: ResetState = take_ceremony(&state, "reset", request.ceremony_id).await?;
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

    let user_id = UserId(pending.user_id);
    let passkey_json = serde_json::to_string(&passkey).map_err(ApiError::internal)?;
    let completion = ResetCompletion {
        credential: NewCredential::Passkey(PasskeyRow {
            id: Uuid::new_v4(),
            user_id: user_id.clone(),
            credential_id: encode_credential_id(passkey.cred_id().as_slice()),
            passkey_json,
            name: RECOVERED_PASSKEY_NAME.to_owned(),
            created_at: now(),
            last_used_at: None,
        }),
        audit: AuditEvent {
            actor: Some(user_id.clone()),
            action: "user.reset.complete".to_owned(),
            detail: json!({ "user_id": user_id.0.to_string() }),
        },
    };
    match state
        .store
        .complete_reset(&state.tenant.id, &token_hash, completion)
        .await
    {
        Ok(Some(_)) => Ok(no_store(
            Json(json!({ "redirect": "/signin?notice=recovered" })).into_response(),
        )),
        Ok(None) => Err(ApiError::new(StatusCode::GONE, RESET_LINK_INVALID)),
        Err(StoreError::Conflict(message)) if message == CREDENTIAL_REGISTERED => {
            Err(ApiError::new(StatusCode::BAD_REQUEST, DUPLICATE_PASSKEY))
        }
        Err(other) => Err(other.into()),
    }
}
