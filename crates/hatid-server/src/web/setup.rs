//! First-run setup. The one-time setup link opens a page that registers the first administrator's
//! passkey. Finishing the passkey creates the user, adds it to `hatid-admins`, locks the issuer,
//! and signs the browser in.

use askama::Template;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use webauthn_rs::prelude::{PasskeyRegistration, RegisterPublicKeyCredential};

use crate::AppState;
use crate::session;
use crate::store::{NewUser, PasskeyRow, SecretHash, StoreError, now};
use hatid::ADMINS_GROUP;

use super::{
    ApiError, SETUP_LINK_INVALID, Started, encode_credential_id, internal_error, message_page,
    put_ceremony, render, take_ceremony,
};

const USERNAME_MAX_CHARS: usize = 64;
const DISPLAY_NAME_MAX_CHARS: usize = 128;
const PASSKEY_NAME: &str = "Setup passkey";

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupPage {
    issuer: String,
    token: String,
    warn_localhost: bool,
}

/// The setup page's query: `?token=`.
#[derive(Deserialize)]
pub struct PageQuery {
    token: Option<String>,
}

/// The setup form. Passkey start and finish both accept the fields the page posts.
#[derive(Deserialize)]
pub struct StartRequest {
    token: String,
    username: String,
    #[serde(default)]
    display_name: String,
}

/// Server-held state between start and finish. The browser never supplies the username.
#[derive(Serialize, Deserialize)]
struct RegisterState {
    registration: PasskeyRegistration,
    username: String,
    display_name: String,
}

#[derive(Deserialize)]
pub struct FinishRequest {
    token: String,
    ceremony_id: Uuid,
    credential: RegisterPublicKeyCredential,
}

/// `GET /setup?token=`: the setup form while the link is valid, and a 410 page otherwise.
pub async fn page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Response {
    let token = query.token.unwrap_or_default();
    match state
        .store
        .peek_setup_token(&state.tenant.id, &SecretHash::of(&token))
        .await
    {
        Ok(true) => render(
            StatusCode::OK,
            &SetupPage {
                issuer: state.config.issuer_str().to_owned(),
                token,
                warn_localhost: localhost_issuer_from_elsewhere(&state, &headers),
            },
        ),
        Ok(false) => message_page(
            StatusCode::GONE,
            "Setup link unavailable",
            SETUP_LINK_INVALID,
        ),
        Err(err) => internal_error(err),
    }
}

/// `POST /setup/passkey/start`: checks the token and the username, then starts a registration.
///
/// # Errors
///
/// Returns 410 for a spent or expired setup link, 400 or 409 for a bad or taken username, and 500
/// when the store fails.
pub async fn start(
    State(state): State<AppState>,
    Json(request): Json<StartRequest>,
) -> Result<Json<Started<webauthn_rs::prelude::CreationChallengeResponse>>, ApiError> {
    if !state
        .store
        .peek_setup_token(&state.tenant.id, &SecretHash::of(&request.token))
        .await?
    {
        return Err(ApiError::new(StatusCode::GONE, SETUP_LINK_INVALID));
    }

    let username = clean_username(&request.username)?;
    let display_name = clean_display_name(&request.display_name)?;
    let taken = state
        .store
        .list_users(&state.tenant.id)
        .await?
        .iter()
        .any(|user| user.username == username);
    if taken {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "That username is already taken.",
        ));
    }

    let (options, registration) = state
        .webauthn
        .start_passkey_registration(
            Uuid::new_v4(),
            &username,
            display_name.as_deref().unwrap_or(&username),
            None,
        )
        .map_err(ApiError::internal)?;
    let ceremony_id = put_ceremony(
        &state,
        "register",
        &RegisterState {
            registration,
            username,
            display_name: display_name.unwrap_or_default(),
        },
    )
    .await?;
    Ok(Json(Started {
        ceremony_id,
        options,
    }))
}

/// `POST /setup/passkey/finish`: verifies the passkey, consumes the setup token, then creates the
/// administrator. Verification comes first, so a bad passkey leaves the link usable. The token is
/// consumed atomically, so the link works once even under concurrent requests.
///
/// # Errors
///
/// Returns 410 for an expired ceremony or spent link, 400 when the passkey fails verification, 409
/// when the username is taken, and 500 when the store fails.
pub async fn finish(
    State(state): State<AppState>,
    Json(request): Json<FinishRequest>,
) -> Result<Response, ApiError> {
    let pending: RegisterState = take_ceremony(&state, "register", request.ceremony_id).await?;
    let passkey = state
        .webauthn
        .finish_passkey_registration(&request.credential, &pending.registration)
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "The passkey could not be registered. Start again.",
            )
        })?;

    // WebAuthn requires a credential ID to be new. Checking here, before any row is written, keeps
    // a duplicate from leaving a half-built administrator behind.
    let credential_id = encode_credential_id(passkey.cred_id().as_slice());
    let duplicate = state
        .store
        .all_passkeys(&state.tenant.id)
        .await?
        .iter()
        .any(|row| row.credential_id == credential_id);
    if duplicate {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "This passkey is already registered. Use a different authenticator.",
        ));
    }

    if !state
        .store
        .consume_setup_token(&state.tenant.id, &SecretHash::of(&request.token))
        .await?
    {
        return Err(ApiError::new(StatusCode::GONE, SETUP_LINK_INVALID));
    }

    let user = state
        .store
        .create_user(
            &state.tenant.id,
            NewUser {
                username: pending.username.clone(),
                email: None,
                email_verified: false,
                display_name: (!pending.display_name.is_empty()).then_some(pending.display_name),
            },
        )
        .await
        .map_err(|err| match err {
            StoreError::Conflict(_) => ApiError::new(
                StatusCode::CONFLICT,
                "That username is already taken. Run hatid-server setup-link for a new link.",
            ),
            other => other.into(),
        })?;

    let admins = state
        .store
        .ensure_group(&state.tenant.id, ADMINS_GROUP)
        .await?;
    state.store.add_member(&admins, &user.id).await?;
    let passkey_json = serde_json::to_string(&passkey).map_err(ApiError::internal)?;
    state
        .store
        .add_passkey(
            &state.tenant.id,
            PasskeyRow {
                id: Uuid::new_v4(),
                user_id: user.id.clone(),
                credential_id,
                passkey_json,
                name: PASSKEY_NAME.to_owned(),
                created_at: now(),
                last_used_at: None,
            },
        )
        .await?;
    state.store.lock_issuer(&state.tenant.id).await?;
    state
        .store
        .append_audit(
            &state.tenant.id,
            Some(user.id.clone()),
            "admin.bootstrap",
            json!({ "username": user.username }),
        )
        .await?;

    let cookie = session::start(&state, user.id).await?;
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "redirect": "/" })),
    )
        .into_response())
}

fn clean_username(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty()
        || name.chars().count() > USERNAME_MAX_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Enter a username of 1 to 64 characters.",
        ));
    }
    Ok(name.to_owned())
}

fn clean_display_name(raw: &str) -> Result<Option<String>, ApiError> {
    let name = raw.trim();
    if name.chars().count() > DISPLAY_NAME_MAX_CHARS || name.chars().any(char::is_control) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Enter a display name of up to 128 characters.",
        ));
    }
    Ok((!name.is_empty()).then(|| name.to_owned()))
}

/// True when the issuer is a loopback name and this page was opened under some other host name. A
/// passkey is bound to the issuer's host, so it cannot be used from any other name.
fn localhost_issuer_from_elsewhere(state: &AppState, headers: &HeaderMap) -> bool {
    let host_header = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    opened_from_other_host(state.config.issuer.host_str(), host_header)
}

/// The pure rule behind [`localhost_issuer_from_elsewhere`]. A missing `Host` header is not
/// treated as another host.
fn opened_from_other_host(issuer_host: Option<&str>, host_header: Option<&str>) -> bool {
    let Some(issuer_host) = issuer_host.map(bare_host) else {
        return false;
    };
    if !is_loopback_name(issuer_host) {
        return false;
    }
    host_header.is_some_and(|authority| bare_host(host_without_port(authority)) != issuer_host)
}

/// The host of an authority without its port. An IPv6 literal keeps its brackets.
fn host_without_port(authority: &str) -> &str {
    if let Some(end) = authority.find(']') {
        return &authority[..=end];
    }
    match authority.rsplit_once(':') {
        Some((host, _)) if !host.contains(':') => host,
        _ => authority,
    }
}

/// Strips the brackets from an IPv6 literal, so `[::1]` and `::1` compare equal.
fn bare_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
}

fn is_loopback_name(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_header_port_is_removed() {
        assert_eq!(host_without_port("localhost:8080"), "localhost");
        assert_eq!(host_without_port("[::1]:8080"), "[::1]");
        assert_eq!(host_without_port("id.example.org"), "id.example.org");
        assert_eq!(host_without_port("[::1]"), "[::1]");
    }

    #[test]
    fn localhost_issuer_opened_from_another_name_warns() {
        assert!(opened_from_other_host(
            Some("localhost"),
            Some("192.168.1.20:8080")
        ));
        assert!(opened_from_other_host(
            Some("localhost"),
            Some("127.0.0.1:8080")
        ));
        assert!(opened_from_other_host(
            Some("[::1]"),
            Some("localhost:8080")
        ));
    }

    #[test]
    fn localhost_issuer_opened_as_localhost_does_not_warn() {
        assert!(!opened_from_other_host(
            Some("localhost"),
            Some("localhost:8080")
        ));
        assert!(!opened_from_other_host(Some("[::1]"), Some("[::1]:8080")));
        assert!(!opened_from_other_host(Some("localhost"), None));
    }

    #[test]
    fn public_issuer_never_warns() {
        assert!(!opened_from_other_host(
            Some("id.example.org"),
            Some("evil.example")
        ));
        assert!(!opened_from_other_host(None, Some("localhost")));
    }

    #[test]
    fn username_rules() {
        assert_eq!(clean_username("  alice ").expect("valid"), "alice");
        assert!(clean_username("   ").is_err());
        assert!(clean_username(&"a".repeat(65)).is_err());
        assert!(clean_username("bad\nname").is_err());
    }

    #[test]
    fn blank_display_name_is_absent() {
        assert_eq!(clean_display_name("   ").expect("valid"), None);
        assert_eq!(
            clean_display_name(" Alice ").expect("valid"),
            Some("Alice".to_owned())
        );
    }
}
