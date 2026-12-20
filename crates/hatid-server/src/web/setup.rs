//! First-run setup. The one-time setup link opens a page that registers the first administrator's
//! passkey. Finishing the passkey creates the administrator, adds it to `hatid-admins`, locks the
//! issuer and signs the browser in, all in one database transaction.

use askama::Template;
use axum::Form;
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

use super::{
    ApiError, SETUP_LINK_INVALID, Started, encode_credential_id, internal_error, message_page,
    put_ceremony, render, reports_non_resident, require_resident_key, take_ceremony,
};
use crate::AppState;
use crate::session;
use crate::store::{
    BootstrapCompletion, CREDENTIAL_REGISTERED, PasskeyRow, SecretHash, StoreError, USERNAME_TAKEN,
    now,
};
use hatid::{ADMINS_GROUP, UserId};

const USERNAME_MAX_CHARS: usize = 64;
const DISPLAY_NAME_MAX_CHARS: usize = 128;
const PASSKEY_NAME: &str = "Setup passkey";
pub(crate) const NOT_RESIDENT: &str = "This authenticator did not keep the passkey on the device, so it could not sign you in later. Use a passkey that is saved on the device.";
pub(crate) const DUPLICATE_PASSKEY: &str =
    "This passkey is already registered. Use a different authenticator.";

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupPage {
    issuer: String,
    token: String,
    warn_localhost: bool,
    script_needed: bool,
}

/// The setup page's query: `?token=`.
#[derive(Deserialize)]
pub struct PageQuery {
    token: Option<String>,
}

/// The form's no-script fallback body: `token` only.
#[derive(Deserialize)]
pub struct TokenForm {
    token: String,
}

/// The setup form. Passkey start and finish both accept the fields the page posts.
#[derive(Deserialize)]
pub struct StartRequest {
    token: String,
    username: String,
    #[serde(default)]
    display_name: String,
}

/// Server-held state between start and finish. The browser never supplies the username or the
/// user ID. The user ID is allocated here and is the WebAuthn user handle of the passkey.
#[derive(Serialize, Deserialize)]
struct RegisterState {
    registration: PasskeyRegistration,
    user_id: Uuid,
    username: String,
    display_name: String,
}

#[derive(Deserialize)]
pub struct FinishRequest {
    token: String,
    ceremony_id: Uuid,
    credential: RegisterPublicKeyCredential,
}

/// `GET /setup?token=`: the setup form while the link is valid, and a 410 page otherwise. The
/// response carries the token, so it is never cached.
pub async fn page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
) -> Response {
    let token = query.token.unwrap_or_default();
    no_store(setup_page(&state, &headers, token, false).await)
}

/// `POST /setup`: the form's fallback when its script did not run. The token travels in the body,
/// not the URL. Passkey registration needs JavaScript, so the form is shown again with a notice.
pub async fn form_fallback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    no_store(setup_page(&state, &headers, form.token, true).await)
}

async fn setup_page(
    state: &AppState,
    headers: &HeaderMap,
    token: String,
    script_needed: bool,
) -> Response {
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
                warn_localhost: localhost_issuer_from_elsewhere(state, headers),
                script_needed,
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

/// Marks a response that carries the setup token as not cacheable.
pub(crate) fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `POST /setup/passkey/start`: checks the token and the username, then starts a registration
/// that requires a resident key.
///
/// # Errors
///
/// Returns 410 for a spent or expired setup link, 400 or 409 for a bad or taken username, and 500
/// when the store fails.
pub async fn start(
    State(state): State<AppState>,
    Json(request): Json<StartRequest>,
) -> Result<Json<Started<CreationChallengeResponse>>, ApiError> {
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

    let user_id = UserId(Uuid::new_v4());
    let (mut options, registration) = state
        .webauthn
        .start_passkey_registration(
            user_id.0,
            &username,
            display_name.as_deref().unwrap_or(&username),
            None,
        )
        .map_err(ApiError::internal)?;
    require_resident_key(&mut options);
    let ceremony_id = put_ceremony(
        &state,
        "register",
        &RegisterState {
            registration,
            user_id: user_id.0,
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

/// `POST /setup/passkey/finish`: verifies the passkey, then creates the administrator in one
/// transaction that also consumes the setup token. If any write fails, nothing is kept and the
/// link still works. The session starts only after that transaction commits.
///
/// # Errors
///
/// Returns 410 for an expired ceremony or spent link, 400 when the passkey fails verification or
/// is not resident, 409 when the username is taken, and 500 when the store fails.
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
    if reports_non_resident(&request.credential) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, NOT_RESIDENT));
    }

    // WebAuthn requires a credential ID to be new. Checking here gives a clear message before any
    // write. The transaction's unique constraint still guards against a race.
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
    let credential_id = encode_credential_id(passkey.cred_id().as_slice());
    // The row's stable ID is what the session guard checks. Setup never rewrites the registered state.
    let passkey_id = Uuid::new_v4();
    let outcome = state
        .store
        .complete_bootstrap(
            &state.tenant.id,
            &SecretHash::of(&request.token),
            BootstrapCompletion {
                expected_issuer: state.config.issuer_str().to_owned(),
                username: pending.username.clone(),
                display_name: (!pending.display_name.is_empty())
                    .then(|| pending.display_name.clone()),
                passkey: PasskeyRow {
                    id: passkey_id,
                    user_id,
                    credential_id: credential_id.clone(),
                    passkey_json,
                    name: PASSKEY_NAME.to_owned(),
                    created_at: now(),
                    last_used_at: None,
                },
                admin_group: ADMINS_GROUP.to_owned(),
                audit_action: "admin.bootstrap".to_owned(),
                audit_detail: json!({ "username": pending.username }),
            },
        )
        .await;
    let user = match outcome {
        Ok(Some(user)) => user,
        Ok(None) => return Err(ApiError::new(StatusCode::GONE, SETUP_LINK_INVALID)),
        Err(StoreError::Conflict(message)) if message == USERNAME_TAKEN => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "That username is already taken. Choose another.",
            ));
        }
        Err(StoreError::Conflict(message)) if message == CREDENTIAL_REGISTERED => {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, DUPLICATE_PASSKEY));
        }
        Err(other) => return Err(other.into()),
    };

    // The session is stored only while the row setup registered still belongs to the user, matched by its
    // ID alone. A reset that won a race after setup committed leaves no session. The registered state is
    // not rewritten, so a newer state stored by a concurrent sign-in survives.
    let started = session::start_for_passkey(&state, user.id, passkey_id)
        .await?
        .ok_or_else(|| ApiError::internal("the passkey stored by setup is no longer registered"))?;
    Ok((
        [
            (header::SET_COOKIE, started.cookie),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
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
pub(crate) fn localhost_issuer_from_elsewhere(state: &AppState, headers: &HeaderMap) -> bool {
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
