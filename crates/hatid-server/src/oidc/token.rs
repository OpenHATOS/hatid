//! `POST /token`: the authorization code and refresh token grants, and client authentication.
//!
//! Every response is marked `Cache-Control: no-store`. Failures are JSON with an OAuth error code
//! and a status. Client authentication failures are 401; a `WWW-Authenticate: Basic` challenge goes
//! with them when the client tried HTTP Basic.

use axum::Json;
use axum::extract::rejection::FormRejection;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hatid::UserId;
use hatid::oidc::{OAuthError, TokenResponse};
use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    ACCESS_TOKEN_TTL, AccessClaims, ID_TOKEN_TTL, REFRESH_TOKEN_TTL, constant_time_eq, has_scope,
    is_pkce_value, no_store, s256, user_claims,
};
use crate::AppState;
use crate::session::random_value;
use crate::store::{ClientRow, RefreshTokenRow, SecretHash, UserRow, now};

/// The form fields the token endpoint reads. Unknown fields are ignored. The struct has no `Debug`,
/// so a secret cannot reach a log through it.
#[derive(Deserialize)]
pub struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// Handles `POST /token`.
pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<TokenForm>, FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return Failure::invalid_request("the body must be a form-encoded request").into_response();
    };
    match exchange(&state, &headers, &form).await {
        Ok(tokens) => no_store((StatusCode::OK, Json(tokens)).into_response()),
        Err(failure) => failure.into_response(),
    }
}

/// A failed token request: its status, its OAuth error, and whether a Basic challenge goes with it.
#[derive(Debug)]
struct Failure {
    status: StatusCode,
    error: OAuthError,
    basic_challenge: bool,
}

impl Failure {
    fn bad_request(error: &str, description: &str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error: OAuthError {
                error: error.to_owned(),
                error_description: Some(description.to_owned()),
            },
            basic_challenge: false,
        }
    }

    fn invalid_request(description: &str) -> Self {
        Self::bad_request("invalid_request", description)
    }

    /// The one error for every way a code or refresh token can be unusable, so the response does
    /// not say which check failed.
    fn invalid_grant() -> Self {
        Self::bad_request(
            "invalid_grant",
            "the grant is invalid, expired, already used, or does not match this client",
        )
    }

    /// The one error for every client authentication failure, so the response does not say whether
    /// the client exists.
    fn invalid_client(basic: bool) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: OAuthError {
                error: "invalid_client".to_owned(),
                error_description: Some("client authentication failed".to_owned()),
            },
            basic_challenge: basic,
        }
    }

    /// A storage or signing failure. The cause is logged and never sent to the client.
    fn server(err: impl std::fmt::Display) -> Self {
        tracing::error!(error = %err, "token request failed");
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            error: OAuthError {
                error: "server_error".to_owned(),
                error_description: None,
            },
            basic_challenge: false,
        }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(self.error)).into_response();
        if self.basic_challenge {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic"));
        }
        no_store(response)
    }
}

/// Authenticates the client, checks the grant type against what the client may use, and runs the
/// grant.
async fn exchange(
    state: &AppState,
    headers: &HeaderMap,
    form: &TokenForm,
) -> Result<TokenResponse, Failure> {
    let client = authenticate_client(state, headers, form).await?;
    let grant = form
        .grant_type
        .as_deref()
        .ok_or_else(|| Failure::invalid_request("grant_type is required"))?;
    if grant != "authorization_code" && grant != "refresh_token" {
        return Err(Failure::bad_request(
            "unsupported_grant_type",
            "the grant type is not supported",
        ));
    }
    let allowed: Vec<String> =
        serde_json::from_str(&client.grant_types_json).map_err(Failure::server)?;
    if !allowed.iter().any(|item| item == grant) {
        return Err(Failure::bad_request(
            "unauthorized_client",
            "this client may not use this grant type",
        ));
    }

    if grant == "authorization_code" {
        authorization_code(state, &client, form).await
    } else {
        refresh_token(state, &client, form).await
    }
}

/// Identifies the client and checks its credentials. A public client identifies itself with
/// `client_id` and sends no secret. A confidential client authenticates with its secret, by HTTP
/// Basic (`client_secret_basic`) or in the form (`client_secret_post`). It may not use both.
async fn authenticate_client(
    state: &AppState,
    headers: &HeaderMap,
    form: &TokenForm,
) -> Result<ClientRow, Failure> {
    let (client_id, secret, via_basic) = if let Some((id, secret)) = basic_credentials(headers)? {
        if form.client_secret.is_some() {
            return Err(Failure::invalid_request(
                "use one client authentication method",
            ));
        }
        if form.client_id.as_deref().is_some_and(|other| other != id) {
            return Err(Failure::invalid_client(true));
        }
        (id, Some(secret), true)
    } else {
        let id = form
            .client_id
            .clone()
            .ok_or_else(|| Failure::invalid_client(false))?;
        (id, form.client_secret.clone(), false)
    };

    let client = state
        .store
        .get_client(&state.tenant.id, &client_id)
        .await
        .map_err(Failure::server)?
        .ok_or_else(|| Failure::invalid_client(via_basic))?;
    // An empty secret is no secret, so a public client that sends `client_id:` is accepted.
    let presented = secret.filter(|value| !value.is_empty());
    match client.client_type.as_str() {
        "public" => match presented {
            None => Ok(client),
            Some(_) => Err(Failure::invalid_client(via_basic)),
        },
        "confidential" => {
            let verified = match (presented.as_deref(), client.secret_hash.as_deref()) {
                (Some(secret), Some(stored)) => constant_time_eq(
                    SecretHash::of(secret).as_str().as_bytes(),
                    stored.as_bytes(),
                ),
                _ => false,
            };
            if verified {
                Ok(client)
            } else {
                Err(Failure::invalid_client(via_basic))
            }
        }
        _ => Err(Failure::server("the client has an unknown type")),
    }
}

/// The client ID and secret from an `Authorization: Basic` header, or `None` when there is no Basic
/// credential. RFC 6749 §2.3.1 form-decodes both halves.
fn basic_credentials(headers: &HeaderMap) -> Result<Option<(String, String)>, Failure> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let text = value.to_str().map_err(|_| Failure::invalid_client(true))?;
    let Some((scheme, encoded)) = text.split_once(' ') else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return Ok(None);
    }
    let decoded = STANDARD
        .decode(encoded.trim())
        .map_err(|_| Failure::invalid_client(true))?;
    let decoded = String::from_utf8(decoded).map_err(|_| Failure::invalid_client(true))?;
    let (id, secret) = decoded
        .split_once(':')
        .ok_or_else(|| Failure::invalid_client(true))?;
    Ok(Some((form_decode(id), form_decode(secret))))
}

/// Undoes the `application/x-www-form-urlencoded` encoding of one value.
fn form_decode(text: &str) -> String {
    url::form_urlencoded::parse(format!("v={text}").as_bytes())
        .next()
        .map_or_else(String::new, |(_, value)| value.into_owned())
}

/// `grant_type=authorization_code`: redeems a code once, with its redirect URI and PKCE verifier.
async fn authorization_code(
    state: &AppState,
    client: &ClientRow,
    form: &TokenForm,
) -> Result<TokenResponse, Failure> {
    let code = form
        .code
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Failure::invalid_request("code is required"))?;
    let redirect_uri = form
        .redirect_uri
        .as_deref()
        .ok_or_else(|| Failure::invalid_request("redirect_uri is required"))?;

    // The lookup spends the code, so every check after it fails with the code already used.
    let row = state
        .store
        .consume_auth_code(&state.tenant.id, &SecretHash::of(code))
        .await
        .map_err(Failure::server)?
        .ok_or_else(Failure::invalid_grant)?;
    if row.client_id != client.id || row.redirect_uri != redirect_uri {
        return Err(Failure::invalid_grant());
    }
    if let Some(challenge) = row.code_challenge.as_deref() {
        let verifier = form
            .code_verifier
            .as_deref()
            .filter(|value| is_pkce_value(value))
            .ok_or_else(Failure::invalid_grant)?;
        if !constant_time_eq(s256(verifier).as_bytes(), challenge.as_bytes()) {
            return Err(Failure::invalid_grant());
        }
    }

    let user = load_user(state, &row.user_id).await?;
    issue(
        state,
        client,
        &user,
        &row.scope,
        row.nonce.as_deref(),
        row.auth_time,
    )
    .await
}

/// `grant_type=refresh_token`: rotates the refresh token. The presented token is revoked by the
/// lookup, so reusing it fails. The granted scope is kept, and the `scope` parameter is ignored.
async fn refresh_token(
    state: &AppState,
    client: &ClientRow,
    form: &TokenForm,
) -> Result<TokenResponse, Failure> {
    let presented = form
        .refresh_token
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Failure::invalid_request("refresh_token is required"))?;
    let row = state
        .store
        .consume_refresh_token(&state.tenant.id, &SecretHash::of(presented))
        .await
        .map_err(Failure::server)?
        .ok_or_else(Failure::invalid_grant)?;
    if row.client_id != client.id {
        return Err(Failure::invalid_grant());
    }

    let user = load_user(state, &row.user_id).await?;
    issue(state, client, &user, &row.scope, None, row.auth_time).await
}

async fn load_user(state: &AppState, user_id: &UserId) -> Result<UserRow, Failure> {
    state
        .store
        .get_user(&state.tenant.id, user_id)
        .await
        .map_err(Failure::server)?
        .ok_or_else(Failure::invalid_grant)
}

/// Issues the tokens for a granted scope: an access token always, an ID token when `openid` was
/// granted, and a refresh token when `offline_access` was granted. The refresh token is new on each
/// call, because the grant that asked for it has already revoked its predecessor.
async fn issue(
    state: &AppState,
    client: &ClientRow,
    user: &UserRow,
    scope: &str,
    nonce: Option<&str>,
    auth_time: OffsetDateTime,
) -> Result<TokenResponse, Failure> {
    let issued_at = now();
    let issuer = state.config.issuer_str();
    let subject = user.id.to_string();
    let groups = state
        .store
        .user_groups(&state.tenant.id, &user.id)
        .await
        .map_err(Failure::server)?;

    let access = AccessClaims {
        iss: issuer.to_owned(),
        sub: subject.clone(),
        aud: client.id.clone(),
        exp: (issued_at + ACCESS_TOKEN_TTL).unix_timestamp(),
        iat: issued_at.unix_timestamp(),
        scope: scope.to_owned(),
        client_id: client.id.clone(),
        jti: Uuid::new_v4().to_string(),
    };
    let access_token = state.keyring.sign(&access).map_err(Failure::server)?;

    let id_token = if has_scope(scope, "openid") {
        let mut claims = user_claims(scope, user, &groups);
        claims.insert("iss".to_owned(), json!(issuer));
        claims.insert("sub".to_owned(), json!(subject));
        claims.insert("aud".to_owned(), json!(client.id));
        claims.insert("iat".to_owned(), json!(issued_at.unix_timestamp()));
        claims.insert(
            "exp".to_owned(),
            json!((issued_at + ID_TOKEN_TTL).unix_timestamp()),
        );
        claims.insert("auth_time".to_owned(), json!(auth_time.unix_timestamp()));
        if let Some(nonce) = nonce {
            claims.insert("nonce".to_owned(), json!(nonce));
        }
        Some(state.keyring.sign(&claims).map_err(Failure::server)?)
    } else {
        None
    };

    let refresh_token = if has_scope(scope, "offline_access") {
        let raw = random_value();
        state
            .store
            .create_refresh_token(RefreshTokenRow {
                token_hash: SecretHash::of(&raw),
                tenant_id: state.tenant.id.clone(),
                client_id: client.id.clone(),
                user_id: user.id.clone(),
                scope: scope.to_owned(),
                auth_time,
                expires_at: issued_at + REFRESH_TOKEN_TTL,
                revoked_at: None,
            })
            .await
            .map_err(Failure::server)?;
        Some(raw)
    } else {
        None
    };

    state
        .store
        .append_audit(
            &state.tenant.id,
            Some(user.id.clone()),
            "token.issued",
            json!({ "client_id": client.id }),
        )
        .await
        .map_err(Failure::server)?;

    Ok(TokenResponse {
        access_token,
        token_type: "Bearer".to_owned(),
        expires_in: u64::try_from(ACCESS_TOKEN_TTL.whole_seconds()).unwrap_or_default(),
        id_token,
        refresh_token,
        scope: Some(scope.to_owned()),
    })
}
