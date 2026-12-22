//! `POST /token`: the authorization code and refresh token grants, and client authentication.
//!
//! Every response is marked `Cache-Control: no-store`. Failures are JSON with an OAuth error code and
//! a status: 400 for protocol errors, 401 `invalid_client` for client authentication (with a
//! `WWW-Authenticate: Basic` challenge when the client tried HTTP Basic), and 500 `server_error` for a
//! storage or signing failure, whose cause is logged and never sent.
//!
//! A grant is spent in the same step as the token it produces. The request is checked against the
//! stored grant first, the tokens are built, and then one store call spends the grant, stores the
//! successor refresh token, and appends the audit event, or does none of them. A request that fails
//! any check therefore leaves the grant usable, and no token is returned unless it was recorded.

use axum::Json;
use axum::extract::Form;
use axum::extract::Request;
use axum::extract::State;
use axum::extract::rejection::FormRejection;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hatid::UserId;
use hatid::oidc::{OAuthError, TokenResponse};
use serde::Deserialize;
use serde_json::json;
use subtle::ConstantTimeEq as _;
use time::OffsetDateTime;
use uuid::Uuid;

use super::device;
use super::{
    ACCESS_TOKEN_TTL, AccessClaims, ID_TOKEN_TTL, REFRESH_TOKEN_TTL, has_scope, is_pkce_verifier,
    no_store, s256, s256_digest, user_claims,
};
use crate::AppState;
use crate::client_ip::client_ip_of;
use crate::crypto::key_material::SigningAlg;
use crate::rate_limit::{
    Refusal, THROTTLED_MESSAGE, charge_known_client, charge_token_ip, charge_unknown_client,
    purge_expired,
};
use crate::session::random_value;
use crate::store::{
    AuditEvent, ClientCheck, ClientRow, CodeBinding, DEVICE_CODE_GRANT, RefreshTokenRow,
    SecretHash, UserRow, grant_ref, now,
};

/// The form fields the token endpoint reads. Unknown fields are ignored. The struct has no `Debug`,
/// so a secret cannot reach a log through it.
#[derive(Deserialize)]
pub struct TokenForm {
    grant_type: Option<String>,
    device_code: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    scope: Option<String>,
    resource: Option<String>,
    audience: Option<String>,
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

/// A failed token request: its status, its OAuth error, and whether a Basic challenge goes with it. The
/// revocation endpoint answers its refusals with the same type.
#[derive(Debug)]
pub(super) struct Failure {
    status: StatusCode,
    error: OAuthError,
    basic_challenge: bool,
    /// Whole seconds before a retry may succeed. Set only on a rate-limit refusal.
    retry_after: Option<u64>,
}

/// The IP gate for `POST /token`, `POST /revoke`, `POST /device_authorization` and `POST /introspect`. It runs
/// before the form is read, so a malformed request counts like any other, and a refusal is the OAuth-shaped 429.
pub(super) async fn token_ip_gate(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    // No peer address: the OAuth-shaped server_error, no-store, nothing keyed. Browser routes keep
    // their own generic 500.
    let Ok(ip) = client_ip_of(request.extensions(), request.headers(), &state) else {
        return Failure::from(Refusal::Failed).into_response();
    };
    purge_expired(&state).await;
    if let Err(refusal) = charge_token_ip(&state, ip).await {
        return Failure::from(refusal).into_response();
    }
    next.run(request).await
}

impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Throttled(seconds) => Self {
                status: StatusCode::TOO_MANY_REQUESTS,
                error: OAuthError {
                    error: "temporarily_unavailable".to_owned(),
                    error_description: Some(THROTTLED_MESSAGE.to_owned()),
                },
                basic_challenge: false,
                retry_after: Some(seconds),
            },
            // The cause was logged where the charge failed, and is not sent.
            Refusal::Failed => Self {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                error: OAuthError {
                    error: "server_error".to_owned(),
                    error_description: None,
                },
                basic_challenge: false,
                retry_after: None,
            },
        }
    }
}

impl Failure {
    pub(super) fn bad_request(error: &str, description: &str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error: OAuthError {
                error: error.to_owned(),
                error_description: Some(description.to_owned()),
            },
            basic_challenge: false,
            retry_after: None,
        }
    }

    pub(super) fn invalid_request(description: &str) -> Self {
        Self::bad_request("invalid_request", description)
    }

    /// A body longer than the endpoint reads. Answered as `invalid_request`, with status 413.
    pub(super) fn payload_too_large() -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            error: OAuthError {
                error: "invalid_request".to_owned(),
                error_description: Some("the body is larger than this endpoint reads".to_owned()),
            },
            basic_challenge: false,
            retry_after: None,
        }
    }

    /// A request method the endpoint does not accept.
    pub(super) fn method_not_allowed() -> Self {
        Self {
            status: StatusCode::METHOD_NOT_ALLOWED,
            error: OAuthError {
                error: "invalid_request".to_owned(),
                error_description: Some("this endpoint accepts POST only".to_owned()),
            },
            basic_challenge: false,
            retry_after: None,
        }
    }

    /// The one error for every way a code or refresh token can be unusable, so the response does not
    /// say which check failed.
    pub(super) fn invalid_grant() -> Self {
        Self::bad_request(
            "invalid_grant",
            "the grant is invalid, expired, already used, or does not match this client",
        )
    }

    /// The one error for every client authentication failure, so the response does not say whether
    /// the client exists.
    pub(super) fn invalid_client(basic: bool) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: OAuthError {
                error: "invalid_client".to_owned(),
                error_description: Some("client authentication failed".to_owned()),
            },
            basic_challenge: basic,
            retry_after: None,
        }
    }

    /// A storage or signing failure. The cause is logged and never sent to the client.
    pub(super) fn server(err: impl std::fmt::Display) -> Self {
        tracing::error!(error = %err, "token request failed");
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            error: OAuthError {
                error: "server_error".to_owned(),
                error_description: None,
            },
            basic_challenge: false,
            retry_after: None,
        }
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let retry_after = self.retry_after;
        let mut response = (self.status, Json(self.error)).into_response();
        if self.basic_challenge {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic"));
        }
        if let Some(seconds) = retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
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
    let client = authenticate_client(
        state,
        headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
    .await?;
    let grant = form
        .grant_type
        .as_deref()
        .ok_or_else(|| Failure::invalid_request("grant_type is required"))?;
    if grant != "authorization_code"
        && grant != "refresh_token"
        && grant != DEVICE_CODE_GRANT
        && grant != "client_credentials"
    {
        return Err(Failure::bad_request(
            "unsupported_grant_type",
            "the grant type is not supported",
        ));
    }
    if grant == "client_credentials" && client.client_type != "confidential" {
        return Err(Failure::invalid_client(
            basic_credentials(headers).is_ok_and(|b| b.is_some()),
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

    if grant == "client_credentials" {
        if form.resource.is_some() || form.audience.is_some() {
            return Err(Failure::invalid_request("retargeting is not supported"));
        }
        super::service::issue(
            state,
            &client,
            form.scope.as_deref().unwrap_or(""),
            basic_credentials(headers).is_ok_and(|b| b.is_some()),
        )
        .await
    } else if grant == DEVICE_CODE_GRANT {
        device::poll(state, &client, form.device_code.as_deref()).await
    } else if grant == "authorization_code" {
        authorization_code(state, &client, form).await
    } else {
        refresh_token(state, &client, form).await
    }
}

/// Identifies the client and checks its credentials. A public client identifies itself with
/// `client_id` and sends no secret. A confidential client authenticates with its secret, by HTTP
/// Basic (`client_secret_basic`) or in the form (`client_secret_post`). It may not use both. The
/// token and revocation endpoints both call this with the credentials their forms carry.
pub(super) async fn authenticate_client(
    state: &AppState,
    headers: &HeaderMap,
    form_client_id: Option<&str>,
    form_secret: Option<&str>,
) -> Result<ClientRow, Failure> {
    let (client_id, secret, via_basic) = match claimed_client(headers, form_client_id, form_secret)
    {
        Ok(claimed) => claimed,
        Err(failure) => {
            // No usable client is named, so the attempt is charged to the unknown shard with no
            // presented text, and then refused exactly as it was before.
            charge_unknown_client(state, "").await?;
            return Err(failure);
        }
    };

    let Some(client) = state
        .store
        .get_client(&state.tenant.id, &client_id)
        .await
        .map_err(Failure::server)?
    else {
        // An unregistered ID is charged to its bounded shard, at the same threshold as a known one.
        charge_unknown_client(state, &client_id).await?;
        return Err(Failure::invalid_client(via_basic));
    };
    // The charge is made before the secret is compared, so a guess spends the client's budget.
    charge_known_client(state, &client.id).await?;
    // An empty secret is no secret, so a public client that sends `client_id:` is accepted.
    let presented = secret.filter(|value| !value.is_empty());
    match client.client_type.as_str() {
        // A public client has no stored secret. A row that has one is malformed, and is refused rather than
        // admitted without its secret, so it can never pass the store's check either.
        "public" => match presented {
            None if client.secret_hash.is_none() => Ok(client),
            None => Err(Failure::server("a public client has a stored secret")),
            Some(_) => Err(Failure::invalid_client(via_basic)),
        },
        "confidential" => {
            let verified = match (presented.as_deref(), client.secret_hash.as_deref()) {
                (Some(secret), Some(stored)) => bool::from(
                    SecretHash::of(secret)
                        .as_str()
                        .as_bytes()
                        .ct_eq(stored.as_bytes()),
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

/// The client ID and secret a request claims, with the same precedence and errors as before: Basic
/// and form credentials are not mixed, and a Basic ID must match a form ID. The flag records whether
/// Basic was used, for the challenge. Nothing here reads the store.
fn claimed_client(
    headers: &HeaderMap,
    form_client_id: Option<&str>,
    form_secret: Option<&str>,
) -> Result<(String, Option<String>, bool), Failure> {
    if let Some((id, secret)) = basic_credentials(headers)? {
        if form_secret.is_some() {
            return Err(Failure::invalid_request(
                "use one client authentication method",
            ));
        }
        if form_client_id.is_some_and(|other| other != id) {
            return Err(Failure::invalid_client(true));
        }
        return Ok((id, Some(secret), true));
    }
    let id = form_client_id
        .map(str::to_owned)
        .ok_or_else(|| Failure::invalid_client(false))?;
    Ok((id, form_secret.map(str::to_owned), false))
}

/// The client ID and secret from an `Authorization: Basic` header, or `None` when there is no Basic
/// credential. RFC 6749 §2.3.1 form-decodes both halves.
pub(super) fn basic_credentials(headers: &HeaderMap) -> Result<Option<(String, String)>, Failure> {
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

/// `grant_type=authorization_code`. The code is looked up and checked first, with nothing spent. The
/// tokens are then built, and the code is spent in the same store call that stores the successor
/// refresh token and the audit event.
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
    let hash = SecretHash::of(code);

    let row = state
        .store
        .peek_auth_code(&state.tenant.id, &hash)
        .await
        .map_err(Failure::server)?
        .ok_or_else(Failure::invalid_grant)?;
    if row.client_id != client.id || row.redirect_uri != redirect_uri {
        return Err(Failure::invalid_grant());
    }
    // The expected challenge is the S256 of the verifier. The digests are compared in constant time,
    // and that expected value is then the one the redemption must match.
    let challenge = match row.code_challenge.as_deref() {
        Some(stored) => {
            let verifier = form
                .code_verifier
                .as_deref()
                .filter(|value| is_pkce_verifier(value))
                .ok_or_else(Failure::invalid_grant)?;
            let stored_digest = URL_SAFE_NO_PAD
                .decode(stored)
                .map_err(|_| Failure::invalid_grant())?;
            if !bool::from(
                s256_digest(verifier)
                    .as_slice()
                    .ct_eq(stored_digest.as_slice()),
            ) {
                return Err(Failure::invalid_grant());
            }
            Some(s256(verifier))
        }
        // A code issued without a challenge was not bound to any verifier. A verifier sent with it
        // is a downgrade, so it is refused here, before anything is spent. Without a verifier, the
        // code still redeems.
        None if form
            .code_verifier
            .as_deref()
            .is_some_and(|value| !value.is_empty()) =>
        {
            return Err(Failure::invalid_grant());
        }
        None => None,
    };

    let user = load_user(state, &row.user_id).await?;
    let family = Uuid::new_v4().to_string();
    let issued = build_tokens(
        state,
        client,
        &user,
        &row.scope,
        row.nonce.as_deref(),
        row.auth_time,
        &family,
        row.session_public_id,
    )
    .await?;
    let binding = CodeBinding {
        client_id: &client.id,
        grant: "authorization_code",
        secret_hash: client.secret_hash.as_deref(),
        redirect_uri,
        challenge: challenge.as_deref(),
    };
    let redeemed = state
        .store
        .redeem_auth_code(
            &state.tenant.id,
            &hash,
            binding,
            issued.successor,
            issued_event(&user, client),
        )
        .await
        .map_err(Failure::server)?;
    if redeemed.is_none() {
        return Err(Failure::invalid_grant());
    }
    finish_response(issued.response, issued.access_exp, now())
}

/// `grant_type=refresh_token`. The token is looked up and checked first, with nothing revoked. The
/// new tokens are built, and the old token is revoked in the same store call that stores the
/// successor and the audit event. A rotated token presented again is a replay, and the store revokes
/// its family. The `scope` parameter is ignored: a refresh keeps the granted scope.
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
    let hash = SecretHash::of(presented);

    let Some(row) = state
        .store
        .peek_refresh_token(&state.tenant.id, &hash)
        .await
        .map_err(Failure::server)?
    else {
        // Not current. A token already rotated away and presented again is a replay: the store
        // revokes its whole family and audits it, but only for a client whose current credential and
        // grant still admit this request, which the store checks under the client's lock. Every other
        // unusable token changes nothing.
        let revoked = state
            .store
            .replay_refresh_token(
                &state.tenant.id,
                &hash,
                ClientCheck {
                    client_id: &client.id,
                    grant: "refresh_token",
                    secret_hash: client.secret_hash.as_deref(),
                },
            )
            .await
            .map_err(Failure::server)?;
        if revoked {
            tracing::warn!("a rotated refresh token was presented again; its family was revoked");
        }
        return Err(Failure::invalid_grant());
    };
    if row.client_id != client.id {
        return Err(Failure::invalid_grant());
    }

    let user = load_user(state, &row.user_id).await?;
    let issued = build_tokens(
        state,
        client,
        &user,
        &row.scope,
        None,
        row.auth_time,
        &row.family_id,
        row.session_public_id,
    )
    .await?;
    let rotated = state
        .store
        .rotate_refresh_token(
            &state.tenant.id,
            &hash,
            ClientCheck {
                client_id: &client.id,
                grant: "refresh_token",
                secret_hash: client.secret_hash.as_deref(),
            },
            issued.successor,
            issued_event(&user, client),
        )
        .await
        .map_err(Failure::server)?;
    if rotated.is_none() {
        // Nothing was spent, and no tokens are sent. The store refuses for one of three reasons. Another
        // request rotated the presented token first: this presentation is then a replay, and the store
        // revokes the whole family, including the successor the winning request stored. A rotated token
        // presented again later is handled the same way. A token revoked some other way is not a replay
        // and leaves the family alone. Last, the client's current registration no longer admits the
        // request, meaning its secret, refresh grant, or the token's scope: the store refuses without a
        // replay, so the presented token stays current and the user must sign in again for a scope the
        // client dropped. In every case the response is the same invalid_grant.
        return Err(Failure::invalid_grant());
    }
    finish_response(issued.response, issued.access_exp, now())
}

/// The user a grant is for, as the token endpoint reads it before it signs anything. A disabled user
/// gets no tokens, and is refused as an unknown grant. The store refuses the same grant under its own
/// lock when it spends it, so this read only keeps the refusal before any token is signed.
async fn load_user(state: &AppState, user_id: &UserId) -> Result<UserRow, Failure> {
    let user = state
        .store
        .get_user(&state.tenant.id, user_id)
        .await
        .map_err(Failure::server)?
        .ok_or_else(Failure::invalid_grant)?;
    if !user.enabled {
        return Err(Failure::invalid_grant());
    }
    Ok(user)
}

/// The audit event for a token issue: the user, and the client that asked.
fn issued_event(user: &UserRow, client: &ClientRow) -> AuditEvent {
    crate::store::issued_audit_event(&user.id, &client.id)
}

/// The tokens for a granted scope, and the refresh token row that records them. Nothing is stored
/// here. The caller stores the row together with the change that spends the grant, and sends the
/// response only if that change commits.
///
/// The access token always comes with the scope. The ID token comes only with `openid` and
/// its user claims follow the granted scopes. The refresh token comes only with `offline_access`.
///
/// `response.expires_in` is provisional. A grant sends the response only through `finish_response`, after its
/// last awaited write, so the lifetime is read from the clock at that point.
pub(super) struct Issued {
    pub(super) response: TokenResponse,
    pub(super) successor: Option<RefreshTokenRow>,
    /// The `exp` the signed access token carries, read from the claims that were signed.
    pub(super) access_exp: i64,
}

/// Whole seconds left on a signed access token that expires at `exp`, read at `clock`. The lifetime is capped at
/// the access lifetime, so a clock behind the signing time reports the cap and no more. `None` when the token is
/// spent at `clock` (at or past `exp`), or when the count does not fit a `u64`. Shared with the machine path.
pub(super) fn remaining_lifetime(exp: i64, clock: OffsetDateTime) -> Option<u64> {
    let remaining = exp
        .saturating_sub(clock.unix_timestamp())
        .min(ACCESS_TOKEN_TTL.whole_seconds());
    if remaining <= 0 {
        return None;
    }
    u64::try_from(remaining).ok()
}

/// The response for tokens already stored. A grant calls this after its last awaited write, passing a clock read
/// at that point, so the lifetime is the lifetime left on the signed token when the tokens are sent. A token already
/// spent is a server error with a fixed message, and no tokens are sent.
pub(super) fn finish_response(
    mut response: TokenResponse,
    access_exp: i64,
    clock: OffsetDateTime,
) -> Result<TokenResponse, Failure> {
    response.expires_in = remaining_lifetime(access_exp, clock)
        .ok_or_else(|| Failure::server("access token expired before the response"))?;
    Ok(response)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the grant's own fields plus the session link, passed separately so the link can never be built from the request"
)]
pub(super) async fn build_tokens(
    state: &AppState,
    client: &ClientRow,
    user: &UserRow,
    scope: &str,
    nonce: Option<&str>,
    auth_time: OffsetDateTime,
    family: &str,
    session: Option<Uuid>,
) -> Result<Issued, Failure> {
    let issued_at = now();
    let issuer = state.config.issuer_str();
    let subject = user.id.to_string();
    // Groups are read only when the ID token will carry them. The access token has no groups claim.
    let groups = if has_scope(scope, "openid") && has_scope(scope, "groups") {
        state
            .store
            .user_groups(&state.tenant.id, &user.id)
            .await
            .map_err(Failure::server)?
    } else {
        Vec::new()
    };

    let access_exp = (issued_at + ACCESS_TOKEN_TTL).unix_timestamp();
    let access = AccessClaims {
        iss: issuer.to_owned(),
        sub: subject.clone(),
        aud: client.id.clone(),
        exp: access_exp,
        iat: issued_at.unix_timestamp(),
        scope: scope.to_owned(),
        client_id: client.id.clone(),
        jti: Uuid::new_v4().to_string(),
        sid: session.map(|session| session.to_string()),
        // Named only when this grant issues a refresh token, the family the token belongs to by reference.
        grant: has_scope(scope, "offline_access").then(|| grant_ref(family)),
        // Read from the user row this request loaded. A disable after that read leaves the token with a
        // generation that is no longer current, so it fails at the server, as it should.
        access_generation: user.access_generation,
    };
    // One snapshot signs both tokens, read after the claims' clock is set and used with no await in between. It is
    // read under the tenant's signing key lock, so a rotation still in progress is never the signer. A failed read
    // is a server error, so no token is issued without a key.
    let keys = state
        .keyring
        .for_signing()
        .await
        .map_err(|_| Failure::server("signing keys unavailable"))?;
    let access_token = keys.sign(&access).map_err(Failure::server)?;

    let id_token = if has_scope(scope, "openid") {
        // The algorithm is the client's registration, and it is read from the stored client, never the request.
        let alg = SigningAlg::parse(&client.id_token_signed_response_alg).ok_or_else(|| {
            Failure::server("client ID token algorithm is not one the server signs with")
        })?;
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
        if let Some(session) = session {
            claims.insert("sid".to_owned(), json!(session.to_string()));
        }
        Some(keys.sign_id_token(alg, &claims).map_err(Failure::server)?)
    } else {
        None
    };

    let (refresh_token, successor) = if has_scope(scope, "offline_access") {
        let raw = random_value();
        let row = RefreshTokenRow {
            token_hash: SecretHash::of(&raw),
            tenant_id: state.tenant.id.clone(),
            client_id: client.id.clone(),
            user_id: user.id.clone(),
            family_id: family.to_owned(),
            scope: scope.to_owned(),
            auth_time,
            expires_at: issued_at + REFRESH_TOKEN_TTL,
            revoked_at: None,
            // The store writes its own link from the grant it spends, so this is informational only.
            session_public_id: session,
        };
        (Some(raw), Some(row))
    } else {
        (None, None)
    };

    Ok(Issued {
        response: TokenResponse {
            access_token,
            token_type: "Bearer".to_owned(),
            expires_in: u64::try_from(ACCESS_TOKEN_TTL.whole_seconds()).unwrap_or_default(),
            id_token,
            refresh_token,
            scope: Some(scope.to_owned()),
        },
        successor,
        access_exp,
    })
}

#[cfg(test)]
mod lifetime_tests {
    use super::*;

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(seconds).expect("a valid synthetic timestamp")
    }

    #[test]
    fn remaining_lifetime_is_read_at_the_response_clock() {
        // A token signed at `issued` expires 600 seconds later. The lifetime is read from the clock, not the signing time.
        let issued = 1_700_000_000;
        let exp = issued + 600;
        assert_eq!(remaining_lifetime(exp, at(issued)), Some(600));
        assert_eq!(remaining_lifetime(exp, at(issued + 30)), Some(570));
        assert_eq!(remaining_lifetime(exp, at(exp - 1)), Some(1));
    }

    #[test]
    fn a_fractional_second_rounds_down_to_whole_seconds() {
        let exp = 1_700_000_600;
        let clock = at(exp - 1) + time::Duration::milliseconds(500);
        assert_eq!(remaining_lifetime(exp, clock), Some(1));
    }

    #[test]
    fn a_clock_behind_the_signing_time_is_capped_at_the_access_lifetime() {
        let issued = 1_700_000_000;
        let exp = issued + 600;
        assert_eq!(remaining_lifetime(exp, at(issued - 30)), Some(600));
        assert_eq!(remaining_lifetime(exp, at(issued - 3_600)), Some(600));
    }

    #[test]
    fn a_token_at_or_past_its_expiry_has_no_lifetime() {
        let exp = 1_700_000_600;
        assert_eq!(remaining_lifetime(exp, at(exp)), None);
        assert_eq!(remaining_lifetime(exp, at(exp + 1)), None);
        assert_eq!(remaining_lifetime(exp, at(exp + 3_600)), None);
    }

    #[test]
    fn finish_reads_the_clock_it_is_given_not_the_signing_time() {
        let issued = 1_700_000_000;
        let exp = issued + 600;
        let response = |expires_in| TokenResponse {
            access_token: String::new(),
            token_type: "Bearer".to_owned(),
            expires_in,
            id_token: None,
            refresh_token: None,
            scope: None,
        };
        // A response that kept the access lifetime of 600 would fail the elapsed and final-second cases.
        let after_30s = finish_response(response(600), exp, at(issued + 30))
            .ok()
            .unwrap();
        assert_eq!(after_30s.expires_in, 570);
        let last_second = finish_response(response(600), exp, at(exp - 1))
            .ok()
            .unwrap();
        assert_eq!(last_second.expires_in, 1);
        let backwards = finish_response(response(0), exp, at(issued - 30))
            .ok()
            .unwrap();
        assert_eq!(backwards.expires_in, 600);
        assert!(finish_response(response(600), exp, at(exp)).is_err());
        assert!(finish_response(response(600), exp, at(exp + 1)).is_err());
    }

    #[test]
    fn an_extreme_expiry_saturates_instead_of_overflowing() {
        assert_eq!(remaining_lifetime(i64::MIN, at(1_700_000_000)), None);
        assert_eq!(remaining_lifetime(i64::MAX, at(1_700_000_000)), Some(600));
    }
}
