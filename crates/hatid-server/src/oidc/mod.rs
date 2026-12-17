//! `OpenID` Connect provider endpoints: discovery, JWKS, authorization, token and userinfo.
//!
//! Tokens are ES256 JWTs signed by the tenant's [`Keyring`](crate::crypto::signing::Keyring).
//! Authorization codes and refresh tokens are random values stored only as their SHA-256.

pub mod authorize;
pub mod discovery;
pub mod redirect;
pub mod token;
pub mod userinfo;

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::ADMIN_SCOPE;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use time::Duration;

use crate::AppState;
use crate::store::UserRow;

/// How long an authorization code can be redeemed.
const AUTH_CODE_TTL: Duration = Duration::seconds(60);
/// Lifetime of an access token and of an ID token.
const ACCESS_TOKEN_TTL: Duration = Duration::minutes(10);
const ID_TOKEN_TTL: Duration = Duration::minutes(10);
/// Lifetime of a refresh token, counted from the grant that issued it.
const REFRESH_TOKEN_TTL: Duration = Duration::days(30);

/// Scopes the discovery document advertises.
const SCOPES_SUPPORTED: [&str; 6] = [
    "openid",
    "profile",
    "email",
    "groups",
    "offline_access",
    ADMIN_SCOPE,
];

/// The protocol routes. They are merged into the browser router, so the strict CSP applies to them.
pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(discovery::configuration),
        )
        .route("/jwks", get(discovery::jwks))
        .route("/authorize", get(authorize::authorize))
        .route("/token", post(token::token))
        .route("/userinfo", get(userinfo::userinfo))
}

/// The claims of an access token. The ID token has none of `client_id`, `scope` or `jti`, so a
/// verified ID token does not deserialize as one of these.
#[derive(Debug, Serialize, Deserialize)]
struct AccessClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    scope: String,
    client_id: String,
    jti: String,
}

/// Whether the space-separated `scope` contains `name`.
fn has_scope(scope: &str, name: &str) -> bool {
    scope.split_whitespace().any(|item| item == name)
}

/// The claims the granted scope allows for a user: `preferred_username` and `name` under `profile`,
/// `email` and `email_verified` under `email`, and `groups` under `groups`. The ID token and
/// userinfo both use this, so the two agree.
fn user_claims(scope: &str, user: &UserRow, groups: &[String]) -> Map<String, Value> {
    let mut claims = Map::new();
    if has_scope(scope, "profile") {
        claims.insert("preferred_username".to_owned(), json!(user.username));
        if let Some(name) = &user.display_name {
            claims.insert("name".to_owned(), json!(name));
        }
    }
    if has_scope(scope, "email")
        && let Some(email) = &user.email
    {
        claims.insert("email".to_owned(), json!(email));
        claims.insert("email_verified".to_owned(), json!(user.email_verified));
    }
    if has_scope(scope, "groups") {
        claims.insert("groups".to_owned(), json!(groups));
    }
    claims
}

/// The PKCE rule for a verifier or an S256 challenge: 43 to 128 characters from the unreserved set
/// (RFC 7636 §4.1, §4.2).
fn is_pkce_value(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

/// The S256 transform: base64url of the SHA-256 of the verifier, without padding.
fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Compares two byte strings without stopping at the first difference, so timing does not reveal
/// how much of a secret matched.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0_u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// Marks a response as not to be stored by any cache. Token and userinfo responses carry personal
/// or credential data.
fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// A 302 redirect to `location`, which the caller builds from the URL parser's output.
fn found(location: &str) -> Response {
    let value = HeaderValue::from_str(location).expect("URLs serialize as ASCII");
    no_store((StatusCode::FOUND, [(header::LOCATION, value)]).into_response())
}
