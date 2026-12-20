//! `OpenID` Connect provider endpoints: discovery, JWKS, authorization, token and userinfo.
//!
//! Tokens are ES256 JWTs signed by the tenant's [`Keyring`](crate::crypto::signing::Keyring).
//! Authorization codes and refresh tokens are random values stored only as their SHA-256.

pub mod authorize;
pub mod discovery;
pub mod logout;
pub mod redirect;
pub mod revoke;
pub mod token;
pub mod userinfo;

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::{ADMIN_SCOPE, UserId};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};

use crate::AppState;
use crate::store::{AccessIdentity, StoreError, UserRow, now};

/// How long an authorization code can be redeemed.
const AUTH_CODE_TTL: Duration = Duration::seconds(60);
/// Lifetime of an access token and of an ID token.
pub(crate) const ACCESS_TOKEN_TTL: Duration = Duration::minutes(10);
const ID_TOKEN_TTL: Duration = Duration::minutes(10);
/// Lifetime of a refresh token, counted from the grant that issued it.
const REFRESH_TOKEN_TTL: Duration = Duration::days(30);

/// Scopes the discovery document advertises.
pub(crate) const SCOPES_SUPPORTED: [&str; 6] = [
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
        .route(
            "/revoke",
            post(revoke::revoke).fallback(revoke::method_not_allowed),
        )
        .route("/userinfo", get(userinfo::userinfo))
        .route(
            "/end_session",
            get(logout::get_end_session)
                .post(logout::post_end_session)
                .fallback(logout::method_not_allowed),
        )
        .route(
            "/end_session/confirm/{id}",
            get(logout::confirm_page)
                .post(logout::confirm_submit)
                .fallback(logout::method_not_allowed),
        )
}

/// The claims of an access token. The ID token has none of `client_id`, `scope` or `jti`, so a
/// verified ID token does not deserialize as one of these.
#[derive(Serialize, Deserialize)]
pub(crate) struct AccessClaims {
    iss: String,
    pub(crate) sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    pub(crate) scope: String,
    client_id: String,
    jti: String,
    /// The subject's access generation when the token was minted. A token minted before generations
    /// existed has no such claim, and reads as generation 0.
    #[serde(default)]
    pub(crate) access_generation: i64,
    /// The public ID of the browser session the grant belongs to, when the grant is session-linked. A token
    /// without one, from a grant made before sessions were linked, is judged by its generation alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sid: Option<String>,
    /// The public reference of the refresh family this token came from. It is named only when the grant issued a
    /// refresh token, so it is absent without `offline_access` and on a legacy token. It never shows the family ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) grant: Option<String>,
}

/// Redacted: the `jti` and the session `sid` are not printed, only whether the token names a session.
impl std::fmt::Debug for AccessClaims {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessClaims")
            .field("iss", &self.iss)
            .field("sub", &self.sub)
            .field("aud", &self.aud)
            .field("exp", &self.exp)
            .field("iat", &self.iat)
            .field("scope", &self.scope)
            .field("client_id", &self.client_id)
            .field("jti", &"<redacted>")
            .field("access_generation", &self.access_generation)
            .field("sid", &self.sid.as_ref().map(|_| "<redacted>"))
            .field("grant", &self.grant.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Whether an access token still stands for its subject: the user is enabled, and the generation the
/// token carries is the one the user holds. A disable raises the generation, so a token from before a
/// disable stays dead after a re-enable. The ID token is not checked here: it is an ordinary stateless
/// token.
pub(crate) fn access_is_current(claims: &AccessClaims, user: &UserRow) -> bool {
    user.enabled && user.access_generation == claims.access_generation
}

/// The identity the store checks an access token by: its client, its JTI, its grant reference when it names a
/// refresh family, and its verified expiry. `None` when the grant claim is malformed or the expiry is out of range,
/// so such a token is refused rather than read as one with no grant.
pub(crate) fn access_identity(claims: &AccessClaims) -> Option<AccessIdentity> {
    let grant_ref = match &claims.grant {
        None => None,
        Some(reference) if is_grant_ref(reference) => Some(reference.clone()),
        Some(_) => return None,
    };
    Some(AccessIdentity {
        client_id: claims.client_id.clone(),
        jti: claims.jti.clone(),
        grant_ref,
        expires_at: OffsetDateTime::from_unix_timestamp(claims.exp).ok()?,
    })
}

/// Whether `value` has the shape of a grant reference: the lowercase hex of a SHA-256 digest.
fn is_grant_ref(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether a live tombstone revokes this access token: its JTI, or its grant reference, for its subject and
/// client. Reads the store at the current time. A token with no tombstone is not revoked here, whatever its expiry.
pub(crate) async fn access_is_revoked(
    state: &AppState,
    user: &UserId,
    identity: &AccessIdentity,
) -> Result<bool, StoreError> {
    state
        .store
        .access_token_revoked(
            &state.tenant.id,
            user,
            &identity.client_id,
            &identity.jti,
            identity.grant_ref.as_deref(),
            now(),
        )
        .await
}

/// Whether the space-separated `scope` contains `name`.
pub(crate) fn has_scope(scope: &str, name: &str) -> bool {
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

/// The PKCE rule for a code verifier: 43 to 128 characters from the unreserved set (RFC 7636 §4.1).
fn is_pkce_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

/// Whether `value` is a canonical S256 challenge: the unpadded base64url of exactly 32 bytes, with
/// no non-zero bits left over in the last character. Any other text can never equal the challenge
/// the verifier produces, so it is refused at `/authorize`.
fn is_s256_challenge(value: &str) -> bool {
    match URL_SAFE_NO_PAD.decode(value) {
        Ok(bytes) => bytes.len() == 32 && URL_SAFE_NO_PAD.encode(&bytes) == value,
        Err(_) => false,
    }
}

/// The S256 transform as the raw 32-byte digest: SHA-256 of the verifier.
fn s256_digest(verifier: &str) -> [u8; 32] {
    Sha256::digest(verifier.as_bytes()).into()
}

/// The S256 transform as text: base64url of the digest, without padding.
fn s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(s256_digest(verifier))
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::AccessClaims;

    #[test]
    fn access_claims_debug_redacts_the_jti_the_grant_and_the_session() {
        let claims: AccessClaims = serde_json::from_value(json!({
            "iss": "https://issuer.example.test",
            "sub": "7b1c2d3e-0000-4000-8000-000000000001",
            "aud": "hatid-cli",
            "exp": 4_102_444_800_i64,
            "iat": 1_767_000_000_i64,
            "scope": "openid",
            "client_id": "hatid-cli",
            "jti": "jti-secret-value",
            "grant": "grant-secret-value",
            "sid": "sid-secret-value",
        }))
        .expect("a complete access token claim set");
        let text = format!("{claims:?}");
        for secret in ["jti-secret-value", "grant-secret-value", "sid-secret-value"] {
            assert!(
                !text.contains(secret),
                "Debug output contains a claim value that must be redacted"
            );
        }
    }
}
