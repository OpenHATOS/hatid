//! `GET /.well-known/openid-configuration` and `GET /jwks`: the provider's metadata and public keys.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use hatid::oidc::{Discovery, OAuthError};

use super::{SCOPES_SUPPORTED, no_store};
use crate::AppState;
use crate::store::DEVICE_CODE_GRANT;

/// How long a relying party may keep a published key set. A successful answer carries it; a failure never does.
const JWKS_MAX_AGE: &str = "public, max-age=300";

/// The provider metadata. Every endpoint is built from the configured issuer, without a trailing
/// slash, so a relying party can compare the `issuer` string exactly.
pub async fn configuration(State(state): State<AppState>) -> Json<Discovery> {
    let issuer = state.config.issuer_str();
    Json(Discovery {
        issuer: issuer.to_owned(),
        authorization_endpoint: format!("{issuer}/authorize"),
        token_endpoint: format!("{issuer}/token"),
        userinfo_endpoint: format!("{issuer}/userinfo"),
        jwks_uri: format!("{issuer}/jwks"),
        scopes_supported: SCOPES_SUPPORTED.iter().map(|&s| s.to_owned()).collect(),
        response_types_supported: vec!["code".to_owned()],
        grant_types_supported: vec![
            "authorization_code".to_owned(),
            "refresh_token".to_owned(),
            DEVICE_CODE_GRANT.to_owned(),
            "client_credentials".to_owned(),
        ],
        code_challenge_methods_supported: vec!["S256".to_owned()],
        id_token_signing_alg_values_supported: vec!["ES256".to_owned(), "RS256".to_owned()],
        token_endpoint_auth_methods_supported: vec![
            "none".to_owned(),
            "client_secret_basic".to_owned(),
            "client_secret_post".to_owned(),
        ],
        subject_types_supported: vec!["public".to_owned()],
        revocation_endpoint: format!("{issuer}/revoke"),
        revocation_endpoint_auth_methods_supported: vec![
            "none".to_owned(),
            "client_secret_basic".to_owned(),
            "client_secret_post".to_owned(),
        ],
        end_session_endpoint: Some(format!("{issuer}/end_session")),
        device_authorization_endpoint: Some(format!("{issuer}/device_authorization")),
        introspection_endpoint: Some(format!("{issuer}/introspect")),
        introspection_endpoint_auth_methods_supported: vec![
            "client_secret_basic".to_owned(),
            "client_secret_post".to_owned(),
        ],
    })
}

/// The public signing keys. The private halves never leave the keyring. The set is read from the store on each
/// request. A success is cacheable for five minutes; a failed read is a `no-store` server error with no keys.
pub async fn jwks(State(state): State<AppState>) -> Response {
    let Ok(keys) = state.keyring.current().await else {
        tracing::error!("signing keys unavailable for the jwks");
        return no_store(
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(OAuthError {
                    error: "server_error".to_owned(),
                    error_description: None,
                }),
            )
                .into_response(),
        );
    };
    let mut response = Json(keys.jwks()).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(JWKS_MAX_AGE),
    );
    response
}
