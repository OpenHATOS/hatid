//! `GET /.well-known/openid-configuration` and `GET /jwks`: the provider's metadata and public keys.

use axum::Json;
use axum::extract::State;
use hatid::oidc::Discovery;
use serde_json::Value;

use super::SCOPES_SUPPORTED;
use crate::AppState;
use crate::store::DEVICE_CODE_GRANT;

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
        id_token_signing_alg_values_supported: vec!["ES256".to_owned()],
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

/// The public signing keys. The private halves never leave the keyring.
pub async fn jwks(State(state): State<AppState>) -> Json<Value> {
    Json(state.keyring.jwks())
}
