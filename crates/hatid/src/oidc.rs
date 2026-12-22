//! Wire types for `OpenID` Connect discovery and `OAuth` 2.0 token responses.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Provider metadata served at `/.well-known/openid-configuration`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub scopes_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    /// RFC 7009 revocation endpoint. Absent from a document a server published before it existed.
    #[serde(default)]
    pub revocation_endpoint: String,
    /// The client authentication methods the revocation endpoint accepts. Absent from an older document.
    #[serde(default)]
    pub revocation_endpoint_auth_methods_supported: Vec<String>,
    /// The RP-initiated logout endpoint (`OpenID` Connect RP-Initiated Logout 1.0). Absent from a document a
    /// server published before it existed, and then the relying party cannot start a logout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_session_endpoint: Option<String>,
    /// The OAuth 2.0 device authorization endpoint (RFC 8628 §3.1). Absent from a document a server
    /// published before device sign-in existed, and then the device grant is not offered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_authorization_endpoint: Option<String>,
    /// The RFC 7662 introspection endpoint. Absent from a document a server published before it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection_endpoint: Option<String>,
    /// The client authentication methods the introspection endpoint accepts. Absent from an older document.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub introspection_endpoint_auth_methods_supported: Vec<String>,
}

/// Successful response from the token endpoint.
///
/// `Debug` is implemented by hand so that the tokens never reach logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"[redacted]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("id_token", &self.id_token.as_ref().map(|_| "[redacted]"))
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[redacted]"),
            )
            .field("scope", &self.scope)
            .finish()
    }
}

/// Error response from the token endpoint, per RFC 6749.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthError {
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token_response(id_token: Option<&str>) -> TokenResponse {
        TokenResponse {
            access_token: "at-secret-value".to_owned(),
            token_type: "Bearer".to_owned(),
            expires_in: 600,
            id_token: id_token.map(str::to_owned),
            refresh_token: Some("rt-secret-value".to_owned()),
            scope: Some("openid hatid:admin".to_owned()),
        }
    }

    #[test]
    fn token_debug_redacts_secrets() {
        let token = token_response(Some("id-secret-value"));
        let debug = format!("{token:?}");

        assert!(
            !debug.contains("at-secret-value"),
            "access token leaked: {debug}"
        );
        assert!(
            !debug.contains("rt-secret-value"),
            "refresh token leaked: {debug}"
        );
        assert!(
            !debug.contains("id-secret-value"),
            "id token leaked: {debug}"
        );
        assert!(debug.contains("[redacted]"), "{debug}");
        assert!(debug.contains("Bearer"), "{debug}");
        assert!(debug.contains("600"), "{debug}");
    }

    #[test]
    fn token_response_omits_absent_optional_fields() {
        let absent = serde_json::to_value(token_response(None)).unwrap();
        assert!(absent.get("id_token").is_none(), "{absent}");
        assert_eq!(absent["refresh_token"], "rt-secret-value");

        let present = serde_json::to_value(token_response(Some("id-value"))).unwrap();
        assert_eq!(present["id_token"], "id-value");
    }

    #[test]
    fn oauth_error_omits_absent_description() {
        let absent = OAuthError {
            error: "invalid_grant".to_owned(),
            error_description: None,
        };
        let json = serde_json::to_value(&absent).unwrap();
        assert!(json.get("error_description").is_none(), "{json}");
        assert_eq!(json["error"], "invalid_grant");

        let present = OAuthError {
            error: "invalid_grant".to_owned(),
            error_description: Some("code expired".to_owned()),
        };
        let json = serde_json::to_value(&present).unwrap();
        assert_eq!(json["error_description"], "code expired");
    }
}
