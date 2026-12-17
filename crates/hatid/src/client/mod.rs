//! Client library: OIDC sign-in over a loopback redirect, token storage, and the admin API client.
//!
//! Compiled only with the `client` feature. Nothing here reads process environment; callers pass
//! the issuer, the client ID and the storage they choose.

pub mod admin;
pub mod login;
pub mod pkce;
pub mod store;

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

pub use admin::AdminClient;
pub use login::{LoginOptions, login_loopback, refresh};
pub use store::{FileStore, KeyringStore, TokenStore, default_store};

/// A token set is refreshed when its access token expires within this many seconds.
const REFRESH_MARGIN_SECS: i64 = 60;

/// The longest a single HTTP request may take.
const HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The HTTP client for token and admin calls. Redirects are not followed: a redirect is an error,
/// never a second request that could carry the tokens somewhere else.
fn http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(HTTP_TIMEOUT)
        .build()
}

/// 32 random bytes as unpadded base64url: a PKCE verifier, a `state`, or any token-sized secret.
fn random_token() -> String {
    let mut bytes = [0_u8; 32];
    rand::fill(&mut bytes[..]);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The tokens from one sign-in, and when the access token expires.
///
/// `Debug` is implemented by hand so that the tokens never reach logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSet {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub scope: String,
}

impl TokenSet {
    /// Whether the access token expires within the next 60 seconds.
    #[must_use]
    pub fn needs_refresh(&self) -> bool {
        self.expires_at <= OffsetDateTime::now_utc() + Duration::seconds(REFRESH_MARGIN_SECS)
    }
}

impl fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenSet")
            .field("access_token", &"[redacted]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[redacted]"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "[redacted]"))
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .finish()
    }
}

/// Everything that can go wrong in the client library.
///
/// No variant carries a token, and no `Display` text includes one.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The discovery document is missing, malformed, or names a different issuer.
    #[error("the discovery document is invalid: {0}")]
    Discovery(String),
    /// The server's response breaks the protocol, such as a callback without a code.
    #[error("the server response is invalid: {0}")]
    Protocol(String),
    /// The callback's `state` is not the one this sign-in started with.
    #[error("the sign-in response does not match this sign-in (state mismatch)")]
    StateMismatch,
    /// No sign-in completed within five minutes.
    #[error("no sign-in completed within five minutes")]
    Timeout,
    /// The authorization server refused a request, with its OAuth error code.
    #[error("the server returned {error}")]
    OAuth {
        error: String,
        description: Option<String>,
    },
    /// The admin API refused a request, with the status and the error body it sent.
    #[error("admin API error {status}: {error}: {message}")]
    Api {
        status: u16,
        error: String,
        message: String,
    },
    /// The token set has no refresh token to exchange.
    #[error("the token set has no refresh token")]
    NoRefreshToken,
    /// The profile name cannot name a stored token set.
    #[error("invalid profile name {0:?}")]
    InvalidProfile(String),
    /// An HTTP request failed.
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    /// A JSON body did not have the expected shape.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// A local socket or file operation failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// A URL could not be parsed.
    #[error("URL error: {0}")]
    Url(#[from] url::ParseError),
    /// The operating system's credential store refused an operation.
    #[error("credential store error: {0}")]
    Keyring(#[from] keyring::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token_set(expires_at: OffsetDateTime) -> TokenSet {
        TokenSet {
            access_token: "at-secret-value".to_owned(),
            refresh_token: Some("rt-secret-value".to_owned()),
            id_token: Some("id-secret-value".to_owned()),
            expires_at,
            scope: "openid hatid:admin".to_owned(),
        }
    }

    #[test]
    fn token_set_debug_redacts_tokens() {
        let debug = format!("{:?}", token_set(OffsetDateTime::now_utc()));
        for secret in ["at-secret-value", "rt-secret-value", "id-secret-value"] {
            assert!(!debug.contains(secret), "{secret} leaked: {debug}");
        }
        assert!(debug.contains("[redacted]"), "{debug}");
        assert!(debug.contains("hatid:admin"), "{debug}");
    }

    #[test]
    fn needs_refresh_when_the_access_token_expires_within_sixty_seconds() {
        let now = OffsetDateTime::now_utc();
        assert!(token_set(now + Duration::seconds(30)).needs_refresh());
        assert!(!token_set(now + Duration::seconds(600)).needs_refresh());
    }
}
