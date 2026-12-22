//! Client library: OIDC sign-in over a loopback redirect or the device grant (RFC 8628), token
//! storage, and the admin API client.
//!
//! Compiled only with the `client` feature. Nothing here reads process environment; callers pass
//! the issuer, the client ID and the storage they choose.
//!
//! Transport rule: every URL that receives a credential (the issuer, the endpoints it advertises,
//! and the admin server) must be `https`, or `http` to `localhost`, `127.0.0.1` or `[::1]`. No
//! URL may carry user information, a query or a fragment. Paths are built from components, so a
//! route can never be absorbed by a query or fragment on the base.
//!
//! Proxy rule: a loopback URL (`localhost` or a loopback address) is never sent through a forward
//! proxy from the environment. Every other URL keeps reqwest's proxy handling.

pub mod admin;
pub mod login;
pub mod pkce;
pub mod store;

mod device;

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};
use url::Url;

pub use admin::AdminClient;
pub use device::{DeviceFailure, DevicePrompt, login_device};
pub use login::{LoginOptions, login_loopback, refresh, revoke_refresh_token};
pub use store::{
    FileStore, KeyringStore, ScopedKeyringStore, TokenStore, default_store, keyring_available,
    validate_key, validate_profile,
};

/// A token set is refreshed when its access token expires within this many seconds.
const REFRESH_MARGIN_SECS: i64 = 60;

/// The longest a single HTTP request may take.
const HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Hosts that may be reached over plain `http`, as RFC 8252 allows for native applications.
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// The HTTP clients for token and admin calls. Redirects are not followed: a redirect is an error,
/// never a second request that could carry the tokens somewhere else.
///
/// Two clients are kept because reqwest's `no_proxy()` removes proxies for every destination, and
/// remote HTTPS must keep honoring the environment's proxy settings. Each request uses the client
/// for its own URL, so a loopback request is never handed to a forward proxy.
#[derive(Clone)]
pub(crate) struct HttpClients {
    /// Honors `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`, as reqwest reads them.
    proxied: reqwest::Client,
    /// Uses no proxy at all. Only for loopback destinations.
    direct: reqwest::Client,
}

impl HttpClients {
    /// The client for a request to `url`.
    pub(crate) fn for_url(&self, url: &Url) -> &reqwest::Client {
        if is_loopback(url) {
            &self.direct
        } else {
            &self.proxied
        }
    }
}

fn http_client() -> Result<HttpClients, reqwest::Error> {
    let builder = || {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(HTTP_TIMEOUT)
    };
    Ok(HttpClients {
        // Remote credentials only ever leave through this client, so it refuses plain http itself.
        // Loopback http goes to `direct`, which keeps the approved RFC 8252 exception.
        proxied: builder().https_only(true).build()?,
        direct: builder().no_proxy().build()?,
    })
}

/// Whether `url` names this machine: `localhost` (with or without one trailing dot), an IPv4
/// address in `127.0.0.0/8`, `::1`, or an IPv4-mapped form of one of those such as
/// `::ffff:127.0.0.1`. Such a URL is reached directly. A forward proxy cannot reach it, and must
/// not see the credentials it carries. Other names, including ones that merely contain
/// `localhost`, are not loopback.
pub(crate) fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(domain)) => {
            domain.strip_suffix('.').unwrap_or(domain) == "localhost"
        }
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => {
            address.is_loopback()
                || address
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_loopback())
        }
        None => false,
    }
}

/// 32 random bytes as unpadded base64url: a PKCE verifier, a `state`, or any token-sized secret.
fn random_token() -> String {
    let mut bytes = [0_u8; 32];
    rand::fill(&mut bytes[..]);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The error for a URL that may not be used. `what` names the URL's role; `reason` says what is
/// wrong with it. The URL itself is never echoed, so credentials in it cannot leak into a message.
pub(crate) fn unsafe_url(what: &'static str, reason: &'static str) -> ClientError {
    ClientError::UnsafeUrl { what, reason }
}

/// Checks a URL that will receive a credential or serve a page: `https`, or `http` to a loopback
/// host, with no user information, query or fragment.
pub(crate) fn check_base(url: &Url, what: &'static str) -> Result<(), ClientError> {
    let loopback = url
        .host_str()
        .is_some_and(|host| LOOPBACK_HOSTS.contains(&host));
    let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && loopback);
    if !scheme_ok {
        return Err(unsafe_url(
            what,
            "the scheme must be https, or http on localhost, 127.0.0.1 or [::1]",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(unsafe_url(what, "must not carry a user name or password"));
    }
    if url.query().is_some() {
        return Err(unsafe_url(what, "must not have a query"));
    }
    if url.fragment().is_some() {
        return Err(unsafe_url(what, "must not have a fragment"));
    }
    Ok(())
}

/// The URL for `segments` appended to `base`'s path. The base's own path is kept, so an issuer
/// under a path prefix keeps that prefix. The base is checked first.
pub(crate) fn join_path(
    base: &Url,
    what: &'static str,
    segments: &[&str],
) -> Result<Url, ClientError> {
    check_base(base, what)?;
    let mut url = base.clone();
    {
        let mut parts = url
            .path_segments_mut()
            .map_err(|()| unsafe_url(what, "cannot take a path"))?;
        parts.pop_if_empty().extend(segments);
    }
    Ok(url)
}

/// The issuer as the server writes it in its `issuer` field: no trailing slash.
pub(crate) fn issuer_text(issuer: &Url) -> &str {
    let text = issuer.as_str();
    text.strip_suffix('/').unwrap_or(text)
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
    /// A URL was refused before any credential was sent to it.
    #[error("refused unsafe {what}: {reason}")]
    UnsafeUrl {
        what: &'static str,
        reason: &'static str,
    },
    /// The server's response breaks the protocol, such as a callback without a code.
    #[error("the server response is invalid: {0}")]
    Protocol(String),
    /// The callback's `state` is not the one this sign-in started with.
    #[error("the sign-in response does not match this sign-in (state mismatch)")]
    StateMismatch,
    /// The sign-in, from discovery to the token exchange, did not finish within five minutes.
    #[error("the sign-in did not finish within five minutes")]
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
    /// The device sign-in stopped. The text is fixed, so it never carries server text or a code.
    #[error("device sign-in failed: {0}")]
    DeviceSignIn(DeviceFailure),
    /// A scope request cannot be sent: it is empty, or an entry is not a valid scope token.
    #[error("the scope request is invalid: {0}")]
    InvalidScope(&'static str),
    /// The token set has no refresh token to exchange.
    #[error("the token set has no refresh token")]
    NoRefreshToken,
    /// The server did not confirm a revocation: it answered with anything but HTTP 200, or the request
    /// did not finish in time. The text is fixed, so it never carries a token or a URL.
    #[error("the revocation was not confirmed: {0}")]
    RevocationNotConfirmed(&'static str),
    /// The profile name cannot name a stored token set.
    #[error("invalid profile name {0:?}")]
    InvalidProfile(String),
    /// No configuration directory is known, so the file token store has nowhere to live.
    #[error("cannot determine the configuration directory for token storage")]
    NoConfigDirectory,
    /// This platform cannot restrict a token file to its owner, so the file store will not write.
    #[error(
        "owner-only file permissions are not available on this platform, so tokens cannot be saved to a file here"
    )]
    PermissionsUnavailable,
    /// The file system read back a mode that is not owner-only (FAT and exFAT mounts report fixed
    /// modes and ignore chmod), so nothing was saved there.
    #[error(
        "the file system at {path} does not keep token files owner-only, so the token was not saved"
    )]
    OwnerOnlyNotEnforced { path: String },
    /// A filter time of an audit query cannot be written as RFC 3339, so no request was sent.
    #[error("the audit query's {0} time cannot be written as RFC 3339")]
    InvalidQueryTime(&'static str),
    /// No native credential store exists on this platform, so the keyring is not used.
    #[error("no OS credential store is available on this platform")]
    KeyringUnsupported,
    /// The directory for token files is not one only the owner can write to.
    #[error("the token directory {path} is not trusted: {reason}")]
    UntrustedTokenDirectory { path: String, reason: &'static str },
    /// The token set is larger than the Windows credential store accepts.
    #[error(
        "the token set is too large for the Windows credential store (limit {limit_units} UTF-16 units)"
    )]
    TokenSetTooLarge { limit_units: usize },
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
mod audit_tests;

#[cfg(test)]
mod device_tests;

#[cfg(test)]
mod key_tests;

#[cfg(test)]
mod proxy_tests;

#[cfg(test)]
mod revoke_tests;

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
        // Fixed messages only: a failure must not print a token or the Debug text that holds them.
        for secret in ["at-secret-value", "rt-secret-value", "id-secret-value"] {
            assert!(
                !debug.contains(secret),
                "a token set's Debug output contains a token; output withheld"
            );
        }
        assert!(
            debug.contains("[redacted]"),
            "a token set's Debug output does not mark the tokens as redacted"
        );
        assert!(
            debug.contains("hatid:admin"),
            "a token set's Debug output omits the scope"
        );
    }

    #[test]
    fn needs_refresh_when_the_access_token_expires_within_sixty_seconds() {
        let now = OffsetDateTime::now_utc();
        assert!(token_set(now + Duration::seconds(30)).needs_refresh());
        assert!(!token_set(now + Duration::seconds(600)).needs_refresh());
    }

    fn url(text: &str) -> Url {
        Url::parse(text).expect("a valid URL in the test")
    }

    #[test]
    fn base_urls_must_be_https_or_loopback_http() {
        for accepted in [
            "https://id.example.test",
            "https://id.example.test/tenant/",
            "http://localhost:8080",
            "http://127.0.0.1:1",
            "http://[::1]:1",
        ] {
            assert!(check_base(&url(accepted), "test URL").is_ok(), "{accepted}");
        }
        for refused in [
            "http://id.example.test",
            "http://127.0.0.2:8080",
            "ftp://id.example.test",
            "file:///etc/passwd",
        ] {
            assert!(
                matches!(
                    check_base(&url(refused), "test URL"),
                    Err(ClientError::UnsafeUrl { .. })
                ),
                "{refused}"
            );
        }
    }

    #[test]
    fn base_urls_refuse_user_info_query_and_fragment() {
        for refused in [
            "https://user:secret@id.example.test",
            "https://user@id.example.test",
            "https://id.example.test/?x=1",
            "https://id.example.test/#frag",
        ] {
            assert!(
                matches!(
                    check_base(&url(refused), "test URL"),
                    Err(ClientError::UnsafeUrl { .. })
                ),
                "{refused}"
            );
        }
    }

    #[test]
    fn joined_paths_keep_the_base_prefix_with_or_without_a_trailing_slash() {
        let with_slash = join_path(
            &url("https://id.example.test/tenant/"),
            "test URL",
            &[".well-known", "openid-configuration"],
        )
        .expect("a joined URL");
        assert_eq!(
            with_slash.as_str(),
            "https://id.example.test/tenant/.well-known/openid-configuration"
        );

        let without = join_path(
            &url("http://localhost:8080"),
            "test URL",
            &["api", "v1", "whoami"],
        )
        .expect("a joined URL");
        assert_eq!(without.as_str(), "http://localhost:8080/api/v1/whoami");
    }

    #[test]
    fn loopback_classification_covers_localhost_forms_and_mapped_addresses() {
        for loopback in [
            "https://localhost/",
            "https://localhost./",
            "http://localhost:8080/",
            "https://127.0.0.1/",
            "https://127.5.6.7/",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]/",
            "http://[::ffff:127.0.0.1]:8080/",
        ] {
            assert!(is_loopback(&url(loopback)), "{loopback}");
        }
        for remote in [
            "https://localhost.example.test/",
            "https://evil-localhost/",
            "https://localhost..example.test/",
            "https://localhost../",
            "https://id.example.test/",
            "https://10.0.0.1/",
            "https://[::ffff:10.0.0.1]/",
            "https://[::ffff:8.8.8.8]/",
            "https://[2001:db8::1]/",
        ] {
            assert!(!is_loopback(&url(remote)), "{remote}");
        }
    }

    #[test]
    fn accepted_plain_http_hosts_are_unchanged_by_the_loopback_classification() {
        // The plain-http set stays exact: a trailing dot or a mapped address is refused as before.
        for refused in [
            "http://localhost./",
            "http://[::ffff:127.0.0.1]/",
            "http://127.0.0.2/",
        ] {
            assert!(
                matches!(
                    check_base(&url(refused), "test URL"),
                    Err(ClientError::UnsafeUrl { .. })
                ),
                "{refused}"
            );
        }
    }

    #[tokio::test]
    async fn the_proxied_client_never_sends_plain_http_to_a_remote_host() {
        // The forward-proxy client is the one that carries credentials to remote hosts. It refuses
        // plain http itself, so a future caller that bypasses the request guard fails closed. No
        // connection is attempted: the scheme is refused while the request is built.
        let clients = http_client().expect("the HTTP clients");
        let remote = url("http://id.example.test/");
        assert!(!is_loopback(&remote));
        let error = clients
            .for_url(&remote)
            .get(remote)
            .send()
            .await
            .expect_err("plain http to a remote host must not be sent");
        assert!(error.is_builder(), "{error:?}");
    }

    #[test]
    fn a_query_on_the_base_is_refused_before_joining() {
        let refused = join_path(
            &url("https://id.example.test/?evil=1"),
            "test URL",
            &["api", "v1", "whoami"],
        );
        assert!(matches!(refused, Err(ClientError::UnsafeUrl { .. })));
    }
}
