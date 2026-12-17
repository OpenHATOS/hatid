//! OIDC sign-in with the authorization code flow over a loopback redirect (RFC 8252), and token
//! refresh.

use std::time::Duration as StdDuration;

use reqwest::header::CONTENT_TYPE;
use serde::de::DeserializeOwned;
use subtle::ConstantTimeEq as _;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use super::pkce::Pkce;
use super::{
    ClientError, TokenSet, check_base, http_client, issuer_text, join_path, random_token,
    unsafe_url,
};
use crate::oidc::{Discovery, OAuthError, TokenResponse};

/// How long one sign-in may take, from discovery to the token exchange.
const SIGN_IN_TIMEOUT: StdDuration = StdDuration::from_secs(300);

/// How long one browser connection may take to send its request head.
const CONNECTION_TIMEOUT: StdDuration = StdDuration::from_secs(10);

/// The most request-head bytes read from a browser connection.
const REQUEST_LIMIT: usize = 8 * 1024;

const CALLBACK_PATH: &str = "/callback";
const FORM: &str = "application/x-www-form-urlencoded";

/// The policy on every loopback page. It is the server's global policy, so the pages use no inline
/// script or style, and `frame-ancestors` and `base-uri` are set explicitly.
pub(crate) const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const OK: &str = "200 OK";
const BAD_REQUEST: &str = "400 Bad Request";
const NOT_FOUND: &str = "404 Not Found";

const SUCCESS_PAGE: &str =
    "<!doctype html><meta charset=\"utf-8\"><title>hatid</title><p>You can close this tab.</p>";
const FAILURE_PAGE: &str = "<!doctype html><meta charset=\"utf-8\"><title>hatid</title>\
    <p>The sign-in did not complete. You can close this tab.</p>";
const NOT_FOUND_PAGE: &str =
    "<!doctype html><meta charset=\"utf-8\"><title>hatid</title><p>Not found.</p>";

/// What a sign-in asks the server for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginOptions {
    /// The issuer, as configured. A trailing `/` is ignored.
    pub issuer: Url,
    pub client_id: String,
    pub scopes: Vec<String>,
}

/// Signs in through the browser and returns the tokens.
///
/// The whole sign-in runs under one five-minute deadline: discovery, the browser's callback, the
/// response page, and the token exchange. Before anything is sent, the issuer and the endpoints
/// it advertises must pass the transport rules (see the module documentation). The sign-in binds
/// a listener on `127.0.0.1` with a free port, builds the authorization URL with a PKCE challenge
/// and a random `state`, and calls `open` with it. `open` runs synchronously and must return
/// promptly, for example after launching a browser; the deadline does not interrupt it.
///
/// # Errors
/// Returns [`ClientError::UnsafeUrl`] for a URL the transport rules refuse, before `open` is
/// called. Returns [`ClientError::StateMismatch`] when the callback's `state` is wrong,
/// [`ClientError::Timeout`] when the deadline passes, [`ClientError::OAuth`] when the server
/// refuses, and other variants for discovery, transport and protocol failures. An error from
/// `open` is returned as is.
pub async fn login_loopback(
    opts: &LoginOptions,
    open: impl FnOnce(&Url) -> Result<(), ClientError>,
) -> Result<TokenSet, ClientError> {
    login_within(opts, open, SIGN_IN_TIMEOUT).await
}

/// Exchanges the refresh token in `ts` for a new token set.
///
/// The server may omit a new refresh token; the old one is then kept. The scope is kept too unless
/// the response names one.
///
/// # Errors
/// Returns [`ClientError::NoRefreshToken`] when `ts` has none, [`ClientError::UnsafeUrl`] when the
/// issuer or its endpoints break the transport rules (no request is sent), [`ClientError::OAuth`]
/// when the server refuses the token (for example after revocation), and other variants for
/// transport failures.
pub async fn refresh(
    issuer: &Url,
    client_id: &str,
    ts: &TokenSet,
) -> Result<TokenSet, ClientError> {
    let previous = ts
        .refresh_token
        .as_deref()
        .ok_or(ClientError::NoRefreshToken)?;
    let http = http_client()?;
    let endpoints = discover(&http, issuer).await?;
    let response = token_request(
        &http,
        &endpoints.token,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", previous),
            ("client_id", client_id),
        ],
    )
    .await?;
    let mut renewed = token_set_from(response, &ts.scope, OffsetDateTime::now_utc())?;
    if renewed.refresh_token.is_none() {
        renewed.refresh_token = Some(previous.to_owned());
    }
    Ok(renewed)
}

/// The sign-in under `limit`. `login_loopback` passes the five-minute limit; tests pass shorter
/// ones to see the deadline take effect.
async fn login_within(
    opts: &LoginOptions,
    open: impl FnOnce(&Url) -> Result<(), ClientError>,
    limit: StdDuration,
) -> Result<TokenSet, ClientError> {
    check_base(&opts.issuer, "issuer URL")?;
    tokio::time::timeout(limit, sign_in(opts, open))
        .await
        .map_err(|_| ClientError::Timeout)?
}

async fn sign_in(
    opts: &LoginOptions,
    open: impl FnOnce(&Url) -> Result<(), ClientError>,
) -> Result<TokenSet, ClientError> {
    let http = http_client()?;
    let endpoints = discover(&http, &opts.issuer).await?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}{CALLBACK_PATH}");
    let pkce = Pkce::new();
    let state = random_token();
    let scope = opts.scopes.join(" ");
    let authorize = authorize_url(
        &endpoints.authorization,
        opts,
        &redirect_uri,
        &scope,
        &pkce,
        &state,
    );
    open(&authorize)?;

    let (mut browser, callback) = accept_callback(&listener).await?;
    let code = callback_code(&callback, &state);
    let page = match &code {
        Ok(_) => (OK, SUCCESS_PAGE),
        Err(_) => (BAD_REQUEST, FAILURE_PAGE),
    };
    respond(&mut browser, page.0, page.1).await;
    let code = code?;

    let response = token_request(
        &http,
        &endpoints.token,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &redirect_uri),
            ("client_id", &opts.client_id),
            ("code_verifier", &pkce.verifier),
        ],
    )
    .await?;
    token_set_from(response, &scope, OffsetDateTime::now_utc())
}

/// The endpoints a sign-in uses, after the discovery document has been checked.
struct Endpoints {
    authorization: Url,
    token: Url,
}

/// Fetches the discovery document and validates it. Nothing is sent to an advertised endpoint
/// until this returns.
async fn discover(http: &reqwest::Client, issuer: &Url) -> Result<Endpoints, ClientError> {
    let url = join_path(
        issuer,
        "issuer URL",
        &[".well-known", "openid-configuration"],
    )?;
    let response = http.get(url).send().await?;
    let status = response.status();
    if !status.is_success() {
        return Err(ClientError::Discovery(format!("HTTP {status}")));
    }
    let document: Discovery = serde_json::from_str(&response.text().await?)?;
    validate_discovery(issuer, &document)
}

/// Checks a discovery document against the configured issuer: the issuer must match exactly, and
/// each endpoint must pass the transport rules, share the issuer's origin, sit under its path, and
/// carry no query.
fn validate_discovery(issuer: &Url, document: &Discovery) -> Result<Endpoints, ClientError> {
    let advertised = document
        .issuer
        .strip_suffix('/')
        .unwrap_or(&document.issuer);
    if advertised != issuer_text(issuer) {
        return Err(ClientError::Discovery(
            "it names a different issuer than the one configured".to_owned(),
        ));
    }
    Ok(Endpoints {
        authorization: endpoint(
            &document.authorization_endpoint,
            issuer,
            "authorization endpoint",
        )?,
        token: endpoint(&document.token_endpoint, issuer, "token endpoint")?,
    })
}

/// Parses one advertised endpoint and checks it against the issuer.
fn endpoint(text: &str, issuer: &Url, what: &'static str) -> Result<Url, ClientError> {
    let url = Url::parse(text)?;
    check_base(&url, what)?;
    if url.origin() != issuer.origin() {
        return Err(unsafe_url(what, "must share the issuer's origin"));
    }
    let prefix = format!("{}/", issuer.path().trim_end_matches('/'));
    if !url.path().starts_with(&prefix) {
        return Err(unsafe_url(what, "must be under the issuer's path"));
    }
    Ok(url)
}

/// The authorization URL for the sign-in: the endpoint with the code request and PKCE parameters.
fn authorize_url(
    endpoint: &Url,
    opts: &LoginOptions,
    redirect_uri: &str,
    scope: &str,
    pkce: &Pkce,
    state: &str,
) -> Url {
    let mut url = endpoint.clone();
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &opts.client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", scope)
        .append_pair("state", state)
        .append_pair("code_challenge", &pkce.challenge)
        .append_pair("code_challenge_method", "S256");
    url
}

/// Accepts browser connections until one asks for `/callback`, and returns that connection with
/// the callback's query. A malformed or truncated request gets a 400, and any other path a 404;
/// the wait goes on after either.
async fn accept_callback(listener: &TcpListener) -> Result<(TcpStream, Url), ClientError> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        let read = tokio::time::timeout(CONNECTION_TIMEOUT, read_head(&mut stream));
        let Ok(Ok(head)) = read.await else {
            respond(&mut stream, BAD_REQUEST, FAILURE_PAGE).await;
            continue;
        };
        let Some(target) = request_target(&head) else {
            respond(&mut stream, BAD_REQUEST, FAILURE_PAGE).await;
            continue;
        };
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if path != CALLBACK_PATH {
            respond(&mut stream, NOT_FOUND, NOT_FOUND_PAGE).await;
            continue;
        }
        let mut callback = Url::parse(&format!("http://127.0.0.1{CALLBACK_PATH}"))?;
        callback.set_query(Some(query).filter(|query| !query.is_empty()));
        return Ok((stream, callback));
    }
}

/// Reads a request head: everything up to and including the blank line. End of input before the
/// blank line, or a head over the size limit, is an error, so a truncated request is never
/// mistaken for a complete one.
async fn read_head(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];
    loop {
        if let Some(end) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            head.truncate(end + 4);
            return Ok(head);
        }
        if head.len() > REQUEST_LIMIT {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the request head is too large",
            ));
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the request ended before its head",
            ));
        }
        head.extend_from_slice(&chunk[..read]);
    }
}

/// The target of a complete `GET` request head, from `GET <target> HTTP/1.1`. `None` for any other
/// request line.
fn request_target(head: &[u8]) -> Option<&str> {
    let line_end = head.windows(2).position(|pair| pair == b"\r\n")?;
    let line = std::str::from_utf8(&head[..line_end]).ok()?;
    let mut parts = line.split(' ');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("GET"), Some(target), Some("HTTP/1.1"), None) if target.starts_with('/') => {
            Some(target)
        }
        _ => None,
    }
}

/// Writes a page with the loopback headers and closes the connection. The browser is not a place
/// to report a failed write, so write errors are ignored.
async fn respond(stream: &mut TcpStream, status: &str, page: &str) {
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Security-Policy: {CONTENT_SECURITY_POLICY}\r\nCache-Control: no-store\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{page}",
        page.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Reads the authorization code from the callback's query, after checking `state`.
///
/// `state` must appear exactly once and equal the expected value, compared in constant time. A
/// server `error` is reported with its OAuth code. `code` must appear exactly once and be
/// non-empty. Repeated `error`, `error_description` and `code` parameters are refused.
fn callback_code(callback: &Url, expected_state: &str) -> Result<String, ClientError> {
    let pairs: Vec<(String, String)> = callback
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();

    let received = match values(&pairs, "state").as_slice() {
        [only] => *only,
        _ => return Err(ClientError::StateMismatch),
    };
    let same: bool = received.as_bytes().ct_eq(expected_state.as_bytes()).into();
    if received.is_empty() || !same {
        return Err(ClientError::StateMismatch);
    }

    if let Some(error) = single(&pairs, "error")? {
        let description = single(&pairs, "error_description")?.map(str::to_owned);
        return Err(ClientError::OAuth {
            error: error.to_owned(),
            description,
        });
    }
    match single(&pairs, "code")? {
        Some(code) if !code.is_empty() => Ok(code.to_owned()),
        _ => Err(ClientError::Protocol(
            "the callback carries no authorization code".to_owned(),
        )),
    }
}

/// Every value of the named query parameter.
fn values<'a>(pairs: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    pairs
        .iter()
        .filter(|pair| pair.0 == name)
        .map(|pair| pair.1.as_str())
        .collect()
}

/// The one value of the named parameter: `None` when absent, an error when repeated.
fn single<'a>(pairs: &'a [(String, String)], name: &str) -> Result<Option<&'a str>, ClientError> {
    match values(pairs, name).as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(*only)),
        _ => Err(ClientError::Protocol(format!(
            "the callback repeats the {name} parameter"
        ))),
    }
}

/// Builds a token set from a token response. The expiry counts from `now`, and a response without
/// a scope keeps `fallback_scope`.
fn token_set_from(
    response: TokenResponse,
    fallback_scope: &str,
    now: OffsetDateTime,
) -> Result<TokenSet, ClientError> {
    let out_of_range = || ClientError::Protocol("expires_in is out of range".to_owned());
    let lifetime = i64::try_from(response.expires_in)
        .map(Duration::seconds)
        .map_err(|_| out_of_range())?;
    let expires_at = now.checked_add(lifetime).ok_or_else(out_of_range)?;
    Ok(TokenSet {
        access_token: response.access_token,
        refresh_token: response.refresh_token,
        id_token: response.id_token,
        expires_at,
        scope: response.scope.unwrap_or_else(|| fallback_scope.to_owned()),
    })
}

/// POSTs a form to a token endpoint and decodes the token response.
async fn token_request(
    http: &reqwest::Client,
    endpoint: &Url,
    pairs: &[(&str, &str)],
) -> Result<TokenResponse, ClientError> {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.extend_pairs(pairs);
    let response = http
        .post(endpoint.clone())
        .header(CONTENT_TYPE, FORM)
        .body(form.finish())
        .send()
        .await?;
    decode_token(response).await
}

/// Decodes a token endpoint response. A non-2xx answer must carry an OAuth error body.
async fn decode_token<T: DeserializeOwned>(response: reqwest::Response) -> Result<T, ClientError> {
    let status = response.status();
    let body = response.text().await?;
    if status.is_success() {
        return Ok(serde_json::from_str(&body)?);
    }
    match serde_json::from_str::<OAuthError>(&body) {
        Ok(err) => Err(ClientError::OAuth {
            error: err.error,
            description: err.error_description,
        }),
        Err(_) => Err(ClientError::Protocol(format!(
            "the token endpoint answered HTTP {status} without an OAuth error"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::time::Instant;

    use super::*;

    /// Sends a request and drops the connection without reading. For a request whose connection the
    /// server keeps open, such as the callback, which hands its stream back to the caller.
    async fn send_only(addr: SocketAddr, request: &[u8]) {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream.write_all(request).await.expect("write");
    }

    fn response(scope: Option<&str>, refresh: Option<&str>) -> TokenResponse {
        TokenResponse {
            access_token: "at-value".to_owned(),
            token_type: "Bearer".to_owned(),
            expires_in: 600,
            id_token: Some("id-value".to_owned()),
            refresh_token: refresh.map(str::to_owned),
            scope: scope.map(str::to_owned),
        }
    }

    fn url(text: &str) -> Url {
        Url::parse(text).expect("a valid URL in the test")
    }

    fn document(issuer: &str, authorization: &str, token: &str) -> Discovery {
        Discovery {
            issuer: issuer.to_owned(),
            authorization_endpoint: authorization.to_owned(),
            token_endpoint: token.to_owned(),
            userinfo_endpoint: format!("{issuer}/userinfo"),
            jwks_uri: format!("{issuer}/jwks"),
            scopes_supported: Vec::new(),
            response_types_supported: Vec::new(),
            grant_types_supported: Vec::new(),
            code_challenge_methods_supported: Vec::new(),
            id_token_signing_alg_values_supported: Vec::new(),
            token_endpoint_auth_methods_supported: Vec::new(),
            subject_types_supported: Vec::new(),
        }
    }

    #[test]
    fn token_response_becomes_a_token_set_expiring_after_expires_in() {
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a valid time");
        let set = token_set_from(
            response(Some("openid hatid:admin"), Some("rt")),
            "fallback",
            now,
        )
        .expect("a token set");
        assert_eq!(set.access_token, "at-value");
        assert_eq!(set.id_token.as_deref(), Some("id-value"));
        assert_eq!(set.refresh_token.as_deref(), Some("rt"));
        assert_eq!(set.scope, "openid hatid:admin");
        assert_eq!(set.expires_at, now + Duration::seconds(600));
    }

    #[test]
    fn a_response_without_scope_keeps_the_fallback_scope() {
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a valid time");
        let set = token_set_from(response(None, None), "openid profile", now).expect("a set");
        assert_eq!(set.scope, "openid profile");
        assert_eq!(set.refresh_token, None);
    }

    #[test]
    fn callback_returns_the_code_when_state_matches() {
        let callback = url("http://127.0.0.1:4000/callback?code=abc&state=s1");
        assert_eq!(callback_code(&callback, "s1").expect("a code"), "abc");
    }

    #[test]
    fn callback_with_another_state_is_a_mismatch() {
        let callback = url("http://127.0.0.1:4000/callback?code=abc&state=tampered");
        assert!(matches!(
            callback_code(&callback, "s1"),
            Err(ClientError::StateMismatch)
        ));
    }

    #[test]
    fn callback_without_state_is_a_mismatch() {
        let callback = url("http://127.0.0.1:4000/callback?code=abc");
        assert!(matches!(
            callback_code(&callback, "s1"),
            Err(ClientError::StateMismatch)
        ));
    }

    #[test]
    fn callback_with_a_repeated_or_empty_state_is_a_mismatch() {
        for query in ["code=abc&state=s1&state=s1", "code=abc&state=", "code=abc"] {
            let callback = url(&format!("http://127.0.0.1:4000/callback?{query}"));
            assert!(
                matches!(
                    callback_code(&callback, "s1"),
                    Err(ClientError::StateMismatch)
                ),
                "{query}"
            );
        }
    }

    #[test]
    fn callback_error_is_reported_with_the_oauth_code() {
        let callback =
            url("http://127.0.0.1:4000/callback?error=access_denied&error_description=no&state=s1");
        match callback_code(&callback, "s1") {
            Err(ClientError::OAuth { error, description }) => {
                assert_eq!(error, "access_denied");
                assert_eq!(description.as_deref(), Some("no"));
            }
            other => panic!("expected an OAuth error, got {other:?}"),
        }
    }

    #[test]
    fn callback_without_a_code_is_a_protocol_error() {
        let callback = url("http://127.0.0.1:4000/callback?state=s1");
        assert!(matches!(
            callback_code(&callback, "s1"),
            Err(ClientError::Protocol(_))
        ));
    }

    #[test]
    fn callback_with_an_empty_code_is_a_protocol_error() {
        let callback = url("http://127.0.0.1:4000/callback?code=&state=s1");
        assert!(matches!(
            callback_code(&callback, "s1"),
            Err(ClientError::Protocol(_))
        ));
    }

    #[test]
    fn callback_with_a_repeated_code_or_error_is_refused() {
        for query in [
            "code=a&code=b&state=s1",
            "code=a&state=s1&error=x&error=y",
            "code=a&state=s1&error=x&error_description=d&error_description=e",
        ] {
            let callback = url(&format!("http://127.0.0.1:4000/callback?{query}"));
            assert!(
                matches!(
                    callback_code(&callback, "s1"),
                    Err(ClientError::Protocol(_) | ClientError::OAuth { .. })
                ),
                "{query} gave {:?}",
                callback_code(&callback, "s1")
            );
        }
    }

    #[test]
    fn request_target_needs_a_get_on_http_1_1() {
        assert_eq!(
            request_target(b"GET /callback?code=a HTTP/1.1\r\nHost: x\r\n\r\n"),
            Some("/callback?code=a")
        );
        assert_eq!(request_target(b"POST /callback HTTP/1.1\r\n\r\n"), None);
        assert_eq!(request_target(b"GET callback HTTP/1.1\r\n\r\n"), None);
        assert_eq!(request_target(b"GET /x HTTP/1.0\r\n\r\n"), None);
        assert_eq!(request_target(b"GET /x HTTP/1.1 extra\r\n\r\n"), None);
    }

    #[test]
    fn validation_accepts_a_consistent_discovery_document() {
        let issuer = url("https://id.example.test/tenant/");
        let doc = document(
            "https://id.example.test/tenant",
            "https://id.example.test/tenant/authorize",
            "https://id.example.test/tenant/token",
        );
        let endpoints = validate_discovery(&issuer, &doc).expect("endpoints");
        assert_eq!(
            endpoints.token.as_str(),
            "https://id.example.test/tenant/token"
        );
        assert_eq!(
            endpoints.authorization.as_str(),
            "https://id.example.test/tenant/authorize"
        );
    }

    #[test]
    fn validation_refuses_endpoints_that_are_unsafe_or_foreign() {
        let issuer = url("https://id.example.test");
        let good_issuer = "https://id.example.test";
        for token in [
            "http://id.example.test/token",
            "https://other.example.test/token",
            "https://id.example.test:8443/token",
            "https://id.example.test/token?x=1",
            "https://id.example.test/token#f",
            "https://user@id.example.test/token",
        ] {
            let doc = document(good_issuer, "https://id.example.test/authorize", token);
            let refused = validate_discovery(&issuer, &doc);
            assert!(
                matches!(refused, Err(ClientError::UnsafeUrl { .. })),
                "{token} gave {}",
                refused.map_or_else(|e| e.to_string(), |_| "an accepted document".to_owned())
            );
        }
    }

    #[test]
    fn validation_keeps_endpoints_under_a_path_prefixed_issuer() {
        let issuer = url("https://id.example.test/tenant/");
        let doc = document(
            "https://id.example.test/tenant",
            "https://id.example.test/tenant/authorize",
            "https://id.example.test/other/token",
        );
        assert!(matches!(
            validate_discovery(&issuer, &doc),
            Err(ClientError::UnsafeUrl { .. })
        ));
    }

    #[test]
    fn validation_refuses_a_different_issuer_name() {
        let issuer = url("https://id.example.test");
        let doc = document(
            "https://other.example.test",
            "https://other.example.test/authorize",
            "https://other.example.test/token",
        );
        assert!(matches!(
            validate_discovery(&issuer, &doc),
            Err(ClientError::Discovery(_))
        ));
    }

    #[tokio::test]
    async fn sign_in_refuses_a_plain_http_issuer_before_opening_the_browser() {
        let opened = Cell::new(false);
        let opts = LoginOptions {
            issuer: url("http://id.example.test"),
            client_id: "hatid-cli".to_owned(),
            scopes: vec!["openid".to_owned()],
        };
        let result = login_loopback(&opts, |_| {
            opened.set(true);
            Ok(())
        })
        .await;
        assert!(
            matches!(result, Err(ClientError::UnsafeUrl { .. })),
            "{result:?}"
        );
        assert!(!opened.get(), "the browser must not open");
    }

    #[tokio::test]
    async fn refresh_refuses_a_plain_http_issuer_before_any_request() {
        let ts = TokenSet {
            access_token: "at".to_owned(),
            refresh_token: Some("rt".to_owned()),
            id_token: None,
            expires_at: OffsetDateTime::now_utc(),
            scope: "openid".to_owned(),
        };
        let result = refresh(&url("http://id.example.test"), "hatid-cli", &ts).await;
        assert!(
            matches!(result, Err(ClientError::UnsafeUrl { .. })),
            "{result:?}"
        );
    }

    /// Sends `request` to the loopback listener and returns everything the server wrote back.
    async fn exchange(addr: SocketAddr, request: &[u8], half_close: bool) -> String {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream.write_all(request).await.expect("write");
        if half_close {
            stream.shutdown().await.expect("half-close");
        }
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.expect("read");
        String::from_utf8_lossy(&reply).into_owned()
    }

    fn status_line(reply: &str) -> &str {
        reply.lines().next().unwrap_or_default()
    }

    fn has_csp(reply: &str) -> bool {
        reply.lines().any(|line| {
            line.strip_prefix("Content-Security-Policy: ")
                .is_some_and(|value| value == CONTENT_SECURITY_POLICY)
        })
    }

    #[test]
    fn the_loopback_policy_is_the_global_policy() {
        assert_eq!(
            CONTENT_SECURITY_POLICY,
            "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        );
    }

    #[tokio::test]
    async fn every_loopback_page_carries_the_global_policy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let server = tokio::spawn(async move { accept_callback(&listener).await });

        // 404 for another path.
        let not_found = exchange(addr, b"GET /other HTTP/1.1\r\nHost: x\r\n\r\n", true).await;
        assert!(status_line(&not_found).contains("404"), "{not_found}");
        assert!(has_csp(&not_found), "{not_found}");

        // 400 for a request cut off before its blank line.
        let truncated = exchange(addr, b"GET /callback?code=x HTTP/1.1\r\n", true).await;
        assert!(status_line(&truncated).contains("400"), "{truncated}");
        assert!(has_csp(&truncated), "{truncated}");

        // The callback itself ends the accept loop.
        send_only(addr, b"GET /callback?code=c&state=s HTTP/1.1\r\n\r\n").await;
        server
            .await
            .expect("join")
            .expect("the callback is accepted");

        // 200 for the success page, written by the same function the sign-in uses.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            respond(&mut stream, OK, SUCCESS_PAGE).await;
        });
        let ok = exchange(addr, b"GET /callback HTTP/1.1\r\n\r\n", false).await;
        assert!(status_line(&ok).contains("200"), "{ok}");
        assert!(has_csp(&ok), "{ok}");
        assert!(ok.contains("You can close this tab."), "{ok}");
    }

    #[tokio::test]
    async fn a_truncated_callback_is_not_a_callback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let server = tokio::spawn(async move { accept_callback(&listener).await });
        let truncated = exchange(
            addr,
            b"GET /callback?code=c&state=s HTTP/1.1\r\nHost: x",
            true,
        )
        .await;
        assert!(status_line(&truncated).contains("400"), "{truncated}");
        // The truncated request did not end the wait: a later complete callback does.
        send_only(addr, b"GET /callback?code=c&state=s HTTP/1.1\r\n\r\n").await;
        let (_, callback) = server.await.expect("join").expect("accepted");
        assert_eq!(callback.query(), Some("code=c&state=s"));
    }

    /// A loopback identity provider that serves discovery and never answers its token endpoint.
    async fn stalling_idp() -> Url {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let issuer = format!(
            "http://127.0.0.1:{}",
            listener.local_addr().expect("address").port()
        );
        let doc = document(
            &issuer,
            &format!("{issuer}/authorize"),
            &format!("{issuer}/token"),
        );
        let body = serde_json::to_string(&doc).expect("discovery JSON");
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buffer = [0_u8; 4096];
                    let read = stream.read(&mut buffer).await.unwrap_or(0);
                    if buffer[..read].starts_with(b"GET /.well-known/openid-configuration") {
                        let reply = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(reply.as_bytes()).await;
                    } else {
                        tokio::time::sleep(StdDuration::from_secs(3600)).await;
                    }
                });
            }
        });
        url(&issuer)
    }

    fn opts(issuer: Url) -> LoginOptions {
        LoginOptions {
            issuer,
            client_id: "hatid-cli".to_owned(),
            scopes: vec!["openid".to_owned()],
        }
    }

    #[tokio::test]
    async fn a_browser_that_never_calls_back_hits_the_deadline() {
        let issuer = stalling_idp().await;
        let started = Instant::now();
        let result = login_within(&opts(issuer), |_| Ok(()), StdDuration::from_millis(300)).await;
        assert!(matches!(result, Err(ClientError::Timeout)), "{result:?}");
        assert!(started.elapsed() < StdDuration::from_secs(10));
    }

    #[tokio::test]
    async fn a_token_exchange_that_stalls_hits_the_same_deadline() {
        let issuer = stalling_idp().await;
        let started = Instant::now();
        let result = login_within(
            &opts(issuer),
            |authorize| {
                let params: HashMap<String, String> = authorize
                    .query_pairs()
                    .map(|(key, value)| (key.into_owned(), value.into_owned()))
                    .collect();
                // The browser answers at once with a code and the right state; the token endpoint
                // then stalls.
                let callback = format!(
                    "{}?code=abc&state={}",
                    params["redirect_uri"], params["state"]
                );
                tokio::spawn(async move {
                    let _ = reqwest::get(&callback).await;
                });
                Ok(())
            },
            StdDuration::from_millis(500),
        )
        .await;
        assert!(matches!(result, Err(ClientError::Timeout)), "{result:?}");
        assert!(started.elapsed() < StdDuration::from_secs(10));
    }
}
