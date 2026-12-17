//! OIDC sign-in with the authorization code flow over a loopback redirect (RFC 8252), and token
//! refresh.

use std::time::Duration as StdDuration;

use reqwest::header::CONTENT_TYPE;
use serde::de::DeserializeOwned;
use time::{Duration, OffsetDateTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use super::pkce::Pkce;
use super::{ClientError, TokenSet, http_client, random_token};
use crate::oidc::{Discovery, OAuthError, TokenResponse};

/// How long the user has to complete the sign-in in the browser.
const SIGN_IN_TIMEOUT: StdDuration = StdDuration::from_secs(300);

/// How long one browser connection may take to send its request.
const CONNECTION_TIMEOUT: StdDuration = StdDuration::from_secs(10);

/// The most request bytes read from a browser connection before the request line is parsed.
const REQUEST_LIMIT: usize = 8 * 1024;

const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";
const CALLBACK_PATH: &str = "/callback";
const FORM: &str = "application/x-www-form-urlencoded";
const SUCCESS_PAGE: &str =
    "<!doctype html><meta charset=\"utf-8\"><title>hatid</title><p>You can close this tab.</p>";
const FAILURE_PAGE: &str = "<!doctype html><meta charset=\"utf-8\"><title>hatid</title>\
    <p>The sign-in did not complete. You can close this tab.</p>";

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
/// Binds a listener on `127.0.0.1` with a free port, builds the authorization URL with a PKCE
/// challenge and a random `state`, and hands it to `open`. Then it accepts one request on
/// `/callback`, checks `state`, and exchanges the code. The wait for the browser is limited to five
/// minutes.
///
/// # Errors
/// Returns [`ClientError::StateMismatch`] when the callback's `state` is wrong,
/// [`ClientError::Timeout`] when no callback arrives in time, [`ClientError::OAuth`] when the
/// server refuses, and other variants for discovery, transport and protocol failures. An error
/// from `open` is returned as is.
pub async fn login_loopback(
    opts: &LoginOptions,
    open: impl FnOnce(&Url) -> Result<(), ClientError>,
) -> Result<TokenSet, ClientError> {
    let http = http_client()?;
    let issuer = issuer_root(&opts.issuer);
    let discovery = discover(&http, &issuer).await?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}{CALLBACK_PATH}");
    let pkce = Pkce::new();
    let state = random_token();
    let scope = opts.scopes.join(" ");
    let authorize = authorize_url(
        &discovery.authorization_endpoint,
        opts,
        &redirect_uri,
        &scope,
        &pkce,
        &state,
    )?;
    open(&authorize)?;

    let (mut browser, callback) = tokio::time::timeout(SIGN_IN_TIMEOUT, accept_callback(&listener))
        .await
        .map_err(|_| ClientError::Timeout)??;
    let code = callback_code(&callback, &state);
    let (status, page) = match code {
        Ok(_) => ("200 OK", SUCCESS_PAGE),
        Err(_) => ("400 Bad Request", FAILURE_PAGE),
    };
    respond(&mut browser, status, page).await;
    let code = code?;

    let response = token_request(
        &http,
        &discovery.token_endpoint,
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

/// The issuer as the server names it: no trailing slash.
fn issuer_root(issuer: &Url) -> String {
    issuer.as_str().trim_end_matches('/').to_owned()
}

/// Fetches the discovery document and checks that it names the configured issuer.
async fn discover(http: &reqwest::Client, issuer: &str) -> Result<Discovery, ClientError> {
    let response = http.get(format!("{issuer}{DISCOVERY_PATH}")).send().await?;
    let status = response.status();
    if !status.is_success() {
        return Err(ClientError::Discovery(format!("HTTP {status}")));
    }
    let document: Discovery = serde_json::from_str(&response.text().await?)?;
    if document.issuer.trim_end_matches('/') != issuer {
        return Err(ClientError::Discovery(format!(
            "it names the issuer {}, not {issuer}",
            document.issuer
        )));
    }
    Ok(document)
}

/// The authorization URL for the sign-in: the endpoint with the code request and PKCE parameters.
fn authorize_url(
    endpoint: &str,
    opts: &LoginOptions,
    redirect_uri: &str,
    scope: &str,
    pkce: &Pkce,
    state: &str,
) -> Result<Url, ClientError> {
    let mut url = Url::parse(endpoint)?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &opts.client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", scope)
        .append_pair("state", state)
        .append_pair("code_challenge", &pkce.challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(url)
}

/// Accepts browser connections until one asks for `/callback`, and returns that connection with
/// the callback's query. Other requests get a 404 and the wait goes on.
async fn accept_callback(listener: &TcpListener) -> Result<(TcpStream, Url), ClientError> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        let read = tokio::time::timeout(CONNECTION_TIMEOUT, read_request_target(&mut stream));
        let Ok(Ok(Some(target))) = read.await else {
            respond(&mut stream, "400 Bad Request", FAILURE_PAGE).await;
            continue;
        };
        let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
        if path != CALLBACK_PATH {
            respond(&mut stream, "404 Not Found", FAILURE_PAGE).await;
            continue;
        }
        let mut callback = Url::parse(&format!("http://127.0.0.1{CALLBACK_PATH}"))?;
        if !query.is_empty() {
            callback.set_query(Some(query));
        }
        return Ok((stream, callback));
    }
}

/// The request target of a `GET` request, read up to the end of its header block. `None` for any
/// other method.
async fn read_request_target(stream: &mut TcpStream) -> std::io::Result<Option<String>> {
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];
    while head.len() < REQUEST_LIMIT && !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..read]);
    }
    let text = String::from_utf8_lossy(&head);
    let mut parts = text.lines().next().unwrap_or_default().split(' ');
    match (parts.next(), parts.next()) {
        (Some("GET"), Some(target)) => Ok(Some(target.to_owned())),
        _ => Ok(None),
    }
}

/// Writes a small HTML page and closes the connection. The browser is not the place to report a
/// failure to write, so errors are ignored.
async fn respond(stream: &mut TcpStream, status: &str, page: &str) {
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nContent-Security-Policy: default-src 'none'\r\n\
         Connection: close\r\n\r\n{page}",
        page.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Exchanges the refresh token in `ts` for a new token set.
///
/// The server may omit a new refresh token; the old one is then kept. The scope is kept too unless
/// the response names one.
///
/// # Errors
/// Returns [`ClientError::NoRefreshToken`] when `ts` has none, [`ClientError::OAuth`] when the
/// server refuses it (for example after revocation), and other variants for transport failures.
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
    let discovery = discover(&http, &issuer_root(issuer)).await?;
    let response = token_request(
        &http,
        &discovery.token_endpoint,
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

/// Builds a token set from a token response. The expiry counts from `now`, and a response without
/// a scope keeps `fallback_scope`.
fn token_set_from(
    response: TokenResponse,
    fallback_scope: &str,
    now: OffsetDateTime,
) -> Result<TokenSet, ClientError> {
    let lifetime = i64::try_from(response.expires_in)
        .ok()
        .map(Duration::seconds)
        .ok_or_else(|| ClientError::Protocol("expires_in is out of range".to_owned()))?;
    let expires_at = now
        .checked_add(lifetime)
        .ok_or_else(|| ClientError::Protocol("expires_in is out of range".to_owned()))?;
    Ok(TokenSet {
        access_token: response.access_token,
        refresh_token: response.refresh_token,
        id_token: response.id_token,
        expires_at,
        scope: response.scope.unwrap_or_else(|| fallback_scope.to_owned()),
    })
}

/// Reads the code from the callback's query, after checking its `state`. The state must appear
/// exactly once and match. A server error is reported with its OAuth code.
fn callback_code(callback: &Url, expected_state: &str) -> Result<String, ClientError> {
    let pairs: Vec<(String, String)> = callback
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    let values = |name: &str| -> Vec<&str> {
        pairs
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .collect()
    };

    match values("state").as_slice() {
        [state] if *state == expected_state => {}
        _ => return Err(ClientError::StateMismatch),
    }
    if let [error] = values("error").as_slice() {
        let description = match values("error_description").as_slice() {
            [text] => Some((*text).to_owned()),
            _ => None,
        };
        return Err(ClientError::OAuth {
            error: (*error).to_owned(),
            description,
        });
    }
    match values("code").as_slice() {
        [code] => Ok((*code).to_owned()),
        _ => Err(ClientError::Protocol(
            "the callback carries no authorization code".to_owned(),
        )),
    }
}

/// POSTs a form to a token endpoint and decodes the token response.
async fn token_request(
    http: &reqwest::Client,
    endpoint: &str,
    pairs: &[(&str, &str)],
) -> Result<TokenResponse, ClientError> {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.extend_pairs(pairs);
    let response = http
        .post(endpoint)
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
    use super::*;
    use time::Duration;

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
        let url = Url::parse("http://127.0.0.1:4000/callback?code=abc&state=s1").expect("url");
        assert_eq!(callback_code(&url, "s1").expect("a code"), "abc");
    }

    #[test]
    fn callback_with_another_state_is_a_mismatch() {
        let url =
            Url::parse("http://127.0.0.1:4000/callback?code=abc&state=tampered").expect("url");
        assert!(matches!(
            callback_code(&url, "s1"),
            Err(ClientError::StateMismatch)
        ));
    }

    #[test]
    fn callback_without_state_is_a_mismatch() {
        let url = Url::parse("http://127.0.0.1:4000/callback?code=abc").expect("url");
        assert!(matches!(
            callback_code(&url, "s1"),
            Err(ClientError::StateMismatch)
        ));
    }

    #[test]
    fn callback_error_is_reported_with_the_oauth_code() {
        let url = Url::parse(
            "http://127.0.0.1:4000/callback?error=access_denied&error_description=no&state=s1",
        )
        .expect("url");
        match callback_code(&url, "s1") {
            Err(ClientError::OAuth { error, description }) => {
                assert_eq!(error, "access_denied");
                assert_eq!(description.as_deref(), Some("no"));
            }
            other => panic!("expected an OAuth error, got {other:?}"),
        }
    }

    #[test]
    fn callback_without_a_code_is_a_protocol_error() {
        let url = Url::parse("http://127.0.0.1:4000/callback?state=s1").expect("url");
        assert!(matches!(
            callback_code(&url, "s1"),
            Err(ClientError::Protocol(_))
        ));
    }
}
