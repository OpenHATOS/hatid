//! Tests for `revoke_refresh_token`: RFC 7009 revocation of a refresh token, against a loopback fake
//! identity provider that records every request. The fake answers discovery, the revocation endpoint
//! and the token endpoint, so a test can show which of them a revocation reached.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use time::OffsetDateTime;
use url::Url;

use super::ClientError;
use super::TokenSet;
use super::login::{refresh, revoke_refresh_token, revoke_until};

const CLIENT: &str = "hatid-cli";

/// The fake's answer to one request.
#[derive(Clone)]
struct Reply {
    status: &'static str,
    location: Option<String>,
    body: String,
}

impl Reply {
    fn status(status: &'static str) -> Self {
        Self {
            status,
            location: None,
            body: String::new(),
        }
    }

    fn ok(body: &str) -> Self {
        Self {
            status: "200 OK",
            location: None,
            body: body.to_owned(),
        }
    }
}

/// Answers a request from its `METHOD path` and its body. The issuer is captured when the fake starts.
type Handler = Arc<dyn Fn(&str, &str) -> Reply + Send + Sync>;

/// A running fake: its requests as `(METHOD path, body)`, in arrival order.
struct Fake {
    issuer: String,
    log: Arc<Mutex<Vec<(String, String)>>>,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Fake {
    fn url(&self) -> Url {
        Url::parse(&format!("{}/", self.issuer)).expect("a valid issuer URL")
    }

    fn log(&self) -> Vec<(String, String)> {
        self.log.lock().expect("the request log").clone()
    }

    /// The `METHOD path` of every request, in order.
    fn routes(&self) -> Vec<String> {
        self.log().into_iter().map(|(route, _)| route).collect()
    }
}

/// Starts a fake on a free loopback port. `make` receives the issuer the fake is reached at.
fn start(make: impl FnOnce(&str) -> Handler) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    listener
        .set_nonblocking(true)
        .expect("a non-blocking listener");
    let port = listener.local_addr().expect("the local address").port();
    let issuer = format!("http://127.0.0.1:{port}");
    let handler = make(&issuer);
    let log = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (record, halt) = (log.clone(), stop.clone());
    let worker = std::thread::spawn(move || {
        while !halt.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => serve(stream, handler.as_ref(), &record),
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    Fake {
        issuer,
        log,
        stop,
        worker: Some(worker),
    }
}

fn serve(
    mut stream: TcpStream,
    handler: &dyn Fn(&str, &str) -> Reply,
    log: &Mutex<Vec<(String, String)>>,
) {
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let Some((line, body)) = read_request(&mut stream) else {
        return;
    };
    let route = line.split(' ').take(2).collect::<Vec<_>>().join(" ");
    log.lock()
        .expect("the request log")
        .push((route.clone(), body.clone()));
    let reply = handler(&route, &body);
    let location = reply
        .location
        .map(|location| format!("Location: {location}\r\n"))
        .unwrap_or_default();
    let _ = write!(
        stream,
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        reply.status,
        reply.body.len(),
        reply.body
    );
}

/// The request line and the body of one HTTP/1.1 request, or `None` when it ends early.
fn read_request(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut data = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        if let Some(end) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..end]).into_owned();
            let length = head
                .lines()
                .skip(1)
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if data.len() >= end + 4 + length {
                let line = head.lines().next().unwrap_or_default().to_owned();
                let body = String::from_utf8_lossy(&data[end + 4..end + 4 + length]).into_owned();
                return Some((line, body));
            }
        }
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        data.extend_from_slice(&chunk[..read]);
    }
}

/// A discovery document for `issuer`. `revocation` is the advertised revocation endpoint, or `None`
/// for a document that predates the field.
fn document(issuer: &str, revocation: Option<String>) -> String {
    let mut document = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "jwks_uri": format!("{issuer}/jwks"),
        "scopes_supported": ["openid", "offline_access"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "subject_types_supported": ["public"]
    });
    if let Some(revocation) = revocation {
        document["revocation_endpoint"] = serde_json::Value::String(revocation);
        document["revocation_endpoint_auth_methods_supported"] = serde_json::json!(["none"]);
    }
    document.to_string()
}

/// A handler for a well-formed server: discovery names `<issuer>/revoke`, and `answer` is the reply to
/// the revocation. Any other route is a 500, so a test that reaches it fails on the log.
fn revoking(issuer: &str, answer: Reply) -> Handler {
    let issuer = issuer.to_owned();
    Arc::new(move |route, _| match route {
        "GET /.well-known/openid-configuration" => {
            Reply::ok(&document(&issuer, Some(format!("{issuer}/revoke"))))
        }
        "POST /revoke" => answer.clone(),
        _ => Reply::status("500 Internal Server Error"),
    })
}

fn form(body: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(body.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

fn has(pairs: &[(String, String)], name: &str, value: &str) -> bool {
    pairs.iter().any(|(k, v)| k == name && v == value)
}

/// A revocation the server confirms sends the refresh token, the client and the hint to the
/// advertised endpoint, after discovery, and nothing else: no token request.
#[tokio::test]
async fn a_200_confirms_and_sends_only_the_refresh_token_to_the_advertised_endpoint() {
    let fake = start(|issuer| revoking(issuer, Reply::status("200 OK")));

    let result = revoke_refresh_token(&fake.url(), CLIENT, "rt-one").await;

    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        fake.routes(),
        ["GET /.well-known/openid-configuration", "POST /revoke"],
        "discovery, then the revocation, and no token request"
    );
    let body = fake.log()[1].1.clone();
    let pairs = form(&body);
    assert_eq!(
        pairs.len(),
        3,
        "exactly token, client_id and hint: {pairs:?}"
    );
    assert!(has(&pairs, "token", "rt-one"));
    assert!(has(&pairs, "client_id", CLIENT));
    assert!(has(&pairs, "token_type_hint", "refresh_token"));
}

/// Only an exact 200 confirms. Any other answer, including a 204, is not confirmed.
#[tokio::test]
async fn only_an_exact_200_confirms_a_revocation() {
    for status in [
        "204 No Content",
        "400 Bad Request",
        "401 Unauthorized",
        "500 Internal Server Error",
    ] {
        let fake = start(|issuer| revoking(issuer, Reply::status(status)));

        let result = revoke_refresh_token(&fake.url(), CLIENT, "rt").await;

        assert!(
            matches!(result, Err(ClientError::RevocationNotConfirmed(_))),
            "{status} must not confirm: {result:?}"
        );
    }
}

/// A redirect from the revocation endpoint is the answer, and it is not followed.
#[tokio::test]
async fn a_redirect_is_not_followed() {
    let fake = start(|issuer| {
        let issuer = issuer.to_owned();
        Arc::new(move |route, _| match route {
            "GET /.well-known/openid-configuration" => {
                Reply::ok(&document(&issuer, Some(format!("{issuer}/revoke"))))
            }
            "POST /revoke" => Reply {
                status: "302 Found",
                location: Some(format!("{issuer}/elsewhere")),
                body: String::new(),
            },
            "GET /elsewhere" => Reply::ok("{}"),
            _ => Reply::status("500 Internal Server Error"),
        })
    });

    let result = revoke_refresh_token(&fake.url(), CLIENT, "rt").await;

    assert!(
        matches!(result, Err(ClientError::RevocationNotConfirmed(_))),
        "{result:?}"
    );
    assert!(
        !fake.routes().iter().any(|route| route == "GET /elsewhere"),
        "the redirect target is never requested: {:?}",
        fake.routes()
    );
}

/// A discovery document that predates the revocation field: nothing is sent, and the token stays here.
#[tokio::test]
async fn a_discovery_without_a_revocation_endpoint_sends_nothing() {
    let fake = start(|issuer| {
        let issuer = issuer.to_owned();
        Arc::new(move |route, _| match route {
            "GET /.well-known/openid-configuration" => Reply::ok(&document(&issuer, None)),
            _ => Reply::status("500 Internal Server Error"),
        })
    });

    let result = revoke_refresh_token(&fake.url(), CLIENT, "rt").await;

    assert!(
        matches!(result, Err(ClientError::RevocationNotConfirmed(_))),
        "{result:?}"
    );
    assert_eq!(fake.routes(), ["GET /.well-known/openid-configuration"]);
}

/// A revocation endpoint on another origin, or with a query or a fragment, is refused, and no
/// revocation request reaches the fake.
#[tokio::test]
async fn a_foreign_or_decorated_revocation_endpoint_is_refused_before_any_request() {
    let cases: [fn(&str) -> String; 3] = [
        |_| "https://other.example/revoke".to_owned(),
        |issuer| format!("{issuer}/revoke?x=1"),
        |issuer| format!("{issuer}/revoke#fragment"),
    ];
    for case in cases {
        let fake = start(move |issuer| {
            let endpoint = case(issuer);
            let issuer = issuer.to_owned();
            Arc::new(move |route, _| match route {
                "GET /.well-known/openid-configuration" => {
                    Reply::ok(&document(&issuer, Some(endpoint.clone())))
                }
                "POST /revoke" => Reply::status("200 OK"),
                _ => Reply::status("500 Internal Server Error"),
            })
        });

        let result = revoke_refresh_token(&fake.url(), CLIENT, "rt").await;

        assert!(result.is_err(), "refused: {result:?}");
        assert!(
            !fake.routes().iter().any(|route| route == "POST /revoke"),
            "no revocation request: {:?}",
            fake.routes()
        );
    }
}

/// A malformed revocation field is checked only by revocation, so refreshing still works with it.
#[tokio::test]
async fn a_malformed_optional_revocation_endpoint_does_not_break_refresh() {
    let fake = start(|issuer| {
        let issuer = issuer.to_owned();
        Arc::new(move |route, _| match route {
            "GET /.well-known/openid-configuration" => {
                Reply::ok(&document(&issuer, Some("not a url".to_owned())))
            }
            "POST /token" => Reply::ok(
                &serde_json::json!({
                    "access_token": "fresh-access",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "refresh_token": "r2",
                    "scope": "openid offline_access"
                })
                .to_string(),
            ),
            _ => Reply::status("500 Internal Server Error"),
        })
    });
    let stored = TokenSet {
        access_token: "old".to_owned(),
        refresh_token: Some("r1".to_owned()),
        id_token: None,
        expires_at: OffsetDateTime::now_utc(),
        scope: "openid offline_access".to_owned(),
    };

    let renewed = refresh(&fake.url(), CLIENT, &stored).await;

    assert!(renewed.is_ok(), "{renewed:?}");
    assert_eq!(
        renewed.expect("renewed").access_token,
        "fresh-access",
        "the refresh used the token endpoint"
    );
}

/// A plain-http issuer that is not loopback is refused before any request.
#[tokio::test]
async fn a_plain_http_issuer_is_refused_before_any_request() {
    let issuer = Url::parse("http://id.example.test/").expect("a URL");

    let result = revoke_refresh_token(&issuer, CLIENT, "rt").await;

    assert!(
        matches!(result, Err(ClientError::UnsafeUrl { .. })),
        "{result:?}"
    );
}

/// A revocation that stalls ends at the deadline and is not confirmed. The deadline is short here;
/// the production deadline is the HTTP timeout.
#[tokio::test]
async fn a_stalled_revocation_ends_at_the_deadline_and_is_not_confirmed() {
    let fake = start(|issuer| {
        let issuer = issuer.to_owned();
        Arc::new(move |route, _| match route {
            "GET /.well-known/openid-configuration" => {
                Reply::ok(&document(&issuer, Some(format!("{issuer}/revoke"))))
            }
            "POST /revoke" => {
                std::thread::sleep(Duration::from_millis(1500));
                Reply::status("200 OK")
            }
            _ => Reply::status("500 Internal Server Error"),
        })
    });

    let result = revoke_until(
        &fake.url(),
        CLIENT,
        "rt",
        tokio::time::sleep(Duration::from_millis(300)),
    )
    .await;

    assert!(
        matches!(result, Err(ClientError::RevocationNotConfirmed(_))),
        "{result:?}"
    );
}
