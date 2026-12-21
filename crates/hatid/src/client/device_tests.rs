//! Device sign-in tests.
//!
//! Decisions (scope, user codes, discovery, answers, token success) are checked directly. The poll
//! timeline runs on a virtual clock that moves only when the code sleeps or a scripted request stalls
//! for a while, so no test waits on the wall clock. The protocol runs over real loopback HTTP against
//! a mock issuer that replies from a script and logs each request's path, content type and body.
//! Assertions use fixed messages and never print a code, token or server body.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use super::device::{
    Authorization, DEVICE_GRANT_TYPE, DeviceClock, DeviceFailure, DevicePrompt, Grant, PollAnswer,
    Poller, canonical_scope, decode_poll, device_endpoint, device_sign_in, is_safe_user_code,
    run_poll, token_set_from_device,
};
use super::login::LoginOptions;
use super::{ClientError, login_device};
use crate::oidc::{Discovery, TokenResponse};

const FORM_TYPE: &str = "application/x-www-form-urlencoded";

fn url(text: &str) -> Url {
    Url::parse(text).expect("a valid URL in the test")
}

fn merged(base: Value, changes: &Value) -> Value {
    let mut out = base;
    for (key, value) in changes.as_object().expect("an object of changes") {
        out[key] = value.clone();
    }
    out
}

fn answer(changes: &Value) -> Authorization {
    let base = json!({
        "device_code": "dev-code-value",
        "user_code": "BCDF-GHJK",
        "verification_uri": "https://id.example.test/device",
        "expires_in": 600,
        "interval": 5
    });
    serde_json::from_value(merged(base, changes)).expect("a valid device authorization answer")
}

fn discovery_value(issuer: &str, grants: &[&str], device: Option<&str>) -> Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "jwks_uri": format!("{issuer}/jwks"),
        "scopes_supported": ["openid"],
        "response_types_supported": ["code"],
        "grant_types_supported": grants,
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "subject_types_supported": ["public"],
        "device_authorization_endpoint": device,
    })
}

fn discovery(issuer: &str, grants: &[&str], device: Option<&str>) -> Discovery {
    serde_json::from_value(discovery_value(issuer, grants, device)).expect("a discovery document")
}

fn token(changes: &Value) -> TokenResponse {
    let base = json!({
        "access_token": "at-value",
        "token_type": "Bearer",
        "expires_in": 600,
        "scope": "hatid:admin openid"
    });
    serde_json::from_value(merged(base, changes)).expect("a valid token response")
}

// ---- Decisions -------------------------------------------------------------------------------

#[test]
fn scopes_are_sorted_deduplicated_and_space_separated() {
    let scopes = ["openid", "hatid:admin", "openid"].map(str::to_owned);
    assert_eq!(
        canonical_scope(&scopes).expect("a canonical scope"),
        "hatid:admin openid"
    );
}

#[test]
fn scopes_with_an_empty_entry_a_space_or_a_quote_are_refused() {
    let refused: [Vec<String>; 5] = [
        vec![],
        vec![String::new()],
        vec!["a b".to_owned()],
        vec!["a\"b".to_owned()],
        vec!["\u{e9}".to_owned()],
    ];
    for scopes in &refused {
        assert!(
            matches!(canonical_scope(scopes), Err(ClientError::InvalidScope(_))),
            "a refused scope request was accepted"
        );
    }
}

#[test]
fn user_codes_are_plain_ascii_letters_digits_and_hyphens() {
    assert!(is_safe_user_code("BCDF-GHJK"));
    assert!(is_safe_user_code("ABCD1234"));
    let long = "A".repeat(33);
    for refused in [
        "",
        "A B",
        "ABCD\n",
        "AB\u{1b}[31mCD",
        "\u{e9}BCDF",
        "ABCD\u{202e}",
        long.as_str(),
    ] {
        assert!(
            !is_safe_user_code(refused),
            "an unsafe user code was accepted"
        );
    }
}

#[test]
fn the_prompt_shows_the_uri_and_hides_the_user_code_in_debug() {
    let issuer = url("https://id.example.test");
    let grant = Grant::from_answer(answer(&json!({})), &issuer, Instant::now())
        .expect("a grant for a valid answer");
    assert!(
        grant.prompt.verification_uri() == "https://id.example.test/device",
        "the prompt carries the wrong verification URI"
    );
    assert!(
        grant.prompt.user_code() == "BCDF-GHJK",
        "the prompt carries the wrong user code"
    );
    let debug = format!("{:?}", grant.prompt);
    assert!(
        !debug.contains("BCDF-GHJK"),
        "the prompt's Debug output shows the user code"
    );
    assert!(
        debug.contains("[redacted]"),
        "the prompt's Debug output does not mark the user code as redacted"
    );
}

#[test]
fn discovery_must_advertise_the_device_grant_and_a_device_endpoint() {
    let issuer = url("https://id.example.test");
    let device = "https://id.example.test/device";
    let both = discovery(
        "https://id.example.test",
        &["authorization_code", DEVICE_GRANT_TYPE],
        Some(device),
    );
    assert!(device_endpoint(&issuer, &both).is_ok());

    let no_grant = discovery(
        "https://id.example.test",
        &["authorization_code"],
        Some(device),
    );
    assert!(matches!(
        device_endpoint(&issuer, &no_grant),
        Err(ClientError::Discovery(_))
    ));

    let no_endpoint = discovery(
        "https://id.example.test",
        &["authorization_code", DEVICE_GRANT_TYPE],
        None,
    );
    assert!(matches!(
        device_endpoint(&issuer, &no_endpoint),
        Err(ClientError::Discovery(_))
    ));
}

#[test]
fn a_discovery_document_from_before_device_sign_in_still_parses() {
    let mut old = discovery_value("https://id.example.test", &["authorization_code"], None);
    old.as_object_mut()
        .expect("an object")
        .remove("device_authorization_endpoint");
    let parsed: Discovery =
        serde_json::from_value(old).expect("an older document must still parse");
    assert!(parsed.device_authorization_endpoint.is_none());
    let written = serde_json::to_value(&parsed).expect("the document serializes");
    assert!(
        written.get("device_authorization_endpoint").is_none(),
        "an absent device endpoint is written"
    );
}

#[test]
fn device_endpoints_follow_the_origin_path_and_transport_rules() {
    let issuer = url("https://id.example.test/tenant");
    let advertise = |device: &str| {
        discovery(
            "https://id.example.test/tenant",
            &[DEVICE_GRANT_TYPE],
            Some(device),
        )
    };
    assert!(device_endpoint(&issuer, &advertise("https://id.example.test/tenant/device")).is_ok());
    for refused in [
        "https://evil.example.test/tenant/device",
        "https://id.example.test/other/device",
        "https://id.example.test/tenant-evil/device",
        "https://id.example.test/tenant/device?x=1",
        "https://id.example.test/tenant/device#frag",
        "https://user:pw@id.example.test/tenant/device",
        "http://id.example.test/tenant/device",
    ] {
        assert!(
            matches!(
                device_endpoint(&issuer, &advertise(refused)),
                Err(ClientError::UnsafeUrl { .. })
            ),
            "a device endpoint that breaks the rules was accepted"
        );
    }
}

#[test]
fn the_verification_uri_follows_the_issuer_rules_before_any_prompt() {
    let issuer = url("https://id.example.test/tenant");
    let now = Instant::now();
    assert!(
        Grant::from_answer(
            answer(&json!({"verification_uri": "https://id.example.test/tenant/device"})),
            &issuer,
            now
        )
        .is_ok()
    );
    for refused in [
        "https://evil.example.test/tenant/device",
        "https://id.example.test/device",
        "https://id.example.test/tenant/device?x=1",
        "https://u@id.example.test/tenant/device",
    ] {
        assert!(
            matches!(
                Grant::from_answer(answer(&json!({"verification_uri": refused})), &issuer, now),
                Err(ClientError::UnsafeUrl { .. })
            ),
            "a verification URI that breaks the rules was accepted"
        );
    }
}

#[test]
fn a_device_answer_must_have_bounded_lifetime_interval_and_codes() {
    let issuer = url("https://id.example.test");
    let now = Instant::now();
    let refused = [
        json!({"expires_in": 0}),
        json!({"expires_in": 601}),
        json!({"interval": 0}),
        json!({"interval": 601}),
        json!({"device_code": ""}),
        json!({"device_code": "has space"}),
        json!({"user_code": "BAD CODE"}),
    ];
    for bad in &refused {
        assert!(
            matches!(
                Grant::from_answer(answer(bad), &issuer, now),
                Err(ClientError::DeviceSignIn(DeviceFailure::Malformed))
            ),
            "an out-of-bounds device answer was accepted"
        );
    }
    let defaulted = Grant::from_answer(answer(&json!({"interval": null})), &issuer, now)
        .expect("a grant with the default interval");
    assert_eq!(defaulted.interval, 5);
    assert_eq!(defaulted.deadline, now + StdDuration::from_secs(600));
    let served = Grant::from_answer(answer(&json!({"interval": 10})), &issuer, now)
        .expect("a grant with the served interval");
    assert_eq!(served.interval, 10, "the served interval is not used");
}

#[test]
fn poll_answers_map_only_the_fixed_oauth_codes_and_never_echo_text() {
    assert!(matches!(
        decode_poll(400, br#"{"error":"authorization_pending"}"#),
        PollAnswer::Pending
    ));
    assert!(matches!(
        decode_poll(400, br#"{"error":"slow_down"}"#),
        PollAnswer::SlowDown
    ));
    assert!(matches!(
        decode_poll(400, br#"{"error":"access_denied"}"#),
        PollAnswer::Failed(DeviceFailure::AccessDenied)
    ));
    assert!(matches!(
        decode_poll(400, br#"{"error":"expired_token"}"#),
        PollAnswer::Failed(DeviceFailure::Expired)
    ));
    assert!(matches!(
        decode_poll(400, br#"{"error":"invalid_grant"}"#),
        PollAnswer::Failed(DeviceFailure::Rejected("invalid_grant"))
    ));
    assert!(matches!(
        decode_poll(429, b"{}"),
        PollAnswer::Failed(DeviceFailure::RateLimited)
    ));
    assert!(matches!(
        decode_poll(302, b""),
        PollAnswer::Failed(DeviceFailure::Unexpected)
    ));

    let secret = "SECRET-MARKER";
    let body = format!(r#"{{"error":"{secret}","error_description":"{secret}"}}"#);
    let PollAnswer::Failed(failure) = decode_poll(400, body.as_bytes()) else {
        panic!("an unknown code must stop the sign-in");
    };
    assert!(
        !failure.to_string().contains(secret),
        "server text reached a failure message"
    );
}

#[test]
fn a_device_token_must_be_a_bearer_token_with_a_bounded_lifetime() {
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a valid time");
    let refused = [
        json!({"access_token": ""}),
        json!({"access_token": "   "}),
        json!({"access_token": "at value"}),
        json!({"access_token": "at\u{7}value"}),
        json!({"token_type": "mac"}),
        json!({"expires_in": 0}),
        json!({"expires_in": 86_401}),
        json!({"scope": ""}),
        json!({"scope": "   "}),
    ];
    for bad in &refused {
        assert!(
            matches!(
                token_set_from_device(token(bad), "openid", now),
                Err(ClientError::DeviceSignIn(DeviceFailure::Malformed))
            ),
            "a malformed device token response was accepted"
        );
    }
    let set = token_set_from_device(token(&json!({"token_type": "bearer"})), "openid", now)
        .expect("a token set for a lowercase bearer type");
    assert_eq!(set.scope, "hatid:admin openid");
    assert_eq!(set.expires_at, now + time::Duration::seconds(600));
}

#[test]
fn a_device_token_without_a_scope_keeps_the_canonical_scope_sent() {
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a valid time");
    let set = token_set_from_device(token(&json!({"scope": null})), "hatid:admin openid", now)
        .expect("a token set");
    assert_eq!(set.scope, "hatid:admin openid");
}

// ---- Poll timeline on a virtual clock ---------------------------------------------------------

#[derive(Default)]
struct Timeline {
    elapsed: StdDuration,
    sleeps: Vec<u64>,
    requests: Vec<u64>,
}

/// A clock that moves only when the code sleeps, or when a scripted request stalls for a while.
struct Virtual {
    base: Instant,
    state: Mutex<Timeline>,
}

impl Virtual {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            state: Mutex::new(Timeline::default()),
        }
    }

    fn sleeps(&self) -> Vec<u64> {
        self.state.lock().expect("the clock lock").sleeps.clone()
    }

    fn requests(&self) -> Vec<u64> {
        self.state.lock().expect("the clock lock").requests.clone()
    }

    fn record_request(&self) {
        let mut state = self.state.lock().expect("the clock lock");
        let at = state.elapsed.as_secs();
        state.requests.push(at);
    }

    fn advance(&self, duration: StdDuration) {
        self.state.lock().expect("the clock lock").elapsed += duration;
    }
}

impl DeviceClock for Virtual {
    fn now(&self) -> Instant {
        self.base + self.state.lock().expect("the clock lock").elapsed
    }

    fn sleep(&self, duration: StdDuration) -> impl Future<Output = ()> + Send {
        {
            let mut state = self.state.lock().expect("the clock lock");
            state.elapsed += duration;
            state.sleeps.push(duration.as_secs());
        }
        std::future::ready(())
    }

    /// Ready only once the virtual time has reached `deadline`. Checked on every poll, so a request
    /// that advances the clock past the deadline while it is in flight makes this ready.
    fn reached(&self, deadline: Instant) -> impl Future<Output = ()> + Send {
        std::future::poll_fn(move |_context| {
            if self.now() >= deadline {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        })
    }
}

#[derive(Clone)]
enum Reply {
    Answer(PollAnswer),
    /// The request advances the virtual clock by this many seconds, then never answers.
    Stall(u64),
}

struct Scripted<'a> {
    clock: &'a Virtual,
    replies: Mutex<VecDeque<Reply>>,
}

impl Poller for Scripted<'_> {
    fn poll(&self) -> impl Future<Output = PollAnswer> + Send {
        self.clock.record_request();
        let next = self.replies.lock().expect("the script lock").pop_front();
        let clock = self.clock;
        async move {
            match next {
                Some(Reply::Answer(answer)) => answer,
                Some(Reply::Stall(seconds)) => {
                    clock.advance(StdDuration::from_secs(seconds));
                    std::future::pending::<PollAnswer>().await
                }
                None => panic!("the script has no reply left"),
            }
        }
    }
}

fn scripted(clock: &Virtual, replies: Vec<Reply>) -> Scripted<'_> {
    Scripted {
        clock,
        replies: Mutex::new(replies.into()),
    }
}

#[tokio::test]
async fn the_first_poll_waits_an_interval_and_slow_down_adds_five_cumulatively() {
    let clock = Virtual::new();
    let poller = scripted(
        &clock,
        vec![
            Reply::Answer(PollAnswer::Pending),
            Reply::Answer(PollAnswer::SlowDown),
            Reply::Answer(PollAnswer::Pending),
            Reply::Answer(PollAnswer::Token(token(&json!({})))),
        ],
    );
    let deadline = clock.now() + StdDuration::from_secs(600);
    let set = run_poll(&poller, &clock, deadline, 5, "hatid:admin openid")
        .await
        .expect("a token set once the person approves");
    assert_eq!(set.scope, "hatid:admin openid");
    assert_eq!(clock.requests(), [5, 10, 20, 30]);
    assert_eq!(clock.sleeps(), [5, 5, 10, 10]);
}

#[tokio::test]
async fn the_served_interval_sets_the_wait_and_slow_down_adds_to_it() {
    let clock = Virtual::new();
    let poller = scripted(
        &clock,
        vec![
            Reply::Answer(PollAnswer::Pending),
            Reply::Answer(PollAnswer::SlowDown),
            Reply::Answer(PollAnswer::Token(token(&json!({})))),
        ],
    );
    let deadline = clock.now() + StdDuration::from_secs(600);
    run_poll(&poller, &clock, deadline, 10, "openid")
        .await
        .expect("a token set once the person approves");
    assert_eq!(clock.requests(), [10, 20, 35]);
    assert_eq!(clock.sleeps(), [10, 10, 15]);
}

#[tokio::test]
async fn no_request_is_sent_at_or_after_the_deadline() {
    let clock = Virtual::new();
    let replies: Vec<Reply> = (0..10)
        .map(|_| Reply::Answer(PollAnswer::Pending))
        .collect();
    let poller = scripted(&clock, replies);
    let deadline = clock.now() + StdDuration::from_secs(20);
    let error = run_poll(&poller, &clock, deadline, 5, "openid")
        .await
        .expect_err("the sign-in must expire");
    assert!(matches!(
        error,
        ClientError::DeviceSignIn(DeviceFailure::Expired)
    ));
    assert_eq!(clock.requests(), [5, 10, 15]);
}

#[tokio::test]
async fn a_request_still_in_flight_at_the_deadline_is_abandoned() {
    // The request holds past the deadline (20 s). Only the clock's progress decides the outcome.
    let clock = Virtual::new();
    let poller = scripted(&clock, vec![Reply::Stall(20)]);
    let deadline = clock.now() + StdDuration::from_secs(20);
    let error = run_poll(&poller, &clock, deadline, 5, "openid")
        .await
        .expect_err("the stalled request must not outlive the deadline");
    assert!(matches!(
        error,
        ClientError::DeviceSignIn(DeviceFailure::Expired)
    ));
    assert_eq!(clock.requests(), [5]);
}

#[tokio::test]
async fn a_denial_or_a_refusal_stops_after_one_request() {
    for failure in [
        DeviceFailure::AccessDenied,
        DeviceFailure::Expired,
        DeviceFailure::Rejected("invalid_grant"),
        DeviceFailure::RateLimited,
    ] {
        let clock = Virtual::new();
        let poller = scripted(&clock, vec![Reply::Answer(PollAnswer::Failed(failure))]);
        let deadline = clock.now() + StdDuration::from_secs(600);
        let error = run_poll(&poller, &clock, deadline, 5, "openid")
            .await
            .expect_err("a refusal must stop the sign-in");
        assert!(
            matches!(error, ClientError::DeviceSignIn(found) if found == failure),
            "a refusal was reported as another failure"
        );
        assert_eq!(clock.requests().len(), 1);
    }
}

#[tokio::test]
async fn transport_timeouts_double_the_wait_and_the_fourth_in_a_row_stops() {
    // MAX_TIMEOUTS = 3 consecutive timeouts are tolerated; the fourth stops the sign-in.
    let clock = Virtual::new();
    let poller = scripted(&clock, vec![Reply::Answer(PollAnswer::NoAnswer); 4]);
    let deadline = clock.now() + StdDuration::from_secs(600);
    let error = run_poll(&poller, &clock, deadline, 5, "openid")
        .await
        .expect_err("a fourth timeout in a row must stop the sign-in");
    assert!(matches!(
        error,
        ClientError::DeviceSignIn(DeviceFailure::Unreachable)
    ));
    assert_eq!(clock.requests(), [5, 15, 35, 75]);
    assert_eq!(clock.sleeps(), [5, 10, 20, 40]);
}

// ---- Protocol over real loopback HTTP against a mock issuer -----------------------------------

#[derive(Clone)]
enum Served {
    Json(u16, Value),
    Redirect(String),
    Stall,
}

struct Recorded {
    path: String,
    content_type: String,
    body: String,
}

/// Routes keyed by the path after the issuer's prefix. Each route serves its replies in order.
type Routes = Arc<HashMap<&'static str, Arc<Mutex<VecDeque<Served>>>>>;
type Log = Arc<Mutex<Vec<Recorded>>>;

struct Mock {
    base: String,
    log: Log,
}

impl Mock {
    fn paths(&self) -> Vec<String> {
        self.log
            .lock()
            .expect("the log lock")
            .iter()
            .map(|request| request.path.clone())
            .collect()
    }

    fn bodies(&self, path: &str) -> Vec<String> {
        self.log
            .lock()
            .expect("the log lock")
            .iter()
            .filter(|request| request.path == path)
            .map(|request| request.body.clone())
            .collect()
    }

    fn content_types(&self, path: &str) -> Vec<String> {
        self.log
            .lock()
            .expect("the log lock")
            .iter()
            .filter(|request| request.path == path)
            .map(|request| request.content_type.clone())
            .collect()
    }
}

async fn mock_issuer(build: impl FnOnce(&str) -> Vec<(&'static str, Vec<Served>)>) -> Mock {
    mock_issuer_at("", build).await
}

/// Serves an issuer under `prefix` (for example `/tenant`) on a fresh loopback port. The route keys
/// name the path after the prefix. A request outside the prefix gets a 404.
async fn mock_issuer_at(
    prefix: &'static str,
    build: impl FnOnce(&str) -> Vec<(&'static str, Vec<Served>)>,
) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback listener");
    let port = listener
        .local_addr()
        .expect("the listener's address")
        .port();
    let base = format!("http://127.0.0.1:{port}{prefix}");
    let routes: Routes = Arc::new(
        build(&base)
            .into_iter()
            .map(|(suffix, replies)| (suffix, Arc::new(Mutex::new(replies.into()))))
            .collect(),
    );
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let served_log = Arc::clone(&log);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(serve(
                stream,
                prefix,
                Arc::clone(&routes),
                Arc::clone(&served_log),
            ));
        }
    });
    Mock { base, log }
}

async fn serve(mut stream: TcpStream, prefix: &'static str, routes: Routes, log: Log) {
    let Some(request) = read_request(&mut stream).await else {
        return;
    };
    let suffix = request.path.strip_prefix(prefix).map(str::to_owned);
    log.lock().expect("the log lock").push(request);
    let next = suffix.and_then(|suffix| {
        routes
            .get(suffix.as_str())
            .and_then(|queue| queue.lock().expect("the route lock").pop_front())
    });
    match next {
        Some(Served::Json(status, value)) => {
            respond(&mut stream, status, &value.to_string()).await;
        }
        Some(Served::Redirect(target)) => {
            let reply = format!(
                "HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(reply.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
        // Never answers: the client's own request timeout is what ends the request.
        Some(Served::Stall) => tokio::time::sleep(StdDuration::from_secs(3600)).await,
        None => respond(&mut stream, 404, "{}").await,
    }
}

/// The value of a header in a request or response head, matched case-insensitively.
fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

async fn read_request(stream: &mut TcpStream) -> Option<Recorded> {
    let mut data = Vec::new();
    let mut chunk = [0_u8; 1024];
    let head_end = loop {
        if let Some(position) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        data.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
    let path = head.lines().next()?.split(' ').nth(1)?.to_owned();
    let content_type = header(&head, "content-type").unwrap_or_default();
    let length = header(&head, "content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    while data.len() < head_end + length {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..read]);
    }
    let end = (head_end + length).min(data.len());
    let body = String::from_utf8_lossy(&data[head_end..end]).into_owned();
    Some(Recorded {
        path,
        content_type,
        body,
    })
}

async fn respond(stream: &mut TcpStream, status: u16, body: &str) {
    let reply = format!(
        "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn form(body: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect()
}

fn options(base: &str) -> LoginOptions {
    LoginOptions {
        issuer: url(base),
        client_id: "hatid-cli".to_owned(),
        scopes: vec!["openid".to_owned(), "hatid:admin".to_owned()],
    }
}

fn start_value(base: &str, interval: u64) -> Value {
    json!({
        "device_code": "dev-code-value",
        "user_code": "BCDF-GHJK",
        "verification_uri": format!("{base}/device"),
        "expires_in": 600,
        "interval": interval
    })
}

fn discovery_route(base: &str, grants: &[&str], device: bool) -> (&'static str, Vec<Served>) {
    let device_url = format!("{base}/device");
    let device_field = device.then_some(device_url.as_str());
    (
        "/.well-known/openid-configuration",
        vec![Served::Json(
            200,
            discovery_value(base, grants, device_field),
        )],
    )
}

fn token_success() -> Served {
    Served::Json(
        200,
        json!({
            "access_token": "at-value",
            "token_type": "Bearer",
            "expires_in": 600,
            "scope": "hatid:admin openid"
        }),
    )
}

#[tokio::test]
async fn a_device_sign_in_runs_over_loopback_http_under_an_issuer_path_prefix() {
    let mock = mock_issuer_at("/tenant", |base| {
        vec![
            discovery_route(base, &[DEVICE_GRANT_TYPE, "authorization_code"], true),
            ("/device", vec![Served::Json(200, start_value(base, 10))]),
            (
                "/token",
                vec![
                    Served::Json(400, json!({"error": "authorization_pending"})),
                    token_success(),
                ],
            ),
        ]
    })
    .await;
    let clock = Virtual::new();
    let prompts: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&prompts);
    let set = device_sign_in(
        &options(&mock.base),
        move |prompt: &DevicePrompt| {
            seen.lock().expect("the prompt lock").push((
                prompt.verification_uri().to_owned(),
                prompt.user_code().to_owned(),
            ));
            Ok(())
        },
        &clock,
        StdDuration::from_secs(5),
    )
    .await
    .expect("a token set once the person approves");

    assert!(
        set.scope == "hatid:admin openid",
        "the granted scope is wrong"
    );
    let prompted = prompts.lock().expect("the prompt lock").clone();
    assert!(
        prompted.len() == 1
            && prompted[0].0 == format!("{}/device", mock.base)
            && prompted[0].1 == "BCDF-GHJK",
        "the prompt must come exactly once, with the URI and user code only"
    );
    assert_eq!(
        clock.sleeps(),
        [10, 10],
        "the served interval is not honored"
    );
    assert_eq!(
        mock.paths(),
        [
            "/tenant/.well-known/openid-configuration",
            "/tenant/device",
            "/tenant/token",
            "/tenant/token"
        ]
    );
    assert!(
        mock.content_types("/tenant/device")
            .iter()
            .all(|value| value == FORM_TYPE),
        "the start request is not a form post"
    );
    assert!(
        mock.content_types("/tenant/token")
            .iter()
            .all(|value| value == FORM_TYPE),
        "the token request is not a form post"
    );
    let start = form(&mock.bodies("/tenant/device")[0]);
    assert!(
        start.get("client_id").map(String::as_str) == Some("hatid-cli"),
        "the start request has the wrong client"
    );
    assert!(
        start.get("scope").map(String::as_str) == Some("hatid:admin openid"),
        "the start request has the wrong scope"
    );
    for body in mock.bodies("/tenant/token") {
        let poll = form(&body);
        assert!(
            poll.get("grant_type").map(String::as_str) == Some(DEVICE_GRANT_TYPE),
            "the token request has the wrong grant type"
        );
        assert!(
            poll.get("device_code").map(String::as_str) == Some("dev-code-value"),
            "the token request does not carry the device code"
        );
        assert!(
            poll.get("client_id").map(String::as_str) == Some("hatid-cli"),
            "the token request has the wrong client"
        );
        assert!(poll.len() == 3, "the token request carries extra fields");
    }
}

#[tokio::test]
async fn the_public_entry_point_signs_in_under_a_path_prefix() {
    let mock = mock_issuer_at("/tenant", |base| {
        vec![
            discovery_route(base, &[DEVICE_GRANT_TYPE], true),
            // Served interval 1: the public call uses the real clock, so the first wait is one second.
            ("/device", vec![Served::Json(200, start_value(base, 1))]),
            ("/token", vec![token_success()]),
        ]
    })
    .await;
    let set = login_device(&options(&mock.base), |_: &DevicePrompt| Ok(()))
        .await
        .expect("a token set through the public entry point");
    assert!(
        set.scope == "hatid:admin openid",
        "the granted scope is wrong"
    );
    assert!(
        mock.paths().iter().any(|path| path == "/tenant/token"),
        "the poll did not reach the token route under the prefix"
    );
}

#[tokio::test]
async fn a_known_denial_is_reported_with_no_server_text() {
    let mock = mock_issuer_at("/tenant", |base| {
        vec![
            discovery_route(base, &[DEVICE_GRANT_TYPE], true),
            ("/device", vec![Served::Json(200, start_value(base, 1))]),
            (
                "/token",
                vec![Served::Json(
                    400,
                    json!({
                        "error": "access_denied",
                        "error_description": "SECRET-MARKER dev-code-value"
                    }),
                )],
            ),
        ]
    })
    .await;
    let error = login_device(&options(&mock.base), |_: &DevicePrompt| Ok(()))
        .await
        .expect_err("a denial must end the sign-in");
    assert!(matches!(
        error,
        ClientError::DeviceSignIn(DeviceFailure::AccessDenied)
    ));
    let shown = format!("{error} {error:?}");
    assert!(
        !shown.contains("SECRET-MARKER") && !shown.contains("dev-code-value"),
        "server text reached a failure message"
    );
}

#[tokio::test]
async fn hostile_discovery_parse_error_is_fixed() {
    let mock = mock_issuer(|_| {
        vec![(
            "/.well-known/openid-configuration",
            vec![Served::Json(
                200,
                json!({"scopes_supported": "HOSTILE-MARK"}),
            )],
        )]
    })
    .await;
    let error = device_sign_in(
        &options(&mock.base),
        |_: &DevicePrompt| Ok(()),
        &Virtual::new(),
        StdDuration::from_secs(5),
    )
    .await
    .expect_err("invalid discovery must fail");
    assert!(
        matches!(error, ClientError::DeviceSignIn(DeviceFailure::Malformed)),
        "discovery parse failure has fixed type"
    );
    assert!(
        !error.to_string().contains("HOSTILE-MARK"),
        "discovery text is not exposed"
    );
    assert_eq!(
        mock.paths().len(),
        1,
        "no device request follows invalid discovery"
    );
}

#[tokio::test]
async fn a_server_without_the_device_grant_is_refused_before_any_device_request() {
    let mock = mock_issuer(|base| {
        vec![
            discovery_route(base, &["authorization_code"], true),
            ("/device", vec![Served::Json(200, start_value(base, 5))]),
        ]
    })
    .await;
    let clock = Virtual::new();
    let error = device_sign_in(
        &options(&mock.base),
        |_: &DevicePrompt| Ok(()),
        &clock,
        StdDuration::from_secs(5),
    )
    .await
    .expect_err("a server that does not offer the grant must be refused");
    assert!(matches!(error, ClientError::Discovery(_)));
    assert!(
        !mock.paths().iter().any(|path| path == "/device"),
        "a device request was sent to a server without the grant"
    );
}

#[tokio::test]
async fn a_discovery_naming_another_issuer_is_refused_before_any_device_request() {
    let mock = mock_issuer(|base| {
        let mut foreign = discovery_value("http://127.0.0.1:1/other", &[DEVICE_GRANT_TYPE], None);
        foreign["device_authorization_endpoint"] = json!(format!("{base}/device"));
        vec![
            (
                "/.well-known/openid-configuration",
                vec![Served::Json(200, foreign)],
            ),
            ("/device", vec![Served::Json(200, start_value(base, 5))]),
        ]
    })
    .await;
    let clock = Virtual::new();
    let error = device_sign_in(
        &options(&mock.base),
        |_: &DevicePrompt| Ok(()),
        &clock,
        StdDuration::from_secs(5),
    )
    .await
    .expect_err("a document for another issuer must be refused");
    assert!(matches!(error, ClientError::Discovery(_)));
    assert!(
        !mock.paths().iter().any(|path| path == "/device"),
        "a device request followed a foreign discovery document"
    );
}

#[tokio::test]
async fn a_redirect_is_an_error_and_its_target_is_never_reached() {
    let target = mock_issuer(|_| vec![("/target", vec![token_success()])]).await;
    let target_url = format!("{}/target", target.base);
    let mock = mock_issuer(|base| {
        vec![
            discovery_route(base, &[DEVICE_GRANT_TYPE], true),
            ("/device", vec![Served::Redirect(target_url.clone())]),
        ]
    })
    .await;
    let clock = Virtual::new();
    let error = device_sign_in(
        &options(&mock.base),
        |_: &DevicePrompt| Ok(()),
        &clock,
        StdDuration::from_secs(5),
    )
    .await
    .expect_err("a redirect must not be followed");
    assert!(matches!(
        error,
        ClientError::DeviceSignIn(DeviceFailure::Unexpected)
    ));
    assert!(
        target.paths().is_empty(),
        "the redirect target received a request"
    );
}

#[tokio::test]
async fn a_verification_uri_outside_the_issuer_is_refused_before_the_prompt() {
    let mock = mock_issuer(|base| {
        let mut start = start_value(base, 5);
        start["verification_uri"] = json!("https://evil.example.test/device");
        vec![
            discovery_route(base, &[DEVICE_GRANT_TYPE], true),
            ("/device", vec![Served::Json(200, start)]),
            ("/token", vec![token_success()]),
        ]
    })
    .await;
    let clock = Virtual::new();
    let prompted = Arc::new(Mutex::new(false));
    let flag = Arc::clone(&prompted);
    let error = device_sign_in(
        &options(&mock.base),
        move |_: &DevicePrompt| {
            *flag.lock().expect("the flag lock") = true;
            Ok(())
        },
        &clock,
        StdDuration::from_secs(5),
    )
    .await
    .expect_err("a foreign verification URI must be refused");
    assert!(matches!(error, ClientError::UnsafeUrl { .. }));
    assert!(
        !*prompted.lock().expect("the flag lock"),
        "the prompt was shown for a refused URI"
    );
    assert!(
        mock.bodies("/token").is_empty(),
        "a poll followed a refused URI"
    );
}

#[tokio::test]
async fn a_failed_prompt_stops_the_sign_in_before_any_poll() {
    let mock = mock_issuer(|base| {
        vec![
            discovery_route(base, &[DEVICE_GRANT_TYPE], true),
            ("/device", vec![Served::Json(200, start_value(base, 5))]),
            ("/token", vec![token_success()]),
        ]
    })
    .await;
    let clock = Virtual::new();
    let error = device_sign_in(
        &options(&mock.base),
        |_: &DevicePrompt| Err(ClientError::InvalidScope("the prompt could not be shown")),
        &clock,
        StdDuration::from_secs(5),
    )
    .await
    .expect_err("a prompt failure must end the sign-in");
    assert!(matches!(error, ClientError::InvalidScope(_)));
    assert!(
        mock.bodies("/token").is_empty(),
        "a poll followed a failed prompt"
    );
}

#[tokio::test]
async fn a_refused_start_is_reported_with_no_server_text() {
    let mock = mock_issuer(|base| {
        vec![
            discovery_route(base, &[DEVICE_GRANT_TYPE], true),
            (
                "/device",
                vec![Served::Json(
                    400,
                    json!({
                        "error": "invalid_scope",
                        "error_description": "SECRET-MARKER dev-code-value"
                    }),
                )],
            ),
        ]
    })
    .await;
    let clock = Virtual::new();
    let error = device_sign_in(
        &options(&mock.base),
        |_: &DevicePrompt| Ok(()),
        &clock,
        StdDuration::from_secs(5),
    )
    .await
    .expect_err("a refused start must stop the sign-in");
    assert!(matches!(
        error,
        ClientError::DeviceSignIn(DeviceFailure::Rejected("invalid_scope"))
    ));
    let shown = format!("{error} {error:?}");
    assert!(
        !shown.contains("SECRET-MARKER") && !shown.contains("dev-code-value"),
        "server text reached a failure message"
    );
}

#[tokio::test]
async fn a_blank_access_token_from_the_server_is_refused() {
    let mock = mock_issuer(|base| {
        vec![
            discovery_route(base, &[DEVICE_GRANT_TYPE], true),
            ("/device", vec![Served::Json(200, start_value(base, 5))]),
            (
                "/token",
                vec![Served::Json(
                    200,
                    json!({"access_token": "   ", "token_type": "Bearer", "expires_in": 600}),
                )],
            ),
        ]
    })
    .await;
    let clock = Virtual::new();
    let error = device_sign_in(
        &options(&mock.base),
        |_: &DevicePrompt| Ok(()),
        &clock,
        StdDuration::from_secs(5),
    )
    .await
    .expect_err("a whitespace-only access token must not be accepted");
    assert!(matches!(
        error,
        ClientError::DeviceSignIn(DeviceFailure::Malformed)
    ));
}

#[tokio::test]
async fn a_blank_scope_from_the_server_is_refused() {
    let mock = mock_issuer(|base| {
        vec![
            discovery_route(base, &[DEVICE_GRANT_TYPE], true),
            ("/device", vec![Served::Json(200, start_value(base, 5))]),
            (
                "/token",
                vec![Served::Json(
                    200,
                    json!({"access_token": "at-value", "token_type": "Bearer", "expires_in": 600, "scope": "   "}),
                )],
            ),
        ]
    })
    .await;
    let clock = Virtual::new();
    let error = device_sign_in(
        &options(&mock.base),
        |_: &DevicePrompt| Ok(()),
        &clock,
        StdDuration::from_secs(5),
    )
    .await
    .expect_err("a present-but-blank scope must not be replaced by the requested one");
    assert!(matches!(
        error,
        ClientError::DeviceSignIn(DeviceFailure::Malformed)
    ));
}

#[tokio::test]
async fn a_start_that_never_answers_ends_by_the_request_timeout() {
    let mock = mock_issuer(|base| {
        vec![
            discovery_route(base, &[DEVICE_GRANT_TYPE], true),
            ("/device", vec![Served::Stall]),
            ("/token", vec![token_success()]),
        ]
    })
    .await;
    let clock = Virtual::new();
    let error = device_sign_in(
        &options(&mock.base),
        |_: &DevicePrompt| Ok(()),
        &clock,
        StdDuration::from_millis(100),
    )
    .await
    .expect_err("a start that never answers must end by its own timeout");
    assert!(matches!(
        error,
        ClientError::DeviceSignIn(DeviceFailure::Unreachable)
    ));
    assert!(
        mock.bodies("/token").is_empty(),
        "a poll followed a start that never answered"
    );
}

#[tokio::test]
async fn a_discovery_that_never_answers_ends_by_the_request_timeout() {
    let mock = mock_issuer(|base| {
        vec![
            ("/.well-known/openid-configuration", vec![Served::Stall]),
            ("/device", vec![Served::Json(200, start_value(base, 5))]),
        ]
    })
    .await;
    let clock = Virtual::new();
    let error = device_sign_in(
        &options(&mock.base),
        |_: &DevicePrompt| Ok(()),
        &clock,
        StdDuration::from_millis(100),
    )
    .await
    .expect_err("a discovery that never answers must end by its own timeout");
    assert!(matches!(
        error,
        ClientError::DeviceSignIn(DeviceFailure::Unreachable)
    ));
    assert!(
        !mock.paths().iter().any(|path| path == "/device"),
        "a device request followed a discovery that never answered"
    );
}

#[tokio::test]
async fn a_token_request_that_never_answers_stops_after_the_fourth_timeout() {
    let mock = mock_issuer(|base| {
        vec![
            discovery_route(base, &[DEVICE_GRANT_TYPE], true),
            ("/device", vec![Served::Json(200, start_value(base, 5))]),
            ("/token", vec![Served::Stall; 4]),
        ]
    })
    .await;
    let clock = Virtual::new();
    let error = device_sign_in(
        &options(&mock.base),
        |_: &DevicePrompt| Ok(()),
        &clock,
        StdDuration::from_millis(100),
    )
    .await
    .expect_err("a server that never answers must end the sign-in");
    assert!(matches!(
        error,
        ClientError::DeviceSignIn(DeviceFailure::Unreachable)
    ));
    assert_eq!(mock.bodies("/token").len(), 4);
}

#[tokio::test]
async fn a_plain_http_issuer_is_refused_before_any_request() {
    let clock = Virtual::new();
    let options = LoginOptions {
        issuer: url("http://id.example.test"),
        client_id: "hatid-cli".to_owned(),
        scopes: vec!["openid".to_owned()],
    };
    let error = device_sign_in(
        &options,
        |_: &DevicePrompt| Ok(()),
        &clock,
        StdDuration::from_secs(5),
    )
    .await
    .expect_err("a remote plain-http issuer must be refused");
    assert!(matches!(error, ClientError::UnsafeUrl { .. }));
}
