//! Logging: the first-run setup credential is printed once, in the banner on stdout, and never in a
//! structured log event. `HATID_LOG_LEVEL` and `HATID_LOG_FORMAT` are validated, and the level
//! never turns on SQL statement logging. Each server case runs the real binary; the trace case
//! runs on SQLite and PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use hatid_server::test_support::*;
use reqwest::StatusCode;
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_hatid-server");
const DEADLINE: Duration = Duration::from_secs(30);

/// A running `serve` process whose output goes to files. Dropping it stops the process.
struct Serving {
    child: Child,
    stdout: PathBuf,
    stderr: PathBuf,
    port: u16,
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Serving {
    fn stdout(&self) -> String {
        fs::read_to_string(&self.stdout).unwrap_or_default()
    }

    fn stderr(&self) -> String {
        fs::read_to_string(&self.stderr).unwrap_or_default()
    }

    /// The setup token from the banner's link, once the banner has been printed.
    async fn banner_token(&self) -> String {
        // Snapshots taken mid-banner are retried; the token is read only from a complete line.
        wait_for(|| setup_token(&self.stdout())).await
    }
}

/// The setup token from a banner snapshot, or `None` until the complete link line is present. The
/// banner prints its heading and its link with separate writes, so a snapshot can hold the heading
/// alone, or a link that is still being written; only a finished line (ending in a newline) counts.
fn setup_token(text: &str) -> Option<String> {
    let start = text.find("token=")? + "token=".len();
    let rest = &text[start..];
    if !rest.contains('\n') {
        return None;
    }
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    (!token.is_empty()).then_some(token)
}

#[test]
fn setup_token_waits_for_the_complete_link_line() {
    // The heading alone, a partly written link and an empty token are all incomplete.
    assert_eq!(setup_token("First-run setup: open this link\n"), None);
    assert_eq!(
        setup_token("First-run setup\nhttps://h/setup?token=abc"),
        None
    );
    assert_eq!(
        setup_token("First-run setup\nhttps://h/setup?token=\n"),
        None
    );
    assert_eq!(
        setup_token("First-run setup\nhttps://h/setup?token=abc-_9\nexpires\n").as_deref(),
        Some("abc-_9")
    );
}

/// Polls `check` until it returns `Some`, up to the deadline, and returns the value.
async fn wait_for<T>(mut check: impl FnMut() -> Option<T>) -> T {
    let started = Instant::now();
    loop {
        if let Some(value) = check() {
            return value;
        }
        assert!(
            started.elapsed() < DEADLINE,
            "the server did not reach the awaited state"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("reserve a port")
        .local_addr()
        .expect("reserved address")
        .port()
}

/// Starts `hatid-server serve` on `database_url` with exactly `extra_env` besides the fixed set.
fn serve(dir: &Path, database_url: &str, extra_env: &[(&str, &str)]) -> Serving {
    let port = free_port();
    let stdout = dir.join("stdout.txt");
    let stderr = dir.join("stderr.txt");
    let mut cmd = Command::new(BIN);
    cmd.arg("serve")
        .env_clear()
        .envs(child_base_env())
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HATID_DATA_DIR", dir)
        .env("HATID_DATABASE_URL", database_url)
        .env("HATID_LISTEN", format!("127.0.0.1:{port}"))
        .env("HATID_ISSUER", format!("http://localhost:{port}"))
        .stdin(Stdio::null())
        .stdout(fs::File::create(&stdout).expect("stdout file"))
        .stderr(fs::File::create(&stderr).expect("stderr file"));
    for (name, value) in extra_env {
        cmd.env(name, value);
    }
    let child = cmd.spawn().expect("start hatid-server");
    Serving {
        child,
        stdout,
        stderr,
        port,
    }
}

/// The database URL for a fresh SQLite file or PostgreSQL schema under `dir`.
async fn database_for(backend: Backend, dir: &Path) -> (String, Option<TestDatabase>) {
    match test_database(backend, dir).await {
        Some(database) => (database.url.clone(), Some(database)),
        None => panic!("no PostgreSQL for {backend:?}: set HATID_TEST_POSTGRES_URL"),
    }
}

/// Every stderr line must be a JSON object. Returns the parsed events.
fn json_events(stderr: &str) -> Vec<Value> {
    stderr
        .lines()
        .map(|line| {
            serde_json::from_str::<Value>(line)
                .unwrap_or_else(|_| panic!("a stderr line is not a JSON object"))
        })
        .collect()
}

#[tokio::test]
async fn setup_credential_is_printed_once_and_never_logged() {
    let dir = tempfile::tempdir().expect("data directory");
    let (url, _db) = database_for(Backend::Sqlite, dir.path()).await;
    // No format is set. Stderr is a file, which is not a terminal, so the default is JSON.
    let serving = serve(dir.path(), &url, &[]);
    let token = serving.banner_token().await;

    // The warning is written before the banner, so it is complete once the banner is visible.
    let events = json_events(&serving.stderr());
    let warning = events
        .iter()
        .find(|event| {
            event["fields"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("no administrator"))
        })
        .expect("the warning that no administrator exists is still logged");
    assert_eq!(warning["level"], "WARN");
    assert!(
        warning["fields"].get("setup_link").is_none(),
        "the setup link must not be a log field"
    );
    assert!(
        !serving.stderr().contains(&token),
        "the setup token must never reach the log"
    );
    assert!(
        serving.stdout().contains(&token),
        "the banner still shows the link"
    );
}

#[tokio::test]
async fn trace_level_never_logs_sql_or_the_setup_token() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let dir = tempfile::tempdir().expect("data directory");
        if test_database_present(backend).is_none() {
            eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
            continue;
        }
        let (url, _db) = database_for(backend, dir.path()).await;
        let serving = serve(
            dir.path(),
            &url,
            &[("HATID_LOG_LEVEL", "trace"), ("HATID_LOG_FORMAT", "text")],
        );
        let token = serving.banner_token().await;

        // Drive the database and the HTTP stack at trace level: the readiness query runs once
        // the listener is up.
        let client = plain_client();
        let readyz = format!("http://localhost:{}/readyz", serving.port);
        let ready = wait_for_async(|| {
            let client = client.clone();
            let readyz = readyz.clone();
            async move {
                client
                    .get(&readyz)
                    .send()
                    .await
                    .ok()
                    .filter(|response| response.status() == StatusCode::OK)
            }
        })
        .await;
        assert_eq!(ready.status(), StatusCode::OK);

        let marker = uuid::Uuid::new_v4().to_string();
        let protected = format!("http://localhost:{}/api/v1/whoami", serving.port);
        let refusal = client
            .get(protected)
            .bearer_auth(&marker)
            .send()
            .await
            .expect("request a protected endpoint with an invalid credential");
        assert_eq!(refusal.status(), StatusCode::UNAUTHORIZED);
        assert!(
            !serving.stdout().contains(&marker) && !serving.stderr().contains(&marker),
            "the presented authorization credential must never reach process output"
        );

        let stderr = serving.stderr();
        assert!(
            stderr.contains("serving HTTP"),
            "info events are logged at trace"
        );
        assert!(
            !stderr.contains("SELECT"),
            "trace must not log SQL statements"
        );
        assert!(
            !stderr.contains(&token),
            "{backend:?}: the setup token was logged"
        );
    }
}

/// Whether a JSON log value holds `needle` as a whole string, number or object key. A digit run inside a longer
/// string does not count, so a six-digit code is matched only as a complete value.
fn event_holds_whole(value: &Value, needle: &str) -> bool {
    match value {
        Value::String(text) => text == needle,
        Value::Number(number) => number.to_string() == needle,
        Value::Array(items) => items.iter().any(|item| event_holds_whole(item, needle)),
        Value::Object(fields) => fields
            .iter()
            .any(|(key, item)| key == needle || event_holds_whole(item, needle)),
        Value::Null | Value::Bool(_) => false,
    }
}

/// Whether `text` holds `needle` with no digit on either side, so a six-digit code does not match inside a longer
/// number such as a timestamp or a byte count.
fn holds_digits_whole(text: &str, needle: &str) -> bool {
    text.match_indices(needle).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + needle.len()..].chars().next();
        !before.is_some_and(|c| c.is_ascii_digit()) && !after.is_some_and(|c| c.is_ascii_digit())
    })
}

/// Markers for the trace case: a username, a password and a six-digit code, each unlike anything the server writes.
struct Markers {
    user: String,
    password: String,
    code: String,
}

impl Markers {
    fn new() -> Self {
        let id = uuid::Uuid::new_v4();
        let bytes = id.as_bytes();
        Self {
            user: format!("user-{}", id.simple()),
            password: format!("password-{}", id.simple()),
            code: format!(
                "{:06}",
                u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) % 1_000_000
            ),
        }
    }
}

/// Waits until the server answers its readiness probe, and returns the answer.
async fn wait_ready(port: u16) {
    let client = plain_client();
    let readyz = format!("http://localhost:{port}/readyz");
    let ready = wait_for_async(|| {
        let client = client.clone();
        let readyz = readyz.clone();
        async move {
            client
                .get(&readyz)
                .send()
                .await
                .ok()
                .filter(|response| response.status() == StatusCode::OK)
        }
    })
    .await;
    assert_eq!(ready.status(), StatusCode::OK);
}

/// Sends a well-formed sign-in and three malformed bodies, all carrying the markers. Each is answered with its
/// fixed status.
async fn send_marked_requests(port: u16, markers: &Markers) {
    let client = plain_client();
    let origin = format!("http://localhost:{port}");
    let (user, password, code) = (&markers.user, &markers.password, &markers.code);
    // A well-formed sign-in for a user that does not exist, refused with the fixed answer.
    let valid = json!({
        "username": user,
        "password": password,
        "code": code,
        "return_to": "/",
    })
    .to_string();
    // Malformed: a wrong-typed field, truncated JSON, and a setup body with a wrong-typed password.
    let wrong_type = json!({ "username": [user], "password": password, "code": code }).to_string();
    let truncated =
        format!("{{\"username\": \"{user}\", \"password\": \"{password}\", \"code\": \"{code}");
    let setup = json!({
        "token": "marker-token-not-real",
        "ceremony_id": uuid::Uuid::new_v4(),
        "password": [password],
        "code": code,
    })
    .to_string();
    let sent = [
        ("/signin/password", valid, StatusCode::UNAUTHORIZED),
        ("/signin/password", wrong_type, StatusCode::BAD_REQUEST),
        ("/signin/password", truncated, StatusCode::BAD_REQUEST),
        ("/enroll/password/finish", setup, StatusCode::BAD_REQUEST),
    ];
    for (path, body, expected) in sent {
        let response = client
            .post(format!("{origin}{path}"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(reqwest::header::ORIGIN, &origin)
            .body(body)
            .send()
            .await
            .expect("send the request");
        assert_eq!(
            response.status(),
            expected,
            "a request is answered with its fixed status"
        );
    }
}

/// Asserts that no marker is in the process output, that every stderr line is a JSON event, and that the setup
/// token is not logged. The matchers are checked first, so a pass cannot come from a matcher that never matches.
fn assert_no_marker_logged(backend: Backend, serving: &Serving, token: &str, markers: &Markers) {
    let code = markers.code.as_str();
    assert!(
        event_holds_whole(&json!({ "fields": { "code": code } }), code),
        "a whole code in a field is matched"
    );
    assert!(
        holds_digits_whole(&format!("a {code} b"), code)
            && !holds_digits_whole(&format!("1{code}2"), code),
        "a code is matched only as a whole digit run"
    );
    let stdout = serving.stdout();
    let stderr = serving.stderr();
    let events = json_events(&stderr);
    // The server logs no TRACE-level events of its own, so the run is shown to be at trace by its INFO events
    // (the existing trace case checks the same line). The statuses in `send_marked_requests` show the requests
    // were handled.
    assert!(
        stderr.contains("serving HTTP"),
        "{backend:?}: the trace setting is in effect, so info events are logged"
    );
    for (what, marker) in [("username", &markers.user), ("password", &markers.password)] {
        assert!(
            !stdout.contains(marker) && !stderr.contains(marker),
            "{backend:?}: the {what} marker reached process output"
        );
    }
    assert!(
        !events.iter().any(|event| event_holds_whole(event, code)),
        "{backend:?}: a code is logged as a whole field"
    );
    assert!(
        !holds_digits_whole(&stdout, code) && !holds_digits_whole(&stderr, code),
        "{backend:?}: the code marker reached process output"
    );
    assert!(
        !stderr.contains(token),
        "{backend:?}: the setup token was logged"
    );
}

#[tokio::test]
async fn trace_logs_hold_no_password_or_code() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        if test_database_present(backend).is_none() {
            eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
            continue;
        }
        let dir = tempfile::tempdir().expect("data directory");
        let (url, _db) = database_for(backend, dir.path()).await;
        // JSON, so every trace line is a structured event whose values can be matched whole.
        let serving = serve(
            dir.path(),
            &url,
            &[("HATID_LOG_LEVEL", "trace"), ("HATID_LOG_FORMAT", "json")],
        );
        let token = serving.banner_token().await;
        wait_ready(serving.port).await;
        let markers = Markers::new();
        send_marked_requests(serving.port, &markers).await;
        assert_no_marker_logged(backend, &serving, &token, &markers);
    }
}

/// Returns `Some` when the backend can be used here.
fn test_database_present(backend: Backend) -> Option<()> {
    match backend {
        Backend::Sqlite => Some(()),
        Backend::Postgres => std::env::var("HATID_TEST_POSTGRES_URL").ok().map(|_| ()),
    }
}

/// Polls an async check until it returns `Some`, up to the deadline.
async fn wait_for_async<T, F, Fut>(mut check: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let started = Instant::now();
    loop {
        if let Some(value) = check().await {
            return value;
        }
        assert!(started.elapsed() < DEADLINE, "the server did not answer");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn error_level_hides_info_and_warning_events() {
    let dir = tempfile::tempdir().expect("data directory");
    let (url, _db) = database_for(Backend::Sqlite, dir.path()).await;
    let serving = serve(
        dir.path(),
        &url,
        &[("HATID_LOG_LEVEL", "error"), ("HATID_LOG_FORMAT", "json")],
    );
    // The banner is printed on stdout, which the level does not filter.
    let _token = serving.banner_token().await;
    let events = json_events(&serving.stderr());
    assert!(
        events.iter().all(|event| event["level"] == "ERROR"),
        "only errors are logged at level error"
    );
}

/// Runs `hatid-server` with `args` and `env` until it exits. A process still running at the
/// deadline is killed and the test fails, so a server that ignores a bad setting cannot hang the
/// suite. Output goes to files, so the wait never blocks on a full pipe.
fn run_to_exit(
    dir: &Path,
    args: &[&str],
    env: &[(&str, &str)],
) -> (std::process::ExitStatus, String) {
    let stdout = dir.join("exit-stdout.txt");
    let stderr = dir.join("exit-stderr.txt");
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env_clear()
        .envs(child_base_env())
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HATID_DATA_DIR", dir)
        .env("HATID_DATABASE_URL", "sqlite::memory:")
        .env("HATID_LISTEN", "127.0.0.1:0")
        .stdin(Stdio::null())
        .stdout(fs::File::create(&stdout).expect("stdout file"))
        .stderr(fs::File::create(&stderr).expect("stderr file"));
    for (name, value) in env {
        cmd.env(name, value);
    }
    let mut child = cmd.spawn().expect("start hatid-server");
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("poll the child") {
            let text = format!(
                "{}{}",
                fs::read_to_string(&stdout).unwrap_or_default(),
                fs::read_to_string(&stderr).unwrap_or_default()
            );
            return (status, text);
        }
        if started.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "hatid-server did not exit within {DEADLINE:?}. If this is the wrong-password test, \
                 the PostgreSQL fixture accepted the altered password (trust authentication); that \
                 test needs password authentication over TCP"
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn invalid_log_settings_are_refused_without_echo() {
    let dir = tempfile::tempdir().expect("data directory");
    for (name, value) in [
        ("HATID_LOG_LEVEL", "loud-marker"),
        ("HATID_LOG_FORMAT", "xml-marker"),
    ] {
        let (status, text) = run_to_exit(dir.path(), &["serve"], &[(name, value)]);
        assert!(!status.success(), "{name}={value} must be refused");
        assert!(text.contains(name), "the error names the setting");
        assert!(!text.contains(value), "the error echoed the value");
    }
}

/// Prerequisite: the PostgreSQL fixture must require a password over TCP (as the justfile and CI
/// fixtures do). Under `trust` authentication any password is accepted, the server keeps running,
/// and the run times out; the panic in `run_to_exit` says so.
#[tokio::test]
async fn postgres_authentication_failure_does_not_echo_the_password() {
    if test_database_present(Backend::Postgres).is_none() {
        eprintln!("skipping PostgreSQL: HATID_TEST_POSTGRES_URL is not set");
        return;
    }
    let dir = tempfile::tempdir().expect("data directory");
    let (database, _db) = database_for(Backend::Postgres, dir.path()).await;
    let mut rejected = url::Url::parse(&database).expect("parse the fixture URL");
    let marker = uuid::Uuid::new_v4().to_string();
    rejected
        .set_password(Some(&marker))
        .expect("set a wrong password");
    let (status, output) = run_to_exit(
        dir.path(),
        &["serve"],
        &[
            ("HATID_DATABASE_URL", rejected.as_str()),
            ("HATID_LOG_LEVEL", "trace"),
        ],
    );
    assert!(!status.success(), "a wrong database password is refused");
    assert!(
        !output.contains(&marker),
        "the rejected database password must never reach process output"
    );
}
