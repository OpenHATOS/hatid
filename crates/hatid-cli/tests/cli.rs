//! Checks for the `hatid` command-line client: exit codes, the stored sign-in, and the admin
//! commands against a live server on each backend. The token store is the file store here, which
//! needs owner-only Unix permissions, so the whole file is compiled on Unix only.
#![cfg(unix)]

use std::path::PathBuf;
use std::process::Output;
use std::time::Duration;

use assert_cmd::Command;
use hatid::client::{FileStore, LoginOptions, TokenSet, TokenStore, login_loopback};
use hatid::{ADMIN_SCOPE, CLI_CLIENT_ID};
use hatid_server::test_support::{Backend, TestServer, register_admin_with_passkey};
use reqwest::StatusCode;
use reqwest::header::LOCATION;
use serde_json::Value;
use time::{Duration as TimeDuration, OffsetDateTime};
use url::Url;

/// One test's home directory. The CLI finds its configuration and tokens through the environment,
/// so every file it touches lives here and nothing touches the real user's files.
struct Sandbox {
    home: tempfile::TempDir,
}

impl Sandbox {
    fn new() -> Self {
        Self {
            home: tempfile::tempdir().expect("create a temporary home"),
        }
    }

    /// The configuration directory the CLI resolves under this home on this platform.
    fn config_dir(&self) -> PathBuf {
        if cfg!(target_os = "macos") {
            self.home.path().join("Library").join("Application Support")
        } else {
            self.home.path().join("config")
        }
    }

    fn hatid_dir(&self) -> PathBuf {
        self.config_dir().join("hatid")
    }

    /// The token store the CLI uses under this home.
    fn token_store(&self) -> FileStore {
        FileStore::new(self.hatid_dir().join("tokens"))
    }

    /// Writes the configuration with one `default` profile that names `server`.
    fn write_config(&self, server: &str) {
        std::fs::create_dir_all(self.hatid_dir()).expect("create the configuration directory");
        std::fs::write(
            self.hatid_dir().join("config.toml"),
            format!("[profiles.default]\nserver = \"{server}\"\n"),
        )
        .expect("write the configuration");
    }

    /// A `hatid` command under this home, with the file token store and the given arguments.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::cargo_bin("hatid").expect("the hatid binary is built");
        command
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path().join("config"))
            .env("HATID_TOKEN_STORE", "file")
            .args(args);
        command
    }
}

/// Runs a command on a blocking thread, so the server in this process keeps serving meanwhile.
async fn run(mut command: Command) -> Output {
    tokio::task::spawn_blocking(move || command.output().expect("run the hatid binary"))
        .await
        .expect("the command thread finishes")
}

fn stdout_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "stdout is JSON ({err}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The text a command with no stored sign-in prints.
const NOT_SIGNED_IN: &str = "Not signed in. Run: hatid login --server <url>\n";

/// A sign-in the server did not issue, for the cases that never reach it.
fn synthetic_tokens(expires_at: OffsetDateTime) -> TokenSet {
    TokenSet {
        access_token: "access-token-for-test".to_owned(),
        refresh_token: Some("refresh-token-for-test".to_owned()),
        id_token: None,
        expires_at,
        scope: format!("openid {ADMIN_SCOPE}"),
    }
}

/// Checks that no command output contains a token from `tokens`.
fn assert_no_secrets(output: &Output, tokens: &TokenSet) {
    let text = format!("{}{}", stdout_text(output), stderr_text(output));
    let secrets = [
        Some(tokens.access_token.as_str()),
        tokens.refresh_token.as_deref(),
        tokens.id_token.as_deref(),
    ];
    for secret in secrets.into_iter().flatten() {
        assert!(!text.contains(secret), "a token was printed: {text}");
    }
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

async fn start(backend: Backend) -> Option<TestServer> {
    let server = TestServer::try_start(backend).await;
    if server.is_none() {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
    }
    server
}

/// Signs in as the command-line client through the loopback redirect. `browser` is signed in as
/// the administrator and plays the browser's half: it follows the authorization redirect to the
/// callback, and the sign-in completes with the tokens.
async fn cli_sign_in(server: &TestServer, browser: &reqwest::Client) -> TokenSet {
    let options = LoginOptions {
        issuer: server.base.clone(),
        client_id: CLI_CLIENT_ID.to_owned(),
        scopes: [
            "openid",
            "profile",
            "email",
            "groups",
            "offline_access",
            ADMIN_SCOPE,
        ]
        .map(str::to_owned)
        .into(),
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    let browser = browser.clone();
    let tokens = tokio::time::timeout(
        Duration::from_secs(60),
        login_loopback(&options, move |authorize| {
            let task = tokio::spawn(play_browser(browser, authorize.clone()));
            let _ = sender.send(task);
            Ok(())
        }),
    )
    .await
    .expect("the sign-in finishes within a minute")
    .expect("the loopback sign-in succeeds");

    let task = receiver.recv().expect("the browser was opened");
    let (status, body) = task
        .await
        .expect("the browser task finishes")
        .expect("the browser received the callback page");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("You can close this tab."), "{body}");
    tokens
}

/// The browser half of a loopback sign-in: sends the authorization request, follows the redirect
/// to the callback, and returns the callback page's status and body.
async fn play_browser(
    browser: reqwest::Client,
    authorize: Url,
) -> Result<(StatusCode, String), String> {
    let redirect = browser
        .get(authorize)
        .send()
        .await
        .map_err(|err| format!("the authorization request failed: {err}"))?;
    if redirect.status() != StatusCode::FOUND {
        return Err(format!(
            "the authorization request answered {}",
            redirect.status()
        ));
    }
    let location = redirect
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .ok_or("the redirect has no Location header")?;
    let callback = Url::parse(location).map_err(|err| err.to_string())?;
    let page = browser
        .get(callback)
        .send()
        .await
        .map_err(|err| format!("the callback request failed: {err}"))?;
    let status = page.status();
    let body = page.text().await.map_err(|err| err.to_string())?;
    Ok((status, body))
}

#[test]
fn not_logged_in_exits_2() {
    let sandbox = Sandbox::new();
    let cases: [&[&str]; 3] = [&["whoami"], &["user", "list"], &["user", "add", "carol"]];
    for args in cases {
        let output = sandbox.command(args).output().expect("run hatid");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(stderr_text(&output), NOT_SIGNED_IN, "{args:?}");
        assert!(
            output.stdout.is_empty(),
            "{args:?} prints nothing on stdout"
        );
    }
}

#[test]
fn tokens_without_a_server_are_not_signed_in() {
    let sandbox = Sandbox::new();
    sandbox
        .token_store()
        .save(
            "default",
            &synthetic_tokens(OffsetDateTime::now_utc() + TimeDuration::hours(1)),
        )
        .expect("store a sign-in");

    let output = sandbox.command(&["whoami"]).output().expect("run hatid");

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(stderr_text(&output), NOT_SIGNED_IN);
    assert_eq!(stdout_text(&output), "");
}

#[test]
fn malformed_configuration_exits_1() {
    let sandbox = Sandbox::new();
    std::fs::create_dir_all(sandbox.hatid_dir()).expect("create the configuration directory");
    std::fs::write(
        sandbox.hatid_dir().join("config.toml"),
        "[profiles.default\n",
    )
    .expect("write a broken configuration");

    let output = sandbox.command(&["whoami"]).output().expect("run hatid");

    assert_eq!(output.status.code(), Some(1));
    assert!(stderr_text(&output).starts_with("error: "), "{output:?}");
    assert_eq!(stdout_text(&output), "");
}

#[test]
fn logout_removes_the_tokens_and_is_idempotent() {
    let sandbox = Sandbox::new();
    sandbox.write_config("http://localhost:8080/");
    let store = sandbox.token_store();
    store
        .save(
            "default",
            &synthetic_tokens(OffsetDateTime::now_utc() + TimeDuration::hours(1)),
        )
        .expect("store a sign-in");

    let first = sandbox.command(&["logout"]).output().expect("run hatid");
    assert_eq!(first.status.code(), Some(0), "{}", stderr_text(&first));
    assert_eq!(stdout_text(&first), "Signed out.\n");
    assert!(store.load("default").expect("read the store").is_none());

    let second = sandbox.command(&["logout"]).output().expect("run hatid");
    assert_eq!(second.status.code(), Some(0), "logout with nothing stored");

    let whoami = sandbox.command(&["whoami"]).output().expect("run hatid");
    assert_eq!(whoami.status.code(), Some(2));
    assert_eq!(stderr_text(&whoami), NOT_SIGNED_IN);
}

#[test]
fn login_refuses_a_plain_http_server_before_opening_a_browser() {
    let sandbox = Sandbox::new();

    let output = sandbox
        .command(&["login", "--server", "http://id.example.test"])
        .output()
        .expect("run hatid");

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).starts_with("error: refused unsafe"),
        "{}",
        stderr_text(&output)
    );
    assert!(
        !sandbox.hatid_dir().join("config.toml").exists(),
        "a refused sign-in saves no configuration"
    );
}

#[test]
fn an_invalid_profile_name_exits_1_before_anything_is_read_or_opened() {
    let sandbox = Sandbox::new();

    let whoami = sandbox
        .command(&["--profile", "../escape", "whoami"])
        .output()
        .expect("run hatid");
    assert_eq!(whoami.status.code(), Some(1));
    assert!(
        stderr_text(&whoami).starts_with("error: invalid profile name"),
        "{}",
        stderr_text(&whoami)
    );

    let login = sandbox
        .command(&[
            "--profile",
            "../escape",
            "login",
            "--server",
            "http://localhost:1",
        ])
        .output()
        .expect("run hatid");
    assert_eq!(login.status.code(), Some(1));
    assert!(
        stderr_text(&login).starts_with("error: invalid profile name"),
        "{}",
        stderr_text(&login)
    );
    assert!(!sandbox.hatid_dir().join("config.toml").exists());
}

#[test]
fn login_rejects_a_malformed_server_url() {
    let sandbox = Sandbox::new();

    let output = sandbox
        .command(&["login", "--server", "not a url"])
        .output()
        .expect("run hatid");

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).starts_with("error: invalid server URL"),
        "{}",
        stderr_text(&output)
    );
}

async fn user_add_json_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = cli_sign_in(&server, &browser).await;
    let sandbox = Sandbox::new();
    sandbox.write_config(server.base.as_str());
    sandbox
        .token_store()
        .save("default", &tokens)
        .expect("store the sign-in");

    let added = run(sandbox.command(&["--json", "user", "add", "carol"])).await;
    assert_eq!(added.status.code(), Some(0), "{}", stderr_text(&added));
    let body = stdout_json(&added);
    assert_eq!(body["user"]["username"], "carol");
    assert_eq!(body["user"]["is_admin"], false);
    assert_no_secrets(&added, &tokens);

    let duplicate = run(sandbox.command(&["user", "add", "carol"])).await;
    assert_eq!(duplicate.status.code(), Some(1));
    assert!(
        stderr_text(&duplicate).starts_with("error: admin API error"),
        "{}",
        stderr_text(&duplicate)
    );

    let listed = run(sandbox.command(&["--json", "user", "list"])).await;
    assert_eq!(listed.status.code(), Some(0), "{}", stderr_text(&listed));
    let names: Vec<String> = stdout_json(&listed)
        .as_array()
        .expect("the user list is a JSON array")
        .iter()
        .filter_map(|user| user["username"].as_str().map(str::to_owned))
        .collect();
    assert!(names.contains(&"alice".to_owned()), "{names:?}");
    assert!(names.contains(&"carol".to_owned()), "{names:?}");

    let table = run(sandbox.command(&["user", "list"])).await;
    assert_eq!(table.status.code(), Some(0), "{}", stderr_text(&table));
    let text = stdout_text(&table);
    assert!(text.contains("alice") && text.contains("carol"), "{text}");

    let who = run(sandbox.command(&["--json", "whoami"])).await;
    assert_eq!(who.status.code(), Some(0), "{}", stderr_text(&who));
    assert_eq!(stdout_json(&who)["user"]["username"], "alice");
    assert_no_secrets(&who, &tokens);
}

#[tokio::test]
async fn user_add_json() {
    user_add_json_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn user_add_json_postgres() {
    user_add_json_on(Backend::Postgres).await;
}

async fn refresh_renews_an_expired_sign_in_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = cli_sign_in(&server, &browser).await;
    let sandbox = Sandbox::new();
    sandbox.write_config(server.base.as_str());
    let store = sandbox.token_store();
    let expired = TokenSet {
        expires_at: OffsetDateTime::now_utc() - TimeDuration::minutes(5),
        ..tokens.clone()
    };
    store
        .save("default", &expired)
        .expect("store an expired sign-in");

    let output = run(sandbox.command(&["--json", "whoami"])).await;

    assert_eq!(output.status.code(), Some(0), "{}", stderr_text(&output));
    assert_eq!(stdout_json(&output)["user"]["username"], "alice");
    assert_no_secrets(&output, &tokens);
    let renewed = store
        .load("default")
        .expect("read the store")
        .expect("the renewed sign-in is stored");
    assert!(!renewed.needs_refresh(), "the stored sign-in is fresh");
    assert_ne!(renewed.access_token, tokens.access_token);
    assert_ne!(renewed.refresh_token, tokens.refresh_token);
}

#[tokio::test]
async fn refresh_renews_an_expired_sign_in() {
    refresh_renews_an_expired_sign_in_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn refresh_renews_an_expired_sign_in_postgres() {
    refresh_renews_an_expired_sign_in_on(Backend::Postgres).await;
}
