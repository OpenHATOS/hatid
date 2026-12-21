//! `hatid login --device` against a loopback mock issuer. These are mock tests: no database, no
//! browser and no real server. The mock replies from a script and records each form it is sent.
//! Assertions use fixed messages, so a failure never prints a code, a token or a server body.
//! The whole file is compiled on Unix only, as the file token store is.
#![cfg(unix)]

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, Mutex};
use std::thread;

use assert_cmd::Command;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::ADMIN_SCOPE;
use hatid::client::{FileStore, TokenSet, TokenStore};
use serde_json::{Value, json};
use time::{Duration as TimeDuration, OffsetDateTime};

const DEVICE_CODE: &str = "devcode-S3CR3T-value";
const USER_CODE: &str = "BCDF-GHJK";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// A hostile description: an escape sequence and a marker that must never reach the output.
const HOSTILE: &str = "\u{1b}[2J HOSTILE-MARK";

/// The scopes the command-line client asks for: the same six as the loopback sign-in.
fn expected_scopes() -> BTreeSet<String> {
    [
        "openid",
        "profile",
        "email",
        "groups",
        "offline_access",
        ADMIN_SCOPE,
    ]
    .iter()
    .map(|scope| (*scope).to_owned())
    .collect()
}

fn jwt(iss: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
    let claims = URL_SAFE_NO_PAD.encode(json!({ "iss": iss }).to_string());
    format!("{header}.{claims}.sig")
}

fn token_answer(access_token: &str) -> (u16, Value) {
    (
        200,
        json!({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 600,
            "refresh_token": "issued-refresh",
        }),
    )
}

fn error_answer(code: &str, description: Option<&str>) -> (u16, Value) {
    let mut body = json!({ "error": code });
    if let Some(text) = description {
        body["error_description"] = json!(text);
    }
    (400, body)
}

/// A loopback issuer on its own thread. `script` answers the token requests in order; the last
/// answer repeats. Every POST is recorded as its path and decoded form.
struct Issuer {
    base: String,
    script: Mutex<VecDeque<(u16, Value)>>,
    posts: Mutex<Vec<(String, HashMap<String, String>)>>,
    bad_discovery: bool,
}

impl Issuer {
    /// Starts the issuer. `script` gets the issuer's base URL, so tokens can name it as their `iss`.
    fn start(script: impl FnOnce(&str) -> Vec<(u16, Value)>) -> Arc<Self> {
        Self::start_inner(script, false)
    }

    fn start_inner(
        script: impl FnOnce(&str) -> Vec<(u16, Value)>,
        bad_discovery: bool,
    ) -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let port = listener.local_addr().expect("a local address").port();
        let base = format!("http://127.0.0.1:{port}");
        let answers = script(&base);
        let issuer = Arc::new(Self {
            base,
            script: Mutex::new(answers.into()),
            posts: Mutex::new(Vec::new()),
            bad_discovery,
        });
        let served = Arc::clone(&issuer);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                served.serve(stream);
            }
        });
        issuer
    }

    fn serve(&self, mut stream: TcpStream) {
        let Some((request_line, form)) = read_request(&mut stream) else {
            return;
        };
        let (status, body) = self.route(&request_line, form);
        let reply = format!(
            "HTTP/1.1 {status} Reply\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(reply.as_bytes());
    }

    fn route(&self, request_line: &str, form: HashMap<String, String>) -> (u16, String) {
        let base = self.base.as_str();
        if request_line.starts_with("GET /.well-known/openid-configuration ") {
            return (
                200,
                if self.bad_discovery {
                    json!({"scopes_supported": HOSTILE}).to_string()
                } else {
                    discovery(base).to_string()
                },
            );
        }
        if request_line.starts_with("POST /device_authorization ") {
            self.record("/device_authorization", form);
            let body = json!({
                "device_code": DEVICE_CODE,
                "user_code": USER_CODE,
                "verification_uri": format!("{base}/device"),
                "expires_in": 600,
                "interval": 1,
            });
            return (200, body.to_string());
        }
        if request_line.starts_with("POST /token ") {
            self.record("/token", form);
            let mut script = self.script.lock().expect("the script lock");
            let (status, body) = if script.len() > 1 {
                script.pop_front().expect("a scripted answer")
            } else {
                script.front().expect("a scripted answer").clone()
            };
            return (status, body.to_string());
        }
        (404, "{}".to_owned())
    }

    fn record(&self, path: &str, form: HashMap<String, String>) {
        self.posts
            .lock()
            .expect("the request log lock")
            .push((path.to_owned(), form));
    }

    fn token_posts(&self) -> usize {
        self.posts
            .lock()
            .expect("the request log lock")
            .iter()
            .filter(|(path, _)| path == "/token")
            .count()
    }
}

fn discovery(base: &str) -> Value {
    json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "userinfo_endpoint": format!("{base}/userinfo"),
        "jwks_uri": format!("{base}/jwks"),
        "device_authorization_endpoint": format!("{base}/device_authorization"),
        "scopes_supported": ["openid"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", DEVICE_GRANT],
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "subject_types_supported": ["public"],
    })
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Reads one request: its request line and its form body, decoded. None when the peer hangs up.
fn read_request(stream: &mut TcpStream) -> Option<(String, HashMap<String, String>)> {
    let mut data = Vec::new();
    let mut chunk = [0_u8; 1024];
    let head_end = loop {
        if let Some(at) = find(&data, b"\r\n\r\n") {
            break at;
        }
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        data.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let body_start = head_end + 4;
    while data.len() < body_start + length {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 {
            return None;
        }
        data.extend_from_slice(&chunk[..read]);
    }
    let request_line = head.lines().next()?.to_owned();
    let form = url::form_urlencoded::parse(&data[body_start..body_start + length])
        .into_owned()
        .collect();
    Some((request_line, form))
}

/// One test's home directory. The CLI finds its configuration and tokens through the environment,
/// so every file it touches lives here.
struct Sandbox {
    home: tempfile::TempDir,
}

impl Sandbox {
    fn new() -> Self {
        Self {
            home: tempfile::tempdir().expect("create a temporary home"),
        }
    }

    fn hatid_dir(&self) -> PathBuf {
        let config = if cfg!(target_os = "macos") {
            self.home.path().join("Library").join("Application Support")
        } else {
            self.home.path().join("config")
        };
        config.join("hatid")
    }

    fn config_file(&self) -> PathBuf {
        self.hatid_dir().join("config.toml")
    }

    fn store(&self) -> FileStore {
        FileStore::new(self.hatid_dir().join("tokens"))
    }

    /// Writes a configuration with one file-store profile per `(name, server)` pair.
    fn write_config(&self, profiles: &[(&str, &str)]) {
        use std::os::unix::fs::PermissionsExt;
        let dir = self.hatid_dir();
        std::fs::create_dir_all(&dir).expect("create the configuration directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod the configuration directory");
        let mut text = String::new();
        for (name, server) in profiles {
            write!(
                text,
                "[profiles.{name}]\nserver = \"{server}\"\nstore = \"file\"\n"
            )
            .expect("write to a string");
        }
        std::fs::write(self.config_file(), text).expect("write the configuration");
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::cargo_bin("hatid").expect("the hatid binary is built");
        command
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path().join("config"))
            .env("HATID_TOKEN_STORE", "file")
            .args(args);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("run hatid")
    }
}

fn prior(access: &str) -> TokenSet {
    TokenSet {
        access_token: access.to_owned(),
        refresh_token: Some(format!("{access}-refresh")),
        id_token: None,
        expires_at: OffsetDateTime::now_utc() + TimeDuration::hours(1),
        scope: "openid".to_owned(),
    }
}

/// The sign-in in force for `profile`, read the way the CLI names it: through the profile's slot
/// when it has one, else under the bare profile name. None when the profile has no sign-in.
fn stored(sandbox: &Sandbox, profile: &str) -> Option<TokenSet> {
    let text = std::fs::read_to_string(sandbox.config_file()).ok()?;
    let Ok(config) = toml::from_str::<toml::Table>(&text) else {
        panic!("the configuration parses")
    };
    let entry = config
        .get("profiles")?
        .as_table()?
        .get(profile)?
        .as_table()?;
    let key = match entry.get("slot").and_then(toml::Value::as_str) {
        Some(slot) => format!("{profile}@{slot}"),
        None => profile.to_owned(),
    };
    sandbox.store().load(&key).expect("read the token store")
}

/// The access token of the sign-in in force for `profile`, or None.
fn stored_access(sandbox: &Sandbox, profile: &str) -> Option<String> {
    stored(sandbox, profile).map(|tokens| tokens.access_token)
}

/// Every file under `dir`, with its bytes as lossy text. Used to look for a code that must not be
/// saved anywhere.
fn all_file_text(dir: &Path) -> String {
    let mut text = String::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(path) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let child = entry.path();
            if child.is_dir() {
                pending.push(child);
            } else if let Ok(bytes) = std::fs::read(&child) {
                text.push_str(&String::from_utf8_lossy(&bytes));
            }
        }
    }
    text
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The arguments of a device login as the tests run it: the work profile, the mock server.
fn device_login(issuer: &Issuer, json: bool) -> Vec<&str> {
    let mut args = vec!["--profile", "work"];
    if json {
        args.insert(0, "--json");
    }
    args.extend(["login", "--device", "--server", issuer.base.as_str()]);
    args
}

#[test]
fn device_login_saves_the_selected_profile_and_leaves_the_other_unchanged() {
    let issuer = Issuer::start(|base| {
        vec![
            (400, json!({ "error": "authorization_pending" })),
            token_answer(&jwt(base)),
        ]
    });
    let sandbox = Sandbox::new();
    sandbox.write_config(&[("default", &issuer.base), ("work", &issuer.base)]);
    sandbox
        .store()
        .save("default", &prior("kept"))
        .expect("store the default sign-in");

    let output = sandbox.run(&device_login(&issuer, false));

    assert!(output.status.success(), "the sign-in exits 0");
    assert!(
        stdout_text(&output) == "Signed in.\n",
        "stdout is the signed-in line only"
    );
    let stderr = stderr_text(&output);
    assert!(
        stderr.matches(USER_CODE).count() == 1,
        "the user code is shown exactly once"
    );
    assert!(
        stderr.contains(&format!("{}/device", issuer.base)),
        "the verification URI is shown"
    );
    assert!(
        !stderr.contains("could not open a browser") && !stderr.contains("Open this link"),
        "no browser is opened or announced"
    );
    assert!(
        !stdout_text(&output).contains(USER_CODE),
        "the user code is not on stdout"
    );
    assert!(
        !stdout_text(&output).contains(DEVICE_CODE),
        "the device code is not on stdout"
    );
    assert!(
        !stderr.contains(DEVICE_CODE),
        "the device code is never shown"
    );

    let saved = stored(&sandbox, "work").expect("the work sign-in is saved");
    assert!(
        saved.access_token == jwt(&issuer.base),
        "the issued access token is saved"
    );
    assert!(
        saved.refresh_token.as_deref() == Some("issued-refresh"),
        "the issued refresh token is saved"
    );
    assert!(
        stored_access(&sandbox, "default").as_deref() == Some("kept"),
        "the other profile's sign-in is unchanged"
    );
    let files = all_file_text(&sandbox.hatid_dir());
    assert!(!files.contains(DEVICE_CODE), "no device code is saved");
    assert!(!files.contains(USER_CODE), "no user code is saved");
}

#[test]
fn the_device_request_asks_for_the_cli_scopes_and_the_poll_uses_the_device_grant() {
    let issuer = Issuer::start(|base| vec![token_answer(&jwt(base))]);
    let sandbox = Sandbox::new();
    sandbox.write_config(&[("work", &issuer.base)]);

    let output = sandbox.run(&device_login(&issuer, false));

    assert!(output.status.success(), "the sign-in exits 0");
    let posts = issuer.posts.lock().expect("the request log lock").clone();
    let (_, start) = posts
        .iter()
        .find(|(path, _)| path == "/device_authorization")
        .expect("the device authorization was requested");
    let scopes: BTreeSet<String> = start.get("scope").map_or_else(BTreeSet::new, |text| {
        text.split_whitespace().map(str::to_owned).collect()
    });
    assert_eq!(scopes, expected_scopes(), "the CLI scopes, admin included");
    assert!(
        start.get("client_id").map(String::as_str) == Some(hatid::CLI_CLIENT_ID),
        "the device request names the CLI client"
    );
    let (_, poll) = posts
        .iter()
        .find(|(path, _)| path == "/token")
        .expect("the token endpoint was polled");
    assert_eq!(
        poll.get("grant_type").map(String::as_str),
        Some(DEVICE_GRANT)
    );
    assert!(
        poll.get("device_code").map(String::as_str) == Some(DEVICE_CODE),
        "the poll carries the device code"
    );
}

#[test]
fn device_login_json_prints_only_the_signed_in_result() {
    let issuer = Issuer::start(|base| vec![token_answer(&jwt(base))]);
    let sandbox = Sandbox::new();
    sandbox.write_config(&[("work", &issuer.base)]);

    let output = sandbox.run(&device_login(&issuer, true));

    assert!(output.status.success(), "the sign-in exits 0");
    let result: Value =
        serde_json::from_slice(&output.stdout).expect("stdout is one JSON document");
    assert_eq!(result["profile"], "work");
    // The server is printed as the parsed URL, which ends in a slash, as the loopback login prints it.
    assert!(
        result["server"].as_str() == Some(format!("{}/", issuer.base).as_str()),
        "the server is the configured one"
    );
    let stdout = stdout_text(&output);
    assert!(
        !stdout.contains(USER_CODE) && !stdout.contains(DEVICE_CODE),
        "no code is on stdout"
    );
    assert!(
        stderr_text(&output).matches(USER_CODE).count() == 1,
        "the user code is shown exactly once"
    );
}

#[test]
fn hostile_discovery_error_never_reaches_output() {
    let issuer = Issuer::start_inner(|_| vec![], true);
    let sandbox = Sandbox::new();
    let output = sandbox.run(&device_login(&issuer, false));
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).contains("the server's response is not a valid device response"),
        "fixed failure shown"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("HOSTILE-MARK"),
        "stdout hides server text"
    );
    assert!(
        !stderr_text(&output).contains("HOSTILE-MARK"),
        "stderr hides server text"
    );
    assert!(
        issuer.posts.lock().expect("request lock").is_empty(),
        "no device request sent"
    );
}

#[test]
fn a_denied_device_login_keeps_the_prior_sign_in_and_echoes_no_server_text() {
    let issuer = Issuer::start(|_| vec![error_answer("access_denied", Some(HOSTILE))]);
    let sandbox = Sandbox::new();
    sandbox.write_config(&[("work", &issuer.base)]);
    sandbox
        .store()
        .save("work", &prior("kept"))
        .expect("store the prior sign-in");
    let config_before = std::fs::read(sandbox.config_file()).expect("read the configuration");

    let output = sandbox.run(&device_login(&issuer, false));

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).contains("the sign-in was denied"),
        "the fixed denial text is shown"
    );
    assert!(
        !stderr_text(&output).contains("HOSTILE-MARK"),
        "server text is not echoed"
    );
    assert!(
        !stderr_text(&output).contains('\u{1b}'),
        "no escape sequence is echoed"
    );
    assert_eq!(issuer.token_posts(), 1, "a denial is not retried");
    assert!(
        stored_access(&sandbox, "work").as_deref() == Some("kept"),
        "the prior sign-in is kept"
    );
    assert!(
        std::fs::read(sandbox.config_file()).expect("read the configuration") == config_before,
        "the configuration is untouched"
    );
    assert!(
        !all_file_text(&sandbox.hatid_dir()).contains(DEVICE_CODE),
        "no device code is saved"
    );
}

#[test]
fn an_expired_device_login_keeps_the_prior_sign_in() {
    let issuer = Issuer::start(|_| vec![error_answer("expired_token", None)]);
    let sandbox = Sandbox::new();
    sandbox.write_config(&[("work", &issuer.base)]);
    sandbox
        .store()
        .save("work", &prior("kept"))
        .expect("store the prior sign-in");

    let output = sandbox.run(&device_login(&issuer, false));

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).contains("expired before it was approved"),
        "the fixed expiry text is shown"
    );
    assert!(
        stored_access(&sandbox, "work").as_deref() == Some("kept"),
        "the prior sign-in is kept"
    );
    assert!(
        !all_file_text(&sandbox.hatid_dir()).contains(DEVICE_CODE),
        "no device code is saved"
    );
}

#[test]
fn a_token_from_another_issuer_is_refused_and_the_prior_sign_in_is_kept() {
    let issuer = Issuer::start(|_| vec![token_answer(&jwt("http://other.example.test"))]);
    let sandbox = Sandbox::new();
    sandbox.write_config(&[("work", &issuer.base)]);
    sandbox
        .store()
        .save("work", &prior("kept"))
        .expect("store the prior sign-in");

    let output = sandbox.run(&device_login(&issuer, false));

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).contains("was not issued by the server given to --server"),
        "the issuer mismatch is refused"
    );
    assert!(
        stored_access(&sandbox, "work").as_deref() == Some("kept"),
        "the prior sign-in is kept"
    );
    assert!(
        !all_file_text(&sandbox.hatid_dir()).contains(DEVICE_CODE),
        "no device code is saved"
    );
}

#[test]
fn a_malformed_access_token_is_refused_and_the_prior_sign_in_is_kept() {
    let issuer = Issuer::start(|_| vec![token_answer("not-a-jwt")]);
    let sandbox = Sandbox::new();
    sandbox.write_config(&[("work", &issuer.base)]);
    sandbox
        .store()
        .save("work", &prior("kept"))
        .expect("store the prior sign-in");

    let output = sandbox.run(&device_login(&issuer, false));

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).contains("the access token is malformed"),
        "the malformed token is refused"
    );
    assert!(
        stored_access(&sandbox, "work").as_deref() == Some("kept"),
        "the prior sign-in is kept"
    );
}

#[test]
fn a_device_login_refuses_a_plain_http_server_before_anything_is_sent() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&[
        "--profile",
        "work",
        "login",
        "--device",
        "--server",
        "http://id.example.test",
    ]);

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).starts_with("error: refused unsafe"),
        "the unsafe server is refused"
    );
    assert!(!sandbox.config_file().exists(), "nothing is saved");
}
