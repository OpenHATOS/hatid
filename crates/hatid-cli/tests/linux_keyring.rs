//! A real Linux Secret Service round trip through the normal `hatid` entrypoints.
//!
//! This test is opt-in. It runs only when `HATID_TEST_LINUX_KEYRING=1`, and it is meant to be run by
//! `scripts/test-linux-keyring.sh`, which builds a throwaway session bus and an unlocked gnome-keyring
//! under a private HOME and XDG tree. When the opt-in is set, nothing is skipped: a missing
//! precondition fails the test. When it is unset, the test prints that it is skipped and passes.
//!
//! What it checks, on the real backend and not a file fallback:
//! - `hatid login` (the real binary, a real loopback callback) stores the sign-in in the keyring;
//!   the configuration records `store = "keyring"`, and no token file or plain-text copy exists;
//! - `secret-tool`, an independent client of the same bus, sees exactly one `hatid` item holding the
//!   token set, and it is absent again after `hatid logout`;
//! - `hatid whoami` loads the sign-in from the keyring, and no CLI output carries a token;
//! - `KeyringStore` and the `default_store()` policy save, load and delete through the same backend.
#![cfg(target_os = "linux")]

use std::ffi::{OsStr, OsString};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use hatid::client::{KeyringStore, TokenSet, TokenStore, default_store, keyring_available};
use hatid_server::cli_support::{assert_loopback_page, spawn_loopback_browser};
use hatid_server::test_support::{Backend, TestServer, register_admin_with_passkey};
use reqwest::StatusCode;
use url::Url;

/// Set to `1` to run the test. Any other value that is not `0` is an error.
const OPT_IN: &str = "HATID_TEST_LINUX_KEYRING";
/// The throwaway root the script built. Its layout is checked, not trusted.
const ROOT_VAR: &str = "HATID_TEST_KEYRING_ROOT";
/// The Secret Service attribute the keyring crate stores every token set under.
const SERVICE: &str = "hatid";
/// How long the browser may take to reach the callback, and how long a CLI process may run.
const LIMIT: Duration = Duration::from_secs(120);
/// The line `hatid login` prints just before the authorization link.
const LINK_HEADER: &str = "Open this link to sign in:";

/// Whether the opt-in is set. Only `1` runs the test; unset or `0` skips it. Any other value is a
/// configuration error, so a typo never turns into a silent skip.
fn opted_in() -> bool {
    match std::env::var(OPT_IN).as_deref() {
        Ok("1") => true,
        Ok("0") | Err(std::env::VarError::NotPresent) => false,
        Ok(_) | Err(std::env::VarError::NotUnicode(_)) => {
            panic!("{OPT_IN} must be 1 (run the test) or 0 (skip it)")
        }
    }
}

/// The throwaway environment the script set up. Every path the test uses lives under `root`.
#[derive(Clone)]
struct Isolation {
    root: PathBuf,
    /// The bus address, `unix:path=<root>/run/bus,...`, as the script's session bus reports it.
    bus: OsString,
    /// The caller's `PATH`, for `secret-tool`. The `hatid` binary gets its own `PATH`.
    path: OsString,
}

impl Isolation {
    /// Reads the environment the script set, and refuses anything that is not that environment.
    fn from_env() -> Self {
        let root = PathBuf::from(required(ROOT_VAR));
        assert!(root.is_absolute(), "{ROOT_VAR} must be an absolute path");
        for (var, dir) in [
            ("HOME", "home"),
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_DATA_HOME", "data"),
            ("XDG_CACHE_HOME", "cache"),
            ("XDG_RUNTIME_DIR", "run"),
        ] {
            assert_eq!(
                std::env::var_os(var).as_deref(),
                Some(root.join(dir).as_os_str()),
                "{var} must point into the throwaway root (run this test through the script)"
            );
        }
        let bus = required("DBUS_SESSION_BUS_ADDRESS");
        let socket = root.join("run").join("bus");
        let prefix = format!("unix:path={}", socket.display());
        let rest = bus.strip_prefix(prefix.as_str());
        assert!(
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(',')),
            "DBUS_SESSION_BUS_ADDRESS must be the throwaway bus socket, not another bus"
        );
        assert!(
            std::fs::symlink_metadata(&socket).is_ok_and(|meta| meta.file_type().is_socket()),
            "the throwaway bus socket is not running"
        );
        let path = std::env::var_os("PATH").expect("PATH is set");
        assert!(
            find_on(&path, "secret-tool").is_some(),
            "secret-tool is not on PATH (install libsecret-tools)"
        );
        Self {
            root,
            bus: OsString::from(bus),
            path,
        }
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn config_dir(&self) -> PathBuf {
        self.root.join("config")
    }

    /// The directory that would hold the file token store, if one were ever written.
    fn token_dir(&self) -> PathBuf {
        self.config_dir().join("hatid").join("tokens")
    }

    fn config_file(&self) -> PathBuf {
        self.config_dir().join("hatid").join("config.toml")
    }

    /// The directory holding the stub `xdg-open` that the `hatid` binary finds on its own `PATH`.
    fn bin_dir(&self) -> PathBuf {
        self.root.join("bin")
    }

    /// A command with a cleared environment that points only at the throwaway root and its bus.
    fn command(&self, program: impl AsRef<OsStr>, path: &OsStr) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("PATH", path)
            .env("HOME", self.home())
            .env("XDG_CONFIG_HOME", self.config_dir())
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CACHE_HOME", self.root.join("cache"))
            .env("XDG_RUNTIME_DIR", self.root.join("run"))
            .env("DBUS_SESSION_BUS_ADDRESS", &self.bus);
        command
    }

    /// A `hatid` command. Its `PATH` holds only the stub browser opener, so nothing real opens.
    fn hatid(&self, args: &[&str]) -> Command {
        let mut command = self.command(env!("CARGO_BIN_EXE_hatid"), self.bin_dir().as_os_str());
        command.args(args);
        command
    }

    /// Writes the stub `xdg-open`: the sign-in is driven by the test's browser, not a real one.
    fn write_browser_stub(&self) {
        std::fs::create_dir_all(self.bin_dir()).expect("create the stub bin directory");
        let stub = self.bin_dir().join("xdg-open");
        std::fs::write(&stub, "#!/bin/sh\nexit 0\n").expect("write the stub browser opener");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
                .expect("make the stub executable");
        }
    }

    /// The `secret-tool` command on the throwaway bus.
    fn secret_tool(&self) -> Command {
        self.command("secret-tool", &self.path)
    }
}

/// The value of a variable the script must set. Panics with the name, never the value.
fn required(var: &str) -> String {
    std::env::var(var)
        .unwrap_or_else(|_| panic!("{var} must be set (run this test through the script)"))
}

/// The first file called `name` on `path`, if any.
fn find_on(path: &OsStr, name: &str) -> Option<PathBuf> {
    std::env::split_paths(path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// Runs a `hatid` command to completion and captures its output, off the runtime, so the in-process
/// server can answer the CLI while it waits.
async fn run_hatid(iso: &Isolation, args: &[&str]) -> Output {
    let iso = iso.clone();
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        iso.hatid(&refs).output().expect("run hatid")
    })
    .await
    .expect("join the hatid run")
}

/// The number of `hatid` items in the Secret Service, found through `secret-tool search --all`.
///
/// `secret-tool search` prints only the first match unless `--all` is given, so `--all` is what makes
/// the count mean every item. Each item is printed as a `[/N]` header line followed by its label, its
/// timestamps and its secret. It does not print the attributes of items this crate writes, so the
/// count is taken from the headers. The output carries secrets, so it is read in memory only and
/// nothing from it is printed or put in a message.
fn hatid_item_count(iso: &Isolation) -> usize {
    let output = iso
        .secret_tool()
        .args(["search", "--all", "service", SERVICE])
        .output()
        .expect("run secret-tool search");
    assert!(
        output.status.success(),
        "secret-tool search failed (exit {:?})",
        output.status.code()
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.starts_with("[/"))
        .count()
}

/// Proves that the count sees a second item, so a count of one cannot be the first match alone.
/// Two synthetic items with the `hatid` service are stored through `secret-tool`, counted, and
/// removed. Their values are not a token and are never printed. Runs only on an empty keyring.
fn prove_count_sees_every_item(iso: &Isolation) {
    assert_eq!(
        hatid_item_count(iso),
        0,
        "the probe starts from an empty keyring"
    );
    for probe in ["nonvacuity-a", "nonvacuity-b"] {
        let mut child = iso
            .secret_tool()
            .args([
                "store",
                "--label=hatid count probe",
                "service",
                SERVICE,
                "probe",
                probe,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("run secret-tool store");
        {
            let mut stdin = child.stdin.take().expect("secret-tool stdin");
            stdin
                .write_all(b"synthetic count probe value")
                .expect("write the probe value");
        }
        assert!(
            child.wait().expect("wait for secret-tool store").success(),
            "secret-tool could not store a probe item"
        );
    }
    assert_eq!(
        hatid_item_count(iso),
        2,
        "the count sees every hatid item, not only the first"
    );
    for probe in ["nonvacuity-a", "nonvacuity-b"] {
        let status = iso
            .secret_tool()
            .args(["clear", "service", SERVICE, "probe", probe])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run secret-tool clear");
        assert!(
            status.success(),
            "secret-tool could not remove a probe item"
        );
    }
    assert_eq!(hatid_item_count(iso), 0, "the probe items are removed");
}

/// The stored value of the only `hatid` item, or `None` when there is none. The value is a token
/// set; the caller parses it and never prints it. Callers check the count first, so the value is
/// the sign-in and not another item's.
fn backend_value(iso: &Isolation) -> Option<String> {
    let output = iso
        .secret_tool()
        .args(["lookup", "service", SERVICE])
        .output()
        .expect("run secret-tool lookup");
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).expect("the stored value is UTF-8 JSON"))
}

/// The token set the backend holds for the only `hatid` item, read back through `secret-tool`.
fn backend_tokens(iso: &Isolation) -> TokenSet {
    assert_eq!(hatid_item_count(iso), 1, "one hatid item holds the sign-in");
    let value = backend_value(iso).expect("the backend holds the sign-in");
    serde_json::from_str(&value).expect("the stored value is a token set")
}

/// Every file under `dir` (skipping sockets and other special entries) that contains `needle`.
fn files_containing(dir: &Path, needle: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            found.extend(files_containing(&path, needle));
        } else if kind.is_file()
            && std::fs::read(&path).is_ok_and(|bytes| {
                bytes
                    .windows(needle.len())
                    .any(|window| window == needle.as_bytes())
            })
        {
            found.push(path);
        }
    }
    found
}

/// The number of entries under the file token directory. Zero means no file store was written.
fn token_file_count(iso: &Isolation) -> usize {
    std::fs::read_dir(iso.token_dir()).map_or(0, Iterator::count)
}

/// Fails if either captured stream of a CLI run holds one of the tokens. Names the stream only.
fn assert_no_tokens(label: &str, stdout: &[u8], stderr: &[u8], tokens: &TokenSet) {
    let secrets = [
        Some(tokens.access_token.as_str()),
        tokens.refresh_token.as_deref(),
        tokens.id_token.as_deref(),
    ];
    for (stream, bytes) in [("stdout", stdout), ("stderr", stderr)] {
        let text = String::from_utf8_lossy(bytes);
        for secret in secrets.iter().flatten() {
            assert!(
                !text.contains(secret),
                "{label}: the {stream} carries a token"
            );
        }
    }
}

/// A fixed category for a failed CLI run, from its stderr. Only these labels are ever printed. The
/// stderr text, its values and any response body are never echoed.
fn failure_category(stderr: &[u8]) -> &'static str {
    let text = String::from_utf8_lossy(stderr);
    if text.contains("HTTP request failed") {
        "http_request_failed"
    } else if text.contains("keyring") || text.contains("Secret Service") {
        "keyring"
    } else {
        "unclassified"
    }
}

/// The parsed configuration file, as TOML. The file holds no secrets.
fn config(iso: &Isolation) -> toml::Table {
    let text = std::fs::read_to_string(iso.config_file()).expect("read the configuration");
    toml::from_str(&text).expect("the configuration is valid TOML")
}

/// A finished `hatid login`, with its captured streams.
struct Login {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

/// Waits for `child` to exit, polling, and kills it at the limit. A child that never exits fails.
fn wait_for(child: &mut Child, limit: Duration) -> ExitStatus {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().expect("poll the hatid process") {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("hatid did not finish within the limit");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Runs the real `hatid login --server <base>`, drives the authorization link with `browser`, and
/// waits for the CLI to finish. The link is the line after [`LINK_HEADER`] on stderr; the browser is
/// the test's own signed-in session, which the server recognises, so no real browser opens.
async fn login(iso: &Isolation, server: &TestServer, browser: &reqwest::Client) -> Login {
    let mut child = iso
        .hatid(&["login", "--server", server.base.as_str()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start hatid login");
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");

    let (link_sender, link_receiver) = mpsc::channel::<String>();
    let stdout_reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = BufReader::new(stdout).read_to_string(&mut text);
        text
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut text = String::new();
        let mut next_is_link = false;
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let is_link = std::mem::replace(&mut next_is_link, line == LINK_HEADER);
            if is_link {
                let _ = link_sender.send(line.clone());
            }
            text.push_str(&line);
            text.push('\n');
        }
        text
    });

    let link = tokio::task::spawn_blocking(move || link_receiver.recv_timeout(LIMIT))
        .await
        .expect("join the link wait")
        .expect("hatid login printed an authorization link");
    let authorize = Url::parse(&link).expect("the authorization link is a URL");
    let delivered = spawn_loopback_browser(browser.clone(), authorize, None)
        .await
        .expect("join the browser task")
        .expect("the browser reached the loopback callback");
    assert_loopback_page(&delivered, StatusCode::OK, "You can close this tab.");

    let status = tokio::task::spawn_blocking(move || wait_for(&mut child, LIMIT))
        .await
        .expect("join the process wait");
    Login {
        status,
        stdout: stdout_reader.join().expect("join the stdout reader"),
        stderr: stderr_reader.join().expect("join the stderr reader"),
    }
}

/// Logout removes the keyring item, and the backend confirms it is gone.
async fn logout_removes_the_sign_in(iso: &Isolation, tokens: &TokenSet) {
    // Normal logout: the CLI removes the keyring item, and the backend confirms it is gone.
    let logout = run_hatid(iso, &["logout"]).await;
    assert_eq!(logout.status.code(), Some(0), "hatid logout failed");
    assert!(
        String::from_utf8_lossy(&logout.stdout).starts_with("Signed out."),
        "hatid logout output"
    );
    assert_no_tokens("logout", &logout.stdout, &logout.stderr, tokens);
    assert!(
        hatid_item_count(iso) == 0,
        "logout left a hatid item in the Secret Service"
    );
    assert!(
        backend_value(iso).is_none(),
        "the logged-out sign-in still answers"
    );
    assert!(
        config(iso)
            .get("profiles")
            .and_then(|profiles| profiles.get("default"))
            .and_then(|profile| profile.get("slot"))
            .is_none(),
        "logout cleared the slot"
    );
    assert_eq!(
        run_hatid(iso, &["whoami"]).await.status.code(),
        Some(2),
        "after logout there is no sign-in"
    );
}

/// `KeyringStore` saves, loads and deletes through the same backend.
fn direct_store_round_trip(iso: &Isolation, tokens: &TokenSet) {
    // Client save, load and delete on the same backend.
    let direct = KeyringStore;
    let profile = "linux-keyring-direct";
    direct
        .save(profile, tokens)
        .expect("save through KeyringStore");
    assert_eq!(hatid_item_count(iso), 1);
    assert_eq!(
        direct.load(profile).expect("load through KeyringStore"),
        Some(tokens.clone())
    );
    direct.delete(profile).expect("delete through KeyringStore");
    assert_eq!(hatid_item_count(iso), 0);
    assert!(direct.load(profile).expect("load after delete").is_none());
}

/// The `default_store()` policy chooses the keyring and writes no file.
fn policy_store_round_trip(iso: &Isolation, tokens: &TokenSet) {
    // The policy store: it chooses the keyring, and writes no file.
    let policy = default_store();
    let profile = "linux-keyring-policy";
    policy
        .save(profile, tokens)
        .expect("save through default_store");
    assert_eq!(hatid_item_count(iso), 1, "the policy store is the keyring");
    assert_eq!(token_file_count(iso), 0, "the policy store wrote a file");
    assert_eq!(
        policy.load(profile).expect("load through default_store"),
        Some(tokens.clone())
    );
    policy
        .delete(profile)
        .expect("delete through default_store");
    assert!(hatid_item_count(iso) == 0, "the policy delete left an item");
}

// Each CLI run is a blocking child process, so it goes through `spawn_blocking`: the in-process
// server, on this same runtime, keeps answering it meanwhile.
#[tokio::test]
async fn linux_secret_service_round_trip() {
    if !opted_in() {
        eprintln!(
            "skipping: set {OPT_IN}=1 and run scripts/test-linux-keyring.sh to exercise the real Secret Service"
        );
        return;
    }
    let iso = Isolation::from_env();
    assert!(
        keyring_available(),
        "the Secret Service did not answer the keyring probe; refusing to use another store"
    );
    assert!(
        hatid_item_count(&iso) == 0,
        "the throwaway keyring already holds a hatid item"
    );
    prove_count_sees_every_item(&iso);
    iso.write_browser_stub();

    // Sign-in: the real CLI, against an in-process server, with the admin's browser.
    let server = TestServer::try_start(Backend::Sqlite)
        .await
        .expect("the SQLite backend starts");
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;

    let signed_in = login(&iso, &server, &browser).await;
    assert_eq!(signed_in.status.code(), Some(0), "hatid login failed");
    assert_eq!(signed_in.stdout, "Signed in.\n", "hatid login output");

    assert_eq!(
        hatid_item_count(&iso),
        1,
        "the sign-in is one item in the Secret Service"
    );
    let tokens = backend_tokens(&iso);
    assert_no_tokens(
        "login",
        signed_in.stdout.as_bytes(),
        signed_in.stderr.as_bytes(),
        &tokens,
    );

    // Where the sign-in lives: the keyring, and nowhere on disk.
    let text = config(&iso);
    let default = &text["profiles"]["default"];
    assert_eq!(
        default["store"].as_str(),
        Some("keyring"),
        "the profile records the keyring"
    );
    assert_eq!(
        default["layout"].as_integer(),
        Some(2),
        "the profile uses the slot layout"
    );
    assert!(
        default["slot"].as_str().is_some(),
        "the profile names its slot"
    );
    assert_eq!(token_file_count(&iso), 0, "no file token store was written");
    assert!(
        files_containing(&iso.root, &tokens.access_token).is_empty(),
        "the access token is in a plain file under the throwaway root"
    );

    // Normal load: whoami reads the sign-in back through the keyring.
    let who = run_hatid(&iso, &["--json", "whoami"]).await;
    assert_no_tokens("whoami", &who.stdout, &who.stderr, &tokens);
    assert_eq!(
        who.status.code(),
        Some(0),
        "hatid whoami failed (category: {})",
        failure_category(&who.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&who.stdout).expect("whoami prints JSON");
    assert_eq!(body["user"]["username"].as_str(), Some("alice"));

    logout_removes_the_sign_in(&iso, &tokens).await;
    direct_store_round_trip(&iso, &tokens);
    policy_store_round_trip(&iso, &tokens);
}
