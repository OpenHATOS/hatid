//! Checks for the `hatid` command-line client: exit codes, the stored sign-in, and the admin
//! commands against a live server on each backend. The token store is the file store here, which
//! needs owner-only Unix permissions, so the whole file is compiled on Unix only.
#![cfg(unix)]

use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Output;

use assert_cmd::Command;
use hatid::ADMIN_SCOPE;
use hatid::client::{FileStore, TokenSet, TokenStore};
use hatid_server::cli_support::cli_login;
use hatid_server::test_support::{Backend, TestServer, register_admin_with_passkey};
use serde_json::Value;
use time::{Duration as TimeDuration, OffsetDateTime};

/// Creates `dir` owner-only. A plain `create_dir_all` takes the process umask, and the CLI refuses a
/// configuration directory that group or others can write, so the mode is set explicitly.
fn private_dir(dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).expect("create the configuration directory");
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod the configuration directory");
}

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

    fn config_file(&self) -> PathBuf {
        self.hatid_dir().join("config.toml")
    }

    /// The token store the CLI uses under this home.
    fn token_store(&self) -> FileStore {
        FileStore::new(self.hatid_dir().join("tokens"))
    }

    /// Writes the configuration with one `default` profile that names `server`.
    fn write_config(&self, server: &str) {
        private_dir(&self.hatid_dir());
        std::fs::write(
            self.config_file(),
            format!("[profiles.default]\nserver = \"{server}\"\nstore = \"file\"\n"),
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

/// A `hatid` command under this home that leaves the token store to the profile's recorded choice:
/// `HATID_TOKEN_STORE` is not set.
fn command_without_store_override(sandbox: &Sandbox, args: &[&str]) -> Command {
    let mut command = sandbox.command(args);
    command.env_remove("HATID_TOKEN_STORE");
    command
}

/// Writes a configuration whose `profile` names `server` and records `store`.
fn write_config_with_store(sandbox: &Sandbox, profile: &str, server: &str, store: &str) {
    private_dir(&sandbox.hatid_dir());
    std::fs::write(
        sandbox.config_file(),
        format!("[profiles.{profile}]\nserver = \"{server}\"\nstore = \"{store}\"\n"),
    )
    .expect("write the configuration");
}

/// A profile that recorded the file store keeps using it when the environment no longer forces it,
/// so the keyring's availability cannot hide its tokens or its logout.
#[test]
fn a_profile_that_recorded_the_file_store_logs_out_from_files() {
    let sandbox = Sandbox::new();
    write_config_with_store(&sandbox, "default", "http://localhost:8080", "file");
    sandbox
        .token_store()
        .save(
            "default",
            &synthetic_tokens(OffsetDateTime::now_utc() + TimeDuration::hours(1)),
        )
        .expect("store a sign-in");

    let output = command_without_store_override(&sandbox, &["logout"])
        .output()
        .expect("run hatid");

    assert_eq!(output.status.code(), Some(0), "{}", stderr_text(&output));
    assert_eq!(stdout_text(&output), "Signed out.\n");
    assert!(
        sandbox
            .token_store()
            .load("default")
            .expect("read the store")
            .is_none(),
        "the recorded file store's tokens are gone"
    );
}

/// A profile that recorded the keyring never reads or deletes file tokens. Whether the keyring
/// works on this host or not, the file decoy stays, and a failed logout does not claim success.
#[test]
fn a_profile_that_recorded_the_keyring_never_uses_file_tokens() {
    let sandbox = Sandbox::new();
    // A name no other run uses, so a working keyring on this host sees nothing of the user's.
    let profile = format!("keyring-recorded-{}", std::process::id());
    write_config_with_store(&sandbox, &profile, "http://localhost:8080", "keyring");
    let decoy = synthetic_tokens(OffsetDateTime::now_utc() + TimeDuration::hours(1));
    sandbox
        .token_store()
        .save(&profile, &decoy)
        .expect("store a file decoy");

    let whoami = command_without_store_override(&sandbox, &["--profile", &profile, "whoami"])
        .output()
        .expect("run hatid");
    assert!(
        !whoami.status.success(),
        "the file decoy must not sign the profile in"
    );
    assert_eq!(stdout_text(&whoami), "");
    assert_no_secrets(&whoami, &decoy);

    let logout = command_without_store_override(&sandbox, &["--profile", &profile, "logout"])
        .output()
        .expect("run hatid");
    if logout.status.success() {
        assert_eq!(
            stdout_text(&logout),
            "Signed out.\n",
            "the keyring answered"
        );
    } else {
        assert_eq!(logout.status.code(), Some(1), "{}", stderr_text(&logout));
        assert_eq!(
            stdout_text(&logout),
            "",
            "a failed logout must not print Signed out."
        );
    }
    assert_eq!(
        sandbox
            .token_store()
            .load(&profile)
            .expect("read the decoy"),
        Some(decoy),
        "the file store was not touched"
    );
}

/// A profile recorded as keyring, with the file override set: logout must not claim success by
/// clearing the file store alone. It succeeds only if the keyring was cleared too (on a host where
/// it works), and otherwise fails without `Signed out.`.
#[test]
fn a_keyring_profile_with_the_file_override_only_signs_out_when_the_keyring_is_cleared() {
    let sandbox = Sandbox::new();
    let profile = format!("keyring-override-{}", std::process::id());
    write_config_with_store(&sandbox, &profile, "http://localhost:8080", "keyring");
    sandbox
        .token_store()
        .save(
            &profile,
            &synthetic_tokens(OffsetDateTime::now_utc() + TimeDuration::hours(1)),
        )
        .expect("store a file token");

    let output = sandbox
        .command(&["--profile", &profile, "logout"])
        .output()
        .expect("run hatid");

    if output.status.success() {
        assert_eq!(
            stdout_text(&output),
            "Signed out.\n",
            "the keyring answered"
        );
    } else {
        assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
        assert_eq!(stdout_text(&output), "", "no Signed out. on failure");
        assert!(
            stderr_text(&output).contains("keyring"),
            "{}",
            stderr_text(&output)
        );
    }
}

/// A legacy profile with a file token and no override: logout must reach the keyring too, so it
/// either clears both and succeeds, or fails without claiming success.
#[test]
fn a_legacy_profile_logout_requires_the_keyring_as_well() {
    let sandbox = Sandbox::new();
    let profile = format!("legacy-both-{}", std::process::id());
    private_dir(&sandbox.hatid_dir());
    std::fs::write(
        sandbox.config_file(),
        format!("[profiles.{profile}]\nserver = \"http://localhost:8080\"\n"),
    )
    .expect("write a legacy configuration");
    sandbox
        .token_store()
        .save(
            &profile,
            &synthetic_tokens(OffsetDateTime::now_utc() + TimeDuration::hours(1)),
        )
        .expect("store a file token");

    let output = command_without_store_override(&sandbox, &["--profile", &profile, "logout"])
        .output()
        .expect("run hatid");

    if output.status.success() {
        assert_eq!(stdout_text(&output), "Signed out.\n");
        assert!(
            sandbox
                .token_store()
                .load(&profile)
                .expect("read")
                .is_none(),
            "a success clears the file store too"
        );
    } else {
        assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
        assert_eq!(stdout_text(&output), "", "no Signed out. on failure");
    }
}

/// Under `HATID_TOKEN_STORE=file`, a keyring-recorded sign-in is refused with the login-switch guidance.
/// A file token at its slot key is neither used nor printed, and the file is left as it was.
#[test]
fn the_file_override_refuses_a_keyring_sign_in_and_never_uses_a_file_token_at_its_slot() {
    let sandbox = Sandbox::new();
    let slot = "0123456789abcdef0123456789abcdef";
    private_dir(&sandbox.hatid_dir());
    std::fs::write(
        sandbox.config_file(),
        format!(
            "[profiles.default]\nserver = \"http://localhost:8080\"\nstore = \"keyring\"\nlayout = 2\nslot = \"{slot}\"\n"
        ),
    )
    .expect("write the configuration");
    let decoy = synthetic_tokens(OffsetDateTime::now_utc() + TimeDuration::hours(1));
    sandbox
        .token_store()
        .save(&format!("default@{slot}"), &decoy)
        .expect("store a file decoy at the slot");

    let output = sandbox.command(&["whoami"]).output().expect("run hatid");

    assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
    assert_eq!(stdout_text(&output), "");
    assert!(
        stderr_text(&output).contains("hatid --profile default login"),
        "{}",
        stderr_text(&output)
    );
    assert_no_secrets(&output, &decoy);
    assert_eq!(
        sandbox
            .token_store()
            .load(&format!("default@{slot}"))
            .expect("read the decoy"),
        Some(decoy),
        "the file decoy is untouched"
    );
}

/// A profile name with upper-case letters is refused, and the message names the lower-case name to use.
#[test]
fn an_upper_case_profile_is_refused_with_the_lower_case_recovery() {
    let sandbox = Sandbox::new();

    let output = sandbox
        .command(&["--profile", "Work", "whoami"])
        .output()
        .expect("run hatid");

    assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
    assert!(
        stderr_text(&output).contains("hatid --profile work login"),
        "{}",
        stderr_text(&output)
    );
}

/// Two legacy profiles that differ only by case fail closed through a normal command, and the
/// configuration is left exactly as it was.
#[test]
fn case_twin_profiles_fail_closed_through_a_normal_command() {
    let sandbox = Sandbox::new();
    let text = "[profiles.Work]\nserver = \"http://localhost:8080\"\n[profiles.work]\nserver = \"http://localhost:8080\"\n";
    private_dir(&sandbox.hatid_dir());
    std::fs::write(sandbox.config_file(), text).expect("write the configuration");

    let output = sandbox
        .command(&["--profile", "work", "whoami"])
        .output()
        .expect("run hatid");

    assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
    assert!(
        stderr_text(&output).contains("differ only by case"),
        "{}",
        stderr_text(&output)
    );
    assert_eq!(
        std::fs::read_to_string(sandbox.config_file()).expect("read"),
        text
    );
}

/// A legacy keyring entry (no layout) is never adopted: without the override the profile is signed out,
/// and no keyring is opened for it.
#[test]
fn a_legacy_keyring_entry_is_not_adopted_by_the_binary() {
    let sandbox = Sandbox::new();
    private_dir(&sandbox.hatid_dir());
    std::fs::write(
        sandbox.config_file(),
        "[profiles.default]\nserver = \"http://localhost:8080\"\nstore = \"keyring\"\n",
    )
    .expect("write a legacy configuration");

    let output = command_without_store_override(&sandbox, &["whoami"])
        .output()
        .expect("run hatid");

    assert_eq!(output.status.code(), Some(2), "{}", stderr_text(&output));
    assert_eq!(stdout_text(&output), "");
}

/// Logout with `--json` prints the profile and that it is signed out.
#[test]
fn logout_json_reports_the_profile_that_was_signed_out() {
    let sandbox = Sandbox::new();
    write_config_with_store(&sandbox, "default", "http://localhost:8080", "file");
    sandbox
        .token_store()
        .save(
            "default",
            &synthetic_tokens(OffsetDateTime::now_utc() + TimeDuration::hours(1)),
        )
        .expect("store a sign-in");

    let output = sandbox
        .command(&["--json", "logout"])
        .output()
        .expect("run hatid");

    assert_eq!(output.status.code(), Some(0), "{}", stderr_text(&output));
    assert_eq!(
        stdout_json(&output),
        serde_json::json!({"profile": "default", "signed_out": true})
    );
}

/// A configuration directory that others can write is not trusted: logout refuses it and removes
/// nothing from it.
#[test]
fn a_configuration_directory_others_can_write_is_not_trusted() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Sandbox::new();
    write_config_with_store(&sandbox, "default", "http://localhost:8080", "file");
    sandbox
        .token_store()
        .save(
            "default",
            &synthetic_tokens(OffsetDateTime::now_utc() + TimeDuration::hours(1)),
        )
        .expect("store a sign-in");
    std::fs::set_permissions(sandbox.hatid_dir(), std::fs::Permissions::from_mode(0o777))
        .expect("make the directory writable by others");

    let output = sandbox.command(&["logout"]).output().expect("run hatid");

    assert_eq!(output.status.code(), Some(1), "{}", stderr_text(&output));
    assert!(
        stderr_text(&output).contains("is not trusted"),
        "{}",
        stderr_text(&output)
    );
    assert!(
        sandbox
            .token_store()
            .load("default")
            .expect("read")
            .is_some(),
        "the sign-in is kept"
    );
}

/// Two configuration directories with the same profile name do not share a sign-in: the sign-in of one
/// is not visible from the other.
#[test]
fn two_configuration_directories_with_one_profile_name_do_not_share_a_sign_in() {
    let signed_in = Sandbox::new();
    let other = Sandbox::new();
    write_config_with_store(&signed_in, "default", "http://localhost:8080", "file");
    let tokens = synthetic_tokens(OffsetDateTime::now_utc() + TimeDuration::hours(1));
    signed_in
        .token_store()
        .save("default", &tokens)
        .expect("store the sign-in");
    write_config_with_store(&other, "default", "http://localhost:8080", "file");

    let output = other.command(&["whoami"]).output().expect("run hatid");

    assert_eq!(output.status.code(), Some(2), "{}", stderr_text(&output));
    assert_no_secrets(&output, &tokens);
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

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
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

/// The same sign-in, five minutes past its expiry. The refresh token is still valid.
fn expired(tokens: &TokenSet) -> TokenSet {
    TokenSet {
        expires_at: OffsetDateTime::now_utc() - TimeDuration::minutes(5),
        ..tokens.clone()
    }
}

/// Checks that no output stream contains a token from `tokens`. A failure names the stream and
/// the kind of token only: the output and the token itself stay out of the test log.
fn assert_no_secrets(output: &Output, tokens: &TokenSet) {
    let streams = [("stdout", &output.stdout), ("stderr", &output.stderr)];
    let secrets = [
        ("access token", Some(tokens.access_token.as_str())),
        ("refresh token", tokens.refresh_token.as_deref()),
        ("ID token", tokens.id_token.as_deref()),
    ];
    for (stream, bytes) in streams {
        let text = String::from_utf8_lossy(bytes);
        for (kind, secret) in secrets {
            if let Some(secret) = secret {
                assert!(
                    !text.contains(secret),
                    "the {stream} of hatid contains the {kind}; output withheld"
                );
            }
        }
    }
}

async fn start(backend: Backend) -> Option<TestServer> {
    let server = TestServer::try_start(backend).await;
    if server.is_none() {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
    }
    server
}

#[test]
fn not_logged_in_exits_2() {
    let sandbox = Sandbox::new();
    let cases: [&[&str]; 3] = [&["whoami"], &["user", "list"], &["user", "add", "carol"]];
    for args in cases {
        let output = sandbox.command(args).output().expect("run hatid");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(stderr_text(&output), NOT_SIGNED_IN, "{args:?}");
        assert_eq!(
            stdout_text(&output),
            "",
            "{args:?} prints nothing on stdout"
        );
    }
}

#[test]
fn tokens_without_a_server_are_not_signed_in() {
    let sandbox = Sandbox::new();
    private_dir(&sandbox.hatid_dir());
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
    private_dir(&sandbox.hatid_dir());
    std::fs::write(sandbox.config_file(), "[profiles.default\n")
        .expect("write a broken configuration");

    let output = sandbox.command(&["whoami"]).output().expect("run hatid");

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).starts_with("error: "),
        "{}",
        stderr_text(&output)
    );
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
        !sandbox.config_file().exists(),
        "a refused sign-in saves no configuration"
    );
}

/// A profile recorded as keyring with a broken file token directory still gets as far as the
/// sign-in itself: the login preflight touches no store, so the failure here is the unsafe server,
/// not the token directory.
#[test]
fn login_preflight_does_not_open_the_file_store() {
    let sandbox = Sandbox::new();
    write_config_with_store(&sandbox, "default", "http://localhost:8080", "keyring");
    std::fs::write(sandbox.hatid_dir().join("tokens"), "{ not json").expect("break the tokens");

    let output =
        command_without_store_override(&sandbox, &["login", "--server", "http://id.example.test"])
            .output()
            .expect("run hatid");

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).starts_with("error: refused unsafe"),
        "{}",
        stderr_text(&output)
    );
}

#[test]
fn a_failed_login_keeps_the_prior_sign_in() {
    let sandbox = Sandbox::new();
    sandbox.write_config("http://localhost:8080/");
    let store = sandbox.token_store();
    let prior = synthetic_tokens(OffsetDateTime::now_utc() + TimeDuration::hours(1));
    store.save("default", &prior).expect("store a sign-in");
    let config_before = std::fs::read(sandbox.config_file()).expect("read the configuration");

    // Nothing listens on port 1, so discovery fails before any browser would open.
    let output = sandbox
        .command(&["login", "--server", "http://127.0.0.1:1"])
        .output()
        .expect("run hatid");

    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).starts_with("error: "),
        "{}",
        stderr_text(&output)
    );
    assert_eq!(
        store.load("default").expect("read the store"),
        Some(prior),
        "the prior sign-in is untouched"
    );
    assert_eq!(
        std::fs::read(sandbox.config_file()).expect("read the configuration"),
        config_before,
        "the prior configuration is untouched"
    );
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
    assert!(!sandbox.config_file().exists());
}

async fn user_add_json_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = cli_login(&server, &browser).await;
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
    let tokens = cli_login(&server, &browser).await;
    let sandbox = Sandbox::new();
    sandbox.write_config(server.base.as_str());
    let store = sandbox.token_store();
    store
        .save("default", &expired(&tokens))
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

/// A logout that runs alongside an expired `whoami` must leave nothing behind: a refresh that
/// finishes after the logout may not store its successor.
async fn logout_beats_a_refresh_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let sandbox = Sandbox::new();
    sandbox.write_config(server.base.as_str());
    let store = sandbox.token_store();

    for round in 0..5 {
        // Each round plants the expired sign-in where a legacy profile keeps it (the plain file
        // key). A logout in an earlier round moved the profile to the slot layout, so reset it.
        sandbox.write_config(server.base.as_str());
        let tokens = cli_login(&server, &browser).await;
        store
            .save("default", &expired(&tokens))
            .expect("store an expired sign-in");

        let (whoami, logout) = tokio::join!(
            run(sandbox.command(&["--json", "whoami"])),
            run(sandbox.command(&["logout"])),
        );

        assert_eq!(
            logout.status.code(),
            Some(0),
            "round {round}: {}",
            stderr_text(&logout)
        );
        assert!(
            matches!(whoami.status.code(), Some(0 | 2)),
            "round {round}: whoami exits 0 or 2, not {:?}: {}",
            whoami.status.code(),
            stderr_text(&whoami)
        );
        assert_no_secrets(&whoami, &tokens);
        assert!(
            store.load("default").expect("read the store").is_none(),
            "round {round}: a sign-in was left behind after logout"
        );
    }
}

#[tokio::test]
async fn logout_beats_a_refresh() {
    logout_beats_a_refresh_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn logout_beats_a_refresh_postgres() {
    logout_beats_a_refresh_on(Backend::Postgres).await;
}

/// A stored sign-in issued by one server is never sent to another. The configuration points at a
/// local listener that never answers; no connection may reach it, whether or not the stored
/// token has expired (an expired token would be refreshed, which is a request).
#[tokio::test]
async fn a_token_from_another_server_is_never_sent() {
    let Some(server) = start(Backend::Sqlite).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = cli_login(&server, &browser).await;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    listener
        .set_nonblocking(true)
        .expect("make the listener non-blocking");
    let other = format!(
        "http://127.0.0.1:{}/",
        listener.local_addr().expect("address").port()
    );

    let sandbox = Sandbox::new();
    sandbox.write_config(&other);
    let store = sandbox.token_store();

    for (label, stored) in [("fresh", tokens.clone()), ("expired", expired(&tokens))] {
        store.save("default", &stored).expect("store the sign-in");

        let output = run(sandbox.command(&["whoami"])).await;

        assert_eq!(
            output.status.code(),
            Some(1),
            "{label}: {}",
            stderr_text(&output)
        );
        assert!(
            stderr_text(&output)
                .starts_with("error: stored token does not match the configured server"),
            "{label}: {}",
            stderr_text(&output)
        );
        assert_no_secrets(&output, &tokens);
        match listener.accept() {
            Err(err) if err.kind() == ErrorKind::WouldBlock => {}
            Ok(_) => panic!("{label}: a connection reached the other server"),
            Err(err) => panic!("{label}: the listener failed: {err}"),
        }
    }
}

/// A token-shaped string whose payload names `issuer`. The signature is not checked by the client.
fn token_naming(issuer: &str) -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let payload = serde_json::json!({"iss": issuer, "sub": "alice"});
    format!(
        "{}.{}.sig",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#),
        URL_SAFE_NO_PAD.encode(payload.to_string())
    )
}

/// A configured server URL with credentials is refused with fixed text. The URL, its credentials,
/// and anything else from the configuration stay out of the output.
#[test]
fn a_configured_url_with_credentials_is_refused_without_echo() {
    let sandbox = Sandbox::new();
    sandbox.write_config("https://user:SECRET-MARKER@id.example.test/");
    sandbox
        .token_store()
        .save(
            "default",
            &synthetic_tokens(OffsetDateTime::now_utc() + TimeDuration::hours(1)),
        )
        .expect("store a sign-in");

    let output = sandbox.command(&["whoami"]).output().expect("run hatid");

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr_text(&output),
        "error: configured server URL is not usable; run: hatid login --server <url>\n"
    );
    assert_eq!(stdout_text(&output), "");
}

/// A stored token whose `iss` claim carries escape sequences and a secret marker is refused with
/// fixed text. The claim is not printed, and no control byte reaches the terminal.
#[tokio::test]
async fn a_hostile_issuer_claim_is_refused_without_echo() {
    let sandbox = Sandbox::new();
    sandbox.write_config("http://localhost:1/");
    let hostile = token_naming("https://evil.example/\u{1b}[2J SECRET-MARKER");
    let tokens = TokenSet {
        access_token: hostile,
        ..synthetic_tokens(OffsetDateTime::now_utc() + TimeDuration::hours(1))
    };
    sandbox
        .token_store()
        .save("default", &tokens)
        .expect("store a sign-in");

    let output = run(sandbox.command(&["whoami"])).await;

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr_text(&output),
        "error: stored token does not match the configured server; run: hatid login --server <url>\n"
    );
    assert_eq!(stdout_text(&output), "");
}
