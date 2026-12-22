//! Checks for the `hatid` command-line client: exit codes, the stored sign-in, and the admin
//! commands against a live server on each backend. The token store is the file store here, which
//! needs owner-only Unix permissions, so the whole file is compiled on Unix only.
#![cfg(unix)]

use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Output;

use assert_cmd::Command;
use hatid::client::{AdminClient, FileStore, TokenSet, TokenStore};
use hatid::{ADMIN_SCOPE, UserId};
use hatid_server::cli_support::cli_login;
use hatid_server::test_support::{
    Backend, TestServer, enroll_user_passkey, register_admin_with_passkey, signin,
};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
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
    assert_eq!(stdout_text(&output), SIGNED_OUT_UNCONFIRMED);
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
        assert!(
            stdout_text(&logout).starts_with("Signed out.\nRemote revocation: "),
            "the keyring answered: {}",
            stdout_text(&logout)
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
        assert!(
            stdout_text(&output).starts_with("Signed out.\nRemote revocation: "),
            "the keyring answered: {}",
            stdout_text(&output)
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
        assert_eq!(stdout_text(&output), SIGNED_OUT_UNCONFIRMED);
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
        serde_json::json!({"profile": "default", "signed_out": true, "remote_revocation": "unconfirmed"})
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
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| panic!("stdout is not JSON: {err}"))
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The text a command with no stored sign-in prints.
const NOT_SIGNED_IN: &str = "Not signed in. Run: hatid login --server <url>\n";

/// What a sign-out prints when the stored token is not one the server issued, or no server answers: the
/// local sign-in is removed, and the revocation is not confirmed.
const SIGNED_OUT_UNCONFIRMED: &str = "Signed out.\nRemote revocation: not confirmed. The server may still accept the refresh token; the local sign-in was removed.\n";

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

/// Checks that neither output stream contains a token from `tokens`. A failure uses one fixed
/// message: it names neither the stream nor the kind of token, and the output and the token
/// itself stay out of the test log.
fn assert_no_secrets(output: &Output, tokens: &TokenSet) {
    let secrets = [
        Some(tokens.access_token.as_str()),
        tokens.refresh_token.as_deref(),
        tokens.id_token.as_deref(),
    ];
    for bytes in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(bytes);
        for secret in secrets.into_iter().flatten() {
            assert!(
                !text.contains(secret),
                "CLI output contains a token; output withheld"
            );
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
    let cases: [&[&str]; 4] = [
        &["whoami"],
        &["user", "list"],
        &["user", "add", "carol"],
        &["app", "list"],
    ];
    for (index, args) in cases.into_iter().enumerate() {
        let output = sandbox.command(args).output().expect("run hatid");
        assert_eq!(output.status.code(), Some(2), "command {index} exits 2");
        assert_eq!(
            stderr_text(&output),
            NOT_SIGNED_IN,
            "command {index} says not signed in"
        );
        assert_eq!(
            stdout_text(&output),
            "",
            "command {index} prints nothing on stdout"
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
    // The synthetic token is not one the server issued, so nothing is sent and the revocation is not confirmed.
    assert_eq!(
        stdout_text(&first),
        "Signed out.\nRemote revocation: not confirmed. The server may still accept the refresh token; the local sign-in was removed.\n"
    );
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

/// The list and the detail views carry the passkey status: as a table column, a `show` line, and a JSON field.
async fn user_passkey_status_on(backend: Backend) {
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

    let listed = run(sandbox.command(&["--json", "user", "list"])).await;
    assert_eq!(listed.status.code(), Some(0), "{}", stderr_text(&listed));
    let users = stdout_json(&listed);
    let users = users.as_array().expect("the user list is a JSON array");
    assert!(
        users
            .iter()
            .all(|user| user["needs_passkey_enrollment"] == false),
        "no user is awaiting a passkey before an issuer change"
    );

    let table = run(sandbox.command(&["user", "list"])).await;
    assert_eq!(table.status.code(), Some(0), "{}", stderr_text(&table));
    assert!(
        stdout_text(&table).contains("needs passkey"),
        "{}",
        stdout_text(&table)
    );

    let shown = run(sandbox.command(&["user", "show", "alice"])).await;
    assert_eq!(shown.status.code(), Some(0), "{}", stderr_text(&shown));
    assert!(
        stdout_text(&shown)
            .lines()
            .any(|line| line == "Needs passkey: no"),
        "{}",
        stdout_text(&shown)
    );
    assert_no_secrets(&shown, &tokens);

    let shown_json = run(sandbox.command(&["--json", "user", "show", "alice"])).await;
    assert_eq!(
        shown_json.status.code(),
        Some(0),
        "{}",
        stderr_text(&shown_json)
    );
    assert_eq!(stdout_json(&shown_json)["needs_passkey_enrollment"], false);
}

#[tokio::test]
async fn user_passkey_status() {
    user_passkey_status_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn user_passkey_status_postgres() {
    user_passkey_status_on(Backend::Postgres).await;
}

/// The enrollment link on the line the text output prints as `Enrollment link: <url>`.
fn printed_link(output: &Output) -> String {
    stdout_text(output)
        .lines()
        .find_map(|line| line.strip_prefix("Enrollment link: "))
        .map(str::to_owned)
        .expect("the text output names an enrollment link")
}

/// Whether `link` still opens the enrollment page. A spent, revoked or expired link gets 410.
async fn link_is_live(link: &str) -> bool {
    let status = reqwest::get(link).await.expect("GET the link").status();
    status == reqwest::StatusCode::OK
}

/// The ID of the listed user called `name`.
fn user_id_named(users: &Value, name: &str) -> String {
    users
        .as_array()
        .expect("the user list is a JSON array")
        .iter()
        .find(|user| user["username"] == name)
        .and_then(|user| user["id"].as_str())
        .expect("the user is listed")
        .to_owned()
}

async fn user_enrollment_links_on(backend: Backend) {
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
    let issuer = server.base.as_str().trim_end_matches('/').to_owned();
    let on_issuer = format!("{issuer}/enroll?token=");

    // Text `user add` prints the link, which is on the issuer and opens the enrollment page.
    let added = run(sandbox.command(&["user", "add", "carol"])).await;
    assert_eq!(added.status.code(), Some(0), "{}", stderr_text(&added));
    let first = printed_link(&added);
    assert!(first.starts_with(&on_issuer), "{issuer}");
    assert!(stdout_text(&added).contains("Created user carol."));
    assert!(stdout_text(&added).contains("It works once"));
    assert!(
        link_is_live(&first).await,
        "a new link opens the enrollment page"
    );
    assert_no_secrets(&added, &tokens);

    // `--json user add` exposes the same link as `enrollment_url`.
    let added_json = run(sandbox.command(&["--json", "user", "add", "dave"])).await;
    assert_eq!(
        added_json.status.code(),
        Some(0),
        "{}",
        stderr_text(&added_json)
    );
    let body = stdout_json(&added_json);
    assert_eq!(body["user"]["username"], "dave");
    assert_eq!(body["user"]["is_admin"], false);
    let dave_link = body["enrollment_url"]
        .as_str()
        .expect("JSON carries enrollment_url")
        .to_owned();
    assert!(
        dave_link.starts_with(&on_issuer),
        "the JSON enrollment link is on the issuer"
    );
    assert!(link_is_live(&dave_link).await);

    // `user enroll <username>` issues a fresh link and revokes the earlier one.
    let reissued = run(sandbox.command(&["user", "enroll", "carol"])).await;
    assert_eq!(
        reissued.status.code(),
        Some(0),
        "{}",
        stderr_text(&reissued)
    );
    let second = printed_link(&reissued);
    assert_ne!(second, first, "a reissue issues a new token");
    assert!(stdout_text(&reissued).contains("It expires at"));
    assert!(stdout_text(&reissued).contains("no longer works"));
    assert!(
        !link_is_live(&first).await,
        "the earlier link stops working"
    );
    assert!(link_is_live(&second).await);
    assert_no_secrets(&reissued, &tokens);

    // `--json user enroll --id <ID>` returns the link and its expiry.
    let listed = run(sandbox.command(&["--json", "user", "list"])).await;
    assert_eq!(listed.status.code(), Some(0), "{}", stderr_text(&listed));
    let users = stdout_json(&listed);
    let carol_id = user_id_named(&users, "carol");
    let by_id =
        run(sandbox.command(&["--json", "user", "enroll", "--id", carol_id.as_str()])).await;
    assert_eq!(by_id.status.code(), Some(0), "{}", stderr_text(&by_id));
    let json = stdout_json(&by_id);
    let third = json["enrollment_url"]
        .as_str()
        .expect("JSON carries enrollment_url")
        .to_owned();
    assert!(
        json["expires_at"].is_string(),
        "the reply carries expires_at"
    );
    assert!(!link_is_live(&second).await);
    assert!(link_is_live(&third).await);

    // `--username` for dave, and a positional ID that no username shares.
    let by_name = run(sandbox.command(&["user", "enroll", "--username", "dave"])).await;
    assert_eq!(by_name.status.code(), Some(0), "{}", stderr_text(&by_name));
    assert!(link_is_live(&printed_link(&by_name)).await);
    let by_positional_id = run(sandbox.command(&["user", "enroll", carol_id.as_str()])).await;
    assert_eq!(
        by_positional_id.status.code(),
        Some(0),
        "{}",
        stderr_text(&by_positional_id)
    );
    let fourth = printed_link(&by_positional_id);
    assert!(!link_is_live(&third).await);
    assert!(link_is_live(&fourth).await);

    refusals_and_collisions(&sandbox, &tokens, &carol_id, &fourth).await;
}

/// The refusals, and a two-user collision, after the links the test above issued.
async fn refusals_and_collisions(
    sandbox: &Sandbox,
    tokens: &TokenSet,
    carol_id: &str,
    fourth: &str,
) {
    let carol_id = carol_id.to_owned();
    let fourth = fourth.to_owned();
    // Refusals print an error, exit 1, and issue nothing.
    let unknown = run(sandbox.command(&["user", "enroll", "nobody"])).await;
    assert_eq!(unknown.status.code(), Some(1));
    assert!(
        stderr_text(&unknown).contains("no user named nobody"),
        "{}",
        stderr_text(&unknown)
    );
    let unknown_id = "00000000-0000-4000-8000-000000000001";
    let missing = run(sandbox.command(&["user", "enroll", "--id", unknown_id])).await;
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        stderr_text(&missing).contains("not_found"),
        "{}",
        stderr_text(&missing)
    );
    // Control characters in a name the operator typed are shown escaped, never raw.
    let escaped = run(sandbox.command(&["user", "enroll", "no\u{1b}[2Jbody"])).await;
    assert_eq!(escaped.status.code(), Some(1));
    let err = stderr_text(&escaped);
    assert!(!err.contains('\u{1b}'), "a raw escape byte was printed");
    assert!(err.contains("\\u{1b}"), "{err}");
    assert!(
        link_is_live(&fourth).await,
        "a refusal leaves carol's link alone"
    );

    // Two users, one whose username is carol's user ID. The positional form is refused, and the
    // two flags pick each account.
    let collide = run(sandbox.command(&["--json", "user", "add", carol_id.as_str()])).await;
    assert_eq!(collide.status.code(), Some(0), "{}", stderr_text(&collide));
    let ambiguous = run(sandbox.command(&["user", "enroll", carol_id.as_str()])).await;
    assert_eq!(
        ambiguous.status.code(),
        Some(1),
        "{}",
        stdout_text(&ambiguous)
    );
    let err = stderr_text(&ambiguous);
    assert!(err.contains("ambiguous"), "{err}");
    assert!(err.contains("--username") && err.contains("--id"), "{err}");
    assert!(
        stdout_text(&ambiguous).is_empty(),
        "no link is printed on a refusal"
    );
    assert!(
        link_is_live(&fourth).await,
        "a refused selector issues nothing"
    );

    let by_username =
        run(sandbox.command(&["--json", "user", "enroll", "--username", carol_id.as_str()])).await;
    assert_eq!(
        by_username.status.code(),
        Some(0),
        "{}",
        stderr_text(&by_username)
    );
    let shadow_link = stdout_json(&by_username)["enrollment_url"]
        .as_str()
        .expect("JSON carries enrollment_url")
        .to_owned();
    assert_ne!(shadow_link.as_str(), fourth.as_str());
    assert!(
        link_is_live(&shadow_link).await,
        "--username picks the username holder"
    );
    assert!(
        link_is_live(&fourth).await,
        "carol's own link is not touched"
    );

    let by_id_flag = run(sandbox.command(&["user", "enroll", "--id", carol_id.as_str()])).await;
    assert_eq!(
        by_id_flag.status.code(),
        Some(0),
        "{}",
        stderr_text(&by_id_flag)
    );
    let carol_fresh = printed_link(&by_id_flag);
    assert!(!link_is_live(&fourth).await, "--id reissues carol's link");
    assert!(link_is_live(&carol_fresh).await);
    assert!(
        link_is_live(&shadow_link).await,
        "the other account keeps its link"
    );
    assert_no_secrets(&by_id_flag, tokens);
}

#[tokio::test]
async fn user_enrollment_links() {
    user_enrollment_links_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn user_enrollment_links_postgres() {
    user_enrollment_links_on(Backend::Postgres).await;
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

        assert_no_secrets(&whoami, &tokens);
        assert_no_secrets(&logout, &tokens);
        assert_eq!(
            logout.status.code(),
            Some(0),
            "round {round}: {}",
            stderr_text(&logout)
        );
        // A whoami that already holds the access token refuses it with 401 once logout has ended the
        // refresh family, which the server does on revocation. Any other failure is a bug.
        let refused_after_revocation =
            whoami.status.code() == Some(1) && stderr_text(&whoami).contains("admin API error 401");
        assert!(
            matches!(whoami.status.code(), Some(0 | 2)) || refused_after_revocation,
            "round {round}: whoami exits 0, 2 or is refused after revocation, not {:?}: {}",
            whoami.status.code(),
            stderr_text(&whoami)
        );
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

/// The server refuses the refresh token presented to its token endpoint with `invalid_grant`.
async fn refresh_token_is_refused(server: &TestServer, refresh: &str) -> bool {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", "hatid-cli"),
        ])
        .finish();
    let response = reqwest::Client::new()
        .post(server.base.join("token").expect("the token endpoint URL"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("the token request");
    let status = response.status();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    status.is_client_error() && body["error"] == "invalid_grant"
}

/// A logout revokes the stored refresh token at the live server before it removes the sign-in. The
/// server then refuses that refresh token, and a second logout has nothing to revoke.
async fn logout_revokes_the_refresh_token_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = cli_login(&server, &browser).await;
    let refresh = tokens
        .refresh_token
        .clone()
        .expect("the sign-in has a refresh token");
    let sandbox = Sandbox::new();
    sandbox.write_config(server.base.as_str());
    let store = sandbox.token_store();
    store.save("default", &tokens).expect("store the sign-in");

    let output = run(sandbox.command(&["--json", "logout"])).await;

    assert_no_secrets(&output, &tokens);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_text(&output));
    assert_eq!(
        stdout_json(&output),
        json!({"profile": "default", "signed_out": true, "remote_revocation": "confirmed"})
    );
    assert!(store.load("default").expect("read the store").is_none());
    assert!(
        refresh_token_is_refused(&server, &refresh).await,
        "the server refuses the revoked refresh token"
    );

    let again = run(sandbox.command(&["--json", "logout"])).await;
    assert_eq!(again.status.code(), Some(0), "{}", stderr_text(&again));
    assert_eq!(stdout_json(&again)["remote_revocation"], "not_applicable");
}

/// An expired sign-in is revoked without a refresh: its refresh token is still ended at the server.
async fn logout_revokes_an_expired_sign_in_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = cli_login(&server, &browser).await;
    let refresh = tokens
        .refresh_token
        .clone()
        .expect("the sign-in has a refresh token");
    let sandbox = Sandbox::new();
    sandbox.write_config(server.base.as_str());
    sandbox
        .token_store()
        .save("default", &expired(&tokens))
        .expect("store an expired sign-in");

    let output = run(sandbox.command(&["logout"])).await;

    assert_no_secrets(&output, &tokens);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_text(&output));
    assert_eq!(
        stdout_text(&output),
        "Signed out.\nRemote revocation: confirmed by the server.\n"
    );
    assert!(
        refresh_token_is_refused(&server, &refresh).await,
        "the expired sign-in's refresh token is ended at the server"
    );
}

#[tokio::test]
async fn logout_revokes_the_refresh_token() {
    logout_revokes_the_refresh_token_on(Backend::Sqlite).await;
    logout_revokes_an_expired_sign_in_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn logout_revokes_the_refresh_token_postgres() {
    logout_revokes_the_refresh_token_on(Backend::Postgres).await;
    logout_revokes_an_expired_sign_in_on(Backend::Postgres).await;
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

/// The reset link on the line the text output prints as `Reset link: <url>`.
fn printed_reset_link(output: &Output) -> String {
    stdout_text(output)
        .lines()
        .find_map(|line| line.strip_prefix("Reset link: "))
        .map(str::to_owned)
        .expect("the text output names a reset link")
}

/// `user reset`: a reset link for an enrolled user, by username, by ID and positionally, with the
/// same selector refusals as `user enroll`. A reissue revokes the earlier reset link, and a refused
/// request issues nothing.
async fn user_reset_links_on(backend: Backend) {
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
    let issuer = server.base.as_str().trim_end_matches('/').to_owned();
    let on_reset = format!("{issuer}/reset?token=");

    let added = run(sandbox.command(&["--json", "user", "add", "carol"])).await;
    assert_eq!(added.status.code(), Some(0), "{}", stderr_text(&added));
    let carol_id = stdout_json(&added)["user"]["id"]
        .as_str()
        .expect("carol's ID")
        .to_owned();
    let carol: UserId = serde_json::from_value(Value::String(carol_id.clone())).expect("a user ID");

    // Carol has no passkey yet, so she gets an enrollment link and no reset link.
    let unenrolled = run(sandbox.command(&["user", "reset", "carol"])).await;
    assert_eq!(
        unenrolled.status.code(),
        Some(1),
        "{}",
        stderr_text(&unenrolled)
    );
    assert!(stdout_text(&unenrolled).is_empty(), "no link is printed");
    assert!(
        stderr_text(&unenrolled).contains("enrollment"),
        "{}",
        stderr_text(&unenrolled)
    );

    let _carol_passkey = enroll_user_passkey(&server, carol.clone()).await;

    // The text output names the link, says it works once, and says what opening it does.
    let first_run = run(sandbox.command(&["user", "reset", "carol"])).await;
    assert_eq!(
        first_run.status.code(),
        Some(0),
        "{}",
        stderr_text(&first_run)
    );
    let first = printed_reset_link(&first_run);
    assert!(first.starts_with(&on_reset), "reset link off issuer");
    assert!(stdout_text(&first_run).contains("It works once"));
    assert!(stdout_text(&first_run).contains("It expires at"));
    assert!(stdout_text(&first_run).contains("replaces every passkey and pair"));
    assert!(
        link_is_live(&first).await,
        "a new reset link opens the recovery page"
    );
    assert_no_secrets(&first_run, &tokens);

    // `--json --id` returns the link and its expiry, and revokes the earlier link.
    let by_id = run(sandbox.command(&["--json", "user", "reset", "--id", carol_id.as_str()])).await;
    assert_eq!(by_id.status.code(), Some(0), "{}", stderr_text(&by_id));
    let json = stdout_json(&by_id);
    let second = json["reset_url"]
        .as_str()
        .expect("JSON carries reset_url")
        .to_owned();
    assert!(
        json["expires_at"].is_string(),
        "the reply carries expires_at"
    );
    assert!(second.starts_with(&on_reset), "new reset link off issuer");
    assert!(
        !link_is_live(&first).await,
        "the earlier reset link stops working"
    );
    assert!(link_is_live(&second).await);
    assert_no_secrets(&by_id, &tokens);

    // `--username` names the same account.
    let by_name = run(sandbox.command(&["user", "reset", "--username", "carol"])).await;
    assert_eq!(by_name.status.code(), Some(0), "{}", stderr_text(&by_name));
    let third = printed_reset_link(&by_name);
    assert!(!link_is_live(&second).await);
    assert!(link_is_live(&third).await);

    // Refusals print an error, exit 1, and leave every live link alone.
    let unknown = run(sandbox.command(&["user", "reset", "nobody"])).await;
    assert_eq!(unknown.status.code(), Some(1));
    assert!(
        stderr_text(&unknown).contains("no user named nobody"),
        "{}",
        stderr_text(&unknown)
    );
    let missing = run(sandbox.command(&[
        "user",
        "reset",
        "--id",
        "00000000-0000-4000-8000-000000000001",
    ]))
    .await;
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        stderr_text(&missing).contains("not_found"),
        "{}",
        stderr_text(&missing)
    );
    assert!(link_is_live(&third).await, "a refusal issues nothing");

    reset_collisions(&server, &sandbox, &tokens, &carol_id, &third).await;
}

/// A user whose username is carol's ID: the positional form is refused, and each flag picks one
/// account. The other account gets its own link, and carol's is untouched.
async fn reset_collisions(
    server: &TestServer,
    sandbox: &Sandbox,
    tokens: &TokenSet,
    carol_id: &str,
    third: &str,
) {
    let third = third.to_owned();
    let collide = run(sandbox.command(&["--json", "user", "add", carol_id])).await;
    assert_eq!(collide.status.code(), Some(0), "{}", stderr_text(&collide));
    let shadow_id = stdout_json(&collide)["user"]["id"]
        .as_str()
        .expect("the colliding user's ID")
        .to_owned();
    let shadow: UserId = serde_json::from_value(Value::String(shadow_id)).expect("a user ID");
    let _shadow_passkey = enroll_user_passkey(server, shadow).await;

    let ambiguous = run(sandbox.command(&["user", "reset", carol_id])).await;
    assert_eq!(
        ambiguous.status.code(),
        Some(1),
        "{}",
        stdout_text(&ambiguous)
    );
    let err = stderr_text(&ambiguous);
    assert!(err.contains("ambiguous"), "{err}");
    assert!(err.contains("--username") && err.contains("--id"), "{err}");
    assert!(
        stdout_text(&ambiguous).is_empty(),
        "no link is printed on a refusal"
    );
    assert!(
        link_is_live(&third).await,
        "a refused selector issues nothing"
    );

    let shadow_run =
        run(sandbox.command(&["--json", "user", "reset", "--username", carol_id])).await;
    assert_eq!(
        shadow_run.status.code(),
        Some(0),
        "{}",
        stderr_text(&shadow_run)
    );
    let shadow_link = stdout_json(&shadow_run)["reset_url"]
        .as_str()
        .expect("JSON carries reset_url")
        .to_owned();
    assert_ne!(shadow_link, third);
    assert!(
        link_is_live(&shadow_link).await,
        "--username picks the username holder"
    );
    assert!(
        link_is_live(&third).await,
        "carol's own link is not touched"
    );

    let carol_run = run(sandbox.command(&["user", "reset", "--id", carol_id])).await;
    assert_eq!(
        carol_run.status.code(),
        Some(0),
        "{}",
        stderr_text(&carol_run)
    );
    let carol_fresh = printed_reset_link(&carol_run);
    assert!(!link_is_live(&third).await, "--id reissues carol's link");
    assert!(link_is_live(&carol_fresh).await);
    assert!(
        link_is_live(&shadow_link).await,
        "the other account keeps its link"
    );
    assert_no_secrets(&carol_run, tokens);
}

#[tokio::test]
async fn user_reset_links() {
    user_reset_links_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn user_reset_links_postgres() {
    user_reset_links_on(Backend::Postgres).await;
}

// ---- `hatid app` ----

/// The redirect every test application registers. `/authorize` is never followed, so it need not resolve.
const APP_REDIRECT: &str = "https://app.example.test/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// The scope the OIDC flows request.
const FLOW_SCOPE: &str = "openid offline_access";

/// The value after `prefix` on the line of `text` that starts with it.
fn line_value(text: &str, prefix: &str) -> String {
    text.lines()
        .find_map(|line| line.strip_prefix(prefix).map(str::to_owned))
        .unwrap_or_else(|| panic!("no line starts with {prefix:?}"))
}

/// A home whose stored sign-in is an administrator's sign-in to `server`.
async fn admin_sandbox(server: &TestServer, browser: &reqwest::Client) -> (Sandbox, TokenSet) {
    let tokens = cli_login(server, browser).await;
    let sandbox = Sandbox::new();
    sandbox.write_config(server.base.as_str());
    sandbox
        .token_store()
        .save("default", &tokens)
        .expect("store the sign-in");
    (sandbox, tokens)
}

/// Checks that no output stream contains `secret`. A failure names the stream only.
fn assert_no_app_secret(output: &Output, secret: &str, what: &str) {
    for (stream, bytes) in [("stdout", &output.stdout), ("stderr", &output.stderr)] {
        assert!(
            !String::from_utf8_lossy(bytes).contains(secret),
            "the {stream} of `{what}` contains a client secret"
        );
    }
}

/// The ID values of a JSON array of clients.
fn client_ids(list: &Value) -> Vec<String> {
    list.as_array()
        .expect("the client list is a JSON array")
        .iter()
        .filter_map(|client| client["id"].as_str().map(str::to_owned))
        .collect()
}

/// A usage error from clap exits 2 and names the problem on stderr.
fn assert_usage_error(output: &Output, what: &str) {
    assert_eq!(output.status.code(), Some(2), "{what}: the exit code is 2");
    assert!(
        stdout_text(output).is_empty(),
        "{what} prints nothing to stdout"
    );
}

/// A refusal from the server: exit 1, the status named on stderr, and nothing on stdout.
fn assert_api_refusal(output: &Output, status: u16, what: &str) {
    assert_eq!(output.status.code(), Some(1), "{what}: the exit code is 1");
    let expected = format!("error: admin API error {status}:");
    assert!(
        stderr_text(output).starts_with(&expected),
        "{what}: the refusal names the expected status"
    );
    assert!(
        stdout_text(output).is_empty(),
        "{what} prints nothing to stdout"
    );
}

/// The applications the lifecycle test works with: the confidential `Vault` and the public `Notes`.
struct Apps {
    vault_id: String,
    vault_secret: String,
    notes_id: String,
}

async fn app_lifecycle_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let (sandbox, tokens) = admin_sandbox(&server, &browser).await;

    let apps = create_apps(&sandbox, &tokens).await;
    read_apps(&sandbox, &apps).await;
    update_apps(&sandbox, &apps).await;
    let (new_secret, human_secret) = rotate_apps(&sandbox, &apps).await;
    protect_builtin(&sandbox).await;
    refuse_invalid_registrations(&sandbox).await;
    refuse_usage(&sandbox, &apps).await;
    delete_apps(&sandbox, &apps, &new_secret, &human_secret).await;
}

/// Registers a confidential `Vault` (the default type) and a public `Notes`. Checks what each prints.
async fn create_apps(sandbox: &Sandbox, tokens: &TokenSet) -> Apps {
    let vault = run(sandbox.command(&[
        "app",
        "add",
        "Vault",
        "--redirect",
        "https://vault.example.test/callback",
    ]))
    .await;
    assert_eq!(vault.status.code(), Some(0), "{}", stderr_text(&vault));
    let vault_text = stdout_text(&vault);
    let vault_id = line_value(&vault_text, "Client ID: ");
    let vault_secret = line_value(&vault_text, "Client secret: ");
    assert_eq!(
        vault_text.matches(&vault_secret).count(),
        1,
        "the secret is printed once"
    );
    assert!(
        vault_text.contains("shown once"),
        "the output says the secret is shown once"
    );
    assert_no_secrets(&vault, tokens);

    // A public application with explicit lists. Its JSON carries no secret, and skip_consent is true.
    let notes = run(sandbox.command(&[
        "--json",
        "app",
        "add",
        "Notes",
        "--type",
        "public",
        "--redirect",
        APP_REDIRECT,
        "--redirect",
        "http://127.0.0.1/callback",
        "--grant",
        "authorization_code",
        "--grant",
        "refresh_token",
        "--scope",
        "openid",
        "--scope",
        "offline_access",
    ]))
    .await;
    assert_eq!(notes.status.code(), Some(0), "{}", stderr_text(&notes));
    let notes_body = stdout_json(&notes);
    let notes_id = notes_body["client"]["id"]
        .as_str()
        .expect("the new client's ID")
        .to_owned();
    assert_eq!(notes_body["client"]["client_type"], "public");
    assert!(
        notes_body["client_secret"].is_null(),
        "the public application's JSON carries no secret"
    );
    assert_eq!(
        notes_body["client"]["redirect_uris"],
        json!([APP_REDIRECT, "http://127.0.0.1/callback"])
    );
    assert_eq!(
        notes_body["client"]["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(
        notes_body["client"]["scopes"],
        json!(["openid", "offline_access"])
    );
    assert_eq!(notes_body["client"]["skip_consent"], true);

    Apps {
        vault_id,
        vault_secret,
        notes_id,
    }
}

/// Lists and shows the applications. The JSON and the table carry no secret.
async fn read_apps(sandbox: &Sandbox, apps: &Apps) {
    let listed = run(sandbox.command(&["--json", "app", "list"])).await;
    assert_eq!(listed.status.code(), Some(0), "{}", stderr_text(&listed));
    let ids = client_ids(&stdout_json(&listed));
    for expected in [apps.vault_id.as_str(), apps.notes_id.as_str(), "hatid-cli"] {
        assert!(
            ids.iter().any(|id| id == expected),
            "the app list names every expected client"
        );
    }
    let listed_text = stdout_text(&listed);
    assert!(
        !listed_text.contains(&apps.vault_secret),
        "no secret in list"
    );
    assert!(
        !listed_text.contains("client_secret") && !listed_text.contains("secret_hash"),
        "no secret field in list"
    );
    let table = run(sandbox.command(&["app", "list"])).await;
    assert_eq!(table.status.code(), Some(0), "{}", stderr_text(&table));
    let table_text = stdout_text(&table);
    for name in ["Vault", "Notes", "hatid-cli"] {
        assert!(table_text.contains(name), "{table_text}");
    }
    assert_no_app_secret(&table, &apps.vault_secret, "app list");

    let shown = run(sandbox.command(&["--json", "app", "show", apps.vault_id.as_str()])).await;
    assert_eq!(shown.status.code(), Some(0), "{}", stderr_text(&shown));
    let shown_body = stdout_json(&shown);
    assert_eq!(shown_body["id"], apps.vault_id.as_str());
    assert_eq!(shown_body["name"], "Vault");
    assert_no_app_secret(&shown, &apps.vault_secret, "app show");
    let shown_text = run(sandbox.command(&["app", "show", apps.vault_id.as_str()])).await;
    assert_eq!(
        shown_text.status.code(),
        Some(0),
        "{}",
        stderr_text(&shown_text)
    );
    assert!(
        stdout_text(&shown_text).contains("Name: Vault"),
        "{}",
        stdout_text(&shown_text)
    );
}

/// Updates merge: only the named fields change, and a repeated list replaces that list. Consent toggles
/// alone change only the consent setting.
async fn update_apps(sandbox: &Sandbox, apps: &Apps) {
    let renamed = run(sandbox.command(&[
        "--json",
        "app",
        "update",
        apps.vault_id.as_str(),
        "--name",
        "Vault Two",
        "--redirect",
        "https://vault.example.test/callback",
        "--redirect",
        "https://vault.example.test/second",
    ]))
    .await;
    assert_eq!(renamed.status.code(), Some(0), "{}", stderr_text(&renamed));
    let renamed_body = stdout_json(&renamed);
    assert_eq!(renamed_body["name"], "Vault Two");
    assert_eq!(renamed_body["client_type"], "confidential");
    assert_eq!(
        renamed_body["redirect_uris"],
        json!([
            "https://vault.example.test/callback",
            "https://vault.example.test/second"
        ])
    );
    assert_eq!(
        renamed_body["grant_types"],
        json!(["authorization_code", "refresh_token"]),
        "an update that names no grant keeps the grants"
    );
    assert_eq!(renamed_body["skip_consent"], true);

    let scoped = run(sandbox.command(&[
        "--json",
        "app",
        "update",
        apps.vault_id.as_str(),
        "--scope",
        "openid",
    ]))
    .await;
    assert_eq!(scoped.status.code(), Some(0), "{}", stderr_text(&scoped));
    let scoped_body = stdout_json(&scoped);
    assert_eq!(scoped_body["scopes"], json!(["openid"]));
    assert_eq!(scoped_body["name"], "Vault Two", "the name is kept");
    assert_eq!(
        scoped_body["redirect_uris"], renamed_body["redirect_uris"],
        "the redirects are kept"
    );

    let consent = run(sandbox.command(&[
        "--json",
        "app",
        "update",
        apps.vault_id.as_str(),
        "--require-consent",
    ]))
    .await;
    assert_eq!(consent.status.code(), Some(0), "{}", stderr_text(&consent));
    assert_eq!(stdout_json(&consent)["skip_consent"], false);
    let restored = run(sandbox.command(&[
        "--json",
        "app",
        "update",
        apps.vault_id.as_str(),
        "--skip-consent",
    ]))
    .await;
    assert_eq!(
        restored.status.code(),
        Some(0),
        "{}",
        stderr_text(&restored)
    );
    assert_eq!(stdout_json(&restored)["skip_consent"], true);
    assert_no_app_secret(&restored, &apps.vault_secret, "app update");
}

/// Rotation shows the new secret once, and the old one is gone from every later output. A public application
/// has no secret to rotate. Returns the JSON secret and the text secret.
async fn rotate_apps(sandbox: &Sandbox, apps: &Apps) -> (String, String) {
    let rotated =
        run(sandbox.command(&["--json", "app", "rotate-secret", apps.vault_id.as_str()])).await;
    assert_eq!(rotated.status.code(), Some(0), "{}", stderr_text(&rotated));
    let rotated_body = stdout_json(&rotated);
    let new_secret = rotated_body["client_secret"]
        .as_str()
        .expect("a rotation returns the new secret")
        .to_owned();
    assert_ne!(new_secret, apps.vault_secret);
    assert_eq!(rotated_body["client"]["id"], apps.vault_id.as_str());
    assert!(
        rotated_body["client"].get("client_secret").is_none(),
        "the client object carries no secret"
    );
    let after = run(sandbox.command(&["app", "list"])).await;
    assert_no_app_secret(&after, &apps.vault_secret, "app list after rotation");
    assert_no_app_secret(&after, &new_secret, "app list after rotation");

    let human_rotated =
        run(sandbox.command(&["app", "rotate-secret", apps.vault_id.as_str()])).await;
    assert_eq!(
        human_rotated.status.code(),
        Some(0),
        "{}",
        stderr_text(&human_rotated)
    );
    let human_secret = line_value(&stdout_text(&human_rotated), "Client secret: ");
    assert_eq!(
        stdout_text(&human_rotated).matches(&human_secret).count(),
        1,
        "the human rotation prints its secret once"
    );

    let public_rotate =
        run(sandbox.command(&["app", "rotate-secret", apps.notes_id.as_str()])).await;
    assert_api_refusal(&public_rotate, 409, "rotating a public application");
    (new_secret, human_secret)
}

/// The built-in client is shown, and every mutation of it is refused without a change.
async fn protect_builtin(sandbox: &Sandbox) {
    let before = run(sandbox.command(&["--json", "app", "show", "hatid-cli"])).await;
    assert_eq!(before.status.code(), Some(0), "{}", stderr_text(&before));
    let before_body = stdout_json(&before);
    let update = run(sandbox.command(&["app", "update", "hatid-cli", "--name", "Renamed"])).await;
    assert_api_refusal(&update, 409, "updating the built-in client");
    let rotate = run(sandbox.command(&["app", "rotate-secret", "hatid-cli"])).await;
    assert_api_refusal(&rotate, 409, "rotating the built-in client");
    let delete = run(sandbox.command(&["app", "delete", "hatid-cli"])).await;
    assert_api_refusal(&delete, 409, "deleting the built-in client");
    let after = run(sandbox.command(&["--json", "app", "show", "hatid-cli"])).await;
    assert_eq!(
        stdout_json(&after),
        before_body,
        "the built-in client is unchanged"
    );
}

/// Invalid registrations are refused with 422 and create nothing. Explicit admin scope is accepted when
/// named, and `--require-consent` is stored and explained.
async fn refuse_invalid_registrations(sandbox: &Sandbox) {
    let bad_redirect =
        run(sandbox.command(&["app", "add", "Bad", "--redirect", "http://example.test/cb"])).await;
    assert_api_refusal(&bad_redirect, 422, "a non-loopback cleartext redirect");
    let bad_grant = run(sandbox.command(&[
        "app",
        "add",
        "Bad",
        "--redirect",
        APP_REDIRECT,
        "--grant",
        "implicit",
    ]))
    .await;
    assert_api_refusal(&bad_grant, 422, "an unsupported grant");
    let bad_scope = run(sandbox.command(&[
        "app",
        "add",
        "Bad",
        "--redirect",
        APP_REDIRECT,
        "--scope",
        "bogus",
    ]))
    .await;
    assert_api_refusal(&bad_scope, 422, "an unknown scope");
    let still_listed = run(sandbox.command(&["--json", "app", "list"])).await;
    assert_eq!(stdout_json(&still_listed).as_array().map(Vec::len), Some(3));

    let ops = run(sandbox.command(&[
        "--json",
        "app",
        "add",
        "Ops",
        "--redirect",
        APP_REDIRECT,
        "--scope",
        "openid",
        "--scope",
        "hatid:admin",
    ]))
    .await;
    assert_eq!(ops.status.code(), Some(0), "{}", stderr_text(&ops));
    assert!(
        stdout_json(&ops)["client"]["scopes"]
            .as_array()
            .expect("scopes")
            .iter()
            .any(|scope| scope == "hatid:admin"),
        "the new application lists the hatid:admin scope"
    );

    let strict = run(sandbox.command(&[
        "app",
        "add",
        "Strict",
        "--redirect",
        APP_REDIRECT,
        "--require-consent",
    ]))
    .await;
    assert_eq!(strict.status.code(), Some(0), "{}", stderr_text(&strict));
    assert!(
        stdout_text(&strict)
            .contains("Skip consent: no. Consent is required for each authorization"),
        "the strict application output says consent is required for each authorization"
    );
}

/// Usage errors are caught before any request: exit 2.
async fn refuse_usage(sandbox: &Sandbox, apps: &Apps) {
    assert_usage_error(
        &run(sandbox.command(&["app", "add", "NoRedirect"])).await,
        "add without a redirect",
    );
    assert_usage_error(
        &run(sandbox.command(&[
            "app",
            "add",
            "BadType",
            "--redirect",
            APP_REDIRECT,
            "--type",
            "bogus",
        ]))
        .await,
        "an unknown type",
    );
    assert_usage_error(
        &run(sandbox.command(&["app", "update", apps.vault_id.as_str()])).await,
        "an update that names no field",
    );
    assert_usage_error(
        &run(sandbox.command(&["app", "show"])).await,
        "show without an ID",
    );
}

/// Delete: a public application is removed, and a second delete or a show reports 404. The final list keeps
/// the confidential application and carries neither secret.
async fn delete_apps(sandbox: &Sandbox, apps: &Apps, new_secret: &str, human_secret: &str) {
    let temp = run(sandbox.command(&[
        "app",
        "add",
        "Temp",
        "--type",
        "public",
        "--redirect",
        APP_REDIRECT,
    ]))
    .await;
    assert_eq!(temp.status.code(), Some(0), "{}", stderr_text(&temp));
    assert!(
        !stdout_text(&temp).contains("Client secret:"),
        "a public application prints no secret: {}",
        stdout_text(&temp)
    );
    let temp_id = line_value(&stdout_text(&temp), "Client ID: ");
    let deleted = run(sandbox.command(&["app", "delete", temp_id.as_str()])).await;
    assert_eq!(deleted.status.code(), Some(0), "{}", stderr_text(&deleted));
    assert_api_refusal(
        &run(sandbox.command(&["app", "show", temp_id.as_str()])).await,
        404,
        "showing a deleted application",
    );
    assert_api_refusal(
        &run(sandbox.command(&["app", "delete", temp_id.as_str()])).await,
        404,
        "deleting twice",
    );
    let deleted_json =
        run(sandbox.command(&["--json", "app", "delete", apps.notes_id.as_str()])).await;
    assert_eq!(
        deleted_json.status.code(),
        Some(0),
        "{}",
        stderr_text(&deleted_json)
    );
    assert_eq!(
        stdout_json(&deleted_json),
        json!({"id": apps.notes_id, "deleted": true})
    );
    let final_list = run(sandbox.command(&["--json", "app", "list"])).await;
    let final_ids = client_ids(&stdout_json(&final_list));
    assert!(
        !final_ids.contains(&apps.notes_id) && !final_ids.contains(&temp_id),
        "{final_ids:?}"
    );
    assert!(final_ids.contains(&apps.vault_id), "{final_ids:?}");
    assert_no_app_secret(&final_list, new_secret, "app list after delete");
    assert_no_app_secret(&final_list, human_secret, "app list after delete");
}

#[tokio::test]
async fn app_lifecycle() {
    app_lifecycle_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn app_lifecycle_postgres() {
    app_lifecycle_on(Backend::Postgres).await;
}

/// Authorizes `client_id` as the signed-in `browser` and returns the code the redirect carries, if any.
async fn code_for(
    server: &TestServer,
    browser: &reqwest::Client,
    client_id: &str,
    redirect: &str,
    scope: &str,
) -> Option<String> {
    let mut url = server.base.join("authorize").expect("the authorize path");
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("scope", scope),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let response = browser.get(url).send().await.expect("send /authorize");
    if response.status() != reqwest::StatusCode::FOUND {
        return None;
    }
    let location = response
        .headers()
        .get("location")?
        .to_str()
        .ok()?
        .to_owned();
    let target = url::Url::parse(&location).ok()?;
    if !target.as_str().starts_with(redirect) {
        return None;
    }
    target
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
}

/// Posts a form to `/token`. `basic` is the `Authorization` value, for a confidential client.
async fn token_at(
    server: &TestServer,
    basic: Option<String>,
    pairs: &[(&str, &str)],
) -> (reqwest::StatusCode, Value) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let mut request = reqwest::Client::new()
        .post(server.base.join("token").expect("the token path"))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(body);
    if let Some(value) = basic {
        request = request.header(reqwest::header::AUTHORIZATION, value);
    }
    let response = request.send().await.expect("send /token");
    let status = response.status();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    (status, body)
}

fn basic_for(client_id: &str, secret: &str) -> String {
    use base64::Engine as _;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"))
    )
}

async fn app_clients_authorize_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let (sandbox, _tokens) = admin_sandbox(&server, &browser).await;

    public_client_flow(&server, &browser, &sandbox).await;
    confidential_client_flow(&server, &browser, &sandbox).await;

    // A client that requires consent: every authorization stops at its consent page, and only the user's
    // decision there issues a code or a denial.
    let strict = run(sandbox.command(&[
        "--json",
        "app",
        "add",
        "Strict",
        "--redirect",
        APP_REDIRECT,
        "--require-consent",
    ]))
    .await;
    assert_eq!(strict.status.code(), Some(0), "{}", stderr_text(&strict));
    let strict_json = stdout_json(&strict);
    let strict_id = strict_json["client"]["id"]
        .as_str()
        .expect("the strict client's ID")
        .to_owned();
    let strict_secret = strict_json["client_secret"]
        .as_str()
        .expect("the strict client's one-time secret")
        .to_owned();
    consent_required_flow(&server, &browser, &strict_id, &strict_secret).await;
}

/// Starts an authorization for `client_id` and returns the consent form's action. Before the decision the
/// answer is a local consent path with no code, no state and no redirect to the application. The page is
/// then fetched with the signed-in browser's session.
async fn open_consent(server: &TestServer, browser: &reqwest::Client, client_id: &str) -> String {
    let (status, location) =
        authorize_location(server, browser, client_id, APP_REDIRECT, FLOW_SCOPE).await;
    assert_eq!(
        status,
        reqwest::StatusCode::FOUND,
        "a client that requires consent is sent to its consent page"
    );
    let consent = location.expect("the consent redirect has a location");
    assert!(
        consent.starts_with("/consent/")
            && !consent.contains("code=")
            && !consent.contains("state="),
        "the consent redirect is the local consent path, with no code or state"
    );

    let page = browser
        .get(server.base.join(&consent).expect("the consent path"))
        .send()
        .await
        .expect("send the consent page");
    assert_eq!(
        page.status(),
        reqwest::StatusCode::OK,
        "the consent page loads with the session cookie"
    );
    let html = page.text().await.expect("the consent page body");
    assert!(
        html.contains("Allow Strict to use your account?"),
        "the consent page names the application"
    );
    let action = form_action(&html);
    assert_eq!(action, consent, "the consent form posts to its own path");
    action
}

/// A client that requires consent is authorized only by the user's decision on its consent page. Allow issues a
/// code that redeems with the client secret, and a second decision on that request is refused with no redirect.
/// A new request that is denied returns `access_denied` with the same state and no code. The assertions name
/// the step only, so no URL, body, code or token is printed.
async fn consent_required_flow(
    server: &TestServer,
    browser: &reqwest::Client,
    client_id: &str,
    secret: &str,
) {
    let action = open_consent(server, browser, client_id).await;

    let allowed = decision_target(&decide(server, browser, &action, "approve").await);
    assert!(
        query_value(&allowed, "error").is_none(),
        "an approval carries no error"
    );
    assert_eq!(
        query_value(&allowed, "state").as_deref(),
        Some("xyz"),
        "an approval returns the exact state"
    );
    let code = query_value(&allowed, "code").expect("an approval carries a code");
    let (status, issued) = token_at(
        server,
        Some(basic_for(client_id, secret)),
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", APP_REDIRECT),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the approved code redeems with the client secret"
    );
    assert!(
        issued["access_token"].is_string(),
        "the redemption issues an access token"
    );

    let replay = decide(server, browser, &action, "approve").await;
    assert_eq!(
        replay.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "a second decision on the same request is refused"
    );
    assert!(
        replay.headers().get("location").is_none(),
        "a refused decision has no redirect"
    );

    let action = open_consent(server, browser, client_id).await;
    let denied = decision_target(&decide(server, browser, &action, "deny").await);
    assert_eq!(
        query_value(&denied, "error").as_deref(),
        Some("access_denied"),
        "a denial returns access_denied"
    );
    assert_eq!(
        query_value(&denied, "state").as_deref(),
        Some("xyz"),
        "a denial returns the exact state"
    );
    assert!(
        query_value(&denied, "code").is_none(),
        "a denial carries no code"
    );
}

/// What `/authorize` answers for `client_id` as the signed-in `browser`: the status and the `Location`, if any.
async fn authorize_location(
    server: &TestServer,
    browser: &reqwest::Client,
    client_id: &str,
    redirect: &str,
    scope: &str,
) -> (reqwest::StatusCode, Option<String>) {
    let mut url = server.base.join("authorize").expect("the authorize path");
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("scope", scope),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let response = browser.get(url).send().await.expect("send /authorize");
    let status = response.status();
    let location = response
        .headers()
        .get("location")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    (status, location)
}

/// Posts a consent decision to `action` from the server's own origin, as the consent form does.
async fn decide(
    server: &TestServer,
    browser: &reqwest::Client,
    action: &str,
    decision: &str,
) -> reqwest::Response {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("decision", decision)
        .finish();
    browser
        .post(server.base.join(action).expect("the consent path"))
        .header(
            reqwest::header::ORIGIN,
            server.base.origin().ascii_serialization(),
        )
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(body)
        .send()
        .await
        .expect("send the consent decision")
}

/// The redirect a decision returns. It must be a `302` to the registered redirect URI.
fn decision_target(response: &reqwest::Response) -> url::Url {
    assert_eq!(
        response.status(),
        reqwest::StatusCode::FOUND,
        "a decision redirects to the application"
    );
    let location = response
        .headers()
        .get("location")
        .and_then(|value| value.to_str().ok())
        .expect("a decision names its redirect")
        .to_owned();
    let target = url::Url::parse(&location).expect("the decision redirect is an absolute URL");
    assert!(
        target.as_str().starts_with(APP_REDIRECT),
        "the decision returns to the registered redirect"
    );
    target
}

fn query_value(target: &url::Url, key: &str) -> Option<String> {
    target
        .query_pairs()
        .find_map(|(name, value)| (name == key).then(|| value.into_owned()))
}

/// The consent form's action, read from its attribute. The page itself is never printed.
fn form_action(html: &str) -> String {
    const MARK: &str = "action=\"";
    let start = html.find(MARK).expect("the consent page has a form") + MARK.len();
    let length = html[start..].find('"').expect("the form action is quoted");
    html[start..start + length].to_owned()
}

/// A public application, made by the CLI, completes code, PKCE, and refresh through `/authorize` and
/// `/token`. An unregistered redirect gets no code.
async fn public_client_flow(server: &TestServer, browser: &reqwest::Client, sandbox: &Sandbox) {
    let notes = run(sandbox.command(&[
        "--json",
        "app",
        "add",
        "Notes",
        "--type",
        "public",
        "--redirect",
        APP_REDIRECT,
        "--scope",
        "openid",
        "--scope",
        "offline_access",
    ]))
    .await;
    assert_eq!(notes.status.code(), Some(0), "{}", stderr_text(&notes));
    let notes_id = stdout_json(&notes)["client"]["id"]
        .as_str()
        .expect("the public client's ID")
        .to_owned();
    let code = code_for(server, browser, &notes_id, APP_REDIRECT, FLOW_SCOPE)
        .await
        .expect("the CLI-made public client gets a code");
    let (status, issued) = token_at(
        server,
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", APP_REDIRECT),
            ("code_verifier", VERIFIER),
            ("client_id", notes_id.as_str()),
        ],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the public client code redeems"
    );
    assert!(issued["access_token"].is_string());
    let refresh_token = issued["refresh_token"]
        .as_str()
        .expect("offline_access grants a refresh token")
        .to_owned();
    let (status, _) = token_at(
        server,
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", notes_id.as_str()),
        ],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "the refresh token redeems");

    assert!(
        code_for(
            server,
            browser,
            &notes_id,
            "https://evil.example.test/cb",
            FLOW_SCOPE
        )
        .await
        .is_none(),
        "an unregistered redirect is never given a code"
    );
}

/// A confidential application: its secret authenticates the code, and a rotation refuses the old one.
async fn confidential_client_flow(
    server: &TestServer,
    browser: &reqwest::Client,
    sandbox: &Sandbox,
) {
    let vault = run(sandbox.command(&[
        "app",
        "add",
        "Vault",
        "--redirect",
        APP_REDIRECT,
        "--scope",
        "openid",
        "--scope",
        "offline_access",
    ]))
    .await;
    assert_eq!(vault.status.code(), Some(0), "{}", stderr_text(&vault));
    let vault_text = stdout_text(&vault);
    let vault_id = line_value(&vault_text, "Client ID: ");
    let old_secret = line_value(&vault_text, "Client secret: ");

    let code = code_for(server, browser, &vault_id, APP_REDIRECT, FLOW_SCOPE)
        .await
        .expect("the confidential client gets a code");
    let (status, _) = token_at(
        server,
        Some(basic_for(&vault_id, &old_secret)),
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", APP_REDIRECT),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the confidential client code redeems with the old secret"
    );

    let rotated =
        run(sandbox.command(&["--json", "app", "rotate-secret", vault_id.as_str()])).await;
    assert_eq!(rotated.status.code(), Some(0), "{}", stderr_text(&rotated));
    let new_secret = stdout_json(&rotated)["client_secret"]
        .as_str()
        .expect("the new secret")
        .to_owned();

    let held = code_for(server, browser, &vault_id, APP_REDIRECT, FLOW_SCOPE)
        .await
        .expect("a fresh code after rotation");
    let (status, refused) = token_at(
        server,
        Some(basic_for(&vault_id, &old_secret)),
        &[
            ("grant_type", "authorization_code"),
            ("code", held.as_str()),
            ("redirect_uri", APP_REDIRECT),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::UNAUTHORIZED,
        "the old secret is refused after rotation"
    );
    assert_eq!(
        refused["error"], "invalid_client",
        "the refusal names invalid_client"
    );
    let (status, _) = token_at(
        server,
        Some(basic_for(&vault_id, &new_secret)),
        &[
            ("grant_type", "authorization_code"),
            ("code", held.as_str()),
            ("redirect_uri", APP_REDIRECT),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the new secret redeems the code"
    );
}

#[tokio::test]
async fn app_clients_authorize() {
    app_clients_authorize_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn app_clients_authorize_postgres() {
    app_clients_authorize_on(Backend::Postgres).await;
}

// ---- user lifecycle: show, update, enable, disable and delete ----

/// Creates a user with `add_args` after `user add`, and returns its ID.
async fn add_user(sandbox: &Sandbox, add_args: &[&str]) -> String {
    let mut args = vec!["user", "add"];
    args.extend_from_slice(add_args);
    let added = run(sandbox.command(&args)).await;
    assert_eq!(added.status.code(), Some(0), "{}", stderr_text(&added));
    listed_id(sandbox, add_args[0]).await
}

/// The ID of the user `name`, as `user list --json` names it.
async fn listed_id(sandbox: &Sandbox, name: &str) -> String {
    let listed = run(sandbox.command(&["--json", "user", "list"])).await;
    assert_eq!(listed.status.code(), Some(0), "{}", stderr_text(&listed));
    user_id_named(&stdout_json(&listed), name)
}

/// Makes the user `user_id` a usable administrator: a member of the built-in group with a passkey.
/// The typed client does this, since the group commands are not part of this checkpoint.
async fn make_usable_admin(server: &TestServer, tokens: &TokenSet, user_id: &str) {
    let admin = AdminClient::new(server.base.clone(), tokens.access_token.clone());
    let groups = admin.list_groups().await.expect("list the groups");
    let built_in = groups
        .iter()
        .find(|group| group.built_in)
        .expect("the built-in group is listed");
    let id: UserId = serde_json::from_value(json!(user_id)).expect("a user ID");
    admin
        .add_group_member(&built_in.id, &id)
        .await
        .expect("add the member");
    let _passkey = enroll_user_passkey(server, id).await;
}

async fn user_lifecycle_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let (sandbox, tokens) = admin_sandbox(&server, &browser).await;
    let bob_id = add_user(
        &sandbox,
        &["bob", "--email", "bob@example.test", "--name", "Bob"],
    )
    .await;

    show_on(&sandbox, &tokens, &bob_id).await;
    let holder_id = collision_on(&sandbox, &bob_id).await;
    update_on(&sandbox, &tokens, &bob_id).await;
    lifecycle_on(&server, &sandbox, &tokens, &bob_id).await;
    delete_on(&sandbox, &tokens).await;
    selector_refusals_on(&sandbox, &bob_id, &holder_id).await;
    no_sign_in_on(&server, &bob_id).await;
}

/// `show` in JSON and text, by each selector. A user created with an address is verified.
async fn show_on(sandbox: &Sandbox, tokens: &TokenSet, bob_id: &str) {
    let by_name = run(sandbox.command(&["--json", "user", "show", "bob"])).await;
    assert_eq!(by_name.status.code(), Some(0), "{}", stderr_text(&by_name));
    let body = stdout_json(&by_name);
    assert_eq!(body["id"], bob_id);
    assert_eq!(body["username"], "bob");
    assert_eq!(body["email"], "bob@example.test");
    assert_eq!(body["email_verified"], true);
    assert_eq!(body["enabled"], true);
    assert_no_secrets(&by_name, tokens);

    for (index, args) in [
        vec!["--json", "user", "show", "--username", "bob"],
        vec!["--json", "user", "show", "--id", bob_id],
        vec!["--json", "user", "show", bob_id],
    ]
    .into_iter()
    .enumerate()
    {
        let again = run(sandbox.command(&args)).await;
        assert_eq!(again.status.code(), Some(0), "command {index} exits 0");
        assert_eq!(
            stdout_json(&again),
            body,
            "command {index} names the same user"
        );
    }

    let text = run(sandbox.command(&["user", "show", "bob"])).await;
    assert_eq!(text.status.code(), Some(0), "{}", stderr_text(&text));
    let out = stdout_text(&text);
    assert!(out.contains("Username: bob"), "user show names the user");
    assert!(
        out.contains("Email verified: yes"),
        "user show says the email is verified"
    );
    assert!(
        out.contains("Enabled: yes"),
        "user show says the user is enabled"
    );

    let table = run(sandbox.command(&["user", "list"])).await;
    let listed = stdout_text(&table);
    assert!(
        listed.contains("enabled") && listed.contains("email verified"),
        "the list shows the enabled and verification columns: {listed}"
    );
}

/// A second user whose username is `bob`'s ID. The positional text names two users, so every
/// mutation that takes it is refused and changes nothing. The two flags pick each account.
/// Returns the holder's ID.
async fn collision_on(sandbox: &Sandbox, bob_id: &str) -> String {
    let holder_id = add_user(sandbox, &[bob_id]).await;
    assert_ne!(holder_id, bob_id);

    let commands: [&[&str]; 4] = [
        &["user", "show", bob_id],
        &["user", "update", bob_id, "--name", "Changed"],
        &["user", "disable", bob_id],
        &["user", "delete", bob_id],
    ];
    for (index, args) in commands.into_iter().enumerate() {
        let refused = run(sandbox.command(args)).await;
        assert_eq!(
            refused.status.code(),
            Some(1),
            "ambiguous command {index} exits 1"
        );
        assert!(
            stderr_text(&refused).contains("ambiguous"),
            "ambiguous command {index} says so"
        );
        assert!(
            stdout_text(&refused).is_empty(),
            "ambiguous command {index} prints nothing"
        );
    }

    let by_username = run(sandbox.command(&["--json", "user", "show", "--username", bob_id])).await;
    assert_eq!(by_username.status.code(), Some(0));
    assert_eq!(stdout_json(&by_username)["id"], holder_id.as_str());

    let by_id = run(sandbox.command(&["--json", "user", "show", "--id", bob_id])).await;
    assert_eq!(by_id.status.code(), Some(0));
    let bob = stdout_json(&by_id);
    assert_eq!(bob["id"], bob_id);
    assert_eq!(
        bob["display_name"], "Bob",
        "the refused update changed nothing"
    );
    holder_id
}

/// Updates: each field by its flag, the explicit selector, the JSON and text replies, the null and absent
/// distinction, and the refusals (validation, conflict, and the flag conflicts that exit 2).
async fn update_on(sandbox: &Sandbox, tokens: &TokenSet, bob_id: &str) {
    let renamed = run(sandbox.command(&[
        "--json",
        "user",
        "update",
        "--id",
        bob_id,
        "--new-username",
        "bobby",
        "--name",
        "Bobby",
    ]))
    .await;
    assert_eq!(renamed.status.code(), Some(0), "{}", stderr_text(&renamed));
    let body = stdout_json(&renamed);
    assert_eq!(body["username"], "bobby");
    assert_eq!(body["display_name"], "Bobby");
    assert_eq!(body["email_verified"], true, "an omitted flag keeps it");
    assert_no_secrets(&renamed, tokens);

    let old_name = run(sandbox.command(&["user", "show", "bob"])).await;
    assert_eq!(old_name.status.code(), Some(1), "the old name is gone");

    let cleared = run(sandbox.command(&[
        "user",
        "update",
        "--username",
        "bobby",
        "--clear-name",
        "--unverify-email",
    ]))
    .await;
    assert_eq!(cleared.status.code(), Some(0), "{}", stderr_text(&cleared));
    let out = stdout_text(&cleared);
    assert!(
        out.contains("Updated user bobby."),
        "the update reply names the update"
    );
    assert!(
        out.contains("Display name: -"),
        "the show reply clears the display name"
    );
    assert!(
        out.contains("Email verified: no"),
        "the show reply says the email is unverified"
    );

    let escaped =
        run(sandbox.command(&["user", "update", "bobby", "--name", "Bo\u{1b}[2Jby"])).await;
    assert_eq!(escaped.status.code(), Some(0), "{}", stderr_text(&escaped));
    assert!(
        !stdout_text(&escaped).contains('\u{1b}'),
        "a raw escape byte was printed"
    );
    assert!(
        stdout_text(&escaped).contains("\\u{1b}"),
        "{}",
        stdout_text(&escaped)
    );
    assert!(!stderr_text(&escaped).contains('\u{1b}'));

    // Verification with no address is refused. Clearing the address unverifies it.
    assert_api_refusal(
        &run(sandbox.command(&["user", "update", "bobby", "--clear-email", "--verify-email"]))
            .await,
        422,
        "verifying with no address",
    );
    let cleared_email =
        run(sandbox.command(&["--json", "user", "update", "bobby", "--clear-email"])).await;
    assert_eq!(
        cleared_email.status.code(),
        Some(0),
        "{}",
        stderr_text(&cleared_email)
    );
    let body = stdout_json(&cleared_email);
    assert_eq!(body["email"], json!(null));
    assert_eq!(body["email_verified"], false);

    // A new address is verified unless the flag says otherwise, and repeating the change is not an error.
    for _ in 0..2 {
        let set = run(sandbox.command(&[
            "--json",
            "user",
            "update",
            "bobby",
            "--email",
            "new@example.test",
        ]))
        .await;
        assert_eq!(set.status.code(), Some(0), "{}", stderr_text(&set));
        let body = stdout_json(&set);
        assert_eq!(body["email"], "new@example.test");
        assert_eq!(body["email_verified"], true);
    }

    update_refusals_on(sandbox, bob_id).await;
}

/// The refusals of an update: a bad username, a taken one, the flag conflicts, and the stored result.
async fn update_refusals_on(sandbox: &Sandbox, bob_id: &str) {
    assert_api_refusal(
        &run(sandbox.command(&["user", "update", "bobby", "--new-username", "Not Valid"])).await,
        422,
        "an invalid username",
    );
    assert_api_refusal(
        &run(sandbox.command(&["user", "update", "bobby", "--new-username", "alice"])).await,
        409,
        "a username another user holds",
    );

    assert_usage_error(
        &run(sandbox.command(&["user", "update", "bobby"])).await,
        "an update that names no field",
    );
    for (index, args) in [
        vec![
            "user",
            "update",
            "bobby",
            "--email",
            "a@example.test",
            "--clear-email",
        ],
        vec!["user", "update", "bobby", "--name", "A", "--clear-name"],
        vec![
            "user",
            "update",
            "bobby",
            "--verify-email",
            "--unverify-email",
        ],
        vec![
            "user",
            "update",
            "--username",
            "bobby",
            "--id",
            bob_id,
            "--name",
            "A",
        ],
    ]
    .into_iter()
    .enumerate()
    {
        assert_usage_error(
            &run(sandbox.command(&args)).await,
            &format!("command {index}"),
        );
    }

    let shown = run(sandbox.command(&["--json", "user", "show", "--id", bob_id])).await;
    assert_eq!(shown.status.code(), Some(0), "{}", stderr_text(&shown));
    let body = stdout_json(&shown);
    assert_eq!(body["username"], "bobby");
    assert_eq!(body["email"], "new@example.test");
    assert_eq!(body["email_verified"], true);
    assert_eq!(body["display_name"], "Bo\u{1b}[2Jby");
}

/// Disable and enable, their idempotence, the last usable administrator, and a disabled user's enrollment.
async fn lifecycle_on(server: &TestServer, sandbox: &Sandbox, tokens: &TokenSet, bob_id: &str) {
    // Bob becomes a second usable administrator, so disabling bob is allowed while alice remains.
    make_usable_admin(server, tokens, bob_id).await;
    let alice_id = listed_id(sandbox, "alice").await;

    let disabled =
        run(sandbox.command(&["--json", "user", "disable", "--username", "bobby"])).await;
    assert_eq!(
        disabled.status.code(),
        Some(0),
        "{}",
        stderr_text(&disabled)
    );
    let body = stdout_json(&disabled);
    assert_eq!(body["id"], bob_id);
    assert_eq!(body["enabled"], false);
    assert_no_secrets(&disabled, tokens);

    // The reply states the state the server returned, never a comparison with an earlier listing.
    let again = run(sandbox.command(&["user", "disable", "bobby"])).await;
    assert_eq!(again.status.code(), Some(0), "{}", stderr_text(&again));
    assert!(
        stdout_text(&again).starts_with("User bobby is disabled.\n"),
        "{}",
        stdout_text(&again)
    );
    assert!(
        !stdout_text(&again).contains("Nothing changed"),
        "{}",
        stdout_text(&again)
    );

    let enabled = run(sandbox.command(&["--json", "user", "enable", "--id", bob_id])).await;
    assert_eq!(enabled.status.code(), Some(0), "{}", stderr_text(&enabled));
    assert_eq!(stdout_json(&enabled)["enabled"], true);

    let disabled = run(sandbox.command(&["user", "disable", "bobby"])).await;
    assert_eq!(
        disabled.status.code(),
        Some(0),
        "{}",
        stderr_text(&disabled)
    );
    assert!(
        stdout_text(&disabled).starts_with("User bobby is disabled.\n"),
        "{}",
        stdout_text(&disabled)
    );
    assert!(
        stdout_text(&disabled).contains("Enabled: no"),
        "{}",
        stdout_text(&disabled)
    );

    // With bob disabled, alice is the last usable administrator, so she can be neither disabled nor deleted.
    let last_disable = run(sandbox.command(&["user", "disable", "alice"])).await;
    assert_eq!(
        last_disable.status.code(),
        Some(1),
        "{}",
        stderr_text(&last_disable)
    );
    assert!(stderr_text(&last_disable).contains("no usable administrator"));
    assert_api_refusal(
        &run(sandbox.command(&["user", "delete", "--id", alice_id.as_str()])).await,
        409,
        "deleting the last usable administrator",
    );
    let alice = run(sandbox.command(&["--json", "user", "show", "--id", alice_id.as_str()])).await;
    assert_eq!(
        stdout_json(&alice)["enabled"],
        true,
        "the refusal changed nothing"
    );

    let restored = run(sandbox.command(&["user", "enable", "bobby"])).await;
    assert_eq!(
        restored.status.code(),
        Some(0),
        "{}",
        stderr_text(&restored)
    );
    assert!(
        stdout_text(&restored).starts_with("User bobby is enabled.\n"),
        "{}",
        stdout_text(&restored)
    );
    assert!(
        stdout_text(&restored).contains("Enabled: yes"),
        "{}",
        stdout_text(&restored)
    );
    let enabled_again = run(sandbox.command(&["user", "enable", "bobby"])).await;
    assert_eq!(
        enabled_again.status.code(),
        Some(0),
        "{}",
        stderr_text(&enabled_again)
    );
    assert!(
        stdout_text(&enabled_again).starts_with("User bobby is enabled.\n"),
        "{}",
        stdout_text(&enabled_again)
    );
    assert!(!stdout_text(&enabled_again).contains("Nothing changed"));

    enrollment_of_disabled_on(sandbox).await;
}

/// A disabled user without a passkey cannot get an enrollment link until enabled again.
async fn enrollment_of_disabled_on(sandbox: &Sandbox) {
    // A disabled user without a passkey cannot get an enrollment link until enabled again.
    let dave_id = add_user(sandbox, &["dave"]).await;
    let dave_disabled = run(sandbox.command(&["user", "disable", "--id", dave_id.as_str()])).await;
    assert_eq!(
        dave_disabled.status.code(),
        Some(0),
        "{}",
        stderr_text(&dave_disabled)
    );
    assert_api_refusal(
        &run(sandbox.command(&["user", "enroll", "dave"])).await,
        409,
        "an enrollment link for a disabled user",
    );
    let dave_enabled = run(sandbox.command(&["user", "enable", "dave"])).await;
    assert_eq!(
        dave_enabled.status.code(),
        Some(0),
        "{}",
        stderr_text(&dave_enabled)
    );
    let link = run(sandbox.command(&["user", "enroll", "dave"])).await;
    assert_eq!(link.status.code(), Some(0), "{}", stderr_text(&link));
    assert!(
        stdout_text(&link).contains("Enrollment link:"),
        "{}",
        stdout_text(&link)
    );
}

/// Delete: the JSON reply, a second delete and a show of the deleted user, which are 404, and the name gone
/// from the list.
async fn delete_on(sandbox: &Sandbox, tokens: &TokenSet) {
    let erin_id = add_user(sandbox, &["erin"]).await;
    let deleted =
        run(sandbox.command(&["--json", "user", "delete", "--id", erin_id.as_str()])).await;
    assert_eq!(deleted.status.code(), Some(0), "{}", stderr_text(&deleted));
    assert_eq!(
        stdout_json(&deleted),
        json!({"id": erin_id, "deleted": true})
    );
    assert_no_secrets(&deleted, tokens);

    assert_api_refusal(
        &run(sandbox.command(&["user", "show", "--id", erin_id.as_str()])).await,
        404,
        "showing a deleted user",
    );
    assert_api_refusal(
        &run(sandbox.command(&["user", "delete", "--id", erin_id.as_str()])).await,
        404,
        "deleting a deleted user",
    );
    let by_name = run(sandbox.command(&["user", "show", "erin"])).await;
    assert_eq!(by_name.status.code(), Some(1));
    assert!(
        stderr_text(&by_name).contains("no user named erin"),
        "{}",
        stderr_text(&by_name)
    );

    let dave_deleted = run(sandbox.command(&["user", "delete", "dave"])).await;
    assert_eq!(
        dave_deleted.status.code(),
        Some(0),
        "{}",
        stderr_text(&dave_deleted)
    );
    assert!(stdout_text(&dave_deleted).contains("Deleted user dave."));

    let listed = run(sandbox.command(&["--json", "user", "list"])).await;
    let names: Vec<String> = stdout_json(&listed)
        .as_array()
        .expect("the user list is a JSON array")
        .iter()
        .filter_map(|user| user["username"].as_str().map(str::to_owned))
        .collect();
    assert!(
        !names.contains(&"erin".to_owned()) && !names.contains(&"dave".to_owned()),
        "{names:?}"
    );
    assert!(names.contains(&"alice".to_owned()), "{names:?}");
}

/// Selector refusals that name no user, and the ambiguous and missing cases.
async fn selector_refusals_on(sandbox: &Sandbox, bob_id: &str, holder_id: &str) {
    let none = run(sandbox.command(&["user", "show"])).await;
    assert_eq!(none.status.code(), Some(1), "{}", stderr_text(&none));
    assert!(
        stderr_text(&none).contains("give exactly one of"),
        "{}",
        stderr_text(&none)
    );

    assert_usage_error(
        &run(sandbox.command(&["user", "show", "bobby", "--username", "bobby"])).await,
        "two selectors",
    );
    assert_usage_error(
        &run(sandbox.command(&["user", "disable", "--username", "bobby", "--id", bob_id])).await,
        "two flag selectors",
    );

    let not_id = run(sandbox.command(&["user", "show", "--id", "not-an-id"])).await;
    assert_eq!(not_id.status.code(), Some(1));
    assert!(
        stderr_text(&not_id).contains("not a user ID"),
        "{}",
        stderr_text(&not_id)
    );

    let unknown = run(sandbox.command(&["user", "enable", "--username", "nobody"])).await;
    assert_eq!(unknown.status.code(), Some(1));
    assert!(
        stderr_text(&unknown).contains("no user named nobody"),
        "{}",
        stderr_text(&unknown)
    );

    assert_api_refusal(
        &run(sandbox.command(&[
            "user",
            "show",
            "--id",
            "00000000-0000-4000-8000-000000000001",
        ]))
        .await,
        404,
        "an unknown user ID",
    );

    // The collision holder is still there and was not touched by the refusals above.
    let holder = run(sandbox.command(&["--json", "user", "show", "--id", holder_id])).await;
    assert_eq!(holder.status.code(), Some(0), "{}", stderr_text(&holder));
    assert_eq!(stdout_json(&holder)["enabled"], true);
    let bob = run(sandbox.command(&["--json", "user", "show", "--id", bob_id])).await;
    assert_eq!(bob.status.code(), Some(0), "{}", stderr_text(&bob));
    assert_eq!(stdout_json(&bob)["username"], "bobby");
}

/// With no stored sign-in, every lifecycle command exits 2 and prints the sign-in hint, nothing else.
async fn no_sign_in_on(server: &TestServer, bob_id: &str) {
    let sandbox = Sandbox::new();
    sandbox.write_config(server.base.as_str());
    for (index, args) in [
        vec!["user", "show", "--id", bob_id],
        vec!["user", "update", "--id", bob_id, "--name", "Nobody"],
        vec!["user", "disable", "--id", bob_id],
        vec!["user", "enable", "--id", bob_id],
        vec!["user", "delete", "--id", bob_id],
    ]
    .into_iter()
    .enumerate()
    {
        let out = run(sandbox.command(&args)).await;
        assert_eq!(out.status.code(), Some(2), "command {index} exits 2");
        assert_eq!(
            stderr_text(&out),
            NOT_SIGNED_IN,
            "command {index} says not signed in"
        );
        assert!(
            stdout_text(&out).is_empty(),
            "command {index} prints nothing to stdout"
        );
    }
}

#[tokio::test]
async fn user_lifecycle() {
    user_lifecycle_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn user_lifecycle_postgres() {
    user_lifecycle_on(Backend::Postgres).await;
}

/// The ID of the group `name`, as `group list --json` names it.
async fn listed_group_id(sandbox: &Sandbox, name: &str) -> String {
    let listed = run(sandbox.command(&["--json", "group", "list"])).await;
    assert_eq!(listed.status.code(), Some(0), "{}", stderr_text(&listed));
    stdout_json(&listed)
        .as_array()
        .expect("the group list is a JSON array")
        .iter()
        .find(|group| group["name"] == name)
        .and_then(|group| group["id"].as_str().map(str::to_owned))
        .unwrap_or_else(|| panic!("no group named {name}"))
}

/// Checks that neither stream carries a raw escape byte: the CLI escapes what the server sends.
fn assert_no_raw_escape(output: &Output, what: &str) {
    for (stream, bytes) in [("stdout", &output.stdout), ("stderr", &output.stderr)] {
        assert!(
            !String::from_utf8_lossy(bytes).contains('\u{1b}'),
            "{what}: the {stream} carries a raw escape byte"
        );
    }
}

/// A group ID no group has.
const UNKNOWN_GROUP: &str = "00000000-0000-4000-8000-000000000002";

async fn group_lifecycle_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let (sandbox, tokens) = admin_sandbox(&server, &browser).await;
    let bob_id = add_user(
        &sandbox,
        &["bob", "--email", "bob@example.test", "--name", "Bob"],
    )
    .await;
    let carol_id = add_user(&sandbox, &["carol"]).await;

    let engineering_id = group_create_and_read_on(&sandbox, &tokens).await;
    let holder_id = group_ambiguity_on(&sandbox, &engineering_id).await;
    group_update_on(&sandbox, &engineering_id).await;
    group_membership_on(&sandbox, &engineering_id, &bob_id, &carol_id).await;
    group_delete_on(&sandbox, &engineering_id, &holder_id, &carol_id).await;
    group_last_admin_on(&server, &sandbox, &bob_id).await;
    no_sign_in_group_on(&server, &bob_id).await;
}

/// Create, list and show. Each selector form reads the same group, a duplicate and a reserved name are
/// refused, and a name with a control character is refused without a raw escape in either stream.
async fn group_create_and_read_on(sandbox: &Sandbox, tokens: &TokenSet) -> String {
    let created = run(sandbox.command(&["--json", "group", "add", "Engineering"])).await;
    assert_eq!(created.status.code(), Some(0), "{}", stderr_text(&created));
    let body = stdout_json(&created);
    assert_eq!(body["name"], "Engineering");
    assert_eq!(body["built_in"], false);
    let engineering_id = body["id"].as_str().expect("a group ID").to_owned();
    assert_no_secrets(&created, tokens);

    group_add_refusals_on(sandbox).await;
    group_list_on(sandbox).await;
    group_show_on(sandbox, &engineering_id).await;
    engineering_id
}

/// A second group is created, and each add refusal (built-in name, duplicate, edge whitespace, control
/// character) is refused without a raw escape in either stream.
async fn group_add_refusals_on(sandbox: &Sandbox) {
    let sales = run(sandbox.command(&["group", "add", "Sales"])).await;
    assert_eq!(sales.status.code(), Some(0), "{}", stderr_text(&sales));
    assert!(
        stdout_text(&sales).starts_with("Created group Sales.\n"),
        "{}",
        stdout_text(&sales)
    );

    assert_api_refusal(
        &run(sandbox.command(&["group", "add", "hatid-admins"])).await,
        422,
        "the built-in name",
    );
    assert_api_refusal(
        &run(sandbox.command(&["group", "add", "Engineering"])).await,
        409,
        "a name another group holds",
    );
    assert_api_refusal(
        &run(sandbox.command(&["group", "add", " Padded "])).await,
        422,
        "a name with edge whitespace",
    );
    let escaped = run(sandbox.command(&["group", "add", "Bad\u{1b}[2J"])).await;
    assert_api_refusal(&escaped, 422, "a name with a control character");
    assert_no_raw_escape(&escaped, "a refused control-character name");
}

/// The list names the built-in group and both created groups, and only the built-in one is built in.
async fn group_list_on(sandbox: &Sandbox) {
    let listed = run(sandbox.command(&["--json", "group", "list"])).await;
    assert_eq!(listed.status.code(), Some(0), "{}", stderr_text(&listed));
    let groups = stdout_json(&listed);
    let names: Vec<&str> = groups
        .as_array()
        .expect("the group list is a JSON array")
        .iter()
        .filter_map(|group| group["name"].as_str())
        .collect();
    assert!(names.contains(&"hatid-admins"), "{names:?}");
    assert!(names.contains(&"Engineering"), "{names:?}");
    assert!(names.contains(&"Sales"), "{names:?}");
    let built_in = groups
        .as_array()
        .expect("an array")
        .iter()
        .find(|group| group["name"] == "hatid-admins")
        .expect("the built-in group is listed");
    assert_eq!(built_in["built_in"], true);
}

/// Every selector form reads the same group, and the text and table replies name it.
async fn group_show_on(sandbox: &Sandbox, engineering_id: &str) {
    let table = run(sandbox.command(&["group", "list"])).await;
    assert!(
        stdout_text(&table).contains("Engineering"),
        "{}",
        stdout_text(&table)
    );

    let by_name = run(sandbox.command(&["--json", "group", "show", "Engineering"])).await;
    assert_eq!(by_name.status.code(), Some(0), "{}", stderr_text(&by_name));
    let shown = stdout_json(&by_name);
    assert_eq!(shown["id"], engineering_id);
    for (index, args) in [
        vec!["--json", "group", "show", "--group-name", "Engineering"],
        vec!["--json", "group", "show", "--group-id", engineering_id],
        vec!["--json", "group", "show", engineering_id],
    ]
    .into_iter()
    .enumerate()
    {
        let again = run(sandbox.command(&args)).await;
        assert_eq!(again.status.code(), Some(0), "command {index} exits 0");
        assert_eq!(
            stdout_json(&again),
            shown,
            "command {index} names the same group"
        );
    }

    let text = run(sandbox.command(&["group", "show", "Engineering"])).await;
    assert_eq!(text.status.code(), Some(0), "{}", stderr_text(&text));
    let out = stdout_text(&text);
    assert!(
        out.contains("Name: Engineering"),
        "group show names the group"
    );
    assert!(
        out.contains("Built-in: no"),
        "group show says it is not built in"
    );
    assert!(
        out.contains(&format!("ID: {engineering_id}")),
        "group show carries its ID"
    );

    let built_in_text = run(sandbox.command(&["group", "show", "hatid-admins"])).await;
    assert!(stdout_text(&built_in_text).contains("Built-in: yes"));
}

/// A second group named with the first group's ID. The positional text names two groups, so every
/// command that takes it is refused and changes nothing. The two flags pick each group. Returns the
/// holder's ID.
async fn group_ambiguity_on(sandbox: &Sandbox, engineering_id: &str) -> String {
    let holder = run(sandbox.command(&["--json", "group", "add", engineering_id])).await;
    assert_eq!(holder.status.code(), Some(0), "{}", stderr_text(&holder));
    let holder_id = stdout_json(&holder)["id"]
        .as_str()
        .expect("a group ID")
        .to_owned();
    assert_ne!(holder_id, engineering_id);

    let commands: [&[&str]; 6] = [
        &["group", "show", engineering_id],
        &["group", "update", engineering_id, "--name", "Changed"],
        &["group", "delete", engineering_id],
        &["group", "members", engineering_id],
        &["group", "add-member", engineering_id, "bob"],
        &["group", "remove-member", engineering_id, "bob"],
    ];
    for (index, args) in commands.into_iter().enumerate() {
        let refused = run(sandbox.command(args)).await;
        assert_eq!(
            refused.status.code(),
            Some(1),
            "ambiguous group command {index} exits 1"
        );
        assert!(
            stderr_text(&refused).contains("ambiguous"),
            "ambiguous group command {index} says so"
        );
        assert!(
            stdout_text(&refused).is_empty(),
            "ambiguous group command {index} prints nothing"
        );
    }

    let by_name =
        run(sandbox.command(&["--json", "group", "show", "--group-name", engineering_id])).await;
    assert_eq!(by_name.status.code(), Some(0), "{}", stderr_text(&by_name));
    assert_eq!(stdout_json(&by_name)["id"], holder_id.as_str());

    let by_id =
        run(sandbox.command(&["--json", "group", "show", "--group-id", engineering_id])).await;
    assert_eq!(by_id.status.code(), Some(0), "{}", stderr_text(&by_id));
    let engineering = stdout_json(&by_id);
    assert_eq!(engineering["id"], engineering_id);
    assert_eq!(
        engineering["name"], "Engineering",
        "the refused update changed nothing"
    );
    holder_id
}

/// Rename keeps the ID. The built-in group, a name another group holds, a reserved name, a bad name and
/// a missing name are refused.
async fn group_update_on(sandbox: &Sandbox, engineering_id: &str) {
    let renamed = run(sandbox.command(&[
        "--json",
        "group",
        "update",
        "Engineering",
        "--name",
        "Platform",
    ]))
    .await;
    assert_eq!(renamed.status.code(), Some(0), "{}", stderr_text(&renamed));
    let body = stdout_json(&renamed);
    assert_eq!(body["name"], "Platform");
    assert_eq!(body["id"], engineering_id);

    let text = run(sandbox.command(&[
        "group",
        "update",
        "--group-id",
        engineering_id,
        "--name",
        "Platform Team",
    ]))
    .await;
    assert_eq!(text.status.code(), Some(0), "{}", stderr_text(&text));
    assert!(
        stdout_text(&text).starts_with("Updated group Platform Team.\n"),
        "{}",
        stdout_text(&text)
    );
    let back =
        run(sandbox.command(&["group", "update", "Platform Team", "--name", "Platform"])).await;
    assert_eq!(back.status.code(), Some(0), "{}", stderr_text(&back));

    assert_api_refusal(
        &run(sandbox.command(&["group", "update", "hatid-admins", "--name", "Renamed"])).await,
        409,
        "renaming the built-in group",
    );
    assert_api_refusal(
        &run(sandbox.command(&["group", "update", "Platform", "--name", "Sales"])).await,
        409,
        "a name another group holds",
    );
    assert_api_refusal(
        &run(sandbox.command(&["group", "update", "Platform", "--name", "hatid-admins"])).await,
        422,
        "the built-in name",
    );
    let escaped =
        run(sandbox.command(&["group", "update", "Platform", "--name", "Bad\u{1b}"])).await;
    assert_api_refusal(&escaped, 422, "a control character");
    assert_no_raw_escape(&escaped, "a refused control-character rename");
    assert_usage_error(
        &run(sandbox.command(&["group", "update", "Platform"])).await,
        "an update that names no new name",
    );

    let shown =
        run(sandbox.command(&["--json", "group", "show", "--group-id", engineering_id])).await;
    assert_eq!(
        stdout_json(&shown)["name"],
        "Platform",
        "the refusals changed nothing"
    );
}

/// Members: add and remove by each selector, the JSON and text replies, the idempotent status, the
/// unknown user and group, and the selector refusals.
async fn group_membership_on(
    sandbox: &Sandbox,
    engineering_id: &str,
    bob_id: &str,
    carol_id: &str,
) {
    let empty = run(sandbox.command(&["--json", "group", "members", "Platform"])).await;
    assert_eq!(empty.status.code(), Some(0), "{}", stderr_text(&empty));
    assert_eq!(stdout_json(&empty), json!([]));

    let carol_added = run(sandbox.command(&[
        "--json",
        "group",
        "add-member",
        "--group-name",
        "Platform",
        "--username",
        "carol",
    ]))
    .await;
    assert_eq!(
        carol_added.status.code(),
        Some(0),
        "{}",
        stderr_text(&carol_added)
    );
    assert_eq!(
        stdout_json(&carol_added),
        json!({"group_id": engineering_id, "user_id": carol_id, "member": true, "changed": true})
    );

    let bob_added = run(sandbox.command(&["group", "add-member", "Platform", "bob"])).await;
    assert_eq!(
        bob_added.status.code(),
        Some(0),
        "{}",
        stderr_text(&bob_added)
    );
    let out = stdout_text(&bob_added);
    assert!(
        out.starts_with("Added bob to Platform.\n"),
        "the add reply names the addition"
    );
    assert!(
        out.contains("Member: yes"),
        "the show reply lists the member"
    );

    let bob_again = run(sandbox.command(&["group", "add-member", "Platform", "bob"])).await;
    assert_eq!(
        bob_again.status.code(),
        Some(0),
        "{}",
        stderr_text(&bob_again)
    );
    let out = stdout_text(&bob_again);
    assert!(
        out.starts_with("bob is already a member of Platform. Nothing changed.\n"),
        "a repeated add reply says nothing changed"
    );

    let bob_json = run(sandbox.command(&[
        "--json",
        "group",
        "add-member",
        "--group-id",
        engineering_id,
        "--id",
        bob_id,
    ]))
    .await;
    assert_eq!(
        bob_json.status.code(),
        Some(0),
        "{}",
        stderr_text(&bob_json)
    );
    assert_eq!(
        stdout_json(&bob_json),
        json!({"group_id": engineering_id, "user_id": bob_id, "member": true, "changed": false})
    );

    let members = run(sandbox.command(&["--json", "group", "members", "Platform"])).await;
    let mut names: Vec<String> = stdout_json(&members)
        .as_array()
        .expect("the member list is a JSON array")
        .iter()
        .filter_map(|user| user["username"].as_str().map(str::to_owned))
        .collect();
    names.sort();
    assert_eq!(names, ["bob", "carol"]);

    group_removal_on(sandbox, engineering_id, carol_id).await;
    group_membership_refusals_on(sandbox).await;
}

/// Removal: the JSON reply, the idempotent status, and the text replies for both members.
async fn group_removal_on(sandbox: &Sandbox, engineering_id: &str, carol_id: &str) {
    let carol_removed = run(sandbox.command(&[
        "--json",
        "group",
        "remove-member",
        "Platform",
        "--username",
        "carol",
    ]))
    .await;
    assert_eq!(
        carol_removed.status.code(),
        Some(0),
        "{}",
        stderr_text(&carol_removed)
    );
    assert_eq!(
        stdout_json(&carol_removed),
        json!({"group_id": engineering_id, "user_id": carol_id, "member": false, "changed": true})
    );
    let carol_again = run(sandbox.command(&["group", "remove-member", "Platform", "carol"])).await;
    assert_eq!(
        carol_again.status.code(),
        Some(0),
        "{}",
        stderr_text(&carol_again)
    );
    assert!(
        stdout_text(&carol_again)
            .starts_with("carol is not a member of Platform. Nothing changed.\n"),
        "{}",
        stdout_text(&carol_again)
    );

    let bob_removed = run(sandbox.command(&["group", "remove-member", "Platform", "bob"])).await;
    assert_eq!(
        bob_removed.status.code(),
        Some(0),
        "{}",
        stderr_text(&bob_removed)
    );
    assert!(stdout_text(&bob_removed).starts_with("Removed bob from Platform.\n"));
}

/// The refusals of a membership change: an unknown user or group, a user or group named twice, and no user.
async fn group_membership_refusals_on(sandbox: &Sandbox) {
    let unknown_user = run(sandbox.command(&["group", "add-member", "Platform", "nobody"])).await;
    assert_eq!(
        unknown_user.status.code(),
        Some(1),
        "{}",
        stderr_text(&unknown_user)
    );
    assert!(stderr_text(&unknown_user).contains("no user named nobody"));
    assert_api_refusal(
        &run(sandbox.command(&[
            "group",
            "add-member",
            "Platform",
            "--id",
            "00000000-0000-4000-8000-000000000001",
        ]))
        .await,
        404,
        "an unknown user ID",
    );
    assert_api_refusal(
        &run(sandbox.command(&[
            "group",
            "add-member",
            "--group-id",
            UNKNOWN_GROUP,
            "--username",
            "bob",
        ]))
        .await,
        404,
        "an unknown group ID",
    );
    assert_usage_error(
        &run(sandbox.command(&[
            "group",
            "add-member",
            "Platform",
            "bob",
            "--username",
            "bob",
        ]))
        .await,
        "a user named twice",
    );
    assert_usage_error(
        &run(sandbox.command(&["group", "add-member", "--group-name", "Platform", "bob"])).await,
        "a group named twice",
    );
    let no_user = run(sandbox.command(&["group", "add-member", "Platform"])).await;
    assert_eq!(no_user.status.code(), Some(1), "{}", stderr_text(&no_user));
    assert!(stderr_text(&no_user).contains("give exactly one of"));
}

/// Delete: the JSON reply, a deleted group's ID is gone, a group's users are kept, and the built-in group
/// cannot be deleted.
async fn group_delete_on(sandbox: &Sandbox, engineering_id: &str, holder_id: &str, carol_id: &str) {
    let deleted =
        run(sandbox.command(&["--json", "group", "delete", "--group-name", engineering_id])).await;
    assert_eq!(deleted.status.code(), Some(0), "{}", stderr_text(&deleted));
    assert_eq!(
        stdout_json(&deleted),
        json!({"id": holder_id, "deleted": true})
    );

    assert_api_refusal(
        &run(sandbox.command(&["group", "show", "--group-id", holder_id])).await,
        404,
        "showing a deleted group",
    );

    let sales_id = listed_group_id(sandbox, "Sales").await;
    let sales_joined = run(sandbox.command(&["group", "add-member", "Sales", "carol"])).await;
    assert_eq!(
        sales_joined.status.code(),
        Some(0),
        "{}",
        stderr_text(&sales_joined)
    );
    let sales = run(sandbox.command(&["group", "delete", "Sales"])).await;
    assert_eq!(sales.status.code(), Some(0), "{}", stderr_text(&sales));
    assert!(
        stdout_text(&sales).starts_with("Deleted group Sales.\n"),
        "{}",
        stdout_text(&sales)
    );
    assert_api_refusal(
        &run(sandbox.command(&["group", "show", "--group-id", sales_id.as_str()])).await,
        404,
        "showing the deleted Sales group",
    );
    let carol = run(sandbox.command(&["--json", "user", "show", "--id", carol_id])).await;
    assert_eq!(
        carol.status.code(),
        Some(0),
        "the users of a deleted group are kept: {}",
        stderr_text(&carol)
    );

    assert_api_refusal(
        &run(sandbox.command(&["group", "delete", "hatid-admins"])).await,
        409,
        "deleting the built-in group",
    );
}

/// The built-in group's last usable administrator. A member with no passkey is not usable, so the last
/// usable administrator cannot leave; once `bob` has a passkey, alice may leave and her sign-in is refused.
async fn group_last_admin_on(server: &TestServer, sandbox: &Sandbox, bob_id: &str) {
    let alice_id = listed_id(sandbox, "alice").await;

    let joined = run(sandbox.command(&["group", "add-member", "hatid-admins", "bob"])).await;
    assert_eq!(joined.status.code(), Some(0), "{}", stderr_text(&joined));
    assert!(stdout_text(&joined).starts_with("Added bob to hatid-admins.\n"));

    assert_api_refusal(
        &run(sandbox.command(&["group", "remove-member", "hatid-admins", "alice"])).await,
        409,
        "removing the last usable administrator",
    );
    let still = run(sandbox.command(&["--json", "user", "show", "--id", alice_id.as_str()])).await;
    assert_eq!(
        stdout_json(&still)["is_admin"],
        true,
        "the refusal changed nothing"
    );

    let bob: UserId = serde_json::from_value(json!(bob_id)).expect("a user ID");
    let _passkey = enroll_user_passkey(server, bob).await;

    // Read the built-in group's ID before alice leaves it: after that her sign-in no longer lists groups.
    let admins_id = listed_group_id(sandbox, "hatid-admins").await;
    let removed = run(sandbox.command(&[
        "--json",
        "group",
        "remove-member",
        "hatid-admins",
        "--username",
        "alice",
    ]))
    .await;
    assert_eq!(removed.status.code(), Some(0), "{}", stderr_text(&removed));
    assert_eq!(
        stdout_json(&removed),
        json!({"group_id": admins_id, "user_id": alice_id, "member": false, "changed": true})
    );

    // Alice's sign-in still carries the administrator scope, but the admin API checks current membership.
    assert_api_refusal(
        &run(sandbox.command(&["group", "list"])).await,
        403,
        "a former administrator's group list",
    );
    assert_api_refusal(
        &run(sandbox.command(&["group", "show", "Platform"])).await,
        403,
        "a former administrator's group show",
    );
    assert_api_refusal(
        &run(sandbox.command(&["group", "add-member", "Platform", "bob"])).await,
        403,
        "a former administrator's membership change",
    );
}

/// With no stored sign-in, every group command exits 2 and prints the sign-in hint, nothing else.
async fn no_sign_in_group_on(server: &TestServer, bob_id: &str) {
    let sandbox = Sandbox::new();
    sandbox.write_config(server.base.as_str());
    for (index, args) in [
        vec!["group", "list"],
        vec!["group", "add", "Ghost"],
        vec!["group", "show", "hatid-admins"],
        vec!["group", "update", "Ghost", "--name", "Wraith"],
        vec!["group", "delete", "Ghost"],
        vec!["group", "members", "Ghost"],
        vec!["group", "add-member", "Ghost", bob_id],
        vec!["group", "remove-member", "Ghost", bob_id],
    ]
    .into_iter()
    .enumerate()
    {
        let out = run(sandbox.command(&args)).await;
        assert_eq!(out.status.code(), Some(2), "command {index} exits 2");
        assert_eq!(
            stderr_text(&out),
            NOT_SIGNED_IN,
            "command {index} says not signed in"
        );
        assert!(
            stdout_text(&out).is_empty(),
            "command {index} prints nothing to stdout"
        );
    }
}

#[tokio::test]
async fn group_lifecycle() {
    group_lifecycle_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn group_lifecycle_postgres() {
    group_lifecycle_on(Backend::Postgres).await;
}

/// The session IDs of a `session list --json` reply, sorted so two listings compare.
fn session_ids(list: &Value) -> Vec<String> {
    let mut ids: Vec<String> = list
        .as_array()
        .expect("the session list is a JSON array")
        .iter()
        .filter_map(|session| session["id"].as_str().map(str::to_owned))
        .collect();
    ids.sort();
    ids
}

/// A listed session carries the admin API's keys and nothing else: no cookie, token or hash.
fn assert_session_keys(session: &Value) {
    let mut keys: Vec<&str> = session
        .as_object()
        .expect("a session is a JSON object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["active", "created_at", "current", "expires_at", "id"],
        "a listed session carries only the admin API keys"
    );
}

/// Sessions: list by each selector, end one, the duplicate and unknown and foreign cases, revoke-all counts,
/// the current token refused after revoke-all, and the refusals for no sign-in and a non-admin.
#[expect(
    clippy::too_many_lines,
    reason = "one walk through the session lifecycle, in order"
)]
async fn session_lifecycle_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, mut alice_passkey) = register_admin_with_passkey(&server, "alice").await;
    let (sandbox, tokens) = admin_sandbox(&server, &browser).await;
    let bob_id = add_user(&sandbox, &["bobby"]).await;
    let bob_user: UserId = serde_json::from_value(json!(bob_id)).expect("a user ID");
    let mut bob_passkey = enroll_user_passkey(&server, bob_user).await;
    let _first = signin(&server, &mut bob_passkey).await;
    let _second = signin(&server, &mut bob_passkey).await;

    // Every selector names the same two active sessions. The JSON carries the admin API keys only.
    let listed = run(sandbox.command(&["--json", "session", "list", "bobby"])).await;
    assert_eq!(listed.status.code(), Some(0), "{}", stderr_text(&listed));
    let bob_listed = stdout_json(&listed);
    let ids = session_ids(&bob_listed);
    assert_eq!(ids.len(), 2, "bobby holds two active sessions");
    for session in bob_listed.as_array().expect("an array") {
        assert_session_keys(session);
        assert_eq!(session["active"], true);
        assert_eq!(session["current"], false);
    }
    for args in [
        vec!["--json", "session", "list", "--username", "bobby"],
        vec!["--json", "session", "list", "--id", bob_id.as_str()],
    ] {
        let out = run(sandbox.command(&args)).await;
        assert_eq!(out.status.code(), Some(0), "{}", stderr_text(&out));
        assert!(
            session_ids(&stdout_json(&out)) == ids,
            "a flag selector lists the same sessions as the positional one"
        );
    }

    // The table names the time, the status and the public ID, and never a secret.
    let table = run(sandbox.command(&["session", "list", "bobby"])).await;
    assert_eq!(table.status.code(), Some(0), "{}", stderr_text(&table));
    let text = stdout_text(&table);
    for header in ["session ID", "created", "expires", "status"] {
        assert!(text.contains(header), "the table has the {header} column");
    }
    for id in &ids {
        assert!(
            text.contains(id.as_str()),
            "the table lists every public session ID"
        );
    }
    assert!(text.contains("active"), "the table shows the active status");
    assert_no_secrets(&table, &tokens);

    // A username that is another user's ID names two users, so the positional form is refused. The flag
    // forms still name each one.
    add_user(&sandbox, &[bob_id.as_str()]).await;
    let ambiguous = run(sandbox.command(&["session", "list", bob_id.as_str()])).await;
    assert_eq!(
        ambiguous.status.code(),
        Some(1),
        "a positional name that is another user's ID is refused"
    );
    assert!(
        stderr_text(&ambiguous).contains("ambiguous"),
        "the refusal names the ambiguity"
    );
    let by_id = run(sandbox.command(&["--json", "session", "list", "--id", bob_id.as_str()])).await;
    assert!(
        session_ids(&stdout_json(&by_id)) == ids,
        "--id lists the same sessions as the positional form"
    );
    let by_name =
        run(sandbox.command(&["--json", "session", "list", "--username", bob_id.as_str()])).await;
    assert_eq!(
        by_name.status.code(),
        Some(0),
        "the name matches a user with no sessions"
    );
    assert!(
        session_ids(&stdout_json(&by_name)).is_empty(),
        "that user holds no session"
    );

    // Selector and session-ID refusals before any change.
    let no_selector = run(sandbox.command(&["session", "list"])).await;
    assert_eq!(no_selector.status.code(), Some(1));
    assert!(
        stderr_text(&no_selector).contains("give exactly one of"),
        "{}",
        stderr_text(&no_selector)
    );
    assert_usage_error(
        &run(sandbox.command(&[
            "session",
            "list",
            "--username",
            "bobby",
            "--id",
            bob_id.as_str(),
        ]))
        .await,
        "two flag selectors",
    );
    let malformed = run(sandbox.command(&["session", "revoke", "bobby", "not-a-uuid"])).await;
    assert_eq!(
        malformed.status.code(),
        Some(1),
        "{}",
        stderr_text(&malformed)
    );
    assert!(
        stderr_text(&malformed).contains("not a session ID"),
        "{}",
        stderr_text(&malformed)
    );
    let missing_session = run(sandbox.command(&["session", "revoke", "bobby"])).await;
    assert_eq!(missing_session.status.code(), Some(1));
    assert!(
        stdout_text(&missing_session).is_empty(),
        "a refused revoke prints nothing"
    );

    // Ending a session: the positional form, then the flag form, which takes the session as its one argument.
    let first = ids[0].clone();
    let second = ids[1].clone();
    let revoked =
        run(sandbox.command(&["--json", "session", "revoke", "bobby", first.as_str()])).await;
    assert_eq!(revoked.status.code(), Some(0), "{}", stderr_text(&revoked));
    let body = stdout_json(&revoked);
    assert!(
        body["id"] == first.as_str(),
        "the reply names the session that was revoked"
    );
    assert_eq!(body["outcome"], "revoked");
    assert!(
        body["auth_codes"].is_u64(),
        "the reply counts the spent codes"
    );
    assert!(
        body["refresh_tokens"].is_u64(),
        "the reply counts the revoked refresh tokens"
    );
    assert_no_secrets(&revoked, &tokens);

    let flag_form =
        run(sandbox.command(&["session", "revoke", "--username", "bobby", second.as_str()])).await;
    assert_eq!(
        flag_form.status.code(),
        Some(0),
        "{}",
        stderr_text(&flag_form)
    );
    let flag_text = stdout_text(&flag_form);
    assert!(
        flag_text.starts_with("Revoked session") && flag_text.contains(second.as_str()),
        "the flag form reports the revoke of the named session"
    );
    assert!(
        !flag_text.contains(bob_id.as_str()) && !flag_text.contains("bobby"),
        "the human output names no user, by username or by ID"
    );

    // The effect proves which user was selected: bobby holds no live session once both were ended.
    let after = run(sandbox.command(&["--json", "session", "list", "bobby"])).await;
    assert!(
        session_ids(&stdout_json(&after)).is_empty(),
        "bobby holds no live session"
    );

    // Ending the same session again changes nothing and says so, with zero counts.
    let again =
        run(sandbox.command(&["--json", "session", "revoke", "bobby", first.as_str()])).await;
    assert_eq!(again.status.code(), Some(0), "{}", stderr_text(&again));
    let again_body = stdout_json(&again);
    assert_eq!(again_body["outcome"], "already_ended");
    assert_eq!(again_body["auth_codes"], 0);
    assert_eq!(again_body["refresh_tokens"], 0);
    let again_text = run(sandbox.command(&["session", "revoke", "bobby", first.as_str()])).await;
    assert_eq!(
        again_text.status.code(),
        Some(0),
        "a repeated revoke exits 0"
    );
    let again_line = stdout_text(&again_text);
    assert!(
        again_line.contains("had already ended") && again_line.contains(first.as_str()),
        "a repeated revoke says it had already ended"
    );
    assert!(
        !again_line.contains(bob_id.as_str()) && !again_line.contains("bobby"),
        "the repeated revoke names no user"
    );

    // An unknown session, and a session of another user (the administrator's own), are both not found.
    assert_api_refusal(
        &run(sandbox.command(&[
            "session",
            "revoke",
            "bobby",
            "00000000-0000-4000-8000-000000000002",
        ]))
        .await,
        404,
        "an unknown session",
    );
    let alice_listed = run(sandbox.command(&["--json", "session", "list", "alice"])).await;
    assert_eq!(
        alice_listed.status.code(),
        Some(0),
        "{}",
        stderr_text(&alice_listed)
    );
    let alice_session = session_ids(&stdout_json(&alice_listed))[0].clone();
    assert_api_refusal(
        &run(sandbox.command(&["session", "revoke", "bobby", alice_session.as_str()])).await,
        404,
        "a session of another user",
    );
    let alice_still = run(sandbox.command(&["--json", "session", "list", "alice"])).await;
    assert!(
        session_ids(&stdout_json(&alice_still)) == session_ids(&stdout_json(&alice_listed)),
        "the other user's sessions are unchanged"
    );

    // Revoke-all counts the live sessions it ends. With none live it still succeeds and bumps the generation.
    let empty_all = run(sandbox.command(&["--json", "session", "revoke-all", "bobby"])).await;
    assert_eq!(
        empty_all.status.code(),
        Some(0),
        "{}",
        stderr_text(&empty_all)
    );
    assert_eq!(stdout_json(&empty_all)["sessions"], 0);
    assert_eq!(stdout_json(&empty_all)["access_generation_bumped"], true);
    let empty_all_human = run(sandbox.command(&["session", "revoke-all", "bobby"])).await;
    assert_eq!(
        empty_all_human.status.code(),
        Some(0),
        "{}",
        stderr_text(&empty_all_human)
    );
    let empty_all_line = stdout_text(&empty_all_human);
    assert!(
        empty_all_line.starts_with("Ended 0 session(s). Spent "),
        "the human revoke-all carries the counts"
    );
    assert!(
        !empty_all_line.contains(bob_id.as_str()) && !empty_all_line.contains("bobby"),
        "the human revoke-all names no user"
    );
    let _third = signin(&server, &mut bob_passkey).await;
    let all = run(sandbox.command(&["--json", "session", "revoke-all", "bobby"])).await;
    assert_eq!(all.status.code(), Some(0), "{}", stderr_text(&all));
    let all_body = stdout_json(&all);
    assert_eq!(
        all_body["sessions"], 1,
        "revoke-all ends the one live session"
    );
    assert_eq!(all_body["access_generation_bumped"], true);
    assert!(
        all_body["auth_codes"].is_u64(),
        "revoke-all counts the spent codes"
    );
    assert!(
        all_body["refresh_tokens"].is_u64(),
        "revoke-all counts the revoked refresh tokens"
    );

    // Alice is the only usable administrator, and revoking her sessions is allowed. Her stored sign-in is then
    // refused at once, and a fresh sign-in works again.
    let own = run(sandbox.command(&["--json", "session", "revoke-all", "alice"])).await;
    assert_eq!(own.status.code(), Some(0), "{}", stderr_text(&own));
    assert_eq!(stdout_json(&own)["access_generation_bumped"], true);
    assert_api_refusal(
        &run(sandbox.command(&["session", "list", "alice"])).await,
        401,
        "the token from before revoke-all",
    );
    let fresh_browser = signin(&server, &mut alice_passkey).await;
    let fresh_tokens = cli_login(&server, &fresh_browser).await;
    sandbox
        .token_store()
        .save("default", &fresh_tokens)
        .expect("store the fresh sign-in");
    let relisted = run(sandbox.command(&["--json", "session", "list", "alice"])).await;
    assert_eq!(
        relisted.status.code(),
        Some(0),
        "{}",
        stderr_text(&relisted)
    );

    // A signed-in user who is not an administrator is refused by the admin API, and nothing is listed.
    let bob_browser = signin(&server, &mut bob_passkey).await;
    let bob_tokens = cli_login(&server, &bob_browser).await;
    let bob_sandbox = Sandbox::new();
    bob_sandbox.write_config(server.base.as_str());
    bob_sandbox
        .token_store()
        .save("default", &bob_tokens)
        .expect("store the sign-in");
    let refused = run(bob_sandbox.command(&["session", "list", "alice"])).await;
    assert_api_refusal(&refused, 403, "a non-admin lists sessions");
    assert_no_secrets(&refused, &bob_tokens);
    assert_api_refusal(
        &run(bob_sandbox.command(&["session", "revoke-all", "bobby"])).await,
        403,
        "a non-admin revokes all sessions",
    );

    // With no stored sign-in, every session command exits 2 and prints the sign-in hint.
    let none = Sandbox::new();
    none.write_config(server.base.as_str());
    for args in [
        vec!["session", "list", "bobby"],
        vec![
            "session",
            "revoke",
            "bobby",
            "00000000-0000-4000-8000-000000000003",
        ],
        vec!["session", "revoke-all", "bobby"],
    ] {
        let out = run(none.command(&args)).await;
        assert_eq!(
            out.status.code(),
            Some(2),
            "a session command with no sign-in exits 2"
        );
        assert_eq!(
            stderr_text(&out),
            NOT_SIGNED_IN,
            "a session command with no sign-in says so"
        );
        assert!(
            stdout_text(&out).is_empty(),
            "a session command with no sign-in prints nothing"
        );
    }
}

#[tokio::test]
async fn session_lifecycle() {
    session_lifecycle_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn session_lifecycle_postgres() {
    session_lifecycle_on(Backend::Postgres).await;
}

/// `app` post-logout redirect URIs: add with repeated flags, show and list, a name-only update that keeps the
/// list, a replacing update, a clear, the clap conflict, and the server's refusals.
#[expect(
    clippy::too_many_lines,
    reason = "one walk through the post-logout URIs, in order"
)]
async fn post_logout_redirects_on(backend: Backend) {
    const SIGNED_OUT: &str = "https://vault.example.test/signed-out";
    const GONE: &str = "http://127.0.0.1/gone";
    const REPLACED: &str = "https://vault.example.test/bye";
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let (sandbox, tokens) = admin_sandbox(&server, &browser).await;

    let added = run(sandbox.command(&[
        "--json",
        "app",
        "add",
        "Logout",
        "--redirect",
        APP_REDIRECT,
        "--post-logout-redirect",
        SIGNED_OUT,
        "--post-logout-redirect",
        GONE,
    ]))
    .await;
    assert_eq!(added.status.code(), Some(0), "{}", stderr_text(&added));
    let added_body = stdout_json(&added);
    assert_eq!(
        added_body["client"]["post_logout_redirect_uris"],
        json!([SIGNED_OUT, GONE])
    );
    assert_no_secrets(&added, &tokens);
    let id = added_body["client"]["id"]
        .as_str()
        .expect("the client ID")
        .to_owned();

    // Without the flag an application has no post-logout URI, and the reply says so as an empty list.
    let plain =
        run(sandbox.command(&["--json", "app", "add", "Plain", "--redirect", APP_REDIRECT])).await;
    assert_eq!(plain.status.code(), Some(0), "{}", stderr_text(&plain));
    assert_eq!(
        stdout_json(&plain)["client"]["post_logout_redirect_uris"],
        json!([])
    );

    // Show prints the list under its label, and the JSON carries it.
    let shown = run(sandbox.command(&["app", "show", id.as_str()])).await;
    assert_eq!(shown.status.code(), Some(0), "{}", stderr_text(&shown));
    let text = stdout_text(&shown);
    assert!(text.contains("Post-logout redirect URIs:"), "{text}");
    assert!(text.contains(SIGNED_OUT) && text.contains(GONE), "{text}");
    let shown_json = run(sandbox.command(&["--json", "app", "show", id.as_str()])).await;
    assert_eq!(
        stdout_json(&shown_json)["post_logout_redirect_uris"],
        json!([SIGNED_OUT, GONE])
    );

    // The table names the list for each application, and the built-in client has none.
    let listed = run(sandbox.command(&["app", "list"])).await;
    assert_eq!(listed.status.code(), Some(0), "{}", stderr_text(&listed));
    assert!(
        stdout_text(&listed).contains(SIGNED_OUT),
        "{}",
        stdout_text(&listed)
    );
    let builtin = run(sandbox.command(&["--json", "app", "show", "hatid-cli"])).await;
    assert_eq!(
        stdout_json(&builtin)["post_logout_redirect_uris"],
        json!([])
    );

    // A name-only update keeps the list. A repeated flag replaces it.
    let renamed = run(sandbox.command(&[
        "--json",
        "app",
        "update",
        id.as_str(),
        "--name",
        "Logout Two",
    ]))
    .await;
    assert_eq!(renamed.status.code(), Some(0), "{}", stderr_text(&renamed));
    assert_eq!(
        stdout_json(&renamed)["post_logout_redirect_uris"],
        json!([SIGNED_OUT, GONE])
    );
    let replaced = run(sandbox.command(&[
        "--json",
        "app",
        "update",
        id.as_str(),
        "--post-logout-redirect",
        REPLACED,
    ]))
    .await;
    assert_eq!(
        replaced.status.code(),
        Some(0),
        "{}",
        stderr_text(&replaced)
    );
    assert_eq!(
        stdout_json(&replaced)["post_logout_redirect_uris"],
        json!([REPLACED])
    );

    // The repeated flag and the clear flag conflict, so nothing changes.
    assert_usage_error(
        &run(sandbox.command(&[
            "app",
            "update",
            id.as_str(),
            "--post-logout-redirect",
            GONE,
            "--clear-post-logout-redirects",
        ]))
        .await,
        "the repeated flag and the clear flag together",
    );
    let unchanged = run(sandbox.command(&["--json", "app", "show", id.as_str()])).await;
    assert_eq!(
        stdout_json(&unchanged)["post_logout_redirect_uris"],
        json!([REPLACED])
    );

    // Clearing sends an explicit empty list, so the reply shows none and the redirect list is kept.
    let cleared = run(sandbox.command(&[
        "--json",
        "app",
        "update",
        id.as_str(),
        "--clear-post-logout-redirects",
    ]))
    .await;
    assert_eq!(cleared.status.code(), Some(0), "{}", stderr_text(&cleared));
    assert_eq!(
        stdout_json(&cleared)["post_logout_redirect_uris"],
        json!([])
    );
    assert_eq!(
        stdout_json(&cleared)["redirect_uris"],
        json!([APP_REDIRECT])
    );

    // The server refuses a URI that the redirect rules refuse, and a duplicate. Nothing is stored.
    assert_api_refusal(
        &run(sandbox.command(&[
            "app",
            "add",
            "Bad",
            "--redirect",
            APP_REDIRECT,
            "--post-logout-redirect",
            "http://example.test/bye",
        ]))
        .await,
        422,
        "a plain HTTP post-logout URI",
    );
    assert_api_refusal(
        &run(sandbox.command(&[
            "app",
            "update",
            id.as_str(),
            "--post-logout-redirect",
            REPLACED,
            "--post-logout-redirect",
            REPLACED,
        ]))
        .await,
        422,
        "a duplicate post-logout URI",
    );
    let still_empty = run(sandbox.command(&["--json", "app", "show", id.as_str()])).await;
    assert_eq!(
        stdout_json(&still_empty)["post_logout_redirect_uris"],
        json!([])
    );
}

#[tokio::test]
async fn post_logout_redirects() {
    post_logout_redirects_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn post_logout_redirects_postgres() {
    post_logout_redirects_on(Backend::Postgres).await;
}

/// The events of an audit page, as JSON values.
fn events_of(page: &Value) -> Vec<Value> {
    page["events"]
        .as_array()
        .expect("the page has an events array")
        .clone()
}

fn event_ids(events: &[Value]) -> Vec<String> {
    events
        .iter()
        .map(|event| event["id"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// A usage error from `audit` exits 2, names the problem on stderr, and prints nothing on stdout.
/// The bad value stays out of the message, so the check is on the value itself.
fn assert_audit_usage_error(output: &Output, value: &str) {
    assert_eq!(output.status.code(), Some(2), "a usage error exits 2");
    let stderr = stderr_text(output);
    assert!(stderr.starts_with("error: "), "the usage error is printed");
    assert!(
        value.is_empty() || !stderr.contains(value),
        "the usage error does not echo the value"
    );
    assert_eq!(stdout_text(output), "", "a usage error prints nothing");
}

#[test]
fn audit_without_a_sign_in_exits_2() {
    let sandbox = Sandbox::new();

    let output = sandbox.command(&["audit"]).output().expect("run hatid");

    assert_eq!(output.status.code(), Some(2));
    assert_eq!(stderr_text(&output), NOT_SIGNED_IN);
    assert_eq!(stdout_text(&output), "");
}

/// Usage is checked before the sign-in is read, so a bad flag exits 2 even with no sign-in, and never
/// echoes the value it refused.
#[test]
fn audit_usage_errors_exit_2_and_echo_no_value() {
    let sandbox = Sandbox::new();
    let long_action = format!("marker-action-{}", "a".repeat(52));
    let long_cursor = format!("marker-cursor-{}", "c".repeat(60));
    let hyphen_action = format!("-marker-action-{}", "a".repeat(51));
    let cases: [(&[&str], &str); 21] = [
        (
            &["audit", "--from", "2026-01-01T00:00:00.1234560001Z"],
            "1234560001",
        ),
        (
            &["audit", "--to", "2026-01-01T00:00:00.1234560001Z"],
            "1234560001",
        ),
        (&["audit", "--limit", "-1"], "-1"),
        (&["audit", "--from", "-marker-from"], "marker-from"),
        (&["audit", "--to", "-marker-to"], "marker-to"),
        (&["audit", "--actor-id", "-marker-actor"], "marker-actor"),
        (
            &["audit", "--action", hyphen_action.as_str()],
            "marker-action",
        ),
        (&["audit", "--limit", "999999"], "999999"),
        (&["audit", "--limit", "marker-limit"], "marker-limit"),
        (&["audit", "--from", "marker-from"], "marker-from"),
        (&["audit", "--to", "marker-to"], "marker-to"),
        (
            &["audit", "--from", "2026-01-01T00:00:00.000000001Z"],
            "000000001",
        ),
        (
            &[
                "audit",
                "--from",
                "2026-12-02T00:00:00Z",
                "--to",
                "2026-12-01T00:00:00Z",
            ],
            "2026-12-02",
        ),
        (&["audit", "--actor-id", "marker-actor"], "marker-actor"),
        (
            &["audit", "--action", long_action.as_str()],
            "marker-action",
        ),
        (&["audit", "--action", ""], ""),
        (&["audit", "--cursor", ""], ""),
        (&["audit", "--limit", "+5"], "+5"),
        (&["audit", "--from", "0000-01-01T00:00:00+01:00"], "+01:00"),
        (&["audit", "--to", "9999-12-31T23:59:59-01:00"], "-01:00"),
        (
            &["audit", "--cursor", long_cursor.as_str()],
            "marker-cursor",
        ),
    ];
    for (args, value) in cases {
        let output = sandbox.command(args).output().expect("run hatid");
        assert_audit_usage_error(&output, value);
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one ordered walk of the audit API, kept in one place"
)]
async fn audit_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _admin_passkey) = register_admin_with_passkey(&server, "alice").await;
    let admin_tokens = cli_login(&server, &browser).await;
    let sandbox = Sandbox::new();
    sandbox.write_config(server.base.as_str());
    sandbox
        .token_store()
        .save("default", &admin_tokens)
        .expect("store the sign-in");

    // Carol signs in with her passkey, so she is the actor of a sign-in event.
    let added = run(sandbox.command(&["--json", "user", "add", "carol"])).await;
    assert_eq!(added.status.code(), Some(0), "adding carol exits 0");
    let carol_id = stdout_json(&added)["user"]["id"]
        .as_str()
        .expect("carol's user ID")
        .to_owned();
    let carol_uuid: uuid::Uuid = carol_id.parse().expect("carol's ID is a UUID");
    let mut carol_passkey = enroll_user_passkey(&server, UserId(carol_uuid)).await;
    let carol_browser = signin(&server, &mut carol_passkey).await;
    let carol_tokens = cli_login(&server, &carol_browser).await;

    // A signed-in user who is not an administrator is refused.
    let carol_sandbox = Sandbox::new();
    carol_sandbox.write_config(server.base.as_str());
    carol_sandbox
        .token_store()
        .save("default", &carol_tokens)
        .expect("store carol's sign-in");
    let refused = run(carol_sandbox.command(&["audit"])).await;
    assert_eq!(
        refused.status.code(),
        Some(1),
        "a non-administrator exits 1"
    );
    assert!(
        stderr_text(&refused).starts_with("error: admin API error 403"),
        "the refusal is a 403"
    );
    assert_no_secrets(&refused, &carol_tokens);

    // The full log, oldest first, in the public JSON shape.
    let all = run(sandbox.command(&["--json", "audit"])).await;
    assert_eq!(all.status.code(), Some(0), "the audit read exits 0");
    assert_no_secrets(&all, &admin_tokens);
    let everything = events_of(&stdout_json(&all));
    assert!(
        everything.len() >= 4,
        "the bootstrap, the key, carol's add and her sign-in are in the log"
    );
    let times: Vec<OffsetDateTime> = everything
        .iter()
        .map(|event| {
            OffsetDateTime::parse(event["at"].as_str().unwrap_or_default(), &Rfc3339)
                .expect("an RFC 3339 time")
        })
        .collect();
    assert!(
        times.windows(2).all(|pair| pair[0] <= pair[1]),
        "the events are oldest first"
    );
    for event in &everything {
        let mut keys: Vec<&str> = event
            .as_object()
            .expect("an event is an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert!(
            keys == ["action", "actor_id", "at", "detail", "id"],
            "an event has exactly the public fields"
        );
    }
    let key = everything
        .iter()
        .find(|event| event["action"] == "key.create")
        .expect("the bootstrap key is audited");
    assert!(key["actor_id"].is_null(), "the system event has no actor");
    assert!(
        everything
            .iter()
            .any(|event| event["action"] == "user.signin" && event["actor_id"] == carol_id.as_str()),
        "carol's sign-in names carol"
    );

    // Human output: the columns, and the same events.
    let table = run(sandbox.command(&["audit"])).await;
    assert_eq!(table.status.code(), Some(0), "the table exits 0");
    assert_no_secrets(&table, &admin_tokens);
    let text = stdout_text(&table);
    let header = text
        .lines()
        .find(|line| line.contains("action"))
        .unwrap_or_default();
    let (at, action, actor, detail) = (
        header.find("at"),
        header.find("action"),
        header.find("actor"),
        header.find("detail"),
    );
    assert!(
        at.is_some() && action.is_some() && actor.is_some() && detail.is_some(),
        "the table has the at, action, actor and detail columns"
    );
    assert!(
        at < action && action < actor && actor < detail,
        "the columns come in that order"
    );
    assert!(text.contains("user.signin") && text.contains(&carol_id));

    // Filters: action, actor, and both together.
    let signins = run(sandbox.command(&["--json", "audit", "--action", "user.signin"])).await;
    assert_eq!(signins.status.code(), Some(0), "the action filter exits 0");
    let signin_events = events_of(&stdout_json(&signins));
    assert!(
        !signin_events.is_empty() && signin_events.iter().all(|e| e["action"] == "user.signin"),
        "only sign-ins match the action"
    );
    let carol_events = run(sandbox.command(&["--json", "audit", "--actor-id", &carol_id])).await;
    assert_eq!(
        carol_events.status.code(),
        Some(0),
        "the actor filter exits 0"
    );
    let carol_before = events_of(&stdout_json(&carol_events));
    assert!(
        !carol_before.is_empty()
            && carol_before
                .iter()
                .all(|e| e["actor_id"] == carol_id.as_str()),
        "only carol's events match the actor"
    );
    let both = run(sandbox.command(&[
        "--json",
        "audit",
        "--action",
        "user.signin",
        "--actor-id",
        &carol_id,
    ]))
    .await;
    assert_eq!(both.status.code(), Some(0), "the combined filters exit 0");
    let both_events = events_of(&stdout_json(&both));
    assert!(
        !both_events.is_empty()
            && both_events
                .iter()
                .all(|e| e["action"] == "user.signin" && e["actor_id"] == carol_id.as_str()),
        "the filters combine with AND"
    );

    // Time: `from` is inclusive, and `to` is exclusive.
    let first_at = everything[0]["at"]
        .as_str()
        .expect("an event time")
        .to_owned();
    let from_first = run(sandbox.command(&["--json", "audit", "--from", &first_at])).await;
    assert_eq!(from_first.status.code(), Some(0), "the from filter exits 0");
    assert_eq!(
        event_ids(&events_of(&stdout_json(&from_first))),
        event_ids(&everything),
        "a from equal to the first event time includes it"
    );
    let to_first = run(sandbox.command(&["--json", "audit", "--to", &first_at])).await;
    assert_eq!(to_first.status.code(), Some(0), "the to filter exits 0");
    let to_page = stdout_json(&to_first);
    assert!(
        events_of(&to_page).is_empty() && to_page["next_cursor"].is_null(),
        "a to equal to the first event time excludes it"
    );
    let empty = run(sandbox.command(&["audit"])).await;
    assert_eq!(empty.status.code(), Some(0), "the table exits 0");
    let empty_window = run(sandbox.command(&[
        "audit",
        "--from",
        "2000-01-01T00:00:00Z",
        "--to",
        "2000-01-02T00:00:00Z",
    ]))
    .await;
    assert_eq!(
        empty_window.status.code(),
        Some(0),
        "an empty window exits 0"
    );
    assert_eq!(stdout_text(&empty_window).trim(), "No audit events.");

    // Pagination: every page of size 2 visits every event once, in the full order.
    let mut collected: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0_u32;
    loop {
        let mut args: Vec<String> = vec![
            "--json".into(),
            "audit".into(),
            "--limit".into(),
            "2".into(),
        ];
        if let Some(next) = &cursor {
            args.push("--cursor".into());
            args.push(next.clone());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = run(sandbox.command(&refs)).await;
        assert_eq!(out.status.code(), Some(0), "a page read exits 0");
        let page = stdout_json(&out);
        let ids = event_ids(&events_of(&page));
        assert!(ids.len() <= 2, "the limit caps the page");
        collected.extend(ids);
        pages += 1;
        match page["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
        assert!(pages < 50, "the pages end");
    }
    assert!(pages >= 2, "the walk used more than one page");
    assert!(
        collected == event_ids(&everything),
        "the pages visit every event once, in the full order"
    );

    // The server's refusal of a cursor it cannot read. Times outside the years are refused locally, exit 2.
    let bad_cursor = run(sandbox.command(&["audit", "--cursor", "not-a-cursor"])).await;
    assert_eq!(
        bad_cursor.status.code(),
        Some(1),
        "a refused cursor exits 1"
    );
    assert!(
        stderr_text(&bad_cursor).starts_with("error: admin API error 400"),
        "the refusal is a 400"
    );
    assert!(!stderr_text(&bad_cursor).contains("not-a-cursor"));

    // Tombstone: carol's events stay under her ID after she is deleted.
    let deleted = run(sandbox.command(&["user", "delete", "carol"])).await;
    assert_eq!(deleted.status.code(), Some(0), "deleting carol exits 0");
    let carol_after = run(sandbox.command(&["--json", "audit", "--actor-id", &carol_id])).await;
    assert_eq!(
        carol_after.status.code(),
        Some(0),
        "the actor filter exits 0"
    );
    assert!(
        event_ids(&events_of(&stdout_json(&carol_after))) == event_ids(&carol_before),
        "carol's events survive her deletion under her ID"
    );
    let removed = run(sandbox.command(&["--json", "audit", "--action", "user.delete"])).await;
    let removal = events_of(&stdout_json(&removed));
    assert_eq!(removal.len(), 1, "one deletion is audited");
    assert!(
        removal[0]["actor_id"].is_string() && removal[0]["actor_id"] != carol_id.as_str(),
        "the deletion is the administrator's"
    );
    assert_no_secrets(&removed, &admin_tokens);
}

#[tokio::test]
async fn audit_sqlite() {
    audit_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn audit_postgres() {
    audit_on(Backend::Postgres).await;
}

// These helpers deliberately keep subprocess and HTTP payloads out of failure diagnostics.
async fn service_cli(sandbox: &Sandbox, args: &[&str]) -> Output {
    let mut command = sandbox.command(args);
    let runtime = sandbox.home.path().join("runtime");
    private_dir(&runtime);
    command
        .env("XDG_DATA_HOME", sandbox.home.path().join("data"))
        .env("XDG_CACHE_HOME", sandbox.home.path().join("cache"))
        .env("XDG_RUNTIME_DIR", &runtime)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", runtime.join("no-bus").display()),
        );
    tokio::task::spawn_blocking(move || {
        command
            .output()
            .unwrap_or_else(|_| panic!("CLI launch failed"))
    })
    .await
    .unwrap_or_else(|_| panic!("CLI task failed"))
}

fn service_json(output: &Output) -> Value {
    assert!(output.status.success(), "CLI command failed");
    serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("CLI JSON shape invalid"))
}

fn service_string<'a>(value: &'a Value, key: &str) -> &'a str {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| panic!("CLI field shape invalid"))
}

async fn service_post(
    server: &TestServer,
    path: &str,
    id: &str,
    secret: &str,
    form: &[(&str, &str)],
) -> (reqwest::StatusCode, Value) {
    let response = reqwest::Client::new()
        .post(
            server
                .base
                .join(path)
                .unwrap_or_else(|_| panic!("endpoint invalid")),
        )
        .basic_auth(id, Some(secret))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(form)
                .finish(),
        )
        .send()
        .await
        .unwrap_or_else(|_| panic!("HTTP request failed"));
    let status = response.status();
    let body = response.json().await.unwrap_or(Value::Null);
    (status, body)
}

async fn service_cli_probe(sandbox: &Sandbox, resource: &Output) {
    if !resource.status.success() {
        let probe = service_cli(
            sandbox,
            &[
                "app",
                "add",
                "Probe",
                "--target",
                "00000000-0000-4000-8000-000000000001",
                "--scope",
                "api:read",
            ],
        )
        .await;
        assert!(
            !probe.status.success(),
            "target probe unexpectedly succeeded"
        );
        let resource_unknown = String::from_utf8_lossy(&resource.stderr)
            .contains("unexpected argument '--resource-only'");
        let target_unknown =
            String::from_utf8_lossy(&probe.stderr).contains("unexpected argument '--target'");
        assert!(
            !(resource_unknown && target_unknown),
            "resource-only and target flags unavailable"
        );
    }
}

async fn service_cli_live_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _) = register_admin_with_passkey(&server, "alice").await;
    let (sandbox, _) = admin_sandbox(&server, &browser).await;
    let resource = service_cli(
        &sandbox,
        &["--json", "app", "add", "Resource", "--resource-only"],
    )
    .await;
    service_cli_probe(&sandbox, &resource).await;
    let resource_body = service_json(&resource);
    let resource_id = service_string(&resource_body["client"], "id");
    let resource_secret = service_string(&resource_body, "client_secret");
    assert!(
        resource_body["client"]["client_type"] == "confidential"
            && resource_body["client"]["skip_consent"] == false
            && resource_body["client"]["post_logout_redirect_uris"] == json!([]),
        "resource policy shape"
    );
    assert!(
        resource_body["client"]["grant_types"] == json!([]),
        "resource grant shape"
    );
    assert!(
        resource_body["client"]["redirect_uris"] == json!([]),
        "resource redirect shape"
    );
    assert!(
        resource_body["client"]["scopes"] == json!([]),
        "resource scope shape"
    );
    assert!(
        String::from_utf8_lossy(&resource.stdout)
            .matches(resource_secret)
            .count()
            == 1,
        "resource secret appears once"
    );
    let caller = service_cli(
        &sandbox,
        &[
            "--json",
            "app",
            "add",
            "Caller",
            "--target",
            resource_id,
            "--scope",
            "api:read",
            "--scope",
            "api:write",
        ],
    )
    .await;
    let caller_body = service_json(&caller);
    let caller_id = service_string(&caller_body["client"], "id");
    let caller_secret = service_string(&caller_body, "client_secret");
    assert!(
        caller_body["client"]["client_type"] == "confidential"
            && caller_body["client"]["redirect_uris"] == json!([])
            && caller_body["client"]["skip_consent"] == false
            && caller_body["client"]["scopes"] == json!(["api:read", "api:write"]),
        "caller policy shape"
    );
    assert!(
        caller_body["client"]["target_client_id"].as_str() == Some(resource_id),
        "target binding shape"
    );
    assert!(
        caller_body["client"]["grant_types"] == json!(["client_credentials"]),
        "caller grant shape"
    );
    assert!(
        String::from_utf8_lossy(&caller.stdout)
            .matches(caller_secret)
            .count()
            == 1,
        "caller secret appears once"
    );
    service_cli_reads(
        &sandbox,
        resource_id,
        resource_secret,
        caller_id,
        caller_secret,
    )
    .await;
    service_cli_lifecycle(
        &server,
        &sandbox,
        resource_id,
        resource_secret,
        caller_id,
        caller_secret,
    )
    .await;
}

async fn service_cli_reads(
    sandbox: &Sandbox,
    resource_id: &str,
    resource_secret: &str,
    caller_id: &str,
    caller_secret: &str,
) {
    for args in [
        vec!["--json", "app", "list"],
        vec!["--json", "app", "show", resource_id],
        vec!["--json", "app", "show", caller_id],
        vec!["app", "list"],
        vec!["app", "show", resource_id],
        vec!["app", "show", caller_id],
    ] {
        let output = service_cli(sandbox, &args).await;
        assert!(output.status.success(), "read command failed");
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(
                !text.contains(resource_secret) && !text.contains(caller_secret),
                "read output contains secret"
            );
        }
        if args[0] == "--json" {
            let body = service_json(&output);
            if args[2] == "list" {
                let clients = body
                    .as_array()
                    .unwrap_or_else(|| panic!("list shape invalid"));
                assert!(
                    clients
                        .iter()
                        .any(|c| c["id"].as_str() == Some(resource_id)
                            && c["grant_types"] == json!([])),
                    "resource missing from list"
                );
                assert!(
                    clients.iter().any(|c| c["id"].as_str() == Some(caller_id)
                        && c["target_client_id"].as_str() == Some(resource_id)),
                    "caller missing from list"
                );
            } else if args[3] == resource_id {
                assert!(
                    body["grant_types"] == json!([]) && body.get("target_client_id").is_none(),
                    "resource show shape"
                );
            } else {
                assert!(
                    body["target_client_id"].as_str() == Some(resource_id),
                    "caller show shape"
                );
            }
        } else {
            let text = String::from_utf8_lossy(&output.stdout).to_lowercase();
            if args[1] == "list" {
                assert!(
                    text.matches("resource").count() >= 2
                        && text.contains("caller")
                        && (text.contains("service")
                            || text.contains("machine")
                            || text.contains("client_credentials")),
                    "human list kind shape"
                );
            } else if args[2] == resource_id {
                assert!(
                    text.matches("resource").count() >= 2,
                    "human resource kind shape"
                );
            } else {
                assert!(
                    text.contains("caller")
                        && text.contains(resource_id)
                        && (text.contains("service")
                            || text.contains("machine")
                            || text.contains("client_credentials")),
                    "human caller target shape"
                );
            }
        }
    }
}

async fn service_revocations(server: &TestServer) -> usize {
    server
        .app_state
        .store
        .list_audit(&server.app_state.tenant.id)
        .await
        .unwrap_or_else(|_| panic!("audit read failed"))
        .iter()
        .filter(|event| event.action == "token.access_revoked")
        .count()
}

async fn service_cli_lifecycle(
    server: &TestServer,
    sandbox: &Sandbox,
    resource_id: &str,
    resource_secret: &str,
    caller_id: &str,
    caller_secret: &str,
) {
    let shown = service_json(&service_cli(sandbox, &["--json", "app", "show", caller_id]).await);
    assert!(
        shown["target_client_id"].as_str() == Some(resource_id),
        "shown target shape"
    );
    let changed = service_json(
        &service_cli(
            sandbox,
            &["--json", "app", "update", caller_id, "--scope", "api:read"],
        )
        .await,
    );
    assert!(
        changed["scopes"] == json!(["api:read"]),
        "updated scope shape"
    );
    assert!(
        changed["target_client_id"].as_str() == Some(resource_id),
        "updated target shape"
    );
    let form = [("grant_type", "client_credentials"), ("scope", "api:read")];
    let (status, token_body) = service_post(server, "token", caller_id, caller_secret, &form).await;
    assert!(status == reqwest::StatusCode::OK, "token status");
    let token = service_string(&token_body, "access_token");
    assert!(
        token_body.get("refresh_token").is_none() && token_body.get("id_token").is_none(),
        "token response shape"
    );
    let removed_scope = [("grant_type", "client_credentials"), ("scope", "api:write")];
    let (status, body) =
        service_post(server, "token", caller_id, caller_secret, &removed_scope).await;
    assert!(
        status == reqwest::StatusCode::BAD_REQUEST && body["error"] == "invalid_scope",
        "removed scope status"
    );
    let revoke = [("token", token)];
    let (status, _) = service_post(server, "revoke", resource_id, resource_secret, &revoke).await;
    assert!(status == reqwest::StatusCode::OK, "unrelated revoke status");
    assert!(
        service_revocations(server).await == 0,
        "unrelated revoke audit shape"
    );
    let (status, _) = service_post(server, "revoke", caller_id, caller_secret, &revoke).await;
    assert!(status == reqwest::StatusCode::OK, "owner revoke status");
    assert!(
        service_revocations(server).await == 1,
        "owner revoke audit shape"
    );
    let rotated_output = service_cli(sandbox, &["--json", "app", "rotate-secret", caller_id]).await;
    let rotated = service_json(&rotated_output);
    let new_secret = service_string(&rotated, "client_secret");
    assert!(
        String::from_utf8_lossy(&rotated_output.stdout)
            .matches(new_secret)
            .count()
            == 1,
        "rotation secret appears once"
    );
    assert!(new_secret != caller_secret, "rotation secret shape");
    assert!(
        rotated["client"]["target_client_id"].as_str() == Some(resource_id),
        "rotated target shape"
    );
    let (status, _) = service_post(server, "token", caller_id, caller_secret, &form).await;
    assert!(
        status == reqwest::StatusCode::UNAUTHORIZED,
        "old credential status"
    );
    let (status, _) = service_post(server, "token", caller_id, new_secret, &form).await;
    assert!(status == reqwest::StatusCode::OK, "new credential status");
    for id in [caller_id, resource_id] {
        let output = service_cli(sandbox, &["app", "delete", id]).await;
        assert!(output.status.success(), "delete command failed");
        let output = service_cli(sandbox, &["app", "show", id]).await;
        assert!(!output.status.success(), "deleted client remains readable");
    }
}

#[tokio::test]
async fn service_cli_live_sqlite() {
    service_cli_live_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn service_cli_live_postgres() {
    service_cli_live_on(Backend::Postgres).await;
}

/// The fields a signing key may carry on the wire: the required ones, then the ones shown only once they
/// have an end.
const KEY_FIELDS_REQUIRED: [&str; 5] = ["kid", "alg", "status", "created_at", "activates_at"];
const KEY_FIELDS_OPTIONAL: [&str; 2] = ["signing_ends_at", "published_until"];
/// The statuses a signing key may report, in the order the server defines them.
const KEY_STATUSES: [&str; 5] = ["pending", "signing", "published", "logout_only", "retired"];

/// Checks one signing key from `hatid --json key list` or a rotation: exactly the fields the wire type
/// defines, no key material, and an algorithm and status from the sets the server defines.
fn assert_key_shape(key: &Value) {
    let object = key
        .as_object()
        .unwrap_or_else(|| panic!("signing key shape invalid"));
    for field in KEY_FIELDS_REQUIRED {
        assert!(object.contains_key(field), "signing key field missing");
    }
    for field in object.keys() {
        assert!(
            KEY_FIELDS_REQUIRED.contains(&field.as_str())
                || KEY_FIELDS_OPTIONAL.contains(&field.as_str()),
            "signing key carries an unexpected field"
        );
    }
    assert!(
        matches!(key["alg"].as_str(), Some("ES256" | "RS256")),
        "signing key algorithm is not supported"
    );
    assert!(
        key["status"]
            .as_str()
            .is_some_and(|status| KEY_STATUSES.contains(&status)),
        "signing key status is not defined"
    );
}

/// Checks a key list: an array of well-formed keys, with no key ID listed twice.
fn assert_key_rows(list: &Value) {
    let keys = list
        .as_array()
        .unwrap_or_else(|| panic!("key list shape invalid"));
    assert!(!keys.is_empty(), "key list is empty");
    let mut kids: Vec<&str> = Vec::new();
    for key in keys {
        assert_key_shape(key);
        let kid = service_string(key, "kid");
        assert!(!kids.contains(&kid), "a key ID is listed twice");
        kids.push(kid);
    }
}

/// The key ID of the one key of `alg` that is signing now. A list with no such key, or with two, fails.
fn signing_kid(list: &Value, alg: &str) -> String {
    let signing: Vec<&Value> = list
        .as_array()
        .unwrap_or_else(|| panic!("key list shape invalid"))
        .iter()
        .filter(|key| key["alg"] == alg && key["status"] == "signing")
        .collect();
    assert!(signing.len() == 1, "one key of each algorithm is signing");
    service_string(signing[0], "kid").to_owned()
}

/// The listed key with `kid`. A key that is not listed fails.
fn key_with_kid<'a>(list: &'a Value, kid: &str) -> &'a Value {
    list.as_array()
        .unwrap_or_else(|| panic!("key list shape invalid"))
        .iter()
        .find(|key| key["kid"] == kid)
        .unwrap_or_else(|| panic!("the key is not listed"))
}

/// How many listed keys report `status`.
fn keys_with_status(list: &Value, status: &str) -> usize {
    list.as_array()
        .unwrap_or_else(|| panic!("key list shape invalid"))
        .iter()
        .filter(|key| key["status"] == status)
        .count()
}

/// A repeated rotation of a key that is no longer signing: exit 1, nothing on stdout, and the fixed
/// message on stderr.
fn assert_not_current_refusal(output: &Output) {
    assert!(
        output.status.code() == Some(1),
        "a key that is not signing now is refused with exit 1"
    );
    assert!(
        stdout_text(output).is_empty(),
        "a refused rotation prints nothing on stdout"
    );
    assert!(
        stderr_text(output).contains("not the one signing now"),
        "the refusal names the key that is not signing now"
    );
}

/// The stored administrator sign-in still reaches the server.
async fn assert_sign_in_works(sandbox: &Sandbox) {
    let whoami = service_cli(sandbox, &["--json", "whoami"]).await;
    assert!(whoami.status.success(), "the CLI sign-in is refused");
}

/// Registers a public application with the RS256 ID token algorithm through the CLI, reads it back in both
/// formats and in the list, then sets it back to ES256. Returns its ID. Nothing here needs a key endpoint.
async fn id_token_alg_registration(sandbox: &Sandbox) -> String {
    let added = service_cli(
        sandbox,
        &[
            "--json",
            "app",
            "add",
            "Notes",
            "--type",
            "public",
            "--redirect",
            APP_REDIRECT,
            "--id-token-alg",
            "RS256",
        ],
    )
    .await;
    let body = service_json(&added);
    assert!(
        body["client"]["id_token_signed_response_alg"] == "RS256",
        "registration keeps RS256"
    );
    assert!(
        body["client_secret"].is_null(),
        "a public application has no secret"
    );
    let id = service_string(&body["client"], "id").to_owned();

    let shown = service_json(&service_cli(sandbox, &["--json", "app", "show", id.as_str()]).await);
    assert!(
        shown["id_token_signed_response_alg"] == "RS256",
        "show reads RS256"
    );
    let text = service_cli(sandbox, &["app", "show", id.as_str()]).await;
    assert!(text.status.success(), "text show failed");
    assert!(
        stdout_text(&text).contains("ID token algorithm: RS256"),
        "text show prints RS256"
    );
    let listed = service_json(&service_cli(sandbox, &["--json", "app", "list"]).await);
    assert!(
        listed
            .as_array()
            .is_some_and(|clients| clients.iter().any(|c| {
                c["id"].as_str() == Some(id.as_str())
                    && c["id_token_signed_response_alg"] == "RS256"
            })),
        "list reads RS256"
    );

    let updated = service_json(
        &service_cli(
            sandbox,
            &[
                "--json",
                "app",
                "update",
                id.as_str(),
                "--id-token-alg",
                "ES256",
            ],
        )
        .await,
    );
    assert!(
        updated["id_token_signed_response_alg"] == "ES256",
        "update returns ES256"
    );
    let back = service_json(&service_cli(sandbox, &["--json", "app", "show", id.as_str()]).await);
    assert!(
        back["id_token_signed_response_alg"] == "ES256",
        "show reads ES256 after the update"
    );
    id
}

async fn id_token_alg_cli_live_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _) = register_admin_with_passkey(&server, "alice").await;
    let (sandbox, _) = admin_sandbox(&server, &browser).await;
    let id = id_token_alg_registration(&sandbox).await;
    assert_sign_in_works(&sandbox).await;
    let deleted = service_cli(&sandbox, &["app", "delete", id.as_str()]).await;
    assert!(deleted.status.success(), "delete command failed");
}

#[tokio::test]
async fn id_token_alg_cli_live_sqlite() {
    id_token_alg_cli_live_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn id_token_alg_cli_live_postgres() {
    id_token_alg_cli_live_on(Backend::Postgres).await;
}

/// The signing-key lifecycle through the CLI on one server: registration with RS256, the key list in both
/// formats, two manual ES256 rotations (one per format), a repeated rotation refused with 409, an unknown
/// key, and the administrator's sign-in working throughout. It needs `GET /api/v1/keys` and
/// `POST /api/v1/keys/{kid}/rotate`, so it fails until the server serves them.
async fn signing_key_cli_live_on(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (browser, _) = register_admin_with_passkey(&server, "alice").await;
    let (sandbox, _) = admin_sandbox(&server, &browser).await;
    let app_id = id_token_alg_registration(&sandbox).await;
    assert_sign_in_works(&sandbox).await;

    let listed = service_cli(&sandbox, &["--json", "key", "list"]).await;
    assert!(
        listed.status.success(),
        "key list endpoint did not return the signing keys"
    );
    let before = service_json(&listed);
    assert_key_rows(&before);
    let rs_kid = signing_kid(&before, "RS256");
    let first_kid = signing_kid(&before, "ES256");
    let before_count = before.as_array().map_or(0, Vec::len);

    let table = service_cli(&sandbox, &["key", "list"]).await;
    assert!(table.status.success(), "text key list failed");
    let table_text = stdout_text(&table);
    for header in [
        "key ID",
        "algorithm",
        "status",
        "signs until",
        "published until",
    ] {
        assert!(table_text.contains(header), "key table header missing");
    }
    assert!(
        table_text.contains(first_kid.as_str()) && table_text.contains(rs_kid.as_str()),
        "key table lists both signing keys"
    );
    assert!(
        table_text.contains("ES256") && table_text.contains("RS256"),
        "key table shows both algorithms"
    );

    let rotated = service_cli(&sandbox, &["--json", "key", "rotate", first_kid.as_str()]).await;
    assert!(
        rotated.status.success(),
        "key rotate endpoint did not rotate the signing key"
    );
    let first = service_json(&rotated);
    assert_key_shape(&first["key"]);
    assert_key_shape(&first["replaced"]);
    assert!(
        first["replaced"]["kid"] == first_kid.as_str(),
        "rotation names the replaced key"
    );
    assert!(
        first["key"]["alg"] == "ES256" && first["key"]["status"] == "signing",
        "the successor is ES256 and signs at once"
    );
    let second_kid = service_string(&first["key"], "kid").to_owned();
    assert!(second_kid != first_kid, "the successor has its own key ID");

    let text = service_cli(&sandbox, &["key", "rotate", second_kid.as_str()]).await;
    assert!(text.status.success(), "text rotation failed");
    let text_out = stdout_text(&text);
    assert!(
        text_out.contains(&format!("Replaced key ID: {second_kid}")),
        "text rotation names the replaced key"
    );
    assert!(
        text_out.contains(
            "Apps that cached the key set may refuse sign-ins until they fetch it again."
        ),
        "text rotation warns about cached key sets"
    );
    let third_kid = line_value(&text_out, "New key ID: ");
    assert!(third_kid != second_kid, "the second successor is new");

    signing_key_cli_settles(
        &sandbox,
        &app_id,
        &rs_kid,
        before_count,
        [&first_kid, &second_kid, &third_kid],
    )
    .await;
}

/// The end of the lifecycle, after two manual rotations: a repeated rotation and an unknown key are
/// refused, the list holds exactly the keys the rotations should leave, and the sign-in still works.
/// Then the application is deleted.
async fn signing_key_cli_settles(
    sandbox: &Sandbox,
    app_id: &str,
    rs_kid: &str,
    before_count: usize,
    [first_kid, second_kid, third_kid]: [&String; 3],
) {
    let repeated_json =
        service_cli(sandbox, &["--json", "key", "rotate", first_kid.as_str()]).await;
    assert_not_current_refusal(&repeated_json);
    let repeated_text = service_cli(sandbox, &["key", "rotate", first_kid.as_str()]).await;
    assert_not_current_refusal(&repeated_text);

    let unknown = service_cli(sandbox, &["key", "rotate", "no-such-key"]).await;
    assert!(
        unknown.status.code() == Some(1)
            && stdout_text(&unknown).is_empty()
            && stderr_text(&unknown).contains("hatid key list"),
        "an unknown key is refused with the fixed message"
    );

    let after = service_json(&service_cli(sandbox, &["--json", "key", "list"]).await);
    assert_key_rows(&after);
    assert!(
        after.as_array().map_or(0, Vec::len) == before_count + 2,
        "each rotation adds one key"
    );
    assert!(
        keys_with_status(&after, "signing") == 2,
        "one ES256 and one RS256 key sign"
    );
    assert!(
        signing_kid(&after, "ES256") == third_kid.as_str(),
        "the newest ES256 key signs"
    );
    assert!(
        signing_kid(&after, "RS256") == rs_kid,
        "the RS256 key is untouched"
    );
    for kid in [first_kid.as_str(), second_kid.as_str()] {
        let ended = key_with_kid(&after, kid);
        assert!(
            ended["status"] == "published",
            "a rotated key is published, not signing"
        );
        assert!(
            ended.get("signing_ends_at").is_some() && ended.get("published_until").is_some(),
            "a rotated key has its end times"
        );
    }
    let after_text = service_cli(sandbox, &["key", "list"]).await;
    assert!(after_text.status.success(), "text key list failed after");
    assert!(
        stdout_text(&after_text).contains(third_kid.as_str()),
        "key table lists the newest key"
    );
    assert_sign_in_works(sandbox).await;

    let deleted = service_cli(sandbox, &["app", "delete", app_id]).await;
    assert!(deleted.status.success(), "delete command failed");
}

#[tokio::test]
async fn signing_key_cli_live_sqlite() {
    signing_key_cli_live_on(Backend::Sqlite).await;
}

#[tokio::test]
async fn signing_key_cli_live_postgres() {
    signing_key_cli_live_on(Backend::Postgres).await;
}

/// One request as the local fake admin API received it: its request line, whether it carried a bearer
/// header, and its body. The token itself is never recorded.
struct SeenRequest {
    line: String,
    bearer: bool,
    body: String,
}

/// A loopback admin API that answers one request per reply, in order, and reports each request it
/// receives. The fake serves no other path, so every command under test gets exactly the replies it
/// is given. Returns the server URL, with its trailing slash, and the channel of requests.
fn mock_admin(
    replies: Vec<(&'static str, String)>,
) -> (String, std::sync::mpsc::Receiver<SeenRequest>) {
    use std::io::{Read, Write};
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let server = format!(
        "http://127.0.0.1:{}/",
        listener.local_addr().expect("the bound address").port()
    );
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for (status, body) in replies {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut raw = Vec::new();
            let mut chunk = [0_u8; 1024];
            let split = loop {
                if let Some(at) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
                    break at;
                }
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break raw.len(),
                    Ok(read) => raw.extend_from_slice(&chunk[..read]),
                }
            };
            let head = String::from_utf8_lossy(&raw[..split]).into_owned();
            let length = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut body_bytes = raw.get(split + 4..).unwrap_or_default().to_vec();
            while body_bytes.len() < length {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => body_bytes.extend_from_slice(&chunk[..read]),
                }
            }
            let _ = sent.send(SeenRequest {
                line: head.lines().next().unwrap_or_default().to_owned(),
                bearer: head.lines().any(|line| {
                    line.to_ascii_lowercase()
                        .starts_with("authorization: bearer ")
                }),
                body: String::from_utf8_lossy(&body_bytes).into_owned(),
            });
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (server, received)
}

/// A sign-in for `server` that the CLI accepts without refreshing: it names the server as its issuer and
/// expires well after the test.
fn mock_sign_in(sandbox: &Sandbox, server: &str) {
    sandbox.write_config(server);
    let tokens = TokenSet {
        access_token: token_naming(server.trim_end_matches('/')),
        refresh_token: Some("refresh-token-for-test".to_owned()),
        id_token: None,
        expires_at: OffsetDateTime::now_utc() + TimeDuration::hours(1),
        scope: format!("openid {ADMIN_SCOPE}"),
    };
    sandbox
        .token_store()
        .save("default", &tokens)
        .expect("store the sign-in");
}

const KEY_LIST: &str = r#"[{"kid":"kid-new","alg":"RS256","status":"signing","created_at":"2026-12-22T00:00:00Z","activates_at":"2026-12-22T00:00:00Z"},{"kid":"kid-old","alg":"ES256","status":"published","created_at":"2026-12-01T00:00:00Z","activates_at":"2026-12-01T00:00:00Z","signing_ends_at":"2026-12-22T00:00:00Z","published_until":"2026-12-22T00:15:00Z"}]"#;

const KEY_ROTATED: &str = r#"{"key":{"kid":"kid-new","alg":"ES256","status":"signing","created_at":"2026-12-22T00:00:00Z","activates_at":"2026-12-22T00:00:00Z"},"replaced":{"kid":"kid-old","alg":"ES256","status":"published","created_at":"2026-12-01T00:00:00Z","activates_at":"2026-12-01T00:00:00Z","signing_ends_at":"2026-12-22T00:00:00Z","published_until":"2026-12-22T00:15:00Z"}}"#;

/// A registered client as an older server answers it: no algorithm field.
const CLIENT_BEFORE_0015: &str = r#"{"id":"8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d","name":"Notes","client_type":"public","redirect_uris":["https://app.example.test/cb"],"grant_types":["authorization_code"],"scopes":["openid"],"skip_consent":true}"#;

/// The same client with the algorithm the server now stores.
const CLIENT_RS256: &str = r#"{"id":"8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d","name":"Notes","client_type":"public","redirect_uris":["https://app.example.test/cb"],"grant_types":["authorization_code"],"scopes":["openid"],"skip_consent":true,"id_token_signed_response_alg":"RS256"}"#;

#[tokio::test]
async fn key_list_prints_a_table_and_json_is_one_document() {
    let (server, seen) = mock_admin(vec![
        ("200 OK", KEY_LIST.to_owned()),
        ("200 OK", KEY_LIST.to_owned()),
    ]);
    let sandbox = Sandbox::new();
    mock_sign_in(&sandbox, &server);

    let table = run(sandbox.command(&["key", "list"])).await;
    assert_eq!(table.status.code(), Some(0), "{}", stderr_text(&table));
    let text = stdout_text(&table);
    for header in [
        "key ID",
        "algorithm",
        "status",
        "signs until",
        "published until",
    ] {
        assert!(text.contains(header), "the table has {header}: {text}");
    }
    assert!(text.contains("kid-new") && text.contains("RS256"), "{text}");
    assert!(text.contains("2026-12-22T00:15:00Z"), "{text}");
    let first = seen.recv().expect("the list was requested");
    assert_eq!(first.line, "GET /api/v1/keys HTTP/1.1");
    assert!(first.bearer, "the list carries the sign-in");
    assert!(first.body.is_empty(), "a list sends no body");

    let json = run(sandbox.command(&["--json", "key", "list"])).await;
    assert_eq!(json.status.code(), Some(0), "{}", stderr_text(&json));
    let keys = stdout_json(&json);
    assert_eq!(
        keys.as_array().map(Vec::len),
        Some(2),
        "every key, as one JSON array"
    );
    assert_eq!(keys[0]["kid"], "kid-new");
    seen.recv().expect("the JSON list was requested");
}

#[tokio::test]
async fn key_rotate_posts_once_with_no_body_and_warns_about_cached_sets() {
    let (server, seen) = mock_admin(vec![
        ("200 OK", KEY_ROTATED.to_owned()),
        ("200 OK", KEY_ROTATED.to_owned()),
    ]);
    let sandbox = Sandbox::new();
    mock_sign_in(&sandbox, &server);

    let text_run = run(sandbox.command(&["key", "rotate", "kid-old"])).await;
    assert_eq!(
        text_run.status.code(),
        Some(0),
        "{}",
        stderr_text(&text_run)
    );
    let text = stdout_text(&text_run);
    assert!(text.contains("New key ID: kid-new"), "{text}");
    assert!(text.contains("Replaced key ID: kid-old"), "{text}");
    assert!(
        text.contains(
            "Apps that cached the key set may refuse sign-ins until they fetch it again."
        ),
        "{text}"
    );
    let sent = seen.recv().expect("the rotation was requested");
    assert_eq!(sent.line, "POST /api/v1/keys/kid-old/rotate HTTP/1.1");
    assert!(sent.bearer, "the rotation carries the sign-in");
    assert!(sent.body.is_empty(), "a rotation sends no body");

    let json = run(sandbox.command(&["--json", "key", "rotate", "kid-old"])).await;
    assert_eq!(json.status.code(), Some(0), "{}", stderr_text(&json));
    assert_eq!(stdout_json(&json)["key"]["kid"], "kid-new");
    seen.recv().expect("the JSON rotation was requested");
}

#[tokio::test]
async fn key_rotate_refusals_are_fixed_text_and_never_echo_the_server() {
    let marker = "server-echo-marker";
    let body_404 = format!(r#"{{"error":"not_found","message":"no key {marker}"}}"#);
    let body_409 = format!(r#"{{"error":"not_current","message":"key {marker} is not current"}}"#);
    let (server, seen) = mock_admin(vec![
        ("404 Not Found", body_404),
        ("409 Conflict", body_409),
    ]);
    let sandbox = Sandbox::new();
    mock_sign_in(&sandbox, &server);

    for (label, code, needle) in [
        ("404", 1, "hatid key list"),
        ("409", 1, "not the one signing now"),
    ] {
        let kid = if label == "404" {
            "kid-gone"
        } else {
            "kid-old"
        };
        let output = run(sandbox.command(&["--json", "key", "rotate", kid])).await;
        assert_eq!(
            output.status.code(),
            Some(code),
            "{label}: {}",
            stderr_text(&output)
        );
        assert!(
            stdout_text(&output).is_empty(),
            "{label}: --json prints nothing on failure"
        );
        let err = stderr_text(&output);
        assert!(err.contains(needle), "{label}: {err}");
        assert!(!err.contains(marker), "{label}: the server text stays out");
        seen.recv().expect("the refused rotation was requested");
    }
}

#[tokio::test]
async fn app_add_sends_the_algorithm_only_when_the_flag_names_one() {
    let (server, seen) = mock_admin(vec![
        (
            "200 OK",
            format!(r#"{{"client":{CLIENT_RS256},"client_secret":null}}"#),
        ),
        (
            "200 OK",
            format!(r#"{{"client":{CLIENT_BEFORE_0015},"client_secret":null}}"#),
        ),
    ]);
    let sandbox = Sandbox::new();
    mock_sign_in(&sandbox, &server);

    let named = run(sandbox.command(&[
        "app",
        "add",
        "Notes",
        "--type",
        "public",
        "--redirect",
        "https://app.example.test/cb",
        "--id-token-alg",
        "RS256",
    ]))
    .await;
    assert_eq!(named.status.code(), Some(0), "{}", stderr_text(&named));
    let body = serde_json::from_str::<Value>(&seen.recv().expect("the add was requested").body)
        .expect("the add body is JSON");
    assert_eq!(
        body["id_token_signed_response_alg"], "RS256",
        "the flag is sent exactly"
    );

    let plain = run(sandbox.command(&[
        "app",
        "add",
        "Notes",
        "--type",
        "public",
        "--redirect",
        "https://app.example.test/cb",
    ]))
    .await;
    assert_eq!(plain.status.code(), Some(0), "{}", stderr_text(&plain));
    let body = serde_json::from_str::<Value>(&seen.recv().expect("the add was requested").body)
        .expect("the add body is JSON");
    assert!(
        body.get("id_token_signed_response_alg").is_none(),
        "no flag sends no algorithm, so the server keeps ES256"
    );
}

#[tokio::test]
async fn app_update_sends_only_the_algorithm_and_show_reads_older_clients_as_es256() {
    let (server, seen) = mock_admin(vec![
        ("200 OK", CLIENT_RS256.to_owned()),
        ("200 OK", CLIENT_BEFORE_0015.to_owned()),
    ]);
    let sandbox = Sandbox::new();
    mock_sign_in(&sandbox, &server);

    let updated = run(sandbox.command(&[
        "app",
        "update",
        "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d",
        "--id-token-alg",
        "RS256",
    ]))
    .await;
    assert_eq!(updated.status.code(), Some(0), "{}", stderr_text(&updated));
    let sent = seen.recv().expect("the update was requested");
    assert_eq!(
        sent.line,
        "PATCH /api/v1/clients/8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d HTTP/1.1"
    );
    let body = serde_json::from_str::<Value>(&sent.body).expect("the update body is JSON");
    assert_eq!(
        body,
        json!({"id_token_signed_response_alg": "RS256"}),
        "nothing else is sent"
    );

    let shown =
        run(sandbox.command(&["app", "show", "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d"])).await;
    assert_eq!(shown.status.code(), Some(0), "{}", stderr_text(&shown));
    assert!(
        stdout_text(&shown).contains("ID token algorithm: ES256"),
        "an older server's client reads as ES256: {}",
        stdout_text(&shown)
    );
    seen.recv().expect("the show was requested");
}

#[tokio::test]
async fn an_id_token_algorithm_that_conflicts_is_a_usage_error_before_any_request() {
    let sandbox = Sandbox::new();
    sandbox.write_config("http://127.0.0.1:9/");
    for args in [
        vec![
            "app",
            "add",
            "caller",
            "--target",
            "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d",
            "--scope",
            "api:read",
            "--id-token-alg",
            "RS256",
        ],
        vec![
            "app",
            "add",
            "resource",
            "--resource-only",
            "--id-token-alg",
            "RS256",
        ],
        vec![
            "app",
            "update",
            "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d",
            "--id-token-alg",
            "HS256",
        ],
    ] {
        let output = run(sandbox.command(&args)).await;
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr_text(&output)
        );
        assert!(
            stdout_text(&output).is_empty(),
            "{args:?}: nothing is printed"
        );
    }
}
