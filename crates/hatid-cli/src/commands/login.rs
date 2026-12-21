//! `hatid login`: signs in through the browser, or with `--device` by a code, then saves the sign-in
//! and the server under the profile.

use std::io::Write as _;

use hatid::client::{
    ClientError, DevicePrompt, LoginOptions, TokenSet, login_device, login_loopback,
    validate_profile,
};
use hatid::{ADMIN_SCOPE, CLI_CLIENT_ID};
use serde::Serialize;
use url::Url;

use super::print_json;
use crate::binding;
use crate::display::escape_control;
use crate::lock::StateLock;
use crate::profile;
use crate::transaction::{self, Change, Hook};
use crate::{Context, Failure, StoreOpener};

/// The scopes the command-line client asks for, the admin scope included.
const SCOPES: [&str; 5] = ["openid", "profile", "email", "groups", "offline_access"];

#[derive(Serialize)]
struct SignedIn<'a> {
    profile: &'a str,
    server: &'a str,
}

pub async fn run(ctx: &Context, server: &str, device: bool) -> Result<(), Failure> {
    let issuer =
        Url::parse(server).map_err(|err| Failure::Error(format!("invalid server URL: {err}")))?;
    // A bad profile name fails before the browser opens. The check is lexical: it opens no store,
    // so a broken token directory cannot stop a login whose profile does not use it.
    validate_profile(&ctx.profile)?;

    let mut scopes: Vec<String> = SCOPES.iter().map(|scope| (*scope).to_owned()).collect();
    scopes.push(ADMIN_SCOPE.to_owned());
    let options = LoginOptions {
        issuer: issuer.clone(),
        client_id: CLI_CLIENT_ID.to_owned(),
        scopes,
    };
    let tokens = if device {
        sign_in_with_code(&options).await?
    } else {
        // A browser that cannot be opened (headless, or over SSH) is a warning, not a failure: the
        // link is printed, and the listener keeps waiting for the callback.
        login_loopback(&options, |authorize| {
            eprintln!("Open this link to sign in:\n{authorize}");
            if let Err(err) = open::that(authorize.as_str()) {
                eprintln!(
                    "warning: could not open a browser ({err}); open the link above yourself"
                );
            }
            Ok(())
        })
        .await?
    };
    save_sign_in(ctx, &issuer, &tokens)
}

/// Signs in with a code: the link and the code are shown once on stderr, then the sign-in polls
/// until it is approved, refused or expires. No browser is opened and no listener is started.
async fn sign_in_with_code(options: &LoginOptions) -> Result<TokenSet, Failure> {
    let mut prompt_failed = false;
    let result = login_device(options, |prompt| {
        show_code(prompt).map_err(|_| {
            prompt_failed = true;
            ClientError::Protocol("the sign-in prompt could not be written".to_owned())
        })
    })
    .await;
    match result {
        Ok(tokens) => Ok(tokens),
        // The prompt is the only way to approve the sign-in, so a prompt that cannot be shown stops
        // it before any poll. The text is this command's own, not the library's.
        Err(_) if prompt_failed => Err(Failure::Error(
            "the sign-in code could not be shown on stderr; nothing was saved".to_owned(),
        )),
        Err(err) => Err(err.into()),
    }
}

/// Writes the link and the code to stderr, each control character escaped, and flushes before the
/// poll starts, so the person sees them before anything waits.
fn show_code(prompt: &DevicePrompt) -> std::io::Result<()> {
    let mut stderr = std::io::stderr().lock();
    writeln!(stderr, "To sign in, open this link on any device:")?;
    writeln!(stderr, "{}", escape_control(prompt.verification_uri()))?;
    writeln!(
        stderr,
        "and enter this code: {}",
        escape_control(prompt.user_code())
    )?;
    writeln!(
        stderr,
        "The code expires in {} seconds.",
        prompt.expires_in().as_secs()
    )?;
    stderr.flush()
}

/// Checks that the sign-in came from `issuer`, saves it under the profile, and prints the result.
/// Both ways to sign in end here, so the saved result and the printed result are the same.
fn save_sign_in(ctx: &Context, issuer: &Url, tokens: &TokenSet) -> Result<(), Failure> {
    if binding::issuer_of(&tokens.access_token)? != binding::expected_issuer(issuer) {
        return Err(Failure::Error(
            "the sign-in was not issued by the server given to --server; nothing was saved"
                .to_owned(),
        ));
    }
    let note = commit_sign_in(
        ctx.open,
        &ctx.hatid_dir,
        &ctx.profile,
        tokens,
        issuer,
        ctx.env_file,
        ctx.probe,
    )?;
    if let Some(note) = note {
        eprintln!("warning: {}", escape_control(&note));
    }

    if ctx.json {
        print_json(&SignedIn {
            profile: &ctx.profile,
            server: issuer.as_str(),
        })
    } else {
        println!("Signed in.");
        Ok(())
    }
}

/// Signs `profile_name` in with `tokens`, for `server`, as one change under the state lock.
///
/// The change is the transaction in `transaction.rs`: a new credential in a new slot, then the
/// configuration names it. The destination store is chosen under the lock by [`crate::choose_store_kind`]
/// (the `HATID_TOKEN_STORE=file` override, else the recorded store, else the keyring if it works now,
/// else files). The previous sign-in stays in force until the configuration names the new one, so a
/// failure before that leaves it usable.
///
/// Returns `Ok(None)` when the sign-in is in force and cleaned up, and `Ok(Some(note))` when it is in
/// force but a removal is pending (the next command retries it).
///
/// # Errors
/// Returns the failure that stopped the change before its commit point, and says whether the
/// previous sign-in was kept.
pub fn commit_sign_in(
    open: StoreOpener,
    hatid_dir: &std::path::Path,
    profile_name: &str,
    tokens: &TokenSet,
    server: &Url,
    env_file: bool,
    keyring_works: fn() -> bool,
) -> Result<Option<String>, Failure> {
    commit_sign_in_with(
        open,
        hatid_dir,
        profile_name,
        tokens,
        server,
        env_file,
        keyring_works,
        &transaction::no_faults,
    )
}

/// [`commit_sign_in`] with a hook that can inject failures at each step of the change. Tests use it
/// to stop the change at any point.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is a separate input of the change; a struct would only rename them"
)]
pub fn commit_sign_in_with(
    open: StoreOpener,
    hatid_dir: &std::path::Path,
    profile_name: &str,
    tokens: &TokenSet,
    server: &Url,
    env_file: bool,
    keyring_works: fn() -> bool,
    hook: Hook<'_>,
) -> Result<Option<String>, Failure> {
    let _lock = StateLock::acquire(hatid_dir)?;
    transaction::settle(hatid_dir, open, hook)?;
    let config_file = profile::config_file(hatid_dir);
    let config = profile::load(&config_file)?;
    transaction::ensure_no_case_collision(&config, profile_name)?;
    let before = transaction::authoritative(&config, profile_name)?;
    let recorded = profile::store_for(&config, profile_name);
    let kind = crate::choose_store_kind(env_file, recorded, keyring_works);
    let change = Change::SignedIn {
        server: server.clone(),
        store: kind,
        tokens: tokens.clone(),
    };
    match transaction::apply(hatid_dir, open, profile_name, &change, hook) {
        Ok(note) => Ok(note),
        Err(cause) => {
            // Restart: finish what the failed change left, as the next command would, then say what
            // the user can rely on.
            let _ = transaction::settle(hatid_dir, open, &transaction::no_faults);
            let outcome = match profile::load(&config_file) {
                Ok(config) => match transaction::authoritative(&config, profile_name) {
                    Ok(now) if now == before => "the previous sign-in was kept".to_owned(),
                    _ => "the sign-in state could not be confirmed; run any hatid command to finish cleanup".to_owned(),
                },
                Err(_) => "the sign-in state could not be confirmed; run any hatid command to finish cleanup".to_owned(),
            };
            Err(Failure::Error(format!(
                "{}; {outcome}",
                transaction::failure_text(&cause)
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use crate::test_keyring::token_store;
    use hatid::client::TokenStore;
    use time::OffsetDateTime;

    use super::*;
    use crate::profile::StoreKind;
    use crate::transaction::{Op, authoritative};

    fn url(text: &str) -> Url {
        Url::parse(text).expect("a valid URL in the test")
    }

    fn tokens(access: &str) -> TokenSet {
        TokenSet {
            access_token: access.to_owned(),
            refresh_token: Some(format!("{access}-refresh")),
            id_token: None,
            expires_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a valid time"),
            scope: "openid".to_owned(),
        }
    }

    /// The file store, and a directory standing in for the keyring. Keys are used as they are.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches the StoreOpener signature; the fake never fails"
    )]
    fn open_fake(kind: StoreKind, dir: &Path) -> Result<Box<dyn TokenStore>, Failure> {
        Ok(match kind {
            StoreKind::Keyring => token_store(dir.join("fake-keyring")),
            StoreKind::File => token_store(dir.join("tokens")),
        })
    }

    fn keyring_works() -> bool {
        true
    }

    fn keyring_unused() -> bool {
        panic!("a recorded store is not probed")
    }

    fn setup() -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        (root, hatid_dir)
    }

    fn login(
        hatid_dir: &Path,
        access: &str,
        env_file: bool,
        probe: fn() -> bool,
    ) -> Result<Option<String>, Failure> {
        commit_sign_in(
            open_fake,
            hatid_dir,
            "default",
            &tokens(access),
            &url("http://localhost:8080"),
            env_file,
            probe,
        )
    }

    /// The access token of the sign-in in force, read through the configuration.
    fn in_force(hatid_dir: &Path) -> Option<String> {
        let config = profile::load(&profile::config_file(hatid_dir)).expect("config");
        let cred = authoritative(&config, "default")
            .expect("valid")
            .into_iter()
            .next()?;
        open_fake(cred.store, hatid_dir)
            .expect("store")
            .load(&cred.key)
            .expect("read")
            .map(|t| t.access_token)
    }

    fn recorded(hatid_dir: &Path) -> Option<StoreKind> {
        let config = profile::load(&profile::config_file(hatid_dir)).expect("config");
        profile::store_for(&config, "default")
    }

    fn entries(dir: &Path, name: &str) -> Vec<String> {
        std::fs::read_dir(dir.join(name)).map_or_else(
            |_| Vec::new(),
            |entries| {
                entries
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            },
        )
    }

    #[test]
    fn a_first_login_names_a_slot_and_records_the_store() {
        let (_root, hatid_dir) = setup();
        login(&hatid_dir, "new", true, keyring_unused).expect("stored");

        assert_eq!(recorded(&hatid_dir), Some(StoreKind::File));
        assert_eq!(in_force(&hatid_dir).as_deref(), Some("new"));
        let text = std::fs::read_to_string(profile::config_file(&hatid_dir)).expect("read");
        assert!(text.contains("layout = 2"), "{text}");
        assert!(text.contains("slot = \""), "{text}");
    }

    #[test]
    fn a_switch_removes_the_old_credential_once_the_new_one_is_named() {
        let (_root, hatid_dir) = setup();
        login(&hatid_dir, "old", true, keyring_unused).expect("first login");
        // The file store is recorded. Forcing the keyring is not a switch, so start on the keyring:
        // a fresh keyring profile, then the override moves it to files.
        let (_root2, hatid_dir2) = setup();
        login(&hatid_dir2, "old", false, keyring_works).expect("keyring first login");
        login(&hatid_dir2, "new", true, keyring_unused).expect("switch to files");

        assert_eq!(recorded(&hatid_dir2), Some(StoreKind::File));
        assert_eq!(in_force(&hatid_dir2).as_deref(), Some("new"));
        assert!(
            entries(&hatid_dir2, "fake-keyring").is_empty(),
            "the old keyring credential is gone"
        );
        assert_eq!(entries(&hatid_dir2, "tokens").len(), 1);
        assert!(!transaction::journal_path(&hatid_dir2).exists());
        let _ = hatid_dir;
    }

    #[test]
    fn a_recorded_store_is_not_probed() {
        let (_root, hatid_dir) = setup();
        login(&hatid_dir, "a", true, keyring_unused).expect("first login");
        login(&hatid_dir, "b", false, keyring_unused).expect("recorded file store is kept");
        assert_eq!(recorded(&hatid_dir), Some(StoreKind::File));
        assert_eq!(in_force(&hatid_dir).as_deref(), Some("b"));
    }

    #[test]
    fn a_malformed_configuration_is_refused_before_anything_is_written() {
        let (_root, hatid_dir) = setup();
        crate::lock::make_private_dir(&hatid_dir);
        let config = profile::config_file(&hatid_dir);
        std::fs::write(&config, "[profiles.default\n").expect("write a broken file");

        assert!(login(&hatid_dir, "new", true, keyring_unused).is_err());
        assert_eq!(
            std::fs::read_to_string(&config).expect("read"),
            "[profiles.default\n"
        );
        assert_eq!(entries(&hatid_dir, "tokens"), Vec::<String>::new());
        assert!(!transaction::journal_path(&hatid_dir).exists());
    }

    /// A legacy keyring entry is not adopted, and a login does not remove it: it may belong to
    /// another configuration directory.
    #[test]
    fn a_legacy_keyring_entry_is_left_alone_by_a_login() {
        let (_root, hatid_dir) = setup();
        crate::lock::make_private_dir(&hatid_dir);
        std::fs::write(
            profile::config_file(&hatid_dir),
            "[profiles.default]\nserver = \"http://localhost:8080\"\nstore = \"keyring\"\n",
        )
        .expect("write a legacy configuration");
        open_fake(StoreKind::Keyring, &hatid_dir)
            .expect("store")
            .save("default", &tokens("other-directory"))
            .expect("store the legacy entry");

        login(&hatid_dir, "new", false, keyring_works).expect("login");

        assert_eq!(in_force(&hatid_dir).as_deref(), Some("new"));
        let legacy = open_fake(StoreKind::Keyring, &hatid_dir)
            .expect("store")
            .load("default")
            .expect("read");
        assert_eq!(
            legacy.map(|t| t.access_token),
            Some("other-directory".to_owned())
        );
    }

    /// An opener that must never be reached: a login whose state directory cannot be synced stops
    /// before any store is opened.
    #[cfg(unix)]
    fn open_must_not_be_called(
        _kind: StoreKind,
        _dir: &Path,
    ) -> Result<Box<dyn TokenStore>, Failure> {
        panic!("a store was opened before the state directory was synced")
    }

    /// A first login whose state directory would be made under a parent that cannot be read fails in
    /// the state lock, before the directory is made, and so before any store is opened or the journal
    /// or configuration is written. Root can read any directory, so the case is skipped for root.
    #[cfg(unix)]
    #[test]
    fn a_login_under_an_unreadable_parent_makes_nothing_and_stores_nothing() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            eprintln!("skipped: root can read a directory without read permission");
            return;
        }
        let (root, _) = setup();
        let unreadable = root.path().join("unreadable");
        std::fs::create_dir(&unreadable).expect("create the directory");
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o300))
            .expect("chmod");
        let hatid_dir = unreadable.join("hatid");

        let result = commit_sign_in(
            open_must_not_be_called,
            &hatid_dir,
            "default",
            &tokens("new"),
            &url("http://localhost:8080"),
            true,
            keyring_unused,
        );
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o700))
            .expect("chmod");

        let Err(Failure::Error(text)) = result else {
            panic!("the login fails before it stores anything")
        };
        assert!(text.contains("cannot create"), "{text}");
        assert!(!hatid_dir.exists(), "the directory is not made");
        assert!(
            !profile::config_file(&hatid_dir).exists(),
            "no configuration is written"
        );
        assert!(
            !crate::transaction::journal_path(&hatid_dir).exists(),
            "no journal is written"
        );
    }

    /// A failed change before the commit point keeps the previous sign-in in force and says so.
    #[test]
    fn a_failed_login_before_the_commit_keeps_the_previous_sign_in() {
        let (_root, hatid_dir) = setup();
        login(&hatid_dir, "old", true, keyring_unused).expect("first login");

        let failure = |op: Op| {
            move |seen: Op| {
                if seen == op {
                    Err(Failure::Error(format!("injected at {seen:?}")))
                } else {
                    Ok(())
                }
            }
        };
        let result = commit_sign_in_with(
            open_fake,
            &hatid_dir,
            "default",
            &tokens("new"),
            &url("http://localhost:8080"),
            true,
            keyring_unused,
            &failure(Op::ConfigPublish),
        );

        let Err(Failure::Error(text)) = result else {
            panic!("the login fails")
        };
        assert!(text.ends_with("the previous sign-in was kept"), "{text}");
        assert_eq!(in_force(&hatid_dir).as_deref(), Some("old"));
        assert_eq!(
            entries(&hatid_dir, "tokens").len(),
            1,
            "the unnamed new credential is removed"
        );
    }

    /// A profile whose name differs from another entry only by case fails closed, and the other
    /// entry is left as it is.
    #[test]
    fn a_case_twin_fails_closed_and_the_other_entry_is_kept() {
        let (_root, hatid_dir) = setup();
        crate::lock::make_private_dir(&hatid_dir);
        std::fs::write(
            profile::config_file(&hatid_dir),
            "[profiles.Work]\nserver = \"http://localhost:8080\"\nstore = \"file\"\n[profiles.work]\nserver = \"http://localhost:8080\"\nstore = \"file\"\n",
        )
        .expect("write");
        let before = std::fs::read_to_string(profile::config_file(&hatid_dir)).expect("read");

        let result = commit_sign_in(
            open_fake,
            &hatid_dir,
            "work",
            &tokens("new"),
            &url("http://localhost:8080"),
            true,
            keyring_unused,
        );

        assert!(result.is_err(), "{result:?}");
        assert_eq!(
            std::fs::read_to_string(profile::config_file(&hatid_dir)).expect("read"),
            before
        );
    }

    /// A lone upper-case legacy entry does not stop the lower-case profile from signing in again.
    #[test]
    fn a_lone_upper_case_entry_does_not_block_a_fresh_login() {
        let (_root, hatid_dir) = setup();
        crate::lock::make_private_dir(&hatid_dir);
        std::fs::write(
            profile::config_file(&hatid_dir),
            "[profiles.Work]\nserver = \"http://localhost:8080\"\nstore = \"file\"\n",
        )
        .expect("write");

        commit_sign_in(
            open_fake,
            &hatid_dir,
            "work",
            &tokens("new"),
            &url("http://localhost:8080"),
            true,
            keyring_unused,
        )
        .expect("the lower-case profile signs in");
    }

    /// A profile recorded as keyring signs in again while the file token directory is broken: the
    /// keyring path never touches that directory.
    #[test]
    fn a_recorded_keyring_login_does_not_need_the_file_token_directory() {
        let (_root, hatid_dir) = setup();
        login(&hatid_dir, "first", false, keyring_works).expect("the first login on the keyring");
        assert_eq!(recorded(&hatid_dir), Some(StoreKind::Keyring));
        // `tokens` is a file, not a directory, so no file token can be saved there.
        std::fs::write(hatid_dir.join("tokens"), "not a directory")
            .expect("break the token directory");

        login(&hatid_dir, "second", false, keyring_unused).expect("the keyring login succeeds");

        assert_eq!(in_force(&hatid_dir).as_deref(), Some("second"));
        assert_eq!(recorded(&hatid_dir), Some(StoreKind::Keyring));
        assert_eq!(
            entries(&hatid_dir, "fake-keyring").len(),
            1,
            "only the new keyring credential is left"
        );
    }
}
