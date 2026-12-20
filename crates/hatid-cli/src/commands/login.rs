//! `hatid login`: signs in through the browser, then saves the sign-in and the server under the
//! profile.

use std::path::Path;

use hatid::client::{
    ClientError, LoginOptions, TokenSet, TokenStore, login_loopback, validate_profile,
};
use hatid::{ADMIN_SCOPE, CLI_CLIENT_ID};
use serde::Serialize;
use url::Url;

use super::print_json;
use crate::binding;
use crate::lock::StateLock;
use crate::profile::{self, StoreKind};
use crate::{Context, Failure, StoreOpener};

/// The scopes the command-line client asks for, the admin scope included.
const SCOPES: [&str; 5] = ["openid", "profile", "email", "groups", "offline_access"];

#[derive(Serialize)]
struct SignedIn<'a> {
    profile: &'a str,
    server: &'a str,
}

pub async fn run(ctx: &Context, server: &str) -> Result<(), Failure> {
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
    // A browser that cannot be opened (headless, or over SSH) is a warning, not a failure: the
    // link is printed, and the listener keeps waiting for the callback.
    let tokens = login_loopback(&options, |authorize| {
        eprintln!("Open this link to sign in:\n{authorize}");
        if let Err(err) = open::that(authorize.as_str()) {
            eprintln!("warning: could not open a browser ({err}); open the link above yourself");
        }
        Ok(())
    })
    .await?;

    if binding::issuer_of(&tokens.access_token)? != binding::expected_issuer(&issuer) {
        return Err(Failure::Error(
            "the sign-in was not issued by the server given to --server; nothing was saved"
                .to_owned(),
        ));
    }
    commit_sign_in(
        ctx.open,
        &ctx.hatid_dir,
        &ctx.profile,
        &tokens,
        &issuer,
        ctx.env_file,
        ctx.probe,
    )?;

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

/// Stores a sign-in, and the server and store kind it belongs to in the configuration, as one
/// change under the state lock.
///
/// The destination store is chosen here, under the lock, by [`choose_store_kind`]: the explicit
/// `HATID_TOKEN_STORE=file` override (`env_file`), else the store the profile records now, else the
/// OS credential store if `keyring_works` says it works at this moment, else files. Nothing
/// is probed or decided before the lock, so the choice matches the state at commit time. Everything
/// else that depends on the profile's recorded store is decided here too, from the configuration
/// as it is now: a login that overlapped this one may have changed it since the
/// command started. A profile that recorded another store has that store cleared, and a store that
/// cannot be cleared fails the login before anything is recorded. A legacy profile that recorded
/// none has the other store cleared when it can be reached. If a later step fails, the previous
/// sign-in is put back in every store this change touched, and the failure says whether that
/// worked. A token is never left paired with another server's configuration.
pub fn commit_sign_in(
    open: StoreOpener,
    hatid_dir: &Path,
    profile_name: &str,
    tokens: &TokenSet,
    server: &Url,
    env_file: bool,
    keyring_works: fn() -> bool,
) -> Result<(), Failure> {
    let _lock = StateLock::acquire(hatid_dir)?;
    let config_file = profile::config_file(hatid_dir);
    let config = profile::load(&config_file)?;
    let recorded = profile::store_for(&config, profile_name);
    let kind = crate::choose_store_kind(env_file, recorded, keyring_works);
    let store = open(kind, hatid_dir);

    let (stale_kind, required) = match recorded {
        Some(old) if old != kind => (Some(old), true),
        None => (
            Some(match kind {
                StoreKind::Keyring => StoreKind::File,
                StoreKind::File => StoreKind::Keyring,
            }),
            false,
        ),
        Some(_) => (None, false),
    };
    let mut cleared: Option<Cleared> = None;
    if let Some(stale_kind) = stale_kind {
        let stale = open(stale_kind, hatid_dir);
        match stale.load(profile_name) {
            Ok(Some(old)) => {
                // A file credential can only come back by a save, and a file store may refuse that
                // save. Save it back to its own slot first: a refusal writes nothing and leaves the
                // file in place. A credential known to be there that cannot be kept stops the login
                // here, legacy or recorded, before anything is removed or the destination is written.
                if stale_kind == StoreKind::File
                    && let Err(err) = stale.save(profile_name, &old)
                {
                    return Err(Failure::Error(format!(
                        "cannot keep the previous sign-in in the {} store ({err}); nothing was changed",
                        stale_kind.label()
                    )));
                }
                match stale.delete(profile_name) {
                    Ok(()) => {
                        cleared = Some(Cleared {
                            kind: stale_kind,
                            store: stale,
                            tokens: old,
                        });
                    }
                    Err(err) if required => {
                        return Err(Failure::Error(format!(
                            "cannot remove the previous sign-in from the {} store ({err}); nothing was changed",
                            stale_kind.label()
                        )));
                    }
                    Err(_) => {}
                }
            }
            // A store that cannot be read is unreachable: a recorded one fails the login, a legacy
            // one is only a best-effort cleanup.
            Err(err) if required => {
                return Err(Failure::Error(format!(
                    "cannot remove the previous sign-in from the {} store ({err}); nothing was changed",
                    stale_kind.label()
                )));
            }
            Ok(None) | Err(_) => {}
        }
    }

    let previous = match store.load(profile_name) {
        Ok(previous) => previous,
        Err(err) => {
            let failed = roll_back(profile_name, kind, &*store, Before::Untouched, cleared);
            return Err(Failure::Error(with_outcome(&err.to_string(), &failed)));
        }
    };
    if let Err(err) = store.save(profile_name, tokens) {
        // A refusal for owner-only storage comes before the destination is written, so it still
        // holds what it held: there is nothing to put back there, and no retry of the old sign-in.
        let before = match &err {
            ClientError::OwnerOnlyNotEnforced { .. } => Before::Untouched,
            _ => Before::Held(previous),
        };
        let failed = roll_back(profile_name, kind, &*store, before, cleared);
        return Err(Failure::Error(with_outcome(&err.to_string(), &failed)));
    }
    match profile::save_profile(&config_file, profile_name, server, kind) {
        Ok(()) => Ok(()),
        Err(cause) => {
            let failed = roll_back(profile_name, kind, &*store, Before::Held(previous), cleared);
            Err(Failure::Error(with_outcome(&cause.to_string(), &failed)))
        }
    }
}

/// The old sign-in a switch removed from the store it recorded.
struct Cleared {
    kind: StoreKind,
    store: Box<dyn TokenStore>,
    tokens: TokenSet,
}

/// What the destination store held before this change wrote to it.
enum Before {
    /// The change never reached the destination, or the destination refused it before writing.
    Untouched,
    /// The destination held this sign-in, or none.
    Held(Option<TokenSet>),
}

/// Undoes a failed commit. `before` is what the destination held before this change wrote to it. Returns the kinds of the stores that could not be restored.
fn roll_back(
    profile_name: &str,
    kind: StoreKind,
    destination: &dyn TokenStore,
    before: Before,
    cleared: Option<Cleared>,
) -> Vec<StoreKind> {
    let mut failed = Vec::new();
    if let Before::Held(previous) = before {
        let restored = match previous {
            Some(tokens) => destination.save(profile_name, &tokens),
            None => destination.delete(profile_name),
        };
        if restored.is_err() {
            failed.push(kind);
        }
    }
    if let Some(cleared) = cleared
        && cleared.store.save(profile_name, &cleared.tokens).is_err()
    {
        failed.push(cleared.kind);
    }
    failed
}

/// The failure text: `cause`, then whether the previous sign-in was kept. Only store kinds are
/// named, never tokens or paths.
fn with_outcome(cause: &str, failed: &[StoreKind]) -> String {
    if failed.is_empty() {
        format!("{cause}; the previous sign-in was kept")
    } else {
        let names: Vec<&str> = failed.iter().map(|kind| kind.label()).collect();
        format!(
            "{cause}; the previous sign-in could NOT be fully restored (the {} store); run: hatid login --server <url>",
            names.join(" and the ")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hatid::client::{ClientError, FileStore};
    use time::OffsetDateTime;

    fn url(text: &str) -> Url {
        Url::parse(text).expect("a valid URL in the test")
    }

    fn tokens(access: &str) -> TokenSet {
        TokenSet {
            access_token: access.to_owned(),
            refresh_token: Some(format!("{access}-refresh")),
            id_token: None,
            expires_at: OffsetDateTime::now_utc(),
            scope: "openid".to_owned(),
        }
    }

    fn files(dir: &Path) -> FileStore {
        FileStore::new(dir.join("tokens"))
    }

    fn keyring(dir: &Path) -> FileStore {
        FileStore::new(dir.join("fake-keyring"))
    }

    /// A keyring that works, kept in a directory of its own beside the file store.
    fn open_working(kind: StoreKind, dir: &Path) -> Box<dyn TokenStore> {
        match kind {
            StoreKind::Keyring => Box::new(keyring(dir)),
            StoreKind::File => Box::new(files(dir)),
        }
    }

    struct Unavailable;

    impl TokenStore for Unavailable {
        fn load(&self, _profile: &str) -> Result<Option<TokenSet>, ClientError> {
            Err(ClientError::KeyringUnsupported)
        }
        fn save(&self, _p: &str, _t: &TokenSet) -> Result<(), ClientError> {
            Err(ClientError::KeyringUnsupported)
        }
        fn delete(&self, _p: &str) -> Result<(), ClientError> {
            Err(ClientError::KeyringUnsupported)
        }
    }

    /// A keyring that reads and deletes but cannot be written to.
    struct SaveFails(FileStore);

    impl TokenStore for SaveFails {
        fn load(&self, profile: &str) -> Result<Option<TokenSet>, ClientError> {
            self.0.load(profile)
        }
        fn save(&self, _p: &str, _t: &TokenSet) -> Result<(), ClientError> {
            Err(ClientError::KeyringUnsupported)
        }
        fn delete(&self, profile: &str) -> Result<(), ClientError> {
            self.0.delete(profile)
        }
    }

    fn open_unavailable_keyring(kind: StoreKind, dir: &Path) -> Box<dyn TokenStore> {
        match kind {
            StoreKind::Keyring => Box::new(Unavailable),
            StoreKind::File => Box::new(files(dir)),
        }
    }

    fn open_keyring_save_fails(kind: StoreKind, dir: &Path) -> Box<dyn TokenStore> {
        match kind {
            StoreKind::Keyring => Box::new(SaveFails(keyring(dir))),
            StoreKind::File => Box::new(files(dir)),
        }
    }

    /// A file store whose save is refused the way an owner-only refusal is, before anything is
    /// written. Loads and deletes behave as the real store does.
    struct RefusesSave(FileStore);

    impl TokenStore for RefusesSave {
        fn load(&self, profile: &str) -> Result<Option<TokenSet>, ClientError> {
            self.0.load(profile)
        }
        fn save(&self, _p: &str, _t: &TokenSet) -> Result<(), ClientError> {
            Err(ClientError::OwnerOnlyNotEnforced {
                path: "synthetic".to_owned(),
            })
        }
        fn delete(&self, profile: &str) -> Result<(), ClientError> {
            self.0.delete(profile)
        }
    }

    fn open_refusing_files(kind: StoreKind, dir: &Path) -> Box<dyn TokenStore> {
        match kind {
            StoreKind::Keyring => Box::new(keyring(dir)),
            StoreKind::File => Box::new(RefusesSave(files(dir))),
        }
    }

    fn setup() -> (tempfile::TempDir, std::path::PathBuf) {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        (root, hatid_dir)
    }

    fn record(hatid_dir: &Path, kind: StoreKind) {
        profile::save_profile(
            &profile::config_file(hatid_dir),
            "default",
            &url("http://localhost:8080"),
            kind,
        )
        .expect("record the store");
    }

    fn recorded(hatid_dir: &Path) -> Option<StoreKind> {
        let config = profile::load(&profile::config_file(hatid_dir)).expect("read the config");
        profile::store_for(&config, "default")
    }

    /// Commits a login that wants `kind`: files by the explicit override, the keyring by a probe
    /// that finds it working. A recorded store still governs when there is no override.
    fn commit(
        open: StoreOpener,
        hatid_dir: &Path,
        access: &str,
        kind: StoreKind,
    ) -> Result<(), Failure> {
        match kind {
            StoreKind::File => commit_probing(open, hatid_dir, access, true, || true),
            StoreKind::Keyring => commit_probing(open, hatid_dir, access, false, || true),
        }
    }

    fn commit_probing(
        open: StoreOpener,
        hatid_dir: &Path,
        access: &str,
        env_file: bool,
        keyring_works: fn() -> bool,
    ) -> Result<(), Failure> {
        commit_sign_in(
            open,
            hatid_dir,
            "default",
            &tokens(access),
            &url("http://localhost:8080"),
            env_file,
            keyring_works,
        )
    }

    fn message(result: Result<(), Failure>) -> String {
        match result {
            Err(Failure::Error(text)) => text,
            other => panic!("expected an error, got {other:?}"),
        }
    }

    #[test]
    fn a_login_records_the_store_kind_with_the_profile() {
        let (_root, hatid_dir) = setup();
        commit(open_working, &hatid_dir, "new", StoreKind::File).expect("stored");

        assert_eq!(recorded(&hatid_dir), Some(StoreKind::File));
        let text = std::fs::read_to_string(profile::config_file(&hatid_dir)).expect("read");
        assert!(text.contains("store = \"file\""), "{text}");
    }

    #[test]
    fn a_malformed_configuration_is_refused_before_anything_is_written() {
        let (_root, hatid_dir) = setup();
        std::fs::create_dir_all(&hatid_dir).expect("create the directory");
        let config = profile::config_file(&hatid_dir);
        std::fs::write(&config, "[profiles.default\n").expect("write a broken file");

        assert!(commit(open_working, &hatid_dir, "new", StoreKind::File).is_err());
        assert_eq!(
            std::fs::read_to_string(&config).expect("read the file"),
            "[profiles.default\n"
        );
        assert!(files(&hatid_dir).load("default").expect("read").is_none());
    }

    #[test]
    fn switching_the_store_kind_clears_the_old_store_and_records_the_new_one() {
        let (_root, hatid_dir) = setup();
        commit(open_working, &hatid_dir, "old", StoreKind::Keyring).expect("first login");
        assert!(keyring(&hatid_dir).load("default").expect("read").is_some());

        commit(open_working, &hatid_dir, "new", StoreKind::File).expect("the switch commits");

        assert_eq!(keyring(&hatid_dir).load("default").expect("read"), None);
        assert!(files(&hatid_dir).load("default").expect("read").is_some());
        assert_eq!(recorded(&hatid_dir), Some(StoreKind::File));
    }

    /// A profile that recorded the keyring logs in with a broken file token directory: nothing
    /// touches the file store, so the login commits to the keyring.
    #[test]
    fn a_keyring_profile_ignores_a_broken_file_token_directory() {
        let (_root, hatid_dir) = setup();
        record(&hatid_dir, StoreKind::Keyring);
        // Where the file store expects a directory there is a regular file, with malformed content.
        std::fs::write(hatid_dir.join("tokens"), "{ not json").expect("break the directory");

        commit_probing(open_working, &hatid_dir, "new", false, || {
            panic!("a recorded store is not probed")
        })
        .expect("the keyring login commits");

        assert_eq!(recorded(&hatid_dir), Some(StoreKind::Keyring));
        assert_eq!(
            keyring(&hatid_dir)
                .load("default")
                .expect("read")
                .map(|t| t.access_token),
            Some("new".to_owned())
        );
    }

    #[test]
    fn invalid_profile_names_are_refused_without_any_store() {
        for name in ["", "../escape", "a/b", ".", "..", "CON", "name.", "x y"] {
            assert!(validate_profile(name).is_err(), "{name:?}");
        }
        assert!(validate_profile("default").is_ok());
        assert!(validate_profile("work-1.test_2").is_ok());
    }

    /// The destination is chosen at commit time. A new profile whose keyring worked when the
    /// command launched but not at commit records files, and one whose keyring came back records
    /// the keyring: nothing chosen before the lock is used.
    #[test]
    fn a_new_profile_follows_the_keyring_as_it_is_at_commit_time() {
        let (_root, hatid_dir) = setup();
        commit_probing(open_working, &hatid_dir, "a", false, || false).expect("commits");
        assert_eq!(recorded(&hatid_dir), Some(StoreKind::File));
        assert!(files(&hatid_dir).load("default").expect("read").is_some());
        assert_eq!(keyring(&hatid_dir).load("default").expect("read"), None);

        let (_root, hatid_dir) = setup();
        commit_probing(open_working, &hatid_dir, "a", false, || true).expect("commits");
        assert_eq!(recorded(&hatid_dir), Some(StoreKind::Keyring));
        assert!(keyring(&hatid_dir).load("default").expect("read").is_some());
        assert_eq!(files(&hatid_dir).load("default").expect("read"), None);
    }

    /// A profile that recorded files stays on files even though the keyring became available
    /// during the interactive login, and a keyring profile stays on the keyring when it is not.
    #[test]
    fn a_recorded_store_is_kept_whatever_the_keyring_does_at_commit() {
        let (_root, hatid_dir) = setup();
        record(&hatid_dir, StoreKind::File);
        commit_probing(open_working, &hatid_dir, "a", false, || {
            panic!("a recorded store is not probed")
        })
        .expect("commits");
        assert_eq!(recorded(&hatid_dir), Some(StoreKind::File));
        assert!(files(&hatid_dir).load("default").expect("read").is_some());
        assert_eq!(keyring(&hatid_dir).load("default").expect("read"), None);

        let (_root, hatid_dir) = setup();
        record(&hatid_dir, StoreKind::Keyring);
        commit_probing(open_working, &hatid_dir, "a", false, || false).expect("commits");
        assert_eq!(recorded(&hatid_dir), Some(StoreKind::Keyring));
        assert!(keyring(&hatid_dir).load("default").expect("read").is_some());
    }

    /// The recorded store is read under the lock, at commit time. A login that overlapped this one
    /// and recorded files is followed, not overwritten from a stale view of the keyring.
    #[test]
    fn a_login_follows_the_store_another_login_recorded_meanwhile() {
        let (_root, hatid_dir) = setup();
        // This login started when the profile recorded the keyring. Another login then switched it
        // to files.
        commit(open_working, &hatid_dir, "first", StoreKind::Keyring).expect("first login");
        commit(open_working, &hatid_dir, "other-login", StoreKind::File).expect("other login");

        // This login has no override and finishes second.
        commit_probing(open_working, &hatid_dir, "this-login", false, || true).expect("commits");

        assert_eq!(recorded(&hatid_dir), Some(StoreKind::File));
        assert_eq!(
            files(&hatid_dir)
                .load("default")
                .expect("read")
                .map(|t| t.access_token),
            Some("this-login".to_owned())
        );
        assert_eq!(keyring(&hatid_dir).load("default").expect("read"), None);
    }

    /// An old store that cannot be cleared fails the login before anything is recorded.
    #[test]
    fn a_required_store_that_cannot_be_cleared_fails_the_login_unrecorded() {
        let (_root, hatid_dir) = setup();
        record(&hatid_dir, StoreKind::Keyring);

        let result = commit(open_unavailable_keyring, &hatid_dir, "new", StoreKind::File);

        assert!(result.is_err());
        assert!(files(&hatid_dir).load("default").expect("read").is_none());
        assert_eq!(
            recorded(&hatid_dir),
            Some(StoreKind::Keyring),
            "the switch was not recorded"
        );
    }

    /// A legacy profile's other store is cleared only when it can be reached.
    #[test]
    fn an_unreachable_store_does_not_fail_a_legacy_login() {
        let (_root, hatid_dir) = setup();
        commit(open_unavailable_keyring, &hatid_dir, "new", StoreKind::File)
            .expect("a best-effort cleanup does not fail the login");
        assert!(files(&hatid_dir).load("default").expect("read").is_some());
    }

    /// Makes `hatid_dir` read-only, so the configuration cannot be replaced, and restores it when
    /// dropped. The token stores' own directories still accept writes.
    #[cfg(unix)]
    struct ReadOnly<'a>(&'a Path);

    #[cfg(unix)]
    impl<'a> ReadOnly<'a> {
        fn new(dir: &'a Path) -> Self {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o500))
                .expect("make the directory read-only");
            Self(dir)
        }
    }

    #[cfg(unix)]
    impl Drop for ReadOnly<'_> {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
        }
    }

    /// Prepares a profile recorded as keyring with an old token there, and with every directory a
    /// later commit needs already in place.
    #[cfg(unix)]
    fn keyring_profile(hatid_dir: &Path) -> TokenSet {
        let old = tokens("old");
        commit(open_working, hatid_dir, "old", StoreKind::Keyring).expect("first login");
        let old_stored = keyring(hatid_dir)
            .load("default")
            .expect("read")
            .expect("old token");
        files(hatid_dir)
            .save("scratch", &old)
            .expect("create the token directory");
        old_stored
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_configuration_write_puts_the_previous_sign_in_back() {
        let (_root, hatid_dir) = setup();
        let old = tokens("old");
        commit(open_working, &hatid_dir, "old", StoreKind::File).expect("first login");
        let stored = files(&hatid_dir).load("default").expect("read");

        let result = {
            let _read_only = ReadOnly::new(&hatid_dir);
            commit(open_working, &hatid_dir, "new", StoreKind::File)
        };

        let text = message(result);
        assert!(text.ends_with("the previous sign-in was kept"), "{text}");
        assert_eq!(files(&hatid_dir).load("default").expect("read"), stored);
        assert_eq!(stored.map(|t| t.access_token), Some(old.access_token));
    }

    /// A switch that fails after clearing the old store restores it, and says the previous sign-in
    /// was kept only because both restorations worked.
    #[cfg(unix)]
    #[test]
    fn a_failed_switch_restores_both_stores_and_says_so() {
        let (_root, hatid_dir) = setup();
        let old = keyring_profile(&hatid_dir);

        let result = {
            let _read_only = ReadOnly::new(&hatid_dir);
            commit(open_working, &hatid_dir, "new", StoreKind::File)
        };

        let text = message(result);
        assert!(text.ends_with("the previous sign-in was kept"), "{text}");
        assert_eq!(
            keyring(&hatid_dir).load("default").expect("read"),
            Some(old),
            "the old keyring token is back"
        );
        assert_eq!(files(&hatid_dir).load("default").expect("read"), None);
        assert_eq!(recorded(&hatid_dir), Some(StoreKind::Keyring));
    }

    /// If the old store cannot take its token back, the failure must not claim the previous
    /// sign-in was kept, and it names the store without any token or path.
    #[cfg(unix)]
    #[test]
    fn a_failed_switch_that_cannot_restore_the_old_store_says_so() {
        let (_root, hatid_dir) = setup();
        keyring_profile(&hatid_dir);

        let result = {
            let _read_only = ReadOnly::new(&hatid_dir);
            commit(open_keyring_save_fails, &hatid_dir, "new", StoreKind::File)
        };

        let text = message(result);
        assert!(!text.contains("was kept"), "{text}");
        assert!(text.contains("could NOT be fully restored"), "{text}");
        assert!(text.contains("keyring"), "{text}");
        assert!(
            !text.contains("old-refresh") && !text.contains("new-refresh"),
            "{text}"
        );
        assert_eq!(files(&hatid_dir).load("default").expect("read"), None);
    }

    /// A legacy profile's file credential that is known to exist but cannot be written back stops
    /// the login before the destination is written, even though the keyring save would succeed: the
    /// config is not changed and the old file is intact.
    #[test]
    fn a_legacy_file_credential_that_cannot_be_kept_stops_the_login_before_the_keyring_write() {
        let (_root, hatid_dir) = setup();
        files(&hatid_dir)
            .save("default", &tokens("old"))
            .expect("the legacy file credential");

        let text = message(commit_probing(
            open_refusing_files,
            &hatid_dir,
            "new",
            false,
            || true,
        ));

        assert!(text.contains("nothing was changed"), "{text}");
        assert!(text.contains("file store"), "{text}");
        assert_eq!(
            keyring(&hatid_dir).load("default").expect("read"),
            None,
            "the keyring was never written"
        );
        assert_eq!(recorded(&hatid_dir), None, "the config is unchanged");
        assert_eq!(
            files(&hatid_dir)
                .load("default")
                .expect("read")
                .map(|t| t.access_token),
            Some("old".to_owned()),
            "the legacy file credential is intact"
        );
    }

    /// A destination that refuses its save before writing is not retried: rollback does not claim a
    /// failed restoration, and the other store the switch cleared is still put back.
    #[test]
    fn a_refused_destination_save_is_not_retried_and_the_cleared_store_is_restored() {
        let (_root, hatid_dir) = setup();
        commit(open_working, &hatid_dir, "old", StoreKind::Keyring).expect("first login");
        files(&hatid_dir)
            .save("default", &tokens("file-old"))
            .expect("a file token already there");

        let text = message(commit_probing(
            open_refusing_files,
            &hatid_dir,
            "new",
            true,
            || true,
        ));

        assert!(text.ends_with("the previous sign-in was kept"), "{text}");
        assert!(!text.contains("could NOT"), "{text}");
        assert_eq!(
            keyring(&hatid_dir)
                .load("default")
                .expect("read")
                .map(|t| t.access_token),
            Some("old".to_owned()),
            "the cleared keyring token is back"
        );
        assert_eq!(
            files(&hatid_dir)
                .load("default")
                .expect("read")
                .map(|t| t.access_token),
            Some("file-old".to_owned())
        );
        assert_eq!(recorded(&hatid_dir), Some(StoreKind::Keyring));
    }
}
