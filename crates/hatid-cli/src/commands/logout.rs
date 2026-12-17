//! `hatid logout`: deletes the stored sign-in for the profile. Only the sign-in is removed. The
//! saved server stays in the configuration, and `hatid login` still needs `--server`.

use serde::Serialize;

use super::print_json;
use crate::lock::StateLock;
use crate::profile::{self, StoreKind};
use crate::{Context, Failure};

#[derive(Serialize)]
struct SignedOut<'a> {
    profile: &'a str,
    signed_out: bool,
}

/// The stores that may hold this profile's tokens, and so must all be cleared before logout may
/// claim success: the recorded store, the store `HATID_TOKEN_STORE` forces, and both stores for a
/// legacy profile that recorded none.
fn required_stores(recorded: Option<StoreKind>, env_file: bool) -> Vec<StoreKind> {
    let mut kinds = Vec::new();
    match recorded {
        Some(kind) => kinds.push(kind),
        None => kinds.extend([StoreKind::Keyring, StoreKind::File]),
    }
    if env_file && !kinds.contains(&StoreKind::File) {
        kinds.push(StoreKind::File);
    }
    kinds
}

pub fn run(ctx: &Context) -> Result<(), Failure> {
    // The deletes run under the state lock. A refresh that is in flight cannot store its successor
    // after this returns, because it checks under the same lock that the sign-in is still stored.
    // Deleting a profile with no stored sign-in succeeds, so logout is safe to repeat. Every store
    // that may hold the profile's tokens is tried, and logout succeeds only if all of them
    // succeed: a store that is unavailable might still hold a sign-in that would come back. The
    // lock is released when this block ends, before anything is printed.
    {
        let _lock = StateLock::acquire(&ctx.hatid_dir)?;
        // The recorded store is read here, under the lock: a login that overlapped this command
        // may have changed it since the command started.
        let config = profile::load(&ctx.config_file)?;
        let recorded = profile::store_for(&config, &ctx.profile);
        let failures: Vec<String> = required_stores(recorded, ctx.env_file)
            .into_iter()
            .filter_map(|kind| {
                (ctx.open)(kind, &ctx.hatid_dir)
                    .delete(&ctx.profile)
                    .err()
                    .map(|err| format!("{}: {err}", kind.label()))
            })
            .collect();
        if !failures.is_empty() {
            return Err(Failure::Error(format!(
                "could not sign out: {}; the profile may still be signed in",
                failures.join("; ")
            )));
        }
    }
    if ctx.json {
        print_json(&SignedOut {
            profile: &ctx.profile,
            signed_out: true,
        })
    } else {
        println!("Signed out.");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use hatid::client::{ClientError, FileStore, TokenSet, TokenStore};
    use time::OffsetDateTime;

    use super::*;
    use crate::StoreOpener;
    use crate::profile::StoreKind;

    /// A keyring that is not available: every operation fails.
    struct UnavailableKeyring;

    impl TokenStore for UnavailableKeyring {
        fn load(&self, _profile: &str) -> Result<Option<TokenSet>, ClientError> {
            Err(ClientError::KeyringUnsupported)
        }
        fn save(&self, _profile: &str, _tokens: &TokenSet) -> Result<(), ClientError> {
            Err(ClientError::KeyringUnsupported)
        }
        fn delete(&self, _profile: &str) -> Result<(), ClientError> {
            Err(ClientError::KeyringUnsupported)
        }
    }

    fn tokens() -> TokenSet {
        TokenSet {
            access_token: "decoy-access".to_owned(),
            refresh_token: Some("decoy-refresh".to_owned()),
            id_token: None,
            expires_at: OffsetDateTime::now_utc(),
            scope: "openid".to_owned(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn logout_from_an_unavailable_keyring_is_an_error_and_touches_no_file_tokens() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let files = FileStore::new(hatid_dir.join("tokens"));
        let decoy = tokens();
        files.save("default", &decoy).expect("store a decoy");
        let ctx = Context {
            profile: "default".to_owned(),
            json: false,
            config_file: hatid_dir.join("config.toml"),
            hatid_dir,
            store_kind: StoreKind::Keyring,
            env_file: false,
            open: |kind, dir| match kind {
                StoreKind::Keyring => Box::new(UnavailableKeyring),
                StoreKind::File => Box::new(FileStore::new(dir.join("tokens"))),
            },
            store: Box::new(UnavailableKeyring),
        };

        record(&ctx.hatid_dir, StoreKind::Keyring);

        let result = run(&ctx);

        assert!(
            matches!(result, Err(Failure::Error(_))),
            "logout must not report success: {result:?}"
        );
        assert_eq!(
            files.load("default").expect("read the decoy"),
            Some(decoy),
            "the other store's tokens are left alone"
        );
    }

    #[cfg(unix)]
    #[test]
    fn logout_from_a_file_profile_deletes_the_file_tokens() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let files = FileStore::new(hatid_dir.join("tokens"));
        files.save("default", &tokens()).expect("store tokens");
        let ctx = Context {
            profile: "default".to_owned(),
            json: true,
            config_file: hatid_dir.join("config.toml"),
            hatid_dir,
            store_kind: StoreKind::File,
            env_file: false,
            open: |_, dir| Box::new(FileStore::new(dir.join("tokens"))),
            store: Box::new(FileStore::new(root.path().join("hatid").join("tokens"))),
        };

        run(&ctx).expect("logout succeeds");

        assert_eq!(files.load("default").expect("read the store"), None);
    }

    /// Opens a keyring that works (kept in a directory of its own) beside the real file store.
    fn working_keyring(kind: StoreKind, dir: &std::path::Path) -> Box<dyn TokenStore> {
        match kind {
            StoreKind::Keyring => Box::new(FileStore::new(dir.join("fake-keyring"))),
            StoreKind::File => Box::new(FileStore::new(dir.join("tokens"))),
        }
    }

    fn unavailable_keyring(kind: StoreKind, dir: &std::path::Path) -> Box<dyn TokenStore> {
        match kind {
            StoreKind::Keyring => Box::new(UnavailableKeyring),
            StoreKind::File => Box::new(FileStore::new(dir.join("tokens"))),
        }
    }

    /// Records `kind` as the profile's store in the configuration file.
    fn record(hatid_dir: &std::path::Path, kind: StoreKind) {
        profile::save_profile(
            &profile::config_file(hatid_dir),
            "default",
            &url::Url::parse("http://localhost:8080").expect("a URL"),
            kind,
        )
        .expect("record the store");
    }

    /// A context over `open`, and the stores both kinds resolve to under it.
    fn ctx_with(
        root: &std::path::Path,
        recorded: Option<StoreKind>,
        env_file: bool,
        open: StoreOpener,
    ) -> (Context, Box<dyn TokenStore>, Box<dyn TokenStore>) {
        let hatid_dir = root.join("hatid");
        if let Some(kind) = recorded {
            record(&hatid_dir, kind);
        }
        let keyring = open(StoreKind::Keyring, &hatid_dir);
        let files = open(StoreKind::File, &hatid_dir);
        let ctx = Context {
            profile: "default".to_owned(),
            json: true,
            config_file: hatid_dir.join("config.toml"),
            store_kind: StoreKind::File,
            env_file,
            open,
            store: open(StoreKind::File, &hatid_dir),
            hatid_dir,
        };
        (ctx, keyring, files)
    }

    #[test]
    fn the_required_stores_follow_the_record_and_the_override() {
        use StoreKind::{File, Keyring};
        assert_eq!(required_stores(Some(File), false), [File]);
        assert_eq!(required_stores(Some(File), true), [File]);
        assert_eq!(required_stores(Some(Keyring), false), [Keyring]);
        assert_eq!(required_stores(Some(Keyring), true), [Keyring, File]);
        assert_eq!(required_stores(None, false), [Keyring, File]);
        assert_eq!(required_stores(None, true), [Keyring, File]);
    }

    #[cfg(unix)]
    #[test]
    fn a_keyring_profile_with_the_file_override_is_not_signed_out_by_clearing_files() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, _keyring, files) = ctx_with(
            root.path(),
            Some(StoreKind::Keyring),
            true,
            unavailable_keyring,
        );
        files
            .save("default", &tokens())
            .expect("store a file token");

        let result = run(&ctx);

        assert!(
            matches!(&result, Err(Failure::Error(message)) if message.contains("keyring")),
            "{result:?}"
        );
        // Without the override, the profile would use the keyring again: logout did not claim it
        // was signed out.
    }

    #[cfg(unix)]
    #[test]
    fn a_keyring_profile_with_the_file_override_clears_both_when_both_work() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, keyring, files) =
            ctx_with(root.path(), Some(StoreKind::Keyring), true, working_keyring);
        keyring.save("default", &tokens()).expect("keyring token");
        files.save("default", &tokens()).expect("file token");

        run(&ctx).expect("both stores were cleared");

        assert_eq!(keyring.load("default").expect("read"), None);
        assert_eq!(files.load("default").expect("read"), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_legacy_profile_needs_both_stores_to_sign_out() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, _keyring, files) = ctx_with(root.path(), None, false, unavailable_keyring);
        files
            .save("default", &tokens())
            .expect("store a file token");
        let result = run(&ctx);
        assert!(
            matches!(result, Err(Failure::Error(_))),
            "an unreachable keyring may hold the sign-in: {result:?}"
        );

        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, keyring, files) = ctx_with(root.path(), None, false, working_keyring);
        keyring.save("default", &tokens()).expect("keyring token");
        files.save("default", &tokens()).expect("file token");
        run(&ctx).expect("both stores were cleared");
        assert_eq!(keyring.load("default").expect("read"), None);
        assert_eq!(files.load("default").expect("read"), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_profile_does_not_need_the_keyring() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, _keyring, files) = ctx_with(
            root.path(),
            Some(StoreKind::File),
            false,
            unavailable_keyring,
        );
        files
            .save("default", &tokens())
            .expect("store a file token");
        run(&ctx).expect("the file store alone is required");
        assert_eq!(files.load("default").expect("read"), None);
    }

    /// The recorded store is read when logout runs, not when the command started. The context was
    /// built while the profile recorded files; a login then switched it to the keyring. Logout must
    /// clear the keyring, which the stale record would have skipped, or fail loudly.
    #[cfg(unix)]
    #[test]
    fn logout_uses_the_store_recorded_when_it_runs() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, keyring, files) =
            ctx_with(root.path(), Some(StoreKind::File), false, working_keyring);
        // A later login moved the profile to the keyring.
        keyring.save("default", &tokens()).expect("keyring token");
        record(&ctx.hatid_dir, StoreKind::Keyring);

        run(&ctx).expect("logout clears the store that is recorded now");
        assert_eq!(keyring.load("default").expect("read"), None);
        assert_eq!(files.load("default").expect("read"), None);

        // And with the keyring unavailable it refuses, instead of trusting the old record.
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, _keyring, files) = ctx_with(
            root.path(),
            Some(StoreKind::File),
            false,
            unavailable_keyring,
        );
        files.save("default", &tokens()).expect("file token");
        record(&ctx.hatid_dir, StoreKind::Keyring);
        assert!(matches!(run(&ctx), Err(Failure::Error(_))));
    }
}
