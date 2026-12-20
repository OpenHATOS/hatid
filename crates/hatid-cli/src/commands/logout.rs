//! `hatid logout`: deletes the stored sign-in for the profile. Only the sign-in is removed. The
//! saved server and the recorded store stay in the configuration, and `hatid login` still needs
//! `--server`.
//!
//! Signing out is a change like any other: the configuration stops naming the credential first,
//! and the credential is removed by settling, which syncs before it removes anything. A removal
//! that fails leaves the journal entry in place, and logout reports that the profile may still be
//! signed in until a later command completes it.

use serde::Serialize;

use super::print_json;
use crate::lock::StateLock;
use crate::profile;
use crate::transaction::{self, Change};
use crate::{Context, Failure};

#[derive(Serialize)]
struct SignedOut<'a> {
    profile: &'a str,
    signed_out: bool,
}

pub fn run(ctx: &Context) -> Result<(), Failure> {
    let pending = {
        let _lock = StateLock::acquire(&ctx.hatid_dir)?;
        transaction::settle(&ctx.hatid_dir, ctx.open, &transaction::no_faults)?;
        let config = profile::load(&ctx.config_file)?;
        transaction::ensure_no_case_collision(&config, &ctx.profile)?;
        match config.profiles.get(&ctx.profile) {
            // No entry: nothing is signed in, so there is nothing to remove.
            None => None,
            Some(entry) => transaction::apply(
                &ctx.hatid_dir,
                ctx.open,
                &ctx.profile,
                &Change::SignedOut {
                    server: entry.server.clone(),
                    store: entry.store,
                },
                &transaction::no_faults,
            )
            .map_err(|err| {
                Failure::Error(format!(
                    "could not sign out: {}; the profile may still be signed in",
                    transaction::failure_text(&err)
                ))
            })?,
        }
    };
    if let Some(note) = pending {
        return Err(Failure::Error(format!(
            "could not sign out: {note}; the profile may still be signed in"
        )));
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
    use std::fmt::Write as _;
    use std::path::Path;

    use hatid::client::{FileStore, TokenSet, TokenStore};
    use time::OffsetDateTime;
    use url::Url;

    use super::*;
    use crate::StoreOpener;
    use crate::profile::{Entry, StoreKind};
    use crate::transaction::{Change, authoritative};

    fn tokens(access: &str) -> TokenSet {
        TokenSet {
            access_token: access.to_owned(),
            refresh_token: Some(format!("{access}-refresh")),
            id_token: None,
            expires_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a valid time"),
            scope: "openid".to_owned(),
        }
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches the StoreOpener signature; the fake never fails"
    )]
    fn open_fake(kind: StoreKind, dir: &Path) -> Result<Box<dyn TokenStore>, Failure> {
        Ok(match kind {
            StoreKind::Keyring => Box::new(FileStore::new(dir.join("fake-keyring"))),
            StoreKind::File => Box::new(FileStore::new(dir.join("tokens"))),
        })
    }

    /// Opens the file store, and a keyring that is not available: every keyring operation fails.
    fn open_unavailable_keyring(
        kind: StoreKind,
        dir: &Path,
    ) -> Result<Box<dyn TokenStore>, Failure> {
        match kind {
            StoreKind::Keyring => Err(Failure::Error("the keyring is unavailable".to_owned())),
            StoreKind::File => Ok(Box::new(FileStore::new(dir.join("tokens")))),
        }
    }

    fn ctx(hatid_dir: &Path, open: StoreOpener, json: bool) -> Context {
        Context {
            profile: "default".to_owned(),
            json,
            config_file: profile::config_file(hatid_dir),
            hatid_dir: hatid_dir.to_owned(),
            env_file: false,
            open,
            probe: || false,
        }
    }

    /// Signs the profile in through the real transaction with `store`, for the server.
    fn sign_in(hatid_dir: &Path, store: StoreKind, access: &str) {
        crate::lock::make_private_dir(hatid_dir);
        transaction::apply(
            hatid_dir,
            open_fake,
            "default",
            &Change::SignedIn {
                server: Url::parse("http://localhost:8080").expect("a URL"),
                store,
                tokens: tokens(access),
            },
            &transaction::no_faults,
        )
        .expect("sign in");
    }

    /// A hand-edited entry of another profile that breaks the layout rules.
    fn add_malformed_entry(hatid_dir: &Path, name: &str) {
        let path = profile::config_file(hatid_dir);
        let mut text = std::fs::read_to_string(&path).expect("read the configuration");
        let _ = write!(
            text,
            "[profiles.{name}]\nserver = \"http://localhost:8080\"\nlayout = 3\n"
        );
        std::fs::write(&path, text).expect("write the configuration");
    }

    /// An unrelated malformed entry does not stop this profile from signing out.
    #[test]
    fn logout_works_beside_an_unrelated_malformed_entry() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        sign_in(&hatid_dir, StoreKind::File, "a");
        add_malformed_entry(&hatid_dir, "broken");

        run(&ctx(&hatid_dir, open_fake, false)).expect("logout still works");

        assert!(in_force(&hatid_dir).is_none());
        assert_eq!(names(&hatid_dir, "tokens"), 0, "the credential is removed");
        assert!(!transaction::journal_path(&hatid_dir).exists());
    }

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

    fn names(dir: &Path, folder: &str) -> usize {
        std::fs::read_dir(dir.join(folder)).map_or(0, Iterator::count)
    }

    #[test]
    fn logout_removes_the_sign_in_and_keeps_the_server_and_store() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        sign_in(&hatid_dir, StoreKind::File, "a");

        run(&ctx(&hatid_dir, open_fake, true)).expect("logout");

        assert!(in_force(&hatid_dir).is_none());
        assert_eq!(names(&hatid_dir, "tokens"), 0, "the credential is removed");
        let config = profile::load(&profile::config_file(&hatid_dir)).expect("config");
        let entry: &Entry = config.profiles.get("default").expect("the entry is kept");
        assert_eq!(entry.store, Some(StoreKind::File));
        assert_eq!(entry.server.as_str(), "http://localhost:8080/");
        assert!(!transaction::journal_path(&hatid_dir).exists());
    }

    #[test]
    fn logout_is_repeatable_and_a_profile_with_no_entry_succeeds() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        run(&ctx(&hatid_dir, open_fake, false)).expect("no entry: nothing to sign out of");
        sign_in(&hatid_dir, StoreKind::File, "a");
        run(&ctx(&hatid_dir, open_fake, false)).expect("first logout");
        run(&ctx(&hatid_dir, open_fake, false)).expect("second logout");
        assert!(!hatid_dir.join("config.toml").exists() || in_force(&hatid_dir).is_none());
    }

    /// A legacy profile signed in with the plain file key is removed by logout.
    #[test]
    fn logout_removes_a_legacy_file_sign_in() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        crate::lock::make_private_dir(&hatid_dir);
        std::fs::write(
            profile::config_file(&hatid_dir),
            "[profiles.default]\nserver = \"http://localhost:8080\"\n",
        )
        .expect("write a legacy configuration");
        FileStore::new(hatid_dir.join("tokens"))
            .save("default", &tokens("legacy"))
            .expect("store the legacy credential");

        run(&ctx(&hatid_dir, open_fake, true)).expect("logout");

        assert_eq!(
            FileStore::new(hatid_dir.join("tokens"))
                .load("default")
                .expect("read"),
            None
        );
        // The signed-out entry is valid for the layout rules, and names the file store it came from.
        let config =
            profile::load(&profile::config_file(&hatid_dir)).expect("the entry still loads");
        let entry = config.profiles.get("default").expect("the entry is kept");
        assert_eq!(entry.layout, Some(profile::SLOT_LAYOUT));
        assert_eq!(entry.store, Some(StoreKind::File));
        assert_eq!(entry.slot, None);
        assert_eq!(
            authoritative(&config, "default").expect("valid after logout"),
            Vec::new()
        );
        // And signing in again works from that state.
        transaction::apply(
            &hatid_dir,
            open_fake,
            "default",
            &Change::SignedIn {
                server: Url::parse("http://localhost:8080").expect("a URL"),
                store: StoreKind::File,
                tokens: tokens("again"),
            },
            &transaction::no_faults,
        )
        .expect("a fresh sign-in after the legacy logout");
    }

    /// The keyring cannot be cleared: logout fails, does not claim success, and the next command with
    /// a working keyring finishes the removal.
    #[test]
    fn a_keyring_that_cannot_be_cleared_fails_logout_and_the_next_command_finishes_it() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        sign_in(&hatid_dir, StoreKind::Keyring, "a");

        let result = run(&ctx(&hatid_dir, open_unavailable_keyring, false));
        let Err(Failure::Error(text)) = result else {
            panic!("logout must not succeed")
        };
        assert!(text.starts_with("could not sign out"), "{text}");
        assert!(text.contains("keyring"), "{text}");
        assert!(
            in_force(&hatid_dir).is_none(),
            "the configuration no longer names it"
        );
        assert!(
            transaction::journal_path(&hatid_dir).exists(),
            "the removal is still journalled"
        );

        // A later command with a working keyring settles it.
        let settled =
            transaction::settle(&hatid_dir, open_fake, &transaction::no_faults).expect("settle");
        assert_eq!(settled, Vec::new());
        assert!(!transaction::journal_path(&hatid_dir).exists());
        assert_eq!(names(&hatid_dir, "fake-keyring"), 0);
    }
}
