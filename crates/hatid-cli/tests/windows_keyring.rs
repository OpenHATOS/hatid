//! A real Windows Credential Manager round trip through the normal `hatid` entrypoints.
//!
//! This test is opt-in. It runs only when `HATID_TEST_WINDOWS_KEYRING=1`, which the Windows CI job
//! sets for this one test. When the opt-in is set, nothing is skipped: a keyring that does not answer,
//! or a backend that falls back to a file, fails the test. When it is unset, the test prints that it
//! is skipped and passes.
//!
//! It uses a fresh random profile name for every run, so it never touches a sign-in a person has
//! stored. A guard removes the entry on every exit path, including a panic. No token value is printed:
//! assertions are plain boolean checks, so a failure message carries no token material.
//!
//! What it checks, on the native Windows backend:
//! - `keyring_available()` is true, so the probe did not fall back to a mock or file store;
//! - `KeyringStore` saves, loads and deletes the token set, and the entry is absent afterwards;
//! - `default_store()` writes through the keyring: the value is visible to `KeyringStore` directly,
//!   and it is absent again after `default_store()` deletes it.
#![cfg(windows)]

use hatid::client::{KeyringStore, TokenSet, TokenStore, default_store, keyring_available};
use time::OffsetDateTime;

const OPT_IN: &str = "HATID_TEST_WINDOWS_KEYRING";

/// A profile name that no person uses: `ci-` plus a value unique to this run.
fn random_profile() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_nanos();
    format!("ci-{:x}-{:x}", std::process::id(), nanos)
}

fn sample_tokens(marker: &str) -> TokenSet {
    TokenSet {
        access_token: format!("access-{marker}"),
        refresh_token: Some(format!("refresh-{marker}")),
        id_token: None,
        expires_at: OffsetDateTime::now_utc() + time::Duration::hours(1),
        scope: "openid offline_access".to_owned(),
    }
}

/// Removes the test entry when dropped, on success, failure or panic.
struct Cleanup {
    profile: String,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        // Best effort: the assertions below check absence on the success path. This guard covers
        // the paths where an assertion stopped the test before its own delete.
        let _ = KeyringStore.delete(&self.profile);
    }
}

#[test]
fn windows_credential_manager_round_trip() {
    if std::env::var(OPT_IN).as_deref() != Ok("1") {
        eprintln!("skipped: set {OPT_IN}=1 to run the Windows Credential Manager round trip");
        return;
    }

    assert!(
        keyring_available(),
        "the Windows credential store must answer when the round trip is opted in"
    );

    let profile = random_profile();
    let _cleanup = Cleanup {
        profile: profile.clone(),
    };

    // The keyring backend itself.
    let direct = KeyringStore;
    let first = sample_tokens("direct");
    direct
        .save(&profile, &first)
        .expect("save through KeyringStore");
    let loaded = direct
        .load(&profile)
        .expect("load through KeyringStore")
        .expect("the saved entry is present");
    assert!(
        loaded.access_token == first.access_token && loaded.refresh_token == first.refresh_token,
        "the token set read back is the token set saved"
    );
    direct
        .delete(&profile)
        .expect("delete through KeyringStore");
    assert!(
        direct.load(&profile).expect("load after delete").is_none(),
        "the entry is absent after delete"
    );

    // The policy the command-line client uses: it must write through the same keyring.
    let chosen = default_store();
    let second = sample_tokens("policy");
    chosen
        .save(&profile, &second)
        .expect("save through default_store");
    let seen = direct
        .load(&profile)
        .expect("load through KeyringStore")
        .expect("default_store wrote to the keyring, which holds the entry");
    assert!(
        seen.access_token == second.access_token,
        "default_store wrote the keyring, not a file fallback"
    );
    chosen
        .delete(&profile)
        .expect("delete through default_store");
    assert!(
        direct
            .load(&profile)
            .expect("load after policy delete")
            .is_none(),
        "the entry is absent after default_store deletes it"
    );
}
