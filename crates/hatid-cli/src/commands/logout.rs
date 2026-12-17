//! `hatid logout`: deletes the stored sign-in for the profile. Only the sign-in is removed. The
//! saved server stays in the configuration, and `hatid login` still needs `--server`.

use serde::Serialize;

use super::print_json;
use crate::lock::StateLock;
use crate::{Context, Failure};

#[derive(Serialize)]
struct SignedOut<'a> {
    profile: &'a str,
    signed_out: bool,
}

pub fn run(ctx: &Context) -> Result<(), Failure> {
    // The delete runs under the state lock. A refresh that is in flight cannot store its successor
    // after this returns, because it checks under the same lock that the sign-in is still stored.
    // Deleting a profile with no stored sign-in succeeds, so logout is safe to repeat. The lock is
    // released when this block ends, before anything is printed.
    {
        let _lock = StateLock::acquire(&ctx.hatid_dir)?;
        ctx.store.delete(&ctx.profile)?;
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
            store: Box::new(UnavailableKeyring),
        };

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
            store: Box::new(FileStore::new(root.path().join("hatid").join("tokens"))),
        };

        run(&ctx).expect("logout succeeds");

        assert_eq!(files.load("default").expect("read the store"), None);
    }
}
