//! `hatid login`: signs in through the browser, then saves the sign-in and the server under the
//! profile.

use std::path::Path;

use hatid::client::{LoginOptions, TokenSet, TokenStore, login_loopback};
use hatid::{ADMIN_SCOPE, CLI_CLIENT_ID};
use serde::Serialize;
use url::Url;

use super::print_json;
use crate::binding;
use crate::lock::StateLock;
use crate::profile::{self, ConfigError, StoreKind};
use crate::{Context, Failure};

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
    // The store checks the profile name. Reading it here fails a bad name before the browser opens.
    ctx.store.load(&ctx.profile)?;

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
        &*ctx.store,
        &ctx.hatid_dir,
        &ctx.profile,
        &tokens,
        &issuer,
        ctx.store_kind,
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

/// Stores a sign-in in `store`, and the server and store kind it belongs to in the configuration,
/// as one change under the state lock.
///
/// The configuration is read first, so a malformed file is refused before anything is written. If
/// writing the configuration fails, the previous sign-in is put back, and the failure is reported.
/// A token is never left paired with another server's configuration.
pub fn commit_sign_in(
    store: &dyn TokenStore,
    hatid_dir: &Path,
    profile_name: &str,
    tokens: &TokenSet,
    server: &Url,
    kind: StoreKind,
) -> Result<(), Failure> {
    let _lock = StateLock::acquire(hatid_dir)?;
    let config_file = profile::config_file(hatid_dir);
    profile::load(&config_file)?;

    let previous = store.load(profile_name)?;
    store.save(profile_name, tokens)?;
    match profile::save_profile(&config_file, profile_name, server, kind) {
        Ok(()) => Ok(()),
        Err(cause) => Err(restore(store, profile_name, previous, &cause)),
    }
}

/// Puts the previous sign-in back after a failed configuration write. `cause` is the error that
/// stopped the change, and it is kept in the message.
fn restore(
    store: &dyn TokenStore,
    profile_name: &str,
    previous: Option<TokenSet>,
    cause: &ConfigError,
) -> Failure {
    let restored = match previous {
        Some(tokens) => store.save(profile_name, &tokens),
        None => store.delete(profile_name),
    };
    match restored {
        Ok(()) => Failure::Error(format!("{cause}; the previous sign-in was kept")),
        Err(err) => Failure::Error(format!(
            "{cause}; restoring the previous sign-in also failed: {err}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hatid::client::FileStore;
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

    #[test]
    fn a_login_records_the_store_kind_with_the_profile() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let store = FileStore::new(hatid_dir.join("tokens"));

        commit_sign_in(
            &store,
            &hatid_dir,
            "default",
            &tokens("new"),
            &url("http://localhost:8080"),
            StoreKind::File,
        )
        .expect("the sign-in is stored");

        let config = profile::load(&profile::config_file(&hatid_dir)).expect("read the config");
        assert_eq!(
            profile::store_for(&config, "default"),
            Some(StoreKind::File)
        );
        let text = std::fs::read_to_string(profile::config_file(&hatid_dir)).expect("read");
        assert!(text.contains("store = \"file\""), "{text}");
    }

    #[test]
    fn a_malformed_configuration_is_refused_before_anything_is_written() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        std::fs::create_dir_all(&hatid_dir).expect("create the directory");
        let config = profile::config_file(&hatid_dir);
        std::fs::write(&config, "[profiles.default\n").expect("write a broken file");
        let store = FileStore::new(hatid_dir.join("tokens"));

        let result = commit_sign_in(
            &store,
            &hatid_dir,
            "default",
            &tokens("new"),
            &url("http://localhost:8080"),
            StoreKind::File,
        );

        assert!(result.is_err());
        assert_eq!(
            std::fs::read_to_string(&config).expect("read the file"),
            "[profiles.default\n"
        );
        assert!(store.load("default").expect("read the store").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_configuration_write_puts_the_previous_sign_in_back() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let store = FileStore::new(hatid_dir.join("tokens"));
        let old = tokens("old");
        let config = profile::config_file(&hatid_dir);
        commit_sign_in(
            &store,
            &hatid_dir,
            "default",
            &old,
            &url("http://localhost:8080"),
            StoreKind::File,
        )
        .expect("the first sign-in is stored");

        // With the directory read-only, the configuration cannot be replaced, but the token store's
        // own directory still accepts the new token. The change must then undo the token.
        std::fs::set_permissions(&hatid_dir, std::fs::Permissions::from_mode(0o500))
            .expect("make the directory read-only");
        let result = commit_sign_in(
            &store,
            &hatid_dir,
            "default",
            &tokens("new"),
            &url("https://other.example"),
            StoreKind::File,
        );
        std::fs::set_permissions(&hatid_dir, std::fs::Permissions::from_mode(0o700))
            .expect("restore the directory's permissions");

        assert!(result.is_err(), "the configuration write must fail");
        assert_eq!(
            store.load("default").expect("read the store"),
            Some(old),
            "the previous sign-in is back"
        );
        let saved = profile::load(&config).expect("read the configuration");
        assert_eq!(
            profile::server_for(&saved, "default").map(Url::as_str),
            Some("http://localhost:8080/"),
            "the configuration still names the previous server"
        );
    }
}
