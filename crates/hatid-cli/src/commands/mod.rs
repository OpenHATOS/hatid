//! The commands, one module each, and the sign-in that every server command starts from.

pub mod login;
pub mod logout;
pub mod user;
pub mod whoami;

use hatid::CLI_CLIENT_ID;
use hatid::client::{AdminClient, ClientError, TokenSet, refresh};
use serde::Serialize;
use url::Url;

use crate::lock::StateLock;
use crate::{Context, Failure, binding, profile};

/// A client for the profile's server, with a usable access token.
///
/// Fails with [`Failure::NotSignedIn`] when the profile has no stored sign-in or no server. The
/// stored token must have been issued by the configured server, or nothing is sent. When the
/// access token expires within a minute, it is refreshed and the successor is stored.
///
/// The state lock is held only while files are read or written. It is never held across the
/// refresh request, so a slow server cannot block other processes.
pub async fn admin_client(ctx: &Context) -> Result<AdminClient, Failure> {
    let (server, snapshot) = read_sign_in(ctx)?;
    if !snapshot.needs_refresh() {
        return Ok(AdminClient::new(server, snapshot.access_token));
    }
    // The refresh runs with no lock held. Whatever it returns, success or failure, is checked
    // against the stored sign-in afterwards.
    let refreshed = refresh(&server, CLI_CLIENT_ID, &snapshot).await;
    let current = store_refreshed(ctx, &snapshot, refreshed, &server)?;
    Ok(AdminClient::new(server, current.access_token))
}

/// The configured server and the stored sign-in, read under the lock. The server URL must be
/// usable, and the stored token must belong to the server, before anything else happens with it.
fn read_sign_in(ctx: &Context) -> Result<(Url, TokenSet), Failure> {
    let _lock = StateLock::acquire(&ctx.hatid_dir)?;
    let config = profile::load(&ctx.config_file)?;
    let stored = ctx.store.load(&ctx.profile)?;
    let server = profile::server_for(&config, &ctx.profile)
        .cloned()
        .ok_or(Failure::NotSignedIn)?;
    let tokens = stored.ok_or(Failure::NotSignedIn)?;
    binding::check_usable(&server)?;
    binding::require_issued_by(&tokens.access_token, &server)?;
    Ok((server, tokens))
}

/// Decides what a refresh leaves behind, after the request has finished. The lock is taken here,
/// after the HTTP call, and is released when this returns.
///
/// - Nothing is stored any more (a logout won): any successor is discarded, and the result is
///   not signed in, whether the refresh succeeded or failed.
/// - The stored sign-in is still the snapshot: a successful refresh is checked and saved; a failed
///   refresh is reported and nothing is saved.
/// - Another process changed the stored sign-in meanwhile: the refresh result is not saved. The
///   changed sign-in is used when it is still fresh, and a failed refresh is reported.
fn store_refreshed(
    ctx: &Context,
    snapshot: &TokenSet,
    refreshed: Result<TokenSet, ClientError>,
    server: &Url,
) -> Result<TokenSet, Failure> {
    let _lock = StateLock::acquire(&ctx.hatid_dir)?;
    let Some(current) = ctx.store.load(&ctx.profile)? else {
        return Err(Failure::NotSignedIn);
    };
    if current == *snapshot {
        let renewed = refreshed?;
        binding::require_issued_by(&renewed.access_token, server)?;
        ctx.store.save(&ctx.profile, &renewed)?;
        return Ok(renewed);
    }
    refreshed?;
    binding::require_issued_by(&current.access_token, server)?;
    if current.needs_refresh() {
        Err(Failure::Error(
            "the stored sign-in changed during the refresh and has expired; run: hatid login --server <url>"
                .to_owned(),
        ))
    } else {
        Ok(current)
    }
}

/// Prints `value` as pretty JSON on stdout.
pub fn print_json<T: Serialize>(value: &T) -> Result<(), Failure> {
    let text =
        serde_json::to_string_pretty(value).map_err(|err| Failure::Error(err.to_string()))?;
    println!("{text}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hatid::client::FileStore;
    use time::OffsetDateTime;

    use super::*;
    use crate::profile::StoreKind;

    const SERVER: &str = "http://localhost:8080/";

    fn server() -> Url {
        Url::parse(SERVER).expect("a valid URL in the test")
    }

    /// A token whose payload names `issuer`. The signature is not checked by the client.
    fn token(issuer: &str, marker: &str) -> String {
        let payload = serde_json::json!({"iss": issuer, "sub": marker});
        format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#),
            URL_SAFE_NO_PAD.encode(payload.to_string())
        )
    }

    fn sign_in(access: String) -> TokenSet {
        TokenSet {
            access_token: access,
            refresh_token: Some("refresh".to_owned()),
            id_token: None,
            expires_at: OffsetDateTime::now_utc(),
            scope: "openid".to_owned(),
        }
    }

    fn context(hatid_dir: &Path) -> Context {
        Context {
            profile: "default".to_owned(),
            json: false,
            hatid_dir: hatid_dir.to_owned(),
            config_file: hatid_dir.join("config.toml"),
            store_kind: StoreKind::File,
            recorded: Some(StoreKind::File),
            env_file: false,
            open: |_, dir| Box::new(FileStore::new(dir.join("tokens"))),
            store: Box::new(FileStore::new(hatid_dir.join("tokens"))),
        }
    }

    fn refresh_failure() -> ClientError {
        ClientError::OAuth {
            error: "invalid_grant".to_owned(),
            description: None,
        }
    }

    #[test]
    fn a_logout_during_a_failed_refresh_is_not_signed_in() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let ctx = context(&root.path().join("hatid"));
        let snapshot = sign_in(token(SERVER.trim_end_matches('/'), "old"));

        // The stored sign-in is gone: logout ran while the refresh was in flight.
        let result = store_refreshed(&ctx, &snapshot, Err(refresh_failure()), &server());

        assert!(matches!(result, Err(Failure::NotSignedIn)), "{result:?}");
        assert!(ctx.store.load("default").expect("read the store").is_none());
    }

    #[test]
    fn a_logout_during_a_successful_refresh_discards_the_successor() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let ctx = context(&root.path().join("hatid"));
        let snapshot = sign_in(token(SERVER.trim_end_matches('/'), "old"));
        let renewed = sign_in(token(SERVER.trim_end_matches('/'), "new"));

        let result = store_refreshed(&ctx, &snapshot, Ok(renewed), &server());

        assert!(matches!(result, Err(Failure::NotSignedIn)), "{result:?}");
        assert!(ctx.store.load("default").expect("read the store").is_none());
    }

    #[test]
    fn a_failed_refresh_with_the_sign_in_still_stored_keeps_the_snapshot() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let ctx = context(&root.path().join("hatid"));
        let snapshot = sign_in(token(SERVER.trim_end_matches('/'), "old"));
        ctx.store
            .save("default", &snapshot)
            .expect("store the snapshot");

        let result = store_refreshed(&ctx, &snapshot, Err(refresh_failure()), &server());

        assert!(
            matches!(result, Err(Failure::Error(_))),
            "the refresh error is reported: {result:?}"
        );
        assert_eq!(
            ctx.store.load("default").expect("read the store"),
            Some(snapshot),
            "nothing is replaced by a failed refresh"
        );
    }

    #[test]
    fn a_successful_refresh_with_the_sign_in_still_stored_saves_the_successor() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let ctx = context(&root.path().join("hatid"));
        let snapshot = sign_in(token(SERVER.trim_end_matches('/'), "old"));
        let renewed = sign_in(token(SERVER.trim_end_matches('/'), "new"));
        ctx.store
            .save("default", &snapshot)
            .expect("store the snapshot");

        let result = store_refreshed(&ctx, &snapshot, Ok(renewed.clone()), &server());

        assert_eq!(result.expect("the successor is used"), renewed);
        assert_eq!(
            ctx.store.load("default").expect("read the store"),
            Some(renewed)
        );
    }

    #[test]
    fn a_successor_from_another_server_is_not_saved() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let ctx = context(&root.path().join("hatid"));
        let snapshot = sign_in(token(SERVER.trim_end_matches('/'), "old"));
        let foreign = sign_in(token("https://other.example", "new"));
        ctx.store
            .save("default", &snapshot)
            .expect("store the snapshot");

        let result = store_refreshed(&ctx, &snapshot, Ok(foreign), &server());

        assert!(matches!(result, Err(Failure::Error(_))), "{result:?}");
        assert_eq!(
            ctx.store.load("default").expect("read the store"),
            Some(snapshot)
        );
    }
}
