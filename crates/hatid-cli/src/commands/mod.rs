//! The commands, one module each, and the sign-in that every server command starts from.

pub mod login;
pub mod logout;
pub mod user;
pub mod whoami;

use hatid::CLI_CLIENT_ID;
use hatid::client::{AdminClient, TokenSet, refresh};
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
    let renewed = refresh(&server, CLI_CLIENT_ID, &snapshot).await?;
    binding::require_issued_by(&renewed.access_token, &server)?;
    let current = store_refreshed(ctx, &snapshot, renewed, &server)?;
    Ok(AdminClient::new(server, current.access_token))
}

/// The configured server and the stored sign-in, read under the lock. The stored token is checked
/// to belong to the server before anything else happens with it.
fn read_sign_in(ctx: &Context) -> Result<(Url, TokenSet), Failure> {
    let _lock = StateLock::acquire(&ctx.hatid_dir)?;
    let config = profile::load(&ctx.config_file)?;
    let stored = ctx.store.load(&ctx.profile)?;
    let server = profile::server_for(&config, &ctx.profile)
        .cloned()
        .ok_or(Failure::NotSignedIn)?;
    let tokens = stored.ok_or(Failure::NotSignedIn)?;
    binding::require_issued_by(&tokens.access_token, &server)?;
    Ok((server, tokens))
}

/// Stores a refreshed sign-in, but only if the stored one is still the one that was refreshed.
///
/// A logout that ran during the refresh leaves nothing stored, so nothing is saved and the command
/// reports not signed in. A sign-in another process stored meanwhile is used when it is still
/// fresh, and reported as an error when it is not.
fn store_refreshed(
    ctx: &Context,
    snapshot: &TokenSet,
    renewed: TokenSet,
    server: &Url,
) -> Result<TokenSet, Failure> {
    let _lock = StateLock::acquire(&ctx.hatid_dir)?;
    match ctx.store.load(&ctx.profile)? {
        None => Err(Failure::NotSignedIn),
        Some(current) if current == *snapshot => {
            ctx.store.save(&ctx.profile, &renewed)?;
            Ok(renewed)
        }
        Some(current) => {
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
    }
}

/// Prints `value` as pretty JSON on stdout.
pub fn print_json<T: Serialize>(value: &T) -> Result<(), Failure> {
    let text =
        serde_json::to_string_pretty(value).map_err(|err| Failure::Error(err.to_string()))?;
    println!("{text}");
    Ok(())
}
