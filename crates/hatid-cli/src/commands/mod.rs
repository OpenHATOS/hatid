//! The commands, one module each, and the sign-in that every server command starts from.

pub mod login;
pub mod logout;
pub mod user;
pub mod whoami;

use hatid::CLI_CLIENT_ID;
use hatid::client::{AdminClient, refresh};
use serde::Serialize;

use crate::{Context, Failure, profile};

/// A client for the profile's server, with a usable access token.
///
/// Fails with [`Failure::NotSignedIn`] when the profile has no stored sign-in or no server. When
/// the access token expires within a minute, it is refreshed first and the new set is stored.
/// Errors come before the not-signed-in check: a malformed configuration file, or an invalid
/// profile name (the store rejects it), is reported as such and is never mistaken for a missing
/// sign-in.
pub async fn admin_client(ctx: &Context) -> Result<AdminClient, Failure> {
    let config = profile::load(&ctx.config_file)?;
    let stored = ctx.store.load(&ctx.profile)?;
    let server = profile::server_for(&config, &ctx.profile)
        .cloned()
        .ok_or(Failure::NotSignedIn)?;
    let Some(tokens) = stored else {
        return Err(Failure::NotSignedIn);
    };
    let tokens = if tokens.needs_refresh() {
        let renewed = refresh(&server, CLI_CLIENT_ID, &tokens).await?;
        ctx.store.save(&ctx.profile, &renewed)?;
        renewed
    } else {
        tokens
    };
    Ok(AdminClient::new(server, tokens.access_token))
}

/// Prints `value` as pretty JSON on stdout.
pub fn print_json<T: Serialize>(value: &T) -> Result<(), Failure> {
    let text =
        serde_json::to_string_pretty(value).map_err(|err| Failure::Error(err.to_string()))?;
    println!("{text}");
    Ok(())
}
