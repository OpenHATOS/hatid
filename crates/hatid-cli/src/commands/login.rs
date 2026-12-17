//! `hatid login`: signs in through the browser, then saves the sign-in and the server under the
//! profile.

use hatid::client::{LoginOptions, login_loopback};
use hatid::{ADMIN_SCOPE, CLI_CLIENT_ID};
use serde::Serialize;
use url::Url;

use super::print_json;
use crate::{Context, Failure, profile};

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

    ctx.store.save(&ctx.profile, &tokens)?;
    profile::save_server(&ctx.config_file, &ctx.profile, &issuer)?;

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
