//! `hatid logout`: deletes the stored sign-in for the profile. The server in the configuration is
//! kept, so signing in again needs no `--server`.

use serde::Serialize;

use super::print_json;
use crate::{Context, Failure};

#[derive(Serialize)]
struct SignedOut<'a> {
    profile: &'a str,
    signed_out: bool,
}

pub fn run(ctx: &Context) -> Result<(), Failure> {
    // Deleting a profile with no stored sign-in succeeds, so logout is safe to repeat.
    ctx.store.delete(&ctx.profile)?;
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
