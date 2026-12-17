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
