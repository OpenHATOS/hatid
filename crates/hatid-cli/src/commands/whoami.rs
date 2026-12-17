//! `hatid whoami`: the signed-in user, and the issuer that minted the sign-in.

use super::{admin_client, print_json};
use crate::{Context, Failure};

pub async fn run(ctx: &Context) -> Result<(), Failure> {
    let who = admin_client(ctx).await?.whoami().await?;
    if ctx.json {
        return print_json(&who);
    }
    println!("user:    {}", who.user.username);
    println!("email:   {}", who.user.email.as_deref().unwrap_or("-"));
    println!("admin:   {}", if who.user.is_admin { "yes" } else { "no" });
    println!("issuer:  {}", who.issuer);
    Ok(())
}
