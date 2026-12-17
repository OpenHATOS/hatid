//! `hatid user list` and `hatid user add`: the admin API's user endpoints, as tables or JSON.

use comfy_table::Table;
use hatid::admin::CreateUserRequest;
use time::format_description::well_known::Rfc3339;

use super::{admin_client, print_json};
use crate::{Context, Failure};

pub async fn list(ctx: &Context) -> Result<(), Failure> {
    let users = admin_client(ctx).await?.list_users().await?;
    if ctx.json {
        return print_json(&users);
    }
    let mut table = Table::new();
    table.set_header(["username", "email", "display name", "admin", "created"]);
    for user in &users {
        let created = user
            .created_at
            .format(&Rfc3339)
            .unwrap_or_else(|_| user.created_at.to_string());
        table.add_row([
            user.username.as_str(),
            user.email.as_deref().unwrap_or("-"),
            user.display_name.as_deref().unwrap_or("-"),
            if user.is_admin { "yes" } else { "no" },
            created.as_str(),
        ]);
    }
    println!("{table}");
    Ok(())
}

pub async fn add(
    ctx: &Context,
    username: String,
    email: Option<String>,
    name: Option<String>,
) -> Result<(), Failure> {
    let request = CreateUserRequest {
        username,
        email,
        display_name: name,
    };
    let created = admin_client(ctx).await?.create_user(&request).await?;
    if ctx.json {
        return print_json(&created);
    }
    println!("Created user {}.", created.user.username);
    Ok(())
}
