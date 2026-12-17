//! `hatid user list` and `hatid user add`: the admin API's user endpoints, as tables or JSON.

use comfy_table::Table;
use hatid::admin::{CreateUserRequest, User};
use time::format_description::well_known::Rfc3339;

use super::{admin_client, print_json};
use crate::display::escape_control;
use crate::{Context, Failure};

pub async fn list(ctx: &Context) -> Result<(), Failure> {
    let users = admin_client(ctx).await?.list_users().await?;
    if ctx.json {
        return print_json(&users);
    }
    println!("{}", render_users(&users));
    Ok(())
}

/// The users as a table. Names and addresses come from the server, so they are escaped.
#[must_use]
pub fn render_users(users: &[User]) -> String {
    let mut table = Table::new();
    table.set_header(["username", "email", "display name", "admin", "created"]);
    for user in users {
        let username = escape_control(&user.username);
        let email = escape_control(user.email.as_deref().unwrap_or("-"));
        let display_name = escape_control(user.display_name.as_deref().unwrap_or("-"));
        let admin = if user.is_admin { "yes" } else { "no" };
        let created = user
            .created_at
            .format(&Rfc3339)
            .unwrap_or_else(|_| user.created_at.to_string());
        table.add_row([
            username.as_str(),
            email.as_str(),
            display_name.as_str(),
            admin,
            created.as_str(),
        ]);
    }
    table.to_string()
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
    println!("Created user {}.", escape_control(&created.user.username));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_display_name_with_newline_and_escape_is_escaped_in_the_table() {
        let user: User = serde_json::from_value(serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000000",
            "username": "alice",
            "email": null,
            "email_verified": false,
            "display_name": "Alice\n\u{1b}[2J",
            "is_admin": true,
            "created_at": "2026-12-16T00:00:00Z"
        }))
        .expect("a User body");

        let table = render_users(&[user]);

        assert!(table.contains("Alice\\u{a}\\u{1b}[2J"), "{table}");
        assert!(
            table.chars().filter(|c| c.is_control()).all(|c| c == '\n'),
            "only the table's own line breaks are control characters: {table:?}"
        );
    }
}
