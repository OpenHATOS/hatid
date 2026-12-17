//! `hatid whoami`: the signed-in user, and the issuer that minted the sign-in.

use hatid::admin::WhoAmI;

use super::{admin_client, print_json};
use crate::Context;
use crate::Failure;
use crate::display::escape_control;

pub async fn run(ctx: &Context) -> Result<(), Failure> {
    let who = admin_client(ctx).await?.whoami().await?;
    if ctx.json {
        return print_json(&who);
    }
    print!("{}", render(&who));
    Ok(())
}

/// The human summary. Values from the server are escaped, so they cannot change the terminal.
#[must_use]
pub fn render(who: &WhoAmI) -> String {
    format!(
        "user:    {}\nemail:   {}\nadmin:   {}\nissuer:  {}\n",
        escape_control(&who.user.username),
        escape_control(who.user.email.as_deref().unwrap_or("-")),
        if who.user.is_admin { "yes" } else { "no" },
        escape_control(&who.issuer),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_in_the_summary_are_escaped() {
        let who: WhoAmI = serde_json::from_value(serde_json::json!({
            "user": {
                "id": "00000000-0000-0000-0000-000000000000",
                "username": "alice\u{1b}[2J",
                "email": "a@example.test\n",
                "email_verified": true,
                "display_name": null,
                "is_admin": true,
                "created_at": "2026-12-16T00:00:00Z"
            },
            "issuer": "http://localhost:8080\r"
        }))
        .expect("a WhoAmI body");

        let text = render(&who);

        assert!(text.contains("alice\\u{1b}[2J"), "{text}");
        assert!(text.contains("a@example.test\\u{a}"), "{text}");
        assert!(text.contains("http://localhost:8080\\u{d}"), "{text}");
        assert!(
            text.chars().filter(|c| c.is_control()).all(|c| c == '\n'),
            "only the summary's own line breaks are control characters: {text:?}"
        );
    }
}
