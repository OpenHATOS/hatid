//! `hatid user list` and `hatid user add`: the admin API's user endpoints, as tables or JSON.

use comfy_table::Table;
use hatid::UserId;
use hatid::admin::{CreateUserRequest, UpdateUserRequest, User};
use hatid::client::AdminClient;
use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use super::{admin_client, print_json};
use crate::display::escape_control;
use crate::{Context, Failure};

/// The usage note printed with every enrollment link.
const LINK_NOTE: &str = "It works once, and it expires one hour after it is issued.";

/// The usage note printed with every reset link. It names what opening the link does to the user.
const RESET_NOTE: &str = "It works once, and it expires one hour after it is issued. Opening it and setting up a new passkey or password and authenticator pair replaces every passkey and pair of this user and ends their sessions.";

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
    table.set_header([
        "username",
        "email",
        "email verified",
        "display name",
        "admin",
        "enabled",
        "needs passkey",
        "created",
    ]);
    for user in users {
        let username = escape_control(&user.username);
        let email = escape_control(user.email.as_deref().unwrap_or("-"));
        let verified = yes_no(user.email_verified);
        let display_name = escape_control(user.display_name.as_deref().unwrap_or("-"));
        let admin = yes_no(user.is_admin);
        let enabled = yes_no(user.enabled);
        let needs_passkey = yes_no(bool::from(user.needs_passkey_enrollment));
        let created = user
            .created_at
            .format(&Rfc3339)
            .unwrap_or_else(|_| user.created_at.to_string());
        table.add_row([
            username.as_str(),
            email.as_str(),
            verified,
            display_name.as_str(),
            admin,
            enabled,
            needs_passkey,
            created.as_str(),
        ]);
    }
    table.to_string()
}

pub(super) fn yes_no(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}

/// One user as labelled lines, for `show` and for the reply to a change. Every value from the server is
/// escaped, and an absent field reads `-`.
#[must_use]
pub fn render_user(user: &User) -> String {
    let created = user
        .created_at
        .format(&Rfc3339)
        .unwrap_or_else(|_| user.created_at.to_string());
    [
        format!("Username: {}", escape_control(&user.username)),
        format!("ID: {}", escape_control(&user.id.to_string())),
        format!(
            "Display name: {}",
            escape_control(user.display_name.as_deref().unwrap_or("-"))
        ),
        format!(
            "Email: {}",
            escape_control(user.email.as_deref().unwrap_or("-"))
        ),
        format!("Email verified: {}", yes_no(user.email_verified)),
        format!("Enabled: {}", yes_no(user.enabled)),
        format!("Admin: {}", yes_no(user.is_admin)),
        format!(
            "Needs passkey: {}",
            yes_no(bool::from(user.needs_passkey_enrollment))
        ),
        format!("Created: {}", escape_control(&created)),
    ]
    .join("\n")
}

/// `hatid user show`: one user, as labelled lines, or as the user JSON.
pub async fn show(
    ctx: &Context,
    target: Option<String>,
    username: Option<String>,
    id: Option<String>,
) -> Result<(), Failure> {
    let selector = selector(target, username, id)?;
    let client = admin_client(ctx).await?;
    let (id, _) = named(&client, &selector).await?;
    let user = client.show_user(&id).await?;
    if ctx.json {
        return print_json(&user);
    }
    println!("{}", render_user(&user));
    Ok(())
}

/// The fields `hatid user update` changes, as its flags name them. A field no flag names stays as it is.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one switch of the command line, carried here from the parser"
)]
pub struct Changes {
    pub new_username: Option<String>,
    pub email: Option<String>,
    pub clear_email: bool,
    pub name: Option<String>,
    pub clear_name: bool,
    pub verify_email: bool,
    pub unverify_email: bool,
}

/// The patch for `hatid user update`. A flag that names no field leaves it out, so the server keeps it. A
/// `--clear-*` flag sends an explicit null, and the verification flags are sent only when one is given.
/// Clap refuses the pairs that conflict, so a field is never named twice.
#[must_use]
pub fn update_request(changes: &Changes) -> UpdateUserRequest {
    UpdateUserRequest {
        username: changes.new_username.clone(),
        display_name: if changes.clear_name {
            Some(None)
        } else {
            changes.name.clone().map(Some)
        },
        email: if changes.clear_email {
            Some(None)
        } else {
            changes.email.clone().map(Some)
        },
        email_verified: match (changes.verify_email, changes.unverify_email) {
            (true, _) => Some(true),
            (_, true) => Some(false),
            (false, false) => None,
        },
    }
}

/// `hatid user update`: changes the fields the flags name, and prints the user as it now is.
pub async fn update(
    ctx: &Context,
    target: Option<String>,
    username: Option<String>,
    id: Option<String>,
    changes: Changes,
) -> Result<(), Failure> {
    let selector = selector(target, username, id)?;
    let client = admin_client(ctx).await?;
    let (id, _) = named(&client, &selector).await?;
    let user = client.update_user(&id, &update_request(&changes)).await?;
    if ctx.json {
        return print_json(&user);
    }
    println!("Updated user {}.", escape_control(&user.username));
    println!("{}", render_user(&user));
    Ok(())
}

/// `hatid user disable`. Disabling a disabled user changes nothing, and the output says so.
pub async fn disable(
    ctx: &Context,
    target: Option<String>,
    username: Option<String>,
    id: Option<String>,
) -> Result<(), Failure> {
    set_enabled(ctx, target, username, id, false).await
}

/// `hatid user enable`. Enabling an enabled user changes nothing, and the output says so.
pub async fn enable(
    ctx: &Context,
    target: Option<String>,
    username: Option<String>,
    id: Option<String>,
) -> Result<(), Failure> {
    set_enabled(ctx, target, username, id, true).await
}

/// Enables or disables the user a selector names. The reply states the state the server returned, so
/// it never compares with an earlier listing; a repeated call still succeeds and reports that state.
async fn set_enabled(
    ctx: &Context,
    target: Option<String>,
    username: Option<String>,
    id: Option<String>,
    enable: bool,
) -> Result<(), Failure> {
    let selector = selector(target, username, id)?;
    let client = admin_client(ctx).await?;
    let id = resolve_user(&client.list_users().await?, &selector)?;
    let user = if enable {
        client.enable_user(&id).await?
    } else {
        client.disable_user(&id).await?
    };
    if ctx.json {
        return print_json(&user);
    }
    let state = if user.enabled { "enabled" } else { "disabled" };
    println!("User {} is {state}.", escape_control(&user.username));
    println!("{}", render_user(&user));
    Ok(())
}

/// The JSON reply to a delete. The server answers 204, so the reply is built from the selected user.
#[derive(Serialize)]
struct Deleted {
    id: String,
    deleted: bool,
}

/// `hatid user delete`: removes the user and what depends on it. The audit trail is kept.
pub async fn delete(
    ctx: &Context,
    target: Option<String>,
    username: Option<String>,
    id: Option<String>,
) -> Result<(), Failure> {
    let selector = selector(target, username, id)?;
    let client = admin_client(ctx).await?;
    let (id, before) = named(&client, &selector).await?;
    client.delete_user(&id).await?;
    if ctx.json {
        return print_json(&Deleted {
            id: id.to_string(),
            deleted: true,
        });
    }
    let name = before.map_or_else(|| id.to_string(), |listed| listed.username);
    println!("Deleted user {}.", escape_control(&name));
    Ok(())
}

/// The ID a selector names, with the user as the listing showed it. The listing is `None` for an ID that no
/// listed user has, and the server then decides.
async fn named(
    client: &AdminClient,
    selector: &Selector,
) -> Result<(UserId, Option<User>), Failure> {
    let users = client.list_users().await?;
    let id = resolve_user(&users, selector)?;
    let listed = users.into_iter().find(|user| user.id == id);
    Ok((id, listed))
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
    if let Some(url) = &created.enrollment_url {
        println!("Enrollment link: {}", escape_control(url));
        println!(
            "{LINK_NOTE} Give it to the new user to set up a passkey or a password and authenticator app."
        );
    }
    Ok(())
}

/// How `hatid user enroll` names its user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    /// A positional argument: a username, or a user ID when no username has that text. Text that is
    /// both one user's username and another user's ID is refused, so it never picks the wrong account.
    Either(String),
    /// `--username`: an exact username only.
    Username(String),
    /// `--id`: a user ID only.
    Id(Uuid),
}

/// `hatid user enroll <username or user ID>`, or with `--username` or `--id`: issues a fresh
/// enrollment link for a user who has no usable sign-in factor. Any earlier link for the user stops working.
pub async fn enroll(
    ctx: &Context,
    target: Option<String>,
    username: Option<String>,
    id: Option<String>,
) -> Result<(), Failure> {
    let selector = selector(target, username, id)?;
    let client = admin_client(ctx).await?;
    let user = resolve_user(&client.list_users().await?, &selector)?;
    let link = client.reissue_enrollment(&user).await?;
    if ctx.json {
        return print_json(&link);
    }
    let expires = link
        .expires_at
        .format(&Rfc3339)
        .unwrap_or_else(|_| link.expires_at.to_string());
    println!("Enrollment link: {}", escape_control(&link.enrollment_url));
    println!("{LINK_NOTE} It expires at {}.", escape_control(&expires));
    println!("Any earlier link for this user no longer works.");
    Ok(())
}

/// `hatid user reset <username or user ID>`, or with `--username` or `--id`: issues a one-hour
/// account-recovery link for a user who has a passkey or a password and authenticator pair. Opening it
/// replaces the user's passkeys and pair and ends their sessions. Any earlier reset link for the user
/// stops working.
pub async fn reset(
    ctx: &Context,
    target: Option<String>,
    username: Option<String>,
    id: Option<String>,
) -> Result<(), Failure> {
    let selector = selector(target, username, id)?;
    let client = admin_client(ctx).await?;
    let user = resolve_user(&client.list_users().await?, &selector)?;
    let link = client.reset_user(&user).await?;
    if ctx.json {
        return print_json(&link);
    }
    let expires = link
        .expires_at
        .format(&Rfc3339)
        .unwrap_or_else(|_| link.expires_at.to_string());
    println!("Reset link: {}", escape_control(&link.reset_url));
    println!("{RESET_NOTE} It expires at {}.", escape_control(&expires));
    println!("Any earlier reset link for this user no longer works.");
    Ok(())
}

/// The selector the command's arguments name. Exactly one form must be given.
pub(super) fn selector(
    target: Option<String>,
    username: Option<String>,
    id: Option<String>,
) -> Result<Selector, Failure> {
    match (target, username, id) {
        (Some(text), None, None) => Ok(Selector::Either(text)),
        (None, Some(name), None) => Ok(Selector::Username(name)),
        (None, None, Some(text)) => Uuid::parse_str(&text)
            .map(Selector::Id)
            .map_err(|_| Failure::Error(format!("not a user ID: {}", escape_control(&text)))),
        _ => Err(Failure::Error(
            "give exactly one of: a username or user ID, --username <name>, or --id <user ID>"
                .to_owned(),
        )),
    }
}

/// The user a selector names. An ID that no user has is passed through, and the server reports it.
/// A positional argument that is one user's username and another user's ID is refused, because it
/// could name either account.
pub fn resolve_user(users: &[User], selector: &Selector) -> Result<UserId, Failure> {
    match selector {
        Selector::Username(name) => users
            .iter()
            .find(|user| user.username == *name)
            .map(|user| user.id.clone())
            .ok_or_else(|| no_user(name)),
        Selector::Id(id) => Ok(UserId(*id)),
        Selector::Either(text) => {
            let by_name = users.iter().find(|user| user.username == *text);
            let by_id = Uuid::parse_str(text).ok();
            let id_holder = by_id.and_then(|id| users.iter().find(|user| user.id.0 == id));
            match (by_name, id_holder) {
                (Some(name_user), Some(id_user)) if name_user.id != id_user.id => {
                    Err(Failure::Error(format!(
                        "{} is the username of one user and the user ID of another, so it is ambiguous. \
                         Use --username {} for the user with that username, or --id {} for the user with that ID.",
                        escape_control(text),
                        escape_control(text),
                        escape_control(text),
                    )))
                }
                (Some(name_user), _) => Ok(name_user.id.clone()),
                (None, _) => match by_id {
                    Some(id) => Ok(UserId(id)),
                    None => Err(no_user(text)),
                },
            }
        }
    }
}

fn no_user(text: &str) -> Failure {
    Failure::Error(format!(
        "no user named {}. Give a username or a user ID.",
        escape_control(text)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hatid::admin::PasskeyEnrollment;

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

    /// The cells of each row of a rendered table, header first. Border lines hold no letters or digits, so they
    /// are skipped.
    fn table_rows(table: &str) -> Vec<Vec<String>> {
        table
            .lines()
            .filter(|line| line.chars().any(char::is_alphanumeric))
            .map(|line| {
                line.split(['│', '|'])
                    .map(str::trim)
                    .filter(|cell| !cell.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .collect()
    }

    #[test]
    fn the_table_shows_which_users_must_enroll_a_passkey() {
        let mut awaiting = user(ALICE_ID, "alice");
        awaiting.needs_passkey_enrollment = PasskeyEnrollment::Required;
        let table = render_users(&[awaiting, user(BOB_ID, "bob")]);

        let rows = table_rows(&table);
        let column = rows[0]
            .iter()
            .position(|cell| cell == "needs passkey")
            .expect("the table names the column");
        let status = |name: &str| {
            rows.iter()
                .find(|row| row[0] == name)
                .expect("the user's row")[column]
                .clone()
        };
        assert_eq!(status("alice"), "yes", "{table}");
        assert_eq!(status("bob"), "no", "{table}");
    }

    #[test]
    fn show_names_the_passkey_status_and_an_older_reply_reads_as_no() {
        let mut awaiting = user(ALICE_ID, "alice");
        awaiting.needs_passkey_enrollment = PasskeyEnrollment::Required;
        let text = render_user(&awaiting);
        assert!(
            text.lines().any(|line| line == "Needs passkey: yes"),
            "{text}"
        );

        let older = render_user(&user(BOB_ID, "bob"));
        assert!(
            older.lines().any(|line| line == "Needs passkey: no"),
            "an older reply carries no status: {older}"
        );
    }

    const ALICE_ID: &str = "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d";
    const BOB_ID: &str = "1b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9";

    fn user(id: &str, username: &str) -> User {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "username": username,
            "email": null,
            "email_verified": false,
            "display_name": null,
            "is_admin": false,
            "created_at": "2026-12-16T00:00:00Z"
        }))
        .expect("a User body")
    }

    fn uuid(text: &str) -> Uuid {
        Uuid::parse_str(text).expect("a UUID in the test")
    }

    /// Alice is `alice`. Bob's username is Alice's user ID, so the text names two different users.
    fn colliding_users() -> Vec<User> {
        vec![user(ALICE_ID, "alice"), user(BOB_ID, ALICE_ID)]
    }

    #[test]
    fn a_positional_name_resolves_to_the_exact_username() {
        let users = colliding_users();
        let id = resolve_user(&users, &Selector::Either("alice".to_owned())).expect("alice");
        assert_eq!(id, UserId(uuid(ALICE_ID)));
    }

    #[test]
    fn a_positional_id_with_no_matching_username_resolves_to_that_id() {
        let users = colliding_users();
        let id = resolve_user(&users, &Selector::Either(BOB_ID.to_owned())).expect("by id");
        assert_eq!(id, UserId(uuid(BOB_ID)));
    }

    #[test]
    fn a_positional_name_that_is_another_users_id_is_refused() {
        let users = colliding_users();
        let err = resolve_user(&users, &Selector::Either(ALICE_ID.to_owned()))
            .expect_err("the text names two different users");
        let Failure::Error(message) = err else {
            panic!("an ambiguity error, not a sign-in error");
        };
        assert!(message.contains("ambiguous"), "{message}");
        assert!(
            message.contains(&format!("--username {ALICE_ID}")),
            "{message}"
        );
        assert!(message.contains(&format!("--id {ALICE_ID}")), "{message}");
    }

    #[test]
    fn the_username_flag_picks_the_username_holder_in_a_collision() {
        let users = colliding_users();
        let id = resolve_user(&users, &Selector::Username(ALICE_ID.to_owned())).expect("bob");
        assert_eq!(id, UserId(uuid(BOB_ID)));
    }

    #[test]
    fn the_id_flag_picks_the_id_holder_in_a_collision() {
        let users = colliding_users();
        let id = resolve_user(&users, &Selector::Id(uuid(ALICE_ID))).expect("alice");
        assert_eq!(id, UserId(uuid(ALICE_ID)));
    }

    #[test]
    fn an_id_no_user_has_is_passed_to_the_server() {
        let users = colliding_users();
        let unknown = "00000000-0000-4000-8000-000000000001";
        let id = resolve_user(&users, &Selector::Either(unknown.to_owned())).expect("passed on");
        assert_eq!(id, UserId(uuid(unknown)));
    }

    #[test]
    fn an_unknown_username_is_refused_before_any_request() {
        let users = colliding_users();
        let err = resolve_user(&users, &Selector::Username("nobody".to_owned()))
            .expect_err("no such user");
        let Failure::Error(message) = err else {
            panic!("a usage error");
        };
        assert!(message.contains("no user named nobody"), "{message}");
    }

    #[test]
    fn an_update_sends_only_the_fields_its_flags_name() {
        let none = update_request(&Changes::default());
        assert_eq!(
            serde_json::to_value(&none).expect("serialize"),
            serde_json::json!({}),
            "no flag names a field, so the body is empty"
        );

        let cleared = update_request(&Changes {
            clear_email: true,
            clear_name: true,
            unverify_email: true,
            ..Changes::default()
        });
        assert_eq!(cleared.email, Some(None));
        assert_eq!(cleared.display_name, Some(None));
        assert_eq!(cleared.email_verified, Some(false));
        assert_eq!(cleared.username, None);

        let set = update_request(&Changes {
            new_username: Some("bobby".to_owned()),
            email: Some("b@example.test".to_owned()),
            name: Some("Bobby".to_owned()),
            verify_email: true,
            ..Changes::default()
        });
        assert_eq!(set.username.as_deref(), Some("bobby"));
        assert_eq!(set.email, Some(Some("b@example.test".to_owned())));
        assert_eq!(set.display_name, Some(Some("Bobby".to_owned())));
        assert_eq!(set.email_verified, Some(true));
    }

    #[test]
    fn exactly_one_selector_form_is_accepted() {
        assert_eq!(
            selector(Some("alice".to_owned()), None, None).expect("positional"),
            Selector::Either("alice".to_owned())
        );
        assert_eq!(
            selector(None, Some("alice".to_owned()), None).expect("username"),
            Selector::Username("alice".to_owned())
        );
        assert_eq!(
            selector(None, None, Some(ALICE_ID.to_owned())).expect("id"),
            Selector::Id(uuid(ALICE_ID))
        );
        assert!(selector(None, None, None).is_err(), "no selector");
        assert!(
            selector(Some("alice".to_owned()), Some("alice".to_owned()), None).is_err(),
            "two selectors"
        );
        assert!(
            selector(None, None, Some("not-an-id".to_owned())).is_err(),
            "--id must be a UUID"
        );
    }
}
