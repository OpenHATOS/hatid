//! `hatid group ...`: the admin API's group endpoints and membership, as tables, labelled lines or JSON.
//!
//! A group is named by its name, or by its ID when no group has that name. Text that is one group's name
//! and another group's ID is refused, so it never picks the wrong group; `--group-name` and `--group-id`
//! name one kind each. A member is named the way `hatid user show` names a user.

use comfy_table::Table;
use hatid::admin::{CreateGroupRequest, Group, MembershipChange, RenameGroupRequest};
use hatid::{GroupId, UserId};
use serde::Serialize;
use uuid::Uuid;

use super::user::{render_users, resolve_user, selector as user_selector, yes_no};
use super::{admin_client, print_json};
use crate::display::escape_control;
use crate::{Context, Failure};

/// How a command names its group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupSelector {
    /// A positional argument: a group name, or a group ID when no group has that name. Text that is both one
    /// group's name and another group's ID is refused.
    Either(String),
    /// `--group-name`: an exact name only.
    Name(String),
    /// `--group-id`: a group ID only.
    Id(Uuid),
}

/// The selector the arguments name. Exactly one form must be given.
pub fn group_selector(
    target: Option<String>,
    name: Option<String>,
    id: Option<String>,
) -> Result<GroupSelector, Failure> {
    match (target, name, id) {
        (Some(text), None, None) => Ok(GroupSelector::Either(text)),
        (None, Some(name), None) => Ok(GroupSelector::Name(name)),
        (None, None, Some(text)) => Uuid::parse_str(&text)
            .map(GroupSelector::Id)
            .map_err(|_| Failure::Error(format!("not a group ID: {}", escape_control(&text)))),
        _ => Err(Failure::Error(
            "give exactly one of: a group name or ID, --group-name <name>, or --group-id <group ID>"
                .to_owned(),
        )),
    }
}

/// The group a selector names. An ID that no group has is passed through, and the server reports it.
pub fn resolve_group(groups: &[Group], selector: &GroupSelector) -> Result<GroupId, Failure> {
    match selector {
        GroupSelector::Name(name) => groups
            .iter()
            .find(|group| group.name == *name)
            .map(|group| group.id.clone())
            .ok_or_else(|| no_group(name)),
        GroupSelector::Id(id) => Ok(GroupId(*id)),
        GroupSelector::Either(text) => {
            let by_name = groups.iter().find(|group| group.name == *text);
            let by_id = Uuid::parse_str(text).ok();
            let id_holder = by_id.and_then(|id| groups.iter().find(|group| group.id.0 == id));
            match (by_name, id_holder) {
                (Some(name_group), Some(id_group)) if name_group.id != id_group.id => {
                    Err(Failure::Error(format!(
                        "{} is the name of one group and the ID of another, so it is ambiguous. \
                         Use --group-name {} for the group with that name, or --group-id {} for the group with that ID.",
                        escape_control(text),
                        escape_control(text),
                        escape_control(text),
                    )))
                }
                (Some(name_group), _) => Ok(name_group.id.clone()),
                (None, _) => match by_id {
                    Some(id) => Ok(GroupId(id)),
                    None => Err(no_group(text)),
                },
            }
        }
    }
}

fn no_group(text: &str) -> Failure {
    Failure::Error(format!(
        "no group named {}. Give a group name or a group ID.",
        escape_control(text)
    ))
}

/// One group as labelled lines. Every value from the server is escaped.
#[must_use]
pub fn render_group(group: &Group) -> String {
    [
        format!("Name: {}", escape_control(&group.name)),
        format!("ID: {}", escape_control(&group.id.to_string())),
        format!("Built-in: {}", yes_no(group.built_in)),
    ]
    .join("\n")
}

/// The groups as a table. Names come from the server, so they are escaped.
#[must_use]
pub fn render_groups(groups: &[Group]) -> String {
    let mut table = Table::new();
    table.set_header(["name", "built-in", "id"]);
    for group in groups {
        let name = escape_control(&group.name);
        let id = group.id.to_string();
        table.add_row([name.as_str(), yes_no(group.built_in), id.as_str()]);
    }
    table.to_string()
}

/// `hatid group list`.
pub async fn list(ctx: &Context) -> Result<(), Failure> {
    let groups = admin_client(ctx).await?.list_groups().await?;
    if ctx.json {
        return print_json(&groups);
    }
    println!("{}", render_groups(&groups));
    Ok(())
}

/// `hatid group add <name>`.
pub async fn add(ctx: &Context, name: String) -> Result<(), Failure> {
    let created = admin_client(ctx)
        .await?
        .create_group(&CreateGroupRequest { name })
        .await?;
    if ctx.json {
        return print_json(&created);
    }
    println!("Created group {}.", escape_control(&created.name));
    println!("{}", render_group(&created));
    Ok(())
}

/// `hatid group show`: one group, as labelled lines or as the group JSON.
pub async fn show(
    ctx: &Context,
    target: Option<String>,
    name: Option<String>,
    id: Option<String>,
) -> Result<(), Failure> {
    let selector = group_selector(target, name, id)?;
    let client = admin_client(ctx).await?;
    let id = resolve_group(&client.list_groups().await?, &selector)?;
    let group = client.show_group(&id).await?;
    if ctx.json {
        return print_json(&group);
    }
    println!("{}", render_group(&group));
    Ok(())
}

/// `hatid group update --name <new name>`: renames the group. Its ID is kept.
pub async fn update(
    ctx: &Context,
    target: Option<String>,
    name: Option<String>,
    id: Option<String>,
    new_name: String,
) -> Result<(), Failure> {
    let selector = group_selector(target, name, id)?;
    let client = admin_client(ctx).await?;
    let id = resolve_group(&client.list_groups().await?, &selector)?;
    let group = client
        .rename_group(&id, &RenameGroupRequest { name: new_name })
        .await?;
    if ctx.json {
        return print_json(&group);
    }
    println!("Updated group {}.", escape_control(&group.name));
    println!("{}", render_group(&group));
    Ok(())
}

/// The JSON reply to a delete. The server answers 204, so the reply is built from the selected group.
#[derive(Serialize)]
struct Deleted {
    id: String,
    deleted: bool,
}

/// `hatid group delete`: removes the group and its memberships. The users are kept.
pub async fn delete(
    ctx: &Context,
    target: Option<String>,
    name: Option<String>,
    id: Option<String>,
) -> Result<(), Failure> {
    let selector = group_selector(target, name, id)?;
    let client = admin_client(ctx).await?;
    let groups = client.list_groups().await?;
    let id = resolve_group(&groups, &selector)?;
    client.delete_group(&id).await?;
    if ctx.json {
        return print_json(&Deleted {
            id: id.to_string(),
            deleted: true,
        });
    }
    let name = group_name(&groups, &id);
    println!("Deleted group {}.", escape_control(&name));
    Ok(())
}

/// `hatid group members`: the users of a group, as a table or as the user JSON.
pub async fn members(
    ctx: &Context,
    target: Option<String>,
    name: Option<String>,
    id: Option<String>,
) -> Result<(), Failure> {
    let selector = group_selector(target, name, id)?;
    let client = admin_client(ctx).await?;
    let id = resolve_group(&client.list_groups().await?, &selector)?;
    let users = client.list_group_members(&id).await?;
    if ctx.json {
        return print_json(&users);
    }
    println!("{}", render_users(&users));
    Ok(())
}

/// `hatid group add-member`: adds the user to the group. The reply says whether this call changed anything,
/// as the server reports it.
pub async fn add_member(ctx: &Context, group: GroupArgs, user: UserArgs) -> Result<(), Failure> {
    change_membership(ctx, group, user, true).await
}

/// `hatid group remove-member`: removes the user from the group. The reply says whether this call changed
/// anything, as the server reports it.
pub async fn remove_member(ctx: &Context, group: GroupArgs, user: UserArgs) -> Result<(), Failure> {
    change_membership(ctx, group, user, false).await
}

/// The group arguments of a command, as the parser gives them.
pub struct GroupArgs {
    pub target: Option<String>,
    pub name: Option<String>,
    pub id: Option<String>,
}

/// The user arguments of a membership command, as the parser gives them.
pub struct UserArgs {
    pub target: Option<String>,
    pub username: Option<String>,
    pub id: Option<String>,
}

async fn change_membership(
    ctx: &Context,
    group: GroupArgs,
    user: UserArgs,
    add: bool,
) -> Result<(), Failure> {
    let group_selector = group_selector(group.target, group.name, group.id)?;
    let user_selector = user_selector(user.target, user.username, user.id)?;
    let client = admin_client(ctx).await?;
    let groups = client.list_groups().await?;
    let group_id = resolve_group(&groups, &group_selector)?;
    let users = client.list_users().await?;
    let user_id = resolve_user(&users, &user_selector)?;
    let change = if add {
        client.add_group_member(&group_id, &user_id).await?
    } else {
        client.remove_group_member(&group_id, &user_id).await?
    };
    if ctx.json {
        return print_json(&change);
    }
    print_membership(
        add,
        &change,
        &group_name(&groups, &group_id),
        &user_label(&users, &user_id),
    );
    Ok(())
}

/// The reply to a membership change. The status comes from the server's `changed` and `member` fields, never
/// from an earlier listing.
fn print_membership(add: bool, change: &MembershipChange, group: &str, user: &str) {
    let group = escape_control(group);
    let user = escape_control(user);
    let message = match (add, change.changed) {
        (true, true) => format!("Added {user} to {group}."),
        (true, false) => format!("{user} is already a member of {group}. Nothing changed."),
        (false, true) => format!("Removed {user} from {group}."),
        (false, false) => format!("{user} is not a member of {group}. Nothing changed."),
    };
    println!("{message}");
    println!("Member: {}", yes_no(change.member));
}

/// The name a listing gives a group, or its ID when the listing does not have it.
fn group_name(groups: &[Group], id: &GroupId) -> String {
    groups
        .iter()
        .find(|group| group.id == *id)
        .map_or_else(|| id.to_string(), |group| group.name.clone())
}

/// The username a listing gives a user, or the ID when the listing does not have it.
fn user_label(users: &[hatid::admin::User], id: &UserId) -> String {
    users
        .iter()
        .find(|user| user.id == *id)
        .map_or_else(|| id.to_string(), |user| user.username.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENGINEERING_ID: &str = "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d";
    const HOLDER_ID: &str = "1b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9";

    fn group(id: &str, name: &str) -> Group {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "name": name,
            "built_in": false
        }))
        .expect("a Group body")
    }

    /// `Engineering` is named by its ID, which is the name of a second group.
    fn colliding_groups() -> Vec<Group> {
        vec![
            group(ENGINEERING_ID, "Engineering"),
            group(HOLDER_ID, ENGINEERING_ID),
        ]
    }

    #[test]
    fn a_positional_name_resolves_to_the_exact_name() {
        let groups = colliding_groups();
        let id = resolve_group(&groups, &GroupSelector::Either("Engineering".to_owned()))
            .expect("the group");
        assert_eq!(id.to_string(), ENGINEERING_ID);
    }

    #[test]
    fn a_positional_text_that_is_another_groups_name_is_refused() {
        let groups = colliding_groups();
        let err = resolve_group(&groups, &GroupSelector::Either(ENGINEERING_ID.to_owned()))
            .expect_err("the text names two different groups");
        let Failure::Error(message) = err else {
            panic!("an ambiguity error, not a sign-in error");
        };
        assert!(message.contains("ambiguous"), "{message}");
        assert!(
            message.contains(&format!("--group-name {ENGINEERING_ID}")),
            "{message}"
        );
        assert!(
            message.contains(&format!("--group-id {ENGINEERING_ID}")),
            "{message}"
        );
    }

    #[test]
    fn each_explicit_flag_picks_its_own_group_in_a_collision() {
        let groups = colliding_groups();
        let by_name = resolve_group(&groups, &GroupSelector::Name(ENGINEERING_ID.to_owned()))
            .expect("the group with that name");
        assert_eq!(by_name.to_string(), HOLDER_ID);
        let by_id = resolve_group(
            &groups,
            &GroupSelector::Id(Uuid::parse_str(ENGINEERING_ID).expect("a UUID")),
        )
        .expect("the group with that ID");
        assert_eq!(by_id.to_string(), ENGINEERING_ID);
    }

    #[test]
    fn an_unknown_name_is_refused_before_any_request() {
        let groups = colliding_groups();
        let err = resolve_group(&groups, &GroupSelector::Name("Nobody".to_owned()))
            .expect_err("no such group");
        let Failure::Error(message) = err else {
            panic!("a usage error");
        };
        assert!(message.contains("no group named Nobody"), "{message}");
    }

    #[test]
    fn exactly_one_group_selector_form_is_accepted() {
        assert_eq!(
            group_selector(Some("Engineering".to_owned()), None, None).expect("positional"),
            GroupSelector::Either("Engineering".to_owned())
        );
        assert_eq!(
            group_selector(None, Some("Engineering".to_owned()), None).expect("name"),
            GroupSelector::Name("Engineering".to_owned())
        );
        assert!(group_selector(None, None, None).is_err(), "no selector");
        assert!(
            group_selector(Some("a".to_owned()), Some("a".to_owned()), None).is_err(),
            "two selectors"
        );
        assert!(group_selector(None, None, Some("not-an-id".to_owned())).is_err());
    }

    #[test]
    fn a_group_name_is_escaped_in_the_table_and_the_lines() {
        let escaped = group(ENGINEERING_ID, "Ops\u{1b}[2J");
        let table = render_groups(std::slice::from_ref(&escaped));
        assert!(table.contains("Ops\\u{1b}[2J"), "{table}");
        assert!(!table.contains('\u{1b}'), "{table:?}");
        let lines = render_group(&escaped);
        assert!(lines.starts_with("Name: Ops\\u{1b}[2J\n"), "{lines}");
    }
}
