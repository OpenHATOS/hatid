//! `hatid session ...`: a user's browser sessions, as the admin API lists and ends them. A session is named by
//! its public ID, and the output carries no cookie value and no hash.

use comfy_table::Table;
use hatid::SessionId;
use hatid::admin::{
    AdminSession, RevokeAllSessionsResponse, RevokeSessionResponse, SessionRevokeOutcome,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use super::user::{self, Selector};
use super::{admin_client, print_json};
use crate::display::escape_control;
use crate::{Context, Failure};

/// The status of a listed session. The admin API lists an expired session only while it still holds a live
/// code or refresh token, so an inactive one is labelled with that.
#[must_use]
pub fn status(active: bool) -> &'static str {
    if active {
        "active"
    } else {
        "expired (linked grant remains live)"
    }
}

fn rfc3339(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).unwrap_or_else(|_| time.to_string())
}

/// The sessions as a table: the public ID, when each began and ends, and its status.
#[must_use]
pub fn render_sessions(sessions: &[AdminSession]) -> String {
    if sessions.is_empty() {
        return "No sessions.".to_owned();
    }
    let mut table = Table::new();
    table.set_header(["session ID", "created", "expires", "status"]);
    for session in sessions {
        let id = session.id.0.to_string();
        let created = rfc3339(session.created_at);
        let expires = rfc3339(session.expires_at);
        table.add_row([
            id.as_str(),
            created.as_str(),
            expires.as_str(),
            status(session.active),
        ]);
    }
    table.to_string()
}

/// `hatid session list`: the user's sessions that are not ended, as a table or as the admin API's JSON.
pub async fn list(
    ctx: &Context,
    target: Option<String>,
    username: Option<String>,
    id: Option<String>,
) -> Result<(), Failure> {
    let selector = user::selector(target, username, id)?;
    let client = admin_client(ctx).await?;
    let user_id = user::resolve_user(&client.list_users().await?, &selector)?;
    let sessions = client.list_user_sessions(&user_id).await?;
    if ctx.json {
        return print_json(&sessions);
    }
    println!("{}", render_sessions(&sessions));
    Ok(())
}

/// `hatid session revoke`: ends one session. The user is named as `list` names them, with the session ID after
/// them. With `--username` or `--id`, the session ID is the only argument.
pub async fn revoke(
    ctx: &Context,
    target: Option<String>,
    session: Option<String>,
    username: Option<String>,
    id: Option<String>,
) -> Result<(), Failure> {
    let flagged = username.is_some() || id.is_some();
    let (target, session) = revoke_arguments(target, session, flagged)?;
    let session = session_id(&session)?;
    let selector = user::selector(target, username, id)?;
    let client = admin_client(ctx).await?;
    let users = client.list_users().await?;
    let user_id = user::resolve_user(&users, &selector)?;
    let outcome = client.revoke_user_session(&user_id, &session).await?;
    if ctx.json {
        return print_json(&outcome);
    }
    println!("{}", revoke_text(&outcome));
    Ok(())
}

/// `hatid session revoke-all`: ends every session of the user, spends the unused codes and revokes the refresh
/// tokens. Every access token the user holds is refused from then on.
pub async fn revoke_all(
    ctx: &Context,
    target: Option<String>,
    username: Option<String>,
    id: Option<String>,
) -> Result<(), Failure> {
    let selector: Selector = user::selector(target, username, id)?;
    let client = admin_client(ctx).await?;
    let users = client.list_users().await?;
    let user_id = user::resolve_user(&users, &selector)?;
    let outcome = client.revoke_all_user_sessions(&user_id).await?;
    if ctx.json {
        return print_json(&outcome);
    }
    println!("{}", revoke_all_text(&outcome));
    Ok(())
}

/// The user and the session a `revoke` names. Without `--username` or `--id`, the user is the first argument
/// and the session the second. With one of them, the only argument is the session.
fn revoke_arguments(
    target: Option<String>,
    session: Option<String>,
    flagged: bool,
) -> Result<(Option<String>, String), Failure> {
    match (flagged, target, session) {
        (true, Some(text), None) => Ok((None, text)),
        (true, None, None) => Err(Failure::Error(
            "give the session ID to end, for example: hatid session revoke --username carol <session ID>"
                .to_owned(),
        )),
        (true, _, Some(_)) => Err(Failure::Error(
            "with --username or --id, give only the session ID as an argument".to_owned(),
        )),
        (false, Some(user), Some(session)) => Ok((Some(user), session)),
        (false, _, _) => Err(Failure::Error(
            "give the user and the session ID, for example: hatid session revoke carol <session ID>. Or name the user with --username or --id and give only the session ID."
                .to_owned(),
        )),
    }
}

fn session_id(text: &str) -> Result<SessionId, Failure> {
    Uuid::parse_str(text)
        .map(SessionId)
        .map_err(|_| Failure::Error(format!("not a session ID: {}", escape_control(text))))
}

/// The human line names the session by its public ID and never the user, by username or by user ID.
fn revoke_text(outcome: &RevokeSessionResponse) -> String {
    let id = outcome.id.0;
    match outcome.outcome {
        SessionRevokeOutcome::Revoked => format!(
            "Revoked session {id}. Ended {} unused code(s) and revoked {} refresh token(s).",
            outcome.auth_codes, outcome.refresh_tokens
        ),
        SessionRevokeOutcome::AlreadyEnded => {
            format!("Session {id} had already ended. Nothing changed.")
        }
    }
}

/// The human line for revoke-all carries the counts and the offline caveat, and never the user.
fn revoke_all_text(outcome: &RevokeAllSessionsResponse) -> String {
    let mut text = format!(
        "Ended {} session(s). Spent {} unused code(s) and revoked {} refresh token(s).",
        outcome.sessions, outcome.auth_codes, outcome.refresh_tokens
    );
    if outcome.access_generation_bumped {
        text.push_str(
            " Access tokens issued before this revoke-all are refused by hatid's admin API and userinfo. Offline-verified access tokens stay valid until they expire, and a fresh sign-in works.",
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_names_only_what_the_listing_proves() {
        assert_eq!(status(true), "active");
        assert_eq!(status(false), "expired (linked grant remains live)");
    }

    #[test]
    fn the_positional_form_takes_the_user_then_the_session() {
        let (target, session) =
            revoke_arguments(Some("carol".to_owned()), Some("s".to_owned()), false)
                .expect("two arguments");
        assert_eq!(target.as_deref(), Some("carol"));
        assert_eq!(session, "s");
    }

    #[test]
    fn a_flag_names_the_user_and_the_one_argument_is_the_session() {
        let (target, session) =
            revoke_arguments(Some("s".to_owned()), None, true).expect("the session alone");
        assert_eq!(target, None);
        assert_eq!(session, "s");
        assert!(revoke_arguments(Some("carol".to_owned()), Some("s".to_owned()), true).is_err());
        assert!(revoke_arguments(None, None, true).is_err());
    }

    #[test]
    fn a_positional_form_without_a_session_is_refused() {
        assert!(revoke_arguments(Some("carol".to_owned()), None, false).is_err());
        assert!(revoke_arguments(None, None, false).is_err());
    }

    #[test]
    fn the_human_lines_name_the_session_and_never_the_user() {
        let id = SessionId(Uuid::from_u128(2));
        let revoked = revoke_text(&RevokeSessionResponse {
            id: id.clone(),
            outcome: SessionRevokeOutcome::Revoked,
            auth_codes: 3,
            refresh_tokens: 4,
        });
        assert_eq!(
            revoked,
            format!(
                "Revoked session {}. Ended 3 unused code(s) and revoked 4 refresh token(s).",
                id.0
            )
        );
        let ended = revoke_text(&RevokeSessionResponse {
            id: id.clone(),
            outcome: SessionRevokeOutcome::AlreadyEnded,
            auth_codes: 0,
            refresh_tokens: 0,
        });
        assert_eq!(
            ended,
            format!("Session {} had already ended. Nothing changed.", id.0)
        );
        let all = revoke_all_text(&RevokeAllSessionsResponse {
            sessions: 2,
            auth_codes: 5,
            refresh_tokens: 6,
            access_generation_bumped: true,
        });
        assert!(
            all.starts_with(
                "Ended 2 session(s). Spent 5 unused code(s) and revoked 6 refresh token(s)."
            ),
            "{all}"
        );
        assert!(
            all.contains("Offline-verified access tokens stay valid until they expire"),
            "{all}"
        );
        for text in [&revoked, &ended, &all] {
            let names_user = text
                .split(|c: char| !c.is_alphanumeric())
                .any(|word| word == "user");
            assert!(!names_user, "{text}");
        }
    }

    #[test]
    fn a_session_id_must_be_a_uuid_and_hostile_text_is_escaped() {
        assert!(session_id("00000000-0000-4000-8000-000000000002").is_ok());
        let Err(Failure::Error(message)) = session_id("bad\u{1b}[2J") else {
            panic!("a usage error");
        };
        assert!(message.contains("bad\\u{1b}[2J"), "{message}");
        assert!(!message.contains('\u{1b}'), "{message:?}");
    }
}
