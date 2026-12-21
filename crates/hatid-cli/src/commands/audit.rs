//! `hatid audit`: the tenant's audit log, oldest first, as the admin API pages it. Usage is checked before
//! the sign-in is read, and a usage error names the flag without echoing the value it refused.

use comfy_table::Table;
use hatid::UserId;
use hatid::admin::{AuditPage, AuditQuery};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};
use uuid::Uuid;

use super::{admin_client, print_json};
use crate::display::escape_control;
use crate::{Context, Failure};

/// The flags of `hatid audit`. They are kept as text until they are checked, so a refused value is never
/// printed.
#[derive(clap::Args)]
pub struct Args {
    /// Events at or after this time, in RFC 3339, such as `2026-12-01T00:00:00Z`
    #[arg(long, value_name = "TIME", allow_hyphen_values = true)]
    pub from: Option<String>,
    /// Events before this time, in RFC 3339
    #[arg(long, value_name = "TIME", allow_hyphen_values = true)]
    pub to: Option<String>,
    /// Only events with this exact action name, such as `user.signin`
    #[arg(long, value_name = "ACTION", allow_hyphen_values = true)]
    pub action: Option<String>,
    /// Only events of this user, by user ID. A username is not accepted.
    #[arg(long = "actor-id", value_name = "USER_ID", allow_hyphen_values = true)]
    pub actor_id: Option<String>,
    /// Events per page, from 1 to 200. The default is 50.
    #[arg(long, value_name = "N", allow_hyphen_values = true)]
    pub limit: Option<String>,
    /// The next cursor of an earlier page, to read the page after it, with the same filters
    #[arg(long, value_name = "CURSOR", allow_hyphen_values = true)]
    pub cursor: Option<String>,
}

/// The longest action name the server reads, in bytes.
const ACTION_MAX_BYTES: usize = 64;

/// The longest cursor the server reads, in characters. Its own bound, so a longer one is refused here.
const CURSOR_MAX_CHARS: usize = 64;

/// The fixed message for a time whose UTC form falls outside years 0000 to 9999, as the server reads them.
const YEAR_MESSAGE: &str = "times must fall in UTC years 0000 to 9999";

/// Checks the flags and builds the query they name. Each refusal is a [`Failure::Usage`] with a fixed
/// message, so the value that was refused is never printed.
///
/// # Errors
/// Returns [`Failure::Usage`] for a time that is not RFC 3339 or not whole microseconds, a `--from`
/// after `--to`, an empty or over-long action, an actor that is not a user ID, a limit outside 1 to 200,
/// or an empty cursor.
pub fn parse_query(args: Args) -> Result<AuditQuery, Failure> {
    let from = args
        .from
        .as_deref()
        .map(|text| {
            parse_time(
                text,
                "--from must be an RFC 3339 time, such as 2026-12-01T00:00:00Z",
            )
        })
        .transpose()?;
    let to = args
        .to
        .as_deref()
        .map(|text| {
            parse_time(
                text,
                "--to must be an RFC 3339 time, such as 2026-12-31T23:59:59Z",
            )
        })
        .transpose()?;
    if from.zip(to).is_some_and(|(from, to)| from > to) {
        return Err(Failure::Usage("--from must not be after --to"));
    }
    if args
        .action
        .as_ref()
        .is_some_and(|action| action.is_empty() || action.len() > ACTION_MAX_BYTES)
    {
        return Err(Failure::Usage("--action must be from 1 to 64 bytes"));
    }
    let actor_id = args
        .actor_id
        .as_deref()
        .map(|text| {
            Uuid::parse_str(text).map(UserId).map_err(|_| {
                Failure::Usage("--actor-id must be a user ID; usernames are not accepted")
            })
        })
        .transpose()?;
    let limit = args.limit.as_deref().map(parse_limit).transpose()?;
    if args
        .cursor
        .as_ref()
        .is_some_and(|cursor| cursor.is_empty() || cursor.chars().count() > CURSOR_MAX_CHARS)
    {
        return Err(Failure::Usage(
            "--cursor must be the next cursor of an earlier page",
        ));
    }
    Ok(AuditQuery {
        from,
        to,
        action: args.action,
        actor_id,
        limit,
        cursor: args.cursor,
    })
}

/// A page size: digits only, from 1 to 200, as the server reads it.
fn parse_limit(text: &str) -> Result<u16, Failure> {
    let usage = Failure::Usage("--limit must be a whole number from 1 to 200");
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(usage);
    }
    text.parse::<u16>()
        .ok()
        .filter(|n| (1..=200).contains(n))
        .ok_or(usage)
}

/// A filter time in RFC 3339, with whole microseconds only, whose UTC form lies in years 0000 to 9999.
/// The UTC conversion is checked, so an extreme offset is refused instead of panicking.
fn parse_time(text: &str, usage: &'static str) -> Result<OffsetDateTime, Failure> {
    if !hatid::admin::fraction_is_whole_microseconds(text) {
        return Err(Failure::Usage("times must have whole microseconds"));
    }
    let time = OffsetDateTime::parse(text, &Rfc3339).map_err(|_| Failure::Usage(usage))?;
    if time.nanosecond() % 1000 != 0 {
        return Err(Failure::Usage("times must have whole microseconds"));
    }
    let utc = time
        .checked_to_offset(UtcOffset::UTC)
        .ok_or(Failure::Usage(YEAR_MESSAGE))?;
    if !(0..=9999).contains(&utc.year()) {
        return Err(Failure::Usage(YEAR_MESSAGE));
    }
    Ok(time)
}

/// The page as a table: the time, action, acting user and detail of each event, oldest first. An event
/// with no user shows `-`. The next cursor follows when more events match. Every field is escaped, so a
/// control character in it cannot change the layout, and the detail is shown as its compact JSON.
#[must_use]
pub fn render_page(page: &AuditPage) -> String {
    if page.events.is_empty() {
        return "No audit events.".to_owned();
    }
    let mut table = Table::new();
    table.set_header(["at", "action", "actor", "detail"]);
    for event in &page.events {
        let at = event
            .at
            .format(&Rfc3339)
            .unwrap_or_else(|_| event.at.to_string());
        let action = escape_control(&event.action);
        let actor = event
            .actor_id
            .as_ref()
            .map_or_else(|| "-".to_owned(), |id| id.0.to_string());
        let detail = escape_control(&event.detail.to_string());
        table.add_row([
            at.as_str(),
            action.as_str(),
            actor.as_str(),
            detail.as_str(),
        ]);
    }
    let mut out = table.to_string();
    if let Some(cursor) = &page.next_cursor {
        out.push_str("\nNext cursor: ");
        out.push_str(&escape_control(cursor));
    }
    out
}

/// `hatid audit`: one page of the audit log, as a table or as the admin API's JSON page.
///
/// # Errors
/// Returns [`Failure::Usage`] for a refused flag (before any sign-in is read), [`Failure::NotSignedIn`]
/// without a sign-in, and [`Failure::Error`] for a refused query or any other API failure.
pub async fn list(ctx: &Context, args: Args) -> Result<(), Failure> {
    let query = parse_query(args)?;
    let client = admin_client(ctx).await?;
    let page = client.list_audit(&query).await?;
    if ctx.json {
        return print_json(&page);
    }
    println!("{}", render_page(&page));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hatid::admin::AuditEvent;
    use serde_json::json;

    #[test]
    fn every_human_field_is_escaped_and_the_layout_survives() {
        let page = AuditPage {
            events: vec![AuditEvent {
                id: Uuid::from_u128(1),
                at: OffsetDateTime::UNIX_EPOCH,
                actor_id: None,
                action: "user.signin\u{1b}[2J".to_owned(),
                detail: json!({"reason": "a\nb\u{9b}c"}),
            }],
            next_cursor: Some("cursor\u{7}".to_owned()),
        };
        let shown = render_page(&page);
        assert!(shown.contains("\\u{1b}[2J"), "the action is escaped");
        assert!(shown.contains("\\u{9b}"), "the detail is escaped");
        assert!(shown.contains("Next cursor: cursor\\u{7}"));
        assert!(
            !shown.chars().any(|c| c.is_control() && c != '\n'),
            "no control character reaches the terminal"
        );
    }

    fn args() -> Args {
        Args {
            from: None,
            to: None,
            action: None,
            actor_id: None,
            limit: None,
            cursor: None,
        }
    }

    fn usage_message(result: &Result<AuditQuery, Failure>) -> &'static str {
        match result {
            Err(Failure::Usage(message)) => message,
            _ => panic!("a usage refusal is expected"),
        }
    }

    #[test]
    fn times_are_refused_outside_utc_years_0000_to_9999_without_a_panic() {
        let below = Args {
            from: Some("0000-01-01T00:00:00+01:00".to_owned()),
            ..args()
        };
        assert_eq!(usage_message(&parse_query(below)), YEAR_MESSAGE);
        let above = Args {
            to: Some("9999-12-31T23:59:59-01:00".to_owned()),
            ..args()
        };
        assert_eq!(usage_message(&parse_query(above)), YEAR_MESSAGE);
        let edges = Args {
            from: Some("0000-01-01T00:00:00Z".to_owned()),
            to: Some("9999-12-31T23:59:59.999999Z".to_owned()),
            ..args()
        };
        assert!(parse_query(edges).is_ok(), "the year extremes are accepted");
    }

    #[test]
    fn the_limit_is_digits_only_from_1_to_200() {
        for text in ["+5", "1e2", "-1", "", " 5", "0x10", "201", "0"] {
            let refused = Args {
                limit: Some(text.to_owned()),
                ..args()
            };
            assert_eq!(
                usage_message(&parse_query(refused)),
                "--limit must be a whole number from 1 to 200"
            );
        }
        let accepted = Args {
            limit: Some("200".to_owned()),
            ..args()
        };
        assert_eq!(parse_query(accepted).expect("a query").limit, Some(200));
    }

    #[test]
    fn the_cursor_is_checked_for_length_locally() {
        let empty = Args {
            cursor: Some(String::new()),
            ..args()
        };
        assert!(matches!(parse_query(empty), Err(Failure::Usage(_))));
        let long = Args {
            cursor: Some("c".repeat(CURSOR_MAX_CHARS + 1)),
            ..args()
        };
        assert!(matches!(parse_query(long), Err(Failure::Usage(_))));
        let longest = Args {
            cursor: Some("c".repeat(CURSOR_MAX_CHARS)),
            ..args()
        };
        assert!(parse_query(longest).is_ok());
    }

    #[test]
    fn trailing_zeros_past_the_sixth_digit_are_accepted_and_hyphen_values_reach_the_checks() {
        let zeros = Args {
            from: Some("2026-01-01T00:00:00.1234560000Z".to_owned()),
            ..args()
        };
        assert!(
            parse_query(zeros).is_ok(),
            "zeros name the same microsecond"
        );
        let cursor = Args {
            cursor: Some("-abc".to_owned()),
            ..args()
        };
        assert!(
            parse_query(cursor).is_ok(),
            "a hyphen-prefixed cursor is a value"
        );
        let negative = Args {
            limit: Some("-1".to_owned()),
            ..args()
        };
        assert_eq!(
            usage_message(&parse_query(negative)),
            "--limit must be a whole number from 1 to 200"
        );
    }

    #[test]
    fn an_empty_page_says_so() {
        let page = AuditPage {
            events: Vec::new(),
            next_cursor: None,
        };
        assert_eq!(render_page(&page), "No audit events.");
    }
}
