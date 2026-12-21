//! `GET /api/v1/audit`: one bounded, chronological page of the caller's tenant's audit events.
//!
//! The route takes an [`AdminPrincipal`], so it has the same authorization as every admin route. The tenant
//! is the one the server is configured for, never a parameter. Each query value is checked before it reaches
//! the store. A refusal is a generic 400 with a fixed message that names the parameter, never its value.
//!
//! The cursor is an opaque, bounded token: the version byte, the event's time in microseconds, and its ID,
//! encoded as unpadded base64url. It is decoded only by this module, and the decoded position is checked
//! again by the store's validated [`AuditCursor`]. It is not signed. A forged cursor names a position in this
//! tenant's own events and reads nothing else.

use axum::extract::{Query, State, rejection::QueryRejection};
use axum::http::StatusCode;
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::UserId;
use hatid::admin::{AuditEvent, AuditPage, fraction_is_whole_microseconds};
use serde::Deserialize;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::auth::AdminPrincipal;
use super::{Failure, no_store_json};
use crate::AppState;
use crate::store::{
    AUDIT_ACTION_MAX_BYTES, AuditCursor, AuditFilter, AuditLimit, AuditQuery, AuditQueryError,
    AuditRow,
};

/// The cursor format version. A cursor with any other version is refused.
const CURSOR_VERSION: u8 = 1;
/// The decoded cursor: one version byte, the time in microseconds since the Unix epoch, and the event ID.
const CURSOR_BYTES: usize = 1 + 8 + 16;
/// The longest cursor text accepted, checked before any decoding.
const CURSOR_MAX_CHARS: usize = 64;
/// The longest time text accepted, checked before parsing.
const TIME_MAX_BYTES: usize = 64;
/// The longest limit text accepted, in digits.
const LIMIT_MAX_DIGITS: usize = 10;
/// The length of a hyphenated UUID, the only form an actor filter accepts.
const ACTOR_MAX_CHARS: usize = 36;

const QUERY_SHAPE: &str = "the query has an unknown or repeated parameter";
const FROM_MESSAGE: &str =
    "from must be an RFC3339 time with whole microseconds, in UTC years 0000 to 9999";
const TO_MESSAGE: &str =
    "to must be an RFC3339 time with whole microseconds, in UTC years 0000 to 9999";
const ACTION_MESSAGE: &str = "action must be from 1 to 64 bytes";
const ACTOR_MESSAGE: &str = "actor_id must be a user UUID";
const LIMIT_MESSAGE: &str = "limit must be a whole number from 1 to 200";
const CURSOR_MESSAGE: &str = "cursor is not a position this API issued";
const ORDER_MESSAGE: &str = "from must not be after to";
const PRECISION_MESSAGE: &str = "times must have whole microseconds";
const YEAR_MESSAGE: &str = "times must fall in UTC years 0000 to 9999";

/// The raw query, as sent. Unknown and repeated parameters are refused by the extractor, so a typo cannot
/// silently widen a read. No `Debug`: the values are not printed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawQuery {
    from: Option<String>,
    to: Option<String>,
    action: Option<String>,
    actor_id: Option<String>,
    limit: Option<String>,
    cursor: Option<String>,
}

impl RawQuery {
    /// Checks every parameter and builds the store's validated read.
    fn validate(self) -> Result<AuditQuery, Failure> {
        let filter = AuditFilter {
            from: time_param(self.from.as_deref(), FROM_MESSAGE)?,
            to: time_param(self.to.as_deref(), TO_MESSAGE)?,
            action: action_param(self.action)?,
            actor: actor_param(self.actor_id.as_deref())?,
        };
        let limit = limit_param(self.limit.as_deref())?;
        let after = self.cursor.as_deref().map(decode_cursor).transpose()?;
        AuditQuery::new(filter, after, limit).map_err(query_failure)
    }
}

/// `GET /api/v1/audit`: a page of the tenant's events, oldest first. `next_cursor` is present only when more
/// events match.
///
/// # Errors
///
/// Returns 401 or 403 for a refused administrator, 400 for an invalid query, and 500 on a storage failure.
/// Every response is `Cache-Control: no-store`, through the route's layer.
pub(crate) async fn list(
    _admin: AdminPrincipal,
    State(state): State<AppState>,
    query: Result<Query<RawQuery>, QueryRejection>,
) -> Result<Response, Failure> {
    let Query(raw) = query.map_err(|_| Failure::invalid_request(QUERY_SHAPE))?;
    let query = raw.validate()?;
    let page = state
        .store
        .list_audit_page(&state.tenant.id, &query)
        .await
        .map_err(Failure::internal)?;
    let next_cursor = page.next.as_ref().map(encode_cursor);
    let events = page.events.into_iter().map(to_api).collect();
    Ok(no_store_json(
        StatusCode::OK,
        AuditPage {
            events,
            next_cursor,
        },
    ))
}

/// Reads an optional RFC3339 time. Any offset is accepted, and the store converts it to UTC.
fn time_param(
    value: Option<&str>,
    message: &'static str,
) -> Result<Option<OffsetDateTime>, Failure> {
    let Some(text) = value else {
        return Ok(None);
    };
    if text.len() > TIME_MAX_BYTES || !fraction_is_whole_microseconds(text) {
        return Err(Failure::invalid_request(message));
    }
    OffsetDateTime::parse(text, &Rfc3339)
        .map(Some)
        .map_err(|_| Failure::invalid_request(message))
}

/// Reads an optional exact action name, from 1 to 64 bytes.
fn action_param(value: Option<String>) -> Result<Option<String>, Failure> {
    match value {
        None => Ok(None),
        Some(action) if (1..=AUDIT_ACTION_MAX_BYTES).contains(&action.len()) => Ok(Some(action)),
        Some(_) => Err(Failure::invalid_request(ACTION_MESSAGE)),
    }
}

/// Reads an optional actor filter: a hyphenated user UUID. A name is never accepted here.
fn actor_param(value: Option<&str>) -> Result<Option<UserId>, Failure> {
    let Some(text) = value else {
        return Ok(None);
    };
    if text.len() != ACTOR_MAX_CHARS {
        return Err(Failure::invalid_request(ACTOR_MESSAGE));
    }
    Uuid::parse_str(text)
        .map(|id| Some(UserId(id)))
        .map_err(|_| Failure::invalid_request(ACTOR_MESSAGE))
}

/// Reads an optional page size from 1 to 200, made of digits only. The default is 50.
fn limit_param(value: Option<&str>) -> Result<AuditLimit, Failure> {
    let Some(text) = value else {
        return Ok(AuditLimit::default());
    };
    let digits = !text.is_empty()
        && text.len() <= LIMIT_MAX_DIGITS
        && text.bytes().all(|byte| byte.is_ascii_digit());
    digits
        .then(|| text.parse::<u32>().ok())
        .flatten()
        .and_then(|rows| AuditLimit::new(rows).ok())
        .ok_or_else(|| Failure::invalid_request(LIMIT_MESSAGE))
}

/// Encodes a page position as an opaque, unpadded base64url token: version, microseconds, and event ID.
fn encode_cursor(cursor: &AuditCursor) -> String {
    // Every stored time is in years 0000 to 9999, so its microseconds fit an i64.
    let micros = i64::try_from(cursor.at().unix_timestamp_nanos() / 1_000)
        .expect("a checked audit time fits in microseconds");
    let mut bytes = [0u8; CURSOR_BYTES];
    bytes[0] = CURSOR_VERSION;
    bytes[1..9].copy_from_slice(&micros.to_be_bytes());
    bytes[9..].copy_from_slice(cursor.id().as_bytes());
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes a cursor. Text that is too long, is not canonical base64url, has another version or length, or
/// names a time outside years 0000 to 9999 is refused with the same fixed message.
fn decode_cursor(text: &str) -> Result<AuditCursor, Failure> {
    let refused = || Failure::invalid_request(CURSOR_MESSAGE);
    if text.is_empty() || text.len() > CURSOR_MAX_CHARS {
        return Err(refused());
    }
    let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| refused())?;
    // Re-encoding must reproduce the input, so only one text form is accepted for each position.
    if bytes.len() != CURSOR_BYTES
        || bytes[0] != CURSOR_VERSION
        || URL_SAFE_NO_PAD.encode(&bytes) != text
    {
        return Err(refused());
    }
    let micros = i64::from_be_bytes(bytes[1..9].try_into().map_err(|_| refused())?);
    let at = OffsetDateTime::UNIX_EPOCH
        .checked_add(Duration::microseconds(micros))
        .ok_or_else(refused)?;
    let id = Uuid::from_slice(&bytes[9..]).map_err(|_| refused())?;
    AuditCursor::new(at, id).map_err(|_| refused())
}

/// Maps a refused store query to its fixed message.
fn query_failure(error: AuditQueryError) -> Failure {
    let message = match error {
        AuditQueryError::Limit => LIMIT_MESSAGE,
        AuditQueryError::Precision => PRECISION_MESSAGE,
        AuditQueryError::Range => ORDER_MESSAGE,
        AuditQueryError::Action => ACTION_MESSAGE,
        AuditQueryError::Year => YEAR_MESSAGE,
    };
    Failure::invalid_request(message)
}

/// The shared event shape. The store row's tenant is not copied, so it cannot reach the response.
fn to_api(row: AuditRow) -> AuditEvent {
    AuditEvent {
        id: row.id,
        at: row.at,
        actor_id: row.actor,
        action: row.action,
        detail: row.detail,
    }
}
