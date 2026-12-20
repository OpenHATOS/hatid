//! `GET /api/v1/users` and `POST /api/v1/users`: listing and creating accounts. Every route here
//! takes an [`AdminPrincipal`], so only administrators reach them.

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use hatid::admin::{CreateUserRequest, CreateUserResponse, EnrollmentLink, ResetLink, User};
use hatid::{ADMINS_GROUP, UserId};
use serde_json::json;
use uuid::Uuid;

use super::auth::AdminPrincipal;
use super::{Failure, no_store_json};
use crate::AppState;
use crate::enrollment;
use crate::store::{
    AuditEvent, EnrollmentIssue, NewUser, ResetIssue, StoreError, USERNAME_TAKEN, UserRow,
};

/// Shown when a reissue names no user of the tenant.
const NO_SUCH_USER: &str = "no user of this tenant has that ID";

/// Shown when a reissue names a user who already has a passkey.
const ALREADY_ENROLLED: &str = "this user already has a passkey, so no enrollment link is needed";

/// Shown when a reset names a user who has no passkey yet, who needs an enrollment link instead.
const NOT_ENROLLED: &str =
    "this user has no passkey yet, so an enrollment link is needed instead of a reset link";

/// The longest username the server accepts.
const USERNAME_MAX_LEN: usize = 64;

/// Shown when a link is requested for a disabled user.
const DISABLED: &str = "this user is disabled, so no link is issued until the account is enabled";

/// Shown when a supplied email is blank or only whitespace.
const EMAIL_BLANK: &str = "email must be omitted or a non-blank address";

/// Shown when a username breaks the rule.
const USERNAME_RULE: &str = "username must be 1 to 64 characters: a lowercase letter or digit, then lowercase letters, digits, '.', '_' or '-'";

/// `GET /api/v1/users`: every user of the tenant, ordered by username.
pub(crate) async fn list(
    _admin: AdminPrincipal,
    State(state): State<AppState>,
) -> Result<Json<Vec<User>>, Failure> {
    let rows = state
        .store
        .list_users(&state.tenant.id)
        .await
        .map_err(Failure::internal)?;
    let mut users = Vec::with_capacity(rows.len());
    for row in rows {
        users.push(api_user(&state, row).await?);
    }
    Ok(Json(users))
}

/// `POST /api/v1/users`: creates a user, its one-time enrollment link and the audit event, in one
/// transaction. A user the administrator gives an email address for is marked verified, since the
/// administrator vouches for it. The new user is never an administrator. The response carries the
/// enrollment link, which the user opens to register a passkey.
pub(crate) async fn create(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    body: Result<Json<CreateUserRequest>, JsonRejection>,
) -> Result<Response, Failure> {
    let Json(request) =
        body.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    if !is_valid_username(&request.username) {
        return Err(Failure::validation(USERNAME_RULE));
    }

    // Verification follows the request. A missing or null address stores none, unverified. A
    // supplied address is verified, so a blank one is refused rather than quietly dropped.
    let (email, email_verified) = match request.email {
        None => (None, false),
        Some(address) if address.trim().is_empty() => {
            return Err(Failure::validation(EMAIL_BLANK));
        }
        Some(address) => (Some(address), true),
    };
    let new_user = NewUser {
        username: request.username,
        email,
        email_verified,
        display_name: request.display_name,
    };
    // The ID is chosen here so the audit detail can name the new user. The link is built before the
    // write, so a failure to build it creates nothing. The store writes the user, its enrollment
    // link and the audit event in one transaction, or none of them.
    let id = UserId(Uuid::new_v4());
    let token = enrollment::new_token();
    let enrollment_url =
        enrollment::enrollment_url(&state.tenant.issuer, &token).map_err(Failure::internal)?;
    let record = enrollment::new_enrollment(&token);
    let audit = AuditEvent {
        actor: Some(admin.user_id),
        action: "user.create".to_owned(),
        detail: json!({ "user_id": id.to_string(), "username": new_user.username }),
    };
    let tenant = &state.tenant.id;
    let row = state
        .store
        .create_user_with_enrollment(tenant, id, new_user, record, audit)
        .await
        .map_err(create_failure)?;

    let response = CreateUserResponse {
        user: to_api(row, false),
        enrollment_url: Some(enrollment_url.to_string()),
    };
    Ok(no_store_json(StatusCode::CREATED, response))
}

/// `POST /api/v1/users/{id}/enrollment`: issues a fresh one-time enrollment link for a user who has
/// no passkey yet. Every earlier unspent link for that user is revoked in the same transaction. A
/// user who already has a passkey is refused. Such a user recovers through `POST /api/v1/users/{id}/reset`.
///
/// # Errors
///
/// Returns 400 for an ID that is not a UUID, 404 for an unknown user, 409 for a user who already has
/// a passkey, and 500 on a storage failure.
pub(crate) async fn reissue_enrollment(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Response, Failure> {
    let Path(id) = path.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    let user = UserId(id);
    let token = enrollment::new_token();
    let enrollment_url =
        enrollment::enrollment_url(&state.tenant.issuer, &token).map_err(Failure::internal)?;
    let record = enrollment::new_enrollment(&token);
    let expires_at = record.expires_at;
    let audit = AuditEvent {
        actor: Some(admin.user_id),
        action: "user.enrollment.reissue".to_owned(),
        detail: json!({ "user_id": user.to_string() }),
    };
    let outcome = state
        .store
        .issue_enrollment(&state.tenant.id, &user, record, audit)
        .await
        .map_err(Failure::internal)?;
    match outcome {
        EnrollmentIssue::Issued => Ok(no_store_json(
            StatusCode::CREATED,
            EnrollmentLink {
                enrollment_url: enrollment_url.to_string(),
                expires_at,
            },
        )),
        EnrollmentIssue::NoSuchUser => Err(Failure::not_found(NO_SUCH_USER)),
        EnrollmentIssue::AlreadyEnrolled => Err(Failure::conflict(ALREADY_ENROLLED)),
        EnrollmentIssue::Disabled => Err(Failure::conflict(DISABLED)),
    }
}

/// `POST /api/v1/users/{id}/reset`: issues a one-hour account-recovery link for a user who has at least
/// one passkey. The link replaces every earlier reset link for that user. Issuing it removes no passkey
/// and ends no session, so the user keeps access until the link is used. Opening the link and registering
/// a new passkey is what replaces the credentials.
///
/// # Errors
///
/// Returns 400 for an ID that is not a UUID, 404 for an unknown user, 409 for a user with no passkey yet,
/// and 500 on a storage failure.
pub(crate) async fn issue_reset(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Response, Failure> {
    let Path(id) = path.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    let user = UserId(id);
    let token = enrollment::new_token();
    let reset_url =
        enrollment::reset_url(&state.tenant.issuer, &token).map_err(Failure::internal)?;
    let record = enrollment::new_reset(&token);
    let expires_at = record.expires_at;
    let audit = AuditEvent {
        actor: Some(admin.user_id),
        action: "user.reset.issue".to_owned(),
        detail: json!({ "user_id": user.to_string() }),
    };
    let outcome = state
        .store
        .issue_reset(&state.tenant.id, &user, record, audit)
        .await
        .map_err(Failure::internal)?;
    match outcome {
        ResetIssue::Issued => Ok(no_store_json(
            StatusCode::CREATED,
            ResetLink {
                reset_url: reset_url.to_string(),
                expires_at,
            },
        )),
        ResetIssue::NoSuchUser => Err(Failure::not_found(NO_SUCH_USER)),
        ResetIssue::NotEnrolled => Err(Failure::conflict(NOT_ENROLLED)),
        ResetIssue::Disabled => Err(Failure::conflict(DISABLED)),
    }
}

/// Maps a store error from creating a user. A duplicate username is a conflict, and everything
/// else is a storage failure.
fn create_failure(err: StoreError) -> Failure {
    match err {
        StoreError::Conflict(_) => Failure::conflict(USERNAME_TAKEN),
        other => Failure::internal(other),
    }
}

/// The API view of a user row, with membership of `hatid-admins` read from the store.
pub(crate) async fn api_user(state: &AppState, row: UserRow) -> Result<User, Failure> {
    let is_admin = state
        .store
        .is_member(&state.tenant.id, ADMINS_GROUP, &row.id)
        .await
        .map_err(Failure::internal)?;
    Ok(to_api(row, is_admin))
}

fn to_api(row: UserRow, is_admin: bool) -> User {
    User {
        id: row.id,
        username: row.username,
        email: row.email,
        email_verified: row.email_verified,
        display_name: row.display_name,
        is_admin,
        created_at: row.created_at,
    }
}

/// Whether `name` matches `^[a-z0-9][a-z0-9._-]{0,63}$`. The rule is written out by hand so the
/// server needs no regex dependency.
fn is_valid_username(name: &str) -> bool {
    let Some((first, rest)) = name.as_bytes().split_first() else {
        return false;
    };
    name.len() <= USERNAME_MAX_LEN
        && is_lower_or_digit(*first)
        && rest
            .iter()
            .all(|&byte| is_lower_or_digit(byte) || matches!(byte, b'.' | b'_' | b'-'))
}

fn is_lower_or_digit(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_rule_matches_the_pattern_at_its_edges() {
        assert!(is_valid_username("a"));
        assert!(is_valid_username("0"));
        assert!(is_valid_username("kerry.hatcher-2_x"));
        assert!(
            is_valid_username(&format!("a{}", "b".repeat(63))),
            "64 characters"
        );
        assert!(
            !is_valid_username(&format!("a{}", "b".repeat(64))),
            "65 characters"
        );
        assert!(!is_valid_username(""));
        assert!(
            !is_valid_username(".dot"),
            "must start with a letter or digit"
        );
        assert!(!is_valid_username("-dash"));
        assert!(!is_valid_username("Bob"), "uppercase is refused");
        assert!(!is_valid_username("Bob Smith"), "spaces are refused");
        assert!(!is_valid_username("bob\n"), "a trailing newline is refused");
        assert!(!is_valid_username("bób"), "non-ASCII is refused");
    }
}
