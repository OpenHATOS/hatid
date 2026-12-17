//! `GET /api/v1/users` and `POST /api/v1/users`: listing and creating accounts. Every route here
//! takes an [`AdminPrincipal`], so only administrators reach them.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use hatid::admin::{CreateUserRequest, CreateUserResponse, User};
use hatid::{ADMINS_GROUP, UserId};
use serde_json::json;
use uuid::Uuid;

use super::Failure;
use super::auth::AdminPrincipal;
use crate::AppState;
use crate::store::{AuditEvent, NewUser, StoreError, USERNAME_TAKEN, UserRow};

/// The longest username the server accepts.
const USERNAME_MAX_LEN: usize = 64;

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

/// `POST /api/v1/users`: creates a user and records the change in the audit log. A user the
/// administrator gives an email address for is marked verified, since the administrator vouches for
/// it. The new user is never an administrator.
pub(crate) async fn create(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    body: Result<Json<CreateUserRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<CreateUserResponse>), Failure> {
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
    // The ID is chosen here so the audit detail can name the new user. The store writes the user,
    // its principal and the audit event in one transaction, or none of them.
    let id = UserId(Uuid::new_v4());
    let audit = AuditEvent {
        actor: Some(admin.user_id),
        action: "user.create".to_owned(),
        detail: json!({ "user_id": id.to_string(), "username": new_user.username }),
    };
    let tenant = &state.tenant.id;
    let row = state
        .store
        .create_user_audited(tenant, id, new_user, audit)
        .await
        .map_err(create_failure)?;

    let response = CreateUserResponse {
        user: to_api(row, false),
        enrollment_url: None,
    };
    Ok((StatusCode::CREATED, Json(response)))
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
