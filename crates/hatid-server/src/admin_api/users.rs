//! The user routes: listing, showing, creating, updating, enabling, disabling and deleting accounts,
//! and issuing enrollment and reset links. Every route here takes an [`AdminPrincipal`], so only
//! administrators reach them. Each change carries the administrator's [`AdminAuthority`] into the
//! store, which checks it again under the lifecycle lock.

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use hatid::admin::{
    CreateUserRequest, CreateUserResponse, EnrollmentLink, PasskeyEnrollment, ResetLink,
    UpdateUserRequest, User,
};
use hatid::{ADMINS_GROUP, UserId};
use serde_json::json;
use uuid::Uuid;

use super::auth::AdminPrincipal;
use super::{Failure, no_store_json};
use crate::AppState;
use crate::enrollment;
use crate::store::{
    AuditEvent, EnrollmentIssue, NewUser, ResetIssue, StoreError, USERNAME_TAKEN, UserDelete,
    UserPatch, UserRow, UserState, UserWrite,
};

/// Shown when an update names no field to change.
const NO_FIELD: &str =
    "name at least one field to change: username, display_name, email or email_verified";

/// Shown when a supplied display name is blank or only whitespace. Null clears it instead.
const DISPLAY_NAME_BLANK: &str = "display_name must be omitted, null, or a non-blank name";

/// Shown when a change would verify an address the user does not have.
const VERIFIED_WITHOUT_EMAIL: &str =
    "email_verified is true, but the user has no email address after this change";

/// Shown when a change would leave no usable administrator.
pub(super) const LAST_ADMINISTRATOR: &str = "this change would leave no usable administrator: keep at least one enabled administrator with a passkey or a password and authenticator code";

/// Shown when the store refuses a change because the administrator no longer holds the rights it needs.
const FORBIDDEN_CHANGE: &str = "this administrator may no longer make this change; sign in again";

/// Shown when a reissue names no user of the tenant.
pub(super) const NO_SUCH_USER: &str = "no user of this tenant has that ID";

/// Shown when a reissue names a user who already has a passkey.
const ALREADY_ENROLLED: &str = "this user already has a passkey or a password and authenticator code, so no enrollment link is needed";

/// Shown when a reset names a user who has no passkey yet, who needs an enrollment link instead.
const NOT_ENROLLED: &str = "this user has no passkey or password and authenticator code yet, so an enrollment link is needed instead of a reset link";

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
    let awaiting = awaiting_passkey(&state).await?;
    let mut users = Vec::with_capacity(rows.len());
    for row in rows {
        users.push(api_user(&state, row, &awaiting).await?);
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
        .create_user_with_enrollment_for_admin(
            tenant,
            id,
            new_user,
            record,
            &admin.authority,
            audit,
        )
        .await
        .map_err(create_failure)?;

    // A new user never had passkeys retired by an issuer change, so the status is false by construction.
    let response = CreateUserResponse {
        user: to_api(row, false, PasskeyEnrollment::Unmarked),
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
/// a passkey, 403 when the store refuses the administrator's authority, and 500 on a storage failure.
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
        .issue_enrollment_for_admin(&state.tenant.id, &user, record, &admin.authority, audit)
        .await
        .map_err(lifecycle_failure)?;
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
/// 403 when the store refuses the administrator's authority, and 500 on a storage failure.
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
        .issue_reset_for_admin(&state.tenant.id, &user, record, &admin.authority, audit)
        .await
        .map_err(lifecycle_failure)?;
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

/// `GET /api/v1/users/{id}`: one user of the tenant. An unknown user, or one of another tenant, is 404.
pub(crate) async fn show(
    _admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<User>, Failure> {
    let user = user_id_from(path)?;
    let row = state
        .store
        .get_user(&state.tenant.id, &user)
        .await
        .map_err(Failure::internal)?
        .ok_or_else(|| Failure::not_found(NO_SUCH_USER))?;
    let awaiting = awaiting_passkey(&state).await?;
    Ok(Json(api_user(&state, row, &awaiting).await?))
}

/// `PATCH /api/v1/users/{id}`: changes the details the body names. An omitted field is kept, and a null
/// clears `display_name` or `email`. The change and its audit event are one transaction, and a change that
/// alters nothing writes no event. The audit detail names the fields the request set, never their values.
///
/// # Errors
///
/// Returns 400 for a malformed body, a null username or verification flag, or an unknown field, 422 for a broken rule (a blank
/// name or address, an invalid username, no field named, or a verified address without an address), 404 for
/// an unknown user, 409 for a username another user holds, 403 when the store refuses the administrator's
/// authority, and 500 on a storage failure.
pub(crate) async fn update(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
    body: Result<Json<UpdateUserRequest>, JsonRejection>,
) -> Result<Json<User>, Failure> {
    let user = user_id_from(path)?;
    let Json(request) =
        body.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    let (change, fields) = update_patch(&request)?;
    // Read before the write: if the read fails, nothing has changed yet, so the error is honest.
    let awaiting = awaiting_passkey(&state).await?;
    let audit = AuditEvent {
        actor: Some(admin.user_id.clone()),
        action: "user.update".to_owned(),
        detail: json!({ "user_id": user.to_string(), "fields": fields }),
    };
    let outcome = state
        .store
        .update_user_audited(&state.tenant.id, &user, change, &admin.authority, audit)
        .await
        .map_err(lifecycle_failure)?;
    match outcome {
        UserWrite::Updated(row) => Ok(Json(api_user(&state, row, &awaiting).await?)),
        UserWrite::NoSuchUser => Err(Failure::not_found(NO_SUCH_USER)),
        UserWrite::VerifiedWithoutEmail => Err(Failure::validation(VERIFIED_WITHOUT_EMAIL)),
        UserWrite::UsernameTaken => Err(Failure::conflict(USERNAME_TAKEN)),
    }
}

/// `POST /api/v1/users/{id}/disable`: disables a user. Every live session, code, refresh token and link of
/// the user ends at once, and the user's passkeys and groups are kept. Disabling a disabled user changes
/// nothing. The last usable administrator cannot be disabled.
///
/// # Errors
///
/// Returns 400 for an ID that is not a UUID, 404 for an unknown user, 409 for the last usable administrator,
/// 403 when the store refuses the administrator's authority, and 500 on a storage failure.
pub(crate) async fn disable(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<User>, Failure> {
    set_enabled(&admin, &state, path, false).await
}

/// `POST /api/v1/users/{id}/enable`: enables a user. Sign-in is restored, and no credential that a disable
/// ended comes back. The server's admin API and `/userinfo` keep refusing every access token from before
/// the disable. An offline check verifies such a token, and an ID token, until it expires. Enabling an
/// enabled user changes nothing.
///
/// # Errors
///
/// Returns 400 for an ID that is not a UUID, 404 for an unknown user, 403 when the store refuses the
/// administrator's authority, and 500 on a storage failure.
pub(crate) async fn enable(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<User>, Failure> {
    set_enabled(&admin, &state, path, true).await
}

/// `DELETE /api/v1/users/{id}`: deletes a user and every row that depends on it, in one transaction. The
/// principal row stays as a tombstone, and every audit event is kept.
///
/// # Errors
///
/// Returns 400 for an ID that is not a UUID, 404 for an unknown user, 409 for the last usable administrator,
/// 403 when the store refuses the administrator's authority, and 500 on a storage failure.
pub(crate) async fn delete(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<StatusCode, Failure> {
    let user = user_id_from(path)?;
    let audit = AuditEvent {
        actor: Some(admin.user_id.clone()),
        action: "user.delete".to_owned(),
        detail: json!({ "user_id": user.to_string() }),
    };
    let outcome = state
        .store
        .delete_user_audited(&state.tenant.id, &user, &admin.authority, audit)
        .await
        .map_err(lifecycle_failure)?;
    match outcome {
        UserDelete::Deleted => Ok(StatusCode::NO_CONTENT),
        UserDelete::NoSuchUser => Err(Failure::not_found(NO_SUCH_USER)),
        UserDelete::LastAdministrator => Err(Failure::conflict(LAST_ADMINISTRATOR)),
    }
}

/// Enables or disables one user, as `admin`, and answers with the user's state.
async fn set_enabled(
    admin: &AdminPrincipal,
    state: &AppState,
    path: Result<Path<Uuid>, PathRejection>,
    enabled: bool,
) -> Result<Json<User>, Failure> {
    let user = user_id_from(path)?;
    // Read before the write, as in `update`, so a failed read leaves the state as it was.
    let awaiting = awaiting_passkey(state).await?;
    let action = if enabled {
        "user.enable"
    } else {
        "user.disable"
    };
    let audit = AuditEvent {
        actor: Some(admin.user_id.clone()),
        action: action.to_owned(),
        detail: json!({ "user_id": user.to_string() }),
    };
    let outcome = state
        .store
        .set_user_enabled_audited(&state.tenant.id, &user, enabled, &admin.authority, audit)
        .await
        .map_err(lifecycle_failure)?;
    let row = match outcome {
        UserState::Changed(row) | UserState::Unchanged(row) => row,
        UserState::NoSuchUser => return Err(Failure::not_found(NO_SUCH_USER)),
        UserState::LastAdministrator => return Err(Failure::conflict(LAST_ADMINISTRATOR)),
    };
    Ok(Json(api_user(state, row, &awaiting).await?))
}

/// The user ID named by a path segment. A segment that is not a UUID is a bad request.
pub(super) fn user_id_from(path: Result<Path<Uuid>, PathRejection>) -> Result<UserId, Failure> {
    let Path(id) = path.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    Ok(UserId(id))
}

/// Checks an update request and turns it into the store's patch, with the names of the fields it sets.
/// A blank address or display name is refused rather than cleared: clearing takes an explicit null.
fn update_patch(request: &UpdateUserRequest) -> Result<(UserPatch, Vec<&'static str>), Failure> {
    let mut fields = Vec::new();
    let username = match &request.username {
        None => None,
        Some(name) => {
            if !is_valid_username(name) {
                return Err(Failure::validation(USERNAME_RULE));
            }
            fields.push("username");
            Some(name.clone())
        }
    };
    let display_name = match &request.display_name {
        None => None,
        Some(None) => {
            fields.push("display_name");
            Some(None)
        }
        Some(Some(name)) => {
            if name.trim().is_empty() {
                return Err(Failure::validation(DISPLAY_NAME_BLANK));
            }
            fields.push("display_name");
            Some(Some(name.clone()))
        }
    };
    let email = match &request.email {
        None => None,
        Some(None) => {
            fields.push("email");
            Some(None)
        }
        Some(Some(address)) => {
            if address.trim().is_empty() {
                return Err(Failure::validation(EMAIL_BLANK));
            }
            fields.push("email");
            Some(Some(address.clone()))
        }
    };
    if request.email_verified.is_some() {
        fields.push("email_verified");
    }
    if fields.is_empty() {
        return Err(Failure::validation(NO_FIELD));
    }
    let patch = UserPatch {
        username,
        display_name,
        email,
        email_verified: request.email_verified,
    };
    Ok((patch, fields))
}

/// Maps a store error from a lifecycle change. A refused authority is 403, with no store detail, and
/// every other error is a storage failure.
pub(crate) fn lifecycle_failure(err: StoreError) -> Failure {
    match err {
        StoreError::Forbidden => {
            Failure::with(StatusCode::FORBIDDEN, "forbidden", FORBIDDEN_CHANGE)
        }
        other => Failure::internal(other),
    }
}

/// Maps a store error from creating a user. A duplicate username is a conflict, a refused administrator
/// authority is 403, and everything else is a storage failure.
fn create_failure(err: StoreError) -> Failure {
    match err {
        StoreError::Conflict(_) => Failure::conflict(USERNAME_TAKEN),
        other => lifecycle_failure(other),
    }
}

/// The IDs of the tenant's users who lost their passkeys to an issuer change and have none since. A response
/// that names users makes one such read and passes its answer to every user it describes.
pub(crate) async fn awaiting_passkey(state: &AppState) -> Result<Vec<UserId>, Failure> {
    state
        .store
        .users_awaiting_passkey(&state.tenant.id)
        .await
        .map_err(Failure::internal)
}

/// The API view of a user row, with membership of `hatid-admins` read from the store, and whether the user
/// is in `awaiting`, the answer of one earlier [`awaiting_passkey`] read.
pub(crate) async fn api_user(
    state: &AppState,
    row: UserRow,
    awaiting: &[UserId],
) -> Result<User, Failure> {
    let is_admin = state
        .store
        .is_member(&state.tenant.id, ADMINS_GROUP, &row.id)
        .await
        .map_err(Failure::internal)?;
    let needs_passkey_enrollment = PasskeyEnrollment::from(awaiting.contains(&row.id));
    Ok(to_api(row, is_admin, needs_passkey_enrollment))
}

fn to_api(row: UserRow, is_admin: bool, needs_passkey_enrollment: PasskeyEnrollment) -> User {
    User {
        id: row.id,
        username: row.username,
        email: row.email,
        email_verified: row.email_verified,
        display_name: row.display_name,
        is_admin,
        enabled: row.enabled,
        created_at: row.created_at,
        needs_passkey_enrollment,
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

#[cfg(test)]
mod lifecycle_status_tests {
    use super::*;

    #[test]
    fn a_forbidden_store_outcome_is_a_403_and_names_no_store_detail() {
        let failure = lifecycle_failure(StoreError::Forbidden);
        assert_eq!(failure.status, StatusCode::FORBIDDEN);
        let body = serde_json::to_value(&failure.body).expect("serialize the body");
        assert_eq!(body["error"], "forbidden");
        assert!(
            !body["message"]
                .as_str()
                .unwrap_or_default()
                .contains("store")
        );
    }
}
