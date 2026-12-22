//! The group routes: listing, showing, creating, renaming and deleting groups, and listing, adding and
//! removing their members. Every route takes an [`AdminPrincipal`], so only administrators reach them.
//! Each change carries the administrator's [`AdminAuthority`] into the store, which checks it again
//! under the lifecycle lock. The built-in administrators group cannot be renamed or deleted, and its
//! last usable member cannot leave it.

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use hatid::admin::{CreateGroupRequest, Group, MembershipChange, RenameGroupRequest, User};
use hatid::{ADMINS_GROUP, GroupId, UserId};
use serde_json::json;
use uuid::Uuid;

use super::Failure;
use super::auth::AdminPrincipal;
use super::users::{
    LAST_ADMINISTRATOR, NO_SUCH_USER, api_user, awaiting_passkey, lifecycle_failure,
};
use crate::AppState;
use crate::store::{AuditEvent, GroupDelete, GroupRow, GroupWrite, Membership};

/// The longest group name the server accepts, in characters.
const NAME_MAX_CHARS: usize = 64;

/// Shown when a group ID names no group of the tenant.
const NO_SUCH_GROUP: &str = "no group of this tenant has that ID";

/// Shown when a name another group of the tenant holds is requested.
const NAME_TAKEN: &str = "another group of this tenant already has that name";

/// Shown when a name is the built-in name, which only the built-in group holds.
const RESERVED_NAME: &str =
    "hatid-admins is reserved for the built-in administrators group; choose another name";

/// Shown when the built-in administrators group is asked to change its name.
const BUILT_IN_RENAME: &str = "the built-in administrators group cannot be renamed";

/// Shown when the built-in administrators group is asked to be deleted.
const BUILT_IN_DELETE: &str = "the built-in administrators group cannot be deleted";

/// `GET /api/v1/groups`: every group of the tenant, ordered by name. The built-in group is included.
///
/// # Errors
///
/// Returns 401 without a valid administrator token, 403 for a token without administration, and 500 on a
/// storage failure.
pub(crate) async fn list(
    _admin: AdminPrincipal,
    State(state): State<AppState>,
) -> Result<Json<Vec<Group>>, Failure> {
    let rows = state
        .store
        .list_groups(&state.tenant.id)
        .await
        .map_err(Failure::internal)?;
    Ok(Json(rows.into_iter().map(to_api).collect()))
}

/// `POST /api/v1/groups`: creates a group with a new stable ID, and its audit event, in one transaction.
///
/// # Errors
///
/// Returns 400 for a malformed body, 422 for a name the rules refuse (blank, too long, with a control
/// character or edge whitespace, or the built-in name), 409 for a name another group holds, 403 when the
/// store refuses the administrator's authority, and 500 on a storage failure.
pub(crate) async fn create(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    body: Result<Json<CreateGroupRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<Group>), Failure> {
    let Json(request) =
        body.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    check_name(&request.name)?;
    let id = GroupId(Uuid::new_v4());
    let audit = AuditEvent {
        actor: Some(admin.user_id.clone()),
        action: "group.create".to_owned(),
        detail: json!({ "group_id": id.to_string(), "name": request.name }),
    };
    let outcome = state
        .store
        .create_group_audited(&state.tenant.id, id, &request.name, &admin.authority, audit)
        .await
        .map_err(lifecycle_failure)?;
    match outcome {
        GroupWrite::Done(row) => Ok((StatusCode::CREATED, Json(to_api(row)))),
        GroupWrite::NameTaken => Err(Failure::conflict(NAME_TAKEN)),
        GroupWrite::Reserved => Err(Failure::validation(RESERVED_NAME)),
        GroupWrite::NoSuchGroup => Err(Failure::internal("a create reported no such group")),
    }
}

/// `GET /api/v1/groups/{id}`: one group of the tenant.
///
/// # Errors
///
/// Returns 400 for an ID that is not a UUID, 404 for a group the tenant does not hold, and 500 on a
/// storage failure.
pub(crate) async fn show(
    _admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<Group>, Failure> {
    let group = group_id_from(path)?;
    Ok(Json(to_api(find_group(&state, &group).await?)))
}

/// `PATCH /api/v1/groups/{id}`: renames a group. Its ID is kept. Renaming a group to the name it already
/// has changes nothing and writes no event.
///
/// # Errors
///
/// Returns 400 for a malformed ID or body, 422 for a name the rules refuse, 404 for a group the tenant
/// does not hold, 409 for a name another group holds or for the built-in group, 403 when the store refuses
/// the administrator's authority, and 500 on a storage failure.
pub(crate) async fn rename(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
    body: Result<Json<RenameGroupRequest>, JsonRejection>,
) -> Result<Json<Group>, Failure> {
    let group = group_id_from(path)?;
    let Json(request) =
        body.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    check_name(&request.name)?;
    let audit = AuditEvent {
        actor: Some(admin.user_id.clone()),
        action: "group.rename".to_owned(),
        detail: json!({ "group_id": group.to_string(), "name": request.name }),
    };
    let outcome = state
        .store
        .rename_group_audited(
            &state.tenant.id,
            &group,
            &request.name,
            &admin.authority,
            audit,
        )
        .await
        .map_err(lifecycle_failure)?;
    match outcome {
        GroupWrite::Done(row) => Ok(Json(to_api(row))),
        GroupWrite::NameTaken => Err(Failure::conflict(NAME_TAKEN)),
        GroupWrite::Reserved => Err(Failure::conflict(BUILT_IN_RENAME)),
        GroupWrite::NoSuchGroup => Err(Failure::not_found(NO_SUCH_GROUP)),
    }
}

/// `DELETE /api/v1/groups/{id}`: deletes a group and its memberships, in one transaction. The users are
/// kept, and so is every audit event.
///
/// # Errors
///
/// Returns 400 for an ID that is not a UUID, 404 for a group the tenant does not hold, 409 for the built-in
/// group, 403 when the store refuses the administrator's authority, and 500 on a storage failure.
pub(crate) async fn delete(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<StatusCode, Failure> {
    let group = group_id_from(path)?;
    let audit = AuditEvent {
        actor: Some(admin.user_id.clone()),
        action: "group.delete".to_owned(),
        detail: json!({ "group_id": group.to_string() }),
    };
    let outcome = state
        .store
        .delete_group_audited(&state.tenant.id, &group, &admin.authority, audit)
        .await
        .map_err(lifecycle_failure)?;
    match outcome {
        GroupDelete::Deleted => Ok(StatusCode::NO_CONTENT),
        GroupDelete::NoSuchGroup => Err(Failure::not_found(NO_SUCH_GROUP)),
        GroupDelete::Reserved => Err(Failure::conflict(BUILT_IN_DELETE)),
    }
}

/// `GET /api/v1/groups/{id}/members`: the group's members, ordered by username. Each member reports whether
/// it is an administrator.
///
/// # Errors
///
/// Returns 400 for an ID that is not a UUID, 404 for a group the tenant does not hold, and 500 on a
/// storage failure.
pub(crate) async fn members(
    _admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<Uuid>, PathRejection>,
) -> Result<Json<Vec<User>>, Failure> {
    let group = group_id_from(path)?;
    find_group(&state, &group).await?;
    let rows = state
        .store
        .group_members(&state.tenant.id, &group)
        .await
        .map_err(Failure::internal)?;
    let awaiting = awaiting_passkey(&state).await?;
    let mut users = Vec::with_capacity(rows.len());
    for row in rows {
        users.push(api_user(&state, row, &awaiting).await?);
    }
    Ok(Json(users))
}

/// `PUT /api/v1/groups/{id}/members/{user}`: adds a user to a group. Adding a member who already belongs
/// changes nothing and writes no event. Membership of the built-in group grants administration, so it is
/// only ever granted explicitly.
///
/// # Errors
///
/// Returns 400 for an ID that is not a UUID, 404 for a group or user the tenant does not hold, 403 when the
/// store refuses the administrator's authority, and 500 on a storage failure.
pub(crate) async fn add_member(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<(Uuid, Uuid)>, PathRejection>,
) -> Result<Json<MembershipChange>, Failure> {
    change_membership(&admin, &state, path, true).await
}

/// `DELETE /api/v1/groups/{id}/members/{user}`: removes a user from a group. Removing a user who is not a
/// member changes nothing and writes no event. The last usable administrator cannot leave the built-in
/// group.
///
/// # Errors
///
/// Returns 400 for an ID that is not a UUID, 404 for a group or user the tenant does not hold, 409 for the
/// last usable administrator, 403 when the store refuses the administrator's authority, and 500 on a
/// storage failure.
pub(crate) async fn remove_member(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<(Uuid, Uuid)>, PathRejection>,
) -> Result<Json<MembershipChange>, Failure> {
    change_membership(&admin, &state, path, false).await
}

/// Adds or removes one membership, as `admin`, and reports the change.
async fn change_membership(
    admin: &AdminPrincipal,
    state: &AppState,
    path: Result<Path<(Uuid, Uuid)>, PathRejection>,
    present: bool,
) -> Result<Json<MembershipChange>, Failure> {
    let Path((group_id, user_id)) =
        path.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    let group = GroupId(group_id);
    let user = UserId(user_id);
    let action = if present {
        "group.member.add"
    } else {
        "group.member.remove"
    };
    let audit = AuditEvent {
        actor: Some(admin.user_id.clone()),
        action: action.to_owned(),
        detail: json!({ "group_id": group.to_string(), "user_id": user.to_string() }),
    };
    let outcome = state
        .store
        .set_membership_audited(
            &state.tenant.id,
            &group,
            &user,
            present,
            &admin.authority,
            audit,
        )
        .await
        .map_err(lifecycle_failure)?;
    let changed = match outcome {
        Membership::Changed => true,
        Membership::Unchanged => false,
        Membership::NoSuchGroup => return Err(Failure::not_found(NO_SUCH_GROUP)),
        Membership::NoSuchUser => return Err(Failure::not_found(NO_SUCH_USER)),
        Membership::LastAdministrator => return Err(Failure::conflict(LAST_ADMINISTRATOR)),
    };
    Ok(Json(MembershipChange {
        group_id: group,
        user_id: user,
        member: present,
        changed,
    }))
}

/// The group with this ID in the tenant, or a 404.
async fn find_group(state: &AppState, group: &GroupId) -> Result<GroupRow, Failure> {
    state
        .store
        .get_group(&state.tenant.id, group)
        .await
        .map_err(Failure::internal)?
        .ok_or_else(|| Failure::not_found(NO_SUCH_GROUP))
}

/// The group ID named by a path segment. A segment that is not a UUID is a bad request.
fn group_id_from(path: Result<Path<Uuid>, PathRejection>) -> Result<GroupId, Failure> {
    let Path(id) = path.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    Ok(GroupId(id))
}

/// Checks a group name against the rules. A blank name, a name with leading or trailing whitespace, a name
/// over 64 characters, a name with a control character and the built-in name are each refused with 422.
/// The name is stored exactly as given, so no rule trims it.
fn check_name(name: &str) -> Result<(), Failure> {
    let message = if name.trim().is_empty() {
        "name must not be blank"
    } else if name != name.trim() {
        "name must not start or end with whitespace"
    } else if name.chars().count() > NAME_MAX_CHARS {
        "name must be at most 64 characters"
    } else if name.chars().any(char::is_control) {
        "name must not contain control characters"
    } else if name == ADMINS_GROUP {
        RESERVED_NAME
    } else {
        return Ok(());
    };
    Err(Failure::validation(message))
}

/// The API view of a group row.
fn to_api(row: GroupRow) -> Group {
    let built_in = row.name == ADMINS_GROUP;
    Group {
        id: row.id,
        name: row.name,
        built_in,
    }
}
