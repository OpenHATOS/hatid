//! `/api/v1/clients`: the lifecycle of OAuth clients. Every route takes an [`AdminPrincipal`], so only
//! administrators reach them.
//!
//! A client's ID is a UUID the server generates; the request cannot name it. A confidential client also
//! gets a secret, 32 bytes from the operating system's CSPRNG, shown once in the create or rotate response.
//! The store keeps only the secret's SHA-256, and no response, audit detail or error carries the secret or
//! the hash. The built-in `hatid-cli` client refuses every mutation here, before any read, so the refusal
//! holds whether or not its row exists. Each mutation and its audit event are written in one transaction
//! by the store.

use axum::Json;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::admin::{
    Client, CreateClientRequest, CreateClientResponse, RotateSecretResponse, UpdateClientRequest,
};
use hatid::{CLI_CLIENT_ID, ClientId};
use serde_json::json;
use uuid::Uuid;

use super::auth::AdminPrincipal;
use super::client_validation::{self, ClientUpdate, FieldError, NewClient};
use super::users;
use super::{Failure, no_store_json};
use crate::AppState;
use crate::store::{AuditEvent, BUILT_IN_CLIENT, ClientRow, SecretHash, StoreError};

/// Shown when a route names no client of the tenant.
const NO_SUCH_CLIENT: &str = "no client of this tenant has that ID";

/// `GET /api/v1/clients`: every client of the tenant, ordered by name and then ID.
pub(crate) async fn list(
    _admin: AdminPrincipal,
    State(state): State<AppState>,
) -> Result<Json<Vec<Client>>, Failure> {
    let rows = state
        .store
        .list_clients(&state.tenant.id)
        .await
        .map_err(Failure::internal)?;
    let clients = rows
        .iter()
        .map(client_view)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(clients))
}

/// `POST /api/v1/clients`: registers a client. The response carries the client and, for a confidential
/// client only, its one-time secret. The response is never cached.
///
/// # Errors
///
/// Returns 400 for a body that is not JSON of the expected shape (including an `id` field), 422 for a
/// field that breaks the registration rules (every failing field is named), 403 when the store refuses the
/// administrator's authority, and 500 on a storage failure.
pub(crate) async fn create(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    body: Result<Json<CreateClientRequest>, JsonRejection>,
) -> Result<Response, Failure> {
    let Json(request) =
        body.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    let input = NewClient {
        name: &request.name,
        client_type: &request.client_type,
        redirect_uris: &request.redirect_uris,
        grant_types: request.grant_types.as_deref(),
        scopes: request.scopes.as_deref(),
        skip_consent: request.skip_consent,
        post_logout_redirect_uris: request.post_logout_redirect_uris.as_deref(),
        id_token_signed_response_alg: request.id_token_signed_response_alg.as_deref(),
    };
    let resource = request.target_client_id.is_none()
        && request.redirect_uris.is_empty()
        && request.grant_types.as_ref().is_some_and(Vec::is_empty)
        && request.scopes.as_ref().is_some_and(Vec::is_empty);
    let valid = if request.target_client_id.is_some() || resource {
        client_validation::validate_service_new(&input, request.target_client_id.as_deref())
    } else {
        client_validation::validate_new(&input)
    }
    .map_err(|errors| validation_failure(&errors))?;

    let id = Uuid::new_v4().to_string();
    let (client_secret, secret_hash) = if valid.client_type == "confidential" {
        let secret = new_secret();
        let hash = SecretHash::of(&secret);
        (Some(secret), Some(hash.as_str().to_owned()))
    } else {
        (None, None)
    };
    let row = ClientRow {
        id_token_signed_response_alg: valid.id_token_signed_response_alg,
        target_client_id: request.target_client_id,
        id: id.clone(),
        name: valid.name,
        client_type: valid.client_type,
        secret_hash,
        redirect_uris_json: valid.redirect_uris_json,
        grant_types_json: valid.grant_types_json,
        scopes_json: valid.scopes_json,
        skip_consent: valid.skip_consent,
        post_logout_redirect_uris_json: valid.post_logout_redirect_uris_json,
    };
    let client = client_view(&row)?;
    let audit = AuditEvent {
        actor: Some(admin.user_id),
        action: "client.create".to_owned(),
        detail: json!({
            "client_id": id,
            "name": client.name,
            "client_type": client.client_type,
        }),
    };
    state
        .store
        .create_client_audited_for_admin(&state.tenant.id, row, &admin.authority, audit)
        .await
        .map_err(store_failure)?;

    Ok(no_store_json(
        StatusCode::CREATED,
        CreateClientResponse {
            client,
            client_secret,
        },
    ))
}

/// `GET /api/v1/clients/{id}`: one client of the tenant. The built-in client may be read.
///
/// # Errors
///
/// Returns 400 for a malformed path, 404 for an unknown client, and 500 on a storage failure.
pub(crate) async fn show(
    _admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<Client>, Failure> {
    let Path(id) = path.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    let row = find(&state, &id).await?;
    Ok(Json(client_view(&row)?))
}

/// `PATCH /api/v1/clients/{id}`: changes the fields the body names, and no others. The type is fixed.
/// The store applies the change under the client's row lock, so concurrent updates keep each other's fields.
///
/// # Errors
///
/// Returns 400 for a malformed body, 404 for an unknown client, 409 for the built-in client, 422 for a
/// field that breaks a rule or an update that names no field or another type, 403 when the store refuses the
/// administrator's authority, and 500 on a storage failure.
pub(crate) async fn update(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    body: Result<Json<UpdateClientRequest>, JsonRejection>,
) -> Result<Json<Client>, Failure> {
    let Path(id) = path.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    let Json(request) =
        body.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    refuse_built_in(&id)?;
    let current = find(&state, &id).await?;

    let changed = changed_fields(&request);
    let update = ClientUpdate {
        name: request.name.as_deref(),
        client_type: request.client_type.as_deref(),
        redirect_uris: request.redirect_uris.as_deref(),
        grant_types: request.grant_types.as_deref(),
        scopes: request.scopes.as_deref(),
        skip_consent: request.skip_consent,
        post_logout_redirect_uris: request.post_logout_redirect_uris.as_deref(),
        id_token_signed_response_alg: request.id_token_signed_response_alg.as_deref(),
    };
    let valid_patch = if current.target_client_id.is_some() || current.is_resource_only() {
        client_validation::validate_service_update(&current, &update)
    } else {
        client_validation::validate_update(&current.client_type, &update)
    }
    .map_err(|errors| validation_failure(&errors))?;
    let audit = AuditEvent {
        actor: Some(admin.user_id),
        action: "client.update".to_owned(),
        detail: json!({ "client_id": id, "fields": changed }),
    };
    let row = state
        .store
        .update_client_audited_for_admin(
            &state.tenant.id,
            &id,
            valid_patch,
            &admin.authority,
            audit,
        )
        .await
        .map_err(store_failure)?;
    Ok(Json(client_view(&row)?))
}

/// `POST /api/v1/clients/{id}/rotate-secret`: replaces a confidential client's secret. The old secret stops
/// working when the rotation commits. The response carries the new secret once and is never cached.
///
/// # Errors
///
/// Returns 400 for a malformed path, 404 for an unknown client, 409 for the built-in client or a public
/// client (which has no secret), 403 when the store refuses the administrator's authority, and 500 on a
/// storage failure.
pub(crate) async fn rotate_secret(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Response, Failure> {
    let Path(id) = path.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    refuse_built_in(&id)?;
    let current = find(&state, &id).await?;
    // The stored row must be readable before anything is written. Otherwise a row this API cannot
    // report would rotate, and the one-time secret would be lost when the response failed to build.
    client_view(&current)?;
    client_validation::validate_rotation(&current.client_type)
        .map_err(|refusal| Failure::conflict(&refusal.message))?;

    let client_secret = new_secret();
    let hash = SecretHash::of(&client_secret);
    let audit = AuditEvent {
        actor: Some(admin.user_id),
        action: "client.secret.rotate".to_owned(),
        detail: json!({ "client_id": id }),
    };
    let row = state
        .store
        .rotate_client_secret_audited_for_admin(
            &state.tenant.id,
            &id,
            &hash,
            &admin.authority,
            audit,
        )
        .await
        .map_err(store_failure)?;
    Ok(no_store_json(
        StatusCode::OK,
        RotateSecretResponse {
            client: client_view(&row)?,
            client_secret,
        },
    ))
}

/// `DELETE /api/v1/clients/{id}`: deletes the client with its authorization codes and refresh tokens. Other
/// clients and users are untouched. Stateless access tokens already issued live until they expire; see the
/// lifetime note in the README.
///
/// # Errors
///
/// Returns 400 for a malformed path, 404 for an unknown client, 409 for the built-in client, 403 when the
/// store refuses the administrator's authority, and 500 on a storage failure.
pub(crate) async fn delete(
    admin: AdminPrincipal,
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<StatusCode, Failure> {
    let Path(id) = path.map_err(|rejection| Failure::invalid_request(&rejection.body_text()))?;
    refuse_built_in(&id)?;
    let audit = AuditEvent {
        actor: Some(admin.user_id),
        action: "client.delete".to_owned(),
        detail: json!({ "client_id": id }),
    };
    state
        .store
        .delete_client_audited_for_admin(&state.tenant.id, &id, &admin.authority, audit)
        .await
        .map_err(store_failure)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Refuses a mutation that names the built-in client. The check runs before any read or write.
fn refuse_built_in(id: &str) -> Result<(), Failure> {
    if id == CLI_CLIENT_ID {
        Err(Failure::conflict(BUILT_IN_CLIENT))
    } else {
        Ok(())
    }
}

/// The client of the tenant with `id`, read from the store.
async fn find(state: &AppState, id: &str) -> Result<ClientRow, Failure> {
    state
        .store
        .get_client(&state.tenant.id, id)
        .await
        .map_err(Failure::internal)?
        .ok_or_else(|| Failure::not_found(NO_SUCH_CLIENT))
}

/// The field names an update changes, in the order the audit event lists them. The type is never listed,
/// because it never changes.
fn changed_fields(request: &UpdateClientRequest) -> Vec<&'static str> {
    [
        ("name", request.name.is_some()),
        ("redirect_uris", request.redirect_uris.is_some()),
        ("grant_types", request.grant_types.is_some()),
        ("scopes", request.scopes.is_some()),
        ("skip_consent", request.skip_consent.is_some()),
        (
            "post_logout_redirect_uris",
            request.post_logout_redirect_uris.is_some(),
        ),
        (
            "id_token_signed_response_alg",
            request.id_token_signed_response_alg.is_some(),
        ),
    ]
    .into_iter()
    .filter_map(|(field, present)| present.then_some(field))
    .collect()
}

/// The API view of a stored client. It has no field for the secret hash, so it cannot leak.
fn client_view(row: &ClientRow) -> Result<Client, Failure> {
    Ok(Client {
        target_client_id: row.target_client_id.clone(),
        id: ClientId(row.id.clone()),
        name: row.name.clone(),
        client_type: row.client_type.clone(),
        redirect_uris: json_list(&row.redirect_uris_json)?,
        grant_types: json_list(&row.grant_types_json)?,
        scopes: json_list(&row.scopes_json)?,
        skip_consent: row.skip_consent,
        post_logout_redirect_uris: json_list(&row.post_logout_redirect_uris_json)?,
        id_token_signed_response_alg: row.id_token_signed_response_alg.clone(),
    })
}

fn json_list(text: &str) -> Result<Vec<String>, Failure> {
    serde_json::from_str(text).map_err(Failure::internal)
}

/// A client secret: 32 bytes from the operating system's CSPRNG, unpadded base64url. It is shown once.
fn new_secret() -> String {
    let mut bytes = [0_u8; 32];
    rand::fill(&mut bytes[..]);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// One message for every refused field, each named, so the administrator sees all of them at once.
fn validation_failure(errors: &[FieldError]) -> Failure {
    let message = errors
        .iter()
        .map(|error| format!("{}: {}", error.field, error.message))
        .collect::<Vec<_>>()
        .join("; ");
    Failure::validation(&message)
}

/// Maps a store error from a client write. A conflict keeps the store's fixed message, and a missing row is
/// a 404 for this tenant. A refused administrator authority is 403, with no store detail. Anything else is a
/// storage failure.
fn store_failure(err: StoreError) -> Failure {
    match err {
        StoreError::Conflict(message) => Failure::conflict(&message),
        StoreError::NotFound => Failure::not_found(NO_SUCH_CLIENT),
        other => users::lifecycle_failure(other),
    }
}
