//! Shared service-token policy: the issuance outcome, the machine-caller shape, target eligibility and
//! the strict scope grammar. The transactional order that uses them lives in each backend.

use time::OffsetDateTime;

use super::{
    ClientCredentialCheck, ClientPatch, ClientRow, Revocation, SecretHash, StoreError,
    admits_credential, json_list, valid_scope_token,
};

/// The outcome of an audited client-credentials issuance the store judged under locks. Only
/// [`ServiceIssuance::Issued`] commits its audit event; every other outcome writes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceIssuance {
    /// The audit event was committed after the expiry check under lock. The caller checks remaining
    /// lifetime before constructing a response. Commit does not guarantee network delivery.
    Issued,
    /// The caller is missing, was rotated or deleted, or is not a confidential client. Nothing was
    /// written.
    ClientRefused,
    /// The caller is not a machine caller in its current shape, does not name its own registered
    /// target, or the target is missing or not eligible. Nothing was written.
    Unauthorized,
    /// The requested scope is not a nonempty subset of the caller's allowed scopes in the strict
    /// grammar. Nothing was written.
    InvalidScope,
    /// The requested expiry has passed by the fresh clock read under the locks. Nothing was written.
    Expired,
}

/// Whether a stored secret hash is usable: present and a valid 64-hex [`SecretHash`], so a malformed
/// raw row can never pass as a credential holder.
fn usable_secret_hash(client: &ClientRow) -> bool {
    client
        .secret_hash
        .as_deref()
        .is_some_and(|hex| SecretHash::from_hex(hex).is_ok())
}

/// Whether a client row is a plausible machine caller: a canonical UUID identifier, confidential with
/// a usable secret hash, `client_credentials` as its only grant, a valid non-empty explicit scope
/// allowlist, no consent skip, and no redirect or post-logout registration. A malformed JSON list or
/// credential fails, so an unreadable row can never pass as a machine caller.
pub(super) fn machine_caller_shape(client: &ClientRow) -> bool {
    canonical_uuid(&client.id)
        && client.client_type == "confidential"
        && usable_secret_hash(client)
        && json_list(&client.grant_types_json)
            .is_some_and(|grants| grants == ["client_credentials"])
        && json_list(&client.scopes_json).is_some_and(|scopes| super::valid_service_scopes(&scopes))
        && !client.skip_consent
        && json_list(&client.redirect_uris_json).is_some_and(|uris| uris.is_empty())
        && json_list(&client.post_logout_redirect_uris_json).is_some_and(|uris| uris.is_empty())
}

/// The human grant types this server supports. A target is a human relying party only when every
/// stored grant is one of these, so an unknown-only raw grant cannot qualify.
const HUMAN_GRANTS: [&str; 3] = [
    "authorization_code",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:device_code",
];

/// Whether a confidential row is a human relying party: every stored list parses, the grants are
/// non-empty and all supported human grants, and at least one redirect URI is registered. A malformed
/// row is neither a relying party nor a resource.
fn human_rp_shape(target: &ClientRow) -> bool {
    let Some(grants) = json_list(&target.grant_types_json) else {
        return false;
    };
    let Some(redirects) = json_list(&target.redirect_uris_json) else {
        return false;
    };
    let Some(_scopes) = json_list(&target.scopes_json) else {
        return false;
    };
    let Some(_post_logout) = json_list(&target.post_logout_redirect_uris_json) else {
        return false;
    };
    let rp_grants = !grants.is_empty()
        && grants
            .iter()
            .all(|grant| HUMAN_GRANTS.contains(&grant.as_str()));
    rp_grants && !redirects.is_empty()
}

/// Whether `target` is an eligible service audience for the caller named `caller_id`: a canonical UUID
/// identifier that is not the caller itself and not the built-in CLI client, confidential with a
/// usable secret hash, itself untargeted, and actually a resource-only registration or a human
/// relying party. A malformed row is neither, so it is never an eligible target.
pub(super) fn service_target_eligible(target: &ClientRow, caller_id: &str) -> bool {
    target.id != caller_id
        && target.id != hatid::CLI_CLIENT_ID
        && canonical_uuid(&target.id)
        && target.client_type == "confidential"
        && usable_secret_hash(target)
        && target.target_client_id.is_none()
        && (target.is_resource_only() || human_rp_shape(target))
}

/// Whether `text` is the canonical string form of a UUID: lower-case hyphenated, exactly what parsing
/// it and printing it back produces.
pub(super) fn canonical_uuid(text: &str) -> bool {
    uuid::Uuid::parse_str(text).is_ok_and(|parsed| parsed.to_string() == text)
}

/// The scope a machine token carries: every requested name is a valid scope token, named once, at most
/// 32 names, and within the caller's allowed scopes, joined with single ASCII spaces. The allowed set
/// itself is a valid request. `None` when any part fails, so a request that is not a nonempty subset
/// in the strict grammar is refused whole.
pub(super) fn issued_scope(allowed: &[String], requested: &str) -> Option<String> {
    if requested.is_empty() {
        return None;
    }
    let names: Vec<&str> = requested.split(' ').collect();
    if names.len() > 32 {
        return None;
    }
    let mut granted = Vec::with_capacity(names.len());
    for name in names {
        if !valid_scope_token(name)
            || granted.contains(&name)
            || !allowed.iter().any(|allowed_name| allowed_name == name)
        {
            return None;
        }
        granted.push(name);
    }
    Some(granted.join(" "))
}

/// The audit detail both service token events carry: exactly the caller and the target identifiers, no
/// scope, no JTI and no user.
pub(super) fn service_audit_detail(client_id: &str, target_client_id: &str) -> serde_json::Value {
    serde_json::json!({ "client_id": client_id, "target_client_id": target_client_id })
}

/// Whether `alg` is an ID token algorithm a client may name, spelled exactly. Access tokens are always ES256.
pub(super) fn id_token_alg_supported(alg: &str) -> bool {
    matches!(alg, "ES256" | "RS256")
}

/// Checks forbidden patch field presence against the row locked for the update, before the patch is
/// destructured or applied. A caller may only change its name or scopes; a resource may only rename.
/// Setting a forbidden field to the value it already has is still refused. A malformed raw caller
/// target cannot be patched into shape accidentally.
pub(super) fn service_update_patch_guard(
    current: &ClientRow,
    patch: &ClientPatch,
) -> Result<(), StoreError> {
    if current.target_client_id.is_some() {
        let forbidden = patch.redirect_uris_json.is_some()
            || patch.grant_types_json.is_some()
            || patch.skip_consent.is_some()
            || patch.post_logout_redirect_uris_json.is_some()
            || patch.id_token_signed_response_alg.is_some();
        let current_ok = machine_caller_shape(current)
            && current
                .target_client_id
                .as_deref()
                .is_some_and(|target| canonical_uuid(target) && target != current.id);
        if forbidden || !current_ok {
            return Err(StoreError::Conflict(super::SERVICE_IMMUTABLE.to_owned()));
        }
    } else if current.is_resource_only() {
        let forbidden = patch.redirect_uris_json.is_some()
            || patch.grant_types_json.is_some()
            || patch.scopes_json.is_some()
            || patch.skip_consent.is_some()
            || patch.post_logout_redirect_uris_json.is_some()
            || patch.id_token_signed_response_alg.is_some();
        if forbidden {
            return Err(StoreError::Conflict(super::SERVICE_IMMUTABLE.to_owned()));
        }
    }
    Ok(())
}

/// Refuses a patch that would change a service caller's or a resource's kind, judged on the row read
/// under the update's row lock. A machine caller keeps its exact machine shape, so its grants,
/// redirects, consent flag and target cannot change and a replaced scope list must stay valid; a
/// resource keeps every field but its name; a human client can never become a resource or gain the
/// machine grant, even by a raw patch. Any other row patches as before.
pub(super) fn service_update_guard(
    current: &ClientRow,
    updated: &ClientRow,
) -> Result<(), StoreError> {
    if !id_token_alg_supported(&updated.id_token_signed_response_alg) {
        return Err(StoreError::Conflict(
            super::ID_TOKEN_ALG_UNSUPPORTED.to_owned(),
        ));
    }
    if current.target_client_id.is_some() {
        let keeps_shape = machine_caller_shape(updated)
            && updated.target_client_id == current.target_client_id
            && updated.id_token_signed_response_alg == "ES256"
            && updated
                .target_client_id
                .as_deref()
                .is_some_and(|target| canonical_uuid(target) && target != updated.id);
        if keeps_shape {
            Ok(())
        } else {
            Err(StoreError::Conflict(super::SERVICE_IMMUTABLE.to_owned()))
        }
    } else if current.is_resource_only() {
        let reshaped = updated.client_type != current.client_type
            || updated.target_client_id != current.target_client_id
            || updated.redirect_uris_json != current.redirect_uris_json
            || updated.grant_types_json != current.grant_types_json
            || updated.scopes_json != current.scopes_json
            || updated.skip_consent != current.skip_consent
            || updated.post_logout_redirect_uris_json != current.post_logout_redirect_uris_json
            || updated.id_token_signed_response_alg != current.id_token_signed_response_alg;
        if reshaped || !updated.is_resource_only() {
            Err(StoreError::Conflict(super::SERVICE_IMMUTABLE.to_owned()))
        } else {
            Ok(())
        }
    } else {
        // A human client cannot become a resource, and cannot switch to the machine grant it did not
        // have. A row that already carried it keeps it; a patch that keeps every value is no change.
        let becomes_resource = updated.is_resource_only();
        let switches_to_machine_grant =
            json_list(&updated.grant_types_json).is_some_and(|grants| {
                grants.iter().any(|grant| grant == "client_credentials")
                    && !json_list(&current.grant_types_json).is_some_and(|before| {
                        before.iter().any(|grant| grant == "client_credentials")
                    })
            });
        if becomes_resource || switches_to_machine_grant {
            Err(StoreError::Conflict(super::SERVICE_IMMUTABLE.to_owned()))
        } else {
            Ok(())
        }
    }
}

/// The shared create guard: a client without a target is not a service caller, but a targetless
/// registration that claims the machine grant is refused as an incomplete machine caller. A client
/// that names a target must have the machine caller shape and a canonical, different target identifier;
/// the backend then reads that target under its lock and checks [`service_target_eligible`].
pub(super) fn service_create_caller_guard(client: &ClientRow) -> Result<Option<&str>, StoreError> {
    if !id_token_alg_supported(&client.id_token_signed_response_alg) {
        return Err(StoreError::Conflict(
            super::ID_TOKEN_ALG_UNSUPPORTED.to_owned(),
        ));
    }
    // A machine caller or a resource never signs ID tokens, so it may only store the inert ES256 default.
    if (client.target_client_id.is_some() || client.is_resource_only())
        && client.id_token_signed_response_alg != "ES256"
    {
        return Err(StoreError::Conflict(super::SERVICE_ID_TOKEN_ALG.to_owned()));
    }
    let Some(target_id) = client.target_client_id.as_deref() else {
        let claims_machine_grant = json_list(&client.grant_types_json)
            .is_some_and(|grants| grants.iter().any(|grant| grant == "client_credentials"));
        if claims_machine_grant {
            return Err(StoreError::Conflict(super::SERVICE_CALLER_SHAPE.to_owned()));
        }
        return Ok(None);
    };
    if !machine_caller_shape(client) {
        return Err(StoreError::Conflict(super::SERVICE_CALLER_SHAPE.to_owned()));
    }
    if !canonical_uuid(target_id) || target_id == client.id {
        return Err(StoreError::Conflict(
            super::SERVICE_TARGET_CONFLICT.to_owned(),
        ));
    }
    Ok(Some(target_id))
}

/// The shared issuance caller check before the target row is read: the caller must exist, be
/// confidential and still match the authenticated credential, and be a machine caller in its current
/// shape with this exact immutable canonical target.
pub(super) fn service_issue_caller_guard<'a>(
    caller: Option<&'a ClientRow>,
    credential: ClientCredentialCheck<'_>,
    target_client_id: &str,
) -> Result<&'a ClientRow, ServiceIssuance> {
    let Some(caller) = caller else {
        return Err(ServiceIssuance::ClientRefused);
    };
    if caller.client_type != "confidential" || !admits_credential(caller, credential) {
        return Err(ServiceIssuance::ClientRefused);
    }
    let machine = canonical_uuid(target_client_id)
        && machine_caller_shape(caller)
        && caller.target_client_id.as_deref() == Some(target_client_id);
    if !machine {
        return Err(ServiceIssuance::Unauthorized);
    }
    Ok(caller)
}

/// Whether `scope` is a nonempty subset of the caller's current allowed scopes. Checked after
/// the locked target is known to be eligible, so a missing target wins over an invalid scope.
pub(super) fn service_issue_scope_valid(caller: &ClientRow, scope: &str) -> bool {
    let allowed = json_list(&caller.scopes_json).unwrap_or_default();
    issued_scope(&allowed, scope).is_some()
}

/// The shared revocation pre-write guard. A missing caller is unchanged; a malformed public row or a
/// stale/malformed credential is refused; otherwise the caller must be canonical, confidential with a
/// usable secret hash, and carry its own canonical distinct immutable target equal to the requested
/// audience. Target existence and current allowed scopes are deliberately not checked. The token must
/// still be unexpired at the fresh clock read under the lock.
pub(super) fn service_revoke_guard(
    caller: Option<&ClientRow>,
    credential: ClientCredentialCheck<'_>,
    target_client_id: &str,
    token_expires_at: OffsetDateTime,
    at: OffsetDateTime,
) -> Result<(), Revocation> {
    let Some(caller) = caller else {
        return Err(Revocation::Unchanged);
    };
    if caller.client_type != "confidential"
        || !usable_secret_hash(caller)
        || !admits_credential(caller, credential)
        || !canonical_uuid(&caller.id)
    {
        return Err(Revocation::ClientRefused);
    }
    let own_target = caller
        .target_client_id
        .as_deref()
        .filter(|target| canonical_uuid(target) && *target != caller.id)
        .is_some_and(|target| target == target_client_id);
    if !own_target || token_expires_at <= at {
        return Err(Revocation::Unchanged);
    }
    Ok(())
}
