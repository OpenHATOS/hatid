//! Shared service-client store invariants: locked create, update and issuance policy, owner-only
//! revocation with hashed tombstones, exact secret-free audit events and bounded cleanup. Every
//! shared case runs against SQLite and, when `HATID_TEST_POSTGRES_URL` is set, PostgreSQL.

use std::str::FromStr;
use std::sync::Arc;

use hatid::{ADMINS_GROUP, TenantId, UserId};
use serde_json::json;
use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};
use time::Duration;
use uuid::Uuid;

use super::contract_tests::{
    create_postgres_schema, new_tenant, new_user_in, pg_lock_fixture_with, wait_for_lock_waiters,
};
use super::{
    AdminAuthority, AuditEvent, AuditRow, ClientCredentialCheck, ClientPatch, ClientRow, DynStore,
    PasskeyRow, Revocation, SERVICE_CALLER_SHAPE, SERVICE_IMMUTABLE, SERVICE_TARGET_CONFLICT,
    ServiceIssuance, StoreError, hash_secret, now,
};

fn new_id() -> String {
    Uuid::new_v4().to_string()
}

fn random_secret_hash() -> String {
    hash_secret(&format!("synthetic-service-secret-{}", Uuid::new_v4()))
        .as_str()
        .to_owned()
}

fn credential<'a>(client_id: &'a str, secret_hash: &'a str) -> ClientCredentialCheck<'a> {
    ClientCredentialCheck {
        client_id,
        secret_hash: Some(secret_hash),
    }
}

fn caller(id: &str, secret_hash: &str, target: &str, scopes: &[&str]) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: Some(target.to_owned()),
        id: id.to_owned(),
        name: "Service caller".to_owned(),
        client_type: "confidential".to_owned(),
        secret_hash: Some(secret_hash.to_owned()),
        redirect_uris_json: "[]".to_owned(),
        grant_types_json: json!(["client_credentials"]).to_string(),
        scopes_json: json!(scopes).to_string(),
        skip_consent: false,
        post_logout_redirect_uris_json: "[]".to_owned(),
    }
}

fn resource(id: &str, secret_hash: &str) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: None,
        id: id.to_owned(),
        name: "Resource target".to_owned(),
        client_type: "confidential".to_owned(),
        secret_hash: Some(secret_hash.to_owned()),
        redirect_uris_json: "[]".to_owned(),
        grant_types_json: "[]".to_owned(),
        scopes_json: "[]".to_owned(),
        skip_consent: false,
        post_logout_redirect_uris_json: "[]".to_owned(),
    }
}

fn human_rp(id: &str, secret_hash: &str) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: None,
        id: id.to_owned(),
        name: "Human relying party".to_owned(),
        client_type: "confidential".to_owned(),
        secret_hash: Some(secret_hash.to_owned()),
        redirect_uris_json: json!(["https://rp.example/callback"]).to_string(),
        grant_types_json: json!(["authorization_code", "refresh_token"]).to_string(),
        scopes_json: json!(["openid", "profile"]).to_string(),
        skip_consent: false,
        post_logout_redirect_uris_json: json!(["https://rp.example/bye"]).to_string(),
    }
}

fn audit(action: &str, client_id: &str) -> AuditEvent {
    AuditEvent {
        actor: None,
        action: action.to_owned(),
        detail: json!({ "client_id": client_id }),
    }
}

fn admin_audit(actor: &UserId, action: &str, client_id: &str) -> AuditEvent {
    AuditEvent {
        actor: Some(actor.clone()),
        action: action.to_owned(),
        detail: json!({ "client_id": client_id }),
    }
}

async fn audit_total(store: &DynStore, tenant: &TenantId) -> usize {
    store.list_audit(tenant).await.expect("list audit").len()
}

async fn events(store: &DynStore, tenant: &TenantId, action: &str) -> Vec<AuditRow> {
    store
        .list_audit(tenant)
        .await
        .expect("list audit")
        .into_iter()
        .filter(|row| row.action == action)
        .collect()
}

fn assert_exact_service_detail(row: &AuditRow, client_id: &str, target_client_id: &str) {
    assert!(row.actor.is_none(), "the service audit event has no actor");
    assert!(
        row.detail == json!({ "client_id": client_id, "target_client_id": target_client_id }),
        "the service audit detail is exactly the caller and target identifiers"
    );
}

async fn seed_resource(store: &DynStore, tenant: &TenantId) -> (String, String) {
    let id = new_id();
    let secret = random_secret_hash();
    store
        .create_client_audited(tenant, resource(&id, &secret), audit("client.create", &id))
        .await
        .expect("create resource target");
    (id, secret)
}

async fn enrolled_admin(
    store: &DynStore,
    tenant: &TenantId,
    username: &str,
) -> (UserId, AdminAuthority) {
    let user = new_user_in(store, tenant, username).await;
    store
        .add_passkey(
            tenant,
            PasskeyRow {
                id: Uuid::new_v4(),
                user_id: user.id.clone(),
                credential_id: format!("synthetic-credential-{}", Uuid::new_v4()),
                passkey_json: "{}".to_owned(),
                name: "Synthetic passkey".to_owned(),
                created_at: now(),
                last_used_at: None,
            },
        )
        .await
        .expect("add passkey");
    let group = store
        .ensure_group(tenant, ADMINS_GROUP)
        .await
        .expect("ensure admins group");
    store
        .add_member(&group, &user.id)
        .await
        .expect("add administrator membership");
    (
        user.id.clone(),
        AdminAuthority {
            admin: user.id,
            access_generation: 0,
            session: None,
            access: None,
        },
    )
}

async fn assert_create_conflict(
    store: &DynStore,
    tenant: &TenantId,
    row: ClientRow,
    expected: &str,
) {
    let id = row.id.clone();
    let before = audit_total(store, tenant).await;
    let outcome = store
        .create_client_audited(tenant, row, audit("client.create", &id))
        .await;
    assert!(
        matches!(outcome, Err(StoreError::Conflict(ref message)) if message == expected),
        "the creation is refused with the expected conflict"
    );
    assert!(
        store.get_client(tenant, &id).await.expect("get").is_none(),
        "a refused creation stores no client"
    );
    assert_eq!(
        audit_total(store, tenant).await,
        before,
        "a refused creation writes no audit event"
    );
}

async fn assert_update_conflict(
    store: &DynStore,
    tenant: &TenantId,
    client_id: &str,
    patch: ClientPatch,
    expected: &str,
) {
    let before = events(store, tenant, "client.update").await.len();
    let outcome = store
        .update_client_audited(tenant, client_id, patch, audit("client.update", client_id))
        .await;
    assert!(
        matches!(outcome, Err(StoreError::Conflict(ref message)) if message == expected),
        "the update is refused with the expected conflict"
    );
    assert_eq!(
        events(store, tenant, "client.update").await.len(),
        before,
        "a refused update writes no audit event"
    );
}

#[derive(Clone)]
struct ServiceFixture {
    tenant: TenantId,
    target_id: String,
    caller_id: String,
    secret_hash: String,
}

async fn service_fixture(store: &DynStore) -> ServiceFixture {
    let tenant = new_tenant(store, "default").await;
    let (target_id, _) = seed_resource(store, &tenant.id).await;
    let caller_id = new_id();
    let secret_hash = random_secret_hash();
    store
        .create_client_audited(
            &tenant.id,
            caller(
                &caller_id,
                &secret_hash,
                &target_id,
                &["api:read", "api:write"],
            ),
            audit("client.create", &caller_id),
        )
        .await
        .expect("create caller");
    ServiceFixture {
        tenant: tenant.id,
        target_id,
        caller_id,
        secret_hash,
    }
}

async fn create_plain_resource(store: &DynStore, tenant: &TenantId) -> String {
    let id = new_id();
    store
        .create_client_audited(
            tenant,
            resource(&id, &random_secret_hash()),
            audit("client.create", &id),
        )
        .await
        .expect("create resource");
    id
}

async fn create_plain_human(store: &DynStore, tenant: &TenantId) -> String {
    let id = new_id();
    store
        .create_client_audited(
            tenant,
            human_rp(&id, &random_secret_hash()),
            audit("client.create", &id),
        )
        .await
        .expect("create human relying party");
    id
}

async fn service_creation_accepts_eligible_targets(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let resource_id = create_plain_resource(&store, &tenant.id).await;
    let human_id = create_plain_human(&store, &tenant.id).await;
    for target_id in [&resource_id, &human_id] {
        let caller_id = new_id();
        store
            .create_client_audited(
                &tenant.id,
                caller(&caller_id, &random_secret_hash(), target_id, &["api:read"]),
                audit("client.create", &caller_id),
            )
            .await
            .expect("a valid service caller is registered");
        let stored = store
            .get_client(&tenant.id, &caller_id)
            .await
            .expect("get")
            .expect("the caller is stored");
        assert!(
            stored.target_client_id.as_deref() == Some(target_id.as_str()),
            "the immutable target is stored"
        );
    }
    let ordinary_id = create_plain_human(&store, &tenant.id).await;
    assert!(
        store
            .get_client(&tenant.id, &ordinary_id)
            .await
            .expect("get")
            .is_some(),
        "ordinary human client creation is unchanged"
    );
}

async fn service_admin_creation_enforces_same_locked_policy(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let target_id = create_plain_resource(&store, &tenant.id).await;
    let (admin_id, authority) = enrolled_admin(&store, &tenant.id, "root").await;
    let caller_id = new_id();
    store
        .create_client_audited_for_admin(
            &tenant.id,
            caller(&caller_id, &random_secret_hash(), &target_id, &["api:read"]),
            &authority,
            admin_audit(&admin_id, "client.create", &caller_id),
        )
        .await
        .expect("an administrator creates a valid service caller");
    for row in [
        caller(&new_id(), &random_secret_hash(), &new_id(), &["api:read"]),
        {
            let id = new_id();
            let mut row = resource(&id, &random_secret_hash());
            row.grant_types_json = json!(["client_credentials"]).to_string();
            row.scopes_json = json!(["api:read"]).to_string();
            row
        },
    ] {
        let id = row.id.clone();
        let before = audit_total(&store, &tenant.id).await;
        let refused = store
            .create_client_audited_for_admin(
                &tenant.id,
                row,
                &authority,
                admin_audit(&admin_id, "client.create", &id),
            )
            .await;
        assert!(
            matches!(refused, Err(StoreError::Conflict(_))),
            "the administrator path refuses an ineligible or malformed caller"
        );
        assert!(
            store
                .get_client(&tenant.id, &id)
                .await
                .expect("get")
                .is_none(),
            "the refused administrator create stores no client"
        );
        assert_eq!(
            audit_total(&store, &tenant.id).await,
            before,
            "the refused administrator create writes no audit event"
        );
    }
}

async fn service_creation_refuses_bad_caller_shape(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let target = create_plain_resource(&store, &tenant.id).await;
    let bad_hash = {
        let id = new_id();
        let mut row = caller(&id, "not-a-64-hex-digest", &target, &["api:read"]);
        row.secret_hash = Some("not-a-64-hex-digest".to_owned());
        row
    };
    assert_create_conflict(&store, &tenant.id, bad_hash, SERVICE_CALLER_SHAPE).await;
    let targetless_machine = {
        let id = new_id();
        let mut row = resource(&id, &random_secret_hash());
        row.grant_types_json = json!(["client_credentials"]).to_string();
        row.scopes_json = json!(["api:read"]).to_string();
        row
    };
    assert_create_conflict(&store, &tenant.id, targetless_machine, SERVICE_CALLER_SHAPE).await;
    let mut rows = vec![
        caller(
            "not-a-canonical-uuid",
            &random_secret_hash(),
            &target,
            &["api:read"],
        ),
        caller(&new_id(), &random_secret_hash(), &target, &[]),
        caller(&new_id(), &random_secret_hash(), &target, &["openid"]),
    ];
    let mut wrong_grants = caller(&new_id(), &random_secret_hash(), &target, &["api:read"]);
    wrong_grants.grant_types_json = json!(["authorization_code", "refresh_token"]).to_string();
    rows.push(wrong_grants);
    let mut redirects = caller(&new_id(), &random_secret_hash(), &target, &["api:read"]);
    redirects.redirect_uris_json = json!(["https://caller.example/cb"]).to_string();
    rows.push(redirects);
    let mut consent = caller(&new_id(), &random_secret_hash(), &target, &["api:read"]);
    consent.skip_consent = true;
    rows.push(consent);
    let mut post_logout = caller(&new_id(), &random_secret_hash(), &target, &["api:read"]);
    post_logout.post_logout_redirect_uris_json = json!(["https://caller.example/bye"]).to_string();
    rows.push(post_logout);
    for row in rows {
        assert_create_conflict(&store, &tenant.id, row, SERVICE_CALLER_SHAPE).await;
    }
}

async fn service_creation_refuses_missing_self_and_noncanonical_targets(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let missing = new_id();
    let self_target = new_id();
    for (row, label) in [
        (
            caller(&new_id(), &random_secret_hash(), &missing, &["api:read"]),
            "missing target",
        ),
        (
            caller(
                &self_target,
                &random_secret_hash(),
                &self_target,
                &["api:read"],
            ),
            "self target",
        ),
        (
            caller(
                &new_id(),
                &random_secret_hash(),
                "synthetic-target",
                &["api:read"],
            ),
            "noncanonical target",
        ),
    ] {
        assert!(
            row.target_client_id.is_some(),
            "{label} fixture carries a target"
        );
        assert_create_conflict(&store, &tenant.id, row, SERVICE_TARGET_CONFLICT).await;
    }
}

async fn service_creation_refuses_ineligible_target_rows(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let anchor = create_plain_resource(&store, &tenant.id).await;
    let public_id = new_id();
    let mut public = human_rp(&public_id, &random_secret_hash());
    public.client_type = "public".to_owned();
    public.secret_hash = None;
    let bad_secret_id = new_id();
    let mut bad_secret = human_rp(&bad_secret_id, &random_secret_hash());
    bad_secret.secret_hash = Some("short".to_owned());
    let malformed_id = new_id();
    let mut malformed = human_rp(&malformed_id, &random_secret_hash());
    malformed.post_logout_redirect_uris_json = "[null]".to_owned();
    let machine_id = new_id();
    let machine = caller(&machine_id, &random_secret_hash(), &anchor, &["api:read"]);
    for row in [public, bad_secret, malformed, machine] {
        let target_id = row.id.clone();
        store
            .upsert_client(&tenant.id, row)
            .await
            .expect("raw target fixture");
        let candidate = caller(&new_id(), &random_secret_hash(), &target_id, &["api:read"]);
        assert_create_conflict(&store, &tenant.id, candidate, SERVICE_TARGET_CONFLICT).await;
    }
    store
        .upsert_client(
            &tenant.id,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                id: hatid::CLI_CLIENT_ID.to_owned(),
                ..resource(hatid::CLI_CLIENT_ID, &random_secret_hash())
            },
        )
        .await
        .expect("raw built-in target");
    let cli_candidate = caller(
        &new_id(),
        &random_secret_hash(),
        hatid::CLI_CLIENT_ID,
        &["api:read"],
    );
    assert_create_conflict(&store, &tenant.id, cli_candidate, SERVICE_TARGET_CONFLICT).await;
}

async fn service_creation_refuses_cross_tenant_target(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let other = new_tenant(&store, "other").await;
    let (other_target_id, _) = seed_resource(&store, &other.id).await;
    let row = caller(
        &new_id(),
        &random_secret_hash(),
        &other_target_id,
        &["api:read"],
    );
    assert_create_conflict(&store, &tenant.id, row, SERVICE_TARGET_CONFLICT).await;
}

async fn service_resource_update_only_renames(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let target_id = create_plain_resource(&store, &tenant.id).await;
    store
        .update_client_audited(
            &tenant.id,
            &target_id,
            ClientPatch {
                id_token_signed_response_alg: None,
                name: Some("Renamed resource".to_owned()),
                ..ClientPatch::default()
            },
            audit("client.update", &target_id),
        )
        .await
        .expect("rename resource");
    let patches = [
        ClientPatch {
            id_token_signed_response_alg: None,
            scopes_json: Some(json!(["api:read"]).to_string()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            grant_types_json: Some(json!(["authorization_code"]).to_string()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            redirect_uris_json: Some(json!(["https://resource.example/cb"]).to_string()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            skip_consent: Some(true),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            post_logout_redirect_uris_json: Some(
                json!(["https://resource.example/bye"]).to_string(),
            ),
            ..ClientPatch::default()
        },
    ];
    for patch in patches {
        assert_update_conflict(&store, &tenant.id, &target_id, patch, SERVICE_IMMUTABLE).await;
    }
    let row = store
        .get_client(&tenant.id, &target_id)
        .await
        .expect("get")
        .expect("resource exists");
    assert!(
        row.is_resource_only() && row.name == "Renamed resource",
        "the resource keeps its shape and accepted rename"
    );
}

async fn service_caller_update_keeps_shape_and_target(store: DynStore) {
    let fixture = service_fixture(&store).await;
    store
        .update_client_audited(
            &fixture.tenant,
            &fixture.caller_id,
            ClientPatch {
                id_token_signed_response_alg: None,
                name: Some("Renamed caller".to_owned()),
                scopes_json: Some(json!(["api:read"]).to_string()),
                ..ClientPatch::default()
            },
            audit("client.update", &fixture.caller_id),
        )
        .await
        .expect("rename caller and shrink scopes");
    let row = store
        .get_client(&fixture.tenant, &fixture.caller_id)
        .await
        .expect("get")
        .expect("caller exists");
    assert!(
        row.target_client_id.as_deref() == Some(fixture.target_id.as_str())
            && row.name == "Renamed caller",
        "the caller keeps its immutable target across name and scope updates"
    );
    let patches = vec![
        ClientPatch {
            id_token_signed_response_alg: None,
            grant_types_json: Some(json!(["client_credentials", "authorization_code"]).to_string()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            redirect_uris_json: Some(json!(["https://caller.example/cb"]).to_string()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            skip_consent: Some(true),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            post_logout_redirect_uris_json: Some(json!(["https://caller.example/bye"]).to_string()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            scopes_json: Some("[]".to_owned()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            scopes_json: Some(json!(["api:read", "api:read"]).to_string()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            scopes_json: Some(json!(["openid"]).to_string()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            scopes_json: Some(json!(["hatid:admin"]).to_string()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            scopes_json: Some(json!(["api: read"]).to_string()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            scopes_json: Some(json!(["API:read"]).to_string()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            scopes_json: Some(
                json!((0..33).map(|index| format!("s{index}")).collect::<Vec<_>>()).to_string(),
            ),
            ..ClientPatch::default()
        },
    ];
    for patch in patches {
        assert_update_conflict(
            &store,
            &fixture.tenant,
            &fixture.caller_id,
            patch,
            SERVICE_IMMUTABLE,
        )
        .await;
    }
}

async fn service_update_refuses_raw_malformed_target(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let id = new_id();
    store
        .upsert_client(
            &tenant.id,
            caller(
                &id,
                &random_secret_hash(),
                "not-a-canonical-uuid",
                &["api:read"],
            ),
        )
        .await
        .expect("raw malformed caller");
    assert_update_conflict(
        &store,
        &tenant.id,
        &id,
        ClientPatch {
            id_token_signed_response_alg: None,
            name: Some("Should not apply".to_owned()),
            ..ClientPatch::default()
        },
        SERVICE_IMMUTABLE,
    )
    .await;
}

async fn service_human_patches_preserved_and_kind_changes_refused(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let human_id = create_plain_human(&store, &tenant.id).await;
    store
        .update_client_audited(
            &tenant.id,
            &human_id,
            ClientPatch {
                id_token_signed_response_alg: None,
                grant_types_json: Some("[]".to_owned()),
                ..ClientPatch::default()
            },
            audit("client.update", &human_id),
        )
        .await
        .expect("ordinary human grant removal is preserved");
    let to_resource = ClientPatch {
        id_token_signed_response_alg: None,
        redirect_uris_json: Some("[]".to_owned()),
        grant_types_json: Some("[]".to_owned()),
        scopes_json: Some("[]".to_owned()),
        post_logout_redirect_uris_json: Some("[]".to_owned()),
        skip_consent: Some(false),
        ..ClientPatch::default()
    };
    let to_machine = ClientPatch {
        id_token_signed_response_alg: None,
        grant_types_json: Some(json!(["client_credentials"]).to_string()),
        ..ClientPatch::default()
    };
    for patch in [to_resource, to_machine] {
        assert_update_conflict(&store, &tenant.id, &human_id, patch, SERVICE_IMMUTABLE).await;
    }
}

async fn service_admin_update_enforces_same_invariants(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let target_id = create_plain_resource(&store, &tenant.id).await;
    let caller_id = new_id();
    store
        .create_client_audited(
            &tenant.id,
            caller(&caller_id, &random_secret_hash(), &target_id, &["api:read"]),
            audit("client.create", &caller_id),
        )
        .await
        .expect("create caller");
    let (admin_id, authority) = enrolled_admin(&store, &tenant.id, "root").await;
    let refusal = store
        .update_client_audited_for_admin(
            &tenant.id,
            &target_id,
            ClientPatch {
                id_token_signed_response_alg: None,
                scopes_json: Some(json!(["api:read"]).to_string()),
                ..ClientPatch::default()
            },
            &authority,
            admin_audit(&admin_id, "client.update", &target_id),
        )
        .await;
    assert!(
        matches!(refusal, Err(StoreError::Conflict(ref message)) if message == SERVICE_IMMUTABLE),
        "the administrator update path refuses a resource scope edit"
    );
    store
        .update_client_audited_for_admin(
            &tenant.id,
            &caller_id,
            ClientPatch {
                id_token_signed_response_alg: None,
                name: Some("Admin renamed caller".to_owned()),
                ..ClientPatch::default()
            },
            &authority,
            admin_audit(&admin_id, "client.update", &caller_id),
        )
        .await
        .expect("an administrator renames the caller");
}

async fn service_issuance_issues_subset_and_full_allowlist(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let cred = credential(&fixture.caller_id, &fixture.secret_hash);
    let future = now() + Duration::minutes(5);
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                cred,
                &fixture.target_id,
                "api:read",
                future,
            )
            .await
            .expect("issue"),
        ServiceIssuance::Issued
    );
    let issued = events(&store, &fixture.tenant, "token.service_issued").await;
    assert_eq!(issued.len(), 1, "one issuance event");
    assert_exact_service_detail(&issued[0], &fixture.caller_id, &fixture.target_id);
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                cred,
                &fixture.target_id,
                "api:read api:write",
                future,
            )
            .await
            .expect("issue full allowlist"),
        ServiceIssuance::Issued
    );
    assert_eq!(
        events(&store, &fixture.tenant, "token.service_issued")
            .await
            .len(),
        2,
        "the full allowed set is an allowed request"
    );
}

async fn service_issuance_refuses_invalid_scopes(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let cred = credential(&fixture.caller_id, &fixture.secret_hash);
    let future = now() + Duration::minutes(5);
    let too_many = (0..33)
        .map(|index| format!("s{index}"))
        .collect::<Vec<_>>()
        .join(" ");
    for scope in [
        "",
        "api:read api:write extra",
        "api:read  api:write",
        " api:read",
        "api:read ",
        "api:read\tapi:write",
        "api:read api:read",
        "openid",
        "hatid:admin",
        too_many.as_str(),
    ] {
        assert_eq!(
            store
                .issue_service_token_audited(
                    &fixture.tenant,
                    cred,
                    &fixture.target_id,
                    scope,
                    future,
                )
                .await
                .expect("judge scope"),
            ServiceIssuance::InvalidScope
        );
    }
    assert!(
        events(&store, &fixture.tenant, "token.service_issued")
            .await
            .is_empty(),
        "refused scopes write no event"
    );
}

async fn service_issuance_refuses_wrong_target_and_expiry(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let cred = credential(&fixture.caller_id, &fixture.secret_hash);
    let future = now() + Duration::minutes(5);
    let other_target = create_plain_resource(&store, &fixture.tenant).await;
    assert_eq!(
        store
            .issue_service_token_audited(&fixture.tenant, cred, &other_target, "api:read", future,)
            .await
            .expect("wrong target"),
        ServiceIssuance::Unauthorized
    );
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                cred,
                "not-a-canonical-uuid",
                "api:read",
                future,
            )
            .await
            .expect("noncanonical target"),
        ServiceIssuance::Unauthorized
    );
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                cred,
                &fixture.target_id,
                "api:read",
                now() - Duration::seconds(1),
            )
            .await
            .expect("expired"),
        ServiceIssuance::Expired
    );
    assert!(
        events(&store, &fixture.tenant, "token.service_issued")
            .await
            .is_empty(),
        "unauthorized and expired attempts write no event"
    );
}

async fn service_issuance_tracks_rotation_and_scope_shrink(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let old_cred = credential(&fixture.caller_id, &fixture.secret_hash);
    let future = now() + Duration::minutes(5);
    let rotated_hash = random_secret_hash();
    store
        .rotate_client_secret_audited(
            &fixture.tenant,
            &fixture.caller_id,
            &super::SecretHash::from_hex(&rotated_hash).expect("valid digest"),
            audit("client.secret.rotate", &fixture.caller_id),
        )
        .await
        .expect("rotate caller");
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                old_cred,
                &fixture.target_id,
                "api:read",
                future,
            )
            .await
            .expect("stale credential"),
        ServiceIssuance::ClientRefused
    );
    let fresh = credential(&fixture.caller_id, &rotated_hash);
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                fresh,
                &fixture.target_id,
                "api:read",
                future,
            )
            .await
            .expect("fresh credential"),
        ServiceIssuance::Issued
    );
    store
        .update_client_audited(
            &fixture.tenant,
            &fixture.caller_id,
            ClientPatch {
                id_token_signed_response_alg: None,
                scopes_json: Some(json!(["api:read"]).to_string()),
                ..ClientPatch::default()
            },
            audit("client.update", &fixture.caller_id),
        )
        .await
        .expect("shrink caller");
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                fresh,
                &fixture.target_id,
                "api:read api:write",
                future,
            )
            .await
            .expect("removed scope"),
        ServiceIssuance::InvalidScope
    );
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                fresh,
                &fixture.target_id,
                "api:read",
                future,
            )
            .await
            .expect("remaining scope"),
        ServiceIssuance::Issued
    );
}

async fn service_issuance_refuses_bad_raw_callers(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let future = now() + Duration::minutes(5);
    let public_id = new_id();
    let mut public = human_rp(&public_id, &random_secret_hash());
    public.client_type = "public".to_owned();
    public.secret_hash = None;
    public.target_client_id = Some(fixture.target_id.clone());
    store
        .upsert_client(&fixture.tenant, public)
        .await
        .expect("raw public caller");
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                ClientCredentialCheck {
                    client_id: &public_id,
                    secret_hash: None,
                },
                &fixture.target_id,
                "api:read",
                future,
            )
            .await
            .expect("public caller"),
        ServiceIssuance::ClientRefused
    );
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                credential(&new_id(), &random_secret_hash()),
                &fixture.target_id,
                "api:read",
                future,
            )
            .await
            .expect("missing caller"),
        ServiceIssuance::ClientRefused
    );
    let malformed_id = new_id();
    let malformed_secret = "not-a-64-hex-digest";
    let mut malformed = caller(
        &malformed_id,
        malformed_secret,
        &fixture.target_id,
        &["api:read"],
    );
    malformed.secret_hash = Some(malformed_secret.to_owned());
    store
        .upsert_client(&fixture.tenant, malformed)
        .await
        .expect("raw malformed caller");
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                credential(&malformed_id, malformed_secret),
                &fixture.target_id,
                "api:read",
                future,
            )
            .await
            .expect("malformed caller hash"),
        ServiceIssuance::Unauthorized
    );
    store
        .delete_client_audited(
            &fixture.tenant,
            &fixture.caller_id,
            audit("client.delete", &fixture.caller_id),
        )
        .await
        .expect("delete caller");
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                credential(&fixture.caller_id, &fixture.secret_hash),
                &fixture.target_id,
                "api:read",
                future,
            )
            .await
            .expect("deleted caller"),
        ServiceIssuance::ClientRefused
    );
}

async fn service_issuance_requires_current_eligible_target(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let cred = credential(&fixture.caller_id, &fixture.secret_hash);
    let future = now() + Duration::minutes(5);
    store
        .delete_client_audited(
            &fixture.tenant,
            &fixture.target_id,
            audit("client.delete", &fixture.target_id),
        )
        .await
        .expect("delete target");
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                cred,
                &fixture.target_id,
                "api:read",
                future,
            )
            .await
            .expect("missing target"),
        ServiceIssuance::Unauthorized
    );
    let recreated_id = create_plain_resource(&store, &fixture.tenant).await;
    assert_eq!(
        store
            .issue_service_token_audited(&fixture.tenant, cred, &recreated_id, "api:read", future,)
            .await
            .expect("retarget attempt"),
        ServiceIssuance::Unauthorized
    );
    assert!(
        events(&store, &fixture.tenant, "token.service_issued")
            .await
            .is_empty(),
        "missing, recreated and retargeted attempts write no event"
    );
}

async fn service_issuance_refuses_cross_tenant_target(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let other = new_tenant(&store, "other").await;
    let (other_target_id, _) = seed_resource(&store, &other.id).await;
    let cross_id = new_id();
    let cross_secret = random_secret_hash();
    store
        .upsert_client(
            &fixture.tenant,
            caller(&cross_id, &cross_secret, &other_target_id, &["api:read"]),
        )
        .await
        .expect("raw cross-tenant caller");
    assert_eq!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                credential(&cross_id, &cross_secret),
                &other_target_id,
                "api:read",
                now() + Duration::minutes(5),
            )
            .await
            .expect("cross-tenant target"),
        ServiceIssuance::Unauthorized
    );
}

async fn service_issuance_accepts_human_rp_target(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let human_id = create_plain_human(&store, &tenant.id).await;
    let caller_id = new_id();
    let secret_hash = random_secret_hash();
    store
        .create_client_audited(
            &tenant.id,
            caller(&caller_id, &secret_hash, &human_id, &["api:read"]),
            audit("client.create", &caller_id),
        )
        .await
        .expect("create caller to human target");
    assert_eq!(
        store
            .issue_service_token_audited(
                &tenant.id,
                credential(&caller_id, &secret_hash),
                &human_id,
                "api:read",
                now() + Duration::minutes(5),
            )
            .await
            .expect("issue to human target"),
        ServiceIssuance::Issued
    );
}

async fn service_revocation_records_owner_tombstone_and_exact_audit(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let cred = credential(&fixture.caller_id, &fixture.secret_hash);
    let other_target = create_plain_resource(&store, &fixture.tenant).await;
    let token_expires = now() + Duration::minutes(5);
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                cred,
                &other_target,
                "synthetic-jti-wrong-target",
                token_expires,
            )
            .await
            .expect("wrong target"),
        Revocation::Unchanged
    );
    assert!(
        !store
            .service_token_revoked(
                &fixture.tenant,
                &fixture.caller_id,
                "synthetic-jti-wrong-target",
                now(),
            )
            .await
            .expect("read")
    );
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                cred,
                &fixture.target_id,
                "synthetic-jti-one",
                token_expires,
            )
            .await
            .expect("revoke"),
        Revocation::Revoked
    );
    let revoked = events(&store, &fixture.tenant, "token.access_revoked").await;
    assert_eq!(revoked.len(), 1, "one service revocation event");
    assert_exact_service_detail(&revoked[0], &fixture.caller_id, &fixture.target_id);
    assert!(
        store
            .service_token_revoked(
                &fixture.tenant,
                &fixture.caller_id,
                "synthetic-jti-one",
                now(),
            )
            .await
            .expect("revoked"),
        "the live tombstone revokes the JTI"
    );
    assert!(
        !store
            .service_token_revoked(
                &fixture.tenant,
                &fixture.caller_id,
                "synthetic-jti-one",
                token_expires + Duration::seconds(1),
            )
            .await
            .expect("expired tombstone"),
        "the tombstone does not outlive the token"
    );
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                cred,
                &fixture.target_id,
                "synthetic-jti-one",
                token_expires,
            )
            .await
            .expect("repeat"),
        Revocation::Unchanged
    );
    assert_eq!(
        events(&store, &fixture.tenant, "token.access_revoked")
            .await
            .len(),
        1,
        "a repeated revocation writes no second event"
    );
}

async fn service_revocation_is_tenant_scoped(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let cred = credential(&fixture.caller_id, &fixture.secret_hash);
    let token_expires = now() + Duration::minutes(5);
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                cred,
                &fixture.target_id,
                "synthetic-jti-one",
                token_expires,
            )
            .await
            .expect("revoke"),
        Revocation::Revoked
    );
    let other_tenant = new_tenant(&store, "other").await;
    assert!(
        !store
            .service_token_revoked(
                &other_tenant.id,
                &fixture.caller_id,
                "synthetic-jti-one",
                now(),
            )
            .await
            .expect("other tenant"),
        "another tenant does not see the tombstone"
    );
}

async fn service_revocation_refuses_expired_and_malformed_principals(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let cred = credential(&fixture.caller_id, &fixture.secret_hash);
    let token_expires = now() + Duration::minutes(5);
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                cred,
                &fixture.target_id,
                "synthetic-jti-expired-token",
                now() - Duration::seconds(1),
            )
            .await
            .expect("expired token"),
        Revocation::Unchanged
    );
    let public_id = new_id();
    let mut public = human_rp(&public_id, &random_secret_hash());
    public.client_type = "public".to_owned();
    public.secret_hash = None;
    public.target_client_id = Some(fixture.target_id.clone());
    store
        .upsert_client(&fixture.tenant, public)
        .await
        .expect("raw public target caller");
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                ClientCredentialCheck {
                    client_id: &public_id,
                    secret_hash: None,
                },
                &fixture.target_id,
                "synthetic-jti-public",
                token_expires,
            )
            .await
            .expect("public no-proof revoke"),
        Revocation::ClientRefused
    );
    let malformed_id = new_id();
    let malformed_secret = "not-a-64-hex-digest";
    let mut malformed = caller(
        &malformed_id,
        malformed_secret,
        &fixture.target_id,
        &["api:read"],
    );
    malformed.secret_hash = Some(malformed_secret.to_owned());
    store
        .upsert_client(&fixture.tenant, malformed)
        .await
        .expect("raw malformed caller");
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                credential(&malformed_id, malformed_secret),
                &fixture.target_id,
                "synthetic-jti-malformed",
                token_expires,
            )
            .await
            .expect("malformed credential revoke"),
        Revocation::ClientRefused
    );
    for jti in [
        "synthetic-jti-expired-token",
        "synthetic-jti-public",
        "synthetic-jti-malformed",
    ] {
        assert!(
            !store
                .service_token_revoked(&fixture.tenant, &public_id, jti, now())
                .await
                .expect("public not revoked")
                && !store
                    .service_token_revoked(&fixture.tenant, &malformed_id, jti, now())
                    .await
                    .expect("malformed not revoked"),
            "malformed or expired principals write no tombstones"
        );
    }
    assert!(
        events(&store, &fixture.tenant, "token.access_revoked")
            .await
            .is_empty(),
        "refused revocations write no audit event"
    );
}

async fn service_revocation_refuses_noncanonical_and_self_target_principals(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let token_expires = now() + Duration::minutes(5);
    let noncanonical_id = "not-a-canonical-caller";
    let noncanonical_secret = random_secret_hash();
    store
        .upsert_client(
            &fixture.tenant,
            caller(
                noncanonical_id,
                &noncanonical_secret,
                &fixture.target_id,
                &["api:read"],
            ),
        )
        .await
        .expect("raw noncanonical caller");
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                credential(noncanonical_id, &noncanonical_secret),
                &fixture.target_id,
                "synthetic-jti-noncanonical",
                token_expires,
            )
            .await
            .expect("noncanonical caller revoke"),
        Revocation::ClientRefused
    );
    let self_id = new_id();
    let self_secret = random_secret_hash();
    store
        .upsert_client(
            &fixture.tenant,
            caller(&self_id, &self_secret, &self_id, &["api:read"]),
        )
        .await
        .expect("raw self-target caller");
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                credential(&self_id, &self_secret),
                &fixture.target_id,
                "synthetic-jti-self-target",
                token_expires,
            )
            .await
            .expect("self-target caller revoke"),
        Revocation::Unchanged
    );
    for jti in ["synthetic-jti-noncanonical", "synthetic-jti-self-target"] {
        assert!(
            !store
                .service_token_revoked(&fixture.tenant, noncanonical_id, jti, now())
                .await
                .expect("noncanonical not revoked")
                && !store
                    .service_token_revoked(&fixture.tenant, &self_id, jti, now())
                    .await
                    .expect("self not revoked"),
            "malformed principals write no tombstones"
        );
    }
    assert!(
        events(&store, &fixture.tenant, "token.access_revoked")
            .await
            .is_empty(),
        "refused revocations write no audit event"
    );
}

async fn service_revocation_is_scoped_to_owner_and_credential(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let token_expires = now() + Duration::minutes(5);
    let peer_id = new_id();
    let peer_hash = random_secret_hash();
    store
        .create_client_audited(
            &fixture.tenant,
            caller(&peer_id, &peer_hash, &fixture.target_id, &["api:read"]),
            audit("client.create", &peer_id),
        )
        .await
        .expect("create peer caller");
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                credential(&peer_id, &peer_hash),
                &fixture.target_id,
                "synthetic-jti-peer",
                token_expires,
            )
            .await
            .expect("peer revoke"),
        Revocation::Revoked
    );
    assert!(
        !store
            .service_token_revoked(
                &fixture.tenant,
                &fixture.caller_id,
                "synthetic-jti-peer",
                now()
            )
            .await
            .expect("caller not revoked"),
        "a peer's tombstone does not revoke another caller's JTI"
    );
    assert!(
        store
            .service_token_revoked(&fixture.tenant, &peer_id, "synthetic-jti-peer", now())
            .await
            .expect("peer revoked"),
        "the peer's own tombstone is recorded"
    );
    let rotated_hash = random_secret_hash();
    store
        .rotate_client_secret_audited(
            &fixture.tenant,
            &fixture.caller_id,
            &super::SecretHash::from_hex(&rotated_hash).expect("valid digest"),
            audit("client.secret.rotate", &fixture.caller_id),
        )
        .await
        .expect("rotate caller");
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                credential(&fixture.caller_id, &fixture.secret_hash),
                &fixture.target_id,
                "synthetic-jti-stale",
                token_expires,
            )
            .await
            .expect("stale credential"),
        Revocation::ClientRefused
    );
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                credential(&fixture.caller_id, &rotated_hash),
                &fixture.target_id,
                "synthetic-jti-fresh",
                token_expires,
            )
            .await
            .expect("fresh credential"),
        Revocation::Revoked
    );
}

async fn service_revocation_survives_scope_and_target_deletion(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let rotated_hash = random_secret_hash();
    store
        .rotate_client_secret_audited(
            &fixture.tenant,
            &fixture.caller_id,
            &super::SecretHash::from_hex(&rotated_hash).expect("valid digest"),
            audit("client.secret.rotate", &fixture.caller_id),
        )
        .await
        .expect("rotate caller");
    store
        .update_client_audited(
            &fixture.tenant,
            &fixture.caller_id,
            ClientPatch {
                id_token_signed_response_alg: None,
                scopes_json: Some(json!(["api:write"]).to_string()),
                ..ClientPatch::default()
            },
            audit("client.update", &fixture.caller_id),
        )
        .await
        .expect("scope change");
    store
        .delete_client_audited(
            &fixture.tenant,
            &fixture.target_id,
            audit("client.delete", &fixture.target_id),
        )
        .await
        .expect("delete target");
    let fresh = credential(&fixture.caller_id, &rotated_hash);
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                fresh,
                &fixture.target_id,
                "synthetic-jti-after-target-delete",
                now() + Duration::minutes(5),
            )
            .await
            .expect("revoke after target deletion"),
        Revocation::Revoked
    );
    assert!(
        store
            .service_token_revoked(
                &fixture.tenant,
                &fixture.caller_id,
                "synthetic-jti-after-target-delete",
                now(),
            )
            .await
            .expect("live tombstone"),
        "revocation remains possible after target deletion and scope change"
    );
}

async fn service_revocation_tombstones_survive_caller_deletion(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let cred = credential(&fixture.caller_id, &fixture.secret_hash);
    let token_expires = now() + Duration::minutes(5);
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                cred,
                &fixture.target_id,
                "synthetic-jti-before-delete",
                token_expires,
            )
            .await
            .expect("revoke before delete"),
        Revocation::Revoked
    );
    store
        .delete_client_audited(
            &fixture.tenant,
            &fixture.caller_id,
            audit("client.delete", &fixture.caller_id),
        )
        .await
        .expect("delete caller");
    assert!(
        store
            .service_token_revoked(
                &fixture.tenant,
                &fixture.caller_id,
                "synthetic-jti-before-delete",
                now(),
            )
            .await
            .expect("tombstone survives"),
        "deleting a caller keeps its live service tombstones"
    );
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                cred,
                &fixture.target_id,
                "synthetic-jti-after-delete",
                token_expires,
            )
            .await
            .expect("deleted caller"),
        Revocation::Unchanged
    );
    let raw_id = new_id();
    let raw_hash = random_secret_hash();
    let mut raw = caller(&raw_id, &raw_hash, &fixture.target_id, &["api:read"]);
    raw.scopes_json = "[]".to_owned();
    store
        .upsert_client(&fixture.tenant, raw)
        .await
        .expect("raw caller without scopes");
    assert_eq!(
        store
            .revoke_service_token(
                &fixture.tenant,
                credential(&raw_id, &raw_hash),
                &fixture.target_id,
                "synthetic-jti-no-scopes",
                token_expires,
            )
            .await
            .expect("revoke without current scopes"),
        Revocation::Revoked
    );
}

async fn service_revocation_cleanup_is_bounded(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let cred = credential(&fixture.caller_id, &fixture.secret_hash);
    let token_expires = now() + Duration::minutes(5);
    for jti in ["synthetic-jti-clean-1", "synthetic-jti-clean-2"] {
        assert_eq!(
            store
                .revoke_service_token(
                    &fixture.tenant,
                    cred,
                    &fixture.target_id,
                    jti,
                    token_expires,
                )
                .await
                .expect("revoke"),
            Revocation::Revoked
        );
    }
    let late = now() + Duration::minutes(11);
    assert_eq!(
        store
            .purge_revocation_tombstones(late, 1)
            .await
            .expect("purge once"),
        1,
        "one expired service tombstone is deleted per call"
    );
    assert_eq!(
        store
            .purge_revocation_tombstones(late, 1)
            .await
            .expect("purge twice"),
        1,
        "the next expired service tombstone waits for the next call"
    );
    assert_eq!(
        store
            .purge_revocation_tombstones(late, 0)
            .await
            .expect("zero limit"),
        0,
        "a zero cleanup limit deletes nothing"
    );
}

async fn service_update_refuses_identical_forbidden_fields(store: DynStore) {
    let fixture = service_fixture(&store).await;
    let target = fixture.target_id;
    let caller = fixture.caller_id;
    for patch in [
        ClientPatch {
            id_token_signed_response_alg: None,
            grant_types_json: Some(json!(["client_credentials"]).to_string()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            redirect_uris_json: Some("[]".to_owned()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            skip_consent: Some(false),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            post_logout_redirect_uris_json: Some("[]".to_owned()),
            ..ClientPatch::default()
        },
    ] {
        assert_update_conflict(&store, &fixture.tenant, &caller, patch, SERVICE_IMMUTABLE).await;
    }
    for patch in [
        ClientPatch {
            id_token_signed_response_alg: None,
            scopes_json: Some("[]".to_owned()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            grant_types_json: Some("[]".to_owned()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            redirect_uris_json: Some("[]".to_owned()),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            skip_consent: Some(false),
            ..ClientPatch::default()
        },
        ClientPatch {
            id_token_signed_response_alg: None,
            post_logout_redirect_uris_json: Some("[]".to_owned()),
            ..ClientPatch::default()
        },
    ] {
        assert_update_conflict(&store, &fixture.tenant, &target, patch, SERVICE_IMMUTABLE).await;
    }
}

async fn service_human_rp_target_requires_supported_grants(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let bad_target_id = new_id();
    let mut bad_target = human_rp(&bad_target_id, &random_secret_hash());
    bad_target.grant_types_json = json!(["unknown_grant"]).to_string();
    store
        .upsert_client(&tenant.id, bad_target)
        .await
        .expect("raw unknown-grant target");
    let candidate = caller(
        &new_id(),
        &random_secret_hash(),
        &bad_target_id,
        &["api:read"],
    );
    assert_create_conflict(&store, &tenant.id, candidate, SERVICE_TARGET_CONFLICT).await;
    let raw_caller_id = new_id();
    let raw_secret = random_secret_hash();
    store
        .upsert_client(
            &tenant.id,
            caller(&raw_caller_id, &raw_secret, &bad_target_id, &["api:read"]),
        )
        .await
        .expect("raw caller to unknown-grant target");
    assert_eq!(
        store
            .issue_service_token_audited(
                &tenant.id,
                credential(&raw_caller_id, &raw_secret),
                &bad_target_id,
                "api:read",
                now() + Duration::minutes(5),
            )
            .await
            .expect("issue to unknown-grant target"),
        ServiceIssuance::Unauthorized
    );
}

async fn service_issue_missing_target_beats_invalid_scope(store: DynStore) {
    let fixture = service_fixture(&store).await;
    store
        .delete_client_audited(
            &fixture.tenant,
            &fixture.target_id,
            audit("client.delete", &fixture.target_id),
        )
        .await
        .expect("delete target");
    let cred = credential(&fixture.caller_id, &fixture.secret_hash);
    for scope in ["", "api:read api:read", "openid"] {
        assert_eq!(
            store
                .issue_service_token_audited(
                    &fixture.tenant,
                    cred,
                    &fixture.target_id,
                    scope,
                    now() + Duration::minutes(5),
                )
                .await
                .expect("missing target wins over invalid scope"),
            ServiceIssuance::Unauthorized
        );
    }
    assert!(
        events(&store, &fixture.tenant, "token.service_issued")
            .await
            .is_empty(),
        "the combined refusal writes no event"
    );
}

async fn sqlite_test_store() -> Option<DynStore> {
    let store = super::sqlite::SqliteStore::in_memory()
        .await
        .expect("open in-memory SQLite");
    Some(Arc::new(store))
}

async fn postgres_test_store() -> Option<DynStore> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL service store tests: HATID_TEST_POSTGRES_URL is not set");
        return None;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let store = super::postgres::PgStore::connect_with(options)
        .await
        .expect("open PostgreSQL store");
    Some(Arc::new(store))
}

macro_rules! service_cases {
    ($fresh:ident) => {
        service_cases!(@each $fresh;
            service_creation_accepts_eligible_targets,
            service_admin_creation_enforces_same_locked_policy,
            service_creation_refuses_bad_caller_shape,
            service_creation_refuses_missing_self_and_noncanonical_targets,
            service_creation_refuses_ineligible_target_rows,
            service_creation_refuses_cross_tenant_target,
            service_resource_update_only_renames,
            service_caller_update_keeps_shape_and_target,
            service_update_refuses_raw_malformed_target,
            service_human_patches_preserved_and_kind_changes_refused,
            service_admin_update_enforces_same_invariants,
            service_update_refuses_identical_forbidden_fields,
            service_human_rp_target_requires_supported_grants,
            service_issue_missing_target_beats_invalid_scope,
            service_issuance_issues_subset_and_full_allowlist,
            service_issuance_refuses_invalid_scopes,
            service_issuance_refuses_wrong_target_and_expiry,
            service_issuance_tracks_rotation_and_scope_shrink,
            service_issuance_refuses_bad_raw_callers,
            service_issuance_requires_current_eligible_target,
            service_issuance_refuses_cross_tenant_target,
            service_issuance_accepts_human_rp_target,
            service_revocation_records_owner_tombstone_and_exact_audit,
            service_revocation_is_tenant_scoped,
            service_revocation_refuses_expired_and_malformed_principals,
            service_revocation_refuses_noncanonical_and_self_target_principals,
            service_revocation_is_scoped_to_owner_and_credential,
            service_revocation_survives_scope_and_target_deletion,
            service_revocation_tombstones_survive_caller_deletion,
            service_revocation_cleanup_is_bounded,
        );
    };
    (@each $fresh:ident; $($case:ident),+ $(,)?) => {
        $(
            #[tokio::test]
            async fn $case() {
                let Some(store) = $fresh().await else { return };
                super::$case(store).await;
            }
        )+
    };
}

mod sqlite {
    use super::*;

    service_cases!(sqlite_test_store);
}

mod postgres {
    use super::*;

    service_cases!(postgres_test_store);
}

const SQLITE_SERVICE_AUDIT_FAILURE: &str = "CREATE TRIGGER fail_service_audit BEFORE INSERT ON audit_events \
     WHEN NEW.action IN ('token.service_issued', 'token.access_revoked') \
     BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END";

async fn service_audit_failure_changes_nothing(
    store: DynStore,
) -> (TenantId, String, String, String) {
    let fixture = service_fixture(&store).await;
    let before = audit_total(&store, &fixture.tenant).await;
    let cred = credential(&fixture.caller_id, &fixture.secret_hash);
    let future = now() + Duration::minutes(5);
    assert!(
        store
            .issue_service_token_audited(
                &fixture.tenant,
                cred,
                &fixture.target_id,
                "api:read",
                future,
            )
            .await
            .is_err(),
        "issuance fails when its audit event cannot be stored"
    );
    assert_eq!(
        audit_total(&store, &fixture.tenant).await,
        before,
        "a failed issuance leaves no event"
    );
    assert!(
        store
            .revoke_service_token(
                &fixture.tenant,
                cred,
                &fixture.target_id,
                "synthetic-jti-audit-failure",
                future,
            )
            .await
            .is_err(),
        "revocation fails when its audit event cannot be stored"
    );
    assert!(
        !store
            .service_token_revoked(
                &fixture.tenant,
                &fixture.caller_id,
                "synthetic-jti-audit-failure",
                now(),
            )
            .await
            .expect("read tombstone"),
        "a failed revocation leaves no tombstone"
    );
    assert_eq!(
        audit_total(&store, &fixture.tenant).await,
        before,
        "a failed revocation leaves no event"
    );
    (
        fixture.tenant,
        fixture.target_id,
        fixture.caller_id,
        fixture.secret_hash,
    )
}

async fn service_audit_recovers(
    store: DynStore,
    tenant: &TenantId,
    target_id: &str,
    caller_id: &str,
    secret_hash: &str,
) {
    let cred = credential(caller_id, secret_hash);
    let future = now() + Duration::minutes(5);
    assert_eq!(
        store
            .issue_service_token_audited(tenant, cred, target_id, "api:read", future)
            .await
            .expect("retry issue"),
        ServiceIssuance::Issued
    );
    let issued = events(&store, tenant, "token.service_issued").await;
    assert_eq!(issued.len(), 1, "the retried issuance is audited once");
    assert_exact_service_detail(&issued[0], caller_id, target_id);
    assert_eq!(
        store
            .revoke_service_token(
                tenant,
                cred,
                target_id,
                "synthetic-jti-audit-failure",
                future,
            )
            .await
            .expect("retry revoke"),
        Revocation::Revoked
    );
    let revoked = events(&store, tenant, "token.access_revoked").await;
    assert_eq!(revoked.len(), 1, "the retried revocation is audited once");
    assert_exact_service_detail(&revoked[0], caller_id, target_id);
    assert!(
        store
            .service_token_revoked(tenant, caller_id, "synthetic-jti-audit-failure", now())
            .await
            .expect("read tombstone"),
        "the retried revocation records its tombstone"
    );
}

/// SQLite: a failing audit trigger rolls back both service issuance and revocation.
#[tokio::test]
async fn sqlite_service_audit_failure_rolls_back() {
    let concrete = Arc::new(
        super::sqlite::SqliteStore::in_memory()
            .await
            .expect("open in-memory SQLite"),
    );
    let store: DynStore = concrete.clone();
    sqlx::query(SQLITE_SERVICE_AUDIT_FAILURE)
        .execute(concrete.pool_for_tests())
        .await
        .expect("install audit failure");
    let (tenant, target_id, caller_id, secret_hash) =
        service_audit_failure_changes_nothing(store.clone()).await;
    sqlx::query("DROP TRIGGER fail_service_audit")
        .execute(concrete.pool_for_tests())
        .await
        .expect("remove audit failure");
    service_audit_recovers(store, &tenant, &target_id, &caller_id, &secret_hash).await;
}

/// PostgreSQL: a failing audit trigger rolls back both service issuance and revocation.
#[tokio::test]
async fn postgres_service_audit_failure_rolls_back() {
    let app = format!("hatid-service-audit-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&app, &[]).await else {
        return;
    };
    let mut conn = PgConnection::connect_with(&options)
        .await
        .expect("connection for audit failure");
    for statement in [
        "CREATE OR REPLACE FUNCTION fail_service_audit() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'injected audit failure'; END $$",
        "CREATE TRIGGER fail_service_audit BEFORE INSERT ON audit_events FOR EACH ROW \
         WHEN (NEW.action IN ('token.service_issued', 'token.access_revoked')) \
         EXECUTE FUNCTION fail_service_audit()",
    ] {
        sqlx::query(statement)
            .execute(&mut conn)
            .await
            .expect("install audit failure");
    }
    let (tenant, target_id, caller_id, secret_hash) =
        service_audit_failure_changes_nothing(store.clone()).await;
    sqlx::query("DROP TRIGGER fail_service_audit ON audit_events")
        .execute(&mut conn)
        .await
        .expect("remove audit failure");
    service_audit_recovers(store, &tenant, &target_id, &caller_id, &secret_hash).await;
}

fn assert_row_holds_only_hashed_jti(rows: &[String], raw_jti: &str) {
    assert_eq!(rows.len(), 1, "one tombstone row");
    let expected = super::jti_hash(raw_jti);
    assert!(
        rows[0].contains(&expected) && expected.len() == 64,
        "the row holds the domain-separated 64-character hash"
    );
    assert!(
        !rows[0].contains(raw_jti)
            && !rows[0].contains(hash_secret(raw_jti).as_str())
            && expected != raw_jti
            && expected != hash_secret(raw_jti).as_str(),
        "the row holds neither the raw JTI nor a plain digest"
    );
}

/// SQLite: the stored service revocation row holds only the domain-separated JTI hash.
#[tokio::test]
async fn sqlite_service_revocation_row_holds_only_the_hashed_jti() {
    let concrete = Arc::new(
        super::sqlite::SqliteStore::in_memory()
            .await
            .expect("open in-memory SQLite"),
    );
    let store: DynStore = concrete.clone();
    let fixture = service_fixture(&store).await;
    let raw_jti = "synthetic-raw-jti-value";
    store
        .revoke_service_token(
            &fixture.tenant,
            credential(&fixture.caller_id, &fixture.secret_hash),
            &fixture.target_id,
            raw_jti,
            now() + Duration::minutes(5),
        )
        .await
        .expect("revoke");
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT tenant_id || '|' || client_id || '|' || jti_hash || '|' || expires_at || '|' || revoked_at \
         FROM service_token_revocations WHERE client_id = ?1",
    )
    .bind(&fixture.caller_id)
    .fetch_all(concrete.pool_for_tests())
    .await
    .expect("read rows");
    assert_row_holds_only_hashed_jti(&rows, raw_jti);
}

/// PostgreSQL: the stored service revocation row holds only the domain-separated JTI hash.
#[tokio::test]
async fn postgres_service_revocation_row_holds_only_the_hashed_jti() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!(
            "skipping PostgreSQL service revocation row test: HATID_TEST_POSTGRES_URL is not set"
        );
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let concrete = Arc::new(
        super::postgres::PgStore::connect_with(options)
            .await
            .expect("open PostgreSQL store"),
    );
    let store: DynStore = concrete.clone();
    let fixture = service_fixture(&store).await;
    let raw_jti = "synthetic-raw-jti-value";
    store
        .revoke_service_token(
            &fixture.tenant,
            credential(&fixture.caller_id, &fixture.secret_hash),
            &fixture.target_id,
            raw_jti,
            now() + Duration::minutes(5),
        )
        .await
        .expect("revoke");
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT tenant_id::text || '|' || client_id || '|' || jti_hash || '|' || \
         to_char(expires_at, 'YYYY-MM-DD') || '|' || to_char(revoked_at, 'YYYY-MM-DD') \
         FROM service_token_revocations WHERE client_id = $1",
    )
    .bind(&fixture.caller_id)
    .fetch_all(concrete.pool_for_tests())
    .await
    .expect("read rows");
    assert_row_holds_only_hashed_jti(&rows, raw_jti);
}

/// PostgreSQL held lock: an issuance queued behind a caller row update observes the updated scopes
/// before deciding, and writes no event on refusal.
#[tokio::test]
async fn postgres_service_issue_waits_for_locked_caller_scope_shrink() {
    let app = format!("hatid-service-issue-caller-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&app, &[]).await else {
        return;
    };
    let fixture = service_fixture(&store).await;
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT id FROM clients WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(fixture.tenant.0)
        .bind(&fixture.caller_id)
        .execute(&mut *rival_tx)
        .await
        .expect("rival locks caller");
    sqlx::query("UPDATE clients SET scopes_json = $1 WHERE tenant_id = $2 AND id = $3")
        .bind(json!(["api:read"]).to_string())
        .bind(fixture.tenant.0)
        .bind(&fixture.caller_id)
        .execute(&mut *rival_tx)
        .await
        .expect("rival shrinks scopes");
    let issue = {
        let store = store.clone();
        let race_fixture = fixture.clone();
        tokio::spawn(async move {
            let cred = credential(&race_fixture.caller_id, &race_fixture.secret_hash);
            store
                .issue_service_token_audited(
                    &race_fixture.tenant,
                    cred,
                    &race_fixture.target_id,
                    "api:read api:write",
                    now() + Duration::minutes(5),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    rival_tx.commit().await.expect("release caller row");
    let outcome = issue.await.expect("join issuance").expect("issuance");
    assert_eq!(
        outcome,
        ServiceIssuance::InvalidScope,
        "the queued issuance judges the committed shrink"
    );
    assert!(
        events(&store, &fixture.tenant, "token.service_issued")
            .await
            .is_empty(),
        "the refused issuance writes no event"
    );
}

/// PostgreSQL held lock: an issuance queued behind a target row deletion observes the target gone
/// and writes no event.
#[tokio::test]
async fn postgres_service_issue_waits_for_locked_target_delete() {
    let app = format!("hatid-service-issue-target-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&app, &[]).await else {
        return;
    };
    let fixture = service_fixture(&store).await;
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT id FROM clients WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(fixture.tenant.0)
        .bind(&fixture.target_id)
        .execute(&mut *rival_tx)
        .await
        .expect("rival locks target");
    sqlx::query("DELETE FROM clients WHERE tenant_id = $1 AND id = $2")
        .bind(fixture.tenant.0)
        .bind(&fixture.target_id)
        .execute(&mut *rival_tx)
        .await
        .expect("rival deletes target");
    let issue = {
        let store = store.clone();
        let race_fixture = fixture.clone();
        tokio::spawn(async move {
            let cred = credential(&race_fixture.caller_id, &race_fixture.secret_hash);
            store
                .issue_service_token_audited(
                    &race_fixture.tenant,
                    cred,
                    &race_fixture.target_id,
                    "api:read",
                    now() + Duration::minutes(5),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    rival_tx.commit().await.expect("release target row");
    let outcome = issue.await.expect("join issuance").expect("issuance");
    assert_eq!(
        outcome,
        ServiceIssuance::Unauthorized,
        "the queued issuance sees the deleted target"
    );
    assert!(
        events(&store, &fixture.tenant, "token.service_issued")
            .await
            .is_empty(),
        "the refused issuance writes no event"
    );
}

/// PostgreSQL held lock: a revocation queued behind a secret rotation judges the rotated credential
/// and writes neither a tombstone nor an event.
#[tokio::test]
async fn postgres_service_revoke_waits_for_locked_caller_rotation() {
    let app = format!("hatid-service-revoke-caller-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&app, &[]).await else {
        return;
    };
    let fixture = service_fixture(&store).await;
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT id FROM clients WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(fixture.tenant.0)
        .bind(&fixture.caller_id)
        .execute(&mut *rival_tx)
        .await
        .expect("rival locks caller");
    sqlx::query("UPDATE clients SET secret_hash = $1 WHERE tenant_id = $2 AND id = $3")
        .bind(random_secret_hash())
        .bind(fixture.tenant.0)
        .bind(&fixture.caller_id)
        .execute(&mut *rival_tx)
        .await
        .expect("rival rotates secret");
    let revoke = {
        let store = store.clone();
        let race_fixture = fixture.clone();
        tokio::spawn(async move {
            let cred = credential(&race_fixture.caller_id, &race_fixture.secret_hash);
            store
                .revoke_service_token(
                    &race_fixture.tenant,
                    cred,
                    &race_fixture.target_id,
                    "synthetic-jti-raced",
                    now() + Duration::minutes(5),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    rival_tx.commit().await.expect("release caller row");
    let outcome = revoke.await.expect("join revocation").expect("revocation");
    assert_eq!(
        outcome,
        Revocation::ClientRefused,
        "the queued revocation judges the rotated credential"
    );
    assert!(
        !store
            .service_token_revoked(
                &fixture.tenant,
                &fixture.caller_id,
                "synthetic-jti-raced",
                now(),
            )
            .await
            .expect("read tombstone"),
        "the refused revocation records no tombstone"
    );
    assert!(
        events(&store, &fixture.tenant, "token.access_revoked")
            .await
            .is_empty(),
        "the refused revocation writes no event"
    );
}

// Exercise actual DELETE failures, including the first and last statements in the purge.
macro_rules! purge_failure_case {
    ($name:ident, $pool:ty, $id:expr, $timestamp:expr, $pg:expr) => {
        async fn $name(store: DynStore, pool: &$pool) {
            let tenant = new_tenant(&store, "purge-failure").await;
            let user = new_user_in(&store, &tenant.id, "purge-user").await;
            let tenant_id = $id(tenant.id.0);
            let user_id = $id(user.id.0);
            let at = now();
            let expired = $timestamp(at - Duration::minutes(1));
            let live = $timestamp(at + Duration::minutes(1));
            let tables = [
                ("access_token_revocations", "INSERT INTO access_token_revocations (tenant_id, user_id, client_id, jti_hash, expires_at, revoked_at) VALUES ($1, $2, $3, $4, $5, $5)", "SELECT COUNT(*) FROM access_token_revocations WHERE client_id = $1", "DELETE FROM access_token_revocations"),
                ("grant_revocations", "INSERT INTO grant_revocations (tenant_id, user_id, client_id, grant_ref, expires_at, revoked_at) VALUES ($1, $2, $3, $4, $5, $5)", "SELECT COUNT(*) FROM grant_revocations WHERE client_id = $1", "DELETE FROM grant_revocations"),
                ("service_token_revocations", "INSERT INTO service_token_revocations (tenant_id, client_id, jti_hash, expires_at, revoked_at) VALUES ($1, $2, $3, $4, $4)", "SELECT COUNT(*) FROM service_token_revocations WHERE client_id = $1", "DELETE FROM service_token_revocations"),
            ];
            let failures = [
                ("access_token_revocations", "CREATE TRIGGER fail_purge BEFORE DELETE ON access_token_revocations BEGIN SELECT RAISE(ABORT, 'injected purge failure'); END", "CREATE TRIGGER fail_purge BEFORE DELETE ON access_token_revocations FOR EACH ROW EXECUTE FUNCTION fail_purge_delete()", "DROP TRIGGER fail_purge ON access_token_revocations"),
                ("service_token_revocations", "CREATE TRIGGER fail_purge BEFORE DELETE ON service_token_revocations BEGIN SELECT RAISE(ABORT, 'injected purge failure'); END", "CREATE TRIGGER fail_purge BEFORE DELETE ON service_token_revocations FOR EACH ROW EXECUTE FUNCTION fail_purge_delete()", "DROP TRIGGER fail_purge ON service_token_revocations"),
            ];
            for (failed, sqlite_trigger, pg_trigger, pg_drop) in failures {
                for (table, insert, _, _) in tables {
                    for (client, expiry) in [("expired", &expired), ("live", &live)] {
                        let query = sqlx::query(insert).bind(&tenant_id);
                        let result = if table == "service_token_revocations" {
                            query.bind(client).bind("a".repeat(64)).bind(expiry).execute(pool).await
                        } else {
                            query.bind(&user_id).bind(client).bind("a".repeat(64)).bind(expiry).execute(pool).await
                        };
                        assert!(result.is_ok(), "insert fixture");
                    }
                }
                let install = if $pg { pg_trigger } else { sqlite_trigger };
                assert!(sqlx::query(install).execute(pool).await.is_ok(), "install failure");
                assert!(store.purge_revocation_tombstones(at, 10).await.is_err(), "purge reports failure");
                for (table, _, count_sql, _) in tables {
                    for (client, expected) in [("expired", i64::from(table == failed)), ("live", 1)] {
                        let count: i64 = sqlx::query_scalar(count_sql).bind(client).fetch_one(pool).await.expect("count fixture rows");
                        assert_eq!(count, expected, "purge preserves live rows and cleans unaffected expired rows");
                    }
                }
                let drop_trigger = if $pg { pg_drop } else { "DROP TRIGGER fail_purge" };
                assert!(sqlx::query(drop_trigger).execute(pool).await.is_ok(), "remove failure");
                assert!(matches!(store.purge_revocation_tombstones(at, 10).await, Ok(1)), "retry deletes remaining expired row");
                for (_, _, _, delete_sql) in tables {
                    assert!(sqlx::query(delete_sql).execute(pool).await.is_ok(), "clear fixture");
                }
            }
        }
    };
}

purge_failure_case!(
    sqlite_purge_failure_case,
    sqlx::SqlitePool,
    |id: Uuid| id.to_string(),
    super::sqlite::encode_ts,
    false
);
purge_failure_case!(
    postgres_purge_failure_case,
    sqlx::PgPool,
    |id: Uuid| id,
    |at| at,
    true
);

#[tokio::test]
async fn sqlite_purge_failure_independent_commits() {
    let concrete = Arc::new(
        super::sqlite::SqliteStore::in_memory()
            .await
            .expect("open SQLite"),
    );
    let store: DynStore = concrete.clone();
    sqlite_purge_failure_case(store, concrete.pool_for_tests()).await;
}

#[tokio::test]
async fn postgres_purge_failure_independent_commits() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL purge failure test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid PostgreSQL configuration")
        .options([("search_path", schema.as_str())]);
    let concrete = Arc::new(
        super::postgres::PgStore::connect_with(options)
            .await
            .expect("open PostgreSQL"),
    );
    assert!(sqlx::query("CREATE FUNCTION fail_purge_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected purge failure'; END $$").execute(concrete.pool_for_tests()).await.is_ok(), "install failure function");
    let store: DynStore = concrete.clone();
    postgres_purge_failure_case(store, concrete.pool_for_tests()).await;
}
