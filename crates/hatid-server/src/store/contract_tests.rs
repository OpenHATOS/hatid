//! Behavior every backend must share. Each case is written once and run against SQLite and,
//! when `HATID_TEST_POSTGRES_URL` is set, against PostgreSQL in a fresh schema.

use std::str::FromStr;
use std::sync::{Arc, Mutex};

use hatid::{ADMINS_GROUP, GroupId, TenantId, UserId};
use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use serde_json::json;

use super::ClientPatch;
use super::{
    AccountChange, AdminAuthority, AuditEvent, AuditRow, AuthCodeRow, BootstrapCompletion,
    CREDENTIAL_REGISTERED, CeremonyRow, ClientCheck, ClientRow, CodeBinding, DynStore,
    EnrollmentCompletion, EnrollmentIssue, FactorRemoval, NewCredential, NewEnrollment, NewUser,
    PasskeyRow, RATE_BUCKET_KEY_MAX, RateBucket, RateCharge, RateClock, RecentSession,
    RefreshTokenRow, ResetCompletion, ResetIssue, SecretHash, SessionRow, SigningKeyRow,
    StoreError, TenantRow, USERNAME_TAKEN, UserRow, VerifiedPasskey, hash_secret, now,
};
use super::{
    GroupDelete, GroupWrite, Membership, Revocation, UserDelete, UserPatch, UserState, UserWrite,
};

fn past() -> OffsetDateTime {
    now() - Duration::hours(1)
}

pub(super) fn future() -> OffsetDateTime {
    now() + Duration::hours(1)
}

const ISSUER: &str = "https://issuer.example";

pub(super) async fn new_tenant(store: &DynStore, slug: &str) -> TenantRow {
    store
        .create_tenant(slug, ISSUER)
        .await
        .expect("create tenant")
}

fn new_user(username: &str) -> NewUser {
    NewUser {
        username: username.to_owned(),
        email: None,
        email_verified: false,
        display_name: None,
    }
}

pub(super) async fn new_user_in(store: &DynStore, tenant: &TenantId, username: &str) -> UserRow {
    store
        .create_user(tenant, new_user(username))
        .await
        .expect("create user")
}

/// Registers a public client in `tenant`. Codes and refresh tokens must reference one.
/// The check a refresh request makes for a public client that allows the refresh grant.
fn refresh_check(client_id: &str) -> ClientCheck<'_> {
    ClientCheck {
        client_id,
        grant: "refresh_token",
        secret_hash: None,
    }
}

/// Registers the client `app`, whose codes `auth_code_row` makes: the redirect URI, grant and scope those
/// codes carry, with consent skipped. A code issue or redemption against it is admitted by its policy.
async fn new_app_client(store: &DynStore, tenant: &TenantId) {
    store
        .upsert_client(
            tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: "app".to_owned(),
                name: "App".to_owned(),
                client_type: "public".to_owned(),
                secret_hash: None,
                redirect_uris_json: json!(["https://app.example/cb"]).to_string(),
                grant_types_json: json!(["authorization_code", "refresh_token"]).to_string(),
                scopes_json: json!(["openid", "offline_access"]).to_string(),
                post_logout_redirect_uris_json: "[]".to_owned(),
                skip_consent: true,
            },
        )
        .await
        .expect("register the app client");
}

async fn new_client(store: &DynStore, tenant: &TenantId, client_id: &str) {
    store
        .upsert_client(
            tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: client_id.to_owned(),
                name: "hatid CLI".to_owned(),
                client_type: "public".to_owned(),
                secret_hash: None,
                redirect_uris_json: "[\"http://127.0.0.1/callback\"]".to_owned(),
                grant_types_json: "[\"authorization_code\",\"refresh_token\"]".to_owned(),
                scopes_json: "[\"openid\",\"offline_access\"]".to_owned(),
                post_logout_redirect_uris_json: "[]".to_owned(),
                skip_consent: true,
            },
        )
        .await
        .expect("upsert client");
}

fn auth_code(
    tenant: &TenantId,
    user: &UserId,
    code: &str,
    expires_at: OffsetDateTime,
) -> AuthCodeRow {
    AuthCodeRow {
        session_public_id: None,
        code_hash: hash_secret(code),
        tenant_id: tenant.clone(),
        client_id: "hatid-cli".to_owned(),
        user_id: user.clone(),
        redirect_uri: "http://127.0.0.1/callback".to_owned(),
        scope: "openid".to_owned(),
        nonce: Some("nonce-1".to_owned()),
        code_challenge: Some("challenge-1".to_owned()),
        auth_time: now(),
        expires_at,
        used_at: None,
    }
}

async fn users_are_tenant_scoped(store: DynStore) {
    let a = new_tenant(&store, "tenant-a").await;
    let b = new_tenant(&store, "tenant-b").await;
    let alice = new_user_in(&store, &a.id, "alice").await;

    let in_a = store.list_users(&a.id).await.expect("list tenant a");
    assert_eq!(in_a.len(), 1);
    assert_eq!(in_a[0].id, alice.id);

    let in_b = store.list_users(&b.id).await.expect("list tenant b");
    assert_eq!(in_b, Vec::<UserRow>::new());
    assert_eq!(store.count_users(&b.id).await.expect("count tenant b"), 0);
    assert!(
        store
            .get_user(&b.id, &alice.id)
            .await
            .expect("get from tenant b")
            .is_none()
    );
}

async fn duplicate_username_is_conflict(store: DynStore) {
    let a = new_tenant(&store, "tenant-a").await;
    let b = new_tenant(&store, "tenant-b").await;
    new_user_in(&store, &a.id, "alice").await;

    let again = store.create_user(&a.id, new_user("alice")).await;
    assert!(
        matches!(again, Err(StoreError::Conflict(_))),
        "duplicate username should conflict, got {again:?}"
    );

    // Usernames are unique per tenant, so tenant B may use the same name.
    new_user_in(&store, &b.id, "alice").await;
}

/// The `user.create` event the admin API writes when `actor` creates `username` as `user`.
/// The event a passkey sign-in records for `user`. Its detail is the fixed method, never request data.
fn passkey_sign_in_audit(user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(user.clone()),
        action: "user.signin".to_owned(),
        detail: json!({ "method": "passkey" }),
    }
}

fn user_create_audit(actor: UserId, user: &UserId, username: &str) -> AuditEvent {
    AuditEvent {
        actor: Some(actor),
        action: "user.create".to_owned(),
        detail: json!({ "user_id": user.to_string(), "username": username }),
    }
}

/// The `user.create` events the store holds for `tenant`, oldest first.
async fn user_create_events(store: &DynStore, tenant: &TenantId) -> Vec<AuditRow> {
    store
        .list_audit(tenant)
        .await
        .expect("list audit events")
        .into_iter()
        .filter(|event| event.action == "user.create")
        .collect()
}

async fn create_user_audited_writes_user_and_event(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let other = new_tenant(&store, "other").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let bob = UserId(Uuid::new_v4());

    let row = store
        .create_user_audited(
            &tenant.id,
            bob.clone(),
            new_user("bob"),
            user_create_audit(admin.id.clone(), &bob, "bob"),
        )
        .await
        .expect("create bob with his audit event");
    assert_eq!(row.id, bob);
    assert!(
        store
            .get_user(&tenant.id, &bob)
            .await
            .expect("read bob")
            .is_some(),
        "bob is stored"
    );

    let events = user_create_events(&store, &tenant.id).await;
    assert_eq!(events.len(), 1, "one user.create event");
    assert_eq!(
        events[0].actor,
        Some(admin.id.clone()),
        "the admin is the actor"
    );
    assert_eq!(events[0].tenant_id, tenant.id);
    assert_eq!(events[0].detail["user_id"], json!(bob.to_string()));
    assert_eq!(events[0].detail["username"], json!("bob"));
    assert_eq!(
        user_create_events(&store, &other.id).await,
        Vec::<AuditRow>::new(),
        "audit events are tenant-scoped"
    );
}

/// An audit event whose actor is no principal makes the audited create fail on its foreign key.
/// Nothing the create wrote may survive: not the user row, not the principal (so the same ID is
/// still free), not the username, and not any event.
async fn create_user_audited_rolls_back_when_audit_fails(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());

    let unknown_actor = UserId(Uuid::new_v4());
    let failed = store
        .create_user_audited(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            user_create_audit(unknown_actor, &carol, "carol"),
        )
        .await;
    assert!(
        matches!(failed, Err(StoreError::Db(_))),
        "an actor that is no principal fails the audit insert, got {failed:?}"
    );
    assert!(
        store
            .get_user(&tenant.id, &carol)
            .await
            .expect("read carol")
            .is_none(),
        "the user row rolled back"
    );
    let usernames: Vec<String> = store
        .list_users(&tenant.id)
        .await
        .expect("list users")
        .into_iter()
        .map(|user| user.username)
        .collect();
    assert_eq!(usernames, ["alice"], "carol's username is not taken");
    assert_eq!(
        user_create_events(&store, &tenant.id).await,
        Vec::<AuditRow>::new(),
        "a failed create writes no event"
    );

    // The same ID and username are free again, so the principal rolled back as well.
    let retried = store
        .create_user_audited(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("retry with a real actor");
    assert_eq!(retried.id, carol);
    assert_eq!(user_create_events(&store, &tenant.id).await.len(), 1);
}

/// A username that already exists is a conflict, and the refused create writes no audit event.
async fn create_user_audited_duplicate_writes_no_event(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let first = UserId(Uuid::new_v4());
    store
        .create_user_audited(
            &tenant.id,
            first.clone(),
            new_user("bob"),
            user_create_audit(admin.id.clone(), &first, "bob"),
        )
        .await
        .expect("create bob");

    let second = UserId(Uuid::new_v4());
    let again = store
        .create_user_audited(
            &tenant.id,
            second.clone(),
            new_user("bob"),
            user_create_audit(admin.id.clone(), &second, "bob"),
        )
        .await;
    assert!(
        matches!(again, Err(StoreError::Conflict(_))),
        "a duplicate username conflicts, got {again:?}"
    );

    let events = user_create_events(&store, &tenant.id).await;
    assert_eq!(events.len(), 1, "only the first create is audited");
    assert_eq!(events[0].detail["user_id"], json!(first.to_string()));
    assert!(
        store
            .get_user(&tenant.id, &second)
            .await
            .expect("read the refused user")
            .is_none(),
        "the refused user was not stored"
    );
}

async fn membership_rejects_cross_tenant_principal(store: DynStore) {
    let a = new_tenant(&store, "tenant-a").await;
    let b = new_tenant(&store, "tenant-b").await;
    let group = store
        .ensure_group(&a.id, "hatid-admins")
        .await
        .expect("ensure group in tenant a");
    let outsider = new_user_in(&store, &b.id, "mallory").await;

    let added = store.add_member(&group, &outsider.id).await;
    assert!(
        added.is_err(),
        "a tenant-B principal must not join a tenant-A group"
    );
    assert!(
        !store
            .is_member(&a.id, "hatid-admins", &outsider.id)
            .await
            .expect("is_member after rejected add")
    );
}

async fn session_rejects_cross_tenant_user(store: DynStore) {
    let a = new_tenant(&store, "tenant-a").await;
    let b = new_tenant(&store, "tenant-b").await;
    let outsider = new_user_in(&store, &b.id, "mallory").await;
    let hash = hash_secret("session-cross");

    let created = store
        .create_session(SessionRow {
            id_hash: hash.clone(),
            tenant_id: a.id.clone(),
            user_id: outsider.id.clone(),
            created_at: now(),
            expires_at: future(),
        })
        .await;
    assert!(
        created.is_err(),
        "a session for a tenant-B user must not be written under tenant A"
    );
    assert!(
        store
            .get_session(&a.id, &hash)
            .await
            .expect("get rejected session")
            .is_none()
    );
}

async fn token_rejects_client_from_other_tenant(store: DynStore) {
    let a = new_tenant(&store, "tenant-a").await;
    let b = new_tenant(&store, "tenant-b").await;
    new_client(&store, &b.id, "b-only").await;
    let user = new_user_in(&store, &a.id, "alice").await;

    let mut code = auth_code(&a.id, &user.id, "code-b-client", future());
    code.client_id = "b-only".to_owned();
    let created = store.create_auth_code(code).await;
    assert!(
        created.is_err(),
        "a code for a client registered only in tenant B must be rejected"
    );
    assert!(
        store
            .consume_auth_code(&a.id, &hash_secret("code-b-client"))
            .await
            .expect("consume rejected code")
            .is_none()
    );

    let refreshed = store
        .create_refresh_token(RefreshTokenRow {
            session_public_id: None,
            token_hash: hash_secret("refresh-b-client"),
            tenant_id: a.id.clone(),
            client_id: "b-only".to_owned(),
            user_id: user.id.clone(),
            family_id: "family-test".to_owned(),
            scope: "openid offline_access".to_owned(),
            auth_time: now(),
            expires_at: future(),
            revoked_at: None,
        })
        .await;
    assert!(
        refreshed.is_err(),
        "a refresh token for a client registered only in tenant B must be rejected"
    );
}

async fn auth_code_single_use(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_auth_code(auth_code(&tenant.id, &user.id, "code-1", future()))
        .await
        .expect("create auth code");

    let first = store
        .consume_auth_code(&tenant.id, &hash_secret("code-1"))
        .await
        .expect("first consume")
        .expect("first consume returns the code");
    assert_eq!(first.user_id, user.id);
    assert!(first.used_at.is_some());

    let second = store
        .consume_auth_code(&tenant.id, &hash_secret("code-1"))
        .await
        .expect("second consume");
    assert!(second.is_none(), "a used code must not be returned again");
}

async fn auth_code_expired_is_none(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_auth_code(auth_code(&tenant.id, &user.id, "code-old", past()))
        .await
        .expect("create auth code");

    let consumed = store
        .consume_auth_code(&tenant.id, &hash_secret("code-old"))
        .await
        .expect("consume expired code");
    assert!(consumed.is_none(), "an expired code must not be returned");
}

async fn setup_token_single_use(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let hash = hash_secret("setup-1");
    store
        .create_setup_token(&tenant.id, &hash, future(), true)
        .await
        .expect("create setup token");

    assert!(
        store
            .peek_setup_token(&tenant.id, &hash)
            .await
            .expect("peek before use")
    );
    assert!(
        store
            .consume_setup_token(&tenant.id, &hash)
            .await
            .expect("first consume")
    );
    assert!(
        !store
            .consume_setup_token(&tenant.id, &hash)
            .await
            .expect("second consume")
    );
    assert!(
        !store
            .peek_setup_token(&tenant.id, &hash)
            .await
            .expect("peek after use")
    );
}

async fn setup_token_expired(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let hash = hash_secret("setup-old");
    store
        .create_setup_token(&tenant.id, &hash, past(), true)
        .await
        .expect("create setup token");

    assert!(
        !store
            .peek_setup_token(&tenant.id, &hash)
            .await
            .expect("peek expired")
    );
    assert!(
        !store
            .consume_setup_token(&tenant.id, &hash)
            .await
            .expect("consume expired")
    );
}

async fn session_expired_is_none(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_session(SessionRow {
            id_hash: hash_secret("session-live"),
            tenant_id: tenant.id.clone(),
            user_id: user.id.clone(),
            created_at: now(),
            expires_at: future(),
        })
        .await
        .expect("create live session");
    store
        .create_session(SessionRow {
            id_hash: hash_secret("session-old"),
            tenant_id: tenant.id.clone(),
            user_id: user.id.clone(),
            created_at: past() - Duration::hours(1),
            expires_at: past(),
        })
        .await
        .expect("create expired session");

    let live = store
        .get_session(&tenant.id, &hash_secret("session-live"))
        .await
        .expect("get live session");
    assert!(live.is_some(), "a live session must be returned");
    let old = store
        .get_session(&tenant.id, &hash_secret("session-old"))
        .await
        .expect("get expired session");
    assert!(old.is_none(), "an expired session must not be returned");
}

async fn ceremony_take_removes_it(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    let id = Uuid::new_v4();
    store
        .put_ceremony(CeremonyRow {
            id,
            tenant_id: tenant.id.clone(),
            kind: "register".to_owned(),
            state_json: "{}".to_owned(),
            user_id: Some(user.id.clone()),
            expires_at: future(),
        })
        .await
        .expect("put ceremony");

    let first = store
        .take_ceremony(&tenant.id, id, "register")
        .await
        .expect("first take")
        .expect("first take returns the ceremony");
    assert_eq!(first.id, id);
    assert!(
        store
            .take_ceremony(&tenant.id, id, "register")
            .await
            .expect("second take")
            .is_none(),
        "a taken ceremony must be gone"
    );
}

async fn ceremony_take_of_another_kind_removes_nothing(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let live = ceremony_expiring(&tenant.id, future());
    let expired = ceremony_expiring(&tenant.id, past());
    store
        .put_ceremony(live.clone())
        .await
        .expect("put live ceremony");
    store
        .put_ceremony(expired.clone())
        .await
        .expect("put expired ceremony");

    assert!(
        store
            .take_ceremony(&tenant.id, live.id, "register")
            .await
            .expect("wrong-kind take")
            .is_none(),
        "a take of another kind returns nothing"
    );
    let taken = store
        .take_ceremony(&tenant.id, live.id, "authenticate")
        .await
        .expect("take live")
        .expect("the wrong-kind take left the live ceremony in place");
    assert_eq!(taken.id, live.id);
    assert!(
        store
            .take_ceremony(&tenant.id, expired.id, "authenticate")
            .await
            .expect("take expired")
            .is_none(),
        "an expired ceremony of the expected kind is still not returned"
    );
}

async fn membership_roundtrip(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;

    let first = store
        .ensure_group(&tenant.id, "hatid-admins")
        .await
        .expect("ensure group");
    let second = store
        .ensure_group(&tenant.id, "hatid-admins")
        .await
        .expect("ensure group again");
    assert_eq!(first, second, "ensuring a group twice returns the same ID");

    assert!(
        !store
            .is_member(&tenant.id, "hatid-admins", &user.id)
            .await
            .expect("is_member before add")
    );
    store
        .add_member(&first, &user.id)
        .await
        .expect("add member");
    assert!(
        store
            .is_member(&tenant.id, "hatid-admins", &user.id)
            .await
            .expect("is_member after add")
    );
    assert_eq!(
        store
            .user_groups(&tenant.id, &user.id)
            .await
            .expect("user groups"),
        vec!["hatid-admins".to_owned()]
    );
}

async fn passkey_update_sets_last_used(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    store
        .add_passkey(
            &tenant.id,
            PasskeyRow {
                id: Uuid::new_v4(),
                user_id: user.id.clone(),
                credential_id: "cred-1".to_owned(),
                passkey_json: "{\"counter\":1}".to_owned(),
                name: "laptop".to_owned(),
                created_at: now(),
                last_used_at: None,
            },
        )
        .await
        .expect("add passkey");

    let used_at = now();
    store
        .update_passkey(&tenant.id, "cred-1", "{\"counter\":2}", used_at)
        .await
        .expect("update passkey");

    let passkeys = store
        .passkeys_for_user(&tenant.id, &user.id)
        .await
        .expect("list passkeys");
    assert_eq!(passkeys.len(), 1);
    assert_eq!(passkeys[0].passkey_json, "{\"counter\":2}");
    assert_eq!(passkeys[0].last_used_at, Some(used_at));
}

/// Sign-in resolves one credential in one tenant. The owner lookup and the targeted row lookup must find
/// only the tenant's own credential, and must never return another tenant's or another user's row.
async fn passkey_lookup_is_targeted_and_tenant_scoped(store: DynStore) {
    let a = new_tenant(&store, "tenant-a").await;
    let b = new_tenant(&store, "tenant-b").await;
    let alice = new_user_in(&store, &a.id, "alice").await;
    let bob = new_user_in(&store, &a.id, "bob").await;
    let carol = new_user_in(&store, &b.id, "carol").await;
    for (tenant, user, credential) in [
        (&a.id, &alice, "cred-a-alice"),
        (&a.id, &bob, "cred-a-bob"),
        (&b.id, &carol, "cred-b-carol"),
    ] {
        store
            .add_passkey(
                tenant,
                PasskeyRow {
                    id: Uuid::new_v4(),
                    user_id: user.id.clone(),
                    credential_id: credential.to_owned(),
                    passkey_json: format!("{{\"credential\":\"{credential}\"}}"),
                    name: "laptop".to_owned(),
                    created_at: now(),
                    last_used_at: None,
                },
            )
            .await
            .expect("add passkey");
    }

    assert_eq!(
        store
            .passkey_owner(&a.id, "cred-a-alice")
            .await
            .expect("owner"),
        Some(alice.id.clone()),
        "a tenant's own credential names its owner"
    );
    assert_eq!(
        store
            .passkey_owner(&a.id, "cred-a-bob")
            .await
            .expect("owner"),
        Some(bob.id.clone()),
        "another user's credential in the same tenant names that user"
    );
    assert_eq!(
        store
            .passkey_owner(&a.id, "cred-b-carol")
            .await
            .expect("owner"),
        None,
        "another tenant's credential is absent from this tenant"
    );
    assert_eq!(
        store
            .passkey_owner(&a.id, "cred-unknown")
            .await
            .expect("owner"),
        None,
        "an unknown credential has no owner"
    );

    let row = store
        .passkey_for_credential(&a.id, "cred-a-alice")
        .await
        .expect("row")
        .expect("the tenant's own credential is found");
    assert_eq!(row.user_id, alice.id);
    assert_eq!(row.credential_id, "cred-a-alice");
    assert_eq!(row.passkey_json, "{\"credential\":\"cred-a-alice\"}");
    assert_eq!(
        store
            .passkey_for_credential(&a.id, "cred-b-carol")
            .await
            .expect("row"),
        None,
        "a cross-tenant credential is not returned"
    );
    assert_eq!(
        store
            .passkey_for_credential(&b.id, "cred-a-alice")
            .await
            .expect("row"),
        None,
        "the other tenant does not see this tenant's credential"
    );
    assert_eq!(
        store
            .passkey_for_credential(&a.id, "cred-unknown")
            .await
            .expect("row"),
        None,
        "an unknown credential is not returned"
    );
}

async fn passkey_update_unknown_is_not_found(store: DynStore) {
    let a = new_tenant(&store, "tenant-a").await;
    let b = new_tenant(&store, "tenant-b").await;
    let user = new_user_in(&store, &a.id, "alice").await;
    store
        .add_passkey(
            &a.id,
            PasskeyRow {
                id: Uuid::new_v4(),
                user_id: user.id.clone(),
                credential_id: "cred-a".to_owned(),
                passkey_json: "{\"counter\":1}".to_owned(),
                name: "laptop".to_owned(),
                created_at: now(),
                last_used_at: None,
            },
        )
        .await
        .expect("add passkey");

    let used_at = now();
    let unknown = store
        .update_passkey(&a.id, "no-such-credential", "{\"counter\":9}", used_at)
        .await;
    assert!(
        matches!(unknown, Err(StoreError::NotFound)),
        "an unknown credential must be NotFound, got {unknown:?}"
    );
    let wrong_tenant = store
        .update_passkey(&b.id, "cred-a", "{\"counter\":9}", used_at)
        .await;
    assert!(
        matches!(wrong_tenant, Err(StoreError::NotFound)),
        "another tenant's credential must be NotFound, got {wrong_tenant:?}"
    );

    let passkeys = store
        .passkeys_for_user(&a.id, &user.id)
        .await
        .expect("list passkeys");
    assert_eq!(passkeys[0].passkey_json, "{\"counter\":1}");
    assert_eq!(passkeys[0].last_used_at, None);
}

async fn secret_hash_rejects_malformed_digest(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let canonical = hash_secret("setup-canonical");
    let parsed = SecretHash::from_hex(canonical.as_str()).expect("a canonical digest parses");
    assert_eq!(parsed, canonical);
    store
        .create_setup_token(&tenant.id, &parsed, future(), true)
        .await
        .expect("store a canonical digest");

    // The stored row is found again by the original digest, so the round-trip is exact.
    let again = SecretHash::from_hex(canonical.as_str()).expect("the original digest parses");
    assert!(
        store
            .peek_setup_token(&tenant.id, &again)
            .await
            .expect("peek by the original digest"),
        "the stored digest must be found again by the original digest"
    );

    let uppercase = canonical.as_str().to_uppercase();
    let malformed = [
        String::new(),
        "not-hex".to_owned(),
        "a".repeat(63),
        "a".repeat(65),
        "g".repeat(64),
        uppercase,
        "setup-raw-bearer-value".to_owned(),
    ];
    for raw in &malformed {
        assert!(
            matches!(SecretHash::from_hex(raw), Err(StoreError::InvalidHash)),
            "malformed digest {raw:?} must be rejected"
        );
    }
}

async fn refresh_token_rotates(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    let hash = hash_secret("refresh-1");
    store
        .create_refresh_token(RefreshTokenRow {
            session_public_id: None,
            token_hash: hash.clone(),
            tenant_id: tenant.id.clone(),
            client_id: "hatid-cli".to_owned(),
            user_id: user.id.clone(),
            family_id: "family-test".to_owned(),
            scope: "openid offline_access".to_owned(),
            auth_time: now(),
            expires_at: future(),
            revoked_at: None,
        })
        .await
        .expect("create refresh token");

    let first = store
        .consume_refresh_token(&tenant.id, &hash)
        .await
        .expect("first consume");
    assert!(first.is_some(), "the first use rotates the token");
    let second = store
        .consume_refresh_token(&tenant.id, &hash)
        .await
        .expect("second consume");
    assert!(
        second.is_none(),
        "a rotated token must not be accepted again"
    );
}

/// A fresh SQLite database that exists only for one test.
pub(super) async fn sqlite_store() -> Option<DynStore> {
    let store = super::sqlite::SqliteStore::in_memory()
        .await
        .expect("open in-memory SQLite");
    Some(Arc::new(store))
}

/// Creates a fresh PostgreSQL schema for one test and returns its name.
pub(super) async fn create_postgres_schema(url: &str) -> String {
    let schema = format!("t_{}", Uuid::new_v4().simple());
    let mut admin = PgConnection::connect(url)
        .await
        .expect("connect to test PostgreSQL");
    // `schema` is `t_` plus a UUID generated just above, so it cannot carry SQL.
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&mut admin)
        .await
        .expect("create test schema");
    schema
}

/// A fresh PostgreSQL schema for one test, or `None` when no test server is configured.
pub(super) async fn postgres_store() -> Option<DynStore> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL contract tests: HATID_TEST_POSTGRES_URL is not set");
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

async fn duplicate_tenant_slug_is_conflict(store: DynStore) {
    new_tenant(&store, "default").await;
    let err = store
        .create_tenant("default", "https://other.example")
        .await
        .expect_err("a second default tenant must be refused");
    assert!(matches!(err, StoreError::Conflict(_)), "{err:?}");
}

fn signing_key(tenant: &TenantId, kid: &str) -> SigningKeyRow {
    signing_key_with_alg(tenant, kid, "ES256")
}

/// A signing key of `alg` for `tenant`. Its JWK names only its own `kid`; its private bytes are inert fixture bytes.
fn signing_key_with_alg(tenant: &TenantId, kid: &str, alg: &str) -> SigningKeyRow {
    let created_at = now();
    SigningKeyRow {
        kid: kid.to_owned(),
        tenant_id: tenant.clone(),
        alg: alg.to_owned(),
        sealed_private_key: vec![1, 2, 3],
        public_jwk_json: format!(r#"{{"kid":"{kid}"}}"#),
        created_at,
        activate_at: created_at,
        retired_at: None,
        sealed_public_jwk: None,
    }
}

/// The `key.create` event a bootstrap writes for a key it stored. Its detail is the public `kid` and
/// `alg`, never key material.
fn key_create_audit(kid: &str) -> AuditEvent {
    key_create_audit_for(kid, "ES256")
}

/// The `key.create` event for a stored key of `alg`.
fn key_create_audit_for(kid: &str, alg: &str) -> AuditEvent {
    AuditEvent {
        actor: None,
        action: "key.create".to_owned(),
        detail: json!({ "kid": kid, "alg": alg }),
    }
}

/// The `key.create` events the store holds for `tenant`, oldest first.
async fn key_create_events(store: &DynStore, tenant: &TenantId) -> Vec<AuditRow> {
    store
        .list_audit(tenant)
        .await
        .expect("list audit events")
        .into_iter()
        .filter(|event| event.action == "key.create")
        .collect()
}

async fn add_signing_key_if_none_inserts_once(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    assert!(
        store
            .add_signing_key_if_none(signing_key(&tenant.id, "kid-a"), key_create_audit("kid-a"))
            .await
            .expect("first insert")
    );
    assert!(
        !store
            .add_signing_key_if_none(signing_key(&tenant.id, "kid-b"), key_create_audit("kid-b"))
            .await
            .expect("second insert")
    );
    // A key of another algorithm is stored next to the ES256 key: "none" means no open key of that algorithm.
    assert!(
        store
            .add_signing_key_if_none(
                signing_key_with_alg(&tenant.id, "kid-rs", "RS256"),
                key_create_audit_for("kid-rs", "RS256"),
            )
            .await
            .expect("RS256 insert")
    );
    let keys = store
        .active_signing_keys(&tenant.id)
        .await
        .expect("list keys");
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].kid, "kid-a");
    assert_eq!(keys[1].kid, "kid-rs");

    // Only the stored keys are audited: the refused second ES256 insert writes no event.
    let events = key_create_events(&store, &tenant.id).await;
    assert_eq!(events.len(), 2, "one event for each stored key");
    assert_eq!(events[0].actor, None, "the bootstrap has no actor");
    assert_eq!(events[0].detail, json!({ "kid": "kid-a", "alg": "ES256" }));
    assert_eq!(events[1].detail, json!({ "kid": "kid-rs", "alg": "RS256" }));

    // A second open key of one algorithm is refused by the database as well, so rotation must end the old key first.
    assert!(
        store
            .add_signing_key(signing_key(&tenant.id, "kid-c"))
            .await
            .is_err(),
        "a second open ES256 key is refused"
    );
    assert_eq!(
        store
            .active_signing_keys(&tenant.id)
            .await
            .expect("list keys")
            .len(),
        2
    );
}

/// The first key's audit event cannot be stored, so the start fails and the key is not stored. The
/// fault is installed by the backend before this runs. Nothing is stored and no event is written.
async fn add_signing_key_refuses_when_its_audit_fails(store: &DynStore, tenant: &TenantId) {
    let failed = store
        .add_signing_key_if_none(
            signing_key(tenant, "kid-doomed"),
            key_create_audit("kid-doomed"),
        )
        .await;
    assert!(
        matches!(failed, Err(StoreError::Db(_))),
        "the injected audit fault is a database error"
    );
    assert!(
        store
            .active_signing_keys(tenant)
            .await
            .expect("list keys")
            .is_empty(),
        "the key rolled back with its audit event"
    );
    assert_eq!(
        key_create_events(store, tenant).await.len(),
        0,
        "a refused key writes no event"
    );
}

/// Once the fault is cleared, the same first key is stored, with its one event.
async fn add_signing_key_stores_after_the_fault_clears(store: &DynStore, tenant: &TenantId) {
    assert!(
        store
            .add_signing_key_if_none(
                signing_key(tenant, "kid-doomed"),
                key_create_audit("kid-doomed")
            )
            .await
            .expect("retry after the fault")
    );
    assert_eq!(
        store
            .active_signing_keys(tenant)
            .await
            .expect("list keys")
            .len(),
        1
    );
    assert_eq!(key_create_events(store, tenant).await.len(), 1);
}

/// SQLite: the fault is a trigger on the in-memory database the store uses, removed before the retry.
#[tokio::test]
async fn sqlite_key_audit_failure_rolls_back_the_key() {
    let concrete = super::sqlite::SqliteStore::in_memory()
        .await
        .expect("open in-memory SQLite");
    let pool = concrete.pool_for_tests().clone();
    sqlx::query(SQLITE_KEY_AUDIT_FAILURE)
        .execute(&pool)
        .await
        .expect("install the key audit fault");
    let store: DynStore = Arc::new(concrete);
    let tenant = new_tenant(&store, "default").await;
    add_signing_key_refuses_when_its_audit_fails(&store, &tenant.id).await;
    sqlx::query("DROP TRIGGER fail_injected_key_audit")
        .execute(&pool)
        .await
        .expect("remove the key audit fault");
    add_signing_key_stores_after_the_fault_clears(&store, &tenant.id).await;
}

/// PostgreSQL: the fault is a trigger in the test's own schema, removed before the retry.
#[tokio::test]
async fn postgres_key_audit_failure_rolls_back_the_key() {
    let app = format!("hatid-key-audit-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let mut conn = PgConnection::connect_with(&options)
        .await
        .expect("connection for the key audit fault");
    for statement in [POSTGRES_AUDIT_FAILURE_FUNCTION, POSTGRES_KEY_AUDIT_FAILURE] {
        sqlx::query(statement)
            .execute(&mut conn)
            .await
            .expect("install the key audit fault");
    }
    let tenant = new_tenant(&store, "default").await;
    add_signing_key_refuses_when_its_audit_fails(&store, &tenant.id).await;
    sqlx::query("DROP TRIGGER fail_injected_key_audit ON audit_events")
        .execute(&mut conn)
        .await
        .expect("remove the key audit fault");
    add_signing_key_stores_after_the_fault_clears(&store, &tenant.id).await;
}

/// Expands the contract case list as `#[tokio::test]` functions in the calling module. The list
/// is written here once; each backend module invokes this macro with its own constructor.
/// A case is skipped (passes with a notice) when the constructor returns `None`.
fn passkey_for(user: &UserId, credential_id: &str) -> PasskeyRow {
    PasskeyRow {
        id: Uuid::new_v4(),
        user_id: UserId(user.0),
        credential_id: credential_id.to_owned(),
        passkey_json: "{}".to_owned(),
        name: "test passkey".to_owned(),
        created_at: now(),
        last_used_at: None,
    }
}

fn completion_for(user: &UserId, username: &str, credential_id: &str) -> BootstrapCompletion {
    BootstrapCompletion {
        expected_issuer: ISSUER.to_owned(),
        username: username.to_owned(),
        display_name: None,
        passkey: passkey_for(user, credential_id),
        admin_group: "hatid-admins".to_owned(),
        audit_action: "admin.bootstrap".to_owned(),
        audit_detail: serde_json::json!({ "username": username }),
    }
}

async fn complete_bootstrap_commits_every_write(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let hash = hash_secret("setup-commit");
    store
        .create_setup_token(&tenant.id, &hash, future(), true)
        .await
        .expect("create setup token");
    let admin = UserId(Uuid::new_v4());

    let created = store
        .complete_bootstrap(
            &tenant.id,
            &hash,
            completion_for(&admin, "alice", "cred-alice"),
        )
        .await
        .expect("complete setup")
        .expect("the setup token was usable");

    assert_eq!(created.id, admin);
    assert_eq!(created.username, "alice");
    assert!(
        store
            .is_member(&tenant.id, "hatid-admins", &admin)
            .await
            .expect("membership")
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &admin)
            .await
            .expect("passkeys")
            .len(),
        1
    );
    let tenant_row = store
        .default_tenant()
        .await
        .expect("read tenant")
        .expect("the tenant exists");
    assert!(tenant_row.issuer_locked);
    assert!(
        !store
            .peek_setup_token(&tenant.id, &hash)
            .await
            .expect("peek after use")
    );
}

async fn complete_bootstrap_rolls_back_on_duplicate_credential(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let hash = hash_secret("setup-duplicate");
    store
        .create_setup_token(&tenant.id, &hash, future(), true)
        .await
        .expect("create setup token");
    // Another user already holds the credential ID the new administrator will register. The
    // passkey insert fails after the user, the admin membership and the token have been written.
    let other = new_user_in(&store, &tenant.id, "bob").await;
    store
        .add_passkey(&tenant.id, passkey_for(&other.id, "cred-shared"))
        .await
        .expect("seed a passkey");
    let admin = UserId(Uuid::new_v4());

    let err = store
        .complete_bootstrap(
            &tenant.id,
            &hash,
            completion_for(&admin, "alice", "cred-shared"),
        )
        .await
        .expect_err("the credential is already registered");
    assert!(
        matches!(&err, StoreError::Conflict(message) if message == CREDENTIAL_REGISTERED),
        "{err:?}"
    );

    assert!(
        store
            .peek_setup_token(&tenant.id, &hash)
            .await
            .expect("peek after rollback"),
        "the setup token is still usable"
    );
    assert!(
        store
            .get_user(&tenant.id, &admin)
            .await
            .expect("lookup")
            .is_none(),
        "no administrator was created"
    );
    assert!(
        !store
            .default_tenant()
            .await
            .expect("read tenant")
            .expect("the tenant exists")
            .issuer_locked,
        "the issuer stays unlocked"
    );

    let retry = store
        .complete_bootstrap(
            &tenant.id,
            &hash,
            completion_for(&admin, "alice", "cred-alice"),
        )
        .await
        .expect("retry setup")
        .expect("the setup token is still usable");
    assert_eq!(retry.username, "alice");
}

async fn complete_bootstrap_rolls_back_on_taken_username(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let hash = hash_secret("setup-taken");
    store
        .create_setup_token(&tenant.id, &hash, future(), true)
        .await
        .expect("create setup token");
    new_user_in(&store, &tenant.id, "bob").await;
    let admin = UserId(Uuid::new_v4());

    let err = store
        .complete_bootstrap(&tenant.id, &hash, completion_for(&admin, "bob", "cred-bob"))
        .await
        .expect_err("the username is taken");
    assert!(
        matches!(&err, StoreError::Conflict(message) if message == USERNAME_TAKEN),
        "{err:?}"
    );
    assert!(
        store
            .peek_setup_token(&tenant.id, &hash)
            .await
            .expect("peek after rollback")
    );
    let passkeys = store
        .passkeys_for_user(&tenant.id, &admin)
        .await
        .expect("passkeys");
    assert_eq!(passkeys.len(), 0, "the failed setup stored no passkey");
}

async fn complete_bootstrap_refuses_spent_token(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let hash = hash_secret("setup-spent");
    store
        .create_setup_token(&tenant.id, &hash, future(), true)
        .await
        .expect("create setup token");
    assert!(
        store
            .consume_setup_token(&tenant.id, &hash)
            .await
            .expect("spend the token")
    );
    let admin = UserId(Uuid::new_v4());

    let outcome = store
        .complete_bootstrap(
            &tenant.id,
            &hash,
            completion_for(&admin, "alice", "cred-alice"),
        )
        .await
        .expect("a spent token is not an error");
    assert!(outcome.is_none(), "a spent token completes nothing");
    assert!(
        store
            .get_user(&tenant.id, &admin)
            .await
            .expect("lookup")
            .is_none()
    );
    assert!(
        !store
            .default_tenant()
            .await
            .expect("read tenant")
            .expect("the tenant exists")
            .issuer_locked
    );
}

fn refresh_token(tenant: &TenantId, user: &UserId, raw: &str) -> RefreshTokenRow {
    RefreshTokenRow {
        session_public_id: None,
        token_hash: hash_secret(raw),
        tenant_id: tenant.clone(),
        client_id: "hatid-cli".to_owned(),
        user_id: user.clone(),
        family_id: format!("family-{raw}"),
        scope: "openid offline_access".to_owned(),
        auth_time: now(),
        expires_at: future(),
        revoked_at: None,
    }
}

fn issued_audit(user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(user.clone()),
        action: "token.issued".to_owned(),
        detail: json!({ "client_id": "hatid-cli" }),
    }
}

/// An audit event whose actor is not a principal, so the insert fails on its foreign key.
fn unknown_actor_audit() -> AuditEvent {
    AuditEvent {
        actor: Some(UserId(Uuid::new_v4())),
        action: "token.issued".to_owned(),
        detail: json!({ "client_id": "hatid-cli" }),
    }
}

const REDIRECT: &str = "http://127.0.0.1/callback";

async fn redeem_binds_client_redirect_and_challenge(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_auth_code(auth_code(&tenant.id, &user.id, "code-bound", future()))
        .await
        .expect("create auth code");
    let hash = hash_secret("code-bound");
    let good = CodeBinding {
        client_id: "hatid-cli",
        grant: "authorization_code",
        secret_hash: None,
        redirect_uri: REDIRECT,
        challenge: Some("challenge-1"),
    };

    // Each mismatch returns nothing and leaves the code redeemable.
    let mismatches = [
        CodeBinding {
            client_id: "other",
            grant: "authorization_code",
            secret_hash: None,
            ..good
        },
        CodeBinding {
            redirect_uri: "http://127.0.0.1:9/callback",
            ..good
        },
        CodeBinding {
            challenge: Some("challenge-2"),
            ..good
        },
        CodeBinding {
            challenge: None,
            ..good
        },
    ];
    for binding in mismatches {
        let refused = store
            .redeem_auth_code(&tenant.id, &hash, binding, None, issued_audit(&user.id))
            .await
            .expect("a mismatch is not a database error");
        assert!(refused.is_none(), "{binding:?} must not redeem the code");
        assert!(
            store
                .peek_auth_code(&tenant.id, &hash)
                .await
                .expect("peek after a mismatch")
                .is_some(),
            "a mismatch spends nothing"
        );
    }

    let redeemed = store
        .redeem_auth_code(&tenant.id, &hash, good, None, issued_audit(&user.id))
        .await
        .expect("redeem with the right binding")
        .expect("the right binding redeems the code");
    assert_eq!(redeemed.user_id, user.id);
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash)
            .await
            .expect("peek after redeem")
            .is_none(),
        "the redeemed code is spent"
    );
    assert!(
        store
            .redeem_auth_code(&tenant.id, &hash, good, None, issued_audit(&user.id))
            .await
            .expect("second redeem")
            .is_none(),
        "a spent code never redeems again"
    );
}

async fn unchallenged_code_refuses_a_verifier(store: DynStore) {
    // A code issued without a challenge (a confidential client's) is bound to no verifier, so a
    // redemption that carries one is refused and spends nothing. Without one, it redeems.
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    let mut code = auth_code(&tenant.id, &user.id, "code-none", future());
    code.code_challenge = None;
    store
        .create_auth_code(code)
        .await
        .expect("create auth code");
    let redeem = |challenge| {
        let store = store.clone();
        let tenant = tenant.id.clone();
        let audit = issued_audit(&user.id);
        async move {
            store
                .redeem_auth_code(
                    &tenant,
                    &hash_secret("code-none"),
                    CodeBinding {
                        client_id: "hatid-cli",
                        grant: "authorization_code",
                        secret_hash: None,
                        redirect_uri: REDIRECT,
                        challenge,
                    },
                    None,
                    audit,
                )
                .await
                .expect("redeem")
        }
    };
    assert!(
        redeem(Some("challenge-1")).await.is_none(),
        "a challenge never matches an unchallenged code"
    );
    assert!(
        redeem(None).await.is_some(),
        "the refusal spent nothing, so the code still redeems"
    );
}

async fn redeem_failure_keeps_the_code(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_auth_code(auth_code(&tenant.id, &user.id, "code-retry", future()))
        .await
        .expect("create auth code");
    let hash = hash_secret("code-retry");
    let origin = store
        .peek_auth_code(&tenant.id, &hash)
        .await
        .expect("peek")
        .expect("the code is redeemable");
    let binding = CodeBinding {
        client_id: "hatid-cli",
        grant: "authorization_code",
        secret_hash: None,
        redirect_uri: REDIRECT,
        challenge: Some("challenge-1"),
    };

    // A successor whose hash is already stored fails its insert, so the redemption rolls back.
    store
        .create_refresh_token(code_continuation(&origin, "refresh-taken"))
        .await
        .expect("seed a refresh token");
    let clash = store
        .redeem_auth_code(
            &tenant.id,
            &hash,
            binding,
            Some(code_continuation(&origin, "refresh-taken")),
            issued_audit(&user.id),
        )
        .await;
    assert!(
        clash.is_err(),
        "the duplicate successor must fail: {clash:?}"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash)
            .await
            .expect("peek")
            .is_some(),
        "the failed redemption leaves the code unspent"
    );

    // An audit event that cannot be written fails the same way.
    let bad_audit = store
        .redeem_auth_code(
            &tenant.id,
            &hash,
            binding,
            Some(code_continuation(&origin, "refresh-unwritten")),
            unknown_actor_audit(),
        )
        .await;
    assert!(
        bad_audit.is_err(),
        "the unknown actor must fail: {bad_audit:?}"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash)
            .await
            .expect("peek")
            .is_some(),
        "a failed audit leaves the code unspent"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-unwritten"))
            .await
            .expect("peek the rolled-back successor")
            .is_none(),
        "a failed audit rolls back the successor too"
    );

    let retry = store
        .redeem_auth_code(
            &tenant.id,
            &hash,
            binding,
            Some(code_continuation(&origin, "refresh-fresh")),
            issued_audit(&user.id),
        )
        .await
        .expect("retry")
        .expect("the retry redeems the code");
    assert_eq!(retry.user_id, user.id);
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-fresh"))
            .await
            .expect("peek the successor")
            .is_some(),
        "the retry stored its successor"
    );
}

/// The successor that a redemption of `origin` may store: the same tenant, client, user, scope and
/// auth time as the code, with a fresh token value and expiry.
fn code_continuation(origin: &AuthCodeRow, raw: &str) -> RefreshTokenRow {
    RefreshTokenRow {
        session_public_id: None,
        token_hash: hash_secret(raw),
        tenant_id: origin.tenant_id.clone(),
        client_id: origin.client_id.clone(),
        user_id: origin.user_id.clone(),
        family_id: Uuid::new_v4().to_string(),
        scope: origin.scope.clone(),
        auth_time: origin.auth_time,
        expires_at: future(),
        revoked_at: None,
    }
}

/// One successor per field a redemption must keep, each differing from `origin` in exactly that
/// field.
fn code_mismatched_successors(origin: &AuthCodeRow) -> Vec<(&'static str, RefreshTokenRow)> {
    vec![
        (
            "tenant",
            RefreshTokenRow {
                tenant_id: TenantId(Uuid::new_v4()),
                ..code_continuation(origin, "c-tenant")
            },
        ),
        (
            "client",
            RefreshTokenRow {
                client_id: "other-client".to_owned(),
                ..code_continuation(origin, "c-client")
            },
        ),
        (
            "user",
            RefreshTokenRow {
                user_id: UserId(Uuid::new_v4()),
                ..code_continuation(origin, "c-user")
            },
        ),
        (
            "scope",
            RefreshTokenRow {
                scope: "openid profile".to_owned(),
                ..code_continuation(origin, "c-scope")
            },
        ),
        (
            "auth_time",
            RefreshTokenRow {
                auth_time: origin.auth_time - Duration::seconds(1),
                ..code_continuation(origin, "c-auth")
            },
        ),
        (
            "revoked",
            RefreshTokenRow {
                revoked_at: Some(now()),
                ..code_continuation(origin, "c-revoked")
            },
        ),
        (
            "expired",
            RefreshTokenRow {
                expires_at: past(),
                ..code_continuation(origin, "c-expired")
            },
        ),
    ]
}

/// A redemption whose successor does not continue the code is refused. The code stays redeemable
/// and no successor is stored. A continuing successor then redeems the code and is stored.
async fn redeem_successor_must_continue_the_code(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_auth_code(auth_code(&tenant.id, &user.id, "code-bound", future()))
        .await
        .expect("create auth code");
    let hash = hash_secret("code-bound");
    let origin = store
        .peek_auth_code(&tenant.id, &hash)
        .await
        .expect("peek")
        .expect("the code is redeemable");
    let binding = CodeBinding {
        client_id: "hatid-cli",
        grant: "authorization_code",
        secret_hash: None,
        redirect_uri: REDIRECT,
        challenge: Some("challenge-1"),
    };

    for (field, successor) in code_mismatched_successors(&origin) {
        let successor_hash = successor.token_hash.clone();
        let refused = store
            .redeem_auth_code(
                &tenant.id,
                &hash,
                binding,
                Some(successor),
                issued_audit(&user.id),
            )
            .await
            .expect("a mismatched successor is refused, not a database error");
        assert!(
            refused.is_none(),
            "a successor with a different {field} must not redeem"
        );
        assert!(
            store
                .peek_auth_code(&tenant.id, &hash)
                .await
                .expect("peek")
                .is_some(),
            "a refused {field} leaves the code redeemable"
        );
        assert!(
            store
                .peek_refresh_token(&tenant.id, &successor_hash)
                .await
                .expect("peek")
                .is_none(),
            "a refused {field} stores no successor"
        );
    }

    let redeemed = store
        .redeem_auth_code(
            &tenant.id,
            &hash,
            binding,
            Some(code_continuation(&origin, "c-valid")),
            issued_audit(&user.id),
        )
        .await
        .expect("a valid redemption")
        .expect("a continuing successor redeems the code");
    assert_eq!(redeemed.user_id, user.id);
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("c-valid"))
            .await
            .expect("peek")
            .is_some(),
        "the continuing successor is stored"
    );
}

/// The successor that continues `origin`: the same tenant, client, user, scope and auth time, with
/// a fresh token value and expiry.
fn continuation(origin: &RefreshTokenRow, raw: &str) -> RefreshTokenRow {
    RefreshTokenRow {
        session_public_id: None,
        token_hash: hash_secret(raw),
        tenant_id: origin.tenant_id.clone(),
        client_id: origin.client_id.clone(),
        user_id: origin.user_id.clone(),
        family_id: origin.family_id.clone(),
        scope: origin.scope.clone(),
        auth_time: origin.auth_time,
        expires_at: future(),
        revoked_at: None,
    }
}

/// Reads a stored refresh token back, so a successor can be built from the row the store holds.
async fn stored_refresh(store: &DynStore, tenant: &TenantId, raw: &str) -> RefreshTokenRow {
    store
        .peek_refresh_token(tenant, &hash_secret(raw))
        .await
        .expect("peek")
        .expect("the token is current")
}

/// After the rolled-back attempts, a retry succeeds. The old token is then spent, and a replay of it
/// fails and revokes the retry's successor with the rest of the family.
async fn retry_after_rollback_then_replay(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    origin: &RefreshTokenRow,
    old: &SecretHash,
) {
    let retry = store
        .rotate_refresh_token(
            tenant,
            old,
            refresh_check("hatid-cli"),
            Some(continuation(origin, "refresh-retry")),
            issued_audit(user),
        )
        .await
        .expect("retry the rotation")
        .expect("the retry rotates the token");
    assert_eq!(retry.user_id, *user);
    assert!(
        store
            .peek_refresh_token(tenant, old)
            .await
            .expect("peek")
            .is_none(),
        "the rotated token is spent"
    );
    let replay = store
        .rotate_refresh_token(
            tenant,
            old,
            refresh_check("hatid-cli"),
            Some(continuation(origin, "refresh-replay")),
            issued_audit(user),
        )
        .await
        .expect("replay the old token");
    assert!(replay.is_none(), "reusing the old token fails");
    assert!(
        store
            .peek_refresh_token(tenant, &hash_secret("refresh-retry"))
            .await
            .expect("peek")
            .is_none(),
        "the replay revokes the retry's successor with the rest of the family"
    );
}

async fn rotation_checks_client_and_keeps_old_token_on_failure(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &user.id, "refresh-old"))
        .await
        .expect("create refresh token");
    let old = hash_secret("refresh-old");
    let origin = stored_refresh(&store, &tenant.id, "refresh-old").await;

    let wrong_client = store
        .rotate_refresh_token(
            &tenant.id,
            &old,
            refresh_check("other-client"),
            Some(continuation(&origin, "refresh-wrong")),
            issued_audit(&user.id),
        )
        .await
        .expect("a wrong client is not a database error");
    assert!(
        wrong_client.is_none(),
        "another client cannot rotate the token"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &old)
            .await
            .expect("peek")
            .is_some(),
        "the wrong client spends nothing"
    );

    store
        .create_refresh_token(refresh_token(&tenant.id, &user.id, "refresh-taken"))
        .await
        .expect("seed a refresh token");
    let clash = store
        .rotate_refresh_token(
            &tenant.id,
            &old,
            refresh_check("hatid-cli"),
            Some(continuation(&origin, "refresh-taken")),
            issued_audit(&user.id),
        )
        .await;
    assert!(
        clash.is_err(),
        "the duplicate successor must fail: {clash:?}"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &old)
            .await
            .expect("peek")
            .is_some(),
        "a failed successor insert leaves the old token usable"
    );

    let bad_audit = store
        .rotate_refresh_token(
            &tenant.id,
            &old,
            refresh_check("hatid-cli"),
            Some(continuation(&origin, "refresh-unwritten")),
            unknown_actor_audit(),
        )
        .await;
    assert!(
        bad_audit.is_err(),
        "the unknown actor must fail: {bad_audit:?}"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &old)
            .await
            .expect("peek")
            .is_some(),
        "a failed audit leaves the old token usable"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-unwritten"))
            .await
            .expect("peek")
            .is_none(),
        "a failed audit rolls back the successor"
    );

    retry_after_rollback_then_replay(&store, &tenant.id, &user.id, &origin, &old).await;
}

/// One successor per field a rotation must keep, each differing from `origin` in exactly that field.
fn mismatched_successors(origin: &RefreshTokenRow) -> Vec<(&'static str, RefreshTokenRow)> {
    vec![
        (
            "tenant",
            RefreshTokenRow {
                tenant_id: TenantId(Uuid::new_v4()),
                ..continuation(origin, "s-tenant")
            },
        ),
        (
            "client",
            RefreshTokenRow {
                client_id: "other-client".to_owned(),
                ..continuation(origin, "s-client")
            },
        ),
        (
            "user",
            RefreshTokenRow {
                user_id: UserId(Uuid::new_v4()),
                ..continuation(origin, "s-user")
            },
        ),
        (
            "family",
            RefreshTokenRow {
                family_id: "another-family".to_owned(),
                ..continuation(origin, "s-family")
            },
        ),
        (
            "scope",
            RefreshTokenRow {
                scope: "openid".to_owned(),
                ..continuation(origin, "s-scope")
            },
        ),
        (
            "auth_time",
            RefreshTokenRow {
                auth_time: origin.auth_time - Duration::seconds(1),
                ..continuation(origin, "s-auth")
            },
        ),
        (
            "revoked",
            RefreshTokenRow {
                revoked_at: Some(now()),
                ..continuation(origin, "s-revoked")
            },
        ),
        (
            "expired",
            RefreshTokenRow {
                expires_at: past(),
                ..continuation(origin, "s-expired")
            },
        ),
    ]
}

/// A successor must continue the token it replaces. A mismatch in any bound field, a revoked or
/// expired successor, or a successor for another tenant is refused without spending the old token
/// or storing anything.
async fn rotation_successor_must_continue_the_token(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &user.id, "refresh-bound"))
        .await
        .expect("create refresh token");
    let old = hash_secret("refresh-bound");
    let origin = stored_refresh(&store, &tenant.id, "refresh-bound").await;

    let mismatches = mismatched_successors(&origin);
    for (field, successor) in mismatches {
        let successor_hash = successor.token_hash.clone();
        let refused = store
            .rotate_refresh_token(
                &tenant.id,
                &old,
                refresh_check("hatid-cli"),
                Some(successor),
                issued_audit(&user.id),
            )
            .await
            .expect("a mismatched successor is refused, not a database error");
        assert!(
            refused.is_none(),
            "a successor with a different {field} must not rotate"
        );
        assert!(
            store
                .peek_refresh_token(&tenant.id, &old)
                .await
                .expect("peek")
                .is_some(),
            "a refused {field} leaves the old token usable"
        );
        assert!(
            store
                .peek_refresh_token(&tenant.id, &successor_hash)
                .await
                .expect("peek")
                .is_none(),
            "a refused {field} stores no successor"
        );
    }

    let rotated = store
        .rotate_refresh_token(
            &tenant.id,
            &old,
            refresh_check("hatid-cli"),
            Some(continuation(&origin, "s-valid")),
            issued_audit(&user.id),
        )
        .await
        .expect("a valid successor")
        .expect("a continuing successor rotates the token");
    assert_eq!(rotated.client_id, "hatid-cli");
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("s-valid"))
            .await
            .expect("peek")
            .is_some(),
        "the continuing successor is current"
    );
}

/// Two requests peek the same token before either rotates. The rotations run one after the other,
/// so the second finds the token already rotated away. That is a replay, so only the first may
/// rotate, and the replay revokes the winner's successor with the rest of the family.
async fn rotation_replay_has_one_winner(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &user.id, "refresh-old"))
        .await
        .expect("create refresh token");
    let old = hash_secret("refresh-old");
    let origin = stored_refresh(&store, &tenant.id, "refresh-old").await;

    assert!(
        store
            .peek_refresh_token(&tenant.id, &old)
            .await
            .expect("peek")
            .is_some()
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &old)
            .await
            .expect("peek")
            .is_some()
    );
    let winner = store
        .rotate_refresh_token(
            &tenant.id,
            &old,
            refresh_check("hatid-cli"),
            Some(continuation(&origin, "refresh-next")),
            issued_audit(&user.id),
        )
        .await
        .expect("rotate")
        .expect("the first rotation wins");
    assert_eq!(winner.client_id, "hatid-cli");
    let loser = store
        .rotate_refresh_token(
            &tenant.id,
            &old,
            refresh_check("hatid-cli"),
            Some(continuation(&origin, "refresh-loser")),
            issued_audit(&user.id),
        )
        .await
        .expect("rotate again");
    assert!(
        loser.is_none(),
        "the second rotation of the same token is refused"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-loser"))
            .await
            .expect("peek")
            .is_none(),
        "a refused rotation stores no successor"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-next"))
            .await
            .expect("peek")
            .is_none(),
        "the second use of the rotated token is a replay, so the winner's successor is revoked too"
    );
    assert!(
        audit_actions(&store, &tenant.id)
            .await
            .iter()
            .any(|action| action == "token.reuse_detected"),
        "the replay is audited"
    );
}

/// Rotates `origin_raw` to `next_raw` for `hatid-cli`, asserts that the rotation succeeds, and returns
/// the stored successor.
async fn rotate_to(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    origin_raw: &str,
    next_raw: &str,
) -> RefreshTokenRow {
    let origin = stored_refresh(store, tenant, origin_raw).await;
    store
        .rotate_refresh_token(
            tenant,
            &hash_secret(origin_raw),
            refresh_check("hatid-cli"),
            Some(continuation(&origin, next_raw)),
            issued_audit(user),
        )
        .await
        .expect("rotate")
        .expect("the current token rotates");
    stored_refresh(store, tenant, next_raw).await
}

/// Replaying a rotated token revokes every current token of its family, and nothing else. A token of
/// the family that is already rotated stays rotated, and the replay is audited.
async fn rotated_replay_revokes_the_family(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &user.id, "chain-1"))
        .await
        .expect("create refresh token");
    rotate_to(&store, &tenant.id, &user.id, "chain-1", "chain-2").await;
    let successor = rotate_to(&store, &tenant.id, &user.id, "chain-2", "chain-3").await;

    let revoked = store
        .replay_refresh_token(
            &tenant.id,
            &hash_secret("chain-1"),
            refresh_check("hatid-cli"),
        )
        .await
        .expect("replay the first token");
    assert!(revoked, "replaying a rotated token revokes its family");
    for raw in ["chain-1", "chain-2", "chain-3"] {
        assert!(
            store
                .peek_refresh_token(&tenant.id, &hash_secret(raw))
                .await
                .expect("peek")
                .is_none(),
            "{raw} is not current after the family was revoked"
        );
    }
    let rejected = store
        .rotate_refresh_token(
            &tenant.id,
            &hash_secret("chain-3"),
            refresh_check("hatid-cli"),
            Some(continuation(&successor, "chain-4")),
            issued_audit(&user.id),
        )
        .await
        .expect("rotate the revoked successor");
    assert!(rejected.is_none(), "a revoked successor cannot rotate");
    assert!(
        audit_actions(&store, &tenant.id)
            .await
            .iter()
            .any(|action| action == "token.reuse_detected"),
        "the replay is audited"
    );
}

/// Whether the store has audited a `token.reuse_detected` event for `tenant`.
async fn replay_logged(store: &DynStore, tenant: &TenantId) -> bool {
    audit_actions(store, tenant)
        .await
        .iter()
        .any(|action| action == "token.reuse_detected")
}

/// Whether `raw` is still a current refresh token of `tenant`.
async fn token_is_current(store: &DynStore, tenant: &TenantId, raw: &str) -> bool {
    store
        .peek_refresh_token(tenant, &hash_secret(raw))
        .await
        .expect("peek")
        .is_some()
}

/// A client with one refresh chain: `chain-r1` was rotated to `chain-r2`, and then the client's secret was
/// rotated to `new-r`. Returns the tenant and the administrator who made the changes.
async fn chain_with_rotated_secret(store: &DynStore) -> (TenantId, UserId) {
    let tenant = new_tenant(store, "default").await;
    let admin = new_user_in(store, &tenant.id, "admin").await;
    let alice = new_user_in(store, &tenant.id, "alice").await;
    store
        .create_client_audited(
            &tenant.id,
            confidential_client("app-r", "old-r"),
            client_audit(&admin.id, "client.create", "app-r"),
        )
        .await
        .expect("register");
    store
        .create_refresh_token(client_refresh(
            &tenant.id,
            &alice.id,
            "app-r",
            "chain-r1",
            "openid offline_access",
        ))
        .await
        .expect("refresh token");
    let origin = stored_refresh(store, &tenant.id, "chain-r1").await;
    let old = hash_secret("old-r");
    store
        .rotate_refresh_token(
            &tenant.id,
            &hash_secret("chain-r1"),
            ClientCheck {
                client_id: "app-r",
                grant: "refresh_token",
                secret_hash: Some(old.as_str()),
            },
            Some(continuation(&origin, "chain-r2")),
            issued_audit(&alice.id),
        )
        .await
        .expect("rotate")
        .expect("the current token rotates");
    let new = hash_secret("new-r");
    store
        .rotate_client_secret_audited(
            &tenant.id,
            "app-r",
            &new,
            client_audit(&admin.id, "client.secret.rotate", "app-r"),
        )
        .await
        .expect("rotate the secret");
    (tenant.id, admin.id)
}

/// A replay under a rotated-away secret revokes nothing: the family stays current and no refusal is audited.
async fn replay_with_a_stale_secret_revokes_nothing(store: DynStore) {
    let (tenant, _) = chain_with_rotated_secret(&store).await;
    let old = hash_secret("old-r");
    let rotated_secret = store
        .replay_refresh_token(
            &tenant,
            &hash_secret("chain-r1"),
            ClientCheck {
                client_id: "app-r",
                grant: "refresh_token",
                secret_hash: Some(old.as_str()),
            },
        )
        .await
        .expect("a stale secret is not a database error");
    assert!(!rotated_secret, "a rotated-away secret revokes nothing");
    assert!(token_is_current(&store, &tenant, "chain-r2").await);
}

/// A replay by a client that lost the refresh grant, or by a client ID that names no client, revokes nothing. The
/// same replay with the current binding then revokes the family, so the refusals come from the binding.
async fn replay_with_a_lost_grant_or_unknown_client_revokes_nothing(store: DynStore) {
    let (tenant, admin) = chain_with_rotated_secret(&store).await;
    let new = hash_secret("new-r");
    let original = store
        .get_client(&tenant, "app-r")
        .await
        .expect("read the client")
        .expect("the client is registered")
        .grant_types_json;
    store
        .update_client_audited(
            &tenant,
            "app-r",
            ClientPatch {
                id_token_signed_response_alg: None,
                grant_types_json: Some(json!(["authorization_code"]).to_string()),
                ..ClientPatch::default()
            },
            client_audit(&admin, "client.update", "app-r"),
        )
        .await
        .expect("drop the refresh grant");
    let lost_grant = store
        .replay_refresh_token(
            &tenant,
            &hash_secret("chain-r1"),
            ClientCheck {
                client_id: "app-r",
                grant: "refresh_token",
                secret_hash: Some(new.as_str()),
            },
        )
        .await
        .expect("a lost grant is not a database error");
    assert!(
        !lost_grant,
        "a client that lost the refresh grant revokes nothing"
    );
    assert!(token_is_current(&store, &tenant, "chain-r2").await);
    assert!(
        !replay_logged(&store, &tenant).await,
        "no refusal is audited as a replay"
    );

    let unknown_client = store
        .replay_refresh_token(
            &tenant,
            &hash_secret("chain-r1"),
            ClientCheck {
                client_id: "app-missing",
                grant: "refresh_token",
                secret_hash: None,
            },
        )
        .await
        .expect("an unknown client is not a database error");
    assert!(!unknown_client, "an unknown client revokes nothing");
    assert!(token_is_current(&store, &tenant, "chain-r2").await);

    store
        .update_client_audited(
            &tenant,
            "app-r",
            ClientPatch {
                id_token_signed_response_alg: None,
                grant_types_json: Some(original),
                ..ClientPatch::default()
            },
            client_audit(&admin, "client.update", "app-r"),
        )
        .await
        .expect("restore the refresh grant");
    let revoked = store
        .replay_refresh_token(
            &tenant,
            &hash_secret("chain-r1"),
            ClientCheck {
                client_id: "app-r",
                grant: "refresh_token",
                secret_hash: Some(new.as_str()),
            },
        )
        .await
        .expect("replay with the current binding");
    assert!(
        revoked,
        "with the current binding the replay revokes the family"
    );
    assert!(!token_is_current(&store, &tenant, "chain-r2").await);
    assert!(
        replay_logged(&store, &tenant).await,
        "the replay is audited"
    );
}

/// A replay revokes only the family it belongs to. The same family name under another client, another
/// user or another tenant is not touched, and a wrong client's replay changes nothing.
async fn replay_is_scoped_to_the_token_family(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    new_client(&store, &tenant.id, "other-client").await;
    let other_tenant = new_tenant(&store, "second").await;
    let twin_user = new_user_in(&store, &other_tenant.id, "twin").await;
    new_client(&store, &other_tenant.id, "hatid-cli").await;

    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "a1"))
        .await
        .expect("create a1");
    rotate_to(&store, &tenant.id, &alice.id, "a1", "a2").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "sibling"))
        .await
        .expect("a second sign-in of alice");
    store
        .create_refresh_token(refresh_token(&tenant.id, &bob.id, "b1"))
        .await
        .expect("bob's sign-in");
    // Rows that carry the same family name as a1 but belong elsewhere. A replay must not reach them.
    store
        .create_refresh_token(RefreshTokenRow {
            client_id: "other-client".to_owned(),
            family_id: "family-a1".to_owned(),
            ..refresh_token(&tenant.id, &alice.id, "same-family-other-client")
        })
        .await
        .expect("same family, other client");
    store
        .create_refresh_token(RefreshTokenRow {
            family_id: "family-a1".to_owned(),
            ..refresh_token(&tenant.id, &bob.id, "same-family-other-user")
        })
        .await
        .expect("same family, other user");
    store
        .create_refresh_token(RefreshTokenRow {
            family_id: "family-a1".to_owned(),
            ..refresh_token(&other_tenant.id, &twin_user.id, "same-family-other-tenant")
        })
        .await
        .expect("same family, other tenant");

    let by_other_client = store
        .replay_refresh_token(
            &tenant.id,
            &hash_secret("a1"),
            refresh_check("other-client"),
        )
        .await
        .expect("a wrong client's replay");
    assert!(!by_other_client, "another client's replay revokes nothing");
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("a2"))
            .await
            .expect("peek")
            .is_some(),
        "a wrong client's replay leaves the family current"
    );

    let revoked = store
        .replay_refresh_token(&tenant.id, &hash_secret("a1"), refresh_check("hatid-cli"))
        .await
        .expect("replay");
    assert!(revoked, "the owning client's replay revokes the family");
    for raw in ["a1", "a2"] {
        assert!(
            store
                .peek_refresh_token(&tenant.id, &hash_secret(raw))
                .await
                .expect("peek")
                .is_none(),
            "{raw} belongs to the replayed family"
        );
    }
    for (tenant_id, raw) in [
        (&tenant.id, "sibling"),
        (&tenant.id, "b1"),
        (&tenant.id, "same-family-other-client"),
        (&tenant.id, "same-family-other-user"),
        (&other_tenant.id, "same-family-other-tenant"),
    ] {
        assert!(
            store
                .peek_refresh_token(tenant_id, &hash_secret(raw))
                .await
                .expect("peek")
                .is_some(),
            "{raw} is outside the replayed family and stays current"
        );
    }
}

/// A presented token that was not rotated, or whose rotation is not a replay, changes nothing: a
/// manually revoked token, an expired rotated token, and an unknown token. The successor of the
/// manually revoked token stays current.
async fn replay_of_unrotated_or_expired_token_changes_nothing(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;

    store
        .create_refresh_token(refresh_token(&tenant.id, &user.id, "m1"))
        .await
        .expect("create m1");
    let m1 = stored_refresh(&store, &tenant.id, "m1").await;
    store
        .create_refresh_token(continuation(&m1, "m2"))
        .await
        .expect("create m2 in the same family");
    store
        .consume_refresh_token(&tenant.id, &hash_secret("m1"))
        .await
        .expect("revoke m1 by hand")
        .expect("m1 was current");
    let manual = store
        .replay_refresh_token(&tenant.id, &hash_secret("m1"), refresh_check("hatid-cli"))
        .await
        .expect("replay a manually revoked token");
    assert!(!manual, "a manually revoked token is not a replay");
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("m2"))
            .await
            .expect("peek")
            .is_some(),
        "the successor of a manual revocation stays current"
    );

    // e1 gets a short life with room to spare for a real rotation. The rotation goes through the
    // rotation path, so e1 carries `rotated_at` when it expires. The replay below therefore fails
    // only on the expiry check. A manual revocation would fail on the "never rotated" check instead.
    store
        .create_refresh_token(RefreshTokenRow {
            expires_at: now() + Duration::seconds(3),
            ..refresh_token(&tenant.id, &user.id, "e1")
        })
        .await
        .expect("create e1 with a short life");
    let e1 = stored_refresh(&store, &tenant.id, "e1").await;
    // The rotation must succeed before e1 expires. The store refuses to rotate an expired token,
    // so this expect fails loudly if the machine is too slow for the margin.
    rotate_to(&store, &tenant.id, &user.id, "e1", "e2").await;
    // Wait until e1's expiry has passed on the clock the store reads. The loop normally ends at the
    // expiry. The timeout stops a backwards wall-clock jump from hanging the test.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while now() <= e1.expires_at {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("e1 passed its expiry within 10 seconds");
    let expired = store
        .replay_refresh_token(&tenant.id, &hash_secret("e1"), refresh_check("hatid-cli"))
        .await
        .expect("replay an expired token");
    assert!(!expired, "an expired token is not a replay");
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("e2"))
            .await
            .expect("peek")
            .is_some(),
        "an expired replay leaves the family current"
    );

    let unknown = store
        .replay_refresh_token(
            &tenant.id,
            &hash_secret("never-issued"),
            refresh_check("hatid-cli"),
        )
        .await
        .expect("replay an unknown token");
    assert!(!unknown, "an unknown token revokes nothing");
}

/// The audit action names recorded for the tenant, oldest first.
async fn audit_actions(store: &DynStore, tenant: &TenantId) -> Vec<String> {
    store
        .list_audit(tenant)
        .await
        .expect("list audit")
        .into_iter()
        .map(|event| event.action)
        .collect()
}

/// Asserts that a refused completion left nothing behind: no user, membership, passkey or audit
/// event, and the issuer lock as given.
async fn assert_nothing_written(
    store: &DynStore,
    tenant: &TenantId,
    admin: &UserId,
    locked: bool,
    audit_before: usize,
) {
    assert!(
        store
            .get_user(tenant, admin)
            .await
            .expect("lookup")
            .is_none(),
        "no administrator was created"
    );
    assert!(
        !store
            .is_member(tenant, "hatid-admins", admin)
            .await
            .expect("membership"),
        "no membership was written"
    );
    assert!(
        store
            .passkeys_for_user(tenant, admin)
            .await
            .expect("passkeys")
            .is_empty(),
        "no passkey was written"
    );
    assert_eq!(
        audit_actions(store, tenant).await.len(),
        audit_before,
        "no audit event was written"
    );
    assert_eq!(
        store
            .default_tenant()
            .await
            .expect("read tenant")
            .expect("the tenant exists")
            .issuer_locked,
        locked
    );
}

async fn automatic_setup_token_is_dead_after_first_admin(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let first = hash_secret("setup-auto-1");
    let second = hash_secret("setup-auto-2");
    for hash in [&first, &second] {
        store
            .create_setup_token(&tenant.id, hash, future(), true)
            .await
            .expect("create automatic token");
    }
    let alice = UserId(Uuid::new_v4());
    store
        .complete_bootstrap(
            &tenant.id,
            &first,
            completion_for(&alice, "alice", "cred-alice"),
        )
        .await
        .expect("first completion")
        .expect("the first automatic token completes setup");
    let audit_before = audit_actions(&store, &tenant.id).await.len();

    let bob = UserId(Uuid::new_v4());
    let outcome = store
        .complete_bootstrap(&tenant.id, &second, completion_for(&bob, "bob", "cred-bob"))
        .await
        .expect("a stale automatic token is not an error");
    assert!(outcome.is_none(), "the second automatic link is dead");
    assert_nothing_written(&store, &tenant.id, &bob, true, audit_before).await;
    assert!(
        store
            .peek_setup_token(&tenant.id, &second)
            .await
            .expect("peek after rollback"),
        "the refused completion did not consume the token"
    );
}

async fn recovery_setup_token_works_after_bootstrap(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let first = hash_secret("setup-auto");
    let recovery = hash_secret("setup-recovery");
    store
        .create_setup_token(&tenant.id, &first, future(), true)
        .await
        .expect("create automatic token");
    let alice = UserId(Uuid::new_v4());
    store
        .complete_bootstrap(
            &tenant.id,
            &first,
            completion_for(&alice, "alice", "cred-alice"),
        )
        .await
        .expect("first completion")
        .expect("the automatic token completes setup");

    store
        .create_setup_token(&tenant.id, &recovery, future(), false)
        .await
        .expect("create recovery token");
    let bob = UserId(Uuid::new_v4());
    let created = store
        .complete_bootstrap(
            &tenant.id,
            &recovery,
            completion_for(&bob, "bob", "cred-bob"),
        )
        .await
        .expect("recovery completion")
        .expect("a deliberate recovery token works on a locked issuer");
    assert_eq!(created.id, bob);
    assert!(
        store
            .is_member(&tenant.id, "hatid-admins", &bob)
            .await
            .expect("membership")
    );
}

async fn stale_issuer_completion_rolls_back(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let stale = hash_secret("setup-stale");
    store
        .create_setup_token(&tenant.id, &stale, future(), true)
        .await
        .expect("create token");
    // The stored issuer changed after this process verified it, through the explicit migration
    // path. The completion must still refuse to finish against the old expected issuer.
    let moved = "https://moved.example";
    store
        .set_issuer(&tenant.id, moved)
        .await
        .expect("move issuer");
    let audit_before = audit_actions(&store, &tenant.id).await.len();
    let admin = UserId(Uuid::new_v4());

    let outcome = store
        .complete_bootstrap(
            &tenant.id,
            &stale,
            completion_for(&admin, "alice", "cred-alice"),
        )
        .await
        .expect("a stale issuer is not an error");
    assert!(outcome.is_none(), "a stale completion is refused");
    assert_nothing_written(&store, &tenant.id, &admin, false, audit_before).await;
    assert_eq!(
        store
            .default_tenant()
            .await
            .expect("read tenant")
            .expect("the tenant exists")
            .issuer,
        moved,
        "the stored issuer is untouched"
    );
    assert!(
        store
            .peek_setup_token(&tenant.id, &stale)
            .await
            .expect("peek after rollback"),
        "the refused completion did not consume the token"
    );

    // A fresh setup under the current issuer still succeeds.
    let fresh = hash_secret("setup-fresh");
    store
        .create_setup_token(&tenant.id, &fresh, future(), true)
        .await
        .expect("create fresh token");
    let mut completion = completion_for(&admin, "alice", "cred-alice");
    moved.clone_into(&mut completion.expected_issuer);
    store
        .complete_bootstrap(&tenant.id, &fresh, completion)
        .await
        .expect("fresh completion")
        .expect("setup under the current issuer works");
    let tenant_row = store
        .default_tenant()
        .await
        .expect("read tenant")
        .expect("the tenant exists");
    assert!(tenant_row.issuer_locked);
    assert_eq!(tenant_row.issuer, moved);
}

async fn recovery_token_with_wrong_issuer_is_refused(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let recovery = hash_secret("setup-recovery-stale");
    store
        .create_setup_token(&tenant.id, &recovery, future(), false)
        .await
        .expect("create token");
    store.lock_issuer(&tenant.id).await.expect("lock issuer");
    let admin = UserId(Uuid::new_v4());
    let mut completion = completion_for(&admin, "alice", "cred-alice");
    "https://other.example".clone_into(&mut completion.expected_issuer);
    let audit_before = audit_actions(&store, &tenant.id).await.len();
    let outcome = store
        .complete_bootstrap(&tenant.id, &recovery, completion)
        .await
        .expect("a wrong issuer is not an error");
    assert!(outcome.is_none());
    assert_nothing_written(&store, &tenant.id, &admin, true, audit_before).await;
}

fn ceremony_expiring(tenant: &TenantId, expires_at: OffsetDateTime) -> CeremonyRow {
    CeremonyRow {
        id: Uuid::new_v4(),
        tenant_id: tenant.clone(),
        kind: "authenticate".to_owned(),
        state_json: "{}".to_owned(),
        user_id: None,
        expires_at,
    }
}

async fn expired_ceremonies_are_reaped_and_live_ones_kept(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let other = new_tenant(&store, "other").await;
    let expired = ceremony_expiring(&tenant.id, past());
    let live = ceremony_expiring(&tenant.id, future());
    let foreign = ceremony_expiring(&other.id, past());
    for row in [&expired, &live, &foreign] {
        store.put_ceremony(row.clone()).await.expect("put ceremony");
    }

    let removed = store
        .delete_expired_ceremonies(&tenant.id, now(), 100)
        .await
        .expect("reap");
    assert_eq!(removed, 1, "only the expired ceremony is removed");
    assert!(
        store
            .take_ceremony(&tenant.id, live.id, "authenticate")
            .await
            .expect("take live")
            .is_some(),
        "the live ceremony is kept"
    );
    // The other tenant's expired row is still stored: taking it deletes it but it is expired, so
    // use a second reap on that tenant to prove it was untouched by the first.
    let removed = store
        .delete_expired_ceremonies(&other.id, now(), 100)
        .await
        .expect("reap other tenant");
    assert_eq!(removed, 1, "cleanup is scoped to its tenant");
    let removed = store
        .delete_expired_ceremonies(&tenant.id, now(), 100)
        .await
        .expect("reap again");
    assert_eq!(removed, 0);
}

async fn ceremony_cleanup_is_bounded(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    for _ in 0..5 {
        store
            .put_ceremony(ceremony_expiring(&tenant.id, past()))
            .await
            .expect("put ceremony");
    }
    let first = store
        .delete_expired_ceremonies(&tenant.id, now(), 3)
        .await
        .expect("first reap");
    assert_eq!(first, 3, "one call removes at most the limit");
    let second = store
        .delete_expired_ceremonies(&tenant.id, now(), 3)
        .await
        .expect("second reap");
    assert_eq!(second, 2, "the next call removes the rest");
    let third = store
        .delete_expired_ceremonies(&tenant.id, now(), 3)
        .await
        .expect("third reap");
    assert_eq!(third, 0);
}

// Enrollment tokens. An administrator-created user gets a one-time link; the link is bound to
// one user, expires, is stored only as its hash, and is spent by the passkey it registers.

fn enrollment(raw: &str, expires_at: OffsetDateTime) -> NewEnrollment {
    NewEnrollment {
        token_hash: SecretHash::of(raw),
        expires_at,
    }
}

fn enrollment_issue_audit(actor: &UserId, user: &UserId, username: &str) -> AuditEvent {
    AuditEvent {
        actor: Some(actor.clone()),
        action: "user.enrollment.reissue".to_owned(),
        detail: json!({ "user_id": user.0.to_string(), "username": username }),
    }
}

fn enrollment_complete_audit(user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(user.clone()),
        action: "user.enrollment.complete".to_owned(),
        detail: json!({ "user_id": user.0.to_string() }),
    }
}

fn enrollment_completion(user: &UserId, credential_id: &str) -> EnrollmentCompletion {
    EnrollmentCompletion {
        credential: NewCredential::Passkey(passkey_for(user, credential_id)),
        audit: enrollment_complete_audit(user),
    }
}

async fn enrollment_events(store: &DynStore, tenant: &TenantId, action: &str) -> Vec<AuditRow> {
    store
        .list_audit(tenant)
        .await
        .expect("list audit events")
        .into_iter()
        .filter(|event| event.action == action)
        .collect()
}

async fn create_user_with_enrollment_writes_user_token_and_audit(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());
    let row = store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-carol", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol with an enrollment link");
    assert_eq!(row.id, carol);

    let usable = store
        .peek_enrollment(&tenant.id, &SecretHash::of("link-carol"))
        .await
        .expect("peek the link");
    assert_eq!(
        usable.map(|user| user.id),
        Some(carol.clone()),
        "the link names carol"
    );
    assert!(
        store
            .peek_enrollment(&tenant.id, &SecretHash::of("link-someone-else"))
            .await
            .expect("peek an unknown link")
            .is_none(),
        "an unknown link is not usable"
    );
    assert_eq!(user_create_events(&store, &tenant.id).await.len(), 1);
}

async fn create_user_with_enrollment_rolls_back_when_audit_fails(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());

    let unknown_actor = UserId(Uuid::new_v4());
    let failed = store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-rolled-back", future()),
            user_create_audit(unknown_actor, &carol, "carol"),
        )
        .await;
    assert!(
        matches!(failed, Err(StoreError::Db(_))),
        "an actor that is no principal fails the audit insert, got {failed:?}"
    );
    assert!(
        store
            .get_user(&tenant.id, &carol)
            .await
            .expect("read carol")
            .is_none(),
        "the user row rolled back"
    );
    assert!(
        store
            .peek_enrollment(&tenant.id, &SecretHash::of("link-rolled-back"))
            .await
            .expect("peek the link")
            .is_none(),
        "the link rolled back with the user"
    );

    // The username and the ID are free again, and the link works once the write succeeds.
    store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-rolled-back", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("retry with a real actor");
    assert!(
        store
            .peek_enrollment(&tenant.id, &SecretHash::of("link-rolled-back"))
            .await
            .expect("peek the link")
            .is_some()
    );
}

async fn enrollment_is_single_use(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-once", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol");

    let first = store
        .complete_enrollment(
            &tenant.id,
            &SecretHash::of("link-once"),
            enrollment_completion(&carol, "cred-first"),
        )
        .await
        .expect("first completion");
    assert_eq!(first.map(|user| user.id), Some(carol.clone()));

    let replay = store
        .complete_enrollment(
            &tenant.id,
            &SecretHash::of("link-once"),
            enrollment_completion(&carol, "cred-replay"),
        )
        .await
        .expect("replayed completion");
    assert!(replay.is_none(), "a spent link completes nothing");
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &carol)
            .await
            .expect("passkeys")
            .len(),
        1,
        "the replay stored no second passkey"
    );
    assert!(
        store
            .peek_enrollment(&tenant.id, &SecretHash::of("link-once"))
            .await
            .expect("peek")
            .is_none(),
        "a spent link is not usable"
    );
    assert_eq!(
        enrollment_events(&store, &tenant.id, "user.enrollment.complete")
            .await
            .len(),
        1,
        "one completion is audited"
    );
}

async fn enrollment_expired_is_refused(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-old", past()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol with a link that has already expired");

    assert!(
        store
            .peek_enrollment(&tenant.id, &SecretHash::of("link-old"))
            .await
            .expect("peek")
            .is_none(),
        "an expired link is not usable"
    );
    let outcome = store
        .complete_enrollment(
            &tenant.id,
            &SecretHash::of("link-old"),
            enrollment_completion(&carol, "cred-late"),
        )
        .await
        .expect("completion");
    assert!(outcome.is_none(), "an expired link completes nothing");
    let carol_passkeys = store
        .passkeys_for_user(&tenant.id, &carol)
        .await
        .expect("passkeys");
    assert_eq!(carol_passkeys.len(), 0, "an expired link stores no passkey");
}

async fn reissue_replaces_the_outstanding_link(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-first", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol");

    let outcome = store
        .issue_enrollment(
            &tenant.id,
            &carol,
            enrollment("link-second", future()),
            enrollment_issue_audit(&admin.id, &carol, "carol"),
        )
        .await
        .expect("reissue");
    assert_eq!(outcome, EnrollmentIssue::Issued);

    assert!(
        store
            .peek_enrollment(&tenant.id, &SecretHash::of("link-first"))
            .await
            .expect("peek")
            .is_none(),
        "the earlier link is invalid after a reissue"
    );
    let stale = store
        .complete_enrollment(
            &tenant.id,
            &SecretHash::of("link-first"),
            enrollment_completion(&carol, "cred-stale"),
        )
        .await
        .expect("stale completion");
    assert!(stale.is_none(), "the earlier link completes nothing");

    let fresh = store
        .complete_enrollment(
            &tenant.id,
            &SecretHash::of("link-second"),
            enrollment_completion(&carol, "cred-fresh"),
        )
        .await
        .expect("fresh completion");
    assert_eq!(fresh.map(|user| user.id), Some(carol.clone()));
    assert_eq!(
        enrollment_events(&store, &tenant.id, "user.enrollment.reissue")
            .await
            .len(),
        1,
        "the reissue is audited"
    );
}

async fn reissue_refuses_unknown_foreign_and_enrolled_users(store: DynStore) {
    let tenant_a = new_tenant(&store, "default").await;
    let tenant_b = new_tenant(&store, "other").await;
    let admin = new_user_in(&store, &tenant_a.id, "alice").await;
    let foreign = new_user_in(&store, &tenant_b.id, "bob").await;
    let unknown = UserId(Uuid::new_v4());

    for target in [&unknown, &foreign.id] {
        let outcome = store
            .issue_enrollment(
                &tenant_a.id,
                target,
                enrollment("link-nowhere", future()),
                enrollment_issue_audit(&admin.id, target, "nobody"),
            )
            .await
            .expect("reissue");
        assert_eq!(outcome, EnrollmentIssue::NoSuchUser, "{target:?}");
    }
    assert!(
        store
            .peek_enrollment(&tenant_a.id, &SecretHash::of("link-nowhere"))
            .await
            .expect("peek")
            .is_none(),
        "a refused reissue issues nothing"
    );

    store
        .add_passkey(&tenant_a.id, passkey_for(&admin.id, "cred-admin"))
        .await
        .expect("register alice's passkey");
    let outcome = store
        .issue_enrollment(
            &tenant_a.id,
            &admin.id,
            enrollment("link-enrolled", future()),
            enrollment_issue_audit(&admin.id, &admin.id, "alice"),
        )
        .await
        .expect("reissue for an enrolled user");
    assert_eq!(outcome, EnrollmentIssue::AlreadyEnrolled);
    assert!(
        store
            .peek_enrollment(&tenant_a.id, &SecretHash::of("link-enrolled"))
            .await
            .expect("peek")
            .is_none(),
        "no link is issued to a user who already has a passkey"
    );
    assert!(
        enrollment_events(&store, &tenant_a.id, "user.enrollment.reissue")
            .await
            .is_empty(),
        "refused reissues are not audited as issued"
    );
}

async fn enrollment_completion_is_bound_to_its_user(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-carol-only", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol");
    let dave = new_user_in(&store, &tenant.id, "dave").await;

    // A passkey for dave cannot be registered through carol's link, and the link stays unspent.
    let substituted = store
        .complete_enrollment(
            &tenant.id,
            &SecretHash::of("link-carol-only"),
            enrollment_completion(&dave.id, "cred-substituted"),
        )
        .await
        .expect("substituted completion");
    assert!(substituted.is_none(), "another user's passkey is refused");
    let dave_passkeys = store
        .passkeys_for_user(&tenant.id, &dave.id)
        .await
        .expect("dave's passkeys");
    assert_eq!(dave_passkeys.len(), 0, "dave stores no passkey");
    assert!(
        store
            .peek_enrollment(&tenant.id, &SecretHash::of("link-carol-only"))
            .await
            .expect("peek")
            .is_some(),
        "the refused attempt did not spend carol's link"
    );

    let own = store
        .complete_enrollment(
            &tenant.id,
            &SecretHash::of("link-carol-only"),
            enrollment_completion(&carol, "cred-carol"),
        )
        .await
        .expect("carol's completion");
    assert_eq!(own.map(|user| user.id), Some(carol.clone()));
}

async fn enrollment_refuses_a_user_who_already_has_a_passkey(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-enrolled-elsewhere", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol");
    store
        .add_passkey(&tenant.id, passkey_for(&carol, "cred-other-path"))
        .await
        .expect("a passkey arrives by another route");

    assert!(
        store
            .peek_enrollment(&tenant.id, &SecretHash::of("link-enrolled-elsewhere"))
            .await
            .expect("peek")
            .is_none(),
        "an enrolled user's link is not usable"
    );
    let outcome = store
        .complete_enrollment(
            &tenant.id,
            &SecretHash::of("link-enrolled-elsewhere"),
            enrollment_completion(&carol, "cred-second"),
        )
        .await
        .expect("completion");
    assert!(outcome.is_none(), "a second passkey is not enrolled");
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &carol)
            .await
            .expect("passkeys")
            .len(),
        1
    );
}

async fn enrollment_duplicate_credential_keeps_the_link(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());
    store
        .add_passkey(&tenant.id, passkey_for(&admin.id, "cred-shared"))
        .await
        .expect("alice's passkey");
    store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-dup", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol");

    let clash = store
        .complete_enrollment(
            &tenant.id,
            &SecretHash::of("link-dup"),
            enrollment_completion(&carol, "cred-shared"),
        )
        .await;
    assert!(
        matches!(&clash, Err(StoreError::Conflict(message)) if message == CREDENTIAL_REGISTERED),
        "a credential already registered is a conflict, got {clash:?}"
    );
    assert!(
        store
            .peek_enrollment(&tenant.id, &SecretHash::of("link-dup"))
            .await
            .expect("peek")
            .is_some(),
        "the rolled-back registration leaves the link usable"
    );
    let retry = store
        .complete_enrollment(
            &tenant.id,
            &SecretHash::of("link-dup"),
            enrollment_completion(&carol, "cred-fresh-dup"),
        )
        .await
        .expect("retry with a new credential");
    assert_eq!(retry.map(|user| user.id), Some(carol.clone()));
}

async fn enrollment_is_tenant_scoped(store: DynStore) {
    let tenant_a = new_tenant(&store, "default").await;
    let tenant_b = new_tenant(&store, "other").await;
    let admin = new_user_in(&store, &tenant_a.id, "alice").await;
    let carol = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant_a.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-tenant-a", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol in tenant a");

    assert!(
        store
            .peek_enrollment(&tenant_b.id, &SecretHash::of("link-tenant-a"))
            .await
            .expect("peek from tenant b")
            .is_none(),
        "another tenant cannot see the link"
    );
    let cross = store
        .complete_enrollment(
            &tenant_b.id,
            &SecretHash::of("link-tenant-a"),
            enrollment_completion(&carol, "cred-cross"),
        )
        .await
        .expect("cross-tenant completion");
    assert!(cross.is_none(), "another tenant cannot complete the link");
    assert!(
        store
            .peek_enrollment(&tenant_a.id, &SecretHash::of("link-tenant-a"))
            .await
            .expect("peek")
            .is_some(),
        "the link is still usable in its own tenant"
    );
}

async fn enrollment_grants_no_admin_rights(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    store
        .ensure_group(&tenant.id, ADMINS_GROUP)
        .await
        .expect("the admin group exists");
    let carol = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-no-admin", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol");
    store
        .complete_enrollment(
            &tenant.id,
            &SecretHash::of("link-no-admin"),
            enrollment_completion(&carol, "cred-no-admin"),
        )
        .await
        .expect("completion")
        .expect("carol enrolls");
    assert!(
        !store
            .is_member(&tenant.id, ADMINS_GROUP, &carol)
            .await
            .expect("membership"),
        "enrollment never adds the user to hatid-admins"
    );
}

async fn concurrent_finishes_have_one_winner(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-race", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol");

    let race = SecretHash::of("link-race");
    let (first, second) = tokio::join!(
        store.complete_enrollment(
            &tenant.id,
            &race,
            enrollment_completion(&carol, "cred-race-1"),
        ),
        store.complete_enrollment(
            &tenant.id,
            &race,
            enrollment_completion(&carol, "cred-race-2"),
        ),
    );
    let winners = [first, second]
        .into_iter()
        .filter(|outcome| matches!(outcome, Ok(Some(_))))
        .count();
    assert_eq!(winners, 1, "exactly one finish spends the link");
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &carol)
            .await
            .expect("passkeys")
            .len(),
        1
    );
}

async fn concurrent_reissues_leave_one_usable_link(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-gen-0", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol");

    let (second, third) = tokio::join!(
        store.issue_enrollment(
            &tenant.id,
            &carol,
            enrollment("link-gen-1", future()),
            enrollment_issue_audit(&admin.id, &carol, "carol"),
        ),
        store.issue_enrollment(
            &tenant.id,
            &carol,
            enrollment("link-gen-2", future()),
            enrollment_issue_audit(&admin.id, &carol, "carol"),
        ),
    );
    assert_eq!(second.expect("first reissue"), EnrollmentIssue::Issued);
    assert_eq!(third.expect("second reissue"), EnrollmentIssue::Issued);

    let mut usable = 0;
    for raw in ["link-gen-0", "link-gen-1", "link-gen-2"] {
        if store
            .peek_enrollment(&tenant.id, &SecretHash::of(raw))
            .await
            .expect("peek")
            .is_some()
        {
            usable += 1;
        }
    }
    assert_eq!(usable, 1, "only the last issued link is usable");
}

async fn reissue_racing_a_finish_never_leaves_a_link_beside_a_passkey(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-old-race", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol");

    let old_race = SecretHash::of("link-old-race");
    let (issued, finished) = tokio::join!(
        store.issue_enrollment(
            &tenant.id,
            &carol,
            enrollment("link-new-race", future()),
            enrollment_issue_audit(&admin.id, &carol, "carol"),
        ),
        store.complete_enrollment(
            &tenant.id,
            &old_race,
            enrollment_completion(&carol, "cred-race-finish"),
        ),
    );
    let issued = issued.expect("reissue");
    let finished = finished.expect("finish").is_some();
    // Whichever runs first, a reissue after an enrollment is refused, and a finish after a reissue
    // finds its link revoked. So the two outcomes agree.
    assert_eq!(
        finished,
        issued == EnrollmentIssue::AlreadyEnrolled,
        "issued {issued:?}, finished {finished}"
    );
    let has_passkey = !store
        .passkeys_for_user(&tenant.id, &carol)
        .await
        .expect("passkeys")
        .is_empty();
    let link_usable = store
        .peek_enrollment(&tenant.id, &SecretHash::of("link-new-race"))
        .await
        .expect("peek")
        .is_some();
    assert!(
        !(has_passkey && link_usable),
        "an enrolled user has no usable link"
    );
}

/// How long a link lives in the held-lock tests. The link is minted after the test's connections
/// exist, so this window covers only the link's creation, the lock, and the queued wait. Three
/// seconds leaves room for a loaded runner to finish those steps while the link is still live.
const HELD_LINK_TTL: Duration = Duration::seconds(3);

/// Creates a link for a new user in `tenant` that expires `HELD_LINK_TTL` from now. Returns the new
/// user's ID and the link's exact expiry, which the test waits against.
async fn enrollment_expiring_soon(
    store: &DynStore,
    tenant: &TenantId,
    raw: &str,
) -> (UserId, OffsetDateTime) {
    let admin = new_user_in(store, tenant, "admin-held").await;
    let carol = UserId(Uuid::new_v4());
    let expires_at = now() + HELD_LINK_TTL;
    store
        .create_user_with_enrollment(
            tenant,
            carol.clone(),
            new_user("carol"),
            enrollment(raw, expires_at),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol with a link that expires shortly");
    (carol, expires_at)
}

/// Asserts that the link is still live at the moment a held-lock test has confirmed its racer is
/// queued. A link that has already expired here means the test's margin was too short, so the
/// test fails loudly instead of passing for the wrong reason.
fn assert_link_live(expires_at: OffsetDateTime, moment: &str) {
    assert!(
        now() < expires_at,
        "the link expired before {moment}; the test margin is too short for this runner"
    );
}

/// Waits until `expires_at` has passed, plus a short slack so the store's clock is past it too. The
/// wait is bounded by `HELD_LINK_TTL`, because the link was minted with that lifetime.
async fn wait_past_expiry(expires_at: OffsetDateTime) {
    let remaining = (expires_at - now()).max(Duration::ZERO);
    let remaining = std::time::Duration::try_from(remaining).expect("non-negative remaining time");
    tokio::time::sleep(remaining + std::time::Duration::from_millis(200)).await;
    assert!(
        now() > expires_at,
        "the link has not expired after the wait"
    );
}

/// A link that expires while its completion waits for the user's row lock is not spent: the
/// completion reads the clock after it holds that lock.
#[tokio::test]
async fn postgres_enrollment_expiry_is_rechecked_after_waiting_for_the_user_lock() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL enrollment expiry test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let app = format!("hatid-enroll-user-{}", Uuid::new_v4().simple());
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone().application_name(&app))
            .await
            .expect("open PostgreSQL store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let raw = "held-user-lock-link";

    // Connections first, so their setup is outside the link's lifetime.
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let (carol, expires_at) = enrollment_expiring_soon(&store, &tenant.id, raw).await;

    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT id FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(tenant.id.0)
        .bind(carol.0)
        .fetch_one(&mut *rival_tx)
        .await
        .expect("rival locks carol's row");

    let task = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let hash = SecretHash::of(raw);
        let carol_task = carol.clone();
        tokio::spawn(async move {
            store
                .complete_enrollment(
                    &tenant_id,
                    &hash,
                    enrollment_completion(&carol_task, "cred-user-wait"),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    assert_link_live(expires_at, "the completion queued behind the user lock");
    wait_past_expiry(expires_at).await;
    rival_tx.commit().await.expect("release carol's row");

    let outcome = task.await.expect("join").expect("completion");
    assert!(
        outcome.is_none(),
        "a link that expired while the completion waited for the user lock is not spent"
    );
    assert!(
        store
            .passkeys_for_user(&tenant.id, &carol)
            .await
            .expect("passkeys")
            .is_empty(),
        "no passkey is stored"
    );
}

/// A link that expires while its completion waits for the link's own row lock is not spent. The
/// clock read before the wait is stale, so the completion must recheck expiry after the update.
#[tokio::test]
async fn postgres_enrollment_expiry_is_rechecked_after_waiting_for_the_token_lock() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL enrollment expiry test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let app = format!("hatid-enroll-token-{}", Uuid::new_v4().simple());
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone().application_name(&app))
            .await
            .expect("open PostgreSQL store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let raw = "held-token-lock-link";

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let (carol, expires_at) = enrollment_expiring_soon(&store, &tenant.id, raw).await;

    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT token_hash FROM enrollment_tokens WHERE token_hash = $1 FOR UPDATE")
        .bind(SecretHash::of(raw).as_str())
        .fetch_one(&mut *rival_tx)
        .await
        .expect("rival locks the link's row");

    let task = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let hash = SecretHash::of(raw);
        let carol_task = carol.clone();
        tokio::spawn(async move {
            store
                .complete_enrollment(
                    &tenant_id,
                    &hash,
                    enrollment_completion(&carol_task, "cred-token-wait"),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    assert_link_live(
        expires_at,
        "the completion queued behind the link's row lock",
    );
    wait_past_expiry(expires_at).await;
    rival_tx.commit().await.expect("release the link's row");

    let outcome = task.await.expect("join").expect("completion");
    assert!(
        outcome.is_none(),
        "a link that expired while the completion waited for its row lock is not spent"
    );
    assert!(
        store
            .passkeys_for_user(&tenant.id, &carol)
            .await
            .expect("passkeys")
            .is_empty(),
        "no passkey is stored"
    );
}

/// Polls a pinned future exactly once and reports whether that first poll is pending.
///
/// This is a weak signal. A pending first poll only shows that the future has not finished yet. On
/// SQLite it may be the pool's connection acquire, which can ping before any `BEGIN` is sent, so it
/// does not prove the transaction reached the held write lock. The tests that use it therefore claim
/// only what their final outcome shows: a link that expired before the work completed is refused.
pub(super) async fn first_poll_is_pending<F: std::future::Future>(
    future: &mut std::pin::Pin<Box<F>>,
) -> bool {
    std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(future.as_mut(), cx).is_pending())
    })
    .await
}

/// How long a barrier test waits for the statement probe before it fails instead of hanging.
const BARRIER_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

/// The SQLite counterpart: a write lock held by another connection is held while the link is live,
/// and the link expires before the lock is released. The completion must then refuse, because it
/// reads the clock after it returns.
///
/// The test does not rely on the first poll. It waits for the statement probe, which fires after the
/// pool has pinged the connection and when the `BEGIN IMMEDIATE` statement starts running in SQLite.
/// The rival still holds the write lock at that point, so the statement is queued behind it.
#[tokio::test]
async fn sqlite_enrollment_expiry_is_rechecked_after_waiting_for_the_write_lock() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let probe = Arc::new(super::sqlite::StatementProbe::default());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open_probed(&url, probe.clone())
            .await
            .expect("open probed SQLite store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let raw = "held-write-lock-link";

    let mut rival = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    let (carol, expires_at) = enrollment_expiring_soon(&store, &tenant.id, raw).await;
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut rival)
        .await
        .expect("rival takes the write lock");
    assert_link_live(expires_at, "the completion started behind the write lock");

    let hash = SecretHash::of(raw);
    let statement_started = probe.arm();
    let completion = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let completion = enrollment_completion(&carol, "cred-write-wait");
        tokio::spawn(async move {
            store
                .complete_enrollment(&tenant_id, &hash, completion)
                .await
        })
    };
    tokio::time::timeout(BARRIER_BOUND, statement_started)
        .await
        .expect("the BEGIN IMMEDIATE statement started within the bound")
        .expect("the statement probe fired");
    assert!(
        !completion.is_finished(),
        "the completion is still waiting behind the rival's write lock after its statement started"
    );
    assert_link_live(
        expires_at,
        "the link was still live when the statement started",
    );
    wait_past_expiry(expires_at).await;
    sqlx::query("COMMIT")
        .execute(&mut rival)
        .await
        .expect("rival releases the write lock");

    let outcome = completion
        .await
        .expect("completion task")
        .expect("completion");
    assert!(
        outcome.is_none(),
        "a link that expired while the completion waited for the write lock is not spent"
    );
}

/// A link that expires while `peek_enrollment` waits for a pool connection is not returned. The
/// lookup must read the clock after its query returns, not before it waited. The lookup is pinned
/// and polled once while the only connection is held, so its first poll is behind the hold.
#[tokio::test]
async fn sqlite_peek_refuses_a_link_that_expires_while_waiting_for_a_connection() {
    let concrete = Arc::new(
        super::sqlite::SqliteStore::in_memory()
            .await
            .expect("open in-memory SQLite"),
    );
    let store: DynStore = concrete.clone();
    let tenant = new_tenant(&store, "default").await;
    let raw = "held-pool-peek-link";
    let (_carol, expires_at) = enrollment_expiring_soon(&store, &tenant.id, raw).await;

    // The in-memory pool has one connection, so the lookup must wait for this one.
    let hold = concrete
        .pool_for_tests()
        .acquire()
        .await
        .expect("hold the only connection");
    assert_link_live(expires_at, "the lookup started behind the held connection");
    let hash = SecretHash::of(raw);
    let mut peek = Box::pin(store.peek_enrollment(&tenant.id, &hash));
    assert!(
        first_poll_is_pending(&mut peek).await,
        "the lookup's first poll must wait for the held connection"
    );
    assert_link_live(
        expires_at,
        "the lookup's first poll ran behind the held connection",
    );
    wait_past_expiry(expires_at).await;
    drop(hold);

    let outcome = peek.await.expect("peek the link");
    assert!(
        outcome.is_none(),
        "a link that expired while the lookup waited for a connection is not returned"
    );
}

/// The PostgreSQL counterpart: a table lock held by another connection delays the lookup past the
/// link's expiry. The lookup must recheck expiry after its query returns.
#[tokio::test]
async fn postgres_peek_refuses_a_link_that_expires_while_waiting_for_a_lock() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL enrollment peek test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let app = format!("hatid-peek-lock-{}", Uuid::new_v4().simple());
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone().application_name(&app))
            .await
            .expect("open PostgreSQL store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let raw = "held-peek-lock-link";

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let (_carol, expires_at) = enrollment_expiring_soon(&store, &tenant.id, raw).await;

    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("LOCK TABLE enrollment_tokens IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *rival_tx)
        .await
        .expect("rival locks the enrollment table");

    let task = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let hash = SecretHash::of(raw);
        tokio::spawn(async move { store.peek_enrollment(&tenant_id, &hash).await })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    assert_link_live(
        expires_at,
        "the lookup queued behind the enrollment table lock",
    );
    wait_past_expiry(expires_at).await;
    rival_tx
        .commit()
        .await
        .expect("release the enrollment table");

    let outcome = task.await.expect("join").expect("peek the link");
    assert!(
        outcome.is_none(),
        "a link that expired while the lookup waited for a lock is not returned"
    );
}

/// A second connection that takes the write lock without waiting. If a store call left its
/// transaction open, this fails at once instead of waiting out the busy timeout.
async fn assert_write_lock_is_free(url: &str) {
    let mut probe = sqlx::SqliteConnection::connect(url)
        .await
        .expect("probe connection");
    sqlx::query("PRAGMA busy_timeout = 0")
        .execute(&mut probe)
        .await
        .expect("no busy wait");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut probe)
        .await
        .expect("the write lock is free");
    sqlx::query("ROLLBACK")
        .execute(&mut probe)
        .await
        .expect("release the probe");
}

/// An enrollment write that fails after taking the write lock rolls back and releases the lock.
/// The failed reissue revokes nothing, and the lock is free for the next writer.
#[tokio::test]
async fn sqlite_failed_enrollment_write_releases_the_write_lock() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open_probed(
            &url,
            Arc::new(super::sqlite::StatementProbe::default()),
        )
        .await
        .expect("open SQLite store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-kept", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol");

    // The audit event names an actor that is no principal, so the transaction fails after its
    // writes. The link it would have revoked must still be usable.
    let failed = store
        .issue_enrollment(
            &tenant.id,
            &carol,
            enrollment("link-never", future()),
            enrollment_issue_audit(&UserId(Uuid::new_v4()), &carol, "carol"),
        )
        .await;
    assert!(matches!(failed, Err(StoreError::Db(_))), "{failed:?}");
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            store.peek_enrollment(&tenant.id, &SecretHash::of("link-kept")),
        )
        .await
        .expect("rollback barrier timed out")
        .expect("peek")
        .is_some(),
        "the failed reissue revoked nothing"
    );
    assert_write_lock_is_free(&url).await;

    // A failed completion (a credential already registered) releases the lock too.
    store
        .add_passkey(&tenant.id, passkey_for(&admin.id, "cred-held"))
        .await
        .expect("alice's passkey");
    let clash = store
        .complete_enrollment(
            &tenant.id,
            &SecretHash::of("link-kept"),
            enrollment_completion(&carol, "cred-held"),
        )
        .await;
    assert!(matches!(clash, Err(StoreError::Conflict(_))), "{clash:?}");
    // A read on the sole pooled connection queues behind its rollback before the zero-busy probe.
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        store.peek_enrollment(&tenant.id, &SecretHash::of("link-kept")),
    )
    .await
    .expect("rollback barrier timed out")
    .expect("rollback barrier read");
    assert_write_lock_is_free(&url).await;
}

/// A reissue that is cancelled while it waits for the write lock writes nothing, leaves no
/// transaction open, and the store keeps working on every pooled connection afterwards.
#[tokio::test]
async fn sqlite_cancelled_enrollment_write_leaves_no_open_transaction() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("open SQLite store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "alice").await;
    let carol = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant.id,
            carol.clone(),
            new_user("carol"),
            enrollment("link-before", future()),
            user_create_audit(admin.id.clone(), &carol, "carol"),
        )
        .await
        .expect("create carol");

    // A rival holds the write lock, so the reissue waits in BEGIN IMMEDIATE. The reissue is then
    // cancelled while it waits.
    let mut rival = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut rival)
        .await
        .expect("rival takes the write lock");
    let waiting = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let carol = carol.clone();
        let admin_id = admin.id.clone();
        tokio::spawn(async move {
            store
                .issue_enrollment(
                    &tenant_id,
                    &carol,
                    enrollment("link-cancelled", future()),
                    enrollment_issue_audit(&admin_id, &carol, "carol"),
                )
                .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    waiting.abort();
    assert!(
        waiting
            .await
            .expect_err("the reissue was cancelled")
            .is_cancelled()
    );
    sqlx::query("COMMIT")
        .execute(&mut rival)
        .await
        .expect("rival releases the write lock");

    assert_write_lock_is_free(&url).await;
    assert!(
        store
            .peek_enrollment(&tenant.id, &SecretHash::of("link-cancelled"))
            .await
            .expect("peek")
            .is_none(),
        "the cancelled reissue stored nothing"
    );
    assert!(
        store
            .peek_enrollment(&tenant.id, &SecretHash::of("link-before"))
            .await
            .expect("peek")
            .is_some(),
        "the earlier link is still usable"
    );

    // Several writes in a row use the pool again, so a connection left in a transaction would fail
    // here.
    for round in 0..4 {
        let raw = format!("link-after-{round}");
        let outcome = store
            .issue_enrollment(
                &tenant.id,
                &carol,
                enrollment(&raw, future()),
                enrollment_issue_audit(&admin.id, &carol, "carol"),
            )
            .await
            .expect("a later reissue succeeds");
        assert_eq!(outcome, EnrollmentIssue::Issued, "round {round}");
    }
    assert_write_lock_is_free(&url).await;
}

// Account recovery (issue #13). An administrator issues a reset link to a user who already has a passkey.
// Spending it replaces every credential the user has, ends every session, and revokes the user's tokens.
// Account passkey changes need a recent sign-in, and the last passkey can never be removed.

pub(super) fn reset_link(raw: &str, expires_at: OffsetDateTime) -> NewEnrollment {
    NewEnrollment {
        token_hash: SecretHash::of(raw),
        expires_at,
    }
}

pub(super) fn reset_issue_audit(actor: &UserId, user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(actor.clone()),
        action: "user.reset.issue".to_owned(),
        detail: json!({ "user_id": user.0.to_string() }),
    }
}

pub(super) fn reset_completion(user: &UserId, credential_id: &str) -> ResetCompletion {
    ResetCompletion {
        credential: NewCredential::Passkey(passkey_for(user, credential_id)),
        audit: AuditEvent {
            actor: Some(user.clone()),
            action: "user.reset.complete".to_owned(),
            detail: json!({ "user_id": user.0.to_string() }),
        },
    }
}

/// A user with one passkey, a live session, a current refresh token and an unused authorization code.
async fn enrolled_with_live_tokens(
    store: &DynStore,
    tenant: &TenantId,
    name: &str,
    cred: &str,
) -> UserRow {
    let user = new_user_in(store, tenant, name).await;
    store
        .add_passkey(tenant, passkey_for(&user.id, cred))
        .await
        .expect("register the passkey");
    store
        .create_session(SessionRow {
            id_hash: hash_secret(&format!("session-{name}")),
            tenant_id: tenant.clone(),
            user_id: user.id.clone(),
            created_at: now(),
            expires_at: future(),
        })
        .await
        .expect("create session");
    new_app_client(store, tenant).await;
    store
        .create_refresh_token(RefreshTokenRow {
            session_public_id: None,
            token_hash: hash_secret(&format!("refresh-{name}")),
            tenant_id: tenant.clone(),
            client_id: "app".to_owned(),
            user_id: user.id.clone(),
            family_id: format!("family-{name}"),
            scope: "openid".to_owned(),
            auth_time: now(),
            expires_at: future(),
            revoked_at: None,
        })
        .await
        .expect("create refresh token");
    store
        .create_auth_code(auth_code_row(tenant, &user.id, &format!("code-{name}")))
        .await
        .expect("create authorization code");
    user
}

fn auth_code_row(tenant: &TenantId, user: &UserId, raw: &str) -> AuthCodeRow {
    AuthCodeRow {
        session_public_id: None,
        code_hash: hash_secret(raw),
        tenant_id: tenant.clone(),
        client_id: "app".to_owned(),
        user_id: user.clone(),
        redirect_uri: "https://app.example/cb".to_owned(),
        scope: "openid".to_owned(),
        nonce: None,
        code_challenge: None,
        auth_time: now(),
        expires_at: future(),
        used_at: None,
    }
}

async fn reset_fixture(store: &DynStore, tenant: &TenantId) -> (UserRow, UserId) {
    let admin = new_user_in(store, tenant, "admin").await;
    let carol = enrolled_with_live_tokens(store, tenant, "carol", "cred-carol-old").await;
    (carol, admin.id)
}

async fn reset_issue_outcome(
    store: &DynStore,
    tenant: &TenantId,
    admin: &UserId,
    user: &UserId,
    raw: &str,
) -> ResetIssue {
    store
        .issue_reset(
            tenant,
            user,
            reset_link(raw, future()),
            reset_issue_audit(admin, user),
        )
        .await
        .expect("issue a reset link")
}

async fn reset_issuance_is_refused_for_unknown_and_unenrolled_users(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    let dave = new_user_in(&store, &tenant.id, "dave").await;
    assert_eq!(
        reset_issue_outcome(&store, &tenant.id, &admin, &dave.id, "reset-dave").await,
        ResetIssue::NotEnrolled,
        "a user with no passkey enrolls with an enrollment link, not a reset"
    );
    let nobody = UserId(Uuid::new_v4());
    assert_eq!(
        reset_issue_outcome(&store, &tenant.id, &admin, &nobody, "reset-nobody").await,
        ResetIssue::NoSuchUser
    );
    assert!(
        store
            .peek_reset(&tenant.id, &SecretHash::of("reset-dave"))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &carol.id)
            .await
            .unwrap()
            .len(),
        1,
        "issuing a reset never removes a passkey"
    );
}

async fn reissued_reset_revokes_the_earlier_link(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    assert_eq!(
        reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "reset-first").await,
        ResetIssue::Issued
    );
    assert!(
        store
            .peek_reset(&tenant.id, &SecretHash::of("reset-first"))
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "reset-second").await,
        ResetIssue::Issued
    );
    assert!(
        store
            .peek_reset(&tenant.id, &SecretHash::of("reset-first"))
            .await
            .unwrap()
            .is_none(),
        "reissuing revokes the earlier reset link"
    );
    assert!(
        store
            .peek_reset(&tenant.id, &SecretHash::of("reset-second"))
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &carol.id)
            .await
            .unwrap()
            .len(),
        1,
        "reissuing still keeps the usable credential"
    );
}

async fn reset_replaces_credentials_and_ends_every_session_and_token(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "reset-ok").await;
    let outcome = store
        .complete_reset(
            &tenant.id,
            &SecretHash::of("reset-ok"),
            reset_completion(&carol.id, "cred-carol-new"),
        )
        .await
        .expect("complete the reset")
        .expect("a live reset link recovers the user");
    assert_eq!(outcome.user.id, carol.id);
    assert_eq!(outcome.superseded_passkeys, 1);
    assert_eq!(outcome.revoked_sessions, 1);
    assert_eq!(outcome.revoked_refresh_tokens, 1);
    assert_eq!(outcome.revoked_auth_codes, 1);
    assert_eq!(
        user_row(&store, &tenant.id, &carol.id)
            .await
            .access_generation,
        carol.access_generation + 1,
        "a successful reset bumps the generation once"
    );

    let passkeys = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .unwrap();
    assert_eq!(passkeys.len(), 1);
    assert_eq!(
        passkeys[0].credential_id, "cred-carol-new",
        "the old credential is gone"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("session-carol"))
            .await
            .unwrap()
            .is_none(),
        "the old session is ended"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-carol"))
            .await
            .unwrap()
            .is_none(),
        "the current refresh token is revoked"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-carol"))
            .await
            .unwrap()
            .is_none(),
        "the unused authorization code is spent"
    );
    assert!(
        store
            .peek_reset(&tenant.id, &SecretHash::of("reset-ok"))
            .await
            .unwrap()
            .is_none(),
        "the link is spent"
    );
    let events = enrollment_events(&store, &tenant.id, "user.reset.complete").await;
    assert_eq!(events.len(), 1, "one recovery audit event");
}

async fn reset_link_is_single_use_and_expired_links_are_refused(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    store
        .issue_reset(
            &tenant.id,
            &carol.id,
            reset_link("reset-once", future()),
            reset_issue_audit(&admin, &carol.id),
        )
        .await
        .expect("issue");
    store
        .complete_reset(
            &tenant.id,
            &SecretHash::of("reset-once"),
            reset_completion(&carol.id, "cred-once"),
        )
        .await
        .expect("first use")
        .expect("first use recovers");
    assert!(
        store
            .complete_reset(
                &tenant.id,
                &SecretHash::of("reset-once"),
                reset_completion(&carol.id, "cred-replay")
            )
            .await
            .expect("replay")
            .is_none(),
        "a spent link is refused"
    );
    store
        .issue_reset(
            &tenant.id,
            &carol.id,
            reset_link("reset-old", past()),
            reset_issue_audit(&admin, &carol.id),
        )
        .await
        .expect("issue an already expired link");
    assert!(
        store
            .peek_reset(&tenant.id, &SecretHash::of("reset-old"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .complete_reset(
                &tenant.id,
                &SecretHash::of("reset-old"),
                reset_completion(&carol.id, "cred-late")
            )
            .await
            .expect("expired")
            .is_none(),
        "an expired link is refused"
    );
}

async fn reset_and_enrollment_links_never_cross_purposes(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    let erin = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant.id,
            erin.clone(),
            new_user("erin"),
            enrollment("enroll-erin", future()),
            user_create_audit(admin.clone(), &erin, "erin"),
        )
        .await
        .expect("create erin with an enrollment link");
    // Erin enrolls through another path, so her enrollment link stays live beside a passkey. Only the
    // link's purpose can refuse it as a reset.
    store
        .add_passkey(&tenant.id, passkey_for(&erin, "cred-erin"))
        .await
        .expect("erin enrolls");
    assert!(
        store
            .peek_reset(&tenant.id, &hash_secret("enroll-erin"))
            .await
            .expect("peek the enrollment link as a reset")
            .is_none(),
        "an enrollment link does not recover, even for an enrolled user"
    );
    assert!(
        store
            .complete_reset(
                &tenant.id,
                &hash_secret("enroll-erin"),
                reset_completion(&erin, "cred-erin-new")
            )
            .await
            .expect("complete the enrollment link as a reset")
            .is_none(),
        "an enrollment link cannot complete a reset"
    );
    let keys = store
        .passkeys_for_user(&tenant.id, &erin)
        .await
        .expect("list erin's passkeys");
    let ids: Vec<&str> = keys.iter().map(|k| k.credential_id.as_str()).collect();
    assert_eq!(ids, ["cred-erin"], "a refused reset leaves erin's passkey");
    // Carol is enrolled, so her reset link is outside the enrollment path by purpose and by state.
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "reset-purpose").await;
    assert!(
        store
            .peek_enrollment(&tenant.id, &hash_secret("reset-purpose"))
            .await
            .expect("peek the reset link as an enrollment")
            .is_none(),
        "a reset link does not enroll"
    );
}

async fn reset_duplicate_credential_rolls_everything_back(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    let dave = enrolled_with_live_tokens(&store, &tenant.id, "dave", "cred-dave").await;
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "reset-dup").await;
    let err = store
        .complete_reset(
            &tenant.id,
            &SecretHash::of("reset-dup"),
            reset_completion(&carol.id, "cred-dave"),
        )
        .await
        .expect_err("a credential owned by another user is refused");
    assert!(matches!(err, StoreError::Conflict(ref m) if m == CREDENTIAL_REGISTERED));
    assert!(
        store
            .peek_reset(&tenant.id, &SecretHash::of("reset-dup"))
            .await
            .unwrap()
            .is_some(),
        "the link stays usable"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &carol.id)
            .await
            .unwrap()[0]
            .credential_id,
        "cred-carol-old"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &dave.id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("session-carol"))
            .await
            .unwrap()
            .is_some(),
        "the session survives"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-carol"))
            .await
            .unwrap()
            .is_some(),
        "the code survives"
    );
}

/// A sign-in `minutes` ago for `user`, with its session ID hash.
async fn session_signed_in_ago(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    raw: &str,
    minutes: i64,
) -> SecretHash {
    let hash = hash_secret(raw);
    store
        .create_session(SessionRow {
            id_hash: hash.clone(),
            tenant_id: tenant.clone(),
            user_id: user.clone(),
            created_at: now() - Duration::minutes(minutes),
            expires_at: future(),
        })
        .await
        .expect("create session");
    hash
}

/// The five-minute recent-sign-in window the account pages use, for `user`'s session `hash`.
fn recent_window<'a>(hash: &'a SecretHash, user: &'a UserId) -> RecentSession<'a> {
    RecentSession {
        id_hash: hash,
        user,
        max_age: Duration::minutes(5),
    }
}

async fn account_passkey_changes_need_a_recent_sign_in(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let carol = new_user_in(&store, &tenant.id, "carol").await;
    store
        .add_passkey(&tenant.id, passkey_for(&carol.id, "cred-c1"))
        .await
        .expect("first passkey");
    let fresh = session_signed_in_ago(&store, &tenant.id, &carol.id, "fresh-session", 1).await;
    let stale = session_signed_in_ago(&store, &tenant.id, &carol.id, "stale-session", 30).await;
    let max_age = Duration::minutes(5);

    assert_eq!(
        store
            .add_passkey_recent(
                &tenant.id,
                &recent_window(&stale, &carol.id),
                passkey_for(&carol.id, "cred-stale"),
                account_audit("user.passkey.add", &carol.id)
            )
            .await
            .unwrap(),
        AccountChange::ReauthRequired,
        "a sign-in older than the window cannot add a passkey"
    );
    assert_eq!(
        store
            .add_passkey_recent(
                &tenant.id,
                &recent_window(&hash_secret("no-such-session"), &carol.id),
                passkey_for(&carol.id, "cred-none"),
                account_audit("user.passkey.add", &carol.id)
            )
            .await
            .unwrap(),
        AccountChange::ReauthRequired,
        "a missing session cannot add a passkey"
    );
    let dave = new_user_in(&store, &tenant.id, "dave").await;
    let as_dave = RecentSession {
        id_hash: &fresh,
        user: &dave.id,
        max_age,
    };
    assert_eq!(
        store
            .add_passkey_recent(
                &tenant.id,
                &as_dave,
                passkey_for(&dave.id, "cred-cross"),
                account_audit("user.passkey.add", &dave.id)
            )
            .await
            .unwrap(),
        AccountChange::ReauthRequired,
        "a session of carol cannot change dave's passkeys"
    );
    assert_eq!(
        store
            .add_passkey_recent(
                &tenant.id,
                &recent_window(&fresh, &carol.id),
                passkey_for(&carol.id, "cred-c2"),
                account_audit("user.passkey.add", &carol.id)
            )
            .await
            .unwrap(),
        AccountChange::Applied
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &carol.id)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        enrollment_events(&store, &tenant.id, "user.passkey.add")
            .await
            .len(),
        1,
        "only the applied add is audited"
    );
}

fn account_audit(action: &str, user: &UserId) -> AuditEvent {
    AuditEvent {
        actor: Some(user.clone()),
        action: action.to_owned(),
        detail: json!({ "user_id": user.0.to_string() }),
    }
}

async fn removal_keeps_the_last_passkey(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let carol = new_user_in(&store, &tenant.id, "carol").await;
    store
        .add_passkey(&tenant.id, passkey_for(&carol.id, "cred-a"))
        .await
        .expect("first");
    store
        .add_passkey(&tenant.id, passkey_for(&carol.id, "cred-b"))
        .await
        .expect("second");
    let fresh = session_signed_in_ago(&store, &tenant.id, &carol.id, "fresh", 1).await;
    let window = RecentSession {
        id_hash: &fresh,
        user: &carol.id,
        max_age: Duration::minutes(5),
    };
    let mut ids: Vec<Uuid> = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .unwrap()
        .into_iter()
        .map(|p| p.id)
        .collect();
    let (first, second) = (ids.remove(0), ids.remove(0));
    assert_eq!(
        store
            .remove_passkey_recent(
                &tenant.id,
                &window,
                first,
                account_audit("user.passkey.remove", &carol.id)
            )
            .await
            .unwrap(),
        FactorRemoval::Removed
    );
    assert_eq!(
        store
            .remove_passkey_recent(
                &tenant.id,
                &window,
                second,
                account_audit("user.passkey.remove", &carol.id)
            )
            .await
            .unwrap(),
        FactorRemoval::LastFactor,
        "the only remaining passkey cannot be removed"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &carol.id)
            .await
            .unwrap()
            .len(),
        1
    );
}

async fn removal_is_scoped_to_the_session_user_and_checks_recency(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let carol = new_user_in(&store, &tenant.id, "carol").await;
    let dave = new_user_in(&store, &tenant.id, "dave").await;
    store
        .add_passkey(&tenant.id, passkey_for(&carol.id, "cred-c"))
        .await
        .expect("carol");
    store
        .add_passkey(&tenant.id, passkey_for(&carol.id, "cred-c2"))
        .await
        .expect("carol 2");
    store
        .add_passkey(&tenant.id, passkey_for(&dave.id, "cred-d"))
        .await
        .expect("dave");
    let carol_id = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .unwrap()[0]
        .id;
    let dave_id = store.passkeys_for_user(&tenant.id, &dave.id).await.unwrap()[0].id;
    let fresh = session_signed_in_ago(&store, &tenant.id, &carol.id, "fresh", 1).await;
    let stale = session_signed_in_ago(&store, &tenant.id, &carol.id, "stale", 30).await;
    let window = RecentSession {
        id_hash: &fresh,
        user: &carol.id,
        max_age: Duration::minutes(5),
    };
    assert_eq!(
        store
            .remove_passkey_recent(
                &tenant.id,
                &window,
                dave_id,
                account_audit("user.passkey.remove", &carol.id)
            )
            .await
            .unwrap(),
        FactorRemoval::NotFound,
        "carol cannot remove dave's passkey by its ID"
    );
    let old = RecentSession {
        id_hash: &stale,
        user: &carol.id,
        max_age: Duration::minutes(5),
    };
    assert_eq!(
        store
            .remove_passkey_recent(
                &tenant.id,
                &old,
                carol_id,
                account_audit("user.passkey.remove", &carol.id)
            )
            .await
            .unwrap(),
        FactorRemoval::ReauthRequired
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &carol.id)
            .await
            .unwrap()
            .len(),
        2,
        "nothing was removed"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &dave.id)
            .await
            .unwrap()
            .len(),
        1
    );
}

async fn concurrent_removals_leave_one_passkey(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let carol = new_user_in(&store, &tenant.id, "carol").await;
    store
        .add_passkey(&tenant.id, passkey_for(&carol.id, "cred-r1"))
        .await
        .expect("r1");
    store
        .add_passkey(&tenant.id, passkey_for(&carol.id, "cred-r2"))
        .await
        .expect("r2");
    let fresh = session_signed_in_ago(&store, &tenant.id, &carol.id, "fresh", 1).await;
    let ids: Vec<Uuid> = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .unwrap()
        .into_iter()
        .map(|p| p.id)
        .collect();
    let mut tasks = Vec::new();
    for id in ids {
        let store = store.clone();
        let tenant = tenant.id.clone();
        let fresh = fresh.clone();
        let carol = carol.id.clone();
        tasks.push(tokio::spawn(async move {
            let window = RecentSession {
                id_hash: &fresh,
                user: &carol,
                max_age: Duration::minutes(5),
            };
            store
                .remove_passkey_recent(
                    &tenant,
                    &window,
                    id,
                    account_audit("user.passkey.remove", &carol),
                )
                .await
        }));
    }
    let mut removed = 0;
    for task in tasks {
        if task.await.expect("join").expect("removal") == FactorRemoval::Removed {
            removed += 1;
        }
    }
    assert_eq!(removed, 1, "exactly one of two racing removals wins");
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &carol.id)
            .await
            .unwrap()
            .len(),
        1,
        "one passkey always remains"
    );
}

async fn session_bound_sign_in_refuses_a_credential_a_reset_removed(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    let old = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .expect("passkeys")
        .remove(0);
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "reset-signin").await;
    store
        .complete_reset(
            &tenant.id,
            &SecretHash::of("reset-signin"),
            reset_completion(&carol.id, "cred-carol-new"),
        )
        .await
        .expect("reset")
        .expect("recovered");
    let replacement = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .expect("passkeys")
        .remove(0);
    let session = SessionRow {
        id_hash: hash_secret("late-sign-in"),
        tenant_id: tenant.id.clone(),
        user_id: carol.id.clone(),
        created_at: now(),
        expires_at: future(),
    };
    assert!(
        !store
            .create_session_with_passkey(
                session.clone(),
                &VerifiedPasskey {
                    id: old.id,
                    passkey_json: old.passkey_json.clone(),
                },
                "{}",
                now(),
                passkey_sign_in_audit(&carol.id)
            )
            .await
            .expect("sign-in after a reset"),
        "an assertion by the superseded passkey starts no session"
    );
    assert!(
        store
            .get_session(&tenant.id, &session.id_hash)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .create_session_with_passkey(
                SessionRow {
                    id_hash: hash_secret("ok-sign-in"),
                    ..session
                },
                &VerifiedPasskey {
                    id: replacement.id,
                    passkey_json: replacement.passkey_json.clone(),
                },
                "{}",
                now(),
                passkey_sign_in_audit(&carol.id)
            )
            .await
            .expect("sign-in with the new passkey"),
        "the replacement passkey signs in"
    );
}

/// A passkey sign-in records `user.signin` only together with the session and passkey state it stores. Two
/// sign-ins that race on one verified state store exactly one session, and only that one records an event.
/// A sign-in against a state that has since moved, and a sign-in for a disabled account, store nothing and
/// record nothing.
#[expect(
    clippy::too_many_lines,
    reason = "a race case states each sign-in and its audit event in order"
)]
async fn sign_in_audit_follows_the_session_it_stores(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    make_enrolled_admin(&store, &tenant.id, &admin, "cred-admin-signin").await;
    let verified = {
        let row = store
            .passkeys_for_user(&tenant.id, &carol.id)
            .await
            .expect("passkeys")
            .remove(0);
        VerifiedPasskey {
            id: row.id,
            passkey_json: row.passkey_json,
        }
    };
    let before = store.list_audit(&tenant.id).await.expect("audit").len();
    let session = |hash: &str| SessionRow {
        id_hash: hash_secret(hash),
        tenant_id: tenant.id.clone(),
        user_id: carol.id.clone(),
        created_at: now(),
        expires_at: future(),
    };

    let (first, second) = tokio::join!(
        store.create_session_with_passkey(
            session("race-a"),
            &verified,
            "{\"counter\":3}",
            now(),
            passkey_sign_in_audit(&carol.id)
        ),
        store.create_session_with_passkey(
            session("race-b"),
            &verified,
            "{\"counter\":4}",
            now(),
            passkey_sign_in_audit(&carol.id)
        ),
    );
    let stored = [
        first.expect("first sign-in"),
        second.expect("second sign-in"),
    ];
    assert_eq!(
        stored.iter().filter(|stored| **stored).count(),
        1,
        "exactly one sign-in verified against this state stores"
    );
    let events = store.list_audit(&tenant.id).await.expect("audit");
    assert_eq!(
        events.len(),
        before + 1,
        "only the stored sign-in records an event"
    );
    let event = &events[before];
    assert!(
        event.action == "user.signin",
        "the stored sign-in records the wrong action"
    );
    assert!(
        event.actor == Some(carol.id.clone()),
        "the stored sign-in records the wrong actor"
    );
    assert!(
        event.detail == json!({"method": "passkey"}),
        "the stored sign-in records a detail other than the fixed method"
    );

    // The state has moved on, so an assertion verified against the old state is refused and records nothing.
    assert!(
        !store
            .create_session_with_passkey(
                session("stale"),
                &verified,
                "{\"counter\":9}",
                now(),
                passkey_sign_in_audit(&carol.id)
            )
            .await
            .expect("stale sign-in"),
        "a stale assertion stores no session"
    );
    assert_eq!(
        store.list_audit(&tenant.id).await.expect("audit").len(),
        before + 1,
        "the refused sign-in records no event"
    );

    // A disabled account gets no session, and records no event, whatever its passkey state.
    store
        .set_user_enabled_audited(
            &tenant.id,
            &carol.id,
            false,
            &authority(&admin),
            lifecycle_audit(&admin, "user.disable", json!({})),
        )
        .await
        .expect("disable carol");
    let current = {
        let row = store
            .passkeys_for_user(&tenant.id, &carol.id)
            .await
            .expect("passkeys")
            .remove(0);
        VerifiedPasskey {
            id: row.id,
            passkey_json: row.passkey_json,
        }
    };
    let audits = store.list_audit(&tenant.id).await.expect("audit").len();
    assert!(
        !store
            .create_session_with_passkey(
                session("disabled"),
                &current,
                "{\"counter\":10}",
                now(),
                passkey_sign_in_audit(&carol.id)
            )
            .await
            .expect("disabled sign-in"),
        "a disabled account stores no session"
    );
    assert_eq!(
        store.list_audit(&tenant.id).await.expect("audit").len(),
        audits,
        "the refused sign-in records no event"
    );
}

/// A sign-in verified against the passkey row that a reset then replaced writes nothing, even when the
/// replacement reuses the superseded credential ID.
async fn sign_in_verified_before_a_same_id_reset_writes_nothing(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    store
        .update_passkey(&tenant.id, "cred-carol-old", "{\"counter\":1}", now())
        .await
        .expect("sign-in state before the reset");
    let before = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .expect("passkeys")
        .remove(0);
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "same-id-link").await;
    store
        .complete_reset(
            &tenant.id,
            &hash_secret("same-id-link"),
            reset_completion(&carol.id, "cred-carol-old"),
        )
        .await
        .expect("reset")
        .expect("recovered");
    let replacement = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .expect("passkeys")
        .remove(0);
    assert_ne!(replacement.id, before.id, "the reset inserted a new row");
    let session = SessionRow {
        id_hash: hash_secret("stale-sign-in"),
        tenant_id: tenant.id.clone(),
        user_id: carol.id.clone(),
        created_at: now(),
        expires_at: future(),
    };
    assert!(
        !store
            .create_session_with_passkey(
                session.clone(),
                &VerifiedPasskey {
                    id: before.id,
                    passkey_json: before.passkey_json.clone(),
                },
                "{\"counter\":2}",
                now(),
                passkey_sign_in_audit(&carol.id)
            )
            .await
            .expect("stale sign-in"),
        "a sign-in verified against the replaced row starts no session"
    );
    assert!(
        store
            .get_session(&tenant.id, &session.id_hash)
            .await
            .expect("session")
            .is_none(),
        "no session is written for the replaced row"
    );
    let after = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .expect("passkeys")
        .remove(0);
    assert_eq!(
        after.passkey_json, replacement.passkey_json,
        "the replacement keeps its own state"
    );
    assert_eq!(after.last_used_at, replacement.last_used_at);
}

/// Two sign-ins verified against the same passkey state: the first stores its newer state, and the
/// second, verified against the superseded state, is refused. The stored counter never moves backward.
async fn overlapping_sign_ins_cannot_regress_a_passkey_state(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, _admin) = reset_fixture(&store, &tenant.id).await;
    store
        .update_passkey(&tenant.id, "cred-carol-old", "{\"counter\":1}", now())
        .await
        .expect("verified state");
    // Both sign-ins were verified against this same stored state.
    let verified = {
        let row = store
            .passkeys_for_user(&tenant.id, &carol.id)
            .await
            .expect("passkeys")
            .remove(0);
        VerifiedPasskey {
            id: row.id,
            passkey_json: row.passkey_json,
        }
    };
    let first_at = now();
    let first = SessionRow {
        id_hash: hash_secret("first-sign-in"),
        tenant_id: tenant.id.clone(),
        user_id: carol.id.clone(),
        created_at: first_at,
        expires_at: future(),
    };
    assert!(
        store
            .create_session_with_passkey(
                first,
                &verified,
                "{\"counter\":3}",
                first_at,
                passkey_sign_in_audit(&carol.id)
            )
            .await
            .expect("first sign-in"),
        "the first sign-in stores its state"
    );
    let second = SessionRow {
        id_hash: hash_secret("second-sign-in"),
        tenant_id: tenant.id.clone(),
        user_id: carol.id.clone(),
        created_at: now(),
        expires_at: future(),
    };
    assert!(
        !store
            .create_session_with_passkey(
                second.clone(),
                &verified,
                "{\"counter\":2}",
                now(),
                passkey_sign_in_audit(&carol.id)
            )
            .await
            .expect("second sign-in"),
        "a sign-in verified against the superseded state is refused"
    );
    assert!(
        store
            .get_session(&tenant.id, &second.id_hash)
            .await
            .expect("session")
            .is_none(),
        "the refused sign-in writes no session"
    );
    let stored = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .expect("passkeys")
        .remove(0);
    assert_eq!(
        stored.passkey_json, "{\"counter\":3}",
        "the counter never moves backward"
    );
    assert_eq!(stored.last_used_at, Some(first_at));
}

/// Setup's session for the passkey it just registered is inserted without rewriting that passkey: a
/// sign-in that stored a newer state first keeps its counter and its last use.
async fn setup_session_keeps_a_newer_passkey_state(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "dana").await;
    let registered = PasskeyRow {
        passkey_json: "{\"counter\":1}".to_owned(),
        ..passkey_for(&user.id, "cred-setup")
    };
    let registered_id = registered.id;
    store
        .add_passkey(&tenant.id, registered)
        .await
        .expect("registered passkey");
    let signed_in_at = now();
    assert!(
        store
            .create_session_with_passkey(
                SessionRow {
                    id_hash: hash_secret("signed-in"),
                    tenant_id: tenant.id.clone(),
                    user_id: user.id.clone(),
                    created_at: signed_in_at,
                    expires_at: future(),
                },
                &VerifiedPasskey {
                    id: registered_id,
                    passkey_json: "{\"counter\":1}".to_owned(),
                },
                "{\"counter\":2}",
                signed_in_at,
                passkey_sign_in_audit(&user.id),
            )
            .await
            .expect("sign-in"),
        "the sign-in stores its newer state"
    );
    let setup = SessionRow {
        id_hash: hash_secret("setup-session"),
        tenant_id: tenant.id.clone(),
        user_id: user.id.clone(),
        created_at: signed_in_at + Duration::seconds(30),
        expires_at: future(),
    };
    assert!(
        !store
            .create_session_for_passkey(
                SessionRow {
                    id_hash: hash_secret("setup-other-row"),
                    ..setup.clone()
                },
                uuid::Uuid::new_v4(),
            )
            .await
            .expect("setup for an unknown row"),
        "setup refuses a row it did not register"
    );
    assert!(
        store
            .create_session_for_passkey(setup.clone(), registered_id)
            .await
            .expect("setup session"),
        "setup's session is created for its registered passkey"
    );
    let stored = store
        .passkeys_for_user(&tenant.id, &user.id)
        .await
        .expect("passkeys")
        .remove(0);
    assert_eq!(
        stored.passkey_json, "{\"counter\":2}",
        "setup's session keeps the newer state"
    );
    assert_eq!(
        stored.last_used_at,
        Some(signed_in_at),
        "setup's session keeps the newer last use"
    );
}

async fn auth_code_needs_a_live_session_of_its_user(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    new_app_client(&store, &tenant.id).await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    let live = hash_secret("session-carol");
    assert!(
        store
            .create_auth_code_for_session(auth_code_row(&tenant.id, &carol.id, "code-live"), &live)
            .await
            .expect("code with a live session"),
    );
    assert!(
        !store
            .create_auth_code_for_session(
                auth_code_row(&tenant.id, &carol.id, "code-none"),
                &hash_secret("no-such-session")
            )
            .await
            .expect("code without a session"),
        "no code is stored without a live session"
    );
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "reset-code").await;
    store
        .complete_reset(
            &tenant.id,
            &SecretHash::of("reset-code"),
            reset_completion(&carol.id, "cred-code"),
        )
        .await
        .expect("reset")
        .expect("recovered");
    assert!(
        !store
            .create_auth_code_for_session(auth_code_row(&tenant.id, &carol.id, "code-after"), &live)
            .await
            .expect("code after the reset ended the session"),
        "a code cannot be issued on the session the reset ended"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-after"))
            .await
            .unwrap()
            .is_none()
    );
}

// Client lifecycle (issue #14): registration, updates, secret rotation and deletion, and how token
// spends re-check the client under its row lock. Each case runs on both backends.

/// The redirect URI an admin-registered application uses in these cases.
const APP_REDIRECT: &str = "https://app.example/callback";

/// An admin-registered public client that allows the authorization code and refresh grants.
fn public_client(id: &str, name: &str) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: None,
        id: id.to_owned(),
        name: name.to_owned(),
        client_type: "public".to_owned(),
        secret_hash: None,
        redirect_uris_json: json!([APP_REDIRECT]).to_string(),
        grant_types_json: json!(["authorization_code", "refresh_token"]).to_string(),
        scopes_json: json!(["openid", "profile", "offline_access"]).to_string(),
        post_logout_redirect_uris_json: "[]".to_owned(),
        skip_consent: true,
    }
}

/// A confidential client with the same grants and scopes, whose secret is `secret`.
fn confidential_client(id: &str, secret: &str) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        client_type: "confidential".to_owned(),
        secret_hash: Some(hash_secret(secret).as_str().to_owned()),
        ..public_client(id, "Confidential")
    }
}

/// The audit event a client mutation writes, naming the client and the admin who made it.
fn client_audit(actor: &UserId, action: &str, client_id: &str) -> AuditEvent {
    AuditEvent {
        actor: Some(actor.clone()),
        action: action.to_owned(),
        detail: json!({ "client_id": client_id }),
    }
}

/// How many events of one action the tenant holds.
async fn audit_count(store: &DynStore, tenant: &TenantId, action: &str) -> usize {
    store
        .list_audit(tenant)
        .await
        .expect("list audit")
        .iter()
        .filter(|row| row.action == action)
        .count()
}

/// A stored client, which must exist.
async fn client_of(store: &DynStore, tenant: &TenantId, id: &str) -> ClientRow {
    store
        .get_client(tenant, id)
        .await
        .expect("get client")
        .expect("the client exists")
}

/// An authorization code for `client_id`, redeemable at `APP_REDIRECT` without a challenge.
fn client_code(tenant: &TenantId, user: &UserId, client_id: &str, raw: &str) -> AuthCodeRow {
    AuthCodeRow {
        client_id: client_id.to_owned(),
        redirect_uri: APP_REDIRECT.to_owned(),
        code_challenge: None,
        ..auth_code_row(tenant, user, raw)
    }
}

/// A refresh token for `client_id` with `scope`.
fn client_refresh(
    tenant: &TenantId,
    user: &UserId,
    client_id: &str,
    raw: &str,
    scope: &str,
) -> RefreshTokenRow {
    RefreshTokenRow {
        client_id: client_id.to_owned(),
        scope: scope.to_owned(),
        ..refresh_token(tenant, user, raw)
    }
}

/// The binding of a redemption by a public client at `APP_REDIRECT` with no challenge.
fn public_binding(client_id: &str) -> CodeBinding<'_> {
    CodeBinding {
        client_id,
        grant: "authorization_code",
        secret_hash: None,
        redirect_uri: APP_REDIRECT,
        challenge: None,
    }
}

async fn create_client_inserts_once_and_never_overwrites(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    store
        .create_client_audited(
            &tenant.id,
            public_client("app-1", "Grafana"),
            client_audit(&admin.id, "client.create", "app-1"),
        )
        .await
        .expect("first registration");
    let clash = store
        .create_client_audited(
            &tenant.id,
            public_client("app-1", "Impostor"),
            client_audit(&admin.id, "client.create", "app-1"),
        )
        .await;
    assert!(
        matches!(clash, Err(StoreError::Conflict(_))),
        "a clashing ID is a conflict, not an overwrite: {clash:?}"
    );
    assert_eq!(
        client_of(&store, &tenant.id, "app-1").await.name,
        "Grafana",
        "the first registration is kept"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "client.create").await,
        1,
        "a refused create writes no event"
    );
}

async fn update_changes_only_the_patched_fields(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    store
        .create_client_audited(
            &tenant.id,
            confidential_client("app-2", "secret-2"),
            client_audit(&admin.id, "client.create", "app-2"),
        )
        .await
        .expect("register");
    let before = client_of(&store, &tenant.id, "app-2").await;

    let patch = ClientPatch {
        id_token_signed_response_alg: None,
        name: Some("Renamed".to_owned()),
        ..ClientPatch::default()
    };
    let updated = store
        .update_client_audited(
            &tenant.id,
            "app-2",
            patch,
            client_audit(&admin.id, "client.update", "app-2"),
        )
        .await
        .expect("update");
    assert_eq!(updated.name, "Renamed", "the returned row has the new name");
    assert_eq!(
        client_of(&store, &tenant.id, "app-2").await,
        ClientRow {
            id_token_signed_response_alg: "ES256".to_owned(),
            name: "Renamed".to_owned(),
            ..before
        },
        "every other field, including the secret hash, is unchanged"
    );
    assert_eq!(audit_count(&store, &tenant.id, "client.update").await, 1);

    let unknown = store
        .update_client_audited(
            &tenant.id,
            "nobody",
            ClientPatch::default(),
            client_audit(&admin.id, "client.update", "nobody"),
        )
        .await;
    assert!(matches!(unknown, Err(StoreError::NotFound)));
    assert_eq!(
        audit_count(&store, &tenant.id, "client.update").await,
        1,
        "a refused update writes no event"
    );
}

async fn concurrent_updates_and_rotation_keep_each_others_fields(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    store
        .create_client_audited(
            &tenant.id,
            confidential_client("app-3", "secret-3"),
            client_audit(&admin.id, "client.create", "app-3"),
        )
        .await
        .expect("register");
    let before = client_of(&store, &tenant.id, "app-3").await;
    let fresh = hash_secret("secret-3-new");

    let narrow = ClientPatch {
        id_token_signed_response_alg: None,
        scopes_json: Some(json!(["openid"]).to_string()),
        ..ClientPatch::default()
    };
    let consent = ClientPatch {
        id_token_signed_response_alg: None,
        skip_consent: Some(false),
        ..ClientPatch::default()
    };
    let (scopes, consent, rotated) = tokio::join!(
        store.update_client_audited(
            &tenant.id,
            "app-3",
            narrow,
            client_audit(&admin.id, "client.update", "app-3")
        ),
        store.update_client_audited(
            &tenant.id,
            "app-3",
            consent,
            client_audit(&admin.id, "client.update", "app-3")
        ),
        store.rotate_client_secret_audited(
            &tenant.id,
            "app-3",
            &fresh,
            client_audit(&admin.id, "client.secret.rotate", "app-3")
        ),
    );
    scopes.expect("scope update");
    consent.expect("consent update");
    rotated.expect("rotation");

    let stored = client_of(&store, &tenant.id, "app-3").await;
    assert_eq!(
        stored.scopes_json,
        json!(["openid"]).to_string(),
        "scope patch kept"
    );
    assert!(!stored.skip_consent, "consent patch kept");
    assert_eq!(
        stored.secret_hash.as_deref(),
        Some(fresh.as_str()),
        "rotation kept"
    );
    assert_eq!(stored.name, before.name);
    assert_eq!(stored.redirect_uris_json, before.redirect_uris_json);
    assert_eq!(stored.grant_types_json, before.grant_types_json);
}

async fn secret_rotation_replaces_the_hash_for_confidential_clients_only(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    store
        .create_client_audited(
            &tenant.id,
            confidential_client("app-4", "old-4"),
            client_audit(&admin.id, "client.create", "app-4"),
        )
        .await
        .expect("register confidential");
    store
        .create_client_audited(
            &tenant.id,
            public_client("app-5", "Public"),
            client_audit(&admin.id, "client.create", "app-5"),
        )
        .await
        .expect("register public");

    let fresh = hash_secret("new-4");
    let rotated = store
        .rotate_client_secret_audited(
            &tenant.id,
            "app-4",
            &fresh,
            client_audit(&admin.id, "client.secret.rotate", "app-4"),
        )
        .await
        .expect("rotate");
    assert_eq!(rotated.secret_hash.as_deref(), Some(fresh.as_str()));
    let stored = client_of(&store, &tenant.id, "app-4").await;
    assert_eq!(stored.secret_hash.as_deref(), Some(fresh.as_str()));
    assert_ne!(
        stored.secret_hash.as_deref(),
        Some(hash_secret("old-4").as_str()),
        "the old secret hash is gone"
    );

    let public = store
        .rotate_client_secret_audited(
            &tenant.id,
            "app-5",
            &hash_secret("unwanted"),
            client_audit(&admin.id, "client.secret.rotate", "app-5"),
        )
        .await;
    assert!(
        matches!(public, Err(StoreError::Conflict(_))),
        "a public client has no secret to rotate; the outcome was {}",
        outcome_kind(&public)
    );
    assert_eq!(
        client_of(&store, &tenant.id, "app-5").await.secret_hash,
        None
    );

    let unknown = store
        .rotate_client_secret_audited(
            &tenant.id,
            "nobody",
            &fresh,
            client_audit(&admin.id, "client.secret.rotate", "nobody"),
        )
        .await;
    assert!(matches!(unknown, Err(StoreError::NotFound)));
    assert_eq!(
        audit_count(&store, &tenant.id, "client.secret.rotate").await,
        1,
        "only the successful rotation writes an event"
    );
}

async fn delete_removes_only_its_own_codes_and_refresh_tokens(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    for id in ["app-a", "app-b"] {
        store
            .create_client_audited(
                &tenant.id,
                public_client(id, id),
                client_audit(&admin.id, "client.create", id),
            )
            .await
            .expect("register");
        store
            .create_auth_code(client_code(
                &tenant.id,
                &alice.id,
                id,
                &format!("code-{id}"),
            ))
            .await
            .expect("code");
        store
            .create_refresh_token(client_refresh(
                &tenant.id,
                &alice.id,
                id,
                &format!("refresh-{id}"),
                "openid offline_access",
            ))
            .await
            .expect("refresh token");
    }

    store
        .delete_client_audited(
            &tenant.id,
            "app-a",
            client_audit(&admin.id, "client.delete", "app-a"),
        )
        .await
        .expect("delete");

    assert!(
        store
            .get_client(&tenant.id, "app-a")
            .await
            .expect("get")
            .is_none(),
        "the client is gone"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-app-a"))
            .await
            .expect("peek")
            .is_none(),
        "its authorization codes go with it"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-app-a"))
            .await
            .expect("peek")
            .is_none(),
        "its refresh tokens go with it"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-app-b"))
            .await
            .expect("peek")
            .is_some(),
        "another client's code is untouched"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-app-b"))
            .await
            .expect("peek")
            .is_some(),
        "another client's refresh token is untouched"
    );
    assert_eq!(
        store.list_clients(&tenant.id).await.expect("list").len(),
        1,
        "only the other client remains"
    );

    let again = store
        .delete_client_audited(
            &tenant.id,
            "app-a",
            client_audit(&admin.id, "client.delete", "app-a"),
        )
        .await;
    assert!(matches!(again, Err(StoreError::NotFound)));
    assert_eq!(audit_count(&store, &tenant.id, "client.delete").await, 1);
}

async fn redeem_refuses_a_client_that_lost_its_grant(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_client_audited(
            &tenant.id,
            public_client("app-g", "Grants"),
            client_audit(&admin.id, "client.create", "app-g"),
        )
        .await
        .expect("register");
    store
        .create_auth_code(client_code(&tenant.id, &alice.id, "app-g", "code-g"))
        .await
        .expect("code");

    let without_code_grant = ClientPatch {
        id_token_signed_response_alg: None,
        grant_types_json: Some(json!(["refresh_token"]).to_string()),
        ..ClientPatch::default()
    };
    store
        .update_client_audited(
            &tenant.id,
            "app-g",
            without_code_grant,
            client_audit(&admin.id, "client.update", "app-g"),
        )
        .await
        .expect("drop the code grant");

    let refused = store
        .redeem_auth_code(
            &tenant.id,
            &hash_secret("code-g"),
            public_binding("app-g"),
            None,
            issued_audit(&alice.id),
        )
        .await
        .expect("a stripped grant is not a database error");
    assert!(
        refused.is_none(),
        "a client that lost the authorization_code grant cannot redeem"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-g"))
            .await
            .expect("peek")
            .is_some_and(|row| row.used_at.is_none()),
        "the refused code stays unspent"
    );
}

async fn redeem_requires_the_secret_the_client_authenticated_with(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_client_audited(
            &tenant.id,
            confidential_client("app-s", "old-s"),
            client_audit(&admin.id, "client.create", "app-s"),
        )
        .await
        .expect("register");
    store
        .create_auth_code(client_code(&tenant.id, &alice.id, "app-s", "code-s"))
        .await
        .expect("code");
    let old = hash_secret("old-s");
    let fresh = hash_secret("new-s");
    store
        .rotate_client_secret_audited(
            &tenant.id,
            "app-s",
            &fresh,
            client_audit(&admin.id, "client.secret.rotate", "app-s"),
        )
        .await
        .expect("rotate");

    let with_old = CodeBinding {
        client_id: "app-s",
        grant: "authorization_code",
        secret_hash: Some(old.as_str()),
        redirect_uri: APP_REDIRECT,
        challenge: None,
    };
    let stale = store
        .redeem_auth_code(
            &tenant.id,
            &hash_secret("code-s"),
            with_old,
            None,
            issued_audit(&alice.id),
        )
        .await
        .expect("a stale secret is not a database error");
    assert!(stale.is_none(), "a rotated-away secret cannot redeem");
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-s"))
            .await
            .expect("peek")
            .is_some_and(|row| row.used_at.is_none()),
        "the code stays unspent"
    );

    let with_fresh = CodeBinding {
        client_id: "app-s",
        grant: "authorization_code",
        secret_hash: Some(fresh.as_str()),
        redirect_uri: APP_REDIRECT,
        challenge: None,
    };
    let current = store
        .redeem_auth_code(
            &tenant.id,
            &hash_secret("code-s"),
            with_fresh,
            None,
            issued_audit(&alice.id),
        )
        .await
        .expect("redeem");
    assert!(current.is_some(), "the current secret redeems the code");
}

async fn rotation_refuses_a_rotated_secret_or_a_lost_refresh_grant(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_client_audited(
            &tenant.id,
            confidential_client("app-t", "old-t"),
            client_audit(&admin.id, "client.create", "app-t"),
        )
        .await
        .expect("register");
    store
        .create_refresh_token(client_refresh(
            &tenant.id,
            &alice.id,
            "app-t",
            "refresh-t",
            "openid offline_access",
        ))
        .await
        .expect("refresh token");
    let origin = stored_refresh(&store, &tenant.id, "refresh-t").await;
    let old = hash_secret("old-t");
    let fresh = hash_secret("new-t");
    store
        .rotate_client_secret_audited(
            &tenant.id,
            "app-t",
            &fresh,
            client_audit(&admin.id, "client.secret.rotate", "app-t"),
        )
        .await
        .expect("rotate");

    let stale = store
        .rotate_refresh_token(
            &tenant.id,
            &hash_secret("refresh-t"),
            ClientCheck {
                client_id: "app-t",
                grant: "refresh_token",
                secret_hash: Some(old.as_str()),
            },
            Some(continuation(&origin, "refresh-t2")),
            issued_audit(&alice.id),
        )
        .await
        .expect("a stale secret is not a database error");
    assert!(
        stale.is_none(),
        "a rotated-away secret cannot rotate a token"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-t"))
            .await
            .expect("peek")
            .is_some(),
        "the token stays current"
    );

    store
        .update_client_audited(
            &tenant.id,
            "app-t",
            ClientPatch {
                id_token_signed_response_alg: None,
                grant_types_json: Some(json!(["authorization_code"]).to_string()),
                ..ClientPatch::default()
            },
            client_audit(&admin.id, "client.update", "app-t"),
        )
        .await
        .expect("drop the refresh grant");
    let no_grant = store
        .rotate_refresh_token(
            &tenant.id,
            &hash_secret("refresh-t"),
            ClientCheck {
                client_id: "app-t",
                grant: "refresh_token",
                secret_hash: Some(fresh.as_str()),
            },
            Some(continuation(&origin, "refresh-t3")),
            issued_audit(&alice.id),
        )
        .await
        .expect("a stripped grant is not a database error");
    assert!(
        no_grant.is_none(),
        "a client without the refresh grant cannot rotate"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-t3"))
            .await
            .expect("peek")
            .is_none(),
        "no successor is stored for a refused rotation"
    );
}

async fn rotation_refuses_a_scope_the_client_no_longer_allows(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_client_audited(
            &tenant.id,
            public_client("app-n", "Narrow"),
            client_audit(&admin.id, "client.create", "app-n"),
        )
        .await
        .expect("register");
    store
        .create_refresh_token(client_refresh(
            &tenant.id,
            &alice.id,
            "app-n",
            "refresh-n",
            "openid profile offline_access",
        ))
        .await
        .expect("refresh token");
    let origin = stored_refresh(&store, &tenant.id, "refresh-n").await;
    let policy = |scopes: &[&str]| ClientPatch {
        id_token_signed_response_alg: None,
        scopes_json: Some(json!(scopes).to_string()),
        ..ClientPatch::default()
    };
    store
        .update_client_audited(
            &tenant.id,
            "app-n",
            policy(&["openid", "offline_access"]),
            client_audit(&admin.id, "client.update", "app-n"),
        )
        .await
        .expect("drop profile");

    // The token's scope is never narrowed: a token whose scope the client no longer allows is refused,
    // so the tokens signed for it always match the stored row. The user must sign in again.
    let refused = store
        .rotate_refresh_token(
            &tenant.id,
            &hash_secret("refresh-n"),
            refresh_check("app-n"),
            Some(continuation(&origin, "refresh-n2")),
            issued_audit(&alice.id),
        )
        .await
        .expect("a reduced scope is not a database error");
    assert!(
        refused.is_none(),
        "a scope the client dropped is not refreshed"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-n"))
            .await
            .expect("peek")
            .is_some(),
        "the refused token stays current"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-n2"))
            .await
            .expect("peek")
            .is_none(),
        "no successor is stored for a refused refresh"
    );

    store
        .update_client_audited(
            &tenant.id,
            "app-n",
            policy(&["openid", "profile", "offline_access"]),
            client_audit(&admin.id, "client.update", "app-n"),
        )
        .await
        .expect("allow profile again");
    let rotated = store
        .rotate_refresh_token(
            &tenant.id,
            &hash_secret("refresh-n"),
            refresh_check("app-n"),
            Some(continuation(&origin, "refresh-n3")),
            issued_audit(&alice.id),
        )
        .await
        .expect("rotate");
    assert!(rotated.is_some(), "a fully allowed scope refreshes");
    let successor = store
        .peek_refresh_token(&tenant.id, &hash_secret("refresh-n3"))
        .await
        .expect("peek")
        .expect("the successor is stored");
    assert_eq!(
        successor.scope, "openid profile offline_access",
        "the successor keeps the granted scope unchanged"
    );
}

async fn delete_racing_redeem_leaves_no_grant_behind(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_client_audited(
            &tenant.id,
            public_client("app-x", "Racing"),
            client_audit(&admin.id, "client.create", "app-x"),
        )
        .await
        .expect("register");
    // Control: a redemption that runs alone stores the successor built from its code. Without this, the
    // race below could pass because its successor was never admitted.
    let control = client_code(&tenant.id, &alice.id, "app-x", "code-control");
    store
        .create_auth_code(control.clone())
        .await
        .expect("control code");
    let redeemed_first = store
        .redeem_auth_code(
            &tenant.id,
            &hash_secret("code-control"),
            public_binding("app-x"),
            Some(code_continuation(&control, "refresh-control")),
            issued_audit(&alice.id),
        )
        .await
        .expect("control redemption");
    assert!(
        redeemed_first.is_some(),
        "a redemption that runs first with its own successor redeems"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-control"))
            .await
            .expect("peek")
            .is_some(),
        "the control's successor is stored"
    );

    let code = client_code(&tenant.id, &alice.id, "app-x", "code-x");
    store.create_auth_code(code.clone()).await.expect("code");
    let successor = code_continuation(&code, "refresh-x2");
    assert!(
        super::continues_code(&code, &successor, now()),
        "the racing successor is one a redemption stores, so the race can remove it"
    );

    let code_x = hash_secret("code-x");
    let (redeemed, deleted) = tokio::join!(
        store.redeem_auth_code(
            &tenant.id,
            &code_x,
            public_binding("app-x"),
            Some(successor),
            issued_audit(&alice.id),
        ),
        store.delete_client_audited(
            &tenant.id,
            "app-x",
            client_audit(&admin.id, "client.delete", "app-x"),
        ),
    );
    redeemed.expect("the redemption is not a database error");
    deleted.expect("the deletion commits");

    assert!(
        store
            .get_client(&tenant.id, "app-x")
            .await
            .expect("get")
            .is_none(),
        "the client is gone"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-x2"))
            .await
            .expect("peek")
            .is_none(),
        "no successor survives the deletion, whichever commit came first"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-x"))
            .await
            .expect("peek")
            .is_none(),
        "no code of the deleted client remains"
    );
}

/// A code issue whose session is gone must still check the client's registration under its lock. When the
/// client no longer registers the redirect URI, the issue is refused as a changed client, never reported as
/// a lost session, because the caller would answer at that superseded URI. The controls: the lost session
/// under an admitting client reports the lost session, and a live session stores its code.
async fn code_issue_checks_the_registration_before_reporting_a_lost_session(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_client_audited(
            &tenant.id,
            public_client("app-s", "Session"),
            client_audit(&admin.id, "client.create", "app-s"),
        )
        .await
        .expect("register");
    let live = hash_secret("session-live-s");
    store
        .create_session(SessionRow {
            id_hash: live.clone(),
            tenant_id: tenant.id.clone(),
            user_id: alice.id.clone(),
            created_at: now(),
            expires_at: future(),
        })
        .await
        .expect("create the live session");
    // No row is stored under this hash, so the session is gone.
    let gone = hash_secret("session-gone-s");

    let lost_control = store
        .create_auth_code_for_session(
            client_code(&tenant.id, &alice.id, "app-s", "code-lost-s"),
            &gone,
        )
        .await
        .expect("a lost session under an admitting client is not an error");
    assert!(
        !lost_control,
        "a lost session stores nothing and reports Ok(false)"
    );

    let live_stored = store
        .create_auth_code_for_session(
            client_code(&tenant.id, &alice.id, "app-s", "code-live-s"),
            &live,
        )
        .await
        .expect("a live session under an admitting client");
    assert!(
        live_stored,
        "a live session under an admitting client stores its code"
    );

    store
        .update_client_audited(
            &tenant.id,
            "app-s",
            ClientPatch {
                id_token_signed_response_alg: None,
                redirect_uris_json: Some(json!([]).to_string()),
                ..ClientPatch::default()
            },
            client_audit(&admin.id, "client.update", "app-s"),
        )
        .await
        .expect("remove the redirect");

    let stale = store
        .create_auth_code_for_session(
            client_code(&tenant.id, &alice.id, "app-s", "code-stale-s"),
            &gone,
        )
        .await;
    assert!(
        matches!(stale, Err(StoreError::Conflict(_))),
        "a lost session under a client that no longer registers the redirect is a changed client: {stale:?}"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-stale-s"))
            .await
            .expect("peek")
            .is_none(),
        "the refused code is not stored"
    );
}

/// A client deleted after a request was checked is a changed client, whether or not the session is still live.
/// Nothing is stored for either session.
async fn deleted_client_is_refused_as_changed_whatever_the_session(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_client_audited(
            &tenant.id,
            public_client("app-d", "Deleted"),
            client_audit(&admin.id, "client.create", "app-d"),
        )
        .await
        .expect("register");
    let live = hash_secret("session-live-d");
    store
        .create_session(SessionRow {
            id_hash: live.clone(),
            tenant_id: tenant.id.clone(),
            user_id: alice.id.clone(),
            created_at: now(),
            expires_at: future(),
        })
        .await
        .expect("create the live session");
    let gone = hash_secret("session-gone-d");
    store
        .delete_client_audited(
            &tenant.id,
            "app-d",
            client_audit(&admin.id, "client.delete", "app-d"),
        )
        .await
        .expect("delete the client");
    for (raw, session) in [
        ("code-deleted-gone-d", &gone),
        ("code-deleted-live-d", &live),
    ] {
        let deleted = store
            .create_auth_code_for_session(client_code(&tenant.id, &alice.id, "app-d", raw), session)
            .await;
        assert!(
            matches!(deleted, Err(StoreError::Conflict(_))),
            "a deleted client is a changed client, whatever the session: {}",
            outcome_kind(&deleted)
        );
        assert!(
            store
                .peek_auth_code(&tenant.id, &hash_secret(raw))
                .await
                .expect("peek")
                .is_none(),
            "{raw} is not stored"
        );
    }
}

/// A public client with a stored secret, or a confidential client without one, is refused at registration
/// and never written. A malformed row written directly admits no request: a public row with a hash refuses
/// a request that presents no secret, and a confidential row refuses a request that presents none.
async fn client_type_and_secret_must_agree(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let mut public_with_secret = public_client("app-m", "Malformed");
    public_with_secret.secret_hash = Some(hash_secret("stray").as_str().to_owned());
    let refused = store
        .create_client_audited(
            &tenant.id,
            public_with_secret.clone(),
            client_audit(&admin.id, "client.create", "app-m"),
        )
        .await;
    assert!(
        matches!(refused, Err(StoreError::Conflict(_))),
        "a public client with a secret is refused"
    );
    let mut confidential_without = confidential_client("app-n", "unused");
    confidential_without.secret_hash = None;
    assert!(
        matches!(
            store
                .create_client_audited(
                    &tenant.id,
                    confidential_without,
                    client_audit(&admin.id, "client.create", "app-n"),
                )
                .await,
            Err(StoreError::Conflict(_))
        ),
        "a confidential client without a secret is refused"
    );
    assert!(
        store
            .get_client(&tenant.id, "app-m")
            .await
            .expect("get")
            .is_none(),
        "a refused registration writes no row"
    );

    // Written directly, the malformed row must still admit nothing that presents no secret.
    store
        .upsert_client(&tenant.id, public_with_secret)
        .await
        .expect("bootstrap-style write");
    store
        .create_auth_code(client_code(&tenant.id, &admin.id, "app-m", "code-m"))
        .await
        .expect("code");
    let redeemed = store
        .redeem_auth_code(
            &tenant.id,
            &hash_secret("code-m"),
            public_binding("app-m"),
            None,
            issued_audit(&admin.id),
        )
        .await
        .expect("a malformed row is not a database error");
    assert!(
        redeemed.is_none(),
        "a public row with a stored secret admits no redemption"
    );
}

/// The built-in `hatid-cli` client cannot be created, updated, rotated or deleted through the lifecycle, even
/// in a tenant where it was never bootstrapped, and a refused change leaves no trace.
async fn built_in_client_is_immutable_through_the_lifecycle(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let built_in = public_client(hatid::CLI_CLIENT_ID, "Built in");
    assert!(matches!(
        store
            .create_client_audited(
                &tenant.id,
                built_in,
                client_audit(&admin.id, "client.create", hatid::CLI_CLIENT_ID),
            )
            .await,
        Err(StoreError::Conflict(_))
    ));
    assert!(
        store
            .get_client(&tenant.id, hatid::CLI_CLIENT_ID)
            .await
            .expect("get")
            .is_none(),
        "a refused create writes no row"
    );
    // Bootstrapped as a confidential client, so a rotation would succeed without the built-in guard.
    store
        .upsert_client(
            &tenant.id,
            confidential_client(hatid::CLI_CLIENT_ID, "cli-secret"),
        )
        .await
        .expect("bootstrap writes the built-in client");
    let before = client_of(&store, &tenant.id, hatid::CLI_CLIENT_ID).await;
    let renamed = ClientPatch {
        id_token_signed_response_alg: None,
        name: Some("Renamed".to_owned()),
        ..ClientPatch::default()
    };
    assert!(matches!(
        store
            .update_client_audited(
                &tenant.id,
                hatid::CLI_CLIENT_ID,
                renamed,
                client_audit(&admin.id, "client.update", hatid::CLI_CLIENT_ID),
            )
            .await,
        Err(StoreError::Conflict(_))
    ));
    assert!(matches!(
        store
            .delete_client_audited(
                &tenant.id,
                hatid::CLI_CLIENT_ID,
                client_audit(&admin.id, "client.delete", hatid::CLI_CLIENT_ID),
            )
            .await,
        Err(StoreError::Conflict(_))
    ));
    assert!(matches!(
        store
            .rotate_client_secret_audited(
                &tenant.id,
                hatid::CLI_CLIENT_ID,
                &hash_secret("rotated"),
                client_audit(&admin.id, "client.secret.rotate", hatid::CLI_CLIENT_ID),
            )
            .await,
        Err(StoreError::Conflict(_))
    ));
    assert_eq!(
        client_of(&store, &tenant.id, hatid::CLI_CLIENT_ID).await,
        before,
        "the refused update, delete and rotation leave the built-in client unchanged"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "client.secret.rotate").await,
        0,
        "a refused rotation writes no event"
    );
}

async fn client_lifecycle_is_tenant_scoped(store: DynStore) {
    let one = new_tenant(&store, "default").await;
    let two = new_tenant(&store, "other").await;
    let admin = new_user_in(&store, &one.id, "admin").await;
    store
        .create_client_audited(
            &one.id,
            public_client("app-z", "Mine"),
            client_audit(&admin.id, "client.create", "app-z"),
        )
        .await
        .expect("register in the first tenant");

    let renamed = store
        .update_client_audited(
            &two.id,
            "app-z",
            ClientPatch {
                id_token_signed_response_alg: None,
                name: Some("Theirs".to_owned()),
                ..ClientPatch::default()
            },
            client_audit(&admin.id, "client.update", "app-z"),
        )
        .await;
    assert!(matches!(renamed, Err(StoreError::NotFound)));
    let rotated = store
        .rotate_client_secret_audited(
            &two.id,
            "app-z",
            &hash_secret("x"),
            client_audit(&admin.id, "client.secret.rotate", "app-z"),
        )
        .await;
    assert!(matches!(rotated, Err(StoreError::NotFound)));
    let deleted = store
        .delete_client_audited(
            &two.id,
            "app-z",
            client_audit(&admin.id, "client.delete", "app-z"),
        )
        .await;
    assert!(matches!(deleted, Err(StoreError::NotFound)));

    assert!(
        store
            .get_client(&two.id, "app-z")
            .await
            .expect("get")
            .is_none()
    );
    assert_eq!(store.list_clients(&two.id).await.expect("list").len(), 0);
    assert_eq!(client_of(&store, &one.id, "app-z").await.name, "Mine");
}

/// Each lifecycle mutation by `stranger`, who is no principal, fails on its audit insert.
async fn refuse_each_mutation(
    store: &DynStore,
    tenant: &TenantId,
    stranger: &UserId,
    fresh: &SecretHash,
) {
    let created = store
        .create_client_audited(
            tenant,
            public_client("app-new", "New"),
            client_audit(stranger, "client.create", "app-new"),
        )
        .await;
    assert!(
        matches!(created, Err(StoreError::Db(_))),
        "a failed audit insert fails the create: {created:?}"
    );
    let updated = store
        .update_client_audited(
            tenant,
            "app-r",
            ClientPatch {
                id_token_signed_response_alg: None,
                name: Some("Renamed".to_owned()),
                ..ClientPatch::default()
            },
            client_audit(stranger, "client.update", "app-r"),
        )
        .await;
    assert!(
        matches!(updated, Err(StoreError::Db(_))),
        "the update is refused as a database error: {}",
        outcome_kind(&updated)
    );
    let rotated = store
        .rotate_client_secret_audited(
            tenant,
            "app-r",
            fresh,
            client_audit(stranger, "client.secret.rotate", "app-r"),
        )
        .await;
    assert!(
        matches!(rotated, Err(StoreError::Db(_))),
        "the rotation fails as a database error; the outcome was {}",
        outcome_kind(&rotated)
    );
    let deleted = store
        .delete_client_audited(
            tenant,
            "app-r",
            client_audit(stranger, "client.delete", "app-r"),
        )
        .await;
    assert!(
        matches!(deleted, Err(StoreError::Db(_))),
        "the delete is refused as a database error: {}",
        outcome_kind(&deleted)
    );
}

/// After refused mutations the client, its code and its refresh token are as they were, and only the
/// registration's own event exists.
async fn assert_untouched(store: &DynStore, tenant: &TenantId, before: &ClientRow) {
    assert!(
        store
            .get_client(tenant, "app-new")
            .await
            .expect("get")
            .is_none(),
        "a failed create leaves no row"
    );
    assert_eq!(
        &client_of(store, tenant, "app-r").await,
        before,
        "the failed update, rotation and delete change nothing"
    );
    assert!(
        store
            .peek_auth_code(tenant, &hash_secret("code-r"))
            .await
            .expect("peek")
            .is_some_and(|row| row.used_at.is_none()),
        "the failed delete keeps the code"
    );
    assert!(
        store
            .peek_refresh_token(tenant, &hash_secret("refresh-r"))
            .await
            .expect("peek")
            .is_some(),
        "the failed delete keeps the refresh token"
    );
    for action in ["client.update", "client.secret.rotate", "client.delete"] {
        assert_eq!(
            audit_count(store, tenant, action).await,
            0,
            "{action} writes no event"
        );
    }
    assert_eq!(
        audit_count(store, tenant, "client.create").await,
        1,
        "only the registration's event remains"
    );
}

/// A client mutation whose audit event cannot be written changes nothing: the row, its codes and refresh
/// tokens, and the audit log stay as they were. The same change succeeds once a real actor makes it.
async fn client_mutations_roll_back_on_audit_failure(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let stranger = UserId(Uuid::new_v4());
    store
        .create_client_audited(
            &tenant.id,
            confidential_client("app-r", "old-r"),
            client_audit(&admin.id, "client.create", "app-r"),
        )
        .await
        .expect("register");
    store
        .create_auth_code(client_code(&tenant.id, &alice.id, "app-r", "code-r"))
        .await
        .expect("code");
    store
        .create_refresh_token(client_refresh(
            &tenant.id,
            &alice.id,
            "app-r",
            "refresh-r",
            "openid offline_access",
        ))
        .await
        .expect("refresh token");
    let before = client_of(&store, &tenant.id, "app-r").await;
    let fresh = hash_secret("new-r");

    refuse_each_mutation(&store, &tenant.id, &stranger, &fresh).await;
    assert_untouched(&store, &tenant.id, &before).await;

    // With a real actor the same mutations succeed: no lock or half-written row is left behind.
    store
        .rotate_client_secret_audited(
            &tenant.id,
            "app-r",
            &fresh,
            client_audit(&admin.id, "client.secret.rotate", "app-r"),
        )
        .await
        .expect("rotation retried");
    store
        .delete_client_audited(
            &tenant.id,
            "app-r",
            client_audit(&admin.id, "client.delete", "app-r"),
        )
        .await
        .expect("delete retried");
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-r"))
            .await
            .expect("peek")
            .is_none(),
        "the retried delete removes the code"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-r"))
            .await
            .expect("peek")
            .is_none(),
        "the retried delete removes the refresh token"
    );
}

/// The client list is ordered by name then ID and holds only the tenant's own clients, so one ID can be
/// registered in two tenants as two different clients. Consent is stored as registered.
async fn client_list_is_ordered_and_tenant_scoped(store: DynStore) {
    let one = new_tenant(&store, "default").await;
    let two = new_tenant(&store, "other").await;
    let admin_one = new_user_in(&store, &one.id, "admin").await;
    let admin_two = new_user_in(&store, &two.id, "admin").await;
    for (id, name) in [("b-app", "Beta"), ("c-app", "Alpha"), ("a-app", "Alpha")] {
        store
            .create_client_audited(
                &one.id,
                public_client(id, name),
                client_audit(&admin_one.id, "client.create", id),
            )
            .await
            .expect("register in the first tenant");
    }
    let quiet = ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        skip_consent: false,
        ..public_client("d-app", "Quiet")
    };
    store
        .create_client_audited(
            &one.id,
            quiet,
            client_audit(&admin_one.id, "client.create", "d-app"),
        )
        .await
        .expect("register without skipped consent");

    let listed: Vec<String> = store
        .list_clients(&one.id)
        .await
        .expect("list")
        .into_iter()
        .map(|client| client.id)
        .collect();
    assert_eq!(
        listed,
        ["a-app", "c-app", "b-app", "d-app"],
        "ordered by name, then ID"
    );
    assert!(
        !client_of(&store, &one.id, "d-app").await.skip_consent,
        "consent is stored as registered"
    );

    store
        .create_client_audited(
            &two.id,
            public_client("a-app", "Zulu"),
            client_audit(&admin_two.id, "client.create", "a-app"),
        )
        .await
        .expect("the same ID in the second tenant");
    store
        .create_client_audited(
            &two.id,
            public_client("b-app", "Alpha"),
            client_audit(&admin_two.id, "client.create", "b-app"),
        )
        .await
        .expect("a second client in the second tenant");
    let other: Vec<String> = store
        .list_clients(&two.id)
        .await
        .expect("list the second tenant")
        .into_iter()
        .map(|client| client.id)
        .collect();
    assert_eq!(
        other,
        ["b-app", "a-app"],
        "only the second tenant's clients"
    );
    assert_eq!(client_of(&store, &two.id, "a-app").await.name, "Zulu");
    assert_eq!(client_of(&store, &one.id, "a-app").await.name, "Alpha");
}

async fn client_target_roundtrip_keeps_binding(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let target = "22222222-2222-4222-8222-222222222222";
    let caller = "11111111-1111-4111-8111-111111111111";
    store
        .upsert_client(
            &tenant.id,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: target.to_owned(),
                name: "Target resource".to_owned(),
                client_type: "confidential".to_owned(),
                secret_hash: Some(hash_secret("synthetic-target-secret").as_str().to_owned()),
                redirect_uris_json: "[]".to_owned(),
                grant_types_json: "[]".to_owned(),
                scopes_json: "[]".to_owned(),
                skip_consent: false,
                post_logout_redirect_uris_json: "[]".to_owned(),
            },
        )
        .await
        .expect("insert target fixture");
    let row = ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: Some(target.to_owned()),
        id: caller.to_owned(),
        name: "Target fixture".to_owned(),
        client_type: "confidential".to_owned(),
        secret_hash: Some(hash_secret("synthetic-secret").as_str().to_owned()),
        redirect_uris_json: "[]".to_owned(),
        grant_types_json: json!(["client_credentials"]).to_string(),
        scopes_json: json!(["api:read"]).to_string(),
        skip_consent: false,
        post_logout_redirect_uris_json: "[]".to_owned(),
    };
    store
        .upsert_client(&tenant.id, row)
        .await
        .expect("insert fixture");
    assert!(
        matches!(client_of(&store, &tenant.id, caller).await.target_client_id.as_deref(), Some(value) if value == target)
    );
    let listed = store.list_clients(&tenant.id).await.expect("list");
    assert!(
        listed
            .iter()
            .any(|row| row.id == caller && row.target_client_id.as_deref() == Some(target))
    );
    let patched = store
        .update_client_audited(
            &tenant.id,
            caller,
            ClientPatch {
                id_token_signed_response_alg: None,
                name: Some("Renamed".into()),
                ..ClientPatch::default()
            },
            client_audit(&admin.id, "client.update", caller),
        )
        .await
        .expect("patch");
    assert!(matches!(patched.target_client_id.as_deref(), Some(value) if value == target));
    let rotated = store
        .rotate_client_secret_audited(
            &tenant.id,
            caller,
            &hash_secret("synthetic-new-secret"),
            client_audit(&admin.id, "client.secret.rotate", caller),
        )
        .await
        .expect("rotate");
    assert!(matches!(rotated.target_client_id.as_deref(), Some(value) if value == target));
    assert!(
        matches!(client_of(&store, &tenant.id, caller).await.target_client_id.as_deref(), Some(value) if value == target)
    );
}

/// The registered post-logout redirect list is stored exactly, read back through every read path, and changed
/// only by the fields a patch names. An omitted list is kept, an explicit empty list clears it, and a new list
/// replaces it. Consent and the redirect list are not touched by a post-logout change.
#[expect(
    clippy::too_many_lines,
    reason = "one case states the stored list, each patch kind and the upsert in order"
)]
async fn client_post_logout_redirects_are_stored_and_patched_independently(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let registered = json!(["https://app.example/bye", "http://127.0.0.1:53817/bye"]).to_string();
    store
        .create_client_audited(
            &tenant.id,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                post_logout_redirect_uris_json: registered.clone(),
                ..public_client("pl-app", "Grafana")
            },
            client_audit(&admin.id, "client.create", "pl-app"),
        )
        .await
        .expect("register with post-logout redirects");
    assert_eq!(
        client_of(&store, &tenant.id, "pl-app")
            .await
            .post_logout_redirect_uris_json,
        registered,
        "the list is read back exactly as it was written"
    );
    let listed = store
        .list_clients(&tenant.id)
        .await
        .expect("list")
        .into_iter()
        .find(|client| client.id == "pl-app")
        .expect("the client is listed");
    assert_eq!(
        listed.post_logout_redirect_uris_json, registered,
        "listing reads it too"
    );

    let renamed = store
        .update_client_audited(
            &tenant.id,
            "pl-app",
            ClientPatch {
                id_token_signed_response_alg: None,
                name: Some("Renamed".to_owned()),
                ..ClientPatch::default()
            },
            client_audit(&admin.id, "client.update", "pl-app"),
        )
        .await
        .expect("rename only");
    assert_eq!(
        renamed.post_logout_redirect_uris_json, registered,
        "an omitted list is kept"
    );

    let replaced = json!(["https://app.example/gone"]).to_string();
    update_client(
        &store,
        &tenant.id,
        &admin.id,
        "pl-app",
        ClientPatch {
            id_token_signed_response_alg: None,
            post_logout_redirect_uris_json: Some(replaced.clone()),
            ..ClientPatch::default()
        },
    )
    .await;
    let after = client_of(&store, &tenant.id, "pl-app").await;
    assert_eq!(
        after.post_logout_redirect_uris_json, replaced,
        "a new list replaces the old"
    );
    assert_eq!(after.name, "Renamed", "the earlier rename is kept");

    update_client(
        &store,
        &tenant.id,
        &admin.id,
        "pl-app",
        ClientPatch {
            id_token_signed_response_alg: None,
            post_logout_redirect_uris_json: Some("[]".to_owned()),
            ..ClientPatch::default()
        },
    )
    .await;
    let cleared = client_of(&store, &tenant.id, "pl-app").await;
    assert_eq!(
        cleared.post_logout_redirect_uris_json, "[]",
        "an explicit empty list clears the stored list"
    );
    assert_eq!(
        cleared.redirect_uris_json,
        json!([APP_REDIRECT]).to_string(),
        "authorization redirects untouched"
    );
    assert!(cleared.skip_consent, "consent untouched");

    store
        .upsert_client(
            &tenant.id,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                post_logout_redirect_uris_json: replaced.clone(),
                ..public_client("pl-app", "Renamed")
            },
        )
        .await
        .expect("upsert writes the post-logout list it is given");
    assert_eq!(
        client_of(&store, &tenant.id, "pl-app")
            .await
            .post_logout_redirect_uris_json,
        replaced,
        "the unguarded upsert writes the list too"
    );
}

/// A PostgreSQL database written before 0010 gains the post-logout list as `[]` for every existing client. A
/// writer from before 0010 that omits the column still inserts, and its row reads as `[]`.
#[tokio::test]
async fn postgres_0010_upgrade_gives_existing_clients_an_empty_post_logout_list() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL upgrade test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let tenant = Uuid::new_v4();
    let legacy = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("connect");
    sqlx::migrate!("migrations/postgres")
        .run_to(9, &legacy)
        .await
        .expect("migrate to 0009");
    sqlx::query("INSERT INTO tenants (id, slug, issuer, created_at) VALUES ($1, 'default', 'https://issuer.example.test', now())")
        .bind(tenant)
        .execute(&legacy)
        .await
        .expect("tenant");
    sqlx::query(
        "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
         grant_types_json, scopes_json, skip_consent) VALUES ('legacy-app', $1, 'Legacy', 'public', NULL, \
         '[\"https://app.example/cb\"]', '[\"authorization_code\"]', '[\"openid\"]', true)",
    )
    .bind(tenant)
    .execute(&legacy)
    .await
    .expect("a 0009 writer inserts a client");
    legacy.close().await;

    let upgraded = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect");
    sqlx::migrate!("migrations/postgres")
        .run(&upgraded)
        .await
        .expect("upgrade to 0010");
    let stored: String = sqlx::query_scalar(
        "SELECT post_logout_redirect_uris_json FROM clients WHERE id = 'legacy-app'",
    )
    .fetch_one(&upgraded)
    .await
    .expect("read the upgraded client");
    assert_eq!(
        stored, "[]",
        "an existing client keeps no post-logout redirects"
    );

    sqlx::query(
        "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
         grant_types_json, scopes_json, skip_consent) VALUES ('old-writer', $1, 'Old', 'public', NULL, \
         '[\"https://app.example/cb\"]', '[\"authorization_code\"]', '[\"openid\"]', true)",
    )
    .bind(tenant)
    .execute(&upgraded)
    .await
    .expect("a writer from before 0010 omits the column and still inserts");
    let defaulted: String = sqlx::query_scalar(
        "SELECT post_logout_redirect_uris_json FROM clients WHERE id = 'old-writer'",
    )
    .fetch_one(&upgraded)
    .await
    .expect("read the defaulted client");
    assert_eq!(defaulted, "[]");
    let recorded: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 10 AND success")
            .fetch_one(&upgraded)
            .await
            .expect("count migration 0010");
    assert_eq!(recorded, 1, "migration 0010 is recorded once");
}

/// Debug output shows a client's secret hash only as present or absent, never its value.
#[test]
fn client_debug_output_never_shows_a_secret_hash() {
    let hash = hash_secret("debug-secret");
    let client = confidential_client("app-dbg", "debug-secret");
    let check = ClientCheck {
        client_id: "app-dbg",
        grant: "refresh_token",
        secret_hash: Some(hash.as_str()),
    };
    let binding = CodeBinding {
        client_id: "app-dbg",
        grant: "authorization_code",
        secret_hash: Some(hash.as_str()),
        redirect_uri: APP_REDIRECT,
        challenge: None,
    };
    // Each failure names the value that leaked, never the text, which is the secret's own output.
    let outputs = [
        ("hash", format!("{hash:?}")),
        ("client", format!("{client:?}")),
        ("check", format!("{check:?}")),
        ("binding", format!("{binding:?}")),
    ];
    for (label, text) in &outputs {
        assert!(
            !text.contains(hash.as_str()) && !text.contains("debug-secret"),
            "the {label} debug output leaks the secret"
        );
    }
    assert!(
        outputs[1].1.contains("Some([redacted])"),
        "the client's debug output does not show the hash as present"
    );
}

/// The kind of a store outcome, without its contents. A success carries a stored client's hash and
/// an error can carry database text, so a failing assertion names only the kind.
fn outcome_kind<T>(outcome: &Result<T, StoreError>) -> &'static str {
    match outcome {
        Ok(_) => "Ok",
        Err(StoreError::Conflict(_)) => "Conflict",
        Err(StoreError::Db(_)) => "Db",
        Err(StoreError::NotFound) => "NotFound",
        Err(StoreError::InvalidHash) => "InvalidHash",
        Err(StoreError::Migrate(_)) => "Migrate",
        Err(StoreError::InsecureConnection(_)) => "InsecureConnection",
        Err(StoreError::Forbidden) => "Forbidden",
        Err(StoreError::IssuerMismatch { .. }) => "IssuerMismatch",
        Err(StoreError::Lease(_)) => "Lease",
    }
}

/// Changes the registration of `client_id` as `admin`, which must succeed.
async fn update_client(
    store: &DynStore,
    tenant: &TenantId,
    admin: &UserId,
    client_id: &str,
    patch: ClientPatch,
) {
    store
        .update_client_audited(
            tenant,
            client_id,
            patch,
            client_audit(admin, "client.update", client_id),
        )
        .await
        .expect("update the registration");
}

/// Whether the code `raw` is stored and has not been spent.
async fn code_is_unspent(store: &DynStore, tenant: &TenantId, raw: &str) -> bool {
    store
        .peek_auth_code(tenant, &hash_secret(raw))
        .await
        .expect("peek")
        .is_some_and(|row| row.used_at.is_none())
}

/// An authorization code is issued only while the client still admits it. A client that lost the code grant,
/// stopped skipping consent, or lost the code's redirect URI or scope since the request was checked stores
/// nothing and fails with a conflict. An unchanged registration still issues.
async fn code_issue_refuses_a_client_changed_since_the_request(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    new_app_client(&store, &tenant.id).await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    let live = hash_secret("session-carol");
    let original = ClientPatch {
        id_token_signed_response_alg: None,
        post_logout_redirect_uris_json: None,
        grant_types_json: Some(json!(["authorization_code", "refresh_token"]).to_string()),
        redirect_uris_json: Some(json!(["https://app.example/cb"]).to_string()),
        scopes_json: Some(json!(["openid", "offline_access"]).to_string()),
        skip_consent: Some(true),
        name: None,
    };
    let changes = [
        (
            "code-grant",
            ClientPatch {
                id_token_signed_response_alg: None,
                grant_types_json: Some(json!(["refresh_token"]).to_string()),
                ..ClientPatch::default()
            },
        ),
        (
            "code-consent",
            ClientPatch {
                id_token_signed_response_alg: None,
                skip_consent: Some(false),
                ..ClientPatch::default()
            },
        ),
        (
            "code-redirect",
            ClientPatch {
                id_token_signed_response_alg: None,
                redirect_uris_json: Some(json!(["https://app.example/other"]).to_string()),
                ..ClientPatch::default()
            },
        ),
        (
            "code-scope",
            ClientPatch {
                id_token_signed_response_alg: None,
                scopes_json: Some(json!(["offline_access"]).to_string()),
                ..ClientPatch::default()
            },
        ),
    ];
    for (raw, change) in changes {
        update_client(&store, &tenant.id, &admin, "app", change).await;
        let issued = store
            .create_auth_code_for_session(auth_code_row(&tenant.id, &carol.id, raw), &live)
            .await;
        assert!(
            matches!(issued, Err(StoreError::Conflict(_))),
            "{raw} is refused: {issued:?}"
        );
        assert!(
            store
                .peek_auth_code(&tenant.id, &hash_secret(raw))
                .await
                .expect("peek")
                .is_none(),
            "{raw} stores no code"
        );
        update_client(&store, &tenant.id, &admin, "app", original.clone()).await;
    }
    let issued = store
        .create_auth_code_for_session(auth_code_row(&tenant.id, &carol.id, "code-ok"), &live)
        .await
        .expect("issue");
    assert!(issued, "an unchanged registration still issues the code");
}

/// A client deleted since the request was checked issues no code, and the refused code is not stored.
async fn code_issue_refuses_a_deleted_client(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    new_app_client(&store, &tenant.id).await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    let live = hash_secret("session-carol");
    store
        .delete_client_audited(
            &tenant.id,
            "app",
            client_audit(&admin, "client.delete", "app"),
        )
        .await
        .expect("delete the client");
    let deleted = store
        .create_auth_code_for_session(auth_code_row(&tenant.id, &carol.id, "code-gone"), &live)
        .await;
    assert!(
        matches!(deleted, Err(StoreError::Conflict(_))),
        "a deleted client issues no code: {}",
        outcome_kind(&deleted)
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-gone"))
            .await
            .expect("peek")
            .is_none(),
        "the deleted client's code is not stored"
    );
}

/// Redeems `code-d` for `app-d` with no challenge, as `user`'s code, at the registered redirect.
async fn redeem_code_d(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
) -> Result<Option<AuthCodeRow>, StoreError> {
    store
        .redeem_auth_code(
            tenant,
            &hash_secret("code-d"),
            public_binding("app-d"),
            None,
            issued_audit(user),
        )
        .await
}

/// A redemption whose redirect URI or scope the client no longer allows spends nothing. The code stays
/// unspent, and it redeems once the registration allows it again.
async fn redeem_refuses_a_removed_redirect_or_scope_and_keeps_the_code(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_client_audited(
            &tenant.id,
            public_client("app-d", "Policy"),
            client_audit(&admin.id, "client.create", "app-d"),
        )
        .await
        .expect("register");
    store
        .create_auth_code(client_code(&tenant.id, &alice.id, "app-d", "code-d"))
        .await
        .expect("code");
    let other = ClientPatch {
        id_token_signed_response_alg: None,
        redirect_uris_json: Some(json!(["https://app.example/other"]).to_string()),
        ..ClientPatch::default()
    };
    update_client(&store, &tenant.id, &admin.id, "app-d", other).await;
    let no_redirect = redeem_code_d(&store, &tenant.id, &alice.id)
        .await
        .expect("a removed redirect is not a database error");
    assert!(no_redirect.is_none(), "a removed redirect cannot redeem");
    assert!(code_is_unspent(&store, &tenant.id, "code-d").await);

    let redirect_back = ClientPatch {
        id_token_signed_response_alg: None,
        redirect_uris_json: Some(json!([APP_REDIRECT]).to_string()),
        scopes_json: Some(json!(["profile", "offline_access"]).to_string()),
        ..ClientPatch::default()
    };
    update_client(&store, &tenant.id, &admin.id, "app-d", redirect_back).await;
    let no_scope = redeem_code_d(&store, &tenant.id, &alice.id)
        .await
        .expect("a removed scope is not a database error");
    assert!(no_scope.is_none(), "a removed scope cannot redeem");
    assert!(code_is_unspent(&store, &tenant.id, "code-d").await);

    let scope_back = ClientPatch {
        id_token_signed_response_alg: None,
        scopes_json: Some(json!(["openid", "profile", "offline_access"]).to_string()),
        ..ClientPatch::default()
    };
    update_client(&store, &tenant.id, &admin.id, "app-d", scope_back).await;
    let redeemed = redeem_code_d(&store, &tenant.id, &alice.id)
        .await
        .expect("redeem");
    assert!(
        redeemed.is_some(),
        "the restored registration redeems the code"
    );
}

/// Lists `user`'s sessions as seen from the cookie whose ID is `current_raw`.
async fn listed(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    current_raw: &str,
) -> Vec<super::SessionSummary> {
    store
        .list_sessions(tenant, user, Some(&hash_secret(current_raw)))
        .await
        .expect("list sessions")
}

/// The public ID of the session that `current_raw` names, as the list marks it current.
async fn current_session_of(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    current_raw: &str,
) -> Uuid {
    listed(store, tenant, user, current_raw)
        .await
        .into_iter()
        .find(|session| session.current)
        .expect("the cookie's session is listed as current")
        .public_id
}

/// The public ID of the one listed session that is not `current_raw`.
async fn other_public_id(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    current_raw: &str,
) -> Uuid {
    listed(store, tenant, user, current_raw)
        .await
        .into_iter()
        .find(|session| !session.current)
        .expect("a second session is listed")
        .public_id
}

async fn session_public_ids_are_listed_stable_and_not_the_cookie_hash(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("session a");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-b"))
        .await
        .expect("session b");

    let first = listed(&store, &tenant.id, &alice.id, "cookie-a").await;
    let second = listed(&store, &tenant.id, &alice.id, "cookie-a").await;
    assert_eq!(first.len(), 2, "both unexpired sessions are listed");
    assert_eq!(
        first.iter().filter(|session| session.current).count(),
        1,
        "exactly one listed session is the cookie's"
    );
    assert_ne!(
        first[0].public_id, first[1].public_id,
        "public IDs are unique"
    );
    let mut ids: Vec<Uuid> = first.iter().map(|session| session.public_id).collect();
    let mut again: Vec<Uuid> = second.iter().map(|session| session.public_id).collect();
    ids.sort();
    again.sort();
    assert_eq!(ids, again, "public IDs are stable across reads");
    let rendered = format!("{first:?}");
    assert!(
        !rendered.contains(hash_secret("cookie-a").as_str())
            && !rendered.contains(hash_secret("cookie-b").as_str()),
        "a listing never carries a session's stored hash"
    );
}

async fn session_revoke_by_owner_ends_only_that_session(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("session a");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-b"))
        .await
        .expect("session b");
    let target = other_public_id(&store, &tenant.id, &alice.id, "cookie-a").await;

    let outcome = store
        .revoke_session_audited(
            &tenant.id,
            &alice.id,
            target,
            super::SessionActor::SelfSession {
                current: &hash_secret("cookie-a"),
            },
            lifecycle_audit(
                &alice.id,
                "session.revoke",
                json!({ "session": target.to_string() }),
            ),
        )
        .await
        .expect("revoke own session");
    assert!(
        matches!(outcome, super::SessionRevocation::Revoked(_)),
        "{outcome:?}"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("cookie-b"))
            .await
            .expect("get session b")
            .is_none(),
        "the revoked session no longer authenticates"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("cookie-a"))
            .await
            .expect("get session a")
            .is_some(),
        "the acting session stays live"
    );
    let remaining = listed(&store, &tenant.id, &alice.id, "cookie-a").await;
    assert_eq!(
        remaining.len(),
        1,
        "the revoked session is no longer listed"
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "one case states each refusal and its ended-cookie sequence in order"
)]
async fn session_revoke_refuses_other_users_tenants_and_ended_cookies(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("alice a");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-c"))
        .await
        .expect("alice c");
    store
        .create_session(session_row(&tenant.id, &bob.id, "bob-cookie"))
        .await
        .expect("bob");
    let bobs = listed(&store, &tenant.id, &bob.id, "bob-cookie").await[0].public_id;
    let alices_other = other_public_id(&store, &tenant.id, &alice.id, "cookie-a").await;

    let cross_user = store
        .revoke_session_audited(
            &tenant.id,
            &alice.id,
            bobs,
            super::SessionActor::SelfSession {
                current: &hash_secret("cookie-a"),
            },
            lifecycle_audit(&alice.id, "session.revoke", json!({})),
        )
        .await
        .expect("cross-user attempt");
    assert_eq!(
        cross_user,
        super::SessionRevocation::NotFound,
        "another user's session is not found"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("bob-cookie"))
            .await
            .expect("get bob")
            .is_some(),
        "bob's session is untouched"
    );

    let other_tenant = new_tenant(&store, "other").await;
    let mallory = new_user_in(&store, &other_tenant.id, "mallory").await;
    store
        .create_session(session_row(&other_tenant.id, &mallory.id, "mallory-cookie"))
        .await
        .expect("mallory");
    let mallorys =
        listed(&store, &other_tenant.id, &mallory.id, "mallory-cookie").await[0].public_id;
    let cross_tenant = store
        .revoke_session_audited(
            &tenant.id,
            &alice.id,
            mallorys,
            super::SessionActor::SelfSession {
                current: &hash_secret("cookie-a"),
            },
            lifecycle_audit(&alice.id, "session.revoke", json!({})),
        )
        .await
        .expect("cross-tenant attempt");
    assert_eq!(cross_tenant, super::SessionRevocation::NotFound);
    assert!(
        store
            .get_session(&other_tenant.id, &hash_secret("mallory-cookie"))
            .await
            .expect("get mallory")
            .is_some(),
        "the other tenant's session is untouched"
    );

    // The acting cookie ends its own session. A concurrent request that still holds that cookie must
    // not act afterwards.
    let alices_own = listed(&store, &tenant.id, &alice.id, "cookie-a")
        .await
        .into_iter()
        .find(|session| session.current)
        .expect("the acting session is listed")
        .public_id;
    let own = store
        .revoke_session_audited(
            &tenant.id,
            &alice.id,
            alices_own,
            super::SessionActor::SelfSession {
                current: &hash_secret("cookie-a"),
            },
            lifecycle_audit(&alice.id, "session.revoke", json!({})),
        )
        .await
        .expect("end the acting cookie's own session");
    assert!(
        matches!(own, super::SessionRevocation::Revoked(_)),
        "the acting session revokes itself: {own:?}"
    );
    let ended_cookie = store
        .revoke_session_audited(
            &tenant.id,
            &alice.id,
            alices_other,
            super::SessionActor::SelfSession {
                current: &hash_secret("cookie-a"),
            },
            lifecycle_audit(&alice.id, "session.revoke", json!({})),
        )
        .await
        .expect("revoke with an ended cookie");
    assert_eq!(
        ended_cookie,
        super::SessionRevocation::Refused,
        "an ended acting cookie revokes nothing"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("cookie-c"))
            .await
            .expect("get session c")
            .is_some(),
        "the other session survives an ended acting cookie"
    );
}

async fn session_revoke_twice_is_already_ended_and_audited_once(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("session a");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-b"))
        .await
        .expect("session b");
    let target = other_public_id(&store, &tenant.id, &alice.id, "cookie-a").await;
    let actor = super::SessionActor::SelfSession {
        current: &hash_secret("cookie-a"),
    };
    let audit = || {
        lifecycle_audit(
            &alice.id,
            "session.revoke",
            json!({ "session": target.to_string() }),
        )
    };

    let first = store
        .revoke_session_audited(&tenant.id, &alice.id, target, actor, audit())
        .await
        .expect("first revoke");
    assert!(
        matches!(first, super::SessionRevocation::Revoked(_)),
        "{first:?}"
    );
    let second = store
        .revoke_session_audited(&tenant.id, &alice.id, target, actor, audit())
        .await
        .expect("second revoke");
    assert_eq!(second, super::SessionRevocation::AlreadyEnded);

    let events = store.list_audit(&tenant.id).await.expect("list audit");
    let revocations = events
        .iter()
        .filter(|event| event.action == "session.revoke")
        .count();
    assert_eq!(revocations, 1, "a repeated revoke records no second event");
}

async fn session_revoke_spends_linked_auth_code(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("session a");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-b"))
        .await
        .expect("session b");
    let linked = store
        .create_auth_code_for_session(
            auth_code(&tenant.id, &alice.id, "code-b", future()),
            &hash_secret("cookie-b"),
        )
        .await
        .expect("code for session b");
    assert!(linked, "a live session takes a code");
    let target = other_public_id(&store, &tenant.id, &alice.id, "cookie-a").await;

    let outcome = store
        .revoke_session_audited(
            &tenant.id,
            &alice.id,
            target,
            super::SessionActor::SelfSession {
                current: &hash_secret("cookie-a"),
            },
            lifecycle_audit(&alice.id, "session.revoke", json!({})),
        )
        .await
        .expect("revoke");
    let super::SessionRevocation::Revoked(end) = outcome else {
        panic!("session b is revoked: {outcome:?}");
    };
    assert_eq!(end.auth_codes, 1, "the linked unused code is counted");
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-b"))
            .await
            .expect("peek code")
            .is_none(),
        "a code linked to a revoked session can no longer be redeemed"
    );
}

async fn session_revoke_revokes_linked_family_and_keeps_unlinked(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("session a");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-b"))
        .await
        .expect("session b");
    assert!(
        store
            .create_auth_code_for_session(
                auth_code(&tenant.id, &alice.id, "code-b", future()),
                &hash_secret("cookie-b"),
            )
            .await
            .expect("code for session b"),
    );
    let binding = CodeBinding {
        client_id: "hatid-cli",
        grant: "authorization_code",
        secret_hash: None,
        redirect_uri: "http://127.0.0.1/callback",
        challenge: Some("challenge-1"),
    };
    let code = store
        .peek_auth_code(&tenant.id, &hash_secret("code-b"))
        .await
        .expect("peek the linked code")
        .expect("the linked code is live");
    let linked_family = RefreshTokenRow {
        session_public_id: None,
        token_hash: hash_secret("refresh-linked"),
        tenant_id: tenant.id.clone(),
        client_id: "hatid-cli".to_owned(),
        user_id: alice.id.clone(),
        family_id: "family-linked".to_owned(),
        scope: code.scope.clone(),
        auth_time: code.auth_time,
        expires_at: future(),
        revoked_at: None,
    };
    let redeemed = store
        .redeem_auth_code(
            &tenant.id,
            &hash_secret("code-b"),
            binding,
            Some(linked_family),
            lifecycle_audit(&alice.id, "token.issued", json!({})),
        )
        .await
        .expect("redeem the linked code");
    assert!(redeemed.is_some(), "the linked code redeems once");
    store
        .create_refresh_token(RefreshTokenRow {
            family_id: "family-legacy".to_owned(),
            ..refresh_token(&tenant.id, &alice.id, "refresh-legacy")
        })
        .await
        .expect("unlinked legacy family");
    let target = other_public_id(&store, &tenant.id, &alice.id, "cookie-a").await;

    let outcome = store
        .revoke_session_audited(
            &tenant.id,
            &alice.id,
            target,
            super::SessionActor::SelfSession {
                current: &hash_secret("cookie-a"),
            },
            lifecycle_audit(&alice.id, "session.revoke", json!({})),
        )
        .await
        .expect("revoke");
    let super::SessionRevocation::Revoked(end) = outcome else {
        panic!("session b is revoked: {outcome:?}");
    };
    assert_eq!(end.refresh_tokens, 1, "the linked current token is revoked");
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-linked"))
            .await
            .expect("peek linked")
            .is_none(),
        "a refresh token of a revoked session is no longer current"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-legacy"))
            .await
            .expect("peek legacy")
            .is_some(),
        "an unlinked legacy grant is not touched by a single-session revoke"
    );
}

async fn revoke_all_ends_every_grant_including_current_and_bumps_generation(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("session a");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-b"))
        .await
        .expect("session b");
    assert!(
        store
            .create_auth_code_for_session(
                auth_code(&tenant.id, &alice.id, "code-b", future()),
                &hash_secret("cookie-b"),
            )
            .await
            .expect("code for session b"),
    );
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "refresh-legacy"))
        .await
        .expect("unlinked refresh");
    let before = user_row(&store, &tenant.id, &alice.id).await;

    let end = store
        .revoke_user_sessions_audited(
            &tenant.id,
            &alice.id,
            super::SessionActor::SelfSession {
                current: &hash_secret("cookie-a"),
            },
            lifecycle_audit(&alice.id, "session.revoke_all", json!({})),
        )
        .await
        .expect("revoke all")
        .expect("the acting session is live");
    assert_eq!(end.sessions, 2, "the acting session is among those revoked");
    assert_eq!(end.auth_codes, 1);
    assert_eq!(
        end.refresh_tokens, 1,
        "unlinked refresh tokens are revoked too"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("cookie-a"))
            .await
            .expect("get a")
            .is_none(),
        "the acting session is ended as well"
    );
    let after = user_row(&store, &tenant.id, &alice.id).await;
    assert_eq!(
        after.access_generation,
        before.access_generation + 1,
        "revoke-all bumps the generation"
    );
}

async fn admin_session_revoke_refuses_stale_authority(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("alice");
    let target = listed(&store, &tenant.id, &alice.id, "cookie-a").await[0].public_id;
    let stale = AdminAuthority {
        session: None,
        access: None,
        admin: root.id.clone(),
        access_generation: 99,
    };

    let refused = store
        .revoke_session_audited(
            &tenant.id,
            &alice.id,
            target,
            super::SessionActor::Admin(&stale),
            lifecycle_audit(&root.id, "session.revoke", json!({})),
        )
        .await;
    assert!(
        matches!(refused, Err(StoreError::Forbidden)),
        "a stale administrator is refused, got {refused:?}"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("cookie-a"))
            .await
            .expect("get alice")
            .is_some(),
        "a refused administrator revokes nothing"
    );
}

/// A session that lapses three seconds from now. A test links grants while it is live, then waits for it to
/// lapse, so the lapsed session keeps its linked grants.
async fn lapsing_session(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    raw: &str,
) -> OffsetDateTime {
    let expires_at = now() + Duration::seconds(3);
    store
        .create_session(SessionRow {
            expires_at,
            ..session_row(tenant, user, raw)
        })
        .await
        .expect("a session that lapses soon");
    expires_at
}

/// Links a code to the live session `session_raw`, redeems it, and returns the refresh token the redemption
/// starts. The link comes from the code, so no test supplies it by hand.
async fn redeem_linked_code(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    session_raw: &str,
    code_raw: &str,
    refresh_raw: &str,
) -> RefreshTokenRow {
    assert!(
        store
            .create_auth_code_for_session(
                auth_code(tenant, user, code_raw, future()),
                &hash_secret(session_raw),
            )
            .await
            .expect("link the code"),
        "a live session takes the code"
    );
    let code = store
        .peek_auth_code(tenant, &hash_secret(code_raw))
        .await
        .expect("peek the code")
        .expect("the code is live");
    let binding = CodeBinding {
        client_id: "hatid-cli",
        grant: "authorization_code",
        secret_hash: None,
        redirect_uri: REDIRECT,
        challenge: Some("challenge-1"),
    };
    store
        .redeem_auth_code(
            tenant,
            &hash_secret(code_raw),
            binding,
            Some(code_continuation(&code, refresh_raw)),
            issued_audit(user),
        )
        .await
        .expect("redeem")
        .expect("the linked code redeems");
    stored_refresh(store, tenant, refresh_raw).await
}

/// Self-service revoke of `public_id` by the cookie `acting`, with `audit_actor` on the event.
async fn self_revoke(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    public_id: Uuid,
    acting: &str,
    audit_actor: &UserId,
) -> Result<super::SessionRevocation, StoreError> {
    let current = hash_secret(acting);
    store
        .revoke_session_audited(
            tenant,
            user,
            public_id,
            super::SessionActor::SelfSession { current: &current },
            lifecycle_audit(audit_actor, "session.revoke", json!({})),
        )
        .await
}

/// Administrator revoke of `public_id`, authorized by `by`, with `audit_actor` on the event.
async fn admin_revoke(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    public_id: Uuid,
    by: &AdminAuthority,
    audit_actor: &UserId,
) -> Result<super::SessionRevocation, StoreError> {
    store
        .revoke_session_audited(
            tenant,
            user,
            public_id,
            super::SessionActor::Admin(by),
            lifecycle_audit(audit_actor, "session.revoke", json!({})),
        )
        .await
}

/// The owner and the administrator see the same lapsed sessions differently: a session whose linked grant is
/// still live after it lapses is listed inactive and never current. A lapsed session with no grant, a revoked
/// session, another user's session and another tenant's sessions are all omitted.
#[expect(
    clippy::too_many_lines,
    reason = "a case states each step of one sequence in order"
)]
async fn session_list_shows_lapsed_grant_sessions_and_omits_the_rest(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-live"))
        .await
        .expect("live");
    store
        .create_session(session_row(&tenant.id, &bob.id, "bob-live"))
        .await
        .expect("bob");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-ended"))
        .await
        .expect("ended");
    let ended = other_public_id(&store, &tenant.id, &alice.id, "cookie-live").await;
    let revoked = self_revoke(
        &store,
        &tenant.id,
        &alice.id,
        ended,
        "cookie-live",
        &alice.id,
    )
    .await
    .expect("revoke");
    assert!(
        matches!(revoked, super::SessionRevocation::Revoked(_)),
        "{revoked:?}"
    );
    store
        .create_session(SessionRow {
            expires_at: past(),
            ..session_row(&tenant.id, &alice.id, "cookie-bare")
        })
        .await
        .expect("a lapsed session with no grant");
    let code_lapses = lapsing_session(&store, &tenant.id, &alice.id, "cookie-code").await;
    assert!(
        store
            .create_auth_code_for_session(
                auth_code(&tenant.id, &alice.id, "code-lapsing", future()),
                &hash_secret("cookie-code"),
            )
            .await
            .expect("link the code"),
        "a live session takes the code"
    );
    let refresh_lapses = lapsing_session(&store, &tenant.id, &alice.id, "cookie-refresh").await;
    redeem_linked_code(
        &store,
        &tenant.id,
        &alice.id,
        "cookie-refresh",
        "code-redeemed",
        "refresh-lapsing",
    )
    .await;
    wait_past_expiry(code_lapses).await;
    wait_past_expiry(refresh_lapses).await;

    let own = listed(&store, &tenant.id, &alice.id, "cookie-live").await;
    assert_eq!(
        own.len(),
        3,
        "the live session and the two lapsed sessions holding grants are listed"
    );
    assert_eq!(
        own.iter().filter(|session| session.current).count(),
        1,
        "exactly one session is current"
    );
    assert_eq!(
        own.iter().filter(|session| session.active).count(),
        1,
        "only the live session is active"
    );
    assert!(
        own.iter()
            .filter(|session| !session.active)
            .all(|session| !session.current),
        "a lapsed session is never current"
    );

    let admin_view = store
        .list_sessions(&tenant.id, &alice.id, None)
        .await
        .expect("administrator listing");
    assert_eq!(admin_view.len(), 3, "the administrator sees the same three");
    assert!(
        admin_view.iter().all(|session| !session.current),
        "an administrator's listing marks no session current"
    );
    let lapsed_cookie = store
        .list_sessions(&tenant.id, &alice.id, Some(&hash_secret("cookie-code")))
        .await
        .expect("listing from a lapsed cookie");
    assert_eq!(
        lapsed_cookie
            .iter()
            .filter(|session| session.current)
            .count(),
        0,
        "a lapsed cookie's session is not current"
    );
    let bob_view = listed(&store, &tenant.id, &bob.id, "bob-live").await;
    assert_eq!(bob_view.len(), 1, "bob lists only his own session");
    assert!(bob_view[0].current && bob_view[0].active);
    // A real user of another tenant with a live session. Listing them under this tenant must find nothing,
    // and listing them under their own tenant must find exactly their session.
    let other_tenant = new_tenant(&store, "other").await;
    let mallory = new_user_in(&store, &other_tenant.id, "mallory").await;
    store
        .create_session(session_row(&other_tenant.id, &mallory.id, "mallory-cookie"))
        .await
        .expect("mallory");
    let mallory_listed = listed(&store, &other_tenant.id, &mallory.id, "mallory-cookie").await;
    assert_eq!(
        mallory_listed.len(),
        1,
        "a real user lists their own session in their own tenant"
    );
    assert!(mallory_listed[0].current && mallory_listed[0].active);
    assert!(
        store
            .list_sessions(&tenant.id, &mallory.id, None)
            .await
            .expect("wrong tenant listing")
            .is_empty(),
        "a real user of another tenant lists nothing in this tenant"
    );
    assert_eq!(
        listed(&store, &tenant.id, &alice.id, "cookie-live")
            .await
            .len(),
        3,
        "alice's listing has her own three sessions and no other tenant's"
    );

    // Each lapsed session, once ended by an administrator, reports the grant it held: one ends a refresh
    // token and the other ends a code. Which is which follows from the counts, not from the ID order.
    let by = authority(&root.id);
    let mut ends = Vec::new();
    for session in own.iter().filter(|session| !session.active) {
        let outcome = admin_revoke(
            &store,
            &tenant.id,
            &alice.id,
            session.public_id,
            &by,
            &root.id,
        )
        .await
        .expect("an administrator ends a lapsed session");
        let super::SessionRevocation::Revoked(end) = outcome else {
            panic!("a lapsed session that holds a grant is revoked: {outcome:?}");
        };
        ends.push((end.auth_codes, end.refresh_tokens));
    }
    ends.sort_unstable();
    assert_eq!(
        ends,
        [(0, 1), (1, 0)],
        "each lapsed session ends the grant it held"
    );
    assert!(!code_is_unspent(&store, &tenant.id, "code-lapsing").await);
    assert!(!token_is_current(&store, &tenant.id, "refresh-lapsing").await);
    assert_eq!(
        listed(&store, &tenant.id, &alice.id, "cookie-live")
            .await
            .len(),
        1,
        "once ended, the lapsed sessions are no longer listed"
    );
}

/// An expired browser session does not stop its refresh token rotating. The successor inherits the link, so an
/// administrator who then ends the lapsed session ends the successor too.
async fn lapsed_session_refresh_rotates_and_successor_keeps_the_link(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    let lapses = lapsing_session(&store, &tenant.id, &alice.id, "cookie-a").await;
    redeem_linked_code(
        &store,
        &tenant.id,
        &alice.id,
        "cookie-a",
        "code-a",
        "refresh-a1",
    )
    .await;
    wait_past_expiry(lapses).await;

    rotate_to(&store, &tenant.id, &alice.id, "refresh-a1", "refresh-a2").await;
    assert!(
        token_is_current(&store, &tenant.id, "refresh-a2").await,
        "the successor is current"
    );
    assert!(
        !token_is_current(&store, &tenant.id, "refresh-a1").await,
        "the rotated token is no longer current"
    );
    let held = store
        .list_sessions(&tenant.id, &alice.id, None)
        .await
        .expect("list");
    assert_eq!(held.len(), 1, "the lapsed session still holds a live grant");
    assert!(!held[0].active);

    let by = authority(&root.id);
    let outcome = admin_revoke(
        &store,
        &tenant.id,
        &alice.id,
        held[0].public_id,
        &by,
        &root.id,
    )
    .await
    .expect("revoke the lapsed session");
    let super::SessionRevocation::Revoked(end) = outcome else {
        panic!("a lapsed session is ended by its administrator: {outcome:?}");
    };
    assert_eq!(
        (end.auth_codes, end.refresh_tokens),
        (0, 1),
        "the successor inherited the link"
    );
    assert!(
        !token_is_current(&store, &tenant.id, "refresh-a2").await,
        "ending the lapsed session ends the successor"
    );
}

/// Revoking one session ends its own linked successor and its unspent linked code. Another session's linked
/// grants and unlinked legacy grants stay live.
async fn revoke_ends_only_its_own_linked_successor_and_code(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("a");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-b"))
        .await
        .expect("b");
    redeem_linked_code(
        &store,
        &tenant.id,
        &alice.id,
        "cookie-a",
        "code-a-done",
        "refresh-a1",
    )
    .await;
    rotate_to(&store, &tenant.id, &alice.id, "refresh-a1", "refresh-a2").await;
    redeem_linked_code(
        &store,
        &tenant.id,
        &alice.id,
        "cookie-b",
        "code-b-done",
        "refresh-b1",
    )
    .await;
    rotate_to(&store, &tenant.id, &alice.id, "refresh-b1", "refresh-b2").await;
    for (session, code) in [("cookie-a", "code-a-open"), ("cookie-b", "code-b-open")] {
        assert!(
            store
                .create_auth_code_for_session(
                    auth_code(&tenant.id, &alice.id, code, future()),
                    &hash_secret(session),
                )
                .await
                .expect("link the code"),
            "a live session takes the code"
        );
    }
    store
        .create_auth_code(auth_code(&tenant.id, &alice.id, "code-legacy", future()))
        .await
        .expect("legacy code");
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "refresh-legacy"))
        .await
        .expect("legacy refresh token");

    let target = other_public_id(&store, &tenant.id, &alice.id, "cookie-a").await;
    let outcome = self_revoke(&store, &tenant.id, &alice.id, target, "cookie-a", &alice.id)
        .await
        .expect("revoke b");
    let super::SessionRevocation::Revoked(end) = outcome else {
        panic!("session b is revoked: {outcome:?}");
    };
    assert_eq!(
        (end.auth_codes, end.refresh_tokens),
        (1, 1),
        "b's open code and b's successor"
    );
    assert!(!code_is_unspent(&store, &tenant.id, "code-b-open").await);
    assert!(!token_is_current(&store, &tenant.id, "refresh-b2").await);
    assert!(
        code_is_unspent(&store, &tenant.id, "code-a-open").await,
        "a's open code survives"
    );
    assert!(
        token_is_current(&store, &tenant.id, "refresh-a2").await,
        "a's successor survives"
    );
    assert!(
        code_is_unspent(&store, &tenant.id, "code-legacy").await,
        "an unlinked legacy code survives"
    );
    assert!(
        token_is_current(&store, &tenant.id, "refresh-legacy").await,
        "an unlinked legacy refresh token survives"
    );
}

/// Each successful revoke-all bumps the user's access generation and writes its own audit event, even when the
/// second call has nothing left to end.
async fn repeated_revoke_all_bumps_generation_and_audits_each_call(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("session");
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "refresh-legacy"))
        .await
        .expect("refresh token");
    let before = user_row(&store, &tenant.id, &alice.id)
        .await
        .access_generation;
    let by = authority(&root.id);
    let revoke_all = || {
        let audit = lifecycle_audit(&root.id, "session.revoke_all", json!({}));
        let store = store.clone();
        let tenant = tenant.id.clone();
        let alice = alice.id.clone();
        let by = by.clone();
        async move {
            store
                .revoke_user_sessions_audited(
                    &tenant,
                    &alice,
                    super::SessionActor::Admin(&by),
                    audit,
                )
                .await
                .expect("revoke all")
                .expect("an administrator's call is not refused")
        }
    };
    let first = revoke_all().await;
    assert_eq!(
        (first.sessions, first.auth_codes, first.refresh_tokens),
        (1, 0, 1)
    );
    let second = revoke_all().await;
    assert_eq!(
        (second.sessions, second.auth_codes, second.refresh_tokens),
        (0, 0, 0),
        "nothing is left to end"
    );
    assert_eq!(
        user_row(&store, &tenant.id, &alice.id)
            .await
            .access_generation,
        before + 2,
        "each call bumps the generation"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "session.revoke_all").await,
        2,
        "each successful call is audited"
    );
}

/// A refused revoke-all changes nothing. A stale administrator is Forbidden, and a self actor whose cookie
/// belongs to another user gets `None`. Neither bumps the generation nor writes an event.
async fn refused_revoke_all_bumps_nothing_and_writes_no_event(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("alice");
    store
        .create_session(session_row(&tenant.id, &bob.id, "bob-cookie"))
        .await
        .expect("bob");
    let before = user_row(&store, &tenant.id, &alice.id)
        .await
        .access_generation;

    let stale = AdminAuthority {
        session: None,
        access: None,
        admin: root.id.clone(),
        access_generation: 99,
    };
    let stale_outcome = store
        .revoke_user_sessions_audited(
            &tenant.id,
            &alice.id,
            super::SessionActor::Admin(&stale),
            lifecycle_audit(&root.id, "session.revoke_all", json!({})),
        )
        .await;
    assert!(
        matches!(stale_outcome, Err(StoreError::Forbidden)),
        "{stale_outcome:?}"
    );
    let foreign = store
        .revoke_user_sessions_audited(
            &tenant.id,
            &alice.id,
            super::SessionActor::SelfSession {
                current: &hash_secret("bob-cookie"),
            },
            lifecycle_audit(&alice.id, "session.revoke_all", json!({})),
        )
        .await
        .expect("a refused self actor is not an error");
    assert_eq!(foreign, None, "another user's cookie is refused");
    assert_eq!(
        user_row(&store, &tenant.id, &alice.id)
            .await
            .access_generation,
        before,
        "a refusal does not bump the generation"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "session.revoke_all").await,
        0,
        "a refusal writes no event"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("cookie-a"))
            .await
            .expect("get alice")
            .is_some(),
        "alice's session is untouched"
    );
}

/// A self actor is checked before the target is looked up. A cookie that is revoked, lapsed, not yet begun,
/// unknown or another user's is Refused even for a target that does not exist. A live actor whose audit names
/// someone else is Forbidden. A disabled user's cookie is Refused. No refusal writes an event.
#[expect(
    clippy::too_many_lines,
    reason = "a case states each step of one sequence in order"
)]
async fn self_actor_is_refused_before_the_target_is_looked_up(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("a");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-ended"))
        .await
        .expect("ended");
    let ended = other_public_id(&store, &tenant.id, &alice.id, "cookie-a").await;
    let ended_outcome = self_revoke(&store, &tenant.id, &alice.id, ended, "cookie-a", &alice.id)
        .await
        .expect("end one session");
    assert!(
        matches!(ended_outcome, super::SessionRevocation::Revoked(_)),
        "{ended_outcome:?}"
    );
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-c"))
        .await
        .expect("c");
    store
        .create_session(SessionRow {
            expires_at: past(),
            ..session_row(&tenant.id, &alice.id, "cookie-lapsed")
        })
        .await
        .expect("lapsed");
    store
        .create_session(SessionRow {
            created_at: now() + Duration::hours(1),
            ..session_row(&tenant.id, &alice.id, "cookie-future")
        })
        .await
        .expect("not yet begun");
    store
        .create_session(session_row(&tenant.id, &bob.id, "bob-cookie"))
        .await
        .expect("bob");
    let valid = other_public_id(&store, &tenant.id, &alice.id, "cookie-a").await;
    let missing = Uuid::new_v4();

    let contrast = self_revoke(
        &store, &tenant.id, &alice.id, missing, "cookie-a", &alice.id,
    )
    .await
    .expect("a live actor");
    assert_eq!(
        contrast,
        super::SessionRevocation::NotFound,
        "a live actor reaches the lookup, which finds nothing"
    );
    for cookie in [
        "bob-cookie",
        "cookie-ended",
        "cookie-lapsed",
        "cookie-future",
        "cookie-ghost",
    ] {
        let refused = self_revoke(&store, &tenant.id, &alice.id, missing, cookie, &alice.id)
            .await
            .expect("a refused actor is not an error");
        assert_eq!(
            refused,
            super::SessionRevocation::Refused,
            "{cookie} is refused before the target is looked up"
        );
    }
    let mismatch = self_revoke(&store, &tenant.id, &alice.id, valid, "cookie-a", &bob.id).await;
    assert!(
        matches!(mismatch, Err(StoreError::Forbidden)),
        "an audit naming another user is refused: {mismatch:?}"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "session.revoke").await,
        1,
        "only the first revoke wrote an event"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("cookie-c"))
            .await
            .expect("get c")
            .is_some(),
        "no refusal ended a session"
    );

    store
        .set_user_enabled_audited(
            &tenant.id,
            &alice.id,
            false,
            &authority(&root.id),
            lifecycle_audit(&root.id, "user.disable", json!({})),
        )
        .await
        .expect("disable alice");
    let disabled = self_revoke(
        &store, &tenant.id, &alice.id, missing, "cookie-c", &alice.id,
    )
    .await
    .expect("a refused actor is not an error");
    assert_eq!(
        disabled,
        super::SessionRevocation::Refused,
        "a disabled user's cookie is refused"
    );
}

/// An administrator is checked before the target is looked up. A stale generation, a demoted administrator, a
/// disabled administrator and an audit naming someone else are each Forbidden for a target that does not exist.
/// An administrator still reaches a disabled user's sessions: disabling ended them, so the answer is `AlreadyEnded`.
#[expect(
    clippy::too_many_lines,
    reason = "a case states each step of one sequence in order"
)]
async fn admin_actor_is_refused_before_the_target_is_looked_up(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let helper = new_user_in(&store, &tenant.id, "helper").await;
    make_enrolled_admin(&store, &tenant.id, &helper.id, "cred-helper").await;
    let third = new_user_in(&store, &tenant.id, "third").await;
    make_enrolled_admin(&store, &tenant.id, &third.id, "cred-third").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("alice");
    let live = other_public_id(&store, &tenant.id, &alice.id, "cookie-x").await;
    let missing = Uuid::new_v4();

    let stale = AdminAuthority {
        session: None,
        access: None,
        admin: third.id.clone(),
        access_generation: 99,
    };
    let stale_outcome =
        admin_revoke(&store, &tenant.id, &alice.id, missing, &stale, &third.id).await;
    assert!(
        matches!(stale_outcome, Err(StoreError::Forbidden)),
        "a stale administrator: {stale_outcome:?}"
    );

    let admins = admins_group(&store, &tenant.id).await;
    store
        .set_membership_audited(
            &tenant.id,
            &admins,
            &root.id,
            false,
            &authority(&helper.id),
            lifecycle_audit(&helper.id, "group.membership", json!({})),
        )
        .await
        .expect("helper demotes root");
    assert!(
        !store
            .is_member(&tenant.id, ADMINS_GROUP, &root.id)
            .await
            .expect("membership"),
        "root is demoted"
    );
    let root_authority = authority(&root.id);
    let demoted = admin_revoke(
        &store,
        &tenant.id,
        &alice.id,
        missing,
        &root_authority,
        &root.id,
    )
    .await;
    assert!(
        matches!(demoted, Err(StoreError::Forbidden)),
        "a demoted administrator: {demoted:?}"
    );

    let mismatch = admin_revoke(
        &store,
        &tenant.id,
        &alice.id,
        live,
        &authority(&helper.id),
        &third.id,
    )
    .await;
    assert!(
        matches!(mismatch, Err(StoreError::Forbidden)),
        "an audit naming another administrator is refused: {mismatch:?}"
    );

    store
        .set_user_enabled_audited(
            &tenant.id,
            &helper.id,
            false,
            &authority(&third.id),
            lifecycle_audit(&third.id, "user.disable", json!({})),
        )
        .await
        .expect("third disables helper");
    let helper_generation = user_row(&store, &tenant.id, &helper.id)
        .await
        .access_generation;
    let disabled_admin = AdminAuthority {
        session: None,
        access: None,
        admin: helper.id.clone(),
        access_generation: helper_generation,
    };
    let disabled = admin_revoke(
        &store,
        &tenant.id,
        &alice.id,
        missing,
        &disabled_admin,
        &helper.id,
    )
    .await;
    assert!(
        matches!(disabled, Err(StoreError::Forbidden)),
        "a disabled administrator, even at the current generation: {disabled:?}"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "session.revoke").await,
        0,
        "no refusal writes an event"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("cookie-a"))
            .await
            .expect("get alice")
            .is_some(),
        "alice's session survives every refusal"
    );

    store
        .set_user_enabled_audited(
            &tenant.id,
            &alice.id,
            false,
            &authority(&third.id),
            lifecycle_audit(&third.id, "user.disable", json!({})),
        )
        .await
        .expect("disable alice");
    let third_authority = authority(&third.id);
    let ended = admin_revoke(
        &store,
        &tenant.id,
        &alice.id,
        live,
        &third_authority,
        &third.id,
    )
    .await
    .expect("an administrator reaches a disabled user's session");
    assert_eq!(
        ended,
        super::SessionRevocation::AlreadyEnded,
        "disabling ended the session, and the target is still found"
    );
    let before = user_row(&store, &tenant.id, &alice.id)
        .await
        .access_generation;
    let all = store
        .revoke_user_sessions_audited(
            &tenant.id,
            &alice.id,
            super::SessionActor::Admin(&third_authority),
            lifecycle_audit(&third.id, "session.revoke_all", json!({})),
        )
        .await
        .expect("revoke all of a disabled user")
        .expect("an administrator's call is not refused");
    assert_eq!(all.sessions, 0, "disabling already ended every session");
    assert_eq!(
        user_row(&store, &tenant.id, &alice.id)
            .await
            .access_generation,
        before + 1,
        "revoke-all still bumps the disabled user's generation"
    );
}

/// The liveness check for a session behind a bearer token: it is false only when the session was explicitly
/// revoked. Expiry is never read, so a lapsed, never-revoked session is still not revoked. A missing, foreign or
/// revoked session is false.
#[expect(
    clippy::too_many_lines,
    reason = "a case states each step of one sequence in order"
)]
async fn session_not_revoked_ignores_expiry_and_is_false_for_missing_foreign_or_revoked(
    store: DynStore,
) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-live"))
        .await
        .expect("live");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-ended"))
        .await
        .expect("ended");
    store
        .create_session(session_row(&tenant.id, &bob.id, "bob-cookie"))
        .await
        .expect("bob");
    let live = listed(&store, &tenant.id, &alice.id, "cookie-live")
        .await
        .into_iter()
        .find(|session| session.current)
        .expect("the acting session is listed")
        .public_id;
    let ended = other_public_id(&store, &tenant.id, &alice.id, "cookie-live").await;
    let bobs = listed(&store, &tenant.id, &bob.id, "bob-cookie").await[0].public_id;
    self_revoke(
        &store,
        &tenant.id,
        &alice.id,
        ended,
        "cookie-live",
        &alice.id,
    )
    .await
    .expect("end one session");

    let lapses = lapsing_session(&store, &tenant.id, &alice.id, "cookie-lapsing").await;
    assert!(
        store
            .create_auth_code_for_session(
                auth_code(&tenant.id, &alice.id, "code-lapsing", future()),
                &hash_secret("cookie-lapsing"),
            )
            .await
            .expect("link the code"),
        "a live session takes the code"
    );
    let lapsing = other_public_id(&store, &tenant.id, &alice.id, "cookie-live").await;
    wait_past_expiry(lapses).await;

    let check = |user: &UserId, id: Uuid| {
        let store = store.clone();
        let tenant = tenant.id.clone();
        let user = user.clone();
        async move {
            store
                .session_not_revoked(&tenant, &user, id)
                .await
                .expect("check")
        }
    };
    assert!(
        check(&alice.id, lapsing).await,
        "a lapsed, never-revoked session is not revoked"
    );
    assert!(
        check(&alice.id, live).await,
        "a live session is not revoked"
    );
    assert!(
        !check(&alice.id, ended).await,
        "a revoked session is revoked"
    );
    assert!(
        !check(&alice.id, bobs).await,
        "another user's session is not this user's"
    );
    assert!(
        !check(&alice.id, Uuid::new_v4()).await,
        "a missing session is revoked"
    );
    assert!(
        check(&bob.id, bobs).await,
        "bob's own session is not revoked"
    );
    let other_tenant = new_tenant(&store, "other").await;
    let mallory = new_user_in(&store, &other_tenant.id, "mallory").await;
    store
        .create_session(session_row(&other_tenant.id, &mallory.id, "mallory-cookie"))
        .await
        .expect("mallory");
    let mallorys =
        listed(&store, &other_tenant.id, &mallory.id, "mallory-cookie").await[0].public_id;
    assert!(
        store
            .session_not_revoked(&other_tenant.id, &mallory.id, mallorys)
            .await
            .expect("check"),
        "a live session of another tenant is not revoked for its own user"
    );
    assert!(
        !store
            .session_not_revoked(&tenant.id, &mallory.id, mallorys)
            .await
            .expect("check"),
        "another tenant's user is not found in this tenant"
    );
    assert!(
        !store
            .session_not_revoked(&tenant.id, &alice.id, mallorys)
            .await
            .expect("check"),
        "another tenant's session is not alice's in this tenant"
    );

    let by = authority(&root.id);
    let outcome = admin_revoke(&store, &tenant.id, &alice.id, lapsing, &by, &root.id)
        .await
        .expect("end the lapsed session");
    assert!(
        matches!(outcome, super::SessionRevocation::Revoked(_)),
        "{outcome:?}"
    );
    assert!(
        !check(&alice.id, lapsing).await,
        "an explicitly ended lapsed session is revoked"
    );
}

/// Deleting a user removes the grants linked to their sessions before the sessions. The delete succeeds, leaves
/// no session, code or refresh token behind, and keeps its audit event.
async fn delete_user_with_linked_grants_removes_them_and_keeps_the_audit(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("a");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-b"))
        .await
        .expect("b");
    redeem_linked_code(
        &store,
        &tenant.id,
        &alice.id,
        "cookie-a",
        "code-a-done",
        "refresh-a1",
    )
    .await;
    assert!(
        store
            .create_auth_code_for_session(
                auth_code(&tenant.id, &alice.id, "code-b-open", future()),
                &hash_secret("cookie-b"),
            )
            .await
            .expect("link the code"),
    );
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "refresh-legacy"))
        .await
        .expect("legacy refresh token");

    let by = authority(&root.id);
    store
        .delete_user_audited(
            &tenant.id,
            &alice.id,
            &by,
            lifecycle_audit(&root.id, "user.delete", json!({})),
        )
        .await
        .expect("delete alice with linked grants");
    assert!(
        store
            .get_user(&tenant.id, &alice.id)
            .await
            .expect("get")
            .is_none(),
        "alice is gone"
    );
    for session in ["cookie-a", "cookie-b"] {
        assert!(
            store
                .get_session(&tenant.id, &hash_secret(session))
                .await
                .expect("get")
                .is_none(),
            "{session} is gone"
        );
    }
    assert!(!token_is_current(&store, &tenant.id, "refresh-a1").await);
    assert!(!token_is_current(&store, &tenant.id, "refresh-legacy").await);
    assert!(!code_is_unspent(&store, &tenant.id, "code-b-open").await);
    assert_eq!(
        audit_count(&store, &tenant.id, "user.delete").await,
        1,
        "the delete is audited"
    );
}

/// Installs the injected audit failure on SQLite, then runs the shared case.
#[tokio::test]
async fn sqlite_session_revocation_rolls_back_when_audit_fails() {
    let store = super::sqlite::SqliteStore::in_memory()
        .await
        .expect("open in-memory SQLite");
    sqlx::query(SQLITE_AUDIT_FAILURE)
        .execute(store.pool_for_tests())
        .await
        .expect("install the audit failure");
    session_revocation_rolls_back_when_its_audit_fails(Arc::new(store)).await;
}

/// Installs the injected audit failure on PostgreSQL, then runs the shared case.
#[tokio::test]
async fn postgres_session_revocation_rolls_back_when_audit_fails() {
    let app = format!("hatid-session-audit-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let mut conn = PgConnection::connect_with(&options)
        .await
        .expect("connection for the audit failure");
    for statement in [POSTGRES_AUDIT_FAILURE_FUNCTION, POSTGRES_AUDIT_FAILURE] {
        sqlx::query(statement)
            .execute(&mut conn)
            .await
            .expect("install the audit failure");
    }
    session_revocation_rolls_back_when_its_audit_fails(store).await;
}

/// A session revocation, single or all, whose audit event cannot be stored changes nothing: the session, the
/// linked code and refresh token, the generation and the audit log are as they were. The same revocations then
/// succeed. Each backend installs the failure before calling this.
#[expect(
    clippy::too_many_lines,
    reason = "a case states each step of one sequence in order"
)]
async fn session_revocation_rolls_back_when_its_audit_fails(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("a");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-b"))
        .await
        .expect("b");
    redeem_linked_code(
        &store,
        &tenant.id,
        &alice.id,
        "cookie-b",
        "code-b-done",
        "refresh-b1",
    )
    .await;
    assert!(
        store
            .create_auth_code_for_session(
                auth_code(&tenant.id, &alice.id, "code-b-open", future()),
                &hash_secret("cookie-b"),
            )
            .await
            .expect("link the code"),
    );
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "refresh-legacy"))
        .await
        .expect("legacy refresh token");
    let target = other_public_id(&store, &tenant.id, &alice.id, "cookie-a").await;
    let generation = user_row(&store, &tenant.id, &alice.id)
        .await
        .access_generation;
    let audits = store.list_audit(&tenant.id).await.expect("audit").len();
    let acting = hash_secret("cookie-a");
    let injected = || lifecycle_audit(&alice.id, INJECTED_FAILURE, json!({}));

    let single = store
        .revoke_session_audited(
            &tenant.id,
            &alice.id,
            target,
            super::SessionActor::SelfSession { current: &acting },
            injected(),
        )
        .await;
    assert!(
        matches!(single, Err(StoreError::Db(_)))
            && format!("{single:?}").contains("injected audit failure"),
        "the injected trigger, not another error, refuses a single revoke: {single:?}"
    );
    let all = store
        .revoke_user_sessions_audited(
            &tenant.id,
            &alice.id,
            super::SessionActor::SelfSession { current: &acting },
            injected(),
        )
        .await;
    assert!(
        matches!(all, Err(StoreError::Db(_)))
            && format!("{all:?}").contains("injected audit failure"),
        "the injected trigger, not another error, refuses revoke-all: {all:?}"
    );

    assert!(
        store
            .get_session(&tenant.id, &acting)
            .await
            .expect("get a")
            .is_some(),
        "the acting session is still live"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("cookie-b"))
            .await
            .expect("get b")
            .is_some(),
        "the target session is still live"
    );
    assert!(code_is_unspent(&store, &tenant.id, "code-b-open").await);
    assert!(token_is_current(&store, &tenant.id, "refresh-b1").await);
    assert!(token_is_current(&store, &tenant.id, "refresh-legacy").await);
    assert_eq!(
        user_row(&store, &tenant.id, &alice.id)
            .await
            .access_generation,
        generation,
        "the generation is not bumped by a rolled-back revoke-all"
    );
    assert_eq!(
        store.list_audit(&tenant.id).await.expect("audit").len(),
        audits,
        "no event was stored"
    );

    let revoked = self_revoke(&store, &tenant.id, &alice.id, target, "cookie-a", &alice.id)
        .await
        .expect("retry the single revoke");
    let super::SessionRevocation::Revoked(end) = revoked else {
        panic!("the retry ends session b: {revoked:?}");
    };
    assert_eq!((end.auth_codes, end.refresh_tokens), (1, 1));
    assert!(!code_is_unspent(&store, &tenant.id, "code-b-open").await);
    assert!(!token_is_current(&store, &tenant.id, "refresh-b1").await);
    let retried = store
        .revoke_user_sessions_audited(
            &tenant.id,
            &alice.id,
            super::SessionActor::SelfSession { current: &acting },
            lifecycle_audit(&alice.id, "session.revoke_all", json!({})),
        )
        .await
        .expect("retry revoke-all")
        .expect("the acting session is live");
    assert_eq!(
        (retried.sessions, retried.auth_codes, retried.refresh_tokens),
        (1, 0, 1),
        "the retry ends the acting session and the legacy refresh token"
    );
    assert_eq!(
        user_row(&store, &tenant.id, &alice.id)
            .await
            .access_generation,
        generation + 1,
        "the retried revoke-all bumps the generation once"
    );
}

/// Revoke-all ends every grant of one user together: a live linked code, a rotated chain's live successor,
/// an unlinked code and an unlinked refresh token, across both of the user's sessions. Another user's
/// sessions, grants and generation are untouched.
#[expect(
    clippy::too_many_lines,
    reason = "a case states each step of one sequence in order"
)]
async fn revoke_all_ends_mixed_linked_and_unlinked_grants_and_spares_other_users(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-a"))
        .await
        .expect("a");
    store
        .create_session(session_row(&tenant.id, &alice.id, "cookie-b"))
        .await
        .expect("b");
    store
        .create_session(session_row(&tenant.id, &bob.id, "bob-cookie"))
        .await
        .expect("bob");
    redeem_linked_code(
        &store,
        &tenant.id,
        &alice.id,
        "cookie-b",
        "code-b-done",
        "refresh-b1",
    )
    .await;
    rotate_to(&store, &tenant.id, &alice.id, "refresh-b1", "refresh-b2").await;
    redeem_linked_code(
        &store,
        &tenant.id,
        &bob.id,
        "bob-cookie",
        "code-bob-done",
        "refresh-bob1",
    )
    .await;
    rotate_to(&store, &tenant.id, &bob.id, "refresh-bob1", "refresh-bob2").await;
    for (user, session, code) in [
        (&alice.id, "cookie-a", "code-a-open"),
        (&alice.id, "cookie-b", "code-b-open"),
        (&bob.id, "bob-cookie", "code-bob-open"),
    ] {
        assert!(
            store
                .create_auth_code_for_session(
                    auth_code(&tenant.id, user, code, future()),
                    &hash_secret(session),
                )
                .await
                .expect("link the code"),
            "a live session takes the code"
        );
    }
    store
        .create_auth_code(auth_code(&tenant.id, &alice.id, "code-legacy", future()))
        .await
        .expect("alice's unlinked code");
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "refresh-legacy"))
        .await
        .expect("alice's unlinked refresh token");
    store
        .create_refresh_token(refresh_token(&tenant.id, &bob.id, "refresh-bob-legacy"))
        .await
        .expect("bob's unlinked refresh token");
    let alice_before = user_row(&store, &tenant.id, &alice.id)
        .await
        .access_generation;
    let bob_before = user_row(&store, &tenant.id, &bob.id)
        .await
        .access_generation;

    let acting = hash_secret("cookie-a");
    let end = store
        .revoke_user_sessions_audited(
            &tenant.id,
            &alice.id,
            super::SessionActor::SelfSession { current: &acting },
            lifecycle_audit(&alice.id, "session.revoke_all", json!({})),
        )
        .await
        .expect("revoke all")
        .expect("the acting session is live");
    assert_eq!(
        (end.sessions, end.auth_codes, end.refresh_tokens),
        (2, 3, 2),
        "two sessions, three unspent codes (linked and unlinked), two current refresh tokens"
    );
    for session in ["cookie-a", "cookie-b"] {
        assert!(
            store
                .get_session(&tenant.id, &hash_secret(session))
                .await
                .expect("get")
                .is_none(),
            "{session} is ended"
        );
    }
    for code in ["code-a-open", "code-b-open", "code-legacy"] {
        assert!(
            !code_is_unspent(&store, &tenant.id, code).await,
            "{code} is spent"
        );
    }
    for token in ["refresh-b2", "refresh-legacy"] {
        assert!(
            !token_is_current(&store, &tenant.id, token).await,
            "{token} is revoked"
        );
    }
    assert_eq!(
        user_row(&store, &tenant.id, &alice.id)
            .await
            .access_generation,
        alice_before + 1,
        "alice's generation is bumped once"
    );

    assert!(
        store
            .get_session(&tenant.id, &hash_secret("bob-cookie"))
            .await
            .expect("get bob")
            .is_some(),
        "bob's session is untouched"
    );
    assert!(
        code_is_unspent(&store, &tenant.id, "code-bob-open").await,
        "bob's linked code is unspent"
    );
    assert!(
        token_is_current(&store, &tenant.id, "refresh-bob2").await,
        "bob's successor is current"
    );
    assert!(
        token_is_current(&store, &tenant.id, "refresh-bob-legacy").await,
        "bob's unlinked refresh token is current"
    );
    assert_eq!(
        user_row(&store, &tenant.id, &bob.id)
            .await
            .access_generation,
        bob_before,
        "bob's generation is unchanged"
    );
}

// ---- Access token and refresh family revocation (issue #16, RFC 7009) ----

/// A revocation request for `client_id`, a public client, with no secret.
fn public_cred(client_id: &str) -> super::ClientCredentialCheck<'_> {
    super::ClientCredentialCheck {
        client_id,
        secret_hash: None,
    }
}

/// An access token's own expiry in these cases: far away, so the tombstone bound is what ends it.
fn long_lived() -> OffsetDateTime {
    now() + Duration::hours(1)
}

/// The public grant reference of the family that `refresh_token(raw)` starts.
fn family_ref_of(raw: &str) -> String {
    super::grant_ref(&format!("family-{raw}"))
}

/// Whether a live tombstone revokes `jti` of `user` at `client_id`, with no grant reference.
async fn access_revoked(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    client_id: &str,
    jti: &str,
) -> bool {
    store
        .access_token_revoked(tenant, user, client_id, jti, None, now())
        .await
        .expect("access state")
}

/// Whether a live tombstone revokes an access token of `user` whose grant reference is `grant`.
async fn grant_revoked(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    client_id: &str,
    grant: &str,
) -> bool {
    store
        .access_token_revoked(tenant, user, client_id, "unrelated-jti", Some(grant), now())
        .await
        .expect("access state")
}

/// Revoking an access token records one JTI tombstone, is idempotent, and leaves the refresh family live.
async fn access_revocation_is_precise_and_audited_once(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "unrelated"))
        .await
        .expect("an unrelated refresh family");

    let first = store
        .revoke_access_token(
            &tenant.id,
            &alice.id,
            public_cred("hatid-cli"),
            "jti-one",
            long_lived(),
        )
        .await
        .expect("revoke an access token");
    assert_eq!(
        first,
        Revocation::Revoked,
        "the first revocation is recorded"
    );
    assert!(
        access_revoked(&store, &tenant.id, &alice.id, "hatid-cli", "jti-one").await,
        "the revoked JTI is dead"
    );
    assert!(
        !access_revoked(&store, &tenant.id, &alice.id, "hatid-cli", "jti-two").await,
        "another JTI of the same user is untouched"
    );
    let again = store
        .revoke_access_token(
            &tenant.id,
            &alice.id,
            public_cred("hatid-cli"),
            "jti-one",
            long_lived(),
        )
        .await
        .expect("revoke again");
    assert_eq!(
        again,
        Revocation::Unchanged,
        "a second revocation changes nothing"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "token.access_revoked").await,
        1,
        "one audit event for the one change"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("unrelated"))
            .await
            .expect("peek")
            .is_some(),
        "an access revocation leaves the refresh family live"
    );
}

/// A JTI tombstone matches only its own user, client and tenant.
async fn access_revocation_is_scoped_to_its_owner_client_and_tenant(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let other_tenant = new_tenant(&store, "other").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    new_client(&store, &tenant.id, "second-cli").await;
    store
        .revoke_access_token(
            &tenant.id,
            &alice.id,
            public_cred("hatid-cli"),
            "jti-a",
            long_lived(),
        )
        .await
        .expect("revoke alice's token");

    assert!(
        !access_revoked(&store, &tenant.id, &bob.id, "hatid-cli", "jti-a").await,
        "another user's token with the same JTI is not revoked"
    );
    assert!(
        !access_revoked(&store, &tenant.id, &alice.id, "second-cli", "jti-a").await,
        "another client's token is not revoked"
    );
    assert!(
        !store
            .access_token_revoked(
                &other_tenant.id,
                &alice.id,
                "hatid-cli",
                "jti-a",
                None,
                now()
            )
            .await
            .expect("state"),
        "another tenant is not revoked"
    );
}

/// The access revocation authenticates the current credential, but the grant may have been removed.
async fn access_revocation_needs_the_current_credential_but_not_the_grant(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_client_audited(
            &tenant.id,
            confidential_client("app-s", "old-s"),
            client_audit(&admin.id, "client.create", "app-s"),
        )
        .await
        .expect("register");
    let old = hash_secret("old-s");
    let new = hash_secret("new-s");
    store
        .rotate_client_secret_audited(
            &tenant.id,
            "app-s",
            &new,
            client_audit(&admin.id, "client.secret.rotate", "app-s"),
        )
        .await
        .expect("rotate the secret");

    let stale = store
        .revoke_access_token(
            &tenant.id,
            &alice.id,
            super::ClientCredentialCheck {
                client_id: "app-s",
                secret_hash: Some(old.as_str()),
            },
            "jti-s",
            long_lived(),
        )
        .await
        .expect("a stale credential is answered");
    assert_eq!(
        stale,
        Revocation::ClientRefused,
        "a stale secret is refused"
    );
    assert!(
        !access_revoked(&store, &tenant.id, &alice.id, "app-s", "jti-s").await,
        "a refused revocation records nothing"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "token.access_revoked").await,
        0,
        "a refused revocation writes no audit event"
    );

    // The client no longer allows the grant, but its current secret still revokes.
    store
        .upsert_client(
            &tenant.id,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                grant_types_json: "[\"authorization_code\"]".to_owned(),
                secret_hash: Some(new.as_str().to_owned()),
                ..confidential_client("app-s", "new-s")
            },
        )
        .await
        .expect("remove the refresh grant");
    let granted_away = store
        .revoke_access_token(
            &tenant.id,
            &alice.id,
            super::ClientCredentialCheck {
                client_id: "app-s",
                secret_hash: Some(new.as_str()),
            },
            "jti-s",
            long_lived(),
        )
        .await
        .expect("revoke with the current secret");
    assert_eq!(
        granted_away,
        Revocation::Revoked,
        "a removed grant does not stop a revocation by the current credential"
    );
}

/// Revoking a rotated, unexpired token ends its whole family and the family's access tokens.
async fn family_revocation_ends_current_and_rotated_tokens_and_their_access(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "chain-1"))
        .await
        .expect("create refresh token");
    rotate_to(&store, &tenant.id, &alice.id, "chain-1", "chain-2").await;
    let current = rotate_to(&store, &tenant.id, &alice.id, "chain-2", "chain-3").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "unrelated"))
        .await
        .expect("an unrelated family");

    let outcome = store
        .revoke_refresh_family(
            &tenant.id,
            public_cred("hatid-cli"),
            &hash_secret("chain-1"),
        )
        .await
        .expect("revoke by a rotated token");
    assert_eq!(
        outcome,
        Revocation::Revoked,
        "a rotated, unexpired token names its family"
    );
    for raw in ["chain-1", "chain-2", "chain-3"] {
        assert!(
            store
                .peek_refresh_token(&tenant.id, &hash_secret(raw))
                .await
                .expect("peek")
                .is_none(),
            "{raw} is not current after its family was revoked"
        );
    }
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("unrelated"))
            .await
            .expect("peek")
            .is_some(),
        "an unrelated family stays live"
    );
    assert_eq!(
        super::grant_ref(&current.family_id),
        family_ref_of("chain-1"),
        "the successor has the same public grant reference across rotation"
    );
    assert!(
        grant_revoked(
            &store,
            &tenant.id,
            &alice.id,
            "hatid-cli",
            &family_ref_of("chain-1")
        )
        .await,
        "the family's access tokens are dead"
    );
    assert!(
        !grant_revoked(
            &store,
            &tenant.id,
            &alice.id,
            "hatid-cli",
            &family_ref_of("unrelated")
        )
        .await,
        "the unrelated family's access tokens are untouched"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "token.family_revoked").await,
        1,
        "the family revocation is audited once"
    );
}

/// A repeated, unknown, foreign-client or expired token changes nothing and writes no audit event.
async fn family_revocation_is_idempotent_and_a_no_op_for_unknown_foreign_and_expired(
    store: DynStore,
) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    new_client(&store, &tenant.id, "second-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "chain-1"))
        .await
        .expect("create refresh token");
    rotate_to(&store, &tenant.id, &alice.id, "chain-1", "chain-2").await;
    store
        .create_refresh_token(client_refresh(
            &tenant.id,
            &alice.id,
            "second-cli",
            "second-1",
            "openid offline_access",
        ))
        .await
        .expect("another client's token");
    let mut expired = refresh_token(&tenant.id, &alice.id, "expired-1");
    expired.expires_at = past();
    store
        .create_refresh_token(expired)
        .await
        .expect("an expired token");

    assert_eq!(
        revoke_family(&store, &tenant.id, "hatid-cli", "chain-1").await,
        Revocation::Revoked
    );
    assert_eq!(
        revoke_family(&store, &tenant.id, "hatid-cli", "chain-1").await,
        Revocation::Unchanged,
        "an already ended family is unchanged"
    );
    assert_eq!(
        revoke_family(&store, &tenant.id, "hatid-cli", "never-issued").await,
        Revocation::Unchanged,
        "an unknown token is unchanged"
    );
    assert_eq!(
        revoke_family(&store, &tenant.id, "hatid-cli", "second-1").await,
        Revocation::Unchanged,
        "another client's token is unchanged"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("second-1"))
            .await
            .expect("peek")
            .is_some(),
        "another client's family stays live"
    );
    assert_eq!(
        revoke_family(&store, &tenant.id, "hatid-cli", "expired-1").await,
        Revocation::Unchanged,
        "an expired token is unchanged"
    );
    assert!(
        !grant_revoked(
            &store,
            &tenant.id,
            &alice.id,
            "hatid-cli",
            &family_ref_of("expired-1")
        )
        .await,
        "an expired token records no grant tombstone"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "token.family_revoked").await,
        1,
        "only the change is audited"
    );
}

/// Revoke a family by `raw` for `client_id`, with no secret.
async fn revoke_family(
    store: &DynStore,
    tenant: &TenantId,
    client_id: &str,
    raw: &str,
) -> Revocation {
    store
        .revoke_refresh_family(tenant, public_cred(client_id), &hash_secret(raw))
        .await
        .expect("revoke family")
}

/// A stale client secret refuses a family revocation; the family stays live until the current secret asks.
async fn family_revocation_refuses_a_stale_credential_and_keeps_the_family(store: DynStore) {
    let (tenant, _admin) = chain_with_rotated_secret(&store).await;
    let old = hash_secret("old-r");
    let new = hash_secret("new-r");

    let stale = store
        .revoke_refresh_family(
            &tenant,
            super::ClientCredentialCheck {
                client_id: "app-r",
                secret_hash: Some(old.as_str()),
            },
            &hash_secret("chain-r2"),
        )
        .await
        .expect("a stale credential is answered");
    assert_eq!(
        stale,
        Revocation::ClientRefused,
        "a stale secret is refused"
    );
    assert!(
        store
            .peek_refresh_token(&tenant, &hash_secret("chain-r2"))
            .await
            .expect("peek")
            .is_some(),
        "the family stays live after a refused revocation"
    );
    let current = store
        .revoke_refresh_family(
            &tenant,
            super::ClientCredentialCheck {
                client_id: "app-r",
                secret_hash: Some(new.as_str()),
            },
            &hash_secret("chain-r2"),
        )
        .await
        .expect("the current secret revokes");
    assert_eq!(
        current,
        Revocation::Revoked,
        "the current secret revokes the family"
    );
}

/// A replay ends the family's access tokens, audited only as reuse, and a second replay adds nothing.
async fn replay_ends_the_family_access_without_a_second_audit(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "chain-1"))
        .await
        .expect("create refresh token");
    rotate_to(&store, &tenant.id, &alice.id, "chain-1", "chain-2").await;
    rotate_to(&store, &tenant.id, &alice.id, "chain-2", "chain-3").await;

    let replayed = store
        .replay_refresh_token(
            &tenant.id,
            &hash_secret("chain-1"),
            refresh_check("hatid-cli"),
        )
        .await
        .expect("replay the first token");
    assert!(replayed, "the replay revokes the family");
    assert!(
        grant_revoked(
            &store,
            &tenant.id,
            &alice.id,
            "hatid-cli",
            &family_ref_of("chain-1")
        )
        .await,
        "the replayed family's access tokens are dead"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "token.family_revoked").await,
        0,
        "the replay adds no family-revocation audit event"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "token.reuse_detected").await,
        1,
        "the replay is audited once, as reuse"
    );

    let again = store
        .replay_refresh_token(
            &tenant.id,
            &hash_secret("chain-1"),
            refresh_check("hatid-cli"),
        )
        .await
        .expect("replay again");
    assert!(!again, "a second replay finds no current token");
    assert_eq!(
        audit_count(&store, &tenant.id, "token.reuse_detected").await,
        1,
        "a second replay writes no event"
    );
}

/// An administrator whose access token was precisely revoked is refused under the actor lock.
async fn admin_authority_is_refused_once_its_access_token_is_revoked(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let dave = new_user_in(&store, &tenant.id, "dave").await;
    let eve = new_user_in(&store, &tenant.id, "eve").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    let authority = AdminAuthority {
        admin: root.id.clone(),
        access_generation: 0,
        session: None,
        access: Some(super::AccessIdentity {
            client_id: "hatid-cli".to_owned(),
            jti: "jti-admin".to_owned(),
            grant_ref: None,
            expires_at: long_lived(),
        }),
    };
    set_enabled_as(
        store.clone(),
        tenant.id.clone(),
        dave.id.clone(),
        false,
        authority.clone(),
    )
    .await
    .expect("control: a live access authority acts");

    store
        .revoke_access_token(
            &tenant.id,
            &root.id,
            public_cred("hatid-cli"),
            "jti-admin",
            long_lived(),
        )
        .await
        .expect("revoke the administrator's token");
    let refused = set_enabled_as(
        store.clone(),
        tenant.id.clone(),
        eve.id.clone(),
        false,
        authority,
    )
    .await;
    assert_eq!(
        outcome_kind(&refused),
        "Forbidden",
        "a revoked access token refuses the mutation: {refused:?}"
    );
    assert!(
        user_is_enabled(&store, &tenant.id, &eve.id).await,
        "eve stays enabled"
    );
}

/// An administrator whose refresh family was revoked is refused under the actor lock.
async fn admin_authority_is_refused_once_its_grant_is_revoked(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let frank = new_user_in(&store, &tenant.id, "frank").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &root.id, "root-chain"))
        .await
        .expect("the administrator's refresh token");
    let authority = AdminAuthority {
        admin: root.id.clone(),
        access_generation: 0,
        session: None,
        access: Some(super::AccessIdentity {
            client_id: "hatid-cli".to_owned(),
            jti: "jti-grant".to_owned(),
            grant_ref: Some(family_ref_of("root-chain")),
            expires_at: long_lived(),
        }),
    };
    let ended = revoke_family(&store, &tenant.id, "hatid-cli", "root-chain").await;
    assert_eq!(ended, Revocation::Revoked, "the family is revoked");

    let refused = set_enabled_as(
        store.clone(),
        tenant.id.clone(),
        frank.id.clone(),
        false,
        authority,
    )
    .await;
    assert_eq!(
        outcome_kind(&refused),
        "Forbidden",
        "a revoked grant refuses the mutation: {refused:?}"
    );
    assert!(
        user_is_enabled(&store, &tenant.id, &frank.id).await,
        "frank stays enabled"
    );
}

/// Expired tombstones are deleted in bounded batches, and no earlier than the access lifetime ends.
async fn revocation_tombstones_expire_within_the_access_lifetime_and_cleanup_is_bounded(
    store: DynStore,
) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "fam-x"))
        .await
        .expect("refresh token");
    for jti in ["jti-1", "jti-2"] {
        store
            .revoke_access_token(
                &tenant.id,
                &alice.id,
                public_cred("hatid-cli"),
                jti,
                long_lived(),
            )
            .await
            .expect("revoke");
    }
    assert_eq!(
        revoke_family(&store, &tenant.id, "hatid-cli", "fam-x").await,
        Revocation::Revoked
    );

    let early = now() + Duration::minutes(9);
    assert_eq!(
        store
            .purge_revocation_tombstones(early, 100)
            .await
            .expect("purge early"),
        0,
        "no tombstone is deleted before the access lifetime ends"
    );
    let late = now() + Duration::minutes(11);
    assert_eq!(
        store
            .purge_revocation_tombstones(late, 1)
            .await
            .expect("purge once"),
        2,
        "one call deletes at most one row per table: one JTI row and one grant row"
    );
    assert_eq!(
        store
            .purge_revocation_tombstones(late, 1)
            .await
            .expect("purge again"),
        1,
        "the second JTI row waits for the next batch"
    );
    assert_eq!(
        store
            .purge_revocation_tombstones(late, 1)
            .await
            .expect("purge the rest"),
        0,
        "nothing is left to delete"
    );
}

/// Deleting a user or a client removes that owner's tombstones and leaves every other owner's in place.
async fn deleting_a_user_or_client_removes_only_its_tombstones(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    new_client(&store, &tenant.id, "second-cli").await;
    store
        .revoke_access_token(
            &tenant.id,
            &alice.id,
            public_cred("hatid-cli"),
            "jti-a",
            long_lived(),
        )
        .await
        .expect("alice's tombstone");
    store
        .revoke_access_token(
            &tenant.id,
            &bob.id,
            public_cred("hatid-cli"),
            "jti-b",
            long_lived(),
        )
        .await
        .expect("bob's tombstone");
    store
        .revoke_access_token(
            &tenant.id,
            &bob.id,
            public_cred("second-cli"),
            "jti-c",
            long_lived(),
        )
        .await
        .expect("bob's second-client tombstone");

    let authority = AdminAuthority {
        admin: root.id.clone(),
        access_generation: 0,
        session: None,
        access: None,
    };
    store
        .delete_user_audited(
            &tenant.id,
            &alice.id,
            &authority,
            AuditEvent {
                actor: Some(root.id.clone()),
                action: "user.delete".to_owned(),
                detail: json!({ "user_id": alice.id.0.to_string() }),
            },
        )
        .await
        .expect("delete alice");
    store
        .delete_client_audited(
            &tenant.id,
            "second-cli",
            AuditEvent {
                actor: Some(root.id.clone()),
                action: "client.delete".to_owned(),
                detail: json!({ "client_id": "second-cli" }),
            },
        )
        .await
        .expect("delete second-cli");

    assert!(
        access_revoked(&store, &tenant.id, &bob.id, "hatid-cli", "jti-b").await,
        "bob's tombstone survives both deletions"
    );
    assert!(
        access_revoked(&store, &tenant.id, &bob.id, "second-cli", "jti-c").await,
        "deleting a client neither revives nor discards its live revocation"
    );
    assert_eq!(
        store
            .purge_revocation_tombstones(now() + Duration::minutes(11), 100)
            .await
            .expect("purge"),
        2,
        "alice's tombstone cascaded with her; bob's two remain until they expire"
    );
}

/// An administrator whose own access token has expired by the time the mutation holds the lock is refused,
/// even though nothing revoked the token. A token still inside its expiry is accepted.
async fn admin_authority_is_refused_once_its_access_token_expires(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let gina = new_user_in(&store, &tenant.id, "gina").await;
    let hugo = new_user_in(&store, &tenant.id, "hugo").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    let identity = |expires_at| super::AccessIdentity {
        client_id: "hatid-cli".to_owned(),
        jti: "jti-expiring".to_owned(),
        grant_ref: None,
        expires_at,
    };
    let authority = |expires_at| AdminAuthority {
        admin: root.id.clone(),
        access_generation: 0,
        session: None,
        access: Some(identity(expires_at)),
    };

    let expired = set_enabled_as(
        store.clone(),
        tenant.id.clone(),
        gina.id.clone(),
        false,
        authority(now() - Duration::seconds(1)),
    )
    .await;
    assert_eq!(
        outcome_kind(&expired),
        "Forbidden",
        "an access token past its expiry refuses the mutation: {expired:?}"
    );
    assert!(
        user_is_enabled(&store, &tenant.id, &gina.id).await,
        "gina stays enabled"
    );
    set_enabled_as(
        store.clone(),
        tenant.id.clone(),
        hugo.id.clone(),
        false,
        authority(long_lived()),
    )
    .await
    .expect("control: a token inside its expiry acts");
}

/// A family revoked through one tenant never ends a token of another tenant with the same hash.
async fn family_revocation_never_reaches_another_tenant(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let other = new_tenant(&store, "other").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    new_client(&store, &other.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "t1"))
        .await
        .expect("refresh token");

    assert_eq!(
        revoke_family(&store, &other.id, "hatid-cli", "t1").await,
        Revocation::Unchanged,
        "another tenant's revocation finds no token"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("t1"))
            .await
            .expect("peek")
            .is_some(),
        "the token stays live in its own tenant"
    );
    assert_eq!(
        revoke_family(&store, &tenant.id, "hatid-cli", "t1").await,
        Revocation::Revoked,
        "the owning tenant revokes it"
    );
}

/// The public grant reference is a stable domain-separated digest that carries neither the legacy family
/// prefix nor the token hash it embeds.
#[test]
fn grant_ref_hides_the_legacy_family_and_is_stable() {
    let token_hash = hash_secret("some-token").as_str().to_owned();
    let family = format!("legacy:{token_hash}");
    let reference = super::grant_ref(&family);
    assert_eq!(
        reference.len(),
        64,
        "a grant reference is 64 hex characters"
    );
    assert!(
        !reference.contains(&token_hash),
        "the reference does not carry the legacy token hash"
    );
    assert!(
        !reference.contains("legacy"),
        "the reference does not carry the legacy prefix"
    );
    assert_eq!(
        reference,
        super::grant_ref(&family),
        "the reference is stable"
    );
    assert_ne!(
        reference,
        hash_secret(&family).as_str(),
        "the reference is domain separated from a plain digest of the family"
    );
    assert_ne!(
        reference,
        super::grant_ref("legacy:other"),
        "distinct families get distinct references"
    );
}

/// The JTI and the grant reference never appear in the debug output of an access identity.
#[test]
fn access_identity_debug_redacts_the_jti_and_the_grant() {
    let identity = super::AccessIdentity {
        client_id: "hatid-cli".to_owned(),
        jti: "jti-secret-1".to_owned(),
        grant_ref: Some("ab".repeat(32)),
        expires_at: long_lived(),
    };
    let shown = format!("{identity:?}");
    assert!(shown.contains("hatid-cli"), "the client stays visible");
    assert!(!shown.contains("jti-secret-1"), "the JTI is redacted");
    assert!(
        !shown.contains(&"ab".repeat(32)),
        "the grant reference is redacted"
    );
}

/// A stored authorization code's debug output shows its safe fields and never the session ID, nonce or PKCE
/// challenge, which are shown only as present or absent.
#[test]
fn auth_code_row_debug_redacts_session_nonce_and_challenge() {
    let session = Uuid::from_u128(0x5e55_1011_0000_0000_0000_0000_0000_0042);
    let code = AuthCodeRow {
        code_hash: hash_secret("code-secret-debug"),
        tenant_id: TenantId(Uuid::from_u128(1)),
        client_id: "hatid-cli".to_owned(),
        user_id: UserId(Uuid::from_u128(2)),
        redirect_uri: "http://127.0.0.1/callback".to_owned(),
        scope: "openid".to_owned(),
        nonce: Some("nonce-secret-debug".to_owned()),
        code_challenge: Some("challenge-secret-debug".to_owned()),
        auth_time: long_lived(),
        expires_at: long_lived(),
        used_at: None,
        session_public_id: Some(session),
    };
    let shown = format!("{code:?}");
    assert!(shown.contains("hatid-cli"), "the client stays visible");
    assert!(shown.contains("openid"), "the scope stays visible");
    assert!(
        shown.contains("session_public_id: \"Some([redacted])\""),
        "the session is shown only as present"
    );
    assert!(
        shown.contains("nonce: \"Some([redacted])\"")
            && shown.contains("code_challenge: \"Some([redacted])\""),
        "the nonce and challenge are shown only as present"
    );
    for secret in [
        session.to_string(),
        "nonce-secret-debug".to_owned(),
        "challenge-secret-debug".to_owned(),
        hash_secret("code-secret-debug").as_str().to_owned(),
    ] {
        assert!(!shown.contains(&secret), "debug output leaks a secret");
    }
    let absent = AuthCodeRow {
        nonce: None,
        code_challenge: None,
        session_public_id: None,
        ..code
    };
    let shown = format!("{absent:?}");
    assert!(
        shown.contains("session_public_id: \"None\"") && shown.contains("nonce: \"None\""),
        "absent values are shown as absent"
    );
}

/// A stored refresh token's debug output never shows its family ID or session ID.
#[test]
fn refresh_token_row_debug_redacts_family_and_session() {
    let session = Uuid::from_u128(0x5e55_1011_0000_0000_0000_0000_0000_0043);
    let token = RefreshTokenRow {
        token_hash: hash_secret("refresh-secret-debug"),
        tenant_id: TenantId(Uuid::from_u128(1)),
        client_id: "hatid-cli".to_owned(),
        user_id: UserId(Uuid::from_u128(2)),
        family_id: "family-secret-debug".to_owned(),
        scope: "openid offline_access".to_owned(),
        auth_time: long_lived(),
        expires_at: long_lived(),
        revoked_at: None,
        session_public_id: Some(session),
    };
    let shown = format!("{token:?}");
    assert!(shown.contains("hatid-cli"), "the client stays visible");
    assert!(
        shown.contains("family_id: \"[redacted]\""),
        "the family is redacted"
    );
    assert!(
        shown.contains("session_public_id: \"Some([redacted])\""),
        "the session is shown only as present"
    );
    for secret in [
        session.to_string(),
        "family-secret-debug".to_owned(),
        hash_secret("refresh-secret-debug").as_str().to_owned(),
    ] {
        assert!(!shown.contains(&secret), "debug output leaks a secret");
    }
}

/// Whether a live tombstone revokes `jti` of `user` at `client_id` when read at `at`.
async fn revoked_at(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    client_id: &str,
    jti: &str,
    at: OffsetDateTime,
) -> bool {
    store
        .access_token_revoked(tenant, user, client_id, jti, None, at)
        .await
        .expect("access state")
}

/// Whether a live grant tombstone of `grant` covers `user` at `client_id` when read at `at`.
async fn grant_revoked_at(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    grant: &str,
    at: OffsetDateTime,
) -> bool {
    store
        .access_token_revoked(tenant, user, "hatid-cli", "unrelated-jti", Some(grant), at)
        .await
        .expect("access state")
}

/// The confidential `rfc-cli` client's credential, presenting `hash`.
fn confidential_cred(hash: &SecretHash) -> super::ClientCredentialCheck<'_> {
    super::ClientCredentialCheck {
        client_id: "rfc-cli",
        secret_hash: Some(hash.as_str()),
    }
}

/// A confidential client deleted and recreated under the same ID keeps the JTI and grant tombstones of its
/// earlier revocations until they expire. Deleting it neither discards nor revives them. A revocation
/// while it is gone writes nothing, and the old secret is refused after the recreate.
#[expect(
    clippy::too_many_lines,
    reason = "a case states each step of one delete and recreate sequence in order"
)]
async fn client_delete_and_recreate_keeps_its_tombstones(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let old = hash_secret("secret-one");
    let new = hash_secret("secret-two");
    store
        .create_client_audited(
            &tenant.id,
            confidential_client("rfc-cli", "secret-one"),
            client_audit(&alice.id, "client.create", "rfc-cli"),
        )
        .await
        .expect("register the confidential client");
    store
        .create_refresh_token(client_refresh(
            &tenant.id,
            &alice.id,
            "rfc-cli",
            "fam-r",
            "openid offline_access",
        ))
        .await
        .expect("a family of the client");
    assert_eq!(
        store
            .revoke_access_token(
                &tenant.id,
                &alice.id,
                confidential_cred(&old),
                "jti-keep",
                long_lived()
            )
            .await
            .expect("revoke a JTI"),
        Revocation::Revoked
    );
    assert_eq!(
        store
            .revoke_refresh_family(&tenant.id, confidential_cred(&old), &hash_secret("fam-r"))
            .await
            .expect("revoke the family"),
        Revocation::Revoked
    );

    store
        .delete_client_audited(
            &tenant.id,
            "rfc-cli",
            client_audit(&alice.id, "client.delete", "rfc-cli"),
        )
        .await
        .expect("delete the client");
    assert!(
        access_revoked(&store, &tenant.id, &alice.id, "rfc-cli", "jti-keep").await,
        "deleting the client keeps its JTI tombstone"
    );
    assert!(
        grant_revoked(
            &store,
            &tenant.id,
            &alice.id,
            "rfc-cli",
            &family_ref_of("fam-r")
        )
        .await,
        "deleting the client keeps its grant tombstone"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("fam-r"))
            .await
            .expect("peek")
            .is_none(),
        "the family's rows went with the client"
    );
    assert_eq!(
        store
            .revoke_access_token(
                &tenant.id,
                &alice.id,
                confidential_cred(&old),
                "jti-gone",
                long_lived()
            )
            .await
            .expect("revoke while the client is gone"),
        Revocation::Unchanged,
        "a revocation for a deleted client writes nothing"
    );
    assert!(
        !access_revoked(&store, &tenant.id, &alice.id, "rfc-cli", "jti-gone").await,
        "no tombstone is written for a deleted client"
    );

    store
        .create_client_audited(
            &tenant.id,
            confidential_client("rfc-cli", "secret-two"),
            client_audit(&alice.id, "client.create", "rfc-cli"),
        )
        .await
        .expect("recreate the client under the same ID");
    assert_eq!(
        store
            .revoke_access_token(
                &tenant.id,
                &alice.id,
                confidential_cred(&old),
                "jti-after",
                long_lived()
            )
            .await
            .expect("the old secret against the new client"),
        Revocation::ClientRefused,
        "the recreated client refuses the old secret"
    );
    assert!(
        !access_revoked(&store, &tenant.id, &alice.id, "rfc-cli", "jti-after").await,
        "a refused revocation writes nothing"
    );
    assert_eq!(
        store
            .revoke_access_token(
                &tenant.id,
                &alice.id,
                confidential_cred(&new),
                "jti-after",
                long_lived()
            )
            .await
            .expect("the new secret"),
        Revocation::Revoked
    );
    assert!(
        access_revoked(&store, &tenant.id, &alice.id, "rfc-cli", "jti-keep").await,
        "the recreated client still refuses the revoked JTI"
    );
    assert!(
        grant_revoked(
            &store,
            &tenant.id,
            &alice.id,
            "rfc-cli",
            &family_ref_of("fam-r")
        )
        .await,
        "the recreated client still refuses the revoked grant"
    );
    assert!(
        !access_revoked(&store, &tenant.id, &alice.id, "rfc-cli", "jti-sibling").await,
        "an unrevoked sibling is not tombstoned by the earlier revocations"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "token.access_revoked").await,
        2,
        "one audit event per recorded JTI revocation"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "token.family_revoked").await,
        1,
        "one audit event for the family revocation"
    );
}

/// A family whose client lost its refresh grant is still revoked by its current secret, because revocation
/// checks the credential and not the grant. Once the client is deleted, its families are gone: a revocation
/// finds nothing and writes nothing, and the tombstone of an earlier family survives the deletion.
#[expect(
    clippy::too_many_lines,
    reason = "a case states each step of one grant removal and deletion sequence in order"
)]
async fn grant_removed_client_still_revokes_and_a_deleted_client_has_no_family(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "second-cli").await;
    store
        .create_refresh_token(client_refresh(
            &tenant.id,
            &alice.id,
            "second-cli",
            "g-fam",
            "openid offline_access",
        ))
        .await
        .expect("a family issued while the refresh grant existed");
    store
        .update_client_audited(
            &tenant.id,
            "second-cli",
            ClientPatch {
                id_token_signed_response_alg: None,
                post_logout_redirect_uris_json: None,
                name: None,
                redirect_uris_json: None,
                grant_types_json: Some(json!(["authorization_code"]).to_string()),
                scopes_json: None,
                skip_consent: None,
            },
            client_audit(&alice.id, "client.update", "second-cli"),
        )
        .await
        .expect("drop the refresh grant");
    assert_eq!(
        revoke_family(&store, &tenant.id, "second-cli", "g-fam").await,
        Revocation::Revoked,
        "the current secret revokes a family whose grant was removed"
    );
    assert!(
        grant_revoked(
            &store,
            &tenant.id,
            &alice.id,
            "second-cli",
            &family_ref_of("g-fam")
        )
        .await,
        "the family's access is dead"
    );

    store
        .create_refresh_token(client_refresh(
            &tenant.id,
            &alice.id,
            "second-cli",
            "d-fam",
            "openid offline_access",
        ))
        .await
        .expect("a family of the client to be deleted");
    store
        .delete_client_audited(
            &tenant.id,
            "second-cli",
            client_audit(&alice.id, "client.delete", "second-cli"),
        )
        .await
        .expect("delete the client");
    assert_eq!(
        revoke_family(&store, &tenant.id, "second-cli", "d-fam").await,
        Revocation::Unchanged,
        "a family of a deleted client is gone, so nothing is revoked"
    );
    assert!(
        !grant_revoked(
            &store,
            &tenant.id,
            &alice.id,
            "second-cli",
            &family_ref_of("d-fam")
        )
        .await,
        "a deleted client's family gets no new grant tombstone"
    );
    assert_eq!(
        store
            .revoke_access_token(
                &tenant.id,
                &alice.id,
                public_cred("second-cli"),
                "jti-deleted",
                long_lived()
            )
            .await
            .expect("revoke for a deleted client"),
        Revocation::Unchanged,
        "a deleted client revokes no access token"
    );
    assert!(
        !access_revoked(&store, &tenant.id, &alice.id, "second-cli", "jti-deleted").await,
        "no JTI tombstone is written for a deleted client"
    );
    assert!(
        grant_revoked(
            &store,
            &tenant.id,
            &alice.id,
            "second-cli",
            &family_ref_of("g-fam")
        )
        .await,
        "the earlier grant tombstone survives the client's deletion"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "token.family_revoked").await,
        1,
        "only the one real family revocation is audited"
    );
}

/// The stored expiry of each tombstone is the token's own expiry, capped at the access lifetime. A JTI with
/// a shorter token expiry is dead at its own expiry, and a long-lived one is dead at the cap. A family's
/// grant tombstone lasts the access lifetime. Purge deletes each row only once it has expired.
#[expect(
    clippy::too_many_lines,
    reason = "a case states each expiry boundary and purge step of one sequence in order"
)]
async fn revocation_expiry_follows_the_token_and_the_access_lifetime(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "fam-e"))
        .await
        .expect("refresh token");
    let short_exp = now() + Duration::minutes(2);
    assert_eq!(
        store
            .revoke_access_token(
                &tenant.id,
                &alice.id,
                public_cred("hatid-cli"),
                "jti-short",
                short_exp
            )
            .await
            .expect("revoke the short token"),
        Revocation::Revoked
    );
    assert_eq!(
        store
            .revoke_access_token(
                &tenant.id,
                &alice.id,
                public_cred("hatid-cli"),
                "jti-long",
                long_lived()
            )
            .await
            .expect("revoke the long token"),
        Revocation::Revoked
    );
    assert_eq!(
        revoke_family(&store, &tenant.id, "hatid-cli", "fam-e").await,
        Revocation::Revoked
    );

    let at = |minutes: i64| now() + Duration::minutes(minutes);
    assert!(
        revoked_at(
            &store,
            &tenant.id,
            &alice.id,
            "hatid-cli",
            "jti-short",
            at(1)
        )
        .await,
        "the short token is dead only from its own expiry"
    );
    assert!(
        !revoked_at(
            &store,
            &tenant.id,
            &alice.id,
            "hatid-cli",
            "jti-short",
            at(3)
        )
        .await,
        "the short token's tombstone expires at the token's expiry, not later"
    );
    assert!(
        revoked_at(
            &store,
            &tenant.id,
            &alice.id,
            "hatid-cli",
            "jti-long",
            at(9)
        )
        .await,
        "the long token is dead inside the access lifetime"
    );
    assert!(
        !revoked_at(
            &store,
            &tenant.id,
            &alice.id,
            "hatid-cli",
            "jti-long",
            at(11)
        )
        .await,
        "the long token's tombstone is capped at the 10 minute access lifetime"
    );
    let grant = family_ref_of("fam-e");
    assert!(
        grant_revoked_at(&store, &tenant.id, &alice.id, &grant, at(9)).await,
        "the family's grant is dead inside the access lifetime"
    );
    assert!(
        !grant_revoked_at(&store, &tenant.id, &alice.id, &grant, at(11)).await,
        "the family's grant tombstone expires at the access lifetime"
    );
    assert_eq!(
        store
            .purge_revocation_tombstones(at(3), 100)
            .await
            .expect("purge at 3 minutes"),
        1,
        "only the short token's tombstone has expired by 3 minutes"
    );
    assert_eq!(
        store
            .purge_revocation_tombstones(at(11), 100)
            .await
            .expect("purge at 11 minutes"),
        2,
        "the long token and the grant have expired by 11 minutes"
    );
    assert_eq!(
        store
            .purge_revocation_tombstones(at(11), 100)
            .await
            .expect("purge again"),
        0,
        "nothing is left to delete"
    );
}

/// An access token already past its expiry is refused without a write or an audit event. A zero purge limit
/// deletes nothing, even expired rows, and live rows are never deleted by purge.
async fn expired_revocations_and_a_zero_limit_change_nothing(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "fam-z"))
        .await
        .expect("refresh token");

    assert_eq!(
        store
            .revoke_access_token(
                &tenant.id,
                &alice.id,
                public_cred("hatid-cli"),
                "jti-past",
                now() - Duration::seconds(1)
            )
            .await
            .expect("revoke an expired token"),
        Revocation::Unchanged,
        "an access token past its expiry is unchanged"
    );
    assert!(
        !access_revoked(&store, &tenant.id, &alice.id, "hatid-cli", "jti-past").await,
        "an expired token writes no tombstone"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "token.access_revoked").await,
        0,
        "an expired token writes no audit event"
    );
    assert_eq!(
        store
            .revoke_access_token(
                &tenant.id,
                &alice.id,
                public_cred("hatid-cli"),
                "jti-live",
                long_lived()
            )
            .await
            .expect("revoke a live token"),
        Revocation::Revoked
    );
    assert_eq!(
        revoke_family(&store, &tenant.id, "hatid-cli", "fam-z").await,
        Revocation::Revoked
    );

    let far = now() + Duration::hours(1);
    assert_eq!(
        store
            .purge_revocation_tombstones(far, 0)
            .await
            .expect("purge with a zero limit"),
        0,
        "a zero limit deletes nothing, even rows that have expired"
    );
    assert!(
        access_revoked(&store, &tenant.id, &alice.id, "hatid-cli", "jti-live").await,
        "the live JTI row survives a zero-limit purge"
    );
    assert_eq!(
        store
            .purge_revocation_tombstones(now(), 100)
            .await
            .expect("purge live rows"),
        0,
        "purge never deletes a live row"
    );
    assert!(
        grant_revoked(
            &store,
            &tenant.id,
            &alice.id,
            "hatid-cli",
            &family_ref_of("fam-z")
        )
        .await,
        "the live grant row survives purge"
    );
    assert_eq!(
        store
            .purge_revocation_tombstones(far, 100)
            .await
            .expect("purge expired rows"),
        2,
        "the expired JTI and grant rows are deleted once the limit allows it"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "token.access_revoked").await,
        1,
        "only the live revocation is audited"
    );
}

/// The token and family revocations that a failing audit event must roll back. A replay ends the family
/// too, so it is included. Each backend installs the failure first.
const SQLITE_TOKEN_AUDIT_FAILURE: &str = "CREATE TRIGGER fail_injected_token_audit BEFORE INSERT ON audit_events \
     WHEN NEW.action IN ('token.access_revoked', 'token.family_revoked', 'token.reuse_detected') \
     BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END";
const POSTGRES_TOKEN_AUDIT_FAILURE: &str = "CREATE TRIGGER fail_injected_token_audit BEFORE INSERT ON audit_events \
     FOR EACH ROW WHEN (NEW.action IN ('token.access_revoked', 'token.family_revoked', 'token.reuse_detected')) \
     EXECUTE FUNCTION fail_injected_audit()";

/// With the token audit failure installed, each revocation and a replay return an error and change nothing:
/// no JTI or grant tombstone, and the family is still live. Returns the tenant and user for the retry.
async fn token_audit_failures_change_nothing(store: DynStore) -> (TenantId, UserId) {
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "rb-1"))
        .await
        .expect("refresh token");
    rotate_to(&store, &tenant.id, &alice.id, "rb-1", "rb-2").await;

    assert!(
        store
            .revoke_access_token(
                &tenant.id,
                &alice.id,
                public_cred("hatid-cli"),
                "jti-rb",
                long_lived()
            )
            .await
            .is_err(),
        "the JTI revocation fails when its audit event cannot be stored"
    );
    assert!(
        !access_revoked(&store, &tenant.id, &alice.id, "hatid-cli", "jti-rb").await,
        "the failed JTI revocation leaves no tombstone"
    );
    assert!(
        store
            .revoke_refresh_family(&tenant.id, public_cred("hatid-cli"), &hash_secret("rb-1"))
            .await
            .is_err(),
        "the family revocation fails when its audit event cannot be stored"
    );
    assert!(
        !grant_revoked(
            &store,
            &tenant.id,
            &alice.id,
            "hatid-cli",
            &family_ref_of("rb-1")
        )
        .await,
        "the failed family revocation leaves no grant tombstone"
    );
    assert!(
        store
            .replay_refresh_token(&tenant.id, &hash_secret("rb-1"), refresh_check("hatid-cli"))
            .await
            .is_err(),
        "a replay that ends the family fails when its audit event cannot be stored"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("rb-2"))
            .await
            .expect("peek")
            .is_some(),
        "the successor is still live: the failed replay ended nothing"
    );
    assert!(
        !grant_revoked(
            &store,
            &tenant.id,
            &alice.id,
            "hatid-cli",
            &family_ref_of("rb-1")
        )
        .await,
        "the failed replay leaves no grant tombstone"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "token.reuse_detected").await,
        0,
        "the failed replay leaves no reuse-detected audit event"
    );
    (tenant.id, alice.id)
}

/// After the audit failure is removed, the same revocations succeed and each is audited once.
async fn token_revocations_succeed_after_the_audit_recovers(
    store: DynStore,
    tenant: &TenantId,
    alice: &UserId,
) {
    assert_eq!(
        store
            .revoke_access_token(
                tenant,
                alice,
                public_cred("hatid-cli"),
                "jti-rb",
                long_lived()
            )
            .await
            .expect("retry the JTI revocation"),
        Revocation::Revoked
    );
    assert!(
        access_revoked(&store, tenant, alice, "hatid-cli", "jti-rb").await,
        "the retried JTI is revoked"
    );
    assert_eq!(
        revoke_family(&store, tenant, "hatid-cli", "rb-1").await,
        Revocation::Revoked,
        "the retried family revocation ends the rotated family"
    );
    assert!(
        store
            .peek_refresh_token(tenant, &hash_secret("rb-2"))
            .await
            .expect("peek")
            .is_none(),
        "the successor is ended by the retried revocation"
    );
    assert_eq!(
        audit_count(&store, tenant, "token.access_revoked").await,
        1,
        "the retried JTI revocation is audited once"
    );
    assert_eq!(
        audit_count(&store, tenant, "token.family_revoked").await,
        1,
        "the retried family revocation is audited once"
    );
}

/// The rolled-back revocations on SQLite, with the audit failure installed on the in-memory store.
#[tokio::test]
async fn sqlite_token_revocations_roll_back_when_their_audit_fails() {
    let concrete = Arc::new(
        super::sqlite::SqliteStore::in_memory()
            .await
            .expect("open in-memory SQLite"),
    );
    sqlx::query(SQLITE_TOKEN_AUDIT_FAILURE)
        .execute(concrete.pool_for_tests())
        .await
        .expect("install the audit failure");
    let store: DynStore = concrete.clone();
    let (tenant, alice) = token_audit_failures_change_nothing(store.clone()).await;
    sqlx::query("DROP TRIGGER fail_injected_token_audit")
        .execute(concrete.pool_for_tests())
        .await
        .expect("remove the audit failure");
    token_revocations_succeed_after_the_audit_recovers(store, &tenant, &alice).await;
}

/// The rolled-back revocations on PostgreSQL, with the audit failure installed in the test schema.
#[tokio::test]
async fn postgres_token_revocations_roll_back_when_their_audit_fails() {
    let app = format!("hatid-token-audit-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let mut conn = PgConnection::connect_with(&options)
        .await
        .expect("connection for the audit failure");
    for statement in [
        POSTGRES_AUDIT_FAILURE_FUNCTION,
        POSTGRES_TOKEN_AUDIT_FAILURE,
    ] {
        sqlx::query(statement)
            .execute(&mut conn)
            .await
            .expect("install the audit failure");
    }
    let (tenant, alice) = token_audit_failures_change_nothing(store.clone()).await;
    sqlx::query("DROP TRIGGER fail_injected_token_audit ON audit_events")
        .execute(&mut conn)
        .await
        .expect("remove the audit failure");
    token_revocations_succeed_after_the_audit_recovers(store, &tenant, &alice).await;
}

/// Asserts that the stored revocation rows hold no raw JTI and no legacy family ID or token hash, and that
/// they hold the domain-separated JTI hash and grant reference. `jti_rows` and `grant_rows` are the rows as
/// text, one string per row.
fn assert_rows_are_hashed(jti_rows: &[String], grant_rows: &[String]) {
    let legacy_family = format!("legacy:{}", hash_secret("legacy-raw").as_str());
    let stored = format!("{}\n{}", jti_rows.join("\n"), grant_rows.join("\n"));
    for secret in [
        "jti-raw-secret",
        "legacy-raw",
        legacy_family.as_str(),
        hash_secret("legacy-raw").as_str(),
        hash_secret("jti-raw-secret").as_str(),
    ] {
        assert!(
            !stored.contains(secret),
            "a stored row holds a raw secret or a legacy family ID"
        );
    }
    assert_ne!(
        super::jti_hash("jti-raw-secret"),
        hash_secret("jti-raw-secret").as_str(),
        "the JTI hash is domain separated from a plain digest"
    );
    assert_eq!(jti_rows.len(), 1, "one JTI row");
    assert!(
        jti_rows[0].contains(&super::jti_hash("jti-raw-secret")),
        "the JTI row holds the domain-separated hash"
    );
    assert_eq!(grant_rows.len(), 1, "one grant row");
    assert!(
        grant_rows[0].contains(&super::grant_ref(&legacy_family)),
        "the grant row holds the public grant reference"
    );
}

/// Revokes a JTI and a legacy-format family, for the raw row checks. Both names carry the raw secret.
async fn revoke_for_raw_check(store: &DynStore) {
    let tenant = new_tenant(store, "default").await;
    let alice = new_user_in(store, &tenant.id, "alice").await;
    new_client(store, &tenant.id, "hatid-cli").await;
    let legacy_family = format!("legacy:{}", hash_secret("legacy-raw").as_str());
    store
        .create_refresh_token(RefreshTokenRow {
            family_id: legacy_family,
            ..refresh_token(&tenant.id, &alice.id, "legacy-raw")
        })
        .await
        .expect("a legacy-format family");
    assert_eq!(
        store
            .revoke_access_token(
                &tenant.id,
                &alice.id,
                public_cred("hatid-cli"),
                "jti-raw-secret",
                long_lived()
            )
            .await
            .expect("revoke a JTI"),
        Revocation::Revoked
    );
    assert_eq!(
        revoke_family(store, &tenant.id, "hatid-cli", "legacy-raw").await,
        Revocation::Revoked
    );
}

/// The stored rows of the SQLite revocation tables, as text, for the raw row check.
#[tokio::test]
async fn sqlite_revocation_rows_hold_only_domain_separated_hashes() {
    let concrete = Arc::new(
        super::sqlite::SqliteStore::in_memory()
            .await
            .expect("open in-memory SQLite"),
    );
    let store: DynStore = concrete.clone();
    revoke_for_raw_check(&store).await;
    let pool = concrete.pool_for_tests();
    let jti_rows: Vec<String> = sqlx::query_scalar(
        "SELECT tenant_id || '|' || user_id || '|' || client_id || '|' || jti_hash || '|' || expires_at || '|' || revoked_at FROM access_token_revocations",
    )
    .fetch_all(pool)
    .await
    .expect("read the JTI rows");
    let grant_rows: Vec<String> = sqlx::query_scalar(
        "SELECT tenant_id || '|' || user_id || '|' || client_id || '|' || grant_ref || '|' || expires_at || '|' || revoked_at FROM grant_revocations",
    )
    .fetch_all(pool)
    .await
    .expect("read the grant rows");
    assert_rows_are_hashed(&jti_rows, &grant_rows);
}

/// The stored rows of the PostgreSQL revocation tables, as text, for the raw row check.
#[tokio::test]
async fn postgres_revocation_rows_hold_only_domain_separated_hashes() {
    let app = format!("hatid-raw-rows-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    revoke_for_raw_check(&store).await;
    let mut conn = PgConnection::connect_with(&options)
        .await
        .expect("connection for the raw rows");
    let jti_rows: Vec<String> = sqlx::query_scalar(
        "SELECT concat_ws('|', tenant_id::text, user_id::text, client_id, jti_hash, expires_at::text, revoked_at::text) FROM access_token_revocations",
    )
    .fetch_all(&mut conn)
    .await
    .expect("read the JTI rows");
    let grant_rows: Vec<String> = sqlx::query_scalar(
        "SELECT concat_ws('|', tenant_id::text, user_id::text, client_id, grant_ref, expires_at::text, revoked_at::text) FROM grant_revocations",
    )
    .fetch_all(&mut conn)
    .await
    .expect("read the grant rows");
    assert_rows_are_hashed(&jti_rows, &grant_rows);
}

// Rate-limit buckets. A charge adds one to its bucket's window and reports the count; the policy in
// the server decides whether that count is over the limit.

/// The cap the tests pass when the limit is not what they measure.
const RATE_CAP: u32 = 1_000;

fn bucket(scope: &'static str, key: &str) -> RateBucket {
    RateBucket::new(scope, key).expect("a valid test bucket")
}

fn fixed_clock(at: OffsetDateTime) -> RateClock {
    Arc::new(move || at)
}

async fn charge_at(
    store: &DynStore,
    tenant: &TenantId,
    key: &RateBucket,
    window: Duration,
    cap: u32,
    at: OffsetDateTime,
) -> RateCharge {
    store
        .charge_rate_limit(tenant, key, window, cap, &fixed_clock(at))
        .await
        .expect("charge")
}

async fn rate_limit_counts_each_charge_in_its_window(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let at = now();
    let window = Duration::minutes(15);
    for expected in 1..=4 {
        let charge = charge_at(
            &store,
            &tenant.id,
            &bucket("ip", "192.0.2.1"),
            window,
            RATE_CAP,
            at,
        )
        .await;
        assert_eq!(charge.count, expected, "each charge adds one");
        assert_eq!(
            charge.window_end,
            at + window,
            "a window ends one window length after its first charge"
        );
    }
}

async fn rate_limit_window_resets_at_its_end(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let at = now();
    let window = Duration::minutes(15);
    let key = bucket("account", "user-1");
    for _ in 0..3 {
        charge_at(&store, &tenant.id, &key, window, RATE_CAP, at).await;
    }
    let inside = charge_at(
        &store,
        &tenant.id,
        &key,
        window,
        RATE_CAP,
        at + window - Duration::seconds(1),
    )
    .await;
    assert_eq!(
        inside.count, 4,
        "one second before the window ends it still counts"
    );
    let after = charge_at(&store, &tenant.id, &key, window, RATE_CAP, at + window).await;
    assert_eq!(after.count, 1, "at the window end a new window starts");
    assert_eq!(after.window_end, at + window + window);
}

async fn rate_limit_buckets_are_independent_per_tenant(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let other = new_tenant(&store, "other").await;
    let at = now();
    let window = Duration::minutes(15);
    for _ in 0..2 {
        charge_at(
            &store,
            &tenant.id,
            &bucket("ip", "192.0.2.1"),
            window,
            RATE_CAP,
            at,
        )
        .await;
    }
    let other_scope = charge_at(
        &store,
        &tenant.id,
        &bucket("account", "192.0.2.1"),
        window,
        RATE_CAP,
        at,
    )
    .await;
    assert_eq!(other_scope.count, 1, "scopes never share a count");
    let other_tenant = charge_at(
        &store,
        &other.id,
        &bucket("ip", "192.0.2.1"),
        window,
        RATE_CAP,
        at,
    )
    .await;
    assert_eq!(other_tenant.count, 1, "tenants never share a count");
}

async fn rate_limit_count_is_capped_at_the_callers_cap(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let at = now();
    let window = Duration::minutes(15);
    let key = bucket("ip", "198.51.100.8");
    let mut counts = Vec::new();
    for _ in 0..5 {
        counts.push(
            charge_at(&store, &tenant.id, &key, window, 3, at)
                .await
                .count,
        );
    }
    assert_eq!(
        counts,
        vec![1, 2, 3, 3, 3],
        "the stored count never passes the cap"
    );
}

async fn rate_limit_mixed_caps_never_roll_a_live_count_back(store: DynStore) {
    // A bucket counted under a high cap must keep that count when a caller with a lower cap charges it.
    // Lowering the stored count would let the high-limit history be forgotten and refused attempts pass.
    let tenant = new_tenant(&store, "default").await;
    let at = now();
    let window = Duration::minutes(15);
    let key = bucket("account", "mixed-caps");
    let mut high = Vec::new();
    for _ in 0..5 {
        high.push(charge_at(&store, &tenant.id, &key, window, RATE_CAP, at).await);
    }
    assert_eq!(high.last().map(|c| c.count), Some(5));

    // The live count is 5 and the cap is 3: the count is kept, never lowered to the cap.
    let low = charge_at(&store, &tenant.id, &key, window, 3, at).await;
    assert_eq!(
        low.count, 5,
        "a lower cap keeps the live count above it, never lowering it"
    );
    let high_again = charge_at(&store, &tenant.id, &key, window, RATE_CAP, at).await;
    assert_eq!(
        high_again.count, 6,
        "the stored count stayed monotonic through the lower-cap charge"
    );
    assert_eq!(
        high_again.window_end,
        at + window,
        "the window did not move"
    );

    // A live count exactly at the cap stays at the cap, and a higher cap then resumes counting.
    let fresh = bucket("account", "mixed-caps-edge");
    for _ in 0..3 {
        charge_at(&store, &tenant.id, &fresh, window, RATE_CAP, at).await;
    }
    let at_cap = charge_at(&store, &tenant.id, &fresh, window, 3, at).await;
    assert_eq!(at_cap.count, 3, "a count at the cap stays at the cap");
    let resumed = charge_at(&store, &tenant.id, &fresh, window, RATE_CAP, at).await;
    assert_eq!(
        resumed.count, 4,
        "a higher cap resumes counting from the live count"
    );
    let after_window = charge_at(&store, &tenant.id, &fresh, window, 3, at + window).await;
    assert_eq!(
        after_window.count, 1,
        "a new window resets to one under any cap"
    );
}

async fn expired_rate_limit_windows_are_purged_within_the_limit(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let other = new_tenant(&store, "other").await;
    let window = Duration::minutes(15);
    let old = now() - Duration::hours(1);
    for index in 0..5 {
        charge_at(
            &store,
            &tenant.id,
            &bucket("ip", &format!("old-{index}")),
            window,
            RATE_CAP,
            old,
        )
        .await;
    }
    charge_at(
        &store,
        &other.id,
        &bucket("ip", "old-0"),
        window,
        RATE_CAP,
        old,
    )
    .await;
    let live = bucket("ip", "live");
    charge_at(&store, &tenant.id, &live, window, RATE_CAP, now()).await;

    let first = store
        .delete_expired_rate_limits(&tenant.id, &fixed_clock(now()), 3)
        .await
        .expect("first purge");
    assert_eq!(first, 3, "one call removes at most the limit");
    let second = store
        .delete_expired_rate_limits(&tenant.id, &fixed_clock(now()), 3)
        .await
        .expect("second purge");
    assert_eq!(
        second, 2,
        "the next call removes the rest of this tenant's expired windows"
    );
    let third = store
        .delete_expired_rate_limits(&tenant.id, &fixed_clock(now()), 3)
        .await
        .expect("third purge");
    assert_eq!(third, 0);
    let kept = charge_at(&store, &tenant.id, &live, window, RATE_CAP, now()).await;
    assert_eq!(kept.count, 2, "a live window is never purged");
    let foreign = charge_at(
        &store,
        &other.id,
        &bucket("ip", "old-0"),
        window,
        RATE_CAP,
        now(),
    )
    .await;
    assert_eq!(
        foreign.count, 1,
        "this tenant's purge never reaches another tenant"
    );
}

async fn rate_limit_cap_edges_are_clamped_not_overflowed(store: DynStore) {
    // A cap of 0 is clamped to 1, so a stored count is never 0 for a live window, and a cap of 1 (a zero
    // limit) keeps every count at 1, which is over a zero limit.
    let tenant = new_tenant(&store, "default").await;
    let at = now();
    let window = Duration::minutes(15);
    let clamped = charge_at(&store, &tenant.id, &bucket("ip", "cap-zero"), window, 0, at).await;
    assert_eq!(clamped.count, 1);
    let mut zero_limit = Vec::new();
    for _ in 0..3 {
        zero_limit.push(
            charge_at(&store, &tenant.id, &bucket("ip", "cap-one"), window, 1, at)
                .await
                .count,
        );
    }
    assert_eq!(
        zero_limit,
        vec![1, 1, 1],
        "with a zero limit every attempt is over the limit"
    );
}

async fn rate_limit_zero_limit_purge_deletes_nothing(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let window = Duration::minutes(15);
    let old = now() - Duration::hours(1);
    charge_at(
        &store,
        &tenant.id,
        &bucket("ip", "expired"),
        window,
        RATE_CAP,
        old,
    )
    .await;
    let removed = store
        .delete_expired_rate_limits(&tenant.id, &fixed_clock(now()), 0)
        .await
        .expect("purge with a zero limit");
    assert_eq!(removed, 0, "a zero cleanup limit removes nothing");
}

async fn concurrent_rate_limit_charges_count_each_attempt_once(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let at = now();
    let window = Duration::minutes(15);
    let key = bucket("ip", "198.51.100.7");
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let store = Arc::clone(&store);
            let tenant = tenant.id.clone();
            let key = key.clone();
            tokio::spawn(async move {
                store
                    .charge_rate_limit(&tenant, &key, window, RATE_CAP, &fixed_clock(at))
                    .await
            })
        })
        .collect();
    let mut counts = Vec::new();
    for handle in handles {
        counts.push(handle.await.expect("join").expect("charge").count);
    }
    counts.sort_unstable();
    assert_eq!(
        counts,
        (1..=16).collect::<Vec<u32>>(),
        "simultaneous charges each see a distinct count, so none is lost or double-counted"
    );
}

#[test]
fn rate_bucket_keys_are_bounded_and_debug_is_redacted() {
    assert!(RateBucket::new("ip", "2001:db8::1").is_some());
    assert!(RateBucket::new("account", "0b6f8f1e-2c3d-4e5f-8a9b-0c1d2e3f4a5b").is_some());
    assert!(RateBucket::new("ip", "").is_none());
    assert!(RateBucket::new("ip", &"a".repeat(RATE_BUCKET_KEY_MAX + 1)).is_none());
    assert!(RateBucket::new("ip", "has space").is_none());
    assert!(RateBucket::new("Bad Scope", "x").is_none());
    let shown = format!("{:?}", bucket("ip", "203.0.113.9"));
    assert!(
        !shown.contains("203.0.113.9"),
        "the key is redacted in Debug: {shown}"
    );
}

macro_rules! contract_cases {
    ($fresh:ident) => {
        contract_cases!(@each $fresh;
            users_are_tenant_scoped,
            access_revocation_is_precise_and_audited_once,
            access_revocation_is_scoped_to_its_owner_client_and_tenant,
            access_revocation_needs_the_current_credential_but_not_the_grant,
            family_revocation_ends_current_and_rotated_tokens_and_their_access,
            family_revocation_is_idempotent_and_a_no_op_for_unknown_foreign_and_expired,
            family_revocation_refuses_a_stale_credential_and_keeps_the_family,
            replay_ends_the_family_access_without_a_second_audit,
            admin_authority_is_refused_once_its_access_token_is_revoked,
            admin_authority_is_refused_once_its_grant_is_revoked,
            admin_authority_is_refused_once_its_access_token_expires,
            revocation_tombstones_expire_within_the_access_lifetime_and_cleanup_is_bounded,
            deleting_a_user_or_client_removes_only_its_tombstones,
            family_revocation_never_reaches_another_tenant,
            client_delete_and_recreate_keeps_its_tombstones,
            grant_removed_client_still_revokes_and_a_deleted_client_has_no_family,
            revocation_expiry_follows_the_token_and_the_access_lifetime,
            expired_revocations_and_a_zero_limit_change_nothing,
            duplicate_username_is_conflict,
            create_user_audited_writes_user_and_event,
            create_user_audited_rolls_back_when_audit_fails,
            create_user_with_enrollment_writes_user_token_and_audit,
            create_user_with_enrollment_rolls_back_when_audit_fails,
            enrollment_is_single_use,
            enrollment_expired_is_refused,
            reissue_replaces_the_outstanding_link,
            reissue_refuses_unknown_foreign_and_enrolled_users,
            enrollment_completion_is_bound_to_its_user,
            enrollment_refuses_a_user_who_already_has_a_passkey,
            enrollment_duplicate_credential_keeps_the_link,
            enrollment_is_tenant_scoped,
            enrollment_grants_no_admin_rights,
            concurrent_finishes_have_one_winner,
            concurrent_reissues_leave_one_usable_link,
            reissue_racing_a_finish_never_leaves_a_link_beside_a_passkey,
            create_user_audited_duplicate_writes_no_event,
            membership_rejects_cross_tenant_principal,
            session_rejects_cross_tenant_user,
            token_rejects_client_from_other_tenant,
            auth_code_single_use,
            auth_code_expired_is_none,
            create_client_inserts_once_and_never_overwrites,
            update_changes_only_the_patched_fields,
            concurrent_updates_and_rotation_keep_each_others_fields,
            secret_rotation_replaces_the_hash_for_confidential_clients_only,
            delete_removes_only_its_own_codes_and_refresh_tokens,
            redeem_refuses_a_client_that_lost_its_grant,
            redeem_requires_the_secret_the_client_authenticated_with,
            rotation_refuses_a_rotated_secret_or_a_lost_refresh_grant,
            rotation_refuses_a_scope_the_client_no_longer_allows,
            delete_racing_redeem_leaves_no_grant_behind,
            code_issue_checks_the_registration_before_reporting_a_lost_session,
            deleted_client_is_refused_as_changed_whatever_the_session,
            client_lifecycle_is_tenant_scoped,
            client_mutations_roll_back_on_audit_failure,
            client_list_is_ordered_and_tenant_scoped,
            client_target_roundtrip_keeps_binding,
            client_post_logout_redirects_are_stored_and_patched_independently,
            code_issue_refuses_a_client_changed_since_the_request,
            code_issue_refuses_a_deleted_client,
            redeem_refuses_a_removed_redirect_or_scope_and_keeps_the_code,
            client_type_and_secret_must_agree,
            built_in_client_is_immutable_through_the_lifecycle,
            setup_token_single_use,
            setup_token_expired,
            session_expired_is_none,
            session_public_ids_are_listed_stable_and_not_the_cookie_hash,
            session_revoke_by_owner_ends_only_that_session,
            session_revoke_refuses_other_users_tenants_and_ended_cookies,
            session_revoke_twice_is_already_ended_and_audited_once,
            session_revoke_spends_linked_auth_code,
            session_revoke_revokes_linked_family_and_keeps_unlinked,
            revoke_all_ends_every_grant_including_current_and_bumps_generation,
            admin_session_revoke_refuses_stale_authority,
            linked_grants_read_back_their_session,
            admin_authority_session_must_be_live_and_its_own,
            session_list_shows_lapsed_grant_sessions_and_omits_the_rest,
            lapsed_session_refresh_rotates_and_successor_keeps_the_link,
            revoke_ends_only_its_own_linked_successor_and_code,
            repeated_revoke_all_bumps_generation_and_audits_each_call,
            revoke_all_ends_mixed_linked_and_unlinked_grants_and_spares_other_users,
            refused_revoke_all_bumps_nothing_and_writes_no_event,
            self_actor_is_refused_before_the_target_is_looked_up,
            admin_actor_is_refused_before_the_target_is_looked_up,
            session_not_revoked_ignores_expiry_and_is_false_for_missing_foreign_or_revoked,
            delete_user_with_linked_grants_removes_them_and_keeps_the_audit,
            ceremony_take_removes_it,
            ceremony_take_of_another_kind_removes_nothing,
            user_update_changes_details_and_audits_changed_fields_only,
            user_update_refuses_verifying_without_an_address,
            user_update_username_is_unique_and_writes_nothing_on_clash,
            disable_ends_live_state_and_keeps_passkeys,
            disabled_user_cannot_sign_in_enroll_reset_or_redeem,
            reenable_restores_sign_in_but_no_ended_credential,
            disabling_the_last_usable_administrator_is_refused,
            concurrent_last_administrator_removals_keep_one_usable_admin,
            membership_changes_are_audited_once_and_reflected,
            group_names_are_unique_and_the_built_in_group_is_protected,
            lifecycle_is_tenant_scoped,
            delete_user_removes_dependents_and_keeps_audit,
            lifecycle_refuses_every_actor_that_is_not_a_current_enabled_administrator,
            guarded_user_creation_refuses_every_stale_actor,
            guarded_links_refuse_every_stale_actor,
            guarded_client_writes_refuse_every_stale_actor,
            user_update_verifies_a_new_address_unless_the_patch_says_otherwise,
            user_update_keeps_verification_while_the_address_is_unchanged,
            user_update_never_verifies_a_blank_address,
            user_update_refuses_verifying_a_blank_stored_address,
            disabled_user_is_given_no_new_live_rows,
            reenable_does_not_revive_rows_refused_while_disabled,
            disabled_user_refresh_token_cannot_rotate_replay_or_be_consumed,
            disabled_user_reset_link_cannot_peek_or_finish,
            disabled_user_enrollment_link_cannot_peek_or_finish,
            disabled_user_passkey_changes_need_a_live_session,
            delete_user_removes_links_and_ceremonies_and_keeps_the_audit_actor,
            user_deletion_keeps_every_earlier_audit_event_unchanged,
            reenable_does_not_revive_a_refresh_token_or_enrollment_link,
            membership_roundtrip,
            passkey_update_sets_last_used,
            passkey_lookup_is_targeted_and_tenant_scoped,
            passkey_update_unknown_is_not_found,
            secret_hash_rejects_malformed_digest,
            refresh_token_rotates,
            duplicate_tenant_slug_is_conflict,
            add_signing_key_if_none_inserts_once,
            signing_keys_filters_by_end,
            machine_and_resource_clients_keep_the_default_id_token_algorithm,
            human_relying_party_may_change_its_id_token_algorithm,
            complete_bootstrap_commits_every_write,
            complete_bootstrap_rolls_back_on_duplicate_credential,
            complete_bootstrap_rolls_back_on_taken_username,
            complete_bootstrap_refuses_spent_token,
            automatic_setup_token_is_dead_after_first_admin,
            recovery_setup_token_works_after_bootstrap,
            stale_issuer_completion_rolls_back,
            recovery_token_with_wrong_issuer_is_refused,
            expired_ceremonies_are_reaped_and_live_ones_kept,
            ceremony_cleanup_is_bounded,
            rate_limit_counts_each_charge_in_its_window,
            rate_limit_window_resets_at_its_end,
            rate_limit_buckets_are_independent_per_tenant,
            expired_rate_limit_windows_are_purged_within_the_limit,
            rate_limit_count_is_capped_at_the_callers_cap,
            rate_limit_mixed_caps_never_roll_a_live_count_back,
            rate_limit_zero_limit_purge_deletes_nothing,
            rate_limit_cap_edges_are_clamped_not_overflowed,
            concurrent_rate_limit_charges_count_each_attempt_once,
            redeem_binds_client_redirect_and_challenge,
            unchallenged_code_refuses_a_verifier,
            redeem_failure_keeps_the_code,
            redeem_successor_must_continue_the_code,
            rotation_checks_client_and_keeps_old_token_on_failure,
            rotation_replay_has_one_winner,
            rotation_successor_must_continue_the_token,
            rotated_replay_revokes_the_family,
            replay_with_a_stale_secret_revokes_nothing,
            replay_with_a_lost_grant_or_unknown_client_revokes_nothing,
            replay_is_scoped_to_the_token_family,
            replay_of_unrotated_or_expired_token_changes_nothing,
            reset_issuance_is_refused_for_unknown_and_unenrolled_users,
            reissued_reset_revokes_the_earlier_link,
            reset_replaces_credentials_and_ends_every_session_and_token,
            reset_link_is_single_use_and_expired_links_are_refused,
            reset_and_enrollment_links_never_cross_purposes,
            reset_link_is_bound_to_its_own_user,
            reset_and_recent_sessions_are_tenant_scoped,
            issuing_a_reset_leaves_every_credential_usable,
            failed_reset_leaves_every_prior_state_and_the_link,
            failed_account_changes_append_no_audit,
            account_sessions_must_be_live_and_in_scope,
            sign_in_refuses_a_credential_outside_the_session_user,
            concurrent_resets_of_one_link_have_one_winner,
            concurrent_reissues_of_a_reset_leave_one_usable_link,
            reissue_racing_a_completion_never_leaves_two_usable_links,
            reset_racing_a_removal_leaves_only_the_replacement,
            reset_racing_sign_in_leaves_no_session_of_the_replaced_passkey,
            reset_racing_code_issuance_spends_the_code,
            reset_duplicate_credential_rolls_everything_back,
            account_passkey_changes_need_a_recent_sign_in,
            removal_keeps_the_last_passkey,
            removal_is_scoped_to_the_session_user_and_checks_recency,
            concurrent_removals_leave_one_passkey,
            session_bound_sign_in_refuses_a_credential_a_reset_removed,
            sign_in_verified_before_a_same_id_reset_writes_nothing,
            overlapping_sign_ins_cannot_regress_a_passkey_state,
            sign_in_audit_follows_the_session_it_stores,
            setup_session_keeps_a_newer_passkey_state,
            auth_code_needs_a_live_session_of_its_user,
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

// ---- Rate limits under contention: fresh clock after a lock wait, simultaneous charges, purge races
// and populated upgrades (issue #17). The SQLite cases poll a racing call while a rival holds the
// write lock; a pending poll may still be waiting for pool acquisition. The PostgreSQL cases
// confirm lock waits explicitly.

/// A clock the test moves to control which window a charge or purge judges.
#[derive(Clone)]
struct MovableClock(Arc<Mutex<OffsetDateTime>>);

impl MovableClock {
    fn at(time: OffsetDateTime) -> Self {
        Self(Arc::new(Mutex::new(time)))
    }

    fn set(&self, time: OffsetDateTime) {
        *self.0.lock().expect("clock lock") = time;
    }

    fn rate_clock(&self) -> RateClock {
        let inner = Arc::clone(&self.0);
        Arc::new(move || *inner.lock().expect("clock lock"))
    }
}

/// `charges` simultaneous charges to one bucket, each on its own task. Returns their counts in order.
/// With a cap, every count is distinct up to the cap and then repeats it, so none is lost or doubled.
async fn simultaneous_charge_counts(
    store: &DynStore,
    tenant: &TenantId,
    key: &RateBucket,
    cap: u32,
    charges: u32,
    clock: &RateClock,
) -> Vec<u32> {
    let window = Duration::minutes(15);
    let tasks: Vec<_> = (0..charges)
        .map(|_| {
            let (store, tenant, key, clock) = (
                Arc::clone(store),
                tenant.clone(),
                key.clone(),
                Arc::clone(clock),
            );
            tokio::spawn(async move {
                store
                    .charge_rate_limit(&tenant, &key, window, cap, &clock)
                    .await
            })
        })
        .collect();
    let mut counts = Vec::new();
    for task in tasks {
        counts.push(task.await.expect("join").expect("charge").count);
    }
    counts.sort_unstable();
    counts
}

/// The stored form of a window end in the SQLite schema: the same UTC text the store writes.
fn sqlite_timestamp_text(at: OffsetDateTime) -> String {
    at.to_offset(time::UtcOffset::UTC)
        .format(time::macros::format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
        ))
        .expect("a UTC timestamp always formats")
}

#[tokio::test]
async fn sqlite_rate_limit_charge_pending_at_window_end_starts_a_fresh_window() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("open SQLite store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let key = bucket("ip", "192.0.2.10");
    let window = Duration::minutes(15);
    let clock = MovableClock::at(now());
    let rate_clock = clock.rate_clock();
    let first = charge_at(&store, &tenant.id, &key, window, RATE_CAP, now()).await;
    assert_eq!(first.count, 1, "the first charge opens the window");

    // Poll the charge while a rival holds the write lock.
    let mut rival = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut rival)
        .await
        .expect("rival takes the write lock");
    let mut queued =
        Box::pin(store.charge_rate_limit(&tenant.id, &key, window, RATE_CAP, &rate_clock));
    assert!(
        first_poll_is_pending(&mut queued).await,
        "the charge is pending while the rival holds the write lock"
    );
    // Move the clock past the first window before allowing the charge to complete.
    let later = first.window_end + Duration::seconds(1);
    clock.set(later);
    sqlx::query("COMMIT")
        .execute(&mut rival)
        .await
        .expect("rival releases the write lock");

    let charge = queued.await.expect("queued charge");
    assert_eq!(
        charge.count, 1,
        "the charge starts a fresh window at the advanced time"
    );
    assert_eq!(
        charge.window_end,
        later + window,
        "the fresh window is judged at the time the charge ran"
    );
}

/// A charge queued behind a rival's row lock starts a fresh window when the lock is released, with the
/// clock read after the wait. `isolation` sets the session default. The store pins READ COMMITTED for
/// its transaction, so both defaults must give the same answer.
async fn postgres_queued_rate_limit_charge_starts_a_fresh_window(isolation: Option<&str>) {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL rate-limit lock test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let mut settings = vec![("search_path", schema.as_str())];
    if let Some(level) = isolation {
        settings.push(("default_transaction_isolation", level));
    }
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options(settings);
    let app = format!("hatid-rate-lock-{}", Uuid::new_v4().simple());
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone().application_name(&app))
            .await
            .expect("open PostgreSQL store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let key = bucket("ip", "192.0.2.20");
    let window = Duration::minutes(15);
    let clock = MovableClock::at(now());
    let rate_clock = clock.rate_clock();
    let first = charge_at(&store, &tenant.id, &key, window, RATE_CAP, now()).await;

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query(
        "SELECT 1 FROM rate_limits WHERE tenant_id = $1 AND scope = $2 AND bucket = $3 FOR UPDATE",
    )
    .bind(tenant.id.0)
    .bind(key.scope())
    .bind(key.key())
    .execute(&mut *rival_tx)
    .await
    .expect("rival locks the bucket row");

    let queued = {
        let store = Arc::clone(&store);
        let tenant_id = tenant.id.clone();
        let key = key.clone();
        let rate_clock = Arc::clone(&rate_clock);
        tokio::spawn(async move {
            store
                .charge_rate_limit(&tenant_id, &key, window, RATE_CAP, &rate_clock)
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    let later = first.window_end + Duration::seconds(1);
    clock.set(later);
    rival_tx.commit().await.expect("release the bucket row");

    let charge = queued.await.expect("join").expect("queued charge");
    assert_eq!(
        charge.count, 1,
        "a charge that waited past the window end starts a fresh window"
    );
    assert_eq!(
        charge.window_end,
        later + window,
        "the fresh window is judged at the time the charge ran"
    );
}

#[tokio::test]
async fn postgres_rate_limit_charge_queued_behind_a_row_lock_starts_a_fresh_window() {
    postgres_queued_rate_limit_charge_starts_a_fresh_window(None).await;
}

#[tokio::test]
async fn postgres_rate_limit_charge_queued_behind_a_row_lock_ignores_repeatable_read_default() {
    postgres_queued_rate_limit_charge_starts_a_fresh_window(Some("repeatable read")).await;
}

#[tokio::test]
async fn sqlite_rate_limit_simultaneous_first_charges_on_separate_connections_count_once() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("open SQLite store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let key = bucket("ip", "198.51.100.8");
    let clock = fixed_clock(now());
    // The file pool has several connections, so these charges contend for the write lock. The cap is
    // below the charge count, so the capped tail is checked too.
    let counts = simultaneous_charge_counts(&store, &tenant.id, &key, 5, 12, &clock).await;
    assert_eq!(
        counts,
        vec![1, 2, 3, 4, 5, 5, 5, 5, 5, 5, 5, 5],
        "each simultaneous charge counts once, and the count stops at the cap"
    );
}

#[tokio::test]
async fn postgres_rate_limit_simultaneous_first_charges_ignore_repeatable_read_default() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!(
            "skipping PostgreSQL rate-limit concurrency test: HATID_TEST_POSTGRES_URL is not set"
        );
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([
            ("search_path", schema.as_str()),
            ("default_transaction_isolation", "repeatable read"),
        ]);
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options)
            .await
            .expect("open PostgreSQL store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let key = bucket("ip", "198.51.100.9");
    let clock = fixed_clock(now());
    // Under a REPEATABLE READ default, the first insert must not fail or read a stale snapshot. The cap
    // is applied to every charge after the first.
    let counts = simultaneous_charge_counts(&store, &tenant.id, &key, 5, 12, &clock).await;
    assert_eq!(
        counts,
        vec![1, 2, 3, 4, 5, 5, 5, 5, 5, 5, 5, 5],
        "no simultaneous first charge fails, and each counts once up to the cap"
    );
}

/// Drop a pending charge while a rival holds the write lock. Assert that no count or lock remains.
/// The first poll does not establish that `BEGIN IMMEDIATE` reached the lock.
#[tokio::test]
async fn sqlite_rate_limit_charge_dropped_while_pending_leaves_no_lock_behind() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("open SQLite store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let key = bucket("ip", "192.0.2.30");
    let window = Duration::minutes(15);
    let clock = MovableClock::at(now());
    let rate_clock = clock.rate_clock();
    let first = charge_at(&store, &tenant.id, &key, window, RATE_CAP, now()).await;

    let mut rival = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut rival)
        .await
        .expect("rival takes the write lock");
    let mut queued =
        Box::pin(store.charge_rate_limit(&tenant.id, &key, window, RATE_CAP, &rate_clock));
    assert!(
        first_poll_is_pending(&mut queued).await,
        "the charge is pending while the rival holds the write lock"
    );
    drop(queued);
    sqlx::query("COMMIT")
        .execute(&mut rival)
        .await
        .expect("rival releases the write lock");

    assert_write_lock_is_free(&url).await;
    let next = charge_at(&store, &tenant.id, &key, window, RATE_CAP, now()).await;
    assert_eq!(
        next.count, 2,
        "the cancelled charge counted nothing, so this is the second charge"
    );
    assert_eq!(next.window_end, first.window_end, "in the same window");
}

/// Poll a purge while a rival holds the write lock, then refresh the window before releasing it.
/// Assert that completion of the purge leaves the refreshed window intact.
#[tokio::test]
async fn sqlite_rate_limit_pending_purge_keeps_the_refreshed_window() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("open SQLite store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let key = bucket("ip", "192.0.2.40");
    let window = Duration::minutes(15);
    let first = charge_at(&store, &tenant.id, &key, window, RATE_CAP, now()).await;

    let expired_at = first.window_end + Duration::seconds(1);
    let clock = MovableClock::at(expired_at);
    let rate_clock = clock.rate_clock();
    let mut rival = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut rival)
        .await
        .expect("rival takes the write lock");
    let mut purge = Box::pin(store.delete_expired_rate_limits(&tenant.id, &rate_clock, 100));
    assert!(
        first_poll_is_pending(&mut purge).await,
        "the purge is pending while the rival holds the write lock"
    );

    let refreshed_end = expired_at + window;
    sqlx::query(
        "UPDATE rate_limits SET window_end = ?1, count = 1 \
         WHERE tenant_id = ?2 AND scope = 'ip' AND bucket = ?3",
    )
    .bind(sqlite_timestamp_text(refreshed_end))
    .bind(tenant.id.0.to_string())
    .bind(key.key())
    .execute(&mut rival)
    .await
    .expect("rival starts a new window");
    sqlx::query("COMMIT")
        .execute(&mut rival)
        .await
        .expect("rival releases the write lock");

    let removed = purge.await.expect("purge");
    assert_eq!(removed, 0, "the purge deletes no refreshed window");
    let next = charge_at(&store, &tenant.id, &key, window, RATE_CAP, expired_at).await;
    assert_eq!(next.count, 2, "the refreshed window kept its count");
    assert_eq!(next.window_end, refreshed_end, "and its end");
}

/// Purge against a row a charge holds. PostgreSQL cleanup skips a locked row rather than waiting for it,
/// so the purge finishes at once and deletes nothing. A live window refreshed under that lock survives.
#[tokio::test]
async fn postgres_rate_limit_purge_skips_a_row_a_charge_holds() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL rate-limit purge test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone())
            .await
            .expect("open PostgreSQL store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let key = bucket("ip", "192.0.2.50");
    let window = Duration::minutes(15);
    let first = charge_at(&store, &tenant.id, &key, window, RATE_CAP, now()).await;

    let expired_at = first.window_end + Duration::seconds(1);
    let clock = MovableClock::at(expired_at);
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query(
        "SELECT 1 FROM rate_limits WHERE tenant_id = $1 AND scope = $2 AND bucket = $3 FOR UPDATE",
    )
    .bind(tenant.id.0)
    .bind(key.scope())
    .bind(key.key())
    .execute(&mut *rival_tx)
    .await
    .expect("rival locks the expired row, as a charge would");

    let removed = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        store.delete_expired_rate_limits(&tenant.id, &clock.rate_clock(), 100),
    )
    .await
    .expect("the purge must skip a locked row, not wait for it")
    .expect("purge");
    assert_eq!(removed, 0, "a row another transaction holds is skipped");

    let refreshed_end = expired_at + window;
    sqlx::query(
        "UPDATE rate_limits SET window_end = $4, count = 1 \
         WHERE tenant_id = $1 AND scope = $2 AND bucket = $3",
    )
    .bind(tenant.id.0)
    .bind(key.scope())
    .bind(key.key())
    .bind(refreshed_end)
    .execute(&mut *rival_tx)
    .await
    .expect("the locked row is refreshed");
    rival_tx.commit().await.expect("release the row");

    let next = charge_at(&store, &tenant.id, &key, window, RATE_CAP, expired_at).await;
    assert_eq!(next.count, 2, "the refreshed window kept its count");
    assert_eq!(next.window_end, refreshed_end, "and its end");
}

/// Every existing table's rows as text, sorted per table, for the upgrade tests. `rate_limits` is new
/// in 0011 and the migration ledger is checked separately, so both are left out.
/// The columns migration 0015 adds, as (table, column, SQLite expression, PostgreSQL expression). The expression is
/// the value a row that predates the column reads as. A snapshot of a schema without the column projects it, so the
/// before and after snapshots list the same columns. A snapshot of a schema that has the column reads the column.
const MIGRATION_0015_COLUMNS: [(&str, &str, &str, &str); 3] = [
    (
        "clients",
        "id_token_signed_response_alg",
        "'ES256'",
        "'ES256'::text",
    ),
    ("signing_keys", "activate_at", "NULL", "NULL::timestamptz"),
    ("signing_keys", "sealed_public_jwk", "NULL", "NULL::bytea"),
];

/// The columns migration 0017 adds, in the same form as [`MIGRATION_0015_COLUMNS`]. Both are NULL in every row the
/// upgrade keeps.
const MIGRATION_0017_COLUMNS: [(&str, &str, &str, &str); 2] = [
    ("tenants", "issuer_epoch", "NULL", "NULL::uuid"),
    ("users", "passkeys_retired_at", "NULL", "NULL::timestamptz"),
];

pub(super) async fn sqlite_table_snapshot(
    conn: &mut sqlx::SqliteConnection,
) -> std::collections::BTreeMap<String, Vec<String>> {
    use sqlx::Row;
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' \
         AND name NOT LIKE '_sqlx%' AND name <> 'rate_limits'",
    )
    .fetch_all(&mut *conn)
    .await
    .expect("list tables");
    let mut snapshot = std::collections::BTreeMap::new();
    for name in names {
        let columns: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT name FROM pragma_table_info('{name}') WHERE name <> 'target_client_id' ORDER BY cid")))
            .fetch_all(&mut *conn).await.expect("list columns");
        if name == "clients" {
            let has_target: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pragma_table_info('clients') WHERE name = 'target_client_id'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("inspect clients");
            if has_target == 1 {
                let nonnull: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM clients WHERE target_client_id IS NOT NULL",
                )
                .fetch_one(&mut *conn)
                .await
                .expect("inspect target defaults");
                assert_eq!(nonnull, 0);
            }
        }
        let mut items: Vec<String> = columns.iter().map(|c| format!("\"{c}\"")).collect();
        for (table, column, sqlite, _) in MIGRATION_0015_COLUMNS
            .into_iter()
            .chain(MIGRATION_0017_COLUMNS)
        {
            if table == name.as_str() && !columns.iter().any(|c| c == column) {
                items.push(format!("{sqlite} AS \"{column}\""));
            }
        }
        let projection = items.join(", ");
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {projection} FROM \"{name}\""
        )))
        .fetch_all(&mut *conn)
        .await
        .expect("read a table");
        let mut cells: Vec<String> = rows
            .iter()
            .map(|row| {
                (0..row.len())
                    .map(|index| {
                        if let Ok(text) = row.try_get::<Option<String>, _>(index) {
                            format!("{text:?}")
                        } else if let Ok(number) = row.try_get::<Option<i64>, _>(index) {
                            format!("{number:?}")
                        } else {
                            format!("{:?}", row.try_get::<Option<Vec<u8>>, _>(index))
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("|")
            })
            .collect();
        cells.sort();
        snapshot.insert(name, cells);
    }
    snapshot
}

/// The PostgreSQL counterpart of [`sqlite_table_snapshot`], each row as its JSON text.
pub(super) async fn postgres_table_snapshot(
    conn: &mut PgConnection,
) -> std::collections::BTreeMap<String, Vec<String>> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables \
         WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' \
         AND table_name NOT IN ('_sqlx_migrations', 'rate_limits')",
    )
    .fetch_all(&mut *conn)
    .await
    .expect("list tables");
    let mut snapshot = std::collections::BTreeMap::new();
    for name in names {
        let columns: Vec<String> = sqlx::query_scalar("SELECT column_name::text FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name <> 'target_client_id' ORDER BY ordinal_position")
            .bind(&name).fetch_all(&mut *conn).await.expect("list columns");
        if name == "clients" {
            let has_target: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'clients' AND column_name = 'target_client_id'").fetch_one(&mut *conn).await.expect("inspect clients");
            if has_target == 1 {
                let nonnull: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM clients WHERE target_client_id IS NOT NULL",
                )
                .fetch_one(&mut *conn)
                .await
                .expect("inspect target defaults");
                assert_eq!(nonnull, 0);
            }
        }
        let mut items: Vec<String> = columns.iter().map(|c| format!("\"{c}\"")).collect();
        for (table, column, _, postgres) in MIGRATION_0015_COLUMNS
            .into_iter()
            .chain(MIGRATION_0017_COLUMNS)
        {
            if table == name.as_str() && !columns.iter().any(|c| c == column) {
                items.push(format!("{postgres} AS \"{column}\""));
            }
        }
        let projection = items.join(", ");
        let mut rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT row_to_json(t)::text FROM (SELECT {projection} FROM \"{name}\") AS t"
        )))
        .fetch_all(&mut *conn)
        .await
        .expect("read a table");
        rows.sort();
        snapshot.insert(name, rows);
    }
    snapshot
}

/// Migration 0013 adds `device_grants`, which the pre-upgrade snapshot cannot hold. The upgrade must leave it
/// empty, and it is removed from the post-upgrade snapshot here so the remaining tables are compared exactly.
/// The built-in `hatid-cli` fixture row has `grant_types_json = '[]'`, so the 0013 widening does not touch it.
pub(super) fn expect_new_device_grants(
    after: &mut std::collections::BTreeMap<String, Vec<String>>,
) {
    assert!(
        after.remove("service_token_revocations") == Some(Vec::new()),
        "service revocations start empty"
    );
    assert_eq!(
        after.remove("device_grants"),
        Some(Vec::new()),
        "device_grants is the table migration 0013 adds, and it starts empty"
    );
}

/// Migration 0016 adds `password_credentials`, which a snapshot from before 0016 cannot hold. The upgrade must leave
/// it empty, and it is removed from the post-upgrade snapshot here so the remaining tables are compared exactly.
/// `user_factors` is a view, so the table snapshots do not list it.
pub(super) fn expect_new_password_credentials(
    after: &mut std::collections::BTreeMap<String, Vec<String>>,
) {
    assert_eq!(
        after.remove("password_credentials"),
        Some(Vec::new()),
        "password_credentials is the table migration 0016 adds, and it starts empty"
    );
}

/// Populates a 0010 SQLite database with one representative row in each table the upgrade must keep.
pub(super) async fn sqlite_0010_population(
    pool: &sqlx::SqlitePool,
    tenant: &TenantId,
    alice: &UserId,
) {
    let (t, u) = (tenant.0.to_string(), alice.0.to_string());
    let (created, later) = (
        "2026-12-20T00:00:00.000000000Z",
        "2026-12-21T00:00:00.000000000Z",
    );
    sqlx::query("INSERT INTO tenants (id, slug, issuer, created_at) VALUES (?1, 'default', 'https://issuer.example.test', ?2)")
        .bind(&t).bind(created).execute(pool).await.expect("tenant");
    sqlx::query(
        "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES (?1, ?2, 'user', ?3)",
    )
    .bind(&u)
    .bind(&t)
    .bind(created)
    .execute(pool)
    .await
    .expect("principal");
    sqlx::query(
        "INSERT INTO users (id, tenant_id, username, created_at) VALUES (?1, ?2, 'alice', ?3)",
    )
    .bind(&u)
    .bind(&t)
    .bind(created)
    .execute(pool)
    .await
    .expect("user");
    sqlx::query("INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent) VALUES ('hatid-cli', ?1, 'CLI', 'public', NULL, '[]', '[]', '[]', 0)")
        .bind(&t).execute(pool).await.expect("client");
    sqlx::query("INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at, public_id) VALUES (?1, ?2, ?3, ?4, ?5, ?6)")
        .bind(hash_secret("legacy-session").as_str()).bind(&t).bind(&u).bind(created).bind(later).bind(Uuid::new_v4().to_string())
        .execute(pool).await.expect("session");
    sqlx::query("INSERT INTO passkeys (id, tenant_id, user_id, credential_id, passkey_json, name, created_at, last_used_at) VALUES ('pk-legacy', ?1, ?2, 'cred-legacy', '{\"legacy\":true}', 'Laptop', ?3, NULL)")
        .bind(&t).bind(&u).bind(created).execute(pool).await.expect("passkey");
    sqlx::query("INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, scope, auth_time, expires_at, revoked_at, family_id) VALUES (?1, ?2, 'hatid-cli', ?3, 'openid', ?4, ?5, NULL, ?6)")
        .bind(hash_secret("legacy-refresh").as_str()).bind(&t).bind(&u).bind(created).bind(later).bind(format!("family-{t}"))
        .execute(pool).await.expect("refresh token");
    sqlx::query("INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, code_challenge, auth_time, expires_at, used_at) VALUES (?1, ?2, 'hatid-cli', ?3, 'https://app.example.test/cb', 'openid', 'n-1', NULL, ?4, ?5, NULL)")
        .bind(hash_secret("legacy-code").as_str()).bind(&t).bind(&u).bind(created).bind(later)
        .execute(pool).await.expect("auth code");
    sqlx::query("INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) VALUES ('audit-legacy', ?1, ?2, ?3, 'user.create', '{\"n\":1}')")
        .bind(&t).bind(created).bind(&u).execute(pool).await.expect("audit event");
    sqlx::query("INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, created_at, retired_at) VALUES ('kid-legacy', ?1, 'EdDSA', x'0102', '{\"kid\":\"kid-legacy\"}', ?2, NULL)")
        .bind(&t).bind(created).execute(pool).await.expect("signing key");
}

/// Populates a 0010 PostgreSQL database with the same representative rows as the SQLite fixture.
pub(super) async fn postgres_0010_population(
    pool: &sqlx::PgPool,
    tenant: &TenantId,
    alice: &UserId,
) {
    let t = tenant.0;
    let u = alice.0;
    sqlx::query("INSERT INTO tenants (id, slug, issuer, created_at) VALUES ($1, 'default', 'https://issuer.example.test', now())")
        .bind(t).execute(pool).await.expect("tenant");
    sqlx::query(
        "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES ($1, $2, 'user', now())",
    )
    .bind(u)
    .bind(t)
    .execute(pool)
    .await
    .expect("principal");
    sqlx::query(
        "INSERT INTO users (id, tenant_id, username, created_at) VALUES ($1, $2, 'alice', now())",
    )
    .bind(u)
    .bind(t)
    .execute(pool)
    .await
    .expect("user");
    sqlx::query("INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent) VALUES ('hatid-cli', $1, 'CLI', 'public', NULL, '[]', '[]', '[]', FALSE)")
        .bind(t).execute(pool).await.expect("client");
    sqlx::query("INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at, public_id) VALUES ($1, $2, $3, now(), now() + interval '1 hour', $4)")
        .bind(hash_secret("legacy-session").as_str()).bind(t).bind(u).bind(Uuid::new_v4()).execute(pool).await.expect("session");
    sqlx::query("INSERT INTO passkeys (id, tenant_id, user_id, credential_id, passkey_json, name, created_at, last_used_at) VALUES ($1, $2, $3, 'cred-legacy', '{\"legacy\":true}', 'Laptop', now(), NULL)")
        .bind(Uuid::new_v4()).bind(t).bind(u).execute(pool).await.expect("passkey");
    sqlx::query("INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, scope, auth_time, expires_at, revoked_at, family_id) VALUES ($1, $2, 'hatid-cli', $3, 'openid', now(), now() + interval '1 day', NULL, $4)")
        .bind(hash_secret("legacy-refresh").as_str()).bind(t).bind(u).bind(format!("family-{t}")).execute(pool).await.expect("refresh token");
    sqlx::query("INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, code_challenge, auth_time, expires_at, used_at) VALUES ($1, $2, 'hatid-cli', $3, 'https://app.example.test/cb', 'openid', 'n-1', NULL, now(), now() + interval '1 minute', NULL)")
        .bind(hash_secret("legacy-code").as_str()).bind(t).bind(u).execute(pool).await.expect("auth code");
    sqlx::query("INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) VALUES ($1, $2, now(), $3, 'user.create', '{\"n\":1}')")
        .bind(Uuid::new_v4()).bind(t).bind(u).execute(pool).await.expect("audit event");
    sqlx::query("INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, created_at, retired_at) VALUES ('kid-legacy', $1, 'EdDSA', '\\x0102'::bytea, '{\"kid\":\"kid-legacy\"}', now(), NULL)")
        .bind(t).execute(pool).await.expect("signing key");
}

/// The tables that the 0010 population must have filled, so an empty snapshot cannot pass by accident.
pub(super) const UPGRADE_FIXTURE_TABLES: [&str; 9] = [
    "tenants",
    "principals",
    "users",
    "clients",
    "sessions",
    "passkeys",
    "refresh_tokens",
    "auth_codes",
    "audit_events",
];

/// Migration 0011 on a populated 0010 SQLite database. Every existing table keeps the exact rows it had
/// before the migration, the rate-limit table starts empty, version 11 is recorded once, and the
/// limiter works after the upgrade.
#[tokio::test]
async fn sqlite_0011_upgrade_keeps_populated_rows_and_adds_rate_limits() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let options = sqlx::sqlite::SqliteConnectOptions::from_str(&url)
        .expect("valid SQLite URL")
        .foreign_keys(true);
    let legacy = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect");
    sqlx::migrate!("migrations/sqlite")
        .run_to(10, &legacy)
        .await
        .expect("migrate to 0010");
    let (tenant, alice) = (TenantId(Uuid::new_v4()), UserId(Uuid::new_v4()));
    sqlite_0010_population(&legacy, &tenant, &alice).await;
    let mut inspect = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("inspection connection");
    let before = sqlite_table_snapshot(&mut inspect).await;
    legacy.close().await;
    for table in UPGRADE_FIXTURE_TABLES {
        assert_eq!(
            before[table].len(),
            1,
            "{table} is populated before the upgrade"
        );
    }

    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("upgrade to 0011"),
    );
    let mut inspect = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("inspection connection");
    let mut after = sqlite_table_snapshot(&mut inspect).await;
    expect_new_device_grants(&mut after);
    expect_new_password_credentials(&mut after);
    assert_eq!(
        after, before,
        "every existing row keeps its exact values across the upgrade"
    );
    let limits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rate_limits")
        .fetch_one(&mut inspect)
        .await
        .expect("rate_limits");
    assert_eq!(limits, 0, "the new table starts empty");
    let recorded: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 11")
            .fetch_one(&mut inspect)
            .await
            .expect("count migration 0011");
    assert_eq!(recorded, 1, "migration 0011 is recorded once");

    let charge = charge_at(
        &store,
        &tenant,
        &bucket("ip", "192.0.2.60"),
        Duration::minutes(15),
        RATE_CAP,
        now(),
    )
    .await;
    assert_eq!(charge.count, 1, "the limiter works after the upgrade");
}

/// Migration 0011 on a populated 0010 PostgreSQL database, with the same exact-snapshot checks.
#[tokio::test]
async fn postgres_0011_upgrade_keeps_populated_rows_and_adds_rate_limits() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL upgrade test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let (tenant, alice) = (TenantId(Uuid::new_v4()), UserId(Uuid::new_v4()));
    let legacy = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("connect");
    sqlx::migrate!("migrations/postgres")
        .run_to(10, &legacy)
        .await
        .expect("migrate to 0010");
    postgres_0010_population(&legacy, &tenant, &alice).await;
    let mut inspect = PgConnection::connect_with(&options)
        .await
        .expect("inspection connection");
    let before = postgres_table_snapshot(&mut inspect).await;
    legacy.close().await;
    for table in UPGRADE_FIXTURE_TABLES {
        assert_eq!(
            before[table].len(),
            1,
            "{table} is populated before the upgrade"
        );
    }

    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone())
            .await
            .expect("upgrade to 0011"),
    );
    let mut inspect = PgConnection::connect_with(&options)
        .await
        .expect("inspection connection");
    let mut after = postgres_table_snapshot(&mut inspect).await;
    expect_new_device_grants(&mut after);
    expect_new_password_credentials(&mut after);
    assert_eq!(
        after, before,
        "every existing row keeps its exact values across the upgrade"
    );
    let limits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rate_limits")
        .fetch_one(&mut inspect)
        .await
        .expect("rate_limits");
    assert_eq!(limits, 0, "the new table starts empty");
    let recorded: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 11")
            .fetch_one(&mut inspect)
            .await
            .expect("count migration 0011");
    assert_eq!(recorded, 1, "migration 0011 is recorded once");

    let charge = charge_at(
        &store,
        &tenant,
        &bucket("ip", "192.0.2.61"),
        Duration::minutes(15),
        RATE_CAP,
        now(),
    )
    .await;
    assert_eq!(charge.count, 1, "the limiter works after the upgrade");
}

/// The first-key insert must not inherit a REPEATABLE READ default from the session. Under that
/// level its snapshot can predate a rival's commit, and it would then add a second initial key.
#[tokio::test]
async fn postgres_first_key_insert_ignores_a_repeatable_read_default() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL isolation test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([
            ("search_path", schema.as_str()),
            ("default_transaction_isolation", "repeatable read"),
        ]);
    // The store owns its pool, so the racing insert's backend is found by this application name,
    // which only the store's connections carry in this test.
    let racer_app = format!("hatid-racer-{}", Uuid::new_v4().simple());
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone().application_name(&racer_app))
            .await
            .expect("open PostgreSQL store"),
    );
    let tenant = new_tenant(&store, "default").await;

    // A rival holds the tenant's first-key lock, has inserted its key, and has not committed. An
    // observer on its own autocommit connection watches the racing insert from outside.
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let rival_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut rival)
        .await
        .expect("rival backend pid");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(tenant.id.0.to_string())
        .execute(&mut *rival_tx)
        .await
        .expect("rival takes the lock");
    let rival_key = signing_key(&tenant.id, "kid-rival");
    sqlx::query(
        "INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, \
         created_at, retired_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(rival_key.kid)
    .bind(rival_key.tenant_id.0)
    .bind(rival_key.alg)
    .bind(rival_key.sealed_private_key)
    .bind(rival_key.public_jwk_json)
    .bind(rival_key.created_at)
    .bind(rival_key.retired_at)
    .execute(&mut *rival_tx)
    .await
    .expect("rival inserts its key");

    let racer = {
        let store = store.clone();
        let ours = signing_key(&tenant.id, "kid-ours");
        let audit = key_create_audit("kid-ours");
        tokio::spawn(async move { store.add_signing_key_if_none(ours, audit).await })
    };
    // Commit only once the racing insert's backend is blocked by the rival's backend.
    let mut queued = false;
    for _ in 0..5_000 {
        let blocked: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_stat_activity \
             WHERE application_name = $1 AND wait_event_type = 'Lock' \
             AND $2 = ANY(pg_blocking_pids(pid))",
        )
        .bind(&racer_app)
        .bind(rival_pid)
        .fetch_one(&mut observer)
        .await
        .expect("read activity");
        if blocked > 0 {
            queued = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(queued, "the racing insert never waited on the rival's lock");
    rival_tx.commit().await.expect("commit rival");

    let inserted = racer.await.expect("racer task").expect("store insert");
    assert!(!inserted, "a key already exists, so no second initial key");
    let keys = store
        .active_signing_keys(&tenant.id)
        .await
        .expect("list keys");
    let kids: Vec<&str> = keys.iter().map(|key| key.kid.as_str()).collect();
    assert_eq!(kids, ["kid-rival"]);
    assert!(
        key_create_events(&store, &tenant.id).await.is_empty(),
        "the loser of the race writes no event"
    );
}

/// Polls until at least `count` of the racing connections in `app` wait on a lock, so the test can
/// release the rival only once every racer is queued behind it.
pub(super) async fn wait_for_lock_waiters(observer: &mut PgConnection, app: &str, count: i64) {
    for _ in 0..5_000 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_stat_activity \
             WHERE application_name = $1 AND wait_event_type = 'Lock'",
        )
        .bind(app)
        .fetch_one(&mut *observer)
        .await
        .expect("read activity");
        if waiting >= count {
            return;
        }
        tokio::task::yield_now().await;
    }
    let activity: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT application_name, state, wait_event_type FROM pg_stat_activity WHERE datname = current_database()",
    )
    .fetch_all(&mut *observer)
    .await
    .expect("activity");
    panic!("the racing requests never queued behind the rival: {activity:?}");
}

/// A rotation and a replay of the same family run at once, and the replay queues behind the rotation's
/// family lock. Under READ COMMITTED each statement sees what committed before it started, so the
/// replay must start its family scan only after the rotation's successor has committed. Otherwise the
/// successor survives the revocation.
#[tokio::test]
async fn postgres_replay_and_rotation_serialize_on_the_family() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL family race test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let app = format!("hatid-family-{}", Uuid::new_v4().simple());
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone().application_name(&app))
            .await
            .expect("open PostgreSQL store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    store
        .create_refresh_token(refresh_token(&tenant.id, &user.id, "race-a"))
        .await
        .expect("create token A");
    let a = stored_refresh(&store, &tenant.id, "race-a").await;
    store
        .rotate_refresh_token(
            &tenant.id,
            &hash_secret("race-a"),
            refresh_check("hatid-cli"),
            Some(continuation(&a, "race-b")),
            issued_audit(&user.id),
        )
        .await
        .expect("rotate A to B")
        .expect("A rotates");
    let b = stored_refresh(&store, &tenant.id, "race-b").await;

    // The rival holds B's row, so the rotation of B queues behind it.
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT token_hash FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE")
        .bind(b.token_hash.as_str())
        .fetch_one(&mut *rival_tx)
        .await
        .expect("rival locks B");

    let rotation = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user_id = user.id.clone();
        let successor = continuation(&b, "race-c");
        tokio::spawn(async move {
            store
                .rotate_refresh_token(
                    &tenant_id,
                    &hash_secret("race-b"),
                    refresh_check("hatid-cli"),
                    Some(successor),
                    issued_audit(&user_id),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    let replay = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        tokio::spawn(async move {
            store
                .replay_refresh_token(
                    &tenant_id,
                    &hash_secret("race-a"),
                    refresh_check("hatid-cli"),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 2).await;
    rival_tx.commit().await.expect("release B");

    let rotated = rotation.await.expect("join rotation").expect("rotate B");
    assert!(rotated.is_some(), "the rotation of B wins the race");
    let revoked = replay.await.expect("join replay").expect("replay A");
    assert!(revoked, "the replay of A revokes the family, including C");
    for raw in ["race-b", "race-c"] {
        assert!(
            store
                .peek_refresh_token(&tenant.id, &hash_secret(raw))
                .await
                .expect("peek")
                .is_none(),
            "{raw} is not current once the family is revoked"
        );
    }
}

/// The code expires while its redemption waits for the row lock. The redemption's clock was read before
/// the wait, so the expiry must be checked again under the lock, and the code must not be spent.
#[tokio::test]
async fn postgres_code_expiry_is_rechecked_after_waiting_for_the_row_lock() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL code expiry test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let app = format!("hatid-code-{}", Uuid::new_v4().simple());
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone().application_name(&app))
            .await
            .expect("open PostgreSQL store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    let hash = hash_secret("code-expiring-pg");
    store
        .create_auth_code(AuthCodeRow {
            session_public_id: None,
            code_hash: hash.clone(),
            tenant_id: tenant.id.clone(),
            client_id: "hatid-cli".to_owned(),
            user_id: user.id.clone(),
            redirect_uri: REDIRECT.to_owned(),
            scope: "openid".to_owned(),
            nonce: None,
            code_challenge: None,
            auth_time: now(),
            expires_at: now() + Duration::seconds(1),
            used_at: None,
        })
        .await
        .expect("create code");

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT code_hash FROM auth_codes WHERE code_hash = $1 FOR UPDATE")
        .bind(hash.as_str())
        .fetch_one(&mut *rival_tx)
        .await
        .expect("rival locks the code");

    let redeem_task = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user_id = user.id.clone();
        let hash = hash.clone();
        tokio::spawn(async move {
            store
                .redeem_auth_code(
                    &tenant_id,
                    &hash,
                    CodeBinding {
                        client_id: "hatid-cli",
                        grant: "authorization_code",
                        secret_hash: None,
                        redirect_uri: REDIRECT,
                        challenge: None,
                    },
                    None,
                    issued_audit(&user_id),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    // Hold the lock past the code's one-second life.
    tokio::time::sleep(std::time::Duration::from_millis(1_300)).await;
    rival_tx.commit().await.expect("release the code");

    let outcome = redeem_task.await.expect("join").expect("redeem");
    assert!(
        outcome.is_none(),
        "a code that expired while the redemption waited for its row lock is not spent"
    );
    let spent_at: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT used_at FROM auth_codes WHERE code_hash = $1")
            .bind(hash.as_str())
            .fetch_one(&mut observer)
            .await
            .expect("read the code");
    assert!(spent_at.is_none(), "the refused code is not marked used");
}

/// The session ends while a code issue waits for the client's row lock. The session was read before the
/// wait, so it must be checked again once the client is locked, and no code may be stored for the ended
/// session. The control is the same issue with a live session and no rival, which stores its code.
#[tokio::test]
async fn postgres_session_expiry_is_rechecked_after_waiting_for_the_client_lock() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL session expiry test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let app = format!("hatid-session-{}", Uuid::new_v4().simple());
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone().application_name(&app))
            .await
            .expect("open PostgreSQL store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;

    let code_for = |raw: &str| AuthCodeRow {
        session_public_id: None,
        code_hash: hash_secret(raw),
        tenant_id: tenant.id.clone(),
        client_id: "hatid-cli".to_owned(),
        user_id: user.id.clone(),
        redirect_uri: REDIRECT.to_owned(),
        scope: "openid".to_owned(),
        nonce: None,
        code_challenge: None,
        auth_time: now(),
        expires_at: now() + Duration::minutes(1),
        used_at: None,
    };
    let session_hash = hash_secret("session-expiring-pg");
    let expires_at = now() + Duration::milliseconds(1_500);
    store
        .create_session(SessionRow {
            id_hash: session_hash.clone(),
            tenant_id: tenant.id.clone(),
            user_id: user.id.clone(),
            created_at: now(),
            expires_at,
        })
        .await
        .expect("create session");

    let control = store
        .create_auth_code_for_session(code_for("code-live-pg"), &session_hash)
        .await
        .expect("control issue");
    assert!(control, "a live session with no rival stores its code");

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT id FROM clients WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(tenant.id.0)
        .bind("hatid-cli")
        .fetch_one(&mut *rival_tx)
        .await
        .expect("rival locks the client");

    let raced = code_for("code-raced-pg");
    let raced_hash = raced.code_hash.clone();
    let issue_task = {
        let store = store.clone();
        let session_hash = session_hash.clone();
        tokio::spawn(async move {
            store
                .create_auth_code_for_session(raced, &session_hash)
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    assert!(
        now() < expires_at,
        "the session must still be live when the issue reaches the client lock"
    );
    // Hold the client lock until the session's own deadline has passed.
    let until_expired = (expires_at - now()).max(Duration::ZERO) + Duration::milliseconds(200);
    tokio::time::sleep(std::time::Duration::try_from(until_expired).expect("a non-negative wait"))
        .await;
    rival_tx.commit().await.expect("release the client");

    let issued = issue_task.await.expect("join").expect("issue");
    assert!(
        !issued,
        "a session that expired while the issue waited for the client lock stores no code"
    );
    let stored_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM auth_codes WHERE code_hash = $1")
            .bind(raced_hash.as_str())
            .fetch_one(&mut observer)
            .await
            .expect("count the code");
    assert_eq!(stored_rows, 0, "the refused code is not stored");
}

/// Seeds a version 3 PostgreSQL schema with the parents and legacy rows the family backfill groups.
/// `tenant` and `user` are the IDs the rows reference.
async fn seed_legacy_rows_pg(conn: &mut PgConnection, tenant: Uuid, user: Uuid) {
    let auth_time = OffsetDateTime::from_unix_timestamp(1_767_225_600).expect("timestamp");
    // Legacy rows keep their parents, so the seeded parents are real rows.
    sqlx::query("INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) VALUES ($1, 'default', 'https://issuer.example', FALSE, $2)")
        .bind(tenant)
        .bind(auth_time)
        .execute(&mut *conn)
        .await
        .expect("tenant");
    sqlx::query(
        "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES ($1, $2, 'user', $3)",
    )
    .bind(user)
    .bind(tenant)
    .bind(auth_time)
    .execute(&mut *conn)
    .await
    .expect("principal");
    sqlx::query("INSERT INTO users (id, tenant_id, username, email_verified, created_at) VALUES ($1, $2, 'alice', FALSE, $3)")
        .bind(user)
        .bind(tenant)
        .bind(auth_time)
        .execute(&mut *conn)
        .await
        .expect("user");
    for client_id in ["hatid-cli", "c", "c:x"] {
        sqlx::query("INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent) VALUES ($1, $2, $1, 'public', NULL, '[]', '[]', '[]', FALSE)")
            .bind(client_id)
            .bind(tenant)
            .execute(&mut *conn)
            .await
            .expect("client");
    }
    let rows = [
        ("legacy-1", "hatid-cli", "openid offline_access", true),
        ("legacy-2", "hatid-cli", "openid offline_access", false),
        ("legacy-3", "hatid-cli", "openid", false),
        ("legacy-5", "c", "x:y", false),
        ("legacy-6", "c:x", "y", false),
    ];
    for (raw, client_id, scope, rotated) in rows {
        sqlx::query(
            "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, scope, \
             auth_time, expires_at, revoked_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(hash_secret(raw).as_str())
        .bind(tenant)
        .bind(client_id)
        .bind(user)
        .bind(scope)
        .bind(auth_time)
        .bind(auth_time + Duration::days(30))
        .bind(rotated.then_some(auth_time + Duration::hours(1)))
        .execute(&mut *conn)
        .await
        .expect("legacy refresh row");
    }
}

/// A binary from before `family_id` inserts refresh rows without it. On a migrated database that
/// insert must fail and store nothing, and so must an update that blanks a family.
#[tokio::test]
async fn postgres_old_writer_cannot_store_a_refresh_row_without_a_family() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL old-writer test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let tenant = Uuid::new_v4();
    let user = Uuid::new_v4();
    {
        let pool = sqlx::PgPool::connect_with(options.clone())
            .await
            .expect("connect");
        sqlx::migrate!("migrations/postgres")
            .run_to(3, &pool)
            .await
            .expect("migrate to version 3");
        let mut conn = pool.acquire().await.expect("acquire");
        seed_legacy_rows_pg(&mut conn, tenant, user).await;
        drop(conn);
        pool.close().await;
    }
    let store = super::postgres::PgStore::connect_with(options.clone())
        .await
        .expect("migrate to version 4");
    drop(store);
    let mut conn = PgConnection::connect_with(&options)
        .await
        .expect("connection");

    // The column list an old binary uses: no family_id and no rotated_at.
    let inserted = sqlx::query(
        "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, scope, \
         auth_time, expires_at, revoked_at) VALUES ('old-writer', $1, 'hatid-cli', $2, \
         'openid', now(), now() + interval '1 day', NULL)",
    )
    .bind(tenant)
    .bind(user)
    .execute(&mut conn)
    .await;
    let err = inserted.expect_err("an old writer's insert must be rejected");
    assert!(err.to_string().contains("family_id"), "{err}");
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE token_hash = 'old-writer'")
            .fetch_one(&mut conn)
            .await
            .expect("count the old writer's row");
    assert_eq!(stored, 0, "the rejected insert persists nothing");

    let blanked = sqlx::query("UPDATE refresh_tokens SET family_id = '' WHERE token_hash = $1")
        .bind(hash_secret("legacy-1").as_str().to_owned())
        .execute(&mut conn)
        .await;
    let err = blanked.expect_err("a family cannot be blanked");
    assert!(err.to_string().contains("family_id"), "{err}");
}

/// Legacy rows are grouped by their exact tuple, so a PostgreSQL migration of rows that would collide
/// when joined with a separator stays in separate families, and rotated rows are marked rotated.
#[tokio::test]
async fn postgres_legacy_refresh_rows_are_grouped_by_their_exact_tuple() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL legacy migration test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    {
        let pool = sqlx::PgPool::connect_with(options.clone())
            .await
            .expect("connect");
        sqlx::migrate!("migrations/postgres")
            .run_to(3, &pool)
            .await
            .expect("migrate to version 3");
        // Foreign keys are not checked for this session, so the rows need no parents. The migration
        // reads only their columns.
        let mut conn = pool.acquire().await.expect("acquire");
        let tenant = Uuid::new_v4();
        let user = Uuid::new_v4();
        seed_legacy_rows_pg(&mut conn, tenant, user).await;
        drop(conn);
        pool.close().await;
    }

    let store = super::postgres::PgStore::connect_with(options.clone())
        .await
        .expect("migrate to version 4");
    drop(store);
    let mut reader = PgConnection::connect_with(&options)
        .await
        .expect("reader connection");
    let family = |raw: &'static str| {
        let hash = hash_secret(raw);
        let options = options.clone();
        async move {
            let mut conn = PgConnection::connect_with(&options)
                .await
                .expect("reader connection");
            sqlx::query_scalar::<_, String>(
                "SELECT family_id FROM refresh_tokens WHERE token_hash = $1",
            )
            .bind(hash.as_str().to_owned())
            .fetch_one(&mut conn)
            .await
            .expect("family")
        }
    };
    let one = family("legacy-1").await;
    assert_eq!(
        one,
        family("legacy-2").await,
        "a tuple's rows share a family"
    );
    assert!(one.starts_with("legacy:"), "{one}");
    assert_ne!(
        one,
        family("legacy-3").await,
        "a different scope is another family"
    );
    assert_ne!(
        family("legacy-5").await,
        family("legacy-6").await,
        "tuples that collide when joined with a separator stay apart"
    );
    let rotated: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT rotated_at FROM refresh_tokens WHERE token_hash = $1")
            .bind(hash_secret("legacy-1").as_str())
            .fetch_one(&mut reader)
            .await
            .expect("rotated_at");
    assert!(rotated.is_some(), "a legacy revoked row is marked rotated");
}

// ---- issue #15: user and group lifecycle -------------------------------------------------------

fn session_row(tenant: &TenantId, user: &UserId, raw: &str) -> SessionRow {
    SessionRow {
        id_hash: hash_secret(raw),
        tenant_id: tenant.clone(),
        user_id: user.clone(),
        created_at: now(),
        expires_at: future(),
    }
}

fn enrollment_for(raw: &str) -> NewEnrollment {
    NewEnrollment {
        token_hash: hash_secret(raw),
        expires_at: future(),
    }
}

/// The authority of an administrator who has never been disabled, so holds the first access generation.
fn authority(admin: &UserId) -> AdminAuthority {
    AdminAuthority {
        session: None,
        access: None,
        admin: admin.clone(),
        access_generation: 0,
    }
}

fn lifecycle_audit(actor: &UserId, action: &str, detail: serde_json::Value) -> AuditEvent {
    AuditEvent {
        actor: Some(actor.clone()),
        action: action.to_owned(),
        detail,
    }
}

/// Adds an enrolled passkey and membership in `hatid-admins` for `user`.
pub(super) async fn make_enrolled_admin(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    credential: &str,
) {
    store
        .add_passkey(tenant, passkey_for(user, credential))
        .await
        .expect("add passkey");
    let admins = store
        .ensure_group(tenant, ADMINS_GROUP)
        .await
        .expect("ensure admins");
    store.add_member(&admins, user).await.expect("add admin");
}

async fn admins_group(store: &DynStore, tenant: &TenantId) -> GroupId {
    store
        .ensure_group(tenant, ADMINS_GROUP)
        .await
        .expect("ensure admins")
}

async fn user_is_enabled(store: &DynStore, tenant: &TenantId, user: &UserId) -> bool {
    store
        .get_user(tenant, user)
        .await
        .expect("get user")
        .expect("the user exists")
        .enabled
}

async fn user_update_changes_details_and_audits_changed_fields_only(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let patch = UserPatch {
        display_name: Some(Some("Alice A".to_owned())),
        email: Some(Some("alice@example.test".to_owned())),
        email_verified: Some(true),
        ..UserPatch::default()
    };
    let audit = lifecycle_audit(
        &root.id,
        "user.update",
        json!({ "user_id": alice.id.to_string(), "fields": ["display_name", "email", "email_verified"] }),
    );
    let UserWrite::Updated(row) = store
        .update_user_audited(&tenant.id, &alice.id, patch, &authority(&root.id), audit)
        .await
        .expect("update")
    else {
        panic!("an existing user takes a valid patch");
    };
    assert_eq!(row.display_name.as_deref(), Some("Alice A"));
    assert_eq!(row.email.as_deref(), Some("alice@example.test"));
    assert!(row.email_verified);
    assert_eq!(row.username, "alice", "the username is kept");
    let events = store.list_audit(&tenant.id).await.expect("list audit");
    let update = events
        .iter()
        .rev()
        .find(|event| event.action == "user.update")
        .expect("the update is audited");
    assert_eq!(
        update.actor.as_ref(),
        Some(&root.id),
        "the actor is the administrator"
    );
    let text = update.detail.to_string();
    assert!(
        !text.contains("alice@example.test"),
        "no email in the audit: {text}"
    );
    assert!(
        text.contains("email_verified"),
        "changed fields are named: {text}"
    );
}

async fn user_update_refuses_verifying_without_an_address(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let refused = store
        .update_user_audited(
            &tenant.id,
            &alice.id,
            UserPatch {
                display_name: Some(Some("Changed".to_owned())),
                email_verified: Some(true),
                ..UserPatch::default()
            },
            &authority(&root.id),
            lifecycle_audit(
                &root.id,
                "user.update",
                json!({ "user_id": alice.id.to_string() }),
            ),
        )
        .await
        .expect("update");
    assert_eq!(refused, UserWrite::VerifiedWithoutEmail);
    let row = store
        .get_user(&tenant.id, &alice.id)
        .await
        .expect("get")
        .expect("alice");
    assert_eq!(row.display_name, None, "a refused patch writes nothing");

    store
        .update_user_audited(
            &tenant.id,
            &alice.id,
            UserPatch {
                email: Some(Some("alice@example.test".to_owned())),
                email_verified: Some(true),
                ..UserPatch::default()
            },
            &authority(&root.id),
            lifecycle_audit(
                &root.id,
                "user.update",
                json!({ "user_id": alice.id.to_string() }),
            ),
        )
        .await
        .expect("set an address");
    let cleared = store
        .update_user_audited(
            &tenant.id,
            &alice.id,
            UserPatch {
                email: Some(None),
                ..UserPatch::default()
            },
            &authority(&root.id),
            lifecycle_audit(
                &root.id,
                "user.update",
                json!({ "user_id": alice.id.to_string() }),
            ),
        )
        .await
        .expect("clear the address");
    let UserWrite::Updated(row) = cleared else {
        panic!("clearing the address is allowed");
    };
    assert_eq!(row.email, None);
    assert!(
        !row.email_verified,
        "clearing the address also clears verification"
    );
}

async fn user_update_username_is_unique_and_writes_nothing_on_clash(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let _alice = new_user_in(&store, &tenant.id, "alice").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    let before = audit_count(&store, &tenant.id, "user.update").await;
    let clash = store
        .update_user_audited(
            &tenant.id,
            &bob.id,
            UserPatch {
                username: Some("alice".to_owned()),
                ..UserPatch::default()
            },
            &authority(&root.id),
            lifecycle_audit(
                &root.id,
                "user.update",
                json!({ "user_id": bob.id.to_string() }),
            ),
        )
        .await
        .expect("update");
    assert_eq!(clash, UserWrite::UsernameTaken);
    let row = store
        .get_user(&tenant.id, &bob.id)
        .await
        .expect("get")
        .expect("bob");
    assert_eq!(row.username, "bob");
    assert_eq!(
        audit_count(&store, &tenant.id, "user.update").await,
        before,
        "no event for the clash"
    );

    let renamed = store
        .update_user_audited(
            &tenant.id,
            &bob.id,
            UserPatch {
                username: Some("robert".to_owned()),
                ..UserPatch::default()
            },
            &authority(&root.id),
            lifecycle_audit(
                &root.id,
                "user.update",
                json!({ "user_id": bob.id.to_string() }),
            ),
        )
        .await
        .expect("rename");
    let UserWrite::Updated(row) = renamed else {
        panic!("a free username is accepted");
    };
    assert_eq!(row.username, "robert");
}

#[expect(
    clippy::too_many_lines,
    reason = "a lifecycle case states each step of one race or sequence in order"
)]
async fn disable_ends_live_state_and_keeps_passkeys(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .add_passkey(&tenant.id, passkey_for(&alice.id, "cred-alice"))
        .await
        .expect("alice's passkey");
    store
        .create_session(session_row(&tenant.id, &alice.id, "session-live"))
        .await
        .expect("session");
    store
        .create_auth_code(auth_code(&tenant.id, &alice.id, "code-live", future()))
        .await
        .expect("code");
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "refresh-live"))
        .await
        .expect("refresh token");
    let reset = store
        .issue_reset(
            &tenant.id,
            &alice.id,
            enrollment_for("reset-live"),
            lifecycle_audit(
                &root.id,
                "user.reset.issue",
                json!({ "user_id": alice.id.to_string() }),
            ),
        )
        .await
        .expect("issue reset");
    assert_eq!(reset, ResetIssue::Issued);

    let before = user_row(&store, &tenant.id, &alice.id).await;
    let outcome = store
        .set_user_enabled_audited(
            &tenant.id,
            &alice.id,
            false,
            &authority(&root.id),
            lifecycle_audit(
                &root.id,
                "user.disable",
                json!({ "user_id": alice.id.to_string() }),
            ),
        )
        .await
        .expect("disable");
    let UserState::Changed(row) = outcome else {
        panic!("an enabled user is disabled: {outcome:?}");
    };
    assert!(!row.enabled);
    assert_eq!(
        row.access_generation,
        before.access_generation + 1,
        "disable bumps the generation"
    );

    assert!(
        store
            .get_session(&tenant.id, &hash_secret("session-live"))
            .await
            .expect("get session")
            .is_none(),
        "the session is deleted"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-live"))
            .await
            .expect("peek code")
            .is_none(),
        "the unused code is spent"
    );
    let refresh = store
        .peek_refresh_token(&tenant.id, &hash_secret("refresh-live"))
        .await
        .expect("peek refresh");
    assert!(
        refresh.is_none_or(|row| row.revoked_at.is_some()),
        "the refresh token is revoked"
    );
    assert!(
        store
            .peek_reset(&tenant.id, &hash_secret("reset-live"))
            .await
            .expect("peek reset")
            .is_none(),
        "the outstanding reset link is dead"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &alice.id)
            .await
            .expect("passkeys")
            .len(),
        1,
        "passkeys are kept for re-enable"
    );
    assert_eq!(audit_count(&store, &tenant.id, "user.disable").await, 1);
}

async fn user_row(store: &DynStore, tenant: &TenantId, user: &UserId) -> UserRow {
    store
        .get_user(tenant, user)
        .await
        .expect("get user")
        .expect("the user exists")
}

#[expect(
    clippy::too_many_lines,
    reason = "a lifecycle case states each step of one race or sequence in order"
)]
async fn disabled_user_cannot_sign_in_enroll_reset_or_redeem(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let passkey = passkey_for(&alice.id, "cred-alice");
    store
        .add_passkey(&tenant.id, passkey.clone())
        .await
        .expect("passkey");
    new_app_client(&store, &tenant.id).await;
    store
        .set_user_enabled_audited(
            &tenant.id,
            &alice.id,
            false,
            &authority(&root.id),
            lifecycle_audit(
                &root.id,
                "user.disable",
                json!({ "user_id": alice.id.to_string() }),
            ),
        )
        .await
        .expect("disable");

    let verified = VerifiedPasskey {
        id: passkey.id,
        passkey_json: passkey.passkey_json.clone(),
    };
    let signed_in = store
        .create_session_with_passkey(
            session_row(&tenant.id, &alice.id, "session-signin"),
            &verified,
            &passkey.passkey_json,
            now(),
            passkey_sign_in_audit(&alice.id),
        )
        .await
        .expect("sign-in");
    assert!(!signed_in, "a disabled user cannot sign in with a passkey");
    let for_passkey = store
        .create_session_for_passkey(
            session_row(&tenant.id, &alice.id, "session-for"),
            passkey.id,
        )
        .await
        .expect("sign-in for passkey");
    assert!(
        !for_passkey,
        "a disabled user gets no session for a passkey"
    );

    // A racing sign-in cannot store a session for a disabled user. Code issue for the session it tried to
    // make therefore finds nothing and gives no code.
    assert_refused_as_disabled(
        store
            .create_session(session_row(&tenant.id, &alice.id, "session-racing"))
            .await,
        "a session",
    );
    let issued = store
        .create_auth_code_for_session(
            auth_code_row(&tenant.id, &alice.id, "code-disabled"),
            &hash_secret("session-racing"),
        )
        .await
        .expect("code issue");
    assert!(!issued, "a disabled user gets no code");

    assert_eq!(
        store
            .issue_enrollment(
                &tenant.id,
                &alice.id,
                enrollment_for("enroll-disabled"),
                lifecycle_audit(&root.id, "user.enrollment.reissue", json!({})),
            )
            .await
            .expect("issue enrollment"),
        EnrollmentIssue::Disabled
    );
    assert_eq!(
        store
            .issue_reset(
                &tenant.id,
                &alice.id,
                enrollment_for("reset-disabled"),
                lifecycle_audit(&root.id, "user.reset.issue", json!({})),
            )
            .await
            .expect("issue reset"),
        ResetIssue::Disabled
    );

    // A code a racing request tries to write is refused, so the redeem below finds nothing to spend.
    // The code is bound to the same client, redirect and challenge as that redeem.
    assert_refused_as_disabled(
        store
            .create_auth_code(AuthCodeRow {
                code_challenge: Some("challenge-1".to_owned()),
                ..auth_code_row(&tenant.id, &alice.id, "code-direct")
            })
            .await,
        "an authorization code",
    );
    let binding = CodeBinding {
        client_id: "app",
        grant: "authorization_code",
        secret_hash: None,
        redirect_uri: "https://app.example/cb",
        challenge: Some("challenge-1"),
    };
    let redeemed = store
        .redeem_auth_code(
            &tenant.id,
            &hash_secret("code-direct"),
            binding,
            None,
            issued_audit(&alice.id),
        )
        .await
        .expect("redeem");
    assert!(redeemed.is_none(), "a disabled user's code does not redeem");
}

async fn reenable_restores_sign_in_but_no_ended_credential(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let passkey = passkey_for(&alice.id, "cred-alice");
    store
        .add_passkey(&tenant.id, passkey.clone())
        .await
        .expect("passkey");
    store
        .create_session(session_row(&tenant.id, &alice.id, "session-old"))
        .await
        .expect("session");
    store
        .create_auth_code(auth_code(&tenant.id, &alice.id, "code-old", future()))
        .await
        .expect("code");
    store
        .issue_reset(
            &tenant.id,
            &alice.id,
            enrollment_for("reset-old"),
            lifecycle_audit(&root.id, "user.reset.issue", json!({})),
        )
        .await
        .expect("reset");
    store
        .set_user_enabled_audited(
            &tenant.id,
            &alice.id,
            false,
            &authority(&root.id),
            lifecycle_audit(&root.id, "user.disable", json!({})),
        )
        .await
        .expect("disable");
    let outcome = store
        .set_user_enabled_audited(
            &tenant.id,
            &alice.id,
            true,
            &authority(&root.id),
            lifecycle_audit(&root.id, "user.enable", json!({})),
        )
        .await
        .expect("enable");
    let UserState::Changed(row) = outcome else {
        panic!("a disabled user is enabled: {outcome:?}");
    };
    assert!(row.enabled);

    assert!(
        store
            .get_session(&tenant.id, &hash_secret("session-old"))
            .await
            .expect("get session")
            .is_none(),
        "the old session stays dead"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-old"))
            .await
            .expect("peek code")
            .is_none(),
        "the old code stays spent"
    );
    assert!(
        store
            .peek_reset(&tenant.id, &hash_secret("reset-old"))
            .await
            .expect("peek reset")
            .is_none(),
        "the old reset link stays dead"
    );
    let passkey_row = store
        .passkeys_for_user(&tenant.id, &alice.id)
        .await
        .expect("passkeys");
    let verified = VerifiedPasskey {
        id: passkey.id,
        passkey_json: passkey_row[0].passkey_json.clone(),
    };
    assert!(
        store
            .create_session_with_passkey(
                session_row(&tenant.id, &alice.id, "session-new"),
                &verified,
                &verified.passkey_json,
                now(),
                passkey_sign_in_audit(&alice.id),
            )
            .await
            .expect("sign in again"),
        "a re-enabled user with the same passkey signs in"
    );
}

async fn disabling_the_last_usable_administrator_is_refused(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let admins = admins_group(&store, &tenant.id).await;

    let removal = store
        .set_membership_audited(
            &tenant.id,
            &admins,
            &root.id,
            false,
            &authority(&root.id),
            lifecycle_audit(&root.id, "group.member.remove", json!({})),
        )
        .await
        .expect("remove");
    assert_eq!(removal, Membership::LastAdministrator);
    let disable = store
        .set_user_enabled_audited(
            &tenant.id,
            &root.id,
            false,
            &authority(&root.id),
            lifecycle_audit(&root.id, "user.disable", json!({})),
        )
        .await
        .expect("disable");
    assert_eq!(disable, UserState::LastAdministrator);
    let delete = store
        .delete_user_audited(
            &tenant.id,
            &root.id,
            &authority(&root.id),
            lifecycle_audit(&root.id, "user.delete", json!({})),
        )
        .await
        .expect("delete");
    assert_eq!(delete, UserDelete::LastAdministrator);
    assert!(
        store
            .is_member(&tenant.id, ADMINS_GROUP, &root.id)
            .await
            .expect("member")
    );
    assert!(user_is_enabled(&store, &tenant.id, &root.id).await);

    // An enabled administrator with no passkey is not usable, so it does not protect the enrolled one.
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    store
        .add_member(&admins, &bob.id)
        .await
        .expect("bob is an administrator");
    assert_eq!(
        store
            .set_membership_audited(
                &tenant.id,
                &admins,
                &root.id,
                false,
                &authority(&root.id),
                lifecycle_audit(&root.id, "group.member.remove", json!({}))
            )
            .await
            .expect("remove root"),
        Membership::LastAdministrator,
        "bob has no passkey, so root is still the last usable administrator"
    );
    let disabled_bob = store
        .set_user_enabled_audited(
            &tenant.id,
            &bob.id,
            false,
            &authority(&root.id),
            lifecycle_audit(&root.id, "user.disable", json!({})),
        )
        .await
        .expect("disable bob");
    assert!(
        matches!(disabled_bob, UserState::Changed(ref row) if !row.enabled),
        "an unusable administrator may be disabled: {disabled_bob:?}"
    );
}

async fn concurrent_last_administrator_removals_keep_one_usable_admin(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let first = new_user_in(&store, &tenant.id, "first").await;
    let second = new_user_in(&store, &tenant.id, "second").await;
    make_enrolled_admin(&store, &tenant.id, &first.id, "cred-first").await;
    make_enrolled_admin(&store, &tenant.id, &second.id, "cred-second").await;
    let admins = admins_group(&store, &tenant.id).await;
    let first_by = authority(&first.id);
    let second_by = authority(&second.id);

    let (a, b) = tokio::join!(
        store.set_membership_audited(
            &tenant.id,
            &admins,
            &first.id,
            false,
            &first_by,
            lifecycle_audit(&first.id, "group.member.remove", json!({}))
        ),
        store.set_membership_audited(
            &tenant.id,
            &admins,
            &second.id,
            false,
            &second_by,
            lifecycle_audit(&second.id, "group.member.remove", json!({}))
        ),
    );
    let outcomes = [a.expect("first removal"), b.expect("second removal")];
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == Membership::Changed)
            .count(),
        1,
        "exactly one removal succeeds: {outcomes:?}"
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == Membership::LastAdministrator)
            .count(),
        1,
        "the other is refused: {outcomes:?}"
    );
    let (survivor, gone) = if outcomes[0] == Membership::Changed {
        (&second, &first)
    } else {
        (&first, &second)
    };
    assert!(
        !store
            .is_member(&tenant.id, ADMINS_GROUP, &gone.id)
            .await
            .expect("member")
    );
    assert!(
        store
            .is_member(&tenant.id, ADMINS_GROUP, &survivor.id)
            .await
            .expect("member")
    );

    // Disable the survivor and delete a second administrator at once. Exactly one may succeed.
    let other = new_user_in(&store, &tenant.id, "third").await;
    make_enrolled_admin(&store, &tenant.id, &other.id, "cred-third").await;
    let survivor_by = authority(&survivor.id);
    let (d, e) = tokio::join!(
        store.set_user_enabled_audited(
            &tenant.id,
            &survivor.id,
            false,
            &survivor_by,
            lifecycle_audit(&survivor.id, "user.disable", json!({}))
        ),
        store.delete_user_audited(
            &tenant.id,
            &other.id,
            &survivor_by,
            lifecycle_audit(&survivor.id, "user.delete", json!({}))
        ),
    );
    let d = d.expect("disable");
    let disabled = matches!(d, UserState::Changed(_));
    let deleted = matches!(e, Ok(UserDelete::Deleted));
    assert!(
        disabled ^ deleted,
        "exactly one of disable and delete succeeds: {d:?} {e:?}"
    );
    // Both calls act for the survivor. Whichever commits second finds its authority gone: a delete that
    // waited behind the disable is forbidden, and a disable that waited behind the delete is the last
    // administrator.
    if disabled {
        assert_eq!(
            outcome_kind(&e),
            "Forbidden",
            "a delete queued behind the survivor's disable is forbidden: {e:?}"
        );
    } else {
        assert_eq!(d, UserState::LastAdministrator);
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "a lifecycle case states each step of one race or sequence in order"
)]
async fn membership_changes_are_audited_once_and_reflected(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let created = store
        .create_group_audited(
            &tenant.id,
            GroupId(Uuid::new_v4()),
            "engineering",
            &authority(&root.id),
            lifecycle_audit(&root.id, "group.create", json!({})),
        )
        .await
        .expect("create group");
    let GroupWrite::Done(group) = created else {
        panic!("a new name is accepted: {created:?}");
    };
    let add = lifecycle_audit(&root.id, "group.member.add", json!({}));
    assert_eq!(
        store
            .set_membership_audited(
                &tenant.id,
                &group.id,
                &alice.id,
                true,
                &authority(&root.id),
                add.clone()
            )
            .await
            .expect("add"),
        Membership::Changed
    );
    assert_eq!(
        store
            .set_membership_audited(
                &tenant.id,
                &group.id,
                &alice.id,
                true,
                &authority(&root.id),
                add
            )
            .await
            .expect("add again"),
        Membership::Unchanged,
        "adding a member twice changes nothing"
    );
    assert_eq!(
        store
            .group_members(&tenant.id, &group.id)
            .await
            .expect("members")
            .iter()
            .map(|u| u.username.clone())
            .collect::<Vec<_>>(),
        vec!["alice".to_owned()]
    );
    assert_eq!(
        store
            .user_groups(&tenant.id, &alice.id)
            .await
            .expect("groups"),
        vec!["engineering".to_owned()],
        "the group claim reflects the membership"
    );
    assert!(
        !store
            .is_member(&tenant.id, ADMINS_GROUP, &alice.id)
            .await
            .expect("member"),
        "joining a group grants no administration"
    );
    let remove = lifecycle_audit(&root.id, "group.member.remove", json!({}));
    assert_eq!(
        store
            .set_membership_audited(
                &tenant.id,
                &group.id,
                &alice.id,
                false,
                &authority(&root.id),
                remove.clone()
            )
            .await
            .expect("remove"),
        Membership::Changed
    );
    assert_eq!(
        store
            .set_membership_audited(
                &tenant.id,
                &group.id,
                &alice.id,
                false,
                &authority(&root.id),
                remove
            )
            .await
            .expect("remove again"),
        Membership::Unchanged
    );
    assert_eq!(
        store
            .user_groups(&tenant.id, &alice.id)
            .await
            .expect("groups")
            .len(),
        0
    );
    assert_eq!(audit_count(&store, &tenant.id, "group.member.add").await, 1);
    assert_eq!(
        audit_count(&store, &tenant.id, "group.member.remove").await,
        1
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "a lifecycle case states each step of one race or sequence in order"
)]
async fn group_names_are_unique_and_the_built_in_group_is_protected(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let admins = admins_group(&store, &tenant.id).await;
    let audit = || lifecycle_audit(&root.id, "group.create", json!({}));

    let GroupWrite::Done(eng) = store
        .create_group_audited(
            &tenant.id,
            GroupId(Uuid::new_v4()),
            "eng",
            &authority(&root.id),
            audit(),
        )
        .await
        .expect("create")
    else {
        panic!("a new name is accepted");
    };
    assert_eq!(
        store
            .create_group_audited(
                &tenant.id,
                GroupId(Uuid::new_v4()),
                "eng",
                &authority(&root.id),
                audit()
            )
            .await
            .expect("duplicate"),
        GroupWrite::NameTaken
    );
    assert_eq!(
        store
            .create_group_audited(
                &tenant.id,
                GroupId(Uuid::new_v4()),
                ADMINS_GROUP,
                &authority(&root.id),
                audit()
            )
            .await
            .expect("reserved"),
        GroupWrite::Reserved
    );
    assert_eq!(
        store
            .rename_group_audited(
                &tenant.id,
                &admins,
                "admins-renamed",
                &authority(&root.id),
                lifecycle_audit(&root.id, "group.update", json!({}))
            )
            .await
            .expect("rename built-in"),
        GroupWrite::Reserved
    );
    assert_eq!(
        store
            .rename_group_audited(
                &tenant.id,
                &eng.id,
                ADMINS_GROUP,
                &authority(&root.id),
                lifecycle_audit(&root.id, "group.update", json!({}))
            )
            .await
            .expect("rename to reserved"),
        GroupWrite::Reserved
    );
    let GroupWrite::Done(ops) = store
        .rename_group_audited(
            &tenant.id,
            &eng.id,
            "ops",
            &authority(&root.id),
            lifecycle_audit(&root.id, "group.update", json!({})),
        )
        .await
        .expect("rename")
    else {
        panic!("a free name is accepted");
    };
    assert_eq!(ops.id, eng.id, "the ID is stable across a rename");
    assert_eq!(ops.name, "ops");
    assert_eq!(
        store
            .delete_group_audited(
                &tenant.id,
                &admins,
                &authority(&root.id),
                lifecycle_audit(&root.id, "group.delete", json!({}))
            )
            .await
            .expect("delete built-in"),
        GroupDelete::Reserved
    );
    assert!(
        store
            .is_member(&tenant.id, ADMINS_GROUP, &root.id)
            .await
            .expect("member"),
        "the built-in group survives"
    );
    assert_eq!(
        store
            .delete_group_audited(
                &tenant.id,
                &eng.id,
                &authority(&root.id),
                lifecycle_audit(&root.id, "group.delete", json!({}))
            )
            .await
            .expect("delete"),
        GroupDelete::Deleted
    );
    assert!(
        store
            .get_group(&tenant.id, &eng.id)
            .await
            .expect("get")
            .is_none()
    );
    assert_eq!(
        store
            .delete_group_audited(
                &tenant.id,
                &eng.id,
                &authority(&root.id),
                lifecycle_audit(&root.id, "group.delete", json!({}))
            )
            .await
            .expect("delete again"),
        GroupDelete::NoSuchGroup
    );
    let names: Vec<String> = store
        .list_groups(&tenant.id)
        .await
        .expect("list")
        .into_iter()
        .map(|g| g.name)
        .collect();
    assert_eq!(names, vec![ADMINS_GROUP.to_owned()]);
}

#[expect(
    clippy::too_many_lines,
    reason = "a lifecycle case states each step of one race or sequence in order"
)]
async fn lifecycle_is_tenant_scoped(store: DynStore) {
    let home = new_tenant(&store, "home").await;
    let other = new_tenant(&store, "other").await;
    let root = new_user_in(&store, &home.id, "root").await;
    make_enrolled_admin(&store, &home.id, &root.id, "cred-root").await;
    let stranger = new_user_in(&store, &other.id, "stranger").await;
    make_enrolled_admin(&store, &other.id, &stranger.id, "cred-stranger").await;
    let GroupWrite::Done(group) = store
        .create_group_audited(
            &home.id,
            GroupId(Uuid::new_v4()),
            "eng",
            &authority(&root.id),
            lifecycle_audit(&root.id, "group.create", json!({})),
        )
        .await
        .expect("create")
    else {
        panic!("a new name is accepted");
    };

    assert_eq!(
        store
            .rename_group_audited(
                &other.id,
                &group.id,
                "hijacked",
                &authority(&stranger.id),
                lifecycle_audit(&stranger.id, "group.update", json!({}))
            )
            .await
            .expect("rename"),
        GroupWrite::NoSuchGroup
    );
    assert_eq!(
        store
            .delete_group_audited(
                &other.id,
                &group.id,
                &authority(&stranger.id),
                lifecycle_audit(&stranger.id, "group.delete", json!({}))
            )
            .await
            .expect("delete"),
        GroupDelete::NoSuchGroup
    );
    assert_eq!(
        store
            .set_membership_audited(
                &other.id,
                &group.id,
                &stranger.id,
                true,
                &authority(&stranger.id),
                lifecycle_audit(&stranger.id, "group.member.add", json!({}))
            )
            .await
            .expect("member"),
        Membership::NoSuchGroup
    );
    assert_eq!(
        store
            .set_membership_audited(
                &home.id,
                &group.id,
                &stranger.id,
                true,
                &authority(&root.id),
                lifecycle_audit(&root.id, "group.member.add", json!({}))
            )
            .await
            .expect("cross-tenant user"),
        Membership::NoSuchUser
    );
    assert_eq!(
        store
            .set_user_enabled_audited(
                &other.id,
                &root.id,
                false,
                &authority(&stranger.id),
                lifecycle_audit(&stranger.id, "user.disable", json!({}))
            )
            .await
            .expect("disable"),
        UserState::NoSuchUser
    );
    assert_eq!(
        store
            .delete_user_audited(
                &other.id,
                &root.id,
                &authority(&stranger.id),
                lifecycle_audit(&stranger.id, "user.delete", json!({}))
            )
            .await
            .expect("delete"),
        UserDelete::NoSuchUser
    );
    assert!(
        store
            .get_group(&home.id, &group.id)
            .await
            .expect("get")
            .is_some(),
        "the home group is untouched"
    );
    assert!(
        user_is_enabled(&store, &home.id, &root.id).await,
        "the home administrator is untouched"
    );
}

/// The action of the audit event that each backend's injected failure makes the database refuse.
const INJECTED_FAILURE: &str = "audit.inject_failure";

/// Each backend installs a trigger that refuses an audit event whose action is [`INJECTED_FAILURE`].
const SQLITE_AUDIT_FAILURE: &str = "CREATE TRIGGER fail_injected_audit BEFORE INSERT ON audit_events \
     WHEN NEW.action = 'audit.inject_failure' BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END";
const POSTGRES_AUDIT_FAILURE_FUNCTION: &str = "CREATE OR REPLACE FUNCTION fail_injected_audit() \
     RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected audit failure'; END $$";
const POSTGRES_AUDIT_FAILURE: &str = "CREATE TRIGGER fail_injected_audit BEFORE INSERT ON audit_events \
     FOR EACH ROW WHEN (NEW.action = 'audit.inject_failure') EXECUTE FUNCTION fail_injected_audit()";
/// The fault for the first key's `key.create` event, on each backend. It reuses the PostgreSQL fault
/// function above.
const SQLITE_KEY_AUDIT_FAILURE: &str = "CREATE TRIGGER fail_injected_key_audit BEFORE INSERT ON audit_events \
     WHEN NEW.action = 'key.create' BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END";
const POSTGRES_KEY_AUDIT_FAILURE: &str = "CREATE TRIGGER fail_injected_key_audit BEFORE INSERT ON audit_events \
     FOR EACH ROW WHEN (NEW.action = 'key.create') EXECUTE FUNCTION fail_injected_audit()";

/// Every audited lifecycle and group write rolls back all of its changes when its audit event cannot be
/// stored. The administrator is valid, so the refusal comes from the database after the change, not from
/// the authorization check. Each backend's test installs the failure first.
#[expect(
    clippy::too_many_lines,
    reason = "a lifecycle case states each step of one race or sequence in order"
)]
async fn lifecycle_writes_roll_back_when_audit_fails(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let by = authority(&root.id);
    let GroupWrite::Done(group) = store
        .create_group_audited(
            &tenant.id,
            GroupId(Uuid::new_v4()),
            "eng",
            &by,
            lifecycle_audit(&root.id, "group.create", json!({})),
        )
        .await
        .expect("create")
    else {
        panic!("a new name is accepted");
    };
    store
        .create_session(session_row(&tenant.id, &alice.id, "session-kept"))
        .await
        .expect("session");
    let audits_before = store.list_audit(&tenant.id).await.expect("audit").len();
    let injected = || lifecycle_audit(&root.id, INJECTED_FAILURE, json!({}));

    assert!(
        store
            .create_group_audited(
                &tenant.id,
                GroupId(Uuid::new_v4()),
                "injected",
                &by,
                injected()
            )
            .await
            .is_err()
    );
    assert!(
        store
            .update_user_audited(
                &tenant.id,
                &alice.id,
                UserPatch {
                    display_name: Some(Some("X".to_owned())),
                    ..UserPatch::default()
                },
                &by,
                injected()
            )
            .await
            .is_err()
    );
    assert!(
        store
            .set_user_enabled_audited(&tenant.id, &alice.id, false, &by, injected())
            .await
            .is_err()
    );
    assert!(
        store
            .set_membership_audited(&tenant.id, &group.id, &alice.id, true, &by, injected())
            .await
            .is_err()
    );
    assert!(
        store
            .rename_group_audited(&tenant.id, &group.id, "renamed", &by, injected())
            .await
            .is_err()
    );
    assert!(
        store
            .delete_group_audited(&tenant.id, &group.id, &by, injected())
            .await
            .is_err()
    );
    assert!(
        store
            .delete_user_audited(&tenant.id, &alice.id, &by, injected())
            .await
            .is_err()
    );

    let kept = user_row(&store, &tenant.id, &alice.id).await;
    assert!(kept.enabled, "a failed disable changes nothing");
    assert_eq!(kept.display_name, None, "a failed update changes nothing");
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("session-kept"))
            .await
            .expect("session")
            .is_some(),
        "a failed delete keeps the session"
    );
    assert_eq!(
        store
            .user_groups(&tenant.id, &alice.id)
            .await
            .expect("groups")
            .len(),
        0,
        "a failed membership change leaves no membership"
    );
    let kept_group = store
        .get_group(&tenant.id, &group.id)
        .await
        .expect("group")
        .expect("the group exists");
    assert_eq!(kept_group.name, "eng", "a failed rename changes nothing");
    assert!(
        !store
            .list_groups(&tenant.id)
            .await
            .expect("groups")
            .iter()
            .any(|g| g.name == "injected"),
        "a failed create leaves no group"
    );
    assert_eq!(
        store.list_audit(&tenant.id).await.expect("audit").len(),
        audits_before,
        "no audit event was stored by any refused write"
    );
}

/// SQLite: the failure is a trigger on the same in-memory database the store uses.
#[tokio::test]
async fn sqlite_lifecycle_writes_roll_back_when_audit_fails() {
    let store = super::sqlite::SqliteStore::in_memory()
        .await
        .expect("open in-memory SQLite");
    sqlx::query(SQLITE_AUDIT_FAILURE)
        .execute(store.pool_for_tests())
        .await
        .expect("install the audit failure");
    lifecycle_writes_roll_back_when_audit_fails(Arc::new(store)).await;
}

/// PostgreSQL: the failure is a trigger in the test's own schema.
#[tokio::test]
async fn postgres_lifecycle_writes_roll_back_when_audit_fails() {
    let app = format!("hatid-audit-failure-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let mut conn = PgConnection::connect_with(&options)
        .await
        .expect("connection for the audit failure");
    for statement in [POSTGRES_AUDIT_FAILURE_FUNCTION, POSTGRES_AUDIT_FAILURE] {
        sqlx::query(statement)
            .execute(&mut conn)
            .await
            .expect("install the audit failure");
    }
    lifecycle_writes_roll_back_when_audit_fails(store).await;
}

#[expect(
    clippy::too_many_lines,
    reason = "a lifecycle case states each step of one race or sequence in order"
)]
async fn delete_user_removes_dependents_and_keeps_audit(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .add_passkey(&tenant.id, passkey_for(&alice.id, "cred-alice"))
        .await
        .expect("passkey");
    let GroupWrite::Done(group) = store
        .create_group_audited(
            &tenant.id,
            GroupId(Uuid::new_v4()),
            "eng",
            &authority(&root.id),
            lifecycle_audit(&root.id, "group.create", json!({})),
        )
        .await
        .expect("create")
    else {
        panic!("a new name is accepted");
    };
    store
        .set_membership_audited(
            &tenant.id,
            &group.id,
            &alice.id,
            true,
            &authority(&root.id),
            lifecycle_audit(&root.id, "group.member.add", json!({})),
        )
        .await
        .expect("join");
    store
        .create_session(session_row(&tenant.id, &alice.id, "session-gone"))
        .await
        .expect("session");
    store
        .create_auth_code(auth_code(&tenant.id, &alice.id, "code-gone", future()))
        .await
        .expect("code");
    store
        .create_refresh_token(refresh_token(&tenant.id, &alice.id, "refresh-gone"))
        .await
        .expect("refresh");
    store
        .append_audit(
            &tenant.id,
            Some(alice.id.clone()),
            "token.issued",
            json!({ "client_id": "hatid-cli" }),
        )
        .await
        .expect("alice's own event");
    store
        .append_audit(
            &tenant.id,
            Some(root.id.clone()),
            "user.create",
            json!({ "user_id": alice.id.to_string() }),
        )
        .await
        .expect("the administrator's earlier event");

    let outcome = store
        .delete_user_audited(
            &tenant.id,
            &alice.id,
            &authority(&root.id),
            lifecycle_audit(
                &root.id,
                "user.delete",
                json!({ "user_id": alice.id.to_string() }),
            ),
        )
        .await
        .expect("delete");
    assert_eq!(outcome, UserDelete::Deleted);

    assert!(
        store
            .get_user(&tenant.id, &alice.id)
            .await
            .expect("get")
            .is_none()
    );
    assert!(
        store
            .list_users(&tenant.id)
            .await
            .expect("list")
            .iter()
            .all(|u| u.id != alice.id)
    );
    assert!(
        store
            .group_members(&tenant.id, &group.id)
            .await
            .expect("members")
            .is_empty(),
        "membership is removed"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &alice.id)
            .await
            .expect("passkeys")
            .len(),
        0
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("session-gone"))
            .await
            .expect("session")
            .is_none()
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-gone"))
            .await
            .expect("code")
            .is_none()
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-gone"))
            .await
            .expect("refresh")
            .is_none()
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "user.delete").await,
        1,
        "the deletion is audited"
    );
    let events = store.list_audit(&tenant.id).await.expect("audit");
    assert!(
        events
            .iter()
            .any(|e| e.action == "token.issued" && e.actor.as_ref() == Some(&alice.id)),
        "alice's earlier event keeps its actor"
    );
    assert!(
        events
            .iter()
            .any(|e| e.action == "user.create" && e.actor.as_ref() == Some(&root.id)),
        "the administrator's earlier events are untouched"
    );
}

/// Applies `patch` as an audited update by `actor` and returns the outcome.
async fn patch_user(
    store: &DynStore,
    tenant: &TenantId,
    actor: &UserId,
    user: &UserId,
    patch: UserPatch,
) -> UserWrite {
    let audit = lifecycle_audit(
        actor,
        "user.update",
        json!({ "user_id": user.0.to_string() }),
    );
    store
        .update_user_audited(tenant, user, patch, &authority(actor), audit)
        .await
        .expect("update")
}

/// The row an accepted update leaves behind.
fn updated(outcome: UserWrite) -> UserRow {
    let UserWrite::Updated(row) = outcome else {
        panic!("the update is accepted: {outcome:?}");
    };
    row
}

/// A patch that sets the address and, when given, the verification flag.
fn with_email(address: &str, verified: Option<bool>) -> UserPatch {
    UserPatch {
        email: Some(Some(address.to_owned())),
        email_verified: verified,
        ..UserPatch::default()
    }
}

/// A tenant with an enrolled administrator, the built-in CLI client, and an enrolled user `name` with one
/// passkey. Returns the tenant ID, the administrator's ID and the user's ID.
async fn admin_and_enrolled_user(store: &DynStore, name: &str) -> (TenantId, UserId, UserId) {
    let tenant = new_tenant(store, "default").await.id;
    let root = new_user_in(store, &tenant, "root").await;
    make_enrolled_admin(store, &tenant, &root.id, "cred-root").await;
    new_client(store, &tenant, "hatid-cli").await;
    let user = new_user_in(store, &tenant, name).await;
    store
        .add_passkey(&tenant, passkey_for(&user.id, &format!("cred-{name}")))
        .await
        .expect("passkey");
    (tenant, root.id, user.id)
}

/// Disables `user` with an audited write by `actor`.
async fn disable_user(store: &DynStore, tenant: &TenantId, actor: &UserId, user: &UserId) {
    let outcome = store
        .set_user_enabled_audited(
            tenant,
            user,
            false,
            &authority(actor),
            lifecycle_audit(actor, "user.disable", json!({})),
        )
        .await
        .expect("disable");
    assert!(
        matches!(outcome, UserState::Changed(_)),
        "the user is disabled: {outcome:?}"
    );
}

/// Enables `user` with an audited write by `actor`.
async fn enable_user(store: &DynStore, tenant: &TenantId, actor: &UserId, user: &UserId) {
    let outcome = store
        .set_user_enabled_audited(
            tenant,
            user,
            true,
            &authority(actor),
            lifecycle_audit(actor, "user.enable", json!({})),
        )
        .await
        .expect("enable");
    assert!(
        matches!(outcome, UserState::Changed(_)),
        "the user is enabled: {outcome:?}"
    );
}

/// Asserts that a write for a disabled user is refused with [`super::USER_DISABLED`].
fn assert_refused_as_disabled<T: std::fmt::Debug>(outcome: Result<T, StoreError>, write: &str) {
    match outcome {
        Err(StoreError::Conflict(message)) => assert_eq!(message, super::USER_DISABLED, "{write}"),
        other => panic!("{write} for a disabled user is refused: {other:?}"),
    }
}

/// Attempts each raw write for the disabled `user`. Every one must be refused.
async fn refuse_every_raw_live_row(store: &DynStore, tenant: &TenantId, user: &UserId) {
    assert_refused_as_disabled(
        store
            .create_session(session_row(tenant, user, "session-late"))
            .await,
        "a session",
    );
    assert_refused_as_disabled(
        store
            .create_refresh_token(refresh_token(tenant, user, "refresh-late"))
            .await,
        "a refresh token",
    );
    assert_refused_as_disabled(
        store
            .create_auth_code(auth_code(tenant, user, "code-late", future()))
            .await,
        "an authorization code",
    );
    assert_refused_as_disabled(
        store
            .add_passkey(tenant, passkey_for(user, "cred-late"))
            .await,
        "a passkey",
    );
}

/// A ceremony that `user` owns, or one with no user when `user` is `None`.
fn ceremony(tenant: &TenantId, id: Uuid, user: Option<&UserId>) -> CeremonyRow {
    CeremonyRow {
        id,
        tenant_id: tenant.clone(),
        kind: "authenticate".to_owned(),
        state_json: "{}".to_owned(),
        user_id: user.cloned(),
        expires_at: future(),
    }
}

async fn user_update_verifies_a_new_address_unless_the_patch_says_otherwise(store: DynStore) {
    let (tenant, root, alice) = admin_and_enrolled_user(&store, "alice").await;
    let row = updated(
        patch_user(
            &store,
            &tenant,
            &root,
            &alice,
            with_email("alice@example.test", None),
        )
        .await,
    );
    assert!(
        row.email_verified,
        "an address the administrator enters is verified by default"
    );
    let row = updated(
        patch_user(
            &store,
            &tenant,
            &root,
            &alice,
            with_email("alice@example.org", None),
        )
        .await,
    );
    assert!(
        row.email_verified,
        "a changed address is verified by default"
    );
    let row = updated(
        patch_user(
            &store,
            &tenant,
            &root,
            &alice,
            with_email("alice@example.net", Some(false)),
        )
        .await,
    );
    assert!(
        !row.email_verified,
        "an explicit false wins over the default"
    );
}

async fn user_update_keeps_verification_while_the_address_is_unchanged(store: DynStore) {
    let (tenant, root, alice) = admin_and_enrolled_user(&store, "alice").await;
    updated(
        patch_user(
            &store,
            &tenant,
            &root,
            &alice,
            with_email("alice@example.test", Some(true)),
        )
        .await,
    );
    let display = UserPatch {
        display_name: Some(Some("Alice".to_owned())),
        ..UserPatch::default()
    };
    let row = updated(patch_user(&store, &tenant, &root, &alice, display).await);
    assert!(
        row.email_verified,
        "the same address keeps its verification"
    );
    let row = updated(
        patch_user(
            &store,
            &tenant,
            &root,
            &alice,
            with_email("alice@example.test", Some(false)),
        )
        .await,
    );
    assert!(
        !row.email_verified,
        "an explicit false unverifies the same address"
    );
    let display = UserPatch {
        display_name: Some(Some("Alice B".to_owned())),
        ..UserPatch::default()
    };
    let row = updated(patch_user(&store, &tenant, &root, &alice, display).await);
    assert!(
        !row.email_verified,
        "an unverified address stays unverified"
    );
    let cleared = UserPatch {
        email: Some(None),
        ..UserPatch::default()
    };
    let row = updated(patch_user(&store, &tenant, &root, &alice, cleared).await);
    assert_eq!(row.email, None);
    assert!(
        !row.email_verified,
        "clearing the address clears verification"
    );
}

async fn user_update_never_verifies_a_blank_address(store: DynStore) {
    let (tenant, root, alice) = admin_and_enrolled_user(&store, "alice").await;
    let refused = patch_user(&store, &tenant, &root, &alice, with_email("", Some(true))).await;
    assert_eq!(
        refused,
        UserWrite::VerifiedWithoutEmail,
        "a blank address is no address"
    );
    let row = store
        .get_user(&tenant, &alice)
        .await
        .expect("get")
        .expect("alice");
    assert_eq!(row.email, None, "a refused patch writes nothing");
    let row = updated(patch_user(&store, &tenant, &root, &alice, with_email("", None)).await);
    assert!(!row.email_verified, "a blank address starts unverified");
    let refused = patch_user(
        &store,
        &tenant,
        &root,
        &alice,
        with_email(" \t", Some(true)),
    )
    .await;
    assert_eq!(
        refused,
        UserWrite::VerifiedWithoutEmail,
        "a whitespace-only address is no address"
    );
    let row = updated(patch_user(&store, &tenant, &root, &alice, with_email(" \t", None)).await);
    assert_eq!(
        row.email, None,
        "a whitespace-only address is stored as no address"
    );
    assert!(
        !row.email_verified,
        "a whitespace-only address is unverified"
    );
}

/// Creates a user whose stored address is `email`, as the raw creation path allows, blank or not.
async fn new_user_with_address(
    store: &DynStore,
    tenant: &TenantId,
    username: &str,
    email: &str,
    verified: bool,
) -> UserRow {
    store
        .create_user(
            tenant,
            NewUser {
                username: username.to_owned(),
                email: Some(email.to_owned()),
                email_verified: verified,
                display_name: None,
            },
        )
        .await
        .expect("create user")
}

/// The creation path stores an address without checking it, so a blank one can already be on a row.
/// Verifying that stored blank address is refused and writes nothing. A nonblank address still verifies.
/// An unrelated patch leaves a blank row unverified, even one written verified, and stores no address.
async fn user_update_refuses_verifying_a_blank_stored_address(store: DynStore) {
    let tenant = new_tenant(&store, "default").await.id;
    let root = new_user_in(&store, &tenant, "root").await;
    make_enrolled_admin(&store, &tenant, &root.id, "cred-root").await;
    let verify = UserPatch {
        email_verified: Some(true),
        ..UserPatch::default()
    };
    for (name, stored) in [("empty", ""), ("spaces", " "), ("tabs", " \t")] {
        let user = new_user_with_address(&store, &tenant, name, stored, false).await;
        let before = store
            .get_user(&tenant, &user.id)
            .await
            .expect("get")
            .expect("user");
        let audit_before = audit_actions(&store, &tenant).await;
        let refused = patch_user(&store, &tenant, &root.id, &user.id, verify.clone()).await;
        assert_eq!(
            refused,
            UserWrite::VerifiedWithoutEmail,
            "a stored blank address {stored:?} is no address"
        );
        let after = store
            .get_user(&tenant, &user.id)
            .await
            .expect("get")
            .expect("user");
        assert_eq!(
            after, before,
            "a refused patch writes nothing to {stored:?}"
        );
        assert_eq!(
            audit_actions(&store, &tenant).await,
            audit_before,
            "a refused patch writes no audit event for {stored:?}"
        );
    }

    let alice = new_user_with_address(&store, &tenant, "alice", "alice@example.test", false).await;
    let row = updated(patch_user(&store, &tenant, &root.id, &alice.id, verify).await);
    assert!(row.email_verified, "a nonblank address still verifies");

    let dan = new_user_with_address(&store, &tenant, "dan", " ", true).await;
    let display = UserPatch {
        display_name: Some(Some("Dan".to_owned())),
        ..UserPatch::default()
    };
    let row = updated(patch_user(&store, &tenant, &root.id, &dan.id, display).await);
    assert!(
        !row.email_verified,
        "an unrelated patch never leaves a blank address verified"
    );
    assert_eq!(row.email, None, "a blank address is stored as no address");
    assert_eq!(row.display_name.as_deref(), Some("Dan"));
}

async fn disabled_user_is_given_no_new_live_rows(store: DynStore) {
    let (tenant, root, alice) = admin_and_enrolled_user(&store, "alice").await;
    disable_user(&store, &tenant, &root, &alice).await;
    let before = audit_actions(&store, &tenant).await;
    refuse_every_raw_live_row(&store, &tenant, &alice).await;
    assert_eq!(
        audit_actions(&store, &tenant).await,
        before,
        "a refused write audits nothing"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant, &alice)
            .await
            .expect("passkeys")
            .len(),
        1,
        "only the original passkey is kept"
    );
}

async fn reenable_does_not_revive_rows_refused_while_disabled(store: DynStore) {
    let (tenant, root, alice) = admin_and_enrolled_user(&store, "alice").await;
    disable_user(&store, &tenant, &root, &alice).await;
    refuse_every_raw_live_row(&store, &tenant, &alice).await;
    enable_user(&store, &tenant, &root, &alice).await;
    assert!(
        store
            .get_session(&tenant, &hash_secret("session-late"))
            .await
            .expect("get session")
            .is_none(),
        "a refused session was never stored, so re-enabling cannot revive it"
    );
    assert!(
        store
            .peek_refresh_token(&tenant, &hash_secret("refresh-late"))
            .await
            .expect("peek refresh")
            .is_none(),
        "a refused refresh token was never stored"
    );
    assert!(
        store
            .peek_auth_code(&tenant, &hash_secret("code-late"))
            .await
            .expect("peek code")
            .is_none(),
        "a refused authorization code was never stored"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant, &alice)
            .await
            .expect("passkeys")
            .len(),
        1,
        "a refused passkey was never stored"
    );
    store
        .create_session(session_row(&tenant, &alice, "session-new"))
        .await
        .expect("a re-enabled user can start a session");
    assert!(
        store
            .get_session(&tenant, &hash_secret("session-new"))
            .await
            .expect("get session")
            .is_some(),
        "ordinary writes work again after re-enabling"
    );
}

async fn disabled_user_refresh_token_cannot_rotate_replay_or_be_consumed(store: DynStore) {
    let (tenant, root, alice) = admin_and_enrolled_user(&store, "alice").await;
    store
        .create_refresh_token(refresh_token(&tenant, &alice, "refresh-old"))
        .await
        .expect("refresh token");
    // Rotate once, so "refresh-old" is rotated away and "refresh-new" is current. The disable ends the family's
    // current token, and a replay of the rotated-away token is then the only path that could still write.
    let origin = stored_refresh(&store, &tenant, "refresh-old").await;
    let rotated = store
        .rotate_refresh_token(
            &tenant,
            &hash_secret("refresh-old"),
            refresh_check("hatid-cli"),
            Some(continuation(&origin, "refresh-new")),
            issued_audit(&alice),
        )
        .await
        .expect("rotate before the disable");
    assert!(rotated.is_some(), "the token rotates before the disable");
    disable_user(&store, &tenant, &root, &alice).await;
    let before = audit_actions(&store, &tenant).await;
    let token = hash_secret("refresh-old");
    assert!(
        store
            .peek_refresh_token(&tenant, &token)
            .await
            .expect("peek refresh")
            .is_none(),
        "a disabled user's refresh token is not read"
    );
    assert!(
        store
            .consume_refresh_token(&tenant, &token)
            .await
            .expect("consume refresh")
            .is_none(),
        "a disabled user's refresh token is not consumed"
    );
    let rotated = store
        .rotate_refresh_token(
            &tenant,
            &token,
            refresh_check("hatid-cli"),
            None,
            issued_audit(&alice),
        )
        .await
        .expect("rotate");
    assert!(
        rotated.is_none(),
        "a disabled user's refresh token does not rotate"
    );
    let successor = hash_secret("refresh-new");
    assert!(
        store
            .rotate_refresh_token(
                &tenant,
                &successor,
                refresh_check("hatid-cli"),
                None,
                issued_audit(&alice),
            )
            .await
            .expect("rotate the successor")
            .is_none(),
        "a disabled user's current refresh token does not rotate"
    );
    assert!(
        !store
            .replay_refresh_token(&tenant, &token, refresh_check("hatid-cli"))
            .await
            .expect("replay"),
        "a replay for a disabled user revokes nothing"
    );
    assert_eq!(
        audit_actions(&store, &tenant).await,
        before,
        "no rotation, reuse or issue event is written"
    );
}

async fn disabled_user_reset_link_cannot_peek_or_finish(store: DynStore) {
    let (tenant, root, alice) = admin_and_enrolled_user(&store, "alice").await;
    let issued = store
        .issue_reset(
            &tenant,
            &alice,
            enrollment_for("reset-live"),
            lifecycle_audit(&root, "user.reset.issue", json!({})),
        )
        .await
        .expect("issue reset");
    assert_eq!(issued, ResetIssue::Issued);
    disable_user(&store, &tenant, &root, &alice).await;
    let before = audit_actions(&store, &tenant).await;
    let link = hash_secret("reset-live");
    assert!(
        store
            .peek_reset(&tenant, &link)
            .await
            .expect("peek reset")
            .is_none(),
        "a disabled user's reset link is not read"
    );
    assert!(
        store
            .complete_reset(&tenant, &link, reset_completion(&alice, "cred-new"))
            .await
            .expect("complete reset")
            .is_none(),
        "a disabled user's reset link does not finish"
    );
    let passkeys = store
        .passkeys_for_user(&tenant, &alice)
        .await
        .expect("passkeys");
    assert_eq!(passkeys.len(), 1, "the reset replaced nothing");
    assert_eq!(passkeys[0].credential_id, "cred-alice");
    assert_eq!(audit_actions(&store, &tenant).await, before);
}

async fn disabled_user_enrollment_link_cannot_peek_or_finish(store: DynStore) {
    let (tenant, root, _alice) = admin_and_enrolled_user(&store, "alice").await;
    let carol = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant,
            carol.clone(),
            new_user("carol"),
            enrollment_for("enroll-carol"),
            lifecycle_audit(&root, "user.create", json!({})),
        )
        .await
        .expect("carol with a link");
    disable_user(&store, &tenant, &root, &carol).await;
    let before = audit_actions(&store, &tenant).await;
    let link = hash_secret("enroll-carol");
    assert!(
        store
            .peek_enrollment(&tenant, &link)
            .await
            .expect("peek enrollment")
            .is_none(),
        "a disabled user's enrollment link is not read"
    );
    assert!(
        store
            .complete_enrollment(&tenant, &link, enrollment_completion(&carol, "cred-carol"))
            .await
            .expect("complete enrollment")
            .is_none(),
        "a disabled user's enrollment link does not finish"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant, &carol)
            .await
            .expect("passkeys")
            .len(),
        0,
        "no passkey is added"
    );
    assert_eq!(audit_actions(&store, &tenant).await, before);
}

async fn disabled_user_passkey_changes_need_a_live_session(store: DynStore) {
    let (tenant, root, alice) = admin_and_enrolled_user(&store, "alice").await;
    let extra = passkey_for(&alice, "cred-extra");
    let extra_id = extra.id;
    store
        .add_passkey(&tenant, extra)
        .await
        .expect("second passkey");
    let hash = session_signed_in_ago(&store, &tenant, &alice, "session-recent", 1).await;
    disable_user(&store, &tenant, &root, &alice).await;
    let before = audit_actions(&store, &tenant).await;
    let window = recent_window(&hash, &alice);
    let added = store
        .add_passkey_recent(
            &tenant,
            &window,
            passkey_for(&alice, "cred-added"),
            lifecycle_audit(&alice, "passkey.add", json!({})),
        )
        .await
        .expect("add passkey");
    assert_eq!(
        added,
        AccountChange::ReauthRequired,
        "the disable ended the session, so a disabled user adds no passkey"
    );
    let removed = store
        .remove_passkey_recent(
            &tenant,
            &window,
            extra_id,
            lifecycle_audit(&alice, "passkey.remove", json!({})),
        )
        .await
        .expect("remove passkey");
    assert_eq!(
        removed,
        FactorRemoval::ReauthRequired,
        "the disable ended the session, so a disabled user removes no passkey"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant, &alice)
            .await
            .expect("passkeys")
            .len(),
        2,
        "both passkeys are kept"
    );
    assert_eq!(audit_actions(&store, &tenant).await, before);
}

async fn delete_user_removes_links_and_ceremonies_and_keeps_the_audit_actor(store: DynStore) {
    let (tenant, root, alice) = admin_and_enrolled_user(&store, "alice").await;
    let admins = store
        .ensure_group(&tenant, ADMINS_GROUP)
        .await
        .expect("administrators group");
    store
        .add_member(&admins, &alice)
        .await
        .expect("alice is an administrator");
    // The user is the actor of an event of their own. The event must outlive the user.
    let own_change = UserPatch {
        display_name: Some(Some("Alice".to_owned())),
        ..UserPatch::default()
    };
    updated(patch_user(&store, &tenant, &alice, &alice, own_change).await);
    let issued = store
        .issue_reset(
            &tenant,
            &alice,
            enrollment_for("reset-gone"),
            lifecycle_audit(&root, "user.reset.issue", json!({})),
        )
        .await
        .expect("issue reset");
    assert_eq!(issued, ResetIssue::Issued);
    let (bound, unbound) = (Uuid::new_v4(), Uuid::new_v4());
    store
        .put_ceremony(ceremony(&tenant, bound, Some(&alice)))
        .await
        .expect("a ceremony for the user");
    store
        .put_ceremony(ceremony(&tenant, unbound, None))
        .await
        .expect("a ceremony for no user");
    let outcome = store
        .delete_user_audited(
            &tenant,
            &alice,
            &authority(&root),
            lifecycle_audit(&root, "user.delete", json!({})),
        )
        .await
        .expect("delete");
    assert_eq!(outcome, UserDelete::Deleted);
    assert!(
        store
            .peek_reset(&tenant, &hash_secret("reset-gone"))
            .await
            .expect("peek reset")
            .is_none(),
        "the user's reset link goes with the user"
    );
    assert!(
        store
            .take_ceremony(&tenant, bound, "authenticate")
            .await
            .expect("take ceremony")
            .is_none(),
        "the user's ceremony goes with the user"
    );
    assert!(
        store
            .take_ceremony(&tenant, unbound, "authenticate")
            .await
            .expect("take ceremony")
            .is_some(),
        "a ceremony with no user is left alone"
    );
    assert!(
        store
            .get_user(&tenant, &alice)
            .await
            .expect("get user")
            .is_none()
    );
    let actors: Vec<Option<UserId>> = store
        .list_audit(&tenant)
        .await
        .expect("list audit")
        .into_iter()
        .map(|row| row.actor)
        .collect();
    assert!(
        actors.contains(&Some(alice.clone())),
        "the deleted user is still the actor of the audit events they caused"
    );
}

async fn reenable_does_not_revive_a_refresh_token_or_enrollment_link(store: DynStore) {
    let (tenant, root, alice) = admin_and_enrolled_user(&store, "alice").await;
    store
        .create_refresh_token(refresh_token(&tenant, &alice, "refresh-old"))
        .await
        .expect("refresh token");
    let dan = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant,
            dan.clone(),
            new_user("dan"),
            enrollment_for("enroll-dan"),
            lifecycle_audit(&root, "user.create", json!({})),
        )
        .await
        .expect("dan with a link");
    for user in [&alice, &dan] {
        disable_user(&store, &tenant, &root, user).await;
    }
    for user in [&alice, &dan] {
        enable_user(&store, &tenant, &root, user).await;
    }
    assert!(
        store
            .peek_refresh_token(&tenant, &hash_secret("refresh-old"))
            .await
            .expect("peek refresh")
            .is_none(),
        "the refresh token ended by the disable stays ended"
    );
    let rotated = store
        .rotate_refresh_token(
            &tenant,
            &hash_secret("refresh-old"),
            refresh_check("hatid-cli"),
            None,
            issued_audit(&alice),
        )
        .await
        .expect("rotate");
    assert!(rotated.is_none(), "the old refresh token does not rotate");
    let link = hash_secret("enroll-dan");
    assert!(
        store
            .peek_enrollment(&tenant, &link)
            .await
            .expect("peek enrollment")
            .is_none(),
        "the enrollment link ended by the disable stays ended"
    );
    assert!(
        store
            .complete_enrollment(&tenant, &link, enrollment_completion(&dan, "cred-dan"))
            .await
            .expect("complete enrollment")
            .is_none(),
        "the old enrollment link does not finish"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant, &dan)
            .await
            .expect("passkeys")
            .len(),
        0
    );
}

/// Asks each audited lifecycle and group method to act for `by`, with an audit event naming `audit_actor`,
/// and asserts that every call is refused as not authorized. `victim` is the user the writes would change,
/// and `eng` the group they would change.
async fn refused_everywhere(
    store: &DynStore,
    tenant: &TenantId,
    eng: &GroupId,
    victim: &UserId,
    by: &AdminAuthority,
    audit_actor: &UserId,
    case: &str,
) {
    let audit = || lifecycle_audit(audit_actor, "refused.write", json!({}));
    let patch = UserPatch {
        display_name: Some(Some("Refused".to_owned())),
        ..UserPatch::default()
    };
    let outcomes = [
        (
            "update the user",
            store
                .update_user_audited(tenant, victim, patch, by, audit())
                .await
                .map(|_| ()),
        ),
        (
            "disable the user",
            store
                .set_user_enabled_audited(tenant, victim, false, by, audit())
                .await
                .map(|_| ()),
        ),
        (
            "delete the user",
            store
                .delete_user_audited(tenant, victim, by, audit())
                .await
                .map(|_| ()),
        ),
        (
            "create a group",
            store
                .create_group_audited(tenant, GroupId(Uuid::new_v4()), "refused", by, audit())
                .await
                .map(|_| ()),
        ),
        (
            "create the reserved group",
            store
                .create_group_audited(tenant, GroupId(Uuid::new_v4()), ADMINS_GROUP, by, audit())
                .await
                .map(|_| ()),
        ),
        (
            "rename a group",
            store
                .rename_group_audited(tenant, eng, "refused", by, audit())
                .await
                .map(|_| ()),
        ),
        (
            "delete a group",
            store
                .delete_group_audited(tenant, eng, by, audit())
                .await
                .map(|_| ()),
        ),
        (
            "add a member",
            store
                .set_membership_audited(tenant, eng, victim, true, by, audit())
                .await
                .map(|_| ()),
        ),
    ];
    for (method, outcome) in outcomes {
        assert_eq!(
            outcome_kind(&outcome),
            "Forbidden",
            "{case}: a request to {method} is refused as not authorized"
        );
    }
}

/// Every audited lifecycle and group write refuses an acting administrator who is not authorized at that
/// moment, and writes nothing. The cases are a user who is not an administrator, an unknown principal, a
/// removed administrator, a disabled administrator, an administrator whose authority predates a re-enable,
/// and an audit event that names someone other than the authorized administrator.
#[expect(
    clippy::too_many_lines,
    reason = "a lifecycle case states each step of one race or sequence in order"
)]
async fn lifecycle_refuses_every_actor_that_is_not_a_current_enabled_administrator(
    store: DynStore,
) {
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let admins = admins_group(&store, &tenant.id).await;
    let root_by = authority(&root.id);
    let GroupWrite::Done(eng) = store
        .create_group_audited(
            &tenant.id,
            GroupId(Uuid::new_v4()),
            "eng",
            &root_by,
            lifecycle_audit(&root.id, "group.create", json!({})),
        )
        .await
        .expect("create the group")
    else {
        panic!("a new name is accepted");
    };
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let dave = new_user_in(&store, &tenant.id, "dave").await;
    make_enrolled_admin(&store, &tenant.id, &dave.id, "cred-dave").await;
    let erin = new_user_in(&store, &tenant.id, "erin").await;
    make_enrolled_admin(&store, &tenant.id, &erin.id, "cred-erin").await;
    let frank = new_user_in(&store, &tenant.id, "frank").await;
    make_enrolled_admin(&store, &tenant.id, &frank.id, "cred-frank").await;

    let removed = store
        .set_membership_audited(
            &tenant.id,
            &admins,
            &dave.id,
            false,
            &root_by,
            lifecycle_audit(&root.id, "group.member.remove", json!({})),
        )
        .await
        .expect("remove dave");
    assert_eq!(removed, Membership::Changed);
    for (user, action) in [(&erin, "erin"), (&frank, "frank")] {
        let disabled = store
            .set_user_enabled_audited(
                &tenant.id,
                &user.id,
                false,
                &root_by,
                lifecycle_audit(&root.id, "user.disable", json!({})),
            )
            .await
            .expect("disable");
        assert!(
            matches!(disabled, UserState::Changed(_)),
            "{action} is disabled: {disabled:?}"
        );
    }
    // Frank is enabled again, so his generation has moved on from the one his old authority names.
    let reenabled = store
        .set_user_enabled_audited(
            &tenant.id,
            &frank.id,
            true,
            &root_by,
            lifecycle_audit(&root.id, "user.enable", json!({})),
        )
        .await
        .expect("re-enable frank");
    assert!(matches!(reenabled, UserState::Changed(_)), "{reenabled:?}");
    let frank_now = user_row(&store, &tenant.id, &frank.id).await;
    assert!(frank_now.enabled, "frank is enabled again");
    let stale = AdminAuthority {
        session: None,
        access: None,
        admin: frank.id.clone(),
        access_generation: 0,
    };
    let current = AdminAuthority {
        session: None,
        access: None,
        admin: frank.id.clone(),
        access_generation: frank_now.access_generation,
    };
    assert!(
        frank_now.access_generation > 0,
        "a disable moved frank's generation on"
    );

    let audits_before = store.list_audit(&tenant.id).await.expect("audit").len();
    let unknown = UserId(Uuid::new_v4());
    let unknown_by = AdminAuthority {
        session: None,
        access: None,
        admin: unknown.clone(),
        access_generation: 0,
    };
    let cases = [
        (
            "a user who is not an administrator",
            authority(&alice.id),
            alice.id.clone(),
        ),
        ("an unknown principal", unknown_by, unknown.clone()),
        (
            "a removed administrator",
            authority(&dave.id),
            dave.id.clone(),
        ),
        (
            "a disabled administrator",
            authority(&erin.id),
            erin.id.clone(),
        ),
        (
            "a stale authority after a re-enable",
            stale,
            frank.id.clone(),
        ),
        (
            "an audit event naming another administrator",
            root_by.clone(),
            frank.id.clone(),
        ),
    ];
    for (case, by, audit_actor) in &cases {
        refused_everywhere(
            &store,
            &tenant.id,
            &eng.id,
            &alice.id,
            by,
            audit_actor,
            case,
        )
        .await;
    }

    // Nothing the refused calls asked for was written.
    let alice_now = user_row(&store, &tenant.id, &alice.id).await;
    assert!(alice_now.enabled, "a refused disable changes nothing");
    assert_eq!(
        alice_now.display_name, None,
        "a refused update changes nothing"
    );
    assert!(
        store
            .user_groups(&tenant.id, &alice.id)
            .await
            .expect("groups")
            .is_empty(),
        "a refused membership change adds nothing"
    );
    assert_eq!(
        store
            .get_group(&tenant.id, &eng.id)
            .await
            .expect("group")
            .expect("the group exists")
            .name,
        "eng",
        "a refused rename changes nothing"
    );
    assert_eq!(
        store.list_audit(&tenant.id).await.expect("audit").len(),
        audits_before,
        "a refused write stores no audit event"
    );

    // The same write goes through once its authority is current: the generation, not the name, decides.
    let accepted = store
        .set_membership_audited(
            &tenant.id,
            &eng.id,
            &alice.id,
            true,
            &current,
            lifecycle_audit(&frank.id, "group.member.add", json!({})),
        )
        .await
        .expect("current authority");
    assert_eq!(accepted, Membership::Changed);
}

/// PostgreSQL: an administrator's authority is read under the tenant's lifecycle lock, when the write gets
/// the lock, not when the request starts. An administrator removed while its own disable waits behind that
/// lock must not disable anyone.
#[tokio::test]
async fn postgres_administrator_removed_while_queued_behind_the_lock_is_refused() {
    let app = format!("hatid-queued-removal-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let carol = new_user_in(&store, &tenant.id, "carol").await;
    make_enrolled_admin(&store, &tenant.id, &carol.id, "cred-carol").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let admins = admins_group(&store, &tenant.id).await;

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_holds_tenant_lock(&mut rival_tx, &tenant.id).await;

    let removal = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let admins = admins.clone();
        let carol_id = carol.id.clone();
        let root_id = root.id.clone();
        tokio::spawn(async move {
            store
                .set_membership_audited(
                    &tenant_id,
                    &admins,
                    &carol_id,
                    false,
                    &authority(&root_id),
                    lifecycle_audit(&root_id, "group.member.remove", json!({})),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    let disable = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let alice_id = alice.id.clone();
        let carol_id = carol.id.clone();
        tokio::spawn(async move {
            store
                .set_user_enabled_audited(
                    &tenant_id,
                    &alice_id,
                    false,
                    &authority(&carol_id),
                    lifecycle_audit(&carol_id, "user.disable", json!({})),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 2).await;
    rival_tx.commit().await.expect("release the lifecycle lock");

    assert_eq!(
        removal
            .await
            .expect("join the removal")
            .expect("the removal commits"),
        Membership::Changed
    );
    let outcome = disable.await.expect("join the disable");
    assert_eq!(
        outcome_kind(&outcome),
        "Forbidden",
        "a disable queued by an administrator who was removed while waiting is refused"
    );
    assert!(
        user_is_enabled(&store, &tenant.id, &alice.id).await,
        "alice stays enabled"
    );
    assert_eq!(audit_count(&store, &tenant.id, "user.disable").await, 0);
}

/// PostgreSQL: an administrator disabled while its own membership change waits behind the lifecycle lock
/// must not add anyone to a group.
#[tokio::test]
async fn postgres_administrator_disabled_while_queued_behind_the_lock_is_refused() {
    let app = format!("hatid-queued-disable-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let carol = new_user_in(&store, &tenant.id, "carol").await;
    make_enrolled_admin(&store, &tenant.id, &carol.id, "cred-carol").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let GroupWrite::Done(eng) = store
        .create_group_audited(
            &tenant.id,
            GroupId(Uuid::new_v4()),
            "eng",
            &authority(&root.id),
            lifecycle_audit(&root.id, "group.create", json!({})),
        )
        .await
        .expect("create the group")
    else {
        panic!("a new name is accepted");
    };

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_holds_tenant_lock(&mut rival_tx, &tenant.id).await;

    let disable = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let carol_id = carol.id.clone();
        let root_id = root.id.clone();
        tokio::spawn(async move {
            store
                .set_user_enabled_audited(
                    &tenant_id,
                    &carol_id,
                    false,
                    &authority(&root_id),
                    lifecycle_audit(&root_id, "user.disable", json!({})),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    let add = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let eng_id = eng.id.clone();
        let alice_id = alice.id.clone();
        let carol_id = carol.id.clone();
        tokio::spawn(async move {
            store
                .set_membership_audited(
                    &tenant_id,
                    &eng_id,
                    &alice_id,
                    true,
                    &authority(&carol_id),
                    lifecycle_audit(&carol_id, "group.member.add", json!({})),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 2).await;
    rival_tx.commit().await.expect("release the lifecycle lock");

    let disabled = disable.await.expect("join the disable");
    assert!(
        matches!(disabled, Ok(UserState::Changed(_))),
        "the disable commits first: {:?}",
        outcome_kind(&disabled)
    );
    let outcome = add.await.expect("join the membership change");
    assert_eq!(
        outcome_kind(&outcome),
        "Forbidden",
        "a membership change queued by an administrator disabled while waiting is refused"
    );
    assert!(
        store
            .user_groups(&tenant.id, &alice.id)
            .await
            .expect("groups")
            .is_empty(),
        "alice is in no group"
    );
}

/// PostgreSQL: a username that another transaction takes while an update waits on it is the typed
/// `UsernameTaken` outcome, and the update writes nothing, as the SQLite store reports.
#[tokio::test]
async fn postgres_username_taken_while_an_update_waits_is_a_typed_outcome() {
    let app = format!("hatid-username-update-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    // The rival gives bob the name alice wants, and holds it until it commits.
    sqlx::query("UPDATE users SET username = 'taken' WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.id.0)
        .bind(bob.id.0)
        .execute(&mut *rival_tx)
        .await
        .expect("the rival takes the name");

    let update = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let alice_id = alice.id.clone();
        let root_id = root.id.clone();
        tokio::spawn(async move {
            store
                .update_user_audited(
                    &tenant_id,
                    &alice_id,
                    UserPatch {
                        username: Some("taken".to_owned()),
                        ..UserPatch::default()
                    },
                    &authority(&root_id),
                    lifecycle_audit(&root_id, "user.update", json!({})),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    rival_tx.commit().await.expect("release the name");

    let outcome = update.await.expect("join the update");
    assert!(
        matches!(outcome, Ok(UserWrite::UsernameTaken)),
        "a name taken while the update waited is UsernameTaken, not a database conflict: {:?}",
        outcome_kind(&outcome)
    );
    assert_eq!(
        user_row(&store, &tenant.id, &alice.id).await.username,
        "alice",
        "the refused rename writes nothing"
    );
    assert_eq!(audit_count(&store, &tenant.id, "user.update").await, 0);
}

/// PostgreSQL: a username taken while a create waits on it is the same `Conflict(USERNAME_TAKEN)` the
/// SQLite store reports for a duplicate, and the create stores no user and no audit event.
#[tokio::test]
async fn postgres_username_taken_while_a_create_waits_is_a_conflict_with_no_partial_write() {
    let app = format!("hatid-username-create-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let root = new_user_in(&store, &tenant.id, "root").await;
    make_enrolled_admin(&store, &tenant.id, &root.id, "cred-root").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("UPDATE users SET username = 'taken' WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.id.0)
        .bind(bob.id.0)
        .execute(&mut *rival_tx)
        .await
        .expect("the rival takes the name");

    let carol = UserId(Uuid::new_v4());
    let create = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let carol = carol.clone();
        let root_id = root.id.clone();
        tokio::spawn(async move {
            store
                .create_user_audited(
                    &tenant_id,
                    carol,
                    new_user("taken"),
                    lifecycle_audit(&root_id, "user.create", json!({})),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    rival_tx.commit().await.expect("release the name");

    let outcome = create.await.expect("join the create");
    assert!(
        matches!(&outcome, Err(StoreError::Conflict(message)) if message == USERNAME_TAKEN),
        "a name taken while the create waited is the username conflict: {:?}",
        outcome_kind(&outcome)
    );
    assert!(
        store
            .get_user(&tenant.id, &carol)
            .await
            .expect("get user")
            .is_none(),
        "the refused create stores no user"
    );
    assert_eq!(audit_count(&store, &tenant.id, "user.create").await, 0);
}

/// Takes the tenant's lifecycle lock in a rival transaction, as another administrator's write would.
async fn rival_holds_tenant_lock(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &TenantId,
) {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("tenant-admin:{}", tenant.0))
        .execute(&mut **tx)
        .await
        .expect("the rival takes the lifecycle lock");
}

/// The populated tables of a release before 0009, each row as PostgreSQL renders it, in key order. The users row
/// lists the columns that existed at 0008. Later columns, such as migration 0017's `passkeys_retired_at`, are checked
/// by their own migration tests and are not part of this snapshot.
const POPULATED_TABLES: [&str; 5] = [
    "SELECT row_to_json(t)::text FROM (SELECT id, tenant_id, username, email, email_verified, display_name, created_at, enabled, access_generation FROM users) t ORDER BY id",
    "SELECT row_to_json(t)::text FROM sessions t ORDER BY id_hash",
    "SELECT row_to_json(t)::text FROM auth_codes t ORDER BY code_hash",
    "SELECT row_to_json(t)::text FROM refresh_tokens t ORDER BY token_hash",
    "SELECT row_to_json(t)::text FROM audit_events t ORDER BY id",
];

async fn populated_images(pool: &sqlx::PgPool) -> Vec<Vec<String>> {
    let mut images = Vec::new();
    for sql in POPULATED_TABLES {
        images.push(
            sqlx::query_scalar::<_, String>(sql)
                .fetch_all(pool)
                .await
                .expect("read populated rows"),
        );
    }
    images
}

/// A schema written through 0008 with populated rows (a linked session, code and refresh family, a user and an
/// audit row) keeps every row exactly through 0009. Version 9 is recorded once, and the family written before the
/// upgrade is revocable afterwards.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one upgrade case states the populated rows, the exact preserved values and the revocation in order"
)]
async fn postgres_0009_upgrade_keeps_populated_rows_and_records_version_nine_once() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL upgrade test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let (tenant, alice) = (TenantId(Uuid::new_v4()), UserId(Uuid::new_v4()));
    let session = Uuid::new_v4();
    let legacy = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("connect");
    sqlx::migrate!("migrations/postgres")
        .run_to(8, &legacy)
        .await
        .expect("migrate to 0008");
    sqlx::query("INSERT INTO tenants (id, slug, issuer, created_at) VALUES ($1, 'default', 'https://issuer.example.test', now())")
        .bind(tenant.0)
        .execute(&legacy)
        .await
        .expect("tenant");
    sqlx::query(
        "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES ($1, $2, 'user', now())",
    )
    .bind(alice.0)
    .bind(tenant.0)
    .execute(&legacy)
    .await
    .expect("principal");
    sqlx::query(
        "INSERT INTO users (id, tenant_id, username, created_at) VALUES ($1, $2, 'alice', now())",
    )
    .bind(alice.0)
    .bind(tenant.0)
    .execute(&legacy)
    .await
    .expect("user");
    sqlx::query(
        "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
         grant_types_json, scopes_json, skip_consent) \
         VALUES ('hatid-cli', $1, 'CLI', 'public', NULL, '[]', '[]', '[]', FALSE)",
    )
    .bind(tenant.0)
    .execute(&legacy)
    .await
    .expect("client");
    // 0008 gives session IDs no default, so each session insert names its own.
    sqlx::query(
        "INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at, public_id) \
         VALUES ($1, $2, $3, now(), now() + interval '1 hour', $4)",
    )
    .bind(hash_secret("legacy-session").as_str())
    .bind(tenant.0)
    .bind(alice.0)
    .bind(session)
    .execute(&legacy)
    .await
    .expect("session");
    sqlx::query(
        "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, \
         code_challenge, auth_time, expires_at, used_at, session_public_id) \
         VALUES ($1, $2, 'hatid-cli', $3, 'http://127.0.0.1/callback', 'openid', 'nonce-1', \
         'challenge-1', now(), now() + interval '10 minutes', NULL, $4)",
    )
    .bind(hash_secret("legacy-code").as_str())
    .bind(tenant.0)
    .bind(alice.0)
    .bind(session)
    .execute(&legacy)
    .await
    .expect("code linked to the session");
    sqlx::query(
        "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, family_id, scope, \
         auth_time, expires_at, revoked_at, rotated_at, session_public_id) \
         VALUES ($1, $2, 'hatid-cli', $3, 'legacy:one', 'openid offline_access', now(), \
         now() + interval '1 day', NULL, NULL, $4)",
    )
    .bind(hash_secret("legacy-refresh").as_str())
    .bind(tenant.0)
    .bind(alice.0)
    .bind(session)
    .execute(&legacy)
    .await
    .expect("refresh family linked to the session");
    sqlx::query(
        "INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
         VALUES ($1, $2, now(), $3, 'user.create', '{\"username\":\"alice\"}')",
    )
    .bind(Uuid::new_v4())
    .bind(tenant.0)
    .bind(alice.0)
    .execute(&legacy)
    .await
    .expect("audit row");
    let before = populated_images(&legacy).await;
    assert!(
        before.iter().all(|rows| !rows.is_empty()),
        "every populated table holds a row before the upgrade"
    );
    legacy.close().await;

    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone())
            .await
            .expect("open upgrades to 0009"),
    );
    let observed = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("connect after the upgrade");
    assert_eq!(
        populated_images(&observed).await,
        before,
        "migration 0009 leaves every populated row exactly as 0008 wrote it"
    );
    let retired: Vec<Option<String>> =
        sqlx::query_scalar("SELECT passkeys_retired_at::text FROM users ORDER BY id")
            .fetch_all(&observed)
            .await
            .expect("read migration 0017's column on the upgraded users");
    assert_eq!(
        retired,
        vec![None; before[0].len()],
        "migration 0017 leaves passkeys_retired_at NULL for every upgraded user"
    );
    let recorded: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 9 AND success")
            .fetch_one(&observed)
            .await
            .expect("count version 9");
    assert_eq!(recorded, 1, "version 9 is recorded exactly once");

    let ended = store
        .revoke_refresh_family(
            &tenant,
            public_cred("hatid-cli"),
            &hash_secret("legacy-refresh"),
        )
        .await
        .expect("revoke the pre-upgrade family");
    assert!(
        matches!(ended, Revocation::Revoked),
        "a family written before 0009 is revocable after it"
    );
    assert!(
        store
            .access_token_revoked(
                &tenant,
                &alice,
                "hatid-cli",
                "unrelated-jti",
                Some(super::grant_ref("legacy:one").as_str()),
                now(),
            )
            .await
            .expect("grant state"),
        "the pre-upgrade family's access tokens are revoked by its grant"
    );
}

/// PostgreSQL: an administrator's lifecycle write queued behind the tenant's lifecycle lock is refused once the
/// administrator's own access token JTI is revoked while the write waits. The token path takes no lifecycle lock,
/// so the revoke commits first. The queued write then changes and audits nothing, while a different JTI of the same
/// administrator still acts.
#[tokio::test]
async fn postgres_admin_mutation_queued_behind_lifecycle_refuses_a_jti_revoked_while_waiting() {
    let app = format!("hatid-admin-jti-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let (tenant, root, _carol) = two_administrators(&store).await;
    let dave = new_user_in(&store, &tenant, "dave").await.id;
    let eve = new_user_in(&store, &tenant, "eve").await.id;
    new_client(&store, &tenant, "hatid-cli").await;
    let authority = |jti: &str| AdminAuthority {
        admin: root.clone(),
        access_generation: 0,
        session: None,
        access: Some(super::AccessIdentity {
            client_id: "hatid-cli".to_owned(),
            jti: jti.to_owned(),
            grant_ref: None,
            expires_at: long_lived(),
        }),
    };

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_holds_tenant_lock(&mut rival_tx, &tenant).await;
    let audits_before = audit_total(&store, &tenant).await;
    let queued = tokio::spawn(set_enabled_as(
        store.clone(),
        tenant.clone(),
        dave.clone(),
        false,
        authority("jti-root"),
    ));
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    store
        .revoke_access_token(
            &tenant,
            &root,
            public_cred("hatid-cli"),
            "jti-root",
            long_lived(),
        )
        .await
        .expect("revoke the administrator's JTI while its write waits");
    rival_tx.commit().await.expect("release the lifecycle lock");

    let outcome = queued.await.expect("join the queued disable");
    assert_eq!(
        outcome_kind(&outcome),
        "Forbidden",
        "the queued write refuses the JTI revoked while it waited: {outcome:?}"
    );
    assert!(
        user_is_enabled(&store, &tenant, &dave).await,
        "dave stays enabled"
    );
    assert_eq!(
        audit_total(&store, &tenant).await,
        audits_before + 1,
        "only the revocation's own audit event is written"
    );
    assert!(
        !audit_actions(&store, &tenant)
            .await
            .iter()
            .any(|action| action == "user.disable"),
        "the refused write audits nothing"
    );
    let other = set_enabled_as(
        store.clone(),
        tenant.clone(),
        eve.clone(),
        false,
        authority("jti-root-other"),
    )
    .await;
    assert_eq!(
        outcome_kind(&other),
        "Ok",
        "a different JTI of the same administrator still acts"
    );
}

/// A family revoke and a rotation of the same family, both queued behind the owner's row lock. Either order ends
/// the family: a rotation queued behind the revoke finds its origin ended, and a rotation that ran first has its
/// successor ended by the revoke. No successor survives.
async fn family_revoke_races_rotation_on_the_user_lock(app: &str, revoke_first: bool) {
    let Some((store, options)) = pg_lock_fixture(app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    alice_with_two_linked_sessions(&store, &tenant.id, &alice.id).await;
    let origin = stored_refresh(&store, &tenant.id, "refresh-b1").await;
    let successor = continuation(&origin, "refresh-b2");

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_locks_user(&mut rival_tx, &tenant.id, &alice.id).await;
    let spawn_family_revoke = |store: &DynStore, tenant: &TenantId| {
        let (store, tenant) = (store.clone(), tenant.clone());
        tokio::spawn(async move {
            store
                .revoke_refresh_family(
                    &tenant,
                    public_cred("hatid-cli"),
                    &hash_secret("refresh-b1"),
                )
                .await
        })
    };
    let (revoke, rotation) = if revoke_first {
        let revoke = spawn_family_revoke(&store, &tenant.id);
        wait_for_lock_waiters(&mut observer, app, 1).await;
        let rotation = spawn_rotate(&store, &tenant.id, &alice.id, "refresh-b1", successor);
        wait_for_lock_waiters(&mut observer, app, 2).await;
        (revoke, rotation)
    } else {
        let rotation = spawn_rotate(&store, &tenant.id, &alice.id, "refresh-b1", successor);
        wait_for_lock_waiters(&mut observer, app, 1).await;
        let revoke = spawn_family_revoke(&store, &tenant.id);
        wait_for_lock_waiters(&mut observer, app, 2).await;
        (revoke, rotation)
    };
    rival_tx.commit().await.expect("release the user");

    let rotated = rotation.await.expect("join rotation").expect("rotate");
    let revoked = revoke.await.expect("join revoke").expect("revoke");
    assert!(
        matches!(revoked, Revocation::Revoked),
        "the family revoke ends the family"
    );
    if revoke_first {
        assert!(
            rotated.is_none(),
            "a rotation queued behind the revoke finds its origin ended"
        );
    } else {
        assert!(rotated.is_some(), "the rotation runs first");
    }
    assert!(
        !token_is_current(&store, &tenant.id, "refresh-b1").await,
        "the origin is ended"
    );
    assert!(
        !token_is_current(&store, &tenant.id, "refresh-b2").await,
        "no successor survives the family revoke"
    );
    assert!(
        token_is_current(&store, &tenant.id, "refresh-a1").await,
        "another session's family survives"
    );
}

#[tokio::test]
async fn postgres_family_revoke_queued_before_rotation_leaves_no_successor() {
    let app = format!("hatid-family-revoke-{}", Uuid::new_v4().simple());
    family_revoke_races_rotation_on_the_user_lock(&app, true).await;
}

#[tokio::test]
async fn postgres_rotation_queued_before_family_revoke_leaves_no_successor() {
    let app = format!("hatid-family-rotate-{}", Uuid::new_v4().simple());
    family_revoke_races_rotation_on_the_user_lock(&app, false).await;
}

/// A revocation that authenticated with a confidential client's old secret, queued behind a rival holding the
/// client's row. Once it gets the lock it judges the client as it now is. A secret rotation or a delete that
/// commits first refuses it (`ClientRefused`) or leaves it `Unchanged`, and writes neither a tombstone nor an audit
/// event. A revoke that commits first keeps its tombstone through the later rotation or delete.
#[expect(
    clippy::too_many_lines,
    reason = "one race states both queue orders, the write, the revoke and the tombstone and audit checks in turn"
)]
async fn client_credential_races_revoke(app: &str, delete: bool, revoke_first: bool) {
    let Some((store, options)) = pg_lock_fixture(app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .upsert_client(&tenant.id, confidential_client("rfc-cli", "old-secret"))
        .await
        .expect("register the confidential client");

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_locks_client(&mut rival_tx, &tenant.id, "rfc-cli", true).await;
    let spawn_revoke = |store: &DynStore, tenant: &TenantId, user: &UserId| {
        let (store, tenant, user) = (store.clone(), tenant.clone(), user.clone());
        tokio::spawn(async move {
            let old = hash_secret("old-secret");
            store
                .revoke_access_token(
                    &tenant,
                    &user,
                    confidential_cred(&old),
                    "jti-client",
                    long_lived(),
                )
                .await
        })
    };
    let spawn_write = move |store: &DynStore, tenant: &TenantId, user: &UserId| {
        let (store, tenant, user) = (store.clone(), tenant.clone(), user.clone());
        tokio::spawn(async move {
            if delete {
                store
                    .delete_client_audited(
                        &tenant,
                        "rfc-cli",
                        lifecycle_audit(&user, "client.delete", json!({})),
                    )
                    .await
            } else {
                store
                    .rotate_client_secret_audited(
                        &tenant,
                        "rfc-cli",
                        &hash_secret("new-secret"),
                        lifecycle_audit(&user, "client.secret.rotate", json!({})),
                    )
                    .await
                    .map(|_| ())
            }
        })
    };
    let (write, revoke) = if revoke_first {
        let revoke = spawn_revoke(&store, &tenant.id, &alice.id);
        wait_for_lock_waiters(&mut observer, app, 1).await;
        let write = spawn_write(&store, &tenant.id, &alice.id);
        wait_for_lock_waiters(&mut observer, app, 2).await;
        (write, revoke)
    } else {
        let write = spawn_write(&store, &tenant.id, &alice.id);
        wait_for_lock_waiters(&mut observer, app, 1).await;
        let revoke = spawn_revoke(&store, &tenant.id, &alice.id);
        wait_for_lock_waiters(&mut observer, app, 2).await;
        (write, revoke)
    };
    rival_tx.commit().await.expect("release the client");

    write
        .await
        .expect("join the client write")
        .expect("the client write commits");
    let outcome = revoke.await.expect("join revoke").expect("revoke");
    let kind = match outcome {
        Revocation::Revoked => "Revoked",
        Revocation::Unchanged => "Unchanged",
        Revocation::ClientRefused => "ClientRefused",
    };
    let (want, tombstoned) = match (revoke_first, delete) {
        (true, _) => ("Revoked", true),
        (false, true) => ("Unchanged", false),
        (false, false) => ("ClientRefused", false),
    };
    assert_eq!(kind, want, "the revocation's outcome");
    assert_eq!(
        access_revoked(&store, &tenant.id, &alice.id, "rfc-cli", "jti-client").await,
        tombstoned,
        "the tombstone exists only when the revoke committed first"
    );
    assert_eq!(
        audit_actions(&store, &tenant.id)
            .await
            .iter()
            .any(|action| action == "token.access_revoked"),
        tombstoned,
        "the revoke audits only when it committed"
    );
}

#[tokio::test]
async fn postgres_secret_rotation_queued_before_revoke_refuses_the_stale_secret() {
    let app = format!("hatid-rotate-revoke-{}", Uuid::new_v4().simple());
    client_credential_races_revoke(&app, false, false).await;
}

#[tokio::test]
async fn postgres_client_delete_queued_before_revoke_leaves_the_revoke_unchanged() {
    let app = format!("hatid-delete-revoke-{}", Uuid::new_v4().simple());
    client_credential_races_revoke(&app, true, false).await;
}

#[tokio::test]
async fn postgres_revoke_queued_before_secret_rotation_keeps_its_tombstone() {
    let app = format!("hatid-revoke-rotate-{}", Uuid::new_v4().simple());
    client_credential_races_revoke(&app, false, true).await;
}

#[tokio::test]
async fn postgres_revoke_queued_before_client_delete_keeps_its_tombstone() {
    let app = format!("hatid-revoke-client-delete-{}", Uuid::new_v4().simple());
    client_credential_races_revoke(&app, true, true).await;
}

/// SQLite: a revocation pinned behind a held write lock checks the client's credential only after the lock. A rival
/// that rotates the client's secret and commits while the revoke waits makes the revoke `ClientRefused`, and it writes
/// neither a tombstone nor an audit event.
#[tokio::test]
async fn sqlite_revoke_pinned_behind_the_write_lock_refuses_a_secret_rotated_while_it_waits() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("open SQLite store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .upsert_client(&tenant.id, confidential_client("rfc-cli", "old-secret"))
        .await
        .expect("register the confidential client");

    let mut rival = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut rival)
        .await
        .expect("rival takes the write lock");
    let old = hash_secret("old-secret");
    let mut revoke = Box::pin(store.revoke_access_token(
        &tenant.id,
        &alice.id,
        confidential_cred(&old),
        "jti-pinned",
        long_lived(),
    ));
    assert!(
        first_poll_is_pending(&mut revoke).await,
        "the revoke's first poll waits behind the rival's write lock"
    );
    sqlx::query("UPDATE clients SET secret_hash = ?1 WHERE tenant_id = ?2 AND id = 'rfc-cli'")
        .bind(hash_secret("new-secret").as_str())
        .bind(tenant.id.0.to_string())
        .execute(&mut rival)
        .await
        .expect("the rival rotates the secret");
    sqlx::query("COMMIT")
        .execute(&mut rival)
        .await
        .expect("rival releases the write lock");

    let outcome = revoke.await.expect("revoke");
    assert!(
        matches!(outcome, Revocation::ClientRefused),
        "the revoke judges the rotated secret once it holds the lock"
    );
    assert!(
        !access_revoked(&store, &tenant.id, &alice.id, "rfc-cli", "jti-pinned").await,
        "a refused revoke writes no tombstone"
    );
    assert!(
        !audit_actions(&store, &tenant.id)
            .await
            .iter()
            .any(|action| action == "token.access_revoked"),
        "a refused revoke audits nothing"
    );
}

/// Deleting a user is an ordinary administrative write, and the audit log is append-only. Every event recorded
/// before the deletion stays exactly as it was, including events the user is the actor of, and the deletion adds
/// its own event.
async fn user_deletion_keeps_every_earlier_audit_event_unchanged(store: DynStore) {
    let (tenant, root, alice) = admin_and_enrolled_user(&store, "alice").await;
    // The administrator authorizes the update of alice's profile. Alice is not an administrator here.
    updated(
        patch_user(
            &store,
            &tenant,
            &root,
            &alice,
            UserPatch {
                display_name: Some(Some("Alice".to_owned())),
                ..UserPatch::default()
            },
        )
        .await,
    );
    // Alice is the actor of an event of her own, which must survive her deletion.
    store
        .append_audit(&tenant, Some(alice.clone()), "user.update", json!({}))
        .await
        .expect("an event naming alice as actor");
    let before = store.list_audit(&tenant).await.expect("audit before");
    assert!(
        before.iter().any(|row| row.actor.as_ref() == Some(&alice)),
        "the user is the actor of an earlier event"
    );
    let outcome = store
        .delete_user_audited(
            &tenant,
            &alice,
            &authority(&root),
            lifecycle_audit(&root, "user.delete", json!({})),
        )
        .await
        .expect("delete");
    assert_eq!(outcome, UserDelete::Deleted);
    let after = store.list_audit(&tenant).await.expect("audit after");
    for row in &before {
        assert!(
            after.contains(row),
            "the earlier event {} keeps its exact values",
            row.action
        );
    }
    assert_eq!(
        after.len(),
        before.len() + 1,
        "the deletion adds exactly one event"
    );
    assert!(
        after
            .iter()
            .any(|row| row.action == "user.delete" && row.actor.as_ref() == Some(&root)),
        "the deletion is recorded by the administrator"
    );
}

mod sqlite {
    use super::*;

    contract_cases!(sqlite_store);
}

mod postgres {
    use super::*;

    contract_cases!(postgres_store);
}

/// A PostgreSQL store whose sessions carry `app` as their application name, with the connection options
/// a rival and an observer connect with. Returns `None` when no PostgreSQL test server is configured.
async fn pg_lock_fixture(app: &str) -> Option<(DynStore, PgConnectOptions)> {
    pg_lock_fixture_with(app, &[]).await
}

/// [`pg_lock_fixture`] with extra session defaults, such as a stricter isolation level for the session.
pub(super) async fn pg_lock_fixture_with(
    app: &str,
    session_defaults: &[(&str, &str)],
) -> Option<(DynStore, PgConnectOptions)> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL lock test: HATID_TEST_POSTGRES_URL is not set");
        return None;
    };
    let schema = create_postgres_schema(&url).await;
    let mut settings = vec![("search_path", schema.as_str())];
    settings.extend_from_slice(session_defaults);
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options(settings);
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone().application_name(app))
            .await
            .expect("open PostgreSQL store"),
    );
    Some((store, options))
}

/// Locks one client row in a rival transaction: exclusively when `exclusive`, otherwise shared.
pub(super) async fn rival_locks_client(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &TenantId,
    client_id: &str,
    exclusive: bool,
) {
    let locked = if exclusive {
        sqlx::query("SELECT id FROM clients WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
    } else {
        sqlx::query("SELECT id FROM clients WHERE tenant_id = $1 AND id = $2 FOR SHARE")
    };
    locked
        .bind(tenant.0)
        .bind(client_id)
        .fetch_one(&mut **tx)
        .await
        .expect("the rival locks the client");
}

/// A redemption that waits behind a client update removing the code grant sees the removal once the update
/// commits, and refuses. The code stays unspent.
#[tokio::test]
async fn postgres_redeem_waiting_on_an_update_refuses_the_removed_grant() {
    let app = format!("hatid-client-grant-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_client_audited(
            &tenant.id,
            public_client("app-w", "Waiting"),
            client_audit(&admin.id, "client.create", "app-w"),
        )
        .await
        .expect("register");
    store
        .create_auth_code(client_code(&tenant.id, &alice.id, "app-w", "code-w"))
        .await
        .expect("code");

    // A rival holds the client row while it removes the authorization code grant.
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_locks_client(&mut rival_tx, &tenant.id, "app-w", true).await;
    sqlx::query("UPDATE clients SET grant_types_json = $1 WHERE tenant_id = $2 AND id = $3")
        .bind(json!(["refresh_token"]).to_string())
        .bind(tenant.id.0)
        .bind("app-w")
        .execute(&mut *rival_tx)
        .await
        .expect("rival drops the code grant");

    let redeem = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let alice_id = alice.id.clone();
        tokio::spawn(async move {
            store
                .redeem_auth_code(
                    &tenant_id,
                    &hash_secret("code-w"),
                    public_binding("app-w"),
                    None,
                    issued_audit(&alice_id),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    rival_tx.commit().await.expect("release the client");

    let redeemed = redeem
        .await
        .expect("join the redemption")
        .expect("a refused redemption is not a database error");
    assert!(
        redeemed.is_none(),
        "the redemption saw the removed grant once the update committed"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-w"))
            .await
            .expect("peek")
            .is_some_and(|row| row.used_at.is_none()),
        "the refused code stays unspent"
    );
}

/// A code issue queued behind a client deletion stores nothing. Once the deletion commits, the issue finds
/// no client and fails with a conflict, not with a foreign-key error.
#[tokio::test]
async fn postgres_code_issue_queued_behind_a_delete_stores_nothing() {
    let app = format!("hatid-client-issue-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    new_app_client(&store, &tenant.id).await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    let live = hash_secret("session-carol");

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_locks_client(&mut rival_tx, &tenant.id, "app", true).await;

    let delete = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let admin = admin.clone();
        tokio::spawn(async move {
            store
                .delete_client_audited(
                    &tenant_id,
                    "app",
                    client_audit(&admin, "client.delete", "app"),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    let issue = {
        let store = store.clone();
        let code = auth_code_row(&tenant.id, &carol.id, "code-queued");
        let live = live.clone();
        tokio::spawn(async move { store.create_auth_code_for_session(code, &live).await })
    };
    wait_for_lock_waiters(&mut observer, &app, 2).await;
    rival_tx.commit().await.expect("release the client");

    delete
        .await
        .expect("join the deletion")
        .expect("the deletion commits");
    let issued = issue.await.expect("join the issue");
    assert!(
        matches!(issued, Err(StoreError::Conflict(_))),
        "a client deleted while the issue waited is a conflict: {issued:?}"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-queued"))
            .await
            .expect("peek")
            .is_none(),
        "no code is stored for the deleted client"
    );
}

/// Redeems `code-s2` for `app-s2` in a task, presenting `presented` as the client's secret.
fn spawn_redeem_s2(
    store: DynStore,
    tenant: TenantId,
    user: UserId,
    presented: String,
) -> tokio::task::JoinHandle<Result<Option<AuthCodeRow>, StoreError>> {
    tokio::spawn(async move {
        let binding = CodeBinding {
            client_id: "app-s2",
            grant: "authorization_code",
            secret_hash: Some(presented.as_str()),
            redirect_uri: APP_REDIRECT,
            challenge: None,
        };
        store
            .redeem_auth_code(
                &tenant,
                &hash_secret("code-s2"),
                binding,
                None,
                issued_audit(&user),
            )
            .await
    })
}

/// A redemption that waits behind a secret rotation presents the old secret. Once the rotation commits the
/// old secret no longer admits it, and the same code redeems with the new one.
#[tokio::test]
async fn postgres_redeem_waiting_on_a_rotation_refuses_the_old_secret() {
    let app = format!("hatid-client-secret-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_client_audited(
            &tenant.id,
            confidential_client("app-s2", "old-s2"),
            client_audit(&admin.id, "client.create", "app-s2"),
        )
        .await
        .expect("register");
    store
        .create_auth_code(client_code(&tenant.id, &alice.id, "app-s2", "code-s2"))
        .await
        .expect("code");
    let old = hash_secret("old-s2");
    let fresh = hash_secret("new-s2");

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_locks_client(&mut rival_tx, &tenant.id, "app-s2", true).await;

    // The rotation queues first, then the redemption queues behind it on the same row.
    let rotate = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let admin_id = admin.id.clone();
        let fresh = fresh.clone();
        tokio::spawn(async move {
            store
                .rotate_client_secret_audited(
                    &tenant_id,
                    "app-s2",
                    &fresh,
                    client_audit(&admin_id, "client.secret.rotate", "app-s2"),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    let redeem = spawn_redeem_s2(
        store.clone(),
        tenant.id.clone(),
        alice.id.clone(),
        old.as_str().to_owned(),
    );
    wait_for_lock_waiters(&mut observer, &app, 2).await;
    rival_tx.commit().await.expect("release the client");

    rotate
        .await
        .expect("join the rotation")
        .expect("the rotation commits");
    let stale = redeem
        .await
        .expect("join the redemption")
        .expect("a stale secret is not a database error");
    assert!(
        stale.is_none(),
        "the old secret no longer admits the redemption once the rotation committed"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-s2"))
            .await
            .expect("peek")
            .is_some_and(|row| row.used_at.is_none()),
        "the refused code stays unspent"
    );

    let current = spawn_redeem_s2(
        store.clone(),
        tenant.id.clone(),
        alice.id.clone(),
        fresh.as_str().to_owned(),
    )
    .await
    .expect("join the redemption")
    .expect("redeem with the current secret");
    assert!(current.is_some(), "the current secret redeems the code");
}

/// A deletion that waits behind an in-flight token spend removes the rows that spend committed while the
/// deletion waited. The dependents are read after the client lock is held, not before it. The session
/// defaults to REPEATABLE READ, so the deletion's own READ COMMITTED setting is what lets it see them.
#[tokio::test]
async fn postgres_delete_waiting_on_an_in_flight_token_removes_its_rows() {
    let app = format!("hatid-client-delete-{}", Uuid::new_v4().simple());
    let repeatable = [("default_transaction_isolation", "repeatable read")];
    let Some((store, options)) = pg_lock_fixture_with(&app, &repeatable).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    store
        .create_client_audited(
            &tenant.id,
            public_client("app-y", "Delete"),
            client_audit(&admin.id, "client.create", "app-y"),
        )
        .await
        .expect("register");
    store
        .create_auth_code(client_code(&tenant.id, &alice.id, "app-y", "code-y"))
        .await
        .expect("code");

    // The rival holds the client shared, as an in-flight spend does, and writes a refresh token for the
    // client in its own transaction. The deletion waits behind the shared lock and sees that row once the
    // rival commits.
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_locks_client(&mut rival_tx, &tenant.id, "app-y", false).await;
    let successor = hash_secret("refresh-y");
    sqlx::query(
        "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, family_id, scope, \
         auth_time, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(successor.as_str())
    .bind(tenant.id.0)
    .bind("app-y")
    .bind(alice.id.0)
    .bind("family-y")
    .bind("openid offline_access")
    .bind(now())
    .bind(future())
    .execute(&mut *rival_tx)
    .await
    .expect("rival writes a refresh token for the client");

    let delete = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let admin_id = admin.id.clone();
        tokio::spawn(async move {
            store
                .delete_client_audited(
                    &tenant_id,
                    "app-y",
                    client_audit(&admin_id, "client.delete", "app-y"),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    rival_tx.commit().await.expect("release the client");

    delete
        .await
        .expect("join the deletion")
        .expect("the deletion commits");
    assert!(
        store
            .get_client(&tenant.id, "app-y")
            .await
            .expect("get")
            .is_none(),
        "the client is gone"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &successor)
            .await
            .expect("peek")
            .is_none(),
        "a refresh token committed while the deletion waited is removed with the client"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-y"))
            .await
            .expect("peek")
            .is_none(),
        "the client's code is removed with it"
    );
}

/// A code or token presented by a client other than its owner is refused before any lock on that other
/// client. A rival holds the other client's row for the whole check, and each refusal returns at once.
#[tokio::test]
async fn postgres_another_clients_code_and_token_are_refused_without_waiting() {
    let app = format!("hatid-client-isolation-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    for id in ["app-o", "app-other"] {
        store
            .create_client_audited(
                &tenant.id,
                public_client(id, id),
                client_audit(&admin.id, "client.create", id),
            )
            .await
            .expect("register");
    }
    store
        .create_auth_code(client_code(&tenant.id, &alice.id, "app-o", "code-o"))
        .await
        .expect("code");
    store
        .create_refresh_token(client_refresh(
            &tenant.id,
            &alice.id,
            "app-o",
            "refresh-o",
            "openid offline_access",
        ))
        .await
        .expect("refresh token");
    let origin = stored_refresh(&store, &tenant.id, "refresh-o").await;

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_locks_client(&mut rival_tx, &tenant.id, "app-other", true).await;

    // A wait would exceed the bound and fail the test; a correct refusal returns at once.
    let bound = std::time::Duration::from_secs(20);
    let redeemed = tokio::time::timeout(
        bound,
        store.redeem_auth_code(
            &tenant.id,
            &hash_secret("code-o"),
            public_binding("app-other"),
            None,
            issued_audit(&alice.id),
        ),
    )
    .await
    .expect("the refusal did not wait for the other client's lock")
    .expect("a foreign code is not a database error");
    assert!(redeemed.is_none(), "another client cannot redeem the code");

    let rotated = tokio::time::timeout(
        bound,
        store.rotate_refresh_token(
            &tenant.id,
            &hash_secret("refresh-o"),
            refresh_check("app-other"),
            Some(continuation(&origin, "refresh-o2")),
            issued_audit(&alice.id),
        ),
    )
    .await
    .expect("the refusal did not wait for the other client's lock")
    .expect("a foreign token is not a database error");
    assert!(rotated.is_none(), "another client cannot rotate the token");

    let replayed = tokio::time::timeout(
        bound,
        store.replay_refresh_token(
            &tenant.id,
            &hash_secret("refresh-o"),
            refresh_check("app-other"),
        ),
    )
    .await
    .expect("the refusal did not wait for the other client's lock")
    .expect("a foreign replay is not a database error");
    assert!(!replayed, "another client's replay revokes nothing");

    rival_tx.commit().await.expect("release the other client");
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-o"))
            .await
            .expect("peek")
            .is_some_and(|row| row.used_at.is_none()),
        "the code stays unspent"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-o"))
            .await
            .expect("peek")
            .is_some(),
        "the token stays current"
    );
}

/// A client update that waits for a rival's row lock keeps both its own change and the rival's committed
/// change, even when the session defaults to REPEATABLE READ: every client write sets READ COMMITTED first.
#[tokio::test]
async fn postgres_client_writes_merge_when_the_session_defaults_to_repeatable_read() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL client merge test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([
            ("search_path", schema.as_str()),
            ("default_transaction_isolation", "repeatable read"),
        ]);
    let app = format!("hatid-client-merge-{}", Uuid::new_v4().simple());
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone().application_name(&app))
            .await
            .expect("open PostgreSQL store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    store
        .create_client_audited(
            &tenant.id,
            confidential_client("app-v", "old-v"),
            client_audit(&admin.id, "client.create", "app-v"),
        )
        .await
        .expect("register");
    let fresh = hash_secret("new-v");

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_locks_client(&mut rival_tx, &tenant.id, "app-v", true).await;

    let rename = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let admin_id = admin.id.clone();
        tokio::spawn(async move {
            store
                .update_client_audited(
                    &tenant_id,
                    "app-v",
                    ClientPatch {
                        id_token_signed_response_alg: None,
                        name: Some("Merged".to_owned()),
                        ..ClientPatch::default()
                    },
                    client_audit(&admin_id, "client.update", "app-v"),
                )
                .await
        })
    };
    let rotate = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let admin_id = admin.id.clone();
        let fresh = fresh.clone();
        tokio::spawn(async move {
            store
                .rotate_client_secret_audited(
                    &tenant_id,
                    "app-v",
                    &fresh,
                    client_audit(&admin_id, "client.secret.rotate", "app-v"),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 2).await;
    sqlx::query("UPDATE clients SET skip_consent = FALSE WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.id.0)
        .bind("app-v")
        .execute(&mut *rival_tx)
        .await
        .expect("rival turns consent off");
    rival_tx.commit().await.expect("release the client");

    rename
        .await
        .expect("join the update")
        .expect("the update is not a serialization failure");
    rotate
        .await
        .expect("join the rotation")
        .expect("the rotation is not a serialization failure");
    let stored = client_of(&store, &tenant.id, "app-v").await;
    assert_eq!(stored.name, "Merged", "the update's name is kept");
    assert!(!stored.skip_consent, "the rival's consent change is kept");
    assert_eq!(
        stored.secret_hash.as_deref(),
        Some(fresh.as_str()),
        "the rotation's hash is kept"
    );
}

/// A redemption is in flight, holding the code's row, when a reset runs. The successor the redemption
/// commits must not survive the reset: the reset either queues behind the redemption's user lock, or
/// it reaches the code afterwards, and in both cases it revokes the successor.
#[tokio::test]
async fn postgres_reset_revokes_a_successor_redeemed_during_the_reset() {
    let app = format!("hatid-reset-code-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    new_app_client(&store, &tenant.id).await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let carol = enrolled_with_live_tokens(&store, &tenant.id, "carol", "cred-carol-old").await;
    assert!(matches!(
        reset_issue_outcome(&store, &tenant.id, &admin.id, &carol.id, "race-reset").await,
        ResetIssue::Issued
    ));
    let code = auth_code_row(&tenant.id, &carol.id, "race-code");
    store
        .create_auth_code(code.clone())
        .await
        .expect("create the code");
    let successor = code_continuation(&code, "race-successor");

    // The rival holds the code's row, so the redemption queues behind it.
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT code_hash FROM auth_codes WHERE code_hash = $1 FOR UPDATE")
        .bind(code.code_hash.as_str())
        .fetch_one(&mut *rival_tx)
        .await
        .expect("rival locks the code");

    let redemption = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user_id = carol.id.clone();
        tokio::spawn(async move {
            store
                .redeem_auth_code(
                    &tenant_id,
                    &hash_secret("race-code"),
                    CodeBinding {
                        client_id: "app",
                        grant: "authorization_code",
                        secret_hash: None,
                        redirect_uri: "https://app.example/cb",
                        challenge: None,
                    },
                    Some(successor),
                    issued_audit(&user_id),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    let reset = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user_id = carol.id.clone();
        tokio::spawn(async move {
            store
                .complete_reset(
                    &tenant_id,
                    &hash_secret("race-reset"),
                    reset_completion(&user_id, "cred-carol-new"),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 2).await;
    rival_tx.commit().await.expect("release the code");

    let redeemed = redemption.await.expect("join redemption").expect("redeem");
    assert!(redeemed.is_some(), "the redemption wins the code");
    let outcome = reset.await.expect("join reset").expect("complete reset");
    assert!(outcome.is_some(), "the reset link stays spendable");
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("race-successor"))
            .await
            .expect("peek the successor")
            .is_none(),
        "a successor committed by a redemption during the reset must not stay current"
    );
}

/// A rotation of carol's current refresh token is in flight, holding that token's row, when a reset
/// runs. The successor the rotation commits must not survive the reset.
#[tokio::test]
async fn postgres_reset_revokes_a_successor_rotated_during_the_reset() {
    let app = format!("hatid-reset-rotate-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let carol = enrolled_with_live_tokens(&store, &tenant.id, "carol", "cred-carol-old").await;
    assert!(matches!(
        reset_issue_outcome(&store, &tenant.id, &admin.id, &carol.id, "race-reset").await,
        ResetIssue::Issued
    ));
    let old = stored_refresh(&store, &tenant.id, "refresh-carol").await;
    let successor = continuation(&old, "race-successor");

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT token_hash FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE")
        .bind(old.token_hash.as_str())
        .fetch_one(&mut *rival_tx)
        .await
        .expect("rival locks the old token");

    let rotation = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user_id = carol.id.clone();
        tokio::spawn(async move {
            store
                .rotate_refresh_token(
                    &tenant_id,
                    &hash_secret("refresh-carol"),
                    refresh_check("app"),
                    Some(successor),
                    issued_audit(&user_id),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    let reset = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user_id = carol.id.clone();
        tokio::spawn(async move {
            store
                .complete_reset(
                    &tenant_id,
                    &hash_secret("race-reset"),
                    reset_completion(&user_id, "cred-carol-new"),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 2).await;
    rival_tx.commit().await.expect("release the old token");

    let rotated = rotation.await.expect("join rotation").expect("rotate");
    assert!(rotated.is_some(), "the rotation wins against the rival");
    let outcome = reset.await.expect("join reset").expect("complete reset");
    assert!(outcome.is_some(), "the reset link stays spendable");
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("race-successor"))
            .await
            .expect("peek the successor")
            .is_none(),
        "a successor rotated during the reset must not stay current"
    );
}

/// Two users with a live reset link and a live enrollment link, with the passkeys of the unenrolled
/// user removed underneath the store. Returns the tenant, the admin and erin. Used by the backend tests
/// that check each link's purpose against a state the store API refuses to create.
async fn unenrolled_with_both_link_kinds(store: &DynStore) -> (TenantRow, UserId) {
    let tenant = new_tenant(store, "default").await;
    let (_carol, admin) = reset_fixture(store, &tenant.id).await;
    let erin = UserId(Uuid::new_v4());
    store
        .create_user_with_enrollment(
            &tenant.id,
            erin.clone(),
            new_user("erin"),
            enrollment("enroll-erin", future()),
            user_create_audit(admin.clone(), &erin, "erin"),
        )
        .await
        .expect("create erin with an enrollment link");
    store
        .add_passkey(&tenant.id, passkey_for(&erin, "cred-erin"))
        .await
        .expect("erin enrolls");
    assert!(matches!(
        reset_issue_outcome(store, &tenant.id, &admin, &erin, "reset-erin").await,
        ResetIssue::Issued
    ));
    (tenant, admin)
}

/// The checks a backend's raw removal of erin's passkeys must see: issuing a reset leaves the
/// enrollment link alone, a reset link never enrolls, and issuing an enrollment leaves the reset link
/// unrevoked. Each assertion fails if the purpose predicate or the purpose-scoped revocation is missing.
async fn assert_links_stay_within_their_purpose(
    store: &DynStore,
    tenant: &TenantId,
    admin: &UserId,
    erin: &UserId,
) {
    assert!(
        store
            .peek_enrollment(tenant, &hash_secret("enroll-erin"))
            .await
            .expect("peek enrollment")
            .is_some(),
        "issuing a reset leaves the enrollment link live"
    );
    assert!(
        store
            .peek_enrollment(tenant, &hash_secret("reset-erin"))
            .await
            .expect("peek the reset link as enrollment")
            .is_none(),
        "a reset link never enrolls"
    );
    assert!(
        store
            .complete_enrollment(
                tenant,
                &hash_secret("reset-erin"),
                enrollment_completion(erin, "cred-erin-enrolled")
            )
            .await
            .expect("complete the reset link as enrollment")
            .is_none(),
        "a reset link cannot complete an enrollment"
    );
    let issued = store
        .issue_enrollment(
            tenant,
            erin,
            enrollment("enroll-erin-2", future()),
            enrollment_issue_audit(admin, erin, "erin"),
        )
        .await
        .expect("issue an enrollment link");
    assert!(matches!(issued, EnrollmentIssue::Issued));
    assert!(
        store
            .peek_enrollment(tenant, &hash_secret("enroll-erin"))
            .await
            .expect("peek the old enrollment link")
            .is_none(),
        "issuing an enrollment revokes the earlier enrollment link"
    );
    assert!(
        store
            .peek_enrollment(tenant, &hash_secret("enroll-erin-2"))
            .await
            .expect("peek the new enrollment link")
            .is_some(),
        "the new enrollment link is live"
    );
}

/// The reset link of an unenrolled user keeps its purpose on PostgreSQL, where the enrollment
/// predicates and the revocation predicates are checked against rows the store API cannot write.
#[tokio::test]
async fn postgres_link_purposes_hold_for_an_unenrolled_user() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL purpose test: HATID_TEST_POSTGRES_URL is not set");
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
    let (tenant, admin) = unenrolled_with_both_link_kinds(&store).await;
    let erin = new_user_id_of(&store, &tenant.id, "erin").await;
    sqlx::query("DELETE FROM passkeys WHERE tenant_id = $1 AND user_id = $2")
        .bind(tenant.id.0)
        .bind(erin.0)
        .execute(concrete.pool_for_tests())
        .await
        .expect("remove erin's passkeys underneath the store");
    assert_links_stay_within_their_purpose(&store, &tenant.id, &admin, &erin).await;
    let live: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NULL FROM enrollment_tokens WHERE token_hash = $1",
    )
    .bind(hash_secret("reset-erin").as_str())
    .fetch_one(concrete.pool_for_tests())
    .await
    .expect("read the reset link row");
    assert!(live, "issuing an enrollment never revokes a reset link");
}

/// The same purpose checks on SQLite, against the same underneath-the-store removal.
#[tokio::test]
async fn sqlite_link_purposes_hold_for_an_unenrolled_user() {
    let concrete = Arc::new(
        super::sqlite::SqliteStore::in_memory()
            .await
            .expect("open in-memory SQLite"),
    );
    let store: DynStore = concrete.clone();
    let (tenant, admin) = unenrolled_with_both_link_kinds(&store).await;
    let erin = new_user_id_of(&store, &tenant.id, "erin").await;
    // SQLite keeps ids as text.
    sqlx::query("DELETE FROM passkeys WHERE tenant_id = ?1 AND user_id = ?2")
        .bind(tenant.id.0.to_string())
        .bind(erin.0.to_string())
        .execute(concrete.pool_for_tests())
        .await
        .expect("remove erin's passkeys underneath the store");
    assert_links_stay_within_their_purpose(&store, &tenant.id, &admin, &erin).await;
    let live: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NULL FROM enrollment_tokens WHERE token_hash = ?1",
    )
    .bind(hash_secret("reset-erin").as_str())
    .fetch_one(concrete.pool_for_tests())
    .await
    .expect("read the reset link row");
    assert!(live, "issuing an enrollment never revokes a reset link");
}

/// The id of the user with `username` in `tenant`.
async fn new_user_id_of(store: &DynStore, tenant: &TenantId, username: &str) -> UserId {
    store
        .list_users(tenant)
        .await
        .expect("list users")
        .into_iter()
        .find(|u| u.username == username)
        .expect("the user exists")
        .id
}

/// A reset link of carol cannot reset enrolled dave: the link's user must own the passkey the
/// completion replaces. Dave's passkey, session, refresh token and code survive, and carol's link stays
/// spendable.
async fn reset_link_is_bound_to_its_own_user(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    let dave = enrolled_with_live_tokens(&store, &tenant.id, "dave", "cred-dave").await;
    assert!(matches!(
        reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "carol-reset").await,
        ResetIssue::Issued
    ));
    let refused = store
        .complete_reset(
            &tenant.id,
            &hash_secret("carol-reset"),
            reset_completion(&dave.id, "cred-dave-new"),
        )
        .await
        .expect("complete carol's link for dave");
    assert!(refused.is_none(), "carol's link cannot reset dave");
    let keys = store
        .passkeys_for_user(&tenant.id, &dave.id)
        .await
        .expect("list dave's passkeys");
    let ids: Vec<&str> = keys.iter().map(|k| k.credential_id.as_str()).collect();
    assert_eq!(ids, ["cred-dave"], "dave keeps his passkey");
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("session-dave"))
            .await
            .expect("read dave's session")
            .is_some(),
        "dave keeps his session"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-dave"))
            .await
            .expect("peek dave's refresh token")
            .is_some(),
        "dave keeps his refresh token"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-dave"))
            .await
            .expect("peek dave's code")
            .is_some(),
        "dave keeps his authorization code"
    );
    assert!(
        store
            .peek_reset(&tenant.id, &hash_secret("carol-reset"))
            .await
            .expect("peek carol's link")
            .is_some(),
        "carol's link is untouched"
    );
}

/// A reset link, and a session of carol's, mean nothing in another tenant. Both tenants hold their own
/// users, and a recent session from one tenant cannot change the other's passkeys.
async fn reset_and_recent_sessions_are_tenant_scoped(store: DynStore) {
    let home = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &home.id).await;
    assert!(matches!(
        reset_issue_outcome(&store, &home.id, &admin, &carol.id, "home-reset").await,
        ResetIssue::Issued
    ));
    let other = new_tenant(&store, "other").await;
    let erin = enrolled_with_live_tokens(&store, &other.id, "erin", "cred-erin").await;
    assert!(
        store
            .peek_reset(&other.id, &hash_secret("home-reset"))
            .await
            .expect("peek the home link in another tenant")
            .is_none(),
        "a link from one tenant is refused in another"
    );
    assert!(
        store
            .complete_reset(
                &other.id,
                &hash_secret("home-reset"),
                reset_completion(&erin.id, "cred-erin-new")
            )
            .await
            .expect("complete the home link in another tenant")
            .is_none(),
        "a link from one tenant cannot reset a user of another"
    );
    let issued = store
        .issue_reset(
            &other.id,
            &carol.id,
            reset_link("other-reset", future()),
            reset_issue_audit(&erin.id, &carol.id),
        )
        .await
        .expect("issue a reset for a foreign user");
    assert!(
        matches!(issued, ResetIssue::NoSuchUser),
        "no foreign user is reset"
    );

    let session = session_signed_in_ago(&store, &home.id, &carol.id, "home-recent", 0).await;
    let window = recent_window(&session, &carol.id);
    let passkey_id = store
        .passkeys_for_user(&home.id, &carol.id)
        .await
        .expect("list carol's passkeys")[0]
        .id;
    assert!(matches!(
        store
            .add_passkey_recent(
                &other.id,
                &window,
                passkey_for(&carol.id, "cred-cross"),
                account_audit("user.passkey.add", &carol.id),
            )
            .await
            .expect("add with a foreign session"),
        AccountChange::ReauthRequired
    ));
    assert!(matches!(
        store
            .remove_passkey_recent(
                &other.id,
                &window,
                passkey_id,
                account_audit("user.passkey.remove", &carol.id),
            )
            .await
            .expect("remove with a foreign session"),
        FactorRemoval::ReauthRequired
    ));
    let keys = store
        .passkeys_for_user(&home.id, &carol.id)
        .await
        .expect("list carol's passkeys");
    assert_eq!(keys.len(), 1, "the home passkeys are unchanged");
    assert!(
        store
            .peek_reset(&home.id, &hash_secret("home-reset"))
            .await
            .expect("peek the home link")
            .is_some(),
        "the home link is untouched by the foreign calls"
    );
}

/// A reset link of carol that expires while the reset waits for carol's row lock is not spent, and
/// nothing the reset would have changed is written. The reset reads the clock after it holds the lock.
#[tokio::test]
async fn postgres_reset_expiry_is_rechecked_after_waiting_for_the_user_lock() {
    let app = format!("hatid-reset-user-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let carol = enrolled_with_live_tokens(&store, &tenant.id, "carol", "cred-carol-old").await;
    let expires_at = now() + HELD_LINK_TTL;
    assert!(matches!(
        store
            .issue_reset(
                &tenant.id,
                &carol.id,
                reset_link("held-reset", expires_at),
                reset_issue_audit(&admin.id, &carol.id),
            )
            .await
            .expect("issue"),
        ResetIssue::Issued
    ));
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT id FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(tenant.id.0)
        .bind(carol.id.0)
        .fetch_one(&mut *rival_tx)
        .await
        .expect("rival locks carol's row");
    let task = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user_id = carol.id.clone();
        tokio::spawn(async move {
            store
                .complete_reset(
                    &tenant_id,
                    &hash_secret("held-reset"),
                    reset_completion(&user_id, "cred-held-new"),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    assert_link_live(expires_at, "the reset queued behind carol's row lock");
    wait_past_expiry(expires_at).await;
    rival_tx.commit().await.expect("release carol's row");

    let outcome = task.await.expect("join").expect("complete");
    assert!(
        outcome.is_none(),
        "an expired link is not spent under the lock"
    );
    let ids: Vec<String> = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .expect("passkeys")
        .into_iter()
        .map(|p| p.credential_id)
        .collect();
    assert_eq!(ids, ["cred-carol-old"], "no passkey is replaced");
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("session-carol"))
            .await
            .expect("session")
            .is_some(),
        "no session is ended"
    );
    assert!(
        !audit_actions(&store, &tenant.id)
            .await
            .contains(&"user.reset.complete".to_owned()),
        "no reset is audited"
    );
}

/// A reset link that expires while the reset waits for the link's own row lock is refused after the
/// wait, and the reset's earlier deletes roll back with it.
#[tokio::test]
async fn postgres_reset_expiry_is_rechecked_after_waiting_for_the_link_lock() {
    let app = format!("hatid-reset-link-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let carol = enrolled_with_live_tokens(&store, &tenant.id, "carol", "cred-carol-old").await;
    let expires_at = now() + HELD_LINK_TTL;
    store
        .issue_reset(
            &tenant.id,
            &carol.id,
            reset_link("held-link", expires_at),
            reset_issue_audit(&admin.id, &carol.id),
        )
        .await
        .expect("issue");
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("SELECT token_hash FROM enrollment_tokens WHERE token_hash = $1 FOR UPDATE")
        .bind(hash_secret("held-link").as_str())
        .fetch_one(&mut *rival_tx)
        .await
        .expect("rival locks the link's row");
    let task = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user_id = carol.id.clone();
        tokio::spawn(async move {
            store
                .complete_reset(
                    &tenant_id,
                    &hash_secret("held-link"),
                    reset_completion(&user_id, "cred-held-new"),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    assert_link_live(expires_at, "the reset queued behind the link's row lock");
    wait_past_expiry(expires_at).await;
    rival_tx.commit().await.expect("release the link's row");

    let outcome = task.await.expect("join").expect("complete");
    assert!(
        outcome.is_none(),
        "a link that expired during the wait is refused"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("session-carol"))
            .await
            .expect("session")
            .is_some(),
        "the session deleted by the refused reset is restored"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-carol"))
            .await
            .expect("refresh token")
            .is_some(),
        "the refresh token revoked by the refused reset is restored"
    );
}

/// A reset link that expires while `peek_reset` waits behind a table lock is not returned. The lookup
/// reads the clock after its query returns, so the wait counts.
#[tokio::test]
async fn postgres_peek_reset_refuses_a_link_that_expires_while_waiting_for_a_lock() {
    let app = format!("hatid-peek-reset-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let carol = enrolled_with_live_tokens(&store, &tenant.id, "carol", "cred-carol-old").await;
    let expires_at = now() + HELD_LINK_TTL;
    store
        .issue_reset(
            &tenant.id,
            &carol.id,
            reset_link("peeked-link", expires_at),
            reset_issue_audit(&admin.id, &carol.id),
        )
        .await
        .expect("issue");
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    sqlx::query("LOCK TABLE enrollment_tokens IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *rival_tx)
        .await
        .expect("rival locks the table");
    let task = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        tokio::spawn(async move {
            store
                .peek_reset(&tenant_id, &hash_secret("peeked-link"))
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    assert_link_live(expires_at, "the peek queued behind the table lock");
    wait_past_expiry(expires_at).await;
    rival_tx.commit().await.expect("release the table");
    let peeked = task.await.expect("join").expect("peek");
    assert!(
        peeked.is_none(),
        "a link that expired during the peek's wait is not returned"
    );
}

/// On SQLite, a reset that expires while it waits for the write lock is refused after the wait.
#[tokio::test]
async fn sqlite_reset_expiry_is_rechecked_after_waiting_for_the_write_lock() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("open SQLite store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let carol = enrolled_with_live_tokens(&store, &tenant.id, "carol", "cred-carol-old").await;
    let expires_at = now() + HELD_LINK_TTL;
    store
        .issue_reset(
            &tenant.id,
            &carol.id,
            reset_link("sqlite-held", expires_at),
            reset_issue_audit(&admin.id, &carol.id),
        )
        .await
        .expect("issue");
    let mut rival = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut rival)
        .await
        .expect("rival takes the write lock");
    assert_link_live(expires_at, "the reset started behind the write lock");
    let held = hash_secret("sqlite-held");
    let mut completion = Box::pin(store.complete_reset(
        &tenant.id,
        &held,
        reset_completion(&carol.id, "cred-held-new"),
    ));
    assert!(
        first_poll_is_pending(&mut completion).await,
        "the reset's first poll must wait behind the rival's write lock"
    );
    wait_past_expiry(expires_at).await;
    sqlx::query("COMMIT")
        .execute(&mut rival)
        .await
        .expect("rival releases the write lock");
    let outcome = completion.await.expect("complete");
    assert!(
        outcome.is_none(),
        "a link that expired during the wait is refused"
    );
}

/// A reset cancelled after its `BEGIN IMMEDIATE` statement has started, while a rival still holds the
/// SQLite write lock, changes nothing. Afterwards the lock is free, the link is still spendable, no
/// credential was replaced, no recovery was audited, and a retry spends the link.
///
/// The cancel point is the statement probe, not the first poll, so the statement is known to be in
/// SQLite rather than in the pool's connection acquire.
#[tokio::test]
async fn sqlite_cancelled_reset_leaves_no_open_transaction() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let probe = Arc::new(super::sqlite::StatementProbe::default());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open_probed(&url, probe.clone())
            .await
            .expect("open probed SQLite store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let admin = new_user_in(&store, &tenant.id, "admin").await;
    let carol = enrolled_with_live_tokens(&store, &tenant.id, "carol", "cred-carol-old").await;
    store
        .issue_reset(
            &tenant.id,
            &carol.id,
            reset_link("cancel-link", future()),
            reset_issue_audit(&admin.id, &carol.id),
        )
        .await
        .expect("issue");
    let mut rival = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut rival)
        .await
        .expect("rival takes the write lock");

    let cancel = hash_secret("cancel-link");
    let statement_started = probe.arm();
    let pending = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let cancel = cancel.clone();
        let completion = reset_completion(&carol.id, "cred-cancelled");
        tokio::spawn(async move { store.complete_reset(&tenant_id, &cancel, completion).await })
    };
    tokio::time::timeout(BARRIER_BOUND, statement_started)
        .await
        .expect("the BEGIN IMMEDIATE statement started within the bound")
        .expect("the statement probe fired");
    assert!(
        !pending.is_finished(),
        "the reset is still waiting behind the rival after its statement started"
    );
    // Cancel the reset while its statement is queued behind the rival's write lock.
    pending.abort();
    assert!(
        pending
            .await
            .expect_err("the reset was cancelled")
            .is_cancelled()
    );
    sqlx::query("COMMIT")
        .execute(&mut rival)
        .await
        .expect("rival releases the write lock");

    // The aborted reset's BEGIN and ROLLBACK may still be queued on the store's one SQLite worker,
    // behind the rival's commit. A read on the same one-connection store runs after them, so the lock
    // assertion below does not race them. Nothing is changed by this read.
    let settled = tokio::time::timeout(BARRIER_BOUND, store.peek_reset(&tenant.id, &cancel))
        .await
        .expect("the store answers behind the aborted reset's queued statements")
        .expect("peek");
    assert!(settled.is_some(), "the cancelled reset spent nothing");
    assert_write_lock_is_free(&url).await;
    assert!(
        store
            .peek_reset(&tenant.id, &cancel)
            .await
            .expect("peek")
            .is_some(),
        "the cancelled reset spent nothing"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &carol.id)
            .await
            .expect("passkeys")
            .len(),
        1,
        "the cancelled reset replaced nothing"
    );
    assert_eq!(
        audit_count(&store, &tenant.id, "user.reset.complete").await,
        0,
        "the cancelled reset audited no recovery"
    );
    let retry = store
        .complete_reset(
            &tenant.id,
            &cancel,
            reset_completion(&carol.id, "cred-retry"),
        )
        .await
        .expect("retry");
    assert!(retry.is_some(), "the retry spends the link");
}

/// Issuing a reset leaves every credential the user holds usable, and reissuing revokes only the
/// earlier reset link.
async fn issuing_a_reset_leaves_every_credential_usable(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "first-link").await;
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "second-link").await;
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &carol.id)
            .await
            .expect("passkeys")
            .len(),
        1,
        "issuing a reset removes no passkey"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("session-carol"))
            .await
            .expect("session")
            .is_some(),
        "the session survives issuance"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-carol"))
            .await
            .expect("refresh")
            .is_some(),
        "the refresh token survives issuance"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-carol"))
            .await
            .expect("code")
            .is_some(),
        "the authorization code survives issuance"
    );
    assert!(
        store
            .peek_reset(&tenant.id, &hash_secret("first-link"))
            .await
            .expect("peek")
            .is_none(),
        "the earlier link is revoked"
    );
    assert!(
        store
            .peek_reset(&tenant.id, &hash_secret("second-link"))
            .await
            .expect("peek")
            .is_some(),
        "the new link is live"
    );
}

/// A reset that fails, on a duplicate credential or an unknown audit actor, changes nothing: the link
/// stays spendable, the passkey, session, refresh token and code survive, no reset is audited, and a
/// retry with a fresh credential succeeds.
async fn failed_reset_leaves_every_prior_state_and_the_link(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    let dave = enrolled_with_live_tokens(&store, &tenant.id, "dave", "cred-dave").await;
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "failing-link").await;
    let generation = carol.access_generation;
    assert!(
        store
            .complete_reset(
                &tenant.id,
                &hash_secret("failing-link"),
                reset_completion(&carol.id, "cred-dave"),
            )
            .await
            .is_err(),
        "a credential that belongs to another user conflicts"
    );
    assert!(
        store
            .complete_reset(
                &tenant.id,
                &hash_secret("failing-link"),
                ResetCompletion {
                    credential: NewCredential::Passkey(passkey_for(&carol.id, "cred-carol-audit")),
                    audit: unknown_actor_audit(),
                },
            )
            .await
            .is_err(),
        "an audit event with an unknown actor fails the reset"
    );
    let _ = dave;
    assert!(
        store
            .peek_reset(&tenant.id, &hash_secret("failing-link"))
            .await
            .expect("peek")
            .is_some(),
        "the link is still spendable"
    );
    let ids: Vec<String> = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .expect("passkeys")
        .into_iter()
        .map(|p| p.credential_id)
        .collect();
    assert_eq!(ids, ["cred-carol-old"], "the passkey survives");
    assert_eq!(
        user_row(&store, &tenant.id, &carol.id)
            .await
            .access_generation,
        generation,
        "a failed reset leaves the generation unchanged"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash_secret("session-carol"))
            .await
            .expect("session")
            .is_some(),
        "the session survives"
    );
    assert!(
        store
            .peek_refresh_token(&tenant.id, &hash_secret("refresh-carol"))
            .await
            .expect("refresh")
            .is_some(),
        "the refresh token survives"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("code-carol"))
            .await
            .expect("code")
            .is_some(),
        "the code survives"
    );
    assert!(
        !audit_actions(&store, &tenant.id)
            .await
            .contains(&"user.reset.complete".to_owned()),
        "no reset is audited"
    );
    assert!(
        store
            .complete_reset(
                &tenant.id,
                &hash_secret("failing-link"),
                reset_completion(&carol.id, "cred-carol-fresh"),
            )
            .await
            .expect("retry")
            .is_some(),
        "a retry with a fresh credential succeeds"
    );
}

/// Account changes that fail append no audit event: a stale session, a foreign passkey, and the last
/// passkey. A successful removal appends exactly one.
async fn failed_account_changes_append_no_audit(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let carol = new_user_in(&store, &tenant.id, "carol").await;
    store
        .add_passkey(&tenant.id, passkey_for(&carol.id, "cred-one"))
        .await
        .expect("first passkey");
    let recent = session_signed_in_ago(&store, &tenant.id, &carol.id, "fresh", 0).await;
    let stale = session_signed_in_ago(&store, &tenant.id, &carol.id, "stale", 30).await;
    let window = recent_window(&recent, &carol.id);
    let stale_window = recent_window(&stale, &carol.id);
    let first = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .expect("passkeys")[0]
        .id;
    let baseline = audit_actions(&store, &tenant.id).await.len();

    assert!(matches!(
        store
            .remove_passkey_recent(
                &tenant.id,
                &stale_window,
                first,
                account_audit("user.passkey.remove", &carol.id)
            )
            .await
            .expect("stale"),
        FactorRemoval::ReauthRequired
    ));
    assert!(matches!(
        store
            .remove_passkey_recent(
                &tenant.id,
                &window,
                Uuid::new_v4(),
                account_audit("user.passkey.remove", &carol.id)
            )
            .await
            .expect("missing"),
        FactorRemoval::NotFound
    ));
    assert!(matches!(
        store
            .remove_passkey_recent(
                &tenant.id,
                &window,
                first,
                account_audit("user.passkey.remove", &carol.id)
            )
            .await
            .expect("last"),
        FactorRemoval::LastFactor
    ));
    assert_eq!(
        audit_actions(&store, &tenant.id).await.len(),
        baseline,
        "no failed change is audited"
    );

    assert!(matches!(
        store
            .add_passkey_recent(
                &tenant.id,
                &window,
                passkey_for(&carol.id, "cred-two"),
                account_audit("user.passkey.add", &carol.id)
            )
            .await
            .expect("add"),
        AccountChange::Applied
    ));
    assert_eq!(
        audit_actions(&store, &tenant.id).await.len(),
        baseline + 1,
        "the successful add is audited once"
    );
}

/// Sign-in and code issuance refuse sessions and credentials outside their scope: an expired session, a
/// session that begins in the future, and a session of another tenant. A fresh session still works.
async fn account_sessions_must_be_live_and_in_scope(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let other = new_tenant(&store, "other").await;
    new_app_client(&store, &tenant.id).await;
    let carol = new_user_in(&store, &tenant.id, "carol").await;
    store
        .add_passkey(&tenant.id, passkey_for(&carol.id, "cred-live"))
        .await
        .expect("passkey");
    let expired = SecretHash::of("expired-session");
    store
        .create_session(SessionRow {
            id_hash: expired.clone(),
            tenant_id: tenant.id.clone(),
            user_id: carol.id.clone(),
            created_at: now() - Duration::minutes(1),
            expires_at: past(),
        })
        .await
        .expect("expired session");
    let future_begun = SecretHash::of("future-session");
    store
        .create_session(SessionRow {
            id_hash: future_begun.clone(),
            tenant_id: tenant.id.clone(),
            user_id: carol.id.clone(),
            created_at: now() + Duration::hours(1),
            expires_at: future(),
        })
        .await
        .expect("future session");
    let frank = new_user_in(&store, &other.id, "frank").await;
    let foreign = session_signed_in_ago(&store, &other.id, &frank.id, "foreign", 0).await;
    let passkey = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .expect("passkeys")[0]
        .id;
    for hash in [&expired, &future_begun] {
        let window = recent_window(hash, &carol.id);
        assert!(matches!(
            store
                .add_passkey_recent(
                    &tenant.id,
                    &window,
                    passkey_for(&carol.id, "cred-x"),
                    account_audit("user.passkey.add", &carol.id)
                )
                .await
                .expect("add"),
            AccountChange::ReauthRequired
        ));
        assert!(matches!(
            store
                .remove_passkey_recent(
                    &tenant.id,
                    &window,
                    passkey,
                    account_audit("user.passkey.remove", &carol.id)
                )
                .await
                .expect("remove"),
            FactorRemoval::ReauthRequired
        ));
    }
    let code_for = |tenant: &TenantId, raw: &str| auth_code_row(tenant, &carol.id, raw);
    assert!(
        !store
            .create_auth_code_for_session(code_for(&tenant.id, "c-expired"), &expired)
            .await
            .expect("expired"),
        "an expired session issues no code"
    );
    assert!(
        !store
            .create_auth_code_for_session(code_for(&tenant.id, "c-foreign"), &foreign)
            .await
            .expect("foreign"),
        "a session of another tenant issues no code"
    );
    let fresh = session_signed_in_ago(&store, &tenant.id, &carol.id, "fresh-code", 0).await;
    assert!(
        store
            .create_auth_code_for_session(code_for(&tenant.id, "c-fresh"), &fresh)
            .await
            .expect("fresh"),
        "a live session issues a code"
    );
}

/// Sign-in refuses a credential that another user or tenant owns, and writes no session.
async fn sign_in_refuses_a_credential_outside_the_session_user(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let other = new_tenant(&store, "other").await;
    let carol = new_user_in(&store, &tenant.id, "carol").await;
    let erin = new_user_in(&store, &tenant.id, "erin").await;
    let foreign_user = new_user_in(&store, &other.id, "frank").await;
    store
        .add_passkey(&tenant.id, passkey_for(&erin.id, "cred-erin"))
        .await
        .expect("erin's passkey");
    store
        .add_passkey(&other.id, passkey_for(&foreign_user.id, "cred-frank"))
        .await
        .expect("frank's passkey");
    let erin_row = store
        .passkeys_for_user(&tenant.id, &erin.id)
        .await
        .expect("erin's passkeys")
        .remove(0);
    let frank_row = store
        .passkeys_for_user(&other.id, &foreign_user.id)
        .await
        .expect("frank's passkeys")
        .remove(0);
    for (row, label) in [(erin_row, "another user"), (frank_row, "another tenant")] {
        let hash = SecretHash::of(&format!("sign-in-{}", row.credential_id));
        let session = SessionRow {
            id_hash: hash.clone(),
            tenant_id: tenant.id.clone(),
            user_id: carol.id.clone(),
            created_at: now(),
            expires_at: future(),
        };
        let verified = VerifiedPasskey {
            id: row.id,
            passkey_json: row.passkey_json.clone(),
        };
        assert!(
            !store
                .create_session_with_passkey(
                    session.clone(),
                    &verified,
                    "{}",
                    now(),
                    passkey_sign_in_audit(&session.user_id)
                )
                .await
                .expect("sign-in"),
            "a credential of {label} signs no one in"
        );
        assert!(
            store
                .get_session(&tenant.id, &hash)
                .await
                .expect("session")
                .is_none(),
            "no session is written for {label}"
        );
    }
}

/// Two concurrent completions of one reset link: exactly one wins, one passkey remains, and one reset
/// is audited.
async fn concurrent_resets_of_one_link_have_one_winner(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "race-link").await;
    let winners: Vec<bool> = {
        let first = {
            let store = store.clone();
            let tenant_id = tenant.id.clone();
            let user = carol.id.clone();
            tokio::spawn(async move {
                store
                    .complete_reset(
                        &tenant_id,
                        &hash_secret("race-link"),
                        reset_completion(&user, "cred-first"),
                    )
                    .await
                    .expect("first")
                    .is_some()
            })
        };
        let second = {
            let store = store.clone();
            let tenant_id = tenant.id.clone();
            let user = carol.id.clone();
            tokio::spawn(async move {
                store
                    .complete_reset(
                        &tenant_id,
                        &hash_secret("race-link"),
                        reset_completion(&user, "cred-second"),
                    )
                    .await
                    .expect("second")
                    .is_some()
            })
        };
        vec![first.await.expect("join"), second.await.expect("join")]
    };
    assert_eq!(
        winners.iter().filter(|w| **w).count(),
        1,
        "exactly one completion wins"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant.id, &carol.id)
            .await
            .expect("passkeys")
            .len(),
        1,
        "one passkey remains"
    );
    assert_eq!(
        audit_actions(&store, &tenant.id)
            .await
            .iter()
            .filter(|a| *a == "user.reset.complete")
            .count(),
        1,
        "one reset is audited"
    );
}

/// Two concurrent reissues on one user leave exactly one usable link.
async fn concurrent_reissues_of_a_reset_leave_one_usable_link(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    let first = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user = carol.id.clone();
        let admin = admin.clone();
        tokio::spawn(async move {
            store
                .issue_reset(
                    &tenant_id,
                    &user,
                    reset_link("reissue-a", future()),
                    reset_issue_audit(&admin, &user),
                )
                .await
                .expect("issue a")
        })
    };
    let second = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user = carol.id.clone();
        tokio::spawn(async move {
            store
                .issue_reset(
                    &tenant_id,
                    &user,
                    reset_link("reissue-b", future()),
                    reset_issue_audit(&admin, &user),
                )
                .await
                .expect("issue b")
        })
    };
    assert!(matches!(first.await.expect("join"), ResetIssue::Issued));
    assert!(matches!(second.await.expect("join"), ResetIssue::Issued));
    let live = [
        store
            .peek_reset(&tenant.id, &hash_secret("reissue-a"))
            .await
            .expect("peek a")
            .is_some(),
        store
            .peek_reset(&tenant.id, &hash_secret("reissue-b"))
            .await
            .expect("peek b")
            .is_some(),
    ];
    assert_eq!(
        live.iter().filter(|l| **l).count(),
        1,
        "exactly one reset link stays usable"
    );
}

/// A reissue racing a completion of the earlier link leaves at most one usable link, and the outcome
/// agrees with the audit trail.
async fn reissue_racing_a_completion_never_leaves_two_usable_links(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "older-link").await;
    let completion = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user = carol.id.clone();
        tokio::spawn(async move {
            store
                .complete_reset(
                    &tenant_id,
                    &hash_secret("older-link"),
                    reset_completion(&user, "cred-raced"),
                )
                .await
                .expect("complete")
                .is_some()
        })
    };
    let reissue = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user = carol.id.clone();
        let admin = admin.clone();
        tokio::spawn(async move {
            store
                .issue_reset(
                    &tenant_id,
                    &user,
                    reset_link("newer-link", future()),
                    reset_issue_audit(&admin, &user),
                )
                .await
                .expect("reissue")
        })
    };
    let completed = completion.await.expect("join");
    assert!(matches!(reissue.await.expect("join"), ResetIssue::Issued));
    let older = store
        .peek_reset(&tenant.id, &hash_secret("older-link"))
        .await
        .expect("peek older")
        .is_some();
    let newer = store
        .peek_reset(&tenant.id, &hash_secret("newer-link"))
        .await
        .expect("peek newer")
        .is_some();
    assert!(!older, "the older link is never usable after the reissue");
    assert!(
        newer || completed,
        "the newer link is usable unless it was never needed"
    );
}

/// A reset racing a removal of one of two passkeys leaves exactly the replacement passkey.
async fn reset_racing_a_removal_leaves_only_the_replacement(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    store
        .add_passkey(&tenant.id, passkey_for(&carol.id, "cred-extra"))
        .await
        .expect("second passkey");
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "removal-link").await;
    let session = session_signed_in_ago(&store, &tenant.id, &carol.id, "removal-recent", 0).await;
    let victim = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .expect("passkeys")
        .into_iter()
        .find(|p| p.credential_id == "cred-extra")
        .expect("extra")
        .id;
    let removal = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user = carol.id.clone();
        tokio::spawn(async move {
            store
                .remove_passkey_recent(
                    &tenant_id,
                    &recent_window(&session, &user),
                    victim,
                    account_audit("user.passkey.remove", &user),
                )
                .await
                .expect("remove")
        })
    };
    let reset = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user = carol.id.clone();
        tokio::spawn(async move {
            store
                .complete_reset(
                    &tenant_id,
                    &hash_secret("removal-link"),
                    reset_completion(&user, "cred-replacement"),
                )
                .await
                .expect("reset")
        })
    };
    let _ = removal.await.expect("join removal");
    assert!(
        reset.await.expect("join reset").is_some(),
        "the reset link is spendable"
    );
    let ids: Vec<String> = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .expect("passkeys")
        .into_iter()
        .map(|p| p.credential_id)
        .collect();
    assert_eq!(
        ids,
        ["cred-replacement"],
        "only the replacement passkey remains"
    );
}

/// A reset racing a sign-in with a passkey it is about to replace leaves no session of that sign-in.
async fn reset_racing_sign_in_leaves_no_session_of_the_replaced_passkey(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    let old = store
        .passkeys_for_user(&tenant.id, &carol.id)
        .await
        .expect("passkeys")
        .remove(0);
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "signin-link").await;
    let hash = SecretHash::of("raced-sign-in");
    let sign_in = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user = carol.id.clone();
        let audit = passkey_sign_in_audit(&user);
        let hash = hash.clone();
        let verified = VerifiedPasskey {
            id: old.id,
            passkey_json: old.passkey_json.clone(),
        };
        tokio::spawn(async move {
            store
                .create_session_with_passkey(
                    SessionRow {
                        id_hash: hash,
                        tenant_id,
                        user_id: user,
                        created_at: now(),
                        expires_at: future(),
                    },
                    &verified,
                    "{}",
                    now(),
                    audit,
                )
                .await
                .expect("sign in")
        })
    };
    let reset = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user = carol.id.clone();
        tokio::spawn(async move {
            store
                .complete_reset(
                    &tenant_id,
                    &hash_secret("signin-link"),
                    reset_completion(&user, "cred-signin-new"),
                )
                .await
                .expect("reset")
        })
    };
    let _ = sign_in.await.expect("join sign-in");
    assert!(
        reset.await.expect("join reset").is_some(),
        "the reset link is spendable"
    );
    assert!(
        store
            .get_session(&tenant.id, &hash)
            .await
            .expect("session")
            .is_none(),
        "no session survives a reset that replaced its passkey"
    );
}

/// A reset racing an authorization-code issuance for a live session spends the code or refuses it;
/// no unspent code survives the reset.
async fn reset_racing_code_issuance_spends_the_code(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    new_app_client(&store, &tenant.id).await;
    let (carol, admin) = reset_fixture(&store, &tenant.id).await;
    reset_issue_outcome(&store, &tenant.id, &admin, &carol.id, "code-link").await;
    let code = auth_code_row(&tenant.id, &carol.id, "raced-code");
    let issue = {
        let store = store.clone();
        let code = code.clone();
        tokio::spawn(async move {
            store
                .create_auth_code_for_session(code, &hash_secret("session-carol"))
                .await
                .expect("issue code")
        })
    };
    let reset = {
        let store = store.clone();
        let tenant_id = tenant.id.clone();
        let user = carol.id.clone();
        tokio::spawn(async move {
            store
                .complete_reset(
                    &tenant_id,
                    &hash_secret("code-link"),
                    reset_completion(&user, "cred-code-new"),
                )
                .await
                .expect("reset")
        })
    };
    let _ = issue.await.expect("join issue");
    assert!(
        reset.await.expect("join reset").is_some(),
        "the reset link is spendable"
    );
    assert!(
        store
            .peek_auth_code(&tenant.id, &hash_secret("raced-code"))
            .await
            .expect("peek")
            .is_none(),
        "no unspent code survives the reset"
    );
}

/// Migration 0006 on a database migrated through 0005 with a legacy link row, on SQLite: the legacy row
/// is an enrollment link, the default names it, and the purpose check refuses any other value.
#[tokio::test]
async fn sqlite_0006_names_legacy_links_as_enrollment_and_checks_purpose() {
    let mut conn = sqlx::SqliteConnection::connect("sqlite::memory:")
        .await
        .expect("in-memory SQLite");
    // The legacy row has no tenant or user behind it, so foreign keys are off for this fixture. The
    // purpose check is then the only constraint an insert can violate.
    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&mut conn)
        .await
        .expect("relax foreign keys");
    for sql in [
        include_str!("../../migrations/sqlite/0001_init.sql"),
        include_str!("../../migrations/sqlite/0002_setup_token_automatic.sql"),
        include_str!("../../migrations/sqlite/0003_ceremony_expiry_index.sql"),
        include_str!("../../migrations/sqlite/0004_refresh_families.sql"),
        include_str!("../../migrations/sqlite/0005_enrollment_tokens.sql"),
    ] {
        sqlx::raw_sql(sql)
            .execute(&mut conn)
            .await
            .expect("apply a migration before 0006");
    }
    sqlx::query("INSERT INTO enrollment_tokens (token_hash, tenant_id, user_id, created_at, expires_at) VALUES ('legacy', 't', 'u', '2026-12-20T00:00:00Z', '2026-12-21T00:00:00Z')")
        .execute(&mut conn)
        .await
        .expect("a legacy link row");
    sqlx::raw_sql(include_str!(
        "../../migrations/sqlite/0006_account_recovery.sql"
    ))
    .execute(&mut conn)
    .await
    .expect("apply 0006");
    let purpose: String =
        sqlx::query_scalar("SELECT purpose FROM enrollment_tokens WHERE token_hash = 'legacy'")
            .fetch_one(&mut conn)
            .await
            .expect("read the legacy row");
    assert_eq!(purpose, "enroll", "a legacy link is an enrollment link");
    let refused = sqlx::query("INSERT INTO enrollment_tokens (token_hash, tenant_id, user_id, created_at, expires_at, purpose) VALUES ('bad', 't', 'u', '2026-12-20T00:00:00Z', '2026-12-21T00:00:00Z', 'admin')")
        .execute(&mut conn)
        .await
        .expect_err("an unknown purpose is refused");
    assert!(
        refused.to_string().contains("CHECK constraint"),
        "refused by the purpose check: {refused}"
    );
    sqlx::query("INSERT INTO enrollment_tokens (token_hash, tenant_id, user_id, created_at, expires_at, purpose) VALUES ('reset', 't', 'u', '2026-12-20T00:00:00Z', '2026-12-21T00:00:00Z', 'reset')")
        .execute(&mut conn)
        .await
        .expect("a reset link is accepted");
}

/// Migration 0006 on PostgreSQL, the same checks as the SQLite test, on a schema migrated through 0005.
#[tokio::test]
async fn postgres_0006_names_legacy_links_as_enrollment_and_checks_purpose() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL migration test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let mut conn = PgConnection::connect_with(&options).await.expect("connect");
    for sql in [
        include_str!("../../migrations/postgres/0001_init.sql"),
        include_str!("../../migrations/postgres/0002_setup_token_automatic.sql"),
        include_str!("../../migrations/postgres/0003_ceremony_expiry_index.sql"),
        include_str!("../../migrations/postgres/0004_refresh_families.sql"),
        include_str!("../../migrations/postgres/0005_enrollment_tokens.sql"),
    ] {
        sqlx::raw_sql(sql)
            .execute(&mut conn)
            .await
            .expect("apply a migration before 0006");
    }
    // The legacy row has no tenant or user behind it, so foreign keys are relaxed for this fixture. The
    // purpose check is then the only constraint an insert can violate.
    sqlx::query("SET session_replication_role = replica")
        .execute(&mut conn)
        .await
        .expect("relax foreign keys for the fixture");
    sqlx::query("INSERT INTO enrollment_tokens (token_hash, tenant_id, user_id, created_at, expires_at) VALUES ('legacy', $1, $2, now(), now() + interval '1 day')")
        .bind(Uuid::new_v4())
        .bind(Uuid::new_v4())
        .execute(&mut conn)
        .await
        .expect("a legacy link row");
    sqlx::raw_sql(include_str!(
        "../../migrations/postgres/0006_account_recovery.sql"
    ))
    .execute(&mut conn)
    .await
    .expect("apply 0006");
    let purpose: String =
        sqlx::query_scalar("SELECT purpose FROM enrollment_tokens WHERE token_hash = 'legacy'")
            .fetch_one(&mut conn)
            .await
            .expect("read the legacy row");
    assert_eq!(purpose, "enroll", "a legacy link is an enrollment link");
    let refused = sqlx::query("INSERT INTO enrollment_tokens (token_hash, tenant_id, user_id, created_at, expires_at, purpose) VALUES ('bad', $1, $2, now(), now() + interval '1 day', 'admin')")
        .bind(Uuid::new_v4())
        .bind(Uuid::new_v4())
        .execute(&mut conn)
        .await
        .expect_err("an unknown purpose is refused");
    let code = refused
        .as_database_error()
        .and_then(|e| e.code().map(std::borrow::Cow::into_owned));
    assert_eq!(
        code.as_deref(),
        Some("23514"),
        "refused by the purpose check: {refused}"
    );
    sqlx::query("INSERT INTO enrollment_tokens (token_hash, tenant_id, user_id, created_at, expires_at, purpose) VALUES ('reset', $1, $2, now(), now() + interval '1 day', 'reset')")
        .bind(Uuid::new_v4())
        .bind(Uuid::new_v4())
        .execute(&mut conn)
        .await
        .expect("a reset link is accepted");
}

// Issue #15: PostgreSQL parity with the SQLite fixtures, and deterministic races behind the lifecycle lock.

/// Two enrolled administrators, `root` and `carol`, in one tenant's `hatid-admins` group.
pub(super) async fn two_administrators(store: &DynStore) -> (TenantId, UserId, UserId) {
    let tenant = new_tenant(store, "default").await.id;
    let root = new_user_in(store, &tenant, "root").await.id;
    make_enrolled_admin(store, &tenant, &root, "cred-root").await;
    let carol = new_user_in(store, &tenant, "carol").await.id;
    make_enrolled_admin(store, &tenant, &carol, "cred-carol").await;
    (tenant, root, carol)
}

/// The users among `candidates` who are usable administrators now: enabled, in `hatid-admins`, and holding a
/// passkey. A deleted user is not usable.
async fn usable_admins(store: &DynStore, tenant: &TenantId, candidates: &[UserId]) -> Vec<UserId> {
    let mut usable = Vec::new();
    for user in candidates {
        let enabled = store
            .get_user(tenant, user)
            .await
            .expect("get user")
            .is_some_and(|row| row.enabled);
        let member = store
            .is_member(tenant, ADMINS_GROUP, user)
            .await
            .expect("is member");
        let enrolled = !store
            .passkeys_for_user(tenant, user)
            .await
            .expect("passkeys")
            .is_empty();
        if enabled && member && enrolled {
            usable.push(user.clone());
        }
    }
    usable
}

/// Removes `target` from `hatid-admins` as `admin`, through the audited store method.
async fn remove_admin(
    store: DynStore,
    tenant: TenantId,
    admins: GroupId,
    target: UserId,
    admin: AdminAuthority,
) -> Result<Membership, StoreError> {
    let audit = lifecycle_audit(&admin.admin, "group.member.remove", json!({}));
    store
        .set_membership_audited(&tenant, &admins, &target, false, &admin, audit)
        .await
}

/// Sets the enabled flag of `target` as `admin`, through the audited store method.
async fn set_enabled_as(
    store: DynStore,
    tenant: TenantId,
    target: UserId,
    enabled: bool,
    admin: AdminAuthority,
) -> Result<UserState, StoreError> {
    let action = if enabled {
        "user.enable"
    } else {
        "user.disable"
    };
    let audit = lifecycle_audit(&admin.admin, action, json!({}));
    store
        .set_user_enabled_audited(&tenant, &target, enabled, &admin, audit)
        .await
}

/// Deletes `target` as `admin`, through the audited store method.
async fn delete_as(
    store: DynStore,
    tenant: TenantId,
    target: UserId,
    admin: AdminAuthority,
) -> Result<UserDelete, StoreError> {
    let audit = lifecycle_audit(&admin.admin, "user.delete", json!({}));
    store
        .delete_user_audited(&tenant, &target, &admin, audit)
        .await
}

/// Inserts a live session for `user` directly, outside the store, with the store's own hash of `raw`.
async fn raw_session(options: &PgConnectOptions, tenant: &TenantId, user: &UserId, raw: &str) {
    let mut conn = PgConnection::connect_with(options)
        .await
        .expect("raw connection");
    sqlx::query(
        "INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at, public_id) \
         VALUES ($1, $2, $3, now(), now() + interval '1 day', gen_random_uuid())",
    )
    .bind(hash_secret(raw).as_str())
    .bind(tenant.0)
    .bind(user.0)
    .execute(&mut conn)
    .await
    .expect("raw session");
}

/// Migration 0007 on PostgreSQL, on the fixture the SQLite upgrade test uses: a schema written through 0006
/// keeps every account enabled at generation zero with its details and username, and a row written by the
/// release before 0007 (which names no enabled column) comes out enabled at generation zero too.
#[tokio::test]
async fn postgres_0007_upgrade_keeps_legacy_accounts_enabled_with_their_details() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL upgrade test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let (tenant, alice, bob) = (
        TenantId(Uuid::new_v4()),
        UserId(Uuid::new_v4()),
        UserId(Uuid::new_v4()),
    );
    let legacy = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("connect");
    sqlx::migrate!("migrations/postgres")
        .run_to(6, &legacy)
        .await
        .expect("migrate to 0006");
    sqlx::query("INSERT INTO tenants (id, slug, issuer, created_at) VALUES ($1, 'default', 'https://issuer.example.test', now())")
        .bind(tenant.0)
        .execute(&legacy)
        .await
        .expect("tenant");
    sqlx::query(
        "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES ($1, $2, 'user', now())",
    )
    .bind(alice.0)
    .bind(tenant.0)
    .execute(&legacy)
    .await
    .expect("principal");
    sqlx::query("INSERT INTO users (id, tenant_id, username, email, email_verified, display_name, created_at) \
                 VALUES ($1, $2, 'alice', 'alice@example.test', TRUE, 'Alice', now())")
        .bind(alice.0)
        .bind(tenant.0)
        .execute(&legacy)
        .await
        .expect("legacy user");
    legacy.close().await;

    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone())
            .await
            .expect("open upgrades to 0007"),
    );
    let row = store
        .get_user(&tenant, &alice)
        .await
        .expect("get user")
        .expect("alice survives the upgrade");
    assert!(row.enabled, "a legacy account stays enabled");
    assert_eq!(
        row.access_generation, 0,
        "a legacy account starts at generation zero"
    );
    assert_eq!(row.username, "alice");
    assert_eq!(row.email.as_deref(), Some("alice@example.test"));
    assert!(row.email_verified, "verification is kept");
    assert_eq!(row.display_name.as_deref(), Some("Alice"));

    let mut conn = PgConnection::connect_with(&options)
        .await
        .expect("raw connection");
    sqlx::query(
        "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES ($1, $2, 'user', now())",
    )
    .bind(bob.0)
    .bind(tenant.0)
    .execute(&mut conn)
    .await
    .expect("bob's principal");
    sqlx::query(
        "INSERT INTO users (id, tenant_id, username, created_at) VALUES ($1, $2, 'bob', now())",
    )
    .bind(bob.0)
    .bind(tenant.0)
    .execute(&mut conn)
    .await
    .expect("a row written by the release before 0007");
    let written = store
        .get_user(&tenant, &bob)
        .await
        .expect("get user")
        .expect("bob exists");
    assert!(
        written.enabled,
        "a row with no enabled column defaults to enabled"
    );
    assert_eq!(written.access_generation, 0, "and to generation zero");

    let clash = store.create_user(&tenant, new_user("alice")).await;
    assert!(
        matches!(clash, Err(StoreError::Conflict(_))),
        "username uniqueness survives the upgrade: {clash:?}"
    );
}

/// A refresh token's expiry, auth time, family, revoked instant and rotated instant, as one row.
type RefreshInstants = (
    OffsetDateTime,
    OffsetDateTime,
    String,
    Option<OffsetDateTime>,
    Option<OffsetDateTime>,
);

/// Migration 0008 on PostgreSQL, from a schema written through 0007. A live and an expired session, a spent and
/// an open code, and a current, a rotated and a revoked refresh token all keep their instants and flags. Each
/// session gains its own public ID and no legacy grant is linked. A single-session revoke leaves the legacy
/// grants live, and the composite key refuses a link to another user's session.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one upgrade case states each preserved row and its check in order"
)]
async fn postgres_0008_upgrade_keeps_sessions_grants_and_flags() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL upgrade test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let (tenant, alice, bob) = (
        TenantId(Uuid::new_v4()),
        UserId(Uuid::new_v4()),
        UserId(Uuid::new_v4()),
    );
    let legacy = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("connect");
    sqlx::migrate!("migrations/postgres")
        .run_to(7, &legacy)
        .await
        .expect("migrate to 0007");
    sqlx::query("INSERT INTO tenants (id, slug, issuer, created_at) VALUES ($1, 'default', 'https://issuer.example.test', now())")
        .bind(tenant.0)
        .execute(&legacy)
        .await
        .expect("tenant");
    for (id, name) in [(alice.0, "alice"), (bob.0, "bob")] {
        sqlx::query(
            "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES ($1, $2, 'user', now())",
        )
        .bind(id)
        .bind(tenant.0)
        .execute(&legacy)
        .await
        .expect("principal");
        sqlx::query(
            "INSERT INTO users (id, tenant_id, username, created_at) VALUES ($1, $2, $3, now())",
        )
        .bind(id)
        .bind(tenant.0)
        .bind(name)
        .execute(&legacy)
        .await
        .expect("legacy user");
    }
    sqlx::query(
        "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
         grant_types_json, scopes_json, skip_consent) \
         VALUES ('hatid-cli', $1, 'CLI', 'public', NULL, '[]', '[]', '[]', FALSE)",
    )
    .bind(tenant.0)
    .execute(&legacy)
    .await
    .expect("client");
    for (raw, lifetime) in [("legacy-live", "1 hour"), ("legacy-expired", "-1 hour")] {
        sqlx::query(
            "INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at) \
             VALUES ($1, $2, $3, now(), now() + $4::interval)",
        )
        .bind(hash_secret(raw).as_str())
        .bind(tenant.0)
        .bind(alice.0)
        .bind(lifetime)
        .execute(&legacy)
        .await
        .expect("legacy session");
    }
    let live_expiry: OffsetDateTime =
        sqlx::query_scalar("SELECT expires_at FROM sessions WHERE id_hash = $1")
            .bind(hash_secret("legacy-live").as_str())
            .fetch_one(&legacy)
            .await
            .expect("legacy expiry");
    for (raw, spent) in [("legacy-code", false), ("legacy-spent", true)] {
        let used_at: Option<OffsetDateTime> = spent.then(now);
        sqlx::query(
            "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, \
             code_challenge, auth_time, expires_at, used_at) \
             VALUES ($1, $2, 'hatid-cli', $3, 'http://127.0.0.1/callback', 'openid', NULL, NULL, now(), \
             now() + interval '10 minutes', $4)",
        )
        .bind(hash_secret(raw).as_str())
        .bind(tenant.0)
        .bind(alice.0)
        .bind(used_at)
        .execute(&legacy)
        .await
        .expect("legacy code");
    }
    for (raw, family, revoked, rotated) in [
        ("legacy-refresh", "legacy:one", false, false),
        ("legacy-rotated", "legacy:two", true, true),
        ("legacy-revoked", "legacy:three", true, false),
    ] {
        // A rotated token that the rotation also ended carries one instant in both columns, as SQLite's does.
        let stamp = now();
        let revoked_at: Option<OffsetDateTime> = revoked.then_some(stamp);
        let rotated_at: Option<OffsetDateTime> = rotated.then_some(stamp);
        sqlx::query(
            "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, family_id, scope, \
             auth_time, expires_at, revoked_at, rotated_at) \
             VALUES ($1, $2, 'hatid-cli', $3, $4, 'openid offline_access', now(), now() + interval '1 day', $5, $6)",
        )
        .bind(hash_secret(raw).as_str())
        .bind(tenant.0)
        .bind(alice.0)
        .bind(family)
        .bind(revoked_at)
        .bind(rotated_at)
        .execute(&legacy)
        .await
        .expect("legacy refresh token");
    }
    let mut legacy_refresh: Vec<(&str, RefreshInstants)> = Vec::new();
    for raw in ["legacy-refresh", "legacy-rotated", "legacy-revoked"] {
        let row: RefreshInstants = sqlx::query_as(
            "SELECT expires_at, auth_time, family_id, revoked_at, rotated_at FROM refresh_tokens \
             WHERE token_hash = $1",
        )
        .bind(hash_secret(raw).as_str())
        .fetch_one(&legacy)
        .await
        .expect("legacy refresh row");
        legacy_refresh.push((raw, row));
    }
    let mut legacy_codes = Vec::new();
    for raw in ["legacy-code", "legacy-spent"] {
        let row: (OffsetDateTime, OffsetDateTime) =
            sqlx::query_as("SELECT expires_at, auth_time FROM auth_codes WHERE code_hash = $1")
                .bind(hash_secret(raw).as_str())
                .fetch_one(&legacy)
                .await
                .expect("legacy code row");
        legacy_codes.push((raw, row));
    }
    legacy.close().await;

    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone())
            .await
            .expect("open upgrades to 0008"),
    );
    let mut conn = PgConnection::connect_with(&options)
        .await
        .expect("raw connection");

    let (public, expires, revoked): (Uuid, OffsetDateTime, Option<OffsetDateTime>) =
        sqlx::query_as("SELECT public_id, expires_at, revoked_at FROM sessions WHERE id_hash = $1")
            .bind(hash_secret("legacy-live").as_str())
            .fetch_one(&mut conn)
            .await
            .expect("legacy live session survives");
    assert_eq!(expires, live_expiry, "a legacy expiry instant is unchanged");
    assert!(revoked.is_none(), "an upgrade revokes nothing");
    assert_eq!(public.get_version_num(), 4, "public ID is a version 4 UUID");
    let expired_public: Uuid =
        sqlx::query_scalar("SELECT public_id FROM sessions WHERE id_hash = $1")
            .bind(hash_secret("legacy-expired").as_str())
            .fetch_one(&mut conn)
            .await
            .expect("legacy expired session survives");
    assert_ne!(
        public, expired_public,
        "each legacy session gets its own public ID"
    );
    assert!(
        store
            .get_session(&tenant, &hash_secret("legacy-live"))
            .await
            .expect("get live")
            .is_some(),
        "a legacy cookie still signs in after the upgrade"
    );
    assert!(
        store
            .get_session(&tenant, &hash_secret("legacy-expired"))
            .await
            .expect("get expired")
            .is_none(),
        "an expired legacy cookie still does not sign in"
    );

    let (link, used): (Option<Uuid>, Option<OffsetDateTime>) =
        sqlx::query_as("SELECT session_public_id, used_at FROM auth_codes WHERE code_hash = $1")
            .bind(hash_secret("legacy-spent").as_str())
            .fetch_one(&mut conn)
            .await
            .expect("spent legacy code survives");
    assert!(
        link.is_none(),
        "a legacy code is not guessed onto a session"
    );
    assert!(used.is_some(), "a spent legacy code stays spent");
    assert!(
        code_is_unspent(&store, &tenant, "legacy-code").await,
        "an open legacy code stays unspent"
    );

    for (raw, want_revoked, want_rotated) in [
        ("legacy-refresh", false, false),
        ("legacy-rotated", true, true),
        ("legacy-revoked", true, false),
    ] {
        let (revoked_at, rotated_at, link): (
            Option<OffsetDateTime>,
            Option<OffsetDateTime>,
            Option<Uuid>,
        ) = sqlx::query_as(
            "SELECT revoked_at, rotated_at, session_public_id FROM refresh_tokens WHERE token_hash = $1",
        )
        .bind(hash_secret(raw).as_str())
        .fetch_one(&mut conn)
        .await
        .expect("legacy refresh token survives");
        assert_eq!(
            revoked_at.is_some(),
            want_revoked,
            "{raw}: revoked_at is kept"
        );
        assert_eq!(
            rotated_at.is_some(),
            want_rotated,
            "{raw}: rotated_at is kept"
        );
        assert!(
            link.is_none(),
            "{raw}: a legacy refresh token is not guessed onto a session"
        );
    }
    for (raw, before) in &legacy_refresh {
        let after: RefreshInstants = sqlx::query_as(
            "SELECT expires_at, auth_time, family_id, revoked_at, rotated_at FROM refresh_tokens \
             WHERE token_hash = $1",
        )
        .bind(hash_secret(raw).as_str())
        .fetch_one(&mut conn)
        .await
        .expect("upgraded refresh row");
        assert_eq!(
            &after, before,
            "{raw}: expiry, auth time, family and both end instants are unchanged"
        );
    }
    for (raw, before) in &legacy_codes {
        let after: (OffsetDateTime, OffsetDateTime) =
            sqlx::query_as("SELECT expires_at, auth_time FROM auth_codes WHERE code_hash = $1")
                .bind(hash_secret(raw).as_str())
                .fetch_one(&mut conn)
                .await
                .expect("upgraded code row");
        assert_eq!(&after, before, "{raw}: expiry and auth time are unchanged");
    }
    assert!(
        token_is_current(&store, &tenant, "legacy-refresh").await,
        "the current legacy refresh token is still current"
    );

    // A session of bob's cannot take a code of alice's: the composite key names the user too.
    raw_session(&options, &tenant, &bob, "bob-cookie").await;
    let bob_session: Uuid = sqlx::query_scalar("SELECT public_id FROM sessions WHERE id_hash = $1")
        .bind(hash_secret("bob-cookie").as_str())
        .fetch_one(&mut conn)
        .await
        .expect("bob's session");
    let cross = sqlx::query(
        "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, \
         code_challenge, auth_time, expires_at, used_at, session_public_id) \
         VALUES ($1, $2, 'hatid-cli', $3, 'http://127.0.0.1/callback', 'openid', NULL, NULL, now(), \
         now() + interval '10 minutes', NULL, $4)",
    )
    .bind(hash_secret("cross-code").as_str())
    .bind(tenant.0)
    .bind(alice.0)
    .bind(bob_session)
    .execute(&mut conn)
    .await;
    let err = cross.expect_err("a link to another user's session is refused");
    assert!(
        err.to_string().contains("auth_codes_session_fkey"),
        "refused by the composite key, not an unrelated error: {err}"
    );

    store
        .create_session(session_row(&tenant, &alice, "cookie-target"))
        .await
        .expect("target session");
    let target: Uuid = sqlx::query_scalar("SELECT public_id FROM sessions WHERE id_hash = $1")
        .bind(hash_secret("cookie-target").as_str())
        .fetch_one(&mut conn)
        .await
        .expect("target public ID");
    let current = hash_secret("legacy-live");
    let outcome = store
        .revoke_session_audited(
            &tenant,
            &alice,
            target,
            super::SessionActor::SelfSession { current: &current },
            lifecycle_audit(&alice, "session.revoke", json!({})),
        )
        .await
        .expect("revoke the target");
    assert!(
        matches!(outcome, super::SessionRevocation::Revoked(_)),
        "the target is revoked: {outcome:?}"
    );
    assert!(
        code_is_unspent(&store, &tenant, "legacy-code").await,
        "an unlinked legacy code survives a single-session revoke"
    );
    assert!(
        token_is_current(&store, &tenant, "legacy-refresh").await,
        "an unlinked legacy refresh token survives a single-session revoke"
    );
}

/// Migration 0008 on PostgreSQL, the old-writer case: a binary from before 0008 names no public ID, so its
/// session insert is refused by NOT NULL, while its grant insert, which names no link, still stores.
#[tokio::test]
async fn postgres_0008_old_writer_session_insert_is_refused_grants_still_store() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL old-writer test: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone())
            .await
            .expect("open PostgreSQL store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    new_client(&store, &tenant.id, "hatid-cli").await;
    let mut conn = PgConnection::connect_with(&options)
        .await
        .expect("raw connection");

    let refused = sqlx::query(
        "INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at) \
         VALUES ($1, $2, $3, now(), now() + interval '1 hour')",
    )
    .bind(hash_secret("old-writer-cookie").as_str())
    .bind(tenant.id.0)
    .bind(alice.id.0)
    .execute(&mut conn)
    .await;
    let err = refused.expect_err("an old-writer session insert with no public ID is refused");
    assert!(
        err.to_string().contains("public_id"),
        "refused by the public ID, not an unrelated error: {err}"
    );
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE tenant_id = $1")
        .bind(tenant.id.0)
        .fetch_one(&mut conn)
        .await
        .expect("count sessions");
    assert_eq!(stored, 0, "nothing was stored by the refused insert");

    sqlx::query(
        "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, \
         code_challenge, auth_time, expires_at, used_at) \
         VALUES ($1, $2, 'hatid-cli', $3, 'http://127.0.0.1/callback', 'openid', NULL, NULL, now(), \
         now() + interval '10 minutes', NULL)",
    )
    .bind(hash_secret("old-writer-code").as_str())
    .bind(tenant.id.0)
    .bind(alice.id.0)
    .execute(&mut conn)
    .await
    .expect("an old-writer grant without a link still stores");
    assert!(
        code_is_unspent(&store, &tenant.id, "old-writer-code").await,
        "the unlinked grant is unspent"
    );
    sqlx::query(
        "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, family_id, scope, auth_time, \
         expires_at, revoked_at, rotated_at) \
         VALUES ($1, $2, 'hatid-cli', $3, 'old-writer-family', 'openid offline_access', now(), \
         now() + interval '1 day', NULL, NULL)",
    )
    .bind(hash_secret("old-writer-refresh").as_str())
    .bind(tenant.id.0)
    .bind(alice.id.0)
    .execute(&mut conn)
    .await
    .expect("an old-writer refresh token without a link still stores");
    assert!(
        token_is_current(&store, &tenant.id, "old-writer-refresh").await,
        "the unlinked refresh token is current"
    );
}

/// Holds one user's row lock in a rival transaction. Session, grant and reset writes take that lock first.
pub(super) async fn rival_locks_user(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &TenantId,
    user: &UserId,
) {
    sqlx::query("SELECT id FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(tenant.0)
        .bind(user.0)
        .fetch_one(&mut **tx)
        .await
        .expect("the rival locks the user");
}

/// Alice with two live sessions: `cookie-a` acts and `cookie-b` is the target. Each holds a linked redeemed
/// refresh token, `refresh-a1` and `refresh-b1`. Returns the target's public ID.
async fn alice_with_two_linked_sessions(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
) -> Uuid {
    new_client(store, tenant, "hatid-cli").await;
    for cookie in ["cookie-a", "cookie-b"] {
        store
            .create_session(session_row(tenant, user, cookie))
            .await
            .expect("session");
    }
    redeem_linked_code(store, tenant, user, "cookie-a", "code-a", "refresh-a1").await;
    redeem_linked_code(store, tenant, user, "cookie-b", "code-b", "refresh-b1").await;
    other_public_id(store, tenant, user, "cookie-a").await
}

/// A self revoke of the target by `cookie-a`, on its own task so that it can queue behind a rival.
fn spawn_revoke_target(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    target: Uuid,
) -> tokio::task::JoinHandle<Result<super::SessionRevocation, StoreError>> {
    let (store, tenant, user) = (store.clone(), tenant.clone(), user.clone());
    tokio::spawn(async move {
        let current = hash_secret("cookie-a");
        store
            .revoke_session_audited(
                &tenant,
                &user,
                target,
                super::SessionActor::SelfSession { current: &current },
                lifecycle_audit(&user, "session.revoke", json!({})),
            )
            .await
    })
}

/// A redemption of `code`, which is linked to the target session, with `successor` as its refresh token.
fn spawn_redeem(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    code: &'static str,
    successor: RefreshTokenRow,
) -> tokio::task::JoinHandle<Result<Option<AuthCodeRow>, StoreError>> {
    let (store, tenant, user) = (store.clone(), tenant.clone(), user.clone());
    tokio::spawn(async move {
        store
            .redeem_auth_code(
                &tenant,
                &hash_secret(code),
                CodeBinding {
                    client_id: "hatid-cli",
                    grant: "authorization_code",
                    secret_hash: None,
                    redirect_uri: REDIRECT,
                    challenge: Some("challenge-1"),
                },
                Some(successor),
                issued_audit(&user),
            )
            .await
    })
}

/// A rotation of `origin`, which is linked to the target session, to `successor`.
fn spawn_rotate(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    origin: &'static str,
    successor: RefreshTokenRow,
) -> tokio::task::JoinHandle<Result<Option<RefreshTokenRow>, StoreError>> {
    let (store, tenant, user) = (store.clone(), tenant.clone(), user.clone());
    tokio::spawn(async move {
        store
            .rotate_refresh_token(
                &tenant,
                &hash_secret(origin),
                refresh_check("hatid-cli"),
                Some(successor),
                issued_audit(&user),
            )
            .await
    })
}

/// Redeem of the open code `code-b-open`, linked to the target session, with its successor `refresh-b2`,
/// queued behind a user lock. `revoke_first` queues the revoke ahead of the redeem instead.
async fn redeem_races_revoke_on_the_user_lock(app: &str, revoke_first: bool) {
    let Some((store, options)) = pg_lock_fixture(app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let target = alice_with_two_linked_sessions(&store, &tenant.id, &alice.id).await;
    assert!(
        store
            .create_auth_code_for_session(
                auth_code(&tenant.id, &alice.id, "code-b-open", future()),
                &hash_secret("cookie-b"),
            )
            .await
            .expect("link the code"),
        "a live session takes the code"
    );
    let code = store
        .peek_auth_code(&tenant.id, &hash_secret("code-b-open"))
        .await
        .expect("peek")
        .expect("the code is live");
    let successor = code_continuation(&code, "refresh-b2");

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_locks_user(&mut rival_tx, &tenant.id, &alice.id).await;
    let (revoke, redeem) = if revoke_first {
        let revoke = spawn_revoke_target(&store, &tenant.id, &alice.id, target);
        wait_for_lock_waiters(&mut observer, app, 1).await;
        let redeem = spawn_redeem(&store, &tenant.id, &alice.id, "code-b-open", successor);
        wait_for_lock_waiters(&mut observer, app, 2).await;
        (revoke, redeem)
    } else {
        let redeem = spawn_redeem(&store, &tenant.id, &alice.id, "code-b-open", successor);
        wait_for_lock_waiters(&mut observer, app, 1).await;
        let revoke = spawn_revoke_target(&store, &tenant.id, &alice.id, target);
        wait_for_lock_waiters(&mut observer, app, 2).await;
        (revoke, redeem)
    };
    rival_tx.commit().await.expect("release the user");

    let redeemed = redeem.await.expect("join redeem").expect("redeem");
    let revoked = revoke.await.expect("join revoke").expect("revoke");
    let super::SessionRevocation::Revoked(end) = revoked else {
        panic!("the target is revoked: {revoked:?}");
    };
    if revoke_first {
        assert!(
            redeemed.is_none(),
            "a redeem queued behind the revoke finds the code ended"
        );
        assert_eq!(
            (end.auth_codes, end.refresh_tokens),
            (1, 1),
            "the revoke ends the open code and b1"
        );
    } else {
        assert!(
            redeemed.is_some(),
            "the redeem runs first and spends the code"
        );
        assert_eq!(
            (end.auth_codes, end.refresh_tokens),
            (0, 2),
            "the revoke ends b1 and the successor the redeem issued"
        );
    }
    assert!(
        !code_is_unspent(&store, &tenant.id, "code-b-open").await,
        "the code is spent"
    );
    assert!(
        !token_is_current(&store, &tenant.id, "refresh-b2").await,
        "no successor of the target survives"
    );
    assert!(
        !token_is_current(&store, &tenant.id, "refresh-b1").await,
        "the target's own token is ended"
    );
    assert!(
        token_is_current(&store, &tenant.id, "refresh-a1").await,
        "another session's token survives"
    );
}

/// Rotation of `refresh-b1` to `refresh-b2`, queued behind a user lock. `revoke_first` queues the revoke ahead.
async fn rotate_races_revoke_on_the_user_lock(app: &str, revoke_first: bool) {
    let Some((store, options)) = pg_lock_fixture(app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let target = alice_with_two_linked_sessions(&store, &tenant.id, &alice.id).await;
    let origin = stored_refresh(&store, &tenant.id, "refresh-b1").await;
    let successor = continuation(&origin, "refresh-b2");

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_locks_user(&mut rival_tx, &tenant.id, &alice.id).await;
    let (revoke, rotation) = if revoke_first {
        let revoke = spawn_revoke_target(&store, &tenant.id, &alice.id, target);
        wait_for_lock_waiters(&mut observer, app, 1).await;
        let rotation = spawn_rotate(&store, &tenant.id, &alice.id, "refresh-b1", successor);
        wait_for_lock_waiters(&mut observer, app, 2).await;
        (revoke, rotation)
    } else {
        let rotation = spawn_rotate(&store, &tenant.id, &alice.id, "refresh-b1", successor);
        wait_for_lock_waiters(&mut observer, app, 1).await;
        let revoke = spawn_revoke_target(&store, &tenant.id, &alice.id, target);
        wait_for_lock_waiters(&mut observer, app, 2).await;
        (revoke, rotation)
    };
    rival_tx.commit().await.expect("release the user");

    let rotated = rotation.await.expect("join rotation").expect("rotate");
    let revoked = revoke.await.expect("join revoke").expect("revoke");
    assert!(
        matches!(revoked, super::SessionRevocation::Revoked(_)),
        "the target is revoked: {revoked:?}"
    );
    if revoke_first {
        assert!(
            rotated.is_none(),
            "a rotation queued behind the revoke finds its origin ended"
        );
    } else {
        assert!(rotated.is_some(), "the rotation runs first");
    }
    assert!(
        !token_is_current(&store, &tenant.id, "refresh-b2").await,
        "a successor rotated before or after the revoke does not survive it"
    );
    assert!(
        token_is_current(&store, &tenant.id, "refresh-a1").await,
        "another session's token survives"
    );
}

#[tokio::test]
async fn postgres_redeem_queued_before_revoke_is_ended_by_it() {
    let app = format!("hatid-redeem-first-{}", Uuid::new_v4().simple());
    redeem_races_revoke_on_the_user_lock(&app, false).await;
}

#[tokio::test]
async fn postgres_revoke_queued_before_redeem_refuses_the_redeem() {
    let app = format!("hatid-revoke-redeem-{}", Uuid::new_v4().simple());
    redeem_races_revoke_on_the_user_lock(&app, true).await;
}

#[tokio::test]
async fn postgres_rotation_queued_before_revoke_leaves_no_successor() {
    let app = format!("hatid-rotate-first-{}", Uuid::new_v4().simple());
    rotate_races_revoke_on_the_user_lock(&app, false).await;
}

#[tokio::test]
async fn postgres_revoke_queued_before_rotation_refuses_the_rotation() {
    let app = format!("hatid-revoke-rotate-{}", Uuid::new_v4().simple());
    rotate_races_revoke_on_the_user_lock(&app, true).await;
}

/// Client `app-d` with one grant linked to the target, redeemed before the race. A rival holds the client's row
/// lock, so the revoke and the client delete both queue behind it, in the order `delete_first` gives.
#[expect(
    clippy::too_many_lines,
    reason = "one race states both lock orders, their outcomes and the surviving grants in turn"
)]
async fn client_delete_races_revoke(app: &str, delete_first: bool) {
    let Some((store, options)) = pg_lock_fixture(app).await else {
        return;
    };
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let target = alice_with_two_linked_sessions(&store, &tenant.id, &alice.id).await;
    new_client(&store, &tenant.id, "app-d").await;
    assert!(
        store
            .create_auth_code_for_session(
                AuthCodeRow {
                    client_id: "app-d".to_owned(),
                    ..auth_code(&tenant.id, &alice.id, "code-d", future())
                },
                &hash_secret("cookie-b"),
            )
            .await
            .expect("link the code"),
        "a live session takes the code"
    );
    let code = store
        .peek_auth_code(&tenant.id, &hash_secret("code-d"))
        .await
        .expect("peek")
        .expect("the code is live");
    store
        .redeem_auth_code(
            &tenant.id,
            &hash_secret("code-d"),
            CodeBinding {
                client_id: "app-d",
                grant: "authorization_code",
                secret_hash: None,
                redirect_uri: REDIRECT,
                challenge: Some("challenge-1"),
            },
            Some(code_continuation(&code, "refresh-d1")),
            issued_audit(&alice.id),
        )
        .await
        .expect("redeem")
        .expect("the linked code redeems");

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_locks_client(&mut rival_tx, &tenant.id, "app-d", true).await;
    let delete_task = |store: DynStore, tenant: TenantId, user: UserId| {
        tokio::spawn(async move {
            store
                .delete_client_audited(
                    &tenant,
                    "app-d",
                    lifecycle_audit(&user, "client.delete", json!({})),
                )
                .await
        })
    };
    let (deleted, revoked) = if delete_first {
        let deleted = delete_task(store.clone(), tenant.id.clone(), alice.id.clone());
        wait_for_lock_waiters(&mut observer, app, 1).await;
        let revoked = spawn_revoke_target(&store, &tenant.id, &alice.id, target);
        wait_for_lock_waiters(&mut observer, app, 2).await;
        (deleted, revoked)
    } else {
        let revoked = spawn_revoke_target(&store, &tenant.id, &alice.id, target);
        wait_for_lock_waiters(&mut observer, app, 1).await;
        let deleted = delete_task(store.clone(), tenant.id.clone(), alice.id.clone());
        wait_for_lock_waiters(&mut observer, app, 2).await;
        (deleted, revoked)
    };
    rival_tx.commit().await.expect("release the client");

    deleted
        .await
        .expect("join delete")
        .expect("the client delete commits");
    let super::SessionRevocation::Revoked(end) =
        revoked.await.expect("join revoke").expect("revoke")
    else {
        panic!("the target is revoked");
    };
    let expected = if delete_first { 1 } else { 2 };
    assert_eq!(
        (end.auth_codes, end.refresh_tokens),
        (0, expected),
        "the revoke ends b1 and, only when it runs first, the app-d token the redeem issued"
    );
    assert!(
        store
            .list_clients(&tenant.id)
            .await
            .expect("list clients")
            .iter()
            .all(|client| client.id != "app-d"),
        "the client is gone"
    );
    assert!(
        !token_is_current(&store, &tenant.id, "refresh-d1").await,
        "the app-d successor does not survive"
    );
    assert!(
        !token_is_current(&store, &tenant.id, "refresh-b1").await,
        "the target's own token is ended"
    );
    assert!(
        token_is_current(&store, &tenant.id, "refresh-a1").await,
        "another session's token survives"
    );
}

#[tokio::test]
async fn postgres_client_delete_queued_before_revoke_leaves_no_successor() {
    let app = format!("hatid-delete-first-{}", Uuid::new_v4().simple());
    client_delete_races_revoke(&app, true).await;
}

#[tokio::test]
async fn postgres_revoke_queued_before_client_delete_leaves_no_successor() {
    let app = format!("hatid-revoke-delete-{}", Uuid::new_v4().simple());
    client_delete_races_revoke(&app, false).await;
}

/// SQLite: a revoke whose first poll waits behind a held write lock ends its linked token once the lock is
/// released, and a code issued to the same session afterwards is refused.
#[tokio::test]
async fn sqlite_revoke_pinned_behind_the_write_lock_ends_its_successor() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("open SQLite store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let target = alice_with_two_linked_sessions(&store, &tenant.id, &alice.id).await;

    let mut rival = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut rival)
        .await
        .expect("rival takes the write lock");
    let current = hash_secret("cookie-a");
    let mut revoke = Box::pin(store.revoke_session_audited(
        &tenant.id,
        &alice.id,
        target,
        super::SessionActor::SelfSession { current: &current },
        lifecycle_audit(&alice.id, "session.revoke", json!({})),
    ));
    assert!(
        first_poll_is_pending(&mut revoke).await,
        "the revoke's first poll waits behind the rival's write lock"
    );
    sqlx::query("COMMIT")
        .execute(&mut rival)
        .await
        .expect("rival releases the write lock");

    let super::SessionRevocation::Revoked(end) = revoke.await.expect("revoke") else {
        panic!("the target is revoked");
    };
    assert_eq!(
        (end.auth_codes, end.refresh_tokens),
        (0, 1),
        "the revoke ends b1 only"
    );
    assert!(!token_is_current(&store, &tenant.id, "refresh-b1").await);
    assert!(token_is_current(&store, &tenant.id, "refresh-a1").await);
    let late = store
        .create_auth_code_for_session(
            auth_code(&tenant.id, &alice.id, "code-late", future()),
            &hash_secret("cookie-b"),
        )
        .await
        .expect("issue after the revoke");
    assert!(!late, "a code for a session ended by the revoke is refused");
}

/// SQLite: a code issue whose first poll waits behind a held write lock is ended by a revoke that follows it.
#[tokio::test]
async fn sqlite_code_issue_pinned_behind_the_write_lock_is_ended_by_a_later_revoke() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("open SQLite store"),
    );
    let tenant = new_tenant(&store, "default").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let target = alice_with_two_linked_sessions(&store, &tenant.id, &alice.id).await;

    let mut rival = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut rival)
        .await
        .expect("rival takes the write lock");
    let cookie_b = hash_secret("cookie-b");
    let mut issue = Box::pin(store.create_auth_code_for_session(
        auth_code(&tenant.id, &alice.id, "code-late", future()),
        &cookie_b,
    ));
    assert!(
        first_poll_is_pending(&mut issue).await,
        "the issue's first poll waits behind the rival's write lock"
    );
    sqlx::query("COMMIT")
        .execute(&mut rival)
        .await
        .expect("rival releases the write lock");
    assert!(
        issue.await.expect("issue"),
        "the live session takes the code"
    );

    let current = hash_secret("cookie-a");
    let outcome = store
        .revoke_session_audited(
            &tenant.id,
            &alice.id,
            target,
            super::SessionActor::SelfSession { current: &current },
            lifecycle_audit(&alice.id, "session.revoke", json!({})),
        )
        .await
        .expect("revoke after the issue");
    let super::SessionRevocation::Revoked(end) = outcome else {
        panic!("the target is revoked: {outcome:?}");
    };
    assert_eq!(
        (end.auth_codes, end.refresh_tokens),
        (1, 1),
        "the revoke ends the issued code and b1"
    );
    assert!(!code_is_unspent(&store, &tenant.id, "code-late").await);
    assert!(!token_is_current(&store, &tenant.id, "refresh-b1").await);
}

/// PostgreSQL parity with the SQLite delete test: deleting a user removes that user's external identities, and
/// keeps the principal row as the tombstone that the user's audit events name.
#[tokio::test]
async fn postgres_delete_removes_external_identities_and_keeps_the_principal() {
    let app = format!("hatid-delete-identities-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let (tenant, root, _carol) = two_administrators(&store).await;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let mut conn = PgConnection::connect_with(&options)
        .await
        .expect("raw connection");
    sqlx::query(
        "INSERT INTO external_identities (id, tenant_id, user_id, provider, subject) \
         VALUES ($1, $2, $3, 'oidc', 'subject-1')",
    )
    .bind(Uuid::new_v4())
    .bind(tenant.0)
    .bind(alice.0)
    .execute(&mut conn)
    .await
    .expect("an external identity for alice");

    let outcome = delete_as(
        store.clone(),
        tenant.clone(),
        alice.clone(),
        authority(&root),
    )
    .await
    .expect("delete");
    assert_eq!(outcome, UserDelete::Deleted);
    let identities: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM external_identities WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(tenant.0)
    .bind(alice.0)
    .fetch_one(&mut conn)
    .await
    .expect("count identities");
    assert_eq!(identities, 0, "the external identity goes with the user");
    let principals: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM principals WHERE tenant_id = $1 AND id = $2")
            .bind(tenant.0)
            .bind(alice.0)
            .fetch_one(&mut conn)
            .await
            .expect("count principals");
    assert_eq!(principals, 1, "the principal stays as the tombstone");
}

/// A session row written directly for a disabled user is not a session. `get_session` checks the user's enabled
/// state in its own statement, and a passkey added from an account page checks it under the user's lock and in
/// the session join. Neither stores or returns anything for the raw row.
#[tokio::test]
async fn postgres_raw_session_of_a_disabled_user_is_not_a_session() {
    let app = format!("hatid-raw-session-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let (tenant, root, _carol) = two_administrators(&store).await;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    store
        .add_passkey(&tenant, passkey_for(&alice, "cred-alice"))
        .await
        .expect("alice's passkey");
    disable_user(&store, &tenant, &root, &alice).await;

    raw_session(&options, &tenant, &alice, "session-raw").await;
    assert!(
        store
            .get_session(&tenant, &hash_secret("session-raw"))
            .await
            .expect("get session")
            .is_none(),
        "a raw session of a disabled user is not returned"
    );
    let hash = hash_secret("session-raw");
    let added = store
        .add_passkey_recent(
            &tenant,
            &recent_window(&hash, &alice),
            passkey_for(&alice, "cred-late"),
            account_audit("passkey.add", &alice),
        )
        .await;
    assert_eq!(
        added.expect("the passkey add is answered, not failed"),
        AccountChange::ReauthRequired,
        "a raw session of a disabled user cannot add a passkey"
    );
    assert_eq!(
        store
            .passkeys_for_user(&tenant, &alice)
            .await
            .expect("passkeys")
            .len(),
        1,
        "no passkey was added"
    );
}

/// Counts the access generation of `user`, as stored.
async fn generation_of(store: &DynStore, tenant: &TenantId, user: &UserId) -> i64 {
    store
        .get_user(tenant, user)
        .await
        .expect("get user")
        .expect("the user exists")
        .access_generation
}

/// Writes a live session, an unspent authorization code, a live refresh token, an unspent reset link and a
/// user-bound ceremony for `user` directly, named after `tag`. The store refuses each of these for a disabled
/// user, so only a direct write can put them there. Returns the ceremony's ID.
async fn raw_live_rows(
    options: &PgConnectOptions,
    tenant: &TenantId,
    user: &UserId,
    tag: &str,
) -> Uuid {
    let mut conn = PgConnection::connect_with(options)
        .await
        .expect("raw connection");
    sqlx::query(
        "INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at, public_id) \
         VALUES ($1, $2, $3, now(), now() + interval '1 day', gen_random_uuid())",
    )
    .bind(hash_secret(&format!("session-{tag}")).as_str())
    .bind(tenant.0)
    .bind(user.0)
    .execute(&mut conn)
    .await
    .expect("a raw session");
    sqlx::query(
        "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, auth_time, expires_at) \
         VALUES ($1, $2, 'app', $3, 'https://app.example.test/callback', 'openid', now(), now() + interval '1 day')",
    )
    .bind(hash_secret(&format!("code-{tag}")).as_str())
    .bind(tenant.0)
    .bind(user.0)
    .execute(&mut conn)
    .await
    .expect("a raw authorization code");
    sqlx::query(
        "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, family_id, scope, auth_time, expires_at) \
         VALUES ($1, $2, 'app', $3, $4, 'openid', now(), now() + interval '1 day')",
    )
    .bind(hash_secret(&format!("refresh-{tag}")).as_str())
    .bind(tenant.0)
    .bind(user.0)
    .bind(format!("family-{tag}"))
    .execute(&mut conn)
    .await
    .expect("a raw refresh token");
    sqlx::query(
        "INSERT INTO enrollment_tokens (token_hash, tenant_id, user_id, created_at, expires_at, purpose) \
         VALUES ($1, $2, $3, now(), now() + interval '1 day', 'reset')",
    )
    .bind(hash_secret(&format!("reset-{tag}")).as_str())
    .bind(tenant.0)
    .bind(user.0)
    .execute(&mut conn)
    .await
    .expect("a raw reset link");
    let ceremony = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO webauthn_ceremonies (id, tenant_id, kind, state_json, user_id, expires_at) \
         VALUES ($1, $2, 'authenticate', '{}', $3, now() + interval '1 day')",
    )
    .bind(ceremony)
    .bind(tenant.0)
    .bind(user.0)
    .execute(&mut conn)
    .await
    .expect("a raw ceremony");
    ceremony
}

/// Asserts that every credential named after `tag` is dead: no session, no unspent code, no live refresh token,
/// no usable reset link (it neither finishes nor adds a passkey), and the ceremony is gone.
async fn assert_credentials_dead(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    tag: &str,
    ceremony: Uuid,
) {
    assert!(
        store
            .get_session(tenant, &hash_secret(&format!("session-{tag}")))
            .await
            .expect("get session")
            .is_none(),
        "session-{tag} stays ended"
    );
    assert!(
        store
            .peek_auth_code(tenant, &hash_secret(&format!("code-{tag}")))
            .await
            .expect("peek code")
            .is_none(),
        "code-{tag} stays spent"
    );
    assert!(
        store
            .peek_refresh_token(tenant, &hash_secret(&format!("refresh-{tag}")))
            .await
            .expect("peek refresh")
            .is_none(),
        "refresh-{tag} stays revoked"
    );
    let rotated = store
        .rotate_refresh_token(
            tenant,
            &hash_secret(&format!("refresh-{tag}")),
            refresh_check("app"),
            None,
            issued_audit(user),
        )
        .await
        .expect("rotate");
    assert!(rotated.is_none(), "refresh-{tag} does not rotate");
    assert!(
        store
            .peek_reset(tenant, &hash_secret(&format!("reset-{tag}")))
            .await
            .expect("peek reset")
            .is_none(),
        "reset-{tag} stays revoked"
    );
    assert!(
        store
            .complete_reset(
                tenant,
                &hash_secret(&format!("reset-{tag}")),
                reset_completion(user, &format!("cred-late-{tag}")),
            )
            .await
            .expect("complete reset")
            .is_none(),
        "reset-{tag} does not finish"
    );
    assert!(
        store
            .take_ceremony(tenant, ceremony, "authenticate")
            .await
            .expect("take ceremony")
            .is_none(),
        "the ceremony stays deleted"
    );
}

/// PostgreSQL: rows written out of band while a user is disabled are ended when the user is enabled through the
/// store, as the disable ended the rows written before it. The store refuses each of these rows for a disabled
/// user, so the test writes them directly. The passkey the disable kept is still there. The enable does not bump
/// the generation, so an authority captured before the disable stays refused and the current one is accepted.
#[tokio::test]
async fn postgres_enable_ends_rows_written_out_of_band_while_disabled() {
    let app = format!("hatid-oob-enable-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let (tenant, root, carol) = two_administrators(&store).await;
    let alice = enrolled_with_live_tokens(&store, &tenant, "alice", "cred-alice")
        .await
        .id;
    assert_eq!(
        store
            .issue_reset(
                &tenant,
                &alice,
                enrollment_for("reset-alice"),
                lifecycle_audit(&root, "user.reset.issue", json!({})),
            )
            .await
            .expect("issue reset"),
        ResetIssue::Issued
    );
    let before = Uuid::new_v4();
    store
        .put_ceremony(ceremony(&tenant, before, Some(&alice)))
        .await
        .expect("a ceremony for alice");
    let dan = new_user_in(&store, &tenant, "dan").await.id;

    // carol's authority is captured before carol is disabled, so it holds generation zero.
    let stale = authority(&carol);
    disable_user(&store, &tenant, &root, &carol).await;
    disable_user(&store, &tenant, &root, &alice).await;
    assert_credentials_dead(&store, &tenant, &alice, "alice", before).await;
    let during = raw_live_rows(&options, &tenant, &alice, "raw").await;
    assert_eq!(generation_of(&store, &tenant, &alice).await, 1);

    enable_user(&store, &tenant, &root, &alice).await;
    enable_user(&store, &tenant, &root, &carol).await;
    assert!(
        user_is_enabled(&store, &tenant, &alice).await,
        "alice is enabled"
    );
    assert_credentials_dead(&store, &tenant, &alice, "raw", during).await;
    assert_credentials_dead(&store, &tenant, &alice, "alice", before).await;
    assert_eq!(
        store
            .passkeys_for_user(&tenant, &alice)
            .await
            .expect("passkeys")
            .len(),
        1,
        "the passkey the disable kept is still there"
    );
    assert_eq!(
        generation_of(&store, &tenant, &alice).await,
        1,
        "the enable does not bump the generation"
    );

    let refused = delete_as(store.clone(), tenant.clone(), dan.clone(), stale).await;
    assert_eq!(
        outcome_kind(&refused),
        "Forbidden",
        "carol's authority from before the disable is stale after the enable"
    );
    assert!(
        store
            .get_user(&tenant, &dan)
            .await
            .expect("get dan")
            .is_some(),
        "the refused delete changed nothing"
    );
    let current = AdminAuthority {
        session: None,
        access: None,
        admin: carol.clone(),
        access_generation: generation_of(&store, &tenant, &carol).await,
    };
    let deleted = delete_as(store.clone(), tenant.clone(), dan.clone(), current)
        .await
        .expect("delete at the current generation");
    assert_eq!(
        deleted,
        UserDelete::Deleted,
        "the current generation is accepted"
    );
}

/// PostgreSQL, held lock: two administrators each remove the other from `hatid-admins`, and both wait behind the
/// tenant's lifecycle lock. The lock serializes them, so one removal lands and the other is refused as Forbidden,
/// because its actor is no longer an administrator. Exactly one usable administrator remains, whichever order
/// the lock grants.
#[tokio::test]
async fn postgres_administrators_removing_each_other_behind_the_lock_leave_one() {
    let app = format!("hatid-queued-remove-remove-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let (tenant, root, carol) = two_administrators(&store).await;
    let admins = admins_group(&store, &tenant).await;

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_holds_tenant_lock(&mut rival_tx, &tenant).await;
    let first = tokio::spawn(remove_admin(
        store.clone(),
        tenant.clone(),
        admins.clone(),
        carol.clone(),
        authority(&root),
    ));
    let second = tokio::spawn(remove_admin(
        store.clone(),
        tenant.clone(),
        admins.clone(),
        root.clone(),
        authority(&carol),
    ));
    wait_for_lock_waiters(&mut observer, &app, 2).await;
    rival_tx.commit().await.expect("release the lifecycle lock");

    let outcomes = [
        first.await.expect("join the first removal"),
        second.await.expect("join the second removal"),
    ];
    let changed = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, Ok(Membership::Changed)))
        .count();
    let forbidden = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, Err(StoreError::Forbidden)))
        .count();
    assert_eq!(
        (changed, forbidden),
        (1, 1),
        "one removal lands and the other is refused: {outcomes:?}"
    );
    assert_eq!(
        usable_admins(&store, &tenant, &[root, carol]).await.len(),
        1,
        "exactly one usable administrator remains"
    );
}

/// PostgreSQL, held lock: an administrator's removal, another's disable of the first, and a third deletion of the
/// second, all queued behind the tenant's lifecycle lock. Each lands or is refused as Forbidden, never as the
/// last-administrator refusal, which two administrators cannot reach. At least one is refused, and exactly one
/// usable administrator remains, whichever order the lock grants.
#[tokio::test]
async fn postgres_removal_disable_and_delete_behind_the_lock_leave_one_usable_admin() {
    let app = format!("hatid-queued-three-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let (tenant, root, carol) = two_administrators(&store).await;
    let admins = admins_group(&store, &tenant).await;

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_holds_tenant_lock(&mut rival_tx, &tenant).await;
    let removal = tokio::spawn(remove_admin(
        store.clone(),
        tenant.clone(),
        admins.clone(),
        carol.clone(),
        authority(&root),
    ));
    let disable = tokio::spawn(set_enabled_as(
        store.clone(),
        tenant.clone(),
        root.clone(),
        false,
        authority(&carol),
    ));
    let deletion = tokio::spawn(delete_as(
        store.clone(),
        tenant.clone(),
        carol.clone(),
        authority(&root),
    ));
    wait_for_lock_waiters(&mut observer, &app, 3).await;
    rival_tx.commit().await.expect("release the lifecycle lock");

    let removal = removal.await.expect("join the removal");
    let disable = disable.await.expect("join the disable");
    let deletion = deletion.await.expect("join the delete");
    assert!(
        matches!(
            removal,
            Ok(Membership::Changed | Membership::NoSuchUser) | Err(StoreError::Forbidden)
        ),
        "removal: {removal:?}"
    );
    assert!(
        matches!(
            disable,
            Ok(UserState::Changed(_)) | Err(StoreError::Forbidden)
        ),
        "disable: {disable:?}"
    );
    assert!(
        matches!(
            deletion,
            Ok(UserDelete::Deleted) | Err(StoreError::Forbidden)
        ),
        "delete: {deletion:?}"
    );
    let refused = [
        outcome_kind(&removal),
        outcome_kind(&disable),
        outcome_kind(&deletion),
    ]
    .iter()
    .filter(|kind| **kind == "Forbidden")
    .count();
    assert!(
        refused >= 1,
        "two administrators cannot both act: {removal:?} {disable:?} {deletion:?}"
    );
    assert_eq!(
        usable_admins(&store, &tenant, &[root, carol]).await.len(),
        1,
        "exactly one usable administrator remains"
    );
}

/// PostgreSQL, held lock: an administrator is re-enabled while an earlier authority of the same administrator
/// (captured before the disable) waits behind the lock. Re-enabling does not bump the generation, and the stale
/// authority is refused whichever order the lock grants: before the re-enable the administrator is disabled, and
/// after it the generation no longer matches.
#[tokio::test]
async fn postgres_reenable_behind_the_lock_leaves_a_stale_authority_refused() {
    let app = format!("hatid-queued-reenable-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let (tenant, root, carol) = two_administrators(&store).await;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    let stale = authority(&carol);
    disable_user(&store, &tenant, &root, &carol).await;

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_holds_tenant_lock(&mut rival_tx, &tenant).await;
    let reenable = tokio::spawn(set_enabled_as(
        store.clone(),
        tenant.clone(),
        carol.clone(),
        true,
        authority(&root),
    ));
    let stale_delete = tokio::spawn(delete_as(
        store.clone(),
        tenant.clone(),
        alice.clone(),
        stale,
    ));
    wait_for_lock_waiters(&mut observer, &app, 2).await;
    rival_tx.commit().await.expect("release the lifecycle lock");

    assert!(
        matches!(
            reenable.await.expect("join the re-enable"),
            Ok(UserState::Changed(_))
        ),
        "the re-enable lands"
    );
    let stale_outcome = stale_delete.await.expect("join the stale delete");
    assert_eq!(
        outcome_kind(&stale_outcome),
        "Forbidden",
        "carol's authority from before the disable is refused: {stale_outcome:?}"
    );
    assert!(
        user_is_enabled(&store, &tenant, &carol).await,
        "carol is enabled"
    );
    assert!(
        store
            .get_user(&tenant, &alice)
            .await
            .expect("get alice")
            .is_some(),
        "the stale authority deleted nothing"
    );
    let current = AdminAuthority {
        session: None,
        access: None,
        admin: carol.clone(),
        access_generation: 1,
    };
    let deleted = delete_as(store.clone(), tenant.clone(), alice.clone(), current)
        .await
        .expect("delete at the current generation");
    assert_eq!(
        deleted,
        UserDelete::Deleted,
        "carol's current authority still deletes"
    );
}

// ---- issue #15 checkpoint 10: administrator authority on the admin routes' mutations ----------------

/// How an acting administrator's authority is wrong when a write reaches the store. The phases run in this
/// order on one tenant, and each one moves the state on only as far as its own authority needs.
#[derive(Clone, Copy, Debug)]
enum StaleActor {
    AuditNamesSomeoneElse,
    NotAnAdministrator,
    UnknownPrincipal,
    GenerationNotHeld,
    Disabled,
    PredatesReenable,
    Removed,
}

const STALE_ACTORS: [StaleActor; 7] = [
    StaleActor::AuditNamesSomeoneElse,
    StaleActor::NotAnAdministrator,
    StaleActor::UnknownPrincipal,
    StaleActor::GenerationNotHeld,
    StaleActor::Disabled,
    StaleActor::PredatesReenable,
    StaleActor::Removed,
];

/// Two enrolled administrators, `root` and `carol`, a plain user `alice`, and the administrators group.
struct ActorFixture {
    tenant: TenantId,
    root: UserId,
    carol: UserId,
    alice: UserId,
    admins: GroupId,
}

async fn actor_fixture(store: &DynStore) -> ActorFixture {
    let (tenant, root, carol) = two_administrators(store).await;
    let alice = new_user_in(store, &tenant, "alice").await.id;
    let admins = admins_group(store, &tenant).await;
    ActorFixture {
        tenant,
        root,
        carol,
        alice,
        admins,
    }
}

/// Moves the fixture to the state `actor` needs, then returns the authority the request presents and the
/// actor its audit event names. The root administrator's generation is 0 until its disable, which makes it 1.
async fn present_as(
    store: &DynStore,
    fx: &ActorFixture,
    actor: StaleActor,
) -> (AdminAuthority, UserId) {
    match actor {
        StaleActor::AuditNamesSomeoneElse => (authority(&fx.root), fx.carol.clone()),
        StaleActor::NotAnAdministrator => (authority(&fx.alice), fx.alice.clone()),
        StaleActor::UnknownPrincipal => {
            let ghost = UserId(Uuid::new_v4());
            (authority(&ghost), ghost)
        }
        StaleActor::GenerationNotHeld => (
            AdminAuthority {
                session: None,
                access: None,
                admin: fx.root.clone(),
                access_generation: 7,
            },
            fx.root.clone(),
        ),
        StaleActor::Disabled => {
            disable_user(store, &fx.tenant, &fx.carol, &fx.root).await;
            (
                AdminAuthority {
                    session: None,
                    access: None,
                    admin: fx.root.clone(),
                    access_generation: 1,
                },
                fx.root.clone(),
            )
        }
        StaleActor::PredatesReenable => {
            let outcome = store
                .set_user_enabled_audited(
                    &fx.tenant,
                    &fx.root,
                    true,
                    &authority(&fx.carol),
                    lifecycle_audit(&fx.carol, "user.enable", json!({})),
                )
                .await
                .expect("re-enable the root administrator");
            assert!(matches!(outcome, UserState::Changed(_)), "{outcome:?}");
            // A re-enable keeps generation 1, so the generation-0 authority predates the disable.
            (authority(&fx.root), fx.root.clone())
        }
        StaleActor::Removed => {
            let removed = store
                .set_membership_audited(
                    &fx.tenant,
                    &fx.admins,
                    &fx.root,
                    false,
                    &authority(&fx.carol),
                    lifecycle_audit(&fx.carol, "group.member.remove", json!({})),
                )
                .await
                .expect("remove the root administrator");
            assert_eq!(removed, Membership::Changed);
            (
                AdminAuthority {
                    session: None,
                    access: None,
                    admin: fx.root.clone(),
                    access_generation: 1,
                },
                fx.root.clone(),
            )
        }
    }
}

/// A refused write is `Forbidden`, whatever the state it found.
fn assert_forbidden<T: std::fmt::Debug>(
    outcome: &Result<T, StoreError>,
    actor: StaleActor,
    what: &str,
) {
    assert_eq!(
        outcome_kind(outcome),
        "Forbidden",
        "{what} as {actor:?} must be refused: {}",
        outcome_kind(outcome)
    );
}

/// The number of audit events in the tenant, whatever their action.
async fn audit_total(store: &DynStore, tenant: &TenantId) -> usize {
    store.list_audit(tenant).await.expect("list audit").len()
}

/// Creating a user with its enrollment link, as each stale actor and then as a current administrator. A
/// refused create stores no user, no link and no audit event.
async fn guarded_user_creation_refuses_every_stale_actor(store: DynStore) {
    let fx = actor_fixture(&store).await;
    for (index, actor) in STALE_ACTORS.into_iter().enumerate() {
        let (admin, audit_actor) = present_as(&store, &fx, actor).await;
        // present_as may write one event of its own (a disable, a re-enable or a removal), so the count
        // is taken after it and before the refused call.
        let before = audit_total(&store, &fx.tenant).await;
        let id = UserId(Uuid::new_v4());
        let raw = format!("stale-enroll-{index}");
        let outcome = store
            .create_user_with_enrollment_for_admin(
                &fx.tenant,
                id.clone(),
                new_user(&format!("stale{index}")),
                enrollment_for(&raw),
                &admin,
                lifecycle_audit(&audit_actor, "user.create", json!({})),
            )
            .await;
        assert_forbidden(&outcome, actor, "creating a user");
        assert!(
            store
                .get_user(&fx.tenant, &id)
                .await
                .expect("get user")
                .is_none(),
            "{actor:?} creates no user"
        );
        assert!(
            store
                .peek_enrollment(&fx.tenant, &hash_secret(&raw))
                .await
                .expect("peek")
                .is_none(),
            "{actor:?} stores no enrollment link"
        );
        assert_eq!(
            audit_total(&store, &fx.tenant).await,
            before,
            "{actor:?} writes no audit event"
        );
    }

    let before = audit_total(&store, &fx.tenant).await;
    let id = UserId(Uuid::new_v4());
    let created = store
        .create_user_with_enrollment_for_admin(
            &fx.tenant,
            id.clone(),
            new_user("current"),
            enrollment_for("current-enroll"),
            &authority(&fx.carol),
            lifecycle_audit(&fx.carol, "user.create", json!({})),
        )
        .await
        .expect("a current administrator creates the user");
    assert_eq!(created.id, id);
    assert_eq!(audit_total(&store, &fx.tenant).await, before + 1);
}

/// Reissuing an enrollment link and issuing a reset link, as each stale actor and then as a current
/// administrator. A refused issue leaves the earlier live link usable and writes no audit event.
#[expect(
    clippy::too_many_lines,
    reason = "a lifecycle case states each step of one stale-actor sequence in order"
)]
async fn guarded_links_refuse_every_stale_actor(store: DynStore) {
    let fx = actor_fixture(&store).await;
    let erin = new_user_in(&store, &fx.tenant, "erin").await.id;
    store
        .issue_enrollment(
            &fx.tenant,
            &erin,
            enrollment_for("old-enroll"),
            enrollment_issue_audit(&fx.carol, &erin, "erin"),
        )
        .await
        .expect("seed erin's enrollment link");
    let bob = new_user_in(&store, &fx.tenant, "bob").await.id;
    store
        .add_passkey(&fx.tenant, passkey_for(&bob, "cred-bob"))
        .await
        .expect("bob enrolls");
    assert_eq!(
        store
            .issue_reset(
                &fx.tenant,
                &bob,
                reset_link("old-reset", future()),
                reset_issue_audit(&fx.carol, &bob),
            )
            .await
            .expect("seed bob's reset link"),
        ResetIssue::Issued
    );
    for (index, actor) in STALE_ACTORS.into_iter().enumerate() {
        let (admin, audit_actor) = present_as(&store, &fx, actor).await;
        let before = audit_total(&store, &fx.tenant).await;
        let enroll_raw = format!("stale-enroll-link-{index}");
        let enrollment = store
            .issue_enrollment_for_admin(
                &fx.tenant,
                &erin,
                enrollment_for(&enroll_raw),
                &admin,
                enrollment_issue_audit(&audit_actor, &erin, "erin"),
            )
            .await;
        assert_forbidden(&enrollment, actor, "reissuing an enrollment link");
        assert!(
            store
                .peek_enrollment(&fx.tenant, &hash_secret("old-enroll"))
                .await
                .expect("peek")
                .is_some(),
            "{actor:?} leaves erin's earlier link usable"
        );
        assert!(
            store
                .peek_enrollment(&fx.tenant, &hash_secret(&enroll_raw))
                .await
                .expect("peek")
                .is_none(),
            "{actor:?} stores no new enrollment link"
        );

        let reset_raw = format!("stale-reset-link-{index}");
        let reset = store
            .issue_reset_for_admin(
                &fx.tenant,
                &bob,
                reset_link(&reset_raw, future()),
                &admin,
                reset_issue_audit(&audit_actor, &bob),
            )
            .await;
        assert_forbidden(&reset, actor, "issuing a reset link");
        assert!(
            store
                .peek_reset(&fx.tenant, &hash_secret("old-reset"))
                .await
                .expect("peek")
                .is_some(),
            "{actor:?} leaves bob's earlier reset link usable"
        );
        assert!(
            store
                .peek_reset(&fx.tenant, &hash_secret(&reset_raw))
                .await
                .expect("peek")
                .is_none(),
            "{actor:?} stores no new reset link"
        );
        assert_eq!(
            audit_total(&store, &fx.tenant).await,
            before,
            "{actor:?} writes no audit event"
        );
    }

    let enrollment = store
        .issue_enrollment_for_admin(
            &fx.tenant,
            &erin,
            enrollment_for("current-enroll-link"),
            &authority(&fx.carol),
            enrollment_issue_audit(&fx.carol, &erin, "erin"),
        )
        .await
        .expect("a current administrator reissues");
    assert_eq!(enrollment, EnrollmentIssue::Issued);
    assert!(
        store
            .peek_enrollment(&fx.tenant, &hash_secret("old-enroll"))
            .await
            .expect("peek")
            .is_none(),
        "the current reissue revokes the earlier link"
    );
    let reset = store
        .issue_reset_for_admin(
            &fx.tenant,
            &bob,
            reset_link("current-reset-link", future()),
            &authority(&fx.carol),
            reset_issue_audit(&fx.carol, &bob),
        )
        .await
        .expect("a current administrator issues a reset");
    assert_eq!(reset, ResetIssue::Issued);
}

/// Creating, updating, rotating and deleting a client, as each stale actor and then as a current administrator.
/// A refused write leaves the client exactly as it was and writes no audit event.
async fn guarded_client_writes_refuse_every_stale_actor(store: DynStore) {
    let fx = actor_fixture(&store).await;
    store
        .upsert_client(&fx.tenant, confidential_client("app", "old-secret"))
        .await
        .expect("seed the client");
    let before_client = client_of(&store, &fx.tenant, "app").await;
    let patch = ClientPatch {
        id_token_signed_response_alg: None,
        name: Some("renamed".to_owned()),
        ..ClientPatch::default()
    };

    for (index, actor) in STALE_ACTORS.into_iter().enumerate() {
        let (admin, audit_actor) = present_as(&store, &fx, actor).await;
        let before = audit_total(&store, &fx.tenant).await;
        let new_id = format!("stale-new-{index}");
        let created = store
            .create_client_audited_for_admin(
                &fx.tenant,
                confidential_client(&new_id, "s"),
                &admin,
                client_audit(&audit_actor, "client.create", &new_id),
            )
            .await;
        assert_forbidden(&created, actor, "creating a client");
        assert!(
            store
                .get_client(&fx.tenant, &new_id)
                .await
                .expect("get")
                .is_none(),
            "{actor:?} creates no client"
        );

        let updated = store
            .update_client_audited_for_admin(
                &fx.tenant,
                "app",
                patch.clone(),
                &admin,
                client_audit(&audit_actor, "client.update", "app"),
            )
            .await;
        assert_forbidden(&updated, actor, "updating a client");

        let rotated = store
            .rotate_client_secret_audited_for_admin(
                &fx.tenant,
                "app",
                &SecretHash::of("rotated-secret"),
                &admin,
                client_audit(&audit_actor, "client.secret.rotate", "app"),
            )
            .await;
        assert_forbidden(&rotated, actor, "rotating a client secret");

        let deleted = store
            .delete_client_audited_for_admin(
                &fx.tenant,
                "app",
                &admin,
                client_audit(&audit_actor, "client.delete", "app"),
            )
            .await;
        assert_forbidden(&deleted, actor, "deleting a client");

        assert_eq!(
            client_of(&store, &fx.tenant, "app").await,
            before_client,
            "{actor:?} leaves the client as it was"
        );
        assert_eq!(
            audit_total(&store, &fx.tenant).await,
            before,
            "{actor:?} writes no audit event"
        );
    }

    let current = authority(&fx.carol);
    let renamed = store
        .update_client_audited_for_admin(
            &fx.tenant,
            "app",
            patch,
            &current,
            client_audit(&fx.carol, "client.update", "app"),
        )
        .await
        .expect("a current administrator updates the client");
    assert_eq!(renamed.name, "renamed");
    store
        .rotate_client_secret_audited_for_admin(
            &fx.tenant,
            "app",
            &SecretHash::of("current-secret"),
            &current,
            client_audit(&fx.carol, "client.secret.rotate", "app"),
        )
        .await
        .expect("a current administrator rotates the secret");
}

/// PostgreSQL, held lock, REPEATABLE READ session default: an administrator removed while its user creation
/// waits behind the tenant's lifecycle lock creates no user. The creation must set READ COMMITTED before it
/// takes the lock, or its snapshot would predate the removal and it would still see the administrator.
#[tokio::test]
async fn postgres_removal_queued_behind_the_lock_creates_no_user() {
    let app = format!("hatid-authority-create-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(
        &app,
        &[("default_transaction_isolation", "repeatable read")],
    )
    .await
    else {
        return;
    };
    let (tenant, root, _carol) = two_administrators(&store).await;
    let admins = admins_group(&store, &tenant).await;

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_holds_tenant_lock(&mut rival_tx, &tenant).await;
    sqlx::query(
        "DELETE FROM group_members WHERE tenant_id = $1 AND group_id = $2 AND principal_id = $3",
    )
    .bind(tenant.0)
    .bind(admins.0)
    .bind(root.0)
    .execute(&mut *rival_tx)
    .await
    .expect("the rival removes the root administrator");

    let id = UserId(Uuid::new_v4());
    let create = {
        let store = store.clone();
        let tenant_id = tenant.clone();
        let id = id.clone();
        let root = root.clone();
        tokio::spawn(async move {
            store
                .create_user_with_enrollment_for_admin(
                    &tenant_id,
                    id,
                    new_user("queued"),
                    enrollment_for("queued-enroll"),
                    &authority(&root),
                    lifecycle_audit(&root, "user.create", json!({})),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    rival_tx.commit().await.expect("release the lifecycle lock");

    let outcome = create.await.expect("join the creation");
    assert_forbidden(&outcome, StaleActor::Removed, "a queued creation");
    assert!(
        store
            .get_user(&tenant, &id)
            .await
            .expect("get user")
            .is_none(),
        "the refused creation stores no user"
    );
}

/// PostgreSQL, held lock: an administrator disabled while a client update waits behind the lifecycle lock
/// leaves the client unchanged.
#[tokio::test]
async fn postgres_disable_queued_behind_the_lock_leaves_the_client_unchanged() {
    let app = format!("hatid-authority-client-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture(&app).await else {
        return;
    };
    let (tenant, root, _carol) = two_administrators(&store).await;
    store
        .upsert_client(&tenant, confidential_client("app", "old-secret"))
        .await
        .expect("seed the client");
    let before = client_of(&store, &tenant, "app").await;

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_holds_tenant_lock(&mut rival_tx, &tenant).await;
    sqlx::query(
        "UPDATE users SET enabled = FALSE, access_generation = access_generation + 1 \
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant.0)
    .bind(root.0)
    .execute(&mut *rival_tx)
    .await
    .expect("the rival disables the root administrator");

    let update = {
        let store = store.clone();
        let tenant_id = tenant.clone();
        let root = root.clone();
        tokio::spawn(async move {
            store
                .update_client_audited_for_admin(
                    &tenant_id,
                    "app",
                    ClientPatch {
                        id_token_signed_response_alg: None,
                        name: Some("queued".to_owned()),
                        ..ClientPatch::default()
                    },
                    &authority(&root),
                    client_audit(&root, "client.update", "app"),
                )
                .await
        })
    };
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    rival_tx.commit().await.expect("release the lifecycle lock");

    let outcome = update.await.expect("join the update");
    assert_forbidden(&outcome, StaleActor::Disabled, "a queued client update");
    assert_eq!(
        client_of(&store, &tenant, "app").await,
        before,
        "the refused update leaves the client as it was"
    );
}

// ---- issue #16 stage 2: store-owned session link on grants and the administrator's session -------------

/// A grant issued in a session reads back that session's public ID, on both the code and the refresh token
/// that redeems it. A caller's own link on a write is ignored, so an unlinked grant stays unlinked.
#[expect(
    clippy::too_many_lines,
    reason = "one linked-grant story across code, redeem, rotate and the spoofed writes, read in order"
)]
async fn linked_grants_read_back_their_session(store: DynStore) {
    let tenant = new_tenant(&store, "default").await.id;
    let alice = new_user_in(&store, &tenant, "alice").await.id;
    new_client(&store, &tenant, "hatid-cli").await;
    store
        .create_session(session_row(&tenant, &alice, "cookie-a"))
        .await
        .expect("session");
    let sid = listed(&store, &tenant, &alice, "cookie-a")
        .await
        .remove(0)
        .public_id;

    let issued = store
        .create_auth_code_for_session(
            auth_code(&tenant, &alice, "code-a", future()),
            &hash_secret("cookie-a"),
        )
        .await
        .expect("issue in the live session");
    assert!(issued, "the code is stored in the live session");
    let linked = store
        .peek_auth_code(&tenant, &hash_secret("code-a"))
        .await
        .expect("peek")
        .expect("the code is live");
    assert_eq!(
        linked.session_public_id,
        Some(sid),
        "a code reads back its session"
    );

    let mut spoofed = auth_code(&tenant, &alice, "code-spoof", future());
    spoofed.session_public_id = Some(Uuid::new_v4());
    assert!(
        store
            .create_auth_code_for_session(spoofed, &hash_secret("cookie-a"))
            .await
            .expect("issue in the live session"),
        "the spoofed code is stored in the live session"
    );
    assert_eq!(
        store
            .peek_auth_code(&tenant, &hash_secret("code-spoof"))
            .await
            .expect("peek")
            .expect("live")
            .session_public_id,
        Some(sid),
        "a caller's link on a session write is ignored: the store links the session it checked"
    );

    let mut legacy = auth_code(&tenant, &alice, "code-legacy", future());
    legacy.session_public_id = Some(sid);
    store
        .create_auth_code(legacy)
        .await
        .expect("an unlinked code stores");
    let unlinked = store
        .peek_auth_code(&tenant, &hash_secret("code-legacy"))
        .await
        .expect("peek")
        .expect("the code is live");
    assert_eq!(
        unlinked.session_public_id, None,
        "a caller's link on write is ignored"
    );

    let origin =
        redeem_linked_code(&store, &tenant, &alice, "cookie-a", "code-r", "refresh-r").await;
    assert_eq!(
        origin.session_public_id,
        Some(sid),
        "the refresh token of a session-linked redemption reads back its session"
    );

    // A rotation's successor takes the parent's session, whatever the caller put on the row.
    let mut rotated_successor = continuation(&origin, "refresh-next");
    rotated_successor.session_public_id = Some(Uuid::new_v4());
    store
        .rotate_refresh_token(
            &tenant,
            &hash_secret("refresh-r"),
            refresh_check("hatid-cli"),
            Some(rotated_successor),
            issued_audit(&alice),
        )
        .await
        .expect("rotate")
        .expect("the linked token rotates");
    assert_eq!(
        stored_refresh(&store, &tenant, "refresh-next")
            .await
            .session_public_id,
        Some(sid),
        "a rotation's successor keeps the parent's session, not the caller's"
    );

    // A redemption's successor takes the spent code's session, whatever the caller put on the row.
    let spent = store
        .peek_auth_code(&tenant, &hash_secret("code-spoof"))
        .await
        .expect("peek")
        .expect("live");
    let mut redeemed_successor = code_continuation(&spent, "refresh-redeemed");
    redeemed_successor.session_public_id = Some(Uuid::new_v4());
    store
        .redeem_auth_code(
            &tenant,
            &hash_secret("code-spoof"),
            CodeBinding {
                client_id: "hatid-cli",
                grant: "authorization_code",
                secret_hash: None,
                redirect_uri: REDIRECT,
                challenge: Some("challenge-1"),
            },
            Some(redeemed_successor),
            issued_audit(&alice),
        )
        .await
        .expect("redeem")
        .expect("the spoofed-link code redeems");
    assert_eq!(
        stored_refresh(&store, &tenant, "refresh-redeemed")
            .await
            .session_public_id,
        Some(sid),
        "a redemption's successor takes the code's session, not the caller's"
    );

    let mut forged = refresh_token(&tenant, &alice, "refresh-legacy");
    forged.session_public_id = Some(sid);
    store
        .create_refresh_token(forged)
        .await
        .expect("an unlinked refresh stores");
    assert_eq!(
        stored_refresh(&store, &tenant, "refresh-legacy")
            .await
            .session_public_id,
        None,
        "a caller's refresh link on write is ignored"
    );
}

/// The administrator's session is authority only while it is live and belongs to the administrator. A
/// revoked session, an unknown one, and another administrator's are each refused as Forbidden, and a live
/// own session is accepted, under the same checks on both engines.
async fn admin_authority_session_must_be_live_and_its_own(store: DynStore) {
    let (tenant, root, carol) = two_administrators(&store).await;
    store
        .create_session(session_row(&tenant, &root, "cookie-root"))
        .await
        .expect("root session");
    store
        .create_session(session_row(&tenant, &carol, "cookie-carol"))
        .await
        .expect("carol session");
    let root_sid = current_session_of(&store, &tenant, &root, "cookie-root").await;
    let carol_sid = current_session_of(&store, &tenant, &carol, "cookie-carol").await;
    let mut short = session_row(&tenant, &root, "cookie-short");
    short.expires_at = now() + Duration::seconds(3);
    let short_expires = short.expires_at;
    store.create_session(short).await.expect("short session");
    let short_sid = current_session_of(&store, &tenant, &root, "cookie-short").await;
    assert!(
        root_sid != carol_sid && root_sid != short_sid && carol_sid != short_sid,
        "each session has its own public ID"
    );
    tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
    assert!(
        now() >= short_expires,
        "the short session has expired before it is used"
    );
    let mut targets = Vec::new();
    for name in ["erin", "frank", "gwen", "hugo", "ivy"] {
        targets.push(new_user_in(&store, &tenant, name).await.id);
    }
    let authority = |session| AdminAuthority {
        admin: root.clone(),
        access_generation: 0,
        session,
        access: None,
    };

    let live = set_enabled_as(
        store.clone(),
        tenant.clone(),
        targets[0].clone(),
        false,
        authority(Some(root_sid)),
    )
    .await;
    assert!(
        matches!(live, Ok(UserState::Changed(_))),
        "a live session of the administrator authorizes: {live:?}"
    );

    let expired_but_live = set_enabled_as(
        store.clone(),
        tenant.clone(),
        targets[4].clone(),
        false,
        authority(Some(short_sid)),
    )
    .await;
    assert!(
        matches!(expired_but_live, Ok(UserState::Changed(_))),
        "an expired but unrevoked session still authorizes: {expired_but_live:?}"
    );

    store
        .revoke_session_audited(
            &tenant,
            &root,
            root_sid,
            super::SessionActor::Admin(&authority(None)),
            lifecycle_audit(&root, "session.revoke", json!({})),
        )
        .await
        .expect("revoke the administrator's own session");

    for (target, session, label) in [
        (&targets[1], Some(root_sid), "a revoked"),
        (&targets[2], Some(Uuid::new_v4()), "an unknown"),
        (&targets[3], Some(carol_sid), "another administrator's"),
    ] {
        let outcome = set_enabled_as(
            store.clone(),
            tenant.clone(),
            target.clone(),
            false,
            authority(session),
        )
        .await;
        assert_eq!(
            outcome_kind(&outcome),
            "Forbidden",
            "{label} session refuses the authority: {outcome:?}"
        );
        assert!(
            user_is_enabled(&store, &tenant, target).await,
            "{label} session disables nothing"
        );
    }
}

/// PostgreSQL: a lifecycle write queued behind a rival that holds the administrator's user row waits there,
/// then refuses an authority whose session the rival revoked. Nothing is written.
async fn queued_admin_mutation_refuses_a_revoked_session(defaults: &[(&str, &str)]) {
    let app = format!("hatid-actor-row-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&app, defaults).await else {
        return;
    };
    let (tenant, root, _carol) = two_administrators(&store).await;
    let dave = new_user_in(&store, &tenant, "dave").await.id;
    store
        .create_session(session_row(&tenant, &root, "cookie-root"))
        .await
        .expect("root session");
    let root_sid = listed(&store, &tenant, &root, "cookie-root")
        .await
        .remove(0)
        .public_id;
    let authority = AdminAuthority {
        admin: root.clone(),
        access_generation: 0,
        session: Some(root_sid),
        access: None,
    };

    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");
    let mut rival_tx = rival.begin().await.expect("begin rival transaction");
    rival_locks_user(&mut rival_tx, &tenant, &root).await;
    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE tenant_id = $1 AND public_id = $2")
        .bind(tenant.0)
        .bind(root_sid)
        .execute(&mut *rival_tx)
        .await
        .expect("the rival revokes the administrator's session");
    let queued = tokio::spawn(set_enabled_as(
        store.clone(),
        tenant.clone(),
        dave.clone(),
        false,
        authority,
    ));
    wait_for_lock_waiters(&mut observer, &app, 1).await;
    rival_tx
        .commit()
        .await
        .expect("release the administrator's row");

    let outcome = queued.await.expect("join the queued disable");
    assert_eq!(
        outcome_kind(&outcome),
        "Forbidden",
        "the queued write refuses the revoked session: {outcome:?}"
    );
    assert!(
        user_is_enabled(&store, &tenant, &dave).await,
        "dave stays enabled"
    );
}

#[tokio::test]
async fn postgres_queued_admin_mutation_refuses_a_session_revoked_under_its_actor_row() {
    queued_admin_mutation_refuses_a_revoked_session(&[]).await;
}

#[tokio::test]
async fn postgres_repeatable_read_default_queued_admin_mutation_refuses_a_revoked_session() {
    queued_admin_mutation_refuses_a_revoked_session(&[(
        "default_transaction_isolation",
        "repeatable read",
    )])
    .await;
}

/// SQLite: a lifecycle write pinned behind a held write lock refuses an authority whose session a rival
/// revoked under that lock.
#[tokio::test]
async fn sqlite_admin_mutation_pinned_behind_the_write_lock_refuses_a_revoked_session() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("open SQLite store"),
    );
    let (tenant, root, _carol) = {
        let tenant = new_tenant(&store, "default").await.id;
        let root = new_user_in(&store, &tenant, "root").await.id;
        make_enrolled_admin(&store, &tenant, &root, "cred-root").await;
        let carol = new_user_in(&store, &tenant, "carol").await.id;
        make_enrolled_admin(&store, &tenant, &carol, "cred-carol").await;
        (tenant, root, carol)
    };
    let dave = new_user_in(&store, &tenant, "dave").await.id;
    store
        .create_session(session_row(&tenant, &root, "cookie-root"))
        .await
        .expect("root session");
    let root_sid = listed(&store, &tenant, &root, "cookie-root")
        .await
        .remove(0)
        .public_id;
    let authority = AdminAuthority {
        admin: root.clone(),
        access_generation: 0,
        session: Some(root_sid),
        access: None,
    };

    let mut rival = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut rival)
        .await
        .expect("rival takes the write lock");
    sqlx::query("UPDATE sessions SET revoked_at = ?1 WHERE tenant_id = ?2 AND public_id = ?3")
        .bind(
            now()
                .format(&time::format_description::well_known::Rfc3339)
                .expect("format"),
        )
        .bind(tenant.0.to_string())
        .bind(root_sid.to_string())
        .execute(&mut rival)
        .await
        .expect("the rival revokes the administrator's session");
    let mut queued = Box::pin(set_enabled_as(
        store.clone(),
        tenant.clone(),
        dave.clone(),
        false,
        authority,
    ));
    assert!(
        first_poll_is_pending(&mut queued).await,
        "the disable waits behind the rival's write lock"
    );
    sqlx::query("COMMIT")
        .execute(&mut rival)
        .await
        .expect("rival releases the write lock");

    let outcome = queued.await;
    assert_eq!(
        outcome_kind(&outcome),
        "Forbidden",
        "the pinned write refuses the revoked session: {outcome:?}"
    );
    assert!(
        user_is_enabled(&store, &tenant, &dave).await,
        "dave stays enabled"
    );
}

/// A signing key with fixed times and fixture bytes, for the end-time filter.
fn dated_key(
    tenant: &TenantId,
    kid: &str,
    alg: &str,
    created: OffsetDateTime,
    retired: Option<OffsetDateTime>,
) -> SigningKeyRow {
    SigningKeyRow {
        kid: kid.to_owned(),
        tenant_id: tenant.clone(),
        alg: alg.to_owned(),
        sealed_private_key: vec![1, 2, 3],
        public_jwk_json: format!(r#"{{"kid":"{kid}"}}"#),
        created_at: created,
        activate_at: created,
        retired_at: retired,
        sealed_public_jwk: Some(vec![4, 5, 6]),
    }
}

/// `signing_keys` by end time: `None` lists every row, and `Some(t)` keeps rows whose end is absent or after `t`.
/// A row that ended exactly at `t` is gone. An erased row that ended later is kept, with its sealed public copy.
async fn signing_keys_filters_by_end(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let base = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
    let at = |seconds: i64| base + Duration::seconds(seconds);
    store
        .add_signing_key(dated_key(
            &tenant.id,
            "kid-early",
            "RS256",
            at(0),
            Some(at(100)),
        ))
        .await
        .expect("insert the early key");
    store
        .add_signing_key(dated_key(
            &tenant.id,
            "kid-at",
            "ES256",
            at(1),
            Some(at(200)),
        ))
        .await
        .expect("insert the key that ends at the boundary");
    let mut erased = dated_key(&tenant.id, "kid-erased", "ES256", at(2), Some(at(300)));
    erased.sealed_private_key = Vec::new();
    store
        .add_signing_key(erased)
        .await
        .expect("insert the erased key");
    store
        .add_signing_key(dated_key(&tenant.id, "kid-open", "ES256", at(3), None))
        .await
        .expect("insert the open key");

    let kids =
        |rows: &[SigningKeyRow]| -> Vec<String> { rows.iter().map(|r| r.kid.clone()).collect() };
    let every = store
        .signing_keys(&tenant.id, None)
        .await
        .expect("list every key");
    assert_eq!(
        kids(&every),
        ["kid-early", "kid-at", "kid-erased", "kid-open"],
        "None lists every row in creation order"
    );
    let usable = store
        .signing_keys(&tenant.id, Some(at(200)))
        .await
        .expect("list keys usable after the boundary");
    assert_eq!(
        kids(&usable),
        ["kid-erased", "kid-open"],
        "a row that ended at or before the boundary is excluded"
    );
    assert!(
        usable[0].sealed_private_key.is_empty() && usable[0].sealed_public_jwk.is_some(),
        "an erased row that ended later keeps its sealed public copy"
    );
    assert!(
        usable[1].activate_at == usable[1].created_at,
        "a key activates at its creation unless the migration set another time"
    );
}

fn alg_patch(alg: Option<&str>) -> ClientPatch {
    ClientPatch {
        name: None,
        redirect_uris_json: None,
        grant_types_json: None,
        scopes_json: None,
        skip_consent: None,
        post_logout_redirect_uris_json: None,
        id_token_signed_response_alg: alg.map(str::to_owned),
    }
}

fn service_audit(action: &str, client_id: &str) -> AuditEvent {
    AuditEvent {
        actor: None,
        action: action.to_owned(),
        detail: json!({ "client_id": client_id }),
    }
}

/// Whether a create was refused with a conflict. Nothing is stored in that case.
async fn create_is_refused(store: &DynStore, tenant: &TenantId, row: ClientRow) -> bool {
    let id = row.id.clone();
    matches!(
        store
            .create_client_audited(tenant, row, service_audit("client.create", &id))
            .await,
        Err(StoreError::Conflict(_))
    )
}

/// Whether a patch was refused with a conflict. The stored row is left as it was.
async fn update_is_refused(
    store: &DynStore,
    tenant: &TenantId,
    client_id: &str,
    alg: Option<&str>,
) -> bool {
    matches!(
        store
            .update_client_audited(
                tenant,
                client_id,
                alg_patch(alg),
                service_audit("client.update", client_id),
            )
            .await,
        Err(StoreError::Conflict(_))
    )
}

/// Machine callers and resources keep the default ID token algorithm, at create and at update, identical values
/// included. A human relying party may set RS256 and change it back.
async fn machine_and_resource_clients_keep_the_default_id_token_algorithm(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let secret = SecretHash::of("synthetic-resource-secret")
        .as_str()
        .to_owned();
    let target = "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d";
    let caller = "1c9d8e7f-6a5b-4c3d-8e2f-1a0b9c8d7e6f";
    let resource_row = |alg: &str| ClientRow {
        id_token_signed_response_alg: alg.to_owned(),
        target_client_id: None,
        id: target.to_owned(),
        name: "Resource target".to_owned(),
        client_type: "confidential".to_owned(),
        secret_hash: Some(secret.clone()),
        redirect_uris_json: "[]".to_owned(),
        grant_types_json: "[]".to_owned(),
        scopes_json: "[]".to_owned(),
        skip_consent: false,
        post_logout_redirect_uris_json: "[]".to_owned(),
    };
    assert!(
        create_is_refused(&store, &tenant.id, resource_row("RS256")).await,
        "a resource cannot be created with RS256"
    );
    store
        .create_client_audited(
            &tenant.id,
            resource_row("ES256"),
            service_audit("client.create", target),
        )
        .await
        .expect("a resource is created with the default");
    let caller_row = |alg: &str| ClientRow {
        id_token_signed_response_alg: alg.to_owned(),
        target_client_id: Some(target.to_owned()),
        id: caller.to_owned(),
        name: "Service caller".to_owned(),
        client_type: "confidential".to_owned(),
        secret_hash: Some(secret.clone()),
        redirect_uris_json: "[]".to_owned(),
        grant_types_json: json!(["client_credentials"]).to_string(),
        scopes_json: json!(["api:read", "api:write"]).to_string(),
        skip_consent: false,
        post_logout_redirect_uris_json: "[]".to_owned(),
    };
    assert!(
        create_is_refused(&store, &tenant.id, caller_row("RS256")).await,
        "a machine caller cannot be created with RS256"
    );
    store
        .create_client_audited(
            &tenant.id,
            caller_row("ES256"),
            service_audit("client.create", caller),
        )
        .await
        .expect("a machine caller is created with the default");

    assert!(
        update_is_refused(&store, &tenant.id, caller, Some("ES256")).await,
        "an identical algorithm on a machine caller is still refused"
    );
    assert!(
        update_is_refused(&store, &tenant.id, target, Some("RS256")).await,
        "RS256 on a resource is refused"
    );
    assert!(
        update_is_refused(&store, &tenant.id, target, Some("ES256")).await,
        "an identical algorithm on a resource is still refused"
    );
    let stored = store
        .get_client(&tenant.id, target)
        .await
        .expect("read the resource")
        .expect("the resource exists");
    assert_eq!(
        stored.id_token_signed_response_alg, "ES256",
        "the resource keeps ES256"
    );
}

/// A human relying party may set RS256 and change it back. Machine callers and resources are covered above.
async fn human_relying_party_may_change_its_id_token_algorithm(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let human = ClientRow {
        id_token_signed_response_alg: "RS256".to_owned(),
        target_client_id: None,
        id: "human-rp".to_owned(),
        name: "Human relying party".to_owned(),
        client_type: "public".to_owned(),
        secret_hash: None,
        redirect_uris_json: json!(["https://app.example.test/cb"]).to_string(),
        grant_types_json: json!(["authorization_code"]).to_string(),
        scopes_json: json!(["openid"]).to_string(),
        skip_consent: false,
        post_logout_redirect_uris_json: "[]".to_owned(),
    };
    store
        .create_client_audited(
            &tenant.id,
            human,
            service_audit("client.create", "human-rp"),
        )
        .await
        .expect("a human relying party may name RS256");
    store
        .update_client_audited(
            &tenant.id,
            "human-rp",
            alg_patch(Some("ES256")),
            service_audit("client.update", "human-rp"),
        )
        .await
        .expect("a human relying party may change back to ES256");
    let back = store
        .get_client(&tenant.id, "human-rp")
        .await
        .expect("read the human relying party")
        .expect("the relying party exists");
    assert_eq!(
        back.id_token_signed_response_alg, "ES256",
        "the change is stored"
    );
}
