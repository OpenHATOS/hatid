//! Behavior every backend must share. Each case is written once and run against SQLite and,
//! when `HATID_TEST_POSTGRES_URL` is set, against PostgreSQL in a fresh schema.

use std::str::FromStr;
use std::sync::Arc;

use hatid::{TenantId, UserId};
use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::{
    AuthCodeRow, CeremonyRow, DynStore, NewUser, PasskeyRow, RefreshTokenRow, SessionRow,
    StoreError, TenantRow, UserRow, hash_secret, now,
};

fn past() -> OffsetDateTime {
    now() - Duration::hours(1)
}

fn future() -> OffsetDateTime {
    now() + Duration::hours(1)
}

async fn new_tenant(store: &DynStore, slug: &str) -> TenantRow {
    store
        .create_tenant(slug, "https://issuer.example")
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

async fn new_user_in(store: &DynStore, tenant: &TenantId, username: &str) -> UserRow {
    store
        .create_user(tenant, new_user(username))
        .await
        .expect("create user")
}

fn auth_code(
    tenant: &TenantId,
    user: &UserId,
    code: &str,
    expires_at: OffsetDateTime,
) -> AuthCodeRow {
    AuthCodeRow {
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

async fn auth_code_single_use(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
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
        .create_setup_token(&tenant.id, &hash, future())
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
        .create_setup_token(&tenant.id, &hash, past())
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
        .take_ceremony(&tenant.id, id)
        .await
        .expect("first take")
        .expect("first take returns the ceremony");
    assert_eq!(first.id, id);
    assert!(
        store
            .take_ceremony(&tenant.id, id)
            .await
            .expect("second take")
            .is_none(),
        "a taken ceremony must be gone"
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

async fn refresh_token_rotates(store: DynStore) {
    let tenant = new_tenant(&store, "default").await;
    let user = new_user_in(&store, &tenant.id, "alice").await;
    let hash = hash_secret("refresh-1");
    store
        .create_refresh_token(RefreshTokenRow {
            token_hash: hash.clone(),
            tenant_id: tenant.id.clone(),
            client_id: "hatid-cli".to_owned(),
            user_id: user.id.clone(),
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
async fn sqlite_store() -> Option<DynStore> {
    let store = super::sqlite::SqliteStore::in_memory()
        .await
        .expect("open in-memory SQLite");
    Some(Arc::new(store))
}

/// A fresh PostgreSQL schema for one test, or `None` when no test server is configured.
async fn postgres_store() -> Option<DynStore> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL contract tests: HATID_TEST_POSTGRES_URL is not set");
        return None;
    };
    let schema = format!("t_{}", Uuid::new_v4().simple());
    let mut admin = PgConnection::connect(&url)
        .await
        .expect("connect to test PostgreSQL");
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&mut admin)
        .await
        .expect("create test schema");

    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let store = super::postgres::PgStore::connect_with(options)
        .await
        .expect("open PostgreSQL store");
    Some(Arc::new(store))
}

/// Instantiates every contract case for one backend. A case is skipped (passes with a notice)
/// when its `fresh` constructor returns `None`.
macro_rules! contract_suite {
    ($suite:ident, $fresh:ident, [$($case:ident),+ $(,)?]) => {
        mod $suite {
            use super::*;

            $(
                #[tokio::test]
                async fn $case() {
                    let Some(store) = $fresh().await else { return };
                    super::$case(store).await;
                }
            )+
        }
    };
}

contract_suite!(
    sqlite,
    sqlite_store,
    [
        users_are_tenant_scoped,
        duplicate_username_is_conflict,
        auth_code_single_use,
        auth_code_expired_is_none,
        setup_token_single_use,
        setup_token_expired,
        session_expired_is_none,
        ceremony_take_removes_it,
        membership_roundtrip,
        passkey_update_sets_last_used,
        refresh_token_rotates,
    ]
);

contract_suite!(
    postgres,
    postgres_store,
    [
        users_are_tenant_scoped,
        duplicate_username_is_conflict,
        auth_code_single_use,
        auth_code_expired_is_none,
        setup_token_single_use,
        setup_token_expired,
        session_expired_is_none,
        ceremony_take_removes_it,
        membership_roundtrip,
        passkey_update_sets_last_used,
        refresh_token_rotates,
    ]
);
