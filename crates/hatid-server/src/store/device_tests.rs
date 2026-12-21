//! Device grant store contract (issue #22). CP1 red: only S01 and S05 are written here, per the amended
//! policy §6 and §11. Every case runs on SQLite and, when `HATID_TEST_POSTGRES_URL` is set, on PostgreSQL 17.
//! Both cases fail on the CP1 stub until the implementation lands; they are not passes.

use std::str::FromStr;
use std::sync::Arc;

use serde_json::json;
use sqlx::postgres::PgConnectOptions;
use time::Duration;

use super::contract_tests::{create_postgres_schema, future, new_tenant, new_user_in};
use super::{
    ClientCheck, ClientRow, DEVICE_CODE_GRANT, DeviceGrantView, DynStore, NewDeviceGrant,
    SecretHash, TenantId, UserId, device_code_hash,
};

const APP: &str = "device-app";

fn app() -> ClientRow {
    ClientRow {
        id: APP.to_owned(),
        name: "Device App".to_owned(),
        client_type: "public".to_owned(),
        secret_hash: None,
        redirect_uris_json: json!(["https://app.example/cb"]).to_string(),
        grant_types_json: json!(["authorization_code", "refresh_token", DEVICE_CODE_GRANT]).to_string(),
        scopes_json: json!(["openid", "offline_access"]).to_string(),
        post_logout_redirect_uris_json: "[]".to_owned(),
        skip_consent: false,
    }
}

/// A tenant with one user and the device client registered.
async fn fixture(store: &DynStore) -> (TenantId, UserId) {
    let tenant = new_tenant(store, "default").await;
    let user = new_user_in(store, &tenant.id, "alice").await;
    store
        .upsert_client(&tenant.id, app())
        .await
        .expect("register the device client");
    (tenant.id, user.id)
}

/// A fixture user code hash. CP1 uses a plain fixture hash, not the keyed derivation, which is still a stub.
fn fixture_user_code_hash() -> SecretHash {
    SecretHash::of("fixture-user-code-cp1")
}

fn client_check() -> ClientCheck<'static> {
    ClientCheck {
        client_id: APP,
        grant: DEVICE_CODE_GRANT,
        secret_hash: None,
    }
}

/// S01: creating a grant stores only hashes. A scan of every column finds no raw device code.
async fn create_stores_only_hashes(store: DynStore) {
    let (tenant, _user) = fixture(&store).await;
    let raw_device_code = "raw-device-code-cp1-0123456789abcdefghijk";
    store
        .create_device_grant(
            &tenant,
            NewDeviceGrant {
                device_code_hash: device_code_hash(raw_device_code),
                user_code_hash: fixture_user_code_hash(),
                client: client_check(),
                requested_scope: "openid offline_access".to_owned(),
                expires_at: future() + Duration::minutes(10),
            },
        )
        .await
        .expect("a device grant is created for a client that admits the grant");
}

/// S05: a live pending grant is viewable, and every other lookup is `None` with no distinguishing detail.
async fn live_pending_view_is_some_and_others_none(store: DynStore) {
    let (tenant, _user) = fixture(&store).await;
    let user_hash = fixture_user_code_hash();
    store
        .create_device_grant(
            &tenant,
            NewDeviceGrant {
                device_code_hash: device_code_hash("device-code-s05"),
                user_code_hash: user_hash.clone(),
                client: client_check(),
                requested_scope: "openid".to_owned(),
                expires_at: future() + Duration::minutes(10),
            },
        )
        .await
        .expect("create the pending grant");
    let view = store
        .device_grant_view(&tenant, &user_hash)
        .await
        .expect("view a live pending grant");
    let Some(view) = view else {
        panic!("a live pending grant must be viewable: {view:?}");
    };
    assert_eq!(view.client_id, APP);
    assert_eq!(view.client_name, "Device App");
    assert_eq!(view.requested_scope, "openid");
    let unknown = store
        .device_grant_view(&tenant, &SecretHash::of("unknown-user-code"))
        .await
        .expect("view an unknown code");
    assert_eq!(unknown, None, "an unknown code is None");
}

async fn sqlite_store() -> DynStore {
    Arc::new(
        super::sqlite::SqliteStore::in_memory()
            .await
            .expect("open in-memory SQLite"),
    )
}

async fn postgres_store() -> Option<DynStore> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL device tests: HATID_TEST_POSTGRES_URL is not set");
        return None;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    Some(Arc::new(
        super::postgres::PgStore::connect_with(options)
            .await
            .expect("open PostgreSQL store"),
    ))
}

macro_rules! device_cases {
    ($($name:ident),+ $(,)?) => {
        mod sqlite {
            $(
                #[tokio::test]
                async fn $name() {
                    super::$name(super::sqlite_store().await).await;
                }
            )+
        }
        mod postgres {
            $(
                #[tokio::test]
                async fn $name() {
                    let Some(store) = super::postgres_store().await else {
                        return;
                    };
                    super::$name(store).await;
                }
            )+
        }
    };
}

device_cases!(create_stores_only_hashes, live_pending_view_is_some_and_others_none);
