//! Device grant store contract (issue #22). This checkpoint covers create, view and the pure code functions:
//! S01 (hash-only storage, file-backed), S02 (refused client), S03 (user-code collision), S04 (simultaneous
//! creates), S05 (view), S06 (normalisation), S29 (domain separation). Decide, poll, purge and the rest of the
//! matrix are deferred (see the checkpoint report). Backend cases run on SQLite and, when
//! `HATID_TEST_POSTGRES_URL` is set, on PostgreSQL 17; PostgreSQL is still stubbed, so those cases stay red.

use std::str::FromStr;
use std::sync::Arc;

use serde_json::json;
use sqlx::Row;
use sqlx::postgres::PgConnectOptions;

use super::contract_tests::{
    create_postgres_schema, new_tenant, new_user_in, sqlite_table_snapshot,
};
use super::{
    CLIENT_CHANGED, ClientCheck, ClientRow, DEVICE_CODE_GRANT, DynStore, NewDeviceGrant,
    SecretHash, StoreError, TenantId, USER_CODE_COLLISION, UserId, device_code_hash,
    normalise_user_code, user_code_hash,
};

const APP: &str = "device-app";
const OTHER: &str = "other-app";
/// A test subkey. Production derives the subkey from the master key in the HTTP layer (policy A1).
const TEST_KEY: &[u8] = b"issue-22-test-subkey-not-a-secret";

fn app_row(id: &str, name: &str, grants: &serde_json::Value) -> ClientRow {
    ClientRow {
        id: id.to_owned(),
        name: name.to_owned(),
        client_type: "public".to_owned(),
        secret_hash: None,
        redirect_uris_json: json!(["https://app.example/cb"]).to_string(),
        grant_types_json: grants.to_string(),
        scopes_json: json!(["openid", "offline_access"]).to_string(),
        post_logout_redirect_uris_json: "[]".to_owned(),
        skip_consent: false,
    }
}

/// A tenant with one user and two public clients that admit the device grant.
async fn fixture(store: &DynStore) -> (TenantId, UserId) {
    let tenant = new_tenant(store, "default").await;
    let user = new_user_in(store, &tenant.id, "alice").await;
    let grants = json!(["authorization_code", "refresh_token", DEVICE_CODE_GRANT]);
    store
        .upsert_client(&tenant.id, app_row(APP, "Device App", &grants))
        .await
        .expect("register the device client");
    store
        .upsert_client(&tenant.id, app_row(OTHER, "Other App", &grants))
        .await
        .expect("register the other client");
    (tenant.id, user.id)
}

/// The keyed hash of a canonical test user code.
fn user_hash(canonical: &str) -> SecretHash {
    user_code_hash(TEST_KEY, canonical).expect("a canonical test user code")
}

fn client_check(client_id: &'static str) -> ClientCheck<'static> {
    ClientCheck {
        client_id,
        grant: DEVICE_CODE_GRANT,
        secret_hash: None,
    }
}

fn grant<'a>(device: &str, user: SecretHash, client: ClientCheck<'a>) -> NewDeviceGrant<'a> {
    NewDeviceGrant {
        device_code_hash: device_code_hash(device),
        user_code_hash: user,
        client,
        requested_scope: "openid offline_access".to_owned(),
    }
}

fn assert_conflict(err: &StoreError, expected: &str) {
    match err {
        StoreError::Conflict(text) => assert_eq!(text, expected, "the named conflict"),
        other => panic!("expected Conflict({expected:?}), got {other:?}"),
    }
}

/// S02: a client that lost the grant, a stale secret, or an unknown client creates nothing.
async fn refused_client_creates_no_row(store: DynStore) {
    let (tenant, _user) = fixture(&store).await;
    let stale_secret = ClientCheck {
        client_id: APP,
        grant: DEVICE_CODE_GRANT,
        secret_hash: Some("0000000000000000000000000000000000000000000000000000000000000000"),
    };
    let err = store
        .create_device_grant(
            &tenant,
            grant("s02-stale", user_hash("ABCD2345"), stale_secret),
        )
        .await
        .expect_err("a public client presenting a secret is refused");
    assert_conflict(&err, CLIENT_CHANGED);
    let unknown = store
        .create_device_grant(
            &tenant,
            grant(
                "s02-unknown",
                user_hash("ABCD2346"),
                client_check("no-such-client"),
            ),
        )
        .await
        .expect_err("an unknown client is refused");
    assert_conflict(&unknown, CLIENT_CHANGED);
    // Registration loses the device grant: the client is refused, and nothing is stored under its code.
    store
        .upsert_client(
            &tenant,
            app_row(
                APP,
                "Device App",
                &json!(["authorization_code", "refresh_token"]),
            ),
        )
        .await
        .expect("drop the device grant");
    let err = store
        .create_device_grant(
            &tenant,
            grant("s02-grant", user_hash("ABCD2347"), client_check(APP)),
        )
        .await
        .expect_err("a client without the device grant is refused");
    assert_conflict(&err, CLIENT_CHANGED);
    assert!(
        store
            .device_grant_view(&tenant, &user_hash("ABCD2345"))
            .await
            .expect("view")
            .is_none(),
        "no refused create stored a row"
    );
}

/// S03: a second grant with a taken user code is refused; the first row is unchanged.
async fn user_code_collision_keeps_first_row(store: DynStore) {
    let (tenant, _user) = fixture(&store).await;
    store
        .create_device_grant(
            &tenant,
            grant("s03-first", user_hash("ABCD2345"), client_check(APP)),
        )
        .await
        .expect("the first grant is created");
    let err = store
        .create_device_grant(
            &tenant,
            grant("s03-second", user_hash("ABCD2345"), client_check(OTHER)),
        )
        .await
        .expect_err("a taken user code is refused");
    assert_conflict(&err, USER_CODE_COLLISION);
    let view = store
        .device_grant_view(&tenant, &user_hash("ABCD2345"))
        .await
        .expect("view")
        .expect("the first grant is still live");
    assert_eq!(view.client_id, APP, "the first row is unchanged");
}

/// S04: two simultaneous creates with one user code yield exactly one row.
async fn simultaneous_creates_yield_one_row(store: DynStore) {
    let (tenant, _user) = fixture(&store).await;
    let (first, second) = tokio::join!(
        store.create_device_grant(
            &tenant,
            grant("s04-a", user_hash("ABCD2345"), client_check(APP))
        ),
        store.create_device_grant(
            &tenant,
            grant("s04-b", user_hash("ABCD2345"), client_check(OTHER))
        ),
    );
    let results = [first, second];
    let won = results.iter().filter(|result| result.is_ok()).count();
    assert_eq!(won, 1, "exactly one create wins");
    for result in &results {
        if let Err(err) = result {
            assert_conflict(err, USER_CODE_COLLISION);
        }
    }
}

/// S05: a live pending grant is viewable, and every other lookup is `None` with no distinguishing detail.
async fn live_pending_view_is_some_and_others_none(store: DynStore) {
    let (tenant, _user) = fixture(&store).await;
    store
        .create_device_grant(
            &tenant,
            grant("device-code-s05", user_hash("ABCD2345"), client_check(APP)),
        )
        .await
        .expect("create the pending grant");
    let view = store
        .device_grant_view(&tenant, &user_hash("ABCD2345"))
        .await
        .expect("view a live pending grant");
    let Some(view) = view else {
        panic!("a live pending grant must be viewable");
    };
    assert_eq!(view.client_id, APP);
    assert_eq!(view.client_name, "Device App");
    assert_eq!(view.requested_scope, "openid offline_access");
    let unknown = store
        .device_grant_view(&tenant, &user_hash("ZZZZ2345"))
        .await
        .expect("view an unknown code");
    assert_eq!(unknown, None, "an unknown code is None");
    let other_tenant = new_tenant(&store, "elsewhere").await;
    let foreign = store
        .device_grant_view(&other_tenant.id, &user_hash("ABCD2345"))
        .await
        .expect("view in another tenant");
    assert_eq!(foreign, None, "another tenant's code is None");
}

/// S01 on SQLite, against a file database so every stored column can be read back. No cell holds the raw
/// device code, and the stored user-code hash is the keyed value, not the code.
#[tokio::test]
async fn sqlite_create_stores_only_hashes() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("open the file store"),
    );
    let (tenant, _user) = fixture(&store).await;
    let raw_device_code = "raw-device-code-s01-0123456789abcdefghijk";
    store
        .create_device_grant(
            &tenant,
            grant(raw_device_code, user_hash("ABCD2345"), client_check(APP)),
        )
        .await
        .expect("a device grant is created for a client that admits the grant");
    let mut inspect = <sqlx::SqliteConnection as sqlx::Connection>::connect(&url)
        .await
        .expect("inspection connection");
    let tables = sqlite_table_snapshot(&mut inspect).await;
    let rows = &tables["device_grants"];
    assert_eq!(rows.len(), 1, "one grant row");
    for cell_row in rows {
        assert!(
            !cell_row.contains(raw_device_code),
            "no column holds the raw device code"
        );
        assert!(
            !cell_row.contains("ABCD2345"),
            "no column holds the raw user code"
        );
    }
    let stored: String = sqlx::query("SELECT user_code_hash FROM device_grants")
        .fetch_one(&mut inspect)
        .await
        .expect("read the user-code hash")
        .try_get("user_code_hash")
        .expect("the column");
    assert_eq!(
        stored,
        user_hash("ABCD2345").as_str(),
        "the keyed hash is stored"
    );

    // The stored state comes from the store's own clock: pending, a 10 s first poll gap, a 600 s lifetime.
    // `created_at` falls inside this test's window, read from the test process clock.
    let before = time::OffsetDateTime::now_utc().unix_timestamp();
    let row = sqlx::query(
        "SELECT state, interval_secs, \
         CAST(strftime('%s', created_at) AS INTEGER) AS created_s, \
         CAST(ROUND((julianday(next_poll_at) - julianday(created_at)) * 86400) AS INTEGER) AS first_gap, \
         CAST(ROUND((julianday(expires_at) - julianday(created_at)) * 86400) AS INTEGER) AS lifetime, \
         (approved_user_id IS NULL AND granted_scope IS NULL AND decided_at IS NULL \
          AND consumed_at IS NULL AND approved_session_public_id IS NULL) AS undecided \
         FROM device_grants",
    )
    .fetch_one(&mut inspect)
    .await
    .expect("read the stored state");
    assert_eq!(row.try_get::<String, _>("state").expect("state"), "pending");
    assert_eq!(
        row.try_get::<i64, _>("interval_secs").expect("interval"),
        10
    );
    assert_eq!(row.try_get::<i64, _>("first_gap").expect("gap"), 10);
    assert_eq!(row.try_get::<i64, _>("lifetime").expect("lifetime"), 600);
    assert!(row.try_get::<bool, _>("undecided").expect("undecided"));
    let created: i64 = row.try_get("created_s").expect("created");
    let after = time::OffsetDateTime::now_utc().unix_timestamp();
    assert!(
        before <= created && created <= after,
        "created_at comes from the store clock inside this test"
    );
}

/// S06: normalisation maps every typed form of a canonical code to that code; anything else is refused, and
/// only a canonical code is hashed.
#[test]
fn normalisation_maps_typed_forms_and_refuses_the_rest() {
    for typed in ["abcd-2345", "ABCD 2345", "a b c d 2 3 4 5", "ABCD2345"] {
        assert_eq!(
            normalise_user_code(typed).as_deref(),
            Some("ABCD2345"),
            "{typed:?} is the canonical code"
        );
    }
    // I and L read as 1, O as 0.
    assert_eq!(
        normalise_user_code("I1L0-O1IO").as_deref(),
        Some("11100110")
    );
    for refused in ["ABCD234U", "ABCD*234", "ABCD234", "ABCD23456", ""] {
        assert_eq!(normalise_user_code(refused), None, "{refused:?} is refused");
    }
    assert!(
        user_code_hash(TEST_KEY, "abcd2345").is_none(),
        "a code that is not canonical is not hashed"
    );
    let hash = user_hash("ABCD2345");
    assert_eq!(hash.as_str().len(), 64, "the hash is 64 hex characters");
    let other_key = user_code_hash(b"a different subkey", "ABCD2345").expect("canonical");
    assert_ne!(hash, other_key, "the keyed hash depends on the key");
}

/// S29: the device-code hash and the user-code hash of one string are different values.
#[test]
fn device_and_user_hashes_are_domain_separated() {
    let device = device_code_hash("ABCD2345");
    let user = user_hash("ABCD2345");
    assert_eq!(device.as_str().len(), 64);
    assert_eq!(user.as_str().len(), 64);
    assert_ne!(device, user, "the two hashes never coincide for one string");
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

device_cases!(
    refused_client_creates_no_row,
    user_code_collision_keeps_first_row,
    simultaneous_creates_yield_one_row,
    live_pending_view_is_some_and_others_none,
);
