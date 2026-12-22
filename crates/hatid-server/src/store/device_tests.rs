//! Device grant store contract (issue #22). Covers create and view, approval and denial, purge, peek, the proof-gated
//! poll (`slow_down`, pending, denied, one issue with its successor and audit, replay, concurrent polls), and the
//! lifecycle refusals at poll time (revocation, expiry, disabled users, rotated secrets, client deletion, cross-tenant
//! polls, admin membership loss). SQLite cases are named `sqlite_*`. PostgreSQL 17 cases are in the `postgres` and
//! `postgres_state` modules (`pg_*`) and in `postgres_held_lock`, which queues real store calls behind held locks and
//! observes the wait in `pg_stat_activity`. Those PostgreSQL cases run only when `HATID_TEST_POSTGRES_URL` is set;
//! without it they return early and print a skip line, so the PostgreSQL gate must be run with the URL. Migration
//! cases are in `device_migration_tests.rs`.

use std::str::FromStr;
use std::sync::Arc;

use serde_json::json;
use sqlx::Row;
use sqlx::postgres::PgConnectOptions;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::sqlite::encode_ts;
use super::{
    DEVICE_INTERVAL_SECS, DEVICE_INTERVAL_STEP_SECS, DEVICE_MAX_INTERVAL_SECS,
    DEVICE_PROOF_MISMATCH, DEVICE_SUCCESSOR_MISMATCH, DeviceDecision, DeviceDecisionOutcome,
    DeviceIssue, DevicePoll, SessionRow, now,
};

use super::contract_tests::{
    create_postgres_schema, new_tenant, new_user_in, sqlite_table_snapshot,
};
use super::{
    AdminAuthority, AuditEvent, CLIENT_CHANGED, ClientCheck, ClientRow, DEVICE_CODE_GRANT,
    DynStore, NewDeviceGrant, RefreshTokenRow, SecretHash, SessionActor, StoreError, TenantId,
    USER_CODE_COLLISION, UserId, device_code_hash, normalise_user_code, pin_device_judgment,
    user_code_hash,
};

const APP: &str = "device-app";
const OTHER: &str = "other-app";
/// A test subkey. Production derives the subkey from the master key in the HTTP layer (policy A1).
const TEST_KEY: &[u8] = b"issue-22-test-subkey-not-a-secret";

fn app_row(id: &str, name: &str, grants: &serde_json::Value) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: None,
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
    let ordinary = ClientCheck {
        client_id: OTHER,
        grant: "authorization_code",
        secret_hash: None,
    };
    store
        .create_device_grant(
            &tenant,
            grant("s02-valid-ordinary", user_hash("ABCD2350"), ordinary),
        )
        .await
        .expect("device client is admitted regardless of caller grant");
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
    let ordinary = ClientCheck {
        client_id: APP,
        grant: "authorization_code",
        secret_hash: None,
    };
    let err = store
        .create_device_grant(
            &tenant,
            grant("s02-ordinary", user_hash("ABCD2351"), ordinary),
        )
        .await
        .expect_err("ordinary grant must not authorize a device grant");
    assert_conflict(&err, CLIENT_CHANGED);
    assert!(
        store
            .device_grant_view(&tenant, &user_hash("ABCD2351"))
            .await
            .expect("view")
            .is_none()
    );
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

/// S05b: the post-await expiry judgment is a fresh reading with a strict boundary. The judgment instant is pinned
/// on the calling thread, so the exact boundary is tested with no wait on the wall clock: one microsecond before
/// the boundary the grant is still live, at the boundary it is gone, and after the pin is cleared the judgment
/// samples the real clock again. The query's own bound is never pinned, so the pinned cases exercise exactly the
/// re-check that follows every awaited read, on both backends.
async fn view_judges_expiry_fresh_at_the_exact_boundary(store: DynStore) {
    let (tenant, _user) = fixture(&store).await;
    store
        .create_device_grant(
            &tenant,
            grant("s06-fresh", user_hash("ABCD2360"), client_check(APP)),
        )
        .await
        .expect("create the pending grant");
    let expires_at = store
        .device_grant_view(&tenant, &user_hash("ABCD2360"))
        .await
        .expect("view the live grant")
        .expect("the live grant is viewable")
        .expires_at;
    for (at, live) in [
        (expires_at - Duration::microseconds(1), true),
        (expires_at, false),
        (expires_at + Duration::microseconds(1), false),
    ] {
        pin_device_judgment(Some(at));
        let judged = store
            .device_grant_view(&tenant, &user_hash("ABCD2360"))
            .await
            .expect("view at the pinned judgment");
        assert_eq!(
            judged.is_some(),
            live,
            "the fresh judgment at the pinned boundary"
        );
    }
    pin_device_judgment(None);
    let real = store
        .device_grant_view(&tenant, &user_hash("ABCD2360"))
        .await
        .expect("view with the real clock");
    assert!(
        real.is_some(),
        "an unpinned judgment samples the real clock again"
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
    // The window opens before the create and closes after it, so a second boundary inside the create cannot
    // put the store's `created_at` outside it.
    let before = time::OffsetDateTime::now_utc().unix_timestamp();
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
        assert!(
            normalise_user_code(typed).as_deref() == Some("ABCD2345"),
            "a typed form normalises to the canonical code"
        );
    }
    // I and L read as 1, O as 0.
    assert!(
        normalise_user_code("I1L0-O1IO").as_deref() == Some("11100110"),
        "I and L read as 1, O as 0"
    );
    for refused in ["ABCD234U", "ABCD*234", "ABCD234", "ABCD23456", ""] {
        assert!(
            normalise_user_code(refused).is_none(),
            "a malformed user code is refused"
        );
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

// ---- Decide (S07–S10 and the S08 refusals). SQLite only. Each case runs on a file database: fixtures are raw
// rows, and the whole database is read back as a snapshot, so a refusal is checked against every table. No
// sleeps: expiry is a raw fixture that the store judges against its own clock.

const REQUESTED: &str = "openid offline_access";
const ADMIN: &str = "hatid:admin";

fn full_grants() -> serde_json::Value {
    json!(["authorization_code", "refresh_token", DEVICE_CODE_GRANT])
}

async fn file_store() -> (DynStore, String, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("open the file store"),
    );
    (store, url, dir)
}

async fn inspect(url: &str) -> sqlx::SqliteConnection {
    <sqlx::SqliteConnection as sqlx::Connection>::connect(url)
        .await
        .expect("inspection connection")
}

/// One fixture statement. The SQL is a literal and every value is bound, so no statement is built from text.
async fn raw(url: &str, sql: &'static str, values: Vec<String>) {
    let mut conn = inspect(url).await;
    let mut query = sqlx::query(sql);
    for value in values {
        query = query.bind(value);
    }
    query.execute(&mut conn).await.expect("raw fixture");
}

async fn whole_database(url: &str) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut conn = inspect(url).await;
    sqlite_table_snapshot(&mut conn).await
}

async fn grants_table(url: &str) -> Vec<String> {
    whole_database(url).await["device_grants"].clone()
}

async fn state_of(url: &str, code: &str) -> String {
    let mut conn = inspect(url).await;
    let hash = user_hash(code);
    sqlx::query_scalar("SELECT state FROM device_grants WHERE user_code_hash = ?1")
        .bind(hash.as_str())
        .fetch_one(&mut conn)
        .await
        .expect("the grant row")
}

async fn generation_of(url: &str, user: &UserId) -> i64 {
    let mut conn = inspect(url).await;
    sqlx::query_scalar("SELECT access_generation FROM users WHERE id = ?1")
        .bind(user.0.to_string())
        .fetch_one(&mut conn)
        .await
        .expect("the user's generation")
}

/// A live session for `user`, identified by a label. Only its hash is passed to the store.
async fn live_session(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    label: &str,
) -> SecretHash {
    let hash = SecretHash::of(&format!("hatid:test-session:{label}"));
    store
        .create_session(SessionRow {
            id_hash: hash.clone(),
            tenant_id: tenant.clone(),
            user_id: user.clone(),
            created_at: now(),
            expires_at: now() + Duration::hours(1),
        })
        .await
        .expect("create the session");
    hash
}

/// Re-registers the device client with the given grants and scopes, as an operator edit would.
async fn rescope(
    store: &DynStore,
    tenant: &TenantId,
    grants: &serde_json::Value,
    scopes: &serde_json::Value,
) {
    let mut row = app_row(APP, "Device App", grants);
    row.scopes_json = scopes.to_string();
    store
        .upsert_client(tenant, row)
        .await
        .expect("re-register the device client");
}

async fn pending(store: &DynStore, tenant: &TenantId, code: &str, requested: &str) {
    store
        .create_device_grant(
            tenant,
            NewDeviceGrant {
                device_code_hash: device_code_hash(&format!("device-{code}")),
                user_code_hash: user_hash(code),
                client: client_check(APP),
                requested_scope: requested.to_owned(),
            },
        )
        .await
        .expect("create the pending grant");
}

/// One decision. The generation is read now, as the confirmation page would have read it.
async fn decide(
    store: &DynStore,
    url: &str,
    tenant: &TenantId,
    user: &UserId,
    code: &str,
    session: &SecretHash,
    decision: DeviceDecision,
) -> DeviceDecisionOutcome {
    let generation = generation_of(url, user).await;
    store
        .decide_device_grant(tenant, &user_hash(code), session, generation, decision)
        .await
        .expect("a decision is an outcome, not an error")
}

/// S07: approval stores the snapshot once. Every later decision on the row is `NotPending` and changes nothing.
#[tokio::test]
async fn sqlite_approve_stores_the_snapshot_once() {
    let (store, url, _dir) = file_store().await;
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "live").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    let generation = generation_of(&url, &user).await;
    let outcome = store
        .decide_device_grant(
            &tenant,
            &user_hash("ABCD2345"),
            &session,
            generation,
            DeviceDecision::Approve,
        )
        .await
        .expect("approve a live pending grant");
    assert_eq!(
        outcome,
        DeviceDecisionOutcome::Approved {
            granted_scope: REQUESTED.to_owned()
        }
    );
    assert_eq!(state_of(&url, "ABCD2345").await, "approved");
    let mut conn = inspect(&url).await;
    let row = sqlx::query(
        "SELECT g.approved_user_id = ?1 AS by_user, g.approved_generation = ?2 AS at_generation, \
         g.approved_session_public_id = s.public_id AS by_session, g.granted_scope = ?3 AS scope \
         FROM device_grants g JOIN sessions s ON s.id_hash = ?4 WHERE g.user_code_hash = ?5",
    )
    .bind(user.0.to_string())
    .bind(generation)
    .bind(REQUESTED)
    .bind(session.as_str())
    .bind(user_hash("ABCD2345").as_str())
    .fetch_one(&mut conn)
    .await
    .expect("the approved row and its session");
    for column in ["by_user", "at_generation", "by_session", "scope"] {
        assert!(
            row.try_get::<bool, _>(column).expect(column),
            "{column}: the row holds the approving snapshot"
        );
    }
    let approved = whole_database(&url).await;
    for again in [DeviceDecision::Approve, DeviceDecision::Deny] {
        let outcome = decide(&store, &url, &tenant, &user, "ABCD2345", &session, again).await;
        assert_eq!(
            outcome,
            DeviceDecisionOutcome::NotPending,
            "a decided grant is not decided again"
        );
    }
    assert!(
        whole_database(&url).await == approved,
        "the repeat decisions change no table"
    );
}

/// S09: a deny needs no client grant and records no approver. It is terminal and issues nothing.
#[tokio::test]
async fn sqlite_deny_survives_a_client_change_and_is_terminal() {
    let (store, url, _dir) = file_store().await;
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "live").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    // The client loses the device grant after the code was displayed. A deny still works.
    rescope(
        &store,
        &tenant,
        &json!(["authorization_code", "refresh_token"]),
        &json!(["openid", "offline_access"]),
    )
    .await;
    let outcome = decide(
        &store,
        &url,
        &tenant,
        &user,
        "ABCD2345",
        &session,
        DeviceDecision::Deny,
    )
    .await;
    assert_eq!(outcome, DeviceDecisionOutcome::Denied);
    assert_eq!(state_of(&url, "ABCD2345").await, "denied");
    let denied = whole_database(&url).await;
    let mut conn = inspect(&url).await;
    let no_approver: bool = sqlx::query_scalar(
        "SELECT approved_user_id IS NULL AND granted_scope IS NULL FROM device_grants",
    )
    .fetch_one(&mut conn)
    .await
    .expect("the denied row");
    assert!(
        no_approver,
        "a denial records no approver and grants nothing"
    );
    for again in [DeviceDecision::Approve, DeviceDecision::Deny] {
        let outcome = decide(&store, &url, &tenant, &user, "ABCD2345", &session, again).await;
        assert_eq!(outcome, DeviceDecisionOutcome::NotPending);
    }
    assert!(
        whole_database(&url).await == denied,
        "a denied grant stays denied"
    );
}

/// S10: a decision after expiry is `Expired` and changes nothing. The expiry is a raw fixture, not a wait.
#[tokio::test]
async fn sqlite_decisions_after_expiry_change_nothing() {
    let (store, url, _dir) = file_store().await;
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "live").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    raw(
        &url,
        "UPDATE device_grants SET expires_at = ?1",
        vec![encode_ts(now() - Duration::seconds(1))],
    )
    .await;
    let before = whole_database(&url).await;
    for decision in [DeviceDecision::Approve, DeviceDecision::Deny] {
        let outcome = decide(&store, &url, &tenant, &user, "ABCD2345", &session, decision).await;
        assert_eq!(
            outcome,
            DeviceDecisionOutcome::Expired,
            "{decision:?} after expiry"
        );
    }
    assert!(whole_database(&url).await == before, "no table changed");
}

/// Unknown codes, and another tenant's code, are `Unknown` and change nothing.
#[tokio::test]
async fn sqlite_unknown_and_foreign_codes_change_nothing() {
    let (store, url, _dir) = file_store().await;
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "live").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    let elsewhere = new_tenant(&store, "elsewhere").await;
    let before = whole_database(&url).await;
    for decision in [DeviceDecision::Approve, DeviceDecision::Deny] {
        let unknown = decide(&store, &url, &tenant, &user, "ZZZZ2345", &session, decision).await;
        assert_eq!(unknown, DeviceDecisionOutcome::Unknown, "an unknown code");
        let foreign = store
            .decide_device_grant(
                &elsewhere.id,
                &user_hash("ABCD2345"),
                &session,
                generation_of(&url, &user).await,
                decision,
            )
            .await
            .expect("an outcome, not an error");
        assert_eq!(
            foreign,
            DeviceDecisionOutcome::Unknown,
            "another tenant's code"
        );
    }
    assert!(whole_database(&url).await == before, "no table changed");
}

/// S08 (session): a session that is unknown, foreign, stale, revoked, expired, or whose user is disabled refuses
/// approval and changes no grant row. Then the live session with the current generation approves.
#[tokio::test]
async fn sqlite_stale_session_refuses_approval_and_changes_nothing() {
    let (store, url, _dir) = file_store().await;
    let (tenant, user) = fixture(&store).await;
    let live = live_session(&store, &tenant, &user, "live").await;
    let revoked = live_session(&store, &tenant, &user, "revoked").await;
    let expired = live_session(&store, &tenant, &user, "expired").await;
    let elsewhere = new_tenant(&store, "elsewhere").await;
    let outsider = new_user_in(&store, &elsewhere.id, "mallory").await;
    let foreign = live_session(&store, &elsewhere.id, &outsider.id, "foreign").await;
    let nobody = SecretHash::of("hatid:test-session:nobody");
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    raw(
        &url,
        "UPDATE sessions SET revoked_at = ?1 WHERE id_hash = ?2",
        vec![encode_ts(now()), revoked.as_str().to_owned()],
    )
    .await;
    raw(
        &url,
        "UPDATE sessions SET expires_at = ?1 WHERE id_hash = ?2",
        vec![
            encode_ts(now() - Duration::seconds(1)),
            expired.as_str().to_owned(),
        ],
    )
    .await;
    let generation = generation_of(&url, &user).await;
    let before = grants_table(&url).await;
    let cases = [
        ("unknown session", &nobody, generation),
        ("another tenant's session", &foreign, generation),
        ("stale generation", &live, generation + 1),
        ("revoked session", &revoked, generation),
        ("expired session", &expired, generation),
    ];
    for (label, session, seen) in cases {
        let outcome = store
            .decide_device_grant(
                &tenant,
                &user_hash("ABCD2345"),
                session,
                seen,
                DeviceDecision::Approve,
            )
            .await
            .expect("an outcome, not an error");
        assert_eq!(outcome, DeviceDecisionOutcome::SessionChanged, "{label}");
        assert!(
            grants_table(&url).await == before,
            "{label}: no grant row changed"
        );
    }
    raw(
        &url,
        "UPDATE users SET enabled = 0 WHERE id = ?1",
        vec![user.0.to_string()],
    )
    .await;
    for decision in [DeviceDecision::Approve, DeviceDecision::Deny] {
        let outcome = store
            .decide_device_grant(&tenant, &user_hash("ABCD2345"), &live, generation, decision)
            .await
            .expect("an outcome, not an error");
        assert_eq!(
            outcome,
            DeviceDecisionOutcome::SessionChanged,
            "{decision:?} for a disabled user"
        );
    }
    assert!(
        grants_table(&url).await == before,
        "a disabled user changes no grant row"
    );
    raw(
        &url,
        "UPDATE users SET enabled = 1 WHERE id = ?1",
        vec![user.0.to_string()],
    )
    .await;
    let outcome = store
        .decide_device_grant(
            &tenant,
            &user_hash("ABCD2345"),
            &live,
            generation,
            DeviceDecision::Approve,
        )
        .await
        .expect("an outcome, not an error");
    assert_eq!(
        outcome,
        DeviceDecisionOutcome::Approved {
            granted_scope: REQUESTED.to_owned()
        },
        "the live session with the current generation approves once the user is enabled"
    );
}

/// S08 (client scope): a shrunk client scope list refuses approval with `ScopeChanged`, and never narrows it. A
/// widened client that keeps the displayed scope approves exactly what was displayed.
#[tokio::test]
async fn sqlite_approval_grants_exactly_the_displayed_scope() {
    let (store, url, _dir) = file_store().await;
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "live").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    rescope(&store, &tenant, &full_grants(), &json!(["openid"])).await;
    let before = grants_table(&url).await;
    let outcome = decide(
        &store,
        &url,
        &tenant,
        &user,
        "ABCD2345",
        &session,
        DeviceDecision::Approve,
    )
    .await;
    assert_eq!(
        outcome,
        DeviceDecisionOutcome::ScopeChanged,
        "a shrunk client scope"
    );
    assert!(
        grants_table(&url).await == before,
        "the refused approval changed nothing"
    );
    rescope(
        &store,
        &tenant,
        &full_grants(),
        &json!(["openid", "offline_access", "profile"]),
    )
    .await;
    let outcome = decide(
        &store,
        &url,
        &tenant,
        &user,
        "ABCD2345",
        &session,
        DeviceDecision::Approve,
    )
    .await;
    assert_eq!(
        outcome,
        DeviceDecisionOutcome::Approved {
            granted_scope: REQUESTED.to_owned()
        },
        "a wider client grants only the displayed scope"
    );
}

/// S08 (client grant): a client that lost the device grant refuses approval with `ClientChanged` and changes
/// nothing. The same approval succeeds once the grant is restored.
#[tokio::test]
async fn sqlite_approval_refused_without_the_device_grant() {
    let (store, url, _dir) = file_store().await;
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "live").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    rescope(
        &store,
        &tenant,
        &json!(["authorization_code", "refresh_token"]),
        &json!(["openid", "offline_access"]),
    )
    .await;
    let before = grants_table(&url).await;
    let outcome = decide(
        &store,
        &url,
        &tenant,
        &user,
        "ABCD2345",
        &session,
        DeviceDecision::Approve,
    )
    .await;
    assert_eq!(outcome, DeviceDecisionOutcome::ClientChanged);
    assert!(
        grants_table(&url).await == before,
        "the refused approval changed nothing"
    );
    rescope(
        &store,
        &tenant,
        &full_grants(),
        &json!(["openid", "offline_access"]),
    )
    .await;
    let outcome = decide(
        &store,
        &url,
        &tenant,
        &user,
        "ABCD2345",
        &session,
        DeviceDecision::Approve,
    )
    .await;
    assert_eq!(
        outcome,
        DeviceDecisionOutcome::Approved {
            granted_scope: REQUESTED.to_owned()
        }
    );
}

/// S08 (admin): `hatid:admin` in the approved scope follows the user's membership at approval. Joining the group
/// never widens a request that did not name it. A request that names it is refused when the user is not, or is no
/// longer, a member, which fails closed. A member's request is approved as displayed.
#[tokio::test]
async fn sqlite_admin_scope_follows_current_membership_and_never_widens() {
    let (store, url, _dir) = file_store().await;
    let (tenant, user) = fixture(&store).await;
    rescope(
        &store,
        &tenant,
        &full_grants(),
        &json!(["openid", "offline_access", ADMIN]),
    )
    .await;
    let session = live_session(&store, &tenant, &user, "live").await;
    let group = store
        .ensure_group(&tenant, hatid::ADMINS_GROUP)
        .await
        .expect("the admin group");
    let admin_request = "openid offline_access hatid:admin";

    pending(&store, &tenant, "ABCD2346", admin_request).await;
    assert_eq!(
        decide(
            &store,
            &url,
            &tenant,
            &user,
            "ABCD2346",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::ScopeChanged,
        "a non-member's request that names hatid:admin is refused, not narrowed"
    );

    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    store
        .add_member(&group, &user)
        .await
        .expect("join the admin group");
    assert_eq!(
        decide(
            &store,
            &url,
            &tenant,
            &user,
            "ABCD2345",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::Approved {
            granted_scope: REQUESTED.to_owned()
        },
        "joining the group does not add hatid:admin to a request that did not name it"
    );

    pending(&store, &tenant, "ABCD2347", admin_request).await;
    raw(
        &url,
        "DELETE FROM group_members WHERE principal_id = ?1",
        vec![user.0.to_string()],
    )
    .await;
    let before = grants_table(&url).await;
    assert_eq!(
        decide(
            &store,
            &url,
            &tenant,
            &user,
            "ABCD2347",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::ScopeChanged,
        "a lost membership refuses a request that names hatid:admin"
    );
    assert!(
        grants_table(&url).await == before,
        "the refused approval changed nothing"
    );
    store
        .add_member(&group, &user)
        .await
        .expect("rejoin the admin group");
    assert_eq!(
        decide(
            &store,
            &url,
            &tenant,
            &user,
            "ABCD2347",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::Approved {
            granted_scope: admin_request.to_owned()
        },
        "a member's request is approved as displayed"
    );
}

/// The device-code string the poll cases use for the grant that `pending` creates for `code`.
fn device_of(code: &str) -> String {
    format!("device-{code}")
}

/// A live session and the time it began. The approval stores that time as `auth_time`.
async fn live_session_at(
    store: &DynStore,
    tenant: &TenantId,
    user: &UserId,
    label: &str,
) -> (SecretHash, OffsetDateTime) {
    let hash = SecretHash::of(&format!("hatid:test-session:{label}"));
    let created = now();
    store
        .create_session(SessionRow {
            id_hash: hash.clone(),
            tenant_id: tenant.clone(),
            user_id: user.clone(),
            created_at: created,
            expires_at: created + Duration::hours(1),
        })
        .await
        .expect("create the session");
    (hash, created)
}

/// One poll for the device code of `code`, as `client`, with no proof and an optional successor.
async fn poll(
    store: &DynStore,
    tenant: &TenantId,
    code: &str,
    client: &'static str,
    successor: Option<RefreshTokenRow>,
) -> Result<DevicePoll, StoreError> {
    poll_with(store, tenant, code, client, None, successor).await
}

/// One poll for the device code of `code`, as `client`, presenting `expected` as its proof.
async fn poll_with(
    store: &DynStore,
    tenant: &TenantId,
    code: &str,
    client: &'static str,
    expected: Option<DeviceIssue>,
    successor: Option<RefreshTokenRow>,
) -> Result<DevicePoll, StoreError> {
    store
        .poll_device_grant(
            tenant,
            &device_code_hash(&device_of(code)),
            client_check(client),
            expected,
            successor,
        )
        .await
}

/// One peek at the device code of `code`, as `client`.
async fn peek(
    store: &DynStore,
    tenant: &TenantId,
    code: &str,
    client: &'static str,
) -> Result<Option<DeviceIssue>, StoreError> {
    store
        .peek_approved_device_grant(
            tenant,
            &device_code_hash(&device_of(code)),
            client_check(client),
        )
        .await
}

/// The proof a peek gives for an approved `code`, as the device client. Panics when there is none.
async fn proof_of(store: &DynStore, tenant: &TenantId, code: &str) -> DeviceIssue {
    peek(store, tenant, code, APP)
        .await
        .expect("a peek is an outcome")
        .expect("an approved grant has a proof")
}

/// The stored polling interval and next poll time of the grant for `code`.
async fn schedule_of(url: &str, code: &str) -> (i64, OffsetDateTime) {
    let mut conn = inspect(url).await;
    let row = sqlx::query(
        "SELECT interval_secs, next_poll_at FROM device_grants WHERE device_code_hash = ?1",
    )
    .bind(device_code_hash(&device_of(code)).as_str())
    .fetch_one(&mut conn)
    .await
    .expect("the grant row");
    let next: String = row.get("next_poll_at");
    (
        row.get("interval_secs"),
        super::sqlite::decode_ts(&next).expect("a stored poll time"),
    )
}

async fn refresh_count(url: &str) -> i64 {
    let mut conn = inspect(url).await;
    sqlx::query_scalar("SELECT count(*) FROM refresh_tokens")
        .fetch_one(&mut conn)
        .await
        .expect("the refresh row count")
}

async fn audit_count(url: &str, action: &str) -> i64 {
    let mut conn = inspect(url).await;
    sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = ?1")
        .bind(action.to_owned())
        .fetch_one(&mut conn)
        .await
        .expect("the audit row count")
}

/// The stored public ID of a session, as text.
async fn public_id_of(url: &str, session: &SecretHash) -> String {
    let mut conn = inspect(url).await;
    sqlx::query_scalar("SELECT public_id FROM sessions WHERE id_hash = ?1")
        .bind(session.as_str())
        .fetch_one(&mut conn)
        .await
        .expect("the session row")
}

/// The successor refresh row a poll would store, bound to what the approval recorded. The store must not trust
/// the caller for any of it beyond what it checks itself.
fn successor(
    tenant: &TenantId,
    user: &UserId,
    scope: &str,
    auth_time: OffsetDateTime,
    label: &str,
) -> RefreshTokenRow {
    RefreshTokenRow {
        token_hash: SecretHash::of(&format!("hatid:test-refresh:{label}")),
        tenant_id: tenant.clone(),
        client_id: APP.to_owned(),
        user_id: user.clone(),
        family_id: format!("family-{label}"),
        scope: scope.to_owned(),
        auth_time,
        expires_at: now() + Duration::hours(1),
        revoked_at: None,
        session_public_id: None,
    }
}

/// A tenant with one pending grant for `code`, approved by a live session. Returns the approving session, its
/// start time and the granted scope.
async fn approved_grant(
    store: &DynStore,
    url: &str,
    code: &str,
) -> (TenantId, UserId, SecretHash, OffsetDateTime, String) {
    approved_grant_for(store, url, code, REQUESTED).await
}

/// As [`approved_grant`], for the given requested scope. The poll cases run with and without `offline_access`.
async fn approved_grant_for(
    store: &DynStore,
    url: &str,
    code: &str,
    requested: &str,
) -> (TenantId, UserId, SecretHash, OffsetDateTime, String) {
    let (tenant, user) = fixture(store).await;
    let (session, created) = live_session_at(store, &tenant, &user, "approver").await;
    pending(store, &tenant, code, requested).await;
    let granted = match decide(
        store,
        url,
        &tenant,
        &user,
        code,
        &session,
        DeviceDecision::Approve,
    )
    .await
    {
        DeviceDecisionOutcome::Approved { granted_scope } => granted_scope,
        other => panic!("expected the approval to succeed, got {other:?}"),
    };
    (tenant, user, session, created, granted)
}

/// Moves the next poll time of `code` to `at`, as a fixture. No sleep is used.
async fn set_next_poll(url: &str, code: &str, at: OffsetDateTime) {
    raw(
        url,
        "UPDATE device_grants SET next_poll_at = ?1 WHERE device_code_hash = ?2",
        vec![
            encode_ts(at),
            device_code_hash(&device_of(code)).as_str().to_owned(),
        ],
    )
    .await;
}

/// S11: a poll before the first interval is `SlowDown`. The interval grows by 5 s from 10 s and the new schedule
/// is stored. No state changes.
#[tokio::test]
async fn sqlite_too_fast_first_poll_slows_down_and_persists_the_interval() {
    let (store, url, _dir) = file_store().await;
    let (tenant, _user) = fixture(&store).await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    let before = now();
    let outcome = poll(&store, &tenant, "ABCD2345", APP, None)
        .await
        .expect("a poll is an outcome");
    assert_eq!(outcome, DevicePoll::SlowDown { interval_secs: 15 });
    let (interval, next) = schedule_of(&url, "ABCD2345").await;
    assert_eq!(interval, 15, "the stored interval is the one returned");
    assert!(
        next >= before + Duration::seconds(15),
        "the next poll waits the new interval"
    );
    assert_eq!(state_of(&url, "ABCD2345").await, "pending");
}

/// S12: an on-time poll is `Pending` at the current interval, and its next poll time moves on.
#[tokio::test]
async fn sqlite_on_time_poll_is_pending_and_advances_next_poll_at() {
    let (store, url, _dir) = file_store().await;
    let (tenant, _user) = fixture(&store).await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    set_next_poll(&url, "ABCD2345", now() - Duration::seconds(1)).await;
    let before = now();
    let outcome = poll(&store, &tenant, "ABCD2345", APP, None)
        .await
        .expect("a poll is an outcome");
    assert_eq!(outcome, DevicePoll::Pending { interval_secs: 10 });
    let (interval, next) = schedule_of(&url, "ABCD2345").await;
    assert_eq!(interval, 10);
    assert!(next >= before + Duration::seconds(10));
    assert_eq!(state_of(&url, "ABCD2345").await, "pending");
}

/// S13: each too-fast poll adds 5 s to the interval, cumulatively, and the interval never exceeds 120 s.
#[tokio::test]
async fn sqlite_slow_down_is_cumulative_and_capped_at_120() {
    let (store, url, _dir) = file_store().await;
    let (tenant, _user) = fixture(&store).await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    let mut seen = Vec::new();
    for _ in 0..3 {
        seen.push(
            poll(&store, &tenant, "ABCD2345", APP, None)
                .await
                .expect("a poll is an outcome"),
        );
    }
    assert_eq!(
        seen,
        vec![
            DevicePoll::SlowDown { interval_secs: 15 },
            DevicePoll::SlowDown { interval_secs: 20 },
            DevicePoll::SlowDown { interval_secs: 25 },
        ]
    );
    raw(
        &url,
        "UPDATE device_grants SET interval_secs = 118 WHERE device_code_hash = ?1",
        vec![device_code_hash(&device_of("ABCD2345")).as_str().to_owned()],
    )
    .await;
    for _ in 0..2 {
        assert_eq!(
            poll(&store, &tenant, "ABCD2345", APP, None)
                .await
                .expect("a poll is an outcome"),
            DevicePoll::SlowDown { interval_secs: 120 },
            "the interval stops at 120 s"
        );
    }
    assert_eq!(schedule_of(&url, "ABCD2345").await.0, 120);
}

/// S14: another client's poll is `InvalidGrant` and changes nothing, not even the schedule.
#[tokio::test]
async fn sqlite_another_clients_poll_is_invalid_grant_and_changes_nothing() {
    let (store, url, _dir) = file_store().await;
    let (tenant, _user) = fixture(&store).await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    let before = whole_database(&url).await;
    assert_eq!(
        poll(&store, &tenant, "ABCD2345", OTHER, None)
            .await
            .expect("a poll is an outcome"),
        DevicePoll::InvalidGrant
    );
    assert!(
        whole_database(&url).await == before,
        "a foreign poll writes nothing"
    );
}

/// S15: a denied grant answers `AccessDenied` on every poll, with no write, until it expires. Then `ExpiredToken`.
#[tokio::test]
async fn sqlite_denied_poll_is_access_denied_until_expiry_then_expired_token() {
    let (store, url, _dir) = file_store().await;
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "denier").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    assert_eq!(
        decide(
            &store,
            &url,
            &tenant,
            &user,
            "ABCD2345",
            &session,
            DeviceDecision::Deny
        )
        .await,
        DeviceDecisionOutcome::Denied
    );
    let denied = whole_database(&url).await;
    for _ in 0..2 {
        assert_eq!(
            poll(&store, &tenant, "ABCD2345", APP, None)
                .await
                .expect("a poll is an outcome"),
            DevicePoll::AccessDenied
        );
    }
    assert!(
        whole_database(&url).await == denied,
        "a denied poll writes nothing"
    );
    raw(
        &url,
        "UPDATE device_grants SET expires_at = ?1 WHERE device_code_hash = ?2",
        vec![
            encode_ts(now() - Duration::seconds(1)),
            device_code_hash(&device_of("ABCD2345")).as_str().to_owned(),
        ],
    )
    .await;
    assert_eq!(
        poll(&store, &tenant, "ABCD2345", APP, None)
            .await
            .expect("a poll is an outcome"),
        DevicePoll::ExpiredToken,
        "expiry is checked before the denial"
    );
    assert_eq!(state_of(&url, "ABCD2345").await, "denied");
}

/// S16: an approved poll issues once. The grant is consumed, the successor is stored bound to the approving
/// session, and `token.issued` is audited.
#[tokio::test]
async fn sqlite_approved_poll_issues_once_with_the_successor_and_audit() {
    let (store, url, _dir) = file_store().await;
    let code = "ABCD2345";
    let (tenant, user, session, created, granted) = approved_grant(&store, &url, code).await;
    let successor = successor(&tenant, &user, &granted, created, "issue");
    let token_hash = successor.token_hash.clone();
    let proof = proof_of(&store, &tenant, code).await;
    let outcome = poll_with(&store, &tenant, code, APP, Some(proof), Some(successor))
        .await
        .expect("a poll is an outcome");
    let DevicePoll::Issued(issue) = outcome else {
        panic!("expected Issued, got {outcome:?}");
    };
    assert_eq!(issue.user_id, user);
    assert_eq!(issue.scope, granted);
    assert_eq!(issue.auth_time, created, "auth_time is the approval's");
    assert_eq!(issue.generation, generation_of(&url, &user).await);
    assert!(
        issue.session_public_id.to_string() == public_id_of(&url, &session).await,
        "the issue names the approving session"
    );
    assert_eq!(state_of(&url, code).await, "consumed");
    assert_eq!(refresh_count(&url).await, 1, "one successor is stored");
    let mut conn = inspect(&url).await;
    let link: Option<String> =
        sqlx::query_scalar("SELECT session_public_id FROM refresh_tokens WHERE token_hash = ?1")
            .bind(token_hash.as_str())
            .fetch_one(&mut conn)
            .await
            .expect("the successor row");
    assert!(
        link.as_deref() == Some(public_id_of(&url, &session).await.as_str()),
        "the successor is linked to the approving session, not a caller's value"
    );
    assert_eq!(audit_count(&url, "token.issued").await, 1);
}

/// S17: a successor that cannot be stored (a duplicate hash) rolls the whole issue back. The grant stays approved.
#[tokio::test]
async fn sqlite_failed_successor_insert_rolls_back_and_leaves_the_grant_approved() {
    let (store, url, _dir) = file_store().await;
    let code = "ABCD2345";
    let (tenant, user, _session, created, granted) = approved_grant(&store, &url, code).await;
    let successor = successor(&tenant, &user, &granted, created, "duplicate");
    store
        .create_refresh_token(successor.clone())
        .await
        .expect("an unrelated token already holds this hash");
    let before = whole_database(&url).await;
    let proof = proof_of(&store, &tenant, code).await;
    let refused = poll_with(&store, &tenant, code, APP, Some(proof), Some(successor))
        .await
        .expect_err("a duplicate successor is refused");
    assert!(
        matches!(refused, StoreError::Db(_)),
        "the failure is the unique-hash insert itself, not a stub or a conflict: got {refused:?}"
    );
    assert!(
        whole_database(&url).await == before,
        "the whole issue rolled back"
    );
    assert_eq!(state_of(&url, code).await, "approved");
    assert_eq!(audit_count(&url, "token.issued").await, 0);
}

/// S18: a second poll after an issue is `InvalidGrant`. It stores no second successor and revokes nothing.
#[tokio::test]
async fn sqlite_second_poll_after_issue_is_invalid_grant_and_mints_nothing() {
    let (store, url, _dir) = file_store().await;
    let code = "ABCD2345";
    let (tenant, user, _session, created, granted) = approved_grant(&store, &url, code).await;
    let proof = proof_of(&store, &tenant, code).await;
    let first = successor(&tenant, &user, &granted, created, "first");
    let first_hash = first.token_hash.clone();
    assert!(matches!(
        poll_with(&store, &tenant, code, APP, Some(proof.clone()), Some(first))
            .await
            .expect("a poll is an outcome"),
        DevicePoll::Issued(_)
    ));
    let after = whole_database(&url).await;
    let second = successor(&tenant, &user, &granted, created, "second");
    assert_eq!(
        poll_with(&store, &tenant, code, APP, Some(proof), Some(second))
            .await
            .expect("a poll is an outcome"),
        DevicePoll::InvalidGrant
    );
    assert!(
        whole_database(&url).await == after,
        "a replayed poll writes nothing"
    );
    let mut conn = inspect(&url).await;
    let revoked: Option<String> =
        sqlx::query_scalar("SELECT revoked_at FROM refresh_tokens WHERE token_hash = ?1")
            .bind(first_hash.as_str())
            .fetch_one(&mut conn)
            .await
            .expect("the first successor row");
    assert!(revoked.is_none(), "the first family is not revoked");
}

/// S19: concurrent polls on one approved code: exactly one issues, the rest are `InvalidGrant`.
#[tokio::test]
async fn sqlite_concurrent_polls_on_one_approved_code_issue_once() {
    let (store, url, _dir) = file_store().await;
    let code = "ABCD2345";
    let (tenant, user, _session, created, granted) = approved_grant(&store, &url, code).await;
    let device = device_code_hash(&device_of(code));
    let proof = proof_of(&store, &tenant, code).await;
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..4 {
        let store = store.clone();
        let tenant = tenant.clone();
        let device = device.clone();
        let proof = proof.clone();
        let successor = successor(&tenant, &user, &granted, created, &format!("race-{index}"));
        tasks.spawn(async move {
            store
                .poll_device_grant(
                    &tenant,
                    &device,
                    client_check(APP),
                    Some(proof),
                    Some(successor),
                )
                .await
        });
    }
    let mut outcomes = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        outcomes.push(
            joined
                .expect("the poll task ran")
                .expect("a poll is an outcome"),
        );
    }
    let issued = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, DevicePoll::Issued(_)))
        .count();
    let refused = outcomes
        .iter()
        .filter(|outcome| **outcome == DevicePoll::InvalidGrant)
        .count();
    assert_eq!((issued, refused), (1, 3), "one winner, the rest refused");
    assert_eq!(refresh_count(&url).await, 1, "one successor is stored");
    assert_eq!(audit_count(&url, "token.issued").await, 1);
}

/// Reviewer P1 (§15): an approved grant whose granted scope needs a successor, polled without one, must not be consumed.
/// The answer is the explicit retry outcome, and nothing is written, so the grant stays approved for a later poll that
/// has the successor ready.
#[tokio::test]
async fn sqlite_approved_offline_poll_without_successor_retries_and_writes_nothing() {
    let (store, url, _dir) = file_store().await;
    let code = "ABCD2345";
    let (tenant, _user, _session, _created, _granted) = approved_grant(&store, &url, code).await;
    let before = whole_database(&url).await;
    assert_eq!(
        poll(&store, &tenant, code, APP, None)
            .await
            .expect("a poll is an outcome"),
        DevicePoll::Retry,
        "the successor is not ready: retry, do not consume"
    );
    assert!(
        whole_database(&url).await == before,
        "a retry writes nothing"
    );
    assert_eq!(state_of(&url, code).await, "approved");
}

/// The two scopes the proof cases run under: with `offline_access` (a successor is needed) and without.
const SCOPES: [&str; 2] = [REQUESTED, "openid"];

/// A peek is `Some` only for a live approval, as the device client. Every other case is `None`, and no peek writes.
#[tokio::test]
async fn sqlite_peek_is_some_only_for_a_live_approval_and_never_writes() {
    let (store, url, _dir) = file_store().await;
    let (tenant, user) = fixture(&store).await;
    let other_tenant = new_tenant(&store, "elsewhere").await.id;
    let session = live_session(&store, &tenant, &user, "peeker").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    pending(&store, &tenant, "BCDE2346", REQUESTED).await;
    assert_eq!(
        decide(
            &store,
            &url,
            &tenant,
            &user,
            "BCDE2346",
            &session,
            DeviceDecision::Deny
        )
        .await,
        DeviceDecisionOutcome::Denied
    );
    assert_eq!(
        decide(
            &store,
            &url,
            &tenant,
            &user,
            "ABCD2345",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::Approved {
            granted_scope: REQUESTED.to_owned()
        }
    );
    let before = whole_database(&url).await;
    let peeked = |tenant: &TenantId, code: &str, client: &'static str| {
        let store = store.clone();
        let tenant = tenant.clone();
        let code = code.to_owned();
        async move {
            peek(&store, &tenant, &code, client)
                .await
                .expect("a peek is an outcome")
        }
    };
    assert_eq!(peeked(&tenant, "BCDE2346", APP).await, None, "denied");
    assert_eq!(peeked(&tenant, "ZZZZ2222", APP).await, None, "unknown");
    assert_eq!(
        peeked(&tenant, "ABCD2345", OTHER).await,
        None,
        "another client's code"
    );
    assert_eq!(
        peeked(&other_tenant, "ABCD2345", APP).await,
        None,
        "another tenant"
    );
    let live = peeked(&tenant, "ABCD2345", APP)
        .await
        .expect("the live approval has a proof");
    assert_eq!(live.user_id, user);
    assert_eq!(live.scope, REQUESTED);
    assert!(
        whole_database(&url).await == before,
        "a peek writes nothing"
    );
}

/// Reviewer §15–§17 race: a peek before approval is `None`. A blind poll (no proof) answers `Retry` and writes
/// nothing, for either scope. A later peek gives the proof, and the proof issues. No spend happens in between.
#[tokio::test]
async fn sqlite_peek_before_approval_then_blind_poll_retries_then_issues_with_proof() {
    for requested in SCOPES {
        let (store, url, _dir) = file_store().await;
        let code = "ABCD2345";
        let offline = requested.contains("offline_access");
        let (tenant, user) = fixture(&store).await;
        let session = live_session(&store, &tenant, &user, "racer").await;
        pending(&store, &tenant, code, requested).await;
        assert_eq!(
            peek(&store, &tenant, code, APP)
                .await
                .expect("a peek is an outcome"),
            None,
            "{requested}: a pending grant has no proof"
        );
        assert_eq!(
            decide(
                &store,
                &url,
                &tenant,
                &user,
                code,
                &session,
                DeviceDecision::Approve
            )
            .await,
            DeviceDecisionOutcome::Approved {
                granted_scope: requested.to_owned()
            },
            "{requested}: the approval lands after the peek"
        );
        let before = whole_database(&url).await;
        assert_eq!(
            poll(&store, &tenant, code, APP, None)
                .await
                .expect("a poll is an outcome"),
            DevicePoll::Retry,
            "{requested}: an approved grant polled without a proof is retried"
        );
        assert!(
            whole_database(&url).await == before,
            "{requested}: the blind poll writes nothing"
        );
        assert_eq!(state_of(&url, code).await, "approved");
        let proof = proof_of(&store, &tenant, code).await;
        let token =
            offline.then(|| successor(&tenant, &user, &proof.scope, proof.auth_time, "race"));
        let outcome = poll_with(&store, &tenant, code, APP, Some(proof.clone()), token)
            .await
            .expect("a poll is an outcome");
        assert_eq!(
            outcome,
            DevicePoll::Issued(proof),
            "{requested}: the proof issues"
        );
        assert_eq!(state_of(&url, code).await, "consumed");
        assert_eq!(refresh_count(&url).await, i64::from(offline));
        assert_eq!(audit_count(&url, "token.issued").await, 1);
    }
}

/// What happens to an approval between the peek and the poll. Each one must refuse at the poll with no spend.
/// A backwards clock step, as a fixture (§27): the approving session's start and the approval's stored `auth_time`
/// both move to an instant after the store's clock. The equality `created_at == auth_time` still holds, so only the
/// begun-by-now check can refuse it. Written directly, because decide itself refuses a session that has not begun.
async fn shift_start_into_future(url: &str, session: &SecretHash, code: &str) -> OffsetDateTime {
    let start = now() + Duration::minutes(30);
    raw(
        url,
        "UPDATE sessions SET created_at = ?1, expires_at = ?2 WHERE id_hash = ?3",
        vec![
            encode_ts(start),
            encode_ts(start + Duration::hours(1)),
            session.as_str().to_owned(),
        ],
    )
    .await;
    raw(
        url,
        "UPDATE device_grants SET approved_auth_time = ?1 WHERE device_code_hash = ?2",
        vec![
            encode_ts(start),
            device_code_hash(&device_of(code)).as_str().to_owned(),
        ],
    )
    .await;
    start
}

/// §27 red fixture, SQLite. An approval whose session has not begun by the store's clock is not live: peek is `None`,
/// and a poll refuses with `AccessDenied` even when it presents the proof it had before the clock step. It writes
/// nothing, and decide refuses the same session for a fresh grant.
async fn sqlite_future_start_refuses_peek_and_poll(requested: &str, code: &str) {
    let (store, url, _dir) = file_store().await;
    let (tenant, user, session, _created, granted) =
        approved_grant_for(&store, &url, code, requested).await;
    let proof = proof_of(&store, &tenant, code).await;
    let start = shift_start_into_future(&url, &session, code).await;
    let before = whole_database(&url).await;
    assert_eq!(
        peek(&store, &tenant, code, APP)
            .await
            .expect("a peek is an outcome"),
        None,
        "a session that has not begun approves nothing"
    );
    let refused = poll_with(
        &store,
        &tenant,
        code,
        APP,
        Some(proof),
        Some(successor(&tenant, &user, &granted, start, "future-start")),
    )
    .await
    .expect("a poll is an outcome");
    assert!(
        matches!(refused, DevicePoll::AccessDenied),
        "expected AccessDenied, got {refused:?}"
    );
    assert!(
        whole_database(&url).await == before,
        "a refused poll writes nothing"
    );
    assert_eq!(state_of(&url, code).await, "approved");
    assert_eq!(refresh_count(&url).await, 0);
    let other = "CDEF2347";
    pending(&store, &tenant, other, requested).await;
    assert!(
        !matches!(
            decide(
                &store,
                &url,
                &tenant,
                &user,
                other,
                &session,
                DeviceDecision::Approve
            )
            .await,
            DeviceDecisionOutcome::Approved { .. }
        ),
        "decide already refuses a session that has not begun"
    );
}

#[tokio::test]
async fn sqlite_future_start_approval_is_refused_for_requested_scope() {
    sqlite_future_start_refuses_peek_and_poll(REQUESTED, "ABCD2345").await;
}

#[tokio::test]
async fn sqlite_future_start_approval_is_refused_for_plain_openid() {
    sqlite_future_start_refuses_peek_and_poll("openid", "BCDE2346").await;
}

/// An audit event for a lifecycle action, taken by `actor`, as the audited store methods take it.
fn device_audit(actor: &UserId, action: &str) -> AuditEvent {
    AuditEvent {
        actor: Some(actor.clone()),
        action: action.to_owned(),
        detail: json!({}),
    }
}

/// A label no other session in the test has, so each revoker session is distinct.
fn revoker_label() -> String {
    format!("revoker-{}", Uuid::new_v4())
}

/// The device client as a confidential client that authenticates with the secret whose hash is `secret`.
fn confidential_row(secret: &SecretHash) -> ClientRow {
    let mut row = app_row(APP, "Device App", &full_grants());
    row.client_type = "confidential".to_owned();
    row.secret_hash = Some(secret.as_str().to_owned());
    row
}

/// The client check of a presenter of the device client, with the secret hash it authenticates with, if any.
fn presenting(secret: Option<&str>) -> ClientCheck<'_> {
    ClientCheck {
        client_id: APP,
        grant: DEVICE_CODE_GRANT,
        secret_hash: secret,
    }
}

/// One peek as a presenter with `secret`. Both engines share this: the store is behind the trait.
async fn peek_as(
    store: &DynStore,
    tenant: &TenantId,
    code: &str,
    secret: Option<&str>,
) -> Result<Option<DeviceIssue>, StoreError> {
    store
        .peek_approved_device_grant(
            tenant,
            &device_code_hash(&device_of(code)),
            presenting(secret),
        )
        .await
}

/// One poll as a presenter with `secret`, with an optional proof and successor.
async fn poll_as(
    store: &DynStore,
    tenant: &TenantId,
    code: &str,
    secret: Option<&str>,
    expected: Option<DeviceIssue>,
    successor: Option<RefreshTokenRow>,
) -> Result<DevicePoll, StoreError> {
    store
        .poll_device_grant(
            tenant,
            &device_code_hash(&device_of(code)),
            presenting(secret),
            expected,
            successor,
        )
        .await
}

/// A second administrator of `tenant`, who performs the audited actions of the invalidation cases.
async fn disabler(store: &DynStore, tenant: &TenantId) -> UserId {
    let admin = new_user_in(
        store,
        tenant,
        &format!("disabler-{}", Uuid::new_v4().simple()),
    )
    .await;
    let group = store
        .ensure_group(tenant, hatid::ADMINS_GROUP)
        .await
        .expect("the admin group");
    store
        .add_member(&group, &admin.id)
        .await
        .expect("make the disabler an administrator");
    admin.id
}

/// The administrator authority of `admin`, who holds the first access generation and no session of this test.
fn admin_authority(admin: &UserId) -> AdminAuthority {
    AdminAuthority {
        session: None,
        access: None,
        admin: admin.clone(),
        access_generation: 0,
    }
}

/// S-rotation (fidelity): a confidential client approves with secret A. Rotating through the audited method to B
/// refuses the old secret at peek and at poll, with nothing written. The new secret admits the same approval.
#[tokio::test]
async fn sqlite_rotated_confidential_secret_refuses_the_old_and_admits_the_new() {
    let (store, url, _dir) = file_store().await;
    let code = "ABCD2345";
    let (tenant, user) = fixture(&store).await;
    let old = SecretHash::of("hatid:test-client-secret:before");
    let new = SecretHash::of("hatid:test-client-secret:after");
    store
        .upsert_client(&tenant, confidential_row(&old))
        .await
        .expect("register the confidential device client");
    let session = live_session(&store, &tenant, &user, "rotator").await;
    store
        .create_device_grant(
            &tenant,
            NewDeviceGrant {
                device_code_hash: device_code_hash(&device_of(code)),
                user_code_hash: user_hash(code),
                client: presenting(Some(old.as_str())),
                requested_scope: REQUESTED.to_owned(),
            },
        )
        .await
        .expect("create the pending grant");
    assert_eq!(
        decide(
            &store,
            &url,
            &tenant,
            &user,
            code,
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::Approved {
            granted_scope: REQUESTED.to_owned()
        }
    );
    let proof = peek_as(&store, &tenant, code, Some(old.as_str()))
        .await
        .expect("a peek is an outcome")
        .expect("the old secret sees its approval before rotation");
    store
        .rotate_client_secret_audited(
            &tenant,
            APP,
            &new,
            device_audit(&user, "client.secret.rotate"),
        )
        .await
        .expect("rotate the device client's secret");
    let before = whole_database(&url).await;
    assert_eq!(
        peek_as(&store, &tenant, code, Some(old.as_str()))
            .await
            .expect("a peek is an outcome"),
        None,
        "the rotated-away secret sees nothing"
    );
    let token = successor(&tenant, &user, REQUESTED, proof.auth_time, "old-secret");
    assert_eq!(
        poll_as(
            &store,
            &tenant,
            code,
            Some(old.as_str()),
            Some(proof.clone()),
            Some(token)
        )
        .await
        .expect("a poll is an outcome"),
        DevicePoll::ClientRefused
    );
    assert!(
        whole_database(&url).await == before,
        "a refused secret writes nothing"
    );
    assert_eq!(state_of(&url, code).await, "approved");
    let fresh = peek_as(&store, &tenant, code, Some(new.as_str()))
        .await
        .expect("a peek is an outcome")
        .expect("the new secret admits the same approval");
    assert_eq!(fresh, proof, "the approval snapshot is unchanged");
    let token = successor(&tenant, &user, REQUESTED, fresh.auth_time, "new-secret");
    assert_eq!(
        poll_as(
            &store,
            &tenant,
            code,
            Some(new.as_str()),
            Some(fresh.clone()),
            Some(token)
        )
        .await
        .expect("a poll is an outcome"),
        DevicePoll::Issued(fresh)
    );
    assert_eq!(state_of(&url, code).await, "consumed");
}

/// S25: deleting the device client through the audited method cascades to its grants. A poll that presents the
/// earlier proof is `InvalidGrant` (the code is unknown), and nothing but the deletion's own audit row exists.
#[tokio::test]
async fn sqlite_client_deleted_cascades_and_its_poll_is_invalid_grant() {
    let (store, url, _dir) = file_store().await;
    let code = "ABCD2345";
    let (tenant, user, _session, created, granted) = approved_grant(&store, &url, code).await;
    let proof = proof_of(&store, &tenant, code).await;
    store
        .delete_client_audited(&tenant, APP, device_audit(&user, "client.delete"))
        .await
        .expect("delete the device client");
    let mut conn = inspect(&url).await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM device_grants")
        .fetch_one(&mut conn)
        .await
        .expect("the grant count");
    assert_eq!(rows, 0, "the client's grants cascade with it");
    let before = whole_database(&url).await;
    assert_eq!(
        peek(&store, &tenant, code, APP)
            .await
            .expect("a peek is an outcome"),
        None,
        "a deleted client sees nothing"
    );
    let token = successor(&tenant, &user, &granted, created, "deleted");
    assert_eq!(
        poll_with(&store, &tenant, code, APP, Some(proof), Some(token))
            .await
            .expect("a poll is an outcome"),
        DevicePoll::InvalidGrant
    );
    assert!(
        whole_database(&url).await == before,
        "the refusal writes nothing"
    );
    assert_eq!(refresh_count(&url).await, 0);
}

/// S27 at poll: a poll for a tenant B holds no grant of tenant A. Peek and poll answer unknown, and write nothing,
/// even though tenant B registers the same device client.
#[tokio::test]
async fn sqlite_poll_from_another_tenant_is_invalid_grant_and_writes_nothing() {
    let (store, url, _dir) = file_store().await;
    let code = "ABCD2345";
    let (tenant, user, _session, created, granted) = approved_grant(&store, &url, code).await;
    let proof = proof_of(&store, &tenant, code).await;
    let elsewhere = new_tenant(&store, "elsewhere").await.id;
    store
        .upsert_client(&elsewhere, app_row(APP, "Device App", &full_grants()))
        .await
        .expect("register the same client in the other tenant");
    let before = whole_database(&url).await;
    assert_eq!(
        peek(&store, &elsewhere, code, APP)
            .await
            .expect("a peek is an outcome"),
        None,
        "another tenant sees nothing"
    );
    let token = successor(&tenant, &user, &granted, created, "cross-tenant");
    assert_eq!(
        poll_with(&store, &elsewhere, code, APP, Some(proof), Some(token))
            .await
            .expect("a poll is an outcome"),
        DevicePoll::InvalidGrant
    );
    assert!(
        whole_database(&url).await == before,
        "the foreign poll writes nothing"
    );
    assert_eq!(state_of(&url, code).await, "approved");
}

/// S26 at poll: an approval that named `hatid:admin` loses its administrator membership before the poll. Peek is
/// `None`, and the poll is `InvalidScope`, never a narrowed token (amended policy A3). Nothing is written.
#[tokio::test]
async fn sqlite_admin_membership_lost_after_approval_is_invalid_scope() {
    let (store, url, _dir) = file_store().await;
    let code = "ABCD2345";
    let (tenant, user) = fixture(&store).await;
    rescope(
        &store,
        &tenant,
        &full_grants(),
        &json!(["openid", "offline_access", ADMIN]),
    )
    .await;
    let root = new_user_in(&store, &tenant, "root").await;
    let group = store
        .ensure_group(&tenant, hatid::ADMINS_GROUP)
        .await
        .expect("the admin group");
    store
        .add_member(&group, &user)
        .await
        .expect("make the approver an administrator");
    store
        .add_member(&group, &root.id)
        .await
        .expect("a second administrator");
    let session = live_session(&store, &tenant, &user, "admin-approver").await;
    let requested = "openid offline_access hatid:admin";
    pending(&store, &tenant, code, requested).await;
    let granted = match decide(
        &store,
        &url,
        &tenant,
        &user,
        code,
        &session,
        DeviceDecision::Approve,
    )
    .await
    {
        DeviceDecisionOutcome::Approved { granted_scope } => granted_scope,
        other => panic!("expected the approval to succeed, got {other:?}"),
    };
    let proof = proof_of(&store, &tenant, code).await;
    store
        .set_membership_audited(
            &tenant,
            &group,
            &user,
            false,
            &admin_authority(&root.id),
            device_audit(&root.id, "group.member.remove"),
        )
        .await
        .expect("remove the approver from hatid-admins");
    let before = whole_database(&url).await;
    assert_eq!(
        peek(&store, &tenant, code, APP)
            .await
            .expect("a peek is an outcome"),
        None,
        "a lost administrator scope approves nothing"
    );
    let token = successor(&tenant, &user, &granted, proof.auth_time, "admin-lost");
    assert_eq!(
        poll_with(&store, &tenant, code, APP, Some(proof), Some(token))
            .await
            .expect("a poll is an outcome"),
        DevicePoll::InvalidScope
    );
    assert!(
        whole_database(&url).await == before,
        "the refusal writes nothing"
    );
    assert_eq!(state_of(&url, code).await, "approved");
    assert_eq!(refresh_count(&url).await, 0, "no narrowed token");
}

/// S30 (type level): the `Debug` output of an issue and of an issued outcome holds no session identifier, no session
/// hash, no raw user code and no device code hash. The session is redacted by the type; the rest never reaches it.
#[tokio::test]
async fn sqlite_debug_output_of_issued_grants_holds_no_session_or_code() {
    let (store, url, _dir) = file_store().await;
    let code = "ABCD2345";
    let (tenant, _user, session, _created, _granted) = approved_grant(&store, &url, code).await;
    let issue = proof_of(&store, &tenant, code).await;
    let public = public_id_of(&url, &session).await;
    let texts = [
        format!("{issue:?}"),
        format!("{:?}", DevicePoll::Issued(issue.clone())),
    ];
    for text in texts {
        assert!(
            !text.contains(&public),
            "the output holds no session public id"
        );
        assert!(
            !text.contains(session.as_str()),
            "the output holds no session hash"
        );
        assert!(!text.contains(code), "the output holds no user code");
        assert!(
            !text.contains(device_code_hash(&device_of(code)).as_str()),
            "the output holds no device code hash"
        );
    }
}

#[derive(Clone, Copy, Debug)]
enum Invalidation {
    SessionRevoked,
    SessionExpired,
    UserDisabled,
    GenerationBumped,
    CredentialChanged,
    ScopeNarrowed,
}

async fn invalidate(
    store: &DynStore,
    url: &str,
    tenant: &TenantId,
    user: &UserId,
    session: &SecretHash,
    how: Invalidation,
) {
    let session_hash = session.as_str().to_owned();
    match how {
        Invalidation::SessionRevoked => {
            // Through the audited revoke, from another live session of the same user, as the account page does.
            let current = live_session(store, tenant, user, &revoker_label()).await;
            let public =
                Uuid::parse_str(&public_id_of(url, session).await).expect("a stored public id");
            store
                .revoke_session_audited(
                    tenant,
                    user,
                    public,
                    SessionActor::SelfSession { current: &current },
                    device_audit(user, "session.revoke"),
                )
                .await
                .expect("revoke the approving session through the audited method");
        }
        Invalidation::SessionExpired => {
            raw(
                url,
                "UPDATE sessions SET expires_at = ?1 WHERE id_hash = ?2",
                vec![encode_ts(now() - Duration::seconds(1)), session_hash],
            )
            .await;
        }
        Invalidation::UserDisabled => {
            // Through the audited disable, by a second administrator. The disable bumps the access generation itself.
            let admin = disabler(store, tenant).await;
            store
                .set_user_enabled_audited(
                    tenant,
                    user,
                    false,
                    &admin_authority(&admin),
                    device_audit(&admin, "user.disable"),
                )
                .await
                .expect("disable the approver through the audited method");
        }
        Invalidation::GenerationBumped => {
            raw(
                url,
                "UPDATE users SET access_generation = access_generation + 1 WHERE id = ?1",
                vec![user.0.to_string()],
            )
            .await;
        }
        Invalidation::CredentialChanged => {
            // The device client becomes confidential, with a secret the poll does not present.
            let mut row = app_row(
                APP,
                "Device App",
                &json!(["authorization_code", "refresh_token", DEVICE_CODE_GRANT]),
            );
            row.client_type = "confidential".to_owned();
            row.secret_hash = Some(
                SecretHash::of("hatid:test-client-secret:rotated")
                    .as_str()
                    .to_owned(),
            );
            store
                .upsert_client(tenant, row)
                .await
                .expect("rotate the client credential");
        }
        Invalidation::ScopeNarrowed => {
            rescope(
                store,
                tenant,
                &json!(["authorization_code", "refresh_token", DEVICE_CODE_GRANT]),
                &json!(["offline_access"]),
            )
            .await;
        }
    }
}

/// S21–S24 and S26: peek, then the approval is invalidated, then the poll with the peeked proof. The poll refuses
/// with the named outcome, and writes nothing: no token, no audit row, and the grant stays approved.
#[tokio::test]
async fn sqlite_invalidated_after_peek_refuses_at_poll_and_spends_nothing() {
    let cases = [
        (Invalidation::SessionRevoked, DevicePoll::AccessDenied),
        (Invalidation::SessionExpired, DevicePoll::AccessDenied),
        (Invalidation::UserDisabled, DevicePoll::AccessDenied),
        (Invalidation::GenerationBumped, DevicePoll::AccessDenied),
        (Invalidation::CredentialChanged, DevicePoll::ClientRefused),
        (Invalidation::ScopeNarrowed, DevicePoll::InvalidScope),
    ];
    for requested in SCOPES {
        for (how, expected) in &cases {
            let (store, url, _dir) = file_store().await;
            let code = "ABCD2345";
            let offline = requested.contains("offline_access");
            let (tenant, user, session, _created, _granted) =
                approved_grant_for(&store, &url, code, requested).await;
            let proof = proof_of(&store, &tenant, code).await;
            invalidate(&store, &url, &tenant, &user, &session, *how).await;
            let before = whole_database(&url).await;
            let token =
                offline.then(|| successor(&tenant, &user, &proof.scope, proof.auth_time, "late"));
            let outcome = poll_with(&store, &tenant, code, APP, Some(proof), token)
                .await
                .expect("a poll is an outcome");
            assert_eq!(outcome, *expected, "{how:?} with scope {requested}");
            assert!(
                whole_database(&url).await == before,
                "{how:?} with scope {requested}: nothing is written"
            );
            assert_eq!(refresh_count(&url).await, 0, "{how:?}: no token row");
            assert_eq!(
                audit_count(&url, "token.issued").await,
                0,
                "{how:?}: no audit"
            );
            assert_eq!(state_of(&url, code).await, "approved", "{how:?}: not spent");
        }
    }
}

/// A proof that does not equal the approval snapshot, in any field, is refused with the named conflict and writes
/// nothing. The true proof still issues afterwards, so the refusals spent nothing.
#[tokio::test]
async fn sqlite_wrong_proof_is_refused_and_spends_nothing() {
    for requested in SCOPES {
        let (store, url, _dir) = file_store().await;
        let code = "ABCD2345";
        let offline = requested.contains("offline_access");
        let (tenant, user, _session, _created, _granted) =
            approved_grant_for(&store, &url, code, requested).await;
        let good = proof_of(&store, &tenant, code).await;
        let mut wrong_user = good.clone();
        wrong_user.user_id = UserId(uuid::Uuid::new_v4());
        let mut wrong_session = good.clone();
        wrong_session.session_public_id = uuid::Uuid::new_v4();
        let mut wrong_time = good.clone();
        wrong_time.auth_time = good.auth_time + Duration::seconds(1);
        let mut wrong_scope = good.clone();
        wrong_scope.scope = format!("{} extra", good.scope);
        let mut wrong_generation = good.clone();
        wrong_generation.generation += 1;
        let before = whole_database(&url).await;
        for wrong in [
            wrong_user,
            wrong_session,
            wrong_time,
            wrong_scope,
            wrong_generation,
        ] {
            let err = poll_with(&store, &tenant, code, APP, Some(wrong), None)
                .await
                .expect_err("a proof that is not the snapshot is refused");
            assert_conflict(&err, DEVICE_PROOF_MISMATCH);
            assert!(
                whole_database(&url).await == before,
                "{requested}: a refused proof writes nothing"
            );
        }
        assert_eq!(state_of(&url, code).await, "approved");
        let token = offline.then(|| successor(&tenant, &user, &good.scope, good.auth_time, "true"));
        assert!(
            matches!(
                poll_with(&store, &tenant, code, APP, Some(good), token)
                    .await
                    .expect("a poll is an outcome"),
                DevicePoll::Issued(_)
            ),
            "{requested}: the true proof still issues"
        );
    }
}

/// Whether a grant row for `code` is still stored.
async fn present(url: &str, code: &str) -> bool {
    let mut conn = inspect(url).await;
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM device_grants WHERE user_code_hash = ?1")
            .bind(user_hash(code).as_str())
            .fetch_one(&mut conn)
            .await
            .expect("count the grant row");
    count == 1
}

/// Sets one grant's expiry relative to the test clock. A raw fixture, not a wait.
async fn expire(url: &str, code: &str, offset: Duration) {
    raw(
        url,
        "UPDATE device_grants SET expires_at = ?1 WHERE user_code_hash = ?2",
        vec![
            encode_ts(now() + offset),
            user_hash(code).as_str().to_owned(),
        ],
    )
    .await;
}

/// S28: purge deletes only rows whose expiry is at least one hour past, oldest first, at most `limit` per call.
/// A zero limit deletes nothing. The store reads its own clock on each call, so the cut-off is never supplied.
/// The expiries are raw fixtures relative to the test's clock, not waits.
#[tokio::test]
async fn sqlite_purge_is_bounded_oldest_first_and_keeps_the_retention_window() {
    let (store, url, _dir) = file_store().await;
    let (tenant, user) = fixture(&store).await;
    for code in [
        "ABCD2345", "ABCD2346", "ABCD2347", "ABCD2348", "ABCD2349", "ABCD2350",
    ] {
        pending(&store, &tenant, code, REQUESTED).await;
    }
    // A denied grant is finished, so it is eligible by expiry like any other row.
    let session = live_session(&store, &tenant, &user, "live").await;
    let denied = decide(
        &store,
        &url,
        &tenant,
        &user,
        "ABCD2350",
        &session,
        DeviceDecision::Deny,
    )
    .await;
    assert_eq!(
        denied,
        DeviceDecisionOutcome::Denied,
        "the fixture is denied"
    );
    for (code, offset) in [
        ("ABCD2345", Duration::hours(-3)),
        ("ABCD2346", Duration::hours(-2)),
        ("ABCD2347", Duration::minutes(-59)),
        ("ABCD2348", Duration::hours(1)),
        ("ABCD2349", Duration::minutes(-61)),
        ("ABCD2350", Duration::minutes(-150)),
    ] {
        expire(&url, code, offset).await;
    }
    let before = whole_database(&url).await;
    assert_eq!(
        store
            .purge_device_grants(0)
            .await
            .expect("a zero-limit purge"),
        0,
        "a zero limit deletes nothing"
    );
    assert!(
        whole_database(&url).await == before,
        "a zero limit writes nothing"
    );

    assert_eq!(
        store.purge_device_grants(1).await.expect("a one-row purge"),
        1,
        "the limit caps the delete"
    );
    assert!(
        !present(&url, "ABCD2345").await,
        "the oldest eligible row goes first"
    );
    assert!(
        present(&url, "ABCD2346").await,
        "the second eligible row waits for the next call"
    );

    assert_eq!(
        store.purge_device_grants(100).await.expect("a full purge"),
        3,
        "the remaining eligible rows go, denied and pending alike"
    );
    assert!(
        !present(&url, "ABCD2350").await,
        "a denied row two and a half hours past expiry is purged"
    );
    assert!(
        !present(&url, "ABCD2346").await,
        "two hours past expiry is purged"
    );
    assert!(
        !present(&url, "ABCD2349").await,
        "61 minutes past expiry is purged"
    );
    assert!(
        present(&url, "ABCD2347").await,
        "59 minutes past expiry is inside retention"
    );
    assert!(
        present(&url, "ABCD2348").await,
        "a live grant is never purged"
    );

    assert_eq!(
        store
            .purge_device_grants(100)
            .await
            .expect("a repeat purge"),
        0,
        "a repeat purge finds nothing new"
    );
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
    view_judges_expiry_fresh_at_the_exact_boundary,
);

// PostgreSQL decide and purge (issue #22 CP1 parity). Each case seeds and inspects rows through a pool on the
// same test schema, so a refusal is checked against the whole device and audit tables, not one outcome.

/// A PostgreSQL store and a pool on its test schema. `None` when `HATID_TEST_POSTGRES_URL` is unset.
async fn postgres_fixture() -> Option<(DynStore, sqlx::postgres::PgPool)> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL device tests: HATID_TEST_POSTGRES_URL is not set");
        return None;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect_with(options.clone())
        .await
        .expect("open a PostgreSQL pool on the test schema");
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options)
            .await
            .expect("open PostgreSQL store"),
    );
    Some((store, pool))
}

/// Every device row and every audit row, as text. A refusal or a repeat decision must leave both unchanged.
async fn pg_snapshot(pool: &sqlx::postgres::PgPool) -> Vec<String> {
    let mut rows: Vec<String> = sqlx::query_scalar(
        "SELECT row_to_json(d)::text FROM device_grants d ORDER BY device_code_hash",
    )
    .fetch_all(pool)
    .await
    .expect("device rows");
    rows.extend(
        sqlx::query_scalar::<_, String>(
            "SELECT row_to_json(a)::text FROM audit_events a ORDER BY id",
        )
        .fetch_all(pool)
        .await
        .expect("audit rows"),
    );
    rows
}

async fn pg_state_of(pool: &sqlx::postgres::PgPool, code: &str) -> String {
    sqlx::query_scalar("SELECT state FROM device_grants WHERE user_code_hash = $1")
        .bind(user_hash(code).as_str())
        .fetch_one(pool)
        .await
        .expect("the grant row")
}

async fn pg_present(pool: &sqlx::postgres::PgPool, code: &str) -> bool {
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM device_grants WHERE user_code_hash = $1")
            .bind(user_hash(code).as_str())
            .fetch_one(pool)
            .await
            .expect("count the grant row");
    rows == 1
}

/// Sets a grant's expiry relative to the store's clock. A raw fixture, not a wait.
async fn pg_expire(pool: &sqlx::postgres::PgPool, code: &str, offset: Duration) {
    sqlx::query("UPDATE device_grants SET expires_at = $1 WHERE user_code_hash = $2")
        .bind(now() + offset)
        .bind(user_hash(code).as_str())
        .execute(pool)
        .await
        .expect("set the expiry");
}

/// One decision on PostgreSQL. The generation is read now, as the confirmation page would have read it.
async fn pg_decide(
    store: &DynStore,
    pool: &sqlx::postgres::PgPool,
    tenant: &TenantId,
    user: &UserId,
    code: &str,
    session: &SecretHash,
    decision: DeviceDecision,
) -> DeviceDecisionOutcome {
    let generation: i64 = sqlx::query_scalar("SELECT access_generation FROM users WHERE id = $1")
        .bind(user.0)
        .fetch_one(pool)
        .await
        .expect("the user's generation");
    store
        .decide_device_grant(tenant, &user_hash(code), session, generation, decision)
        .await
        .expect("a decision is an outcome, not an error")
}

/// Approval stores the snapshot once. Every later decision is `NotPending` and changes no device or audit row.
async fn pg_approve_stores_the_snapshot_once(store: DynStore, pool: sqlx::postgres::PgPool) {
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "live").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    let approved = pg_decide(
        &store,
        &pool,
        &tenant,
        &user,
        "ABCD2345",
        &session,
        DeviceDecision::Approve,
    )
    .await;
    assert_eq!(
        approved,
        DeviceDecisionOutcome::Approved {
            granted_scope: REQUESTED.to_owned()
        }
    );
    assert_eq!(pg_state_of(&pool, "ABCD2345").await, "approved");
    let recorded_owner: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT approved_user_id FROM device_grants WHERE user_code_hash = $1")
            .bind(user_hash("ABCD2345").as_str())
            .fetch_one(&pool)
            .await
            .expect("the recorded owner");
    assert_eq!(
        recorded_owner,
        Some(user.0),
        "the approval records the session's owner"
    );
    let before = pg_snapshot(&pool).await;
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2345",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::NotPending,
        "a second approval is NotPending"
    );
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2345",
            &session,
            DeviceDecision::Deny
        )
        .await,
        DeviceDecisionOutcome::NotPending,
        "a denial after approval is NotPending"
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "a repeat decision changes no row and writes no audit row"
    );
}

/// A denial is terminal, needs no client grant, and records no approver. Approving afterwards is `NotPending`.
async fn pg_deny_is_terminal_and_needs_no_client_grant(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "live").await;
    pending(&store, &tenant, "ABCD2346", REQUESTED).await;
    rescope(
        &store,
        &tenant,
        &json!(["authorization_code", "refresh_token"]),
        &json!(["openid", "offline_access"]),
    )
    .await;
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2346",
            &session,
            DeviceDecision::Deny
        )
        .await,
        DeviceDecisionOutcome::Denied,
        "a denial survives the client losing the device grant"
    );
    assert_eq!(pg_state_of(&pool, "ABCD2346").await, "denied");
    let approver: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT approved_user_id FROM device_grants WHERE user_code_hash = $1")
            .bind(user_hash("ABCD2346").as_str())
            .fetch_one(&pool)
            .await
            .expect("the approver");
    assert_eq!(approver, None, "a denial records no approver");
    let before = pg_snapshot(&pool).await;
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2346",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::NotPending,
        "a denied grant cannot be approved"
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "the refused approval changes nothing"
    );
}

/// A revoked session, a disabled owner, and a generation the page did not show each refuse approval with no change.
async fn pg_stale_session_and_generation_refuse_approval(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, user) = fixture(&store).await;
    let revoked = live_session(&store, &tenant, &user, "revoked").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    sqlx::query("UPDATE sessions SET revoked_at = $1 WHERE id_hash = $2")
        .bind(now())
        .bind(revoked.as_str())
        .execute(&pool)
        .await
        .expect("revoke the session");
    let before = pg_snapshot(&pool).await;
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2345",
            &revoked,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::SessionChanged,
        "a revoked session refuses approval"
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "the refusal changes nothing"
    );

    let stale_generation: i64 =
        sqlx::query_scalar("SELECT access_generation FROM users WHERE id = $1")
            .bind(user.0)
            .fetch_one(&pool)
            .await
            .expect("the generation the page showed");
    sqlx::query("UPDATE users SET access_generation = access_generation + 1 WHERE id = $1")
        .bind(user.0)
        .execute(&pool)
        .await
        .expect("bump the generation");
    let live = live_session(&store, &tenant, &user, "fresh").await;
    assert_eq!(
        store
            .decide_device_grant(
                &tenant,
                &user_hash("ABCD2345"),
                &live,
                stale_generation,
                DeviceDecision::Approve
            )
            .await
            .expect("an outcome"),
        DeviceDecisionOutcome::SessionChanged,
        "an approval for a stale generation is refused"
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "the stale approval changes nothing"
    );

    sqlx::query("UPDATE users SET enabled = false WHERE id = $1")
        .bind(user.0)
        .execute(&pool)
        .await
        .expect("disable the owner");
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2345",
            &live,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::SessionChanged,
        "a disabled owner refuses approval"
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "the disabled-owner refusal changes nothing"
    );
    assert_eq!(pg_state_of(&pool, "ABCD2345").await, "pending");
}

/// A client that lost the device grant, or whose scope no longer covers the request, refuses approval with no change.
/// Restoring the registration lets the same grant be approved.
async fn pg_client_changes_refuse_approval_then_recover(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "live").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    rescope(
        &store,
        &tenant,
        &json!(["authorization_code", "refresh_token"]),
        &json!(["openid", "offline_access"]),
    )
    .await;
    let before = pg_snapshot(&pool).await;
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2345",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::ClientChanged,
        "a client without the device grant refuses approval"
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "the refusal changes nothing"
    );

    rescope(&store, &tenant, &full_grants(), &json!(["openid"])).await;
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2345",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::ScopeChanged,
        "a client that lost a requested scope refuses approval"
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "the scope refusal changes nothing"
    );

    rescope(
        &store,
        &tenant,
        &full_grants(),
        &json!(["openid", "offline_access"]),
    )
    .await;
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2345",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::Approved {
            granted_scope: REQUESTED.to_owned()
        },
        "the restored registration approves the displayed scope"
    );
}

/// Admin scope follows current membership and never widens. A request for hatid:admin is refused for a non-member;
/// joining the group does not add hatid:admin to a request that did not name it.
async fn pg_admin_scope_follows_current_membership(store: DynStore, pool: sqlx::postgres::PgPool) {
    let (tenant, user) = fixture(&store).await;
    rescope(
        &store,
        &tenant,
        &full_grants(),
        &json!(["openid", "offline_access", ADMIN]),
    )
    .await;
    let session = live_session(&store, &tenant, &user, "live").await;
    store
        .ensure_group(&tenant, hatid::ADMINS_GROUP)
        .await
        .expect("the admin group");
    let admin_request = "openid offline_access hatid:admin";
    pending(&store, &tenant, "ABCD2345", admin_request).await;
    let before = pg_snapshot(&pool).await;
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2345",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::ScopeChanged,
        "a non-member cannot approve a request that displays hatid:admin"
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "the refusal changes nothing"
    );

    sqlx::query(
        "INSERT INTO group_members (tenant_id, group_id, principal_id) \
         SELECT g.tenant_id, g.id, $1 FROM groups g WHERE g.tenant_id = $2 AND g.name = $3",
    )
    .bind(user.0)
    .bind(tenant.0)
    .bind(hatid::ADMINS_GROUP)
    .execute(&pool)
    .await
    .expect("join the admin group");
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2345",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::Approved {
            granted_scope: admin_request.to_owned()
        },
        "a current member approves the displayed admin scope"
    );
    pending(&store, &tenant, "ABCD2346", REQUESTED).await;
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2346",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::Approved {
            granted_scope: REQUESTED.to_owned()
        },
        "membership does not add hatid:admin to a request that did not name it"
    );
}

/// An unknown code, and another tenant's code, are `Unknown` and change nothing.
async fn pg_unknown_and_foreign_codes_change_nothing(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "live").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    let before = pg_snapshot(&pool).await;
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ZZZZ2345",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::Unknown,
        "an unknown code is Unknown"
    );
    let other = new_tenant(&store, "elsewhere").await;
    let other_user = new_user_in(&store, &other.id, "bob").await;
    let other_session = live_session(&store, &other.id, &other_user.id, "elsewhere").await;
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &other.id,
            &user,
            "ABCD2345",
            &other_session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::Unknown,
        "another tenant's code is Unknown"
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "neither refusal changes anything"
    );
    assert_eq!(pg_state_of(&pool, "ABCD2345").await, "pending");
}

/// A decision after expiry is `Expired`, whatever the decision, and changes nothing.
async fn pg_decisions_after_expiry_change_nothing(store: DynStore, pool: sqlx::postgres::PgPool) {
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "live").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    pg_expire(&pool, "ABCD2345", Duration::minutes(-1)).await;
    let before = pg_snapshot(&pool).await;
    for decision in [DeviceDecision::Approve, DeviceDecision::Deny] {
        assert_eq!(
            pg_decide(
                &store, &pool, &tenant, &user, "ABCD2345", &session, decision
            )
            .await,
            DeviceDecisionOutcome::Expired,
            "a decision after expiry is Expired"
        );
    }
    assert!(
        pg_snapshot(&pool).await == before,
        "the expired grant is unchanged"
    );
}

/// Approve and deny race on one pending grant, from several connections. Exactly one decision wins and the row
/// holds that winner. Every other decision is `NotPending`.
async fn pg_concurrent_decisions_have_one_winner(store: DynStore, pool: sqlx::postgres::PgPool) {
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "live").await;
    let generation: i64 = sqlx::query_scalar("SELECT access_generation FROM users WHERE id = $1")
        .bind(user.0)
        .fetch_one(&pool)
        .await
        .expect("the generation");
    for code in ["ABCD2345", "ABCD2346", "ABCD2347", "ABCD2348"] {
        pending(&store, &tenant, code, REQUESTED).await;
        let hash = user_hash(code);
        let (a, b, c) = tokio::join!(
            store.decide_device_grant(
                &tenant,
                &hash,
                &session,
                generation,
                DeviceDecision::Approve
            ),
            store.decide_device_grant(&tenant, &hash, &session, generation, DeviceDecision::Deny),
            store.decide_device_grant(
                &tenant,
                &hash,
                &session,
                generation,
                DeviceDecision::Approve
            ),
        );
        let outcomes = [
            a.expect("an outcome"),
            b.expect("an outcome"),
            c.expect("an outcome"),
        ];
        let winners = outcomes
            .iter()
            .filter(|outcome| {
                matches!(
                    outcome,
                    DeviceDecisionOutcome::Approved { .. } | DeviceDecisionOutcome::Denied
                )
            })
            .count();
        assert_eq!(winners, 1, "exactly one decision wins for the code");
        let state = pg_state_of(&pool, code).await;
        let winner_is_approve = outcomes
            .iter()
            .any(|outcome| matches!(outcome, DeviceDecisionOutcome::Approved { .. }));
        assert_eq!(
            state,
            if winner_is_approve {
                "approved"
            } else {
                "denied"
            },
            "the row holds the winning decision"
        );
    }
}

/// Purge is bounded, oldest first, and keeps the one-hour retention window on PostgreSQL, as on SQLite.
async fn pg_purge_is_bounded_oldest_first_and_keeps_the_retention_window(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, user) = fixture(&store).await;
    for code in [
        "ABCD2345", "ABCD2346", "ABCD2347", "ABCD2348", "ABCD2349", "ABCD2350",
    ] {
        pending(&store, &tenant, code, REQUESTED).await;
    }
    let session = live_session(&store, &tenant, &user, "live").await;
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2350",
            &session,
            DeviceDecision::Deny
        )
        .await,
        DeviceDecisionOutcome::Denied,
        "the fixture is denied"
    );
    for (code, offset) in [
        ("ABCD2345", Duration::hours(-3)),
        ("ABCD2346", Duration::hours(-2)),
        ("ABCD2347", Duration::minutes(-59)),
        ("ABCD2348", Duration::hours(1)),
        ("ABCD2349", Duration::minutes(-61)),
        ("ABCD2350", Duration::minutes(-150)),
    ] {
        pg_expire(&pool, code, offset).await;
    }
    let before = pg_snapshot(&pool).await;
    assert_eq!(
        store
            .purge_device_grants(0)
            .await
            .expect("a zero-limit purge"),
        0,
        "a zero limit deletes nothing"
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "a zero limit writes nothing"
    );

    assert_eq!(
        store.purge_device_grants(1).await.expect("a one-row purge"),
        1,
        "the limit caps the delete"
    );
    assert!(
        !pg_present(&pool, "ABCD2345").await,
        "the oldest eligible row goes first"
    );
    assert!(
        pg_present(&pool, "ABCD2346").await,
        "the second eligible row waits for the next call"
    );

    assert_eq!(
        store.purge_device_grants(100).await.expect("a full purge"),
        3,
        "the remaining eligible rows go"
    );
    assert!(
        !pg_present(&pool, "ABCD2350").await,
        "a denied row two and a half hours past expiry is purged"
    );
    assert!(
        !pg_present(&pool, "ABCD2349").await,
        "61 minutes past expiry is purged"
    );
    assert!(
        pg_present(&pool, "ABCD2347").await,
        "59 minutes past expiry is inside retention"
    );
    assert!(
        pg_present(&pool, "ABCD2348").await,
        "a live grant is never purged"
    );
    assert_eq!(
        store
            .purge_device_grants(100)
            .await
            .expect("a repeat purge"),
        0,
        "a repeat purge finds nothing new"
    );
}

/// A row another transaction holds is skipped, not waited for, so purge cannot deadlock with a decision or poll.
/// Once that transaction ends, the row is purged by the next call.
async fn pg_purge_skips_rows_locked_elsewhere(store: DynStore, pool: sqlx::postgres::PgPool) {
    let (tenant, _user) = fixture(&store).await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    pending(&store, &tenant, "ABCD2346", REQUESTED).await;
    pg_expire(&pool, "ABCD2345", Duration::hours(-2)).await;
    pg_expire(&pool, "ABCD2346", Duration::hours(-2)).await;
    let mut holder = pool.begin().await.expect("a holding transaction");
    sqlx::query("SELECT 1 FROM device_grants WHERE user_code_hash = $1 FOR UPDATE")
        .bind(user_hash("ABCD2345").as_str())
        .fetch_one(&mut *holder)
        .await
        .expect("hold the row lock");
    let purged = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        store.purge_device_grants(100),
    )
    .await
    .expect("purge must not wait for a locked row")
    .expect("a purge");
    assert_eq!(purged, 1, "only the unlocked eligible row is purged");
    assert!(
        pg_present(&pool, "ABCD2345").await,
        "the locked row is kept for now"
    );
    holder.commit().await.expect("release the holder");
    assert_eq!(
        store
            .purge_device_grants(100)
            .await
            .expect("a second purge"),
        1,
        "the released row is purged"
    );
    assert!(!pg_present(&pool, "ABCD2345").await);
}

macro_rules! postgres_device_state_cases {
    ($($name:ident),+ $(,)?) => {
        mod postgres_state {
            $(
                #[tokio::test]
                async fn $name() {
                    let Some((store, pool)) = super::postgres_fixture().await else {
                        return;
                    };
                    super::$name(store, pool).await;
                }
            )+
        }
    };
}

postgres_device_state_cases!(
    pg_approve_stores_the_snapshot_once,
    pg_deny_is_terminal_and_needs_no_client_grant,
    pg_stale_session_and_generation_refuse_approval,
    pg_client_changes_refuse_approval_then_recover,
    pg_admin_scope_follows_current_membership,
    pg_unknown_and_foreign_codes_change_nothing,
    pg_decisions_after_expiry_change_nothing,
    pg_concurrent_decisions_have_one_winner,
    pg_purge_is_bounded_oldest_first_and_keeps_the_retention_window,
    pg_purge_skips_rows_locked_elsewhere,
    pg_pending_polls_slow_down_then_pend,
    pg_slow_down_is_cumulative_and_capped_at_120,
    pg_denied_poll_is_access_denied_until_expiry,
    pg_another_clients_poll_is_invalid_grant_and_changes_nothing,
    pg_approved_poll_without_proof_retries_and_writes_nothing,
    pg_proof_issues_once_with_successor_audit_and_no_replay,
    pg_wrong_proof_is_refused_and_spends_nothing,
    pg_successor_mismatch_and_failed_insert_roll_back,
    pg_successor_that_does_not_bind_the_grant_is_refused,
    pg_peek_is_some_only_for_a_live_approval_and_never_writes,
    pg_invalidated_after_peek_refuses_at_poll_and_spends_nothing,
    pg_concurrent_polls_with_proof_issue_once,
    pg_poll_waits_for_a_held_user_lock_then_issues,
    pg_future_start_refused_for_requested_scope,
    pg_future_start_refused_for_plain_openid,
    pg_rotated_confidential_secret_refuses_the_old_and_admits_the_new,
    pg_client_deleted_cascades_and_its_poll_is_invalid_grant,
    pg_poll_from_another_tenant_is_invalid_grant_and_writes_nothing,
    pg_admin_membership_lost_after_approval_is_invalid_scope,
    pg_peek_before_approval_then_blind_poll_retries_then_issues_with_proof,
);

// PostgreSQL peek and proof-gated poll (issue #22 CP1 parity, reviewer P1 and the 25.1 advice). The same contract as
// the SQLite cases above, under READ COMMITTED with explicit locks. Refusals are checked against the whole device and
// audit tables, and the issue against the refresh table as well.

/// A tenant with its own slug, so one test can hold several approvals. Registers the device client and the other one.
async fn pg_tenant(store: &DynStore, slug: &str) -> (TenantId, UserId) {
    let tenant = new_tenant(store, slug).await;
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

/// A pending grant for `code` in a fresh tenant, approved by a live session. Returns what the poll cases need.
async fn pg_approved(
    store: &DynStore,
    pool: &sqlx::postgres::PgPool,
    slug: &str,
    code: &str,
    requested: &str,
) -> (TenantId, UserId, SecretHash, OffsetDateTime, String) {
    let (tenant, user) = pg_tenant(store, slug).await;
    let (session, created) =
        live_session_at(store, &tenant, &user, &format!("approver-{slug}")).await;
    pending(store, &tenant, code, requested).await;
    let granted = match pg_decide(
        store,
        pool,
        &tenant,
        &user,
        code,
        &session,
        DeviceDecision::Approve,
    )
    .await
    {
        DeviceDecisionOutcome::Approved { granted_scope } => granted_scope,
        other => panic!("expected the approval to succeed, got {other:?}"),
    };
    (tenant, user, session, created, granted)
}

/// One poll for `code` as `client`, presenting `expected` as its proof and `successor` as the refresh row to store.
async fn pg_poll(
    store: &DynStore,
    tenant: &TenantId,
    code: &str,
    client: &'static str,
    expected: Option<DeviceIssue>,
    successor: Option<RefreshTokenRow>,
) -> Result<DevicePoll, StoreError> {
    store
        .poll_device_grant(
            tenant,
            &device_code_hash(&device_of(code)),
            client_check(client),
            expected,
            successor,
        )
        .await
}

/// One peek for `code` as `client`.
async fn pg_peek(
    store: &DynStore,
    tenant: &TenantId,
    code: &str,
    client: &'static str,
) -> Result<Option<DeviceIssue>, StoreError> {
    store
        .peek_approved_device_grant(
            tenant,
            &device_code_hash(&device_of(code)),
            client_check(client),
        )
        .await
}

/// The proof a peek gives for an approved `code`, as the device client. Panics when there is none.
async fn pg_proof(store: &DynStore, tenant: &TenantId, code: &str) -> DeviceIssue {
    pg_peek(store, tenant, code, APP)
        .await
        .expect("a peek is an outcome")
        .expect("an approved grant has a proof")
}

/// The stored polling interval and next poll time of the grant for `code`.
async fn pg_schedule(pool: &sqlx::postgres::PgPool, code: &str) -> (i32, OffsetDateTime) {
    sqlx::query_as(
        "SELECT interval_secs, next_poll_at FROM device_grants WHERE user_code_hash = $1",
    )
    .bind(user_hash(code).as_str())
    .fetch_one(pool)
    .await
    .expect("the grant row")
}

/// Moves the next poll time of `code`, as a fixture. No sleep is used.
async fn pg_set_next_poll(pool: &sqlx::postgres::PgPool, code: &str, at: OffsetDateTime) {
    sqlx::query("UPDATE device_grants SET next_poll_at = $1 WHERE user_code_hash = $2")
        .bind(at)
        .bind(user_hash(code).as_str())
        .execute(pool)
        .await
        .expect("set the poll time");
}

async fn pg_count(pool: &sqlx::postgres::PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .expect("a count")
}

async fn pg_audit_count(pool: &sqlx::postgres::PgPool, action: &'static str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = $1")
        .bind(action)
        .fetch_one(pool)
        .await
        .expect("the audit count")
}

/// Writes a refresh row directly, to make a successor's hash collide. A fixture, not a store path.
async fn pg_insert_refresh(pool: &sqlx::postgres::PgPool, token: &RefreshTokenRow) {
    sqlx::query(
        "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, family_id, scope, \
         auth_time, expires_at, revoked_at, session_public_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(token.token_hash.as_str())
    .bind(token.tenant_id.0)
    .bind(&token.client_id)
    .bind(token.user_id.0)
    .bind(&token.family_id)
    .bind(&token.scope)
    .bind(token.auth_time)
    .bind(token.expires_at)
    .bind(token.revoked_at)
    .bind(None::<uuid::Uuid>)
    .execute(pool)
    .await
    .expect("insert the refresh row");
}

/// Pending polls: a too-fast poll slows down by one step and stores the schedule; an on-time poll is pending.
/// Neither changes the state.
async fn pg_pending_polls_slow_down_then_pend(store: DynStore, pool: sqlx::postgres::PgPool) {
    let (tenant, _user) = fixture(&store).await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    assert_eq!(
        pg_poll(&store, &tenant, "ABCD2345", APP, None, None)
            .await
            .expect("a poll is an outcome"),
        DevicePoll::SlowDown { interval_secs: 15 },
        "the first poll is inside the 10 s gap"
    );
    assert_eq!(
        pg_schedule(&pool, "ABCD2345").await.0,
        15,
        "the slowed interval is stored"
    );
    pg_set_next_poll(&pool, "ABCD2345", now() - Duration::seconds(1)).await;
    assert_eq!(
        pg_poll(&store, &tenant, "ABCD2345", APP, None, None)
            .await
            .expect("a poll is an outcome"),
        DevicePoll::Pending { interval_secs: 15 },
        "an on-time poll is pending at the current interval"
    );
    let (interval, next) = pg_schedule(&pool, "ABCD2345").await;
    assert_eq!(interval, 15);
    assert!(
        next > now(),
        "the next poll time comes from the clock under the lock"
    );
    assert_eq!(pg_state_of(&pool, "ABCD2345").await, "pending");
}

/// Each too-fast poll adds one step, cumulatively, and the interval stops at the maximum.
async fn pg_slow_down_is_cumulative_and_capped_at_120(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, _user) = fixture(&store).await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    for step in 1..=24_u32 {
        let expected =
            (DEVICE_INTERVAL_SECS + DEVICE_INTERVAL_STEP_SECS * step).min(DEVICE_MAX_INTERVAL_SECS);
        assert_eq!(
            pg_poll(&store, &tenant, "ABCD2345", APP, None, None)
                .await
                .expect("a poll is an outcome"),
            DevicePoll::SlowDown {
                interval_secs: expected
            },
            "too-fast poll {step}"
        );
    }
    assert_eq!(pg_schedule(&pool, "ABCD2345").await.0, 120);
}

/// A denial answers `AccessDenied` on every poll until expiry, and then `ExpiredToken`.
async fn pg_denied_poll_is_access_denied_until_expiry(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "denier").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2345",
            &session,
            DeviceDecision::Deny
        )
        .await,
        DeviceDecisionOutcome::Denied
    );
    for _ in 0..2 {
        assert_eq!(
            pg_poll(&store, &tenant, "ABCD2345", APP, None, None)
                .await
                .expect("a poll is an outcome"),
            DevicePoll::AccessDenied
        );
    }
    pg_expire(&pool, "ABCD2345", Duration::seconds(-1)).await;
    assert_eq!(
        pg_poll(&store, &tenant, "ABCD2345", APP, None, None)
            .await
            .expect("a poll is an outcome"),
        DevicePoll::ExpiredToken,
        "expiry is judged before the denial"
    );
}

/// Another client's poll is `InvalidGrant` and writes nothing, pending or approved.
async fn pg_another_clients_poll_is_invalid_grant_and_changes_nothing(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, _user) = fixture(&store).await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    let before = pg_snapshot(&pool).await;
    assert_eq!(
        pg_poll(&store, &tenant, "ABCD2345", OTHER, None, None)
            .await
            .expect("a poll is an outcome"),
        DevicePoll::InvalidGrant
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "a pending foreign poll writes nothing"
    );
    let (tenant, _user, _session, _created, _granted) =
        pg_approved(&store, &pool, "foreign", "BCDE2346", REQUESTED).await;
    let proof = pg_proof(&store, &tenant, "BCDE2346").await;
    let before = pg_snapshot(&pool).await;
    assert_eq!(
        pg_poll(&store, &tenant, "BCDE2346", OTHER, Some(proof), None)
            .await
            .expect("a poll is an outcome"),
        DevicePoll::InvalidGrant
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "a foreign poll of an approval writes nothing"
    );
    assert_eq!(pg_state_of(&pool, "BCDE2346").await, "approved");
}

/// No proof: an approved grant answers `Retry`, whatever its scope, and nothing is written.
async fn pg_approved_poll_without_proof_retries_and_writes_nothing(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    for (slug, code, requested) in [
        ("offline", "ABCD2345", REQUESTED),
        ("plain", "BCDE2346", "openid"),
    ] {
        let (tenant, _user, _session, _created, _granted) =
            pg_approved(&store, &pool, slug, code, requested).await;
        let before = pg_snapshot(&pool).await;
        assert_eq!(
            pg_poll(&store, &tenant, code, APP, None, None)
                .await
                .expect("a poll is an outcome"),
            DevicePoll::Retry,
            "{requested}: no proof, nothing spent"
        );
        assert!(
            pg_snapshot(&pool).await == before,
            "{requested}: a retry writes nothing"
        );
        assert_eq!(pg_state_of(&pool, code).await, "approved");
    }
}

/// With the peeked proof and the successor, the grant issues once: consumed, one linked refresh row, one
/// `token.issued`. A replay with another successor is `InvalidGrant`, and the first family is not revoked.
async fn pg_proof_issues_once_with_successor_audit_and_no_replay(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, user, _session, created, granted) =
        pg_approved(&store, &pool, "issue", "ABCD2345", REQUESTED).await;
    let proof = pg_proof(&store, &tenant, "ABCD2345").await;
    let token = successor(&tenant, &user, &granted, created, "issue");
    let outcome = pg_poll(
        &store,
        &tenant,
        "ABCD2345",
        APP,
        Some(proof.clone()),
        Some(token),
    )
    .await
    .expect("a poll is an outcome");
    let DevicePoll::Issued(issue) = outcome else {
        panic!("expected Issued, got {outcome:?}");
    };
    assert_eq!(issue, proof, "the issue is exactly the peeked proof");
    assert_eq!(pg_state_of(&pool, "ABCD2345").await, "consumed");
    assert_eq!(
        pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await,
        1
    );
    assert_eq!(pg_audit_count(&pool, "token.issued").await, 1);
    let link: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT session_public_id FROM refresh_tokens")
            .fetch_one(&pool)
            .await
            .expect("the successor row");
    assert!(
        link == Some(issue.session_public_id),
        "linked to the approving session"
    );
    let replay = successor(&tenant, &user, &granted, created, "replay");
    assert_eq!(
        pg_poll(&store, &tenant, "ABCD2345", APP, Some(proof), Some(replay))
            .await
            .expect("a poll is an outcome"),
        DevicePoll::InvalidGrant,
        "a replay is refused"
    );
    assert_eq!(
        pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await,
        1,
        "no second row"
    );
    assert_eq!(
        pg_audit_count(&pool, "token.issued").await,
        1,
        "no second issue"
    );
    let live: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NULL FROM refresh_tokens WHERE family_id = 'family-issue'",
    )
    .fetch_one(&pool)
    .await
    .expect("the first family");
    assert!(live, "a replay revokes nothing");
}

/// A proof that differs from the approval snapshot in any field is `DEVICE_PROOF_MISMATCH`, and spends nothing.
async fn pg_wrong_proof_is_refused_and_spends_nothing(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, user, _session, created, granted) =
        pg_approved(&store, &pool, "wrong", "ABCD2345", REQUESTED).await;
    let proof = pg_proof(&store, &tenant, "ABCD2345").await;
    let before = pg_snapshot(&pool).await;
    let wrong = [
        DeviceIssue {
            generation: proof.generation + 1,
            ..proof.clone()
        },
        DeviceIssue {
            scope: "openid".to_owned(),
            ..proof.clone()
        },
        DeviceIssue {
            session_public_id: uuid::Uuid::new_v4(),
            ..proof.clone()
        },
    ];
    for presented in wrong {
        let token = successor(&tenant, &user, &granted, created, "wrong");
        let err = pg_poll(
            &store,
            &tenant,
            "ABCD2345",
            APP,
            Some(presented),
            Some(token),
        )
        .await
        .expect_err("a mismatched proof is refused");
        assert_conflict(&err, DEVICE_PROOF_MISMATCH);
    }
    assert!(
        pg_snapshot(&pool).await == before,
        "a refused proof writes nothing"
    );
    assert_eq!(pg_state_of(&pool, "ABCD2345").await, "approved");
}

/// A successor binds the grant it issues: client, owner, granted scope, auth time, an unrevoked row, and an unexpired
/// one. Each variant below changes one bound field, or the revocation or expiry, and is refused as
/// `DEVICE_SUCCESSOR_MISMATCH`, with the device, refresh and audit state unchanged.
async fn pg_successor_that_does_not_bind_the_grant_is_refused(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, user, _session, created, granted) =
        pg_approved(&store, &pool, "binds", "ABCD2345", REQUESTED).await;
    let proof = pg_proof(&store, &tenant, "ABCD2345").await;
    let other = new_user_in(&store, &tenant, "mallory").await.id;
    let bound = successor(&tenant, &user, &granted, created, "bind-ok");
    let variants: [(&str, RefreshTokenRow); 7] = [
        (
            "scope",
            successor(&tenant, &user, "openid", created, "bind-scope"),
        ),
        (
            "owner",
            successor(&tenant, &other, &granted, created, "bind-owner"),
        ),
        (
            "auth time",
            successor(
                &tenant,
                &user,
                &granted,
                created + Duration::seconds(1),
                "bind-time",
            ),
        ),
        ("client", {
            let mut token = bound.clone();
            token.client_id = OTHER.to_owned();
            token
        }),
        ("revoked", {
            let mut token = bound.clone();
            token.revoked_at = Some(now());
            token
        }),
        ("expired", {
            let mut token = bound.clone();
            token.expires_at = now() - Duration::seconds(1);
            token
        }),
        ("tenant", {
            let mut token = bound.clone();
            token.tenant_id = TenantId(Uuid::new_v4());
            token
        }),
    ];
    for (field, token) in variants {
        let before = pg_snapshot(&pool).await;
        let err = pg_poll(
            &store,
            &tenant,
            "ABCD2345",
            APP,
            Some(proof.clone()),
            Some(token),
        )
        .await
        .expect_err("a successor that does not bind the grant is refused");
        assert_conflict(&err, DEVICE_SUCCESSOR_MISMATCH);
        assert!(
            pg_snapshot(&pool).await == before,
            "{field}: a refused successor writes nothing"
        );
        assert_eq!(pg_state_of(&pool, "ABCD2345").await, "approved");
        assert_eq!(
            pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await,
            0,
            "{field}: no refresh row"
        );
    }
    // The bound successor still issues, so the refusals above came from the fields, not from the proof.
    let outcome = pg_poll(&store, &tenant, "ABCD2345", APP, Some(proof), Some(bound))
        .await
        .expect("the bound successor is an outcome");
    assert!(matches!(outcome, DevicePoll::Issued(_)), "got {outcome:?}");
}

/// A grant with `offline_access` needs its successor: a proof without one is a contract error, and a successor whose
/// hash is already stored rolls the whole issue back, leaving the grant approved with no audit row.
async fn pg_successor_mismatch_and_failed_insert_roll_back(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, user, _session, created, granted) =
        pg_approved(&store, &pool, "succ", "ABCD2345", REQUESTED).await;
    let proof = pg_proof(&store, &tenant, "ABCD2345").await;
    let before = pg_snapshot(&pool).await;
    let err = pg_poll(&store, &tenant, "ABCD2345", APP, Some(proof.clone()), None)
        .await
        .expect_err("a missing successor is refused");
    assert_conflict(&err, DEVICE_SUCCESSOR_MISMATCH);
    assert!(
        pg_snapshot(&pool).await == before,
        "a contract error writes nothing"
    );
    let stored = successor(&tenant, &user, &granted, created, "dup");
    pg_insert_refresh(&pool, &stored).await;
    let colliding = successor(&tenant, &user, &granted, created, "dup");
    let err = pg_poll(
        &store,
        &tenant,
        "ABCD2345",
        APP,
        Some(proof),
        Some(colliding),
    )
    .await
    .expect_err("a duplicate successor cannot be stored");
    assert!(matches!(err, StoreError::Db(_)), "got {err:?}");
    assert_eq!(
        pg_state_of(&pool, "ABCD2345").await,
        "approved",
        "the issue rolled back"
    );
    assert_eq!(pg_audit_count(&pool, "token.issued").await, 0);
    assert_eq!(
        pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await,
        1,
        "only the stored row"
    );
}

/// A peek is `Some` only for a live approval and only for the device client. It writes nothing.
async fn pg_peek_is_some_only_for_a_live_approval_and_never_writes(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, user) = fixture(&store).await;
    let session = live_session(&store, &tenant, &user, "peeker").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    let before = pg_snapshot(&pool).await;
    assert_eq!(
        pg_peek(&store, &tenant, "ABCD2345", APP)
            .await
            .expect("a peek is an outcome"),
        None,
        "pending is not approved"
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "the database snapshot is unchanged"
    );
    assert!(matches!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            "ABCD2345",
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::Approved { .. }
    ));
    let before = pg_snapshot(&pool).await;
    let issue = pg_peek(&store, &tenant, "ABCD2345", APP)
        .await
        .expect("a peek is an outcome")
        .expect("an approved grant is visible to its client");
    assert_eq!(issue.scope, REQUESTED);
    assert_eq!(
        pg_peek(&store, &tenant, "ABCD2345", OTHER)
            .await
            .expect("a peek is an outcome"),
        None,
        "another client sees nothing"
    );
    assert!(pg_snapshot(&pool).await == before, "peeks write nothing");
    assert_eq!(pg_state_of(&pool, "ABCD2345").await, "approved");
}

/// §27 red fixture, PostgreSQL: the same backwards clock step as the SQLite case. The approving session and the stored
/// `auth_time` move together past the store's clock. Peek is `None`, a poll with the earlier proof is `AccessDenied`,
/// nothing is written, and decide refuses the same session for a fresh grant.
async fn pg_future_start_refuses_peek_and_poll(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
    slug: &str,
    requested: &str,
    code: &str,
) {
    let (tenant, user, session, _created, granted) =
        pg_approved(&store, &pool, slug, code, requested).await;
    let proof = pg_proof(&store, &tenant, code).await;
    let start = now() + Duration::minutes(30);
    sqlx::query("UPDATE sessions SET created_at = $1, expires_at = $2 WHERE id_hash = $3")
        .bind(start)
        .bind(start + Duration::hours(1))
        .bind(session.as_str())
        .execute(&pool)
        .await
        .expect("move the session start past the clock");
    sqlx::query("UPDATE device_grants SET approved_auth_time = $1 WHERE user_code_hash = $2")
        .bind(start)
        .bind(user_hash(code).as_str())
        .execute(&pool)
        .await
        .expect("move the stored auth_time with it");
    let before = pg_snapshot(&pool).await;
    let refresh_before = pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await;
    assert_eq!(
        pg_peek(&store, &tenant, code, APP)
            .await
            .expect("a peek is an outcome"),
        None,
        "a session that has not begun approves nothing"
    );
    let refused = pg_poll(
        &store,
        &tenant,
        code,
        APP,
        Some(proof),
        Some(successor(
            &tenant,
            &user,
            &granted,
            start,
            "pg-future-start",
        )),
    )
    .await
    .expect("a poll is an outcome");
    assert!(
        matches!(refused, DevicePoll::AccessDenied),
        "expected AccessDenied, got {refused:?}"
    );
    assert!(
        pg_snapshot(&pool).await == before,
        "a refused poll writes nothing"
    );
    assert_eq!(
        pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await,
        refresh_before
    );
    assert_eq!(pg_state_of(&pool, code).await, "approved");
    pending(&store, &tenant, "CDEF2347", requested).await;
    assert!(
        !matches!(
            pg_decide(
                &store,
                &pool,
                &tenant,
                &user,
                "CDEF2347",
                &session,
                DeviceDecision::Approve
            )
            .await,
            DeviceDecisionOutcome::Approved { .. }
        ),
        "decide already refuses a session that has not begun"
    );
}

async fn pg_future_start_refused_for_requested_scope(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    pg_future_start_refuses_peek_and_poll(store, pool, "future-a", REQUESTED, "ABCD2345").await;
}

async fn pg_future_start_refused_for_plain_openid(store: DynStore, pool: sqlx::postgres::PgPool) {
    pg_future_start_refuses_peek_and_poll(store, pool, "future-b", "openid", "BCDE2346").await;
}

/// The device and audit rows and the refresh count, as one value, for the PostgreSQL "writes nothing" checks.
async fn pg_writes(pool: &sqlx::postgres::PgPool) -> (Vec<String>, i64) {
    (
        pg_snapshot(pool).await,
        pg_count(pool, "SELECT count(*) FROM refresh_tokens").await,
    )
}

/// S-rotation (fidelity), PostgreSQL: the SQLite case on the same contract. The rotation is the audited method.
async fn pg_rotated_confidential_secret_refuses_the_old_and_admits_the_new(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let code = "ABCD2345";
    let (tenant, user) = fixture(&store).await;
    let old = SecretHash::of("hatid:test-client-secret:before");
    let new = SecretHash::of("hatid:test-client-secret:after");
    store
        .upsert_client(&tenant, confidential_row(&old))
        .await
        .expect("register the confidential device client");
    let session = live_session(&store, &tenant, &user, "pg-rotator").await;
    store
        .create_device_grant(
            &tenant,
            NewDeviceGrant {
                device_code_hash: device_code_hash(&device_of(code)),
                user_code_hash: user_hash(code),
                client: presenting(Some(old.as_str())),
                requested_scope: REQUESTED.to_owned(),
            },
        )
        .await
        .expect("create the pending grant");
    assert_eq!(
        pg_decide(
            &store,
            &pool,
            &tenant,
            &user,
            code,
            &session,
            DeviceDecision::Approve
        )
        .await,
        DeviceDecisionOutcome::Approved {
            granted_scope: REQUESTED.to_owned()
        }
    );
    let proof = peek_as(&store, &tenant, code, Some(old.as_str()))
        .await
        .expect("a peek is an outcome")
        .expect("the old secret sees its approval before rotation");
    store
        .rotate_client_secret_audited(
            &tenant,
            APP,
            &new,
            device_audit(&user, "client.secret.rotate"),
        )
        .await
        .expect("rotate the device client's secret");
    let before = pg_writes(&pool).await;
    assert_eq!(
        peek_as(&store, &tenant, code, Some(old.as_str()))
            .await
            .expect("a peek is an outcome"),
        None,
        "the rotated-away secret sees nothing"
    );
    let token = successor(&tenant, &user, REQUESTED, proof.auth_time, "pg-old-secret");
    assert_eq!(
        poll_as(
            &store,
            &tenant,
            code,
            Some(old.as_str()),
            Some(proof.clone()),
            Some(token)
        )
        .await
        .expect("a poll is an outcome"),
        DevicePoll::ClientRefused
    );
    assert!(
        pg_writes(&pool).await == before,
        "a refused secret writes nothing"
    );
    assert_eq!(pg_state_of(&pool, code).await, "approved");
    let fresh = peek_as(&store, &tenant, code, Some(new.as_str()))
        .await
        .expect("a peek is an outcome")
        .expect("the new secret admits the same approval");
    assert_eq!(fresh, proof, "the approval snapshot is unchanged");
    let token = successor(&tenant, &user, REQUESTED, fresh.auth_time, "pg-new-secret");
    assert_eq!(
        poll_as(
            &store,
            &tenant,
            code,
            Some(new.as_str()),
            Some(fresh.clone()),
            Some(token)
        )
        .await
        .expect("a poll is an outcome"),
        DevicePoll::Issued(fresh)
    );
    assert_eq!(pg_state_of(&pool, code).await, "consumed");
}

/// S25, PostgreSQL: the audited client deletion cascades to the grant. The earlier proof polls as `InvalidGrant`.
async fn pg_client_deleted_cascades_and_its_poll_is_invalid_grant(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let code = "ABCD2345";
    let (tenant, user, _session, created, granted) =
        pg_approved(&store, &pool, "pg-deleted", code, REQUESTED).await;
    let proof = pg_proof(&store, &tenant, code).await;
    store
        .delete_client_audited(&tenant, APP, device_audit(&user, "client.delete"))
        .await
        .expect("delete the device client");
    assert_eq!(
        pg_count(&pool, "SELECT count(*) FROM device_grants").await,
        0,
        "the client's grants cascade with it"
    );
    let before = pg_writes(&pool).await;
    assert_eq!(
        pg_peek(&store, &tenant, code, APP)
            .await
            .expect("a peek is an outcome"),
        None,
        "a deleted client sees nothing"
    );
    let token = successor(&tenant, &user, &granted, created, "pg-deleted");
    assert_eq!(
        pg_poll(&store, &tenant, code, APP, Some(proof), Some(token))
            .await
            .expect("a poll is an outcome"),
        DevicePoll::InvalidGrant
    );
    assert!(
        pg_writes(&pool).await == before,
        "the refusal writes nothing"
    );
}

/// S27 at poll, PostgreSQL: a poll for another tenant holds no grant of this one, even with the same client registered.
async fn pg_poll_from_another_tenant_is_invalid_grant_and_writes_nothing(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let code = "ABCD2345";
    let (tenant, user, _session, created, granted) =
        pg_approved(&store, &pool, "pg-home", code, REQUESTED).await;
    let proof = pg_proof(&store, &tenant, code).await;
    let elsewhere = new_tenant(&store, "pg-elsewhere").await.id;
    store
        .upsert_client(&elsewhere, app_row(APP, "Device App", &full_grants()))
        .await
        .expect("register the same client in the other tenant");
    let before = pg_writes(&pool).await;
    assert_eq!(
        pg_peek(&store, &elsewhere, code, APP)
            .await
            .expect("a peek is an outcome"),
        None,
        "another tenant sees nothing"
    );
    let token = successor(&tenant, &user, &granted, created, "pg-cross-tenant");
    assert_eq!(
        pg_poll(&store, &elsewhere, code, APP, Some(proof), Some(token))
            .await
            .expect("a poll is an outcome"),
        DevicePoll::InvalidGrant
    );
    assert!(
        pg_writes(&pool).await == before,
        "the foreign poll writes nothing"
    );
    assert_eq!(pg_state_of(&pool, code).await, "approved");
}

/// S26 at poll, PostgreSQL: the approver loses `hatid-admins` after approving `hatid:admin`. Peek is `None`, and the
/// poll is `InvalidScope`, never a narrowed token (amended policy A3). Nothing is written.
async fn pg_admin_membership_lost_after_approval_is_invalid_scope(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let code = "ABCD2345";
    let (tenant, user) = pg_tenant(&store, "pg-admin-lost").await;
    rescope(
        &store,
        &tenant,
        &full_grants(),
        &json!(["openid", "offline_access", ADMIN]),
    )
    .await;
    let root = new_user_in(&store, &tenant, "root").await;
    let group = store
        .ensure_group(&tenant, hatid::ADMINS_GROUP)
        .await
        .expect("the admin group");
    store
        .add_member(&group, &user)
        .await
        .expect("make the approver an administrator");
    store
        .add_member(&group, &root.id)
        .await
        .expect("a second administrator");
    let session = live_session(&store, &tenant, &user, "pg-admin-approver").await;
    let requested = "openid offline_access hatid:admin";
    pending(&store, &tenant, code, requested).await;
    let granted = match pg_decide(
        &store,
        &pool,
        &tenant,
        &user,
        code,
        &session,
        DeviceDecision::Approve,
    )
    .await
    {
        DeviceDecisionOutcome::Approved { granted_scope } => granted_scope,
        other => panic!("expected the approval to succeed, got {other:?}"),
    };
    let proof = pg_proof(&store, &tenant, code).await;
    store
        .set_membership_audited(
            &tenant,
            &group,
            &user,
            false,
            &admin_authority(&root.id),
            device_audit(&root.id, "group.member.remove"),
        )
        .await
        .expect("remove the approver from hatid-admins");
    let before = pg_writes(&pool).await;
    assert_eq!(
        pg_peek(&store, &tenant, code, APP)
            .await
            .expect("a peek is an outcome"),
        None,
        "a lost administrator scope approves nothing"
    );
    let token = successor(&tenant, &user, &granted, proof.auth_time, "pg-admin-lost");
    assert_eq!(
        pg_poll(&store, &tenant, code, APP, Some(proof), Some(token))
            .await
            .expect("a poll is an outcome"),
        DevicePoll::InvalidScope
    );
    assert!(
        pg_writes(&pool).await == before,
        "the refusal writes nothing"
    );
    assert_eq!(pg_state_of(&pool, code).await, "approved");
}

/// The blind-poll race (reviewer §15–§17), PostgreSQL: the SQLite case. A peek before approval is `None`, a proofless
/// poll is `Retry` and writes nothing, and the later proof issues once. Counts are taken per scope, one schema each.
async fn pg_peek_before_approval_then_blind_poll_retries_then_issues_with_proof(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    for (index, requested) in SCOPES.into_iter().enumerate() {
        let code = format!("ABCD23{index:02}");
        let offline = requested.contains("offline_access");
        let (tenant, user) = pg_tenant(&store, &format!("race-{index}")).await;
        let session = live_session(&store, &tenant, &user, &format!("pg-racer-{index}")).await;
        pending(&store, &tenant, &code, requested).await;
        assert_eq!(
            pg_peek(&store, &tenant, &code, APP)
                .await
                .expect("a peek is an outcome"),
            None,
            "{requested}: a pending grant has no proof"
        );
        assert_eq!(
            pg_decide(
                &store,
                &pool,
                &tenant,
                &user,
                &code,
                &session,
                DeviceDecision::Approve
            )
            .await,
            DeviceDecisionOutcome::Approved {
                granted_scope: requested.to_owned()
            },
            "{requested}: the approval lands after the peek"
        );
        let before = pg_writes(&pool).await;
        assert_eq!(
            pg_poll(&store, &tenant, &code, APP, None, None)
                .await
                .expect("a poll is an outcome"),
            DevicePoll::Retry,
            "{requested}: an approved grant polled without a proof is retried"
        );
        assert!(
            pg_writes(&pool).await == before,
            "{requested}: the blind poll writes nothing"
        );
        assert_eq!(pg_state_of(&pool, &code).await, "approved");
        let proof = pg_proof(&store, &tenant, &code).await;
        let issued_before = pg_audit_count(&pool, "token.issued").await;
        let refresh_before = pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await;
        let token = offline.then(|| {
            successor(
                &tenant,
                &user,
                &proof.scope,
                proof.auth_time,
                &format!("race-{index}"),
            )
        });
        let outcome = pg_poll(&store, &tenant, &code, APP, Some(proof.clone()), token)
            .await
            .expect("a poll is an outcome");
        assert_eq!(
            outcome,
            DevicePoll::Issued(proof),
            "{requested}: the proof issues"
        );
        assert_eq!(pg_state_of(&pool, &code).await, "consumed");
        assert_eq!(
            pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await,
            refresh_before + i64::from(offline)
        );
        assert_eq!(
            pg_audit_count(&pool, "token.issued").await,
            issued_before + 1
        );
    }
}

/// Peek, then the approval is invalidated through its own path, then a poll with the peeked proof. Each invalidation
/// refuses with its named outcome and writes nothing.
async fn pg_invalidated_after_peek_refuses_at_poll_and_spends_nothing(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let cases = [
        (Invalidation::SessionRevoked, DevicePoll::AccessDenied),
        (Invalidation::SessionExpired, DevicePoll::AccessDenied),
        (Invalidation::UserDisabled, DevicePoll::AccessDenied),
        (Invalidation::GenerationBumped, DevicePoll::AccessDenied),
        (Invalidation::CredentialChanged, DevicePoll::ClientRefused),
        (Invalidation::ScopeNarrowed, DevicePoll::InvalidScope),
    ];
    for (index, (how, expected)) in cases.into_iter().enumerate() {
        let code = format!("ABCD23{index:02}");
        let (tenant, user, session, created, granted) =
            pg_approved(&store, &pool, &format!("inval-{index}"), &code, REQUESTED).await;
        let proof = pg_proof(&store, &tenant, &code).await;
        pg_invalidate(&store, &pool, &tenant, &user, &session, how).await;
        let before = pg_snapshot(&pool).await;
        let token = successor(&tenant, &user, &granted, created, &format!("inval-{index}"));
        assert_eq!(
            pg_poll(&store, &tenant, &code, APP, Some(proof), Some(token))
                .await
                .expect("a poll is an outcome"),
            expected,
            "{how:?}"
        );
        assert!(
            pg_snapshot(&pool).await == before,
            "{how:?}: the refusal writes nothing"
        );
        assert_eq!(pg_state_of(&pool, &code).await, "approved", "{how:?}");
    }
}

/// The invalidations of the approval, each through the path an operator or the user would use.
async fn pg_invalidate(
    store: &DynStore,
    pool: &sqlx::postgres::PgPool,
    tenant: &TenantId,
    user: &UserId,
    session: &SecretHash,
    how: Invalidation,
) {
    match how {
        Invalidation::SessionRevoked => {
            // Through the audited revoke, from another live session of the same user, as the account page does.
            let current = live_session(store, tenant, user, &revoker_label()).await;
            let public: Uuid =
                sqlx::query_scalar("SELECT public_id FROM sessions WHERE id_hash = $1")
                    .bind(session.as_str())
                    .fetch_one(pool)
                    .await
                    .expect("the approving session's public id");
            store
                .revoke_session_audited(
                    tenant,
                    user,
                    public,
                    SessionActor::SelfSession { current: &current },
                    device_audit(user, "session.revoke"),
                )
                .await
                .expect("revoke the approving session through the audited method");
        }
        Invalidation::SessionExpired => {
            sqlx::query("UPDATE sessions SET expires_at = $1 WHERE id_hash = $2")
                .bind(now() - Duration::seconds(1))
                .bind(session.as_str())
                .execute(pool)
                .await
                .expect("expire the session");
        }
        Invalidation::UserDisabled => {
            // Through the audited disable, by a second administrator, as the admin API does.
            let admin = disabler(store, tenant).await;
            store
                .set_user_enabled_audited(
                    tenant,
                    user,
                    false,
                    &admin_authority(&admin),
                    device_audit(&admin, "user.disable"),
                )
                .await
                .expect("disable the approver through the audited method");
        }
        Invalidation::GenerationBumped => {
            sqlx::query(
                "UPDATE users SET access_generation = access_generation + 1 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant.0)
            .bind(user.0)
            .execute(pool)
            .await
            .expect("bump the generation");
        }
        Invalidation::CredentialChanged => {
            let mut row = app_row(
                APP,
                "Device App",
                &json!(["authorization_code", "refresh_token", DEVICE_CODE_GRANT]),
            );
            row.client_type = "confidential".to_owned();
            row.secret_hash = Some(
                SecretHash::of("hatid:test-client-secret:rotated")
                    .as_str()
                    .to_owned(),
            );
            store
                .upsert_client(tenant, row)
                .await
                .expect("rotate the client credential");
        }
        Invalidation::ScopeNarrowed => {
            rescope(
                store,
                tenant,
                &json!(["authorization_code", "refresh_token", DEVICE_CODE_GRANT]),
                &json!(["offline_access"]),
            )
            .await;
        }
    }
}

/// Four polls race on one approved code, each with the proof and its own successor. Exactly one issues.
async fn pg_concurrent_polls_with_proof_issue_once(store: DynStore, pool: sqlx::postgres::PgPool) {
    let (tenant, user, _session, created, granted) =
        pg_approved(&store, &pool, "race", "ABCD2345", REQUESTED).await;
    let device = device_code_hash(&device_of("ABCD2345"));
    let proof = pg_proof(&store, &tenant, "ABCD2345").await;
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..4 {
        let store = store.clone();
        let tenant = tenant.clone();
        let device = device.clone();
        let proof = proof.clone();
        let token = successor(&tenant, &user, &granted, created, &format!("race-{index}"));
        tasks.spawn(async move {
            store
                .poll_device_grant(
                    &tenant,
                    &device,
                    client_check(APP),
                    Some(proof),
                    Some(token),
                )
                .await
        });
    }
    let mut outcomes = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        outcomes.push(
            joined
                .expect("the poll task ran")
                .expect("a poll is an outcome"),
        );
    }
    let issued = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, DevicePoll::Issued(_)))
        .count();
    let refused = outcomes
        .iter()
        .filter(|outcome| **outcome == DevicePoll::InvalidGrant)
        .count();
    assert_eq!((issued, refused), (1, 3), "one winner, the rest refused");
    assert_eq!(
        pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await,
        1
    );
    assert_eq!(pg_audit_count(&pool, "token.issued").await, 1);
}

/// The approved poll reads the owner before it locks, so it waits behind a held user row and then issues. It must not
/// deadlock with the holder, and it must not issue while the row is held.
async fn pg_poll_waits_for_a_held_user_lock_then_issues(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
) {
    let (tenant, user, _session, created, granted) =
        pg_approved(&store, &pool, "hold", "ABCD2345", REQUESTED).await;
    let proof = pg_proof(&store, &tenant, "ABCD2345").await;
    let mut holder = pool.begin().await.expect("a holding transaction");
    sqlx::query("SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(tenant.0)
        .bind(user.0)
        .fetch_one(&mut *holder)
        .await
        .expect("hold the user row");
    let token = successor(&tenant, &user, &granted, created, "hold");
    let poller = store.clone();
    let poll_tenant = tenant.clone();
    let device = device_code_hash(&device_of("ABCD2345"));
    let waiting = tokio::spawn(async move {
        poller
            .poll_device_grant(
                &poll_tenant,
                &device,
                client_check(APP),
                Some(proof),
                Some(token),
            )
            .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await,
        0,
        "nothing is issued while the user row is held"
    );
    holder.commit().await.expect("release the user row");
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), waiting)
        .await
        .expect("the poll must not deadlock behind the held user row")
        .expect("the poll task ran")
        .expect("a poll is an outcome");
    assert!(matches!(outcome, DevicePoll::Issued(_)), "got {outcome:?}");
    assert_eq!(pg_audit_count(&pool, "token.issued").await, 1);
}

// Held-lock transitions, PostgreSQL (issue #22 CP1, review §30.1). Each case queues a real store call behind a lock
// that a test holder owns, reads the wait from `pg_stat_activity`, then releases the holder. The queue order is set
// by PostgreSQL, not by timing, so none of these cases depends on a sleep to be correct: the sleeps only bound how
// long the test waits for the queue to form.

/// How often a case re-reads `pg_stat_activity` while it waits for a queue to form, and how many times it does.
const LOCK_WAIT_PAUSE: std::time::Duration = std::time::Duration::from_millis(5);
const LOCK_WAIT_TRIES: usize = 2_000;

/// A PostgreSQL store, a pool, and the connection options for an unnamed observer. Every store and pool connection
/// carries `app` as its application name, so the test can find its backends in `pg_stat_activity`. `None` when
/// `HATID_TEST_POSTGRES_URL` is unset.
async fn named_postgres_fixture(
    app: &str,
) -> Option<(DynStore, sqlx::postgres::PgPool, PgConnectOptions)> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL device tests: HATID_TEST_POSTGRES_URL is not set");
        return None;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let named = options.clone().application_name(app);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(8)
        .connect_with(named.clone())
        .await
        .expect("open a PostgreSQL pool on the test schema");
    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(named)
            .await
            .expect("open PostgreSQL store"),
    );
    Some((store, pool, options))
}

/// The backends of `app` that wait on a lock `blocker` holds, read until at least `want` of them are queued.
async fn queued_behind(
    observer: &mut sqlx::PgConnection,
    app: &str,
    blocker: i32,
    want: usize,
) -> Vec<i32> {
    for _ in 0..LOCK_WAIT_TRIES {
        let pids: Vec<i32> = sqlx::query_scalar(
            "SELECT pid FROM pg_stat_activity WHERE application_name = $1 AND wait_event_type = 'Lock' \
             AND $2 = ANY(pg_blocking_pids(pid)) ORDER BY pid",
        )
        .bind(app)
        .bind(blocker)
        .fetch_all(&mut *observer)
        .await
        .expect("read the activity table");
        if pids.len() >= want {
            return pids;
        }
        tokio::time::sleep(LOCK_WAIT_PAUSE).await;
    }
    panic!("the expected backends never queued behind the blocker");
}

/// How many backends of `app` wait on any lock, read until at least `want` do. For a second waiter, whose blocker is
/// the first waiter rather than the holder.
async fn lock_waiters(observer: &mut sqlx::PgConnection, app: &str, want: i64) {
    for _ in 0..LOCK_WAIT_TRIES {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE application_name = $1 AND wait_event_type = 'Lock'",
        )
        .bind(app)
        .fetch_one(&mut *observer)
        .await
        .expect("read the activity table");
        if waiting >= want {
            return;
        }
        tokio::time::sleep(LOCK_WAIT_PAUSE).await;
    }
    panic!("fewer than {want} backend(s) of {app} waited on a lock");
}

/// A backend id of a transaction that holds a lock the test wants to queue behind.
async fn backend_pid(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .expect("the holder's backend id")
}

/// The ownerless transition (policy C6, review §15–§17), with the decision queued behind the device row. A test
/// transaction holds the device row. The real approval queues on it after taking the user and client rows. A poll
/// that read the grant pending, with no owner, queues on the same row behind the approval. The approval commits, so
/// the poll finds the grant approved with no owner locked. It must roll back, take the user row first, and find no
/// proof, so it writes nothing. Only a poll that presents the proof consumes the grant.
async fn ownerless_approval_under_device_wait_retries_user_first(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
    options: PgConnectOptions,
    app: String,
) {
    use sqlx::Connection as _;
    let (tenant, user) = pg_tenant(&store, "ownerless").await;
    let (session, created) = live_session_at(&store, &tenant, &user, "approver-ownerless").await;
    pending(&store, &tenant, "ABCD2345", REQUESTED).await;
    let device = device_code_hash(&device_of("ABCD2345"));
    let mut observer = sqlx::PgConnection::connect_with(&options)
        .await
        .expect("the observer connection");

    let mut holder = pool.begin().await.expect("a holding transaction");
    let holder_pid = backend_pid(&mut holder).await;
    sqlx::query(
        "SELECT 1 FROM device_grants WHERE tenant_id = $1 AND device_code_hash = $2 FOR UPDATE",
    )
    .bind(tenant.0)
    .bind(device.as_str())
    .fetch_one(&mut *holder)
    .await
    .expect("hold the device row");

    let decider = {
        let (store, pool, tenant, user, session) = (
            store.clone(),
            pool.clone(),
            tenant.clone(),
            user.clone(),
            session.clone(),
        );
        tokio::spawn(async move {
            pg_decide(
                &store,
                &pool,
                &tenant,
                &user,
                "ABCD2345",
                &session,
                DeviceDecision::Approve,
            )
            .await
        })
    };
    queued_behind(&mut observer, &app, holder_pid, 1).await;

    let poll_task = {
        let (store, tenant, device) = (store.clone(), tenant.clone(), device.clone());
        tokio::spawn(async move {
            store
                .poll_device_grant(&tenant, &device, client_check(APP), None, None)
                .await
        })
    };
    // The approval and the poll are both queued on the device row: the approval first, then the poll.
    lock_waiters(&mut observer, &app, 2).await;
    holder.commit().await.expect("release the device row");

    let granted = match decider.await.expect("the decision task ran") {
        DeviceDecisionOutcome::Approved { granted_scope } => granted_scope,
        other => panic!("the queued approval must succeed, got {other:?}"),
    };
    let first_poll = poll_task
        .await
        .expect("the poll task ran")
        .expect("a poll is an outcome");
    assert!(
        matches!(first_poll, DevicePoll::Retry),
        "a poll that found the grant approved, with no owner locked, retries and writes nothing: got {first_poll:?}"
    );
    assert_eq!(pg_state_of(&pool, "ABCD2345").await, "approved");
    assert_eq!(
        pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await,
        0,
        "no proof means no successor"
    );
    assert_eq!(pg_audit_count(&pool, "token.issued").await, 0);

    let proof = pg_proof(&store, &tenant, "ABCD2345").await;
    let token = successor(&tenant, &user, &granted, created, "ownerless");
    let outcome = pg_poll(&store, &tenant, "ABCD2345", APP, Some(proof), Some(token))
        .await
        .expect("a poll is an outcome");
    assert!(matches!(outcome, DevicePoll::Issued(_)), "got {outcome:?}");
    assert_eq!(pg_state_of(&pool, "ABCD2345").await, "consumed");
    assert_eq!(
        pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await,
        1
    );
    assert_eq!(pg_audit_count(&pool, "token.issued").await, 1);
}

/// Revocation between peek and poll, with the poll queued on the user row that the revoke holds (review §30.1 item 1).
/// The approval is complete and the proof is taken. The real audited revoke, from another live session of the same
/// user, takes the user row, then queues on the approving session's row, which a test transaction holds. The poll
/// with the proof queues on the user row behind the revoke. The revoke commits first. The poll then reads its clock
/// after the lock and sees the session revoked, so it refuses without consuming anything.
async fn revoked_session_under_held_row_refuses_the_queued_poll(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
    options: PgConnectOptions,
    app: String,
) {
    use sqlx::Connection as _;
    let (tenant, user, session, created, granted) =
        pg_approved(&store, &pool, "revoke-held", "ABCD2345", REQUESTED).await;
    let proof = pg_proof(&store, &tenant, "ABCD2345").await;
    let device = device_code_hash(&device_of("ABCD2345"));
    let mut observer = sqlx::PgConnection::connect_with(&options)
        .await
        .expect("the observer connection");
    let public: Uuid = sqlx::query_scalar("SELECT public_id FROM sessions WHERE id_hash = $1")
        .bind(session.as_str())
        .fetch_one(&pool)
        .await
        .expect("the approving session's public id");

    // The revoke takes the user row, then writes the approving session's row. The holder keeps that row.
    let mut holder = pool.begin().await.expect("a holding transaction");
    let holder_pid = backend_pid(&mut holder).await;
    sqlx::query("SELECT 1 FROM sessions WHERE tenant_id = $1 AND public_id = $2 FOR UPDATE")
        .bind(tenant.0)
        .bind(public)
        .fetch_one(&mut *holder)
        .await
        .expect("hold the approving session's row");
    let current = live_session(&store, &tenant, &user, &revoker_label()).await;
    let revoke_task = {
        let (store, tenant, user) = (store.clone(), tenant.clone(), user.clone());
        tokio::spawn(async move {
            store
                .revoke_session_audited(
                    &tenant,
                    &user,
                    public,
                    SessionActor::SelfSession { current: &current },
                    device_audit(&user, "session.revoke"),
                )
                .await
        })
    };
    let revoker_pid = queued_behind(&mut observer, &app, holder_pid, 1).await[0];

    let poll_task = {
        let (store, tenant, device) = (store.clone(), tenant.clone(), device.clone());
        let token = successor(&tenant, &user, &granted, created, "revoke-held");
        tokio::spawn(async move {
            store
                .poll_device_grant(
                    &tenant,
                    &device,
                    client_check(APP),
                    Some(proof),
                    Some(token),
                )
                .await
        })
    };
    // The poll is queued on the user row, which the revoke holds.
    queued_behind(&mut observer, &app, revoker_pid, 1).await;
    assert_eq!(
        pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await,
        0,
        "nothing is issued while the revoke holds the user row"
    );
    holder
        .commit()
        .await
        .expect("release the approving session's row");

    let revoke_outcome = revoke_task
        .await
        .expect("the revoke task ran")
        .expect("the revoke is an outcome");
    assert!(
        matches!(revoke_outcome, super::SessionRevocation::Revoked(_)),
        "the queued revoke ends the session: got {revoke_outcome:?}"
    );
    let poll_outcome = poll_task
        .await
        .expect("the poll task ran")
        .expect("a poll is an outcome");
    assert!(
        matches!(poll_outcome, DevicePoll::AccessDenied),
        "a poll that reads its clock after the revoke refuses: got {poll_outcome:?}"
    );
    assert_eq!(pg_state_of(&pool, "ABCD2345").await, "approved");
    assert_eq!(
        pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await,
        0
    );
    assert_eq!(pg_audit_count(&pool, "token.issued").await, 0);
    assert_eq!(
        pg_count(
            &pool,
            "SELECT count(*) FROM sessions WHERE revoked_at IS NOT NULL"
        )
        .await,
        1,
        "only the approving session ended"
    );
}

/// Expiry between peek and poll, with the poll queued on the user row that a test transaction holds. The session
/// expires before the holder releases the row. The poll reads its clock after the user row is granted, so it sees the
/// expiry and refuses without consuming anything.
async fn expired_session_under_held_user_row_refuses_the_queued_poll(
    store: DynStore,
    pool: sqlx::postgres::PgPool,
    options: PgConnectOptions,
    app: String,
) {
    use sqlx::Connection as _;
    let (tenant, user, session, created, granted) =
        pg_approved(&store, &pool, "expiry-held", "ABCD2345", REQUESTED).await;
    let proof = pg_proof(&store, &tenant, "ABCD2345").await;
    let device = device_code_hash(&device_of("ABCD2345"));
    let mut observer = sqlx::PgConnection::connect_with(&options)
        .await
        .expect("the observer connection");

    let mut holder = pool.begin().await.expect("a holding transaction");
    let holder_pid = backend_pid(&mut holder).await;
    sqlx::query("SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
        .bind(tenant.0)
        .bind(user.0)
        .fetch_one(&mut *holder)
        .await
        .expect("hold the user row");

    let poll_task = {
        let (store, tenant, device) = (store.clone(), tenant.clone(), device.clone());
        let token = successor(&tenant, &user, &granted, created, "expiry-held");
        tokio::spawn(async move {
            store
                .poll_device_grant(
                    &tenant,
                    &device,
                    client_check(APP),
                    Some(proof),
                    Some(token),
                )
                .await
        })
    };
    queued_behind(&mut observer, &app, holder_pid, 1).await;
    sqlx::query("UPDATE sessions SET expires_at = $1 WHERE id_hash = $2")
        .bind(now() - Duration::seconds(1))
        .bind(session.as_str())
        .execute(&pool)
        .await
        .expect("the approving session expires");
    holder.commit().await.expect("release the user row");

    let poll_outcome = poll_task
        .await
        .expect("the poll task ran")
        .expect("a poll is an outcome");
    assert!(
        matches!(poll_outcome, DevicePoll::AccessDenied),
        "a poll that reads its clock after the expiry refuses: got {poll_outcome:?}"
    );
    assert_eq!(pg_state_of(&pool, "ABCD2345").await, "approved");
    assert_eq!(
        pg_count(&pool, "SELECT count(*) FROM refresh_tokens").await,
        0
    );
    assert_eq!(pg_audit_count(&pool, "token.issued").await, 0);
}

macro_rules! postgres_held_lock_cases {
    ($($name:ident),+ $(,)?) => {
        mod postgres_held_lock {
            $(
                #[tokio::test]
                async fn $name() {
                    let app = format!("hatid-device-{}", uuid::Uuid::new_v4().simple());
                    let Some((store, pool, options)) = super::named_postgres_fixture(&app).await else {
                        return;
                    };
                    super::$name(store, pool, options, app).await;
                }
            )+
        }
    };
}

postgres_held_lock_cases!(
    ownerless_approval_under_device_wait_retries_user_first,
    revoked_session_under_held_row_refuses_the_queued_poll,
    expired_session_under_held_user_row_refuses_the_queued_poll,
);
