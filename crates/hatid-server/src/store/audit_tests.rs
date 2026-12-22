//! Append-only audit storage (issue #18). Migration 0012 makes `audit_events` refuse UPDATE, DELETE, PostgreSQL
//! TRUNCATE, and any write that overwrites an existing event ID (SQLite `INSERT OR REPLACE`, upsert, and
//! PostgreSQL `ON CONFLICT DO UPDATE`). It also adds the `(tenant_id, at, id)` page index. These tests populate a
//! 0011 database, upgrade it through the production open path, and then issue the mutations a bug or an injected
//! query would send. Every existing row must keep its exact values, and ordinary appends must keep working.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use hatid::{TenantId, UserId};
use serde_json::json;
use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection, SqlitePool, SqlitePoolOptions};
use uuid::Uuid;

use super::DynStore;
use super::contract_tests::{
    UPGRADE_FIXTURE_TABLES, expect_new_device_grants, expect_new_password_credentials,
    postgres_0010_population, postgres_table_snapshot, sqlite_0010_population,
    sqlite_table_snapshot,
};

/// Part of the message the database raises for a refused change. Asserting it proves the append-only rule,
/// not some other error, refused the statement.
const REFUSAL: &str = "append-only";

/// The timestamp the SQLite rows use. It matches the 0010 fixture's format.
const CREATED: &str = "2026-12-20T00:00:00.000000000Z";

/// What a 0011 fixture held before the upgrade, and what the upgrade must keep.
struct Before {
    /// Every table in the snapshot helper, as the fixture left it.
    tables: BTreeMap<String, Vec<String>>,
    /// The rate-limit windows, which the snapshot helper excludes.
    limits: Vec<String>,
    /// The audit events in id order, as the database renders them.
    audit: Vec<String>,
}

/// Asserts that the fixture filled every table it is meant to fill, and that the signing keys and the rate
/// limit window are among them.
fn assert_populated(tables: &BTreeMap<String, Vec<String>>, limits: &[String]) {
    for table in UPGRADE_FIXTURE_TABLES.iter().chain(["signing_keys"].iter()) {
        assert!(
            tables.get(*table).is_some_and(|rows| !rows.is_empty()),
            "{table} is populated before the upgrade"
        );
    }
    assert_eq!(
        limits.len(),
        1,
        "the rate limit window is populated before the upgrade"
    );
}

/// Adds the rows the 0010 population does not cover: an event with no actor (as bootstrap writes) and one rate
/// limit window, which only exists from 0011 on.
async fn sqlite_extra_rows(pool: &SqlitePool, tenant: &TenantId) {
    let t = tenant.0.to_string();
    sqlx::query(
        "INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
         VALUES ('audit-bootstrap', ?1, ?2, NULL, 'admin.bootstrap', '{}')",
    )
    .bind(&t)
    .bind(CREATED)
    .execute(pool)
    .await
    .expect("unattributed audit event");
    sqlx::query(
        "INSERT INTO rate_limits (tenant_id, scope, bucket, window_end, count) \
         VALUES (?1, 'ip', 'ip.192.0.2.9', '2026-12-21T00:00:00.000000000Z', 1)",
    )
    .bind(&t)
    .execute(pool)
    .await
    .expect("rate limit window");
}

/// The same extra rows for PostgreSQL.
async fn postgres_extra_rows(pool: &sqlx::PgPool, tenant: &TenantId) {
    sqlx::query(
        "INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
         VALUES ($1, $2, now(), NULL, 'admin.bootstrap', '{}')",
    )
    .bind(Uuid::new_v4())
    .bind(tenant.0)
    .execute(pool)
    .await
    .expect("unattributed audit event");
    sqlx::query(
        "INSERT INTO rate_limits (tenant_id, scope, bucket, window_end, count) \
         VALUES ($1, 'ip', 'ip.192.0.2.9', now() + interval '1 day', 1)",
    )
    .bind(tenant.0)
    .execute(pool)
    .await
    .expect("rate limit window");
}

/// Reads `audit_events` as SQLite renders each row, in id order.
async fn sqlite_audit_images(conn: &mut SqliteConnection) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT json_array(id, tenant_id, at, actor_principal_id, action, detail_json) \
         FROM audit_events ORDER BY id",
    )
    .fetch_all(conn)
    .await
    .expect("read audit rows")
}

/// Reads `audit_events` as PostgreSQL renders each row, in id order.
async fn postgres_audit_images(conn: &mut PgConnection) -> Vec<String> {
    sqlx::query_scalar("SELECT row_to_json(t)::text FROM audit_events t ORDER BY id")
        .fetch_all(conn)
        .await
        .expect("read audit rows")
}

/// The rate-limit windows as SQLite renders them, in key order.
async fn sqlite_rate_limit_images(conn: &mut SqliteConnection) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT json_array(tenant_id, scope, bucket, window_end, count) FROM rate_limits ORDER BY scope, bucket",
    )
    .fetch_all(conn)
    .await
    .expect("read rate limits")
}

/// The rate-limit windows as PostgreSQL renders them, in key order.
async fn postgres_rate_limit_images(conn: &mut PgConnection) -> Vec<String> {
    sqlx::query_scalar("SELECT row_to_json(t)::text FROM rate_limits t ORDER BY scope, bucket")
        .fetch_all(conn)
        .await
        .expect("read rate limits")
}

/// The columns of the page index in order, or nothing when the index does not exist.
async fn sqlite_index_columns(conn: &mut SqliteConnection) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT name FROM pragma_index_info('idx_audit_events_tenant_at_id') ORDER BY seqno",
    )
    .fetch_all(conn)
    .await
    .expect("index columns")
}

/// The definition of the page index in this test's schema, or `None` when it does not exist. `pg_indexes`
/// spans every schema in the database, so the lookup is limited to the current one.
async fn postgres_index_def(conn: &mut PgConnection) -> Option<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() \
         AND tablename = 'audit_events' AND indexname = 'idx_audit_events_tenant_at_id'",
    )
    .fetch_optional(conn)
    .await
    .expect("read the audit index")
}

/// Asserts that each statement is refused by the append-only rule, and not by another error.
async fn assert_sqlite_refused(conn: &mut SqliteConnection, statements: &[&'static str]) {
    for &sql in statements {
        let err = sqlx::query(sql)
            .execute(&mut *conn)
            .await
            .expect_err("the database refuses a change to an existing audit event");
        assert!(
            err.to_string().contains(REFUSAL),
            "{sql} is refused by the append-only rule, not another error: {err}"
        );
    }
}

/// The PostgreSQL counterpart of [`assert_sqlite_refused`].
async fn assert_postgres_refused(conn: &mut PgConnection, statements: &[&'static str]) {
    for &sql in statements {
        let err = sqlx::query(sql)
            .execute(&mut *conn)
            .await
            .expect_err("the database refuses a change to the audit table");
        assert!(
            err.to_string().contains(REFUSAL),
            "{sql} is refused by the append-only rule, not another error: {err}"
        );
    }
}

/// Creates a 0011 SQLite database at `url`, populated across every table, and returns what it held.
async fn sqlite_legacy(url: &str, tenant: &TenantId, alice: &UserId) -> Before {
    let options = SqliteConnectOptions::from_str(url)
        .expect("valid SQLite URL")
        .foreign_keys(true);
    let legacy = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect");
    sqlx::migrate!("migrations/sqlite")
        .run_to(11, &legacy)
        .await
        .expect("migrate to 0011");
    sqlite_0010_population(&legacy, tenant, alice).await;
    sqlite_extra_rows(&legacy, tenant).await;
    let mut inspect = SqliteConnection::connect(url)
        .await
        .expect("inspection connection");
    let before = Before {
        tables: sqlite_table_snapshot(&mut inspect).await,
        limits: sqlite_rate_limit_images(&mut inspect).await,
        audit: sqlite_audit_images(&mut inspect).await,
    };
    legacy.close().await;
    assert_populated(&before.tables, &before.limits);
    assert!(
        sqlite_index_columns(&mut inspect).await.is_empty(),
        "the audit page index does not exist before 0012"
    );
    before
}

/// Creates a 0011 PostgreSQL schema behind `options`, populated across every table, and returns what it held.
async fn postgres_legacy(options: &PgConnectOptions, tenant: &TenantId, alice: &UserId) -> Before {
    let legacy = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .expect("connect");
    sqlx::migrate!("migrations/postgres")
        .run_to(11, &legacy)
        .await
        .expect("migrate to 0011");
    postgres_0010_population(&legacy, tenant, alice).await;
    postgres_extra_rows(&legacy, tenant).await;
    let mut inspect = PgConnection::connect_with(options)
        .await
        .expect("inspection connection");
    let before = Before {
        tables: postgres_table_snapshot(&mut inspect).await,
        limits: postgres_rate_limit_images(&mut inspect).await,
        audit: postgres_audit_images(&mut inspect).await,
    };
    legacy.close().await;
    assert_populated(&before.tables, &before.limits);
    assert!(
        postgres_index_def(&mut inspect).await.is_none(),
        "the audit page index does not exist before 0012"
    );
    before
}

/// Creates a fresh PostgreSQL schema for one test and returns its name.
async fn create_schema(url: &str) -> String {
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

/// Migration 0012 on a populated 0011 SQLite database. Every table keeps its exact rows across the upgrade, the
/// migration is recorded once, the page index exists with its columns in order, appends with and without an actor
/// still work, and every ordinary mutation of an existing event is refused by the database: UPDATE, DELETE,
/// `INSERT OR REPLACE` and upsert overwrite. A refused statement changes nothing.
#[tokio::test]
async fn sqlite_0012_keeps_populated_tables_and_refuses_update_delete_and_overwrite() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let (tenant, alice) = (TenantId(Uuid::new_v4()), UserId(Uuid::new_v4()));
    let before = sqlite_legacy(&url, &tenant, &alice).await;

    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("upgrade to 0012"),
    );
    let mut inspect = SqliteConnection::connect(&url)
        .await
        .expect("inspection connection");
    let mut after = sqlite_table_snapshot(&mut inspect).await;
    expect_new_device_grants(&mut after);
    expect_new_password_credentials(&mut after);
    assert_eq!(
        after, before.tables,
        "every existing row keeps its exact values across the upgrade"
    );
    assert_eq!(
        sqlite_rate_limit_images(&mut inspect).await,
        before.limits,
        "the rate limit window keeps its exact values across the upgrade"
    );
    let recorded: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 12")
            .fetch_one(&mut inspect)
            .await
            .expect("count migration 0012");
    assert_eq!(recorded, 1, "migration 0012 is recorded once");
    assert_eq!(
        sqlite_index_columns(&mut inspect).await,
        ["tenant_id", "at", "id"],
        "the audit page index covers tenant, time and ID in order"
    );

    store
        .append_audit(
            &tenant,
            Some(alice.clone()),
            "user.update",
            json!({ "n": 2 }),
        )
        .await
        .expect("an append with an actor still succeeds after the upgrade");
    store
        .append_audit(&tenant, None, "user.update", json!({ "n": 3 }))
        .await
        .expect("an append with no actor still succeeds after the upgrade");
    let appended = sqlite_audit_images(&mut inspect).await;
    assert_eq!(
        appended.len(),
        before.audit.len() + 2,
        "both appends add one row each"
    );
    assert!(
        before.audit.iter().all(|row| appended.contains(row)),
        "the appends leave the earlier audit rows unchanged"
    );

    assert_sqlite_refused(
        &mut inspect,
        &[
            "UPDATE audit_events SET action = 'user.delete' WHERE id = 'audit-legacy'",
            "UPDATE audit_events SET detail_json = '{}'",
            "DELETE FROM audit_events WHERE id = 'audit-legacy'",
            "DELETE FROM audit_events",
            "INSERT OR REPLACE INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
             SELECT id, tenant_id, at, actor_principal_id, 'user.delete', detail_json FROM audit_events \
             WHERE id = 'audit-legacy'",
            "INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
             SELECT id, tenant_id, at, actor_principal_id, 'user.delete', detail_json FROM audit_events \
             WHERE id = 'audit-legacy' ON CONFLICT (id) DO UPDATE SET action = excluded.action",
        ],
    )
    .await;
    assert!(
        sqlite_audit_images(&mut inspect).await == appended,
        "refused statements change no audit row"
    );
}

/// An event with a fresh ID written at the rowid of an existing event must not replace that event. The ID guard
/// sees only the fresh ID, and SQLite's `INSERT OR REPLACE` removes a rowid conflict without firing the DELETE
/// guard, so `audit_events` has no rowid for a caller to name (it is `WITHOUT ROWID`). An ordinary append with no
/// rowid still succeeds, and the earlier rows keep their exact values.
#[tokio::test]
async fn sqlite_0012_refuses_rowid_replacement_and_keeps_fresh_appends() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let (tenant, alice) = (TenantId(Uuid::new_v4()), UserId(Uuid::new_v4()));
    let before = sqlite_legacy(&url, &tenant, &alice).await;
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("upgrade to 0012"),
    );
    let mut inspect = SqliteConnection::connect(&url)
        .await
        .expect("inspection connection");

    let attempt = sqlx::query(
        "INSERT OR REPLACE INTO audit_events (rowid, id, tenant_id, at, actor_principal_id, action, detail_json) \
         SELECT rowid, 'audit-fresh', tenant_id, at, actor_principal_id, 'user.delete', detail_json \
         FROM audit_events WHERE id = 'audit-legacy'",
    )
    .execute(&mut inspect)
    .await;
    assert!(
        attempt.is_err(),
        "a fresh ID cannot be written at an existing event's rowid"
    );
    assert!(
        sqlite_audit_images(&mut inspect).await == before.audit,
        "the refused rowid write changes no existing event"
    );

    store
        .append_audit(&tenant, Some(alice), "user.update", json!({ "n": 4 }))
        .await
        .expect("an ordinary append with no rowid still succeeds");
    let appended = sqlite_audit_images(&mut inspect).await;
    assert_eq!(
        appended.len(),
        before.audit.len() + 1,
        "the ordinary append adds one event"
    );
    assert!(
        before.audit.iter().all(|row| appended.contains(row)),
        "the append leaves every earlier event unchanged"
    );
}

/// After 0012, SQLite's `audit_events` is `WITHOUT ROWID`, keeps the ID as its only primary key, and carries exactly
/// the three guards and the page index. The rowid bypass above depends on the table having no rowid to name.
#[tokio::test]
async fn sqlite_0012_schema_is_without_rowid_with_id_key_and_guards() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let _store = super::sqlite::SqliteStore::open(&url)
        .await
        .expect("open a fresh SQLite store at 0012");
    let mut inspect = SqliteConnection::connect(&url)
        .await
        .expect("inspection connection");

    let without_rowid: i64 =
        sqlx::query_scalar("SELECT wr FROM pragma_table_list WHERE name = 'audit_events'")
            .fetch_one(&mut inspect)
            .await
            .expect("read the table list");
    assert_eq!(without_rowid, 1, "audit_events is WITHOUT ROWID");
    let key: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info('audit_events') WHERE pk > 0")
            .fetch_all(&mut inspect)
            .await
            .expect("read the primary key");
    assert_eq!(key, ["id"], "the ID is the only primary key column");
    let triggers: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_events' ORDER BY name",
    )
    .fetch_all(&mut inspect)
    .await
    .expect("read the triggers");
    assert_eq!(
        triggers,
        [
            "audit_events_no_delete",
            "audit_events_no_overwrite",
            "audit_events_no_update"
        ],
        "the three append-only guards are the only triggers"
    );
    assert_eq!(
        sqlite_index_columns(&mut inspect).await,
        ["tenant_id", "at", "id"],
        "the page index covers tenant, time and ID in order"
    );
}

/// After 0012, PostgreSQL's `audit_events` keeps the ID as its primary key, and carries exactly the row guard and
/// the TRUNCATE guard.
#[tokio::test]
async fn postgres_0012_schema_has_id_key_and_guards() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL audit tests: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let _store = super::postgres::PgStore::connect_with(options.clone())
        .await
        .expect("open a fresh PostgreSQL store at 0012");
    let mut inspect = PgConnection::connect_with(&options)
        .await
        .expect("inspection connection");

    let key: Vec<String> = sqlx::query_scalar(
        "SELECT a.attname::text FROM pg_constraint c \
         JOIN pg_class t ON t.oid = c.conrelid \
         JOIN pg_namespace n ON n.oid = t.relnamespace \
         JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = ANY (c.conkey) \
         WHERE c.contype = 'p' AND t.relname = 'audit_events' AND n.nspname = current_schema()",
    )
    .fetch_all(&mut inspect)
    .await
    .expect("read the primary key");
    assert_eq!(key, ["id"], "the ID is the only primary key column");
    let triggers: Vec<String> = sqlx::query_scalar(
        "SELECT tg.tgname::text FROM pg_trigger tg \
         JOIN pg_class t ON t.oid = tg.tgrelid \
         JOIN pg_namespace n ON n.oid = t.relnamespace \
         WHERE NOT tg.tgisinternal AND t.relname = 'audit_events' AND n.nspname = current_schema() \
         ORDER BY tg.tgname",
    )
    .fetch_all(&mut inspect)
    .await
    .expect("read the triggers");
    assert_eq!(
        triggers,
        [
            "audit_events_no_truncate",
            "audit_events_no_update_or_delete"
        ],
        "the row guard and the TRUNCATE guard are the only triggers"
    );
}

/// Migration 0012 on a populated 0011 PostgreSQL schema, with the same checks. TRUNCATE is refused as well, since
/// row-level triggers do not see it, and so is `INSERT ... ON CONFLICT DO UPDATE`, which fires the UPDATE guard.
#[tokio::test]
async fn postgres_0012_keeps_populated_tables_and_refuses_update_delete_truncate_and_overwrite() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL audit tests: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let (tenant, alice) = (TenantId(Uuid::new_v4()), UserId(Uuid::new_v4()));
    let before = postgres_legacy(&options, &tenant, &alice).await;

    let store: DynStore = Arc::new(
        super::postgres::PgStore::connect_with(options.clone())
            .await
            .expect("upgrade to 0012"),
    );
    let mut inspect = PgConnection::connect_with(&options)
        .await
        .expect("inspection connection");
    let mut after = postgres_table_snapshot(&mut inspect).await;
    expect_new_device_grants(&mut after);
    expect_new_password_credentials(&mut after);
    assert_eq!(
        after, before.tables,
        "every existing row keeps its exact values across the upgrade"
    );
    assert_eq!(
        postgres_rate_limit_images(&mut inspect).await,
        before.limits,
        "the rate limit window keeps its exact values across the upgrade"
    );
    let recorded: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 12")
            .fetch_one(&mut inspect)
            .await
            .expect("count migration 0012");
    assert_eq!(recorded, 1, "migration 0012 is recorded once");
    let index_def = postgres_index_def(&mut inspect)
        .await
        .expect("the audit page index exists");
    assert!(
        index_def.contains("(tenant_id, at, id)"),
        "the audit page index covers tenant, time and ID in order: {index_def}"
    );

    store
        .append_audit(
            &tenant,
            Some(alice.clone()),
            "user.update",
            json!({ "n": 2 }),
        )
        .await
        .expect("an append with an actor still succeeds after the upgrade");
    store
        .append_audit(&tenant, None, "user.update", json!({ "n": 3 }))
        .await
        .expect("an append with no actor still succeeds after the upgrade");
    let appended = postgres_audit_images(&mut inspect).await;
    assert_eq!(
        appended.len(),
        before.audit.len() + 2,
        "both appends add one row each"
    );
    assert!(
        before.audit.iter().all(|row| appended.contains(row)),
        "the appends leave the earlier audit rows unchanged"
    );

    assert_postgres_refused(
        &mut inspect,
        &[
            "UPDATE audit_events SET detail_json = '{}'",
            "DELETE FROM audit_events",
            "TRUNCATE audit_events",
            "INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
             SELECT id, tenant_id, at, actor_principal_id, 'user.delete', detail_json FROM audit_events \
             ON CONFLICT (id) DO UPDATE SET action = EXCLUDED.action",
        ],
    )
    .await;
    assert_eq!(
        postgres_audit_images(&mut inspect).await,
        appended,
        "refused statements change no audit row"
    );
}
