//! Migration preservation for the device grant table (issue #22, M01 and M02). Each case builds a database at
//! migration 0010 and populates it with the existing 0010 fixtures, then adds the client variants below. It runs
//! the migrations to 0012, snapshots, runs the real migrator to head (0013), and snapshots again.
//! SQLite always runs. PostgreSQL 17 runs when `HATID_TEST_POSTGRES_URL` is set, in a schema of its own. The
//! fresh-bootstrap case (M03) lives with the bootstrap tests, because it runs the bootstrap itself.
//!
//! What is populated, exactly. The shared 0010 fixtures ([`sqlite_0010_population`], [`postgres_0010_population`])
//! fill every table in `UPGRADE_FIXTURE_TABLES` plus `signing_keys`, with rows in each. The client variants in
//! [`POPULATE`] add four tenants. `device_grants` is new in 0013 and must be empty after the upgrade.
//!
//! The client variants, by tenant:
//!
//! 1. the exact old built-in `hatid-cli` (public, the old grants). Migration 0013 widens this one;
//! 2. an external public client `other-app` with the same old grants. It keeps them;
//! 3. an operator-reordered built-in. It keeps its grants;
//! 4. a confidential built-in with the old grants. It keeps them;
//! 5. a built-in with empty grants `[]`, in its own tenant. It keeps them.
//!
//! The fixture's own built-in (`hatid-cli`, grants `[]`) is also stored and preserved.

use std::collections::BTreeMap;
use std::str::FromStr;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::{Connection, PgConnection, PgPool, Row, SqlitePool};
use uuid::Uuid;

use hatid::{TenantId, UserId};

use super::contract_tests::{
    UPGRADE_FIXTURE_TABLES, create_postgres_schema, expect_new_device_grants,
    expect_new_password_credentials, postgres_0010_population, postgres_table_snapshot,
    sqlite_0010_population, sqlite_table_snapshot,
};
use super::key_migration_tests::{assert_0015_defaults_postgres, assert_0015_defaults_sqlite};
use super::postgres::PgStore;
use super::sqlite::SqliteStore;

const TENANT_EXACT: &str = "11111111-1111-4111-8111-111111111111";
const TENANT_REORDERED: &str = "22222222-2222-4222-8222-222222222222";
const TENANT_CONFIDENTIAL: &str = "33333333-3333-4333-8333-333333333333";
const TENANT_EMPTY: &str = "44444444-4444-4444-8444-444444444444";
const OLD_GRANTS: &str = r#"["authorization_code","refresh_token"]"#;
const WIDENED_GRANTS: &str =
    r#"["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:device_code"]"#;

/// The client variants, added after the 0010 fixtures. Values are literals, so SQLite and PostgreSQL read the same
/// statements.
const POPULATE: [&str; 9] = [
    "INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) VALUES ('11111111-1111-4111-8111-111111111111', 'exact', 'https://exact.example', FALSE, CURRENT_TIMESTAMP)",
    "INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) VALUES ('22222222-2222-4222-8222-222222222222', 'reordered', 'https://reordered.example', FALSE, CURRENT_TIMESTAMP)",
    "INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) VALUES ('33333333-3333-4333-8333-333333333333', 'confidential', 'https://confidential.example', FALSE, CURRENT_TIMESTAMP)",
    "INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) VALUES ('44444444-4444-4444-8444-444444444444', 'empty', 'https://empty.example', FALSE, CURRENT_TIMESTAMP)",
    r#"INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent)
       VALUES ('hatid-cli', '11111111-1111-4111-8111-111111111111', 'hatid CLI', 'public', NULL,
               '["http://127.0.0.1/callback","http://[::1]/callback"]', '["authorization_code","refresh_token"]',
               '["openid","profile","email","groups","offline_access","hatid:admin"]', TRUE)"#,
    r#"INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent)
       VALUES ('other-app', '11111111-1111-4111-8111-111111111111', 'Other App', 'public', NULL,
               '["https://app.example/cb"]', '["authorization_code","refresh_token"]', '["openid","offline_access"]', FALSE)"#,
    r#"INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent)
       VALUES ('hatid-cli', '22222222-2222-4222-8222-222222222222', 'hatid CLI', 'public', NULL,
               '["http://127.0.0.1/callback","http://[::1]/callback"]', '["refresh_token","authorization_code"]',
               '["openid","profile","email","groups","offline_access","hatid:admin"]', TRUE)"#,
    r#"INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent)
       VALUES ('hatid-cli', '33333333-3333-4333-8333-333333333333', 'hatid CLI', 'confidential', 'stand-in-secret-hash',
               '["http://127.0.0.1/callback","http://[::1]/callback"]', '["authorization_code","refresh_token"]',
               '["openid","profile","email","groups","offline_access","hatid:admin"]', TRUE)"#,
    r#"INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent)
       VALUES ('hatid-cli', '44444444-4444-4444-8444-444444444444', 'hatid CLI', 'public', NULL,
               '["http://127.0.0.1/callback","http://[::1]/callback"]', '[]',
               '["openid","profile","email","groups","offline_access","hatid:admin"]', TRUE)"#,
];

/// Every client column, as text, in a fixed order. `CAST` makes UUID and boolean columns compare the same way on
/// both backends. Ten columns per row.
const CLIENTS_SQL: &str = "SELECT CAST(tenant_id AS TEXT), id, name, client_type, COALESCE(secret_hash, '<none>'), \
     redirect_uris_json, grant_types_json, scopes_json, CAST(skip_consent AS TEXT), post_logout_redirect_uris_json \
     FROM clients ORDER BY 1, 2";
const CLIENT_COLUMNS: usize = 10;
/// The grant column within a [`CLIENTS_SQL`] row.
const GRANTS: usize = 6;

/// One database at a point in time: the clients table row by row, and every other table as text rows.
// No `Debug`: a snapshot holds whole client rows and table contents, and must never be printed.
#[derive(PartialEq, Eq)]
struct Snapshot {
    clients: Vec<Vec<String>>,
    tables: BTreeMap<String, Vec<String>>,
}

/// The exact old built-in in its tenant: the one row migration 0013 widens.
fn is_exact_builtin(row: &[String]) -> bool {
    row[0] == TENANT_EXACT && row[1] == "hatid-cli"
}

/// The rows as migration 0013 must leave them: only the exact old built-in changes, and only its grants.
fn widened(rows: &[Vec<String>]) -> Vec<Vec<String>> {
    rows.iter()
        .map(|row| {
            let mut row = row.clone();
            if is_exact_builtin(&row) {
                assert!(
                    row[GRANTS] == OLD_GRANTS,
                    "the built-in still has the old grants before 0013"
                );
                row[GRANTS] = WIDENED_GRANTS.to_owned();
            }
            row
        })
        .collect()
}

fn without_exact_builtin(rows: &[Vec<String>]) -> Vec<&Vec<String>> {
    rows.iter().filter(|row| !is_exact_builtin(row)).collect()
}

fn grant_of(rows: &[Vec<String>], tenant: &str, id: &str) -> String {
    rows.iter()
        .find(|row| row[0] == tenant && row[1] == id)
        .unwrap_or_else(|| panic!("a built-in client row is stored"))[GRANTS]
        .clone()
}

/// The populated 0010 shape: every fixture table and `signing_keys` hold rows before the upgrade, so an empty
/// snapshot cannot pass by accident. The fixture adds one client; each [`POPULATE`] client adds one more.
fn assert_populated(before: &Snapshot) {
    for table in UPGRADE_FIXTURE_TABLES.iter().chain(["signing_keys"].iter()) {
        let rows = before
            .tables
            .get(*table)
            .unwrap_or_else(|| panic!("{table} exists at 0012"));
        assert!(!rows.is_empty(), "{table} holds rows before the upgrade");
    }
    let variants = POPULATE
        .iter()
        .filter(|statement| statement.contains("INSERT INTO clients"))
        .count();
    assert_eq!(
        before.clients.len(),
        variants + 1,
        "the fixture's built-in plus every client variant is stored"
    );
}

/// Every table except `clients` (compared row by row by the caller). `device_grants` is new in 0013, so it is
/// checked for existence and emptiness rather than compared with the 0012 snapshot.
fn assert_other_tables_preserved(before: &Snapshot, after: &Snapshot) {
    let mut before_tables = before.tables.clone();
    let mut after_tables = after.tables.clone();
    before_tables.remove("clients");
    after_tables.remove("clients");
    expect_new_device_grants(&mut after_tables);
    expect_new_password_credentials(&mut after_tables);
    assert!(
        after_tables == before_tables,
        "every other populated table is unchanged"
    );
}

// ---- SQLite ----------------------------------------------------------------------------------------------------

async fn sqlite_pool(url: &str) -> SqlitePool {
    SqlitePoolOptions::new()
        .connect(url)
        .await
        .expect("connect to the file database")
}

async fn sqlite_snapshot(url: &str) -> Snapshot {
    let pool = sqlite_pool(url).await;
    let rows = sqlx::query(CLIENTS_SQL)
        .fetch_all(&pool)
        .await
        .expect("read clients");
    let clients = rows
        .iter()
        .map(|row| {
            (0..CLIENT_COLUMNS)
                .map(|i| row.get::<String, _>(i))
                .collect()
        })
        .collect();
    pool.close().await;
    let mut conn = sqlx::SqliteConnection::connect(url)
        .await
        .expect("inspection connection");
    let tables = sqlite_table_snapshot(&mut conn).await;
    Snapshot { clients, tables }
}

/// The 0010 file populated with the fixtures, upgraded to 0012, its snapshot, then the same file after the store
/// has run migration 0013.
async fn sqlite_before_and_after() -> (Snapshot, Snapshot) {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let legacy = sqlite_pool(&url).await;
    sqlx::migrate!("migrations/sqlite")
        .run_to(10, &legacy)
        .await
        .expect("migrate to 0010");
    let (tenant, alice) = (TenantId(Uuid::new_v4()), UserId(Uuid::new_v4()));
    sqlite_0010_population(&legacy, &tenant, &alice).await;
    for statement in POPULATE {
        sqlx::query(statement)
            .execute(&legacy)
            .await
            .expect("add the client variants");
    }
    sqlx::migrate!("migrations/sqlite")
        .run_to(12, &legacy)
        .await
        .expect("upgrade to 0012");
    legacy.close().await;
    let before = sqlite_snapshot(&url).await;
    assert_populated(&before);
    let store = SqliteStore::open(&url)
        .await
        .expect("the store runs migration 0013");
    drop(store);
    assert_0015_defaults_sqlite(&url).await;
    let after = sqlite_snapshot(&url).await;
    (before, after)
}

/// M01 (SQLite): the exact old built-in is widened to the device grant, and nothing else in the database changes.
#[tokio::test]
async fn m01_sqlite_exact_old_builtin_is_widened_and_nothing_else_changes() {
    let (before, after) = sqlite_before_and_after().await;
    assert!(
        after.clients == widened(&before.clients),
        "only the exact old built-in changes, and only its grants"
    );
    assert_other_tables_preserved(&before, &after);
}

/// M02 (SQLite): the external, reordered, confidential and empty-grants built-ins keep their grants exactly.
#[tokio::test]
async fn m02_sqlite_external_modified_confidential_and_empty_clients_keep_their_grants() {
    let (before, after) = sqlite_before_and_after().await;
    assert_m02(&before, &after);
}

/// The M02 expectations, shared by both backends.
fn assert_m02(before: &Snapshot, after: &Snapshot) {
    assert!(
        grant_of(&after.clients, TENANT_EXACT, "other-app") == OLD_GRANTS,
        "an external public client keeps its grants"
    );
    assert!(
        grant_of(&after.clients, TENANT_REORDERED, "hatid-cli")
            == r#"["refresh_token","authorization_code"]"#,
        "an operator-reordered built-in keeps its grants"
    );
    assert!(
        grant_of(&after.clients, TENANT_CONFIDENTIAL, "hatid-cli") == OLD_GRANTS,
        "a confidential built-in keeps its grants"
    );
    assert!(
        grant_of(&after.clients, TENANT_EMPTY, "hatid-cli") == "[]",
        "a built-in with empty grants keeps them"
    );
    assert!(
        without_exact_builtin(&after.clients) == without_exact_builtin(&before.clients),
        "every other client row is byte-identical"
    );
    assert_other_tables_preserved(before, after);
}

// ---- PostgreSQL 17 ---------------------------------------------------------------------------------------------

fn pg_options(url: &str, schema: &str) -> PgConnectOptions {
    PgConnectOptions::from_str(url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema)])
}

async fn pg_pool(options: PgConnectOptions) -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .expect("connect to the test schema")
}

async fn pg_snapshot(options: &PgConnectOptions) -> Snapshot {
    let mut conn = PgConnection::connect_with(options)
        .await
        .expect("inspection connection");
    let rows = sqlx::query(CLIENTS_SQL)
        .fetch_all(&mut conn)
        .await
        .expect("read clients");
    let clients = rows
        .iter()
        .map(|row| {
            (0..CLIENT_COLUMNS)
                .map(|i| row.get::<String, _>(i))
                .collect()
        })
        .collect();
    let tables = postgres_table_snapshot(&mut conn).await;
    Snapshot { clients, tables }
}

/// The 0010 schema populated with the fixtures, upgraded to 0012, its snapshot, then the same schema after the
/// store has run migration 0013. `None` when `HATID_TEST_POSTGRES_URL` is not set.
async fn pg_before_and_after() -> Option<(Snapshot, Snapshot)> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL migration tests: HATID_TEST_POSTGRES_URL is not set");
        return None;
    };
    let schema = create_postgres_schema(&url).await;
    let options = pg_options(&url, &schema);
    let legacy = pg_pool(options.clone()).await;
    sqlx::migrate!("migrations/postgres")
        .run_to(10, &legacy)
        .await
        .expect("migrate to 0010");
    let (tenant, alice) = (TenantId(Uuid::new_v4()), UserId(Uuid::new_v4()));
    postgres_0010_population(&legacy, &tenant, &alice).await;
    for statement in POPULATE {
        sqlx::query(statement)
            .execute(&legacy)
            .await
            .expect("add the client variants");
    }
    sqlx::migrate!("migrations/postgres")
        .run_to(12, &legacy)
        .await
        .expect("upgrade to 0012");
    legacy.close().await;
    let before = pg_snapshot(&options).await;
    assert_populated(&before);
    let store = PgStore::connect_with(options.clone())
        .await
        .expect("the store runs migration 0013");
    drop(store);
    assert_0015_defaults_postgres(&options).await;
    let after = pg_snapshot(&options).await;
    Some((before, after))
}

/// M01 (PostgreSQL 17): the exact old built-in is widened to the device grant, and nothing else changes.
#[tokio::test]
async fn m01_postgres_exact_old_builtin_is_widened_and_nothing_else_changes() {
    let Some((before, after)) = pg_before_and_after().await else {
        return;
    };
    assert!(
        after.clients == widened(&before.clients),
        "only the exact old built-in changes, and only its grants"
    );
    assert_other_tables_preserved(&before, &after);
}

/// M02 (PostgreSQL 17): the external, reordered, confidential and empty-grants built-ins keep their grants.
#[tokio::test]
async fn m02_postgres_external_modified_confidential_and_empty_clients_keep_their_grants() {
    let Some((before, after)) = pg_before_and_after().await else {
        return;
    };
    assert_m02(&before, &after);
}

#[tokio::test]
async fn sqlite_0014_preserves_populated_0013_and_legacy_writer() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let pool = sqlite_pool(&url).await;
    sqlx::migrate!("migrations/sqlite")
        .run_to(10, &pool)
        .await
        .expect("0010");
    sqlite_0010_population(&pool, &TenantId(Uuid::new_v4()), &UserId(Uuid::new_v4())).await;
    for statement in POPULATE {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .expect("fixture");
    }
    sqlx::migrate!("migrations/sqlite")
        .run_to(13, &pool)
        .await
        .expect("0013");
    let before = sqlite_snapshot(&url).await;
    assert_populated(&before);
    sqlx::migrate!("migrations/sqlite")
        .run(&pool)
        .await
        .expect("0014");
    let mut after = sqlite_snapshot(&url).await;
    assert!(
        matches!(after.tables.remove("service_token_revocations"), Some(rows) if rows.is_empty())
    );
    expect_new_password_credentials(&mut after.tables);
    assert!(before == after, "all existing rows are preserved");
    sqlx::query("INSERT INTO clients (tenant_id, id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent) VALUES (?1, 'legacy-writer', 'Legacy', 'public', NULL, '[]', '[]', '[]', FALSE)")
        .bind(TENANT_EXACT).execute(&pool).await.expect("legacy writer");
    sqlx::query("INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) VALUES ('55555555-5555-4555-8555-555555555555', 'legacy-writer', 'https://legacy.example', FALSE, CURRENT_TIMESTAMP)").execute(&pool).await.expect("legacy tenant");
    sqlx::query("INSERT INTO clients (tenant_id, id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent) VALUES ('55555555-5555-4555-8555-555555555555', 'hatid-cli', 'CLI', 'public', NULL, '[]', '[]', '[]', FALSE)").execute(&pool).await.expect("legacy built-in writer");
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM clients WHERE target_client_id IS NOT NULL")
            .fetch_one(&pool)
            .await
            .expect("null targets");
    assert_eq!(count, 0);
    let index: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'service_token_revocations_expiry'").fetch_one(&pool).await.expect("expiry index");
    assert_eq!(index, 1);
    let invalid = sqlx::query("INSERT INTO service_token_revocations (tenant_id, client_id, jti_hash, expires_at, revoked_at) VALUES (?1, 'fixture', 'short', '2030-01-01', '2029-01-01')").bind(TENANT_EXACT).execute(&pool).await;
    assert!(invalid.is_err());
}

#[tokio::test]
async fn postgres_0014_preserves_populated_0013_and_legacy_writer() {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL migration tests: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let schema = create_postgres_schema(&url).await;
    let options = pg_options(&url, &schema);
    let pool = pg_pool(options.clone()).await;
    sqlx::migrate!("migrations/postgres")
        .run_to(10, &pool)
        .await
        .expect("0010");
    postgres_0010_population(&pool, &TenantId(Uuid::new_v4()), &UserId(Uuid::new_v4())).await;
    for statement in POPULATE {
        sqlx::query(statement)
            .execute(&pool)
            .await
            .expect("fixture");
    }
    sqlx::migrate!("migrations/postgres")
        .run_to(13, &pool)
        .await
        .expect("0013");
    let before = pg_snapshot(&options).await;
    assert_populated(&before);
    sqlx::migrate!("migrations/postgres")
        .run(&pool)
        .await
        .expect("0014");
    let mut after = pg_snapshot(&options).await;
    assert!(
        matches!(after.tables.remove("service_token_revocations"), Some(rows) if rows.is_empty())
    );
    expect_new_password_credentials(&mut after.tables);
    assert!(before == after, "all existing rows are preserved");
    sqlx::query("INSERT INTO clients (tenant_id, id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent) VALUES ($1, 'legacy-writer', 'Legacy', 'public', NULL, '[]', '[]', '[]', FALSE)")
        .bind(Uuid::parse_str(TENANT_EXACT).expect("tenant fixture")).execute(&pool).await.expect("legacy writer");
    sqlx::query("INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) VALUES ('55555555-5555-4555-8555-555555555555', 'legacy-writer', 'https://legacy.example', FALSE, CURRENT_TIMESTAMP)").execute(&pool).await.expect("legacy tenant");
    sqlx::query("INSERT INTO clients (tenant_id, id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent) VALUES ('55555555-5555-4555-8555-555555555555', 'hatid-cli', 'CLI', 'public', NULL, '[]', '[]', '[]', FALSE)").execute(&pool).await.expect("legacy built-in writer");
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM clients WHERE target_client_id IS NOT NULL")
            .fetch_one(&pool)
            .await
            .expect("null targets");
    assert_eq!(count, 0);
    let index: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'service_token_revocations_expiry'").fetch_one(&pool).await.expect("expiry index");
    assert_eq!(index, 1);
    let invalid = sqlx::query("INSERT INTO service_token_revocations (tenant_id, client_id, jti_hash, expires_at, revoked_at) VALUES ($1, 'fixture', 'short', '2030-01-01', '2029-01-01')").bind(Uuid::parse_str(TENANT_EXACT).expect("tenant fixture")).execute(&pool).await;
    assert!(invalid.is_err());
}
