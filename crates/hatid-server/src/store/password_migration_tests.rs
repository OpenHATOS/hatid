//! Migration 0016 for password and mandatory TOTP credentials (issue #26, P2a). Each case builds a database, runs the
//! real migrator, and checks what it left behind. SQLite always runs. PostgreSQL 17 runs when
//! `HATID_TEST_POSTGRES_URL` is set, in a schema of its own.
//!
//! The cases are: a populated 0015 database keeps every row and gains an empty `password_credentials` table; the
//! `user_factors` view lists passkeys, pairs and both, per tenant; and the table refuses a second pair for one user,
//! a pair for a missing user, and a pair whose user belongs to another tenant. Stand-in values only: no real secret,
//! code or key appears here, and assertions name a fixed label only.

use std::str::FromStr;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Connection, PgConnection, PgPool, SqliteConnection, SqlitePool};

use hatid::{TenantId, UserId};
use uuid::Uuid;

use super::contract_tests::{
    UPGRADE_FIXTURE_TABLES, create_postgres_schema, expect_new_password_credentials,
    postgres_0010_population, postgres_table_snapshot, sqlite_0010_population,
    sqlite_table_snapshot,
};
use super::key_migration_tests::{assert_0015_defaults_postgres, assert_0015_defaults_sqlite};

const TENANT_A: &str = "77777777-7777-4777-8777-777777777771";
const TENANT_B: &str = "77777777-7777-4777-8777-777777777772";
const CREATED: &str = "2026-12-22T00:00:00Z";
const STAND_IN_HASH: &str = "stand-in-phc-string";

// ---- SQLite ----------------------------------------------------------------------------------------------------

fn sqlite_url(dir: &tempfile::TempDir) -> String {
    format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display())
}

/// A pool that enforces foreign keys, as the store does.
async fn sqlite_pool(url: &str) -> SqlitePool {
    let options = SqliteConnectOptions::from_str(url)
        .expect("valid SQLite URL")
        .foreign_keys(true);
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("connect to the file database")
}

async fn sqlite_tenant(pool: &SqlitePool, id: &str, slug: &str) {
    sqlx::query("INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) VALUES (?1, ?2, ?3, FALSE, ?4)")
        .bind(id)
        .bind(slug)
        .bind(format!("https://{slug}.example"))
        .bind(CREATED)
        .execute(pool)
        .await
        .expect("insert tenant");
}

/// A principal and its user, with the given tenant and username.
async fn sqlite_user(pool: &SqlitePool, tenant: &str, user: &str, username: &str) {
    sqlx::query(
        "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES (?1, ?2, 'user', ?3)",
    )
    .bind(user)
    .bind(tenant)
    .bind(CREATED)
    .execute(pool)
    .await
    .expect("insert principal");
    sqlx::query("INSERT INTO users (id, tenant_id, username, created_at) VALUES (?1, ?2, ?3, ?4)")
        .bind(user)
        .bind(tenant)
        .bind(username)
        .bind(CREATED)
        .execute(pool)
        .await
        .expect("insert user");
}

async fn sqlite_passkey(pool: &SqlitePool, tenant: &str, user: &str, credential: &str) {
    sqlx::query("INSERT INTO passkeys (id, tenant_id, user_id, credential_id, passkey_json, name, created_at, last_used_at) VALUES (?1, ?2, ?3, ?4, '{}', 'Key', ?5, NULL)")
        .bind(Uuid::new_v4().to_string())
        .bind(tenant)
        .bind(user)
        .bind(credential)
        .bind(CREATED)
        .execute(pool)
        .await
        .expect("insert passkey");
}

/// Inserts one pair, and returns the error if the database refuses it.
async fn sqlite_pair(
    pool: &SqlitePool,
    id: &str,
    tenant: &str,
    user: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO password_credentials (id, tenant_id, user_id, password_hash, sealed_totp_key, last_totp_step, created_at, last_used_at) VALUES (?1, ?2, ?3, ?4, x'0a0b0c', 0, ?5, NULL)")
        .bind(id)
        .bind(tenant)
        .bind(user)
        .bind(STAND_IN_HASH)
        .bind(CREATED)
        .execute(pool)
        .await
        .map(|_| ())
}

async fn sqlite_factors(pool: &SqlitePool, tenant: &str, user: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM user_factors WHERE tenant_id = ?1 AND user_id = ?2")
        .bind(tenant)
        .bind(user)
        .fetch_one(pool)
        .await
        .expect("count factors")
}

/// SQLite: a populated 0015 database keeps every existing row exactly, gains an empty `password_credentials`, and
/// the new view lists the one existing passkey.
#[tokio::test]
async fn sqlite_0016_keeps_every_existing_row() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = sqlite_url(&dir);
    let pool = sqlite_pool(&url).await;
    sqlx::migrate!("migrations/sqlite")
        .run_to(10, &pool)
        .await
        .expect("migrate to 0010");
    let (tenant, alice) = (TenantId(Uuid::new_v4()), UserId(Uuid::new_v4()));
    sqlite_0010_population(&pool, &tenant, &alice).await;
    sqlx::migrate!("migrations/sqlite")
        .run_to(15, &pool)
        .await
        .expect("migrate to 0015");
    let mut inspect = SqliteConnection::connect(&url)
        .await
        .expect("inspection connection");
    let before = sqlite_table_snapshot(&mut inspect).await;
    for table in UPGRADE_FIXTURE_TABLES {
        assert_eq!(
            before[table].len(),
            1,
            "{table} is populated before the upgrade"
        );
    }

    sqlx::migrate!("migrations/sqlite")
        .run(&pool)
        .await
        .expect("migrate to head");
    pool.close().await;

    let mut inspect = SqliteConnection::connect(&url)
        .await
        .expect("inspection connection");
    let mut after = sqlite_table_snapshot(&mut inspect).await;
    expect_new_password_credentials(&mut after);
    assert_eq!(
        after, before,
        "every existing row keeps its exact values across the upgrade"
    );
    let factors: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_factors WHERE tenant_id = ?1 AND user_id = ?2 AND id = 'pk-legacy'",
    )
    .bind(tenant.0.to_string())
    .bind(alice.0.to_string())
    .fetch_one(&mut inspect)
    .await
    .expect("count the legacy passkey in the view");
    assert_eq!(factors, 1, "the view lists the existing passkey");
    let recorded: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 16 AND success")
            .fetch_one(&mut inspect)
            .await
            .expect("count migration 0016");
    assert_eq!(recorded, 1, "migration 0016 is recorded once");
    assert_0015_defaults_sqlite(&url).await;
}

/// SQLite: the view lists a passkey, a pair, or both, per user and per tenant. A username shared with another tenant
/// does not mix the two.
#[tokio::test]
async fn sqlite_0016_user_factors_show_passkeys_pairs_and_both_per_tenant() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = sqlite_url(&dir);
    let pool = sqlite_pool(&url).await;
    sqlx::migrate!("migrations/sqlite")
        .run(&pool)
        .await
        .expect("migrate to head");
    sqlite_tenant(&pool, TENANT_A, "a").await;
    sqlite_tenant(&pool, TENANT_B, "b").await;
    let (passkey_only, pair_only, both, neither) = (
        Uuid::new_v4().to_string(),
        Uuid::new_v4().to_string(),
        Uuid::new_v4().to_string(),
        Uuid::new_v4().to_string(),
    );
    let other_pair = Uuid::new_v4().to_string();
    sqlite_user(&pool, TENANT_A, &passkey_only, "passkey-only").await;
    sqlite_user(&pool, TENANT_A, &pair_only, "pair-only").await;
    sqlite_user(&pool, TENANT_A, &both, "both").await;
    sqlite_user(&pool, TENANT_A, &neither, "neither").await;
    sqlite_user(&pool, TENANT_B, &other_pair, "pair-only").await;
    sqlite_passkey(&pool, TENANT_A, &passkey_only, "cred-passkey-only").await;
    sqlite_passkey(&pool, TENANT_A, &both, "cred-both").await;
    sqlite_pair(&pool, &Uuid::new_v4().to_string(), TENANT_A, &pair_only)
        .await
        .expect("a pair for a user of tenant A");
    sqlite_pair(&pool, &Uuid::new_v4().to_string(), TENANT_A, &both)
        .await
        .expect("a pair for the user who also has a passkey");
    sqlite_pair(&pool, &Uuid::new_v4().to_string(), TENANT_B, &other_pair)
        .await
        .expect("a pair for the same username in tenant B");

    assert_eq!(
        sqlite_factors(&pool, TENANT_A, &passkey_only).await,
        1,
        "passkey only"
    );
    assert_eq!(
        sqlite_factors(&pool, TENANT_A, &pair_only).await,
        1,
        "pair only"
    );
    assert_eq!(
        sqlite_factors(&pool, TENANT_A, &both).await,
        2,
        "passkey and pair"
    );
    assert_eq!(
        sqlite_factors(&pool, TENANT_A, &neither).await,
        0,
        "no factor"
    );
    assert_eq!(
        sqlite_factors(&pool, TENANT_B, &other_pair).await,
        1,
        "tenant B pair"
    );
    assert_eq!(
        sqlite_factors(&pool, TENANT_A, &other_pair).await,
        0,
        "tenant B's user has no factor under tenant A"
    );
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_factors")
        .fetch_one(&pool)
        .await
        .expect("count all factors");
    assert_eq!(total, 5, "two passkeys and three pairs, one row each");
}

/// SQLite: the table refuses a second pair for one user, a pair for a missing user, a pair for another tenant's
/// user, and a pair for a missing tenant.
#[tokio::test]
async fn sqlite_0016_password_credentials_enforce_uniqueness_and_foreign_keys() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = sqlite_url(&dir);
    let pool = sqlite_pool(&url).await;
    sqlx::migrate!("migrations/sqlite")
        .run(&pool)
        .await
        .expect("migrate to head");
    sqlite_tenant(&pool, TENANT_A, "a").await;
    sqlite_tenant(&pool, TENANT_B, "b").await;
    let (alice, bob) = (Uuid::new_v4().to_string(), Uuid::new_v4().to_string());
    sqlite_user(&pool, TENANT_A, &alice, "alice").await;
    sqlite_user(&pool, TENANT_B, &bob, "bob").await;
    sqlite_pair(&pool, &Uuid::new_v4().to_string(), TENANT_A, &alice)
        .await
        .expect("the first pair for alice");

    let duplicate = sqlite_pair(&pool, &Uuid::new_v4().to_string(), TENANT_A, &alice).await;
    assert!(
        duplicate
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error)
            .is_some_and(sqlx::error::DatabaseError::is_unique_violation),
        "a second pair for one user is a unique violation"
    );
    let missing_user = sqlite_pair(
        &pool,
        &Uuid::new_v4().to_string(),
        TENANT_A,
        &Uuid::new_v4().to_string(),
    )
    .await;
    assert!(
        missing_user
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error)
            .is_some_and(sqlx::error::DatabaseError::is_foreign_key_violation),
        "a pair for a user that does not exist is a foreign key violation"
    );
    let cross_tenant = sqlite_pair(&pool, &Uuid::new_v4().to_string(), TENANT_A, &bob).await;
    assert!(
        cross_tenant
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error)
            .is_some_and(sqlx::error::DatabaseError::is_foreign_key_violation),
        "a pair cannot point at a user of another tenant"
    );
    let missing_tenant = sqlite_pair(
        &pool,
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        &alice,
    )
    .await;
    assert!(
        missing_tenant
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error)
            .is_some_and(sqlx::error::DatabaseError::is_foreign_key_violation),
        "a pair for a tenant that does not exist is a foreign key violation"
    );
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM password_credentials")
        .fetch_one(&pool)
        .await
        .expect("count pairs");
    assert_eq!(count, 1, "the refused rows were not stored");
}

// ---- PostgreSQL 17 ---------------------------------------------------------------------------------------------

/// A fresh PostgreSQL pool in its own schema, or `None` when `HATID_TEST_POSTGRES_URL` is not set.
async fn postgres_pool() -> Option<(PgPool, PgConnectOptions)> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!(
            "skipping PostgreSQL password migration tests: HATID_TEST_POSTGRES_URL is not set"
        );
        return None;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(options.clone())
        .await
        .expect("connect to the test schema");
    Some((pool, options))
}

async fn pg_tenant(pool: &PgPool, id: &str, slug: &str) {
    sqlx::query("INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) VALUES ($1::uuid, $2, $3, FALSE, now())")
        .bind(id)
        .bind(slug)
        .bind(format!("https://{slug}.example"))
        .execute(pool)
        .await
        .expect("insert tenant");
}

async fn pg_user(pool: &PgPool, tenant: &str, user: &str, username: &str) {
    sqlx::query("INSERT INTO principals (id, tenant_id, kind, created_at) VALUES ($1::uuid, $2::uuid, 'user', now())")
        .bind(user)
        .bind(tenant)
        .execute(pool)
        .await
        .expect("insert principal");
    sqlx::query("INSERT INTO users (id, tenant_id, username, created_at) VALUES ($1::uuid, $2::uuid, $3, now())")
        .bind(user)
        .bind(tenant)
        .bind(username)
        .execute(pool)
        .await
        .expect("insert user");
}

async fn pg_passkey(pool: &PgPool, tenant: &str, user: &str, credential: &str) {
    sqlx::query("INSERT INTO passkeys (id, tenant_id, user_id, credential_id, passkey_json, name, created_at, last_used_at) VALUES ($1::uuid, $2::uuid, $3::uuid, $4, '{}', 'Key', now(), NULL)")
        .bind(Uuid::new_v4().to_string())
        .bind(tenant)
        .bind(user)
        .bind(credential)
        .execute(pool)
        .await
        .expect("insert passkey");
}

async fn pg_pair(pool: &PgPool, id: &str, tenant: &str, user: &str) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO password_credentials (id, tenant_id, user_id, password_hash, sealed_totp_key, last_totp_step, created_at, last_used_at) VALUES ($1::uuid, $2::uuid, $3::uuid, $4, '\\x0a0b0c'::bytea, 0, now(), NULL)")
        .bind(id)
        .bind(tenant)
        .bind(user)
        .bind(STAND_IN_HASH)
        .execute(pool)
        .await
        .map(|_| ())
}

async fn pg_factors(pool: &PgPool, tenant: &str, user: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_factors WHERE tenant_id = $1::uuid AND user_id = $2::uuid",
    )
    .bind(tenant)
    .bind(user)
    .fetch_one(pool)
    .await
    .expect("count factors")
}

/// PostgreSQL 17 version of [`sqlite_0016_keeps_every_existing_row`].
#[tokio::test]
async fn postgres_0016_keeps_every_existing_row() {
    let Some((pool, options)) = postgres_pool().await else {
        return;
    };
    sqlx::migrate!("migrations/postgres")
        .run_to(10, &pool)
        .await
        .expect("migrate to 0010");
    let (tenant, alice) = (TenantId(Uuid::new_v4()), UserId(Uuid::new_v4()));
    postgres_0010_population(&pool, &tenant, &alice).await;
    sqlx::migrate!("migrations/postgres")
        .run_to(15, &pool)
        .await
        .expect("migrate to 0015");
    let mut inspect = PgConnection::connect_with(&options)
        .await
        .expect("inspection connection");
    let before = postgres_table_snapshot(&mut inspect).await;
    for table in UPGRADE_FIXTURE_TABLES {
        assert_eq!(
            before[table].len(),
            1,
            "{table} is populated before the upgrade"
        );
    }

    sqlx::migrate!("migrations/postgres")
        .run(&pool)
        .await
        .expect("migrate to head");
    pool.close().await;

    let mut inspect = PgConnection::connect_with(&options)
        .await
        .expect("inspection connection");
    let mut after = postgres_table_snapshot(&mut inspect).await;
    expect_new_password_credentials(&mut after);
    assert_eq!(
        after, before,
        "every existing row keeps its exact values across the upgrade"
    );
    let factors: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_factors")
        .fetch_one(&mut inspect)
        .await
        .expect("count factors in the view");
    assert_eq!(factors, 1, "the view lists the existing passkey");
    let recorded: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 16 AND success")
            .fetch_one(&mut inspect)
            .await
            .expect("count migration 0016");
    assert_eq!(recorded, 1, "migration 0016 is recorded once");
    assert_0015_defaults_postgres(&options).await;
}

/// PostgreSQL 17 version of [`sqlite_0016_user_factors_show_passkeys_pairs_and_both_per_tenant`].
#[tokio::test]
async fn postgres_0016_user_factors_show_passkeys_pairs_and_both_per_tenant() {
    let Some((pool, _options)) = postgres_pool().await else {
        return;
    };
    sqlx::migrate!("migrations/postgres")
        .run(&pool)
        .await
        .expect("migrate to head");
    pg_tenant(&pool, TENANT_A, "a").await;
    pg_tenant(&pool, TENANT_B, "b").await;
    let (passkey_only, pair_only, both, neither) = (
        Uuid::new_v4().to_string(),
        Uuid::new_v4().to_string(),
        Uuid::new_v4().to_string(),
        Uuid::new_v4().to_string(),
    );
    let other_pair = Uuid::new_v4().to_string();
    pg_user(&pool, TENANT_A, &passkey_only, "passkey-only").await;
    pg_user(&pool, TENANT_A, &pair_only, "pair-only").await;
    pg_user(&pool, TENANT_A, &both, "both").await;
    pg_user(&pool, TENANT_A, &neither, "neither").await;
    pg_user(&pool, TENANT_B, &other_pair, "pair-only").await;
    pg_passkey(&pool, TENANT_A, &passkey_only, "cred-passkey-only").await;
    pg_passkey(&pool, TENANT_A, &both, "cred-both").await;
    pg_pair(&pool, &Uuid::new_v4().to_string(), TENANT_A, &pair_only)
        .await
        .expect("a pair for a user of tenant A");
    pg_pair(&pool, &Uuid::new_v4().to_string(), TENANT_A, &both)
        .await
        .expect("a pair for the user who also has a passkey");
    pg_pair(&pool, &Uuid::new_v4().to_string(), TENANT_B, &other_pair)
        .await
        .expect("a pair for the same username in tenant B");

    assert_eq!(
        pg_factors(&pool, TENANT_A, &passkey_only).await,
        1,
        "passkey only"
    );
    assert_eq!(
        pg_factors(&pool, TENANT_A, &pair_only).await,
        1,
        "pair only"
    );
    assert_eq!(
        pg_factors(&pool, TENANT_A, &both).await,
        2,
        "passkey and pair"
    );
    assert_eq!(pg_factors(&pool, TENANT_A, &neither).await, 0, "no factor");
    assert_eq!(
        pg_factors(&pool, TENANT_B, &other_pair).await,
        1,
        "tenant B pair"
    );
    assert_eq!(
        pg_factors(&pool, TENANT_A, &other_pair).await,
        0,
        "tenant B's user has no factor under tenant A"
    );
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_factors")
        .fetch_one(&pool)
        .await
        .expect("count all factors");
    assert_eq!(total, 5, "two passkeys and three pairs, one row each");
}

/// PostgreSQL 17 version of [`sqlite_0016_password_credentials_enforce_uniqueness_and_foreign_keys`].
#[tokio::test]
async fn postgres_0016_password_credentials_enforce_uniqueness_and_foreign_keys() {
    let Some((pool, _options)) = postgres_pool().await else {
        return;
    };
    sqlx::migrate!("migrations/postgres")
        .run(&pool)
        .await
        .expect("migrate to head");
    pg_tenant(&pool, TENANT_A, "a").await;
    pg_tenant(&pool, TENANT_B, "b").await;
    let (alice, bob) = (Uuid::new_v4().to_string(), Uuid::new_v4().to_string());
    pg_user(&pool, TENANT_A, &alice, "alice").await;
    pg_user(&pool, TENANT_B, &bob, "bob").await;
    pg_pair(&pool, &Uuid::new_v4().to_string(), TENANT_A, &alice)
        .await
        .expect("the first pair for alice");

    let duplicate = pg_pair(&pool, &Uuid::new_v4().to_string(), TENANT_A, &alice).await;
    assert!(
        duplicate
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error)
            .is_some_and(sqlx::error::DatabaseError::is_unique_violation),
        "a second pair for one user is a unique violation"
    );
    let missing_user = pg_pair(
        &pool,
        &Uuid::new_v4().to_string(),
        TENANT_A,
        &Uuid::new_v4().to_string(),
    )
    .await;
    assert!(
        missing_user
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error)
            .is_some_and(sqlx::error::DatabaseError::is_foreign_key_violation),
        "a pair for a user that does not exist is a foreign key violation"
    );
    let cross_tenant = pg_pair(&pool, &Uuid::new_v4().to_string(), TENANT_A, &bob).await;
    assert!(
        cross_tenant
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error)
            .is_some_and(sqlx::error::DatabaseError::is_foreign_key_violation),
        "a pair cannot point at a user of another tenant"
    );
    let missing_tenant = pg_pair(
        &pool,
        &Uuid::new_v4().to_string(),
        &Uuid::new_v4().to_string(),
        &alice,
    )
    .await;
    assert!(
        missing_tenant
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error)
            .is_some_and(sqlx::error::DatabaseError::is_foreign_key_violation),
        "a pair for a tenant that does not exist is a foreign key violation"
    );
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM password_credentials")
        .fetch_one(&pool)
        .await
        .expect("count pairs");
    assert_eq!(count, 1, "the refused rows were not stored");
}
