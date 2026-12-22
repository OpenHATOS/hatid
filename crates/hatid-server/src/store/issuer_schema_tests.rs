//! Migration 0017 (issue #27, P0) on both backends: the nullable `tenants.issuer_epoch` and
//! `users.passkeys_retired_at` columns, how the store reads the epoch, and `users_awaiting_passkey`.
//!
//! SQLite always runs. PostgreSQL 17 runs when `HATID_TEST_POSTGRES_URL` is set, in a schema of its own.
//! Rows the store has no method to write yet are set with raw SQL on the same database.

use std::str::FromStr as _;
use std::sync::Arc;

use hatid::{TenantId, UserId};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection as _, PgConnection, SqliteConnection};
use time::OffsetDateTime;
use uuid::Uuid;

use super::DynStore;
use super::contract_tests::{
    UPGRADE_FIXTURE_TABLES, create_postgres_schema, new_tenant, new_user_in,
    postgres_0010_population, postgres_table_snapshot, sqlite_0010_population,
    sqlite_table_snapshot,
};
use super::sqlite::{SqliteStore, encode_ts};

/// Raw SQL on the database behind a test store, for the columns the store has no method to write yet.
enum Raw {
    Sqlite(SqliteConnection),
    Postgres(PgConnection),
}

impl Raw {
    async fn set_issuer_epoch(&mut self, tenant: &TenantId, epoch: Uuid) {
        match self {
            Self::Sqlite(conn) => {
                sqlx::query("UPDATE tenants SET issuer_epoch = ?1 WHERE id = ?2")
                    .bind(epoch.to_string())
                    .bind(tenant.0.to_string())
                    .execute(conn)
                    .await
                    .expect("write the issuer epoch");
            }
            Self::Postgres(conn) => {
                sqlx::query("UPDATE tenants SET issuer_epoch = $1 WHERE id = $2")
                    .bind(epoch)
                    .bind(tenant.0)
                    .execute(conn)
                    .await
                    .expect("write the issuer epoch");
            }
        }
    }

    async fn retire_passkeys(&mut self, tenant: &TenantId, user: &UserId) {
        let at = OffsetDateTime::now_utc();
        match self {
            Self::Sqlite(conn) => {
                sqlx::query(
                    "UPDATE users SET passkeys_retired_at = ?1 WHERE tenant_id = ?2 AND id = ?3",
                )
                .bind(encode_ts(at))
                .bind(tenant.0.to_string())
                .bind(user.0.to_string())
                .execute(conn)
                .await
                .expect("retire the passkeys");
            }
            Self::Postgres(conn) => {
                sqlx::query(
                    "UPDATE users SET passkeys_retired_at = $1 WHERE tenant_id = $2 AND id = $3",
                )
                .bind(at)
                .bind(tenant.0)
                .bind(user.0)
                .execute(conn)
                .await
                .expect("retire the passkeys");
            }
        }
    }

    async fn add_passkey(&mut self, tenant: &TenantId, user: &UserId, credential: &str) {
        let at = OffsetDateTime::now_utc();
        match self {
            Self::Sqlite(conn) => {
                sqlx::query("INSERT INTO passkeys (id, tenant_id, user_id, credential_id, passkey_json, name, created_at, last_used_at) VALUES (?1, ?2, ?3, ?4, '{\"test\":true}', 'Laptop', ?5, NULL)")
                    .bind(Uuid::new_v4().to_string())
                    .bind(tenant.0.to_string())
                    .bind(user.0.to_string())
                    .bind(credential)
                    .bind(encode_ts(at))
                    .execute(conn)
                    .await
                    .expect("add a passkey");
            }
            Self::Postgres(conn) => {
                sqlx::query("INSERT INTO passkeys (id, tenant_id, user_id, credential_id, passkey_json, name, created_at, last_used_at) VALUES ($1, $2, $3, $4, '{\"test\":true}', 'Laptop', $5, NULL)")
                    .bind(Uuid::new_v4())
                    .bind(tenant.0)
                    .bind(user.0)
                    .bind(credential)
                    .bind(at)
                    .execute(conn)
                    .await
                    .expect("add a passkey");
            }
        }
    }
}

/// A fresh SQLite database in a temporary directory, with the store and a raw connection to the same file.
async fn sqlite_fixture() -> (tempfile::TempDir, DynStore, Raw) {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(SqliteStore::open(&url).await.expect("open SQLite store"));
    let raw = Raw::Sqlite(
        SqliteConnection::connect(&url)
            .await
            .expect("raw connection"),
    );
    (dir, store, raw)
}

/// A fresh PostgreSQL schema with the store and a raw connection on it. `None` when no server is configured.
async fn postgres_fixture() -> Option<(DynStore, Raw)> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL schema test: HATID_TEST_POSTGRES_URL is not set");
        return None;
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
    let raw = Raw::Postgres(
        PgConnection::connect_with(&options)
            .await
            .expect("raw connection"),
    );
    Some((store, raw))
}

/// A fresh tenant has no issuer epoch, and the epoch reads back exactly as it was written.
async fn epoch_is_null_until_written(store: DynStore, raw: &mut Raw) {
    let tenant = new_tenant(&store, "default").await;
    assert!(
        tenant.issuer_epoch.is_none(),
        "a tenant created now has no issuer epoch"
    );
    let read = store
        .default_tenant()
        .await
        .expect("read the default tenant")
        .expect("the default tenant exists");
    assert!(
        read.issuer_epoch.is_none(),
        "a stored tenant without an epoch reads as None"
    );

    let epoch = Uuid::new_v4();
    raw.set_issuer_epoch(&tenant.id, epoch).await;
    let read = store
        .default_tenant()
        .await
        .expect("read the default tenant")
        .expect("the default tenant exists");
    assert_eq!(
        read.issuer_epoch,
        Some(epoch),
        "the stored epoch reads back exactly"
    );
}

/// Only users who are tenant-scoped, retired, and without a passkey are awaiting one.
async fn awaiting_passkey_lists_retired_users_without_a_passkey(store: DynStore, raw: &mut Raw) {
    let tenant = new_tenant(&store, "default").await;
    let other = new_tenant(&store, "other").await;
    let alice = new_user_in(&store, &tenant.id, "alice").await;
    let bob = new_user_in(&store, &tenant.id, "bob").await;
    let _carol = new_user_in(&store, &tenant.id, "carol").await;
    let outsider = new_user_in(&store, &other.id, "outsider").await;

    assert!(
        store
            .users_awaiting_passkey(&tenant.id)
            .await
            .expect("list awaiting users")
            .is_empty(),
        "no user is retired yet"
    );

    raw.retire_passkeys(&tenant.id, &alice.id).await;
    raw.retire_passkeys(&tenant.id, &bob.id).await;
    raw.retire_passkeys(&other.id, &outsider.id).await;
    raw.add_passkey(&tenant.id, &bob.id, "cred-bob-reenrolled")
        .await;

    let awaiting = store
        .users_awaiting_passkey(&tenant.id)
        .await
        .expect("list awaiting users");
    assert_eq!(
        awaiting,
        vec![alice.id.clone()],
        "only the retired user with no passkey is awaiting one"
    );

    let other_awaiting = store
        .users_awaiting_passkey(&other.id)
        .await
        .expect("list awaiting users in the other tenant");
    assert_eq!(
        other_awaiting,
        vec![outsider.id.clone()],
        "the listing is scoped to the tenant"
    );
}

#[tokio::test]
async fn sqlite_issuer_epoch_is_null_until_written() {
    let (_dir, store, mut raw) = sqlite_fixture().await;
    epoch_is_null_until_written(store, &mut raw).await;
}

#[tokio::test]
async fn postgres_issuer_epoch_is_null_until_written() {
    let Some((store, mut raw)) = postgres_fixture().await else {
        return;
    };
    epoch_is_null_until_written(store, &mut raw).await;
}

#[tokio::test]
async fn sqlite_users_awaiting_passkey_is_retired_and_passkeyless_per_tenant() {
    let (_dir, store, mut raw) = sqlite_fixture().await;
    awaiting_passkey_lists_retired_users_without_a_passkey(store, &mut raw).await;
}

#[tokio::test]
async fn postgres_users_awaiting_passkey_is_retired_and_passkeyless_per_tenant() {
    let Some((store, mut raw)) = postgres_fixture().await else {
        return;
    };
    awaiting_passkey_lists_retired_users_without_a_passkey(store, &mut raw).await;
}

/// A stored epoch that is not a UUID is a read error. The error does not echo the stored text.
#[tokio::test]
async fn sqlite_malformed_issuer_epoch_is_a_read_error_without_echo() {
    let (_dir, store, mut raw) = sqlite_fixture().await;
    let tenant = new_tenant(&store, "default").await;
    let Raw::Sqlite(conn) = &mut raw else {
        panic!("the SQLite fixture holds a SQLite connection");
    };
    sqlx::query("UPDATE tenants SET issuer_epoch = ?1 WHERE id = ?2")
        .bind("zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz")
        .bind(tenant.id.0.to_string())
        .execute(conn)
        .await
        .expect("write a 36-character value");

    let read = store.default_tenant().await;
    assert!(read.is_err(), "a value that is not a UUID is refused");
    let message = format!("{:?}", read.expect_err("refused above"));
    assert!(
        !message.contains("zzzz"),
        "the read error does not echo the stored value"
    );
}

/// Migration 0017 on a populated 0016 SQLite database. Every existing table keeps its exact rows and columns,
/// the two new columns read NULL, and the store works on the upgraded database.
#[tokio::test]
async fn sqlite_0017_upgrade_adds_null_columns_and_keeps_every_row() {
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
        .run_to(16, &legacy)
        .await
        .expect("migrate to 0016");
    let (tenant, alice) = (TenantId(Uuid::new_v4()), UserId(Uuid::new_v4()));
    sqlite_0010_population(&legacy, &tenant, &alice).await;
    let mut inspect = SqliteConnection::connect(&url)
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

    let store: DynStore = Arc::new(SqliteStore::open(&url).await.expect("upgrade to 0017"));
    let mut inspect = SqliteConnection::connect(&url)
        .await
        .expect("inspection connection");
    let after = sqlite_table_snapshot(&mut inspect).await;
    assert_eq!(
        after, before,
        "every existing row and column keeps its exact values across the upgrade"
    );
    let epochs: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM tenants WHERE issuer_epoch IS NOT NULL")
            .fetch_one(&mut inspect)
            .await
            .expect("count epochs");
    assert_eq!(epochs, 0, "no tenant gains an epoch in the upgrade");
    let retired: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE passkeys_retired_at IS NOT NULL")
            .fetch_one(&mut inspect)
            .await
            .expect("count retirements");
    assert_eq!(
        retired, 0,
        "no user gains a retirement marker in the upgrade"
    );
    let recorded: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 17")
            .fetch_one(&mut inspect)
            .await
            .expect("count migration 0017");
    assert_eq!(recorded, 1, "migration 0017 is recorded once");

    let read = store
        .default_tenant()
        .await
        .expect("read the upgraded tenant")
        .expect("the upgraded tenant exists");
    assert!(
        read.issuer_epoch.is_none(),
        "the upgraded tenant has no epoch"
    );
    assert!(
        store
            .users_awaiting_passkey(&tenant)
            .await
            .expect("list awaiting users")
            .is_empty(),
        "no upgraded user is awaiting a passkey"
    );
}

/// Migration 0017 on a populated 0016 PostgreSQL database, with the same exact-snapshot checks.
#[tokio::test]
async fn postgres_0017_upgrade_adds_null_columns_and_keeps_every_row() {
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
        .run_to(16, &legacy)
        .await
        .expect("migrate to 0016");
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
            .expect("upgrade to 0017"),
    );
    let mut inspect = PgConnection::connect_with(&options)
        .await
        .expect("inspection connection");
    let after = postgres_table_snapshot(&mut inspect).await;
    assert_eq!(
        after, before,
        "every existing row and column keeps its exact values across the upgrade"
    );
    let epochs: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM tenants WHERE issuer_epoch IS NOT NULL")
            .fetch_one(&mut inspect)
            .await
            .expect("count epochs");
    assert_eq!(epochs, 0, "no tenant gains an epoch in the upgrade");
    let retired: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE passkeys_retired_at IS NOT NULL")
            .fetch_one(&mut inspect)
            .await
            .expect("count retirements");
    assert_eq!(
        retired, 0,
        "no user gains a retirement marker in the upgrade"
    );
    let recorded: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 17")
            .fetch_one(&mut inspect)
            .await
            .expect("count migration 0017");
    assert_eq!(recorded, 1, "migration 0017 is recorded once");

    let read = store
        .default_tenant()
        .await
        .expect("read the upgraded tenant")
        .expect("the upgraded tenant exists");
    assert!(
        read.issuer_epoch.is_none(),
        "the upgraded tenant has no epoch"
    );
    assert!(
        store
            .users_awaiting_passkey(&tenant)
            .await
            .expect("list awaiting users")
            .is_empty(),
        "no upgraded user is awaiting a passkey"
    );
}
