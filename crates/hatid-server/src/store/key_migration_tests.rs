//! Migration 0015 for signing key lifecycle (issue #25, P0). Each case builds a database at migration 0014, adds
//! rows through raw SQL, runs the real migrator to head, and checks what it left behind. SQLite always runs.
//! PostgreSQL 17 runs when `HATID_TEST_POSTGRES_URL` is set, in a schema of its own.
//!
//! The cases are: an ES256-only database keeps its key and clients; three open keys of one algorithm close to
//! one; a second open key of one algorithm is refused by the database, while another algorithm or tenant is not;
//! an unknown client ID token algorithm is refused. No key material is printed. Assertions name a fixed label only.

use std::str::FromStr;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::{Connection, PgPool, SqlitePool};

use hatid::TenantId;
use time::OffsetDateTime;
use uuid::Uuid;

use super::Store;
use super::contract_tests::create_postgres_schema;
use super::postgres::PgStore;
use super::sqlite::{SqliteStore, encode_ts};

const TENANT_ES_ONLY: &str = "66666666-6666-4666-8666-666666666661";
const TENANT_DUPLICATES: &str = "66666666-6666-4666-8666-666666666662";
const TENANT_OTHER: &str = "66666666-6666-4666-8666-666666666663";
const CREATED_EARLY: &str = "2026-12-20T00:00:00Z";
const CREATED_MIDDLE: &str = "2026-12-21T00:00:00Z";
const CREATED_LATE: &str = "2026-12-22T00:00:00Z";

fn sqlite_url(dir: &tempfile::TempDir) -> String {
    format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display())
}

async fn sqlite_pool(url: &str) -> SqlitePool {
    SqlitePoolOptions::new()
        .connect(url)
        .await
        .expect("connect to the file database")
}

async fn sqlite_tenant(pool: &SqlitePool, id: &str, slug: &str) {
    sqlx::query("INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) VALUES (?1, ?2, ?3, FALSE, CURRENT_TIMESTAMP)")
        .bind(id)
        .bind(slug)
        .bind(format!("https://{slug}.example"))
        .execute(pool)
        .await
        .expect("insert tenant");
}

async fn sqlite_key(pool: &SqlitePool, tenant: &str, kid: &str, alg: &str, created: &str) {
    sqlx::query("INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, created_at, retired_at) VALUES (?1, ?2, ?3, x'0a0b0c', ?4, ?5, NULL)")
        .bind(kid)
        .bind(tenant)
        .bind(alg)
        .bind(format!(r#"{{"kid":"{kid}"}}"#))
        .bind(created)
        .execute(pool)
        .await
        .expect("insert signing key");
}

async fn sqlite_client(pool: &SqlitePool, tenant: &str) {
    sqlx::query("INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent) VALUES ('hatid-cli', ?1, 'hatid CLI', 'public', NULL, '[]', '[]', '[]', TRUE)")
        .bind(tenant)
        .execute(pool)
        .await
        .expect("insert client");
}

/// SQLite: a database that only ever held ES256 keeps its key bytes and JWK, its clients read ES256, and the new
/// columns stay null until the store fills them.
#[tokio::test]
async fn sqlite_0015_keeps_an_es256_only_database() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = sqlite_url(&dir);
    let pool = sqlite_pool(&url).await;
    sqlx::migrate!("migrations/sqlite")
        .run_to(14, &pool)
        .await
        .expect("migrate to 0014");
    sqlite_tenant(&pool, TENANT_ES_ONLY, "es-only").await;
    sqlite_client(&pool, TENANT_ES_ONLY).await;
    sqlite_key(&pool, TENANT_ES_ONLY, "kid-es", "ES256", CREATED_EARLY).await;
    let before: (String, Vec<u8>, String) = sqlx::query_as(
        "SELECT kid, sealed_private_key, public_jwk_json FROM signing_keys WHERE kid = 'kid-es'",
    )
    .fetch_one(&pool)
    .await
    .expect("read the key before the upgrade");

    sqlx::migrate!("migrations/sqlite")
        .run(&pool)
        .await
        .expect("migrate to head");

    let after: (String, Vec<u8>, String) = sqlx::query_as(
        "SELECT kid, sealed_private_key, public_jwk_json FROM signing_keys WHERE kid = 'kid-es'",
    )
    .fetch_one(&pool)
    .await
    .expect("read the key after the upgrade");
    assert!(
        before == after,
        "the key keeps its kid, sealed bytes and JWK"
    );
    let untouched: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signing_keys WHERE kid = 'kid-es' AND retired_at IS NULL AND activate_at IS NULL AND sealed_public_jwk IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("count the upgraded key");
    assert!(
        untouched == 1,
        "the key stays open, with no activation time and no sealed public copy"
    );
    let alg: String = sqlx::query_scalar(
        "SELECT id_token_signed_response_alg FROM clients WHERE id = 'hatid-cli'",
    )
    .fetch_one(&pool)
    .await
    .expect("read the client algorithm");
    assert!(alg == "ES256", "an existing client reads ES256");
}

/// SQLite: three open keys of one algorithm close to one. Each older key ends at its successor's creation time.
#[tokio::test]
async fn sqlite_0015_closes_duplicate_open_keys() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = sqlite_url(&dir);
    let pool = sqlite_pool(&url).await;
    sqlx::migrate!("migrations/sqlite")
        .run_to(14, &pool)
        .await
        .expect("migrate to 0014");
    sqlite_tenant(&pool, TENANT_DUPLICATES, "duplicates").await;
    sqlite_key(&pool, TENANT_DUPLICATES, "kid-a", "ES256", CREATED_EARLY).await;
    sqlite_key(&pool, TENANT_DUPLICATES, "kid-b", "ES256", CREATED_MIDDLE).await;
    sqlite_key(&pool, TENANT_DUPLICATES, "kid-c", "ES256", CREATED_LATE).await;

    sqlx::migrate!("migrations/sqlite")
        .run(&pool)
        .await
        .expect("migrate to head");

    let open: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signing_keys WHERE tenant_id = ?1 AND alg = 'ES256' AND retired_at IS NULL",
    )
    .bind(TENANT_DUPLICATES)
    .fetch_one(&pool)
    .await
    .expect("count open keys");
    assert!(open == 1, "one open ES256 key remains");
    let newest_open: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signing_keys WHERE kid = 'kid-c' AND retired_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("read the newest key");
    assert!(newest_open == 1, "the newest key is the one left open");
    let a_ends_at_b: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signing_keys a JOIN signing_keys b ON b.kid = 'kid-b' WHERE a.kid = 'kid-a' AND a.retired_at = b.created_at",
    )
    .fetch_one(&pool)
    .await
    .expect("compare kid-a with kid-b");
    assert!(a_ends_at_b == 1, "kid-a ends at the creation of kid-b");
    let b_ends_at_c: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signing_keys a JOIN signing_keys b ON b.kid = 'kid-c' WHERE a.kid = 'kid-b' AND a.retired_at = b.created_at",
    )
    .fetch_one(&pool)
    .await
    .expect("compare kid-b with kid-c");
    assert!(b_ends_at_c == 1, "kid-b ends at the creation of kid-c");
}

/// SQLite: the database refuses a second open key of one algorithm for one tenant. Another algorithm, or another
/// tenant, is accepted. A client's ID token algorithm outside ES256 and RS256 is refused.
#[tokio::test]
async fn sqlite_0015_refuses_a_second_open_key_and_unknown_client_algorithm() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = sqlite_url(&dir);
    let pool = sqlite_pool(&url).await;
    sqlx::migrate!("migrations/sqlite")
        .run(&pool)
        .await
        .expect("migrate to head");
    sqlite_tenant(&pool, TENANT_OTHER, "other").await;
    sqlite_key(&pool, TENANT_OTHER, "kid-first", "ES256", CREATED_EARLY).await;

    let second = sqlx::query("INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, created_at, retired_at) VALUES ('kid-second', ?1, 'ES256', x'0a', '{}', ?2, NULL)")
        .bind(TENANT_OTHER)
        .bind(CREATED_MIDDLE)
        .execute(&pool)
        .await;
    let refused = second
        .as_ref()
        .err()
        .and_then(sqlx::Error::as_database_error);
    assert!(
        refused.is_some_and(sqlx::error::DatabaseError::is_unique_violation),
        "a second open ES256 key of one tenant is a unique violation"
    );
    sqlite_key(&pool, TENANT_OTHER, "kid-rs", "RS256", CREATED_MIDDLE).await;
    sqlite_tenant(&pool, TENANT_ES_ONLY, "es-only").await;
    sqlite_key(
        &pool,
        TENANT_ES_ONLY,
        "kid-other-tenant",
        "ES256",
        CREATED_MIDDLE,
    )
    .await;

    let unknown = sqlx::query("INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent, id_token_signed_response_alg) VALUES ('odd', ?1, 'Odd', 'public', NULL, '[]', '[]', '[]', TRUE, 'EdDSA')")
        .bind(TENANT_OTHER)
        .execute(&pool)
        .await;
    assert!(
        unknown.is_err(),
        "a client ID token algorithm other than ES256 or RS256 is refused"
    );
}

/// PostgreSQL 17 version of [`sqlite_0015_keeps_an_es256_only_database`]. Skipped without `HATID_TEST_POSTGRES_URL`.
#[tokio::test]
async fn postgres_0015_keeps_an_es256_only_database() {
    let Some((pool, _options)) = postgres_pool().await else {
        return;
    };
    sqlx::migrate!("migrations/postgres")
        .run_to(14, &pool)
        .await
        .expect("migrate to 0014");
    pg_tenant(&pool, TENANT_ES_ONLY, "es-only").await;
    sqlx::query("INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent) VALUES ('hatid-cli', $1::uuid, 'hatid CLI', 'public', NULL, '[]', '[]', '[]', TRUE)")
        .bind(TENANT_ES_ONLY)
        .execute(&pool)
        .await
        .expect("insert client");
    pg_key(&pool, TENANT_ES_ONLY, "kid-es", "ES256", CREATED_EARLY).await;
    let before: (String, Vec<u8>, String) = sqlx::query_as(
        "SELECT kid, sealed_private_key, public_jwk_json FROM signing_keys WHERE kid = 'kid-es'",
    )
    .fetch_one(&pool)
    .await
    .expect("read the key before the upgrade");

    sqlx::migrate!("migrations/postgres")
        .run(&pool)
        .await
        .expect("migrate to head");

    let after: (String, Vec<u8>, String) = sqlx::query_as(
        "SELECT kid, sealed_private_key, public_jwk_json FROM signing_keys WHERE kid = 'kid-es'",
    )
    .fetch_one(&pool)
    .await
    .expect("read the key after the upgrade");
    assert!(
        before == after,
        "the key keeps its kid, sealed bytes and JWK"
    );
    let untouched: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signing_keys WHERE kid = 'kid-es' AND retired_at IS NULL AND activate_at IS NULL AND sealed_public_jwk IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("count the upgraded key");
    assert!(
        untouched == 1,
        "the key stays open, with no activation time and no sealed public copy"
    );
    let alg: String = sqlx::query_scalar(
        "SELECT id_token_signed_response_alg FROM clients WHERE id = 'hatid-cli'",
    )
    .fetch_one(&pool)
    .await
    .expect("read the client algorithm");
    assert!(alg == "ES256", "an existing client reads ES256");
}

/// PostgreSQL 17 version of [`sqlite_0015_closes_duplicate_open_keys`].
#[tokio::test]
async fn postgres_0015_closes_duplicate_open_keys() {
    let Some((pool, _options)) = postgres_pool().await else {
        return;
    };
    sqlx::migrate!("migrations/postgres")
        .run_to(14, &pool)
        .await
        .expect("migrate to 0014");
    pg_tenant(&pool, TENANT_DUPLICATES, "duplicates").await;
    pg_key(&pool, TENANT_DUPLICATES, "kid-a", "ES256", CREATED_EARLY).await;
    pg_key(&pool, TENANT_DUPLICATES, "kid-b", "ES256", CREATED_MIDDLE).await;
    pg_key(&pool, TENANT_DUPLICATES, "kid-c", "ES256", CREATED_LATE).await;

    sqlx::migrate!("migrations/postgres")
        .run(&pool)
        .await
        .expect("migrate to head");

    let open: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signing_keys WHERE tenant_id = $1::uuid AND alg = 'ES256' AND retired_at IS NULL",
    )
    .bind(TENANT_DUPLICATES)
    .fetch_one(&pool)
    .await
    .expect("count open keys");
    assert!(open == 1, "one open ES256 key remains");
    let newest_open: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signing_keys WHERE kid = 'kid-c' AND retired_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("read the newest key");
    assert!(newest_open == 1, "the newest key is the one left open");
    let a_ends_at_b: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signing_keys a JOIN signing_keys b ON b.kid = 'kid-b' WHERE a.kid = 'kid-a' AND a.retired_at = b.created_at",
    )
    .fetch_one(&pool)
    .await
    .expect("compare kid-a with kid-b");
    assert!(a_ends_at_b == 1, "kid-a ends at the creation of kid-b");
    let b_ends_at_c: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signing_keys a JOIN signing_keys b ON b.kid = 'kid-c' WHERE a.kid = 'kid-b' AND a.retired_at = b.created_at",
    )
    .fetch_one(&pool)
    .await
    .expect("compare kid-b with kid-c");
    assert!(b_ends_at_c == 1, "kid-b ends at the creation of kid-c");
}

/// PostgreSQL 17 version of [`sqlite_0015_refuses_a_second_open_key_and_unknown_client_algorithm`].
#[tokio::test]
async fn postgres_0015_refuses_a_second_open_key_and_unknown_client_algorithm() {
    let Some((pool, _options)) = postgres_pool().await else {
        return;
    };
    sqlx::migrate!("migrations/postgres")
        .run(&pool)
        .await
        .expect("migrate to head");
    pg_tenant(&pool, TENANT_OTHER, "other").await;
    pg_key(&pool, TENANT_OTHER, "kid-first", "ES256", CREATED_EARLY).await;

    let second = sqlx::query("INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, created_at, retired_at) VALUES ('kid-second', $1::uuid, 'ES256', '\\x0a'::bytea, '{}', $2::timestamptz, NULL)")
        .bind(TENANT_OTHER)
        .bind(CREATED_MIDDLE)
        .execute(&pool)
        .await;
    let refused = second
        .as_ref()
        .err()
        .and_then(sqlx::Error::as_database_error);
    assert!(
        refused.is_some_and(sqlx::error::DatabaseError::is_unique_violation),
        "a second open ES256 key of one tenant is a unique violation"
    );
    pg_key(&pool, TENANT_OTHER, "kid-rs", "RS256", CREATED_MIDDLE).await;
    pg_tenant(&pool, TENANT_ES_ONLY, "es-only").await;
    pg_key(
        &pool,
        TENANT_ES_ONLY,
        "kid-other-tenant",
        "ES256",
        CREATED_MIDDLE,
    )
    .await;

    let unknown = sqlx::query("INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent, id_token_signed_response_alg) VALUES ('odd', $1::uuid, 'Odd', 'public', NULL, '[]', '[]', '[]', TRUE, 'EdDSA')")
        .bind(TENANT_OTHER)
        .execute(&pool)
        .await;
    assert!(
        unknown.is_err(),
        "a client ID token algorithm other than ES256 or RS256 is refused"
    );
}

/// A fresh PostgreSQL pool in its own schema, or `None` when `HATID_TEST_POSTGRES_URL` is not set.
async fn postgres_pool() -> Option<(PgPool, PgConnectOptions)> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL key migration tests: HATID_TEST_POSTGRES_URL is not set");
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

async fn pg_key(pool: &PgPool, tenant: &str, kid: &str, alg: &str, created: &str) {
    sqlx::query("INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, created_at, retired_at) VALUES ($1, $2::uuid, $3, '\\x0a0b0c'::bytea, $4, $5::timestamptz, NULL)")
        .bind(kid)
        .bind(tenant)
        .bind(alg)
        .bind(format!(r#"{{"kid":"{kid}"}}"#))
        .bind(created)
        .execute(pool)
        .await
        .expect("insert signing key");
}

/// After an upgrade to head, every key and client that existed before migration 0015 holds that migration's values:
/// no activation time and no sealed public copy for the key, ES256 for the client. The generic table snapshots leave
/// these columns out, because they are absent at the earlier schema, so this check reads them directly.
pub(super) async fn assert_0015_defaults_sqlite(url: &str) {
    let pool = sqlite_pool(url).await;
    let keys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM signing_keys")
        .fetch_one(&pool)
        .await
        .expect("count keys");
    let defaulted: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signing_keys WHERE activate_at IS NULL AND sealed_public_jwk IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("count defaulted keys");
    assert!(
        keys == defaulted,
        "every existing key has no activation time and no sealed public copy"
    );
    let not_es256: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM clients WHERE id_token_signed_response_alg <> 'ES256'",
    )
    .fetch_one(&pool)
    .await
    .expect("count client algorithms");
    assert!(not_es256 == 0, "every existing client reads ES256");
    let builtin_total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM clients WHERE id = 'hatid-cli'")
            .fetch_one(&pool)
            .await
            .expect("count the built-in registration");
    let builtin_es256: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM clients WHERE id = 'hatid-cli' AND id_token_signed_response_alg = 'ES256'",
    )
    .fetch_one(&pool)
    .await
    .expect("count the built-in registration at ES256");
    assert!(
        builtin_total > 0 && builtin_es256 == builtin_total,
        "the built-in registration reads ES256"
    );
    pool.close().await;
}

/// PostgreSQL 17 version of [`assert_0015_defaults_sqlite`], over the schema the options name.
pub(super) async fn assert_0015_defaults_postgres(options: &PgConnectOptions) {
    let mut conn = sqlx::PgConnection::connect_with(options)
        .await
        .expect("inspection connection");
    let keys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM signing_keys")
        .fetch_one(&mut conn)
        .await
        .expect("count keys");
    let defaulted: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM signing_keys WHERE activate_at IS NULL AND sealed_public_jwk IS NULL",
    )
    .fetch_one(&mut conn)
    .await
    .expect("count defaulted keys");
    assert!(
        keys == defaulted,
        "every existing key has no activation time and no sealed public copy"
    );
    let not_es256: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM clients WHERE id_token_signed_response_alg <> 'ES256'",
    )
    .fetch_one(&mut conn)
    .await
    .expect("count client algorithms");
    assert!(not_es256 == 0, "every existing client reads ES256");
    let builtin_total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM clients WHERE id = 'hatid-cli'")
            .fetch_one(&mut conn)
            .await
            .expect("count the built-in registration");
    let builtin_es256: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM clients WHERE id = 'hatid-cli' AND id_token_signed_response_alg = 'ES256'",
    )
    .fetch_one(&mut conn)
    .await
    .expect("count the built-in registration at ES256");
    assert!(
        builtin_total > 0 && builtin_es256 == builtin_total,
        "the built-in registration reads ES256"
    );
}

/// A key stored before migration 0015 has no activation time. The store reads it as its creation time, and it has
/// no sealed public copy until one is written.
#[tokio::test]
async fn sqlite_0015_null_activation_reads_as_creation() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = sqlite_url(&dir);
    let pool = sqlite_pool(&url).await;
    sqlx::migrate!("migrations/sqlite")
        .run(&pool)
        .await
        .expect("migrate to head");
    sqlite_tenant(&pool, TENANT_ES_ONLY, "null-activation").await;
    let created = encode_ts(OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000));
    sqlx::query("INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, created_at, retired_at) VALUES ('kid-legacy', ?1, 'ES256', x'0a', '{}', ?2, NULL)")
        .bind(TENANT_ES_ONLY)
        .bind(&created)
        .execute(&pool)
        .await
        .expect("insert a key from before the migration");
    pool.close().await;
    let store = SqliteStore::open(&url).await.expect("open the store");
    let tenant = TenantId(Uuid::parse_str(TENANT_ES_ONLY).expect("fixture tenant"));
    let keys = store
        .signing_keys(&tenant, None)
        .await
        .expect("list the keys");
    assert!(
        keys.len() == 1 && keys[0].activate_at == keys[0].created_at,
        "a NULL activation time reads as the creation time"
    );
    assert!(
        keys[0].sealed_public_jwk.is_none(),
        "no sealed public copy exists until one is written"
    );
}

/// PostgreSQL 17 version of [`sqlite_0015_null_activation_reads_as_creation`].
#[tokio::test]
async fn postgres_0015_null_activation_reads_as_creation() {
    let Some((pool, options)) = postgres_pool().await else {
        return;
    };
    sqlx::migrate!("migrations/postgres")
        .run(&pool)
        .await
        .expect("migrate to head");
    pg_tenant(&pool, TENANT_ES_ONLY, "null-activation").await;
    sqlx::query("INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, created_at, retired_at) VALUES ('kid-legacy', $1::uuid, 'ES256', '\\x0a'::bytea, '{}', $2::timestamptz, NULL)")
        .bind(TENANT_ES_ONLY)
        .bind(CREATED_EARLY)
        .execute(&pool)
        .await
        .expect("insert a key from before the migration");
    pool.close().await;
    let store = PgStore::connect_with(options)
        .await
        .expect("open the store");
    let tenant = TenantId(Uuid::parse_str(TENANT_ES_ONLY).expect("fixture tenant"));
    let keys = store
        .signing_keys(&tenant, None)
        .await
        .expect("list the keys");
    assert!(
        keys.len() == 1 && keys[0].activate_at == keys[0].created_at,
        "a NULL activation time reads as the creation time"
    );
    assert!(
        keys[0].sealed_public_jwk.is_none(),
        "no sealed public copy exists until one is written"
    );
}
