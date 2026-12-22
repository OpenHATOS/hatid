//! The serving fence (issue #27, P1), on both databases. Every serving connection holds the lease in shared
//! mode, so a change of issuer, which takes it exclusively, cannot run beside a serving process, and a
//! process whose issuer was changed underneath it cannot reconnect and serve. Each PostgreSQL case runs
//! in its own schema; a case that cannot reach `HATID_TEST_POSTGRES_URL` says so and returns.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use hatid_server::bootstrap::BootstrapError;
use hatid_server::config::Config;
use hatid_server::crypto::master_key::MasterKey;
use hatid_server::store::{DynStore, StoreError, connect, connect_serving, connect_shared};
use hatid_server::test_support::{Backend, TestDatabase, test_database};
use hatid_server::{BuildError, build_app};
use sqlx::{Connection, PgConnection, SqliteConnection};
use uuid::Uuid;

const ISSUER: &str = "https://id.example.test";
const MOVED: &str = "https://other.example.test";
/// The serving pool's connection limit. Every pooled connection takes one shared lease.
const POOL_CONNECTIONS: i64 = 4;
/// The bound for a call that must not answer: a stale process has to fail well inside it.
const NO_ANSWER: Duration = Duration::from_secs(3);

/// The PostgreSQL lease key, as the store computes it for a database whose `tenants` table exists.
const LEASE_KEY: &str = "hashtextextended('hatid-serving:' || coalesce((SELECT relnamespace::text FROM pg_class \
     WHERE oid = to_regclass('tenants')), ''), 0)";

/// Shared-lease holders of the serving key: `pid` values, or a count when selected as `count(*)`.
fn holders_sql(select: &str) -> String {
    format!(
        "SELECT {select} FROM pg_locks, (SELECT {LEASE_KEY} AS key) k \
         WHERE locktype = 'advisory' AND granted AND mode = 'ShareLock' AND objsubid = 1 \
         AND classid::bigint = ((k.key >> 32) & 4294967295) AND objid::bigint = (k.key & 4294967295)"
    )
}

/// A database for `backend`, or `None` after saying why PostgreSQL cannot run here.
async fn database(backend: Backend, dir: &Path) -> Option<TestDatabase> {
    let db = test_database(backend, dir).await;
    if db.is_none() {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
    }
    db
}

fn config_for(dir: &Path, issuer: &str, database_url: &str) -> Config {
    let env = HashMap::from([
        ("HATID_DATA_DIR".to_owned(), dir.display().to_string()),
        ("HATID_ISSUER".to_owned(), issuer.to_owned()),
        ("HATID_DATABASE_URL".to_owned(), database_url.to_owned()),
    ]);
    Config::load(None, &env).expect("test configuration")
}

/// Runs one raw statement on a connection of `url`'s backend.
async fn raw_execute(url: &str, sql: &str) {
    if url.starts_with("sqlite:") {
        let mut conn = SqliteConnection::connect(url).await.expect("raw sqlite");
        sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&mut conn)
            .await
            .expect("raw statement");
    } else {
        let mut conn = PgConnection::connect(url).await.expect("raw postgres");
        sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&mut conn)
            .await
            .expect("raw statement");
    }
}

async fn migration_rows(url: &str) -> i64 {
    if url.starts_with("sqlite:") {
        let mut conn = SqliteConnection::connect(url).await.expect("raw sqlite");
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
            .fetch_one(&mut conn)
            .await
            .expect("count migrations")
    } else {
        let mut conn = PgConnection::connect(url).await.expect("raw postgres");
        sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations")
            .fetch_one(&mut conn)
            .await
            .expect("count migrations")
    }
}

/// A store with the default tenant on `ISSUER`, armed. A fresh database needs this first start.
async fn seeded(url: &str) -> (DynStore, hatid_server::store::TenantRow) {
    let store = connect_serving(url, ISSUER)
        .await
        .expect("the first serving start");
    let tenant = store
        .create_tenant("default", ISSUER)
        .await
        .expect("the default tenant");
    store
        .arm_issuer_fence(ISSUER, tenant.issuer_epoch)
        .await
        .expect("the fence arms on the bootstrap pair");
    (store, tenant)
}

fn is_issuer_mismatch(err: &StoreError, stored: &str) -> bool {
    matches!(err, StoreError::IssuerMismatch { stored: found } if found == stored)
}

#[tokio::test]
async fn a_differing_issuer_is_refused_before_migrations() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let dir = tempfile::tempdir().expect("a temporary data directory");
        let Some(db) = database(backend, dir.path()).await else {
            continue;
        };
        let store = connect(&db.url).await.expect("a migrated database");
        store
            .create_tenant("default", ISSUER)
            .await
            .expect("the tenant");
        drop(store);
        // Make the newest migration look pending, so a start that migrates would try to apply it again.
        raw_execute(
            &db.url,
            "DELETE FROM _sqlx_migrations WHERE version = (SELECT MAX(version) FROM _sqlx_migrations)",
        )
        .await;
        let rows = migration_rows(&db.url).await;

        let Err(err) = connect_serving(&db.url, MOVED).await else {
            panic!("{backend:?}: a differing issuer must not start");
        };
        assert!(
            is_issuer_mismatch(&err, ISSUER),
            "{backend:?}: the stored issuer is named: {err}"
        );
        assert_eq!(
            migration_rows(&db.url).await,
            rows,
            "{backend:?}: the refusal leaves the pending migration unapplied"
        );
    }
}

#[tokio::test]
async fn a_fresh_database_starts() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let dir = tempfile::tempdir().expect("a temporary data directory");
        let Some(db) = database(backend, dir.path()).await else {
            continue;
        };
        let config = config_for(dir.path(), ISSUER, &db.url);
        let master = MasterKey::load_or_create(&config.data_dir, None).expect("master key");
        if let Err(err) = build_app(config, master).await {
            panic!(
                "{backend:?}: a fresh database must start: {}",
                err_kind(&err)
            );
        }
    }
}

/// The category of a build error, without its text, so a failure message holds no database detail.
fn err_kind(err: &BuildError) -> &'static str {
    match err {
        BuildError::Store(_) => "store",
        BuildError::Bootstrap(_) => "bootstrap",
        BuildError::Signing(_) => "signing",
        BuildError::Passkeys(_) => "passkeys",
        BuildError::IssuerHasPath => "issuer has a path",
        BuildError::IssuerIsIpAddress(_) => "issuer is an IP address",
    }
}

#[tokio::test]
async fn startup_refuses_a_differing_issuer_as_bootstrap_fixed() {
    let dir = tempfile::tempdir().expect("a temporary data directory");
    let Some(db) = database(Backend::Sqlite, dir.path()).await else {
        return;
    };
    let (store, _) = seeded(&db.url).await;
    drop(store);
    let config = config_for(dir.path(), MOVED, &db.url);
    let master = MasterKey::load_or_create(&config.data_dir, None).expect("master key");
    match build_app(config, master).await {
        Err(BuildError::Bootstrap(BootstrapError::IssuerFixed { stored, .. })) => {
            assert_eq!(stored, ISSUER, "the stored issuer is named");
        }
        Err(other) => panic!(
            "a differing issuer maps to IssuerFixed, got {}",
            err_kind(&other)
        ),
        Ok(_) => panic!("a differing issuer must not start"),
    }
}

#[tokio::test]
async fn arming_refuses_a_stored_issuer_that_differs() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let dir = tempfile::tempdir().expect("a temporary data directory");
        let Some(db) = database(backend, dir.path()).await else {
            continue;
        };
        let store = connect_serving(&db.url, ISSUER).await.expect("first start");
        store
            .create_tenant("default", ISSUER)
            .await
            .expect("the tenant");
        raw_execute(&db.url, &format!("UPDATE tenants SET issuer = '{MOVED}'")).await;
        let err = match store.arm_issuer_fence(ISSUER, None).await {
            Ok(()) => panic!("{backend:?}: arming must refuse a stored issuer that differs"),
            Err(err) => err,
        };
        assert!(
            is_issuer_mismatch(&err, MOVED),
            "{backend:?}: the stored issuer is named: {err}"
        );
    }
}

#[tokio::test]
async fn arming_refuses_the_same_issuer_with_another_epoch() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let dir = tempfile::tempdir().expect("a temporary data directory");
        let Some(db) = database(backend, dir.path()).await else {
            continue;
        };
        let store = connect_serving(&db.url, ISSUER).await.expect("first start");
        store
            .create_tenant("default", ISSUER)
            .await
            .expect("the tenant");
        // Bootstrap read no epoch (None), but the stored tenant now carries one.
        let epoch = Uuid::new_v4();
        raw_execute(
            &db.url,
            &format!("UPDATE tenants SET issuer_epoch = '{epoch}'"),
        )
        .await;
        let refused = store.arm_issuer_fence(ISSUER, None).await;
        assert!(
            matches!(refused, Err(StoreError::Lease(_))),
            "{backend:?}: a stored epoch that differs from the bootstrap pair is refused"
        );
        store
            .arm_issuer_fence(ISSUER, Some(epoch))
            .await
            .expect("the exact stored pair arms");
    }
}

/// A store from `connect` has no serving lease and no fence, so it must refuse to arm on either backend.
/// SQLite used to compare the stored pair and return `Ok`, which let an unleased store look armed.
#[tokio::test]
async fn an_unfenced_store_refuses_to_arm_on_either_backend() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let dir = tempfile::tempdir().expect("a temporary data directory");
        let Some(db) = database(backend, dir.path()).await else {
            continue;
        };
        let store = connect(&db.url).await.expect("a migrated database");
        let tenant = store
            .create_tenant("default", ISSUER)
            .await
            .expect("the tenant");
        let armed = store.arm_issuer_fence(ISSUER, tenant.issuer_epoch).await;
        assert!(
            matches!(armed, Err(StoreError::Lease(_))),
            "{backend:?}: a store opened without the serving lease must refuse to arm, got {armed:?}"
        );
    }
}

/// `connect_shared` takes the shared lease and serves. PostgreSQL fences its connections to the stored pair
/// as it connects, so its store is armed already. SQLite relies on the held lease, so its store arms
/// explicitly on the stored pair, and refuses any other pair.
#[tokio::test]
async fn connect_shared_fences_as_each_backend_does() {
    for backend in [Backend::Sqlite, Backend::Postgres] {
        let dir = tempfile::tempdir().expect("a temporary data directory");
        let Some(db) = database(backend, dir.path()).await else {
            continue;
        };
        let (store, tenant) = seeded(&db.url).await;
        drop(store);
        let shared = connect_shared(&db.url).await.expect("the shared start");
        shared
            .ping()
            .await
            .expect("the shared store answers on its connections");
        match backend {
            Backend::Postgres => {
                let again = shared.arm_issuer_fence(ISSUER, tenant.issuer_epoch).await;
                assert!(
                    matches!(again, Err(StoreError::Lease(_))),
                    "{backend:?}: connect_shared armed the stored pair already, got {again:?}"
                );
            }
            Backend::Sqlite => {
                shared
                    .arm_issuer_fence(ISSUER, tenant.issuer_epoch)
                    .await
                    .expect("the shared store arms on the stored pair");
                match shared.arm_issuer_fence(MOVED, None).await {
                    Err(err) => assert!(
                        is_issuer_mismatch(&err, ISSUER),
                        "{backend:?}: the stored issuer is named: {err}"
                    ),
                    Ok(()) => panic!("{backend:?}: a pair that is not stored must be refused"),
                }
            }
        }
    }
}

/// An in-memory serving store has no file and so no lease, but it still arms on its own pair.
#[tokio::test]
async fn an_in_memory_serving_store_still_arms() {
    let store = connect_serving("sqlite::memory:", ISSUER)
        .await
        .expect("an in-memory serving start");
    let tenant = store
        .create_tenant("default", ISSUER)
        .await
        .expect("the tenant");
    store
        .arm_issuer_fence(ISSUER, tenant.issuer_epoch)
        .await
        .expect("an in-memory serving store arms");
}

#[tokio::test]
async fn postgres_a_stale_process_refuses_after_the_epoch_moves_away_and_back() {
    let dir = tempfile::tempdir().expect("a temporary data directory");
    let Some(db) = database(Backend::Postgres, dir.path()).await else {
        return;
    };
    let store = connect_serving(&db.url, ISSUER).await.expect("first start");
    store
        .create_tenant("default", ISSUER)
        .await
        .expect("the tenant");
    let armed_epoch = Uuid::new_v4();
    raw_execute(
        &db.url,
        &format!("UPDATE tenants SET issuer_epoch = '{armed_epoch}'"),
    )
    .await;
    store
        .arm_issuer_fence(ISSUER, Some(armed_epoch))
        .await
        .expect("the process arms on its pair");

    // The issuer goes away and comes back to the same host, with a new epoch. The stored issuer is the one
    // this process serves, so only the epoch tells the old connections apart.
    let later_epoch = Uuid::new_v4();
    raw_execute(&db.url, &format!("UPDATE tenants SET issuer = '{MOVED}'")).await;
    raw_execute(
        &db.url,
        &format!("UPDATE tenants SET issuer = '{ISSUER}', issuer_epoch = '{later_epoch}'"),
    )
    .await;
    for pid in holder_pids(&db.url).await {
        terminate(&db.url, pid).await;
    }
    let ping = tokio::time::timeout(NO_ANSWER, store.ping()).await;
    assert!(
        !matches!(ping, Ok(Ok(()))),
        "a stale process with the old epoch answers no query"
    );
}

#[tokio::test]
async fn postgres_every_serving_connection_holds_the_lease() {
    let dir = tempfile::tempdir().expect("a temporary data directory");
    let Some(db) = database(Backend::Postgres, dir.path()).await else {
        return;
    };
    let (store, _) = seeded(&db.url).await;
    store.hold_every_connection_for_tests().await;
    let count = count_holders(&db.url).await;
    assert_eq!(
        count, POOL_CONNECTIONS,
        "one shared lock per pooled connection"
    );
    store.release_held_connections_for_tests().await;
}

async fn count_holders(url: &str) -> i64 {
    let mut conn = PgConnection::connect(url).await.expect("raw postgres");
    sqlx::query_scalar(sqlx::AssertSqlSafe(holders_sql("count(*)")))
        .fetch_one(&mut conn)
        .await
        .expect("count the shared locks")
}

async fn holder_pids(url: &str) -> Vec<i32> {
    let mut conn = PgConnection::connect(url).await.expect("raw postgres");
    sqlx::query_scalar(sqlx::AssertSqlSafe(holders_sql("pid")))
        .fetch_all(&mut conn)
        .await
        .expect("list the lock holders")
}

/// Whether a conflicting exclusive lease could be taken right now. The probe lock is released with its session.
async fn exclusive_available(url: &str) -> bool {
    let mut conn = PgConnection::connect(url).await.expect("raw postgres");
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT pg_try_advisory_lock({LEASE_KEY})"
    )))
    .fetch_one(&mut conn)
    .await
    .expect("probe the lease")
}

async fn terminate(url: &str, pid: i32) {
    let mut conn = PgConnection::connect(url).await.expect("raw postgres");
    let _: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
        .bind(pid)
        .fetch_one(&mut conn)
        .await
        .expect("terminate a backend");
}

#[tokio::test]
async fn postgres_losing_one_connection_keeps_the_process_fenced() {
    let dir = tempfile::tempdir().expect("a temporary data directory");
    let Some(db) = database(Backend::Postgres, dir.path()).await else {
        return;
    };
    let (store, _) = seeded(&db.url).await;
    store.hold_every_connection_for_tests().await;
    let pids = holder_pids(&db.url).await;
    assert!(!pids.is_empty(), "the serving process holds its lease");
    store.release_held_connections_for_tests().await;
    terminate(&db.url, pids[0]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !exclusive_available(&db.url).await,
        "the remaining connections keep the lease held exclusively out"
    );
    store
        .ping()
        .await
        .expect("the process still answers on its remaining connections");
}

#[tokio::test]
async fn postgres_a_stale_process_cannot_reconnect() {
    let dir = tempfile::tempdir().expect("a temporary data directory");
    let Some(db) = database(Backend::Postgres, dir.path()).await else {
        return;
    };
    let (store, tenant) = seeded(&db.url).await;
    // The issuer changes underneath the armed process. The change command itself is a later part; this
    // write only stands in for it.
    raw_execute(&db.url, &format!("UPDATE tenants SET issuer = '{MOVED}'")).await;
    let pids = holder_pids(&db.url).await;
    for pid in pids {
        terminate(&db.url, pid).await;
    }

    let ping = tokio::time::timeout(NO_ANSWER, store.ping()).await;
    assert!(
        !matches!(ping, Ok(Ok(()))),
        "a stale process answers no query once its issuer changed"
    );
    let locked = tokio::time::timeout(NO_ANSWER, store.lock_issuer(&tenant.id)).await;
    assert!(
        !matches!(locked, Ok(Ok(()))),
        "a stale process writes nothing once its issuer changed"
    );
    let mut conn = PgConnection::connect(&db.url).await.expect("raw postgres");
    let still_unlocked: bool =
        sqlx::query_scalar("SELECT NOT issuer_locked FROM tenants WHERE slug = 'default'")
            .fetch_one(&mut conn)
            .await
            .expect("read the tenant");
    assert!(still_unlocked, "no write from the stale process landed");
}

#[tokio::test]
async fn a_serving_start_is_refused_while_the_lease_is_held_exclusively() {
    let dir = tempfile::tempdir().expect("a temporary data directory");
    let Some(db) = database(Backend::Postgres, dir.path()).await else {
        return;
    };
    let (store, _) = seeded(&db.url).await;
    drop(store);
    let mut holder = PgConnection::connect(&db.url).await.expect("raw postgres");
    let taken: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT pg_try_advisory_lock({LEASE_KEY})"
    )))
    .fetch_one(&mut holder)
    .await
    .expect("take the exclusive lease");
    assert!(taken, "the test holds the exclusive lease");

    assert!(
        matches!(
            connect_serving(&db.url, ISSUER).await,
            Err(StoreError::Db(_) | StoreError::Lease(_))
        ),
        "a serving start is refused while the lease is held exclusively"
    );
    assert!(
        matches!(
            connect_shared(&db.url).await,
            Err(StoreError::Db(_) | StoreError::Lease(_))
        ),
        "the setup-link connection is refused while the lease is held exclusively"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn sqlite_a_different_data_dir_shares_the_lease() {
    use std::os::unix::fs::{OpenOptionsExt, symlink};
    let dir = tempfile::tempdir().expect("a temporary data directory");
    let Some(db) = database(Backend::Sqlite, dir.path()).await else {
        return;
    };
    let (store, _) = seeded(&db.url).await;
    drop(store);

    // The lease file beside the real database. It was made owner-only by the first start.
    let real = std::fs::canonicalize(dir.path().join("hatid.db")).expect("the database file");
    let mut lease_name = real.as_os_str().to_owned();
    lease_name.push("-hatid-lease");
    let lease_path = std::path::PathBuf::from(lease_name);
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&lease_path)
        .expect("open the lease file");
    holder.try_lock().expect("hold the lease exclusively");

    // A second data directory reaches the same database through a link.
    let other = dir.path().join("other-data");
    std::fs::create_dir(&other).expect("second data directory");
    symlink(&real, other.join("alias.db")).expect("a link to the database");
    let alias_url = format!("sqlite://{}?mode=rw", other.join("alias.db").display());
    assert!(
        matches!(
            connect_serving(&alias_url, ISSUER).await,
            Err(StoreError::Lease("another process holds the serving lease"))
        ),
        "the linked path meets the live exclusive holder"
    );
    drop(holder);
}

/// A `file:` URI names the same database as its plain path, so it must meet the same lease. The lease is
/// taken on the path SQLite opened, not on the spelling in the URL.
#[cfg(unix)]
#[tokio::test]
async fn sqlite_a_file_uri_and_a_plain_path_share_one_lease() {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = tempfile::tempdir().expect("a temporary data directory");
    let Some(db) = database(Backend::Sqlite, dir.path()).await else {
        return;
    };
    let (store, _) = seeded(&db.url).await;
    drop(store);
    let real = std::fs::canonicalize(dir.path().join("hatid.db")).expect("the database file");
    let mut lease_name = real.as_os_str().to_owned();
    lease_name.push("-hatid-lease");
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .mode(0o600)
        .open(std::path::PathBuf::from(lease_name))
        .expect("open the lease file");
    holder.try_lock().expect("hold the lease exclusively");

    let uri = format!("sqlite://file:{}?mode=rw", real.display());
    assert!(
        matches!(
            connect_serving(&uri, ISSUER).await,
            Err(StoreError::Lease("another process holds the serving lease"))
        ),
        "a file: URI for the held database meets the exclusive holder, not an unresolved path"
    );
    drop(holder);
}

/// A store opened through a `file:` URI takes its shared lease beside the real database, and makes no
/// file named after the URI.
#[cfg(unix)]
#[tokio::test]
async fn sqlite_a_file_uri_takes_the_lease_beside_the_real_file() {
    let dir = tempfile::tempdir().expect("a temporary data directory");
    let Some(db) = database(Backend::Sqlite, dir.path()).await else {
        return;
    };
    let (store, _) = seeded(&db.url).await;
    drop(store);
    let real = std::fs::canonicalize(dir.path().join("hatid.db")).expect("the database file");
    let uri = format!("sqlite://file:{}?mode=rw", real.display());
    let store = connect_serving(&uri, ISSUER)
        .await
        .expect("a file: URI serving start");
    let mut lease_name = real.as_os_str().to_owned();
    lease_name.push("-hatid-lease");
    assert!(
        std::fs::symlink_metadata(std::path::PathBuf::from(lease_name)).is_ok_and(|m| m.is_file()),
        "the lease is the regular file beside the real database"
    );
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .expect("list the data directory")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert!(
        names.iter().all(|name| !name.contains("file:")),
        "no file is named after the URI spelling"
    );
    drop(store);
}

/// A named in-memory database through a `file:` URI has no file and no lease, so it creates nothing in
/// the data directory.
#[cfg(unix)]
#[tokio::test]
async fn sqlite_named_memory_creates_no_file_and_no_lease() {
    let dir = tempfile::tempdir().expect("a temporary data directory");
    let name = dir.path().join("named");
    let uri = format!("sqlite://file:{}?mode=memory&cache=shared", name.display());
    let store = connect_serving(&uri, ISSUER)
        .await
        .expect("a named in-memory serving start");
    let tenant = store
        .create_tenant("default", ISSUER)
        .await
        .expect("the tenant");
    store
        .arm_issuer_fence(ISSUER, tenant.issuer_epoch)
        .await
        .expect("a named in-memory store arms");
    let entries = std::fs::read_dir(dir.path())
        .expect("list the data directory")
        .count();
    assert_eq!(entries, 0, "a named in-memory database creates no file");
    drop(store);
}

#[cfg(unix)]
#[tokio::test]
async fn sqlite_serving_takes_a_lease_beside_the_file() {
    let dir = tempfile::tempdir().expect("a temporary data directory");
    let Some(db) = database(Backend::Sqlite, dir.path()).await else {
        return;
    };
    let (store, _) = seeded(&db.url).await;
    let real = std::fs::canonicalize(dir.path().join("hatid.db")).expect("the database file");
    let mut lease_name = real.as_os_str().to_owned();
    lease_name.push("-hatid-lease");
    let meta = std::fs::symlink_metadata(std::path::PathBuf::from(lease_name))
        .expect("the lease file exists beside the database");
    assert!(meta.is_file(), "the lease is a regular file");
    drop(store);
}
