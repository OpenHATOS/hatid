//! A first start in another process waits for a migration that is already in progress, and then
//! migrates nothing twice. The second start runs in a child test process, which the parent starts
//! only after it holds the migration lock. The child prints a marker line before its open, and the
//! parent checks that the child is still waiting before it releases the lock.

use std::fs::{self, File};
use std::process::Command;
use std::time::{Duration, Instant};

use hatid_server::store;
use sqlx::Connection;
use sqlx::sqlite::SqlitePoolOptions;

/// Set only for the child. Its value is the database URL the child opens.
const CHILD_DB: &str = "HATID_MIGRATION_CONTENTION_DB";
/// The child's test name, passed to the child with `--exact`.
const CHILD_TEST: &str = "child_first_start";
/// Printed by the child before its open, so the parent knows the open is about to start.
const READY: &str = "HATID-CHILD-READY-BEFORE-OPEN";

/// The child: opens the database the parent named, after printing the marker. The parent runs it
/// as its own process with `--exact`, so this is the only test that runs there.
#[tokio::test]
async fn child_first_start() {
    let Some(url) = std::env::var_os(CHILD_DB) else {
        return;
    };
    println!("{READY}");
    let url = url.into_string().expect("the database URL is UTF-8");
    store::connect(&url)
        .await
        .expect("first start after the lock is released");
    println!("HATID-CHILD-OPENED");
}

/// Applied migration versions with their row counts. A duplicate row would show as 2.
async fn applied_rows(url: &str) -> Vec<(i64, i64)> {
    let pool = SqlitePoolOptions::new()
        .connect(url)
        .await
        .expect("connect");
    let rows = sqlx::query_as::<_, (i64, i64)>(
        "SELECT version, COUNT(*) FROM _sqlx_migrations WHERE success GROUP BY version ORDER BY version",
    )
    .fetch_all(&pool)
    .await
    .expect("read applied migrations");
    pool.close().await;
    rows
}

#[tokio::test]
async fn second_process_waits_for_a_first_start_in_progress() {
    if std::env::var_os(CHILD_DB).is_some() {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc",
        dir.path().join("hatid.db").display()
    );

    // An existing version 1 database, then a first start in this process that takes the lock and
    // migrates to the latest version without committing.
    let pool = SqlitePoolOptions::new()
        .connect(&url)
        .await
        .expect("connect");
    sqlx::migrate!("migrations/sqlite")
        .run_to(1, &pool)
        .await
        .expect("migrate to version 1");
    pool.close().await;

    let holder_pool = SqlitePoolOptions::new()
        .connect(&url)
        .await
        .expect("connect");
    let mut holder = holder_pool.acquire().await.expect("acquire");
    let mut tx = holder
        .begin_with("BEGIN IMMEDIATE")
        .await
        .expect("take the lock");
    sqlx::migrate!("migrations/sqlite")
        .run_direct(None, &mut *tx, false)
        .await
        .expect("migrate under the lock");

    // The child runs only `child_first_start`, and its output goes to a file the parent reads.
    let out_path = dir.path().join("child.out");
    let out = File::create(&out_path).expect("create child output");
    let exe = std::env::current_exe().expect("the test binary");
    let mut child = Command::new(exe)
        .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
        .env(CHILD_DB, &url)
        .stdout(out.try_clone().expect("clone child output"))
        .stderr(out)
        .spawn()
        .expect("start the child");

    // Wait for the marker, then give the child a moment to reach its lock.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let text = fs::read_to_string(&out_path).unwrap_or_default();
        if text.contains(READY) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the child never reached its open: {text}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        child.try_wait().expect("poll the child").is_none(),
        "the second first start must wait while the lock is held"
    );

    tx.commit().await.expect("release the lock");
    drop(holder);
    let status = child.wait().expect("wait for the child");
    let text = fs::read_to_string(&out_path).expect("read child output");
    assert!(status.success(), "the child failed: {text}");
    // The child ran exactly one case, and it opened after the marker.
    assert_eq!(text.matches("running 1 test").count(), 1, "{text}");
    assert!(text.contains("test result: ok. 1 passed"), "{text}");
    assert!(text.contains("HATID-CHILD-OPENED"), "{text}");

    assert_eq!(applied_rows(&url).await, {
        let migrator = sqlx::migrate!("migrations/sqlite");
        migrator
            .migrations
            .iter()
            .map(|m| (m.version, 1))
            .collect::<Vec<_>>()
    });
}
