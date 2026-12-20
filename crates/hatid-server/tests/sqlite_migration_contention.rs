//! A first start in another process waits for a migration that is already in progress, and then
//! migrates nothing twice. The parent holds the migration lock for the whole test, so the child's
//! contention is not timed by sleeps:
//!
//! 1. While the parent holds the lock, a child first start must reach the lock and fail with
//!    SQLite's busy error once the busy timeout runs out. That error can only come from a child
//!    that attempted the lock while the parent held it.
//! 2. After the parent commits and releases the lock, a second child first start must open the
//!    database and find every migration applied exactly once.

use std::fs::{self, File};
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

use hatid_server::store::{self, StoreError};
use sqlx::Connection;
use sqlx::sqlite::SqlitePoolOptions;

/// Set only for the child. Its value is the database URL the child opens.
const CHILD_DB: &str = "HATID_MIGRATION_CONTENTION_DB";
/// Set only for the child that must find the lock held. Its absence means the child must open.
const CHILD_EXPECT_LOCKED: &str = "HATID_MIGRATION_CONTENTION_EXPECT_LOCKED";
/// The child's test name, passed to the child with `--exact`.
const CHILD_TEST: &str = "child_first_start";
/// Printed by the child before its open, so the output shows the child reached the open.
const READY: &str = "HATID-CHILD-READY-BEFORE-OPEN";
/// Printed by a child whose open failed with the busy error while the lock was held.
const LOCKED: &str = "HATID-CHILD-LOCKED";
/// Printed by a child whose open succeeded after the lock was released.
const OPENED: &str = "HATID-CHILD-OPENED";
/// `SQLITE_BUSY`, the result code for a lock that is still held after the busy timeout.
const SQLITE_BUSY: &str = "5";
/// Upper bound on one child run. The child's own wait is sqlx's 5 second busy timeout, so this
/// only guards against a hang.
const CHILD_DEADLINE: Duration = Duration::from_secs(60);

/// The child: opens the database the parent named. The parent runs it as its own process with
/// `--exact`, so this is the only test that runs there.
#[tokio::test]
async fn child_first_start() {
    let Some(url) = std::env::var_os(CHILD_DB) else {
        return;
    };
    let url = url.into_string().expect("the database URL is UTF-8");
    let expect_locked = std::env::var_os(CHILD_EXPECT_LOCKED).is_some();
    println!("{READY}");
    match store::connect(&url).await {
        Ok(_) if expect_locked => {
            panic!("the first start opened while the parent held the migration lock")
        }
        Ok(_) => println!("{OPENED}"),
        Err(err) if expect_locked && is_busy(&err) => println!("{LOCKED}"),
        Err(err) => panic!("the first start failed: {err}"),
    }
}

/// Whether the error is SQLite's busy result, the one a first start gets when another connection
/// holds the write lock past the busy timeout.
fn is_busy(err: &StoreError) -> bool {
    match err {
        StoreError::Db(sqlx::Error::Database(db)) => db.code().as_deref() == Some(SQLITE_BUSY),
        _ => false,
    }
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

/// Runs one child first start against `url` and returns its exit status and output. The child
/// writes to a file in `dir` named `name`.
fn run_child(dir: &Path, name: &str, url: &str, expect_locked: bool) -> (ExitStatus, String) {
    let out_path = dir.join(name);
    let out = File::create(&out_path).expect("create child output");
    let exe = std::env::current_exe().expect("the test binary");
    let mut command = Command::new(exe);
    command
        .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
        .env(CHILD_DB, url)
        .stdout(out.try_clone().expect("clone child output"))
        .stderr(out);
    if expect_locked {
        command.env(CHILD_EXPECT_LOCKED, "1");
    } else {
        command.env_remove(CHILD_EXPECT_LOCKED);
    }
    let mut child = command.spawn().expect("start the child");

    let deadline = Instant::now() + CHILD_DEADLINE;
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the child") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let text = fs::read_to_string(&out_path).unwrap_or_default();
            panic!("the child did not finish within {CHILD_DEADLINE:?}: {text}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let text = fs::read_to_string(&out_path).expect("read child output");
    (status, text)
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

    // While the lock is held, the child must reach it and fail with the busy error after the busy
    // timeout. The lock stays held until this child has exited, so the busy error proves the child
    // attempted the lock during contention.
    let (status, text) = run_child(dir.path(), "child-locked.out", &url, true);
    assert!(status.success(), "the locked child failed: {text}");
    assert!(
        text.contains(READY),
        "the child never reached its open: {text}"
    );
    assert!(
        text.contains(LOCKED),
        "the child did not hit the lock: {text}"
    );
    assert!(
        !text.contains(OPENED),
        "the child opened under the lock: {text}"
    );
    assert_eq!(text.matches("running 1 test").count(), 1, "{text}");
    assert!(text.contains("test result: ok. 1 passed"), "{text}");

    // Release the lock. A fresh child first start must now open and find the migrations applied.
    tx.commit().await.expect("release the lock");
    drop(holder);

    let (status, text) = run_child(dir.path(), "child-open.out", &url, false);
    assert!(status.success(), "the child failed: {text}");
    assert_eq!(text.matches("running 1 test").count(), 1, "{text}");
    assert!(text.contains("test result: ok. 1 passed"), "{text}");
    assert!(text.contains(OPENED), "{text}");

    assert_eq!(applied_rows(&url).await, {
        let migrator = sqlx::migrate!("migrations/sqlite");
        migrator
            .migrations
            .iter()
            .map(|m| (m.version, 1))
            .collect::<Vec<_>>()
    });
}
