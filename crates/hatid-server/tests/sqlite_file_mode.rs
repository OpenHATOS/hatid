//! SQLite database files that the store creates, under restrictive and ordinary umasks. A new
//! file-backed database is owner-only whatever the umask; an existing file, a read-only or
//! must-exist URL, and an in-memory URL keep their behaviour.
//!
//! The umask is process-wide, so each case runs in a child test process whose shell sets the umask
//! before it starts, the same way `crypto::master_key` and `startup_data_dir` do it. The child runs
//! only the named test, in a directory the parent makes.

#![cfg(unix)]

use std::fs;
use std::future::Future;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use hatid_server::store;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool};

/// The test a child process should run, and the directory it should use. Only the parent sets them.
const CHILD_TEST: &str = "HATID_SQLITE_FILE_TEST_CHILD";
const CHILD_DIR: &str = "HATID_SQLITE_FILE_TEST_DIR";

/// Restrictive umasks, and the ordinary one that a desktop would use.
const UMASKS: [&str; 5] = ["0777", "0477", "0277", "0000", "0022"];

/// The directory for `test`, when this process is the child that the parent started for it.
fn child_dir(test: &str) -> Option<PathBuf> {
    let requested = std::env::var_os(CHILD_TEST)?;
    if requested != test {
        return None;
    }
    std::env::var_os(CHILD_DIR).map(PathBuf::from)
}

/// Runs `test` in a child test process whose shell has umask `umask`, with `dir` as its
/// directory, and waits for it. The umask is set only in that child.
fn under_umask(umask: &str, test: &str, dir: &Path) {
    let status = Command::new("sh")
        .arg("-c")
        .arg("umask \"$1\" && shift && exec \"$0\" \"$@\"")
        .arg(std::env::current_exe().expect("the test binary"))
        .arg(umask)
        .args(["--exact", test, "--test-threads=1", "--nocapture"])
        .env(CHILD_TEST, test)
        .env(CHILD_DIR, dir)
        .status()
        .expect("start the child test process");
    assert!(
        status.success(),
        "{test} under umask {umask} failed: {status}"
    );
}

/// Runs `body` on a fresh directory under each umask in `umasks`, each time in a child process.
/// Inside the child for `test`, runs `body` once, on the directory the parent made.
fn for_each_umask(test: &str, umasks: &[&str], body: impl Fn(&Path)) {
    if let Some(dir) = child_dir(test) {
        body(&dir);
        return;
    }
    for umask in umasks {
        let root = tempfile::tempdir().expect("temp dir");
        under_umask(umask, test, root.path());
    }
}

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(future)
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

/// The names of the entries in `dir`, sorted.
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// Whether `name` is the database file or one of its SQLite sidecars.
fn is_database_or_sidecar(name: &str) -> bool {
    name == "hatid.db" || name.starts_with("hatid.db-")
}

#[test]
fn new_database_is_owner_only_and_reusable_under_every_umask() {
    const CASE: &str = "new_database_is_owner_only_and_reusable_under_every_umask";
    for_each_umask(CASE, &UMASKS, |dir| {
        let db = dir.join("hatid.db");
        let url = format!("sqlite://{}?mode=rwc", db.display());
        let store = block_on(store::connect(&url)).expect("first connect creates the database");
        assert_eq!(mode_of(&db), 0o600, "the new database is owner-only");

        // The pool opens further connections by path, and a restart does too.
        block_on(async {
            let pool = SqlitePool::connect(&url).await.expect("second connection");
            let tables: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master")
                .fetch_one(&pool)
                .await
                .expect("query the migrated schema");
            assert!(tables > 0, "the second connection sees the migrated schema");
        });
        for name in names_in(dir) {
            assert!(
                is_database_or_sidecar(&name),
                "no temporary file is left behind: {name}"
            );
            let path = dir.join(&name);
            assert_eq!(mode_of(&path), 0o600, "{name} is owner-only");
        }
        drop(store);
        block_on(store::connect(&url)).expect("a restart reopens the database");
    });
}

#[test]
fn explicit_database_path_is_created_owner_only_under_umask_0777() {
    const CASE: &str = "explicit_database_path_is_created_owner_only_under_umask_0777";
    for_each_umask(CASE, &["0777"], |dir| {
        let db = dir.join("explicit").join("tenant.sqlite");
        // The umask applies to a directory made here too, so its mode is set after it is made.
        let parent = dir.join("explicit");
        fs::create_dir(&parent).expect("the parent exists");
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).expect("chmod");
        let url = format!("sqlite://{}?mode=rwc&cache=private", db.display());
        block_on(store::connect(&url)).expect("connect to an explicit path");
        assert_eq!(mode_of(&db), 0o600);
    });
}

#[test]
fn percent_encoded_filename_is_created_owner_only() {
    const CASE: &str = "percent_encoded_filename_is_created_owner_only";
    for_each_umask(CASE, &["0777"], |dir| {
        // `%20`, `%3F`, `%23` and `%25` decode to a space, `?`, `#` and `%`.
        let url = format!("sqlite://{}/my%20db%3Fx%23y%25.db?mode=rwc", dir.display());
        block_on(store::connect(&url)).expect("connect to the encoded path");
        let decoded = dir.join("my db?x#y%.db");
        assert_eq!(mode_of(&decoded), 0o600, "the decoded name is created");
        assert!(!dir.join("my%20db%3Fx%23y%25.db").exists());
    });
}

#[test]
fn existing_database_keeps_its_mode_and_contents() {
    const CASE: &str = "existing_database_keeps_its_mode_and_contents";
    for_each_umask(CASE, &["0777", "0022"], |dir| {
        // The file is made with its final mode first, so the fixture does not depend on the umask.
        let db = dir.join("hatid.db");
        fs::File::create(&db).expect("the existing file");
        fs::set_permissions(&db, fs::Permissions::from_mode(0o644)).expect("chmod");
        block_on(async {
            let options = SqliteConnectOptions::new()
                .filename(&db)
                .create_if_missing(true);
            let pool = SqlitePool::connect_with(options).await.expect("create");
            sqlx::query("CREATE TABLE keep (value INTEGER NOT NULL)")
                .execute(&pool)
                .await
                .expect("create a table");
            sqlx::query("INSERT INTO keep (value) VALUES (7)")
                .execute(&pool)
                .await
                .expect("insert a row");
            pool.close().await;
        });
        // The same `rwc` URL, now over an existing file: nothing is re-created or re-moded.
        let url = format!("sqlite://{}?mode=rwc", db.display());
        block_on(store::connect(&url)).expect("open the existing database");
        assert_eq!(mode_of(&db), 0o644, "an existing file is not re-moded");
        let value: i64 = block_on(async {
            let pool = SqlitePool::connect(&url).await.expect("reopen");
            sqlx::query_scalar("SELECT value FROM keep")
                .fetch_one(&pool)
                .await
                .expect("the row is still there")
        });
        assert_eq!(value, 7);
    });
}

#[test]
fn read_only_and_must_exist_urls_do_not_create_a_missing_file() {
    const CASE: &str = "read_only_and_must_exist_urls_do_not_create_a_missing_file";
    for_each_umask(CASE, &["0777"], |dir| {
        for mode in ["ro", "rw"] {
            let db = dir.join(format!("missing-{mode}.db"));
            let url = format!("sqlite://{}?mode={mode}", db.display());
            assert!(
                block_on(store::connect(&url)).is_err(),
                "mode={mode} must not open a missing file"
            );
            assert!(!db.exists(), "mode={mode} must not create the file");
        }
        assert!(names_in(dir).is_empty(), "nothing is created");
    });
}

#[test]
fn in_memory_urls_create_no_file() {
    const CASE: &str = "in_memory_urls_create_no_file";
    for_each_umask(CASE, &["0777"], |dir| {
        block_on(store::connect("sqlite::memory:")).expect("memory database");
        block_on(store::connect("sqlite://?mode=memory")).expect("memory database by mode");
        assert!(names_in(dir).is_empty(), "no file is created for memory");
    });
}

#[test]
fn a_missing_parent_directory_is_not_created() {
    const CASE: &str = "a_missing_parent_directory_is_not_created";
    for_each_umask(CASE, &["0777"], |dir| {
        let parent = dir.join("missing");
        let url = format!("sqlite://{}/hatid.db?mode=rwc", parent.display());
        assert!(
            block_on(store::connect(&url)).is_err(),
            "a database cannot be created without its directory"
        );
        assert!(!parent.exists(), "no directory is made for the database");
    });
}

/// `file:` URIs that SQLite opens as a path, read the way SQLite reads them: an absolute path, a
/// triple-slash path, an encoded `file%3A` name, an escaped `%20` in the path, and a raw `#` that
/// ends the URI. Each file SQLite opens is owner-only, whatever the umask.
#[test]
fn file_uri_paths_that_sqlite_opens_are_created_owner_only() {
    const CASE: &str = "file_uri_paths_that_sqlite_opens_are_created_owner_only";
    for_each_umask(CASE, &["0777", "0022"], |dir| {
        let abs = dir.display().to_string();
        let encoded_abs = abs.replace('/', "%2F");
        let cases = [
            (format!("sqlite://file:{abs}/abs.db?mode=rwc"), "abs.db"),
            (
                format!("sqlite://file://{abs}/triple.db?mode=rwc"),
                "triple.db",
            ),
            (
                format!("sqlite://file%3A{encoded_abs}%2Fencoded.db?mode=rwc"),
                "encoded.db",
            ),
            // sqlx decodes `%2520` to `%20`, and SQLite then decodes that to a space.
            (
                format!("sqlite://file:{abs}/sp%2520ace.db?mode=rwc"),
                "sp ace.db",
            ),
            // sqlx decodes `%23` to a raw `#`, which ends the URI: SQLite opens `hash`.
            (format!("sqlite://file:{abs}/hash%23x.db?mode=rwc"), "hash"),
        ];
        for (url, name) in cases {
            block_on(store::connect(&url)).unwrap_or_else(|err| panic!("{url}: {err}"));
            assert_eq!(mode_of(&dir.join(name)), 0o600, "{name} is owner-only");
        }
        assert!(
            !dir.join("hash#x.db").exists(),
            "the part after `#` is not opened"
        );
    });
}

/// A relative `file:` URI is opened relative to the working directory, and is owner-only there.
#[test]
fn relative_file_uri_is_created_owner_only_in_the_working_directory() {
    const CASE: &str = "relative_file_uri_is_created_owner_only_in_the_working_directory";
    for_each_umask(CASE, &["0777"], |dir| {
        std::env::set_current_dir(dir).expect("change the working directory");
        block_on(store::connect("sqlite://file:rel.db?mode=rwc")).expect("relative file: URI");
        assert_eq!(mode_of(&dir.join("rel.db")), 0o600);
    });
}

/// `:memory:` in every spelling that SQLite reads as memory creates no file, not even when it is
/// written in percent-encoded form.
#[test]
fn encoded_and_uri_memory_names_create_no_file() {
    const CASE: &str = "encoded_and_uri_memory_names_create_no_file";
    for_each_umask(CASE, &["0777"], |dir| {
        for url in [
            "sqlite://%3Amemory%3A?mode=rwc",
            "sqlite://file::memory:?mode=rwc",
            "sqlite://file:%3Amemory%3A?mode=rwc",
        ] {
            block_on(store::connect(url)).unwrap_or_else(|err| panic!("{url}: {err}"));
        }
        assert!(names_in(dir).is_empty(), "no file is created for memory");
    });
}

/// A missing file that SQLite would create with options this module cannot place is refused, and
/// nothing is created. `immutable` is opened read-only by SQLite, so it creates nothing either.
#[test]
fn options_that_would_create_a_file_are_refused_and_create_nothing() {
    const CASE: &str = "options_that_would_create_a_file_are_refused_and_create_nothing";
    for_each_umask(CASE, &["0777"], |dir| {
        let abs = dir.display().to_string();
        for url in [
            format!("sqlite://file:{abs}/q.db%3Fcache=shared?mode=rwc"),
            format!("sqlite://{abs}/v.db?mode=rwc&vfs=unix"),
        ] {
            assert!(block_on(store::connect(&url)).is_err(), "{url} is refused");
        }
        assert!(names_in(dir).is_empty(), "a refused open creates nothing");

        let _ = block_on(store::connect(&format!(
            "sqlite://{abs}/i.db?mode=rwc&immutable=true"
        )));
        assert!(
            !dir.join("i.db").exists(),
            "immutable does not create a file"
        );
    });
}

/// A dangling symbolic link is refused: SQLite would create its target under the umask. The link is
/// kept, and nothing is created at its target.
#[test]
fn a_dangling_symlink_database_is_refused_and_its_target_is_not_created() {
    const CASE: &str = "a_dangling_symlink_database_is_refused_and_its_target_is_not_created";
    for_each_umask(CASE, &["0777", "0022"], |dir| {
        let target = dir.join("target.db");
        let link = dir.join("link.db");
        symlink(&target, &link).expect("symlink");
        let url = format!("sqlite://{}?mode=rwc", link.display());
        assert!(
            block_on(store::connect(&url)).is_err(),
            "a dangling link is refused"
        );
        assert!(!target.exists(), "the target is not created");
        assert_eq!(fs::read_link(&link).expect("the link is kept"), target);
    });
}

/// A symbolic link to an existing file is followed as before, and the target keeps its mode.
#[test]
fn a_symlink_to_an_existing_database_is_followed_and_the_target_is_unchanged() {
    const CASE: &str = "a_symlink_to_an_existing_database_is_followed_and_the_target_is_unchanged";
    for_each_umask(CASE, &["0777", "0022"], |dir| {
        let target = dir.join("target.db");
        block_on(store::connect(&format!(
            "sqlite://{}?mode=rwc",
            target.display()
        )))
        .expect("the target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod");
        let link = dir.join("link.db");
        symlink(&target, &link).expect("symlink");
        block_on(store::connect(&format!(
            "sqlite://{}?mode=rwc",
            link.display()
        )))
        .expect("a symlink to an existing file opens");
        assert_eq!(mode_of(&target), 0o644, "the target is not re-moded");
        assert_eq!(fs::read_link(&link).expect("the link is kept"), target);
    });
}

/// A parent that cannot be synced (no read permission) never reports a durable database: the first
/// attempt, a retry and racing attempts all fail, and the database opens once the parent can be
/// synced. Migrations never run on a failed open, so this has no migration race.
#[test]
fn an_unsyncable_parent_never_reports_a_durable_database() {
    const CASE: &str = "an_unsyncable_parent_never_reports_a_durable_database";
    for_each_umask(CASE, &["0777"], |dir| {
        let parent = dir.join("parent");
        fs::create_dir(&parent).expect("parent");
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o300)).expect("chmod");
        if fs::File::open(&parent).is_ok() {
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).expect("chmod");
            eprintln!("skipped: the directory permission is not enforced (running as root)");
            return;
        }
        let url = format!("sqlite://{}/hatid.db?mode=rwc", parent.display());
        assert!(
            block_on(store::connect(&url)).is_err(),
            "the first attempt fails"
        );
        assert!(block_on(store::connect(&url)).is_err(), "a retry fails");
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| block_on(store::connect(&url)).map(drop)))
                .collect();
            for handle in handles {
                assert!(
                    handle.join().expect("a connecting thread").is_err(),
                    "a racing attempt fails"
                );
            }
        });

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).expect("chmod");
        block_on(store::connect(&url)).expect("opens once the parent can be synced");
        assert_eq!(mode_of(&parent.join("hatid.db")), 0o600);
    });
}

/// An existing database under a parent that cannot be read (search only, mode `0300`) opens through the
/// store as before. Nothing is published, and the file keeps its owner-only mode.
#[test]
fn existing_database_opens_under_a_search_only_parent() {
    const CASE: &str = "existing_database_opens_under_a_search_only_parent";
    for_each_umask(CASE, &["0777"], |dir| {
        let parent = dir.join("parent");
        fs::create_dir(&parent).expect("parent");
        set_mode(&parent, 0o700);
        let url = format!("sqlite://{}/hatid.db?mode=rwc", parent.display());
        block_on(store::connect(&url)).expect("the database is created under a readable parent");
        set_mode(&parent, 0o300);
        if fs::File::open(&parent).is_ok() {
            set_mode(&parent, 0o700);
            eprintln!("skipped: the directory permission is not enforced (running as root)");
            return;
        }
        let opened = block_on(store::connect(&url));
        set_mode(&parent, 0o700);
        opened.expect("the existing database opens under a search-only parent");
        assert_eq!(mode_of(&parent.join("hatid.db")), 0o600);
        let names = names_in(&parent);
        assert!(
            names.iter().all(|name| is_database_or_sidecar(name)),
            "only the database and its sidecars are present: {names:?}"
        );
    });
}

/// SQLite's rollback journal, and its WAL and shared-memory files, take the database file's mode
/// when they are created, under umask `0777`. Both are checked while a real connection holds them.
#[test]
fn rollback_journal_and_wal_files_are_owner_only_while_open_under_umask_0777() {
    const CASE: &str = "rollback_journal_and_wal_files_are_owner_only_while_open_under_umask_0777";
    for_each_umask(CASE, &["0777"], |dir| {
        let db = dir.join("hatid.db");
        let url = format!("sqlite://{}?mode=rwc", db.display());
        let store = block_on(store::connect(&url)).expect("create");
        drop(store);

        // Rollback journal: it exists during an open write transaction.
        block_on(async {
            let pool = SqlitePool::connect(&url).await.expect("pool");
            sqlx::query("CREATE TABLE probe (value INTEGER)")
                .execute(&pool)
                .await
                .expect("table");
            let mut tx = pool.begin().await.expect("begin");
            sqlx::query("INSERT INTO probe (value) VALUES (1)")
                .execute(&mut *tx)
                .await
                .expect("write");
            let journal = dir.join("hatid.db-journal");
            assert!(
                journal.exists(),
                "the rollback journal exists during the write"
            );
            assert_eq!(mode_of(&journal), 0o600, "the journal is owner-only");
            tx.rollback().await.expect("rollback");
            pool.close().await;
        });

        // WAL: switching the database to WAL creates the WAL and shared-memory files, which stay
        // while this connection is open.
        block_on(async {
            let options = SqliteConnectOptions::new()
                .filename(&db)
                .journal_mode(SqliteJournalMode::Wal);
            let pool = SqlitePool::connect_with(options).await.expect("WAL pool");
            sqlx::query("INSERT INTO probe (value) VALUES (2)")
                .execute(&pool)
                .await
                .expect("write in WAL");
            for name in ["hatid.db-wal", "hatid.db-shm"] {
                let path = dir.join(name);
                assert!(
                    path.exists(),
                    "{name} exists while the WAL connection is open"
                );
                assert_eq!(mode_of(&path), 0o600, "{name} is owner-only");
            }
            pool.close().await;
        });
    });
}

/// An encoded inner `mode=memory` names a memory database, so no file is made, even with an outer
/// `rwc`.
#[test]
fn encoded_inner_mode_memory_opens_without_a_file() {
    const CASE: &str = "encoded_inner_mode_memory_opens_without_a_file";
    for_each_umask(CASE, &["0777"], |dir| {
        let url = format!(
            "sqlite://file:{}/memo.db%3Fmode=memory?mode=rwc",
            dir.display()
        );
        block_on(store::connect(&url)).expect("the inner memory database opens");
        assert!(
            names_in(dir).is_empty(),
            "no file is created for inner memory"
        );
    });
}

/// An encoded inner `mode=rwc` creates a missing file owner-only, and the name it is reopened under
/// is `mode=rw`, so a restart opens the same file.
#[test]
fn encoded_inner_mode_rwc_creates_owner_only_and_reopens() {
    const CASE: &str = "encoded_inner_mode_rwc_creates_owner_only_and_reopens";
    for_each_umask(CASE, &["0777"], |dir| {
        let db = dir.join("new.db");
        let url = format!("sqlite://file:{}/new.db%3Fmode=rwc?mode=rwc", dir.display());
        block_on(store::connect(&url)).expect("the inner rwc creates the file");
        assert_eq!(mode_of(&db), 0o600, "the new database is owner-only");
        block_on(store::connect(&url)).expect("a restart reopens it");
        for name in names_in(dir) {
            assert!(!name.starts_with("hatid-new-"), "no temporary file: {name}");
        }
    });
}

/// An encoded inner `mode=rwc` over an existing file opens it, and keeps its mode.
#[test]
fn encoded_inner_mode_rwc_on_an_existing_file_keeps_its_mode() {
    const CASE: &str = "encoded_inner_mode_rwc_on_an_existing_file_keeps_its_mode";
    for_each_umask(CASE, &["0777", "0022"], |dir| {
        let db = dir.join("existing.db");
        fs::File::create(&db).expect("the existing file");
        fs::set_permissions(&db, fs::Permissions::from_mode(0o644)).expect("chmod");
        let url = format!(
            "sqlite://file:{}/existing.db%3Fmode=rwc?mode=rwc",
            dir.display()
        );
        block_on(store::connect(&url)).expect("the existing file opens");
        assert_eq!(mode_of(&db), 0o644, "an existing file is not re-moded");
    });
}

/// Inner read-only, read-write, immutable, and no-outer-create forms create nothing, and a missing
/// file is an error.
#[test]
fn encoded_inner_non_creating_forms_create_nothing() {
    const CASE: &str = "encoded_inner_non_creating_forms_create_nothing";
    for_each_umask(CASE, &["0777"], |dir| {
        for name in [
            "ro.db%3Fmode=ro?mode=rwc",
            "rw.db%3Fmode=rw?mode=rwc",
            "im.db%3Fimmutable=1?mode=rwc",
            // Without the outer `rwc`, SQLite refuses the inner `rwc`.
            "nc.db%3Fmode=rwc",
        ] {
            let url = format!("sqlite://file:{}/{name}", dir.display());
            assert!(
                block_on(store::connect(&url)).is_err(),
                "{url} must not open a missing file"
            );
        }
        assert!(names_in(dir).is_empty(), "nothing is created");
    });
}

/// An outer `vfs` makes `SQLx` write the whole name into a URI path, so SQLite opens it literally, reads
/// no inner option, and keeps `SQLx`'s create. Every such name is refused when missing, and none creates
/// a file: a relative `file:` name, with an inner memory, read-only or immutable option.
#[test]
fn outer_vfs_literal_names_never_create_a_file() {
    const CASE: &str = "outer_vfs_literal_names_never_create_a_file";
    for_each_umask(CASE, &["0022", "0777"], |dir| {
        std::env::set_current_dir(dir).expect("change the working directory");
        for url in [
            "sqlite://file:x.db%3Fmode=memory?mode=rwc&vfs=unix",
            "sqlite://file:x.db%3Fimmutable=1?mode=rwc&vfs=unix",
            "sqlite://file:x.db%3Fmode=ro?mode=rwc&vfs=unix",
            "sqlite://file:x.db%3Fmode=rwc?mode=rwc&vfs=unix",
        ] {
            assert!(
                block_on(store::connect(url)).is_err(),
                "{url} must not create its literal file"
            );
        }
        assert!(names_in(dir).is_empty(), "no literal file is created");
    });
}

/// An outer `vfs` over an existing literal file opens it, and keeps its mode.
#[test]
fn outer_vfs_existing_literal_file_keeps_its_mode() {
    const CASE: &str = "outer_vfs_existing_literal_file_keeps_its_mode";
    for_each_umask(CASE, &["0022", "0777"], |dir| {
        std::env::set_current_dir(dir).expect("change the working directory");
        let literal = dir.join("file:x.db?mode=memory");
        fs::File::create(&literal).expect("the existing literal file");
        fs::set_permissions(&literal, fs::Permissions::from_mode(0o644)).expect("chmod");
        let url = "sqlite://file:x.db%3Fmode=memory?mode=rwc&vfs=unix";
        block_on(store::connect(url)).expect("the existing literal file opens");
        assert_eq!(mode_of(&literal), 0o644, "an existing file is not re-moded");
    });
}

/// An overflowing decimal `immutable` is not read as true with certainty, so it cannot leave a
/// missing file to SQLite's create under the umask. It is refused, and nothing is created.
#[test]
fn overflowing_immutable_value_does_not_create_a_file() {
    const CASE: &str = "overflowing_immutable_value_does_not_create_a_file";
    for_each_umask(CASE, &["0022", "0777"], |dir| {
        let url = format!(
            "sqlite://file:{}/new.db%3Fimmutable=2147483648?mode=rwc",
            dir.display()
        );
        assert!(block_on(store::connect(&url)).is_err(), "{url} is refused");
        assert!(names_in(dir).is_empty(), "no file is created");
    });
}
