//! The serving lease: a lock that every serving process holds in shared mode, and that the issuer change
//! takes in exclusive mode, so the change never runs while an old process can still serve.
//!
//! SQLite takes a lock on a file beside the database. The file is named after the database's canonical
//! path with a fixed suffix, so every path to the same database meets the same lock. The file is opened
//! without following a link, and it must be a private, empty, regular file with one name that the
//! effective user owns. It is never truncated or changed. On Windows only the regular-file and empty
//! checks are made; the owner and the access control list are not inspected. The lock belongs to the
//! open file, so the operating system frees it when the process exits. The database file itself is
//! never opened for locking, because closing that handle would drop SQLite's own locks.
//!
//! PostgreSQL takes a session advisory lock on the connection. The key comes from the schema that holds
//! `tenants`, so two search paths that reach the same schema share one lock, and two schemas do not block
//! each other. Before `tenants` exists, the key uses the first schema on the search path that is not a
//! system schema, which is where the first migration creates `tenants`.
//!
//! Both kinds of acquisition may wait up to [`LEASE_WAIT`], polling every [`LEASE_POLL`], so a process
//! that has only just stopped does not cause a refusal. [`pg_try_lease`] makes one attempt only; the
//! caller owns its wait.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sqlx::PgConnection;

use super::StoreError;

/// The longest a lease acquisition waits for a conflicting holder before it is refused.
pub(super) const LEASE_WAIT: Duration = Duration::from_secs(5);

/// How often a waiting acquisition tries again.
pub(super) const LEASE_POLL: Duration = Duration::from_millis(100);

/// The suffix of the SQLite lease file, added to the database's canonical path.
const SUFFIX: &str = "-hatid-lease";

/// One attempt at a PostgreSQL advisory lock. `$1` is true for a shared lock and false for an exclusive
/// one. The key is the same for every search path that reaches the same schema.
const PG_TRY_LEASE: &str = concat!(
    "SELECT CASE WHEN $1 THEN pg_try_advisory_lock_shared(key) ELSE pg_try_advisory_lock(key) END ",
    "FROM (SELECT hashtextextended('hatid-serving:' || coalesce(",
    "(SELECT relnamespace::text FROM pg_class WHERE oid = to_regclass('tenants')), ",
    "(SELECT n.oid::text FROM unnest(current_schemas(true)) WITH ORDINALITY AS u(s, i) ",
    "JOIN pg_namespace n ON n.nspname = u.s ",
    "WHERE u.s NOT IN ('pg_catalog', 'information_schema') AND u.s NOT LIKE 'pg_toast%' ",
    "AND u.s NOT LIKE 'pg_temp%' ORDER BY u.i LIMIT 1), ",
    "''), 0) AS key) AS k"
);

/// Whether a holder takes the lease shared or exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LeaseMode {
    /// Serving processes. Any number may hold it together.
    Shared,
    /// The issuer change. It excludes every shared holder.
    Exclusive,
}

/// A held SQLite lease. The lock is released when this value is dropped.
pub(super) struct FileLease {
    _file: File,
}

impl fmt::Debug for FileLease {
    /// The file's path is never shown: `std` would print it from the open handle, which would reveal
    /// where the database lives.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileLease").finish_non_exhaustive()
    }
}

impl FileLease {
    /// Takes the lease for `database`, waiting up to [`LEASE_WAIT`] for a conflicting holder to finish.
    ///
    /// # Errors
    /// Returns [`StoreError::Lease`] with a fixed text when the database path cannot be resolved, the
    /// lease file is not a private empty regular file with one name, or a conflicting holder still holds
    /// the lease when the wait ends. The text never carries a path.
    pub(super) async fn acquire(database: &Path, mode: LeaseMode) -> Result<Self, StoreError> {
        Self::acquire_within(database, mode, LEASE_WAIT).await
    }

    /// [`Self::acquire`] with the wait given, so a test can refuse quickly.
    async fn acquire_within(
        database: &Path,
        mode: LeaseMode,
        wait: Duration,
    ) -> Result<Self, StoreError> {
        let path = lease_path(database)?;
        let file = open_lease_file(&path)?;
        let deadline = Instant::now() + wait;
        loop {
            if try_take(&file, mode)? {
                return Ok(Self { _file: file });
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(StoreError::Lease("another process holds the serving lease"));
            }
            tokio::time::sleep(LEASE_POLL.min(deadline - now)).await;
        }
    }
}

/// Makes one attempt to take the PostgreSQL lease on `conn`'s session. `Ok(false)` means a conflicting
/// holder has it, and the caller decides whether to wait. The lock lasts until the session ends.
///
/// # Errors
/// Returns the database error when the query fails.
pub(super) async fn pg_try_lease(
    conn: &mut PgConnection,
    mode: LeaseMode,
) -> Result<bool, sqlx::Error> {
    let shared = mode == LeaseMode::Shared;
    let taken: bool = sqlx::query_scalar(PG_TRY_LEASE)
        .bind(shared)
        .fetch_one(conn)
        .await?;
    Ok(taken)
}

/// The lease file for `database`: its canonical path with [`SUFFIX`] appended. A database that does not
/// exist yet gets its lease beside its configured location. A dangling link is refused, because the file
/// it names is unknown.
fn lease_path(database: &Path) -> Result<PathBuf, StoreError> {
    let unresolved = || StoreError::Lease("the database path cannot be resolved for its lease");
    let real = match fs::canonicalize(database) {
        Ok(real) => real,
        Err(err) if err.kind() == io::ErrorKind::NotFound && !is_link(database) => {
            let name = database.file_name().ok_or_else(unresolved)?;
            let parent = database
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            fs::canonicalize(parent)
                .map_err(|_| unresolved())?
                .join(name)
        }
        Err(_) => return Err(unresolved()),
    };
    let mut name: OsString = real.into_os_string();
    name.push(SUFFIX);
    Ok(PathBuf::from(name))
}

/// Whether `path` is a symbolic link, even a dangling one.
fn is_link(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

/// Attempts the lock once. `Ok(false)` means another holder has a conflicting lock.
fn try_take(file: &File, mode: LeaseMode) -> Result<bool, StoreError> {
    let attempt = match mode {
        LeaseMode::Shared => file.try_lock_shared(),
        LeaseMode::Exclusive => file.try_lock(),
    };
    match attempt {
        Ok(()) => Ok(true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(_)) => Err(StoreError::Lease("the lease file could not be locked")),
    }
}

/// Opens the lease file. A missing file is created exclusively, then set to owner read and write through its
/// own descriptor, so the umask cannot leave it unopenable by its owner. An existing file is only opened: it is
/// never created, changed or truncated, and its permissions are whatever they were. Links are never followed,
/// and the result must pass [`check_private`] before any lock is tried.
#[cfg(unix)]
fn open_lease_file(path: &Path) -> Result<File, StoreError> {
    use rustix::fs::{Mode, OFlags};
    let open_flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = match rustix::fs::open(
        path,
        open_flags | OFlags::CREATE | OFlags::EXCL,
        Mode::RUSR | Mode::WUSR,
    ) {
        Ok(fresh) => {
            rustix::fs::fchmod(&fresh, Mode::RUSR | Mode::WUSR)
                .map_err(|_| StoreError::Lease("the lease file could not be opened"))?;
            fresh
        }
        // EEXIST also covers a link at the path: EXCL never follows one, and the open below refuses it.
        Err(rustix::io::Errno::EXIST) => {
            rustix::fs::open(path, open_flags, Mode::empty()).map_err(lease_open_error)?
        }
        Err(err) => return Err(lease_open_error(err)),
    };
    let file = File::from(fd);
    check_private(&file)?;
    Ok(file)
}

#[cfg(unix)]
fn lease_open_error(err: rustix::io::Errno) -> StoreError {
    match err {
        rustix::io::Errno::LOOP => {
            StoreError::Lease("the lease file is a link, which is never followed")
        }
        _ => StoreError::Lease("the lease file could not be opened"),
    }
}

/// Checks an opened lease file: a regular file with one name, owned by the effective user, with no group
/// or other access, and empty. Nothing is changed; a file that fails is refused as it is.
#[cfg(unix)]
fn check_private(file: &File) -> Result<(), StoreError> {
    use std::os::unix::fs::MetadataExt;
    let meta = file
        .metadata()
        .map_err(|_| StoreError::Lease("the lease file could not be inspected"))?;
    let owner = rustix::process::geteuid().as_raw();
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != owner || (meta.mode() & 0o077) != 0 {
        return Err(StoreError::Lease(
            "the lease file is not a private regular file with one name",
        ));
    }
    if meta.len() != 0 {
        return Err(StoreError::Lease("the lease file is not empty"));
    }
    Ok(())
}

/// Windows has no no-follow open in `std`, so an existing link or other non-regular entry is refused
/// before the open, and the opened handle is checked as well. A link created between the check and the
/// open is not caught here; the database's directory is the operator's to keep private. The owner and
/// the access control list are not checked, so the privacy of the file rests on that directory too.
#[cfg(not(unix))]
fn open_lease_file(path: &Path) -> Result<File, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => {
            return Err(StoreError::Lease(
                "the lease file is not a private regular file with one name",
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(StoreError::Lease("the lease file could not be opened")),
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|_| StoreError::Lease("the lease file could not be opened"))?;
    let meta = file
        .metadata()
        .map_err(|_| StoreError::Lease("the lease file could not be inspected"))?;
    if !meta.is_file() {
        return Err(StoreError::Lease(
            "the lease file is not a private regular file with one name",
        ));
    }
    if meta.len() != 0 {
        return Err(StoreError::Lease("the lease file is not empty"));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::str::FromStr;
    use std::time::Instant;

    use sqlx::postgres::PgConnectOptions;
    use sqlx::{Connection, PgConnection};

    use super::super::contract_tests::create_postgres_schema;
    use super::*;
    use uuid::Uuid;

    /// A refusal that should come quickly, so the tests do not wait the full bound.
    const SHORT_WAIT: Duration = Duration::from_millis(250);

    /// A temporary directory with its canonical path, so expected lease paths match.
    fn canonical_dir() -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().expect("a temporary directory");
        let dir = fs::canonicalize(root.path()).expect("a canonical path");
        (root, dir)
    }

    /// A database file that exists, as SQLite leaves it after its first open.
    fn database_at(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, b"").expect("create the database stand-in");
        path
    }

    /// The lease file for a database that is already canonical.
    fn lease_file_of(database: &Path) -> PathBuf {
        let mut name = database.as_os_str().to_owned();
        name.push(SUFFIX);
        PathBuf::from(name)
    }

    fn is_refusal(result: &Result<FileLease, StoreError>) -> bool {
        matches!(result, Err(StoreError::Lease(_)))
    }

    #[tokio::test]
    async fn shared_leases_coexist_and_block_exclusive() {
        let (_root, dir) = canonical_dir();
        let db = database_at(&dir, "hatid.db");
        let first = FileLease::acquire(&db, LeaseMode::Shared)
            .await
            .expect("the first shared lease");
        let second = FileLease::acquire(&db, LeaseMode::Shared)
            .await
            .expect("a second shared lease");
        let blocked = FileLease::acquire_within(&db, LeaseMode::Exclusive, SHORT_WAIT).await;
        assert!(
            is_refusal(&blocked),
            "an exclusive lease waits for shared leases"
        );
        drop(first);
        drop(second);
    }

    #[tokio::test]
    async fn exclusive_blocks_shared() {
        let (_root, dir) = canonical_dir();
        let db = database_at(&dir, "hatid.db");
        let held = FileLease::acquire(&db, LeaseMode::Exclusive)
            .await
            .expect("the exclusive lease");
        let blocked = FileLease::acquire_within(&db, LeaseMode::Shared, SHORT_WAIT).await;
        assert!(is_refusal(&blocked), "a shared lease waits for exclusive");
        drop(held);
    }

    #[tokio::test]
    async fn dropping_a_lease_frees_it() {
        let (_root, dir) = canonical_dir();
        let db = database_at(&dir, "hatid.db");
        let held = FileLease::acquire(&db, LeaseMode::Exclusive)
            .await
            .expect("the exclusive lease");
        drop(held);
        let again = FileLease::acquire_within(&db, LeaseMode::Exclusive, SHORT_WAIT).await;
        assert!(again.is_ok(), "a dropped lease is free for the next holder");
    }

    #[tokio::test]
    async fn a_release_during_the_wait_is_taken_in_time() {
        let (_root, dir) = canonical_dir();
        let db = database_at(&dir, "hatid.db");
        let held = FileLease::acquire(&db, LeaseMode::Exclusive)
            .await
            .expect("the exclusive lease");
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(held);
        });
        let started = Instant::now();
        let waited = FileLease::acquire(&db, LeaseMode::Exclusive).await;
        assert!(waited.is_ok(), "a lease released within the bound is taken");
        assert!(
            started.elapsed() < LEASE_WAIT,
            "the wait ended as soon as the lease was free"
        );
    }

    #[tokio::test]
    async fn a_held_lease_is_refused_after_the_wait_bound() {
        let (_root, dir) = canonical_dir();
        let db = database_at(&dir, "hatid.db");
        let _held = FileLease::acquire(&db, LeaseMode::Exclusive)
            .await
            .expect("the exclusive lease");
        let started = Instant::now();
        let refused = FileLease::acquire(&db, LeaseMode::Shared).await;
        let elapsed = started.elapsed();
        assert!(is_refusal(&refused), "a held lease is refused");
        assert!(elapsed >= LEASE_WAIT, "the refusal waits the full bound");
        assert!(
            elapsed < LEASE_WAIT + Duration::from_secs(3),
            "the refusal comes soon after the bound"
        );
    }

    #[tokio::test]
    async fn different_databases_do_not_block_each_other() {
        let (_root, dir) = canonical_dir();
        let first_dir = dir.join("one");
        let second_dir = dir.join("two");
        fs::create_dir(&first_dir).expect("first directory");
        fs::create_dir(&second_dir).expect("second directory");
        let one = database_at(&first_dir, "hatid.db");
        let two = database_at(&second_dir, "hatid.db");
        let _first = FileLease::acquire(&one, LeaseMode::Exclusive)
            .await
            .expect("the first database's lease");
        let second = FileLease::acquire_within(&two, LeaseMode::Exclusive, SHORT_WAIT).await;
        assert!(second.is_ok(), "another database has its own lease");
    }

    #[tokio::test]
    async fn a_database_not_yet_created_gets_a_lease_and_stays_absent() {
        let (_root, dir) = canonical_dir();
        let db = dir.join("fresh.db");
        let held = FileLease::acquire(&db, LeaseMode::Exclusive).await;
        assert!(held.is_ok(), "a missing database still gets its lease");
        assert!(
            lease_file_of(&db).exists(),
            "the lease file is made beside the database"
        );
        assert!(!db.exists(), "taking the lease never creates the database");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_dangling_database_link_is_refused() {
        let (_root, dir) = canonical_dir();
        let link = dir.join("dangling.db");
        std::os::unix::fs::symlink(dir.join("missing-target.db"), &link).expect("a link");
        let refused = FileLease::acquire(&link, LeaseMode::Shared).await;
        assert!(is_refusal(&refused), "a dangling database link is refused");
        assert!(
            !lease_file_of(&dir.join("missing-target.db")).exists(),
            "no lease is made for the missing target"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlinked_database_uses_the_same_lease() {
        let (_root, dir) = canonical_dir();
        let real_dir = dir.join("real");
        let link_dir = dir.join("linked");
        fs::create_dir(&real_dir).expect("real directory");
        fs::create_dir(&link_dir).expect("link directory");
        let db = database_at(&real_dir, "hatid.db");
        let alias = link_dir.join("alias.db");
        std::os::unix::fs::symlink(&db, &alias).expect("a database link");
        let held = FileLease::acquire(&db, LeaseMode::Exclusive)
            .await
            .expect("the lease through the real path");
        let through_link = FileLease::acquire_within(&alias, LeaseMode::Shared, SHORT_WAIT).await;
        assert!(
            is_refusal(&through_link),
            "the link reaches the lease of the real path"
        );
        drop(held);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_non_utf8_database_name_gets_its_own_lease_beside_it() {
        use std::os::unix::ffi::OsStrExt;
        let (_root, dir) = canonical_dir();
        let name = std::ffi::OsStr::from_bytes(b"hatid-\xff.db");
        let db = dir.join(name);
        fs::write(&db, b"").expect("create the database stand-in");
        let held = FileLease::acquire(&db, LeaseMode::Exclusive)
            .await
            .expect("the lease for a non-UTF-8 name");
        assert!(
            lease_file_of(&db).exists(),
            "the suffix is added to the raw name"
        );
        let again = FileLease::acquire_within(&db, LeaseMode::Shared, SHORT_WAIT).await;
        assert!(is_refusal(&again), "the same raw name finds the same lease");
        drop(held);
    }

    #[tokio::test]
    async fn the_lease_file_is_empty_and_regular() {
        let (_root, dir) = canonical_dir();
        let db = database_at(&dir, "hatid.db");
        let held = FileLease::acquire(&db, LeaseMode::Shared)
            .await
            .expect("the shared lease");
        let meta = fs::symlink_metadata(lease_file_of(&db)).expect("the lease file");
        assert!(meta.is_file(), "the lease file is a regular file");
        assert_eq!(meta.len(), 0, "the lease file is empty");
        drop(held);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_lease_file_is_owner_only_with_one_name() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (_root, dir) = canonical_dir();
        let db = database_at(&dir, "hatid.db");
        let held = FileLease::acquire(&db, LeaseMode::Shared)
            .await
            .expect("the shared lease");
        let meta = fs::symlink_metadata(lease_file_of(&db)).expect("the lease file");
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "the lease file is owner read and write only"
        );
        assert_eq!(meta.nlink(), 1, "the lease file has one name");
        drop(held);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlinked_lease_file_is_refused_and_never_followed() {
        let (_root, dir) = canonical_dir();
        let db = database_at(&dir, "hatid.db");
        let target = dir.join("elsewhere");
        fs::write(&target, b"").expect("the link target");
        std::os::unix::fs::symlink(&target, lease_file_of(&db)).expect("a lease link");
        let refused = FileLease::acquire(&db, LeaseMode::Shared).await;
        assert!(is_refusal(&refused), "a linked lease file is refused");
        assert!(
            fs::symlink_metadata(lease_file_of(&db))
                .expect("the link")
                .file_type()
                .is_symlink(),
            "the link is left as it was"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_hard_linked_lease_file_is_refused() {
        let (_root, dir) = canonical_dir();
        let db = database_at(&dir, "hatid.db");
        fs::write(lease_file_of(&db), b"").expect("the lease file");
        fs::hard_link(lease_file_of(&db), dir.join("second-name")).expect("a second name");
        let refused = FileLease::acquire(&db, LeaseMode::Shared).await;
        assert!(
            is_refusal(&refused),
            "a lease file with two names is refused"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_lease_file_that_is_not_owner_only_is_refused_unchanged() {
        use std::os::unix::fs::PermissionsExt;
        let (_root, dir) = canonical_dir();
        let db = database_at(&dir, "hatid.db");
        let lease = lease_file_of(&db);
        fs::write(&lease, b"").expect("the lease file");
        fs::set_permissions(&lease, fs::Permissions::from_mode(0o644)).expect("a wider mode");
        let refused = FileLease::acquire(&db, LeaseMode::Shared).await;
        assert!(
            is_refusal(&refused),
            "a group-readable lease file is refused"
        );
        let mode = fs::metadata(&lease)
            .expect("the lease file")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o644,
            "the refused file's mode is not changed"
        );
    }

    #[tokio::test]
    async fn a_lease_file_with_content_is_refused_and_not_truncated() {
        let (_root, dir) = canonical_dir();
        let db = database_at(&dir, "hatid.db");
        let lease = lease_file_of(&db);
        fs::write(&lease, b"not empty").expect("the lease file");
        let refused = FileLease::acquire(&db, LeaseMode::Exclusive).await;
        assert!(is_refusal(&refused), "a non-empty lease file is refused");
        assert_eq!(
            fs::read(&lease).expect("the lease file"),
            b"not empty",
            "the refused file keeps its contents"
        );
    }

    #[tokio::test]
    async fn a_directory_at_the_lease_path_is_refused() {
        let (_root, dir) = canonical_dir();
        let db = database_at(&dir, "hatid.db");
        fs::create_dir(lease_file_of(&db)).expect("a directory in the way");
        let refused = FileLease::acquire(&db, LeaseMode::Shared).await;
        assert!(is_refusal(&refused), "a directory is not a lease file");
    }

    /// PostgreSQL schemas for one test. Each is dropped when the test ends, on success or failure.
    struct PgScratch {
        base: String,
        schemas: Vec<String>,
    }

    impl PgScratch {
        /// Reads `HATID_TEST_POSTGRES_URL`. Without it the case is skipped with a notice, as the other
        /// PostgreSQL cases in this crate are.
        fn new() -> Option<Self> {
            let Ok(base) = std::env::var("HATID_TEST_POSTGRES_URL") else {
                eprintln!("skipping PostgreSQL lease tests: HATID_TEST_POSTGRES_URL is not set");
                return None;
            };
            Some(Self {
                base,
                schemas: Vec::new(),
            })
        }

        /// A new schema, which the scratch drops at the end.
        async fn schema(&mut self) -> String {
            let name = create_postgres_schema(&self.base).await;
            self.schemas.push(name.clone());
            name
        }

        /// A new schema whose name needs quoting (mixed case), which the scratch drops at the end.
        async fn mixed_case_schema(&mut self) -> String {
            let name = format!("Hatid_{}", Uuid::new_v4().simple());
            let mut admin = self.connect("pg_catalog").await;
            // `name` is `Hatid_` plus a UUID generated just above, so it cannot carry SQL; it is quoted.
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{name}\"")))
                .execute(&mut admin)
                .await
                .expect("create the mixed-case test schema");
            self.schemas.push(name.clone());
            name
        }

        /// A session whose search path is `search_path`.
        async fn connect(&self, search_path: &str) -> PgConnection {
            let options = PgConnectOptions::from_str(&self.base)
                .expect("valid test PostgreSQL URL")
                .options([("search_path", search_path)]);
            PgConnection::connect_with(&options)
                .await
                .expect("connect to the test PostgreSQL server")
        }

        /// A `tenants` table in `schema`, which decides the lease key for sessions that reach it.
        async fn tenants_table(&self, schema: &str) {
            let mut admin = self.connect("pg_catalog").await;
            // `schema` is a name this scratch created, so it cannot carry SQL; it is always quoted.
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE TABLE \"{schema}\".tenants (id integer)"
            )))
            .execute(&mut admin)
            .await
            .expect("create the tenants table");
        }
    }

    impl Drop for PgScratch {
        fn drop(&mut self) {
            let base = self.base.clone();
            let names = std::mem::take(&mut self.schemas);
            // `drop` cannot await, so the cleanup runs on a helper thread with its own runtime.
            let _ = std::thread::spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .build()
                else {
                    return;
                };
                runtime.block_on(async {
                    if let Ok(mut admin) = PgConnection::connect(&base).await {
                        for name in names {
                            // Every name is one this scratch created, so it cannot carry SQL; it is quoted.
                            let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                                "DROP SCHEMA IF EXISTS \"{name}\" CASCADE"
                            )))
                            .execute(&mut admin)
                            .await;
                        }
                    }
                });
            })
            .join();
        }
    }

    /// Makes one attempt per poll until the lease is taken or the bound ends, as a serving process does.
    async fn pg_lease_within(conn: &mut PgConnection, mode: LeaseMode) -> bool {
        let deadline = Instant::now() + LEASE_WAIT;
        loop {
            if pg_try_lease(conn, mode)
                .await
                .expect("try the PostgreSQL lease")
            {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(LEASE_POLL).await;
        }
    }

    #[tokio::test]
    async fn pg_shared_leases_coexist_and_block_exclusive() {
        let Some(mut scratch) = PgScratch::new() else {
            return;
        };
        let schema = scratch.schema().await;
        scratch.tenants_table(&schema).await;
        let mut first = scratch.connect(&schema).await;
        let mut second = scratch.connect(&schema).await;
        let mut third = scratch.connect(&schema).await;
        assert!(
            pg_try_lease(&mut first, LeaseMode::Shared)
                .await
                .expect("the first shared lease"),
            "the first shared lease is taken"
        );
        assert!(
            pg_try_lease(&mut second, LeaseMode::Shared)
                .await
                .expect("a second shared lease"),
            "a second shared lease is taken"
        );
        assert!(
            !pg_try_lease(&mut third, LeaseMode::Exclusive)
                .await
                .expect("an exclusive attempt"),
            "an exclusive attempt is refused while shared leases are held"
        );
    }

    #[tokio::test]
    async fn pg_exclusive_blocks_shared_and_exclusive() {
        let Some(mut scratch) = PgScratch::new() else {
            return;
        };
        let schema = scratch.schema().await;
        scratch.tenants_table(&schema).await;
        let mut holder = scratch.connect(&schema).await;
        let mut shared = scratch.connect(&schema).await;
        let mut exclusive = scratch.connect(&schema).await;
        assert!(
            pg_try_lease(&mut holder, LeaseMode::Exclusive)
                .await
                .expect("the exclusive lease"),
            "the exclusive lease is taken"
        );
        assert!(
            !pg_try_lease(&mut shared, LeaseMode::Shared)
                .await
                .expect("a shared attempt"),
            "a shared attempt is refused while exclusive is held"
        );
        assert!(
            !pg_try_lease(&mut exclusive, LeaseMode::Exclusive)
                .await
                .expect("a second exclusive attempt"),
            "a second exclusive attempt is refused"
        );
    }

    #[tokio::test]
    async fn pg_a_closed_connection_frees_its_lease() {
        let Some(mut scratch) = PgScratch::new() else {
            return;
        };
        let schema = scratch.schema().await;
        scratch.tenants_table(&schema).await;
        let mut holder = scratch.connect(&schema).await;
        let mut waiter = scratch.connect(&schema).await;
        assert!(
            pg_try_lease(&mut holder, LeaseMode::Exclusive)
                .await
                .expect("the exclusive lease"),
            "the exclusive lease is taken"
        );
        assert!(
            !pg_try_lease(&mut waiter, LeaseMode::Exclusive)
                .await
                .expect("a conflicting attempt"),
            "a conflicting attempt is refused"
        );
        holder.close().await.expect("close the holding session");
        assert!(
            pg_lease_within(&mut waiter, LeaseMode::Exclusive).await,
            "the lease is free once its session has ended"
        );
    }

    #[tokio::test]
    async fn pg_leases_follow_the_tenants_schema() {
        let Some(mut scratch) = PgScratch::new() else {
            return;
        };
        let first = scratch.schema().await;
        let second = scratch.schema().await;
        scratch.tenants_table(&first).await;
        scratch.tenants_table(&second).await;
        let mut in_first = scratch.connect(&first).await;
        let mut in_second = scratch.connect(&second).await;
        let mut first_again = scratch.connect(&format!("pg_catalog,{first}")).await;
        assert!(
            pg_try_lease(&mut in_first, LeaseMode::Exclusive)
                .await
                .expect("the first schema's lease"),
            "the first schema's lease is taken"
        );
        assert!(
            pg_try_lease(&mut in_second, LeaseMode::Exclusive)
                .await
                .expect("the second schema's lease"),
            "a second schema has its own lease"
        );
        assert!(
            !pg_try_lease(&mut first_again, LeaseMode::Shared)
                .await
                .expect("the first schema through another search path"),
            "the same schema reached through another search path shares the lease"
        );
    }

    #[tokio::test]
    async fn pg_key_without_tenants_follows_the_first_user_schema() {
        let Some(mut scratch) = PgScratch::new() else {
            return;
        };
        // No `tenants` table yet, as on a fresh database before its first migration.
        let schema = scratch.schema().await;
        let mut holder = scratch.connect(&schema).await;
        let mut system_first = scratch.connect(&format!("pg_catalog,{schema}")).await;
        assert!(
            pg_try_lease(&mut holder, LeaseMode::Exclusive)
                .await
                .expect("the lease before tenants exists"),
            "the lease is taken before tenants exists"
        );
        assert!(
            !pg_try_lease(&mut system_first, LeaseMode::Exclusive)
                .await
                .expect("the same schema with a system schema first"),
            "a system schema listed first does not change the key"
        );
    }

    #[tokio::test]
    async fn pg_key_is_unchanged_when_tenants_is_created_in_a_mixed_case_schema() {
        let Some(mut scratch) = PgScratch::new() else {
            return;
        };
        let schema = scratch.mixed_case_schema().await;
        let search_path = format!("\"{schema}\"");
        // Before `tenants` exists the key comes from the schema name on the search path.
        let mut before = scratch.connect(&search_path).await;
        assert!(
            pg_try_lease(&mut before, LeaseMode::Exclusive)
                .await
                .expect("the lease before tenants exists"),
            "the lease is taken before tenants exists"
        );
        scratch.tenants_table(&schema).await;
        // After `tenants` exists the key comes from the catalog. It must be the same key, so the
        // session that holds the lease still excludes a new holder.
        let mut after = scratch.connect(&search_path).await;
        assert!(
            !pg_try_lease(&mut after, LeaseMode::Exclusive)
                .await
                .expect("the lease after tenants exists"),
            "the key is unchanged when tenants is created in a mixed-case schema"
        );
    }
}
