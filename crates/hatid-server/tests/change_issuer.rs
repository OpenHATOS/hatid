#![cfg(unix)]
//! Process tests for `hatid-server change-issuer`, run against the real binary.
//!
//! Each case starts from an instance that a real `serve` process bootstrapped under the old
//! issuer, on SQLite and on PostgreSQL in a fresh schema. The command runs as a child process with
//! a cleared environment: only the data directory, the database URL and the two issuer flags reach
//! it, so no user configuration is read.
//!
//! Assertions name the stable facts only: the exit status, the stored issuer and epoch, the audit
//! count, which files and tables exist, and that no username, database URL, password or data
//! directory path appears in the output. The wording of diagnostics is not asserted.
//!
//! Every wait is bounded by [`DEADLINE`]. A child is killed when its handle is dropped, and each
//! case's database and temporary directories are dropped at the end of the case, including after a
//! panic.
//!
//! The change takes the serving lease exclusively before it opens its transaction. The lock-holding
//! cases therefore wait for the lease itself, which is observable on both backends:
//!
//! - SQLite: a fresh handle on the sibling lease file (`<canonical database>-hatid-lease`) must get
//!   `WouldBlock` from a shared lock. The probe takes no lock that it keeps.
//! - PostgreSQL: the command's backend is blocked on the held tenant row, as `pg_blocking_pids`
//!   names the holder's backend ID, and the serving advisory lock is held by someone else.
//!
//! A serving process is never mistaken for the command. Bootstrap waits for the server to exit, then
//! polls until a fresh exclusive lease is available, before any change starts.

use std::fs::{self, File, TryLockError};
use std::net::TcpListener as StdListener;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use hatid_server::store::{NewUser, connect};
use hatid_server::test_support::{Backend, TestDatabase, child_base_env, test_database};
use rustix::process::{Pid, Signal, kill_process};
use sqlx::ConnectOptions as _;
use sqlx::Connection as _;
use sqlx::PgConnection;
use sqlx::SqliteConnection;
use sqlx::sqlite::SqliteConnectOptions;
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_hatid-server");
/// The upper bound for every wait. Each wait polls for a state and never sleeps for a fixed time.
const DEADLINE: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(20);
const BACKENDS: [Backend; 2] = [Backend::Sqlite, Backend::Postgres];
/// The suffix the store appends to the canonical SQLite database path to name its lease file.
const LEASE_SUFFIX: &str = "-hatid-lease";
/// Takes the PostgreSQL serving lease exclusively, with the advisory key the store derives for the
/// `tenants` schema. The literal SQL keeps the key in step with the store by reading the same
/// relation. A key that drifted would let the probe pass while a server runs, which the live-server
/// control in `a_live_server_refuses_the_change_and_stays_ready` rejects.
const PG_PROBE_TAKE: &str = "SELECT pg_try_advisory_lock(hashtextextended('hatid-serving:' || \
    (SELECT relnamespace::text FROM pg_class WHERE oid = to_regclass('tenants')), 0))";
/// Releases the lock that [`PG_PROBE_TAKE`] took, with the same key.
const PG_PROBE_RELEASE: &str = "SELECT pg_advisory_unlock(hashtextextended('hatid-serving:' || \
    (SELECT relnamespace::text FROM pg_class WHERE oid = to_regclass('tenants')), 0))";
/// The master key file that `serve` loads or creates in the data directory.
const MASTER_KEY_FILE: &str = "master.key";
/// The issuer an instance moves to: an HTTPS origin with a domain name, as the command requires.
const NEW_ISSUER: &str = "https://id.example.test";
/// An issuer the instance never had, for the wrong-source case.
const WRONG_ISSUER: &str = "https://wrong.example.test";
/// Every broken target below carries this marker, so a case can see whether the command echoed it.
const PROBE: &str = "leakprobe";
/// Targets that the command must refuse before it opens the database.
const BROKEN_TARGETS: [&str; 10] = [
    "http://id.example.test",
    "http://localhost:9",
    "https://127.0.0.1",
    "https://[::1]:8443",
    "https://id.example.test/leakprobe",
    "https://user:leakprobe@id.example.test",
    "https://id.example.test/?leakprobe=1",
    "https://id.example.test/#leakprobe",
    "id.example.test",
    "leakprobe not a url",
];
/// Pairs that are equal once normalized, so the command must refuse them as one issuer.
const EQUAL_PAIRS: [(&str, &str); 2] = [
    (NEW_ISSUER, NEW_ISSUER),
    ("HTTPS://ID.example.test:443/", "https://id.example.test/"),
];

/// The exit code and the text of one finished run: standard output, then standard error.
struct Outcome {
    code: Option<i32>,
    text: String,
}

/// A child process whose output goes to files in a temporary directory of its own. Dropping it
/// kills the child if it still runs, so a failed assertion leaves no process behind.
struct Process {
    child: Child,
    stdout: PathBuf,
    stderr: PathBuf,
    _output: tempfile::TempDir,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Process {
    /// Starts the binary with `args`. The environment is cleared, and only `vars` are added to the
    /// platform's base variables and `PATH`.
    fn spawn(args: &[&str], vars: &[(&str, String)]) -> Self {
        let output = tempfile::tempdir().expect("create a directory for the process output");
        let stdout = output.path().join("stdout.txt");
        let stderr = output.path().join("stderr.txt");
        let child = Command::new(BIN)
            .args(args)
            .env_clear()
            .envs(child_base_env())
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .envs(vars.iter().map(|(key, value)| (*key, value.as_str())))
            .stdin(Stdio::null())
            .stdout(fs::File::create(&stdout).expect("stdout file"))
            .stderr(fs::File::create(&stderr).expect("stderr file"))
            .spawn()
            .expect("start the hatid-server process");
        Self {
            child,
            stdout,
            stderr,
            _output: output,
        }
    }

    /// Starts `serve` on the fixture's database, under `issuer`, listening on `port`.
    fn serve(fx: &Fixture, issuer: &str, port: u16) -> Self {
        let mut vars = fx.db_vars();
        vars.push(("HATID_LISTEN", format!("127.0.0.1:{port}")));
        vars.push(("HATID_ISSUER", issuer.to_owned()));
        Self::spawn(&["serve"], &vars)
    }

    fn try_exit(&mut self) -> Option<ExitStatus> {
        self.child.try_wait().expect("poll the process")
    }

    /// Waits for the process to exit, within [`DEADLINE`], and returns its outcome.
    async fn wait_exit(&mut self) -> Outcome {
        let started = Instant::now();
        loop {
            if let Some(status) = self.try_exit() {
                return self.outcome(status);
            }
            assert!(
                started.elapsed() < DEADLINE,
                "the process did not finish within the time bound"
            );
            tokio::time::sleep(POLL).await;
        }
    }

    fn outcome(&self, status: ExitStatus) -> Outcome {
        let mut text = read_lossy(&self.stdout);
        text.push_str(&read_lossy(&self.stderr));
        Outcome {
            code: status.code(),
            text,
        }
    }

    /// Kills the running child with SIGKILL, then reaps it. The child must still run until the kill,
    /// and both the send and the reap must succeed. The child must have died by that signal, not by
    /// its own exit.
    fn kill_and_reap(&mut self) {
        assert!(
            self.try_exit().is_none(),
            "the command was still running when it was killed"
        );
        self.child
            .kill()
            .expect("send SIGKILL to the running command");
        let status = self.child.wait().expect("reap the killed command");
        assert_eq!(
            status.signal(),
            Some(Signal::KILL.as_raw()),
            "the command died by SIGKILL"
        );
    }

    /// Sends SIGTERM, as a container stop does, and requires a clean exit.
    async fn stop(&mut self) {
        kill_process(Pid::from_child(&self.child), Signal::TERM)
            .expect("send SIGTERM to the server");
        let outcome = self.wait_exit().await;
        assert_eq!(outcome.code, Some(0), "the server exits 0 after SIGTERM");
    }

    /// Polls `/readyz` on `port` until it answers 200. The process must stay alive meanwhile.
    async fn wait_ready(&mut self, port: u16) {
        let started = Instant::now();
        loop {
            if readyz_is_ok(port).await {
                return;
            }
            assert!(
                self.try_exit().is_none(),
                "the server exited before it was ready"
            );
            assert!(
                started.elapsed() < DEADLINE,
                "the server never became ready"
            );
            tokio::time::sleep(POLL).await;
        }
    }
}

/// One database and data directory for a case. The old issuer is `http://localhost:{old_port}`.
struct Fixture {
    backend: Backend,
    dir: tempfile::TempDir,
    database: TestDatabase,
    old_issuer: String,
    old_port: u16,
    username: String,
}

impl Fixture {
    /// A fresh database on `backend`, or `None` when PostgreSQL is not configured. The gate treats
    /// the skip notice as a failure.
    async fn new(backend: Backend) -> Option<Self> {
        let dir = tempfile::tempdir().expect("create a temporary data directory");
        let Some(database) = test_database(backend, dir.path()).await else {
            eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
            return None;
        };
        let port = free_port();
        Some(Self {
            backend,
            dir,
            database,
            old_issuer: format!("http://localhost:{port}"),
            old_port: port,
            username: format!("probe-{}", Uuid::new_v4().simple()),
        })
    }

    fn url(&self) -> &str {
        &self.database.url
    }

    fn data_dir(&self) -> &Path {
        self.dir.path()
    }

    fn sqlite_file(&self) -> PathBuf {
        self.data_dir().join("hatid.db")
    }

    /// The environment every `hatid-server` process of this case gets for its data.
    fn db_vars(&self) -> Vec<(&'static str, String)> {
        vec![
            ("HATID_DATA_DIR", self.data_dir().display().to_string()),
            ("HATID_DATABASE_URL", self.url().to_owned()),
        ]
    }

    /// Bootstraps the instance under the old issuer with a real `serve`, stops it with SIGTERM, and
    /// seeds one ordinary user, so the outputs have a username to keep out. After the stop, it
    /// polls until a fresh exclusive lease is available. So no serving process can be mistaken for
    /// the command that a case starts next.
    async fn bootstrap(&self) {
        let mut server = Process::serve(self, &self.old_issuer, self.old_port);
        server.wait_ready(self.old_port).await;
        server.stop().await;
        self.wait_until_lease_free().await;
        self.seed_user().await;
    }

    async fn seed_user(&self) {
        let store = connect(self.url())
            .await
            .expect("open the bootstrapped database");
        let tenant = store
            .default_tenant()
            .await
            .expect("read the tenant")
            .expect("bootstrap created the tenant");
        store
            .create_user(
                &tenant.id,
                NewUser {
                    username: self.username.clone(),
                    email: None,
                    email_verified: false,
                    display_name: None,
                },
            )
            .await
            .expect("seed one user");
    }

    /// True when a fresh exclusive lease is available, which means that no serving process and no
    /// change holds the lease. The probe keeps nothing: a lock it takes is released at once.
    async fn lease_free(&self) -> bool {
        match self.backend {
            Backend::Sqlite => sqlite_exclusive_free(self),
            Backend::Postgres => pg_exclusive_free(self.url()).await,
        }
    }

    /// Polls until no lease is held, within [`DEADLINE`]. A killed command releases its lease when its
    /// process or its connection goes away, and a stopped server does the same on exit.
    async fn wait_until_lease_free(&self) {
        let started = Instant::now();
        loop {
            if self.lease_free().await {
                return;
            }
            assert!(
                started.elapsed() < DEADLINE,
                "the lease was still held after the time bound"
            );
            tokio::time::sleep(POLL).await;
        }
    }

    async fn sqlite(&self) -> SqliteConnection {
        SqliteConnectOptions::new()
            .filename(self.sqlite_file())
            .read_only(true)
            .connect()
            .await
            .expect("open the SQLite database")
    }

    /// The stored issuer and epoch of the one tenant. The epoch is `None` until a change sets it.
    async fn tenant(&self) -> (String, Option<String>) {
        match self.backend {
            Backend::Sqlite => {
                let mut conn = self.sqlite().await;
                sqlx::query_as("SELECT issuer, issuer_epoch FROM tenants")
                    .fetch_one(&mut conn)
                    .await
                    .expect("read the tenant row")
            }
            Backend::Postgres => {
                let mut conn = PgConnection::connect(self.url())
                    .await
                    .expect("open a PostgreSQL connection");
                sqlx::query_as("SELECT issuer, issuer_epoch::text FROM tenants")
                    .fetch_one(&mut conn)
                    .await
                    .expect("read the tenant row")
            }
        }
    }

    /// The number of audit rows. A refused or repeated change writes none.
    async fn audit_events(&self) -> i64 {
        match self.backend {
            Backend::Sqlite => {
                let mut conn = self.sqlite().await;
                sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
                    .fetch_one(&mut conn)
                    .await
                    .expect("count audit rows")
            }
            Backend::Postgres => {
                let mut conn = PgConnection::connect(self.url())
                    .await
                    .expect("open a PostgreSQL connection");
                sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
                    .fetch_one(&mut conn)
                    .await
                    .expect("count audit rows")
            }
        }
    }

    /// True when the data directory is empty: no master key file and no database file. Used for
    /// refusals that must come before any write.
    fn data_dir_is_empty(&self) -> bool {
        fs::read_dir(self.data_dir())
            .expect("read the data directory")
            .next()
            .is_none()
    }

    /// True when no database exists yet: no SQLite file, or no table in the test schema.
    async fn database_was_not_created(&self) -> bool {
        match self.backend {
            Backend::Sqlite => !self.sqlite_file().exists(),
            Backend::Postgres => {
                let mut conn = PgConnection::connect(self.url())
                    .await
                    .expect("open a PostgreSQL connection");
                let tables: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM information_schema.tables \
                     WHERE table_schema = current_schema()",
                )
                .fetch_one(&mut conn)
                .await
                .expect("count tables");
                tables == 0
            }
        }
    }

    /// Values that must not appear in any output of the command: the seeded username, the database
    /// URL, the PostgreSQL password and the data directory path.
    fn secrets(&self) -> Vec<String> {
        let mut secrets = vec![
            self.username.clone(),
            self.url().to_owned(),
            self.data_dir().display().to_string(),
        ];
        if let Ok(base) = std::env::var("HATID_TEST_POSTGRES_URL")
            && let Ok(url) = url::Url::parse(&base)
            && let Some(password) = url.password()
            && !password.is_empty()
        {
            secrets.push(password.to_owned());
        }
        secrets
    }
}

/// The SQLite lease file beside the database: the canonical database path with [`LEASE_SUFFIX`].
fn sqlite_lease_file(fx: &Fixture) -> PathBuf {
    let database = fs::canonicalize(fx.sqlite_file()).expect("resolve the database path");
    let mut name = database.into_os_string();
    name.push(LEASE_SUFFIX);
    PathBuf::from(name)
}

/// Opens the existing lease file on a fresh handle. A handle is never created here, and each probe
/// gets its own, so a lock taken by a probe is released when the probe ends.
fn open_sqlite_lease(fx: &Fixture) -> File {
    File::options()
        .read(true)
        .open(sqlite_lease_file(fx))
        .expect("open the existing lease file")
}

/// True when a shared lock on the lease is admitted, so no exclusive holder exists. The shared lock
/// is released before this returns.
fn sqlite_shared_admitted(fx: &Fixture) -> bool {
    match open_sqlite_lease(fx).try_lock_shared() {
        Ok(()) => true,
        Err(TryLockError::WouldBlock) => false,
        Err(TryLockError::Error(_)) => panic!("the lease probe failed"),
    }
}

/// True when an exclusive lock on the lease is available. The lock is released before this returns.
fn sqlite_exclusive_free(fx: &Fixture) -> bool {
    match open_sqlite_lease(fx).try_lock() {
        Ok(()) => true,
        Err(TryLockError::WouldBlock) => false,
        Err(TryLockError::Error(_)) => panic!("the lease probe failed"),
    }
}

/// True when the PostgreSQL serving lease can be taken exclusively. A taken lock is released again.
async fn pg_exclusive_free(url: &str) -> bool {
    let mut conn = PgConnection::connect(url)
        .await
        .expect("open a PostgreSQL connection for the lease probe");
    let taken: bool = sqlx::query_scalar(PG_PROBE_TAKE)
        .fetch_one(&mut conn)
        .await
        .expect("probe the serving lease");
    if taken {
        let released: bool = sqlx::query_scalar(PG_PROBE_RELEASE)
            .fetch_one(&mut conn)
            .await
            .expect("release the lease probe");
        assert!(released, "the lease probe released the lock it took");
    }
    taken
}

/// A transaction held open from a second connection, so the command meets a real lock.
enum Holder {
    Sqlite(SqliteConnection),
    /// `pid` is the held connection's backend ID, which names the lock holder in `pg_blocking_pids`.
    Postgres {
        conn: PgConnection,
        pid: i32,
    },
}

impl Holder {
    async fn take(fx: &Fixture) -> Self {
        match fx.backend {
            Backend::Sqlite => {
                let mut conn = SqliteConnectOptions::new()
                    .filename(fx.sqlite_file())
                    .connect()
                    .await
                    .expect("open the SQLite database for the held transaction");
                sqlx::query("BEGIN IMMEDIATE")
                    .execute(&mut conn)
                    .await
                    .expect("take the SQLite write lock");
                Self::Sqlite(conn)
            }
            Backend::Postgres => {
                let mut conn = PgConnection::connect(fx.url())
                    .await
                    .expect("open a PostgreSQL connection for the held transaction");
                sqlx::query("BEGIN")
                    .execute(&mut conn)
                    .await
                    .expect("begin the held transaction");
                let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                    .fetch_one(&mut conn)
                    .await
                    .expect("read the held connection's backend ID");
                let _issuer: String = sqlx::query_scalar("SELECT issuer FROM tenants FOR UPDATE")
                    .fetch_one(&mut conn)
                    .await
                    .expect("lock the tenant row");
                Self::Postgres { conn, pid }
            }
        }
    }

    /// Waits until the command is held up by this transaction, after it has taken the serving lease.
    /// The command must still run when the wait ends.
    async fn command_reaches_lock(&self, fx: &Fixture, process: &mut Process) {
        match self {
            Self::Sqlite(_) => wait_for_sqlite_lease_holder(fx, process).await,
            Self::Postgres { pid, .. } => {
                wait_for_blocked_backend(fx, *pid, process).await;
                assert!(
                    !pg_exclusive_free(fx.url()).await,
                    "the blocked command holds the serving lease"
                );
            }
        }
        assert!(
            process.try_exit().is_none(),
            "the command is still running while it is held up"
        );
    }

    /// Rolls the held transaction back, which releases its lock.
    async fn release(self) {
        match self {
            Self::Sqlite(mut conn) => {
                sqlx::query("ROLLBACK")
                    .execute(&mut conn)
                    .await
                    .expect("roll back the held transaction");
            }
            Self::Postgres { mut conn, .. } => {
                sqlx::query("ROLLBACK")
                    .execute(&mut conn)
                    .await
                    .expect("roll back the held transaction");
            }
        }
    }
}

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .expect("reserve a port")
        .local_addr()
        .expect("reserved address")
        .port()
}

fn read_lossy(path: &Path) -> String {
    String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).into_owned()
}

async fn readyz_is_ok(port: u16) -> bool {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("http client");
    let url = format!("http://127.0.0.1:{port}/readyz");
    matches!(
        client.get(url).send().await,
        Ok(response) if response.status() == reqwest::StatusCode::OK
    )
}

/// The `issuer` field of the discovery document on `port`, if one is served.
async fn discovery_issuer(port: u16) -> Option<String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .ok()?;
    let url = format!("http://127.0.0.1:{port}/.well-known/openid-configuration");
    let text = client.get(url).send().await.ok()?.text().await.ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    value.get("issuer")?.as_str().map(str::to_owned)
}

fn change_args<'a>(from: &'a str, to: &'a str) -> [&'a str; 5] {
    ["change-issuer", "--from", from, "--to", to]
}

/// Runs the command on the fixture's database, bounded by [`DEADLINE`].
async fn run(fx: &Fixture, args: &[&str]) -> Outcome {
    Process::spawn(args, &fx.db_vars()).wait_exit().await
}

async fn run_change(fx: &Fixture, from: &str, to: &str) -> Outcome {
    run(fx, &change_args(from, to)).await
}

/// The output of any run holds none of the case's secrets.
fn assert_no_secret(fx: &Fixture, outcome: &Outcome) {
    for secret in fx.secrets() {
        assert!(
            !outcome.text.contains(&secret),
            "the command output holds a username, database URL, password or data directory"
        );
    }
}

/// The command refused a call that did not give both flags, and its refusal names each missing flag.
fn assert_usage_refusal(outcome: &Outcome, flags: &[&str]) {
    assert!(
        outcome.code.is_some_and(|code| code != 0),
        "a call without every required flag is refused"
    );
    for flag in flags {
        assert!(
            outcome.text.contains(flag),
            "the refusal names the missing flag {flag}"
        );
    }
}

/// Polls until the command holds the SQLite serving lease exclusively. The change takes that lease
/// before it opens its transaction, so this is the earliest point at which the held write lock can
/// block it. Until then a shared probe is admitted, so the wait returns only once the command holds
/// the lease. The command must still run in every poll.
async fn wait_for_sqlite_lease_holder(fx: &Fixture, process: &mut Process) {
    let started = Instant::now();
    loop {
        if !sqlite_shared_admitted(fx) {
            return;
        }
        assert!(
            process.try_exit().is_none(),
            "the command exited before it took the serving lease"
        );
        assert!(
            started.elapsed() < DEADLINE,
            "the command never took the serving lease"
        );
        tokio::time::sleep(POLL).await;
    }
}

/// Polls until a backend is blocked by the held transaction, identified by its backend ID. The
/// tests share one database, so only a backend blocked by this holder proves that the command has
/// reached its locked tenant row.
async fn wait_for_blocked_backend(fx: &Fixture, holder_pid: i32, process: &mut Process) {
    let mut monitor = PgConnection::connect(fx.url())
        .await
        .expect("open the monitor connection");
    let started = Instant::now();
    loop {
        let blocked: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
        )
        .bind(holder_pid)
        .fetch_one(&mut monitor)
        .await
        .expect("read pg_stat_activity");
        if blocked >= 1 {
            return;
        }
        assert!(
            process.try_exit().is_none(),
            "the command exited before it reached the locked tenant row"
        );
        assert!(
            started.elapsed() < DEADLINE,
            "the command never waited on the locked tenant row"
        );
        tokio::time::sleep(POLL).await;
    }
}

#[tokio::test]
async fn required_flags_are_refused_before_anything_is_written() {
    for backend in BACKENDS {
        let Some(fx) = Fixture::new(backend).await else {
            continue;
        };
        let none = run(&fx, &["change-issuer"]).await;
        assert_usage_refusal(&none, &["--from", "--to"]);
        let only_from = run(&fx, &["change-issuer", "--from", fx.old_issuer.as_str()]).await;
        assert_usage_refusal(&only_from, &["--to"]);
        let only_to = run(&fx, &["change-issuer", "--to", NEW_ISSUER]).await;
        assert_usage_refusal(&only_to, &["--from"]);

        assert!(
            fx.data_dir_is_empty(),
            "no master key or database file was written"
        );
        assert!(
            fx.database_was_not_created().await,
            "no database was created"
        );
    }
}

#[tokio::test]
async fn broken_or_non_https_targets_are_refused_before_anything_is_written() {
    for backend in BACKENDS {
        let Some(fx) = Fixture::new(backend).await else {
            continue;
        };
        for target in BROKEN_TARGETS {
            let outcome = run_change(&fx, &fx.old_issuer, target).await;
            assert_eq!(
                outcome.code,
                Some(1),
                "a target that is not an https origin is refused with exit 1"
            );
            assert!(
                !outcome.text.contains(PROBE),
                "the refusal does not echo the target"
            );
            assert_no_secret(&fx, &outcome);
            assert!(
                fx.data_dir_is_empty(),
                "no master key or database file was written"
            );
            assert!(
                fx.database_was_not_created().await,
                "no database was created"
            );
        }
    }
}

/// Two flags that name the same issuer after normalization are refused before the database is opened.
/// On a bootstrapped instance the refusal also leaves the stored issuer, epoch and audit rows alone.
#[tokio::test]
async fn equal_issuers_are_refused_before_anything_is_written() {
    for backend in BACKENDS {
        let Some(fx) = Fixture::new(backend).await else {
            continue;
        };
        for (from, to) in EQUAL_PAIRS {
            let outcome = run_change(&fx, from, to).await;
            assert_eq!(
                outcome.code,
                Some(1),
                "equal issuers are refused with exit 1"
            );
            assert_no_secret(&fx, &outcome);
        }
        assert!(
            fx.data_dir_is_empty(),
            "no master key or database file was written"
        );
        assert!(
            fx.database_was_not_created().await,
            "no database was created"
        );

        fx.bootstrap().await;
        let before = fx.tenant().await;
        let audit_before = fx.audit_events().await;
        for (from, to) in EQUAL_PAIRS {
            let outcome = run_change(&fx, from, to).await;
            assert_eq!(
                outcome.code,
                Some(1),
                "equal issuers are refused with exit 1 on a bootstrapped instance"
            );
            assert_no_secret(&fx, &outcome);
        }
        assert_eq!(
            fx.tenant().await,
            before,
            "the refused equal pairs leave the issuer and epoch unchanged"
        );
        assert_eq!(
            fx.audit_events().await,
            audit_before,
            "the refused equal pairs write no audit row"
        );
    }
}

#[tokio::test]
async fn an_unsupported_database_url_is_refused_without_echo() {
    let dir = tempfile::tempdir().expect("create a temporary data directory");
    let vars = [
        ("HATID_DATA_DIR", dir.path().display().to_string()),
        (
            "HATID_DATABASE_URL",
            format!("mysql://{PROBE}:{PROBE}@127.0.0.1/hatid"),
        ),
    ];
    let outcome = Process::spawn(&change_args(WRONG_ISSUER, NEW_ISSUER), &vars)
        .wait_exit()
        .await;
    assert_eq!(
        outcome.code,
        Some(1),
        "an unsupported database URL is refused with exit 1"
    );
    assert!(
        !outcome.text.contains(PROBE),
        "the refusal does not echo the URL"
    );
    assert!(
        fs::read_dir(dir.path())
            .expect("read the data directory")
            .next()
            .is_none(),
        "no master key or database file was written"
    );
}

#[tokio::test]
async fn the_change_accepts_a_loopback_http_source_and_succeeds_once_the_server_stops() {
    for backend in BACKENDS {
        let Some(fx) = Fixture::new(backend).await else {
            continue;
        };
        fx.bootstrap().await;
        assert_eq!(
            fx.tenant().await,
            (fx.old_issuer.clone(), None),
            "a bootstrapped instance has the old issuer and no epoch"
        );
        let audit_before = fx.audit_events().await;

        let outcome = run_change(&fx, &fx.old_issuer, NEW_ISSUER).await;
        assert_eq!(
            outcome.code,
            Some(0),
            "the change succeeds when no server runs"
        );
        assert_no_secret(&fx, &outcome);
        fx.wait_until_lease_free().await;

        let (issuer, epoch) = fx.tenant().await;
        assert_eq!(issuer, NEW_ISSUER, "the stored issuer is the new one");
        let epoch = epoch.expect("the change sets an issuer epoch");
        assert!(
            Uuid::parse_str(&epoch).is_ok_and(|uuid| uuid.get_version_num() == 4),
            "the epoch is a random v4 UUID"
        );
        assert!(
            fx.audit_events().await > audit_before,
            "the change is audited"
        );
    }
}

#[tokio::test]
async fn a_wrong_source_is_refused_and_changes_nothing() {
    for backend in BACKENDS {
        let Some(fx) = Fixture::new(backend).await else {
            continue;
        };
        fx.bootstrap().await;
        let before = fx.tenant().await;
        let audit_before = fx.audit_events().await;

        let outcome = run_change(&fx, WRONG_ISSUER, NEW_ISSUER).await;
        assert_eq!(
            outcome.code,
            Some(1),
            "a source that is not stored is refused with exit 1"
        );
        assert_no_secret(&fx, &outcome);
        assert_eq!(
            fx.tenant().await,
            before,
            "the issuer and epoch are unchanged"
        );
        assert_eq!(
            fx.audit_events().await,
            audit_before,
            "a refused change writes no audit row"
        );
    }
}

#[tokio::test]
async fn a_live_server_refuses_the_change_and_stays_ready() {
    for backend in BACKENDS {
        let Some(fx) = Fixture::new(backend).await else {
            continue;
        };
        fx.bootstrap().await;
        let mut server = Process::serve(&fx, &fx.old_issuer, fx.old_port);
        server.wait_ready(fx.old_port).await;
        // The control for the lease probe: a live server must make a fresh exclusive probe fail.
        assert!(
            !fx.lease_free().await,
            "a live server holds the serving lease, so the probe sees it"
        );
        let before = fx.tenant().await;

        let outcome = run_change(&fx, &fx.old_issuer, NEW_ISSUER).await;
        assert_eq!(
            outcome.code,
            Some(1),
            "a live server holds the instance, so the change is refused"
        );
        assert_no_secret(&fx, &outcome);

        assert!(
            server.try_exit().is_none(),
            "the live server still runs after the refusal"
        );
        assert!(
            readyz_is_ok(fx.old_port).await,
            "the live server still answers ready after the refusal"
        );
        assert_eq!(
            fx.tenant().await,
            before,
            "the issuer and epoch are unchanged"
        );
        server.stop().await;
    }
}

#[tokio::test]
async fn a_repeat_after_success_exits_zero_and_keeps_the_epoch() {
    for backend in BACKENDS {
        let Some(fx) = Fixture::new(backend).await else {
            continue;
        };
        fx.bootstrap().await;
        let first = run_change(&fx, &fx.old_issuer, NEW_ISSUER).await;
        assert_eq!(first.code, Some(0), "the first change succeeds");
        let after_first = fx.tenant().await;
        let audit_after_first = fx.audit_events().await;

        let repeat = run_change(&fx, &fx.old_issuer, NEW_ISSUER).await;
        assert_eq!(
            repeat.code,
            Some(0),
            "a repeat of a finished change exits 0"
        );
        assert_no_secret(&fx, &repeat);
        assert_eq!(
            fx.tenant().await,
            after_first,
            "the repeat keeps the new issuer and the same epoch"
        );
        assert_eq!(
            fx.audit_events().await,
            audit_after_first,
            "the repeat writes no audit row"
        );
    }
}

#[tokio::test]
async fn a_process_still_configured_for_the_old_issuer_cannot_start() {
    for backend in BACKENDS {
        let Some(fx) = Fixture::new(backend).await else {
            continue;
        };
        fx.bootstrap().await;
        let change = run_change(&fx, &fx.old_issuer, NEW_ISSUER).await;
        assert_eq!(change.code, Some(0), "precondition: the change succeeds");

        let mut stale = Process::serve(&fx, &fx.old_issuer, fx.old_port);
        let outcome = stale.wait_exit().await;
        assert!(
            outcome.code.is_some_and(|code| code != 0),
            "a process for the old issuer refuses to start"
        );
        assert!(
            !readyz_is_ok(fx.old_port).await,
            "nothing answers for the old issuer"
        );
        assert_no_secret(&fx, &outcome);
    }
}

#[tokio::test]
async fn the_new_issuer_starts_and_publishes_itself() {
    for backend in BACKENDS {
        let Some(fx) = Fixture::new(backend).await else {
            continue;
        };
        fx.bootstrap().await;
        let change = run_change(&fx, &fx.old_issuer, NEW_ISSUER).await;
        assert_eq!(change.code, Some(0), "precondition: the change succeeds");

        let port = free_port();
        let mut target = Process::serve(&fx, NEW_ISSUER, port);
        target.wait_ready(port).await;
        assert_eq!(
            discovery_issuer(port).await.as_deref(),
            Some(NEW_ISSUER),
            "discovery names the new issuer"
        );
        target.stop().await;
    }
}

/// A start under a different issuer, on an instance whose master key file is missing, pins the
/// startup order that `serve` documents: it loads or creates the master key before the store is
/// opened, so the refused start leaves a fresh key file behind. The refusal itself writes no tenant
/// row and no audit row. The test keeps the original key bytes, and it puts them back afterwards, so
/// the stored issuer starts again with the key the data was sealed under.
#[tokio::test]
async fn a_missing_master_key_is_created_before_a_wrong_issuer_start_is_refused() {
    for backend in BACKENDS {
        let Some(fx) = Fixture::new(backend).await else {
            continue;
        };
        fx.bootstrap().await;
        let key_path = fx.data_dir().join(MASTER_KEY_FILE);
        let original = fs::read(&key_path).expect("bootstrap wrote the master key");
        fs::remove_file(&key_path).expect("remove the master key file");
        let before = fx.tenant().await;
        let audit_before = fx.audit_events().await;

        let port = free_port();
        let mut wrong = Process::serve(&fx, WRONG_ISSUER, port);
        let outcome = wrong.wait_exit().await;
        assert_eq!(
            outcome.code,
            Some(1),
            "a start under a different issuer is refused with exit 1"
        );
        assert_no_secret(&fx, &outcome);
        assert!(
            !readyz_is_ok(port).await,
            "the refused start serves nothing"
        );

        let created = fs::read(&key_path).expect("the refused start created a master key file");
        assert_ne!(
            created, original,
            "the refused start created a new key, not the original"
        );
        assert_eq!(
            fx.tenant().await,
            before,
            "the refused start changes no tenant row"
        );
        assert_eq!(
            fx.audit_events().await,
            audit_before,
            "the refused start writes no audit row"
        );

        fs::write(&key_path, &original).expect("restore the original master key");
        let mut server = Process::serve(&fx, &fx.old_issuer, fx.old_port);
        server.wait_ready(fx.old_port).await;
        server.stop().await;
    }
}

#[tokio::test]
async fn output_holds_no_username_database_url_or_password() {
    for backend in BACKENDS {
        let Some(fx) = Fixture::new(backend).await else {
            continue;
        };
        fx.bootstrap().await;

        let refused = run_change(&fx, WRONG_ISSUER, NEW_ISSUER).await;
        assert_eq!(
            refused.code,
            Some(1),
            "precondition: a wrong source is refused"
        );
        assert_no_secret(&fx, &refused);

        let done = run_change(&fx, &fx.old_issuer, NEW_ISSUER).await;
        assert_eq!(done.code, Some(0), "precondition: the change succeeds");
        assert_no_secret(&fx, &done);
    }
}

#[tokio::test]
async fn killing_the_command_mid_change_leaves_the_old_issuer_and_a_retry_succeeds() {
    for backend in BACKENDS {
        let Some(fx) = Fixture::new(backend).await else {
            continue;
        };
        fx.bootstrap().await;
        let before = fx.tenant().await;
        assert!(
            before.1.is_none(),
            "precondition: the instance has no epoch"
        );
        let audit_before = fx.audit_events().await;

        let holder = Holder::take(&fx).await;
        let mut change = Process::spawn(&change_args(&fx.old_issuer, NEW_ISSUER), &fx.db_vars());
        holder.command_reaches_lock(&fx, &mut change).await;
        change.kill_and_reap();
        holder.release().await;
        fx.wait_until_lease_free().await;

        assert_eq!(
            fx.tenant().await,
            before,
            "a killed change leaves the old issuer and no epoch"
        );
        assert_eq!(
            fx.audit_events().await,
            audit_before,
            "a killed change writes no audit row"
        );

        let retry = run_change(&fx, &fx.old_issuer, NEW_ISSUER).await;
        assert_eq!(retry.code, Some(0), "a retry after the kill succeeds");
        assert_eq!(
            fx.tenant().await.0,
            NEW_ISSUER,
            "the retry moves the issuer"
        );
    }
}
