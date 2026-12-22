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
//! The lock-holding cases use real transactions: SQLite `BEGIN IMMEDIATE`, and a `FOR UPDATE` lock
//! on the PostgreSQL tenant row.

use std::fs;
use std::net::TcpListener as StdListener;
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
/// The upper bound for every wait. Each wait polls for a state and never sleeps for a fixed time,
/// except [`SQLITE_SETTLE`].
const DEADLINE: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(20);
/// SQLite offers no lock state that a test can poll. The SQLite lock case therefore gives the
/// command this long to reach the held write lock before it is killed. The outcome is checked
/// either way.
const SQLITE_SETTLE: Duration = Duration::from_secs(1);
const BACKENDS: [Backend; 2] = [Backend::Sqlite, Backend::Postgres];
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

    /// Kills the child now and reaps it. Used to end a process while a command is blocked.
    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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
    /// seeds one ordinary user, so the outputs have a username to keep out.
    async fn bootstrap(&self) {
        let mut server = Process::serve(self, &self.old_issuer, self.old_port);
        server.wait_ready(self.old_port).await;
        server.stop().await;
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

    /// Waits until the command is held up by this transaction. PostgreSQL reports that per
    /// backend, so the wait is exact. SQLite offers no such state, so the command is given
    /// [`SQLITE_SETTLE`] to reach the write lock instead.
    async fn command_reaches_lock(&self, fx: &Fixture, process: &mut Process) {
        match self {
            Self::Sqlite(_) => tokio::time::sleep(SQLITE_SETTLE).await,
            Self::Postgres { pid, .. } => wait_for_blocked_backend(fx, *pid, process).await,
        }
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
        let audit_before = fx.audit_events().await;

        let holder = Holder::take(&fx).await;
        let mut change = Process::spawn(&change_args(&fx.old_issuer, NEW_ISSUER), &fx.db_vars());
        holder.command_reaches_lock(&fx, &mut change).await;
        change.kill();
        holder.release().await;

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
