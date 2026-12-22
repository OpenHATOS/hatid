//! Real-binary instances for the upgrade tests. A prior release and the candidate run as child
//! processes, on one database backend and one loopback port per [`Lab`].
//!
//! Children get a cleared environment. Their output goes to files in a private temporary directory,
//! which is never printed. Every panic message is a fixed label, and no type that holds a token, a
//! key, a database URL or a row implements `Debug`, so a failed assertion cannot dump them.
//!
//! A [`Site`] owns one data directory and, on PostgreSQL, one database. The database is created by
//! this module and recorded as owned only after its creation succeeds. Dropping the site drops that
//! database with `WITH (FORCE)` and nothing else. No existing database is ever changed or removed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::future::Future;
use std::net::TcpListener as StdListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use hatid_server::test_support::{Backend, child_base_env, plain_client};
use rustix::process::{Pid, Signal, kill_process};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{
    AssertSqlSafe, ConnectOptions as _, Connection as _, PgConnection, Row as _, SqlSafeStr,
    SqliteConnection,
};
use url::Url;
use uuid::Uuid;

/// The candidate binary that Cargo builds for this test crate.
const CANDIDATE_BIN: &str = env!("CARGO_BIN_EXE_hatid-server");
/// The upper bound for every wait. Each wait polls for a state and never sleeps for a fixed time.
const DEADLINE: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(20);
/// The loopback hosts that a PostgreSQL admin URL may name.
const LOOPBACK_HOSTS: [&str; 3] = ["127.0.0.1", "localhost", "[::1]"];
/// The PostgreSQL major version the upgrade tests are proven on.
const PG_MAJOR: i64 = 17;

/// Which release a process runs. The prior binary is the one named by `HATID_UPGRADE_PRIOR_BIN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    /// The prior release, built from its pinned source.
    Prior,
    /// The binary built from this tree.
    Candidate,
}

/// Where the master key comes from. [`Key::Env`] sets `HATID_MASTER_KEY` and holds key material,
/// so it does not implement `Debug`.
pub enum Key {
    /// The key file in the data directory, created when it is missing.
    File,
    /// The base64 key in this value, passed as `HATID_MASTER_KEY`.
    Env(String),
}

/// How one start is configured. The default uses the lab's issuer and the key file.
pub struct Start {
    /// The issuer to configure. `None` means the lab's issuer.
    pub issuer: Option<Url>,
    /// The master key source.
    pub key: Key,
}

impl Default for Start {
    fn default() -> Self {
        Self {
            issuer: None,
            key: Key::File,
        }
    }
}

/// The prior binary named by `HATID_UPGRADE_PRIOR_BIN`, or `None` when the variable is unset.
///
/// The variable must name a file, `HATID_TEST_POSTGRES_URL` must also be set, and the file must be a
/// different binary from the candidate, outside the candidate's target directory. Otherwise this
/// panics with a fixed label.
#[must_use]
pub fn prior_binary() -> Option<PathBuf> {
    let raw = std::env::var_os("HATID_UPGRADE_PRIOR_BIN")?;
    let path = PathBuf::from(raw);
    let prior = must(
        fs::canonicalize(&path),
        "HATID_UPGRADE_PRIOR_BIN does not name a file",
    );
    assert!(
        prior.is_file(),
        "HATID_UPGRADE_PRIOR_BIN does not name a file"
    );
    assert!(
        std::env::var_os("HATID_TEST_POSTGRES_URL").is_some(),
        "HATID_UPGRADE_PRIOR_BIN needs HATID_TEST_POSTGRES_URL"
    );
    let candidate = must(
        fs::canonicalize(CANDIDATE_BIN),
        "the candidate binary is missing",
    );
    assert!(
        prior != candidate,
        "the prior binary must differ from the candidate binary"
    );
    let target = candidate
        .parent()
        .and_then(Path::parent)
        .expect_or_fixed("the candidate binary lies in a target directory");
    assert!(
        !prior.starts_with(target),
        "the prior binary must lie outside the candidate target directory"
    );
    Some(prior)
}

/// One backend, one loopback port, and so one issuer for every site it makes.
pub struct Lab {
    backend: Backend,
    prior: Option<PathBuf>,
    port: u16,
    /// The PostgreSQL admin URL. Sites and copies are created through it.
    admin: Option<String>,
}

impl Lab {
    /// A lab for `backend`, using `prior` as the prior release. `None` allows only candidate runs. On PostgreSQL, the admin URL must be
    /// a loopback address, the server must be version 17, and the role must be able to create
    /// databases. Each check panics with a fixed label when it fails.
    #[must_use]
    pub fn new(backend: Backend, prior: Option<PathBuf>) -> Self {
        let admin = match backend {
            Backend::Sqlite => None,
            Backend::Postgres => {
                let admin = admin_url(&must_env("HATID_TEST_POSTGRES_URL"));
                if std::env::var_os("HATID_UPGRADE_PRIOR_BIN").is_some() {
                    let (version, can_create) = block_on(server_facts(admin.clone()));
                    assert!(
                        version / 10_000 == PG_MAJOR,
                        "the upgrade runner needs PostgreSQL 17"
                    );
                    assert!(
                        can_create,
                        "the upgrade runner needs a role that can create databases"
                    );
                }
                Some(admin)
            }
        };
        Self {
            backend,
            prior,
            port: free_port(),
            admin,
        }
    }

    /// The issuer of this lab: `http://localhost:<port>`.
    #[must_use]
    pub fn issuer(&self) -> Url {
        must(
            Url::parse(&format!("http://localhost:{}", self.port)),
            "the lab issuer is a URL",
        )
    }

    /// A new site with an empty data directory and, on PostgreSQL, a new empty database.
    pub async fn empty(&self) -> Site {
        let dir = must(tempfile::tempdir(), "create a temporary data directory");
        let path = dir_path(&dir);
        match &self.admin {
            None => self.site(dir, sqlite_url_for(&path), None, None),
            Some(admin) => {
                let name = new_database_name();
                create_database(admin, &name, "template0").await;
                let url = database_url(admin, &name);
                self.site(dir, url, Some(admin.clone()), Some(name))
            }
        }
    }

    /// A new site with a copy of `stopped`: its files, and on PostgreSQL a template copy of its
    /// database. `stopped` must not be running and must have no open connection.
    pub async fn copy(&self, stopped: &Site) -> Site {
        let dir = must(tempfile::tempdir(), "create a temporary data directory");
        copy_regular_files(stopped.dir.path(), dir.path());
        let path = dir_path(&dir);
        match &self.admin {
            None => self.site(dir, sqlite_url_for(&path), None, None),
            Some(admin) => {
                let source = stopped
                    .owned_db
                    .as_deref()
                    .expect_or_fixed("the copied site owns its database");
                let name = new_database_name();
                create_database(admin, &name, source).await;
                let url = database_url(admin, &name);
                self.site(dir, url, Some(admin.clone()), Some(name))
            }
        }
    }

    fn site(
        &self,
        dir: tempfile::TempDir,
        url: String,
        admin: Option<String>,
        owned_db: Option<String>,
    ) -> Site {
        Site {
            backend: self.backend,
            dir,
            url,
            admin,
            owned_db,
            prior: self.prior.clone(),
            port: self.port,
            issuer: format!("http://localhost:{}", self.port),
        }
    }
}

/// One data directory and, on PostgreSQL, one database. Dropping it drops the database that this
/// module recorded as owned and then removes the directory.
pub struct Site {
    backend: Backend,
    dir: tempfile::TempDir,
    url: String,
    admin: Option<String>,
    owned_db: Option<String>,
    prior: Option<PathBuf>,
    port: u16,
    issuer: String,
}

impl Drop for Site {
    fn drop(&mut self) {
        if let (Some(admin), Some(name)) = (self.admin.take(), self.owned_db.take()) {
            drop_database(&admin, &name, std::thread::panicking());
        }
    }
}

impl Site {
    fn binary(&self, release: Release) -> &Path {
        match release {
            Release::Prior => self
                .prior
                .as_deref()
                .expect_or_fixed("no prior release is configured"),
            Release::Candidate => Path::new(CANDIDATE_BIN),
        }
    }

    /// The variables for one process of this site.
    fn env(&self, start: &Start) -> Vec<(&'static str, String)> {
        let issuer = start.issuer.as_ref().map_or_else(
            || self.issuer.clone(),
            |url| url.as_str().trim_end_matches('/').to_owned(),
        );
        let mut vars = vec![
            ("HATID_DATA_DIR", dir_path(&self.dir)),
            ("HATID_DATABASE_URL", self.url.clone()),
            ("HATID_LISTEN", format!("127.0.0.1:{}", self.port)),
            ("HATID_ISSUER", issuer),
            ("HATID_RATE_LIMIT_IP", "1000".to_owned()),
            ("HATID_RATE_LIMIT_ACCOUNT", "1000".to_owned()),
            ("HATID_RATE_LIMIT_TOKEN_IP", "1000".to_owned()),
            ("HATID_RATE_LIMIT_CLIENT", "1000".to_owned()),
        ];
        if let Key::Env(key) = &start.key {
            vars.push(("HATID_MASTER_KEY", key.clone()));
        }
        vars
    }

    /// Runs `serve` for `release` and waits until `/readyz` answers 200.
    pub async fn start(&self, release: Release, start: Start) -> Running {
        let mut proc = Proc::spawn(self.binary(release), &["serve"], &self.env(&start));
        let deadline = Instant::now() + DEADLINE;
        loop {
            match probe(self.port, deadline).await {
                Probe::Ready => return Running { proc },
                Probe::Stalled => {
                    panic!("the server did not answer readiness within the time bound")
                }
                Probe::NotReady => {}
            }
            assert!(
                proc.try_exit().is_none(),
                "the server exited before it was ready"
            );
            assert!(Instant::now() < deadline, "the server never became ready");
            pause(deadline).await;
        }
    }

    /// Runs `serve` for `release`, which must exit with a nonzero status and never become ready.
    pub async fn refused(&self, release: Release, start: Start) -> Refusal {
        let mut proc = Proc::spawn(self.binary(release), &["serve"], &self.env(&start));
        let deadline = Instant::now() + DEADLINE;
        loop {
            match probe(self.port, deadline).await {
                Probe::Ready => panic!("a refused start became ready"),
                Probe::Stalled => {
                    panic!("the refused start did not answer readiness within the time bound")
                }
                Probe::NotReady => {}
            }
            if let Some(outcome) = proc.try_finish() {
                assert!(
                    matches!(outcome.code, Some(code) if code != 0),
                    "the refused start did not exit with a failure status"
                );
                return Refusal { text: outcome.text };
            }
            assert!(
                Instant::now() < deadline,
                "the refused start did not exit within the time bound"
            );
            pause(deadline).await;
        }
    }

    /// Runs `setup-link` for `release`. Returns true when it exits with 0.
    pub async fn setup_link(&self, release: Release) -> bool {
        self.setup_link_with(release, Start::default()).await
    }

    /// Runs `setup-link` for `release` with the issuer and key source of `start`. Returns true when it
    /// exits with 0.
    pub async fn setup_link_with(&self, release: Release, start: Start) -> bool {
        let mut proc = Proc::spawn(self.binary(release), &["setup-link"], &self.env(&start));
        let outcome = proc.finish().await;
        outcome.code == Some(0)
    }

    /// The master key file in the data directory.
    #[must_use]
    pub fn key_file(&self) -> PathBuf {
        self.dir.path().join("master.key")
    }

    /// The versions of the migrations that succeeded, in ascending order. Empty before the first
    /// migration. The sort names the table column, because PostgreSQL's bare `ORDER BY version` picks
    /// the text cast in the select list and would sort as text. Duplicates are kept, so they fail.
    pub async fn versions(&self) -> Vec<i64> {
        if !self.has_table("_sqlx_migrations").await {
            return Vec::new();
        }
        self.text_rows(
            "SELECT CAST(_sqlx_migrations.version AS TEXT) FROM _sqlx_migrations WHERE success ORDER BY _sqlx_migrations.version",
            "SELECT _sqlx_migrations.version::text FROM _sqlx_migrations WHERE success ORDER BY _sqlx_migrations.version",
            &[],
        )
        .await
        .iter()
        .map(|row| {
            let text = must_text(row.first());
            must(text.parse::<i64>(), "a migration version is an integer")
        })
        .collect()
    }

    /// Whether `table` exists in this site's database.
    pub async fn has_table(&self, table: &str) -> bool {
        !self
            .text_rows(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1",
                "SELECT tablename::text FROM pg_tables \
                 WHERE schemaname = current_schema() AND tablename = $1",
                &[table.to_owned()],
            )
            .await
            .is_empty()
    }

    /// Whether `table` has a column named `column`.
    pub async fn has_column(&self, table: &str, column: &str) -> bool {
        self.column_names(table)
            .await
            .iter()
            .any(|name| name == column)
    }

    /// The tables and their rows, excluding the migration bookkeeping table.
    pub async fn snapshot(&self) -> Snapshot {
        self.read_snapshot(None).await
    }

    /// The tables and columns of `shape`, read from this site. A table or column that this site
    /// lacks is left out, so it shows as differing.
    pub async fn snapshot_like(&self, shape: &Snapshot) -> Snapshot {
        self.read_snapshot(Some(shape)).await
    }

    /// Installs the test-only fault that rejects the insert of `version` into the migration table.
    pub async fn block_migration(&self, version: i64) {
        assert!(
            (1..=99).contains(&version),
            "the fault names a migration version"
        );
        let sqlite = format!(
            "CREATE TRIGGER hatid_up_block BEFORE INSERT ON _sqlx_migrations \
             WHEN NEW.version = {version} \
             BEGIN SELECT RAISE(ABORT, 'hatid upgrade fault'); END;"
        );
        let postgres = format!(
            "CREATE FUNCTION hatid_up_block_fn() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN RAISE EXCEPTION 'hatid upgrade fault'; END $$; \
             CREATE TRIGGER hatid_up_block BEFORE INSERT ON _sqlx_migrations \
             FOR EACH ROW WHEN (NEW.version = {version}) \
             EXECUTE FUNCTION hatid_up_block_fn();"
        );
        self.run_script(AssertSqlSafe(sqlite), AssertSqlSafe(postgres))
            .await;
    }

    /// Removes the fault that [`Site::block_migration`] installed.
    pub async fn unblock_migration(&self) {
        self.run_script(
            "DROP TRIGGER IF EXISTS hatid_up_block;",
            "DROP TRIGGER IF EXISTS hatid_up_block ON _sqlx_migrations; \
             DROP FUNCTION IF EXISTS hatid_up_block_fn();",
        )
        .await;
    }

    async fn run_script(&self, sqlite: impl SqlSafeStr, postgres: impl SqlSafeStr) {
        match self.backend {
            Backend::Sqlite => {
                let mut conn = self.sqlite().await;
                must(
                    sqlx::raw_sql(sqlite).execute(&mut conn).await,
                    "run a test-only script on the database",
                );
                close_sqlite(conn).await;
            }
            Backend::Postgres => {
                let mut conn = self.pg().await;
                must(
                    sqlx::raw_sql(postgres).execute(&mut conn).await,
                    "run a test-only script on the database",
                );
                close_pg(conn).await;
            }
        }
    }

    async fn column_names(&self, table: &str) -> Vec<String> {
        self.text_rows(
            "SELECT name FROM pragma_table_info(?1) ORDER BY cid",
            "SELECT column_name::text FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = $1 \
             ORDER BY ordinal_position",
            &[table.to_owned()],
        )
        .await
        .iter()
        .map(|row| must_text(row.first()))
        .collect()
    }

    async fn table_names(&self) -> Vec<String> {
        self.text_rows(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
            "SELECT tablename::text FROM pg_tables \
             WHERE schemaname = current_schema() ORDER BY tablename",
            &[],
        )
        .await
        .iter()
        .map(|row| must_text(row.first()))
        .filter(|name| !name.starts_with("sqlite_"))
        .collect()
    }

    async fn read_snapshot(&self, shape: Option<&Snapshot>) -> Snapshot {
        let mut tables = BTreeMap::new();
        for name in self.table_names().await {
            if name == "_sqlx_migrations" {
                continue;
            }
            let present = self.column_names(&name).await;
            let columns = match shape {
                None => present,
                Some(shape) => {
                    let Some(wanted) = shape.tables.get(&name) else {
                        continue;
                    };
                    wanted
                        .columns
                        .iter()
                        .filter(|column| present.contains(column))
                        .cloned()
                        .collect()
                }
            };
            let rows = self.select_rows(&name, &columns).await;
            tables.insert(name, TableState { columns, rows });
        }
        Snapshot { tables }
    }

    async fn select_rows(&self, table: &str, columns: &[String]) -> Vec<Vec<Option<String>>> {
        if columns.is_empty() {
            return Vec::new();
        }
        let mut rows = match self.backend {
            Backend::Sqlite => {
                let list = columns
                    .iter()
                    .map(|c| format!("quote({})", quote_identifier(c)))
                    .collect::<Vec<_>>()
                    .join(", ");
                let sql = format!("SELECT {list} FROM {}", quote_identifier(table));
                self.text_rows(AssertSqlSafe(sql), "SELECT 1 WHERE FALSE", &[])
                    .await
            }
            Backend::Postgres => {
                let list = columns
                    .iter()
                    .map(|c| format!("{}::text", quote_identifier(c)))
                    .collect::<Vec<_>>()
                    .join(", ");
                let sql = format!("SELECT {list} FROM {}", quote_identifier(table));
                self.text_rows("SELECT 1 WHERE FALSE", AssertSqlSafe(sql), &[])
                    .await
            }
        };
        rows.sort();
        rows
    }

    /// Runs one query, with `$1` or `?1` bound to `binds`, and returns every row as text. The SQL
    /// for SQLite and PostgreSQL is given separately because their placeholders and casts differ.
    async fn text_rows(
        &self,
        sqlite: impl SqlSafeStr,
        postgres: impl SqlSafeStr,
        binds: &[String],
    ) -> Vec<Vec<Option<String>>> {
        match self.backend {
            Backend::Sqlite => {
                let mut conn = self.sqlite().await;
                let mut query = sqlx::query(sqlite);
                for bind in binds {
                    query = query.bind(bind.clone());
                }
                let fetched = must(
                    query.fetch_all(&mut conn).await,
                    "run a query on the database",
                );
                let rows = fetched
                    .iter()
                    .map(|row| {
                        (0..row.len())
                            .map(|i| must(row.try_get::<Option<String>, _>(i), "read a column"))
                            .collect()
                    })
                    .collect();
                close_sqlite(conn).await;
                rows
            }
            Backend::Postgres => {
                let mut conn = self.pg().await;
                let mut query = sqlx::query(postgres);
                for bind in binds {
                    query = query.bind(bind.clone());
                }
                let fetched = must(
                    query.fetch_all(&mut conn).await,
                    "run a query on the database",
                );
                let rows = fetched
                    .iter()
                    .map(|row| {
                        (0..row.len())
                            .map(|i| must(row.try_get::<Option<String>, _>(i), "read a column"))
                            .collect()
                    })
                    .collect();
                close_pg(conn).await;
                rows
            }
        }
    }

    /// A connection to the SQLite file. The file must already exist.
    async fn sqlite(&self) -> SqliteConnection {
        let path = self.dir.path().join("hatid.db");
        must(
            SqliteConnectOptions::new().filename(path).connect().await,
            "open the SQLite database",
        )
    }

    async fn pg(&self) -> PgConnection {
        let mut conn = must(
            PgConnection::connect(&self.url).await,
            "open the PostgreSQL database",
        );
        must(
            sqlx::raw_sql(AssertSqlSafe(
                "SET TimeZone = 'UTC'; SET DateStyle = 'ISO, YMD'; SET IntervalStyle = 'postgres'",
            ))
            .execute(&mut conn)
            .await,
            "fix the session formatting",
        );
        conn
    }
}

/// A process that `serve` started and that is still running or was stopped with [`Running::stop`].
/// Dropping it kills the process if it still runs.
pub struct Running {
    proc: Proc,
}

impl Running {
    /// The setup token from the banner on private standard output, or `None` when the banner has
    /// none, as on any start after the first administrator exists.
    #[must_use]
    pub fn setup_token(&self) -> Option<String> {
        let text = read_text(&self.proc.stdout);
        let after = text.split("token=").nth(1)?;
        let token: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~' | '%'))
            .collect();
        (!token.is_empty()).then_some(token)
    }

    /// Sends SIGTERM and requires a clean exit with status 0 within the time bound.
    pub async fn stop(mut self) {
        must(
            kill_process(Pid::from_child(&self.proc.child), Signal::TERM),
            "send SIGTERM to the server",
        );
        let outcome = self.proc.finish().await;
        assert!(outcome.code == Some(0), "the server exits 0 after SIGTERM");
    }
}

/// The result of a refused start. Its text is private, and only [`Refusal::says`] reads it.
pub struct Refusal {
    text: String,
}

impl Refusal {
    /// Whether the refusal's output contains `fixed`.
    #[must_use]
    pub fn says(&self, fixed: &str) -> bool {
        self.text.contains(fixed)
    }
}

/// One table's columns and rows, as text. Rows are sorted so they compare as multisets.
#[derive(PartialEq, Eq)]
struct TableState {
    columns: Vec<String>,
    rows: Vec<Vec<Option<String>>>,
}

/// The tables of a database, as text. It has no `Debug`, so its rows cannot be printed.
pub struct Snapshot {
    tables: BTreeMap<String, TableState>,
}

impl Snapshot {
    /// The names of the tables that differ between the two snapshots, in name order. A table differs
    /// when only one side has it, or when its columns or its rows differ.
    #[must_use]
    pub fn differing_tables(&self, other: &Snapshot) -> Vec<String> {
        let names: BTreeSet<&String> = self.tables.keys().chain(other.tables.keys()).collect();
        names
            .into_iter()
            .filter(|name| self.tables.get(*name) != other.tables.get(*name))
            .cloned()
            .collect()
    }

    /// The number of rows of `table`, or 0 when it is absent.
    #[must_use]
    pub fn rows(&self, table: &str) -> usize {
        self.tables.get(table).map_or(0, |t| t.rows.len())
    }

    /// The rows of `table` in this snapshot that `later` does not hold. Rows are compared on the
    /// columns that both snapshots have. A table that `later` lacks loses all its rows.
    #[must_use]
    pub fn lost_rows(&self, later: &Snapshot, table: &str) -> usize {
        let Some(mine) = self.tables.get(table) else {
            return 0;
        };
        let Some(theirs) = later.tables.get(table) else {
            return mine.rows.len();
        };
        let common: Vec<(usize, usize)> = mine
            .columns
            .iter()
            .enumerate()
            .filter_map(|(i, column)| {
                theirs
                    .columns
                    .iter()
                    .position(|other| other == column)
                    .map(|j| (i, j))
            })
            .collect();
        let mut held: HashMap<Vec<Option<String>>, usize> = HashMap::new();
        for row in &theirs.rows {
            let key = pick(row, common.iter().map(|(_, j)| *j));
            *held.entry(key).or_default() += 1;
        }
        let mut lost = 0;
        for row in &mine.rows {
            let key = pick(row, common.iter().map(|(i, _)| *i));
            match held.get_mut(&key) {
                Some(count) if *count > 0 => *count -= 1,
                _ => lost += 1,
            }
        }
        lost
    }
}

/// A child process with its output in files of a private temporary directory. Dropping it kills the
/// child if it still runs.
struct Proc {
    child: Child,
    stdout: PathBuf,
    stderr: PathBuf,
    _output: tempfile::TempDir,
}

/// The exit status and the combined output of a finished process.
struct Outcome {
    code: Option<i32>,
    text: String,
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Proc {
    fn spawn(bin: &Path, args: &[&str], vars: &[(&str, String)]) -> Self {
        let output = must(
            tempfile::tempdir(),
            "create a directory for the process output",
        );
        let stdout = output.path().join("stdout.txt");
        let stderr = output.path().join("stderr.txt");
        let child = must(
            Command::new(bin)
                .args(args)
                .env_clear()
                .envs(child_base_env())
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .envs(vars.iter().map(|(key, value)| (*key, value.as_str())))
                .stdin(Stdio::null())
                .stdout(must(fs::File::create(&stdout), "create the stdout file"))
                .stderr(must(fs::File::create(&stderr), "create the stderr file"))
                .spawn(),
            "start the hatid-server process",
        );
        Self {
            child,
            stdout,
            stderr,
            _output: output,
        }
    }

    fn try_exit(&mut self) -> Option<ExitStatus> {
        must(self.child.try_wait(), "poll the process")
    }

    fn try_finish(&mut self) -> Option<Outcome> {
        self.try_exit().map(|status| self.outcome(status))
    }

    /// Waits for the process to exit within [`DEADLINE`].
    async fn finish(&mut self) -> Outcome {
        let started = Instant::now();
        loop {
            if let Some(outcome) = self.try_finish() {
                return outcome;
            }
            assert!(
                started.elapsed() < DEADLINE,
                "the process did not finish within the time bound"
            );
            tokio::time::sleep(POLL).await;
        }
    }

    fn outcome(&self, status: ExitStatus) -> Outcome {
        let mut text = read_text(&self.stdout);
        text.push_str(&read_text(&self.stderr));
        Outcome {
            code: status.code(),
            text,
        }
    }
}

/// `/readyz` on `port` answers 200.
async fn ready(port: u16) -> bool {
    let url = format!("http://127.0.0.1:{port}/readyz");
    match plain_client().get(url).send().await {
        Ok(response) => response.status().as_u16() == 200,
        Err(_) => false,
    }
}

/// What one readiness probe found. `Stalled` means no answer came before the deadline, which also
/// covers a connection that is accepted and never answered.
#[derive(Debug, PartialEq, Eq)]
enum Probe {
    Ready,
    NotReady,
    Stalled,
}

/// Asks `/readyz` on `port` once, and waits no longer than `deadline` for the answer.
async fn probe(port: u16, deadline: Instant) -> Probe {
    let Some(left) = deadline.checked_duration_since(Instant::now()) else {
        return Probe::Stalled;
    };
    match tokio::time::timeout(left, ready(port)).await {
        Ok(true) => Probe::Ready,
        Ok(false) => Probe::NotReady,
        Err(_) => Probe::Stalled,
    }
}

/// Sleeps for one poll interval, or until `deadline` when that comes first.
async fn pause(deadline: Instant) {
    let left = deadline.saturating_duration_since(Instant::now());
    tokio::time::sleep(POLL.min(left)).await;
}

fn free_port() -> u16 {
    let listener = must(StdListener::bind("127.0.0.1:0"), "reserve a loopback port");
    must(listener.local_addr(), "read the reserved port").port()
}

fn must_env(name: &str) -> String {
    let value = must(std::env::var(name), "a required test variable is missing");
    assert!(!value.is_empty(), "a required test variable is empty");
    value
}

/// Unwraps `result`, or panics with `label`. The error is dropped, so it cannot be printed.
fn must<T, E>(result: Result<T, E>, label: &str) -> T {
    result.unwrap_or_else(|_| panic!("{}", label))
}

fn must_text(value: Option<&Option<String>>) -> String {
    match value {
        Some(Some(text)) => text.clone(),
        _ => panic!("a query returned no text"),
    }
}

/// The value, or a panic with the fixed label. Used where `Option` holds the value.
trait ExpectFixed<T> {
    fn expect_or_fixed(self, label: &str) -> T;
}

impl<T> ExpectFixed<T> for Option<T> {
    fn expect_or_fixed(self, label: &str) -> T {
        match self {
            Some(value) => value,
            None => panic!("{}", label),
        }
    }
}

/// The PostgreSQL admin URL, checked before any connection. Only the `postgres` or `postgresql`
/// scheme is accepted. A query or a fragment is refused, because `SQLx` reads options such as `host`
/// and `dbname` from them and they could move the connection off loopback or off the target
/// database. The host must be loopback and the path must name one database.
fn admin_url(raw: &str) -> String {
    let url = must(Url::parse(raw), "HATID_TEST_POSTGRES_URL is not a URL");
    assert!(
        matches!(url.scheme(), "postgres" | "postgresql"),
        "HATID_TEST_POSTGRES_URL must use the postgres scheme"
    );
    assert!(
        url.query().is_none() && url.fragment().is_none(),
        "HATID_TEST_POSTGRES_URL must have no query or fragment"
    );
    assert!(
        url.host_str()
            .is_some_and(|host| LOOPBACK_HOSTS.contains(&host)),
        "the upgrade tests need a loopback PostgreSQL server"
    );
    let path = url.path().trim_start_matches('/');
    assert!(
        !path.is_empty() && !path.contains('/'),
        "HATID_TEST_POSTGRES_URL must name one database"
    );
    raw.to_owned()
}

/// True for a name this module generates: `hatid_up_` and 32 lowercase hex digits.
fn is_owned_name(name: &str) -> bool {
    name.strip_prefix("hatid_up_").is_some_and(|rest| {
        rest.len() == 32
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn dir_path(dir: &tempfile::TempDir) -> String {
    dir.path().display().to_string()
}

fn sqlite_url_for(dir: &str) -> String {
    format!("sqlite://{dir}/hatid.db?mode=rwc")
}

/// A new database name for this test: `hatid_up_` and a UUID, which no other database has.
fn new_database_name() -> String {
    format!("hatid_up_{}", Uuid::new_v4().simple())
}

/// A SQL identifier in double quotes, with any embedded quote doubled.
fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn database_url(admin: &str, name: &str) -> String {
    let mut url = must(Url::parse(admin), "the PostgreSQL admin URL is a URL");
    url.set_path(&format!("/{name}"));
    url.to_string()
}

/// Creates `name` from `template`, which is `template0` for an empty database or the name of a
/// database this module owns for a copy. Only a generated name is ever created, and only on the
/// database that the admin URL names. The caller records `name` as owned only after this returns.
async fn create_database(admin: &str, name: &str, template: &str) {
    assert!(
        is_owned_name(name),
        "only a generated database name is created"
    );
    assert!(
        template == "template0" || is_owned_name(template),
        "a copy names a database that this module owns"
    );
    let mut conn = must(
        PgConnection::connect(admin).await,
        "connect to the PostgreSQL admin database",
    );
    let current: String = must(
        sqlx::query_scalar("SELECT current_database()::text")
            .fetch_one(&mut conn)
            .await,
        "read the connected database",
    );
    let named = must(Url::parse(admin), "the PostgreSQL admin URL is a URL");
    assert!(
        named.path().trim_start_matches('/') == current,
        "the admin connection reached the database that the URL names"
    );
    let sql = format!(
        "CREATE DATABASE {} TEMPLATE {}",
        quote_identifier(name),
        quote_identifier(template)
    );
    must(
        sqlx::query(AssertSqlSafe(sql)).execute(&mut conn).await,
        "create a test database",
    );
    let _ = conn.close().await;
}

/// Drops the database `name`, which this module created, on a helper thread with its own runtime.
/// On a normal return the drop must succeed. While the thread is already panicking the drop is best
/// effort, so a failure cannot abort the process.
fn drop_database(admin: &str, name: &str, best_effort: bool) {
    assert!(
        is_owned_name(name),
        "only a generated database name is dropped"
    );
    let admin = admin.to_owned();
    let name = name.to_owned();
    let dropped = std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return false;
        };
        runtime.block_on(async move {
            let Ok(mut conn) = PgConnection::connect(&admin).await else {
                return false;
            };
            let sql = format!(
                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                quote_identifier(&name)
            );
            let ok = sqlx::query(AssertSqlSafe(sql))
                .execute(&mut conn)
                .await
                .is_ok();
            let _ = conn.close().await;
            ok
        })
    })
    .join()
    .unwrap_or(false);
    if !best_effort {
        assert!(dropped, "the test database could not be dropped");
    }
}

/// The server version number and whether the role may create databases.
async fn server_facts(admin: String) -> (i64, bool) {
    let mut conn = must(
        PgConnection::connect(&admin).await,
        "connect to the PostgreSQL admin database",
    );
    let row = must(
        sqlx::query(
            "SELECT current_setting('server_version_num'), \
             (SELECT rolcreatedb OR rolsuper FROM pg_roles WHERE rolname = current_user)::text",
        )
        .fetch_one(&mut conn)
        .await,
        "read the PostgreSQL server facts",
    );
    let version: String = must(row.try_get(0), "read the server version");
    let can_create: String = must(row.try_get(1), "read the database-creation privilege");
    let _ = conn.close().await;
    (
        must(version.parse::<i64>(), "the server version is a number"),
        can_create == "true",
    )
}

/// Runs `future` on a helper thread with its own runtime, and returns its value.
fn block_on<T: Send + 'static>(future: impl Future<Output = T> + Send + 'static) -> T {
    std::thread::spawn(move || {
        let runtime = must(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build(),
            "build a runtime",
        );
        runtime.block_on(future)
    })
    .join()
    .unwrap_or_else(|_| panic!("the PostgreSQL check did not finish"))
}

/// Copies every regular file of `from` into `to`. `fs::copy` keeps the file mode.
fn copy_regular_files(from: &Path, to: &Path) {
    for entry in must(fs::read_dir(from), "read the data directory") {
        let entry = must(entry, "read a data directory entry");
        let file_type = must(entry.file_type(), "read a data directory entry type");
        if file_type.is_file() {
            let target = to.join(entry.file_name());
            must(fs::copy(entry.path(), &target), "copy a data file");
            must(
                fs::set_permissions(&target, fs::Permissions::from_mode(0o600)),
                "restrict a copied data file",
            );
        }
    }
}

fn read_text(path: &Path) -> String {
    String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).into_owned()
}

/// The values of `row` at `indices`, in that order.
fn pick(row: &[Option<String>], indices: impl Iterator<Item = usize>) -> Vec<Option<String>> {
    indices.map(|i| row[i].clone()).collect()
}

async fn close_sqlite(conn: SqliteConnection) {
    let _ = conn.close().await;
}

async fn close_pg(conn: PgConnection) {
    let _ = conn.close().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A loopback listener accepts one connection and never answers it. The accept and the probe run
    /// together under one outer timeout: the accept proves that the request reached the listener, and
    /// the one accepted socket stays open until the probe returns. The probe must report the stall
    /// before its deadline, so the outer timeout never ends the test.
    #[tokio::test]
    async fn stalled_readiness_probe_is_bounded_by_its_deadline() {
        let listener = must(
            tokio::net::TcpListener::bind("127.0.0.1:0").await,
            "reserve a stalled loopback port",
        );
        let port = must(listener.local_addr(), "read the stalled port").port();
        let deadline = Instant::now() + Duration::from_millis(300);
        let joined = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(listener.accept(), probe(port, deadline))
        })
        .await;
        let stalled = matches!(joined, Ok((Ok((_socket, _)), Probe::Stalled)));
        assert!(
            stalled,
            "a stalled readiness probe is reported as stalled before the deadline"
        );
    }
}
