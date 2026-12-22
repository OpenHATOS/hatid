//! Helpers for tests: a real server on a loopback port, and a software passkey that drives its
//! ceremonies over HTTP. Compiled only with the `test-support` feature.
#![expect(
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    reason = "test helpers panic with a message on any unexpected state"
)]
#![expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::decimal_bitwise_operands,
    reason = "the CBOR writer and the length prefixes are bounded by construction: a credential ID is 32 bytes and every CBOR head is written in its shortest form"
)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::UserId;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use reqwest::StatusCode;
use reqwest::header::{CONTENT_TYPE, HeaderMap, ORIGIN};
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx::Connection as _;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::RegisterPublicKeyCredential;

use time::OffsetDateTime;

use crate::bootstrap::Bootstrap;
use crate::client_ip::Cidr;
use crate::config::{Config, RateLimits};
use crate::crypto::master_key::MasterKey;
use crate::crypto::totp::TotpKey;
use crate::store::{PasskeyRow, RateClock, now};
use crate::{AppState, build_app_with_state_and_clock, web};

/// Which database backend a test server uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// A SQLite file in a fresh temporary data directory.
    Sqlite,
    /// PostgreSQL, in a fresh schema, from `HATID_TEST_POSTGRES_URL`.
    Postgres,
}

/// A running server whose listener binds `127.0.0.1`, with its issuer set to `http://localhost:{port}`.
///
/// The listener and the issuer are separate. [`TestServer::base`] is the URL this server's listener
/// answers on, where requests go. [`TestServer::issuer`] is the issuer the server was configured
/// with, which tokens, discovery, the passkey origin and the browser `Origin` check all use. For a
/// server from [`TestServer::try_start`] the two are equal; a replica from [`TestServer::replica`]
/// answers on its own `localhost` port and keeps the original issuer.
pub struct TestServer {
    /// The URL this server's listener answers on, with a trailing `/`. Requests are sent here.
    pub base: Url,
    /// The issuer URL the server was configured with, with a trailing `/`. Browser-facing checks
    /// and the WebAuthn origin use this, not [`TestServer::base`]. Pass it to passkey helpers.
    pub issuer: Url,
    /// The state the server runs with, for reading the store directly.
    pub app_state: AppState,
    /// The one-hour setup link, present while no administrator exists.
    pub setup_link: Option<Url>,
    backend: Backend,
    /// The database this server uses, for the test-only fault and read helpers below.
    database_url: String,
    /// Shared with any replica, so the directory outlives the first server to drop while a replica still runs.
    data_dir: Arc<tempfile::TempDir>,
    /// Owned by the original server only: a replica never drops the schema.
    postgres_schema: Option<PostgresSchema>,
    /// Asks the listener to stop gracefully. Sending it, or dropping it, starts the shutdown.
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(schema) = self.postgres_schema.take() {
            schema.drop_best_effort();
        }
    }
}

/// Settings a test server starts with besides its backend. The default is the production
/// configuration: default rate limits, no trusted proxies, and the real clock.
#[derive(Default)]
pub struct TestOptions {
    /// Replaces the rate limits, for tests that need a small, exact limit.
    pub rate_limits: Option<RateLimits>,
    /// The trusted proxy ranges, as the configuration file would list them.
    pub trusted_proxies: Vec<Cidr>,
    /// The clock rate-limit windows use. `None` means the real time.
    pub rate_clock: Option<RateClock>,
}

/// A clock a test moves by hand. Rate-limit windows read it through [`ManualClock::clock`].
#[derive(Clone)]
pub struct ManualClock {
    now: Arc<Mutex<OffsetDateTime>>,
}

impl ManualClock {
    /// A clock that reads `start` until it is moved.
    #[must_use]
    pub fn starting_at(start: OffsetDateTime) -> Self {
        Self {
            now: Arc::new(Mutex::new(start)),
        }
    }

    /// Moves the clock forward by `by`.
    pub fn advance(&self, by: time::Duration) {
        let mut now = self.now.lock().expect("the test clock is not poisoned");
        *now += by;
    }

    /// The time the clock reads now.
    #[must_use]
    pub fn now(&self) -> OffsetDateTime {
        *self.now.lock().expect("the test clock is not poisoned")
    }

    /// The clock as the server reads it.
    #[must_use]
    pub fn clock(&self) -> RateClock {
        let now = Arc::clone(&self.now);
        Arc::new(move || *now.lock().expect("the test clock is not poisoned"))
    }
}

impl TestServer {
    /// Starts a server on a fresh loopback port and a fresh database. Returns `None` for
    /// [`Backend::Postgres`] when `HATID_TEST_POSTGRES_URL` is unset. The router comes from
    /// [`build_app_with_state_and_clock`], the same construction the server binary uses.
    pub async fn try_start(backend: Backend) -> Option<TestServer> {
        Self::try_start_with(backend, TestOptions::default()).await
    }

    /// [`TestServer::try_start`] with the settings in `options`.
    pub async fn try_start_with(backend: Backend, options: TestOptions) -> Option<TestServer> {
        let data_dir = tempfile::tempdir().expect("create a temporary data directory");
        let (database_url, postgres_schema) = match backend {
            Backend::Sqlite => (
                format!("sqlite://{}/hatid.db?mode=rwc", data_dir.path().display()),
                None,
            ),
            Backend::Postgres => {
                let base = std::env::var("HATID_TEST_POSTGRES_URL").ok()?;
                let (url, schema) = postgres_schema_url(&base).await;
                (
                    url,
                    Some(PostgresSchema {
                        admin_url: base,
                        name: schema,
                    }),
                )
            }
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let port = listener.local_addr().expect("bound address").port();
        let issuer = format!("http://localhost:{port}");
        let env = HashMap::from([
            (
                "HATID_DATA_DIR".to_owned(),
                data_dir.path().display().to_string(),
            ),
            ("HATID_ISSUER".to_owned(), issuer.clone()),
            ("HATID_DATABASE_URL".to_owned(), database_url.clone()),
        ]);
        let mut config = Config::load(None, &env).expect("test configuration");
        if let Some(rate_limits) = options.rate_limits {
            config.rate_limits = rate_limits;
        }
        config.trusted_proxies = options.trusted_proxies;
        let master =
            MasterKey::load_or_create(&config.data_dir, None).expect("create a master key");
        let rate_clock: RateClock = options.rate_clock.unwrap_or_else(|| Arc::new(now));
        let (router, Bootstrap { setup_link, .. }, app_state) =
            build_app_with_state_and_clock(config, master, rate_clock)
                .await
                .expect("bootstrap the test server");

        let issuer_url = Url::parse(&format!("{issuer}/")).expect("issuer URL");
        let (task, shutdown) = spawn_listener(router, listener);
        Some(TestServer {
            base: issuer_url.clone(),
            issuer: issuer_url,
            app_state,
            setup_link,
            backend,
            database_url,
            data_dir: Arc::new(data_dir),
            postgres_schema,
            shutdown: Some(shutdown),
            task,
        })
    }

    /// Starts a replica over this server's database, data directory, master key and issuer. It
    /// listens on its own loopback port, and answers on `http://localhost:{port}/`: the same host
    /// as the issuer, so a browser cookie set through one listener is sent to the other. Ports do
    /// not separate cookies. Requests go to the replica's own listener, while the WebAuthn origin
    /// and the browser `Origin` check still use the issuer. The replica bootstraps against the
    /// shared database, as a second process would, and loads its keys from there. Its
    /// configuration and rate-limit clock are this server's, so the [`TestOptions`] given to
    /// [`TestServer::try_start_with`] carry over.
    ///
    /// The original keeps the schema and the data directory. The replica holds the directory only
    /// so the path stays valid, and it never drops the schema. Dropping the replica therefore leaves
    /// this server running. Dropping this server before the replica is the caller's error.
    pub async fn replica(&self) -> TestServer {
        self.replica_with_clock(self.app_state.rate_clock.clone())
            .await
    }

    /// [`TestServer::replica`] with `clock` in place of this server's clock. The clock drives rate-limit windows and
    /// TOTP steps, so a replica given its own clock can judge a code at a different time from this server. Pass the
    /// same [`ManualClock`] to both to move them together.
    pub async fn replica_with_clock(&self, clock: RateClock) -> TestServer {
        let config = (*self.app_state.config).clone();
        let master =
            MasterKey::load_or_create(&config.data_dir, None).expect("load the shared master key");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let port = listener.local_addr().expect("bound address").port();
        let (router, Bootstrap { setup_link, .. }, app_state) =
            build_app_with_state_and_clock(config, master, clock)
                .await
                .expect("bootstrap the replica");
        let (task, shutdown) = spawn_listener(router, listener);
        TestServer {
            base: Url::parse(&format!("http://localhost:{port}/")).expect("replica URL"),
            issuer: self.issuer.clone(),
            app_state,
            setup_link,
            backend: self.backend,
            database_url: self.database_url.clone(),
            data_dir: Arc::clone(&self.data_dir),
            postgres_schema: None,
            shutdown: Some(shutdown),
            task,
        }
    }
}

/// Serves `router` on `listener` until the returned sender is sent to or dropped. Then the server stops
/// accepting, closes every open connection, and the task ends. The task ends only after the listener is
/// released and every connection task has finished.
fn spawn_listener(
    router: axum::Router,
    listener: tokio::net::TcpListener,
) -> (JoinHandle<()>, oneshot::Sender<()>) {
    let (shutdown, stop_requested) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let service = router.into_make_service_with_connect_info::<std::net::SocketAddr>();
        let served = axum::serve(listener, service).with_graceful_shutdown(async move {
            // A dropped sender also asks the server to stop.
            let _ = stop_requested.await;
        });
        if let Err(err) = served.await {
            eprintln!("test server stopped: {err}");
        }
    });
    (task, shutdown)
}

/// How long [`TestServer::stop`] and [`StoppedServer::start`] wait for a listener or pool to close.
const STOP_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

impl TestServer {
    /// Stops this server. Its listener stops accepting, every open HTTP connection closes, and the
    /// database pool closes, so none of them is left when this returns. The database, its PostgreSQL
    /// schema, the data directory with its master key, the configuration and the rate clock are kept
    /// for [`StoppedServer::start`]. Drop every replica of this server first: a replica still uses the
    /// database and the data directory, and this function asserts that none is left.
    pub async fn stop(mut self) -> StoppedServer {
        assert!(
            Arc::strong_count(&self.data_dir) == 1,
            "drop every replica of the server before stopping it"
        );
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        tokio::time::timeout(STOP_LIMIT, &mut self.task)
            .await
            .expect("the listener and its connections close in time")
            .expect("the server task ends without a panic");

        let store = self.app_state.store.clone();
        store.release_held_connections_for_tests().await;
        tokio::time::timeout(STOP_LIMIT, store.close_pool_for_tests())
            .await
            .expect("the database pool closes in time");

        StoppedServer {
            backend: self.backend,
            database_url: self.database_url.clone(),
            data_dir: Arc::clone(&self.data_dir),
            postgres_schema: self.postgres_schema.take(),
            rate_clock: self.app_state.rate_clock.clone(),
            config: (*self.app_state.config).clone(),
        }
    }
}

/// A stopped test server. It has no listener and no open database pool. It keeps its database, its
/// PostgreSQL schema, its data directory with the master key, its configuration and its rate clock, and
/// [`StoppedServer::start`] restarts it. Dropping it drops its PostgreSQL schema, as dropping a
/// [`TestServer`] does. It is not `Debug`, because it holds a database URL.
pub struct StoppedServer {
    backend: Backend,
    database_url: String,
    data_dir: Arc<tempfile::TempDir>,
    postgres_schema: Option<PostgresSchema>,
    rate_clock: RateClock,
    config: Config,
}

impl Drop for StoppedServer {
    fn drop(&mut self) {
        if let Some(schema) = self.postgres_schema.take() {
            schema.drop_best_effort();
        }
    }
}

impl StoppedServer {
    /// The database URL of the stopped server, for a test that changes the stored state between a
    /// stop and a start. The URL can carry a password, so a test must not print it.
    #[must_use]
    pub fn database_url(&self) -> &str {
        &self.database_url
    }

    /// Restarts the server with `issuer` as its public HTTPS issuer, on a fresh loopback listener at
    /// `http://localhost:PORT/`. The database, its schema, the data directory and its master key, the
    /// configuration and the rate clock are those of the stopped server. The stored issuer must already be
    /// `issuer`, or bootstrap refuses to start; a test moves it between the stop and this call. Browser-facing
    /// checks, the WebAuthn origin and token issuers all use `issuer`, not the listener's address.
    pub async fn start(mut self, issuer: &str) -> TestServer {
        let env = HashMap::from([
            (
                "HATID_DATA_DIR".to_owned(),
                self.config.data_dir.display().to_string(),
            ),
            ("HATID_ISSUER".to_owned(), issuer.to_owned()),
            ("HATID_DATABASE_URL".to_owned(), self.database_url.clone()),
        ]);
        // The message is fixed: the issuer and the database URL stay out of the failure output.
        let Ok(mut config) = Config::load(None, &env) else {
            panic!("the restarted issuer and database settings are valid");
        };
        config.rate_limits = self.config.rate_limits;
        config.trusted_proxies = self.config.trusted_proxies.clone();
        let master =
            MasterKey::load_or_create(&config.data_dir, None).expect("load the shared master key");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let port = listener.local_addr().expect("bound address").port();
        let issuer_url = config.issuer.clone();
        let (router, Bootstrap { setup_link, .. }, app_state) =
            build_app_with_state_and_clock(config, master, self.rate_clock.clone())
                .await
                .expect("bootstrap the restarted server");
        let (task, shutdown) = spawn_listener(router, listener);
        TestServer {
            base: Url::parse(&format!("http://localhost:{port}/")).expect("listener URL"),
            issuer: issuer_url,
            app_state,
            setup_link,
            backend: self.backend,
            database_url: self.database_url.clone(),
            data_dir: Arc::clone(&self.data_dir),
            postgres_schema: self.postgres_schema.take(),
            shutdown: Some(shutdown),
            task,
        }
    }
}

/// The timestamp layout the SQLite store writes: UTC, with nanoseconds.
const SQLITE_TIMESTAMP: &[time::format_description::FormatItem<'static>] = time::macros::format_description!(
    "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
);

/// `at` in UTC, the form every stored timestamp is compared in.
fn utc(at: OffsetDateTime) -> OffsetDateTime {
    at.to_offset(time::UtcOffset::UTC)
}

/// A SQLite text timestamp, written as the store writes it.
fn stored_text(at: OffsetDateTime) -> String {
    utc(at)
        .format(SQLITE_TIMESTAMP)
        .expect("a UTC timestamp always formats")
}

/// A SQLite text timestamp, read as the store reads it.
fn stored_time(text: &str) -> OffsetDateTime {
    utc(
        OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
            .expect("a stored timestamp is RFC 3339"),
    )
}

/// One signing-key row's timestamps as the database holds them. Unlike the store's read, a missing
/// `activate_at` stays `None`, so a test can see a legacy `NULL`.
#[derive(Clone, PartialEq, Eq)]
struct KeyTimes {
    kid: String,
    tenant: Uuid,
    created_at: OffsetDateTime,
    activate_at: Option<OffsetDateTime>,
    retired_at: Option<OffsetDateTime>,
}

impl KeyTimes {
    /// The row with every timestamp moved back by `by`. A missing `activate_at` stays missing.
    fn moved_back(&self, by: time::Duration) -> Self {
        Self {
            kid: self.kid.clone(),
            tenant: self.tenant,
            created_at: self.created_at - by,
            activate_at: self.activate_at.map(|at| at - by),
            retired_at: self.retired_at.map(|at| at - by),
        }
    }
}

impl TestServer {
    /// Moves every signing-key timestamp of this server's tenant back by `by`, in the shared
    /// database: `created_at`, `activate_at` and `retired_at`. A stored `NULL` stays `NULL`, and
    /// other tenants keep their rows. `by` must be a positive whole number of microseconds, the
    /// finest precision PostgreSQL keeps, so both backends move the same instant. SQLite keeps
    /// nanoseconds, so its values keep their full precision. Running servers read the database, so a
    /// replica sees the shift at its next read. The rows are read before the transaction opens, so
    /// call this only while no other writer runs against the tenant's keys.
    pub async fn shift_signing_keys_for_tests(&self, by: time::Duration) {
        assert!(
            by.is_positive(),
            "a signing-key shift moves timestamps back by a positive span"
        );
        assert!(
            by.subsec_nanoseconds() % 1_000 == 0,
            "a signing-key shift is a whole number of microseconds"
        );
        let tenant = self.app_state.tenant.id.0;
        let rows: Vec<KeyTimes> = self
            .key_times()
            .await
            .into_iter()
            .filter(|row| row.tenant == tenant)
            .collect();
        match self.backend {
            Backend::Sqlite => {
                let mut conn = sqlx::SqliteConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                let mut tx = conn.begin().await.expect("begin the shift");
                for row in &rows {
                    let moved = row.moved_back(by);
                    sqlx::query(
                        "UPDATE signing_keys SET created_at = ?1, activate_at = ?2, retired_at = ?3 \
                         WHERE kid = ?4",
                    )
                    .bind(stored_text(moved.created_at))
                    .bind(moved.activate_at.map(stored_text))
                    .bind(moved.retired_at.map(stored_text))
                    .bind(moved.kid.as_str())
                    .execute(&mut *tx)
                    .await
                    .expect("shift a signing key");
                }
                tx.commit().await.expect("commit the shift");
            }
            Backend::Postgres => {
                let mut conn = sqlx::PgConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                let mut tx = conn.begin().await.expect("begin the shift");
                for row in &rows {
                    let moved = row.moved_back(by);
                    sqlx::query(
                        "UPDATE signing_keys SET created_at = $1, activate_at = $2, retired_at = $3 \
                         WHERE kid = $4",
                    )
                    .bind(moved.created_at)
                    .bind(moved.activate_at)
                    .bind(moved.retired_at)
                    .bind(moved.kid.as_str())
                    .execute(&mut *tx)
                    .await
                    .expect("shift a signing key");
                }
                tx.commit().await.expect("commit the shift");
            }
        }
    }

    /// Every signing-key row's timestamps, in `kid` order, read straight from the database.
    async fn key_times(&self) -> Vec<KeyTimes> {
        match self.backend {
            Backend::Sqlite => {
                let mut conn = sqlx::SqliteConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                let rows = sqlx::query_as::<_, (String, String, String, Option<String>, Option<String>)>(
                    "SELECT kid, tenant_id, created_at, activate_at, retired_at FROM signing_keys ORDER BY kid",
                )
                .fetch_all(&mut conn)
                .await
                .expect("read the signing keys");
                rows.into_iter()
                    .map(
                        |(kid, tenant, created_at, activate_at, retired_at)| KeyTimes {
                            kid,
                            tenant: Uuid::parse_str(&tenant).expect("a stored tenant ID is a UUID"),
                            created_at: stored_time(&created_at),
                            activate_at: activate_at.as_deref().map(stored_time),
                            retired_at: retired_at.as_deref().map(stored_time),
                        },
                    )
                    .collect()
            }
            Backend::Postgres => {
                let mut conn = sqlx::PgConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                let rows = sqlx::query_as::<
                    _,
                    (
                        String,
                        Uuid,
                        OffsetDateTime,
                        Option<OffsetDateTime>,
                        Option<OffsetDateTime>,
                    ),
                >(
                    "SELECT kid, tenant_id, created_at, activate_at, retired_at FROM signing_keys ORDER BY kid",
                )
                .fetch_all(&mut conn)
                .await
                .expect("read the signing keys");
                rows.into_iter()
                    .map(
                        |(kid, tenant, created_at, activate_at, retired_at)| KeyTimes {
                            kid,
                            tenant,
                            created_at: utc(created_at),
                            activate_at: activate_at.map(utc),
                            retired_at: retired_at.map(utc),
                        },
                    )
                    .collect()
            }
        }
    }
}

/// A `rate_limits` statement a test database fault refuses. Faults are triggers on the table, in
/// the disposable database this server created. No production code path is changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateFault {
    /// Every charge, an insert or an update of a bucket row, in `scope`, or in every scope when
    /// `scope` is `None`.
    Charge {
        /// The scope to refuse, such as `"account"`. Only lowercase letters and `-` are allowed.
        scope: Option<&'static str>,
    },
    /// Every delete. Bounded cleanup of expired windows is the only code that deletes rows.
    Cleanup,
}

/// The name the signing key table takes while a key-read fault is injected.
const SIGNING_KEYS_HIDDEN: &str = "hatid_test_hidden_signing_keys";

/// The trigger name for an audit fault on `action`. Action names contain dots, which trigger names may not.
fn audit_fault_trigger(action: &str) -> String {
    format!("hatid_test_audit_fault_{}", action.replace('.', "_"))
}

/// The PostgreSQL function every fault trigger calls. It raises, so the statement fails.
const FAULT_FUNCTION: &str = "CREATE OR REPLACE FUNCTION hatid_test_fault() RETURNS trigger \
    LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test fault'; END $$";

impl TestServer {
    /// Makes this server's `rate_limits` table refuse `fault` until [`TestServer::clear_rate_limit_faults`].
    pub async fn inject_rate_limit_fault(&self, fault: RateFault) {
        let statements = match (self.backend, fault) {
            (Backend::Sqlite, RateFault::Charge { scope }) => {
                let when = scope_guard(scope, "NEW");
                vec![
                    format!(
                        "CREATE TRIGGER hatid_test_fault_charge_insert BEFORE INSERT ON rate_limits {when} \
                         BEGIN SELECT RAISE(ABORT, 'test fault'); END"
                    ),
                    format!(
                        "CREATE TRIGGER hatid_test_fault_charge_update BEFORE UPDATE ON rate_limits {when} \
                         BEGIN SELECT RAISE(ABORT, 'test fault'); END"
                    ),
                ]
            }
            (Backend::Sqlite, RateFault::Cleanup) => vec![
                "CREATE TRIGGER hatid_test_fault_cleanup BEFORE DELETE ON rate_limits \
                 BEGIN SELECT RAISE(ABORT, 'test fault'); END"
                    .to_owned(),
            ],
            (Backend::Postgres, RateFault::Charge { scope }) => {
                let when = scope_guard(scope, "NEW");
                vec![
                    FAULT_FUNCTION.to_owned(),
                    format!(
                        "CREATE TRIGGER hatid_test_fault_charge BEFORE INSERT OR UPDATE ON rate_limits \
                         FOR EACH ROW {when} EXECUTE FUNCTION hatid_test_fault()"
                    ),
                ]
            }
            (Backend::Postgres, RateFault::Cleanup) => vec![
                FAULT_FUNCTION.to_owned(),
                "CREATE TRIGGER hatid_test_fault_cleanup BEFORE DELETE ON rate_limits \
                 FOR EACH ROW EXECUTE FUNCTION hatid_test_fault()"
                    .to_owned(),
            ],
        };
        self.run_statements(&statements).await;
    }

    /// Removes every fault [`TestServer::inject_rate_limit_fault`] installed.
    pub async fn clear_rate_limit_faults(&self) {
        let statements = match self.backend {
            Backend::Sqlite => vec![
                "DROP TRIGGER IF EXISTS hatid_test_fault_charge_insert".to_owned(),
                "DROP TRIGGER IF EXISTS hatid_test_fault_charge_update".to_owned(),
                "DROP TRIGGER IF EXISTS hatid_test_fault_cleanup".to_owned(),
            ],
            Backend::Postgres => vec![
                "DROP TRIGGER IF EXISTS hatid_test_fault_charge ON rate_limits".to_owned(),
                "DROP TRIGGER IF EXISTS hatid_test_fault_cleanup ON rate_limits".to_owned(),
            ],
        };
        self.run_statements(&statements).await;
    }

    /// Makes every audit insert whose action is `action` fail, so the write that records it, and the
    /// transaction it belongs to, roll back. Other events are unaffected. Removed by
    /// [`TestServer::clear_audit_fault`]. `action` is a literal in a test, so it is checked, not escaped.
    pub async fn inject_audit_fault(&self, action: &'static str) {
        assert!(
            action
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'.'),
            "an audit fault names a lowercase action: {action}"
        );
        let trigger = audit_fault_trigger(action);
        let statements = match self.backend {
            Backend::Sqlite => vec![format!(
                "CREATE TRIGGER {trigger} BEFORE INSERT ON audit_events \
                 WHEN NEW.action = '{action}' BEGIN SELECT RAISE(ABORT, 'test fault'); END"
            )],
            Backend::Postgres => vec![
                FAULT_FUNCTION.to_owned(),
                format!(
                    "CREATE TRIGGER {trigger} BEFORE INSERT ON audit_events FOR EACH ROW \
                     WHEN (NEW.action = '{action}') EXECUTE FUNCTION hatid_test_fault()"
                ),
            ],
        };
        self.run_statements(&statements).await;
    }

    /// Removes the fault [`TestServer::inject_audit_fault`] installed for `action`.
    pub async fn clear_audit_fault(&self, action: &'static str) {
        let trigger = audit_fault_trigger(action);
        let statements = match self.backend {
            Backend::Sqlite => vec![format!("DROP TRIGGER IF EXISTS {trigger}")],
            Backend::Postgres => vec![format!("DROP TRIGGER IF EXISTS {trigger} ON audit_events")],
        };
        self.run_statements(&statements).await;
    }

    /// Makes every read of the signing keys fail with a database error, by hiding their table on either backend. A
    /// request that reads the keys fails before it verifies or signs anything. Removed by
    /// [`TestServer::clear_signing_key_read_fault`].
    pub async fn inject_signing_key_read_fault(&self) {
        self.run_statements(&[format!(
            "ALTER TABLE signing_keys RENAME TO {SIGNING_KEYS_HIDDEN}"
        )])
        .await;
    }

    /// Restores the table [`TestServer::inject_signing_key_read_fault`] hid.
    pub async fn clear_signing_key_read_fault(&self) {
        self.run_statements(&[format!(
            "ALTER TABLE {SIGNING_KEYS_HIDDEN} RENAME TO signing_keys"
        )])
        .await;
    }

    /// Signs `claims` with the server's current signing key for ES256 access tokens, as the server itself would. A
    /// test uses it to make a token that verifies, or one that is refused for its claims.
    pub async fn sign_for_tests<C: serde::Serialize>(&self, claims: &C) -> String {
        self.app_state
            .keyring
            .current()
            .await
            .expect("read the signing keys")
            .sign(claims)
            .expect("sign the test token")
    }

    /// The stored digest of a canonical user code under the server's user-code key. A fixture uses it to create a
    /// grant directly with a human code it chose; no test prints the digest.
    pub fn user_code_digest_for_tests(&self, canonical_code: &str) -> crate::store::SecretHash {
        self.app_state
            .user_code_key
            .hash(canonical_code)
            .expect("the canonical user code hashes")
    }

    /// Every `(scope, bucket)` pair stored in `rate_limits`, read straight from the database. The
    /// count and window are left out, so a test asserts only what the key table holds.
    pub async fn rate_limit_keys(&self) -> Vec<(String, String)> {
        const SELECT: &str = "SELECT scope, bucket FROM rate_limits ORDER BY scope, bucket";
        match self.backend {
            Backend::Sqlite => {
                let mut conn = sqlx::SqliteConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query_as::<_, (String, String)>(SELECT)
                    .fetch_all(&mut conn)
                    .await
                    .expect("read the rate-limit keys")
            }
            Backend::Postgres => {
                let mut conn = sqlx::PgConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query_as::<_, (String, String)>(SELECT)
                    .fetch_all(&mut conn)
                    .await
                    .expect("read the rate-limit keys")
            }
        }
    }

    /// The attempt count summed over every bucket in `scope`, read straight from the database. A stored count is
    /// capped one above its limit, so a test compares counts only while they stay below that cap. No key or window
    /// is returned.
    pub async fn rate_limit_charges_for_tests(&self, scope: &str) -> i64 {
        match self.backend {
            Backend::Sqlite => {
                const SQL: &str = "SELECT CAST(COALESCE(SUM(count), 0) AS BIGINT) FROM rate_limits WHERE scope = ?1";
                let mut conn = sqlx::SqliteConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query_scalar::<_, i64>(SQL)
                    .bind(scope)
                    .fetch_one(&mut conn)
                    .await
                    .expect("read the rate-limit charges")
            }
            Backend::Postgres => {
                const SQL: &str = "SELECT CAST(COALESCE(SUM(count), 0) AS BIGINT) FROM rate_limits WHERE scope = $1";
                let mut conn = sqlx::PgConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query_scalar::<_, i64>(SQL)
                    .bind(scope)
                    .fetch_one(&mut conn)
                    .await
                    .expect("read the rate-limit charges")
            }
        }
    }

    /// The stored expiry of the one-use device confirmation `id`, or `None` when no such ceremony is stored. Only
    /// the expiry is read, so a test can assert the time bound without the state or the binding.
    pub async fn device_confirmation_expiry_for_tests(&self, id: Uuid) -> Option<OffsetDateTime> {
        match self.backend {
            Backend::Sqlite => {
                const SQL: &str = "SELECT expires_at FROM webauthn_ceremonies WHERE id = ?1 AND kind = 'device_confirm'";
                let mut conn = sqlx::SqliteConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                let text: Option<String> = sqlx::query_scalar(SQL)
                    .bind(id.to_string())
                    .fetch_optional(&mut conn)
                    .await
                    .expect("read the device confirmation");
                text.map(|text| {
                    OffsetDateTime::parse(&text, &time::format_description::well_known::Rfc3339)
                        .expect("a stored expiry is RFC 3339")
                })
            }
            Backend::Postgres => {
                const SQL: &str = "SELECT expires_at FROM webauthn_ceremonies WHERE id = $1 AND kind = 'device_confirm'";
                let mut conn = sqlx::PgConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query_scalar::<_, OffsetDateTime>(SQL)
                    .bind(id)
                    .fetch_optional(&mut conn)
                    .await
                    .expect("read the device confirmation")
            }
        }
    }

    /// Moves a device confirmation's expiry, as a fixture, so a test refuses an expired one without waiting. Only that
    /// column changes, and the value is written in the store's own timestamp layout.
    pub async fn set_device_confirmation_expiry_for_tests(
        &self,
        id: Uuid,
        expires_at: OffsetDateTime,
    ) {
        const LAYOUT: &[time::format_description::FormatItem<'static>] = time::macros::format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
        );
        match self.backend {
            Backend::Sqlite => {
                let text = expires_at
                    .to_offset(time::UtcOffset::UTC)
                    .format(LAYOUT)
                    .expect("a UTC timestamp always formats");
                let mut conn = sqlx::SqliteConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query(
                    "UPDATE webauthn_ceremonies SET expires_at = ?1 WHERE id = ?2 AND kind = 'device_confirm'",
                )
                .bind(text)
                .bind(id.to_string())
                .execute(&mut conn)
                .await
                .expect("move the device confirmation");
            }
            Backend::Postgres => {
                let mut conn = sqlx::PgConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query(
                    "UPDATE webauthn_ceremonies SET expires_at = $1 WHERE id = $2 AND kind = 'device_confirm'",
                )
                .bind(expires_at)
                .bind(id)
                .execute(&mut conn)
                .await
                .expect("move the device confirmation");
            }
        }
    }

    /// Moves a device grant's next poll time and its expiry, as a fixture, so no test waits for an interval or an
    /// expiry. Only those two columns change. The SQLite text uses the store's own timestamp layout.
    pub async fn set_device_grant_times_for_tests(
        &self,
        device_code_hash: &crate::store::SecretHash,
        next_poll_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) {
        const LAYOUT: &[time::format_description::FormatItem<'static>] = time::macros::format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
        );
        match self.backend {
            Backend::Sqlite => {
                let text = |at: OffsetDateTime| {
                    at.to_offset(time::UtcOffset::UTC)
                        .format(LAYOUT)
                        .expect("a UTC timestamp always formats")
                };
                let mut conn = sqlx::SqliteConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query(
                    "UPDATE device_grants SET next_poll_at = ?1, expires_at = ?2 WHERE device_code_hash = ?3",
                )
                .bind(text(next_poll_at))
                .bind(text(expires_at))
                .bind(device_code_hash.as_str())
                .execute(&mut conn)
                .await
                .expect("move the device grant");
            }
            Backend::Postgres => {
                let mut conn = sqlx::PgConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query(
                    "UPDATE device_grants SET next_poll_at = $1, expires_at = $2 WHERE device_code_hash = $3",
                )
                .bind(next_poll_at)
                .bind(expires_at)
                .bind(device_code_hash.as_str())
                .execute(&mut conn)
                .await
                .expect("move the device grant");
            }
        }
    }

    /// Every device grant row, read straight from the database. Only the stored columns a test may check are
    /// read: the two hashes, the client, the requested scope, the state and the interval. No raw code is stored,
    /// so a test can assert that none of these texts is a raw device or user code.
    pub async fn device_grant_rows(&self) -> Vec<DeviceGrantRecord> {
        const SELECT: &str = "SELECT device_code_hash, user_code_hash, client_id, requested_scope, state, \
             CAST(interval_secs AS BIGINT) FROM device_grants ORDER BY device_code_hash";
        let rows = match self.backend {
            Backend::Sqlite => {
                let mut conn = sqlx::SqliteConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query_as::<_, (String, String, String, String, String, i64)>(SELECT)
                    .fetch_all(&mut conn)
                    .await
                    .expect("read the device grants")
            }
            Backend::Postgres => {
                let mut conn = sqlx::PgConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query_as::<_, (String, String, String, String, String, i64)>(SELECT)
                    .fetch_all(&mut conn)
                    .await
                    .expect("read the device grants")
            }
        };
        rows.into_iter()
            .map(
                |(
                    device_code_hash,
                    user_code_hash,
                    client_id,
                    requested_scope,
                    state,
                    interval,
                )| {
                    DeviceGrantRecord {
                        device_code_hash,
                        user_code_hash,
                        client_id,
                        requested_scope,
                        state,
                        interval_secs: interval,
                    }
                },
            )
            .collect()
    }

    /// Every non-NULL value of every table and view in this server's database, read over a fresh connection. A
    /// binary column gives its raw bytes; any other column gives its text form. Used to check that a secret is
    /// never stored.
    pub async fn stored_values_for_tests(&self) -> Vec<StoredValue> {
        match self.backend {
            Backend::Sqlite => {
                let mut conn = sqlx::SqliteConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                let tables: Vec<String> = sqlx::query_scalar(
                    "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') \
                     AND name NOT GLOB 'sqlite_*' ORDER BY name",
                )
                .fetch_all(&mut conn)
                .await
                .expect("list the tables");
                let mut values = Vec::new();
                for table in tables {
                    let columns: Vec<String> =
                        sqlx::query_scalar("SELECT name FROM pragma_table_info(?)")
                            .bind(&table)
                            .fetch_all(&mut conn)
                            .await
                            .expect("list the columns");
                    for column in columns {
                        // `CAST` gives the bytes of a text or blob value, and the text of a number.
                        let select = format!(
                            "SELECT CAST({} AS BLOB) FROM {}",
                            quote_identifier(&column),
                            quote_identifier(&table)
                        );
                        let bytes: Vec<Option<Vec<u8>>> =
                            sqlx::query_scalar(sqlx::AssertSqlSafe(select))
                                .fetch_all(&mut conn)
                                .await
                                .expect("read a column");
                        values.extend(bytes.into_iter().flatten().map(|bytes| StoredValue {
                            table: table.clone(),
                            column: column.clone(),
                            bytes,
                        }));
                    }
                }
                values
            }
            Backend::Postgres => {
                let mut conn = sqlx::PgConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                let columns: Vec<(String, String, String)> = sqlx::query_as(
                    "SELECT table_name::text, column_name::text, data_type::text \
                     FROM information_schema.columns WHERE table_schema = current_schema() \
                     ORDER BY table_name, ordinal_position",
                )
                .fetch_all(&mut conn)
                .await
                .expect("list the columns");
                let mut values = Vec::new();
                for (table, column, data_type) in columns {
                    let from = format!("FROM {} ", quote_identifier(&table));
                    let bytes: Vec<Option<Vec<u8>>> = if data_type == "bytea" {
                        sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                            "SELECT {} {from}",
                            quote_identifier(&column)
                        )))
                        .fetch_all(&mut conn)
                        .await
                        .expect("read a column")
                    } else {
                        let texts: Vec<Option<String>> = sqlx::query_scalar(sqlx::AssertSqlSafe(
                            format!("SELECT ({})::text {from}", quote_identifier(&column)),
                        ))
                        .fetch_all(&mut conn)
                        .await
                        .expect("read a column");
                        texts
                            .into_iter()
                            .map(|text| text.map(String::into_bytes))
                            .collect()
                    };
                    values.extend(bytes.into_iter().flatten().map(|bytes| StoredValue {
                        table: table.clone(),
                        column: column.clone(),
                        bytes,
                    }));
                }
                values
            }
        }
    }

    /// Runs `statements` one at a time, each on a fresh connection to this server's database.
    async fn run_statements(&self, statements: &[String]) {
        match self.backend {
            Backend::Sqlite => {
                let mut conn = sqlx::SqliteConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                for statement in statements {
                    sqlx::query(sqlx::AssertSqlSafe(statement.clone()))
                        .execute(&mut conn)
                        .await
                        .expect("run a test database statement");
                }
            }
            Backend::Postgres => {
                let mut conn = sqlx::PgConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                for statement in statements {
                    sqlx::query(sqlx::AssertSqlSafe(statement.clone()))
                        .execute(&mut conn)
                        .await
                        .expect("run a test database statement");
                }
            }
        }
    }
}

/// A `WHEN` clause that limits a trigger to rows in `scope`, or nothing for every scope. The scope
/// is a literal the tests pass, so it is checked here before it reaches SQL.
fn scope_guard(scope: Option<&str>, row: &str) -> String {
    match scope {
        None => String::new(),
        Some(scope) => {
            assert!(
                !scope.is_empty() && scope.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "a fault scope is a fixed lowercase literal"
            );
            format!("WHEN ({row}.scope = '{scope}')")
        }
    }
}

/// A PostgreSQL schema created for one test server, dropped when that server is dropped.
struct PostgresSchema {
    admin_url: String,
    name: String,
}

impl PostgresSchema {
    /// Drops the schema on a helper thread with its own runtime, because `drop` cannot await. The
    /// result is ignored: a schema left behind by a failed drop only uses space on the test server.
    fn drop_best_effort(self) {
        let _ = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
            else {
                return;
            };
            runtime.block_on(async {
                if let Ok(mut admin) = sqlx::PgConnection::connect(&self.admin_url).await {
                    // `name` is `t_` plus a UUID generated by this harness, so it cannot carry SQL.
                    let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                        "DROP SCHEMA IF EXISTS {} CASCADE",
                        self.name
                    )))
                    .execute(&mut admin)
                    .await;
                }
            });
        })
        .join();
    }
}

/// Creates a fresh PostgreSQL schema. Returns a `postgres:` URL that selects it, and the schema's
/// name.
async fn postgres_schema_url(base: &str) -> (String, String) {
    let schema = format!("t_{}", Uuid::new_v4().simple());
    let mut admin = sqlx::PgConnection::connect(base)
        .await
        .expect("connect to the test PostgreSQL server");
    // `schema` is `t_` plus a UUID generated just above, so it cannot carry SQL.
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&mut admin)
        .await
        .expect("create the test schema");
    let mut url = Url::parse(base).expect("HATID_TEST_POSTGRES_URL is a URL");
    url.query_pairs_mut()
        .append_pair("options[search_path]", &schema);
    (url.into(), schema)
}

/// A database for a startup test. Dropping it drops its PostgreSQL schema, so a test can open the
/// same database more than once and clean it up at the end.
pub struct TestDatabase {
    /// The database URL to put in the configuration.
    pub url: String,
    schema: Option<PostgresSchema>,
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        if let Some(schema) = self.schema.take() {
            schema.drop_best_effort();
        }
    }
}

/// One non-NULL value of one column, as the database holds it. It is not `Debug`, so a failure message cannot print
/// a secret by accident.
#[derive(Clone)]
pub struct StoredValue {
    /// The table or view the column belongs to.
    pub table: String,
    /// The column the value is in.
    pub column: String,
    /// The value's bytes.
    pub bytes: Vec<u8>,
}

/// A SQL identifier in double quotes, with any embedded quote doubled. Names come from the database's own catalog.
fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// One stored device grant, as the database holds it. The codes appear only as hashes.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceGrantRecord {
    /// Hex digest of the device code under its domain.
    pub device_code_hash: String,
    /// Hex digest of the canonical user code under the user-code key.
    pub user_code_hash: String,
    /// The client the grant was made for.
    pub client_id: String,
    /// The requested scope, as stored.
    pub requested_scope: String,
    /// `pending`, `approved`, `denied` or `consumed`.
    pub state: String,
    /// The polling interval the row carries.
    pub interval_secs: i64,
}

/// A fresh database on `backend`: a SQLite file under `data_dir`, or a new PostgreSQL schema.
/// Returns `None` for [`Backend::Postgres`] when `HATID_TEST_POSTGRES_URL` is unset.
pub async fn test_database(backend: Backend, data_dir: &std::path::Path) -> Option<TestDatabase> {
    match backend {
        Backend::Sqlite => Some(TestDatabase {
            url: format!("sqlite://{}/hatid.db?mode=rwc", data_dir.display()),
            schema: None,
        }),
        Backend::Postgres => {
            let base = std::env::var("HATID_TEST_POSTGRES_URL").ok()?;
            let (url, name) = postgres_schema_url(&base).await;
            Some(TestDatabase {
                url,
                schema: Some(PostgresSchema {
                    admin_url: base,
                    name,
                }),
            })
        }
    }
}

/// The token from the server's setup link.
pub fn setup_token(server: &TestServer) -> String {
    let link = server
        .setup_link
        .as_ref()
        .expect("a server without an administrator has a setup link");
    link.query_pairs()
        .find(|(key, _)| key == "token")
        .map(|(_, value)| value.into_owned())
        .expect("the setup link carries a token")
}

/// A client that keeps cookies and does not follow redirects.
pub fn cookie_client() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .redirect(Policy::none())
        .build()
        .expect("build an HTTP client")
}

/// The variables a child process keeps after `env_clear()`, besides the ones a test sets itself.
///
/// On Windows, Winsock and the system hosts lookup are located through `SystemRoot`, so a child
/// with no `SystemRoot` cannot resolve `localhost` or open a socket. `TEMP` and `TMP` are the
/// Windows temporary directory. Everything else stays cleared, including proxy and PostgreSQL
/// settings, so a child sees only what its test sets. Unix needs none of these, so it gets none.
#[must_use]
pub fn child_base_env() -> Vec<(&'static str, String)> {
    #[cfg(windows)]
    const KEYS: &[&str] = &["SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP"];
    #[cfg(not(windows))]
    const KEYS: &[&str] = &[];
    KEYS.iter()
        .filter_map(|&key| std::env::var(key).ok().map(|value| (key, value)))
        .collect()
}

/// A client with no cookie store that does not follow redirects.
pub fn plain_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .expect("build an HTTP client")
}

/// Posts `body` as JSON and returns the status and the parsed JSON response.
pub async fn post_json(
    client: &reqwest::Client,
    server: &TestServer,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = client
        .post(server.base.join(path).expect("request path"))
        .json(&body)
        .send()
        .await
        .expect("send the request");
    let status = response.status();
    let value = response.json::<Value>().await.unwrap_or(Value::Null);
    (status, value)
}

/// Which user handle a sign-in assertion carries.
#[derive(Debug, Clone, Copy)]
pub enum UserHandle {
    /// The owning user's ID, as the authenticator returns the handle it was given at registration.
    Owner,
    /// No user handle at all.
    Absent,
    /// Some other user's ID.
    Other(Uuid),
}

/// A software passkey that behaves like a platform authenticator for discoverable credentials. It
/// keeps its credential on the device, names its owner in the user handle, and signs in without an
/// allow-list. The library's own software authenticators cannot make a resident credential, so this
/// type builds the WebAuthn messages itself, with P-256 signatures and a small CBOR writer.
pub struct TestPasskey {
    key: SigningKey,
    credential_id: Vec<u8>,
    /// Whether the credential is kept on the device. A passkey that is not resident reports
    /// `rk: false` and cannot sign in without an allow-list.
    resident: bool,
    /// The user handle the credential was registered with.
    user_handle: Vec<u8>,
}

impl TestPasskey {
    /// A passkey that keeps its credential on the device, as passkey-capable authenticators do.
    pub fn resident() -> Self {
        Self::with_residency(true)
    }

    /// A security key that cannot keep a credential on the device. Setup must refuse it.
    pub fn non_resident() -> Self {
        Self::with_residency(false)
    }

    fn with_residency(resident: bool) -> Self {
        Self {
            key: SigningKey::from_slice(&random_32()).expect("a valid P-256 key"),
            credential_id: random_32().to_vec(),
            resident,
            user_handle: Vec::new(),
        }
    }

    /// Answers a registration challenge. `options` is the server's creation options, with its
    /// `publicKey` member. `issuer` is the server's issuer, whose origin the browser reports: the
    /// relying party checks the issuer's origin, not the address a listener answers on. Returns the
    /// credential the browser would post.
    pub fn register(&mut self, issuer: &Url, options: &Value) -> Value {
        let key = &options["publicKey"];
        self.user_handle = decode(key["user"]["id"].as_str().expect("user handle"));
        let rp_id = key["rp"]["id"].as_str().expect("relying party ID");
        let client_data = json!({
            "type": "webauthn.create",
            "challenge": key["challenge"],
            "origin": origin(issuer),
            "crossOrigin": false,
        })
        .to_string();

        let mut auth_data = sha256(rp_id.as_bytes()).to_vec();
        auth_data.push(0x45); // user present and verified, attested credential data included
        auth_data.extend([0; 4]); // signature counter
        auth_data.extend([0; 16]); // AAGUID: an anonymous authenticator
        auth_data.extend((self.credential_id.len() as u16).to_be_bytes());
        auth_data.extend(&self.credential_id);
        auth_data.extend(cose_public_key(&self.key));
        let mut attestation = Vec::new();
        cbor_head(&mut attestation, 5, 3);
        cbor_text(&mut attestation, "fmt");
        cbor_text(&mut attestation, "none");
        cbor_text(&mut attestation, "attStmt");
        cbor_head(&mut attestation, 5, 0);
        cbor_text(&mut attestation, "authData");
        cbor_bytes(&mut attestation, &auth_data);

        let id = URL_SAFE_NO_PAD.encode(&self.credential_id);
        json!({
            "id": id,
            "rawId": id,
            "type": "public-key",
            "response": {
                "clientDataJSON": encode(client_data.as_bytes()),
                "attestationObject": encode(&attestation),
            },
            "clientExtensionResults": { "credProps": { "rk": self.resident } },
        })
    }

    /// Answers a sign-in challenge. `options` is the server's request options, with its `publicKey`
    /// member. With an empty allow-list, the authenticator signs with its resident credential.
    /// `issuer` is the server's issuer, as in [`TestPasskey::register`].
    pub fn sign_in(&self, issuer: &Url, options: &Value, handle: UserHandle) -> Value {
        let key = &options["publicKey"];
        let listed = key["allowCredentials"]
            .as_array()
            .is_some_and(|list| !list.is_empty());
        assert!(
            !listed || self.allowed_by(key),
            "the request names no credential this passkey holds"
        );
        assert!(
            self.resident || listed,
            "a passkey that is not resident cannot sign in without an allow-list"
        );

        let rp_id = key["rpId"].as_str().expect("relying party ID");
        let client_data = json!({
            "type": "webauthn.get",
            "challenge": key["challenge"],
            "origin": origin(issuer),
            "crossOrigin": false,
        })
        .to_string();
        let mut auth_data = sha256(rp_id.as_bytes()).to_vec();
        auth_data.push(0x05); // user present and verified, as passkeys require
        auth_data.extend([0; 4]); // signature counter
        let mut signed = auth_data.clone();
        signed.extend(sha256(client_data.as_bytes()));
        let signature: Signature = self.key.sign(&signed);

        let mut response = json!({
            "authenticatorData": encode(&auth_data),
            "clientDataJSON": encode(client_data.as_bytes()),
            "signature": encode(signature.to_der().as_bytes()),
        });
        match handle {
            UserHandle::Owner => response["userHandle"] = json!(encode(&self.user_handle)),
            UserHandle::Absent => {}
            UserHandle::Other(other) => {
                response["userHandle"] = json!(encode(other.as_bytes()));
            }
        }
        let id = URL_SAFE_NO_PAD.encode(&self.credential_id);
        json!({ "id": id, "rawId": id, "type": "public-key", "response": response })
    }

    /// Whether the allow-list in `key` names this passkey's credential.
    fn allowed_by(&self, key: &Value) -> bool {
        let id = URL_SAFE_NO_PAD.encode(&self.credential_id);
        key["allowCredentials"]
            .as_array()
            .is_some_and(|list| list.iter().any(|entry| entry["id"] == id))
    }
}

/// Creates the first administrator through `/setup/passkey/*`, registering a resident passkey.
/// Returns the cookie-holding client that finished setup, and the passkey for later sign-ins.
pub async fn register_admin_with_passkey(
    server: &TestServer,
    username: &str,
) -> (reqwest::Client, TestPasskey) {
    let token = setup_token(server);
    let client = cookie_client();
    let (status, started) = post_json(
        &client,
        server,
        "/setup/passkey/start",
        json!({"token": token, "username": username, "display_name": username}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "setup start answers 200");

    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.issuer, &started["options"]);
    let (status, finished) = post_json(
        &client,
        server,
        "/setup/passkey/finish",
        json!({
            "token": token,
            "ceremony_id": started["ceremony_id"],
            "credential": credential,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "setup finish answers 200");
    assert_eq!(finished["redirect"], "/");
    (client, passkey)
}

/// Registers a resident passkey for an existing user by running a registration ceremony directly
/// against the server's WebAuthn instance and storing the result. The ceremony names `user` as the
/// user handle, as the server does for setup. Enrollment pages arrive in a later plan.
pub async fn enroll_user_passkey(server: &TestServer, user: UserId) -> TestPasskey {
    let webauthn = &server.app_state.webauthn;
    let (mut options, state) = webauthn
        .start_passkey_registration(user.0, "enrolled", "enrolled", None)
        .expect("start the registration");
    web::require_resident_key(&mut options);
    let options = serde_json::to_value(&options).expect("creation options as JSON");
    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.issuer, &options);
    let credential: RegisterPublicKeyCredential =
        serde_json::from_value(credential).expect("the credential parses");
    let stored = webauthn
        .finish_passkey_registration(&credential, &state)
        .expect("finish the registration");
    let row = PasskeyRow {
        id: Uuid::new_v4(),
        user_id: user,
        credential_id: web::encode_credential_id(stored.cred_id().as_slice()),
        passkey_json: serde_json::to_string(&stored).expect("serialize the passkey"),
        name: "test passkey".to_owned(),
        created_at: crate::store::now(),
        last_used_at: None,
    };
    server
        .app_state
        .store
        .add_passkey(&server.app_state.tenant.id, row)
        .await
        .expect("store the passkey");
    passkey
}

/// Signs in with `passkey` from a cookie-less client, asking for `/` afterwards.
pub async fn signin(server: &TestServer, passkey: &mut TestPasskey) -> reqwest::Client {
    signin_with_return_to(server, passkey, "/").await.0
}

/// Signs in with `passkey` from a cookie-less client and returns the client holding the session,
/// with the redirect target the server chose for `return_to`.
pub async fn signin_with_return_to(
    server: &TestServer,
    passkey: &mut TestPasskey,
    return_to: &str,
) -> (reqwest::Client, String) {
    let (client, status, finished) =
        signin_attempt(server, passkey, return_to, UserHandle::Owner).await;
    assert_eq!(status, StatusCode::OK, "sign-in finish answers 200");
    let redirect = finished["redirect"]
        .as_str()
        .expect("the finish response names a redirect")
        .to_owned();
    (client, redirect)
}

/// Runs a full sign-in ceremony and returns the cookie-less client, the finish status and the
/// finish body. `handle` chooses the user handle the assertion carries.
pub async fn signin_attempt(
    server: &TestServer,
    passkey: &mut TestPasskey,
    return_to: &str,
    handle: UserHandle,
) -> (reqwest::Client, StatusCode, Value) {
    let client = cookie_client();
    let (status, started) = post_json(
        &client,
        server,
        "/signin/passkey/start",
        json!({"return_to": return_to}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "sign-in start answers 200");

    // A discoverable sign-in sends no allow-list, so the authenticator picks its resident credential.
    let allow_list = &started["options"]["publicKey"]["allowCredentials"];
    assert!(
        allow_list.is_null() || allow_list.as_array().is_some_and(Vec::is_empty),
        "the discoverable sign-in sends no allow-list: {allow_list}"
    );

    let credential = passkey.sign_in(&server.issuer, &started["options"], handle);
    let (status, finished) = post_json(
        &client,
        server,
        "/signin/passkey/finish",
        json!({"ceremony_id": started["ceremony_id"], "credential": credential}),
    )
    .await;
    (client, status, finished)
}

/// The authenticator app behind a password factor. It holds the TOTP key that a setup start returned, and shows the
/// code an app would show at any instant, so a test chooses the time step. It never prints its key.
pub struct TestAuthenticator {
    key: TotpKey,
}

impl std::fmt::Debug for TestAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestAuthenticator { .. }")
    }
}

impl TestAuthenticator {
    /// The authenticator a setup start response enrolls. Panics unless the response names the settings every
    /// authenticator app supports: SHA-1, six digits and a thirty-second period.
    #[must_use]
    pub fn from_start(started: &Value) -> Self {
        assert!(
            started["algorithm"] == "SHA1" && started["digits"] == 6 && started["period"] == 30,
            "the setup names SHA-1, six digits and a thirty-second period"
        );
        let manual = started["key"]
            .as_str()
            .expect("the setup start names a manual-entry key");
        let key = TotpKey::from_manual_entry(manual).expect("the manual-entry key decodes");
        Self { key }
    }

    /// The code the app shows at `at`.
    #[must_use]
    pub fn code_at(&self, at: OffsetDateTime) -> String {
        self.key.code_at(at)
    }

    /// A six-digit code that no time step within one period of `at` accepts, so a test can send a wrong code and
    /// know that it is wrong.
    #[must_use]
    pub fn wrong_code_at(&self, at: OffsetDateTime) -> String {
        let live: Vec<String> = [-30_i64, 0, 30]
            .iter()
            .map(|&by| self.code_at(at + time::Duration::seconds(by)))
            .collect();
        (0..1_000_000_u32)
            .map(|n| format!("{n:06}"))
            .find(|code| !live.contains(code))
            .expect("some six-digit code is wrong")
    }
}

/// An answer from a password route: the status, the headers and the raw body. The helpers never print the body,
/// because a refused input may be in it.
pub struct PasswordAnswer {
    /// The status the route answered with.
    pub status: StatusCode,
    /// The response headers.
    pub headers: HeaderMap,
    /// The body, as text.
    pub text: String,
}

impl PasswordAnswer {
    /// The body parsed as JSON, or `Value::Null` when it is not JSON.
    #[must_use]
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }

    /// Whether the answer sets a cookie.
    #[must_use]
    pub fn sets_cookie(&self) -> bool {
        self.headers.contains_key(reqwest::header::SET_COOKIE)
    }

    /// A header's value as text, or `None` when it is absent or not text.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }
}

/// Reads a response into a [`PasswordAnswer`].
async fn answer(response: reqwest::Response) -> PasswordAnswer {
    let status = response.status();
    let headers = response.headers().clone();
    let text = response.text().await.expect("read the response body");
    PasswordAnswer {
        status,
        headers,
        text,
    }
}

/// Sends `raw` as the JSON body of a POST to `path`, with `origin` as the `Origin` header when it is given. `None`
/// sends no header at all, so a test can check the refusal of a missing origin.
pub async fn post_raw(
    client: &reqwest::Client,
    server: &TestServer,
    path: &str,
    origin: Option<&str>,
    raw: &str,
) -> PasswordAnswer {
    let mut request = client
        .post(server.base.join(path).expect("request path"))
        .header(CONTENT_TYPE, "application/json")
        .body(raw.to_owned());
    if let Some(origin) = origin {
        request = request.header(ORIGIN, origin);
    }
    answer(request.send().await.expect("send the request")).await
}

/// Posts `body` as JSON from this server's own origin, as its pages do. Every password route needs that origin.
pub async fn post_password(
    client: &reqwest::Client,
    server: &TestServer,
    path: &str,
    body: &Value,
) -> PasswordAnswer {
    let origin = origin(&server.issuer);
    post_raw(client, server, path, Some(&origin), &body.to_string()).await
}

/// Posts an empty form from this server's own origin, as the account page's removal form does.
pub async fn post_empty_form(
    client: &reqwest::Client,
    server: &TestServer,
    path: &str,
) -> PasswordAnswer {
    let request = client
        .post(server.base.join(path).expect("request path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(ORIGIN, origin(&server.issuer))
        .body(String::new());
    answer(request.send().await.expect("send the request")).await
}

/// Removes the password pair the account page shows, as its removal form does: `GET /account` from `browser`,
/// then a same-origin POST of the `password_id` the page holds. The assertions name nothing from the page.
pub async fn remove_current_password(
    browser: &reqwest::Client,
    server: &TestServer,
) -> PasswordAnswer {
    let page = browser
        .get(server.base.join("/account").expect("account path"))
        .send()
        .await
        .expect("send the account request");
    assert_eq!(
        page.status(),
        StatusCode::OK,
        "the account page answers 200"
    );
    let page = page.text().await.expect("read the account page");
    let shown = shown_password_id(&page);
    let request = browser
        .post(
            server
                .base
                .join("/account/password/remove")
                .expect("removal path"),
        )
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(ORIGIN, origin(&server.issuer))
        .body(format!("password_id={shown}"));
    answer(request.send().await.expect("send the request")).await
}

/// Posts a removal of `user`'s current pair for a last factor. The account page hides that control, so the ID is
/// read from the store and posted as the form would send it. This shows the store's refusal, which is `notice=last`.
/// The answer is returned unread beyond its status, headers and body.
pub async fn attempt_last_password_removal(
    browser: &reqwest::Client,
    server: &TestServer,
    user: &UserId,
) -> PasswordAnswer {
    let pair = server
        .app_state
        .store
        .password_credential(&server.app_state.tenant.id, user)
        .await
        .expect("read the pair")
        .expect("the user holds a pair");
    let request = browser
        .post(
            server
                .base
                .join("/account/password/remove")
                .expect("removal path"),
        )
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(ORIGIN, origin(&server.issuer))
        .body(format!("password_id={}", pair.id.as_hyphenated()));
    answer(request.send().await.expect("send the request")).await
}

/// The one `password_id` the account page holds in its hidden field. Its assertions name no part of the page.
#[must_use]
pub fn shown_password_id(page: &str) -> String {
    const MARK: &str = "name=\"password_id\" value=\"";
    let mut parts = page.split(MARK);
    parts.next();
    let value = parts
        .next()
        .expect("the account page holds a password_id field");
    assert!(
        parts.next().is_none(),
        "the account page holds exactly one password_id field"
    );
    let end = value.find('"').expect("the password_id field is closed");
    let id = &value[..end];
    assert!(
        Uuid::try_parse(id).is_ok(),
        "the password_id field holds an ID"
    );
    id.to_owned()
}

/// The time the server's clock reads now, which is the clock its TOTP steps and rate windows use.
#[must_use]
pub fn server_time(server: &TestServer) -> OffsetDateTime {
    (server.app_state.rate_clock)()
}

/// Pairs a password and an authenticator app through the enrollment link `token`, over HTTP. It starts the setup,
/// answers the code the authenticator shows on the server's clock, and finishes with `password`. Asserts that the
/// setup completes and redirects to the sign-in page. Returns the authenticator for later codes.
pub async fn enroll_user_password(
    server: &TestServer,
    token: &str,
    password: &str,
) -> TestAuthenticator {
    pair_through_link(server, "enroll", token, password).await
}

/// [`enroll_user_password`] through a reset link. The pair it sets replaces every factor the user had.
pub async fn reset_user_password(
    server: &TestServer,
    token: &str,
    password: &str,
) -> TestAuthenticator {
    pair_through_link(server, "reset", token, password).await
}

/// The setup shared by [`enroll_user_password`] and [`reset_user_password`]. `flow` is `enroll` or `reset`.
async fn pair_through_link(
    server: &TestServer,
    flow: &str,
    token: &str,
    password: &str,
) -> TestAuthenticator {
    let client = plain_client();
    let started = post_password(
        &client,
        server,
        &format!("/{flow}/password/start"),
        &json!({ "token": token }),
    )
    .await;
    assert_eq!(started.status, StatusCode::OK, "the {flow} setup starts");
    let started = started.json();
    let authenticator = TestAuthenticator::from_start(&started);
    let code = authenticator.code_at(server_time(server));
    let finished = post_password(
        &client,
        server,
        &format!("/{flow}/password/finish"),
        &json!({
            "token": token,
            "ceremony_id": started["ceremony_id"],
            "password": password,
            "code": code,
        }),
    )
    .await;
    assert_eq!(finished.status, StatusCode::OK, "the {flow} setup finishes");
    assert_eq!(
        finished.json()["redirect"],
        "/signin?notice=password-ready",
        "the setup names the sign-in page"
    );
    authenticator
}

/// Signs in with a password and a code, from a cookie-less browser that asks for `return_to` afterwards. Returns the
/// browser, which holds the session if the sign-in succeeded, and the answer.
pub async fn signin_password_attempt(
    server: &TestServer,
    username: &str,
    password: &str,
    code: &str,
    return_to: &str,
) -> (reqwest::Client, PasswordAnswer) {
    let client = cookie_client();
    let answer = post_password(
        &client,
        server,
        "/signin/password",
        &json!({
            "username": username,
            "password": password,
            "code": code,
            "return_to": return_to,
        }),
    )
    .await;
    (client, answer)
}

/// Signs in as `username` with the code `auth` shows now on the server's clock, asking for `/`. Asserts that the
/// sign-in succeeds and sets a cookie. Returns the browser holding the session.
pub async fn signin_password(
    server: &TestServer,
    username: &str,
    password: &str,
    auth: &TestAuthenticator,
) -> reqwest::Client {
    let code = auth.code_at(server_time(server));
    let (client, answer) = signin_password_attempt(server, username, password, &code, "/").await;
    assert_eq!(
        answer.status,
        StatusCode::OK,
        "password sign-in answers 200"
    );
    assert!(
        answer.sets_cookie(),
        "password sign-in sets the session cookie"
    );
    client
}

impl TestServer {
    /// Moves the expiry of the ceremony `id` to `expires_at`, as a fixture, so a test can end a setup without waiting
    /// out its lifetime. Only that column changes. The SQLite text uses the store's own timestamp layout.
    pub async fn set_ceremony_expiry_for_tests(&self, id: Uuid, expires_at: OffsetDateTime) {
        match self.backend {
            Backend::Sqlite => {
                let mut conn = sqlx::SqliteConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query("UPDATE webauthn_ceremonies SET expires_at = ?1 WHERE id = ?2")
                    .bind(stored_text(expires_at))
                    .bind(id.to_string())
                    .execute(&mut conn)
                    .await
                    .expect("move the ceremony");
            }
            Backend::Postgres => {
                let mut conn = sqlx::PgConnection::connect(&self.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query("UPDATE webauthn_ceremonies SET expires_at = $1 WHERE id = $2")
                    .bind(expires_at)
                    .bind(id)
                    .execute(&mut conn)
                    .await
                    .expect("move the ceremony");
            }
        }
    }
}

/// Base64url without padding, as WebAuthn encodes binary fields.
fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes a base64url field from the server's options.
fn decode(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(text)
        .expect("the field is base64url")
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The origin the browser would report for the server, such as `http://localhost:8080`.
fn origin(base: &Url) -> String {
    base.origin().ascii_serialization()
}

/// A random 32-byte value, from two version-4 UUIDs.
fn random_32() -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes
}

/// The credential public key in COSE form: an EC2 P-256 key with alg ES256.
fn cose_public_key(key: &SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_sec1_point(false);
    let x = point.x().expect("an uncompressed point has x");
    let y = point.y().expect("an uncompressed point has y");
    let mut out = Vec::new();
    cbor_head(&mut out, 5, 5);
    cbor_int(&mut out, 1); // kty
    cbor_int(&mut out, 2); // EC2
    cbor_int(&mut out, 3); // alg
    cbor_int(&mut out, -7); // ES256
    cbor_int(&mut out, -1); // crv
    cbor_int(&mut out, 1); // P-256
    cbor_int(&mut out, -2); // x
    cbor_bytes(&mut out, x.as_slice());
    cbor_int(&mut out, -3); // y
    cbor_bytes(&mut out, y.as_slice());
    out
}

/// Writes a CBOR item head: the major type and its argument, in the shortest form.
fn cbor_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    match value {
        0..=23 => out.push(major | value as u8),
        24..=0xff => {
            out.push(major | 24);
            out.push(value as u8);
        }
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend((value as u16).to_be_bytes());
        }
        _ => {
            out.push(major | 26);
            out.extend((value as u32).to_be_bytes());
        }
    }
}

fn cbor_int(out: &mut Vec<u8>, value: i64) {
    if value >= 0 {
        cbor_head(out, 0, value as u64);
    } else {
        cbor_head(out, 1, (-1 - value) as u64);
    }
}

fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    cbor_head(out, 2, bytes.len() as u64);
    out.extend(bytes);
}

fn cbor_text(out: &mut Vec<u8>, text: &str) {
    cbor_head(out, 3, text.len() as u64);
    out.extend(text.as_bytes());
}

impl TestServer {
    /// Closes this server's connection pool. Every later query fails at once, so the readiness
    /// probe answers not ready while liveness still answers.
    pub async fn close_database_for_tests(&self) {
        self.app_state.store.close_pool_for_tests().await;
    }

    /// Takes every pooled connection. The next query waits for one, so the readiness probe runs
    /// into its time budget.
    pub async fn hold_every_connection_for_tests(&self) {
        self.app_state.store.hold_every_connection_for_tests().await;
    }
}

impl TestServer {
    /// Returns the connections taken by [`TestServer::hold_every_connection_for_tests`], so the
    /// next query can run again.
    pub async fn release_database_for_tests(&self) {
        self.app_state
            .store
            .release_held_connections_for_tests()
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{NewUser, SigningKeyRow};
    use axum::http::header::ORIGIN;
    use axum::http::{HeaderMap, HeaderValue};
    use hatid::TenantId;
    use std::io::Write as _;
    use time::macros::datetime;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// Starts an original server and a replica over its database. Returns `None` only when
    /// PostgreSQL is not configured, which the gates detect from the log.
    async fn pair(backend: Backend) -> Option<(TestServer, TestServer)> {
        let Some(original) = TestServer::try_start(backend).await else {
            // Written to stderr directly: libtest captures `eprintln!` from passing tests, and the
            // gate reads the log to see that PostgreSQL cases were skipped rather than run.
            let _ = writeln!(
                std::io::stderr(),
                "skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set"
            );
            return None;
        };
        let replica = original.replica().await;
        Some((original, replica))
    }

    async fn get_json(base: &Url, path: &str) -> Value {
        let response = plain_client()
            .get(base.join(path).expect("a fixed path"))
            .send()
            .await
            .expect("send the request");
        assert!(
            response.status() == StatusCode::OK,
            "a discovery or key request answers 200"
        );
        response
            .json::<Value>()
            .await
            .expect("the response is JSON")
    }

    /// Waits, for a bounded time, until nothing accepts connections at `base`'s port.
    async fn wait_until_refused(base: &Url) -> bool {
        let address = format!(
            "127.0.0.1:{}",
            base.port().expect("the replica URL has a port")
        );
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(&address).await.is_err() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        false
    }

    /// A signing-key row for fixtures. Its bytes are empty, so it is never loaded as a usable key.
    fn fixture_key(
        kid: &str,
        tenant: &TenantId,
        created_at: OffsetDateTime,
        activate_at: OffsetDateTime,
        retired_at: Option<OffsetDateTime>,
    ) -> SigningKeyRow {
        SigningKeyRow {
            kid: kid.to_owned(),
            tenant_id: tenant.clone(),
            alg: "ES256".to_owned(),
            sealed_private_key: Vec::new(),
            public_jwk_json: "{}".to_owned(),
            created_at,
            activate_at,
            retired_at,
            sealed_public_jwk: None,
        }
    }

    /// Makes `kid`'s activation a stored `NULL`, the shape a row has before migration 0015 fills it.
    async fn clear_activation(server: &TestServer, kid: &str) {
        match server.backend {
            Backend::Sqlite => {
                let mut conn = sqlx::SqliteConnection::connect(&server.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query("UPDATE signing_keys SET activate_at = NULL WHERE kid = ?1")
                    .bind(kid)
                    .execute(&mut conn)
                    .await
                    .expect("clear an activation");
            }
            Backend::Postgres => {
                let mut conn = sqlx::PgConnection::connect(&server.database_url)
                    .await
                    .expect("open the test database");
                sqlx::query("UPDATE signing_keys SET activate_at = NULL WHERE kid = $1")
                    .bind(kid)
                    .execute(&mut conn)
                    .await
                    .expect("clear an activation");
            }
        }
    }

    async fn discovery_and_keys_match_across_listeners(backend: Backend) {
        let Some((original, replica)) = pair(backend).await else {
            return;
        };
        assert!(
            original.base != replica.base,
            "the replica listens on its own address"
        );
        assert!(
            replica.base.host_str() == original.base.host_str()
                && replica.base.host_str() == Some("localhost"),
            "the replica answers on the issuer's localhost host"
        );
        assert!(
            replica.base.port() != original.base.port(),
            "the replica answers on its own port"
        );
        assert!(
            original.issuer == replica.issuer,
            "the replica keeps the original issuer"
        );

        let discovery = get_json(&original.base, ".well-known/openid-configuration").await;
        let discovery_replica = get_json(&replica.base, ".well-known/openid-configuration").await;
        assert!(
            discovery == discovery_replica,
            "discovery is identical on both listeners"
        );
        assert!(
            discovery["issuer"].as_str() == Some(original.app_state.config.issuer_str()),
            "discovery names the original issuer"
        );

        let jwks = get_json(&original.base, "jwks").await;
        let jwks_replica = get_json(&replica.base, "jwks").await;
        assert!(
            jwks == jwks_replica,
            "the key set is identical on both listeners"
        );
        assert!(
            jwks["keys"].as_array().is_some_and(|keys| !keys.is_empty()),
            "the key set publishes a signing key"
        );
    }

    async fn browser_origin_checks_use_the_issuer(backend: Backend) {
        let Some((original, replica)) = pair(backend).await else {
            return;
        };
        let mut from_issuer = HeaderMap::new();
        from_issuer.insert(
            ORIGIN,
            HeaderValue::from_str(&original.issuer.origin().ascii_serialization())
                .expect("an origin is a header value"),
        );
        assert!(
            crate::web::same_origin(&replica.app_state, &from_issuer),
            "the replica accepts the original issuer's origin"
        );

        let mut from_listener = HeaderMap::new();
        from_listener.insert(
            ORIGIN,
            HeaderValue::from_str(&replica.base.origin().ascii_serialization())
                .expect("an origin is a header value"),
        );
        assert!(
            !crate::web::same_origin(&replica.app_state, &from_listener),
            "the replica's own address is not the issuer origin"
        );
    }

    async fn shift_moves_every_timestamp_of_the_tenant(backend: Backend) {
        let Some((original, replica)) = pair(backend).await else {
            return;
        };
        let store = &original.app_state.store;
        let tenant = original.app_state.tenant.id.clone();
        let other = store
            .create_tenant("shift-other", "https://other.example.test")
            .await
            .expect("create a second tenant");

        let keys = store
            .signing_keys(&tenant, None)
            .await
            .expect("list the keys");
        assert!(!keys.is_empty(), "the tenant has a signing key");
        let kid = keys[0].kid.clone();
        clear_activation(&original, &kid).await;

        // Each backend stores what it can keep: SQLite nanoseconds, PostgreSQL microseconds.
        let fraction = match backend {
            Backend::Sqlite => 123_456_789,
            Backend::Postgres => 123_456_000,
        };
        let ended_at = datetime!(2026-12-01 10:00:00 UTC) + time::Duration::nanoseconds(fraction);
        store
            .add_signing_key(fixture_key(
                "shift-ended",
                &tenant,
                ended_at - time::Duration::hours(2),
                ended_at - time::Duration::hours(1),
                Some(ended_at),
            ))
            .await
            .expect("store an ended key");
        store
            .add_signing_key(fixture_key(
                "shift-other-tenant",
                &other.id,
                ended_at,
                ended_at,
                None,
            ))
            .await
            .expect("store a key of another tenant");

        let before = original.key_times().await;
        assert!(
            before.iter().any(|row| row.tenant == other.id.0),
            "the other tenant's key is stored before the shift"
        );
        let by = time::Duration::days(90) + time::Duration::microseconds(123);
        original.shift_signing_keys_for_tests(by).await;
        let after = original.key_times().await;

        let expected: Vec<KeyTimes> = before
            .iter()
            .map(|row| {
                if row.tenant == tenant.0 {
                    row.moved_back(by)
                } else {
                    row.clone()
                }
            })
            .collect();
        assert!(
            after == expected,
            "the shift moves each timestamp of this tenant back by the span and leaves other tenants and NULLs alone"
        );
        assert!(
            after
                .iter()
                .any(|row| row.kid == kid && row.activate_at.is_none()),
            "a stored NULL activation stays NULL"
        );
        let ended = after
            .iter()
            .find(|row| row.kid == "shift-ended")
            .expect("the ended key is stored");
        assert!(
            ended.retired_at == Some(ended_at - by),
            "the end moves back to the exact instant"
        );
        assert!(
            replica.key_times().await == after,
            "a replica reads the shifted timestamps from the shared database"
        );
    }

    async fn dropping_a_replica_leaves_the_original_running(backend: Backend) {
        let Some((original, replica)) = pair(backend).await else {
            return;
        };
        let replica_base = replica.base.clone();
        drop(replica);
        assert!(
            wait_until_refused(&replica_base).await,
            "the dropped replica stops listening"
        );

        let jwks = get_json(&original.base, "jwks").await;
        assert!(
            jwks["keys"].as_array().is_some_and(|keys| !keys.is_empty()),
            "the original still publishes its keys"
        );
        let tenant = original.app_state.tenant.id.clone();
        let keys = original
            .app_state
            .store
            .signing_keys(&tenant, None)
            .await
            .expect("the original still reads the database");
        assert!(!keys.is_empty(), "the original still reads its keys");
    }

    /// Whether `client` is signed in as `name` when it asks `base` for the home page. The page
    /// body is never printed: it names the user.
    async fn signed_in_as(client: &reqwest::Client, base: &Url, name: &str) -> bool {
        let response = client
            .get(base.join("/").expect("home path"))
            .send()
            .await
            .expect("request the home page");
        let body = response.text().await.expect("read the home page");
        body.contains(&format!("Signed in as {name}"))
    }

    /// Setup, then sign-in, both run through a replica's listener. The session each one creates
    /// must be honoured by the original listener, which shares the database and the issuer.
    async fn setup_and_signin_on_a_replica(backend: Backend) {
        let Some((original, replica)) = pair(backend).await else {
            return;
        };
        let (setup_client, mut passkey) = register_admin_with_passkey(&replica, "alice").await;
        assert!(
            signed_in_as(&setup_client, &replica.base, "alice").await,
            "setup through the replica signs the administrator in on the replica"
        );
        assert!(
            signed_in_as(&setup_client, &original.base, "alice").await,
            "the session from setup on the replica is honoured by the original"
        );

        let client = signin(&replica, &mut passkey).await;
        assert!(
            signed_in_as(&client, &original.base, "alice").await,
            "the session from sign-in on the replica is honoured by the original"
        );
        drop(replica);
    }

    /// A user enrolled through a replica's listener signs in there, and that session is honoured by
    /// the original listener.
    async fn enrollment_and_signin_on_a_replica(backend: Backend) {
        let Some((original, replica)) = pair(backend).await else {
            return;
        };
        let (_admin_client, _admin_passkey) = register_admin_with_passkey(&original, "alice").await;
        let tenant = original.app_state.tenant.id.clone();
        let bob = original
            .app_state
            .store
            .create_user(
                &tenant,
                NewUser {
                    username: "bob".to_owned(),
                    email: None,
                    email_verified: false,
                    display_name: Some("bob".to_owned()),
                },
            )
            .await
            .expect("create bob")
            .id;

        let mut passkey = enroll_user_passkey(&replica, bob).await;
        let client = signin(&replica, &mut passkey).await;
        assert!(
            signed_in_as(&client, &replica.base, "bob").await,
            "the enrolled user signs in through the replica"
        );
        assert!(
            signed_in_as(&client, &original.base, "bob").await,
            "the replica's session for the enrolled user is honoured by the original"
        );
        drop(replica);
    }

    #[tokio::test]
    async fn setup_and_signin_on_a_replica_sqlite() {
        setup_and_signin_on_a_replica(Backend::Sqlite).await;
    }

    #[tokio::test]
    async fn setup_and_signin_on_a_replica_postgres() {
        setup_and_signin_on_a_replica(Backend::Postgres).await;
    }

    #[tokio::test]
    async fn enrollment_and_signin_on_a_replica_sqlite() {
        enrollment_and_signin_on_a_replica(Backend::Sqlite).await;
    }

    #[tokio::test]
    async fn enrollment_and_signin_on_a_replica_postgres() {
        enrollment_and_signin_on_a_replica(Backend::Postgres).await;
    }

    #[tokio::test]
    async fn discovery_and_keys_match_across_listeners_sqlite() {
        discovery_and_keys_match_across_listeners(Backend::Sqlite).await;
    }

    #[tokio::test]
    async fn discovery_and_keys_match_across_listeners_postgres() {
        discovery_and_keys_match_across_listeners(Backend::Postgres).await;
    }

    #[tokio::test]
    async fn browser_origin_checks_use_the_issuer_sqlite() {
        browser_origin_checks_use_the_issuer(Backend::Sqlite).await;
    }

    #[tokio::test]
    async fn browser_origin_checks_use_the_issuer_postgres() {
        browser_origin_checks_use_the_issuer(Backend::Postgres).await;
    }

    #[tokio::test]
    async fn shift_moves_every_timestamp_of_the_tenant_sqlite() {
        shift_moves_every_timestamp_of_the_tenant(Backend::Sqlite).await;
    }

    #[tokio::test]
    async fn shift_moves_every_timestamp_of_the_tenant_postgres() {
        shift_moves_every_timestamp_of_the_tenant(Backend::Postgres).await;
    }

    #[tokio::test]
    async fn dropping_a_replica_leaves_the_original_running_sqlite() {
        dropping_a_replica_leaves_the_original_running(Backend::Sqlite).await;
    }

    #[tokio::test]
    async fn dropping_a_replica_leaves_the_original_running_postgres() {
        dropping_a_replica_leaves_the_original_running(Backend::Postgres).await;
    }

    /// Starts a server on `backend` with `options`, or says on stderr that PostgreSQL is not configured. The
    /// gate reads that line, so a skipped PostgreSQL case is visible.
    async fn start_or_skip(backend: Backend, options: TestOptions) -> Option<TestServer> {
        let server = TestServer::try_start_with(backend, options).await;
        if server.is_none() {
            let _ = writeln!(
                std::io::stderr(),
                "skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set"
            );
        }
        server
    }

    /// The loopback address a listener URL names.
    fn loopback_address(base: &Url) -> String {
        format!(
            "127.0.0.1:{}",
            base.port().expect("the listener URL has a port")
        )
    }

    /// Reads one HTTP response, through the end of its declared body, from a keep-alive connection.
    async fn read_response(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut received = Vec::new();
        let mut chunk = [0_u8; 1024];
        loop {
            if let Some(head_end) = received.windows(4).position(|window| window == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&received[..head_end]).to_ascii_lowercase();
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .expect("the answer declares its length");
                if received.len() >= head_end + 4 + length {
                    return received;
                }
            }
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut chunk))
                    .await
                    .expect("the answer arrives in time")
                    .expect("read the answer");
            assert!(read > 0, "the connection closed before the answer ended");
            received.extend_from_slice(&chunk[..read]);
        }
    }

    /// After a stop, the listener is released, the pool is closed, and an idle keep-alive connection is closed.
    async fn stop_releases_listener_connections_and_pool(backend: Backend) {
        let Some(server) = start_or_skip(backend, TestOptions::default()).await else {
            return;
        };
        let base = server.base.clone();
        let store = server.app_state.store.clone();
        let mut connection = tokio::net::TcpStream::connect(loopback_address(&base))
            .await
            .expect("connect to the listener");
        connection
            .write_all(b"GET /.well-known/openid-configuration HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("send the request");
        let answer = read_response(&mut connection).await;
        assert!(
            answer.starts_with(b"HTTP/1.1 200"),
            "the keep-alive connection is answered 200"
        );
        assert!(
            store.ping().await.is_ok(),
            "the pool answers before the stop"
        );

        let stopped = server.stop().await;

        assert!(
            store.ping().await.is_err(),
            "the pool is closed after the stop"
        );
        assert!(
            tokio::net::TcpStream::connect(loopback_address(&base))
                .await
                .is_err(),
            "the listener is released after the stop"
        );
        let mut byte = [0_u8; 1];
        let end = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            connection.read(&mut byte),
        )
        .await
        .expect("the idle connection ends in time");
        assert!(
            matches!(end, Ok(0) | Err(_)),
            "the stop closes the idle keep-alive connection"
        );
        drop(stopped);
    }

    /// A restart on the same issuer keeps the administrator's session, the master key and the rate clock.
    async fn same_issuer_restart_keeps_session_key_and_clock(backend: Backend) {
        let clock = ManualClock::starting_at(datetime!(2026-12-01 10:00:00 UTC));
        let options = TestOptions {
            rate_clock: Some(clock.clock()),
            ..TestOptions::default()
        };
        let Some(original) = start_or_skip(backend, options).await else {
            return;
        };
        let (admin_client, _passkey) = register_admin_with_passkey(&original, "alice").await;
        assert!(
            signed_in_as(&admin_client, &original.base, "alice").await,
            "setup signs the administrator in"
        );
        let issuer = original.issuer.clone();
        let issuer_text = issuer.as_str().trim_end_matches('/').to_owned();
        let database_url = original.database_url.clone();
        let digest = original
            .user_code_digest_for_tests("ABCDEFGH")
            .as_str()
            .to_owned();
        clock.advance(time::Duration::hours(1));

        let stopped = original.stop().await;
        assert!(
            stopped.database_url() == database_url.as_str(),
            "the stopped server keeps its database"
        );
        let restarted = stopped.start(&issuer_text).await;

        assert!(
            restarted.issuer == issuer,
            "the restarted server keeps its issuer"
        );
        assert!(
            signed_in_as(&admin_client, &restarted.base, "alice").await,
            "the session from before the stop is honoured by the restarted listener"
        );
        assert!(
            restarted.user_code_digest_for_tests("ABCDEFGH").as_str() == digest,
            "the master key is the same after the restart"
        );
        assert!(
            (restarted.app_state.rate_clock)() == clock.now(),
            "the rate clock is the same after the restart"
        );
    }

    /// The PostgreSQL schema a `postgres:` URL selects through its search path.
    fn schema_named_by(database_url: &str) -> String {
        Url::parse(database_url)
            .expect("a PostgreSQL URL")
            .query_pairs()
            .find(|(key, _)| key == "options[search_path]")
            .map(|(_, value)| value.into_owned())
            .expect("the URL selects the test schema")
    }

    /// Whether `schema` exists in the database `database_url` names.
    async fn schema_exists(database_url: &str, schema: &str) -> bool {
        let mut conn = sqlx::PgConnection::connect(database_url)
            .await
            .expect("open the test database");
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name = $1)",
        )
        .bind(schema)
        .fetch_one(&mut conn)
        .await
        .expect("look up the schema")
    }

    #[tokio::test]
    async fn stop_releases_listener_connections_and_pool_sqlite() {
        stop_releases_listener_connections_and_pool(Backend::Sqlite).await;
    }

    #[tokio::test]
    async fn stop_releases_listener_connections_and_pool_postgres() {
        stop_releases_listener_connections_and_pool(Backend::Postgres).await;
    }

    #[tokio::test]
    async fn same_issuer_restart_keeps_session_key_and_clock_sqlite() {
        same_issuer_restart_keeps_session_key_and_clock(Backend::Sqlite).await;
    }

    #[tokio::test]
    async fn same_issuer_restart_keeps_session_key_and_clock_postgres() {
        same_issuer_restart_keeps_session_key_and_clock(Backend::Postgres).await;
    }

    #[tokio::test]
    async fn dropping_a_stopped_server_drops_its_schema_postgres() {
        let Some(server) = start_or_skip(Backend::Postgres, TestOptions::default()).await else {
            return;
        };
        let stopped = server.stop().await;
        let url = stopped.database_url().to_owned();
        let schema = schema_named_by(&url);
        assert!(
            schema_exists(&url, &schema).await,
            "a stopped server keeps its schema"
        );
        drop(stopped);
        assert!(
            !schema_exists(&url, &schema).await,
            "dropping the stopped server drops its schema"
        );
    }
}
