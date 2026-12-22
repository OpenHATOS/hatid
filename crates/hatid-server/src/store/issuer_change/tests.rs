//! Paired SQLite and PostgreSQL tests for the issuer change (issue #27, P2).
//!
//! SQLite always runs. PostgreSQL 17 runs when `HATID_TEST_POSTGRES_URL` is set, in a schema of its own
//! that is dropped at the end. Each paired case names the same behaviour on both backends. Rows are seeded
//! with raw SQL, because the store has no method for most of the state the change ends.

use std::collections::BTreeMap;
use std::path::PathBuf;

use hatid::{TenantId, UserId};
use sqlx::{Connection as _, PgConnection, SqliteConnection};
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

use super::{
    IssuerChange, IssuerChangeError, IssuerChangeOutcome, IssuerChangeReport, change_issuer,
};
use crate::issuer::NewIssuer;
use crate::store::contract_tests::{
    create_postgres_schema, new_tenant, new_user_in, postgres_table_snapshot, sqlite_table_snapshot,
};
use crate::store::lease::{FileLease, LeaseMode, pg_try_lease};
use crate::store::sqlite::encode_ts;
use crate::store::{DynStore, connect};

/// The issuer every seeded tenant starts with. `new_tenant` in the store tests uses the same value.
const FROM: &str = "https://issuer.example";
/// The same host on another port. A port change keeps passkeys.
const SAME_HOST_OTHER_PORT: &str = "https://issuer.example:8443";
/// A different host. A host change retires passkeys.
const NEW_HOST: &str = "https://id.example.test";
/// The default tenant's name in the store.
const DEFAULT_TENANT: &str = "(SELECT id FROM tenants WHERE slug = 'default')";

/// Whole-database snapshot: table name to each row's rendered text.
type Snapshot = BTreeMap<String, Vec<String>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Backend {
    Sqlite,
    Postgres,
}

/// One fresh database for one test. SQLite lives in a temporary directory. PostgreSQL is a schema of its
/// own, dropped when the value is dropped.
struct Db {
    url: String,
    dir: Option<tempfile::TempDir>,
    postgres: Option<PostgresSchema>,
}

/// The PostgreSQL schema a test owns, and the administrative URL that drops it.
struct PostgresSchema {
    base: String,
    schema: String,
}

impl Db {
    /// A fresh, empty database for `backend`. `None` when PostgreSQL is wanted but not configured, which the
    /// gate never allows.
    async fn fresh(backend: Backend) -> Option<Self> {
        match backend {
            Backend::Sqlite => {
                let dir = tempfile::tempdir().expect("temp dir");
                let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
                Some(Self {
                    url,
                    dir: Some(dir),
                    postgres: None,
                })
            }
            Backend::Postgres => {
                let Ok(base) = std::env::var("HATID_TEST_POSTGRES_URL") else {
                    eprintln!(
                        "skipping PostgreSQL issuer change test: HATID_TEST_POSTGRES_URL is not set"
                    );
                    return None;
                };
                let schema = create_postgres_schema(&base).await;
                let mut url = Url::parse(&base).expect("HATID_TEST_POSTGRES_URL is a URL");
                url.query_pairs_mut()
                    .append_pair("options[search_path]", &schema);
                Some(Self {
                    url: url.into(),
                    dir: None,
                    postgres: Some(PostgresSchema { base, schema }),
                })
            }
        }
    }

    /// The SQLite file of a SQLite database.
    fn sqlite_path(&self) -> PathBuf {
        self.dir
            .as_ref()
            .expect("a SQLite database has a directory")
            .path()
            .join("hatid.db")
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let Some(schema) = self.postgres.take() else {
            return;
        };
        // `drop` cannot await, so the cleanup runs on a helper thread with its own runtime.
        let _ = std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async {
                if let Ok(mut admin) = PgConnection::connect(&schema.base).await {
                    // `schema.schema` is `t_` plus a UUID this module generated, so it cannot carry SQL.
                    let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                        "DROP SCHEMA IF EXISTS {} CASCADE",
                        schema.schema
                    )))
                    .execute(&mut admin)
                    .await;
                }
            });
        })
        .join();
    }
}

/// A typed value for a raw seed row, bound the same way on both backends.
enum Bind {
    Text(String),
    Uuid(Uuid),
    Ts(OffsetDateTime),
    Bytes(Vec<u8>),
}

/// Raw SQL on the database behind a test. SQL is written with `$n` placeholders; SQLite receives the same
/// SQL with `?n`.
enum Raw {
    Sqlite(SqliteConnection),
    Postgres(PgConnection),
}

impl Raw {
    async fn connect(db: &Db) -> Self {
        match db.postgres {
            Some(_) => Self::Postgres(
                PgConnection::connect(&db.url)
                    .await
                    .expect("connect to the test PostgreSQL schema"),
            ),
            None => Self::Sqlite(
                SqliteConnection::connect(&db.url)
                    .await
                    .expect("connect to the test SQLite file"),
            ),
        }
    }

    /// Runs one statement that takes no values. Its SQL is used exactly as written.
    async fn run_ddl(&mut self, sql: &'static str) {
        match self {
            Self::Sqlite(conn) => {
                sqlx::query(sql)
                    .execute(&mut *conn)
                    .await
                    .expect("run a test statement");
            }
            Self::Postgres(conn) => {
                sqlx::query(sql)
                    .execute(&mut *conn)
                    .await
                    .expect("run a test statement");
            }
        }
    }

    /// Runs one seeding statement with `binds` in order.
    async fn exec(&mut self, sql: &str, binds: &[Bind]) {
        match self {
            Self::Sqlite(conn) => {
                let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.replace('$', "?")));
                for bind in binds {
                    query = match bind {
                        Bind::Text(value) => query.bind(value.clone()),
                        Bind::Uuid(value) => query.bind(value.to_string()),
                        Bind::Ts(value) => query.bind(encode_ts(*value)),
                        Bind::Bytes(value) => query.bind(value.clone()),
                    };
                }
                query.execute(&mut *conn).await.expect("seed a test row");
            }
            Self::Postgres(conn) => {
                let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()));
                for bind in binds {
                    query = match bind {
                        Bind::Text(value) => query.bind(value.clone()),
                        Bind::Uuid(value) => query.bind(*value),
                        Bind::Ts(value) => query.bind(*value),
                        Bind::Bytes(value) => query.bind(value.clone()),
                    };
                }
                query.execute(&mut *conn).await.expect("seed a test row");
            }
        }
    }

    /// A count or other integer read from the database. `sql` is test-owned text.
    async fn scalar(&mut self, sql: String) -> i64 {
        match self {
            Self::Sqlite(conn) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                    .fetch_one(&mut *conn)
                    .await
            }
            Self::Postgres(conn) => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                    .fetch_one(&mut *conn)
                    .await
            }
        }
        .expect("read a test count")
    }

    /// The stored issuer epoch of the default tenant, as its canonical text.
    async fn epoch(&mut self) -> Option<String> {
        match self {
            Self::Sqlite(conn) => {
                sqlx::query_scalar::<_, Option<String>>(
                    "SELECT issuer_epoch FROM tenants WHERE slug = 'default'",
                )
                .fetch_one(&mut *conn)
                .await
            }
            Self::Postgres(conn) => sqlx::query_scalar::<_, Option<Uuid>>(
                "SELECT issuer_epoch FROM tenants WHERE slug = 'default'",
            )
            .fetch_one(&mut *conn)
            .await
            .map(|epoch| epoch.map(|value| value.to_string())),
        }
        .expect("read the issuer epoch")
    }

    /// Whether `tenants` has the `issuer_epoch` column.
    async fn has_epoch_column(&mut self) -> bool {
        let sql = match self {
            Self::Sqlite(_) => {
                "SELECT COUNT(*) FROM pragma_table_info('tenants') WHERE name = 'issuer_epoch'"
            }
            Self::Postgres(_) => {
                "SELECT COUNT(*) FROM information_schema.columns \
                 WHERE table_schema = current_schema() AND table_name = 'tenants' \
                 AND column_name = 'issuer_epoch'"
            }
        };
        self.scalar(sql.to_owned()).await > 0
    }

    /// The default tenant's identifier.
    async fn default_tenant_id(&mut self) -> Uuid {
        match self {
            Self::Sqlite(conn) => {
                let text: String =
                    sqlx::query_scalar("SELECT id FROM tenants WHERE slug = 'default'")
                        .fetch_one(&mut *conn)
                        .await
                        .expect("read the default tenant");
                Uuid::parse_str(&text).expect("the stored id is a UUID")
            }
            Self::Postgres(conn) => {
                sqlx::query_scalar::<_, Uuid>("SELECT id FROM tenants WHERE slug = 'default'")
                    .fetch_one(&mut *conn)
                    .await
                    .expect("read the default tenant")
            }
        }
    }

    /// The number of tables in the current schema or database.
    async fn table_count(&mut self) -> i64 {
        match self {
            Self::Sqlite(_) => {
                self.scalar("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'".to_owned())
                    .await
            }
            Self::Postgres(_) => {
                self.scalar(
                    "SELECT COUNT(*) FROM information_schema.tables \
                     WHERE table_schema = current_schema()"
                        .to_owned(),
                )
                .await
            }
        }
    }

    /// The highest migration version applied.
    async fn max_version(&mut self) -> i64 {
        self.scalar("SELECT COALESCE(MAX(version), 0) FROM _sqlx_migrations".to_owned())
            .await
    }

    /// Applies the migrations up to and including `version`, as a store built before that version would.
    async fn migrate_to(&mut self, version: i64) {
        match self {
            Self::Sqlite(conn) => sqlx::migrate!("migrations/sqlite")
                .run_direct(Some(version), conn, false)
                .await
                .expect("migrate the test SQLite file to an older version"),
            Self::Postgres(conn) => sqlx::migrate!("migrations/postgres")
                .run_direct(Some(version), conn, false)
                .await
                .expect("migrate the test PostgreSQL schema to an older version"),
        }
    }

    async fn snapshot(&mut self) -> Snapshot {
        match self {
            Self::Sqlite(conn) => sqlite_table_snapshot(conn).await,
            Self::Postgres(conn) => postgres_table_snapshot(conn).await,
        }
    }
}

/// The rows of a snapshot that belong to one tenant. Every row of a tenant-owned table carries the tenant's
/// identifier as text, so a row is the tenant's when it contains it.
fn rows_of_tenant(snapshot: &Snapshot, tenant: Uuid) -> Snapshot {
    let needle = tenant.to_string();
    snapshot
        .iter()
        .map(|(table, rows)| {
            (
                table.clone(),
                rows.iter()
                    .filter(|row| row.contains(&needle))
                    .cloned()
                    .collect(),
            )
        })
        .collect()
}

/// Seeds one tenant with three users and one live row of each kind of state the change must end.
/// `alice` has a passkey and no pair, `bob` has a pair only, and `carol` has a passkey and a pair.
async fn seed_tenant(store: &DynStore, raw: &mut Raw, slug: &str) -> Uuid {
    let tenant: TenantId = new_tenant(store, slug).await.id;
    let alice: UserId = new_user_in(store, &tenant, "alice").await.id;
    let bob: UserId = new_user_in(store, &tenant, "bob").await.id;
    let carol: UserId = new_user_in(store, &tenant, "carol").await.id;
    let now = OffsetDateTime::now_utc();
    let later = now + time::Duration::hours(1);
    let t = tenant.0;

    raw.exec(
        "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
         grant_types_json, scopes_json, skip_consent) \
         VALUES ('app', $1, 'App', 'public', NULL, '[]', '[]', '[]', FALSE)",
        &[Bind::Uuid(t)],
    )
    .await;
    for (user, credential) in [(alice.0, "cred-alice"), (carol.0, "cred-carol")] {
        raw.exec(
            "INSERT INTO passkeys (id, tenant_id, user_id, credential_id, passkey_json, name, \
             created_at, last_used_at) VALUES ($1, $2, $3, $4, '{}', 'Laptop', $5, NULL)",
            &[
                Bind::Uuid(Uuid::new_v4()),
                Bind::Uuid(t),
                Bind::Uuid(user),
                Bind::Text(format!("{credential}-{slug}")),
                Bind::Ts(now),
            ],
        )
        .await;
    }
    for user in [bob.0, carol.0] {
        raw.exec(
            "INSERT INTO password_credentials (id, tenant_id, user_id, password_hash, \
             sealed_totp_key, last_totp_step, created_at, last_used_at) \
             VALUES ($1, $2, $3, 'argon2-test', $4, 0, $5, NULL)",
            &[
                Bind::Uuid(Uuid::new_v4()),
                Bind::Uuid(t),
                Bind::Uuid(user),
                Bind::Bytes(vec![1, 2, 3]),
                Bind::Ts(now),
            ],
        )
        .await;
    }
    seed_flows(raw, t, alice.0, slug, now, later).await;
    t
}

/// Seeds the sessions, codes, tokens, enrollment links, ceremonies and device grants of one tenant's
/// `alice`.
async fn seed_flows(
    raw: &mut Raw,
    t: Uuid,
    alice: Uuid,
    slug: &str,
    now: OffsetDateTime,
    later: OffsetDateTime,
) {
    raw.exec(
        "INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at, public_id) \
         VALUES ($1, $2, $3, $4, $5, $6)",
        &[
            Bind::Text(format!("session-{slug}")),
            Bind::Uuid(t),
            Bind::Uuid(alice),
            Bind::Ts(now),
            Bind::Ts(later),
            Bind::Uuid(Uuid::new_v4()),
        ],
    )
    .await;
    raw.exec(
        "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, \
         nonce, code_challenge, auth_time, expires_at, used_at) \
         VALUES ($1, $2, 'app', $3, 'https://app.example/cb', 'openid', NULL, NULL, $4, $5, NULL)",
        &[
            Bind::Text(format!("code-{slug}")),
            Bind::Uuid(t),
            Bind::Uuid(alice),
            Bind::Ts(now),
            Bind::Ts(later),
        ],
    )
    .await;
    raw.exec(
        "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, scope, auth_time, \
         expires_at, revoked_at, family_id) \
         VALUES ($1, $2, 'app', $3, 'openid', $4, $5, NULL, 'family-test')",
        &[
            Bind::Text(format!("refresh-{slug}")),
            Bind::Uuid(t),
            Bind::Uuid(alice),
            Bind::Ts(now),
            Bind::Ts(later),
        ],
    )
    .await;
    raw.exec(
        "INSERT INTO setup_tokens (token_hash, tenant_id, expires_at, used_at) \
         VALUES ($1, $2, $3, NULL)",
        &[
            Bind::Text(format!("setup-{slug}")),
            Bind::Uuid(t),
            Bind::Ts(later),
        ],
    )
    .await;
    raw.exec(
        "INSERT INTO enrollment_tokens (token_hash, tenant_id, user_id, created_at, expires_at, \
         used_at, revoked_at, purpose) VALUES ($1, $2, $3, $4, $5, NULL, NULL, 'enroll')",
        &[
            Bind::Text(format!("enroll-{slug}")),
            Bind::Uuid(t),
            Bind::Uuid(alice),
            Bind::Ts(now),
            Bind::Ts(later),
        ],
    )
    .await;
    raw.exec(
        "INSERT INTO webauthn_ceremonies (id, tenant_id, kind, state_json, user_id, expires_at) \
         VALUES ($1, $2, 'sign_in', '{}', NULL, $3)",
        &[Bind::Uuid(Uuid::new_v4()), Bind::Uuid(t), Bind::Ts(later)],
    )
    .await;
    raw.exec(
        "INSERT INTO device_grants (tenant_id, device_code_hash, user_code_hash, client_id, \
         requested_scope, state, interval_secs, next_poll_at, created_at, expires_at) \
         VALUES ($1, $2, $3, 'app', 'openid', 'pending', 10, $4, $5, $6)",
        &[
            Bind::Uuid(t),
            Bind::Text("d".repeat(64)),
            Bind::Text("u".repeat(64)),
            Bind::Ts(now),
            Bind::Ts(now),
            Bind::Ts(later),
        ],
    )
    .await;
}

/// A database with the default and the other tenant seeded, and a raw connection to it.
struct World {
    db: Db,
    raw: Raw,
    other: Uuid,
}

impl World {
    async fn new(backend: Backend) -> Option<Self> {
        let db = Db::fresh(backend).await?;
        let store = connect(&db.url)
            .await
            .expect("open and migrate the test database");
        let mut raw = Raw::connect(&db).await;
        seed_tenant(&store, &mut raw, "default").await;
        let other = seed_tenant(&store, &mut raw, "other").await;
        drop(store);
        Some(Self { db, raw, other })
    }
}

/// A database at migration 16, before issuer change, with only a default tenant that stores `FROM`. Its
/// later migrations have not run.
async fn pre_0017_world(backend: Backend) -> Option<(Db, Raw)> {
    let db = Db::fresh(backend).await?;
    let mut raw = Raw::connect(&db).await;
    raw.migrate_to(16).await;
    raw.exec(
        "INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) \
         VALUES ($1, 'default', $2, FALSE, $3)",
        &[
            Bind::Uuid(Uuid::new_v4()),
            Bind::Text(FROM.to_owned()),
            Bind::Ts(OffsetDateTime::now_utc()),
        ],
    )
    .await;
    Some((db, raw))
}

/// Parses `to` and runs the change from `from`.
async fn change_from(
    db: &Db,
    from: &str,
    to: &str,
) -> Result<IssuerChangeOutcome, IssuerChangeError> {
    let to = NewIssuer::parse(to).expect("the test's new issuer is valid");
    change_issuer(&db.url, &IssuerChange { from, to: &to }).await
}

/// Runs the change from [`FROM`].
async fn change(db: &Db, to: &str) -> Result<IssuerChangeOutcome, IssuerChangeError> {
    change_from(db, FROM, to).await
}

fn report_of(outcome: IssuerChangeOutcome) -> IssuerChangeReport {
    match outcome {
        IssuerChangeOutcome::Changed(report) => report,
        IssuerChangeOutcome::AlreadyCurrent => panic!("the first change must be applied"),
    }
}

/// Runs `body` once on each backend, as two test functions with the given names.
macro_rules! paired {
    ($sqlite:ident, $postgres:ident, $body:path) => {
        #[tokio::test]
        async fn $sqlite() {
            $body(Backend::Sqlite).await;
        }

        #[tokio::test]
        async fn $postgres() {
            $body(Backend::Postgres).await;
        }
    };
}

paired!(
    sqlite_every_row_of_the_state_table_changes_as_listed,
    postgres_every_row_of_the_state_table_changes_as_listed,
    every_row_of_the_state_table_changes_as_listed
);

/// The rows the change must leave in the default tenant, as a count query and its expected value.
fn state_checks() -> [(String, i64); 14] {
    [
        (
            format!(
                "SELECT COUNT(*) FROM tenants WHERE slug = 'default' AND issuer = '{NEW_HOST}' AND issuer_epoch IS NOT NULL"
            ),
            1,
        ),
        (
            format!("SELECT COUNT(*) FROM passkeys WHERE tenant_id = {DEFAULT_TENANT}"),
            0,
        ),
        (
            format!(
                "SELECT COUNT(*) FROM users WHERE tenant_id = {DEFAULT_TENANT} AND passkeys_retired_at IS NOT NULL"
            ),
            2,
        ),
        (
            format!(
                "SELECT COUNT(*) FROM users WHERE tenant_id = {DEFAULT_TENANT} AND username = 'bob' AND passkeys_retired_at IS NULL"
            ),
            1,
        ),
        (
            format!(
                "SELECT COUNT(*) FROM users WHERE tenant_id = {DEFAULT_TENANT} AND access_generation = 1"
            ),
            3,
        ),
        (
            format!(
                "SELECT COUNT(*) FROM sessions WHERE tenant_id = {DEFAULT_TENANT} AND revoked_at IS NULL"
            ),
            0,
        ),
        (
            format!(
                "SELECT COUNT(*) FROM auth_codes WHERE tenant_id = {DEFAULT_TENANT} AND used_at IS NULL"
            ),
            0,
        ),
        (
            format!(
                "SELECT COUNT(*) FROM refresh_tokens WHERE tenant_id = {DEFAULT_TENANT} AND revoked_at IS NULL"
            ),
            0,
        ),
        (
            format!(
                "SELECT COUNT(*) FROM setup_tokens WHERE tenant_id = {DEFAULT_TENANT} AND used_at IS NULL"
            ),
            0,
        ),
        (
            format!(
                "SELECT COUNT(*) FROM enrollment_tokens WHERE tenant_id = {DEFAULT_TENANT} AND used_at IS NULL AND revoked_at IS NULL"
            ),
            0,
        ),
        (
            format!("SELECT COUNT(*) FROM webauthn_ceremonies WHERE tenant_id = {DEFAULT_TENANT}"),
            0,
        ),
        (
            format!("SELECT COUNT(*) FROM device_grants WHERE tenant_id = {DEFAULT_TENANT}"),
            0,
        ),
        (
            format!(
                "SELECT COUNT(*) FROM audit_events WHERE tenant_id = {DEFAULT_TENANT} AND action = 'user.passkeys.retired'"
            ),
            2,
        ),
        (
            format!(
                "SELECT COUNT(*) FROM audit_events WHERE tenant_id = {DEFAULT_TENANT} AND action = 'issuer.change' AND detail_json LIKE '%{NEW_HOST}%'"
            ),
            1,
        ),
    ]
}

/// A host change ends every live row of the state table for the default tenant, retires the passkeys of
/// the users who had them, and leaves the other tenant exactly as it was.
async fn every_row_of_the_state_table_changes_as_listed(backend: Backend) {
    let Some(mut world) = World::new(backend).await else {
        return;
    };
    let before = world.raw.snapshot().await;
    let report = report_of(
        change(&world.db, NEW_HOST)
            .await
            .expect("the change is applied"),
    );
    assert_eq!(
        report,
        IssuerChangeReport {
            host_changed: true,
            sessions: 1,
            refresh_tokens: 1,
            auth_codes: 1,
            links: 2,
            device_grants: 1,
            ceremonies: 1,
            passkeys: 2,
            users_to_enroll: 1,
        },
        "the report counts every row the change ended"
    );

    let checks = state_checks();
    for (sql, expected) in checks {
        assert_eq!(
            world.raw.scalar(sql.clone()).await,
            expected,
            "state after the change: {sql}"
        );
    }
    assert_eq!(
        world
            .raw
            .scalar(format!("SELECT COUNT(*) FROM tenants WHERE slug = 'other' AND issuer = '{FROM}' AND issuer_epoch IS NULL"))
            .await,
        1,
        "the other tenant keeps its issuer and has no epoch"
    );
    let after = world.raw.snapshot().await;
    assert_eq!(
        rows_of_tenant(&after, world.other),
        rows_of_tenant(&before, world.other),
        "the other tenant's rows are unchanged"
    );
}

paired!(
    sqlite_a_port_change_keeps_passkeys_and_ends_sessions,
    postgres_a_port_change_keeps_passkeys_and_ends_sessions,
    a_port_change_keeps_passkeys_and_ends_sessions
);

/// A change that keeps the host keeps every passkey and retires none, but it still ends the old issuer's
/// sessions and tokens.
async fn a_port_change_keeps_passkeys_and_ends_sessions(backend: Backend) {
    let Some(mut world) = World::new(backend).await else {
        return;
    };
    let report = report_of(
        change(&world.db, SAME_HOST_OTHER_PORT)
            .await
            .expect("the change is applied"),
    );
    assert_eq!(
        report,
        IssuerChangeReport {
            host_changed: false,
            sessions: 1,
            refresh_tokens: 1,
            auth_codes: 1,
            links: 2,
            device_grants: 1,
            ceremonies: 1,
            passkeys: 0,
            users_to_enroll: 0,
        },
        "a port change keeps passkeys and ends the rest"
    );
    assert_eq!(
        world
            .raw
            .scalar(format!(
                "SELECT COUNT(*) FROM passkeys WHERE tenant_id = {DEFAULT_TENANT}"
            ))
            .await,
        2,
        "passkeys survive a port change"
    );
    assert_eq!(
        world
            .raw
            .scalar(format!("SELECT COUNT(*) FROM users WHERE tenant_id = {DEFAULT_TENANT} AND passkeys_retired_at IS NOT NULL"))
            .await,
        0,
        "no user is marked after a port change"
    );
    assert_eq!(
        world
            .raw
            .scalar(format!("SELECT COUNT(*) FROM audit_events WHERE tenant_id = {DEFAULT_TENANT} AND action = 'user.passkeys.retired'"))
            .await,
        0,
        "no retirement is audited after a port change"
    );
}

paired!(
    sqlite_password_pairs_survive_byte_for_byte,
    postgres_password_pairs_survive_byte_for_byte,
    password_pairs_survive_byte_for_byte
);

/// The password and TOTP rows of the default tenant are the same before and after a host change. The
/// command never reads or writes them.
async fn password_pairs_survive_byte_for_byte(backend: Backend) {
    let Some(mut world) = World::new(backend).await else {
        return;
    };
    let before = world.raw.snapshot().await;
    let default_tenant = world.raw.default_tenant_id().await;
    change(&world.db, NEW_HOST)
        .await
        .expect("the change is applied");
    let after = world.raw.snapshot().await;
    let pairs_before = rows_of_tenant(&before, default_tenant);
    let pairs_after = rows_of_tenant(&after, default_tenant);
    assert_eq!(
        pairs_after.get("password_credentials"),
        pairs_before.get("password_credentials"),
        "password and TOTP rows are kept exactly"
    );
    assert_eq!(
        pairs_before.get("password_credentials").map(Vec::len),
        Some(2),
        "the fixture has two pairs to keep"
    );
}

paired!(
    sqlite_the_wrong_current_issuer_changes_nothing,
    postgres_the_wrong_current_issuer_changes_nothing,
    the_wrong_current_issuer_changes_nothing
);

/// A database that stores some other issuer is refused and is not written at all.
async fn the_wrong_current_issuer_changes_nothing(backend: Backend) {
    let Some(mut world) = World::new(backend).await else {
        return;
    };
    let before = world.raw.snapshot().await;
    match change_from(&world.db, "https://elsewhere.example", NEW_HOST).await {
        Err(IssuerChangeError::WrongCurrent { stored }) => {
            assert_eq!(stored, FROM, "the refusal names the stored issuer");
        }
        other => panic!("a wrong current issuer is refused, got {other:?}"),
    }
    assert!(
        world.raw.snapshot().await == before,
        "a refused change writes nothing"
    );
}

paired!(
    sqlite_refusals_leave_pending_migrations_unapplied,
    postgres_refusals_leave_pending_migrations_unapplied,
    refusals_leave_pending_migrations_unapplied
);

/// A refusal happens before any migration, so an old database that is refused stays at its old version.
async fn refusals_leave_pending_migrations_unapplied(backend: Backend) {
    let Some((db, mut raw)) = pre_0017_world(backend).await else {
        return;
    };
    match change_from(&db, "https://elsewhere.example", NEW_HOST).await {
        Err(IssuerChangeError::WrongCurrent { .. }) => {}
        other => panic!("a wrong current issuer is refused, got {other:?}"),
    }
    assert_eq!(raw.max_version().await, 16, "no migration ran");
    assert!(
        !raw.has_epoch_column().await,
        "the refused database has no issuer epoch column yet"
    );
}

paired!(
    sqlite_a_change_applies_pending_migrations_first,
    postgres_a_change_applies_pending_migrations_first,
    a_change_applies_pending_migrations_first
);

/// An accepted change runs the pending migrations, then sets the issuer and a new epoch.
async fn a_change_applies_pending_migrations_first(backend: Backend) {
    let Some((db, mut raw)) = pre_0017_world(backend).await else {
        return;
    };
    let report = report_of(change(&db, NEW_HOST).await.expect("the change is applied"));
    assert!(report.host_changed, "the host changed");
    assert_eq!(raw.max_version().await, 17, "migration 0017 ran");
    assert!(raw.has_epoch_column().await, "the epoch column exists");
    assert!(
        raw.epoch().await.is_some(),
        "the default tenant has an epoch after the change"
    );
}

paired!(
    sqlite_an_unbootstrapped_database_is_refused_and_not_migrated,
    postgres_an_unbootstrapped_database_is_refused_and_not_migrated,
    an_unbootstrapped_database_is_refused_and_not_migrated
);

/// An empty database has no default tenant. The change refuses it and creates no table.
async fn an_unbootstrapped_database_is_refused_and_not_migrated(backend: Backend) {
    let Some(db) = Db::fresh(backend).await else {
        return;
    };
    let mut raw = Raw::connect(&db).await;
    assert_eq!(raw.table_count().await, 0, "the test database starts empty");
    match change(&db, NEW_HOST).await {
        Err(IssuerChangeError::NotBootstrapped) => {}
        other => panic!("an empty database is not bootstrapped, got {other:?}"),
    }
    assert_eq!(raw.table_count().await, 0, "no table was created");
}

paired!(
    sqlite_a_repeat_is_already_current_and_writes_nothing,
    postgres_a_repeat_is_already_current_and_writes_nothing,
    a_repeat_is_already_current_and_writes_nothing
);

/// Running the same change again finds the new issuer stored and writes nothing, not even an audit event.
async fn a_repeat_is_already_current_and_writes_nothing(backend: Backend) {
    let Some(mut world) = World::new(backend).await else {
        return;
    };
    report_of(
        change(&world.db, NEW_HOST)
            .await
            .expect("the first change is applied"),
    );
    let epoch = world.raw.epoch().await;
    let before = world.raw.snapshot().await;
    let outcome = change(&world.db, NEW_HOST)
        .await
        .expect("the repeat is not an error");
    assert_eq!(
        outcome,
        IssuerChangeOutcome::AlreadyCurrent,
        "a repeat reports the change as already current"
    );
    assert!(
        world.raw.snapshot().await == before,
        "a repeat writes nothing, including the audit history"
    );
    assert_eq!(world.raw.epoch().await, epoch, "a repeat keeps the epoch");
}

paired!(
    sqlite_a_live_shared_lease_refuses_the_change,
    postgres_a_live_shared_lease_refuses_the_change,
    a_live_shared_lease_refuses_the_change
);

/// A serving process holds the lease shared. The change is refused with nothing written, and it succeeds
/// once that process has gone.
async fn a_live_shared_lease_refuses_the_change(backend: Backend) {
    let Some(mut world) = World::new(backend).await else {
        return;
    };
    let before = world.raw.snapshot().await;
    match backend {
        Backend::Sqlite => {
            let lease = FileLease::acquire(&world.db.sqlite_path(), LeaseMode::Shared)
                .await
                .expect("a serving process takes the shared lease");
            match change(&world.db, NEW_HOST).await {
                Err(IssuerChangeError::StillServing) => {}
                other => panic!("a live server refuses the change, got {other:?}"),
            }
            assert!(
                world.raw.snapshot().await == before,
                "a refused change writes nothing"
            );
            drop(lease);
        }
        Backend::Postgres => {
            let mut holder = PgConnection::connect(&world.db.url)
                .await
                .expect("connect the serving process");
            assert!(
                pg_try_lease(&mut holder, LeaseMode::Shared)
                    .await
                    .expect("the serving process takes the shared lease"),
                "the shared lease is free before the test takes it"
            );
            match change(&world.db, NEW_HOST).await {
                Err(IssuerChangeError::StillServing) => {}
                other => panic!("a live server refuses the change, got {other:?}"),
            }
            assert!(
                world.raw.snapshot().await == before,
                "a refused change writes nothing"
            );
            holder.close().await.expect("close the serving process");
        }
    }
    report_of(
        change(&world.db, NEW_HOST)
            .await
            .expect("the change succeeds once the server has gone"),
    );
}

paired!(
    sqlite_a_failed_audit_write_rolls_back_everything,
    postgres_a_failed_audit_write_rolls_back_everything,
    a_failed_audit_write_rolls_back_everything
);

/// A failed audit insert, for either event the change writes, undoes every write of the change.
async fn a_failed_audit_write_rolls_back_everything(backend: Backend) {
    for action in ["issuer.change", "user.passkeys.retired"] {
        let Some(mut world) = World::new(backend).await else {
            return;
        };
        let before = world.raw.snapshot().await;
        match backend {
            Backend::Sqlite => {
                world
                    .raw
                    .run_ddl(match action {
                        "issuer.change" => "CREATE TRIGGER hatid_fault BEFORE INSERT ON audit_events \
                             WHEN NEW.action = 'issuer.change' BEGIN SELECT RAISE(ABORT, 'test fault'); END",
                        _ => "CREATE TRIGGER hatid_fault BEFORE INSERT ON audit_events \
                             WHEN NEW.action = 'user.passkeys.retired' BEGIN SELECT RAISE(ABORT, 'test fault'); END",
                    })
                    .await;
            }
            Backend::Postgres => {
                world
                    .raw
                    .run_ddl(
                        "CREATE FUNCTION hatid_fault() RETURNS trigger LANGUAGE plpgsql AS \
                         $$ BEGIN RAISE EXCEPTION 'test fault'; END $$",
                    )
                    .await;
                world
                    .raw
                    .run_ddl(match action {
                        "issuer.change" => "CREATE TRIGGER hatid_fault BEFORE INSERT ON audit_events \
                             FOR EACH ROW WHEN (NEW.action = 'issuer.change') EXECUTE FUNCTION hatid_fault()",
                        _ => "CREATE TRIGGER hatid_fault BEFORE INSERT ON audit_events \
                             FOR EACH ROW WHEN (NEW.action = 'user.passkeys.retired') EXECUTE FUNCTION hatid_fault()",
                    })
                    .await;
            }
        }
        match change(&world.db, NEW_HOST).await {
            Err(IssuerChangeError::Store(_)) => {}
            other => {
                panic!("a failed audit write is a storage failure for {action}, got {other:?}")
            }
        }
        assert!(
            world.raw.snapshot().await == before,
            "a failed audit write for {action} rolls back every write"
        );
    }
}

paired!(
    sqlite_a_missing_database_is_not_created,
    postgres_a_missing_database_is_not_created,
    a_missing_database_is_not_created
);

/// A database that does not exist is refused and not created. SQLite has no such file; PostgreSQL has no
/// such database.
async fn a_missing_database_is_not_created(backend: Backend) {
    match backend {
        Backend::Sqlite => {
            let dir = tempfile::tempdir().expect("temp dir");
            let url = format!("sqlite://{}/absent.db", dir.path().display());
            let to = NewIssuer::parse(NEW_HOST).expect("valid");
            match change_issuer(
                &url,
                &IssuerChange {
                    from: FROM,
                    to: &to,
                },
            )
            .await
            {
                Err(IssuerChangeError::NoDatabase) => {}
                other => panic!("a missing file is refused, got {other:?}"),
            }
            assert!(
                !dir.path().join("absent.db").exists(),
                "the file is not created"
            );
            assert!(
                std::fs::read_dir(dir.path())
                    .expect("read the directory")
                    .next()
                    .is_none(),
                "no lease file or other file is created beside it"
            );
        }
        Backend::Postgres => {
            let Ok(base) = std::env::var("HATID_TEST_POSTGRES_URL") else {
                eprintln!(
                    "skipping PostgreSQL missing-database test: HATID_TEST_POSTGRES_URL is not set"
                );
                return;
            };
            let name = format!("hatid_missing_{}", Uuid::new_v4().simple());
            let mut url = Url::parse(&base).expect("HATID_TEST_POSTGRES_URL is a URL");
            url.set_path(&format!("/{name}"));
            let to = NewIssuer::parse(NEW_HOST).expect("valid");
            match change_issuer(
                url.as_str(),
                &IssuerChange {
                    from: FROM,
                    to: &to,
                },
            )
            .await
            {
                Err(IssuerChangeError::Store(_)) => {}
                other => panic!("a missing database is refused, got {other:?}"),
            }
            let mut admin = PgConnection::connect(&base)
                .await
                .expect("connect to the test server");
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM pg_database WHERE datname = $1")
                    .bind(&name)
                    .fetch_one(&mut admin)
                    .await
                    .expect("look up the database");
            assert_eq!(count, 0, "the missing database is not created");
        }
    }
}

paired!(
    sqlite_each_actual_change_gets_a_new_epoch_and_a_repeat_keeps_it,
    postgres_each_actual_change_gets_a_new_epoch_and_a_repeat_keeps_it,
    each_actual_change_gets_a_new_epoch_and_a_repeat_keeps_it
);

/// A port change, then a change back, each gets its own epoch. Repeating the last change keeps it.
async fn each_actual_change_gets_a_new_epoch_and_a_repeat_keeps_it(backend: Backend) {
    let Some(mut world) = World::new(backend).await else {
        return;
    };
    change(&world.db, SAME_HOST_OTHER_PORT)
        .await
        .expect("the port change is applied");
    let first = world
        .raw
        .epoch()
        .await
        .expect("an epoch after the first change");
    change_from(&world.db, SAME_HOST_OTHER_PORT, FROM)
        .await
        .expect("the change back is applied");
    let second = world
        .raw
        .epoch()
        .await
        .expect("an epoch after the change back");
    assert_ne!(first, second, "a change back gets a new epoch");
    assert_eq!(
        change_from(&world.db, SAME_HOST_OTHER_PORT, FROM)
            .await
            .expect("the repeat is not an error"),
        IssuerChangeOutcome::AlreadyCurrent,
        "the repeat is already current"
    );
    assert_eq!(
        world.raw.epoch().await,
        Some(second),
        "a repeat keeps the epoch"
    );
}

/// A SQLite database at `dir/hatid.db`, bootstrapped with a default tenant that stores [`FROM`]. The
/// store is closed before it is returned, so the change runs on its own.
async fn bootstrapped_sqlite(dir: &std::path::Path) -> Db {
    let url = format!("sqlite://{}?mode=rwc", dir.join("hatid.db").display());
    let db = Db {
        url,
        dir: None,
        postgres: None,
    };
    let store = connect(&db.url)
        .await
        .expect("open and migrate the database");
    new_tenant(&store, "default").await;
    drop(store);
    db
}

/// The default tenant's stored issuer, read on the plain path, not through any alias. The connection is
/// closed before the caller removes the directory, so no handle to the file outlives this call.
async fn stored_issuer(dir: &std::path::Path) -> String {
    let url = format!("sqlite://{}", dir.join("hatid.db").display());
    let mut conn = SqliteConnection::connect(&url)
        .await
        .expect("connect to the test file");
    let issuer: String = sqlx::query_scalar("SELECT issuer FROM tenants WHERE slug = 'default'")
        .fetch_one(&mut conn)
        .await
        .expect("read the stored issuer");
    conn.close().await.expect("close the test file");
    issuer
}

/// A fresh temporary directory for one URL form. A spaced directory has a space in its name, so the path a
/// form names has one too.
fn alias_dir(spaced: bool) -> tempfile::TempDir {
    if spaced {
        tempfile::Builder::new()
            .prefix("a b ")
            .tempdir()
            .expect("temp dir with a space in its name")
    } else {
        tempfile::tempdir().expect("temp dir")
    }
}

/// The plain path to `dir/hatid.db`, and the same path with its spaces percent-encoded.
fn paths_of(dir: &std::path::Path) -> (String, String) {
    let plain = dir.join("hatid.db").display().to_string();
    let encoded = plain.replace(' ', "%20");
    (plain, encoded)
}

/// Builds one URL form from the plain path and the percent-encoded path.
type AliasForm = fn(&str, &str) -> String;

/// The five `file:` URI forms of an existing database. SQLite reads a `file:` name as a URI, and only the
/// Unix planner reads that URI, so each form is a positive on Unix and a refusal elsewhere. Each entry
/// says whether its form needs a spaced directory. Plain and percent-encoded `sqlite://` paths are not
/// here: sqlx decodes them on every platform, so they are portable (see the plain-path test).
fn file_alias_forms() -> [(&'static str, bool, AliasForm); 5] {
    [
        ("file: URL with a plain path", false, |plain, _| {
            format!("sqlite:file://{plain}")
        }),
        ("file: URL with mode=rw", false, |plain, _| {
            format!("sqlite:file:{plain}?mode=rw")
        }),
        ("file: host form with mode=rw", false, |plain, _| {
            format!("sqlite://file:{plain}?mode=rw")
        }),
        ("file: host form with mode=rwc", false, |plain, _| {
            format!("sqlite://file:{plain}?mode=rwc")
        }),
        (
            "file: URL with percent-encoded spaces",
            true,
            |_, encoded| format!("sqlite:file://{encoded}"),
        ),
    ]
}

/// Changes the issuer through `alias` on the fresh database in `dir`, then checks the stored issuer on the
/// plain path. `label` names the URL form in any failure.
async fn change_through_alias(label: &str, dir: &std::path::Path, alias: &str) {
    let _ = bootstrapped_sqlite(dir).await;
    let to = NewIssuer::parse(NEW_HOST).expect("valid");
    let outcome = change_issuer(
        alias,
        &IssuerChange {
            from: FROM,
            to: &to,
        },
    )
    .await;
    assert!(
        matches!(outcome, Ok(IssuerChangeOutcome::Changed(_))),
        "{label} changes the existing database"
    );
    assert_eq!(
        stored_issuer(dir).await,
        NEW_HOST,
        "{label} stores the new issuer"
    );
}

/// A plain `sqlite://` path changes the issuer on every platform. This includes a path whose directory
/// has a space, given literally or percent-encoded: sqlx percent-decodes the database name on every
/// platform, so the encoded form names the same file as the literal one. Each form gets a fresh directory,
/// so no form meets another form's database.
#[tokio::test]
async fn sqlite_plain_path_aliases_change_the_issuer_on_every_platform() {
    let forms: [(&str, bool, AliasForm); 3] = [
        ("plain path", false, |plain, _| {
            format!("sqlite://{plain}?mode=rw")
        }),
        ("plain path in a spaced directory", true, |plain, _| {
            format!("sqlite://{plain}?mode=rw")
        }),
        ("percent-encoded spaces with mode=rw", true, |_, encoded| {
            format!("sqlite://{encoded}?mode=rw")
        }),
    ];
    for (label, spaced, form) in forms {
        let dir = alias_dir(spaced);
        let (plain, encoded) = paths_of(dir.path());
        change_through_alias(label, dir.path(), &form(&plain, &encoded)).await;
    }
}

/// Each `file:` URI form of an existing database changes its issuer. Only the Unix planner reads these
/// forms, so this test runs on Unix; the non-Unix test below covers the other platforms.
#[cfg(unix)]
#[tokio::test]
async fn sqlite_uri_aliases_of_an_existing_database_change_its_issuer() {
    for (label, spaced, form) in file_alias_forms() {
        let dir = alias_dir(spaced);
        let (plain, encoded) = paths_of(dir.path());
        change_through_alias(label, dir.path(), &form(&plain, &encoded)).await;
    }
}

/// Without the Unix planner, each `file:` URI form is refused, and the database keeps its issuer. The
/// refusal covers every form, so no `file:` form can change the database on this platform.
#[cfg(not(unix))]
#[tokio::test]
async fn sqlite_file_aliases_are_refused_without_the_unix_planner() {
    for (label, spaced, form) in file_alias_forms() {
        let dir = alias_dir(spaced);
        let (plain, encoded) = paths_of(dir.path());
        let alias = form(&plain, &encoded);
        let _ = bootstrapped_sqlite(dir.path()).await;
        let to = NewIssuer::parse(NEW_HOST).expect("valid");
        let outcome = change_issuer(
            &alias,
            &IssuerChange {
                from: FROM,
                to: &to,
            },
        )
        .await;
        assert!(outcome.is_err(), "{label} is refused on this platform");
        assert_eq!(
            stored_issuer(dir.path()).await,
            FROM,
            "{label} leaves the issuer unchanged"
        );
    }
}

/// Every URL form that names a missing file, or no file, is refused and creates nothing: no database, no
/// lease file, and no journal file, whatever the inner or outer options say.
#[tokio::test]
async fn sqlite_missing_database_aliases_create_nothing() {
    let root = tempfile::tempdir().expect("temp dir");
    let absent = root.path().join("absent.db").display().to_string();
    let aliases = [
        format!("sqlite://{absent}?mode=rwc"),
        format!("sqlite://{absent}"),
        format!("sqlite://file:{absent}?mode=rwc"),
        format!("sqlite:file:{absent}?mode=rwc"),
        format!("sqlite://file:{absent}%3Fmode=rwc?mode=rwc"),
        format!("sqlite://file:{absent}%3Fmode=rwc?mode=memory"),
        format!("sqlite://file:{absent}%3Fmode=memory%26mode=rwc?mode=rwc"),
        format!("sqlite://file:{absent}%3Fmode=rwc?vfs=unix"),
        format!("sqlite://{absent}?mode=rwc&vfs=unix"),
        format!("sqlite://{absent}?mode=ro"),
        "sqlite::memory:".to_owned(),
        "sqlite://?mode=memory".to_owned(),
        "sqlite://?mode=rwc".to_owned(),
    ];
    let to = NewIssuer::parse(NEW_HOST).expect("valid");
    for (index, alias) in aliases.iter().enumerate() {
        let outcome = change_issuer(
            alias,
            &IssuerChange {
                from: FROM,
                to: &to,
            },
        )
        .await;
        assert!(
            outcome.is_err(),
            "alias {index} names no existing database and is refused"
        );
        assert!(
            std::fs::read_dir(root.path())
                .expect("read the directory")
                .next()
                .is_none(),
            "alias {index} creates no file beside the path"
        );
    }
}

/// The error's `Debug` output is its fixed text. A database detail inside `Store` never reaches a panic
/// message or a log line that formats the error with `{:?}`.
#[test]
fn issuer_change_error_debug_shows_no_database_detail() {
    let error = IssuerChangeError::Store(crate::store::StoreError::Db(sqlx::Error::Configuration(
        "synthetic-detail-for-redaction".into(),
    )));
    let shown = format!("{error:?}");
    assert!(
        !shown.contains("synthetic-detail-for-redaction"),
        "the database detail is not shown"
    );
    assert!(
        shown.contains("the issuer was not changed"),
        "the fixed text is shown instead"
    );
}
