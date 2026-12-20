//! Startup checks for the issuer host. Passkeys need a domain name, so an IP-literal issuer must be
//! refused before anything is written, and a `localhost` issuer must start.

use std::collections::HashMap;
use std::path::Path;

use hatid::{ADMINS_GROUP, UserId};
use hatid_server::bootstrap::BootstrapError;
use hatid_server::config::Config;
use hatid_server::crypto::master_key::MasterKey;
use hatid_server::store::{BootstrapCompletion, PasskeyRow, SecretHash, connect};
use hatid_server::test_support::{Backend, test_database};
use hatid_server::{BuildError, build_app, build_state};

/// A configuration whose database and data directory live under `data_dir`.
fn config_for(data_dir: &Path, issuer: &str) -> Config {
    let env = HashMap::from([
        ("HATID_DATA_DIR".to_owned(), data_dir.display().to_string()),
        ("HATID_ISSUER".to_owned(), issuer.to_owned()),
        (
            "HATID_DATABASE_URL".to_owned(),
            format!("sqlite://{}/hatid.db?mode=rwc", data_dir.display()),
        ),
    ]);
    Config::load(None, &env).expect("test configuration")
}

#[tokio::test]
async fn ip_literal_issuers_are_refused_before_anything_is_written() {
    for issuer in ["http://127.0.0.1:9000", "http://[::1]:9000"] {
        let dir = tempfile::tempdir().expect("create a temporary data directory");
        let config = config_for(dir.path(), issuer);
        let master = MasterKey::load_or_create(&config.data_dir, None).expect("master key");

        let Err(err) = build_app(config, master).await else {
            panic!("{issuer} must not start: browsers reject IP addresses as passkey hosts");
        };
        assert!(
            matches!(&err, BuildError::IssuerIsIpAddress(refused) if refused == issuer),
            "{err}"
        );
        assert!(
            err.to_string().contains("domain name or localhost"),
            "the error says how to fix the issuer: {err}"
        );
        assert!(
            !dir.path().join("hatid.db").exists(),
            "the store was never opened, so no tenant or bootstrap rows exist"
        );
    }
}

#[tokio::test]
async fn issuer_paths_are_refused_before_anything_is_written() {
    for issuer in [
        "http://localhost:9000/base",
        "http://localhost:9000/base/",
        "http://localhost:9000/a/b",
    ] {
        let dir = tempfile::tempdir().expect("create a temporary data directory");
        let config = config_for(dir.path(), issuer);
        let master = MasterKey::load_or_create(&config.data_dir, None).expect("master key");

        let Err(err) = build_app(config, master).await else {
            panic!("{issuer} must not start: the server serves only at the root");
        };
        assert!(matches!(err, BuildError::IssuerHasPath), "{err}");
        assert!(
            err.to_string().contains("no path"),
            "the error says how to fix the issuer: {err}"
        );
        assert!(
            !err.to_string().contains("/base"),
            "the error does not echo the issuer: {err}"
        );
        assert!(
            !dir.path().join("hatid.db").exists(),
            "the store was never opened, so no tenant, user or token rows exist"
        );
    }
}

#[tokio::test]
async fn root_issuers_start_with_or_without_a_trailing_slash() {
    for issuer in ["http://localhost:9000", "http://localhost:9000/"] {
        let dir = tempfile::tempdir().expect("create a temporary data directory");
        let config = config_for(dir.path(), issuer);
        let master = MasterKey::load_or_create(&config.data_dir, None).expect("master key");
        assert!(build_app(config, master).await.is_ok(), "{issuer} starts");
    }
}

#[tokio::test]
async fn localhost_issuer_starts() {
    let dir = tempfile::tempdir().expect("create a temporary data directory");
    let config = config_for(dir.path(), "http://localhost:9000");
    let master = MasterKey::load_or_create(&config.data_dir, None).expect("master key");

    let started = build_app(config, master).await;
    assert!(started.is_ok(), "a localhost issuer starts");
    assert!(dir.path().join("hatid.db").exists(), "bootstrap ran");
}

/// A configuration for `database_url`, with the data directory and issuer given.
fn config_on(data_dir: &Path, database_url: &str, issuer: &str) -> Config {
    let env = HashMap::from([
        ("HATID_DATA_DIR".to_owned(), data_dir.display().to_string()),
        ("HATID_ISSUER".to_owned(), issuer.to_owned()),
        ("HATID_DATABASE_URL".to_owned(), database_url.to_owned()),
    ]);
    Config::load(None, &env).expect("test configuration")
}

/// The rows that a refused start must not change: tenants, signing keys and setup tokens.
#[derive(Debug, PartialEq, Eq)]
struct Rows {
    tenants: i64,
    signing_keys: i64,
    setup_tokens: i64,
}

async fn rows(backend: Backend, database_url: &str) -> Rows {
    // Each backend gets a pool of its own type, so the count is written once per backend.
    let (tenants, signing_keys, setup_tokens) = match backend {
        Backend::Sqlite => {
            let pool = sqlx::SqlitePool::connect(database_url)
                .await
                .expect("count connection");
            let mut out = [0i64; 3];
            for (slot, table) in out
                .iter_mut()
                .zip(["tenants", "signing_keys", "setup_tokens"])
            {
                *slot = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT COUNT(*) FROM {table}"
                )))
                .fetch_one(&pool)
                .await
                .expect("count rows");
            }
            (out[0], out[1], out[2])
        }
        Backend::Postgres => {
            let pool = sqlx::PgPool::connect(database_url)
                .await
                .expect("count connection");
            let mut out = [0i64; 3];
            for (slot, table) in out
                .iter_mut()
                .zip(["tenants", "signing_keys", "setup_tokens"])
            {
                *slot = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT COUNT(*) FROM {table}"
                )))
                .fetch_one(&pool)
                .await
                .expect("count rows");
            }
            (out[0], out[1], out[2])
        }
    };
    Rows {
        tenants,
        signing_keys,
        setup_tokens,
    }
}

/// The issuer stored for the default tenant.
async fn stored_issuer(database_url: &str) -> String {
    let store = connect(database_url).await.expect("open the store");
    store
        .default_tenant()
        .await
        .expect("query")
        .expect("tenant exists")
        .issuer
}

fn token_of(link: &url::Url) -> String {
    link.query_pairs()
        .find(|(key, _)| key == "token")
        .map(|(_, value)| value.into_owned())
        .expect("setup link has a token")
}

async fn second_start_is_refused(backend: Backend) {
    let dir = tempfile::tempdir().expect("create a temporary data directory");
    let Some(db) = test_database(backend, dir.path()).await else {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let stored = "http://localhost:9000";
    let first_config = config_on(dir.path(), &db.url, stored);
    let master = MasterKey::load_or_create(dir.path(), None).expect("master key");
    let (_state, first) = build_state(first_config, master)
        .await
        .expect("the first start succeeds");
    let link = first
        .setup_link
        .clone()
        .expect("a fresh install has a setup link");
    let token_hash = SecretHash::of(&token_of(&link));
    let store = connect(&db.url).await.expect("open the store");
    let tenant = first.tenant.id.clone();
    assert!(!first.tenant.issuer_locked, "no passkey yet");

    // A differing start before setup is refused and writes nothing.
    let before = rows(backend, &db.url).await;
    let moved = config_on(dir.path(), &db.url, "https://other.example");
    let master = MasterKey::load_or_create(dir.path(), None).expect("master key");
    let Err(err) = build_state(moved, master).await else {
        panic!("a differing start must not serve");
    };
    assert!(matches!(err, BuildError::Bootstrap(_)), "{err}");
    let text = err.to_string();
    assert!(text.contains(stored), "{text}");
    assert!(text.contains("https://other.example"), "{text}");
    assert_eq!(stored_issuer(&db.url).await, stored);
    assert_eq!(
        rows(backend, &db.url).await,
        before,
        "the refused start wrote nothing"
    );

    // The first start's automatic link completes the administrator's setup, through the same
    // store completion the setup page uses.
    let completion = BootstrapCompletion {
        expected_issuer: stored.to_owned(),
        username: "admin".to_owned(),
        display_name: None,
        passkey: PasskeyRow {
            id: uuid::Uuid::new_v4(),
            user_id: UserId(uuid::Uuid::new_v4()),
            credential_id: "cred-admin".to_owned(),
            passkey_json: "{}".to_owned(),
            name: "test".to_owned(),
            created_at: time::OffsetDateTime::now_utc(),
            last_used_at: None,
        },
        admin_group: ADMINS_GROUP.to_owned(),
        audit_action: "admin.bootstrap".to_owned(),
        audit_detail: serde_json::json!({}),
    };
    assert!(
        store
            .complete_bootstrap(&tenant, &token_hash, completion.clone())
            .await
            .expect("complete setup")
            .is_some(),
        "the first link completes setup"
    );
    let locked = store
        .default_tenant()
        .await
        .expect("query")
        .expect("tenant exists");
    assert!(locked.issuer_locked, "the first passkey locks the issuer");
    assert_eq!(locked.issuer, stored);
    assert_eq!(store.count_users(&tenant).await.expect("count users"), 1);
    assert!(
        store
            .complete_bootstrap(&tenant, &token_hash, completion)
            .await
            .expect("second use")
            .is_none(),
        "the setup token is one-use"
    );

    // After the lock, a differing start is still refused, and changes no row.
    let before = rows(backend, &db.url).await;
    let moved = config_on(dir.path(), &db.url, "https://other.example");
    let master = MasterKey::load_or_create(dir.path(), None).expect("master key");
    let Err(err) = build_state(moved, master).await else {
        panic!("a differing start must not serve after the lock");
    };
    assert!(matches!(err, BuildError::Bootstrap(_)), "{err}");
    assert_eq!(stored_issuer(&db.url).await, stored);
    assert_eq!(
        rows(backend, &db.url).await,
        before,
        "the refused start wrote nothing"
    );
}

/// Two first starts with different issuers begin at one barrier against one database. Exactly one
/// is served, and the stored issuer is the winner's. The loser writes nothing.
fn concurrent_first_starts_fix_one_issuer(backend: Backend) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let issuers = ["http://localhost:9000", "https://other.example"];
    // Each round starts on a fresh database, so every round is a first start.
    for round in 0..5 {
        let dir = tempfile::tempdir().expect("create a temporary data directory");
        let Some(db) = rt.block_on(test_database(backend, dir.path())) else {
            eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
            return;
        };
        let db_url = db.url.as_str();

        let start = std::sync::Barrier::new(issuers.len());
        let results: Vec<Result<String, BuildError>> = std::thread::scope(|scope| {
            let handles: Vec<_> = issuers
                .iter()
                .map(|issuer| {
                    let start = &start;
                    let data_dir = dir.path();
                    scope.spawn(move || {
                        tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .expect("runtime")
                            .block_on(async {
                                let config = config_on(data_dir, db_url, issuer);
                                let master =
                                    MasterKey::load_or_create(data_dir, None).expect("master key");
                                start.wait();
                                build_state(config, master)
                                    .await
                                    .map(|(_, boot)| boot.tenant.issuer)
                            })
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("startup thread"))
                .collect()
        });

        let mut served = Vec::new();
        let mut refused = Vec::new();
        for (issuer, result) in issuers.iter().zip(results) {
            match result {
                Ok(stored) => served.push(stored),
                Err(err) => refused.push((*issuer, err)),
            }
        }
        assert_eq!(
            served.len(),
            1,
            "round {round}: exactly one start is served"
        );
        assert_eq!(
            refused.len(),
            1,
            "round {round}: exactly one start is refused"
        );
        let winner = served.pop().expect("one served start");
        let (losing_issuer, err) = refused.pop().expect("one refused start");
        assert!(
            matches!(
                &err,
                BuildError::Bootstrap(BootstrapError::IssuerFixed { stored, configured })
                    if *stored == winner && configured == losing_issuer
            ),
            "round {round}: the loser is refused with IssuerFixed {{ stored: winner, configured: loser }}, got {err:?}"
        );
        assert_eq!(rt.block_on(stored_issuer(db_url)), winner, "round {round}");
        assert_eq!(
            rt.block_on(rows(backend, db_url)),
            Rows {
                tenants: 1,
                signing_keys: 1,
                setup_tokens: 1,
            },
            "round {round}: only the winner's first-start rows exist"
        );
    }
}

#[tokio::test]
async fn second_start_with_another_issuer_is_refused_sqlite() {
    second_start_is_refused(Backend::Sqlite).await;
}

#[tokio::test]
async fn second_start_with_another_issuer_is_refused_postgres() {
    second_start_is_refused(Backend::Postgres).await;
}

#[test]
fn concurrent_first_starts_fix_one_issuer_sqlite() {
    concurrent_first_starts_fix_one_issuer(Backend::Sqlite);
}

#[test]
fn concurrent_first_starts_fix_one_issuer_postgres() {
    concurrent_first_starts_fix_one_issuer(Backend::Postgres);
}
