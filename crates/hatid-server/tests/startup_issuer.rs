//! Startup checks for the issuer host. Passkeys need a domain name, so an IP-literal issuer must be
//! refused before anything is written, and a `localhost` issuer must start.

use std::collections::HashMap;
use std::path::Path;

use hatid_server::config::Config;
use hatid_server::crypto::master_key::MasterKey;
use hatid_server::{BuildError, build_app};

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
