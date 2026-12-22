#![cfg(unix)]
//! Upgrade and rollback proof, run against the real binaries.
//!
//! The prior release is the binary named by `HATID_UPGRADE_PRIOR_BIN`, and the candidate is the
//! binary this crate builds. Cases without the prior binary still run the candidate on fresh
//! instances, so the instance helpers are exercised in ordinary `cargo test`.
//!
//! Each case prints one `UPGRADE-EVIDENCE <backend> <scenario>` line when it proves its scenario.
//! `scripts/test-upgrade.sh` checks that the set of those lines is exactly the expected one.

#[path = "upgrade/instance.rs"]
mod instance;

use std::fs;

use hatid_server::test_support::Backend;
use instance::{Key, Lab, Release, Start, prior_binary};

fn label(backend: Backend) -> &'static str {
    match backend {
        Backend::Sqlite => "sqlite",
        Backend::Postgres => "postgres",
    }
}

/// True when the PostgreSQL cases can run. Otherwise the caller returns after a notice.
fn postgres_configured(backend: Backend) -> bool {
    match backend {
        Backend::Sqlite => true,
        Backend::Postgres => {
            let set = std::env::var_os("HATID_TEST_POSTGRES_URL").is_some();
            if !set {
                eprintln!("skipping postgres: HATID_TEST_POSTGRES_URL is not set");
            }
            set
        }
    }
}

#[tokio::test]
async fn sqlite_prior_release_is_0012_and_copies() {
    prior_release_is_0012_and_copies(Backend::Sqlite).await;
}

#[tokio::test]
async fn postgres_prior_release_is_0012_and_copies() {
    prior_release_is_0012_and_copies(Backend::Postgres).await;
}

/// The prior release starts on a fresh instance, prints a setup link, and stops at schema 0012. A
/// stopped copy holds the same tables, rows and key file.
async fn prior_release_is_0012_and_copies(backend: Backend) {
    if !postgres_configured(backend) {
        return;
    }
    let Some(prior) = prior_binary() else {
        eprintln!(
            "skipping {}: HATID_UPGRADE_PRIOR_BIN is not set",
            label(backend)
        );
        return;
    };
    let lab = Lab::new(backend, Some(prior));
    let site = lab.empty().await;

    let running = site.start(Release::Prior, Start::default()).await;
    assert!(
        running.setup_token().is_some(),
        "the prior release prints a setup link on its first start"
    );
    running.stop().await;

    assert_eq!(
        site.versions().await,
        (1..=12).collect::<Vec<i64>>(),
        "the prior release applies migrations 1 to 12"
    );

    let copy = lab.copy(&site).await;
    let before = site.snapshot().await;
    let after = copy.snapshot().await;
    assert!(
        before.differing_tables(&after).is_empty(),
        "a copy holds the same tables and rows"
    );
    assert!(
        same_bytes(&site.key_file(), &copy.key_file()),
        "a copy holds the same master key"
    );

    println!("UPGRADE-EVIDENCE {} prior-0012", label(backend));
}

#[tokio::test]
async fn sqlite_candidate_instance_exposes_its_helpers() {
    candidate_instance_exposes_its_helpers(Backend::Sqlite).await;
}

#[tokio::test]
async fn postgres_candidate_instance_exposes_its_helpers() {
    candidate_instance_exposes_its_helpers(Backend::Postgres).await;
}

/// The candidate alone, on fresh instances: the setup link, the issuer the lab names, the key
/// sources, the refusal text, the table and column probes, the snapshot comparisons and the setup
/// command. Each assertion is about the candidate's schema or startup, not about a prior release.
async fn candidate_instance_exposes_its_helpers(backend: Backend) {
    if !postgres_configured(backend) {
        return;
    }
    let lab = Lab::new(backend, None);
    let site = lab.empty().await;

    let first = site.start(Release::Candidate, Start::default()).await;
    assert!(
        first.setup_token().is_some(),
        "the candidate prints a setup link on its first start"
    );
    first.stop().await;
    assert_eq!(
        site.versions().await,
        (1..=17).collect::<Vec<i64>>(),
        "the candidate applies migrations 1 to 17"
    );
    assert!(
        site.has_table("device_grants").await,
        "migration 13 creates device_grants"
    );
    assert!(
        site.has_column("signing_keys", "activate_at").await,
        "the candidate schema has signing_keys.activate_at"
    );
    assert!(
        !site.has_table("no_such_table").await,
        "an absent table is reported absent"
    );

    let shape = site.snapshot().await;
    let rows_before = shape.rows("signing_keys");
    assert!(rows_before >= 1, "the first start creates a signing key");

    let second = site.start(Release::Candidate, Start::default()).await;
    second.stop().await;

    let later = site.snapshot_like(&shape).await;
    assert!(
        shape.lost_rows(&later, "signing_keys") == 0,
        "a restart keeps every signing key"
    );
    assert!(
        later.rows("signing_keys") == rows_before,
        "a restart adds no signing key"
    );

    // A different issuer is refused, and the refusal names the fixed issuer. Nothing starts.
    let other = Start {
        issuer: Some(url::Url::parse("http://localhost:1").expect("a fixed test URL is valid")),
        key: Key::File,
    };
    let refused = site.refused(Release::Candidate, other).await;
    assert!(
        refused.says("is fixed to"),
        "a different issuer is refused with the fixed issuer named"
    );

    // A random valid key cannot open the sealed data, so the start is refused.
    let wrong = Start {
        issuer: None,
        key: Key::Env(random_key()),
    };
    let refused = site.refused(Release::Candidate, wrong).await;
    assert!(
        refused.says("sealed data cannot be opened with this master key"),
        "a wrong master key is refused"
    );

    assert!(
        lab.issuer().as_str().starts_with("http://localhost:"),
        "the lab issuer is the loopback origin"
    );
}

#[tokio::test]
async fn sqlite_fault_rejects_one_migration_and_recovers() {
    fault_rejects_one_migration_and_recovers(Backend::Sqlite, 12).await;
}

#[tokio::test]
async fn postgres_fault_rejects_one_migration_and_recovers() {
    fault_rejects_one_migration_and_recovers(Backend::Postgres, 14).await;
}

/// On a prior 0012 instance, the fault makes migration 15 fail. The backend keeps what it committed:
/// SQLite keeps 1 to 12 because one transaction covers the run, and PostgreSQL keeps 1 to 14 because it
/// commits each migration. Removing the fault lets the candidate finish. The trigger needs the
/// migration table, which only a prior start creates, so the case needs the prior binary.
async fn fault_rejects_one_migration_and_recovers(backend: Backend, committed_through: i64) {
    if !postgres_configured(backend) {
        return;
    }
    let Some(prior) = prior_binary() else {
        eprintln!(
            "skipping {}: HATID_UPGRADE_PRIOR_BIN is not set",
            label(backend)
        );
        return;
    };
    let lab = Lab::new(backend, Some(prior));
    let site = lab.empty().await;
    let prior_run = site.start(Release::Prior, Start::default()).await;
    prior_run.stop().await;
    site.block_migration(15).await;

    let refused = site.refused(Release::Candidate, Start::default()).await;
    assert!(
        refused.says("hatid upgrade fault"),
        "the fault stops the start"
    );
    assert_eq!(
        site.versions().await,
        (1..=committed_through).collect::<Vec<i64>>(),
        "the backend keeps the versions it committed before the fault"
    );

    site.unblock_migration().await;
    let running = site.start(Release::Candidate, Start::default()).await;
    running.stop().await;
    assert_eq!(
        site.versions().await,
        (1..=17).collect::<Vec<i64>>(),
        "the candidate finishes migrations after the fault is removed"
    );
}

#[tokio::test]
async fn sqlite_setup_command_adds_a_setup_token() {
    setup_command_adds_a_setup_token(Backend::Sqlite).await;
}

#[tokio::test]
async fn postgres_setup_command_adds_a_setup_token() {
    setup_command_adds_a_setup_token(Backend::Postgres).await;
}

/// `setup-link` on a prior 0012 instance that a prior start has made, with a tenant but no
/// administrator. It migrates to 17 and writes a setup token row. A token the prior start left may be
/// replaced, so the check counts the rows that survive and the rows added. It adds no signing key and
/// no audit event. It needs the tenant, so a database that was never started is refused.
async fn setup_command_adds_a_setup_token(backend: Backend) {
    if !postgres_configured(backend) {
        return;
    }
    let Some(prior) = prior_binary() else {
        eprintln!(
            "skipping {}: HATID_UPGRADE_PRIOR_BIN is not set",
            label(backend)
        );
        return;
    };
    let lab = Lab::new(backend, Some(prior));
    let site = lab.empty().await;
    let prior_run = site.start(Release::Prior, Start::default()).await;
    prior_run.stop().await;
    let before = site.snapshot().await;

    assert!(
        site.setup_link(Release::Candidate).await,
        "setup-link exits 0 on a started instance"
    );
    assert_eq!(
        site.versions().await,
        (1..=17).collect::<Vec<i64>>(),
        "setup-link applies every pending migration"
    );

    let after = site.snapshot_like(&before).await;
    let kept = before.rows("setup_tokens") - before.lost_rows(&after, "setup_tokens");
    let added = after.rows("setup_tokens") - kept;
    assert!(added >= 1, "setup-link writes a new setup token row");
    assert!(
        after.rows("signing_keys") == before.rows("signing_keys"),
        "setup-link adds no signing key"
    );
    assert!(
        after.rows("audit_events") == before.rows("audit_events"),
        "setup-link adds no audit event"
    );
}

/// A 32-byte key, base64 encoded, drawn from two random version 4 UUIDs. It is valid and differs
/// from the site's key, which is all the wrong-key case needs.
fn random_key() -> String {
    use base64::Engine as _;
    let mut bytes = Vec::with_capacity(32);
    bytes.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    bytes.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn same_bytes(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (fs::read(a), fs::read(b)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}
