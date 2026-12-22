#![cfg(unix)]
//! Upgrade and rollback proof, run against the real binaries.
//!
//! The prior release is the binary named by `HATID_UPGRADE_PRIOR_BIN`, and the candidate is the
//! binary this crate builds. Cases that need the prior release run only when it is named. The
//! PostgreSQL cases that create databases run only when it is named as well, so an ordinary
//! `cargo test` needs no `CREATEDB` privilege.
//!
//! Each scenario prints one `UPGRADE-EVIDENCE <backend> <scenario>` line, on a line of its own, when
//! it passes. `scripts/test-upgrade.sh` checks that the set of those lines is exactly the expected one.
//! The population driver runs in ordinary `cargo test` against an in-process server, so the driver is
//! proven without the prior binary.

#[path = "upgrade/instance.rs"]
mod instance;
#[path = "upgrade/population.rs"]
mod population;

use std::fs;

use hatid_server::config::RateLimits;
use hatid_server::test_support::{Backend, TestOptions, TestServer, plain_client, setup_token};
use instance::{Key, Lab, Release, Site, Snapshot, Start, prior_binary};
use population::{Population, populate};
use serde_json::Value;
use url::Url;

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

/// The message of a start refused because the migration table lost its earlier entry. A prior release
/// refuses every database that a candidate has migrated, so this text marks a database past the prior
/// release.
const PRIOR_REFUSES: &str = "migration 13 was previously applied but is missing";
/// The message of a start refused because the master key cannot open the sealed data.
const WRONG_KEY: &str = "sealed data cannot be opened with this master key";
/// The message of a start refused because the configured issuer differs from the fixed one.
const FIXED_ISSUER: &str = "is fixed to";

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

    println!("\nUPGRADE-EVIDENCE {} prior-0012", label(backend));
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
/// The PostgreSQL case creates databases, so it runs only when the prior binary opts in.
async fn candidate_instance_exposes_its_helpers(backend: Backend) {
    if !postgres_configured(backend) {
        return;
    }
    let prior = prior_binary();
    if matches!(backend, Backend::Postgres) && prior.is_none() {
        eprintln!("skipping postgres: HATID_UPGRADE_PRIOR_BIN is not set");
        return;
    }
    let lab = Lab::new(backend, prior);
    let site = lab.empty().await;

    let first = site.start(Release::Candidate, Start::default()).await;
    assert!(
        first.setup_token().is_some(),
        "the candidate prints a setup link on its first start"
    );
    first.stop().await;
    assert_at_17(&site).await;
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
        issuer: Some(other_issuer()),
        key: Key::File,
    };
    let refused = site.refused(Release::Candidate, other).await;
    assert!(
        refused.says(FIXED_ISSUER),
        "a different issuer is refused with the fixed issuer named"
    );

    // A random valid key cannot open the sealed data, so the start is refused.
    let wrong = Start {
        issuer: None,
        key: Key::Env(random_key()),
    };
    let refused = site.refused(Release::Candidate, wrong).await;
    assert!(refused.says(WRONG_KEY), "a wrong master key is refused");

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
    assert_at_17(&site).await;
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
    assert_at_17(&site).await;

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

// The populated scenarios. Each one starts from the same seeded prior instance, and works on copies.

#[tokio::test]
async fn sqlite_upgrade_keeps_identities() {
    upgrade_keeps_identities(Backend::Sqlite).await;
}

#[tokio::test]
async fn postgres_upgrade_keeps_identities() {
    upgrade_keeps_identities(Backend::Postgres).await;
}

/// The candidate upgrades a copy of the populated prior instance. Its tables differ only where the
/// migrations and the first start write. Every identity, key, grant and audit event survives. The same
/// copy restarts twice with the same live credentials.
async fn upgrade_keeps_identities(backend: Backend) {
    let Some((lab, seed)) = seeded(backend).await else {
        return;
    };
    let base = lab.issuer();
    let copy = lab.copy(&seed.site).await;
    let mut live = seed.population.live();

    let running = copy.start(Release::Candidate, Start::default()).await;
    let after = copy.snapshot_like(&seed.before).await;
    assert_eq!(
        seed.before.differing_tables(&after),
        ["audit_events", "clients", "signing_keys"],
        "the upgrade changes only the audit, client and key tables"
    );
    assert_eq!(
        after.rows("audit_events"),
        seed.before.rows("audit_events") + 1,
        "the first start adds one audit event"
    );
    assert_eq!(
        seed.before.lost_rows(&after, "audit_events"),
        0,
        "the upgrade loses no audit event"
    );
    assert_eq!(
        after.rows("signing_keys"),
        seed.before.rows("signing_keys") + 1,
        "the first start adds one signing key"
    );
    assert_eq!(
        seed.before.lost_rows(&after, "signing_keys"),
        0,
        "the upgrade loses no signing key"
    );
    assert_eq!(
        after.rows("clients"),
        seed.before.rows("clients"),
        "the upgrade keeps every client"
    );
    assert_eq!(
        seed.before.lost_rows(&after, "clients"),
        1,
        "the upgrade changes only the built-in command-line client"
    );
    assert!(
        running.setup_token().is_none(),
        "an upgraded instance prints no setup link"
    );
    assert_at_17(&copy).await;
    let keys = jwks(&base).await;
    assert!(
        keeps_prior_keys(&seed.jwks, &keys),
        "the upgrade publishes the prior key unchanged and one RS256 key"
    );
    seed.population.verify(&base, &mut live).await;
    running.stop().await;

    for _ in 0..2 {
        let again = copy.start(Release::Candidate, Start::default()).await;
        assert!(
            again.setup_token().is_none(),
            "a restart prints no setup link"
        );
        assert_at_17(&copy).await;
        assert!(
            jwks(&base).await == keys,
            "a restart publishes the same keys"
        );
        let signing = copy.snapshot_like(&seed.before).await;
        assert_eq!(
            signing.rows("signing_keys"),
            after.rows("signing_keys"),
            "a restart adds no signing key"
        );
        seed.population.verify(&base, &mut live).await;
        again.stop().await;
    }

    println!("\nUPGRADE-EVIDENCE {} upgrade", label(backend));
}

#[tokio::test]
async fn sqlite_interrupted_migration_recovers() {
    interrupted_migration_recovers(Backend::Sqlite).await;
}

#[tokio::test]
async fn postgres_interrupted_migration_recovers() {
    interrupted_migration_recovers(Backend::Postgres).await;
}

/// A fault at migration 15 stops the upgrade of a copy. The backend keeps what it committed, and
/// SQLite keeps nothing of the run. After the fault is removed, the prior release refuses a PostgreSQL
/// copy at 14, and the candidate finishes the copy and verifies it.
async fn interrupted_migration_recovers(backend: Backend) {
    let Some((lab, seed)) = seeded(backend).await else {
        return;
    };
    let base = lab.issuer();
    let copy = lab.copy(&seed.site).await;
    copy.block_migration(15).await;

    let refused = copy.refused(Release::Candidate, Start::default()).await;
    assert!(
        refused.says("hatid upgrade fault"),
        "the fault stops the start"
    );
    let postgres = matches!(backend, Backend::Postgres);
    let committed = if postgres { 14 } else { 12 };
    assert_eq!(
        copy.versions().await,
        (1..=committed).collect::<Vec<i64>>(),
        "the backend keeps the versions it committed before the fault"
    );
    assert_eq!(
        copy.has_table("device_grants").await,
        postgres,
        "migration 13 is kept only where the backend commits each migration"
    );
    assert_eq!(
        copy.has_column("clients", "target_client_id").await,
        postgres,
        "migration 14 is kept only where the backend commits each migration"
    );
    assert!(
        !copy.has_column("signing_keys", "activate_at").await,
        "migration 15 is never kept"
    );
    let state = copy.snapshot_like(&seed.before).await;
    let changed: &[&str] = if postgres { &["clients"] } else { &[] };
    assert_eq!(
        seed.before.differing_tables(&state),
        changed,
        "the fault leaves only the expected tables changed"
    );

    copy.unblock_migration().await;
    if postgres {
        let refusal = copy.refused(Release::Prior, Start::default()).await;
        assert!(
            refusal.says(PRIOR_REFUSES),
            "the prior release refuses a partly migrated copy"
        );
    } else {
        copy.start(Release::Prior, Start::default())
            .await
            .stop()
            .await;
    }

    let running = copy.start(Release::Candidate, Start::default()).await;
    assert_at_17(&copy).await;
    let mut live = seed.population.live();
    seed.population.verify(&base, &mut live).await;
    running.stop().await;

    println!("\nUPGRADE-EVIDENCE {} interruption", label(backend));
}

#[tokio::test]
async fn sqlite_startup_write_boundary() {
    startup_write_boundary(Backend::Sqlite).await;
}

#[tokio::test]
async fn postgres_startup_write_boundary() {
    startup_write_boundary(Backend::Postgres).await;
}

/// The refused and setup starts, each on its own copy. A start refused for its issuer writes no
/// migration. A start refused for its key writes the migrations and nothing else. `setup-link` migrates
/// without either check.
async fn startup_write_boundary(backend: Backend) {
    let Some((lab, seed)) = seeded(backend).await else {
        return;
    };
    wrong_issuer_writes_nothing(&lab, &seed, false).await;
    wrong_issuer_writes_nothing(&lab, &seed, true).await;
    wrong_key_is_refused_after_migrations(&lab, &seed).await;
    absent_key_is_refused_until_the_original_returns(&lab, &seed).await;
    setup_link_writes_only_a_token(&lab, &seed).await;

    println!("\nUPGRADE-EVIDENCE {} boundary", label(backend));
}

/// A different issuer is refused before any migration. Without the key file, the refusal still creates
/// a new key file that differs from the original.
async fn wrong_issuer_writes_nothing(lab: &Lab, seed: &Seed, without_key: bool) {
    let copy = lab.copy(&seed.site).await;
    let original = fs::read(copy.key_file()).unwrap_or_default();
    assert!(!original.is_empty(), "the copied site holds its key file");
    if without_key {
        assert!(
            fs::remove_file(copy.key_file()).is_ok(),
            "the copied key file is removed"
        );
    }

    let other = Start {
        issuer: Some(other_issuer()),
        key: Key::File,
    };
    let refused = copy.refused(Release::Candidate, other).await;
    assert!(
        refused.says(FIXED_ISSUER),
        "a different issuer is refused with the fixed issuer named"
    );
    assert_eq!(
        copy.versions().await,
        (1..=12).collect::<Vec<i64>>(),
        "a refused issuer applies no migration"
    );
    assert!(
        seed.before
            .differing_tables(&copy.snapshot().await)
            .is_empty(),
        "a refused issuer changes no table"
    );
    if without_key {
        let made = fs::read(copy.key_file()).unwrap_or_default();
        assert!(
            !made.is_empty() && made != original,
            "a refused issuer with no key file creates a new one"
        );
    }
}

/// A valid key that is not the site's is refused after the migrations reach 17. It writes no key, copy,
/// setup token or audit event. A prior start is refused afterwards, and the original key starts the
/// candidate, which then verifies.
async fn wrong_key_is_refused_after_migrations(lab: &Lab, seed: &Seed) {
    let copy = lab.copy(&seed.site).await;
    let wrong = Start {
        issuer: None,
        key: Key::Env(random_key()),
    };
    let refused = copy.refused(Release::Candidate, wrong).await;
    assert!(refused.says(WRONG_KEY), "a wrong master key is refused");
    assert_at_17(&copy).await;
    let state = copy.snapshot_like(&seed.before).await;
    assert_eq!(
        seed.before.differing_tables(&state),
        ["clients"],
        "a wrong key changes only the migrated client table"
    );

    let settled = copy.snapshot().await;
    let prior = copy.refused(Release::Prior, Start::default()).await;
    assert!(
        prior.says(PRIOR_REFUSES),
        "the prior release refuses the migrated copy"
    );
    assert!(
        settled.differing_tables(&copy.snapshot().await).is_empty(),
        "a refused prior start changes no table"
    );

    let running = copy.start(Release::Candidate, Start::default()).await;
    let mut live = seed.population.live();
    seed.population.verify(&lab.issuer(), &mut live).await;
    running.stop().await;
}

/// With the key file missing, a start creates a new key file that opens nothing, and the refusal writes
/// what a wrong key writes. The original file is then put back, and the candidate starts and verifies.
async fn absent_key_is_refused_until_the_original_returns(lab: &Lab, seed: &Seed) {
    let copy = lab.copy(&seed.site).await;
    let original = fs::read(copy.key_file()).unwrap_or_default();
    assert!(!original.is_empty(), "the copied site holds its key file");
    assert!(
        fs::remove_file(copy.key_file()).is_ok(),
        "the copied key file is removed"
    );

    let refused = copy.refused(Release::Candidate, Start::default()).await;
    assert!(
        refused.says(WRONG_KEY),
        "a missing key file is refused as a wrong key"
    );
    assert_at_17(&copy).await;
    let state = copy.snapshot_like(&seed.before).await;
    assert_eq!(
        seed.before.differing_tables(&state),
        ["clients"],
        "a missing key file changes only the migrated client table"
    );
    let made = fs::read(copy.key_file()).unwrap_or_default();
    assert!(
        !made.is_empty() && made != original,
        "a missing key file is replaced by a new one"
    );

    assert!(
        fs::write(copy.key_file(), &original).is_ok(),
        "the original key file is put back"
    );
    let running = copy.start(Release::Candidate, Start::default()).await;
    let mut live = seed.population.live();
    seed.population.verify(&lab.issuer(), &mut live).await;
    running.stop().await;
}

/// `setup-link` migrates a pending copy and writes one setup token row. It writes no audit event and no
/// signing key. It succeeds without the key file as well, because it checks neither the issuer nor the
/// key.
async fn setup_link_writes_only_a_token(lab: &Lab, seed: &Seed) {
    let copy = lab.copy(&seed.site).await;
    assert!(
        copy.setup_link(Release::Candidate).await,
        "setup-link exits 0 on a populated instance"
    );
    assert_at_17(&copy).await;
    assert_setup_link_effects(&copy, &seed.before).await;

    let keyless = lab.copy(&seed.site).await;
    assert!(
        fs::remove_file(keyless.key_file()).is_ok(),
        "the copied key file is removed"
    );
    let other = Start {
        issuer: Some(other_issuer()),
        key: Key::File,
    };
    assert!(
        keyless.setup_link_with(Release::Candidate, other).await,
        "setup-link exits 0 with a different issuer and no key file"
    );
    assert!(
        !keyless.key_file().exists(),
        "setup-link creates no master key file"
    );
    assert_at_17(&keyless).await;
    assert_setup_link_effects(&keyless, &seed.before).await;
}

/// The effects of `setup-link` on a copy of the populated prior instance, against its stopped state.
async fn assert_setup_link_effects(copy: &Site, before: &Snapshot) {
    let after = copy.snapshot_like(before).await;
    assert_eq!(
        before.differing_tables(&after),
        ["clients", "setup_tokens"],
        "setup-link changes only the migrated client table and the setup tokens"
    );
    assert_eq!(
        after.rows("audit_events"),
        before.rows("audit_events"),
        "setup-link writes no audit event"
    );
    let kept = before.rows("setup_tokens") - before.lost_rows(&after, "setup_tokens");
    assert_eq!(
        after.rows("setup_tokens") - kept,
        1,
        "setup-link adds exactly one setup token row"
    );
}

#[tokio::test]
async fn sqlite_rollback_restores_the_prior_release() {
    rollback_restores_the_prior_release(Backend::Sqlite).await;
}

#[tokio::test]
async fn postgres_rollback_restores_the_prior_release() {
    rollback_restores_the_prior_release(Backend::Postgres).await;
}

/// Restoring the backup brings back the prior release with the keys and identities it had. A grant that
/// was revoked after the backup comes back with the restore. That is a documented limit of any restore,
/// and the operator must revoke it again. The restored copy upgrades again with the same live
/// credentials.
async fn rollback_restores_the_prior_release(backend: Backend) {
    let Some((lab, seed)) = seeded(backend).await else {
        return;
    };
    let base = lab.issuer();
    let source = lab.copy(&seed.site).await;
    let backup = lab.copy(&source).await;

    // The post-backup revocation must work on the upgraded source before the restore is tested.
    let upgraded = source.start(Release::Candidate, Start::default()).await;
    seed.population
        .revoke_live_refresh(&base, &seed.population.live())
        .await;
    let mut probe = seed.population.live();
    assert!(
        !seed.population.refresh_works(&base, &mut probe).await,
        "the revocation holds on the upgraded source"
    );
    upgraded.stop().await;
    let refusal = source.refused(Release::Prior, Start::default()).await;
    assert!(
        refusal.says(PRIOR_REFUSES),
        "the prior release refuses the upgraded source"
    );

    let restored = lab.copy(&backup).await;
    let mut live = seed.population.live();
    let prior = restored.start(Release::Prior, Start::default()).await;
    assert!(
        prior.setup_token().is_none(),
        "the restored prior release prints no setup link"
    );
    assert_eq!(
        restored.versions().await,
        (1..=12).collect::<Vec<i64>>(),
        "the restored prior release has migrations 1 to 12"
    );
    assert!(
        jwks(&base).await == seed.jwks,
        "the restored prior release publishes the keys it had before the upgrade"
    );
    seed.population.verify(&base, &mut live).await;
    prior.stop().await;

    // The limit of a restore: a copy of the backup still accepts the refresh token that was revoked
    // after the backup. This is what the operator must revoke again. It is not a goal.
    let again = lab.copy(&backup).await;
    let second = again.start(Release::Prior, Start::default()).await;
    let mut revived = seed.population.live();
    assert!(
        seed.population.refresh_works(&base, &mut revived).await,
        "the restore brings back the refresh token revoked after the backup"
    );
    second.stop().await;

    let upgraded_again = restored.start(Release::Candidate, Start::default()).await;
    assert_at_17(&restored).await;
    seed.population.verify(&base, &mut live).await;
    upgraded_again.stop().await;

    println!("\nUPGRADE-EVIDENCE {} rollback", label(backend));
}

#[tokio::test]
async fn sqlite_population_verifies_twice() {
    the_population(Backend::Sqlite).await;
}

#[tokio::test]
async fn postgres_population_verifies_twice() {
    the_population(Backend::Postgres).await;
}

/// Limits high enough that the driver's own requests never meet them.
fn roomy_options() -> TestOptions {
    TestOptions {
        rate_limits: Some(RateLimits {
            ip: 1_000,
            account: 1_000,
            token_ip: 1_000,
            client: 1_000,
        }),
        ..TestOptions::default()
    }
}

/// The population driver against an in-process candidate. It runs on both backends in ordinary
/// `cargo test`, so the driver is proven without the prior binary.
async fn the_population(backend: Backend) {
    let Some(server) = TestServer::try_start_with(backend, roomy_options()).await else {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let base = server.issuer.clone();
    let population = populate(&base, &setup_token(&server)).await;
    let mut live = population.live();
    population.verify(&base, &mut live).await;
    population.verify(&base, &mut live).await;
    population.revoke_live_refresh(&base, &live).await;
    assert!(
        !population.refresh_works(&base, &mut live).await,
        "a revoked refresh token is refused"
    );
}

/// The prior release's population, as a stopped site and the checks that compare against it.
struct Seed {
    site: Site,
    population: Population,
    /// The site's tables when the prior release stopped.
    before: Snapshot,
    /// The keys `/jwks` published while the prior release ran.
    jwks: Vec<Value>,
}

/// Runs the prior release on a new site, populates it over HTTP, and stops it.
async fn seed(lab: &Lab) -> Seed {
    let site = lab.empty().await;
    let running = site.start(Release::Prior, Start::default()).await;
    let token = running
        .setup_token()
        .expect("the prior release prints a setup link on its first start");
    let population = populate(&lab.issuer(), &token).await;
    let jwks = jwks(&lab.issuer()).await;
    running.stop().await;
    let before = site.snapshot().await;
    Seed {
        site,
        population,
        before,
        jwks,
    }
}

/// The lab for `backend` and a seeded prior instance. Returns `None` after a fixed notice when
/// PostgreSQL or the prior binary is not configured.
async fn seeded(backend: Backend) -> Option<(Lab, Seed)> {
    if !postgres_configured(backend) {
        return None;
    }
    let Some(prior) = prior_binary() else {
        eprintln!(
            "skipping {}: HATID_UPGRADE_PRIOR_BIN is not set",
            label(backend)
        );
        return None;
    };
    let lab = Lab::new(backend, Some(prior));
    let seed = seed(&lab).await;
    Some((lab, seed))
}

/// Asserts that the site holds migrations 1 to 17, and nothing else.
async fn assert_at_17(site: &Site) {
    assert_eq!(
        site.versions().await,
        (1..=17).collect::<Vec<i64>>(),
        "the candidate applies migrations 1 to 17"
    );
}

/// The keys that `/jwks` publishes on `base`, in the order the server lists them.
async fn jwks(base: &Url) -> Vec<Value> {
    let url = base
        .join("jwks")
        .unwrap_or_else(|_| panic!("the issuer joins the jwks path"));
    let response = plain_client()
        .get(url)
        .send()
        .await
        .unwrap_or_else(|_| panic!("the jwks request reaches the server"));
    assert!(response.status().is_success(), "the jwks request succeeds");
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    body["keys"].as_array().cloned().unwrap_or_default()
}

/// Whether `keys` holds every key of `prior` unchanged, plus exactly one RS256 key.
fn keeps_prior_keys(prior: &[Value], keys: &[Value]) -> bool {
    prior.iter().all(|key| keys.contains(key))
        && keys.len() == prior.len() + 1
        && keys.iter().filter(|key| key["alg"] == "RS256").count() == 1
}

/// An issuer that differs from every lab's issuer, on the loopback origin.
fn other_issuer() -> Url {
    Url::parse("http://localhost:1").expect("a fixed test URL is valid")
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
