//! Proves the population driver in process, without the prior binary (issue #61, plan Task 2).
//!
//! The driver in `upgrade/population.rs` is written against a base URL, so the same code that
//! populates a real `ffe29ce` process can run against an in-process candidate here. Every case runs
//! on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set. This file is temporary. The
//! upgrade scenarios in `upgrade.rs` take these two tests over, and this file is deleted then.

#[path = "upgrade/population.rs"]
mod population;

use hatid_server::config::RateLimits;
use hatid_server::test_support::{Backend, TestOptions, TestServer, setup_token};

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

async fn the_population(backend: Backend) {
    let Some(server) = TestServer::try_start_with(backend, roomy_options()).await else {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let base = server.issuer.clone();
    let population = population::populate(&base, &setup_token(&server)).await;
    let mut live = population.live();
    population.verify(&base, &mut live).await;
    population.verify(&base, &mut live).await;
    population.revoke_live_refresh(&base, &live).await;
    assert!(
        !population.refresh_works(&base, &mut live).await,
        "a revoked refresh token is refused"
    );
}

#[tokio::test]
async fn sqlite_population_verifies_twice() {
    the_population(Backend::Sqlite).await;
}

#[tokio::test]
async fn postgres_population_verifies_twice() {
    the_population(Backend::Postgres).await;
}
