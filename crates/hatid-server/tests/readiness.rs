//! Readiness: `/readyz` runs one bounded liveness query on the live database and answers 200 or 503
//! with `Cache-Control: no-store`. `/healthz` stays independent of the store. Every case runs on
//! SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use std::time::{Duration, Instant};

use common::*;
use hatid_server::config::RateLimits;
use hatid_server::web::READY_BUDGET;
use reqwest::StatusCode;

fn cache_control(response: &reqwest::Response) -> Option<&str> {
    response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
}

async fn readyz_is_ready_and_uncached(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let response = plain_client()
        .get(server.base.join("/readyz").expect("readyz path"))
        .send()
        .await
        .expect("request the readiness probe");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(cache_control(&response), Some("no-store"));
    let body = response.text().await.expect("read body");
    assert_eq!(body, "ready");
}

async fn readyz_refuses_when_the_pool_is_closed(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    server.close_database_for_tests().await;

    let response = plain_client()
        .get(server.base.join("/readyz").expect("readyz path"))
        .send()
        .await
        .expect("request the readiness probe");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(cache_control(&response), Some("no-store"));
    let body = response.text().await.expect("read body");
    assert_eq!(body, "not ready");

    // Liveness does not read the store, so it still answers.
    let health = plain_client()
        .get(server.base.join("/healthz").expect("healthz path"))
        .send()
        .await
        .expect("request the liveness probe");
    assert_eq!(health.status(), StatusCode::OK);
}

async fn readyz_gives_up_within_its_budget_when_every_connection_is_held(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    server.hold_every_connection_for_tests().await;

    let started = Instant::now();
    let response = plain_client()
        .get(server.base.join("/readyz").expect("readyz path"))
        .send()
        .await
        .expect("request the readiness probe");
    let elapsed = started.elapsed();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(cache_control(&response), Some("no-store"));
    // The probe waited for a connection until the budget ran out. A fast refusal would mean the
    // timeout branch was never exercised.
    assert!(elapsed >= READY_BUDGET, "answered after {elapsed:?}");
    assert!(
        elapsed < READY_BUDGET + Duration::from_secs(10),
        "answered after {elapsed:?}, far past the {READY_BUDGET:?} budget"
    );
}

async fn readyz_is_not_rate_limited_or_recorded(backend: Backend) {
    let options = TestOptions {
        rate_limits: Some(RateLimits {
            ip: 1,
            account: 1,
            token_ip: 1,
            client: 1,
        }),
        ..TestOptions::default()
    };
    let Some(server) = TestServer::try_start_with(backend, options).await else {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let client = plain_client();
    for attempt in 0..5 {
        let response = client
            .get(server.base.join("/readyz").expect("readyz path"))
            .send()
            .await
            .expect("request the readiness probe");
        assert_eq!(response.status(), StatusCode::OK, "attempt {attempt}");
    }
    assert!(
        server.rate_limit_keys().await.is_empty(),
        "a readiness probe must not charge any rate-limit bucket"
    );
}

async fn readyz_recovers_when_the_held_connections_are_released(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let client = plain_client();
    let readyz = server.base.join("/readyz").expect("readyz path");
    server.hold_every_connection_for_tests().await;
    let held = client
        .get(readyz.clone())
        .send()
        .await
        .expect("request the readiness probe");
    assert_eq!(held.status(), StatusCode::SERVICE_UNAVAILABLE);

    server.release_database_for_tests().await;
    let recovered = client
        .get(readyz)
        .send()
        .await
        .expect("request the readiness probe");
    assert_eq!(recovered.status(), StatusCode::OK);
    assert_eq!(cache_control(&recovered), Some("no-store"));
}

macro_rules! on_both_backends {
    ($($case:ident),+ $(,)?) => {
        mod sqlite {
            use super::*;
            $(
                #[tokio::test]
                async fn $case() {
                    super::$case(Backend::Sqlite).await;
                }
            )+
        }

        mod postgres {
            use super::*;
            $(
                #[tokio::test]
                async fn $case() {
                    super::$case(Backend::Postgres).await;
                }
            )+
        }
    };
}

on_both_backends!(
    readyz_is_ready_and_uncached,
    readyz_refuses_when_the_pool_is_closed,
    readyz_gives_up_within_its_budget_when_every_connection_is_held,
    readyz_is_not_rate_limited_or_recorded,
    readyz_recovers_when_the_held_connections_are_released,
);
