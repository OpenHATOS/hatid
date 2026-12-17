//! Shared helpers for the integration tests. The helpers live in the crate behind the
//! `test-support` feature, which the crate's own dev-dependency enables.

pub use hatid_server::test_support::*;

/// Starts a server on `backend`. PostgreSQL is skipped, with a printed notice, when
/// `HATID_TEST_POSTGRES_URL` is unset, so the returned value is `None` for it.
pub async fn start_or_skip(backend: Backend) -> Option<TestServer> {
    let server = TestServer::try_start(backend).await;
    if server.is_none() {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
    }
    server
}
