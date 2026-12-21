//! Browser authentication rate limits over HTTP, on both stores. Limits are exact per fixed window,
//! count malformed and refused attempts, and never spend a one-use ceremony or link when they refuse.
//! A refusal is 429 with a positive whole-second `Retry-After`, `Cache-Control: no-store`, and a
//! fixed body that names neither the account nor the limit. Tests run on a controlled clock, so a
//! window ends on demand, with low limits so the boundary takes a few requests.
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

#[expect(
    dead_code,
    reason = "the shared harness has a start helper this suite does not use"
)]
mod common;

use std::net::IpAddr;

use common::*;
use hatid::UserId;
use hatid_server::client_ip::Cidr;
use hatid_server::config::RateLimits;
use hatid_server::enrollment::{new_enrollment, new_reset, new_token};
use hatid_server::store::{AuditEvent, NewUser};
use reqwest::StatusCode;
use reqwest::header::{CACHE_CONTROL, CONTENT_TYPE, ORIGIN, RETRY_AFTER, SET_COOKIE};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio::task::JoinSet;

/// The fixed refusal text. Asserted exactly, so no account, limit or scope can leak into it.
const FIXED_REFUSAL: &str = "Too many attempts. Wait before trying again.";
/// The length of the fixed window every charge uses.
const WINDOW: Duration = Duration::minutes(15);
/// The same window in seconds, for `Retry-After` checks.
const WINDOW_SECONDS: u64 = 15 * 60;
/// The forwarded-for header a reverse proxy sets.
const X_FORWARDED_FOR: &str = "x-forwarded-for";

/// Limits with `ip` and `account` set. The token limits keep their production defaults.
fn limits(ip: u32, account: u32) -> RateLimits {
    RateLimits {
        ip,
        account,
        ..RateLimits::default()
    }
}

/// A clock that starts now. Windows are relative to it, so any start works.
fn clock() -> ManualClock {
    ManualClock::starting_at(OffsetDateTime::now_utc())
}

/// A server on `clock` with the given limits.
async fn start(backend: Backend, limits: RateLimits, clock: &ManualClock) -> Option<TestServer> {
    let server = TestServer::try_start_with(
        backend,
        TestOptions {
            rate_limits: Some(limits),
            rate_clock: Some(clock.clock()),
            ..TestOptions::default()
        },
    )
    .await;
    if server.is_none() {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
    }
    server
}

/// One response to a browser POST: what the limiter sets and what the body says.
struct Reply {
    status: StatusCode,
    retry_after: Option<String>,
    cache_control: Option<String>,
    set_cookie: bool,
    text: String,
}

impl Reply {
    /// The `Retry-After` value, when it is whole seconds.
    fn retry_seconds(&self) -> Option<u64> {
        self.retry_after.as_deref()?.parse().ok()
    }

    /// The body as JSON. Panics when the body is not JSON, which a browser route never sends.
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).expect("the body is JSON")
    }

    /// Asserts a refusal: 429, a positive whole-second `Retry-After`, `no-store`, and the fixed
    /// body that names no account, limit, token or credential.
    fn assert_refused(&self, context: &str) {
        assert_eq!(
            self.status,
            StatusCode::TOO_MANY_REQUESTS,
            "{context}: {}",
            self.text
        );
        let seconds = self
            .retry_seconds()
            .unwrap_or_else(|| panic!("{context}: Retry-After is whole seconds"));
        assert!(seconds >= 1, "{context}: Retry-After is positive");
        assert_eq!(self.cache_control.as_deref(), Some("no-store"), "{context}");
        assert!(!self.set_cookie, "{context}: a refusal sets no cookie");
        assert_eq!(
            self.json(),
            json!({ "error": FIXED_REFUSAL }),
            "{context}: the body is the fixed refusal"
        );
    }
}

/// Reads the parts of a response that the tests check.
async fn reply_of(response: reqwest::Response) -> Reply {
    let header = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let retry_after = header(RETRY_AFTER);
    let cache_control = header(CACHE_CONTROL);
    let set_cookie = response.headers().contains_key(SET_COOKIE);
    let status = response.status();
    let text = response.text().await.expect("read the body");
    Reply {
        status,
        retry_after,
        cache_control,
        set_cookie,
        text,
    }
}

/// Posts raw `body` text, so a test can send malformed JSON as well as valid JSON.
async fn send_raw(client: &reqwest::Client, server: &TestServer, path: &str, body: &str) -> Reply {
    let response = client
        .post(server.base.join(path).expect("request path"))
        .header(CONTENT_TYPE, "application/json")
        .body(body.to_owned())
        .send()
        .await
        .expect("send the request");
    reply_of(response).await
}

/// Posts a JSON value.
async fn send(client: &reqwest::Client, server: &TestServer, path: &str, value: &Value) -> Reply {
    send_raw(client, server, path, &value.to_string()).await
}

/// A sign-in start. It is charged to the client address only.
async fn signin_start(client: &reqwest::Client, server: &TestServer) -> Reply {
    send(
        client,
        server,
        "/signin/passkey/start",
        &json!({ "return_to": "/" }),
    )
    .await
}

/// A sign-in start from a client that claims `forwarded` in `X-Forwarded-For`.
async fn signin_start_forwarded(
    client: &reqwest::Client,
    server: &TestServer,
    forwarded: &str,
) -> Reply {
    let response = client
        .post(
            server
                .base
                .join("signin/passkey/start")
                .expect("request path"),
        )
        .header(CONTENT_TYPE, "application/json")
        .header(X_FORWARDED_FOR, forwarded)
        .body(json!({ "return_to": "/" }).to_string())
        .send()
        .await
        .expect("send the request");
    reply_of(response).await
}

/// A user with no passkey yet, created in the store.
async fn bare_user(server: &TestServer, name: &str) -> UserId {
    server
        .app_state
        .store
        .create_user(
            &server.app_state.tenant.id,
            NewUser {
                username: name.to_owned(),
                email: None,
                email_verified: false,
                display_name: Some(name.to_owned()),
            },
        )
        .await
        .expect("create the user")
        .id
}

/// A user with one passkey, enrolled directly. Returns the user's ID and the passkey.
async fn user_with_passkey(server: &TestServer, name: &str) -> (UserId, TestPasskey) {
    let user = bare_user(server, name).await;
    let passkey = enroll_user_passkey(server, user.clone()).await;
    (user, passkey)
}

/// Stores an enrollment link for `user` and returns its token.
async fn issue_enrollment(server: &TestServer, user: &UserId) -> String {
    let token = new_token();
    server
        .app_state
        .store
        .issue_enrollment(
            &server.app_state.tenant.id,
            user,
            new_enrollment(&token),
            AuditEvent {
                actor: None,
                action: "user.enrollment.issue".to_owned(),
                detail: json!({ "user_id": user.0.to_string() }),
            },
        )
        .await
        .expect("issue the enrollment link");
    token
}

/// Stores a reset link for `user` and returns its token.
async fn issue_reset(server: &TestServer, user: &UserId) -> String {
    let token = new_token();
    server
        .app_state
        .store
        .issue_reset(
            &server.app_state.tenant.id,
            user,
            new_reset(&token),
            AuditEvent {
                actor: None,
                action: "user.reset.issue".to_owned(),
                detail: json!({ "user_id": user.0.to_string() }),
            },
        )
        .await
        .expect("issue the reset link");
    token
}

/// The two link flows. Both run the same limiter path on their start and finish routes.
#[derive(Clone, Copy, Debug)]
enum Flow {
    Enroll,
    Reset,
}

impl Flow {
    fn start_path(self) -> &'static str {
        match self {
            Flow::Enroll => "/enroll/passkey/start",
            Flow::Reset => "/reset/passkey/start",
        }
    }

    fn finish_path(self) -> &'static str {
        match self {
            Flow::Enroll => "/enroll/passkey/finish",
            Flow::Reset => "/reset/passkey/finish",
        }
    }

    async fn issue(self, server: &TestServer, user: &UserId) -> String {
        match self {
            Flow::Enroll => issue_enrollment(server, user).await,
            Flow::Reset => issue_reset(server, user).await,
        }
    }
}

/// Starts a link ceremony for `token`.
async fn link_start(
    client: &reqwest::Client,
    server: &TestServer,
    flow: Flow,
    token: &str,
) -> Reply {
    send(
        client,
        server,
        flow.start_path(),
        &json!({ "token": token }),
    )
    .await
}

async fn ip_limit_is_exact_and_counts_malformed_requests(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(3, 20), &clock).await else {
        return;
    };
    let client = plain_client();
    for attempt in 1..=3 {
        let reply = send_raw(&client, &server, "/signin/passkey/finish", "{").await;
        assert_ne!(
            reply.status,
            StatusCode::TOO_MANY_REQUESTS,
            "malformed attempt {attempt} is under the limit"
        );
    }
    // The fourth is malformed too. It is refused before its body is read, not answered as a bad request.
    let refused = send_raw(&client, &server, "/signin/passkey/finish", "{").await;
    refused.assert_refused("the fourth malformed attempt");
    assert_eq!(refused.retry_seconds(), Some(WINDOW_SECONDS));
    assert!(!refused.set_cookie);

    // A valid request from the same address is refused too: the budget is per address, not per route.
    signin_start(&client, &server)
        .await
        .assert_refused("a valid start from the same address");
}

async fn window_expiry_reallows_exactly_at_the_window_end(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(1, 20), &clock).await else {
        return;
    };
    let client = plain_client();
    assert_eq!(signin_start(&client, &server).await.status, StatusCode::OK);

    signin_start(&client, &server)
        .await
        .assert_refused("the second attempt in the window");
    assert_eq!(
        signin_start(&client, &server).await.retry_seconds(),
        Some(WINDOW_SECONDS),
        "Retry-After is the time to the window end"
    );

    clock.advance(Duration::seconds(100));
    let refused = signin_start(&client, &server).await;
    refused.assert_refused("100 seconds into the window");
    assert_eq!(refused.retry_seconds(), Some(WINDOW_SECONDS - 100));

    clock.advance(Duration::seconds(799));
    let refused = signin_start(&client, &server).await;
    refused.assert_refused("one second before the window end");
    assert_eq!(
        refused.retry_seconds(),
        Some(1),
        "a partial second rounds up"
    );

    clock.advance(Duration::seconds(1));
    assert_eq!(
        signin_start(&client, &server).await.status,
        StatusCode::OK,
        "the window has ended, so the address may try again"
    );
    // The new window starts at that attempt: the budget is full again, and it is spent in one.
    signin_start(&client, &server)
        .await
        .assert_refused("the first refusal of the new window");
}

async fn addresses_have_independent_budgets(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(1, 20), &clock).await else {
        return;
    };
    // The loopback range is 127.0.0.0/8 on Linux, so each source address is a separate client.
    let port = server.base.port().expect("the test server has a port");
    let url = format!("http://127.0.0.1:{port}/signin/passkey/start");
    let from = |last: u8| {
        reqwest::Client::builder()
            .local_address(IpAddr::from([127, 0, 0, last]))
            .build()
            .expect("build an HTTP client")
    };
    let send_from = |client: reqwest::Client| {
        let url = url.clone();
        async move {
            let response = client
                .post(url)
                .json(&json!({ "return_to": "/" }))
                .send()
                .await
                .expect("send the request");
            reply_of(response).await
        }
    };
    assert_eq!(send_from(from(2)).await.status, StatusCode::OK);
    assert_eq!(send_from(from(3)).await.status, StatusCode::OK);
    send_from(from(2))
        .await
        .assert_refused("address 127.0.0.2 again");
    send_from(from(3))
        .await
        .assert_refused("address 127.0.0.3 again");
}

async fn untrusted_forwarded_for_never_moves_the_budget(backend: Backend) {
    let clock = clock();
    // No trusted proxies: the peer is the client, whatever the header says.
    let Some(server) = start(backend, limits(2, 20), &clock).await else {
        return;
    };
    let client = plain_client();
    assert_eq!(
        signin_start_forwarded(&client, &server, "203.0.113.1")
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        signin_start_forwarded(&client, &server, "203.0.113.2")
            .await
            .status,
        StatusCode::OK
    );
    signin_start_forwarded(&client, &server, "203.0.113.3")
        .await
        .assert_refused("a third forged client on the same peer");
}

async fn trusted_proxy_walks_the_chain_and_counts_ipv6_by_slash_64(backend: Backend) {
    let clock = clock();
    let Some(server) = TestServer::try_start_with(
        backend,
        TestOptions {
            rate_limits: Some(limits(1, 20)),
            rate_clock: Some(clock.clock()),
            trusted_proxies: vec![Cidr::parse("127.0.0.0/8").expect("a test range")],
        },
    )
    .await
    else {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let client = plain_client();
    // Each forwarded client is its own budget.
    assert_eq!(
        signin_start_forwarded(&client, &server, "203.0.113.1")
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        signin_start_forwarded(&client, &server, "203.0.113.2")
            .await
            .status,
        StatusCode::OK
    );
    // The client is the rightmost untrusted hop. A value the client prepends never changes it.
    assert_eq!(
        signin_start_forwarded(&client, &server, "9.9.9.9, 203.0.113.50")
            .await
            .status,
        StatusCode::OK
    );
    signin_start_forwarded(&client, &server, "8.8.8.8, 203.0.113.50")
        .await
        .assert_refused("the same client with a different prepended address");
    // An IPv6 client is keyed by its /64, so two addresses in one /64 share a budget.
    assert_eq!(
        signin_start_forwarded(&client, &server, "2001:db8:1:2::5")
            .await
            .status,
        StatusCode::OK
    );
    signin_start_forwarded(&client, &server, "2001:db8:1:2:ffff::9")
        .await
        .assert_refused("another address in the same /64");
}

async fn concurrent_attempts_share_one_exact_budget(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(3, 20), &clock).await else {
        return;
    };
    let url = server
        .base
        .join("signin/passkey/start")
        .expect("request path");
    let client = plain_client();
    let mut tasks = JoinSet::new();
    for _ in 0..8 {
        let client = client.clone();
        let url = url.clone();
        tasks.spawn(async move {
            client
                .post(url)
                .json(&json!({ "return_to": "/" }))
                .send()
                .await
                .expect("send the request")
                .status()
        });
    }
    let (mut admitted, mut refused) = (0, 0);
    while let Some(status) = tasks.join_next().await {
        match status.expect("the request task finishes") {
            StatusCode::OK => admitted += 1,
            StatusCode::TOO_MANY_REQUESTS => refused += 1,
            other => panic!("an unexpected status {other}"),
        }
    }
    assert_eq!((admitted, refused), (3, 5), "exactly the limit is admitted");
}

async fn setup_start_is_limited_by_address_alone(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(2, 20), &clock).await else {
        return;
    };
    let client = plain_client();
    let body = json!({ "token": "not-the-setup-token", "username": "nobody" });
    for attempt in 1..=2 {
        let reply = send(&client, &server, "/setup/passkey/start", &body).await;
        assert_eq!(
            reply.status,
            StatusCode::GONE,
            "attempt {attempt} is answered as an unknown link, not limited"
        );
    }
    send(&client, &server, "/setup/passkey/start", &body)
        .await
        .assert_refused("the third setup attempt from one address");
}

async fn known_and_unknown_accounts_share_one_threshold(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(100, 2), &clock).await else {
        return;
    };
    let client = plain_client();
    let carol = bare_user(&server, "carol").await;
    let carols_link = issue_enrollment(&server, &carol).await;
    let unknown_link = new_token();

    for attempt in 1..=2 {
        let known = link_start(&client, &server, Flow::Enroll, &carols_link).await;
        assert_eq!(
            known.status,
            StatusCode::OK,
            "known link, attempt {attempt}"
        );
        let unknown = link_start(&client, &server, Flow::Enroll, &unknown_link).await;
        assert_eq!(
            unknown.status,
            StatusCode::GONE,
            "unknown link, attempt {attempt} is unthrottled"
        );
    }

    let refused_known = link_start(&client, &server, Flow::Enroll, &carols_link).await;
    refused_known.assert_refused("the third known-account attempt");
    let refused_unknown = link_start(&client, &server, Flow::Enroll, &unknown_link).await;
    refused_unknown.assert_refused("the third unknown-link attempt");
    assert_eq!(
        refused_known.text, refused_unknown.text,
        "a refusal does not show whether the account exists"
    );
    assert!(
        !refused_known.text.contains("carol"),
        "the refusal names no account"
    );

    // Another account has its own budget and is not blocked by carol's.
    let dave = bare_user(&server, "dave").await;
    let daves_link = issue_enrollment(&server, &dave).await;
    assert_eq!(
        link_start(&client, &server, Flow::Enroll, &daves_link)
            .await
            .status,
        StatusCode::OK,
        "a different account is not blocked"
    );
}

async fn link_finish_refusal_keeps_the_ceremony_and_the_link(backend: Backend, flow: Flow) {
    let clock = clock();
    let Some(server) = start(backend, limits(100, 2), &clock).await else {
        return;
    };
    let client = plain_client();
    // An enrollment is for a user with no passkey yet. A recovery replaces the passkeys of a user who has one.
    let user = match flow {
        Flow::Enroll => bare_user(&server, "frank").await,
        Flow::Reset => user_with_passkey(&server, "frank").await.0,
    };
    let token = flow.issue(&server, &user).await;

    // Two starts use the account's budget. Each start creates a ceremony and leaves the link alone.
    assert_eq!(
        link_start(&client, &server, flow, &token).await.status,
        StatusCode::OK
    );
    let started = link_start(&client, &server, flow, &token).await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.text);
    let started = started.json();
    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.base, &started["options"]);
    let finish = json!({
        "token": token,
        "ceremony_id": started["ceremony_id"],
        "credential": credential,
    });

    // The finish is the third charge, so it is refused before the ceremony is taken or the link spent.
    send(&client, &server, flow.finish_path(), &finish)
        .await
        .assert_refused("the finish over the limit");

    clock.advance(WINDOW);
    let finished = send(&client, &server, flow.finish_path(), &finish).await;
    assert_eq!(
        finished.status,
        StatusCode::OK,
        "the same ceremony and link still complete: {}",
        finished.text
    );
    assert_eq!(
        link_start(&client, &server, flow, &token).await.status,
        StatusCode::GONE,
        "the link is spent by the completed registration"
    );
}

async fn enroll_finish_refusal_keeps_the_ceremony_and_the_link(backend: Backend) {
    link_finish_refusal_keeps_the_ceremony_and_the_link(backend, Flow::Enroll).await;
}

async fn reset_finish_refusal_keeps_the_ceremony_and_the_link(backend: Backend) {
    link_finish_refusal_keeps_the_ceremony_and_the_link(backend, Flow::Reset).await;
}

async fn signin_finish_refusal_keeps_the_ceremony_and_mints_no_session(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(100, 1), &clock).await else {
        return;
    };
    let client = plain_client();
    let (_erin, mut passkey) = user_with_passkey(&server, "erin").await;

    // The first sign-in is the account's one charge in the window.
    let first = signin_attempt(&server, &mut passkey, "/", UserHandle::Owner).await;
    assert_eq!(first.1, StatusCode::OK, "the first sign-in: {}", first.2);

    let started = signin_start(&client, &server).await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.text);
    let started = started.json();
    let assertion = passkey.sign_in(&server.base, &started["options"], UserHandle::Owner);
    let finish = json!({
        "ceremony_id": started["ceremony_id"],
        "credential": assertion,
    });
    let refused = send(&client, &server, "/signin/passkey/finish", &finish).await;
    refused.assert_refused("the second sign-in for the account");
    assert!(
        !refused.set_cookie,
        "a refused sign-in sets no session cookie"
    );

    clock.advance(WINDOW);
    let finished = send(&client, &server, "/signin/passkey/finish", &finish).await;
    assert_eq!(
        finished.status,
        StatusCode::OK,
        "the same ceremony signs in once the window ends: {}",
        finished.text
    );
    assert!(finished.set_cookie, "the sign-in sets its session cookie");
}

async fn account_registration_is_charged_to_the_session_user(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(100, 2), &clock).await else {
        return;
    };
    let origin = server.base.origin().ascii_serialization();
    let (alice, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let add = |browser: &reqwest::Client| {
        browser
            .post(server.base.join("account/passkeys/start").expect("path"))
            .header(ORIGIN, origin.clone())
            .json(&json!({ "name": "Work laptop" }))
            .send()
    };
    assert_eq!(
        reply_of(add(&alice).await.expect("send")).await.status,
        StatusCode::OK
    );
    assert_eq!(
        reply_of(add(&alice).await.expect("send")).await.status,
        StatusCode::OK
    );
    reply_of(add(&alice).await.expect("send"))
        .await
        .assert_refused("the third registration start for alice");

    // Another signed-in user has a separate budget.
    let (_bob, mut bob_passkey) = user_with_passkey(&server, "bob").await;
    let bob = signin(&server, &mut bob_passkey).await;
    assert_eq!(
        reply_of(add(&bob).await.expect("send")).await.status,
        StatusCode::OK,
        "bob's registration is not blocked by alice's"
    );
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
    ip_limit_is_exact_and_counts_malformed_requests,
    window_expiry_reallows_exactly_at_the_window_end,
    addresses_have_independent_budgets,
    untrusted_forwarded_for_never_moves_the_budget,
    trusted_proxy_walks_the_chain_and_counts_ipv6_by_slash_64,
    concurrent_attempts_share_one_exact_budget,
    setup_start_is_limited_by_address_alone,
    known_and_unknown_accounts_share_one_threshold,
    enroll_finish_refusal_keeps_the_ceremony_and_the_link,
    reset_finish_refusal_keeps_the_ceremony_and_the_link,
    signin_finish_refusal_keeps_the_ceremony_and_mints_no_session,
    account_registration_is_charged_to_the_session_user,
);
