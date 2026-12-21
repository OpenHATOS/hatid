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
use hatid::{CLI_CLIENT_ID, UserId};
use hatid_server::client_ip::Cidr;
use hatid_server::config::RateLimits;
use hatid_server::enrollment::{new_enrollment, new_reset, new_token};
use hatid_server::store::{AuditEvent, NewUser};
use reqwest::StatusCode;
use reqwest::header::{CACHE_CONTROL, CONTENT_TYPE, ORIGIN, RETRY_AFTER, SET_COOKIE};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio::task::JoinSet;
use uuid::Uuid;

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
        assert!(
            self.status == StatusCode::TOO_MANY_REQUESTS,
            "{context}: the refusal is 429"
        );
        let seconds = self
            .retry_seconds()
            .unwrap_or_else(|| panic!("{context}: Retry-After is whole seconds"));
        assert!(seconds >= 1, "{context}: Retry-After is positive");
        assert_eq!(self.cache_control.as_deref(), Some("no-store"), "{context}");
        assert!(!self.set_cookie, "{context}: a refusal sets no cookie");
        assert!(
            self.json() == json!({ "error": FIXED_REFUSAL }),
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
    assert!(
        refused_known.text == refused_unknown.text,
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
    assert!(
        started.status == StatusCode::OK,
        "the first link start is admitted"
    );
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
    assert!(
        finished.status == StatusCode::OK,
        "the same ceremony and link still complete"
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
    assert!(first.1 == StatusCode::OK, "the first sign-in succeeds");

    let started = signin_start(&client, &server).await;
    assert!(
        started.status == StatusCode::OK,
        "the sign-in start is admitted"
    );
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
    assert!(
        finished.status == StatusCode::OK,
        "the same ceremony signs in once the window ends"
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

/// The generic 500 text. A failed charge answers with exactly this, never with the store's message.
const INTERNAL_MESSAGE: &str = "The server could not finish this request. Try again.";

/// Asserts a fail-closed answer: 500 with the generic body, `no-store`, and no cookie.
fn assert_failed_closed(reply: &Reply, context: &str) {
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR, "{context}");
    assert_eq!(
        reply.cache_control.as_deref(),
        Some("no-store"),
        "{context}"
    );
    assert!(!reply.set_cookie, "{context}: no cookie is set");
    assert!(
        reply.json() == json!({ "error": INTERNAL_MESSAGE }),
        "{context}: the body is the generic failure"
    );
}

/// The number of audit rows, so a test can show a refusal wrote none.
async fn audit_count(server: &TestServer) -> usize {
    server
        .app_state
        .store
        .list_audit(&server.app_state.tenant.id)
        .await
        .expect("list the audit log")
        .len()
}

/// The number of passkeys stored, for the same reason.
async fn passkey_count(server: &TestServer) -> usize {
    server
        .app_state
        .store
        .all_passkeys(&server.app_state.tenant.id)
        .await
        .expect("list the passkeys")
        .len()
}

/// A passkey the server never stores. Its enrollment ceremony is started and the credential is
/// made on the authenticator, but nothing is finished, so the server does not know the credential.
/// Returns the passkey, its credential ID as the browser reports it, and the link token used.
async fn unstored_passkey(server: &TestServer, name: &str) -> (TestPasskey, String, String) {
    let user = bare_user(server, name).await;
    let token = issue_enrollment(server, &user).await;
    let started = link_start(&plain_client(), server, Flow::Enroll, &token).await;
    assert!(
        started.status == StatusCode::OK,
        "the enrollment start is admitted"
    );
    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.base, &started.json()["options"]);
    let id = credential["id"].as_str().expect("a credential has an ID");
    (passkey, id.to_owned(), token)
}

/// A full sign-in from `passkey` through the browser routes. Returns the finish reply.
async fn signin_reply(
    client: &reqwest::Client,
    server: &TestServer,
    passkey: &mut TestPasskey,
) -> Reply {
    let started = signin_start(client, server).await;
    assert!(
        started.status == StatusCode::OK,
        "the sign-in start is admitted"
    );
    let started = started.json();
    let assertion = passkey.sign_in(&server.base, &started["options"], UserHandle::Owner);
    send(
        client,
        server,
        "/signin/passkey/finish",
        &json!({ "ceremony_id": started["ceremony_id"], "credential": assertion }),
    )
    .await
}

/// A passkey registration start from a signed-in browser, with `origin` as its Origin header.
async fn account_add_start(browser: &reqwest::Client, server: &TestServer, origin: &str) -> Reply {
    let response = browser
        .post(server.base.join("account/passkeys/start").expect("path"))
        .header(ORIGIN, origin)
        .json(&json!({ "name": "Work laptop" }))
        .send()
        .await
        .expect("send the request");
    reply_of(response).await
}

/// A passkey registration finish from a signed-in browser, with `origin` as its Origin header.
async fn account_add_finish(
    browser: &reqwest::Client,
    server: &TestServer,
    origin: &str,
    ceremony_id: &Value,
    credential: &Value,
) -> Reply {
    let response = browser
        .post(server.base.join("account/passkeys/finish").expect("path"))
        .header(ORIGIN, origin)
        .json(&json!({
            "ceremony_id": ceremony_id,
            "credential": credential,
            "name": "Work laptop",
        }))
        .send()
        .await
        .expect("send the request");
    reply_of(response).await
}

/// A form post from a client with no cookies, for the token endpoint.
async fn post_form(server: &TestServer, path: &str, pairs: &[(&str, &str)]) -> Reply {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let response = plain_client()
        .post(server.base.join(path).expect("request path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("send the request");
    reply_of(response).await
}

async fn setup_finish_refusal_keeps_the_ceremony_and_the_token(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(2, 20), &clock).await else {
        return;
    };
    let client = plain_client();
    let token = setup_token(&server);
    let started = send(
        &client,
        &server,
        "/setup/passkey/start",
        &json!({ "token": token, "username": "amelia", "display_name": "Amelia" }),
    )
    .await;
    assert!(
        started.status == StatusCode::OK,
        "the setup start is admitted"
    );
    let started = started.json();
    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.base, &started["options"]);
    let finish = json!({
        "token": token,
        "ceremony_id": started["ceremony_id"],
        "credential": credential,
    });

    // The start is the first charge. A malformed finish is the second: the gate counts it before
    // the body is read, so it is refused on the same budget as a well-formed one.
    send_raw(&client, &server, "/setup/passkey/finish", "{").await;
    let (passkeys, audit) = (passkey_count(&server).await, audit_count(&server).await);
    send(&client, &server, "/setup/passkey/finish", &finish)
        .await
        .assert_refused("the setup finish over the limit");
    assert_eq!(
        passkey_count(&server).await,
        passkeys,
        "no passkey is stored"
    );
    assert_eq!(audit_count(&server).await, audit, "no audit row is written");
    assert!(
        server
            .app_state
            .store
            .list_users(&server.app_state.tenant.id)
            .await
            .expect("list the users")
            .is_empty(),
        "no administrator is created by the refused finish"
    );

    clock.advance(WINDOW);
    let finished = send(&client, &server, "/setup/passkey/finish", &finish).await;
    assert!(
        finished.status == StatusCode::OK,
        "the same ceremony and setup token complete once the window ends"
    );
    assert!(
        finished.json()["redirect"] == "/",
        "the setup redirects home"
    );
    assert_eq!(passkey_count(&server).await, passkeys + 1);
}

async fn setup_finish_charge_failure_fails_closed_and_keeps_the_ceremony(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(100, 20), &clock).await else {
        return;
    };
    let client = plain_client();
    let token = setup_token(&server);
    let started = send(
        &client,
        &server,
        "/setup/passkey/start",
        &json!({ "token": token, "username": "amelia", "display_name": "Amelia" }),
    )
    .await;
    assert!(
        started.status == StatusCode::OK,
        "the setup start is admitted"
    );
    let started = started.json();
    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.base, &started["options"]);
    let finish = json!({
        "token": token,
        "ceremony_id": started["ceremony_id"],
        "credential": credential,
    });

    server
        .inject_rate_limit_fault(RateFault::Charge { scope: Some("ip") })
        .await;
    let failed = send(&client, &server, "/setup/passkey/finish", &finish).await;
    assert_failed_closed(&failed, "the setup finish while its charge fails");
    assert_eq!(passkey_count(&server).await, 0, "no passkey is stored");
    server.clear_rate_limit_faults().await;

    let finished = send(&client, &server, "/setup/passkey/finish", &finish).await;
    assert!(
        finished.status == StatusCode::OK,
        "the same ceremony and token still complete after the charge recovers"
    );
}

async fn account_add_finish_refusal_keeps_the_ceremony_and_checks_origin_first(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(100, 2), &clock).await else {
        return;
    };
    let origin = server.base.origin().ascii_serialization();
    let (alice, _admin) = register_admin_with_passkey(&server, "alice").await;

    // The first start is charge one. A finish with a foreign Origin is refused before it is charged,
    // so the second start below still fits in the budget of two.
    let first = account_add_start(&alice, &server, &origin).await;
    assert!(
        first.status == StatusCode::OK,
        "the first start is admitted"
    );
    let first = first.json();
    let mut unused = TestPasskey::resident();
    let unused_credential = unused.register(&server.base, &first["options"]);
    let foreign = account_add_finish(
        &alice,
        &server,
        "https://elsewhere.invalid",
        &first["ceremony_id"],
        &unused_credential,
    )
    .await;
    assert!(
        foreign.status != StatusCode::OK,
        "the foreign-Origin finish is refused"
    );
    assert_ne!(
        foreign.status,
        StatusCode::TOO_MANY_REQUESTS,
        "a foreign Origin is refused before the account is charged"
    );

    let second = account_add_start(&alice, &server, &origin).await;
    assert!(
        second.status == StatusCode::OK,
        "the second start is still inside the budget"
    );
    let second = second.json();
    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.base, &second["options"]);
    let (passkeys, audit) = (passkey_count(&server).await, audit_count(&server).await);

    // The third charge is the finish, refused before its ceremony is taken.
    account_add_finish(
        &alice,
        &server,
        &origin,
        &second["ceremony_id"],
        &credential,
    )
    .await
    .assert_refused("the registration finish over the limit");
    assert_eq!(
        passkey_count(&server).await,
        passkeys,
        "no passkey is added"
    );
    assert_eq!(audit_count(&server).await, audit, "no audit row is written");

    clock.advance(WINDOW);
    let finished = account_add_finish(
        &alice,
        &server,
        &origin,
        &second["ceremony_id"],
        &credential,
    )
    .await;
    assert!(
        finished.status == StatusCode::OK,
        "the same ceremony completes once the window ends"
    );
    assert_eq!(passkey_count(&server).await, passkeys + 1);
}

async fn account_charge_failure_fails_closed_and_spends_no_ceremony(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(100, 20), &clock).await else {
        return;
    };
    let client = plain_client();
    let (_erin, passkey) = user_with_passkey(&server, "erin").await;
    let started = signin_start(&client, &server).await;
    assert!(
        started.status == StatusCode::OK,
        "the sign-in start is admitted"
    );
    let started = started.json();
    let assertion = passkey.sign_in(&server.base, &started["options"], UserHandle::Owner);
    let finish = json!({
        "ceremony_id": started["ceremony_id"],
        "credential": assertion,
    });

    server
        .inject_rate_limit_fault(RateFault::Charge {
            scope: Some("account"),
        })
        .await;
    let failed = send(&client, &server, "/signin/passkey/finish", &finish).await;
    assert_failed_closed(&failed, "the sign-in while its account charge fails");
    assert!(
        !server
            .rate_limit_keys()
            .await
            .iter()
            .any(|(scope, _)| scope == "account"),
        "a failed charge writes no account row"
    );
    server.clear_rate_limit_faults().await;

    let finished = send(&client, &server, "/signin/passkey/finish", &finish).await;
    assert!(
        finished.status == StatusCode::OK,
        "the same ceremony still signs in once the charge recovers"
    );
    assert!(finished.set_cookie, "the sign-in sets its session cookie");
}

async fn cleanup_failure_neither_refuses_nor_miscounts(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(3, 20), &clock).await else {
        return;
    };
    let client = plain_client();
    assert_eq!(signin_start(&client, &server).await.status, StatusCode::OK);

    // The window has ended. The next request purges the expired row, and the purge is refused.
    clock.advance(WINDOW);
    server.inject_rate_limit_fault(RateFault::Cleanup).await;
    // The fault is live on the cleanup path itself: the store refuses to delete an expired window.
    assert!(
        server
            .app_state
            .store
            .delete_expired_rate_limits(
                &server.app_state.tenant.id,
                &server.app_state.rate_clock,
                100
            )
            .await
            .is_err(),
        "the cleanup fault refuses the delete"
    );
    for attempt in 1..=3 {
        let reply = signin_start(&client, &server).await;
        assert!(
            reply.status == StatusCode::OK,
            "attempt {attempt} of the fresh window is admitted despite the failed cleanup"
        );
    }
    signin_start(&client, &server)
        .await
        .assert_refused("the fourth attempt of the fresh window");

    server.clear_rate_limit_faults().await;
    clock.advance(WINDOW);
    assert_eq!(
        signin_start(&client, &server).await.status,
        StatusCode::OK,
        "the window reopens once the cleanup works again"
    );
}

async fn unknown_credential_signin_shares_one_threshold_with_known_accounts(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(100, 2), &clock).await else {
        return;
    };
    let client = plain_client();
    let (mut stranger, _credential_id, _token) = unstored_passkey(&server, "ivan").await;

    // Two attempts with a credential the server does not hold are the normal unknown answer.
    for attempt in 1..=2 {
        let reply = signin_reply(&client, &server, &mut stranger).await;
        assert!(
            reply.status == StatusCode::UNAUTHORIZED,
            "unknown credential attempt {attempt} is the normal refusal"
        );
        assert!(!reply.set_cookie, "a failed sign-in sets no cookie");
    }
    signin_reply(&client, &server, &mut stranger)
        .await
        .assert_refused("the third unknown-credential sign-in");

    // A known account has its own bucket on the same address, so the unknown shard does not affect it.
    let (_judy, mut judy) = user_with_passkey(&server, "judy").await;
    let (_, status, _) = signin_attempt(&server, &mut judy, "/", UserHandle::Owner).await;
    assert!(
        status == StatusCode::OK,
        "a known account is not blocked by the unknown shard"
    );
    assert_eq!(
        signin_reply(&client, &server, &mut judy).await.status,
        StatusCode::OK,
        "the known account's second sign-in is inside its budget of two"
    );
    signin_reply(&client, &server, &mut judy)
        .await
        .assert_refused("the known account's third sign-in, at the same threshold");
}

async fn stored_keys_are_bounded_shapes_with_no_secret(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(100, 20), &clock).await else {
        return;
    };
    let client = plain_client();
    let (gwen, mut gwen_key) = user_with_passkey(&server, "gwen-secret-name").await;
    let (_, status, _) = signin_attempt(&server, &mut gwen_key, "/", UserHandle::Owner).await;
    assert!(
        status == StatusCode::OK,
        "the first sign-in for gwen succeeds"
    );
    let (mut stranger, credential_id, token) = unstored_passkey(&server, "hank-private").await;
    assert_eq!(
        signin_reply(&client, &server, &mut stranger).await.status,
        StatusCode::UNAUTHORIZED
    );
    // A known client leaves a digest key; an unregistered one, and a bogus refresh token, leave
    // shard or digest keys only. The raw presented values must not be stored anywhere.
    let known = post_form(
        &server,
        "/token",
        &[
            ("grant_type", "refresh_token"),
            ("client_id", CLI_CLIENT_ID),
            ("refresh_token", "raw-refresh-secret"),
        ],
    )
    .await;
    assert!(
        known.status == StatusCode::BAD_REQUEST,
        "the known-client refresh is refused"
    );
    post_form(
        &server,
        "/token",
        &[
            ("grant_type", "refresh_token"),
            ("client_id", "raw-client-secret-id"),
            ("refresh_token", "raw-refresh-secret"),
        ],
    )
    .await;

    let keys = server.rate_limit_keys().await;
    for expected in [
        ("ip", "127.0.0.1".to_owned()),
        ("token-ip", "127.0.0.1".to_owned()),
        ("account", gwen.0.to_string()),
    ] {
        assert!(
            keys.iter()
                .any(|(scope, key)| scope == expected.0 && *key == expected.1),
            "the {} key for the known address or account is stored",
            expected.0
        );
    }
    assert!(
        keys.iter()
            .any(|(scope, key)| scope == "client" && key.starts_with("id.")),
        "the known client has a digest key"
    );
    for (scope, key) in &keys {
        assert_key_shape(scope, key);
    }
    for secret in [
        "gwen-secret-name",
        "hank-private",
        "raw-refresh-secret",
        "raw-client-secret-id",
        CLI_CLIENT_ID,
        credential_id.as_str(),
        token.as_str(),
    ] {
        assert!(
            !keys.iter().any(|(_, key)| key.contains(secret)),
            "no stored key carries a raw presented value"
        );
    }
    assert!(
        keys.len() <= 4 + 2 * 256,
        "the key table holds one key per identity plus a bounded shard set"
    );
}

/// Checks one stored key against the shape its scope allows. A failure names the scope only, so
/// the key itself is never printed.
fn assert_key_shape(scope: &str, key: &str) {
    if let Some(index) = key.strip_prefix("unknown.") {
        assert!(
            matches!(scope, "account" | "client")
                && index.len() == 3
                && index.bytes().all(|b| b.is_ascii_digit())
                && index.parse::<u16>().is_ok_and(|n| n < 256),
            "a bounded shard is an identity scope with a three-digit index below 256 ({scope})"
        );
        return;
    }
    let valid = match scope {
        "ip" | "token-ip" => key.parse::<IpAddr>().is_ok_and(|ip| ip.to_string() == key),
        "account" => Uuid::parse_str(key).is_ok_and(|id| id.to_string() == key),
        "client" => key.strip_prefix("id.").is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        }),
        _ => false,
    };
    assert!(
        valid,
        "a stored key has the shape its scope allows ({scope})"
    );
}

async fn throttling_leaves_a_live_session_readable(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(100, 1), &clock).await else {
        return;
    };
    let origin = server.base.origin().ascii_serialization();
    let (alice, _admin) = register_admin_with_passkey(&server, "alice").await;
    assert_eq!(
        account_add_start(&alice, &server, &origin).await.status,
        StatusCode::OK
    );
    account_add_start(&alice, &server, &origin)
        .await
        .assert_refused("the second registration start for alice");

    // The page is a read. It is never charged, so the live session still shows its account.
    let page = reply_of(
        alice
            .get(server.base.join("account").expect("path"))
            .send()
            .await
            .expect("send the request"),
    )
    .await;
    assert!(
        page.status == StatusCode::OK,
        "the account page is not charged"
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
    setup_finish_refusal_keeps_the_ceremony_and_the_token,
    setup_finish_charge_failure_fails_closed_and_keeps_the_ceremony,
    account_add_finish_refusal_keeps_the_ceremony_and_checks_origin_first,
    account_charge_failure_fails_closed_and_spends_no_ceremony,
    cleanup_failure_neither_refuses_nor_miscounts,
    unknown_credential_signin_shares_one_threshold_with_known_accounts,
    stored_keys_are_bounded_shapes_with_no_secret,
    throttling_leaves_a_live_session_readable,
);
