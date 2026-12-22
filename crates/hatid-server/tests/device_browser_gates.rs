//! Gate and lifetime regression tests for the browser device routes, on SQLite and PostgreSQL.
//!
//! Covered here, and not pinned by `device_browser.rs`: the IP gate and the account charge both run before the body,
//! the lookup and the ceremony; a refused charge keeps the grant and the prompt usable after the window resets; a rate
//! store failure fails closed; a hostile `Origin` charges no account; a different user's live session is refused; an
//! admin gain or loss after a displayed offer is refused; and a confirmation's expiry is bounded by five minutes and
//! by the grant. Rate windows run on a [`ManualClock`]; the grant and ceremony lifetimes are set by fixture, so no
//! test sleeps. Every assertion has a fixed message and no body, code, session id or row is printed. Every case runs
//! on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set. When it is unset, each PostgreSQL case returns
//! early after a fixed notice, as `device_browser.rs` does. A configured URL that cannot be reached still fails.

#[expect(
    dead_code,
    reason = "the shared harness has a start helper this suite does not use"
)]
mod common;

use common::*;
use hatid::{ADMIN_SCOPE, ADMINS_GROUP, UserId};
use hatid_server::config::RateLimits;
use hatid_server::store::{
    AdminAuthority, AuditEvent, ClientRow, DEVICE_CODE_GRANT, NewUser, device_code_hash,
};
use reqwest::StatusCode;
use reqwest::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ORIGIN, REFERRER_POLICY, RETRY_AFTER,
};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// The grant type the public client may use.
const GRANT: &str = DEVICE_CODE_GRANT;
/// The form content type every browser POST carries.
const FORM: &str = "application/x-www-form-urlencoded";
/// A content type the browser routes refuse, so a request that reaches the body fails with 415.
const TEXT: &str = "text/plain";
/// A raw decision body that would fail with 415 if the route read it.
const UNREAD_DECISION: &str = "confirmation=x&decision=approve";
/// The public device client every test starts a grant for.
const PUBLIC: &str = "gate-public";
/// The scopes the public client registers, including the administrator scope.
const REGISTERED: [&str; 5] = ["openid", "profile", "email", "offline_access", ADMIN_SCOPE];
/// The text the confirmation page shows only when it omits administrator access.
const OMITTED_NOTICE: &str = "Administrator access (hatid:admin) is not included";
/// One second past a whole fixed window, so every bucket's window has ended.
const PAST_WINDOW: Duration = Duration::seconds(15 * 60 + 1);
/// The longest a confirmation may live, as the browser layer sets it.
const CONFIRMATION_TTL: Duration = Duration::minutes(5);
/// The most seconds a `Retry-After` may name: the whole window.
const WINDOW_SECONDS: u64 = 15 * 60;

/// One browser response. It has no `Debug` and no assertion prints its body.
struct Page {
    status: StatusCode,
    cache_control: Option<String>,
    referrer: Option<String>,
    csp: Option<String>,
    retry_after: Option<String>,
    body: String,
}

impl Page {
    /// Whether the response is `no-store` under the strict policy: no inline script, self script only.
    fn is_locked_down(&self) -> bool {
        self.cache_control.as_deref() == Some("no-store")
            && self.csp.as_deref().is_some_and(|csp| {
                csp.contains("script-src 'self'") && !csp.contains("unsafe-inline")
            })
    }

    /// Whether the page offers the Allow button.
    fn offers_allow(&self) -> bool {
        self.body.contains("value=\"approve\"")
    }

    /// Whether the page says administrator access was left out of the offer.
    fn omits_admin(&self) -> bool {
        self.body.contains(OMITTED_NOTICE)
    }

    /// The one-use ceremony the confirmation page carries, if it carries one.
    fn ceremony(&self) -> Option<Uuid> {
        const FIELD: &str = "name=\"confirmation\" value=\"";
        let start = self.body.find(FIELD)? + FIELD.len();
        let rest = &self.body[start..];
        let end = rest.find('"')?;
        Uuid::parse_str(&rest[..end]).ok()
    }

    /// Whether `Retry-After` is a positive whole number of seconds no longer than the window.
    fn retry_after_is_positive(&self) -> bool {
        self.retry_after
            .as_deref()
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|seconds| (1..=WINDOW_SECONDS).contains(&seconds))
    }
}

/// Reads one response into a [`Page`].
async fn page(response: reqwest::Response) -> Page {
    let header = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let cache_control = header(CACHE_CONTROL.as_str());
    let referrer = header(REFERRER_POLICY.as_str());
    let csp = header(CONTENT_SECURITY_POLICY.as_str());
    let retry_after = header(RETRY_AFTER.as_str());
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    Page {
        status,
        cache_control,
        referrer,
        csp,
        retry_after,
        body,
    }
}

/// Encodes form pairs, each value percent-encoded.
fn encode(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    serializer.finish()
}

/// The origin this server answers as: the `Origin` a same-origin browser post carries.
fn origin_of(server: &TestServer) -> String {
    server
        .app_state
        .config
        .issuer
        .origin()
        .ascii_serialization()
}

/// Registers the public device client.
async fn register_client(server: &TestServer) {
    let tenant = server.app_state.tenant.id.clone();
    let grants = json!([GRANT, "authorization_code", "refresh_token"]).to_string();
    let scopes = json!(REGISTERED).to_string();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: PUBLIC.to_owned(),
                name: format!("Device {PUBLIC}"),
                client_type: "public".to_owned(),
                secret_hash: None,
                redirect_uris_json: "[]".to_owned(),
                grant_types_json: grants,
                scopes_json: scopes,
                skip_consent: true,
                post_logout_redirect_uris_json: "[]".to_owned(),
            },
        )
        .await
        .expect("register the device client");
}

/// A server with `limits` on `clock`, and the device client registered. `None` for PostgreSQL when
/// `HATID_TEST_POSTGRES_URL` is unset, after a notice. The harness returns `None` only for that absence; a configured
/// URL that cannot be reached panics inside the harness, so the case fails.
async fn start(backend: Backend, limits: RateLimits, clock: &ManualClock) -> Option<TestServer> {
    let Some(server) = TestServer::try_start_with(
        backend,
        TestOptions {
            rate_limits: Some(limits),
            rate_clock: Some(clock.clock()),
            ..TestOptions::default()
        },
    )
    .await
    else {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
        return None;
    };
    register_client(&server).await;
    Some(server)
}

/// Limits with `ip` and `account` set. The token limits keep their production defaults.
fn limits(ip: u32, account: u32) -> RateLimits {
    RateLimits {
        ip,
        account,
        ..RateLimits::default()
    }
}

/// Starts a device grant as [`PUBLIC`] for `scope`, and returns its device code and the human user code.
async fn initiate(server: &TestServer, scope: &str) -> (String, String) {
    let response = plain_client()
        .post(server.base.join("device_authorization").expect("path"))
        .header(CONTENT_TYPE, FORM)
        .body(encode(&[("client_id", PUBLIC), ("scope", scope)]))
        .send()
        .await
        .expect("send the initiation");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the initiation is answered 200"
    );
    let body: Value = response.json().await.expect("the initiation answers JSON");
    (
        body["device_code"]
            .as_str()
            .expect("a device code")
            .to_owned(),
        body["user_code"].as_str().expect("a user code").to_owned(),
    )
}

/// A raw browser POST to `path` with `origin`, `content_type` and `body`.
async fn post_raw(
    server: &TestServer,
    client: &reqwest::Client,
    path: &str,
    content_type: &str,
    origin: Option<&str>,
    body: &str,
) -> Page {
    let mut request = client
        .post(server.base.join(path).expect("path"))
        .header(CONTENT_TYPE, content_type)
        .body(body.to_owned());
    if let Some(origin) = origin {
        request = request.header(ORIGIN, origin);
    }
    page(request.send().await.expect("send the post")).await
}

/// `GET /device` with the client's cookies.
async fn visit(server: &TestServer, client: &reqwest::Client) -> Page {
    page(
        client
            .get(server.base.join("device").expect("path"))
            .send()
            .await
            .expect("send the visit"),
    )
    .await
}

/// `POST /device` with one submitted code and `origin`.
async fn submit_code(
    server: &TestServer,
    client: &reqwest::Client,
    user_code: &str,
    origin: Option<&str>,
) -> Page {
    let body = encode(&[("user_code", user_code)]);
    post_raw(server, client, "device", FORM, origin, &body).await
}

/// `POST /device` from the issuer's own origin, which must show the confirmation page.
async fn prompt(server: &TestServer, client: &reqwest::Client, user_code: &str) -> Page {
    let origin = origin_of(server);
    let shown = submit_code(server, client, user_code, Some(origin.as_str())).await;
    assert_eq!(
        shown.status,
        StatusCode::OK,
        "the code is shown a confirmation"
    );
    assert!(
        shown.ceremony().is_some(),
        "the confirmation carries its ceremony"
    );
    shown
}

/// `POST /device/decision` with `origin`, the ceremony and the decision.
async fn decide_from(
    server: &TestServer,
    client: &reqwest::Client,
    origin: Option<&str>,
    confirmation: Uuid,
    decision: &str,
) -> Page {
    let id = confirmation.to_string();
    let body = encode(&[("confirmation", id.as_str()), ("decision", decision)]);
    post_raw(server, client, "device/decision", FORM, origin, &body).await
}

/// `POST /device/decision` from the issuer's own origin.
async fn decide(
    server: &TestServer,
    client: &reqwest::Client,
    confirmation: Uuid,
    decision: &str,
) -> Page {
    let origin = origin_of(server);
    decide_from(
        server,
        client,
        Some(origin.as_str()),
        confirmation,
        decision,
    )
    .await
}

/// The stored state of the grant for `device`, or `"absent"`.
async fn state_of(server: &TestServer, device: &str) -> String {
    let hash = device_code_hash(device);
    server
        .device_grant_rows()
        .await
        .into_iter()
        .find(|row| row.device_code_hash == hash.as_str())
        .map_or_else(|| "absent".to_owned(), |row| row.state)
}

/// A new enabled ordinary user with one enrolled passkey, and that passkey.
async fn ordinary_member(server: &TestServer, name: &str) -> (UserId, TestPasskey) {
    let tenant = server.app_state.tenant.id.clone();
    let user = server
        .app_state
        .store
        .create_user(
            &tenant,
            NewUser {
                username: format!("{name}-{}", Uuid::new_v4().simple()),
                email: None,
                email_verified: false,
                display_name: None,
            },
        )
        .await
        .expect("create the user")
        .id;
    let passkey = enroll_user_passkey(server, user.clone()).await;
    (user, passkey)
}

/// The ID of the user named `name`, which the test created.
async fn id_of(server: &TestServer, name: &str) -> UserId {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .list_users(&tenant)
        .await
        .expect("list users")
        .into_iter()
        .find(|user| user.username == name)
        .unwrap_or_else(|| panic!("the test user exists"))
        .id
}

/// Adds `user` to `hatid-admins`, or removes it, as `actor`, through the store.
async fn set_admin(server: &TestServer, actor: &UserId, user: &UserId, present: bool) {
    let tenant = server.app_state.tenant.id.clone();
    let group = server
        .app_state
        .store
        .list_groups(&tenant)
        .await
        .expect("list groups")
        .into_iter()
        .find(|group| group.name == ADMINS_GROUP)
        .expect("the tenant has hatid-admins")
        .id;
    server
        .app_state
        .store
        .set_membership_audited(
            &tenant,
            &group,
            user,
            present,
            &AdminAuthority {
                session: None,
                access: None,
                admin: actor.clone(),
                access_generation: 0,
            },
            AuditEvent {
                actor: Some(actor.clone()),
                action: "group.membership".to_owned(),
                detail: json!({}),
            },
        )
        .await
        .expect("change the membership");
}

/// A device-handler outcome is `no-store` under the strict policy and carries the same-origin referrer.
fn assert_handler_headers(page: &Page, context: &'static str) {
    assert!(
        page.is_locked_down(),
        "{context}: the response is no-store under the strict policy"
    );
    assert_eq!(
        page.referrer.as_deref(),
        Some("same-origin"),
        "{context}: the response names the same-origin referrer"
    );
}

/// Spends the IP budget left in the window with bodies that would fail with 415 if read, so the budget is exactly spent
async fn spend_ip_budget(server: &TestServer, client: &reqwest::Client, path: &str, origin: &str) {
    let spent = server.rate_limit_charges_for_tests("ip").await;
    assert!(spent < 16, "setup leaves IP budget to spend");
    for _ in spent..16 {
        let reached = post_raw(server, client, path, TEXT, Some(origin), UNREAD_DECISION).await;
        assert_eq!(
            reached.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "an in-budget post reaches the body check"
        );
    }
}

/// The code post's IP gate refuses before the body and the lookup, GET stays uncharged, and the same grant works after
/// the window resets.
#[tokio::test]
async fn device_post_ip_gate_refuses_before_the_body_and_the_lookup_sqlite() {
    device_post_ip_gate_refuses_before_the_body_and_the_lookup(Backend::Sqlite).await;
}

#[tokio::test]
async fn device_post_ip_gate_refuses_before_the_body_and_the_lookup_postgres() {
    device_post_ip_gate_refuses_before_the_body_and_the_lookup(Backend::Postgres).await;
}

async fn device_post_ip_gate_refuses_before_the_body_and_the_lookup(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(server) = start(backend, limits(16, 1000), &clock).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "gate-ip-device").await;
    let (device, user_code) = initiate(&server, "openid").await;
    let origin = origin_of(&server);

    let spent = server.rate_limit_charges_for_tests("ip").await;
    for _ in 0..5 {
        assert_eq!(
            visit(&server, &admin).await.status,
            StatusCode::OK,
            "a signed-in visit is shown"
        );
    }
    assert_eq!(
        server.rate_limit_charges_for_tests("ip").await,
        spent,
        "GET spends no IP budget"
    );
    spend_ip_budget(&server, &admin, "device", &origin).await;

    let account_before = server.rate_limit_charges_for_tests("account").await;
    let refused = post_raw(
        &server,
        &admin,
        "device",
        TEXT,
        Some(&origin),
        UNREAD_DECISION,
    )
    .await;
    assert_eq!(
        refused.status,
        StatusCode::TOO_MANY_REQUESTS,
        "the IP gate refuses before the body is read"
    );
    assert!(
        refused.is_locked_down(),
        "the IP refusal is no-store under the strict policy"
    );
    assert!(
        refused.retry_after_is_positive(),
        "the IP refusal has a positive Retry-After"
    );
    assert_eq!(
        server.rate_limit_charges_for_tests("ip").await,
        17,
        "the refused charge is counted one past the limit"
    );
    assert_eq!(
        server.rate_limit_charges_for_tests("account").await,
        account_before,
        "a refused IP gate charges no account"
    );
    let lookup = submit_code(&server, &admin, &user_code, Some(&origin)).await;
    assert_eq!(
        lookup.status,
        StatusCode::TOO_MANY_REQUESTS,
        "a valid code is refused by the IP gate too"
    );
    assert!(
        lookup.ceremony().is_none(),
        "a refused code makes no prompt"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "a refused IP gate changes nothing"
    );
    assert_eq!(
        visit(&server, &admin).await.status,
        StatusCode::OK,
        "GET is still shown once the IP budget is spent"
    );

    clock.advance(PAST_WINDOW);
    let shown = submit_code(&server, &admin, &user_code, Some(&origin)).await;
    assert_eq!(
        shown.status,
        StatusCode::OK,
        "the same grant is shown after the window resets"
    );
    assert!(
        shown.ceremony().is_some(),
        "the same grant yields a confirmation after the window resets"
    );
}

/// The decision's IP gate refuses before the body and the ceremony. The same ceremony approves after the window resets.
#[tokio::test]
async fn decision_post_ip_gate_refuses_before_the_body_and_the_ceremony_sqlite() {
    decision_post_ip_gate_refuses_before_the_body_and_the_ceremony(Backend::Sqlite).await;
}

#[tokio::test]
async fn decision_post_ip_gate_refuses_before_the_body_and_the_ceremony_postgres() {
    decision_post_ip_gate_refuses_before_the_body_and_the_ceremony(Backend::Postgres).await;
}

async fn decision_post_ip_gate_refuses_before_the_body_and_the_ceremony(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(server) = start(backend, limits(16, 1000), &clock).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "gate-ip-decision").await;
    let (device, user_code) = initiate(&server, "openid").await;
    let origin = origin_of(&server);
    let ceremony = prompt(&server, &admin, &user_code)
        .await
        .ceremony()
        .expect("a confirmation");

    spend_ip_budget(&server, &admin, "device/decision", &origin).await;
    let refused = decide(&server, &admin, ceremony, "approve").await;
    assert_eq!(
        refused.status,
        StatusCode::TOO_MANY_REQUESTS,
        "the IP gate refuses the decision before the ceremony"
    );
    assert!(
        refused.is_locked_down(),
        "the IP refusal is no-store under the strict policy"
    );
    assert!(
        refused.retry_after_is_positive(),
        "the IP refusal has a positive Retry-After"
    );
    assert!(
        !refused.offers_allow(),
        "a refused decision shows no approval"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "a refused IP gate approves nothing"
    );
    assert!(
        server
            .device_confirmation_expiry_for_tests(ceremony)
            .await
            .is_some(),
        "a refused IP gate leaves the ceremony stored"
    );

    clock.advance(PAST_WINDOW);
    let approved = decide(&server, &admin, ceremony, "approve").await;
    assert_eq!(
        approved.status,
        StatusCode::OK,
        "the same ceremony approves after the window resets"
    );
    assert_handler_headers(&approved, "approval");
    assert_eq!(
        state_of(&server, &device).await,
        "approved",
        "the approval is recorded"
    );
}

/// The account charge runs before the body and the lookup on a code post. Once the account budget is spent a body that
/// would fail with 415 is refused with 429, and a valid code makes no prompt. The same grant is shown after reset.
#[tokio::test]
async fn code_post_account_gate_refuses_before_the_body_and_the_lookup_sqlite() {
    code_post_account_gate_refuses_before_the_body_and_the_lookup(Backend::Sqlite).await;
}

#[tokio::test]
async fn code_post_account_gate_refuses_before_the_body_and_the_lookup_postgres() {
    code_post_account_gate_refuses_before_the_body_and_the_lookup(Backend::Postgres).await;
}

async fn code_post_account_gate_refuses_before_the_body_and_the_lookup(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(server) = start(backend, limits(1000, 6), &clock).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "gate-account-code").await;
    let (device, user_code) = initiate(&server, "openid").await;
    let origin = origin_of(&server);

    let left = 6 - server.rate_limit_charges_for_tests("account").await;
    assert!(left >= 2, "setup leaves account budget for the gate checks");
    for _ in 0..left {
        let reached = post_raw(
            &server,
            &admin,
            "device",
            TEXT,
            Some(&origin),
            UNREAD_DECISION,
        )
        .await;
        assert_eq!(
            reached.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "an in-budget code post reaches the body check"
        );
    }
    let refused = post_raw(
        &server,
        &admin,
        "device",
        TEXT,
        Some(&origin),
        UNREAD_DECISION,
    )
    .await;
    assert_eq!(
        refused.status,
        StatusCode::TOO_MANY_REQUESTS,
        "the account gate refuses a code post before its body"
    );
    assert_handler_headers(&refused, "account refusal");
    assert!(
        refused.retry_after_is_positive(),
        "the account refusal has a positive Retry-After"
    );
    let lookup = submit_code(&server, &admin, &user_code, Some(&origin)).await;
    assert_eq!(
        lookup.status,
        StatusCode::TOO_MANY_REQUESTS,
        "a valid code is refused before the lookup"
    );
    assert!(
        lookup.ceremony().is_none(),
        "a refused lookup makes no prompt"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "a refused lookup changes nothing"
    );

    clock.advance(PAST_WINDOW);
    let shown = submit_code(&server, &admin, &user_code, Some(&origin)).await;
    assert_eq!(
        shown.status,
        StatusCode::OK,
        "the same grant is shown after the window resets"
    );
    assert!(
        shown.ceremony().is_some(),
        "the same grant yields a confirmation after the window resets"
    );
}

/// The account charge runs before the ceremony is taken. Once the account budget is spent a valid decision is refused
/// with 429 and its ceremony stays stored, and the same ceremony approves after the window resets.
#[tokio::test]
async fn decision_account_gate_refuses_before_the_body_and_the_take_sqlite() {
    decision_account_gate_refuses_before_the_body_and_the_take(Backend::Sqlite).await;
}

#[tokio::test]
async fn decision_account_gate_refuses_before_the_body_and_the_take_postgres() {
    decision_account_gate_refuses_before_the_body_and_the_take(Backend::Postgres).await;
}

async fn decision_account_gate_refuses_before_the_body_and_the_take(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(server) = start(backend, limits(1000, 6), &clock).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "gate-account-take").await;
    let (device, user_code) = initiate(&server, "openid").await;
    let origin = origin_of(&server);
    let ceremony = prompt(&server, &admin, &user_code)
        .await
        .ceremony()
        .expect("a confirmation");

    let left = 6 - server.rate_limit_charges_for_tests("account").await;
    assert!(
        left >= 1,
        "the window leaves account budget for the decision checks"
    );
    for _ in 0..left {
        let reached = post_raw(
            &server,
            &admin,
            "device/decision",
            TEXT,
            Some(&origin),
            UNREAD_DECISION,
        )
        .await;
        assert_eq!(
            reached.status,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "an in-budget decision reaches the body check"
        );
    }
    let refused_body = post_raw(
        &server,
        &admin,
        "device/decision",
        TEXT,
        Some(&origin),
        UNREAD_DECISION,
    )
    .await;
    assert_eq!(
        refused_body.status,
        StatusCode::TOO_MANY_REQUESTS,
        "the account gate refuses a decision before its body"
    );
    let refused = decide(&server, &admin, ceremony, "approve").await;
    assert_eq!(
        refused.status,
        StatusCode::TOO_MANY_REQUESTS,
        "a valid decision is refused before the ceremony is taken"
    );
    assert_handler_headers(&refused, "decision refusal");
    assert!(
        refused.retry_after_is_positive(),
        "the decision refusal has a positive Retry-After"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "a refused decision approves nothing"
    );
    assert!(
        server
            .device_confirmation_expiry_for_tests(ceremony)
            .await
            .is_some(),
        "a refused decision leaves the ceremony stored"
    );

    clock.advance(PAST_WINDOW);
    let approved = decide(&server, &admin, ceremony, "approve").await;
    assert_eq!(
        approved.status,
        StatusCode::OK,
        "the same ceremony approves after the window resets"
    );
    assert_handler_headers(&approved, "approval");
    assert_eq!(
        state_of(&server, &device).await,
        "approved",
        "the approval is recorded"
    );
}

/// A hostile `Origin` is refused before any account charge, and a hostile post cannot consume a ceremony. The account
/// counts are compared as numbers, not by key presence.
#[tokio::test]
async fn hostile_origins_charge_no_account_and_admit_nothing_sqlite() {
    hostile_origins_charge_no_account_and_admit_nothing(Backend::Sqlite).await;
}

#[tokio::test]
async fn hostile_origins_charge_no_account_and_admit_nothing_postgres() {
    hostile_origins_charge_no_account_and_admit_nothing(Backend::Postgres).await;
}

async fn hostile_origins_charge_no_account_and_admit_nothing(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(server) = start(backend, limits(1000, 1000), &clock).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "gate-origin").await;
    let (device, user_code) = initiate(&server, "openid").await;
    let ceremony = prompt(&server, &admin, &user_code)
        .await
        .ceremony()
        .expect("a confirmation");

    let before = server.rate_limit_charges_for_tests("account").await;
    assert!(before >= 1, "the honest prompt was charged to the account");
    let hostile = [
        None,
        Some("null"),
        Some("https://evil.example"),
        Some("http://localhost:1"),
    ];
    for origin in hostile {
        let code = submit_code(&server, &admin, &user_code, origin).await;
        assert_eq!(
            code.status,
            StatusCode::FORBIDDEN,
            "a hostile origin is refused on the code post"
        );
        assert_handler_headers(&code, "hostile code post");
        let decided = decide_from(&server, &admin, origin, ceremony, "approve").await;
        assert_eq!(
            decided.status,
            StatusCode::FORBIDDEN,
            "a hostile origin is refused on the decision"
        );
        assert_handler_headers(&decided, "hostile decision");
    }
    assert_eq!(
        server.rate_limit_charges_for_tests("account").await,
        before,
        "no refused origin charges the account"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "no hostile post approves"
    );
    assert!(
        server
            .device_confirmation_expiry_for_tests(ceremony)
            .await
            .is_some(),
        "no hostile post consumes the ceremony"
    );

    let approved = decide(&server, &admin, ceremony, "approve").await;
    assert_eq!(
        approved.status,
        StatusCode::OK,
        "the honest decision still approves"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "approved",
        "the honest approval is recorded"
    );
}

/// An IP rate-store failure fails closed on both browser posts, with no mutation and no account charge, and the same
/// grant or ceremony works once the fault is cleared.
#[tokio::test]
async fn ip_fault_fails_closed_on_both_posts_sqlite() {
    ip_fault_fails_closed_on_both_posts(Backend::Sqlite).await;
}

#[tokio::test]
async fn ip_fault_fails_closed_on_both_posts_postgres() {
    ip_fault_fails_closed_on_both_posts(Backend::Postgres).await;
}

async fn ip_fault_fails_closed_on_both_posts(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(server) = start(backend, limits(1000, 1000), &clock).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "gate-ip-fault").await;
    let (device, user_code) = initiate(&server, "openid").await;
    let origin = origin_of(&server);

    server
        .inject_rate_limit_fault(RateFault::Charge { scope: Some("ip") })
        .await;
    let account_before = server.rate_limit_charges_for_tests("account").await;
    let failed = submit_code(&server, &admin, &user_code, Some(origin.as_str())).await;
    server.clear_rate_limit_faults().await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "an IP fault fails closed on the code post"
    );
    assert!(
        failed.is_locked_down(),
        "the IP failure is no-store under the strict policy"
    );
    assert!(
        failed.ceremony().is_none(),
        "a failed IP gate makes no prompt"
    );
    assert_eq!(
        server.rate_limit_charges_for_tests("account").await,
        account_before,
        "the IP gate fails before any account charge"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "a failed IP gate changes nothing"
    );
    let shown = submit_code(&server, &admin, &user_code, Some(origin.as_str())).await;
    assert_eq!(
        shown.status,
        StatusCode::OK,
        "the same grant is shown once the fault clears"
    );
    let ceremony = shown.ceremony().expect("a confirmation after recovery");

    server
        .inject_rate_limit_fault(RateFault::Charge { scope: Some("ip") })
        .await;
    let failed = decide(&server, &admin, ceremony, "approve").await;
    server.clear_rate_limit_faults().await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "an IP fault fails closed on the decision"
    );
    assert!(
        failed.is_locked_down(),
        "the IP decision failure is no-store under the strict policy"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "a failed IP gate approves nothing"
    );

    let approved = decide(&server, &admin, ceremony, "approve").await;
    assert_eq!(
        approved.status,
        StatusCode::OK,
        "the same ceremony approves once the fault clears"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "approved",
        "the approval is recorded after recovery"
    );
}

/// An account rate-store failure fails closed on the code post and the decision, with no mutation. The same grant and
/// the same ceremony work once the fault is cleared.
#[tokio::test]
async fn account_fault_fails_closed_on_both_posts_sqlite() {
    account_fault_fails_closed_on_both_posts(Backend::Sqlite).await;
}

#[tokio::test]
async fn account_fault_fails_closed_on_both_posts_postgres() {
    account_fault_fails_closed_on_both_posts(Backend::Postgres).await;
}

async fn account_fault_fails_closed_on_both_posts(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(server) = start(backend, limits(1000, 1000), &clock).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "gate-account-fault").await;
    let (device, user_code) = initiate(&server, "openid").await;
    let origin = origin_of(&server);

    server
        .inject_rate_limit_fault(RateFault::Charge {
            scope: Some("account"),
        })
        .await;
    let failed = submit_code(&server, &admin, &user_code, Some(origin.as_str())).await;
    server.clear_rate_limit_faults().await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "an account fault fails closed on the code post"
    );
    assert!(
        failed.is_locked_down(),
        "the account code failure is no-store under the strict policy"
    );
    assert!(
        failed.ceremony().is_none(),
        "a failed account charge makes no prompt"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "a failed account charge changes nothing"
    );
    let ceremony = prompt(&server, &admin, &user_code)
        .await
        .ceremony()
        .expect("a confirmation after recovery");

    server
        .inject_rate_limit_fault(RateFault::Charge {
            scope: Some("account"),
        })
        .await;
    let failed = decide(&server, &admin, ceremony, "approve").await;
    server.clear_rate_limit_faults().await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "an account fault fails closed on the decision"
    );
    assert!(
        failed.is_locked_down(),
        "the account decision failure is no-store under the strict policy"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "a failed account charge approves nothing"
    );
    assert!(
        server
            .device_confirmation_expiry_for_tests(ceremony)
            .await
            .is_some(),
        "a failed account charge leaves the ceremony stored"
    );
    let approved = decide(&server, &admin, ceremony, "approve").await;
    assert_eq!(
        approved.status,
        StatusCode::OK,
        "the same ceremony approves once the fault clears"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "approved",
        "the approval is recorded after recovery"
    );
}

/// A different user's live session cannot decide the prompt another user was shown. The refusal is no-store, the grant
/// stays pending, and the owner's fresh prompt still approves.
#[tokio::test]
async fn a_different_users_live_session_cannot_decide_the_prompt_sqlite() {
    a_different_users_live_session_cannot_decide_the_prompt(Backend::Sqlite).await;
}

#[tokio::test]
async fn a_different_users_live_session_cannot_decide_the_prompt_postgres() {
    a_different_users_live_session_cannot_decide_the_prompt(Backend::Postgres).await;
}

async fn a_different_users_live_session_cannot_decide_the_prompt(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(server) = start(backend, limits(1000, 1000), &clock).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "gate-owner").await;
    let (device, user_code) = initiate(&server, "openid profile").await;
    let ceremony = prompt(&server, &admin, &user_code)
        .await
        .ceremony()
        .expect("a confirmation");

    let (_other, mut other_passkey) = ordinary_member(&server, "gate-other").await;
    let other = signin(&server, &mut other_passkey).await;
    assert_eq!(
        visit(&server, &other).await.status,
        StatusCode::OK,
        "the other user's session is live"
    );

    let origin = origin_of(&server);
    let refused = decide_from(&server, &other, Some(origin.as_str()), ceremony, "approve").await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "a different user's decision is refused"
    );
    assert_handler_headers(&refused, "other user's decision");
    assert!(
        !refused.offers_allow(),
        "a refused decision shows no approval"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "a different user's decision approves nothing"
    );

    let fresh = prompt(&server, &admin, &user_code)
        .await
        .ceremony()
        .expect("a fresh confirmation for the owner");
    let approved = decide(&server, &admin, fresh, "approve").await;
    assert_eq!(
        approved.status,
        StatusCode::OK,
        "the owner's fresh prompt approves"
    );
    assert_handler_headers(&approved, "owner's approval");
    assert_eq!(
        state_of(&server, &device).await,
        "approved",
        "the owner's approval is recorded"
    );
}

/// An administrator who loses the administrator scope after a strict prompt is refused, and a fresh prompt shows the
/// reduced offer and approves. Another usable administrator stays in the group.
#[tokio::test]
async fn admin_loss_after_a_displayed_offer_is_refused_sqlite() {
    admin_loss_after_a_displayed_offer_is_refused(Backend::Sqlite).await;
}

#[tokio::test]
async fn admin_loss_after_a_displayed_offer_is_refused_postgres() {
    admin_loss_after_a_displayed_offer_is_refused(Backend::Postgres).await;
}

async fn admin_loss_after_a_displayed_offer_is_refused(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(server) = start(backend, limits(1000, 1000), &clock).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "gate-loss-a").await;
    let admin_id = id_of(&server, "gate-loss-a").await;
    let (co_admin, _co_passkey) = ordinary_member(&server, "gate-loss-c").await;
    set_admin(&server, &admin_id, &co_admin, true).await;
    let (device, user_code) = initiate(&server, "openid profile hatid:admin").await;

    let shown = prompt(&server, &admin, &user_code).await;
    assert!(
        shown.offers_allow(),
        "the strict prompt offers Allow before the change"
    );
    assert!(
        !shown.omits_admin(),
        "the strict prompt includes administrator access"
    );
    let ceremony = shown.ceremony().expect("a confirmation");

    set_admin(&server, &co_admin, &admin_id, false).await;
    let refused = decide(&server, &admin, ceremony, "approve").await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "the stale strict approval is refused after the loss"
    );
    assert_handler_headers(&refused, "stale approval");
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "the stale approval approves nothing"
    );

    let fresh = prompt(&server, &admin, &user_code).await;
    assert!(
        fresh.omits_admin(),
        "a fresh prompt omits administrator access"
    );
    assert!(
        fresh.offers_allow(),
        "the reduced prompt still offers Allow"
    );
    let approved = decide(
        &server,
        &admin,
        fresh.ceremony().expect("a confirmation"),
        "approve",
    )
    .await;
    assert_eq!(
        approved.status,
        StatusCode::OK,
        "the reduced fresh prompt approves"
    );
    assert_handler_headers(&approved, "reduced approval");
    assert_eq!(
        state_of(&server, &device).await,
        "approved",
        "the reduced approval is recorded"
    );
}

/// An ordinary member who gains the administrator scope after a reduced prompt is refused, and a fresh prompt shows
/// the full offer and approves.
#[tokio::test]
async fn admin_gain_after_a_displayed_offer_is_refused_sqlite() {
    admin_gain_after_a_displayed_offer_is_refused(Backend::Sqlite).await;
}

#[tokio::test]
async fn admin_gain_after_a_displayed_offer_is_refused_postgres() {
    admin_gain_after_a_displayed_offer_is_refused(Backend::Postgres).await;
}

async fn admin_gain_after_a_displayed_offer_is_refused(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(server) = start(backend, limits(1000, 1000), &clock).await else {
        return;
    };
    let (_admin, _passkey) = register_admin_with_passkey(&server, "gate-gain-a").await;
    let admin_id = id_of(&server, "gate-gain-a").await;
    let (member, mut member_passkey) = ordinary_member(&server, "gate-gain-m").await;
    let member_client = signin(&server, &mut member_passkey).await;
    let (device, user_code) = initiate(&server, "openid profile hatid:admin").await;

    let shown = prompt(&server, &member_client, &user_code).await;
    assert!(
        shown.omits_admin(),
        "a non-administrator's prompt omits administrator access"
    );
    assert!(
        shown.offers_allow(),
        "the reduced prompt offers Allow before the change"
    );
    let ceremony = shown.ceremony().expect("a confirmation");

    set_admin(&server, &admin_id, &member, true).await;
    let refused = decide(&server, &member_client, ceremony, "approve").await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "the stale reduced approval is refused after the gain"
    );
    assert_handler_headers(&refused, "stale reduced approval");
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "the stale reduced approval approves nothing"
    );

    let fresh = prompt(&server, &member_client, &user_code).await;
    assert!(
        !fresh.omits_admin(),
        "a fresh prompt includes administrator access"
    );
    let approved = decide(
        &server,
        &member_client,
        fresh.ceremony().expect("a confirmation"),
        "approve",
    )
    .await;
    assert_eq!(
        approved.status,
        StatusCode::OK,
        "the full fresh prompt approves"
    );
    assert_handler_headers(&approved, "full approval");
    assert_eq!(
        state_of(&server, &device).await,
        "approved",
        "the full approval is recorded"
    );
}

/// A confirmation lives at most five minutes and never past its grant. The bound is read from the store, and a
/// confirmation whose expiry has passed is refused by fixture, without a sleep.
#[tokio::test]
async fn confirmation_expiry_is_bounded_by_five_minutes_and_the_grant_sqlite() {
    confirmation_expiry_is_bounded_by_five_minutes_and_the_grant(Backend::Sqlite).await;
}

#[tokio::test]
async fn confirmation_expiry_is_bounded_by_five_minutes_and_the_grant_postgres() {
    confirmation_expiry_is_bounded_by_five_minutes_and_the_grant(Backend::Postgres).await;
}

async fn confirmation_expiry_is_bounded_by_five_minutes_and_the_grant(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(server) = start(backend, limits(1000, 1000), &clock).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "gate-ttl").await;

    let (long_device, long_code) = initiate(&server, "openid profile").await;
    let before = OffsetDateTime::now_utc();
    server
        .set_device_grant_times_for_tests(
            &device_code_hash(&long_device),
            before,
            before + Duration::minutes(10),
        )
        .await;
    let long_id = prompt(&server, &admin, &long_code)
        .await
        .ceremony()
        .expect("a confirmation");
    let after = OffsetDateTime::now_utc();
    let expiry = server
        .device_confirmation_expiry_for_tests(long_id)
        .await
        .expect("the confirmation is stored");
    assert!(expiry > after, "the confirmation is live when shown");
    assert!(
        expiry + Duration::milliseconds(1) >= before + CONFIRMATION_TTL,
        "a long grant gives the full five-minute confirmation"
    );
    assert!(
        expiry <= after + CONFIRMATION_TTL,
        "a confirmation never lives past five minutes"
    );

    let (short_device, short_code) = initiate(&server, "openid profile").await;
    let now = OffsetDateTime::now_utc();
    let grant_expiry = now + Duration::minutes(2);
    server
        .set_device_grant_times_for_tests(&device_code_hash(&short_device), now, grant_expiry)
        .await;
    let short_id = prompt(&server, &admin, &short_code)
        .await
        .ceremony()
        .expect("a confirmation");
    let short_expiry = server
        .device_confirmation_expiry_for_tests(short_id)
        .await
        .expect("the confirmation is stored");
    assert!(
        short_expiry > now,
        "the short-grant confirmation is live when shown"
    );
    assert!(
        short_expiry <= grant_expiry,
        "a confirmation never outlives its grant"
    );
    assert!(
        short_expiry < now + CONFIRMATION_TTL,
        "a short grant bounds the confirmation below five minutes"
    );

    server
        .set_device_confirmation_expiry_for_tests(
            long_id,
            OffsetDateTime::now_utc() - Duration::minutes(1),
        )
        .await;
    let expired = decide(&server, &admin, long_id, "approve").await;
    assert_eq!(
        expired.status,
        StatusCode::BAD_REQUEST,
        "an expired confirmation is refused"
    );
    assert_handler_headers(&expired, "expired confirmation");
    assert_eq!(
        state_of(&server, &long_device).await,
        "pending",
        "an expired confirmation approves nothing"
    );

    let fresh = prompt(&server, &admin, &long_code)
        .await
        .ceremony()
        .expect("a confirmation");
    let approved = decide(&server, &admin, fresh, "approve").await;
    assert_eq!(
        approved.status,
        StatusCode::OK,
        "a fresh prompt for the same grant approves"
    );
    assert_eq!(
        state_of(&server, &long_device).await,
        "approved",
        "the fresh approval is recorded"
    );
}
