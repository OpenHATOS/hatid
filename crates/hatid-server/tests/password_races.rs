//! Replica races for password and TOTP sign-in, recovery and budgets (issue #26, P4). Each case starts a
//! real server and a replica over the same database, data directory and master key, then drives both over
//! HTTP. Requests to the two are sent together, so their database writes and hash slots race. Every case
//! runs on SQLite and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set. Clocks are moved by hand, so no
//! case sleeps. Nothing secret reaches an assertion or a failure message: each failure names a fixed label
//! and, for a status, the status code.
//!
//! The test runtime is single-threaded, so the two requests of a race interleave at each await point. Their
//! database writes still contend, because each replica has its own pool.

use std::sync::Arc;

use hatid::{CLI_CLIENT_ID, UserId};
use hatid_server::config::RateLimits;
use hatid_server::test_support::*;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use url::Url;

/// The length of one authenticator step.
const STEP: Duration = Duration::seconds(30);
/// The public CLI client's loopback redirect and its PKCE verifier and challenge, for the admin token.
const CLI_REDIRECT: &str = "http://127.0.0.1:53817/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// The scopes an administrator's token asks for, so the admin API accepts it.
const ADMIN_REQUEST: &str = "openid profile groups hatid:admin";

/// A password that meets the rules and is not the username. It is made here at run time and never printed.
fn new_password() -> String {
    format!("race-{}", uuid::Uuid::new_v4().simple())
}

/// The `token` a one-time link carries. The link itself is never printed.
fn token_of(link: &str) -> String {
    Url::parse(link)
        .expect("a link is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "token").then(|| value.into_owned()))
        .expect("the link carries a token")
}

/// A bearer token for the admin API, from the public CLI client's authorization-code flow as the
/// administrator's browser runs it.
async fn admin_bearer(server: &TestServer, admin: &reqwest::Client) -> String {
    let mut target = server.base.join("authorize").expect("authorize path");
    target.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", CLI_REDIRECT),
        ("scope", ADMIN_REQUEST),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let granted = admin.get(target).send().await.expect("send /authorize");
    assert!(
        granted.status() == StatusCode::FOUND,
        "the authorize request redirects"
    );
    let location = granted
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .expect("the redirect names a location");
    let code = server
        .base
        .join(&location)
        .expect("the location is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .expect("the redirect carries a code");
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", CLI_REDIRECT),
            ("client_id", CLI_CLIENT_ID),
            ("code_verifier", VERIFIER),
        ])
        .finish();
    let issued = plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("send /token");
    assert!(
        issued.status() == StatusCode::OK,
        "the authorization code is redeemed"
    );
    let tokens: Value = issued.json().await.expect("a token response");
    let access = tokens["access_token"]
        .as_str()
        .expect("the token response names an access token");
    format!("Bearer {access}")
}

/// Sends one admin API request with `bearer`. Returns the status and the JSON body.
async fn admin_api(
    server: &TestServer,
    bearer: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = plain_client()
        .request(method, server.base.join(path).expect("admin path"))
        .header(AUTHORIZATION, bearer);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.expect("send the admin request");
    let status = response.status();
    (
        status,
        response.json::<Value>().await.unwrap_or(Value::Null),
    )
}

/// Creates `username` through the admin API. Returns the user and the token of its enrollment link.
async fn create_user(server: &TestServer, bearer: &str, username: &str) -> (UserId, String) {
    let (status, created) = admin_api(
        server,
        bearer,
        Method::POST,
        "/api/v1/users",
        Some(json!({ "username": username })),
    )
    .await;
    assert!(
        status == StatusCode::CREATED,
        "the administrator creates the user"
    );
    let user: UserId =
        serde_json::from_value(created["user"]["id"].clone()).expect("the new user has an ID");
    let link = created["enrollment_url"]
        .as_str()
        .expect("the creation names an enrollment link");
    (user, token_of(link))
}

/// Issues a reset link for `user` through the admin API. Returns the link's token.
async fn issue_reset(server: &TestServer, bearer: &str, user: &UserId) -> String {
    let (status, issued) = admin_api(
        server,
        bearer,
        Method::POST,
        &format!("/api/v1/users/{user}/reset"),
        None,
    )
    .await;
    assert!(
        status == StatusCode::CREATED,
        "the administrator issues a reset link"
    );
    token_of(
        issued["reset_url"]
            .as_str()
            .expect("the issue names a reset link"),
    )
}

/// A server whose rate limits and TOTP steps read `clock`. Returns `None` when PostgreSQL is not configured.
async fn start(
    backend: Backend,
    clock: &ManualClock,
    limits: Option<RateLimits>,
) -> Option<TestServer> {
    let options = TestOptions {
        rate_limits: limits,
        rate_clock: Some(clock.clock()),
        ..TestOptions::default()
    };
    let server = TestServer::try_start_with(backend, options).await;
    if server.is_none() {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
    }
    server
}

/// A running server with an administrator, and one user who has a password and an authenticator app.
struct Pair {
    server: TestServer,
    bearer: String,
    user: UserId,
    username: &'static str,
    password: String,
    auth: TestAuthenticator,
}

/// Starts a server on `clock`, makes an administrator, and enrolls `username` with a fresh password and an
/// authenticator app through an enrollment link. The setup spends the code of the clock's current step.
async fn with_pair(
    backend: Backend,
    clock: &ManualClock,
    limits: Option<RateLimits>,
    username: &'static str,
) -> Option<Pair> {
    let server = start(backend, clock, limits).await?;
    let (admin, _passkey) = register_admin_with_passkey(&server, "admin").await;
    let bearer = admin_bearer(&server, &admin).await;
    let (user, token) = create_user(&server, &bearer, username).await;
    let password = new_password();
    let auth = enroll_user_password(&server, &token, &password).await;
    Some(Pair {
        server,
        bearer,
        user,
        username,
        password,
        auth,
    })
}

/// One sign-in of `pair`'s user with `code`, sent to `server`. Returns the browser and the answer.
async fn try_code(
    pair: &Pair,
    server: &TestServer,
    code: &str,
) -> (reqwest::Client, PasswordAnswer) {
    signin_password_attempt(server, pair.username, &pair.password, code, "/").await
}

/// Asserts that `answer` has the status `expected`. `step` names the check, and the status is shown when it is wrong.
fn expect_status(answer: &PasswordAnswer, expected: StatusCode, step: &str) {
    assert!(
        answer.status == expected,
        "{step}: expected {expected}, got {}",
        answer.status
    );
}

/// Whether `browser` holds a live session on `server`. `/account` answers 200 to a signed-in browser, and
/// sends any other browser to sign in.
async fn is_signed_in(server: &TestServer, browser: &reqwest::Client) -> bool {
    let response = browser
        .get(server.base.join("account").expect("account path"))
        .send()
        .await
        .expect("send GET /account");
    response.status() == StatusCode::OK
}

/// How many audit events named `action` the tenant holds. When `reason` is given, only those whose detail
/// carries that reason count.
async fn audit_count(server: &TestServer, action: &str, reason: Option<&str>) -> usize {
    let tenant = server.app_state.tenant.id.clone();
    let rows = server
        .app_state
        .store
        .list_audit(&tenant)
        .await
        .expect("read the audit log");
    rows.iter()
        .filter(|row| {
            row.action == action && reason.is_none_or(|expected| row.detail["reason"] == expected)
        })
        .count()
}

/// One code, two replicas: exactly one sign-in wins, and the other is refused as a replay.
async fn one_code_signs_in_once_across_replicas(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(pair) = with_pair(backend, &clock, None, "racer").await else {
        return;
    };
    let replica = pair.server.replica_with_clock(clock.clock()).await;
    // The setup spent the code of the current step, so the code of the next step is the first a sign-in may use.
    clock.advance(STEP);
    let code = pair.auth.code_at(clock.now());

    let (first, second) = tokio::join!(
        try_code(&pair, &pair.server, &code),
        try_code(&pair, &replica, &code),
    );
    let statuses = [first.1.status, second.1.status];
    let wins = statuses.iter().filter(|s| **s == StatusCode::OK).count();
    let refused = statuses
        .iter()
        .filter(|s| **s == StatusCode::UNAUTHORIZED)
        .count();
    assert!(
        wins == 1 && refused == 1,
        "one sign-in wins and the other is refused as the same 401, got {statuses:?}"
    );
    assert!(
        first.1.sets_cookie() ^ second.1.sets_cookie(),
        "exactly one answer sets a session cookie"
    );
    assert_eq!(
        audit_count(&pair.server, "user.signin", None).await,
        1,
        "one sign-in is audited"
    );
    assert_eq!(
        audit_count(&pair.server, "user.signin.failure", Some("code_replayed")).await,
        1,
        "the other attempt is audited as a replay"
    );
}

/// Replicas whose clocks differ by one step: a code one replica accepts is a replay on the other, and every
/// clock change ends with the next code working on both.
async fn replicas_with_different_clocks_do_not_replay(backend: Backend) {
    let clock_a = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(pair) = with_pair(backend, &clock_a, None, "skew").await else {
        return;
    };
    let clock_b = ManualClock::starting_at(clock_a.now());
    let b = pair.server.replica_with_clock(clock_b.clock()).await;
    let a = &pair.server;

    // B is 30 seconds behind A. A takes the code of its next step. B's window still reaches that step,
    // so B refuses the same code as a replay.
    clock_a.advance(STEP);
    let first = pair.auth.code_at(clock_a.now());
    let (_, answer) = try_code(&pair, a, &first).await;
    expect_status(&answer, StatusCode::OK, "behind: A accepts the code");
    let (_, answer) = try_code(&pair, &b, &first).await;
    expect_status(
        &answer,
        StatusCode::UNAUTHORIZED,
        "behind: B refuses the code A accepted",
    );

    // Both clocks read the same instant. A then takes its next code, and B takes the one after.
    clock_b.advance(STEP);
    clock_a.advance(STEP);
    clock_b.advance(STEP);
    let second = pair.auth.code_at(clock_a.now());
    let (_, answer) = try_code(&pair, a, &second).await;
    expect_status(&answer, StatusCode::OK, "aligned: A takes the next code");
    clock_a.advance(STEP);
    clock_b.advance(STEP);
    let third = pair.auth.code_at(clock_b.now());
    let (_, answer) = try_code(&pair, &b, &third).await;
    expect_status(&answer, StatusCode::OK, "aligned: B takes the next code");

    // B is now 30 seconds ahead of A. B accepts the code of its own step. A's window reaches that step, so A
    // refuses the same code as a replay.
    clock_b.advance(STEP);
    let fourth = pair.auth.code_at(clock_b.now());
    let (_, answer) = try_code(&pair, &b, &fourth).await;
    expect_status(&answer, StatusCode::OK, "ahead: B accepts the code");
    let (_, answer) = try_code(&pair, a, &fourth).await;
    expect_status(
        &answer,
        StatusCode::UNAUTHORIZED,
        "ahead: A refuses the code B accepted",
    );

    // Realign, then the next code works on each replica.
    clock_a.advance(STEP);
    clock_a.advance(STEP);
    clock_b.advance(STEP);
    let fifth = pair.auth.code_at(clock_a.now());
    let (_, answer) = try_code(&pair, a, &fifth).await;
    expect_status(&answer, StatusCode::OK, "realigned: A takes the next code");
    clock_a.advance(STEP);
    clock_b.advance(STEP);
    let sixth = pair.auth.code_at(clock_b.now());
    let (_, answer) = try_code(&pair, &b, &sixth).await;
    expect_status(&answer, StatusCode::OK, "realigned: B takes the next code");

    assert_eq!(
        audit_count(a, "user.signin", None).await,
        6,
        "each accepted code is audited once"
    );
    assert_eq!(
        audit_count(a, "user.signin.failure", Some("code_replayed")).await,
        2,
        "each code accepted on one replica is a replay on the other"
    );
}

/// A sign-in on A races a reset finish on B. Whichever commits first, no session from the replaced pair is
/// live afterwards, and the replacement pair signs in.
async fn sign_in_and_reset_race_leaves_no_session(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(pair) = with_pair(backend, &clock, None, "victim").await else {
        return;
    };
    let b = pair.server.replica_with_clock(clock.clock()).await;
    let reset_token = issue_reset(&pair.server, &pair.bearer, &pair.user).await;
    clock.advance(STEP);
    let old_code = pair.auth.code_at(clock.now());

    // B starts the reset. The replacement's authenticator comes from the start response.
    let client = plain_client();
    let started = post_password(
        &client,
        &b,
        "/reset/password/start",
        &json!({ "token": reset_token }),
    )
    .await;
    expect_status(&started, StatusCode::OK, "the reset starts on B");
    let started = started.json();
    let replacement = TestAuthenticator::from_start(&started);
    let replacement_password = new_password();
    let replacement_code = replacement.code_at(clock.now());
    let finish = json!({
        "token": reset_token,
        "ceremony_id": started["ceremony_id"],
        "password": replacement_password,
        "code": replacement_code,
    });

    // The old pair signs in on A while B finishes the reset.
    let (signed_in, finished) = tokio::join!(
        signin_password_attempt(&pair.server, pair.username, &pair.password, &old_code, "/"),
        post_password(&client, &b, "/reset/password/finish", &finish),
    );
    expect_status(
        &finished,
        StatusCode::OK,
        "the reset finish completes, as nothing else spends its link",
    );
    let (browser, answer) = signed_in;
    assert!(
        answer.status == StatusCode::OK || answer.status == StatusCode::UNAUTHORIZED,
        "the old pair's sign-in is accepted or refused as a 401, got {}",
        answer.status
    );
    assert!(
        !is_signed_in(&pair.server, &browser).await,
        "no session from the replaced pair is live after the reset"
    );

    // The replacement pair signs in on B, at the next step.
    clock.advance(STEP);
    let _browser = signin_password(&b, pair.username, &replacement_password, &replacement).await;
}

/// A passkey reset on A and a password reset on B, through one link. Exactly one finish wins, the other is
/// refused with 410, and one factor remains: the winner's.
async fn two_reset_finishes_with_different_kinds_have_one_winner(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(server) = start(backend, &clock, None).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "admin").await;
    let bearer = admin_bearer(&server, &admin).await;
    let (user, _enrollment) = create_user(&server, &bearer, "keyholder").await;
    enroll_user_passkey(&server, user.clone()).await;
    let b = server.replica_with_clock(clock.clock()).await;
    let token = issue_reset(&server, &bearer, &user).await;
    let client = plain_client();

    // The passkey side starts on A, and the password side starts on B. Both use the one link.
    let (status, passkey_start) = post_json(
        &client,
        &server,
        "/reset/passkey/start",
        json!({ "token": token }),
    )
    .await;
    assert!(status == StatusCode::OK, "the passkey reset starts on A");
    let mut replacement_key = TestPasskey::resident();
    let credential = replacement_key.register(&server.issuer, &passkey_start["options"]);
    let pair_start = post_password(
        &client,
        &b,
        "/reset/password/start",
        &json!({ "token": token }),
    )
    .await;
    expect_status(
        &pair_start,
        StatusCode::OK,
        "the password reset starts on B",
    );
    let pair_start = pair_start.json();
    let authenticator = TestAuthenticator::from_start(&pair_start);
    let password = new_password();
    let code = authenticator.code_at(clock.now());
    let pair_finish = json!({
        "token": token,
        "ceremony_id": pair_start["ceremony_id"],
        "password": password,
        "code": code,
    });

    let (passkey_done, pair_done) = tokio::join!(
        post_json(
            &client,
            &server,
            "/reset/passkey/finish",
            json!({
                "token": token,
                "ceremony_id": passkey_start["ceremony_id"],
                "credential": credential,
            }),
        ),
        post_password(&client, &b, "/reset/password/finish", &pair_finish),
    );
    let (passkey_status, _) = passkey_done;
    let pair_status = pair_done.status;
    let one_each = (passkey_status == StatusCode::OK && pair_status == StatusCode::GONE)
        || (passkey_status == StatusCode::GONE && pair_status == StatusCode::OK);
    assert!(
        one_each,
        "one finish answers 200 and the other 410, got {passkey_status} and {pair_status}"
    );

    let tenant = server.app_state.tenant.id.clone();
    let passkeys = server
        .app_state
        .store
        .passkeys_for_user(&tenant, &user)
        .await
        .expect("read the passkeys")
        .len();
    let pair_kept = server
        .app_state
        .store
        .password_credential(&tenant, &user)
        .await
        .expect("read the password pair")
        .is_some();
    assert!(
        passkeys + usize::from(pair_kept) == 1,
        "the reset leaves exactly one factor"
    );
    assert!(
        pair_kept == (pair_status == StatusCode::OK),
        "the factor left is the winner's"
    );
    if pair_kept {
        clock.advance(STEP);
        let _browser = signin_password(&b, "keyholder", &password, &authenticator).await;
    }
}

/// Thirty wrong codes sent at once to two replicas share one budget: exactly 20 are recorded as misses, and the
/// rest are refused as spent. Every attempt charges the password bucket once.
async fn budgets_are_shared_by_replicas(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    // The password bucket shares the account limit, so the limit is raised to fit the attempts. The code
    // budget is fixed at 20 by the sign-in route, so the budget itself is not changed.
    let limits = RateLimits {
        account: 100,
        ..RateLimits::default()
    };
    let Some(pair) = with_pair(backend, &clock, Some(limits), "budget").await else {
        return;
    };
    let Pair {
        server,
        username,
        password,
        auth,
        ..
    } = pair;
    let server = Arc::new(server);
    let replica = Arc::new(server.replica_with_clock(clock.clock()).await);
    let wrong = auth.wrong_code_at(clock.now());

    // Thirty attempts with the right password and a wrong code, all sent at once, half to each replica.
    let tasks: Vec<_> = (0..30)
        .map(|n| {
            let target = if n % 2 == 0 {
                Arc::clone(&server)
            } else {
                Arc::clone(&replica)
            };
            let (username, password, wrong) =
                (username.to_owned(), password.clone(), wrong.clone());
            tokio::spawn(async move {
                let (_browser, answer) =
                    signin_password_attempt(&target, &username, &password, &wrong, "/").await;
                answer.status
            })
        })
        .collect();
    let mut statuses = Vec::with_capacity(tasks.len());
    for task in tasks {
        statuses.push(task.await.expect("the sign-in task finishes"));
    }
    assert!(
        statuses.iter().all(|s| *s == StatusCode::UNAUTHORIZED),
        "every wrong code is refused as the same 401, got {statuses:?}"
    );

    assert_eq!(
        audit_count(&server, "user.signin.failure", Some("invalid_code")).await,
        20,
        "the shared budget records exactly 20 misses"
    );
    assert_eq!(
        audit_count(&server, "user.signin.failure", Some("code_budget_spent")).await,
        10,
        "the other 10 attempts are refused as spent"
    );
    assert_eq!(
        server.rate_limit_charges_for_tests("password").await,
        30,
        "every attempt charges the password bucket once"
    );
    // The stored count of a bucket stops at one above its limit, so the code bucket reads 21.
    assert_eq!(
        server.rate_limit_charges_for_tests("totp").await,
        21,
        "the code bucket holds the budget plus one, its stored cap"
    );
}

#[tokio::test]
async fn one_code_signs_in_once_across_replicas_sqlite() {
    one_code_signs_in_once_across_replicas(Backend::Sqlite).await;
}

#[tokio::test]
async fn one_code_signs_in_once_across_replicas_postgres() {
    one_code_signs_in_once_across_replicas(Backend::Postgres).await;
}

#[tokio::test]
async fn replicas_with_different_clocks_do_not_replay_sqlite() {
    replicas_with_different_clocks_do_not_replay(Backend::Sqlite).await;
}

#[tokio::test]
async fn replicas_with_different_clocks_do_not_replay_postgres() {
    replicas_with_different_clocks_do_not_replay(Backend::Postgres).await;
}

#[tokio::test]
async fn sign_in_and_reset_race_leaves_no_session_sqlite() {
    sign_in_and_reset_race_leaves_no_session(Backend::Sqlite).await;
}

#[tokio::test]
async fn sign_in_and_reset_race_leaves_no_session_postgres() {
    sign_in_and_reset_race_leaves_no_session(Backend::Postgres).await;
}

#[tokio::test]
async fn two_reset_finishes_with_different_kinds_have_one_winner_sqlite() {
    two_reset_finishes_with_different_kinds_have_one_winner(Backend::Sqlite).await;
}

#[tokio::test]
async fn two_reset_finishes_with_different_kinds_have_one_winner_postgres() {
    two_reset_finishes_with_different_kinds_have_one_winner(Backend::Postgres).await;
}

#[tokio::test]
async fn budgets_are_shared_by_replicas_sqlite() {
    budgets_are_shared_by_replicas(Backend::Sqlite).await;
}

#[tokio::test]
async fn budgets_are_shared_by_replicas_postgres() {
    budgets_are_shared_by_replicas(Backend::Postgres).await;
}
