//! Password and authenticator-app sign-in, setup and recovery over HTTP, on both stores. A user without a passkey
//! pairs a password with a TOTP key through an enrollment or reset link, then signs in with both in one POST. A
//! password alone never signs anyone in. Account changes need a recent sign-in and this server's origin.
//!
//! These cases pin the routes' answers exactly. Until the routes exist they fail with `404`. The throttles have
//! their own cases, so every test here raises the limits and moves time by hand with a [`ManualClock`].
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use base64::Engine as _;
use common::*;
use hatid::{CLI_CLIENT_ID, UserId};
use hatid_server::enrollment::new_token;
use hatid_server::store::{SecretHash, SessionRow};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

/// The loopback redirect the CLI registers. Any port matches.
const REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const ADMIN_REQUEST: &str = "openid profile groups hatid:admin";
const SIGN_IN_SCOPE: &str = "openid profile groups";
/// The one answer every refused sign-in gets, whatever was wrong.
const REFUSED: &str =
    "Those details did not sign you in. Check them, wait for a new code, and try again.";
/// The window an account change needs a sign-in from.
const RECENT_SIGN_IN: Duration = Duration::minutes(5);

/// One TOTP step. A test moves its clock by this much before the next code it needs.
fn step() -> Duration {
    Duration::seconds(30)
}

/// A password that is new for each call, so no test relies on a fixed secret. It is at least 12 characters.
fn fresh_password(tag: &str) -> String {
    format!("{tag}-{}", Uuid::new_v4().simple())
}

/// The origin the browser reports for the server, such as `http://localhost:8080`.
fn origin_of(server: &TestServer) -> String {
    server.issuer.origin().ascii_serialization()
}

/// Starts a server whose clock a test moves by hand, with the limits raised so that no functional case meets a
/// throttle. Returns `None` for PostgreSQL when `HATID_TEST_POSTGRES_URL` is unset.
async fn start(backend: Backend) -> Option<(TestServer, ManualClock)> {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let options = TestOptions {
        rate_limits: Some(hatid_server::config::RateLimits {
            ip: 1_000,
            account: 1_000,
            token_ip: 1_000,
            client: 1_000,
        }),
        rate_clock: Some(clock.clock()),
        ..TestOptions::default()
    };
    let server = TestServer::try_start_with(backend, options).await;
    if server.is_none() {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
    }
    server.map(|server| (server, clock))
}

/// Asserts the one refusal every bad sign-in gets: `401`, the fixed text, and no cookie.
fn assert_refused(answer: &PasswordAnswer) {
    assert_eq!(
        answer.status,
        StatusCode::UNAUTHORIZED,
        "a refused sign-in answers 401"
    );
    assert!(
        answer.json() == json!({ "error": REFUSED }),
        "a refused sign-in answers the fixed text"
    );
    assert!(!answer.sets_cookie(), "a refused sign-in sets no cookie");
}

/// Asserts that a setup finished and redirected to the sign-in page.
fn assert_password_ready(answer: &PasswordAnswer) {
    assert_eq!(answer.status, StatusCode::OK, "the setup finishes with 200");
    assert!(
        answer.json()["redirect"] == "/signin?notice=password-ready",
        "the setup names the sign-in page"
    );
    assert!(!answer.sets_cookie(), "a setup signs no one in");
}

/// The token in an enrollment or reset link.
fn token_of(link: &str) -> String {
    Url::parse(link)
        .expect("the link is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "token").then(|| value.into_owned()))
        .expect("the link carries a token")
}

/// Runs `/authorize` and `/token` for the CLI client as the signed-in `browser`, and returns the token response.
async fn token_response(server: &TestServer, browser: &reqwest::Client, scope: &str) -> Value {
    let target = authorize_url(server, scope, &[]);
    let response = browser.get(target).send().await.expect("send /authorize");
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .expect("authorize redirects");
    let redirect = server.base.join(&location).expect("Location is a URL");
    let code = redirect
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .expect("the authorize redirect carries a code");
    exchange_code(server, &code).await
}

/// The `/authorize` URL for the CLI client asking for `scope`, with `extra` pairs added after the PKCE pairs.
fn authorize_url(server: &TestServer, scope: &str, extra: &[(&str, &str)]) -> Url {
    let mut target = server.base.join("authorize").expect("authorize path");
    target
        .query_pairs_mut()
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", CLI_CLIENT_ID),
            ("redirect_uri", REDIRECT),
            ("scope", scope),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
        ])
        .extend_pairs(extra.iter().copied());
    target
}

/// Exchanges an authorization code at `/token` for the CLI client.
async fn exchange_code(server: &TestServer, code: &str) -> Value {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("client_id", CLI_CLIENT_ID),
            ("code_verifier", VERIFIER),
        ])
        .finish();
    let response = plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(body)
        .send()
        .await
        .expect("send /token");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the token request succeeds"
    );
    response.json::<Value>().await.expect("a token response")
}

/// An admin API request with an optional bearer header and JSON body. Returns the status and the parsed body.
async fn api(
    server: &TestServer,
    method: Method,
    path: &str,
    authorization: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = plain_client()
        .request(method, server.base.join(path).expect("path"))
        .header(reqwest::header::AUTHORIZATION, authorization);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.expect("send the request");
    let status = response.status();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    (status, body)
}

/// A bearer header for an administrator, made by a passkey sign-in and the token endpoint.
async fn admin_bearer(server: &TestServer) -> String {
    let (browser, _passkey) = register_admin_with_passkey(server, "alice").await;
    let tokens = token_response(server, &browser, ADMIN_REQUEST).await;
    format!(
        "Bearer {}",
        tokens["access_token"]
            .as_str()
            .expect("the token response carries an access token")
    )
}

/// Creates `username` through the admin API. Returns the user's ID and the token of the enrollment link.
async fn create_user(server: &TestServer, admin: &str, username: &str) -> (UserId, String) {
    let (status, body) = api(
        server,
        Method::POST,
        "/api/v1/users",
        admin,
        Some(json!({ "username": username, "display_name": username })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "the admin creates the user");
    let id = Uuid::parse_str(body["user"]["id"].as_str().expect("the user has an ID"))
        .expect("the ID is a UUID");
    let token = token_of(body["enrollment_url"].as_str().expect("an enrollment link"));
    (UserId(id), token)
}

/// Issues a reset link for `user` through the admin API, and returns its token. Issuing changes nothing for the user.
async fn issue_reset(server: &TestServer, admin: &str, user: &UserId) -> String {
    let (status, body) = api(
        server,
        Method::POST,
        &format!("/api/v1/users/{}/reset", user.0),
        admin,
        None,
    )
    .await;
    assert!(status.is_success(), "the admin issues a reset link");
    token_of(body["reset_url"].as_str().expect("a reset link"))
}

/// Reissues the enrollment link of `user` through the admin API, which replaces the earlier link.
async fn reissue_enrollment(server: &TestServer, admin: &str, user: &UserId) -> String {
    let (status, body) = api(
        server,
        Method::POST,
        &format!("/api/v1/users/{}/enrollment", user.0),
        admin,
        None,
    )
    .await;
    assert!(
        status.is_success(),
        "the admin reissues the enrollment link"
    );
    token_of(body["enrollment_url"].as_str().expect("an enrollment link"))
}

/// Disables `user` through the admin API.
async fn disable(server: &TestServer, admin: &str, user: &UserId) {
    let (status, _) = api(
        server,
        Method::POST,
        &format!("/api/v1/users/{}/disable", user.0),
        admin,
        None,
    )
    .await;
    assert!(status.is_success(), "the admin disables the user");
}

/// Starts a password setup through `flow` (`enroll` or `reset`) and `token`. Returns the start response and the
/// authenticator it enrolls. Asserts that the setup starts.
async fn start_link(server: &TestServer, flow: &str, token: &str) -> (Value, TestAuthenticator) {
    let answer = post_password(
        &plain_client(),
        server,
        &format!("/{flow}/password/start"),
        &json!({ "token": token }),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "the {flow} setup starts");
    let started = answer.json();
    let authenticator = TestAuthenticator::from_start(&started);
    (started, authenticator)
}

/// Finishes a password setup through `flow` and `token`, for the ceremony `started`, with the given password and code.
async fn finish_link(
    server: &TestServer,
    flow: &str,
    token: &str,
    started: &Value,
    password: &str,
    code: &str,
) -> PasswordAnswer {
    post_password(
        &plain_client(),
        server,
        &format!("/{flow}/password/finish"),
        &json!({
            "token": token,
            "ceremony_id": started["ceremony_id"],
            "password": password,
            "code": code,
        }),
    )
    .await
}

/// The ID of the setup ceremony in `started`.
fn ceremony_of(started: &Value) -> Uuid {
    Uuid::parse_str(
        started["ceremony_id"]
            .as_str()
            .expect("the start names a ceremony"),
    )
    .expect("the ceremony ID is a UUID")
}

/// A session for `user` that signed in at `created_at`, stored as the server stores a sign-in. Used to test the
/// five-minute window without waiting for it to pass.
async fn session_signed_in_at(
    server: &TestServer,
    user: &UserId,
    created_at: OffsetDateTime,
) -> reqwest::Client {
    let raw = new_token();
    server
        .app_state
        .store
        .create_session(SessionRow {
            id_hash: SecretHash::of(&raw),
            tenant_id: server.app_state.tenant.id.clone(),
            user_id: user.clone(),
            created_at,
            expires_at: created_at + Duration::days(14),
        })
        .await
        .expect("store the session");
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::COOKIE,
        format!("hatid_session={raw}")
            .parse()
            .expect("a cookie header"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("build an HTTP client")
}

/// Asserts that a `GET` of `path` with `browser` does not answer `200`, so the session no longer opens the page.
async fn assert_page_closed(browser: &reqwest::Client, server: &TestServer, path: &str, why: &str) {
    let status = browser
        .get(server.base.join(path).expect("page path"))
        .send()
        .await
        .expect("send the request")
        .status();
    assert!(status != StatusCode::OK, "{why}");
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

async fn a_user_without_a_passkey_enrolls_signs_in_and_recovers(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let admin = admin_bearer(&server).await;
    let (user, enrollment) = create_user(&server, &admin, "pat").await;
    let first = fresh_password("first");
    let first_pair = enroll_user_password(&server, &enrollment, &first).await;

    clock.advance(step());
    let old_browser = signin_password(&server, "pat", &first, &first_pair).await;

    // Issuing a reset changes nothing; the replacement pair replaces every factor when its setup finishes.
    let reset = issue_reset(&server, &admin, &user).await;
    clock.advance(step());
    let second = fresh_password("second");
    let replacement = reset_user_password(&server, &reset, &second).await;

    clock.advance(step());
    let (_, old) = signin_password_attempt(
        &server,
        "pat",
        &first,
        &first_pair.code_at(server_time(&server)),
        "/",
    )
    .await;
    assert_refused(&old);
    assert_page_closed(
        &old_browser,
        &server,
        "account",
        "the reset ends the session it replaced",
    )
    .await;
    signin_password(&server, "pat", &second, &replacement).await;
}

async fn no_session_without_both_factors(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let admin = admin_bearer(&server).await;
    let (_user, enrollment) = create_user(&server, &admin, "pat").await;
    let password = fresh_password("both");
    let pair = enroll_user_password(&server, &enrollment, &password).await;
    clock.advance(step());
    let now = server_time(&server);

    let (_, wrong_code) =
        signin_password_attempt(&server, "pat", &password, &pair.wrong_code_at(now), "/").await;
    assert_refused(&wrong_code);

    let (_, short_code) = signin_password_attempt(&server, "pat", &password, "12345", "/").await;
    assert_refused(&short_code);

    let missing = post_password(
        &cookie_client(),
        &server,
        "/signin/password",
        &json!({ "username": "pat", "password": password, "return_to": "/" }),
    )
    .await;
    assert_eq!(
        missing.status,
        StatusCode::BAD_REQUEST,
        "a body with no code is malformed"
    );
    assert!(!missing.sets_cookie(), "a malformed sign-in sets no cookie");

    let (_, wrong_password) = signin_password_attempt(
        &server,
        "pat",
        "not-the-password-at-all",
        &pair.code_at(now),
        "/",
    )
    .await;
    assert_refused(&wrong_password);

    // None of the refusals spent the step, so the right pair still signs in.
    signin_password(&server, "pat", &password, &pair).await;
}

async fn every_refusal_looks_the_same(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let admin = admin_bearer(&server).await;
    let (_pat, enrollment) = create_user(&server, &admin, "pat").await;
    let password = fresh_password("pat");
    let pair = enroll_user_password(&server, &enrollment, &password).await;
    let (_nopair, _unused) = create_user(&server, &admin, "nopair").await;
    let (gone, enrollment_gone) = create_user(&server, &admin, "gone").await;
    let gone_password = fresh_password("gone");
    let gone_pair = enroll_user_password(&server, &enrollment_gone, &gone_password).await;
    clock.advance(step());
    let now = server_time(&server);
    disable(&server, &admin, &gone).await;

    let mut refusals = Vec::new();
    let (_, unknown) =
        signin_password_attempt(&server, "nobody", &password, &pair.code_at(now), "/").await;
    refusals.push(("an unknown user", unknown));
    let (_, no_pair) =
        signin_password_attempt(&server, "nopair", &fresh_password("nopair"), "123456", "/").await;
    refusals.push(("a user without a pair", no_pair));
    let (_, wrong_password) = signin_password_attempt(
        &server,
        "pat",
        &fresh_password("wrong"),
        &pair.code_at(now),
        "/",
    )
    .await;
    refusals.push(("a wrong password", wrong_password));
    let (_, wrong_code) =
        signin_password_attempt(&server, "pat", &password, &pair.wrong_code_at(now), "/").await;
    refusals.push(("a wrong code", wrong_code));
    let (_, disabled) = signin_password_attempt(
        &server,
        "gone",
        &gone_password,
        &gone_pair.code_at(now),
        "/",
    )
    .await;
    refusals.push(("a disabled user", disabled));

    // A replay: the first sign-in with this code succeeds, and the same code is then refused.
    let (_, first) =
        signin_password_attempt(&server, "pat", &password, &pair.code_at(now), "/").await;
    assert_eq!(first.status, StatusCode::OK, "the first sign-in succeeds");
    let (_, replay) =
        signin_password_attempt(&server, "pat", &password, &pair.code_at(now), "/").await;
    refusals.push(("a replayed code", replay));

    let shape = |answer: &PasswordAnswer| {
        (
            answer.status,
            answer.header("content-type").map(str::to_owned),
            answer.header("cache-control").map(str::to_owned),
            answer.text.clone(),
        )
    };
    let (_, reference) = refusals.first().expect("there are refusals");
    assert_refused(reference);
    assert_eq!(
        reference.header("cache-control"),
        Some("no-store"),
        "a refusal is not cached"
    );
    for (name, answer) in &refusals {
        assert!(
            shape(answer) == shape(reference),
            "{name} answers exactly as a refused sign-in does"
        );
    }
}

async fn the_setup_code_cannot_sign_in(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let admin = admin_bearer(&server).await;
    let (_user, enrollment) = create_user(&server, &admin, "pat").await;
    let password = fresh_password("setup");
    let pair = enroll_user_password(&server, &enrollment, &password).await;

    let (_, same_code) = signin_password_attempt(
        &server,
        "pat",
        &password,
        &pair.code_at(server_time(&server)),
        "/",
    )
    .await;
    assert_refused(&same_code);

    clock.advance(step());
    signin_password(&server, "pat", &password, &pair).await;
}

async fn a_wrong_code_keeps_the_setup(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let admin = admin_bearer(&server).await;
    let (_user, enrollment) = create_user(&server, &admin, "pat").await;
    let password = fresh_password("keep");
    let (started, pair) = start_link(&server, "enroll", &enrollment).await;
    let now = server_time(&server);

    for _ in 0..4 {
        let wrong = finish_link(
            &server,
            "enroll",
            &enrollment,
            &started,
            &password,
            &pair.wrong_code_at(now),
        )
        .await;
        assert_eq!(
            wrong.status,
            StatusCode::BAD_REQUEST,
            "a wrong code is refused and the setup goes on"
        );
    }
    let right = finish_link(
        &server,
        "enroll",
        &enrollment,
        &started,
        &password,
        &pair.code_at(now),
    )
    .await;
    assert_password_ready(&right);

    clock.advance(step());
    signin_password(&server, "pat", &password, &pair).await;
}

async fn a_setup_allows_five_wrong_codes(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let admin = admin_bearer(&server).await;
    let (user, enrollment) = create_user(&server, &admin, "pat").await;
    let old_password = fresh_password("old");
    let old_pair = enroll_user_password(&server, &enrollment, &old_password).await;

    let reset = issue_reset(&server, &admin, &user).await;
    let (started, pair) = start_link(&server, "reset", &reset).await;
    let new_password = fresh_password("new");
    let now = server_time(&server);
    for _ in 0..5 {
        let wrong = finish_link(
            &server,
            "reset",
            &reset,
            &started,
            &new_password,
            &pair.wrong_code_at(now),
        )
        .await;
        assert_eq!(
            wrong.status,
            StatusCode::BAD_REQUEST,
            "each of the five wrong codes is refused"
        );
    }
    let spent = finish_link(
        &server,
        "reset",
        &reset,
        &started,
        &new_password,
        &pair.code_at(now),
    )
    .await;
    assert_eq!(
        spent.status,
        StatusCode::GONE,
        "a sixth attempt on the same setup is refused, even with the right code"
    );

    // The old factors are unchanged, so the account still signs in with them.
    clock.advance(step());
    signin_password(&server, "pat", &old_password, &old_pair).await;

    // The same link starts a new setup, with a new key.
    clock.advance(step());
    let (restarted, fresh) = start_link(&server, "reset", &reset).await;
    let finished = finish_link(
        &server,
        "reset",
        &reset,
        &restarted,
        &new_password,
        &fresh.code_at(server_time(&server)),
    )
    .await;
    assert_password_ready(&finished);
    clock.advance(step());
    signin_password(&server, "pat", &new_password, &fresh).await;
}

async fn password_policy_is_applied_as_typed(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let admin = admin_bearer(&server).await;
    let (_pat, enrollment) = create_user(&server, &admin, "pat").await;
    let (started, pair) = start_link(&server, "enroll", &enrollment).await;
    let now = server_time(&server);

    let too_short = finish_link(
        &server,
        "enroll",
        &enrollment,
        &started,
        "abcdefghijk",
        &pair.code_at(now),
    )
    .await;
    assert_eq!(
        too_short.status,
        StatusCode::BAD_REQUEST,
        "eleven characters are refused"
    );

    // The refusal keeps the setup: the same ceremony and key take a password that meets the rule.
    let twelve_non_ascii = "ñ".repeat(12);
    let accepted = finish_link(
        &server,
        "enroll",
        &enrollment,
        &started,
        &twelve_non_ascii,
        &pair.code_at(now),
    )
    .await;
    assert_password_ready(&accepted);
    clock.advance(step());
    signin_password(&server, "pat", &twelve_non_ascii, &pair).await;

    let (_sixty, sixty_token) = create_user(&server, &admin, "sixty").await;
    let (sixty_started, sixty_pair) = start_link(&server, "enroll", &sixty_token).await;
    let sixty_four = format!("{}é", "x".repeat(63));
    let sixty_accepted = finish_link(
        &server,
        "enroll",
        &sixty_token,
        &sixty_started,
        &sixty_four,
        &sixty_pair.code_at(server_time(&server)),
    )
    .await;
    assert_password_ready(&sixty_accepted);

    // Spaces at either end are part of the password, so a trimmed copy does not sign in.
    let (_spaced, spaced_token) = create_user(&server, &admin, "spaced").await;
    let (spaced_started, spaced_pair) = start_link(&server, "enroll", &spaced_token).await;
    let padded = "  spaced out pass  ";
    let spaced = finish_link(
        &server,
        "enroll",
        &spaced_token,
        &spaced_started,
        padded,
        &spaced_pair.code_at(server_time(&server)),
    )
    .await;
    assert_password_ready(&spaced);
    clock.advance(step());
    signin_password(&server, "spaced", padded, &spaced_pair).await;
    let (_, trimmed) = signin_password_attempt(
        &server,
        "spaced",
        padded.trim(),
        &spaced_pair.code_at(server_time(&server)),
        "/",
    )
    .await;
    assert_refused(&trimmed);
}

async fn abandoned_and_expired_setup_leaves_the_account_unchanged(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let admin = admin_bearer(&server).await;
    let (user, enrollment) = create_user(&server, &admin, "pat").await;

    // An enrollment started and never finished: the link still starts a new one.
    let (_abandoned_setup, _authenticator) = start_link(&server, "enroll", &enrollment).await;
    let password = fresh_password("kept");
    let (started, pair) = start_link(&server, "enroll", &enrollment).await;
    let finished = finish_link(
        &server,
        "enroll",
        &enrollment,
        &started,
        &password,
        &pair.code_at(server_time(&server)),
    )
    .await;
    assert_password_ready(&finished);

    // A reset started and never finished: the old pair still signs in.
    clock.advance(step());
    let reset = issue_reset(&server, &admin, &user).await;
    let (_abandoned_reset, _authenticator) = start_link(&server, "reset", &reset).await;
    clock.advance(step());
    signin_password(&server, "pat", &password, &pair).await;

    // An expired setup is refused, and the link still works after it.
    let (_late, late_token) = create_user(&server, &admin, "late").await;
    let late_password = fresh_password("late");
    let (late_started, late_pair) = start_link(&server, "enroll", &late_token).await;
    server
        .set_ceremony_expiry_for_tests(
            ceremony_of(&late_started),
            OffsetDateTime::now_utc() - Duration::minutes(1),
        )
        .await;
    let expired = finish_link(
        &server,
        "enroll",
        &late_token,
        &late_started,
        &late_password,
        &late_pair.code_at(server_time(&server)),
    )
    .await;
    assert_eq!(expired.status, StatusCode::GONE, "an expired setup is 410");

    let (retry, retry_pair) = start_link(&server, "enroll", &late_token).await;
    clock.advance(step());
    let retried = finish_link(
        &server,
        "enroll",
        &late_token,
        &retry,
        &late_password,
        &retry_pair.code_at(server_time(&server)),
    )
    .await;
    assert_password_ready(&retried);
    clock.advance(step());
    signin_password(&server, "late", &late_password, &retry_pair).await;
}

async fn a_setup_is_bound_to_its_link_session_and_kind(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let admin = admin_bearer(&server).await;
    let (ann, ann_link) = create_user(&server, &admin, "ann").await;
    let (_ben, ben_link) = create_user(&server, &admin, "ben").await;
    let password = fresh_password("bound");

    // A setup started on one link does not finish on another.
    let (started, pair) = start_link(&server, "enroll", &ann_link).await;
    let now = server_time(&server);
    let other_link = finish_link(
        &server,
        "enroll",
        &ben_link,
        &started,
        &password,
        &pair.code_at(now),
    )
    .await;
    assert_eq!(
        other_link.status,
        StatusCode::GONE,
        "another link cannot finish the setup"
    );

    // A reissued link replaces the old one, so a setup begun on the old link cannot finish.
    let reissued = reissue_enrollment(&server, &admin, &ann).await;
    let old_link = finish_link(
        &server,
        "enroll",
        &ann_link,
        &started,
        &password,
        &pair.code_at(now),
    )
    .await;
    assert_eq!(
        old_link.status,
        StatusCode::GONE,
        "a setup on a replaced link is refused"
    );
    let (restarted, fresh) = start_link(&server, "enroll", &reissued).await;
    let fresh_done = finish_link(
        &server,
        "enroll",
        &reissued,
        &restarted,
        &password,
        &fresh.code_at(now),
    )
    .await;
    assert_password_ready(&fresh_done);

    // An enrollment setup does not finish through the reset route.
    let (ben_started, ben_pair) = start_link(&server, "enroll", &ben_link).await;
    let wrong_flow = finish_link(
        &server,
        "reset",
        &ben_link,
        &ben_started,
        &password,
        &ben_pair.code_at(now),
    )
    .await;
    assert_eq!(
        wrong_flow.status,
        StatusCode::GONE,
        "a setup of one kind does not finish as another"
    );
    let right_flow = finish_link(
        &server,
        "enroll",
        &ben_link,
        &ben_started,
        &password,
        &ben_pair.code_at(now),
    )
    .await;
    assert_password_ready(&right_flow);

    account_setup_is_bound_to_its_session(&server, &clock, &admin, &password).await;
}

/// An account setup started in one session does not finish in another, and finishes in the one that started it.
async fn account_setup_is_bound_to_its_session(
    server: &TestServer,
    clock: &ManualClock,
    admin: &str,
    password: &str,
) {
    let (_pat, pat_link) = create_user(server, admin, "pat").await;
    let (_quin, quin_link) = create_user(server, admin, "quin").await;
    let pat_pair = enroll_user_password(server, &pat_link, password).await;
    let quin_pair = enroll_user_password(server, &quin_link, password).await;
    clock.advance(step());
    let first_session = signin_password(server, "pat", password, &pat_pair).await;
    let second_session = signin_password(server, "quin", password, &quin_pair).await;

    let account = post_password(
        &first_session,
        server,
        "/account/password/start",
        &json!({}),
    )
    .await;
    assert_eq!(account.status, StatusCode::OK, "the account setup starts");
    let account_started = account.json();
    let replacement = TestAuthenticator::from_start(&account_started);
    let now = server_time(server);
    let other_session = post_password(
        &second_session,
        server,
        "/account/password/finish",
        &json!({
            "ceremony_id": account_started["ceremony_id"],
            "password": password,
            "code": replacement.code_at(now),
        }),
    )
    .await;
    assert_eq!(
        other_session.status,
        StatusCode::GONE,
        "another session cannot finish the account setup"
    );
    let own_session = post_password(
        &first_session,
        server,
        "/account/password/finish",
        &json!({
            "ceremony_id": account_started["ceremony_id"],
            "password": password,
            "code": replacement.code_at(now),
        }),
    )
    .await;
    assert_eq!(
        own_session.status,
        StatusCode::OK,
        "the session that started the setup finishes it"
    );
}

async fn password_routes_need_this_origin(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let admin = admin_bearer(&server).await;
    let (user, enrollment) = create_user(&server, &admin, "pat").await;
    let password = fresh_password("origin");
    let pair = enroll_user_password(&server, &enrollment, &password).await;
    clock.advance(step());
    let browser = signin_password(&server, "pat", &password, &pair).await;
    let (_newbie, newbie_link) = create_user(&server, &admin, "newbie").await;
    let reset = issue_reset(&server, &admin, &user).await;

    let scopes = ["password", "totp", "account"];
    let before = charge_counts(&server, &scopes).await;

    let routes = [
        ("/signin/password", json!({})),
        ("/enroll/password/start", json!({ "token": newbie_link })),
        (
            "/enroll/password/finish",
            json!({ "token": newbie_link, "ceremony_id": Uuid::new_v4(), "password": password, "code": "123456" }),
        ),
        ("/reset/password/start", json!({ "token": reset })),
        (
            "/reset/password/finish",
            json!({ "token": reset, "ceremony_id": Uuid::new_v4(), "password": password, "code": "123456" }),
        ),
        ("/account/password/start", json!({})),
        (
            "/account/password/finish",
            json!({ "ceremony_id": Uuid::new_v4(), "password": password, "code": "123456" }),
        ),
    ];
    let foreign = "https://evil.example";
    for (path, body) in &routes {
        for origin in [None, Some("null"), Some(foreign)] {
            let answer = post_raw(&browser, &server, path, origin, &body.to_string()).await;
            assert_eq!(
                answer.status,
                StatusCode::FORBIDDEN,
                "{path} refuses a missing, null or foreign origin"
            );
        }
    }
    for origin in [None, Some("null"), Some(foreign)] {
        let request = browser
            .post(server.base.join("account/password/remove").expect("path"))
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(String::new());
        let request = match origin {
            Some(origin) => request.header(reqwest::header::ORIGIN, origin),
            None => request,
        };
        let status = request.send().await.expect("send the request").status();
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "the removal form refuses a missing, null or foreign origin"
        );
    }
    assert!(
        charge_counts(&server, &scopes).await == before,
        "a refused origin charges no account, password or code budget"
    );
}

/// The attempt counts of `scopes`, summed over their buckets, in the same order.
async fn charge_counts(server: &TestServer, scopes: &[&str]) -> Vec<i64> {
    let mut counts = Vec::new();
    for scope in scopes {
        counts.push(server.rate_limit_charges_for_tests(scope).await);
    }
    counts
}

async fn malformed_bodies_do_not_echo_input(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let marker = format!("marker-{}", Uuid::new_v4().simple());
    let origin = origin_of(&server);

    let wrong_type = json!({
        "username": [marker],
        "password": "not-echoed",
        "code": "123456",
        "return_to": "/",
    })
    .to_string();
    let wrong_type = post_raw(
        &cookie_client(),
        &server,
        "/signin/password",
        Some(&origin),
        &wrong_type,
    )
    .await;
    assert_eq!(
        wrong_type.status,
        StatusCode::BAD_REQUEST,
        "a wrong-typed field is malformed"
    );
    assert!(
        !wrong_type.text.contains(&marker),
        "the answer does not echo the input"
    );

    let truncated = format!("{{\"password\": \"{marker}");
    let truncated = post_raw(
        &cookie_client(),
        &server,
        "/signin/password",
        Some(&origin),
        &truncated,
    )
    .await;
    assert_eq!(
        truncated.status,
        StatusCode::BAD_REQUEST,
        "invalid JSON is malformed"
    );
    assert!(
        !truncated.text.contains(&marker),
        "a JSON rejection does not echo the input"
    );
    assert!(
        wrong_type.text == truncated.text,
        "every malformed body gets the same fixed answer"
    );

    let setup = json!({
        "token": "not-a-real-link",
        "ceremony_id": Uuid::new_v4(),
        "password": [marker],
        "code": "123456",
    })
    .to_string();
    let setup = post_raw(
        &plain_client(),
        &server,
        "/enroll/password/finish",
        Some(&origin),
        &setup,
    )
    .await;
    assert_eq!(
        setup.status,
        StatusCode::BAD_REQUEST,
        "a setup body is malformed too"
    );
    assert!(
        !setup.text.contains(&marker),
        "a setup answer does not echo the input"
    );
}

async fn password_sign_in_completes_an_authorization(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let admin = admin_bearer(&server).await;
    let (_user, enrollment) = create_user(&server, &admin, "pat").await;
    let password = fresh_password("authz");
    let pair = enroll_user_password(&server, &enrollment, &password).await;
    clock.advance(step());

    // A fresh sign-in is demanded by max_age=0 and prompt=login, so a request without a session goes to sign-in.
    let target = authorize_url(
        &server,
        SIGN_IN_SCOPE,
        &[("max_age", "0"), ("prompt", "login")],
    );
    let return_to = format!("{}?{}", target.path(), target.query().unwrap_or_default());
    let asked = plain_client()
        .get(target)
        .send()
        .await
        .expect("send /authorize");
    let location = asked
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert!(
        location.starts_with("/signin"),
        "the authorization asks for a sign-in first"
    );

    let before = OffsetDateTime::now_utc().unix_timestamp();
    let (browser, signed_in) = signin_password_attempt(
        &server,
        "pat",
        &password,
        &pair.code_at(server_time(&server)),
        &return_to,
    )
    .await;
    assert_eq!(signed_in.status, StatusCode::OK, "the sign-in answers 200");
    assert!(
        signed_in.sets_cookie(),
        "the sign-in sets the session cookie"
    );
    let redirect = signed_in.json()["redirect"]
        .as_str()
        .expect("the sign-in names a redirect")
        .to_owned();

    // Follow the continuation to the callback. It may take a few local hops, but never back to sign-in.
    let mut next = redirect;
    let callback = loop {
        assert!(
            !next.starts_with("/signin"),
            "the continuation does not loop back to sign-in"
        );
        let hop = browser
            .get(server.base.join(&next).expect("a local redirect"))
            .send()
            .await
            .expect("follow the continuation");
        let location = hop
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
            .expect("the continuation redirects to the callback");
        if location.starts_with(REDIRECT) {
            break location;
        }
        next = location;
    };
    let code = Url::parse(&callback)
        .expect("the callback is a URL")
        .query_pairs()
        .filter(|(key, _)| key == "code")
        .map(|(_, value)| value.into_owned())
        .collect::<Vec<_>>();
    assert_eq!(code.len(), 1, "exactly one callback carries one code");

    let tokens = exchange_code(&server, &code[0]).await;
    let id_token = tokens["id_token"].as_str().expect("an ID token");
    let payload = id_token.split('.').nth(1).expect("a JWT payload");
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("the payload is base64url"),
    )
    .expect("the payload is JSON");
    let auth_time = claims["auth_time"].as_i64().expect("an auth_time claim");
    assert!(
        auth_time >= before,
        "auth_time is this sign-in, not an older one"
    );
}

async fn account_page_manages_the_pair(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let admin = admin_bearer(&server).await;
    let (user, enrollment) = create_user(&server, &admin, "pat").await;
    let first = fresh_password("first");
    let first_pair = enroll_user_password(&server, &enrollment, &first).await;
    clock.advance(step());
    let browser = signin_password(&server, "pat", &first, &first_pair).await;

    let page = browser
        .get(server.base.join("account").expect("account path"))
        .send()
        .await
        .expect("send the request");
    assert_eq!(page.status(), StatusCode::OK, "the account page opens");
    let page = page.text().await.expect("read the page");
    assert!(
        !page.contains("$argon2"),
        "the account page shows no password hash"
    );

    // Setting a pair while signed in starts a setup that only the session can finish.
    let started = post_password(&browser, &server, "/account/password/start", &json!({})).await;
    assert_eq!(started.status, StatusCode::OK, "the account setup starts");
    let started = started.json();
    let replacement = TestAuthenticator::from_start(&started);
    let key_text = started["key"]
        .as_str()
        .expect("the setup names a key")
        .to_owned();
    clock.advance(step());
    let second = fresh_password("second");
    let replaced = post_password(
        &browser,
        &server,
        "/account/password/finish",
        &json!({
            "ceremony_id": started["ceremony_id"],
            "password": second,
            "code": replacement.code_at(server_time(&server)),
        }),
    )
    .await;
    assert_eq!(replaced.status, StatusCode::OK, "the replacement finishes");
    assert!(
        replaced.json()["redirect"] == "/account?notice=password-set",
        "the replacement names the account page"
    );

    // Changing a factor ends no other session, and the page never shows the key.
    let page = browser
        .get(server.base.join("account").expect("account path"))
        .send()
        .await
        .expect("send the request")
        .text()
        .await
        .expect("read the page");
    assert!(
        !page.contains(&key_text),
        "the account page shows no key after the setup"
    );
    clock.advance(step());
    let (_, old) = signin_password_attempt(
        &server,
        "pat",
        &first,
        &first_pair.code_at(server_time(&server)),
        "/",
    )
    .await;
    assert_refused(&old);
    let _second_browser = signin_password(&server, "pat", &second, &replacement).await;
    remove_the_pair(&server, &clock, &user, &browser, &second, &replacement).await;
}

/// Removing the pair: the last usable factor cannot go, a passkey lets it go, and a stale sign-in cannot start a
/// change at all.
async fn remove_the_pair(
    server: &TestServer,
    clock: &ManualClock,
    user: &UserId,
    browser: &reqwest::Client,
    second: &str,
    replacement: &TestAuthenticator,
) {
    // The last usable factor cannot be removed.
    let last = post_empty_form(browser, server, "/account/password/remove").await;
    assert_eq!(
        last.status,
        StatusCode::SEE_OTHER,
        "the removal answers 303"
    );
    assert!(
        last.header("location") == Some("/account?notice=last"),
        "removing the last factor is refused"
    );

    // With a passkey enrolled as well, the pair can go.
    let _passkey = enroll_user_passkey(server, user.clone()).await;
    let removed = post_empty_form(browser, server, "/account/password/remove").await;
    assert_eq!(
        removed.status,
        StatusCode::SEE_OTHER,
        "the removal answers 303"
    );
    assert!(
        removed.header("location") == Some("/account?notice=password-removed"),
        "the pair is removed"
    );
    clock.advance(step());
    let (_, gone) = signin_password_attempt(
        server,
        "pat",
        second,
        &replacement.code_at(server_time(server)),
        "/",
    )
    .await;
    assert_refused(&gone);
    // A sign-in older than five minutes cannot change the pair.
    let stale = session_signed_in_at(
        server,
        user,
        OffsetDateTime::now_utc() - RECENT_SIGN_IN - Duration::minutes(1),
    )
    .await;
    let refused = post_password(&stale, server, "/account/password/start", &json!({})).await;
    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "a stale sign-in cannot start a setup"
    );
}

on_both_backends!(
    a_user_without_a_passkey_enrolls_signs_in_and_recovers,
    no_session_without_both_factors,
    every_refusal_looks_the_same,
    the_setup_code_cannot_sign_in,
    a_wrong_code_keeps_the_setup,
    a_setup_allows_five_wrong_codes,
    password_policy_is_applied_as_typed,
    abandoned_and_expired_setup_leaves_the_account_unchanged,
    a_setup_is_bound_to_its_link_session_and_kind,
    password_routes_need_this_origin,
    malformed_bodies_do_not_echo_input,
    password_sign_in_completes_an_authorization,
    account_page_manages_the_pair,
);
