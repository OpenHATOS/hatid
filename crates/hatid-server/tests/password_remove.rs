//! `POST /account/password/remove` over HTTP, on both stores. The removal form has no fields, so an empty
//! same-origin POST is the whole request. A recent sign-in with a passkey and a password pair can drop the pair
//! and keep the passkey. Every refusal (another origin, a body over 8 KiB, any non-empty body) keeps the pair,
//! answers with `no-store`, and echoes none of the body.
//!
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set. Each test raises the
//! limits and moves time by hand with a [`ManualClock`], so no case meets a throttle or a replayed code.

use hatid::{CLI_CLIENT_ID, UserId};
use hatid_server::test_support::*;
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
/// The body limit the removal route must enforce on the actual body.
const BODY_LIMIT: usize = 8 * 1024;
/// The one answer every refused sign-in gets, whatever was wrong.
const REFUSED: &str =
    "Those details did not sign you in. Check them, wait for a new code, and try again.";
/// The text a refused removal shows. It names no field and echoes nothing from the request.
const NO_FIELDS: &str = "The removal form takes no fields, so this request was refused.";
/// A marker that appears only in refused bodies, so a test can see whether one was echoed back.
const ECHO_MARKER: &str = "echo-marker-9f2c";

/// One TOTP step. A test moves its clock by this much before the next code it needs.
fn step() -> Duration {
    Duration::seconds(30)
}

/// A password that is new for each call. It is at least 12 characters.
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

/// Asserts the one refusal a bad sign-in gets: `401`, the fixed text, and no cookie.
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

/// The token in an enrollment or reset link.
fn token_of(link: &str) -> String {
    Url::parse(link)
        .expect("the link is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "token").then(|| value.into_owned()))
        .expect("the link carries a token")
}

/// The `/authorize` URL for the CLI client asking for `scope`.
fn authorize_url(server: &TestServer, scope: &str) -> Url {
    let mut target = server.base.join("authorize").expect("authorize path");
    target.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", scope),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    target
}

/// Runs `/authorize` and `/token` for the CLI client as the signed-in `browser`, and returns the token response.
async fn token_response(server: &TestServer, browser: &reqwest::Client, scope: &str) -> Value {
    let response = browser
        .get(authorize_url(server, scope))
        .send()
        .await
        .expect("send /authorize");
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
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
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

/// The user `pat` with a password pair and a passkey, signed in with the pair so the session is recent.
struct MixedAccount {
    password: String,
    pair: TestAuthenticator,
    passkey: TestPasskey,
    browser: reqwest::Client,
}

/// Enrolls `pat` with a password pair through the enrollment link, adds a passkey, and signs in with the pair.
async fn mixed_account(server: &TestServer, clock: &ManualClock) -> MixedAccount {
    let admin = admin_bearer(server).await;
    let (user, enrollment) = create_user(server, &admin, "pat").await;
    let password = fresh_password("first");
    let pair = enroll_user_password(server, &enrollment, &password).await;
    let passkey = enroll_user_passkey(server, user).await;
    clock.advance(step());
    let browser = signin_password(server, "pat", &password, &pair).await;
    MixedAccount {
        password,
        pair,
        passkey,
        browser,
    }
}

/// Reads a raw response into a [`PasswordAnswer`], so a test can check its status, headers and body.
async fn read_answer(response: reqwest::Response) -> PasswordAnswer {
    let status = response.status();
    let headers = response.headers().clone();
    let text = response.text().await.expect("read the response body");
    PasswordAnswer {
        status,
        headers,
        text,
    }
}

/// Posts `body` as the removal form, with `origin` as the `Origin` header when it is given. `None` sends no
/// `Origin` at all.
async fn post_remove(
    client: &reqwest::Client,
    server: &TestServer,
    origin: Option<&str>,
    body: String,
) -> PasswordAnswer {
    let mut request = client
        .post(server.base.join("account/password/remove").expect("path"))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(body);
    if let Some(origin) = origin {
        request = request.header(reqwest::header::ORIGIN, origin);
    }
    read_answer(request.send().await.expect("send the request")).await
}

/// Asserts that the pair still signs in: a fresh code on a new step gives a session. The clock moves first, so
/// the code is not a replay of one the test already used.
async fn assert_pair_still_signs_in(
    server: &TestServer,
    clock: &ManualClock,
    password: &str,
    pair: &TestAuthenticator,
    why: &str,
) {
    clock.advance(step());
    let (_, answer) = signin_password_attempt(
        server,
        "pat",
        password,
        &pair.code_at(server_time(server)),
        "/",
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{why}");
    assert!(answer.sets_cookie(), "{why}");
}

async fn a_recent_mixed_account_removes_only_the_pair(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let mut account = mixed_account(&server, &clock).await;

    let removed = post_remove(
        &account.browser,
        &server,
        Some(&origin_of(&server)),
        String::new(),
    )
    .await;
    assert_eq!(
        removed.status,
        StatusCode::SEE_OTHER,
        "the removal answers 303"
    );
    assert!(
        removed.header("location") == Some("/account?notice=password-removed"),
        "the pair is removed and the account page says so"
    );
    assert!(
        removed.header("cache-control") == Some("no-store"),
        "the removal answer is not cached"
    );

    clock.advance(step());
    let (_, gone) = signin_password_attempt(
        &server,
        "pat",
        &account.password,
        &account.pair.code_at(server_time(&server)),
        "/",
    )
    .await;
    assert_refused(&gone);

    // The passkey is a factor of its own, so it still signs in.
    let _passkey_browser = signin(&server, &mut account.passkey).await;
}

async fn a_bad_origin_is_refused_no_store_and_keeps_the_pair(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let account = mixed_account(&server, &clock).await;

    for origin in [None, Some("null"), Some("https://evil.example")] {
        let answer = post_remove(&account.browser, &server, origin, String::new()).await;
        assert_eq!(
            answer.status,
            StatusCode::FORBIDDEN,
            "a missing, null or foreign origin is refused"
        );
        assert!(
            answer.header("cache-control") == Some("no-store"),
            "the 403 answer is not cached"
        );
        assert!(
            answer.text.contains("did not come from this server"),
            "the 403 names the cross-origin refusal"
        );
        assert!(
            !answer.text.contains(ECHO_MARKER),
            "the 403 does not echo the request"
        );
    }

    assert_pair_still_signs_in(
        &server,
        &clock,
        &account.password,
        &account.pair,
        "a refused origin keeps the pair",
    )
    .await;
}

async fn an_oversized_body_is_refused_and_keeps_the_pair(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let account = mixed_account(&server, &clock).await;
    let origin = origin_of(&server);

    // One byte past the limit, with a marker so a test can see whether any of it is echoed back.
    let oversized = format!(
        "{ECHO_MARKER}={}",
        "x".repeat(BODY_LIMIT + 1 - ECHO_MARKER.len() - 1)
    );
    assert_eq!(
        oversized.len(),
        BODY_LIMIT + 1,
        "the body is one byte over the limit"
    );
    let answer = post_remove(&account.browser, &server, Some(&origin), oversized).await;
    assert_eq!(
        answer.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "a body over 8 KiB is refused with 413"
    );
    assert!(
        answer.header("cache-control") == Some("no-store"),
        "the 413 answer is not cached"
    );
    assert!(answer.text.contains(NO_FIELDS), "the 413 names the refusal");
    assert!(
        !answer.text.contains(ECHO_MARKER),
        "the 413 does not echo the body"
    );

    assert_pair_still_signs_in(
        &server,
        &clock,
        &account.password,
        &account.pair,
        "an oversized body keeps the pair",
    )
    .await;
}

async fn a_nonempty_form_is_refused_and_keeps_the_pair(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let account = mixed_account(&server, &clock).await;
    let origin = origin_of(&server);

    // A short field, and a body exactly at the limit: both are non-empty, so both are refused.
    let short = format!("{ECHO_MARKER}=1");
    let at_limit = format!(
        "{ECHO_MARKER}={}",
        "y".repeat(BODY_LIMIT - ECHO_MARKER.len() - 1)
    );
    assert_eq!(
        at_limit.len(),
        BODY_LIMIT,
        "the body is exactly at the limit"
    );
    for body in [short, at_limit] {
        let answer = post_remove(&account.browser, &server, Some(&origin), body).await;
        assert_eq!(
            answer.status,
            StatusCode::BAD_REQUEST,
            "a non-empty removal form is refused with 400"
        );
        assert!(
            answer.header("cache-control") == Some("no-store"),
            "the 400 answer is not cached"
        );
        assert!(answer.text.contains(NO_FIELDS), "the 400 names the refusal");
        assert!(
            !answer.text.contains(ECHO_MARKER),
            "the 400 does not echo the body"
        );
        assert_pair_still_signs_in(
            &server,
            &clock,
            &account.password,
            &account.pair,
            "a non-empty form keeps the pair",
        )
        .await;
    }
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
    a_recent_mixed_account_removes_only_the_pair,
    a_bad_origin_is_refused_no_store_and_keeps_the_pair,
    an_oversized_body_is_refused_and_keeps_the_pair,
    a_nonempty_form_is_refused_and_keeps_the_pair,
);
