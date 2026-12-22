//! Secrets never reach storage. Over HTTP, on both stores, a password, the authenticator's manual-entry key and its raw
//! bytes, the enrollment and setup link tokens, the TOTP codes and the session cookie are searched for in every stored
//! value of every table and view. The scan runs before a setup, while a refused setup is open, after it finishes, and
//! after a sign-in and a refused sign-in. Secrets are long random strings or bytes, so they are matched as substrings.
//! A six-digit code is matched only as a whole value, or as a whole JSON string, number or key, so a run of digits
//! inside a longer value does not count. Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL`
//! is set.

use hatid_server::cli_support::cli_login;
use hatid_server::config::RateLimits;
use hatid_server::test_support::*;
use reqwest::StatusCode;
use reqwest::header::AUTHORIZATION;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use totp_rs::Secret;
use url::Url;
use uuid::Uuid;

/// Every case registers its cases on both stores, as the other integration tests do.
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

/// One TOTP step. The case moves its clock by this much before the sign-in that needs a fresh code.
fn step() -> Duration {
    Duration::seconds(30)
}

/// A server whose clock the case moves by hand, with the limits raised so that no step meets a throttle. Returns
/// `None` for PostgreSQL when `HATID_TEST_POSTGRES_URL` is unset.
async fn start_server(backend: Backend) -> Option<(TestServer, ManualClock)> {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let options = TestOptions {
        rate_limits: Some(RateLimits {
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

/// The administrator's bearer header, from a passkey sign-in and the command-line client's token.
async fn admin_bearer(server: &TestServer) -> String {
    let (browser, _passkey) = register_admin_with_passkey(server, "alice").await;
    let tokens = cli_login(server, &browser).await;
    format!("Bearer {}", tokens.access_token)
}

/// Creates `pat` through the admin API. Returns the token of the enrollment link.
async fn create_user(server: &TestServer, admin: &str) -> String {
    let response = plain_client()
        .post(server.base.join("api/v1/users").expect("the users path"))
        .header(AUTHORIZATION, admin)
        .json(&json!({ "username": "pat", "display_name": "pat" }))
        .send()
        .await
        .expect("send the request");
    assert_eq!(
        response.status(),
        StatusCode::CREATED,
        "the admin creates the user"
    );
    let body: Value = response.json().await.expect("a JSON body");
    Url::parse(body["enrollment_url"].as_str().expect("an enrollment link"))
        .expect("the link is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "token").then(|| value.into_owned()))
        .expect("the link carries a token")
}

/// One user's password setup and sign-in over HTTP, with every secret the scan looks for.
struct Case {
    server: TestServer,
    clock: ManualClock,
    client: reqwest::Client,
    link: String,
    password: String,
    refused_password: String,
    started: Value,
    authenticator: TestAuthenticator,
    /// Each secret, named for a failure message, with the bytes a leak would hold.
    secrets: Vec<(&'static str, Vec<u8>)>,
    /// Every six-digit code the case has sent, right or wrong.
    codes: Vec<String>,
}

/// The first value that contains `needle`, named as `table.column`. The name is not a secret.
fn stored_in(values: &[StoredValue], needle: &[u8]) -> Option<String> {
    values
        .iter()
        .find(|value| contains(&value.bytes, needle))
        .map(|value| format!("{}.{}", value.table, value.column))
}

/// Whether `haystack` contains `needle`. An empty needle never matches, so a secret cannot pass by being empty.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// The place of a stored value that holds `code` as a whole: the value itself, or a JSON string, number or key
/// in a value that is JSON. A digit run inside a longer value does not count.
fn code_stored_in(values: &[StoredValue], code: &str) -> Option<String> {
    values
        .iter()
        .find(|value| {
            value.bytes == code.as_bytes()
                || serde_json::from_slice::<Value>(&value.bytes)
                    .is_ok_and(|json| json_holds(&json, code))
        })
        .map(|value| format!("{}.{}", value.table, value.column))
}

/// Whether a JSON value holds `code` as a whole string, number or object key.
fn json_holds(value: &Value, code: &str) -> bool {
    match value {
        Value::String(text) => text == code,
        Value::Number(number) => number.to_string() == code,
        Value::Array(items) => items.iter().any(|item| json_holds(item, code)),
        Value::Object(fields) => fields
            .iter()
            .any(|(key, item)| key == code || json_holds(item, code)),
        Value::Null | Value::Bool(_) => false,
    }
}

/// Whether any stored value belongs to `table` and `column`, so a scan that finds nothing is not taken for a pass.
fn has_value(values: &[StoredValue], table: &str, column: &str) -> bool {
    values
        .iter()
        .any(|value| value.table == table && value.column == column && !value.bytes.is_empty())
}

/// Reads every stored value and asserts that no secret and no code is among them. A failure names the place, never
/// the value. Returns the values, so a caller can check that the rows it expects are there.
async fn assert_nothing_stored(case: &Case, when: &str) -> Vec<StoredValue> {
    let values = case.server.stored_values_for_tests().await;
    for (what, secret) in &case.secrets {
        if let Some(place) = stored_in(&values, secret) {
            panic!("{what} is stored in {place} {when}");
        }
    }
    for code in &case.codes {
        if let Some(place) = code_stored_in(&values, code) {
            panic!("a code is stored in {place} {when}");
        }
    }
    values
}

/// Starts a server, creates a user with an administrator, and starts the password setup. Returns `None` for
/// PostgreSQL when `HATID_TEST_POSTGRES_URL` is unset.
async fn start_case(backend: Backend) -> Option<Case> {
    let (server, clock) = start_server(backend).await?;

    // The scan must be able to see what it looks for. A planted secret inside a longer value is found, a digit run
    // inside a longer value is not a code, and a code that is a JSON string in an object is found.
    let password = format!("storage-{}", Uuid::new_v4().simple());
    let planted = StoredValue {
        table: "self".to_owned(),
        column: "check".to_owned(),
        bytes: [b"x".as_slice(), password.as_bytes(), b"y"].concat(),
    };
    assert!(
        stored_in(std::slice::from_ref(&planted), password.as_bytes()).is_some(),
        "the scan finds a secret inside a longer value"
    );
    assert!(
        code_stored_in(&[planted], "123456").is_none(),
        "the scan does not take a digit run inside a longer value for a code"
    );
    assert!(
        json_holds(&json!({ "detail": { "code": "123456" } }), "123456"),
        "the scan finds a code that is a JSON string in an object"
    );

    let admin = admin_bearer(&server).await;
    let link = create_user(&server, &admin).await;
    let client = plain_client();

    // The setup starts. Its response carries the manual-entry key, which is the first place the key exists.
    let started = post_password(
        &client,
        &server,
        "/enroll/password/start",
        &json!({ "token": link }),
    )
    .await;
    assert_eq!(started.status, StatusCode::OK, "the enrollment starts");
    let started = started.json();
    let authenticator = TestAuthenticator::from_start(&started);
    let manual = started["key"]
        .as_str()
        .expect("the start names the manual-entry key")
        .to_owned();
    let compact: String = manual.chars().filter(|c| !c.is_whitespace()).collect();
    let raw_key = Secret::try_from_base32(&compact)
        .expect("the manual-entry key is base32")
        .as_bytes()
        .to_vec();
    let refused_password = format!("refused-{}", Uuid::new_v4().simple());
    let secrets = vec![
        ("the password", password.as_bytes().to_vec()),
        ("the refused password", refused_password.as_bytes().to_vec()),
        ("the manual-entry key", compact.as_bytes().to_vec()),
        ("the spaced manual-entry key", manual.as_bytes().to_vec()),
        ("the raw key bytes", raw_key),
        ("the enrollment link token", link.as_bytes().to_vec()),
        ("the setup link token", setup_token(&server).into_bytes()),
    ];
    let case = Case {
        server,
        clock,
        client,
        link,
        password,
        refused_password,
        started,
        authenticator,
        secrets,
        codes: Vec::new(),
    };
    // While the setup is open: the start has stored the link's hash and the key's sealed form, nothing else.
    assert_nothing_stored(&case, "while the setup is open").await;
    Some(case)
}

/// Refuses a wrong code, then finishes the setup with the right one. Scans after each.
async fn finish_setup(case: &mut Case) {
    // A wrong code is refused and keeps the setup open. Its code and the password it carried are not stored.
    let wrong = case.authenticator.wrong_code_at(server_time(&case.server));
    case.codes.push(wrong.clone());
    let refused = post_password(
        &case.client,
        &case.server,
        "/enroll/password/finish",
        &json!({
            "token": case.link,
            "ceremony_id": case.started["ceremony_id"],
            "password": case.password,
            "code": wrong,
        }),
    )
    .await;
    assert_ne!(
        refused.status,
        StatusCode::OK,
        "a wrong code does not finish the setup"
    );
    assert_nothing_stored(case, "after a refused setup").await;

    // The right code finishes the setup. The password is stored only as an Argon2id hash, and the key only sealed.
    let code = case.authenticator.code_at(server_time(&case.server));
    case.codes.push(code.clone());
    let finished = post_password(
        &case.client,
        &case.server,
        "/enroll/password/finish",
        &json!({
            "token": case.link,
            "ceremony_id": case.started["ceremony_id"],
            "password": case.password,
            "code": code,
        }),
    )
    .await;
    assert_eq!(finished.status, StatusCode::OK, "the setup finishes");
    let values = assert_nothing_stored(case, "after the setup finishes").await;
    assert!(
        values
            .iter()
            .any(|value| value.table == "password_credentials"
                && value.column == "password_hash"
                && value.bytes.starts_with(b"$argon2id$")),
        "the password pair is stored, so the scan covered it"
    );
    assert!(
        has_value(&values, "password_credentials", "sealed_totp_key"),
        "the sealed key is stored, so the scan covered it"
    );
}

/// Refuses a sign-in with another password, then signs in with the right one and checks the session cookie too.
async fn sign_in(case: &mut Case) {
    // A sign-in with a wrong password is refused. It uses a wrong code, so no step is spent on it.
    case.clock.advance(step());
    let refused_code = case.authenticator.wrong_code_at(server_time(&case.server));
    case.codes.push(refused_code.clone());
    let (_, refused) = signin_password_attempt(
        &case.server,
        "pat",
        &case.refused_password,
        &refused_code,
        "/",
    )
    .await;
    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "a wrong password is refused"
    );
    assert_nothing_stored(case, "after a refused sign-in").await;

    // The right password and a fresh code sign in. The session cookie's value is a secret the store must hash.
    case.clock.advance(step());
    let code = case.authenticator.code_at(server_time(&case.server));
    case.codes.push(code.clone());
    let (_browser, answer) =
        signin_password_attempt(&case.server, "pat", &case.password, &code, "/").await;
    assert_eq!(
        answer.status,
        StatusCode::OK,
        "the password and the code sign in"
    );
    let session = answer
        .header("set-cookie")
        .and_then(|cookie| cookie.strip_prefix("hatid_session="))
        .and_then(|rest| rest.split(';').next())
        .expect("the sign-in sets the session cookie")
        .to_owned();
    case.secrets
        .push(("the session cookie value", session.into_bytes()));
    let values = assert_nothing_stored(case, "after a sign-in").await;
    assert!(
        values.iter().any(|value| value.table == "sessions"),
        "the session row is stored, so the scan covered it"
    );
    assert!(
        has_value(&values, "audit_events", "detail_json"),
        "the audit rows are stored, so the scan covered them"
    );
}

async fn no_secret_reaches_the_database_or_audit(backend: Backend) {
    let Some(mut case) = start_case(backend).await else {
        return;
    };
    finish_setup(&mut case).await;
    sign_in(&mut case).await;
}

on_both_backends!(no_secret_reaches_the_database_or_audit);
