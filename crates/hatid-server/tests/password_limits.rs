//! Password sign-in rate limits over HTTP, on both stores. A password attempt is charged to its own
//! `password` bucket, so guessing a password cannot block passkey sign-in. Only a right password pays
//! for its code, so wrong codes spend a 24-hour budget of 20 per password pair, and a right code never
//! does. A spent budget is the same fixed 401 as a wrong code, with no cookie. Tests run on a controlled
//! clock. Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

#[expect(
    dead_code,
    reason = "the shared harness has a start helper this suite does not use"
)]
mod common;

use common::*;
use hatid::UserId;
use hatid_server::config::RateLimits;
use hatid_server::enrollment::{new_enrollment, new_reset, new_token};
use hatid_server::store::{AuditEvent, NewUser};
use reqwest::StatusCode;
use serde_json::json;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// The wrong codes one password pair may spend in 24 hours. Mirrors the server's sign-in limit.
const CODE_BUDGET: i64 = 20;
/// The length of the window the password bucket counts in.
const PASSWORD_WINDOW: Duration = Duration::minutes(15);
/// The TOTP period. Each successful sign-in in these tests moves the clock by one period.
const PERIOD: Duration = Duration::seconds(30);

/// Limits with the password `account` limit set. The address limit is high, so it never answers.
fn limits(account: u32) -> RateLimits {
    RateLimits {
        ip: 1000,
        account,
        ..RateLimits::default()
    }
}

/// A clock that starts now. Windows are relative to it, so any start works.
fn clock() -> ManualClock {
    ManualClock::starting_at(OffsetDateTime::now_utc())
}

/// A server on `clock` with the given limits. Returns `None` for PostgreSQL when its URL is unset.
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

/// A password that is unique per run and well over the twelve-character minimum. It is never printed.
fn fresh_password(tag: &str) -> String {
    format!("{tag}-{}", Uuid::new_v4().simple())
}

/// Creates a user with no factors and returns its ID.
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

/// One password sign-in attempt from a cookie-less browser, asking for `/`. Returns only the answer.
async fn attempt(
    server: &TestServer,
    username: &str,
    password: &str,
    code: &str,
) -> PasswordAnswer {
    signin_password_attempt(server, username, password, code, "/")
        .await
        .1
}

/// The `Retry-After` of an answer, when it is a positive whole number of seconds.
fn retry_seconds(answer: &PasswordAnswer) -> Option<u64> {
    answer
        .header("retry-after")
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
}

/// A wrong code for `auth` at the server's current time, so a miss is never a match.
fn miss(server: &TestServer, auth: &TestAuthenticator) -> String {
    auth.wrong_code_at(server_time(server))
}

/// Password attempts are charged to their own bucket. Passkey sign-in for the same user still works.
async fn password_attempts_do_not_block_passkeys(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(3), &clock).await else {
        return;
    };
    let (_user, mut passkey) = user_with_passkey(&server, "pia").await;
    let guess = fresh_password("guess");
    for attempt_number in 1..=3 {
        let answer = attempt(&server, "pia", &guess, "000000").await;
        assert!(
            answer.status == StatusCode::UNAUTHORIZED,
            "attempt {attempt_number} is under the password limit and is refused as usual"
        );
    }
    let refused = attempt(&server, "pia", &guess, "000000").await;
    assert!(
        refused.status == StatusCode::TOO_MANY_REQUESTS,
        "the fourth password attempt is over the account limit"
    );
    assert!(
        retry_seconds(&refused).is_some(),
        "the refusal names a positive Retry-After"
    );
    let _browser = signin(&server, &mut passkey).await;
}

/// Twenty wrong codes in four 15-minute windows spend the budget. Then a right code fails with the usual 401 and
/// no cookie, and the same body a wrong code gets. It works again after 24 hours. Wrong passwords never count.
async fn wrong_codes_have_a_daily_budget(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(1000), &clock).await else {
        return;
    };
    let user = bare_user(&server, "dana").await;
    let token = issue_enrollment(&server, &user).await;
    let password = fresh_password("dana");
    let auth = enroll_user_password(&server, &token, &password).await;

    let wrong_password = fresh_password("wrong");
    for _ in 0..10 {
        let answer = attempt(&server, "dana", &wrong_password, &miss(&server, &auth)).await;
        assert!(
            answer.status == StatusCode::UNAUTHORIZED,
            "a wrong password is the usual 401"
        );
    }
    assert!(
        server.rate_limit_charges_for_tests("totp").await == 0,
        "wrong passwords never spend the code budget"
    );

    let mut first_refusal: Option<String> = None;
    for _window in 0..4 {
        for _ in 0..5 {
            let answer = attempt(&server, "dana", &password, &miss(&server, &auth)).await;
            assert!(
                answer.status == StatusCode::UNAUTHORIZED,
                "a wrong code is the usual 401"
            );
            assert!(!answer.sets_cookie(), "a wrong code sets no cookie");
            if first_refusal.is_none() {
                first_refusal = Some(answer.text);
            }
        }
        clock.advance(PASSWORD_WINDOW);
    }
    assert!(
        server.rate_limit_charges_for_tests("totp").await == CODE_BUDGET,
        "exactly the twenty wrong codes are counted"
    );

    let spent = attempt(
        &server,
        "dana",
        &password,
        &auth.code_at(server_time(&server)),
    )
    .await;
    assert!(
        spent.status == StatusCode::UNAUTHORIZED,
        "a right code over the budget is the usual 401"
    );
    assert!(!spent.sets_cookie(), "a spent budget sets no cookie");
    assert!(
        first_refusal.is_some_and(|text| text == spent.text),
        "a spent budget answers the same body as a wrong code"
    );

    clock.advance(Duration::hours(25));
    let _browser = signin_password(&server, "dana", &password, &auth).await;
}

/// A right code costs nothing. Twenty-five good sign-ins inside 24 hours all work, and the 19 earlier misses are
/// still the only count. One more miss then takes the count to 20, so the budget was never spent.
async fn successful_sign_ins_never_spend_the_budget(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(1000), &clock).await else {
        return;
    };
    let user = bare_user(&server, "erin").await;
    let token = issue_enrollment(&server, &user).await;
    let password = fresh_password("erin");
    let auth = enroll_user_password(&server, &token, &password).await;

    for _ in 0..19 {
        let answer = attempt(&server, "erin", &password, &miss(&server, &auth)).await;
        assert!(
            answer.status == StatusCode::UNAUTHORIZED,
            "a wrong code is the usual 401"
        );
    }
    assert!(
        server.rate_limit_charges_for_tests("totp").await == CODE_BUDGET - 1,
        "19 misses are counted"
    );

    for _ in 0..25 {
        clock.advance(PERIOD);
        let _browser = signin_password(&server, "erin", &password, &auth).await;
    }
    assert!(
        server.rate_limit_charges_for_tests("totp").await == CODE_BUDGET - 1,
        "successful sign-ins never spend the budget"
    );

    clock.advance(PERIOD);
    let answer = attempt(&server, "erin", &password, &miss(&server, &auth)).await;
    assert!(
        answer.status == StatusCode::UNAUTHORIZED,
        "a wrong code after the good sign-ins is the usual 401"
    );
    assert!(
        server.rate_limit_charges_for_tests("totp").await == CODE_BUDGET,
        "the twentieth miss is still allowed, so the budget was not spent"
    );
}

/// A reset starts a new pair with a new credential ID, so it has a new code budget. The spent budget does not
/// carry over: the new pair signs in at once, and the old password is refused.
async fn a_reset_clears_a_spent_budget(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(1000), &clock).await else {
        return;
    };
    let user = bare_user(&server, "fay").await;
    let token = issue_enrollment(&server, &user).await;
    let old_password = fresh_password("fay-old");
    let auth = enroll_user_password(&server, &token, &old_password).await;

    for _ in 0..CODE_BUDGET {
        let answer = attempt(&server, "fay", &old_password, &miss(&server, &auth)).await;
        assert!(
            answer.status == StatusCode::UNAUTHORIZED,
            "a wrong code is the usual 401"
        );
    }
    let spent = attempt(
        &server,
        "fay",
        &old_password,
        &auth.code_at(server_time(&server)),
    )
    .await;
    assert!(
        spent.status == StatusCode::UNAUTHORIZED && !spent.sets_cookie(),
        "the spent budget refuses a right code with the usual 401 and no cookie"
    );

    let reset_token = issue_reset(&server, &user).await;
    let new_password = fresh_password("fay-new");
    let new_auth = reset_user_password(&server, &reset_token, &new_password).await;
    // The setup consumed the current TOTP step, and a step is never accepted twice, so the first sign-in
    // with the new pair waits for the next step.
    clock.advance(PERIOD);
    let _browser = signin_password(&server, "fay", &new_password, &new_auth).await;

    let old = attempt(
        &server,
        "fay",
        &old_password,
        &auth.code_at(server_time(&server)),
    )
    .await;
    assert!(
        old.status == StatusCode::UNAUTHORIZED && !old.sets_cookie(),
        "the replaced password is refused with the usual 401 and no cookie"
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
    password_attempts_do_not_block_passkeys,
    wrong_codes_have_a_daily_budget,
    successful_sign_ins_never_spend_the_budget,
    a_reset_clears_a_spent_budget,
);
