//! Pages and static assets for password and authenticator-app sign-in, setup and account changes. These
//! cases check what the browser is sent: the passkey stays the first choice, the password forms sit
//! behind a disclosure that starts hidden, no password or setup key appears in any GET response, the
//! password script is served as an embedded asset, and the account page states the pair's status with
//! its controls gated by a recent sign-in. The POST routes the forms name are covered by their own
//! tests. Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use common::*;
use hatid::UserId;
use hatid_server::enrollment::{new_enrollment, new_token};
use hatid_server::store::{AuditEvent, NewUser, SecretHash, SessionRow};
use reqwest::StatusCode;
use reqwest::header::{CACHE_CONTROL, CONTENT_TYPE, COOKIE, HeaderMap};
use reqwest::redirect::Policy;
use serde_json::json;
use time::{Duration, OffsetDateTime};

/// The cookie name under a plain-http loopback issuer, which is what these tests run against.
const SESSION_COOKIE: &str = "hatid_session";
/// The recent sign-in window the account page enforces.
const RECENT_SIGN_IN: Duration = Duration::minutes(5);

/// A GET that does not follow redirects, with the cookies the client already holds.
async fn get(server: &TestServer, client: &reqwest::Client, path: &str) -> reqwest::Response {
    client
        .get(server.base.join(path).expect("request path"))
        .send()
        .await
        .expect("send the GET")
}

/// The byte offset of `needle` in `html`. A missing needle fails with the needle itself, which is public
/// page text in every caller.
fn at(html: &str, needle: &str) -> usize {
    html.find(needle)
        .unwrap_or_else(|| panic!("the page shows {needle}"))
}

/// A user with no passkey and no password pair, and an enrollment link for that user.
async fn unenrolled_with_link(server: &TestServer, name: &str) -> (UserId, String) {
    let tenant = server.app_state.tenant.id.clone();
    let user = server
        .app_state
        .store
        .create_user(
            &tenant,
            NewUser {
                username: name.to_owned(),
                email: None,
                email_verified: false,
                display_name: Some(name.to_owned()),
            },
        )
        .await
        .expect("create the user");
    let token = new_token();
    server
        .app_state
        .store
        .issue_enrollment(
            &tenant,
            &user.id,
            new_enrollment(&token),
            AuditEvent {
                actor: None,
                action: "user.enrollment.issue".to_owned(),
                detail: json!({ "user_id": user.id.0.to_string() }),
            },
        )
        .await
        .expect("issue the enrollment link");
    (user.id, token)
}

/// A user with one passkey, and that passkey's user ID.
async fn passkey_user(server: &TestServer, name: &str) -> (UserId, TestPasskey) {
    let tenant = server.app_state.tenant.id.clone();
    let user = server
        .app_state
        .store
        .create_user(
            &tenant,
            NewUser {
                username: name.to_owned(),
                email: None,
                email_verified: false,
                display_name: Some(name.to_owned()),
            },
        )
        .await
        .expect("create the user");
    let passkey = enroll_user_passkey(server, user.id.clone()).await;
    (user.id, passkey)
}

/// A client holding a session for `user` that signed in at `created_at`, stored as the server stores a
/// sign-in, so the recent sign-in window can be tested without waiting.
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
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        format!("{SESSION_COOKIE}={raw}")
            .parse()
            .expect("a cookie header"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .redirect(Policy::none())
        .build()
        .expect("build an HTTP client")
}

/// The signed-in page of a user whose sign-in is recent, from a passkey sign-in.
async fn recent_account_page(server: &TestServer, name: &str) -> (StatusCode, String) {
    let (_, mut passkey) = passkey_user(server, name).await;
    let browser = signin(server, &mut passkey).await;
    let response = get(server, &browser, "/account").await;
    let status = response.status();
    (status, response.text().await.expect("the page body"))
}

/// Asserts that a page keeps the passkey first, shows the password option behind a closed disclosure
/// with no-JavaScript text, and keeps the password body hidden until the script shows it.
fn assert_passkey_first_then_disclosure(html: &str, passkey_marker: &str) {
    let passkey = at(html, passkey_marker);
    let disclosure = at(html, "<details");
    assert!(
        passkey < disclosure,
        "the passkey action comes before the password disclosure"
    );
    assert!(
        html.contains("<summary>"),
        "the password option is a disclosure"
    );
    assert!(
        html.contains("data-password-body hidden"),
        "the password fields start hidden, so no password field shows without the script"
    );
    assert!(
        html.contains("<noscript>"),
        "the password option says it needs JavaScript"
    );
}

/// Asserts that every occurrence of `token` on the page sits in a `value` attribute, and no other place.
fn assert_token_only_in_values(html: &str, token: &str) {
    let anywhere = html.matches(token).count();
    let in_values = html.matches(&format!("value=\"{token}\"")).count();
    assert!(anywhere > 0, "the link's token is in the form");
    assert_eq!(
        anywhere, in_values,
        "the token appears only as a hidden field value"
    );
}

/// Asserts that a page carries no inline script, no inline style and no inline handler, which the strict
/// content policy would refuse.
fn assert_no_inline_code(html: &str) {
    assert!(!html.contains("<script>"), "no inline script");
    assert!(!html.contains(" style=\""), "no inline style attribute");
    assert!(!html.contains(" onclick="), "no inline event handler");
    assert!(!html.contains("javascript:"), "no javascript: URL");
}

async fn signin_page_puts_the_passkey_first(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let response = get(&server, &plain_client(), "/signin").await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = response.text().await.expect("the page body");
    assert_passkey_first_then_disclosure(&html, "Sign in with a passkey");
    assert!(
        html.contains("<script src=\"/assets/password.js\" defer></script>"),
        "the page loads the password script"
    );
    assert_no_inline_code(&html);
}

async fn signin_password_form_names_its_fields_and_sends_no_secret_in_a_get(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let response = get(
        &server,
        &plain_client(),
        "/signin?return_to=%2Fapps%3Ftab%3D1",
    )
    .await;
    let html = response.text().await.expect("the page body");
    assert!(
        html.contains("data-password-flow=\"signin\"")
            && html.contains("data-finish=\"/signin/password\""),
        "the password form posts to the password sign-in route"
    );
    assert!(
        html.contains("name=\"username\"") && html.contains("autocomplete=\"username\""),
        "username field"
    );
    assert!(
        html.contains("name=\"password\"") && html.contains("autocomplete=\"current-password\""),
        "password field uses current-password"
    );
    assert!(
        html.contains("name=\"code\"")
            && html.contains("autocomplete=\"one-time-code\"")
            && html.contains("inputmode=\"numeric\""),
        "code field is numeric and offers one-time-code autofill"
    );
    assert!(
        !html.to_ascii_lowercase().contains("method=\"get\""),
        "no form sends its fields in a URL"
    );
    assert!(
        !html.contains("name=\"password\" value="),
        "the password field is never prefilled"
    );
    assert!(
        html.contains("name=\"return_to\" value=\"/apps?tab=1\""),
        "the checked return path is carried in the form"
    );
}

async fn signin_return_path_is_checked_before_it_reaches_the_form(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let response = get(
        &server,
        &plain_client(),
        "/signin?return_to=https%3A%2F%2Fevil.example",
    )
    .await;
    let html = response.text().await.expect("the page body");
    assert!(
        html.contains("name=\"return_to\" value=\"/\""),
        "a return path that leaves the site becomes /"
    );
    assert!(!html.contains("evil.example"), "the hostile target is gone");
}

async fn enrollment_page_puts_the_passkey_first_and_keeps_the_key_out_of_the_get(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_user, token) = unenrolled_with_link(&server, "dana").await;
    let response = get(&server, &plain_client(), &format!("/enroll?token={token}")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "the page carries the token, so it is never cached"
    );
    let html = response.text().await.expect("the page body");
    assert_passkey_first_then_disclosure(&html, "Register a passkey for dana");
    assert!(
        html.contains("data-start=\"/enroll/password/start\"")
            && html.contains("data-finish=\"/enroll/password/finish\""),
        "the setup form names the enrollment routes"
    );
    assert!(
        html.contains("data-password-key-text></code>"),
        "the setup key element is empty in the GET response"
    );
    assert!(
        html.contains("name=\"password\"") && html.contains("autocomplete=\"new-password\""),
        "new password field"
    );
    assert!(
        html.contains("minlength=\"12\""),
        "the password field states the 12-character minimum"
    );
    assert_token_only_in_values(&html, &token);
    assert_no_inline_code(&html);
}

async fn recovery_page_has_the_same_shape_and_no_key(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (user, _passkey) = passkey_user(&server, "erin").await;
    let token = new_token();
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .issue_reset(
            &tenant,
            &user,
            new_enrollment(&token),
            AuditEvent {
                actor: None,
                action: "user.reset.issue".to_owned(),
                detail: json!({ "user_id": user.0.to_string() }),
            },
        )
        .await
        .expect("issue the reset link");
    let response = get(&server, &plain_client(), &format!("/reset?token={token}")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = response.text().await.expect("the page body");
    assert_passkey_first_then_disclosure(&html, "Register a new passkey for erin");
    assert!(
        html.contains("data-start=\"/reset/password/start\"")
            && html.contains("data-finish=\"/reset/password/finish\""),
        "the recovery setup names the reset routes"
    );
    assert!(
        html.contains("data-password-key-text></code>"),
        "the setup key element is empty in the GET response"
    );
    assert_token_only_in_values(&html, &token);
    assert_no_inline_code(&html);
}

async fn account_page_shows_pair_status_with_the_passkey_first(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (status, html) = recent_account_page(&server, "frank").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("data-password-state=\"unset\""),
        "the pair status is shown as not set up"
    );
    assert!(
        at(&html, "id=\"add-passkey\"") < at(&html, "data-password-state"),
        "the passkey section comes before the password section"
    );
    assert!(
        html.contains("data-password-flow=\"setup\"")
            && html.contains("data-start=\"/account/password/start\"")
            && html.contains("data-finish=\"/account/password/finish\""),
        "a recent sign-in offers the password setup"
    );
    assert!(
        !html.contains("action=\"/account/password/remove\""),
        "no removal control without a pair"
    );
    assert!(
        html.contains("data-password-key-text></code>"),
        "the setup key element is empty"
    );
    assert_no_inline_code(&html);
}

async fn account_password_controls_need_a_recent_sign_in(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (user, _passkey) = passkey_user(&server, "gwen").await;
    let stale = session_signed_in_at(
        &server,
        &user,
        OffsetDateTime::now_utc() - RECENT_SIGN_IN - Duration::minutes(1),
    )
    .await;
    let response = get(&server, &stale, "/account").await;
    assert_eq!(response.status(), StatusCode::OK, "the page still shows");
    assert_eq!(
        response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let html = response.text().await.expect("the page body");
    assert!(
        html.contains("data-password-state=\"unset\""),
        "the status still shows without a recent sign-in"
    );
    assert!(
        !html.contains("data-start=\"/account/password/start\""),
        "no password setup without a recent sign-in"
    );
    assert!(
        !html.contains("action=\"/account/password/remove\""),
        "no password removal without a recent sign-in"
    );
    assert!(
        html.contains("Sign in again"),
        "the reason is stated, with a sign-in link"
    );
}

/// The value of attribute `name` in an opening tag, or `None` when the tag does not carry it.
fn attribute_of<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let key = format!(" {name}=\"");
    let start = tag.find(&key)? + key.len();
    let end = tag[start..].find('"')? + start;
    Some(&tag[start..end])
}

/// The opening tag of every form that carries `data-password-flow`, in page order.
fn password_form_tags(html: &str) -> Vec<&str> {
    html.match_indices("data-password-flow=")
        .map(|(at, _)| {
            let open = html[..at]
                .rfind("<form")
                .expect("the flow attribute sits in a form");
            let close = html[open..].find('>').expect("the form tag closes") + open;
            &html[open..=close]
        })
        .collect()
}

/// Asserts that the page has `expected` password forms, and that each one posts (`method="post"`) to its own
/// finish route, which is the local `action` it names. No action carries a query string, so no field can reach a
/// URL even when the script does not run.
fn assert_password_forms_post(html: &str, expected: usize) {
    let tags = password_form_tags(html);
    assert_eq!(tags.len(), expected, "the password forms on the page");
    for tag in tags {
        assert_eq!(
            attribute_of(tag, "method"),
            Some("post"),
            "a password form posts, so its fields are never sent in a URL: {tag}"
        );
        let action = attribute_of(tag, "action").expect("a password form names its action");
        assert_eq!(
            Some(action),
            attribute_of(tag, "data-finish"),
            "the action is the form's finish route"
        );
        assert!(
            action.starts_with('/') && !action.contains('?'),
            "the action is a local path with no query string"
        );
    }
}

async fn password_forms_post_to_their_own_routes(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let sign_in_page = get(&server, &plain_client(), "/signin").await;
    assert_password_forms_post(&sign_in_page.text().await.expect("the sign-in body"), 1);

    let (_user, token) = unenrolled_with_link(&server, "ivy").await;
    let enroll = get(&server, &plain_client(), &format!("/enroll?token={token}")).await;
    assert_password_forms_post(&enroll.text().await.expect("the enrollment body"), 1);

    let (user, _passkey) = passkey_user(&server, "jo").await;
    let reset_token = new_token();
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .issue_reset(
            &tenant,
            &user,
            new_enrollment(&reset_token),
            AuditEvent {
                actor: None,
                action: "user.reset.issue".to_owned(),
                detail: json!({ "user_id": user.0.to_string() }),
            },
        )
        .await
        .expect("issue the reset link");
    let reset = get(
        &server,
        &plain_client(),
        &format!("/reset?token={reset_token}"),
    )
    .await;
    assert_password_forms_post(&reset.text().await.expect("the recovery body"), 1);

    let (_user, mut passkey) = passkey_user(&server, "kim").await;
    let browser = signin(&server, &mut passkey).await;
    let account = get(&server, &browser, "/account").await;
    assert_password_forms_post(&account.text().await.expect("the account body"), 1);
}

async fn password_notices_show_fixed_text_only(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let client = plain_client();
    let ready = get(&server, &client, "/signin?notice=password-ready")
        .await
        .text()
        .await
        .expect("the sign-in body");
    assert!(
        ready.contains("Your password and authenticator app are set up"),
        "the sign-in notice names the setup"
    );
    let injected = get(
        &server,
        &client,
        "/signin?notice=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
    )
    .await
    .text()
    .await
    .expect("the sign-in body");
    assert!(
        !injected.contains("alert(1)"),
        "an unknown notice shows nothing from the query"
    );

    let (user, _passkey) = passkey_user(&server, "hugo").await;
    let browser = session_signed_in_at(&server, &user, OffsetDateTime::now_utc()).await;
    for (code, expected) in [
        ("password-set", "Password and authenticator app saved"),
        ("password-removed", "Password and authenticator app removed"),
        ("last", "last sign-in method"),
    ] {
        let html = get(&server, &browser, &format!("/account?notice={code}"))
            .await
            .text()
            .await
            .expect("the account body");
        assert!(html.contains(expected), "notice {code} names its outcome");
    }
}

async fn password_script_is_served_as_a_self_contained_asset(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let response = get(&server, &plain_client(), "/assets/password.js").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(
        response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("public, max-age=86400")
    );
    // The script takes its routes from each form's data-start and data-finish, which the page tests check,
    // so it names no route itself.
    let script = response.text().await.expect("the script body");
    assert!(
        script.contains("textContent"),
        "the setup key is written as text"
    );
    for forbidden in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "localStorage",
        "sessionStorage",
        "document.cookie",
        "location.search",
        "location.hash",
        "history.",
        "eval(",
        "passkey.js",
    ] {
        assert!(
            !script.contains(forbidden),
            "the script does not use {forbidden}"
        );
    }
}

async fn passkey_script_stays_served_and_unknown_assets_are_not_found(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let response = get(&server, &plain_client(), "/assets/passkey.js").await;
    assert_eq!(response.status(), StatusCode::OK, "passkey.js stays served");
    let unknown = get(&server, &plain_client(), "/assets/password-old.js").await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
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
    signin_page_puts_the_passkey_first,
    signin_password_form_names_its_fields_and_sends_no_secret_in_a_get,
    signin_return_path_is_checked_before_it_reaches_the_form,
    enrollment_page_puts_the_passkey_first_and_keeps_the_key_out_of_the_get,
    recovery_page_has_the_same_shape_and_no_key,
    account_page_shows_pair_status_with_the_passkey_first,
    account_password_controls_need_a_recent_sign_in,
    password_forms_post_to_their_own_routes,
    password_notices_show_fixed_text_only,
    password_script_is_served_as_a_self_contained_asset,
    passkey_script_stays_served_and_unknown_assets_are_not_found,
);
