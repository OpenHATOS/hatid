//! Account controls for each mix of sign-in factors, and the notices that answer them, over real HTTP. A
//! passkey-only account, a pair-only account and a mixed account each see only the controls they may use.
//! The last usable factor is never removable, and each refusal names the factor that was kept. The cases
//! also check that a password form sent without the script reaches a fixed refusal and echoes no field.
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use common::*;
use hatid::UserId;
use hatid_server::enrollment::{new_enrollment, new_token};
use hatid_server::store::{AuditEvent, NewUser};
use reqwest::StatusCode;
use reqwest::header::{CONTENT_TYPE, LOCATION, ORIGIN, SET_COOKIE};
use serde_json::json;
use time::Duration;
use uuid::Uuid;

/// The hint a pair-only account sees above its password controls.
const PAIR_ONLY_HINT: &str = "This is your only sign-in method. Add a passkey before you remove the password and authenticator app.";
/// The hint a passkey-only account sees beside its one passkey.
const PASSKEY_ONLY_HINT: &str = "This passkey is your only sign-in method.";
/// The notice for removing the last passkey of an account with no pair.
const PASSKEY_LAST_NOTICE: &str = "You cannot remove your last sign-in method. Add a passkey or set up a password and authenticator app first, then remove this one.";
/// The notice for removing the pair of an account with no passkey.
const PAIR_LAST_NOTICE: &str = "You cannot remove the password and authenticator app while it is your only sign-in method. Add a passkey first, then remove it.";
/// The notice for an answer about a sign-in method that is already gone. It names no factor.
const MISSING_NOTICE: &str = "That sign-in method is no longer on this account.";

/// The action of the account page's passkey removal form, as the page names it.
const PASSKEY_REMOVAL_ACTION: &str = "action=\"/account/passkeys/remove\"";
/// The action of the account page's pair removal form.
const PAIR_REMOVAL_ACTION: &str = "action=\"/account/password/remove\"";

/// A GET that does not follow redirects, with the cookies the client already holds.
async fn get(server: &TestServer, client: &reqwest::Client, path: &str) -> reqwest::Response {
    client
        .get(server.base.join(path).expect("request path"))
        .send()
        .await
        .expect("send the GET")
}

/// The body of a GET, which must answer 200.
async fn page(server: &TestServer, client: &reqwest::Client, path: &str) -> String {
    let response = get(server, client, path).await;
    assert_eq!(response.status(), StatusCode::OK, "{path} shows");
    response.text().await.expect("the page body")
}

/// The IDs of the passkeys the account page lists, in page order.
fn passkey_ids(html: &str) -> Vec<String> {
    const KEY: &str = "data-passkey=\"";
    html.match_indices(KEY)
        .map(|(at, _)| {
            let start = at + KEY.len();
            let end = html[start..].find('"').expect("the passkey ID closes") + start;
            html[start..end].to_owned()
        })
        .collect()
}

/// A user with no factor yet, and an enrollment link for that user.
async fn new_user_with_link(server: &TestServer, name: &str) -> (UserId, String) {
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

/// A password from runtime UUID randomness alone, well over the twelve-character minimum. It is never printed.
fn fresh_password() -> String {
    Uuid::new_v4().simple().to_string()
}

/// A pair-only account: a user who set up a password and authenticator app through the enrollment link, and
/// no passkey. Returns the username, the password and the authenticator. The name names the user only; the
/// password comes from `fresh_password`.
async fn pair_only_user(server: &TestServer, name: &str) -> (String, String, TestAuthenticator) {
    let (_user, token) = new_user_with_link(server, name).await;
    let password = fresh_password();
    let auth = enroll_user_password(server, &token, &password).await;
    (name.to_owned(), password, auth)
}

/// Signs in with the password and the code of the next thirty-second step. The code used to set the pair cannot
/// sign in, so the sign-in waits for the next code, as the pages tell the user to.
async fn signin_with_next_code(
    server: &TestServer,
    username: &str,
    password: &str,
    auth: &TestAuthenticator,
) -> reqwest::Client {
    let code = auth.code_at(server_time(server) + Duration::seconds(30));
    let (client, answer) = signin_password_attempt(server, username, password, &code, "/").await;
    assert_eq!(
        answer.status,
        StatusCode::OK,
        "password sign-in answers 200"
    );
    assert!(
        answer.sets_cookie(),
        "password sign-in sets the session cookie"
    );
    client
}

/// A passkey-only account, and that passkey.
async fn passkey_only_user(server: &TestServer, name: &str) -> (UserId, TestPasskey) {
    let (user, _token) = new_user_with_link(server, name).await;
    let passkey = enroll_user_passkey(server, user.clone()).await;
    (user, passkey)
}

/// Adds a password and authenticator app to a signed-in account from its account page, as the page's form
/// does: an empty start, then the finish with the password and the code the app shows now.
async fn add_pair_from_account(
    server: &TestServer,
    browser: &reqwest::Client,
    password: &str,
) -> TestAuthenticator {
    let started = post_password(browser, server, "/account/password/start", &json!({})).await;
    assert_eq!(started.status, StatusCode::OK, "the account setup starts");
    let started = started.json();
    let auth = TestAuthenticator::from_start(&started);
    let finished = post_password(
        browser,
        server,
        "/account/password/finish",
        &json!({
            "ceremony_id": started["ceremony_id"],
            "password": password,
            "code": auth.code_at(server_time(server)),
        }),
    )
    .await;
    assert_eq!(
        finished.status,
        StatusCode::OK,
        "the account setup finishes"
    );
    assert_eq!(
        finished.json()["redirect"],
        "/account?notice=password-set",
        "the setup names the account page"
    );
    auth
}

/// The pair ID of `username` in the tenant, read from the store. For a test that posts a removal the page does not
/// offer, such as a last factor's.
async fn pair_id_in_store(server: &TestServer, username: &str) -> String {
    let (_user, pair) = server
        .app_state
        .store
        .password_for_username(&server.app_state.tenant.id, username)
        .await
        .expect("read the user")
        .expect("the user exists");
    pair.expect("the user holds a pair").id.to_string()
}

/// Removes the passkey `id` from a signed-in account, through the form the account page names. Returns the
/// `Location` of the answer, which is where the account page sends the browser next.
async fn remove_passkey(
    server: &TestServer,
    browser: &reqwest::Client,
    id: &str,
) -> reqwest::Response {
    browser
        .post(server.base.join("/account/passkeys/remove").expect("path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(ORIGIN, origin_of(server))
        .body(format!("passkey_id={id}"))
        .send()
        .await
        .expect("send the removal")
}

/// Posts the removal of the pair `id` from a signed-in account, through the form the account page names.
async fn remove_pair(
    server: &TestServer,
    browser: &reqwest::Client,
    id: &str,
) -> reqwest::Response {
    browser
        .post(server.base.join("/account/password/remove").expect("path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(ORIGIN, origin_of(server))
        .body(format!("password_id={id}"))
        .send()
        .await
        .expect("send the removal")
}

/// The `Location` of a redirect, as text.
fn location_of(response: &reqwest::Response) -> String {
    response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("the answer redirects")
        .to_owned()
}

/// The origin the browser reports for the server.
fn origin_of(server: &TestServer) -> String {
    server.issuer.origin().ascii_serialization()
}

async fn pair_only_account_keeps_its_last_factor(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (name, password, auth) = pair_only_user(&server, "pia").await;
    let browser = signin_with_next_code(&server, &name, &password, &auth).await;

    let html = page(&server, &browser, "/account").await;
    assert!(
        html.contains("data-password-state=\"set\""),
        "the pair shows as set"
    );
    assert!(
        !html.contains(PASSKEY_REMOVAL_ACTION),
        "a pair-only account has no passkey to remove"
    );
    assert!(
        html.contains(PAIR_ONLY_HINT),
        "the pair is the only factor, so the page says why it stays"
    );
    assert!(
        !html.contains(PAIR_REMOVAL_ACTION),
        "the pair is the last factor and has no removal control"
    );
    assert!(!html.contains("$argon2"), "the page shows no password hash");

    // The page hides the removal control of a last factor, so the ID is read from the store.
    let id = pair_id_in_store(&server, &name).await;
    let answer = remove_pair(&server, &browser, &id).await;
    assert_eq!(answer.status(), StatusCode::SEE_OTHER);
    assert_eq!(location_of(&answer), "/account?notice=last");

    let shown = page(&server, &browser, "/account?notice=last").await;
    assert!(
        shown.contains(PAIR_LAST_NOTICE),
        "the notice names the pair, which is the factor that was kept"
    );
    assert!(
        !shown.contains(PASSKEY_LAST_NOTICE),
        "the notice does not tell a pair-only account to set up a pair it already has"
    );
    let after = page(&server, &browser, "/account").await;
    assert!(
        after.contains("data-password-state=\"set\""),
        "the refused removal leaves the pair set"
    );
}

async fn mixed_account_offers_each_removal_until_one_is_last(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_user, mut passkey) = passkey_only_user(&server, "mia").await;
    let browser = signin(&server, &mut passkey).await;
    add_pair_from_account(&server, &browser, &fresh_password()).await;

    let html = page(&server, &browser, "/account").await;
    assert!(
        html.contains(PASSKEY_REMOVAL_ACTION),
        "with a pair, the passkey may be removed"
    );
    assert!(
        html.contains(PAIR_REMOVAL_ACTION),
        "with a passkey, the pair may be removed"
    );
    assert!(
        !html.contains(PASSKEY_ONLY_HINT) && !html.contains(PAIR_ONLY_HINT),
        "a mixed account states no last-factor hint"
    );
    let ids = passkey_ids(&html);
    assert_eq!(ids.len(), 1, "one passkey is listed");

    let answer = remove_passkey(&server, &browser, &ids[0]).await;
    assert_eq!(answer.status(), StatusCode::SEE_OTHER);
    assert_eq!(location_of(&answer), "/account?notice=removed");

    let after = page(&server, &browser, "/account").await;
    assert!(
        passkey_ids(&after).is_empty(),
        "the passkey is gone from the page"
    );
    assert!(
        !after.contains(PASSKEY_REMOVAL_ACTION),
        "no passkey remains to remove"
    );
    assert!(
        after.contains(PAIR_ONLY_HINT),
        "the pair is now the last factor, and the page says so"
    );
    assert!(
        !after.contains(PAIR_REMOVAL_ACTION),
        "the pair cannot be removed as the last factor"
    );
}

async fn passkey_only_account_keeps_its_last_passkey(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_user, mut passkey) = passkey_only_user(&server, "lee").await;
    let browser = signin(&server, &mut passkey).await;

    let html = page(&server, &browser, "/account").await;
    assert!(
        html.contains("data-password-state=\"unset\""),
        "no pair is set up"
    );
    assert!(
        !html.contains(PASSKEY_REMOVAL_ACTION),
        "the only passkey has no removal control"
    );
    assert!(
        html.contains(PASSKEY_ONLY_HINT),
        "the page says why the passkey stays"
    );
    let ids = passkey_ids(&html);
    assert_eq!(ids.len(), 1, "one passkey is listed");

    let answer = remove_passkey(&server, &browser, &ids[0]).await;
    assert_eq!(answer.status(), StatusCode::SEE_OTHER);
    assert_eq!(location_of(&answer), "/account?notice=last");

    let shown = page(&server, &browser, "/account?notice=last").await;
    assert!(
        shown.contains(PASSKEY_LAST_NOTICE),
        "the notice names the passkey as the factor that was kept"
    );
    assert_eq!(
        passkey_ids(&page(&server, &browser, "/account").await),
        ids,
        "the only passkey stays"
    );
}

async fn repeated_pair_removal_gets_a_notice_that_names_no_passkey(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_user, mut passkey) = passkey_only_user(&server, "nia").await;
    let browser = signin(&server, &mut passkey).await;
    add_pair_from_account(&server, &browser, &fresh_password()).await;

    let id = pair_id_in_store(&server, "nia").await;
    let first = remove_pair(&server, &browser, &id).await;
    assert_eq!(first.status(), StatusCode::SEE_OTHER);
    assert_eq!(location_of(&first), "/account?notice=password-removed");

    // The pair is gone, so the same ID, now stale, finds nothing. The notice must not name a passkey.
    let second = remove_pair(&server, &browser, &id).await;
    assert_eq!(second.status(), StatusCode::SEE_OTHER);
    assert_eq!(location_of(&second), "/account?notice=missing");

    let shown = page(&server, &browser, "/account?notice=missing").await;
    assert!(
        shown.contains(MISSING_NOTICE),
        "the missing notice is generic"
    );
    assert!(
        !shown.contains("That passkey is no longer"),
        "a password removal never shows the passkey message"
    );
}

/// A form sent without the script, as a browser does when the script does not run. Each password endpoint must
/// refuse it with a fixed answer, set no cookie and echo none of the fields.
async fn password_forms_without_the_script_echo_nothing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let probe = format!("probe-{}", Uuid::new_v4().simple());
    let body = format!(
        "username=nobody&password={probe}&code=000000&return_to=%2F&token={probe}&ceremony_id={}",
        Uuid::new_v4()
    );
    let client = plain_client();
    for path in [
        "/signin/password",
        "/enroll/password/finish",
        "/reset/password/finish",
        "/account/password/finish",
        "/account/password/remove",
    ] {
        let answer = client
            .post(server.base.join(path).expect("path"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ORIGIN, origin_of(&server))
            .body(body.clone())
            .send()
            .await
            .expect("send the form");
        let status = answer.status();
        let sets_cookie = answer.headers().contains_key(SET_COOKIE);
        let text = answer.text().await.expect("the answer body");
        assert!(
            !status.is_success(),
            "{path} does not accept a form as a password change or sign-in"
        );
        assert!(!sets_cookie, "{path} sets no cookie");
        assert!(!text.contains(&probe), "{path} echoes none of the fields");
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
    pair_only_account_keeps_its_last_factor,
    mixed_account_offers_each_removal_until_one_is_last,
    passkey_only_account_keeps_its_last_passkey,
    repeated_pair_removal_gets_a_notice_that_names_no_passkey,
    password_forms_without_the_script_echo_nothing,
);
