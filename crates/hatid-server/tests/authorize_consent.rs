//! `/authorize` wired to the consent store, over real HTTP on SQLite and PostgreSQL (issue #19 CP8).
//!
//! A client that needs consent, or a `prompt=consent` request on a client that skips it, gets a `302` to the clean
//! path `/consent/{opaque UUID}`. Nothing from the request travels with it. `prompt=none` never creates a pending
//! request or shows a page: it answers `consent_required` or `login_required` at the exact redirect URI with the exact
//! `state`. `prompt=login` and `max_age=0` demand a fresh sign-in for a cookie, and the sign-in continuation completes
//! the same request without sending the browser back to sign in again. A legacy non-canonical callback of a consent
//! client gets a local page and no `Location`.

mod common;

use common::*;
use hatid_server::store::ClientRow;
use reqwest::StatusCode;
use reqwest::header::{CONTENT_TYPE, LOCATION, ORIGIN};
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use uuid::Uuid;

/// The loopback callback. A numeric loopback origin is canonical, so consent may answer at it.
const REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// A non-canonical callback: `localhost` is not admitted for consent.
const LEGACY_REDIRECT: &str = "http://localhost:8080/cb";
/// RFC 7636 pair, as the other `/authorize` tests use.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const SCOPE: &str = "openid profile";
const STATE: &str = "xyz";
/// A public client that needs the user's consent.
const CONSENT_APP: &str = "consent-app";
const CONSENT_NAME: &str = "Consent App";
/// A public client that skips consent (first-party).
const SKIP_APP: &str = "skip-app";
/// A consent client registered at the legacy callback.
const LEGACY_APP: &str = "legacy-app";

/// Each case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.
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

fn client_row(id: &str, name: &str, redirect: &str, skip_consent: bool) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: None,
        id: id.to_owned(),
        name: name.to_owned(),
        client_type: "public".to_owned(),
        secret_hash: None,
        redirect_uris_json: json!([redirect]).to_string(),
        grant_types_json: json!(["authorization_code"]).to_string(),
        scopes_json: json!(["openid", "profile"]).to_string(),
        post_logout_redirect_uris_json: "[]".to_owned(),
        skip_consent,
    }
}

async fn register(server: &TestServer, row: ClientRow) {
    server
        .app_state
        .store
        .upsert_client(&server.app_state.tenant.id, row)
        .await
        .expect("register the client");
}

/// Registers the three clients this file uses.
async fn register_clients(server: &TestServer) {
    register(
        server,
        client_row(CONSENT_APP, CONSENT_NAME, REDIRECT, false),
    )
    .await;
    register(server, client_row(SKIP_APP, "Skip App", REDIRECT, true)).await;
    register(
        server,
        client_row(LEGACY_APP, "Legacy App", LEGACY_REDIRECT, false),
    )
    .await;
}

/// An `/authorize` path for `client_id` at `redirect`, with `extra` parameters added after the defaults.
fn path_with(client_id: &str, redirect: &str, extra: &[(&str, &str)]) -> String {
    let defaults = [
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("scope", SCOPE),
        ("state", STATE),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ];
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in defaults.into_iter().chain(extra.iter().copied()) {
        query.append_pair(key, value);
    }
    format!("/authorize?{}", query.finish())
}

/// A client that does not follow redirects, so each answer is seen as sent.
fn no_follow() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .expect("build a client")
}

/// One answer as the server sent it.
struct Sent {
    status: StatusCode,
    location: Option<String>,
    body: String,
}

async fn send(request: reqwest::RequestBuilder) -> Sent {
    let response = request.send().await.expect("send the request");
    let status = response.status();
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = response.text().await.unwrap_or_default();
    Sent {
        status,
        location,
        body,
    }
}

/// Runs `path` on `session`. The answer is never followed.
async fn authorize(server: &TestServer, session: &reqwest::Client, path: &str) -> Sent {
    send(session.get(server.base.join(path).expect("authorize path"))).await
}

fn query_value(location: &str, server: &TestServer, key: &str) -> Option<String> {
    let url = server.base.join(location).expect("a location URL");
    url.query_pairs()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

/// The consent ID from a clean `/consent/{uuid}` location. The path has no query and no fragment.
fn consent_id(location: &str) -> Uuid {
    let id = location
        .strip_prefix("/consent/")
        .unwrap_or_else(|| panic!("the consent location is not a consent path"));
    assert!(
        !id.contains(['?', '#', '&', '=']),
        "the consent location carries nothing but the ID"
    );
    Uuid::parse_str(id).expect("the consent path carries a UUID")
}

/// Decides the pending request at `location` with `decision` (`approve` or `deny`), from `session`, from the
/// server's own origin.
async fn decide(
    server: &TestServer,
    session: &reqwest::Client,
    location: &str,
    decision: &str,
) -> Sent {
    send(
        session
            .post(server.base.join(location).expect("the consent path"))
            .header(ORIGIN, server.base.origin().ascii_serialization())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!("decision={decision}")),
    )
    .await
}

/// Redeems `code` for `client_id` with the PKCE verifier.
async fn redeem(server: &TestServer, client_id: &str, code: &str) -> Sent {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", REDIRECT)
        .append_pair("client_id", client_id)
        .append_pair("code_verifier", VERIFIER)
        .finish();
    send(
        no_follow()
            .post(server.base.join("/token").expect("the token endpoint"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body),
    )
    .await
}

/// The code and `state` of a callback redirect to `REDIRECT`. It must carry no error.
fn callback_code(server: &TestServer, location: &str) -> String {
    assert!(
        location.starts_with(REDIRECT),
        "the answer goes to the exact callback"
    );
    assert_eq!(
        query_value(location, server, "state").as_deref(),
        Some(STATE)
    );
    assert!(
        query_value(location, server, "error").is_none(),
        "the callback carries no error"
    );
    query_value(location, server, "code").expect("the callback carries a code")
}

/// Asserts a `302` to `/signin` that carries the original request as `return_to`.
fn assert_signin(server: &TestServer, sent: &Sent, path: &str) {
    assert_eq!(
        sent.status,
        StatusCode::FOUND,
        "the response has the expected status"
    );
    let location = sent.location.as_deref().expect("a sign-in redirect");
    let target = server.base.join(location).expect("a sign-in URL");
    assert_eq!(target.path(), "/signin", "the sign-in path is /signin");
    assert_eq!(
        query_value(location, server, "return_to").as_deref(),
        Some(path),
        "the sign-in comes back to the request"
    );
}

/// A `302` to the clean consent path of a new pending request. Returns the path.
fn assert_consent_redirect(sent: &Sent) -> String {
    assert_eq!(
        sent.status,
        StatusCode::FOUND,
        "the response has the expected status"
    );
    let location = sent.location.clone().expect("a consent redirect");
    consent_id(&location);
    location
}

async fn cookie_consent_is_a_clean_path_and_approves_once(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (fresh, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_clients(&server).await;

    let path = path_with(CONSENT_APP, REDIRECT, &[]);
    let location = assert_consent_redirect(&authorize(&server, &fresh, &path).await);

    // The page names the client; it does not repeat the request.
    let page = send(fresh.get(server.base.join(&location).expect("the consent page"))).await;
    assert_eq!(
        page.status,
        StatusCode::OK,
        "the response has the expected status"
    );
    assert!(
        page.body.contains(CONSENT_NAME),
        "the page names the client"
    );
    assert!(
        !page.body.contains(CHALLENGE),
        "the page carries no PKCE value"
    );

    let approved = decide(&server, &fresh, &location, "approve").await;
    let code = callback_code(
        &server,
        approved.location.as_deref().expect("the code redirect"),
    );
    let issued = redeem(&server, CONSENT_APP, &code).await;
    assert_eq!(
        issued.status,
        StatusCode::OK,
        "the response has the expected status"
    );
    let body: Value = serde_json::from_str(&issued.body).expect("a token response");
    assert!(
        body["id_token"].is_string(),
        "the code redeems to an ID token"
    );

    let replay = decide(&server, &fresh, &location, "approve").await;
    assert!(
        replay.location.is_none(),
        "a second approval yields no second code"
    );
}

async fn prompt_none_with_a_session_answers_consent_required_with_no_pending(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (fresh, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_clients(&server).await;

    let path = path_with(CONSENT_APP, REDIRECT, &[("prompt", "none")]);
    let sent = authorize(&server, &fresh, &path).await;
    assert_eq!(
        sent.status,
        StatusCode::FOUND,
        "the response has the expected status"
    );
    let location = sent.location.expect("an error redirect");
    assert!(
        location.starts_with(REDIRECT),
        "the error goes to the exact callback"
    );
    assert_eq!(
        query_value(&location, &server, "error").as_deref(),
        Some("consent_required")
    );
    assert_eq!(
        query_value(&location, &server, "state").as_deref(),
        Some(STATE)
    );
    assert!(query_value(&location, &server, "code").is_none());
    assert!(
        !location.contains("/consent/"),
        "no pending request is named"
    );
}

async fn prompt_none_without_a_session_answers_login_required(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_clients(&server).await;

    let path = path_with(CONSENT_APP, REDIRECT, &[("prompt", "none")]);
    let sent = authorize(&server, &no_follow(), &path).await;
    assert_eq!(
        sent.status,
        StatusCode::FOUND,
        "the response has the expected status"
    );
    let location = sent.location.expect("an error redirect");
    assert_eq!(
        query_value(&location, &server, "error").as_deref(),
        Some("login_required")
    );
    assert_eq!(
        query_value(&location, &server, "state").as_deref(),
        Some(STATE)
    );
    assert!(query_value(&location, &server, "code").is_none());
}

async fn prompt_consent_forces_a_pending_request_on_a_skip_client(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (fresh, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_clients(&server).await;

    // Without the prompt the first-party client issues its code directly.
    let plain = authorize(&server, &fresh, &path_with(SKIP_APP, REDIRECT, &[])).await;
    callback_code(&server, plain.location.as_deref().expect("a code redirect"));

    let path = path_with(SKIP_APP, REDIRECT, &[("prompt", "consent")]);
    let location = assert_consent_redirect(&authorize(&server, &fresh, &path).await);
    let approved = decide(&server, &fresh, &location, "approve").await;
    let code = callback_code(
        &server,
        approved.location.as_deref().expect("the code redirect"),
    );
    let issued = redeem(&server, SKIP_APP, &code).await;
    assert_eq!(
        issued.status,
        StatusCode::OK,
        "the response has the expected status"
    );
}

async fn prompt_login_on_a_skip_client_signs_in_then_issues_once(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (fresh, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    register_clients(&server).await;

    let path = path_with(SKIP_APP, REDIRECT, &[("prompt", "login")]);
    assert_signin(&server, &authorize(&server, &fresh, &path).await, &path);

    let (_signed, redirect) = signin_with_return_to(&server, &mut passkey, &path).await;
    let code = callback_code(&server, &redirect);
    let issued = redeem(&server, SKIP_APP, &code).await;
    assert_eq!(
        issued.status,
        StatusCode::OK,
        "the response has the expected status"
    );
}

async fn prompt_login_and_consent_sign_in_once_then_ask_for_consent(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (fresh, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    register_clients(&server).await;

    let path = path_with(CONSENT_APP, REDIRECT, &[("prompt", "login consent")]);
    assert_signin(&server, &authorize(&server, &fresh, &path).await, &path);

    // The sign-in completes the request with its new proof: the answer is the clean consent path, not a
    // second sign-in and not an error.
    let (signed, redirect) = signin_with_return_to(&server, &mut passkey, &path).await;
    let location = assert_consent_redirect(&Sent {
        status: StatusCode::FOUND,
        location: Some(redirect),
        body: String::new(),
    });
    let page = send(signed.get(server.base.join(&location).expect("the consent page"))).await;
    assert_eq!(
        page.status,
        StatusCode::OK,
        "the new sign-in shows the page",
    );
    let approved = decide(&server, &signed, &location, "approve").await;
    let code = callback_code(
        &server,
        approved.location.as_deref().expect("the code redirect"),
    );
    let issued = redeem(&server, CONSENT_APP, &code).await;
    assert_eq!(
        issued.status,
        StatusCode::OK,
        "the response has the expected status"
    );
}

async fn max_age_zero_consent_continues_to_consent_without_a_loop(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (fresh, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    register_clients(&server).await;

    let path = path_with(CONSENT_APP, REDIRECT, &[("max_age", "0")]);
    assert_signin(&server, &authorize(&server, &fresh, &path).await, &path);

    let (_signed, redirect) = signin_with_return_to(&server, &mut passkey, &path).await;
    assert!(
        redirect.starts_with("/consent/"),
        "the continuation ends at the consent path, not at /signin or /authorize"
    );
    consent_id(&redirect);
}

async fn legacy_callback_consent_client_is_a_local_page_with_no_location(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (fresh, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_clients(&server).await;

    for extra in [&[][..], &[("prompt", "none")][..]] {
        let path = path_with(LEGACY_APP, LEGACY_REDIRECT, extra);
        let sent = authorize(&server, &fresh, &path).await;
        assert_eq!(
            sent.status,
            StatusCode::BAD_REQUEST,
            "a non-canonical callback is a local 400"
        );
        assert!(
            sent.location.is_none(),
            "a non-canonical callback never receives a redirect"
        );
    }
}

on_both_backends!(
    cookie_consent_is_a_clean_path_and_approves_once,
    prompt_none_with_a_session_answers_consent_required_with_no_pending,
    prompt_none_without_a_session_answers_login_required,
    prompt_consent_forces_a_pending_request_on_a_skip_client,
    prompt_login_on_a_skip_client_signs_in_then_issues_once,
    prompt_login_and_consent_sign_in_once_then_ask_for_consent,
    max_age_zero_consent_continues_to_consent_without_a_loop,
    legacy_callback_consent_client_is_a_local_page_with_no_location,
);
