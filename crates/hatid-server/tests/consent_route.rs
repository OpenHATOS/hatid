//! The consent page and its decision over HTTP, on both stores: `GET` and `POST` `/consent/{id}` (issue #19).
//!
//! A pending request is seeded through the store for a live session of its user, and the browser then drives the
//! page with that session's cookie. The page only shows the request. A decision is a fixed form POST from this
//! server's own origin. An approval answers with the authorization code at the exact validated redirect, and the
//! code redeems once with PKCE and the nonce. A denial answers `access_denied` with the exact state and no code.
//! Every refusal is a local page with no `Location`, `no-store`, and no echo of what was sent. Each case runs on
//! SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use hatid::UserId;
use hatid_server::enrollment::new_token;
use hatid_server::store::{ClientRow, NewConsentRequest, NewUser, SecretHash, SessionRow};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use reqwest::StatusCode;
use reqwest::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HeaderMap, LOCATION, ORIGIN,
    REFERRER_POLICY,
};
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

/// The session cookie under the plain-http loopback issuer these tests run against.
const SESSION_COOKIE: &str = "hatid_session";
/// The public client these tests register. Its consent is required, so a request must be decided.
const APP: &str = "consent-rp";
const APP_NAME: &str = "Consent RP";
/// The exact redirect the request names. Its origin is the one the consent page admits for its form POST.
const REDIRECT: &str = "https://app.example/cb";
/// A requested scope that names an admin scope. A non-admin user is granted only the other two.
const REQUESTED: &str = "openid profile hatid:admin";
const GRANTED: &str = "openid profile";
const STATE: &str = "state-7b-value";
const NONCE: &str = "nonce-7b-value";
/// The RFC 7636 verifier. Its S256 challenge is the one the pending request carries.
const VERIFIER: &str = "consent-route-verifier-0123456789abcdefghijklmnopq";
/// The page's policy: the strict policy, with `form-action` also naming the redirect's origin and nothing else.
const CSP_FOR_APP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://app.example";

fn challenge() -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()))
}

fn origin_of(server: &TestServer) -> String {
    server.base.origin().ascii_serialization()
}

fn consent_path(id: Uuid) -> String {
    format!("/consent/{id}")
}

/// The client `APP`, registered with `redirect` and consent required.
fn app(name: &str, redirect: &str) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: None,
        id: APP.to_owned(),
        name: name.to_owned(),
        client_type: "public".to_owned(),
        secret_hash: None,
        redirect_uris_json: json!([redirect]).to_string(),
        grant_types_json: json!(["authorization_code"]).to_string(),
        scopes_json: json!(["openid", "profile", "email", "groups", "hatid:admin"]).to_string(),
        post_logout_redirect_uris_json: "[]".to_owned(),
        skip_consent: false,
    }
}

async fn register(server: &TestServer, client: ClientRow) {
    server
        .app_state
        .store
        .upsert_client(&server.app_state.tenant.id, client)
        .await
        .expect("register the client");
}

async fn new_user(server: &TestServer, name: &str) -> UserId {
    let tenant = server.app_state.tenant.id.clone();
    server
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
        .expect("create the user")
        .id
}

/// A live session for `user`. Returns its raw cookie value.
async fn live(server: &TestServer, user: &UserId) -> String {
    let created = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
        .expect("a timestamp");
    let raw = new_token();
    server
        .app_state
        .store
        .create_session(SessionRow {
            id_hash: SecretHash::of(&raw),
            tenant_id: server.app_state.tenant.id.clone(),
            user_id: user.clone(),
            created_at: created,
            expires_at: created + Duration::days(14),
        })
        .await
        .expect("store the session");
    raw
}

/// A pending request for `user`'s session `raw`, for the registered client `APP` and `REDIRECT`.
async fn request_for(server: &TestServer, user: &UserId, raw: &str) -> Uuid {
    request_with_scope(server, user, raw, REQUESTED).await
}

async fn request_with_scope(server: &TestServer, user: &UserId, raw: &str, scope: &str) -> Uuid {
    server
        .app_state
        .store
        .create_consent_request(
            &server.app_state.tenant.id,
            user,
            &SecretHash::of(raw),
            NewConsentRequest {
                client_id: APP.to_owned(),
                redirect_uri: REDIRECT.to_owned(),
                requested_scope: scope.to_owned(),
                state: Some(STATE.to_owned()),
                nonce: Some(NONCE.to_owned()),
                code_challenge: Some(challenge()),
                forced: false,
                max_age: None,
                fresh_login: false,
            },
        )
        .await
        .expect("create the consent request")
        .expect("the session is live for its user")
}

/// A registered client, a signed-in user, and the pending request that user's session made.
struct Seeded {
    raw: String,
    user: UserId,
    pending: Uuid,
}

async fn seed(server: &TestServer, name: &str) -> Seeded {
    register(server, app(name, REDIRECT)).await;
    let user = new_user(server, "alice").await;
    let raw = live(server, &user).await;
    let pending = request_for(server, &user, &raw).await;
    Seeded { raw, user, pending }
}

/// A cookie-holding client for the session `raw`, when there is one. It does not follow redirects.
fn browser(raw: Option<&str>) -> reqwest::Client {
    let mut headers = HeaderMap::new();
    if let Some(raw) = raw {
        headers.insert(
            COOKIE,
            format!("{SESSION_COOKIE}={raw}")
                .parse()
                .expect("a cookie header"),
        );
    }
    reqwest::Client::builder()
        .default_headers(headers)
        .redirect(Policy::none())
        .build()
        .expect("build an HTTP client")
}

async fn view(server: &TestServer, client: &reqwest::Client, id: Uuid) -> reqwest::Response {
    client
        .get(server.base.join(&consent_path(id)).expect("consent path"))
        .send()
        .await
        .expect("GET the consent page")
}

/// POSTs the form `body` to `path`, with `origin` as its `Origin` header when one is given.
async fn post(
    server: &TestServer,
    client: &reqwest::Client,
    path: &str,
    origin: Option<&str>,
    body: &str,
) -> reqwest::Response {
    let mut request = client
        .post(server.base.join(path).expect("consent path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body.to_owned());
    if let Some(origin) = origin {
        request = request.header(ORIGIN, origin);
    }
    request.send().await.expect("POST the consent decision")
}

/// The decision POST that a page from this server sends.
async fn decide(server: &TestServer, raw: &str, id: Uuid, decision: &str) -> reqwest::Response {
    post(
        server,
        &browser(Some(raw)),
        &consent_path(id),
        Some(&origin_of(server)),
        &format!("decision={decision}"),
    )
    .await
}

/// Asserts a local refusal: the status, no `Location`, and `no-store`. Returns the body for further checks.
async fn refused(response: reqwest::Response, status: StatusCode) -> String {
    assert_eq!(response.status(), status, "the refusal status");
    assert!(
        response.headers().get(LOCATION).is_none(),
        "a refusal is a local page with no redirect"
    );
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    response.text().await.expect("the refusal body")
}

/// The absolute redirect target a decision answered with.
fn redirect_target(response: &reqwest::Response) -> Url {
    let raw = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("a redirect carries a Location header");
    Url::parse(raw).expect("Location is an absolute URL")
}

fn param(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

/// Exchanges `code` at the token endpoint with the verifier. Returns the status and the parsed body.
async fn redeem(server: &TestServer, code: &str) -> (StatusCode, Value) {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs([
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", REDIRECT),
        ("client_id", APP),
        ("code_verifier", VERIFIER),
    ]);
    let response = plain_client()
        .post(server.base.join("/token").expect("token path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(serializer.finish())
        .send()
        .await
        .expect("POST /token");
    let status = response.status();
    (status, response.json::<Value>().await.expect("token JSON"))
}

/// Verifies an ID token against the server's published JWKS and returns its claims.
async fn verified_id_claims(server: &TestServer, id_token: &str) -> Value {
    let jwks = plain_client()
        .get(server.base.join("/jwks").expect("jwks path"))
        .send()
        .await
        .expect("request the JWKS")
        .json::<Value>()
        .await
        .expect("JWKS JSON");
    let kid = jsonwebtoken::decode_header(id_token)
        .expect("the ID token has a header")
        .kid
        .expect("the ID token names its key");
    let key = jwks["keys"]
        .as_array()
        .expect("the JWKS lists keys")
        .iter()
        .find(|key| key["kid"] == kid)
        .expect("the JWKS publishes the key the token names");
    let decoding = DecodingKey::from_ec_components(
        key["x"].as_str().expect("x coordinate"),
        key["y"].as_str().expect("y coordinate"),
    )
    .expect("a P-256 key");
    let issuer = server.base.as_str().trim_end_matches('/');
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[APP]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    jsonwebtoken::decode::<Value>(id_token, &decoding, &validation)
        .expect("the ID token verifies against the JWKS")
        .claims
}

async fn the_page_shows_the_request_and_repeats_without_consuming(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let seeded = seed(&server, APP_NAME).await;
    let browser = browser(Some(&seeded.raw));

    // Viewing is read-only: the same page answers again, and the request still approves afterwards.
    for _ in 0..2 {
        let response = view(&server, &browser, seeded.pending).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.text().await.expect("the page body");
        assert!(body.contains(APP_NAME), "the page names the client");
    }
    let response = decide(&server, &seeded.raw, seeded.pending, "approve").await;
    assert_eq!(
        response.status(),
        StatusCode::FOUND,
        "the viewed request still approves"
    );
}

async fn the_page_escapes_the_name_shows_granted_scopes_and_leaks_no_secret(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let name = "Tom & \"Jerry\" <i>x</i>";
    let seeded = seed(&server, name).await;
    let response = view(&server, &browser(Some(&seeded.raw)), seeded.pending).await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[REFERRER_POLICY], "same-origin");
    assert_eq!(response.headers()[CONTENT_SECURITY_POLICY], CSP_FOR_APP);
    let body = response.text().await.expect("the page body");
    // Askama 0.16 escapes `<` and `>` as numeric references. The name's markup must never reach the page raw.
    assert!(
        body.contains("Tom") && body.contains("Jerry") && body.contains("&#60;i&#62;x"),
        "the client name is escaped"
    );
    assert!(!body.contains("<i>"), "no raw client markup");
    assert!(
        body.contains("openid") && body.contains("profile"),
        "the granted scopes are shown"
    );
    assert!(
        !body.contains("hatid:admin"),
        "a scope the user was not granted is not shown"
    );
    assert!(
        body.contains("stable account identifier"),
        "openid explains the identifier"
    );
    assert!(
        body.contains("username and optional display name"),
        "profile explains its disclosure"
    );
    assert!(
        !body.contains("current group names"),
        "ungranted groups are not described"
    );
    let cookie_hash = SecretHash::of(&seeded.raw);
    for secret in [
        STATE,
        NONCE,
        challenge().as_str(),
        REDIRECT,
        seeded.raw.as_str(),
        cookie_hash.as_str(),
    ] {
        assert!(
            !body.contains(secret),
            "the page carries no state, nonce, PKCE, URI, cookie or hash"
        );
    }
    assert!(GRANTED.split(' ').all(|scope| body.contains(scope)));
}

async fn approval_issues_one_code_that_redeems_once_with_pkce_and_nonce(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let seeded = seed(&server, APP_NAME).await;
    let response = decide(&server, &seeded.raw, seeded.pending, "approve").await;

    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[REFERRER_POLICY], "no-referrer");
    let target = redirect_target(&response);
    assert_eq!(target.origin().ascii_serialization(), "https://app.example");
    assert_eq!(target.path(), "/cb");
    assert_eq!(param(&target, "state").as_deref(), Some(STATE));
    assert!(param(&target, "error").is_none(), "an approval is no error");
    let code = param(&target, "code").expect("the approval redirect carries a code");

    let (status, tokens) = redeem(&server, &code).await;
    assert_eq!(status, StatusCode::OK, "the approved code redeems");
    let id_token = tokens["id_token"].as_str().expect("an ID token");
    let claims = verified_id_claims(&server, id_token).await;
    assert_eq!(
        claims["nonce"], NONCE,
        "the ID token carries the request's nonce"
    );

    let (status, _) = redeem(&server, &code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a redeemed code is spent");

    // The decision is single use: a replay gets no second code.
    let replay = decide(&server, &seeded.raw, seeded.pending, "approve").await;
    refused(replay, StatusCode::BAD_REQUEST).await;
}

async fn denial_answers_access_denied_with_the_exact_state_and_no_code(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let seeded = seed(&server, APP_NAME).await;
    let response = decide(&server, &seeded.raw, seeded.pending, "deny").await;

    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    let target = redirect_target(&response);
    assert_eq!(target.origin().ascii_serialization(), "https://app.example");
    assert_eq!(target.path(), "/cb");
    assert_eq!(param(&target, "error").as_deref(), Some("access_denied"));
    assert_eq!(param(&target, "state").as_deref(), Some(STATE));
    assert!(param(&target, "code").is_none(), "a denial issues no code");

    // A replayed denial, and an approval after it, get nothing: the request was consumed.
    refused(
        decide(&server, &seeded.raw, seeded.pending, "deny").await,
        StatusCode::BAD_REQUEST,
    )
    .await;
    refused(
        decide(&server, &seeded.raw, seeded.pending, "approve").await,
        StatusCode::BAD_REQUEST,
    )
    .await;
}

async fn posts_without_this_servers_origin_change_nothing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let seeded = seed(&server, APP_NAME).await;
    let client = browser(Some(&seeded.raw));
    let path = consent_path(seeded.pending);
    let port = server.base.port().expect("the test server has a port");
    let other_port = format!("http://localhost:{}", port.wrapping_add(1));
    let other_host = format!("http://127.0.0.1:{port}");

    for origin in [
        None,
        Some("null"),
        Some(other_port.as_str()),
        Some(other_host.as_str()),
        Some("https://evil.example"),
    ] {
        let response = post(&server, &client, &path, origin, "decision=approve").await;
        refused(response, StatusCode::FORBIDDEN).await;
    }

    // None of those touched the request: this server's own origin still approves it.
    let response = post(
        &server,
        &client,
        &path,
        Some(&origin_of(&server)),
        "decision=approve",
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
}

async fn another_session_of_the_same_user_sees_and_decides_nothing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let seeded = seed(&server, APP_NAME).await;
    let other = live(&server, &seeded.user).await;
    let other_browser = browser(Some(&other));

    refused(
        view(&server, &other_browser, seeded.pending).await,
        StatusCode::BAD_REQUEST,
    )
    .await;
    refused(
        post(
            &server,
            &other_browser,
            &consent_path(seeded.pending),
            Some(&origin_of(&server)),
            "decision=approve",
        )
        .await,
        StatusCode::BAD_REQUEST,
    )
    .await;

    // The bound session still decides the untouched request.
    let response = decide(&server, &seeded.raw, seeded.pending, "approve").await;
    assert_eq!(response.status(), StatusCode::FOUND);
}

async fn a_changed_registration_is_a_local_error_and_changes_nothing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let seeded = seed(&server, APP_NAME).await;
    register(&server, app(APP_NAME, "https://app.example/moved")).await;

    refused(
        view(&server, &browser(Some(&seeded.raw)), seeded.pending).await,
        StatusCode::BAD_REQUEST,
    )
    .await;
    refused(
        decide(&server, &seeded.raw, seeded.pending, "approve").await,
        StatusCode::BAD_REQUEST,
    )
    .await;

    // Restoring the registration leaves the request usable, so the refusals changed nothing.
    register(&server, app(APP_NAME, REDIRECT)).await;
    let response = decide(&server, &seeded.raw, seeded.pending, "approve").await;
    assert_eq!(response.status(), StatusCode::FOUND);
}

async fn logout_confirm_of_a_consent_id_is_the_unknown_refusal_and_keeps_the_request(
    backend: Backend,
) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let seeded = seed(&server, APP_NAME).await;
    let origin = origin_of(&server);
    let anonymous = browser(None);

    // A consent ID posted to the logout confirmation is a wrong-kind take: it must answer exactly
    // like an unknown ID, with no redirect.
    let unknown = post(
        &server,
        &anonymous,
        &format!("/end_session/confirm/{}", Uuid::new_v4()),
        Some(&origin),
        "",
    )
    .await;
    let unknown_status = unknown.status();
    let unknown_body = unknown.text().await.expect("the unknown-ID body");
    let wrong = post(
        &server,
        &anonymous,
        &format!("/end_session/confirm/{}", seeded.pending),
        Some(&origin),
        "",
    )
    .await;
    assert_eq!(wrong.status(), unknown_status, "the same refusal status");
    assert!(
        wrong.headers().get(LOCATION).is_none(),
        "a refusal has no redirect"
    );
    let wrong_body = wrong.text().await.expect("the wrong-kind body");
    assert!(
        wrong_body == unknown_body,
        "the wrong-kind refusal body matches the unknown-ID refusal body"
    );

    // The consent request was not taken: it still shows and still approves with one code.
    let viewed = view(&server, &browser(Some(&seeded.raw)), seeded.pending).await;
    assert_eq!(
        viewed.status(),
        StatusCode::OK,
        "the request is still pending"
    );
    let response = decide(&server, &seeded.raw, seeded.pending, "approve").await;
    assert_eq!(
        response.status(),
        StatusCode::FOUND,
        "the request still approves"
    );
    let target = redirect_target(&response);
    assert!(param(&target, "code").is_some(), "approval issues a code");
}

async fn missing_malformed_or_foreign_requests_are_generic_local_errors(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let seeded = seed(&server, APP_NAME).await;
    let bob = new_user(&server, "bob").await;
    let bob_raw = live(&server, &bob).await;
    let bobs = request_for(&server, &bob, &bob_raw).await;
    let alice = browser(Some(&seeded.raw));
    let origin = origin_of(&server);

    // Another user's request is foreign to alice's session.
    let body = refused(view(&server, &alice, bobs).await, StatusCode::BAD_REQUEST).await;
    assert!(
        !body.contains(&bobs.to_string()),
        "the refusal does not echo the ID"
    );
    refused(
        post(
            &server,
            &alice,
            &consent_path(bobs),
            Some(&origin),
            "decision=approve",
        )
        .await,
        StatusCode::BAD_REQUEST,
    )
    .await;
    let bob_still = view(&server, &browser(Some(&bob_raw)), bobs).await;
    assert_eq!(
        bob_still.status(),
        StatusCode::OK,
        "bob's request is untouched"
    );

    // Malformed and unknown IDs, and each malformed decision, are refused with no echo.
    for path in [
        "/consent/not-a-uuid".to_owned(),
        consent_path(Uuid::new_v4()),
    ] {
        let body = refused(
            alice
                .get(server.base.join(&path).expect("path"))
                .send()
                .await
                .expect("GET"),
            StatusCode::BAD_REQUEST,
        )
        .await;
        assert!(
            !body.contains("not-a-uuid"),
            "the refusal does not echo the ID"
        );
        refused(
            post(&server, &alice, &path, Some(&origin), "decision=approve").await,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    for body in [
        "",
        "decision=",
        "decision=maybe",
        "decision=approve&decision=deny",
        "decision=approve&extra=1",
        "extra=1",
    ] {
        refused(
            post(
                &server,
                &alice,
                &consent_path(seeded.pending),
                Some(&origin),
                body,
            )
            .await,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }

    // None of those decided alice's request.
    let response = decide(&server, &seeded.raw, seeded.pending, "approve").await;
    assert_eq!(response.status(), StatusCode::FOUND);
}

async fn without_a_session_the_page_and_the_decision_are_local_errors(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let seeded = seed(&server, APP_NAME).await;
    let anonymous = browser(None);

    refused(
        view(&server, &anonymous, seeded.pending).await,
        StatusCode::BAD_REQUEST,
    )
    .await;
    refused(
        post(
            &server,
            &anonymous,
            &consent_path(seeded.pending),
            Some(&origin_of(&server)),
            "decision=approve",
        )
        .await,
        StatusCode::BAD_REQUEST,
    )
    .await;

    let response = decide(&server, &seeded.raw, seeded.pending, "approve").await;
    assert_eq!(response.status(), StatusCode::FOUND);
}

async fn every_answer_is_no_store_and_other_methods_are_refused(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let seeded = seed(&server, APP_NAME).await;
    let browser = browser(Some(&seeded.raw));
    let path = consent_path(seeded.pending);

    for response in [
        browser
            .put(server.base.join(&path).expect("path"))
            .send()
            .await
            .expect("PUT"),
        browser
            .delete(server.base.join(&path).expect("path"))
            .send()
            .await
            .expect("DELETE"),
    ] {
        refused(response, StatusCode::METHOD_NOT_ALLOWED).await;
    }
    let page = view(&server, &browser, seeded.pending).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(page.headers()[CACHE_CONTROL], "no-store");
}

async fn the_body_is_typed_and_bounded_before_any_change(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let seeded = seed(&server, APP_NAME).await;
    let client = browser(Some(&seeded.raw));
    let path = consent_path(seeded.pending);
    let origin = origin_of(&server);
    let url = server.base.join(&path).expect("consent path");

    // A body that is not a URL-encoded form is refused locally, before it is read.
    let wrong_type = client
        .post(url.clone())
        .header(ORIGIN, origin.as_str())
        .header(CONTENT_TYPE, "application/json")
        .body("{\"decision\":\"approve\"}")
        .send()
        .await
        .expect("POST a JSON body");
    refused(wrong_type, StatusCode::BAD_REQUEST).await;

    // A body with no content type is refused the same way.
    let no_type = client
        .post(url.clone())
        .header(ORIGIN, origin.as_str())
        .body("decision=approve")
        .send()
        .await
        .expect("POST with no content type");
    refused(no_type, StatusCode::BAD_REQUEST).await;

    // A body over the form limit is refused locally with a fixed 413, and nothing is decided.
    let oversize = "decision=approve&pad=".to_owned() + &"x".repeat(64 * 1024);
    let too_large = client
        .post(url.clone())
        .header(ORIGIN, origin.as_str())
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(oversize)
        .send()
        .await
        .expect("POST an oversize body");
    refused(too_large, StatusCode::PAYLOAD_TOO_LARGE).await;

    // A form with a parameter after the media type is still a form.
    let with_charset = client
        .post(url.clone())
        .header(ORIGIN, origin.as_str())
        .header(
            CONTENT_TYPE,
            "application/x-www-form-urlencoded; charset=utf-8",
        )
        .body("decision=deny")
        .send()
        .await
        .expect("POST a form with a charset");
    assert_eq!(with_charset.status(), StatusCode::FOUND);
    assert_eq!(with_charset.headers()[CACHE_CONTROL], "no-store");
}

async fn scope_descriptions_follow_the_grant(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let seeded = seed(&server, APP_NAME).await;
    let client = browser(Some(&seeded.raw));
    for (scope, present, absent) in [
        (
            "openid",
            "stable account identifier",
            "username and optional display name",
        ),
        (
            "openid email groups",
            "current group names",
            "username and optional display name",
        ),
        (
            "profile",
            "It gets no ID token and cannot use UserInfo to read your profile, email or groups.",
            "username and optional display name",
        ),
    ] {
        let pending = request_with_scope(&server, &seeded.user, &seeded.raw, scope).await;
        let response = view(&server, &client, pending).await;
        assert!(response.status().is_success(), "scope prompt is available");
        let body = response.text().await.expect("page body");
        assert!(
            scope.split_whitespace().all(|item| body.contains(item)),
            "exact granted scope names are shown"
        );
        assert!(
            body.contains("If you allow access, this app gets only the permissions listed below.")
        );
        assert!(body.contains(present), "granted scope is explained");
        assert!(!body.contains(absent), "ungranted scope is not described");
        if scope == "profile" {
            assert!(
                !body.contains("profile —"),
                "scope without description has no separator"
            );
            assert!(
                body.contains("stable account identifier for access"),
                "access identifier is explained"
            );
        }
        if scope.contains("email") {
            assert!(
                body.contains("even if unverified"),
                "email verification is explained"
            );
        }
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
    scope_descriptions_follow_the_grant,
    the_page_shows_the_request_and_repeats_without_consuming,
    the_page_escapes_the_name_shows_granted_scopes_and_leaks_no_secret,
    approval_issues_one_code_that_redeems_once_with_pkce_and_nonce,
    denial_answers_access_denied_with_the_exact_state_and_no_code,
    posts_without_this_servers_origin_change_nothing,
    another_session_of_the_same_user_sees_and_decides_nothing,
    a_changed_registration_is_a_local_error_and_changes_nothing,
    logout_confirm_of_a_consent_id_is_the_unknown_refusal_and_keeps_the_request,
    missing_malformed_or_foreign_requests_are_generic_local_errors,
    without_a_session_the_page_and_the_decision_are_local_errors,
    every_answer_is_no_store_and_other_methods_are_refused,
    the_body_is_typed_and_bounded_before_any_change,
);
