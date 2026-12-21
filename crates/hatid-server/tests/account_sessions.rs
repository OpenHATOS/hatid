//! A signed-in user's own browser sessions over HTTP, on both stores: the account page lists them, and POST
//! routes end one of them, the current one (sign-out), or all of them. Every write must name this server's
//! origin, and a stale cookie is refused. Ending the current or all sessions clears the session cookie with
//! the same attributes it was set with. The routes never report a cookie value or a stored hash.
//! Each case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use common::*;
use hatid::{CLI_CLIENT_ID, UserId};
use hatid_server::store::{AuditRow, NewUser, SecretHash, SessionActor, SessionRow};
use reqwest::StatusCode;
use reqwest::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HeaderMap,
    LOCATION, ORIGIN, REFERRER_POLICY, SET_COOKIE,
};
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

/// The loopback redirect the CLI registers. Any port matches.
const REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CLI_SCOPE: &str = "openid profile groups offline_access";
/// The cookie name under a plain-http loopback issuer, which is what these tests run against.
const SESSION_COOKIE: &str = "hatid_session";
/// Where a stale or missing session is sent to sign in.
const SIGNIN: &str = "/signin";

fn origin_of(server: &TestServer) -> String {
    server.base.origin().ascii_serialization()
}

fn browser_for(raw: &str) -> reqwest::Client {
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

/// A session for `user` that began at `created_at` and expires at `expires_at`, stored as a sign-in stores
/// it. Returns the raw cookie value, which only the test holds.
async fn raw_session(
    server: &TestServer,
    user: &UserId,
    created_at: OffsetDateTime,
    expires_at: OffsetDateTime,
) -> String {
    let raw = hatid_server::enrollment::new_token();
    server
        .app_state
        .store
        .create_session(SessionRow {
            id_hash: SecretHash::of(&raw),
            tenant_id: server.app_state.tenant.id.clone(),
            user_id: user.clone(),
            created_at,
            expires_at,
        })
        .await
        .expect("store the session");
    raw
}

/// A session signed in now and valid for the usual two weeks.
async fn live(server: &TestServer, user: &UserId) -> String {
    let now = OffsetDateTime::now_utc();
    raw_session(server, user, now, now + Duration::days(14)).await
}

/// The public ID of the session `raw`, read while it is active.
async fn public_id(server: &TestServer, user: &UserId, raw: &str) -> Uuid {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .list_sessions(&tenant, user, Some(&SecretHash::of(raw)))
        .await
        .expect("list the sessions")
        .into_iter()
        .find(|session| session.current)
        .expect("the cookie's session is listed as current")
        .public_id
}

/// Whether the session `raw` still signs its browser in: the account page answers 200 while it does.
async fn still_signed_in(server: &TestServer, raw: &str) -> bool {
    browser_for(raw)
        .get(server.base.join("account").expect("path"))
        .send()
        .await
        .expect("GET /account")
        .status()
        == StatusCode::OK
}

async fn post(
    browser: &reqwest::Client,
    server: &TestServer,
    path: &str,
    origin: Option<&str>,
    form: &[(&str, &str)],
) -> reqwest::Response {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form.iter().copied())
        .finish();
    let mut request = browser
        .post(server.base.join(path).expect("path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body);
    if let Some(origin) = origin {
        request = request.header(ORIGIN, origin);
    }
    request.send().await.expect("send the POST")
}

fn location_of(server: &TestServer, response: &reqwest::Response) -> Url {
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("a redirect names a location");
    server.base.join(location).expect("Location is a URL")
}

fn set_cookie_of(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get(SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

async fn audit_rows(server: &TestServer, action: &str) -> Vec<AuditRow> {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .list_audit(&tenant)
        .await
        .expect("list the audit events")
        .into_iter()
        .filter(|row| row.action == action)
        .collect()
}

/// Signs in the CLI client as `browser`, and returns the token response (access and refresh tokens).
async fn tokens_for(server: &TestServer, browser: &reqwest::Client) -> Value {
    let mut target = server.base.join("authorize").expect("authorize path");
    target.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", CLI_SCOPE),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let response = browser.get(target).send().await.expect("send /authorize");
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .expect("authorize redirects");
    let code = server
        .base
        .join(&location)
        .expect("Location is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .unwrap_or_else(|| panic!("the authorize redirect carries a code, got {location}"));
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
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
    assert_eq!(
        issued.status(),
        StatusCode::OK,
        "the token request succeeds"
    );
    issued.json::<Value>().await.expect("a token response")
}

/// The status of a refresh-token exchange for `refresh_token`.
async fn refresh_status(server: &TestServer, refresh_token: &str) -> StatusCode {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", CLI_CLIENT_ID),
        ])
        .finish();
    plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("send the refresh")
        .status()
}

/// The status of `GET /userinfo` with `access` as the bearer.
async fn userinfo_status(server: &TestServer, access: &str) -> StatusCode {
    plain_client()
        .get(server.base.join("userinfo").expect("userinfo path"))
        .header(AUTHORIZATION, format!("Bearer {access}"))
        .send()
        .await
        .expect("send GET /userinfo")
        .status()
}

/// The `Location` of `/authorize` for `browser`, or an empty string when there is none.
async fn authorize_location(server: &TestServer, browser: &reqwest::Client) -> String {
    let mut target = server.base.join("authorize").expect("authorize path");
    target.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", CLI_SCOPE),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    browser
        .get(target)
        .send()
        .await
        .expect("send /authorize")
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// The headers every session response carries: no store, the account page's referrer policy, and the strict
/// content policy.
fn assert_session_headers(response: &reqwest::Response, what: &str) {
    assert_eq!(
        response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "{what} is not cached"
    );
    assert_eq!(
        response
            .headers()
            .get(REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("same-origin"),
        "{what} sends the same-origin referrer policy"
    );
    let csp = response
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        csp.contains("default-src 'self'") && csp.contains("form-action 'self'"),
        "{what} carries the strict content policy, got {csp:?}"
    );
}

async fn account_lists_own_sessions_with_state_and_no_raw_ids(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let bob = new_user(&server, "bob").await;
    let current = live(&server, &alice).await;
    let other = live(&server, &alice).await;
    let bobs = live(&server, &bob).await;
    let current_id = public_id(&server, &alice, &current).await;
    let other_id = public_id(&server, &alice, &other).await;
    let bob_id = public_id(&server, &bob, &bobs).await;

    let page = browser_for(&current)
        .get(server.base.join("account").expect("path"))
        .send()
        .await
        .expect("GET /account");
    assert_eq!(page.status(), StatusCode::OK);
    assert_session_headers(&page, "the account page");
    let html = page.text().await.expect("the page body");

    assert!(
        html.contains(&format!(
            "data-session=\"{current_id}\" data-state=\"active\" data-current=\"true\""
        )),
        "the cookie's own session is listed as active and current"
    );
    assert!(
        html.contains(&format!(
            "data-session=\"{other_id}\" data-state=\"active\" data-current=\"false\""
        )),
        "another session of the user is listed as active and not current"
    );
    assert_eq!(
        html.matches("data-current=\"true\"").count(),
        1,
        "exactly one session is marked current"
    );
    assert!(
        !html.contains(&bob_id.to_string()),
        "another user's session is never listed"
    );
    assert!(
        !html.contains(&current) && !html.contains(&other),
        "no cookie value is rendered"
    );
    assert!(
        !html.contains(SecretHash::of(&current).as_str())
            && !html.contains(SecretHash::of(&other).as_str()),
        "no stored session hash is rendered"
    );
}

async fn expired_linked_session_is_listed_inactive_not_active(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let now = OffsetDateTime::now_utc();
    let lapsing = raw_session(&server, &alice, now, now + Duration::seconds(3)).await;
    let lapsing_id = public_id(&server, &alice, &lapsing).await;
    let _refresh = tokens_for(&server, &browser_for(&lapsing)).await;
    let current = live(&server, &alice).await;
    let current_id = public_id(&server, &alice, &current).await;
    tokio::time::sleep(std::time::Duration::from_millis(4000)).await;

    let html = browser_for(&current)
        .get(server.base.join("account").expect("path"))
        .send()
        .await
        .expect("GET /account")
        .text()
        .await
        .expect("the page body");
    assert!(
        html.contains(&format!(
            "data-session=\"{lapsing_id}\" data-state=\"expired\""
        )),
        "an expired session with a live linked grant is listed as expired"
    );
    assert!(
        !html.contains(&format!(
            "data-session=\"{lapsing_id}\" data-state=\"active\""
        )),
        "an expired session never reads as active"
    );
    assert!(
        html.contains(&format!(
            "data-session=\"{current_id}\" data-state=\"active\""
        )),
        "the live session reads as active"
    );
}

async fn revoking_another_session_ends_only_that_session(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let other = live(&server, &alice).await;
    let other_id = public_id(&server, &alice, &other).await.to_string();
    let browser = browser_for(&current);
    let path = format!("account/sessions/{other_id}/revoke");

    let ended = post(&browser, &server, &path, Some(&origin_of(&server)), &[]).await;
    assert_eq!(ended.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location_of(&server, &ended).path(),
        "/account",
        "the answer returns to the account page"
    );
    assert_eq!(
        location_of(&server, &ended)
            .query_pairs()
            .find(|(k, _)| k == "notice")
            .map(|(_, v)| v.into_owned())
            .as_deref(),
        Some("session-ended")
    );
    assert!(
        set_cookie_of(&ended).is_none(),
        "ending another session leaves this browser's cookie alone"
    );
    assert_session_headers(&ended, "the answer to a session revoke");
    assert!(
        !still_signed_in(&server, &other).await,
        "the target is ended"
    );
    assert!(
        still_signed_in(&server, &current).await,
        "this session stays"
    );

    let again = post(&browser, &server, &path, Some(&origin_of(&server)), &[]).await;
    assert_eq!(again.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location_of(&server, &again)
            .query_pairs()
            .find(|(k, _)| k == "notice")
            .map(|(_, v)| v.into_owned())
            .as_deref(),
        Some("session-already-ended"),
        "a second revoke reports the session already ended"
    );
    assert_eq!(
        audit_rows(&server, "user.session.revoke").await.len(),
        1,
        "only the first revoke is audited"
    );
}

async fn foreign_and_malformed_session_ids_change_nothing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let bob = new_user(&server, "bob").await;
    let current = live(&server, &alice).await;
    let bobs = live(&server, &bob).await;
    let bobs_id = public_id(&server, &bob, &bobs).await;
    let browser = browser_for(&current);
    let origin = origin_of(&server);

    let foreign = post(
        &browser,
        &server,
        &format!("account/sessions/{bobs_id}/revoke"),
        Some(&origin),
        &[],
    )
    .await;
    assert_eq!(foreign.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location_of(&server, &foreign)
            .query_pairs()
            .find(|(k, _)| k == "notice")
            .map(|(_, v)| v.into_owned())
            .as_deref(),
        Some("session-missing"),
        "another user's session reads as missing"
    );

    let malformed = post(
        &browser,
        &server,
        "account/sessions/not-a-session/revoke",
        Some(&origin),
        &[],
    )
    .await;
    assert_eq!(malformed.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location_of(&server, &malformed)
            .query_pairs()
            .find(|(k, _)| k == "notice")
            .map(|(_, v)| v.into_owned())
            .as_deref(),
        Some("session-missing")
    );

    assert!(
        still_signed_in(&server, &bobs).await,
        "bob's session is untouched"
    );
    assert!(
        still_signed_in(&server, &current).await,
        "alice's session is untouched"
    );
    assert_eq!(
        audit_rows(&server, "user.session.revoke").await.len(),
        0,
        "a refused revoke writes no audit event"
    );
}

async fn sign_out_ends_this_session_clears_the_cookie_and_its_grants(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let other = live(&server, &alice).await;
    let current_tokens = tokens_for(&server, &browser_for(&current)).await;
    let other_tokens = tokens_for(&server, &browser_for(&other)).await;
    let browser = browser_for(&current);

    let out = post(&browser, &server, "signout", Some(&origin_of(&server)), &[]).await;
    assert_eq!(
        out.status(),
        StatusCode::OK,
        "sign-out answers with the signed-out page"
    );
    assert_session_headers(&out, "the sign-out answer");
    let cookie = set_cookie_of(&out).expect("sign-out clears the session cookie");
    assert!(
        cookie.starts_with(&format!("{SESSION_COOKIE}=;")),
        "the cookie is cleared: {cookie}"
    );
    for attribute in ["Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=0"] {
        assert!(
            cookie.contains(attribute),
            "the clear carries {attribute}: {cookie}"
        );
    }
    assert!(
        !cookie.contains("Secure"),
        "plain http clears without Secure: {cookie}"
    );
    assert!(
        !cookie.contains(&current) && !cookie.contains(SecretHash::of(&current).as_str()),
        "the clear names no session value or hash"
    );

    assert!(
        !still_signed_in(&server, &current).await,
        "the signed-out session is refused"
    );
    let relogin = authorize_location(&server, &browser).await;
    assert!(
        !relogin.contains("code="),
        "an old cookie gets no authorization code, got {relogin:?}"
    );
    let access = current_tokens["access_token"]
        .as_str()
        .expect("an access token");
    let refresh = current_tokens["refresh_token"]
        .as_str()
        .expect("a refresh token");
    assert_eq!(
        userinfo_status(&server, access).await,
        StatusCode::UNAUTHORIZED
    );
    assert_ne!(
        refresh_status(&server, refresh).await,
        StatusCode::OK,
        "the signed-out session's refresh token is refused"
    );

    assert!(
        still_signed_in(&server, &other).await,
        "the other session stays"
    );
    let other_access = other_tokens["access_token"]
        .as_str()
        .expect("an access token");
    assert_eq!(userinfo_status(&server, other_access).await, StatusCode::OK);
    assert_eq!(audit_rows(&server, "user.session.revoke").await.len(), 1);
}

async fn revoke_all_ends_every_session_and_keeps_other_users(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let bob = new_user(&server, "bob").await;
    let first = live(&server, &alice).await;
    let second = live(&server, &alice).await;
    let bobs = live(&server, &bob).await;
    let first_tokens = tokens_for(&server, &browser_for(&first)).await;
    let second_tokens = tokens_for(&server, &browser_for(&second)).await;
    let bob_tokens = tokens_for(&server, &browser_for(&bobs)).await;

    let all = post(
        &browser_for(&first),
        &server,
        "account/sessions/revoke-all",
        Some(&origin_of(&server)),
        &[],
    )
    .await;
    assert_eq!(all.status(), StatusCode::OK);
    assert_session_headers(&all, "the revoke-all answer");
    assert!(
        set_cookie_of(&all).is_some_and(|c| c.starts_with(&format!("{SESSION_COOKIE}=;"))),
        "revoke-all clears this browser's cookie"
    );

    assert!(!still_signed_in(&server, &first).await);
    assert!(!still_signed_in(&server, &second).await);
    assert!(
        still_signed_in(&server, &bobs).await,
        "another user keeps the session"
    );

    for tokens in [&first_tokens, &second_tokens] {
        let access = tokens["access_token"].as_str().expect("an access token");
        let refresh = tokens["refresh_token"].as_str().expect("a refresh token");
        assert_eq!(
            userinfo_status(&server, access).await,
            StatusCode::UNAUTHORIZED
        );
        assert_ne!(refresh_status(&server, refresh).await, StatusCode::OK);
    }
    let bob_access = bob_tokens["access_token"]
        .as_str()
        .expect("an access token");
    assert_eq!(userinfo_status(&server, bob_access).await, StatusCode::OK);

    let audited = audit_rows(&server, "user.sessions.revoke_all").await;
    assert_eq!(audited.len(), 1, "revoke-all is audited once");
    assert_eq!(
        audited[0].actor,
        Some(alice.clone()),
        "the audit names the owner"
    );
}

async fn single_revoke_ends_only_its_linked_family(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let other = live(&server, &alice).await;
    let other_id = public_id(&server, &alice, &other).await;
    let current_tokens = tokens_for(&server, &browser_for(&current)).await;
    let other_tokens = tokens_for(&server, &browser_for(&other)).await;

    let ended = post(
        &browser_for(&current),
        &server,
        &format!("account/sessions/{other_id}/revoke"),
        Some(&origin_of(&server)),
        &[],
    )
    .await;
    assert_eq!(ended.status(), StatusCode::SEE_OTHER);

    let other_refresh = other_tokens["refresh_token"]
        .as_str()
        .expect("a refresh token");
    let other_access = other_tokens["access_token"]
        .as_str()
        .expect("an access token");
    assert_ne!(
        refresh_status(&server, other_refresh).await,
        StatusCode::OK,
        "the ended session's refresh token is refused"
    );
    assert_eq!(
        userinfo_status(&server, other_access).await,
        StatusCode::UNAUTHORIZED,
        "the ended session's access token is refused"
    );

    let current_refresh = current_tokens["refresh_token"]
        .as_str()
        .expect("a refresh token");
    let current_access = current_tokens["access_token"]
        .as_str()
        .expect("an access token");
    assert_eq!(
        refresh_status(&server, current_refresh).await,
        StatusCode::OK,
        "the session that stays keeps its refresh token"
    );
    assert_eq!(
        userinfo_status(&server, current_access).await,
        StatusCode::OK
    );
}

async fn expired_linked_session_can_be_revoked_and_its_grants_end(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let now = OffsetDateTime::now_utc();
    let lapsing = raw_session(&server, &alice, now, now + Duration::seconds(3)).await;
    let lapsing_id = public_id(&server, &alice, &lapsing).await;
    let tokens = tokens_for(&server, &browser_for(&lapsing)).await;
    tokio::time::sleep(std::time::Duration::from_millis(4000)).await;

    let ended = post(
        &browser_for(&current),
        &server,
        &format!("account/sessions/{lapsing_id}/revoke"),
        Some(&origin_of(&server)),
        &[],
    )
    .await;
    assert_eq!(ended.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location_of(&server, &ended)
            .query_pairs()
            .find(|(k, _)| k == "notice")
            .map(|(_, v)| v.into_owned())
            .as_deref(),
        Some("session-ended"),
        "expiry is not an end: the expired session is ended now"
    );
    let refresh = tokens["refresh_token"].as_str().expect("a refresh token");
    assert_ne!(
        refresh_status(&server, refresh).await,
        StatusCode::OK,
        "its linked refresh token is refused once it is ended"
    );
    assert_eq!(audit_rows(&server, "user.session.revoke").await.len(), 1);
}

async fn stale_current_cookie_is_refused_on_every_session_write(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let stale = live(&server, &alice).await;
    let kept = live(&server, &alice).await;
    let kept_id = public_id(&server, &alice, &kept).await;
    let stale_id = public_id(&server, &alice, &stale).await;
    let tenant = server.app_state.tenant.id.clone();
    let ended_elsewhere = server
        .app_state
        .store
        .revoke_session_audited(
            &tenant,
            &alice,
            stale_id,
            SessionActor::SelfSession {
                current: &SecretHash::of(&kept),
            },
            hatid_server::store::AuditEvent {
                actor: Some(alice.clone()),
                action: "user.session.revoke".to_owned(),
                detail: json!({ "user_id": alice.0.to_string() }),
            },
        )
        .await
        .expect("end the stale session elsewhere");
    assert!(matches!(
        ended_elsewhere,
        hatid_server::store::SessionRevocation::Revoked(_)
    ));
    let before = audit_rows(&server, "user.session.revoke").await.len();
    let origin = origin_of(&server);
    let browser = browser_for(&stale);

    for path in [
        format!("account/sessions/{kept_id}/revoke"),
        "signout".to_owned(),
        "account/sessions/revoke-all".to_owned(),
    ] {
        let response = post(&browser, &server, &path, Some(&origin), &[]).await;
        assert_eq!(
            location_of(&server, &response).path(),
            SIGNIN,
            "a stale cookie on {path} is sent to sign in"
        );
    }
    assert!(
        still_signed_in(&server, &kept).await,
        "the other session is untouched"
    );
    assert_eq!(
        audit_rows(&server, "user.session.revoke").await.len(),
        before,
        "refused writes add no audit event"
    );
}

async fn expired_current_cookie_is_refused_and_writes_nothing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let now = OffsetDateTime::now_utc();
    let lapsing = raw_session(&server, &alice, now, now + Duration::seconds(3)).await;
    let kept = live(&server, &alice).await;
    tokio::time::sleep(std::time::Duration::from_millis(4000)).await;

    let response = post(
        &browser_for(&lapsing),
        &server,
        "signout",
        Some(&origin_of(&server)),
        &[],
    )
    .await;
    assert_eq!(location_of(&server, &response).path(), SIGNIN);
    assert!(still_signed_in(&server, &kept).await);
    assert_eq!(
        audit_rows(&server, "user.session.revoke").await.len(),
        0,
        "no audit event is written"
    );
}

async fn session_writes_refuse_cross_origin_null_and_missing_origins(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let other = live(&server, &alice).await;
    let other_id = public_id(&server, &alice, &other).await;
    let browser = browser_for(&current);
    let foreign = "https://evil.example".to_owned();
    let loopback_other_port = format!("{}:1", origin_of(&server));

    let writes = [
        format!("account/sessions/{other_id}/revoke"),
        "signout".to_owned(),
        "account/sessions/revoke-all".to_owned(),
    ];
    let origins: [Option<&str>; 4] = [
        None,
        Some("null"),
        Some(foreign.as_str()),
        Some(loopback_other_port.as_str()),
    ];
    for path in &writes {
        for origin in origins {
            let response = post(&browser, &server, path, origin, &[]).await;
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "{path} with origin {origin:?} is refused"
            );
            assert_session_headers(&response, "a refused session write");
            assert!(
                set_cookie_of(&response).is_none(),
                "a refused write clears nothing"
            );
        }
    }
    assert!(
        still_signed_in(&server, &current).await,
        "nothing was ended"
    );
    assert!(still_signed_in(&server, &other).await, "nothing was ended");
    assert_eq!(
        audit_rows(&server, "user.session.revoke").await.len(),
        0,
        "no audit event is written"
    );
    assert_eq!(
        audit_rows(&server, "user.sessions.revoke_all").await.len(),
        0,
        "no audit event is written"
    );
}

async fn gets_never_end_a_session_and_the_sign_out_page_is_a_confirmation(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let other = live(&server, &alice).await;
    let other_id = public_id(&server, &alice, &other).await;
    let browser = browser_for(&current);

    let confirm = browser
        .get(server.base.join("signout").expect("path"))
        .send()
        .await
        .expect("GET /signout");
    assert_eq!(confirm.status(), StatusCode::OK);
    assert_session_headers(&confirm, "the sign-out confirmation");
    assert!(
        set_cookie_of(&confirm).is_none(),
        "the confirmation clears nothing"
    );
    let html = confirm.text().await.expect("the confirmation body");
    assert!(
        html.contains("action=\"/signout\"") && html.contains("method=\"post\""),
        "the confirmation posts to the sign-out route"
    );

    for path in [
        format!("account/sessions/{other_id}/revoke"),
        "account/sessions/revoke-all".to_owned(),
    ] {
        let response = browser
            .get(server.base.join(&path).expect("path"))
            .send()
            .await
            .expect("send a GET");
        assert_eq!(
            response.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "a GET on {path} changes nothing"
        );
    }
    assert!(still_signed_in(&server, &current).await);
    assert!(still_signed_in(&server, &other).await);
    assert_eq!(
        audit_rows(&server, "user.session.revoke").await.len(),
        0,
        "no audit event is written"
    );
    assert_eq!(
        audit_rows(&server, "user.sessions.revoke_all").await.len(),
        0,
        "no audit event is written"
    );
}

async fn sign_out_needs_no_recent_sign_in(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let now = OffsetDateTime::now_utc();
    let old = raw_session(
        &server,
        &alice,
        now - Duration::hours(1),
        now + Duration::days(13),
    )
    .await;
    let out = post(
        &browser_for(&old),
        &server,
        "signout",
        Some(&origin_of(&server)),
        &[],
    )
    .await;
    assert_eq!(
        out.status(),
        StatusCode::OK,
        "a sign-in an hour old can still sign out"
    );
    assert!(!still_signed_in(&server, &old).await);
}

async fn session_pages_and_answers_are_never_cached_or_leaky(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let other = live(&server, &alice).await;
    let other_id = public_id(&server, &alice, &other).await;
    let browser = browser_for(&current);

    let page = browser
        .get(server.base.join("account").expect("path"))
        .send()
        .await
        .expect("GET /account");
    assert_session_headers(&page, "the account page");
    let html = page.text().await.expect("body");
    assert!(
        !html.contains("<script>"),
        "the account page has no inline script"
    );

    let refused = post(&browser, &server, "account/sessions/revoke-all", None, &[]).await;
    assert_session_headers(&refused, "a refused revoke-all");

    let ended = post(
        &browser,
        &server,
        &format!("account/sessions/{other_id}/revoke"),
        Some(&origin_of(&server)),
        &[],
    )
    .await;
    assert_session_headers(&ended, "a successful single revoke");
    let location = ended
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        !location.contains(&other_id.to_string()) && !location.contains(&other),
        "the redirect names no session ID or cookie value: {location}"
    );
}

/// A plain-http clear uses the plain cookie name. The https `__Host-` name is covered by a unit test on the
/// cookie builder.
async fn cookie_name_matches_the_one_the_server_sets(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let out = post(
        &browser_for(&current),
        &server,
        "signout",
        Some(&origin_of(&server)),
        &[],
    )
    .await;
    let cookie = set_cookie_of(&out).expect("the clear is sent");
    assert!(
        cookie.starts_with("hatid_session="),
        "plain http uses the plain cookie name, got {cookie}"
    );
    assert!(!cookie.contains("__Host-"));
}

async fn revoking_the_current_session_by_id_clears_the_cookie(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let other = live(&server, &alice).await;
    let current_id = public_id(&server, &alice, &current).await;

    let ended = post(
        &browser_for(&current),
        &server,
        &format!("account/sessions/{current_id}/revoke"),
        Some(&origin_of(&server)),
        &[],
    )
    .await;
    assert_eq!(
        ended.status(),
        StatusCode::OK,
        "ending this browser's own session signs it out"
    );
    let cookie = set_cookie_of(&ended).expect("the current session's cookie is cleared");
    assert!(
        cookie.starts_with(&format!("{SESSION_COOKIE}=;")),
        "cleared: {cookie}"
    );
    assert!(
        cookie.contains("Max-Age=0") && cookie.contains("Path=/") && cookie.contains("HttpOnly")
    );
    assert!(
        !still_signed_in(&server, &current).await,
        "the ended session is refused"
    );
    assert!(
        still_signed_in(&server, &other).await,
        "the other session stays"
    );
    assert_eq!(audit_rows(&server, "user.session.revoke").await.len(), 1);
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
    account_lists_own_sessions_with_state_and_no_raw_ids,
    expired_linked_session_is_listed_inactive_not_active,
    revoking_another_session_ends_only_that_session,
    foreign_and_malformed_session_ids_change_nothing,
    sign_out_ends_this_session_clears_the_cookie_and_its_grants,
    revoke_all_ends_every_session_and_keeps_other_users,
    single_revoke_ends_only_its_linked_family,
    expired_linked_session_can_be_revoked_and_its_grants_end,
    stale_current_cookie_is_refused_on_every_session_write,
    expired_current_cookie_is_refused_and_writes_nothing,
    session_writes_refuse_cross_origin_null_and_missing_origins,
    gets_never_end_a_session_and_the_sign_out_page_is_a_confirmation,
    sign_out_needs_no_recent_sign_in,
    session_pages_and_answers_are_never_cached_or_leaky,
    cookie_name_matches_the_one_the_server_sets,
    revoking_the_current_session_by_id_clears_the_cookie,
);
