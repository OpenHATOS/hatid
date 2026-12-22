//! OIDC RP-initiated logout over HTTP, on both stores: `GET` and `POST` `/end_session`, and the confirmation
//! page at `/end_session/confirm/{id}`. A signed ID token of this server, bound to the browser's own live
//! session, ends that session and nothing else, and the browser goes back to the exact registered
//! `post_logout_redirect_uri` with `state`. Without such a hint the user is asked first. Each case runs on
//! SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use common::*;
use hatid::{CLI_CLIENT_ID, UserId};
use hatid_server::store::{ClientRow, NewUser, SecretHash, SessionRow};
use reqwest::StatusCode;
use reqwest::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HeaderMap, LOCATION, ORIGIN,
    REFERRER_POLICY, SET_COOKIE,
};
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

/// The browser session cookie under the plain-http loopback issuer these tests run against.
const SESSION_COOKIE: &str = "hatid_session";
/// The public client this file registers. It has one exact post-logout URI.
const CLIENT: &str = "rp-app";
const REGISTERED: &str = "http://127.0.0.1:5000/after-logout";
/// The same host with another port: it must never match the registered URI.
const OTHER_PORT: &str = "http://127.0.0.1:5001/after-logout";
/// The CLI client's own callback and its RFC 7636 appendix B verifier.
const CLI_REDIRECT: &str = "http://127.0.0.1:53817/callback";
const CLI_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CLI_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CLI_SCOPE: &str = "openid profile groups offline_access";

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

/// A live session for `user`, begun at whole-second `created_at`. Returns its raw cookie value.
async fn live(server: &TestServer, user: &UserId) -> String {
    let created = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
        .expect("a timestamp");
    let raw = hatid_server::enrollment::new_token();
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

/// The listed row of the session `raw`, read while it is active: its public ID and when it began.
async fn listed(server: &TestServer, user: &UserId, raw: &str) -> (Uuid, OffsetDateTime) {
    let tenant = server.app_state.tenant.id.clone();
    let row = server
        .app_state
        .store
        .list_sessions(&tenant, user, Some(&SecretHash::of(raw)))
        .await
        .expect("list the sessions")
        .into_iter()
        .find(|session| session.current)
        .expect("the cookie's session is listed as current");
    (row.public_id, row.created_at)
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

/// Registers the public RP with one exact post-logout URI.
async fn register_rp(server: &TestServer) {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: CLIENT.to_owned(),
                name: CLIENT.to_owned(),
                client_type: "public".to_owned(),
                secret_hash: None,
                redirect_uris_json: json!(["http://127.0.0.1/callback"]).to_string(),
                grant_types_json: json!(["authorization_code"]).to_string(),
                scopes_json: json!(["openid"]).to_string(),
                skip_consent: true,
                post_logout_redirect_uris_json: json!([REGISTERED]).to_string(),
            },
        )
        .await
        .expect("register the RP");
}

/// An ID token as this server mints one for `user`, bound to `sid` and `auth_time`, expiring `expires_in` from now.
async fn id_hint(
    server: &TestServer,
    user: &UserId,
    sid: Uuid,
    auth_time: OffsetDateTime,
    expires_in: Duration,
) -> String {
    let now = OffsetDateTime::now_utc();
    server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(&json!({
            "iss": server.app_state.config.issuer_str(),
            "sub": user.0.to_string(),
            "aud": CLIENT,
            "iat": (now + expires_in - Duration::minutes(10)).unix_timestamp(),
            "exp": (now + expires_in).unix_timestamp(),
            "auth_time": auth_time.unix_timestamp(),
            "sid": sid.to_string(),
        }))
        .expect("sign the ID token hint")
}

fn location_of(server: &TestServer, response: &reqwest::Response) -> Url {
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_else(|| panic!("the response has a Location: {}", response.status()));
    server.base.join(location).expect("Location is a URL")
}

fn set_cookie_of(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get(SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// `GET /end_session` with `params` in the query.
async fn get_end_session(
    server: &TestServer,
    browser: &reqwest::Client,
    params: &[(&str, &str)],
) -> reqwest::Response {
    let mut target = server.base.join("end_session").expect("end_session path");
    target
        .query_pairs_mut()
        .extend_pairs(params.iter().copied());
    browser.get(target).send().await.expect("GET /end_session")
}

/// `POST /end_session` with `params` as a form body. No Origin is sent: an RP's POST comes from its own site.
async fn post_end_session(
    server: &TestServer,
    browser: &reqwest::Client,
    params: &[(&str, &str)],
) -> reqwest::Response {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params.iter().copied())
        .finish();
    browser
        .post(server.base.join("end_session").expect("end_session path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("POST /end_session")
}

/// The confirmation page's own path, from a 303 that asks the user first.
fn confirm_path_of(server: &TestServer, response: &reqwest::Response) -> String {
    let location = location_of(server, response);
    assert!(
        location.path().starts_with("/end_session/confirm/"),
        "the RP request continues on the clean confirmation path, got {location}"
    );
    assert!(
        location.query().is_none(),
        "the confirmation URL carries no parameters: {location}"
    );
    location.path().to_owned()
}

/// The form action the confirmation page posts to, read from its HTML.
fn form_action_of(html: &str) -> String {
    let start = html
        .find("action=\"/end_session/confirm/")
        .expect("the page has a confirm form");
    let rest = &html[start + "action=\"".len()..];
    rest[..rest.find('"').expect("the action is quoted")].to_owned()
}

/// `POST` the confirmation with `browser`, naming `origin` in the Origin header.
async fn confirm(
    server: &TestServer,
    browser: &reqwest::Client,
    action: &str,
    origin: &str,
) -> reqwest::Response {
    browser
        .post(server.base.join(action).expect("confirm path"))
        .header(ORIGIN, origin)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body("")
        .send()
        .await
        .expect("POST the confirmation")
}

/// The headers every logout answer carries: never cached, and no referrer leaves for a page that carries a
/// parameter.
fn assert_logout_headers(response: &reqwest::Response, what: &str) {
    assert_eq!(
        response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "{what} is not cacheable"
    );
    assert_eq!(
        response
            .headers()
            .get(REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer"),
        "{what} sends no referrer"
    );
}

/// Discovery advertises the logout endpoint, next to the revocation endpoint.
async fn discovery_advertises_end_session_endpoint(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let document: Value = plain_client()
        .get(
            server
                .base
                .join(".well-known/openid-configuration")
                .expect("discovery path"),
        )
        .send()
        .await
        .expect("GET discovery")
        .json()
        .await
        .expect("a discovery document");
    let issuer = server.base.as_str().trim_end_matches('/');
    assert_eq!(
        document["end_session_endpoint"],
        json!(format!("{issuer}/end_session")),
        "the endpoint is the issuer's /end_session"
    );
}

/// A valid ID token of this server, bound to the browser's own live session, ends that session, clears its
/// cookie, and redirects to the exact registered URI with `state`. The sibling session stays signed in.
async fn valid_matching_hint_ends_only_the_current_session(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let sibling = live(&server, &alice).await;
    let (sid, auth_time) = listed(&server, &alice, &current).await;
    let hint = id_hint(&server, &alice, sid, auth_time, Duration::minutes(10)).await;
    let browser = browser_for(&current);

    let response = get_end_session(
        &server,
        &browser,
        &[
            ("id_token_hint", &hint),
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
            ("state", "xyz"),
        ],
    )
    .await;

    assert_eq!(
        response.status(),
        StatusCode::FOUND,
        "a valid hint redirects"
    );
    assert_logout_headers(&response, "the redirect");
    let target = location_of(&server, &response);
    assert_eq!(
        format!("{}{}", target.origin().ascii_serialization(), target.path()),
        REGISTERED,
        "the redirect is the exact registered URI"
    );
    let state: Vec<(String, String)> = target
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(
        state,
        vec![("state".to_owned(), "xyz".to_owned())],
        "only state is echoed"
    );
    let cookie = set_cookie_of(&response).expect("the current session's cookie is cleared");
    assert!(
        cookie.starts_with(&format!("{SESSION_COOKIE}=;")),
        "cleared: {cookie}"
    );
    assert!(
        !cookie.contains(&current),
        "the clear names no session value"
    );
    assert!(!String::from_utf8_lossy(&response.bytes().await.unwrap_or_default()).contains(&hint));

    assert!(
        !still_signed_in(&server, &current).await,
        "the current session ended"
    );
    assert!(
        still_signed_in(&server, &sibling).await,
        "the sibling session stays"
    );
}

/// No hint: the RP request never ends the session. It continues on the confirmation path, and only the same-origin
/// confirmation POST ends it. A cross-origin confirmation is refused and does not use up the request.
async fn no_hint_asks_first_and_confirmation_needs_same_origin(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let sibling = live(&server, &alice).await;
    let browser = browser_for(&current);

    let asked = get_end_session(
        &server,
        &browser,
        &[
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
            ("state", "abc"),
        ],
    )
    .await;
    assert_eq!(
        asked.status(),
        StatusCode::SEE_OTHER,
        "no hint asks the user first"
    );
    assert!(
        still_signed_in(&server, &current).await,
        "asking changes nothing"
    );
    let confirm_path = confirm_path_of(&server, &asked);

    let page = browser
        .get(server.base.join(&confirm_path).expect("confirm path"))
        .send()
        .await
        .expect("GET the confirmation page");
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(
        page.headers()
            .get(REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("same-origin"),
        "the confirmation page keeps the issuer origin on its own POST"
    );
    let html = page.text().await.expect("the page body");
    let action = form_action_of(&html);
    assert!(!html.contains("id_token_hint"), "the page carries no hint");

    let refused = confirm(&server, &browser, &action, "https://rp.example").await;
    assert_eq!(
        refused.status(),
        StatusCode::FORBIDDEN,
        "a cross-origin confirmation is refused"
    );
    assert!(
        still_signed_in(&server, &current).await,
        "the refused POST ended nothing"
    );

    let done = confirm(&server, &browser, &action, &origin_of(&server)).await;
    assert_eq!(
        done.status(),
        StatusCode::FOUND,
        "the confirmed logout redirects"
    );
    let target = location_of(&server, &done);
    assert_eq!(
        format!("{}{}", target.origin().ascii_serialization(), target.path()),
        REGISTERED,
        "the confirmed redirect is the exact registered URI"
    );
    assert!(
        target
            .query_pairs()
            .any(|(k, v)| k == "state" && v == "abc")
    );
    assert!(
        !still_signed_in(&server, &current).await,
        "the confirmed session ended"
    );
    assert!(
        still_signed_in(&server, &sibling).await,
        "the sibling stays"
    );

    let replay = confirm(&server, &browser, &action, &origin_of(&server)).await;
    assert_ne!(
        replay.status(),
        StatusCode::FOUND,
        "a replayed confirmation redirects nowhere"
    );
}

/// A hint for another user, or a valid hint for an older sibling session, never ends the current session silently.
async fn hints_for_another_user_or_session_end_nothing_silently(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let bob = new_user(&server, "bob").await;
    let current = live(&server, &alice).await;
    let sibling = live(&server, &alice).await;
    let bob_session = live(&server, &bob).await;
    let browser = browser_for(&current);

    let (bob_sid, bob_auth) = listed(&server, &bob, &bob_session).await;
    let bob_hint = id_hint(&server, &bob, bob_sid, bob_auth, Duration::minutes(10)).await;
    let cross_user = get_end_session(
        &server,
        &browser,
        &[
            ("id_token_hint", &bob_hint),
            ("client_id", CLIENT),
            ("state", "s"),
        ],
    )
    .await;
    assert_eq!(
        cross_user.status(),
        StatusCode::SEE_OTHER,
        "another user's hint asks first"
    );
    assert!(
        still_signed_in(&server, &current).await,
        "the current session stays"
    );

    let (sibling_sid, sibling_auth) = listed(&server, &alice, &sibling).await;
    let sibling_hint = id_hint(
        &server,
        &alice,
        sibling_sid,
        sibling_auth,
        Duration::minutes(10),
    )
    .await;
    let older = get_end_session(
        &server,
        &browser,
        &[("id_token_hint", &sibling_hint), ("client_id", CLIENT)],
    )
    .await;
    assert_eq!(
        older.status(),
        StatusCode::SEE_OTHER,
        "a sibling's hint asks first"
    );
    assert!(
        still_signed_in(&server, &current).await,
        "the current session stays"
    );
    assert!(
        still_signed_in(&server, &sibling).await,
        "the sibling stays"
    );
    assert!(
        still_signed_in(&server, &bob_session).await,
        "bob's session stays"
    );
}

/// A POST without a visible cookie cannot be bound to a session, so it never ends one: it asks the user first.
async fn post_without_a_visible_cookie_never_ends_a_session(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let (sid, auth_time) = listed(&server, &alice, &current).await;
    let hint = id_hint(&server, &alice, sid, auth_time, Duration::minutes(10)).await;

    let response = post_end_session(
        &server,
        &plain_client(),
        &[
            ("id_token_hint", &hint),
            ("client_id", CLIENT),
            ("state", "p"),
        ],
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::SEE_OTHER,
        "the POST asks the user first"
    );
    confirm_path_of(&server, &response);
    assert!(
        still_signed_in(&server, &current).await,
        "the session the browser holds is untouched"
    );
}

/// An unregistered post-logout URI (here, another port on the registered host) is a local error. It is never
/// redirected to, no state is echoed, and no session changes.
async fn unregistered_redirect_is_a_local_error_and_changes_nothing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let (sid, auth_time) = listed(&server, &alice, &current).await;
    let hint = id_hint(&server, &alice, sid, auth_time, Duration::minutes(10)).await;
    let browser = browser_for(&current);

    let response = get_end_session(
        &server,
        &browser,
        &[
            ("id_token_hint", &hint),
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", OTHER_PORT),
            ("state", "xyz"),
        ],
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "a local error page"
    );
    assert!(
        response.headers().get(LOCATION).is_none(),
        "no redirect to the RP"
    );
    assert!(set_cookie_of(&response).is_none(), "no cookie is cleared");
    let body = response.text().await.expect("the error body");
    assert!(
        !body.contains("xyz") && !body.contains(OTHER_PORT),
        "no state or URI echoed"
    );
    assert!(
        still_signed_in(&server, &current).await,
        "the session stays"
    );
}

/// An expired hint counts only when it names the live session: a mismatched `auth_time`, or an access token
/// presented as a hint, is refused with a local error; the exact match ends the session.
async fn expired_hint_counts_only_for_the_live_session_and_an_id_token(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let sibling = live(&server, &alice).await;
    let (sid, auth_time) = listed(&server, &alice, &current).await;
    let browser = browser_for(&current);

    let wrong_time = id_hint(
        &server,
        &alice,
        sid,
        auth_time - Duration::seconds(1),
        Duration::minutes(-5),
    )
    .await;
    let refused = get_end_session(
        &server,
        &browser,
        &[("id_token_hint", &wrong_time), ("client_id", CLIENT)],
    )
    .await;
    assert_eq!(
        refused.status(),
        StatusCode::BAD_REQUEST,
        "an expired hint with another sign-in time is refused"
    );
    assert!(
        still_signed_in(&server, &current).await,
        "the refused hint ended nothing"
    );

    let access_shaped = server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(&json!({
            "iss": server.app_state.config.issuer_str(),
            "sub": alice.0.to_string(),
            "aud": CLIENT,
            "iat": OffsetDateTime::now_utc().unix_timestamp(),
            "exp": (OffsetDateTime::now_utc() + Duration::minutes(5)).unix_timestamp(),
            "auth_time": auth_time.unix_timestamp(),
            "sid": sid.to_string(),
            "client_id": CLIENT,
            "scope": "openid",
            "jti": "not-an-id-token",
        }))
        .expect("sign an access-shaped token");
    let as_access = get_end_session(
        &server,
        &browser,
        &[("id_token_hint", &access_shaped), ("client_id", CLIENT)],
    )
    .await;
    assert_eq!(
        as_access.status(),
        StatusCode::BAD_REQUEST,
        "an access token is never a logout hint"
    );
    assert!(
        still_signed_in(&server, &current).await,
        "the access-shaped hint ended nothing"
    );

    let expired = id_hint(&server, &alice, sid, auth_time, Duration::minutes(-5)).await;
    let ended = get_end_session(
        &server,
        &browser,
        &[
            ("id_token_hint", &expired),
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
        ],
    )
    .await;
    assert_eq!(
        ended.status(),
        StatusCode::FOUND,
        "the exact expired match redirects"
    );
    assert!(
        !still_signed_in(&server, &current).await,
        "the live matching session ended"
    );
    assert!(
        still_signed_in(&server, &sibling).await,
        "the sibling stays"
    );
}

/// A confirmation is bound to the session it was asked for. A POST from another session of the same user is
/// refused with nothing ended, and the bound session stays.
async fn confirmation_refuses_a_different_session(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let other = live(&server, &alice).await;

    let asked = get_end_session(
        &server,
        &browser_for(&current),
        &[("client_id", CLIENT), ("state", "b")],
    )
    .await;
    let confirm_path = confirm_path_of(&server, &asked);
    let page = browser_for(&current)
        .get(server.base.join(&confirm_path).expect("confirm path"))
        .send()
        .await
        .expect("GET the confirmation");
    let action = form_action_of(&page.text().await.expect("the page"));

    let mismatched = confirm(&server, &browser_for(&other), &action, &origin_of(&server)).await;
    assert_eq!(
        mismatched.status(),
        StatusCode::CONFLICT,
        "another session cannot confirm"
    );
    assert!(
        still_signed_in(&server, &current).await,
        "the bound session stays"
    );
    assert!(
        still_signed_in(&server, &other).await,
        "the other session stays"
    );
}

/// A redirect removed from the client's registration before confirmation is not used: the session still ends, and
/// the browser gets the signed-out page, not the RP.
async fn revalidation_drops_a_redirect_removed_before_confirmation(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let browser = browser_for(&current);

    let asked = get_end_session(
        &server,
        &browser,
        &[
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
            ("state", "r"),
        ],
    )
    .await;
    let action = form_action_of(
        &browser
            .get(
                server
                    .base
                    .join(&confirm_path_of(&server, &asked))
                    .expect("confirm path"),
            )
            .send()
            .await
            .expect("GET the confirmation")
            .text()
            .await
            .expect("the page"),
    );

    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: CLIENT.to_owned(),
                name: CLIENT.to_owned(),
                client_type: "public".to_owned(),
                secret_hash: None,
                redirect_uris_json: json!(["http://127.0.0.1/callback"]).to_string(),
                grant_types_json: json!(["authorization_code"]).to_string(),
                scopes_json: json!(["openid"]).to_string(),
                skip_consent: true,
                post_logout_redirect_uris_json: "[]".to_owned(),
            },
        )
        .await
        .expect("remove the post-logout URI");

    let done = confirm(&server, &browser, &action, &origin_of(&server)).await;
    assert_eq!(
        done.status(),
        StatusCode::OK,
        "no redirect: the signed-out page"
    );
    assert!(
        done.headers().get(LOCATION).is_none(),
        "the removed URI is never used"
    );
    assert!(
        !still_signed_in(&server, &current).await,
        "the session still ended"
    );
}

/// A valid matching hint ends the linked grant too: the access token stops at `/userinfo` and the refresh
/// token stops at `/token`, with the sibling's grant untouched.
async fn valid_hint_ends_the_linked_bearer_and_refresh(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let sibling = live(&server, &alice).await;
    let current_tokens = tokens_for(&server, &browser_for(&current)).await;
    let sibling_tokens = tokens_for(&server, &browser_for(&sibling)).await;
    let (sid, auth_time) = listed(&server, &alice, &current).await;
    let hint = id_hint(&server, &alice, sid, auth_time, Duration::minutes(10)).await;

    let ended = get_end_session(
        &server,
        &browser_for(&current),
        &[
            ("id_token_hint", &hint),
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
        ],
    )
    .await;
    assert_eq!(
        ended.status(),
        StatusCode::FOUND,
        "the matching hint ends the session"
    );

    let access = current_tokens["access_token"]
        .as_str()
        .expect("an access token");
    let refresh = current_tokens["refresh_token"]
        .as_str()
        .expect("a refresh token");
    assert_eq!(
        userinfo_status(&server, access).await,
        StatusCode::UNAUTHORIZED,
        "the linked access token stops"
    );
    assert_ne!(
        refresh_status(&server, refresh).await,
        StatusCode::OK,
        "the linked refresh token stops"
    );

    let other_access = sibling_tokens["access_token"]
        .as_str()
        .expect("an access token");
    assert_eq!(
        userinfo_status(&server, other_access).await,
        StatusCode::OK,
        "the sibling's access stays"
    );
}

/// `POST /token` for the CLI client through `browser`: a code, then its tokens.
async fn tokens_for(server: &TestServer, browser: &reqwest::Client) -> Value {
    let mut target = server.base.join("authorize").expect("authorize path");
    target.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", CLI_REDIRECT),
        ("scope", CLI_SCOPE),
        ("code_challenge", CLI_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let location = browser
        .get(target)
        .send()
        .await
        .expect("send /authorize")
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
        .expect("the redirect carries a code");
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", CLI_REDIRECT),
            ("client_id", CLI_CLIENT_ID),
            ("code_verifier", CLI_VERIFIER),
        ])
        .finish();
    plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("send /token")
        .json()
        .await
        .expect("a token response")
}

/// The status of `GET /userinfo` with `access` as the bearer.
async fn userinfo_status(server: &TestServer, access: &str) -> StatusCode {
    plain_client()
        .get(server.base.join("userinfo").expect("userinfo path"))
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {access}"))
        .send()
        .await
        .expect("send GET /userinfo")
        .status()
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

/// A confirmation that is submitted after the browser's cookie is gone ends nothing, and it never sends the browser to
/// the RP. The carried URI and state stay on the server: the answer is the local signed-out page, with no redirect.
async fn confirmation_without_the_cookie_never_redirects(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let browser = browser_for(&current);

    let asked = get_end_session(
        &server,
        &browser,
        &[
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
            ("state", "abc"),
        ],
    )
    .await;
    assert_eq!(asked.status(), StatusCode::SEE_OTHER);
    let confirm_path = confirm_path_of(&server, &asked);
    let page = browser
        .get(server.base.join(&confirm_path).expect("confirm path"))
        .send()
        .await
        .expect("GET the confirmation page");
    assert_eq!(page.status(), StatusCode::OK);
    let action = form_action_of(&page.text().await.expect("the page is text"));

    let response = confirm(&server, &plain_client(), &action, &origin_of(&server)).await;
    assert!(
        response.headers().get(LOCATION).is_none(),
        "a cookie-less confirmation never redirects to the RP, got {:?}",
        response.headers().get(LOCATION)
    );
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the answer is the local signed-out page"
    );
    assert_logout_headers(&response, "the cookie-less confirmation");
    assert!(
        still_signed_in(&server, &current).await,
        "a browser without the cookie ends no session"
    );
}

/// A `GET` with no session cookie is the local signed-out page, with no redirect. A malformed hint is a local error
/// with no redirect, and both answers carry the logout headers.
async fn no_cookie_get_and_malformed_hint_stay_local(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let browser = plain_client();

    let signed_out = get_end_session(
        &server,
        &browser,
        &[
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
            ("state", "abc"),
        ],
    )
    .await;
    assert_eq!(signed_out.status(), StatusCode::OK);
    assert!(
        signed_out.headers().get(LOCATION).is_none(),
        "a cookie-less GET is not redirected"
    );
    assert_logout_headers(&signed_out, "the cookie-less GET");

    let malformed = get_end_session(&server, &browser, &[("id_token_hint", "not-a-jwt")]).await;
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
    assert!(malformed.headers().get(LOCATION).is_none());
    assert_logout_headers(&malformed, "the malformed hint");
}

/// A cross-site POST cannot carry the Lax cookie, so the server cannot bind a hint there. It keeps the validated return
/// for the clean confirmation GET, which the browser sends with its cookie. A hint that matches the live session then
/// keeps its redirect and `state`, and the confirmation POST goes back to the RP exactly once.
async fn blind_post_keeps_the_return_once_the_live_cookie_binds(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let (sid, auth_time) = listed(&server, &alice, &current).await;
    let hint = id_hint(&server, &alice, sid, auth_time, Duration::minutes(10)).await;
    let browser = browser_for(&current);

    let posted = post_end_session(
        &server,
        &plain_client(),
        &[
            ("id_token_hint", &hint),
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
            ("state", "abc"),
        ],
    )
    .await;
    assert_eq!(posted.status(), StatusCode::SEE_OTHER, "the POST asks");
    let confirm_path = confirm_path_of(&server, &posted);
    assert!(
        still_signed_in(&server, &current).await,
        "the POST ends nothing"
    );

    let page = browser
        .get(server.base.join(&confirm_path).expect("confirm path"))
        .send()
        .await
        .expect("GET the confirmation page");
    assert_eq!(page.status(), StatusCode::OK);
    let action = form_action_of(&page.text().await.expect("the page is text"));

    let done = confirm(&server, &browser, &action, &origin_of(&server)).await;
    assert_eq!(done.status(), StatusCode::FOUND);
    assert_eq!(
        location_of(&server, &done).as_str(),
        format!("{REGISTERED}?state=abc"),
        "the return keeps its exact URI and one state"
    );
    assert!(
        !still_signed_in(&server, &current).await,
        "the live session ends"
    );
}

/// A hint that names another session (here a sibling) keeps no return when the cookie is seen at the GET. The
/// confirmation then ends only the browser's own session, with no redirect, and the sibling stays.
async fn blind_post_mismatch_drops_the_return(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let sibling = live(&server, &alice).await;
    let (sid, auth_time) = listed(&server, &alice, &sibling).await;
    let hint = id_hint(&server, &alice, sid, auth_time, Duration::minutes(10)).await;
    let browser = browser_for(&current);

    let posted = post_end_session(
        &server,
        &plain_client(),
        &[
            ("id_token_hint", &hint),
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
            ("state", "abc"),
        ],
    )
    .await;
    assert_eq!(posted.status(), StatusCode::SEE_OTHER);
    let confirm_path = confirm_path_of(&server, &posted);
    let page = browser
        .get(server.base.join(&confirm_path).expect("confirm path"))
        .send()
        .await
        .expect("GET the confirmation page");
    assert_eq!(page.status(), StatusCode::OK);
    let action = form_action_of(&page.text().await.expect("the page is text"));

    let done = confirm(&server, &browser, &action, &origin_of(&server)).await;
    assert!(
        done.headers().get(LOCATION).is_none(),
        "a mismatched hint's return is discarded, got {:?}",
        done.headers().get(LOCATION)
    );
    assert_logout_headers(&done, "the mismatched confirmation");
    assert!(
        still_signed_in(&server, &sibling).await,
        "the sibling session stays"
    );
}

/// An expired hint that names another session is refused at the GET, where the cookie is seen. It is a local error,
/// and it ends nothing.
async fn blind_post_expired_mismatch_is_a_local_error(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let sibling = live(&server, &alice).await;
    let (sid, auth_time) = listed(&server, &alice, &sibling).await;
    let hint = id_hint(&server, &alice, sid, auth_time, Duration::minutes(-5)).await;
    let browser = browser_for(&current);

    let posted = post_end_session(
        &server,
        &plain_client(),
        &[
            ("id_token_hint", &hint),
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
            ("state", "abc"),
        ],
    )
    .await;
    assert_eq!(posted.status(), StatusCode::SEE_OTHER);
    let confirm_path = confirm_path_of(&server, &posted);
    let page = browser
        .get(server.base.join(&confirm_path).expect("confirm path"))
        .send()
        .await
        .expect("GET the confirmation page");
    assert_eq!(
        page.status(),
        StatusCode::BAD_REQUEST,
        "the expired mismatch is refused"
    );
    assert!(page.headers().get(LOCATION).is_none());
    assert_logout_headers(&page, "the expired mismatch");
    assert!(still_signed_in(&server, &current).await, "nothing ends");
    assert!(
        still_signed_in(&server, &sibling).await,
        "the sibling stays"
    );
}

/// An expired hint that names the live session is accepted at the GET, where the cookie is seen. Its return is kept.
async fn blind_post_expired_match_keeps_the_return(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let (sid, auth_time) = listed(&server, &alice, &current).await;
    let hint = id_hint(&server, &alice, sid, auth_time, Duration::minutes(-5)).await;
    let browser = browser_for(&current);

    let posted = post_end_session(
        &server,
        &plain_client(),
        &[
            ("id_token_hint", &hint),
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
            ("state", "abc"),
        ],
    )
    .await;
    assert_eq!(posted.status(), StatusCode::SEE_OTHER);
    let confirm_path = confirm_path_of(&server, &posted);
    let page = browser
        .get(server.base.join(&confirm_path).expect("confirm path"))
        .send()
        .await
        .expect("GET the confirmation page");
    assert_eq!(page.status(), StatusCode::OK);
    let action = form_action_of(&page.text().await.expect("the page is text"));

    let done = confirm(&server, &browser, &action, &origin_of(&server)).await;
    assert_eq!(done.status(), StatusCode::FOUND);
    assert_eq!(
        location_of(&server, &done).as_str(),
        format!("{REGISTERED}?state=abc")
    );
    assert!(!still_signed_in(&server, &current).await);
}

/// A POST that carries the cookie and a matching hint still asks first. It never ends the session on its own.
async fn post_with_the_cookie_still_asks_first(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let (sid, auth_time) = listed(&server, &alice, &current).await;
    let hint = id_hint(&server, &alice, sid, auth_time, Duration::minutes(10)).await;
    let browser = browser_for(&current);

    let posted = post_end_session(
        &server,
        &browser,
        &[
            ("id_token_hint", &hint),
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
            ("state", "abc"),
        ],
    )
    .await;
    assert_eq!(posted.status(), StatusCode::SEE_OTHER, "the POST asks");
    confirm_path_of(&server, &posted);
    assert!(still_signed_in(&server, &current).await);
}

/// Methods the logout routes do not accept get a local answer that is also `no-store` and `no-referrer`.
async fn unsupported_methods_keep_the_logout_headers(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let browser = plain_client();
    for path in [
        "end_session",
        "end_session/confirm/00000000-0000-0000-0000-000000000000",
    ] {
        let response = browser
            .put(server.base.join(path).expect("path"))
            .send()
            .await
            .expect("PUT the logout route");
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
        assert_logout_headers(&response, path);
    }
}

/// The strict policy every page carries, with `form-action` naming only this server.
const STRICT_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

fn csp_of(response: &reqwest::Response) -> String {
    response
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// The confirmation page for a registered return may post its form to this server and to the RP's own origin, and
/// nothing else. The rest of the strict policy is unchanged, and no path, query, state or hint reaches the header.
async fn confirmation_allows_only_the_registered_callback_origin(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let browser = browser_for(&current);

    let asked = get_end_session(
        &server,
        &browser,
        &[
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
            ("state", "secret-state"),
        ],
    )
    .await;
    let page = browser
        .get(
            server
                .base
                .join(&confirm_path_of(&server, &asked))
                .expect("confirm path"),
        )
        .send()
        .await
        .expect("GET the confirmation page");
    assert_eq!(page.status(), StatusCode::OK);
    let csp = csp_of(&page);
    assert_eq!(
        csp,
        STRICT_POLICY.replace(
            "form-action 'self'",
            "form-action 'self' http://127.0.0.1:5000"
        ),
        "the confirmation page admits only the validated callback origin"
    );
    assert!(
        !csp.contains("after-logout") && !csp.contains("secret-state"),
        "no path, query or state reaches the policy: {csp}"
    );
}

/// A confirmation with no return to follow keeps the strict policy: `form-action 'self'` only.
async fn confirmation_without_a_return_keeps_the_strict_policy(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let browser = browser_for(&current);

    let asked = get_end_session(&server, &browser, &[]).await;
    let page = browser
        .get(
            server
                .base
                .join(&confirm_path_of(&server, &asked))
                .expect("confirm path"),
        )
        .send()
        .await
        .expect("GET the confirmation page");
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(csp_of(&page), STRICT_POLICY, "no return, no extra origin");
}

/// A registration removed before the confirmation page is shown leaves that page on the strict policy.
async fn removed_registration_leaves_the_confirmation_strict(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let browser = browser_for(&current);

    let asked = get_end_session(
        &server,
        &browser,
        &[
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
        ],
    )
    .await;
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: CLIENT.to_owned(),
                name: CLIENT.to_owned(),
                client_type: "public".to_owned(),
                secret_hash: None,
                redirect_uris_json: json!(["http://127.0.0.1/callback"]).to_string(),
                grant_types_json: json!(["authorization_code"]).to_string(),
                scopes_json: json!(["openid"]).to_string(),
                skip_consent: true,
                post_logout_redirect_uris_json: "[]".to_owned(),
            },
        )
        .await
        .expect("remove the post-logout URI");
    let page = browser
        .get(
            server
                .base
                .join(&confirm_path_of(&server, &asked))
                .expect("confirm path"),
        )
        .send()
        .await
        .expect("GET the confirmation page");
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(
        csp_of(&page),
        STRICT_POLICY,
        "a removed registration adds no origin"
    );
}

/// Ordinary pages, including the logout's own local answers, keep the strict policy unchanged.
async fn ordinary_pages_keep_the_strict_policy(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let response = plain_client()
        .put(server.base.join("end_session").expect("path"))
        .send()
        .await
        .expect("PUT the logout route");
    assert_eq!(csp_of(&response), STRICT_POLICY, "a local error page");
}

/// Registers the public RP with exactly `uris` as its post-logout list, written as stored.
async fn register_rp_with(server: &TestServer, uris: &[&str]) {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: CLIENT.to_owned(),
                name: CLIENT.to_owned(),
                client_type: "public".to_owned(),
                secret_hash: None,
                redirect_uris_json: json!(["http://127.0.0.1/callback"]).to_string(),
                grant_types_json: json!(["authorization_code"]).to_string(),
                scopes_json: json!(["openid"]).to_string(),
                skip_consent: true,
                post_logout_redirect_uris_json: json!(uris).to_string(),
            },
        )
        .await
        .expect("register the RP");
}

/// A registration removed while the confirmation page is served, then restored before the user submits, still ends
/// with the local page. The page was served without the return, so the POST never redirects.
async fn registration_restored_after_the_page_stays_local(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_rp(&server).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let browser = browser_for(&current);

    let asked = get_end_session(
        &server,
        &browser,
        &[
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", REGISTERED),
            ("state", "later"),
        ],
    )
    .await;
    register_rp_with(&server, &[]).await;
    let action = form_action_of(
        &browser
            .get(
                server
                    .base
                    .join(&confirm_path_of(&server, &asked))
                    .expect("confirm path"),
            )
            .send()
            .await
            .expect("GET the confirmation")
            .text()
            .await
            .expect("the page"),
    );
    register_rp(&server).await;

    let done = confirm(&server, &browser, &action, &origin_of(&server)).await;
    assert_eq!(done.status(), StatusCode::OK, "the local signed-out page");
    assert!(
        done.headers().get(LOCATION).is_none(),
        "the return dropped at the page is never followed"
    );
    assert!(
        !still_signed_in(&server, &current).await,
        "the session ended"
    );
}

/// A stored post-logout URI with no admissible shape, such as cleartext on a public host, never produces a redirect:
/// not from the confirmation, and not from a direct GET that binds the session.
async fn invalid_registered_target_stays_local(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let legacy = "http://app.example/after-logout";
    register_rp_with(&server, &[legacy]).await;
    let alice = new_user(&server, "alice").await;
    let current = live(&server, &alice).await;
    let browser = browser_for(&current);

    let asked = get_end_session(
        &server,
        &browser,
        &[
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", legacy),
            ("state", "x"),
        ],
    )
    .await;
    let page = browser
        .get(
            server
                .base
                .join(&confirm_path_of(&server, &asked))
                .expect("confirm path"),
        )
        .send()
        .await
        .expect("GET the confirmation");
    assert_eq!(csp_of(&page), STRICT_POLICY, "no admissible origin");
    let action = form_action_of(&page.text().await.expect("the page"));
    let done = confirm(&server, &browser, &action, &origin_of(&server)).await;
    assert_eq!(done.status(), StatusCode::OK, "the local signed-out page");
    assert!(done.headers().get(LOCATION).is_none(), "no redirect");

    let second = live(&server, &alice).await;
    let (sid, auth_time) = listed(&server, &alice, &second).await;
    let hint = id_hint(&server, &alice, sid, auth_time, Duration::minutes(10)).await;
    let direct = get_end_session(
        &server,
        &browser_for(&second),
        &[
            ("id_token_hint", &hint),
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", legacy),
            ("state", "y"),
        ],
    )
    .await;
    assert!(
        direct.headers().get(LOCATION).is_none(),
        "a direct GET also stays local for an invalid stored URI, got {:?}",
        direct.status()
    );
    assert!(
        !still_signed_in(&server, &second).await,
        "the session ended"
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
    discovery_advertises_end_session_endpoint,
    valid_matching_hint_ends_only_the_current_session,
    no_hint_asks_first_and_confirmation_needs_same_origin,
    hints_for_another_user_or_session_end_nothing_silently,
    post_without_a_visible_cookie_never_ends_a_session,
    unregistered_redirect_is_a_local_error_and_changes_nothing,
    expired_hint_counts_only_for_the_live_session_and_an_id_token,
    confirmation_refuses_a_different_session,
    revalidation_drops_a_redirect_removed_before_confirmation,
    valid_hint_ends_the_linked_bearer_and_refresh,
    confirmation_without_the_cookie_never_redirects,
    unsupported_methods_keep_the_logout_headers,
    no_cookie_get_and_malformed_hint_stay_local,
    blind_post_keeps_the_return_once_the_live_cookie_binds,
    blind_post_mismatch_drops_the_return,
    blind_post_expired_mismatch_is_a_local_error,
    blind_post_expired_match_keeps_the_return,
    post_with_the_cookie_still_asks_first,
    confirmation_allows_only_the_registered_callback_origin,
    confirmation_without_a_return_keeps_the_strict_policy,
    removed_registration_leaves_the_confirmation_strict,
    ordinary_pages_keep_the_strict_policy,
    registration_restored_after_the_page_stays_local,
    invalid_registered_target_stays_local,
);
