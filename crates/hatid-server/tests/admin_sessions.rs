//! HTTP checks for the admin session routes: listing a user's browser sessions, ending one, and ending
//! all of them. Each case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.
//!
//! A revoked session refuses every bearer it minted, admin or not, at the admin API and at userinfo, and
//! its linked codes and refresh tokens end with it. Revoking all sessions also bumps the user's access
//! generation, so every access token of the user is refused, and a fresh sign-in works again.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use hatid::{CLI_CLIENT_ID, UserId};
use hatid_server::store::{AuditRow, NewUser, SecretHash, SessionRow};
use reqwest::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HeaderMap, HeaderValue, LOCATION,
    WWW_AUTHENTICATE,
};
use reqwest::redirect::Policy;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// The loopback redirect the CLI registers. Any port matches.
const REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// Asks for the admin scope, which the server grants only to administrators.
const ADMIN_REQUEST: &str = "openid profile groups hatid:admin";
/// Asks for a refresh token, without the admin scope.
const USER_REQUEST: &str = "openid profile offline_access";
/// The session cookie name on a plain-HTTP loopback test server.
const SESSION_COOKIE: &str = "hatid_session";

/// A response from the server, reduced to what the checks need.
struct Reply {
    status: StatusCode,
    cache_control: Option<String>,
    www_authenticate: Option<String>,
    body: Value,
}

async fn reply(response: reqwest::Response) -> Reply {
    let status = response.status();
    let header_text = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let cache_control = header_text(CACHE_CONTROL);
    let www_authenticate = header_text(WWW_AUTHENTICATE);
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Reply {
        status,
        cache_control,
        www_authenticate,
        body,
    }
}

/// One request to the admin API, with an optional `Authorization` header and JSON body.
async fn api(
    server: &TestServer,
    method: Method,
    path: &str,
    authorization: Option<&str>,
) -> Reply {
    let mut request = plain_client().request(method, server.base.join(path).expect("admin path"));
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    reply(request.send().await.expect("send the admin request")).await
}

/// A form body with each value percent-encoded.
fn form_body(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    serializer.finish()
}

/// Runs `/authorize` and `/token` for the CLI client, as the signed-in `session`, and returns the
/// token response.
async fn token_response(server: &TestServer, session: &reqwest::Client, scope: &str) -> Value {
    let mut target = server.base.join("authorize").expect("authorize path");
    target.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", scope),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let response = session.get(target).send().await.expect("send /authorize");
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .expect("authorize redirects");
    let redirect = server.base.join(&location).expect("Location is a URL");
    let code = redirect
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()));
    let Some(code) = code else {
        panic!("the authorize redirect carries a code, got {location}");
    };

    let body = form_body(&[
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("client_id", CLI_CLIENT_ID),
        ("code_verifier", VERIFIER),
    ]);
    let issued = plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("send /token");
    let issued = reply(issued).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    issued.body
}

/// The `Authorization` header for the access token in a token response.
fn bearer_header(tokens: &Value) -> String {
    format!(
        "Bearer {}",
        tokens["access_token"]
            .as_str()
            .expect("the token response carries an access token")
    )
}

/// The access token of a token response, as text.
fn access_of(tokens: &Value) -> String {
    tokens["access_token"]
        .as_str()
        .expect("the token response carries an access token")
        .to_owned()
}

/// The claims of a token this server issued, read from its payload. The server checked the signature
/// on every request the caller then makes with the token.
fn payload_of(token: &str) -> Value {
    let part = token.split('.').nth(1).expect("a JWT has a payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).expect("base64url payload"))
        .expect("JSON payload")
}

/// The public session ID a token was minted in, from its `sid` claim.
fn sid_of(token: &str) -> String {
    payload_of(token)["sid"]
        .as_str()
        .expect("a sign-in token names its session")
        .to_owned()
}

/// An access token for `subject` that this server's key signs, expiring `lifetime_secs` from now. A
/// negative lifetime is a token that has already expired.
async fn sign_access_token_expiring(
    server: &TestServer,
    subject: &str,
    scope: &str,
    lifetime_secs: i64,
) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_secs();
    let exp = i64::try_from(now).expect("the clock fits an i64") + lifetime_secs;
    let claims = json!({
        "iss": server.base.as_str().trim_end_matches('/'),
        "sub": subject,
        "aud": CLI_CLIENT_ID,
        "exp": exp,
        "iat": now,
        "scope": scope,
        "client_id": CLI_CLIENT_ID,
        "jti": "forged",
    });
    server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(&claims)
        .expect("sign the test token")
}

/// Creates `name` through the admin API with no passkey, and returns its ID as text.
async fn create_plain_user(server: &TestServer, auth: &str, name: &str) -> String {
    let response = plain_client()
        .post(server.base.join("api/v1/users").expect("users path"))
        .header(AUTHORIZATION, auth)
        .json(&json!({ "username": name }))
        .send()
        .await
        .expect("send the create request");
    let created = reply(response).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["user"]["id"]
        .as_str()
        .expect("the new user's ID")
        .to_owned()
}

/// The user ID of the user named `name` in the tenant.
async fn id_of(server: &TestServer, name: &str) -> UserId {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .list_users(&tenant)
        .await
        .expect("list users")
        .into_iter()
        .find(|user| user.username == name)
        .unwrap_or_else(|| panic!("user {name} exists"))
        .id
}

/// The access generation the store holds for `user`.
async fn generation_of(server: &TestServer, user: &UserId) -> i64 {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .get_user(&tenant, user)
        .await
        .expect("read the user")
        .expect("the user exists")
        .access_generation
}

/// The audit events of the tenant with `action`, oldest first.
async fn events_of(server: &TestServer, action: &str) -> Vec<AuditRow> {
    server
        .app_state
        .store
        .list_audit(&server.app_state.tenant.id)
        .await
        .expect("list audit events")
        .into_iter()
        .filter(|event| event.action == action)
        .collect()
}

/// The public IDs the store lists for `user`, with each one's `active` flag.
async fn listed_by_store(
    server: &TestServer,
    tenant: &hatid::TenantId,
    user: &UserId,
) -> Vec<(Uuid, bool)> {
    server
        .app_state
        .store
        .list_sessions(tenant, user, None)
        .await
        .expect("list sessions")
        .into_iter()
        .map(|session| (session.public_id, session.active))
        .collect()
}

/// A session of `user` created directly in the store, expiring `expires_in` from now. Returns its public
/// ID: the one listed after creation and not before, so an existing session is never taken for it.
async fn direct_session(
    server: &TestServer,
    user: &UserId,
    raw: &str,
    expires_in: Duration,
) -> Uuid {
    let state = &server.app_state;
    let before: Vec<Uuid> = listed_by_store(server, &state.tenant.id, user)
        .await
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let now = OffsetDateTime::now_utc();
    state
        .store
        .create_session(SessionRow {
            id_hash: SecretHash::of(raw),
            tenant_id: state.tenant.id.clone(),
            user_id: user.clone(),
            created_at: now,
            expires_at: now + expires_in,
        })
        .await
        .expect("create the session");
    let fresh: Vec<Uuid> = listed_by_store(server, &state.tenant.id, user)
        .await
        .into_iter()
        .map(|(id, _)| id)
        .filter(|id| !before.contains(id))
        .collect();
    assert_eq!(fresh.len(), 1, "exactly one new session is listed");
    fresh[0]
}

/// A cookie-holding client for a session created with [`direct_session`], whose cookie value is `raw`.
fn client_for_session(raw: &str) -> reqwest::Client {
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        HeaderValue::from_str(&format!("{SESSION_COOKIE}={raw}")).expect("a cookie header"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .redirect(Policy::none())
        .build()
        .expect("build an HTTP client")
}

/// The admin session routes of `user`.
fn sessions_path(user: &UserId) -> String {
    format!("/api/v1/users/{user}/sessions")
}

/// The admin route that ends one session of `user`.
fn session_path(user: &UserId, session: &str) -> String {
    format!("/api/v1/users/{user}/sessions/{session}")
}

/// The admin route that ends all sessions of `user`.
fn revoke_all_path(user: &UserId) -> String {
    format!("/api/v1/users/{user}/sessions/revoke-all")
}

/// `GET` the session list of `user` as `auth`.
async fn list_sessions(server: &TestServer, auth: &str, user: &UserId) -> Reply {
    api(server, Method::GET, &sessions_path(user), Some(auth)).await
}

/// `DELETE` one session of `user` as `auth`.
async fn revoke_one(server: &TestServer, auth: &str, user: &UserId, session: &str) -> Reply {
    api(
        server,
        Method::DELETE,
        &session_path(user, session),
        Some(auth),
    )
    .await
}

/// `POST` the revoke-all route for `user` as `auth`.
async fn revoke_all(server: &TestServer, auth: &str, user: &UserId) -> Reply {
    api(server, Method::POST, &revoke_all_path(user), Some(auth)).await
}

/// `GET /userinfo` with `auth` as the bearer credential.
async fn userinfo(server: &TestServer, auth: &str) -> Reply {
    let response = plain_client()
        .get(server.base.join("userinfo").expect("userinfo path"))
        .header(AUTHORIZATION, auth)
        .send()
        .await
        .expect("send GET /userinfo");
    reply(response).await
}

/// Exchanges a refresh token at `/token`.
async fn refresh(server: &TestServer, refresh_token: &str) -> Reply {
    let body = form_body(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", CLI_CLIENT_ID),
    ]);
    let response = plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("send /token");
    reply(response).await
}

/// The administrator `alice` and an enrolled user `bob`, with their passkeys and alice's administrator bearer.
struct Fixture {
    alice: UserId,
    alice_passkey: TestPasskey,
    alice_auth: String,
    bob: UserId,
    bob_passkey: TestPasskey,
}

async fn alice_and_bob(server: &TestServer) -> Fixture {
    let (admin_client, alice_passkey) = register_admin_with_passkey(server, "alice").await;
    let alice = id_of(server, "alice").await;
    let alice_auth = bearer_header(&token_response(server, &admin_client, ADMIN_REQUEST).await);
    let bob = UserId(
        Uuid::parse_str(&create_plain_user(server, &alice_auth, "bob").await).expect("a UUID"),
    );
    let bob_passkey = enroll_user_passkey(server, bob.clone()).await;
    Fixture {
        alice,
        alice_passkey,
        alice_auth,
        bob,
        bob_passkey,
    }
}

/// A user's listing reads back as the public session IDs and the time fields, with no cookie value, no
/// hash and no token. The response is not cacheable.
async fn admin_lists_a_users_sessions_as_public_ids_without_secrets(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let tenant = alice_and_bob(&server).await;
    let raw = "cookie-value-bob-listing";
    let session = direct_session(&server, &tenant.bob, raw, Duration::hours(1)).await;

    let listed = list_sessions(&server, &tenant.alice_auth, &tenant.bob).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    assert_eq!(listed.cache_control.as_deref(), Some("no-store"));
    let entries = listed.body.as_array().expect("the listing is an array");
    assert_eq!(entries.len(), 1, "{}", listed.body);
    let entry = &entries[0];
    assert_eq!(entry["id"], session.to_string());
    assert_eq!(entry["active"], true);
    assert_eq!(
        entry["current"], false,
        "an administrator's listing marks nothing current"
    );
    for field in ["created_at", "expires_at"] {
        let text = entry[field].as_str().expect("a timestamp string");
        assert!(
            OffsetDateTime::parse(text, &Rfc3339).is_ok(),
            "{field} is RFC 3339: {text}"
        );
    }
    let keys: Vec<&str> = entry
        .as_object()
        .expect("an entry is an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys.len(),
        5,
        "an entry carries exactly id, created_at, expires_at, active and current: {keys:?}"
    );
    let text = listed.body.to_string();
    assert!(!text.contains(raw), "the cookie value is never listed");
    assert!(
        !text.contains(SecretHash::of(raw).as_str()),
        "the stored session hash is never listed"
    );
}

/// A session that has expired but still holds a live linked refresh token is listed as inactive, and it can
/// still be ended. A session with no live grant that has expired is not listed.
async fn expired_linked_sessions_are_listed_inactive(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let tenant = alice_and_bob(&server).await;
    let live = direct_session(&server, &tenant.bob, "live-listing", Duration::hours(1)).await;
    // Expires after 3 seconds. The code is redeemed well inside that window, and the wait then runs past expiry.
    let linked = direct_session(&server, &tenant.bob, "linked-listing", Duration::seconds(3)).await;
    let tokens = token_response(&server, &client_for_session("linked-listing"), USER_REQUEST).await;
    assert!(tokens["refresh_token"].is_string(), "{tokens}");
    tokio::time::sleep(std::time::Duration::from_millis(4000)).await;

    let listed = list_sessions(&server, &tenant.alice_auth, &tenant.bob).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let by_id = |id: Uuid| {
        listed
            .body
            .as_array()
            .expect("an array")
            .iter()
            .find(|entry| entry["id"] == id.to_string())
            .cloned()
    };
    let live_entry = by_id(live).expect("the live session is listed");
    assert_eq!(live_entry["active"], true);
    let linked_entry =
        by_id(linked).expect("the expired session with a live refresh token is listed");
    assert_eq!(
        linked_entry["active"], false,
        "expired reads as inactive: {linked_entry}"
    );

    let ended = revoke_one(
        &server,
        &tenant.alice_auth,
        &tenant.bob,
        &linked.to_string(),
    )
    .await;
    assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
    assert_eq!(ended.body["outcome"], "revoked", "expiry is not revocation");
    assert_eq!(
        ended.body["refresh_tokens"], 1,
        "its live refresh token ends"
    );
}

/// Ending one session ends its linked refresh token and refuses its bearer at the admin API and at
/// userinfo. The second end is `already_ended` with zero counts and writes no event, and the one event
/// names the public IDs only.
async fn revoking_one_session_ends_its_grants_and_refuses_its_bearer(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let mut tenant = alice_and_bob(&server).await;
    let bob_client = signin(&server, &mut tenant.bob_passkey).await;
    let tokens = token_response(&server, &bob_client, USER_REQUEST).await;
    let access = access_of(&tokens);
    let refresh_token = tokens["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned();
    let session = sid_of(&access);
    assert_eq!(
        userinfo(&server, &format!("Bearer {access}")).await.status,
        StatusCode::OK,
        "the bearer works before the revoke"
    );

    let ended = revoke_one(&server, &tenant.alice_auth, &tenant.bob, &session).await;
    assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
    assert_eq!(ended.cache_control.as_deref(), Some("no-store"));
    assert_eq!(
        ended.body,
        json!({ "id": session, "outcome": "revoked", "auth_codes": 0, "refresh_tokens": 1 })
    );
    assert_eq!(
        userinfo(&server, &format!("Bearer {access}")).await.status,
        StatusCode::UNAUTHORIZED,
        "the bearer of the ended session is refused at userinfo"
    );
    let refused = refresh(&server, &refresh_token).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["error"], "invalid_grant");

    let again = revoke_one(&server, &tenant.alice_auth, &tenant.bob, &session).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert_eq!(
        again.body,
        json!({ "id": session, "outcome": "already_ended", "auth_codes": 0, "refresh_tokens": 0 })
    );

    let events = events_of(&server, "user.session.revoke").await;
    assert_eq!(events.len(), 1, "a repeated end writes no event");
    assert_eq!(events[0].actor, Some(tenant.alice.clone()));
    assert_eq!(
        events[0].detail,
        json!({ "user_id": tenant.bob.to_string(), "session_id": session }),
        "the event names public IDs only"
    );
    let detail = events[0].detail.to_string();
    assert!(!detail.contains(&access) && !detail.contains(&refresh_token));
}

/// An administrator's bearer is judged by its own session. After one of her sessions ends, the bearer
/// minted in it is refused, and her other session still works. Ending her own session is allowed, and
/// a fresh sign-in works again.
async fn an_administrators_bearer_is_refused_once_its_own_session_ends(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let mut tenant = alice_and_bob(&server).await;
    let first_client = signin(&server, &mut tenant.alice_passkey).await;
    let first_auth = bearer_header(&token_response(&server, &first_client, ADMIN_REQUEST).await);
    let second_client = signin(&server, &mut tenant.alice_passkey).await;
    let second_tokens = token_response(&server, &second_client, ADMIN_REQUEST).await;
    let second_auth = bearer_header(&second_tokens);
    let second_session = sid_of(&access_of(&second_tokens));
    let first_session = sid_of(first_auth.trim_start_matches("Bearer "));

    let ended = revoke_one(&server, &first_auth, &tenant.alice, &second_session).await;
    assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
    assert_eq!(ended.body["outcome"], "revoked");
    assert_eq!(
        list_sessions(&server, &second_auth, &tenant.alice)
            .await
            .status,
        StatusCode::UNAUTHORIZED,
        "the bearer of the ended session is refused"
    );
    assert_eq!(
        list_sessions(&server, &first_auth, &tenant.alice)
            .await
            .status,
        StatusCode::OK,
        "the other session's bearer still works"
    );

    let own = revoke_one(&server, &first_auth, &tenant.alice, &first_session).await;
    assert_eq!(
        own.status,
        StatusCode::OK,
        "the administrator may end her own session: {}",
        own.body
    );
    assert_eq!(
        api(&server, Method::GET, "/api/v1/whoami", Some(&first_auth))
            .await
            .status,
        StatusCode::UNAUTHORIZED,
        "her own old bearer is refused once her session has ended"
    );

    let fresh = signin(&server, &mut tenant.alice_passkey).await;
    let fresh_auth = bearer_header(&token_response(&server, &fresh, ADMIN_REQUEST).await);
    assert_eq!(
        list_sessions(&server, &fresh_auth, &tenant.alice)
            .await
            .status,
        StatusCode::OK,
        "a fresh sign-in works again"
    );
}

/// Ending all of a user's sessions ends every session, code and refresh token of the user, bumps the
/// generation once, and refuses every older access token of the user at userinfo. The user's fresh sign-in
/// works, and another user is not touched.
async fn ending_all_sessions_refuses_older_tokens_and_a_fresh_sign_in_works(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let mut tenant = alice_and_bob(&server).await;
    let first = signin(&server, &mut tenant.bob_passkey).await;
    let first_tokens = token_response(&server, &first, USER_REQUEST).await;
    let second = signin(&server, &mut tenant.bob_passkey).await;
    let second_tokens = token_response(&server, &second, USER_REQUEST).await;
    let generation = generation_of(&server, &tenant.bob).await;

    let ended = revoke_all(&server, &tenant.alice_auth, &tenant.bob).await;
    assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
    assert_eq!(ended.cache_control.as_deref(), Some("no-store"));
    assert_eq!(
        ended.body,
        json!({ "sessions": 2, "auth_codes": 0, "refresh_tokens": 2, "access_generation_bumped": true })
    );
    assert_eq!(
        generation_of(&server, &tenant.bob).await,
        generation + 1,
        "every successful end bumps the generation once"
    );
    for tokens in [&first_tokens, &second_tokens] {
        let access = access_of(tokens);
        assert_eq!(
            userinfo(&server, &format!("Bearer {access}")).await.status,
            StatusCode::UNAUTHORIZED,
            "an access token from before the end is refused"
        );
        let refused = refresh(
            &server,
            tokens["refresh_token"].as_str().expect("a refresh token"),
        )
        .await;
        assert_eq!(refused.body["error"], "invalid_grant", "{}", refused.body);
    }
    assert_eq!(
        list_sessions(&server, &tenant.alice_auth, &tenant.bob)
            .await
            .body,
        json!([]),
        "no session is listed once all are ended"
    );

    let fresh = signin(&server, &mut tenant.bob_passkey).await;
    let fresh_tokens = token_response(&server, &fresh, USER_REQUEST).await;
    assert_eq!(
        userinfo(&server, &bearer_header(&fresh_tokens))
            .await
            .status,
        StatusCode::OK,
        "a fresh sign-in after the end works"
    );
    assert_eq!(
        api(
            &server,
            Method::GET,
            "/api/v1/whoami",
            Some(&tenant.alice_auth)
        )
        .await
        .status,
        StatusCode::OK,
        "the administrator who ended them is not touched"
    );

    let events = events_of(&server, "user.sessions.revoke_all").await;
    assert_eq!(events.len(), 1, "one audited event for one call");
    assert_eq!(events[0].actor, Some(tenant.alice.clone()));
    assert_eq!(
        events[0].detail,
        json!({ "user_id": tenant.bob.to_string() })
    );
}

/// Ending all sessions twice audits each call and bumps the generation once per call. The second call finds
/// no live session and still succeeds with zero counts, as the store contract says.
async fn repeated_revoke_all_counts_and_audits_every_call(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let mut tenant = alice_and_bob(&server).await;
    let _bob_client = signin(&server, &mut tenant.bob_passkey).await;
    let generation = generation_of(&server, &tenant.bob).await;

    let first = revoke_all(&server, &tenant.alice_auth, &tenant.bob).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(first.body["sessions"], 1, "{}", first.body);
    let second = revoke_all(&server, &tenant.alice_auth, &tenant.bob).await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.body);
    assert_eq!(
        second.body,
        json!({ "sessions": 0, "auth_codes": 0, "refresh_tokens": 0, "access_generation_bumped": true })
    );
    assert_eq!(generation_of(&server, &tenant.bob).await, generation + 2);
    assert_eq!(
        events_of(&server, "user.sessions.revoke_all").await.len(),
        2
    );
}

/// An administrator may end all of her own sessions, since there is no last-administrator rule for sessions. Her
/// old bearer is refused, and a fresh sign-in gives a working administrator token again.
async fn the_last_administrator_may_end_all_of_her_own_sessions(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let mut tenant = alice_and_bob(&server).await;

    let ended = revoke_all(&server, &tenant.alice_auth, &tenant.alice).await;
    assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
    assert!(
        ended.body["sessions"]
            .as_u64()
            .is_some_and(|count| count >= 1),
        "{}",
        ended.body
    );
    assert_eq!(
        list_sessions(&server, &tenant.alice_auth, &tenant.alice)
            .await
            .status,
        StatusCode::UNAUTHORIZED,
        "her old bearer is refused"
    );

    let fresh = signin(&server, &mut tenant.alice_passkey).await;
    let fresh_auth = bearer_header(&token_response(&server, &fresh, ADMIN_REQUEST).await);
    assert_eq!(
        list_sessions(&server, &fresh_auth, &tenant.alice)
            .await
            .status,
        StatusCode::OK,
        "a fresh administrator token works"
    );
}

/// A disabled user's sessions are listed as none, and each of their ends is idempotent. The ends write no
/// event of their own, and an end of all of them is still audited and bumps the generation.
async fn a_disabled_users_sessions_end_idempotently(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let mut tenant = alice_and_bob(&server).await;
    let bob_client = signin(&server, &mut tenant.bob_passkey).await;
    let session = sid_of(&access_of(
        &token_response(&server, &bob_client, USER_REQUEST).await,
    ));

    let disabled = api(
        &server,
        Method::POST,
        &format!("/api/v1/users/{}/disable", tenant.bob),
        Some(&tenant.alice_auth),
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);
    assert_eq!(
        list_sessions(&server, &tenant.alice_auth, &tenant.bob)
            .await
            .body,
        json!([])
    );

    let ended = revoke_one(&server, &tenant.alice_auth, &tenant.bob, &session).await;
    assert_eq!(
        ended.status,
        StatusCode::OK,
        "a disabled user's session may be ended: {}",
        ended.body
    );
    assert_eq!(
        ended.body,
        json!({ "id": session, "outcome": "already_ended", "auth_codes": 0, "refresh_tokens": 0 })
    );
    assert_eq!(events_of(&server, "user.session.revoke").await.len(), 0);

    let generation = generation_of(&server, &tenant.bob).await;
    let all = revoke_all(&server, &tenant.alice_auth, &tenant.bob).await;
    assert_eq!(all.status, StatusCode::OK, "{}", all.body);
    assert_eq!(all.body["sessions"], 0);
    assert_eq!(generation_of(&server, &tenant.bob).await, generation + 1);
    assert_eq!(
        events_of(&server, "user.sessions.revoke_all").await.len(),
        1
    );
}

/// The session routes need an administrator. A user's bearer, a missing bearer and an expired administrator
/// token are refused, and nothing is written.
async fn session_routes_refuse_non_administrators_and_stale_credentials(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let mut tenant = alice_and_bob(&server).await;
    let bob_client = signin(&server, &mut tenant.bob_passkey).await;
    let bob_tokens = token_response(&server, &bob_client, USER_REQUEST).await;
    let bob_auth = bearer_header(&bob_tokens);
    let session = sid_of(&access_of(&bob_tokens));
    let expired = format!(
        "Bearer {}",
        sign_access_token_expiring(&server, &tenant.alice.to_string(), ADMIN_REQUEST, -10).await
    );

    let as_user = list_sessions(&server, &bob_auth, &tenant.bob).await;
    assert_eq!(as_user.status, StatusCode::FORBIDDEN, "{}", as_user.body);
    let as_expired = list_sessions(&server, &expired, &tenant.bob).await;
    assert_eq!(
        as_expired.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        as_expired.body
    );
    for (method, path) in [
        (Method::GET, sessions_path(&tenant.bob)),
        (Method::DELETE, session_path(&tenant.bob, &session)),
        (Method::POST, revoke_all_path(&tenant.bob)),
    ] {
        let refused = api(&server, method.clone(), &path, Some(&bob_auth)).await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{path}: {}",
            refused.body
        );
        assert_eq!(refused.body["error"], "forbidden");
        assert_eq!(refused.cache_control.as_deref(), Some("no-store"));
        let missing = api(&server, method.clone(), &path, None).await;
        assert_eq!(missing.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(missing.www_authenticate.as_deref(), Some("Bearer"));
        assert_eq!(missing.cache_control.as_deref(), Some("no-store"));
    }
    let still = listed_by_store(&server, &server.app_state.tenant.id, &tenant.bob).await;
    assert_eq!(
        still,
        vec![(Uuid::parse_str(&session).expect("a UUID"), true)],
        "nothing was ended"
    );
    assert_eq!(events_of(&server, "user.session.revoke").await.len(), 0);
    assert_eq!(
        events_of(&server, "user.sessions.revoke_all").await.len(),
        0
    );
}

/// Unknown, foreign and malformed IDs are refused by the route, and none of them writes or ends anything.
/// Another user's session is never ended through the wrong user's path.
async fn unknown_foreign_and_malformed_ids_write_nothing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let mut tenant = alice_and_bob(&server).await;
    let bob_client = signin(&server, &mut tenant.bob_passkey).await;
    let bob_session = sid_of(&access_of(
        &token_response(&server, &bob_client, USER_REQUEST).await,
    ));
    let bob_uuid = Uuid::parse_str(&bob_session).expect("a UUID");
    let nobody = UserId(Uuid::new_v4());
    let generation = generation_of(&server, &tenant.bob).await;
    let auth = tenant.alice_auth.as_str();

    // Unknown user: 404 for every route, no write.
    let unknown_list = api(&server, Method::GET, &sessions_path(&nobody), Some(auth)).await;
    assert_eq!(
        unknown_list.status,
        StatusCode::NOT_FOUND,
        "{}",
        unknown_list.body
    );
    assert_eq!(unknown_list.body["error"], "not_found");
    assert_eq!(unknown_list.cache_control.as_deref(), Some("no-store"));
    let unknown_end = revoke_one(&server, auth, &nobody, &bob_session).await;
    assert_eq!(
        unknown_end.status,
        StatusCode::NOT_FOUND,
        "{}",
        unknown_end.body
    );
    let unknown_all = revoke_all(&server, auth, &nobody).await;
    assert_eq!(
        unknown_all.status,
        StatusCode::NOT_FOUND,
        "{}",
        unknown_all.body
    );

    // Another user's session, named under alice's path: 404, and bob's session stays live.
    let foreign = revoke_one(&server, auth, &tenant.alice, &bob_session).await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND, "{}", foreign.body);
    assert_eq!(foreign.body["error"], "not_found");
    let missing = revoke_one(&server, auth, &tenant.bob, &Uuid::new_v4().to_string()).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.body);

    // Malformed IDs: 400 for every route.
    for (method, path) in [
        (Method::GET, "/api/v1/users/not-a-uuid/sessions".to_owned()),
        (
            Method::DELETE,
            format!("/api/v1/users/{}/sessions/not-a-uuid", tenant.bob),
        ),
        (
            Method::DELETE,
            format!("/api/v1/users/not-a-uuid/sessions/{bob_session}"),
        ),
        (
            Method::POST,
            "/api/v1/users/not-a-uuid/sessions/revoke-all".to_owned(),
        ),
    ] {
        let refused = api(&server, method, &path, Some(auth)).await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{path}: {}",
            refused.body
        );
        assert_eq!(refused.body["error"], "invalid_request");
        assert_eq!(refused.cache_control.as_deref(), Some("no-store"));
    }

    assert_eq!(
        listed_by_store(&server, &server.app_state.tenant.id, &tenant.bob).await,
        vec![(bob_uuid, true)],
        "bob's session is still live"
    );
    assert_eq!(
        generation_of(&server, &tenant.bob).await,
        generation,
        "nothing bumped"
    );
    assert_eq!(events_of(&server, "user.session.revoke").await.len(), 0);
    assert_eq!(
        events_of(&server, "user.sessions.revoke_all").await.len(),
        0
    );
}

/// Sessions of another tenant's user are not reachable through this tenant's routes: each route answers
/// 404, and the other tenant's session stays live.
async fn session_routes_are_scoped_to_the_tenant(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let tenant = alice_and_bob(&server).await;
    let store = server.app_state.store.clone();
    let other = store
        .create_tenant("other", "https://other.example.test/")
        .await
        .expect("create a second tenant");
    let dana = store
        .create_user(
            &other.id,
            NewUser {
                username: "dana".to_owned(),
                email: None,
                email_verified: false,
                display_name: None,
            },
        )
        .await
        .expect("create dana in the other tenant");
    let now = OffsetDateTime::now_utc();
    store
        .create_session(SessionRow {
            id_hash: SecretHash::of("tenant-b-cookie"),
            tenant_id: other.id.clone(),
            user_id: dana.id.clone(),
            created_at: now,
            expires_at: now + Duration::hours(1),
        })
        .await
        .expect("create dana's session");
    let dana_session = listed_by_store(&server, &other.id, &dana.id).await[0]
        .0
        .to_string();

    assert_eq!(
        list_sessions(&server, &tenant.alice_auth, &dana.id)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        revoke_one(&server, &tenant.alice_auth, &dana.id, &dana_session)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        revoke_all(&server, &tenant.alice_auth, &dana.id)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let still = listed_by_store(&server, &other.id, &dana.id).await;
    assert_eq!(still.len(), 1);
    assert!(still[0].1, "the other tenant's session stays live");
}

/// Ending a session is audited with the acting administrator and the public IDs. The audit event carries
/// no cookie value, token or hash.
async fn session_ends_are_audited_with_public_ids_only(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let tenant = alice_and_bob(&server).await;
    let raw = "cookie-value-for-audit";
    let session = direct_session(&server, &tenant.bob, raw, Duration::hours(1)).await;
    let ended = revoke_one(
        &server,
        &tenant.alice_auth,
        &tenant.bob,
        &session.to_string(),
    )
    .await;
    assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
    let all = revoke_all(&server, &tenant.alice_auth, &tenant.bob).await;
    assert_eq!(all.status, StatusCode::OK, "{}", all.body);

    let one = events_of(&server, "user.session.revoke").await;
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].actor, Some(tenant.alice.clone()));
    assert_eq!(
        one[0].detail,
        json!({ "user_id": tenant.bob.to_string(), "session_id": session.to_string() })
    );
    let every = events_of(&server, "user.sessions.revoke_all").await;
    assert_eq!(every.len(), 1);
    assert_eq!(every[0].actor, Some(tenant.alice.clone()));
    assert_eq!(
        every[0].detail,
        json!({ "user_id": tenant.bob.to_string() })
    );
    let text = format!("{}{}", one[0].detail, every[0].detail);
    assert!(!text.contains(raw) && !text.contains(SecretHash::of(raw).as_str()));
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
    admin_lists_a_users_sessions_as_public_ids_without_secrets,
    expired_linked_sessions_are_listed_inactive,
    revoking_one_session_ends_its_grants_and_refuses_its_bearer,
    an_administrators_bearer_is_refused_once_its_own_session_ends,
    ending_all_sessions_refuses_older_tokens_and_a_fresh_sign_in_works,
    the_last_administrator_may_end_all_of_her_own_sessions,
    repeated_revoke_all_counts_and_audits_every_call,
    a_disabled_users_sessions_end_idempotently,
    session_routes_refuse_non_administrators_and_stale_credentials,
    unknown_foreign_and_malformed_ids_write_nothing,
    session_routes_are_scoped_to_the_tenant,
    session_ends_are_audited_with_public_ids_only,
);
