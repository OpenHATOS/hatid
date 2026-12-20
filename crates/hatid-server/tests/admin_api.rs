//! End-to-end checks for the admin API: bearer authentication, the whoami and user routes, and the
//! authorization rules. Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL`
//! is set.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use common::*;
use hatid::{ADMIN_SCOPE, CLI_CLIENT_ID, UserId};
use hatid_server::store::AuditRow;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

/// The loopback redirect the CLI registers. Any port matches.
const REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// Asks for the admin scope, which the server grants only to administrators.
const ADMIN_REQUEST: &str = "openid profile groups hatid:admin";
/// Asks for the same identity without the admin scope.
const PLAIN_REQUEST: &str = "openid profile groups";

/// The issuer as tokens name it: no trailing slash.
fn issuer(server: &TestServer) -> String {
    server.base.as_str().trim_end_matches('/').to_owned()
}

/// A form body with each value percent-encoded.
fn form_body(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    serializer.finish()
}

/// A response from the server, reduced to what the checks need.
struct Reply {
    status: StatusCode,
    www_authenticate: Option<String>,
    cache_control: Option<String>,
    body: Value,
}

async fn reply(response: reqwest::Response) -> Reply {
    let status = response.status();
    let www_authenticate = response
        .headers()
        .get(WWW_AUTHENTICATE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let cache_control = response
        .headers()
        .get(reqwest::header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Reply {
        status,
        www_authenticate,
        cache_control,
        body,
    }
}

/// One request to the admin API, with an optional `Authorization` header and JSON body.
async fn api(
    server: &TestServer,
    method: Method,
    path: &str,
    authorization: Option<&str>,
    body: Option<Value>,
) -> Reply {
    let mut request = plain_client().request(method, server.base.join(path).expect("admin path"));
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    reply(request.send().await.expect("send the admin request")).await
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

/// A copy of `token` whose signature no longer verifies: its first signature character changes.
fn tampered(token: &str) -> String {
    let (head, signature) = token.rsplit_once('.').expect("a JWT has a signature");
    let mut chars: Vec<char> = signature.chars().collect();
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    format!("{head}.{}", chars.into_iter().collect::<String>())
}

/// An access token that this server's key signs with the given subject and scope. It models a
/// token minted before a user's rights changed, so the claim is out of date.
fn sign_access_token(server: &TestServer, subject: &str, scope: &str) -> String {
    sign_access_token_expiring(server, subject, scope, 600)
}

/// Like [`sign_access_token`], but it expires `lifetime_secs` after now. A negative lifetime is a
/// token that has already expired.
fn sign_access_token_expiring(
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
        "iss": issuer(server),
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
        .sign(&claims)
        .expect("sign the test token")
}

/// Posts a user to the admin API with the `Authorization` header `auth`.
async fn create_user(server: &TestServer, auth: &str, body: Value) -> Reply {
    api(
        server,
        Method::POST,
        "/api/v1/users",
        Some(auth),
        Some(body),
    )
    .await
}

/// The `user.create` audit events the server holds for its tenant, oldest first.
async fn user_create_events(server: &TestServer) -> Vec<AuditRow> {
    server
        .app_state
        .store
        .list_audit(&server.app_state.tenant.id)
        .await
        .expect("list audit events")
        .into_iter()
        .filter(|event| event.action == "user.create")
        .collect()
}

async fn admin_creates_and_lists_users(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = token_response(&server, &admin, ADMIN_REQUEST).await;
    let auth = bearer_header(&tokens);

    let whoami = api(&server, Method::GET, "/api/v1/whoami", Some(&auth), None).await;
    assert_eq!(whoami.status, StatusCode::OK, "{}", whoami.body);
    assert_eq!(whoami.body["user"]["username"], "alice");
    assert_eq!(whoami.body["user"]["is_admin"], true);
    assert_eq!(whoami.body["issuer"], issuer(&server));

    let carol = create_user(
        &server,
        &auth,
        json!({"username": "carol", "email": "carol@example.test", "display_name": "Carol"}),
    )
    .await;
    assert_eq!(carol.status, StatusCode::CREATED, "{}", carol.body);
    assert_eq!(carol.body["user"]["username"], "carol");
    assert_eq!(carol.body["user"]["email"], "carol@example.test");
    assert_eq!(
        carol.body["user"]["email_verified"], true,
        "an address the administrator gives is verified"
    );
    assert_eq!(carol.body["user"]["display_name"], "Carol");
    assert_eq!(carol.body["user"]["is_admin"], false);
    let link = carol.body["enrollment_url"]
        .as_str()
        .expect("a created user gets an enrollment link");
    assert!(
        link.contains("/enroll?token="),
        "the link opens the enrollment page: {link}"
    );
    assert_eq!(
        carol.cache_control.as_deref(),
        Some("no-store"),
        "a response that carries an enrollment link is never cached"
    );

    // The creation is audited in the same write: the administrator is the actor, and the detail
    // names the new user.
    let alice_id: UserId =
        serde_json::from_value(whoami.body["user"]["id"].clone()).expect("alice's user ID");
    let carol_id: UserId =
        serde_json::from_value(carol.body["user"]["id"].clone()).expect("carol's user ID");
    let events = user_create_events(&server).await;
    assert_eq!(events.len(), 1, "one user.create event: {events:?}");
    assert_eq!(events[0].actor, Some(alice_id));
    assert_eq!(events[0].detail["user_id"], json!(carol_id.to_string()));
    assert_eq!(events[0].detail["username"], "carol");

    let dave = create_user(&server, &auth, json!({"username": "dave"})).await;
    assert_eq!(dave.status, StatusCode::CREATED, "{}", dave.body);
    assert_eq!(dave.body["user"]["email"], Value::Null);
    assert_eq!(dave.body["user"]["email_verified"], false);

    let listed = api(&server, Method::GET, "/api/v1/users", Some(&auth), None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let users = listed.body.as_array().expect("the list is a JSON array");
    let names: Vec<&str> = users
        .iter()
        .map(|user| user["username"].as_str().expect("a username"))
        .collect();
    assert_eq!(names, ["alice", "carol", "dave"]);
    assert_eq!(users[0]["is_admin"], true);
    assert_eq!(users[1]["is_admin"], false);
}

async fn duplicate_user_conflict(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = token_response(&server, &admin, ADMIN_REQUEST).await;
    let auth = bearer_header(&tokens);

    let first = create_user(&server, &auth, json!({"username": "carol"})).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);

    let again = create_user(&server, &auth, json!({"username": "carol"})).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    assert_eq!(again.body["error"], "conflict");
    assert_eq!(
        user_create_events(&server).await.len(),
        1,
        "the refused create writes no audit event"
    );
    assert!(
        again.body["message"]
            .as_str()
            .is_some_and(|text| !text.is_empty()),
        "the conflict says what happened: {}",
        again.body
    );
}

async fn bad_username(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = token_response(&server, &admin, ADMIN_REQUEST).await;
    let auth = bearer_header(&tokens);

    let spaced = create_user(&server, &auth, json!({"username": "Bob Smith"})).await;
    assert_eq!(
        spaced.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        spaced.body
    );
    assert_eq!(spaced.body["error"], "validation");

    let too_long = "a".repeat(65);
    let long = create_user(&server, &auth, json!({"username": too_long})).await;
    assert_eq!(
        long.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        long.body
    );

    let listed = api(&server, Method::GET, "/api/v1/users", Some(&auth), None).await;
    assert_eq!(
        listed.body.as_array().map(Vec::len),
        Some(1),
        "a rejected user is not created"
    );
}

async fn email_verification_follows_the_supplied_address(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = token_response(&server, &admin, ADMIN_REQUEST).await;
    let auth = bearer_header(&tokens);

    // A null address is no address: stored absent, and unverified.
    let null = create_user(&server, &auth, json!({"username": "erin", "email": null})).await;
    assert_eq!(null.status, StatusCode::CREATED, "{}", null.body);
    assert_eq!(null.body["user"]["email"], Value::Null);
    assert_eq!(null.body["user"]["email_verified"], false);

    // A supplied address is stored as given, and verified.
    let present = create_user(
        &server,
        &auth,
        json!({"username": "gina", "email": "gina@example.test"}),
    )
    .await;
    assert_eq!(present.status, StatusCode::CREATED, "{}", present.body);
    assert_eq!(present.body["user"]["email"], "gina@example.test");
    assert_eq!(present.body["user"]["email_verified"], true);

    // A blank or whitespace-only address is refused, not quietly dropped, and creates nothing.
    for blank in ["", "   ", "\t"] {
        let refused =
            create_user(&server, &auth, json!({"username": "fred", "email": blank})).await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{blank:?}: {}",
            refused.body
        );
        assert_eq!(refused.body["error"], "validation");
    }

    let listed = api(&server, Method::GET, "/api/v1/users", Some(&auth), None).await;
    let names: Vec<&str> = listed
        .body
        .as_array()
        .expect("the list is a JSON array")
        .iter()
        .map(|user| user["username"].as_str().expect("a username"))
        .collect();
    assert_eq!(names, ["alice", "erin", "gina"]);
}

async fn malformed_user_requests_are_bad_requests(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = token_response(&server, &admin, ADMIN_REQUEST).await;
    let auth = bearer_header(&tokens);
    let url = server.base.join("api/v1/users").expect("users path");

    let not_json = plain_client()
        .post(url.clone())
        .header(AUTHORIZATION, &auth)
        .header(CONTENT_TYPE, "application/json")
        .body("{not json")
        .send()
        .await
        .expect("send the request");
    let not_json = reply(not_json).await;
    assert_eq!(
        not_json.status,
        StatusCode::BAD_REQUEST,
        "{}",
        not_json.body
    );
    assert_eq!(not_json.body["error"], "invalid_request");

    let wrong_type = plain_client()
        .post(url.clone())
        .header(AUTHORIZATION, &auth)
        .header(CONTENT_TYPE, "text/plain")
        .body(r#"{"username":"carol"}"#)
        .send()
        .await
        .expect("send the request");
    let wrong_type = reply(wrong_type).await;
    assert_eq!(
        wrong_type.status,
        StatusCode::BAD_REQUEST,
        "{}",
        wrong_type.body
    );
    assert_eq!(wrong_type.body["error"], "invalid_request");

    let missing = create_user(&server, &auth, json!({"email": "carol@example.test"})).await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST, "{}", missing.body);
    assert_eq!(missing.body["error"], "invalid_request");
}

async fn admin_api_authz(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let admin_tokens = token_response(&server, &admin, ADMIN_REQUEST).await;
    refuses_missing_or_invalid_credentials(&server, &admin_tokens).await;
    refuses_token_without_admin_scope(&server, &admin).await;
    refuses_non_administrators(&server, &admin_tokens).await;
}

/// No credential, a credential that does not verify, an ID token and a non-bearer scheme are all
/// unauthorized.
async fn refuses_missing_or_invalid_credentials(server: &TestServer, admin_tokens: &Value) {
    let none = api(server, Method::GET, "/api/v1/users", None, None).await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED, "{}", none.body);
    assert_eq!(none.body["error"], "unauthorized");
    assert_eq!(none.www_authenticate.as_deref(), Some("Bearer"));

    let tampered_auth = format!(
        "Bearer {}",
        tampered(
            admin_tokens["access_token"]
                .as_str()
                .expect("an access token")
        )
    );
    let bad_signature = api(
        server,
        Method::GET,
        "/api/v1/users",
        Some(&tampered_auth),
        None,
    )
    .await;
    assert_eq!(
        bad_signature.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        bad_signature.body
    );
    assert_eq!(bad_signature.www_authenticate.as_deref(), Some("Bearer"));

    let id_token = format!(
        "Bearer {}",
        admin_tokens["id_token"].as_str().expect("an ID token")
    );
    let as_id = api(server, Method::GET, "/api/v1/users", Some(&id_token), None).await;
    assert_eq!(
        as_id.status,
        StatusCode::UNAUTHORIZED,
        "an ID token is not an access token"
    );

    let basic = api(
        server,
        Method::GET,
        "/api/v1/users",
        Some("Basic YWxpY2U6eA=="),
        None,
    )
    .await;
    assert_eq!(basic.status, StatusCode::UNAUTHORIZED, "{}", basic.body);
}

/// An administrator's token that did not ask for `hatid:admin` does not reach the admin API.
async fn refuses_token_without_admin_scope(server: &TestServer, admin: &reqwest::Client) {
    let plain = token_response(server, admin, PLAIN_REQUEST).await;
    assert!(
        !plain["scope"]
            .as_str()
            .unwrap_or_default()
            .contains("hatid:admin"),
        "the scope names only what was asked for: {}",
        plain["scope"]
    );
    let without_scope = api(
        server,
        Method::GET,
        "/api/v1/users",
        Some(&bearer_header(&plain)),
        None,
    )
    .await;
    assert_eq!(
        without_scope.status,
        StatusCode::FORBIDDEN,
        "{}",
        without_scope.body
    );
    assert_eq!(without_scope.body["error"], "forbidden");
}

/// Bob is not an administrator. He asks for `hatid:admin`, the server drops it, and his token cannot
/// reach the admin API. A token that claims the scope for him, or names no user, is refused too.
/// None of his attempts change the directory.
async fn refuses_non_administrators(server: &TestServer, admin_tokens: &Value) {
    let admin_auth = bearer_header(admin_tokens);
    let bob_created = create_user(server, &admin_auth, json!({"username": "bob"})).await;
    assert_eq!(
        bob_created.status,
        StatusCode::CREATED,
        "{}",
        bob_created.body
    );
    let bob_id: UserId =
        serde_json::from_value(bob_created.body["user"]["id"].clone()).expect("bob's user ID");
    let mut bob_passkey = enroll_user_passkey(server, bob_id.clone()).await;
    let bob_client = signin(server, &mut bob_passkey).await;
    let bob_tokens = token_response(server, &bob_client, ADMIN_REQUEST).await;
    assert!(
        !bob_tokens["scope"]
            .as_str()
            .unwrap_or_default()
            .contains("hatid:admin"),
        "hatid:admin is dropped for a user outside hatid-admins: {}",
        bob_tokens["scope"]
    );
    let bob_auth = bearer_header(&bob_tokens);

    let bob_list = api(server, Method::GET, "/api/v1/users", Some(&bob_auth), None).await;
    assert_eq!(bob_list.status, StatusCode::FORBIDDEN, "{}", bob_list.body);
    let bob_whoami = api(server, Method::GET, "/api/v1/whoami", Some(&bob_auth), None).await;
    assert_eq!(
        bob_whoami.status,
        StatusCode::FORBIDDEN,
        "{}",
        bob_whoami.body
    );
    let bob_create = create_user(server, &bob_auth, json!({"username": "mallory"})).await;
    assert_eq!(
        bob_create.status,
        StatusCode::FORBIDDEN,
        "{}",
        bob_create.body
    );

    // A token that claims hatid:admin for Bob is still refused. Membership is read from the
    // database, not from the claim.
    let claimed = format!(
        "Bearer {}",
        sign_access_token(server, &bob_id.to_string(), "openid profile hatid:admin")
    );
    let claim_list = api(server, Method::GET, "/api/v1/users", Some(&claimed), None).await;
    assert_eq!(
        claim_list.status,
        StatusCode::FORBIDDEN,
        "{}",
        claim_list.body
    );

    // A verified token whose subject is not a user of this tenant is unauthorized.
    let ghost = format!(
        "Bearer {}",
        sign_access_token(server, &Uuid::new_v4().to_string(), "openid hatid:admin")
    );
    let ghost_list = api(server, Method::GET, "/api/v1/users", Some(&ghost), None).await;
    assert_eq!(
        ghost_list.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        ghost_list.body
    );

    let listed = api(
        server,
        Method::GET,
        "/api/v1/users",
        Some(&admin_auth),
        None,
    )
    .await;
    let names: Vec<&str> = listed
        .body
        .as_array()
        .expect("the list is a JSON array")
        .iter()
        .map(|user| user["username"].as_str().expect("a username"))
        .collect();
    assert_eq!(names, ["alice", "bob"]);
}

/// The ID of the user called `name`.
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

/// Creates `name` through the admin API, with no passkey, and returns its ID as text.
async fn create_plain_user(server: &TestServer, auth: &str, name: &str) -> String {
    let created = create_user(server, auth, json!({ "username": name })).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    created.body["user"]["id"]
        .as_str()
        .expect("the new user's ID")
        .to_owned()
}

/// Asks the admin API for a reset link for the user `user_id`, as the administrator behind `auth`.
async fn admin_reset(server: &TestServer, auth: &str, user_id: &str) -> Reply {
    api(
        server,
        Method::POST,
        &format!("/api/v1/users/{user_id}/reset"),
        Some(auth),
        None,
    )
    .await
}

/// The token a reset link carries.
fn reset_token(link: &str) -> String {
    Url::parse(link)
        .expect("a reset link is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "token").then(|| value.into_owned()))
        .expect("the reset link carries a token")
}

/// The recovery page for `token`, as a browser fetches it.
async fn reset_page(server: &TestServer, token: &str) -> reqwest::Response {
    let mut target = server.base.join("reset").expect("reset path");
    target.query_pairs_mut().append_pair("token", token);
    plain_client().get(target).send().await.expect("GET /reset")
}

/// Runs the recovery ceremony for `token` with a new resident passkey, and returns the finish
/// status. The start must be accepted.
async fn complete_reset(server: &TestServer, token: &str) -> StatusCode {
    let (status, started) = post_json(
        &plain_client(),
        server,
        "/reset/passkey/start",
        json!({ "token": token }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.base, &started["options"]);
    let (status, _) = post_json(
        &plain_client(),
        server,
        "/reset/passkey/finish",
        json!({
            "token": token,
            "ceremony_id": started["ceremony_id"],
            "credential": credential,
        }),
    )
    .await;
    status
}

/// The reset-issue audit events for `user`, oldest first.
async fn reset_issue_events(server: &TestServer, user: &UserId) -> Vec<AuditRow> {
    server
        .app_state
        .store
        .list_audit(&server.app_state.tenant.id)
        .await
        .expect("list audit events")
        .into_iter()
        .filter(|event| {
            event.action == "user.reset.issue"
                && event.detail["user_id"].as_str() == Some(user.to_string().as_str())
        })
        .collect()
}

/// An enrolled user gets a one-hour, single-use reset link that the recovery page accepts and that
/// replaces the user's credentials. The response is never cached, and the audit event holds no
/// token.
async fn admin_reset_link_recovers_an_enrolled_user(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _alice) = register_admin_with_passkey(&server, "alice").await;
    let admin_id = id_of(&server, "alice").await;
    let auth = bearer_header(&token_response(&server, &admin, ADMIN_REQUEST).await);
    let carol_id = create_plain_user(&server, &auth, "carol").await;
    let carol = UserId(Uuid::parse_str(&carol_id).expect("a UUID"));

    // A user with no passkey gets an enrollment link, so no reset link is issued.
    let unenrolled = admin_reset(&server, &auth, &carol_id).await;
    assert_eq!(
        unenrolled.status,
        StatusCode::CONFLICT,
        "{}",
        unenrolled.body
    );
    assert_eq!(unenrolled.body["error"], "conflict");
    assert!(
        unenrolled.body["message"]
            .as_str()
            .is_some_and(|message| message.contains("enrollment")),
        "{}",
        unenrolled.body
    );
    assert_eq!(reset_issue_events(&server, &carol).await.len(), 0);

    let _old_passkey = enroll_user_passkey(&server, carol.clone()).await;
    let before = OffsetDateTime::now_utc();
    let issued = admin_reset(&server, &auth, &carol_id).await;
    let after = OffsetDateTime::now_utc();
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.body);
    assert_eq!(
        issued.cache_control.as_deref(),
        Some("no-store"),
        "a reset link is never cached"
    );
    let link = issued.body["reset_url"]
        .as_str()
        .expect("the response carries reset_url")
        .to_owned();
    assert!(
        link.starts_with(&format!("{}/reset?token=", issuer(&server))),
        "{link}"
    );
    let expires = OffsetDateTime::parse(
        issued.body["expires_at"]
            .as_str()
            .expect("the response carries expires_at"),
        &Rfc3339,
    )
    .expect("expires_at is an RFC 3339 time");
    assert!(
        expires >= before + Duration::HOUR && expires <= after + Duration::HOUR,
        "the link lasts one hour from issue: {expires}"
    );

    let token = reset_token(&link);
    assert_eq!(reset_page(&server, &token).await.status(), StatusCode::OK);
    assert_eq!(complete_reset(&server, &token).await, StatusCode::OK);
    assert_eq!(
        reset_page(&server, &token).await.status(),
        StatusCode::GONE,
        "a used link is spent"
    );

    let events = reset_issue_events(&server, &carol).await;
    assert_eq!(events.len(), 1, "one reset issue is audited");
    assert_eq!(events[0].actor, Some(admin_id));
    assert!(
        !events[0].detail.to_string().contains(&token),
        "the audit detail holds no token: {}",
        events[0].detail
    );
}

/// Reissuing a reset link for a user makes the earlier link unusable, and only the newest recovers.
async fn a_reissued_admin_reset_link_replaces_the_earlier_one(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _alice) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_header(&token_response(&server, &admin, ADMIN_REQUEST).await);
    let carol_id = create_plain_user(&server, &auth, "carol").await;
    let carol = UserId(Uuid::parse_str(&carol_id).expect("a UUID"));
    let _old_passkey = enroll_user_passkey(&server, carol).await;

    let first = admin_reset(&server, &auth, &carol_id).await;
    let second = admin_reset(&server, &auth, &carol_id).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.body);
    assert_eq!(second.status, StatusCode::CREATED, "{}", second.body);
    let first_token = reset_token(first.body["reset_url"].as_str().expect("first link"));
    let second_token = reset_token(second.body["reset_url"].as_str().expect("second link"));
    assert_ne!(first_token, second_token);

    assert_eq!(
        reset_page(&server, &first_token).await.status(),
        StatusCode::GONE,
        "the earlier link is superseded"
    );
    assert_eq!(
        reset_page(&server, &second_token).await.status(),
        StatusCode::OK
    );
    assert_eq!(complete_reset(&server, &second_token).await, StatusCode::OK);
}

/// A malformed user ID is a bad request, and an unknown user is not found. Both issue nothing.
async fn reset_refuses_a_malformed_or_unknown_user(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _alice) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_header(&token_response(&server, &admin, ADMIN_REQUEST).await);

    let malformed = admin_reset(&server, &auth, "not-a-uuid").await;
    assert_eq!(
        malformed.status,
        StatusCode::BAD_REQUEST,
        "{}",
        malformed.body
    );
    assert_eq!(malformed.body["error"], "invalid_request");

    let unknown = Uuid::new_v4().to_string();
    let missing = admin_reset(&server, &auth, &unknown).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND, "{}", missing.body);
    assert_eq!(missing.body["error"], "not_found");
    assert_eq!(
        reset_issue_events(&server, &UserId(Uuid::parse_str(&unknown).expect("a UUID")))
            .await
            .len(),
        0
    );
}

/// Only an administrator may issue a reset link. No credential, a non-admin, a token without the
/// admin scope, an expired token and a token for no user of the tenant are all refused, and none
/// of them issues a link.
async fn reset_requires_an_administrator(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _alice) = register_admin_with_passkey(&server, "alice").await;
    let admin_tokens = token_response(&server, &admin, ADMIN_REQUEST).await;
    let auth = bearer_header(&admin_tokens);
    let alice_id = id_of(&server, "alice").await.to_string();
    let carol_id = create_plain_user(&server, &auth, "carol").await;
    let carol = UserId(Uuid::parse_str(&carol_id).expect("a UUID"));
    let mut carol_passkey = enroll_user_passkey(&server, carol.clone()).await;
    let carol_session = signin(&server, &mut carol_passkey).await;
    let carol_tokens = token_response(&server, &carol_session, PLAIN_REQUEST).await;
    let path = format!("/api/v1/users/{carol_id}/reset");

    let none = api(&server, Method::POST, &path, None, None).await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED, "{}", none.body);
    assert_eq!(none.www_authenticate.as_deref(), Some("Bearer"));

    let plain = api(
        &server,
        Method::POST,
        &path,
        Some(&bearer_header(&carol_tokens)),
        None,
    )
    .await;
    assert_eq!(plain.status, StatusCode::FORBIDDEN, "{}", plain.body);

    let without_scope = sign_access_token(&server, &alice_id, "openid profile groups");
    let no_scope = api(
        &server,
        Method::POST,
        &path,
        Some(&format!("Bearer {without_scope}")),
        None,
    )
    .await;
    assert_eq!(no_scope.status, StatusCode::FORBIDDEN, "{}", no_scope.body);

    // A token whose lifetime has ended is stale, whatever its scope says.
    let stale = sign_access_token_expiring(&server, &alice_id, ADMIN_SCOPE, -60);
    let expired = api(
        &server,
        Method::POST,
        &path,
        Some(&format!("Bearer {stale}")),
        None,
    )
    .await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED, "{}", expired.body);

    let ghost = sign_access_token(&server, &Uuid::new_v4().to_string(), ADMIN_SCOPE);
    let unknown_subject = api(
        &server,
        Method::POST,
        &path,
        Some(&format!("Bearer {ghost}")),
        None,
    )
    .await;
    assert_eq!(
        unknown_subject.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        unknown_subject.body
    );

    assert!(
        reset_issue_events(&server, &carol).await.is_empty(),
        "a refused request issues nothing"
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
    admin_creates_and_lists_users,
    duplicate_user_conflict,
    bad_username,
    email_verification_follows_the_supplied_address,
    malformed_user_requests_are_bad_requests,
    admin_api_authz,
    admin_reset_link_recovers_an_enrolled_user,
    a_reissued_admin_reset_link_replaces_the_earlier_one,
    reset_refuses_a_malformed_or_unknown_user,
    reset_requires_an_administrator,
);
