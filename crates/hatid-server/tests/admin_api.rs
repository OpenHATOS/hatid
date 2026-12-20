//! End-to-end checks for the admin API: bearer authentication, the whoami and user routes, the
//! authorization rules, and the access-token rules that follow a user's live state (enabled flag and
//! access generation). Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL`
//! is set.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use hatid::admin::{CreateUserRequest, UpdateUserRequest};
use hatid::client::ClientError;
use hatid::{ADMIN_SCOPE, ADMINS_GROUP, CLI_CLIENT_ID, GroupId, UserId};
use hatid_server::store::{AdminAuthority, AuditEvent, AuditRow};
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

// ---- Access tokens against live user state -------------------------------------------------------

/// `GET /userinfo` with the bearer credential `auth`.
async fn userinfo(server: &TestServer, auth: &str) -> Reply {
    let response = plain_client()
        .get(server.base.join("userinfo").expect("userinfo path"))
        .header(AUTHORIZATION, auth)
        .send()
        .await
        .expect("send GET /userinfo");
    reply(response).await
}

/// The statuses of the admin user list and of userinfo, for the bearer credential `auth`.
async fn admin_and_userinfo(server: &TestServer, auth: &str) -> (StatusCode, StatusCode) {
    let admin = api(server, Method::GET, "/api/v1/users", Some(auth), None).await;
    (admin.status, userinfo(server, auth).await.status)
}

/// An access token for `subject` whose generation claim is `generation`, signed by this server's key.
fn sign_access_token_at_generation(
    server: &TestServer,
    subject: &str,
    scope: &str,
    generation: i64,
) -> String {
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the clock is after 1970")
            .as_secs(),
    )
    .expect("the clock fits an i64");
    let claims = json!({
        "iss": issuer(server),
        "sub": subject,
        "aud": CLI_CLIENT_ID,
        "exp": now + 600,
        "iat": now,
        "scope": scope,
        "client_id": CLI_CLIENT_ID,
        "jti": "forged",
        "access_generation": generation,
    });
    server
        .app_state
        .keyring
        .sign(&claims)
        .expect("sign the test token")
}

/// The `Authorization` header value for a token that was minted without a generation claim.
fn legacy_bearer(server: &TestServer, subject: &UserId) -> String {
    format!(
        "Bearer {}",
        sign_access_token(server, &subject.to_string(), ADMIN_REQUEST)
    )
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

/// The tenant's `hatid-admins` group ID.
async fn admins_group(server: &TestServer) -> GroupId {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .list_groups(&tenant)
        .await
        .expect("list groups")
        .into_iter()
        .find(|group| group.name == ADMINS_GROUP)
        .expect("the tenant has hatid-admins")
        .id
}

/// The authority `admin` acts with. Only alice is an administrator who acts in these cases, and she
/// is never disabled, so she is at generation 0.
fn authority_of(admin: &UserId) -> AdminAuthority {
    AdminAuthority {
        admin: admin.clone(),
        access_generation: 0,
    }
}

/// The audit event for a change `admin` makes through the store.
fn audit_of(admin: &UserId, action: &str) -> AuditEvent {
    AuditEvent {
        actor: Some(admin.clone()),
        action: action.to_owned(),
        detail: json!({}),
    }
}

/// Disables or enables `user` as `admin`, through the store.
async fn set_enabled(server: &TestServer, admin: &UserId, user: &UserId, enabled: bool) {
    let tenant = server.app_state.tenant.id.clone();
    let action = if enabled {
        "user.enable"
    } else {
        "user.disable"
    };
    server
        .app_state
        .store
        .set_user_enabled_audited(
            &tenant,
            user,
            enabled,
            &authority_of(admin),
            audit_of(admin, action),
        )
        .await
        .expect("change the user's state");
}

/// Adds `user` to `hatid-admins`, or removes it, as `admin`, through the store.
async fn set_admin(server: &TestServer, admin: &UserId, user: &UserId, present: bool) {
    let tenant = server.app_state.tenant.id.clone();
    let group = admins_group(server).await;
    server
        .app_state
        .store
        .set_membership_audited(
            &tenant,
            &group,
            user,
            present,
            &authority_of(admin),
            audit_of(admin, "group.membership"),
        )
        .await
        .expect("change the membership");
}

/// Sets up alice, the first administrator, and returns her ID with a bearer credential for her admin
/// token.
async fn alice_setup(server: &TestServer) -> (UserId, String) {
    let (client, _passkey) = register_admin_with_passkey(server, "alice").await;
    let alice = id_of(server, "alice").await;
    let auth = bearer_header(&token_response(server, &client, ADMIN_REQUEST).await);
    (alice, auth)
}

/// Creates `name` through the admin API, enrolls its passkey, and returns the user and the passkey.
async fn enrolled_user(server: &TestServer, auth: &str, name: &str) -> (UserId, TestPasskey) {
    let id = UserId(Uuid::parse_str(&create_plain_user(server, auth, name).await).expect("a UUID"));
    let passkey = enroll_user_passkey(server, id.clone()).await;
    (id, passkey)
}

/// Alice, plus carol: an enrolled user made an administrator through the store. Returns alice's ID,
/// carol's ID and carol's passkey.
async fn administrator_setup(server: &TestServer) -> (UserId, UserId, TestPasskey) {
    let (alice, alice_auth) = alice_setup(server).await;
    let (carol, passkey) = enrolled_user(server, &alice_auth, "carol").await;
    set_admin(server, &alice, &carol, true).await;
    (alice, carol, passkey)
}

/// Whether the `groups` claim of a userinfo reply names `hatid-admins`.
fn lists_admins_group(reply: &Reply) -> bool {
    reply.body["groups"]
        .as_array()
        .is_some_and(|groups| groups.iter().any(|group| group == ADMINS_GROUP))
}

/// The usernames the tenant holds, as an administrator's user list shows them.
async fn usernames(server: &TestServer) -> Vec<String> {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .list_users(&tenant)
        .await
        .expect("list users")
        .into_iter()
        .map(|user| user.username)
        .collect()
}

/// Posts `pairs` as a form to `/token`.
async fn token_form(server: &TestServer, pairs: &[(&str, &str)]) -> Reply {
    let response = plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form_body(pairs))
        .send()
        .await
        .expect("send /token");
    reply(response).await
}

/// Exchanges `code` at `/token`, as the CLI client.
async fn exchange_code(server: &TestServer, code: &str) -> Reply {
    token_form(
        server,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("client_id", CLI_CLIENT_ID),
            ("code_verifier", VERIFIER),
        ],
    )
    .await
}

/// Exchanges `refresh` at `/token`, as the CLI client.
async fn exchange_refresh(server: &TestServer, refresh: &str) -> Reply {
    token_form(
        server,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", CLI_CLIENT_ID),
        ],
    )
    .await
}

/// Asserts that `reply` is the OAuth refusal `invalid_grant`.
fn assert_invalid_grant(reply: &Reply, what: &str) {
    assert_eq!(
        reply.status,
        StatusCode::BAD_REQUEST,
        "{what}: {}",
        reply.body
    );
    assert_eq!(reply.body["error"], "invalid_grant", "{what}");
}

/// The code `/authorize` sends back for `scope` in `session`, or `None` when the redirect carries
/// none, as it does for a session that is no longer live.
async fn authorization_code_for(
    server: &TestServer,
    session: &reqwest::Client,
    scope: &str,
) -> Option<String> {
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
        .map(str::to_owned)?;
    let redirect = server.base.join(&location).expect("Location is a URL");
    redirect
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
}

/// A user with a live passkey session, an unused authorization code and a refresh token, all issued
/// before the test changes the user's state.
struct LiveCredentials {
    alice: UserId,
    bob: UserId,
    passkey: TestPasskey,
    session: reqwest::Client,
    code: String,
    refresh: String,
}

async fn live_credentials(server: &TestServer) -> LiveCredentials {
    let (alice, alice_auth) = alice_setup(server).await;
    let (bob, mut passkey) = enrolled_user(server, &alice_auth, "bob").await;
    let session = signin(server, &mut passkey).await;
    let tokens = token_response(server, &session, "openid profile offline_access").await;
    let refresh = tokens["refresh_token"]
        .as_str()
        .expect("offline_access returns a refresh token")
        .to_owned();
    let code = authorization_code_for(server, &session, PLAIN_REQUEST)
        .await
        .expect("an enabled user's session gets a code");
    LiveCredentials {
        alice,
        bob,
        passkey,
        session,
        code,
        refresh,
    }
}

/// An enabled administrator's current and legacy tokens work at the admin API and at userinfo. A
/// disabled administrator's tokens of both kinds are refused at both, at once.
async fn disabled_administrator_tokens_are_refused(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, carol, mut passkey) = administrator_setup(&server).await;
    let carol_client = signin(&server, &mut passkey).await;
    let current = bearer_header(&token_response(&server, &carol_client, ADMIN_REQUEST).await);
    let legacy = legacy_bearer(&server, &carol);
    assert_eq!(
        admin_and_userinfo(&server, &current).await,
        (StatusCode::OK, StatusCode::OK),
        "an enabled administrator's token works"
    );
    assert_eq!(
        admin_and_userinfo(&server, &legacy).await,
        (StatusCode::OK, StatusCode::OK),
        "an enabled administrator's legacy token works"
    );

    set_enabled(&server, &alice, &carol, false).await;
    assert_eq!(
        admin_and_userinfo(&server, &current).await,
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
        "a token issued before the disable is refused at once"
    );
    assert_eq!(
        admin_and_userinfo(&server, &legacy).await,
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
        "a legacy token of a disabled administrator is refused at once"
    );

    // The generation alone is not enough: a token that claims the generation the disabled user holds
    // is refused too, because the enabled flag is checked as well.
    let held = generation_of(&server, &carol).await;
    assert_eq!(held, 1, "a disable raises the generation once");
    let at_held = format!(
        "Bearer {}",
        sign_access_token_at_generation(&server, &carol.to_string(), ADMIN_REQUEST, held)
    );
    assert_eq!(
        admin_and_userinfo(&server, &at_held).await,
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
        "a token claiming the disabled user's generation is refused"
    );
}

/// Re-enabling does not revive a token issued before the disable, legacy or current. A sign-in after
/// the re-enable gets a token that works.
async fn reenabling_does_not_revive_tokens_from_before_the_disable(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, carol, mut passkey) = administrator_setup(&server).await;
    let carol_client = signin(&server, &mut passkey).await;
    let before = bearer_header(&token_response(&server, &carol_client, ADMIN_REQUEST).await);
    let legacy = legacy_bearer(&server, &carol);

    set_enabled(&server, &alice, &carol, false).await;
    set_enabled(&server, &alice, &carol, true).await;
    assert_eq!(
        admin_and_userinfo(&server, &before).await,
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
        "a current token from before the disable stays dead after the re-enable"
    );
    assert_eq!(
        admin_and_userinfo(&server, &legacy).await,
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
        "a legacy token from before the disable stays dead after the re-enable"
    );

    let fresh_client = signin(&server, &mut passkey).await;
    let fresh = bearer_header(&token_response(&server, &fresh_client, ADMIN_REQUEST).await);
    assert_eq!(
        admin_and_userinfo(&server, &fresh).await,
        (StatusCode::OK, StatusCode::OK),
        "a sign-in after the re-enable gets a working token"
    );
}

/// A token claiming a generation its user does not hold is refused. The generation the user holds
/// is accepted.
async fn a_token_claiming_a_generation_its_user_does_not_hold_is_refused(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_alice, carol, _passkey) = administrator_setup(&server).await;
    let subject = carol.to_string();
    let held = format!(
        "Bearer {}",
        sign_access_token_at_generation(&server, &subject, ADMIN_REQUEST, 0)
    );
    let ahead = format!(
        "Bearer {}",
        sign_access_token_at_generation(&server, &subject, ADMIN_REQUEST, 1)
    );
    assert_eq!(
        admin_and_userinfo(&server, &held).await,
        (StatusCode::OK, StatusCode::OK),
        "generation 0 is the generation carol holds"
    );
    assert_eq!(
        admin_and_userinfo(&server, &ahead).await,
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
        "generation 1 is not the generation carol holds"
    );
}

/// A disabled user's authorization code and refresh token are refused at `/token`, and its passkey
/// no longer starts a session.
async fn a_disabled_users_code_and_refresh_token_are_refused(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let mut live = live_credentials(&server).await;
    set_enabled(&server, &live.alice, &live.bob, false).await;

    assert_invalid_grant(
        &exchange_code(&server, &live.code).await,
        "a code issued before the disable",
    );
    assert_invalid_grant(
        &exchange_refresh(&server, &live.refresh).await,
        "a refresh token issued before the disable",
    );
    assert!(
        authorization_code_for(&server, &live.session, PLAIN_REQUEST)
            .await
            .is_none(),
        "a session from before the disable gets no code"
    );
    let (session, status, body) =
        signin_attempt(&server, &mut live.passkey, "/", UserHandle::Owner).await;
    assert_ne!(
        status,
        StatusCode::OK,
        "a disabled user's passkey does not sign in: {body}"
    );
    assert!(
        authorization_code_for(&server, &session, PLAIN_REQUEST)
            .await
            .is_none(),
        "a refused sign-in gives no session"
    );
}

/// Re-enabling a user does not revive its code, refresh token or session from before the disable. A
/// new sign-in still works.
async fn reenabling_does_not_revive_a_code_refresh_token_or_session(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let mut live = live_credentials(&server).await;
    set_enabled(&server, &live.alice, &live.bob, false).await;
    set_enabled(&server, &live.alice, &live.bob, true).await;

    assert_invalid_grant(
        &exchange_code(&server, &live.code).await,
        "a code issued before the disable",
    );
    assert_invalid_grant(
        &exchange_refresh(&server, &live.refresh).await,
        "a refresh token issued before the disable",
    );
    assert!(
        authorization_code_for(&server, &live.session, PLAIN_REQUEST)
            .await
            .is_none(),
        "a session from before the disable stays dead"
    );
    let fresh = signin(&server, &mut live.passkey).await;
    assert!(
        authorization_code_for(&server, &fresh, PLAIN_REQUEST)
            .await
            .is_some(),
        "a sign-in after the re-enable gets a code"
    );
}

/// A disabled user's enrollment link and reset link both stop working: each start is refused as
/// gone, and neither is spent.
async fn disabled_users_enrollment_and_reset_links_cannot_complete(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, alice_auth) = alice_setup(&server).await;
    let created = create_user(&server, &alice_auth, json!({"username": "carol"})).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let carol = UserId(
        serde_json::from_value(created.body["user"]["id"].clone()).expect("carol's user ID"),
    );
    let enrollment = created.body["enrollment_url"]
        .as_str()
        .expect("the response carries enrollment_url")
        .to_owned();
    let (dave, _passkey) = enrolled_user(&server, &alice_auth, "dave").await;
    let reset = admin_reset(&server, &alice_auth, &dave.to_string()).await;
    assert_eq!(reset.status, StatusCode::CREATED, "{}", reset.body);
    let reset_link = reset.body["reset_url"]
        .as_str()
        .expect("the response carries reset_url")
        .to_owned();

    set_enabled(&server, &alice, &carol, false).await;
    set_enabled(&server, &alice, &dave, false).await;

    let (status, body) = post_json(
        &plain_client(),
        &server,
        "/enroll/passkey/start",
        json!({ "token": reset_token(&enrollment) }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::GONE,
        "a disabled user's enrollment link: {body}"
    );
    let (status, body) = post_json(
        &plain_client(),
        &server,
        "/reset/passkey/start",
        json!({ "token": reset_token(&reset_link) }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::GONE,
        "a disabled user's reset link: {body}"
    );
}

/// An administrator removed from `hatid-admins` cannot mutate, and her token's administrator
/// status follows the store, not the token. Her userinfo still answers, because she is an enabled
/// user.
async fn a_demoted_administrators_token_cannot_mutate(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, carol, mut passkey) = administrator_setup(&server).await;
    let carol_client = signin(&server, &mut passkey).await;
    let carol_auth = bearer_header(&token_response(&server, &carol_client, ADMIN_REQUEST).await);

    set_admin(&server, &alice, &carol, false).await;
    let created = create_user(&server, &carol_auth, json!({"username": "dave"})).await;
    assert_eq!(created.status, StatusCode::FORBIDDEN, "{}", created.body);
    assert_eq!(
        admin_and_userinfo(&server, &carol_auth).await,
        (StatusCode::FORBIDDEN, StatusCode::OK),
        "a demoted administrator's token is no longer an admin token"
    );
    assert!(
        !usernames(&server).await.contains(&"dave".to_owned()),
        "a refused create writes nothing"
    );
}

/// Userinfo's `groups` claim reads current membership, so it follows a membership change that happens
/// after the token was issued.
async fn userinfo_groups_follow_current_membership(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, carol, mut passkey) = administrator_setup(&server).await;
    let carol_client = signin(&server, &mut passkey).await;
    let carol_auth = bearer_header(&token_response(&server, &carol_client, ADMIN_REQUEST).await);
    let before = userinfo(&server, &carol_auth).await;
    assert_eq!(before.status, StatusCode::OK, "{}", before.body);
    assert!(
        lists_admins_group(&before),
        "carol is in hatid-admins: {}",
        before.body
    );

    set_admin(&server, &alice, &carol, false).await;
    let after = userinfo(&server, &carol_auth).await;
    assert_eq!(after.status, StatusCode::OK, "{}", after.body);
    assert!(
        !lists_admins_group(&after),
        "userinfo reads the membership as it is now: {}",
        after.body
    );
}

/// The claims of the ID token in a token response. The test has just received the token from the
/// server, so the payload is read without verifying the signature again.
fn id_token_claims(tokens: &Value) -> Value {
    let token = tokens["id_token"]
        .as_str()
        .expect("the response carries an id_token");
    let payload = token.split('.').nth(1).expect("a JWT has a payload");
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .expect("the payload is base64url");
    serde_json::from_slice(&bytes).expect("the payload is JSON")
}

/// Whether the `groups` claim of a token response's ID token names `hatid-admins`.
fn id_token_lists_admins(tokens: &Value) -> bool {
    id_token_claims(tokens)["groups"]
        .as_array()
        .is_some_and(|groups| groups.iter().any(|group| group == ADMINS_GROUP))
}

/// The ID token from a fresh sign-in and from a refresh grant carry the groups the user holds when
/// the token is issued. A membership change therefore shows on the next sign-in and the next
/// refresh, and not before.
async fn fresh_id_tokens_and_refreshes_carry_the_current_groups(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, carol, mut passkey) = administrator_setup(&server).await;
    let scope = "openid profile groups offline_access hatid:admin";
    let carol_client = signin(&server, &mut passkey).await;
    let first = token_response(&server, &carol_client, scope).await;
    assert!(
        id_token_lists_admins(&first),
        "carol is in hatid-admins at her first sign-in: {}",
        id_token_claims(&first)
    );
    let refresh = first["refresh_token"]
        .as_str()
        .expect("offline_access gives a refresh token")
        .to_owned();

    set_admin(&server, &alice, &carol, false).await;

    let refreshed = exchange_refresh(&server, &refresh).await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
    assert!(
        !id_token_lists_admins(&refreshed.body),
        "a refresh after the removal carries the current groups: {}",
        id_token_claims(&refreshed.body)
    );

    let fresh_client = signin(&server, &mut passkey).await;
    let fresh = token_response(&server, &fresh_client, scope).await;
    let claims = id_token_claims(&fresh);
    assert!(
        !id_token_lists_admins(&fresh),
        "a sign-in after the removal carries the current groups: {claims}"
    );
    assert_eq!(claims["sub"], json!(carol.to_string()));
    assert_eq!(claims["aud"], json!(CLI_CLIENT_ID));

    set_admin(&server, &alice, &carol, true).await;
    let readded_client = signin(&server, &mut passkey).await;
    let readded = token_response(&server, &readded_client, scope).await;
    assert!(
        id_token_lists_admins(&readded),
        "a sign-in after the re-add carries hatid-admins: {}",
        id_token_claims(&readded)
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
    disabled_administrator_tokens_are_refused,
    reenabling_does_not_revive_tokens_from_before_the_disable,
    a_token_claiming_a_generation_its_user_does_not_hold_is_refused,
    a_disabled_users_code_and_refresh_token_are_refused,
    reenabling_does_not_revive_a_code_refresh_token_or_session,
    disabled_users_enrollment_and_reset_links_cannot_complete,
    a_demoted_administrators_token_cannot_mutate,
    userinfo_groups_follow_current_membership,
    fresh_id_tokens_and_refreshes_carry_the_current_groups,
    user_lifecycle_routes_refuse_non_administrators,
    a_disabled_administrator_cannot_use_the_lifecycle_routes,
    user_show_reports_the_user_state,
    user_update_clears_and_keeps_fields_by_their_presence,
    user_update_refuses_blank_and_invalid_values,
    user_update_refuses_a_taken_username,
    user_update_of_an_unknown_user_is_not_found,
    disable_and_enable_report_the_state_and_are_idempotent,
    the_last_usable_administrator_cannot_be_disabled_or_deleted,
    deleting_a_user_removes_it_and_keeps_the_audit_trail,
    a_reenabled_user_keeps_no_token_from_before_the_disable_over_http,
    lifecycle_changes_are_audited_once_and_never_carry_an_email,
    typed_client_drives_the_user_lifecycle,
);

/// The user route for `id`, with an optional action segment such as `disable`.
fn user_path(id: &UserId, action: Option<&str>) -> String {
    match action {
        Some(action) => format!("/api/v1/users/{id}/{action}"),
        None => format!("/api/v1/users/{id}"),
    }
}

/// The stored row of `id`, read through the store.
async fn stored_user(server: &TestServer, id: &UserId) -> hatid_server::store::UserRow {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .get_user(&tenant, id)
        .await
        .expect("read the user")
        .expect("the user exists")
}

/// The audit events named `action` that the server holds for its tenant, oldest first.
async fn events_named(server: &TestServer, action: &str) -> Vec<AuditRow> {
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

/// A non-administrator, enrolled and signed in, with a bearer credential that carries no admin scope.
async fn plain_member_auth(server: &TestServer, alice_auth: &str, name: &str) -> (UserId, String) {
    let (user, mut passkey) = enrolled_user(server, alice_auth, name).await;
    let client = signin(server, &mut passkey).await;
    let auth = bearer_header(&token_response(server, &client, PLAIN_REQUEST).await);
    (user, auth)
}

async fn user_lifecycle_routes_refuse_non_administrators(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, alice_auth) = alice_setup(&server).await;
    let (_bob, bob_auth) = plain_member_auth(&server, &alice_auth, "bob").await;
    let (carol, _passkey) = enrolled_user(&server, &alice_auth, "carol").await;
    let before = stored_user(&server, &carol).await;

    let attempts = [
        (Method::GET, user_path(&carol, None), None),
        (
            Method::PATCH,
            user_path(&carol, None),
            Some(json!({"display_name": "Hacked"})),
        ),
        (Method::POST, user_path(&carol, Some("disable")), None),
        (Method::POST, user_path(&carol, Some("enable")), None),
        (Method::DELETE, user_path(&carol, None), None),
    ];
    for (method, path, body) in attempts {
        let label = format!("{method} {path}");
        let reply = api(&server, method, &path, Some(&bob_auth), body).await;
        assert_eq!(
            reply.status,
            StatusCode::FORBIDDEN,
            "{label}: {}",
            reply.body
        );
    }
    assert_eq!(
        stored_user(&server, &carol).await,
        before,
        "a refused non-administrator changes nothing"
    );
    assert_eq!(events_named(&server, "user.update").await.len(), 0);
    assert_eq!(events_named(&server, "user.disable").await.len(), 0);
    assert_eq!(events_named(&server, "user.delete").await.len(), 0);
    let _ = alice;
}

async fn a_disabled_administrator_cannot_use_the_lifecycle_routes(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, alice_auth) = alice_setup(&server).await;
    let (carol, mut passkey) = enrolled_user(&server, &alice_auth, "carol").await;
    set_admin(&server, &alice, &carol, true).await;
    let carol_client = signin(&server, &mut passkey).await;
    let carol_auth = bearer_header(&token_response(&server, &carol_client, ADMIN_REQUEST).await);
    let (dave, _passkey) = enrolled_user(&server, &alice_auth, "dave").await;

    let disabled = api(
        &server,
        Method::POST,
        &user_path(&carol, Some("disable")),
        Some(&alice_auth),
        None,
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);

    let attempts = [
        (
            Method::PATCH,
            user_path(&dave, None),
            Some(json!({"display_name": "Changed"})),
        ),
        (Method::POST, user_path(&dave, Some("disable")), None),
        (Method::DELETE, user_path(&dave, None), None),
    ];
    for (method, path, body) in attempts {
        let label = format!("{method} {path}");
        let reply = api(&server, method, &path, Some(&carol_auth), body).await;
        assert_eq!(
            reply.status,
            StatusCode::UNAUTHORIZED,
            "{label}: {}",
            reply.body
        );
    }
    assert!(
        stored_user(&server, &dave).await.enabled,
        "dave is still enabled"
    );
    assert_eq!(stored_user(&server, &dave).await.display_name, None);
    assert_eq!(events_named(&server, "user.delete").await.len(), 0);
}

async fn user_show_reports_the_user_state(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_alice, auth) = alice_setup(&server).await;
    let created = create_user(
        &server,
        &auth,
        json!({"username": "carol", "email": "carol@example.test", "display_name": "Carol"}),
    )
    .await;
    let carol = UserId(
        Uuid::parse_str(created.body["user"]["id"].as_str().expect("an ID")).expect("a UUID"),
    );

    let shown = api(
        &server,
        Method::GET,
        &user_path(&carol, None),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(shown.status, StatusCode::OK, "{}", shown.body);
    assert_eq!(shown.body["username"], "carol");
    assert_eq!(shown.body["email"], "carol@example.test");
    assert_eq!(
        shown.body["email_verified"], true,
        "an administrator's address is verified"
    );
    assert_eq!(shown.body["display_name"], "Carol");
    assert_eq!(shown.body["enabled"], true, "a new user is enabled");
    assert_eq!(shown.body["is_admin"], false);

    let malformed = api(
        &server,
        Method::GET,
        "/api/v1/users/not-a-uuid",
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(
        malformed.status,
        StatusCode::BAD_REQUEST,
        "{}",
        malformed.body
    );

    let unknown = api(
        &server,
        Method::GET,
        &user_path(&UserId(Uuid::new_v4()), None),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.body);
}

#[expect(
    clippy::too_many_lines,
    reason = "one walk through each field rule, in order"
)]
async fn user_update_clears_and_keeps_fields_by_their_presence(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_alice, auth) = alice_setup(&server).await;
    let created = create_user(
        &server,
        &auth,
        json!({"username": "carol", "email": "carol@example.test", "display_name": "Carol"}),
    )
    .await;
    let carol = UserId(
        Uuid::parse_str(created.body["user"]["id"].as_str().expect("an ID")).expect("a UUID"),
    );
    let path = user_path(&carol, None);

    // An omitted field is kept.
    let renamed = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"username": "carol2"})),
    )
    .await;
    assert_eq!(renamed.status, StatusCode::OK, "{}", renamed.body);
    assert_eq!(renamed.body["username"], "carol2");
    assert_eq!(
        renamed.body["email"], "carol@example.test",
        "an omitted email is kept"
    );
    assert_eq!(
        renamed.body["display_name"], "Carol",
        "an omitted display name is kept"
    );

    // A null clears a field.
    let cleared_name = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"display_name": null})),
    )
    .await;
    assert_eq!(cleared_name.status, StatusCode::OK, "{}", cleared_name.body);
    assert!(
        cleared_name.body["display_name"].is_null(),
        "null clears the display name"
    );
    assert_eq!(cleared_name.body["email"], "carol@example.test");

    // A new address is verified by default.
    let new_address = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"email": "new@example.test"})),
    )
    .await;
    assert_eq!(new_address.status, StatusCode::OK, "{}", new_address.body);
    assert_eq!(new_address.body["email"], "new@example.test");
    assert_eq!(
        new_address.body["email_verified"], true,
        "a new address is verified by default"
    );

    // An explicit false unverifies an unchanged address.
    let unverified = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"email_verified": false})),
    )
    .await;
    assert_eq!(unverified.status, StatusCode::OK, "{}", unverified.body);
    assert_eq!(unverified.body["email"], "new@example.test");
    assert_eq!(unverified.body["email_verified"], false);

    // Verifying needs an address: a null clears it and clears verification with it.
    let cleared_email = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"email": null})),
    )
    .await;
    assert_eq!(
        cleared_email.status,
        StatusCode::OK,
        "{}",
        cleared_email.body
    );
    assert!(
        cleared_email.body["email"].is_null(),
        "null clears the address"
    );
    assert_eq!(cleared_email.body["email_verified"], false);

    let verified_without_address = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"email_verified": true})),
    )
    .await;
    assert_eq!(
        verified_without_address.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        verified_without_address.body
    );
    assert_eq!(verified_without_address.body["error"], "validation");

    let back = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"email": "back@example.test", "email_verified": true})),
    )
    .await;
    assert_eq!(back.status, StatusCode::OK, "{}", back.body);
    assert_eq!(back.body["email_verified"], true);

    let empty = api(&server, Method::PATCH, &path, Some(&auth), Some(json!({}))).await;
    assert_eq!(
        empty.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "an update that names no field: {}",
        empty.body
    );

    let stored = stored_user(&server, &carol).await;
    assert_eq!(stored.username, "carol2");
    assert_eq!(stored.email.as_deref(), Some("back@example.test"));
    assert!(stored.email_verified);
    assert_eq!(stored.display_name, None);
}

async fn user_update_refuses_blank_and_invalid_values(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_alice, auth) = alice_setup(&server).await;
    let created = create_user(
        &server,
        &auth,
        json!({"username": "carol", "email": "carol@example.test", "display_name": "Carol"}),
    )
    .await;
    let carol = UserId(
        Uuid::parse_str(created.body["user"]["id"].as_str().expect("an ID")).expect("a UUID"),
    );
    let path = user_path(&carol, None);
    let before = stored_user(&server, &carol).await;

    let refused_422 = [
        json!({"email": "   "}),
        json!({"email": ""}),
        json!({"display_name": "  "}),
        json!({"display_name": ""}),
        json!({"username": ""}),
        json!({"username": "Bad Name"}),
        json!({"username": "a".repeat(65)}),
    ];
    for body in refused_422 {
        let label = body.to_string();
        let reply = api(&server, Method::PATCH, &path, Some(&auth), Some(body)).await;
        assert_eq!(
            reply.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{label}: {}",
            reply.body
        );
    }
    // A null username cannot clear the name, a null verification flag is not read as omitted, and an
    // unknown field is refused. All three are bad requests.
    for body in [
        json!({"username": null}),
        json!({"email_verified": null}),
        json!({"role": "admin"}),
    ] {
        let label = body.to_string();
        let reply = api(&server, Method::PATCH, &path, Some(&auth), Some(body)).await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{label}: {}",
            reply.body
        );
    }
    assert_eq!(
        stored_user(&server, &carol).await,
        before,
        "a refused update changes nothing"
    );
}

async fn user_update_of_an_unknown_user_is_not_found(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, auth) = alice_setup(&server).await;
    let missing = UserId(Uuid::new_v4());
    let alice_before = stored_user(&server, &alice).await;

    let patched = api(
        &server,
        Method::PATCH,
        &user_path(&missing, None),
        Some(&auth),
        Some(json!({"display_name": "Ghost"})),
    )
    .await;
    assert_eq!(patched.status, StatusCode::NOT_FOUND, "{}", patched.body);
    assert_eq!(patched.body["error"], "not_found");
    assert!(
        events_named(&server, "user.update").await.is_empty(),
        "a refused change writes no event"
    );
    assert_eq!(
        stored_user(&server, &alice).await,
        alice_before,
        "alice is unchanged"
    );
}

async fn user_update_refuses_a_taken_username(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_alice, auth) = alice_setup(&server).await;
    let carol =
        UserId(Uuid::parse_str(&create_plain_user(&server, &auth, "carol").await).expect("a UUID"));
    let dave =
        UserId(Uuid::parse_str(&create_plain_user(&server, &auth, "dave").await).expect("a UUID"));

    let to_dave = api(
        &server,
        Method::PATCH,
        &user_path(&carol, None),
        Some(&auth),
        Some(json!({"username": "dave"})),
    )
    .await;
    assert_eq!(to_dave.status, StatusCode::CONFLICT, "{}", to_dave.body);
    assert_eq!(to_dave.body["error"], "conflict");

    let to_alice = api(
        &server,
        Method::PATCH,
        &user_path(&carol, None),
        Some(&auth),
        Some(json!({"username": "alice"})),
    )
    .await;
    assert_eq!(to_alice.status, StatusCode::CONFLICT, "{}", to_alice.body);

    let own = api(
        &server,
        Method::PATCH,
        &user_path(&carol, None),
        Some(&auth),
        Some(json!({"username": "carol"})),
    )
    .await;
    assert_eq!(
        own.status,
        StatusCode::OK,
        "keeping one's own name is no clash: {}",
        own.body
    );

    assert_eq!(stored_user(&server, &carol).await.username, "carol");
    assert_eq!(stored_user(&server, &dave).await.username, "dave");
}

async fn disable_and_enable_report_the_state_and_are_idempotent(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_alice, auth) = alice_setup(&server).await;
    let carol =
        UserId(Uuid::parse_str(&create_plain_user(&server, &auth, "carol").await).expect("a UUID"));

    for expected in [StatusCode::OK, StatusCode::OK] {
        let reply = api(
            &server,
            Method::POST,
            &user_path(&carol, Some("disable")),
            Some(&auth),
            None,
        )
        .await;
        assert_eq!(reply.status, expected, "{}", reply.body);
        assert_eq!(reply.body["enabled"], false);
    }
    let listed = api(&server, Method::GET, "/api/v1/users", Some(&auth), None).await;
    let carol_row = listed
        .body
        .as_array()
        .expect("a list")
        .iter()
        .find(|user| user["username"] == "carol")
        .expect("carol is listed")
        .clone();
    assert_eq!(
        carol_row["enabled"], false,
        "the list reports the disabled state"
    );

    for _ in 0..2 {
        let reply = api(
            &server,
            Method::POST,
            &user_path(&carol, Some("enable")),
            Some(&auth),
            None,
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        assert_eq!(reply.body["enabled"], true);
    }

    let unknown = api(
        &server,
        Method::POST,
        &user_path(&UserId(Uuid::new_v4()), Some("disable")),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND, "{}", unknown.body);
    let malformed = api(
        &server,
        Method::POST,
        "/api/v1/users/not-a-uuid/enable",
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(
        malformed.status,
        StatusCode::BAD_REQUEST,
        "{}",
        malformed.body
    );

    assert_eq!(
        events_named(&server, "user.disable").await.len(),
        1,
        "a repeated disable writes no event"
    );
    assert_eq!(
        events_named(&server, "user.enable").await.len(),
        1,
        "a repeated enable writes no event"
    );
}

async fn the_last_usable_administrator_cannot_be_disabled_or_deleted(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, auth) = alice_setup(&server).await;

    let disable = api(
        &server,
        Method::POST,
        &user_path(&alice, Some("disable")),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(disable.status, StatusCode::CONFLICT, "{}", disable.body);
    assert_eq!(disable.body["error"], "conflict");

    let delete = api(
        &server,
        Method::DELETE,
        &user_path(&alice, None),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(delete.status, StatusCode::CONFLICT, "{}", delete.body);

    let whoami = api(&server, Method::GET, "/api/v1/whoami", Some(&auth), None).await;
    assert_eq!(
        whoami.status,
        StatusCode::OK,
        "the refused change leaves alice an administrator: {}",
        whoami.body
    );
    assert!(stored_user(&server, &alice).await.enabled);
    assert_eq!(events_named(&server, "user.disable").await.len(), 0);
    assert_eq!(events_named(&server, "user.delete").await.len(), 0);
}

async fn deleting_a_user_removes_it_and_keeps_the_audit_trail(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, auth) = alice_setup(&server).await;
    let carol =
        UserId(Uuid::parse_str(&create_plain_user(&server, &auth, "carol").await).expect("a UUID"));

    let deleted = api(
        &server,
        Method::DELETE,
        &user_path(&carol, None),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.body);

    let shown = api(
        &server,
        Method::GET,
        &user_path(&carol, None),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(shown.status, StatusCode::NOT_FOUND, "{}", shown.body);
    let again = api(
        &server,
        Method::DELETE,
        &user_path(&carol, None),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.body);
    let listed = api(&server, Method::GET, "/api/v1/users", Some(&auth), None).await;
    assert!(
        listed
            .body
            .as_array()
            .expect("a list")
            .iter()
            .all(|user| user["username"] != "carol"),
        "carol is no longer listed"
    );

    let created = user_create_events(&server).await;
    assert!(
        created
            .iter()
            .any(|event| event.actor.as_ref() == Some(&alice)
                && event.detail["user_id"] == carol.to_string()),
        "the creation event, naming alice as its actor, is kept after the delete"
    );
    let removals = events_named(&server, "user.delete").await;
    assert_eq!(removals.len(), 1, "one delete event");
    assert_eq!(removals[0].actor.as_ref(), Some(&alice));
}

async fn a_reenabled_user_keeps_no_token_from_before_the_disable_over_http(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, alice_auth) = alice_setup(&server).await;
    let (carol, mut passkey) = enrolled_user(&server, &alice_auth, "carol").await;
    set_admin(&server, &alice, &carol, true).await;
    let carol_client = signin(&server, &mut passkey).await;
    let before = bearer_header(&token_response(&server, &carol_client, ADMIN_REQUEST).await);
    let whoami = || api(&server, Method::GET, "/api/v1/whoami", Some(&before), None);
    assert_eq!(
        whoami().await.status,
        StatusCode::OK,
        "the token works before the disable"
    );

    let disabled = api(
        &server,
        Method::POST,
        &user_path(&carol, Some("disable")),
        Some(&alice_auth),
        None,
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.body);
    assert_eq!(
        whoami().await.status,
        StatusCode::UNAUTHORIZED,
        "refused while disabled"
    );

    let enabled = api(
        &server,
        Method::POST,
        &user_path(&carol, Some("enable")),
        Some(&alice_auth),
        None,
    )
    .await;
    assert_eq!(enabled.status, StatusCode::OK, "{}", enabled.body);
    assert_eq!(
        whoami().await.status,
        StatusCode::UNAUTHORIZED,
        "the old token is not revived by a re-enable"
    );

    let fresh_client = signin(&server, &mut passkey).await;
    let fresh = bearer_header(&token_response(&server, &fresh_client, ADMIN_REQUEST).await);
    let fresh_whoami = api(&server, Method::GET, "/api/v1/whoami", Some(&fresh), None).await;
    assert_eq!(
        fresh_whoami.status,
        StatusCode::OK,
        "a sign-in after the re-enable works: {}",
        fresh_whoami.body
    );
}

async fn lifecycle_changes_are_audited_once_and_never_carry_an_email(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_alice, auth) = alice_setup(&server).await;
    let created = create_user(
        &server,
        &auth,
        json!({"username": "carol", "email": "carol@example.test"}),
    )
    .await;
    let carol = UserId(
        Uuid::parse_str(created.body["user"]["id"].as_str().expect("an ID")).expect("a UUID"),
    );
    let patch = json!({"email": "new@example.test", "display_name": "Carol"});

    for _ in 0..2 {
        let reply = api(
            &server,
            Method::PATCH,
            &user_path(&carol, None),
            Some(&auth),
            Some(patch.clone()),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    }
    let updates = events_named(&server, "user.update").await;
    assert_eq!(
        updates.len(),
        1,
        "the first change is audited and the repeat is a no-op"
    );
    let detail = updates[0].detail.to_string();
    assert!(
        detail.contains("email") && detail.contains("display_name"),
        "the changed fields are named: {detail}"
    );
    assert!(
        !detail.contains("new@example.test") && !detail.contains("carol@example.test"),
        "no address in the audit: {detail}"
    );

    for _ in 0..2 {
        let reply = api(
            &server,
            Method::POST,
            &user_path(&carol, Some("disable")),
            Some(&auth),
            None,
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    }
    assert_eq!(events_named(&server, "user.disable").await.len(), 1);
}

/// The typed admin client drives the same user lifecycle as the HTTP routes: omitted and null fields,
/// verification, username clashes, disable and enable, delete, and the last-administrator refusal.
async fn typed_client_drives_the_user_lifecycle(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, alice_auth) = alice_setup(&server).await;
    let token = alice_auth.trim_start_matches("Bearer ").to_owned();
    let client = hatid::client::AdminClient::new(server.base.clone(), token);

    let created = client
        .create_user(&CreateUserRequest {
            username: "carol".to_owned(),
            email: Some("carol@example.test".to_owned()),
            display_name: Some("Carol".to_owned()),
        })
        .await
        .expect("create carol");
    let carol = created.user.id.clone();

    let shown = client.show_user(&carol).await.expect("show carol");
    assert!(shown.enabled, "a new user is enabled");
    assert!(
        shown.email_verified,
        "an administrator's address is verified"
    );

    // An omitted field is kept, and a null clears a field.
    let cleared = client
        .update_user(
            &carol,
            &UpdateUserRequest {
                display_name: Some(None),
                ..UpdateUserRequest::default()
            },
        )
        .await
        .expect("clear the display name");
    assert_eq!(cleared.display_name, None);
    assert_eq!(cleared.email.as_deref(), Some("carol@example.test"));

    let no_address = client
        .update_user(
            &carol,
            &UpdateUserRequest {
                email: Some(None),
                ..UpdateUserRequest::default()
            },
        )
        .await
        .expect("clear the address");
    assert_eq!(no_address.email, None);
    assert!(
        !no_address.email_verified,
        "clearing the address clears verification"
    );

    let verified_nothing = client
        .update_user(
            &carol,
            &UpdateUserRequest {
                email_verified: Some(true),
                ..UpdateUserRequest::default()
            },
        )
        .await;
    assert!(
        matches!(verified_nothing, Err(ClientError::Api { status: 422, .. })),
        "verifying without an address is a 422: {verified_nothing:?}"
    );

    let taken_name = client
        .update_user(
            &carol,
            &UpdateUserRequest {
                username: Some("alice".to_owned()),
                ..UpdateUserRequest::default()
            },
        )
        .await;
    assert!(
        matches!(taken_name, Err(ClientError::Api { status: 409, .. })),
        "a taken username is a 409: {taken_name:?}"
    );

    let disabled = client.disable_user(&carol).await.expect("disable carol");
    assert!(!disabled.enabled);
    let listed = client.list_users().await.expect("list users");
    assert!(
        listed.iter().any(|user| user.id == carol && !user.enabled),
        "the list reports carol as disabled"
    );
    let enabled = client.enable_user(&carol).await.expect("enable carol");
    assert!(enabled.enabled);

    let last_admin = client.delete_user(&alice).await;
    assert!(
        matches!(last_admin, Err(ClientError::Api { status: 409, .. })),
        "the last usable administrator cannot be deleted: {last_admin:?}"
    );

    client.delete_user(&carol).await.expect("delete carol");
    let gone = client.show_user(&carol).await;
    assert!(
        matches!(gone, Err(ClientError::Api { status: 404, .. })),
        "a deleted user is not found: {gone:?}"
    );
}
