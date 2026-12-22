//! Live lifecycle checks for `POST /introspect`, one case per lifecycle row of the #24 plan. Each case
//! proves a token usable through `/token`, `/userinfo` or the admin API, applies one lifecycle change, and
//! then asks the introspection endpoint about that token and compares the answer with the online decision.
//! Only the public HTTP surface and existing store and test-support setup calls are used. Every case runs on
//! SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set. No token, secret or identifier appears in
//! an assertion or a failure message: each failure names a fixed label and, for a status, the status code.

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::*;
use hatid::{ADMINS_GROUP, CLI_CLIENT_ID, UserId};
use hatid_server::store::{
    ClientRow, DeviceDecision, DeviceDecisionOutcome, NewUser, SecretHash, SessionRow,
    device_code_hash,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

/// The registered redirect of the human and device-independent test application.
const APP_REDIRECT: &str = "https://app.example.test/callback";
/// The loopback redirect the CLI registers. Any port matches.
const CLI_REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const APP_SCOPE: &str = "openid profile offline_access";
const APP_SCOPES: [&str; 3] = ["openid", "profile", "offline_access"];
const ADMIN_REQUEST: &str = "openid profile groups hatid:admin";
const SERVICE_SCOPES: [&str; 2] = ["api:read", "api:write"];
const DEVICE_CLIENT: &str = "lifecycle-device";
const DEVICE_SECRET: &str = "synthetic-device-secret";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// A confidential client and its secret, as the test holds them.
struct App {
    id: String,
    secret: String,
}

/// A response from an endpoint, reduced to what the checks read.
struct Reply {
    status: StatusCode,
    www_authenticate: Option<String>,
    body: Value,
}

async fn reply(response: reqwest::Response) -> Reply {
    let status = response.status();
    let www_authenticate = response
        .headers()
        .get(WWW_AUTHENTICATE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Reply {
        status,
        www_authenticate,
        body,
    }
}

fn expect_status(reply: &Reply, expected: StatusCode, what: &str) {
    assert!(
        reply.status == expected,
        "{what}: expected {expected}, got {}",
        reply.status
    );
}

fn form_body(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    serializer.finish()
}

async fn post_form(
    server: &TestServer,
    path: &str,
    authorization: Option<&str>,
    pairs: &[(&str, &str)],
) -> Reply {
    let mut request = plain_client()
        .post(server.base.join(path).expect("endpoint path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form_body(pairs));
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    reply(request.send().await.expect("send the form")).await
}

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

fn basic(app: &App) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", app.id, app.secret))
    )
}

fn text_field(value: &Value, field: &str) -> String {
    value[field]
        .as_str()
        .expect("the response carries a string field")
        .to_owned()
}

/// The claims of an access token, verified against the published JWKS for `audience`.
async fn verified_claims(server: &TestServer, token: &str, audience: &str) -> Value {
    let jwks = plain_client()
        .get(server.base.join("/jwks").expect("jwks path"))
        .send()
        .await
        .expect("request the JWKS")
        .json::<Value>()
        .await
        .expect("JWKS JSON");
    let kid = jsonwebtoken::decode_header(token)
        .expect("the token has a header")
        .kid
        .expect("the token names its key");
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
    validation.set_audience(&[audience]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    jsonwebtoken::decode::<Value>(token, &decoding, &validation)
        .expect("the token verifies against the JWKS")
        .claims
}

/// The public session ID an access token names in `sid`.
async fn session_of(server: &TestServer, access: &str, audience: &str) -> String {
    text_field(&verified_claims(server, access, audience).await, "sid")
}

// ---- introspection and the online comparisons -----------------------------------------------------------

async fn introspect(server: &TestServer, caller: &App, token: &str) -> Reply {
    post_form(
        server,
        "/introspect",
        Some(&basic(caller)),
        &[("token", token)],
    )
    .await
}

/// Asks as `caller` about `token`, and asserts the answer is an active response.
async fn expect_active(server: &TestServer, caller: &App, token: &str, what: &str) {
    let answer = introspect(server, caller, token).await;
    expect_status(&answer, StatusCode::OK, what);
    assert!(
        answer.body["active"].as_bool() == Some(true),
        "{what}: active"
    );
}

/// Asks as `caller` about `token`, and asserts the answer is exactly the inactive response.
async fn expect_inactive(server: &TestServer, caller: &App, token: &str, what: &str) {
    let answer = introspect(server, caller, token).await;
    expect_status(&answer, StatusCode::OK, what);
    assert!(
        answer.body == json!({"active": false}),
        "{what}: the answer is exactly inactive"
    );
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

/// Exchanges a refresh token for `app`, which authenticates with its secret.
async fn refresh_with(server: &TestServer, app: &App, refresh: &str) -> Reply {
    post_form(
        server,
        "/token",
        Some(&basic(app)),
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await
}

/// Revokes `token` as `app`, which authenticates with its secret.
async fn revoke_with(server: &TestServer, app: &App, token: &str) -> Reply {
    post_form(server, "/revoke", Some(&basic(app)), &[("token", token)]).await
}

// ---- setup through the admin API and the sign-in flows -------------------------------------------------

/// The administrator's bearer, from a token response for the CLI client.
async fn admin_bearer(server: &TestServer, admin: &reqwest::Client) -> String {
    let tokens = tokens_for(server, admin, None, CLI_REDIRECT, ADMIN_REQUEST).await;
    format!("Bearer {}", text_field(&tokens, "access_token"))
}

/// Runs `/authorize` as `browser` and returns the code from the redirect.
async fn authorization_code(
    server: &TestServer,
    browser: &reqwest::Client,
    client_id: &str,
    redirect: &str,
    scope: &str,
) -> String {
    let mut target = server.base.join("authorize").expect("authorize path");
    target.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("scope", scope),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let response = browser.get(target).send().await.expect("send /authorize");
    assert!(
        response.status() == StatusCode::FOUND,
        "the authorize request redirects"
    );
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .expect("the authorize redirect names a location");
    let redirected = server.base.join(&location).expect("Location is a URL");
    redirected
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .expect("the authorize redirect carries a code")
}

/// Signs `browser` in through `/authorize` and redeems the code at `/token`. `app` is `None` for the public
/// CLI client, which sends its identifier and no secret.
async fn tokens_for(
    server: &TestServer,
    browser: &reqwest::Client,
    app: Option<&App>,
    redirect: &str,
    scope: &str,
) -> Value {
    let client_id = app.map_or(CLI_CLIENT_ID, |app| app.id.as_str());
    let code = authorization_code(server, browser, client_id, redirect, scope).await;
    let mut pairs = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", redirect),
        ("code_verifier", VERIFIER),
    ];
    let authorization = app.map(basic);
    if app.is_none() {
        pairs.push(("client_id", CLI_CLIENT_ID));
    }
    let issued = post_form(server, "/token", authorization.as_deref(), &pairs).await;
    expect_status(
        &issued,
        StatusCode::OK,
        "the authorization code is redeemed",
    );
    issued.body
}

fn app_from(reply: &Reply) -> App {
    App {
        id: text_field(&reply.body["client"], "id"),
        secret: text_field(&reply.body, "client_secret"),
    }
}

/// A confidential human application that may use the code and refresh grants with `scopes`.
async fn create_app(server: &TestServer, ops: &str, scopes: &[&str]) -> App {
    let reply = api(
        server,
        Method::POST,
        "/api/v1/clients",
        Some(ops),
        Some(json!({
            "name": "Lifecycle app",
            "client_type": "confidential",
            "redirect_uris": [APP_REDIRECT],
            "grant_types": ["authorization_code", "refresh_token"],
            "scopes": scopes,
            "skip_consent": true,
        })),
    )
    .await;
    expect_status(&reply, StatusCode::CREATED, "the app registration");
    app_from(&reply)
}

/// A confidential resource that accepts service tokens and issues none.
async fn create_resource(server: &TestServer, ops: &str, name: &str) -> App {
    let reply = api(
        server,
        Method::POST,
        "/api/v1/clients",
        Some(ops),
        Some(json!({
            "name": name,
            "client_type": "confidential",
            "redirect_uris": [],
            "grant_types": [],
            "scopes": [],
            "skip_consent": false,
        })),
    )
    .await;
    expect_status(&reply, StatusCode::CREATED, "the resource registration");
    app_from(&reply)
}

/// A confidential machine client that may issue `scopes` for the resource `target`.
async fn create_machine(
    server: &TestServer,
    ops: &str,
    name: &str,
    target: &App,
    scopes: &[&str],
) -> App {
    let reply = api(
        server,
        Method::POST,
        "/api/v1/clients",
        Some(ops),
        Some(json!({
            "name": name,
            "client_type": "confidential",
            "redirect_uris": [],
            "grant_types": ["client_credentials"],
            "scopes": scopes,
            "skip_consent": false,
            "target_client_id": target.id,
        })),
    )
    .await;
    expect_status(&reply, StatusCode::CREATED, "the machine registration");
    app_from(&reply)
}

async fn patch_scopes(server: &TestServer, ops: &str, client_id: &str, scopes: &[&str]) {
    let reply = api(
        server,
        Method::PATCH,
        &format!("/api/v1/clients/{client_id}"),
        Some(ops),
        Some(json!({ "scopes": scopes })),
    )
    .await;
    expect_status(
        &reply,
        StatusCode::OK,
        "the administrator changes the scopes",
    );
}

async fn delete_client(server: &TestServer, ops: &str, client_id: &str) {
    let reply = api(
        server,
        Method::DELETE,
        &format!("/api/v1/clients/{client_id}"),
        Some(ops),
        None,
    )
    .await;
    expect_status(
        &reply,
        StatusCode::NO_CONTENT,
        "the administrator deletes the client",
    );
}

/// Issues a service token for `issuer` with `scope`, and returns the access token.
async fn issue_service_token(server: &TestServer, issuer: &App, scope: &str) -> String {
    let reply = post_form(
        server,
        "/token",
        Some(&basic(issuer)),
        &[("grant_type", "client_credentials"), ("scope", scope)],
    )
    .await;
    expect_status(&reply, StatusCode::OK, "the service token is issued");
    text_field(&reply.body, "access_token")
}

/// A user with no credentials, created through the store.
async fn plain_user(server: &TestServer, name: &str) -> UserId {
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

/// A user with one enrolled passkey, and that passkey for sign-in.
async fn enrolled_user(server: &TestServer, name: &str) -> (UserId, TestPasskey) {
    let user = plain_user(server, name).await;
    let passkey = enroll_user_passkey(server, user.clone()).await;
    (user, passkey)
}

async fn set_enabled(server: &TestServer, ops: &str, user: &UserId, enabled: bool) {
    let action = if enabled { "enable" } else { "disable" };
    let reply = api(
        server,
        Method::POST,
        &format!("/api/v1/users/{user}/{action}"),
        Some(ops),
        None,
    )
    .await;
    assert!(
        reply.status.is_success(),
        "the administrator changes the user's enabled state"
    );
}

async fn set_admin_membership(server: &TestServer, ops: &str, user: &UserId, joined: bool) {
    let tenant = server.app_state.tenant.id.clone();
    let group = server
        .app_state
        .store
        .ensure_group(&tenant, ADMINS_GROUP)
        .await
        .expect("the administrators group");
    let method = if joined { Method::PUT } else { Method::DELETE };
    let reply = api(
        server,
        method,
        &format!("/api/v1/groups/{group}/members/{user}"),
        Some(ops),
        None,
    )
    .await;
    assert!(
        reply.status.is_success(),
        "the administrators group membership changes"
    );
}

/// Ends one session of `user` through the admin API.
async fn end_session(server: &TestServer, ops: &str, user: &UserId, session: &str) {
    let reply = api(
        server,
        Method::DELETE,
        &format!("/api/v1/users/{user}/sessions/{session}"),
        Some(ops),
        None,
    )
    .await;
    expect_status(&reply, StatusCode::OK, "the administrator ends the session");
}

/// Issues a passkey reset link for `user` through the admin API, and returns its token.
async fn issue_reset(server: &TestServer, ops: &str, user: &UserId) -> String {
    let reply = api(
        server,
        Method::POST,
        &format!("/api/v1/users/{user}/reset"),
        Some(ops),
        None,
    )
    .await;
    assert!(
        reply.status.is_success(),
        "the administrator issues a reset link"
    );
    let link = text_field(&reply.body, "reset_url");
    Url::parse(&link)
        .expect("a reset link is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "token").then(|| value.into_owned()))
        .expect("the reset link carries a token")
}

/// Completes the passkey recovery ceremony for `token` with a new resident passkey.
async fn complete_reset(server: &TestServer, token: &str) {
    let (status, started) = post_json(
        &plain_client(),
        server,
        "/reset/passkey/start",
        json!({ "token": token }),
    )
    .await;
    assert!(status == StatusCode::OK, "the reset ceremony starts");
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
    assert!(status == StatusCode::OK, "the reset ceremony finishes");
}

// ---- device grant -------------------------------------------------------------------------------------

/// A confidential device client, registered through the store as the device grant tests do.
async fn register_device_client(server: &TestServer) -> App {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: DEVICE_CLIENT.to_owned(),
                name: "Lifecycle device".to_owned(),
                client_type: "confidential".to_owned(),
                secret_hash: Some(SecretHash::of(DEVICE_SECRET).as_str().to_owned()),
                redirect_uris_json: "[]".to_owned(),
                grant_types_json: json!([DEVICE_GRANT, "refresh_token"]).to_string(),
                scopes_json: json!(["openid", "profile", "offline_access"]).to_string(),
                skip_consent: true,
                post_logout_redirect_uris_json: "[]".to_owned(),
            },
        )
        .await
        .expect("register the device client");
    App {
        id: DEVICE_CLIENT.to_owned(),
        secret: DEVICE_SECRET.to_owned(),
    }
}

/// Starts a device grant for `device` and returns its device code.
async fn start_device_grant(server: &TestServer, device: &App) -> String {
    let reply = post_form(
        server,
        "/device_authorization",
        None,
        &[
            ("client_id", device.id.as_str()),
            ("client_secret", device.secret.as_str()),
            ("scope", "openid offline_access"),
        ],
    )
    .await;
    expect_status(&reply, StatusCode::OK, "the device grant starts");
    text_field(&reply.body, "device_code")
}

/// Has `user` approve the grant for `device_code` through a fresh session, and makes the next poll due.
async fn approve_device_grant(server: &TestServer, device_code: &str, user: &UserId) {
    let tenant = server.app_state.tenant.id.clone();
    let store = &server.app_state.store;
    let session = SecretHash::of(&format!("hatid:lifecycle-session:{}", Uuid::new_v4()));
    store
        .create_session(SessionRow {
            id_hash: session.clone(),
            tenant_id: tenant.clone(),
            user_id: user.clone(),
            created_at: OffsetDateTime::now_utc(),
            expires_at: OffsetDateTime::now_utc() + Duration::hours(1),
        })
        .await
        .expect("create the approving session");
    let hash = device_code_hash(device_code);
    let row = server
        .device_grant_rows()
        .await
        .into_iter()
        .find(|row| row.device_code_hash == hash.as_str())
        .expect("the device grant is stored");
    let user_code =
        SecretHash::from_hex(&row.user_code_hash).expect("the stored user code digest parses");
    let generation = store
        .get_user(&tenant, user)
        .await
        .expect("read the user")
        .expect("the user exists")
        .access_generation;
    let outcome = store
        .decide_device_grant(
            &tenant,
            &user_code,
            &session,
            generation,
            DeviceDecision::Approve,
        )
        .await
        .expect("a decision is an outcome, not an error");
    assert!(
        matches!(outcome, DeviceDecisionOutcome::Approved { .. }),
        "the device approval is granted"
    );
    let now = OffsetDateTime::now_utc();
    server
        .set_device_grant_times_for_tests(
            &hash,
            now - Duration::seconds(1),
            now + Duration::seconds(600),
        )
        .await;
}

/// Polls `/token` for the approved grant, as `device`.
async fn poll_device_grant(server: &TestServer, device: &App, device_code: &str) -> Value {
    let issued = post_form(
        server,
        "/token",
        None,
        &[
            ("grant_type", DEVICE_GRANT),
            ("device_code", device_code),
            ("client_id", device.id.as_str()),
            ("client_secret", device.secret.as_str()),
        ],
    )
    .await;
    expect_status(
        &issued,
        StatusCode::OK,
        "the approved device grant issues tokens",
    );
    issued.body
}

// ---- service tokens ------------------------------------------------------------------------------------

/// A target resource, an issuer that targets it with `issuer_scopes`, an unrelated resource, and one service
/// token the issuer holds for `api:read`.
struct ServiceFixture {
    target: App,
    issuer: App,
    peer: App,
    token: String,
}

async fn service_fixture(
    server: &TestServer,
    ops: &str,
    label: &str,
    issuer_scopes: &[&str],
) -> ServiceFixture {
    let target = create_resource(server, ops, &format!("{label} target")).await;
    let issuer = create_machine(
        server,
        ops,
        &format!("{label} issuer"),
        &target,
        issuer_scopes,
    )
    .await;
    let peer = create_resource(server, ops, &format!("{label} peer")).await;
    let token = issue_service_token(server, &issuer, "api:read").await;
    ServiceFixture {
        target,
        issuer,
        peer,
        token,
    }
}

/// Proves the service token active for its issuer and its target, and inactive for the unrelated resource.
async fn expect_service_live(server: &TestServer, fixture: &ServiceFixture) {
    expect_active(
        server,
        &fixture.issuer,
        &fixture.token,
        "the owner sees the service token active before the change",
    )
    .await;
    expect_active(
        server,
        &fixture.target,
        &fixture.token,
        "the target sees the service token active before the change",
    )
    .await;
    expect_inactive(
        server,
        &fixture.peer,
        &fixture.token,
        "an unrelated resource never sees the service token active",
    )
    .await;
}

// ---- the lifecycle cases -------------------------------------------------------------------------------

async fn session_end_ends_its_tokens(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _admin_key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let app = create_app(&server, &ops, &APP_SCOPES).await;
    let (bob, mut bob_key) = enrolled_user(&server, "bob").await;
    let first = signin(&server, &mut bob_key).await;
    let second = signin(&server, &mut bob_key).await;
    let ended = tokens_for(&server, &first, Some(&app), APP_REDIRECT, APP_SCOPE).await;
    let kept = tokens_for(&server, &second, Some(&app), APP_REDIRECT, APP_SCOPE).await;
    let ended_access = text_field(&ended, "access_token");
    let ended_refresh = text_field(&ended, "refresh_token");
    let kept_access = text_field(&kept, "access_token");
    let kept_refresh = text_field(&kept, "refresh_token");
    let ended_session = session_of(&server, &ended_access, &app.id).await;

    assert!(
        userinfo_status(&server, &ended_access).await == StatusCode::OK,
        "the first sign-in's access token is usable before the change"
    );
    expect_active(
        &server,
        &app,
        &ended_access,
        "before: the first access token is active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &ended_refresh,
        "before: the first refresh token is active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &kept_access,
        "before: the second access token is active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &kept_refresh,
        "before: the second refresh token is active",
    )
    .await;

    end_session(&server, &ops, &bob, &ended_session).await;

    expect_inactive(
        &server,
        &app,
        &ended_access,
        "the ended session's access token is inactive",
    )
    .await;
    expect_inactive(
        &server,
        &app,
        &ended_refresh,
        "the ended session's refresh token is inactive",
    )
    .await;
    expect_active(
        &server,
        &app,
        &kept_access,
        "the other session's access token is active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &kept_refresh,
        "the other session's refresh token is active",
    )
    .await;

    assert!(
        userinfo_status(&server, &ended_access).await == StatusCode::UNAUTHORIZED,
        "UserInfo refuses the ended session's access token"
    );
    assert!(
        userinfo_status(&server, &kept_access).await == StatusCode::OK,
        "UserInfo still answers the other session's access token"
    );
    let refused = refresh_with(&server, &app, &ended_refresh).await;
    expect_status(
        &refused,
        StatusCode::BAD_REQUEST,
        "the ended session's refresh is refused",
    );
    let refreshed = refresh_with(&server, &app, &kept_refresh).await;
    expect_status(
        &refreshed,
        StatusCode::OK,
        "the other session's refresh still works",
    );
}

/// The answers while the user is disabled or re-enabled: every old token is inactive, `UserInfo` refuses the access
/// token, and `/token` refuses the refresh token.
async fn expect_withdrawn(server: &TestServer, app: &App, tokens: (&str, &str, &str), phase: &str) {
    let (first_access, access, refresh) = tokens;
    expect_inactive(
        server,
        app,
        first_access,
        &format!("{phase}: the first access token is inactive"),
    )
    .await;
    expect_inactive(
        server,
        app,
        access,
        &format!("{phase}: the access token is inactive"),
    )
    .await;
    expect_inactive(
        server,
        app,
        refresh,
        &format!("{phase}: the refresh token is inactive"),
    )
    .await;
    assert!(
        userinfo_status(server, access).await == StatusCode::UNAUTHORIZED,
        "UserInfo refuses the access token"
    );
    expect_status(
        &refresh_with(server, app, refresh).await,
        StatusCode::BAD_REQUEST,
        "the refresh token is refused",
    );
}

async fn disable_and_reenable_keep_old_tokens_inactive(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _admin_key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let app = create_app(&server, &ops, &APP_SCOPES).await;
    let (bob, mut bob_key) = enrolled_user(&server, "bob").await;
    let browser = signin(&server, &mut bob_key).await;
    let first = tokens_for(&server, &browser, Some(&app), APP_REDIRECT, APP_SCOPE).await;
    let first_access = text_field(&first, "access_token");
    let first_refresh = text_field(&first, "refresh_token");
    assert!(
        userinfo_status(&server, &first_access).await == StatusCode::OK,
        "the access token is usable before the change"
    );
    let rotated = refresh_with(&server, &app, &first_refresh).await;
    expect_status(
        &rotated,
        StatusCode::OK,
        "the refresh token rotates before the change",
    );
    let access = text_field(&rotated.body, "access_token");
    let refresh = text_field(&rotated.body, "refresh_token");
    expect_active(
        &server,
        &app,
        &first_access,
        "before: the first access token is active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &access,
        "before: the rotated access token is active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &refresh,
        "before: the rotated refresh token is active",
    )
    .await;

    set_enabled(&server, &ops, &bob, false).await;
    expect_withdrawn(
        &server,
        &app,
        (first_access.as_str(), access.as_str(), refresh.as_str()),
        "disabled",
    )
    .await;
    set_enabled(&server, &ops, &bob, true).await;
    expect_withdrawn(
        &server,
        &app,
        (first_access.as_str(), access.as_str(), refresh.as_str()),
        "re-enabled",
    )
    .await;
}

async fn reset_ends_old_tokens(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _admin_key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let app = create_app(&server, &ops, &APP_SCOPES).await;
    let (bob, mut bob_key) = enrolled_user(&server, "bob").await;
    let browser = signin(&server, &mut bob_key).await;
    let first = tokens_for(&server, &browser, Some(&app), APP_REDIRECT, APP_SCOPE).await;
    let first_access = text_field(&first, "access_token");
    let first_refresh = text_field(&first, "refresh_token");
    let rotated = refresh_with(&server, &app, &first_refresh).await;
    expect_status(
        &rotated,
        StatusCode::OK,
        "the refresh token rotates before the change",
    );
    let access = text_field(&rotated.body, "access_token");
    let refresh = text_field(&rotated.body, "refresh_token");
    expect_active(
        &server,
        &app,
        &first_access,
        "before: the first access token is active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &access,
        "before: the rotated access token is active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &refresh,
        "before: the rotated refresh token is active",
    )
    .await;

    let token = issue_reset(&server, &ops, &bob).await;
    complete_reset(&server, &token).await;

    expect_inactive(
        &server,
        &app,
        &first_access,
        "after reset: the first access token is inactive",
    )
    .await;
    expect_inactive(
        &server,
        &app,
        &access,
        "after reset: the access token is inactive",
    )
    .await;
    expect_inactive(
        &server,
        &app,
        &refresh,
        "after reset: the refresh token is inactive",
    )
    .await;
    assert!(
        userinfo_status(&server, &access).await == StatusCode::UNAUTHORIZED,
        "UserInfo refuses the access token after the reset"
    );
    expect_status(
        &refresh_with(&server, &app, &refresh).await,
        StatusCode::BAD_REQUEST,
        "the refresh token is refused after the reset",
    );
}

async fn refresh_reuse_ends_the_family(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _admin_key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let app = create_app(&server, &ops, &APP_SCOPES).await;
    let (_bob, mut bob_key) = enrolled_user(&server, "bob").await;
    let browser = signin(&server, &mut bob_key).await;
    let first = tokens_for(&server, &browser, Some(&app), APP_REDIRECT, APP_SCOPE).await;
    let first_access = text_field(&first, "access_token");
    let old_refresh = text_field(&first, "refresh_token");
    let rotated = refresh_with(&server, &app, &old_refresh).await;
    expect_status(
        &rotated,
        StatusCode::OK,
        "the refresh token rotates before the replay",
    );
    let access = text_field(&rotated.body, "access_token");
    let successor = text_field(&rotated.body, "refresh_token");

    expect_inactive(
        &server,
        &app,
        &old_refresh,
        "before replay: the rotated refresh token is inactive",
    )
    .await;
    expect_active(
        &server,
        &app,
        &successor,
        "before replay: the successor refresh token is active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &access,
        "before replay: the successor access token is active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &first_access,
        "before replay: the first access token is active",
    )
    .await;

    expect_status(
        &refresh_with(&server, &app, &old_refresh).await,
        StatusCode::BAD_REQUEST,
        "the replayed refresh token is refused",
    );

    expect_inactive(
        &server,
        &app,
        &successor,
        "after replay: the successor refresh token is inactive",
    )
    .await;
    expect_inactive(
        &server,
        &app,
        &access,
        "after replay: the successor access token is inactive",
    )
    .await;
    expect_inactive(
        &server,
        &app,
        &first_access,
        "after replay: the family's first access token is inactive",
    )
    .await;
    assert!(
        userinfo_status(&server, &access).await == StatusCode::UNAUTHORIZED,
        "UserInfo refuses the successor access token after the replay"
    );
    assert!(
        userinfo_status(&server, &first_access).await == StatusCode::UNAUTHORIZED,
        "UserInfo refuses the first access token after the replay"
    );
    expect_status(
        &refresh_with(&server, &app, &successor).await,
        StatusCode::BAD_REQUEST,
        "the successor refresh token is refused after the replay",
    );
}

/// Revokes the live refresh token `next_refresh` of a family, then checks that the family is over: the token
/// itself, its access token and the rotated token it replaced are inactive, and `UserInfo` and `/token` refuse them.
async fn end_family_and_check(
    server: &TestServer,
    app: &App,
    rotated: &str,
    next_access: &str,
    next_refresh: &str,
) {
    let family = revoke_with(server, app, next_refresh).await;
    expect_status(&family, StatusCode::OK, "the live refresh token is revoked");
    expect_inactive(
        server,
        app,
        next_refresh,
        "the revoked refresh token is inactive",
    )
    .await;
    expect_inactive(
        server,
        app,
        next_access,
        "the family's access token is inactive",
    )
    .await;
    expect_inactive(
        server,
        app,
        rotated,
        "the family's rotated refresh token is inactive",
    )
    .await;
    assert!(
        userinfo_status(server, next_access).await == StatusCode::UNAUTHORIZED,
        "UserInfo refuses the family's access token"
    );
    expect_status(
        &refresh_with(server, app, next_refresh).await,
        StatusCode::BAD_REQUEST,
        "the revoked refresh token is refused",
    );
}

async fn revocation_ends_the_right_tokens(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _admin_key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let app = create_app(&server, &ops, &APP_SCOPES).await;
    let (_bob, mut bob_key) = enrolled_user(&server, "bob").await;
    let browser = signin(&server, &mut bob_key).await;
    let issued = tokens_for(&server, &browser, Some(&app), APP_REDIRECT, APP_SCOPE).await;
    let access = text_field(&issued, "access_token");
    let refresh = text_field(&issued, "refresh_token");
    expect_active(&server, &app, &access, "before: the access token is active").await;
    expect_active(
        &server,
        &app,
        &refresh,
        "before: the refresh token is active",
    )
    .await;

    let revoked = revoke_with(&server, &app, &access).await;
    expect_status(&revoked, StatusCode::OK, "the access token is revoked");

    expect_inactive(
        &server,
        &app,
        &access,
        "the revoked access token is inactive",
    )
    .await;
    expect_active(
        &server,
        &app,
        &refresh,
        "the refresh token survives its access token's revocation",
    )
    .await;
    assert!(
        userinfo_status(&server, &access).await == StatusCode::UNAUTHORIZED,
        "UserInfo refuses the revoked access token"
    );

    let rotated = refresh_with(&server, &app, &refresh).await;
    expect_status(
        &rotated,
        StatusCode::OK,
        "the surviving refresh token still rotates",
    );
    let next_access = text_field(&rotated.body, "access_token");
    let next_refresh = text_field(&rotated.body, "refresh_token");
    expect_inactive(
        &server,
        &app,
        &refresh,
        "the rotated refresh token is inactive",
    )
    .await;
    expect_active(
        &server,
        &app,
        &next_access,
        "the successor access token is active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &next_refresh,
        "the successor refresh token is active",
    )
    .await;

    end_family_and_check(&server, &app, &refresh, &next_access, &next_refresh).await;
}

async fn device_grant_tokens_are_inspected_like_code_tokens(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _admin_key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let device = register_device_client(&server).await;
    let user = plain_user(&server, "bob").await;
    let device_code = start_device_grant(&server, &device).await;
    approve_device_grant(&server, &device_code, &user).await;
    let issued = poll_device_grant(&server, &device, &device_code).await;
    let access = text_field(&issued, "access_token");
    let refresh = text_field(&issued, "refresh_token");
    let session = session_of(&server, &access, &device.id).await;

    assert!(
        userinfo_status(&server, &access).await == StatusCode::OK,
        "the device access token is usable before the change"
    );
    expect_active(
        &server,
        &device,
        &access,
        "before: the device access token is active",
    )
    .await;
    expect_active(
        &server,
        &device,
        &refresh,
        "before: the device refresh token is active",
    )
    .await;

    end_session(&server, &ops, &user, &session).await;

    expect_inactive(
        &server,
        &device,
        &access,
        "after: the device access token is inactive",
    )
    .await;
    expect_inactive(
        &server,
        &device,
        &refresh,
        "after: the device refresh token is inactive",
    )
    .await;
    assert!(
        userinfo_status(&server, &access).await == StatusCode::UNAUTHORIZED,
        "UserInfo refuses the device access token after the session ends"
    );
    expect_status(
        &refresh_with(&server, &device, &refresh).await,
        StatusCode::BAD_REQUEST,
        "the device refresh token is refused after the session ends",
    );
}

async fn app_deletion_refuses_its_caller(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _admin_key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let app = create_app(&server, &ops, &APP_SCOPES).await;
    let (_bob, mut bob_key) = enrolled_user(&server, "bob").await;
    let browser = signin(&server, &mut bob_key).await;
    let issued = tokens_for(&server, &browser, Some(&app), APP_REDIRECT, APP_SCOPE).await;
    let access = text_field(&issued, "access_token");
    let refresh = text_field(&issued, "refresh_token");
    expect_active(&server, &app, &access, "before: the access token is active").await;
    expect_active(
        &server,
        &app,
        &refresh,
        "before: the refresh token is active",
    )
    .await;

    delete_client(&server, &ops, &app.id).await;

    let refused = introspect(&server, &app, &access).await;
    expect_status(
        &refused,
        StatusCode::UNAUTHORIZED,
        "the deleted app's caller is refused",
    );
    assert!(
        refused.body["error"].as_str() == Some("invalid_client"),
        "the deleted app's caller is refused as invalid_client"
    );
    assert!(
        refused
            .www_authenticate
            .as_deref()
            .is_some_and(|value| value.starts_with("Basic")),
        "a refused Basic caller is challenged with Basic"
    );
    assert!(
        userinfo_status(&server, &access).await == StatusCode::OK,
        "UserInfo still answers the access token after the app is deleted (intentional)"
    );
}

async fn service_token_owner_revoke_ends_it(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _admin_key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let fixture = service_fixture(&server, &ops, "owner revoke", &SERVICE_SCOPES).await;
    expect_service_live(&server, &fixture).await;

    let revoked = revoke_with(&server, &fixture.issuer, &fixture.token).await;
    expect_status(
        &revoked,
        StatusCode::OK,
        "the owner revokes its service token",
    );

    expect_inactive(
        &server,
        &fixture.issuer,
        &fixture.token,
        "after: the owner sees it inactive",
    )
    .await;
    expect_inactive(
        &server,
        &fixture.target,
        &fixture.token,
        "after: the target sees it inactive",
    )
    .await;
    expect_inactive(
        &server,
        &fixture.peer,
        &fixture.token,
        "after: the unrelated resource sees it inactive",
    )
    .await;
    let claims = verified_claims(&server, &fixture.token, &fixture.target.id).await;
    assert!(
        claims["aud"].as_str() == Some(fixture.target.id.as_str()),
        "the offline check still verifies the revoked token (intentional)"
    );
}

async fn service_token_scope_removal_ends_it(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _admin_key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let fixture = service_fixture(&server, &ops, "scope removal", &SERVICE_SCOPES).await;
    expect_service_live(&server, &fixture).await;

    patch_scopes(&server, &ops, &fixture.issuer.id, &["api:write"]).await;

    expect_inactive(
        &server,
        &fixture.issuer,
        &fixture.token,
        "after: the owner sees it inactive",
    )
    .await;
    expect_inactive(
        &server,
        &fixture.target,
        &fixture.token,
        "after: the target sees it inactive",
    )
    .await;
    expect_inactive(
        &server,
        &fixture.peer,
        &fixture.token,
        "after: the unrelated resource sees it inactive",
    )
    .await;
    let reissued = post_form(
        &server,
        "/token",
        Some(&basic(&fixture.issuer)),
        &[("grant_type", "client_credentials"), ("scope", "api:read")],
    )
    .await;
    expect_status(
        &reissued,
        StatusCode::BAD_REQUEST,
        "the removed scope is no longer issued",
    );
    assert!(
        reissued.body["error"].as_str() == Some("invalid_scope"),
        "the removed scope is refused as invalid_scope"
    );
    let claims = verified_claims(&server, &fixture.token, &fixture.target.id).await;
    assert!(
        claims["aud"].as_str() == Some(fixture.target.id.as_str()),
        "the offline check still verifies the token (intentional)"
    );
}

async fn service_token_issuer_deletion_ends_it(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _admin_key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let fixture = service_fixture(&server, &ops, "issuer deletion", &SERVICE_SCOPES).await;
    expect_service_live(&server, &fixture).await;

    delete_client(&server, &ops, &fixture.issuer.id).await;

    expect_inactive(
        &server,
        &fixture.target,
        &fixture.token,
        "after: the surviving target sees it inactive",
    )
    .await;
    expect_inactive(
        &server,
        &fixture.peer,
        &fixture.token,
        "after: the unrelated resource sees it inactive",
    )
    .await;
    expect_status(
        &introspect(&server, &fixture.issuer, &fixture.token).await,
        StatusCode::UNAUTHORIZED,
        "the deleted issuer's caller is refused",
    );
    let claims = verified_claims(&server, &fixture.token, &fixture.target.id).await;
    assert!(
        claims["aud"].as_str() == Some(fixture.target.id.as_str()),
        "the offline check still verifies the token (intentional)"
    );
}

async fn service_token_target_deletion_ends_it(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _admin_key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let fixture = service_fixture(&server, &ops, "target deletion", &SERVICE_SCOPES).await;
    expect_service_live(&server, &fixture).await;

    delete_client(&server, &ops, &fixture.target.id).await;

    expect_inactive(
        &server,
        &fixture.issuer,
        &fixture.token,
        "after: the surviving issuer sees it inactive",
    )
    .await;
    expect_inactive(
        &server,
        &fixture.peer,
        &fixture.token,
        "after: the unrelated resource sees it inactive",
    )
    .await;
    expect_status(
        &introspect(&server, &fixture.target, &fixture.token).await,
        StatusCode::UNAUTHORIZED,
        "the deleted target's caller is refused",
    );
    let claims = verified_claims(&server, &fixture.token, &fixture.target.id).await;
    assert!(
        claims["aud"].as_str() == Some(fixture.target.id.as_str()),
        "the offline check still verifies the token (intentional)"
    );
}

async fn withdrawn_scope_follows_the_refresh_policy(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _admin_key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let app = create_app(&server, &ops, &APP_SCOPES).await;
    let (_bob, mut bob_key) = enrolled_user(&server, "bob").await;
    let browser = signin(&server, &mut bob_key).await;
    let issued = tokens_for(&server, &browser, Some(&app), APP_REDIRECT, APP_SCOPE).await;
    let access = text_field(&issued, "access_token");
    let refresh = text_field(&issued, "refresh_token");
    expect_active(&server, &app, &access, "before: the access token is active").await;
    expect_active(
        &server,
        &app,
        &refresh,
        "before: the refresh token is active",
    )
    .await;

    patch_scopes(&server, &ops, &app.id, &["openid", "profile"]).await;

    expect_inactive(
        &server,
        &app,
        &refresh,
        "scope withdrawn: the refresh token is inactive",
    )
    .await;
    expect_active(
        &server,
        &app,
        &access,
        "scope withdrawn: the access token stays active",
    )
    .await;
    assert!(
        userinfo_status(&server, &access).await == StatusCode::OK,
        "UserInfo keeps answering the access token while the scope is withdrawn"
    );
    let refused = refresh_with(&server, &app, &refresh).await;
    expect_status(
        &refused,
        StatusCode::BAD_REQUEST,
        "/token refuses the refresh token while the scope is withdrawn",
    );
    assert!(
        refused.body["error"].as_str() == Some("invalid_grant"),
        "the withdrawn refresh token is refused as invalid_grant"
    );

    patch_scopes(&server, &ops, &app.id, &APP_SCOPES).await;

    expect_active(
        &server,
        &app,
        &refresh,
        "scope restored: the refresh token is active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &access,
        "scope restored: the access token is active",
    )
    .await;
    expect_status(
        &refresh_with(&server, &app, &refresh).await,
        StatusCode::OK,
        "/token accepts the refresh token once the scope is restored",
    );
}

async fn leaving_the_admins_group_keeps_access_and_refuses_admin_api(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _admin_key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let app = create_app(
        &server,
        &ops,
        &["openid", "profile", "offline_access", "hatid:admin"],
    )
    .await;
    let (carol, mut carol_key) = enrolled_user(&server, "carol").await;
    set_admin_membership(&server, &ops, &carol, true).await;
    let browser = signin(&server, &mut carol_key).await;
    let issued = tokens_for(
        &server,
        &browser,
        Some(&app),
        APP_REDIRECT,
        "openid profile offline_access hatid:admin",
    )
    .await;
    let access = text_field(&issued, "access_token");
    let refresh = text_field(&issued, "refresh_token");
    let admin_path = "/api/v1/users";
    let as_admin = format!("Bearer {access}");
    let before = api(&server, Method::GET, admin_path, Some(&as_admin), None).await;
    expect_status(
        &before,
        StatusCode::OK,
        "the administrator's app token works at the admin API",
    );
    expect_active(
        &server,
        &app,
        &access,
        "before: the admin access token is active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &refresh,
        "before: the admin refresh token is active",
    )
    .await;

    set_admin_membership(&server, &ops, &carol, false).await;

    let after = api(&server, Method::GET, admin_path, Some(&as_admin), None).await;
    expect_status(
        &after,
        StatusCode::FORBIDDEN,
        "the admin API refuses the former administrator",
    );
    expect_active(
        &server,
        &app,
        &access,
        "left the group: the access token stays active",
    )
    .await;
    expect_active(
        &server,
        &app,
        &refresh,
        "left the group: the refresh token stays active",
    )
    .await;
    assert!(
        userinfo_status(&server, &access).await == StatusCode::OK,
        "UserInfo keeps answering the access token after leaving the group"
    );
    expect_status(
        &refresh_with(&server, &app, &refresh).await,
        StatusCode::OK,
        "/token still accepts the refresh token after leaving the group",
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
    session_end_ends_its_tokens,
    disable_and_reenable_keep_old_tokens_inactive,
    reset_ends_old_tokens,
    refresh_reuse_ends_the_family,
    revocation_ends_the_right_tokens,
    device_grant_tokens_are_inspected_like_code_tokens,
    app_deletion_refuses_its_caller,
    service_token_owner_revoke_ends_it,
    service_token_scope_removal_ends_it,
    service_token_issuer_deletion_ends_it,
    service_token_target_deletion_ends_it,
    withdrawn_scope_follows_the_refresh_policy,
    leaving_the_admins_group_keeps_access_and_refuses_admin_api,
);
