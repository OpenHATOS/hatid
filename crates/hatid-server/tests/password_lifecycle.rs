//! Lifecycle checks for password and authenticator-app sign-in (issue #26, P4): a stale ceremony cannot
//! undo a reset, a reset or disable ends the bearer access of a password session, a user with both
//! factors can lose either one, and a pair-only administrator keeps control. Each case runs on SQLite,
//! and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set. Passwords, codes, keys and tokens never
//! appear in an assertion or a failure message: each failure names a fixed label.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hatid::{ADMINS_GROUP, CLI_CLIENT_ID, UserId};
use hatid_server::store::{
    ClientRow, DeviceDecision, DeviceDecisionOutcome, SecretHash, SessionRow, device_code_hash,
};
use hatid_server::test_support::*;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, ORIGIN};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

/// The registered redirect of the test application.
const APP_REDIRECT: &str = "https://app.example.test/callback";
/// The loopback redirect the CLI registers. Any port matches.
const CLI_REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const APP_SCOPE: &str = "openid profile offline_access";
const APP_SCOPES: [&str; 3] = ["openid", "profile", "offline_access"];
/// Asks for the admin scope, which the server grants only to administrators.
const ADMIN_REQUEST: &str = "openid profile groups hatid:admin";
const DEVICE_CLIENT: &str = "lifecycle-device";
const DEVICE_SECRET: &str = "synthetic-device-secret";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// A confidential client and its secret, as the test holds them.
struct App {
    id: String,
    secret: String,
}

/// A response from an endpoint, reduced to what the checks read. The body is never printed.
struct Reply {
    status: StatusCode,
    body: Value,
}

async fn reply(response: reqwest::Response) -> Reply {
    let status = response.status();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Reply { status, body }
}

fn expect_status(reply: &Reply, expected: StatusCode, what: &str) {
    assert!(
        reply.status == expected,
        "{what}: expected {expected}, got {}",
        reply.status
    );
}

fn text_field(value: &Value, field: &str) -> String {
    value[field]
        .as_str()
        .expect("the response carries a string field")
        .to_owned()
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

/// The origin this server's own pages send, which every password route checks.
fn origin_of(server: &TestServer) -> String {
    let issuer = &server.issuer;
    let port = issuer
        .port()
        .map_or_else(String::new, |port| format!(":{port}"));
    format!(
        "{}://{}{port}",
        issuer.scheme(),
        issuer.host_str().expect("the issuer has a host")
    )
}

/// The token of an enrollment or reset link.
fn query_token(link: &str) -> String {
    Url::parse(link)
        .expect("a link is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "token").then(|| value.into_owned()))
        .expect("the link carries a token")
}

/// A new server whose rate and TOTP clock the test moves by hand. `None` means PostgreSQL is not configured.
async fn start(backend: Backend) -> Option<(TestServer, ManualClock)> {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let options = TestOptions {
        rate_clock: Some(clock.clock()),
        ..TestOptions::default()
    };
    let server = TestServer::try_start_with(backend, options).await;
    if server.is_none() {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
    }
    server.map(|server| (server, clock))
}

/// One TOTP step. A sign-in needs a code from a later step than the last one used, so the clock moves by this
/// before each sign-in after a setup.
fn step() -> Duration {
    Duration::seconds(30)
}

/// A password for one test run, generated at run time.
fn fresh_password(tag: &str) -> String {
    format!("Lifecycle-{tag}-{}", Uuid::new_v4().simple())
}

fn assert_ready(answer: &PasswordAnswer, what: &str) {
    assert!(answer.status == StatusCode::OK, "{what}: answers 200");
    assert!(
        answer.json()["redirect"] == "/signin?notice=password-ready",
        "{what}: names the sign-in page"
    );
    assert!(!answer.sets_cookie(), "{what}: sets no session");
}

// ---- administrators, users and the admin API ------------------------------------------------------------

/// The administrator's bearer, from a token response for the CLI client, as the browser `signed_in` holds.
async fn admin_bearer(server: &TestServer, signed_in: &reqwest::Client) -> String {
    let tokens = tokens_for(server, signed_in, None, CLI_REDIRECT, ADMIN_REQUEST).await;
    format!("Bearer {}", text_field(&tokens, "access_token"))
}

/// Creates a user through the admin API and returns the user and the token of its enrollment link.
async fn create_user(server: &TestServer, ops: &str, name: &str) -> (UserId, String) {
    let reply = api(
        server,
        Method::POST,
        "/api/v1/users",
        Some(ops),
        Some(json!({
            "username": name,
            "email": format!("{name}@example.test"),
            "display_name": name,
        })),
    )
    .await;
    expect_status(&reply, StatusCode::CREATED, "the user is created");
    let id = UserId(
        Uuid::parse_str(&text_field(&reply.body["user"], "id")).expect("the user ID is a UUID"),
    );
    (id, query_token(&text_field(&reply.body, "enrollment_url")))
}

/// Issues a reset link for `user` through the admin API and returns its token.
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
    query_token(&text_field(&reply.body, "reset_url"))
}

/// Sets the enabled state of `user` through the admin API and returns the answer.
async fn set_enabled(server: &TestServer, ops: &str, user: &UserId, enabled: bool) -> Reply {
    let action = if enabled { "enable" } else { "disable" };
    api(
        server,
        Method::POST,
        &format!("/api/v1/users/{user}/{action}"),
        Some(ops),
        None,
    )
    .await
}

/// Adds or removes `user` from the administrators group through the admin API and returns the answer.
async fn set_admin_membership(
    server: &TestServer,
    ops: &str,
    user: &UserId,
    joined: bool,
) -> Reply {
    let tenant = server.app_state.tenant.id.clone();
    let group = server
        .app_state
        .store
        .ensure_group(&tenant, ADMINS_GROUP)
        .await
        .expect("the administrators group");
    let method = if joined { Method::PUT } else { Method::DELETE };
    api(
        server,
        method,
        &format!("/api/v1/groups/{group}/members/{user}"),
        Some(ops),
        None,
    )
    .await
}

/// A confidential application that may use the code and refresh grants with `scopes`.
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
    App {
        id: text_field(&reply.body["client"], "id"),
        secret: text_field(&reply.body, "client_secret"),
    }
}

/// Makes the first administrator through a setup link `token`, with a passkey, and returns the browser that holds
/// the session.
async fn setup_administrator(server: &TestServer, token: &str, username: &str) -> reqwest::Client {
    let client = cookie_client();
    let (status, started) = post_json(
        &client,
        server,
        "/setup/passkey/start",
        json!({"token": token, "username": username, "display_name": username}),
    )
    .await;
    assert!(
        status == StatusCode::OK,
        "the setup link starts an administrator"
    );
    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.issuer, &started["options"]);
    let (status, _) = post_json(
        &client,
        server,
        "/setup/passkey/finish",
        json!({
            "token": token,
            "ceremony_id": started["ceremony_id"],
            "credential": credential,
        }),
    )
    .await;
    assert!(
        status == StatusCode::OK,
        "the setup link finishes an administrator"
    );
    client
}

// ---- token issuance, introspection and the device grant -------------------------------------------------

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

/// Signs `browser` in through `/authorize` and redeems the code at `/token`. `app` is `None` for the public CLI
/// client, which sends its identifier and no secret.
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

/// Exchanges `refresh` for `app`, which authenticates with its secret.
async fn refresh_with(server: &TestServer, app: &App, refresh: &str) -> Reply {
    post_form(
        server,
        "/token",
        Some(&basic(app)),
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await
}

/// Asks the introspection endpoint as `app` about `token`.
async fn introspect(server: &TestServer, app: &App, token: &str) -> Reply {
    post_form(
        server,
        "/introspect",
        Some(&basic(app)),
        &[("token", token)],
    )
    .await
}

async fn expect_active(server: &TestServer, app: &App, token: &str, what: &str) {
    let answer = introspect(server, app, token).await;
    expect_status(&answer, StatusCode::OK, what);
    assert!(
        answer.body["active"].as_bool() == Some(true),
        "{what}: active"
    );
}

async fn expect_inactive(server: &TestServer, app: &App, token: &str, what: &str) {
    let answer = introspect(server, app, token).await;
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

/// The access and refresh tokens of a session, after one rotation, as `[first access, access, refresh]`. Asserts
/// that each is active before anything changes.
async fn rotated_tokens(server: &TestServer, app: &App, first: &Value) -> [String; 3] {
    let first_access = text_field(first, "access_token");
    let first_refresh = text_field(first, "refresh_token");
    assert!(
        userinfo_status(server, &first_access).await == StatusCode::OK,
        "the access token is usable before the change"
    );
    let rotated = refresh_with(server, app, &first_refresh).await;
    expect_status(&rotated, StatusCode::OK, "the refresh token rotates");
    let access = text_field(&rotated.body, "access_token");
    let refresh = text_field(&rotated.body, "refresh_token");
    expect_active(server, app, &first_access, "before: the first access token").await;
    expect_active(server, app, &access, "before: the rotated access token").await;
    expect_active(server, app, &refresh, "before: the rotated refresh token").await;
    [first_access, access, refresh]
}

/// Checks that the three tokens are withdrawn for `phase`: introspection is inactive, `UserInfo` refuses the access
/// token and the refresh token is refused.
async fn expect_withdrawn(server: &TestServer, app: &App, tokens: &[String; 3], phase: &str) {
    let [first_access, access, refresh] = tokens;
    expect_inactive(server, app, first_access, &format!("{phase}: first access")).await;
    expect_inactive(server, app, access, &format!("{phase}: access")).await;
    expect_inactive(server, app, refresh, &format!("{phase}: refresh")).await;
    assert!(
        userinfo_status(server, access).await == StatusCode::UNAUTHORIZED,
        "{phase}: UserInfo refuses the access token"
    );
    expect_status(
        &refresh_with(server, app, refresh).await,
        StatusCode::BAD_REQUEST,
        &format!("{phase}: the refresh token is refused"),
    );
}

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

/// Has `user` approve the grant for `device_code` through a fresh session, and makes the next poll due. The
/// approval records the user's access generation at the time it is given.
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

/// Polls `/token` for an approved grant as `device` and asserts tokens are issued.
async fn poll_issues(server: &TestServer, device: &App, device_code: &str, what: &str) {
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
    expect_status(&issued, StatusCode::OK, what);
}

/// Polls `/token` for an approved grant as `device` and asserts that no tokens are issued.
async fn poll_refused(server: &TestServer, device: &App, device_code: &str, what: &str) {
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
    assert!(
        issued.status != StatusCode::OK && issued.body.get("access_token").is_none(),
        "{what}: the approved grant issues no tokens"
    );
}

// ---- password and authenticator-app routes ---------------------------------------------------------------

/// Starts a pair setup through the `flow` link (`enroll` or `reset`) and returns the start answer and the
/// authenticator that shows its codes.
async fn pair_start(server: &TestServer, flow: &str, token: &str) -> (Value, TestAuthenticator) {
    let answer = post_password(
        &plain_client(),
        server,
        &format!("/{flow}/password/start"),
        &json!({"token": token}),
    )
    .await;
    assert!(answer.status == StatusCode::OK, "the pair setup starts");
    let started = answer.json();
    let authenticator = TestAuthenticator::from_start(&started);
    (started, authenticator)
}

/// Finishes a pair setup started by [`pair_start`] with `password` and the code the authenticator shows now.
async fn pair_finish(
    server: &TestServer,
    flow: &str,
    token: &str,
    started: &Value,
    authenticator: &TestAuthenticator,
    password: &str,
) -> PasswordAnswer {
    post_password(
        &plain_client(),
        server,
        &format!("/{flow}/password/finish"),
        &json!({
            "token": token,
            "ceremony_id": started["ceremony_id"],
            "password": password,
            "code": authenticator.code_at(server_time(server)),
        }),
    )
    .await
}

/// Starts a passkey ceremony of `flow` (`enroll` or `reset`) through its link and returns the started body.
async fn passkey_start(server: &TestServer, flow: &str, token: &str) -> Value {
    let (status, started) = post_json(
        &plain_client(),
        server,
        &format!("/{flow}/passkey/start"),
        json!({"token": token}),
    )
    .await;
    assert!(status == StatusCode::OK, "the passkey ceremony starts");
    started
}

/// A credential for the ceremony `started`, made by a new resident passkey.
fn credential_for(server: &TestServer, started: &Value) -> Value {
    let mut passkey = TestPasskey::resident();
    passkey.register(&server.issuer, &started["options"])
}

/// Starts a pair setup from a signed-in account page and returns the start body and its authenticator.
async fn account_pair_start(
    server: &TestServer,
    browser: &reqwest::Client,
) -> (Value, TestAuthenticator) {
    let answer = post_password(browser, server, "/account/password/start", &json!({})).await;
    assert!(
        answer.status == StatusCode::OK,
        "the account pair setup starts"
    );
    let started = answer.json();
    let authenticator = TestAuthenticator::from_start(&started);
    (started, authenticator)
}

/// Starts a passkey add from a signed-in account page.
async fn account_passkey_start(server: &TestServer, browser: &reqwest::Client) -> Value {
    let answer = post_empty_form(browser, server, "/account/passkeys/start").await;
    assert!(
        answer.status == StatusCode::OK,
        "the account passkey add starts"
    );
    answer.json()
}

/// Posts a form body from the browser with its own origin, as the account page's forms do.
async fn post_form_body(
    browser: &reqwest::Client,
    server: &TestServer,
    path: &str,
    body: &str,
) -> PasswordAnswer {
    let response = browser
        .post(server.base.join(path).expect("request path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(ORIGIN, origin_of(server))
        .body(body.to_owned())
        .send()
        .await
        .expect("send the form");
    let status = response.status();
    let headers = response.headers().clone();
    let text = response.text().await.expect("read the response body");
    PasswordAnswer {
        status,
        headers,
        text,
    }
}

/// Signs in with a password and a code the authenticator shows now, from a browser that holds no session yet,
/// and returns the answer without asserting it.
async fn password_attempt(
    server: &TestServer,
    username: &str,
    password: &str,
    authenticator: &TestAuthenticator,
) -> PasswordAnswer {
    let code = authenticator.code_at(server_time(server));
    signin_password_attempt(server, username, password, &code, "/")
        .await
        .1
}

// ---- case 1: a stale ceremony cannot undo a reset --------------------------------------------------------

/// The values a stale finish needs: the link and ceremonies a user began before a reset.
struct Stale<'a> {
    enroll_token: &'a str,
    enroll_key: &'a Value,
    account_pair: &'a Value,
    account_auth: &'a TestAuthenticator,
    account_key: &'a Value,
    reset_token: &'a str,
    reset_key: &'a Value,
}

/// Finishes each ceremony begun before the reset and asserts that each is refused, with no session set.
async fn refuse_stale_finishes(server: &TestServer, browser: &reqwest::Client, stale: &Stale<'_>) {
    let (status, _) = post_json(
        &plain_client(),
        server,
        "/enroll/passkey/finish",
        json!({
            "token": stale.enroll_token,
            "ceremony_id": stale.enroll_key["ceremony_id"],
            "credential": credential_for(server, stale.enroll_key),
        }),
    )
    .await;
    assert!(
        status != StatusCode::OK,
        "a stale enrollment passkey is refused"
    );
    let pair = post_password(
        browser,
        server,
        "/account/password/finish",
        &json!({
            "ceremony_id": stale.account_pair["ceremony_id"],
            "password": fresh_password("stale"),
            "code": stale.account_auth.code_at(server_time(server)),
        }),
    )
    .await;
    assert!(
        pair.status != StatusCode::OK && !pair.sets_cookie(),
        "a stale account pair is refused"
    );
    let key = post_password(
        browser,
        server,
        "/account/passkeys/finish",
        &json!({
            "ceremony_id": stale.account_key["ceremony_id"],
            "credential": credential_for(server, stale.account_key),
        }),
    )
    .await;
    assert!(
        key.status != StatusCode::OK && !key.sets_cookie(),
        "a stale account passkey is refused"
    );
    let (status, _) = post_json(
        &plain_client(),
        server,
        "/reset/passkey/finish",
        json!({
            "token": stale.reset_token,
            "ceremony_id": stale.reset_key["ceremony_id"],
            "credential": credential_for(server, stale.reset_key),
        }),
    )
    .await;
    assert!(status != StatusCode::OK, "a stale reset passkey is refused");
}

async fn a_stale_ceremony_cannot_undo_a_reset(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let tenant = server.app_state.tenant.id.clone();
    let (admin, _key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let (carol, enroll_token) = create_user(&server, &ops, "carol").await;

    // A ceremony of each enrollment kind, started while the link is live.
    let (enroll_pair, enroll_auth) = pair_start(&server, "enroll", &enroll_token).await;
    let enroll_key = passkey_start(&server, "enroll", &enroll_token).await;
    // Finishing the pair enrollment spends the link, so the passkey enrollment is stale from here on.
    let first = fresh_password("carol-first");
    let finished = pair_finish(
        &server,
        "enroll",
        &enroll_token,
        &enroll_pair,
        &enroll_auth,
        &first,
    )
    .await;
    assert_ready(&finished, "the enrollment completes");
    // The user also holds a passkey, so a reset has two factors to remove.
    enroll_user_passkey(&server, carol.clone()).await;
    clock.advance(step());
    let browser = signin_password(&server, "carol", &first, &enroll_auth).await;

    // A ceremony of each account kind, from the signed-in page, and of each reset kind through a live link.
    let (account_pair, account_auth) = account_pair_start(&server, &browser).await;
    let account_key = account_passkey_start(&server, &browser).await;
    let reset_token = issue_reset(&server, &ops, &carol).await;
    let (reset_pair, reset_auth) = pair_start(&server, "reset", &reset_token).await;
    let reset_key = passkey_start(&server, "reset", &reset_token).await;

    // The reset completes with the pair. It replaces every factor the user had.
    let second = fresh_password("carol-reset");
    let reset = pair_finish(
        &server,
        "reset",
        &reset_token,
        &reset_pair,
        &reset_auth,
        &second,
    )
    .await;
    assert_ready(&reset, "the reset completes");

    refuse_stale_finishes(
        &server,
        &browser,
        &Stale {
            enroll_token: &enroll_token,
            enroll_key: &enroll_key,
            account_pair: &account_pair,
            account_auth: &account_auth,
            account_key: &account_key,
            reset_token: &reset_token,
            reset_key: &reset_key,
        },
    )
    .await;

    // One factor remains: the reset pair. The old password does not sign in, and the reset one does.
    let store = &server.app_state.store;
    assert!(
        store
            .passkeys_for_user(&tenant, &carol)
            .await
            .expect("list the passkeys")
            .is_empty(),
        "the reset removes the passkey, and no stale ceremony adds one"
    );
    assert!(
        store
            .password_credential(&tenant, &carol)
            .await
            .expect("read the pair")
            .is_some(),
        "the reset pair is the one remaining factor"
    );
    clock.advance(step());
    let old = password_attempt(&server, "carol", &first, &enroll_auth).await;
    assert!(
        old.status == StatusCode::UNAUTHORIZED,
        "the password from before the reset does not sign in"
    );
    signin_password(&server, "carol", &second, &reset_auth).await;
}

// ---- case 2: a reset ends the bearer access of a password session ---------------------------------------

async fn reset_ends_bearer_access_of_a_password_session(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let (admin, _key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let app = create_app(&server, &ops, &APP_SCOPES).await;
    let device = register_device_client(&server).await;
    let (bob, enroll_token) = create_user(&server, &ops, "bob").await;
    let first = fresh_password("bob-first");
    let enrolled = enroll_user_password(&server, &enroll_token, &first).await;
    clock.advance(step());
    let browser = signin_password(&server, "bob", &first, &enrolled).await;
    let tokens = tokens_for(&server, &browser, Some(&app), APP_REDIRECT, APP_SCOPE).await;
    let before = rotated_tokens(&server, &app, &tokens).await;

    // A grant approved now issues, so the device checks below are not vacuous. A second grant is approved
    // before the reset and polled after it.
    let control = start_device_grant(&server, &device).await;
    approve_device_grant(&server, &control, &bob).await;
    poll_issues(
        &server,
        &device,
        &control,
        "a grant approved now issues tokens",
    )
    .await;
    let pending = start_device_grant(&server, &device).await;
    approve_device_grant(&server, &pending, &bob).await;

    let reset = issue_reset(&server, &ops, &bob).await;
    let second = fresh_password("bob-second");
    let replaced = reset_user_password(&server, &reset, &second).await;
    expect_withdrawn(&server, &app, &before, "reset").await;
    poll_refused(&server, &device, &pending, "reset").await;

    // The new pair signs in to new tokens. A disable then a re-enable withdraws them, and an approved grant
    // stays refused through both.
    clock.advance(step());
    let browser = signin_password(&server, "bob", &second, &replaced).await;
    let tokens = tokens_for(&server, &browser, Some(&app), APP_REDIRECT, APP_SCOPE).await;
    let after = rotated_tokens(&server, &app, &tokens).await;
    let disabled_grant = start_device_grant(&server, &device).await;
    approve_device_grant(&server, &disabled_grant, &bob).await;

    expect_status(
        &set_enabled(&server, &ops, &bob, false).await,
        StatusCode::OK,
        "the administrator disables the user",
    );
    expect_withdrawn(&server, &app, &after, "disabled").await;
    poll_refused(&server, &device, &disabled_grant, "disabled").await;
    expect_status(
        &set_enabled(&server, &ops, &bob, true).await,
        StatusCode::OK,
        "the administrator enables the user",
    );
    expect_withdrawn(&server, &app, &after, "re-enabled").await;
    poll_refused(&server, &device, &disabled_grant, "re-enabled").await;
}

// ---- case 3: a user with both factors can lose either one -----------------------------------------------

async fn a_mixed_user_can_lose_either_factor(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let (admin, _key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let (carol, enroll_token) = create_user(&server, &ops, "carol").await;
    let first = fresh_password("carol-first");
    let auth = enroll_user_password(&server, &enroll_token, &first).await;
    let mut passkey = enroll_user_passkey(&server, carol.clone()).await;

    // Lose the pair: a passkey sign-in removes it, the password then fails, and the passkey still signs in.
    clock.advance(step());
    let passkey_browser = signin(&server, &mut passkey).await;
    let removed = post_empty_form(&passkey_browser, &server, "/account/password/remove").await;
    assert!(
        removed.status == StatusCode::SEE_OTHER,
        "the account page removes the pair"
    );
    clock.advance(step());
    assert!(
        password_attempt(&server, "carol", &first, &auth)
            .await
            .status
            == StatusCode::UNAUTHORIZED,
        "a removed pair does not sign in"
    );
    signin(&server, &mut passkey).await;

    // Add the pair back from the passkey session, then sign in with it.
    let (started, second_auth) = account_pair_start(&server, &passkey_browser).await;
    let second = fresh_password("carol-second");
    let added = post_password(
        &passkey_browser,
        &server,
        "/account/password/finish",
        &json!({
            "ceremony_id": started["ceremony_id"],
            "password": second,
            "code": second_auth.code_at(server_time(&server)),
        }),
    )
    .await;
    assert!(added.status == StatusCode::OK, "the pair is added back");
    clock.advance(step());
    let pair_browser = signin_password(&server, "carol", &second, &second_auth).await;

    // Lose the passkey from the pair session, sign in with the pair, and add a passkey back.
    let passkey_id = server
        .app_state
        .store
        .passkeys_for_user(&server.app_state.tenant.id, &carol)
        .await
        .expect("list the passkeys")
        .first()
        .expect("the user holds a passkey")
        .id;
    let form = form_body(&[("passkey_id", &passkey_id.to_string())]);
    let removed = post_form_body(&pair_browser, &server, "/account/passkeys/remove", &form).await;
    assert!(
        removed.status == StatusCode::SEE_OTHER,
        "the account page removes the passkey"
    );
    assert!(
        server
            .app_state
            .store
            .passkeys_for_user(&server.app_state.tenant.id, &carol)
            .await
            .expect("list the passkeys")
            .is_empty(),
        "the passkey is removed"
    );
    clock.advance(step());
    signin_password(&server, "carol", &second, &second_auth).await;
    let started = account_passkey_start(&server, &pair_browser).await;
    let mut new_passkey = TestPasskey::resident();
    let credential = new_passkey.register(&server.issuer, &started["options"]);
    let added = post_password(
        &pair_browser,
        &server,
        "/account/passkeys/finish",
        &json!({"ceremony_id": started["ceremony_id"], "credential": credential}),
    )
    .await;
    assert!(added.status == StatusCode::OK, "the passkey is added back");
    signin(&server, &mut new_passkey).await;
}

// ---- case 4: an administrator with only a pair keeps control --------------------------------------------

/// Asserts that the last usable administrator, signed in with a pair only, cannot be disabled, leave the group or
/// lose the pair.
async fn assert_last_administrator_is_kept(
    server: &TestServer,
    dana: &UserId,
    dana_bearer: &str,
    dana_browser: &reqwest::Client,
) {
    let own_disable = api(
        server,
        Method::POST,
        &format!("/api/v1/users/{dana}/disable"),
        Some(dana_bearer),
        None,
    )
    .await;
    expect_status(
        &own_disable,
        StatusCode::CONFLICT,
        "the last usable administrator stays enabled",
    );
    let leave = set_admin_membership(server, dana_bearer, dana, false).await;
    expect_status(
        &leave,
        StatusCode::CONFLICT,
        "the last usable administrator stays in the group",
    );
    let removed = post_empty_form(dana_browser, server, "/account/password/remove").await;
    assert!(
        removed
            .header("location")
            .is_some_and(|location| location.contains("notice=last")),
        "the last factor of the last administrator is kept"
    );
    let tenant = server.app_state.tenant.id.clone();
    assert!(
        server
            .app_state
            .store
            .password_credential(&tenant, dana)
            .await
            .expect("read the pair")
            .is_some(),
        "the pair is still there"
    );
}

async fn an_administrator_with_only_a_pair_keeps_control(backend: Backend) {
    let Some((server, clock)) = start(backend).await else {
        return;
    };
    let tenant = server.app_state.tenant.id.clone();
    let (admin, _key) = register_admin_with_passkey(&server, "ops").await;
    let ops = admin_bearer(&server, &admin).await;
    let (dana, enroll_token) = create_user(&server, &ops, "dana").await;
    let first = fresh_password("dana-first");
    let auth = enroll_user_password(&server, &enroll_token, &first).await;

    // The pair alone promotes the user to an administrator, who is then the last usable one.
    expect_status(
        &set_admin_membership(&server, &ops, &dana, true).await,
        StatusCode::OK,
        "the pair-only user joins the administrators",
    );
    clock.advance(step());
    let dana_browser = signin_password(&server, "dana", &first, &auth).await;
    let dana_bearer = admin_bearer(&server, &dana_browser).await;
    let whoami = api(
        &server,
        Method::GET,
        "/api/v1/whoami",
        Some(&dana_bearer),
        None,
    )
    .await;
    expect_status(
        &whoami,
        StatusCode::OK,
        "the pair-only administrator is recognized",
    );
    assert!(
        whoami.body["user"]["is_admin"] == json!(true),
        "the pair-only user is an administrator"
    );
    let ops_user = server
        .app_state
        .store
        .list_users(&tenant)
        .await
        .expect("list the users")
        .into_iter()
        .find(|user| user.username == "ops")
        .expect("the first administrator exists")
        .id;
    expect_status(
        &set_enabled(&server, &ops, &ops_user, false).await,
        StatusCode::OK,
        "the first administrator is disabled",
    );

    assert_last_administrator_is_kept(&server, &dana, &dana_bearer, &dana_browser).await;

    // A setup link still makes a new administrator, who resets the pair-only one.
    let link = hatid_server::bootstrap::mint_setup_link(&server.app_state.store)
        .await
        .expect("mint a setup link");
    let root = setup_administrator(&server, &query_token(link.as_str()), "root").await;
    let root_bearer = admin_bearer(&server, &root).await;
    let reset = issue_reset(&server, &root_bearer, &dana).await;
    let second = fresh_password("dana-second");
    let replaced = reset_user_password(&server, &reset, &second).await;
    clock.advance(step());
    assert!(
        password_attempt(&server, "dana", &first, &auth)
            .await
            .status
            == StatusCode::UNAUTHORIZED,
        "the old pair of the reset administrator does not sign in"
    );
    signin_password(&server, "dana", &second, &replaced).await;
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
    a_stale_ceremony_cannot_undo_a_reset,
    reset_ends_bearer_access_of_a_password_session,
    a_mixed_user_can_lose_either_factor,
    an_administrator_with_only_a_pair_keeps_control,
);
