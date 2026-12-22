//! HTTP coverage for `POST /introspect` (RFC 7662) and its discovery metadata: issue #24, part B.
//!
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set. The tests use the
//! public HTTP surface, the admin client API and the existing test-support helpers only. Tokens, secrets
//! and identifiers are never printed: assertions carry fixed labels and never compare raw values with
//! `assert_eq!`.

mod common;

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use hatid::CLI_CLIENT_ID;
use hatid::oidc::Discovery;
use hatid_server::config::RateLimits;
use reqwest::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, RETRY_AFTER, WWW_AUTHENTICATE,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

const FIXTURE: &str = include_str!("../../hatid/tests/fixtures/api-audiences-v1.json");
const ADMIN_SCOPE: &str = "openid profile groups hatid:admin";
const APP_REDIRECT: &str = "https://app.example.test/callback";
const LOOPBACK_REDIRECT: &str = "http://127.0.0.1:53817/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const MACHINE_SCOPE: &str = "api:read";
const HUMAN_SCOPE: &str = "openid profile offline_access";
const INACTIVE: &str = r#"{"active":false}"#;
/// The exact key set of an active access token answer, sorted.
const ACCESS_KEYS: [&str; 9] = [
    "active",
    "aud",
    "client_id",
    "exp",
    "iat",
    "iss",
    "scope",
    "sub",
    "token_type",
];
/// The exact key set of an active refresh token answer, sorted.
const REFRESH_KEYS: [&str; 6] = ["active", "client_id", "exp", "iss", "scope", "sub"];
/// Fixture cases with no live counterpart: this server has no client disable feature (#23).
const EXCLUDED: [&str; 2] = ["disabled_caller", "disabled_issuer"];

/// One authentication failure: its label, the Authorization header if any, the form parameters, and whether Basic was
/// attempted.
type AuthRow<'a> = (&'a str, Option<String>, Vec<(&'a str, &'a str)>, bool);

/// The shared state of one test: a server, the admin's cookie session, and the admin bearer token.
struct Env {
    server: TestServer,
    session: reqwest::Client,
    admin: String,
    issuer: String,
}

/// A registered confidential client and its secret.
#[derive(Clone)]
struct Confidential {
    id: String,
    secret: String,
}

/// A human app's tokens from one authorization-code grant.
struct Human {
    access: String,
    id_token: String,
    refresh: String,
    scope: String,
}

struct Reply {
    status: StatusCode,
    cache_control: Option<String>,
    www_authenticate: Option<String>,
    allow: Option<String>,
    retry_after: Option<String>,
    text: String,
    body: Value,
}

async fn reply(response: reqwest::Response) -> Reply {
    let status = response.status();
    let header = |name: reqwest::header::HeaderName| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let cache_control = header(CACHE_CONTROL);
    let www_authenticate = header(WWW_AUTHENTICATE);
    let allow = header(reqwest::header::ALLOW);
    let retry_after = header(RETRY_AFTER);
    let text = response.text().await.expect("read the response body");
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Reply {
        status,
        cache_control,
        www_authenticate,
        allow,
        retry_after,
        text,
        body,
    }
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
    authorization: &str,
    body: Option<Value>,
) -> Reply {
    let mut request = plain_client()
        .request(method, server.base.join(path).expect("admin path"))
        .header(AUTHORIZATION, authorization);
    if let Some(body) = body {
        request = request.json(&body);
    }
    reply(request.send().await.expect("send the admin request")).await
}

fn basic(client_id: &str, secret: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{client_id}:{secret}"))
    )
}

fn str_of(value: &Value, key: &str) -> String {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("the response has a string field {key}"))
        .to_owned()
}

/// The payload of a JWT, read without checking its signature. Used only to find the claims of a token the
/// server just issued; the signature is checked separately by [`verified_claims`].
fn payload(token: &str) -> Value {
    let segment = token
        .split('.')
        .nth(1)
        .expect("a JWT has a payload segment");
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .expect("the payload is base64url");
    serde_json::from_slice(&bytes).expect("the payload is JSON")
}

/// The claims of a token, checked against the server's own keyring: signature, issuer and expiry.
async fn verified_claims(env: &Env, token: &str) -> Value {
    env.server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .verify::<Value>(token, &env.issuer, None)
        .expect("the server's own token verifies")
}

/// Signs `claims` with the server's key, for tokens the server would not issue itself.
async fn sign(env: &Env, claims: &Value) -> String {
    env.server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(claims)
        .expect("sign a synthetic token")
}

fn now_secs() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn sorted_keys(body: &Value) -> Vec<String> {
    let mut keys: Vec<String> = body
        .as_object()
        .expect("the answer is a JSON object")
        .keys()
        .cloned()
        .collect();
    keys.sort();
    keys
}

async fn admin_bearer(server: &TestServer, session: &reqwest::Client) -> String {
    let mut url = server.base.join("/authorize").expect("authorize URL");
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", LOOPBACK_REDIRECT),
        ("scope", ADMIN_SCOPE),
        ("state", "test"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let response = session
        .get(url)
        .send()
        .await
        .expect("send the admin authorization");
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("admin authorization redirects");
    let target = server.base.join(location).expect("redirect URL");
    let code = target
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .expect("admin authorization carries a code");
    let issued = post_form(
        server,
        "/token",
        None,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", CLI_CLIENT_ID),
            ("redirect_uri", LOOPBACK_REDIRECT),
            ("code", code.as_str()),
            ("code_verifier", VERIFIER),
        ],
    )
    .await;
    assert!(
        issued.status == StatusCode::OK,
        "admin token issuance failed"
    );
    format!("Bearer {}", str_of(&issued.body, "access_token"))
}

async fn env_on(server: TestServer) -> Env {
    let (session, _passkey) = register_admin_with_passkey(&server, "synthetic-admin").await;
    let admin = admin_bearer(&server, &session).await;
    let issuer = server.app_state.config.issuer_str().to_owned();
    Env {
        server,
        session,
        admin,
        issuer,
    }
}

async fn env(backend: Backend) -> Option<Env> {
    Some(env_on(start_or_skip(backend).await?).await)
}

fn resource_body(name: &str) -> Value {
    json!({
        "name": name,
        "client_type": "confidential",
        "redirect_uris": [],
        "grant_types": [],
        "scopes": [],
        "skip_consent": false,
    })
}

fn machine_body(name: &str, target: &str) -> Value {
    json!({
        "name": name,
        "client_type": "confidential",
        "redirect_uris": [],
        "grant_types": ["client_credentials"],
        "scopes": [MACHINE_SCOPE],
        "skip_consent": false,
        "target_client_id": target,
    })
}

fn app_body(name: &str) -> Value {
    json!({
        "name": name,
        "client_type": "confidential",
        "redirect_uris": [APP_REDIRECT],
        "grant_types": ["authorization_code", "refresh_token"],
        "scopes": ["openid", "profile", "offline_access"],
        "skip_consent": true,
    })
}

async fn register(env: &Env, body: Value) -> Confidential {
    let reply = api(
        &env.server,
        Method::POST,
        "/api/v1/clients",
        &env.admin,
        Some(body),
    )
    .await;
    assert!(
        reply.status == StatusCode::CREATED,
        "client registration was refused"
    );
    Confidential {
        id: str_of(&reply.body["client"], "id"),
        secret: str_of(&reply.body, "client_secret"),
    }
}

async fn delete_client(env: &Env, client: &Confidential) {
    let reply = api(
        &env.server,
        Method::DELETE,
        &format!("/api/v1/clients/{}", client.id),
        &env.admin,
        None,
    )
    .await;
    assert!(reply.status.is_success(), "client deletion was refused");
}

async fn rotate(env: &Env, client: &mut Confidential) {
    let reply = api(
        &env.server,
        Method::POST,
        &format!("/api/v1/clients/{}/rotate-secret", client.id),
        &env.admin,
        None,
    )
    .await;
    assert!(
        reply.status == StatusCode::OK,
        "secret rotation was refused"
    );
    client.secret = str_of(&reply.body, "client_secret");
}

/// A client-credentials access token for `client`, with the machine scope.
async fn machine_token(env: &Env, client: &Confidential) -> String {
    let reply = post_form(
        &env.server,
        "/token",
        Some(&basic(&client.id, &client.secret)),
        &[
            ("grant_type", "client_credentials"),
            ("scope", MACHINE_SCOPE),
        ],
    )
    .await;
    assert!(
        reply.status == StatusCode::OK,
        "machine token issuance was refused"
    );
    str_of(&reply.body, "access_token")
}

/// Runs `/authorize` with the admin's session and returns the code from the redirect.
async fn authorization_code(env: &Env, client_id: &str, redirect: &str, scope: &str) -> String {
    let mut url = env.server.base.join("/authorize").expect("authorize URL");
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("scope", scope),
        ("state", "xyz"),
        ("nonce", "n-0S6"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let response = env
        .session
        .get(url)
        .send()
        .await
        .expect("send the authorization request");
    assert!(
        response.status() == StatusCode::FOUND,
        "the authorization request redirects"
    );
    let raw = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("the redirect carries a location");
    let target = env.server.base.join(raw).expect("redirect URL");
    target
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .expect("the redirect carries a code")
}

/// Exchanges a code. A confidential client authenticates with Basic, a public client with its `client_id`.
async fn redeem(
    env: &Env,
    client_id: &str,
    secret: Option<&str>,
    redirect: &str,
    code: &str,
) -> Reply {
    let auth = secret.map(|value| basic(client_id, value));
    let mut pairs = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect),
        ("code_verifier", VERIFIER),
    ];
    if auth.is_none() {
        pairs.push(("client_id", client_id));
    }
    post_form(&env.server, "/token", auth.as_deref(), &pairs).await
}

async fn human_tokens(env: &Env, app: &Confidential) -> Human {
    let code = authorization_code(env, &app.id, APP_REDIRECT, HUMAN_SCOPE).await;
    let reply = redeem(env, &app.id, Some(&app.secret), APP_REDIRECT, &code).await;
    assert!(
        reply.status == StatusCode::OK,
        "the human app redeem was refused"
    );
    Human {
        access: str_of(&reply.body, "access_token"),
        id_token: str_of(&reply.body, "id_token"),
        refresh: str_of(&reply.body, "refresh_token"),
        scope: str_of(&reply.body, "scope"),
    }
}

/// The ID token of the public CLI client: an ID token that is not an access token.
async fn cli_id_token(env: &Env) -> String {
    let code = authorization_code(env, CLI_CLIENT_ID, LOOPBACK_REDIRECT, "openid profile").await;
    let reply = redeem(env, CLI_CLIENT_ID, None, LOOPBACK_REDIRECT, &code).await;
    assert!(reply.status == StatusCode::OK, "the CLI redeem was refused");
    str_of(&reply.body, "id_token")
}

/// The token's last signature character flipped, so the signature no longer verifies.
fn tampered(token: &str) -> String {
    let mut bytes = token.as_bytes().to_vec();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
    String::from_utf8(bytes).expect("a JWT is ASCII")
}

async fn introspect(env: &Env, authorization: Option<&str>, pairs: &[(&str, &str)]) -> Reply {
    post_form(&env.server, "/introspect", authorization, pairs).await
}

/// Introspects `token` as `caller`, with HTTP Basic credentials.
async fn inspect_as(env: &Env, caller: &Confidential, token: &str) -> Reply {
    introspect(
        env,
        Some(&basic(&caller.id, &caller.secret)),
        &[("token", token)],
    )
    .await
}

fn expected_result<'a>(fixture: &'a Value, name: &str) -> &'a str {
    fixture["introspection"]
        .as_array()
        .expect("the fixture lists introspection cases")
        .iter()
        .find(|case| case["name"] == name)
        .and_then(|case| case["result"].as_str())
        .unwrap_or_else(|| panic!("the fixture names no introspection case {name}"))
}

/// Checks one live answer against the fixture's result for `name`, then records that the case ran.
fn check_case(
    fixture: &Value,
    name: &str,
    reply: &Reply,
    basic_attempted: bool,
    covered: &mut BTreeSet<String>,
) {
    match expected_result(fixture, name) {
        "active" => assert_active_envelope(reply, name),
        "inactive" => assert_inactive(reply, name),
        "invalid_client" => assert_invalid_client(reply, basic_attempted, name),
        _ => panic!("the fixture gives an unknown result for a case"),
    }
    covered.insert(name.to_owned());
}

fn assert_active_envelope(reply: &Reply, what: &str) {
    assert!(reply.status == StatusCode::OK, "{what}: the answer is 200");
    assert!(
        reply.cache_control.as_deref() == Some("no-store"),
        "{what}: the answer is no-store"
    );
    assert!(
        reply.body["active"] == json!(true),
        "{what}: the token is active for this caller"
    );
}

fn assert_inactive(reply: &Reply, what: &str) {
    assert!(reply.status == StatusCode::OK, "{what}: the answer is 200");
    assert!(
        reply.cache_control.as_deref() == Some("no-store"),
        "{what}: the answer is no-store"
    );
    assert!(
        reply.text == INACTIVE,
        "{what}: an inactive answer is exactly the fixed body"
    );
}

fn assert_invalid_client(reply: &Reply, basic_attempted: bool, what: &str) {
    assert!(
        reply.status == StatusCode::UNAUTHORIZED,
        "{what}: the caller is refused with 401"
    );
    assert!(
        reply.body["error"] == "invalid_client",
        "{what}: the refusal is invalid_client"
    );
    assert!(
        reply.cache_control.as_deref() == Some("no-store"),
        "{what}: the refusal is no-store"
    );
    assert!(
        reply.www_authenticate.as_deref() == basic_attempted.then_some("Basic"),
        "{what}: the Basic challenge is sent only when Basic was attempted"
    );
}

/// A machine token, a fixture-shaped registration, and every caller of it.
async fn machine_cases(env: &Env, fixture: &Value, covered: &mut BTreeSet<String>) {
    let target = register(env, resource_body("Synthetic API B")).await;
    let caller = register(env, machine_body("Synthetic API A", &target.id)).await;
    let peer = register(env, machine_body("Synthetic API A2", &target.id)).await;
    let other = register(env, resource_body("Synthetic API C")).await;
    let token = machine_token(env, &caller).await;

    check_case(
        fixture,
        "owner",
        &inspect_as(env, &caller, &token).await,
        false,
        covered,
    );
    check_case(
        fixture,
        "target",
        &inspect_as(env, &target, &token).await,
        false,
        covered,
    );
    check_case(
        fixture,
        "peer",
        &inspect_as(env, &peer, &token).await,
        false,
        covered,
    );
    check_case(
        fixture,
        "other",
        &inspect_as(env, &other, &token).await,
        false,
        covered,
    );
    let public = introspect(
        env,
        None,
        &[("client_id", CLI_CLIENT_ID), ("token", token.as_str())],
    )
    .await;
    check_case(fixture, "public_caller", &public, false, covered);
    let wrong = Confidential {
        id: target.id.clone(),
        secret: format!("{}-not-the-secret", target.secret),
    };
    check_case(
        fixture,
        "bad_credential",
        &inspect_as(env, &wrong, &token).await,
        true,
        covered,
    );
}

/// Tokens that end by lifecycle: deletion, revocation, a missing target, a signed expiry, and an ID token.
async fn lifecycle_cases(env: &Env, fixture: &Value, covered: &mut BTreeSet<String>) {
    let target = register(env, resource_body("Synthetic API B lifecycle")).await;

    let gone = register(env, machine_body("Synthetic API A deleted", &target.id)).await;
    let gone_token = machine_token(env, &gone).await;
    delete_client(env, &gone).await;
    check_case(
        fixture,
        "deleted_caller",
        &inspect_as(env, &gone, &gone_token).await,
        true,
        covered,
    );

    let issuer = register(env, machine_body("Synthetic API A issuer", &target.id)).await;
    let issuer_token = machine_token(env, &issuer).await;
    delete_client(env, &issuer).await;
    check_case(
        fixture,
        "deleted_issuer",
        &inspect_as(env, &target, &issuer_token).await,
        false,
        covered,
    );

    let missing = register(env, resource_body("Synthetic API T")).await;
    let missing_caller = register(env, machine_body("Synthetic API A target", &missing.id)).await;
    let missing_token = machine_token(env, &missing_caller).await;
    delete_client(env, &missing).await;
    check_case(
        fixture,
        "missing_target",
        &inspect_as(env, &missing_caller, &missing_token).await,
        false,
        covered,
    );

    let revoker = register(env, machine_body("Synthetic API A revoked", &target.id)).await;
    let revoked_token = machine_token(env, &revoker).await;
    let revoke = post_form(
        &env.server,
        "/revoke",
        Some(&basic(&revoker.id, &revoker.secret)),
        &[("token", revoked_token.as_str())],
    )
    .await;
    assert!(
        revoke.status == StatusCode::OK,
        "the owner revocation is refused"
    );
    check_case(
        fixture,
        "revoked",
        &inspect_as(env, &target, &revoked_token).await,
        false,
        covered,
    );

    let now = now_secs();
    let expired = sign(
        env,
        &json!({
            "iss": env.issuer,
            "sub": format!("client:{}", revoker.id),
            "aud": target.id,
            "client_id": revoker.id,
            "scope": MACHINE_SCOPE,
            "iat": now - 900,
            "exp": now - 300,
            "jti": Uuid::new_v4().to_string(),
        }),
    )
    .await;
    check_case(
        fixture,
        "expired",
        &inspect_as(env, &target, &expired).await,
        false,
        covered,
    );

    let id_token = cli_id_token(env).await;
    check_case(
        fixture,
        "id",
        &inspect_as(env, &target, &id_token).await,
        false,
        covered,
    );
}

/// A rotated registration: its token still answers for the target, the new secret works, the old one does not.
async fn rotated_cases(env: &Env, fixture: &Value, covered: &mut BTreeSet<String>) {
    let target = register(env, resource_body("Synthetic API B rotated")).await;
    let mut rotated = register(env, machine_body("Synthetic API R", &target.id)).await;
    let token = machine_token(env, &rotated).await;
    check_case(
        fixture,
        "rotated_token",
        &inspect_as(env, &target, &token).await,
        false,
        covered,
    );
    let old = rotated.clone();
    rotate(env, &mut rotated).await;
    check_case(
        fixture,
        "new_credential",
        &inspect_as(env, &rotated, &token).await,
        false,
        covered,
    );
    check_case(
        fixture,
        "old_credential",
        &inspect_as(env, &old, &token).await,
        true,
        covered,
    );
}

/// A human app's refresh token: its owner sees it, another confidential client does not.
async fn human_cases(env: &Env, fixture: &Value, covered: &mut BTreeSet<String>) {
    let app = register(env, app_body("Synthetic Human App")).await;
    let other = register(env, resource_body("Synthetic API C human")).await;
    let human = human_tokens(env, &app).await;
    check_case(
        fixture,
        "refresh_owner",
        &inspect_as(env, &app, &human.refresh).await,
        false,
        covered,
    );
    check_case(
        fixture,
        "refresh_other",
        &inspect_as(env, &other, &human.refresh).await,
        false,
        covered,
    );
    // The hint is ignored: a refresh token under `token_type_hint=access_token` is still the exact refresh answer.
    let hinted = introspect(
        env,
        Some(&basic(&app.id, &app.secret)),
        &[
            ("token_type_hint", "access_token"),
            ("token", human.refresh.as_str()),
        ],
    )
    .await;
    assert_active_envelope(&hinted, "refresh under an access hint");
    assert!(
        sorted_keys(&hinted.body) == REFRESH_KEYS,
        "a refresh answer under an access hint has no token type or audience"
    );
}

async fn fixture_decisions_match_live_answers(backend: Backend) {
    let Some(env) = env(backend).await else {
        return;
    };
    let fixture: Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
    let mut covered = BTreeSet::new();
    machine_cases(&env, &fixture, &mut covered).await;
    lifecycle_cases(&env, &fixture, &mut covered).await;
    rotated_cases(&env, &fixture, &mut covered).await;
    human_cases(&env, &fixture, &mut covered).await;

    let expected: BTreeSet<String> = fixture["introspection"]
        .as_array()
        .expect("the fixture lists introspection cases")
        .iter()
        .map(|case| str_of(case, "name"))
        .filter(|name| !EXCLUDED.contains(&name.as_str()))
        .collect();
    assert!(
        covered == expected,
        "every fixture introspection case is judged live, except the named exclusions"
    );
}

async fn caller_authentication_is_separate_from_token_state(backend: Backend) {
    let Some(env) = env(backend).await else {
        return;
    };
    let target = register(&env, resource_body("Synthetic API B auth")).await;
    let caller = register(&env, machine_body("Synthetic API A auth", &target.id)).await;
    let token = machine_token(&env, &caller).await;
    let unknown = "synthetic-unknown-token";
    let wrong_secret = format!("{}-not-the-secret", caller.secret);

    // Each row is an authentication failure. It is answered the same way whatever the token is.
    let rows: [AuthRow; 5] = [
        (
            "public client",
            None,
            vec![("client_id", CLI_CLIENT_ID)],
            false,
        ),
        (
            "wrong secret by Basic",
            Some(basic(&caller.id, &wrong_secret)),
            vec![],
            true,
        ),
        (
            "wrong secret in the form",
            None,
            vec![
                ("client_id", caller.id.as_str()),
                ("client_secret", wrong_secret.as_str()),
            ],
            false,
        ),
        (
            "unknown client",
            None,
            vec![("client_id", "synthetic-unknown-client")],
            false,
        ),
        ("no credential", None, vec![], false),
    ];
    for (label, authorization, extra, basic_attempted) in rows {
        let mut answers = Vec::new();
        for candidate in [token.as_str(), unknown] {
            let mut pairs = extra.clone();
            pairs.push(("token", candidate));
            let reply = introspect(&env, authorization.as_deref(), &pairs).await;
            assert_invalid_client(&reply, basic_attempted, label);
            answers.push(reply.text);
        }
        assert!(
            answers[0] == answers[1],
            "an authentication failure does not depend on the token"
        );
    }

    let via_basic = inspect_as(&env, &caller, &token).await;
    assert_active_envelope(&via_basic, "Basic credentials");
    let via_form = introspect(
        &env,
        None,
        &[
            ("client_id", caller.id.as_str()),
            ("client_secret", caller.secret.as_str()),
            ("token", token.as_str()),
        ],
    )
    .await;
    assert_active_envelope(&via_form, "form credentials");
}

async fn active_answers_have_exact_fields(backend: Backend) {
    let Some(env) = env(backend).await else {
        return;
    };
    let target = register(&env, resource_body("Synthetic API B fields")).await;
    let caller = register(&env, machine_body("Synthetic API A fields", &target.id)).await;
    let machine = machine_token(&env, &caller).await;
    let answer = inspect_as(&env, &target, &machine).await;
    assert_active_envelope(&answer, "machine access");
    assert!(
        sorted_keys(&answer.body) == ACCESS_KEYS,
        "a machine access answer has exactly the access fields"
    );
    let claims = verified_claims(&env, &machine).await;
    assert!(
        answer.body["iss"] == claims["iss"]
            && answer.body["sub"] == claims["sub"]
            && answer.body["aud"] == claims["aud"]
            && answer.body["client_id"] == claims["client_id"]
            && answer.body["scope"] == claims["scope"]
            && answer.body["iat"] == claims["iat"]
            && answer.body["exp"] == claims["exp"],
        "a machine access answer matches the verified claims"
    );
    assert!(
        answer.body["token_type"] == "Bearer",
        "a machine access answer is a Bearer token"
    );

    let app = register(&env, app_body("Synthetic Human App fields")).await;
    let human = human_tokens(&env, &app).await;
    let access = inspect_as(&env, &app, &human.access).await;
    assert_active_envelope(&access, "human access");
    assert!(
        sorted_keys(&access.body) == ACCESS_KEYS,
        "a human access answer has exactly the access fields"
    );
    let claims = verified_claims(&env, &human.access).await;
    assert!(
        access.body["aud"] == claims["aud"]
            && access.body["client_id"] == claims["client_id"]
            && access.body["sub"] == claims["sub"]
            && access.body["scope"] == claims["scope"]
            && access.body["exp"] == claims["exp"],
        "a human access answer matches the verified claims"
    );

    let refresh = inspect_as(&env, &app, &human.refresh).await;
    assert_active_envelope(&refresh, "refresh");
    assert!(
        sorted_keys(&refresh.body) == REFRESH_KEYS,
        "a refresh answer has exactly the refresh fields and no token type or audience"
    );
    let id_claims = payload(&human.id_token);
    assert!(
        refresh.body["sub"] == id_claims["sub"]
            && refresh.body["client_id"].as_str() == Some(app.id.as_str())
            && refresh.body["scope"].as_str() == Some(human.scope.as_str())
            && refresh.body["exp"].is_i64(),
        "a refresh answer names its owner, subject, scope and whole-second expiry"
    );
}

/// The claims of a token the server issued, with the listed fields replaced. A `Null` value removes the field. The
/// result is signed again by the caller, so only the listed fields differ from the original.
fn with_claims(base: &Value, changes: &[(&str, Value)]) -> Value {
    let mut claims = base.clone();
    let object = claims.as_object_mut().expect("the claims are an object");
    for (name, value) in changes {
        if value.is_null() {
            object.remove(*name);
        } else {
            object.insert((*name).to_owned(), value.clone());
        }
    }
    claims
}

/// Inspects the unchanged token as `caller`, requires it to be active, then requires each re-signed variant to be
/// inactive. The baseline comes first, so each refusal is caused by its one changed field and nothing else.
async fn assert_variants_inactive(
    env: &Env,
    caller: &Confidential,
    base_token: &str,
    variants: &[(&str, Vec<(&str, Value)>)],
) {
    let baseline = inspect_as(env, caller, base_token).await;
    assert_active_envelope(&baseline, "the unchanged token, before the variants");
    let base_claims = verified_claims(env, base_token).await;
    for (label, changes) in variants {
        let token = sign(env, &with_claims(&base_claims, changes)).await;
        let reply = inspect_as(env, caller, &token).await;
        assert_inactive(&reply, label);
    }
}

/// Foreign, expired, ID and unknown tokens, and the other client's access and refresh tokens, all inactive.
async fn assert_foreign_tokens_inactive(env: &Env, fixed: &Fixed, now: i64) {
    let foreign = sign(
        env,
        &json!({
            "iss": "https://foreign-issuer.example.test",
            "sub": format!("client:{}", fixed.caller.id),
            "aud": fixed.target.id,
            "client_id": fixed.caller.id,
            "scope": MACHINE_SCOPE,
            "iat": now,
            "exp": now + 600,
            "jti": Uuid::new_v4().to_string(),
        }),
    )
    .await;
    let expired = sign(
        env,
        &json!({
            "iss": env.issuer,
            "sub": format!("client:{}", fixed.caller.id),
            "aud": fixed.target.id,
            "client_id": fixed.caller.id,
            "scope": MACHINE_SCOPE,
            "iat": now - 900,
            "exp": now - 300,
            "jti": Uuid::new_v4().to_string(),
        }),
    )
    .await;
    let cases = [
        (
            "unknown",
            "synthetic-unknown-token".to_owned(),
            &fixed.caller,
        ),
        ("tampered", tampered(&fixed.machine), &fixed.target),
        ("foreign issuer", foreign, &fixed.target),
        ("expired", expired, &fixed.target),
        ("ID token", fixed.id_token.clone(), &fixed.target),
        ("other client's access", fixed.machine.clone(), &fixed.other),
        (
            "other client's refresh",
            fixed.human.refresh.clone(),
            &fixed.other,
        ),
    ];
    for (label, token, caller) in cases {
        assert_inactive(&inspect_as(env, caller, &token).await, label);
    }
}

/// The shared fixtures for the identical-inactive test: a machine pair, a human app, and tokens of each kind.
struct Fixed {
    target: Confidential,
    caller: Confidential,
    other: Confidential,
    app: Confidential,
    machine: String,
    human: Human,
    id_token: String,
}

async fn fixed_tokens(env: &Env) -> Fixed {
    let target = register(env, resource_body("Synthetic API B inactive")).await;
    let caller = register(env, machine_body("Synthetic API A inactive", &target.id)).await;
    let other = register(env, resource_body("Synthetic API C inactive")).await;
    let app = register(env, app_body("Synthetic Human App inactive")).await;
    let machine = machine_token(env, &caller).await;
    let human = human_tokens(env, &app).await;
    let id_token = cli_id_token(env).await;
    Fixed {
        target,
        caller,
        other,
        app,
        machine,
        human,
        id_token,
    }
}

async fn inactive_answers_are_identical(backend: Backend) {
    let Some(env) = env(backend).await else {
        return;
    };
    let fixed = fixed_tokens(&env).await;
    let now = now_secs();

    // Re-signed copies of the real human token. Only `sid` or `grant` differs, and the baseline is active first.
    assert_variants_inactive(
        &env,
        &fixed.app,
        &fixed.human.access,
        &[
            (
                "malformed session",
                vec![("sid", json!("not-a-session-id"))],
            ),
            (
                "malformed grant",
                vec![("grant", json!("not-a-grant-reference"))],
            ),
        ],
    )
    .await;
    assert_foreign_tokens_inactive(&env, &fixed, now).await;
}

/// Signed variants of real tokens with one blank identifier or scope, or with invalid times. Each is inactive for
/// the same caller that is active for the unchanged token.
async fn blank_and_invalid_claims_are_inactive(backend: Backend) {
    let Some(env) = env(backend).await else {
        return;
    };
    let fixed = fixed_tokens(&env).await;
    let blank_scope = |value: &'static str| ("scope", json!(value));
    let blank_jti = |value: &'static str| ("jti", json!(value));
    let invalid_times = || {
        vec![
            ("iat", json!(i64::MIN / 2)),
            ("exp", json!(300_000_000_000_000_i64)),
        ]
    };
    let machine_changes: Vec<(&str, Vec<(&str, Value)>)> = vec![
        ("blank scope", vec![blank_scope("")]),
        ("whitespace scope", vec![blank_scope("   ")]),
        ("blank jti", vec![blank_jti("")]),
        ("whitespace jti", vec![blank_jti("  ")]),
        ("blank audience", vec![("aud", json!(" "))]),
        ("blank client", vec![("client_id", json!(""))]),
        (
            "iat after exp",
            vec![("iat", json!(fixed_exp(&fixed.machine) + 1))],
        ),
        (
            "iat equal to exp",
            vec![("iat", json!(fixed_exp(&fixed.machine)))],
        ),
        ("out-of-range times", invalid_times()),
    ];
    assert_variants_inactive(&env, &fixed.target, &fixed.machine, &machine_changes).await;

    let human_base = fixed.human.access.clone();
    let human_changes: Vec<(&str, Vec<(&str, Value)>)> = vec![
        ("blank human scope", vec![blank_scope("")]),
        ("whitespace human scope", vec![blank_scope("\t ")]),
        ("blank human jti", vec![blank_jti("")]),
        ("whitespace human jti", vec![blank_jti("  ")]),
        ("blank human subject", vec![("sub", json!(" "))]),
        (
            "human iat after exp",
            vec![("iat", json!(fixed_exp(&human_base) + 1))],
        ),
        ("human out-of-range times", invalid_times()),
    ];
    assert_variants_inactive(&env, &fixed.app, &human_base, &human_changes).await;
}

/// The `exp` of a token the server issued, read from its verified claims.
fn fixed_exp(token: &str) -> i64 {
    payload(token)["exp"].as_i64().expect("an integer expiry")
}

/// A refusal: the given status and OAuth error, `no-store`, and no `active` field in the body.
fn assert_refusal(reply: &Reply, status: StatusCode, error: &str, what: &str) {
    assert!(
        reply.status == status,
        "{what}: the refusal status is fixed"
    );
    assert!(
        reply.body["error"] == error,
        "{what}: the OAuth error is fixed"
    );
    assert!(
        reply.cache_control.as_deref() == Some("no-store"),
        "{what}: the refusal is no-store"
    );
    assert!(
        reply.body.get("active").is_none(),
        "{what}: a refusal has no active field"
    );
}

async fn request_errors_follow_the_revocation_rules(backend: Backend) {
    let Some(env) = env(backend).await else {
        return;
    };
    let target = register(&env, resource_body("Synthetic API B errors")).await;
    let caller = register(&env, machine_body("Synthetic API A errors", &target.id)).await;
    let token = machine_token(&env, &caller).await;
    method_and_body_refusals(&env, &token).await;
    credential_refusals(&env, &caller, &token).await;
    ignored_fields_change_nothing(&env, &caller, &token).await;
}

/// The method and the body: a GET, a non-form body, a repeated token, and a body over the limit.
async fn method_and_body_refusals(env: &Env, token: &str) {
    let get = reply(
        plain_client()
            .get(env.server.base.join("/introspect").expect("endpoint path"))
            .send()
            .await
            .expect("send a GET"),
    )
    .await;
    assert_refusal(
        &get,
        StatusCode::METHOD_NOT_ALLOWED,
        "invalid_request",
        "a GET",
    );
    assert!(get.allow.as_deref() == Some("POST"), "the 405 names POST");

    let json_body = reply(
        plain_client()
            .post(env.server.base.join("/introspect").expect("endpoint path"))
            .header(CONTENT_TYPE, "application/json")
            .body(json!({ "token": token }).to_string())
            .send()
            .await
            .expect("send a JSON body"),
    )
    .await;
    assert_refusal(
        &json_body,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a body that is not a form",
    );

    let repeated = introspect(
        env,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", token),
            ("token", token),
        ],
    )
    .await;
    assert_refusal(
        &repeated,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a repeated token",
    );

    let oversized = "a".repeat(9 * 1024);
    let too_large = introspect(
        env,
        None,
        &[("client_id", CLI_CLIENT_ID), ("token", &oversized)],
    )
    .await;
    assert_refusal(
        &too_large,
        StatusCode::PAYLOAD_TOO_LARGE,
        "invalid_request",
        "a body over the limit",
    );
}

/// The client credentials and the token parameter: mixed methods, repeated credentials, and a missing or empty token.
async fn credential_refusals(env: &Env, caller: &Confidential, token: &str) {
    let basic_caller = basic(&caller.id, &caller.secret);

    let mixed = introspect(
        env,
        Some(&basic_caller),
        &[("client_secret", caller.secret.as_str()), ("token", token)],
    )
    .await;
    assert_refusal(
        &mixed,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "Basic and form secrets",
    );

    let repeated_client = introspect(
        env,
        None,
        &[
            ("client_id", caller.id.as_str()),
            ("client_id", caller.id.as_str()),
            ("client_secret", caller.secret.as_str()),
            ("token", token),
        ],
    )
    .await;
    assert_refusal(
        &repeated_client,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a repeated client_id",
    );

    let repeated_secret = introspect(
        env,
        None,
        &[
            ("client_id", caller.id.as_str()),
            ("client_secret", caller.secret.as_str()),
            ("client_secret", caller.secret.as_str()),
            ("token", token),
        ],
    )
    .await;
    assert_refusal(
        &repeated_secret,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a repeated client_secret",
    );

    let missing = introspect(env, Some(&basic_caller), &[]).await;
    assert_refusal(
        &missing,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a confidential caller without a token",
    );
    let empty = introspect(env, Some(&basic_caller), &[("token", "")]).await;
    assert_refusal(
        &empty,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "an empty token",
    );

    let public_missing = introspect(env, None, &[("client_id", CLI_CLIENT_ID)]).await;
    assert_invalid_client(&public_missing, false, "a public caller without a token");
}

/// Hints and unknown fields, singly or repeated, change nothing: the token is still active for its owner.
async fn ignored_fields_change_nothing(env: &Env, caller: &Confidential, token: &str) {
    let basic_caller = basic(&caller.id, &caller.secret);
    let hinted = introspect(
        env,
        Some(&basic_caller),
        &[("token_type_hint", "bogus"), ("token", token)],
    )
    .await;
    assert_active_envelope(&hinted, "an unsupported hint");
    let repeated_hint = introspect(
        env,
        Some(&basic_caller),
        &[
            ("token_type_hint", "refresh_token"),
            ("token_type_hint", "access_token"),
            ("token", token),
        ],
    )
    .await;
    assert_active_envelope(&repeated_hint, "repeated hints");
    let repeated_unknown = introspect(
        env,
        Some(&basic_caller),
        &[("extra", "one"), ("extra", "two"), ("token", token)],
    )
    .await;
    assert_active_envelope(&repeated_unknown, "a repeated unknown field");
}

/// The shared client bucket: `/token` and `/introspect` charge the same budget per client, and a distinct client has
/// its own. The IP window is far above this cap, so only the client bucket can refuse here.
async fn shared_client_bucket_spans_token_and_introspection(backend: Backend) {
    let Some(server) = TestServer::try_start_with(
        backend,
        TestOptions {
            rate_limits: Some(RateLimits {
                client: 2,
                ..RateLimits::default()
            }),
            ..TestOptions::default()
        },
    )
    .await
    else {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let env = env_on(server).await;
    let target = register(&env, resource_body("Synthetic API B bucket")).await;
    let owner = register(&env, machine_body("Synthetic API A bucket", &target.id)).await;
    let other_target = register(&env, resource_body("Synthetic API C bucket")).await;
    let other_owner = register(
        &env,
        machine_body("Synthetic API A2 bucket", &other_target.id),
    )
    .await;

    // The owner's budget of two: its token grant, then its own introspection.
    let token = machine_token(&env, &owner).await;
    assert_active_envelope(
        &inspect_as(&env, &owner, &token).await,
        "the owner within its budget",
    );

    // The budget is spent. Both the introspection and a token grant are refused.
    let refused = inspect_as(&env, &owner, &token).await;
    assert_refusal(
        &refused,
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        "introspection over the client budget",
    );
    assert!(
        refused
            .retry_after
            .as_deref()
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|seconds| seconds > 0),
        "the client-bucket 429 carries a positive whole-second Retry-After"
    );
    let grant = post_form(
        &env.server,
        "/token",
        Some(&basic(&owner.id, &owner.secret)),
        &[
            ("grant_type", "client_credentials"),
            ("scope", MACHINE_SCOPE),
        ],
    )
    .await;
    assert_refusal(
        &grant,
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        "a token grant over the client budget",
    );

    // A distinct client has its own budget, for a distinct target.
    let other_token = machine_token(&env, &other_owner).await;
    assert_active_envelope(
        &inspect_as(&env, &other_target, &other_token).await,
        "a distinct client and target within their own budget",
    );
}

async fn throttled_and_failed_requests_never_look_inactive(backend: Backend) {
    // Three token-IP charges cover the admin's token, the caller's machine token, and one
    // introspection by the target, which is the last available charge in the window. The fourth request is throttled, and so is any
    // request from the same address, whichever client sends it.
    let limits = RateLimits {
        token_ip: 3,
        ..RateLimits::default()
    };
    let Some(server) = TestServer::try_start_with(
        backend,
        TestOptions {
            rate_limits: Some(limits),
            ..TestOptions::default()
        },
    )
    .await
    else {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let env = env_on(server).await;
    let target = register(&env, resource_body("Synthetic API B throttle")).await;
    let caller = register(&env, machine_body("Synthetic API A throttle", &target.id)).await;
    let token = machine_token(&env, &caller).await;
    let admitted = inspect_as(&env, &target, &token).await;
    assert_active_envelope(&admitted, "the request inside the window");

    let throttled = inspect_as(&env, &target, &token).await;
    assert_refusal(
        &throttled,
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        "the request over the IP window",
    );
    assert!(
        throttled
            .retry_after
            .as_deref()
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|seconds| seconds > 0),
        "the 429 carries a positive whole-second Retry-After"
    );

    // The owner's own revocation from the same address is charged to the spent window too. It is refused before
    // its token is read, with the same fixed refusal, so no active field can appear.
    let revoke = post_form(
        &env.server,
        "/revoke",
        Some(&basic(&caller.id, &caller.secret)),
        &[("token", token.as_str())],
    )
    .await;
    assert_refusal(
        &revoke,
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        "the owner's revoke from the spent address window",
    );
    assert!(
        revoke
            .retry_after
            .as_deref()
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|seconds| seconds > 0),
        "the revoke refusal carries a positive whole-second Retry-After"
    );

    let Some(failing) = start_or_skip(backend).await else {
        return;
    };
    let failing_env = env_on(failing).await;
    let failing_target = register(&failing_env, resource_body("Synthetic API B failing")).await;
    let failing_caller = register(
        &failing_env,
        machine_body("Synthetic API A failing", &failing_target.id),
    )
    .await;
    let failing_token = machine_token(&failing_env, &failing_caller).await;
    failing_env.server.close_database_for_tests().await;
    let failed = inspect_as(&failing_env, &failing_target, &failing_token).await;
    assert_refusal(
        &failed,
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        "a database fault",
    );
}

async fn discovery_advertises_introspection(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let raw: Value = plain_client()
        .get(
            server
                .base
                .join("/.well-known/openid-configuration")
                .expect("discovery path"),
        )
        .send()
        .await
        .expect("request discovery")
        .json()
        .await
        .expect("a JSON document");
    let issuer = str_of(&raw, "issuer");
    assert!(
        raw["introspection_endpoint"] == json!(format!("{issuer}/introspect")),
        "the introspection endpoint is the issuer plus /introspect"
    );
    assert!(
        raw["introspection_endpoint_auth_methods_supported"]
            == json!(["client_secret_basic", "client_secret_post"]),
        "introspection accepts the two confidential methods and no others"
    );

    let mut older = raw.clone();
    let object = older.as_object_mut().expect("an object");
    object.remove("introspection_endpoint");
    object.remove("introspection_endpoint_auth_methods_supported");
    let parsed: Discovery =
        serde_json::from_value(older).expect("a document from before the fields still parses");
    assert!(
        parsed.issuer == issuer,
        "the older document keeps its issuer"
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
    fixture_decisions_match_live_answers,
    caller_authentication_is_separate_from_token_state,
    active_answers_have_exact_fields,
    inactive_answers_are_identical,
    blank_and_invalid_claims_are_inactive,
    request_errors_follow_the_revocation_rules,
    throttled_and_failed_requests_never_look_inactive,
    shared_client_bucket_spans_token_and_introspection,
    discovery_advertises_introspection,
);
