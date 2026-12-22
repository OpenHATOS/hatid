//! HTTP acceptance coverage for service credentials, based on the shared audience fixture.
//!
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set. The tests use
//! only the compiled public HTTP surface and the existing `list_audit` test read; no future store API
//! is called. Secrets, tokens and JTI values are not printed in diagnostics.

mod common;

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::*;
use hatid::CLI_CLIENT_ID;
use hatid::oidc::Discovery;
use hatid_server::store::AuditRow;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use reqwest::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

const FIXTURE: &str = include_str!("../../hatid/tests/fixtures/api-audiences-v1.json");
const ADMIN_SCOPE: &str = "openid profile groups hatid:admin";
const APP_REDIRECT: &str = "https://app.example.test/callback";
const LOOPBACK_REDIRECT: &str = "http://127.0.0.1:53817/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const SERVICE_ISSUED: &str = "token.service_issued";
const ACCESS_REVOKED: &str = "token.access_revoked";

struct ConfidentialClient {
    id: String,
    secret: String,
}

struct IssuedToken {
    token: String,
    claims: Value,
}

struct Matrix {
    server: TestServer,
    admin: String,
    fixture: Value,
    discovery: Discovery,
    jwks: Value,
    resource_b: ConfidentialClient,
    resource_c: ConfidentialClient,
    human: ConfidentialClient,
    public_id: String,
    caller: ConfidentialClient,
    peer: ConfidentialClient,
}

struct Reply {
    status: StatusCode,
    cache_control: Option<String>,
    www_authenticate: Option<String>,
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
    let text = response.text().await.expect("read the response body");
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Reply {
        status,
        cache_control,
        www_authenticate,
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

fn basic(client_id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{client_id}:{secret}")))
}

fn now_secs() -> i64 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_secs();
    i64::try_from(seconds).expect("the clock fits an i64")
}

fn string_list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("a JSON array")
        .iter()
        .map(|item| item.as_str().expect("a string item").to_owned())
        .collect()
}

fn fixture_valid_scopes(fixture: &Value) -> Vec<String> {
    fixture["scope_registration"]
        .as_array()
        .expect("scope registration vectors")
        .iter()
        .find(|entry| entry["valid"] == json!(true))
        .map(|entry| string_list(&entry["scopes"]))
        .expect("a valid registration scope vector")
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

fn machine_body(name: &str, target: &str, scopes: &[String]) -> Value {
    json!({
        "name": name,
        "client_type": "confidential",
        "redirect_uris": [],
        "grant_types": ["client_credentials"],
        "scopes": scopes,
        "skip_consent": false,
        "target_client_id": target,
    })
}

fn human_body(name: &str, client_type: &str) -> Value {
    json!({
        "name": name,
        "client_type": client_type,
        "redirect_uris": [APP_REDIRECT],
        "grant_types": ["authorization_code", "refresh_token"],
        "scopes": ["openid", "profile", "offline_access"],
        "skip_consent": true,
    })
}

async fn admin_auth(server: &TestServer) -> String {
    let (session, _passkey) = register_admin_with_passkey(server, "synthetic-admin").await;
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
    let token = issued.body["access_token"]
        .as_str()
        .expect("admin token response carries an access token");
    format!("Bearer {token}")
}

async fn check_discovery(server: &TestServer) -> Discovery {
    let response = plain_client()
        .get(
            server
                .base
                .join("/.well-known/openid-configuration")
                .expect("discovery path"),
        )
        .send()
        .await
        .expect("request discovery");
    assert!(response.status() == StatusCode::OK, "discovery was refused");
    let doc: Discovery = response.json().await.expect("discovery JSON");
    let issuer = server.base.as_str().trim_end_matches('/');
    assert!(doc.issuer == issuer, "discovery issuer matches the server");
    assert!(
        doc.token_endpoint == format!("{issuer}/token"),
        "discovery token endpoint is the issuer endpoint"
    );
    assert!(
        doc.jwks_uri == format!("{issuer}/jwks"),
        "discovery JWKS URI is the issuer endpoint"
    );
    assert!(
        doc.grant_types_supported
            .iter()
            .any(|grant| grant == "client_credentials"),
        "discovery advertises the client_credentials grant"
    );
    for grant in [
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code",
    ] {
        assert!(
            doc.grant_types_supported.iter().any(|item| item == grant),
            "discovery keeps the human grants"
        );
    }
    for scope in [
        "openid",
        "profile",
        "email",
        "groups",
        "offline_access",
        "hatid:admin",
    ] {
        assert!(
            doc.scopes_supported.iter().any(|item| item == scope),
            "discovery keeps the supported human scopes"
        );
    }
    doc
}

async fn fetch_jwks(discovery: &Discovery) -> Value {
    let response = plain_client()
        .get(&discovery.jwks_uri)
        .send()
        .await
        .expect("request JWKS");
    assert!(response.status() == StatusCode::OK, "JWKS was refused");
    let jwks: Value = response.json().await.expect("JWKS JSON");
    assert!(
        jwks["keys"].as_array().is_some_and(|keys| !keys.is_empty()),
        "JWKS publishes at least one key"
    );
    jwks
}

fn assert_resource_shape(client: &Value, what: &str) {
    assert!(
        client["client_type"].as_str() == Some("confidential"),
        "{what}: resource registration is confidential"
    );
    assert!(
        client["redirect_uris"] == json!([]),
        "{what}: resource registration has no redirect URIs"
    );
    assert!(
        client["grant_types"] == json!([]),
        "{what}: resource registration has no grants"
    );
    assert!(
        client["scopes"] == json!([]),
        "{what}: resource registration has no scopes"
    );
    assert!(
        client["skip_consent"].as_bool() == Some(false),
        "{what}: resource registration does not skip consent"
    );
    assert!(
        client["post_logout_redirect_uris"] == json!([]),
        "{what}: resource registration has no post-logout URIs"
    );
    assert!(
        client.get("target_client_id").is_none(),
        "{what}: resource registration omits the target field"
    );
}

fn assert_machine_shape(client: &Value, target: &str, scopes: &[String], what: &str) {
    assert!(
        client["client_type"].as_str() == Some("confidential"),
        "{what}: machine caller is confidential"
    );
    assert!(
        client["redirect_uris"] == json!([]),
        "{what}: machine caller has no redirect URIs"
    );
    assert!(
        client["grant_types"] == json!(["client_credentials"]),
        "{what}: machine caller has exactly the client_credentials grant"
    );
    assert!(
        client["scopes"] == json!(scopes),
        "{what}: machine caller has the explicit fixture scopes"
    );
    assert!(
        client["skip_consent"].as_bool() == Some(false),
        "{what}: machine caller does not skip consent"
    );
    assert!(
        client["post_logout_redirect_uris"] == json!([]),
        "{what}: machine caller has no post-logout URIs"
    );
    assert!(
        client["target_client_id"].as_str() == Some(target),
        "{what}: machine target matches the registered target"
    );
}

fn registered_from(reply: &Reply, what: &str) -> ConfidentialClient {
    assert!(
        reply.status == StatusCode::CREATED,
        "{what} registration was refused"
    );
    assert!(
        reply.cache_control.as_deref() == Some("no-store"),
        "{what} registration response is no-store"
    );
    assert!(
        reply.body["client_secret"]
            .as_str()
            .is_some_and(|secret| !secret.is_empty()),
        "{what} registration returns a one-time secret"
    );
    ConfidentialClient {
        id: reply.body["client"]["id"]
            .as_str()
            .expect("registered client ID")
            .to_owned(),
        secret: reply.body["client_secret"]
            .as_str()
            .expect("registered client secret")
            .to_owned(),
    }
}

async fn create_resource(server: &TestServer, auth: &str, name: &str) -> ConfidentialClient {
    let reply = api(
        server,
        Method::POST,
        "/api/v1/clients",
        Some(auth),
        Some(resource_body(name)),
    )
    .await;
    let client = registered_from(&reply, "resource-only");
    assert_resource_shape(&reply.body["client"], "resource-only registration");
    client
}

async fn create_machine(
    server: &TestServer,
    auth: &str,
    name: &str,
    target: &str,
    scopes: &[String],
    what: &str,
) -> ConfidentialClient {
    let reply = api(
        server,
        Method::POST,
        "/api/v1/clients",
        Some(auth),
        Some(machine_body(name, target, scopes)),
    )
    .await;
    let client = registered_from(&reply, what);
    assert_machine_shape(&reply.body["client"], target, scopes, what);
    client
}

async fn create_public_and_human(server: &TestServer, auth: &str) -> (String, ConfidentialClient) {
    let public = api(
        server,
        Method::POST,
        "/api/v1/clients",
        Some(auth),
        Some(human_body("Synthetic public", "public")),
    )
    .await;
    assert!(
        public.status == StatusCode::CREATED,
        "public client registration was refused"
    );
    assert!(
        public.body["client_secret"].is_null(),
        "public client registration carries no secret"
    );
    let public_id = public.body["client"]["id"]
        .as_str()
        .expect("public client ID")
        .to_owned();

    let human_reply = api(
        server,
        Method::POST,
        "/api/v1/clients",
        Some(auth),
        Some(human_body("Synthetic human RP", "confidential")),
    )
    .await;
    let human = registered_from(&human_reply, "human confidential");
    (public_id, human)
}

async fn setup(backend: Backend) -> Option<Matrix> {
    let server = start_or_skip(backend).await?;
    let fixture: Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
    assert!(fixture["version"] == json!(1), "fixture version is one");
    let discovery = check_discovery(&server).await;
    let jwks = fetch_jwks(&discovery).await;
    let admin = admin_auth(&server).await;

    let resource_b = create_resource(&server, &admin, "Synthetic API B").await;
    let resource_c = create_resource(&server, &admin, "Synthetic API C").await;
    let (public_id, human) = create_public_and_human(&server, &admin).await;
    let scopes = fixture_valid_scopes(&fixture);
    let caller = create_machine(
        &server,
        &admin,
        "Synthetic API A",
        &resource_b.id,
        &scopes,
        "machine caller",
    )
    .await;
    let peer = create_machine(
        &server,
        &admin,
        "Synthetic API A2",
        &resource_b.id,
        &scopes,
        "machine peer",
    )
    .await;
    Some(Matrix {
        server,
        admin,
        fixture,
        discovery,
        jwks,
        resource_b,
        resource_c,
        human,
        public_id,
        caller,
        peer,
    })
}

fn assert_oauth_refusal(reply: &Reply, status: StatusCode, error: &str, what: &str) {
    assert!(reply.status == status, "{what}: unexpected refusal status");
    assert!(
        reply.cache_control.as_deref() == Some("no-store"),
        "{what}: refusal is no-store"
    );
    assert!(
        reply.body["error"].as_str() == Some(error),
        "{what}: unexpected OAuth error code"
    );
    assert!(
        reply.body.get("access_token").is_none()
            && reply.body.get("id_token").is_none()
            && reply.body.get("refresh_token").is_none(),
        "{what}: refusal carries no token"
    );
}

fn assert_token_response(reply: &Reply, scope: &str, what: &str) {
    assert!(reply.status == StatusCode::OK, "{what}: issuance failed");
    assert!(
        reply.cache_control.as_deref() == Some("no-store"),
        "{what}: token response is no-store"
    );
    let object = reply
        .body
        .as_object()
        .expect("token response is a JSON object");
    assert!(object.len() == 4, "{what}: token response has four fields");
    for key in ["access_token", "token_type", "expires_in", "scope"] {
        assert!(
            object.contains_key(key),
            "{what}: token response field missing"
        );
    }
    assert!(
        reply.body["token_type"].as_str() == Some("Bearer"),
        "{what}: token type is Bearer"
    );
    assert!(
        reply.body["expires_in"]
            .as_u64()
            .is_some_and(|n| (1..=600).contains(&n)),
        "{what}: remaining lifetime is positive and bounded"
    );
    assert!(
        reply.body["scope"].as_str() == Some(scope),
        "{what}: token scope is the granted scope"
    );
    assert!(
        reply.body["access_token"]
            .as_str()
            .is_some_and(|token| !token.is_empty()),
        "{what}: token response carries an access token"
    );
    assert!(
        reply.body.get("id_token").is_none() && reply.body.get("refresh_token").is_none(),
        "{what}: service issuance provides no ID or refresh token"
    );
}

fn access_token_of(reply: &Reply, what: &str) -> String {
    reply.body["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("{what}: missing access token"))
        .to_owned()
}

async fn issue_basic(server: &TestServer, client: &ConfidentialClient, scope: &str) -> Reply {
    let auth = basic(&client.id, &client.secret);
    post_form(
        server,
        "/token",
        Some(&auth),
        &[("grant_type", "client_credentials"), ("scope", scope)],
    )
    .await
}

async fn issue_form(server: &TestServer, client: &ConfidentialClient, scope: &str) -> Reply {
    post_form(
        server,
        "/token",
        None,
        &[
            ("grant_type", "client_credentials"),
            ("scope", scope),
            ("client_id", client.id.as_str()),
            ("client_secret", client.secret.as_str()),
        ],
    )
    .await
}

async fn userinfo(server: &TestServer, authorization: Option<&str>) -> Reply {
    let mut request = plain_client().get(server.base.join("/userinfo").expect("userinfo path"));
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    reply(request.send().await.expect("request userinfo")).await
}

async fn audit_rows(server: &TestServer, action: &str) -> Vec<AuditRow> {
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

async fn audit_snapshot(server: &TestServer, action: &str) -> HashSet<Uuid> {
    audit_rows(server, action)
        .await
        .into_iter()
        .map(|event| event.id)
        .collect()
}

async fn new_audit_rows(
    server: &TestServer,
    action: &str,
    before: &HashSet<Uuid>,
) -> Vec<AuditRow> {
    audit_rows(server, action)
        .await
        .into_iter()
        .filter(|event| !before.contains(&event.id))
        .collect()
}

async fn audit_count(server: &TestServer, action: &str) -> usize {
    audit_rows(server, action).await.len()
}

fn assert_service_audit(events: &[AuditRow], client_id: &str, target_id: &str, what: &str) {
    let expected = json!({
        "client_id": client_id,
        "target_client_id": target_id,
    });
    for event in events {
        assert!(event.actor.is_none(), "{what}: service event actor is None");
        assert!(
            event.detail == expected,
            "{what}: service event detail has exactly client and target IDs"
        );
    }
}

fn verify_machine_token(
    jwks: &Value,
    token: &str,
    issuer: &str,
    audience: &str,
    clock_secs: i64,
) -> Result<Value, &'static str> {
    let header = decode_header(token).map_err(|_| "token header is invalid")?;
    if header.alg != Algorithm::ES256 {
        return Err("token algorithm is not ES256");
    }
    let kid = header.kid.ok_or("token header has no key ID")?;
    let keys = jwks["keys"].as_array().ok_or("JWKS has no key list")?;
    let key = keys
        .iter()
        .find(|key| key["kid"].as_str() == Some(kid.as_str()))
        .ok_or("JWKS does not publish the token key")?;
    let decoding = DecodingKey::from_ec_components(
        key["x"].as_str().ok_or("JWK has no x coordinate")?,
        key["y"].as_str().ok_or("JWK has no y coordinate")?,
    )
    .map_err(|_| "JWK is not a P-256 key")?;
    let mut validation = Validation::new(Algorithm::ES256);
    validation.leeway = 0;
    validation.validate_exp = false;
    validation.set_required_spec_claims(&["iss", "sub", "aud", "exp", "iat"]);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[audience]);
    let claims = decode::<Value>(token, &decoding, &validation)
        .map_err(|_| "signature or registered claims rejected")?
        .claims;
    let exp = claims["exp"].as_i64().ok_or("exp is not an integer")?;
    let iat = claims["iat"].as_i64().ok_or("iat is not an integer")?;
    if exp <= iat {
        return Err("exp is not after iat");
    }
    if exp <= clock_secs {
        return Err("token is expired at the verifier clock");
    }
    if iat > clock_secs + 5 {
        return Err("token was issued after the verifier clock");
    }
    Ok(claims)
}

fn verify_recipient(
    jwks: &Value,
    token: &str,
    issuer: &str,
    api_id: &str,
    required_scope: &str,
    clock_secs: i64,
) -> Result<Value, &'static str> {
    let claims = verify_machine_token(jwks, token, issuer, api_id, clock_secs)?;
    let client_id = claims["client_id"].as_str().ok_or("client_id is missing")?;
    let expected_sub = format!("client:{client_id}");
    if claims["sub"].as_str() != Some(expected_sub.as_str()) {
        return Err("subject and client do not match");
    }
    if claims["aud"].as_str() != Some(api_id) {
        return Err("audience does not match this API");
    }
    let has_required = claims["scope"]
        .as_str()
        .is_some_and(|scope| scope.split(' ').any(|item| item == required_scope));
    if !has_required {
        return Err("required scope is missing");
    }
    Ok(claims)
}

fn assert_machine_claims(
    claims: &Value,
    fixture: &Value,
    issuer: &str,
    caller: &str,
    target: &str,
    scope: &str,
) {
    let expected = fixture["claims"]["machine"]
        .as_object()
        .expect("fixture machine claims");
    let actual = claims.as_object().expect("machine claims object");
    assert!(
        actual.len() == expected.len(),
        "machine token has the fixture claim count"
    );
    for key in expected.keys() {
        assert!(
            actual.contains_key(key),
            "machine token has each fixture machine claim"
        );
    }
    let prefix = fixture["claims"]["machine"]["sub"]
        .as_str()
        .and_then(|sub| sub.split_once(':'))
        .map(|(prefix, _)| prefix)
        .expect("fixture machine subject namespace");
    let expected_sub = format!("{prefix}:{caller}");
    assert!(
        claims["iss"].as_str() == Some(issuer),
        "machine token issuer is the server issuer"
    );
    assert!(
        claims["sub"].as_str() == Some(expected_sub.as_str()),
        "machine token subject names the caller"
    );
    assert!(
        claims["client_id"].as_str() == Some(caller),
        "machine token client_id names the caller"
    );
    assert!(
        claims["aud"].as_str() == Some(target),
        "machine token audience names the target"
    );
    assert!(
        claims["scope"].as_str() == Some(scope),
        "machine token scope is the granted scope"
    );
    let lifetime =
        claims["exp"].as_i64().expect("machine exp") - claims["iat"].as_i64().expect("machine iat");
    let fixture_lifetime = fixture["claims"]["machine"]["exp"]
        .as_i64()
        .expect("fixture exp")
        - fixture["claims"]["machine"]["iat"]
            .as_i64()
            .expect("fixture iat");
    assert!(
        lifetime == fixture_lifetime && lifetime == 600,
        "machine token lifetime matches the fixture 600 seconds"
    );
    assert!(
        claims["jti"].as_str().is_some_and(|jti| !jti.is_empty()),
        "machine token carries a JTI"
    );
}

fn assert_fresh_time(claims: &Value, now: i64) {
    let iat = claims["iat"].as_i64().expect("token has iat");
    let exp = claims["exp"].as_i64().expect("token has exp");
    assert!(
        iat >= now - 120 && iat <= now + 5,
        "issued token iat uses the server clock"
    );
    assert!(
        exp == iat + 600,
        "issued token expires 600 seconds after iat"
    );
    assert!(exp > now, "issued token is currently live");
}

fn verify_issued_token(
    m: &Matrix,
    client: &ConfidentialClient,
    scope: &str,
    token: String,
) -> IssuedToken {
    let now = now_secs();
    let claims = verify_machine_token(&m.jwks, &token, &m.discovery.issuer, &m.resource_b.id, now)
        .expect("issued machine token verifies independently");
    assert_machine_claims(
        &claims,
        &m.fixture,
        &m.discovery.issuer,
        &client.id,
        &m.resource_b.id,
        scope,
    );
    assert_fresh_time(&claims, now);
    IssuedToken { token, claims }
}

async fn finish_issuance(
    m: &Matrix,
    client: &ConfidentialClient,
    scope: &str,
    reply: &Reply,
    before: &HashSet<Uuid>,
) -> IssuedToken {
    assert_token_response(reply, scope, "service issuance");
    let events = new_audit_rows(&m.server, SERVICE_ISSUED, before).await;
    assert!(
        events.len() == 1,
        "one service issuance audit event is written"
    );
    assert_service_audit(&events, &client.id, &m.resource_b.id, "service issuance");
    verify_issued_token(m, client, scope, access_token_of(reply, "service issuance"))
}

async fn issue_verified(m: &Matrix, client: &ConfidentialClient, scope: &str) -> IssuedToken {
    let before = audit_snapshot(&m.server, SERVICE_ISSUED).await;
    let start = now_secs();
    let reply = issue_basic(&m.server, client, scope).await;
    let end = now_secs();
    let token = finish_issuance(m, client, scope, &reply, &before).await;
    let exp = token.claims["exp"].as_i64().expect("machine exp");
    let remaining = reply.body["expires_in"]
        .as_i64()
        .expect("remaining lifetime");
    assert!(
        (exp - end).clamp(1, 600) <= remaining && remaining <= (exp - start).clamp(1, 600),
        "response lifetime matches signed expiry and request clock"
    );
    token
}

async fn issue_verified_form(m: &Matrix, client: &ConfidentialClient, scope: &str) -> IssuedToken {
    let before = audit_snapshot(&m.server, SERVICE_ISSUED).await;
    let reply = issue_form(&m.server, client, scope).await;
    finish_issuance(m, client, scope, &reply, &before).await
}

fn tampered_signature(token: &str) -> String {
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    assert!(parts.len() == 3, "JWT has three parts");
    let signature = parts[2].clone();
    let first = signature.chars().next().expect("signature is non-empty");
    let replacement = if first == 'A' { 'B' } else { 'A' };
    let mut chars = signature.chars();
    chars.next();
    parts[2] = format!("{replacement}{}", chars.as_str());
    parts.join(".")
}

fn assert_recipient_boundaries(m: &Matrix, token: &IssuedToken) {
    let now = now_secs();
    let exp = token.claims["exp"].as_i64().expect("issued exp");
    let b_claims = verify_recipient(
        &m.jwks,
        &token.token,
        &m.discovery.issuer,
        &m.resource_b.id,
        "api:read",
        exp - 1,
    )
    .expect("API B independently accepts its audience until expiry");
    assert_machine_claims(
        &b_claims,
        &m.fixture,
        &m.discovery.issuer,
        &m.caller.id,
        &m.resource_b.id,
        "api:read",
    );
    assert!(
        verify_recipient(
            &m.jwks,
            &token.token,
            &m.discovery.issuer,
            &m.resource_b.id,
            "api:read",
            exp,
        )
        .is_err(),
        "API B rejects the token at expiry"
    );
    assert!(
        verify_recipient(
            &m.jwks,
            &token.token,
            &m.discovery.issuer,
            &m.resource_b.id,
            "api:read",
            exp + 1,
        )
        .is_err(),
        "API B rejects the token after expiry"
    );
    assert!(
        verify_recipient(
            &m.jwks,
            &token.token,
            &m.discovery.issuer,
            &m.resource_c.id,
            "api:read",
            now,
        )
        .is_err(),
        "API C independently rejects the wrong audience"
    );
    let wrong_issuer = m.fixture["claims"]["wrong_issuer"]["iss"]
        .as_str()
        .expect("fixture wrong issuer");
    assert!(
        verify_machine_token(&m.jwks, &token.token, wrong_issuer, &m.resource_b.id, now,).is_err(),
        "a different issuer is rejected"
    );
    let tampered = tampered_signature(&token.token);
    assert!(
        verify_machine_token(
            &m.jwks,
            &tampered,
            &m.discovery.issuer,
            &m.resource_b.id,
            now,
        )
        .is_err(),
        "a tampered signature is rejected"
    );
}

async fn assert_human_endpoints_refuse(m: &Matrix, token: &IssuedToken) {
    let bearer = format!("Bearer {}", token.token);
    let info = userinfo(&m.server, Some(&bearer)).await;
    assert!(
        info.status == StatusCode::UNAUTHORIZED,
        "machine token is refused by UserInfo"
    );
    assert!(
        info.cache_control.as_deref() == Some("no-store"),
        "UserInfo refusal is no-store"
    );
    let admin = api(
        &m.server,
        Method::GET,
        "/api/v1/clients",
        Some(&bearer),
        None,
    )
    .await;
    assert!(
        admin.status == StatusCode::UNAUTHORIZED,
        "machine token is refused by human administration"
    );
    assert!(
        admin.body["error"].as_str() == Some("unauthorized"),
        "human administration refuses the machine token as unauthorized"
    );
    let mut forged_claims = token.claims.clone();
    forged_claims["scope"] = json!(
        m.fixture["claims"]["forged_admin"]["scope"]
            .as_str()
            .expect("fixture forged admin scope")
    );
    let forged = m
        .server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(&forged_claims)
        .expect("sign synthetic admin-looking machine token");
    let forged_bearer = format!("Bearer {forged}");
    let forged_admin = api(
        &m.server,
        Method::GET,
        "/api/v1/clients",
        Some(&forged_bearer),
        None,
    )
    .await;
    assert!(
        forged_admin.status == StatusCode::UNAUTHORIZED,
        "an admin-looking machine token has no human administrative authority"
    );
    let forged_info = userinfo(&m.server, Some(&forged_bearer)).await;
    assert!(
        forged_info.status == StatusCode::UNAUTHORIZED,
        "an admin-looking machine token is refused by UserInfo"
    );
}

async fn issuance_and_verification(m: &Matrix) -> (IssuedToken, IssuedToken) {
    let token_a = issue_verified(m, &m.caller, "api:read").await;
    assert_recipient_boundaries(m, &token_a);
    assert_human_endpoints_refuse(m, &token_a).await;

    let token_a2 = issue_verified(m, &m.peer, "api:read").await;
    let now = now_secs();
    let a2_claims = verify_recipient(
        &m.jwks,
        &token_a2.token,
        &m.discovery.issuer,
        &m.resource_b.id,
        "api:read",
        now,
    )
    .expect("API B accepts a second caller targeting it");
    assert_machine_claims(
        &a2_claims,
        &m.fixture,
        &m.discovery.issuer,
        &m.peer.id,
        &m.resource_b.id,
        "api:read",
    );
    assert!(
        verify_recipient(
            &m.jwks,
            &token_a2.token,
            &m.discovery.issuer,
            &m.resource_c.id,
            "api:read",
            now,
        )
        .is_err(),
        "API C rejects the second caller's token"
    );
    (token_a, token_a2)
}

async fn client_authentication_failures(m: &Matrix) {
    let missing = post_form(
        &m.server,
        "/token",
        None,
        &[("grant_type", "client_credentials"), ("scope", "api:read")],
    )
    .await;
    assert_oauth_refusal(
        &missing,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "missing client authentication",
    );

    let caller_basic = basic(&m.caller.id, &m.caller.secret);
    let wrong_basic = basic(&m.caller.id, "wrong-synthetic-secret");
    let basic_pairs = [("grant_type", "client_credentials"), ("scope", "api:read")];
    let wrong = post_form(&m.server, "/token", Some(&wrong_basic), &basic_pairs).await;
    assert_oauth_refusal(
        &wrong,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "wrong Basic secret",
    );
    assert!(
        wrong.www_authenticate.as_deref() == Some("Basic"),
        "Basic refusal carries the Basic challenge"
    );
    let wrong_post = post_form(
        &m.server,
        "/token",
        None,
        &[
            ("grant_type", "client_credentials"),
            ("scope", "api:read"),
            ("client_id", m.caller.id.as_str()),
            ("client_secret", "wrong-synthetic-secret"),
        ],
    )
    .await;
    assert_oauth_refusal(
        &wrong_post,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "wrong posted secret",
    );
    assert!(
        wrong_post.www_authenticate.is_none(),
        "form refusal carries no Basic challenge"
    );
    let unknown_basic = basic(&Uuid::new_v4().to_string(), "wrong-synthetic-secret");
    let unknown = post_form(&m.server, "/token", Some(&unknown_basic), &basic_pairs).await;
    assert_oauth_refusal(
        &unknown,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "unknown client",
    );
    let mixed = post_form(
        &m.server,
        "/token",
        Some(&caller_basic),
        &[
            ("grant_type", "client_credentials"),
            ("scope", "api:read"),
            ("client_secret", "extra-synthetic-secret"),
        ],
    )
    .await;
    assert_oauth_refusal(
        &mixed,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "mixed Basic and form credentials",
    );
}

async fn non_machine_client_refusals(m: &Matrix) {
    for (id, what) in [
        (m.public_id.as_str(), "public client"),
        (CLI_CLIENT_ID, "built-in public client"),
    ] {
        let reply = post_form(
            &m.server,
            "/token",
            None,
            &[
                ("grant_type", "client_credentials"),
                ("scope", "api:read"),
                ("client_id", id),
            ],
        )
        .await;
        assert_oauth_refusal(
            &reply,
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            &format!("{what} on client_credentials"),
        );
    }

    let basic_pairs = [("grant_type", "client_credentials"), ("scope", "api:read")];
    for (client, what) in [
        (
            &m.human,
            "human confidential client without the service grant",
        ),
        (
            &m.resource_b,
            "resource-only client without the service grant",
        ),
        (
            &m.resource_c,
            "unrelated resource client without the service grant",
        ),
    ] {
        let auth = basic(&client.id, &client.secret);
        let reply = post_form(&m.server, "/token", Some(&auth), &basic_pairs).await;
        assert_oauth_refusal(&reply, StatusCode::BAD_REQUEST, "unauthorized_client", what);
    }
}

async fn cross_grant_refusals(m: &Matrix) {
    let caller_basic = basic(&m.caller.id, &m.caller.secret);
    for grant in [
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code",
    ] {
        let reply = post_form(
            &m.server,
            "/token",
            Some(&caller_basic),
            &[("grant_type", grant), ("scope", "api:read")],
        )
        .await;
        assert_oauth_refusal(
            &reply,
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "machine caller on a human grant",
        );
    }
    let missing_grant = post_form(
        &m.server,
        "/token",
        Some(&caller_basic),
        &[("scope", "api:read")],
    )
    .await;
    assert_oauth_refusal(
        &missing_grant,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "missing grant type",
    );
}

async fn authentication_and_cross_grant_refusals(m: &Matrix) {
    let before = audit_count(&m.server, SERVICE_ISSUED).await;
    client_authentication_failures(m).await;
    non_machine_client_refusals(m).await;
    cross_grant_refusals(m).await;
    assert!(
        audit_count(&m.server, SERVICE_ISSUED).await == before,
        "failed authentication and cross-grant requests write no service audit event"
    );
}

async fn scope_fixture_and_grammar_matrix(m: &Matrix) {
    let caller_basic = basic(&m.caller.id, &m.caller.secret);
    let mut expected = audit_count(&m.server, SERVICE_ISSUED).await;
    for entry in m.fixture["scope_requests"]
        .as_array()
        .expect("scope request vectors")
    {
        let allow = string_list(&entry["allow"]);
        assert!(
            allow.iter().any(|item| item == "api:read"),
            "fixture allowlist contains api:read"
        );
        let request = string_list(&entry["request"]);
        let result = entry["result"].as_str().expect("fixture scope result");
        let reply = if request.is_empty() {
            post_form(
                &m.server,
                "/token",
                Some(&caller_basic),
                &[("grant_type", "client_credentials")],
            )
            .await
        } else {
            let scope = request.join(" ");
            issue_basic(&m.server, &m.caller, &scope).await
        };
        match result {
            "ok" => {
                let scope = request.join(" ");
                assert_token_response(&reply, &scope, "fixture scope request");
                expected += 1;
            }
            "invalid_scope" => assert_oauth_refusal(
                &reply,
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                "fixture scope refusal",
            ),
            _ => panic!("unexpected fixture scope result"),
        }
        assert!(
            audit_count(&m.server, SERVICE_ISSUED).await == expected,
            "fixture scope request audit count matches successful issuance"
        );
    }

    let long_scope = "a".repeat(65);
    let too_many = (0..33)
        .map(|index| format!("s{index}"))
        .collect::<Vec<_>>()
        .join(" ");
    let invalid_scopes = [
        "",
        "api:read  api:read",
        "api:read api:read",
        " api:read",
        "api:read ",
        "api:read\tapi:read",
        "api:read,api:read",
        "API:read",
        "*",
        "api:read openid",
        "api:read groups",
        "api:read hatid:admin",
        long_scope.as_str(),
        too_many.as_str(),
    ];
    let before = audit_count(&m.server, SERVICE_ISSUED).await;
    for scope in invalid_scopes {
        let reply = issue_basic(&m.server, &m.caller, scope).await;
        assert_oauth_refusal(
            &reply,
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "strict service scope grammar",
        );
    }
    assert!(
        audit_count(&m.server, SERVICE_ISSUED).await == before,
        "invalid scope grammar writes no service audit event"
    );
}

async fn token_retarget_refusals(m: &Matrix) {
    let caller_basic = basic(&m.caller.id, &m.caller.secret);
    let before = audit_count(&m.server, SERVICE_ISSUED).await;
    for field in ["resource", "audience"] {
        let pairs = [
            ("grant_type", "client_credentials"),
            ("scope", "api:read"),
            (field, m.resource_c.id.as_str()),
        ];
        let reply = post_form(&m.server, "/token", Some(&caller_basic), &pairs).await;
        assert_oauth_refusal(
            &reply,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "token retarget parameter",
        );
        assert!(
            !reply.text.contains(&m.resource_c.id),
            "token retarget refusal does not reflect the supplied target"
        );
        assert!(
            !reply.text.contains(&m.caller.secret),
            "token retarget refusal carries no secret"
        );
    }
    assert!(
        audit_count(&m.server, SERVICE_ISSUED).await == before,
        "retarget attempts write no service audit event"
    );
}

async fn expanded_scope_issuance(m: &Matrix) {
    let path = format!("/api/v1/clients/{}", m.caller.id);
    let expanded = api(
        &m.server,
        Method::PATCH,
        &path,
        Some(&m.admin),
        Some(json!({"scopes": ["api:read", "api:write"]})),
    )
    .await;
    assert!(
        expanded.status == StatusCode::OK,
        "scope expansion is accepted"
    );
    assert!(
        expanded.body["scopes"] == json!(["api:read", "api:write"]),
        "scope expansion is stored"
    );
    assert!(
        expanded.body["target_client_id"].as_str() == Some(m.resource_b.id.as_str()),
        "scope expansion keeps the target"
    );
    assert!(
        expanded.body["grant_types"] == json!(["client_credentials"]),
        "scope expansion keeps the service grant"
    );
    let multi = issue_verified(m, &m.caller, "api:read api:write").await;
    let multi_claims = verify_recipient(
        &m.jwks,
        &multi.token,
        &m.discovery.issuer,
        &m.resource_b.id,
        "api:write",
        now_secs(),
    )
    .expect("expanded scope token names the allowed multi-scope grant");
    assert_machine_claims(
        &multi_claims,
        &m.fixture,
        &m.discovery.issuer,
        &m.caller.id,
        &m.resource_b.id,
        "api:read api:write",
    );
    let before_duplicate = audit_count(&m.server, SERVICE_ISSUED).await;
    let duplicate = issue_basic(&m.server, &m.caller, "api:read api:write api:read").await;
    assert_oauth_refusal(
        &duplicate,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "duplicate service scope request",
    );
    assert!(
        audit_count(&m.server, SERVICE_ISSUED).await == before_duplicate,
        "duplicate scope request writes no service audit event"
    );
}

async fn shrunk_scope_refusal(m: &Matrix) -> IssuedToken {
    let path = format!("/api/v1/clients/{}", m.caller.id);
    let shrunk = api(
        &m.server,
        Method::PATCH,
        &path,
        Some(&m.admin),
        Some(json!({"scopes": ["api:read"]})),
    )
    .await;
    assert!(shrunk.status == StatusCode::OK, "scope shrink is accepted");
    assert!(
        shrunk.body["scopes"] == json!(["api:read"]),
        "scope shrink is stored"
    );
    assert!(
        shrunk.body["target_client_id"].as_str() == Some(m.resource_b.id.as_str()),
        "scope shrink keeps the target"
    );
    let before = audit_count(&m.server, SERVICE_ISSUED).await;
    let removed = issue_basic(&m.server, &m.caller, "api:write").await;
    assert_oauth_refusal(
        &removed,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "removed scope is refused for future issuance",
    );
    assert!(
        audit_count(&m.server, SERVICE_ISSUED).await == before,
        "removed scope request writes no service audit event"
    );
    issue_verified(m, &m.caller, "api:read").await
}

async fn scope_lifecycle_and_retarget(m: &Matrix) -> IssuedToken {
    token_retarget_refusals(m).await;
    expanded_scope_issuance(m).await;
    shrunk_scope_refusal(m).await
}

async fn lifecycle_patch_and_rotation(
    m: &mut Matrix,
    before_rotation: &IssuedToken,
) -> IssuedToken {
    let path = format!("/api/v1/clients/{}", m.caller.id);
    let renamed = api(
        &m.server,
        Method::PATCH,
        &path,
        Some(&m.admin),
        Some(json!({"name": "Synthetic API A renamed"})),
    )
    .await;
    assert!(
        renamed.status == StatusCode::OK,
        "caller rename is accepted"
    );
    assert!(
        renamed.body["name"].as_str() == Some("Synthetic API A renamed"),
        "caller name is updated"
    );
    assert!(
        renamed.body["target_client_id"].as_str() == Some(m.resource_b.id.as_str()),
        "rename keeps the target"
    );
    assert!(
        renamed.body["scopes"] == json!(["api:read"]),
        "rename keeps the scopes"
    );

    let scopes = fixture_valid_scopes(&m.fixture);
    let old_secret = m.caller.secret.clone();
    let rotated = api(
        &m.server,
        Method::POST,
        &format!("{path}/rotate-secret"),
        Some(&m.admin),
        None,
    )
    .await;
    assert!(
        rotated.status == StatusCode::OK,
        "caller secret rotation succeeds"
    );
    assert!(
        rotated.cache_control.as_deref() == Some("no-store"),
        "rotation response is no-store"
    );
    let new_secret = rotated.body["client_secret"]
        .as_str()
        .expect("rotation returns a secret")
        .to_owned();
    assert!(
        new_secret != old_secret,
        "rotation replaces the previous secret"
    );
    assert_machine_shape(
        &rotated.body["client"],
        &m.resource_b.id,
        &scopes,
        "rotated caller",
    );
    m.caller.secret = new_secret;

    let stale_client = ConfidentialClient {
        id: m.caller.id.clone(),
        secret: old_secret,
    };
    let before = audit_count(&m.server, SERVICE_ISSUED).await;
    let stale = issue_basic(&m.server, &stale_client, "api:read").await;
    assert_oauth_refusal(
        &stale,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "stale secret after rotation",
    );
    assert!(
        audit_count(&m.server, SERVICE_ISSUED).await == before,
        "stale secret request writes no service audit event"
    );

    let exp = before_rotation.claims["exp"].as_i64().expect("old exp");
    let still_valid = verify_recipient(
        &m.jwks,
        &before_rotation.token,
        &m.discovery.issuer,
        &m.resource_b.id,
        "api:read",
        exp - 1,
    )
    .expect("issued token remains valid offline after rotation");
    assert_machine_claims(
        &still_valid,
        &m.fixture,
        &m.discovery.issuer,
        &m.caller.id,
        &m.resource_b.id,
        "api:read",
    );
    issue_verified(m, &m.caller, "api:read").await
}

async fn sign_claims(server: &TestServer, claims: &Value) -> String {
    server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(claims)
        .expect("sign synthetic machine token")
}

fn assert_uniform_revoke_success(reply: &Reply, what: &str) {
    assert!(reply.status == StatusCode::OK, "{what}: revocation failed");
    assert!(reply.text.is_empty(), "{what}: revocation body is empty");
    assert!(
        reply.cache_control.as_deref() == Some("no-store"),
        "{what}: revocation response is no-store"
    );
}

async fn unrelated_revocation_attempts(m: &Matrix, token_a: &IssuedToken, token_a2: &IssuedToken) {
    let token = token_a.token.as_str();
    let cases = [
        (
            "target client",
            basic(&m.resource_b.id, &m.resource_b.secret),
            None,
        ),
        (
            "other API",
            basic(&m.resource_c.id, &m.resource_c.secret),
            None,
        ),
        ("peer caller", basic(&m.peer.id, &m.peer.secret), None),
        ("human RP", basic(&m.human.id, &m.human.secret), None),
        ("public client", String::new(), Some(m.public_id.as_str())),
    ];
    for (what, authorization, public_id) in cases {
        let auth = if authorization.is_empty() {
            None
        } else {
            Some(authorization.as_str())
        };
        let mut pairs = vec![("token", token)];
        if let Some(public_id) = public_id {
            pairs.insert(0, ("client_id", public_id));
        }
        let reply = post_form(&m.server, "/revoke", auth, &pairs).await;
        assert_uniform_revoke_success(&reply, what);
    }
    let peer_revoke = post_form(
        &m.server,
        "/revoke",
        Some(&basic(&m.caller.id, &m.caller.secret)),
        &[("token", token_a2.token.as_str())],
    )
    .await;
    assert_uniform_revoke_success(&peer_revoke, "owner of another caller");

    let wrong_basic = basic(&m.caller.id, "wrong-synthetic-secret");
    let wrong_secret = post_form(
        &m.server,
        "/revoke",
        Some(&wrong_basic),
        &[("token", token)],
    )
    .await;
    assert!(
        wrong_secret.status == StatusCode::UNAUTHORIZED,
        "stale credential cannot revoke"
    );
    assert!(
        wrong_secret.body["error"].as_str() == Some("invalid_client"),
        "stale credential revocation is invalid_client"
    );
    assert!(
        wrong_secret.www_authenticate.as_deref() == Some("Basic"),
        "stale Basic revocation carries the Basic challenge"
    );
}

async fn forged_revocation_attempts(m: &Matrix, token_a: &IssuedToken) {
    let owner_basic = basic(&m.caller.id, &m.caller.secret);
    let mut wrong_audience = token_a.claims.clone();
    wrong_audience["aud"] = json!(m.resource_c.id);
    wrong_audience["jti"] = json!(
        m.fixture["claims"]["machine"]["jti"]
            .as_str()
            .expect("fixture machine JTI")
    );
    let wrong_audience_token = sign_claims(&m.server, &wrong_audience).await;
    let wrong_audience_reply = post_form(
        &m.server,
        "/revoke",
        Some(&owner_basic),
        &[("token", wrong_audience_token.as_str())],
    )
    .await;
    assert_uniform_revoke_success(&wrong_audience_reply, "wrong target audience");

    for field in ["jti", "scope"] {
        let mut empty = token_a.claims.clone();
        empty[field] = json!("");
        let signed = sign_claims(&m.server, &empty).await;
        let response = post_form(
            &m.server,
            "/revoke",
            Some(&owner_basic),
            &[("token", signed.as_str())],
        )
        .await;
        assert_uniform_revoke_success(&response, "empty machine claim");
    }

    let mut wrong_issuer = token_a.claims.clone();
    wrong_issuer["iss"] = json!(
        m.fixture["claims"]["wrong_issuer"]["iss"]
            .as_str()
            .expect("fixture wrong issuer")
    );
    wrong_issuer["jti"] = json!(
        m.fixture["claims"]["wrong_issuer"]["jti"]
            .as_str()
            .expect("fixture wrong issuer JTI")
    );
    let wrong_issuer_token = sign_claims(&m.server, &wrong_issuer).await;
    let wrong_issuer_reply = post_form(
        &m.server,
        "/revoke",
        Some(&owner_basic),
        &[("token", wrong_issuer_token.as_str())],
    )
    .await;
    assert_uniform_revoke_success(&wrong_issuer_reply, "wrong issuer");

    let mut expired = token_a.claims.clone();
    expired["iat"] = m.fixture["claims"]["expired"]["iat"].clone();
    expired["exp"] = m.fixture["claims"]["expired"]["exp"].clone();
    expired["jti"] = m.fixture["claims"]["expired"]["jti"].clone();
    let expired_token = sign_claims(&m.server, &expired).await;
    let fixture_now = m.fixture["now"].as_i64().expect("fixture clock");
    assert!(
        verify_machine_token(
            &m.jwks,
            &expired_token,
            &m.discovery.issuer,
            &m.resource_b.id,
            fixture_now,
        )
        .is_err(),
        "fixture expired claim is rejected at the fixture clock"
    );
    let expired_reply = post_form(
        &m.server,
        "/revoke",
        Some(&owner_basic),
        &[("token", expired_token.as_str())],
    )
    .await;
    assert_uniform_revoke_success(&expired_reply, "expired machine token");
}

async fn revocation_negative_controls(m: &Matrix, token_a: &IssuedToken, token_a2: &IssuedToken) {
    let before = audit_count(&m.server, ACCESS_REVOKED).await;
    unrelated_revocation_attempts(m, token_a, token_a2).await;
    forged_revocation_attempts(m, token_a).await;
    let jti = token_a.claims["jti"].as_str().expect("machine token JTI");
    assert!(
        !m.server
            .app_state
            .store
            .service_token_revoked(
                &m.server.app_state.tenant.id,
                &m.caller.id,
                jti,
                time::OffsetDateTime::now_utc()
            )
            .await
            .expect("read revocation state"),
        "unrelated callers cannot revoke token"
    );
    assert!(
        audit_count(&m.server, ACCESS_REVOKED).await == before,
        "negative revocation controls write no access revocation event"
    );
    let exp = token_a.claims["exp"].as_i64().expect("token exp");
    assert!(
        verify_recipient(
            &m.jwks,
            &token_a.token,
            &m.discovery.issuer,
            &m.resource_b.id,
            "api:read",
            exp - 1,
        )
        .is_ok(),
        "failed revocation leaves the token offline-valid"
    );
}

async fn owner_revocation_controls(m: &Matrix, token_a: &IssuedToken, token_form: &IssuedToken) {
    let owner_basic = basic(&m.caller.id, &m.caller.secret);
    let jti = token_a.claims["jti"].as_str().expect("machine token JTI");
    let is_revoked = || {
        m.server.app_state.store.service_token_revoked(
            &m.server.app_state.tenant.id,
            &m.caller.id,
            jti,
            time::OffsetDateTime::now_utc(),
        )
    };
    assert!(
        !is_revoked().await.expect("read revocation state"),
        "token initially active"
    );
    let before_basic = audit_snapshot(&m.server, ACCESS_REVOKED).await;
    let basic_revoke = post_form(
        &m.server,
        "/revoke",
        Some(&owner_basic),
        &[("token", token_a.token.as_str())],
    )
    .await;
    assert_uniform_revoke_success(&basic_revoke, "Basic owner revocation");
    assert!(
        is_revoked().await.expect("read revocation state"),
        "owner revocation records tombstone"
    );
    let basic_events = new_audit_rows(&m.server, ACCESS_REVOKED, &before_basic).await;
    assert!(
        basic_events.len() == 1,
        "owner revocation writes exactly one access revocation event"
    );
    assert_service_audit(
        &basic_events,
        &m.caller.id,
        &m.resource_b.id,
        "owner revocation",
    );
    let before_repeat_basic = audit_snapshot(&m.server, ACCESS_REVOKED).await;
    let repeat_basic = post_form(
        &m.server,
        "/revoke",
        Some(&owner_basic),
        &[("token", token_a.token.as_str())],
    )
    .await;
    assert_uniform_revoke_success(&repeat_basic, "repeated Basic revocation");
    assert!(
        new_audit_rows(&m.server, ACCESS_REVOKED, &before_repeat_basic)
            .await
            .is_empty(),
        "repeated revocation is idempotent with no new event"
    );

    let before_form = audit_snapshot(&m.server, ACCESS_REVOKED).await;
    let form_revoke = post_form(
        &m.server,
        "/revoke",
        None,
        &[
            ("client_id", m.caller.id.as_str()),
            ("client_secret", m.caller.secret.as_str()),
            ("token", token_form.token.as_str()),
        ],
    )
    .await;
    assert_uniform_revoke_success(&form_revoke, "form owner revocation");
    let form_events = new_audit_rows(&m.server, ACCESS_REVOKED, &before_form).await;
    assert!(
        form_events.len() == 1,
        "form owner revocation writes one access revocation event"
    );
    assert_service_audit(
        &form_events,
        &m.caller.id,
        &m.resource_b.id,
        "form owner revocation",
    );
    let before_repeat_form = audit_snapshot(&m.server, ACCESS_REVOKED).await;
    let repeat_form = post_form(
        &m.server,
        "/revoke",
        None,
        &[
            ("client_id", m.caller.id.as_str()),
            ("client_secret", m.caller.secret.as_str()),
            ("token", token_form.token.as_str()),
        ],
    )
    .await;
    assert_uniform_revoke_success(&repeat_form, "repeated form revocation");
    assert!(
        new_audit_rows(&m.server, ACCESS_REVOKED, &before_repeat_form)
            .await
            .is_empty(),
        "repeated form revocation writes no new event"
    );
}

async fn assert_service_audit_history(m: &Matrix) {
    for action in [SERVICE_ISSUED, ACCESS_REVOKED] {
        let rows = audit_rows(&m.server, action).await;
        assert!(!rows.is_empty(), "service audit history exists");
        for event in rows {
            assert!(
                event.actor.is_none(),
                "service audit events have no synthetic human actor"
            );
            let detail = event.detail.as_object().expect("audit detail object");
            assert!(
                detail.len() == 2
                    && detail.contains_key("client_id")
                    && detail.contains_key("target_client_id"),
                "service audit detail has exactly the client and target fields"
            );
            assert!(
                detail["client_id"]
                    .as_str()
                    .is_some_and(|id| Uuid::parse_str(id).is_ok())
                    && detail["target_client_id"]
                        .as_str()
                        .is_some_and(|id| Uuid::parse_str(id).is_ok()),
                "service audit detail holds UUIDs only"
            );
        }
    }
}

fn assert_revoked_token_offline_expiry(m: &Matrix, token: &IssuedToken) {
    let exp = token.claims["exp"].as_i64().expect("revoked token exp");
    assert!(
        verify_recipient(
            &m.jwks,
            &token.token,
            &m.discovery.issuer,
            &m.resource_b.id,
            "api:read",
            exp - 1,
        )
        .is_ok(),
        "offline verifier accepts a revoked token until expiry"
    );
    assert!(
        verify_recipient(
            &m.jwks,
            &token.token,
            &m.discovery.issuer,
            &m.resource_b.id,
            "api:read",
            exp,
        )
        .is_err(),
        "offline verifier rejects a revoked token at expiry"
    );
}

async fn revocation_owner_controls(m: &Matrix, token_a: &IssuedToken, token_form: &IssuedToken) {
    owner_revocation_controls(m, token_a, token_form).await;
    assert_service_audit_history(m).await;
    assert_revoked_token_offline_expiry(m, token_a);
}

async fn target_deletion_lifecycle(m: &mut Matrix, old_token: &IssuedToken) {
    let deleted = api(
        &m.server,
        Method::DELETE,
        &format!("/api/v1/clients/{}", m.resource_b.id),
        Some(&m.admin),
        None,
    )
    .await;
    assert!(
        deleted.status == StatusCode::NO_CONTENT,
        "target resource deletion succeeds"
    );
    let caller_path = format!("/api/v1/clients/{}", m.caller.id);
    let shown = api(&m.server, Method::GET, &caller_path, Some(&m.admin), None).await;
    assert!(
        shown.status == StatusCode::OK,
        "caller remains readable after target deletion"
    );
    assert!(
        shown.body["target_client_id"].as_str() == Some(m.resource_b.id.as_str()),
        "caller keeps its immutable target ID after target deletion"
    );

    let updated = api(
        &m.server,
        Method::PATCH,
        &caller_path,
        Some(&m.admin),
        Some(json!({
            "name": "Synthetic API A after target deletion",
            "scopes": ["api:read"],
        })),
    )
    .await;
    assert!(
        updated.status == StatusCode::OK,
        "caller rename and scope update still work after target deletion"
    );
    assert!(
        updated.body["target_client_id"].as_str() == Some(m.resource_b.id.as_str()),
        "update keeps the immutable target ID"
    );

    let rotated = api(
        &m.server,
        Method::POST,
        &format!("{caller_path}/rotate-secret"),
        Some(&m.admin),
        None,
    )
    .await;
    assert!(
        rotated.status == StatusCode::OK,
        "caller rotation still works after target deletion"
    );
    assert!(
        rotated.body["client"]["target_client_id"].as_str() == Some(m.resource_b.id.as_str()),
        "rotation keeps the immutable target ID"
    );
    rotated.body["client_secret"]
        .as_str()
        .expect("rotation returns a new secret")
        .clone_into(&mut m.caller.secret);

    let before = audit_count(&m.server, SERVICE_ISSUED).await;
    let refused = issue_basic(&m.server, &m.caller, "api:read").await;
    assert_oauth_refusal(
        &refused,
        StatusCode::BAD_REQUEST,
        "unauthorized_client",
        "deleted target refuses issuance",
    );
    assert!(
        audit_count(&m.server, SERVICE_ISSUED).await == before,
        "deleted target issuance writes no service audit event"
    );
    assert_deleted_target_precedence(m, before).await;

    let exp = old_token.claims["exp"]
        .as_i64()
        .expect("pre-deletion token exp");
    assert!(
        verify_recipient(
            &m.jwks,
            &old_token.token,
            &m.discovery.issuer,
            &m.resource_b.id,
            "api:read",
            exp - 1,
        )
        .is_ok(),
        "offline verifier accepts a token after its target is deleted"
    );
}

async fn assert_deleted_target_precedence(m: &Matrix, before: usize) {
    let invalid_scope = issue_basic(&m.server, &m.caller, "invalid scope!").await;
    assert_oauth_refusal(
        &invalid_scope,
        StatusCode::BAD_REQUEST,
        "unauthorized_client",
        "deleted target takes precedence over invalid scope",
    );
    assert!(
        audit_count(&m.server, SERVICE_ISSUED).await == before,
        "refusal writes no service audit event"
    );
}

async fn delete_peer_caller(m: &Matrix, peer_token: &IssuedToken) {
    let exp_peer = peer_token.claims["exp"].as_i64().expect("peer exp");
    let peer_delete = api(
        &m.server,
        Method::DELETE,
        &format!("/api/v1/clients/{}", m.peer.id),
        Some(&m.admin),
        None,
    )
    .await;
    assert!(
        peer_delete.status == StatusCode::NO_CONTENT,
        "peer deletion succeeds"
    );
    let peer_offline = verify_recipient(
        &m.jwks,
        &peer_token.token,
        &m.discovery.issuer,
        &m.resource_b.id,
        "api:read",
        exp_peer - 1,
    )
    .expect("offline verifier accepts a token after its caller is deleted");
    assert_machine_claims(
        &peer_offline,
        &m.fixture,
        &m.discovery.issuer,
        &m.peer.id,
        &m.resource_b.id,
        "api:read",
    );
    let before = audit_count(&m.server, SERVICE_ISSUED).await;
    let peer_issue = issue_basic(&m.server, &m.peer, "api:read").await;
    assert_oauth_refusal(
        &peer_issue,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "deleted caller",
    );
    assert!(
        audit_count(&m.server, SERVICE_ISSUED).await == before,
        "deleted caller writes no service audit event"
    );
}

async fn delete_caller(m: &Matrix, old_token: &IssuedToken) {
    let exp_old = old_token.claims["exp"].as_i64().expect("old exp");
    let caller_delete = api(
        &m.server,
        Method::DELETE,
        &format!("/api/v1/clients/{}", m.caller.id),
        Some(&m.admin),
        None,
    )
    .await;
    assert!(
        caller_delete.status == StatusCode::NO_CONTENT,
        "caller deletion succeeds"
    );
    assert!(
        verify_recipient(
            &m.jwks,
            &old_token.token,
            &m.discovery.issuer,
            &m.resource_b.id,
            "api:read",
            exp_old - 1,
        )
        .is_ok(),
        "offline verifier accepts a token after its caller is deleted"
    );
    let before_revoke = audit_count(&m.server, ACCESS_REVOKED).await;
    let deleted_revoke = post_form(
        &m.server,
        "/revoke",
        Some(&basic(&m.caller.id, &m.caller.secret)),
        &[("token", old_token.token.as_str())],
    )
    .await;
    assert_oauth_refusal(
        &deleted_revoke,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "deleted caller revocation",
    );
    assert!(
        audit_count(&m.server, ACCESS_REVOKED).await == before_revoke,
        "deleted caller revocation writes no audit event"
    );
}

async fn create_replacements(m: &Matrix) -> (ConfidentialClient, ConfidentialClient) {
    let scopes = fixture_valid_scopes(&m.fixture);
    let replacement_b = create_resource(&m.server, &m.admin, "Synthetic API B2").await;
    assert!(
        replacement_b.id != m.resource_b.id,
        "recreated target receives a new UUID"
    );
    let stale = api(
        &m.server,
        Method::POST,
        "/api/v1/clients",
        Some(&m.admin),
        Some(machine_body("Stale target", &m.resource_b.id, &scopes)),
    )
    .await;
    assert!(
        stale.status == StatusCode::CONFLICT,
        "a deleted target ID cannot be reused for a new caller"
    );
    let replacement_a = create_machine(
        &m.server,
        &m.admin,
        "Synthetic API A new",
        &replacement_b.id,
        &scopes,
        "replacement machine caller",
    )
    .await;
    assert!(
        replacement_a.id != m.caller.id,
        "recreated caller receives a new UUID"
    );
    (replacement_b, replacement_a)
}

async fn verify_replacement(
    m: &Matrix,
    old_token: &IssuedToken,
    replacement_b: &ConfidentialClient,
    replacement_a: &ConfidentialClient,
) {
    let exp_old = old_token.claims["exp"].as_i64().expect("old exp");
    let before_issue = audit_snapshot(&m.server, SERVICE_ISSUED).await;
    let reply = issue_basic(&m.server, replacement_a, "api:read").await;
    assert_token_response(&reply, "api:read", "replacement caller issuance");
    let replacement_events = new_audit_rows(&m.server, SERVICE_ISSUED, &before_issue).await;
    assert!(
        replacement_events.len() == 1,
        "replacement issuance writes one service audit event"
    );
    assert_service_audit(
        &replacement_events,
        &replacement_a.id,
        &replacement_b.id,
        "replacement issuance",
    );
    let token = access_token_of(&reply, "replacement caller");
    let claims = verify_recipient(
        &m.jwks,
        &token,
        &m.discovery.issuer,
        &replacement_b.id,
        "api:read",
        now_secs(),
    )
    .expect("replacement token verifies for the new target");
    assert_machine_claims(
        &claims,
        &m.fixture,
        &m.discovery.issuer,
        &replacement_a.id,
        &replacement_b.id,
        "api:read",
    );
    assert!(
        verify_recipient(
            &m.jwks,
            &old_token.token,
            &m.discovery.issuer,
            &replacement_b.id,
            "api:read",
            exp_old - 1,
        )
        .is_err(),
        "an old token gets no authority for the recreated target"
    );
}

async fn caller_deletion_and_recreation(
    m: &Matrix,
    old_token: &IssuedToken,
    peer_token: &IssuedToken,
) {
    delete_peer_caller(m, peer_token).await;
    delete_caller(m, old_token).await;
    let (replacement_b, replacement_a) = create_replacements(m).await;
    verify_replacement(m, old_token, &replacement_b, &replacement_a).await;
}

async fn assert_kind_and_target_immutable(m: &Matrix) {
    let caller_path = format!("/api/v1/clients/{}", m.caller.id);
    let resource_path = format!("/api/v1/clients/{}", m.resource_b.id);
    for (path, body, expected, what) in [
        (
            caller_path.as_str(),
            json!({"target_client_id": m.resource_c.id}),
            StatusCode::BAD_REQUEST,
            "caller target edit",
        ),
        (
            resource_path.as_str(),
            json!({"target_client_id": m.caller.id}),
            StatusCode::BAD_REQUEST,
            "resource target edit",
        ),
        (
            caller_path.as_str(),
            json!({"grant_types": ["authorization_code"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "caller grant edit",
        ),
        (
            resource_path.as_str(),
            json!({"grant_types": ["authorization_code"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "resource grant edit",
        ),
    ] {
        let reply = api(&m.server, Method::PATCH, path, Some(&m.admin), Some(body)).await;
        assert!(reply.status == expected, "{what} is refused");
    }
    let scopes = fixture_valid_scopes(&m.fixture);
    let caller = api(&m.server, Method::GET, &caller_path, Some(&m.admin), None).await;
    assert!(caller.status == StatusCode::OK, "caller remains readable");
    assert_machine_shape(&caller.body, &m.resource_b.id, &scopes, "unchanged caller");
    let resource = api(&m.server, Method::GET, &resource_path, Some(&m.admin), None).await;
    assert!(
        resource.status == StatusCode::OK,
        "resource remains readable"
    );
    assert_resource_shape(&resource.body, "unchanged resource");
}

async fn service_issuance_matrix(backend: Backend) {
    let Some(m) = setup(backend).await else {
        return;
    };
    let _ = issuance_and_verification(&m).await;
    authentication_and_cross_grant_refusals(&m).await;
    scope_fixture_and_grammar_matrix(&m).await;
    let form_token = issue_verified_form(&m, &m.caller, "api:read").await;
    let form_claims = verify_recipient(
        &m.jwks,
        &form_token.token,
        &m.discovery.issuer,
        &m.resource_b.id,
        "api:read",
        now_secs(),
    )
    .expect("API B accepts a token issued with form client authentication");
    assert_machine_claims(
        &form_claims,
        &m.fixture,
        &m.discovery.issuer,
        &m.caller.id,
        &m.resource_b.id,
        "api:read",
    );
}

async fn service_lifecycle_matrix(backend: Backend) {
    let Some(mut m) = setup(backend).await else {
        return;
    };
    assert_kind_and_target_immutable(&m).await;
    let peer_token = issue_verified(&m, &m.peer, "api:read").await;
    let live_token = scope_lifecycle_and_retarget(&m).await;
    let rotated_token = lifecycle_patch_and_rotation(&mut m, &live_token).await;
    target_deletion_lifecycle(&mut m, &rotated_token).await;
    caller_deletion_and_recreation(&m, &rotated_token, &peer_token).await;
}

async fn service_revocation_matrix(backend: Backend) {
    let Some(m) = setup(backend).await else {
        return;
    };
    let token_basic = issue_verified(&m, &m.caller, "api:read").await;
    let token_form = issue_verified(&m, &m.caller, "api:read").await;
    let peer_token = issue_verified(&m, &m.peer, "api:read").await;
    revocation_negative_controls(&m, &token_basic, &peer_token).await;
    revocation_owner_controls(&m, &token_basic, &token_form).await;
    let deleted_target_token = issue_verified(&m, &m.caller, "api:read").await;
    let deleted = api(
        &m.server,
        Method::DELETE,
        &format!("/api/v1/clients/{}", m.resource_b.id),
        Some(&m.admin),
        None,
    )
    .await;
    assert!(
        deleted.status == StatusCode::NO_CONTENT,
        "target resource deletion succeeds before revocation"
    );
    let before = audit_snapshot(&m.server, ACCESS_REVOKED).await;
    let revoke = post_form(
        &m.server,
        "/revoke",
        Some(&basic(&m.caller.id, &m.caller.secret)),
        &[("token", deleted_target_token.token.as_str())],
    )
    .await;
    assert_uniform_revoke_success(&revoke, "owner revocation with deleted target");
    let events = new_audit_rows(&m.server, ACCESS_REVOKED, &before).await;
    assert!(
        events.len() == 1,
        "owner revocation with a deleted target writes one event"
    );
    assert_service_audit(
        &events,
        &m.caller.id,
        &m.resource_b.id,
        "target-deleted owner revocation",
    );
}

#[tokio::test]
async fn service_issuance_http_matrix_sqlite() {
    service_issuance_matrix(Backend::Sqlite).await;
}

#[tokio::test]
async fn service_issuance_http_matrix_postgres() {
    service_issuance_matrix(Backend::Postgres).await;
}

#[tokio::test]
async fn service_lifecycle_http_matrix_sqlite() {
    service_lifecycle_matrix(Backend::Sqlite).await;
}

#[tokio::test]
async fn service_lifecycle_http_matrix_postgres() {
    service_lifecycle_matrix(Backend::Postgres).await;
}

#[tokio::test]
async fn service_revocation_http_matrix_sqlite() {
    service_revocation_matrix(Backend::Sqlite).await;
}

#[tokio::test]
async fn service_revocation_http_matrix_postgres() {
    service_revocation_matrix(Backend::Postgres).await;
}
