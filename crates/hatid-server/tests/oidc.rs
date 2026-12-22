//! End-to-end checks for `OpenID` Connect: discovery, the authorization code flow with PKCE, the
//! token endpoint, refresh rotation and userinfo. Every case runs on SQLite, and on PostgreSQL when
//! `HATID_TEST_POSTGRES_URL` is set.

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::*;
use hatid::CLI_CLIENT_ID;
use hatid::UserId;
use hatid::oidc::Discovery;
use hatid_server::store::{
    AdminAuthority, AuditEvent, ClientCredentialCheck, ClientRow, NewUser, Revocation, SecretHash,
    SessionActor, SessionRow, grant_ref,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

/// The loopback redirect the CLI registers. Any port matches.
const REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CLI_SCOPE: &str = "openid profile groups offline_access hatid:admin";

/// The S256 challenge for a verifier: base64url without padding of its SHA-256.
fn challenge_for(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// A form or query string with each value percent-encoded.
fn encode_pairs(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    serializer.finish()
}

/// The `/authorize` path and query for these parameters.
fn authorize_path(pairs: &[(&str, &str)]) -> String {
    format!("/authorize?{}", encode_pairs(pairs))
}

/// The CLI's authorization request, with a PKCE challenge.
fn cli_request(challenge: &str) -> Vec<(&str, &str)> {
    vec![
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", CLI_SCOPE),
        ("state", "xyz"),
        ("nonce", "n-0S6"),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ]
}

/// A parameter of a URL's query, if present.
fn param(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

/// The `Location` header of a redirect, resolved against the server's base URL.
fn location(response: &reqwest::Response, base: &Url) -> Url {
    let raw = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("a redirect carries a Location header");
    base.join(raw).expect("Location is a URL")
}

fn header_text(response: &reqwest::Response, name: reqwest::header::HeaderName) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// A response from one of the protocol endpoints, reduced to what the checks need.
struct Reply {
    status: StatusCode,
    cache_control: Option<String>,
    www_authenticate: Option<String>,
    body: Value,
}

async fn reply(response: reqwest::Response) -> Reply {
    Reply {
        status: response.status(),
        cache_control: header_text(&response, CACHE_CONTROL),
        www_authenticate: header_text(&response, WWW_AUTHENTICATE),
        body: response.json::<Value>().await.unwrap_or(Value::Null),
    }
}

/// Posts a form-encoded body to a protocol endpoint, optionally with an `Authorization` header.
async fn post_form(
    server: &TestServer,
    path: &str,
    authorization: Option<&str>,
    form: &[(&str, &str)],
) -> Reply {
    let mut request = plain_client()
        .post(server.base.join(path).expect("endpoint path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(encode_pairs(form));
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    reply(request.send().await.expect("send the form")).await
}

/// Runs `/authorize` as a signed-in client and returns the code from the redirect.
async fn authorize_code(server: &TestServer, client: &reqwest::Client, verifier: &str) -> String {
    let challenge = challenge_for(verifier);
    let path = authorize_path(&cli_request(&challenge));
    let response = client
        .get(server.base.join(&path).expect("authorize path"))
        .send()
        .await
        .expect("send /authorize");
    assert_eq!(response.status(), StatusCode::FOUND);
    let target = location(&response, &server.base);
    assert_eq!(param(&target, "state").as_deref(), Some("xyz"));
    param(&target, "code").expect("the redirect carries a code")
}

/// Exchanges a code for tokens with the CLI client.
async fn redeem(server: &TestServer, code: &str, verifier: &str) -> Reply {
    post_form(
        server,
        "/token",
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("client_id", CLI_CLIENT_ID),
            ("code_verifier", verifier),
        ],
    )
    .await
}

/// Verifies an ID token against the server's published JWKS and returns its claims.
async fn verified_id_claims(server: &TestServer, id_token: &str) -> Value {
    verified_claims(server, id_token, CLI_CLIENT_ID).await
}

/// Verifies a token against the server's published JWKS for `audience` and returns its claims.
async fn verified_claims(server: &TestServer, token: &str, audience: &str) -> Value {
    let jwks = plain_client()
        .get(server.base.join("/jwks").expect("jwks path"))
        .send()
        .await
        .expect("request the JWKS")
        .json::<Value>()
        .await
        .expect("JWKS JSON");
    // The key is the one the ID token's header names, so a JWKS with several keys is still checked
    // against the right one.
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

/// Checks the lifetime of a token response's access token. The signed token verifies against the JWKS and its
/// `exp` is exactly 600 seconds after its `iat`. `expires_in` is the lifetime left on that `exp` at a clock read
/// between `start` and `end`, the whole-second clock before and after the request. Returns the verified claims.
async fn assert_access_lifetime(server: &TestServer, body: &Value, start: i64, end: i64) -> Value {
    let access = body["access_token"].as_str().expect("access token");
    let claims = verified_claims(server, access, CLI_CLIENT_ID).await;
    let exp = claims["exp"].as_i64().expect("signed exp");
    let iat = claims["iat"].as_i64().expect("signed iat");
    assert_eq!(exp - iat, 600, "the signed lifetime is 600 seconds");
    let remaining = body["expires_in"].as_i64().expect("remaining lifetime");
    assert!(
        (exp - end).clamp(1, 600) <= remaining && remaining <= (exp - start).clamp(1, 600),
        "expires_in is the lifetime left on the signed token at the response clock"
    );
    claims
}

async fn userinfo(server: &TestServer, authorization: Option<&str>) -> Reply {
    let mut request = plain_client().get(server.base.join("/userinfo").expect("userinfo path"));
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    reply(request.send().await.expect("request userinfo")).await
}

async fn discovery_matches_issuer(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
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
    assert_eq!(response.status(), StatusCode::OK);
    let doc: Discovery = response.json().await.expect("a discovery document");

    let issuer = server.base.as_str().trim_end_matches('/');
    assert_eq!(
        doc.issuer, issuer,
        "the issuer is the configured string exactly"
    );
    assert_eq!(doc.authorization_endpoint, format!("{issuer}/authorize"));
    assert_eq!(doc.token_endpoint, format!("{issuer}/token"));
    assert_eq!(doc.userinfo_endpoint, format!("{issuer}/userinfo"));
    assert_eq!(doc.jwks_uri, format!("{issuer}/jwks"));
    assert_eq!(doc.response_types_supported, ["code"]);
    assert_eq!(doc.subject_types_supported, ["public"]);
    assert_eq!(doc.code_challenge_methods_supported, ["S256"]);
    assert_eq!(
        doc.grant_types_supported,
        [
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
            "client_credentials"
        ],
        "exactly the four grants, in order, with the device grant once"
    );
    assert_eq!(
        doc.device_authorization_endpoint.as_deref(),
        Some(format!("{issuer}/device_authorization").as_str()),
        "the device endpoint is the issuer plus /device_authorization"
    );
    assert_eq!(
        doc.id_token_signing_alg_values_supported,
        ["ES256", "RS256"],
        "discovery advertises both ID token algorithms"
    );
    assert_eq!(
        doc.token_endpoint_auth_methods_supported,
        ["none", "client_secret_basic", "client_secret_post"]
    );
}

/// The published document gains `device_authorization_endpoint` and the device grant, and nothing else changes.
/// A document without the new field, as an older server wrote it, still parses and has no device endpoint.
async fn discovery_adds_only_the_device_metadata(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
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
    assert_eq!(response.status(), StatusCode::OK);
    let mut raw: serde_json::Value = response.json().await.expect("a JSON document");
    let object = raw.as_object().expect("an object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "authorization_endpoint",
            "code_challenge_methods_supported",
            "device_authorization_endpoint",
            "end_session_endpoint",
            "grant_types_supported",
            "id_token_signing_alg_values_supported",
            "introspection_endpoint",
            "introspection_endpoint_auth_methods_supported",
            "issuer",
            "jwks_uri",
            "response_types_supported",
            "revocation_endpoint",
            "revocation_endpoint_auth_methods_supported",
            "scopes_supported",
            "subject_types_supported",
            "token_endpoint",
            "token_endpoint_auth_methods_supported",
            "userinfo_endpoint",
        ],
        "the document has the old fields and the one new field only"
    );
    let grants = object["grant_types_supported"]
        .as_array()
        .expect("a grant list");
    let device_grants = grants
        .iter()
        .filter(|grant| *grant == "urn:ietf:params:oauth:grant-type:device_code")
        .count();
    assert_eq!(device_grants, 1, "the device grant is listed once");
    assert_eq!(grants.len(), 4, "four grants and no other");

    raw.as_object_mut()
        .expect("an object")
        .remove("device_authorization_endpoint");
    let older: Discovery =
        serde_json::from_value(raw).expect("a document from before the field still parses");
    assert!(older.device_authorization_endpoint.is_none());
}

async fn auth_code_pkce_flow(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let code = authorize_code(&server, &admin, VERIFIER).await;

    let start = OffsetDateTime::now_utc().unix_timestamp();
    let issued = redeem(&server, &code, VERIFIER).await;
    let end = OffsetDateTime::now_utc().unix_timestamp();
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    assert_eq!(issued.cache_control.as_deref(), Some("no-store"));
    assert_eq!(issued.body["token_type"], "Bearer");
    assert_access_lifetime(&server, &issued.body, start, end).await;
    assert_eq!(issued.body["scope"], CLI_SCOPE);
    let access = issued.body["access_token"].as_str().expect("access token");
    let id_token = issued.body["id_token"].as_str().expect("ID token");
    assert!(
        issued.body["refresh_token"]
            .as_str()
            .is_some_and(|token| !token.is_empty()),
        "offline_access grants a refresh token"
    );

    let claims = verified_id_claims(&server, id_token).await;
    assert_eq!(claims["groups"], json!(["hatid-admins"]));
    assert_eq!(claims["nonce"], "n-0S6");
    assert_eq!(claims["preferred_username"], "alice");

    let info = userinfo(&server, Some(&format!("Bearer {access}"))).await;
    assert_eq!(info.status, StatusCode::OK, "{}", info.body);
    assert_eq!(info.body["preferred_username"], "alice");
    assert_eq!(info.body["sub"], claims["sub"]);
}

async fn code_reuse_and_bad_verifier(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;

    let code = authorize_code(&server, &admin, VERIFIER).await;
    let first = redeem(&server, &code, VERIFIER).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let second = redeem(&server, &code, VERIFIER).await;
    assert_eq!(second.status, StatusCode::BAD_REQUEST);
    assert_eq!(second.body["error"], "invalid_grant");

    let code = authorize_code(&server, &admin, VERIFIER).await;
    let wrong = redeem(
        &server,
        &code,
        "a-different-verifier-that-is-long-enough-1234",
    )
    .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert_eq!(wrong.body["error"], "invalid_grant");
    // A failed verifier spends nothing, so the right verifier still redeems the code.
    let retry = redeem(&server, &code, VERIFIER).await;
    assert_eq!(retry.status, StatusCode::OK, "{}", retry.body);
}

/// Registers a public client in the test tenant. The JSON arguments are stored as given, so a
/// test can store malformed JSON on purpose.
fn public_client(id: &str, grants_json: &str, scopes_json: &str) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: None,
        id: id.to_owned(),
        name: id.to_owned(),
        client_type: "public".to_owned(),
        secret_hash: None,
        redirect_uris_json: json!(["http://127.0.0.1/callback"]).to_string(),
        grant_types_json: grants_json.to_owned(),
        scopes_json: scopes_json.to_owned(),
        skip_consent: true,
        post_logout_redirect_uris_json: "[]".to_owned(),
    }
}

async fn register_client(server: &TestServer, row: ClientRow) {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .upsert_client(&tenant, row)
        .await
        .expect("register the client");
}

/// Runs `/authorize` as the signed-in client with the RFC 7636 challenge for `verifier`, and returns
/// the code from the redirect.
async fn code_for(
    server: &TestServer,
    session: &reqwest::Client,
    client_id: &str,
    redirect: &str,
    scope: &str,
    verifier: &str,
) -> String {
    let challenge = challenge_for(verifier);
    let path = authorize_path(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("scope", scope),
        ("state", "xyz"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    let target = authorize_target(server, session, &path).await;
    assert_eq!(param(&target, "state").as_deref(), Some("xyz"));
    param(&target, "code").expect("the redirect carries a code")
}

/// Sends a GET to `/authorize` without following redirects and returns the `Location` target.
async fn authorize_target(server: &TestServer, session: &reqwest::Client, path: &str) -> Url {
    let response = session
        .get(server.base.join(path).expect("authorize path"))
        .send()
        .await
        .expect("send /authorize");
    assert_eq!(response.status(), StatusCode::FOUND, "expected a redirect");
    location(&response, &server.base)
}

/// Exchanges a code for `client_id`, with the given redirect URI and verifier.
async fn redeem_as(
    server: &TestServer,
    client_id: &str,
    redirect: &str,
    code: &str,
    verifier: &str,
) -> Reply {
    post_form(
        server,
        "/token",
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect),
            ("client_id", client_id),
            ("code_verifier", verifier),
        ],
    )
    .await
}

async fn public_client_requires_pkce(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;

    let without = authorize_path(&[
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", CLI_SCOPE),
        ("state", "xyz"),
    ]);
    let response = admin
        .get(server.base.join(&without).expect("authorize path"))
        .send()
        .await
        .expect("send /authorize");
    assert_eq!(response.status(), StatusCode::FOUND);
    let target = location(&response, &server.base);
    assert_eq!(param(&target, "error").as_deref(), Some("invalid_request"));
    assert_eq!(param(&target, "state").as_deref(), Some("xyz"));

    // `plain` is never accepted, even with a challenge.
    let plain = authorize_path(&[
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", CLI_SCOPE),
        ("code_challenge", VERIFIER),
        ("code_challenge_method", "plain"),
    ]);
    let response = admin
        .get(server.base.join(&plain).expect("authorize path"))
        .send()
        .await
        .expect("send /authorize");
    let target = location(&response, &server.base);
    assert_eq!(param(&target, "error").as_deref(), Some("invalid_request"));
}

async fn unauthenticated_authorize_redirects_to_signin(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let path = authorize_path(&cli_request(CHALLENGE));
    let response = plain_client()
        .get(server.base.join(&path).expect("authorize path"))
        .send()
        .await
        .expect("send /authorize");
    assert_eq!(response.status(), StatusCode::FOUND);
    let target = location(&response, &server.base);
    assert_eq!(target.path(), "/signin");
    assert_eq!(
        param(&target, "return_to").as_deref(),
        Some(path.as_str()),
        "the original request, query included, comes back after sign-in"
    );
}

async fn unknown_client_and_bad_redirect_get_html_errors(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;

    let unknown = authorize_path(&[
        ("response_type", "code"),
        ("client_id", "no-such-client"),
        ("redirect_uri", REDIRECT),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let bad_redirect = authorize_path(&[
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", "http://evil.example/callback"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    for path in [unknown, bad_redirect] {
        let response = admin
            .get(server.base.join(&path).expect("authorize path"))
            .send()
            .await
            .expect("send /authorize");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert!(
            response.headers().get(LOCATION).is_none(),
            "an error that cannot reach a registered redirect is never redirected: {path}"
        );
        assert!(
            header_text(&response, CONTENT_TYPE).is_some_and(|kind| kind.starts_with("text/html")),
            "{path}"
        );
    }
}

async fn refresh_rotates(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let code = authorize_code(&server, &admin, VERIFIER).await;
    let issued = redeem(&server, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let original = issued.body["refresh_token"]
        .as_str()
        .expect("refresh token")
        .to_owned();

    let start = OffsetDateTime::now_utc().unix_timestamp();
    let rotated = post_form(
        &server,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", original.as_str()),
            ("client_id", CLI_CLIENT_ID),
        ],
    )
    .await;
    let end = OffsetDateTime::now_utc().unix_timestamp();
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    assert_access_lifetime(&server, &rotated.body, start, end).await;
    assert_eq!(rotated.cache_control.as_deref(), Some("no-store"));
    assert!(rotated.body["access_token"].is_string());
    let next = rotated.body["refresh_token"]
        .as_str()
        .expect("a rotated refresh token")
        .to_owned();
    assert_ne!(next, original);

    let reused = post_form(
        &server,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", original.as_str()),
            ("client_id", CLI_CLIENT_ID),
        ],
    )
    .await;
    assert_eq!(reused.status, StatusCode::BAD_REQUEST);
    assert_eq!(reused.body["error"], "invalid_grant");

    // The replay of a rotated token revoked the whole family, so the current successor is dead too.
    let chained = post_form(
        &server,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", next.as_str()),
            ("client_id", CLI_CLIENT_ID),
        ],
    )
    .await;
    assert_eq!(chained.status, StatusCode::BAD_REQUEST, "{}", chained.body);
    assert_eq!(chained.body["error"], "invalid_grant");
}

/// Replaying a rotated refresh token ends that sign-in's refresh chain, and leaves another sign-in of
/// the same user and client refreshable.
async fn refresh_replay_revokes_only_its_own_sign_in(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = redeem(
        &server,
        &authorize_code(&server, &admin, VERIFIER).await,
        VERIFIER,
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let second = redeem(
        &server,
        &authorize_code(&server, &admin, VERIFIER).await,
        VERIFIER,
    )
    .await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.body);
    let first_refresh = first.body["refresh_token"]
        .as_str()
        .expect("first refresh token")
        .to_owned();
    let second_refresh = second.body["refresh_token"]
        .as_str()
        .expect("second refresh token")
        .to_owned();

    let rotated = post_form(
        &server,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", first_refresh.as_str()),
            ("client_id", CLI_CLIENT_ID),
        ],
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    let replayed = post_form(
        &server,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", first_refresh.as_str()),
            ("client_id", CLI_CLIENT_ID),
        ],
    )
    .await;
    assert_eq!(replayed.status, StatusCode::BAD_REQUEST);
    assert_eq!(replayed.body["error"], "invalid_grant");

    let other_sign_in = post_form(
        &server,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", second_refresh.as_str()),
            ("client_id", CLI_CLIENT_ID),
        ],
    )
    .await;
    assert_eq!(
        other_sign_in.status,
        StatusCode::OK,
        "{}",
        other_sign_in.body
    );
}

/// Registers the confidential `grafana` client, which authenticates with the secret `s3cret`.
async fn register_grafana(server: &TestServer) {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: "grafana".to_owned(),
                name: "Grafana".to_owned(),
                client_type: "confidential".to_owned(),
                secret_hash: Some(SecretHash::of("s3cret").as_str().to_owned()),
                redirect_uris_json: json!(["https://grafana.example/login"]).to_string(),
                grant_types_json: json!(["authorization_code"]).to_string(),
                scopes_json: json!(["openid", "profile"]).to_string(),
                skip_consent: true,
                post_logout_redirect_uris_json: "[]".to_owned(),
            },
        )
        .await
        .expect("register the confidential client");
}

/// A confidential client may send no PKCE, but partial PKCE is refused for it too.
async fn confidential_client_partial_pkce_is_refused(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_grafana(&server).await;

    let base = [
        ("response_type", "code"),
        ("client_id", "grafana"),
        ("redirect_uri", "https://grafana.example/login"),
        ("scope", "openid profile"),
        ("state", "xyz"),
    ];
    let method_only = [base.as_slice(), &[("code_challenge_method", "S256")]].concat();
    let challenge_only = [base.as_slice(), &[("code_challenge", CHALLENGE)]].concat();
    for pairs in [method_only, challenge_only] {
        let target = authorize_target(&server, &admin, &authorize_path(&pairs)).await;
        assert_eq!(
            param(&target, "error").as_deref(),
            Some("invalid_request"),
            "{pairs:?}"
        );
        assert_eq!(param(&target, "state").as_deref(), Some("xyz"));
    }
}

/// Runs `/authorize` for the confidential `grafana` client, which may omit PKCE, and returns the
/// code from the redirect.
async fn grafana_code(server: &TestServer, client: &reqwest::Client) -> String {
    let path = authorize_path(&[
        ("response_type", "code"),
        ("client_id", "grafana"),
        ("redirect_uri", "https://grafana.example/login"),
        ("scope", "openid profile"),
    ]);
    let response = client
        .get(server.base.join(&path).expect("authorize path"))
        .send()
        .await
        .expect("send /authorize");
    assert_eq!(response.status(), StatusCode::FOUND);
    let target = location(&response, &server.base);
    param(&target, "code").expect("a code")
}

async fn confidential_client_authenticates_with_its_secret(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_grafana(&server).await;

    let basic =
        |id: &str, secret: &str| format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")));
    let code = grafana_code(&server, &admin).await;
    let good = post_form(
        &server,
        "/token",
        Some(&basic("grafana", "s3cret")),
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://grafana.example/login"),
        ],
    )
    .await;
    assert_eq!(good.status, StatusCode::OK, "{}", good.body);
    assert!(good.body["id_token"].is_string(), "openid was granted");
    assert!(
        good.body.get("refresh_token").is_none(),
        "offline_access was not granted"
    );

    let code = grafana_code(&server, &admin).await;
    let wrong = post_form(
        &server,
        "/token",
        Some(&basic("grafana", "not-the-secret")),
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://grafana.example/login"),
        ],
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.body["error"], "invalid_client");
    assert!(
        wrong
            .www_authenticate
            .as_deref()
            .is_some_and(|value| value.starts_with("Basic")),
        "{:?}",
        wrong.www_authenticate
    );

    let code = grafana_code(&server, &admin).await;
    let posted = post_form(
        &server,
        "/token",
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://grafana.example/login"),
            ("client_id", "grafana"),
            ("client_secret", "s3cret"),
        ],
    )
    .await;
    assert_eq!(posted.status, StatusCode::OK, "{}", posted.body);
}

async fn admin_scope_is_dropped_for_non_admins(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_admin, _admin_passkey) = register_admin_with_passkey(&server, "alice").await;
    let tenant = server.app_state.tenant.id.clone();
    let bob = server
        .app_state
        .store
        .create_user(
            &tenant,
            NewUser {
                username: "bob".to_owned(),
                email: None,
                email_verified: false,
                display_name: None,
            },
        )
        .await
        .expect("create bob");
    let mut passkey = enroll_user_passkey(&server, bob.id.clone()).await;
    let bob_client = signin(&server, &mut passkey).await;

    let path = authorize_path(&[
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", "openid profile hatid:admin"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let response = bob_client
        .get(server.base.join(&path).expect("authorize path"))
        .send()
        .await
        .expect("send /authorize");
    let target = location(&response, &server.base);
    let code = param(&target, "code").expect("a code");

    let issued = redeem(&server, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    assert_eq!(
        issued.body["scope"], "openid profile",
        "hatid:admin is dropped for a user outside hatid-admins"
    );
}

async fn userinfo_requires_an_access_token(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let code = authorize_code(&server, &admin, VERIFIER).await;
    let issued = redeem(&server, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);

    let missing = userinfo(&server, None).await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    assert!(
        missing
            .www_authenticate
            .as_deref()
            .is_some_and(|value| value.starts_with("Bearer")),
        "{:?}",
        missing.www_authenticate
    );

    // An ID token is not an access token, even though the same key signs it.
    let id_token = issued.body["id_token"].as_str().expect("ID token");
    let as_access = userinfo(&server, Some(&format!("Bearer {id_token}"))).await;
    assert_eq!(
        as_access.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        as_access.body
    );
    assert_eq!(as_access.body["error"], "invalid_token");

    let garbage = userinfo(&server, Some("Bearer not-a-token")).await;
    assert_eq!(garbage.status, StatusCode::UNAUTHORIZED);
    assert_eq!(garbage.body["error"], "invalid_token");
}

/// Pins the test helper to the RFC 7636 appendix B example, so the flow tests mean what they say.
#[test]
fn challenge_helper_matches_rfc_7636() {
    assert_eq!(challenge_for(VERIFIER), CHALLENGE);
}

/// A wrong client or a wrong redirect URI fails without spending the code, so the right request still
/// redeems it.
async fn wrong_client_or_redirect_spends_nothing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_client(
        &server,
        public_client("second-cli", r#"["authorization_code"]"#, r#"["openid"]"#),
    )
    .await;

    let code = authorize_code(&server, &admin, VERIFIER).await;
    let other_client = redeem_as(&server, "second-cli", REDIRECT, &code, VERIFIER).await;
    assert_eq!(other_client.status, StatusCode::BAD_REQUEST);
    assert_eq!(other_client.body["error"], "invalid_grant");

    let other_redirect = redeem_as(
        &server,
        CLI_CLIENT_ID,
        "http://127.0.0.1:9/callback",
        &code,
        VERIFIER,
    )
    .await;
    assert_eq!(other_redirect.status, StatusCode::BAD_REQUEST);
    assert_eq!(other_redirect.body["error"], "invalid_grant");

    let retry = redeem_as(&server, CLI_CLIENT_ID, REDIRECT, &code, VERIFIER).await;
    assert_eq!(retry.status, StatusCode::OK, "{}", retry.body);
}

/// A refresh token presented by another client is refused and not rotated, so the owning client
/// can still refresh with it.
async fn refresh_from_another_client_does_not_rotate(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_client(
        &server,
        public_client(
            "second-cli",
            r#"["refresh_token"]"#,
            r#"["openid","offline_access"]"#,
        ),
    )
    .await;

    let code = authorize_code(&server, &admin, VERIFIER).await;
    let issued = redeem(&server, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let refresh = issued.body["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned();

    let refused = post_form(
        &server,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", "second-cli"),
        ],
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.body["error"], "invalid_grant");

    let refreshed = post_form(
        &server,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &refresh),
            ("client_id", CLI_CLIENT_ID),
        ],
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
}

/// A request whose client or redirect URI cannot be trusted gets an HTML error and never a redirect.
/// A repeated routing parameter is one of these. Once the client is trusted, a repeated parameter
/// is an OAuth error that goes back to the redirect URI with `state`.
async fn authorize_repeats_and_partial_pkce_are_checked(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;

    let mut repeated_client = cli_request(CHALLENGE);
    repeated_client.push(("client_id", CLI_CLIENT_ID));
    let page = admin
        .get(
            server
                .base
                .join(&authorize_path(&repeated_client))
                .expect("authorize path"),
        )
        .send()
        .await
        .expect("send /authorize");
    assert_eq!(page.status(), StatusCode::BAD_REQUEST);
    assert!(
        header_text(&page, LOCATION).is_none(),
        "an untrusted request is never redirected"
    );

    let mut repeated_scope = cli_request(CHALLENGE);
    repeated_scope.push(("scope", "openid"));
    let target = authorize_target(&server, &admin, &authorize_path(&repeated_scope)).await;
    assert_eq!(param(&target, "error").as_deref(), Some("invalid_request"));
    assert_eq!(param(&target, "state").as_deref(), Some("xyz"));

    let base = [
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("state", "xyz"),
    ];
    let non_canonical = format!("{}N", &CHALLENGE[..42]);
    let bad_pkce: [Vec<(&str, &str)>; 5] = [
        // A method with no challenge.
        [base.as_slice(), &[("code_challenge_method", "S256")]].concat(),
        // A challenge with no method.
        [base.as_slice(), &[("code_challenge", CHALLENGE)]].concat(),
        // A last character with non-zero padding bits. The digest cannot be this value.
        [
            base.as_slice(),
            &[
                ("code_challenge", non_canonical.as_str()),
                ("code_challenge_method", "S256"),
            ],
        ]
        .concat(),
        // The `plain` method is never accepted, even with a well-formed challenge.
        [
            base.as_slice(),
            &[
                ("code_challenge", CHALLENGE),
                ("code_challenge_method", "plain"),
            ],
        ]
        .concat(),
        // A challenge one character short of 32 bytes.
        [
            base.as_slice(),
            &[
                ("code_challenge", &CHALLENGE[..42]),
                ("code_challenge_method", "S256"),
            ],
        ]
        .concat(),
    ];
    for pairs in &bad_pkce {
        let target = authorize_target(&server, &admin, &authorize_path(pairs)).await;
        assert_eq!(
            param(&target, "error").as_deref(),
            Some("invalid_request"),
            "{pairs:?}"
        );
        assert_eq!(param(&target, "state").as_deref(), Some("xyz"));
    }
}

/// A store failure after the client is trusted reaches the redirect as `server_error`, with `state`
/// and no internal detail.
async fn authorize_store_failure_redirects_as_server_error(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_client(
        &server,
        public_client("broken-scopes", r#"["authorization_code"]"#, "not json"),
    )
    .await;

    let challenge = challenge_for(VERIFIER);
    let path = authorize_path(&[
        ("response_type", "code"),
        ("client_id", "broken-scopes"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("state", "xyz"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    let target = authorize_target(&server, &admin, &path).await;
    assert_eq!(param(&target, "error").as_deref(), Some("server_error"));
    assert_eq!(param(&target, "state").as_deref(), Some("xyz"));
    assert!(
        !target.as_str().contains("not json"),
        "the cause stays in the log"
    );
}

/// A token-side storage failure is a 500 JSON `server_error`, marked no-store, and the grant stays
/// usable for a retry that the server can then serve.
async fn token_server_failure_is_a_json_500(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_client(
        &server,
        public_client(
            "broken-grants",
            r#"["authorization_code"]"#,
            r#"["openid"]"#,
        ),
    )
    .await;

    // The code is issued under valid grants, as a normal request would be.
    let code = code_for(
        &server,
        &admin,
        "broken-grants",
        REDIRECT,
        "openid",
        VERIFIER,
    )
    .await;

    // The stored grant list is then corrupted. The token endpoint cannot read the client's grants and
    // fails closed with a JSON 500, before anything is spent.
    edit_client(&server, "broken-grants", |row| {
        "not json".clone_into(&mut row.grant_types_json);
    })
    .await;
    let failed = redeem_as(&server, "broken-grants", REDIRECT, &code, VERIFIER).await;
    assert_eq!(failed.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(failed.body["error"], "server_error");
    assert_eq!(failed.cache_control.as_deref(), Some("no-store"));

    // Nothing was spent: once the grants are valid again, the same code redeems.
    edit_client(&server, "broken-grants", |row| {
        r#"["authorization_code"]"#.clone_into(&mut row.grant_types_json);
    })
    .await;
    let redeemed = redeem_as(&server, "broken-grants", REDIRECT, &code, VERIFIER).await;
    assert_eq!(redeemed.status, StatusCode::OK, "{}", redeemed.body);
    assert_eq!(redeemed.cache_control.as_deref(), Some("no-store"));
}

/// Edits a registered client's row through the upsert test writer, keeping every field `edit` does not
/// touch. The writer can store states the admin API will refuse, so a test puts a registration into the
/// state it needs and then restores it.
async fn edit_client(server: &TestServer, client_id: &str, edit: impl FnOnce(&mut ClientRow)) {
    let state = &server.app_state;
    let mut row = state
        .store
        .get_client(&state.tenant.id, client_id)
        .await
        .expect("read the client")
        .expect("the client is registered");
    edit(&mut row);
    state
        .store
        .upsert_client(&state.tenant.id, row)
        .await
        .expect("write the client");
}

/// A public client registered at `redirect`, with the given grant and scope lists.
fn public_app(id: &str, redirect: &str, grants_json: &str, scopes_json: &str) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        redirect_uris_json: json!([redirect]).to_string(),
        ..public_client(id, grants_json, scopes_json)
    }
}

/// A confidential client with the secret `secret`, registered at `redirect`.
fn confidential_app(
    id: &str,
    secret: &str,
    redirect: &str,
    grants_json: &str,
    scopes_json: &str,
) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        client_type: "confidential".to_owned(),
        secret_hash: Some(SecretHash::of(secret).as_str().to_owned()),
        redirect_uris_json: json!([redirect]).to_string(),
        ..public_client(id, grants_json, scopes_json)
    }
}

/// The `/authorize` path for a PKCE request by `client_id`, with state `xyz`.
fn pkce_path(client_id: &str, redirect: &str, scope: &str, verifier: &str) -> String {
    let challenge = challenge_for(verifier);
    authorize_path(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("scope", scope),
        ("state", "xyz"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ])
}

/// Runs `/authorize` for a confidential client, which may send no PKCE challenge, and returns the code.
async fn code_without_pkce(
    server: &TestServer,
    session: &reqwest::Client,
    client_id: &str,
    redirect: &str,
    scope: &str,
) -> String {
    let path = authorize_path(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("scope", scope),
        ("state", "xyz"),
    ]);
    let target = authorize_target(server, session, &path).await;
    param(&target, "code").expect("the redirect carries a code")
}

/// The `Authorization: Basic` value for a confidential client.
fn basic(client_id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{client_id}:{secret}")))
}

/// Refreshes with `token`. A public client is named by `client_id` in the form. A confidential client
/// authenticates with the `Authorization` value in `basic`.
async fn refresh_as(
    server: &TestServer,
    client_id: &str,
    basic: Option<&str>,
    token: &str,
) -> Reply {
    let mut form = vec![("grant_type", "refresh_token"), ("refresh_token", token)];
    if basic.is_none() {
        form.push(("client_id", client_id));
    }
    post_form(server, "/token", basic, &form).await
}

/// A local error page: status 400 and no `Location`, so the browser is never sent to a redirect URI.
fn assert_local_error_page(response: &reqwest::Response, why: &str) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{why}");
    assert!(
        response.headers().get(LOCATION).is_none(),
        "{why}: a local page has no Location"
    );
}

/// The audit event for a client mutation a test makes through the store, by the tenant's first user.
async fn mutation_audit(server: &TestServer, action: &str, client_id: &str) -> AuditEvent {
    let state = &server.app_state;
    let actor = state
        .store
        .list_users(&state.tenant.id)
        .await
        .expect("list users")
        .remove(0)
        .id;
    AuditEvent {
        actor: Some(actor),
        action: action.to_owned(),
        detail: json!({ "client_id": client_id }),
    }
}

const APP_REDIRECT: &str = "https://app.example/cb";
const BOTH_GRANTS: &str = r#"["authorization_code","refresh_token"]"#;

/// A registration whose grant list cannot be read issues no code. `/authorize` on a signed-in session, and
/// the sign-in that was started for the request, both answer with the local 400 page, never a redirect.
async fn malformed_grants_refuse_code_issue_locally(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    register_client(
        &server,
        public_client("broken-grants", "not json", r#"["openid"]"#),
    )
    .await;
    let path = pkce_path("broken-grants", REDIRECT, "openid", VERIFIER);

    let direct = admin
        .get(server.base.join(&path).expect("authorize path"))
        .send()
        .await
        .expect("send /authorize");
    assert_local_error_page(&direct, "a signed-in request");

    // A refusal after the sign-in is a local failure of the sign-in itself. The browser is not sent to the request,
    // which would sign it in again, nor to the client: the finish is a fixed local 500 with no redirect. The request
    // itself still answers with the local page on a GET.
    let (_signed_in, status, finished) =
        signin_attempt(&server, &mut passkey, &path, UserHandle::Owner).await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "the sign-in finish is a local 500"
    );
    assert!(
        finished.get("redirect").is_none(),
        "the sign-in finish names no redirect"
    );
    assert!(
        finished["error"].as_str() == Some("The server could not finish this request. Try again."),
        "the sign-in finish carries the generic error body"
    );
}

/// A redirect URI removed after a code was issued refuses the redemption and keeps the code. A new request to
/// the removed redirect, and a sign-in for it, both end on the local page. Restoring the URI redeems the code.
async fn removed_redirect_refuses_redemption_and_keeps_the_code(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    register_client(
        &server,
        public_app(
            "redirect-app",
            APP_REDIRECT,
            r#"["authorization_code"]"#,
            r#"["openid"]"#,
        ),
    )
    .await;
    let code = code_for(
        &server,
        &admin,
        "redirect-app",
        APP_REDIRECT,
        "openid",
        VERIFIER,
    )
    .await;

    edit_client(&server, "redirect-app", |row| {
        row.redirect_uris_json = json!(["https://app.example/other"]).to_string();
    })
    .await;
    let refused = redeem_as(&server, "redirect-app", APP_REDIRECT, &code, VERIFIER).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["error"], "invalid_grant");
    assert!(refused.body.get("access_token").is_none(), "no tokens");

    let path = pkce_path("redirect-app", APP_REDIRECT, "openid", VERIFIER);
    let direct = admin
        .get(server.base.join(&path).expect("authorize path"))
        .send()
        .await
        .expect("send /authorize");
    assert_local_error_page(&direct, "a request to the removed redirect");
    let (signed_in, redirect) = signin_with_return_to(&server, &mut passkey, &path).await;
    assert_eq!(redirect, path);
    let after = signed_in
        .get(server.base.join(&redirect).expect("return path"))
        .send()
        .await
        .expect("send /authorize after sign-in");
    assert_local_error_page(&after, "the sign-in for the removed redirect");

    edit_client(&server, "redirect-app", |row| {
        row.redirect_uris_json = json!([APP_REDIRECT]).to_string();
    })
    .await;
    let redeemed = redeem_as(&server, "redirect-app", APP_REDIRECT, &code, VERIFIER).await;
    assert_eq!(redeemed.status, StatusCode::OK, "{}", redeemed.body);
}

/// A scope removed after a code and a refresh token were issued refuses both, and keeps them. A request for only
/// the removed scope is an `invalid_scope` redirect to the client. Restoring the scope redeems and refreshes.
async fn removed_scope_refuses_redemption_and_refresh(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let both_scopes = r#"["openid","offline_access"]"#;
    register_client(
        &server,
        public_app("scope-app", APP_REDIRECT, BOTH_GRANTS, both_scopes),
    )
    .await;
    let code = code_for(
        &server,
        &admin,
        "scope-app",
        APP_REDIRECT,
        "openid offline_access",
        VERIFIER,
    )
    .await;

    edit_client(&server, "scope-app", |row| {
        row.scopes_json = json!(["openid"]).to_string();
    })
    .await;
    let refused = redeem_as(&server, "scope-app", APP_REDIRECT, &code, VERIFIER).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["error"], "invalid_grant");

    let target = authorize_target(
        &server,
        &admin,
        &pkce_path("scope-app", APP_REDIRECT, "offline_access", VERIFIER),
    )
    .await;
    assert_eq!(param(&target, "error").as_deref(), Some("invalid_scope"));
    assert_eq!(param(&target, "state").as_deref(), Some("xyz"));

    edit_client(&server, "scope-app", |row| {
        both_scopes.clone_into(&mut row.scopes_json);
    })
    .await;
    let issued = redeem_as(&server, "scope-app", APP_REDIRECT, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let refresh = issued.body["refresh_token"]
        .as_str()
        .expect("offline_access grants a refresh token")
        .to_owned();

    edit_client(&server, "scope-app", |row| {
        row.scopes_json = json!(["openid"]).to_string();
    })
    .await;
    let refused = refresh_as(&server, "scope-app", None, &refresh).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["error"], "invalid_grant");
    assert!(refused.body.get("refresh_token").is_none(), "no tokens");

    edit_client(&server, "scope-app", |row| {
        both_scopes.clone_into(&mut row.scopes_json);
    })
    .await;
    let refreshed = refresh_as(&server, "scope-app", None, &refresh).await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
}

/// A grant removed after a code and a refresh token were issued refuses each of them and any new code, with
/// nothing spent. Restoring the grants redeems the code and refreshes the token.
async fn removed_grant_refuses_redemption_refresh_and_issue(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let both_scopes = r#"["openid","offline_access"]"#;
    register_client(
        &server,
        public_app("grant-app", APP_REDIRECT, BOTH_GRANTS, both_scopes),
    )
    .await;
    let first = code_for(
        &server,
        &admin,
        "grant-app",
        APP_REDIRECT,
        "openid offline_access",
        VERIFIER,
    )
    .await;
    let issued = redeem_as(&server, "grant-app", APP_REDIRECT, &first, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let refresh = issued.body["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned();
    let code = code_for(
        &server,
        &admin,
        "grant-app",
        APP_REDIRECT,
        "openid offline_access",
        VERIFIER,
    )
    .await;

    edit_client(&server, "grant-app", |row| {
        r#"["refresh_token"]"#.clone_into(&mut row.grant_types_json);
    })
    .await;
    let refused = redeem_as(&server, "grant-app", APP_REDIRECT, &code, VERIFIER).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["error"], "unauthorized_client");
    let path = pkce_path("grant-app", APP_REDIRECT, "openid offline_access", VERIFIER);
    let issue = admin
        .get(server.base.join(&path).expect("authorize path"))
        .send()
        .await
        .expect("send /authorize");
    assert_local_error_page(&issue, "a new code without the authorization_code grant");

    edit_client(&server, "grant-app", |row| {
        r#"["authorization_code"]"#.clone_into(&mut row.grant_types_json);
    })
    .await;
    let refused = refresh_as(&server, "grant-app", None, &refresh).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["error"], "unauthorized_client");

    edit_client(&server, "grant-app", |row| {
        BOTH_GRANTS.clone_into(&mut row.grant_types_json);
    })
    .await;
    let redeemed = redeem_as(&server, "grant-app", APP_REDIRECT, &code, VERIFIER).await;
    assert_eq!(redeemed.status, StatusCode::OK, "{}", redeemed.body);
    let refreshed = refresh_as(&server, "grant-app", None, &refresh).await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
}

/// Deleting a client ends its codes and refresh tokens, and no request can use them. The built-in client's codes
/// and other clients are untouched.
async fn deleted_client_refuses_its_codes_and_tokens_only(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_client(
        &server,
        public_app(
            "gone-app",
            APP_REDIRECT,
            BOTH_GRANTS,
            r#"["openid","offline_access"]"#,
        ),
    )
    .await;
    let first = code_for(
        &server,
        &admin,
        "gone-app",
        APP_REDIRECT,
        "openid offline_access",
        VERIFIER,
    )
    .await;
    let issued = redeem_as(&server, "gone-app", APP_REDIRECT, &first, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let refresh = issued.body["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned();
    let pending = code_for(
        &server,
        &admin,
        "gone-app",
        APP_REDIRECT,
        "openid offline_access",
        VERIFIER,
    )
    .await;
    let cli_code = authorize_code(&server, &admin, VERIFIER).await;

    let audit = mutation_audit(&server, "client.delete", "gone-app").await;
    server
        .app_state
        .store
        .delete_client_audited(&server.app_state.tenant.id, "gone-app", audit)
        .await
        .expect("delete the client");

    let refused = redeem_as(&server, "gone-app", APP_REDIRECT, &pending, VERIFIER).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    assert_eq!(refused.body["error"], "invalid_client");
    let refused = refresh_as(&server, "gone-app", None, &refresh).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    assert_eq!(refused.body["error"], "invalid_client");
    let issue = admin
        .get(
            server
                .base
                .join(&pkce_path("gone-app", APP_REDIRECT, "openid", VERIFIER))
                .expect("authorize path"),
        )
        .send()
        .await
        .expect("send /authorize");
    assert_local_error_page(&issue, "a request to a deleted client");

    let other = redeem(&server, &cli_code, VERIFIER).await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.body);
}

/// A secret rotation refuses the old secret at the token endpoint, for a code and for a refresh token, and
/// keeps both. The new secret redeems the code that was held and refreshes the token.
async fn rotated_secret_refuses_the_old_secret_and_keeps_its_sources(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_client(
        &server,
        confidential_app(
            "vault",
            "old-secret",
            APP_REDIRECT,
            BOTH_GRANTS,
            r#"["openid","offline_access"]"#,
        ),
    )
    .await;
    let old = basic("vault", "old-secret");
    let new = basic("vault", "new-secret");
    let scope = "openid offline_access";

    let first_code = code_without_pkce(&server, &admin, "vault", APP_REDIRECT, scope).await;
    let held_code = code_without_pkce(&server, &admin, "vault", APP_REDIRECT, scope).await;
    let first = post_form(
        &server,
        "/token",
        Some(&old),
        &[
            ("grant_type", "authorization_code"),
            ("code", first_code.as_str()),
            ("redirect_uri", APP_REDIRECT),
        ],
    )
    .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let refresh = first.body["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned();

    let audit = mutation_audit(&server, "client.secret.rotate", "vault").await;
    server
        .app_state
        .store
        .rotate_client_secret_audited(
            &server.app_state.tenant.id,
            "vault",
            &SecretHash::of("new-secret"),
            audit,
        )
        .await
        .expect("rotate the secret");

    let stale_code = post_form(
        &server,
        "/token",
        Some(&old),
        &[
            ("grant_type", "authorization_code"),
            ("code", held_code.as_str()),
            ("redirect_uri", APP_REDIRECT),
        ],
    )
    .await;
    assert_eq!(
        stale_code.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        stale_code.body
    );
    assert_eq!(stale_code.body["error"], "invalid_client");
    let stale_refresh = refresh_as(&server, "vault", Some(&old), &refresh).await;
    assert_eq!(
        stale_refresh.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        stale_refresh.body
    );
    assert_eq!(stale_refresh.body["error"], "invalid_client");

    let redeemed = post_form(
        &server,
        "/token",
        Some(&new),
        &[
            ("grant_type", "authorization_code"),
            ("code", held_code.as_str()),
            ("redirect_uri", APP_REDIRECT),
        ],
    )
    .await;
    assert_eq!(redeemed.status, StatusCode::OK, "{}", redeemed.body);
    let refreshed = refresh_as(&server, "vault", Some(&new), &refresh).await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
}

/// A loopback registration without a port accepts any port, and a code redeems on the port it was issued for.
/// Registering the client with one fixed port accepts that port alone.
async fn loopback_registration_roundtrips_any_port(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_client(
        &server,
        public_client("loop-app", r#"["authorization_code"]"#, r#"["openid"]"#),
    )
    .await;
    for port in [53817, 40123] {
        let redirect = format!("http://127.0.0.1:{port}/callback");
        let code = code_for(&server, &admin, "loop-app", &redirect, "openid", VERIFIER).await;
        let issued = redeem_as(&server, "loop-app", &redirect, &code, VERIFIER).await;
        assert_eq!(
            issued.status,
            StatusCode::OK,
            "port {port}: {}",
            issued.body
        );
    }

    edit_client(&server, "loop-app", |row| {
        row.redirect_uris_json = json!(["http://127.0.0.1:53817/callback"]).to_string();
    })
    .await;
    let other = admin
        .get(
            server
                .base
                .join(&pkce_path(
                    "loop-app",
                    "http://127.0.0.1:40123/callback",
                    "openid",
                    VERIFIER,
                ))
                .expect("authorize path"),
        )
        .send()
        .await
        .expect("send /authorize");
    assert_local_error_page(&other, "a port the fixed registration does not name");
    let fixed = "http://127.0.0.1:53817/callback";
    let code = code_for(&server, &admin, "loop-app", fixed, "openid", VERIFIER).await;
    let issued = redeem_as(&server, "loop-app", fixed, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
}

/// With `openid` alone, neither the ID token nor `UserInfo` includes profile or groups claims.
async fn openid_only_omits_profile_and_groups(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;

    let code = code_for(&server, &admin, CLI_CLIENT_ID, REDIRECT, "openid", VERIFIER).await;
    let issued = redeem_as(&server, CLI_CLIENT_ID, REDIRECT, &code, VERIFIER).await;
    assert!(issued.status == StatusCode::OK, "openid grant succeeds");
    assert!(
        issued.body["refresh_token"].is_null(),
        "no offline_access, no refresh token"
    );

    let id_token = issued.body["id_token"].as_str().expect("an ID token");
    let claims = verified_id_claims(&server, id_token).await;
    assert!(
        claims.get("preferred_username").is_none(),
        "username requires profile"
    );
    assert!(
        claims.get("groups").is_none(),
        "groups require groups scope"
    );

    let access = issued.body["access_token"]
        .as_str()
        .expect("an access token");
    let info = userinfo(&server, Some(&format!("Bearer {access}"))).await;
    assert!(info.status == StatusCode::OK, "userinfo succeeds");
    assert!(
        info.body.get("preferred_username").is_none(),
        "userinfo username requires profile"
    );
    assert!(
        info.body.get("groups").is_none(),
        "userinfo groups require groups scope"
    );
}

fn assert_scoped_user_claims(
    claims: &Value,
    info: &Value,
    scope: &str,
    index: i32,
    address: Option<&str>,
    verified: bool,
) {
    let profile = scope.split_whitespace().any(|word| word == "profile");
    let email = scope.split_whitespace().any(|word| word == "email");
    let groups = scope.split_whitespace().any(|word| word == "groups");
    for value in [claims, info] {
        if profile {
            assert!(
                value.get("preferred_username").and_then(Value::as_str)
                    == Some(format!("case-{index}").as_str()),
                "profile includes username"
            );
            assert!(
                value.get("name").and_then(Value::as_str) == Some("Display"),
                "profile includes display name"
            );
        } else {
            assert!(
                value.get("preferred_username").is_none(),
                "username requires profile"
            );
            assert!(value.get("name").is_none(), "name requires profile");
        }
        if groups {
            assert!(
                value.get("groups") == Some(&json!([])),
                "groups contains current empty membership"
            );
        } else {
            assert!(value.get("groups").is_none(), "groups require groups scope");
        }
        if email && address.is_some() {
            assert!(
                value.get("email").and_then(Value::as_str) == address,
                "email includes address"
            );
            assert!(
                value.get("email_verified").and_then(Value::as_bool) == Some(verified),
                "email includes verification status"
            );
        } else {
            assert!(
                value.get("email").is_none(),
                "email omitted without scope or address"
            );
            assert!(
                value.get("email_verified").is_none(),
                "verification omitted without scope or address"
            );
        }
    }
}

/// Signed claims and `UserInfo` follow profile and email scopes for all address states.
async fn scoped_user_claims_and_access_fields(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_admin, _) = register_admin_with_passkey(&server, "admin").await;
    for (index, address, verified) in [
        (0, Some("verified@example.test"), true),
        (1, Some("unverified@example.test"), false),
        (2, None, false),
    ] {
        let user = server
            .app_state
            .store
            .create_user(
                &server.app_state.tenant.id,
                NewUser {
                    username: format!("case-{index}"),
                    email: address.map(str::to_owned),
                    email_verified: verified,
                    display_name: Some("Display".to_owned()),
                },
            )
            .await
            .expect("create test user");
        let mut passkey = enroll_user_passkey(&server, user.id).await;
        let session = signin(&server, &mut passkey).await;
        for scope in [
            "openid",
            "openid profile",
            "openid email",
            "openid groups",
            "openid profile email groups",
        ] {
            let code = code_for(&server, &session, CLI_CLIENT_ID, REDIRECT, scope, VERIFIER).await;
            let issued = redeem_as(&server, CLI_CLIENT_ID, REDIRECT, &code, VERIFIER).await;
            assert!(issued.status == StatusCode::OK, "grant succeeds");
            assert!(
                issued.body["scope"].as_str() == Some(scope),
                "approved scope matches request"
            );
            let claims =
                verified_id_claims(&server, issued.body["id_token"].as_str().expect("ID token"))
                    .await;
            let access_text = issued.body["access_token"].as_str().expect("access token");
            let access = verified_id_claims(&server, access_text).await;
            let info = userinfo(&server, Some(&format!("Bearer {access_text}"))).await;
            assert!(info.status == StatusCode::OK, "userinfo succeeds");
            assert!(
                info.body["sub"] == claims["sub"],
                "userinfo subject matches ID token"
            );
            assert_scoped_user_claims(&claims, &info.body, scope, index, address, verified);
            for key in [
                "iss",
                "sub",
                "aud",
                "exp",
                "iat",
                "sid",
                "jti",
                "client_id",
                "scope",
                "access_generation",
            ] {
                assert!(access.get(key).is_some(), "access technical claim present");
            }
            for key in [
                "preferred_username",
                "name",
                "email",
                "email_verified",
                "groups",
            ] {
                assert!(access.get(key).is_none(), "access omits user attributes");
            }
        }
        let scope = "profile";
        let code = code_for(&server, &session, CLI_CLIENT_ID, REDIRECT, scope, VERIFIER).await;
        let issued = redeem_as(&server, CLI_CLIENT_ID, REDIRECT, &code, VERIFIER).await;
        assert!(issued.status == StatusCode::OK, "non-openid grant succeeds");
        assert!(
            issued.body["scope"].as_str() == Some(scope),
            "non-openid scope retained"
        );
        assert!(
            issued.body.get("id_token").is_none(),
            "no ID token without openid"
        );
        let access = issued.body["access_token"].as_str().expect("access token");
        let info = userinfo(&server, Some(&format!("Bearer {access}"))).await;
        assert!(
            info.status == StatusCode::FORBIDDEN,
            "userinfo requires openid"
        );
    }
}

/// Refresh keeps the originally approved scope even when a wider scope is requested.
async fn refresh_without_profile_does_not_widen(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (session, _) = register_admin_with_passkey(&server, "alice").await;
    let scope = "openid offline_access";
    let code = code_for(&server, &session, CLI_CLIENT_ID, REDIRECT, scope, VERIFIER).await;
    let issued = redeem_as(&server, CLI_CLIENT_ID, REDIRECT, &code, VERIFIER).await;
    assert!(issued.status == StatusCode::OK, "initial grant succeeds");
    assert!(
        issued.body["scope"].as_str() == Some(scope),
        "initial approved scope"
    );
    let refresh = issued.body["refresh_token"]
        .as_str()
        .expect("refresh token");
    let rotated = post_form(
        &server,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", CLI_CLIENT_ID),
            ("scope", "openid profile offline_access"),
        ],
    )
    .await;
    assert!(rotated.status == StatusCode::OK, "refresh succeeds");
    assert!(
        rotated.body["scope"].as_str() == Some(scope),
        "refresh retains approved scope"
    );
    let claims = verified_id_claims(
        &server,
        rotated.body["id_token"].as_str().expect("ID token"),
    )
    .await;
    assert!(
        claims.get("preferred_username").is_none(),
        "refresh does not add profile"
    );
}

/// A confidential grant issued without PKCE refuses a verifier without spending the code, and
/// still redeems when no verifier is sent.
async fn confidential_code_without_pkce_refuses_a_verifier(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_grafana(&server).await;
    let basic = format!("Basic {}", STANDARD.encode("grafana:s3cret"));
    let code = grafana_code(&server, &admin).await;
    let form = |verifier: Option<&'static str>| {
        let mut pairs = vec![
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", "https://grafana.example/login"),
        ];
        if let Some(verifier) = verifier {
            pairs.push(("code_verifier", verifier));
        }
        pairs
    };

    let refused = post_form(&server, "/token", Some(&basic), &form(Some(VERIFIER))).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert_eq!(refused.body["error"], "invalid_grant");

    let redeemed = post_form(&server, "/token", Some(&basic), &form(None)).await;
    assert_eq!(
        redeemed.status,
        StatusCode::OK,
        "the refused request spent nothing: {}",
        redeemed.body
    );
}

/// The current time at microsecond precision, which both databases store exactly.
fn now() -> OffsetDateTime {
    let current = OffsetDateTime::now_utc();
    current
        .replace_nanosecond(current.microsecond() * 1_000)
        .expect("a whole microsecond is a valid nanosecond")
}

/// Starts a session whose `created_at` is three days ago and returns a client that presents it.
async fn old_session_client(server: &TestServer) -> (reqwest::Client, OffsetDateTime) {
    let started = now() - Duration::days(3);
    (session_client_at(server, started).await, started)
}

/// ID tokens report when the session began, not when the code was issued, and refresh keeps it.
async fn id_token_auth_time_is_session_time(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let before = now();
    let (fresh, _passkey) = register_admin_with_passkey(&server, "alice").await;

    // A session that just began: auth_time is its creation time.
    let code = authorize_code(&server, &fresh, VERIFIER).await;
    let issued = redeem(&server, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let claims =
        verified_id_claims(&server, issued.body["id_token"].as_str().expect("ID token")).await;
    let auth_time = claims["auth_time"]
        .as_i64()
        .expect("auth_time is an integer");
    assert!(
        (before.unix_timestamp()..=now().unix_timestamp()).contains(&auth_time),
        "a new session authenticated just now: {auth_time}"
    );

    // A session from three days ago: both the first ID token and the refreshed one say so.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let (old, started) = old_session_client(&server).await;
    let code = authorize_code(&server, &old, VERIFIER).await;
    let issued = redeem(&server, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let claims =
        verified_id_claims(&server, issued.body["id_token"].as_str().expect("ID token")).await;
    assert_eq!(claims["auth_time"], started.unix_timestamp());
    assert!(
        claims["iat"].as_i64().expect("iat") > started.unix_timestamp() + 86_400,
        "the token was issued long after the authentication"
    );

    let refresh = issued.body["refresh_token"]
        .as_str()
        .expect("refresh token");
    let refreshed = post_form(
        &server,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", CLI_CLIENT_ID),
        ],
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
    let claims = verified_id_claims(
        &server,
        refreshed.body["id_token"]
            .as_str()
            .expect("refreshed ID token"),
    )
    .await;
    assert_eq!(claims["auth_time"], started.unix_timestamp());
}

/// The CLI's `/authorize` path with `extra` parameters appended to the standard request.
fn cli_path_with(extra: &[(&str, &str)]) -> String {
    let mut pairs = cli_request(CHALLENGE);
    pairs.extend_from_slice(extra);
    authorize_path(&pairs)
}

/// A client holding a session for the store's first user, created at `started`.
async fn session_client_at(server: &TestServer, started: OffsetDateTime) -> reqwest::Client {
    let state = &server.app_state;
    let user = state
        .store
        .list_users(&state.tenant.id)
        .await
        .expect("list users")
        .into_iter()
        .next()
        .expect("the admin exists");
    let raw = format!("session-{}", started.unix_timestamp_nanos());
    state
        .store
        .create_session(SessionRow {
            id_hash: SecretHash::of(&raw),
            tenant_id: state.tenant.id.clone(),
            user_id: user.id,
            created_at: started,
            expires_at: now() + Duration::days(10),
        })
        .await
        .expect("store the session");
    let cookie = format!(
        "{}={raw}",
        hatid_server::session::cookie_name(&state.config)
    );
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::COOKIE,
        cookie.parse().expect("a cookie header"),
    );
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .default_headers(headers)
        .build()
        .expect("build a client")
}

/// The code from a sign-in redirect. The redirect must be the registered callback, carry `state`,
/// and not be a path on this server.
fn callback_code(server: &TestServer, redirect: &str) -> String {
    let target = server.base.join(redirect).expect("the redirect is a URL");
    assert!(
        target.as_str().starts_with(REDIRECT),
        "the sign-in redirects to the client's callback: {target}"
    );
    assert_eq!(param(&target, "state").as_deref(), Some("xyz"));
    param(&target, "code").expect("the redirect carries a code")
}

/// A session cookie never satisfies `max_age=0`, however fresh it is. A positive `max_age` is
/// compared with the exact age, and a request without `max_age` is unchanged.
async fn max_age_is_strict_for_existing_sessions(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (fresh, _passkey) = register_admin_with_passkey(&server, "alice").await;

    // A session from moments ago must not skip max_age=0.
    let path = cli_path_with(&[("max_age", "0")]);
    let target = authorize_target(&server, &fresh, &path).await;
    assert_eq!(
        target.path(),
        "/signin",
        "a fresh session skipped max_age=0"
    );
    assert_eq!(param(&target, "return_to").as_deref(), Some(path.as_str()));
    assert!(param(&target, "code").is_none());

    // Two seconds is over max_age=1 and well within max_age=30. The wide positive limit keeps the
    // check clear of scheduling delay; the exact boundaries are covered by the unit tests.
    let aged = session_client_at(&server, now() - Duration::seconds(2)).await;
    let target = authorize_target(&server, &aged, &cli_path_with(&[("max_age", "1")])).await;
    assert_eq!(
        target.path(),
        "/signin",
        "a session two seconds old is over max_age=1"
    );
    let target = authorize_target(&server, &aged, &cli_path_with(&[("max_age", "30")])).await;
    assert!(
        param(&target, "code").is_some(),
        "a session two seconds old is within max_age=30"
    );

    // Three days old, with no limit: the session still authorizes.
    let (stale, _started) = old_session_client(&server).await;
    let target = authorize_target(&server, &stale, &cli_path_with(&[])).await;
    assert!(
        param(&target, "code").is_some(),
        "without max_age there is no age check"
    );
}

/// A stale session goes to sign-in, and the passkey sign-in completes the same request. The
/// sign-in's redirect is the client's callback with a code, for `max_age=0` as for a positive limit.
async fn signin_completes_the_request_it_was_started_for(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_fresh, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    let (stale, started) = old_session_client(&server).await;

    for max_age in ["0", "3600"] {
        let path = cli_path_with(&[("max_age", max_age)]);
        let target = authorize_target(&server, &stale, &path).await;
        assert_eq!(target.path(), "/signin", "max_age={max_age}");
        assert_eq!(param(&target, "return_to").as_deref(), Some(path.as_str()));

        let before = now();
        let (_signed_in, redirect) = signin_with_return_to(&server, &mut passkey, &path).await;
        let code = callback_code(&server, &redirect);
        let issued = redeem(&server, &code, VERIFIER).await;
        assert_eq!(
            issued.status,
            StatusCode::OK,
            "max_age={max_age}: {}",
            issued.body
        );
        let claims =
            verified_id_claims(&server, issued.body["id_token"].as_str().expect("ID token")).await;
        let auth_time = claims["auth_time"]
            .as_i64()
            .expect("auth_time is an integer");
        assert!(
            auth_time >= before.unix_timestamp() && auth_time > started.unix_timestamp(),
            "max_age={max_age}: the ID token reports the new sign-in: {auth_time}"
        );
    }
}

/// The continuation does not depend on the browser returning promptly. A code from a sign-in that
/// finished one and a half seconds earlier still redeems.
async fn delayed_continuation_still_authorizes(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_fresh, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    let path = cli_path_with(&[("max_age", "0")]);
    let (_client, redirect) = signin_with_return_to(&server, &mut passkey, &path).await;

    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let code = callback_code(&server, &redirect);
    let issued = redeem(&server, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
}

/// A finished sign-in ceremony cannot finish again. The session cookie a sign-in sets does not satisfy
/// `max_age=0` on its own. The code redeems once.
async fn continuation_proof_cannot_be_replayed(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_fresh, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    let path = cli_path_with(&[("max_age", "0")]);
    let (signed_in, redirect) = signin_with_return_to(&server, &mut passkey, &path).await;
    let code = callback_code(&server, &redirect);

    let anonymous = plain_client();
    let (status, started) = post_json(
        &anonymous,
        &server,
        "/signin/passkey/start",
        json!({"return_to": path}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let credential = passkey.sign_in(&server.base, &started["options"], UserHandle::Owner);
    let finish = json!({"ceremony_id": started["ceremony_id"], "credential": credential});
    let (status, first) = post_json(
        &anonymous,
        &server,
        "/signin/passkey/finish",
        finish.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    callback_code(&server, first["redirect"].as_str().expect("a redirect"));

    let (status, replayed) = post_json(&anonymous, &server, "/signin/passkey/finish", finish).await;
    assert!(
        !status.is_success(),
        "a finished ceremony finished again: {replayed}"
    );
    assert!(
        replayed.get("redirect").is_none(),
        "a second redirect: {replayed}"
    );

    let target = authorize_target(&server, &signed_in, &path).await;
    assert_eq!(
        target.path(),
        "/signin",
        "the sign-in cookie alone satisfied max_age=0"
    );

    assert_eq!(
        redeem(&server, &code, VERIFIER).await.status,
        StatusCode::OK
    );
    assert_ne!(
        redeem(&server, &code, VERIFIER).await.status,
        StatusCode::OK
    );
}

/// A return path that client validation refuses is not continued. The sign-in goes back to the path,
/// which then shows the usual error, and no code is issued.
async fn unregistered_return_is_not_continued(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_fresh, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    let path = authorize_path(&[
        ("response_type", "code"),
        ("client_id", "no-such-client"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let (_client, redirect) = signin_with_return_to(&server, &mut passkey, &path).await;
    assert_eq!(
        redirect, path,
        "a request that fails client validation is not continued"
    );
}

/// A sign-in whose continued authorization request fails on the server is a 500 from the finish
/// request, with no redirect. The client row here cannot be read, which is the lookup failure the
/// continuation reports. The browser must not be sent back to `/authorize`, where `max_age=0` asks
/// for another sign-in.
async fn signin_continuation_server_failure_is_a_500(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_fresh, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    register_client(
        &server,
        ClientRow {
            id_token_signed_response_alg: "ES256".to_owned(),
            redirect_uris_json: "not json".to_owned(),
            ..public_client(
                "broken-redirects",
                r#"["authorization_code"]"#,
                r#"["openid"]"#,
            )
        },
    )
    .await;
    let path = authorize_path(&[
        ("response_type", "code"),
        ("client_id", "broken-redirects"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
        ("max_age", "0"),
    ]);
    let (_client, status, finished) =
        signin_attempt(&server, &mut passkey, &path, UserHandle::Owner).await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "a server failure is not a redirect: {finished}"
    );
    assert!(
        finished.get("redirect").is_none(),
        "no redirect follows a server failure: {finished}"
    );
}

/// `prompt=none` never shows a sign-in page: a missing session, a stale one, or a fresh one that
/// `max_age=0` refuses all answer `login_required` at the client's redirect URI, with `state`. A
/// fresh session without the limit still authorizes.
async fn prompt_none_reports_login_required(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (fresh, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let (stale, _started) = old_session_client(&server).await;
    let anonymous = plain_client();

    for (client, extra) in [
        (&anonymous, vec![("prompt", "none")]),
        (&stale, vec![("prompt", "none"), ("max_age", "3600")]),
        (&fresh, vec![("prompt", "none"), ("max_age", "0")]),
    ] {
        let target = authorize_target(&server, client, &cli_path_with(&extra)).await;
        assert!(
            target.as_str().starts_with(REDIRECT),
            "error goes to the client: {target}"
        );
        assert_eq!(
            param(&target, "error").as_deref(),
            Some("login_required"),
            "{extra:?}"
        );
        assert_eq!(param(&target, "state").as_deref(), Some("xyz"));
        assert!(param(&target, "code").is_none());
    }

    let target = authorize_target(&server, &fresh, &cli_path_with(&[("prompt", "none")])).await;
    assert!(
        param(&target, "code").is_some(),
        "a fresh session authorizes with prompt=none"
    );
}

/// `max_age` must be a non-negative integer and may appear once. `prompt=none` cannot be combined
/// with another value. Each mistake is `invalid_request` at the client, with `state`.
async fn max_age_and_prompt_values_are_validated(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (fresh, _passkey) = register_admin_with_passkey(&server, "alice").await;

    let bad: [Vec<(&str, &str)>; 5] = [
        vec![("max_age", "-1")],
        vec![("max_age", "soon")],
        vec![("max_age", "")],
        vec![("max_age", "60"), ("max_age", "3600")],
        vec![("prompt", "none login")],
    ];
    for extra in &bad {
        let target = authorize_target(&server, &fresh, &cli_path_with(extra)).await;
        assert_eq!(
            param(&target, "error").as_deref(),
            Some("invalid_request"),
            "{extra:?}"
        );
        assert_eq!(param(&target, "state").as_deref(), Some("xyz"));
    }
}

/// The sign-in finish response sets a cookie and names a redirect that may carry an authorization
/// code, so no cache may store it. The check runs on the real finish request, for both a continued
/// authorization request and a plain return path.
async fn signin_finish_response_is_not_cacheable(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_fresh, passkey) = register_admin_with_passkey(&server, "alice").await;
    let anonymous = plain_client();
    let continued = cli_path_with(&[("max_age", "0")]);

    for (return_to, continues) in [(continued.as_str(), true), ("/", false)] {
        let (status, started) = post_json(
            &anonymous,
            &server,
            "/signin/passkey/start",
            json!({"return_to": return_to}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{started}");
        let credential = passkey.sign_in(&server.base, &started["options"], UserHandle::Owner);
        let response = anonymous
            .post(
                server
                    .base
                    .join("/signin/passkey/finish")
                    .expect("finish path"),
            )
            .json(&json!({"ceremony_id": started["ceremony_id"], "credential": credential}))
            .send()
            .await
            .expect("send the finish request");
        assert_eq!(response.status(), StatusCode::OK, "{return_to}");
        assert_eq!(
            header_text(&response, CACHE_CONTROL).as_deref(),
            Some("no-store"),
            "{return_to}: the finish response must not be cached"
        );
        assert!(
            header_text(&response, reqwest::header::SET_COOKIE).is_some(),
            "{return_to}: the finish response sets the session cookie"
        );
        let body = response
            .json::<Value>()
            .await
            .expect("the finish body is JSON");
        let redirect = body["redirect"].as_str().expect("a redirect");
        if continues {
            callback_code(&server, redirect);
        } else {
            assert_eq!(redirect, "/", "a plain return path is followed as it is");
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
    confidential_code_without_pkce_refuses_a_verifier,
    session_linked_tokens_carry_the_session_id,
    refresh_keeps_the_session_id,
    revoking_one_session_ends_only_its_bearer,
    an_access_token_naming_no_live_session_is_refused,
    id_token_auth_time_is_session_time,
    discovery_matches_issuer,
    discovery_adds_only_the_device_metadata,
    auth_code_pkce_flow,
    code_reuse_and_bad_verifier,
    public_client_requires_pkce,
    unauthenticated_authorize_redirects_to_signin,
    unknown_client_and_bad_redirect_get_html_errors,
    refresh_rotates,
    refresh_replay_revokes_only_its_own_sign_in,
    confidential_client_authenticates_with_its_secret,
    admin_scope_is_dropped_for_non_admins,
    userinfo_requires_an_access_token,
    wrong_client_or_redirect_spends_nothing,
    refresh_from_another_client_does_not_rotate,
    authorize_repeats_and_partial_pkce_are_checked,
    authorize_store_failure_redirects_as_server_error,
    token_server_failure_is_a_json_500,
    openid_only_omits_profile_and_groups,
    refresh_without_profile_does_not_widen,
    scoped_user_claims_and_access_fields,
    confidential_client_partial_pkce_is_refused,
    max_age_is_strict_for_existing_sessions,
    signin_completes_the_request_it_was_started_for,
    delayed_continuation_still_authorizes,
    continuation_proof_cannot_be_replayed,
    unregistered_return_is_not_continued,
    signin_continuation_server_failure_is_a_500,
    prompt_none_reports_login_required,
    max_age_and_prompt_values_are_validated,
    signin_finish_response_is_not_cacheable,
    malformed_grants_refuse_code_issue_locally,
    removed_redirect_refuses_redemption_and_keeps_the_code,
    removed_scope_refuses_redemption_and_refresh,
    removed_grant_refuses_redemption_refresh_and_issue,
    deleted_client_refuses_its_codes_and_tokens_only,
    rotated_secret_refuses_the_old_secret_and_keeps_its_sources,
    loopback_registration_roundtrips_any_port,
    family_revocation_from_a_rotated_token_ends_its_live_access,
    family_revocation_from_the_live_token_ends_its_access,
    unrelated_family_survives_a_family_revocation,
    a_jti_revocation_ends_one_access_token_only,
    a_legacy_access_token_is_revoked_by_its_jti_only,
    the_grant_claim_names_the_family_without_exposing_it,
    a_malformed_grant_claim_is_refused_at_userinfo,
    revocation_endpoint_is_advertised,
    revoke_of_a_rotated_refresh_token_ends_its_family,
    revoke_of_the_live_refresh_token_ends_its_family,
    revoke_leaves_an_unrelated_family_working,
    revoke_of_an_access_token_ends_only_that_token,
    revoke_of_a_legacy_access_token_is_by_its_jti_only,
    a_token_of_another_client_changes_nothing,
    revoke_authenticates_a_confidential_client_by_basic_or_form,
    revoke_refuses_a_stale_or_unknown_client_secret,
    revoke_works_after_the_grant_is_removed,
    revoke_hints_are_advisory_in_both_orders,
    revoke_answers_uniformly_for_unknown_forged_and_ended_tokens,
    revoke_refuses_malformed_and_oversize_bodies,
    revoke_is_post_only,
    revoke_request_purges_an_expired_tombstone,
    revoke_authenticates_before_it_checks_the_request,
    a_malformed_grant_revokes_nothing_else,
);

// ---- issue #16 stage 2: `sid` on tokens and explicit session revocation at the bearer ----------------

/// The subject of verified token claims, as a user ID.
fn subject_of(claims: &Value) -> UserId {
    UserId(
        Uuid::parse_str(claims["sub"].as_str().expect("the token names its subject"))
            .expect("sub is a UUID"),
    )
}

/// The access token of a redemption, verified, with its claims.
async fn access_claims_of(server: &TestServer, body: &Value) -> Value {
    verified_id_claims(
        server,
        body["access_token"].as_str().expect("an access token"),
    )
    .await
}

/// The public IDs of the user's live (listed) sessions.
async fn listed_session_ids(server: &TestServer, user: &UserId) -> Vec<Uuid> {
    server
        .app_state
        .store
        .list_sessions(&server.app_state.tenant.id, user, None)
        .await
        .expect("list sessions")
        .into_iter()
        .map(|session| session.public_id)
        .collect()
}

async fn session_linked_tokens_carry_the_session_id(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let code = authorize_code(&server, &admin, VERIFIER).await;
    let issued = redeem(&server, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let access = access_claims_of(&server, &issued.body).await;
    let id = verified_id_claims(
        &server,
        issued.body["id_token"].as_str().expect("an ID token"),
    )
    .await;
    let sid = access["sid"]
        .as_str()
        .expect("the access token names its session")
        .to_owned();
    assert_eq!(
        id["sid"].as_str(),
        Some(sid.as_str()),
        "the ID token names the same session"
    );
    let sid = Uuid::parse_str(&sid).expect("sid is a UUID");
    assert!(
        listed_session_ids(&server, &subject_of(&access))
            .await
            .contains(&sid),
        "sid is a live session of the subject"
    );
}

async fn refresh_keeps_the_session_id(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let code = authorize_code(&server, &admin, VERIFIER).await;
    let issued = redeem(&server, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let first = access_claims_of(&server, &issued.body).await;
    let original = issued.body["refresh_token"]
        .as_str()
        .expect("refresh token")
        .to_owned();
    let rotated = post_form(
        &server,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", original.as_str()),
            ("client_id", CLI_CLIENT_ID),
        ],
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    let next = access_claims_of(&server, &rotated.body).await;
    assert!(
        first["sid"].is_string(),
        "the first access token names its session"
    );
    assert_eq!(
        next["sid"], first["sid"],
        "a refreshed access token stays in the same session"
    );
}

/// Two sessions of one user, each with its own grant. Revoking one session ends its access token at
/// `/userinfo` while the other session's token keeps working.
async fn revoking_one_session_ends_only_its_bearer(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (first, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    let second = signin(&server, &mut passkey).await;
    let issued_a = redeem(
        &server,
        &authorize_code(&server, &first, VERIFIER).await,
        VERIFIER,
    )
    .await;
    let issued_b = redeem(
        &server,
        &authorize_code(&server, &second, VERIFIER).await,
        VERIFIER,
    )
    .await;
    assert_eq!(issued_a.status, StatusCode::OK, "{}", issued_a.body);
    assert_eq!(issued_b.status, StatusCode::OK, "{}", issued_b.body);
    let claims_a = access_claims_of(&server, &issued_a.body).await;
    let claims_b = access_claims_of(&server, &issued_b.body).await;
    assert_ne!(
        claims_a["sid"], claims_b["sid"],
        "each sign-in has its own session"
    );
    let bearer_a = format!(
        "Bearer {}",
        issued_a.body["access_token"].as_str().expect("token")
    );
    let bearer_b = format!(
        "Bearer {}",
        issued_b.body["access_token"].as_str().expect("token")
    );
    assert_eq!(
        userinfo(&server, Some(&bearer_a)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        userinfo(&server, Some(&bearer_b)).await.status,
        StatusCode::OK
    );

    let alice = subject_of(&claims_a);
    let sid_a = Uuid::parse_str(claims_a["sid"].as_str().expect("sid")).expect("UUID");
    let authority = AdminAuthority {
        admin: alice.clone(),
        access_generation: 0,
        session: None,
        access: None,
    };
    let audit = AuditEvent {
        actor: Some(alice.clone()),
        action: "session.revoke".to_owned(),
        detail: json!({}),
    };
    server
        .app_state
        .store
        .revoke_session_audited(
            &server.app_state.tenant.id,
            &alice,
            sid_a,
            SessionActor::Admin(&authority),
            audit,
        )
        .await
        .expect("revoke the first session");

    let revoked = userinfo(&server, Some(&bearer_a)).await;
    assert_eq!(revoked.status, StatusCode::UNAUTHORIZED, "{}", revoked.body);
    assert_eq!(revoked.body["error"], "invalid_token");
    assert_eq!(
        userinfo(&server, Some(&bearer_b)).await.status,
        StatusCode::OK,
        "the other session survives"
    );
}

/// An access token whose `sid` names no live session of its subject is refused, even when its signature,
/// subject and generation are good. An ID token is refused as an access token.
async fn an_access_token_naming_no_live_session_is_refused(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let issued = redeem(
        &server,
        &authorize_code(&server, &admin, VERIFIER).await,
        VERIFIER,
    )
    .await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let mut forged = access_claims_of(&server, &issued.body).await;
    forged["sid"] = json!(Uuid::new_v4().to_string());
    let token = server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(&forged)
        .expect("the test signs with the server key");
    let refused = userinfo(&server, Some(&format!("Bearer {token}"))).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    assert_eq!(refused.body["error"], "invalid_token");

    let id_token = issued.body["id_token"].as_str().expect("an ID token");
    let as_access = userinfo(&server, Some(&format!("Bearer {id_token}"))).await;
    assert_eq!(
        as_access.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        as_access.body
    );
}

// ---- issue #16 RFC 7009: access and family revocation checked at the bearer -------------------------

/// The credential check of the public CLI client, which has no secret to refuse.
fn public_cli_check() -> ClientCredentialCheck<'static> {
    ClientCredentialCheck {
        client_id: CLI_CLIENT_ID,
        secret_hash: None,
    }
}

/// Ends the refresh family of `refresh` in the store, as the revocation endpoint will for the CLI client.
async fn revoke_family(server: &TestServer, refresh: &str) -> Revocation {
    server
        .app_state
        .store
        .revoke_refresh_family(
            &server.app_state.tenant.id,
            public_cli_check(),
            &SecretHash::of(refresh),
        )
        .await
        .expect("revoke the family")
}

/// Revokes the access token whose verified claims are `claims`, by its JTI alone.
async fn revoke_access(server: &TestServer, claims: &Value) -> Revocation {
    let expires_at =
        OffsetDateTime::from_unix_timestamp(claims["exp"].as_i64().expect("exp is a number"))
            .expect("exp is a time");
    server
        .app_state
        .store
        .revoke_access_token(
            &server.app_state.tenant.id,
            &subject_of(claims),
            public_cli_check(),
            claims["jti"].as_str().expect("jti is a string"),
            expires_at,
        )
        .await
        .expect("revoke the access token")
}

fn access_token_of(body: &Value) -> String {
    body["access_token"]
        .as_str()
        .expect("an access token")
        .to_owned()
}

fn refresh_token_of(body: &Value) -> String {
    body["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned()
}

fn bearer_of(token: &str) -> String {
    format!("Bearer {token}")
}

/// Asserts that userinfo refuses an access token as an invalid token. The body names no reason.
fn assert_access_refused(reply: &Reply, what: &str) {
    assert_eq!(
        reply.status,
        StatusCode::UNAUTHORIZED,
        "{what}: {}",
        reply.body
    );
    assert_eq!(reply.body["error"], "invalid_token", "{what}");
}

/// One sign-in of `session` with the CLI scope, redeemed for its token response.
async fn sign_in_tokens(server: &TestServer, session: &reqwest::Client) -> Value {
    let issued = redeem(
        server,
        &authorize_code(server, session, VERIFIER).await,
        VERIFIER,
    )
    .await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    issued.body
}

/// Rotating a refresh token ends its family's current access only through the family. Here the presented
/// token is the rotated one, so the live successor and every access token of the family end together.
async fn family_revocation_from_a_rotated_token_ends_its_live_access(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = sign_in_tokens(&server, &admin).await;
    let rotated = refresh_as(&server, CLI_CLIENT_ID, None, &refresh_token_of(&first)).await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    let first_access = access_token_of(&first);
    let live_access = access_token_of(&rotated.body);
    let live_refresh = refresh_token_of(&rotated.body);
    for token in [&first_access, &live_access] {
        assert_eq!(
            userinfo(&server, Some(&bearer_of(token))).await.status,
            StatusCode::OK,
            "before the revocation"
        );
    }

    assert_eq!(
        revoke_family(&server, &refresh_token_of(&first)).await,
        Revocation::Revoked
    );
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&first_access))).await,
        "the rotated token's access",
    );
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&live_access))).await,
        "the live successor's access",
    );
    let reused = refresh_as(&server, CLI_CLIENT_ID, None, &live_refresh).await;
    assert_eq!(reused.status, StatusCode::BAD_REQUEST, "{}", reused.body);
    assert_eq!(reused.body["error"], "invalid_grant");
}

/// A family ended through its current token ends that token's access too.
async fn family_revocation_from_the_live_token_ends_its_access(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = sign_in_tokens(&server, &admin).await;
    let rotated = refresh_as(&server, CLI_CLIENT_ID, None, &refresh_token_of(&first)).await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    let live_access = access_token_of(&rotated.body);

    assert_eq!(
        revoke_family(&server, &refresh_token_of(&rotated.body)).await,
        Revocation::Revoked
    );
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&live_access))).await,
        "the live token's access",
    );
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&access_token_of(&first)))).await,
        "the earlier token's access",
    );
}

/// Ending one family leaves another sign-in of the same user working: its access and its refresh token.
async fn unrelated_family_survives_a_family_revocation(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (first, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    let ended = sign_in_tokens(&server, &first).await;
    let second = signin(&server, &mut passkey).await;
    let kept = sign_in_tokens(&server, &second).await;

    assert_eq!(
        revoke_family(&server, &refresh_token_of(&ended)).await,
        Revocation::Revoked
    );
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&access_token_of(&ended)))).await,
        "the ended family",
    );
    let kept_access = userinfo(&server, Some(&bearer_of(&access_token_of(&kept)))).await;
    assert_eq!(kept_access.status, StatusCode::OK, "{}", kept_access.body);
    let rotated = refresh_as(&server, CLI_CLIENT_ID, None, &refresh_token_of(&kept)).await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
}

/// A JTI revocation ends one access token. Its family, and the successor token of that family, keep working.
async fn a_jti_revocation_ends_one_access_token_only(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = sign_in_tokens(&server, &admin).await;
    let rotated = refresh_as(&server, CLI_CLIENT_ID, None, &refresh_token_of(&first)).await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    let first_claims = access_claims_of(&server, &first).await;

    assert_eq!(
        revoke_access(&server, &first_claims).await,
        Revocation::Revoked
    );
    assert_eq!(
        revoke_access(&server, &first_claims).await,
        Revocation::Unchanged,
        "a second revocation of the same JTI changes nothing"
    );
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&access_token_of(&first)))).await,
        "the revoked JTI",
    );
    let successor = userinfo(&server, Some(&bearer_of(&access_token_of(&rotated.body)))).await;
    assert_eq!(successor.status, StatusCode::OK, "{}", successor.body);
    let next = refresh_as(
        &server,
        CLI_CLIENT_ID,
        None,
        &refresh_token_of(&rotated.body),
    )
    .await;
    assert_eq!(next.status, StatusCode::OK, "{}", next.body);
}

/// An access token with no `grant` claim, as before this stage, is revoked by its verified JTI and by nothing
/// else: a family revocation does not reach it, and it ends at its expiry.
async fn a_legacy_access_token_is_revoked_by_its_jti_only(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let issued = sign_in_tokens(&server, &admin).await;
    let mut legacy = access_claims_of(&server, &issued).await;
    legacy
        .as_object_mut()
        .expect("the claims are an object")
        .remove("grant");
    let legacy_token = server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(&legacy)
        .expect("sign a legacy token");
    let bearer = bearer_of(&legacy_token);
    assert_eq!(
        userinfo(&server, Some(&bearer)).await.status,
        StatusCode::OK,
        "a legacy token works before any revocation"
    );

    assert_eq!(
        revoke_family(&server, &refresh_token_of(&issued)).await,
        Revocation::Revoked
    );
    assert_eq!(
        userinfo(&server, Some(&bearer)).await.status,
        StatusCode::OK,
        "a family revocation does not reach a token with no grant claim"
    );

    assert_eq!(revoke_access(&server, &legacy).await, Revocation::Revoked);
    assert_access_refused(
        &userinfo(&server, Some(&bearer)).await,
        "the legacy token after its JTI is revoked",
    );
}

/// The `grant` claim is the public reference of the family. It is stable across rotation, it never shows the
/// internal family ID or the refresh token, and it is absent without `offline_access`.
async fn the_grant_claim_names_the_family_without_exposing_it(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = sign_in_tokens(&server, &admin).await;
    let refresh = refresh_token_of(&first);
    let row = server
        .app_state
        .store
        .peek_refresh_token(&server.app_state.tenant.id, &SecretHash::of(&refresh))
        .await
        .expect("peek the refresh token")
        .expect("the refresh token is current");
    let first_access = access_token_of(&first);
    let claims = access_claims_of(&server, &first).await;
    assert_eq!(
        claims["grant"].as_str(),
        Some(grant_ref(&row.family_id).as_str()),
        "the grant claim is the public reference of the family"
    );
    assert!(
        !first_access.contains(&row.family_id),
        "the internal family ID is never in an access token"
    );
    assert!(
        !first_access.contains(&refresh),
        "the refresh token is never in an access token"
    );

    let rotated = refresh_as(&server, CLI_CLIENT_ID, None, &refresh).await;
    assert_eq!(rotated.status, StatusCode::OK, "{}", rotated.body);
    let next = access_claims_of(&server, &rotated.body).await;
    assert_eq!(
        next["grant"], claims["grant"],
        "rotation keeps the grant reference"
    );

    let challenge = challenge_for(VERIFIER);
    let path = authorize_path(&[
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", "openid profile"),
        ("state", "xyz"),
        ("nonce", "n-0S6"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]);
    let response = admin
        .get(server.base.join(&path).expect("authorize path"))
        .send()
        .await
        .expect("send /authorize");
    let target = location(&response, &server.base);
    let code = param(&target, "code").expect("the redirect carries a code");
    let without = redeem(&server, &code, VERIFIER).await;
    assert_eq!(without.status, StatusCode::OK, "{}", without.body);
    assert!(
        without.body.get("refresh_token").is_none(),
        "no refresh token without offline_access"
    );
    let no_grant = access_claims_of(&server, &without.body).await;
    assert!(
        no_grant.get("grant").is_none(),
        "no grant claim without a refresh family"
    );
}

/// A verified access token whose `grant` is not a well-formed reference is refused. A well-formed reference that
/// names no family revokes nothing.
async fn a_malformed_grant_claim_is_refused_at_userinfo(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let issued = sign_in_tokens(&server, &admin).await;
    let mut claims = access_claims_of(&server, &issued).await;
    claims["grant"] = json!("not-a-grant-reference");
    let malformed = server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(&claims)
        .expect("sign the test token");
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&malformed))).await,
        "a malformed grant claim",
    );

    claims["grant"] = json!("a".repeat(64));
    let unknown = server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(&claims)
        .expect("sign the test token");
    let accepted = userinfo(&server, Some(&bearer_of(&unknown))).await;
    assert_eq!(
        accepted.status,
        StatusCode::OK,
        "a well-formed reference that names no family revokes nothing: {}",
        accepted.body
    );
}

// ---- issue #16 RFC 7009: the revocation endpoint, POST /revoke ----------------------------------------

/// One raw answer of the revocation endpoint: the status, the headers the checks read, and the body
/// text exactly as it was sent.
struct Raw {
    status: StatusCode,
    cache_control: Option<String>,
    www_authenticate: Option<String>,
    allow: Option<String>,
    text: String,
}

impl Raw {
    /// The body parsed as JSON, or `Null` when it is empty or is not JSON.
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }
}

async fn raw(response: reqwest::Response) -> Raw {
    Raw {
        status: response.status(),
        cache_control: header_text(&response, CACHE_CONTROL),
        www_authenticate: header_text(&response, WWW_AUTHENTICATE),
        allow: header_text(&response, reqwest::header::ALLOW),
        text: response.text().await.expect("read the body"),
    }
}

/// Posts a form to `/revoke`, with an `Authorization` value when one is given.
async fn revoke(server: &TestServer, authorization: Option<&str>, form: &[(&str, &str)]) -> Raw {
    let mut request = plain_client()
        .post(server.base.join("/revoke").expect("revoke path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(encode_pairs(form));
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    raw(request.send().await.expect("send the revocation")).await
}

/// Sends a raw body to `/revoke` with the given `Content-Type`, or none.
async fn revoke_body(server: &TestServer, content_type: Option<&str>, body: String) -> Raw {
    let mut request = plain_client()
        .post(server.base.join("/revoke").expect("revoke path"))
        .body(body);
    if let Some(value) = content_type {
        request = request.header(CONTENT_TYPE, value);
    }
    raw(request.send().await.expect("send the revocation")).await
}

/// The uniform success: 200, an empty body, and no store. Every token outcome that is not a refusal
/// has this answer, whether the token was ended, unknown, forged, expired or another client's.
fn assert_uniform_success(answer: &Raw, what: &str) {
    assert_eq!(answer.status, StatusCode::OK, "{what}: unexpected status");
    assert!(answer.text.is_empty(), "{what}: the 200 body is empty");
    assert_eq!(answer.cache_control.as_deref(), Some("no-store"), "{what}");
}

/// An error answer: its status, its OAuth error code, and no store.
fn assert_refusal(answer: &Raw, status: StatusCode, code: &str, what: &str) {
    assert_eq!(answer.status, status, "{what}: unexpected status");
    assert_eq!(answer.cache_control.as_deref(), Some("no-store"), "{what}");
    assert_eq!(
        answer.json()["error"],
        code,
        "{what}: unexpected OAuth error"
    );
}

/// Asserts that a refresh with `token` is refused as an invalid grant.
async fn assert_refresh_refused(
    server: &TestServer,
    client_id: &str,
    basic: Option<&str>,
    token: &str,
    what: &str,
) {
    let refused = refresh_as(server, client_id, basic, token).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{what}: unexpected status"
    );
    assert_eq!(refused.body["error"], "invalid_grant", "{what}");
}

/// A confidential client with the secret `secret`, which may use both grants and offline access.
async fn register_vault(server: &TestServer, secret: &str) {
    register_client(
        server,
        confidential_app(
            "vault",
            secret,
            APP_REDIRECT,
            BOTH_GRANTS,
            r#"["openid","offline_access"]"#,
        ),
    )
    .await;
}

/// One sign-in of `session` as the vault client with offline access, redeemed for its token response.
async fn vault_tokens(server: &TestServer, session: &reqwest::Client, secret: &str) -> Value {
    let code = code_without_pkce(
        server,
        session,
        "vault",
        APP_REDIRECT,
        "openid offline_access",
    )
    .await;
    let issued = post_form(
        server,
        "/token",
        Some(&basic("vault", secret)),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", APP_REDIRECT),
        ],
    )
    .await;
    assert_eq!(issued.status, StatusCode::OK, "unexpected status");
    issued.body
}

/// The same JWT with its JTI replaced in the payload and the original signature kept, so it is a forgery.
fn with_tampered_jti(token: &str, jti: &str) -> String {
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    let payload = URL_SAFE_NO_PAD
        .decode(&parts[1])
        .expect("the payload is base64url");
    let mut claims: Value = serde_json::from_slice(&payload).expect("the payload is JSON");
    claims["jti"] = json!(jti);
    parts[1] = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("serialize the claims"));
    parts.join(".")
}

/// A rotated refresh token names its family: presenting it ends the live successor and every access token of the family.
async fn revoke_of_a_rotated_refresh_token_ends_its_family(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = sign_in_tokens(&server, &admin).await;
    let rotated = refresh_as(&server, CLI_CLIENT_ID, None, &refresh_token_of(&first)).await;
    assert_eq!(rotated.status, StatusCode::OK, "unexpected status");
    let live_access = access_token_of(&rotated.body);
    let live_refresh = refresh_token_of(&rotated.body);
    let rotated_away = refresh_token_of(&first);

    let answer = revoke(
        &server,
        None,
        &[("client_id", CLI_CLIENT_ID), ("token", &rotated_away)],
    )
    .await;
    assert_uniform_success(&answer, "a rotated refresh token");
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&live_access))).await,
        "the live successor's access",
    );
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&access_token_of(&first)))).await,
        "the earlier access",
    );
    assert_refresh_refused(
        &server,
        CLI_CLIENT_ID,
        None,
        &live_refresh,
        "the live successor refresh",
    )
    .await;
}

/// The live refresh token names its family too: presenting it ends the family the same way.
async fn revoke_of_the_live_refresh_token_ends_its_family(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = sign_in_tokens(&server, &admin).await;
    let rotated = refresh_as(&server, CLI_CLIENT_ID, None, &refresh_token_of(&first)).await;
    assert_eq!(rotated.status, StatusCode::OK, "unexpected status");
    let live_refresh = refresh_token_of(&rotated.body);

    let answer = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", &live_refresh),
            ("token_type_hint", "refresh_token"),
        ],
    )
    .await;
    assert_uniform_success(&answer, "the live refresh token");
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&access_token_of(&rotated.body)))).await,
        "the live access",
    );
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&access_token_of(&first)))).await,
        "the earlier access",
    );
    assert_refresh_refused(
        &server,
        CLI_CLIENT_ID,
        None,
        &live_refresh,
        "the live refresh token",
    )
    .await;
}

/// Ending one family through `/revoke` leaves another sign-in of the same user working.
async fn revoke_leaves_an_unrelated_family_working(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (first, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    let ended = sign_in_tokens(&server, &first).await;
    let second = signin(&server, &mut passkey).await;
    let kept = sign_in_tokens(&server, &second).await;

    let answer = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", &refresh_token_of(&ended)),
        ],
    )
    .await;
    assert_uniform_success(&answer, "the ended family");
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&access_token_of(&ended)))).await,
        "the ended family",
    );
    let kept_access = userinfo(&server, Some(&bearer_of(&access_token_of(&kept)))).await;
    assert_eq!(kept_access.status, StatusCode::OK, "unexpected status");
    let rotated = refresh_as(&server, CLI_CLIENT_ID, None, &refresh_token_of(&kept)).await;
    assert_eq!(rotated.status, StatusCode::OK, "unexpected status");
}

/// An access token presented with the `access_token` hint ends that one token. Its family keeps working.
async fn revoke_of_an_access_token_ends_only_that_token(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = sign_in_tokens(&server, &admin).await;
    let rotated = refresh_as(&server, CLI_CLIENT_ID, None, &refresh_token_of(&first)).await;
    assert_eq!(rotated.status, StatusCode::OK, "unexpected status");
    let one = access_token_of(&first);

    let answer = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", &one),
            ("token_type_hint", "access_token"),
        ],
    )
    .await;
    assert_uniform_success(&answer, "one access token");
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&one))).await,
        "the revoked access token",
    );
    let live = userinfo(&server, Some(&bearer_of(&access_token_of(&rotated.body)))).await;
    assert_eq!(live.status, StatusCode::OK, "unexpected status");
    assert_refresh_still_works(&server, &refresh_token_of(&rotated.body)).await;
}

/// Asserts that a CLI refresh token still refreshes, so its family was not ended.
async fn assert_refresh_still_works(server: &TestServer, token: &str) {
    let refreshed = refresh_as(server, CLI_CLIENT_ID, None, token).await;
    assert_eq!(refreshed.status, StatusCode::OK, "unexpected status");
}

/// An access token without a `grant` claim (no `offline_access`) is revoked by its JTI alone, and another
/// token of the same user is untouched.
async fn revoke_of_a_legacy_access_token_is_by_its_jti_only(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let code = code_for(&server, &admin, CLI_CLIENT_ID, REDIRECT, "openid", VERIFIER).await;
    let legacy = redeem_as(&server, CLI_CLIENT_ID, REDIRECT, &code, VERIFIER).await;
    assert_eq!(legacy.status, StatusCode::OK, "unexpected status");
    assert!(
        access_claims_of(&server, &legacy.body).await["grant"].is_null(),
        "no offline_access, so no grant claim"
    );
    let kept = sign_in_tokens(&server, &admin).await;

    let answer = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", &access_token_of(&legacy.body)),
        ],
    )
    .await;
    assert_uniform_success(&answer, "a legacy access token");
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&access_token_of(&legacy.body)))).await,
        "the legacy access token",
    );
    let kept_access = userinfo(&server, Some(&bearer_of(&access_token_of(&kept)))).await;
    assert_eq!(kept_access.status, StatusCode::OK, "unexpected status");
}

/// A token that belongs to another client changes nothing, whichever client presents it. The owner keeps working.
async fn a_token_of_another_client_changes_nothing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let cli = sign_in_tokens(&server, &admin).await;
    register_vault(&server, "vault-secret").await;
    let vault = vault_tokens(&server, &admin, "vault-secret").await;

    // The vault presents the CLI's refresh token and access token.
    let by_vault = revoke(
        &server,
        Some(&basic("vault", "vault-secret")),
        &[("token", &refresh_token_of(&cli))],
    )
    .await;
    assert_uniform_success(&by_vault, "the vault presents the CLI refresh token");
    let by_vault = revoke(
        &server,
        Some(&basic("vault", "vault-secret")),
        &[("token", &access_token_of(&cli))],
    )
    .await;
    assert_uniform_success(&by_vault, "the vault presents the CLI access token");
    let cli_access = userinfo(&server, Some(&bearer_of(&access_token_of(&cli)))).await;
    assert_eq!(cli_access.status, StatusCode::OK, "unexpected status");
    assert_refresh_still_works(&server, &refresh_token_of(&cli)).await;

    // The CLI presents the vault's access token, with its own client ID and no secret.
    let by_cli = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", &access_token_of(&vault)),
        ],
    )
    .await;
    assert_uniform_success(&by_cli, "the CLI presents the vault access token");
    let vault_access = userinfo(&server, Some(&bearer_of(&access_token_of(&vault)))).await;
    assert_eq!(vault_access.status, StatusCode::OK, "unexpected status");
}

/// A confidential client authenticates with its secret by HTTP Basic or in the form. Both at once is refused.
async fn revoke_authenticates_a_confidential_client_by_basic_or_form(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_vault(&server, "vault-secret").await;

    let by_basic = vault_tokens(&server, &admin, "vault-secret").await;
    let answer = revoke(
        &server,
        Some(&basic("vault", "vault-secret")),
        &[("token", &refresh_token_of(&by_basic))],
    )
    .await;
    assert_uniform_success(&answer, "client_secret_basic");
    assert_refresh_refused(
        &server,
        "vault",
        Some(&basic("vault", "vault-secret")),
        &refresh_token_of(&by_basic),
        "the family ended by Basic",
    )
    .await;

    let by_form = vault_tokens(&server, &admin, "vault-secret").await;
    let answer = revoke(
        &server,
        None,
        &[
            ("client_id", "vault"),
            ("client_secret", "vault-secret"),
            ("token", &refresh_token_of(&by_form)),
        ],
    )
    .await;
    assert_uniform_success(&answer, "client_secret_post");
    assert_refresh_refused(
        &server,
        "vault",
        Some(&basic("vault", "vault-secret")),
        &refresh_token_of(&by_form),
        "the family ended by the form",
    )
    .await;

    let both = vault_tokens(&server, &admin, "vault-secret").await;
    let answer = revoke(
        &server,
        Some(&basic("vault", "vault-secret")),
        &[
            ("client_secret", "vault-secret"),
            ("token", &refresh_token_of(&both)),
        ],
    )
    .await;
    assert_refusal(
        &answer,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "Basic and a form secret together",
    );
    let untouched = refresh_as(
        &server,
        "vault",
        Some(&basic("vault", "vault-secret")),
        &refresh_token_of(&both),
    )
    .await;
    assert_eq!(untouched.status, StatusCode::OK, "unexpected status");
}

/// A stale secret, an unknown client, and a secret sent by a public client are 401 `invalid_client`, with
/// the Basic challenge only when the request used Basic. Nothing is revoked.
async fn revoke_refuses_a_stale_or_unknown_client_secret(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_vault(&server, "old-secret").await;
    let tokens = vault_tokens(&server, &admin, "old-secret").await;
    let refresh = refresh_token_of(&tokens);
    edit_client(&server, "vault", |row| {
        row.secret_hash = Some(SecretHash::of("new-secret").as_str().to_owned());
    })
    .await;

    let stale_basic = revoke(
        &server,
        Some(&basic("vault", "old-secret")),
        &[("token", &refresh)],
    )
    .await;
    assert_refusal(
        &stale_basic,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "a stale secret by Basic",
    );
    assert_eq!(
        stale_basic.www_authenticate.as_deref(),
        Some("Basic"),
        "a Basic attempt carries the Basic challenge"
    );
    assert!(
        !stale_basic.text.contains(&refresh),
        "the 401 does not echo the token"
    );

    let stale_form = revoke(
        &server,
        None,
        &[
            ("client_id", "vault"),
            ("client_secret", "old-secret"),
            ("token", &refresh),
        ],
    )
    .await;
    assert_refusal(
        &stale_form,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "a stale secret in the form",
    );
    assert!(
        stale_form.www_authenticate.is_none(),
        "a form attempt carries no Basic challenge"
    );

    let unknown = revoke(
        &server,
        None,
        &[
            ("client_id", "nobody"),
            ("client_secret", "old-secret"),
            ("token", &refresh),
        ],
    )
    .await;
    assert_refusal(
        &unknown,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "an unknown client",
    );

    let public_with_secret = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("client_secret", "anything"),
            ("token", &refresh),
        ],
    )
    .await;
    assert_refusal(
        &public_with_secret,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "a secret sent by a public client",
    );

    // Nothing was revoked: the family still refreshes with the current secret.
    let refreshed = refresh_as(
        &server,
        "vault",
        Some(&basic("vault", "new-secret")),
        &refresh,
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "unexpected status");
}

/// The grant can be removed after the token was issued. The client may still revoke, and its family ends.
async fn revoke_works_after_the_grant_is_removed(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_vault(&server, "vault-secret").await;
    let tokens = vault_tokens(&server, &admin, "vault-secret").await;
    edit_client(&server, "vault", |row| {
        row.grant_types_json = json!(["authorization_code"]).to_string();
    })
    .await;

    let answer = revoke(
        &server,
        Some(&basic("vault", "vault-secret")),
        &[("token", &refresh_token_of(&tokens))],
    )
    .await;
    assert_uniform_success(&answer, "a client that lost the refresh grant");
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&access_token_of(&tokens)))).await,
        "the access of the ended family",
    );
    // The token endpoint refuses a client that no longer holds the grant before it looks the token up, so the
    // refresh fails as `unauthorized_client`. That is the refusal, not `invalid_grant`.
    let refreshed = refresh_as(
        &server,
        "vault",
        Some(&basic("vault", "vault-secret")),
        &refresh_token_of(&tokens),
    )
    .await;
    assert_eq!(
        refreshed.status,
        StatusCode::BAD_REQUEST,
        "unexpected status"
    );
    assert_eq!(
        refreshed.body["error"], "unauthorized_client",
        "unexpected OAuth error"
    );
}

/// The hint only sets the search order. A wrong or unknown hint still revokes the token, in either order.
async fn revoke_hints_are_advisory_in_both_orders(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, mut passkey) = register_admin_with_passkey(&server, "alice").await;

    let access_with_refresh_hint = sign_in_tokens(&server, &admin).await;
    let answer = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", &access_token_of(&access_with_refresh_hint)),
            ("token_type_hint", "refresh_token"),
        ],
    )
    .await;
    assert_uniform_success(&answer, "an access token with the refresh hint");
    assert_access_refused(
        &userinfo(
            &server,
            Some(&bearer_of(&access_token_of(&access_with_refresh_hint))),
        )
        .await,
        "the access token with the refresh hint",
    );

    let other_session = signin(&server, &mut passkey).await;
    let refresh_with_access_hint = sign_in_tokens(&server, &other_session).await;
    let answer = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", &refresh_token_of(&refresh_with_access_hint)),
            ("token_type_hint", "access_token"),
        ],
    )
    .await;
    assert_uniform_success(&answer, "a refresh token with the access hint");
    assert_refresh_refused(
        &server,
        CLI_CLIENT_ID,
        None,
        &refresh_token_of(&refresh_with_access_hint),
        "the refresh token with the access hint",
    )
    .await;

    let unknown_hint = sign_in_tokens(&server, &admin).await;
    let answer = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", &access_token_of(&unknown_hint)),
            ("token_type_hint", "id_token"),
        ],
    )
    .await;
    assert_uniform_success(&answer, "an access token with an unknown hint");
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&access_token_of(&unknown_hint)))).await,
        "the access token with an unknown hint",
    );

    let no_hint_session = signin(&server, &mut passkey).await;
    let refresh_no_hint = sign_in_tokens(&server, &no_hint_session).await;
    let answer = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", &refresh_token_of(&refresh_no_hint)),
        ],
    )
    .await;
    assert_uniform_success(&answer, "a refresh token with no hint");
    assert_refresh_refused(
        &server,
        CLI_CLIENT_ID,
        None,
        &refresh_token_of(&refresh_no_hint),
        "the refresh token with no hint",
    )
    .await;
}

/// Unknown, forged, expired, ID, and already ended tokens all get the same 200 and change nothing else.
async fn revoke_answers_uniformly_for_unknown_forged_and_ended_tokens(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = sign_in_tokens(&server, &admin).await;
    let access = access_token_of(&first);

    let unknown = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", "opaque-unknown-value"),
        ],
    )
    .await;
    assert_uniform_success(&unknown, "an unknown token");

    // The payload's JTI is changed under the original signature. It is not an access token, so nothing ends.
    let forged = with_tampered_jti(&access, &Uuid::new_v4().to_string());
    let forged_answer = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", &forged),
            ("token_type_hint", "access_token"),
        ],
    )
    .await;
    assert_uniform_success(&forged_answer, "a forged access token");
    let still = userinfo(&server, Some(&bearer_of(&access))).await;
    assert_eq!(still.status, StatusCode::OK, "unexpected status");

    let mut claims = access_claims_of(&server, &first).await;
    claims["exp"] = json!(now().unix_timestamp() - 60);
    let expired = server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(&claims)
        .expect("sign the expired token");
    let expired_answer = revoke(
        &server,
        None,
        &[("client_id", CLI_CLIENT_ID), ("token", &expired)],
    )
    .await;
    assert_uniform_success(&expired_answer, "an expired access token");
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&expired))).await,
        "the expired access token",
    );

    let id_token = first["id_token"].as_str().expect("an ID token");
    let id_answer = revoke(
        &server,
        None,
        &[("client_id", CLI_CLIENT_ID), ("token", id_token)],
    )
    .await;
    assert_uniform_success(&id_answer, "an ID token");
    let still = userinfo(&server, Some(&bearer_of(&access))).await;
    assert_eq!(still.status, StatusCode::OK, "unexpected status");

    for round in ["first", "second"] {
        let ended = revoke(
            &server,
            None,
            &[("client_id", CLI_CLIENT_ID), ("token", &access)],
        )
        .await;
        assert_uniform_success(
            &ended,
            &format!("{round} revocation of the same access token"),
        );
    }
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&access))).await,
        "the access token after two revocations",
    );
    assert_refresh_still_works(&server, &refresh_token_of(&first)).await;
}

/// Malformed bodies are 400 and oversize bodies are 413. Every answer is `no-store`, and no answer echoes a value.
async fn revoke_refuses_malformed_and_oversize_bodies(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = sign_in_tokens(&server, &admin).await;

    // A public client with no token: the request's own parameter is refused, after the client authenticates.
    let missing = revoke(&server, None, &[("client_id", CLI_CLIENT_ID)]).await;
    assert_refusal(
        &missing,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "no token",
    );

    let empty = revoke(
        &server,
        None,
        &[("client_id", CLI_CLIENT_ID), ("token", "")],
    )
    .await;
    assert_refusal(
        &empty,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "an empty token",
    );

    let duplicated = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", "one"),
            ("token", "two"),
        ],
    )
    .await;
    assert_refusal(
        &duplicated,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a duplicated token",
    );

    let as_json = revoke_body(
        &server,
        Some("application/json"),
        r#"{"token":"x","client_id":"hatid-cli"}"#.to_owned(),
    )
    .await;
    assert_refusal(
        &as_json,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a JSON body",
    );

    let untyped = revoke_body(&server, None, format!("client_id={CLI_CLIENT_ID}&token=x")).await;
    assert_refusal(
        &untyped,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "no content type",
    );

    let oversize = revoke_body(
        &server,
        Some("application/x-www-form-urlencoded"),
        format!("client_id={CLI_CLIENT_ID}&token={}", "a".repeat(20_000)),
    )
    .await;
    assert_refusal(
        &oversize,
        StatusCode::PAYLOAD_TOO_LARGE,
        "invalid_request",
        "an oversize body",
    );

    // Refusing a bad request changes nothing: the token still works, and so does its family.
    let still = userinfo(&server, Some(&bearer_of(&access_token_of(&first)))).await;
    assert_eq!(still.status, StatusCode::OK, "unexpected status");
    assert_refresh_still_works(&server, &refresh_token_of(&first)).await;
}

/// `/revoke` is POST only. A GET is refused with no store, and it ends nothing even with a live token in its query.
async fn revoke_is_post_only(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = sign_in_tokens(&server, &admin).await;
    let access = access_token_of(&first);

    let url = server
        .base
        .join(&format!(
            "/revoke?{}",
            encode_pairs(&[("client_id", CLI_CLIENT_ID), ("token", &access)])
        ))
        .expect("revoke path with a query");
    let get = raw(plain_client().get(url).send().await.expect("send the GET")).await;
    assert_eq!(
        get.status,
        StatusCode::METHOD_NOT_ALLOWED,
        "unexpected status"
    );
    assert_eq!(get.cache_control.as_deref(), Some("no-store"));
    assert_eq!(
        get.allow.as_deref(),
        Some("POST"),
        "a 405 names the accepted method"
    );

    let still = userinfo(&server, Some(&bearer_of(&access))).await;
    assert_eq!(still.status, StatusCode::OK, "unexpected status");
}

/// Discovery names the revocation endpoint and the client authentication methods it accepts.
async fn revocation_endpoint_is_advertised(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let doc: Value = plain_client()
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
        .expect("a discovery document");
    let issuer = server.base.as_str().trim_end_matches('/');
    assert_eq!(
        doc["revocation_endpoint"],
        json!(format!("{issuer}/revoke")),
        "{doc}"
    );
    assert_eq!(
        doc["revocation_endpoint_auth_methods_supported"],
        json!(["none", "client_secret_basic", "client_secret_post"]),
        "{doc}"
    );
}

/// A request to `/revoke` runs the bounded purge after it answers. An expired tombstone from an earlier
/// revocation is gone once a later request has run.
async fn revoke_request_purges_an_expired_tombstone(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = sign_in_tokens(&server, &admin).await;
    let mut claims = access_claims_of(&server, &first).await;
    // Five seconds of life: long enough that the revocation below is judged live on any run, and the
    // tombstone it records expires at the token's own expiry, which is at most five seconds away.
    let jti = claims["jti"]
        .as_str()
        .expect("the token has a JTI")
        .to_owned();
    let user = subject_of(&claims);
    claims["exp"] = json!(now().unix_timestamp() + 5);
    let short_lived = server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(&claims)
        .expect("sign a five-second token");

    let answer = revoke(
        &server,
        None,
        &[("client_id", CLI_CLIENT_ID), ("token", &short_lived)],
    )
    .await;
    assert_uniform_success(&answer, "a short-lived access token");

    // The tombstone exists before expiry: the store judges the JTI revoked now. Only then is the expiry
    // path under test, so a purge that ran too early or never ran is distinguishable from no tombstone.
    let state = &server.app_state;
    assert!(
        state
            .store
            .access_token_revoked(&state.tenant.id, &user, CLI_CLIENT_ID, &jti, None, now())
            .await
            .expect("read the tombstone"),
        "the revocation recorded a live tombstone before expiry"
    );

    // Sleep well past the expiry, so the tombstone is expired and nothing but the purge can remove it.
    tokio::time::sleep(std::time::Duration::from_secs(7)).await;
    assert!(
        !state
            .store
            .access_token_revoked(&state.tenant.id, &user, CLI_CLIENT_ID, &jti, None, now())
            .await
            .expect("read the tombstone after expiry"),
        "the expired tombstone no longer revokes anything"
    );

    let later = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", "opaque-unknown-value"),
        ],
    )
    .await;
    assert_uniform_success(&later, "a later request that runs the purge");
    // Zero left means the request path deleted the expired row. Had it survived, this call would delete it and
    // return one.
    let left = state
        .store
        .purge_revocation_tombstones(now(), 100)
        .await
        .expect("count what is left to purge");
    assert_eq!(
        left, 0,
        "the request path already deleted the expired tombstone"
    );
}

/// Client authentication comes before the request's own parameters are checked, as at `/token`. Every refusal
/// here revokes nothing: the vault family and the CLI family both keep working afterwards.
#[expect(
    clippy::too_many_lines,
    reason = "one sequential walk through the authentication cases, in order"
)]
async fn revoke_authenticates_before_it_checks_the_request(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let cli = sign_in_tokens(&server, &admin).await;
    register_vault(&server, "vault-secret").await;
    let vault = vault_tokens(&server, &admin, "vault-secret").await;
    let secret_text = "do-not-echo-this-value";

    // A public client that sends a secret is refused as a client, before the token is looked at. The secret
    // is not echoed.
    let public_secret = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("client_secret", secret_text),
            ("token", &refresh_token_of(&cli)),
        ],
    )
    .await;
    assert_refusal(
        &public_secret,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "a secret sent by a public client",
    );
    assert!(
        !public_secret.text.contains(secret_text),
        "the 401 echoes nothing"
    );

    // No client is identified and no token is sent: the client is refused first, not the missing token.
    let unidentified = revoke(&server, None, &[]).await;
    assert_refusal(
        &unidentified,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "no client and no token",
    );
    assert!(
        unidentified.www_authenticate.is_none(),
        "no Basic attempt, so no Basic challenge"
    );

    // Authentication before validation, both ways round. A bad confidential secret with no token is a client
    // refusal (401), not a missing-token error. A valid public client with no token is the 400.
    let bad_secret_no_token = revoke(
        &server,
        None,
        &[("client_id", "vault"), ("client_secret", "wrong-secret")],
    )
    .await;
    assert_refusal(
        &bad_secret_no_token,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "a bad confidential secret with no token",
    );
    let valid_public_no_token = revoke(&server, None, &[("client_id", CLI_CLIENT_ID)]).await;
    assert_refusal(
        &valid_public_no_token,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a valid public client with no token",
    );

    // No client is identified, with a token: still a client refusal.
    let no_client = revoke(&server, None, &[("token", &refresh_token_of(&cli))]).await;
    assert_refusal(
        &no_client,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "a token with no client",
    );

    // A repeated client_id is a malformed request, refused while the form is read.
    let repeated_client = revoke(
        &server,
        None,
        &[
            ("client_id", CLI_CLIENT_ID),
            ("client_id", CLI_CLIENT_ID),
            ("token", &refresh_token_of(&cli)),
        ],
    )
    .await;
    assert_refusal(
        &repeated_client,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a repeated client_id",
    );

    // Basic names the vault, but the form names the CLI: a mismatch is a client refusal with the Basic challenge.
    let mismatch = revoke(
        &server,
        Some(&basic("vault", "vault-secret")),
        &[
            ("client_id", CLI_CLIENT_ID),
            ("token", &refresh_token_of(&vault)),
        ],
    )
    .await;
    assert_refusal(
        &mismatch,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "a Basic client that the form contradicts",
    );
    assert_eq!(
        mismatch.www_authenticate.as_deref(),
        Some("Basic"),
        "a Basic attempt carries the Basic challenge"
    );

    // None of the refusals revoked anything.
    assert_refresh_still_works(&server, &refresh_token_of(&cli)).await;
    let vault_refresh = refresh_as(
        &server,
        "vault",
        Some(&basic("vault", "vault-secret")),
        &refresh_token_of(&vault),
    )
    .await;
    assert_eq!(vault_refresh.status, StatusCode::OK, "unexpected status");
    let vault_access = userinfo(&server, Some(&bearer_of(&access_token_of(&vault)))).await;
    assert_eq!(vault_access.status, StatusCode::OK, "unexpected status");
}

/// A verified access JWT whose `grant` claim is malformed is refused, and revokes nothing else. Its
/// siblings, the access tokens and the refresh family, keep working.
async fn a_malformed_grant_revokes_nothing_else(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = sign_in_tokens(&server, &admin).await;
    let mut claims = access_claims_of(&server, &first).await;
    claims["grant"] = json!("not-a-grant-reference");
    let malformed = server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(&claims)
        .expect("sign the malformed-grant token");

    let answer = revoke(
        &server,
        None,
        &[("client_id", CLI_CLIENT_ID), ("token", &malformed)],
    )
    .await;
    assert_uniform_success(&answer, "a malformed-grant access token");
    assert_access_refused(
        &userinfo(&server, Some(&bearer_of(&malformed))).await,
        "the malformed-grant token itself",
    );
    let sibling = userinfo(&server, Some(&bearer_of(&access_token_of(&first)))).await;
    assert_eq!(sibling.status, StatusCode::OK, "unexpected status");
    assert_refresh_still_works(&server, &refresh_token_of(&first)).await;
}
