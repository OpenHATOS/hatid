//! End-to-end checks for `OpenID` Connect: discovery, the authorization code flow with PKCE, the
//! token endpoint, refresh rotation and userinfo. Every case runs on SQLite, and on PostgreSQL when
//! `HATID_TEST_POSTGRES_URL` is set.

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::*;
use hatid::CLI_CLIENT_ID;
use hatid::oidc::Discovery;
use hatid_server::store::{ClientRow, NewUser, SecretHash};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use url::Url;

/// The loopback redirect the CLI registers. Any port matches.
const REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CLI_SCOPE: &str = "openid profile groups offline_access hatid:admin";

async fn start_or_skip(backend: Backend) -> Option<TestServer> {
    let server = TestServer::try_start(backend).await;
    if server.is_none() {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
    }
    server
}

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
    let jwks = plain_client()
        .get(server.base.join("/jwks").expect("jwks path"))
        .send()
        .await
        .expect("request the JWKS")
        .json::<Value>()
        .await
        .expect("JWKS JSON");
    let key = &jwks["keys"][0];
    let decoding = DecodingKey::from_ec_components(
        key["x"].as_str().expect("x coordinate"),
        key["y"].as_str().expect("y coordinate"),
    )
    .expect("a P-256 key");
    let issuer = server.base.as_str().trim_end_matches('/');
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[CLI_CLIENT_ID]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    jsonwebtoken::decode::<Value>(id_token, &decoding, &validation)
        .expect("the ID token verifies against the JWKS")
        .claims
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
        ["authorization_code", "refresh_token"]
    );
    assert_eq!(doc.id_token_signing_alg_values_supported, ["ES256"]);
    assert_eq!(
        doc.token_endpoint_auth_methods_supported,
        ["none", "client_secret_basic", "client_secret_post"]
    );
}

async fn auth_code_pkce_flow(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let code = authorize_code(&server, &admin, VERIFIER).await;

    let issued = redeem(&server, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    assert_eq!(issued.cache_control.as_deref(), Some("no-store"));
    assert_eq!(issued.body["token_type"], "Bearer");
    assert_eq!(issued.body["expires_in"], 600);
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
    // The failed attempt spent the code, so the right verifier no longer helps.
    let retry = redeem(&server, &code, VERIFIER).await;
    assert_eq!(retry.status, StatusCode::BAD_REQUEST);
    assert_eq!(retry.body["error"], "invalid_grant");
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
    assert_eq!(chained.status, StatusCode::OK, "{}", chained.body);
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
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id: "grafana".to_owned(),
                name: "Grafana".to_owned(),
                client_type: "confidential".to_owned(),
                secret_hash: Some(SecretHash::of("s3cret").as_str().to_owned()),
                redirect_uris_json: json!(["https://grafana.example/login"]).to_string(),
                grant_types_json: json!(["authorization_code"]).to_string(),
                scopes_json: json!(["openid", "profile"]).to_string(),
                skip_consent: true,
            },
        )
        .await
        .expect("register the confidential client");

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
    discovery_matches_issuer,
    auth_code_pkce_flow,
    code_reuse_and_bad_verifier,
    public_client_requires_pkce,
    unauthenticated_authorize_redirects_to_signin,
    unknown_client_and_bad_redirect_get_html_errors,
    refresh_rotates,
    confidential_client_authenticates_with_its_secret,
    admin_scope_is_dropped_for_non_admins,
    userinfo_requires_an_access_token,
);
