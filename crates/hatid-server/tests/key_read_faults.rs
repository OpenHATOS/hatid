//! Signing-key reads on the HTTP paths. A failed read is a server error, never an invalid token, an
//! inactive introspection answer, or a quiet fallback to another kind of token. `/jwks` carries
//! `Cache-Control: public, max-age=300` on success only, and discovery lists both ID token algorithms.
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::*;
use hatid_server::store::{ClientRow, SecretHash};
use reqwest::StatusCode;
use reqwest::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderName, LOCATION, WWW_AUTHENTICATE,
};
use serde_json::{Value, json};
use url::Url;

/// The public client the bootstrap registers for the command-line tool.
const CLI_CLIENT: &str = "hatid-cli";
/// A value that is not a token of this server, so every check on it fails with the key read done.
const NOT_A_TOKEN: &str = "not-a-token";

fn header(response: &reqwest::Response, name: HeaderName) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

async fn get_jwks(server: &TestServer) -> reqwest::Response {
    plain_client()
        .get(server.base.join("/jwks").expect("jwks path"))
        .send()
        .await
        .expect("request the jwks")
}

async fn jwks_is_published_for_five_minutes(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let response = get_jwks(&server).await;
    assert_eq!(response.status(), StatusCode::OK, "jwks answers 200");
    assert_eq!(
        header(&response, CACHE_CONTROL).as_deref(),
        Some("public, max-age=300"),
        "a published key set may be cached for five minutes, and no longer"
    );
    let body: Value = response.json().await.expect("jwks is JSON");
    let keys = body["keys"].as_array().expect("keys is an array");
    assert_eq!(keys.len(), 2, "one key per signing algorithm");
    for alg in ["ES256", "RS256"] {
        let key = keys
            .iter()
            .find(|key| key["alg"] == alg)
            .expect("both signing algorithms are published");
        for private in ["d", "p", "q", "dp", "dq", "qi", "oth"] {
            assert!(key.get(private).is_none(), "no private member is published");
        }
    }
}

async fn discovery_lists_both_id_token_algorithms(backend: Backend) {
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
    assert_eq!(response.status(), StatusCode::OK, "discovery answers 200");
    let body: Value = response.json().await.expect("discovery is JSON");
    assert!(
        body["id_token_signing_alg_values_supported"] == json!(["ES256", "RS256"]),
        "discovery advertises both ID token algorithms"
    );
}

async fn a_failed_key_read_on_jwks_is_a_no_store_server_error(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    server.inject_signing_key_read_fault().await;
    let response = get_jwks(&server).await;
    assert_eq!(
        response.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "a failed key read is a 500"
    );
    assert_eq!(
        header(&response, CACHE_CONTROL).as_deref(),
        Some("no-store"),
        "a failure is never cached"
    );
    let body: Value = response.json().await.expect("the failure is JSON");
    assert!(
        body.get("keys").is_none(),
        "no key set is served with the failure"
    );
    assert!(
        body["error"] == "server_error",
        "the failure is a server error"
    );
    server.clear_signing_key_read_fault().await;
    let recovered = get_jwks(&server).await;
    assert_eq!(
        recovered.status(),
        StatusCode::OK,
        "the next read after the fault clears succeeds"
    );
}

async fn get_userinfo(server: &TestServer, token: &str) -> reqwest::Response {
    plain_client()
        .get(server.base.join("/userinfo").expect("userinfo path"))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .expect("request userinfo")
}

async fn get_whoami(server: &TestServer, token: &str) -> reqwest::Response {
    plain_client()
        .get(server.base.join("/api/v1/whoami").expect("whoami path"))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .expect("request whoami")
}

async fn a_failed_key_read_is_not_an_invalid_token(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    // Control: without a fault, a token that does not verify is refused as an invalid token.
    let refused = get_userinfo(&server, NOT_A_TOKEN).await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert!(
        header(&refused, WWW_AUTHENTICATE)
            .is_some_and(|challenge| challenge.contains("invalid_token")),
        "userinfo refuses a token that does not verify as invalid_token"
    );
    let refused_admin = get_whoami(&server, NOT_A_TOKEN).await;
    assert_eq!(refused_admin.status(), StatusCode::UNAUTHORIZED);

    server.inject_signing_key_read_fault().await;
    // The same token, with the keys unreadable: the read fails first, so the answer is a server error.
    let userinfo = get_userinfo(&server, NOT_A_TOKEN).await;
    assert_eq!(
        userinfo.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "userinfo reports a key read failure as a server error"
    );
    let userinfo_body = userinfo.text().await.expect("read the failure page");
    assert!(
        !userinfo_body.contains("invalid_token"),
        "the failure is not an invalid token"
    );
    let admin = get_whoami(&server, NOT_A_TOKEN).await;
    assert_eq!(
        admin.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "the admin extractor reports a key read failure as a server error"
    );
    let admin_body: Value = admin.json().await.expect("the failure is JSON");
    assert!(
        admin_body["error"] == "server_error",
        "the admin failure is server_error"
    );
    server.clear_signing_key_read_fault().await;
}

async fn post_revoke(server: &TestServer, token: &str) -> reqwest::Response {
    plain_client()
        .post(server.base.join("/revoke").expect("revoke path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!("client_id={CLI_CLIENT}&token={token}"))
        .send()
        .await
        .expect("request revoke")
}

async fn a_failed_key_read_on_revoke_is_not_a_refresh_revocation(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    // Control: a token that is not an access token is judged as a refresh token, and an unknown one is
    // revoked as RFC 7009 says, with 200.
    assert_eq!(
        post_revoke(&server, NOT_A_TOKEN).await.status(),
        StatusCode::OK,
        "an unknown token is revoked with 200"
    );
    server.inject_signing_key_read_fault().await;
    // With the keys unreadable, revoke must not decide the token is a refresh token: the read fails first.
    assert_eq!(
        post_revoke(&server, NOT_A_TOKEN).await.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "a failed key read is a server error, not a revocation of a refresh token"
    );
    server.clear_signing_key_read_fault().await;
    assert_eq!(
        post_revoke(&server, NOT_A_TOKEN).await.status(),
        StatusCode::OK,
        "revoke answers 200 again once the keys are readable"
    );
}

/// The end-session URL carrying the value that is not a token as its hint.
fn hint_url(server: &TestServer) -> Url {
    let mut url = server.base.join("/end_session").expect("end session path");
    url.query_pairs_mut()
        .append_pair("id_token_hint", NOT_A_TOKEN);
    url
}

async fn a_failed_key_read_on_the_logout_hint_is_a_server_error(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let logout = hint_url(&server);
    let refused = plain_client()
        .get(logout.clone())
        .send()
        .await
        .expect("request end session");
    assert_eq!(
        refused.status(),
        StatusCode::BAD_REQUEST,
        "a hint that does not verify is the fixed invalid answer"
    );
    server.inject_signing_key_read_fault().await;
    let failed = plain_client()
        .get(logout)
        .send()
        .await
        .expect("request end session");
    assert_eq!(
        failed.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "a failed key read on the hint is a server error"
    );
    server.clear_signing_key_read_fault().await;
}

/// A confidential machine client that may take the `api:read` scope, with a synthetic secret. Its target is a
/// synthetic audience, so a token it is issued is a service token.
const MACHINE_CLIENT: &str = "5f1e6c1a-7d2b-4c3e-9a8f-0b1c2d3e4f50";
const MACHINE_SECRET: &str = "synthetic-key-read-secret";
const MACHINE_TARGET: &str = "6a2f7d2b-8e3c-4d4f-8b9a-1c2d3e4f5061";
const MACHINE_TARGET_SECRET: &str = "synthetic-key-read-resource-secret";

async fn register_machine(server: &TestServer) {
    let tenant = server.app_state.tenant.id.clone();
    // The audience the machine client names must be a registered resource: a confidential client with no
    // redirects, grants, scopes or target.
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: MACHINE_TARGET.to_owned(),
                name: MACHINE_TARGET.to_owned(),
                client_type: "confidential".to_owned(),
                secret_hash: Some(SecretHash::of(MACHINE_TARGET_SECRET).as_str().to_owned()),
                redirect_uris_json: json!([]).to_string(),
                grant_types_json: json!([]).to_string(),
                scopes_json: json!([]).to_string(),
                skip_consent: false,
                post_logout_redirect_uris_json: json!([]).to_string(),
            },
        )
        .await
        .expect("register the resource");
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: Some(MACHINE_TARGET.to_owned()),
                id: MACHINE_CLIENT.to_owned(),
                name: MACHINE_CLIENT.to_owned(),
                client_type: "confidential".to_owned(),
                secret_hash: Some(SecretHash::of(MACHINE_SECRET).as_str().to_owned()),
                redirect_uris_json: json!([]).to_string(),
                grant_types_json: json!(["client_credentials"]).to_string(),
                scopes_json: json!(["api:read"]).to_string(),
                skip_consent: false,
                post_logout_redirect_uris_json: json!([]).to_string(),
            },
        )
        .await
        .expect("register the machine client");
}

fn machine_basic() -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{MACHINE_CLIENT}:{MACHINE_SECRET}"))
    )
}

async fn post_token(server: &TestServer) -> reqwest::Response {
    plain_client()
        .post(server.base.join("/token").expect("token path"))
        .header(AUTHORIZATION, machine_basic())
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body("grant_type=client_credentials&scope=api%3Aread")
        .send()
        .await
        .expect("request a token")
}

async fn post_introspect(server: &TestServer) -> reqwest::Response {
    plain_client()
        .post(server.base.join("/introspect").expect("introspect path"))
        .header(AUTHORIZATION, machine_basic())
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!("token={NOT_A_TOKEN}"))
        .send()
        .await
        .expect("request introspection")
}

/// A failed key read on `/token` is the fixed server error: no token, no secret, and never cached.
async fn a_failed_key_read_on_token_signing_issues_nothing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_machine(&server).await;

    // Precondition: without a fault the machine client gets a service token.
    let issued = post_token(&server).await;
    let issued_status = issued.status();
    let issued_body: Value = issued.json().await.expect("the token answer is JSON");
    assert_eq!(
        issued_status,
        StatusCode::OK,
        "the control token is issued; refused with error code {}",
        issued_body["error"]
    );
    assert!(
        issued_body["access_token"]
            .as_str()
            .is_some_and(|token| !token.is_empty()),
        "the control answer carries an access token"
    );

    server.inject_signing_key_read_fault().await;
    let failed = post_token(&server).await;
    assert_eq!(
        failed.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "a failed key read while signing is a 500"
    );
    assert_eq!(
        header(&failed, CACHE_CONTROL).as_deref(),
        Some("no-store"),
        "the failure is never cached"
    );
    let text = failed.text().await.expect("read the failure body");
    let body: Value = serde_json::from_str(&text).expect("the failure is JSON");
    assert!(
        body["error"] == "server_error",
        "the failure is a fixed server error"
    );
    assert!(
        body.get("access_token").is_none(),
        "no access token is returned with the failure"
    );
    assert!(
        !text.contains(MACHINE_SECRET),
        "the failure body does not echo the client secret"
    );
    server.clear_signing_key_read_fault().await;

    // Recovery: the next issuance after the fault clears succeeds.
    assert_eq!(
        post_token(&server).await.status(),
        StatusCode::OK,
        "issuance recovers once the keys are readable"
    );
}

/// A failed key read on `/introspect` is a server error, never `active: false`.
async fn a_failed_key_read_on_introspection_is_not_inactive(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    register_machine(&server).await;

    // Precondition: without a fault, a token that does not verify is inactive.
    let inactive = post_introspect(&server).await;
    assert_eq!(
        inactive.status(),
        StatusCode::OK,
        "the control answer is 200"
    );
    let inactive_body: Value = inactive.json().await.expect("the answer is JSON");
    assert!(
        inactive_body["active"] == false,
        "a token that does not verify is inactive without a fault"
    );

    server.inject_signing_key_read_fault().await;
    let failed = post_introspect(&server).await;
    assert_eq!(
        failed.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "a failed key read is a 500"
    );
    assert_eq!(
        header(&failed, CACHE_CONTROL).as_deref(),
        Some("no-store"),
        "the failure is never cached"
    );
    let text = failed.text().await.expect("read the failure body");
    let body: Value = serde_json::from_str(&text).expect("the failure is JSON");
    assert!(
        body.get("active").is_none(),
        "the failure carries no active field"
    );
    assert!(
        body["error"] == "server_error",
        "the failure is a fixed server error"
    );
    assert!(
        !text.contains(MACHINE_SECRET) && !text.contains(NOT_A_TOKEN),
        "the failure body echoes neither the secret nor the token"
    );
    server.clear_signing_key_read_fault().await;

    let recovered = post_introspect(&server).await;
    assert_eq!(recovered.status(), StatusCode::OK, "introspection recovers");
    let recovered_body: Value = recovered.json().await.expect("the answer is JSON");
    assert!(
        recovered_body["active"] == false,
        "after the fault clears the same token is inactive again"
    );
}

/// The loopback redirect and the RFC 7636 verifier the built-in CLI client signs in with, as the admin tests use.
const CLI_REDIRECT: &str = "http://127.0.0.1:53817/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// Asks for a refresh token as well as an access token.
const SESSION_SCOPE: &str = "openid profile groups offline_access";

/// Form-encodes `pairs` and posts them to `path`.
async fn post_form(server: &TestServer, path: &str, pairs: &[(&str, &str)]) -> reqwest::Response {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    plain_client()
        .post(server.base.join(path).expect("endpoint path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(serializer.finish())
        .send()
        .await
        .expect("send the form")
}

/// Revokes `token` as `client`, with `secret` in the form when one is given.
async fn revoke_as(
    server: &TestServer,
    client: &str,
    secret: Option<&str>,
    token: &str,
) -> reqwest::Response {
    let mut pairs = vec![("token", token), ("client_id", client)];
    if let Some(secret) = secret {
        pairs.push(("client_secret", secret));
    }
    post_form(server, "/revoke", &pairs).await
}

/// Exchanges `token` for a new token pair as `client`.
async fn refresh_as(server: &TestServer, client: &str, token: &str) -> reqwest::Response {
    post_form(
        server,
        "/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", token),
            ("client_id", client),
        ],
    )
    .await
}

/// Signs `session` in through the built-in CLI client, asking for a refresh token, and returns the token response.
async fn cli_tokens(server: &TestServer, session: &reqwest::Client) -> Value {
    let mut url = server.base.join("/authorize").expect("authorize path");
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT),
        ("redirect_uri", CLI_REDIRECT),
        ("scope", SESSION_SCOPE),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let granted = session.get(url).send().await.expect("send /authorize");
    assert_eq!(
        granted.status(),
        StatusCode::FOUND,
        "the sign-in is granted a code"
    );
    let code = header(&granted, LOCATION)
        .and_then(|location| server.base.join(&location).ok())
        .and_then(|target| {
            target
                .query_pairs()
                .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        })
        .expect("the redirect carries a code");
    let issued = post_form(
        server,
        "/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", CLI_REDIRECT),
            ("code_verifier", VERIFIER),
            ("client_id", CLI_CLIENT),
        ],
    )
    .await;
    assert_eq!(
        issued.status(),
        StatusCode::OK,
        "the code is redeemed for tokens"
    );
    issued
        .json::<Value>()
        .await
        .expect("the token response is JSON")
}

/// A string field of a token response, as text.
fn token_field(body: &Value, name: &str) -> String {
    body[name]
        .as_str()
        .unwrap_or_else(|| panic!("the token response carries {name}"))
        .to_owned()
}

/// A real refresh token ends its family while the signing keys are unreadable, because revoking it reads no key.
/// The same keys-unreadable state still fails a signed access token with a 500, and a different client changes nothing.
async fn a_real_refresh_revocation_does_not_read_the_keys(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (session, _passkey) = register_admin_with_passkey(&server, "alice").await;
    register_machine(&server).await;
    let issued = cli_tokens(&server, &session).await;
    let access = token_field(&issued, "access_token");
    let refresh_token = token_field(&issued, "refresh_token");

    server.inject_signing_key_read_fault().await;

    // A signed access token can only be judged with the keys, so the read failure is a server error.
    let jwt = revoke_as(&server, CLI_CLIENT, None, &access).await;
    assert_eq!(
        jwt.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "a signed access token is not revoked without the keys"
    );
    assert_eq!(
        header(&jwt, CACHE_CONTROL).as_deref(),
        Some("no-store"),
        "the failure is never cached"
    );
    let jwt_text = jwt.text().await.expect("read the failure body");
    assert!(
        !jwt_text.contains(&access),
        "the failure body does not echo the token"
    );

    // Another client's credentials name the refresh token but cannot end the family, so nothing changes.
    let other = revoke_as(
        &server,
        MACHINE_CLIENT,
        Some(MACHINE_SECRET),
        &refresh_token,
    )
    .await;
    assert_eq!(
        other.status(),
        StatusCode::OK,
        "a different client's revocation is answered 200 without changing the family"
    );

    // The client that owns the family ends it, though the keys are still unreadable.
    let own = revoke_as(&server, CLI_CLIENT, None, &refresh_token).await;
    assert_eq!(
        own.status(),
        StatusCode::OK,
        "a real refresh token is revoked with the keys unreadable"
    );
    server.clear_signing_key_read_fault().await;

    // The family really ended: its refresh token no longer rotates, and its access token no longer works.
    let rotated = refresh_as(&server, CLI_CLIENT, &refresh_token).await;
    assert_eq!(
        rotated.status(),
        StatusCode::BAD_REQUEST,
        "the revoked refresh token is refused"
    );
    let rotated_body: Value = rotated.json().await.expect("the refusal is JSON");
    assert!(
        rotated_body["error"] == "invalid_grant",
        "the revoked refresh token is refused as invalid_grant"
    );
    assert_eq!(
        get_userinfo(&server, &access).await.status(),
        StatusCode::UNAUTHORIZED,
        "the family's access token ended with the family"
    );

    // Recovery: the signed access token is now revoked with 200.
    assert_eq!(
        revoke_as(&server, CLI_CLIENT, None, &access).await.status(),
        StatusCode::OK,
        "a signed access token is revoked once the keys are readable"
    );
}

/// A value shaped like an issued refresh token but naming no token is answered 200 with the keys unreadable,
/// as it is with them readable: its shape alone decides that no key is read.
async fn an_unknown_refresh_shaped_token_is_answered_without_the_keys(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let unknown = URL_SAFE_NO_PAD.encode([7u8; 32]);
    assert_eq!(
        revoke_as(&server, CLI_CLIENT, None, &unknown)
            .await
            .status(),
        StatusCode::OK,
        "an unknown refresh-shaped token is answered 200 with the keys readable"
    );
    server.inject_signing_key_read_fault().await;
    assert_eq!(
        revoke_as(&server, CLI_CLIENT, None, &unknown)
            .await
            .status(),
        StatusCode::OK,
        "an unknown refresh-shaped token is answered 200 with the keys unreadable"
    );
    server.clear_signing_key_read_fault().await;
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
    jwks_is_published_for_five_minutes,
    discovery_lists_both_id_token_algorithms,
    a_failed_key_read_on_jwks_is_a_no_store_server_error,
    a_failed_key_read_is_not_an_invalid_token,
    a_failed_key_read_on_revoke_is_not_a_refresh_revocation,
    a_failed_key_read_on_the_logout_hint_is_a_server_error,
    a_failed_key_read_on_token_signing_issues_nothing,
    a_failed_key_read_on_introspection_is_not_inactive,
    a_real_refresh_revocation_does_not_read_the_keys,
    an_unknown_refresh_shaped_token_is_answered_without_the_keys,
);
