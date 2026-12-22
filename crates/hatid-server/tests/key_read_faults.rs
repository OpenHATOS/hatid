//! Signing-key reads on the HTTP paths. A failed read is a server error, never an invalid token, an
//! inactive introspection answer, or a quiet fallback to another kind of token. `/jwks` carries
//! `Cache-Control: public, max-age=300` on success only, and discovery lists both ID token algorithms.
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use common::*;
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderName, WWW_AUTHENTICATE};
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
    // Until the bootstrap creates the RS256 key, the set holds exactly the one ES256 key.
    assert_eq!(keys.len(), 1, "the set publishes the single ES256 key");
    assert!(keys[0]["alg"] == "ES256", "the published key is ES256");
    assert!(keys[0].get("d").is_none(), "no private member is published");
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
);
