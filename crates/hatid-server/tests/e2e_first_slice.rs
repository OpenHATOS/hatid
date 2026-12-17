//! End-to-end checks for the first slice: first-run setup, passkey sign-in and the web shell.
//!
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use common::*;
use hatid::ADMINS_GROUP;
use hatid_server::store::NewUser;
use reqwest::StatusCode;
use serde_json::json;

/// The strict policy every HTML response must carry, byte for byte.
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

async fn start_or_skip(backend: Backend) -> Option<TestServer> {
    let server = TestServer::try_start(backend).await;
    if server.is_none() {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
    }
    server
}

async fn setup_page_rejects_bad_token(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let response = plain_client()
        .get(server.base.join("/setup?token=nope").expect("setup path"))
        .send()
        .await
        .expect("request the setup page");
    assert_eq!(response.status(), StatusCode::GONE);
    let body = response.text().await.expect("read body");
    assert!(body.contains("hatid-server setup-link"), "{body}");
}

async fn setup_registers_first_admin(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let token = setup_token(&server);
    let (client, _passkey) = register_admin_with_soft_passkey(&server, "alice").await;

    let home = client
        .get(server.base.join("/").expect("home path"))
        .send()
        .await
        .expect("request the home page");
    assert_eq!(home.status(), StatusCode::OK);
    let body = home.text().await.expect("read body");
    assert!(body.contains("Signed in as alice"), "{body}");

    // The setup token is single use: a second start with it is gone.
    let (status, _) = post_json(
        &client,
        &server,
        "/setup/passkey/start",
        json!({"token": token, "username": "mallory", "display_name": ""}),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);

    let tenant = server
        .app_state
        .store
        .default_tenant()
        .await
        .expect("read tenant")
        .expect("bootstrap created the tenant");
    assert!(tenant.issuer_locked, "the first passkey locks the issuer");
    let alice = server
        .app_state
        .store
        .list_users(&tenant.id)
        .await
        .expect("list users")
        .into_iter()
        .find(|user| user.username == "alice")
        .expect("alice was created");
    assert!(
        server
            .app_state
            .store
            .is_member(&tenant.id, ADMINS_GROUP, &alice.id)
            .await
            .expect("check membership"),
        "the first admin joins hatid-admins"
    );
}

async fn signin_with_passkey(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_setup_client, mut passkey) = register_admin_with_soft_passkey(&server, "alice").await;

    // A fresh client with no cookies signs in with the same passkey.
    let client = signin(&server, &mut passkey).await;
    let home = client
        .get(server.base.join("/").expect("home path"))
        .send()
        .await
        .expect("request the home page");
    let body = home.text().await.expect("read body");
    assert!(body.contains("Signed in as alice"), "{body}");
}

async fn csp_header_present(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let response = plain_client()
        .get(server.base.join("/signin").expect("signin path"))
        .send()
        .await
        .expect("request the sign-in page");
    let headers = response.headers();
    assert_eq!(
        headers
            .get("content-security-policy")
            .and_then(|value| value.to_str().ok()),
        Some(CSP)
    );
    assert_eq!(
        headers
            .get("x-content-type-options")
            .and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get("referrer-policy")
            .and_then(|value| value.to_str().ok()),
        Some("no-referrer")
    );
}

async fn return_to_rejects_offsite(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_setup_client, mut passkey) = register_admin_with_soft_passkey(&server, "alice").await;

    let (_client, offsite) = signin_with_return_to(&server, &mut passkey, "//evil.example").await;
    assert_eq!(offsite, "/", "a protocol-relative target is not followed");

    let (_client, local) = signin_with_return_to(&server, &mut passkey, "/apps?tab=1").await;
    assert_eq!(local, "/apps?tab=1", "a relative path is kept");
}

async fn enrolled_user_signs_in(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_admin_client, _admin_passkey) = register_admin_with_soft_passkey(&server, "alice").await;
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

    let client = signin(&server, &mut passkey).await;
    let body = client
        .get(server.base.join("/").expect("home path"))
        .send()
        .await
        .expect("request the home page")
        .text()
        .await
        .expect("read body");
    assert!(body.contains("Signed in as bob"), "{body}");
}

async fn root_redirects_when_signed_out(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let response = plain_client()
        .get(server.base.clone())
        .send()
        .await
        .expect("request the home page");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok()),
        Some("/signin")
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
    setup_page_rejects_bad_token,
    setup_registers_first_admin,
    signin_with_passkey,
    csp_header_present,
    return_to_rejects_offsite,
    root_redirects_when_signed_out,
    enrolled_user_signs_in,
);
