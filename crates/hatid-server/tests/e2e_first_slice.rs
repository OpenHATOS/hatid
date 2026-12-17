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
    let (client, _passkey) = register_admin_with_passkey(&server, "alice").await;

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
    let (_setup_client, mut passkey) = register_admin_with_passkey(&server, "alice").await;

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
    let (_setup_client, mut passkey) = register_admin_with_passkey(&server, "alice").await;

    let (_client, offsite) = signin_with_return_to(&server, &mut passkey, "//evil.example").await;
    assert_eq!(offsite, "/", "a protocol-relative target is not followed");

    let (_client, local) = signin_with_return_to(&server, &mut passkey, "/apps?tab=1").await;
    assert_eq!(local, "/apps?tab=1", "a relative path is kept");
}

async fn healthz_ok(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let response = plain_client()
        .get(server.base.join("/healthz").expect("healthz path"))
        .send()
        .await
        .expect("request the health probe");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.text().await.expect("read body");
    assert_eq!(body, "ok");
}

async fn enrolled_user_signs_in(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_admin_client, _admin_passkey) = register_admin_with_passkey(&server, "alice").await;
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

async fn setup_refuses_a_non_resident_passkey(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let token = setup_token(&server);
    let client = plain_client();
    let (status, started) = post_json(
        &client,
        &server,
        "/setup/passkey/start",
        json!({"token": token, "username": "alice", "display_name": ""}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{started}");

    // A key that cannot keep the credential reports `rk: false`. Locking the issuer on it would
    // leave an administrator who can never sign in, so setup refuses it and keeps the link.
    let mut passkey = TestPasskey::non_resident();
    let credential = passkey.register(&server.base, &started["options"]);
    let (status, finished) = post_json(
        &client,
        &server,
        "/setup/passkey/finish",
        json!({"token": token, "ceremony_id": started["ceremony_id"], "credential": credential}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{finished}");
    assert!(
        finished["error"]
            .as_str()
            .is_some_and(|message| message.contains("did not keep the passkey")),
        "{finished}"
    );

    let tenant = server.app_state.tenant.id.clone();
    assert!(
        server
            .app_state
            .store
            .peek_setup_token(&tenant, &hatid_server::store::hash_secret(&token))
            .await
            .expect("peek the link"),
        "the link is still usable"
    );
    assert_eq!(
        server
            .app_state
            .store
            .count_users(&tenant)
            .await
            .expect("count users"),
        0
    );
}

async fn setup_requires_resident_key(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (status, started) = post_json(
        &plain_client(),
        &server,
        "/setup/passkey/start",
        json!({"token": setup_token(&server), "username": "alice", "display_name": ""}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let selection = &started["options"]["publicKey"]["authenticatorSelection"];
    assert_eq!(selection["residentKey"], "required", "{started}");
    assert_eq!(selection["requireResidentKey"], true, "{started}");
}

async fn signin_start_sends_no_allow_list(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (status, started) = post_json(
        &plain_client(),
        &server,
        "/signin/passkey/start",
        json!({"return_to": "/"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let allow_list = &started["options"]["publicKey"]["allowCredentials"];
    assert!(
        allow_list.is_null() || allow_list.as_array().is_some_and(Vec::is_empty),
        "a discoverable sign-in names no credentials: {allow_list}"
    );
}

async fn signin_rejects_absent_user_handle(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_setup_client, mut passkey) = register_admin_with_passkey(&server, "alice").await;

    let (client, status, body) =
        signin_attempt(&server, &mut passkey, "/", UserHandle::Absent).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_signed_out(&server, &client).await;
}

async fn signin_rejects_mismatched_user_handle(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_setup_client, mut passkey) = register_admin_with_passkey(&server, "alice").await;

    let stranger = UserHandle::Other(uuid::Uuid::new_v4());
    let (client, status, body) = signin_attempt(&server, &mut passkey, "/", stranger).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_signed_out(&server, &client).await;
}

/// Asserts that a cookie-holding client is not signed in: the home page redirects to sign-in.
async fn assert_signed_out(server: &TestServer, client: &reqwest::Client) {
    let response = client
        .get(server.base.join("/").expect("home path"))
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

async fn setup_form_posts_and_is_not_cached(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let token = setup_token(&server);
    let page = plain_client()
        .get(
            server
                .base
                .join(&format!("/setup?token={token}"))
                .expect("setup path"),
        )
        .send()
        .await
        .expect("request the setup page");
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(cache_control(&page), Some("no-store"));
    let body = page.text().await.expect("read body");
    assert!(
        body.contains(r#"method="post" action="/setup""#),
        "the form posts to /setup, keeping the token out of the URL: {body}"
    );

    // The no-script fallback posts the token in the body and gets the form back, uncached.
    let fallback = plain_client()
        .post(server.base.join("/setup").expect("setup path"))
        .header("content-type", "application/x-www-form-urlencoded")
        // The setup token is base64url, so it needs no percent-encoding.
        .body(format!("token={token}"))
        .send()
        .await
        .expect("post the setup form");
    assert_eq!(fallback.status(), StatusCode::OK);
    assert_eq!(cache_control(&fallback), Some("no-store"));
    let fallback_body = fallback.text().await.expect("read body");
    assert!(
        fallback_body.contains("needs JavaScript"),
        "{fallback_body}"
    );
}

fn cache_control(response: &reqwest::Response) -> Option<&str> {
    response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
}

async fn sign_in_button_asks_for_modal_mediation(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let script = plain_client()
        .get(server.base.join("/assets/passkey.js").expect("asset path"))
        .send()
        .await
        .expect("request the passkey script")
        .text()
        .await
        .expect("read the script");
    assert!(
        script.contains(r#"options.mediation = "required""#),
        "the sign-in button must not wait for conditional autofill"
    );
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
    setup_refuses_a_non_resident_passkey,
    setup_requires_resident_key,
    signin_start_sends_no_allow_list,
    signin_rejects_absent_user_handle,
    signin_rejects_mismatched_user_handle,
    setup_form_posts_and_is_not_cached,
    sign_in_button_asks_for_modal_mediation,
    healthz_ok,
);
