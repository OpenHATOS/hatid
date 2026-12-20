//! End-to-end checks for the client library against a live server: the loopback sign-in, refresh,
//! and the admin client. Each case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL`
//! is set.

mod common;

use common::*;
use hatid::admin::CreateUserRequest;
use hatid::client::{AdminClient, ClientError, refresh};
use hatid::{ADMIN_SCOPE, CLI_CLIENT_ID, UserId};
use hatid_server::cli_support::{assert_loopback_page, cli_login, sign_in_as_cli};
use reqwest::StatusCode;
use uuid::Uuid;

async fn cli_loopback_login(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;

    let tokens = cli_login(&server, &browser).await;

    let scopes: Vec<&str> = tokens.scope.split_whitespace().collect();
    assert!(scopes.contains(&ADMIN_SCOPE), "scope: {}", tokens.scope);
    assert!(tokens.id_token.is_some(), "openid grants an ID token");
    assert!(
        tokens.refresh_token.is_some(),
        "offline_access grants a refresh token"
    );
    assert!(
        !tokens.needs_refresh(),
        "a token just issued needs no refresh"
    );

    let who = AdminClient::new(server.base.clone(), tokens.access_token.clone())
        .whoami()
        .await
        .expect("whoami with the signed-in token");
    assert_eq!(who.user.username, "alice");
}

async fn cli_refresh_returns_a_working_token(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = cli_login(&server, &browser).await;

    let renewed = refresh(&server.base, CLI_CLIENT_ID, &tokens)
        .await
        .expect("refresh the token set");

    assert_eq!(
        renewed.scope, tokens.scope,
        "a refresh keeps the granted scope"
    );
    assert!(
        renewed.refresh_token.is_some(),
        "the refresh rotates the refresh token"
    );
    assert_ne!(renewed.refresh_token, tokens.refresh_token);
    let who = AdminClient::new(server.base.clone(), renewed.access_token.clone())
        .whoami()
        .await
        .expect("whoami with the refreshed token");
    assert_eq!(who.user.username, "alice");
}

async fn loopback_state_mismatch_errors(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;

    // The browser answers with a different `state` than the one the CLI sent. The sign-in is still
    // bounded by its deadline, so a hang shows up as a timeout error rather than a stuck test.
    let (result, delivered) = sign_in_as_cli(&server, &browser, Some("tampered")).await;

    assert!(
        matches!(result, Err(ClientError::StateMismatch)),
        "expected a state mismatch, got {result:?}"
    );
    let delivered = delivered.expect("the browser received a page");
    assert_loopback_page(&delivered, StatusCode::BAD_REQUEST, "did not complete");
}

async fn admin_client_lists_and_creates_users(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = cli_login(&server, &browser).await;
    let admin = AdminClient::new(server.base.clone(), tokens.access_token.clone());

    let created = admin
        .create_user(&CreateUserRequest {
            username: "bob".to_owned(),
            email: None,
            display_name: Some("Bob".to_owned()),
        })
        .await
        .expect("create bob");
    assert_eq!(created.user.username, "bob");
    let link = created
        .enrollment_url
        .as_deref()
        .expect("a created user gets an enrollment link");
    assert!(link.contains("/enroll?token="), "{link}");

    let names: Vec<String> = admin
        .list_users()
        .await
        .expect("list the users")
        .into_iter()
        .map(|user| user.username)
        .collect();
    assert_eq!(names, ["alice", "bob"]);
}

async fn admin_client_maps_api_errors(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = cli_login(&server, &browser).await;

    let refused = AdminClient::new(server.base.clone(), "not-an-access-token".to_owned())
        .whoami()
        .await;
    match refused {
        Err(ClientError::Api {
            status,
            error,
            message,
        }) => {
            assert_eq!(status, 401);
            assert_eq!(error, "unauthorized");
            assert!(!message.is_empty(), "the server explains the refusal");
        }
        other => panic!("expected an API error, got {other:?}"),
    }

    let admin = AdminClient::new(server.base.clone(), tokens.access_token.clone());
    let duplicate = admin
        .create_user(&CreateUserRequest {
            username: "alice".to_owned(),
            email: None,
            display_name: None,
        })
        .await;
    match duplicate {
        Err(ClientError::Api { status, error, .. }) => {
            assert_eq!(status, 409);
            assert_eq!(error, "conflict");
        }
        other => panic!("expected a conflict, got {other:?}"),
    }
}

/// The typed client issues reset links through the same contract as the HTTP API: a link for an
/// enrolled user is a usable reset link, a reissue supersedes the earlier one, and the refusals map
/// to typed API errors.
async fn admin_client_issues_reset_links(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = cli_login(&server, &browser).await;
    let admin = AdminClient::new(server.base.clone(), tokens.access_token.clone());
    let created = admin
        .create_user(&CreateUserRequest {
            username: "bob".to_owned(),
            email: None,
            display_name: None,
        })
        .await
        .expect("create bob");
    let bob = created.user.id.clone();

    match admin.reset_user(&bob).await {
        Err(ClientError::Api { status, error, .. }) => {
            assert_eq!(status, 409);
            assert_eq!(error, "conflict");
        }
        other => panic!("a user with no passkey gets no reset link, got {other:?}"),
    }

    let _passkey = enroll_user_passkey(&server, bob.clone()).await;
    let first = admin
        .reset_user(&bob)
        .await
        .expect("a reset link for an enrolled user");
    let second = admin.reset_user(&bob).await.expect("a reissued reset link");
    assert!(
        first.reset_url.contains("/reset?token="),
        "{}",
        first.reset_url
    );
    assert_ne!(first.reset_url, second.reset_url);
    let page = |url: &str| plain_client().get(url.to_owned()).send();
    assert_eq!(
        page(&first.reset_url)
            .await
            .expect("GET the first link")
            .status(),
        StatusCode::GONE,
        "the superseded link is spent"
    );
    assert_eq!(
        page(&second.reset_url)
            .await
            .expect("GET the second link")
            .status(),
        StatusCode::OK
    );

    match admin.reset_user(&UserId(Uuid::new_v4())).await {
        Err(ClientError::Api { status, error, .. }) => {
            assert_eq!(status, 404);
            assert_eq!(error, "not_found");
        }
        other => panic!("an unknown user gets no reset link, got {other:?}"),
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
    cli_loopback_login,
    cli_refresh_returns_a_working_token,
    loopback_state_mismatch_errors,
    admin_client_lists_and_creates_users,
    admin_client_maps_api_errors,
    admin_client_issues_reset_links,
);
