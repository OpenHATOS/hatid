//! End-to-end checks for the client library against a live server: the loopback sign-in, refresh,
//! and the admin client. Each case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL`
//! is set.

mod common;

use common::*;
use hatid::admin::{
    CreateClientRequest, CreateUserRequest, RevokeAllSessionsResponse, RevokeSessionResponse,
    SessionRevokeOutcome, UpdateClientRequest,
};
use hatid::client::{AdminClient, ClientError, refresh};
use hatid::{ADMIN_SCOPE, CLI_CLIENT_ID, ClientId, SessionId, UserId};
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
    assert!(
        link.contains("/enroll?token="),
        "a created user's enrollment link is an enrollment page link"
    );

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

/// The typed client manages registered clients through the admin API: each lifecycle call returns the typed
/// response, the one-time secret appears only in create and rotate, a refusal maps to a typed API error, and
/// the built-in client is refused for every change.
async fn admin_client_manages_registered_clients(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = cli_login(&server, &browser).await;
    let admin = AdminClient::new(server.base.clone(), tokens.access_token.clone());
    let redirect = "https://app.example.test/callback".to_owned();

    let created = admin
        .create_client(&CreateClientRequest {
            id_token_signed_response_alg: None,
            target_client_id: None,
            post_logout_redirect_uris: None,
            name: "Vault".to_owned(),
            client_type: "confidential".to_owned(),
            redirect_uris: vec![redirect.clone()],
            grant_types: None,
            scopes: Some(vec!["openid".to_owned(), "offline_access".to_owned()]),
            skip_consent: true,
        })
        .await
        .expect("create a confidential client");
    let secret = created
        .client_secret
        .clone()
        .expect("a confidential client gets its secret once");
    assert_eq!(created.client.client_type, "confidential");
    assert!(
        !format!("{created:?}").contains(&secret),
        "the debug output hides the secret"
    );
    let id: ClientId = created.client.id.clone();

    let public = admin
        .create_client(&CreateClientRequest {
            id_token_signed_response_alg: None,
            target_client_id: None,
            post_logout_redirect_uris: None,
            name: "Notes".to_owned(),
            client_type: "public".to_owned(),
            redirect_uris: vec![redirect.clone()],
            grant_types: None,
            scopes: None,
            skip_consent: false,
        })
        .await
        .expect("create a public client");
    assert_eq!(public.client_secret, None, "a public client has no secret");

    let listed = admin.list_clients().await.expect("list the clients");
    assert_eq!(listed.len(), 3, "the built-in client and the two new ones");
    assert!(listed.iter().any(|client| client.id == id));
    let shown = admin.show_client(&id).await.expect("show the client");
    assert_eq!(shown, created.client, "show returns the registration");

    let renamed = admin
        .update_client(
            &id,
            &UpdateClientRequest {
                id_token_signed_response_alg: None,
                name: Some("Vault two".to_owned()),
                ..UpdateClientRequest::default()
            },
        )
        .await
        .expect("rename the client");
    assert_eq!(renamed.name, "Vault two");
    assert_eq!(renamed.redirect_uris, vec![redirect.clone()]);

    let rotated = admin
        .rotate_client_secret(&id)
        .await
        .expect("rotate the secret");
    assert_ne!(rotated.client_secret, secret, "the new secret differs");
    assert!(
        !format!("{rotated:?}").contains(&rotated.client_secret),
        "the rotation debug output hides the secret"
    );

    admin.delete_client(&id).await.expect("delete the client");
    match admin
        .show_client(&id)
        .await
        .expect_err("a deleted client is gone")
    {
        ClientError::Api { status, error, .. } => {
            assert_eq!(status, 404);
            assert_eq!(error, "not_found");
        }
        other => panic!("expected not found, got {other:?}"),
    }
}

/// The typed client maps each refusal of the admin API to a typed error with its status and code: a public
/// client has no secret to rotate, the built-in client cannot change, and a rule-breaking registration is
/// refused with every field checked.
async fn admin_client_maps_client_refusals(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = cli_login(&server, &browser).await;
    let admin = AdminClient::new(server.base.clone(), tokens.access_token.clone());
    let public = admin
        .create_client(&CreateClientRequest {
            id_token_signed_response_alg: None,
            target_client_id: None,
            post_logout_redirect_uris: None,
            name: "Notes".to_owned(),
            client_type: "public".to_owned(),
            redirect_uris: vec!["https://app.example.test/callback".to_owned()],
            grant_types: None,
            scopes: None,
            skip_consent: false,
        })
        .await
        .expect("create a public client");

    match admin
        .rotate_client_secret(&public.client.id)
        .await
        .expect_err("a public client has no secret to rotate")
    {
        ClientError::Api { status, error, .. } => {
            assert_eq!(status, 409);
            assert_eq!(error, "conflict");
        }
        other => panic!("expected a conflict, got {other:?}"),
    }
    match admin
        .update_client(
            &ClientId(CLI_CLIENT_ID.to_owned()),
            &UpdateClientRequest {
                id_token_signed_response_alg: None,
                name: Some("Renamed".to_owned()),
                ..UpdateClientRequest::default()
            },
        )
        .await
        .expect_err("the built-in client is immutable")
    {
        ClientError::Api { status, .. } => assert_eq!(status, 409),
        other => panic!("expected a conflict, got {other:?}"),
    }
    match admin
        .create_client(&CreateClientRequest {
            id_token_signed_response_alg: None,
            target_client_id: None,
            post_logout_redirect_uris: None,
            name: "Bad".to_owned(),
            client_type: "public".to_owned(),
            redirect_uris: vec!["https://app.example.test/cb#fragment".to_owned()],
            grant_types: None,
            scopes: None,
            skip_consent: false,
        })
        .await
        .expect_err("a fragment in a redirect is refused")
    {
        ClientError::Api { status, error, .. } => {
            assert_eq!(status, 422);
            assert_eq!(error, "validation");
        }
        other => panic!("expected a validation error, got {other:?}"),
    }
}

/// The typed client lists a user's sessions, ends one, and ends all of them. Its results and refusals follow
/// the HTTP contract: a repeated end is `already_ended`, an unknown user or session is a 404, and an
/// administrator who ends her own session is refused on her next call.
async fn admin_client_manages_user_sessions(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (browser, _alice_passkey) = register_admin_with_passkey(&server, "alice").await;
    let tokens = cli_login(&server, &browser).await;
    let admin = AdminClient::new(server.base.clone(), tokens.access_token.clone());
    let alice = admin.whoami().await.expect("whoami").user.id;
    let bob = admin
        .create_user(&CreateUserRequest {
            username: "bob".to_owned(),
            email: None,
            display_name: None,
        })
        .await
        .expect("create bob")
        .user
        .id;
    let mut bob_passkey = enroll_user_passkey(&server, bob.clone()).await;
    let _bob_browser = signin(&server, &mut bob_passkey).await;

    let listed = admin
        .list_user_sessions(&bob)
        .await
        .expect("list bob's sessions");
    assert_eq!(listed.len(), 1, "bob has one live session");
    assert!(listed[0].active && !listed[0].current);
    let session = listed[0].id.clone();

    let ended = admin
        .revoke_user_session(&bob, &session)
        .await
        .expect("end bob's session");
    assert_eq!(
        ended,
        RevokeSessionResponse {
            id: session.clone(),
            outcome: SessionRevokeOutcome::Revoked,
            auth_codes: 0,
            refresh_tokens: 0,
        }
    );
    let again = admin
        .revoke_user_session(&bob, &session)
        .await
        .expect("a repeated end is not an error");
    assert_eq!(again.outcome, SessionRevokeOutcome::AlreadyEnded);

    let all = admin
        .revoke_all_user_sessions(&bob)
        .await
        .expect("end all of bob's sessions");
    assert_eq!(
        all,
        RevokeAllSessionsResponse {
            sessions: 0,
            auth_codes: 0,
            refresh_tokens: 0,
            access_generation_bumped: true,
        }
    );

    match admin.list_user_sessions(&UserId(Uuid::new_v4())).await {
        Err(ClientError::Api { status, error, .. }) => {
            assert_eq!(status, 404);
            assert_eq!(error, "not_found");
        }
        other => panic!("expected a not-found error for an unknown user, got {other:?}"),
    }
    match admin
        .revoke_user_session(&bob, &SessionId(Uuid::new_v4()))
        .await
    {
        Err(ClientError::Api { status, .. }) => assert_eq!(status, 404),
        other => panic!("expected a not-found error for an unknown session, got {other:?}"),
    }

    let own = admin
        .list_user_sessions(&alice)
        .await
        .expect("list alice's sessions")
        .remove(0)
        .id;
    admin
        .revoke_user_session(&alice, &own)
        .await
        .expect("an administrator may end her own session");
    match admin.whoami().await {
        Err(ClientError::Api { status, .. }) => assert_eq!(status, 401),
        other => panic!("expected her old bearer to be refused, got {other:?}"),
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
    admin_client_manages_registered_clients,
    admin_client_maps_client_refusals,
    admin_client_manages_user_sessions,
);
