//! Passkey sign-in audit over HTTP, on both stores (issue #18). A successful sign-in records `user.signin`
//! in the same transaction as its session and passkey state, so an audit failure leaves no session, no
//! cookie and no passkey change. An admitted finish that is refused records `user.signin.failure` with a
//! fixed reason and the owner the presented credential resolved to (or no actor). Refusals that happen
//! before the charge, a malformed body, a server failure, and a rate-limit refusal record nothing.
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use common::*;
use hatid::UserId;
use hatid_server::config::RateLimits;
use hatid_server::store::{AdminAuthority, AuditEvent, AuditRow, NewUser};
use reqwest::StatusCode;
use reqwest::header::{CONTENT_TYPE, SET_COOKIE};
use serde_json::{Value, json};
use uuid::Uuid;

/// The fixed text of a refused sign-in. Asserted exactly, so no username or credential can leak into it.
const SIGNIN_FAILED: &str = "That passkey could not sign you in. Try again.";
/// The fixed text of an expired or already used ceremony.
const EXPIRED: &str = "That step took too long or was already used. Start again.";
const START: &str = "/signin/passkey/start";
const FINISH: &str = "/signin/passkey/finish";
const SUCCESS: &str = "user.signin";
const FAILURE: &str = "user.signin.failure";

/// Every audit event of the server's tenant, oldest first.
async fn audit(server: &TestServer) -> Vec<AuditRow> {
    server
        .app_state
        .store
        .list_audit(&server.app_state.tenant.id)
        .await
        .expect("list the audit events")
}

/// The sign-in events among `rows`, in order.
fn signins(rows: &[AuditRow]) -> Vec<&AuditRow> {
    rows.iter()
        .filter(|row| row.action == SUCCESS || row.action == FAILURE)
        .collect()
}

/// The ID of the user named `username`.
async fn user_id(server: &TestServer, username: &str) -> UserId {
    server
        .app_state
        .store
        .list_users(&server.app_state.tenant.id)
        .await
        .expect("list users")
        .into_iter()
        .find(|user| user.username == username)
        .unwrap_or_else(|| panic!("no user named {username}"))
        .id
}

/// Starts a sign-in with no cookie. Returns the ceremony ID and the request options.
async fn start(server: &TestServer) -> (Uuid, Value) {
    let anonymous = plain_client();
    let (status, started) = post_json(&anonymous, server, START, json!({"return_to": "/"})).await;
    assert_eq!(status, StatusCode::OK, "the sign-in start was refused");
    let ceremony = started["ceremony_id"]
        .as_str()
        .expect("a ceremony ID")
        .parse()
        .expect("a UUID ceremony ID");
    (ceremony, started["options"].clone())
}

/// The credential ID the authenticator signed with, as the request carries it.
fn credential_id(credential: &Value) -> String {
    credential["id"]
        .as_str()
        .expect("a credential ID")
        .to_owned()
}

/// Posts a finish request with no cookie and returns the status, the body and the `Set-Cookie` header.
async fn finish(
    server: &TestServer,
    ceremony: Uuid,
    credential: &Value,
) -> (StatusCode, Value, bool) {
    let anonymous = plain_client();
    let response = anonymous
        .post(server.base.join(FINISH).expect("the finish path"))
        .json(&json!({"ceremony_id": ceremony, "credential": credential}))
        .send()
        .await
        .expect("send the finish request");
    let status = response.status();
    let sets_cookie = response.headers().contains_key(SET_COOKIE);
    let body = response.json().await.unwrap_or(Value::Null);
    (status, body, sets_cookie)
}

/// Asserts that every row of `new` is a sign-in event with the given action, actor and detail, and
/// that none of its text carries the raw `secret`.
fn assert_event(
    row: &AuditRow,
    action: &str,
    actor: Option<&UserId>,
    detail: &Value,
    secret: Option<&str>,
) {
    assert!(
        row.action == action,
        "the audit action is not the expected one"
    );
    assert!(
        row.actor.as_ref() == actor,
        "the audit actor is not the expected one"
    );
    assert!(
        &row.detail == detail,
        "the audit detail is not the fixed one"
    );
    if let Some(secret) = secret {
        assert!(
            !format!("{row:?}").contains(secret),
            "a raw request value reached an audit row"
        );
    }
}

async fn success_records_one_event_for_its_user(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_admin, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    let alice = user_id(&server, "alice").await;
    let before = signins(&audit(&server).await).len();

    let _client = signin(&server, &mut passkey).await;

    let rows = audit(&server).await;
    let events = signins(&rows);
    assert_eq!(
        events.len(),
        before + 1,
        "unexpected number of sign-in events"
    );
    let event = events.last().expect("the sign-in event");
    assert_event(
        event,
        SUCCESS,
        Some(&alice),
        &json!({"method": "passkey"}),
        None,
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "the refusal matrix states each refusal case and its audit event in order"
)]
async fn refusals_record_fixed_reasons_and_nothing_else(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_admin, passkey) = register_admin_with_passkey(&server, "alice").await;
    let alice = user_id(&server, "alice").await;

    // An expired or unknown ceremony, with a credential that resolves to alice.
    let (_ceremony, options) = start(&server).await;
    let credential = passkey.sign_in(&server.base, &options, UserHandle::Owner);
    let secret = credential_id(&credential);
    let before = signins(&audit(&server).await).len();
    let (status, body, sets) = finish(&server, Uuid::new_v4(), &credential).await;
    assert_eq!(status, StatusCode::GONE, "unexpected sign-in status");
    assert!(
        body["error"].as_str() == Some(EXPIRED),
        "the refusal text is not the fixed one"
    );
    assert!(!sets, "a refused sign-in sets no cookie");
    let rows = audit(&server).await;
    let events = signins(&rows);
    assert_eq!(
        events.len(),
        before + 1,
        "unexpected number of sign-in events"
    );
    assert_event(
        events[before],
        FAILURE,
        Some(&alice),
        &json!({"reason": "ceremony_expired"}),
        Some(&secret),
    );

    // A credential signed for a different ceremony fails verification after the handle matches.
    let (ceremony, _options) = start(&server).await;
    let (_other, other_options) = start(&server).await;
    let credential = passkey.sign_in(&server.base, &other_options, UserHandle::Owner);
    let secret = credential_id(&credential);
    let before = signins(&audit(&server).await).len();
    let (status, body, _) = finish(&server, ceremony, &credential).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "unexpected sign-in status"
    );
    assert!(
        body["error"].as_str() == Some(SIGNIN_FAILED),
        "the refusal text is not the fixed one"
    );
    let rows = audit(&server).await;
    let events = signins(&rows);
    assert_eq!(
        events.len(),
        before + 1,
        "unexpected number of sign-in events"
    );
    assert_event(
        events[before],
        FAILURE,
        Some(&alice),
        &json!({"reason": "invalid_assertion"}),
        Some(&secret),
    );

    // The assertion names another user as its handle.
    let (ceremony, options) = start(&server).await;
    let other = Uuid::new_v4();
    let credential = passkey.sign_in(&server.base, &options, UserHandle::Other(other));
    let secret = credential_id(&credential);
    let before = signins(&audit(&server).await).len();
    let (status, body, _) = finish(&server, ceremony, &credential).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "unexpected sign-in status"
    );
    assert!(
        body["error"].as_str() == Some(SIGNIN_FAILED),
        "the refusal text is not the fixed one"
    );
    let rows = audit(&server).await;
    let events = signins(&rows);
    assert_eq!(
        events.len(),
        before + 1,
        "unexpected number of sign-in events"
    );
    assert_event(
        events[before],
        FAILURE,
        Some(&alice),
        &json!({"reason": "user_handle_mismatch"}),
        Some(&secret),
    );

    // A passkey no tenant user registered resolves to no owner, so the actor is none.
    let stranger = TestPasskey::resident();
    let (ceremony, options) = start(&server).await;
    let credential = stranger.sign_in(&server.base, &options, UserHandle::Absent);
    let secret = credential_id(&credential);
    let before = signins(&audit(&server).await).len();
    let (status, body, _) = finish(&server, ceremony, &credential).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "unexpected sign-in status"
    );
    assert!(
        body["error"].as_str() == Some(SIGNIN_FAILED),
        "the refusal text is not the fixed one"
    );
    let rows = audit(&server).await;
    let events = signins(&rows);
    assert_eq!(
        events.len(),
        before + 1,
        "unexpected number of sign-in events"
    );
    assert_event(
        events[before],
        FAILURE,
        None,
        &json!({"reason": "unknown_credential"}),
        Some(&secret),
    );
}

async fn malformed_and_server_failures_record_nothing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_admin, passkey) = register_admin_with_passkey(&server, "alice").await;
    let before = signins(&audit(&server).await).len();

    // A body that does not parse is rejected before the handler and records nothing.
    let malformed = plain_client()
        .post(server.base.join(FINISH).expect("the finish path"))
        .header(CONTENT_TYPE, "application/json")
        .body("{")
        .send()
        .await
        .expect("send the malformed body");
    assert!(
        malformed.status().is_client_error(),
        "{}",
        malformed.status()
    );

    // The account charge fails inside the handler. That is a server failure, not a sign-in failure.
    let (ceremony, options) = start(&server).await;
    let credential = passkey.sign_in(&server.base, &options, UserHandle::Owner);
    server
        .inject_rate_limit_fault(RateFault::Charge {
            scope: Some("account"),
        })
        .await;
    let (status, _body, sets) = finish(&server, ceremony, &credential).await;
    server.clear_rate_limit_faults().await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "unexpected sign-in status"
    );
    assert!(!sets, "a server failure sets no cookie");

    assert_eq!(
        signins(&audit(&server).await).len(),
        before,
        "no sign-in event for a malformed body or a server failure"
    );
}

async fn success_audit_failure_rolls_back_session_and_passkey(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_admin, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    let tenant = server.app_state.tenant.id.clone();
    let alice = user_id(&server, "alice").await;
    let store = &server.app_state.store;
    let passkey_before = store
        .passkeys_for_user(&tenant, &alice)
        .await
        .expect("passkeys");
    let sessions_before = store
        .list_sessions(&tenant, &alice, None)
        .await
        .expect("sessions")
        .len();
    let signins_before = signins(&audit(&server).await).len();

    let (ceremony, options) = start(&server).await;
    let credential = passkey.sign_in(&server.base, &options, UserHandle::Owner);
    server.inject_audit_fault(SUCCESS).await;
    let (status, _body, sets) = finish(&server, ceremony, &credential).await;
    server.clear_audit_fault(SUCCESS).await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "unexpected sign-in status"
    );
    assert!(!sets, "a sign-in whose audit failed sets no cookie");

    let store = &server.app_state.store;
    assert_eq!(
        store
            .list_sessions(&tenant, &alice, None)
            .await
            .expect("sessions")
            .len(),
        sessions_before,
        "the session was rolled back"
    );
    assert!(
        store
            .passkeys_for_user(&tenant, &alice)
            .await
            .expect("passkeys")
            == passkey_before,
        "the passkey state was rolled back"
    );
    assert_eq!(signins(&audit(&server).await).len(), signins_before);

    // With the fault gone, the same passkey signs in and records one event.
    let _client = signin(&server, &mut passkey).await;
    assert_eq!(signins(&audit(&server).await).len(), signins_before + 1);
}

async fn failure_audit_fault_keeps_the_same_refusal(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let _admin = register_admin_with_passkey(&server, "alice").await;
    let stranger = TestPasskey::resident();

    let (ceremony, options) = start(&server).await;
    let credential = stranger.sign_in(&server.base, &options, UserHandle::Absent);
    let (status, body, sets) = finish(&server, ceremony, &credential).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "unexpected sign-in status"
    );
    assert!(!sets);

    server.inject_audit_fault(FAILURE).await;
    let before = signins(&audit(&server).await).len();
    let (ceremony, options) = start(&server).await;
    let credential = stranger.sign_in(&server.base, &options, UserHandle::Absent);
    let (faulted_status, faulted_body, faulted_sets) = finish(&server, ceremony, &credential).await;
    server.clear_audit_fault(FAILURE).await;

    assert!(
        faulted_status == status,
        "the audit fault changed the refusal status"
    );
    assert!(
        faulted_body == body,
        "the audit fault changed the refusal body"
    );
    assert!(!faulted_sets);
    assert_eq!(
        signins(&audit(&server).await).len(),
        before,
        "the injected fault kept the event from being written"
    );
}

async fn throttled_sign_in_records_nothing(backend: Backend) {
    let options = TestOptions {
        rate_limits: Some(RateLimits {
            ip: 1000,
            account: 1,
            ..RateLimits::default()
        }),
        ..TestOptions::default()
    };
    let Some(server) = TestServer::try_start_with(backend, options).await else {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let (_admin, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    let _first = signin(&server, &mut passkey).await;
    let before = signins(&audit(&server).await).len();

    let (ceremony, options) = start(&server).await;
    let credential = passkey.sign_in(&server.base, &options, UserHandle::Owner);
    let (status, _body, sets) = finish(&server, ceremony, &credential).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "unexpected sign-in status"
    );
    assert!(!sets);
    assert_eq!(
        signins(&audit(&server).await).len(),
        before,
        "an admission refusal is not a sign-in failure"
    );
}

/// A user with no passkey yet, created in the store.
async fn bare_user(server: &TestServer, name: &str) -> UserId {
    server
        .app_state
        .store
        .create_user(
            &server.app_state.tenant.id,
            NewUser {
                username: name.to_owned(),
                email: None,
                email_verified: false,
                display_name: Some(name.to_owned()),
            },
        )
        .await
        .expect("create the user")
        .id
}

/// A valid passkey for a disabled account is refused after its assertion verifies. The refusal records one
/// `user.signin.failure` with the fixed reason `rejected`, for that user, and stores no session.
async fn disabled_account_is_refused_and_recorded(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_root, _passkey) = register_admin_with_passkey(&server, "root").await;
    let root = user_id(&server, "root").await;
    let bob = bare_user(&server, "bob").await;
    let passkey = enroll_user_passkey(&server, bob.clone()).await;
    let tenant = server.app_state.tenant.id.clone();
    let store = server.app_state.store.clone();
    store
        .set_user_enabled_audited(
            &tenant,
            &bob,
            false,
            &AdminAuthority {
                admin: root.clone(),
                access_generation: 0,
                session: None,
                access: None,
            },
            AuditEvent {
                actor: Some(root.clone()),
                action: "user.disable".to_owned(),
                detail: json!({ "user_id": bob.0.to_string() }),
            },
        )
        .await
        .expect("disable bob");
    let sessions_before = store
        .list_sessions(&tenant, &bob, None)
        .await
        .expect("sessions")
        .len();
    let before = signins(&audit(&server).await).len();

    let (ceremony, options) = start(&server).await;
    let credential = passkey.sign_in(&server.base, &options, UserHandle::Owner);
    let secret = credential_id(&credential);
    let (status, body, sets) = finish(&server, ceremony, &credential).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "unexpected sign-in status"
    );
    assert!(
        body["error"].as_str() == Some(SIGNIN_FAILED),
        "the refusal text is not the fixed one"
    );
    assert!(!sets, "a disabled account sets no cookie");

    let rows = audit(&server).await;
    let events = signins(&rows);
    assert_eq!(
        events.len(),
        before + 1,
        "unexpected number of sign-in events"
    );
    assert_event(
        events[before],
        FAILURE,
        Some(&bob),
        &json!({"reason": "rejected"}),
        Some(&secret),
    );
    assert_eq!(
        store
            .list_sessions(&tenant, &bob, None)
            .await
            .expect("sessions")
            .len(),
        sessions_before,
        "no session was stored for the disabled account"
    );
}

macro_rules! both_backends {
    ($($case:ident),+ $(,)?) => {
        $(
            mod $case {
                use super::*;

                #[tokio::test]
                async fn sqlite() {
                    $case(Backend::Sqlite).await;
                }

                #[tokio::test]
                async fn postgres() {
                    $case(Backend::Postgres).await;
                }
            }
        )+
    };
}

both_backends!(
    success_records_one_event_for_its_user,
    refusals_record_fixed_reasons_and_nothing_else,
    malformed_and_server_failures_record_nothing,
    success_audit_failure_rolls_back_session_and_passkey,
    failure_audit_fault_keeps_the_same_refusal,
    throttled_sign_in_records_nothing,
    disabled_account_is_refused_and_recorded,
);
