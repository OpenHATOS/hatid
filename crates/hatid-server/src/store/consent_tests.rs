//! Consent store contract (issue #19, CP1). Each case runs on SQLite and on PostgreSQL 17. The SQLite cases run
//! the implemented store. The PostgreSQL cases are still red until the PostgreSQL backend is implemented. When
//! `HATID_TEST_POSTGRES_URL` is unset, the PostgreSQL cases skip, as the other PostgreSQL contract cases do; the
//! PostgreSQL gate sets the variable and runs them with no skips.
use std::str::FromStr;
use std::sync::Arc;

use serde_json::json;
use sqlx::postgres::PgConnectOptions;
use time::Duration;
use uuid::Uuid;

use super::contract_tests::{create_postgres_schema, new_tenant, new_user_in};
use super::{
    AuditEvent, AuthCodeRow, CLIENT_CHANGED, CONSENT_CHANGED, ClientRow, CodeBinding,
    ConsentDecision, ConsentOutcome, ConsentRedirect, DynStore, NewConsentRequest, SessionRow,
    Store, StoreError, TenantId, UserId, hash_secret, now,
};
use crate::oidc::AUTH_CODE_TTL;

const APP: &str = "consent-app";
const REDIRECT: &str = "https://app.example/cb";
const SCOPE: &str = "openid offline_access";

/// The client `APP`, with consent skipped or required.
fn app(skip_consent: bool) -> ClientRow {
    ClientRow {
        id: APP.to_owned(),
        name: "Consent App".to_owned(),
        client_type: "public".to_owned(),
        secret_hash: None,
        redirect_uris_json: json!([REDIRECT]).to_string(),
        grant_types_json: json!(["authorization_code", "refresh_token"]).to_string(),
        scopes_json: json!(["openid", "offline_access", "hatid:admin"]).to_string(),
        post_logout_redirect_uris_json: "[]".to_owned(),
        skip_consent,
    }
}

/// A tenant with one user, `APP` registered and a live session `cookie-a` for the user.
async fn fixture(store: &DynStore, skip_consent: bool) -> (TenantId, UserId) {
    fixture_with_session_at(store, skip_consent, now()).await
}

/// Like [`fixture`], with the live session `cookie-a` begun at `begun`.
async fn fixture_with_session_at(
    store: &DynStore,
    skip_consent: bool,
    begun: time::OffsetDateTime,
) -> (TenantId, UserId) {
    let tenant = new_tenant(store, "default").await;
    let user = new_user_in(store, &tenant.id, "alice").await;
    store
        .upsert_client(&tenant.id, app(skip_consent))
        .await
        .expect("register the client");
    store
        .create_session(SessionRow {
            id_hash: hash_secret("cookie-a"),
            tenant_id: tenant.id.clone(),
            user_id: user.id.clone(),
            created_at: begun,
            expires_at: now() + Duration::hours(1),
        })
        .await
        .expect("create the session");
    (tenant.id, user.id)
}

fn request(forced: bool) -> NewConsentRequest {
    NewConsentRequest {
        client_id: APP.to_owned(),
        redirect_uri: REDIRECT.to_owned(),
        requested_scope: SCOPE.to_owned(),
        state: Some("state-1".to_owned()),
        nonce: Some("nonce-1".to_owned()),
        code_challenge: Some("challenge-1".to_owned()),
        forced,
        max_age: None,
        fresh_login: false,
    }
}

/// Creates a pending request for `cookie-a` and returns its ID.
async fn pending(store: &DynStore, tenant: &TenantId, user: &UserId, forced: bool) -> Uuid {
    store
        .create_consent_request(tenant, user, &hash_secret("cookie-a"), request(forced))
        .await
        .expect("create the consent request")
        .expect("the session is live for its user")
}

fn approve(code: &str) -> ConsentDecision {
    ConsentDecision::Approve {
        code_hash: hash_secret(code),
    }
}

fn redirect() -> ConsentRedirect {
    ConsentRedirect {
        redirect_uri: REDIRECT.to_owned(),
        state: Some("state-1".to_owned()),
    }
}

async fn approval_issues_one_redeemable_code_and_replay_is_unavailable(store: DynStore) {
    let (tenant, user) = fixture(&store, false).await;
    let request = pending(&store, &tenant, &user, false).await;

    let outcome = store
        .decide_consent(
            &tenant,
            request,
            &hash_secret("cookie-a"),
            approve("code-1"),
        )
        .await
        .expect("approve the request");
    assert_eq!(outcome, ConsentOutcome::Approved(redirect()));

    // The code redeems only with the binding it was issued for: the PKCE challenge, the redirect and the client.
    let audit = AuditEvent {
        actor: Some(user.clone()),
        action: "token.issued".to_owned(),
        detail: serde_json::json!({ "client_id": APP }),
    };
    let binding = |challenge: Option<&'static str>| CodeBinding {
        client_id: APP,
        grant: "authorization_code",
        secret_hash: None,
        redirect_uri: REDIRECT,
        challenge,
    };
    let refused = store
        .redeem_auth_code(
            &tenant,
            &hash_secret("code-1"),
            binding(Some("wrong-challenge")),
            None,
            audit.clone(),
        )
        .await
        .expect("a wrong verifier is not a database error");
    assert!(refused.is_none(), "a wrong PKCE verifier spends nothing");

    let code = store
        .redeem_auth_code(
            &tenant,
            &hash_secret("code-1"),
            binding(Some("challenge-1")),
            None,
            audit.clone(),
        )
        .await
        .expect("redeem the code")
        .expect("the right binding redeems the approved code");
    assert_eq!(code.scope, SCOPE);
    assert_eq!(code.nonce.as_deref(), Some("nonce-1"));
    assert_eq!(code.code_challenge.as_deref(), Some("challenge-1"));
    assert_eq!(code.user_id, user);
    assert!(
        code.session_public_id.is_some(),
        "the code is linked to its session"
    );
    let spent = store
        .redeem_auth_code(
            &tenant,
            &hash_secret("code-1"),
            binding(Some("challenge-1")),
            None,
            audit,
        )
        .await
        .expect("second redeem");
    assert!(spent.is_none(), "a redeemed code never redeems again");

    let replay = store
        .decide_consent(
            &tenant,
            request,
            &hash_secret("cookie-a"),
            approve("code-2"),
        )
        .await;
    assert!(
        matches!(replay, Err(StoreError::NotFound)),
        "a decided request is unavailable: {replay:?}"
    );
}

async fn denial_returns_the_redirect_and_issues_no_code(store: DynStore) {
    let (tenant, user) = fixture(&store, false).await;
    let request = pending(&store, &tenant, &user, false).await;

    let outcome = store
        .decide_consent(
            &tenant,
            request,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await
        .expect("deny the request");
    assert_eq!(outcome, ConsentOutcome::Denied(redirect()));

    let late = store
        .decide_consent(
            &tenant,
            request,
            &hash_secret("cookie-a"),
            approve("code-late"),
        )
        .await;
    assert!(matches!(late, Err(StoreError::NotFound)), "{late:?}");
    assert!(
        store
            .peek_auth_code(&tenant, &hash_secret("code-late"))
            .await
            .expect("peek the code")
            .is_none(),
        "a denied request never stores a code"
    );
}

async fn skip_and_consent_admissions_stay_separate(store: DynStore) {
    let (tenant, user) = fixture(&store, false).await;
    let code = AuthCodeRow {
        session_public_id: None,
        code_hash: hash_secret("code-skip"),
        tenant_id: tenant.clone(),
        client_id: APP.to_owned(),
        user_id: user.clone(),
        redirect_uri: REDIRECT.to_owned(),
        scope: SCOPE.to_owned(),
        nonce: None,
        code_challenge: None,
        auth_time: now(),
        expires_at: now() + Duration::minutes(10),
        used_at: None,
    };
    let skipped = store
        .create_auth_code_for_session(code, &hash_secret("cookie-a"))
        .await;
    assert!(
        matches!(skipped, Err(StoreError::Conflict(ref m)) if m == CLIENT_CHANGED),
        "the skip path refuses a client that requires consent: {skipped:?}"
    );

    store
        .upsert_client(&tenant, app(true))
        .await
        .expect("make the client skip consent");
    let refused = store
        .create_consent_request(&tenant, &user, &hash_secret("cookie-a"), request(false))
        .await;
    assert!(
        matches!(refused, Err(StoreError::Conflict(ref m)) if m == CLIENT_CHANGED),
        "a request without force is refused for a skip client: {refused:?}"
    );
}

async fn forced_consent_refuses_a_skip_flag_change(store: DynStore) {
    let (tenant, user) = fixture(&store, true).await;
    let request = store
        .create_consent_request(&tenant, &user, &hash_secret("cookie-a"), request(true))
        .await
        .expect("create the forced request")
        .expect("the session is live");

    store
        .upsert_client(&tenant, app(false))
        .await
        .expect("flip the client to require consent");
    let flipped = store
        .decide_consent(
            &tenant,
            request,
            &hash_secret("cookie-a"),
            approve("code-flip"),
        )
        .await;
    assert!(
        matches!(flipped, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "a changed consent flag refuses the approval: {flipped:?}"
    );

    store
        .upsert_client(&tenant, app(true))
        .await
        .expect("restore the registration");
    let outcome = store
        .decide_consent(
            &tenant,
            request,
            &hash_secret("cookie-a"),
            approve("code-forced"),
        )
        .await
        .expect("the restored registration approves the kept request");
    assert_eq!(outcome, ConsentOutcome::Approved(redirect()));
}

async fn sqlite_store() -> DynStore {
    Arc::new(
        super::sqlite::SqliteStore::in_memory()
            .await
            .expect("open in-memory SQLite"),
    )
}

async fn postgres_store() -> Option<DynStore> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL consent tests: HATID_TEST_POSTGRES_URL is not set");
        return None;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    Some(Arc::new(
        super::postgres::PgStore::connect_with(options)
            .await
            .expect("open PostgreSQL store"),
    ))
}

macro_rules! consent_cases {
    ($($name:ident),+ $(,)?) => {
        mod sqlite {
            $(
                #[tokio::test]
                async fn $name() {
                    super::$name(super::sqlite_store().await).await;
                }
            )+
        }
        mod postgres {
            $(
                #[tokio::test]
                async fn $name() {
                    let Some(store) = super::postgres_store().await else {
                        return;
                    };
                    super::$name(store).await;
                }
            )+
        }
    };
}

async fn max_age_zero_needs_a_fresh_login_and_then_approves(store: DynStore) {
    let (tenant, user) = fixture(&store, false).await;
    let stale = store
        .create_consent_request(
            &tenant,
            &user,
            &hash_secret("cookie-a"),
            NewConsentRequest {
                max_age: Some(0),
                ..request(false)
            },
        )
        .await;
    assert!(
        matches!(stale, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "max_age=0 without a fresh sign-in is refused at creation: {stale:?}"
    );

    let fresh = store
        .create_consent_request(
            &tenant,
            &user,
            &hash_secret("cookie-a"),
            NewConsentRequest {
                max_age: Some(0),
                fresh_login: true,
                ..request(false)
            },
        )
        .await
        .expect("create the fresh-login request")
        .expect("the session is live");
    let outcome = store
        .decide_consent(
            &tenant,
            fresh,
            &hash_secret("cookie-a"),
            approve("code-zero"),
        )
        .await
        .expect("a fresh-login request approves at max_age=0");
    assert_eq!(outcome, ConsentOutcome::Approved(redirect()));
}

async fn creation_refuses_a_session_over_its_positive_max_age(store: DynStore) {
    let (tenant, user) =
        fixture_with_session_at(&store, false, now() - Duration::minutes(10)).await;
    let over = store
        .create_consent_request(
            &tenant,
            &user,
            &hash_secret("cookie-a"),
            NewConsentRequest {
                max_age: Some(60),
                ..request(false)
            },
        )
        .await;
    assert!(
        matches!(over, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "a session older than max_age is refused under the lock: {over:?}"
    );
    let unlimited = store
        .create_consent_request(&tenant, &user, &hash_secret("cookie-a"), request(false))
        .await
        .expect("no max_age is not judged");
    assert!(unlimited.is_some());
}

async fn approval_code_expires_a_fixed_lifetime_after_the_decision(store: DynStore) {
    let (tenant, user) = fixture(&store, false).await;
    let request = pending(&store, &tenant, &user, false).await;
    store
        .decide_consent(
            &tenant,
            request,
            &hash_secret("cookie-a"),
            approve("code-ttl"),
        )
        .await
        .expect("approve the request");
    let code = store
        .peek_auth_code(&tenant, &hash_secret("code-ttl"))
        .await
        .expect("peek the code")
        .expect("the approved code is stored");
    assert!(
        code.expires_at <= now() + AUTH_CODE_TTL,
        "the store sets the code's lifetime from the clock under the lock"
    );
    assert!(
        code.expires_at > now(),
        "the code is redeemable when issued"
    );
}

async fn deny_after_a_scope_change_still_denies(store: DynStore) {
    let (tenant, user) = fixture(&store, false).await;
    let request = pending(&store, &tenant, &user, false).await;
    let mut narrowed = app(false);
    narrowed.scopes_json = json!(["openid"]).to_string();
    store
        .upsert_client(&tenant, narrowed)
        .await
        .expect("narrow the client's scopes");
    let outcome = store
        .decide_consent(
            &tenant,
            request,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await
        .expect("a denial needs no scope match");
    assert_eq!(outcome, ConsentOutcome::Denied(redirect()));
}

async fn deny_refuses_a_removed_redirect_and_keeps_the_request(store: DynStore) {
    let (tenant, user) = fixture(&store, false).await;
    let request = pending(&store, &tenant, &user, false).await;
    let mut unregistered = app(false);
    unregistered.redirect_uris_json = json!([]).to_string();
    store
        .upsert_client(&tenant, unregistered)
        .await
        .expect("remove the redirect");
    let refused = store
        .decide_consent(
            &tenant,
            request,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await;
    assert!(
        matches!(refused, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "a denial to an unregistered redirect is refused: {refused:?}"
    );
    store
        .upsert_client(&tenant, app(false))
        .await
        .expect("restore the registration");
    let outcome = store
        .decide_consent(
            &tenant,
            request,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await
        .expect("the restored redirect denies the kept request");
    assert_eq!(outcome, ConsentOutcome::Denied(redirect()));
}

consent_cases!(
    approval_issues_one_redeemable_code_and_replay_is_unavailable,
    denial_returns_the_redirect_and_issues_no_code,
    skip_and_consent_admissions_stay_separate,
    forced_consent_refuses_a_skip_flag_change,
    max_age_zero_needs_a_fresh_login_and_then_approves,
    creation_refuses_a_session_over_its_positive_max_age,
    approval_code_expires_a_fixed_lifetime_after_the_decision,
    deny_after_a_scope_change_still_denies,
    deny_refuses_a_removed_redirect_and_keeps_the_request,
);

/// Denial after the request's positive `max_age` has passed. The store has no clock seam, so the session and the
/// snapshot's `auth_time` are aged together, as a decision after the limit would see them: the session is still
/// the bound one, and only the freshness differs. Approval is refused; denial still answers.
#[tokio::test]
async fn sqlite_deny_after_max_age_has_passed_still_denies() {
    let store = Arc::new(
        super::sqlite::SqliteStore::in_memory()
            .await
            .expect("open in-memory SQLite"),
    );
    let dyn_store: DynStore = store.clone();
    let (tenant, user) = fixture(&dyn_store, false).await;
    let request = store
        .create_consent_request(
            &tenant,
            &user,
            &hash_secret("cookie-a"),
            NewConsentRequest {
                max_age: Some(60),
                ..request(false)
            },
        )
        .await
        .expect("create the request")
        .expect("the session is live");

    let aged = now() - Duration::minutes(10);
    let pool = store.pool_for_tests();
    sqlx::query("UPDATE sessions SET created_at = ?1 WHERE id_hash = ?2")
        .bind(super::sqlite::encode_ts(aged))
        .bind(hash_secret("cookie-a").as_str())
        .execute(pool)
        .await
        .expect("age the session");
    let state: String =
        sqlx::query_scalar("SELECT state_json FROM webauthn_ceremonies WHERE id = ?1")
            .bind(request.to_string())
            .fetch_one(pool)
            .await
            .expect("read the snapshot");
    let mut snapshot: serde_json::Value = serde_json::from_str(&state).expect("a snapshot");
    snapshot["auth_time_nanos"] = json!(aged.unix_timestamp_nanos());
    sqlx::query("UPDATE webauthn_ceremonies SET state_json = ?1 WHERE id = ?2")
        .bind(snapshot.to_string())
        .bind(request.to_string())
        .execute(pool)
        .await
        .expect("age the snapshot to match");

    let approved = store
        .decide_consent(
            &tenant,
            request,
            &hash_secret("cookie-a"),
            approve("code-old"),
        )
        .await;
    assert!(
        matches!(approved, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "approval past max_age is refused: {approved:?}"
    );
    let denied = store
        .decide_consent(
            &tenant,
            request,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await
        .expect("denial past max_age still answers");
    assert_eq!(denied, ConsentOutcome::Denied(redirect()));
}
