//! Consent store contract (issue #19, CP1). Each case runs on SQLite and on PostgreSQL 17. The cases are red
//! until `create_consent_request` and `decide_consent` are implemented: the backend stubs refuse everything.
//! The PostgreSQL cases never skip: `HATID_TEST_POSTGRES_URL` must name a PostgreSQL 17 test server.
use std::str::FromStr;
use std::sync::Arc;

use serde_json::json;
use sqlx::postgres::PgConnectOptions;
use time::Duration;
use uuid::Uuid;

use super::contract_tests::{create_postgres_schema, new_tenant, new_user_in};
use super::{
    AuthCodeRow, CLIENT_CHANGED, CONSENT_CHANGED, ClientRow, ConsentDecision, ConsentOutcome,
    ConsentRedirect, DynStore, NewConsentRequest, SessionRow, StoreError, TenantId, UserId,
    hash_secret, now,
};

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
            created_at: now(),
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
        code_expires_at: now() + Duration::minutes(10),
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

    let code = store
        .consume_auth_code(&tenant, &hash_secret("code-1"))
        .await
        .expect("consume the code")
        .expect("the approved code is stored");
    assert_eq!(code.scope, SCOPE);
    assert_eq!(code.nonce.as_deref(), Some("nonce-1"));
    assert_eq!(code.code_challenge.as_deref(), Some("challenge-1"));
    assert_eq!(code.user_id, user);
    assert!(
        code.session_public_id.is_some(),
        "the code is linked to its session"
    );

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

async fn postgres_store() -> DynStore {
    let url = std::env::var("HATID_TEST_POSTGRES_URL").expect(
        "HATID_TEST_POSTGRES_URL names a PostgreSQL 17 test server; the consent cases never skip",
    );
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    Arc::new(
        super::postgres::PgStore::connect_with(options)
            .await
            .expect("open PostgreSQL store"),
    )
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
                    super::$name(super::postgres_store().await).await;
                }
            )+
        }
    };
}

consent_cases!(
    approval_issues_one_redeemable_code_and_replay_is_unavailable,
    denial_returns_the_redirect_and_issues_no_code,
    skip_and_consent_admissions_stay_separate,
    forced_consent_refuses_a_skip_flag_change,
);
