//! Consent store contract (issue #19). Each case runs on SQLite and on PostgreSQL 17, with both backends
//! implemented. When `HATID_TEST_POSTGRES_URL` is unset, the PostgreSQL cases skip, as the other PostgreSQL
//! contract cases do; the PostgreSQL gate sets the variable and runs them with no skips.
use std::str::FromStr;
use std::sync::Arc;

use serde_json::json;
use sqlx::Connection;
use sqlx::postgres::{PgConnectOptions, PgConnection};
use time::Duration;
use uuid::Uuid;

use super::contract_tests::{
    create_postgres_schema, first_poll_is_pending, future, new_tenant, new_user_in,
    pg_lock_fixture_with, reset_completion, reset_issue_audit, reset_link, rival_locks_client,
    rival_locks_user, wait_for_lock_waiters,
};
use super::{
    AdminAuthority, AuditEvent, AuthCodeRow, CLIENT_CHANGED, CONSENT_CHANGED, CONSENT_KIND,
    ClientRow, CodeBinding, ConsentDecision, ConsentOutcome, ConsentRedirect, ConsentView,
    DynStore, NewConsentRequest, PasskeyRow, RefreshTokenRow, SessionActor, SessionRow, Store,
    StoreError, TenantId, UserId, hash_secret, now,
};
use crate::oidc::AUTH_CODE_TTL;
use hatid::ADMINS_GROUP;

const APP: &str = "consent-app";
const REDIRECT: &str = "https://app.example/cb";
const SCOPE: &str = "openid offline_access";

/// The client `APP`, with consent skipped or required.
fn app(skip_consent: bool) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: None,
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

// ---- matrix: both backends, shared fixture ----------------------------------------------------

/// A registration change for the matrix: takes the current client and returns the changed one.
type Mutate = fn(ClientRow) -> ClientRow;

/// Raw access for the rows no public call can age or tamper with. Test-only, per backend.
#[derive(Clone)]
enum Raw {
    Sqlite(sqlx::SqlitePool),
    Postgres(sqlx::PgPool),
}

impl Raw {
    async fn set_expiry(&self, id: Uuid, at: time::OffsetDateTime) {
        match self {
            Raw::Sqlite(pool) => {
                sqlx::query("UPDATE webauthn_ceremonies SET expires_at = ?1 WHERE id = ?2")
                    .bind(super::sqlite::encode_ts(at))
                    .bind(id.to_string())
                    .execute(pool)
                    .await
                    .map(|_| ())
                    .expect("age the pending request");
            }
            Raw::Postgres(pool) => {
                sqlx::query("UPDATE webauthn_ceremonies SET expires_at = $1 WHERE id = $2")
                    .bind(at)
                    .bind(id)
                    .execute(pool)
                    .await
                    .map(|_| ())
                    .expect("age the pending request");
            }
        }
    }

    async fn state_of(&self, id: Uuid) -> String {
        let read: Result<String, sqlx::Error> = match self {
            Raw::Sqlite(pool) => {
                sqlx::query_scalar("SELECT state_json FROM webauthn_ceremonies WHERE id = ?1")
                    .bind(id.to_string())
                    .fetch_one(pool)
                    .await
            }
            Raw::Postgres(pool) => {
                sqlx::query_scalar("SELECT state_json FROM webauthn_ceremonies WHERE id = $1")
                    .bind(id)
                    .fetch_one(pool)
                    .await
            }
        };
        read.expect("read the snapshot")
    }

    async fn set_state(&self, id: Uuid, json: &str) {
        match self {
            Raw::Sqlite(pool) => {
                sqlx::query("UPDATE webauthn_ceremonies SET state_json = ?1 WHERE id = ?2")
                    .bind(json)
                    .bind(id.to_string())
                    .execute(pool)
                    .await
                    .map(|_| ())
                    .expect("write the snapshot");
            }
            Raw::Postgres(pool) => {
                sqlx::query("UPDATE webauthn_ceremonies SET state_json = $1 WHERE id = $2")
                    .bind(json)
                    .bind(id)
                    .execute(pool)
                    .await
                    .map(|_| ())
                    .expect("write the snapshot");
            }
        }
    }

    /// Writes the registered redirect list of `client` as a stored row, bypassing admin validation, as a legacy
    /// registration could hold it.
    async fn set_client_redirects(&self, client: &str, json: &str) {
        match self {
            Raw::Sqlite(pool) => {
                sqlx::query("UPDATE clients SET redirect_uris_json = ?1 WHERE id = ?2")
                    .bind(json)
                    .bind(client)
                    .execute(pool)
                    .await
                    .map(|_| ())
                    .expect("write the registration");
            }
            Raw::Postgres(pool) => {
                sqlx::query("UPDATE clients SET redirect_uris_json = $1 WHERE id = $2")
                    .bind(json)
                    .bind(client)
                    .execute(pool)
                    .await
                    .map(|_| ())
                    .expect("write the registration");
            }
        }
    }

    async fn age_session(&self, raw_cookie: &str, created_at: time::OffsetDateTime) {
        match self {
            Raw::Sqlite(pool) => {
                sqlx::query("UPDATE sessions SET created_at = ?1 WHERE id_hash = ?2")
                    .bind(super::sqlite::encode_ts(created_at))
                    .bind(hash_secret(raw_cookie).as_str())
                    .execute(pool)
                    .await
                    .map(|_| ())
                    .expect("age the session");
            }
            Raw::Postgres(pool) => {
                sqlx::query("UPDATE sessions SET created_at = $1 WHERE id_hash = $2")
                    .bind(created_at)
                    .bind(hash_secret(raw_cookie).as_str())
                    .execute(pool)
                    .await
                    .map(|_| ())
                    .expect("age the session");
            }
        }
    }
}

struct Backend {
    store: DynStore,
    raw: Raw,
}

async fn sqlite_backend() -> Backend {
    let concrete = Arc::new(
        super::sqlite::SqliteStore::in_memory()
            .await
            .expect("open in-memory SQLite"),
    );
    let raw = Raw::Sqlite(concrete.pool_for_tests().clone());
    let store: DynStore = concrete;
    Backend { store, raw }
}

async fn postgres_backend() -> Option<Backend> {
    let Ok(url) = std::env::var("HATID_TEST_POSTGRES_URL") else {
        eprintln!("skipping PostgreSQL consent matrix: HATID_TEST_POSTGRES_URL is not set");
        return None;
    };
    let schema = create_postgres_schema(&url).await;
    let options = PgConnectOptions::from_str(&url)
        .expect("valid test PostgreSQL URL")
        .options([("search_path", schema.as_str())]);
    let concrete = Arc::new(
        super::postgres::PgStore::connect_with(options)
            .await
            .expect("open PostgreSQL store"),
    );
    let raw = Raw::Postgres(concrete.pool_for_tests().clone());
    let store: DynStore = concrete;
    Some(Backend { store, raw })
}

macro_rules! backend_cases {
    ($($name:ident),+ $(,)?) => {
        mod sqlite_matrix {
            $(
                #[tokio::test]
                async fn $name() {
                    super::$name(super::sqlite_backend().await).await;
                }
            )+
        }
        mod postgres_matrix {
            $(
                #[tokio::test]
                async fn $name() {
                    let Some(backend) = super::postgres_backend().await else {
                        return;
                    };
                    super::$name(backend).await;
                }
            )+
        }
    };
}

fn audit(actor: &UserId, action: &str) -> AuditEvent {
    AuditEvent {
        actor: Some(actor.clone()),
        action: action.to_owned(),
        detail: json!({}),
    }
}

fn passkey(user: &UserId, credential: &str) -> PasskeyRow {
    PasskeyRow {
        id: Uuid::new_v4(),
        user_id: UserId(user.0),
        credential_id: credential.to_owned(),
        passkey_json: "{}".to_owned(),
        name: "test passkey".to_owned(),
        created_at: now(),
        last_used_at: None,
    }
}

/// An enabled administrator at generation 0, a member of `hatid-admins` with a passkey.
async fn admin_in(store: &DynStore, tenant: &TenantId, name: &str) -> (UserId, AdminAuthority) {
    let user = new_user_in(store, tenant, name).await;
    store
        .add_passkey(tenant, passkey(&user.id, &format!("cred-{name}")))
        .await
        .expect("add passkey");
    let admins = store
        .ensure_group(tenant, ADMINS_GROUP)
        .await
        .expect("ensure admins");
    store
        .add_member(&admins, &user.id)
        .await
        .expect("add admin");
    let id = user.id.clone();
    (
        id.clone(),
        AdminAuthority {
            admin: id,
            access_generation: 0,
            session: None,
            access: None,
        },
    )
}

async fn decide_approve(
    store: &DynStore,
    tenant: &TenantId,
    pending: Uuid,
    cookie: &str,
    code: &str,
) -> Result<ConsentOutcome, StoreError> {
    store
        .decide_consent(tenant, pending, &hash_secret(cookie), approve(code))
        .await
}

async fn code_stored(store: &DynStore, tenant: &TenantId, code: &str) -> bool {
    store
        .peek_auth_code(tenant, &hash_secret(code))
        .await
        .expect("peek the code")
        .is_some()
}

async fn second_session(store: &DynStore, tenant: &TenantId, user: &UserId, raw: &str) {
    store
        .create_session(SessionRow {
            id_hash: hash_secret(raw),
            tenant_id: tenant.clone(),
            user_id: user.clone(),
            created_at: now(),
            expires_at: now() + Duration::hours(1),
        })
        .await
        .expect("create the session");
}

fn with_scope(scope: &str) -> NewConsentRequest {
    NewConsentRequest {
        requested_scope: scope.to_owned(),
        ..request(false)
    }
}

/// Truncated to microseconds, the precision both backends store, so a value written by the test reads back equal.
fn micro(at: time::OffsetDateTime) -> time::OffsetDateTime {
    let ns = at.nanosecond();
    at.replace_nanosecond(ns - ns % 1_000)
        .expect("a truncated nanosecond is in range")
}

async fn other_tenant_and_user_see_no_request(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let pending_a = pending(&store, &tenant, &user, false).await;
    let other = new_tenant(&store, "other").await;
    let bob = new_user_in(&store, &other.id, "bob").await;
    store
        .upsert_client(
            &other.id,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                redirect_uris_json: json!(["https://other.example/cb"]).to_string(),
                ..app(false)
            },
        )
        .await
        .expect("register the other tenant's client");
    second_session(&store, &other.id, &bob.id, "cookie-b").await;

    // The other tenant's client admits this redirect, so the answer is the lost session, not a changed client.
    let wrong_tenant = store
        .create_consent_request(
            &other.id,
            &user,
            &hash_secret("cookie-a"),
            NewConsentRequest {
                redirect_uri: "https://other.example/cb".to_owned(),
                ..request(false)
            },
        )
        .await
        .expect("a session of another tenant is not an error");
    assert!(
        wrong_tenant.is_none(),
        "alice's session is not live in the other tenant"
    );
    let wrong_user = store
        .create_consent_request(&tenant, &bob.id, &hash_secret("cookie-b"), request(false))
        .await
        .expect("another tenant's user is not an error");
    assert!(
        wrong_user.is_none(),
        "bob's session does not make a request in this tenant"
    );
    let own_client = store
        .create_consent_request(&other.id, &bob.id, &hash_secret("cookie-b"), request(false))
        .await;
    assert!(
        matches!(own_client, Err(StoreError::Conflict(ref m)) if m == CLIENT_CHANGED),
        "the other tenant's client does not register this tenant's redirect: unexpected result"
    );

    let foreign = store
        .decide_consent(
            &other.id,
            pending_a,
            &hash_secret("cookie-b"),
            approve("code-foreign"),
        )
        .await;
    assert!(
        matches!(foreign, Err(StoreError::NotFound)),
        "unexpected result"
    );
    assert!(!code_stored(&store, &tenant, "code-foreign").await);
    let decided = decide_approve(&store, &tenant, pending_a, "cookie-a", "code-home").await;
    assert_eq!(
        decided.expect("the home tenant still decides"),
        ConsentOutcome::Approved(redirect())
    );
}

async fn wrong_session_or_user_is_not_found_and_the_request_survives(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    second_session(&store, &tenant, &user, "cookie-a2").await;
    let bob = new_user_in(&store, &tenant, "bob").await;
    second_session(&store, &tenant, &bob.id, "cookie-b").await;

    for cookie in ["cookie-a2", "cookie-b", "no-such-cookie"] {
        let approved = decide_approve(&store, &tenant, request_id, cookie, "code-wrong").await;
        assert!(
            matches!(approved, Err(StoreError::NotFound)),
            "a wrong session is not found"
        );
        let denied = store
            .decide_consent(
                &tenant,
                request_id,
                &hash_secret(cookie),
                ConsentDecision::Deny,
            )
            .await;
        assert!(
            matches!(denied, Err(StoreError::NotFound)),
            "a wrong session cannot deny"
        );
    }
    assert!(
        !code_stored(&store, &tenant, "code-wrong").await,
        "no wrong session stores a code"
    );
    let stolen = store
        .create_consent_request(&tenant, &bob.id, &hash_secret("cookie-a"), request(false))
        .await
        .expect("another user's cookie is not an error");
    assert!(stolen.is_none(), "alice's cookie makes no request for bob");

    let outcome = decide_approve(&store, &tenant, request_id, "cookie-a", "code-right").await;
    assert_eq!(
        outcome.expect("the bound session approves"),
        ConsentOutcome::Approved(redirect())
    );
}

async fn disabled_user_loses_the_request_with_no_code(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    let (root, root_auth) = admin_in(&store, &tenant, "root").await;
    store
        .set_user_enabled_audited(
            &tenant,
            &user,
            false,
            &root_auth,
            audit(&root, "user.disable"),
        )
        .await
        .expect("disable alice");

    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-disabled").await;
    assert!(
        matches!(approved, Err(StoreError::NotFound)),
        "unexpected result"
    );
    assert!(!code_stored(&store, &tenant, "code-disabled").await);
    let taken = store
        .take_ceremony(&tenant, request_id, CONSENT_KIND)
        .await
        .expect("take");
    assert!(
        taken.is_none(),
        "disabling deletes the user's pending request"
    );
}

async fn revoked_session_loses_the_request_with_no_code(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    let (root, root_auth) = admin_in(&store, &tenant, "root").await;
    store
        .revoke_user_sessions_audited(
            &tenant,
            &user,
            SessionActor::Admin(&root_auth),
            audit(&root, "session.revoke_all"),
        )
        .await
        .expect("revoke every session of alice");

    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-revoked").await;
    assert!(
        matches!(approved, Err(StoreError::NotFound)),
        "unexpected result"
    );
    assert!(!code_stored(&store, &tenant, "code-revoked").await);
    let viewed = view(&store, &tenant, request_id, "cookie-a").await;
    assert!(
        matches!(viewed, Err(StoreError::NotFound)),
        "a view after the revoke is not found"
    );
}

async fn deleted_user_loses_the_request_with_no_code(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    let (root, root_auth) = admin_in(&store, &tenant, "root").await;
    store
        .delete_user_audited(&tenant, &user, &root_auth, audit(&root, "user.delete"))
        .await
        .expect("delete alice");

    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-deleted").await;
    assert!(
        matches!(approved, Err(StoreError::NotFound)),
        "unexpected result"
    );
    assert!(!code_stored(&store, &tenant, "code-deleted").await);
    assert!(
        store
            .take_ceremony(&tenant, request_id, CONSENT_KIND)
            .await
            .expect("take")
            .is_none()
    );
}

async fn deleted_client_refuses_approval_and_denial_then_keeps_the_request(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    let (root, _root_auth) = admin_in(&store, &tenant, "root").await;
    store
        .delete_client_audited(&tenant, APP, audit(&root, "client.delete"))
        .await
        .expect("delete the client");

    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-gone").await;
    assert!(
        matches!(approved, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "unexpected result"
    );
    let denied = store
        .decide_consent(
            &tenant,
            request_id,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await;
    assert!(
        matches!(denied, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "unexpected result"
    );
    assert!(!code_stored(&store, &tenant, "code-gone").await);

    store
        .upsert_client(&tenant, app(false))
        .await
        .expect("register the client again");
    let outcome = decide_approve(&store, &tenant, request_id, "cookie-a", "code-back").await;
    assert_eq!(
        outcome.expect("the kept request approves"),
        ConsentOutcome::Approved(redirect())
    );
}

async fn registration_changes_refuse_approval_and_keep_the_request(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    // (name, mutation, whether a denial still answers): a denial needs only the live redirect.
    let changes: [(&str, Mutate, bool); 4] = [
        (
            "grant removed",
            |c| ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                grant_types_json: json!(["refresh_token"]).to_string(),
                ..c
            },
            true,
        ),
        (
            "scope removed",
            |c| ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                scopes_json: json!(["openid"]).to_string(),
                ..c
            },
            true,
        ),
        (
            "redirect removed",
            |c| ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                redirect_uris_json: json!([]).to_string(),
                ..c
            },
            false,
        ),
        (
            "redirect replaced",
            |c| ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                redirect_uris_json: json!(["https://other.example/cb"]).to_string(),
                ..c
            },
            false,
        ),
    ];
    for (index, (name, change, denial_answers)) in changes.into_iter().enumerate() {
        store
            .upsert_client(&tenant, app(false))
            .await
            .expect("restore the registration");
        let request_id = pending(&store, &tenant, &user, false).await;
        store
            .upsert_client(&tenant, change(app(false)))
            .await
            .expect("change the registration");

        let refused = decide_approve(
            &store,
            &tenant,
            request_id,
            "cookie-a",
            &format!("code-c{index}"),
        )
        .await;
        assert!(
            matches!(refused, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
            "{name}: unexpected result"
        );
        assert!(
            !code_stored(&store, &tenant, &format!("code-c{index}")).await,
            "{name} stores no code"
        );

        if denial_answers {
            let denied = store
                .decide_consent(
                    &tenant,
                    request_id,
                    &hash_secret("cookie-a"),
                    ConsentDecision::Deny,
                )
                .await
                .expect("a denial needs only the live redirect");
            assert_eq!(denied, ConsentOutcome::Denied(redirect()), "{name}");
        } else {
            store
                .upsert_client(&tenant, app(false))
                .await
                .expect("restore the registration");
            let outcome = decide_approve(
                &store,
                &tenant,
                request_id,
                "cookie-a",
                &format!("code-r{index}"),
            )
            .await;
            assert_eq!(
                outcome.expect("the restored request approves"),
                ConsentOutcome::Approved(redirect()),
                "{name}"
            );
        }
    }
}

async fn consent_flag_flip_to_skip_refuses_a_normal_request(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    store
        .upsert_client(&tenant, app(true))
        .await
        .expect("flip the client to skip consent");
    let flipped = decide_approve(&store, &tenant, request_id, "cookie-a", "code-skip-flip").await;
    assert!(
        matches!(flipped, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "unexpected result"
    );
    store
        .upsert_client(&tenant, app(false))
        .await
        .expect("restore the flag");
    let outcome = decide_approve(&store, &tenant, request_id, "cookie-a", "code-restored").await;
    assert_eq!(
        outcome.expect("the restored flag approves"),
        ConsentOutcome::Approved(redirect())
    );
}

async fn admin_scope_lost_before_approval_is_refused_and_denial_answers(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let (root, root_auth) = admin_in(&store, &tenant, "root").await;
    let admins = store
        .ensure_group(&tenant, ADMINS_GROUP)
        .await
        .expect("admins");
    store
        .add_member(&admins, &user)
        .await
        .expect("make alice an admin");
    let request_id = store
        .create_consent_request(
            &tenant,
            &user,
            &hash_secret("cookie-a"),
            with_scope("openid hatid:admin"),
        )
        .await
        .expect("create the admin request")
        .expect("the session is live");
    store
        .set_membership_audited(
            &tenant,
            &admins,
            &user,
            false,
            &root_auth,
            audit(&root, "group.membership"),
        )
        .await
        .expect("remove alice from the admins");

    let refused = decide_approve(&store, &tenant, request_id, "cookie-a", "code-admin-lost").await;
    assert!(
        matches!(refused, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "unexpected result"
    );
    assert!(!code_stored(&store, &tenant, "code-admin-lost").await);
    let denied = store
        .decide_consent(
            &tenant,
            request_id,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await
        .expect("a denial elevates nothing");
    assert_eq!(denied, ConsentOutcome::Denied(redirect()));
}

async fn admin_scope_gained_after_creation_is_refused(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let _root = admin_in(&store, &tenant, "root").await;
    let request_id = store
        .create_consent_request(
            &tenant,
            &user,
            &hash_secret("cookie-a"),
            with_scope("openid hatid:admin"),
        )
        .await
        .expect("create the request")
        .expect("the session is live");
    let admins = store
        .ensure_group(&tenant, ADMINS_GROUP)
        .await
        .expect("admins");
    store
        .add_member(&admins, &user)
        .await
        .expect("promote alice");

    let refused = decide_approve(&store, &tenant, request_id, "cookie-a", "code-admin-gain").await;
    assert!(
        matches!(refused, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "unexpected result"
    );
    assert!(
        !code_stored(&store, &tenant, "code-admin-gain").await,
        "a promotion never widens the approved scope"
    );
}

async fn duplicate_code_hash_rolls_back_and_keeps_the_request(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    store
        .create_auth_code(AuthCodeRow {
            session_public_id: None,
            code_hash: hash_secret("code-dup"),
            tenant_id: tenant.clone(),
            client_id: APP.to_owned(),
            user_id: user.clone(),
            redirect_uri: REDIRECT.to_owned(),
            scope: "openid".to_owned(),
            nonce: None,
            code_challenge: None,
            auth_time: now(),
            expires_at: now() + Duration::minutes(10),
            used_at: None,
        })
        .await
        .expect("store the colliding code");

    let clash = decide_approve(&store, &tenant, request_id, "cookie-a", "code-dup").await;
    assert!(
        matches!(clash, Err(StoreError::Db(_))),
        "the insert fails and rolls back: unexpected result"
    );
    let original = store
        .peek_auth_code(&tenant, &hash_secret("code-dup"))
        .await
        .expect("peek")
        .expect("the stored code is untouched");
    assert_eq!(
        original.scope, "openid",
        "the colliding row is not overwritten"
    );

    let retry = decide_approve(&store, &tenant, request_id, "cookie-a", "code-fresh").await;
    assert_eq!(
        retry.expect("the kept request approves with a fresh code"),
        ConsentOutcome::Approved(redirect())
    );
}

async fn wrong_kind_take_leaves_the_pending_request_usable(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    let wrong = store
        .take_ceremony(&tenant, request_id, "authenticate")
        .await
        .expect("a wrong-kind take");
    assert!(wrong.is_none(), "a wrong-kind take returns nothing");

    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-kind").await;
    assert_eq!(
        approved.expect("the untouched request still approves"),
        ConsentOutcome::Approved(redirect())
    );
    assert!(code_stored(&store, &tenant, "code-kind").await);
}

async fn raw_take_of_the_request_issues_no_code(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    let taken = store
        .take_ceremony(&tenant, request_id, CONSENT_KIND)
        .await
        .expect("take the ceremony")
        .expect("the live request is returned");
    assert_eq!(taken.kind, CONSENT_KIND);

    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-taken").await;
    assert!(
        matches!(approved, Err(StoreError::NotFound)),
        "unexpected result"
    );
    let denied = store
        .decide_consent(
            &tenant,
            request_id,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await;
    assert!(
        matches!(denied, Err(StoreError::NotFound)),
        "unexpected result"
    );
    assert!(!code_stored(&store, &tenant, "code-taken").await);
}

async fn expired_request_is_not_found_on_either_backend(backend: Backend) {
    let Backend { store, raw } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    raw.set_expiry(request_id, now() - Duration::minutes(1))
        .await;

    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-expired").await;
    assert!(
        matches!(approved, Err(StoreError::NotFound)),
        "unexpected result"
    );
    let denied = store
        .decide_consent(
            &tenant,
            request_id,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await;
    assert!(
        matches!(denied, Err(StoreError::NotFound)),
        "unexpected result"
    );
    assert!(!code_stored(&store, &tenant, "code-expired").await);
    // A fresh request is still possible: the expired one is reaped, not a blocker.
    pending(&store, &tenant, &user, false).await;
}

async fn tampered_snapshot_fails_safe_and_keeps_the_row(backend: Backend) {
    let Backend { store, raw } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    let original = raw.state_of(request_id).await;

    for malformed in ["", "not json", "{}"] {
        raw.set_state(request_id, malformed).await;
        let approved =
            decide_approve(&store, &tenant, request_id, "cookie-a", "code-malformed").await;
        assert!(
            matches!(approved, Err(StoreError::NotFound)),
            "unexpected result"
        );
        let denied = store
            .decide_consent(
                &tenant,
                request_id,
                &hash_secret("cookie-a"),
                ConsentDecision::Deny,
            )
            .await;
        assert!(
            matches!(denied, Err(StoreError::NotFound)),
            "unexpected result"
        );
    }
    assert!(!code_stored(&store, &tenant, "code-malformed").await);

    let mut redirected: serde_json::Value = serde_json::from_str(&original).expect("a snapshot");
    redirected["redirect_uri"] = json!("https://evil.example/cb");
    raw.set_state(request_id, &redirected.to_string()).await;
    let evil = decide_approve(&store, &tenant, request_id, "cookie-a", "code-evil").await;
    assert!(
        matches!(evil, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "unexpected result"
    );

    let mut emptied: serde_json::Value = serde_json::from_str(&original).expect("a snapshot");
    emptied["granted_scope"] = json!("");
    raw.set_state(request_id, &emptied.to_string()).await;
    let empty = decide_approve(&store, &tenant, request_id, "cookie-a", "code-empty").await;
    assert!(
        matches!(empty, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "unexpected result"
    );

    raw.set_state(request_id, &original).await;
    let outcome = decide_approve(
        &store,
        &tenant,
        request_id,
        "cookie-a",
        "code-restored-snapshot",
    )
    .await;
    assert_eq!(
        outcome.expect("the original snapshot approves"),
        ConsentOutcome::Approved(redirect())
    );
}

async fn positive_max_age_expiry_at_decision_refuses_approval_and_denial_answers(backend: Backend) {
    let Backend { store, raw } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = store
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

    // Age the bound session and its snapshot together, as a decision after the limit would see them.
    let aged = micro(now() - Duration::minutes(10));
    raw.age_session("cookie-a", aged).await;
    let mut snapshot: serde_json::Value =
        serde_json::from_str(&raw.state_of(request_id).await).expect("a snapshot");
    snapshot["auth_time_nanos"] = json!(aged.unix_timestamp_nanos());
    raw.set_state(request_id, &snapshot.to_string()).await;

    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-old").await;
    assert!(
        matches!(approved, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "unexpected result"
    );
    let denied = store
        .decide_consent(
            &tenant,
            request_id,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await
        .expect("denial past max_age still answers");
    assert_eq!(denied, ConsentOutcome::Denied(redirect()));
}

async fn two_concurrent_approvals_issue_exactly_one_code(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    let (first, second) = tokio::join!(
        decide_approve(&store, &tenant, request_id, "cookie-a", "code-one"),
        decide_approve(&store, &tenant, request_id, "cookie-a", "code-two"),
    );
    let outcomes = [first, second];
    let approved = outcomes
        .iter()
        .filter(|o| matches!(o, Ok(ConsentOutcome::Approved(_))))
        .count();
    let unavailable = outcomes
        .iter()
        .filter(|o| matches!(o, Err(StoreError::NotFound)))
        .count();
    assert_eq!(
        (approved, unavailable),
        (1, 1),
        "one approval, one unavailable: unexpected result"
    );
    let stored = usize::from(code_stored(&store, &tenant, "code-one").await)
        + usize::from(code_stored(&store, &tenant, "code-two").await);
    assert_eq!(stored, 1, "exactly one code is stored");
}

#[expect(
    clippy::too_many_lines,
    reason = "one redemption case states each binding refusal, the linked successor and the replay in order"
)]
async fn redeem_binds_the_code_and_links_one_successor(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    decide_approve(&store, &tenant, request_id, "cookie-a", "code-bind")
        .await
        .expect("approve");
    let code = store
        .peek_auth_code(&tenant, &hash_secret("code-bind"))
        .await
        .expect("peek")
        .expect("the code is stored");
    let audit_event = audit(&user, "token.issued");
    let binding = |client_id, redirect_uri| CodeBinding {
        client_id,
        grant: "authorization_code",
        secret_hash: None,
        redirect_uri,
        challenge: Some("challenge-1"),
    };
    let successor = |raw: &str| RefreshTokenRow {
        session_public_id: code.session_public_id,
        token_hash: hash_secret(raw),
        tenant_id: tenant.clone(),
        client_id: APP.to_owned(),
        user_id: user.clone(),
        family_id: format!("family-{raw}"),
        scope: SCOPE.to_owned(),
        auth_time: code.auth_time,
        expires_at: now() + Duration::hours(1),
        revoked_at: None,
    };

    let wrong_redirect = store
        .redeem_auth_code(
            &tenant,
            &hash_secret("code-bind"),
            binding(APP, "https://evil.example/cb"),
            Some(successor("refresh-evil")),
            audit_event.clone(),
        )
        .await
        .expect("a mismatch is not a database error");
    assert!(
        wrong_redirect.is_none(),
        "a redirect mismatch spends nothing"
    );
    let wrong_client = store
        .redeem_auth_code(
            &tenant,
            &hash_secret("code-bind"),
            binding("other-app", REDIRECT),
            Some(successor("refresh-other")),
            audit_event.clone(),
        )
        .await
        .expect("a mismatch is not a database error");
    assert!(wrong_client.is_none(), "a client mismatch spends nothing");
    assert!(
        store
            .peek_refresh_token(&tenant, &hash_secret("refresh-evil"))
            .await
            .expect("peek")
            .is_none()
    );
    assert!(
        store
            .peek_refresh_token(&tenant, &hash_secret("refresh-other"))
            .await
            .expect("peek")
            .is_none()
    );

    let redeemed = store
        .redeem_auth_code(
            &tenant,
            &hash_secret("code-bind"),
            binding(APP, REDIRECT),
            Some(successor("refresh-1")),
            audit_event.clone(),
        )
        .await
        .expect("redeem")
        .expect("the bound code redeems once");
    assert_eq!(
        redeemed.session_public_id, code.session_public_id,
        "the code keeps its session link"
    );
    let linked = store
        .peek_refresh_token(&tenant, &hash_secret("refresh-1"))
        .await
        .expect("peek")
        .expect("the successor is stored with the redemption");
    assert_eq!(
        linked.session_public_id, code.session_public_id,
        "the successor is linked to the session"
    );

    let replay = store
        .redeem_auth_code(
            &tenant,
            &hash_secret("code-bind"),
            binding(APP, REDIRECT),
            Some(successor("refresh-2")),
            audit_event,
        )
        .await
        .expect("replay");
    assert!(replay.is_none(), "a redeemed code never redeems again");
    assert!(
        store
            .peek_refresh_token(&tenant, &hash_secret("refresh-2"))
            .await
            .expect("peek")
            .is_none(),
        "a replay stores no successor"
    );
}

/// A callback that matches the registration but has no canonical origin, as a legacy row could hold it.
const LEGACY_CALLBACK: &str = "http://localhost:8080/cb";

async fn legacy_callback_refuses_every_decision_and_keeps_the_request(backend: Backend) {
    let Backend { store, raw } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    let original = raw.state_of(request_id).await;
    // The registration and the pending snapshot both name the legacy callback. The grant and scopes are unchanged.
    raw.set_client_redirects(APP, &json!([LEGACY_CALLBACK]).to_string())
        .await;
    let mut legacy: serde_json::Value = serde_json::from_str(&original).expect("a snapshot");
    legacy["redirect_uri"] = json!(LEGACY_CALLBACK);
    raw.set_state(request_id, &legacy.to_string()).await;
    let legacy_state = raw.state_of(request_id).await;

    let shown = view(&store, &tenant, request_id, "cookie-a").await;
    assert!(
        matches!(shown, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "unexpected view"
    );
    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-legacy").await;
    assert!(
        matches!(approved, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "unexpected approval"
    );
    assert!(!code_stored(&store, &tenant, "code-legacy").await);
    // A denial is refused too: it must not answer a callback that is not admissible.
    let denied = store
        .decide_consent(
            &tenant,
            request_id,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await;
    assert!(
        matches!(denied, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "unexpected denial"
    );
    // Every refusal keeps the request exactly as it was.
    assert_eq!(raw.state_of(request_id).await, legacy_state);

    // Once the registration and snapshot are canonical again, the same request is still decidable.
    raw.set_client_redirects(APP, &json!([REDIRECT]).to_string())
        .await;
    raw.set_state(request_id, &original).await;
    assert_eq!(
        decide_approve(&store, &tenant, request_id, "cookie-a", "code-restored")
            .await
            .expect("the restored request approves"),
        ConsentOutcome::Approved(redirect())
    );
}

async fn legacy_callback_is_refused_when_a_request_is_created(backend: Backend) {
    let Backend { store, raw } = backend;
    let (tenant, user) = fixture(&store, false).await;
    raw.set_client_redirects(APP, &json!([LEGACY_CALLBACK]).to_string())
        .await;
    let mut legacy = request(false);
    legacy.redirect_uri = LEGACY_CALLBACK.to_owned();
    let created = store
        .create_consent_request(&tenant, &user, &hash_secret("cookie-a"), legacy)
        .await;
    assert!(
        matches!(created, Err(StoreError::Conflict(ref m)) if m == CLIENT_CHANGED),
        "unexpected creation"
    );
}

async fn loopback_dynamic_port_callback_still_creates_views_and_decides(backend: Backend) {
    let Backend { store, raw } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let callback = "http://127.0.0.1:53817/cb";
    raw.set_client_redirects(APP, &json!(["http://127.0.0.1/cb"]).to_string())
        .await;
    let mut loopback = request(false);
    loopback.redirect_uri = callback.to_owned();
    let id = store
        .create_consent_request(&tenant, &user, &hash_secret("cookie-a"), loopback)
        .await
        .expect("create the request")
        .expect("the session is live");
    let shown = view(&store, &tenant, id, "cookie-a").await.expect("view");
    assert_eq!(shown.redirect_uri, callback);
    assert_eq!(
        decide_approve(&store, &tenant, id, "cookie-a", "code-loopback")
            .await
            .expect("the loopback request approves"),
        ConsentOutcome::Approved(ConsentRedirect {
            redirect_uri: callback.to_owned(),
            state: Some("state-1".to_owned()),
        })
    );
}

/// A creation whose session is no longer live answers `Ok(None)` only while the client still admits the request.
/// A changed client, redirect or consent setting answers `CLIENT_CHANGED` even when the session is also lost, so the
/// caller never uses a superseded redirect for a local sign-in or an error.
async fn lost_session_still_refuses_a_changed_client(backend: Backend) {
    let Backend { store, raw } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let lost = hash_secret("cookie-gone");
    let created = store
        .create_consent_request(&tenant, &user, &lost, request(false))
        .await;
    assert!(
        matches!(created, Ok(None)),
        "a lost session with a valid client is Ok(None)"
    );

    raw.set_client_redirects(APP, "[]").await;
    let created = store
        .create_consent_request(&tenant, &user, &lost, request(false))
        .await;
    assert!(
        matches!(created, Err(StoreError::Conflict(ref m)) if m == CLIENT_CHANGED),
        "a lost session with a removed redirect is CLIENT_CHANGED, not Ok(None)"
    );

    store
        .upsert_client(&tenant, app(false))
        .await
        .expect("restore the registration");
    store
        .upsert_client(&tenant, app(true))
        .await
        .expect("the client now skips consent");
    let created = store
        .create_consent_request(&tenant, &user, &lost, request(false))
        .await;
    assert!(
        matches!(created, Err(StoreError::Conflict(ref m)) if m == CLIENT_CHANGED),
        "a lost session with a skip-consent client is CLIENT_CHANGED, not Ok(None)"
    );
}

backend_cases!(
    lost_session_still_refuses_a_changed_client,
    legacy_callback_refuses_every_decision_and_keeps_the_request,
    legacy_callback_is_refused_when_a_request_is_created,
    loopback_dynamic_port_callback_still_creates_views_and_decides,
    other_tenant_and_user_see_no_request,
    wrong_session_or_user_is_not_found_and_the_request_survives,
    disabled_user_loses_the_request_with_no_code,
    revoked_session_loses_the_request_with_no_code,
    deleted_user_loses_the_request_with_no_code,
    deleted_client_refuses_approval_and_denial_then_keeps_the_request,
    registration_changes_refuse_approval_and_keep_the_request,
    consent_flag_flip_to_skip_refuses_a_normal_request,
    admin_scope_lost_before_approval_is_refused_and_denial_answers,
    admin_scope_gained_after_creation_is_refused,
    duplicate_code_hash_rolls_back_and_keeps_the_request,
    raw_take_of_the_request_issues_no_code,
    wrong_kind_take_leaves_the_pending_request_usable,
    expired_request_is_not_found_on_either_backend,
    tampered_snapshot_fails_safe_and_keeps_the_row,
    positive_max_age_expiry_at_decision_refuses_approval_and_denial_answers,
    two_concurrent_approvals_issue_exactly_one_code,
    redeem_binds_the_code_and_links_one_successor,
    reset_success_refuses_the_pending_request_and_ends_the_session,
    view_of_a_fresh_login_max_age_zero_request_is_shown,
    view_shows_the_request_and_repeats_without_consuming,
    view_then_denial_answers_with_the_exact_redirect,
    view_shows_only_the_admin_scope_the_user_holds,
    view_refuses_another_session_user_or_tenant_and_keeps_the_request,
    view_of_an_expired_request_is_not_found,
    view_refuses_each_registration_or_grant_change_and_keeps_the_request,
    view_refuses_a_lost_admin_scope_and_keeps_the_request,
    view_refuses_an_aged_max_age_and_denial_still_answers,
);

/// The number of connections of `app` queued on a lock now. A held-lock case checks this before it releases the rival,
/// so the racers are verified queued rather than assumed to be.
async fn lock_waiters(observer: &mut PgConnection, app: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM pg_stat_activity WHERE application_name = $1 AND wait_event_type = 'Lock'",
    )
    .bind(app)
    .fetch_one(&mut *observer)
    .await
    .expect("count the queued connections")
}

/// Starts one approval of `pending` in its own task, so that it can queue behind a rival's lock.
fn spawn_approval(
    store: &DynStore,
    tenant: &TenantId,
    pending: Uuid,
    code: &'static str,
) -> tokio::task::JoinHandle<Result<ConsentOutcome, StoreError>> {
    let store = store.clone();
    let tenant = tenant.clone();
    tokio::spawn(async move { decide_approve(&store, &tenant, pending, "cookie-a", code).await })
}

/// The stricter session default the held-lock cases pin. The decision sets its own READ COMMITTED level, so it must
/// still read what a rival committed while it waited, rather than its snapshot from before the wait.
const REPEATABLE: [(&str, &str); 1] = [("default_transaction_isolation", "repeatable read")];

/// A registration change committed while an approval waits for the client's shared lock. The approval sees the
/// committed change and refuses it as a consent change, with no code. The request was valid before the change and is
/// kept: once the registration is valid again, the same request approves.
#[tokio::test]
async fn postgres_approval_queued_behind_a_client_change_refuses_and_keeps_the_request() {
    let lock_app = format!("hatid-consent-client-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&lock_app, &REPEATABLE).await else {
        return;
    };
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");

    let mut rival_tx = rival.begin().await.expect("begin the rival transaction");
    rival_locks_client(&mut rival_tx, &tenant, APP, true).await;
    let approval = spawn_approval(&store, &tenant, request_id, "code-moved");
    wait_for_lock_waiters(&mut observer, &lock_app, 1).await;
    sqlx::query("UPDATE clients SET redirect_uris_json = $1 WHERE tenant_id = $2 AND id = $3")
        .bind(json!(["https://app.example/moved"]).to_string())
        .bind(tenant.0)
        .bind(APP)
        .execute(&mut *rival_tx)
        .await
        .expect("the rival moves the registered redirect");
    rival_tx.commit().await.expect("release the client");

    let outcome = approval.await.expect("join the approval");
    assert!(
        matches!(&outcome, Err(StoreError::Conflict(reason)) if reason.as_str() == CONSENT_CHANGED),
        "an approval that waited behind the registration change is refused as a consent change"
    );
    assert!(
        !code_stored(&store, &tenant, "code-moved").await,
        "the refused approval issues no code"
    );

    store
        .upsert_client(&tenant, app(false))
        .await
        .expect("restore the registration");
    let restored = decide_approve(&store, &tenant, request_id, "cookie-a", "code-restored").await;
    assert!(
        matches!(restored, Ok(ConsentOutcome::Approved(_))),
        "the pending request was kept and approves once the registration is valid again"
    );
}

/// Two approvals of one request, both queued behind a held user lock. Both are verified queued before the lock is
/// released. Exactly one issues a code; the other finds the request spent.
#[tokio::test]
async fn postgres_two_approvals_queued_behind_the_user_lock_issue_one_code() {
    let lock_app = format!("hatid-consent-user-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&lock_app, &REPEATABLE).await else {
        return;
    };
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");

    let mut rival_tx = rival.begin().await.expect("begin the rival transaction");
    rival_locks_user(&mut rival_tx, &tenant, &user).await;
    let first = spawn_approval(&store, &tenant, request_id, "code-one");
    let second = spawn_approval(&store, &tenant, request_id, "code-two");
    wait_for_lock_waiters(&mut observer, &lock_app, 2).await;
    assert_eq!(
        lock_waiters(&mut observer, &lock_app).await,
        2,
        "both approvals are queued behind the user lock"
    );
    rival_tx.commit().await.expect("release the user");

    let outcomes = [
        first.await.expect("join the first approval"),
        second.await.expect("join the second approval"),
    ];
    let approved = outcomes
        .iter()
        .filter(|o| matches!(o, Ok(ConsentOutcome::Approved(_))))
        .count();
    let unavailable = outcomes
        .iter()
        .filter(|o| matches!(o, Err(StoreError::NotFound)))
        .count();
    assert_eq!(
        (approved, unavailable),
        (1, 1),
        "one approval issues, the other finds the request spent"
    );
    let stored = usize::from(code_stored(&store, &tenant, "code-one").await)
        + usize::from(code_stored(&store, &tenant, "code-two").await);
    assert_eq!(stored, 1, "exactly one code is stored");
}

/// A disable committed while an approval waits for the user lock. The approval then finds the account disabled: not
/// found, no code, and the disable is the committed state.
#[tokio::test]
async fn postgres_approval_queued_behind_a_disable_is_not_found_and_issues_no_code() {
    let lock_app = format!("hatid-consent-disable-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&lock_app, &REPEATABLE).await else {
        return;
    };
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");

    let mut rival_tx = rival.begin().await.expect("begin the rival transaction");
    rival_locks_user(&mut rival_tx, &tenant, &user).await;
    let approval = spawn_approval(&store, &tenant, request_id, "code-disabled");
    wait_for_lock_waiters(&mut observer, &lock_app, 1).await;
    sqlx::query("UPDATE users SET enabled = FALSE WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.0)
        .bind(user.0)
        .execute(&mut *rival_tx)
        .await
        .expect("the rival disables the user");
    rival_tx.commit().await.expect("release the user");

    let outcome = approval.await.expect("join the approval");
    assert!(
        matches!(outcome, Err(StoreError::NotFound)),
        "an approval that waited behind the disable is not found"
    );
    assert!(
        !code_stored(&store, &tenant, "code-disabled").await,
        "the approval issues no code"
    );
    let enabled: bool =
        sqlx::query_scalar("SELECT enabled FROM users WHERE tenant_id = $1 AND id = $2")
            .bind(tenant.0)
            .bind(user.0)
            .fetch_one(&mut observer)
            .await
            .expect("read the user");
    assert!(!enabled, "the disable is the committed state");
}

/// A session revoke committed while an approval waits for the user lock, which the revoke takes first. The approval
/// then finds its session revoked: not found, no code, and the revoke is the committed state.
#[tokio::test]
async fn postgres_approval_queued_behind_a_session_revoke_is_not_found_and_issues_no_code() {
    let lock_app = format!("hatid-consent-revoke-{}", Uuid::new_v4().simple());
    let Some((store, options)) = pg_lock_fixture_with(&lock_app, &REPEATABLE).await else {
        return;
    };
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    let mut rival = PgConnection::connect_with(&options)
        .await
        .expect("rival connection");
    let mut observer = PgConnection::connect_with(&options)
        .await
        .expect("observer connection");

    let mut rival_tx = rival.begin().await.expect("begin the rival transaction");
    rival_locks_user(&mut rival_tx, &tenant, &user).await;
    let approval = spawn_approval(&store, &tenant, request_id, "code-revoked");
    wait_for_lock_waiters(&mut observer, &lock_app, 1).await;
    sqlx::query("UPDATE sessions SET revoked_at = $1 WHERE tenant_id = $2 AND id_hash = $3")
        .bind(now())
        .bind(tenant.0)
        .bind(hash_secret("cookie-a").as_str())
        .execute(&mut *rival_tx)
        .await
        .expect("the rival revokes the session");
    rival_tx.commit().await.expect("release the user");

    let outcome = approval.await.expect("join the approval");
    assert!(
        matches!(outcome, Err(StoreError::NotFound)),
        "an approval that waited behind the revoke is not found"
    );
    assert!(
        !code_stored(&store, &tenant, "code-revoked").await,
        "the approval issues no code"
    );
    let revoked: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NOT NULL FROM sessions WHERE tenant_id = $1 AND id_hash = $2",
    )
    .bind(tenant.0)
    .bind(hash_secret("cookie-a").as_str())
    .fetch_one(&mut observer)
    .await
    .expect("read the session");
    assert!(revoked, "the revoke is the committed state");
}

/// SQLite file store. A rival takes the write lock with `BEGIN IMMEDIATE`, disables the user and commits. The
/// approval is polled once while the lock is held. A pending first poll does not prove the approval reached the lock
/// (see `first_poll_is_pending`), so the claim rests on the final outcome: the approval finds the disabled user, and
/// no code is stored.
#[tokio::test]
async fn sqlite_file_approval_queued_behind_a_write_lock_sees_the_committed_disable() {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
    let store: DynStore = Arc::new(
        super::sqlite::SqliteStore::open(&url)
            .await
            .expect("open SQLite store"),
    );
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;

    let mut rival = sqlx::SqliteConnection::connect(&url)
        .await
        .expect("rival connection");
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut rival)
        .await
        .expect("rival takes the write lock");
    let session = hash_secret("cookie-a");
    let mut approval =
        Box::pin(store.decide_consent(&tenant, request_id, &session, approve("code-file")));
    assert!(
        first_poll_is_pending(&mut approval).await,
        "the approval is still in flight while the rival holds the write lock"
    );
    sqlx::query("UPDATE users SET enabled = 0 WHERE tenant_id = ?1 AND id = ?2")
        .bind(tenant.0.to_string())
        .bind(user.0.to_string())
        .execute(&mut rival)
        .await
        .expect("rival disables the user");
    sqlx::query("COMMIT")
        .execute(&mut rival)
        .await
        .expect("rival releases the write lock");

    let outcome = approval.await;
    assert!(
        matches!(outcome, Err(StoreError::NotFound)),
        "an approval that waited for the write lock finds the committed disable"
    );
    assert!(
        !code_stored(&store, &tenant, "code-file").await,
        "the approval issues no code"
    );
    let enabled: i64 =
        sqlx::query_scalar("SELECT enabled FROM users WHERE tenant_id = ?1 AND id = ?2")
            .bind(tenant.0.to_string())
            .bind(user.0.to_string())
            .fetch_one(&mut rival)
            .await
            .expect("read the user");
    assert_eq!(enabled, 0, "the disable is the committed state");
}

/// A successful reset ends the user's session, and the request pending in that session is refused on both approval
/// and denial, with no code. The setup mirrors the contract suite's successful reset: an administrator issues a link
/// with a future expiry, and completion registers a passkey with a new credential ID, audited with the user as actor.
/// The pending row itself is not deleted by reset; it is unusable because its session is revoked.
async fn reset_success_refuses_the_pending_request_and_ends_the_session(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    store
        .add_passkey(&tenant, passkey(&user, "cred-alice-old"))
        .await
        .expect("register the passkey");
    let admin = new_user_in(&store, &tenant, "admin").await;
    let request_id = pending(&store, &tenant, &user, false).await;
    store
        .issue_reset(
            &tenant,
            &user,
            reset_link("reset-consent", future()),
            reset_issue_audit(&admin.id, &user),
        )
        .await
        .expect("issue a reset link");
    let outcome = store
        .complete_reset(
            &tenant,
            &hash_secret("reset-consent"),
            reset_completion(&user, "cred-alice-new"),
        )
        .await
        .expect("complete the reset")
        .expect("a live reset link recovers the user");
    assert_eq!(outcome.user.id, user);
    assert_eq!(
        outcome.superseded_passkeys, 1,
        "the old credential is replaced"
    );
    assert_eq!(
        outcome.revoked_sessions, 1,
        "the request's session is ended"
    );
    assert!(
        store
            .get_session(&tenant, &hash_secret("cookie-a"))
            .await
            .expect("read the session")
            .is_none(),
        "the session is no longer live"
    );

    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-reset").await;
    assert!(
        matches!(approved, Err(StoreError::NotFound)),
        "approval after the reset is not found"
    );
    let denied = store
        .decide_consent(
            &tenant,
            request_id,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await;
    assert!(
        matches!(denied, Err(StoreError::NotFound)),
        "denial after the reset is not found"
    );
    let viewed = view(&store, &tenant, request_id, "cookie-a").await;
    assert!(
        matches!(viewed, Err(StoreError::NotFound)),
        "a view after the reset is not found"
    );
    assert!(
        !code_stored(&store, &tenant, "code-reset").await,
        "no code is issued after the reset"
    );
}

/// Reads the pending request for `cookie`, as the GET route will.
async fn view(
    store: &DynStore,
    tenant: &TenantId,
    pending: Uuid,
    cookie: &str,
) -> Result<ConsentView, StoreError> {
    store
        .view_consent(tenant, pending, &hash_secret(cookie))
        .await
}

async fn view_shows_the_request_and_repeats_without_consuming(backend: Backend) {
    let Backend { store, raw } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;

    let first = view(&store, &tenant, request_id, "cookie-a")
        .await
        .expect("view the live request");
    assert_eq!(first.client_id, APP);
    assert_eq!(first.client_name, "Consent App");
    assert_eq!(first.redirect_uri, REDIRECT);
    assert_eq!(first.granted_scope, SCOPE);
    let shown = format!("{first:?}");
    assert!(
        !shown.contains("app.example")
            && !shown.contains("Consent App")
            && !shown.contains("state-1"),
        "the view's Debug output redacts its values"
    );

    let second = view(&store, &tenant, request_id, "cookie-a")
        .await
        .expect("a repeated view answers the same");
    assert_eq!(second, first);
    // The row is still there: the views consumed nothing.
    let _snapshot = raw.state_of(request_id).await;

    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-view").await;
    assert_eq!(
        approved.expect("approval after the views"),
        ConsentOutcome::Approved(redirect())
    );
    assert!(code_stored(&store, &tenant, "code-view").await);
}

async fn view_then_denial_answers_with_the_exact_redirect(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    view(&store, &tenant, request_id, "cookie-a")
        .await
        .expect("view the live request");

    let denied = store
        .decide_consent(
            &tenant,
            request_id,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await
        .expect("deny after the view");
    assert_eq!(denied, ConsentOutcome::Denied(redirect()));
    let after = view(&store, &tenant, request_id, "cookie-a").await;
    assert!(
        matches!(after, Err(StoreError::NotFound)),
        "a view after the denial is not found"
    );
}

async fn view_shows_only_the_admin_scope_the_user_holds(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let requested = store
        .create_consent_request(
            &tenant,
            &user,
            &hash_secret("cookie-a"),
            with_scope("openid hatid:admin"),
        )
        .await
        .expect("create the request")
        .expect("the session is live");
    let shown = view(&store, &tenant, requested, "cookie-a")
        .await
        .expect("view a request for an admin scope it does not hold");
    assert_eq!(
        shown.granted_scope, "openid",
        "a non-admin is shown no admin scope"
    );

    let admins = store
        .ensure_group(&tenant, ADMINS_GROUP)
        .await
        .expect("admins");
    store
        .add_member(&admins, &user)
        .await
        .expect("make alice an admin");
    let held = store
        .create_consent_request(
            &tenant,
            &user,
            &hash_secret("cookie-a"),
            with_scope("openid hatid:admin"),
        )
        .await
        .expect("create the admin request")
        .expect("the session is live");
    let shown = view(&store, &tenant, held, "cookie-a")
        .await
        .expect("view the admin request");
    assert_eq!(shown.granted_scope, "openid hatid:admin");
}

async fn view_refuses_another_session_user_or_tenant_and_keeps_the_request(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    second_session(&store, &tenant, &user, "cookie-a2").await;
    let bob = new_user_in(&store, &tenant, "bob").await;
    second_session(&store, &tenant, &bob.id, "cookie-bob").await;
    let other = new_tenant(&store, "other").await;

    let refused = [
        ("a second session of the same user", &tenant, "cookie-a2"),
        ("another user of the tenant", &tenant, "cookie-bob"),
        ("a foreign tenant", &other.id, "cookie-a"),
    ];
    for (name, scope_tenant, cookie) in refused {
        let viewed = view(&store, scope_tenant, request_id, cookie).await;
        assert!(
            matches!(viewed, Err(StoreError::NotFound)),
            "{name}: unexpected result"
        );
    }

    view(&store, &tenant, request_id, "cookie-a")
        .await
        .expect("the bound session still views the request");
    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-bound").await;
    assert_eq!(
        approved.expect("the bound session still approves"),
        ConsentOutcome::Approved(redirect())
    );
}

async fn view_of_an_expired_request_is_not_found(backend: Backend) {
    let Backend { store, raw } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = pending(&store, &tenant, &user, false).await;
    raw.set_expiry(request_id, now() - Duration::minutes(1))
        .await;

    let viewed = view(&store, &tenant, request_id, "cookie-a").await;
    assert!(
        matches!(viewed, Err(StoreError::NotFound)),
        "unexpected result"
    );
    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-old-view").await;
    assert!(
        matches!(approved, Err(StoreError::NotFound)),
        "approval after an expired view is not found"
    );
    assert!(!code_stored(&store, &tenant, "code-old-view").await);
}

async fn view_refuses_each_registration_or_grant_change_and_keeps_the_request(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let changes: [(&str, Mutate); 5] = [
        ("grant removed", |c| ClientRow {
            id_token_signed_response_alg: "ES256".to_owned(),
            grant_types_json: json!(["refresh_token"]).to_string(),
            ..c
        }),
        ("scope removed", |c| ClientRow {
            id_token_signed_response_alg: "ES256".to_owned(),
            scopes_json: json!(["openid"]).to_string(),
            ..c
        }),
        ("redirect removed", |c| ClientRow {
            id_token_signed_response_alg: "ES256".to_owned(),
            redirect_uris_json: json!([]).to_string(),
            ..c
        }),
        ("redirect replaced", |c| ClientRow {
            id_token_signed_response_alg: "ES256".to_owned(),
            redirect_uris_json: json!(["https://other.example/cb"]).to_string(),
            ..c
        }),
        ("consent flag flipped to skip", |c| ClientRow {
            id_token_signed_response_alg: "ES256".to_owned(),
            skip_consent: true,
            ..c
        }),
    ];
    for (index, (name, change)) in changes.into_iter().enumerate() {
        store
            .upsert_client(&tenant, app(false))
            .await
            .expect("restore the registration");
        let request_id = pending(&store, &tenant, &user, false).await;
        store
            .upsert_client(&tenant, change(app(false)))
            .await
            .expect("change the registration");

        let viewed = view(&store, &tenant, request_id, "cookie-a").await;
        assert!(
            matches!(viewed, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
            "{name}: a stale request is not shown"
        );

        store
            .upsert_client(&tenant, app(false))
            .await
            .expect("restore the registration");
        view(&store, &tenant, request_id, "cookie-a")
            .await
            .expect("the restored request is shown again");
        let approved = decide_approve(
            &store,
            &tenant,
            request_id,
            "cookie-a",
            &format!("code-view-r{index}"),
        )
        .await;
        assert_eq!(
            approved.expect("the restored request approves"),
            ConsentOutcome::Approved(redirect()),
            "{name}"
        );
    }
}

async fn view_refuses_a_lost_admin_scope_and_keeps_the_request(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let (root, root_auth) = admin_in(&store, &tenant, "root").await;
    let admins = store
        .ensure_group(&tenant, ADMINS_GROUP)
        .await
        .expect("admins");
    store
        .add_member(&admins, &user)
        .await
        .expect("make alice an admin");
    let request_id = store
        .create_consent_request(
            &tenant,
            &user,
            &hash_secret("cookie-a"),
            with_scope("openid hatid:admin"),
        )
        .await
        .expect("create the admin request")
        .expect("the session is live");
    store
        .set_membership_audited(
            &tenant,
            &admins,
            &user,
            false,
            &root_auth,
            audit(&root, "group.membership"),
        )
        .await
        .expect("remove alice from the admins");

    let viewed = view(&store, &tenant, request_id, "cookie-a").await;
    assert!(
        matches!(viewed, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "a view that would show a lost admin scope is refused"
    );
    let denied = store
        .decide_consent(
            &tenant,
            request_id,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await
        .expect("a denial elevates nothing");
    assert_eq!(denied, ConsentOutcome::Denied(redirect()));
}

async fn view_refuses_an_aged_max_age_and_denial_still_answers(backend: Backend) {
    let Backend { store, raw } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = store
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
    // Age the bound session and its snapshot together, as a view after the limit would see them.
    let aged = micro(now() - Duration::minutes(10));
    raw.age_session("cookie-a", aged).await;
    let mut snapshot: serde_json::Value =
        serde_json::from_str(&raw.state_of(request_id).await).expect("a snapshot");
    snapshot["auth_time_nanos"] = json!(aged.unix_timestamp_nanos());
    raw.set_state(request_id, &snapshot.to_string()).await;

    let viewed = view(&store, &tenant, request_id, "cookie-a").await;
    assert!(
        matches!(viewed, Err(StoreError::Conflict(ref m)) if m == CONSENT_CHANGED),
        "a view past the positive max_age is refused"
    );
    let denied = store
        .decide_consent(
            &tenant,
            request_id,
            &hash_secret("cookie-a"),
            ConsentDecision::Deny,
        )
        .await
        .expect("denial past max_age still answers");
    assert_eq!(denied, ConsentOutcome::Denied(redirect()));
}

async fn view_of_a_fresh_login_max_age_zero_request_is_shown(backend: Backend) {
    let Backend { store, raw: _ } = backend;
    let (tenant, user) = fixture(&store, false).await;
    let request_id = store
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
        .expect("create the request")
        .expect("the session is live");
    let shown = view(&store, &tenant, request_id, "cookie-a")
        .await
        .expect("a fresh-login max_age=0 request is shown: its fresh proof was recorded");
    assert_eq!(shown.granted_scope, SCOPE);
    let approved = decide_approve(&store, &tenant, request_id, "cookie-a", "code-zero").await;
    assert_eq!(
        approved.expect("the fresh-login request approves"),
        ConsentOutcome::Approved(redirect())
    );
}
