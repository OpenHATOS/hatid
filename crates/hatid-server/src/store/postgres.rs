//! PostgreSQL backend. Columns use native `UUID`, `TIMESTAMPTZ`, `BOOLEAN` and `BYTEA` types.

use async_trait::async_trait;

use super::device::{
    Approval, ApprovalVariant, Choice, DEVICE_CODE_GRANT, DEVICE_CODE_TTL,
    DEVICE_CONFIRMATION_REQUIRED, DEVICE_INTERVAL_SECS, DEVICE_INTERVAL_STEP_SECS,
    DEVICE_MAX_INTERVAL_SECS, DEVICE_PROOF_MISMATCH, DEVICE_RETENTION, DEVICE_SUCCESSOR_MISMATCH,
    DecisionBinding, DeviceConfirmation, DeviceDecision, DeviceDecisionOutcome,
    DeviceGrantIdentity, DeviceGrantView, DeviceIssue, DevicePoll, NewDeviceGrant,
    USER_CODE_COLLISION, approval_matches, canonical_scope, ceremony_choice_matches,
    ceremony_session_is_bound, ceremony_session_matches, choice_of, device_check, lifetime_refusal,
    successor_binds,
};

/// PostgreSQL's default name for the table's `UNIQUE (tenant_id, user_code_hash)` in migration 0013. A unique
/// violation on this name is the user-code collision; any other violation is an error.
const DEVICE_USER_CODE_CONSTRAINT: &str = "device_grants_tenant_id_user_code_hash_key";
use hatid::{ADMINS_GROUP, GroupId, TenantId, UserId};
use std::sync::{Arc, OnceLock};

use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgRow};
use sqlx::{ConnectOptions, PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::fence_refusal;
use super::lease::{LeaseMode, pg_try_lease};

use super::introspection::{
    Judged, caller_admitted, human_user_current, refresh_client_allows, service_entitled,
    service_token_holds, settle, unexpired,
};
use super::postgres_tls;
use super::service::{
    service_audit_detail, service_create_caller_guard, service_issue_caller_guard,
    service_issue_scope_valid, service_revoke_guard, service_target_eligible, service_update_guard,
    service_update_patch_guard,
};
use super::{
    AuditEvent, AuditPage, AuditQuery, AuditRow, AuthCodeRow, BootstrapCompletion,
    CREDENTIAL_REGISTERED, CeremonyRow, ClientCheck, ClientCredentialCheck, ClientPatch, ClientRow,
    CodeBinding, CodeBudget, CodeBudgetError, CodeMatch, InspectedToken, Introspection, NewUser,
    PasskeyRow, RateBucket, RateCharge, RateClock, RefreshFacts, RefreshTokenRow, Revocation,
    SecretHash, ServiceIssuance, SessionRow, SigningKeyRow, Store, StoreError, TenantRow,
    USERNAME_TAKEN, UserRow, VerifiedPasskey, continues, continues_code, device_judgment_at,
    issued_audit_event, new_user_row, now, unique_violation,
};
use super::{
    CLIENT_CHANGED, CLIENT_TAKEN, CONSENT_CHANGED, CONSENT_KIND, CONSENT_REAP_BATCH,
    CONSENT_REQUEST_TTL, CodeAdmission, ConsentSnapshot, PUBLIC_CLIENT_HAS_NO_SECRET,
    SERVICE_TARGET_CONFLICT, USER_DISABLED, admits_client, admits_code_issue, admits_credential,
    client_allows_grant, client_allows_redirect, client_allows_scope, consent_client_admits,
    consent_redirect_admissible, fresh_for_max_age, granted_scopes, json_list, jti_hash,
    refuse_built_in, refuse_inconsistent, requests_admin,
};
use super::{
    KEY_ID_TAKEN, KEY_PUBLIC_COPY_EMPTY, KeyRotation, RotationMode, check_successor, cut_micros,
    key_retire_audit, plan_erasure, plan_rotation,
};
use crate::oidc::{ACCESS_TOKEN_TTL, AUTH_CODE_TTL};

pub(super) struct PgStore {
    pool: PgPool,
    /// The serving fence: the issuer and epoch this process expects the database to store. It is empty
    /// until [`Store::arm_issuer_fence`] sets it, and it is `None` for a store with no fence.
    fence: Option<Arc<OnceLock<Fence>>>,
    /// Connections taken by the test seam `hold_every_connection_for_tests`, released on drop.
    #[cfg(feature = "test-support")]
    held: std::sync::Mutex<Vec<sqlx::pool::PoolConnection<sqlx::Postgres>>>,
}

/// The issuer and epoch a serving process expects. An epoch of `None` is a tenant whose issuer has never
/// changed, so its tokens carry no epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fence {
    issuer: String,
    epoch: Option<Uuid>,
}

/// The most connections a serving pool opens. Each one takes the serving lease when it connects.
const SERVING_CONNECTIONS: u32 = 4;

/// The fixed texts a serving connection fails with. sqlx logs a hook's error, so none of them carries a
/// database detail, a URL or a stored value.
const FENCE_HELD: &str =
    "the serving lease is held by an issuer change, so this process cannot serve";
const FENCE_STALE: &str = "the stored issuer or epoch changed, so this process cannot serve";
const FENCE_UNCHECKED: &str =
    "the serving fence could not be checked, so this process cannot serve";

impl PgStore {
    fn from_pool(pool: PgPool) -> Self {
        Self {
            pool,
            fence: None,
            #[cfg(feature = "test-support")]
            held: std::sync::Mutex::new(Vec::new()),
        }
    }
}

#[cfg(test)]
impl PgStore {
    /// The pool, for fixtures that write rows the store API refuses to create.
    pub(super) fn pool_for_tests(&self) -> &PgPool {
        &self.pool
    }
}

impl PgStore {
    /// Opens the database named by a `postgres:` URL, after the TLS policy in [`super::postgres_tls`]
    /// has accepted its destination, and runs the migrations.
    pub(super) async fn open(url: &str) -> Result<Self, StoreError> {
        let options = postgres_tls::prepare(url).await?;
        Self::connect_options(options).await
    }

    /// Opens the database for a serving process, or for `setup-link` when `issuer` is `None`, after the TLS
    /// policy has accepted its destination. Every pooled connection takes the serving lease in shared mode
    /// as it connects. Once the fence is armed, it must also find the stored issuer and epoch. With an
    /// `issuer`, a stored issuer that differs is refused before the migrations run.
    pub(super) async fn open_serving(url: &str, issuer: Option<&str>) -> Result<Self, StoreError> {
        let options = postgres_tls::prepare(url)
            .await?
            .disable_statement_logging();
        let fence: Arc<OnceLock<Fence>> = Arc::new(OnceLock::new());
        let hooked = Arc::clone(&fence);
        let pool = PgPoolOptions::new()
            .max_connections(SERVING_CONNECTIONS)
            .min_connections(1)
            .after_connect(move |conn, _meta| {
                let armed = Arc::clone(&hooked);
                // The cell is passed, not read: `get` runs only after the shared lease is taken.
                Box::pin(async move { fence_connection(conn, &armed).await })
            })
            .connect_with(options)
            .await?;
        let mut store = Self::from_pool(pool);
        store.fence = Some(fence);
        if let Some(issuer) = issuer {
            refuse_other_issuer(&store.pool, issuer).await?;
        }
        sqlx::migrate!("migrations/postgres")
            .run(&store.pool)
            .await?;
        if issuer.is_none() {
            store.arm_stored().await?;
        }
        Ok(store)
    }

    /// Arms the fence on the issuer and epoch the database stores now. `setup-link` has no configured
    /// issuer to compare with, so it fences its own connections to what it found when it connected.
    async fn arm_stored(&self) -> Result<(), StoreError> {
        let (Some(fence), Some(stored)) = (&self.fence, read_fence(&self.pool).await?) else {
            return Ok(());
        };
        fence
            .set(stored.clone())
            .map_err(|_| StoreError::Lease("the serving fence is already armed"))?;
        // A change that landed between the read and the arming is found here, as in `arm_issuer_fence`.
        let again = read_fence(&self.pool).await?.ok_or(StoreError::NotFound)?;
        if again != stored {
            return Err(fence_refusal(&again.issuer, &stored.issuer));
        }
        Ok(())
    }

    /// Opens the database described by `options` without the TLS policy, and runs the migrations.
    /// Tests use this to point each test at its own schema through `search_path`. Production code
    /// must not call it: it would bypass the policy.
    #[cfg(test)]
    pub(super) async fn connect_with(options: PgConnectOptions) -> Result<Self, StoreError> {
        Self::connect_options(options).await
    }

    async fn connect_options(options: PgConnectOptions) -> Result<Self, StoreError> {
        let options = options.disable_statement_logging();
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await?;
        sqlx::migrate!("migrations/postgres").run(&pool).await?;
        Ok(Self::from_pool(pool))
    }

    async fn create_user_with_enrollment_checked(
        &self,
        tenant: &TenantId,
        id: UserId,
        user: NewUser,
        enrollment: super::NewEnrollment,
        admin: Option<&super::AdminAuthority>,
        audit: AuditEvent,
    ) -> Result<UserRow, StoreError> {
        let row = new_user_row(tenant, id, user);
        let mut tx = self.pool.begin().await?;
        // READ COMMITTED is set before any statement runs, so each statement sees the rows committed
        // by the time it starts. A stricter session default would fix the snapshot before a row lock
        // wait.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if let Some(admin) = admin {
            lock_lifecycle_tx(&mut tx, tenant.0).await?;
            require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        }
        insert_user_tx(&mut tx, &row).await?;
        insert_enrollment_tx(
            &mut tx,
            tenant.0,
            row.id.0,
            &enrollment,
            row.created_at,
            "enroll",
        )
        .await?;
        audit_tx(&mut tx, tenant.0, &audit, row.created_at).await?;
        tx.commit().await?;
        Ok(row)
    }

    async fn issue_enrollment_checked(
        &self,
        tenant: &TenantId,
        user: &UserId,
        enrollment: super::NewEnrollment,
        admin: Option<&super::AdminAuthority>,
        audit: AuditEvent,
    ) -> Result<super::EnrollmentIssue, StoreError> {
        let mut tx = self.pool.begin().await?;
        // READ COMMITTED is set before any statement runs, so each statement sees the rows committed
        // by the time it starts. A stricter session default would fix the snapshot before a row lock
        // wait.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if let Some(admin) = admin {
            lock_lifecycle_tx(&mut tx, tenant.0).await?;
            require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        }
        match lock_user_tx(&mut tx, tenant.0, user.0).await? {
            None => return Ok(super::EnrollmentIssue::NoSuchUser),
            Some(false) => return Ok(super::EnrollmentIssue::Disabled),
            Some(true) => {}
        }
        let enrolled: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM user_factors WHERE tenant_id = $1 AND user_id = $2)",
        )
        .bind(tenant.0)
        .bind(user.0)
        .fetch_one(&mut *tx)
        .await?;
        if enrolled {
            return Ok(super::EnrollmentIssue::AlreadyEnrolled);
        }
        // Read after the lock, so the time stamps reflect any wait.
        let at = now();
        sqlx::query(
            "UPDATE enrollment_tokens SET revoked_at = $1 WHERE tenant_id = $2 AND user_id = $3 \
             AND purpose = 'enroll' AND used_at IS NULL AND revoked_at IS NULL",
        )
        .bind(at)
        .bind(tenant.0)
        .bind(user.0)
        .execute(&mut *tx)
        .await?;
        insert_enrollment_tx(&mut tx, tenant.0, user.0, &enrollment, at, "enroll").await?;
        audit_tx(&mut tx, tenant.0, &audit, at).await?;
        tx.commit().await?;
        Ok(super::EnrollmentIssue::Issued)
    }

    async fn issue_reset_checked(
        &self,
        tenant: &TenantId,
        user: &UserId,
        reset: super::NewEnrollment,
        admin: Option<&super::AdminAuthority>,
        audit: AuditEvent,
    ) -> Result<super::ResetIssue, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if let Some(admin) = admin {
            lock_lifecycle_tx(&mut tx, tenant.0).await?;
            require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        }
        match lock_user_tx(&mut tx, tenant.0, user.0).await? {
            None => return Ok(super::ResetIssue::NoSuchUser),
            Some(false) => return Ok(super::ResetIssue::Disabled),
            Some(true) => {}
        }
        let enrolled: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM user_factors WHERE tenant_id = $1 AND user_id = $2)",
        )
        .bind(tenant.0)
        .bind(user.0)
        .fetch_one(&mut *tx)
        .await?;
        if !enrolled {
            return Ok(super::ResetIssue::NotEnrolled);
        }
        let at = now();
        sqlx::query(
            "UPDATE enrollment_tokens SET revoked_at = $1 WHERE tenant_id = $2 AND user_id = $3 \
             AND purpose = 'reset' AND used_at IS NULL AND revoked_at IS NULL",
        )
        .bind(at)
        .bind(tenant.0)
        .bind(user.0)
        .execute(&mut *tx)
        .await?;
        insert_enrollment_tx(&mut tx, tenant.0, user.0, &reset, at, "reset").await?;
        audit_tx(&mut tx, tenant.0, &audit, at).await?;
        tx.commit().await?;
        Ok(super::ResetIssue::Issued)
    }

    async fn create_client_audited_checked(
        &self,
        tenant: &TenantId,
        client: ClientRow,
        admin: Option<&super::AdminAuthority>,
        audit: AuditEvent,
    ) -> Result<(), StoreError> {
        if admin.is_none() {
            refuse_built_in(&client.id)?;
            refuse_inconsistent(&client)?;
        }
        let mut tx = self.pool.begin().await?;
        // READ COMMITTED is set before the first lock, as the other transactions here do. A stricter
        // default would fix the snapshot before a lock wait.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if let Some(admin) = admin {
            lock_lifecycle_tx(&mut tx, tenant.0).await?;
            require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        }
        if admin.is_some() {
            refuse_built_in(&client.id)?;
            refuse_inconsistent(&client)?;
        }
        // A service caller and its target are judged under this transaction's row locks, so the
        // registration is checked against the current rows.
        service_create_guard_tx(&mut tx, tenant.0, &client).await?;
        // A plain INSERT: a clash with an existing ID is refused, never written over.
        sqlx::query(
            "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
             grant_types_json, scopes_json, skip_consent, post_logout_redirect_uris_json, target_client_id, id_token_signed_response_alg) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(client.id)
        .bind(tenant.0)
        .bind(client.name)
        .bind(client.client_type)
        .bind(client.secret_hash)
        .bind(client.redirect_uris_json)
        .bind(client.grant_types_json)
        .bind(client.scopes_json)
        .bind(client.skip_consent)
        .bind(client.post_logout_redirect_uris_json)
        .bind(client.target_client_id)
        .bind(client.id_token_signed_response_alg)
        .execute(&mut *tx)
        .await
        .map_err(|err| unique_violation(err, CLIENT_TAKEN))?;
        audit_tx(&mut tx, tenant.0, &audit, now()).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn update_client_audited_checked(
        &self,
        tenant: &TenantId,
        client_id: &str,
        patch: ClientPatch,
        admin: Option<&super::AdminAuthority>,
        audit: AuditEvent,
    ) -> Result<ClientRow, StoreError> {
        if admin.is_none() {
            refuse_built_in(client_id)?;
        }
        let mut tx = self.pool.begin().await?;
        // READ COMMITTED is set before the first lock, as the other transactions here do. A stricter
        // default would fix the snapshot before a lock wait.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if let Some(admin) = admin {
            lock_lifecycle_tx(&mut tx, tenant.0).await?;
            require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        }
        if admin.is_some() {
            refuse_built_in(client_id)?;
        }
        // The client's row is locked before anything is read. A wait for a concurrent patch ends with
        // the latest committed fields, so this patch keeps every field it does not set. The user's lock
        // is never taken here, so a client mutation cannot wait on a user while holding this lock.
        let current = client_locked_tx(&mut tx, tenant.0, client_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        service_update_patch_guard(&current, &patch)?;
        let mut updated = current.clone();
        if let Some(name) = patch.name {
            updated.name = name;
        }
        if let Some(redirect_uris_json) = patch.redirect_uris_json {
            updated.redirect_uris_json = redirect_uris_json;
        }
        if let Some(grant_types_json) = patch.grant_types_json {
            updated.grant_types_json = grant_types_json;
        }
        if let Some(scopes_json) = patch.scopes_json {
            updated.scopes_json = scopes_json;
        }
        if let Some(skip_consent) = patch.skip_consent {
            updated.skip_consent = skip_consent;
        }
        if let Some(post_logout_redirect_uris_json) = patch.post_logout_redirect_uris_json {
            updated.post_logout_redirect_uris_json = post_logout_redirect_uris_json;
        }
        if let Some(id_token_signed_response_alg) = patch.id_token_signed_response_alg {
            updated.id_token_signed_response_alg = id_token_signed_response_alg;
        }
        // A service caller keeps its machine shape and a resource keeps its name under the row lock:
        // no patch can change either registration's kind.
        service_update_guard(&current, &updated)?;
        sqlx::query(
            "UPDATE clients SET name = $1, redirect_uris_json = $2, grant_types_json = $3, \
             scopes_json = $4, skip_consent = $5, post_logout_redirect_uris_json = $8, id_token_signed_response_alg = $9 WHERE tenant_id = $6 AND id = $7",
        )
        .bind(&updated.name)
        .bind(&updated.redirect_uris_json)
        .bind(&updated.grant_types_json)
        .bind(&updated.scopes_json)
        .bind(updated.skip_consent)
        .bind(tenant.0)
        .bind(client_id)
        .bind(&updated.post_logout_redirect_uris_json)
        .bind(&updated.id_token_signed_response_alg)
        .execute(&mut *tx)
        .await?;
        audit_tx(&mut tx, tenant.0, &audit, now()).await?;
        tx.commit().await?;
        Ok(updated)
    }

    async fn rotate_client_secret_audited_checked(
        &self,
        tenant: &TenantId,
        client_id: &str,
        secret_hash: &SecretHash,
        admin: Option<&super::AdminAuthority>,
        audit: AuditEvent,
    ) -> Result<ClientRow, StoreError> {
        if admin.is_none() {
            refuse_built_in(client_id)?;
        }
        let mut tx = self.pool.begin().await?;
        // READ COMMITTED is set before the first lock, as the other transactions here do. A stricter
        // default would fix the snapshot before a lock wait.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if let Some(admin) = admin {
            lock_lifecycle_tx(&mut tx, tenant.0).await?;
            require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        }
        if admin.is_some() {
            refuse_built_in(client_id)?;
        }
        let current = client_locked_tx(&mut tx, tenant.0, client_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        if current.client_type != "confidential" {
            return Err(StoreError::Conflict(PUBLIC_CLIENT_HAS_NO_SECRET.to_owned()));
        }
        sqlx::query("UPDATE clients SET secret_hash = $1 WHERE tenant_id = $2 AND id = $3")
            .bind(secret_hash.as_str())
            .bind(tenant.0)
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        audit_tx(&mut tx, tenant.0, &audit, now()).await?;
        tx.commit().await?;
        Ok(ClientRow {
            secret_hash: Some(secret_hash.as_str().to_owned()),
            ..current
        })
    }

    async fn delete_client_audited_checked(
        &self,
        tenant: &TenantId,
        client_id: &str,
        admin: Option<&super::AdminAuthority>,
        audit: AuditEvent,
    ) -> Result<(), StoreError> {
        if admin.is_none() {
            refuse_built_in(client_id)?;
        }
        let mut tx = self.pool.begin().await?;
        // READ COMMITTED is set before the first lock, as the other transactions here do. A stricter
        // default would fix the snapshot before a lock wait.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if let Some(admin) = admin {
            lock_lifecycle_tx(&mut tx, tenant.0).await?;
            require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        }
        if admin.is_some() {
            refuse_built_in(client_id)?;
        }
        // The client's row lock comes first. A token spend holds a share lock on this row for its whole
        // transaction, so a spend either finishes before this delete or sees the client gone.
        client_locked_tx(&mut tx, tenant.0, client_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        // The dependents go first, so the foreign keys to the client are never left dangling.
        sqlx::query("DELETE FROM auth_codes WHERE tenant_id = $1 AND client_id = $2")
            .bind(tenant.0)
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM refresh_tokens WHERE tenant_id = $1 AND client_id = $2")
            .bind(tenant.0)
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM clients WHERE tenant_id = $1 AND id = $2")
            .bind(tenant.0)
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        audit_tx(&mut tx, tenant.0, &audit, now()).await?;
        tx.commit().await?;
        Ok(())
    }
}

fn tenant_from_row(row: &PgRow) -> Result<TenantRow, sqlx::Error> {
    Ok(TenantRow {
        id: TenantId(row.try_get("id")?),
        slug: row.try_get("slug")?,
        issuer: row.try_get("issuer")?,
        issuer_locked: row.try_get("issuer_locked")?,
        issuer_epoch: row.try_get("issuer_epoch")?,
        created_at: row.try_get("created_at")?,
    })
}

fn user_from_row(row: &PgRow) -> Result<UserRow, sqlx::Error> {
    Ok(UserRow {
        id: UserId(row.try_get("id")?),
        tenant_id: TenantId(row.try_get("tenant_id")?),
        username: row.try_get("username")?,
        email: row.try_get("email")?,
        email_verified: row.try_get("email_verified")?,
        display_name: row.try_get("display_name")?,
        created_at: row.try_get("created_at")?,
        enabled: row.try_get("enabled")?,
        access_generation: row.try_get("access_generation")?,
    })
}

fn client_from_row(row: &PgRow) -> Result<ClientRow, sqlx::Error> {
    Ok(ClientRow {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        client_type: row.try_get("client_type")?,
        secret_hash: row.try_get("secret_hash")?,
        redirect_uris_json: row.try_get("redirect_uris_json")?,
        grant_types_json: row.try_get("grant_types_json")?,
        scopes_json: row.try_get("scopes_json")?,
        skip_consent: row.try_get("skip_consent")?,
        post_logout_redirect_uris_json: row.try_get("post_logout_redirect_uris_json")?,
        target_client_id: row.try_get("target_client_id")?,
        id_token_signed_response_alg: row.try_get("id_token_signed_response_alg")?,
    })
}

/// The live count after one more charge: grows by one below the caller's cap, and is kept as it is at
/// or above it, so a lower-cap caller never lowers a count another caller built up. See the SQLite store.
fn next_live_count(stored: i64, cap: u32) -> u32 {
    let stored = u32::try_from(stored).unwrap_or(u32::MAX);
    if stored >= cap.max(1) {
        stored
    } else {
        stored + 1
    }
}

fn password_from_row(row: &PgRow) -> Result<super::PasswordTotpRow, sqlx::Error> {
    Ok(super::PasswordTotpRow {
        id: row.try_get("id")?,
        password_hash: row.try_get("password_hash")?,
        sealed_totp_key: row.try_get("sealed_totp_key")?,
        last_totp_step: row.try_get("last_totp_step")?,
        created_at: row.try_get("created_at")?,
        last_used_at: row.try_get("last_used_at")?,
    })
}

/// Reads the pair of a user-and-pair join, whose pair columns are aliased `pair_*`. A row with no pair
/// (a left join with no match) reads as `None`.
fn pair_from_joined_row(row: &PgRow) -> Result<Option<super::PasswordTotpRow>, sqlx::Error> {
    let Some(id) = row.try_get::<Option<Uuid>, _>("pair_id")? else {
        return Ok(None);
    };
    Ok(Some(super::PasswordTotpRow {
        id,
        password_hash: row.try_get("pair_hash")?,
        sealed_totp_key: row.try_get("pair_sealed")?,
        last_totp_step: row.try_get("pair_step")?,
        created_at: row.try_get("pair_created")?,
        last_used_at: row.try_get("pair_used")?,
    }))
}

fn passkey_from_row(row: &PgRow) -> Result<PasskeyRow, sqlx::Error> {
    Ok(PasskeyRow {
        id: row.try_get("id")?,
        user_id: UserId(row.try_get("user_id")?),
        credential_id: row.try_get("credential_id")?,
        passkey_json: row.try_get("passkey_json")?,
        name: row.try_get("name")?,
        created_at: row.try_get("created_at")?,
        last_used_at: row.try_get("last_used_at")?,
    })
}

fn ceremony_from_row(row: &PgRow) -> Result<CeremonyRow, sqlx::Error> {
    Ok(CeremonyRow {
        id: row.try_get("id")?,
        tenant_id: TenantId(row.try_get("tenant_id")?),
        kind: row.try_get("kind")?,
        state_json: row.try_get("state_json")?,
        user_id: row.try_get::<Option<Uuid>, _>("user_id")?.map(UserId),
        expires_at: row.try_get("expires_at")?,
    })
}

fn session_from_row(row: &PgRow) -> Result<SessionRow, sqlx::Error> {
    Ok(SessionRow {
        id_hash: hash_col(row, "id_hash")?,
        tenant_id: TenantId(row.try_get("tenant_id")?),
        user_id: UserId(row.try_get("user_id")?),
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
    })
}

fn auth_code_from_row(row: &PgRow) -> Result<AuthCodeRow, sqlx::Error> {
    Ok(AuthCodeRow {
        code_hash: hash_col(row, "code_hash")?,
        tenant_id: TenantId(row.try_get("tenant_id")?),
        client_id: row.try_get("client_id")?,
        user_id: UserId(row.try_get("user_id")?),
        redirect_uri: row.try_get("redirect_uri")?,
        scope: row.try_get("scope")?,
        nonce: row.try_get("nonce")?,
        code_challenge: row.try_get("code_challenge")?,
        auth_time: row.try_get("auth_time")?,
        expires_at: row.try_get("expires_at")?,
        used_at: row.try_get("used_at")?,
        session_public_id: row.try_get("session_public_id")?,
    })
}

fn refresh_token_from_row(row: &PgRow) -> Result<RefreshTokenRow, sqlx::Error> {
    Ok(RefreshTokenRow {
        token_hash: hash_col(row, "token_hash")?,
        tenant_id: TenantId(row.try_get("tenant_id")?),
        client_id: row.try_get("client_id")?,
        user_id: UserId(row.try_get("user_id")?),
        family_id: row.try_get("family_id")?,
        scope: row.try_get("scope")?,
        auth_time: row.try_get("auth_time")?,
        expires_at: row.try_get("expires_at")?,
        revoked_at: row.try_get("revoked_at")?,
        session_public_id: row.try_get("session_public_id")?,
    })
}

fn signing_key_from_row(row: &PgRow) -> Result<SigningKeyRow, sqlx::Error> {
    let created_at: OffsetDateTime = row.try_get("created_at")?;
    Ok(SigningKeyRow {
        kid: row.try_get("kid")?,
        tenant_id: TenantId(row.try_get("tenant_id")?),
        alg: row.try_get("alg")?,
        sealed_private_key: row.try_get("sealed_private_key")?,
        public_jwk_json: row.try_get("public_jwk_json")?,
        created_at,
        activate_at: row
            .try_get::<Option<OffsetDateTime>, _>("activate_at")?
            .unwrap_or(created_at),
        retired_at: row.try_get("retired_at")?,
        sealed_public_jwk: row.try_get("sealed_public_jwk")?,
    })
}

fn decode_count(count: i64) -> Result<u64, sqlx::Error> {
    u64::try_from(count).map_err(|err| sqlx::Error::Decode(Box::new(err)))
}

fn hash_col(row: &PgRow, column: &str) -> Result<SecretHash, sqlx::Error> {
    SecretHash::from_hex(&row.try_get::<String, _>(column)?)
        .map_err(|err| sqlx::Error::Decode(Box::new(err)))
}

/// Spends the setup token if it is unused and unexpired. Returns `true` when this call spent it.
/// Inserts a refresh token inside a transaction. `session` is the public ID of the session the token's family
/// belongs to, set by the store from the locked parent row or code; `None` leaves the token unlinked.
async fn insert_refresh_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    token: &RefreshTokenRow,
    session: Option<Uuid>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, family_id, scope, \
         auth_time, expires_at, revoked_at, session_public_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(token.token_hash.as_str())
    .bind(token.tenant_id.0)
    .bind(&token.client_id)
    .bind(token.user_id.0)
    .bind(&token.family_id)
    .bind(&token.scope)
    .bind(token.auth_time)
    .bind(token.expires_at)
    .bind(token.revoked_at)
    .bind(session)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// The owner and family of the refresh token `token_hash` in `tenant`, or `None` when no such token
/// exists. Neither changes after insertion, so a caller may read them before taking the user's lock.
async fn owner_and_family_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &TenantId,
    token_hash: &SecretHash,
) -> Result<Option<(Uuid, String, String)>, StoreError> {
    let row: Option<(Uuid, String, String)> = sqlx::query_as(
        "SELECT user_id, family_id, client_id FROM refresh_tokens WHERE tenant_id = $1 AND token_hash = $2",
    )
    .bind(tenant.0)
    .bind(token_hash.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row)
}

/// Takes the transaction-scoped lock of one refresh-token family. Rotations and replays of a family
/// hold it, so a replay's scan cannot start while a rotation of that family is in flight.
async fn lock_family_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &TenantId,
    family: &str,
) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("refresh-family:{}:{family}", tenant.0))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Handles a replay inside the caller's transaction, which must hold the family lock. If the token
/// `token_hash` was rotated away, was issued to `client_id`, and has not expired, every current token
/// of its family that belongs to the same tenant, client and user is revoked, and a
/// `token.reuse_detected` event is appended, and the family's grant tombstone recorded, only when a current
/// row actually ended. Returns whether that happened. Any other token changes
/// nothing.
///
/// The family's scope is part of the predicate, so a family name that appears under another client,
/// user or tenant is never touched. An empty family name revokes nothing.
async fn revoke_replayed_family_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    token_hash: &SecretHash,
    client_id: &str,
    at: OffsetDateTime,
) -> Result<bool, StoreError> {
    let row = sqlx::query(
        "SELECT family_id, user_id, client_id, rotated_at, expires_at FROM refresh_tokens \
         WHERE tenant_id = $1 AND token_hash = $2",
    )
    .bind(tenant)
    .bind(token_hash.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(false);
    };
    let family: String = row.try_get("family_id")?;
    let user: Uuid = row.try_get("user_id")?;
    let owner: String = row.try_get("client_id")?;
    let rotated: Option<OffsetDateTime> = row.try_get("rotated_at")?;
    let expires_at: OffsetDateTime = row.try_get("expires_at")?;
    if owner != client_id || rotated.is_none() || family.is_empty() || expires_at <= at {
        return Ok(false);
    }
    let revoked = sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = $1 WHERE tenant_id = $2 AND client_id = $3 \
         AND user_id = $4 AND family_id = $5 AND revoked_at IS NULL",
    )
    .bind(at)
    .bind(tenant)
    .bind(client_id)
    .bind(user)
    .bind(&family)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    // Nothing ended, so an earlier replay or an end already covers the family: no tombstone and no event.
    if revoked == 0 {
        return Ok(false);
    }
    // The family's access tokens are dead for their lifetime, recorded in the same transaction as the ended rows.
    insert_grant_revocation_tx(
        tx,
        tenant,
        user,
        client_id,
        &super::grant_ref(&family),
        at + ACCESS_TOKEN_TTL,
        at,
    )
    .await?;
    let audit = AuditEvent {
        actor: Some(UserId(user)),
        action: "token.reuse_detected".to_owned(),
        detail: serde_json::json!({ "client_id": client_id, "revoked": revoked }),
    };
    audit_tx(tx, tenant, &audit, at).await?;
    Ok(true)
}

/// Writes one JTI tombstone inside the caller's transaction. `true` only when a new row was recorded.
async fn insert_access_revocation_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
    client_id: &str,
    jti_hash: &str,
    expires_at: OffsetDateTime,
    at: OffsetDateTime,
) -> Result<bool, StoreError> {
    let inserted = sqlx::query(
        "INSERT INTO access_token_revocations (tenant_id, user_id, client_id, jti_hash, expires_at, \
         revoked_at) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(tenant)
    .bind(user)
    .bind(client_id)
    .bind(jti_hash)
    .bind(expires_at)
    .bind(at)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(inserted == 1)
}

/// Writes one grant tombstone inside the caller's transaction. `true` only when a new row was recorded.
async fn insert_grant_revocation_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
    client_id: &str,
    grant_ref: &str,
    expires_at: OffsetDateTime,
    at: OffsetDateTime,
) -> Result<bool, StoreError> {
    let inserted = sqlx::query(
        "INSERT INTO grant_revocations (tenant_id, user_id, client_id, grant_ref, expires_at, \
         revoked_at) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(tenant)
    .bind(user)
    .bind(client_id)
    .bind(grant_ref)
    .bind(expires_at)
    .bind(at)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(inserted == 1)
}

/// Writes one service-token tombstone inside the caller's transaction. `true` only when a new row was
/// recorded, so a repeated revocation is idempotent.
async fn insert_service_revocation_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    client_id: &str,
    jti_hash: &str,
    expires_at: OffsetDateTime,
    at: OffsetDateTime,
) -> Result<bool, StoreError> {
    let inserted = sqlx::query(
        "INSERT INTO service_token_revocations (tenant_id, client_id, jti_hash, expires_at, \
         revoked_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
    )
    .bind(tenant)
    .bind(client_id)
    .bind(jti_hash)
    .bind(expires_at)
    .bind(at)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(inserted == 1)
}

/// Whether a live tombstone of `(tenant, user, client_id)` revokes the access token with this hashed JTI or
/// with this grant reference, at `at`. Generic over the executor so a plain read can use the pool and an
/// administrator check can use the transaction it holds under the actor lock.
async fn access_revoked_on<'e, E>(
    exec: E,
    tenant: Uuid,
    user: Uuid,
    client_id: &str,
    jti_hash: &str,
    grant_ref: Option<&str>,
    at: OffsetDateTime,
) -> Result<bool, StoreError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let revoked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM access_token_revocations WHERE tenant_id = $1 AND user_id = $2 \
         AND client_id = $3 AND jti_hash = $4 AND expires_at > $5) \
         OR EXISTS (SELECT 1 FROM grant_revocations WHERE tenant_id = $1 AND user_id = $2 \
         AND client_id = $3 AND grant_ref = $6 AND expires_at > $5)",
    )
    .bind(tenant)
    .bind(user)
    .bind(client_id)
    .bind(jti_hash)
    .bind(at)
    .bind(grant_ref)
    .fetch_one(exec)
    .await?;
    Ok(revoked)
}

/// Whether the session with `public_id` belongs to `user` and has not been explicitly revoked. Expiry is
/// never read. Generic over the executor, so a plain read uses the pool and a snapshot uses its connection.
async fn session_not_revoked_on<'e, E>(
    exec: E,
    tenant: Uuid,
    user: Uuid,
    public_id: Uuid,
) -> Result<bool, StoreError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let not_revoked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sessions WHERE tenant_id = $1 AND user_id = $2 \
         AND public_id = $3 AND revoked_at IS NULL)",
    )
    .bind(tenant)
    .bind(user)
    .bind(public_id)
    .fetch_one(exec)
    .await?;
    Ok(not_revoked)
}

/// Whether an unexpired service-token tombstone for `(tenant, client_id, jti)` exists at `at`. Reads only
/// live rows, so an expired tombstone is not a revocation. Generic over the executor, as above.
async fn service_token_revoked_on<'e, E>(
    exec: E,
    tenant: Uuid,
    client_id: &str,
    jti: &str,
    at: OffsetDateTime,
) -> Result<bool, StoreError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let revoked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM service_token_revocations WHERE tenant_id = $1 \
         AND client_id = $2 AND jti_hash = $3 \
         AND expires_at > $4)",
    )
    .bind(tenant)
    .bind(client_id)
    .bind(jti_hash(jti))
    .bind(at)
    .fetch_one(exec)
    .await?;
    Ok(revoked)
}

/// The refresh token with `token_hash` if it is current at `at`: unrevoked, unexpired, of an enabled user,
/// and, when `client_id` is given, issued to that client. Changes nothing. Generic over the executor.
async fn current_refresh_on<'e, E>(
    exec: E,
    tenant: Uuid,
    token_hash: &str,
    client_id: Option<&str>,
    at: OffsetDateTime,
) -> Result<Option<RefreshTokenRow>, StoreError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let row = sqlx::query(
        "SELECT token_hash, tenant_id, client_id, user_id, family_id, scope, auth_time, \
         expires_at, revoked_at, session_public_id FROM refresh_tokens \
         WHERE tenant_id = $1 AND token_hash = $2 AND revoked_at IS NULL AND expires_at > $3 \
         AND user_id IN (SELECT id FROM users WHERE tenant_id = $1 AND enabled) \
         AND ($4::text IS NULL OR client_id = $4)",
    )
    .bind(tenant)
    .bind(token_hash)
    .bind(at)
    .bind(client_id)
    .fetch_optional(exec)
    .await?;
    Ok(row.as_ref().map(refresh_token_from_row).transpose()?)
}

/// Judges one introspection inside the snapshot transaction, in the contract's order: the caller first,
/// then its entitlement to the token, then the token's own state. Every read uses `conn`, the connection
/// that holds the snapshot. Nothing is written.
async fn judge_introspection_tx(
    conn: &mut sqlx::PgConnection,
    tenant: Uuid,
    caller: ClientCredentialCheck<'_>,
    token: InspectedToken<'_>,
    at: OffsetDateTime,
) -> Result<Judged, StoreError> {
    let Some(caller_row) = client_on(&mut *conn, tenant, caller.client_id).await? else {
        return Ok(Judged::ClientRefused);
    };
    if !caller_admitted(&caller_row, caller) {
        return Ok(Judged::ClientRefused);
    }
    match token {
        InspectedToken::Human {
            user,
            access,
            access_generation,
            session,
        } => {
            // Only the token's own audience may learn anything about it.
            if access.client_id != caller_row.id || !unexpired(access.expires_at, at) {
                return Ok(Judged::Inactive);
            }
            let user_row = user_on(&mut *conn, tenant, user.0).await?;
            if !human_user_current(user_row.as_ref(), access_generation) {
                return Ok(Judged::Inactive);
            }
            let revoked = access_revoked_on(
                &mut *conn,
                tenant,
                user.0,
                &access.client_id,
                &jti_hash(&access.jti),
                access.grant_ref.as_deref(),
                at,
            )
            .await?;
            if revoked {
                return Ok(Judged::Inactive);
            }
            let live = match session {
                Some(public_id) => {
                    session_not_revoked_on(&mut *conn, tenant, user.0, public_id).await?
                }
                None => true,
            };
            if !live {
                return Ok(Judged::Inactive);
            }
            Ok(Judged::Active {
                expires_at: access.expires_at,
            })
        }
        InspectedToken::Service {
            client_id,
            target_client_id,
            jti,
            scope,
            expires_at,
        } => {
            if !service_entitled(&caller_row.id, client_id, target_client_id)
                || !unexpired(expires_at, at)
            {
                return Ok(Judged::Inactive);
            }
            let issuer = client_on(&mut *conn, tenant, client_id).await?;
            let target = client_on(&mut *conn, tenant, target_client_id).await?;
            if !service_token_holds(
                issuer.as_ref(),
                target.as_ref(),
                client_id,
                target_client_id,
                scope,
            ) {
                return Ok(Judged::Inactive);
            }
            if service_token_revoked_on(&mut *conn, tenant, client_id, jti, at).await? {
                return Ok(Judged::Inactive);
            }
            Ok(Judged::Active { expires_at })
        }
        InspectedToken::Refresh { token_hash } => {
            // The lookup is scoped to the caller, so another client's token is simply absent.
            let Some(row) = current_refresh_on(
                &mut *conn,
                tenant,
                token_hash.as_str(),
                Some(caller_row.id.as_str()),
                at,
            )
            .await?
            else {
                return Ok(Judged::Inactive);
            };
            if !refresh_client_allows(&caller_row, &row.scope) {
                return Ok(Judged::Inactive);
            }
            Ok(Judged::Refresh(RefreshFacts {
                user_id: row.user_id,
                scope: row.scope,
                expires_at: row.expires_at,
            }))
        }
    }
}

/// Ends the refresh family of `token_hash` for an RFC 7009 revocation, inside the caller's transaction. The
/// token must belong to `client`, be unexpired, and be current or rotated away. The lock order is the owner's
/// row, then the owning client's current credential (the grant is not checked), then the family, then the child
/// rows. The owner, client and family are pre-read before any lock, since they never change after insertion, so
/// a token of another client takes no foreign lock. The token's state is read again after the locks, with a
/// fresh clock. Returns [`Revocation::Revoked`] only when a row ended or a new tombstone was recorded.
async fn revoke_family_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &TenantId,
    client: ClientCredentialCheck<'_>,
    token_hash: &SecretHash,
) -> Result<Revocation, StoreError> {
    // A token of another client, or no token, changes nothing and takes no lock.
    let Some((owner, family, token_client)) = owner_and_family_tx(tx, tenant, token_hash).await?
    else {
        return Ok(Revocation::Unchanged);
    };
    if token_client != client.client_id {
        return Ok(Revocation::Unchanged);
    }
    // A missing user has no token left to end.
    if lock_user_tx(tx, tenant.0, owner).await?.is_none() {
        return Ok(Revocation::Unchanged);
    }
    // The owning client's current credential is checked under a shared lock before the token's state is judged,
    // so a stale credential is refused whether the token is live, expired or already ended. A client row that is
    // absent was deleted after the HTTP layer authenticated it: unchanged, not refused.
    match client_shared_tx(tx, tenant.0, client.client_id).await? {
        None => return Ok(Revocation::Unchanged),
        Some(registered) if !admits_credential(&registered, client) => {
            return Ok(Revocation::ClientRefused);
        }
        Some(_) => {}
    }
    lock_family_tx(tx, tenant, &family).await?;
    // Read again under the locks: the state may have changed while this transaction waited for them.
    let Some(row) = sqlx::query(
        "SELECT rotated_at, revoked_at, expires_at FROM refresh_tokens \
         WHERE tenant_id = $1 AND token_hash = $2",
    )
    .bind(tenant.0)
    .bind(token_hash.as_str())
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(Revocation::Unchanged);
    };
    let rotated: Option<OffsetDateTime> = row.try_get("rotated_at")?;
    let revoked: Option<OffsetDateTime> = row.try_get("revoked_at")?;
    let expires_at: OffsetDateTime = row.try_get("expires_at")?;
    let at = now();
    // Ended by something other than rotation (a revocation or a disable) leaves nothing to end, and an expired
    // token is already dead.
    let ended_otherwise = revoked.is_some() && rotated.is_none();
    if family.is_empty() || expires_at <= at || ended_otherwise {
        return Ok(Revocation::Unchanged);
    }
    let ended = sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = $1 WHERE tenant_id = $2 AND client_id = $3 \
         AND user_id = $4 AND family_id = $5 AND revoked_at IS NULL",
    )
    .bind(at)
    .bind(tenant.0)
    .bind(client.client_id)
    .bind(owner)
    .bind(&family)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    // The family's access tokens are dead for their lifetime, recorded in the same transaction as the ended rows.
    let tombstoned = insert_grant_revocation_tx(
        tx,
        tenant.0,
        owner,
        client.client_id,
        &super::grant_ref(&family),
        at + ACCESS_TOKEN_TTL,
        at,
    )
    .await?;
    if ended == 0 && !tombstoned {
        return Ok(Revocation::Unchanged);
    }
    let audit = AuditEvent {
        actor: Some(UserId(owner)),
        action: "token.family_revoked".to_owned(),
        detail: serde_json::json!({
            "client_id": client.client_id,
            "user_id": owner.to_string(),
            "rows_ended": ended,
        }),
    };
    audit_tx(tx, tenant.0, &audit, at).await?;
    Ok(Revocation::Revoked)
}

/// Reads one client and locks its row until the caller's transaction ends. Client mutations and token
/// spends both lock the client row, so they serialize on it.
async fn client_locked_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    client_id: &str,
) -> Result<Option<ClientRow>, StoreError> {
    let row = sqlx::query(
        "SELECT id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, \
         scopes_json, skip_consent, post_logout_redirect_uris_json, target_client_id, id_token_signed_response_alg FROM clients WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(client_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.as_ref().map(client_from_row).transpose()?)
}

/// Reads one client and takes a shared lock on its row until the caller's transaction ends. A token spend
/// or a code issue holds it while it checks the client's current registration, so a concurrent update or
/// delete (which takes the exclusive lock) waits for the spend, and a spend waits for the update.
async fn client_shared_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    client_id: &str,
) -> Result<Option<ClientRow>, StoreError> {
    let row = sqlx::query(
        "SELECT id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, \
         scopes_json, skip_consent, post_logout_redirect_uris_json, target_client_id, id_token_signed_response_alg FROM clients WHERE tenant_id = $1 AND id = $2 FOR SHARE",
    )
    .bind(tenant)
    .bind(client_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.as_ref().map(client_from_row).transpose()?)
}

/// Under the create transaction's row locks, refuses a client that names itself a service caller
/// without a machine caller's shape, and one whose target is missing or not eligible. A client without
/// a target is not a service caller and is never touched.
/// Under the create transaction's row locks, refuses a targetless client that claims the machine
/// grant, a client that names a target without a machine caller's shape, a noncanonical or self
/// target, and a target that is missing or not eligible. Shared policy lives in `service.rs`.
async fn service_create_guard_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    client: &ClientRow,
) -> Result<(), StoreError> {
    let Some(target_id) = service_create_caller_guard(client)? else {
        return Ok(());
    };
    let eligible = client_shared_tx(tx, tenant, target_id)
        .await?
        .is_some_and(|target| service_target_eligible(&target, &client.id));
    if eligible {
        Ok(())
    } else {
        Err(StoreError::Conflict(SERVICE_TARGET_CONFLICT.to_owned()))
    }
}

/// Runs on every new pooled connection. The connection takes the serving lease in shared mode, and once the
/// fence is armed it must also find the stored issuer and epoch the process armed with. A refusal ends the
/// connection, so a stale process cannot serve. The error text is fixed, because sqlx logs it.
async fn fence_connection(
    conn: &mut PgConnection,
    armed: &OnceLock<Fence>,
) -> Result<(), sqlx::Error> {
    let taken = pg_try_lease(&mut *conn, LeaseMode::Shared)
        .await
        .map_err(|_| refusal(FENCE_UNCHECKED))?;
    if !taken {
        return Err(refusal(FENCE_HELD));
    }
    // Read only now, after the lease: a callback that started before arming cannot skip the comparison.
    let Some(armed) = armed.get() else {
        return Ok(());
    };
    let stored: Option<(String, Option<Uuid>)> =
        sqlx::query_as("SELECT issuer, issuer_epoch FROM tenants WHERE slug = 'default'")
            .fetch_optional(&mut *conn)
            .await
            .map_err(|_| refusal(FENCE_UNCHECKED))?;
    match stored {
        Some((issuer, epoch)) if issuer == armed.issuer && epoch == armed.epoch => Ok(()),
        _ => Err(refusal(FENCE_STALE)),
    }
}

fn refusal(text: &'static str) -> sqlx::Error {
    sqlx::Error::Configuration(text.into())
}

/// The stored issuer and epoch of the default tenant, or `None` when no tenant exists yet.
async fn read_fence(pool: &PgPool) -> Result<Option<Fence>, StoreError> {
    let row: Option<(String, Option<Uuid>)> =
        sqlx::query_as("SELECT issuer, issuer_epoch FROM tenants WHERE slug = 'default'")
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|(issuer, epoch)| Fence { issuer, epoch }))
}

/// Refuses a stored issuer that differs from `issuer`, before any migration. Only the `issuer` column is
/// read, because the migrations before 0017 do not have the epoch column. A database with no `tenants`
/// table has nothing stored, so it passes.
async fn refuse_other_issuer(pool: &PgPool, issuer: &str) -> Result<(), StoreError> {
    let has_tenants: bool = sqlx::query_scalar("SELECT to_regclass('tenants') IS NOT NULL")
        .fetch_one(pool)
        .await?;
    if !has_tenants {
        return Ok(());
    }
    let stored: Option<String> =
        sqlx::query_scalar("SELECT issuer FROM tenants WHERE slug = 'default'")
            .fetch_optional(pool)
            .await?;
    match stored {
        Some(stored) if stored != issuer => Err(StoreError::IssuerMismatch { stored }),
        _ => Ok(()),
    }
}

/// Appends an audit event inside a transaction.
pub(super) async fn audit_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    audit: &AuditEvent,
    at: OffsetDateTime,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(Uuid::new_v4())
    .bind(tenant)
    .bind(at)
    .bind(audit.actor.as_ref().map(|user| user.0))
    .bind(&audit.action)
    .bind(audit.detail.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Spends the setup token if it is unused and unexpired. Returns whether the token is an
/// automatic startup token, or `None` when the token was not spendable.
async fn consume_setup_token_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    token_hash: &SecretHash,
    current: OffsetDateTime,
) -> Result<Option<bool>, StoreError> {
    let automatic: Option<bool> = sqlx::query_scalar(
        "UPDATE setup_tokens SET used_at = $1 WHERE tenant_id = $2 AND token_hash = $3 \
         AND used_at IS NULL AND expires_at > $1 RETURNING automatic",
    )
    .bind(current)
    .bind(tenant)
    .bind(token_hash.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    Ok(automatic)
}

/// Locks the tenant's issuer, but only if it still equals `expected_issuer` and, for an automatic
/// token, is still unlocked. The conditional update takes the tenant row lock, so it serializes
/// concurrent setup completions and issuer changes. Returns `true` when this call locked the issuer.
async fn lock_issuer_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    expected_issuer: &str,
    automatic: bool,
) -> Result<bool, StoreError> {
    let result = sqlx::query(
        "UPDATE tenants SET issuer_locked = true WHERE id = $1 AND issuer = $2 \
         AND (NOT issuer_locked OR NOT $3)",
    )
    .bind(tenant)
    .bind(expected_issuer)
    .bind(automatic)
    .execute(&mut **tx)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Creates the principal and the user row for `row`, inside a transaction.
async fn insert_user_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    row: &UserRow,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES ($1, $2, 'user', $3)",
    )
    .bind(row.id.0)
    .bind(row.tenant_id.0)
    .bind(row.created_at)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO users (id, tenant_id, username, email, email_verified, display_name, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(row.id.0)
    .bind(row.tenant_id.0)
    .bind(&row.username)
    .bind(row.email.as_deref())
    .bind(row.email_verified)
    .bind(row.display_name.as_deref())
    .bind(row.created_at)
    .execute(&mut **tx)
    .await
    .map_err(|err| unique_violation(err, USERNAME_TAKEN))?;
    Ok(())
}

/// The page read, in the fixed column order [`audit_from_row`] decodes. Every value is a bound parameter. Only
/// fixed SQL text is pushed. Times are `timestamptz` values, bound as whole microseconds (see
/// [`AuditQuery::new`]). `prefix` is empty for a read and `EXPLAIN ` for the index check.
fn audit_page_select(
    prefix: &str,
    tenant: &TenantId,
    query: &AuditQuery,
) -> sqlx::QueryBuilder<sqlx::Postgres> {
    let filter = query.filter();
    let mut select = sqlx::QueryBuilder::new(prefix);
    select
        .push("SELECT id, tenant_id, at, actor_principal_id, action, detail_json FROM audit_events WHERE tenant_id = ")
        .push_bind(tenant.0);
    if let Some(from) = query.lower_bound() {
        select.push(" AND at >= ").push_bind(from);
    }
    if let Some(to) = filter.to {
        select.push(" AND at < ").push_bind(to);
    }
    if let Some(action) = &filter.action {
        select.push(" AND action = ").push_bind(action.clone());
    }
    if let Some(actor) = &filter.actor {
        select.push(" AND actor_principal_id = ").push_bind(actor.0);
    }
    if let Some(after) = query.after() {
        // The row-value comparison is the keyset position: it seeks the index past the cursor.
        select
            .push(" AND (at, id) > (")
            .push_bind(after.at())
            .push(", ")
            .push_bind(after.id())
            .push(")");
    }
    // One row past the page proves another event exists; the page drops it.
    select
        .push(" ORDER BY at, id LIMIT ")
        .push_bind(i64::from(query.limit().get()) + 1);
    select
}

/// Reads an audit event row.
fn audit_from_row(row: &PgRow) -> Result<AuditRow, sqlx::Error> {
    let detail: String = row.try_get("detail_json")?;
    Ok(AuditRow {
        id: row.try_get("id")?,
        tenant_id: TenantId(row.try_get("tenant_id")?),
        at: row.try_get("at")?,
        actor: row
            .try_get::<Option<Uuid>, _>("actor_principal_id")?
            .map(UserId),
        action: row.try_get("action")?,
        detail: serde_json::from_str(&detail).map_err(|err| sqlx::Error::Decode(Box::new(err)))?,
    })
}

/// Adds the user to the admin group, creating the group first if it does not exist.
async fn join_admin_group_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
    group: &str,
) -> Result<(), StoreError> {
    let group_id: Uuid = sqlx::query_scalar(
        "INSERT INTO groups (id, tenant_id, name) VALUES ($1, $2, $3) \
         ON CONFLICT (tenant_id, name) DO UPDATE SET name = EXCLUDED.name \
         RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(tenant)
    .bind(group)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO group_members (group_id, principal_id, tenant_id) VALUES ($1, $2, $3) \
         ON CONFLICT (group_id, principal_id) DO NOTHING",
    )
    .bind(group_id)
    .bind(user)
    .bind(tenant)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Stores the administrator's passkey.
/// Deletes every passkey and the password pair of the user, and every setup ceremony bound to the user, for a
/// reset. Returns the passkeys deleted and whether a pair was deleted.
async fn clear_factors_for_reset_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
) -> Result<(u64, bool), StoreError> {
    let superseded_passkeys =
        sqlx::query("DELETE FROM passkeys WHERE tenant_id = $1 AND user_id = $2")
            .bind(tenant)
            .bind(user)
            .execute(&mut **tx)
            .await?
            .rows_affected();
    let superseded_password =
        sqlx::query("DELETE FROM password_credentials WHERE tenant_id = $1 AND user_id = $2")
            .bind(tenant)
            .bind(user)
            .execute(&mut **tx)
            .await?
            .rows_affected()
            > 0;
    // Every setup ceremony bound to the user ends with the reset, so none can finish after it.
    sqlx::query("DELETE FROM webauthn_ceremonies WHERE tenant_id = $1 AND user_id = $2")
        .bind(tenant)
        .bind(user)
        .execute(&mut **tx)
        .await?;
    Ok((superseded_passkeys, superseded_password))
}

/// Stores a password and TOTP pair. The caller has already spent its setup ceremony in the same transaction.
async fn insert_password_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    pair: &super::NewPasswordTotp,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO password_credentials (id, tenant_id, user_id, password_hash, sealed_totp_key, \
         last_totp_step, created_at, last_used_at) VALUES ($1, $2, $3, $4, $5, $6, $7, NULL)",
    )
    .bind(pair.id)
    .bind(tenant)
    .bind(pair.user_id.0)
    .bind(&pair.password_hash)
    .bind(pair.sealed_totp_key.as_slice())
    .bind(pair.used_step)
    .bind(pair.created_at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Stores the credential a completed enrollment or reset adds.
async fn insert_credential_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    credential: &super::NewCredential,
) -> Result<(), StoreError> {
    match credential {
        super::NewCredential::Passkey(passkey) => {
            insert_passkey_tx(tx, tenant, passkey.user_id.0, passkey).await
        }
        super::NewCredential::Password(pair) => insert_password_tx(tx, tenant, pair).await,
    }
}

/// Deletes the setup ceremony that `pair` names, if it is live at `at`, of the pair's kind, and bound to the
/// pair's user. Returns whether exactly one row went. The caller holds the user's lock and commits only if
/// this succeeds.
async fn delete_setup_ceremony_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    pair: &super::NewPasswordTotp,
    at: OffsetDateTime,
) -> Result<bool, StoreError> {
    let deleted = sqlx::query(
        "DELETE FROM webauthn_ceremonies WHERE tenant_id = $1 AND id = $2 AND kind = $3 \
         AND user_id = $4 AND expires_at > $5",
    )
    .bind(tenant)
    .bind(pair.id)
    .bind(pair.ceremony_kind)
    .bind(pair.user_id.0)
    .bind(at)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok(deleted == 1)
}

async fn insert_passkey_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
    passkey: &PasskeyRow,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO passkeys (id, tenant_id, user_id, credential_id, passkey_json, name, \
         created_at, last_used_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(passkey.id)
    .bind(tenant)
    .bind(user)
    .bind(&passkey.credential_id)
    .bind(&passkey.passkey_json)
    .bind(&passkey.name)
    .bind(passkey.created_at)
    .bind(passkey.last_used_at)
    .execute(&mut **tx)
    .await
    .map_err(|err| unique_violation(err, CREDENTIAL_REGISTERED))?;
    Ok(())
}

/// Appends the setup's audit event.
async fn setup_audit_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    actor: Uuid,
    action: &str,
    detail: &serde_json::Value,
    current: OffsetDateTime,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(Uuid::new_v4())
    .bind(tenant)
    .bind(current)
    .bind(actor)
    .bind(action)
    .bind(detail.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Writes an enrollment link inside the caller's transaction. Only the hash of its token is stored.
async fn insert_enrollment_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
    enrollment: &super::NewEnrollment,
    created: OffsetDateTime,
    purpose: &str,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO enrollment_tokens (token_hash, tenant_id, user_id, created_at, expires_at, \
         used_at, revoked_at, purpose) VALUES ($1, $2, $3, $4, $5, NULL, NULL, $6)",
    )
    .bind(enrollment.token_hash.as_str())
    .bind(tenant)
    .bind(user)
    .bind(created)
    .bind(enrollment.expires_at)
    .bind(purpose)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Locks the user row before anything else in an enrollment write is read. Reissue and completion
/// both take this lock first, so they cannot deadlock on the link rows. Returns `false` when the
/// user is not in the tenant.
async fn lock_user_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
) -> Result<Option<bool>, StoreError> {
    let enabled: Option<bool> =
        sqlx::query_scalar("SELECT enabled FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
            .bind(tenant)
            .bind(user)
            .fetch_optional(&mut **tx)
            .await?;
    Ok(enabled)
}

/// Locks the user under the caller's transaction and refuses a raw write for a user who is missing or
/// disabled: a missing user is [`StoreError::NotFound`], a disabled one [`USER_DISABLED`]. The check and the
/// insert that follows see the same state, so a row is never stored for an account that a re-enable would
/// make live.
async fn require_enabled_locked_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
) -> Result<(), StoreError> {
    match lock_user_tx(tx, tenant, user).await? {
        None => Err(StoreError::NotFound),
        Some(false) => Err(StoreError::Conflict(USER_DISABLED.to_owned())),
        Some(true) => Ok(()),
    }
}

/// Whether `id_hash` is a session of `user` in the tenant, unexpired at `at`, and, when `max_age` is
/// given, begun no more than `max_age` before `at`. Called only after the user's row lock is held.
async fn session_valid_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    id_hash: &SecretHash,
    user: Uuid,
    at: OffsetDateTime,
    max_age: Option<time::Duration>,
) -> Result<bool, StoreError> {
    Ok(session_public_id_tx(tx, tenant, id_hash, user, at, max_age)
        .await?
        .is_some())
}

/// The public ID of the session `id_hash` when that session is live for `user` at `at`: explicitly not
/// revoked, unexpired, begun no later than `at`, and held by an enabled user. `None` otherwise. Called only
/// after the user's row lock is held. Mirrors the SQLite rule.
async fn session_public_id_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    id_hash: &SecretHash,
    user: Uuid,
    at: OffsetDateTime,
    max_age: Option<time::Duration>,
) -> Result<Option<Uuid>, StoreError> {
    Ok(session_identity_tx(tx, tenant, id_hash, user, at, max_age)
        .await?
        .map(|(public_id, _)| public_id))
}

/// The public ID and `created_at` (the session's `auth_time`) of the session `id_hash` when it is live for
/// `user` at `at`. It applies exactly the predicates of [`session_public_id_tx`], in the same single query.
/// Called only after the user's row lock is held.
/// The unlocked pre-read for a decision: the device row's client and the session's owner. Both are immutable, so
/// the read only names the rows to lock, and every check is repeated under those locks. `None` when no grant
/// matches the binding in the tenant.
async fn decide_pre_read(
    pool: &PgPool,
    tenant: &TenantId,
    binding: DecisionBinding<'_>,
    session: &SecretHash,
) -> Result<Option<(String, Option<Uuid>)>, StoreError> {
    let row = match binding {
        DecisionBinding::UserCode(user_code_hash) => sqlx::query(
            "SELECT client_id FROM device_grants WHERE tenant_id = $1 AND user_code_hash = $2",
        )
        .bind(tenant.0)
        .bind(user_code_hash.as_str()),
        DecisionBinding::Ceremony(ceremony) => sqlx::query(
            "SELECT client_id FROM device_grants WHERE tenant_id = $1 AND device_code_hash = $2",
        )
        .bind(tenant.0)
        .bind(ceremony.identity.device_code_hash().as_str()),
    }
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let client_id: String = row.try_get("client_id")?;
    let owner: Option<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM sessions WHERE tenant_id = $1 AND id_hash = $2")
            .bind(tenant.0)
            .bind(session.as_str())
            .fetch_optional(pool)
            .await?;
    Ok(Some((client_id, owner)))
}

/// Attempts a poll may take before it gives up. A retry only follows a rollback, so no attempt writes anything twice.
const POLL_ATTEMPTS: usize = 3;

/// What an unlocked pre-read of a device row says. It names the rows to lock and is never trusted for a decision.
struct PollPre {
    client_id: String,
    state: String,
    /// The approving user, read only for an approved row. Immutable once approved.
    owner: Option<Uuid>,
}

/// The outcome of one attempt: a final answer, or a request to roll back and retry user-first.
enum PollAttempt {
    Done(DevicePoll),
    RetryUserFirst,
}

/// A decode failure of a stored number, reported as a database error.
fn decode_failure(err: impl std::error::Error + Send + Sync + 'static) -> StoreError {
    StoreError::Db(sqlx::Error::Decode(Box::new(err)))
}

/// The device row's client, state and owner, read without a lock.
async fn poll_pre_read(
    pool: &PgPool,
    tenant: &TenantId,
    device_code_hash: &SecretHash,
) -> Result<Option<PollPre>, StoreError> {
    let Some(row) = sqlx::query(
        "SELECT client_id, state, approved_user_id FROM device_grants \
         WHERE tenant_id = $1 AND device_code_hash = $2",
    )
    .bind(tenant.0)
    .bind(device_code_hash.as_str())
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };
    let state: String = row.try_get("state")?;
    let owner = if state == "approved" {
        row.try_get::<Option<Uuid>, _>("approved_user_id")?
    } else {
        None
    };
    Ok(Some(PollPre {
        client_id: row.try_get("client_id")?,
        state,
        owner,
    }))
}

/// One attempt at a poll, in lock order: the owner's row (approved only), the client row (shared), then the device row.
/// A refusal returns before any write. Dropping the transaction rolls back.
async fn poll_attempt(
    pool: &PgPool,
    tenant: &TenantId,
    device_code_hash: &SecretHash,
    client: ClientCheck<'_>,
    pre: &PollPre,
    expected: Option<&DeviceIssue>,
    successor: Option<&RefreshTokenRow>,
) -> Result<PollAttempt, StoreError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    let owner = match pre.owner {
        Some(owner) => user_locked_tx(&mut tx, tenant.0, owner).await?,
        None => None,
    };
    let registered = client_shared_tx(&mut tx, tenant.0, &pre.client_id).await?;
    let Some(row) = sqlx::query(
        "SELECT client_id, state, interval_secs, next_poll_at, expires_at, requested_scope, granted_scope, \
         approved_user_id, approved_session_public_id, approved_auth_time, approved_generation \
         FROM device_grants WHERE tenant_id = $1 AND device_code_hash = $2 FOR UPDATE",
    )
    .bind(tenant.0)
    .bind(device_code_hash.as_str())
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(PollAttempt::Done(DevicePoll::InvalidGrant));
    };
    let state: String = row.try_get("state")?;
    let locked_client: String = row.try_get("client_id")?;
    if locked_client != client.client_id || state == "consumed" {
        return Ok(PollAttempt::Done(DevicePoll::InvalidGrant));
    }
    // The grant's client never changes, so the row locked here is the one the pre-read named.
    if locked_client != pre.client_id {
        return Ok(PollAttempt::Done(DevicePoll::ClientRefused));
    }
    let Some(registered) = registered else {
        return Ok(PollAttempt::Done(DevicePoll::ClientRefused));
    };
    if !admits_client(&registered, device_check(client)) {
        return Ok(PollAttempt::Done(DevicePoll::ClientRefused));
    }
    // The clock is read after the last lock wait (policy A2). Expiry is judged before the state, whatever it is (C3).
    let at = now();
    let expires_at: OffsetDateTime = row.try_get("expires_at")?;
    if expires_at <= at {
        return Ok(PollAttempt::Done(DevicePoll::ExpiredToken));
    }
    let outcome = match state.as_str() {
        "denied" => DevicePoll::AccessDenied,
        "pending" => pending_poll_tx(&mut tx, tenant.0, device_code_hash, &row, at).await?,
        "approved" => {
            // Without the owner's row held, the approval cannot be re-checked in lock order: roll back and retry.
            let Some(owner) = owner else {
                return Ok(PollAttempt::RetryUserFirst);
            };
            issue_approved_tx(
                &mut tx,
                tenant,
                device_code_hash,
                Approved {
                    row: &row,
                    owner: &owner,
                    registered: &registered,
                    expected,
                    successor,
                },
                at,
            )
            .await?
        }
        _ => DevicePoll::InvalidGrant,
    };
    tx.commit().await?;
    Ok(PollAttempt::Done(outcome))
}

/// A poll on a pending grant. A too-fast poll adds one step to the interval, cumulatively and capped. Either way the
/// next poll time is rewritten from the clock read under the lock, and the state does not change.
async fn pending_poll_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    device_code_hash: &SecretHash,
    row: &PgRow,
    at: OffsetDateTime,
) -> Result<DevicePoll, StoreError> {
    let stored: i32 = row.try_get("interval_secs")?;
    let interval = u32::try_from(stored).map_err(decode_failure)?;
    let next_poll_at: OffsetDateTime = row.try_get("next_poll_at")?;
    let (outcome, interval) = if at < next_poll_at {
        let slowed = (interval + DEVICE_INTERVAL_STEP_SECS).min(DEVICE_MAX_INTERVAL_SECS);
        (
            DevicePoll::SlowDown {
                interval_secs: slowed,
            },
            slowed,
        )
    } else {
        (
            DevicePoll::Pending {
                interval_secs: interval,
            },
            interval,
        )
    };
    sqlx::query(
        "UPDATE device_grants SET interval_secs = $1, next_poll_at = $2 \
         WHERE tenant_id = $3 AND device_code_hash = $4 AND state = 'pending'",
    )
    .bind(i32::try_from(interval).map_err(decode_failure)?)
    .bind(at + time::Duration::seconds(i64::from(interval)))
    .bind(tenant)
    .bind(device_code_hash.as_str())
    .execute(&mut **tx)
    .await?;
    Ok(outcome)
}

/// The one issue of an approved grant. Every check reads under the locks held by `tx`. A refusal returns before any write.
/// The issue consumes the grant, stores the successor linked to the approving session, and audits `token.issued`, all in
/// the caller's transaction.
/// The inputs of one issue: the approved row, its locked owner and client, and what the poll presented.
struct Approved<'a> {
    row: &'a PgRow,
    owner: &'a UserRow,
    registered: &'a ClientRow,
    expected: Option<&'a DeviceIssue>,
    successor: Option<&'a RefreshTokenRow>,
}

async fn issue_approved_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &TenantId,
    device_code_hash: &SecretHash,
    input: Approved<'_>,
    at: OffsetDateTime,
) -> Result<DevicePoll, StoreError> {
    let Approved {
        row,
        owner,
        registered,
        expected,
        successor,
    } = input;
    match approval_tx(tx, tenant.0, row, Some(owner), registered, at).await? {
        Approval::Live => {}
        Approval::Refused => return Ok(DevicePoll::AccessDenied),
        Approval::ScopeChanged => return Ok(DevicePoll::InvalidScope),
    }
    // Without a proof nothing is spent, whatever the scope (reviewer §17). The caller peeks, builds, and polls again.
    let Some(expected) = expected else {
        return Ok(DevicePoll::Retry);
    };
    let snapshot = snapshot_of_row(row)?;
    if *expected != snapshot {
        return Err(StoreError::Conflict(DEVICE_PROOF_MISMATCH.to_owned()));
    }
    // A successor is required exactly when the granted scope has offline_access, and it must be bound to this grant.
    let offline = snapshot
        .scope
        .split_whitespace()
        .any(|scope| scope == "offline_access");
    let bound = match successor {
        Some(token) => {
            offline
                && successor_binds(
                    token,
                    tenant,
                    &registered.id,
                    &snapshot.user_id.0.to_string(),
                    &snapshot.scope,
                    snapshot.auth_time,
                    at,
                )
        }
        None => !offline,
    };
    if !bound {
        return Err(StoreError::Conflict(DEVICE_SUCCESSOR_MISMATCH.to_owned()));
    }
    let consumed = sqlx::query(
        "UPDATE device_grants SET state = 'consumed', consumed_at = $1 \
         WHERE tenant_id = $2 AND device_code_hash = $3 AND state = 'approved'",
    )
    .bind(at)
    .bind(tenant.0)
    .bind(device_code_hash.as_str())
    .execute(&mut **tx)
    .await?;
    if consumed.rows_affected() != 1 {
        return Err(StoreError::NotFound);
    }
    if let Some(token) = successor {
        insert_refresh_tx(tx, token, Some(snapshot.session_public_id)).await?;
    }
    audit_tx(
        tx,
        tenant.0,
        &issued_audit_event(&snapshot.user_id, &registered.id),
        at,
    )
    .await?;
    Ok(DevicePoll::Issued(snapshot))
}

/// The approval snapshot stored on an approved row: exactly what a peek hands out and a poll must present back.
fn snapshot_of_row(row: &PgRow) -> Result<DeviceIssue, StoreError> {
    Ok(DeviceIssue {
        user_id: UserId(row.try_get("approved_user_id")?),
        session_public_id: row.try_get("approved_session_public_id")?,
        auth_time: row.try_get("approved_auth_time")?,
        scope: row.try_get("granted_scope")?,
        generation: row.try_get("approved_generation")?,
    })
}

/// The live check on an approved row, shared by peek and poll so the two cannot drift (SQLite `approval_tx`). `owner` is
/// the approving user's row: locked by a poll, read plainly by a peek. A missing owner refuses. Nothing is written.
async fn approval_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    row: &PgRow,
    owner: Option<&UserRow>,
    registered: &ClientRow,
    at: OffsetDateTime,
) -> Result<Approval, StoreError> {
    let Some(owner) = owner else {
        return Ok(Approval::Refused);
    };
    let public_id: Uuid = row.try_get("approved_session_public_id")?;
    let generation: i64 = row.try_get("approved_generation")?;
    let auth_time: OffsetDateTime = row.try_get("approved_auth_time")?;
    let granted: String = row.try_get("granted_scope")?;
    let requested: String = row.try_get("requested_scope")?;
    if !approval_is_live_tx(tx, tenant, public_id, owner, generation, auth_time, at).await? {
        return Ok(Approval::Refused);
    }
    let admin = requests_admin(&requested) && is_admin_member_tx(tx, tenant, owner.id.0).await?;
    let allowed = json_list(&registered.scopes_json).unwrap_or_default();
    if granted_scopes(&allowed, &requested, admin).join(" ") != granted {
        return Ok(Approval::ScopeChanged);
    }
    Ok(Approval::Live)
}

/// Whether the approving session is still live for the approving user, at the approved generation and start time:
/// unrevoked, unexpired, enabled. The same predicates as the SQLite check.
async fn approval_is_live_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    public_id: Uuid,
    owner: &UserRow,
    generation: i64,
    auth_time: OffsetDateTime,
    at: OffsetDateTime,
) -> Result<bool, StoreError> {
    let session: Option<(OffsetDateTime, OffsetDateTime, Option<OffsetDateTime>)> = sqlx::query_as(
        "SELECT created_at, expires_at, revoked_at FROM sessions \
         WHERE tenant_id = $1 AND public_id = $2 AND user_id = $3",
    )
    .bind(tenant)
    .bind(public_id)
    .bind(owner.id.0)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((created, expires, revoked)) = session else {
        return Ok(false);
    };
    Ok(owner.enabled
        && owner.access_generation == generation
        && revoked.is_none()
        && expires > at
        && created <= at
        && created == auth_time)
}

/// The user row, read without a lock. Used by peek only: a poll locks the row it reads.
async fn user_plain_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
) -> Result<Option<UserRow>, StoreError> {
    user_on(&mut **tx, tenant, user).await
}

/// Writes a denial of a pending device row. The caller holds the user and device locks and commits.
async fn deny_device_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    device_hash: &str,
    at: OffsetDateTime,
) -> Result<(), StoreError> {
    let denied = sqlx::query(
        "UPDATE device_grants SET state = 'denied', decided_at = $1 \
         WHERE tenant_id = $2 AND device_code_hash = $3 AND state = 'pending'",
    )
    .bind(at)
    .bind(tenant)
    .bind(device_hash)
    .execute(&mut **tx)
    .await?;
    if denied.rows_affected() != 1 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

async fn session_identity_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    id_hash: &SecretHash,
    user: Uuid,
    at: OffsetDateTime,
    max_age: Option<time::Duration>,
) -> Result<Option<(Uuid, OffsetDateTime)>, StoreError> {
    let row = sqlx::query(
        "SELECT s.public_id, s.user_id, s.created_at, s.expires_at, s.revoked_at, u.enabled \
         FROM sessions s JOIN users u ON u.tenant_id = s.tenant_id AND u.id = s.user_id \
         WHERE s.tenant_id = $1 AND s.id_hash = $2",
    )
    .bind(tenant)
    .bind(id_hash.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let owner: Uuid = row.try_get("user_id")?;
    let enabled: bool = row.try_get("enabled")?;
    let begun: OffsetDateTime = row.try_get("created_at")?;
    let expires: OffsetDateTime = row.try_get("expires_at")?;
    let revoked: Option<OffsetDateTime> = row.try_get("revoked_at")?;
    let fresh = max_age.is_none_or(|age| at - begun <= age);
    let live =
        enabled && owner == user && revoked.is_none() && expires > at && begun <= at && fresh;
    if !live {
        return Ok(None);
    }
    Ok(Some((row.try_get("public_id")?, begun)))
}

/// Inserts a session inside the caller's transaction under a fresh random public ID, and returns that ID.
/// The store generates the ID; no caller chooses it.
async fn insert_session_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    session: &SessionRow,
) -> Result<Uuid, StoreError> {
    let public_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at, public_id) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(session.id_hash.as_str())
    .bind(session.tenant_id.0)
    .bind(session.user_id.0)
    .bind(session.created_at)
    .bind(session.expires_at)
    .bind(public_id)
    .execute(&mut **tx)
    .await?;
    Ok(public_id)
}

/// Checks who acts on a user's sessions, under the caller's locks, before anything is read or written. A self
/// actor must hold a live session of `user` (see [`session_public_id_tx`]); an administrator is revalidated
/// (the caller has taken the tenant's lifecycle lock first). For either kind, an audit event whose actor is not
/// the acting principal is [`StoreError::Forbidden`]. Returns `Ok(false)` for a refused self actor.
async fn session_actor_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
    actor: super::SessionActor<'_>,
    audit: &AuditEvent,
    at: OffsetDateTime,
) -> Result<bool, StoreError> {
    match actor {
        super::SessionActor::SelfSession { current } => {
            if audit.actor.as_ref().map(|id| id.0) != Some(user) {
                return Err(StoreError::Forbidden);
            }
            session_valid_tx(tx, tenant, current, user, at, None).await
        }
        super::SessionActor::Admin(authority) => {
            require_administrator_tx(tx, tenant, authority, audit).await?;
            Ok(true)
        }
    }
}

/// Takes the locks a session mutation needs and checks its actor, in the order every such write uses. For an
/// administrator: the tenant's lifecycle lock, then the administrator's authority, then the target user's row. For
/// the owner: the user's row, then the owner's live session under the fresh clock. Returns the clock read after
/// the locks, or `None` when a self actor is refused. Nothing is read or written before this returns.
async fn begin_session_mutation_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
    actor: super::SessionActor<'_>,
    audit: &AuditEvent,
) -> Result<Option<OffsetDateTime>, StoreError> {
    match actor {
        super::SessionActor::Admin(authority) => {
            lock_lifecycle_tx(tx, tenant).await?;
            require_administrator_tx(tx, tenant, authority, audit).await?;
            lock_user_tx(tx, tenant, user).await?;
            Ok(Some(now()))
        }
        super::SessionActor::SelfSession { current } => {
            lock_user_tx(tx, tenant, user).await?;
            let at = now();
            let live = session_actor_tx(
                tx,
                tenant,
                user,
                super::SessionActor::SelfSession { current },
                audit,
                at,
            )
            .await?;
            Ok(live.then_some(at))
        }
    }
}

/// Locks the client rows and refresh families that the user's grants (unspent codes and current refresh
/// tokens, all of them or only those linked to `session`) belong to, before any of those grant rows is
/// written. The order is fixed: clients first, sorted by client ID, then families, sorted by family ID; the
/// user's row lock is already held. A client deleted meanwhile is skipped, since its grants went with it. A
/// client delete locks its row before it deletes children, so a revoke never holds a child row while it waits
/// for a client.
async fn lock_grant_parents_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: &TenantId,
    user: Uuid,
    session: Option<Uuid>,
) -> Result<(), StoreError> {
    let clients: Vec<String> = sqlx::query_scalar(
        "SELECT client_id FROM auth_codes WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL \
         AND ($3::uuid IS NULL OR session_public_id = $3) \
         UNION SELECT client_id FROM refresh_tokens WHERE tenant_id = $1 AND user_id = $2 \
         AND revoked_at IS NULL AND ($3::uuid IS NULL OR session_public_id = $3) \
         ORDER BY 1",
    )
    .bind(tenant.0)
    .bind(user)
    .bind(session)
    .fetch_all(&mut **tx)
    .await?;
    for client in &clients {
        client_shared_tx(tx, tenant.0, client).await?;
    }
    let families: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT family_id FROM refresh_tokens WHERE tenant_id = $1 AND user_id = $2 \
         AND revoked_at IS NULL AND ($3::uuid IS NULL OR session_public_id = $3) ORDER BY family_id",
    )
    .bind(tenant.0)
    .bind(user)
    .bind(session)
    .fetch_all(&mut **tx)
    .await?;
    for family in &families {
        lock_family_tx(tx, tenant, family).await?;
    }
    Ok(())
}

/// Writes an authorization code row inside a transaction. `session` is the public ID of the session the code
/// was issued for, set by the store; `None` leaves the code unlinked.
async fn insert_auth_code_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    code: &AuthCodeRow,
    session: Option<Uuid>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, \
         nonce, code_challenge, auth_time, expires_at, used_at, session_public_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(code.code_hash.as_str())
    .bind(code.tenant_id.0)
    .bind(&code.client_id)
    .bind(code.user_id.0)
    .bind(&code.redirect_uri)
    .bind(&code.scope)
    .bind(&code.nonce)
    .bind(&code.code_challenge)
    .bind(code.auth_time)
    .bind(code.expires_at)
    .bind(code.used_at)
    .bind(session)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Whether `user` is a member of `hatid-admins` in the tenant, read inside the caller's transaction. The same
/// membership rule as [`Store::is_member`]. Membership writes lock the user row before they change a group, so
/// the caller's user lock makes this read current.
async fn is_admin_member_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
) -> Result<bool, StoreError> {
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM group_members gm JOIN groups g ON g.id = gm.group_id \
         WHERE g.tenant_id = $1 AND g.name = $2 AND gm.principal_id = $3)",
    )
    .bind(tenant)
    .bind(ADMINS_GROUP)
    .bind(user)
    .fetch_one(&mut **tx)
    .await?;
    Ok(member)
}

/// The scope a consent request is granted under the caller's lock, with the same rule as the SQLite store:
/// `hatid:admin` only for a current `hatid-admins` member, and an unparseable registration grants nothing.
async fn consent_granted_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
    client: &ClientRow,
    requested: &str,
) -> Result<Vec<String>, StoreError> {
    let admin = requests_admin(requested) && is_admin_member_tx(tx, tenant, user).await?;
    let allowed = json_list(&client.scopes_json).unwrap_or_default();
    Ok(granted_scopes(&allowed, requested, admin))
}

/// The user that owns the pending consent request `id`, read without a lock. The owner is set when the request
/// is created and never changes, so it names the lock a decision takes first. `None` for a missing row, another
/// kind, or a row without a user.
async fn consent_owner_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    id: Uuid,
) -> Result<Option<Uuid>, StoreError> {
    let owner: Option<Option<Uuid>> = sqlx::query_scalar(
        "SELECT user_id FROM webauthn_ceremonies WHERE tenant_id = $1 AND id = $2 AND kind = $3",
    )
    .bind(tenant)
    .bind(id)
    .bind(CONSENT_KIND)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(owner.flatten())
}

/// The pending consent request `id` of the tenant, read and locked until the caller's transaction ends. Called
/// after the owner's user lock, so the row is the one that is current under that lock. Only the consent kind is
/// returned.
async fn consent_ceremony_locked_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    id: Uuid,
) -> Result<Option<CeremonyRow>, StoreError> {
    let row = sqlx::query(
        "SELECT id, tenant_id, kind, state_json, user_id, expires_at FROM webauthn_ceremonies \
         WHERE tenant_id = $1 AND id = $2 AND kind = $3 FOR UPDATE",
    )
    .bind(tenant)
    .bind(id)
    .bind(CONSENT_KIND)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.as_ref().map(ceremony_from_row).transpose()?)
}

/// The pending consent request `id` of the tenant, read without a row lock. Used only by the read-only view, which
/// takes no lock: a decision re-reads and locks the row under the user's lock before it acts.
async fn consent_ceremony_read_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    id: Uuid,
) -> Result<Option<CeremonyRow>, StoreError> {
    let row = sqlx::query(
        "SELECT id, tenant_id, kind, state_json, user_id, expires_at FROM webauthn_ceremonies \
         WHERE tenant_id = $1 AND id = $2 AND kind = $3",
    )
    .bind(tenant)
    .bind(id)
    .bind(CONSENT_KIND)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.as_ref().map(ceremony_from_row).transpose()?)
}

/// The client `client_id` of the tenant, read without a row lock. Used only by the read-only view.
async fn client_read_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    client_id: &str,
) -> Result<Option<ClientRow>, StoreError> {
    client_on(&mut **tx, tenant, client_id).await
}

/// Reads one client without a lock, through any executor: a pool, or a transaction's connection.
async fn client_on<'e, E>(
    exec: E,
    tenant: Uuid,
    client_id: &str,
) -> Result<Option<ClientRow>, StoreError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let row = sqlx::query(
        "SELECT id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, \
         scopes_json, skip_consent, post_logout_redirect_uris_json, target_client_id, id_token_signed_response_alg FROM clients WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(client_id)
    .fetch_optional(exec)
    .await?;
    Ok(row.as_ref().map(client_from_row).transpose()?)
}

/// Reads one user without a lock, through any executor.
async fn user_on<'e, E>(exec: E, tenant: Uuid, user: Uuid) -> Result<Option<UserRow>, StoreError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let row = sqlx::query(
        "SELECT id, tenant_id, username, email, email_verified, display_name, created_at, enabled, \
         access_generation FROM users WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(user)
    .fetch_optional(exec)
    .await?;
    Ok(row.as_ref().map(user_from_row).transpose()?)
}

/// Deletes the pending consent request `id` inside the caller's transaction. Called only on a decision that is
/// going to commit, so a refused decision leaves the request pending.
async fn consume_consent_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    id: Uuid,
) -> Result<(), StoreError> {
    sqlx::query("DELETE FROM webauthn_ceremonies WHERE tenant_id = $1 AND id = $2 AND kind = $3")
        .bind(tenant)
        .bind(id)
        .bind(CONSENT_KIND)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Spends a reset link and replaces the user's credentials. The caller holds the user's row lock and
/// has set READ COMMITTED. See [`Store::complete_reset`] for the full contract.
async fn complete_reset_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    token_hash: &SecretHash,
    completion: &super::ResetCompletion,
) -> Result<Option<super::ResetOutcome>, StoreError> {
    let user = completion.credential.user_id().0;
    let enrolled: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_factors WHERE tenant_id = $1 AND user_id = $2)",
    )
    .bind(tenant)
    .bind(user)
    .fetch_one(&mut **tx)
    .await?;
    if !enrolled {
        return Ok(None);
    }
    if let super::NewCredential::Password(pair) = &completion.credential {
        // The setup ceremony is spent in this transaction, with the link, or nothing is written.
        if pair.ceremony_kind != super::RESET_PASSWORD_KIND
            || !delete_setup_ceremony_tx(tx, tenant, pair, now()).await?
        {
            return Ok(None);
        }
    }
    // The link's row may be locked by a rival. The expiry is therefore checked again after the lock is held,
    // as enrollment does.
    let stale = now();
    let expires_at: Option<OffsetDateTime> = sqlx::query_scalar(
        "UPDATE enrollment_tokens SET used_at = $1 WHERE tenant_id = $2 AND token_hash = $3 \
         AND user_id = $4 AND purpose = 'reset' AND used_at IS NULL AND revoked_at IS NULL \
         AND expires_at > $1 RETURNING expires_at",
    )
    .bind(stale)
    .bind(tenant)
    .bind(token_hash.as_str())
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(expires_at) = expires_at else {
        return Ok(None);
    };
    let at = now();
    if expires_at <= at {
        return Ok(None);
    }
    let (superseded_passkeys, superseded_password) =
        clear_factors_for_reset_tx(tx, tenant, user).await?;
    // Sessions are tombstoned, not deleted: a grant linked to a session keeps a valid reference to it. Only the
    // sessions newly revoked here are counted.
    let revoked_sessions = sqlx::query(
        "UPDATE sessions SET revoked_at = $1 WHERE tenant_id = $2 AND user_id = $3 AND revoked_at IS NULL",
    )
    .bind(at)
    .bind(tenant)
    .bind(user)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    // Codes are spent before refresh tokens are revoked, so a successor never outlives a spent code.
    let revoked_auth_codes = sqlx::query(
        "UPDATE auth_codes SET used_at = $1 WHERE tenant_id = $2 AND user_id = $3 AND used_at IS NULL",
    )
    .bind(at)
    .bind(tenant)
    .bind(user)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    let revoked_refresh_tokens = sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = $1 WHERE tenant_id = $2 AND user_id = $3 \
         AND revoked_at IS NULL",
    )
    .bind(at)
    .bind(tenant)
    .bind(user)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    // Inserted after the old passkeys are gone, so re-registering the same authenticator succeeds. A
    // credential owned by another user conflicts, and the caller's rollback undoes all of this.
    // A recovery ends every access token minted before it, as a disable does (D3), in the same transaction.
    sqlx::query("UPDATE users SET access_generation = access_generation + 1 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant)
        .bind(user)
        .execute(&mut **tx)
        .await?;
    insert_credential_tx(tx, tenant, &completion.credential).await?;
    audit_tx(tx, tenant, &completion.audit, at).await?;
    let row = sqlx::query(
        "SELECT id, tenant_id, username, email, email_verified, display_name, created_at, enabled, access_generation \
         FROM users WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(user)
    .fetch_one(&mut **tx)
    .await?;
    Ok(Some(super::ResetOutcome {
        user: user_from_row(&row)?,
        superseded_passkeys,
        superseded_password,
        revoked_sessions,
        revoked_refresh_tokens,
        revoked_auth_codes,
    }))
}

/// Takes the tenant's signing key lock: a transaction-scoped advisory lock keyed by the bare tenant ID. Every
/// writer of the tenant's signing keys takes it, so first-key inserts, rotations and erasures serialize. It is
/// taken after the lifecycle lock and an administrator's row, the order every writer uses.
async fn lock_signing_keys_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(tenant.to_string())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Takes the tenant's signing key lock in shared mode. It conflicts only with [`lock_signing_keys_tx`], so
/// issuing readers do not block one another, and a reader waits for any rotation that holds the lock.
async fn lock_signing_keys_shared_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))")
        .bind(tenant.to_string())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Reads the tenant's keys in the order `signing_keys` uses, inside the caller's transaction, with the same
/// `usable_after` filter. The caller holds the signing key lock, so the rows it judges are the rows it then changes.
async fn signing_keys_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    usable_after: Option<OffsetDateTime>,
) -> Result<Vec<SigningKeyRow>, StoreError> {
    let rows = sqlx::query(
        "SELECT kid, tenant_id, alg, sealed_private_key, public_jwk_json, created_at, activate_at, retired_at, \
         sealed_public_jwk FROM signing_keys WHERE tenant_id = $1 \
         AND ($2::timestamptz IS NULL OR retired_at IS NULL OR retired_at > $2::timestamptz) ORDER BY created_at, kid",
    )
    .bind(tenant)
    .bind(usable_after)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows
        .iter()
        .map(signing_key_from_row)
        .collect::<Result<_, _>>()?)
}

/// Writes one key row inside the caller's transaction. A kid that is already used is refused.
async fn insert_signing_key_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    key: &SigningKeyRow,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, \
         created_at, retired_at, activate_at, sealed_public_jwk) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(&key.kid)
    .bind(key.tenant_id.0)
    .bind(&key.alg)
    .bind(&key.sealed_private_key)
    .bind(&key.public_jwk_json)
    .bind(key.created_at)
    .bind(key.retired_at)
    .bind(key.activate_at)
    .bind(&key.sealed_public_jwk)
    .execute(&mut **tx)
    .await
    .map_err(|err| unique_violation(err, KEY_ID_TAKEN))?;
    Ok(())
}

/// Erases the private bytes of one key of the tenant, inside the caller's transaction.
async fn erase_private_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    kid: &str,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE signing_keys SET sealed_private_key = $1 WHERE tenant_id = $2 AND kid = $3",
    )
    .bind(Vec::<u8>::new())
    .bind(tenant)
    .bind(kid)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Takes the tenant's lifecycle lock: a transaction-scoped advisory lock keyed by the tenant. Every
/// administrator lifecycle write of the tenant takes it first, before any user or group row, so
/// membership and account-lifecycle writes serialize with one another. It is not a row lock, so it does
/// not depend on any table's foreign keys. Token and credential transactions never take it, so the lock
/// order cannot form a cycle with them.
async fn lock_lifecycle_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("tenant-admin:{tenant}"))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Reads a user row of the tenant and locks it until the caller's transaction ends. The row carries the
/// current `enabled` state and access generation, read under the lock.
async fn user_locked_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
) -> Result<Option<UserRow>, StoreError> {
    let row = sqlx::query(
        "SELECT id, tenant_id, username, email, email_verified, display_name, created_at, enabled, \
         access_generation FROM users WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.as_ref().map(user_from_row).transpose()?)
}

/// Reads a group row of the tenant and locks it until the caller's transaction ends.
async fn group_locked_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    group: Uuid,
) -> Result<Option<super::GroupRow>, StoreError> {
    let row = sqlx::query(
        "SELECT id, tenant_id, name FROM groups WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(group)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row.as_ref().map(group_from_row).transpose()?)
}

/// Reads a group row.
fn group_from_row(row: &PgRow) -> Result<super::GroupRow, sqlx::Error> {
    Ok(super::GroupRow {
        id: GroupId(row.try_get("id")?),
        tenant_id: TenantId(row.try_get("tenant_id")?),
        name: row.try_get("name")?,
    })
}

/// Refuses a lifecycle or group write unless the acting administrator is authorized now: an enabled member of
/// the administrators group, at the access generation the request was authorized under. The audit event must
/// name that same administrator. Called under the tenant's lifecycle lock, after it is taken, so the state it
/// reads is the state the write changes. A refused write changes nothing.
async fn require_administrator_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    admin: &super::AdminAuthority,
    audit: &AuditEvent,
) -> Result<(), StoreError> {
    if audit.actor.as_ref() != Some(&admin.admin) {
        return Err(StoreError::Forbidden);
    }
    // The acting administrator's own row is locked before any check, so a revocation or reset that holds that
    // row finishes first, and the checks below read the state it left. This is the same row every such writer
    // locks, so the lock order is lifecycle, then this row, then the targets.
    if user_locked_tx(tx, tenant, admin.admin.0).await?.is_none() {
        return Err(StoreError::Forbidden);
    }
    let authorized: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM group_members gm \
         JOIN groups g ON g.tenant_id = gm.tenant_id AND g.id = gm.group_id \
         JOIN users u ON u.tenant_id = gm.tenant_id AND u.id = gm.principal_id \
         WHERE g.tenant_id = $1 AND g.name = $2 AND u.id = $3 AND u.enabled \
         AND u.access_generation = $4)",
    )
    .bind(tenant)
    .bind(ADMINS_GROUP)
    .bind(admin.admin.0)
    .bind(admin.access_generation)
    .fetch_one(&mut **tx)
    .await?;
    if !authorized {
        return Err(StoreError::Forbidden);
    }
    // A session the token named must still be the administrator's and not explicitly revoked. Expiry is not read.
    if let Some(session) = admin.session {
        let live: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM sessions WHERE tenant_id = $1 AND user_id = $2 \
             AND public_id = $3 AND revoked_at IS NULL)",
        )
        .bind(tenant)
        .bind(admin.admin.0)
        .bind(session)
        .fetch_one(&mut **tx)
        .await?;
        if !live {
            return Err(StoreError::Forbidden);
        }
    }
    // The access token the administrator acted with must still be unexpired, and neither its JTI nor its grant may
    // be revoked. The clock is read here, under the actor lock, not when the request was authorized.
    if let Some(access) = &admin.access {
        let at = now();
        if access.expires_at <= at
            || access_revoked_on(
                &mut **tx,
                tenant,
                admin.admin.0,
                &access.client_id,
                &jti_hash(&access.jti),
                access.grant_ref.as_deref(),
                at,
            )
            .await?
        {
            return Err(StoreError::Forbidden);
        }
    }
    Ok(())
}

/// Whether the user is a usable administrator: a member of the built-in group, enabled, and holding at
/// least one passkey. Read under the lifecycle lock.
async fn is_usable_admin_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
) -> Result<bool, StoreError> {
    let usable: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM group_members gm \
         JOIN groups g ON g.tenant_id = gm.tenant_id AND g.id = gm.group_id \
         JOIN users u ON u.tenant_id = gm.tenant_id AND u.id = gm.principal_id \
         WHERE g.tenant_id = $1 AND g.name = $2 AND u.id = $3 AND u.enabled \
         AND EXISTS (SELECT 1 FROM user_factors p WHERE p.tenant_id = u.tenant_id AND p.user_id = u.id))",
    )
    .bind(tenant)
    .bind(ADMINS_GROUP)
    .bind(user)
    .fetch_one(&mut **tx)
    .await?;
    Ok(usable)
}

/// Counts the tenant's usable administrators (see [`is_usable_admin_tx`]).
async fn usable_admin_count_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
) -> Result<i64, StoreError> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM group_members gm \
         JOIN groups g ON g.tenant_id = gm.tenant_id AND g.id = gm.group_id \
         JOIN users u ON u.tenant_id = gm.tenant_id AND u.id = gm.principal_id \
         WHERE g.tenant_id = $1 AND g.name = $2 AND u.enabled \
         AND EXISTS (SELECT 1 FROM user_factors p WHERE p.tenant_id = u.tenant_id AND p.user_id = u.id)",
    )
    .bind(tenant)
    .bind(ADMINS_GROUP)
    .fetch_one(&mut **tx)
    .await?;
    Ok(count)
}

/// Whether taking `user` out of the usable administrators (by removal, disable or delete) would leave the
/// tenant with none. Only a usable administrator can be the last one.
async fn last_usable_admin_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
) -> Result<bool, StoreError> {
    Ok(
        is_usable_admin_tx(tx, tenant, user).await?
            && usable_admin_count_tx(tx, tenant).await? <= 1,
    )
}

/// Ends every live credential of the user, for a disable or an enable: sessions are deleted, unused
/// authorization codes are spent, live refresh tokens are revoked, unspent enrollment and reset links are
/// revoked, and user-bound ceremonies are deleted. Passkeys, group memberships and external identities
/// are kept. Called under the user's row lock.
async fn end_live_state_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
    at: OffsetDateTime,
) -> Result<(), StoreError> {
    // Sessions are tombstoned, not deleted: grants linked to them keep a valid reference.
    sqlx::query(
        "UPDATE sessions SET revoked_at = $3 WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(tenant)
    .bind(user)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "UPDATE auth_codes SET used_at = $3 WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL",
    )
    .bind(tenant)
    .bind(user)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = $3 WHERE tenant_id = $1 AND user_id = $2 \
         AND revoked_at IS NULL",
    )
    .bind(tenant)
    .bind(user)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "UPDATE enrollment_tokens SET revoked_at = $3 WHERE tenant_id = $1 AND user_id = $2 \
         AND used_at IS NULL AND revoked_at IS NULL",
    )
    .bind(tenant)
    .bind(user)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM webauthn_ceremonies WHERE tenant_id = $1 AND user_id = $2")
        .bind(tenant)
        .bind(user)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Deletes every row that depends on the user, then the user row. The principal row is kept as a
/// tombstone, so audit events that name the user keep their actor.
async fn delete_user_rows_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    user: Uuid,
) -> Result<(), StoreError> {
    for statement in [
        "DELETE FROM group_members WHERE tenant_id = $1 AND principal_id = $2",
        "DELETE FROM passkeys WHERE tenant_id = $1 AND user_id = $2",
        "DELETE FROM password_credentials WHERE tenant_id = $1 AND user_id = $2",
        // Grants reference sessions without a delete action, so they go before the sessions they name.
        "DELETE FROM auth_codes WHERE tenant_id = $1 AND user_id = $2",
        "DELETE FROM refresh_tokens WHERE tenant_id = $1 AND user_id = $2",
        "DELETE FROM sessions WHERE tenant_id = $1 AND user_id = $2",
        "DELETE FROM external_identities WHERE tenant_id = $1 AND user_id = $2",
        "DELETE FROM enrollment_tokens WHERE tenant_id = $1 AND user_id = $2",
        "DELETE FROM webauthn_ceremonies WHERE tenant_id = $1 AND user_id = $2",
        "DELETE FROM users WHERE tenant_id = $1 AND id = $2",
    ] {
        sqlx::query(statement)
            .bind(tenant)
            .bind(user)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

/// The one transaction path both PostgreSQL device decisions run. Unlocked pre-reads name the rows to lock: the device
/// row's client, and the session's owner. Both are immutable, so a stale read can only lead to a lock on the wrong row,
/// which the checks under the locks refuse. Lock order: user, then client (approve only), then device. Every wait is
/// over before the clock is read, and a refusal returns before any write.
impl PgStore {
    async fn decide_device(
        &self,
        tenant: &TenantId,
        binding: DecisionBinding<'_>,
        session: &SecretHash,
        generation: i64,
        decision: DeviceDecision,
    ) -> Result<DeviceDecisionOutcome, StoreError> {
        let choice = choice_of(decision);
        // The request's current session must be the one the ceremony was bound to, for both allow and deny.
        if let DecisionBinding::Ceremony(ceremony) = binding
            && !ceremony_session_is_bound(ceremony, session)
        {
            return Ok(DeviceDecisionOutcome::SessionChanged);
        }
        // A ceremony approves only the variant it displayed. A mismatch is refused before anything is read.
        if let DecisionBinding::Ceremony(ceremony) = binding
            && !ceremony_choice_matches(ceremony, choice)
        {
            return Ok(DeviceDecisionOutcome::ScopeChanged);
        }
        let Some((client_id, owner)) =
            decide_pre_read(&self.pool, tenant, binding, session).await?
        else {
            return Ok(DeviceDecisionOutcome::Unknown);
        };

        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        let user = match owner {
            Some(owner) => user_locked_tx(&mut tx, tenant.0, owner).await?,
            None => None,
        };
        let client = match choice {
            Choice::Approve(_) => client_shared_tx(&mut tx, tenant.0, &client_id).await?,
            Choice::Deny => None,
        };
        let Some(row) = locate_device_row_tx(&mut tx, tenant.0, binding).await? else {
            return Ok(DeviceDecisionOutcome::Unknown);
        };
        let device_hash: String = row.try_get("device_code_hash")?;
        let state: String = row.try_get("state")?;
        let requested: String = row.try_get("requested_scope")?;
        let expires_at: OffsetDateTime = row.try_get("expires_at")?;
        // The client was locked by the pre-read's client_id. A device row's client never changes, so this holds;
        // if it ever did not, the locked client is not the grant's client and nothing is approved.
        let locked_client: String = row.try_get("client_id")?;
        if locked_client != client_id {
            return Ok(DeviceDecisionOutcome::ClientChanged);
        }
        // The clock is read after the last lock wait. The grant's and the ceremony's lifetimes are judged first.
        let at = now();
        if let Some(refusal) = lifetime_refusal(binding, &client_id, expires_at, at) {
            return Ok(refusal);
        }
        // The session must be live for the owner it names, checked under the user lock.
        let (Some(owner), Some(user)) = (owner, user) else {
            return Ok(DeviceDecisionOutcome::SessionChanged);
        };
        let Some((public_id, auth_time)) =
            bound_session_identity_tx(&mut tx, tenant.0, session, owner, at, binding).await?
        else {
            return Ok(DeviceDecisionOutcome::SessionChanged);
        };
        if state != "pending" {
            return Ok(DeviceDecisionOutcome::NotPending);
        }
        let variant = match choice {
            Choice::Deny => {
                deny_device_tx(&mut tx, tenant.0, &device_hash, at).await?;
                tx.commit().await?;
                return Ok(DeviceDecisionOutcome::Denied);
            }
            Choice::Approve(variant) => variant,
        };
        if user.access_generation != generation {
            return Ok(DeviceDecisionOutcome::SessionChanged);
        }
        let Some(client) = client.filter(|client| client_allows_grant(client, DEVICE_CODE_GRANT))
        else {
            return Ok(DeviceDecisionOutcome::ClientChanged);
        };
        let Some(granted) =
            granted_for_approval_tx(&mut tx, tenant.0, owner, &client, &requested, variant).await?
        else {
            return Ok(DeviceDecisionOutcome::ScopeChanged);
        };
        let approved = sqlx::query(
            "UPDATE device_grants SET state = 'approved', decided_at = $1, approved_user_id = $2, \
             approved_session_public_id = $3, approved_auth_time = $4, approved_generation = $5, granted_scope = $6 \
             WHERE tenant_id = $7 AND device_code_hash = $8 AND state = 'pending'",
        )
        .bind(at)
        .bind(owner)
        .bind(public_id)
        .bind(auth_time)
        .bind(user.access_generation)
        .bind(&granted)
        .bind(tenant.0)
        .bind(&device_hash)
        .execute(&mut *tx)
        .await?;
        if approved.rows_affected() != 1 {
            return Err(StoreError::NotFound);
        }
        tx.commit().await?;
        Ok(DeviceDecisionOutcome::Approved {
            granted_scope: granted,
        })
    }
}

/// The device row a decision is about, locked by its binding. The caller holds the user and client locks.
async fn locate_device_row_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    binding: DecisionBinding<'_>,
) -> Result<Option<PgRow>, StoreError> {
    let query = match binding {
        DecisionBinding::UserCode(user_code_hash) => sqlx::query(
            "SELECT device_code_hash, client_id, state, requested_scope, expires_at FROM device_grants \
             WHERE tenant_id = $1 AND user_code_hash = $2 FOR UPDATE",
        )
        .bind(tenant)
        .bind(user_code_hash.as_str()),
        DecisionBinding::Ceremony(ceremony) => sqlx::query(
            "SELECT device_code_hash, client_id, state, requested_scope, expires_at FROM device_grants \
             WHERE tenant_id = $1 AND device_code_hash = $2 FOR UPDATE",
        )
        .bind(tenant)
        .bind(ceremony.identity.device_code_hash().as_str()),
    };
    Ok(query.fetch_optional(&mut **tx).await?)
}

/// The live session's public ID and authentication time, when the session is live for `owner` and, for a ceremony, is
/// exactly the session it was bound to. `None` otherwise. The caller holds the owner's user lock.
async fn bound_session_identity_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    session: &SecretHash,
    owner: Uuid,
    at: OffsetDateTime,
    binding: DecisionBinding<'_>,
) -> Result<Option<(Uuid, OffsetDateTime)>, StoreError> {
    let Some((public_id, auth_time)) =
        session_identity_tx(tx, tenant, session, owner, at, None).await?
    else {
        return Ok(None);
    };
    if let DecisionBinding::Ceremony(ceremony) = binding
        && !ceremony_session_matches(ceremony, &owner.to_string(), public_id, auth_time)
    {
        return Ok(None);
    }
    Ok(Some((public_id, auth_time)))
}

/// The scope an approval would grant under the locks, or `None` when it must be refused: the variant is not the one
/// displayed, a requested scope is no longer registered, or the recomputed grant differs. `hatid:admin` counts only for
/// a current member, read under the user lock.
async fn granted_for_approval_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    owner: Uuid,
    client: &ClientRow,
    requested: &str,
    variant: ApprovalVariant,
) -> Result<Option<String>, StoreError> {
    let admin = requests_admin(requested) && is_admin_member_tx(tx, tenant, owner).await?;
    let allowed = json_list(&client.scopes_json).unwrap_or_default();
    let granted = granted_scopes(&allowed, requested, admin).join(" ");
    let approvable = approval_matches(
        requested,
        variant,
        |scope| allowed.iter().any(|item| item == scope),
        &granted,
    );
    Ok(approvable.then_some(granted))
}

/// Begins a charge transaction at READ COMMITTED, the level every rate-limit transaction pins.
async fn begin_charge(
    pool: &PgPool,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// The window arithmetic for one charge, run inside a transaction that has begun with
/// [`begin_charge`]. The upsert locks the bucket's row in one statement, creating it as an expired
/// placeholder if absent, so no purge can remove it between the insert and the lock. The clock is
/// read only after that lock is held.
async fn charge_locked(
    conn: &mut sqlx::PgConnection,
    tenant: &TenantId,
    bucket: &RateBucket,
    window: time::Duration,
    cap: u32,
    clock: &RateClock,
) -> Result<RateCharge, StoreError> {
    let row = sqlx::query(
        "INSERT INTO rate_limits (tenant_id, scope, bucket, window_end, count) \
         VALUES ($1, $2, $3, 'epoch', 0) \
         ON CONFLICT (tenant_id, scope, bucket) DO UPDATE SET count = rate_limits.count \
         RETURNING window_end, count",
    )
    .bind(tenant.0)
    .bind(bucket.scope())
    .bind(bucket.key())
    .fetch_one(&mut *conn)
    .await?;
    let now = clock();
    let stored_end: OffsetDateTime = row.try_get("window_end")?;
    let stored: i64 = row.try_get("count")?;
    let (window_end, count) = if stored_end <= now {
        (now + window, 1)
    } else {
        (stored_end, next_live_count(stored, cap))
    };
    sqlx::query(
        "UPDATE rate_limits SET window_end = $4, count = $5 \
         WHERE tenant_id = $1 AND scope = $2 AND bucket = $3",
    )
    .bind(tenant.0)
    .bind(bucket.scope())
    .bind(bucket.key())
    .bind(window_end)
    .bind(i64::from(count))
    .execute(&mut *conn)
    .await?;
    Ok(RateCharge { count, window_end })
}

#[async_trait]
impl Store for PgStore {
    async fn arm_issuer_fence(&self, issuer: &str, epoch: Option<Uuid>) -> Result<(), StoreError> {
        let fence = self
            .fence
            .as_ref()
            .ok_or(StoreError::Lease("this store takes no serving fence"))?;
        // The pair is the one bootstrap read, never a fresh read: a change and a change back since then
        // would otherwise be armed as the current generation.
        let armed = Fence {
            issuer: issuer.to_owned(),
            epoch,
        };
        let stored = read_fence(&self.pool).await?.ok_or(StoreError::NotFound)?;
        if stored != armed {
            return Err(fence_refusal(&stored.issuer, issuer));
        }
        fence
            .set(armed.clone())
            .map_err(|_| StoreError::Lease("the serving fence is already armed"))?;
        // New connections now compare with `armed`. A change that landed between the first read and the
        // arming is found by this second read, so it is refused here rather than by a later connection.
        let again = read_fence(&self.pool).await?.ok_or(StoreError::NotFound)?;
        if again != armed {
            return Err(fence_refusal(&again.issuer, issuer));
        }
        Ok(())
    }

    async fn ping(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    #[cfg(feature = "test-support")]
    async fn close_pool_for_tests(&self) {
        self.pool.close().await;
    }

    #[cfg(feature = "test-support")]
    async fn hold_every_connection_for_tests(&self) {
        let mut held = Vec::new();
        for _ in 0..self.pool.options().get_max_connections() {
            held.push(self.pool.acquire().await.expect("take a pooled connection"));
        }
        self.held
            .lock()
            .expect("the held list is not poisoned")
            .extend(held);
    }

    #[cfg(feature = "test-support")]
    async fn release_held_connections_for_tests(&self) {
        self.held
            .lock()
            .expect("the held list is not poisoned")
            .clear();
    }

    async fn default_tenant(&self) -> Result<Option<TenantRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id, slug, issuer, issuer_locked, issuer_epoch, created_at FROM tenants WHERE slug = 'default'",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(tenant_from_row).transpose()?)
    }

    async fn create_tenant(&self, slug: &str, issuer: &str) -> Result<TenantRow, StoreError> {
        let tenant = TenantRow {
            id: TenantId(Uuid::new_v4()),
            slug: slug.to_owned(),
            issuer: issuer.to_owned(),
            issuer_locked: false,
            issuer_epoch: None,
            created_at: now(),
        };
        sqlx::query(
            "INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(tenant.id.0)
        .bind(&tenant.slug)
        .bind(&tenant.issuer)
        .bind(tenant.issuer_locked)
        .bind(tenant.created_at)
        .execute(&self.pool)
        .await
        .map_err(|err| unique_violation(err, "tenant slug already exists"))?;
        Ok(tenant)
    }

    async fn set_issuer(&self, tenant: &TenantId, issuer: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE tenants SET issuer = $1 WHERE id = $2")
            .bind(issuer)
            .bind(tenant.0)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn lock_issuer(&self, tenant: &TenantId) -> Result<(), StoreError> {
        sqlx::query("UPDATE tenants SET issuer_locked = TRUE WHERE id = $1")
            .bind(tenant.0)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn users_awaiting_passkey(&self, tenant: &TenantId) -> Result<Vec<UserId>, StoreError> {
        let rows = sqlx::query(
            "SELECT id FROM users WHERE tenant_id = $1 AND passkeys_retired_at IS NOT NULL \
             AND NOT EXISTS (SELECT 1 FROM passkeys p WHERE p.tenant_id = users.tenant_id AND p.user_id = users.id) \
             ORDER BY id",
        )
        .bind(tenant.0)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| Ok(UserId(row.try_get("id")?)))
            .collect::<Result<_, sqlx::Error>>()
            .map_err(StoreError::from)
    }

    async fn create_user(&self, tenant: &TenantId, user: NewUser) -> Result<UserRow, StoreError> {
        let row = new_user_row(tenant, UserId(Uuid::new_v4()), user);
        let mut tx = self.pool.begin().await?;
        insert_user_tx(&mut tx, &row).await?;
        tx.commit().await?;
        Ok(row)
    }

    async fn create_user_audited(
        &self,
        tenant: &TenantId,
        id: UserId,
        user: NewUser,
        audit: AuditEvent,
    ) -> Result<UserRow, StoreError> {
        let row = new_user_row(tenant, id, user);
        let mut tx = self.pool.begin().await?;
        insert_user_tx(&mut tx, &row).await?;
        audit_tx(&mut tx, tenant.0, &audit, row.created_at).await?;
        tx.commit().await?;
        Ok(row)
    }

    async fn create_user_with_enrollment(
        &self,
        tenant: &TenantId,
        id: UserId,
        user: NewUser,
        enrollment: super::NewEnrollment,
        audit: AuditEvent,
    ) -> Result<UserRow, StoreError> {
        self.create_user_with_enrollment_checked(tenant, id, user, enrollment, None, audit)
            .await
    }

    async fn issue_enrollment(
        &self,
        tenant: &TenantId,
        user: &UserId,
        enrollment: super::NewEnrollment,
        audit: AuditEvent,
    ) -> Result<super::EnrollmentIssue, StoreError> {
        self.issue_enrollment_checked(tenant, user, enrollment, None, audit)
            .await
    }

    async fn peek_enrollment(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<Option<UserRow>, StoreError> {
        let row = sqlx::query(
            "SELECT u.id, u.tenant_id, u.username, u.email, u.email_verified, u.display_name, \
             u.created_at, u.enabled, u.access_generation, e.expires_at FROM enrollment_tokens e \
             JOIN users u ON u.tenant_id = e.tenant_id AND u.id = e.user_id \
             WHERE e.tenant_id = $1 AND e.token_hash = $2 AND e.purpose = 'enroll' \
             AND e.used_at IS NULL AND e.revoked_at IS NULL AND u.enabled \
             AND NOT EXISTS (SELECT 1 FROM user_factors p \
                 WHERE p.tenant_id = u.tenant_id AND p.user_id = u.id)",
        )
        .bind(tenant.0)
        .bind(token_hash.as_str())
        .fetch_optional(&self.pool)
        .await?;
        // The clock is read after the query, because the query may have waited for a connection or
        // a lock and a clock read before that wait would be stale.
        let Some(row) = row else {
            return Ok(None);
        };
        let expires_at: OffsetDateTime = row.try_get("expires_at")?;
        if expires_at <= now() {
            return Ok(None);
        }
        Ok(Some(user_from_row(&row)?))
    }

    async fn complete_enrollment(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        completion: super::EnrollmentCompletion,
    ) -> Result<Option<UserRow>, StoreError> {
        let user = completion.credential.user_id().0;
        let mut tx = self.pool.begin().await?;
        // READ COMMITTED is set before any statement runs, so each statement sees the rows committed
        // by the time it starts. A stricter session default would fix the snapshot before a row lock
        // wait.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if lock_user_tx(&mut tx, tenant.0, user).await? != Some(true) {
            return Ok(None);
        }
        let enrolled: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM user_factors WHERE tenant_id = $1 AND user_id = $2)",
        )
        .bind(tenant.0)
        .bind(user)
        .fetch_one(&mut *tx)
        .await?;
        if enrolled {
            return Ok(None);
        }
        if let super::NewCredential::Password(pair) = &completion.credential {
            // The setup ceremony is spent in this transaction, with the link, or nothing is written.
            if pair.ceremony_kind != super::ENROLL_PASSWORD_KIND
                || !delete_setup_ceremony_tx(&mut tx, tenant.0, pair, now()).await?
            {
                return Ok(None);
            }
        }
        // The UPDATE may wait for the link's row lock, and the clock read before it is then stale. The
        // link is spent only if it is still unexpired after the lock is held, as redeem_auth_code
        // does: the expiry is returned by the update and checked again below.
        let stale = now();
        let expires_at: Option<OffsetDateTime> = sqlx::query_scalar(
            "UPDATE enrollment_tokens SET used_at = $1 WHERE tenant_id = $2 AND token_hash = $3 \
             AND user_id = $4 AND purpose = 'enroll' AND used_at IS NULL AND revoked_at IS NULL \
             AND expires_at > $1 RETURNING expires_at",
        )
        .bind(stale)
        .bind(tenant.0)
        .bind(token_hash.as_str())
        .bind(user)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(expires_at) = expires_at else {
            return Ok(None);
        };
        let at = now();
        if expires_at <= at {
            tx.rollback().await?;
            return Ok(None);
        }
        let row = sqlx::query(
            "SELECT id, tenant_id, username, email, email_verified, display_name, created_at, enabled, access_generation \
             FROM users WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.0)
        .bind(user)
        .fetch_one(&mut *tx)
        .await?;
        let found = user_from_row(&row)?;
        insert_credential_tx(&mut tx, tenant.0, &completion.credential).await?;
        audit_tx(&mut tx, tenant.0, &completion.audit, at).await?;
        tx.commit().await?;
        Ok(Some(found))
    }

    async fn issue_reset(
        &self,
        tenant: &TenantId,
        user: &UserId,
        reset: super::NewEnrollment,
        audit: AuditEvent,
    ) -> Result<super::ResetIssue, StoreError> {
        self.issue_reset_checked(tenant, user, reset, None, audit)
            .await
    }

    async fn peek_reset(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<Option<UserRow>, StoreError> {
        let row = sqlx::query(
            "SELECT u.id, u.tenant_id, u.username, u.email, u.email_verified, u.display_name, \
             u.created_at, u.enabled, u.access_generation, e.expires_at FROM enrollment_tokens e \
             JOIN users u ON u.tenant_id = e.tenant_id AND u.id = e.user_id \
             WHERE e.tenant_id = $1 AND e.token_hash = $2 AND e.purpose = 'reset' \
             AND e.used_at IS NULL AND e.revoked_at IS NULL AND u.enabled \
             AND EXISTS (SELECT 1 FROM user_factors p \
                 WHERE p.tenant_id = u.tenant_id AND p.user_id = u.id)",
        )
        .bind(tenant.0)
        .bind(token_hash.as_str())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let expires_at: OffsetDateTime = row.try_get("expires_at")?;
        if expires_at <= now() {
            return Ok(None);
        }
        Ok(Some(user_from_row(&row)?))
    }

    async fn complete_reset(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        completion: super::ResetCompletion,
    ) -> Result<Option<super::ResetOutcome>, StoreError> {
        let user = completion.credential.user_id().0;
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        // The user's row is locked before the link, the same order as every other credential write.
        if lock_user_tx(&mut tx, tenant.0, user).await? != Some(true) {
            return Ok(None);
        }
        let outcome = complete_reset_tx(&mut tx, tenant.0, token_hash, &completion).await?;
        if outcome.is_some() {
            tx.commit().await?;
        }
        Ok(outcome)
    }

    async fn add_passkey_recent(
        &self,
        tenant: &TenantId,
        session: &super::RecentSession<'_>,
        passkey: PasskeyRow,
        audit: AuditEvent,
    ) -> Result<super::AccountChange, StoreError> {
        if passkey.user_id != *session.user {
            return Ok(super::AccountChange::ReauthRequired);
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if lock_user_tx(&mut tx, tenant.0, session.user.0).await? != Some(true) {
            return Ok(super::AccountChange::ReauthRequired);
        }
        let at = now();
        if !session_valid_tx(
            &mut tx,
            tenant.0,
            session.id_hash,
            session.user.0,
            at,
            Some(session.max_age),
        )
        .await?
        {
            return Ok(super::AccountChange::ReauthRequired);
        }
        insert_passkey_tx(&mut tx, tenant.0, session.user.0, &passkey).await?;
        audit_tx(&mut tx, tenant.0, &audit, at).await?;
        tx.commit().await?;
        Ok(super::AccountChange::Applied)
    }

    async fn remove_passkey_recent(
        &self,
        tenant: &TenantId,
        session: &super::RecentSession<'_>,
        passkey_id: Uuid,
        audit: AuditEvent,
    ) -> Result<super::FactorRemoval, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if lock_user_tx(&mut tx, tenant.0, session.user.0).await? != Some(true) {
            return Ok(super::FactorRemoval::ReauthRequired);
        }
        let at = now();
        if !session_valid_tx(
            &mut tx,
            tenant.0,
            session.id_hash,
            session.user.0,
            at,
            Some(session.max_age),
        )
        .await?
        {
            return Ok(super::FactorRemoval::ReauthRequired);
        }
        let owner: Option<Uuid> =
            sqlx::query_scalar("SELECT user_id FROM passkeys WHERE tenant_id = $1 AND id = $2")
                .bind(tenant.0)
                .bind(passkey_id)
                .fetch_optional(&mut *tx)
                .await?;
        if owner != Some(session.user.0) {
            return Ok(super::FactorRemoval::NotFound);
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_factors WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant.0)
        .bind(session.user.0)
        .fetch_one(&mut *tx)
        .await?;
        if count <= 1 {
            return Ok(super::FactorRemoval::LastFactor);
        }
        sqlx::query("DELETE FROM passkeys WHERE tenant_id = $1 AND id = $2 AND user_id = $3")
            .bind(tenant.0)
            .bind(passkey_id)
            .bind(session.user.0)
            .execute(&mut *tx)
            .await?;
        audit_tx(&mut tx, tenant.0, &audit, at).await?;
        tx.commit().await?;
        Ok(super::FactorRemoval::Removed)
    }

    async fn password_credential(
        &self,
        tenant: &TenantId,
        user: &UserId,
    ) -> Result<Option<super::PasswordTotpRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id, password_hash, sealed_totp_key, last_totp_step, created_at, last_used_at \
             FROM password_credentials WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant.0)
        .bind(user.0)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(password_from_row).transpose()?)
    }

    async fn password_for_username(
        &self,
        tenant: &TenantId,
        username: &str,
    ) -> Result<Option<(UserRow, Option<super::PasswordTotpRow>)>, StoreError> {
        let row = sqlx::query(
            "SELECT u.id, u.tenant_id, u.username, u.email, u.email_verified, u.display_name, \
             u.created_at, u.enabled, u.access_generation, \
             p.id AS pair_id, p.password_hash AS pair_hash, p.sealed_totp_key AS pair_sealed, \
             p.last_totp_step AS pair_step, p.created_at AS pair_created, p.last_used_at AS pair_used \
             FROM users u LEFT JOIN password_credentials p \
             ON p.tenant_id = u.tenant_id AND p.user_id = u.id \
             WHERE u.tenant_id = $1 AND u.username = $2",
        )
        .bind(tenant.0)
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some((user_from_row(&row)?, pair_from_joined_row(&row)?)))
    }

    async fn set_password_recent(
        &self,
        tenant: &TenantId,
        session: &super::RecentSession<'_>,
        new: super::NewPasswordTotp,
        audit: AuditEvent,
    ) -> Result<super::AccountChange, StoreError> {
        if new.user_id != *session.user {
            return Ok(super::AccountChange::ReauthRequired);
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if lock_user_tx(&mut tx, tenant.0, session.user.0).await? != Some(true) {
            return Ok(super::AccountChange::ReauthRequired);
        }
        let at = now();
        if !session_valid_tx(
            &mut tx,
            tenant.0,
            session.id_hash,
            session.user.0,
            at,
            Some(session.max_age),
        )
        .await?
        {
            return Ok(super::AccountChange::ReauthRequired);
        }
        if new.ceremony_kind != super::ACCOUNT_PASSWORD_KIND
            || !delete_setup_ceremony_tx(&mut tx, tenant.0, &new, at).await?
        {
            return Ok(super::AccountChange::CeremonyGone);
        }
        let replaced =
            sqlx::query("DELETE FROM password_credentials WHERE tenant_id = $1 AND user_id = $2")
                .bind(tenant.0)
                .bind(session.user.0)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                > 0;
        insert_password_tx(&mut tx, tenant.0, &new).await?;
        let audit = super::password_set_audit(&audit, replaced);
        audit_tx(&mut tx, tenant.0, &audit, at).await?;
        tx.commit().await?;
        Ok(super::AccountChange::Applied)
    }

    async fn remove_password_recent(
        &self,
        tenant: &TenantId,
        session: &super::RecentSession<'_>,
        expected: Uuid,
        audit: AuditEvent,
    ) -> Result<super::FactorRemoval, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if lock_user_tx(&mut tx, tenant.0, session.user.0).await? != Some(true) {
            return Ok(super::FactorRemoval::ReauthRequired);
        }
        let at = now();
        if !session_valid_tx(
            &mut tx,
            tenant.0,
            session.id_hash,
            session.user.0,
            at,
            Some(session.max_age),
        )
        .await?
        {
            return Ok(super::FactorRemoval::ReauthRequired);
        }
        let has_pair: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM password_credentials \
             WHERE tenant_id = $1 AND user_id = $2 AND id = $3)",
        )
        .bind(tenant.0)
        .bind(session.user.0)
        .bind(expected)
        .fetch_one(&mut *tx)
        .await?;
        if !has_pair {
            return Ok(super::FactorRemoval::NotFound);
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_factors WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant.0)
        .bind(session.user.0)
        .fetch_one(&mut *tx)
        .await?;
        if count <= 1 {
            return Ok(super::FactorRemoval::LastFactor);
        }
        sqlx::query(
            "DELETE FROM password_credentials WHERE tenant_id = $1 AND user_id = $2 AND id = $3",
        )
        .bind(tenant.0)
        .bind(session.user.0)
        .bind(expected)
        .execute(&mut *tx)
        .await?;
        audit_tx(&mut tx, tenant.0, &audit, at).await?;
        tx.commit().await?;
        Ok(super::FactorRemoval::Removed)
    }

    async fn peek_ceremony(
        &self,
        tenant: &TenantId,
        id: Uuid,
        kind: &str,
    ) -> Result<Option<CeremonyRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id, tenant_id, kind, state_json, user_id, expires_at FROM webauthn_ceremonies \
             WHERE tenant_id = $1 AND id = $2 AND kind = $3",
        )
        .bind(tenant.0)
        .bind(id)
        .bind(kind)
        .fetch_optional(&self.pool)
        .await?;
        let ceremony = row.as_ref().map(ceremony_from_row).transpose()?;
        let current = now();
        Ok(ceremony.filter(|ceremony| ceremony.expires_at > current))
    }

    async fn refund_rate_limit(
        &self,
        tenant: &TenantId,
        bucket: &RateBucket,
        window_end: OffsetDateTime,
        clock: &RateClock,
    ) -> Result<(), StoreError> {
        // READ COMMITTED is pinned, as for charges. The bucket's row is locked before the clock is read, so the
        // time is the one a charge would judge under the same lock. A refund touches only the exact live window
        // its charge named, with the same bound timestamp the charge stored.
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "SELECT 1 FROM rate_limits WHERE tenant_id = $1 AND scope = $2 AND bucket = $3 FOR UPDATE",
        )
        .bind(tenant.0)
        .bind(bucket.scope())
        .bind(bucket.key())
        .fetch_optional(&mut *tx)
        .await?;
        let current = clock();
        sqlx::query(
            "UPDATE rate_limits SET count = count - 1 \
             WHERE tenant_id = $1 AND scope = $2 AND bucket = $3 AND window_end = $4 \
             AND window_end > $5 AND count > 0",
        )
        .bind(tenant.0)
        .bind(bucket.scope())
        .bind(bucket.key())
        .bind(window_end)
        .bind(current)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn create_session_with_password(
        &self,
        session: SessionRow,
        verified: &super::VerifiedPassword,
        audit: AuditEvent,
        clock: &RateClock,
    ) -> Result<super::PasswordSession, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if lock_user_tx(&mut tx, session.tenant_id.0, session.user_id.0).await? != Some(true) {
            return Ok(super::PasswordSession::Rejected);
        }
        let at = now();
        if session.expires_at <= at {
            return Ok(super::PasswordSession::Rejected);
        }
        // The pair must still be this user's. The row lock holds it for the step and last-use write below.
        let last: Option<i64> = sqlx::query_scalar(
            "SELECT last_totp_step FROM password_credentials \
             WHERE tenant_id = $1 AND user_id = $2 AND id = $3 FOR UPDATE",
        )
        .bind(session.tenant_id.0)
        .bind(session.user_id.0)
        .bind(verified.id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(last) = last else {
            return Ok(super::PasswordSession::Rejected);
        };
        // The step window is judged against the clock as the user's lock is held.
        let current = clock().unix_timestamp().div_euclid(super::TOTP_STEP_SECS);
        if verified.step < 0 || verified.step < current - 1 || verified.step > current + 1 {
            return Ok(super::PasswordSession::Rejected);
        }
        if verified.step <= last {
            return Ok(super::PasswordSession::Replayed);
        }
        sqlx::query(
            "UPDATE password_credentials SET last_totp_step = $1, last_used_at = $2 \
             WHERE tenant_id = $3 AND user_id = $4 AND id = $5",
        )
        .bind(verified.step)
        .bind(at)
        .bind(session.tenant_id.0)
        .bind(session.user_id.0)
        .bind(verified.id)
        .execute(&mut *tx)
        .await?;
        insert_session_tx(&mut tx, &session).await?;
        audit_tx(&mut tx, session.tenant_id.0, &audit, session.created_at).await?;
        tx.commit().await?;
        Ok(super::PasswordSession::Started)
    }

    async fn create_session_with_passkey(
        &self,
        session: SessionRow,
        verified: &VerifiedPasskey,
        passkey_json: &str,
        used_at: OffsetDateTime,
        audit: AuditEvent,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if lock_user_tx(&mut tx, session.tenant_id.0, session.user_id.0).await? != Some(true) {
            return Ok(false);
        }
        // The row must still be this user's and must still hold the exact state the assertion was
        // verified against. A replaced row has a new ID; an overlapping sign-in changed the state.
        let current: Option<String> = sqlx::query_scalar(
            "SELECT passkey_json FROM passkeys \
             WHERE tenant_id = $1 AND id = $2 AND user_id = $3 FOR UPDATE",
        )
        .bind(session.tenant_id.0)
        .bind(verified.id)
        .bind(session.user_id.0)
        .fetch_optional(&mut *tx)
        .await?;
        if current.as_deref() != Some(verified.passkey_json.as_str()) {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE passkeys SET passkey_json = $1, last_used_at = $2 \
             WHERE tenant_id = $3 AND id = $4",
        )
        .bind(passkey_json)
        .bind(used_at)
        .bind(session.tenant_id.0)
        .bind(verified.id)
        .execute(&mut *tx)
        .await?;
        insert_session_tx(&mut tx, &session).await?;
        audit_tx(&mut tx, session.tenant_id.0, &audit, session.created_at).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn create_session_for_passkey(
        &self,
        session: SessionRow,
        passkey_id: Uuid,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if lock_user_tx(&mut tx, session.tenant_id.0, session.user_id.0).await? != Some(true) {
            return Ok(false);
        }
        // Only the row identity is checked. The passkey's state and last use are never written here.
        let owned: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM passkeys WHERE tenant_id = $1 AND id = $2 AND user_id = $3",
        )
        .bind(session.tenant_id.0)
        .bind(passkey_id)
        .bind(session.user_id.0)
        .fetch_optional(&mut *tx)
        .await?;
        if owned.is_none() {
            return Ok(false);
        }
        insert_session_tx(&mut tx, &session).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn create_auth_code_for_session(
        &self,
        code: AuthCodeRow,
        session: &SecretHash,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        // The user is locked first, the order every token spend uses. A missing or disabled user is not an answer yet: the
        // client is still checked below, so a lost session is reported only for a client that admits the code.
        let user_present =
            lock_user_tx(&mut tx, code.tenant_id.0, code.user_id.0).await? == Some(true);
        // The client is locked after the user. A client that is gone, or whose registration no longer admits
        // the code, stores nothing and answers as a changed client, even when the session is also gone: the
        // foreign key alone would allow a code for a client that was changed or removed after the request was
        // checked, and a lost session must not be answered at a superseded redirect URI.
        let client = client_shared_tx(&mut tx, code.tenant_id.0, &code.client_id).await?;
        let Some(client) = client else {
            return Err(StoreError::Conflict(CLIENT_CHANGED.to_owned()));
        };
        if !admits_code_issue(&client, &code, CodeAdmission::SkipConsent) {
            return Err(StoreError::Conflict(CLIENT_CHANGED.to_owned()));
        }
        // The session is checked once the client wait is over, with a fresh clock: a check made before the
        // wait can be past its expiry by the time the code would be stored.
        // The link is the session's public ID read here under the locks, so a caller never supplies it.
        let session_public_id = if user_present {
            session_public_id_tx(
                &mut tx,
                code.tenant_id.0,
                session,
                code.user_id.0,
                now(),
                None,
            )
            .await?
        } else {
            None
        };
        let Some(session_public_id) = session_public_id else {
            return Ok(false);
        };
        insert_auth_code_tx(&mut tx, &code, Some(session_public_id)).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn create_consent_request(
        &self,
        tenant: &TenantId,
        user: &UserId,
        session: &SecretHash,
        request: super::NewConsentRequest,
    ) -> Result<Option<Uuid>, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        // The user is locked first, then the client is shared-locked, so an update or delete of the client waits for
        // this request. The clock is read after both waits. The reap below takes its rows with SKIP LOCKED and never
        // waits, so the creation order is user, then client.
        lock_user_tx(&mut tx, tenant.0, user.0).await?;
        let client = client_shared_tx(&mut tx, tenant.0, &request.client_id).await?;
        // The clock is read after every wait, so each check below judges the moment it runs.
        let at = now();
        // The client is already locked above, so judging it before the session adds no wait. A lost session answers
        // `Ok(None)` only for a client that still admits this request; any change is refused either way.
        let session = session_identity_tx(&mut tx, tenant.0, session, user.0, at, None).await?;
        let Some((session_public_id, auth_time)) = session else {
            if client
                .as_ref()
                .is_some_and(|client| consent_client_admits(client, &request))
            {
                return Ok(None);
            }
            return Err(StoreError::Conflict(CLIENT_CHANGED.to_owned()));
        };
        // `max_age = 0` is granted only by a fresh interactive sign-in. A positive limit is judged under the lock.
        if request.max_age == Some(0) && !request.fresh_login {
            return Err(StoreError::Conflict(CONSENT_CHANGED.to_owned()));
        }
        if !fresh_for_max_age(auth_time, request.max_age, at) {
            return Err(StoreError::Conflict(CONSENT_CHANGED.to_owned()));
        }
        let Some(client) = client.filter(|client| consent_client_admits(client, &request)) else {
            return Err(StoreError::Conflict(CLIENT_CHANGED.to_owned()));
        };
        let granted =
            consent_granted_tx(&mut tx, tenant.0, user.0, &client, &request.requested_scope)
                .await?;
        if granted.is_empty() {
            return Err(StoreError::Conflict(CONSENT_CHANGED.to_owned()));
        }
        let snapshot = ConsentSnapshot {
            client_id: request.client_id,
            redirect_uri: request.redirect_uri,
            requested_scope: request.requested_scope,
            granted_scope: granted.join(" "),
            state: request.state,
            nonce: request.nonce,
            code_challenge: request.code_challenge,
            auth_time_nanos: auth_time.unix_timestamp_nanos(),
            session_public_id,
            expected_skip_consent: client.skip_consent,
            max_age: request.max_age,
            fresh_login: request.fresh_login,
        };
        let state_json =
            serde_json::to_string(&snapshot).map_err(|err| sqlx::Error::Decode(Box::new(err)))?;
        // Bounded reaping of this tenant's expired ceremonies, in the same transaction. Candidates are taken with
        // SKIP LOCKED, so the reap never waits for another transaction's row. It takes no lock that blocks.
        // A failed reap rolls the creation back, as on SQLite: the caller retries.
        sqlx::query(
            "DELETE FROM webauthn_ceremonies WHERE id IN (\
             SELECT id FROM webauthn_ceremonies WHERE tenant_id = $1 AND expires_at <= $2 \
             LIMIT $3 FOR UPDATE SKIP LOCKED)",
        )
        .bind(tenant.0)
        .bind(at)
        .bind(i64::from(CONSENT_REAP_BATCH))
        .execute(&mut *tx)
        .await?;
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO webauthn_ceremonies (id, tenant_id, kind, state_json, user_id, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(tenant.0)
        .bind(CONSENT_KIND)
        .bind(state_json)
        .bind(user.0)
        .bind(at + CONSENT_REQUEST_TTL)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(id))
    }

    async fn decide_consent(
        &self,
        tenant: &TenantId,
        pending: Uuid,
        session: &SecretHash,
        decision: super::ConsentDecision,
    ) -> Result<super::ConsentOutcome, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        // The owner is read without a lock, since it never changes, so the user lock is taken first. The pending
        // row is then read under its own lock, because a decision or a reap may have finished while the user lock
        // was awaited. A missing row, another kind, or a row of another user is unavailable.
        let owner = consent_owner_tx(&mut tx, tenant.0, pending)
            .await?
            .ok_or(StoreError::NotFound)?;
        if lock_user_tx(&mut tx, tenant.0, owner).await?.is_none() {
            return Err(StoreError::NotFound);
        }
        let ceremony = consent_ceremony_locked_tx(&mut tx, tenant.0, pending)
            .await?
            .ok_or(StoreError::NotFound)?;
        if ceremony.user_id.as_ref().map(|user| user.0) != Some(owner) {
            return Err(StoreError::NotFound);
        }
        let snapshot: ConsentSnapshot =
            serde_json::from_str(&ceremony.state_json).map_err(|_| StoreError::NotFound)?;
        // The decision order is user, then pending row, then client (FOR SHARE). The client is read here and judged
        // below, after the clock, so a refusal keeps the order of the SQLite store.
        let client = client_shared_tx(&mut tx, tenant.0, &snapshot.client_id).await?;
        // The clock is read after the last wait: expiry, the live session and the admissions are judged now.
        let at = now();
        if ceremony.expires_at <= at {
            return Err(StoreError::NotFound);
        }
        // The session must be live for the request's user, and must be the one the request was made in: the same
        // public ID and the same `auth_time`. Another session, a revoked, expired or disabled one is unavailable.
        let (public_id, auth_time) =
            session_identity_tx(&mut tx, tenant.0, session, owner, at, None)
                .await?
                .ok_or(StoreError::NotFound)?;
        if public_id != snapshot.session_public_id
            || auth_time.unix_timestamp_nanos() != snapshot.auth_time_nanos
        {
            return Err(StoreError::NotFound);
        }
        let redirect = super::ConsentRedirect {
            redirect_uri: snapshot.redirect_uri.clone(),
            state: snapshot.state.clone(),
        };
        let consent_changed = || StoreError::Conflict(CONSENT_CHANGED.to_owned());
        let client = client.ok_or_else(consent_changed)?;
        // A callback with no canonical origin answers nothing, neither approval nor denial, and nothing else is judged
        // here: the request stays pending and no code or redirect is made.
        if !consent_redirect_admissible(&client, &snapshot.redirect_uri) {
            return Err(consent_changed());
        }
        match decision {
            super::ConsentDecision::Deny => {
                // A denial issues nothing and elevates nothing, so it is allowed after the request's `max_age` has
                // passed. It needs the live session, and the client's current registration of the exact redirect
                // URI. The grant, scope and consent flag are not judged, and freshness is not judged.
                consume_consent_tx(&mut tx, tenant.0, pending).await?;
                tx.commit().await?;
                Ok(super::ConsentOutcome::Denied(redirect))
            }
            super::ConsentDecision::Approve { code_hash } => {
                // Freshness is judged at the decision, under the lock. `max_age = 0` rests on the fresh sign-in
                // the request recorded, because a cookie can never meet it again.
                let fresh = match snapshot.max_age {
                    Some(0) => snapshot.fresh_login,
                    limit => fresh_for_max_age(auth_time, limit, at),
                };
                if !fresh {
                    return Err(consent_changed());
                }
                // The granted scope is recomputed from the request, the current registration and the membership.
                let granted = consent_granted_tx(
                    &mut tx,
                    tenant.0,
                    owner,
                    &client,
                    &snapshot.requested_scope,
                )
                .await?;
                // An empty grant is a refusal in its own right, as on SQLite. Creation never stores an empty grant.
                if granted.is_empty() || granted.join(" ") != snapshot.granted_scope {
                    return Err(consent_changed());
                }
                let code = AuthCodeRow {
                    code_hash,
                    tenant_id: tenant.clone(),
                    client_id: snapshot.client_id.clone(),
                    user_id: UserId(owner),
                    redirect_uri: snapshot.redirect_uri.clone(),
                    scope: snapshot.granted_scope.clone(),
                    nonce: snapshot.nonce.clone(),
                    code_challenge: snapshot.code_challenge.clone(),
                    auth_time,
                    // The lifetime starts at the clock read under the locks: the shared constant, as on SQLite.
                    expires_at: at + AUTH_CODE_TTL,
                    used_at: None,
                    session_public_id: Some(public_id),
                };
                if !admits_code_issue(
                    &client,
                    &code,
                    CodeAdmission::ApprovedConsent {
                        expected_skip_consent: snapshot.expected_skip_consent,
                    },
                ) {
                    return Err(consent_changed());
                }
                // Consume the request and store the code in one transaction. A failed insert rolls back and keeps the
                // request pending.
                consume_consent_tx(&mut tx, tenant.0, pending).await?;
                insert_auth_code_tx(&mut tx, &code, Some(public_id)).await?;
                tx.commit().await?;
                Ok(super::ConsentOutcome::Approved(redirect))
            }
        }
    }

    async fn view_consent(
        &self,
        tenant: &TenantId,
        pending: Uuid,
        session: &SecretHash,
    ) -> Result<super::ConsentView, StoreError> {
        // A read-only transaction with no row locks: nothing is written, consumed or reaped, and the decision under
        // its own locks stays the authority. READ COMMITTED, as the decision, so each read sees committed state.
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        let at = now();
        let ceremony = consent_ceremony_read_tx(&mut tx, tenant.0, pending)
            .await?
            .filter(|ceremony| ceremony.expires_at > at)
            .ok_or(StoreError::NotFound)?;
        let owner = ceremony.user_id.as_ref().ok_or(StoreError::NotFound)?.0;
        let snapshot: ConsentSnapshot =
            serde_json::from_str(&ceremony.state_json).map_err(|_| StoreError::NotFound)?;
        // The session must be live for the request's user, and must be the one the request was made in. A revoked
        // or reset session (its tombstone) is not live, so it is unavailable here as it is for a decision.
        let (public_id, auth_time) =
            session_identity_tx(&mut tx, tenant.0, session, owner, at, None)
                .await?
                .ok_or(StoreError::NotFound)?;
        if public_id != snapshot.session_public_id
            || auth_time.unix_timestamp_nanos() != snapshot.auth_time_nanos
        {
            return Err(StoreError::NotFound);
        }
        // A registration, grant, scope, consent flag, membership or freshness that no longer matches is refused
        // locally, so a stale page is not rendered. Approval judges the same things again under its locks.
        let consent_changed = || StoreError::Conflict(CONSENT_CHANGED.to_owned());
        let client = client_read_tx(&mut tx, tenant.0, &snapshot.client_id)
            .await?
            .ok_or_else(consent_changed)?;
        if !consent_redirect_admissible(&client, &snapshot.redirect_uri)
            || !client_allows_grant(&client, "authorization_code")
            || client.skip_consent != snapshot.expected_skip_consent
        {
            return Err(consent_changed());
        }
        let granted =
            consent_granted_tx(&mut tx, tenant.0, owner, &client, &snapshot.requested_scope)
                .await?;
        if granted.is_empty() || granted.join(" ") != snapshot.granted_scope {
            return Err(consent_changed());
        }
        let fresh = match snapshot.max_age {
            Some(0) => snapshot.fresh_login,
            limit => fresh_for_max_age(auth_time, limit, at),
        };
        if !fresh {
            return Err(consent_changed());
        }
        tx.commit().await?;
        Ok(super::ConsentView {
            client_id: snapshot.client_id,
            client_name: client.name,
            redirect_uri: snapshot.redirect_uri,
            granted_scope: snapshot.granted_scope,
        })
    }

    async fn update_user_audited(
        &self,
        tenant: &TenantId,
        user: &UserId,
        patch: super::UserPatch,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<super::UserWrite, StoreError> {
        let mut tx = self.pool.begin().await?;
        // READ COMMITTED is set before the first lock, so a lock wait does not fix an older snapshot.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        lock_lifecycle_tx(&mut tx, tenant.0).await?;
        require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        let Some(current) = user_locked_tx(&mut tx, tenant.0, user.0).await? else {
            return Ok(super::UserWrite::NoSuchUser);
        };
        // The email rule is shared with every backend: see `UserPatch::apply`.
        let Some(next) = patch.apply(&current) else {
            return Ok(super::UserWrite::VerifiedWithoutEmail);
        };
        if next == current {
            return Ok(super::UserWrite::Updated(current));
        }
        if next.username != current.username {
            let taken: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1 AND username = $2 AND id <> $3)",
            )
            .bind(tenant.0)
            .bind(&next.username)
            .bind(user.0)
            .fetch_one(&mut *tx)
            .await?;
            if taken {
                return Ok(super::UserWrite::UsernameTaken);
            }
        }
        let written = sqlx::query(
            "UPDATE users SET username = $3, email = $4, email_verified = $5, display_name = $6 \
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.0)
        .bind(user.0)
        .bind(&next.username)
        .bind(next.email.as_deref())
        .bind(next.email_verified)
        .bind(next.display_name.as_deref())
        .execute(&mut *tx)
        .await;
        if let Err(err) = written {
            // A name another transaction took after the check above is the same outcome as the check.
            return if super::is_unique_violation(&err) {
                Ok(super::UserWrite::UsernameTaken)
            } else {
                Err(err.into())
            };
        }
        audit_tx(&mut tx, tenant.0, &audit, now()).await?;
        tx.commit().await?;
        Ok(super::UserWrite::Updated(next))
    }

    async fn set_user_enabled_audited(
        &self,
        tenant: &TenantId,
        user: &UserId,
        enabled: bool,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<super::UserState, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        lock_lifecycle_tx(&mut tx, tenant.0).await?;
        require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        let Some(current) = user_locked_tx(&mut tx, tenant.0, user.0).await? else {
            return Ok(super::UserState::NoSuchUser);
        };
        if current.enabled == enabled {
            return Ok(super::UserState::Unchanged(current));
        }
        if !enabled && last_usable_admin_tx(&mut tx, tenant.0, user.0).await? {
            return Ok(super::UserState::LastAdministrator);
        }
        // Read after the locks, so the stamps reflect any wait.
        let at = now();
        // Ends live state on both transitions. A disable ends it so nothing stays live; an enable ends any
        // row that reached the tables past the guards, so no such row survives the enable.
        end_live_state_tx(&mut tx, tenant.0, user.0, at).await?;
        if enabled {
            sqlx::query("UPDATE users SET enabled = TRUE WHERE tenant_id = $1 AND id = $2")
                .bind(tenant.0)
                .bind(user.0)
                .execute(&mut *tx)
                .await?;
        } else {
            // The generation moves on, so an access token issued before this disable stays refused after a
            // re-enable.
            sqlx::query(
                "UPDATE users SET enabled = FALSE, access_generation = access_generation + 1 \
                 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant.0)
            .bind(user.0)
            .execute(&mut *tx)
            .await?;
        }
        audit_tx(&mut tx, tenant.0, &audit, at).await?;
        let row = user_locked_tx(&mut tx, tenant.0, user.0)
            .await?
            .ok_or(StoreError::NotFound)?;
        tx.commit().await?;
        Ok(super::UserState::Changed(row))
    }

    async fn delete_user_audited(
        &self,
        tenant: &TenantId,
        user: &UserId,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<super::UserDelete, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        lock_lifecycle_tx(&mut tx, tenant.0).await?;
        require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        if user_locked_tx(&mut tx, tenant.0, user.0).await?.is_none() {
            return Ok(super::UserDelete::NoSuchUser);
        }
        if last_usable_admin_tx(&mut tx, tenant.0, user.0).await? {
            return Ok(super::UserDelete::LastAdministrator);
        }
        delete_user_rows_tx(&mut tx, tenant.0, user.0).await?;
        audit_tx(&mut tx, tenant.0, &audit, now()).await?;
        tx.commit().await?;
        Ok(super::UserDelete::Deleted)
    }

    async fn create_group_audited(
        &self,
        tenant: &TenantId,
        id: GroupId,
        name: &str,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<super::GroupWrite, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        lock_lifecycle_tx(&mut tx, tenant.0).await?;
        require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        if name == ADMINS_GROUP {
            return Ok(super::GroupWrite::Reserved);
        }
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM groups WHERE tenant_id = $1 AND name = $2)",
        )
        .bind(tenant.0)
        .bind(name)
        .fetch_one(&mut *tx)
        .await?;
        if taken {
            return Ok(super::GroupWrite::NameTaken);
        }
        sqlx::query("INSERT INTO groups (id, tenant_id, name) VALUES ($1, $2, $3)")
            .bind(id.0)
            .bind(tenant.0)
            .bind(name)
            .execute(&mut *tx)
            .await
            .map_err(|err| unique_violation(err, "group already exists"))?;
        audit_tx(&mut tx, tenant.0, &audit, now()).await?;
        tx.commit().await?;
        Ok(super::GroupWrite::Done(super::GroupRow {
            id,
            tenant_id: tenant.clone(),
            name: name.to_owned(),
        }))
    }

    async fn rename_group_audited(
        &self,
        tenant: &TenantId,
        group: &GroupId,
        name: &str,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<super::GroupWrite, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        lock_lifecycle_tx(&mut tx, tenant.0).await?;
        require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        let Some(current) = group_locked_tx(&mut tx, tenant.0, group.0).await? else {
            return Ok(super::GroupWrite::NoSuchGroup);
        };
        if current.name == ADMINS_GROUP || name == ADMINS_GROUP {
            return Ok(super::GroupWrite::Reserved);
        }
        if current.name == name {
            return Ok(super::GroupWrite::Done(current));
        }
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM groups WHERE tenant_id = $1 AND name = $2 AND id <> $3)",
        )
        .bind(tenant.0)
        .bind(name)
        .bind(group.0)
        .fetch_one(&mut *tx)
        .await?;
        if taken {
            return Ok(super::GroupWrite::NameTaken);
        }
        sqlx::query("UPDATE groups SET name = $3 WHERE tenant_id = $1 AND id = $2")
            .bind(tenant.0)
            .bind(group.0)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        audit_tx(&mut tx, tenant.0, &audit, now()).await?;
        tx.commit().await?;
        Ok(super::GroupWrite::Done(super::GroupRow {
            name: name.to_owned(),
            ..current
        }))
    }

    async fn delete_group_audited(
        &self,
        tenant: &TenantId,
        group: &GroupId,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<super::GroupDelete, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        lock_lifecycle_tx(&mut tx, tenant.0).await?;
        require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        let Some(current) = group_locked_tx(&mut tx, tenant.0, group.0).await? else {
            return Ok(super::GroupDelete::NoSuchGroup);
        };
        if current.name == ADMINS_GROUP {
            return Ok(super::GroupDelete::Reserved);
        }
        sqlx::query("DELETE FROM group_members WHERE tenant_id = $1 AND group_id = $2")
            .bind(tenant.0)
            .bind(group.0)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM groups WHERE tenant_id = $1 AND id = $2")
            .bind(tenant.0)
            .bind(group.0)
            .execute(&mut *tx)
            .await?;
        audit_tx(&mut tx, tenant.0, &audit, now()).await?;
        tx.commit().await?;
        Ok(super::GroupDelete::Deleted)
    }

    async fn get_group(
        &self,
        tenant: &TenantId,
        group: &GroupId,
    ) -> Result<Option<super::GroupRow>, StoreError> {
        let row =
            sqlx::query("SELECT id, tenant_id, name FROM groups WHERE tenant_id = $1 AND id = $2")
                .bind(tenant.0)
                .bind(group.0)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.as_ref().map(group_from_row).transpose()?)
    }

    async fn list_groups(&self, tenant: &TenantId) -> Result<Vec<super::GroupRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, tenant_id, name FROM groups WHERE tenant_id = $1 ORDER BY name",
        )
        .bind(tenant.0)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(group_from_row).collect::<Result<_, _>>()?)
    }

    async fn group_members(
        &self,
        tenant: &TenantId,
        group: &GroupId,
    ) -> Result<Vec<UserRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT u.id, u.tenant_id, u.username, u.email, u.email_verified, u.display_name, \
             u.created_at, u.enabled, u.access_generation FROM group_members gm \
             JOIN groups g ON g.tenant_id = gm.tenant_id AND g.id = gm.group_id \
             JOIN users u ON u.tenant_id = gm.tenant_id AND u.id = gm.principal_id \
             WHERE g.tenant_id = $1 AND g.id = $2 ORDER BY u.username",
        )
        .bind(tenant.0)
        .bind(group.0)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(user_from_row).collect::<Result<_, _>>()?)
    }

    async fn set_membership_audited(
        &self,
        tenant: &TenantId,
        group: &GroupId,
        user: &UserId,
        present: bool,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<super::Membership, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        lock_lifecycle_tx(&mut tx, tenant.0).await?;
        require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        // The user's row is locked before the group's, the order every lifecycle write uses. Both are read
        // under their locks, and the group is checked first so NoSuchGroup takes precedence.
        let user_row = user_locked_tx(&mut tx, tenant.0, user.0).await?;
        let Some(group_row) = group_locked_tx(&mut tx, tenant.0, group.0).await? else {
            return Ok(super::Membership::NoSuchGroup);
        };
        if user_row.is_none() {
            return Ok(super::Membership::NoSuchUser);
        }
        let member: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM group_members WHERE group_id = $1 AND principal_id = $2)",
        )
        .bind(group.0)
        .bind(user.0)
        .fetch_one(&mut *tx)
        .await?;
        if present {
            if member {
                return Ok(super::Membership::Unchanged);
            }
            sqlx::query(
                "INSERT INTO group_members (group_id, principal_id, tenant_id) VALUES ($1, $2, $3)",
            )
            .bind(group.0)
            .bind(user.0)
            .bind(tenant.0)
            .execute(&mut *tx)
            .await?;
        } else {
            if !member {
                return Ok(super::Membership::Unchanged);
            }
            if group_row.name == ADMINS_GROUP
                && last_usable_admin_tx(&mut tx, tenant.0, user.0).await?
            {
                return Ok(super::Membership::LastAdministrator);
            }
            sqlx::query("DELETE FROM group_members WHERE group_id = $1 AND principal_id = $2")
                .bind(group.0)
                .bind(user.0)
                .execute(&mut *tx)
                .await?;
        }
        audit_tx(&mut tx, tenant.0, &audit, now()).await?;
        tx.commit().await?;
        Ok(super::Membership::Changed)
    }

    async fn list_audit_page(
        &self,
        tenant: &TenantId,
        query: &AuditQuery,
    ) -> Result<AuditPage, StoreError> {
        let mut select = audit_page_select("", tenant, query);
        let rows = select.build().fetch_all(&self.pool).await?;
        let events = rows
            .iter()
            .map(audit_from_row)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(super::audit_page_from(events, query.limit()))
    }

    async fn list_audit(&self, tenant: &TenantId) -> Result<Vec<AuditRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, tenant_id, at, actor_principal_id, action, detail_json \
             FROM audit_events WHERE tenant_id = $1 ORDER BY at, id",
        )
        .bind(tenant.0)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(audit_from_row).collect::<Result<_, _>>()?)
    }

    async fn complete_bootstrap(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        completion: BootstrapCompletion,
    ) -> Result<Option<UserRow>, StoreError> {
        let current = now();
        let row = UserRow {
            id: completion.passkey.user_id.clone(),
            tenant_id: tenant.clone(),
            username: completion.username.clone(),
            email: None,
            email_verified: false,
            enabled: true,
            access_generation: 0,
            display_name: completion.display_name.clone(),
            created_at: current,
        };
        let user_id = row.id.clone();

        // Every write runs on this transaction. Returning early drops it, which rolls back.
        let mut tx = self.pool.begin().await?;
        let Some(automatic) =
            consume_setup_token_tx(&mut tx, tenant.0, token_hash, current).await?
        else {
            return Ok(None);
        };
        if !lock_issuer_tx(&mut tx, tenant.0, &completion.expected_issuer, automatic).await? {
            return Ok(None);
        }
        insert_user_tx(&mut tx, &row).await?;
        join_admin_group_tx(&mut tx, tenant.0, user_id.0, &completion.admin_group).await?;
        insert_passkey_tx(&mut tx, tenant.0, user_id.0, &completion.passkey).await?;
        setup_audit_tx(
            &mut tx,
            tenant.0,
            user_id.0,
            &completion.audit_action,
            &completion.audit_detail,
            current,
        )
        .await?;
        tx.commit().await?;
        Ok(Some(row))
    }

    async fn get_user(
        &self,
        tenant: &TenantId,
        user: &UserId,
    ) -> Result<Option<UserRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id, tenant_id, username, email, email_verified, display_name, created_at, enabled, access_generation \
             FROM users WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.0)
        .bind(user.0)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(user_from_row).transpose()?)
    }

    async fn list_users(&self, tenant: &TenantId) -> Result<Vec<UserRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, tenant_id, username, email, email_verified, display_name, created_at, enabled, access_generation \
             FROM users WHERE tenant_id = $1 ORDER BY username",
        )
        .bind(tenant.0)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(user_from_row).collect::<Result<_, _>>()?)
    }

    async fn count_users(&self, tenant: &TenantId) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE tenant_id = $1")
            .bind(tenant.0)
            .fetch_one(&self.pool)
            .await?;
        Ok(decode_count(count)?)
    }

    async fn ensure_group(&self, tenant: &TenantId, name: &str) -> Result<GroupId, StoreError> {
        // DO UPDATE (to the same name) makes RETURNING yield the row on both paths.
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO groups (id, tenant_id, name) VALUES ($1, $2, $3) \
             ON CONFLICT (tenant_id, name) DO UPDATE SET name = EXCLUDED.name \
             RETURNING id",
        )
        .bind(Uuid::new_v4())
        .bind(tenant.0)
        .bind(name)
        .fetch_one(&self.pool)
        .await?;
        Ok(GroupId(id))
    }

    async fn add_member(&self, group: &GroupId, user: &UserId) -> Result<(), StoreError> {
        let tenant: Option<Uuid> = sqlx::query_scalar("SELECT tenant_id FROM groups WHERE id = $1")
            .bind(group.0)
            .fetch_optional(&self.pool)
            .await?;
        let Some(tenant) = tenant else {
            return Err(StoreError::NotFound);
        };
        sqlx::query(
            "INSERT INTO group_members (group_id, principal_id, tenant_id) VALUES ($1, $2, $3) \
             ON CONFLICT (group_id, principal_id) DO NOTHING",
        )
        .bind(group.0)
        .bind(user.0)
        .bind(tenant)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn is_member(
        &self,
        tenant: &TenantId,
        group_name: &str,
        user: &UserId,
    ) -> Result<bool, StoreError> {
        let member: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM group_members gm JOIN groups g ON g.id = gm.group_id \
             WHERE g.tenant_id = $1 AND g.name = $2 AND gm.principal_id = $3)",
        )
        .bind(tenant.0)
        .bind(group_name)
        .bind(user.0)
        .fetch_one(&self.pool)
        .await?;
        Ok(member)
    }

    async fn user_groups(
        &self,
        tenant: &TenantId,
        user: &UserId,
    ) -> Result<Vec<String>, StoreError> {
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT g.name FROM group_members gm JOIN groups g ON g.id = gm.group_id \
             WHERE g.tenant_id = $1 AND gm.principal_id = $2 ORDER BY g.name",
        )
        .bind(tenant.0)
        .bind(user.0)
        .fetch_all(&self.pool)
        .await?;
        Ok(names)
    }

    async fn upsert_client(&self, tenant: &TenantId, client: ClientRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
             grant_types_json, scopes_json, skip_consent, post_logout_redirect_uris_json, target_client_id, id_token_signed_response_alg) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             ON CONFLICT (tenant_id, id) DO UPDATE SET name = EXCLUDED.name, \
             client_type = EXCLUDED.client_type, secret_hash = EXCLUDED.secret_hash, \
             redirect_uris_json = EXCLUDED.redirect_uris_json, \
             grant_types_json = EXCLUDED.grant_types_json, scopes_json = EXCLUDED.scopes_json, \
             skip_consent = EXCLUDED.skip_consent, \
             post_logout_redirect_uris_json = EXCLUDED.post_logout_redirect_uris_json, target_client_id = EXCLUDED.target_client_id, id_token_signed_response_alg = EXCLUDED.id_token_signed_response_alg",
        )
        .bind(client.id)
        .bind(tenant.0)
        .bind(client.name)
        .bind(client.client_type)
        .bind(client.secret_hash)
        .bind(client.redirect_uris_json)
        .bind(client.grant_types_json)
        .bind(client.scopes_json)
        .bind(client.skip_consent)
        .bind(client.post_logout_redirect_uris_json)
        .bind(client.target_client_id)
        .bind(client.id_token_signed_response_alg)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_clients(&self, tenant: &TenantId) -> Result<Vec<ClientRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, \
             scopes_json, skip_consent, post_logout_redirect_uris_json, target_client_id, id_token_signed_response_alg FROM clients WHERE tenant_id = $1 ORDER BY name, id",
        )
        .bind(tenant.0)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(client_from_row)
            .collect::<Result<Vec<_>, _>>()?)
    }

    async fn create_client_audited(
        &self,
        tenant: &TenantId,
        client: ClientRow,
        audit: AuditEvent,
    ) -> Result<(), StoreError> {
        self.create_client_audited_checked(tenant, client, None, audit)
            .await
    }

    async fn update_client_audited(
        &self,
        tenant: &TenantId,
        client_id: &str,
        patch: ClientPatch,
        audit: AuditEvent,
    ) -> Result<ClientRow, StoreError> {
        self.update_client_audited_checked(tenant, client_id, patch, None, audit)
            .await
    }

    async fn rotate_client_secret_audited(
        &self,
        tenant: &TenantId,
        client_id: &str,
        secret_hash: &SecretHash,
        audit: AuditEvent,
    ) -> Result<ClientRow, StoreError> {
        self.rotate_client_secret_audited_checked(tenant, client_id, secret_hash, None, audit)
            .await
    }

    async fn delete_client_audited(
        &self,
        tenant: &TenantId,
        client_id: &str,
        audit: AuditEvent,
    ) -> Result<(), StoreError> {
        self.delete_client_audited_checked(tenant, client_id, None, audit)
            .await
    }

    async fn create_user_with_enrollment_for_admin(
        &self,
        tenant: &TenantId,
        id: UserId,
        user: NewUser,
        enrollment: super::NewEnrollment,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<UserRow, StoreError> {
        self.create_user_with_enrollment_checked(tenant, id, user, enrollment, Some(admin), audit)
            .await
    }

    async fn issue_enrollment_for_admin(
        &self,
        tenant: &TenantId,
        user: &UserId,
        enrollment: super::NewEnrollment,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<super::EnrollmentIssue, StoreError> {
        self.issue_enrollment_checked(tenant, user, enrollment, Some(admin), audit)
            .await
    }

    async fn issue_reset_for_admin(
        &self,
        tenant: &TenantId,
        user: &UserId,
        reset: super::NewEnrollment,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<super::ResetIssue, StoreError> {
        self.issue_reset_checked(tenant, user, reset, Some(admin), audit)
            .await
    }

    async fn create_client_audited_for_admin(
        &self,
        tenant: &TenantId,
        client: ClientRow,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<(), StoreError> {
        self.create_client_audited_checked(tenant, client, Some(admin), audit)
            .await
    }

    async fn update_client_audited_for_admin(
        &self,
        tenant: &TenantId,
        client_id: &str,
        patch: ClientPatch,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<ClientRow, StoreError> {
        self.update_client_audited_checked(tenant, client_id, patch, Some(admin), audit)
            .await
    }

    async fn rotate_client_secret_audited_for_admin(
        &self,
        tenant: &TenantId,
        client_id: &str,
        secret_hash: &SecretHash,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<ClientRow, StoreError> {
        self.rotate_client_secret_audited_checked(
            tenant,
            client_id,
            secret_hash,
            Some(admin),
            audit,
        )
        .await
    }

    async fn delete_client_audited_for_admin(
        &self,
        tenant: &TenantId,
        client_id: &str,
        admin: &super::AdminAuthority,
        audit: AuditEvent,
    ) -> Result<(), StoreError> {
        self.delete_client_audited_checked(tenant, client_id, Some(admin), audit)
            .await
    }

    async fn get_client(
        &self,
        tenant: &TenantId,
        client_id: &str,
    ) -> Result<Option<ClientRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, \
             scopes_json, skip_consent, post_logout_redirect_uris_json, target_client_id, id_token_signed_response_alg FROM clients WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.0)
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(client_from_row).transpose()?)
    }

    async fn add_passkey(&self, tenant: &TenantId, passkey: PasskeyRow) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        require_enabled_locked_tx(&mut tx, tenant.0, passkey.user_id.0).await?;
        insert_passkey_tx(&mut tx, tenant.0, passkey.user_id.0, &passkey).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn passkeys_for_user(
        &self,
        tenant: &TenantId,
        user: &UserId,
    ) -> Result<Vec<PasskeyRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, user_id, credential_id, passkey_json, name, created_at, last_used_at \
             FROM passkeys WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at, id",
        )
        .bind(tenant.0)
        .bind(user.0)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(passkey_from_row)
            .collect::<Result<_, _>>()?)
    }

    async fn passkey_owner(
        &self,
        tenant: &TenantId,
        credential_id: &str,
    ) -> Result<Option<UserId>, StoreError> {
        let row =
            sqlx::query("SELECT user_id FROM passkeys WHERE tenant_id = $1 AND credential_id = $2")
                .bind(tenant.0)
                .bind(credential_id)
                .fetch_optional(&self.pool)
                .await?;
        row.as_ref()
            .map(|row| row.try_get("user_id").map(UserId))
            .transpose()
            .map_err(StoreError::from)
    }

    async fn passkey_for_credential(
        &self,
        tenant: &TenantId,
        credential_id: &str,
    ) -> Result<Option<PasskeyRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id, user_id, credential_id, passkey_json, name, created_at, last_used_at \
             FROM passkeys WHERE tenant_id = $1 AND credential_id = $2",
        )
        .bind(tenant.0)
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(passkey_from_row).transpose()?)
    }

    async fn all_passkeys(&self, tenant: &TenantId) -> Result<Vec<PasskeyRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, user_id, credential_id, passkey_json, name, created_at, last_used_at \
             FROM passkeys WHERE tenant_id = $1 ORDER BY created_at, id",
        )
        .bind(tenant.0)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(passkey_from_row)
            .collect::<Result<_, _>>()?)
    }

    async fn update_passkey(
        &self,
        tenant: &TenantId,
        credential_id: &str,
        passkey_json: &str,
        used_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let result = sqlx::query(
            "UPDATE passkeys SET passkey_json = $1, last_used_at = $2 \
             WHERE tenant_id = $3 AND credential_id = $4",
        )
        .bind(passkey_json)
        .bind(used_at)
        .bind(tenant.0)
        .bind(credential_id)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn count_passkeys(&self, tenant: &TenantId) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE tenant_id = $1")
            .bind(tenant.0)
            .fetch_one(&self.pool)
            .await?;
        Ok(decode_count(count)?)
    }

    async fn put_ceremony(&self, ceremony: CeremonyRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO webauthn_ceremonies (id, tenant_id, kind, state_json, user_id, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(ceremony.id)
        .bind(ceremony.tenant_id.0)
        .bind(ceremony.kind)
        .bind(ceremony.state_json)
        .bind(ceremony.user_id.map(|user| user.0))
        .bind(ceremony.expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn delete_expired_ceremonies(
        &self,
        tenant: &TenantId,
        at: OffsetDateTime,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let result = sqlx::query(
            "DELETE FROM webauthn_ceremonies WHERE id IN (\
             SELECT id FROM webauthn_ceremonies WHERE tenant_id = $1 AND expires_at <= $2 \
             LIMIT $3 FOR UPDATE SKIP LOCKED)",
        )
        .bind(tenant.0)
        .bind(at)
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    async fn charge_rate_limit(
        &self,
        tenant: &TenantId,
        bucket: &RateBucket,
        window: time::Duration,
        cap: u32,
        clock: &RateClock,
    ) -> Result<RateCharge, StoreError> {
        let mut tx = begin_charge(&self.pool).await?;
        let charge = charge_locked(&mut tx, tenant, bucket, window, cap, clock).await?;
        tx.commit().await?;
        Ok(charge)
    }

    async fn check_code_budget(
        &self,
        tenant: &TenantId,
        bucket: &RateBucket,
        window: time::Duration,
        limit: u32,
        clock: &RateClock,
        check: CodeMatch<'_>,
    ) -> Result<CodeBudget, CodeBudgetError> {
        let mut tx = begin_charge(&self.pool).await?;
        let charge = charge_locked(
            &mut tx,
            tenant,
            bucket,
            window,
            limit.saturating_add(1),
            clock,
        )
        .await?;
        if charge.count > limit {
            tx.commit().await?;
            return Ok(CodeBudget::Spent);
        }
        let at = clock();
        match check(at) {
            Ok(Some(step)) => {
                tx.rollback().await?;
                Ok(CodeBudget::Matched(step))
            }
            Ok(None) => {
                tx.commit().await?;
                Ok(CodeBudget::Wrong)
            }
            Err(failed) => {
                tx.rollback().await?;
                Err(CodeBudgetError::Check(failed))
            }
        }
    }

    async fn delete_expired_rate_limits(
        &self,
        tenant: &TenantId,
        clock: &RateClock,
        limit: u32,
    ) -> Result<u64, StoreError> {
        // READ COMMITTED is pinned, as for charges, so cleanup never runs under a stricter default that could
        // abort it. The time is read once, before the delete: an earlier instant only keeps more rows.
        let now = clock();
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        let result = sqlx::query(
            "DELETE FROM rate_limits WHERE (tenant_id, scope, bucket) IN (\
             SELECT tenant_id, scope, bucket FROM rate_limits \
             WHERE tenant_id = $1 AND window_end <= $2 LIMIT $3 FOR UPDATE SKIP LOCKED)",
        )
        .bind(tenant.0)
        .bind(now)
        .bind(i64::from(limit))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(result.rows_affected())
    }

    async fn take_ceremony(
        &self,
        tenant: &TenantId,
        id: Uuid,
        kind: &str,
    ) -> Result<Option<CeremonyRow>, StoreError> {
        // Delete first: an expired ceremony of this kind is removed too, and only a live one is returned.
        // A row of another kind matches nothing, so it stays in place.
        let row = sqlx::query(
            "DELETE FROM webauthn_ceremonies WHERE tenant_id = $1 AND id = $2 AND kind = $3 \
             RETURNING id, tenant_id, kind, state_json, user_id, expires_at",
        )
        .bind(tenant.0)
        .bind(id)
        .bind(kind)
        .fetch_optional(&self.pool)
        .await?;
        let ceremony = row.as_ref().map(ceremony_from_row).transpose()?;
        let current = now();
        Ok(ceremony.filter(|ceremony| ceremony.expires_at > current))
    }

    async fn create_session(&self, session: SessionRow) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        require_enabled_locked_tx(&mut tx, session.tenant_id.0, session.user_id.0).await?;
        insert_session_tx(&mut tx, &session).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn get_session(
        &self,
        tenant: &TenantId,
        id_hash: &SecretHash,
    ) -> Result<Option<SessionRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id_hash, tenant_id, user_id, created_at, expires_at FROM sessions \
             WHERE tenant_id = $1 AND id_hash = $2 AND expires_at > $3 AND revoked_at IS NULL \
             AND user_id IN (SELECT id FROM users WHERE tenant_id = $1 AND enabled)",
        )
        .bind(tenant.0)
        .bind(id_hash.as_str())
        .bind(now())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(session_from_row).transpose()?)
    }

    async fn create_setup_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        expires_at: OffsetDateTime,
        automatic: bool,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO setup_tokens (token_hash, tenant_id, expires_at, used_at, automatic) \
             VALUES ($1, $2, $3, NULL, $4)",
        )
        .bind(token_hash.as_str())
        .bind(tenant.0)
        .bind(expires_at)
        .bind(automatic)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn consume_setup_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<bool, StoreError> {
        let current = now();
        let result = sqlx::query(
            "UPDATE setup_tokens SET used_at = $1 WHERE tenant_id = $2 AND token_hash = $3 \
             AND used_at IS NULL AND expires_at > $1",
        )
        .bind(current)
        .bind(tenant.0)
        .bind(token_hash.as_str())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn peek_setup_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<bool, StoreError> {
        let usable: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM setup_tokens WHERE tenant_id = $1 AND token_hash = $2 \
             AND used_at IS NULL AND expires_at > $3)",
        )
        .bind(tenant.0)
        .bind(token_hash.as_str())
        .bind(now())
        .fetch_one(&self.pool)
        .await?;
        Ok(usable)
    }

    async fn create_auth_code(&self, code: AuthCodeRow) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        require_enabled_locked_tx(&mut tx, code.tenant_id.0, code.user_id.0).await?;
        insert_auth_code_tx(&mut tx, &code, None).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn consume_auth_code(
        &self,
        tenant: &TenantId,
        code_hash: &SecretHash,
    ) -> Result<Option<AuthCodeRow>, StoreError> {
        let row = sqlx::query(
            "UPDATE auth_codes SET used_at = $1 WHERE tenant_id = $2 AND code_hash = $3 \
             AND used_at IS NULL AND expires_at > $1 \
             AND user_id IN (SELECT id FROM users WHERE tenant_id = $2 AND enabled) \
             RETURNING code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, \
             code_challenge, auth_time, expires_at, used_at, session_public_id",
        )
        .bind(now())
        .bind(tenant.0)
        .bind(code_hash.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(auth_code_from_row).transpose()?)
    }

    async fn list_sessions(
        &self,
        tenant: &TenantId,
        user: &UserId,
        current: Option<&SecretHash>,
    ) -> Result<Vec<super::SessionSummary>, StoreError> {
        let at = now();
        // Listed: not explicitly revoked (`revoked_at`, never `expires_at`), and either unexpired, or expired
        // but still holding a live linked grant (an unspent code, or a current refresh token, unexpired).
        let rows = sqlx::query(
            "SELECT s.public_id, s.id_hash, s.created_at, s.expires_at FROM sessions s \
             WHERE s.tenant_id = $1 AND s.user_id = $2 AND s.revoked_at IS NULL \
             AND (s.expires_at > $3 \
                 OR EXISTS (SELECT 1 FROM auth_codes c WHERE c.tenant_id = s.tenant_id \
                     AND c.user_id = s.user_id AND c.session_public_id = s.public_id \
                     AND c.used_at IS NULL AND c.expires_at > $3) \
                 OR EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.tenant_id = s.tenant_id \
                     AND r.user_id = s.user_id AND r.session_public_id = s.public_id \
                     AND r.revoked_at IS NULL AND r.expires_at > $3)) \
             ORDER BY s.created_at, s.public_id",
        )
        .bind(tenant.0)
        .bind(user.0)
        .bind(at)
        .fetch_all(&self.pool)
        .await?;
        let mut sessions = Vec::with_capacity(rows.len());
        for row in &rows {
            let expires_at: OffsetDateTime = row.try_get("expires_at")?;
            let active = expires_at > at;
            // `current` needs the cookie's own session to be live as a browser session. An administrator's
            // listing passes no hash, so nothing in it is current.
            let is_current = match current {
                Some(hash) => active && hash_col(row, "id_hash")?.as_str() == hash.as_str(),
                None => false,
            };
            sessions.push(super::SessionSummary {
                public_id: row.try_get("public_id")?,
                created_at: row.try_get("created_at")?,
                expires_at,
                current: is_current,
                active,
            });
        }
        Ok(sessions)
    }

    async fn session_not_revoked(
        &self,
        tenant: &TenantId,
        user: &UserId,
        public_id: Uuid,
    ) -> Result<bool, StoreError> {
        // Only `revoked_at` is read: expiry never makes a session revoked here, and a missing row is `false`.
        session_not_revoked_on(&self.pool, tenant.0, user.0, public_id).await
    }

    async fn revoke_session_audited(
        &self,
        tenant: &TenantId,
        user: &UserId,
        public_id: Uuid,
        actor: super::SessionActor<'_>,
        audit: AuditEvent,
    ) -> Result<super::SessionRevocation, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        // The actor is checked under the locks before the target is looked at, so a refused actor learns nothing.
        let Some(at) = begin_session_mutation_tx(&mut tx, tenant.0, user.0, actor, &audit).await?
        else {
            tx.rollback().await?;
            return Ok(super::SessionRevocation::Refused);
        };
        let revoked_at: Option<Option<OffsetDateTime>> = sqlx::query_scalar(
            "SELECT revoked_at FROM sessions WHERE tenant_id = $1 AND user_id = $2 AND public_id = $3",
        )
        .bind(tenant.0)
        .bind(user.0)
        .bind(public_id)
        .fetch_optional(&mut *tx)
        .await?;
        match revoked_at {
            None => {
                tx.rollback().await?;
                return Ok(super::SessionRevocation::NotFound);
            }
            Some(Some(_)) => {
                tx.rollback().await?;
                return Ok(super::SessionRevocation::AlreadyEnded);
            }
            Some(None) => {}
        }
        // Clients and families of the session's grants are locked before any grant row is written.
        lock_grant_parents_tx(&mut tx, tenant, user.0, Some(public_id)).await?;
        sqlx::query(
            "UPDATE sessions SET revoked_at = $1 WHERE tenant_id = $2 AND user_id = $3 AND public_id = $4",
        )
        .bind(at)
        .bind(tenant.0)
        .bind(user.0)
        .bind(public_id)
        .execute(&mut *tx)
        .await?;
        // Spent or revoked by link, in the same transaction. A grant of another session is never named here.
        let auth_codes = sqlx::query(
            "UPDATE auth_codes SET used_at = $1 WHERE tenant_id = $2 AND user_id = $3 \
             AND session_public_id = $4 AND used_at IS NULL",
        )
        .bind(at)
        .bind(tenant.0)
        .bind(user.0)
        .bind(public_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let refresh_tokens = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = $1 WHERE tenant_id = $2 AND user_id = $3 \
             AND session_public_id = $4 AND revoked_at IS NULL",
        )
        .bind(at)
        .bind(tenant.0)
        .bind(user.0)
        .bind(public_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        audit_tx(&mut tx, tenant.0, &audit, at).await?;
        tx.commit().await?;
        Ok(super::SessionRevocation::Revoked(super::SessionEnd {
            auth_codes,
            refresh_tokens,
        }))
    }

    async fn revoke_user_sessions_audited(
        &self,
        tenant: &TenantId,
        user: &UserId,
        actor: super::SessionActor<'_>,
        audit: AuditEvent,
    ) -> Result<Option<super::UserSessionsEnd>, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        let Some(at) = begin_session_mutation_tx(&mut tx, tenant.0, user.0, actor, &audit).await?
        else {
            tx.rollback().await?;
            return Ok(None);
        };
        lock_grant_parents_tx(&mut tx, tenant, user.0, None).await?;
        // The generation is bumped first among the writes. A user who is missing ends nothing and writes nothing.
        let bumped = sqlx::query(
            "UPDATE users SET access_generation = access_generation + 1 WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.0)
        .bind(user.0)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if bumped != 1 {
            tx.rollback().await?;
            return Ok(None);
        }
        let sessions = sqlx::query(
            "UPDATE sessions SET revoked_at = $1 WHERE tenant_id = $2 AND user_id = $3 \
             AND revoked_at IS NULL",
        )
        .bind(at)
        .bind(tenant.0)
        .bind(user.0)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        // Every unspent code and every current refresh token of the user ends, linked or not.
        let auth_codes = sqlx::query(
            "UPDATE auth_codes SET used_at = $1 WHERE tenant_id = $2 AND user_id = $3 AND used_at IS NULL",
        )
        .bind(at)
        .bind(tenant.0)
        .bind(user.0)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let refresh_tokens = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = $1 WHERE tenant_id = $2 AND user_id = $3 \
             AND revoked_at IS NULL",
        )
        .bind(at)
        .bind(tenant.0)
        .bind(user.0)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        audit_tx(&mut tx, tenant.0, &audit, at).await?;
        tx.commit().await?;
        Ok(Some(super::UserSessionsEnd {
            sessions,
            auth_codes,
            refresh_tokens,
        }))
    }

    async fn create_refresh_token(&self, token: RefreshTokenRow) -> Result<(), StoreError> {
        // Issuance takes the user's row lock, the order reset uses, so a token either precedes a reset,
        // which then revokes it, or follows the reset. A missing or disabled user is refused before the insert.
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        require_enabled_locked_tx(&mut tx, token.tenant_id.0, token.user_id.0).await?;
        insert_refresh_tx(&mut tx, &token, None).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn consume_refresh_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<Option<RefreshTokenRow>, StoreError> {
        let row = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = $1 WHERE tenant_id = $2 AND token_hash = $3 \
             AND revoked_at IS NULL AND expires_at > $1 \
             AND user_id IN (SELECT id FROM users WHERE tenant_id = $2 AND enabled) \
             RETURNING token_hash, tenant_id, client_id, user_id, family_id, scope, auth_time, \
             expires_at, revoked_at, session_public_id",
        )
        .bind(now())
        .bind(tenant.0)
        .bind(token_hash.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(refresh_token_from_row).transpose()?)
    }

    async fn peek_auth_code(
        &self,
        tenant: &TenantId,
        code_hash: &SecretHash,
    ) -> Result<Option<AuthCodeRow>, StoreError> {
        let row = sqlx::query(
            "SELECT code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, \
             code_challenge, auth_time, expires_at, used_at, session_public_id FROM auth_codes \
             WHERE tenant_id = $1 AND code_hash = $2 AND used_at IS NULL AND expires_at > $3 \
             AND user_id IN (SELECT id FROM users WHERE tenant_id = $1 AND enabled)",
        )
        .bind(tenant.0)
        .bind(code_hash.as_str())
        .bind(now())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(auth_code_from_row).transpose()?)
    }

    async fn redeem_auth_code(
        &self,
        tenant: &TenantId,
        code_hash: &SecretHash,
        binding: CodeBinding<'_>,
        successor: Option<RefreshTokenRow>,
        audit: AuditEvent,
    ) -> Result<Option<AuthCodeRow>, StoreError> {
        // Every write runs on this transaction. Returning early drops it, which rolls back.
        let mut tx = self.pool.begin().await?;
        // A stricter session default, such as REPEATABLE READ, would fix the snapshot before the row
        // lock wait. READ COMMITTED is set before any statement runs, so each statement sees the rows
        // committed by the time it starts.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        // The code's owner is read and locked before the code's row, the order reset uses. The owner never
        // changes, so the read needs no lock. A code that is unknown spends nothing.
        let owner: Option<(Uuid, String)> = sqlx::query_as(
            "SELECT user_id, client_id FROM auth_codes WHERE tenant_id = $1 AND code_hash = $2",
        )
        .bind(tenant.0)
        .bind(code_hash.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        // The code's client never changes. A binding for another client is refused before any lock.
        let Some((owner, _)) = owner.filter(|(_, code_client)| code_client == binding.client_id)
        else {
            return Ok(None);
        };
        if lock_user_tx(&mut tx, tenant.0, owner).await? != Some(true) {
            return Ok(None);
        }
        // The client is locked after the user and before the code, the order every spend uses. Its
        // registration is read under that lock, so a concurrent update or delete either finished before this
        // check or waits for this transaction to end.
        let check = ClientCheck {
            client_id: binding.client_id,
            grant: binding.grant,
            secret_hash: binding.secret_hash,
        };
        let Some(client) = client_shared_tx(&mut tx, tenant.0, binding.client_id).await? else {
            tx.rollback().await?;
            return Ok(None);
        };
        if !admits_client(&client, check) || !client_allows_redirect(&client, binding.redirect_uri)
        {
            tx.rollback().await?;
            return Ok(None);
        }
        let row = sqlx::query(
            "UPDATE auth_codes SET used_at = $1 WHERE tenant_id = $2 AND code_hash = $3 \
             AND used_at IS NULL AND expires_at > $1 AND client_id = $4 AND redirect_uri = $5 \
             AND code_challenge IS NOT DISTINCT FROM $6 \
             RETURNING code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, \
             code_challenge, auth_time, expires_at, used_at, session_public_id",
        )
        .bind(now())
        .bind(tenant.0)
        .bind(code_hash.as_str())
        .bind(binding.client_id)
        .bind(binding.redirect_uri)
        .bind(binding.challenge)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        // The successor inherits the spent code's session link, read from the row this transaction locked.
        let session_public_id: Option<Uuid> = row.try_get("session_public_id")?;
        let code = auth_code_from_row(&row)?;
        // The UPDATE may have waited for the row lock, and the clock read before it is then stale.
        // The code is spent only if it is still unexpired now that the lock is held.
        let at = now();
        if code.expires_at <= at {
            tx.rollback().await?;
            return Ok(None);
        }
        if !client_allows_scope(&client, &code.scope) {
            // Rolling back spends nothing: the code stays redeemable within the client's current scopes.
            tx.rollback().await?;
            return Ok(None);
        }
        if let Some(successor) = &successor {
            if !continues_code(&code, successor, at) {
                // Rolling back spends nothing: the code stays redeemable and no successor is stored.
                tx.rollback().await?;
                return Ok(None);
            }
            insert_refresh_tx(&mut tx, successor, session_public_id).await?;
        }
        audit_tx(&mut tx, tenant.0, &audit, at).await?;
        tx.commit().await?;
        Ok(Some(code))
    }

    async fn peek_refresh_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<Option<RefreshTokenRow>, StoreError> {
        current_refresh_on(&self.pool, tenant.0, token_hash.as_str(), None, now()).await
    }

    async fn rotate_refresh_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        client: ClientCheck<'_>,
        successor: Option<RefreshTokenRow>,
        audit: AuditEvent,
    ) -> Result<Option<RefreshTokenRow>, StoreError> {
        // Every write runs on this transaction. Returning early drops it, which rolls back.
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        // The family never changes, so reading it before the lock is safe. Everything after the lock
        // is exclusive with every other rotation and replay of this family, including tokens rotated
        // from the one presented here.
        let Some((owner, family, token_client)) =
            owner_and_family_tx(&mut tx, tenant, token_hash).await?
        else {
            tx.rollback().await?;
            return Ok(None);
        };
        // The token's client never changes, so a presentation by another client is refused before any lock.
        if token_client != client.client_id {
            tx.rollback().await?;
            return Ok(None);
        }
        // The user's row is locked before the family, the order reset uses, so a reset and a rotation of
        // the same user cannot each wait on the other's writes.
        if lock_user_tx(&mut tx, tenant.0, owner).await? != Some(true) {
            tx.rollback().await?;
            return Ok(None);
        }
        // The client is locked after the user and before the family, and its registration is checked under
        // that lock. A client that no longer admits this request is refused before anything is spent, and
        // without a replay: nothing is revoked.
        let Some(registered) = client_shared_tx(&mut tx, tenant.0, client.client_id).await? else {
            tx.rollback().await?;
            return Ok(None);
        };
        if !admits_client(&registered, client) {
            tx.rollback().await?;
            return Ok(None);
        }
        lock_family_tx(&mut tx, tenant, &family).await?;
        let at = now();
        let row = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = $1, rotated_at = $1 WHERE tenant_id = $2 \
             AND token_hash = $3 AND revoked_at IS NULL AND expires_at > $1 AND client_id = $4 \
             RETURNING token_hash, tenant_id, client_id, user_id, family_id, scope, auth_time, \
             expires_at, revoked_at, session_public_id",
        )
        .bind(at)
        .bind(tenant.0)
        .bind(token_hash.as_str())
        .bind(client.client_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            // Not current. A token already rotated away and presented again is a replay: its family's
            // current tokens are revoked in this same transaction. Anything else spends nothing.
            if revoke_replayed_family_tx(&mut tx, tenant.0, token_hash, client.client_id, at)
                .await?
            {
                tx.commit().await?;
            } else {
                tx.rollback().await?;
            }
            return Ok(None);
        };
        // The successor inherits the parent's session link, read from the row this transaction locked.
        let session_public_id: Option<Uuid> = row.try_get("session_public_id")?;
        let rotated = refresh_token_from_row(&row)?;
        // The UPDATE may have waited for the row lock. A token that expired in that wait is refused.
        let checked = now();
        if rotated.expires_at <= checked {
            tx.rollback().await?;
            return Ok(None);
        }
        if !client_allows_scope(&registered, &rotated.scope) {
            // Rolling back revokes nothing: the token keeps its scope and stays current.
            tx.rollback().await?;
            return Ok(None);
        }
        if let Some(successor) = &successor {
            if !continues(&rotated, successor, checked) {
                // Rolling back revokes nothing: the old token stays usable and no successor is stored.
                tx.rollback().await?;
                return Ok(None);
            }
            insert_refresh_tx(&mut tx, successor, session_public_id).await?;
        }
        audit_tx(&mut tx, tenant.0, &audit, checked).await?;
        tx.commit().await?;
        Ok(Some(rotated))
    }

    async fn replay_refresh_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        client: ClientCheck<'_>,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        let Some((owner, family, token_client)) =
            owner_and_family_tx(&mut tx, tenant, token_hash).await?
        else {
            tx.rollback().await?;
            return Ok(false);
        };
        if token_client != client.client_id {
            tx.rollback().await?;
            return Ok(false);
        }
        if lock_user_tx(&mut tx, tenant.0, owner).await? != Some(true) {
            tx.rollback().await?;
            return Ok(false);
        }
        // A replay revokes the family only for a client that still admits the request under its row lock.
        // A stale or rotated secret, or a client that lost the grant or was deleted, revokes nothing.
        let Some(registered) = client_shared_tx(&mut tx, tenant.0, client.client_id).await? else {
            tx.rollback().await?;
            return Ok(false);
        };
        if !admits_client(&registered, client) {
            tx.rollback().await?;
            return Ok(false);
        }
        lock_family_tx(&mut tx, tenant, &family).await?;
        let at = now();
        let revoked =
            revoke_replayed_family_tx(&mut tx, tenant.0, token_hash, client.client_id, at).await?;
        if revoked {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        Ok(revoked)
    }

    async fn revoke_access_token(
        &self,
        tenant: &TenantId,
        user: &UserId,
        client: ClientCredentialCheck<'_>,
        jti: &str,
        token_expires_at: OffsetDateTime,
    ) -> Result<Revocation, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        // The user's row is locked before the client's, the order every token path uses. Whether the user exists
        // is read under that lock.
        let user_present = lock_user_tx(&mut tx, tenant.0, user.0).await?.is_some();
        let outcome = match client_shared_tx(&mut tx, tenant.0, client.client_id).await? {
            // An absent client row was deleted after the HTTP layer authenticated it: unchanged, not refused.
            None => Revocation::Unchanged,
            Some(registered) if !admits_credential(&registered, client) => {
                Revocation::ClientRefused
            }
            Some(_) => {
                // A fresh clock read under the locks. An expired token is already dead, and an unknown user has
                // no token to revoke.
                let at = now();
                if token_expires_at <= at || !user_present {
                    Revocation::Unchanged
                } else {
                    // A tombstone lives no longer than the token it names, and no longer than the access lifetime.
                    let expires_at = (at + ACCESS_TOKEN_TTL).min(token_expires_at);
                    let inserted = insert_access_revocation_tx(
                        &mut tx,
                        tenant.0,
                        user.0,
                        client.client_id,
                        &jti_hash(jti),
                        expires_at,
                        at,
                    )
                    .await?;
                    if inserted {
                        let audit = AuditEvent {
                            actor: Some(user.clone()),
                            action: "token.access_revoked".to_owned(),
                            detail: serde_json::json!({
                                "client_id": client.client_id,
                                "user_id": user.0.to_string(),
                            }),
                        };
                        audit_tx(&mut tx, tenant.0, &audit, at).await?;
                        Revocation::Revoked
                    } else {
                        Revocation::Unchanged
                    }
                }
            }
        };
        if outcome == Revocation::Revoked {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        Ok(outcome)
    }

    async fn revoke_refresh_family(
        &self,
        tenant: &TenantId,
        client: ClientCredentialCheck<'_>,
        token_hash: &SecretHash,
    ) -> Result<Revocation, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        let outcome = revoke_family_tx(&mut tx, tenant, client, token_hash).await?;
        if outcome == Revocation::Revoked {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        Ok(outcome)
    }

    async fn access_token_revoked(
        &self,
        tenant: &TenantId,
        user: &UserId,
        client_id: &str,
        jti: &str,
        grant_ref: Option<&str>,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        // A plain read of live rows: no lock and no transaction, so it is safe on the pool.
        access_revoked_on(
            &self.pool,
            tenant.0,
            user.0,
            client_id,
            &jti_hash(jti),
            grant_ref,
            at,
        )
        .await
    }

    async fn create_device_grant(
        &self,
        tenant: &TenantId,
        grant: NewDeviceGrant<'_>,
    ) -> Result<(), StoreError> {
        let requested = canonical_scope(&grant.requested_scope);
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        // The client row is locked before the device row is written, as on SQLite. A client update or delete
        // waits for this transaction, so the registration checked here is the one the grant is written under.
        let client_changed = || StoreError::Conflict(CLIENT_CHANGED.to_owned());
        let client = client_shared_tx(&mut tx, tenant.0, grant.client.client_id)
            .await?
            .ok_or_else(client_changed)?;
        if !admits_client(&client, device_check(grant.client))
            || requested.is_empty()
            || !client_allows_scope(&client, &requested)
        {
            return Err(client_changed());
        }
        // The store owns the clock, read after the client lock wait.
        let at = now();
        let expires_at = at + DEVICE_CODE_TTL;
        let next_poll_at = at + time::Duration::seconds(i64::from(DEVICE_INTERVAL_SECS));
        let interval =
            i32::try_from(DEVICE_INTERVAL_SECS).expect("the initial interval fits INTEGER");
        let inserted = sqlx::query(
            "INSERT INTO device_grants (tenant_id, device_code_hash, user_code_hash, client_id, \
             requested_scope, state, interval_secs, next_poll_at, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7, $8, $9)",
        )
        .bind(tenant.0)
        .bind(grant.device_code_hash.as_str())
        .bind(grant.user_code_hash.as_str())
        .bind(&client.id)
        .bind(&requested)
        .bind(interval)
        .bind(next_poll_at)
        .bind(at)
        .bind(expires_at)
        .execute(&mut *tx)
        .await;
        match inserted {
            Ok(_) => {}
            // Matched by the structured constraint name, never by message text. The name is PostgreSQL's default
            // for the table's UNIQUE (tenant_id, user_code_hash) in migration 0013.
            Err(sqlx::Error::Database(db))
                if db.is_unique_violation()
                    && db.constraint() == Some(DEVICE_USER_CODE_CONSTRAINT) =>
            {
                return Err(StoreError::Conflict(USER_CODE_COLLISION.to_owned()));
            }
            Err(err) => return Err(err.into()),
        }
        tx.commit().await?;
        Ok(())
    }

    async fn device_grant_view(
        &self,
        tenant: &TenantId,
        user_code_hash: &SecretHash,
    ) -> Result<Option<DeviceGrantView>, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        // Only a live pending row is returned. Unknown, expired, decided and consumed rows look the same: None.
        let row = sqlx::query(
            "SELECT d.device_code_hash, d.client_id, c.name AS client_name, d.requested_scope, d.expires_at \
             FROM device_grants d JOIN clients c ON c.tenant_id = d.tenant_id AND c.id = d.client_id \
             WHERE d.tenant_id = $1 AND d.user_code_hash = $2 AND d.state = 'pending' AND d.expires_at > $3",
        )
        .bind(tenant.0)
        .bind(user_code_hash.as_str())
        .bind(now())
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let expires_at: time::OffsetDateTime = row.try_get("expires_at")?;
        // A fresh reading after the awaited read and commit: a row that expired while this call awaited is
        // refused here, exactly at the boundary, whatever the query's earlier bound saw.
        if expires_at <= device_judgment_at() {
            return Ok(None);
        }
        let device_hash: String = row.try_get("device_code_hash")?;
        Ok(Some(DeviceGrantView {
            client_id: row.try_get("client_id")?,
            client_name: row.try_get("client_name")?,
            requested_scope: row.try_get("requested_scope")?,
            expires_at,
            identity: DeviceGrantIdentity::from_ceremony_hex(&device_hash)?,
        }))
    }

    async fn decide_device_grant(
        &self,
        tenant: &TenantId,
        user_code_hash: &SecretHash,
        session: &SecretHash,
        generation: i64,
        decision: DeviceDecision,
    ) -> Result<DeviceDecisionOutcome, StoreError> {
        // The variant that omits hatid:admin needs the ceremony's binding to what was displayed. Refused here.
        if decision == DeviceDecision::ApproveWithoutAdmin {
            return Err(StoreError::Conflict(
                DEVICE_CONFIRMATION_REQUIRED.to_owned(),
            ));
        }
        self.decide_device(
            tenant,
            DecisionBinding::UserCode(user_code_hash),
            session,
            generation,
            decision,
        )
        .await
    }

    async fn confirm_device_grant(
        &self,
        tenant: &TenantId,
        confirmation: &DeviceConfirmation,
        current_session: &SecretHash,
        decision: DeviceDecision,
    ) -> Result<DeviceDecisionOutcome, StoreError> {
        self.decide_device(
            tenant,
            DecisionBinding::Ceremony(confirmation),
            current_session,
            confirmation.generation,
            decision,
        )
        .await
    }

    async fn peek_approved_device_grant(
        &self,
        tenant: &TenantId,
        device_code_hash: &SecretHash,
        client: ClientCheck<'_>,
    ) -> Result<Option<DeviceIssue>, StoreError> {
        // Read-only: no write lock. The client is shared-locked for its check, as a poll does, and the owner is read
        // plainly. The transaction is dropped without a commit, so nothing is written. Poll revalidates everything.
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        let Some(row) = sqlx::query(
            "SELECT client_id, state, expires_at, approved_user_id, approved_session_public_id, \
             approved_auth_time, approved_generation, granted_scope, requested_scope FROM device_grants \
             WHERE tenant_id = $1 AND device_code_hash = $2",
        )
        .bind(tenant.0)
        .bind(device_code_hash.as_str())
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(None);
        };
        let client_id: String = row.try_get("client_id")?;
        let state: String = row.try_get("state")?;
        if client_id != client.client_id || state != "approved" {
            return Ok(None);
        }
        let Some(registered) = client_shared_tx(&mut tx, tenant.0, &client_id).await? else {
            return Ok(None);
        };
        if !admits_client(&registered, device_check(client)) {
            return Ok(None);
        }
        // The clock is read after the last lock wait, as in every other path.
        let at = now();
        let expires_at: OffsetDateTime = row.try_get("expires_at")?;
        let Some(owner_id) = row.try_get::<Option<Uuid>, _>("approved_user_id")? else {
            return Ok(None);
        };
        if expires_at <= at {
            return Ok(None);
        }
        let owner = user_plain_tx(&mut tx, tenant.0, owner_id).await?;
        match approval_tx(&mut tx, tenant.0, &row, owner.as_ref(), &registered, at).await? {
            Approval::Live => Ok(Some(snapshot_of_row(&row)?)),
            Approval::Refused | Approval::ScopeChanged => Ok(None),
        }
    }

    async fn poll_device_grant(
        &self,
        tenant: &TenantId,
        device_code_hash: &SecretHash,
        client: ClientCheck<'_>,
        expected: Option<DeviceIssue>,
        successor: Option<RefreshTokenRow>,
    ) -> Result<DevicePoll, StoreError> {
        // Each attempt reads the owner unlocked, then takes the user row (approved only), the client row (shared) and the
        // device row, in that order. An attempt that finds the grant approved without the owner's row held rolls back
        // and tries again, user first. Every check and the clock read happen under the locks.
        for _ in 0..POLL_ATTEMPTS {
            let Some(pre) = poll_pre_read(&self.pool, tenant, device_code_hash).await? else {
                return Ok(DevicePoll::InvalidGrant);
            };
            // Another client's and consumed codes are refused before any lock is taken for the client or device row.
            if pre.client_id != client.client_id || pre.state == "consumed" {
                return Ok(DevicePoll::InvalidGrant);
            }
            match poll_attempt(
                &self.pool,
                tenant,
                device_code_hash,
                client,
                &pre,
                expected.as_ref(),
                successor.as_ref(),
            )
            .await?
            {
                PollAttempt::Done(outcome) => return Ok(outcome),
                PollAttempt::RetryUserFirst => {}
            }
        }
        Err(StoreError::Db(sqlx::Error::Protocol(
            "the device grant poll could not take its locks in order".to_owned(),
        )))
    }

    async fn purge_device_grants(&self, limit: u32) -> Result<u64, StoreError> {
        // A zero limit deletes nothing and takes no lock. The victims are chosen by the expiry index, oldest first,
        // and locked with SKIP LOCKED: a row another transaction holds is passed over, never waited for, so purge
        // cannot deadlock with a decision or a poll. The cut-off is read after BEGIN; a row eligible at any earlier
        // clock stays eligible, so the read cannot purge a live row.
        if limit == 0 {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        let cutoff = now() - DEVICE_RETENTION;
        let deleted = sqlx::query(
            "DELETE FROM device_grants WHERE (tenant_id, device_code_hash) IN (\
             SELECT tenant_id, device_code_hash FROM device_grants WHERE expires_at <= $1 \
             ORDER BY expires_at LIMIT $2 FOR UPDATE SKIP LOCKED)",
        )
        .bind(cutoff)
        .bind(i64::from(limit))
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(deleted)
    }

    async fn issue_service_token_audited(
        &self,
        tenant: &TenantId,
        client: ClientCredentialCheck<'_>,
        target_client_id: &str,
        scope: &str,
        expires_at: OffsetDateTime,
    ) -> Result<ServiceIssuance, StoreError> {
        let mut tx = self.pool.begin().await?;
        // READ COMMITTED is set before the first lock, as the other transactions here do. A stricter
        // default would fix the snapshot before a lock wait.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        // The caller's row is locked (shared) before it is judged, so a concurrent rotation or update
        // either commits before this read or waits for this transaction. The target's row is locked
        // the same way, so shape and eligibility are the current ones.
        let caller = client_shared_tx(&mut tx, tenant.0, client.client_id).await?;
        let outcome = match service_issue_caller_guard(caller.as_ref(), client, target_client_id) {
            Err(outcome) => outcome,
            Ok(caller) => {
                let eligible = client_shared_tx(&mut tx, tenant.0, target_client_id)
                    .await?
                    .is_some_and(|target| service_target_eligible(&target, client.client_id));
                if eligible {
                    if service_issue_scope_valid(caller, scope) {
                        // A fresh clock under the locks: a window that has already closed issues nothing.
                        let at = now();
                        if expires_at <= at {
                            ServiceIssuance::Expired
                        } else {
                            let audit = AuditEvent {
                                actor: None,
                                action: "token.service_issued".to_owned(),
                                detail: service_audit_detail(client.client_id, target_client_id),
                            };
                            audit_tx(&mut tx, tenant.0, &audit, at).await?;
                            ServiceIssuance::Issued
                        }
                    } else {
                        ServiceIssuance::InvalidScope
                    }
                } else {
                    ServiceIssuance::Unauthorized
                }
            }
        };
        if outcome == ServiceIssuance::Issued {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        Ok(outcome)
    }

    async fn revoke_service_token(
        &self,
        tenant: &TenantId,
        client: ClientCredentialCheck<'_>,
        target_client_id: &str,
        jti: &str,
        token_expires_at: OffsetDateTime,
    ) -> Result<Revocation, StoreError> {
        let mut tx = self.pool.begin().await?;
        // READ COMMITTED is set before the first lock, as the other transactions here do.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        // The caller's row is locked before its credential is judged, so a rotation that commits while
        // this call waits is the credential this call sees.
        let caller = client_shared_tx(&mut tx, tenant.0, client.client_id).await?;
        let at = now();
        let outcome = if let Err(outcome) = service_revoke_guard(
            caller.as_ref(),
            client,
            target_client_id,
            token_expires_at,
            at,
        ) {
            outcome
        } else {
            let expires_at = (at + ACCESS_TOKEN_TTL).min(token_expires_at);
            let inserted = insert_service_revocation_tx(
                &mut tx,
                tenant.0,
                client.client_id,
                &jti_hash(jti),
                expires_at,
                at,
            )
            .await?;
            if inserted {
                let audit = AuditEvent {
                    actor: None,
                    action: "token.access_revoked".to_owned(),
                    detail: service_audit_detail(client.client_id, target_client_id),
                };
                audit_tx(&mut tx, tenant.0, &audit, at).await?;
                Revocation::Revoked
            } else {
                Revocation::Unchanged
            }
        };
        if outcome == Revocation::Revoked {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        Ok(outcome)
    }

    async fn service_token_revoked(
        &self,
        tenant: &TenantId,
        client_id: &str,
        jti: &str,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        // A plain read of live rows: no lock and no transaction, so it is safe on the pool. An expired
        // tombstone is not a revocation, so expiry is compared here.
        service_token_revoked_on(&self.pool, tenant.0, client_id, jti, at).await
    }

    async fn introspect_token(
        &self,
        tenant: &TenantId,
        caller: ClientCredentialCheck<'_>,
        token: InspectedToken<'_>,
    ) -> Result<Introspection, StoreError> {
        // One REPEATABLE READ, READ ONLY snapshot on this connection. Its plain reads take no row locks, so
        // an ordinary pending UPDATE of a row they read does not block them, and every read sees the same
        // committed state.
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let judged = judge_introspection_tx(&mut tx, tenant.0, caller, token, now()).await?;
        tx.rollback().await?;
        // The expiry is settled only after the snapshot has ended, against a clock read afterwards.
        Ok(settle(judged, now()))
    }

    async fn purge_revocation_tombstones(
        &self,
        now_at: OffsetDateTime,
        limit: u32,
    ) -> Result<u64, StoreError> {
        // Each statement autocommits independently; retain the first failure and attempt the rest.
        let mut conn = self.pool.acquire().await?;
        let mut deleted = 0_u64;
        let mut first_error = None;
        for statement in [
            "DELETE FROM access_token_revocations WHERE (tenant_id, user_id, client_id, jti_hash) IN ( \
             SELECT tenant_id, user_id, client_id, jti_hash FROM access_token_revocations \
             WHERE expires_at <= $1 ORDER BY expires_at LIMIT $2)",
            "DELETE FROM grant_revocations WHERE (tenant_id, user_id, client_id, grant_ref) IN ( \
             SELECT tenant_id, user_id, client_id, grant_ref FROM grant_revocations \
             WHERE expires_at <= $1 ORDER BY expires_at LIMIT $2)",
            "DELETE FROM service_token_revocations WHERE (tenant_id, client_id, jti_hash) IN ( \
             SELECT tenant_id, client_id, jti_hash FROM service_token_revocations \
             WHERE expires_at <= $1 ORDER BY expires_at LIMIT $2)",
        ] {
            match sqlx::query(statement)
                .bind(now_at)
                .bind(i64::from(limit))
                .execute(&mut *conn)
                .await
            {
                Ok(result) => deleted += result.rows_affected(),
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        match first_error {
            Some(error) => Err(error.into()),
            None => Ok(deleted),
        }
    }

    async fn add_signing_key(&self, key: SigningKeyRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, \
             created_at, retired_at, activate_at, sealed_public_jwk) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(key.kid)
        .bind(key.tenant_id.0)
        .bind(key.alg)
        .bind(key.sealed_private_key)
        .bind(key.public_jwk_json)
        .bind(key.created_at)
        .bind(key.retired_at)
        .bind(key.activate_at)
        .bind(key.sealed_public_jwk.clone())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn add_signing_key_if_none(
        &self,
        key: SigningKeyRow,
        audit: AuditEvent,
    ) -> Result<bool, StoreError> {
        // The session may default to a stricter level, such as REPEATABLE READ, whose snapshot
        // would predate a commit made while this statement waits. So READ COMMITTED is set first,
        // before any query in the transaction takes a snapshot.
        // Concurrent inserts for one tenant wait on this transaction-scoped advisory lock, so
        // each sees the other's committed key. Under READ COMMITTED the bare statement alone
        // would not be enough.
        // The audit event is appended in the same transaction, and only when the insert stored the key.
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        let tenant = key.tenant_id.0;
        lock_signing_keys_tx(&mut tx, tenant).await?;
        let result = sqlx::query(
            "INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, \
             created_at, retired_at, activate_at, sealed_public_jwk) \
             SELECT $1::text, $2::uuid, $3::text, $4::bytea, $5::text, $6::timestamptz, \
             $7::timestamptz, $8::timestamptz, $9::bytea \
             WHERE NOT EXISTS (SELECT 1 FROM signing_keys WHERE tenant_id = $2::uuid \
             AND alg = $3::text AND retired_at IS NULL)",
        )
        .bind(key.kid)
        .bind(tenant)
        .bind(key.alg)
        .bind(key.sealed_private_key)
        .bind(key.public_jwk_json)
        .bind(key.created_at)
        .bind(key.retired_at)
        .bind(key.activate_at)
        .bind(key.sealed_public_jwk.clone())
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            tx.commit().await?;
            return Ok(false);
        }
        audit_tx(&mut tx, tenant, &audit, now()).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn rotate_signing_key(
        &self,
        tenant: &TenantId,
        expected_kid: &str,
        successor: SigningKeyRow,
        mode: RotationMode<'_>,
        audit: AuditEvent,
    ) -> Result<KeyRotation, StoreError> {
        check_successor(&successor, tenant)?;
        let mut tx = self.pool.begin().await?;
        // READ COMMITTED is set before the first lock, as the other transactions here do.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        if let RotationMode::Now(admin) = mode {
            lock_lifecycle_tx(&mut tx, tenant.0).await?;
            require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        }
        // The signing key lock is taken after the lifecycle lock and the administrator's row. The administrator is
        // judged again under it, so a session or token revoked while this call waited refuses the rotation.
        lock_signing_keys_tx(&mut tx, tenant.0).await?;
        if let RotationMode::Now(admin) = mode {
            require_administrator_tx(&mut tx, tenant.0, admin, &audit).await?;
        }
        let rows = signing_keys_in_tx(&mut tx, tenant.0, None).await?;
        let at = cut_micros(now());
        let scheduled = matches!(mode, RotationMode::Scheduled);
        let Some(plan) = plan_rotation(&rows, expected_kid, &successor, scheduled, at)? else {
            return Ok(KeyRotation::NotCurrent);
        };
        for kid in &plan.closed {
            sqlx::query(
                "UPDATE signing_keys SET retired_at = $1 WHERE tenant_id = $2 AND kid = $3",
            )
            .bind(plan.activate_at)
            .bind(tenant.0)
            .bind(kid)
            .execute(&mut *tx)
            .await?;
        }
        for (kid, alg) in &plan.erased {
            erase_private_tx(&mut tx, tenant.0, kid).await?;
            let event = key_retire_audit(audit.actor.clone(), kid, alg);
            audit_tx(&mut tx, tenant.0, &event, at).await?;
        }
        insert_signing_key_tx(&mut tx, &plan.successor).await?;
        audit_tx(&mut tx, tenant.0, &audit, at).await?;
        tx.commit().await?;
        Ok(KeyRotation::Rotated {
            key: Box::new(plan.successor),
            replaced: Box::new(plan.replaced),
        })
    }

    async fn seal_signing_key_public(
        &self,
        tenant: &TenantId,
        kid: &str,
        sealed: &[u8],
    ) -> Result<bool, StoreError> {
        if sealed.is_empty() {
            return Err(StoreError::Conflict(KEY_PUBLIC_COPY_EMPTY.to_owned()));
        }
        let stored = sqlx::query(
            "UPDATE signing_keys SET sealed_public_jwk = $1 WHERE tenant_id = $2 AND kid = $3 \
             AND sealed_public_jwk IS NULL",
        )
        .bind(sealed)
        .bind(tenant.0)
        .bind(kid)
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1;
        if stored {
            return Ok(true);
        }
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM signing_keys WHERE tenant_id = $1 AND kid = $2)",
        )
        .bind(tenant.0)
        .bind(kid)
        .fetch_one(&self.pool)
        .await?;
        if exists {
            Ok(false)
        } else {
            Err(StoreError::NotFound)
        }
    }

    async fn erase_ended_private_keys(
        &self,
        tenant: &TenantId,
        ended_by: OffsetDateTime,
    ) -> Result<Vec<String>, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        lock_signing_keys_tx(&mut tx, tenant.0).await?;
        let rows = signing_keys_in_tx(&mut tx, tenant.0, None).await?;
        let erased = plan_erasure(&rows, cut_micros(ended_by))?;
        let at = cut_micros(now());
        for (kid, alg) in &erased {
            erase_private_tx(&mut tx, tenant.0, kid).await?;
            let event = key_retire_audit(None, kid, alg);
            audit_tx(&mut tx, tenant.0, &event, at).await?;
        }
        tx.commit().await?;
        Ok(erased.into_iter().map(|(kid, _)| kid).collect())
    }

    async fn active_signing_keys(
        &self,
        tenant: &TenantId,
    ) -> Result<Vec<SigningKeyRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT kid, tenant_id, alg, sealed_private_key, public_jwk_json, created_at, activate_at, retired_at, \
             sealed_public_jwk FROM signing_keys WHERE tenant_id = $1 AND retired_at IS NULL ORDER BY created_at, kid",
        )
        .bind(tenant.0)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(signing_key_from_row)
            .collect::<Result<_, _>>()?)
    }

    async fn signing_keys_after_lock(
        &self,
        tenant: &TenantId,
        usable_after: Option<OffsetDateTime>,
    ) -> Result<Vec<SigningKeyRow>, StoreError> {
        let mut tx = self.pool.begin().await?;
        // READ COMMITTED is set before the lock. Under it, the read after the shared lock is granted sees every
        // rotation that committed before the lock was granted, and none that is still open.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        lock_signing_keys_shared_tx(&mut tx, tenant.0).await?;
        let rows = signing_keys_in_tx(&mut tx, tenant.0, usable_after).await?;
        tx.commit().await?;
        Ok(rows)
    }

    async fn signing_keys(
        &self,
        tenant: &TenantId,
        usable_after: Option<OffsetDateTime>,
    ) -> Result<Vec<SigningKeyRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT kid, tenant_id, alg, sealed_private_key, public_jwk_json, created_at, activate_at, retired_at, \
             sealed_public_jwk FROM signing_keys WHERE tenant_id = $1 \
             AND ($2::timestamptz IS NULL OR retired_at IS NULL OR retired_at > $2::timestamptz) ORDER BY created_at, kid",
        )
        .bind(tenant.0)
        .bind(usable_after)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(signing_key_from_row)
            .collect::<Result<_, _>>()?)
    }

    async fn append_audit(
        &self,
        tenant: &TenantId,
        actor: Option<UserId>,
        action: &str,
        detail: serde_json::Value,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(Uuid::new_v4())
        .bind(tenant.0)
        .bind(now())
        .bind(actor.map(|user| user.0))
        .bind(action)
        .bind(detail.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
