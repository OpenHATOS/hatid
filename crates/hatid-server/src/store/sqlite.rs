//! SQLite backend. UUIDs are hyphenated TEXT and timestamps are fixed-width UTC RFC 3339 TEXT,
//! so `<`, `>` and `=` on timestamp columns compare in time order.

use std::str::FromStr;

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
use hatid::{ADMINS_GROUP, GroupId, TenantId, UserId};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteConnection, SqlitePool, SqlitePoolOptions, SqliteRow,
};
use sqlx::{ConnectOptions, Connection, Row};
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Duration, OffsetDateTime, UtcOffset};
use uuid::Uuid;

use super::fence_refusal;
use super::introspection::{
    Judged, caller_admitted, human_user_current, refresh_client_allows, service_entitled,
    service_token_holds, settle, unexpired,
};
use super::lease::{FileLease, LeaseMode};
use super::service::{
    service_audit_detail, service_create_caller_guard, service_issue_caller_guard,
    service_issue_scope_valid, service_revoke_guard, service_target_eligible, service_update_guard,
    service_update_patch_guard,
};
#[cfg(unix)]
use super::sqlite_file;
use super::{
    AuditEvent, AuditPage, AuditQuery, AuditRow, AuthCodeRow, BootstrapCompletion,
    CREDENTIAL_REGISTERED, CeremonyRow, ClientCheck, ClientCredentialCheck, ClientPatch, ClientRow,
    CodeBinding, CodeBudget, CodeBudgetError, CodeMatch, GroupRow, InspectedToken, Introspection,
    NewUser, PasskeyRow, RateBucket, RateCharge, RateClock, RefreshFacts, RefreshTokenRow,
    Revocation, SecretHash, ServiceIssuance, SessionRow, SigningKeyRow, Store, StoreError,
    TenantRow, USERNAME_TAKEN, UserRow, VerifiedPasskey, continues, continues_code,
    device_judgment_at, issued_audit_event, new_user_row, now, unique_violation,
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

/// Fixed-width UTC timestamp with nanoseconds, so text order matches time order.
const TIMESTAMP_FORMAT: &[time::format_description::FormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z");

/// Test seam for [`SqliteStore::open_probed`]. [`StatementProbe::arm`] makes the next pool
/// acquisition send one notification when the first statement on that connection starts running
/// in SQLite. A single acquisition takes the armed state, so the probe is one-shot.
#[cfg(test)]
#[derive(Default)]
pub(super) struct StatementProbe {
    armed: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

#[cfg(test)]
impl StatementProbe {
    /// Arms the next acquisition and returns the receiver that fires when its first statement runs.
    pub(super) fn arm(&self) -> tokio::sync::oneshot::Receiver<()> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        *self.armed.lock().expect("statement probe") = Some(sender);
        receiver
    }

    fn take_armed(&self) -> Option<tokio::sync::oneshot::Sender<()>> {
        self.armed.lock().expect("statement probe").take()
    }
}

pub(super) struct SqliteStore {
    pool: SqlitePool,
    /// Serializes this store's rate-limit writes (charge, refund, purge) before they take a pool
    /// connection, so a queued write holds none. Purge is autocommit, and not every writer uses
    /// `BEGIN IMMEDIATE`; the database remains the arbiter across processes.
    rate_limit_writes: tokio::sync::Mutex<()>,
    /// The serving lease, shared, held for the life of the store. The lock is released when the store is
    /// dropped. `None` for an in-memory database and for stores that were not opened for serving.
    _lease: Option<FileLease>,
    /// How this store was opened. Only a store opened for serving may arm the issuer fence.
    fence: FenceState,
    /// Connections taken by the test seam `hold_every_connection_for_tests`, released on drop.
    #[cfg(feature = "test-support")]
    held: std::sync::Mutex<Vec<sqlx::pool::PoolConnection<sqlx::Sqlite>>>,
}

/// What a SQLite store was opened as. The three states differ in what protects them from an issuer change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FenceState {
    /// Opened by `connect` (migrations and tests). It holds no lease, so it has no fence and refuses to arm.
    Unfenced,
    /// Opened for serving on a file. It holds the shared lease beside the file, which keeps an issuer change out.
    SharedLease,
    /// Opened for serving on an in-memory database. It has no file and so no lease, but it serves its own
    /// pair and may arm.
    ServingMemory,
}

impl SqliteStore {
    fn from_pool(pool: SqlitePool) -> Self {
        Self {
            pool,
            rate_limit_writes: tokio::sync::Mutex::new(()),
            _lease: None,
            fence: FenceState::Unfenced,
            #[cfg(feature = "test-support")]
            held: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl SqliteStore {
    /// Opens the database named by a `sqlite:` URL, creating the file if the URL asks for it,
    /// and runs the migrations. On Unix, a new file is owner-only whatever the umask (see
    /// [`sqlite_file`]).
    pub(super) async fn open(url: &str) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::from_str(url)?
            .foreign_keys(true)
            .disable_statement_logging();
        #[cfg(unix)]
        let options = sqlite_file::create_private(options)?;
        let pool = SqlitePoolOptions::new().connect_with(options).await?;
        Self::migrated(pool).await
    }

    /// Opens the database for a serving process, or for `setup-link` when `issuer` is `None`. The lease is
    /// taken on the file SQLite opened, which may be spelled as a plain path or a `file:` URI, so both
    /// spellings of one database meet one lease. It is taken in shared mode before any issuer read and
    /// before any migration, so an issuer change cannot run beside it. With an `issuer`, a stored issuer
    /// that differs is refused before the migrations run, so a refused start writes nothing.
    pub(super) async fn open_serving(url: &str, issuer: Option<&str>) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::from_str(url)?
            .foreign_keys(true)
            .disable_statement_logging();
        #[cfg(unix)]
        let options = sqlite_file::create_private(options)?;
        // Opening a pool connection reads and writes nothing: sqlx sets no journal mode unless asked. The
        // path is read from the open connection, so the lease follows what SQLite actually opened.
        let pool = SqlitePoolOptions::new().connect_with(options).await?;
        let file = database_file(&pool).await?;
        // An empty name is an in-memory database. It has no file, so it has no lease to take.
        let (lease, fence) = if file.is_empty() {
            (None, FenceState::ServingMemory)
        } else {
            let lease = FileLease::acquire(std::path::Path::new(&file), LeaseMode::Shared).await?;
            (Some(lease), FenceState::SharedLease)
        };
        if let Some(issuer) = issuer {
            refuse_other_issuer(&pool, issuer).await?;
        }
        let store = Self::migrated(pool).await?;
        Ok(Self {
            _lease: lease,
            fence,
            ..store
        })
    }

    /// The pool, so a contract test can hold its only connection while a call waits for one.
    #[cfg(test)]
    pub(super) fn pool_for_tests(&self) -> &SqlitePool {
        &self.pool
    }

    /// Opens a private in-memory database. It uses one connection, because every connection
    /// to `:memory:` would otherwise see its own empty database.
    #[cfg(test)]
    pub(super) async fn in_memory() -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(options)
            .await?;
        Self::migrated(pool).await
    }

    /// Opens a file-backed database through a one-connection pool whose `before_acquire` hook
    /// reports the first SQL statement sent on the connection after `probe` is armed. The hook
    /// runs after the pool's health ping and before the connection is handed to the caller, so an
    /// observed statement is the one the caller issued, not the ping.
    #[cfg(test)]
    pub(super) async fn open_probed(
        url: &str,
        probe: std::sync::Arc<StatementProbe>,
    ) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::from_str(url)?
            .foreign_keys(true)
            .disable_statement_logging();
        #[cfg(unix)]
        let options = sqlite_file::create_private(options)?;
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .before_acquire(move |conn, _meta| {
                let probe = probe.clone();
                Box::pin(async move {
                    let armed = probe.take_armed();
                    if let Some(sender) = armed {
                        let mut handle = conn.lock_handle().await?;
                        let mut sender = Some(sender);
                        // Returning true lets the statement continue (sqlx maps the return value
                        // to "do not interrupt"). The callback runs once; afterwards it does nothing.
                        handle.set_progress_handler(1, move || {
                            if let Some(sender) = sender.take() {
                                let _ = sender.send(());
                            }
                            true
                        });
                    }
                    Ok(true)
                })
            })
            .connect_with(options)
            .await?;
        Self::migrated(pool).await
    }

    async fn migrated(pool: SqlitePool) -> Result<Self, StoreError> {
        let migrator = migrator();
        if !migrations_pending(&pool, &migrator).await {
            return Ok(Self::from_pool(pool));
        }
        // SQLite's migrator takes no lock, and each migration opens its own deferred transaction,
        // so two first starts could both read "migration 2 pending" and both apply it. Taking the
        // write lock with BEGIN IMMEDIATE before the migrator reads the applied list makes a racing
        // start wait here and then see what the winner committed. The migrator's per-migration
        // transactions nest inside this one as savepoints, so a failure or an interruption rolls
        // the whole run back and the next start retries it.
        let mut conn = pool.acquire().await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        migrator.run_direct(None, &mut *tx, false).await?;
        tx.commit().await?;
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
        let tenant_text = tenant.0.to_string();
        let created = encode_ts(row.created_at);
        let mut tx = match admin {
            Some(_) => self.pool.begin_with("BEGIN IMMEDIATE").await?,
            None => self.pool.begin().await?,
        };
        if let Some(admin) = admin {
            require_administrator_tx(&mut tx, &tenant_text, admin, &audit).await?;
        }
        insert_user_tx(&mut tx, &row).await?;
        insert_enrollment_tx(
            &mut tx,
            &tenant_text,
            &row.id,
            &enrollment,
            &created,
            "enroll",
        )
        .await?;
        audit_tx(&mut tx, &tenant_text, &audit, &created).await?;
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
        // BEGIN IMMEDIATE takes the write lock before the checks below. The transaction rolls back
        // when it is dropped, so a refusal, an error, a cancelled call or a panic releases the lock
        // and leaves nothing written.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(admin) = admin {
            require_administrator_tx(&mut tx, &tenant.0.to_string(), admin, &audit).await?;
        }
        let outcome =
            issue_enrollment_locked(&mut tx, &tenant.0.to_string(), user, &enrollment, &audit)
                .await?;
        if outcome == super::EnrollmentIssue::Issued {
            tx.commit().await?;
        }
        Ok(outcome)
    }

    async fn issue_reset_checked(
        &self,
        tenant: &TenantId,
        user: &UserId,
        reset: super::NewEnrollment,
        admin: Option<&super::AdminAuthority>,
        audit: AuditEvent,
    ) -> Result<super::ResetIssue, StoreError> {
        // BEGIN IMMEDIATE takes the write lock first; a refusal or failure rolls back on drop.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(admin) = admin {
            require_administrator_tx(&mut tx, &tenant.0.to_string(), admin, &audit).await?;
        }
        let outcome =
            issue_reset_locked(&mut tx, &tenant.0.to_string(), user, &reset, &audit).await?;
        if outcome == super::ResetIssue::Issued {
            tx.commit().await?;
        }
        Ok(outcome)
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
        let tenant_text = tenant.0.to_string();
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(admin) = admin {
            require_administrator_tx(&mut tx, &tenant_text, admin, &audit).await?;
        }
        if admin.is_some() {
            refuse_built_in(&client.id)?;
            refuse_inconsistent(&client)?;
        }
        // A service caller and its target are judged under this transaction's write lock, so the
        // registration is checked against the current rows.
        service_create_guard_tx(&mut tx, &tenant_text, &client).await?;
        // The timestamp is read under the write lock, as every other write in this file reads it.
        let at = encode_ts(now());
        // A plain INSERT: a clash with an existing ID is refused, never written over.
        sqlx::query(
            "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
             grant_types_json, scopes_json, skip_consent, post_logout_redirect_uris_json, target_client_id, id_token_signed_response_alg) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )
        .bind(client.id)
        .bind(&tenant_text)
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
        audit_tx(&mut tx, &tenant_text, &audit, &at).await?;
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
        let tenant_text = tenant.0.to_string();
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(admin) = admin {
            require_administrator_tx(&mut tx, &tenant_text, admin, &audit).await?;
        }
        if admin.is_some() {
            refuse_built_in(client_id)?;
        }
        // The row is read under the write lock, so each patch applies to the latest fields.
        let current = client_in_tx(&mut tx, &tenant_text, client_id)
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
        // A service caller keeps its machine shape and a resource keeps its name under the lock: no
        // patch can change either registration's kind.
        service_update_guard(&current, &updated)?;
        sqlx::query(
            "UPDATE clients SET name = ?1, redirect_uris_json = ?2, grant_types_json = ?3, \
             scopes_json = ?4, skip_consent = ?5, post_logout_redirect_uris_json = ?8, id_token_signed_response_alg = ?9 WHERE tenant_id = ?6 AND id = ?7",
        )
        .bind(&updated.name)
        .bind(&updated.redirect_uris_json)
        .bind(&updated.grant_types_json)
        .bind(&updated.scopes_json)
        .bind(updated.skip_consent)
        .bind(&tenant_text)
        .bind(client_id)
        .bind(&updated.post_logout_redirect_uris_json)
        .bind(&updated.id_token_signed_response_alg)
        .execute(&mut *tx)
        .await?;
        audit_tx(&mut tx, &tenant_text, &audit, &encode_ts(now())).await?;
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
        let tenant_text = tenant.0.to_string();
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(admin) = admin {
            require_administrator_tx(&mut tx, &tenant_text, admin, &audit).await?;
        }
        if admin.is_some() {
            refuse_built_in(client_id)?;
        }
        let current = client_in_tx(&mut tx, &tenant_text, client_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        if current.client_type != "confidential" {
            return Err(StoreError::Conflict(PUBLIC_CLIENT_HAS_NO_SECRET.to_owned()));
        }
        sqlx::query("UPDATE clients SET secret_hash = ?1 WHERE tenant_id = ?2 AND id = ?3")
            .bind(secret_hash.as_str())
            .bind(&tenant_text)
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        audit_tx(&mut tx, &tenant_text, &audit, &encode_ts(now())).await?;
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
        let tenant_text = tenant.0.to_string();
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        if let Some(admin) = admin {
            require_administrator_tx(&mut tx, &tenant_text, admin, &audit).await?;
        }
        if admin.is_some() {
            refuse_built_in(client_id)?;
        }
        client_in_tx(&mut tx, &tenant_text, client_id)
            .await?
            .ok_or(StoreError::NotFound)?;
        // The dependents go first, so the foreign keys to the client are never left dangling.
        sqlx::query("DELETE FROM auth_codes WHERE tenant_id = ?1 AND client_id = ?2")
            .bind(&tenant_text)
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM refresh_tokens WHERE tenant_id = ?1 AND client_id = ?2")
            .bind(&tenant_text)
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM clients WHERE tenant_id = ?1 AND id = ?2")
            .bind(&tenant_text)
            .bind(client_id)
            .execute(&mut *tx)
            .await?;
        audit_tx(&mut tx, &tenant_text, &audit, &encode_ts(now())).await?;
        tx.commit().await?;
        Ok(())
    }
}

/// The SQLite migrations, compiled in.
pub(super) fn migrator() -> sqlx::migrate::Migrator {
    sqlx::migrate!("migrations/sqlite")
}

/// Refuses a stored issuer that differs from `issuer`, before any migration. Only the `issuer` column is
/// read, because the migrations before 0017 do not have the epoch column. A database with no tenants table
/// has nothing stored, so it passes.
/// The file SQLite opened for the main database, read from the pool. It is empty for an in-memory database.
async fn database_file(pool: &SqlitePool) -> Result<String, StoreError> {
    let file = sqlx::query_scalar("SELECT file FROM pragma_database_list WHERE name = 'main'")
        .fetch_one(pool)
        .await?;
    Ok(file)
}

async fn refuse_other_issuer(pool: &SqlitePool, issuer: &str) -> Result<(), StoreError> {
    let has_tenants: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'tenants')",
    )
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

/// Whether the file needs the locked path. It skips the lock only when every row in the migrations
/// table is successful and matches a compiled-in migration by version and checksum, one row for
/// each. A dirty row, an unknown version or a checksum change falls through to the migrator, which
/// reports it as it did before. A missing table or a read error also takes the locked path.
async fn migrations_pending(pool: &SqlitePool, migrator: &sqlx::migrate::Migrator) -> bool {
    let Ok(rows) = sqlx::query_as::<_, (i64, Vec<u8>, bool)>(
        "SELECT version, checksum, success FROM _sqlx_migrations",
    )
    .fetch_all(pool)
    .await
    else {
        return true;
    };
    rows.len() != migrator.migrations.len()
        || rows.iter().any(|(_, _, success)| !success)
        || migrator.migrations.iter().any(|migration| {
            !rows.iter().any(|(version, checksum, _)| {
                *version == migration.version && checksum.as_slice() == migration.checksum.as_ref()
            })
        })
}

fn decode_err(err: impl std::error::Error + Send + Sync + 'static) -> sqlx::Error {
    sqlx::Error::Decode(Box::new(err))
}

/// The live count after one more charge. A count below the caller's cap grows by one, never past the
/// cap. A count already at or above the cap is kept as it is, so a caller with a lower cap never lowers
/// a count another caller built up. The stored count is therefore monotonic within a window.
fn next_live_count(stored: i64, cap: u32) -> u32 {
    let stored = u32::try_from(stored).unwrap_or(u32::MAX);
    if stored >= cap.max(1) {
        stored
    } else {
        stored + 1
    }
}

/// The window arithmetic for one charge, run while the caller holds the write lock.
async fn charge_locked(
    conn: &mut sqlx::SqliteConnection,
    tenant: &TenantId,
    bucket: &RateBucket,
    window: time::Duration,
    cap: u32,
    clock: &RateClock,
) -> Result<RateCharge, StoreError> {
    let row = sqlx::query(
        "SELECT window_end, count FROM rate_limits WHERE tenant_id = ?1 AND scope = ?2 AND bucket = ?3",
    )
    .bind(tenant.0.to_string())
    .bind(bucket.scope)
    .bind(&bucket.key)
    .fetch_optional(&mut *conn)
    .await?;
    let now = clock();
    let (window_end, count) = match row {
        Some(row) => {
            let stored_end = decode_ts(&row.try_get::<String, _>("window_end")?)?;
            let stored: i64 = row.try_get("count")?;
            if stored_end <= now {
                (now + window, 1)
            } else {
                (stored_end, next_live_count(stored, cap))
            }
        }
        None => (now + window, 1),
    };
    sqlx::query(
        "INSERT INTO rate_limits (tenant_id, scope, bucket, window_end, count) VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT (tenant_id, scope, bucket) DO UPDATE SET \
         window_end = excluded.window_end, count = excluded.count",
    )
    .bind(tenant.0.to_string())
    .bind(bucket.scope)
    .bind(&bucket.key)
    .bind(encode_ts(window_end))
    .bind(i64::from(count))
    .execute(&mut *conn)
    .await?;
    Ok(RateCharge { count, window_end })
}

pub(super) fn encode_ts(at: OffsetDateTime) -> String {
    at.to_offset(UtcOffset::UTC)
        .format(TIMESTAMP_FORMAT)
        .expect("a UTC timestamp always formats")
}

pub(super) fn decode_ts(text: &str) -> Result<OffsetDateTime, sqlx::Error> {
    OffsetDateTime::parse(text, &Rfc3339).map_err(decode_err)
}

fn decode_uuid(text: &str) -> Result<Uuid, sqlx::Error> {
    Uuid::parse_str(text).map_err(decode_err)
}

fn decode_count(count: i64) -> Result<u64, sqlx::Error> {
    u64::try_from(count).map_err(decode_err)
}

fn col_uuid(row: &SqliteRow, column: &str) -> Result<Uuid, sqlx::Error> {
    decode_uuid(&row.try_get::<String, _>(column)?)
}

fn col_ts(row: &SqliteRow, column: &str) -> Result<OffsetDateTime, sqlx::Error> {
    decode_ts(&row.try_get::<String, _>(column)?)
}

fn col_hash(row: &SqliteRow, column: &str) -> Result<SecretHash, sqlx::Error> {
    SecretHash::from_hex(&row.try_get::<String, _>(column)?).map_err(decode_err)
}

/// An optional UUID stored as text, such as a session's public ID on a grant. `NULL` reads as `None`.
fn col_opt_uuid(row: &SqliteRow, column: &str) -> Result<Option<Uuid>, sqlx::Error> {
    let text: Option<String> = row.try_get(column)?;
    text.map(|text| Uuid::parse_str(&text).map_err(decode_err))
        .transpose()
}

fn col_opt_ts(row: &SqliteRow, column: &str) -> Result<Option<OffsetDateTime>, sqlx::Error> {
    row.try_get::<Option<String>, _>(column)?
        .as_deref()
        .map(decode_ts)
        .transpose()
}

fn tenant_from_row(row: &SqliteRow) -> Result<TenantRow, sqlx::Error> {
    Ok(TenantRow {
        id: TenantId(col_uuid(row, "id")?),
        slug: row.try_get("slug")?,
        issuer: row.try_get("issuer")?,
        issuer_locked: row.try_get("issuer_locked")?,
        issuer_epoch: col_opt_uuid(row, "issuer_epoch")?,
        created_at: col_ts(row, "created_at")?,
    })
}

fn user_from_row(row: &SqliteRow) -> Result<UserRow, sqlx::Error> {
    Ok(UserRow {
        id: UserId(col_uuid(row, "id")?),
        tenant_id: TenantId(col_uuid(row, "tenant_id")?),
        username: row.try_get("username")?,
        email: row.try_get("email")?,
        email_verified: row.try_get("email_verified")?,
        display_name: row.try_get("display_name")?,
        created_at: col_ts(row, "created_at")?,
        enabled: row.try_get("enabled")?,
        access_generation: row.try_get("access_generation")?,
    })
}

fn client_from_row(row: &SqliteRow) -> Result<ClientRow, sqlx::Error> {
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

fn password_from_row(row: &SqliteRow) -> Result<super::PasswordTotpRow, sqlx::Error> {
    Ok(super::PasswordTotpRow {
        id: col_uuid(row, "id")?,
        password_hash: row.try_get("password_hash")?,
        sealed_totp_key: row.try_get("sealed_totp_key")?,
        last_totp_step: row.try_get("last_totp_step")?,
        created_at: col_ts(row, "created_at")?,
        last_used_at: col_opt_ts(row, "last_used_at")?,
    })
}

/// Reads the pair of a user-and-pair join, whose pair columns are aliased `pair_*`. A row with no pair
/// (a left join with no match) reads as `None`.
fn pair_from_joined_row(row: &SqliteRow) -> Result<Option<super::PasswordTotpRow>, sqlx::Error> {
    let Some(id) = row.try_get::<Option<String>, _>("pair_id")? else {
        return Ok(None);
    };
    Ok(Some(super::PasswordTotpRow {
        id: decode_uuid(&id)?,
        password_hash: row.try_get("pair_hash")?,
        sealed_totp_key: row.try_get("pair_sealed")?,
        last_totp_step: row.try_get("pair_step")?,
        created_at: col_ts(row, "pair_created")?,
        last_used_at: col_opt_ts(row, "pair_used")?,
    }))
}

fn passkey_from_row(row: &SqliteRow) -> Result<PasskeyRow, sqlx::Error> {
    Ok(PasskeyRow {
        id: col_uuid(row, "id")?,
        user_id: UserId(col_uuid(row, "user_id")?),
        credential_id: row.try_get("credential_id")?,
        passkey_json: row.try_get("passkey_json")?,
        name: row.try_get("name")?,
        created_at: col_ts(row, "created_at")?,
        last_used_at: col_opt_ts(row, "last_used_at")?,
    })
}

fn ceremony_from_row(row: &SqliteRow) -> Result<CeremonyRow, sqlx::Error> {
    let user_id = row
        .try_get::<Option<String>, _>("user_id")?
        .as_deref()
        .map(|text| decode_uuid(text).map(UserId))
        .transpose()?;
    Ok(CeremonyRow {
        id: col_uuid(row, "id")?,
        tenant_id: TenantId(col_uuid(row, "tenant_id")?),
        kind: row.try_get("kind")?,
        state_json: row.try_get("state_json")?,
        user_id,
        expires_at: col_ts(row, "expires_at")?,
    })
}

fn session_from_row(row: &SqliteRow) -> Result<SessionRow, sqlx::Error> {
    Ok(SessionRow {
        id_hash: col_hash(row, "id_hash")?,
        tenant_id: TenantId(col_uuid(row, "tenant_id")?),
        user_id: UserId(col_uuid(row, "user_id")?),
        created_at: col_ts(row, "created_at")?,
        expires_at: col_ts(row, "expires_at")?,
    })
}

fn auth_code_from_row(row: &SqliteRow) -> Result<AuthCodeRow, sqlx::Error> {
    Ok(AuthCodeRow {
        code_hash: col_hash(row, "code_hash")?,
        tenant_id: TenantId(col_uuid(row, "tenant_id")?),
        client_id: row.try_get("client_id")?,
        user_id: UserId(col_uuid(row, "user_id")?),
        redirect_uri: row.try_get("redirect_uri")?,
        scope: row.try_get("scope")?,
        nonce: row.try_get("nonce")?,
        code_challenge: row.try_get("code_challenge")?,
        auth_time: col_ts(row, "auth_time")?,
        expires_at: col_ts(row, "expires_at")?,
        used_at: col_opt_ts(row, "used_at")?,
        session_public_id: col_opt_uuid(row, "session_public_id")?,
    })
}

fn refresh_token_from_row(row: &SqliteRow) -> Result<RefreshTokenRow, sqlx::Error> {
    Ok(RefreshTokenRow {
        token_hash: col_hash(row, "token_hash")?,
        tenant_id: TenantId(col_uuid(row, "tenant_id")?),
        client_id: row.try_get("client_id")?,
        user_id: UserId(col_uuid(row, "user_id")?),
        family_id: row.try_get("family_id")?,
        scope: row.try_get("scope")?,
        auth_time: col_ts(row, "auth_time")?,
        expires_at: col_ts(row, "expires_at")?,
        revoked_at: col_opt_ts(row, "revoked_at")?,
        session_public_id: col_opt_uuid(row, "session_public_id")?,
    })
}

fn signing_key_from_row(row: &SqliteRow) -> Result<SigningKeyRow, sqlx::Error> {
    let created_at = col_ts(row, "created_at")?;
    Ok(SigningKeyRow {
        kid: row.try_get("kid")?,
        tenant_id: TenantId(col_uuid(row, "tenant_id")?),
        alg: row.try_get("alg")?,
        sealed_private_key: row.try_get("sealed_private_key")?,
        public_jwk_json: row.try_get("public_jwk_json")?,
        created_at,
        activate_at: col_opt_ts(row, "activate_at")?.unwrap_or(created_at),
        retired_at: col_opt_ts(row, "retired_at")?,
        sealed_public_jwk: row.try_get("sealed_public_jwk")?,
    })
}

/// Reads every key of the tenant in the order `signing_keys` uses, inside the caller's transaction, so a
/// rotation judges the rows it then changes.
async fn signing_keys_in_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    usable_after: Option<String>,
) -> Result<Vec<SigningKeyRow>, StoreError> {
    let rows = sqlx::query(
        "SELECT kid, tenant_id, alg, sealed_private_key, public_jwk_json, created_at, activate_at, retired_at, \
         sealed_public_jwk FROM signing_keys WHERE tenant_id = ?1 \
         AND (?2 IS NULL OR retired_at IS NULL OR retired_at > ?2) ORDER BY created_at, kid",
    )
    .bind(tenant)
    .bind(usable_after)
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows
        .iter()
        .map(signing_key_from_row)
        .collect::<Result<_, _>>()?)
}

/// Writes one key row inside the caller's transaction. A kid that is already used is refused.
async fn insert_signing_key_tx(
    conn: &mut SqliteConnection,
    key: &SigningKeyRow,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, \
         created_at, retired_at, activate_at, sealed_public_jwk) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .bind(&key.kid)
    .bind(key.tenant_id.0.to_string())
    .bind(&key.alg)
    .bind(&key.sealed_private_key)
    .bind(&key.public_jwk_json)
    .bind(encode_ts(key.created_at))
    .bind(key.retired_at.map(encode_ts))
    .bind(encode_ts(key.activate_at))
    .bind(&key.sealed_public_jwk)
    .execute(&mut *conn)
    .await
    .map_err(|err| unique_violation(err, KEY_ID_TAKEN))?;
    Ok(())
}

/// Erases the private bytes of one key of the tenant, inside the caller's transaction.
async fn erase_private_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    kid: &str,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE signing_keys SET sealed_private_key = ?1 WHERE tenant_id = ?2 AND kid = ?3",
    )
    .bind(Vec::<u8>::new())
    .bind(tenant)
    .bind(kid)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Spends the setup token if it is unused and unexpired. Returns whether the token is an
/// automatic startup token, or `None` when the token was not spendable.
async fn consume_setup_token_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    tenant: &str,
    token_hash: &SecretHash,
    at: &str,
) -> Result<Option<bool>, StoreError> {
    let automatic: Option<bool> = sqlx::query_scalar(
        "UPDATE setup_tokens SET used_at = ?1 WHERE tenant_id = ?2 AND token_hash = ?3 \
         AND used_at IS NULL AND expires_at > ?1 RETURNING automatic",
    )
    .bind(at)
    .bind(tenant)
    .bind(token_hash.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    Ok(automatic)
}

/// Locks the tenant's issuer, but only if it still equals `expected_issuer` and, for an automatic
/// token, is still unlocked. This conditional update serializes concurrent setup completions and
/// issuer checks. Returns `true` when this call locked the issuer.
async fn lock_issuer_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    tenant: &str,
    expected_issuer: &str,
    automatic: bool,
) -> Result<bool, StoreError> {
    let result = sqlx::query(
        "UPDATE tenants SET issuer_locked = 1 WHERE id = ?1 AND issuer = ?2 \
         AND (issuer_locked = 0 OR ?3 = 0)",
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
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    row: &UserRow,
) -> Result<(), StoreError> {
    let id = row.id.0.to_string();
    let tenant = row.tenant_id.0.to_string();
    let at = encode_ts(row.created_at);
    sqlx::query(
        "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES (?1, ?2, 'user', ?3)",
    )
    .bind(&id)
    .bind(&tenant)
    .bind(&at)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO users (id, tenant_id, username, email, email_verified, display_name, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )
    .bind(&id)
    .bind(&tenant)
    .bind(&row.username)
    .bind(row.email.as_deref())
    .bind(row.email_verified)
    .bind(row.display_name.as_deref())
    .bind(&at)
    .execute(&mut **tx)
    .await
    .map_err(|err| unique_violation(err, USERNAME_TAKEN))?;
    Ok(())
}

/// The page read, in the fixed column order [`audit_from_row`] decodes. Every value is a bound parameter. Only
/// fixed SQL text is pushed. Times use the stored text form, which sorts in time order. `prefix` is empty for
/// a read and `EXPLAIN QUERY PLAN ` for the index check.
pub(super) fn audit_page_select(
    prefix: &str,
    tenant: &TenantId,
    query: &AuditQuery,
) -> sqlx::QueryBuilder<sqlx::Sqlite> {
    let filter = query.filter();
    let mut select = sqlx::QueryBuilder::new(prefix);
    select
        .push("SELECT id, tenant_id, at, actor_principal_id, action, detail_json FROM audit_events WHERE tenant_id = ")
        .push_bind(tenant.0.to_string());
    if let Some(from) = query.lower_bound() {
        select.push(" AND at >= ").push_bind(encode_ts(from));
    }
    if let Some(to) = filter.to {
        select.push(" AND at < ").push_bind(encode_ts(to));
    }
    if let Some(action) = &filter.action {
        select.push(" AND action = ").push_bind(action.clone());
    }
    if let Some(actor) = &filter.actor {
        select
            .push(" AND actor_principal_id = ")
            .push_bind(actor.0.to_string());
    }
    if let Some(after) = query.after() {
        // The row-value comparison is the keyset position: it seeks the index past the cursor.
        select
            .push(" AND (at, id) > (")
            .push_bind(encode_ts(after.at()))
            .push(", ")
            .push_bind(after.id().to_string())
            .push(")");
    }
    // One row past the page proves another event exists; the page drops it.
    select
        .push(" ORDER BY at, id LIMIT ")
        .push_bind(i64::from(query.limit().get()) + 1);
    select
}

/// Reads an audit event row.
fn audit_from_row(row: &SqliteRow) -> Result<AuditRow, sqlx::Error> {
    let actor: Option<String> = row.try_get("actor_principal_id")?;
    let detail: String = row.try_get("detail_json")?;
    Ok(AuditRow {
        id: col_uuid(row, "id")?,
        tenant_id: TenantId(col_uuid(row, "tenant_id")?),
        at: col_ts(row, "at")?,
        actor: actor
            .as_deref()
            .map(|text| decode_uuid(text).map(UserId))
            .transpose()?,
        action: row.try_get("action")?,
        detail: serde_json::from_str(&detail).map_err(decode_err)?,
    })
}

/// Adds the user to the admin group, creating the group first if it does not exist.
async fn join_admin_group_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    tenant: &str,
    user: &str,
    group: &str,
) -> Result<(), StoreError> {
    let group_id: String = sqlx::query_scalar(
        "INSERT INTO groups (id, tenant_id, name) VALUES (?1, ?2, ?3) \
         ON CONFLICT (tenant_id, name) DO UPDATE SET name = excluded.name \
         RETURNING id",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant)
    .bind(group)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO group_members (group_id, principal_id, tenant_id) VALUES (?1, ?2, ?3) \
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
async fn insert_passkey_tx(
    tx: &mut SqliteConnection,
    tenant: &str,
    user: &str,
    passkey: &PasskeyRow,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO passkeys (id, tenant_id, user_id, credential_id, passkey_json, name, \
         created_at, last_used_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )
    .bind(passkey.id.to_string())
    .bind(tenant)
    .bind(user)
    .bind(&passkey.credential_id)
    .bind(&passkey.passkey_json)
    .bind(&passkey.name)
    .bind(encode_ts(passkey.created_at))
    .bind(passkey.last_used_at.map(encode_ts))
    .execute(&mut *tx)
    .await
    .map_err(|err| unique_violation(err, CREDENTIAL_REGISTERED))?;
    Ok(())
}

/// Appends the setup's audit event.
async fn setup_audit_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    tenant: &str,
    actor: &str,
    action: &str,
    detail: &serde_json::Value,
    at: &str,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant)
    .bind(at)
    .bind(actor)
    .bind(action)
    .bind(detail.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Inserts a refresh token inside a transaction.
/// `session` is the public ID of the session the token's family belongs to, set by the store from a locked
/// row and never supplied by a caller. `None` leaves the token unlinked.
async fn insert_refresh_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    token: &RefreshTokenRow,
    session: Option<&str>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, family_id, scope, \
         auth_time, expires_at, revoked_at, session_public_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(token.token_hash.as_str())
    .bind(token.tenant_id.0.to_string())
    .bind(&token.client_id)
    .bind(token.user_id.0.to_string())
    .bind(&token.family_id)
    .bind(&token.scope)
    .bind(encode_ts(token.auth_time))
    .bind(encode_ts(token.expires_at))
    .bind(token.revoked_at.map(encode_ts))
    .bind(session)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// A poll on a pending grant. A too-fast poll adds one step to the interval, cumulatively and capped. Either way the
/// next poll time is rewritten from the clock read under the lock, and the state does not change.
async fn pending_poll_tx(
    mut tx: sqlx::Transaction<'_, sqlx::Sqlite>,
    tenant: &str,
    device_code_hash: &SecretHash,
    row: &SqliteRow,
    at: OffsetDateTime,
) -> Result<DevicePoll, StoreError> {
    let interval = u32::try_from(row.try_get::<i64, _>("interval_secs")?).map_err(decode_err)?;
    let (outcome, interval) = if at < col_ts(row, "next_poll_at")? {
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
        "UPDATE device_grants SET interval_secs = ?1, next_poll_at = ?2 \
         WHERE tenant_id = ?3 AND device_code_hash = ?4 AND state = 'pending'",
    )
    .bind(i64::from(interval))
    .bind(encode_ts(at + Duration::seconds(i64::from(interval))))
    .bind(tenant)
    .bind(device_code_hash.as_str())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(outcome)
}

/// The one issue of an approved grant. Every check reads under the write lock held by `tx`. A refusal returns before
/// any write. The issue is one transaction: consume the grant, store the successor linked to the approving session,
/// and audit `token.issued`.
async fn issue_approved_tx(
    mut tx: sqlx::Transaction<'_, sqlx::Sqlite>,
    tenant: &TenantId,
    device_code_hash: &SecretHash,
    row: &SqliteRow,
    registered: &ClientRow,
    presented: Presented,
    at: OffsetDateTime,
) -> Result<DevicePoll, StoreError> {
    let tenant_text = tenant.0.to_string();
    match approval_tx(&mut tx, &tenant_text, row, registered, at).await? {
        Approval::Live => {}
        Approval::Refused => return Ok(DevicePoll::AccessDenied),
        Approval::ScopeChanged => return Ok(DevicePoll::InvalidScope),
    }
    // Without a proof nothing is spent, whatever the scope (reviewer §17). The caller peeks, builds its tokens and
    // successor, and polls again with the proof.
    let Some(expected) = presented.expected else {
        return Ok(DevicePoll::Retry);
    };
    // The proof must equal the approval snapshot in every field. A mismatch is a caller contract error: nothing
    // is written, and the grant stays approved.
    let snapshot = snapshot_of_row(row)?;
    if expected != snapshot {
        return Err(StoreError::Conflict(DEVICE_PROOF_MISMATCH.to_owned()));
    }
    let successor = presented.successor;
    let owner: String = row.try_get("approved_user_id")?;
    let session_public: String = row.try_get("approved_session_public_id")?;
    let auth_time = snapshot.auth_time;
    let granted = snapshot.scope.clone();
    // A successor is required exactly when the granted scope has offline_access, and it must be bound to this grant.
    // These are caller contract errors, not RFC answers, so they write nothing.
    let offline = granted
        .split_whitespace()
        .any(|scope| scope == "offline_access");
    let bound = match &successor {
        Some(token) => {
            offline
                && successor_binds(
                    token,
                    tenant,
                    &registered.id,
                    &owner,
                    &granted,
                    auth_time,
                    at,
                )
        }
        None => !offline,
    };
    if !bound {
        return Err(StoreError::Conflict(DEVICE_SUCCESSOR_MISMATCH.to_owned()));
    }
    let consumed = sqlx::query(
        "UPDATE device_grants SET state = 'consumed', consumed_at = ?1 \
         WHERE tenant_id = ?2 AND device_code_hash = ?3 AND state = 'approved'",
    )
    .bind(encode_ts(at))
    .bind(&tenant_text)
    .bind(device_code_hash.as_str())
    .execute(&mut *tx)
    .await?;
    if consumed.rows_affected() != 1 {
        return Err(StoreError::NotFound);
    }
    if let Some(token) = &successor {
        insert_refresh_tx(&mut tx, token, Some(session_public.as_str())).await?;
    }
    audit_tx(
        &mut tx,
        &tenant_text,
        &issued_audit_event(&snapshot.user_id, &registered.id),
        &encode_ts(at),
    )
    .await?;
    tx.commit().await?;
    Ok(DevicePoll::Issued(snapshot))
}

/// What a poll presents to its one issue: the proof from a peek, and the successor built from it.
struct Presented {
    expected: Option<DeviceIssue>,
    successor: Option<RefreshTokenRow>,
}

/// The device-grant row for a tenant and device-code hash, with its approval columns.
async fn grant_row_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    tenant: &str,
    device_code_hash: &SecretHash,
) -> Result<Option<SqliteRow>, sqlx::Error> {
    sqlx::query(
        "SELECT client_id, state, interval_secs, next_poll_at, expires_at, requested_scope, granted_scope, \
         approved_user_id, approved_session_public_id, approved_auth_time, approved_generation \
         FROM device_grants WHERE tenant_id = ?1 AND device_code_hash = ?2",
    )
    .bind(tenant)
    .bind(device_code_hash.as_str())
    .fetch_optional(&mut **tx)
    .await
}

/// The approval snapshot stored on an approved row: exactly what a peek hands out and a poll must present back.
fn snapshot_of_row(row: &SqliteRow) -> Result<DeviceIssue, StoreError> {
    let user: String = row.try_get("approved_user_id")?;
    let session: String = row.try_get("approved_session_public_id")?;
    Ok(DeviceIssue {
        user_id: UserId(decode_uuid(&user)?),
        session_public_id: decode_uuid(&session)?,
        auth_time: col_ts(row, "approved_auth_time")?,
        scope: row.try_get("granted_scope")?,
        generation: row.try_get("approved_generation")?,
    })
}

/// The live check on an approved row, shared by peek and poll so the two cannot drift. The session must be live for
/// the approving user at the approved generation and start time, and the recomputed scope must equal the snapshot
/// exactly (policy A3). Nothing is written.
async fn approval_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    tenant: &str,
    row: &SqliteRow,
    registered: &ClientRow,
    at: OffsetDateTime,
) -> Result<Approval, StoreError> {
    let owner: String = row.try_get("approved_user_id")?;
    let session_public: String = row.try_get("approved_session_public_id")?;
    let auth_time = col_ts(row, "approved_auth_time")?;
    let generation: i64 = row.try_get("approved_generation")?;
    let granted: String = row.try_get("granted_scope")?;
    let requested: String = row.try_get("requested_scope")?;
    if !approval_is_live_tx(
        tx,
        tenant,
        &session_public,
        &owner,
        generation,
        auth_time,
        at,
    )
    .await?
    {
        return Ok(Approval::Refused);
    }
    let admin = requests_admin(&requested) && is_admin_member_tx(tx, tenant, &owner).await?;
    let allowed = json_list(&registered.scopes_json).unwrap_or_default();
    if granted_scopes(&allowed, &requested, admin).join(" ") != granted {
        return Ok(Approval::ScopeChanged);
    }
    Ok(Approval::Live)
}

/// Whether the approving session is still live for the approving user, at the generation the approval recorded and
/// with the start time the approval stored: unrevoked, unexpired, enabled, and begun by `at` (the canonical
/// `session_identity_tx` rule, so a backwards clock step cannot make a session that has not begun approve anything).
async fn approval_is_live_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    tenant: &str,
    session_public: &str,
    owner: &str,
    generation: i64,
    auth_time: OffsetDateTime,
    at: OffsetDateTime,
) -> Result<bool, StoreError> {
    let Some(session) = sqlx::query(
        "SELECT s.created_at, s.expires_at, s.revoked_at, u.enabled, u.access_generation \
         FROM sessions s JOIN users u ON u.tenant_id = s.tenant_id AND u.id = s.user_id \
         WHERE s.tenant_id = ?1 AND s.public_id = ?2 AND s.user_id = ?3",
    )
    .bind(tenant)
    .bind(session_public)
    .bind(owner)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(false);
    };
    let enabled: bool = session.try_get("enabled")?;
    let user_generation: i64 = session.try_get("access_generation")?;
    let begun = col_ts(&session, "created_at")?;
    Ok(enabled
        && user_generation == generation
        && col_opt_ts(&session, "revoked_at")?.is_none()
        && col_ts(&session, "expires_at")? > at
        && begun <= at
        && begun == auth_time)
}

/// Handles a replay inside the caller's write transaction. If the token `token_hash` was rotated
/// away, was issued to `client_id`, and has not expired, every current token of its family that
/// belongs to the same tenant, client and user is revoked, and a `token.reuse_detected` event is
/// appended. Returns whether that happened. Any other token changes nothing.
///
/// The family's scope is part of the predicate, so a family name that appears under another client,
/// user or tenant is never touched. An empty family name revokes nothing.
async fn revoke_replayed_family_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    tenant: &str,
    token_hash: &SecretHash,
    client_id: &str,
    at: OffsetDateTime,
) -> Result<bool, StoreError> {
    let row = sqlx::query(
        "SELECT family_id, user_id, client_id, rotated_at, expires_at FROM refresh_tokens \
         WHERE tenant_id = ?1 AND token_hash = ?2",
    )
    .bind(tenant)
    .bind(token_hash.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(false);
    };
    let family: String = row.try_get("family_id")?;
    let user: String = row.try_get("user_id")?;
    let owner: String = row.try_get("client_id")?;
    let rotated: Option<String> = row.try_get("rotated_at")?;
    let expires_at = col_ts(&row, "expires_at")?;
    if owner != client_id || rotated.is_none() || family.is_empty() || expires_at <= at {
        return Ok(false);
    }
    // A disabled user's families were ended by the disable, so a replay for that user revokes nothing
    // and writes no event.
    if enabled_tx(tx, tenant, &user).await? != Some(true) {
        return Ok(false);
    }
    let at_text = encode_ts(at);
    let revoked = sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = ?1 WHERE tenant_id = ?2 AND client_id = ?3 \
         AND user_id = ?4 AND family_id = ?5 AND revoked_at IS NULL",
    )
    .bind(&at_text)
    .bind(tenant)
    .bind(client_id)
    .bind(&user)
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
        &user,
        client_id,
        &super::grant_ref(&family),
        &encode_ts(at + ACCESS_TOKEN_TTL),
        &at_text,
    )
    .await?;
    let audit = AuditEvent {
        actor: Some(UserId(decode_uuid(&user)?)),
        action: "token.reuse_detected".to_owned(),
        detail: serde_json::json!({ "client_id": client_id, "revoked": revoked }),
    };
    audit_tx(tx, tenant, &audit, &at_text).await?;
    Ok(true)
}

/// Ends the refresh family of `token_hash` inside the caller's write transaction, for an RFC 7009 revocation.
/// The token must belong to `client`, be unexpired, and be current or rotated away; a token ended some other way
/// is already dead. The client's current credential is then checked under the lock, so a stale credential is
/// refused with nothing changed. Every live row of the family is ended and the grant tombstone is written.
/// Returns [`Revocation::Revoked`] only when a row ended or a new tombstone was recorded, and audits that case.
async fn revoke_family_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    tenant: &str,
    client: ClientCredentialCheck<'_>,
    token_hash: &SecretHash,
    at: OffsetDateTime,
) -> Result<Revocation, StoreError> {
    let row = sqlx::query(
        "SELECT family_id, user_id, client_id, rotated_at, revoked_at, expires_at FROM refresh_tokens \
         WHERE tenant_id = ?1 AND token_hash = ?2",
    )
    .bind(tenant)
    .bind(token_hash.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(Revocation::Unchanged);
    };
    let family: String = row.try_get("family_id")?;
    let user: String = row.try_get("user_id")?;
    let owner: String = row.try_get("client_id")?;
    let rotated: Option<String> = row.try_get("rotated_at")?;
    let revoked: Option<String> = row.try_get("revoked_at")?;
    let expires_at = col_ts(&row, "expires_at")?;
    // A token of another client is unchanged, and reveals nothing about the owner's credential.
    if owner != client.client_id {
        return Ok(Revocation::Unchanged);
    }
    // The owning client's current credential is rechecked before the token's state is judged, so a stale
    // credential is refused whether the token is live, expired or already ended. A client row that is absent
    // was deleted after the HTTP layer authenticated it: it has no credential left to refuse, so it is unchanged.
    match client_in_tx(tx, tenant, client.client_id).await? {
        None => return Ok(Revocation::Unchanged),
        Some(registered) if !admits_credential(&registered, client) => {
            return Ok(Revocation::ClientRefused);
        }
        Some(_) => {}
    }
    // Ended by something other than rotation (a revocation or a disable): nothing is left to end.
    let ended_otherwise = revoked.is_some() && rotated.is_none();
    if family.is_empty() || expires_at <= at || ended_otherwise {
        return Ok(Revocation::Unchanged);
    }
    let at_text = encode_ts(at);
    let ended = sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = ?1 WHERE tenant_id = ?2 AND client_id = ?3 \
         AND user_id = ?4 AND family_id = ?5 AND revoked_at IS NULL",
    )
    .bind(&at_text)
    .bind(tenant)
    .bind(client.client_id)
    .bind(&user)
    .bind(&family)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    let tombstoned = insert_grant_revocation_tx(
        tx,
        tenant,
        &user,
        client.client_id,
        &super::grant_ref(&family),
        &encode_ts(at + ACCESS_TOKEN_TTL),
        &at_text,
    )
    .await?;
    if ended == 0 && !tombstoned {
        return Ok(Revocation::Unchanged);
    }
    let audit = AuditEvent {
        actor: Some(UserId(decode_uuid(&user)?)),
        action: "token.family_revoked".to_owned(),
        detail: serde_json::json!({
            "client_id": client.client_id,
            "user_id": user,
            "rows_ended": ended,
        }),
    };
    audit_tx(tx, tenant, &audit, &at_text).await?;
    Ok(Revocation::Revoked)
}

/// Reads one client inside the caller's write transaction, so the row cannot change until it commits.
async fn client_in_tx(
    tx: &mut SqliteConnection,
    tenant: &str,
    client_id: &str,
) -> Result<Option<ClientRow>, StoreError> {
    let row = sqlx::query(
        "SELECT id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, \
         scopes_json, skip_consent, post_logout_redirect_uris_json, target_client_id, id_token_signed_response_alg FROM clients WHERE tenant_id = ?1 AND id = ?2",
    )
    .bind(tenant)
    .bind(client_id)
    .fetch_optional(&mut *tx)
    .await?;
    Ok(row.as_ref().map(client_from_row).transpose()?)
}

/// Appends an audit event inside a transaction.
pub(super) async fn audit_tx(
    tx: &mut SqliteConnection,
    tenant: &str,
    audit: &AuditEvent,
    at: &str,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(tenant)
    .bind(at)
    .bind(audit.actor.as_ref().map(|user| user.0.to_string()))
    .bind(&audit.action)
    .bind(audit.detail.to_string())
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// Writes an enrollment link inside the caller's write transaction. Only the hash of its token is
/// stored.
async fn insert_enrollment_tx(
    tx: &mut SqliteConnection,
    tenant: &str,
    user: &UserId,
    enrollment: &super::NewEnrollment,
    created: &str,
    purpose: &str,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO enrollment_tokens (token_hash, tenant_id, user_id, created_at, expires_at, \
         used_at, revoked_at, purpose) VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL, ?6)",
    )
    .bind(enrollment.token_hash.as_str())
    .bind(tenant)
    .bind(user.0.to_string())
    .bind(created)
    .bind(encode_ts(enrollment.expires_at))
    .bind(purpose)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// Reissues a link under the write lock: refuses an unknown or already-enrolled user before any
/// write, then revokes the user's earlier unspent links and stores the new one.
async fn issue_enrollment_locked(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &UserId,
    enrollment: &super::NewEnrollment,
    audit: &AuditEvent,
) -> Result<super::EnrollmentIssue, StoreError> {
    let user_text = user.0.to_string();
    match enabled_tx(conn, tenant, &user_text).await? {
        None => return Ok(super::EnrollmentIssue::NoSuchUser),
        Some(false) => return Ok(super::EnrollmentIssue::Disabled),
        Some(true) => {}
    }
    let enrolled: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_factors WHERE tenant_id = ?1 AND user_id = ?2)",
    )
    .bind(tenant)
    .bind(&user_text)
    .fetch_one(&mut *conn)
    .await?;
    if enrolled {
        return Ok(super::EnrollmentIssue::AlreadyEnrolled);
    }
    // Read after the lock, so the time stamps reflect any wait.
    let at = encode_ts(now());
    sqlx::query(
        "UPDATE enrollment_tokens SET revoked_at = ?1 WHERE tenant_id = ?2 AND user_id = ?3 \
         AND purpose = 'enroll' AND used_at IS NULL AND revoked_at IS NULL",
    )
    .bind(&at)
    .bind(tenant)
    .bind(&user_text)
    .execute(&mut *conn)
    .await?;
    insert_enrollment_tx(conn, tenant, user, enrollment, &at, "enroll").await?;
    audit_tx(conn, tenant, audit, &at).await?;
    Ok(super::EnrollmentIssue::Issued)
}

/// Spends a link and stores the passkey under the write lock. A link that is spent, revoked,
/// expired (checked after the wait), or for another user matches nothing and writes nothing. A user
/// who already has a passkey is refused before the link is touched.
async fn complete_enrollment_locked(
    conn: &mut SqliteConnection,
    tenant: &str,
    token_hash: &SecretHash,
    completion: &super::EnrollmentCompletion,
) -> Result<Option<UserRow>, StoreError> {
    let user_text = completion.credential.user_id().0.to_string();
    // A disabled user's link is not spent, so it stays unused and the disable's revocation governs it.
    if enabled_tx(conn, tenant, &user_text).await? != Some(true) {
        return Ok(None);
    }
    let enrolled: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_factors WHERE tenant_id = ?1 AND user_id = ?2)",
    )
    .bind(tenant)
    .bind(&user_text)
    .fetch_one(&mut *conn)
    .await?;
    if enrolled {
        return Ok(None);
    }
    let at = encode_ts(now());
    if let super::NewCredential::Password(pair) = &completion.credential {
        // The setup ceremony is spent in this transaction, with the link, or nothing is written.
        if pair.ceremony_kind != super::ENROLL_PASSWORD_KIND
            || !delete_setup_ceremony_tx(conn, tenant, pair, &at).await?
        {
            return Ok(None);
        }
    }
    let spent = sqlx::query(
        "UPDATE enrollment_tokens SET used_at = ?1 WHERE tenant_id = ?2 AND token_hash = ?3 \
         AND user_id = ?4 AND purpose = 'enroll' AND used_at IS NULL AND revoked_at IS NULL \
         AND expires_at > ?1",
    )
    .bind(&at)
    .bind(tenant)
    .bind(token_hash.as_str())
    .bind(&user_text)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if spent != 1 {
        return Ok(None);
    }
    let row = sqlx::query(
        "SELECT id, tenant_id, username, email, email_verified, display_name, created_at, enabled, access_generation \
         FROM users WHERE tenant_id = ?1 AND id = ?2",
    )
    .bind(tenant)
    .bind(&user_text)
    .fetch_one(&mut *conn)
    .await?;
    let user = user_from_row(&row)?;
    insert_credential_tx(conn, tenant, &completion.credential).await?;
    audit_tx(conn, tenant, &completion.audit, &at).await?;
    Ok(Some(user))
}

/// Deletes every passkey and the password pair of the user, and every setup ceremony bound to the user, for a
/// reset. Returns the passkeys deleted and whether a pair was deleted.
async fn clear_factors_for_reset_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
) -> Result<(u64, bool), StoreError> {
    let superseded_passkeys =
        sqlx::query("DELETE FROM passkeys WHERE tenant_id = ?1 AND user_id = ?2")
            .bind(tenant)
            .bind(user)
            .execute(&mut *conn)
            .await?
            .rows_affected();
    let superseded_password =
        sqlx::query("DELETE FROM password_credentials WHERE tenant_id = ?1 AND user_id = ?2")
            .bind(tenant)
            .bind(user)
            .execute(&mut *conn)
            .await?
            .rows_affected()
            > 0;
    // Every setup ceremony bound to the user ends with the reset, so none can finish after it.
    sqlx::query("DELETE FROM webauthn_ceremonies WHERE tenant_id = ?1 AND user_id = ?2")
        .bind(tenant)
        .bind(user)
        .execute(&mut *conn)
        .await?;
    Ok((superseded_passkeys, superseded_password))
}

/// Stores a password and TOTP pair. The caller has already spent its setup ceremony in the same transaction.
async fn insert_password_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    pair: &super::NewPasswordTotp,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO password_credentials (id, tenant_id, user_id, password_hash, sealed_totp_key, \
         last_totp_step, created_at, last_used_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
    )
    .bind(pair.id.to_string())
    .bind(tenant)
    .bind(pair.user_id.0.to_string())
    .bind(&pair.password_hash)
    .bind(pair.sealed_totp_key.as_slice())
    .bind(pair.used_step)
    .bind(encode_ts(pair.created_at))
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Stores the credential a completed enrollment or reset adds.
async fn insert_credential_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    credential: &super::NewCredential,
) -> Result<(), StoreError> {
    match credential {
        super::NewCredential::Passkey(passkey) => {
            insert_passkey_tx(conn, tenant, &passkey.user_id.0.to_string(), passkey).await
        }
        super::NewCredential::Password(pair) => insert_password_tx(conn, tenant, pair).await,
    }
}

/// Deletes the setup ceremony that `pair` names, if it is live at `at`, of the pair's kind, and bound to the
/// pair's user. Returns whether exactly one row went. The caller holds the user's write lock and commits
/// only if this succeeds, so the ceremony and the write it allows stand or fall together.
async fn delete_setup_ceremony_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    pair: &super::NewPasswordTotp,
    at: &str,
) -> Result<bool, StoreError> {
    let deleted = sqlx::query(
        "DELETE FROM webauthn_ceremonies WHERE tenant_id = ?1 AND id = ?2 AND kind = ?3 \
         AND user_id = ?4 AND expires_at > ?5",
    )
    .bind(tenant)
    .bind(pair.id.to_string())
    .bind(pair.ceremony_kind)
    .bind(pair.user_id.0.to_string())
    .bind(at)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    Ok(deleted == 1)
}

/// Sets the session user's password and TOTP pair under the write lock, if the session is recent and the
/// setup ceremony is live. See [`Store::set_password_recent`](super::Store::set_password_recent).
async fn set_password_recent_locked(
    conn: &mut SqliteConnection,
    tenant: &str,
    session: &super::RecentSession<'_>,
    pair: &super::NewPasswordTotp,
    audit: &AuditEvent,
) -> Result<super::AccountChange, StoreError> {
    let user_text = session.user.0.to_string();
    if pair.user_id != *session.user {
        return Ok(super::AccountChange::ReauthRequired);
    }
    let at = now();
    if !session_valid_tx(
        conn,
        tenant,
        session.id_hash,
        &user_text,
        at,
        Some(session.max_age),
    )
    .await?
    {
        return Ok(super::AccountChange::ReauthRequired);
    }
    let at_text = encode_ts(at);
    if pair.ceremony_kind != super::ACCOUNT_PASSWORD_KIND
        || !delete_setup_ceremony_tx(conn, tenant, pair, &at_text).await?
    {
        return Ok(super::AccountChange::CeremonyGone);
    }
    let replaced =
        sqlx::query("DELETE FROM password_credentials WHERE tenant_id = ?1 AND user_id = ?2")
            .bind(tenant)
            .bind(&user_text)
            .execute(&mut *conn)
            .await?
            .rows_affected()
            > 0;
    insert_password_tx(conn, tenant, pair).await?;
    let audit = super::password_set_audit(audit, replaced);
    audit_tx(conn, tenant, &audit, &at_text).await?;
    Ok(super::AccountChange::Applied)
}

/// Deletes the session user's password and TOTP pair under the write lock, if the session is recent and
/// the pair is not the user's last usable factor. See
/// [`Store::remove_password_recent`](super::Store::remove_password_recent).
async fn remove_password_recent_locked(
    conn: &mut SqliteConnection,
    tenant: &str,
    session: &super::RecentSession<'_>,
    expected: Uuid,
    audit: &AuditEvent,
) -> Result<super::FactorRemoval, StoreError> {
    let user_text = session.user.0.to_string();
    let at = now();
    if !session_valid_tx(
        conn,
        tenant,
        session.id_hash,
        &user_text,
        at,
        Some(session.max_age),
    )
    .await?
    {
        return Ok(super::FactorRemoval::ReauthRequired);
    }
    let expected_text = expected.to_string();
    let has_pair: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM password_credentials \
         WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3)",
    )
    .bind(tenant)
    .bind(&user_text)
    .bind(&expected_text)
    .fetch_one(&mut *conn)
    .await?;
    if !has_pair {
        return Ok(super::FactorRemoval::NotFound);
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_factors WHERE tenant_id = ?1 AND user_id = ?2",
    )
    .bind(tenant)
    .bind(&user_text)
    .fetch_one(&mut *conn)
    .await?;
    if count <= 1 {
        return Ok(super::FactorRemoval::LastFactor);
    }
    sqlx::query(
        "DELETE FROM password_credentials WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3",
    )
    .bind(tenant)
    .bind(&user_text)
    .bind(&expected_text)
    .execute(&mut *conn)
    .await?;
    audit_tx(conn, tenant, audit, &encode_ts(at)).await?;
    Ok(super::FactorRemoval::Removed)
}

/// Starts a session for a password and code sign-in under the write lock. The checks are those of
/// [`Store::create_session_with_password`](super::Store::create_session_with_password).
async fn create_session_with_password_locked(
    conn: &mut SqliteConnection,
    session: &SessionRow,
    verified: &super::VerifiedPassword,
    audit: &AuditEvent,
    clock: &super::RateClock,
) -> Result<super::PasswordSession, StoreError> {
    let tenant = session.tenant_id.0.to_string();
    let user = session.user_id.0.to_string();
    if enabled_tx(conn, &tenant, &user).await? != Some(true) {
        return Ok(super::PasswordSession::Rejected);
    }
    let at = now();
    if session.expires_at <= at {
        return Ok(super::PasswordSession::Rejected);
    }
    let last: Option<i64> = sqlx::query_scalar(
        "SELECT last_totp_step FROM password_credentials \
         WHERE tenant_id = ?1 AND user_id = ?2 AND id = ?3",
    )
    .bind(&tenant)
    .bind(&user)
    .bind(verified.id.to_string())
    .fetch_optional(&mut *conn)
    .await?;
    let Some(last) = last else {
        return Ok(super::PasswordSession::Rejected);
    };
    // The step window is judged against the clock as the write lock is held.
    let current = clock().unix_timestamp().div_euclid(super::TOTP_STEP_SECS);
    if verified.step < 0 || verified.step < current - 1 || verified.step > current + 1 {
        return Ok(super::PasswordSession::Rejected);
    }
    if verified.step <= last {
        return Ok(super::PasswordSession::Replayed);
    }
    sqlx::query(
        "UPDATE password_credentials SET last_totp_step = ?1, last_used_at = ?2 \
         WHERE tenant_id = ?3 AND user_id = ?4 AND id = ?5",
    )
    .bind(verified.step)
    .bind(encode_ts(at))
    .bind(&tenant)
    .bind(&user)
    .bind(verified.id.to_string())
    .execute(&mut *conn)
    .await?;
    insert_session_tx(conn, session).await?;
    audit_tx(conn, &tenant, audit, &encode_ts(session.created_at)).await?;
    Ok(super::PasswordSession::Started)
}

/// Whether `id_hash` is a session of `user` in the tenant, unexpired at `at`, and, when `max_age` is
/// given, begun no more than `max_age` before `at`. The user must be enabled, so a session row left by a
/// racing request is still refused for a disabled account. Called only under the user's write lock.
async fn session_valid_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    id_hash: &SecretHash,
    user: &str,
    at: OffsetDateTime,
    max_age: Option<time::Duration>,
) -> Result<bool, StoreError> {
    Ok(
        session_public_id_tx(conn, tenant, id_hash, user, at, max_age)
            .await?
            .is_some(),
    )
}

/// The public ID of the session `id_hash` when that session is live for `user` at `at`: explicitly not
/// revoked, unexpired, begun no later than `at`, and held by an enabled user. Returns `None` otherwise.
/// Called under the user's write lock.
async fn session_public_id_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    id_hash: &SecretHash,
    user: &str,
    at: OffsetDateTime,
    max_age: Option<time::Duration>,
) -> Result<Option<Uuid>, StoreError> {
    Ok(
        session_identity_tx(conn, tenant, id_hash, user, at, max_age)
            .await?
            .map(|(public_id, _)| public_id),
    )
}

/// The public ID and `created_at` (the session's `auth_time`) of the session `id_hash` when it is live for
/// `user` at `at`. It applies exactly the predicates of [`session_public_id_tx`], in the same single query.
/// Called under the user's write lock.
async fn session_identity_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    id_hash: &SecretHash,
    user: &str,
    at: OffsetDateTime,
    max_age: Option<time::Duration>,
) -> Result<Option<(Uuid, OffsetDateTime)>, StoreError> {
    let row = sqlx::query(
        "SELECT s.public_id, s.user_id, s.created_at, s.expires_at, s.revoked_at, u.enabled \
         FROM sessions s JOIN users u ON u.tenant_id = s.tenant_id AND u.id = s.user_id \
         WHERE s.tenant_id = ?1 AND s.id_hash = ?2",
    )
    .bind(tenant)
    .bind(id_hash.as_str())
    .fetch_optional(&mut *conn)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let owner: String = row.try_get("user_id")?;
    let enabled: bool = row.try_get("enabled")?;
    let begun = col_ts(&row, "created_at")?;
    let expires = col_ts(&row, "expires_at")?;
    let revoked = col_opt_ts(&row, "revoked_at")?;
    let fresh = max_age.is_none_or(|age| at - begun <= age);
    let live =
        enabled && owner == user && revoked.is_none() && expires > at && begun <= at && fresh;
    if !live {
        return Ok(None);
    }
    Ok(Some((col_uuid(&row, "public_id")?, begun)))
}

/// Whether `user` is a member of `hatid-admins` in the tenant, read inside the caller's write transaction. It
/// is the same membership rule as [`Store::is_member`], and it reads through `conn`, never the pool.
async fn is_admin_member_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
) -> Result<bool, StoreError> {
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM group_members gm JOIN groups g ON g.id = gm.group_id \
         WHERE g.tenant_id = ?1 AND g.name = ?2 AND gm.principal_id = ?3)",
    )
    .bind(tenant)
    .bind(ADMINS_GROUP)
    .bind(user)
    .fetch_one(&mut *conn)
    .await?;
    Ok(member)
}

/// The scope a consent request is granted under the caller's lock: the requested scope the client allows, with
/// `hatid:admin` only for a current `hatid-admins` member. Empty when nothing is granted. A registration whose
/// scope list cannot be parsed allows nothing, so the grant is empty: creation and approval then refuse it as a
/// local `CONSENT_CHANGED` conflict, never as a stale or widened grant.
async fn consent_granted_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
    client: &ClientRow,
    requested: &str,
) -> Result<Vec<String>, StoreError> {
    let admin = requests_admin(requested) && is_admin_member_tx(conn, tenant, user).await?;
    let allowed = json_list(&client.scopes_json).unwrap_or_default();
    Ok(granted_scopes(&allowed, requested, admin))
}

/// The pending consent ceremony `id` of the tenant, read inside the caller's write transaction. Only a row of
/// the consent kind is returned, so no other ceremony can be decided as a consent.
async fn consent_ceremony_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    id: Uuid,
) -> Result<Option<CeremonyRow>, StoreError> {
    let row = sqlx::query(
        "SELECT id, tenant_id, kind, state_json, user_id, expires_at FROM webauthn_ceremonies \
         WHERE tenant_id = ?1 AND id = ?2 AND kind = ?3",
    )
    .bind(tenant)
    .bind(id.to_string())
    .bind(CONSENT_KIND)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(row.as_ref().map(ceremony_from_row).transpose()?)
}

/// Deletes the pending consent request `id` inside the caller's write transaction. Called only on a decision that
/// is going to commit, so a refused decision leaves the request pending.
async fn consume_consent_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    id: Uuid,
) -> Result<(), StoreError> {
    sqlx::query("DELETE FROM webauthn_ceremonies WHERE tenant_id = ?1 AND id = ?2 AND kind = ?3")
        .bind(tenant)
        .bind(id.to_string())
        .bind(CONSENT_KIND)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Inserts a session inside the caller's write transaction under a fresh random public ID, and returns that
/// ID. The store generates the ID, so a session always has one and no caller chooses it.
async fn insert_session_tx(
    conn: &mut SqliteConnection,
    session: &SessionRow,
) -> Result<Uuid, StoreError> {
    let public_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at, public_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(session.id_hash.as_str())
    .bind(session.tenant_id.0.to_string())
    .bind(session.user_id.0.to_string())
    .bind(encode_ts(session.created_at))
    .bind(encode_ts(session.expires_at))
    .bind(public_id.to_string())
    .execute(&mut *conn)
    .await?;
    Ok(public_id)
}

/// Checks who acts on a user's sessions, under the caller's write lock, before anything is read or written.
/// A self actor must hold a live session of `user` (see [`session_public_id_tx`]), and `Ok(false)` otherwise.
/// An administrator is revalidated under the same lock: a stale one is [`StoreError::Forbidden`]. For either
/// kind, an audit event whose actor is not the acting principal is [`StoreError::Forbidden`].
async fn session_actor_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
    actor: super::SessionActor<'_>,
    audit: &AuditEvent,
    at: OffsetDateTime,
) -> Result<bool, StoreError> {
    match actor {
        super::SessionActor::SelfSession { current } => {
            if audit.actor.as_ref().map(|id| id.0.to_string()).as_deref() != Some(user) {
                return Err(StoreError::Forbidden);
            }
            let live: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM sessions s \
                 JOIN users u ON u.tenant_id = s.tenant_id AND u.id = s.user_id \
                 WHERE s.tenant_id = ?1 AND s.id_hash = ?2 AND s.user_id = ?3 \
                 AND s.revoked_at IS NULL AND s.created_at <= ?4 AND s.expires_at > ?4 AND u.enabled = 1)",
            )
            .bind(tenant)
            .bind(current.as_str())
            .bind(user)
            .bind(encode_ts(at))
            .fetch_one(&mut *conn)
            .await?;
            Ok(live)
        }
        super::SessionActor::Admin(authority) => {
            require_administrator_tx(conn, tenant, authority, audit).await?;
            Ok(true)
        }
    }
}

/// Writes an authorization code row inside a transaction. `session` is the public ID of the session the code
/// was issued for, set by the store; `None` leaves the code unlinked.
async fn insert_auth_code_tx(
    conn: &mut SqliteConnection,
    code: &AuthCodeRow,
    session: Option<Uuid>,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, \
         nonce, code_challenge, auth_time, expires_at, used_at, session_public_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )
    .bind(code.code_hash.as_str())
    .bind(code.tenant_id.0.to_string())
    .bind(&code.client_id)
    .bind(code.user_id.0.to_string())
    .bind(&code.redirect_uri)
    .bind(&code.scope)
    .bind(&code.nonce)
    .bind(&code.code_challenge)
    .bind(encode_ts(code.auth_time))
    .bind(encode_ts(code.expires_at))
    .bind(code.used_at.map(encode_ts))
    .bind(session.map(|id| id.to_string()))
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Issues a reset link under the write lock. A user with no passkey is refused: they enroll instead.
async fn issue_reset_locked(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &UserId,
    reset: &super::NewEnrollment,
    audit: &AuditEvent,
) -> Result<super::ResetIssue, StoreError> {
    let user_text = user.0.to_string();
    match enabled_tx(conn, tenant, &user_text).await? {
        None => return Ok(super::ResetIssue::NoSuchUser),
        Some(false) => return Ok(super::ResetIssue::Disabled),
        Some(true) => {}
    }
    let enrolled: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_factors WHERE tenant_id = ?1 AND user_id = ?2)",
    )
    .bind(tenant)
    .bind(&user_text)
    .fetch_one(&mut *conn)
    .await?;
    if !enrolled {
        return Ok(super::ResetIssue::NotEnrolled);
    }
    // Read after the lock, so the time stamps reflect any wait.
    let at = encode_ts(now());
    sqlx::query(
        "UPDATE enrollment_tokens SET revoked_at = ?1 WHERE tenant_id = ?2 AND user_id = ?3 \
         AND purpose = 'reset' AND used_at IS NULL AND revoked_at IS NULL",
    )
    .bind(&at)
    .bind(tenant)
    .bind(&user_text)
    .execute(&mut *conn)
    .await?;
    insert_enrollment_tx(conn, tenant, user, reset, &at, "reset").await?;
    audit_tx(conn, tenant, audit, &at).await?;
    Ok(super::ResetIssue::Issued)
}

/// Spends a reset link and replaces the user's credentials under the write lock. See
/// [`Store::complete_reset`](super::Store::complete_reset) for the full contract.
async fn complete_reset_locked(
    conn: &mut SqliteConnection,
    tenant: &str,
    token_hash: &SecretHash,
    completion: &super::ResetCompletion,
) -> Result<Option<super::ResetOutcome>, StoreError> {
    let user_text = completion.credential.user_id().0.to_string();
    if enabled_tx(conn, tenant, &user_text).await? != Some(true) {
        return Ok(None);
    }
    let enrolled: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_factors WHERE tenant_id = ?1 AND user_id = ?2)",
    )
    .bind(tenant)
    .bind(&user_text)
    .fetch_one(&mut *conn)
    .await?;
    if !enrolled {
        return Ok(None);
    }
    let at = encode_ts(now());
    if let super::NewCredential::Password(pair) = &completion.credential {
        // The setup ceremony is spent in this transaction, with the link, or nothing is written.
        if pair.ceremony_kind != super::RESET_PASSWORD_KIND
            || !delete_setup_ceremony_tx(conn, tenant, pair, &at).await?
        {
            return Ok(None);
        }
    }
    let spent = sqlx::query(
        "UPDATE enrollment_tokens SET used_at = ?1 WHERE tenant_id = ?2 AND token_hash = ?3 \
         AND user_id = ?4 AND purpose = 'reset' AND used_at IS NULL AND revoked_at IS NULL \
         AND expires_at > ?1",
    )
    .bind(&at)
    .bind(tenant)
    .bind(token_hash.as_str())
    .bind(&user_text)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if spent != 1 {
        return Ok(None);
    }
    let (superseded_passkeys, superseded_password) =
        clear_factors_for_reset_tx(conn, tenant, &user_text).await?;
    // Sessions are tombstoned, not deleted: a grant linked to a session keeps a valid reference to it.
    let revoked_sessions = sqlx::query(
        "UPDATE sessions SET revoked_at = ?1 WHERE tenant_id = ?2 AND user_id = ?3 \
         AND revoked_at IS NULL",
    )
    .bind(&at)
    .bind(tenant)
    .bind(&user_text)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let revoked_refresh_tokens = sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = ?1 WHERE tenant_id = ?2 AND user_id = ?3 \
         AND revoked_at IS NULL",
    )
    .bind(&at)
    .bind(tenant)
    .bind(&user_text)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    let revoked_auth_codes = sqlx::query(
        "UPDATE auth_codes SET used_at = ?1 WHERE tenant_id = ?2 AND user_id = ?3 AND used_at IS NULL",
    )
    .bind(&at)
    .bind(tenant)
    .bind(&user_text)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    // A recovery ends every access token minted before it, as a disable does (D3).
    sqlx::query(
        "UPDATE users SET access_generation = access_generation + 1 WHERE tenant_id = ?1 AND id = ?2",
    )
    .bind(tenant)
    .bind(&user_text)
    .execute(&mut *conn)
    .await?;
    // The new credential is inserted after the old ones are gone, so re-registering the same
    // authenticator succeeds. A credential that belongs to another user conflicts and rolls back all of it.
    insert_credential_tx(conn, tenant, &completion.credential).await?;
    audit_tx(conn, tenant, &completion.audit, &at).await?;
    let row = sqlx::query(
        "SELECT id, tenant_id, username, email, email_verified, display_name, created_at, enabled, access_generation \
         FROM users WHERE tenant_id = ?1 AND id = ?2",
    )
    .bind(tenant)
    .bind(&user_text)
    .fetch_one(&mut *conn)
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

/// Stores a passkey from an account page under the write lock, if the session is recent.
async fn add_passkey_recent_locked(
    conn: &mut SqliteConnection,
    tenant: &str,
    session: &super::RecentSession<'_>,
    passkey: PasskeyRow,
    audit: &AuditEvent,
) -> Result<super::AccountChange, StoreError> {
    let user_text = session.user.0.to_string();
    if passkey.user_id != *session.user {
        return Ok(super::AccountChange::ReauthRequired);
    }
    let at = now();
    if !session_valid_tx(
        conn,
        tenant,
        session.id_hash,
        &user_text,
        at,
        Some(session.max_age),
    )
    .await?
    {
        return Ok(super::AccountChange::ReauthRequired);
    }
    insert_passkey_tx(conn, tenant, &user_text, &passkey).await?;
    audit_tx(conn, tenant, audit, &encode_ts(at)).await?;
    Ok(super::AccountChange::Applied)
}

/// Deletes one of the session user's passkeys under the write lock, if the session is recent and the
/// passkey is not the user's last.
async fn remove_passkey_recent_locked(
    conn: &mut SqliteConnection,
    tenant: &str,
    session: &super::RecentSession<'_>,
    passkey_id: Uuid,
    audit: &AuditEvent,
) -> Result<super::FactorRemoval, StoreError> {
    let user_text = session.user.0.to_string();
    let at = now();
    if !session_valid_tx(
        conn,
        tenant,
        session.id_hash,
        &user_text,
        at,
        Some(session.max_age),
    )
    .await?
    {
        return Ok(super::FactorRemoval::ReauthRequired);
    }
    let owner: Option<String> =
        sqlx::query_scalar("SELECT user_id FROM passkeys WHERE tenant_id = ?1 AND id = ?2")
            .bind(tenant)
            .bind(passkey_id.to_string())
            .fetch_optional(&mut *conn)
            .await?;
    if owner.as_deref() != Some(user_text.as_str()) {
        return Ok(super::FactorRemoval::NotFound);
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_factors WHERE tenant_id = ?1 AND user_id = ?2",
    )
    .bind(tenant)
    .bind(&user_text)
    .fetch_one(&mut *conn)
    .await?;
    if count <= 1 {
        return Ok(super::FactorRemoval::LastFactor);
    }
    sqlx::query("DELETE FROM passkeys WHERE tenant_id = ?1 AND id = ?2 AND user_id = ?3")
        .bind(tenant)
        .bind(passkey_id.to_string())
        .bind(&user_text)
        .execute(&mut *conn)
        .await?;
    audit_tx(conn, tenant, audit, &encode_ts(at)).await?;
    Ok(super::FactorRemoval::Removed)
}

/// Reads the user row inside the caller's write transaction.
async fn user_row_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
) -> Result<Option<UserRow>, StoreError> {
    let row = sqlx::query(
        "SELECT id, tenant_id, username, email, email_verified, display_name, created_at, enabled, \
         access_generation FROM users WHERE tenant_id = ?1 AND id = ?2",
    )
    .bind(tenant)
    .bind(user)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(row.as_ref().map(user_from_row).transpose()?)
}

/// Whether the user exists in the tenant and is enabled: `None` when there is no such user. Read under
/// the caller's write lock, so the answer holds until that transaction ends.
async fn enabled_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
) -> Result<Option<bool>, StoreError> {
    let enabled: Option<bool> =
        sqlx::query_scalar("SELECT enabled FROM users WHERE tenant_id = ?1 AND id = ?2")
            .bind(tenant)
            .bind(user)
            .fetch_optional(&mut *conn)
            .await?;
    Ok(enabled)
}

/// Refuses a write for a user who is missing or disabled. Called under the caller's write transaction,
/// so the check and the insert that follows see the same state. A disabled user is refused with
/// [`USER_DISABLED`], so a row can never be stored for an account that a re-enable would make live.
async fn require_enabled_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
) -> Result<(), StoreError> {
    match enabled_tx(conn, tenant, user).await? {
        None => Err(StoreError::NotFound),
        Some(false) => Err(StoreError::Conflict(USER_DISABLED.to_owned())),
        Some(true) => Ok(()),
    }
}

/// Refuses a lifecycle or group write unless the acting administrator is authorized now: an enabled member of
/// the administrators group, at the access generation the request was authorized under. The audit event must
/// name that same administrator. Called under the write transaction, before any other read, so a refused
/// write changes nothing.
async fn require_administrator_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    admin: &super::AdminAuthority,
    audit: &AuditEvent,
) -> Result<(), StoreError> {
    if audit.actor.as_ref() != Some(&admin.admin) {
        return Err(StoreError::Forbidden);
    }
    let authorized: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM group_members gm JOIN groups g ON g.id = gm.group_id \
         JOIN users u ON u.tenant_id = gm.tenant_id AND u.id = gm.principal_id \
         WHERE g.tenant_id = ?1 AND g.name = ?2 AND u.id = ?3 AND u.enabled = 1 \
         AND u.access_generation = ?4)",
    )
    .bind(tenant)
    .bind(ADMINS_GROUP)
    .bind(admin.admin.0.to_string())
    .bind(admin.access_generation)
    .fetch_one(&mut *conn)
    .await?;
    if !authorized {
        return Err(StoreError::Forbidden);
    }
    // A session the token named must still be the administrator's and not explicitly revoked. Expiry is not read.
    if let Some(session) = admin.session {
        let live: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM sessions WHERE tenant_id = ?1 AND user_id = ?2 \
             AND public_id = ?3 AND revoked_at IS NULL)",
        )
        .bind(tenant)
        .bind(admin.admin.0.to_string())
        .bind(session.to_string())
        .fetch_one(&mut *conn)
        .await?;
        if !live {
            return Err(StoreError::Forbidden);
        }
    }
    // The access token the administrator acted with must still be unexpired, and neither its JTI nor its
    // grant may be revoked. The clock is read here, under the actor lock, not when the request was authorized.
    if let Some(access) = &admin.access {
        let at = now();
        if access.expires_at <= at
            || access_revoked_on(
                &mut *conn,
                tenant,
                &admin.admin.0.to_string(),
                &access.client_id,
                &jti_hash(&access.jti),
                access.grant_ref.as_deref(),
                &encode_ts(at),
            )
            .await?
        {
            return Err(StoreError::Forbidden);
        }
    }
    Ok(())
}

/// Whether a live tombstone of `(tenant, user, client_id)` revokes the access token with this hashed JTI or
/// this grant reference (`None` matches no grant). Reads only rows that expire after `at`. Runs on a pool or on
/// the caller's transaction connection, so a revocation that committed first is seen.
async fn access_revoked_on<'e, E>(
    exec: E,
    tenant: &str,
    user: &str,
    client_id: &str,
    jti_hash: &str,
    grant_ref: Option<&str>,
    at: &str,
) -> Result<bool, StoreError>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let revoked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM access_token_revocations WHERE tenant_id = ?1 AND user_id = ?2 \
         AND client_id = ?3 AND jti_hash = ?4 AND expires_at > ?5) \
         OR EXISTS (SELECT 1 FROM grant_revocations WHERE tenant_id = ?1 AND user_id = ?2 \
         AND client_id = ?3 AND grant_ref = ?6 AND expires_at > ?5)",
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
    tenant: &str,
    user: &str,
    public_id: Uuid,
) -> Result<bool, StoreError>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let not_revoked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sessions WHERE tenant_id = ?1 AND user_id = ?2 \
         AND public_id = ?3 AND revoked_at IS NULL)",
    )
    .bind(tenant)
    .bind(user)
    .bind(public_id.to_string())
    .fetch_one(exec)
    .await?;
    Ok(not_revoked)
}

/// Whether an unexpired service-token tombstone for `(tenant, client_id, jti)` exists at `at`. Reads only
/// live rows, so an expired tombstone is not a revocation. Generic over the executor, as above.
async fn service_token_revoked_on<'e, E>(
    exec: E,
    tenant: &str,
    client_id: &str,
    jti: &str,
    at: &str,
) -> Result<bool, StoreError>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let revoked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM service_token_revocations WHERE tenant_id = ?1 \
         AND client_id = ?2 AND jti_hash = ?3 \
         AND expires_at > ?4)",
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
    tenant: &str,
    token_hash: &str,
    client_id: Option<&str>,
    at: &str,
) -> Result<Option<RefreshTokenRow>, StoreError>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let row = sqlx::query(
        "SELECT token_hash, tenant_id, client_id, user_id, family_id, scope, auth_time, \
         expires_at, \
         revoked_at, session_public_id FROM refresh_tokens \
         WHERE tenant_id = ?1 AND token_hash = ?2 AND revoked_at IS NULL AND expires_at > ?3 \
         AND user_id IN (SELECT id FROM users WHERE tenant_id = ?1 AND enabled = 1) \
         AND (?4 IS NULL OR client_id = ?4)",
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
    conn: &mut SqliteConnection,
    tenant: &str,
    caller: ClientCredentialCheck<'_>,
    token: InspectedToken<'_>,
    at: OffsetDateTime,
) -> Result<Judged, StoreError> {
    let at_text = encode_ts(at);
    let Some(caller_row) = client_in_tx(conn, tenant, caller.client_id).await? else {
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
            let user_text = user.0.to_string();
            let user_row = user_row_tx(conn, tenant, &user_text).await?;
            if !human_user_current(user_row.as_ref(), access_generation) {
                return Ok(Judged::Inactive);
            }
            let revoked = access_revoked_on(
                &mut *conn,
                tenant,
                &user_text,
                &access.client_id,
                &jti_hash(&access.jti),
                access.grant_ref.as_deref(),
                &at_text,
            )
            .await?;
            if revoked {
                return Ok(Judged::Inactive);
            }
            let live = match session {
                Some(public_id) => {
                    session_not_revoked_on(&mut *conn, tenant, &user_text, public_id).await?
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
            let issuer = client_in_tx(conn, tenant, client_id).await?;
            let target = client_in_tx(conn, tenant, target_client_id).await?;
            if !service_token_holds(
                issuer.as_ref(),
                target.as_ref(),
                client_id,
                target_client_id,
                scope,
            ) {
                return Ok(Judged::Inactive);
            }
            if service_token_revoked_on(&mut *conn, tenant, client_id, jti, &at_text).await? {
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
                &at_text,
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

/// Writes one JTI tombstone inside the caller's transaction. `true` only when a new row was recorded.
async fn insert_access_revocation_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
    client_id: &str,
    jti_hash: &str,
    expires_at: &str,
    at: &str,
) -> Result<bool, StoreError> {
    let inserted = sqlx::query(
        "INSERT INTO access_token_revocations (tenant_id, user_id, client_id, jti_hash, expires_at, \
         revoked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING",
    )
    .bind(tenant)
    .bind(user)
    .bind(client_id)
    .bind(jti_hash)
    .bind(expires_at)
    .bind(at)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    Ok(inserted == 1)
}

/// Writes one grant tombstone inside the caller's transaction. `true` only when a new row was recorded.
async fn insert_grant_revocation_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
    client_id: &str,
    grant_ref: &str,
    expires_at: &str,
    at: &str,
) -> Result<bool, StoreError> {
    let inserted = sqlx::query(
        "INSERT INTO grant_revocations (tenant_id, user_id, client_id, grant_ref, expires_at, \
         revoked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING",
    )
    .bind(tenant)
    .bind(user)
    .bind(client_id)
    .bind(grant_ref)
    .bind(expires_at)
    .bind(at)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    Ok(inserted == 1)
}

/// Writes one service-token tombstone inside the caller's transaction. `true` only when a new row was
/// recorded, so a repeated revocation is idempotent.
async fn insert_service_revocation_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    client_id: &str,
    jti_hash: &str,
    expires_at: &str,
    at: &str,
) -> Result<bool, StoreError> {
    let inserted = sqlx::query(
        "INSERT INTO service_token_revocations (tenant_id, client_id, jti_hash, expires_at, \
         revoked_at) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
    )
    .bind(tenant)
    .bind(client_id)
    .bind(jti_hash)
    .bind(expires_at)
    .bind(at)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    Ok(inserted == 1)
}

/// Under the create transaction's write lock, refuses a client that names itself a service caller
/// without a machine caller's shape, and one whose target is missing or not eligible. A client without
/// a target is not a service caller and is never touched.
/// Under the create transaction's row locks, refuses a targetless client that claims the machine
/// grant, a client that names a target without a machine caller's shape, a noncanonical or self
/// target, and a target that is missing or not eligible. Shared policy lives in `service.rs`.
async fn service_create_guard_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    client: &ClientRow,
) -> Result<(), StoreError> {
    let Some(target_id) = service_create_caller_guard(client)? else {
        return Ok(());
    };
    let eligible = client_in_tx(conn, tenant, target_id)
        .await?
        .is_some_and(|target| service_target_eligible(&target, &client.id));
    if eligible {
        Ok(())
    } else {
        Err(StoreError::Conflict(SERVICE_TARGET_CONFLICT.to_owned()))
    }
}

/// Whether the user row exists in the tenant, inside the caller's write transaction.
async fn user_exists_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
) -> Result<bool, StoreError> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = ?1 AND id = ?2)")
            .bind(tenant)
            .bind(user)
            .fetch_one(&mut *conn)
            .await?;
    Ok(exists)
}

/// Whether the user is a usable administrator: a member of the built-in group, enabled, and holding at
/// least one passkey. An enabled administrator with no passkey cannot sign in, so it does not count.
async fn is_usable_admin_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
) -> Result<bool, StoreError> {
    let usable: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM group_members gm JOIN groups g ON g.id = gm.group_id \
         JOIN users u ON u.tenant_id = gm.tenant_id AND u.id = gm.principal_id \
         WHERE g.tenant_id = ?1 AND g.name = ?2 AND u.id = ?3 AND u.enabled = 1 \
         AND EXISTS (SELECT 1 FROM user_factors p WHERE p.tenant_id = u.tenant_id AND p.user_id = u.id))",
    )
    .bind(tenant)
    .bind(ADMINS_GROUP)
    .bind(user)
    .fetch_one(&mut *conn)
    .await?;
    Ok(usable)
}

/// Counts the tenant's usable administrators (see [`is_usable_admin_tx`]).
async fn usable_admin_count_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
) -> Result<i64, StoreError> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM group_members gm JOIN groups g ON g.id = gm.group_id \
         JOIN users u ON u.tenant_id = gm.tenant_id AND u.id = gm.principal_id \
         WHERE g.tenant_id = ?1 AND g.name = ?2 AND u.enabled = 1 \
         AND EXISTS (SELECT 1 FROM user_factors p WHERE p.tenant_id = u.tenant_id AND p.user_id = u.id)",
    )
    .bind(tenant)
    .bind(ADMINS_GROUP)
    .fetch_one(&mut *conn)
    .await?;
    Ok(count)
}

/// Whether taking `user` out of the usable administrators (by removal, disable or delete) would leave
/// the tenant with none. Only a usable administrator can be the last one.
async fn last_usable_admin_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
) -> Result<bool, StoreError> {
    Ok(is_usable_admin_tx(&mut *conn, tenant, user).await?
        && usable_admin_count_tx(&mut *conn, tenant).await? <= 1)
}

/// Ends every live credential of the user, for a disable: sessions are tombstoned, unused authorization
/// codes are spent, live refresh tokens are revoked, unspent enrollment and reset links are revoked, and
/// user-bound ceremonies are deleted. Passkeys, group memberships and external identities are kept.
async fn end_live_state_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
    at: &str,
) -> Result<(), StoreError> {
    sqlx::query(
        "UPDATE sessions SET revoked_at = ?3 WHERE tenant_id = ?1 AND user_id = ?2 \
         AND revoked_at IS NULL",
    )
    .bind(tenant)
    .bind(user)
    .bind(at)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE auth_codes SET used_at = ?3 WHERE tenant_id = ?1 AND user_id = ?2 AND used_at IS NULL",
    )
    .bind(tenant)
    .bind(user)
    .bind(at)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = ?3 WHERE tenant_id = ?1 AND user_id = ?2 \
         AND revoked_at IS NULL",
    )
    .bind(tenant)
    .bind(user)
    .bind(at)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE enrollment_tokens SET revoked_at = ?3 WHERE tenant_id = ?1 AND user_id = ?2 \
         AND used_at IS NULL AND revoked_at IS NULL",
    )
    .bind(tenant)
    .bind(user)
    .bind(at)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM webauthn_ceremonies WHERE tenant_id = ?1 AND user_id = ?2")
        .bind(tenant)
        .bind(user)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Deletes every row that depends on the user, then the user row, for a delete. The principal row is
/// kept as a tombstone, so audit events that name the user keep their actor.
async fn delete_user_rows_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    user: &str,
) -> Result<(), StoreError> {
    for statement in [
        "DELETE FROM group_members WHERE tenant_id = ?1 AND principal_id = ?2",
        "DELETE FROM passkeys WHERE tenant_id = ?1 AND user_id = ?2",
        "DELETE FROM password_credentials WHERE tenant_id = ?1 AND user_id = ?2",
        // Grants reference sessions without a delete action, so they go before the sessions they name.
        "DELETE FROM auth_codes WHERE tenant_id = ?1 AND user_id = ?2",
        "DELETE FROM refresh_tokens WHERE tenant_id = ?1 AND user_id = ?2",
        "DELETE FROM sessions WHERE tenant_id = ?1 AND user_id = ?2",
        "DELETE FROM external_identities WHERE tenant_id = ?1 AND user_id = ?2",
        "DELETE FROM enrollment_tokens WHERE tenant_id = ?1 AND user_id = ?2",
        "DELETE FROM webauthn_ceremonies WHERE tenant_id = ?1 AND user_id = ?2",
        "DELETE FROM users WHERE tenant_id = ?1 AND id = ?2",
    ] {
        sqlx::query(statement)
            .bind(tenant)
            .bind(user)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// Reads one group of the tenant inside the caller's write transaction.
async fn group_row_tx(
    conn: &mut SqliteConnection,
    tenant: &str,
    group: &str,
) -> Result<Option<GroupRow>, StoreError> {
    let row =
        sqlx::query("SELECT id, tenant_id, name FROM groups WHERE tenant_id = ?1 AND id = ?2")
            .bind(tenant)
            .bind(group)
            .fetch_optional(&mut *conn)
            .await?;
    Ok(row.as_ref().map(group_from_row).transpose()?)
}

/// Reads a group row.
fn group_from_row(row: &SqliteRow) -> Result<GroupRow, sqlx::Error> {
    Ok(GroupRow {
        id: GroupId(col_uuid(row, "id")?),
        tenant_id: TenantId(col_uuid(row, "tenant_id")?),
        name: row.try_get("name")?,
    })
}

/// The one transaction path both SQLite device decisions run. The legacy typed decision finds its row by user code;
/// the confirmation ceremony finds it by device-code hash and must match its client, owner, session, generation and
/// display. Every check reads under the `BEGIN IMMEDIATE` lock, and a refusal returns before any write, so the
/// transaction rolls back unchanged.
impl SqliteStore {
    async fn decide_device(
        &self,
        tenant: &TenantId,
        binding: DecisionBinding<'_>,
        session: &SecretHash,
        generation: i64,
        decision: DeviceDecision,
    ) -> Result<DeviceDecisionOutcome, StoreError> {
        let tenant_text = tenant.0.to_string();
        let choice = choice_of(decision);
        // The request's current session must be the one the ceremony was bound to, for both allow and deny. Another
        // live session of the same user is refused here, before anything is read.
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
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let at = now();
        let Some(row) = locate_device_row(&mut tx, &tenant_text, binding).await? else {
            return Ok(DeviceDecisionOutcome::Unknown);
        };
        let device_hash: String = row.try_get("device_code_hash")?;
        let client_id: String = row.try_get("client_id")?;
        let state: String = row.try_get("state")?;
        let requested: String = row.try_get("requested_scope")?;
        // The grant's and the ceremony's lifetimes are judged first, on the clock read under the lock (policy C3).
        if let Some(refusal) =
            lifetime_refusal(binding, &client_id, col_ts(&row, "expires_at")?, at)
        {
            return Ok(refusal);
        }
        // The actor is the session. Its owner is read from the session here, never supplied by the caller.
        let owner: Option<String> = sqlx::query_scalar(
            "SELECT user_id FROM sessions WHERE tenant_id = ?1 AND id_hash = ?2",
        )
        .bind(&tenant_text)
        .bind(session.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(owner) = owner else {
            return Ok(DeviceDecisionOutcome::SessionChanged);
        };
        let Some((public_id, auth_time)) =
            bound_session_identity(&mut tx, &tenant_text, session, &owner, at, binding).await?
        else {
            return Ok(DeviceDecisionOutcome::SessionChanged);
        };
        if state != "pending" {
            return Ok(DeviceDecisionOutcome::NotPending);
        }
        let variant = match choice {
            Choice::Deny => {
                // A denial needs no client grant and records no approver. It issues nothing.
                deny_device_row(&mut tx, &tenant_text, &device_hash, at).await?;
                tx.commit().await?;
                return Ok(DeviceDecisionOutcome::Denied);
            }
            Choice::Approve(variant) => variant,
        };
        // Approval is for the generation the confirmation page showed. The owner's current generation is read here.
        let current_generation: i64 = sqlx::query_scalar(
            "SELECT access_generation FROM users WHERE tenant_id = ?1 AND id = ?2",
        )
        .bind(&tenant_text)
        .bind(&owner)
        .fetch_one(&mut *tx)
        .await?;
        if current_generation != generation {
            return Ok(DeviceDecisionOutcome::SessionChanged);
        }
        let Some(client) = client_in_tx(&mut tx, &tenant_text, &client_id)
            .await?
            .filter(|client| client_allows_grant(client, DEVICE_CODE_GRANT))
        else {
            return Ok(DeviceDecisionOutcome::ClientChanged);
        };
        let Some(granted) =
            granted_for_approval(&mut tx, &tenant_text, &owner, &client, &requested, variant)
                .await?
        else {
            return Ok(DeviceDecisionOutcome::ScopeChanged);
        };
        let approved = sqlx::query(
            "UPDATE device_grants SET state = 'approved', decided_at = ?1, approved_user_id = ?2, \
             approved_session_public_id = ?3, approved_auth_time = ?4, approved_generation = ?5, granted_scope = ?6 \
             WHERE tenant_id = ?7 AND device_code_hash = ?8 AND state = 'pending'",
        )
        .bind(encode_ts(at))
        .bind(&owner)
        .bind(public_id.to_string())
        .bind(encode_ts(auth_time))
        .bind(current_generation)
        .bind(&granted)
        .bind(&tenant_text)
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

/// The device row a decision is about, found by its binding under the write lock.
async fn locate_device_row(
    conn: &mut SqliteConnection,
    tenant: &str,
    binding: DecisionBinding<'_>,
) -> Result<Option<SqliteRow>, StoreError> {
    let query = match binding {
        DecisionBinding::UserCode(user_code_hash) => sqlx::query(
            "SELECT device_code_hash, client_id, state, requested_scope, expires_at FROM device_grants \
             WHERE tenant_id = ?1 AND user_code_hash = ?2",
        )
        .bind(tenant)
        .bind(user_code_hash.as_str()),
        DecisionBinding::Ceremony(ceremony) => sqlx::query(
            "SELECT device_code_hash, client_id, state, requested_scope, expires_at FROM device_grants \
             WHERE tenant_id = ?1 AND device_code_hash = ?2",
        )
        .bind(tenant)
        .bind(ceremony.identity.device_code_hash().as_str()),
    };
    Ok(query.fetch_optional(conn).await?)
}

/// The live session's public ID and authentication time, when the session is live for `owner` and, for a ceremony,
/// is exactly the session it was bound to. `None` otherwise.
async fn bound_session_identity(
    conn: &mut SqliteConnection,
    tenant: &str,
    session: &SecretHash,
    owner: &str,
    at: OffsetDateTime,
    binding: DecisionBinding<'_>,
) -> Result<Option<(Uuid, OffsetDateTime)>, StoreError> {
    let Some((public_id, auth_time)) =
        session_identity_tx(conn, tenant, session, owner, at, None).await?
    else {
        return Ok(None);
    };
    if let DecisionBinding::Ceremony(ceremony) = binding
        && !ceremony_session_matches(ceremony, owner, public_id, auth_time)
    {
        return Ok(None);
    }
    Ok(Some((public_id, auth_time)))
}

/// Writes a denial of a pending device row. The caller holds the write lock and commits.
async fn deny_device_row(
    conn: &mut SqliteConnection,
    tenant: &str,
    device_hash: &str,
    at: OffsetDateTime,
) -> Result<(), StoreError> {
    let denied = sqlx::query(
        "UPDATE device_grants SET state = 'denied', decided_at = ?1 \
         WHERE tenant_id = ?2 AND device_code_hash = ?3 AND state = 'pending'",
    )
    .bind(encode_ts(at))
    .bind(tenant)
    .bind(device_hash)
    .execute(conn)
    .await?;
    if denied.rows_affected() != 1 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// The scope an approval would grant under the locks, or `None` when it must be refused: the variant is not the one
/// displayed, a requested scope is no longer registered, or the recomputed grant differs. `hatid:admin` counts only for
/// a current member.
async fn granted_for_approval(
    conn: &mut SqliteConnection,
    tenant: &str,
    owner: &str,
    client: &ClientRow,
    requested: &str,
    variant: ApprovalVariant,
) -> Result<Option<String>, StoreError> {
    let admin = requests_admin(requested) && is_admin_member_tx(conn, tenant, owner).await?;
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

#[async_trait]
impl Store for SqliteStore {
    async fn arm_issuer_fence(&self, issuer: &str, epoch: Option<Uuid>) -> Result<(), StoreError> {
        // Only a store opened for serving has a fence. An unfenced store refuses before it reads, as the
        // PostgreSQL store does, so it can never look armed.
        if self.fence == FenceState::Unfenced {
            return Err(StoreError::Lease("this store takes no serving fence"));
        }
        let (stored, stored_epoch) = sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT issuer, issuer_epoch FROM tenants WHERE slug = 'default'",
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        let stored_epoch = stored_epoch
            .map(|text| Uuid::parse_str(&text).map_err(decode_err))
            .transpose()?;
        if stored != issuer || stored_epoch != epoch {
            return Err(fence_refusal(&stored, issuer));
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
            "INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(tenant.id.0.to_string())
        .bind(&tenant.slug)
        .bind(&tenant.issuer)
        .bind(tenant.issuer_locked)
        .bind(encode_ts(tenant.created_at))
        .execute(&self.pool)
        .await
        .map_err(|err| unique_violation(err, "tenant slug already exists"))?;
        Ok(tenant)
    }

    async fn set_issuer(&self, tenant: &TenantId, issuer: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE tenants SET issuer = ?1 WHERE id = ?2")
            .bind(issuer)
            .bind(tenant.0.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn lock_issuer(&self, tenant: &TenantId) -> Result<(), StoreError> {
        sqlx::query("UPDATE tenants SET issuer_locked = 1 WHERE id = ?1")
            .bind(tenant.0.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn users_awaiting_passkey(&self, tenant: &TenantId) -> Result<Vec<UserId>, StoreError> {
        let rows = sqlx::query(
            "SELECT id FROM users WHERE tenant_id = ?1 AND passkeys_retired_at IS NOT NULL \
             AND NOT EXISTS (SELECT 1 FROM passkeys p WHERE p.tenant_id = users.tenant_id AND p.user_id = users.id) \
             ORDER BY id",
        )
        .bind(tenant.0.to_string())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| col_uuid(row, "id").map(UserId))
            .collect::<Result<_, _>>()?)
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
        audit_tx(
            &mut tx,
            &tenant.0.to_string(),
            &audit,
            &encode_ts(row.created_at),
        )
        .await?;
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
             WHERE e.tenant_id = ?1 AND e.token_hash = ?2 AND e.purpose = 'enroll' \
             AND e.used_at IS NULL AND e.revoked_at IS NULL AND u.enabled = 1 \
             AND NOT EXISTS (SELECT 1 FROM user_factors p \
                 WHERE p.tenant_id = u.tenant_id AND p.user_id = u.id)",
        )
        .bind(tenant.0.to_string())
        .bind(token_hash.as_str())
        .fetch_optional(&self.pool)
        .await?;
        // The clock is read after the query, because the query may have waited for a connection
        // and a clock read before that wait would be stale.
        let Some(row) = row else {
            return Ok(None);
        };
        if col_ts(&row, "expires_at")? <= now() {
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
        // The write lock is taken before the passkey and link checks, and the transaction rolls back
        // on drop, as in issue_enrollment.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(user) =
            complete_enrollment_locked(&mut tx, &tenant.0.to_string(), token_hash, &completion)
                .await?
        else {
            return Ok(None);
        };
        tx.commit().await?;
        Ok(Some(user))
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
             WHERE e.tenant_id = ?1 AND e.token_hash = ?2 AND e.purpose = 'reset' \
             AND e.used_at IS NULL AND e.revoked_at IS NULL AND u.enabled = 1 \
             AND EXISTS (SELECT 1 FROM user_factors p \
                 WHERE p.tenant_id = u.tenant_id AND p.user_id = u.id)",
        )
        .bind(tenant.0.to_string())
        .bind(token_hash.as_str())
        .fetch_optional(&self.pool)
        .await?;
        // Read after the query, which may have waited for a connection.
        let Some(row) = row else {
            return Ok(None);
        };
        if col_ts(&row, "expires_at")? <= now() {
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
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let outcome =
            complete_reset_locked(&mut tx, &tenant.0.to_string(), token_hash, &completion).await?;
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
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let outcome =
            add_passkey_recent_locked(&mut tx, &tenant.0.to_string(), session, passkey, &audit)
                .await?;
        if outcome == super::AccountChange::Applied {
            tx.commit().await?;
        }
        Ok(outcome)
    }

    async fn remove_passkey_recent(
        &self,
        tenant: &TenantId,
        session: &super::RecentSession<'_>,
        passkey_id: Uuid,
        audit: AuditEvent,
    ) -> Result<super::FactorRemoval, StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let outcome = remove_passkey_recent_locked(
            &mut tx,
            &tenant.0.to_string(),
            session,
            passkey_id,
            &audit,
        )
        .await?;
        if outcome == super::FactorRemoval::Removed {
            tx.commit().await?;
        }
        Ok(outcome)
    }

    async fn password_credential(
        &self,
        tenant: &TenantId,
        user: &UserId,
    ) -> Result<Option<super::PasswordTotpRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id, password_hash, sealed_totp_key, last_totp_step, created_at, last_used_at \
             FROM password_credentials WHERE tenant_id = ?1 AND user_id = ?2",
        )
        .bind(tenant.0.to_string())
        .bind(user.0.to_string())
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
             WHERE u.tenant_id = ?1 AND u.username = ?2",
        )
        .bind(tenant.0.to_string())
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
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let outcome =
            set_password_recent_locked(&mut tx, &tenant.0.to_string(), session, &new, &audit)
                .await?;
        if outcome == super::AccountChange::Applied {
            tx.commit().await?;
        }
        Ok(outcome)
    }

    async fn remove_password_recent(
        &self,
        tenant: &TenantId,
        session: &super::RecentSession<'_>,
        expected: Uuid,
        audit: AuditEvent,
    ) -> Result<super::FactorRemoval, StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let outcome = remove_password_recent_locked(
            &mut tx,
            &tenant.0.to_string(),
            session,
            expected,
            &audit,
        )
        .await?;
        if outcome == super::FactorRemoval::Removed {
            tx.commit().await?;
        }
        Ok(outcome)
    }

    async fn peek_ceremony(
        &self,
        tenant: &TenantId,
        id: Uuid,
        kind: &str,
    ) -> Result<Option<CeremonyRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id, tenant_id, kind, state_json, user_id, expires_at FROM webauthn_ceremonies \
             WHERE tenant_id = ?1 AND id = ?2 AND kind = ?3",
        )
        .bind(tenant.0.to_string())
        .bind(id.to_string())
        .bind(kind)
        .fetch_optional(&self.pool)
        .await?;
        let ceremony = row.as_ref().map(ceremony_from_row).transpose()?;
        Ok(ceremony.filter(|ceremony| ceremony.expires_at > now()))
    }

    async fn refund_rate_limit(
        &self,
        tenant: &TenantId,
        bucket: &RateBucket,
        window_end: OffsetDateTime,
        clock: &RateClock,
    ) -> Result<(), StoreError> {
        // The clock is read under the write lock, as a charge reads it. A refund touches only the exact live
        // window the charge named, so a window that has since rolled over keeps its count.
        let _queue = self.rate_limit_writes.lock().await;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let current = encode_ts(clock());
        sqlx::query(
            "UPDATE rate_limits SET count = count - 1 \
             WHERE tenant_id = ?1 AND scope = ?2 AND bucket = ?3 AND window_end = ?4 \
             AND window_end > ?5 AND count > 0",
        )
        .bind(tenant.0.to_string())
        .bind(bucket.scope)
        .bind(&bucket.key)
        .bind(encode_ts(window_end))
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
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let outcome =
            create_session_with_password_locked(&mut tx, &session, verified, &audit, clock).await?;
        if outcome == super::PasswordSession::Started {
            tx.commit().await?;
        }
        Ok(outcome)
    }

    async fn create_session_with_passkey(
        &self,
        session: SessionRow,
        verified: &VerifiedPasskey,
        passkey_json: &str,
        used_at: OffsetDateTime,
        audit: AuditEvent,
    ) -> Result<bool, StoreError> {
        let tenant = session.tenant_id.0.to_string();
        let user = session.user_id.0.to_string();
        let row = verified.id.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        // A disabled account signs in with no passkey, whatever the passkey's state.
        if enabled_tx(&mut tx, &tenant, &user).await? != Some(true) {
            return Ok(false);
        }
        // The row must still be this user's and must still hold the exact state the assertion was
        // verified against. A replaced row has a new ID; an overlapping sign-in changed the state.
        let current: Option<String> = sqlx::query_scalar(
            "SELECT passkey_json FROM passkeys WHERE tenant_id = ?1 AND id = ?2 AND user_id = ?3",
        )
        .bind(&tenant)
        .bind(&row)
        .bind(&user)
        .fetch_optional(&mut *tx)
        .await?;
        if current.as_deref() != Some(verified.passkey_json.as_str()) {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE passkeys SET passkey_json = ?1, last_used_at = ?2 \
             WHERE tenant_id = ?3 AND id = ?4",
        )
        .bind(passkey_json)
        .bind(encode_ts(used_at))
        .bind(&tenant)
        .bind(&row)
        .execute(&mut *tx)
        .await?;
        insert_session_tx(&mut tx, &session).await?;
        audit_tx(&mut tx, &tenant, &audit, &encode_ts(session.created_at)).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn create_session_for_passkey(
        &self,
        session: SessionRow,
        passkey_id: Uuid,
    ) -> Result<bool, StoreError> {
        let tenant = session.tenant_id.0.to_string();
        let user = session.user_id.0.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if enabled_tx(&mut tx, &tenant, &user).await? != Some(true) {
            return Ok(false);
        }
        // Only the row identity is checked. The passkey's state and last use are never written here.
        let owned: Option<String> = sqlx::query_scalar(
            "SELECT id FROM passkeys WHERE tenant_id = ?1 AND id = ?2 AND user_id = ?3",
        )
        .bind(&tenant)
        .bind(passkey_id.to_string())
        .bind(&user)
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
        let tenant = code.tenant_id.0.to_string();
        let user = code.user_id.0.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        // The client is checked first, under the write lock, as on PostgreSQL: a client that is gone, or whose
        // registration no longer admits the code, stores nothing and answers as a changed client, even when the
        // session is also gone. Only a client that admits the code can answer a lost session.
        let Some(client) = client_in_tx(&mut tx, &tenant, &code.client_id).await? else {
            return Err(StoreError::Conflict(CLIENT_CHANGED.to_owned()));
        };
        if !admits_code_issue(&client, &code, CodeAdmission::SkipConsent) {
            return Err(StoreError::Conflict(CLIENT_CHANGED.to_owned()));
        }
        // The code is linked to the session it was validated against, inside this transaction.
        let Some(session_public_id) =
            session_public_id_tx(&mut tx, &tenant, session, &user, now(), None).await?
        else {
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
        let tenant_text = tenant.0.to_string();
        let user_text = user.0.to_string();
        // BEGIN IMMEDIATE takes the write lock before the clock is read, so every check below judges the moment
        // it runs. Nothing is written unless every check passes; a refusal drops the transaction and rolls back.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let at = now();
        // The client is read before the session is judged, so a lost session can answer `Ok(None)` only for a client
        // that still admits this request. A changed client, redirect or consent setting is refused either way.
        let client = client_in_tx(&mut tx, &tenant_text, &request.client_id).await?;
        let session =
            session_identity_tx(&mut tx, &tenant_text, session, &user_text, at, None).await?;
        let Some((session_public_id, auth_time)) = session else {
            if client
                .as_ref()
                .is_some_and(|client| consent_client_admits(client, &request))
            {
                return Ok(None);
            }
            return Err(StoreError::Conflict(CLIENT_CHANGED.to_owned()));
        };
        // `max_age = 0` is granted only by a fresh interactive sign-in. A positive limit is judged now, under the
        // lock, so a wait for the lock cannot create a request for a session already over its limit.
        if request.max_age == Some(0) && !request.fresh_login {
            return Err(StoreError::Conflict(CONSENT_CHANGED.to_owned()));
        }
        if !fresh_for_max_age(auth_time, request.max_age, at) {
            return Err(StoreError::Conflict(CONSENT_CHANGED.to_owned()));
        }
        let Some(client) = client.filter(|client| consent_client_admits(client, &request)) else {
            return Err(StoreError::Conflict(CLIENT_CHANGED.to_owned()));
        };
        let granted = consent_granted_tx(
            &mut tx,
            &tenant_text,
            &user_text,
            &client,
            &request.requested_scope,
        )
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
            serde_json::to_string(&snapshot).map_err(|err| StoreError::Db(decode_err(err)))?;
        // Bounded reaping of expired ceremonies of this tenant, in the same transaction. A failed reap is an error
        // that rolls the creation back: the request is not stored, and nothing is left half-done. This is intended:
        // the caller retries, and an unreaped backlog never blocks a later creation.
        sqlx::query(
            "DELETE FROM webauthn_ceremonies WHERE rowid IN (\
             SELECT rowid FROM webauthn_ceremonies WHERE tenant_id = ?1 AND expires_at <= ?2 LIMIT ?3)",
        )
        .bind(&tenant_text)
        .bind(encode_ts(at))
        .bind(i64::from(CONSENT_REAP_BATCH))
        .execute(&mut *tx)
        .await?;
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO webauthn_ceremonies (id, tenant_id, kind, state_json, user_id, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(id.to_string())
        .bind(&tenant_text)
        .bind(CONSENT_KIND)
        .bind(state_json)
        .bind(&user_text)
        .bind(encode_ts(at + CONSENT_REQUEST_TTL))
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
        let tenant_text = tenant.0.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let at = now();
        // The pending row is read under the write lock. Missing, expired or of another kind is unavailable.
        let ceremony = consent_ceremony_tx(&mut tx, &tenant_text, pending)
            .await?
            .filter(|ceremony| ceremony.expires_at > at)
            .ok_or(StoreError::NotFound)?;
        let user = ceremony.user_id.ok_or(StoreError::NotFound)?;
        let user_text = user.0.to_string();
        let snapshot: ConsentSnapshot =
            serde_json::from_str(&ceremony.state_json).map_err(|_| StoreError::NotFound)?;
        // The session must be live for the request's user, and must be the one the request was made in: the same
        // public ID and the same `auth_time`. Another session, a revoked, expired or disabled one is unavailable.
        let (public_id, auth_time) =
            session_identity_tx(&mut tx, &tenant_text, session, &user_text, at, None)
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
        let client = client_in_tx(&mut tx, &tenant_text, &snapshot.client_id)
            .await?
            .ok_or_else(consent_changed)?;
        // A callback with no canonical origin answers nothing, neither approval nor denial, and nothing else is judged
        // here: the request stays pending and no code or redirect is made.
        if !consent_redirect_admissible(&client, &snapshot.redirect_uri) {
            return Err(consent_changed());
        }
        match decision {
            super::ConsentDecision::Deny => {
                // A denial issues nothing and elevates nothing, so it is allowed after the request's `max_age` has
                // passed. It needs the live session bound at creation (checked above, with the same public ID and
                // `auth_time`) and the client's current registration of the exact redirect URI. It does not require
                // the grant, scope or consent flag to be unchanged, and it does not judge freshness.
                consume_consent_tx(&mut tx, &tenant_text, pending).await?;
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
                // The granted scope is recomputed from the request and the current registration and membership.
                let granted = consent_granted_tx(
                    &mut tx,
                    &tenant_text,
                    &user_text,
                    &client,
                    &snapshot.requested_scope,
                )
                .await?;
                // An empty grant is a refusal in its own right: a malformed or emptied registration grants nothing.
                // The check is a defense; creation never stores an empty grant.
                if granted.is_empty() || granted.join(" ") != snapshot.granted_scope {
                    return Err(consent_changed());
                }
                let code = AuthCodeRow {
                    code_hash,
                    tenant_id: tenant.clone(),
                    client_id: snapshot.client_id.clone(),
                    user_id: user,
                    redirect_uri: snapshot.redirect_uri.clone(),
                    scope: snapshot.granted_scope.clone(),
                    nonce: snapshot.nonce.clone(),
                    code_challenge: snapshot.code_challenge.clone(),
                    auth_time,
                    // The lifetime starts at the clock read under the lock, the same length as a code from the
                    // skip path: the shared constant, so the two cannot drift.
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
                // Consume the request and store the code in this transaction. A failed insert rolls back and keeps
                // the request pending.
                consume_consent_tx(&mut tx, &tenant_text, pending).await?;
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
        let tenant_text = tenant.0.to_string();
        // A read-only transaction: no write lock is taken, and nothing is written, consumed or reaped. The
        // decision, under its own lock, stays the authority on approval and denial.
        let mut tx = self.pool.begin().await?;
        let at = now();
        // The pending row must be live and of the consent kind. Missing, expired or another kind is unavailable.
        let ceremony = consent_ceremony_tx(&mut tx, &tenant_text, pending)
            .await?
            .filter(|ceremony| ceremony.expires_at > at)
            .ok_or(StoreError::NotFound)?;
        let user = ceremony.user_id.ok_or(StoreError::NotFound)?;
        let user_text = user.0.to_string();
        let snapshot: ConsentSnapshot =
            serde_json::from_str(&ceremony.state_json).map_err(|_| StoreError::NotFound)?;
        // The session must be live for the request's user, and must be the one the request was made in. A revoked
        // or reset session (its tombstone) is not live, so it is unavailable here as it is for a decision.
        let (public_id, auth_time) =
            session_identity_tx(&mut tx, &tenant_text, session, &user_text, at, None)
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
        let client = client_in_tx(&mut tx, &tenant_text, &snapshot.client_id)
            .await?
            .ok_or_else(consent_changed)?;
        if !consent_redirect_admissible(&client, &snapshot.redirect_uri)
            || !client_allows_grant(&client, "authorization_code")
            || client.skip_consent != snapshot.expected_skip_consent
        {
            return Err(consent_changed());
        }
        let granted = consent_granted_tx(
            &mut tx,
            &tenant_text,
            &user_text,
            &client,
            &snapshot.requested_scope,
        )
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
        let tenant_text = tenant.0.to_string();
        let user_text = user.0.to_string();
        // BEGIN IMMEDIATE takes the write lock before the row is read; nothing is written unless the patch
        // changes it and the transaction commits.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_administrator_tx(&mut tx, &tenant_text, admin, &audit).await?;
        let Some(current) = user_row_tx(&mut tx, &tenant_text, &user_text).await? else {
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
                "SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = ?1 AND username = ?2 AND id <> ?3)",
            )
            .bind(&tenant_text)
            .bind(&next.username)
            .bind(&user_text)
            .fetch_one(&mut *tx)
            .await?;
            if taken {
                return Ok(super::UserWrite::UsernameTaken);
            }
        }
        let written = sqlx::query(
            "UPDATE users SET username = ?3, email = ?4, email_verified = ?5, display_name = ?6 \
             WHERE tenant_id = ?1 AND id = ?2",
        )
        .bind(&tenant_text)
        .bind(&user_text)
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
        audit_tx(&mut tx, &tenant_text, &audit, &encode_ts(now())).await?;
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
        let tenant_text = tenant.0.to_string();
        let user_text = user.0.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_administrator_tx(&mut tx, &tenant_text, admin, &audit).await?;
        let Some(current) = user_row_tx(&mut tx, &tenant_text, &user_text).await? else {
            return Ok(super::UserState::NoSuchUser);
        };
        if current.enabled == enabled {
            return Ok(super::UserState::Unchanged(current));
        }
        if !enabled && last_usable_admin_tx(&mut tx, &tenant_text, &user_text).await? {
            return Ok(super::UserState::LastAdministrator);
        }
        // Read after the lock, so the stamps reflect any wait.
        let at = encode_ts(now());
        if enabled {
            // The guards refuse every live write while a user is disabled, so this ends nothing in normal
            // use. It ends any row that reached the tables another way, so no such row survives the enable.
            end_live_state_tx(&mut tx, &tenant_text, &user_text, &at).await?;
            sqlx::query("UPDATE users SET enabled = 1 WHERE tenant_id = ?1 AND id = ?2")
                .bind(&tenant_text)
                .bind(&user_text)
                .execute(&mut *tx)
                .await?;
        } else {
            end_live_state_tx(&mut tx, &tenant_text, &user_text, &at).await?;
            // The generation moves on, so an access token issued before this disable stays refused
            // after a re-enable.
            sqlx::query(
                "UPDATE users SET enabled = 0, access_generation = access_generation + 1 \
                 WHERE tenant_id = ?1 AND id = ?2",
            )
            .bind(&tenant_text)
            .bind(&user_text)
            .execute(&mut *tx)
            .await?;
        }
        audit_tx(&mut tx, &tenant_text, &audit, &at).await?;
        let row = user_row_tx(&mut tx, &tenant_text, &user_text)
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
        let tenant_text = tenant.0.to_string();
        let user_text = user.0.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_administrator_tx(&mut tx, &tenant_text, admin, &audit).await?;
        if enabled_tx(&mut tx, &tenant_text, &user_text)
            .await?
            .is_none()
        {
            return Ok(super::UserDelete::NoSuchUser);
        }
        if last_usable_admin_tx(&mut tx, &tenant_text, &user_text).await? {
            return Ok(super::UserDelete::LastAdministrator);
        }
        delete_user_rows_tx(&mut tx, &tenant_text, &user_text).await?;
        audit_tx(&mut tx, &tenant_text, &audit, &encode_ts(now())).await?;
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
        let tenant_text = tenant.0.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_administrator_tx(&mut tx, &tenant_text, admin, &audit).await?;
        if name == ADMINS_GROUP {
            return Ok(super::GroupWrite::Reserved);
        }
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM groups WHERE tenant_id = ?1 AND name = ?2)",
        )
        .bind(&tenant_text)
        .bind(name)
        .fetch_one(&mut *tx)
        .await?;
        if taken {
            return Ok(super::GroupWrite::NameTaken);
        }
        sqlx::query("INSERT INTO groups (id, tenant_id, name) VALUES (?1, ?2, ?3)")
            .bind(id.0.to_string())
            .bind(&tenant_text)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        audit_tx(&mut tx, &tenant_text, &audit, &encode_ts(now())).await?;
        tx.commit().await?;
        Ok(super::GroupWrite::Done(GroupRow {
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
        let tenant_text = tenant.0.to_string();
        let group_text = group.0.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_administrator_tx(&mut tx, &tenant_text, admin, &audit).await?;
        let Some(current) = group_row_tx(&mut tx, &tenant_text, &group_text).await? else {
            return Ok(super::GroupWrite::NoSuchGroup);
        };
        if current.name == ADMINS_GROUP || name == ADMINS_GROUP {
            return Ok(super::GroupWrite::Reserved);
        }
        if current.name == name {
            return Ok(super::GroupWrite::Done(current));
        }
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM groups WHERE tenant_id = ?1 AND name = ?2 AND id <> ?3)",
        )
        .bind(&tenant_text)
        .bind(name)
        .bind(&group_text)
        .fetch_one(&mut *tx)
        .await?;
        if taken {
            return Ok(super::GroupWrite::NameTaken);
        }
        sqlx::query("UPDATE groups SET name = ?3 WHERE tenant_id = ?1 AND id = ?2")
            .bind(&tenant_text)
            .bind(&group_text)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        audit_tx(&mut tx, &tenant_text, &audit, &encode_ts(now())).await?;
        tx.commit().await?;
        Ok(super::GroupWrite::Done(GroupRow {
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
        let tenant_text = tenant.0.to_string();
        let group_text = group.0.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_administrator_tx(&mut tx, &tenant_text, admin, &audit).await?;
        let Some(current) = group_row_tx(&mut tx, &tenant_text, &group_text).await? else {
            return Ok(super::GroupDelete::NoSuchGroup);
        };
        if current.name == ADMINS_GROUP {
            return Ok(super::GroupDelete::Reserved);
        }
        sqlx::query("DELETE FROM group_members WHERE tenant_id = ?1 AND group_id = ?2")
            .bind(&tenant_text)
            .bind(&group_text)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM groups WHERE tenant_id = ?1 AND id = ?2")
            .bind(&tenant_text)
            .bind(&group_text)
            .execute(&mut *tx)
            .await?;
        audit_tx(&mut tx, &tenant_text, &audit, &encode_ts(now())).await?;
        tx.commit().await?;
        Ok(super::GroupDelete::Deleted)
    }

    async fn get_group(
        &self,
        tenant: &TenantId,
        group: &GroupId,
    ) -> Result<Option<GroupRow>, StoreError> {
        let row =
            sqlx::query("SELECT id, tenant_id, name FROM groups WHERE tenant_id = ?1 AND id = ?2")
                .bind(tenant.0.to_string())
                .bind(group.0.to_string())
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.as_ref().map(group_from_row).transpose()?)
    }

    async fn list_groups(&self, tenant: &TenantId) -> Result<Vec<GroupRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, tenant_id, name FROM groups WHERE tenant_id = ?1 ORDER BY name",
        )
        .bind(tenant.0.to_string())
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
             JOIN groups g ON g.id = gm.group_id \
             JOIN users u ON u.tenant_id = gm.tenant_id AND u.id = gm.principal_id \
             WHERE g.tenant_id = ?1 AND g.id = ?2 ORDER BY u.username",
        )
        .bind(tenant.0.to_string())
        .bind(group.0.to_string())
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
        let tenant_text = tenant.0.to_string();
        let group_text = group.0.to_string();
        let user_text = user.0.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_administrator_tx(&mut tx, &tenant_text, admin, &audit).await?;
        let name: Option<String> =
            sqlx::query_scalar("SELECT name FROM groups WHERE tenant_id = ?1 AND id = ?2")
                .bind(&tenant_text)
                .bind(&group_text)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(name) = name else {
            return Ok(super::Membership::NoSuchGroup);
        };
        if enabled_tx(&mut tx, &tenant_text, &user_text)
            .await?
            .is_none()
        {
            return Ok(super::Membership::NoSuchUser);
        }
        let member: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM group_members WHERE group_id = ?1 AND principal_id = ?2)",
        )
        .bind(&group_text)
        .bind(&user_text)
        .fetch_one(&mut *tx)
        .await?;
        if present {
            if member {
                return Ok(super::Membership::Unchanged);
            }
            sqlx::query(
                "INSERT INTO group_members (group_id, principal_id, tenant_id) VALUES (?1, ?2, ?3)",
            )
            .bind(&group_text)
            .bind(&user_text)
            .bind(&tenant_text)
            .execute(&mut *tx)
            .await?;
        } else {
            if !member {
                return Ok(super::Membership::Unchanged);
            }
            if name == ADMINS_GROUP
                && last_usable_admin_tx(&mut tx, &tenant_text, &user_text).await?
            {
                return Ok(super::Membership::LastAdministrator);
            }
            sqlx::query("DELETE FROM group_members WHERE group_id = ?1 AND principal_id = ?2")
                .bind(&group_text)
                .bind(&user_text)
                .execute(&mut *tx)
                .await?;
        }
        audit_tx(&mut tx, &tenant_text, &audit, &encode_ts(now())).await?;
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
             FROM audit_events WHERE tenant_id = ?1 ORDER BY at, id",
        )
        .bind(tenant.0.to_string())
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
        let tenant_text = tenant.0.to_string();
        let current = now();
        let at = encode_ts(current);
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
        let user_text = row.id.0.to_string();

        // Every write runs on this transaction. Returning early drops it, which rolls back.
        let mut tx = self.pool.begin().await?;
        let Some(automatic) =
            consume_setup_token_tx(&mut tx, &tenant_text, token_hash, &at).await?
        else {
            return Ok(None);
        };
        if !lock_issuer_tx(
            &mut tx,
            &tenant_text,
            &completion.expected_issuer,
            automatic,
        )
        .await?
        {
            return Ok(None);
        }
        insert_user_tx(&mut tx, &row).await?;
        join_admin_group_tx(&mut tx, &tenant_text, &user_text, &completion.admin_group).await?;
        insert_passkey_tx(&mut tx, &tenant_text, &user_text, &completion.passkey).await?;
        setup_audit_tx(
            &mut tx,
            &tenant_text,
            &user_text,
            &completion.audit_action,
            &completion.audit_detail,
            &at,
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
             FROM users WHERE tenant_id = ?1 AND id = ?2",
        )
        .bind(tenant.0.to_string())
        .bind(user.0.to_string())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(user_from_row).transpose()?)
    }

    async fn list_users(&self, tenant: &TenantId) -> Result<Vec<UserRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, tenant_id, username, email, email_verified, display_name, created_at, enabled, access_generation \
             FROM users WHERE tenant_id = ?1 ORDER BY username",
        )
        .bind(tenant.0.to_string())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(user_from_row).collect::<Result<_, _>>()?)
    }

    async fn count_users(&self, tenant: &TenantId) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE tenant_id = ?1")
            .bind(tenant.0.to_string())
            .fetch_one(&self.pool)
            .await?;
        Ok(decode_count(count)?)
    }

    async fn ensure_group(&self, tenant: &TenantId, name: &str) -> Result<GroupId, StoreError> {
        // DO UPDATE (to the same name) makes RETURNING yield the row on both paths.
        let id: String = sqlx::query_scalar(
            "INSERT INTO groups (id, tenant_id, name) VALUES (?1, ?2, ?3) \
             ON CONFLICT (tenant_id, name) DO UPDATE SET name = excluded.name \
             RETURNING id",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(tenant.0.to_string())
        .bind(name)
        .fetch_one(&self.pool)
        .await?;
        Ok(GroupId(decode_uuid(&id)?))
    }

    async fn add_member(&self, group: &GroupId, user: &UserId) -> Result<(), StoreError> {
        let tenant: Option<String> =
            sqlx::query_scalar("SELECT tenant_id FROM groups WHERE id = ?1")
                .bind(group.0.to_string())
                .fetch_optional(&self.pool)
                .await?;
        let Some(tenant) = tenant else {
            return Err(StoreError::NotFound);
        };
        sqlx::query(
            "INSERT INTO group_members (group_id, principal_id, tenant_id) VALUES (?1, ?2, ?3) \
             ON CONFLICT (group_id, principal_id) DO NOTHING",
        )
        .bind(group.0.to_string())
        .bind(user.0.to_string())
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
             WHERE g.tenant_id = ?1 AND g.name = ?2 AND gm.principal_id = ?3)",
        )
        .bind(tenant.0.to_string())
        .bind(group_name)
        .bind(user.0.to_string())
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
             WHERE g.tenant_id = ?1 AND gm.principal_id = ?2 ORDER BY g.name",
        )
        .bind(tenant.0.to_string())
        .bind(user.0.to_string())
        .fetch_all(&self.pool)
        .await?;
        Ok(names)
    }

    async fn upsert_client(&self, tenant: &TenantId, client: ClientRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
             grant_types_json, scopes_json, skip_consent, post_logout_redirect_uris_json, target_client_id, id_token_signed_response_alg) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
             ON CONFLICT (tenant_id, id) DO UPDATE SET name = excluded.name, \
             client_type = excluded.client_type, secret_hash = excluded.secret_hash, \
             redirect_uris_json = excluded.redirect_uris_json, \
             grant_types_json = excluded.grant_types_json, scopes_json = excluded.scopes_json, \
             skip_consent = excluded.skip_consent, \
             post_logout_redirect_uris_json = excluded.post_logout_redirect_uris_json, target_client_id = excluded.target_client_id, id_token_signed_response_alg = excluded.id_token_signed_response_alg",
        )
        .bind(client.id)
        .bind(tenant.0.to_string())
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
             scopes_json, skip_consent, post_logout_redirect_uris_json, target_client_id, id_token_signed_response_alg FROM clients WHERE tenant_id = ?1 ORDER BY name, id",
        )
        .bind(tenant.0.to_string())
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
             scopes_json, skip_consent, post_logout_redirect_uris_json, target_client_id, id_token_signed_response_alg FROM clients WHERE tenant_id = ?1 AND id = ?2",
        )
        .bind(tenant.0.to_string())
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(client_from_row).transpose()?)
    }

    async fn add_passkey(&self, tenant: &TenantId, passkey: PasskeyRow) -> Result<(), StoreError> {
        let tenant_text = tenant.0.to_string();
        let user_text = passkey.user_id.0.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_enabled_tx(&mut tx, &tenant_text, &user_text).await?;
        sqlx::query(
            "INSERT INTO passkeys (id, tenant_id, user_id, credential_id, passkey_json, name, \
             created_at, last_used_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(passkey.id.to_string())
        .bind(&tenant_text)
        .bind(&user_text)
        .bind(passkey.credential_id)
        .bind(passkey.passkey_json)
        .bind(passkey.name)
        .bind(encode_ts(passkey.created_at))
        .bind(passkey.last_used_at.map(encode_ts))
        .execute(&mut *tx)
        .await
        .map_err(|err| unique_violation(err, CREDENTIAL_REGISTERED))?;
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
             FROM passkeys WHERE tenant_id = ?1 AND user_id = ?2 ORDER BY created_at, id",
        )
        .bind(tenant.0.to_string())
        .bind(user.0.to_string())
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
            sqlx::query("SELECT user_id FROM passkeys WHERE tenant_id = ?1 AND credential_id = ?2")
                .bind(tenant.0.to_string())
                .bind(credential_id)
                .fetch_optional(&self.pool)
                .await?;
        row.as_ref()
            .map(|row| col_uuid(row, "user_id").map(UserId))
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
             FROM passkeys WHERE tenant_id = ?1 AND credential_id = ?2",
        )
        .bind(tenant.0.to_string())
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(passkey_from_row).transpose()?)
    }

    async fn all_passkeys(&self, tenant: &TenantId) -> Result<Vec<PasskeyRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, user_id, credential_id, passkey_json, name, created_at, last_used_at \
             FROM passkeys WHERE tenant_id = ?1 ORDER BY created_at, id",
        )
        .bind(tenant.0.to_string())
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
            "UPDATE passkeys SET passkey_json = ?1, last_used_at = ?2 \
             WHERE tenant_id = ?3 AND credential_id = ?4",
        )
        .bind(passkey_json)
        .bind(encode_ts(used_at))
        .bind(tenant.0.to_string())
        .bind(credential_id)
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn count_passkeys(&self, tenant: &TenantId) -> Result<u64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkeys WHERE tenant_id = ?1")
            .bind(tenant.0.to_string())
            .fetch_one(&self.pool)
            .await?;
        Ok(decode_count(count)?)
    }

    async fn put_ceremony(&self, ceremony: CeremonyRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO webauthn_ceremonies (id, tenant_id, kind, state_json, user_id, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(ceremony.id.to_string())
        .bind(ceremony.tenant_id.0.to_string())
        .bind(ceremony.kind)
        .bind(ceremony.state_json)
        .bind(ceremony.user_id.map(|user| user.0.to_string()))
        .bind(encode_ts(ceremony.expires_at))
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
            "DELETE FROM webauthn_ceremonies WHERE rowid IN (\
             SELECT rowid FROM webauthn_ceremonies WHERE tenant_id = ?1 AND expires_at <= ?2 LIMIT ?3)",
        )
        .bind(tenant.0.to_string())
        .bind(encode_ts(at))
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
        // BEGIN IMMEDIATE takes the write lock before the clock is read, so a charge that waited for
        // another writer judges its window at the time it actually runs. The guard rolls back on drop,
        // so a cancelled or failed charge never leaves the connection in an open transaction.
        let _queue = self.rate_limit_writes.lock().await;
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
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
        let _queue = self.rate_limit_writes.lock().await;
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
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
        let _queue = self.rate_limit_writes.lock().await;
        let result = sqlx::query(
            "DELETE FROM rate_limits WHERE rowid IN (\
             SELECT rowid FROM rate_limits WHERE tenant_id = ?1 AND window_end <= ?2 LIMIT ?3)",
        )
        .bind(tenant.0.to_string())
        .bind(encode_ts(clock()))
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await?;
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
            "DELETE FROM webauthn_ceremonies WHERE tenant_id = ?1 AND id = ?2 AND kind = ?3 \
             RETURNING id, tenant_id, kind, state_json, user_id, expires_at",
        )
        .bind(tenant.0.to_string())
        .bind(id.to_string())
        .bind(kind)
        .fetch_optional(&self.pool)
        .await?;
        let ceremony = row.as_ref().map(ceremony_from_row).transpose()?;
        Ok(ceremony.filter(|ceremony| ceremony.expires_at > now()))
    }

    async fn create_session(&self, session: SessionRow) -> Result<(), StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_enabled_tx(
            &mut tx,
            &session.tenant_id.0.to_string(),
            &session.user_id.0.to_string(),
        )
        .await?;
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
             WHERE tenant_id = ?1 AND id_hash = ?2 AND expires_at > ?3 AND revoked_at IS NULL \
             AND user_id IN (SELECT id FROM users WHERE tenant_id = ?1 AND enabled = 1)",
        )
        .bind(tenant.0.to_string())
        .bind(id_hash.as_str())
        .bind(encode_ts(now()))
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
             VALUES (?1, ?2, ?3, NULL, ?4)",
        )
        .bind(token_hash.as_str())
        .bind(tenant.0.to_string())
        .bind(encode_ts(expires_at))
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
        let now_text = encode_ts(now());
        let result = sqlx::query(
            "UPDATE setup_tokens SET used_at = ?1 WHERE tenant_id = ?2 AND token_hash = ?3 \
             AND used_at IS NULL AND expires_at > ?1",
        )
        .bind(now_text)
        .bind(tenant.0.to_string())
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
            "SELECT EXISTS (SELECT 1 FROM setup_tokens WHERE tenant_id = ?1 AND token_hash = ?2 \
             AND used_at IS NULL AND expires_at > ?3)",
        )
        .bind(tenant.0.to_string())
        .bind(token_hash.as_str())
        .bind(encode_ts(now()))
        .fetch_one(&self.pool)
        .await?;
        Ok(usable)
    }

    async fn create_auth_code(&self, code: AuthCodeRow) -> Result<(), StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_enabled_tx(
            &mut tx,
            &code.tenant_id.0.to_string(),
            &code.user_id.0.to_string(),
        )
        .await?;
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
            "UPDATE auth_codes SET used_at = ?1 WHERE tenant_id = ?2 AND code_hash = ?3 \
             AND used_at IS NULL AND expires_at > ?1 \
             AND user_id IN (SELECT id FROM users WHERE tenant_id = ?2 AND enabled = 1) \
             RETURNING code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, \
             code_challenge, auth_time, expires_at, used_at, session_public_id",
        )
        .bind(encode_ts(now()))
        .bind(tenant.0.to_string())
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
        // Browser expiry never hides a live grant; only an explicit revocation hides a session.
        let rows = sqlx::query(
            "SELECT s.public_id, s.id_hash, s.created_at, s.expires_at FROM sessions s \
             WHERE s.tenant_id = ?1 AND s.user_id = ?2 AND s.revoked_at IS NULL \
             AND (s.expires_at > ?3 \
                 OR EXISTS (SELECT 1 FROM auth_codes c WHERE c.tenant_id = s.tenant_id \
                     AND c.user_id = s.user_id AND c.session_public_id = s.public_id \
                     AND c.used_at IS NULL AND c.expires_at > ?3) \
                 OR EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.tenant_id = s.tenant_id \
                     AND r.user_id = s.user_id AND r.session_public_id = s.public_id \
                     AND r.revoked_at IS NULL AND r.expires_at > ?3)) \
             ORDER BY s.created_at, s.public_id",
        )
        .bind(tenant.0.to_string())
        .bind(user.0.to_string())
        .bind(encode_ts(at))
        .fetch_all(&self.pool)
        .await?;
        let mut sessions = Vec::with_capacity(rows.len());
        for row in &rows {
            let expires_at = col_ts(row, "expires_at")?;
            let active = expires_at > at;
            // `current` needs the cookie's own session to be live as a browser session. An administrator's
            // listing passes no hash, so nothing in it is current.
            let is_current = match current {
                Some(hash) => active && col_hash(row, "id_hash")?.as_str() == hash.as_str(),
                None => false,
            };
            sessions.push(super::SessionSummary {
                public_id: col_uuid(row, "public_id")?,
                created_at: col_ts(row, "created_at")?,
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
        session_not_revoked_on(
            &self.pool,
            &tenant.0.to_string(),
            &user.0.to_string(),
            public_id,
        )
        .await
    }

    async fn revoke_session_audited(
        &self,
        tenant: &TenantId,
        user: &UserId,
        public_id: Uuid,
        actor: super::SessionActor<'_>,
        audit: AuditEvent,
    ) -> Result<super::SessionRevocation, StoreError> {
        let tenant_text = tenant.0.to_string();
        let user_text = user.0.to_string();
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let at = now();
        let at_text = encode_ts(at);
        // The actor is checked first, before the target is looked up, so a refused actor learns nothing.
        if !session_actor_tx(&mut tx, &tenant_text, &user_text, actor, &audit, at).await? {
            tx.rollback().await?;
            return Ok(super::SessionRevocation::Refused);
        }
        let target: Option<Option<String>> = sqlx::query_scalar(
            "SELECT revoked_at FROM sessions WHERE tenant_id = ?1 AND user_id = ?2 AND public_id = ?3",
        )
        .bind(&tenant_text)
        .bind(&user_text)
        .bind(public_id.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        let Some(revoked_at) = target else {
            tx.rollback().await?;
            return Ok(super::SessionRevocation::NotFound);
        };
        if revoked_at.is_some() {
            tx.rollback().await?;
            return Ok(super::SessionRevocation::AlreadyEnded);
        }
        let session = public_id.to_string();
        sqlx::query(
            "UPDATE sessions SET revoked_at = ?1 WHERE tenant_id = ?2 AND user_id = ?3 AND public_id = ?4",
        )
        .bind(&at_text)
        .bind(&tenant_text)
        .bind(&user_text)
        .bind(&session)
        .execute(&mut *tx)
        .await?;
        // Spent or revoked by link, in the same transaction. A grant of another session is never named here.
        let auth_codes = sqlx::query(
            "UPDATE auth_codes SET used_at = ?1 WHERE tenant_id = ?2 AND user_id = ?3 \
             AND session_public_id = ?4 AND used_at IS NULL",
        )
        .bind(&at_text)
        .bind(&tenant_text)
        .bind(&user_text)
        .bind(&session)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let refresh_tokens = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = ?1 WHERE tenant_id = ?2 AND user_id = ?3 \
             AND session_public_id = ?4 AND revoked_at IS NULL",
        )
        .bind(&at_text)
        .bind(&tenant_text)
        .bind(&user_text)
        .bind(&session)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        audit_tx(&mut tx, &tenant_text, &audit, &at_text).await?;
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
        let tenant_text = tenant.0.to_string();
        let user_text = user.0.to_string();
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let at = now();
        let at_text = encode_ts(at);
        if !session_actor_tx(&mut tx, &tenant_text, &user_text, actor, &audit, at).await? {
            tx.rollback().await?;
            return Ok(None);
        }
        // The generation is bumped first. A user who is missing ends nothing and writes nothing else.
        let bumped = sqlx::query(
            "UPDATE users SET access_generation = access_generation + 1 WHERE tenant_id = ?1 AND id = ?2",
        )
        .bind(&tenant_text)
        .bind(&user_text)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if bumped != 1 {
            tx.rollback().await?;
            return Ok(None);
        }
        let sessions = sqlx::query(
            "UPDATE sessions SET revoked_at = ?1 WHERE tenant_id = ?2 AND user_id = ?3 \
             AND revoked_at IS NULL",
        )
        .bind(&at_text)
        .bind(&tenant_text)
        .bind(&user_text)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        // Every unspent code and every current refresh token of the user ends, linked or not.
        let auth_codes = sqlx::query(
            "UPDATE auth_codes SET used_at = ?1 WHERE tenant_id = ?2 AND user_id = ?3 AND used_at IS NULL",
        )
        .bind(&at_text)
        .bind(&tenant_text)
        .bind(&user_text)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let refresh_tokens = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = ?1 WHERE tenant_id = ?2 AND user_id = ?3 \
             AND revoked_at IS NULL",
        )
        .bind(&at_text)
        .bind(&tenant_text)
        .bind(&user_text)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        audit_tx(&mut tx, &tenant_text, &audit, &at_text).await?;
        tx.commit().await?;
        Ok(Some(super::UserSessionsEnd {
            sessions,
            auth_codes,
            refresh_tokens,
        }))
    }

    async fn create_refresh_token(&self, token: RefreshTokenRow) -> Result<(), StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        require_enabled_tx(
            &mut tx,
            &token.tenant_id.0.to_string(),
            &token.user_id.0.to_string(),
        )
        .await?;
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
            "UPDATE refresh_tokens SET revoked_at = ?1 WHERE tenant_id = ?2 AND token_hash = ?3 \
             AND revoked_at IS NULL AND expires_at > ?1 \
             AND user_id IN (SELECT id FROM users WHERE tenant_id = ?2 AND enabled = 1) \
             RETURNING token_hash, tenant_id, client_id, user_id, family_id, scope, auth_time, \
             expires_at, \
             revoked_at, session_public_id",
        )
        .bind(encode_ts(now()))
        .bind(tenant.0.to_string())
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
             WHERE tenant_id = ?1 AND code_hash = ?2 AND used_at IS NULL AND expires_at > ?3 \
             AND user_id IN (SELECT id FROM users WHERE tenant_id = ?1 AND enabled = 1)",
        )
        .bind(tenant.0.to_string())
        .bind(code_hash.as_str())
        .bind(encode_ts(now()))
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
        let tenant_text = tenant.0.to_string();
        // The write lock is taken before the clock is read. The expiry in the statement is therefore
        // checked at the moment the code is spent, not at the moment the request arrived.
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let at = now();
        let at_text = encode_ts(at);
        // The client is read under the write lock, before the code is spent. A missing client, or one
        // whose registration no longer admits this binding, spends nothing and writes nothing.
        let check = ClientCheck {
            client_id: binding.client_id,
            grant: binding.grant,
            secret_hash: binding.secret_hash,
        };
        let Some(client) = client_in_tx(&mut tx, &tenant_text, binding.client_id).await? else {
            tx.rollback().await?;
            return Ok(None);
        };
        if !admits_client(&client, check) || !client_allows_redirect(&client, binding.redirect_uri)
        {
            tx.rollback().await?;
            return Ok(None);
        }
        let row = sqlx::query(
            "UPDATE auth_codes SET used_at = ?1 WHERE tenant_id = ?2 AND code_hash = ?3 \
             AND used_at IS NULL AND expires_at > ?1 AND client_id = ?4 AND redirect_uri = ?5 \
             AND code_challenge IS ?6 \
             AND user_id IN (SELECT id FROM users WHERE tenant_id = ?2 AND enabled = 1) \
             RETURNING code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, \
             code_challenge, auth_time, expires_at, used_at, session_public_id",
        )
        .bind(&at_text)
        .bind(&tenant_text)
        .bind(code_hash.as_str())
        .bind(binding.client_id)
        .bind(binding.redirect_uri)
        .bind(binding.challenge)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let code = auth_code_from_row(&row)?;
        // The successor inherits the code's session link from the row spent here, never from the caller.
        let session_link: Option<String> = row.try_get("session_public_id")?;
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
            insert_refresh_tx(&mut tx, successor, session_link.as_deref()).await?;
        }
        audit_tx(&mut tx, &tenant_text, &audit, &at_text).await?;
        tx.commit().await?;
        Ok(Some(code))
    }

    async fn peek_refresh_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<Option<RefreshTokenRow>, StoreError> {
        current_refresh_on(
            &self.pool,
            &tenant.0.to_string(),
            token_hash.as_str(),
            None,
            &encode_ts(now()),
        )
        .await
    }

    async fn rotate_refresh_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        client: ClientCheck<'_>,
        successor: Option<RefreshTokenRow>,
        audit: AuditEvent,
    ) -> Result<Option<RefreshTokenRow>, StoreError> {
        let tenant_text = tenant.0.to_string();
        // BEGIN IMMEDIATE takes the write lock before anything is read. A rotation and a replay of the
        // same family therefore run one after the other, and each sees the other's committed rows.
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let at = now();
        let at_text = encode_ts(at);
        // The client is read under the write lock, before anything is spent. A client that no longer
        // admits this request, or a missing one, is refused without a replay: nothing is revoked.
        let Some(registered) = client_in_tx(&mut tx, &tenant_text, client.client_id).await? else {
            tx.rollback().await?;
            return Ok(None);
        };
        if !admits_client(&registered, client) {
            tx.rollback().await?;
            return Ok(None);
        }
        let row = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = ?1, rotated_at = ?1 WHERE tenant_id = ?2 \
             AND token_hash = ?3 AND revoked_at IS NULL AND expires_at > ?1 AND client_id = ?4 \
             AND user_id IN (SELECT id FROM users WHERE tenant_id = ?2 AND enabled = 1) \
             RETURNING token_hash, tenant_id, client_id, user_id, family_id, scope, auth_time, \
             expires_at, revoked_at, session_public_id",
        )
        .bind(&at_text)
        .bind(&tenant_text)
        .bind(token_hash.as_str())
        .bind(client.client_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            // Not current. A token already rotated away and presented again is a replay: its family's
            // current tokens are revoked in this same transaction. Anything else spends nothing.
            if revoke_replayed_family_tx(&mut tx, &tenant_text, token_hash, client.client_id, at)
                .await?
            {
                tx.commit().await?;
            } else {
                tx.rollback().await?;
            }
            return Ok(None);
        };
        let rotated = refresh_token_from_row(&row)?;
        // The successor stays in the parent's session, read from the row rotated here.
        let session_link: Option<String> = row.try_get("session_public_id")?;
        if !client_allows_scope(&registered, &rotated.scope) {
            // Rolling back revokes nothing: the token keeps its scope and stays current.
            tx.rollback().await?;
            return Ok(None);
        }
        if let Some(successor) = &successor {
            if !continues(&rotated, successor, at) {
                // Rolling back revokes nothing: the old token stays usable and no successor is stored.
                tx.rollback().await?;
                return Ok(None);
            }
            insert_refresh_tx(&mut tx, successor, session_link.as_deref()).await?;
        }
        audit_tx(&mut tx, &tenant_text, &audit, &at_text).await?;
        tx.commit().await?;
        Ok(Some(rotated))
    }

    async fn replay_refresh_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        client: ClientCheck<'_>,
    ) -> Result<bool, StoreError> {
        let tenant_text = tenant.0.to_string();
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let at = now();
        // A replay revokes a family only for a client that still admits the request, read under the write
        // lock. A stale or rotated secret, or a client that lost the grant or was deleted, revokes nothing.
        let admitted = match client_in_tx(&mut tx, &tenant_text, client.client_id).await? {
            Some(registered) => admits_client(&registered, client),
            None => false,
        };
        let revoked = admitted
            && revoke_replayed_family_tx(&mut tx, &tenant_text, token_hash, client.client_id, at)
                .await?;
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
        let tenant_text = tenant.0.to_string();
        let user_text = user.0.to_string();
        let mut conn = self.pool.acquire().await?;
        // BEGIN IMMEDIATE takes the write lock first. The client credential is checked before the user is read.
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let at = now();
        let at_text = encode_ts(at);
        // An absent client row was deleted after the HTTP layer authenticated it: unchanged, not refused.
        let registered = client_in_tx(&mut tx, &tenant_text, client.client_id).await?;
        let outcome = if registered.is_none() {
            Revocation::Unchanged
        } else if !registered
            .as_ref()
            .is_some_and(|row| admits_credential(row, client))
        {
            Revocation::ClientRefused
        } else if token_expires_at <= at
            || !user_exists_tx(&mut tx, &tenant_text, &user_text).await?
        {
            // An expired token is already dead, and an unknown user has no token to revoke.
            Revocation::Unchanged
        } else {
            // A tombstone lives no longer than the token it names, and no longer than the access lifetime.
            let expires_at = (at + ACCESS_TOKEN_TTL).min(token_expires_at);
            let inserted = insert_access_revocation_tx(
                &mut tx,
                &tenant_text,
                &user_text,
                client.client_id,
                &jti_hash(jti),
                &encode_ts(expires_at),
                &at_text,
            )
            .await?;
            if inserted {
                let audit = AuditEvent {
                    actor: Some(user.clone()),
                    action: "token.access_revoked".to_owned(),
                    detail: serde_json::json!({
                        "client_id": client.client_id,
                        "user_id": user_text,
                    }),
                };
                audit_tx(&mut tx, &tenant_text, &audit, &at_text).await?;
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

    async fn revoke_refresh_family(
        &self,
        tenant: &TenantId,
        client: ClientCredentialCheck<'_>,
        token_hash: &SecretHash,
    ) -> Result<Revocation, StoreError> {
        let tenant_text = tenant.0.to_string();
        let mut conn = self.pool.acquire().await?;
        // BEGIN IMMEDIATE takes the write lock before the token, the client and the family are read.
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let outcome = revoke_family_tx(&mut tx, &tenant_text, client, token_hash, now()).await?;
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
            &tenant.0.to_string(),
            &user.0.to_string(),
            client_id,
            &jti_hash(jti),
            grant_ref,
            &encode_ts(at),
        )
        .await
    }

    async fn create_device_grant(
        &self,
        tenant: &TenantId,
        grant: NewDeviceGrant<'_>,
    ) -> Result<(), StoreError> {
        let tenant_text = tenant.0.to_string();
        let requested = canonical_scope(&grant.requested_scope);
        // The write lock is taken first, then the client is read under it. A refused client, an empty or
        // unadmitted scope writes nothing: the transaction rolls back when it is dropped.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let at = now();
        let client_changed = || StoreError::Conflict(CLIENT_CHANGED.to_owned());
        let client = client_in_tx(&mut tx, &tenant_text, grant.client.client_id)
            .await?
            .ok_or_else(client_changed)?;
        if !admits_client(&client, device_check(grant.client))
            || requested.is_empty()
            || !client_allows_scope(&client, &requested)
        {
            return Err(client_changed());
        }
        // The store owns the clock: the lifetime and the first poll gap start at the read under the lock.
        let expires_at = at + DEVICE_CODE_TTL;
        let next_poll_at = at + Duration::seconds(i64::from(DEVICE_INTERVAL_SECS));
        let inserted = sqlx::query(
            "INSERT INTO device_grants (tenant_id, device_code_hash, user_code_hash, client_id, \
             requested_scope, state, interval_secs, next_poll_at, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7, ?8, ?9)",
        )
        .bind(&tenant_text)
        .bind(grant.device_code_hash.as_str())
        .bind(grant.user_code_hash.as_str())
        .bind(&client.id)
        .bind(&requested)
        .bind(i64::from(DEVICE_INTERVAL_SECS))
        .bind(encode_ts(next_poll_at))
        .bind(encode_ts(at))
        .bind(encode_ts(expires_at))
        .execute(&mut *tx)
        .await;
        match inserted {
            Ok(_) => {}
            // A taken user code is the only collision the caller can resolve by drawing another code. SQLite names
            // the constraint's columns in the message, so the match is qualified by table and column.
            Err(sqlx::Error::Database(db))
                if db.is_unique_violation()
                    && db.message().contains("device_grants.user_code_hash") =>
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
        // Only a live pending row is returned. Unknown, expired, decided and consumed rows look the same: None.
        let row = sqlx::query(
            "SELECT d.device_code_hash, d.client_id, c.name AS client_name, d.requested_scope, d.expires_at \
             FROM device_grants d JOIN clients c ON c.tenant_id = d.tenant_id AND c.id = d.client_id \
             WHERE d.tenant_id = ?1 AND d.user_code_hash = ?2 AND d.state = 'pending' AND d.expires_at > ?3",
        )
        .bind(tenant.0.to_string())
        .bind(user_code_hash.as_str())
        .bind(encode_ts(now()))
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let expires_at = col_ts(&row, "expires_at")?;
        // A fresh reading after the awaited read: a row that expired while this call awaited is refused here,
        // exactly at the boundary, whatever the query's earlier bound saw.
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
        let tenant_text = tenant.0.to_string();
        // Read-only, under the same write lock a poll takes, so the peek sees what a poll at this moment would see.
        // The transaction is dropped without a commit, so nothing is written.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let at = now();
        let Some(row) = grant_row_tx(&mut tx, &tenant_text, device_code_hash).await? else {
            return Ok(None);
        };
        let client_id: String = row.try_get("client_id")?;
        let state: String = row.try_get("state")?;
        if client_id != client.client_id || state != "approved" || col_ts(&row, "expires_at")? <= at
        {
            return Ok(None);
        }
        let Some(registered) = client_in_tx(&mut tx, &tenant_text, &client_id).await? else {
            return Ok(None);
        };
        if !admits_client(&registered, device_check(client)) {
            return Ok(None);
        }
        match approval_tx(&mut tx, &tenant_text, &row, &registered, at).await? {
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
        let tenant_text = tenant.0.to_string();
        // The write lock comes first and every check, including the clock, reads under it (policy A2). A refusal
        // returns before any write; dropping the transaction rolls it back. SQLite serialises writers, so no
        // separate user lock is needed here.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let at = now();
        let Some(row) = grant_row_tx(&mut tx, &tenant_text, device_code_hash).await? else {
            return Ok(DevicePoll::InvalidGrant);
        };
        let client_id: String = row.try_get("client_id")?;
        let state: String = row.try_get("state")?;
        // Unknown, another client's and consumed codes are refused first, and nothing is written (policy C3).
        if client_id != client.client_id || state == "consumed" {
            return Ok(DevicePoll::InvalidGrant);
        }
        // The client is read under its row lock. The grant checked is the device grant, whatever the caller passed.
        let Some(registered) = client_in_tx(&mut tx, &tenant_text, &client_id).await? else {
            return Ok(DevicePoll::ClientRefused);
        };
        if !admits_client(&registered, device_check(client)) {
            return Ok(DevicePoll::ClientRefused);
        }
        if col_ts(&row, "expires_at")? <= at {
            return Ok(DevicePoll::ExpiredToken);
        }
        match state.as_str() {
            "denied" => Ok(DevicePoll::AccessDenied),
            "pending" => pending_poll_tx(tx, &tenant_text, device_code_hash, &row, at).await,
            "approved" => {
                let presented = Presented {
                    expected,
                    successor,
                };
                issue_approved_tx(
                    tx,
                    tenant,
                    device_code_hash,
                    &row,
                    &registered,
                    presented,
                    at,
                )
                .await
            }
            _ => Ok(DevicePoll::InvalidGrant),
        }
    }

    async fn purge_device_grants(&self, limit: u32) -> Result<u64, StoreError> {
        // A zero limit deletes nothing, so it takes no write lock. The cut-off is read from the store clock
        // after the immediate lock is held, never supplied by the caller. A row is eligible once its expiry is
        // at least DEVICE_RETENTION past. The expiry index serves the oldest-first walk, and the statement
        // deletes at most `limit` rows.
        if limit == 0 {
            return Ok(0);
        }
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let cutoff = encode_ts(now() - DEVICE_RETENTION);
        let deleted = sqlx::query(
            "DELETE FROM device_grants WHERE rowid IN (SELECT rowid FROM device_grants \
             WHERE expires_at <= ?1 ORDER BY expires_at LIMIT ?2)",
        )
        .bind(&cutoff)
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
        let tenant_text = tenant.0.to_string();
        let mut conn = self.pool.acquire().await?;
        // BEGIN IMMEDIATE holds the write lock first, so the caller and the target are read and judged
        // under the lock, and the audit event commits with the decision or not at all.
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let caller = client_in_tx(&mut tx, &tenant_text, client.client_id).await?;
        let outcome = match service_issue_caller_guard(caller.as_ref(), client, target_client_id) {
            Err(outcome) => outcome,
            Ok(caller) => {
                let eligible = client_in_tx(&mut tx, &tenant_text, target_client_id)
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
                            audit_tx(&mut tx, &tenant_text, &audit, &encode_ts(at)).await?;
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
        let tenant_text = tenant.0.to_string();
        let mut conn = self.pool.acquire().await?;
        // The write lock comes first, so the caller's credential is the current one and the tombstone
        // and its audit event commit together or not at all.
        let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
        let caller = client_in_tx(&mut tx, &tenant_text, client.client_id).await?;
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
                &tenant_text,
                client.client_id,
                &jti_hash(jti),
                &encode_ts(expires_at),
                &encode_ts(at),
            )
            .await?;
            if inserted {
                let audit = AuditEvent {
                    actor: None,
                    action: "token.access_revoked".to_owned(),
                    detail: service_audit_detail(client.client_id, target_client_id),
                };
                audit_tx(&mut tx, &tenant_text, &audit, &encode_ts(at)).await?;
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
        service_token_revoked_on(
            &self.pool,
            &tenant.0.to_string(),
            client_id,
            jti,
            &encode_ts(at),
        )
        .await
    }

    async fn introspect_token(
        &self,
        tenant: &TenantId,
        caller: ClientCredentialCheck<'_>,
        token: InspectedToken<'_>,
    ) -> Result<Introspection, StoreError> {
        // A deferred transaction requests no write lock. Every read below uses this one connection, so the
        // judgment comes from one committed snapshot. With SQLite in rollback-journal mode, a read that meets a
        // writer's exclusive lock waits under the connection's busy timeout. If the writer still holds the lock
        // when the timeout expires, the read fails as a store error, never as an inactive answer. No read uses
        // the pool, which would wait for the connection this transaction holds.
        let mut tx = self.pool.begin().await?;
        let judged =
            judge_introspection_tx(&mut tx, &tenant.0.to_string(), caller, token, now()).await?;
        tx.rollback().await?;
        // The expiry is settled only after the snapshot has ended, against a clock read afterwards.
        Ok(settle(judged, now()))
    }

    async fn purge_revocation_tombstones(
        &self,
        now_at: OffsetDateTime,
        limit: u32,
    ) -> Result<u64, StoreError> {
        // Each statement walks the expiry index and deletes at most `limit` expired rows of its table.
        let at = encode_ts(now_at);
        // Each statement autocommits independently; retain the first failure and attempt the rest.
        let mut conn = self.pool.acquire().await?;
        let mut deleted = 0_u64;
        let mut first_error = None;
        for statement in [
            "DELETE FROM access_token_revocations WHERE rowid IN (SELECT rowid FROM \
             access_token_revocations WHERE expires_at <= ?1 ORDER BY expires_at LIMIT ?2)",
            "DELETE FROM grant_revocations WHERE rowid IN (SELECT rowid FROM grant_revocations \
             WHERE expires_at <= ?1 ORDER BY expires_at LIMIT ?2)",
            "DELETE FROM service_token_revocations WHERE rowid IN (SELECT rowid FROM \
             service_token_revocations WHERE expires_at <= ?1 ORDER BY expires_at LIMIT ?2)",
        ] {
            match sqlx::query(statement)
                .bind(&at)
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
             created_at, retired_at, activate_at, sealed_public_jwk) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(key.kid)
        .bind(key.tenant_id.0.to_string())
        .bind(key.alg)
        .bind(key.sealed_private_key)
        .bind(key.public_jwk_json)
        .bind(encode_ts(key.created_at))
        .bind(key.retired_at.map(encode_ts))
        .bind(encode_ts(key.activate_at))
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
        // BEGIN IMMEDIATE takes the write lock before the existence check, so the check and the insert
        // cannot interleave with another writer. The audit event is appended only when the insert
        // stored the key.
        let tenant = key.tenant_id.0.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query(
            "INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, \
             created_at, retired_at, activate_at, sealed_public_jwk) \
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9 \
             WHERE NOT EXISTS (SELECT 1 FROM signing_keys WHERE tenant_id = ?2 AND alg = ?3 AND retired_at IS NULL)",
        )
        .bind(key.kid)
        .bind(&tenant)
        .bind(key.alg)
        .bind(key.sealed_private_key)
        .bind(key.public_jwk_json)
        .bind(encode_ts(key.created_at))
        .bind(key.retired_at.map(encode_ts))
        .bind(encode_ts(key.activate_at))
        .bind(key.sealed_public_jwk.clone())
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() != 1 {
            tx.commit().await?;
            return Ok(false);
        }
        audit_tx(&mut tx, &tenant, &audit, &encode_ts(now())).await?;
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
        let tenant_text = tenant.0.to_string();
        // BEGIN IMMEDIATE takes the write lock before the administrator is judged and before any row is read.
        // Nothing else can write until it commits, so one check is enough. A refusal rolls back on drop.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        if let RotationMode::Now(admin) = mode {
            require_administrator_tx(&mut tx, &tenant_text, admin, &audit).await?;
        }
        let rows = signing_keys_in_tx(&mut tx, &tenant_text, None).await?;
        let at = cut_micros(now());
        let scheduled = matches!(mode, RotationMode::Scheduled);
        let Some(plan) = plan_rotation(&rows, expected_kid, &successor, scheduled, at)? else {
            return Ok(KeyRotation::NotCurrent);
        };
        let ends_at = encode_ts(plan.activate_at);
        for kid in &plan.closed {
            sqlx::query(
                "UPDATE signing_keys SET retired_at = ?1 WHERE tenant_id = ?2 AND kid = ?3",
            )
            .bind(&ends_at)
            .bind(&tenant_text)
            .bind(kid)
            .execute(&mut *tx)
            .await?;
        }
        for (kid, alg) in &plan.erased {
            erase_private_tx(&mut tx, &tenant_text, kid).await?;
            let event = key_retire_audit(audit.actor.clone(), kid, alg);
            audit_tx(&mut tx, &tenant_text, &event, &encode_ts(at)).await?;
        }
        insert_signing_key_tx(&mut tx, &plan.successor).await?;
        audit_tx(&mut tx, &tenant_text, &audit, &encode_ts(at)).await?;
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
        let tenant_text = tenant.0.to_string();
        let stored = sqlx::query(
            "UPDATE signing_keys SET sealed_public_jwk = ?1 WHERE tenant_id = ?2 AND kid = ?3 \
             AND sealed_public_jwk IS NULL",
        )
        .bind(sealed)
        .bind(&tenant_text)
        .bind(kid)
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1;
        if stored {
            return Ok(true);
        }
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM signing_keys WHERE tenant_id = ?1 AND kid = ?2)",
        )
        .bind(&tenant_text)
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
        let tenant_text = tenant.0.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let rows = signing_keys_in_tx(&mut tx, &tenant_text, None).await?;
        let erased = plan_erasure(&rows, cut_micros(ended_by))?;
        let at = encode_ts(cut_micros(now()));
        for (kid, alg) in &erased {
            erase_private_tx(&mut tx, &tenant_text, kid).await?;
            let event = key_retire_audit(None, kid, alg);
            audit_tx(&mut tx, &tenant_text, &event, &at).await?;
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
             sealed_public_jwk FROM signing_keys WHERE tenant_id = ?1 AND retired_at IS NULL ORDER BY created_at, kid",
        )
        .bind(tenant.0.to_string())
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
        // BEGIN IMMEDIATE takes the write lock, which every rotation holds until it commits, so the read below sees
        // each rotation that committed before this call and none that is still open.
        let tenant_text = tenant.0.to_string();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let rows = signing_keys_in_tx(&mut tx, &tenant_text, usable_after.map(encode_ts)).await?;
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
             sealed_public_jwk FROM signing_keys WHERE tenant_id = ?1 \
             AND (?2 IS NULL OR retired_at IS NULL OR retired_at > ?2) ORDER BY created_at, kid",
        )
        .bind(tenant.0.to_string())
        .bind(usable_after.map(encode_ts))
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
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(tenant.0.to_string())
        .bind(encode_ts(now()))
        .bind(actor.map(|user| user.0.to_string()))
        .bind(action)
        .bind(detail.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn serving_in_memory_takes_no_lease() {
        // The filename prefix is sqlx's own for an in-memory database. If sqlx changes it, this fails and
        // the check in `open_serving` must follow.
        let SqliteStore { _lease: lease, .. } = SqliteStore::open_serving("sqlite::memory:", None)
            .await
            .expect("an in-memory database opens for serving");
        assert!(
            lease.is_none(),
            "an in-memory database has no file to lease"
        );
    }

    /// The query plan, one line per step, for a static `EXPLAIN QUERY PLAN` statement with three
    /// bound parameters.
    async fn plan(store: &SqliteStore, explain: &'static str) -> String {
        let rows = sqlx::query(explain)
            .bind("tenant")
            .bind("2026-01-01T00:00:00.000000000Z")
            .bind(100_i64)
            .fetch_all(&store.pool)
            .await
            .expect("explain");
        rows.iter()
            .map(|row| row.get::<String, _>("detail"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[tokio::test]
    async fn ceremony_cleanup_searches_the_expiry_index() {
        let store = SqliteStore::in_memory().await.expect("open");
        let plan = plan(
            &store,
            "EXPLAIN QUERY PLAN DELETE FROM webauthn_ceremonies WHERE rowid IN (\
             SELECT rowid FROM webauthn_ceremonies WHERE tenant_id = ?1 AND expires_at <= ?2 LIMIT ?3)",
        )
        .await;
        eprintln!("cleanup plan:\n{plan}");
        assert!(
            plan.contains(
                "SEARCH webauthn_ceremonies USING COVERING INDEX idx_ceremonies_tenant_expires"
            ) || plan
                .contains("SEARCH webauthn_ceremonies USING INDEX idx_ceremonies_tenant_expires"),
            "{plan}"
        );
        assert!(!plan.contains("SCAN webauthn_ceremonies"), "{plan}");
    }

    use std::time::Duration;

    /// The `sqlite:` URL of the database file in `dir`, created by the first connect.
    fn file_url(dir: &std::path::Path) -> String {
        format!("sqlite://{}?mode=rwc", dir.join("hatid.db").display())
    }

    /// Runs the migrations up to `version` only, as an earlier release would have left the file.
    async fn migrate_to(url: &str, version: i64) {
        let pool = SqlitePoolOptions::new()
            .connect(url)
            .await
            .expect("connect");
        migrator()
            .run_to(version, &pool)
            .await
            .expect("migrate to version");
        pool.close().await;
    }

    /// Each applied migration version with its row count, in order. A duplicate row would show as 2.
    async fn applied_rows(url: &str) -> Vec<(i64, i64)> {
        let pool = SqlitePoolOptions::new()
            .connect(url)
            .await
            .expect("connect");
        let rows = sqlx::query_as::<_, (i64, i64)>(
            "SELECT version, COUNT(*) FROM _sqlx_migrations WHERE success GROUP BY version ORDER BY version",
        )
        .fetch_all(&pool)
        .await
        .expect("read applied migrations");
        pool.close().await;
        rows
    }

    /// What a fully migrated database records: every compiled-in version, applied once.
    fn all_applied() -> Vec<(i64, i64)> {
        migrator()
            .migrations
            .iter()
            .map(|m| (m.version, 1))
            .collect()
    }

    #[tokio::test]
    async fn open_waits_for_a_migration_already_in_progress() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = file_url(dir.path());
        migrate_to(&url, 1).await;

        // A first start that holds the migration lock and has not committed yet.
        let holder_pool = SqlitePoolOptions::new()
            .connect(&url)
            .await
            .expect("connect");
        let mut holder = holder_pool.acquire().await.expect("acquire");
        let mut tx = holder
            .begin_with("BEGIN IMMEDIATE")
            .await
            .expect("take the lock");
        migrator()
            .run_direct(None, &mut *tx, false)
            .await
            .expect("migrate under the lock");

        let opener_url = url.clone();
        let opener = tokio::spawn(async move { SqliteStore::open(&opener_url).await.map(|_| ()) });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !opener.is_finished(),
            "a second first start must wait for the lock"
        );

        tx.commit().await.expect("commit");
        drop(holder);
        opener
            .await
            .expect("join")
            .expect("open once the lock is released");
        assert_eq!(applied_rows(&url).await, all_applied());
    }

    #[tokio::test]
    async fn interrupted_migration_leaves_no_trace_and_retries() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = file_url(dir.path());
        migrate_to(&url, 1).await;

        // A first start that migrates under the lock and is then interrupted: its work is rolled back.
        let holder_pool = SqlitePoolOptions::new()
            .connect(&url)
            .await
            .expect("connect");
        let mut holder = holder_pool.acquire().await.expect("acquire");
        let mut tx = holder
            .begin_with("BEGIN IMMEDIATE")
            .await
            .expect("take the lock");
        migrator()
            .run_direct(None, &mut *tx, false)
            .await
            .expect("migrate under the lock");
        tx.rollback().await.expect("roll back the interrupted run");
        drop(holder);

        SqliteStore::open(&url)
            .await
            .expect("retry after the interrupted run");
        assert_eq!(applied_rows(&url).await, all_applied());
    }

    #[tokio::test]
    async fn existing_database_upgrades_in_place() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = file_url(dir.path());
        migrate_to(&url, 1).await;
        let pool = SqlitePoolOptions::new()
            .connect(&url)
            .await
            .expect("connect");
        sqlx::query("INSERT INTO tenants (id, slug, issuer, created_at) VALUES ('t1', 'kept', 'https://issuer.example', '2026-01-01T00:00:00.000000000Z')")
            .execute(&pool)
            .await
            .expect("seed a row at version 1");
        pool.close().await;

        SqliteStore::open(&url)
            .await
            .expect("upgrade the existing database");
        assert_eq!(applied_rows(&url).await, all_applied());
    }

    /// Whether `column` exists on `table` in the database at `url`.
    async fn has_column(url: &str, table: &str, column: &str) -> bool {
        let pool = SqlitePoolOptions::new()
            .connect(url)
            .await
            .expect("connect");
        let found = sqlx::query("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2")
            .bind(table)
            .bind(column)
            .fetch_optional(&pool)
            .await
            .expect("read the table layout")
            .is_some();
        pool.close().await;
        found
    }

    /// The tenant slugs in the database at `url`.
    async fn tenant_slugs(url: &str) -> Vec<String> {
        let pool = SqlitePoolOptions::new()
            .connect(url)
            .await
            .expect("connect");
        let rows: Vec<(String,)> = sqlx::query_as("SELECT slug FROM tenants ORDER BY slug")
            .fetch_all(&pool)
            .await
            .expect("read tenants");
        pool.close().await;
        rows.into_iter().map(|(slug,)| slug).collect()
    }

    /// Seeds a tenant at version 1, the kind of row an existing deployment already holds.
    async fn seed_tenant(url: &str, slug: &str) {
        let pool = SqlitePoolOptions::new()
            .connect(url)
            .await
            .expect("connect");
        sqlx::query("INSERT INTO tenants (id, slug, issuer, created_at) VALUES (?1, ?2, 'https://issuer.example', '2026-01-01T00:00:00.000000000Z')")
            .bind(format!("id-{slug}"))
            .bind(slug)
            .execute(&pool)
            .await
            .expect("seed a tenant");
        pool.close().await;
    }

    /// Migration 3 fails while `webauthn_ceremonies` is absent. Migration 2 succeeds before it in
    /// the same run. The failed run must roll migration 2 back, and a retry after repair must
    /// apply both, keeping the seeded row.
    #[tokio::test]
    async fn failed_migration_rolls_back_and_retries_after_repair() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = file_url(dir.path());
        migrate_to(&url, 1).await;
        seed_tenant(&url, "kept").await;

        let pool = SqlitePoolOptions::new()
            .connect(&url)
            .await
            .expect("connect");
        sqlx::query("ALTER TABLE webauthn_ceremonies RENAME TO webauthn_ceremonies_held")
            .execute(&pool)
            .await
            .expect("hide the table migration 3 needs");
        pool.close().await;

        let result = SqliteStore::open(&url).await.map(|_| ());
        assert!(
            matches!(
                result,
                Err(StoreError::Migrate(
                    sqlx::migrate::MigrateError::ExecuteMigration(_, 3)
                ))
            ),
            "{result:?}"
        );
        assert_eq!(
            applied_rows(&url).await,
            vec![(1, 1)],
            "migration 2 must be rolled back"
        );
        assert!(
            !has_column(&url, "setup_tokens", "automatic").await,
            "migration 2's column must be rolled back"
        );

        let pool = SqlitePoolOptions::new()
            .connect(&url)
            .await
            .expect("connect");
        sqlx::query("ALTER TABLE webauthn_ceremonies_held RENAME TO webauthn_ceremonies")
            .execute(&pool)
            .await
            .expect("restore the table");
        pool.close().await;

        SqliteStore::open(&url).await.expect("retry after repair");
        assert_eq!(applied_rows(&url).await, all_applied());
        assert!(has_column(&url, "setup_tokens", "automatic").await);
        assert_eq!(tenant_slugs(&url).await, vec!["kept"]);
    }

    /// Read-only opens keep the migrator's own errors. A dirty row is reported as before.
    #[tokio::test]
    async fn read_only_open_reports_a_dirty_row() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = file_url(dir.path());
        migrate_to(&url, i64::MAX).await;
        let pool = SqlitePoolOptions::new()
            .connect(&url)
            .await
            .expect("connect");
        sqlx::query("UPDATE _sqlx_migrations SET success = 0 WHERE version = 2")
            .execute(&pool)
            .await
            .expect("mark migration 2 dirty");
        pool.close().await;

        let read_only = format!("sqlite://{}?mode=ro", dir.path().join("hatid.db").display());
        let result = SqliteStore::open(&read_only).await.map(|_| ());
        assert!(
            matches!(
                result,
                Err(StoreError::Migrate(sqlx::migrate::MigrateError::Dirty(2)))
            ),
            "{result:?}"
        );
    }

    /// Read-only opens of a database with a pending migration keep the migrator's own error, which
    /// comes from the write the migration needs.
    #[tokio::test]
    async fn read_only_open_reports_a_pending_migration() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = file_url(dir.path());
        migrate_to(&url, 1).await;
        seed_tenant(&url, "kept").await;

        let read_only = format!("sqlite://{}?mode=ro", dir.path().join("hatid.db").display());
        let result = SqliteStore::open(&read_only).await.map(|_| ());
        assert!(
            matches!(
                result,
                Err(StoreError::Migrate(
                    sqlx::migrate::MigrateError::ExecuteMigration(_, 2)
                ))
            ),
            "{result:?}"
        );
        assert_eq!(applied_rows(&url).await, vec![(1, 1)]);
    }

    /// Every expected migration is applied and successful, but an extra row is dirty. The migrator
    /// reports the dirty row, so the open must too, instead of skipping the check.
    #[tokio::test]
    async fn dirty_extra_row_is_reported_not_skipped() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = file_url(dir.path());
        migrate_to(&url, i64::MAX).await;
        let pool = SqlitePoolOptions::new()
            .connect(&url)
            .await
            .expect("connect");
        sqlx::query("INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) VALUES (99, 'interrupted', 0, x'00', -1)")
            .execute(&pool)
            .await
            .expect("record a dirty row");
        pool.close().await;

        let result = SqliteStore::open(&url).await.map(|_| ());
        assert!(
            matches!(
                result,
                Err(StoreError::Migrate(sqlx::migrate::MigrateError::Dirty(99)))
            ),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn read_only_open_of_a_migrated_database_still_works() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = file_url(dir.path());
        migrate_to(&url, i64::MAX).await;

        let read_only = format!("sqlite://{}?mode=ro", dir.path().join("hatid.db").display());
        SqliteStore::open(&read_only)
            .await
            .expect("read-only open of a current database");
    }

    #[tokio::test]
    async fn concurrent_first_starts_all_succeed_and_migrate_once() {
        for _ in 0..20 {
            let dir = tempfile::tempdir().expect("temp dir");
            let url = file_url(dir.path());
            let opens: Vec<_> = (0..8)
                .map(|_| {
                    let url = url.clone();
                    tokio::spawn(async move { SqliteStore::open(&url).await.map(|_| ()) })
                })
                .collect();
            for open in opens {
                open.await
                    .expect("join")
                    .expect("every concurrent first start succeeds");
            }
            assert_eq!(applied_rows(&url).await, all_applied());
        }
    }
}

#[cfg(test)]
mod refresh_family_tests {
    use std::time::Duration as StdDuration;

    use serde_json::json;
    use time::Duration;
    use uuid::Uuid;

    use super::*;
    use crate::store::hash_secret;

    const REDIRECT: &str = "http://127.0.0.1/callback";

    fn file_url(dir: &std::path::Path) -> String {
        format!("sqlite://{}?mode=rwc", dir.join("hatid.db").display())
    }

    fn new_user(username: &str) -> NewUser {
        NewUser {
            username: username.to_owned(),
            email: None,
            email_verified: false,
            display_name: None,
        }
    }

    fn client(id: &str) -> ClientRow {
        ClientRow {
            id_token_signed_response_alg: "ES256".to_owned(),
            target_client_id: None,
            id: id.to_owned(),
            name: id.to_owned(),
            client_type: "public".to_owned(),
            secret_hash: None,
            redirect_uris_json: "[]".to_owned(),
            grant_types_json: "[]".to_owned(),
            scopes_json: "[]".to_owned(),
            post_logout_redirect_uris_json: "[]".to_owned(),
            skip_consent: false,
        }
    }

    /// A public client that admits the test's authorization code: the grant, redirect URI and scope the
    /// code is redeemed with, and no consent step.
    fn admitted_client(id: &str) -> ClientRow {
        ClientRow {
            id_token_signed_response_alg: "ES256".to_owned(),
            redirect_uris_json: json!([REDIRECT]).to_string(),
            grant_types_json: json!(["authorization_code"]).to_string(),
            scopes_json: json!(["openid"]).to_string(),
            skip_consent: true,
            ..client(id)
        }
    }

    /// Redeems `hash` as the `hatid-cli` public client at `REDIRECT`, with no challenge and no successor.
    async fn redeem_hatid_cli(
        store: &SqliteStore,
        tenant: &TenantId,
        hash: &SecretHash,
        user: &UserId,
    ) -> Option<AuthCodeRow> {
        store
            .redeem_auth_code(
                tenant,
                hash,
                CodeBinding {
                    client_id: "hatid-cli",
                    grant: "authorization_code",
                    secret_hash: None,
                    redirect_uri: REDIRECT,
                    challenge: None,
                },
                None,
                AuditEvent {
                    actor: Some(user.clone()),
                    action: "token.issued".to_owned(),
                    detail: json!({ "client_id": "hatid-cli" }),
                },
            )
            .await
            .expect("redeem the code")
    }

    /// A code that expires one second after it is issued, and the lock holder that makes the
    /// redemption wait past that moment. A redemption computed its clock before it waited, so it must
    /// check the expiry again once it holds the write lock.
    #[tokio::test]
    async fn code_expiry_is_rechecked_after_waiting_for_the_write_lock() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = file_url(dir.path());
        let store = std::sync::Arc::new(SqliteStore::open(&url).await.expect("open"));
        let tenant = store
            .create_tenant("default", "https://issuer.example")
            .await
            .expect("tenant");
        let user = store
            .create_user(&tenant.id, new_user("alice"))
            .await
            .expect("user");
        store
            .upsert_client(&tenant.id, admitted_client("hatid-cli"))
            .await
            .expect("client");
        let code_for = |code_hash: SecretHash, expires_at: time::OffsetDateTime| AuthCodeRow {
            session_public_id: None,
            code_hash,
            tenant_id: tenant.id.clone(),
            client_id: "hatid-cli".to_owned(),
            user_id: user.id.clone(),
            redirect_uri: REDIRECT.to_owned(),
            scope: "openid".to_owned(),
            nonce: None,
            code_challenge: None,
            auth_time: now(),
            expires_at,
            used_at: None,
        };
        let hash = hash_secret("code-expiring");
        let expires_at = now() + Duration::seconds(1);
        store
            .create_auth_code(code_for(hash.clone(), expires_at))
            .await
            .expect("create code");

        // Control: under the same policy an unexpired code redeems, so the refusal below is the expiry alone.
        let live_hash = hash_secret("code-live");
        store
            .create_auth_code(code_for(live_hash.clone(), now() + Duration::minutes(1)))
            .await
            .expect("create live code");
        let live = redeem_hatid_cli(&store, &tenant.id, &live_hash, &user.id).await;
        assert!(
            live.is_some(),
            "an unexpired code under the same policy redeems"
        );

        // Another connection holds the write lock, so the redemption waits behind it.
        let holder_pool = SqlitePoolOptions::new()
            .connect(&url)
            .await
            .expect("holder");
        let mut holder = holder_pool.acquire().await.expect("acquire");
        let tx = holder
            .begin_with("BEGIN IMMEDIATE")
            .await
            .expect("take the write lock");

        let redeem_task = {
            let store = store.clone();
            let tenant_id = tenant.id.clone();
            let user_id = user.id.clone();
            let hash = hash.clone();
            tokio::spawn(async move {
                store
                    .redeem_auth_code(
                        &tenant_id,
                        &hash,
                        CodeBinding {
                            client_id: "hatid-cli",
                            grant: "authorization_code",
                            secret_hash: None,
                            redirect_uri: REDIRECT,
                            challenge: None,
                        },
                        None,
                        AuditEvent {
                            actor: Some(user_id),
                            action: "token.issued".to_owned(),
                            detail: json!({ "client_id": "hatid-cli" }),
                        },
                    )
                    .await
            })
        };
        // Hold the lock until the code's own deadline has passed, so the wait is bounded by the code's life.
        let until_expired = (expires_at - now()).max(Duration::ZERO) + Duration::milliseconds(200);
        tokio::time::sleep(StdDuration::try_from(until_expired).expect("a non-negative wait"))
            .await;
        tx.commit().await.expect("release the write lock");

        let outcome = redeem_task.await.expect("join").expect("redeem");
        assert!(
            outcome.is_none(),
            "a code that expired while the redemption waited for the lock is not spent"
        );
        let spent_at: Option<String> =
            sqlx::query_scalar("SELECT used_at FROM auth_codes WHERE code_hash = ?1")
                .bind(hash.as_str())
                .fetch_one(&store.pool)
                .await
                .expect("read the code");
        assert!(spent_at.is_none(), "the refused code is not marked used");
    }

    /// Rows from before the migration get families by their exact tuple. Two different tuples that
    /// would collide if the columns were joined with a separator stay in different families, and a
    /// replay of a legacy rotated token reaches its legacy sibling and nothing else.
    /// Seeds a version 3 database with one tenant, one user, three clients and the legacy rows the
    /// family backfill has to group.
    async fn seed_legacy_rows(pool: &SqlitePool, tenant_uuid: Uuid, user_uuid: Uuid) {
        let at = "2026-01-01T00:00:00.000000000Z";
        sqlx::query("INSERT INTO tenants (id, slug, issuer, issuer_locked, created_at) VALUES (?1, 'default', 'https://issuer.example', 0, ?2)")
        .bind(tenant_uuid.to_string())
        .bind(at)
        .execute(pool)
        .await
        .expect("tenant");
        sqlx::query(
            "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES (?1, ?2, 'user', ?3)",
        )
        .bind(user_uuid.to_string())
        .bind(tenant_uuid.to_string())
        .bind(at)
        .execute(pool)
        .await
        .expect("principal");
        sqlx::query("INSERT INTO users (id, tenant_id, username, email_verified, created_at) VALUES (?1, ?2, 'alice', 0, ?3)")
        .bind(user_uuid.to_string())
        .bind(tenant_uuid.to_string())
        .bind(at)
        .execute(pool)
        .await
        .expect("user");
        for client_id in ["hatid-cli", "c", "c:x"] {
            sqlx::query("INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, scopes_json, skip_consent) VALUES (?1, ?2, ?1, 'public', NULL, '[]', '[]', '[]', 0)")
            .bind(client_id)
            .bind(tenant_uuid.to_string())
            .execute(pool)
            .await
            .expect("client");
        }
        // (raw token, client, scope, rotated away?)
        let rows = [
            ("legacy-1", "hatid-cli", "openid offline_access", true),
            ("legacy-2", "hatid-cli", "openid offline_access", false),
            ("legacy-3", "hatid-cli", "openid", false),
            ("legacy-5", "c", "x:y", false),
            ("legacy-6", "c:x", "y", false),
        ];
        for (raw, client_id, scope, rotated) in rows {
            sqlx::query("INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, scope, auth_time, expires_at, revoked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, '2099-01-01T00:00:00.000000000Z', ?7)")
            .bind(hash_secret(raw).as_str())
            .bind(tenant_uuid.to_string())
            .bind(client_id)
            .bind(user_uuid.to_string())
            .bind(scope)
            .bind(at)
            .bind(rotated.then_some("2026-02-01T00:00:00.000000000Z"))
            .execute(pool)
            .await
            .expect("legacy refresh row");
        }
    }

    /// A binary from before `family_id` inserts refresh rows without it. On a migrated database that
    /// insert must fail and store nothing, and so must an update that blanks a family.
    #[tokio::test]
    async fn an_old_writer_cannot_store_a_refresh_row_without_a_family() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = file_url(dir.path());
        let tenant_uuid = Uuid::new_v4();
        let user_uuid = Uuid::new_v4();
        {
            let pool = SqlitePoolOptions::new()
                .connect(&url)
                .await
                .expect("connect");
            migrator()
                .run_to(3, &pool)
                .await
                .expect("migrate to version 3");
            seed_legacy_rows(&pool, tenant_uuid, user_uuid).await;
            pool.close().await;
        }
        let store = SqliteStore::open(&url).await.expect("migrate to version 4");

        // The column list an old binary uses: no family_id and no rotated_at.
        let inserted = sqlx::query(
            "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, scope, \
             auth_time, expires_at, revoked_at) VALUES ('old-writer', ?1, 'hatid-cli', ?2, \
             'openid', '2026-01-01T00:00:00.000000000Z', '2099-01-01T00:00:00.000000000Z', NULL)",
        )
        .bind(tenant_uuid.to_string())
        .bind(user_uuid.to_string())
        .execute(&store.pool)
        .await;
        let err = inserted.expect_err("an old writer's insert must be rejected");
        assert!(err.to_string().contains("family_id"), "{err}");
        let stored: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM refresh_tokens WHERE token_hash = 'old-writer'",
        )
        .fetch_one(&store.pool)
        .await
        .expect("count the old writer's row");
        assert_eq!(stored, 0, "the rejected insert persists nothing");

        let blanked = sqlx::query("UPDATE refresh_tokens SET family_id = '' WHERE token_hash = ?1")
            .bind(hash_secret("legacy-1").as_str())
            .execute(&store.pool)
            .await;
        let err = blanked.expect_err("a family cannot be blanked");
        assert!(err.to_string().contains("family_id"), "{err}");
        let family: String =
            sqlx::query_scalar("SELECT family_id FROM refresh_tokens WHERE token_hash = ?1")
                .bind(hash_secret("legacy-1").as_str())
                .fetch_one(&store.pool)
                .await
                .expect("read the family");
        assert!(family.starts_with("legacy:"), "{family}");
    }

    /// The built-in CLI registration as an upgraded database holds it.
    fn cli_client_row() -> ClientRow {
        ClientRow {
            id_token_signed_response_alg: "ES256".to_owned(),
            target_client_id: None,
            id: "hatid-cli".to_owned(),
            name: "hatid CLI".to_owned(),
            client_type: "public".to_owned(),
            secret_hash: None,
            redirect_uris_json: "[\"http://127.0.0.1/callback\"]".to_owned(),
            grant_types_json: "[\"authorization_code\",\"refresh_token\"]".to_owned(),
            scopes_json: "[\"openid\",\"offline_access\"]".to_owned(),
            post_logout_redirect_uris_json: "[]".to_owned(),
            skip_consent: true,
        }
    }

    #[tokio::test]
    async fn legacy_refresh_rows_are_grouped_by_their_exact_tuple() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = file_url(dir.path());
        let (tenant_uuid, user_uuid) = (Uuid::new_v4(), Uuid::new_v4());
        {
            let pool = SqlitePoolOptions::new()
                .connect(&url)
                .await
                .expect("connect");
            migrator()
                .run_to(3, &pool)
                .await
                .expect("migrate to version 3");
            seed_legacy_rows(&pool, tenant_uuid, user_uuid).await;
            pool.close().await;
        }

        let store = SqliteStore::open(&url).await.expect("migrate to version 4");
        // Register the built-in client so the legacy refresh grant remains admissible.
        store
            .upsert_client(&TenantId(tenant_uuid), cli_client_row())
            .await
            .expect("register the CLI client");
        let family = |raw: &'static str| {
            let pool = store.pool.clone();
            async move {
                sqlx::query_scalar::<_, String>(
                    "SELECT family_id FROM refresh_tokens WHERE token_hash = ?1",
                )
                .bind(hash_secret(raw).as_str())
                .fetch_one(&pool)
                .await
                .expect("family")
            }
        };
        let one = family("legacy-1").await;
        assert_eq!(
            one,
            family("legacy-2").await,
            "a tuple's rows share a family"
        );
        assert!(one.starts_with("legacy:"), "{one}");
        assert_ne!(
            one,
            family("legacy-3").await,
            "a different scope is another family"
        );
        assert_ne!(
            family("legacy-5").await,
            family("legacy-6").await,
            "tuples that collide when joined with a separator stay apart"
        );

        let rotated_at: Option<String> =
            sqlx::query_scalar("SELECT rotated_at FROM refresh_tokens WHERE token_hash = ?1")
                .bind(hash_secret("legacy-1").as_str())
                .fetch_one(&store.pool)
                .await
                .expect("rotated_at");
        assert!(
            rotated_at.is_some(),
            "a legacy revoked row is marked rotated"
        );

        let tenant = TenantId(tenant_uuid);
        let revoked = store
            .replay_refresh_token(
                &tenant,
                &hash_secret("legacy-1"),
                ClientCheck {
                    client_id: "hatid-cli",
                    grant: "refresh_token",
                    secret_hash: None,
                },
            )
            .await
            .expect("replay the legacy token");
        assert!(revoked, "the replayed legacy token revokes its family");
        for (raw, current) in [
            ("legacy-2", false),
            ("legacy-3", true),
            ("legacy-5", true),
            ("legacy-6", true),
        ] {
            let found = store
                .peek_refresh_token(&tenant, &hash_secret(raw))
                .await
                .expect("peek")
                .is_some();
            assert_eq!(found, current, "{raw}");
        }
    }
}

#[cfg(test)]
mod lifecycle_fixture_tests {
    use hatid::{TenantId, UserId};
    use serde_json::json;
    use time::Duration;
    use uuid::Uuid;

    use super::*;
    use crate::store::AdminAuthority;
    use crate::store::{
        AuditEvent, ClientRow, NewUser, StoreError, UserDelete, UserState, hash_secret, now,
    };

    const ISSUER: &str = "https://issuer.example.test";
    const CLIENT: &str = "hatid-cli";

    fn new_user(username: &str) -> NewUser {
        NewUser {
            username: username.to_owned(),
            email: None,
            email_verified: false,
            display_name: None,
        }
    }

    fn audit_as(admin: &UserId, action: &str) -> AuditEvent {
        AuditEvent {
            actor: Some(admin.clone()),
            action: action.to_owned(),
            detail: json!({}),
        }
    }

    /// Makes a new enabled administrator of `tenant` and returns the authority it acts under.
    async fn administrator(store: &SqliteStore, tenant: &TenantId) -> AdminAuthority {
        let name = format!("admin-{}", Uuid::new_v4().simple());
        let admin = store
            .create_user(tenant, new_user(&name))
            .await
            .expect("administrator")
            .id;
        let admins = store
            .ensure_group(tenant, ADMINS_GROUP)
            .await
            .expect("administrators group");
        store
            .add_member(&admins, &admin)
            .await
            .expect("make an administrator");
        AdminAuthority {
            session: None,
            access: None,
            admin,
            access_generation: 0,
        }
    }

    /// Runs one raw write whose values are all text. Used only for fixtures, to put rows in place that
    /// the store methods refuse to write.
    async fn raw_write(pool: &SqlitePool, sql: &'static str, values: &[String]) {
        let mut query = sqlx::query(sql);
        for value in values {
            query = query.bind(value.clone());
        }
        query.execute(pool).await.expect("raw fixture write");
    }

    /// A tenant with the built-in CLI client, and a user `alice` who has been disabled.
    async fn disabled_alice(store: &SqliteStore) -> (TenantId, UserId) {
        let tenant = store
            .create_tenant("default", ISSUER)
            .await
            .expect("tenant")
            .id;
        store
            .upsert_client(
                &tenant,
                ClientRow {
                    id_token_signed_response_alg: "ES256".to_owned(),
                    target_client_id: None,
                    id: CLIENT.to_owned(),
                    name: "hatid CLI".to_owned(),
                    client_type: "public".to_owned(),
                    secret_hash: None,
                    redirect_uris_json: "[\"http://127.0.0.1/callback\"]".to_owned(),
                    grant_types_json: "[\"authorization_code\",\"refresh_token\"]".to_owned(),
                    scopes_json: "[\"openid\",\"offline_access\"]".to_owned(),
                    post_logout_redirect_uris_json: "[]".to_owned(),
                    skip_consent: true,
                },
            )
            .await
            .expect("client");
        let alice = store
            .create_user(&tenant, new_user("alice"))
            .await
            .expect("alice")
            .id;
        let by = administrator(store, &tenant).await;
        let outcome = store
            .set_user_enabled_audited(
                &tenant,
                &alice,
                false,
                &by,
                audit_as(&by.admin, "user.disable"),
            )
            .await
            .expect("disable");
        assert!(matches!(outcome, UserState::Changed(_)), "{outcome:?}");
        (tenant, alice)
    }

    /// Writes the live rows a disabled user must never hold, straight into the tables, as corruption or an
    /// out-of-band write would leave them. Returns the ceremony's ID.
    async fn write_live_rows_past_the_guard(
        pool: &SqlitePool,
        tenant: &TenantId,
        user: &UserId,
    ) -> Uuid {
        let (tenant, user) = (tenant.0.to_string(), user.0.to_string());
        let now_text = encode_ts(now());
        let later = encode_ts(now() + Duration::hours(1));
        let ceremony = Uuid::new_v4();
        raw_write(
            pool,
            "INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at, public_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            &[
                hash_secret("raw-session").as_str().to_owned(),
                tenant.clone(),
                user.clone(),
                now_text.clone(),
                later.clone(),
                Uuid::new_v4().to_string(),
            ],
        )
        .await;
        raw_write(
            pool,
            "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, \
             nonce, code_challenge, auth_time, expires_at, used_at) \
             VALUES (?1, ?2, 'hatid-cli', ?3, 'http://127.0.0.1/callback', 'openid', NULL, NULL, ?4, ?5, NULL)",
            &[
                hash_secret("raw-code").as_str().to_owned(),
                tenant.clone(),
                user.clone(),
                now_text.clone(),
                later.clone(),
            ],
        )
        .await;
        raw_write(
            pool,
            "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, family_id, scope, \
             auth_time, expires_at, revoked_at) \
             VALUES (?1, ?2, 'hatid-cli', ?3, 'family-raw', 'openid offline_access', ?4, ?5, NULL)",
            &[
                hash_secret("raw-refresh").as_str().to_owned(),
                tenant.clone(),
                user.clone(),
                now_text.clone(),
                later.clone(),
            ],
        )
        .await;
        raw_write(
            pool,
            "INSERT INTO enrollment_tokens (token_hash, tenant_id, user_id, created_at, expires_at, \
             used_at, revoked_at) VALUES (?1, ?2, ?3, ?4, ?5, NULL, NULL)",
            &[
                hash_secret("raw-enroll").as_str().to_owned(),
                tenant.clone(),
                user.clone(),
                now_text,
                later.clone(),
            ],
        )
        .await;
        raw_write(
            pool,
            "INSERT INTO webauthn_ceremonies (id, tenant_id, kind, state_json, user_id, expires_at) \
             VALUES (?1, ?2, 'authenticate', '{}', ?3, ?4)",
            &[ceremony.to_string(), tenant, user, later],
        )
        .await;
        ceremony
    }

    /// Rows written past the guard are ended by re-enabling. None of them can be used afterwards.
    #[tokio::test]
    async fn sqlite_reenable_ends_live_rows_written_past_the_guard() {
        let store = SqliteStore::in_memory().await.expect("open");
        let (tenant, alice) = disabled_alice(&store).await;
        let ceremony =
            write_live_rows_past_the_guard(store.pool_for_tests(), &tenant, &alice).await;
        assert!(
            store
                .get_session(&tenant, &hash_secret("raw-session"))
                .await
                .expect("get session")
                .is_none(),
            "a disabled user's raw session is not read"
        );
        let by = administrator(&store, &tenant).await;
        let outcome = store
            .set_user_enabled_audited(
                &tenant,
                &alice,
                true,
                &by,
                audit_as(&by.admin, "user.enable"),
            )
            .await
            .expect("enable");
        assert!(matches!(outcome, UserState::Changed(_)), "{outcome:?}");
        assert!(
            store
                .get_session(&tenant, &hash_secret("raw-session"))
                .await
                .expect("get session")
                .is_none(),
            "re-enabling does not revive a session"
        );
        assert!(
            store
                .peek_auth_code(&tenant, &hash_secret("raw-code"))
                .await
                .expect("peek code")
                .is_none(),
            "re-enabling does not revive an authorization code"
        );
        assert!(
            store
                .peek_refresh_token(&tenant, &hash_secret("raw-refresh"))
                .await
                .expect("peek refresh")
                .is_none(),
            "re-enabling does not revive a refresh token"
        );
        assert!(
            store
                .peek_enrollment(&tenant, &hash_secret("raw-enroll"))
                .await
                .expect("peek enrollment")
                .is_none(),
            "re-enabling does not revive an enrollment link"
        );
        assert!(
            store
                .take_ceremony(&tenant, ceremony, "authenticate")
                .await
                .expect("take ceremony")
                .is_none(),
            "re-enabling does not revive a user's ceremony"
        );
    }

    /// Applies the migrations up to `version` only, as the release before them left the file.
    async fn migrate_to(url: &str, version: i64) {
        let pool = SqlitePoolOptions::new()
            .connect(url)
            .await
            .expect("connect");
        migrator()
            .run_to(version, &pool)
            .await
            .expect("migrate to version");
        pool.close().await;
    }

    /// A file written by the release before 0007 keeps every account enabled at generation zero, and each
    /// account keeps its details and its username.
    #[tokio::test]
    async fn sqlite_0007_upgrade_keeps_legacy_accounts_enabled_with_their_details() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = format!(
            "sqlite://{}?mode=rwc",
            dir.path().join("hatid.db").display()
        );
        migrate_to(&url, 6).await;
        let tenant = TenantId(Uuid::new_v4());
        let alice = UserId(Uuid::new_v4());
        let pool = SqlitePoolOptions::new()
            .connect(&url)
            .await
            .expect("connect");
        let at = encode_ts(now());
        raw_write(
            &pool,
            "INSERT INTO tenants (id, slug, issuer, created_at) VALUES (?1, 'default', ?2, ?3)",
            &[tenant.0.to_string(), ISSUER.to_owned(), at.clone()],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES (?1, ?2, 'user', ?3)",
            &[alice.0.to_string(), tenant.0.to_string(), at.clone()],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO users (id, tenant_id, username, email, email_verified, display_name, created_at) \
             VALUES (?1, ?2, 'alice', 'alice@example.test', 1, 'Alice', ?3)",
            &[alice.0.to_string(), tenant.0.to_string(), at],
        )
        .await;
        pool.close().await;

        let store = SqliteStore::open(&url)
            .await
            .expect("open upgrades to 0007");
        let row = store
            .get_user(&tenant, &alice)
            .await
            .expect("get user")
            .expect("alice survives the upgrade");
        assert!(row.enabled, "a legacy account stays enabled");
        assert_eq!(
            row.access_generation, 0,
            "a legacy account starts at generation zero"
        );
        assert_eq!(row.username, "alice");
        assert_eq!(row.email.as_deref(), Some("alice@example.test"));
        assert!(row.email_verified, "verification is kept");
        assert_eq!(row.display_name.as_deref(), Some("Alice"));
        let clash = store.create_user(&tenant, new_user("alice")).await;
        assert!(
            matches!(clash, Err(StoreError::Conflict(_))),
            "username uniqueness survives the upgrade: {clash:?}"
        );
    }

    /// A file written by the release before 0008 keeps its sessions and their cookie hashes, their expiry
    /// instants, and its grants. Each session gains its own random public ID, and no legacy grant is linked.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one upgrade case states each preserved row and its check in order"
    )]
    async fn sqlite_0008_upgrade_keeps_sessions_cookies_lifetimes_and_grants() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = format!(
            "sqlite://{}?mode=rwc",
            dir.path().join("hatid.db").display()
        );
        migrate_to(&url, 7).await;
        let tenant = TenantId(Uuid::new_v4());
        let alice = UserId(Uuid::new_v4());
        let pool = SqlitePoolOptions::new()
            .connect(&url)
            .await
            .expect("connect");
        let at = now();
        let issued = encode_ts(at);
        let created = encode_ts(at - Duration::hours(2));
        let live_until = encode_ts(at + Duration::hours(1));
        let expired_at = encode_ts(at - Duration::hours(1));
        let code_until = encode_ts(at + Duration::minutes(10));
        let refresh_until = encode_ts(at + Duration::days(1));
        raw_write(
            &pool,
            "INSERT INTO tenants (id, slug, issuer, created_at) VALUES (?1, 'default', ?2, ?3)",
            &[tenant.0.to_string(), ISSUER.to_owned(), issued.clone()],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES (?1, ?2, 'user', ?3)",
            &[alice.0.to_string(), tenant.0.to_string(), issued.clone()],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO users (id, tenant_id, username, created_at) VALUES (?1, ?2, 'alice', ?3)",
            &[alice.0.to_string(), tenant.0.to_string(), issued.clone()],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
             grant_types_json, scopes_json, skip_consent) \
             VALUES ('hatid-cli', ?1, 'CLI', 'public', NULL, '[]', '[]', '[]', 0)",
            &[tenant.0.to_string()],
        )
        .await;
        for (raw, expires) in [
            ("legacy-live", &live_until),
            ("legacy-expired", &expired_at),
        ] {
            raw_write(
                &pool,
                "INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    hash_secret(raw).as_str().to_owned(),
                    tenant.0.to_string(),
                    alice.0.to_string(),
                    created.clone(),
                    expires.clone(),
                ],
            )
            .await;
        }
        raw_write(
            &pool,
            "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, \
             nonce, code_challenge, auth_time, expires_at, used_at) \
             VALUES (?1, ?2, 'hatid-cli', ?3, 'http://127.0.0.1/callback', 'openid', NULL, NULL, ?4, ?5, NULL)",
            &[
                hash_secret("legacy-code").as_str().to_owned(),
                tenant.0.to_string(),
                alice.0.to_string(),
                issued.clone(),
                code_until.clone(),
            ],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, family_id, scope, \
             auth_time, expires_at, revoked_at, rotated_at) \
             VALUES (?1, ?2, 'hatid-cli', ?3, 'legacy:one', 'openid offline_access', ?4, ?5, NULL, NULL)",
            &[
                hash_secret("legacy-refresh").as_str().to_owned(),
                tenant.0.to_string(),
                alice.0.to_string(),
                issued.clone(),
                refresh_until.clone(),
            ],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, family_id, scope, \
             auth_time, expires_at, revoked_at, rotated_at) \
             VALUES (?1, ?2, 'hatid-cli', ?3, 'legacy:two', 'openid offline_access', ?4, ?5, ?4, ?4)",
            &[
                hash_secret("legacy-rotated").as_str().to_owned(),
                tenant.0.to_string(),
                alice.0.to_string(),
                issued.clone(),
                refresh_until.clone(),
            ],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, family_id, scope, \
             auth_time, expires_at, revoked_at, rotated_at) \
             VALUES (?1, ?2, 'hatid-cli', ?3, 'legacy:three', 'openid offline_access', ?4, ?5, ?4, NULL)",
            &[
                hash_secret("legacy-revoked").as_str().to_owned(),
                tenant.0.to_string(),
                alice.0.to_string(),
                issued.clone(),
                refresh_until.clone(),
            ],
        )
        .await;
        pool.close().await;

        let store = SqliteStore::open(&url)
            .await
            .expect("open upgrades to 0008");
        let pool = store.pool_for_tests();

        let mut public_ids = Vec::new();
        for (raw, expires) in [
            ("legacy-live", &live_until),
            ("legacy-expired", &expired_at),
        ] {
            let (public, stored_expires, revoked): (String, String, Option<String>) =
                sqlx::query_as(
                    "SELECT public_id, expires_at, revoked_at FROM sessions WHERE id_hash = ?1",
                )
                .bind(hash_secret(raw).as_str())
                .fetch_one(pool)
                .await
                .expect("legacy session survives");
            assert_eq!(
                &stored_expires, expires,
                "a legacy expiry instant is unchanged"
            );
            assert!(revoked.is_none(), "an upgrade revokes nothing");
            let id = Uuid::parse_str(&public).expect("public ID is a UUID");
            assert_eq!(id.get_version_num(), 4, "public ID is a version 4 UUID");
            public_ids.push(public);
        }
        assert_ne!(
            public_ids[0], public_ids[1],
            "each legacy session gets its own public ID"
        );
        assert!(
            store
                .get_session(&tenant, &hash_secret("legacy-live"))
                .await
                .expect("get live")
                .is_some(),
            "a legacy cookie still signs in after the upgrade"
        );
        assert!(
            store
                .get_session(&tenant, &hash_secret("legacy-expired"))
                .await
                .expect("get expired")
                .is_none(),
            "an expired legacy cookie still does not sign in"
        );

        let (code_expires, code_used, code_link): (String, Option<String>, Option<String>) =
            sqlx::query_as(
                "SELECT expires_at, used_at, session_public_id FROM auth_codes WHERE code_hash = ?1",
            )
            .bind(hash_secret("legacy-code").as_str())
            .fetch_one(pool)
            .await
            .expect("legacy code survives");
        assert_eq!(code_expires, code_until, "a legacy code keeps its lifetime");
        assert!(code_used.is_none());
        assert!(
            code_link.is_none(),
            "a legacy code is not guessed onto a session"
        );

        let (refresh_expires, refresh_revoked, family, refresh_link): (
            String,
            Option<String>,
            String,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT expires_at, revoked_at, family_id, session_public_id FROM refresh_tokens \
             WHERE token_hash = ?1",
        )
        .bind(hash_secret("legacy-refresh").as_str())
        .fetch_one(pool)
        .await
        .expect("legacy refresh survives");
        assert_eq!(
            refresh_expires, refresh_until,
            "a legacy refresh keeps its lifetime"
        );
        assert!(refresh_revoked.is_none());
        assert_eq!(family, "legacy:one", "the family is unchanged");
        assert!(
            refresh_link.is_none(),
            "a legacy refresh is not guessed onto a session"
        );
        assert!(
            store
                .peek_refresh_token(&tenant, &hash_secret("legacy-refresh"))
                .await
                .expect("peek legacy refresh")
                .is_some(),
            "a legacy refresh token is still current after the upgrade"
        );
        for (raw, rotated_want, revoked_want) in [
            ("legacy-rotated", Some(&issued), Some(&issued)),
            ("legacy-revoked", None, Some(&issued)),
        ] {
            let (rotated, revoked): (Option<String>, Option<String>) = sqlx::query_as(
                "SELECT rotated_at, revoked_at FROM refresh_tokens WHERE token_hash = ?1",
            )
            .bind(hash_secret(raw).as_str())
            .fetch_one(pool)
            .await
            .expect("legacy refresh row survives");
            assert_eq!(
                rotated.as_ref(),
                rotated_want,
                "{raw}: the upgrade keeps rotated_at"
            );
            assert_eq!(
                revoked.as_ref(),
                revoked_want,
                "{raw}: the upgrade keeps revoked_at"
            );
        }
    }

    /// After the upgrade, a binary from before 0008 cannot store a session, since its insert names no public
    /// ID. Its grant inserts, which name no link, still store unlinked rows.
    #[tokio::test]
    async fn sqlite_0008_old_writer_session_insert_is_refused_grants_still_store() {
        let store = SqliteStore::in_memory().await.expect("open");
        let tenant = store
            .create_tenant("default", ISSUER)
            .await
            .expect("tenant")
            .id;
        let alice = store
            .create_user(&tenant, new_user("alice"))
            .await
            .expect("alice")
            .id;
        let pool = store.pool_for_tests();
        let old_session = sqlx::query(
            "INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(hash_secret("old-writer-cookie").as_str())
        .bind(tenant.0.to_string())
        .bind(alice.0.to_string())
        .bind(encode_ts(now()))
        .bind(encode_ts(now() + Duration::hours(1)))
        .execute(pool)
        .await;
        assert!(
            old_session.is_err(),
            "an old-writer session insert with no public ID is refused"
        );
        let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE tenant_id = ?1")
            .bind(tenant.0.to_string())
            .fetch_one(pool)
            .await
            .expect("count sessions");
        assert_eq!(stored, 0, "nothing was stored by the refused insert");

        sqlx::query(
            "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
             grant_types_json, scopes_json, skip_consent) \
             VALUES ('hatid-cli', ?1, 'CLI', 'public', NULL, '[]', '[]', '[]', 0)",
        )
        .bind(tenant.0.to_string())
        .execute(pool)
        .await
        .expect("client seed");
        // A code with no session link is the old writer's grant shape, and it still stores.
        sqlx::query(
            "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, \
             nonce, code_challenge, auth_time, expires_at, used_at) \
             VALUES (?1, ?2, 'hatid-cli', ?3, 'http://127.0.0.1/callback', 'openid', NULL, NULL, ?4, ?5, NULL)",
        )
        .bind(hash_secret("old-writer-code").as_str())
        .bind(tenant.0.to_string())
        .bind(alice.0.to_string())
        .bind(encode_ts(now()))
        .bind(encode_ts(now() + Duration::minutes(10)))
        .execute(pool)
        .await
        .expect("an old-writer grant without a link still stores");
        sqlx::query(
            "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, family_id, scope, \
             auth_time, expires_at, revoked_at, rotated_at) \
             VALUES (?1, ?2, 'hatid-cli', ?3, 'old-writer-family', 'openid offline_access', ?4, ?5, NULL, NULL)",
        )
        .bind(hash_secret("old-writer-refresh").as_str())
        .bind(tenant.0.to_string())
        .bind(alice.0.to_string())
        .bind(encode_ts(now()))
        .bind(encode_ts(now() + Duration::days(1)))
        .execute(pool)
        .await
        .expect("an old-writer refresh token without a link still stores");
        assert!(
            store
                .peek_refresh_token(&tenant, &hash_secret("old-writer-refresh"))
                .await
                .expect("peek")
                .is_some(),
            "the unlinked refresh token is current"
        );
    }

    /// A grant's session link must name a session of its own user. A link to another user's session, even in
    /// the same tenant, is refused by the composite foreign key.
    #[tokio::test]
    async fn sqlite_grant_link_must_name_a_session_of_its_own_user() {
        let store = SqliteStore::in_memory().await.expect("open");
        let tenant = store
            .create_tenant("default", ISSUER)
            .await
            .expect("tenant")
            .id;
        let alice = store
            .create_user(&tenant, new_user("alice"))
            .await
            .expect("alice")
            .id;
        let bob = store
            .create_user(&tenant, new_user("bob"))
            .await
            .expect("bob")
            .id;
        let pool = store.pool_for_tests();
        store
            .create_session(SessionRow {
                id_hash: hash_secret("alice-cookie"),
                tenant_id: tenant.clone(),
                user_id: alice.clone(),
                created_at: now(),
                expires_at: now() + Duration::hours(1),
            })
            .await
            .expect("alice session");
        let alice_public: String =
            sqlx::query_scalar("SELECT public_id FROM sessions WHERE id_hash = ?1")
                .bind(hash_secret("alice-cookie").as_str())
                .fetch_one(pool)
                .await
                .expect("alice public id");
        sqlx::query(
            "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
             grant_types_json, scopes_json, skip_consent) \
             VALUES ('hatid-cli', ?1, 'CLI', 'public', NULL, '[]', '[]', '[]', 0)",
        )
        .bind(tenant.0.to_string())
        .execute(pool)
        .await
        .expect("client seed");
        let misdirected = sqlx::query(
            "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, \
             nonce, code_challenge, auth_time, expires_at, used_at, session_public_id) \
             VALUES (?1, ?2, 'hatid-cli', ?3, 'http://127.0.0.1/callback', 'openid', NULL, NULL, ?4, ?5, NULL, ?6)",
        )
        .bind(hash_secret("misdirected-code").as_str())
        .bind(tenant.0.to_string())
        .bind(bob.0.to_string())
        .bind(encode_ts(now()))
        .bind(encode_ts(now() + Duration::minutes(10)))
        .bind(&alice_public)
        .execute(pool)
        .await;
        assert!(
            misdirected.is_err(),
            "a grant of bob cannot name alice's session"
        );
    }

    /// The explicit-revocation check reads only `revoked_at`. An expired session that was never revoked is
    /// not revoked; a foreign or missing session is not revoked either, which is reported as `false`; an
    /// explicit revocation makes the expired session read as revoked.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one case states each check of the explicit-revocation contract in order"
    )]
    async fn sqlite_session_not_revoked_ignores_expiry_and_missing_is_false() {
        let store = SqliteStore::in_memory().await.expect("open");
        let tenant = store
            .create_tenant("default", ISSUER)
            .await
            .expect("tenant")
            .id;
        let alice = store
            .create_user(&tenant, new_user("alice"))
            .await
            .expect("alice")
            .id;
        let bob = store
            .create_user(&tenant, new_user("bob"))
            .await
            .expect("bob")
            .id;
        store
            .create_session(SessionRow {
                id_hash: hash_secret("live-cookie"),
                tenant_id: tenant.clone(),
                user_id: alice.clone(),
                created_at: now(),
                expires_at: now() + Duration::hours(1),
            })
            .await
            .expect("live session");
        store
            .create_session(SessionRow {
                id_hash: hash_secret("expired-cookie"),
                tenant_id: tenant.clone(),
                user_id: alice.clone(),
                created_at: now() - Duration::hours(2),
                expires_at: now() - Duration::hours(1),
            })
            .await
            .expect("expired session");
        let pool = store.pool_for_tests();
        let public_of = |raw: &'static str| {
            sqlx::query_scalar::<_, String>("SELECT public_id FROM sessions WHERE id_hash = ?1")
                .bind(hash_secret(raw).as_str().to_owned())
                .fetch_one(pool)
        };
        let live = Uuid::parse_str(&public_of("live-cookie").await.expect("live public id"))
            .expect("uuid");
        let expired = Uuid::parse_str(
            &public_of("expired-cookie")
                .await
                .expect("expired public id"),
        )
        .expect("uuid");

        assert!(
            store
                .session_not_revoked(&tenant, &alice, expired)
                .await
                .expect("expired check"),
            "an expired session that was never revoked is not revoked"
        );
        assert!(
            store
                .session_not_revoked(&tenant, &alice, live)
                .await
                .expect("live check")
        );
        assert!(
            !store
                .session_not_revoked(&tenant, &bob, expired)
                .await
                .expect("foreign check"),
            "another user's session reads as not live here"
        );
        assert!(
            !store
                .session_not_revoked(&tenant, &alice, Uuid::new_v4())
                .await
                .expect("missing check"),
            "a missing session is false"
        );

        let outcome = store
            .revoke_session_audited(
                &tenant,
                &alice,
                expired,
                crate::store::SessionActor::SelfSession {
                    current: &hash_secret("live-cookie"),
                },
                AuditEvent {
                    actor: Some(alice.clone()),
                    action: "session.revoke".to_owned(),
                    detail: serde_json::json!({}),
                },
            )
            .await
            .expect("revoke the expired session");
        assert!(
            matches!(outcome, crate::store::SessionRevocation::Revoked(_)),
            "{outcome:?}"
        );
        assert!(
            !store
                .session_not_revoked(&tenant, &alice, expired)
                .await
                .expect("revoked check"),
            "an explicitly revoked expired session is revoked"
        );
        assert!(
            store
                .session_not_revoked(&tenant, &alice, live)
                .await
                .expect("live still check"),
            "the acting session stays live"
        );
    }

    /// The self actor's session must have begun by now, as well as being unexpired and unrevoked. A session
    /// whose start is in the future does not authorize a revocation.
    #[tokio::test]
    async fn sqlite_self_actor_session_must_have_begun() {
        let store = SqliteStore::in_memory().await.expect("open");
        let tenant = store
            .create_tenant("default", ISSUER)
            .await
            .expect("tenant")
            .id;
        let alice = store
            .create_user(&tenant, new_user("alice"))
            .await
            .expect("alice")
            .id;
        store
            .create_session(SessionRow {
                id_hash: hash_secret("future-cookie"),
                tenant_id: tenant.clone(),
                user_id: alice.clone(),
                created_at: now() + Duration::hours(1),
                expires_at: now() + Duration::hours(2),
            })
            .await
            .expect("future session");
        store
            .create_session(SessionRow {
                id_hash: hash_secret("other-cookie"),
                tenant_id: tenant.clone(),
                user_id: alice.clone(),
                created_at: now(),
                expires_at: now() + Duration::hours(1),
            })
            .await
            .expect("other session");
        let pool = store.pool_for_tests();
        let other: String = sqlx::query_scalar("SELECT public_id FROM sessions WHERE id_hash = ?1")
            .bind(hash_secret("other-cookie").as_str().to_owned())
            .fetch_one(pool)
            .await
            .expect("other public id");
        let outcome = store
            .revoke_session_audited(
                &tenant,
                &alice,
                Uuid::parse_str(&other).expect("uuid"),
                crate::store::SessionActor::SelfSession {
                    current: &hash_secret("future-cookie"),
                },
                AuditEvent {
                    actor: Some(alice.clone()),
                    action: "session.revoke".to_owned(),
                    detail: serde_json::json!({}),
                },
            )
            .await
            .expect("attempt from a session that has not begun");
        assert_eq!(outcome, crate::store::SessionRevocation::Refused);
    }

    /// Deleting a user removes that user's external identities. The principal row stays as the tombstone
    /// that the user's audit events still name.
    #[tokio::test]
    async fn sqlite_delete_removes_external_identities_and_keeps_the_principal() {
        let store = SqliteStore::in_memory().await.expect("open");
        let tenant = store
            .create_tenant("default", ISSUER)
            .await
            .expect("tenant")
            .id;
        let alice = store
            .create_user(&tenant, new_user("alice"))
            .await
            .expect("alice")
            .id;
        raw_write(
            store.pool_for_tests(),
            "INSERT INTO external_identities (id, tenant_id, user_id, provider, subject) \
             VALUES (?1, ?2, ?3, 'oidc', 'subject-1')",
            &[
                Uuid::new_v4().to_string(),
                tenant.0.to_string(),
                alice.0.to_string(),
            ],
        )
        .await;
        let by = administrator(&store, &tenant).await;
        let outcome = store
            .delete_user_audited(&tenant, &alice, &by, audit_as(&by.admin, "user.delete"))
            .await
            .expect("delete");
        assert_eq!(outcome, UserDelete::Deleted);
        let identities: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM external_identities WHERE user_id = ?1")
                .bind(alice.0.to_string())
                .fetch_one(store.pool_for_tests())
                .await
                .expect("count identities");
        assert_eq!(identities, 0, "the external identity goes with the user");
        let principals: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM principals WHERE id = ?1")
            .bind(alice.0.to_string())
            .fetch_one(store.pool_for_tests())
            .await
            .expect("count principals");
        assert_eq!(principals, 1, "the principal stays as the tombstone");
    }

    /// A file written before 0010 gives every existing client an empty post-logout list. A writer from before 0010
    /// that omits the column still inserts, and its row reads as an empty list too.
    #[tokio::test]
    async fn sqlite_0010_upgrade_gives_existing_clients_an_empty_post_logout_list() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = format!(
            "sqlite://{}?mode=rwc",
            dir.path().join("hatid.db").display()
        );
        migrate_to(&url, 9).await;
        let tenant = Uuid::new_v4().to_string();
        let pool = SqlitePoolOptions::new()
            .connect(&url)
            .await
            .expect("connect");
        sqlx::query(
            "INSERT INTO tenants (id, slug, issuer, created_at) VALUES (?1, 'default', ?2, ?3)",
        )
        .bind(&tenant)
        .bind(ISSUER)
        .bind(encode_ts(now()))
        .execute(&pool)
        .await
        .expect("tenant");
        sqlx::query(
            "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
             grant_types_json, scopes_json, skip_consent) VALUES ('legacy-app', ?1, 'Legacy', 'public', NULL, \
             '[\"https://app.example/cb\"]', '[\"authorization_code\"]', '[\"openid\"]', 1)",
        )
        .bind(&tenant)
        .execute(&pool)
        .await
        .expect("a 0009 writer inserts a client");
        pool.close().await;

        let store = SqliteStore::open(&url)
            .await
            .expect("open upgrades to 0010");
        let pool = store.pool_for_tests();
        let stored: String = sqlx::query_scalar(
            "SELECT post_logout_redirect_uris_json FROM clients WHERE id = 'legacy-app'",
        )
        .fetch_one(pool)
        .await
        .expect("read the upgraded client");
        assert_eq!(
            stored, "[]",
            "an existing client keeps no post-logout redirects"
        );

        sqlx::query(
            "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
             grant_types_json, scopes_json, skip_consent) VALUES ('old-writer', ?1, 'Old', 'public', NULL, \
             '[\"https://app.example/cb\"]', '[\"authorization_code\"]', '[\"openid\"]', 1)",
        )
        .bind(&tenant)
        .execute(pool)
        .await
        .expect("a writer from before 0010 omits the column and still inserts");
        let defaulted: String = sqlx::query_scalar(
            "SELECT post_logout_redirect_uris_json FROM clients WHERE id = 'old-writer'",
        )
        .fetch_one(pool)
        .await
        .expect("read the defaulted client");
        assert_eq!(defaulted, "[]");

        let recorded: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 10 AND success",
        )
        .fetch_one(pool)
        .await
        .expect("count migration 0010");
        assert_eq!(recorded, 1, "migration 0010 is recorded once");
    }

    /// The populated tables of a release before 0009, each row as JSON text, in key order.
    const POPULATED_TABLES: [&str; 6] = [
        "SELECT json_array(id, tenant_id, username, created_at, enabled, access_generation) FROM users ORDER BY id",
        "SELECT json_array(id_hash, tenant_id, user_id, created_at, expires_at, public_id, revoked_at) FROM sessions ORDER BY id_hash",
        "SELECT json_array(code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, code_challenge, auth_time, expires_at, used_at, session_public_id) FROM auth_codes ORDER BY code_hash",
        "SELECT json_array(token_hash, tenant_id, client_id, user_id, scope, auth_time, expires_at, revoked_at, family_id, rotated_at, session_public_id) FROM refresh_tokens ORDER BY token_hash",
        "SELECT json_array(id, tenant_id, at, actor_principal_id, action, detail_json) FROM audit_events ORDER BY id",
        "SELECT json_array(id, slug, issuer) FROM tenants ORDER BY id",
    ];

    async fn populated_images(pool: &SqlitePool) -> Vec<Vec<String>> {
        let mut images = Vec::new();
        for sql in POPULATED_TABLES {
            images.push(
                sqlx::query_scalar::<_, String>(sql)
                    .fetch_all(pool)
                    .await
                    .expect("read populated rows"),
            );
        }
        images
    }

    /// A file written by the release before 0009 keeps every populated row exactly as 0008 left it. Migration
    /// 0009 records version 9 once, and a refresh family written before the upgrade is revocable afterwards.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one upgrade case states the populated rows, the exact preserved values and the revocation in order"
    )]
    async fn sqlite_0009_upgrade_keeps_populated_rows_and_records_version_nine_once() {
        let dir = tempfile::tempdir().expect("temp dir");
        let url = format!(
            "sqlite://{}?mode=rwc",
            dir.path().join("hatid.db").display()
        );
        migrate_to(&url, 8).await;
        let tenant = TenantId(Uuid::new_v4());
        let alice = UserId(Uuid::new_v4());
        let session = Uuid::new_v4().to_string();
        let pool = SqlitePoolOptions::new()
            .connect(&url)
            .await
            .expect("connect");
        let issued = encode_ts(now());
        let until = encode_ts(now() + Duration::days(1));
        let tenant_text = tenant.0.to_string();
        let alice_text = alice.0.to_string();
        raw_write(
            &pool,
            "INSERT INTO tenants (id, slug, issuer, created_at) VALUES (?1, 'default', ?2, ?3)",
            &[tenant_text.clone(), ISSUER.to_owned(), issued.clone()],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO principals (id, tenant_id, kind, created_at) VALUES (?1, ?2, 'user', ?3)",
            &[alice_text.clone(), tenant_text.clone(), issued.clone()],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO users (id, tenant_id, username, created_at) VALUES (?1, ?2, 'alice', ?3)",
            &[alice_text.clone(), tenant_text.clone(), issued.clone()],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO clients (id, tenant_id, name, client_type, secret_hash, redirect_uris_json, \
             grant_types_json, scopes_json, skip_consent) \
             VALUES ('hatid-cli', ?1, 'CLI', 'public', NULL, '[]', '[]', '[]', 0)",
            std::slice::from_ref(&tenant_text),
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at, public_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            &[
                hash_secret("legacy-session").as_str().to_owned(),
                tenant_text.clone(),
                alice_text.clone(),
                issued.clone(),
                until.clone(),
                session.clone(),
            ],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, \
             code_challenge, auth_time, expires_at, used_at, session_public_id) \
             VALUES (?1, ?2, 'hatid-cli', ?3, 'http://127.0.0.1/callback', 'openid', 'nonce-1', \
             'challenge-1', ?4, ?5, NULL, ?6)",
            &[
                hash_secret("legacy-code").as_str().to_owned(),
                tenant_text.clone(),
                alice_text.clone(),
                issued.clone(),
                until.clone(),
                session.clone(),
            ],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, scope, auth_time, \
             expires_at, revoked_at, family_id, rotated_at, session_public_id) \
             VALUES (?1, ?2, 'hatid-cli', ?3, 'openid offline_access', ?4, ?5, NULL, 'legacy:one', NULL, ?6)",
            &[
                hash_secret("legacy-refresh").as_str().to_owned(),
                tenant_text.clone(),
                alice_text.clone(),
                issued.clone(),
                until.clone(),
                session.clone(),
            ],
        )
        .await;
        raw_write(
            &pool,
            "INSERT INTO audit_events (id, tenant_id, at, actor_principal_id, action, detail_json) \
             VALUES (?1, ?2, ?3, ?4, 'user.create', '{\"username\":\"alice\"}')",
            &[
                Uuid::new_v4().to_string(),
                tenant_text.clone(),
                issued.clone(),
                alice_text.clone(),
            ],
        )
        .await;
        let before = populated_images(&pool).await;
        assert!(
            before.iter().all(|rows| !rows.is_empty()),
            "every populated table holds a row before the upgrade"
        );
        pool.close().await;

        let store = SqliteStore::open(&url)
            .await
            .expect("open upgrades to 0009");
        let pool = store.pool_for_tests();
        assert_eq!(
            populated_images(pool).await,
            before,
            "migration 0009 leaves every populated row exactly as 0008 wrote it"
        );
        let recorded: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 9 AND success",
        )
        .fetch_one(pool)
        .await
        .expect("count version 9");
        assert_eq!(recorded, 1, "version 9 is recorded exactly once");

        let ended = store
            .revoke_refresh_family(
                &tenant,
                crate::store::ClientCredentialCheck {
                    client_id: "hatid-cli",
                    secret_hash: None,
                },
                &hash_secret("legacy-refresh"),
            )
            .await
            .expect("revoke the pre-upgrade family");
        assert!(
            matches!(ended, crate::store::Revocation::Revoked),
            "a family written before 0009 is revocable after it"
        );
        assert!(
            store
                .access_token_revoked(
                    &tenant,
                    &alice,
                    "hatid-cli",
                    "unrelated-jti",
                    Some(crate::store::grant_ref("legacy:one").as_str()),
                    now(),
                )
                .await
                .expect("grant state"),
            "the pre-upgrade family's access tokens are revoked by its grant"
        );
    }
}
