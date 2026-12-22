//! The PostgreSQL side of the issuer change.

use hatid::UserId;
use serde_json::json;
use sqlx::postgres::PgConnection;
use sqlx::{ConnectOptions as _, Connection as _, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    Decision, IssuerChange, IssuerChangeError, IssuerChangeOutcome, IssuerChangeReport, db_error,
    decide, host_changed, store_error, wait_for_exclusive,
};
use crate::store::postgres::audit_tx;
use crate::store::postgres_tls;
use crate::store::{AuditEvent, StoreError};

/// Runs the change on the PostgreSQL database that `url` names. Every statement, including the migrations,
/// runs on one connection, which holds the exclusive lease for its whole life.
pub(super) async fn change(
    url: &str,
    change: &IssuerChange<'_>,
) -> Result<IssuerChangeOutcome, IssuerChangeError> {
    let options = postgres_tls::prepare(url)
        .await
        .map_err(IssuerChangeError::Store)?;
    let mut conn = PgConnection::connect_with(&options.disable_statement_logging())
        .await
        .map_err(db_error)?;
    let result = run(&mut conn, change).await;
    // Closing the session releases the lease. A close error cannot change the outcome.
    let _ = conn.close().await;
    result
}

async fn run(
    conn: &mut PgConnection,
    change: &IssuerChange<'_>,
) -> Result<IssuerChangeOutcome, IssuerChangeError> {
    wait_for_exclusive(conn).await?;

    // Before any migration, read the issuer alone. A database without the `tenants` table, or without its
    // default tenant, is refused and not migrated.
    let tables: bool = sqlx::query_scalar("SELECT to_regclass('tenants') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await
        .map_err(db_error)?;
    if !tables {
        return Err(IssuerChangeError::NotBootstrapped);
    }
    let stored: Option<String> =
        sqlx::query_scalar("SELECT issuer FROM tenants WHERE slug = 'default'")
            .fetch_optional(&mut *conn)
            .await
            .map_err(db_error)?;
    let stored = stored.ok_or(IssuerChangeError::NotBootstrapped)?;
    match decide(&stored, change) {
        Decision::Current => return Ok(IssuerChangeOutcome::AlreadyCurrent),
        Decision::Refuse => return Err(IssuerChangeError::WrongCurrent { stored }),
        Decision::Proceed => {}
    }

    // Pending migrations run first, on this same connection, in their own commits.
    sqlx::migrate!("migrations/postgres")
        .run_direct(None, &mut *conn, false)
        .await
        .map_err(|e| IssuerChangeError::Store(StoreError::Migrate(e)))?;

    let mut tx = conn.begin().await.map_err(db_error)?;
    let outcome = apply(&mut tx, change).await?;
    tx.commit()
        .await
        .map_err(|_| IssuerChangeError::OutcomeUnknown)?;
    Ok(outcome)
}

/// The change itself, inside the caller's transaction. It locks the default tenant's row, repeats the
/// issuer check, then writes the state table and the audit events. Any error returns before the commit.
async fn apply(
    tx: &mut Transaction<'_, Postgres>,
    change: &IssuerChange<'_>,
) -> Result<IssuerChangeOutcome, IssuerChangeError> {
    let row: Option<(Uuid, String)> =
        sqlx::query_as("SELECT id, issuer FROM tenants WHERE slug = 'default' FOR UPDATE")
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_error)?;
    let (tenant, stored) = row.ok_or(IssuerChangeError::NotBootstrapped)?;
    match decide(&stored, change) {
        Decision::Current => return Ok(IssuerChangeOutcome::AlreadyCurrent),
        Decision::Refuse => return Err(IssuerChangeError::WrongCurrent { stored }),
        Decision::Proceed => {}
    }

    let now = OffsetDateTime::now_utc();
    let epoch = Uuid::new_v4();
    let mut report = IssuerChangeReport {
        host_changed: host_changed(change.from, change.to),
        ..IssuerChangeReport::default()
    };
    if report.host_changed {
        retire_passkeys(tx, tenant, now, &mut report).await?;
    }
    change_rows(tx, tenant, change, epoch, now, &mut report).await?;
    report.users_to_enroll = count_to_enroll(tx, tenant).await?;
    record(tx, tenant, change, now, &report).await?;
    Ok(IssuerChangeOutcome::Changed(report))
}

/// Deletes the passkeys of the default tenant. Each user who had one is marked and audited. Passkeys are
/// bound to the old host, so they can never work on the new one.
async fn retire_passkeys(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    now: OffsetDateTime,
    report: &mut IssuerChangeReport,
) -> Result<(), IssuerChangeError> {
    let owners: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT user_id, COUNT(*) FROM passkeys WHERE tenant_id = $1 GROUP BY user_id ORDER BY user_id",
    )
    .bind(tenant)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_error)?;
    report.passkeys = affected(
        tx,
        "DELETE FROM passkeys WHERE tenant_id = $1",
        tenant,
        None,
    )
    .await?;
    for (user, count) in owners {
        sqlx::query("UPDATE users SET passkeys_retired_at = $1 WHERE tenant_id = $2 AND id = $3")
            .bind(now)
            .bind(tenant)
            .bind(user)
            .execute(&mut **tx)
            .await
            .map_err(db_error)?;
        audit_tx(
            tx,
            tenant,
            &AuditEvent {
                actor: Some(UserId(user)),
                action: "user.passkeys.retired".to_owned(),
                detail: json!({ "passkeys": count }),
            },
            now,
        )
        .await
        .map_err(IssuerChangeError::Store)?;
    }
    Ok(())
}

/// Ends the old issuer's sessions, codes, links, device grants and ceremonies, bumps every user's access
/// generation, and stores the new issuer with its epoch.
async fn change_rows(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    change: &IssuerChange<'_>,
    epoch: Uuid,
    now: OffsetDateTime,
    report: &mut IssuerChangeReport,
) -> Result<(), IssuerChangeError> {
    report.sessions = affected(
        tx,
        "UPDATE sessions SET revoked_at = $1 WHERE tenant_id = $2 AND revoked_at IS NULL",
        tenant,
        Some(now),
    )
    .await?;
    report.refresh_tokens = affected(
        tx,
        "UPDATE refresh_tokens SET revoked_at = $1 WHERE tenant_id = $2 AND revoked_at IS NULL",
        tenant,
        Some(now),
    )
    .await?;
    report.auth_codes = affected(
        tx,
        "UPDATE auth_codes SET used_at = $1 WHERE tenant_id = $2 AND used_at IS NULL",
        tenant,
        Some(now),
    )
    .await?;
    let setup = affected(
        tx,
        "UPDATE setup_tokens SET used_at = $1 WHERE tenant_id = $2 AND used_at IS NULL",
        tenant,
        Some(now),
    )
    .await?;
    let enrollment = affected(
        tx,
        "UPDATE enrollment_tokens SET revoked_at = $1 WHERE tenant_id = $2 \
         AND used_at IS NULL AND revoked_at IS NULL",
        tenant,
        Some(now),
    )
    .await?;
    report.links = setup + enrollment;
    report.ceremonies = affected(
        tx,
        "DELETE FROM webauthn_ceremonies WHERE tenant_id = $1",
        tenant,
        None,
    )
    .await?;
    report.device_grants = affected(
        tx,
        "DELETE FROM device_grants WHERE tenant_id = $1",
        tenant,
        None,
    )
    .await?;
    affected(
        tx,
        "UPDATE users SET access_generation = access_generation + 1 WHERE tenant_id = $1",
        tenant,
        None,
    )
    .await?;
    sqlx::query("UPDATE tenants SET issuer = $1, issuer_epoch = $2 WHERE id = $3")
        .bind(change.to.as_str().to_owned())
        .bind(epoch)
        .bind(tenant)
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(())
}

/// Counts the marked users who have no factor left, so an administrator must enroll them.
async fn count_to_enroll(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
) -> Result<u64, IssuerChangeError> {
    let left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users u WHERE u.tenant_id = $1 AND u.passkeys_retired_at IS NOT NULL \
         AND NOT EXISTS (SELECT 1 FROM passkeys p WHERE p.tenant_id = u.tenant_id AND p.user_id = u.id) \
         AND NOT EXISTS (SELECT 1 FROM password_credentials c WHERE c.tenant_id = u.tenant_id AND c.user_id = u.id)",
    )
    .bind(tenant)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)?;
    u64::try_from(left).map_err(|_| store_error("a count is negative"))
}

/// Writes the one `issuer.change` audit event for the default tenant.
async fn record(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    change: &IssuerChange<'_>,
    now: OffsetDateTime,
    report: &IssuerChangeReport,
) -> Result<(), IssuerChangeError> {
    audit_tx(
        tx,
        tenant,
        &AuditEvent {
            actor: None,
            action: "issuer.change".to_owned(),
            detail: json!({
                "from": change.from,
                "to": change.to.as_str(),
                "host_changed": report.host_changed,
                "sessions": report.sessions,
                "refresh_tokens": report.refresh_tokens,
                "auth_codes": report.auth_codes,
                "links": report.links,
                "device_grants": report.device_grants,
                "ceremonies": report.ceremonies,
                "passkeys": report.passkeys,
                "users_to_enroll": report.users_to_enroll,
            }),
        },
        now,
    )
    .await
    .map_err(IssuerChangeError::Store)
}

/// Runs one write whose placeholders are the optional timestamp `$1` (when given) and the tenant, and returns
/// how many rows it changed.
async fn affected(
    tx: &mut Transaction<'_, Postgres>,
    sql: &'static str,
    tenant: Uuid,
    at: Option<OffsetDateTime>,
) -> Result<u64, IssuerChangeError> {
    let mut query = sqlx::query(sql);
    if let Some(at) = at {
        query = query.bind(at);
    }
    let result = query
        .bind(tenant)
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    Ok(result.rows_affected())
}
