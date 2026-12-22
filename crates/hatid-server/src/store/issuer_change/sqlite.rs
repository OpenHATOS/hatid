//! The SQLite side of the issuer change.

use std::path::Path;
use std::str::FromStr as _;

use hatid::UserId;
use serde_json::json;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions as _, Connection as _, Sqlite, SqliteConnection, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    Decision, IssuerChange, IssuerChangeError, IssuerChangeOutcome, IssuerChangeReport, db_error,
    decide, host_changed, map_lease_error, store_error,
};
use crate::store::lease::{FileLease, LeaseMode};
use crate::store::sqlite::{audit_tx, encode_ts, migrator};
#[cfg(unix)]
use crate::store::sqlite_file;
use crate::store::{AuditEvent, StoreError};

/// Runs the change on the SQLite file that `url` names.
pub(super) async fn change(
    url: &str,
    change: &IssuerChange<'_>,
) -> Result<IssuerChangeOutcome, IssuerChangeError> {
    let options = SqliteConnectOptions::from_str(url)
        .map_err(|_| store_error("the database URL is not usable"))?
        .foreign_keys(true)
        .disable_statement_logging();
    // Nothing is created: a name that is not an existing file is refused before the connection opens.
    let options = existing_options(options)?.ok_or(IssuerChangeError::NoDatabase)?;
    let mut conn = SqliteConnection::connect_with(&options)
        .await
        .map_err(db_error)?;
    // The lease is taken on the file SQLite opened, so every path to the same database meets it.
    let database = database_file(&mut conn).await?;
    let _lease = FileLease::acquire(Path::new(&database), LeaseMode::Exclusive)
        .await
        .map_err(map_lease_error)?;

    // Before any migration, read the issuer alone. A database without the `tenants` table, or without its
    // default tenant, is refused and not migrated.
    let tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'tenants'",
    )
    .fetch_one(&mut conn)
    .await
    .map_err(db_error)?;
    if tables == 0 {
        return Err(IssuerChangeError::NotBootstrapped);
    }
    let stored: Option<String> =
        sqlx::query_scalar("SELECT issuer FROM tenants WHERE slug = 'default'")
            .fetch_optional(&mut conn)
            .await
            .map_err(db_error)?;
    let stored = stored.ok_or(IssuerChangeError::NotBootstrapped)?;
    match decide(&stored, change) {
        Decision::Current => return Ok(IssuerChangeOutcome::AlreadyCurrent),
        Decision::Refuse => return Err(IssuerChangeError::WrongCurrent { stored }),
        Decision::Proceed => {}
    }

    // Pending migrations run first, in their own commit, with the same write lock as the store's start.
    let mut migrate = conn.begin_with("BEGIN IMMEDIATE").await.map_err(db_error)?;
    migrator()
        .run_direct(None, &mut *migrate, false)
        .await
        .map_err(|e| IssuerChangeError::Store(StoreError::Migrate(e)))?;
    migrate.commit().await.map_err(db_error)?;

    let mut tx = conn.begin_with("BEGIN IMMEDIATE").await.map_err(db_error)?;
    let outcome = apply(&mut tx, change).await?;
    tx.commit()
        .await
        .map_err(|_| IssuerChangeError::OutcomeUnknown)?;
    Ok(outcome)
}

/// The options that open the existing database file `options` names, without creating anything. `None`
/// when the name names no file.
#[cfg(unix)]
fn existing_options(
    options: SqliteConnectOptions,
) -> Result<Option<SqliteConnectOptions>, IssuerChangeError> {
    sqlite_file::existing_only(options).map_err(db_error)
}

/// Without the Unix planner, only a plain path to a regular file is opened, as before. A `file:` name is
/// refused, because SQLite would read its options; a name that is not a file, such as memory, is `None`.
#[cfg(not(unix))]
fn existing_options(
    options: SqliteConnectOptions,
) -> Result<Option<SqliteConnectOptions>, IssuerChangeError> {
    let name = options.get_filename().to_path_buf();
    if !name.is_file() {
        return Ok(None);
    }
    if name.to_str().is_none_or(|text| text.starts_with("file:")) {
        return Err(store_error(
            "a file: database URL cannot change the issuer on this platform; use a plain path",
        ));
    }
    Ok(Some(options.create_if_missing(false)))
}

/// The change itself, inside the caller's transaction. It repeats the issuer check, then writes the state
/// table and the audit events. Any error returns before the commit, so the caller's rollback undoes it.
async fn apply(
    tx: &mut Transaction<'_, Sqlite>,
    change: &IssuerChange<'_>,
) -> Result<IssuerChangeOutcome, IssuerChangeError> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT id, issuer FROM tenants WHERE slug = 'default'")
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_error)?;
    let (tenant, stored) = row.ok_or(IssuerChangeError::NotBootstrapped)?;
    match decide(&stored, change) {
        Decision::Current => return Ok(IssuerChangeOutcome::AlreadyCurrent),
        Decision::Refuse => return Err(IssuerChangeError::WrongCurrent { stored }),
        Decision::Proceed => {}
    }

    let now = encode_ts(OffsetDateTime::now_utc());
    let epoch = Uuid::new_v4().to_string();
    let mut report = IssuerChangeReport {
        host_changed: host_changed(change.from, change.to),
        ..IssuerChangeReport::default()
    };
    if report.host_changed {
        retire_passkeys(tx, &tenant, &now, &mut report).await?;
    }
    change_rows(tx, &tenant, change, &epoch, &now, &mut report).await?;
    report.users_to_enroll = count_to_enroll(tx, &tenant).await?;
    record(tx, &tenant, change, &now, &report).await?;
    Ok(IssuerChangeOutcome::Changed(report))
}

/// Deletes the passkeys of the default tenant. Each user who had one is marked and audited. Passkeys are
/// bound to the old host, so they can never work on the new one.
async fn retire_passkeys(
    tx: &mut Transaction<'_, Sqlite>,
    tenant: &str,
    now: &str,
    report: &mut IssuerChangeReport,
) -> Result<(), IssuerChangeError> {
    let owners: Vec<(String, i64)> = sqlx::query_as(
        "SELECT user_id, COUNT(*) FROM passkeys WHERE tenant_id = ?1 GROUP BY user_id ORDER BY user_id",
    )
    .bind(tenant.to_owned())
    .fetch_all(&mut **tx)
    .await
    .map_err(db_error)?;
    report.passkeys = affected(tx, "DELETE FROM passkeys WHERE tenant_id = ?1", &[tenant]).await?;
    for (user, count) in owners {
        affected(
            tx,
            "UPDATE users SET passkeys_retired_at = ?1 WHERE tenant_id = ?2 AND id = ?3",
            &[now, tenant, user.as_str()],
        )
        .await?;
        let user_id = UserId(
            Uuid::parse_str(&user).map_err(|_| store_error("a stored user id is malformed"))?,
        );
        audit_tx(
            tx,
            tenant,
            &AuditEvent {
                actor: Some(user_id),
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
    tx: &mut Transaction<'_, Sqlite>,
    tenant: &str,
    change: &IssuerChange<'_>,
    epoch: &str,
    now: &str,
    report: &mut IssuerChangeReport,
) -> Result<(), IssuerChangeError> {
    report.sessions = affected(
        tx,
        "UPDATE sessions SET revoked_at = ?1 WHERE tenant_id = ?2 AND revoked_at IS NULL",
        &[now, tenant],
    )
    .await?;
    report.refresh_tokens = affected(
        tx,
        "UPDATE refresh_tokens SET revoked_at = ?1 WHERE tenant_id = ?2 AND revoked_at IS NULL",
        &[now, tenant],
    )
    .await?;
    report.auth_codes = affected(
        tx,
        "UPDATE auth_codes SET used_at = ?1 WHERE tenant_id = ?2 AND used_at IS NULL",
        &[now, tenant],
    )
    .await?;
    let setup = affected(
        tx,
        "UPDATE setup_tokens SET used_at = ?1 WHERE tenant_id = ?2 AND used_at IS NULL",
        &[now, tenant],
    )
    .await?;
    let enrollment = affected(
        tx,
        "UPDATE enrollment_tokens SET revoked_at = ?1 WHERE tenant_id = ?2 \
         AND used_at IS NULL AND revoked_at IS NULL",
        &[now, tenant],
    )
    .await?;
    report.links = setup + enrollment;
    report.ceremonies = affected(
        tx,
        "DELETE FROM webauthn_ceremonies WHERE tenant_id = ?1",
        &[tenant],
    )
    .await?;
    report.device_grants = affected(
        tx,
        "DELETE FROM device_grants WHERE tenant_id = ?1",
        &[tenant],
    )
    .await?;
    affected(
        tx,
        "UPDATE users SET access_generation = access_generation + 1 WHERE tenant_id = ?1",
        &[tenant],
    )
    .await?;
    affected(
        tx,
        "UPDATE tenants SET issuer = ?1, issuer_epoch = ?2 WHERE id = ?3",
        &[change.to.as_str(), epoch, tenant],
    )
    .await?;
    Ok(())
}

/// Counts the marked users who have no factor left, so an administrator must enroll them.
async fn count_to_enroll(
    tx: &mut Transaction<'_, Sqlite>,
    tenant: &str,
) -> Result<u64, IssuerChangeError> {
    let left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users u WHERE u.tenant_id = ?1 AND u.passkeys_retired_at IS NOT NULL \
         AND NOT EXISTS (SELECT 1 FROM passkeys p WHERE p.tenant_id = u.tenant_id AND p.user_id = u.id) \
         AND NOT EXISTS (SELECT 1 FROM password_credentials c WHERE c.tenant_id = u.tenant_id AND c.user_id = u.id)",
    )
    .bind(tenant.to_owned())
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)?;
    u64::try_from(left).map_err(|_| store_error("a count is negative"))
}

/// Writes the one `issuer.change` audit event for the default tenant.
async fn record(
    tx: &mut Transaction<'_, Sqlite>,
    tenant: &str,
    change: &IssuerChange<'_>,
    now: &str,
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

/// Runs one write whose placeholders take `values` in order, and returns how many rows it changed.
async fn affected(
    tx: &mut Transaction<'_, Sqlite>,
    sql: &'static str,
    values: &[&str],
) -> Result<u64, IssuerChangeError> {
    let mut query = sqlx::query(sql);
    for value in values {
        query = query.bind((*value).to_owned());
    }
    let result = query.execute(&mut **tx).await.map_err(db_error)?;
    Ok(result.rows_affected())
}

/// The file SQLite opened for the main database. It is empty for an in-memory database.
async fn database_file(conn: &mut SqliteConnection) -> Result<String, IssuerChangeError> {
    let file: String =
        sqlx::query_scalar("SELECT file FROM pragma_database_list WHERE name = 'main'")
            .fetch_one(conn)
            .await
            .map_err(db_error)?;
    if file.is_empty() {
        return Err(store_error("the database has no file for its lease"));
    }
    Ok(file)
}
