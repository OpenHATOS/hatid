//! The issuer change (issue #27, P2): one transaction that moves a stopped instance to a new issuer and
//! ends every piece of state that the old issuer made valid.
//!
//! The command takes the serving lease in exclusive mode, so no process can serve while it runs. It
//! reads the default tenant without writing, and refuses before any write when the database is not
//! bootstrapped or is not at the `from` issuer. Pending migrations run next, each in its own commit;
//! the issuer change is a separate transaction that repeats the check before it writes.
//!
//! The transaction sets `tenants.issuer` and a fresh `tenants.issuer_epoch` (a UUID v4, so every actual
//! change gets a new one, and a no-op keeps the old one). Every token the old issuer minted is refused
//! by the epoch check that P3 adds, not by a clock. Passkeys are deleted only when the host changes,
//! because a passkey is bound to its relying party ID, which is the host. Password and TOTP pairs are
//! kept.
//!
//! Nothing here creates a database, a data directory or a master key, and nothing reads the master key.

mod postgres;
mod sqlite;
#[cfg(test)]
mod tests;

use std::fmt;
use std::time::Duration;

use thiserror::Error;

use super::StoreError;
use crate::issuer::NewIssuer;

/// The error text the lease reports when a conflicting holder still has it after its wait. The lease
/// module owns the wording; a test pins this copy to it.
const LEASE_HELD: &str = "another process holds the serving lease";

/// The stored issuer and the new one, for one change.
#[derive(Debug, Clone, Copy)]
pub struct IssuerChange<'a> {
    /// The issuer the database must hold now. It is compared exactly, so `http://localhost:8080` is
    /// accepted here even though a new issuer cannot be one.
    pub from: &'a str,
    /// The new issuer, already checked by [`NewIssuer::parse`].
    pub to: &'a NewIssuer,
}

/// What one actual change did. Every count is for the default tenant.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IssuerChangeReport {
    /// Whether the host changed, which retires passkeys. A port or scheme change keeps them.
    pub host_changed: bool,
    /// Sessions that were live and are now revoked.
    pub sessions: u64,
    /// Refresh tokens that were live and are now revoked.
    pub refresh_tokens: u64,
    /// Authorization codes that were unused and are now spent.
    pub auth_codes: u64,
    /// Unused setup tokens (spent) and unused enrollment and reset links (revoked).
    pub links: u64,
    /// Device grants, of any state, that were deleted.
    pub device_grants: u64,
    /// WebAuthn ceremonies that were deleted.
    pub ceremonies: u64,
    /// Passkeys that were deleted. Zero unless the host changed.
    pub passkeys: u64,
    /// Users whose passkeys were retired and who have no factor left, so an administrator must enroll them.
    pub users_to_enroll: u64,
}

/// The result of a change that did not fail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuerChangeOutcome {
    /// The issuer changed, and the report says what it changed.
    Changed(IssuerChangeReport),
    /// The database already stores the new issuer. Nothing was written and the epoch is unchanged.
    AlreadyCurrent,
}

/// Why a change did not happen. Every variant has fixed text; none carries a database error's text,
/// a URL or a username. The issuers in [`IssuerChangeError::WrongCurrent`] are public and may be shown.
///
/// `Debug` shows the variant and the fixed text, never the inner database error (see the manual
/// implementation below).
#[derive(Error)]
pub enum IssuerChangeError {
    /// No SQLite file exists at the configured path. Nothing was created.
    #[error("no database exists at the configured location, so nothing was created")]
    NoDatabase,
    /// The database has no `tenants` table or no default tenant. Run the server once to bootstrap it.
    #[error(
        "the database has no default tenant, so start the server once before changing its issuer"
    )]
    NotBootstrapped,
    /// The database stores a different issuer from `from`. Nothing was written.
    #[error(
        "the stored issuer is {stored}, which is not the issuer named by --from, so nothing was changed"
    )]
    WrongCurrent {
        /// The issuer the database stores.
        stored: String,
    },
    /// Another process holds the serving lease. Stop every hatid process and try again.
    #[error(
        "another hatid process is still serving this database, so stop every hatid process and try again"
    )]
    StillServing,
    /// The commit did not report success or failure. The stored issuer must be checked before retrying.
    #[error("the commit outcome is unknown, so check the stored issuer before retrying")]
    OutcomeUnknown,
    /// A database step failed before the commit. The issuer was not changed. The error is not shown.
    #[error("a database step failed, and the issuer was not changed")]
    Store(StoreError),
}

impl fmt::Debug for IssuerChangeError {
    /// Shows the variant name and its fixed `Display` text. The `Store` variant's database error is never
    /// formatted, so no database detail reaches a panic message or a log line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let variant = match self {
            Self::NoDatabase => "NoDatabase",
            Self::NotBootstrapped => "NotBootstrapped",
            Self::WrongCurrent { .. } => "WrongCurrent",
            Self::StillServing => "StillServing",
            Self::OutcomeUnknown => "OutcomeUnknown",
            Self::Store(_) => "Store",
        };
        write!(f, "{variant}({self})")
    }
}

/// Changes the stored issuer of the default tenant from `change.from` to `change.to`.
///
/// `sqlite:` and `postgres:` / `postgresql:` URLs select the backend, as [`super::connect`] does. A
/// PostgreSQL URL goes through the same TLS policy as serving.
///
/// # Errors
///
/// Returns [`IssuerChangeError`] with fixed text. Every error except [`IssuerChangeError::OutcomeUnknown`]
/// means nothing about the issuer was written; migrations that ran before the refusal or failure stay
/// applied, as they would after any start.
pub async fn change_issuer(
    database_url: &str,
    change: &IssuerChange<'_>,
) -> Result<IssuerChangeOutcome, IssuerChangeError> {
    if database_url.starts_with("sqlite:") {
        sqlite::change(database_url, change).await
    } else if database_url.starts_with("postgres:") || database_url.starts_with("postgresql:") {
        postgres::change(database_url, change).await
    } else {
        Err(IssuerChangeError::Store(StoreError::Db(
            sqlx::Error::Configuration(
                "unsupported database URL scheme; expected sqlite: or postgres:".into(),
            ),
        )))
    }
}

/// What the transaction will do, decided from the stored issuer before any write.
#[derive(Debug, PartialEq, Eq)]
enum Decision {
    /// The stored issuer is already the new one.
    Current,
    /// The stored issuer is neither `from` nor `to`.
    Refuse,
    /// The stored issuer is `from`, so the change may run.
    Proceed,
}

fn decide(stored: &str, change: &IssuerChange<'_>) -> Decision {
    if stored == change.to.as_str() {
        Decision::Current
    } else if stored == change.from {
        Decision::Proceed
    } else {
        Decision::Refuse
    }
}

/// Whether the change moves the host. `host_of` returns `None` for an unreadable issuer, which counts as
/// a host change, so passkeys are retired when in doubt.
fn host_changed(from: &str, to: &NewIssuer) -> bool {
    crate::issuer::host_of(from) != crate::issuer::host_of(to.as_str())
}

/// How long the exclusive PostgreSQL lease waits for a conflicting holder before it is refused.
const WAIT: Duration = super::lease::LEASE_WAIT;

/// Waits for the exclusive lease on a PostgreSQL connection, polling every [`super::lease::LEASE_POLL`].
/// A serving process still holding its shared lease past [`WAIT`] is `StillServing`.
async fn wait_for_exclusive(conn: &mut sqlx::PgConnection) -> Result<(), IssuerChangeError> {
    let deadline = std::time::Instant::now() + WAIT;
    loop {
        let taken = super::lease::pg_try_lease(conn, super::lease::LeaseMode::Exclusive)
            .await
            .map_err(|e| IssuerChangeError::Store(StoreError::Db(e)))?;
        if taken {
            return Ok(());
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(IssuerChangeError::StillServing);
        }
        tokio::time::sleep(super::lease::LEASE_POLL.min(deadline - now)).await;
    }
}

/// Maps a SQLite lease refusal to [`IssuerChangeError::StillServing`]. Any other lease error is a
/// storage failure with the lease's fixed text.
fn map_lease_error(error: StoreError) -> IssuerChangeError {
    match error {
        StoreError::Lease(reason) if reason == LEASE_HELD => IssuerChangeError::StillServing,
        other => IssuerChangeError::Store(other),
    }
}

/// A database step failed. The error is kept for the caller's own use and is never shown.
fn db_error(error: sqlx::Error) -> IssuerChangeError {
    IssuerChangeError::Store(StoreError::Db(error))
}

/// A fixed storage failure with a reason that names the rule and carries no data.
fn store_error(reason: &'static str) -> IssuerChangeError {
    IssuerChangeError::Store(StoreError::Db(sqlx::Error::Configuration(reason.into())))
}
