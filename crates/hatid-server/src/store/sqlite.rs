//! SQLite backend. UUIDs are hyphenated TEXT and timestamps are fixed-width UTC RFC 3339 TEXT,
//! so `<`, `>` and `=` on timestamp columns compare in time order.

use std::str::FromStr;

use async_trait::async_trait;
use hatid::{GroupId, TenantId, UserId};
use sqlx::Row;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions, SqliteRow};
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};
use uuid::Uuid;

#[cfg(unix)]
use super::sqlite_file;
use super::{
    AuditEvent, AuditRow, AuthCodeRow, BootstrapCompletion, CREDENTIAL_REGISTERED, CeremonyRow,
    ClientRow, CodeBinding, NewUser, PasskeyRow, RefreshTokenRow, SecretHash, SessionRow,
    SigningKeyRow, Store, StoreError, TenantRow, USERNAME_TAKEN, UserRow, continues,
    continues_code, new_user_row, now, unique_violation,
};

/// Fixed-width UTC timestamp with nanoseconds, so text order matches time order.
const TIMESTAMP_FORMAT: &[time::format_description::FormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z");

pub(super) struct SqliteStore {
    pool: SqlitePool,
}

impl SqliteStore {
    /// Opens the database named by a `sqlite:` URL, creating the file if the URL asks for it,
    /// and runs the migrations. On Unix, a new file is owner-only whatever the umask (see
    /// [`sqlite_file`]).
    pub(super) async fn open(url: &str) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::from_str(url)?.foreign_keys(true);
        #[cfg(unix)]
        let options = sqlite_file::create_private(options)?;
        let pool = SqlitePoolOptions::new().connect_with(options).await?;
        Self::migrated(pool).await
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

    async fn migrated(pool: SqlitePool) -> Result<Self, StoreError> {
        sqlx::migrate!("migrations/sqlite").run(&pool).await?;
        Ok(Self { pool })
    }
}

fn decode_err(err: impl std::error::Error + Send + Sync + 'static) -> sqlx::Error {
    sqlx::Error::Decode(Box::new(err))
}

fn encode_ts(at: OffsetDateTime) -> String {
    at.to_offset(UtcOffset::UTC)
        .format(TIMESTAMP_FORMAT)
        .expect("a UTC timestamp always formats")
}

fn decode_ts(text: &str) -> Result<OffsetDateTime, sqlx::Error> {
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
    })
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
    })
}

fn refresh_token_from_row(row: &SqliteRow) -> Result<RefreshTokenRow, sqlx::Error> {
    Ok(RefreshTokenRow {
        token_hash: col_hash(row, "token_hash")?,
        tenant_id: TenantId(col_uuid(row, "tenant_id")?),
        client_id: row.try_get("client_id")?,
        user_id: UserId(col_uuid(row, "user_id")?),
        scope: row.try_get("scope")?,
        auth_time: col_ts(row, "auth_time")?,
        expires_at: col_ts(row, "expires_at")?,
        revoked_at: col_opt_ts(row, "revoked_at")?,
    })
}

fn signing_key_from_row(row: &SqliteRow) -> Result<SigningKeyRow, sqlx::Error> {
    Ok(SigningKeyRow {
        kid: row.try_get("kid")?,
        tenant_id: TenantId(col_uuid(row, "tenant_id")?),
        alg: row.try_get("alg")?,
        sealed_private_key: row.try_get("sealed_private_key")?,
        public_jwk_json: row.try_get("public_jwk_json")?,
        created_at: col_ts(row, "created_at")?,
        retired_at: col_opt_ts(row, "retired_at")?,
    })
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
/// issuer changes. Returns `true` when this call locked the issuer.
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
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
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
    .execute(&mut **tx)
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
async fn insert_refresh_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    token: &RefreshTokenRow,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, scope, \
         auth_time, expires_at, revoked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )
    .bind(token.token_hash.as_str())
    .bind(token.tenant_id.0.to_string())
    .bind(&token.client_id)
    .bind(token.user_id.0.to_string())
    .bind(&token.scope)
    .bind(encode_ts(token.auth_time))
    .bind(encode_ts(token.expires_at))
    .bind(token.revoked_at.map(encode_ts))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Appends an audit event inside a transaction.
async fn audit_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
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
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[async_trait]
impl Store for SqliteStore {
    async fn default_tenant(&self) -> Result<Option<TenantRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id, slug, issuer, issuer_locked, created_at FROM tenants WHERE slug = 'default'",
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

    async fn set_issuer_if_unlocked(
        &self,
        tenant: &TenantId,
        issuer: &str,
    ) -> Result<bool, StoreError> {
        let result =
            sqlx::query("UPDATE tenants SET issuer = ?1 WHERE id = ?2 AND issuer_locked = 0")
                .bind(issuer)
                .bind(tenant.0.to_string())
                .execute(&self.pool)
                .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn lock_issuer(&self, tenant: &TenantId) -> Result<(), StoreError> {
        sqlx::query("UPDATE tenants SET issuer_locked = 1 WHERE id = ?1")
            .bind(tenant.0.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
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
            "SELECT id, tenant_id, username, email, email_verified, display_name, created_at \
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
            "SELECT id, tenant_id, username, email, email_verified, display_name, created_at \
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
             grant_types_json, scopes_json, skip_consent) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT (tenant_id, id) DO UPDATE SET name = excluded.name, \
             client_type = excluded.client_type, secret_hash = excluded.secret_hash, \
             redirect_uris_json = excluded.redirect_uris_json, \
             grant_types_json = excluded.grant_types_json, scopes_json = excluded.scopes_json, \
             skip_consent = excluded.skip_consent",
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
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_client(
        &self,
        tenant: &TenantId,
        client_id: &str,
    ) -> Result<Option<ClientRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, client_type, secret_hash, redirect_uris_json, grant_types_json, \
             scopes_json, skip_consent FROM clients WHERE tenant_id = ?1 AND id = ?2",
        )
        .bind(tenant.0.to_string())
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(client_from_row).transpose()?)
    }

    async fn add_passkey(&self, tenant: &TenantId, passkey: PasskeyRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO passkeys (id, tenant_id, user_id, credential_id, passkey_json, name, \
             created_at, last_used_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(passkey.id.to_string())
        .bind(tenant.0.to_string())
        .bind(passkey.user_id.0.to_string())
        .bind(passkey.credential_id)
        .bind(passkey.passkey_json)
        .bind(passkey.name)
        .bind(encode_ts(passkey.created_at))
        .bind(passkey.last_used_at.map(encode_ts))
        .execute(&self.pool)
        .await
        .map_err(|err| unique_violation(err, CREDENTIAL_REGISTERED))?;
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

    async fn take_ceremony(
        &self,
        tenant: &TenantId,
        id: Uuid,
    ) -> Result<Option<CeremonyRow>, StoreError> {
        // Delete first: an expired ceremony is removed too, and only a live one is returned.
        let row = sqlx::query(
            "DELETE FROM webauthn_ceremonies WHERE tenant_id = ?1 AND id = ?2 \
             RETURNING id, tenant_id, kind, state_json, user_id, expires_at",
        )
        .bind(tenant.0.to_string())
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        let ceremony = row.as_ref().map(ceremony_from_row).transpose()?;
        Ok(ceremony.filter(|ceremony| ceremony.expires_at > now()))
    }

    async fn create_session(&self, session: SessionRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO sessions (id_hash, tenant_id, user_id, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(session.id_hash.as_str())
        .bind(session.tenant_id.0.to_string())
        .bind(session.user_id.0.to_string())
        .bind(encode_ts(session.created_at))
        .bind(encode_ts(session.expires_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_session(
        &self,
        tenant: &TenantId,
        id_hash: &SecretHash,
    ) -> Result<Option<SessionRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id_hash, tenant_id, user_id, created_at, expires_at FROM sessions \
             WHERE tenant_id = ?1 AND id_hash = ?2 AND expires_at > ?3",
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
        sqlx::query(
            "INSERT INTO auth_codes (code_hash, tenant_id, client_id, user_id, redirect_uri, scope, \
             nonce, code_challenge, auth_time, expires_at, used_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(code.code_hash.as_str())
        .bind(code.tenant_id.0.to_string())
        .bind(code.client_id)
        .bind(code.user_id.0.to_string())
        .bind(code.redirect_uri)
        .bind(code.scope)
        .bind(code.nonce)
        .bind(code.code_challenge)
        .bind(encode_ts(code.auth_time))
        .bind(encode_ts(code.expires_at))
        .bind(code.used_at.map(encode_ts))
        .execute(&self.pool)
        .await?;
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
             RETURNING code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, \
             code_challenge, auth_time, expires_at, used_at",
        )
        .bind(encode_ts(now()))
        .bind(tenant.0.to_string())
        .bind(code_hash.as_str())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(auth_code_from_row).transpose()?)
    }

    async fn create_refresh_token(&self, token: RefreshTokenRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO refresh_tokens (token_hash, tenant_id, client_id, user_id, scope, \
             auth_time, expires_at, revoked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(token.token_hash.as_str())
        .bind(token.tenant_id.0.to_string())
        .bind(token.client_id)
        .bind(token.user_id.0.to_string())
        .bind(token.scope)
        .bind(encode_ts(token.auth_time))
        .bind(encode_ts(token.expires_at))
        .bind(token.revoked_at.map(encode_ts))
        .execute(&self.pool)
        .await?;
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
             RETURNING token_hash, tenant_id, client_id, user_id, scope, auth_time, expires_at, \
             revoked_at",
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
             code_challenge, auth_time, expires_at, used_at FROM auth_codes \
             WHERE tenant_id = ?1 AND code_hash = ?2 AND used_at IS NULL AND expires_at > ?3",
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
        let at = encode_ts(now());

        // Every write runs on this transaction. Returning early drops it, which rolls back.
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "UPDATE auth_codes SET used_at = ?1 WHERE tenant_id = ?2 AND code_hash = ?3 \
             AND used_at IS NULL AND expires_at > ?1 AND client_id = ?4 AND redirect_uri = ?5 \
             AND code_challenge IS ?6 \
             RETURNING code_hash, tenant_id, client_id, user_id, redirect_uri, scope, nonce, \
             code_challenge, auth_time, expires_at, used_at",
        )
        .bind(&at)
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
        if let Some(successor) = &successor {
            if !continues_code(&code, successor, now()) {
                // Rolling back spends nothing: the code stays redeemable and no successor is stored.
                tx.rollback().await?;
                return Ok(None);
            }
            insert_refresh_tx(&mut tx, successor).await?;
        }
        audit_tx(&mut tx, &tenant_text, &audit, &at).await?;
        tx.commit().await?;
        Ok(Some(code))
    }

    async fn peek_refresh_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
    ) -> Result<Option<RefreshTokenRow>, StoreError> {
        let row = sqlx::query(
            "SELECT token_hash, tenant_id, client_id, user_id, scope, auth_time, expires_at, \
             revoked_at FROM refresh_tokens \
             WHERE tenant_id = ?1 AND token_hash = ?2 AND revoked_at IS NULL AND expires_at > ?3",
        )
        .bind(tenant.0.to_string())
        .bind(token_hash.as_str())
        .bind(encode_ts(now()))
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(refresh_token_from_row).transpose()?)
    }

    async fn rotate_refresh_token(
        &self,
        tenant: &TenantId,
        token_hash: &SecretHash,
        client_id: &str,
        successor: Option<RefreshTokenRow>,
        audit: AuditEvent,
    ) -> Result<Option<RefreshTokenRow>, StoreError> {
        let tenant_text = tenant.0.to_string();
        let at = encode_ts(now());

        // Every write runs on this transaction. Returning early drops it, which rolls back.
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = ?1 WHERE tenant_id = ?2 AND token_hash = ?3 \
             AND revoked_at IS NULL AND expires_at > ?1 AND client_id = ?4 \
             RETURNING token_hash, tenant_id, client_id, user_id, scope, auth_time, expires_at, \
             revoked_at",
        )
        .bind(&at)
        .bind(&tenant_text)
        .bind(token_hash.as_str())
        .bind(client_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let rotated = refresh_token_from_row(&row)?;
        if let Some(successor) = &successor {
            if !continues(&rotated, successor, now()) {
                // Rolling back revokes nothing: the old token stays usable and no successor is stored.
                tx.rollback().await?;
                return Ok(None);
            }
            insert_refresh_tx(&mut tx, successor).await?;
        }
        audit_tx(&mut tx, &tenant_text, &audit, &at).await?;
        tx.commit().await?;
        Ok(Some(rotated))
    }

    async fn add_signing_key(&self, key: SigningKeyRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, \
             created_at, retired_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(key.kid)
        .bind(key.tenant_id.0.to_string())
        .bind(key.alg)
        .bind(key.sealed_private_key)
        .bind(key.public_jwk_json)
        .bind(encode_ts(key.created_at))
        .bind(key.retired_at.map(encode_ts))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn add_signing_key_if_none(&self, key: SigningKeyRow) -> Result<bool, StoreError> {
        // One INSERT ... SELECT statement. SQLite takes the write lock before it reads, so the
        // existence check and the insert cannot interleave with another writer.
        let result = sqlx::query(
            "INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, \
             created_at, retired_at) \
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7 \
             WHERE NOT EXISTS (SELECT 1 FROM signing_keys WHERE tenant_id = ?2 AND retired_at IS NULL)",
        )
        .bind(key.kid)
        .bind(key.tenant_id.0.to_string())
        .bind(key.alg)
        .bind(key.sealed_private_key)
        .bind(key.public_jwk_json)
        .bind(encode_ts(key.created_at))
        .bind(key.retired_at.map(encode_ts))
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn active_signing_keys(
        &self,
        tenant: &TenantId,
    ) -> Result<Vec<SigningKeyRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT kid, tenant_id, alg, sealed_private_key, public_jwk_json, created_at, retired_at \
             FROM signing_keys WHERE tenant_id = ?1 AND retired_at IS NULL ORDER BY created_at, kid",
        )
        .bind(tenant.0.to_string())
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
}
