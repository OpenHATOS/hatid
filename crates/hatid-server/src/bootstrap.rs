//! First-run bootstrap: makes sure the default tenant, its signing key, the admin group and the CLI
//! client exist, and mints a one-hour setup link while no administrator exists.
//!
//! Every step checks before it writes, so a restart changes nothing that already exists. The issuer
//! is fixed by the first start: once the default tenant exists, a start with a different issuer is
//! refused before any write, whether or not an administrator or passkey exists. Two bootstraps may
//! run at once against one database. The conditional writes in the store make the racing steps
//! converge on one tenant and one initial key, and a racing start with another issuer is refused.

use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::{ADMINS_GROUP, CLI_CLIENT_ID, TenantId};
use serde_json::json;
use thiserror::Error;
use time::Duration;
use url::Url;

use crate::config::Config;
use crate::crypto::key_material::SigningAlg;
use crate::crypto::master_key::MasterKey;
use crate::crypto::signing::{KeyService, SigningError, stored_public_copies};
use crate::store::{
    AuditEvent, ClientRow, DEVICE_CODE_GRANT, DynStore, SecretHash, StoreError, TenantRow,
};

const DEFAULT_TENANT_SLUG: &str = "default";
const SETUP_TOKEN_TTL: Duration = Duration::HOUR;
const CLI_CLIENT_NAME: &str = "hatid CLI";
const CLI_REDIRECT_URIS: [&str; 2] = ["http://127.0.0.1/callback", "http://[::1]/callback"];
/// Only the built-in CLI client admits the device grant. External clients keep the grants an operator sets.
const CLI_GRANT_TYPES: [&str; 3] = ["authorization_code", "refresh_token", DEVICE_CODE_GRANT];
const CLI_SCOPES: [&str; 6] = [
    "openid",
    "profile",
    "email",
    "groups",
    "offline_access",
    "hatid:admin",
];

/// What bootstrap found or created.
#[derive(Clone, PartialEq, Eq)]
pub struct Bootstrap {
    /// The default tenant, with its current issuer.
    pub tenant: TenantRow,
    /// A one-hour setup link, present only while no administrator exists.
    pub setup_link: Option<Url>,
}

// Manual `Debug`: the setup link carries a bearer token, so only its presence is shown.
impl fmt::Debug for Bootstrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bootstrap")
            .field("tenant", &self.tenant)
            .field(
                "setup_link",
                &self.setup_link.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// Why bootstrap could not finish. None of the messages contain a secret.
#[derive(Debug, Error)]
#[expect(
    clippy::module_name_repetitions,
    reason = "BootstrapError is the name fixed by the server design"
)]
pub enum BootstrapError {
    /// The default tenant already exists in the database with another issuer. The first start fixed
    /// that issuer, and ordinary startup never moves it. Nothing was written.
    #[error(
        "the default tenant's issuer in the database is fixed to `{stored}` by the first start, but this server is configured for `{configured}`. Set `HATID_ISSUER` to `{stored}` (or the matching configuration value) and restart. To move this instance to a new address, stop every hatid process and run `hatid-server change-issuer`."
    )]
    IssuerFixed {
        /// The issuer stored for the tenant.
        stored: String,
        /// The issuer from the configuration.
        configured: String,
    },
    /// No default tenant exists, so a setup link cannot be minted yet.
    #[error("no default tenant exists yet; start the server with `hatid-server serve` first")]
    NotBootstrapped,
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Signing keys could not be loaded, for example because the master key is wrong.
    #[error(transparent)]
    Signing(#[from] SigningError),
    /// The setup link could not be built from the issuer.
    #[error("cannot build the setup link: {0}")]
    Link(#[from] url::ParseError),
}

/// Brings the store to the state the configuration describes and reports whether an
/// administrator still needs to be created.
///
/// # Errors
///
/// Returns [`BootstrapError::IssuerFixed`] if the default tenant exists with an issuer other than
/// the configured one, [`BootstrapError::Signing`] if the stored keys cannot be opened with
/// `master`, and [`BootstrapError::Store`] or [`BootstrapError::Link`] for other failures.
pub async fn run(
    store: &DynStore,
    master: &Arc<MasterKey>,
    cfg: &Config,
) -> Result<Bootstrap, BootstrapError> {
    let issuer = cfg.issuer_str();
    let tenant = match store.default_tenant().await? {
        Some(tenant) => tenant,
        None => create_default_tenant(store, issuer).await?,
    };

    // A differing issuer is refused before any write: no key, setup token or issuer change.
    refuse_issuer_change(&tenant, issuer)?;
    ensure_signing_keys(store, master, &tenant.id).await?;

    store.ensure_group(&tenant.id, ADMINS_GROUP).await?;
    ensure_cli_client(store, &tenant.id).await?;

    let setup_link = if has_admin(store, &tenant.id).await? {
        None
    } else {
        Some(issue_setup_link(store, &tenant.id, issuer, true).await?)
    };
    Ok(Bootstrap { tenant, setup_link })
}

/// Brings the tenant to one open key per algorithm, proving the stored keys before any write.
///
/// Every stored row is opened with `master` before anything is added, and a missing sealed public copy is sealed
/// only after that proof. Each missing algorithm is then added with a conditional insert, after the stored keys
/// are proven again. A racing start that lost the insert re-reads the winner, so a start with another master key
/// stops before it adds a key. The final check opens the usable keys and requires a signer for each algorithm.
async fn ensure_signing_keys(
    store: &DynStore,
    master: &Arc<MasterKey>,
    tenant: &TenantId,
) -> Result<(), BootstrapError> {
    let keys = KeyService::new(store.clone(), Arc::clone(master), tenant.clone());
    for alg in SigningAlg::ALL {
        seal_proven_public_copies(store, master, tenant).await?;
        if has_open_key(store, tenant, alg).await? {
            continue;
        }
        let row = keys.generate_row(alg).await?;
        let audit = AuditEvent {
            actor: None,
            action: "key.create".to_owned(),
            detail: json!({ "kid": row.kid, "alg": row.alg }),
        };
        // A lost race stores nothing and reports false; the next pass proves the winner before it writes.
        store.add_signing_key_if_none(row, audit).await?;
    }
    seal_proven_public_copies(store, master, tenant).await?;
    let ring = keys.current().await?;
    for alg in SigningAlg::ALL {
        if ring.signing_kid(alg).is_none() {
            return Err(SigningError::NoActiveKey.into());
        }
    }
    Ok(())
}

/// Opens every stored key with `master`, then seals the public copy of each row that lacks one. Nothing is written
/// unless every row opens.
async fn seal_proven_public_copies(
    store: &DynStore,
    master: &MasterKey,
    tenant: &TenantId,
) -> Result<(), BootstrapError> {
    for copy in stored_public_copies(store, master, tenant).await? {
        store
            .seal_signing_key_public(tenant, &copy.kid, &copy.sealed)
            .await?;
    }
    Ok(())
}

async fn has_open_key(
    store: &DynStore,
    tenant: &TenantId,
    alg: SigningAlg,
) -> Result<bool, StoreError> {
    Ok(store
        .active_signing_keys(tenant)
        .await?
        .iter()
        .any(|row| row.alg == alg.as_str()))
}

/// Mints a fresh one-hour setup link on the default tenant's stored issuer, the same issuer its
/// tokens carry. This is the local recovery path, so it works whether or not an administrator
/// exists. The token is a deliberate recovery token, not an automatic startup token, so it still
/// completes setup after the passkey locks the issuer. It needs an existing default tenant, which [`run`] creates.
///
/// # Errors
///
/// Returns [`BootstrapError::NotBootstrapped`] if no default tenant exists, and
/// [`BootstrapError::Store`] or [`BootstrapError::Link`] for other failures.
pub async fn mint_setup_link(store: &DynStore) -> Result<Url, BootstrapError> {
    let tenant = store
        .default_tenant()
        .await?
        .ok_or(BootstrapError::NotBootstrapped)?;
    issue_setup_link(store, &tenant.id, &tenant.issuer, false).await
}

/// Creates the default tenant with the configured issuer. If a racing bootstrap created it first,
/// the existing row is returned, and the checks that follow apply to its issuer.
async fn create_default_tenant(
    store: &DynStore,
    issuer: &str,
) -> Result<TenantRow, BootstrapError> {
    match store.create_tenant(DEFAULT_TENANT_SLUG, issuer).await {
        Ok(tenant) => Ok(tenant),
        Err(StoreError::Conflict(_)) => {
            Ok(store.default_tenant().await?.ok_or(StoreError::NotFound)?)
        }
        Err(err) => Err(err.into()),
    }
}

/// Refuses a configured issuer that differs from the stored one. The stored issuer is fixed by the
/// first start and is never written again by startup, so this check needs no lock and no write.
/// A racing first start with another issuer loses here too, because it reads the winner's row.
fn refuse_issuer_change(tenant: &TenantRow, issuer: &str) -> Result<(), BootstrapError> {
    if tenant.issuer != issuer {
        return Err(BootstrapError::IssuerFixed {
            stored: tenant.issuer.clone(),
            configured: issuer.to_owned(),
        });
    }
    Ok(())
}

async fn ensure_cli_client(store: &DynStore, tenant: &TenantId) -> Result<(), StoreError> {
    if store.get_client(tenant, CLI_CLIENT_ID).await?.is_some() {
        return Ok(());
    }
    store
        .upsert_client(
            tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: CLI_CLIENT_ID.to_owned(),
                name: CLI_CLIENT_NAME.to_owned(),
                client_type: "public".to_owned(),
                secret_hash: None,
                redirect_uris_json: json_array(&CLI_REDIRECT_URIS),
                grant_types_json: json_array(&CLI_GRANT_TYPES),
                scopes_json: json_array(&CLI_SCOPES),
                skip_consent: true,
                post_logout_redirect_uris_json: "[]".to_owned(),
            },
        )
        .await
}

async fn has_admin(store: &DynStore, tenant: &TenantId) -> Result<bool, StoreError> {
    for user in store.list_users(tenant).await? {
        if store.is_member(tenant, ADMINS_GROUP, &user.id).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn issue_setup_link(
    store: &DynStore,
    tenant: &TenantId,
    issuer: &str,
    automatic: bool,
) -> Result<Url, BootstrapError> {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes[..]);
    let token = URL_SAFE_NO_PAD.encode(bytes);
    store
        .create_setup_token(
            tenant,
            &SecretHash::of(&token),
            crate::store::now() + SETUP_TOKEN_TTL,
            automatic,
        )
        .await?;
    Ok(Url::parse(&format!("{issuer}/setup?token={token}"))?)
}

fn json_array(items: &[&str]) -> String {
    serde_json::to_string(items).expect("a slice of strings always serializes")
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fmt::Write as _;
    use std::path::Path;
    use std::sync::Arc;

    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use serde::{Deserialize, Serialize};
    use serde_json::json;
    use sqlx::sqlite::SqlitePool;
    use tempfile::tempdir;

    use hatid::ADMINS_GROUP;

    use crate::config::Config;
    use crate::crypto::key_material::{self, SigningAlg};
    use crate::crypto::master_key::MasterKey;
    use crate::crypto::signing::{KeyService, generate_es256, stored_public_copies};
    use crate::store::{DynStore, NewUser, SecretHash, SigningKeyRow, connect};

    use super::{Bootstrap, BootstrapError, mint_setup_link, run};

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Claims {
        iss: String,
        aud: String,
        sub: String,
        exp: i64,
    }

    /// Configuration for a data directory, with an optional issuer override. Uses the env map
    /// only, as the real loader does.
    fn config(dir: &Path, issuer: Option<&str>) -> Config {
        let mut env = HashMap::from([("HATID_DATA_DIR".to_owned(), dir.display().to_string())]);
        if let Some(issuer) = issuer {
            env.insert("HATID_ISSUER".to_owned(), issuer.to_owned());
        }
        Config::load(None, &env).expect("test config")
    }

    async fn open(cfg: &Config) -> (DynStore, Arc<MasterKey>) {
        let store = connect(&cfg.database_url).await.expect("open store");
        let master = Arc::new(MasterKey::load_or_create(&cfg.data_dir, None).expect("master key"));
        (store, master)
    }

    async fn make_admin(store: &DynStore, tenant: &crate::store::TenantRow) {
        let user = store
            .create_user(
                &tenant.id,
                NewUser {
                    username: "admin".to_owned(),
                    email: None,
                    email_verified: false,
                    display_name: None,
                },
            )
            .await
            .expect("create user");
        let group = store
            .ensure_group(&tenant.id, ADMINS_GROUP)
            .await
            .expect("admin group");
        store
            .add_member(&group, &user.id)
            .await
            .expect("add to admins");
    }

    fn token_param(link: &url::Url) -> String {
        link.query_pairs()
            .find(|(key, _)| key == "token")
            .map(|(_, value)| value.into_owned())
            .expect("setup link has a token")
    }

    #[tokio::test]
    async fn bootstrap_fresh_creates_everything() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;

        let boot = run(&store, &master, &cfg).await.expect("bootstrap");
        let tenant = &boot.tenant;
        assert_eq!(tenant.slug, "default");
        assert_eq!(tenant.issuer, "http://localhost:8080");
        assert!(!tenant.issuer_locked);

        let client = store
            .get_client(&tenant.id, "hatid-cli")
            .await
            .expect("query client")
            .expect("hatid-cli exists");
        assert_eq!(client.client_type, "public");
        assert!(client.skip_consent);
        assert!(client.secret_hash.is_none());
        assert_eq!(
            client.redirect_uris_json,
            r#"["http://127.0.0.1/callback","http://[::1]/callback"]"#
        );
        assert_eq!(
            client.grant_types_json,
            r#"["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:device_code"]"#
        );
        assert_eq!(
            client.scopes_json,
            r#"["openid","profile","email","groups","offline_access","hatid:admin"]"#
        );
        let keys = store.active_signing_keys(&tenant.id).await.expect("keys");
        assert_eq!(keys.len(), 2, "one ES256 and one RS256 key");
        for alg in ["ES256", "RS256"] {
            assert_eq!(
                keys.iter().filter(|key| key.alg == alg).count(),
                1,
                "one open {alg} key"
            );
        }
        assert!(
            keys.iter().all(|key| key.sealed_public_jwk.is_some()),
            "every bootstrapped key holds its sealed public copy"
        );

        let pool = SqlitePool::connect(&cfg.database_url)
            .await
            .expect("second connection");
        let groups: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM groups WHERE tenant_id = ? AND name = ?")
                .bind(tenant.id.to_string())
                .bind(ADMINS_GROUP)
                .fetch_one(&pool)
                .await
                .expect("count groups");
        assert_eq!(groups, 1);

        let link = boot.setup_link.expect("a fresh install has a setup link");
        assert!(
            link.as_str()
                .starts_with("http://localhost:8080/setup?token="),
            "{link}"
        );
        assert!(
            store
                .peek_setup_token(&tenant.id, &SecretHash::of(&token_param(&link)))
                .await
                .expect("peek")
        );

        let token = token_param(&link);
        let decoded = URL_SAFE_NO_PAD.decode(&token).expect("token is base64url");
        assert_eq!(decoded.len(), 32, "the token carries 32 random bytes");
        let stored_deadline: String =
            sqlx::query_scalar("SELECT expires_at FROM setup_tokens WHERE token_hash = ?")
                .bind(SecretHash::of(&token).as_str())
                .fetch_one(&pool)
                .await
                .expect("setup token row");
        let deadline = time::OffsetDateTime::parse(
            &stored_deadline,
            &time::format_description::well_known::Rfc3339,
        )
        .expect("stored deadline is RFC 3339");
        let expected = time::OffsetDateTime::now_utc() + time::Duration::HOUR;
        assert!(
            (deadline - expected).abs() < time::Duration::minutes(1),
            "deadline {stored_deadline} is one hour out"
        );
    }

    #[tokio::test]
    async fn bootstrap_debug_hides_the_setup_token() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        let boot = run(&store, &master, &cfg).await.expect("bootstrap");
        let token = token_param(boot.setup_link.as_ref().expect("link"));

        let debug = format!("{boot:?}");
        assert!(!debug.contains(&token), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");
    }

    #[test]
    fn concurrent_bootstraps_create_one_tenant_and_one_key_per_algorithm() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        // The first connect runs the migrations. Each racer then opens its own pool on the file.
        let stores: Vec<DynStore> = rt.block_on(async {
            let mut stores = Vec::new();
            for _ in 0..2 {
                stores.push(connect(&cfg.database_url).await.expect("open store"));
            }
            stores
        });

        let start = std::sync::Barrier::new(stores.len());
        let results: Vec<Result<Bootstrap, BootstrapError>> = std::thread::scope(|scope| {
            let handles: Vec<_> = stores
                .iter()
                .map(|store| {
                    let (cfg, start) = (&cfg, &start);
                    scope.spawn(move || {
                        tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .expect("runtime")
                            .block_on(async {
                                start.wait();
                                let master = Arc::new(
                                    MasterKey::load_or_create(&cfg.data_dir, None)
                                        .expect("master key"),
                                );
                                run(store, &master, cfg).await
                            })
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("bootstrap thread"))
                .collect()
        });

        let boots: Vec<Bootstrap> = results
            .into_iter()
            .map(|result| result.expect("both racing bootstraps succeed"))
            .collect();
        assert_eq!(boots[0].tenant.id, boots[1].tenant.id);
        let (tenants, keys, key_events) = rt.block_on(async {
            let pool = SqlitePool::connect(&cfg.database_url)
                .await
                .expect("second connection");
            let tenants: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tenants")
                .fetch_one(&pool)
                .await
                .expect("count tenants");
            let keys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM signing_keys")
                .fetch_one(&pool)
                .await
                .expect("count keys");
            let key_events: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE action = 'key.create'")
                    .fetch_one(&pool)
                    .await
                    .expect("count key events");
            (tenants, keys, key_events)
        });
        // The loser stores no key and so writes no event: one ES256 and one RS256 key, one event each.
        assert_eq!((tenants, keys, key_events), (1, 2, 2));
    }

    #[tokio::test]
    async fn bootstrap_restart_is_idempotent() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);

        let (store1, master1) = open(&cfg).await;
        let first = run(&store1, &master1, &cfg).await.expect("first run");
        let tenant_id = first.tenant.id.clone();
        let key_file = cfg.data_dir.join("master.key");
        let key_bytes = std::fs::read(&key_file).expect("master key file");
        let keys1 = KeyService::new(store1.clone(), Arc::clone(&master1), tenant_id.clone());
        let ring1 = keys1.current().await.expect("keyring after run 1");
        let jwks1 = ring1.jwks();
        let sent = Claims {
            iss: "http://localhost:8080".to_owned(),
            aud: "hatid-cli".to_owned(),
            sub: "user-1".to_owned(),
            exp: time::OffsetDateTime::now_utc().unix_timestamp() + 600,
        };
        let token = ring1.sign(&sent).expect("sign after run 1");

        let (store2, master2) = open(&cfg).await;
        assert_eq!(std::fs::read(&key_file).expect("key file"), key_bytes);
        let second = run(&store2, &master2, &cfg).await.expect("second run");
        assert_eq!(second.tenant.id, tenant_id);
        assert_eq!(
            store2
                .active_signing_keys(&tenant_id)
                .await
                .expect("keys")
                .len(),
            2
        );
        let keys2 = KeyService::new(store2.clone(), Arc::clone(&master2), tenant_id.clone());
        let ring2 = keys2.current().await.expect("keyring after run 2");
        assert_eq!(ring2.jwks(), jwks1, "a restart publishes the same key set");
        let back: Claims = ring2
            .verify(&token, "http://localhost:8080", Some("hatid-cli"))
            .expect("token signed before the restart verifies after it");
        assert_eq!(back, sent);

        make_admin(&store2, &second.tenant).await;
        let (store3, master3) = open(&cfg).await;
        let third = run(&store3, &master3, &cfg).await.expect("third run");
        assert!(third.setup_link.is_none(), "no link once an admin exists");
    }

    #[tokio::test]
    async fn bootstrap_issuer_locked() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        let first = run(&store, &master, &cfg).await.expect("first run");
        store
            .lock_issuer(&first.tenant.id)
            .await
            .expect("lock issuer");

        let moved = config(dir.path(), Some("https://other.example"));
        let err = run(&store, &master, &moved)
            .await
            .expect_err("a locked issuer must not change");
        let text = err.to_string();
        assert!(
            text.contains("http://localhost:8080"),
            "stored issuer named: {text}"
        );
        assert!(
            text.contains("https://other.example"),
            "configured issuer named: {text}"
        );
        assert!(text.contains("HATID_ISSUER"), "names the setting: {text}");
        assert!(text.contains("restart"), "says how to recover: {text}");
        assert!(
            err.to_string().contains("change-issuer"),
            "the refusal names the command that moves the issuer: {err}"
        );
        assert!(matches!(err, BootstrapError::IssuerFixed { .. }), "{err:?}");
        assert_eq!(
            store
                .default_tenant()
                .await
                .expect("query")
                .expect("tenant")
                .issuer,
            "http://localhost:8080"
        );
    }

    /// Counts the rows of a table on the SQLite file behind `cfg`.
    async fn count_rows(cfg: &Config, table: &str) -> i64 {
        let pool = SqlitePool::connect(&cfg.database_url)
            .await
            .expect("second connection");
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}")))
            .fetch_one(&pool)
            .await
            .expect("count rows")
    }

    /// A first start has finished, but no passkey exists, so the issuer is still unlocked. A later
    /// start with another issuer must be refused, and must write nothing: no issuer change, no key,
    /// and no new setup token.
    #[tokio::test]
    async fn unlocked_tenant_keeps_its_issuer_against_a_differing_start() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        let first = run(&store, &master, &cfg).await.expect("first run");
        assert!(!first.tenant.issuer_locked, "no passkey yet");
        let keys_before = count_rows(&cfg, "signing_keys").await;
        let tokens_before = count_rows(&cfg, "setup_tokens").await;

        let moved = config(dir.path(), Some("https://other.example"));
        let err = run(&store, &master, &moved)
            .await
            .expect_err("an unlocked issuer must not move on a differing start");
        let text = err.to_string();
        assert!(text.contains("http://localhost:8080"), "{text}");
        assert!(text.contains("https://other.example"), "{text}");
        assert!(text.contains("change-issuer"), "{text}");

        assert_eq!(
            store
                .default_tenant()
                .await
                .expect("query")
                .expect("tenant")
                .issuer,
            "http://localhost:8080"
        );
        assert_eq!(count_rows(&cfg, "signing_keys").await, keys_before);
        assert_eq!(count_rows(&cfg, "setup_tokens").await, tokens_before);
    }

    /// Two first starts with different issuers begin at one barrier against one database. Exactly
    /// one may succeed, the one whose issuer is stored. The other is refused, and writes nothing
    /// beyond the winner's rows. Repeated over fresh databases to cover several interleavings.
    #[test]
    fn concurrent_differently_configured_first_starts_fix_one_issuer() {
        for round in 0..10 {
            let dir = tempdir().expect("temp dir");
            let configs = [
                config(dir.path(), None),
                config(dir.path(), Some("https://other.example")),
            ];
            let master = Arc::new(MasterKey::load_or_create(dir.path(), None).expect("master key"));
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            let stores: Vec<DynStore> = rt.block_on(async {
                let mut stores = Vec::new();
                for cfg in &configs {
                    stores.push(connect(&cfg.database_url).await.expect("open store"));
                }
                stores
            });

            let start = std::sync::Barrier::new(stores.len());
            let results: Vec<Result<Bootstrap, BootstrapError>> = std::thread::scope(|scope| {
                let handles: Vec<_> = stores
                    .iter()
                    .zip(&configs)
                    .map(|(store, cfg)| {
                        let (start, master) = (&start, &master);
                        scope.spawn(move || {
                            tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                                .expect("runtime")
                                .block_on(async {
                                    start.wait();
                                    run(store, master, cfg).await
                                })
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().expect("bootstrap thread"))
                    .collect()
            });

            let winners: Vec<&Bootstrap> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
            assert_eq!(
                winners.len(),
                1,
                "round {round}: exactly one start succeeds"
            );
            let winner = winners[0];
            // Pair each result with the config that produced it, so the expected loser issuer is
            // the losing config's own issuer, whichever of the two configs won.
            let refused: Vec<(&Config, &BootstrapError)> = configs
                .iter()
                .zip(&results)
                .filter_map(|(cfg, r)| r.as_ref().err().map(|err| (cfg, err)))
                .collect();
            assert_eq!(
                refused.len(),
                1,
                "round {round}: exactly one start is refused"
            );
            let (losing_cfg, err) = refused[0];
            assert!(
                matches!(
                    err,
                    BootstrapError::IssuerFixed { stored, configured }
                        if *stored == winner.tenant.issuer && configured == losing_cfg.issuer_str()
                ),
                "round {round}: the loser is refused with IssuerFixed {{ stored: winner, configured: its own issuer }}, got {err:?}"
            );
            let db_issuer = rt.block_on(async {
                stores[0]
                    .default_tenant()
                    .await
                    .expect("query")
                    .expect("tenant")
                    .issuer
            });
            assert_eq!(winner.tenant.issuer, db_issuer, "round {round}");
            assert_eq!(rt.block_on(count_rows(&configs[0], "tenants")), 1);
            assert_eq!(
                rt.block_on(count_rows(&configs[0], "signing_keys")),
                2,
                "round {round}: one ES256 and one RS256 key"
            );
            assert_eq!(
                rt.block_on(count_rows(&configs[0], "setup_tokens")),
                1,
                "round {round}"
            );
        }
    }

    /// Reads the `key.create` events of the database behind `cfg`: the actor and the stored detail.
    async fn key_create_events(cfg: &Config) -> Vec<(Option<String>, String)> {
        let pool = SqlitePool::connect(&cfg.database_url)
            .await
            .expect("second connection");
        sqlx::query_as(
            "SELECT actor_principal_id, detail_json FROM audit_events \
             WHERE action = 'key.create' ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .expect("read key events")
    }

    /// The first key is audited once, with no actor and only its public `kid` and `alg`. When that
    /// audit cannot be stored, the start fails and the key is not stored either. Once the fault is
    /// gone, the next start stores the key with its one event, and a later start adds none.
    #[tokio::test]
    async fn first_key_is_audited_once_and_a_failed_audit_stores_no_key() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        let pool = SqlitePool::connect(&cfg.database_url)
            .await
            .expect("fault connection");
        sqlx::query(
            "CREATE TRIGGER fail_key_audit BEFORE INSERT ON audit_events \
             WHEN NEW.action = 'key.create' BEGIN SELECT RAISE(ABORT, 'test fault'); END",
        )
        .execute(&pool)
        .await
        .expect("install the key audit fault");

        let refused = run(&store, &master, &cfg).await;
        assert!(
            matches!(refused, Err(BootstrapError::Store(_))),
            "a key whose audit cannot be stored fails the start as a store error"
        );
        assert_eq!(count_rows(&cfg, "signing_keys").await, 0);
        assert_eq!(
            key_create_events(&cfg).await.len(),
            0,
            "no event for a refused key"
        );

        sqlx::query("DROP TRIGGER fail_key_audit")
            .execute(&pool)
            .await
            .expect("remove the key audit fault");
        let first = run(&store, &master, &cfg)
            .await
            .expect("the start succeeds once the fault is gone");
        let keys = store
            .active_signing_keys(&first.tenant.id)
            .await
            .expect("keys");
        assert_eq!(keys.len(), 2, "one ES256 and one RS256 key");
        let events = key_create_events(&cfg).await;
        assert_eq!(events.len(), 2, "one event for each stored key");
        let es = keys
            .iter()
            .find(|key| key.alg == "ES256")
            .expect("ES256 key");
        let rs = keys
            .iter()
            .find(|key| key.alg == "RS256")
            .expect("RS256 key");
        for (alg, row) in [("ES256", es), ("RS256", rs)] {
            assert!(
                events.iter().any(|(actor, detail)| {
                    actor.is_none()
                        && serde_json::from_str::<serde_json::Value>(detail)
                            .is_ok_and(|detail| detail == json!({ "kid": row.kid, "alg": alg }))
                }),
                "each stored key has its own system-actor event"
            );
        }

        run(&store, &master, &cfg).await.expect("a later start");
        assert_eq!(
            key_create_events(&cfg).await.len(),
            2,
            "no event without a new key"
        );
    }

    /// Stores one ES256 row the way the ES256-only server did: its sealed private key and JWK, with no sealed
    /// public copy and no RS256 key. `private` keeps the sealed private key, and `copy` sets the sealed public copy.
    async fn legacy_es256_row(
        store: &DynStore,
        master: &MasterKey,
        tenant: &crate::store::TenantRow,
        private: bool,
        copy: Option<Vec<u8>>,
    ) -> SigningKeyRow {
        let material =
            key_material::generate(SigningAlg::Es256, master).expect("ES256 key material");
        let created_at = crate::store::now();
        let row = SigningKeyRow {
            kid: material.kid,
            tenant_id: tenant.id.clone(),
            alg: "ES256".to_owned(),
            sealed_private_key: if private {
                material.sealed_private_key
            } else {
                Vec::new()
            },
            public_jwk_json: material.public_jwk_json,
            created_at,
            activate_at: created_at,
            retired_at: None,
            sealed_public_jwk: copy,
        };
        store
            .add_signing_key(row.clone())
            .await
            .expect("store the legacy ES256 row");
        row
    }

    /// An ES256-only database from before this change: the first start after the upgrade adds RS256 and seals
    /// the public copy of the ES256 key, and a token signed before the upgrade still verifies after it.
    #[tokio::test]
    async fn es256_only_database_gains_rs256_and_keeps_the_original_token() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        let tenant = store
            .create_tenant("default", "http://localhost:8080")
            .await
            .expect("tenant from the earlier start");
        let legacy = legacy_es256_row(&store, &master, &tenant, true, None).await;

        let before = KeyService::new(store.clone(), Arc::clone(&master), tenant.id.clone());
        let claims = Claims {
            iss: "http://localhost:8080".to_owned(),
            aud: "hatid-cli".to_owned(),
            sub: "user-1".to_owned(),
            exp: time::OffsetDateTime::now_utc().unix_timestamp() + 600,
        };
        let token = before
            .current()
            .await
            .expect("legacy keyring")
            .sign(&claims)
            .expect("sign before the upgrade");

        let boot = run(&store, &master, &cfg).await.expect("upgrade start");
        let rows = store
            .signing_keys(&boot.tenant.id, None)
            .await
            .expect("rows");
        let es = rows
            .iter()
            .find(|row| row.kid == legacy.kid)
            .expect("the legacy key keeps its kid");
        assert_eq!(es.alg, "ES256");
        assert!(es.sealed_public_jwk.is_some(), "its public copy is sealed");
        assert_eq!(
            rows.iter().filter(|row| row.alg == "RS256").count(),
            1,
            "one RS256 key is added"
        );
        let events = key_create_events(&cfg).await;
        assert_eq!(events.len(), 1, "only the new key is audited");
        let detail: serde_json::Value = serde_json::from_str(&events[0].1).expect("detail is JSON");
        assert_eq!(detail["alg"], "RS256", "the audit names the new key");

        let after = KeyService::new(store.clone(), Arc::clone(&master), boot.tenant.id.clone());
        let back: Claims = after
            .current()
            .await
            .expect("keyring after the upgrade")
            .verify(&token, "http://localhost:8080", Some("hatid-cli"))
            .expect("the token signed before the upgrade still verifies");
        assert_eq!(back, claims);

        run(&store, &master, &cfg).await.expect("a second start");
        assert_eq!(
            key_create_events(&cfg).await.len(),
            1,
            "a second start adds nothing"
        );
    }

    /// A wrong master key stops the upgrade before any write: the ES256 key gets no sealed copy, no RS256 key
    /// is added, and no event is written.
    #[tokio::test]
    async fn wrong_master_on_an_es256_only_database_writes_nothing() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        let tenant = store
            .create_tenant("default", "http://localhost:8080")
            .await
            .expect("tenant");
        let legacy = legacy_es256_row(&store, &master, &tenant, true, None).await;

        let wrong = Arc::new(
            MasterKey::load_or_create(dir.path(), Some(STANDARD.encode([1u8; 32]).as_str()))
                .expect("a well-formed env key"),
        );
        let err = run(&store, &wrong, &cfg)
            .await
            .expect_err("a wrong master key must fail the upgrade");
        assert!(matches!(err, BootstrapError::Signing(_)), "{err:?}");
        let rows = store.signing_keys(&tenant.id, None).await.expect("rows");
        assert_eq!(rows.len(), 1, "no RS256 key is added");
        assert_eq!(rows[0].kid, legacy.kid);
        assert!(
            rows[0].sealed_public_jwk.is_none(),
            "no public copy is sealed"
        );
        assert!(key_create_events(&cfg).await.is_empty(), "no event");
    }

    /// A stored key whose sealed public copy does not open is damaged. Startup stops before any write, and the
    /// copy and the key set are left as they were.
    #[tokio::test]
    async fn damaged_public_copy_stops_startup_before_any_write() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        let tenant = store
            .create_tenant("default", "http://localhost:8080")
            .await
            .expect("tenant");
        let damaged = vec![7u8; 48];
        legacy_es256_row(&store, &master, &tenant, true, Some(damaged.clone())).await;

        let err = run(&store, &master, &cfg)
            .await
            .expect_err("a damaged copy must fail startup");
        assert!(matches!(err, BootstrapError::Signing(_)), "{err:?}");
        let rows = store.signing_keys(&tenant.id, None).await.expect("rows");
        assert_eq!(rows.len(), 1, "no RS256 key is added");
        assert_eq!(
            rows[0].sealed_public_jwk.as_deref(),
            Some(damaged.as_slice())
        );
        assert!(key_create_events(&cfg).await.is_empty(), "no event");
    }

    /// A key with neither private bytes nor a sealed public copy cannot be used or verified. Startup refuses it
    /// rather than falling back to an empty key, and writes nothing.
    #[tokio::test]
    async fn key_with_neither_private_bytes_nor_copy_stops_startup() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        let tenant = store
            .create_tenant("default", "http://localhost:8080")
            .await
            .expect("tenant");
        legacy_es256_row(&store, &master, &tenant, false, None).await;

        let err = run(&store, &master, &cfg)
            .await
            .expect_err("an unusable key must fail startup");
        assert!(matches!(err, BootstrapError::Signing(_)), "{err:?}");
        assert_eq!(count_rows(&cfg, "signing_keys").await, 1, "no key is added");
        assert!(key_create_events(&cfg).await.is_empty(), "no event");
    }

    /// The RS256 audit fails after the ES256 key is stored. The partial start keeps ES256 and adds no RS256 key.
    /// The next start, once the fault is gone, adds RS256 with its own event.
    #[tokio::test]
    async fn a_failed_rs256_audit_keeps_es256_and_the_next_start_finishes() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        let pool = SqlitePool::connect(&cfg.database_url)
            .await
            .expect("fault connection");
        sqlx::query(
            "CREATE TRIGGER fail_rs256_audit BEFORE INSERT ON audit_events \
             WHEN NEW.action = 'key.create' AND NEW.detail_json LIKE '%\"alg\":\"RS256\"%' \
             BEGIN SELECT RAISE(ABORT, 'test fault'); END",
        )
        .execute(&pool)
        .await
        .expect("install the RS256 audit fault");

        let refused = run(&store, &master, &cfg).await;
        assert!(
            matches!(refused, Err(BootstrapError::Store(_))),
            "an RS256 key whose audit cannot be stored fails the start"
        );
        let rows = store
            .signing_keys(
                &store
                    .default_tenant()
                    .await
                    .expect("query")
                    .expect("tenant")
                    .id,
                None,
            )
            .await
            .expect("rows");
        assert_eq!(rows.len(), 1, "only the ES256 key is stored");
        assert_eq!(rows[0].alg, "ES256");
        assert_eq!(key_create_events(&cfg).await.len(), 1, "one event: ES256");

        sqlx::query("DROP TRIGGER fail_rs256_audit")
            .execute(&pool)
            .await
            .expect("remove the RS256 audit fault");
        run(&store, &master, &cfg)
            .await
            .expect("the next start finishes the set");
        assert_eq!(count_rows(&cfg, "signing_keys").await, 2);
        assert_eq!(key_create_events(&cfg).await.len(), 2, "one event per key");
    }

    /// Two different master keys start against one empty database at once. Exactly one start succeeds. The other
    /// is refused, and the stored keys open with the winner's master key only: the loser adds nothing.
    #[test]
    fn competing_masters_on_an_empty_database_store_one_key_per_algorithm() {
        for round in 0..4 {
            let dir = tempdir().expect("temp dir");
            let cfg = config(dir.path(), None);
            let masters = [
                Arc::new(MasterKey::load_or_create(dir.path(), None).expect("master key")),
                Arc::new(
                    MasterKey::load_or_create(
                        dir.path(),
                        Some(STANDARD.encode([9u8; 32]).as_str()),
                    )
                    .expect("another master key"),
                ),
            ];
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            let stores: Vec<DynStore> = rt.block_on(async {
                let mut stores = Vec::new();
                for _ in 0..2 {
                    stores.push(connect(&cfg.database_url).await.expect("open store"));
                }
                stores
            });

            let start = std::sync::Barrier::new(stores.len());
            let results: Vec<Result<Bootstrap, BootstrapError>> = std::thread::scope(|scope| {
                let handles: Vec<_> = stores
                    .iter()
                    .zip(&masters)
                    .map(|(store, master)| {
                        let (cfg, start) = (&cfg, &start);
                        scope.spawn(move || {
                            tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                                .expect("runtime")
                                .block_on(async {
                                    start.wait();
                                    run(store, master, cfg).await
                                })
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().expect("bootstrap thread"))
                    .collect()
            });

            let winners: Vec<usize> = results
                .iter()
                .enumerate()
                .filter_map(|(index, result)| result.is_ok().then_some(index))
                .collect();
            assert_eq!(
                winners.len(),
                1,
                "round {round}: exactly one start succeeds"
            );
            let loser = 1 - winners[0];
            assert!(
                matches!(&results[loser], Err(BootstrapError::Signing(_))),
                "round {round}: the other master is refused as a key failure"
            );
            let tenant = results[winners[0]]
                .as_ref()
                .expect("winner")
                .tenant
                .id
                .clone();
            let (keys, events) = rt.block_on(async {
                let rows = stores[0].signing_keys(&tenant, None).await.expect("rows");
                let events = key_create_events(&cfg).await;
                (rows, events)
            });
            assert_eq!(keys.len(), 2, "round {round}: one ES256 and one RS256 key");
            assert_eq!(events.len(), 2, "round {round}: one event per key");
            // Every stored key opens with the winner's master key, and none with the loser's.
            rt.block_on(async {
                let copies = stored_public_copies(&stores[0], &masters[winners[0]], &tenant)
                    .await
                    .expect("the winner's master opens every key");
                assert!(copies.is_empty(), "round {round}: every copy is sealed");
                assert!(
                    stored_public_copies(&stores[0], &masters[loser], &tenant)
                        .await
                        .is_err(),
                    "round {round}: the loser's master opens nothing"
                );
            });
        }
    }

    /// Makes every insert into `signing_keys` first store `rival` and then skip the insert itself,
    /// as if a racing bootstrap had won the first-key insert. The trigger's own insert does not
    /// fire the trigger again, so the rival row lands and the outer insert reports no new row.
    async fn install_rival_key_trigger(database_url: &str, rival: &SigningKeyRow) {
        let mut sealed = String::new();
        for byte in &rival.sealed_private_key {
            write!(sealed, "{byte:02X}").expect("writing to a String cannot fail");
        }
        let jwk = rival.public_jwk_json.replace('\'', "''");
        let sql = format!(
            "CREATE TRIGGER rival_key_wins BEFORE INSERT ON signing_keys BEGIN \
             INSERT INTO signing_keys (kid, tenant_id, alg, sealed_private_key, public_jwk_json, \
             created_at, retired_at) \
             SELECT '{kid}', NEW.tenant_id, NEW.alg, X'{sealed}', '{jwk}', NEW.created_at, NULL; \
             SELECT RAISE(IGNORE); \
             END",
            kid = rival.kid,
        );
        let pool = SqlitePool::connect(database_url)
            .await
            .expect("second connection");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&pool)
            .await
            .expect("install the rival trigger");
    }

    #[tokio::test]
    async fn racing_first_key_from_another_master_key_leaves_the_issuer_alone() {
        // The tenant exists with no keys. A rival bootstrap stores its key, sealed with a different
        // master key, between this bootstrap's check and its insert. The issuer change must not
        // happen, because the stored keys cannot be opened.
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        let tenant = store
            .create_tenant("default", "http://localhost:8080")
            .await
            .expect("tenant without keys");

        let other =
            MasterKey::load_or_create(dir.path(), Some(STANDARD.encode([9u8; 32]).as_str()))
                .expect("another master key");
        let rival = generate_es256(&other, tenant.id.clone());
        install_rival_key_trigger(&cfg.database_url, &rival).await;

        let err = run(&store, &master, &cfg)
            .await
            .expect_err("a key the master key cannot open must fail startup");
        assert!(matches!(err, BootstrapError::Signing(_)), "{err:?}");
        assert_eq!(
            store
                .default_tenant()
                .await
                .expect("query")
                .expect("tenant")
                .issuer,
            "http://localhost:8080"
        );
    }

    #[tokio::test]
    async fn bootstrap_refuses_a_master_key_that_cannot_open_the_keys() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        run(&store, &master, &cfg).await.expect("first run");

        let encoded = STANDARD.encode([1u8; 32]);
        let wrong = Arc::new(
            MasterKey::load_or_create(dir.path(), Some(encoded.as_str()))
                .expect("a well-formed env key"),
        );
        // The key failure must come before any write, so the stored issuer stays as it was.
        let err = run(&store, &wrong, &cfg)
            .await
            .expect_err("a wrong master key must fail startup");
        assert!(matches!(err, BootstrapError::Signing(_)), "{err:?}");
        assert_eq!(
            store
                .default_tenant()
                .await
                .expect("query")
                .expect("tenant")
                .issuer,
            "http://localhost:8080"
        );
    }

    #[tokio::test]
    async fn setup_link_needs_a_bootstrapped_server() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, _master) = open(&cfg).await;
        let err = mint_setup_link(&store).await.expect_err("no tenant yet");
        assert!(matches!(err, BootstrapError::NotBootstrapped), "{err:?}");
        assert!(err.to_string().contains("hatid-server serve"), "{err}");
    }

    #[tokio::test]
    async fn setup_link_uses_the_db_issuer() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        let boot = run(&store, &master, &cfg).await.expect("bootstrap");

        // The stored issuer is what tokens carry, so the link must follow it, not the config.
        store
            .set_issuer(&boot.tenant.id, "https://stored.example")
            .await
            .expect("change stored issuer");
        let link = mint_setup_link(&store).await.expect("link");
        assert!(
            link.as_str()
                .starts_with("https://stored.example/setup?token="),
            "{link}"
        );
        assert!(
            store
                .peek_setup_token(&boot.tenant.id, &SecretHash::of(&token_param(&link)))
                .await
                .expect("peek")
        );
    }

    /// A restart before enrollment mints a second automatic link. After the first link creates the
    /// administrator, the earlier-printed second link is dead, and a deliberate recovery link still
    /// completes setup. Startup links are automatic and `mint_setup_link` links are not.
    #[tokio::test]
    async fn automatic_links_die_with_the_first_admin_but_recovery_links_do_not() {
        use crate::store::{BootstrapCompletion, PasskeyRow};
        use hatid::UserId;
        use uuid::Uuid;

        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        let first = run(&store, &master, &cfg).await.expect("first start");
        let second = run(&store, &master, &cfg).await.expect("restart");
        let tenant = first.tenant.id.clone();
        let link_1 = first.setup_link.expect("first link");
        let link_2 = second.setup_link.expect("second link");

        let completion = |name: &str| BootstrapCompletion {
            expected_issuer: cfg.issuer_str().to_owned(),
            username: name.to_owned(),
            display_name: None,
            passkey: PasskeyRow {
                id: Uuid::new_v4(),
                user_id: UserId(Uuid::new_v4()),
                credential_id: format!("cred-{name}"),
                passkey_json: "{}".to_owned(),
                name: "test".to_owned(),
                created_at: crate::store::now(),
                last_used_at: None,
            },
            admin_group: ADMINS_GROUP.to_owned(),
            audit_action: "admin.bootstrap".to_owned(),
            audit_detail: serde_json::json!({}),
        };
        let finish = |link: &url::Url, name: &str| {
            let hash = SecretHash::of(&token_param(link));
            let completion = completion(name);
            let store = store.clone();
            let tenant = tenant.clone();
            async move {
                store
                    .complete_bootstrap(&tenant, &hash, completion)
                    .await
                    .expect("complete")
            }
        };

        assert!(finish(&link_1, "alice").await.is_some());
        assert!(
            finish(&link_2, "mallory").await.is_none(),
            "the earlier automatic link is dead once an administrator exists"
        );
        assert_eq!(store.count_users(&tenant).await.expect("count"), 1);

        let recovery = mint_setup_link(&store).await.expect("recovery link");
        assert!(
            finish(&recovery, "bob").await.is_some(),
            "a deliberate recovery link works after bootstrap"
        );
        assert_eq!(store.count_users(&tenant).await.expect("count"), 2);
    }

    #[tokio::test]
    async fn setup_link_recovery_works_with_an_admin_present() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        let boot = run(&store, &master, &cfg).await.expect("bootstrap");
        make_admin(&store, &boot.tenant).await;

        let link = mint_setup_link(&store).await.expect("recovery link");
        assert!(
            link.as_str()
                .starts_with("http://localhost:8080/setup?token="),
            "{link}"
        );
        assert!(
            store
                .peek_setup_token(&boot.tenant.id, &SecretHash::of(&token_param(&link)))
                .await
                .expect("peek")
        );
    }
}
