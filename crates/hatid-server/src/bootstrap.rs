//! First-run bootstrap: makes sure the default tenant, its signing key, the admin group and the CLI
//! client exist, and mints a one-hour setup link while no administrator exists.
//!
//! Every step checks before it writes, so a restart changes nothing that already exists. The
//! issuer is checked before any write, so a refused change leaves the store untouched.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::{ADMINS_GROUP, CLI_CLIENT_ID, TenantId};
use thiserror::Error;
use time::Duration;
use url::Url;

use crate::config::Config;
use crate::crypto::master_key::MasterKey;
use crate::crypto::signing::{Keyring, SigningError, generate_es256};
use crate::store::{ClientRow, DynStore, SecretHash, StoreError, TenantRow};

const DEFAULT_TENANT_SLUG: &str = "default";
const SETUP_TOKEN_TTL: Duration = Duration::HOUR;
const CLI_CLIENT_NAME: &str = "hatid CLI";
const CLI_REDIRECT_URIS: [&str; 2] = ["http://127.0.0.1/callback", "http://[::1]/callback"];
const CLI_GRANT_TYPES: [&str; 2] = ["authorization_code", "refresh_token"];
const CLI_SCOPES: [&str; 6] = [
    "openid",
    "profile",
    "email",
    "groups",
    "offline_access",
    "hatid:admin",
];

/// What bootstrap found or created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bootstrap {
    /// The default tenant, with its current issuer.
    pub tenant: TenantRow,
    /// A one-hour setup link, present only while no administrator exists.
    pub setup_link: Option<Url>,
}

/// Why bootstrap could not finish. None of the messages contain a secret.
#[derive(Debug, Error)]
#[expect(
    clippy::module_name_repetitions,
    reason = "BootstrapError is the name fixed by the server design"
)]
pub enum BootstrapError {
    /// The stored issuer is locked and the configured issuer differs.
    #[error(
        "issuer is locked to `{stored}`, but the configured issuer is `{configured}`. To change the issuer, run `hatid-server change-issuer`."
    )]
    IssuerLocked {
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
/// Returns [`BootstrapError::IssuerLocked`] if the stored issuer is locked and differs from the
/// configured one, [`BootstrapError::Signing`] if the stored keys cannot be opened with `master`,
/// and [`BootstrapError::Store`] or [`BootstrapError::Link`] for other failures.
pub async fn run(
    store: &DynStore,
    master: &MasterKey,
    cfg: &Config,
) -> Result<Bootstrap, BootstrapError> {
    let issuer = cfg.issuer_str();
    let tenant = match store.default_tenant().await? {
        Some(tenant) => reconcile_issuer(store, tenant, issuer).await?,
        None => store.create_tenant(DEFAULT_TENANT_SLUG, issuer).await?,
    };

    if store.active_signing_keys(&tenant.id).await?.is_empty() {
        store
            .add_signing_key(generate_es256(master, tenant.id.clone()))
            .await?;
    }
    // Loading proves this master key opens the stored keys, so a wrong key fails here.
    Keyring::load(store, master, tenant.id.clone()).await?;

    store.ensure_group(&tenant.id, ADMINS_GROUP).await?;
    ensure_cli_client(store, &tenant.id).await?;

    let setup_link = if has_admin(store, &tenant.id).await? {
        None
    } else {
        Some(issue_setup_link(store, &tenant.id, issuer).await?)
    };
    Ok(Bootstrap { tenant, setup_link })
}

/// Mints a fresh one-hour setup link on the default tenant's stored issuer, the same issuer its
/// tokens carry. This is the local recovery path, so it works whether or not an administrator
/// exists. It needs an existing default tenant, which [`run`] creates.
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
    issue_setup_link(store, &tenant.id, &tenant.issuer).await
}

async fn reconcile_issuer(
    store: &DynStore,
    mut tenant: TenantRow,
    issuer: &str,
) -> Result<TenantRow, BootstrapError> {
    if tenant.issuer == issuer {
        return Ok(tenant);
    }
    if tenant.issuer_locked {
        return Err(BootstrapError::IssuerLocked {
            stored: tenant.issuer,
            configured: issuer.to_owned(),
        });
    }
    store.set_issuer(&tenant.id, issuer).await?;
    issuer.clone_into(&mut tenant.issuer);
    Ok(tenant)
}

async fn ensure_cli_client(store: &DynStore, tenant: &TenantId) -> Result<(), StoreError> {
    if store.get_client(tenant, CLI_CLIENT_ID).await?.is_some() {
        return Ok(());
    }
    store
        .upsert_client(
            tenant,
            ClientRow {
                id: CLI_CLIENT_ID.to_owned(),
                name: CLI_CLIENT_NAME.to_owned(),
                client_type: "public".to_owned(),
                secret_hash: None,
                redirect_uris_json: json_array(&CLI_REDIRECT_URIS),
                grant_types_json: json_array(&CLI_GRANT_TYPES),
                scopes_json: json_array(&CLI_SCOPES),
                skip_consent: true,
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
) -> Result<Url, BootstrapError> {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes[..]);
    let token = URL_SAFE_NO_PAD.encode(bytes);
    store
        .create_setup_token(
            tenant,
            &SecretHash::of(&token),
            crate::store::now() + SETUP_TOKEN_TTL,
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
    use std::path::Path;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Serialize};
    use sqlx::sqlite::SqlitePool;
    use tempfile::tempdir;

    use hatid::ADMINS_GROUP;

    use crate::config::Config;
    use crate::crypto::master_key::MasterKey;
    use crate::crypto::signing::Keyring;
    use crate::store::{DynStore, NewUser, SecretHash, connect};

    use super::{BootstrapError, mint_setup_link, run};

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

    async fn open(cfg: &Config) -> (DynStore, MasterKey) {
        let store = connect(&cfg.database_url).await.expect("open store");
        let master = MasterKey::load_or_create(&cfg.data_dir, None).expect("master key");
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
            store
                .active_signing_keys(&tenant.id)
                .await
                .expect("keys")
                .len(),
            1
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
        let ring1 = Keyring::load(&store1, &master1, tenant_id.clone())
            .await
            .expect("keyring after run 1");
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
            1
        );
        let ring2 = Keyring::load(&store2, &master2, tenant_id.clone())
            .await
            .expect("keyring after run 2");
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
        assert!(err.to_string().contains("change-issuer"), "{err}");
        assert!(
            matches!(err, BootstrapError::IssuerLocked { .. }),
            "{err:?}"
        );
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
    async fn bootstrap_issuer_unlocked_updates() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        run(&store, &master, &cfg).await.expect("first run");

        let moved = config(dir.path(), Some("https://other.example"));
        let boot = run(&store, &master, &moved)
            .await
            .expect("unlocked issuer changes");
        assert_eq!(boot.tenant.issuer, "https://other.example");
        assert_eq!(
            store
                .default_tenant()
                .await
                .expect("query")
                .expect("tenant")
                .issuer,
            "https://other.example"
        );
        let link = boot.setup_link.expect("no admin yet, so a link");
        assert!(
            link.as_str()
                .starts_with("https://other.example/setup?token="),
            "{link}"
        );
    }

    #[tokio::test]
    async fn bootstrap_refuses_a_master_key_that_cannot_open_the_keys() {
        let dir = tempdir().expect("temp dir");
        let cfg = config(dir.path(), None);
        let (store, master) = open(&cfg).await;
        run(&store, &master, &cfg).await.expect("first run");

        let encoded = STANDARD.encode([1u8; 32]);
        let wrong = MasterKey::load_or_create(dir.path(), Some(encoded.as_str()))
            .expect("a well-formed env key");
        assert!(run(&store, &wrong, &cfg).await.is_err());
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
    async fn setup_link_uses_the_stored_issuer() {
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
