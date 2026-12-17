//! First-run bootstrap: makes sure the default tenant, its signing key, the admin group and the CLI
//! client exist, and mints a one-hour setup link while no administrator exists.
//!
//! Every step checks before it writes, so a restart changes nothing that already exists. A locked
//! issuer refuses first. The stored keys must open with the master key before the issuer can
//! move. Two bootstraps may run at once against one database. The conditional writes in the store
//! make the racing steps converge on one tenant and one initial key.

use std::fmt;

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
        Some(tenant) => tenant,
        None => create_default_tenant(store, issuer).await?,
    };

    // A locked issuer refuses first. Then the keys must be in place and must open with this master
    // key. Only after that may the issuer move, so a failed startup leaves the issuer as it was.
    refuse_locked_change(&tenant, issuer)?;
    if store.active_signing_keys(&tenant.id).await?.is_empty() {
        // Atomic in the store, so a racing bootstrap cannot add a second initial key. Whichever
        // key ends up stored, the load below checks it.
        store
            .add_signing_key_if_none(generate_es256(master, tenant.id.clone()))
            .await?;
    }
    // Loading proves every active key opens with this master key and matches its public half.
    Keyring::load(store, master, tenant.id.clone()).await?;
    let tenant = reconcile_issuer(store, tenant, issuer).await?;

    store.ensure_group(&tenant.id, ADMINS_GROUP).await?;
    ensure_cli_client(store, &tenant.id).await?;

    let setup_link = if has_admin(store, &tenant.id).await? {
        None
    } else {
        Some(issue_setup_link(store, &tenant.id, issuer, true).await?)
    };
    Ok(Bootstrap { tenant, setup_link })
}

/// Mints a fresh one-hour setup link on the default tenant's stored issuer, the same issuer its
/// tokens carry. This is the local recovery path, so it works whether or not an administrator
/// exists. The token is a deliberate recovery token, not an automatic startup token, so it still
/// completes setup after the issuer is locked. It needs an existing default tenant, which [`run`] creates.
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

/// The early diagnostic for a locked issuer. It reads only the row already loaded. The conditional
/// update in [`reconcile_issuer`] still decides for a lock taken after this read.
fn refuse_locked_change(tenant: &TenantRow, issuer: &str) -> Result<(), BootstrapError> {
    if tenant.issuer != issuer && tenant.issuer_locked {
        return Err(BootstrapError::IssuerLocked {
            stored: tenant.issuer.clone(),
            configured: issuer.to_owned(),
        });
    }
    Ok(())
}

/// Moves an unlocked issuer to `issuer`. The update succeeds only while the tenant is unlocked,
/// so a lock taken by another process after the read cannot be overwritten.
async fn reconcile_issuer(
    store: &DynStore,
    mut tenant: TenantRow,
    issuer: &str,
) -> Result<TenantRow, BootstrapError> {
    if tenant.issuer == issuer {
        return Ok(tenant);
    }
    if store.set_issuer_if_unlocked(&tenant.id, issuer).await? {
        issuer.clone_into(&mut tenant.issuer);
        return Ok(tenant);
    }
    let current = store.default_tenant().await?.ok_or(StoreError::NotFound)?;
    if current.issuer == issuer {
        return Ok(current);
    }
    Err(BootstrapError::IssuerLocked {
        stored: current.issuer,
        configured: issuer.to_owned(),
    })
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

    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use serde::{Deserialize, Serialize};
    use sqlx::sqlite::SqlitePool;
    use tempfile::tempdir;

    use hatid::ADMINS_GROUP;

    use crate::config::Config;
    use crate::crypto::master_key::MasterKey;
    use crate::crypto::signing::{Keyring, generate_es256};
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
            client.grant_types_json,
            r#"["authorization_code","refresh_token"]"#
        );
        assert_eq!(
            client.scopes_json,
            r#"["openid","profile","email","groups","offline_access","hatid:admin"]"#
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
    fn concurrent_bootstraps_create_one_tenant_and_one_key() {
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
                                let master = MasterKey::load_or_create(&cfg.data_dir, None)
                                    .expect("master key");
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
        let (tenants, keys) = rt.block_on(async {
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
            (tenants, keys)
        });
        assert_eq!((tenants, keys), (1, 1));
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

        let moved = config(dir.path(), Some("https://other.example"));
        let err = run(&store, &master, &moved)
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
        let wrong = MasterKey::load_or_create(dir.path(), Some(encoded.as_str()))
            .expect("a well-formed env key");
        // A different configured issuer is attempted too. The key failure must come before the
        // write, so the stored issuer stays as it was.
        let moved = config(dir.path(), Some("https://other.example"));
        let err = run(&store, &wrong, &moved)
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
