//! Server library for hatid.
//!
//! The library never reads the process environment. The caller passes a [`Config`] and a
//! [`MasterKey`], and [`build_app`] returns the HTTP router ready to serve.

use std::sync::Arc;

use axum::Router;
use thiserror::Error;
use webauthn_rs::prelude::{Url, Webauthn, WebauthnBuilder, WebauthnError};

pub mod admin_api;
pub mod bootstrap;
#[cfg(feature = "test-support-client")]
pub mod cli_support;
pub mod client_ip;
pub mod config;
pub mod crypto;
pub mod data_dir;
pub mod enrollment;
pub mod issuer;
pub mod key_rotation;
pub mod oidc;
pub mod probe;
pub mod rate_limit;
pub mod session;
pub mod store;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod web;

use bootstrap::{Bootstrap, BootstrapError};
use config::Config;
use crypto::key_material::SigningAlg;
use crypto::master_key::MasterKey;
use crypto::signing::{KeyService, SigningError};
use store::{DynStore, RateClock, StoreError, TenantRow};

/// What every request handler shares.
#[derive(Clone)]
pub struct AppState {
    /// The database, behind the tenant-scoped [`store::Store`] trait.
    pub store: DynStore,
    /// The default tenant that this server serves.
    pub tenant: TenantRow,
    /// The tenant's signing keys. Each use reads the store, so a key added or rotated by another replica is seen
    /// without a restart. Callers take one snapshot per request with [`KeyService::current`].
    pub keyring: Arc<KeyService>,
    /// The passkey relying party: RP ID is the issuer host, origin is the issuer origin.
    pub webauthn: Arc<Webauthn>,
    /// The effective configuration.
    pub config: Arc<Config>,
    /// The clock that rate-limit windows are judged against. Production reads the real time; tests
    /// pass a controlled clock so window expiry is exact without sleeping.
    pub rate_clock: RateClock,
    /// The purpose-limited key that keys device user-code hashes. Derived from the master key, so it is
    /// the same after a restart and on every replica that shares the master key.
    pub(crate) user_code_key: Arc<crypto::user_code_key::UserCodeKey>,
    /// The master key. Seals and opens each password pair's TOTP key, bound to its tenant, user and pair.
    pub(crate) master: Arc<MasterKey>,
    /// Bounded Argon2id hashing for password sign-in and setup.
    pub(crate) passwords: Arc<crypto::password::PasswordHasher>,
}

/// Why the server could not be built.
#[derive(Debug, Error)]
pub enum BuildError {
    /// The database could not be opened.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Bootstrap could not bring the store to the configured state.
    #[error(transparent)]
    Bootstrap(#[from] BootstrapError),
    /// The stored signing keys could not be loaded.
    #[error(transparent)]
    Signing(#[from] SigningError),
    /// The issuer cannot be used as a passkey relying party.
    #[error("the issuer cannot be used for passkeys: {0}")]
    Passkeys(#[from] WebauthnError),
    /// The issuer URL has a path. The server serves its endpoints, forms and assets at the root,
    /// so the issuer must be an origin with no path.
    #[error(
        "the issuer must be an origin with no path, such as https://id.example.org, because the \
         server serves every endpoint at the root; remove the path from the issuer and restart"
    )]
    IssuerHasPath,
    /// The issuer host is an IP address. Browsers reject IP addresses as passkey hosts, even on
    /// loopback, so passkey sign-in needs a domain name or `localhost`.
    #[error(
        "the issuer {0} uses an IP address, but passkey sign-in needs a domain name or localhost; \
         change the issuer host and restart"
    )]
    IssuerIsIpAddress(String),
}

/// Opens the store, runs bootstrap, and loads the keys. Returns the shared state and the
/// bootstrap report, which carries the setup link while no administrator exists.
///
/// The issuer is checked before the store is opened, so an issuer with a path, or one that cannot
/// host passkeys, fails without writing anything.
///
/// # Errors
///
/// Returns [`BuildError`] if the issuer cannot host passkeys, the store cannot be opened,
/// bootstrap refuses (for example a locked issuer that differs from the configured one), or the
/// keys do not open with `master`.
pub async fn build_state(
    config: Config,
    master: MasterKey,
) -> Result<(AppState, Bootstrap), BuildError> {
    let clock: RateClock = Arc::new(store::now);
    build_state_with_clock(config, master, clock).await
}

/// The same construction as [`build_state`], with rate-limit windows judged against `rate_clock`.
/// Tests use it to move time forward; the server binary always uses [`build_state`].
///
/// # Errors
///
/// Returns the same errors as [`build_state`].
pub async fn build_state_with_clock(
    config: Config,
    master: MasterKey,
    rate_clock: RateClock,
) -> Result<(AppState, Bootstrap), BuildError> {
    let webauthn = passkey_relying_party(&config)?;
    let configured = config.issuer_str().to_owned();
    // The serving lease is taken before any migration, and a differing stored issuer is refused before one.
    let store = store::connect_serving(&config.database_url, &configured)
        .await
        .map_err(|err| fenced_error(err, &configured))?;
    // Shared by the key service and the user-code key, so the master key is never copied.
    let master = Arc::new(master);
    let boot = bootstrap::run(&store, &master, &config).await?;
    // Bootstrap has agreed on this issuer and epoch. From here every new connection must still find both.
    store
        .arm_issuer_fence(&configured, boot.tenant.issuer_epoch)
        .await
        .map_err(|err| fenced_error(err, &configured))?;
    let keyring = KeyService::new(store.clone(), Arc::clone(&master), boot.tenant.id.clone())
        .with_issuer_epoch(boot.tenant.issuer_epoch);
    warm_signer(&keyring).await?;
    let state = AppState {
        store,
        tenant: boot.tenant.clone(),
        keyring: Arc::new(keyring),
        webauthn: Arc::new(webauthn),
        config: Arc::new(config),
        rate_clock,
        user_code_key: Arc::new(crypto::user_code_key::UserCodeKey::derive(&master)),
        master: Arc::clone(&master),
        passwords: Arc::new(crypto::password::PasswordHasher::for_this_host()),
    };
    Ok((state, boot))
}

/// Maps a fence refusal to the error startup reports for a differing issuer, so callers see one error type.
fn fenced_error(err: StoreError, configured: &str) -> BuildError {
    match err {
        StoreError::IssuerMismatch { stored } => {
            BuildError::Bootstrap(BootstrapError::IssuerFixed {
                stored,
                configured: configured.to_owned(),
            })
        }
        other => BuildError::Store(other),
    }
}

/// Reads the usable stored keys once: `current` reads only rows not yet ended beyond the hint window, so a usable
/// key that will not open with `master` stops startup. Bootstrap has already checked every stored row. This also
/// checks that the ES256 signer every access token uses is present. The snapshot is dropped at once: requests read their own.
async fn warm_signer(keys: &KeyService) -> Result<(), SigningError> {
    let current = keys.current().await?;
    if current.signing_kid(SigningAlg::Es256).is_none() {
        return Err(SigningError::NoActiveKey);
    }
    Ok(())
}

/// Builds the HTTP router for the configured server, with bootstrap applied first. This is the
/// entry point the server binary uses.
///
/// # Errors
///
/// Returns the same errors as [`build_state`].
pub async fn build_app(
    config: Config,
    master: MasterKey,
) -> Result<(Router, Bootstrap), BuildError> {
    let (router, boot, _state) = build_app_with_state(config, master).await?;
    Ok((router, boot))
}

/// The same construction as [`build_app`], also returning the shared state. Tests use it to read
/// the store while the server runs, and the router stays the one production serves.
///
/// # Errors
///
/// Returns the same errors as [`build_state`].
pub async fn build_app_with_state(
    config: Config,
    master: MasterKey,
) -> Result<(Router, Bootstrap, AppState), BuildError> {
    let (state, boot) = build_state(config, master).await?;
    Ok((web::router(state.clone()), boot, state))
}

/// [`build_app_with_state`] on a caller's rate-limit clock. Only tests call it.
///
/// # Errors
///
/// Returns the same errors as [`build_state`].
pub async fn build_app_with_state_and_clock(
    config: Config,
    master: MasterKey,
    rate_clock: RateClock,
) -> Result<(Router, Bootstrap, AppState), BuildError> {
    let (state, boot) = build_state_with_clock(config, master, rate_clock).await?;
    Ok((web::router(state.clone()), boot, state))
}

/// The passkey relying party for the configured issuer. The issuer must have no path, and browsers
/// accept only domain names, so a path or an IP-literal issuer is refused here, with an error that
/// says how to fix it.
fn passkey_relying_party(config: &Config) -> Result<Webauthn, BuildError> {
    if config.issuer.path() != "/" {
        return Err(BuildError::IssuerHasPath);
    }
    if config.issuer.domain().is_none() && config.issuer.host_str().is_some() {
        return Err(BuildError::IssuerIsIpAddress(
            config.issuer_str().to_owned(),
        ));
    }
    Ok(build_webauthn(config)?)
}

/// The WebAuthn relying party for the issuer. The RP ID is the issuer's host and the origin is
/// the issuer's origin, so passkeys are bound to the address users type.
fn build_webauthn(config: &Config) -> Result<Webauthn, WebauthnError> {
    let rp_id = config
        .issuer
        .host_str()
        .ok_or(WebauthnError::Configuration)?;
    let origin = Url::parse(&config.issuer.origin().ascii_serialization())
        .map_err(|_| WebauthnError::Configuration)?;
    WebauthnBuilder::new(rp_id, &origin)?
        .rp_name("hatid")
        .build()
}

/// A server built on a fresh SQLite file, for in-crate tests of the production paths that read the store. The
/// directory lives as long as the returned guard.
#[cfg(test)]
pub(crate) async fn test_state() -> (AppState, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("a temporary data directory");
    let data = dir.path().display().to_string();
    let env = std::collections::HashMap::from([
        ("HATID_DATA_DIR".to_owned(), data.clone()),
        (
            "HATID_ISSUER".to_owned(),
            "http://localhost:9000".to_owned(),
        ),
        (
            "HATID_DATABASE_URL".to_owned(),
            format!("sqlite://{data}/hatid.db?mode=rwc"),
        ),
    ]);
    let config = Config::load(None, &env).expect("test configuration");
    let master = MasterKey::load_or_create(dir.path(), None).expect("master key");
    let (state, _boot) = build_state(config, master)
        .await
        .expect("the test server builds");
    (state, dir)
}
