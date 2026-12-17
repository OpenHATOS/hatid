//! Server library for hatid.
//!
//! The library never reads the process environment. The caller passes a [`Config`] and a
//! [`MasterKey`], and [`build_app`] returns the HTTP router ready to serve.

use std::sync::Arc;

use axum::Router;
use thiserror::Error;
use webauthn_rs::prelude::{Url, Webauthn, WebauthnBuilder, WebauthnError};

pub mod bootstrap;
pub mod config;
pub mod crypto;
pub mod session;
pub mod store;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod web;

use bootstrap::{Bootstrap, BootstrapError};
use config::Config;
use crypto::master_key::MasterKey;
use crypto::signing::{Keyring, SigningError};
use store::{DynStore, StoreError, TenantRow};

/// What every request handler shares.
#[derive(Clone)]
pub struct AppState {
    /// The database, behind the tenant-scoped [`store::Store`] trait.
    pub store: DynStore,
    /// The default tenant that this server serves.
    pub tenant: TenantRow,
    /// The tenant's unsealed signing keys.
    pub keyring: Arc<Keyring>,
    /// The passkey relying party: RP ID is the issuer host, origin is the issuer origin.
    pub webauthn: Arc<Webauthn>,
    /// The effective configuration.
    pub config: Arc<Config>,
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
}

/// Opens the store, runs bootstrap, and loads the keys. Returns the shared state and the
/// bootstrap report, which carries the setup link while no administrator exists.
///
/// # Errors
///
/// Returns [`BuildError`] if the store cannot be opened, bootstrap refuses (for example a locked
/// issuer that differs from the configured one), the keys do not open with `master`, or the
/// issuer cannot host passkeys.
pub async fn build_state(
    config: Config,
    master: MasterKey,
) -> Result<(AppState, Bootstrap), BuildError> {
    let store = store::connect(&config.database_url).await?;
    let boot = bootstrap::run(&store, &master, &config).await?;
    let keyring = Keyring::load(&store, &master, boot.tenant.id.clone()).await?;
    let webauthn = build_webauthn(&config)?;
    let state = AppState {
        store,
        tenant: boot.tenant.clone(),
        keyring: Arc::new(keyring),
        webauthn: Arc::new(webauthn),
        config: Arc::new(config),
    };
    Ok((state, boot))
}

/// Builds the HTTP router for the configured server, with bootstrap applied first.
///
/// # Errors
///
/// Returns the same errors as [`build_state`].
pub async fn build_app(
    config: Config,
    master: MasterKey,
) -> Result<(Router, Bootstrap), BuildError> {
    let (state, boot) = build_state(config, master).await?;
    Ok((web::router(state), boot))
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
