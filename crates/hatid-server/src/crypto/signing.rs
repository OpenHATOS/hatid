//! Per-tenant ES256 signing keys: generation, sealed storage, JWT signing and verification, JWKS.
//!
//! A tenant's private keys are stored sealed with the [`MasterKey`]. Public halves are stored as
//! JWK JSON, and the same JWK is published by [`Keyring::jwks`]. The `kid` is the first 16
//! characters of the base64url SHA-256 JWK thumbprint (RFC 7638).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

#[cfg(test)]
use base64::Engine as _;
#[cfg(test)]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::TenantId;
use jsonwebtoken::{Header, Validation};
#[cfg(test)]
use p256::ecdsa::{SigningKey, VerifyingKey};
#[cfg(test)]
use p256::elliptic_curve::Generate as _;
#[cfg(test)]
use p256::pkcs8::EncodePrivateKey as _;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
#[cfg(test)]
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::crypto::key_material::{self, PrivateMaterial, PublicMaterial, SigningAlg, StoredKey};
use crate::crypto::master_key::{MasterKey, MasterKeyError};
use crate::store::{DynStore, SigningKeyRow, StoreError, signing_row};

#[cfg(test)]
const ALG: &str = "ES256";
#[cfg(test)]
const KID_LEN: usize = 16;

/// Clock skew a replica may show against another, and the margin each key window keeps past a token's life.
pub const KEY_SKEW: Duration = Duration::minutes(5);
/// How long before a scheduled rotation its successor is published.
pub const KEY_PREPUBLISH: Duration = Duration::hours(24);
/// How long a retired key stays in JWKS: the 10-minute token life plus [`KEY_SKEW`].
pub const KEY_PUBLISH_AFTER: Duration = Duration::minutes(15);
/// How long a retired key verifies logout hints: the session life plus [`KEY_SKEW`].
pub const KEY_HINT_AFTER: Duration = Duration::minutes(14 * 24 * 60 + 5);
/// The noncritical private header that carries the issuer epoch of a migrated issuer. It is never a claim.
const EPOCH_HEADER: &str = "hatid_issuer_epoch";

/// Where a key stands at one instant. Every end is exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    /// Unretired and before its activation: published, never signing.
    Pending,
    /// The signer at this instant: published, signing.
    Signing,
    /// Not signing and before its end plus [`KEY_PUBLISH_AFTER`]: published.
    Published,
    /// Out of JWKS, still verifying logout hints until its end plus [`KEY_HINT_AFTER`].
    LogoutOnly,
    /// Verifies nothing.
    Retired,
}

impl KeyStatus {
    /// The name the admin API shows.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Signing => "signing",
            Self::Published => "published",
            Self::LogoutOnly => "logout_only",
            Self::Retired => "retired",
        }
    }

    /// Whether the key is in JWKS and verifies access tokens.
    #[must_use]
    pub fn publishes(self) -> bool {
        matches!(self, Self::Pending | Self::Signing | Self::Published)
    }

    /// Whether the key verifies logout hints.
    #[must_use]
    pub fn hints(self) -> bool {
        self.publishes() || self == Self::LogoutOnly
    }
}

/// The status of `row` at `at`, judged against every row `all` of the tenant. The signer is chosen by
/// [`signing_row`], so a lagging replica and the store agree on it.
#[must_use]
pub fn key_status(row: &SigningKeyRow, all: &[SigningKeyRow], at: OffsetDateTime) -> KeyStatus {
    if signing_row(all, &row.alg, at).is_some_and(|signer| signer.kid == row.kid) {
        return KeyStatus::Signing;
    }
    if row.retired_at.is_none() && at < row.activate_at {
        return KeyStatus::Pending;
    }
    // A key that is not signing and has no end was never activated and never closed. The store's
    // unique open key per algorithm makes this unreachable, and treating it as published keeps it verifiable.
    let Some(end) = row.retired_at else {
        return KeyStatus::Published;
    };
    if at < end + KEY_PUBLISH_AFTER {
        KeyStatus::Published
    } else if at < end + KEY_HINT_AFTER {
        KeyStatus::LogoutOnly
    } else {
        KeyStatus::Retired
    }
}

/// When the open key `open` must be succeeded, if a scheduled rotation is due at `at`. Returns the successor's
/// activation: `period` after `open` activated, or 24 hours after `at` when that is later. A pending key is never
/// due, and neither is a key that has ended.
#[must_use]
pub fn next_activation(
    open: &SigningKeyRow,
    at: OffsetDateTime,
    period: Duration,
) -> Option<OffsetDateTime> {
    if open.retired_at.is_some() || at < open.activate_at {
        return None;
    }
    let due = open.activate_at + period - KEY_PREPUBLISH;
    if at < due {
        return None;
    }
    Some((open.activate_at + period).max(at + KEY_PREPUBLISH))
}

/// One key as a snapshot holds it: its status and the material opened from its row.
struct Held {
    status: KeyStatus,
    public: Arc<PublicMaterial>,
    private: Option<Arc<PrivateMaterial>>,
}

/// What a token is verified for. Access tokens accept only published ES256 keys; hints accept every key that
/// verifies hints.
#[derive(Debug, Clone, Copy)]
enum Purpose {
    Access,
    Hint,
}

impl Purpose {
    fn admits(self, held: &Held) -> bool {
        match self {
            Self::Access => held.public.alg() == SigningAlg::Es256 && held.status.publishes(),
            Self::Hint => held.status.hints(),
        }
    }
}

const fn slot(alg: SigningAlg) -> usize {
    match alg {
        SigningAlg::Es256 => 0,
        SigningAlg::Rs256 => 1,
    }
}

/// One tenant's keys as they were at one instant. Build it with [`KeyService::current`] for one request, and
/// use it for that request only: it signs only within [`KEY_SKEW`] of the instant it was read.
pub struct Keyring {
    /// The instant the key windows were judged at. `None` for the legacy loader, which has no windows.
    at: Option<OffsetDateTime>,
    /// The issuer epoch this snapshot signs with and accepts. `None` for an issuer that has never changed.
    issuer_epoch: Option<Uuid>,
    keys: Vec<Held>,
    signers: [Option<usize>; 2],
}

/// Material opened from one stored row, with the row it came from. It is reused only for that exact row.
#[derive(Clone)]
struct OpenedKey {
    row: SigningKeyRow,
    public: Arc<PublicMaterial>,
    private: Option<Arc<PrivateMaterial>>,
}

/// A sealed public copy that a stored row lacks. Returned by [`stored_public_copies`] for the caller to store.
pub struct PublicCopy {
    /// The key the copy belongs to.
    pub kid: String,
    /// The sealed public copy, for `seal_signing_key_public`.
    pub sealed: Vec<u8>,
}

impl fmt::Debug for PublicCopy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicCopy")
            .field("kid", &self.kid)
            .field("sealed", &"[redacted]")
            .finish()
    }
}

/// Reads one tenant's signing keys from the store on each use. Material is cached only per exact row, and the
/// cache is kept only after a read succeeds, so a failed read cannot leave material behind.
pub struct KeyService {
    store: DynStore,
    master: Arc<MasterKey>,
    tenant: TenantId,
    /// The issuer epoch given to every keyring this service builds. `None` until [`KeyService::with_issuer_epoch`].
    issuer_epoch: Option<Uuid>,
    cache: Mutex<HashMap<String, OpenedKey>>,
}

/// Why a token could not be signed or verified, or why keys could not be loaded.
#[derive(Debug, Error)]
#[expect(
    clippy::module_name_repetitions,
    reason = "SigningError is the name fixed by the server design"
)]
pub enum SigningError {
    /// The tenant has no active signing key.
    #[error("no active signing key for this tenant")]
    NoActiveKey,
    /// A stored key is not a usable ES256 key.
    #[error("stored signing key is unusable")]
    CorruptKey,
    /// The token names a key this tenant does not hold, or one that does not serve this purpose.
    #[error("token was signed by an unknown key")]
    UnknownKey,
    /// The snapshot was read more than the key skew before signing, so its key windows may have moved on.
    #[error("signing snapshot is too old to sign")]
    StaleSnapshot,
    /// A required claim is missing, has the wrong type, or does not match. The reason is fixed.
    #[error("token claims rejected: {0}")]
    InvalidClaims(&'static str),
    /// The master key could not open a stored private key.
    #[error(transparent)]
    Seal(#[from] MasterKeyError),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The token could not be encoded, or failed validation.
    #[error("JWT error: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),
    /// A signing key could not be generated, because its blocking task did not finish.
    #[error("signing key generation did not finish")]
    Generation,
}

impl Keyring {
    /// Loads the tenant's active signing keys and unseals them with `master`.
    ///
    /// # Errors
    ///
    /// Returns [`SigningError::NoActiveKey`] if the tenant has none, [`SigningError::Seal`] if
    /// `master` cannot open a stored key, and [`SigningError::CorruptKey`] if a stored key is
    /// unusable.
    /// Test fixture only: a legacy ES256 snapshot with no windows, which production never builds.
    #[cfg(test)]
    pub async fn load(
        store: &DynStore,
        master: &MasterKey,
        tenant: TenantId,
    ) -> Result<Self, SigningError> {
        let rows = store.active_signing_keys(&tenant).await?;
        if rows.is_empty() {
            return Err(SigningError::NoActiveKey);
        }
        // The legacy loader serves ES256 only, as it always has. Callers that need every algorithm use KeyService.
        let opened = rows
            .iter()
            .map(|row| {
                if row.alg == ALG {
                    open_row(row, master)
                } else {
                    Err(SigningError::CorruptKey)
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let last = opened.len().checked_sub(1);
        let keys = opened
            .into_iter()
            .map(|entry| Held {
                status: KeyStatus::Published,
                public: entry.public,
                private: entry.private,
            })
            .collect();
        Ok(Self {
            at: None,
            issuer_epoch: None,
            keys,
            signers: [last, None],
        })
    }

    /// The instant this snapshot was judged at. `None` for the legacy loader, whose snapshot is not bounded by
    /// the key windows and stays in use for the life of the process.
    #[must_use]
    pub fn at(&self) -> Option<OffsetDateTime> {
        self.at
    }

    /// The `kid` of the key that signs for `alg` in this snapshot, if any.
    #[must_use]
    pub fn signing_kid(&self, alg: SigningAlg) -> Option<&str> {
        self.signers[slot(alg)].map(|index| self.keys[index].public.kid())
    }

    /// Signs `claims` as an ES256 JWT whose header carries the signing key's `kid`.
    ///
    /// # Errors
    ///
    /// Returns [`SigningError::StaleSnapshot`] past [`KEY_SKEW`], [`SigningError::NoActiveKey`] when no key
    /// signs, and [`SigningError::Jwt`] if the claims cannot be encoded.
    pub fn sign<C: Serialize>(&self, claims: &C) -> Result<String, SigningError> {
        self.sign_at(claims, OffsetDateTime::now_utc(), SigningAlg::Es256)
    }

    /// Signs `claims` with the key that signs for `alg`. The algorithm comes from the stored key, never from
    /// the token.
    ///
    /// # Errors
    ///
    /// The same as [`Keyring::sign`].
    pub fn sign_id_token<C: Serialize>(
        &self,
        alg: SigningAlg,
        claims: &C,
    ) -> Result<String, SigningError> {
        self.sign_at(claims, OffsetDateTime::now_utc(), alg)
    }

    /// [`Keyring::sign_id_token`] with the current time given as `now`. A snapshot read more than
    /// [`KEY_SKEW`] before `now` is refused, since its windows may have moved on.
    fn sign_at<C: Serialize>(
        &self,
        claims: &C,
        now: OffsetDateTime,
        alg: SigningAlg,
    ) -> Result<String, SigningError> {
        if self.at.is_some_and(|at| now - at > KEY_SKEW) {
            return Err(SigningError::StaleSnapshot);
        }
        let index = self.signers[slot(alg)].ok_or(SigningError::NoActiveKey)?;
        let held = &self.keys[index];
        let private = held.private.as_ref().ok_or(SigningError::CorruptKey)?;
        let mut header = Header::new(alg.jws());
        header.kid = Some(held.public.kid().to_owned());
        if let Some(epoch) = self.issuer_epoch {
            header.extras.insert(EPOCH_HEADER, epoch.to_string());
        }
        Ok(jsonwebtoken::encode(&header, claims, private.encoding())?)
    }

    /// Verifies an ES256 JWT against the key its `kid` names. The library checks the signature and
    /// the algorithm. `exp` must be a number of seconds strictly after the current time, fractions
    /// allowed, with no leeway. `iss` must be a string equal to `issuer`. `aud`, when present, must be a string or
    /// an array of strings, and when `audience` is given it must be among them.
    ///
    /// `exp`, `iss` and `aud` are checked here on the decoded object. The library accepts `exp`
    /// equal to the current second, and it accepts missing or null claims and arrays for `iss`, so
    /// those checks are not relied on.
    ///
    /// # Errors
    ///
    /// Returns [`SigningError::UnknownKey`] if the `kid` is absent or unknown,
    /// [`SigningError::InvalidClaims`] if `exp`, `iss` or `aud` fails, and [`SigningError::Jwt`] if
    /// the signature, the algorithm, a required claim or the claims' shape fails.
    pub fn verify<C: DeserializeOwned>(
        &self,
        token: &str,
        issuer: &str,
        audience: Option<&str>,
    ) -> Result<C, SigningError> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp_nanos();
        self.verify_at(token, issuer, audience, nanos_as_seconds(now))
    }

    /// [`Keyring::verify`] with the current time given as `now`, in Unix seconds with a fraction.
    fn verify_at<C: DeserializeOwned>(
        &self,
        token: &str,
        issuer: &str,
        audience: Option<&str>,
        now: f64,
    ) -> Result<C, SigningError> {
        let claims = self.decode_signed(token, Purpose::Access)?;

        let exp = claims
            .get("exp")
            .and_then(Value::as_f64)
            .ok_or(SigningError::InvalidClaims(
                "exp must be a number of seconds",
            ))?;
        if exp <= now {
            return Err(SigningError::InvalidClaims("token has expired"));
        }
        if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
            return Err(SigningError::InvalidClaims(
                "iss must be a string equal to the issuer",
            ));
        }
        let audiences = audiences(claims.get("aud"))?;
        if audience.is_some_and(|expected| !audiences.contains(&expected)) {
            return Err(SigningError::InvalidClaims(
                "aud must include the expected audience",
            ));
        }
        serde_json::from_value(claims)
            .map_err(|_| SigningError::InvalidClaims("claims do not match the expected type"))
    }

    /// Verifies the signature of an ID token hint, and nothing else that depends on time or audience: the
    /// key, the algorithm, a numeric `exp`, and an `iss` equal to `issuer`. It does not check whether `exp`
    /// has passed, and it does not check `aud`. The logout endpoint decides both, from its own rules for hints
    /// and the session they name. This is the only verification that accepts an expired token, so it is
    /// never used for an access token.
    ///
    /// # Errors
    ///
    /// Returns [`SigningError::UnknownKey`] for an unknown key, [`SigningError::InvalidClaims`] for a missing
    /// `exp` or a wrong `iss`, and [`SigningError::Jwt`] for a bad signature or algorithm.
    pub(crate) fn verify_id_hint(&self, token: &str, issuer: &str) -> Result<Value, SigningError> {
        let claims = self.decode_signed(token, Purpose::Hint)?;
        if claims.get("exp").and_then(Value::as_f64).is_none() {
            return Err(SigningError::InvalidClaims(
                "exp must be a number of seconds",
            ));
        }
        if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
            return Err(SigningError::InvalidClaims(
                "iss must be a string equal to the issuer",
            ));
        }
        Ok(claims)
    }

    /// Checks the key, the algorithm, and the signature of `token`, and returns its claims as JSON. Expiry and
    /// audience are left to the caller.
    fn decode_signed(&self, token: &str, purpose: Purpose) -> Result<Value, SigningError> {
        let header = jsonwebtoken::decode_header(token)?;
        let kid = header.kid.as_deref().ok_or(SigningError::UnknownKey)?;
        let held = self
            .keys
            .iter()
            .find(|held| held.public.kid() == kid && purpose.admits(held))
            .ok_or(SigningError::UnknownKey)?;

        // The stored key fixes the algorithm, so a header naming another one fails the library's check.
        let mut validation = Validation::new(held.public.alg().jws());
        validation.leeway = 0;
        // Expiry is checked by the caller, because the library refuses only once `exp` is in the past.
        validation.validate_exp = false;
        validation.set_required_spec_claims(&["exp"]);
        validation.validate_aud = false;
        let claims =
            jsonwebtoken::decode::<Value>(token, held.public.decoding(), &validation)?.claims;
        // The signature covers the header bytes that `decode_header` read, so the epoch is checked only now.
        self.check_epoch(&header)?;
        Ok(claims)
    }

    /// Checks the issuer epoch of a header whose signature has verified. Without an epoch, the header must have no
    /// `hatid_issuer_epoch` member at all. With one, the member must be a JSON string equal to the canonical text of
    /// that epoch. A missing, null, non-string or differently spelled member is refused, and nothing from the
    /// header is echoed.
    fn check_epoch(&self, header: &Header) -> Result<(), SigningError> {
        let found = header.extras.inner().get(EPOCH_HEADER);
        let accepted = match (self.issuer_epoch, found) {
            (None, None) => true,
            (Some(epoch), Some(Value::String(text))) => text.as_str() == epoch.to_string(),
            _ => false,
        };
        if accepted {
            Ok(())
        } else {
            Err(SigningError::InvalidClaims(
                "token was issued for another issuer epoch",
            ))
        }
    }

    /// The published keys as a JSON Web Key Set, `{"keys": [...]}`. Private members are never included.
    #[must_use]
    pub fn jwks(&self) -> serde_json::Value {
        let keys: Vec<Value> = self
            .keys
            .iter()
            .filter(|held| held.status.publishes())
            .map(|held| held.public.jwk().clone())
            .collect();
        json!({ "keys": keys })
    }

    /// Builds a snapshot from rows read at `at` and the material opened from them, in the same order.
    fn from_opened(
        at: OffsetDateTime,
        issuer_epoch: Option<Uuid>,
        rows: &[SigningKeyRow],
        opened: Vec<OpenedKey>,
    ) -> Self {
        let keys: Vec<Held> = rows
            .iter()
            .zip(opened)
            .map(|(row, entry)| (key_status(row, rows, at), entry))
            .filter(|(status, _)| *status != KeyStatus::Retired)
            .map(|(status, entry)| Held {
                status,
                public: entry.public,
                private: entry.private,
            })
            .collect();
        let mut signers = [None; 2];
        for alg in SigningAlg::ALL {
            signers[slot(alg)] = signing_row(rows, alg.as_str(), at).and_then(|signer| {
                keys.iter()
                    .position(|held| held.public.kid() == signer.kid.as_str())
            });
        }
        Self {
            at: Some(at),
            issuer_epoch,
            keys,
            signers,
        }
    }
}

impl KeyService {
    /// A service for `tenant`'s keys in `store`, unsealed with `master`.
    #[must_use]
    pub fn new(store: DynStore, master: Arc<MasterKey>, tenant: TenantId) -> Self {
        Self {
            store,
            master,
            tenant,
            issuer_epoch: None,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The same service with `epoch` given to every keyring it builds. A keyring with an epoch writes it into each
    /// token header and accepts only tokens carrying that exact header. `None`, the default, writes and accepts no
    /// header, as before any issuer change.
    #[must_use]
    pub fn with_issuer_epoch(mut self, epoch: Option<Uuid>) -> Self {
        self.issuer_epoch = epoch;
        self
    }

    /// The tenant's keys as they are now. The store is read on every call, so a key added or rotated on another
    /// replica is seen here without a restart.
    ///
    /// # Errors
    ///
    /// Returns [`SigningError::Store`] if the read fails, and the open errors of [`SigningError`] if a stored key
    /// is unusable. A failure purges the cache.
    pub async fn current(&self) -> Result<Keyring, SigningError> {
        self.read_at(OffsetDateTime::now_utc()).await
    }

    /// The keys to issue a token with. The rows are read only after the tenant's signing key lock is held, so a
    /// rotation that is still uncommitted is never the snapshot. The clock is read before the read, so a snapshot
    /// judged after a long wait is refused as stale once it is more than [`KEY_SKEW`] old.
    ///
    /// # Errors
    ///
    /// The same as [`KeyService::current`].
    pub async fn for_signing(&self) -> Result<Keyring, SigningError> {
        let at = OffsetDateTime::now_utc();
        match self
            .store
            .signing_keys_after_lock(&self.tenant, Some(at - KEY_HINT_AFTER))
            .await
        {
            Ok(rows) => self.assemble(&rows, at),
            Err(err) => {
                self.cache_guard().clear();
                Err(SigningError::Store(err))
            }
        }
    }

    /// A fresh key of `alg` for this tenant, active from its creation and sealed with the master key. It is not
    /// stored: the caller adds it with `add_signing_key_if_none`. RSA generation runs on a blocking thread, so
    /// it never stalls the async runtime. The row is opened again before it is returned, so a row that
    /// could not be used is never handed out.
    ///
    /// # Errors
    ///
    /// Returns [`SigningError::Generation`] if the blocking task does not finish, [`SigningError::CorruptKey`] if
    /// the key cannot be generated or encoded, and the open errors of [`SigningError`] for the new row.
    pub async fn generate_row(&self, alg: SigningAlg) -> Result<SigningKeyRow, SigningError> {
        let master = Arc::clone(&self.master);
        let material = tokio::task::spawn_blocking(move || key_material::generate(alg, &master))
            .await
            .map_err(|_| SigningError::Generation)??;
        let created_at = crate::store::now();
        let row = SigningKeyRow {
            kid: material.kid,
            tenant_id: self.tenant.clone(),
            alg: alg.as_str().to_owned(),
            sealed_private_key: material.sealed_private_key,
            public_jwk_json: material.public_jwk_json,
            created_at,
            activate_at: created_at,
            retired_at: None,
            sealed_public_jwk: Some(material.sealed_public_jwk),
        };
        open_row(&row, &self.master)?;
        Ok(row)
    }

    async fn read_at(&self, at: OffsetDateTime) -> Result<Keyring, SigningError> {
        match self
            .store
            .signing_keys(&self.tenant, Some(at - KEY_HINT_AFTER))
            .await
        {
            Ok(rows) => self.assemble(&rows, at),
            Err(err) => {
                self.cache_guard().clear();
                Err(SigningError::Store(err))
            }
        }
    }

    /// Opens what `rows` need, reusing cached material only for an identical row, and builds the snapshot. The
    /// cache is replaced only when every row opened; any failure clears it.
    fn assemble(
        &self,
        rows: &[SigningKeyRow],
        at: OffsetDateTime,
    ) -> Result<Keyring, SigningError> {
        let previous: HashMap<String, OpenedKey> = self.cache_guard().clone();
        let opened: Result<Vec<OpenedKey>, SigningError> = rows
            .iter()
            .map(|row| match previous.get(&row.kid) {
                Some(hit) if hit.row == *row => Ok(hit.clone()),
                _ => open_row(row, &self.master),
            })
            .collect();
        match opened {
            Ok(opened) => {
                *self.cache_guard() = opened
                    .iter()
                    .map(|entry| (entry.row.kid.clone(), entry.clone()))
                    .collect();
                Ok(Keyring::from_opened(at, self.issuer_epoch, rows, opened))
            }
            Err(err) => {
                self.cache_guard().clear();
                Err(err)
            }
        }
    }

    fn cache_guard(&self) -> MutexGuard<'_, HashMap<String, OpenedKey>> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Opens and checks every stored key of `tenant` without writing anything, and returns the sealed public copy
/// of each row that lacks one. The caller stores them with `seal_signing_key_public` only after this succeeds,
/// so a bad row or a wrong master key stops the change before any write.
///
/// # Errors
///
/// Returns [`SigningError::Store`] if the read fails, [`SigningError::Seal`] when `master` cannot open a stored
/// key, and [`SigningError::CorruptKey`] when a row is unusable, including one with neither private bytes nor a
/// copy.
pub async fn stored_public_copies(
    store: &DynStore,
    master: &MasterKey,
    tenant: &TenantId,
) -> Result<Vec<PublicCopy>, SigningError> {
    let rows = store.signing_keys(tenant, None).await?;
    let mut copies = Vec::new();
    for row in &rows {
        let opened = open_row(row, master)?;
        if row.sealed_public_jwk.is_none() {
            copies.push(PublicCopy {
                kid: row.kid.clone(),
                sealed: key_material::seal_public(&opened.public, master),
            });
        }
    }
    Ok(copies)
}

/// Opens one stored row. A row with private bytes opens them, and a row with a sealed public copy opens it too,
/// so both are authenticated and must agree. A row without private bytes opens only its copy.
fn open_row(row: &SigningKeyRow, master: &MasterKey) -> Result<OpenedKey, SigningError> {
    let stored = StoredKey {
        kid: &row.kid,
        alg: &row.alg,
        public_jwk_json: &row.public_jwk_json,
    };
    let mut private = None;
    let from_private = if row.sealed_private_key.is_empty() {
        None
    } else {
        let (public, signing) =
            key_material::open_private(&stored, &row.sealed_private_key, master)?;
        private = Some(Arc::new(signing));
        Some(public)
    };
    let from_copy = match row.sealed_public_jwk.as_deref() {
        Some(sealed) => Some(key_material::open_public(&stored, sealed, master)?),
        None => None,
    };
    let public = match (from_private, from_copy) {
        (Some(public), Some(copy)) => {
            if public.jwk() != copy.jwk() {
                return Err(SigningError::CorruptKey);
            }
            public
        }
        (Some(public), None) | (None, Some(public)) => public,
        (None, None) => return Err(SigningError::CorruptKey),
    };
    Ok(OpenedKey {
        row: row.clone(),
        public: Arc::new(public),
        private,
    })
}

/// Unix nanoseconds as seconds with a fraction, the scale of a JSON `exp`.
#[expect(
    clippy::cast_precision_loss,
    reason = "Unix times near 2^31 seconds keep sub-microsecond precision in an f64"
)]
fn nanos_as_seconds(nanos: i128) -> f64 {
    nanos as f64 / 1e9
}

/// The audiences in an `aud` claim. A string is one audience. An array must hold only strings, so a
/// mixed-type array is refused whether or not an audience is expected.
fn audiences(aud: Option<&Value>) -> Result<Vec<&str>, SigningError> {
    const SHAPE: &str = "aud must be a string or an array of strings";
    match aud {
        None => Ok(Vec::new()),
        Some(Value::String(one)) => Ok(vec![one.as_str()]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().ok_or(SigningError::InvalidClaims(SHAPE)))
            .collect(),
        Some(_) => Err(SigningError::InvalidClaims(SHAPE)),
    }
}

/// The public coordinates of a P-256 key, its `kid`, and the JWK built from them.
#[cfg(test)]
struct KeyIdentity {
    x: String,
    y: String,
    kid: String,
}

#[cfg(test)]
impl KeyIdentity {
    /// The public JWK. Only these members are ever published, whatever the stored JSON holds.
    fn public_jwk(&self) -> Value {
        json!({
            "kty": "EC",
            "crv": "P-256",
            "alg": ALG,
            "use": "sig",
            "kid": self.kid,
            "x": self.x,
            "y": self.y,
        })
    }
}

/// Derives the coordinates and `kid` from a public key. The `kid` is the RFC 7638 thumbprint:
/// required members only, in lexicographic order, with no whitespace.
#[cfg(test)]
fn key_identity(verifying: &VerifyingKey) -> KeyIdentity {
    let point = verifying.to_sec1_point(false);
    let x = URL_SAFE_NO_PAD.encode(point.x().expect("uncompressed point has x"));
    let y = URL_SAFE_NO_PAD.encode(point.y().expect("uncompressed point has y"));
    let thumbprint_input = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let digest = Sha256::digest(thumbprint_input.as_bytes());
    let kid = URL_SAFE_NO_PAD.encode(digest)[..KID_LEN].to_owned();
    KeyIdentity { x, y, kid }
}

/// Generates a new P-256 key for `tenant`, sealed with `master`, ready to store with
/// [`Store::add_signing_key`](crate::store::Store::add_signing_key).
///
/// # Panics
///
/// Panics only if the system random source fails, or if a P-256 key cannot be encoded, which
/// neither happens on a supported system.
#[must_use]
#[cfg(test)]
pub fn generate_es256(master: &MasterKey, tenant: TenantId) -> SigningKeyRow {
    let signing = SigningKey::generate();
    let identity = key_identity(signing.verifying_key());
    let der = signing
        .to_pkcs8_der()
        .expect("a P-256 key always encodes as PKCS#8");

    let created_at = crate::store::now();
    SigningKeyRow {
        kid: identity.kid.clone(),
        tenant_id: tenant,
        alg: ALG.to_owned(),
        sealed_private_key: master.seal(der.as_bytes()),
        public_jwk_json: identity.public_jwk().to_string(),
        created_at,
        activate_at: created_at,
        retired_at: None,
        sealed_public_jwk: None,
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use tempfile::{TempDir, tempdir};

    use crate::crypto::master_key::MasterKey;
    use crate::store::{DynStore, TenantRow, connect};

    use super::{Keyring, SigningError, generate_es256};

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Claims {
        iss: String,
        aud: String,
        sub: String,
        exp: i64,
    }

    fn claims(iss: &str, aud: &str) -> Claims {
        Claims {
            iss: iss.to_owned(),
            aud: aud.to_owned(),
            sub: "user-1".to_owned(),
            exp: time::OffsetDateTime::now_utc().unix_timestamp() + 600,
        }
    }

    async fn fixture() -> (TempDir, DynStore, MasterKey, TenantRow) {
        let dir = tempdir().expect("temp dir");
        let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
        let store = connect(&url).await.expect("open store");
        let master = MasterKey::load_or_create(dir.path(), None).expect("master key");
        let tenant = store
            .create_tenant("default", "https://id.example")
            .await
            .expect("tenant");
        (dir, store, master, tenant)
    }

    #[tokio::test]
    async fn jwt_roundtrip_and_wrong_issuer_rejected() {
        let (_dir, store, master, tenant) = fixture().await;
        store
            .add_signing_key(generate_es256(&master, tenant.id.clone()))
            .await
            .expect("store key");
        let ring = Keyring::load(&store, &master, tenant.id.clone())
            .await
            .expect("load keyring");

        let sent = claims("https://id.example", "hatid-cli");
        let token = ring.sign(&sent).expect("sign");
        let back: Claims = ring
            .verify(&token, "https://id.example", Some("hatid-cli"))
            .expect("verify own token");
        assert_eq!(back, sent);

        assert!(
            ring.verify::<Claims>(&token, "https://other.example", Some("hatid-cli"))
                .is_err(),
            "a token for another issuer must be rejected"
        );
        assert!(
            ring.verify::<Claims>(&token, "https://id.example", Some("other-client"))
                .is_err(),
            "a token for another audience must be rejected"
        );
    }

    #[tokio::test]
    async fn token_from_another_tenant_is_rejected() {
        let (_dir, store, master, tenant) = fixture().await;
        let other = store
            .create_tenant("other", "https://other.example")
            .await
            .expect("second tenant");
        store
            .add_signing_key(generate_es256(&master, tenant.id.clone()))
            .await
            .expect("key for first tenant");
        store
            .add_signing_key(generate_es256(&master, other.id.clone()))
            .await
            .expect("key for second tenant");

        let first = Keyring::load(&store, &master, tenant.id.clone())
            .await
            .expect("first keyring");
        let second = Keyring::load(&store, &master, other.id.clone())
            .await
            .expect("second keyring");

        let token = first
            .sign(&claims("https://id.example", "hatid-cli"))
            .expect("sign");
        assert!(
            second
                .verify::<Claims>(&token, "https://id.example", Some("hatid-cli"))
                .is_err()
        );
    }

    #[tokio::test]
    async fn jwks_exposes_only_public_members_and_matches_kid() {
        let (_dir, store, master, tenant) = fixture().await;
        store
            .add_signing_key(generate_es256(&master, tenant.id.clone()))
            .await
            .expect("store key");
        let ring = Keyring::load(&store, &master, tenant.id.clone())
            .await
            .expect("load keyring");

        let jwks = ring.jwks();
        let key = &jwks["keys"][0];
        assert_eq!(key["kty"], "EC");
        assert_eq!(key["crv"], "P-256");
        assert_eq!(key["alg"], "ES256");
        assert!(
            key.get("d").is_none(),
            "private scalar must never be published"
        );

        let kid = key["kid"].as_str().expect("kid").to_owned();
        assert_eq!(kid.len(), 16);
        let token = ring
            .sign(&claims("https://id.example", "hatid-cli"))
            .expect("sign");
        let header = jsonwebtoken::decode_header(&token).expect("header");
        assert_eq!(header.kid.as_deref(), Some(kid.as_str()));
    }

    /// A claims type with every field optional, so the verifier alone must enforce presence. `iss`
    /// and `aud` are raw values, so an array or a mixed-type list reaches the verifier instead of
    /// failing to decode.
    #[derive(Debug, Deserialize)]
    struct Loose {
        iss: Option<Value>,
        aud: Option<Value>,
        sub: Option<String>,
    }

    async fn ring_with_one_key() -> (TempDir, DynStore, MasterKey, TenantRow, Keyring) {
        let (dir, store, master, tenant) = fixture().await;
        store
            .add_signing_key(generate_es256(&master, tenant.id.clone()))
            .await
            .expect("store key");
        let ring = Keyring::load(&store, &master, tenant.id.clone())
            .await
            .expect("load keyring");
        (dir, store, master, tenant, ring)
    }

    #[tokio::test]
    async fn verify_accepts_a_complete_token_with_loose_claims() {
        let (_dir, _store, _master, _tenant, ring) = ring_with_one_key().await;
        let good_exp = time::OffsetDateTime::now_utc().unix_timestamp() + 600;

        let token = ring
            .sign(&json!({"iss": "https://id.example", "aud": "hatid-cli", "sub": "u", "exp": good_exp}))
            .expect("sign");
        let claims: Loose = ring
            .verify(&token, "https://id.example", Some("hatid-cli"))
            .expect("complete token verifies");
        assert_eq!(claims.iss, Some(json!("https://id.example")));
        assert_eq!(claims.aud, Some(json!("hatid-cli")));
        assert_eq!(claims.sub.as_deref(), Some("u"));

        let no_aud = ring
            .sign(&json!({"iss": "https://id.example", "sub": "u", "exp": good_exp}))
            .expect("sign");
        ring.verify::<Loose>(&no_aud, "https://id.example", None)
            .expect("aud is not required when no audience is expected");
    }

    #[tokio::test]
    async fn verify_rejects_missing_null_wrong_and_expired_claims() {
        let (_dir, _store, _master, _tenant, ring) = ring_with_one_key().await;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let issuer = "https://id.example";
        let cases = [
            (
                "missing iss",
                json!({"aud": "hatid-cli", "sub": "u", "exp": now + 600}),
            ),
            (
                "null iss",
                json!({"iss": null, "aud": "hatid-cli", "sub": "u", "exp": now + 600}),
            ),
            (
                "wrong aud",
                json!({"iss": issuer, "aud": "other-client", "sub": "u", "exp": now + 600}),
            ),
            (
                "missing aud when one is expected",
                json!({"iss": issuer, "sub": "u", "exp": now + 600}),
            ),
            (
                "exp one second in the past",
                json!({"iss": issuer, "aud": "hatid-cli", "sub": "u", "exp": now - 1}),
            ),
            (
                "missing exp",
                json!({"iss": issuer, "aud": "hatid-cli", "sub": "u"}),
            ),
        ];
        for (name, payload) in cases {
            let token = ring.sign(&payload).expect("sign");
            let result = ring.verify::<Loose>(&token, issuer, Some("hatid-cli"));
            assert!(result.is_err(), "{name} must be rejected");
        }
    }

    #[tokio::test]
    async fn verifier_refuses_an_issuer_array_itself() {
        let (_dir, _store, _master, _tenant, ring) = ring_with_one_key().await;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let token = ring
            .sign(&json!({"iss": ["https://id.example"], "aud": "hatid-cli", "sub": "u", "exp": now + 600}))
            .expect("sign");

        let err = ring
            .verify::<Loose>(&token, "https://id.example", Some("hatid-cli"))
            .expect_err("an issuer array is not the issuer");
        assert!(
            matches!(
                err,
                SigningError::InvalidClaims("iss must be a string equal to the issuer")
            ),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn exp_equal_to_now_is_already_expired() {
        let (_dir, _store, _master, _tenant, ring) = ring_with_one_key().await;
        let issuer = "https://id.example";
        let now = 1_900_000_000_i64;
        let token_expiring_at = |exp: i64| {
            ring.sign(&json!({"iss": issuer, "aud": "hatid-cli", "sub": "u", "exp": exp}))
                .expect("sign")
        };
        #[expect(
            clippy::cast_precision_loss,
            reason = "the test time is exact in an f64"
        )]
        let at = now as f64;

        let err = ring
            .verify_at::<Loose>(&token_expiring_at(now), issuer, Some("hatid-cli"), at)
            .expect_err("exp equal to the current second is expired");
        assert!(
            matches!(err, SigningError::InvalidClaims("token has expired")),
            "{err:?}"
        );
        ring.verify_at::<Loose>(&token_expiring_at(now + 1), issuer, Some("hatid-cli"), at)
            .expect("one second of life left is still valid");
        assert!(
            ring.verify_at::<Loose>(&token_expiring_at(now - 1), issuer, Some("hatid-cli"), at)
                .is_err(),
            "exp one second in the past is expired"
        );
    }

    #[tokio::test]
    async fn fractional_exp_is_compared_with_a_fractional_now() {
        // RFC 7519 allows a NumericDate with a fraction, and the current time has one too.
        let (_dir, _store, _master, _tenant, ring) = ring_with_one_key().await;
        let issuer = "https://id.example";
        let now = 1_900_000_000.75_f64;
        let verify_expiring_at = |exp: f64| {
            let token = ring
                .sign(&json!({"iss": issuer, "aud": "hatid-cli", "sub": "u", "exp": exp}))
                .expect("sign");
            ring.verify_at::<Loose>(&token, issuer, Some("hatid-cli"), now)
        };

        verify_expiring_at(1_900_000_001.0).expect("a quarter second of life left is valid");
        verify_expiring_at(1_900_000_000.8).expect("a fraction of life left is valid");
        assert!(
            verify_expiring_at(1_900_000_000.75).is_err(),
            "exp equal to the fractional now is expired"
        );
        assert!(
            verify_expiring_at(1_900_000_000.5).is_err(),
            "exp before the fractional now, within the same second, is expired"
        );
        assert!(
            verify_expiring_at(1_900_000_000.0).is_err(),
            "exp at the whole second is expired"
        );
    }

    #[tokio::test]
    async fn audience_array_must_hold_only_strings() {
        let (_dir, _store, _master, _tenant, ring) = ring_with_one_key().await;
        let issuer = "https://id.example";
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let with_aud = |aud: Value| {
            ring.sign(&json!({"iss": issuer, "aud": aud, "sub": "u", "exp": now + 600}))
                .expect("sign")
        };

        ring.verify::<Loose>(
            &with_aud(json!(["other-client", "hatid-cli"])),
            issuer,
            Some("hatid-cli"),
        )
        .expect("a multi-audience token verifies for each listed audience");

        let mixed = with_aud(json!(["hatid-cli", 7]));
        assert!(
            matches!(
                ring.verify::<Loose>(&mixed, issuer, Some("hatid-cli")),
                Err(SigningError::InvalidClaims(_))
            ),
            "a mixed-type audience array is malformed"
        );
        assert!(
            matches!(
                ring.verify::<Loose>(&mixed, issuer, None),
                Err(SigningError::InvalidClaims(_))
            ),
            "a mixed-type audience array is malformed even when no audience is expected"
        );
    }

    #[tokio::test]
    async fn tampered_public_coordinates_fail_load() {
        let (_dir, store, master, tenant) = fixture().await;
        let mut row = generate_es256(&master, tenant.id.clone());
        let other = generate_es256(&master, tenant.id.clone());
        let other_jwk: serde_json::Value =
            serde_json::from_str(&other.public_jwk_json).expect("other jwk");
        let mut jwk: serde_json::Value = serde_json::from_str(&row.public_jwk_json).expect("jwk");
        jwk["x"] = other_jwk["x"].clone();
        row.public_jwk_json = jwk.to_string();
        store
            .add_signing_key(row)
            .await
            .expect("store tampered row");

        let err = Keyring::load(&store, &master, tenant.id.clone())
            .await
            .err()
            .expect("stored x that disagrees with the private key must fail");
        assert!(matches!(err, SigningError::CorruptKey), "{err:?}");
    }

    #[tokio::test]
    async fn tampered_kid_fails_load() {
        let (_dir, store, master, tenant) = fixture().await;
        let mut row = generate_es256(&master, tenant.id.clone());
        row.kid = "AAAAAAAAAAAAAAAA".to_owned();
        store
            .add_signing_key(row)
            .await
            .expect("store tampered row");

        let err = Keyring::load(&store, &master, tenant.id.clone())
            .await
            .err()
            .expect("a kid that disagrees with the key must fail");
        assert!(matches!(err, SigningError::CorruptKey), "{err:?}");
    }

    #[tokio::test]
    async fn published_jwk_is_rebuilt_from_the_private_key() {
        // Extra members in the stored JSON, such as a private scalar, must not be published.
        let (_dir, store, master, tenant) = fixture().await;
        let mut row = generate_es256(&master, tenant.id.clone());
        let mut jwk: serde_json::Value = serde_json::from_str(&row.public_jwk_json).expect("jwk");
        jwk["d"] = json!("c2VjcmV0LXNjYWxhcg");
        row.public_jwk_json = jwk.to_string();
        store.add_signing_key(row).await.expect("store row");

        let ring = Keyring::load(&store, &master, tenant.id.clone())
            .await
            .expect("load keyring");
        let published = ring.jwks()["keys"][0]
            .as_object()
            .expect("jwk object")
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<String>>();
        let expected: std::collections::BTreeSet<String> =
            ["alg", "crv", "kid", "kty", "use", "x", "y"]
                .iter()
                .map(|member| (*member).to_owned())
                .collect();
        assert_eq!(published, expected);
    }

    #[tokio::test]
    async fn keyring_without_keys_is_an_error() {
        let (_dir, store, master, tenant) = fixture().await;
        let err = Keyring::load(&store, &master, tenant.id.clone())
            .await
            .err()
            .expect("no key means no keyring");
        assert!(matches!(err, SigningError::NoActiveKey), "{err:?}");
    }
}

#[cfg(test)]
mod epoch_tests;

/// Snapshots, key windows and statuses. Every instant is fixed by [`at`], so no test reads the clock, except
/// the one that checks [`KeyService::current`] reads the wall clock.
#[cfg(test)]
mod snapshot_tests {
    use std::sync::Arc;

    use hatid::TenantId;
    use serde_json::{Value, json};
    use tempfile::{TempDir, tempdir};
    use time::macros::datetime;

    use crate::crypto::key_material::{self, NewKeyMaterial, SigningAlg};
    use crate::crypto::master_key::MasterKey;
    use crate::store::{DynStore, SigningKeyRow, connect};

    use super::*;

    const ISSUER: &str = "https://id.example";
    const AUDIENCE: &str = "hatid-cli";

    /// The instant `minutes` after a fixed base.
    fn at(minutes: i64) -> OffsetDateTime {
        datetime!(2030-01-01 00:00 UTC) + Duration::minutes(minutes)
    }

    fn one_ns_before(instant: OffsetDateTime) -> OffsetDateTime {
        instant - Duration::nanoseconds(1)
    }

    fn secs(instant: OffsetDateTime) -> f64 {
        nanos_as_seconds(instant.unix_timestamp_nanos())
    }

    struct World {
        _dir: TempDir,
        store: DynStore,
        master: Arc<MasterKey>,
        tenant: TenantId,
    }

    async fn world() -> World {
        let dir = tempdir().expect("temp dir");
        let url = format!("sqlite://{}/hatid.db?mode=rwc", dir.path().display());
        let store = connect(&url).await.expect("open store");
        let master = MasterKey::load_or_create(dir.path(), None).expect("master key");
        let tenant = store
            .create_tenant("default", ISSUER)
            .await
            .expect("tenant")
            .id;
        World {
            _dir: dir,
            store,
            master: Arc::new(master),
            tenant,
        }
    }

    fn service(world: &World) -> KeyService {
        KeyService::new(
            world.store.clone(),
            world.master.clone(),
            world.tenant.clone(),
        )
    }

    /// A row built from generated material, active from `activate` until `retired`.
    fn stored(
        material: NewKeyMaterial,
        tenant: &TenantId,
        activate: OffsetDateTime,
        retired: Option<OffsetDateTime>,
    ) -> SigningKeyRow {
        SigningKeyRow {
            kid: material.kid,
            tenant_id: tenant.clone(),
            alg: material.alg.as_str().to_owned(),
            sealed_private_key: material.sealed_private_key,
            public_jwk_json: material.public_jwk_json,
            created_at: activate,
            activate_at: activate,
            retired_at: retired,
            sealed_public_jwk: Some(material.sealed_public_jwk),
        }
    }

    fn es256(
        world: &World,
        activate: OffsetDateTime,
        retired: Option<OffsetDateTime>,
    ) -> SigningKeyRow {
        stored(
            key_material::generate(SigningAlg::Es256, &world.master).expect("ES256 key"),
            &world.tenant,
            activate,
            retired,
        )
    }

    /// A row with synthetic bytes, for window arithmetic that never opens the key.
    fn bare(
        tenant: &TenantId,
        kid: &str,
        alg: &str,
        activate: OffsetDateTime,
        retired: Option<OffsetDateTime>,
        private: bool,
    ) -> SigningKeyRow {
        SigningKeyRow {
            kid: kid.to_owned(),
            tenant_id: tenant.clone(),
            alg: alg.to_owned(),
            sealed_private_key: if private { vec![1; 4] } else { Vec::new() },
            public_jwk_json: format!(r#"{{"kid":"{kid}"}}"#),
            created_at: activate,
            activate_at: activate,
            retired_at: retired,
            sealed_public_jwk: Some(vec![2; 4]),
        }
    }

    fn claims(exp: OffsetDateTime) -> Value {
        json!({ "iss": ISSUER, "aud": AUDIENCE, "sub": "user-1", "exp": exp.unix_timestamp() })
    }

    fn kid_of_header(token: &str) -> Option<String> {
        jsonwebtoken::decode_header(token).expect("header").kid
    }

    #[test]
    fn key_windows_hold_their_constants() {
        assert_eq!(KEY_SKEW, Duration::minutes(5));
        assert_eq!(KEY_PREPUBLISH, Duration::hours(24));
        assert_eq!(
            KEY_PUBLISH_AFTER,
            crate::oidc::ACCESS_TOKEN_TTL + KEY_SKEW,
            "published keys outlast an access token by the skew"
        );
        assert_eq!(
            KEY_PUBLISH_AFTER,
            crate::oidc::ID_TOKEN_TTL + KEY_SKEW,
            "published keys outlast an ID token by the skew"
        );
        assert_eq!(
            KEY_HINT_AFTER,
            crate::session::SESSION_TTL + KEY_SKEW,
            "hints outlast a session by the skew"
        );
    }

    #[tokio::test]
    async fn windows_are_exact_at_each_boundary() {
        let tenant = world().await.tenant;
        // A scheduled rotation: `old` signs from 0 until 60, and `new` starts at 60.
        let old = bare(&tenant, "old", "ES256", at(0), Some(at(60)), true);
        let new = bare(&tenant, "new", "ES256", at(60), None, true);
        let rows = [old.clone(), new.clone()];
        let hint_end = 60 + 14 * 24 * 60 + 5;

        let cases = [
            (&old, one_ns_before(at(0)), KeyStatus::Published),
            (&old, at(0), KeyStatus::Signing),
            (&old, one_ns_before(at(60)), KeyStatus::Signing),
            (&old, at(60), KeyStatus::Published),
            (&old, one_ns_before(at(75)), KeyStatus::Published),
            (&old, at(75), KeyStatus::LogoutOnly),
            (&old, one_ns_before(at(hint_end)), KeyStatus::LogoutOnly),
            (&old, at(hint_end), KeyStatus::Retired),
            (&new, one_ns_before(at(60)), KeyStatus::Pending),
            (&new, at(60), KeyStatus::Signing),
            (&new, at(100_000), KeyStatus::Signing),
        ];
        for (row, instant, expected) in cases {
            assert_eq!(
                key_status(row, &rows, instant),
                expected,
                "status of {} at the given instant",
                row.kid
            );
        }
        assert!(KeyStatus::Published.publishes() && KeyStatus::Published.hints());
        assert!(
            !KeyStatus::LogoutOnly.publishes(),
            "a logout-only key leaves the key set"
        );
        assert!(
            KeyStatus::LogoutOnly.hints(),
            "a logout-only key still verifies hints"
        );
        assert!(!KeyStatus::Retired.publishes() && !KeyStatus::Retired.hints());
    }

    #[tokio::test]
    async fn a_bootstrap_key_signs_within_the_skew_only() {
        let tenant = world().await.tenant;
        let boot = bare(&tenant, "boot", "ES256", at(0), None, true);
        let rows = [boot.clone()];
        let lag = Duration::minutes(5);
        assert_eq!(
            key_status(&boot, &rows, at(0) - lag),
            KeyStatus::Signing,
            "five minutes behind signs"
        );
        assert_eq!(
            key_status(&boot, &rows, one_ns_before(at(0) - lag)),
            KeyStatus::Pending,
            "more than five minutes behind waits"
        );
        assert_eq!(
            key_status(&boot, &rows, one_ns_before(at(0))),
            KeyStatus::Signing
        );
    }

    #[tokio::test]
    async fn a_cancelled_pending_key_never_signs() {
        let tenant = world().await.tenant;
        let old = bare(&tenant, "old", "ES256", at(0), Some(at(60)), true);
        let next = bare(&tenant, "next", "ES256", at(60), None, true);
        // A manual rotation at 60 ends a pending key that was to start at 90.
        let cancelled = bare(&tenant, "cancelled", "ES256", at(90), Some(at(60)), true);
        let rows = [old, next, cancelled.clone()];
        for instant in [at(0), at(59), at(60), at(95), at(100_000)] {
            let signer = signing_row(&rows, "ES256", instant).map(|row| row.kid.as_str());
            assert!(signer != Some("cancelled"), "a cancelled key never signs");
            assert_ne!(key_status(&cancelled, &rows, instant), KeyStatus::Signing);
        }
        assert_eq!(key_status(&cancelled, &rows, at(70)), KeyStatus::Published);
        assert_eq!(key_status(&cancelled, &rows, at(95)), KeyStatus::LogoutOnly);
    }

    #[tokio::test]
    async fn an_erased_predecessor_is_published_and_the_successor_signs_on_a_lagging_clock() {
        let tenant = world().await.tenant;
        // A manual rotation at 60 erased the predecessor's private bytes.
        let erased = bare(&tenant, "erased", "ES256", at(0), Some(at(60)), false);
        let next = bare(&tenant, "next", "ES256", at(60), None, true);
        let rows = [erased.clone(), next.clone()];
        let lagging = at(56);
        assert_eq!(
            signing_row(&rows, "ES256", lagging).map(|row| row.kid.as_str()),
            Some("next")
        );
        assert_eq!(key_status(&next, &rows, lagging), KeyStatus::Signing);
        assert_eq!(key_status(&erased, &rows, lagging), KeyStatus::Published);
    }

    #[tokio::test]
    async fn next_activation_schedules_and_catches_up() {
        let tenant = world().await.tenant;
        let period = Duration::days(90);
        let open = bare(&tenant, "open", "ES256", at(0), None, true);
        let due = at(0) + period - KEY_PREPUBLISH;
        assert_eq!(
            next_activation(&open, one_ns_before(due), period),
            None,
            "not due yet"
        );
        assert_eq!(
            next_activation(&open, due, period),
            Some(at(0) + period),
            "due exactly 24 hours ahead"
        );
        let overdue = due + Duration::hours(3);
        assert_eq!(
            next_activation(&open, overdue, period),
            Some(overdue + KEY_PREPUBLISH),
            "overdue gives 24 hours' notice from now"
        );
        let short = Duration::hours(1);
        let pending = bare(&tenant, "pending", "ES256", at(0), None, true);
        assert_eq!(
            next_activation(&pending, one_ns_before(at(0)), short),
            None,
            "a pending key is never due, even when its period has passed"
        );
        let ended = bare(&tenant, "ended", "ES256", at(0), Some(at(5)), true);
        assert_eq!(
            next_activation(&ended, at(10_000), period),
            None,
            "an ended key schedules nothing"
        );
    }

    #[tokio::test]
    async fn access_verification_refuses_rs256_even_with_a_valid_signature() {
        let w = world().await;
        let rsa = key_material::generate(SigningAlg::Rs256, &w.master).expect("RS256 key");
        w.store
            .add_signing_key(stored(rsa, &w.tenant, at(0), None))
            .await
            .expect("store RS256 key");
        w.store
            .add_signing_key(es256(&w, at(0), None))
            .await
            .expect("store ES256 key");
        let ring = service(&w).read_at(at(1)).await.expect("snapshot");
        // The snapshot's own time is used, so the test does not depend on the wall clock.
        let token = ring
            .sign_at(&claims(at(10)), at(1), SigningAlg::Rs256)
            .expect("RS256 token");

        let refused = ring.verify_at::<Value>(&token, ISSUER, Some(AUDIENCE), secs(at(1)));
        assert!(
            matches!(refused, Err(SigningError::UnknownKey)),
            "an RS256 token is never an access token"
        );
        assert!(
            ring.verify_id_hint(&token, ISSUER).is_ok(),
            "the same token is accepted as a logout hint"
        );
        let published = ring.jwks();
        assert!(
            published["keys"]
                .as_array()
                .is_some_and(|keys| keys.iter().any(|key| key["alg"].as_str() == Some("RS256"))),
            "the RS256 key is published"
        );
    }

    /// An unsigned or wrongly signed token whose header names `header`'s algorithm.
    fn forged(header: &Value, payload: &Value) -> String {
        let encode = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        format!(
            "{}.{}.{}",
            encode(header.to_string().as_bytes()),
            encode(payload.to_string().as_bytes()),
            encode(b"not-a-signature")
        )
    }

    #[tokio::test]
    async fn header_algorithm_cannot_override_the_key() {
        let w = world().await;
        w.store
            .add_signing_key(es256(&w, at(0), None))
            .await
            .expect("store key");
        let ring = service(&w).read_at(at(1)).await.expect("snapshot");
        let kid = ring
            .signing_kid(SigningAlg::Es256)
            .expect("an ES256 signer")
            .to_owned();
        let payload = claims(at(10));
        let genuine = ring
            .sign_at(&payload, at(1), SigningAlg::Es256)
            .expect("ES256 token");
        assert!(
            ring.verify_at::<Value>(&genuine, ISSUER, Some(AUDIENCE), secs(at(1)))
                .is_ok(),
            "the control token verifies"
        );

        for alg in ["RS256", "HS256"] {
            let token = forged(&json!({ "alg": alg, "kid": kid, "typ": "JWT" }), &payload);
            assert!(
                ring.verify_at::<Value>(&token, ISSUER, Some(AUDIENCE), secs(at(1)))
                    .is_err(),
                "a header naming {alg} is refused as an access token"
            );
            assert!(
                ring.verify_id_hint(&token, ISSUER).is_err(),
                "a header naming {alg} is refused as a hint"
            );
        }
        let unsecured = forged(&json!({ "alg": "none", "kid": kid }), &payload);
        assert!(
            ring.verify_id_hint(&unsecured, ISSUER).is_err(),
            "an unsecured token is refused"
        );
    }

    #[tokio::test]
    async fn a_tampered_row_is_refused() {
        // Each case stores one row that disagrees with itself or with the master key, and the read refuses it.
        async fn refused(
            alter: impl FnOnce(&mut SigningKeyRow, &SigningKeyRow),
            wrong_master: bool,
        ) -> bool {
            let w = world().await;
            let other = es256(&w, at(0), None);
            let mut row = es256(&w, at(0), None);
            alter(&mut row, &other);
            w.store.add_signing_key(row).await.expect("store the row");
            let master = if wrong_master {
                let dir = tempdir().expect("temp dir");
                Arc::new(MasterKey::load_or_create(dir.path(), None).expect("another master key"))
            } else {
                w.master.clone()
            };
            let svc = KeyService::new(w.store.clone(), master, w.tenant.clone());
            matches!(
                svc.read_at(at(1)).await,
                Err(SigningError::CorruptKey | SigningError::Seal(_))
            )
        }
        assert!(
            refused(
                |row, other| row.public_jwk_json = other.public_jwk_json.clone(),
                false
            )
            .await,
            "changed public coordinates"
        );
        assert!(
            refused(
                |row, other| row.sealed_private_key = other.sealed_private_key.clone(),
                false
            )
            .await,
            "swapped private bytes"
        );
        assert!(
            refused(|row, _| row.alg = "RS256".to_owned(), false).await,
            "a wrong algorithm"
        );
        assert!(
            refused(
                |row, other| row.sealed_public_jwk = other.sealed_public_jwk.clone(),
                false
            )
            .await,
            "a swapped public copy"
        );
        assert!(
            refused(|row, _| row.sealed_public_jwk = Some(Vec::new()), false).await,
            "an empty public copy"
        );
        assert!(
            refused(|_, _| {}, true).await,
            "a replica with the wrong master key"
        );
    }

    #[tokio::test]
    async fn an_erased_key_verifies_but_never_signs() {
        let w = world().await;
        let old = es256(&w, at(0), Some(at(60)));
        let old_kid = old.kid.clone();
        w.store.add_signing_key(old).await.expect("old key");
        let new = es256(&w, at(60), None);
        let new_kid = new.kid.clone();
        w.store.add_signing_key(new).await.expect("new key");

        let svc = service(&w);
        let before = svc
            .read_at(at(30))
            .await
            .expect("snapshot before the rotation ends");
        let old_token = before
            .sign_at(&claims(at(70)), at(30), SigningAlg::Es256)
            .expect("the old key signs before it ends");
        assert!(
            kid_of_header(&old_token).as_deref() == Some(old_kid.as_str()),
            "the old key signed"
        );

        let erased = w
            .store
            .erase_ended_private_keys(&w.tenant, at(61))
            .await
            .expect("erase the ended key");
        assert_eq!(
            erased,
            vec![old_kid.clone()],
            "only the ended key is erased"
        );

        let after = svc
            .read_at(at(61))
            .await
            .expect("snapshot after the erasure");
        let fresh = after
            .sign_at(&claims(at(71)), at(61), SigningAlg::Es256)
            .expect("the new key signs");
        assert!(
            kid_of_header(&fresh).as_deref() == Some(new_kid.as_str()),
            "the erased key never signs"
        );
        assert!(
            after
                .verify_at::<Value>(&old_token, ISSUER, Some(AUDIENCE), secs(at(61)))
                .is_ok(),
            "a token from the erased key still verifies"
        );
        assert!(
            after.verify_id_hint(&old_token, ISSUER).is_ok(),
            "its hint still verifies"
        );
        let cached_private = svc.cache.lock().expect("cache")[&old_kid].private.is_some();
        assert!(
            !cached_private,
            "the cached private key is dropped on the next read"
        );
    }

    #[tokio::test]
    async fn an_erased_signer_falls_back_to_the_open_key() {
        let w = world().await;
        w.store
            .add_signing_key(es256(&w, at(0), Some(at(60))))
            .await
            .expect("old key");
        let new = es256(&w, at(60), None);
        let new_kid = new.kid.clone();
        w.store.add_signing_key(new).await.expect("new key");
        w.store
            .erase_ended_private_keys(&w.tenant, at(61))
            .await
            .expect("erase the ended key");

        // A replica four minutes behind the rotation still reads the old key as in its window, but its bytes are gone.
        let ring = service(&w).read_at(at(56)).await.expect("lagging snapshot");
        let token = ring
            .sign_at(&claims(at(66)), at(56), SigningAlg::Es256)
            .expect("the open successor signs");
        assert!(
            kid_of_header(&token).as_deref() == Some(new_kid.as_str()),
            "the successor signs on a lagging clock"
        );
    }

    #[tokio::test]
    async fn a_pending_scheduled_key_does_not_sign_early() {
        let w = world().await;
        let old = es256(&w, at(0), Some(at(60)));
        let old_kid = old.kid.clone();
        w.store.add_signing_key(old).await.expect("old key");
        w.store
            .add_signing_key(es256(&w, at(60), None))
            .await
            .expect("scheduled key");
        let ring = service(&w).read_at(at(56)).await.expect("snapshot");
        assert_eq!(ring.signing_kid(SigningAlg::Es256), Some(old_kid.as_str()));
    }

    #[tokio::test]
    async fn current_sees_a_key_added_after_construction() {
        let w = world().await;
        let svc = service(&w);
        let empty = svc.current().await.expect("an empty snapshot is readable");
        assert!(
            empty.signing_kid(SigningAlg::Es256).is_none(),
            "no key, no signer"
        );
        assert!(
            matches!(empty.sign(&claims(at(10))), Err(SigningError::NoActiveKey)),
            "an empty snapshot cannot sign"
        );

        let started = OffsetDateTime::now_utc() - Duration::hours(1);
        let row = stored(
            key_material::generate(SigningAlg::Es256, &w.master).expect("key"),
            &w.tenant,
            started,
            None,
        );
        let kid = row.kid.clone();
        w.store.add_signing_key(row).await.expect("store the key");
        let later = svc.current().await.expect("a fresh snapshot");
        assert_eq!(later.signing_kid(SigningAlg::Es256), Some(kid.as_str()));
    }

    #[tokio::test]
    async fn a_stale_snapshot_refuses_to_sign() {
        let w = world().await;
        w.store
            .add_signing_key(es256(&w, at(0), None))
            .await
            .expect("key");
        let ring = service(&w).read_at(at(0)).await.expect("snapshot");
        let payload = claims(at(10));
        assert!(
            ring.sign_at(&payload, at(0) + KEY_SKEW, SigningAlg::Es256)
                .is_ok(),
            "five minutes after the read is still fresh"
        );
        assert!(
            matches!(
                ring.sign_at(
                    &payload,
                    at(0) + KEY_SKEW + Duration::nanoseconds(1),
                    SigningAlg::Es256
                ),
                Err(SigningError::StaleSnapshot)
            ),
            "a snapshot older than the skew is refused"
        );
    }

    #[tokio::test]
    async fn publication_and_hints_end_on_their_boundaries() {
        let w = world().await;
        let old = es256(&w, at(0), Some(at(60)));
        let old_kid = old.kid.clone();
        w.store.add_signing_key(old).await.expect("old key");
        w.store
            .add_signing_key(es256(&w, at(60), None))
            .await
            .expect("new key");
        let svc = service(&w);
        let hint_end = at(60 + 14 * 24 * 60 + 5);
        let token = svc
            .read_at(at(30))
            .await
            .expect("snapshot")
            .sign_at(&claims(at(70)), at(30), SigningAlg::Es256)
            .expect("token from the old key");

        let published = |ring: &Keyring| {
            ring.jwks()["keys"].as_array().is_some_and(|keys| {
                keys.iter()
                    .any(|key| key["kid"].as_str() == Some(old_kid.as_str()))
            })
        };
        assert!(
            published(&svc.read_at(at(74)).await.expect("read")),
            "published 14 minutes after the end"
        );
        assert!(
            !published(&svc.read_at(at(75)).await.expect("read")),
            "gone from the key set at 15 minutes"
        );
        assert!(
            svc.read_at(at(75))
                .await
                .expect("read")
                .verify_id_hint(&token, ISSUER)
                .is_ok(),
            "a logout hint still verifies after the key leaves the set"
        );
        assert!(
            svc.read_at(one_ns_before(hint_end))
                .await
                .expect("read")
                .verify_id_hint(&token, ISSUER)
                .is_ok(),
            "the hint verifies one nanosecond before the hint window ends"
        );
        assert!(
            matches!(
                svc.read_at(hint_end)
                    .await
                    .expect("read")
                    .verify_id_hint(&token, ISSUER),
                Err(SigningError::UnknownKey)
            ),
            "the hint is refused once the window ends"
        );
    }

    #[tokio::test]
    async fn a_warm_cache_reuses_only_the_exact_row() {
        let w = world().await;
        let row = es256(&w, at(0), None);
        let kid = row.kid.clone();
        w.store.add_signing_key(row.clone()).await.expect("key");
        let svc = service(&w);
        svc.read_at(at(1)).await.expect("warm the cache");
        let warm = svc.cache.lock().expect("cache")[&kid].public.clone();
        svc.read_at(at(2)).await.expect("second read");
        let again = svc.cache.lock().expect("cache")[&kid].public.clone();
        assert!(
            Arc::ptr_eq(&warm, &again),
            "an identical row reuses its material"
        );

        let mut changed = row.clone();
        changed.sealed_private_key = es256(&w, at(0), None).sealed_private_key;
        assert!(
            matches!(
                svc.assemble(&[changed], at(2)),
                Err(SigningError::CorruptKey | SigningError::Seal(_))
            ),
            "the same kid with other sealed bytes is opened again, and refused"
        );
        svc.assemble(&[], at(2)).expect("an empty read");
        assert!(
            svc.cache.lock().expect("cache").is_empty(),
            "absent rows leave the cache"
        );
    }

    #[tokio::test]
    async fn stored_public_copies_are_validated_before_any_write() {
        let w = world().await;
        let mut row = es256(&w, at(0), None);
        let kid = row.kid.clone();
        row.sealed_public_jwk = None;
        w.store
            .add_signing_key(row)
            .await
            .expect("key without a public copy");

        let copies = stored_public_copies(&w.store, &w.master, &w.tenant)
            .await
            .expect("validation");
        assert!(
            copies.len() == 1 && copies[0].kid == kid,
            "exactly the row without a public copy needs one"
        );
        let stored_rows = w.store.signing_keys(&w.tenant, None).await.expect("rows");
        assert!(
            stored_rows
                .iter()
                .all(|row| row.sealed_public_jwk.is_none()),
            "validation writes nothing"
        );

        let dir = tempdir().expect("temp dir");
        let other = MasterKey::load_or_create(dir.path(), None).expect("other master");
        assert!(
            matches!(
                stored_public_copies(&w.store, &other, &w.tenant).await,
                Err(SigningError::Seal(_))
            ),
            "a wrong master key refuses validation"
        );
    }

    #[tokio::test]
    async fn an_erased_row_without_a_public_copy_refuses_validation() {
        let w = world().await;
        let mut row = es256(&w, at(0), Some(at(60)));
        row.sealed_private_key = Vec::new();
        row.sealed_public_jwk = None;
        w.store.add_signing_key(row).await.expect("row");
        assert!(
            matches!(
                stored_public_copies(&w.store, &w.master, &w.tenant).await,
                Err(SigningError::CorruptKey)
            ),
            "nothing can verify that key"
        );
    }

    #[tokio::test]
    async fn the_legacy_snapshot_signs_after_the_skew_because_it_has_no_windows() {
        let w = world().await;
        w.store
            .add_signing_key(es256(&w, at(0), None))
            .await
            .expect("key");
        let ring = Keyring::load(&w.store, &w.master, w.tenant.clone())
            .await
            .expect("legacy snapshot");
        let much_later = OffsetDateTime::now_utc() + Duration::hours(1);
        assert!(
            ring.sign_at(&claims(at(10)), much_later, SigningAlg::Es256)
                .is_ok(),
            "the legacy snapshot keeps signing for the life of the process"
        );
        assert!(
            ring.at().is_none(),
            "the legacy snapshot has no judged instant"
        );
    }

    #[test]
    fn key_service_and_keyring_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<KeyService>();
        assert_send_sync::<Keyring>();
    }

    #[tokio::test]
    async fn legacy_load_refuses_a_row_that_is_not_es256() {
        let w = world().await;
        w.store
            .add_signing_key(bare(&w.tenant, "rs", "RS256", at(0), None, true))
            .await
            .expect("row");
        assert!(
            matches!(
                Keyring::load(&w.store, &w.master, w.tenant.clone()).await,
                Err(SigningError::CorruptKey)
            ),
            "the legacy loader still serves only ES256"
        );
    }
}
