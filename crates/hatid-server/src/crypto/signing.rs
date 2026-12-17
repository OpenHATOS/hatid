//! Per-tenant ES256 signing keys: generation, sealed storage, JWT signing and verification, JWKS.
//!
//! A tenant's private keys are stored sealed with the [`MasterKey`]. Public halves are stored as
//! JWK JSON, and the same JWK is published by [`Keyring::jwks`]. The `kid` is the first 16
//! characters of the base64url SHA-256 JWK thumbprint (RFC 7638).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::TenantId;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::Generate as _;
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::crypto::master_key::{MasterKey, MasterKeyError};
use crate::store::{DynStore, SigningKeyRow, StoreError};

const ALG: &str = "ES256";
const KID_LEN: usize = 16;

/// A tenant's usable signing keys. Tokens are signed with the newest active key. Verification
/// accepts any active key, selected by the token's `kid`.
pub struct Keyring {
    keys: Vec<LoadedKey>,
}

struct LoadedKey {
    kid: String,
    encoding: EncodingKey,
    decoding: DecodingKey,
    public_jwk: serde_json::Value,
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
    /// The token names a key this tenant does not hold.
    #[error("token was signed by an unknown key")]
    UnknownKey,
    /// The master key could not open a stored private key.
    #[error(transparent)]
    Seal(#[from] MasterKeyError),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The token could not be encoded, or failed validation.
    #[error("JWT error: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),
}

impl Keyring {
    /// Loads the tenant's active signing keys and unseals them with `master`.
    ///
    /// # Errors
    ///
    /// Returns [`SigningError::NoActiveKey`] if the tenant has none, [`SigningError::Seal`] if
    /// `master` cannot open a stored key, and [`SigningError::CorruptKey`] if a stored key is
    /// unusable.
    pub async fn load(
        store: &DynStore,
        master: &MasterKey,
        tenant: TenantId,
    ) -> Result<Self, SigningError> {
        let rows = store.active_signing_keys(&tenant).await?;
        if rows.is_empty() {
            return Err(SigningError::NoActiveKey);
        }
        let keys = rows
            .iter()
            .map(|row| load_key(row, master))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { keys })
    }

    /// Signs `claims` as an ES256 JWT whose header carries the signing key's `kid`.
    ///
    /// # Errors
    ///
    /// Returns [`SigningError::Jwt`] if the claims cannot be encoded.
    pub fn sign<C: Serialize>(&self, claims: &C) -> Result<String, SigningError> {
        let key = self.keys.last().ok_or(SigningError::NoActiveKey)?;
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(key.kid.clone());
        Ok(jsonwebtoken::encode(&header, claims, &key.encoding)?)
    }

    /// Verifies an ES256 JWT against the key its `kid` names, then checks `exp`, `iss` equal to
    /// `issuer`, and `aud` equal to `audience` when one is given.
    ///
    /// # Errors
    ///
    /// Returns [`SigningError::UnknownKey`] if the `kid` is absent or unknown, and
    /// [`SigningError::Jwt`] if the signature or any claim check fails.
    pub fn verify<C: DeserializeOwned>(
        &self,
        token: &str,
        issuer: &str,
        audience: Option<&str>,
    ) -> Result<C, SigningError> {
        let header = jsonwebtoken::decode_header(token)?;
        let kid = header.kid.ok_or(SigningError::UnknownKey)?;
        let key = self
            .keys
            .iter()
            .find(|key| key.kid == kid)
            .ok_or(SigningError::UnknownKey)?;

        let mut validation = Validation::new(Algorithm::ES256);
        validation.set_issuer(&[issuer]);
        match audience {
            Some(audience) => validation.set_audience(&[audience]),
            None => validation.validate_aud = false,
        }
        Ok(jsonwebtoken::decode::<C>(token, &key.decoding, &validation)?.claims)
    }

    /// The public keys as a JSON Web Key Set, `{"keys": [...]}`. Private members are never included.
    #[must_use]
    pub fn jwks(&self) -> serde_json::Value {
        let keys: Vec<serde_json::Value> =
            self.keys.iter().map(|key| key.public_jwk.clone()).collect();
        json!({ "keys": keys })
    }
}

fn load_key(row: &SigningKeyRow, master: &MasterKey) -> Result<LoadedKey, SigningError> {
    if row.alg != ALG {
        return Err(SigningError::CorruptKey);
    }
    let der = master.open(&row.sealed_private_key)?;
    // Parsing proves the unsealed bytes are a P-256 PKCS#8 key before any token is signed.
    SigningKey::from_pkcs8_der(&der).map_err(|_| SigningError::CorruptKey)?;

    let public_jwk: serde_json::Value =
        serde_json::from_str(&row.public_jwk_json).map_err(|_| SigningError::CorruptKey)?;
    let x = public_jwk["x"].as_str().ok_or(SigningError::CorruptKey)?;
    let y = public_jwk["y"].as_str().ok_or(SigningError::CorruptKey)?;
    Ok(LoadedKey {
        kid: row.kid.clone(),
        encoding: EncodingKey::from_ec_der(&der),
        decoding: DecodingKey::from_ec_components(x, y).map_err(|_| SigningError::CorruptKey)?,
        public_jwk,
    })
}

/// Generates a new P-256 key for `tenant`, sealed with `master`, ready to store with
/// [`Store::add_signing_key`](crate::store::Store::add_signing_key).
///
/// # Panics
///
/// Panics only if the system random source fails, or if a P-256 key cannot be encoded, which
/// neither happens on a supported system.
#[must_use]
pub fn generate_es256(master: &MasterKey, tenant: TenantId) -> SigningKeyRow {
    let signing = SigningKey::generate();
    let point = signing.verifying_key().to_sec1_point(false);
    let x = URL_SAFE_NO_PAD.encode(point.x().expect("uncompressed point has x"));
    let y = URL_SAFE_NO_PAD.encode(point.y().expect("uncompressed point has y"));

    // RFC 7638 thumbprint input: required members only, in lexicographic order, no whitespace.
    let thumbprint_input = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let digest = Sha256::digest(thumbprint_input.as_bytes());
    let kid = URL_SAFE_NO_PAD.encode(digest)[..KID_LEN].to_owned();

    let public_jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": ALG,
        "use": "sig",
        "kid": kid,
        "x": x,
        "y": y,
    });
    let der = signing
        .to_pkcs8_der()
        .expect("a P-256 key always encodes as PKCS#8");

    SigningKeyRow {
        kid,
        tenant_id: tenant,
        alg: ALG.to_owned(),
        sealed_private_key: master.seal(der.as_bytes()),
        public_jwk_json: public_jwk.to_string(),
        created_at: crate::store::now(),
        retired_at: None,
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};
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
