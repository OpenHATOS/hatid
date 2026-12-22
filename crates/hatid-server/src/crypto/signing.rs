//! Per-tenant ES256 signing keys: generation, sealed storage, JWT signing and verification, JWKS.
//!
//! A tenant's private keys are stored sealed with the [`MasterKey`]. Public halves are stored as
//! JWK JSON, and the same JWK is published by [`Keyring::jwks`]. The `kid` is the first 16
//! characters of the base64url SHA-256 JWK thumbprint (RFC 7638).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::TenantId;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use p256::ecdsa::{SigningKey, VerifyingKey};
use p256::elliptic_curve::Generate as _;
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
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
        let claims = self.decode_signed(token)?;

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
        let claims = self.decode_signed(token)?;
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
    fn decode_signed(&self, token: &str) -> Result<Value, SigningError> {
        let header = jsonwebtoken::decode_header(token)?;
        let kid = header.kid.ok_or(SigningError::UnknownKey)?;
        let key = self
            .keys
            .iter()
            .find(|key| key.kid == kid)
            .ok_or(SigningError::UnknownKey)?;

        let mut validation = Validation::new(Algorithm::ES256);
        validation.leeway = 0;
        // Expiry is checked by the caller, because the library refuses only once `exp` is in the past.
        validation.validate_exp = false;
        validation.set_required_spec_claims(&["exp"]);
        validation.validate_aud = false;
        Ok(jsonwebtoken::decode::<Value>(token, &key.decoding, &validation)?.claims)
    }

    /// The public keys as a JSON Web Key Set, `{"keys": [...]}`. Private members are never included.
    #[must_use]
    pub fn jwks(&self) -> serde_json::Value {
        let keys: Vec<serde_json::Value> =
            self.keys.iter().map(|key| key.public_jwk.clone()).collect();
        json!({ "keys": keys })
    }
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
struct KeyIdentity {
    x: String,
    y: String,
    kid: String,
}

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
fn key_identity(verifying: &VerifyingKey) -> KeyIdentity {
    let point = verifying.to_sec1_point(false);
    let x = URL_SAFE_NO_PAD.encode(point.x().expect("uncompressed point has x"));
    let y = URL_SAFE_NO_PAD.encode(point.y().expect("uncompressed point has y"));
    let thumbprint_input = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let digest = Sha256::digest(thumbprint_input.as_bytes());
    let kid = URL_SAFE_NO_PAD.encode(digest)[..KID_LEN].to_owned();
    KeyIdentity { x, y, kid }
}

/// Unseals a stored key and derives everything it is used for from the private key itself. The
/// stored public JWK must agree with the derived coordinates and `kid`, or the row is rejected.
fn load_key(row: &SigningKeyRow, master: &MasterKey) -> Result<LoadedKey, SigningError> {
    if row.alg != ALG {
        return Err(SigningError::CorruptKey);
    }
    let der = master.open(&row.sealed_private_key)?;
    let signing = SigningKey::from_pkcs8_der(&der).map_err(|_| SigningError::CorruptKey)?;
    let identity = key_identity(signing.verifying_key());

    let stored: Value =
        serde_json::from_str(&row.public_jwk_json).map_err(|_| SigningError::CorruptKey)?;
    let agrees =
        |member: &str, expected: &str| stored.get(member).and_then(Value::as_str) == Some(expected);
    if !(agrees("x", &identity.x) && agrees("y", &identity.y) && agrees("kid", &identity.kid))
        || row.kid != identity.kid
    {
        return Err(SigningError::CorruptKey);
    }

    Ok(LoadedKey {
        decoding: DecodingKey::from_ec_components(&identity.x, &identity.y)
            .map_err(|_| SigningError::CorruptKey)?,
        encoding: EncodingKey::from_ec_der(&der),
        public_jwk: identity.public_jwk(),
        kid: identity.kid,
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
