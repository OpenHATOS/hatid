//! Signing key material for ES256 and RS256: generation, sealing, and opening.
//!
//! A private key is stored as PKCS#8 DER sealed with the [`MasterKey`]. Its public half is a JWK,
//! kept twice: as plain JSON on the key row, and as a sealed copy that verification uses once the
//! private key has been erased. Callers receive only values derived here, from the private key or
//! from the sealed copy. Plain stored columns are compared against them, never trusted.

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::KeyPair as _;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::{SigningKey, VerifyingKey};
use p256::elliptic_curve::Generate as _;
use p256::pkcs8::der::Decode as _;
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, PrivateKeyInfoRef};
use pkcs1::RsaPublicKeyRef;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::crypto::master_key::MasterKey;
use crate::crypto::signing::SigningError;

/// The purpose bound into every sealed public copy. A copy without it is refused.
const PURPOSE: &str = "hatid:signing-public:v1";
/// Characters of the thumbprint that form a `kid`.
const KID_LEN: usize = 16;
/// The modulus of an RSA-2048 key, in bytes.
const RSA_MODULUS_BYTES: usize = 256;
/// The coordinate size of a P-256 point, in bytes.
const P256_COORD_BYTES: usize = 32;

/// The algorithms a signing key can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningAlg {
    /// ECDSA over P-256 with SHA-256.
    Es256,
    /// RSASSA-PKCS1-v1_5 with SHA-256, 2048-bit keys.
    Rs256,
}

impl SigningAlg {
    /// Every algorithm, in a fixed order.
    pub const ALL: [Self; 2] = [Self::Es256, Self::Rs256];

    /// The JWA name, `"ES256"` or `"RS256"`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Rs256 => "RS256",
        }
    }

    /// Reads a JWA name. Only an exact match is accepted.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|alg| alg.as_str() == text)
    }

    /// The algorithm as `jsonwebtoken` names it.
    #[must_use]
    pub fn jws(self) -> jsonwebtoken::Algorithm {
        match self {
            Self::Es256 => jsonwebtoken::Algorithm::ES256,
            Self::Rs256 => jsonwebtoken::Algorithm::RS256,
        }
    }
}

/// A new key, ready to store. It has no `Debug`, so its bytes never reach a log.
pub struct NewKeyMaterial {
    /// The key identifier, the RFC 7638 thumbprint prefix.
    pub kid: String,
    /// The algorithm the key signs with.
    pub alg: SigningAlg,
    /// The PKCS#8 DER private key, sealed with the master key.
    pub sealed_private_key: Vec<u8>,
    /// The sealed public copy, for verification after the private key is erased.
    pub sealed_public_jwk: Vec<u8>,
    /// The public JWK as JSON, for the plain column.
    pub public_jwk_json: String,
}

/// The plain columns of a stored key. Opened material must agree with them.
pub struct StoredKey<'a> {
    /// The stored `kid`.
    pub kid: &'a str,
    /// The stored `alg`, as its JWA name.
    pub alg: &'a str,
    /// The stored public JWK as JSON.
    pub public_jwk_json: &'a str,
}

/// Verification material. It cannot sign.
pub struct PublicMaterial {
    kid: String,
    alg: SigningAlg,
    jwk: serde_json::Value,
    decoding: jsonwebtoken::DecodingKey,
}

impl PublicMaterial {
    /// The key identifier.
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The algorithm the key verifies.
    #[must_use]
    pub fn alg(&self) -> SigningAlg {
        self.alg
    }

    /// The public JWK. It holds only the published members.
    #[must_use]
    pub fn jwk(&self) -> &serde_json::Value {
        &self.jwk
    }

    /// The verification key for `jsonwebtoken`.
    #[must_use]
    pub fn decoding(&self) -> &jsonwebtoken::DecodingKey {
        &self.decoding
    }
}

/// Signing material. It has no `Debug` and no `Clone`.
pub struct PrivateMaterial {
    encoding: jsonwebtoken::EncodingKey,
}

impl PrivateMaterial {
    /// The signing key for `jsonwebtoken`.
    #[must_use]
    pub fn encoding(&self) -> &jsonwebtoken::EncodingKey {
        &self.encoding
    }
}

/// Generates a new key for `alg`, sealed with `master`.
///
/// # Errors
///
/// Returns [`SigningError::CorruptKey`] if the key cannot be generated or encoded.
pub fn generate(alg: SigningAlg, master: &MasterKey) -> Result<NewKeyMaterial, SigningError> {
    let der: Vec<u8> = match alg {
        SigningAlg::Es256 => SigningKey::generate()
            .to_pkcs8_der()
            .map_err(|_| SigningError::CorruptKey)?
            .as_bytes()
            .to_vec(),
        SigningAlg::Rs256 => {
            let pair =
                RsaKeyPair::generate(KeySize::Rsa2048).map_err(|_| SigningError::CorruptKey)?;
            let der: Pkcs8V1Der =
                AsDer::<Pkcs8V1Der>::as_der(&pair).map_err(|_| SigningError::CorruptKey)?;
            der.as_ref().to_vec()
        }
    };
    let derived = derive(alg, &der)?;
    Ok(NewKeyMaterial {
        kid: derived.public.kid.clone(),
        alg,
        sealed_private_key: master.seal(&der),
        sealed_public_jwk: seal_public(&derived.public, master),
        public_jwk_json: derived.public.jwk.to_string(),
    })
}

/// Opens a sealed private key and checks it against the stored columns.
///
/// # Errors
///
/// Returns [`SigningError::Seal`] if `master` cannot open the value, and
/// [`SigningError::CorruptKey`] if the value is empty, the key is malformed, or it disagrees with `stored`.
pub fn open_private(
    stored: &StoredKey<'_>,
    sealed_private: &[u8],
    master: &MasterKey,
) -> Result<(PublicMaterial, PrivateMaterial), SigningError> {
    let alg = stored_alg(stored)?;
    if sealed_private.is_empty() {
        return Err(SigningError::CorruptKey);
    }
    let der = master.open(sealed_private)?;
    let derived = derive(alg, &der)?;
    check_stored(stored, &derived.public)?;
    Ok((
        derived.public,
        PrivateMaterial {
            encoding: derived.encoding,
        },
    ))
}

/// Opens a sealed public copy and checks it against the stored columns.
///
/// # Errors
///
/// Returns [`SigningError::Seal`] if `master` cannot open the value, and
/// [`SigningError::CorruptKey`] if the value is empty, lacks the purpose, is malformed, or disagrees with `stored`.
pub fn open_public(
    stored: &StoredKey<'_>,
    sealed_public: &[u8],
    master: &MasterKey,
) -> Result<PublicMaterial, SigningError> {
    let alg = stored_alg(stored)?;
    if sealed_public.is_empty() {
        return Err(SigningError::CorruptKey);
    }
    let plain = master.open(sealed_public)?;
    let copy: Value = serde_json::from_slice(&plain).map_err(|_| SigningError::CorruptKey)?;
    if !has_members(&copy, &["purpose", "jwk"]) || copy["purpose"].as_str() != Some(PURPOSE) {
        return Err(SigningError::CorruptKey);
    }
    let public = public_from_jwk(alg, &copy["jwk"])?;
    check_stored(stored, &public)?;
    Ok(public)
}

/// Seals the public copy of `public` with `master`, for storage.
#[must_use]
pub fn seal_public(public: &PublicMaterial, master: &MasterKey) -> Vec<u8> {
    let copy = json!({ "purpose": PURPOSE, "jwk": public.jwk });
    master.seal(copy.to_string().as_bytes())
}

/// The RFC 7638 `kid` for an RSA key, from its base64url modulus and exponent.
#[must_use]
fn rsa_kid(n: &str, e: &str) -> String {
    thumbprint(&format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#))
}

/// The public members of a key, as its JWK carries them. The variant decides the algorithm.
enum Members {
    Ec { x: String, y: String },
    Rsa { n: String, e: String },
}

/// A key derived from its private DER: its public half, and the signing key.
struct Derived {
    public: PublicMaterial,
    encoding: jsonwebtoken::EncodingKey,
}

fn stored_alg(stored: &StoredKey<'_>) -> Result<SigningAlg, SigningError> {
    SigningAlg::parse(stored.alg).ok_or(SigningError::CorruptKey)
}

/// Derives the public half and the signing key from PKCS#8 DER. Every public value comes from the
/// private key itself.
fn derive(alg: SigningAlg, der: &[u8]) -> Result<Derived, SigningError> {
    match alg {
        SigningAlg::Es256 => {
            let signing = SigningKey::from_pkcs8_der(der).map_err(|_| SigningError::CorruptKey)?;
            let point = signing.verifying_key().to_sec1_point(false);
            let x = point.x().ok_or(SigningError::CorruptKey)?;
            let y = point.y().ok_or(SigningError::CorruptKey)?;
            let public = build_public(Members::Ec {
                x: URL_SAFE_NO_PAD.encode(x),
                y: URL_SAFE_NO_PAD.encode(y),
            })?;
            Ok(Derived {
                public,
                encoding: jsonwebtoken::EncodingKey::from_ec_der(der),
            })
        }
        SigningAlg::Rs256 => {
            let pair = RsaKeyPair::from_pkcs8(der).map_err(|_| SigningError::CorruptKey)?;
            let key = RsaPublicKeyRef::try_from(pair.public_key().as_ref())
                .map_err(|_| SigningError::CorruptKey)?;
            let n = key.modulus.as_bytes();
            if n.len() != RSA_MODULUS_BYTES {
                return Err(SigningError::CorruptKey);
            }
            let public = build_public(Members::Rsa {
                n: URL_SAFE_NO_PAD.encode(n),
                e: URL_SAFE_NO_PAD.encode(key.public_exponent.as_bytes()),
            })?;
            // jsonwebtoken signs RSA from the PKCS#1 private key, which is the PKCS#8 `privateKey` octets.
            let private = PrivateKeyInfoRef::from_der(der).map_err(|_| SigningError::CorruptKey)?;
            Ok(Derived {
                public,
                encoding: jsonwebtoken::EncodingKey::from_rsa_der(private.private_key.as_bytes()),
            })
        }
    }
}

/// Builds the public material, its JWK and its `kid` from the public members. Callers pass only
/// canonical values that they have validated or derived.
fn build_public(members: Members) -> Result<PublicMaterial, SigningError> {
    match members {
        Members::Ec { x, y } => {
            let kid = thumbprint(&format!(
                r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#
            ));
            let jwk = json!({
                "kty": "EC",
                "crv": "P-256",
                "alg": "ES256",
                "use": "sig",
                "kid": kid,
                "x": x,
                "y": y,
            });
            let decoding = jsonwebtoken::DecodingKey::from_ec_components(&x, &y)
                .map_err(|_| SigningError::CorruptKey)?;
            Ok(PublicMaterial {
                kid,
                alg: SigningAlg::Es256,
                jwk,
                decoding,
            })
        }
        Members::Rsa { n, e } => {
            let kid = rsa_kid(&n, &e);
            let jwk = json!({
                "kty": "RSA",
                "n": n,
                "e": e,
                "alg": "RS256",
                "use": "sig",
                "kid": kid,
            });
            let decoding = jsonwebtoken::DecodingKey::from_rsa_components(&n, &e)
                .map_err(|_| SigningError::CorruptKey)?;
            Ok(PublicMaterial {
                kid,
                alg: SigningAlg::Rs256,
                jwk,
                decoding,
            })
        }
    }
}

/// Builds public material from a JWK in a sealed copy. Every member must be present and exact, the
/// values canonical base64url, the EC point on the curve, and the RSA modulus 2048 bits.
fn public_from_jwk(alg: SigningAlg, jwk: &Value) -> Result<PublicMaterial, SigningError> {
    let text = |name: &str| {
        jwk.get(name)
            .and_then(Value::as_str)
            .ok_or(SigningError::CorruptKey)
    };
    if text("alg")? != alg.as_str() || text("use")? != "sig" {
        return Err(SigningError::CorruptKey);
    }
    let kid = text("kid")?;
    let public = match alg {
        SigningAlg::Es256 => {
            if !has_members(jwk, &["kty", "crv", "alg", "use", "kid", "x", "y"])
                || text("kty")? != "EC"
                || text("crv")? != "P-256"
            {
                return Err(SigningError::CorruptKey);
            }
            let x = canonical(text("x")?, Some(P256_COORD_BYTES))?;
            let y = canonical(text("y")?, Some(P256_COORD_BYTES))?;
            let mut sec1 = vec![0x04];
            sec1.extend_from_slice(&decode_canonical(&x, P256_COORD_BYTES)?);
            sec1.extend_from_slice(&decode_canonical(&y, P256_COORD_BYTES)?);
            VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| SigningError::CorruptKey)?;
            build_public(Members::Ec { x, y })?
        }
        SigningAlg::Rs256 => {
            if !has_members(jwk, &["kty", "n", "e", "alg", "use", "kid"]) || text("kty")? != "RSA" {
                return Err(SigningError::CorruptKey);
            }
            let n = canonical(text("n")?, Some(RSA_MODULUS_BYTES))?;
            let e = canonical(text("e")?, None)?;
            build_public(Members::Rsa { n, e })?
        }
    };
    if public.kid != kid {
        return Err(SigningError::CorruptKey);
    }
    Ok(public)
}

/// Requires the stored columns to agree with the opened material: the algorithm, the `kid`, and the
/// public members, both in the plain column and in the JWK it carries.
fn check_stored(stored: &StoredKey<'_>, public: &PublicMaterial) -> Result<(), SigningError> {
    let stored_jwk: Value =
        serde_json::from_str(stored.public_jwk_json).map_err(|_| SigningError::CorruptKey)?;
    let members: &[&str] = match public.alg {
        SigningAlg::Es256 => &["x", "y"],
        SigningAlg::Rs256 => &["n", "e"],
    };
    let agrees = |name: &str| stored_jwk.get(name) == public.jwk.get(name);
    let matches = stored.alg == public.alg.as_str()
        && stored.kid == public.kid
        && agrees("kid")
        && members.iter().all(|name| agrees(name));
    if matches {
        Ok(())
    } else {
        Err(SigningError::CorruptKey)
    }
}

/// True when `value` is an object whose keys are exactly `names`.
fn has_members(value: &Value, names: &[&str]) -> bool {
    value.as_object().is_some_and(|map| {
        map.len() == names.len() && names.iter().all(|name| map.contains_key(*name))
    })
}

/// Decodes `text` as unpadded base64url and accepts it only if it re-encodes to the same text, with
/// the given byte length when one is required. Returns the text.
fn canonical(text: &str, bytes: Option<usize>) -> Result<String, SigningError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| SigningError::CorruptKey)?;
    let reencodes = URL_SAFE_NO_PAD.encode(&decoded) == text && !decoded.is_empty();
    if reencodes && bytes.is_none_or(|len| decoded.len() == len) {
        Ok(text.to_owned())
    } else {
        Err(SigningError::CorruptKey)
    }
}

/// Decodes a canonical base64url value that `canonical` has already accepted, with its length checked.
fn decode_canonical(text: &str, len: usize) -> Result<Vec<u8>, SigningError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| SigningError::CorruptKey)?;
    if decoded.len() == len {
        Ok(decoded)
    } else {
        Err(SigningError::CorruptKey)
    }
}

/// The first `KID_LEN` characters of the base64url SHA-256 digest of an RFC 7638 canonical JSON.
fn thumbprint(canonical_json: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical_json.as_bytes()))[..KID_LEN].to_owned()
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hatid::TenantId;
    use jsonwebtoken::{Header, Validation};
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use tempfile::{TempDir, tempdir};
    use uuid::Uuid;

    use crate::crypto::master_key::MasterKey;
    use crate::crypto::signing::{SigningError, generate_es256};

    use super::{
        NewKeyMaterial, SigningAlg, StoredKey, generate, open_private, open_public, rsa_kid,
        seal_public,
    };

    /// RFC 7638 §3.1: the public key of RFC 7517 Appendix A.1, whose thumbprint is
    /// `NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs`. Public material, not a secret.
    const RFC7638_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

    /// A fixed expiry far in the future, so the verification tests do not depend on the clock.
    const FAR_FUTURE_EXP: i64 = 4_102_444_800;

    #[derive(Debug, Serialize, Deserialize)]
    struct Claims {
        sub: String,
        exp: i64,
    }

    fn master() -> (TempDir, MasterKey) {
        let dir = tempdir().expect("temp dir");
        let key = MasterKey::load_or_create(dir.path(), None).expect("master key");
        (dir, key)
    }

    fn stored_of(new: &NewKeyMaterial) -> StoredKey<'_> {
        StoredKey {
            kid: &new.kid,
            alg: new.alg.as_str(),
            public_jwk_json: &new.public_jwk_json,
        }
    }

    fn is_corrupt<T>(result: &Result<T, SigningError>) -> bool {
        matches!(result, Err(SigningError::CorruptKey))
    }

    fn is_seal<T>(result: &Result<T, SigningError>) -> bool {
        matches!(result, Err(SigningError::Seal(_)))
    }

    /// Replaces the first character, so the value changes but keeps its shape.
    fn flip(text: &str) -> String {
        let replacement = if text.starts_with('A') { "B" } else { "A" };
        format!("{replacement}{}", &text[1..])
    }

    fn jwk_of(new: &NewKeyMaterial) -> Value {
        serde_json::from_str(&new.public_jwk_json).expect("stored JWK is JSON")
    }

    fn sorted_keys(jwk: &Value) -> Vec<String> {
        let mut keys: Vec<String> = jwk
            .as_object()
            .expect("JWK is an object")
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    }

    fn strings(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn each_algorithm_signs_and_verifies_after_reopening() {
        for alg in SigningAlg::ALL {
            let (_dir, master) = master();
            let new = generate(alg, &master).expect("generate");
            let stored = stored_of(&new);
            let (_public, private) =
                open_private(&stored, &new.sealed_private_key, &master).expect("open private");

            let mut header = Header::new(alg.jws());
            header.kid = Some(new.kid.clone());
            let claims = Claims {
                sub: "user-1".to_owned(),
                exp: FAR_FUTURE_EXP,
            };
            let token = jsonwebtoken::encode(&header, &claims, private.encoding()).expect("sign");

            let public =
                open_public(&stored, &new.sealed_public_jwk, &master).expect("open public");
            let verified = jsonwebtoken::decode::<Claims>(
                &token,
                public.decoding(),
                &Validation::new(alg.jws()),
            );
            assert!(
                verified.is_ok(),
                "a token signed by the private key verifies with public material alone"
            );
        }
    }

    #[test]
    fn an_existing_es256_row_opens_unchanged() {
        let (_dir, master) = master();
        let row = generate_es256(&master, TenantId(Uuid::nil()));
        let stored = StoredKey {
            kid: &row.kid,
            alg: &row.alg,
            public_jwk_json: &row.public_jwk_json,
        };

        let (public, _private) =
            open_private(&stored, &row.sealed_private_key, &master).expect("open private");
        assert!(
            public.kid() == row.kid,
            "the opened kid equals the stored kid"
        );
        assert!(public.alg() == SigningAlg::Es256, "the row is ES256");
        let stored_jwk: Value = serde_json::from_str(&row.public_jwk_json).expect("stored JWK");
        assert!(
            public.jwk() == &stored_jwk,
            "the opened JWK equals the stored JWK"
        );

        let sealed = seal_public(&public, &master);
        let again = open_public(&stored, &sealed, &master).expect("open the sealed public copy");
        assert!(
            again.jwk() == &stored_jwk,
            "the public copy yields the same JWK"
        );
    }

    #[test]
    fn rsa_kid_matches_the_rfc7638_example() {
        let kid = rsa_kid(RFC7638_N, "AQAB");
        assert!(
            kid == "NzbLsXh8uDCcd-6M",
            "the RFC 7638 example thumbprint prefix matches"
        );
    }

    #[test]
    fn published_members_are_exact() {
        for alg in SigningAlg::ALL {
            let (_dir, master) = master();
            let new = generate(alg, &master).expect("generate");
            let stored = stored_of(&new);
            let public =
                open_public(&stored, &new.sealed_public_jwk, &master).expect("open public");
            let jwk = public.jwk();

            let expected = match alg {
                SigningAlg::Es256 => strings(&["alg", "crv", "kid", "kty", "use", "x", "y"]),
                SigningAlg::Rs256 => strings(&["alg", "e", "kid", "kty", "n", "use"]),
            };
            assert!(
                sorted_keys(jwk) == expected,
                "the JWK has exactly the published members"
            );
            assert!(jwk["alg"] == alg.as_str(), "the JWK names its algorithm");
            assert!(jwk["use"] == "sig", "the JWK is for signatures");
            assert!(jwk["kid"] == new.kid.as_str(), "the JWK carries the kid");
        }
    }

    #[test]
    fn rsa_keys_are_2048_bits_with_exponent_65537() {
        let (_dir, master) = master();
        let new = generate(SigningAlg::Rs256, &master).expect("generate");
        let jwk = jwk_of(&new);

        let modulus = URL_SAFE_NO_PAD
            .decode(jwk["n"].as_str().expect("n is a string"))
            .expect("n is base64url");
        assert!(modulus.len() == 256, "the modulus is 256 bytes");
        assert!(
            modulus[0] & 0x80 != 0,
            "the modulus has its top bit set, so it is 2048 bits"
        );
        assert!(jwk["e"] == "AQAB", "the exponent is 65537");
    }

    #[test]
    fn changed_plain_columns_are_refused() {
        for alg in SigningAlg::ALL {
            let (_dir, master) = master();
            let new = generate(alg, &master).expect("generate");
            let other_alg = match alg {
                SigningAlg::Es256 => SigningAlg::Rs256,
                SigningAlg::Rs256 => SigningAlg::Es256,
            };
            let members: &[&str] = match alg {
                SigningAlg::Es256 => &["x", "y"],
                SigningAlg::Rs256 => &["n", "e"],
            };

            let kid = flip(&new.kid);
            let alg_column = other_alg.as_str().to_owned();

            let mut cases: Vec<(&str, String, String)> = vec![
                ("kid", kid, new.public_jwk_json.clone()),
                (
                    "alg",
                    new.alg.as_str().to_owned(),
                    new.public_jwk_json.clone(),
                ),
            ];
            for member in members {
                let mut jwk = jwk_of(&new);
                let original = jwk[*member]
                    .as_str()
                    .expect("member is a string")
                    .to_owned();
                jwk[*member] = Value::String(flip(&original));
                cases.push((*member, new.kid.clone(), jwk.to_string()));
            }

            for (name, kid, json) in cases {
                let stored = StoredKey {
                    kid: &kid,
                    alg: if name == "alg" {
                        alg_column.as_str()
                    } else {
                        alg.as_str()
                    },
                    public_jwk_json: &json,
                };
                assert!(
                    is_corrupt(&open_private(&stored, &new.sealed_private_key, &master)),
                    "a changed plain column is refused by open_private"
                );
                assert!(
                    is_corrupt(&open_public(&stored, &new.sealed_public_jwk, &master)),
                    "a changed plain column is refused by open_public"
                );
            }
        }
    }

    #[test]
    fn sealed_values_cannot_be_swapped() {
        for alg in SigningAlg::ALL {
            let (_dir, master) = master();
            let first = generate(alg, &master).expect("first key");
            let second = generate(alg, &master).expect("second key");
            let stored = stored_of(&first);

            assert!(
                is_corrupt(&open_private(&stored, &first.sealed_public_jwk, &master)),
                "a public copy in place of the private key is refused"
            );
            assert!(
                is_corrupt(&open_public(&stored, &first.sealed_private_key, &master)),
                "a private key in place of the public copy is refused"
            );
            assert!(
                is_corrupt(&open_public(&stored, &second.sealed_public_jwk, &master)),
                "another key's public copy is refused"
            );
            assert!(
                is_corrupt(&open_private(&stored, &second.sealed_private_key, &master)),
                "another key's private key is refused"
            );
        }
    }

    #[test]
    fn a_public_copy_without_the_purpose_is_refused() {
        for alg in SigningAlg::ALL {
            let (_dir, master) = master();
            let new = generate(alg, &master).expect("generate");
            let stored = stored_of(&new);
            let jwk = jwk_of(&new);

            let missing = master.seal(json!({ "jwk": jwk }).to_string().as_bytes());
            let different = master.seal(
                json!({ "purpose": "hatid:signing-public:v0", "jwk": jwk })
                    .to_string()
                    .as_bytes(),
            );
            assert!(
                is_corrupt(&open_public(&stored, &missing, &master)),
                "a copy without a purpose is refused"
            );
            assert!(
                is_corrupt(&open_public(&stored, &different, &master)),
                "a copy with another purpose is refused"
            );
        }
    }

    #[test]
    fn the_wrong_master_key_is_a_seal_error() {
        for alg in SigningAlg::ALL {
            let (_dir_a, master_a) = master();
            let (_dir_b, master_b) = master();
            let new = generate(alg, &master_a).expect("generate");
            let stored = stored_of(&new);

            assert!(
                is_seal(&open_private(&stored, &new.sealed_private_key, &master_b)),
                "open_private with the wrong master key is a seal error"
            );
            assert!(
                is_seal(&open_public(&stored, &new.sealed_public_jwk, &master_b)),
                "open_public with the wrong master key is a seal error"
            );
        }
    }

    #[test]
    fn two_generated_keys_differ() {
        for alg in SigningAlg::ALL {
            let (_dir, master) = master();
            let first = generate(alg, &master).expect("first key");
            let second = generate(alg, &master).expect("second key");
            assert!(
                first.kid != second.kid,
                "two generated keys have different kids"
            );
        }
    }

    fn median_ms(runs: usize, mut run: impl FnMut()) -> f64 {
        let mut samples: Vec<f64> = (0..runs)
            .map(|_| {
                let start = Instant::now();
                run();
                start.elapsed().as_secs_f64() * 1000.0
            })
            .collect();
        samples.sort_by(f64::total_cmp);
        (samples[runs / 2 - 1] + samples[runs / 2]) / 2.0
    }

    /// Prints the median of 20 runs of RSA-2048 generation and of one RS256 signature. It asserts nothing,
    /// so it is run on request: `cargo test ... -- --ignored --nocapture`.
    #[test]
    #[ignore = "timing measurement; run on request with --ignored --nocapture"]
    fn timing_summary() {
        let (_dir, master) = master();
        let generation = median_ms(20, || {
            generate(SigningAlg::Rs256, &master).expect("generate");
        });

        let new = generate(SigningAlg::Rs256, &master).expect("generate");
        let stored = stored_of(&new);
        let (_public, private) =
            open_private(&stored, &new.sealed_private_key, &master).expect("open private");
        let mut header = Header::new(SigningAlg::Rs256.jws());
        header.kid = Some(new.kid.clone());
        let claims = Claims {
            sub: "user-1".to_owned(),
            exp: FAR_FUTURE_EXP,
        };
        let signing = median_ms(20, || {
            jsonwebtoken::encode(&header, &claims, private.encoding()).expect("sign");
        });

        eprintln!("timing: RSA-2048 generation, median of 20 runs: {generation:.1} ms");
        eprintln!("timing: RS256 signature, median of 20 runs: {signing:.1} ms");
    }
}
