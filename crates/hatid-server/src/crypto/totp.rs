//! TOTP keys for hatid: a 160-bit key, sealed under the master key for one binding, and code
//! checks that return the matched step. Codes come from `totp-rs`; this module writes no HMAC,
//! truncation or base32 of its own. It knows nothing of the store, the routes or accounts.

use std::fmt;

use hatid::{TenantId, UserId};
use time::OffsetDateTime;
use totp_rs::{Algorithm, Builder, Secret, Totp};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::master_key::MasterKey;

/// Digits in a code.
pub const TOTP_DIGITS: u32 = 6;
/// Seconds in one step (RFC 6238 default).
pub const TOTP_PERIOD_SECS: i64 = 30;

/// Bytes in a key: 160 bits, the recommended size.
const KEY_LEN: usize = 20;
/// Leading label of a sealed TOTP key. It keeps a value sealed for another purpose from opening
/// as a key.
const PREFIX: &[u8] = b"hatid:totp:v1\0";
/// Offsets in the sealed plaintext: prefix, tenant (16), user (16), credential (16), key (20).
const TENANT_AT: usize = 14;
const USER_AT: usize = 30;
const CREDENTIAL_AT: usize = 46;
const KEY_AT: usize = 62;
const PLAINTEXT_LEN: usize = 82;

/// What a sealed key belongs to. A key sealed for one binding does not open for another.
pub struct TotpBinding<'a> {
    pub tenant: &'a TenantId,
    pub user: &'a UserId,
    pub credential: Uuid,
}

/// Why a TOTP operation failed. The messages are fixed and carry no input.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum TotpError {
    /// The sealed value did not open under this master key (wrong key, changed or truncated).
    #[error("the sealed TOTP key could not be opened")]
    Open,
    /// The sealed value opened, but it is for another binding or is not a TOTP key.
    #[error("the sealed TOTP key does not belong to this account and credential")]
    Mismatch,
    /// The TOTP library refused its parameters.
    #[error("the TOTP library rejected its parameters")]
    Library,
}

/// A 160-bit TOTP key. It is wiped on drop and never printed.
pub struct TotpKey(Zeroizing<[u8; KEY_LEN]>);

impl fmt::Debug for TotpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpKey([redacted])")
    }
}

impl TotpKey {
    /// A new random key, from the same CSPRNG as the rest of the crate.
    #[must_use]
    pub fn generate() -> Self {
        let mut key = Zeroizing::new([0_u8; KEY_LEN]);
        rand::fill(&mut key[..]);
        Self(key)
    }

    /// Seals the key under `master`, for `to` only.
    #[must_use]
    pub fn seal(&self, master: &MasterKey, to: &TotpBinding<'_>) -> Vec<u8> {
        let mut plain = Zeroizing::new(Vec::with_capacity(PLAINTEXT_LEN));
        plain.extend_from_slice(PREFIX);
        plain.extend_from_slice(to.tenant.0.as_bytes());
        plain.extend_from_slice(to.user.0.as_bytes());
        plain.extend_from_slice(to.credential.as_bytes());
        plain.extend_from_slice(&self.0[..]);
        master.seal(&plain)
    }

    /// Opens a sealed key for `to`.
    ///
    /// # Errors
    ///
    /// Returns `Open` if the value does not open under `master`, and `Mismatch` if it opens but
    /// is for another binding or is not a TOTP key.
    pub fn open(
        sealed: &[u8],
        master: &MasterKey,
        to: &TotpBinding<'_>,
    ) -> Result<Self, TotpError> {
        let plain = Zeroizing::new(master.open(sealed).map_err(|_| TotpError::Open)?);
        if plain.len() != PLAINTEXT_LEN || plain[..PREFIX.len()] != *PREFIX {
            return Err(TotpError::Mismatch);
        }
        let bound = plain[TENANT_AT..USER_AT] == *to.tenant.0.as_bytes()
            && plain[USER_AT..CREDENTIAL_AT] == *to.user.0.as_bytes()
            && plain[CREDENTIAL_AT..KEY_AT] == *to.credential.as_bytes();
        if !bound {
            return Err(TotpError::Mismatch);
        }
        let mut key = Zeroizing::new([0_u8; KEY_LEN]);
        key.copy_from_slice(&plain[KEY_AT..PLAINTEXT_LEN]);
        Ok(Self(key))
    }

    /// The key as unpadded upper-case base32, 32 characters in 8 groups of 4 with single spaces,
    /// for typing into an authenticator app.
    #[must_use]
    pub fn manual_entry(&self) -> Zeroizing<String> {
        // `Secret` wipes its own bytes on drop; the encoded text is wrapped at once.
        let encoded = Zeroizing::new(Secret::from(*self.0).to_base32());
        let groups: Vec<&str> = encoded
            .as_bytes()
            .chunks(4)
            .map(|chunk| core::str::from_utf8(chunk).unwrap_or(""))
            .collect();
        Zeroizing::new(groups.join(" "))
    }

    /// The step whose code equals `code` at `at`, checked against the previous, current and next
    /// step. `code` must be exactly six ASCII digits; the caller removes spaces first.
    ///
    /// The returned step is `unix_timestamp / TOTP_PERIOD_SECS`. The caller must refuse a step
    /// that is not newer than the last one it accepted for this credential.
    ///
    /// # Errors
    ///
    /// Returns `Library` if the TOTP library refuses the parameters.
    pub fn matching_step(&self, code: &str, at: OffsetDateTime) -> Result<Option<i64>, TotpError> {
        let width = usize::try_from(TOTP_DIGITS).map_err(|_| TotpError::Library)?;
        let bytes = code.as_bytes();
        if bytes.len() != width || !bytes.iter().all(u8::is_ascii_digit) {
            return Ok(None);
        }
        let Ok(now) = u64::try_from(at.unix_timestamp()) else {
            return Ok(None);
        };
        let Some(counter) = self.totp()?.check(code, now) else {
            return Ok(None);
        };
        i64::try_from(counter)
            .map(Some)
            .map_err(|_| TotpError::Library)
    }

    /// The library's checker for this key: SHA-1, 6 digits, 30-second steps, skew of 1. SHA-1
    /// is the algorithm common authenticator apps support. Inside HMAC, SHA-1's collision
    /// weakness does not apply.
    fn totp(&self) -> Result<Totp, TotpError> {
        let digits = u8::try_from(TOTP_DIGITS).map_err(|_| TotpError::Library)?;
        let step = u64::try_from(TOTP_PERIOD_SECS).map_err(|_| TotpError::Library)?;
        Builder::new()
            .with_secret(Secret::from(*self.0))
            .with_algorithm(Algorithm::SHA1)
            .with_digits(digits)
            .with_skew(1)
            .with_step_duration(step)
            .build()
            .map_err(|_| TotpError::Library)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl TotpKey {
    /// A key from its manual-entry text, spaces ignored.
    #[must_use]
    pub fn from_manual_entry(text: &str) -> Option<Self> {
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let secret = Secret::try_from_base32(&compact).ok()?;
        let bytes: [u8; KEY_LEN] = secret.as_bytes().try_into().ok()?;
        Some(Self(Zeroizing::new(bytes)))
    }

    /// The code at `at`, for tests. Empty when the time is before the epoch, which no test uses.
    #[must_use]
    pub fn code_at(&self, at: OffsetDateTime) -> String {
        let Ok(now) = u64::try_from(at.unix_timestamp()) else {
            return String::new();
        };
        self.totp()
            .map_or_else(|_| String::new(), |totp| totp.generate(now).to_string())
    }
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use super::{TOTP_PERIOD_SECS, TotpBinding, TotpError, TotpKey};
    use crate::crypto::master_key::MasterKey;
    use hatid::{TenantId, UserId};

    /// The RFC 6238 test key, ASCII "12345678901234567890".
    const RFC_KEY: &[u8; 20] = b"12345678901234567890";
    /// The first characters of that key in base32. Used only to check that nothing prints it.
    const RFC_BASE32_PREFIX: &str = "GEZDGNBV";

    fn rfc_key() -> TotpKey {
        TotpKey(Zeroizing::new(*RFC_KEY))
    }

    fn at(secs: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(secs).expect("a valid timestamp")
    }

    fn master() -> (tempfile::TempDir, MasterKey) {
        let dir = tempfile::tempdir().expect("temp dir");
        let key = MasterKey::load_or_create(dir.path(), None).expect("master key");
        (dir, key)
    }

    fn binding<'a>(tenant: &'a TenantId, user: &'a UserId, credential: Uuid) -> TotpBinding<'a> {
        TotpBinding {
            tenant,
            user,
            credential,
        }
    }

    #[test]
    fn rfc6238_sha1_codes_match() {
        let key = rfc_key();
        assert_eq!(key.code_at(at(59)), "287082");
        assert_eq!(key.code_at(at(1_111_111_109)), "081804");
        assert_eq!(key.code_at(at(1_234_567_890)), "005924");
        assert_eq!(key.code_at(at(2_000_000_000)), "279037");
    }

    #[test]
    fn a_code_matches_for_three_steps_exactly() {
        let key = rfc_key();
        let s: i64 = 1_000_000;
        let code = |step: i64| key.code_at(at(step * TOTP_PERIOD_SECS));
        let c = code(s);
        for n in (s - 3)..=(s + 3) {
            if n != s {
                assert!(code(n) != c, "neighbouring steps have different codes");
            }
        }
        let step_at = |t: i64| key.matching_step(&c, at(t)).expect("well-formed code");
        let p = TOTP_PERIOD_SECS;
        assert_eq!(
            step_at(p * (s - 1)),
            Some(s),
            "the first second of the window"
        );
        assert_eq!(
            step_at(p * (s + 2) - 1),
            Some(s),
            "the last second of the window"
        );
        assert_eq!(
            step_at(p * (s - 1) - 1),
            None,
            "one second before the window"
        );
        assert_eq!(step_at(p * (s + 2)), None, "one second after the window");
    }

    #[test]
    fn malformed_codes_never_match() {
        let key = rfc_key();
        let t = at(59);
        let good = key.code_at(t);
        assert_eq!(
            key.matching_step(&good, t).expect("well-formed code"),
            Some(1),
            "the good code matches its step"
        );
        let spaced = format!("{} {}", &good[..3], &good[3..]);
        let full_width = "\u{ff12}\u{ff18}\u{ff17}\u{ff10}\u{ff18}\u{ff12}";
        let malformed = [
            String::new(),
            "12345".to_owned(),
            "1234567".to_owned(),
            "12a456".to_owned(),
            spaced,
            format!("+{}", &good[..5]),
            format!("-{}", &good[..5]),
            full_width.to_owned(),
        ];
        for code in malformed {
            assert!(
                matches!(key.matching_step(&code, t), Ok(None)),
                "a malformed code never matches"
            );
        }
    }

    #[test]
    fn a_sealed_key_opens_only_for_its_binding() {
        let (_dir, master) = master();
        let (_other_dir, other_master) = master_pair();
        let key = TotpKey::generate();
        let tenant = TenantId(Uuid::from_u128(1));
        let user = UserId(Uuid::from_u128(2));
        let credential = Uuid::from_u128(3);
        let to = binding(&tenant, &user, credential);
        let sealed = key.seal(&master, &to);

        assert!(
            TotpKey::open(&sealed, &master, &to).is_ok(),
            "the sealed key opens for its own binding"
        );

        let other_tenant = TenantId(Uuid::from_u128(9));
        assert!(
            matches!(
                TotpKey::open(&sealed, &master, &binding(&other_tenant, &user, credential)),
                Err(TotpError::Mismatch)
            ),
            "another tenant is refused"
        );
        let other_user = UserId(Uuid::from_u128(9));
        assert!(
            matches!(
                TotpKey::open(&sealed, &master, &binding(&tenant, &other_user, credential)),
                Err(TotpError::Mismatch)
            ),
            "another user is refused"
        );
        assert!(
            matches!(
                TotpKey::open(
                    &sealed,
                    &master,
                    &binding(&tenant, &user, Uuid::from_u128(9))
                ),
                Err(TotpError::Mismatch)
            ),
            "another credential is refused"
        );
        assert!(
            matches!(
                TotpKey::open(&sealed, &other_master, &to),
                Err(TotpError::Open)
            ),
            "another master key is refused"
        );
        let mut changed = sealed.clone();
        let middle = changed.len() / 2;
        changed[middle] ^= 1;
        assert!(
            matches!(TotpKey::open(&changed, &master, &to), Err(TotpError::Open)),
            "a changed byte is refused"
        );
        assert!(
            matches!(
                TotpKey::open(&sealed[..sealed.len() - 1], &master, &to),
                Err(TotpError::Open)
            ),
            "a truncated value is refused"
        );
    }

    /// A second master key, in its own directory.
    fn master_pair() -> (tempfile::TempDir, MasterKey) {
        master()
    }

    #[test]
    fn another_sealed_secret_is_not_a_totp_key() {
        let (_dir, master) = master();
        let tenant = TenantId(Uuid::from_u128(1));
        let user = UserId(Uuid::from_u128(2));
        let credential = Uuid::from_u128(3);
        let to = binding(&tenant, &user, credential);

        let mut other_purpose = b"other:v1\0".to_vec();
        other_purpose.resize(82, 7);
        let sealed = master.seal(&other_purpose);
        assert!(
            matches!(
                TotpKey::open(&sealed, &master, &to),
                Err(TotpError::Mismatch)
            ),
            "a value sealed without our prefix is not a TOTP key"
        );

        let short = master.seal(b"hatid:totp:v1\0short");
        assert!(
            matches!(
                TotpKey::open(&short, &master, &to),
                Err(TotpError::Mismatch)
            ),
            "a value of the wrong length is not a TOTP key"
        );
    }

    #[test]
    fn manual_entry_round_trips() {
        let key = TotpKey::generate();
        let entry = key.manual_entry();
        let groups: Vec<&str> = entry.split(' ').collect();
        assert!(
            groups.len() == 8
                && groups.iter().all(|group| {
                    group.len() == 4
                        && group
                            .bytes()
                            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
                }),
            "the entry is 8 groups of 4 from A-Z and 2-7"
        );
        let back = TotpKey::from_manual_entry(&entry).expect("the entry decodes");
        assert!(*back.0 == *key.0, "the entry decodes to the same key");
        let other = TotpKey::generate();
        assert!(*other.0 != *key.0, "two generated keys differ");
    }

    #[test]
    fn debug_and_errors_print_nothing() {
        let key = rfc_key();
        let texts = [
            format!("{key:?}"),
            format!("{:?}", TotpError::Open),
            format!("{}", TotpError::Open),
            format!("{:?}", TotpError::Mismatch),
            format!("{}", TotpError::Mismatch),
            format!("{:?}", TotpError::Library),
            format!("{}", TotpError::Library),
        ];
        for text in texts {
            assert!(
                !text.contains(RFC_BASE32_PREFIX) && !text.contains("1234567"),
                "no output carries key material"
            );
        }
    }
}
