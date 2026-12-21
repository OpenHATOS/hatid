//! The purpose-limited key that keys device user-code hashes (issue #22, policy A1).
//!
//! It is a 32-byte HKDF-SHA256 subkey of the master key, with the info `hatid:device-user-code:v1`. The
//! master key is not reused for anything else, so a leak of one purpose's output reveals nothing of another.
//! The derivation is deterministic: the same master key gives the same subkey after a restart or on another
//! replica, and a different master key gives a different one.

use std::fmt;

use super::master_key::MasterKey;
use crate::store::{SecretHash, user_code_hash};

/// The HKDF info that names the user-code purpose. Changing it changes every stored user-code hash.
const USER_CODE_INFO: &[u8] = b"hatid:device-user-code:v1";

/// The subkey that keys the user-code HMAC. `Debug` never shows the bytes, and the key is not cloned.
pub(crate) struct UserCodeKey {
    key: [u8; 32],
}

impl UserCodeKey {
    /// Derives the user-code subkey from `master`.
    #[must_use]
    pub(crate) fn derive(master: &MasterKey) -> Self {
        Self {
            key: master.derive_subkey(USER_CODE_INFO),
        }
    }

    /// The keyed hash of a canonical user code, as the store keeps it. `None` when `canonical_code` is not
    /// already canonical. The subkey itself is never returned.
    #[must_use]
    pub(crate) fn hash(&self, canonical_code: &str) -> Option<SecretHash> {
        user_code_hash(&self.key, canonical_code)
    }
}

impl fmt::Debug for UserCodeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserCodeKey([redacted])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A master key with a fixed value, so two derivations can be compared.
    fn master(byte: u8) -> MasterKey {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode([byte; 32]);
        let dir = tempfile::tempdir().expect("a temporary directory");
        MasterKey::load_or_create(dir.path(), Some(&encoded)).expect("a 32-byte master key")
    }

    #[test]
    fn the_same_master_gives_the_same_subkey() {
        let first = UserCodeKey::derive(&master(7));
        let second = UserCodeKey::derive(&master(7));
        let code = "ABCD2345";
        assert!(
            first.hash(code) == second.hash(code) && first.hash(code).is_some(),
            "derivation is deterministic"
        );
    }

    #[test]
    fn a_different_master_gives_a_different_subkey() {
        let first = UserCodeKey::derive(&master(7));
        let other = UserCodeKey::derive(&master(8));
        assert!(
            first.hash("ABCD2345") != other.hash("ABCD2345"),
            "masters are separated"
        );
    }

    #[test]
    fn the_hash_is_keyed_and_refuses_a_non_canonical_code() {
        let key = UserCodeKey::derive(&master(7));
        let plain = crate::store::SecretHash::of("ABCD2345");
        assert!(
            key.hash("ABCD2345") != Some(plain),
            "the hash is keyed, not a plain digest"
        );
        assert!(
            key.hash("abcd-2345").is_none(),
            "only canonical codes are hashed"
        );
    }

    #[test]
    fn debug_never_shows_the_key() {
        let key = UserCodeKey::derive(&master(7));
        let shown = format!("{key:?}");
        assert_eq!(shown, "UserCodeKey([redacted])");
    }
}
