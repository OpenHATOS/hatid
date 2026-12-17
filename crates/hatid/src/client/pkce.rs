//! PKCE (RFC 7636) for the loopback login: a random verifier and its S256 challenge.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};

/// A PKCE verifier and the S256 challenge derived from it.
///
/// `Debug` is implemented by hand so that the verifier never reaches logs.
#[derive(Clone, PartialEq, Eq)]
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

impl Pkce {
    /// A fresh verifier: 32 random bytes, unpadded base64url, so 43 characters.
    #[must_use]
    pub fn new() -> Self {
        Self::from_verifier(&super::random_token())
    }

    /// The pair for a given verifier. The challenge is `base64url(SHA-256(verifier))`.
    fn from_verifier(verifier: &str) -> Self {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        Self {
            verifier: verifier.to_owned(),
            challenge,
        }
    }
}

impl Default for Pkce {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Pkce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkce")
            .field("verifier", &"[redacted]")
            .field("challenge", &self.challenge)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_rfc7636_vector() {
        let pkce = Pkce::from_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        assert_eq!(pkce.verifier, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        assert_eq!(
            pkce.challenge,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn new_verifier_is_43_unpadded_base64url_chars_and_challenge_matches() {
        let first = Pkce::new();
        let second = Pkce::new();
        assert_eq!(first.verifier.len(), 43);
        assert!(
            first
                .verifier
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
            "not base64url: {}",
            first.verifier
        );
        assert_eq!(
            first.challenge,
            Pkce::from_verifier(&first.verifier).challenge
        );
        assert_ne!(first.verifier, second.verifier);
    }

    #[test]
    fn pkce_debug_hides_the_verifier() {
        let pkce = Pkce::from_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        let debug = format!("{pkce:?}");
        assert!(!debug.contains("dBjftJeZ4CVP"), "verifier leaked: {debug}");
        assert!(debug.contains("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
    }
}
