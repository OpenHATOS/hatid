//! First passkey enrollment for administrator-created users. An enrollment link carries a one-time
//! token. The server stores only the token's hash, and the link is the only credential the browser
//! needs: the account it enrolls is found from the token, never from anything the browser sends.
//!
//! This is for a user's first passkey. Account reset and additional credentials are issue #13.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use time::Duration;
use url::Url;

use crate::store::{NewEnrollment, SecretHash, now};

/// How long an enrollment link stays usable after it is issued. The setup link uses the same hour.
pub const ENROLLMENT_TTL: Duration = Duration::hours(1);

/// The path of the enrollment page, served at the issuer's root.
pub const ENROLL_PATH: &str = "/enroll";

/// A new random token: 32 bytes from the operating system, unpadded base64url.
#[must_use]
pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes[..]);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The store record for a link that `token` opens. The token itself is not kept.
#[must_use]
pub fn new_enrollment(token: &str) -> NewEnrollment {
    NewEnrollment {
        token_hash: SecretHash::of(token),
        expires_at: now() + ENROLLMENT_TTL,
    }
}

/// The enrollment link on `issuer` for `token`, such as `https://id.example.org/enroll?token=…`.
///
/// # Errors
///
/// Returns an error if the issuer is not a valid URL.
pub fn enrollment_url(issuer: &str, token: &str) -> Result<Url, url::ParseError> {
    let mut url = Url::parse(&format!("{issuer}{ENROLL_PATH}"))?;
    url.query_pairs_mut().append_pair("token", token);
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_43_unpadded_base64url_characters_and_differ() {
        let first = new_token();
        let second = new_token();
        assert_eq!(first.len(), 43);
        assert!(
            first
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert_ne!(first, second);
    }

    #[test]
    fn the_link_names_the_enroll_page_and_carries_the_token() {
        let url = enrollment_url("https://id.example.org", "abc-_123").expect("a link");
        assert_eq!(url.as_str(), "https://id.example.org/enroll?token=abc-_123");
    }

    #[test]
    fn the_store_record_keeps_only_the_hash_and_expires_in_an_hour() {
        let record = new_enrollment("raw-token");
        assert_eq!(record.token_hash, SecretHash::of("raw-token"));
        let remaining = record.expires_at - now();
        assert!(remaining <= ENROLLMENT_TTL && remaining > Duration::minutes(59));
    }
}
