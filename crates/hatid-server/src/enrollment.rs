//! First passkey enrollment for administrator-created users. An enrollment link carries a one-time
//! token. The server stores only the token's hash, and the link is the only credential the browser
//! needs: the account it enrolls is found from the token, never from anything the browser sends.
//!
//! This is for a user's first passkey. An administrator's reset link (`/reset`) uses the same token
//! and hash scheme, with its own purpose and its own one-hour lifetime, so a reset never completes
//! as an enrollment and the reverse is never true.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use time::Duration;
use url::Url;

use crate::store::{NewEnrollment, SecretHash, now};

/// How long an enrollment link stays usable after it is issued. The setup link uses the same hour.
pub const ENROLLMENT_TTL: Duration = Duration::hours(1);

/// The path of the enrollment page, served at the issuer's root.
pub const ENROLL_PATH: &str = "/enroll";

/// How long a reset link stays usable after an administrator issues it. Like an enrollment link, it
/// works once and then stops.
pub const RESET_TTL: Duration = Duration::hours(1);

/// The path of the recovery page, served at the issuer's root.
pub const RESET_PATH: &str = "/reset";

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

/// The store record for a reset link that `token` opens. The token itself is not kept.
#[must_use]
pub fn new_reset(token: &str) -> NewEnrollment {
    NewEnrollment {
        token_hash: SecretHash::of(token),
        expires_at: now() + RESET_TTL,
    }
}

/// The enrollment link on `issuer` for `token`, such as `https://id.example.org/enroll?token=…`.
///
/// # Errors
///
/// Returns an error if the issuer is not a valid URL.
pub fn enrollment_url(issuer: &str, token: &str) -> Result<Url, url::ParseError> {
    link_url(issuer, ENROLL_PATH, token)
}

/// The reset link on `issuer` for `token`, such as `https://id.example.org/reset?token=…`.
///
/// # Errors
///
/// Returns an error if the issuer is not a valid URL.
pub fn reset_url(issuer: &str, token: &str) -> Result<Url, url::ParseError> {
    link_url(issuer, RESET_PATH, token)
}

/// The link on `issuer` at `path` that carries `token` as its `token` query parameter.
fn link_url(issuer: &str, path: &str, token: &str) -> Result<Url, url::ParseError> {
    let mut url = Url::parse(&format!("{issuer}{path}"))?;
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

    #[test]
    fn the_reset_link_names_the_reset_page_and_carries_the_token() {
        let url = reset_url("https://id.example.org", "abc-_123").expect("a link");
        assert_eq!(url.as_str(), "https://id.example.org/reset?token=abc-_123");
    }

    #[test]
    fn a_reset_record_keeps_only_the_hash_and_expires_in_an_hour() {
        let record = new_reset("raw-token");
        assert_eq!(record.token_hash, SecretHash::of("raw-token"));
        let remaining = record.expires_at - now();
        assert!(remaining <= RESET_TTL && remaining > Duration::minutes(59));
    }
}
