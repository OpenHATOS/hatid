//! The issuer an operator moves an instance to, checked before anything is written.
//!
//! [`NewIssuer`] accepts only a raw absolute HTTPS origin with a domain name host: no path, no
//! credentials (including empty userinfo), no query or fragment, no backslash, whitespace,
//! control or percent-encoded text, and no IP address. Errors never include the input.

use thiserror::Error;
use url::{Host, Url};
use webauthn_rs::prelude::WebauthnBuilder;

use crate::config::{ConfigError, parse_issuer};

/// Checks the issuer the database stores now, which `change-issuer --from` names, with the same policy
/// serving applies to the configured issuer: plain `http` only on loopback, and a legacy path is kept.
/// Returns it in the stored form, with no trailing slash, exactly as `Config::issuer_str` returns it.
///
/// # Errors
///
/// Returns [`ConfigError`] with fixed text when the issuer is malformed, carries credentials, a query or
/// a fragment, uses another scheme, or is plain `http` on a non-loopback host. The error never includes `raw`.
pub fn current(raw: &str) -> Result<String, ConfigError> {
    let url = parse_issuer(raw)?;
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// A new issuer origin that has passed every check. [`NewIssuer::as_str`] has no trailing slash,
/// the same form as `Config::issuer_str`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewIssuer(Url);

/// Why a new issuer was refused. No variant carries the input.
#[derive(Debug, Error)]
pub enum NewIssuerError {
    /// The issuer is malformed, carries credentials, a query or a fragment, or uses characters
    /// outside plain ASCII. The reason is fixed text.
    #[error(transparent)]
    Invalid(ConfigError),
    /// The issuer does not use `https`.
    #[error("the new issuer must use https")]
    NotHttps,
    /// The issuer has a path. The server serves every endpoint at the root.
    #[error("the new issuer must be an origin with no path, such as https://id.example.org")]
    HasPath,
    /// The issuer host is an IP address. Passkeys need a domain name.
    #[error("the new issuer must use a domain name, not an IP address, because passkeys need one")]
    IpAddress,
    /// The host cannot be a passkey relying party.
    #[error("the new issuer cannot host passkeys")]
    Passkeys,
}

impl NewIssuer {
    /// Checks a raw issuer and returns it normalized: lower-case host, default port removed, no
    /// trailing slash.
    ///
    /// # Errors
    ///
    /// Returns [`NewIssuerError`] when the issuer is not an absolute HTTPS origin with a domain
    /// name host that can host passkeys. The error never includes `raw`.
    pub fn parse(raw: &str) -> Result<Self, NewIssuerError> {
        // Byte-level checks run before any URL parsing, because the URL parser silently strips
        // or rewrites some of these characters (tab, newline, leading and trailing spaces).
        if !raw
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'\\' && b != b'%')
        {
            return Err(invalid(
                "issuer must be plain ASCII with no spaces, control characters, backslashes or percent-encoding",
            ));
        }
        let Some((scheme, rest)) = raw.split_once("://") else {
            return Err(invalid("issuer must be an absolute URL"));
        };
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(NewIssuerError::NotHttps);
        }
        if rest.contains(['@', '?', '#']) {
            return Err(invalid(
                "issuer must not contain credentials, a query or a fragment",
            ));
        }
        let origin_part = rest.strip_suffix('/').unwrap_or(rest);
        if origin_part.contains('/') {
            return Err(NewIssuerError::HasPath);
        }
        if origin_part.starts_with('[') {
            return Err(NewIssuerError::IpAddress);
        }
        let host_part = match origin_part.rsplit_once(':') {
            Some((host, port)) => {
                check_port(port)?;
                host
            }
            None => origin_part,
        };
        if !valid_domain(host_part) {
            return Err(invalid("issuer host must be a domain name"));
        }

        let url = parse_issuer(raw).map_err(NewIssuerError::Invalid)?;
        match url.host() {
            Some(Host::Domain(_)) => {}
            Some(Host::Ipv4(_) | Host::Ipv6(_)) => return Err(NewIssuerError::IpAddress),
            None => return Err(invalid("issuer must have a host")),
        }
        if url.path() != "/" {
            return Err(NewIssuerError::HasPath);
        }

        let rp_id = url.host_str().ok_or(NewIssuerError::Passkeys)?;
        let origin = Url::parse(&url.origin().ascii_serialization())
            .map_err(|_| NewIssuerError::Passkeys)?;
        let relying_party = WebauthnBuilder::new(rp_id, &origin)
            .and_then(|builder| builder.rp_name("hatid").build());
        if relying_party.is_err() {
            return Err(NewIssuerError::Passkeys);
        }
        Ok(Self(url))
    }

    /// The issuer with no trailing slash.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str().trim_end_matches('/')
    }
}

/// The host of an issuer string, without port, or `None` when it has no host. Used to name
/// the host in messages; it does not validate the issuer.
#[must_use]
pub fn host_of(issuer: &str) -> Option<String> {
    Url::parse(issuer).ok()?.host_str().map(str::to_owned)
}

fn invalid(reason: &'static str) -> NewIssuerError {
    NewIssuerError::Invalid(ConfigError::InvalidIssuer(reason))
}

/// A port must be a canonical decimal number from 1 to 65535.
fn check_port(port: &str) -> Result<(), NewIssuerError> {
    let canonical = !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && !(port.len() > 1 && port.starts_with('0'));
    match port.parse::<u16>() {
        Ok(number) if canonical && number != 0 => Ok(()),
        _ => Err(invalid("issuer port must be a number from 1 to 65535")),
    }
}

/// A host of dot-separated labels, each 1 to 63 ASCII letters, digits or hyphens, with no
/// leading or trailing hyphen, and no trailing dot. The whole host is at most 253 bytes.
fn valid_domain(host: &str) -> bool {
    host.len() <= 253
        && !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::{NewIssuer, NewIssuerError, host_of};

    fn accepted(raw: &str) -> String {
        NewIssuer::parse(raw)
            .unwrap_or_else(|_| panic!("a valid issuer was refused"))
            .as_str()
            .to_owned()
    }

    fn refused(raw: &str) -> NewIssuerError {
        match NewIssuer::parse(raw) {
            Ok(_) => panic!("an invalid issuer was accepted"),
            Err(err) => err,
        }
    }

    #[test]
    fn accepts_an_https_origin_and_normalizes_it() {
        assert_eq!(
            accepted("https://ID.Example.org:443/"),
            "https://id.example.org"
        );
        assert_eq!(accepted("https://id.example.org"), "https://id.example.org");
        assert_eq!(
            accepted("https://id.example.org:8443"),
            "https://id.example.org:8443"
        );
        assert_eq!(
            accepted("https://localhost:9443/"),
            "https://localhost:9443"
        );
    }

    #[test]
    fn refuses_http_even_on_localhost() {
        for raw in [
            "http://localhost",
            "http://localhost:9000/",
            "http://127.0.0.1:9000",
            "HTTP://id.example.org",
        ] {
            assert!(
                matches!(refused(raw), NewIssuerError::NotHttps),
                "plain http was not refused as NotHttps"
            );
        }
    }

    #[test]
    fn refuses_a_path() {
        for raw in [
            "https://id.example.org/auth",
            "https://id.example.org/auth/",
            "https://id.example.org//",
            "https://id.example.org/.",
            "https://id.example.org/..",
            "https://id.example.org/../",
            "https://id.example.org/./x",
            "https://id.example.org/x/..",
        ] {
            assert!(
                matches!(refused(raw), NewIssuerError::HasPath),
                "a path was not refused as HasPath"
            );
        }
    }

    #[test]
    fn refuses_an_ip_address() {
        for raw in [
            "https://192.0.2.10",
            "https://192.0.2.10:8443",
            "https://2130706433",
            "https://0x7f000001",
            "https://[2001:db8::1]",
            "https://[::1]:8443",
        ] {
            assert!(
                matches!(refused(raw), NewIssuerError::IpAddress),
                "an IP address was not refused as IpAddress"
            );
        }
    }

    #[test]
    fn refuses_credentials_query_and_fragment() {
        for raw in [
            "https://user@id.example.org",
            "https://user:pw@id.example.org",
            "https://@id.example.org",
            "https://:@id.example.org",
            "https://:pw@id.example.org",
            "https://id.example.org?",
            "https://id.example.org/?",
            "https://id.example.org?q=1",
            "https://id.example.org#",
            "https://id.example.org/#frag",
        ] {
            assert!(
                matches!(refused(raw), NewIssuerError::Invalid(_)),
                "credentials, query or fragment were not refused"
            );
        }
    }

    #[test]
    fn refuses_backslash_whitespace_control_and_encoded_text() {
        for raw in [
            "https://id.example.org\\evil",
            "https://id.example.org/\\..",
            "https:\\\\id.example.org",
            " https://id.example.org",
            "https://id.example.org ",
            "https://id.example.org\n",
            "https://id\texample.org",
            "https://id.example.org\u{0}",
            "https://id.example.org\u{7f}",
            "https://id.example.org%2F",
            "https://%69d.example.org",
            "https://id.exämple.org",
        ] {
            assert!(
                matches!(refused(raw), NewIssuerError::Invalid(_)),
                "unsafe characters were not refused"
            );
        }
    }

    #[test]
    fn refuses_malformed_hosts_and_ports() {
        for raw in [
            "https://",
            "https://id.example.org.",
            "https://id..example.org",
            "https://.example.org",
            "https://-id.example.org",
            "https://id;x.example.org",
            "https://id.example.org:",
            "https://id.example.org:0443",
            "https://id.example.org:99999",
            "https://id.example.org:443:443",
            "https://id.example.org:abc",
        ] {
            assert!(
                matches!(refused(raw), NewIssuerError::Invalid(_)),
                "a malformed host or port was not refused"
            );
        }
    }

    #[test]
    fn errors_do_not_echo_the_input() {
        for raw in [
            "https://user:s3cret@id.example.org",
            "https://id.example.org/s3cret",
            "https://id.example.org?token=s3cret",
            "https://id.example.org#s3cret",
            "https://id.example.org\\s3cret",
            "https://id s3cret.example.org",
            "https://[s3cret]",
            "https://s3cret;x.example.org",
            "ht tp://s3cret",
            "not a url s3cret",
        ] {
            let err = refused(raw);
            let debug = format!("{err:?}");
            let display = format!("{err}");
            assert!(!debug.contains("s3cret"), "a debug error echoed the input");
            assert!(
                !display.contains("s3cret"),
                "a display error echoed the input"
            );
        }
    }

    #[test]
    fn host_of_returns_the_domain_without_port() {
        assert_eq!(
            host_of("https://ID.Example.org:8443"),
            Some("id.example.org".to_owned())
        );
        assert_eq!(host_of("not a url"), None);
    }
}
