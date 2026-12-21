//! Redirect URI matching.
//!
//! A registered URI matches a requested one by exact string, with one exception. A loopback
//! registration (plain `http` on `127.0.0.1` or `[::1]`, with no port) accepts any port in the
//! request, so a command-line client can listen on whichever port is free (RFC 8252 §7.3). Only the
//! port may vary. The rest of the requested text must equal the registered text byte for byte. The
//! URL parser is used only to check syntax, because it rewrites host aliases and dot segments, which
//! would make different spellings compare equal.

use std::net::{Ipv4Addr, Ipv6Addr};

use url::{Origin, Url};

/// The host spellings that count as loopback. Any other spelling, such as `127.1`, is not loopback
/// and matches only by exact string.
const LOOPBACK_HOSTS: [&str; 2] = ["127.0.0.1", "[::1]"];

/// The origin of a callback URI, for a page's `form-action` source. `Some` only for a canonical URI
/// that is `https` on any host, or `http` on a numeric loopback address, with a tuple origin. The text
/// must be the URL parser's own serialization, as admin registration requires, so an alias such as
/// `http://127.1/` or a default port is refused. User information and fragments are refused too.
#[must_use]
pub fn canonical_origin(uri: &str) -> Option<Origin> {
    if uri.contains('#') {
        return None;
    }
    let url = Url::parse(uri).ok()?;
    if url.as_str() != uri || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let allowed = match (url.scheme(), url.host()) {
        ("https", Some(_)) => true,
        ("http", Some(url::Host::Ipv4(address))) => address == Ipv4Addr::LOCALHOST,
        ("http", Some(url::Host::Ipv6(address))) => address == Ipv6Addr::LOCALHOST,
        _ => false,
    };
    let origin = url.origin();
    (allowed && origin.is_tuple()).then_some(origin)
}

/// Whether `requested` is one of the `registered` redirect URIs. A requested URI must be valid and
/// fragment-free.
#[must_use]
pub fn matches(registered: &[String], requested: &str) -> bool {
    if requested.contains('#') || Url::parse(requested).is_err() {
        return false;
    }
    registered
        .iter()
        .any(|uri| uri == requested || loopback_matches(uri, requested))
}

/// The loopback rule, on the text of both URIs. The registration must be a valid, fragment-free
/// `http` URI whose host is a loopback spelling and which has no port. The request must have the
/// same scheme, host and everything after the port.
fn loopback_matches(registered: &str, requested: &str) -> bool {
    if registered.contains('#') || Url::parse(registered).is_err() {
        return false;
    }
    let Some(registered_tail) = registered.strip_prefix("http://") else {
        return false;
    };
    let Some(host) = LOOPBACK_HOSTS
        .into_iter()
        .find(|host| registered_tail.starts_with(host))
    else {
        return false;
    };
    // The registration names no port: what follows the host is a path, a query, or nothing.
    let registered_rest = &registered_tail[host.len()..];
    if !(registered_rest.is_empty() || registered_rest.starts_with(['/', '?'])) {
        return false;
    }

    let Some(requested_tail) = requested.strip_prefix("http://") else {
        return false;
    };
    let Some(after_host) = requested_tail.strip_prefix(host) else {
        return false;
    };
    let requested_rest = match after_host.strip_prefix(':') {
        Some(with_port) => {
            let digits = with_port
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(with_port.len());
            let (port, rest) = with_port.split_at(digits);
            if !is_port(port) {
                return false;
            }
            rest
        }
        None => after_host,
    };
    requested_rest == registered_rest
}

/// A TCP port written in decimal: one to five digits, from 1 to 65535.
fn is_port(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && text.parse::<u16>().is_ok_and(|port| port != 0)
}

#[cfg(test)]
mod tests {
    use super::matches;

    fn registered(uri: &str) -> Vec<String> {
        vec![uri.to_owned()]
    }

    #[test]
    fn loopback_registration_accepts_any_port() {
        let loopback = registered("http://127.0.0.1/callback");
        assert!(matches(&loopback, "http://127.0.0.1:53817/callback"));
        assert!(matches(&loopback, "http://127.0.0.1:1/callback"));
        assert!(matches(&loopback, "http://127.0.0.1:65535/callback"));
        assert!(matches(&loopback, "http://127.0.0.1/callback"));
        assert!(!matches(&loopback, "http://127.0.0.1:53817/other"));
        assert!(!matches(&loopback, "http://127.0.0.1.evil.com/callback"));
        assert!(!matches(&loopback, "https://127.0.0.1/callback"));
    }

    #[test]
    fn loopback_port_is_the_only_variable_part() {
        let loopback = registered("http://127.0.0.1/callback");
        for requested in [
            "http://127.0.0.1/Callback",
            "http://127.0.0.1/callback/",
            "http://127.0.0.1/callback?x=1",
            "http://127.0.0.1/callback#frag",
            "http://127.0.0.1/a/../callback",
            "http://127.0.0.1/./callback",
            "http://127.0.0.1//callback",
            "http://127.0.0.1%2e/callback",
            "http://127.0.0.1%2Fcallback",
            "http://127.0.0.1:/callback",
            "http://127.0.0.1:0/callback",
            "http://127.0.0.1:65536/callback",
            "http://127.0.0.1:+5/callback",
            "http://127.0.0.1:5:6/callback",
            "http://user@127.0.0.1/callback",
            "http://user:pw@127.0.0.1:5/callback",
            "HTTP://127.0.0.1/callback",
            "http://127.0.0.2/callback",
            "http://127.0.0.10:5/callback",
            "http://127.1/callback",
            "http://127.0.1/callback",
            "http://2130706433/callback",
            "http://0x7f.0.0.1/callback",
            "http://localhost/callback",
        ] {
            assert!(!matches(&loopback, requested), "{requested} must not match");
        }
    }

    #[test]
    fn exact_registration_requires_the_same_string() {
        let app = registered("https://app.example/cb");
        assert!(matches(&app, "https://app.example/cb"));
        assert!(!matches(&app, "https://app.example:443/cb/"));
        assert!(!matches(&app, "https://app.example/cb?x=1"));
        assert!(!matches(&app, "https://app.example/CB"));
    }

    #[test]
    fn non_loopback_alias_registration_is_exact_only() {
        let alias = registered("http://127.1/callback");
        assert!(matches(&alias, "http://127.1/callback"));
        assert!(!matches(&alias, "http://127.1:9/callback"));
    }

    #[test]
    fn ipv6_loopback_accepts_any_port() {
        let loopback = registered("http://[::1]/callback");
        assert!(matches(&loopback, "http://[::1]:9000/callback"));
        assert!(!matches(&loopback, "http://[::1]:9000/callback?x=1"));
        assert!(!matches(&loopback, "http://[::2]:9000/callback"));
        assert!(!matches(&loopback, "http://[0::1]:9000/callback"));
        assert!(!matches(&loopback, "http://[::0001]:9000/callback"));
    }

    #[test]
    fn portless_loopback_with_only_a_query_accepts_any_port() {
        // An empty path followed by a query is a valid registration. The query is the unchanged
        // suffix, and the port is the only part that varies.
        for host in ["127.0.0.1", "[::1]"] {
            let loopback = registered(&format!("http://{host}?x=1"));
            assert!(
                matches(&loopback, &format!("http://{host}?x=1")),
                "{host} without a port"
            );
            assert!(
                matches(&loopback, &format!("http://{host}:53817?x=1")),
                "{host} with a port"
            );
            assert!(
                !matches(&loopback, &format!("http://{host}:53817?x=2")),
                "{host} other query"
            );
            assert!(
                !matches(&loopback, &format!("http://{host}:53817")),
                "{host} no query"
            );
            assert!(
                !matches(&loopback, &format!("http://{host}:53817/?x=1")),
                "{host} with a path"
            );
            assert!(
                !matches(&loopback, &format!("http://{host}:53817?x=1#f")),
                "{host} fragment"
            );
            assert!(
                !matches(&loopback, &format!("http://{host}:?x=1")),
                "{host} empty port"
            );
        }
    }

    #[test]
    fn loopback_registration_with_a_port_is_exact() {
        let fixed = registered("http://127.0.0.1:8080/callback");
        assert!(matches(&fixed, "http://127.0.0.1:8080/callback"));
        assert!(!matches(&fixed, "http://127.0.0.1:9090/callback"));

        // The URL parser drops a default port, so the registration's text decides this case.
        let default_port = registered("http://127.0.0.1:80/callback");
        assert!(matches(&default_port, "http://127.0.0.1:80/callback"));
        assert!(!matches(&default_port, "http://127.0.0.1:9/callback"));
    }

    #[test]
    fn fragments_and_malformed_uris_never_match() {
        let loopback = registered("http://127.0.0.1/callback");
        assert!(!matches(&loopback, "http://127.0.0.1/callback#frag"));
        assert!(!matches(&loopback, "http://127.0.0.1:5/callback#frag"));
        assert!(!matches(&loopback, "not a uri"));
        assert!(!matches(&[], "http://127.0.0.1/callback"));

        // A registration with a fragment is refused, even as an exact match.
        let fragment = registered("http://127.0.0.1/callback#x");
        assert!(!matches(&fragment, "http://127.0.0.1/callback#x"));
        assert!(!matches(&fragment, "http://127.0.0.1:9/callback#x"));
        let https_fragment = registered("https://app.example/cb#x");
        assert!(!matches(&https_fragment, "https://app.example/cb#x"));
    }

    #[test]
    fn canonical_origin_admits_only_canonical_https_and_numeric_loopback() {
        let serialized = |uri: &str| super::canonical_origin(uri).map(|o| o.ascii_serialization());
        assert_eq!(
            serialized("https://app.example/callback").as_deref(),
            Some("https://app.example")
        );
        assert_eq!(
            serialized("https://127.0.0.1:8443/cb").as_deref(),
            Some("https://127.0.0.1:8443")
        );
        assert_eq!(
            serialized("http://127.0.0.1:53817/callback").as_deref(),
            Some("http://127.0.0.1:53817")
        );
        assert_eq!(
            serialized("http://[::1]:5000/after-logout").as_deref(),
            Some("http://[::1]:5000")
        );
        for refused in [
            "http://app.example/cb",
            "http://localhost:8080/cb",
            "http://127.1/cb",
            "http://127.0.0.2:5000/cb",
            "HTTPS://app.example/cb",
            "https://app.example:443/cb",
            "https://app.example/cb#frag",
            "https://user@app.example/cb",
            "https://user:pw@app.example/cb",
            "myapp://callback",
            "javascript:alert(1)",
            "not a uri",
            "",
        ] {
            assert_eq!(serialized(refused), None, "{refused} must be refused");
        }
    }

    #[test]
    fn any_registered_uri_may_match() {
        let uris = vec![
            "https://a.example/cb".to_owned(),
            "http://127.0.0.1/callback".to_owned(),
        ];
        assert!(matches(&uris, "http://127.0.0.1:1/callback"));
        assert!(matches(&uris, "https://a.example/cb"));
    }
}
