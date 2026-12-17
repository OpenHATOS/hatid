//! Redirect URI matching.
//!
//! A registered URI matches a requested one only by exact string, with one exception. A registration
//! of plain `http` on a loopback address (`127.0.0.1` or `[::1]`) with no port accepts any port, so
//! a command-line client can listen on whichever port is free (RFC 8252 §7.3).

use url::Url;

/// Whether `requested` is one of the `registered` redirect URIs. A requested URI that does not
/// parse, or that carries a fragment, matches nothing.
#[must_use]
pub fn matches(registered: &[String], requested: &str) -> bool {
    let Ok(requested_url) = Url::parse(requested) else {
        return false;
    };
    if requested_url.fragment().is_some() {
        return false;
    }
    registered
        .iter()
        .any(|uri| uri == requested || loopback_matches(uri, &requested_url))
}

/// The loopback rule: the registration is plain `http` on `127.0.0.1` or `[::1]` with no port, and
/// the request agrees on scheme, host and path, and carries no userinfo, query or fragment that
/// the registration lacks.
fn loopback_matches(registered: &str, requested: &Url) -> bool {
    let Ok(registered_url) = Url::parse(registered) else {
        return false;
    };
    let loopback_host = matches!(registered_url.host_str(), Some("127.0.0.1" | "[::1]"));
    if registered_url.scheme() != "http" || !loopback_host || has_explicit_port(registered) {
        return false;
    }
    requested.scheme() == "http"
        && requested.host_str() == registered_url.host_str()
        && requested.path() == registered_url.path()
        && requested.query() == registered_url.query()
        && requested.username().is_empty()
        && requested.password().is_none()
        && registered_url.username().is_empty()
        && registered_url.password().is_none()
}

/// Whether the authority of `raw` spells a port. The URL parser drops a default port such as `:80`,
/// so the text decides.
fn has_explicit_port(raw: &str) -> bool {
    let Some((_, after_scheme)) = raw.split_once("://") else {
        return true;
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_and_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, rest)| rest);
    match host_and_port.strip_prefix('[') {
        Some(bracketed) => bracketed
            .split_once(']')
            .is_some_and(|(_, rest)| !rest.is_empty()),
        None => host_and_port.contains(':'),
    }
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn loopback_registration_accepts_any_port() {
        let loopback = vec!["http://127.0.0.1/callback".to_owned()];
        assert!(matches(&loopback, "http://127.0.0.1:53817/callback"));
        assert!(!matches(&loopback, "http://127.0.0.1:53817/other"));
        assert!(!matches(&loopback, "http://127.0.0.1.evil.com/callback"));
        assert!(!matches(&loopback, "https://127.0.0.1/callback"));
    }

    #[test]
    fn exact_registration_requires_the_same_string() {
        let app = vec!["https://app.example/cb".to_owned()];
        assert!(matches(&app, "https://app.example/cb"));
        assert!(!matches(&app, "https://app.example:443/cb/"));
        assert!(!matches(&app, "https://app.example/cb?x=1"));
    }

    #[test]
    fn ipv6_loopback_accepts_any_port() {
        let loopback = vec!["http://[::1]/callback".to_owned()];
        assert!(matches(&loopback, "http://[::1]:9000/callback"));
        assert!(!matches(&loopback, "http://[::1]:9000/callback?x=1"));
        assert!(!matches(&loopback, "http://[::2]:9000/callback"));
    }

    #[test]
    fn loopback_registration_with_a_port_is_exact() {
        let fixed = vec!["http://127.0.0.1:8080/callback".to_owned()];
        assert!(matches(&fixed, "http://127.0.0.1:8080/callback"));
        assert!(!matches(&fixed, "http://127.0.0.1:9090/callback"));

        // The URL parser drops a default port, so the registration's text decides this case.
        let default_port = vec!["http://127.0.0.1:80/callback".to_owned()];
        assert!(matches(&default_port, "http://127.0.0.1:80/callback"));
        assert!(!matches(&default_port, "http://127.0.0.1:9/callback"));
    }

    #[test]
    fn fragments_and_malformed_uris_never_match() {
        let loopback = vec!["http://127.0.0.1/callback".to_owned()];
        assert!(!matches(&loopback, "http://127.0.0.1/callback#frag"));
        assert!(!matches(&loopback, "not a uri"));
        assert!(!matches(&[], "http://127.0.0.1/callback"));
    }

    #[test]
    fn any_registered_uri_may_match() {
        let uris = vec![
            "https://a.example/cb".to_owned(),
            "http://127.0.0.1/callback".to_owned(),
        ];
        assert!(matches(&uris, "http://127.0.0.1:1/callback"));
    }
}
