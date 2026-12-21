//! `hatid-server healthcheck`: asks the server that this configuration would listen on whether it
//! is ready. A container health check runs it, so it is small, direct and quiet. It loads no
//! database and creates nothing. It sends one HTTP GET over a direct connection, with no proxy and
//! no redirect, and succeeds only for an exact 200.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::redirect::Policy;
use thiserror::Error;

/// The whole probe, from connecting to reading the status line, must finish within this. It is
/// longer than the server's own readiness budget, so a database that answers slowly is reported
/// by the server as not ready instead of as a silent timeout here.
pub const PROBE_DEADLINE: Duration = Duration::from_secs(5);

/// Why the probe failed. The text is fixed: no address, status, body or error detail is shown,
/// because a health check's output is often stored with logs.
#[derive(Debug, Error)]
#[error("readiness probe failed")]
pub struct ProbeError;

/// The reserved name the probe requests. It is never resolved: the client maps it to the exact
/// target socket, so no DNS lookup happens and a URL cannot change the address.
const PROBE_HOST: &str = "hatid-readiness.invalid";

/// The address to connect to for `listen`. An unspecified address listens on every interface, so
/// the probe connects to its loopback instead. Any other address is used exactly as configured,
/// including an IPv6 scope id and flow info, which a URL cannot carry.
#[must_use]
pub fn probe_target(listen: SocketAddr) -> SocketAddr {
    match listen {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    }
}

/// Requests `/readyz` from the server on `listen`, directly, with no redirect followed and one
/// deadline for the whole request.
///
/// # Errors
///
/// Returns [`ProbeError`] when the connection fails, the deadline passes, a redirect or any other
/// status arrives, or the client cannot be built. The response body is never read.
pub async fn readyz(listen: SocketAddr) -> Result<(), ProbeError> {
    let target = probe_target(listen);
    let client = reqwest::Client::builder()
        // A proxy named in the environment would answer for the server, not this process.
        .no_proxy()
        // A redirect is not readiness. The server never redirects /readyz.
        .redirect(Policy::none())
        .timeout(PROBE_DEADLINE)
        // The exact socket, scope and port included; the reserved name is never looked up.
        .resolve(PROBE_HOST, target)
        .build()
        .map_err(|_| ProbeError)?;
    let url = format!("http://{PROBE_HOST}:{}/readyz", target.port());
    let response = client.get(url).send().await.map_err(|_| ProbeError)?;
    if response.status() == StatusCode::OK {
        Ok(())
    } else {
        Err(ProbeError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddrV6;

    fn addr(raw: &str) -> SocketAddr {
        raw.parse().expect("test address")
    }

    #[test]
    fn unspecified_ipv4_probes_loopback() {
        assert_eq!(probe_target(addr("0.0.0.0:8080")), addr("127.0.0.1:8080"));
    }

    #[test]
    fn unspecified_ipv6_probes_loopback() {
        assert_eq!(probe_target(addr("[::]:8080")), addr("[::1]:8080"));
    }

    #[test]
    fn specific_addresses_are_probed_as_configured() {
        for raw in ["127.0.0.1:9", "10.1.2.3:443", "[2001:db8::7]:8443"] {
            assert_eq!(probe_target(addr(raw)), addr(raw), "{raw}");
        }
    }

    #[test]
    fn specific_scoped_ipv6_keeps_scope_and_flowinfo() {
        // A link-local listener is only reachable through its interface (scope id), and the
        // flow info is part of the same socket address; both must survive the probe's rewrite.
        let link_local = "fe80::1".parse::<Ipv6Addr>().expect("test address");
        let listen = SocketAddr::V6(SocketAddrV6::new(link_local, 8080, 7, 2));
        assert_eq!(probe_target(listen), listen);
        let SocketAddr::V6(target) = probe_target(listen) else {
            panic!("an IPv6 address must stay IPv6");
        };
        assert_eq!(target.scope_id(), 2);
        assert_eq!(target.flowinfo(), 7);
    }

    #[test]
    fn probe_error_text_is_fixed() {
        assert_eq!(ProbeError.to_string(), "readiness probe failed");
    }
}
