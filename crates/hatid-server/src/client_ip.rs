//! The client address that rate limits are keyed by.
//!
//! The TCP peer is the address unless the peer is a configured trusted proxy. Only then is
//! `X-Forwarded-For` read, and only from the right: the walk skips trusted hops and stops at the
//! first address that is not trusted, which is the client. A value a client prepends sits to the
//! left of that point and is never read.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::header::{CACHE_CONTROL, HeaderName};
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::AppState;

/// The one forwarding header that is read. `Forwarded`, `X-Real-IP` and the rest are ignored.
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

/// A trusted address or CIDR range, such as `10.0.0.0/8`, `127.0.0.1` or `2001:db8::/32`.
///
/// The stored address is the network address: host bits are cleared at parse time, and an
/// IPv4-mapped IPv6 address is stored as the IPv4 address it maps to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parses `address` or `address/prefix`. A bare address is a single host. Returns `None` for
    /// malformed text, a prefix longer than the address family allows, or an IPv4-mapped IPv6
    /// range shorter than /96, which would mix two families.
    #[must_use]
    pub fn parse(text: &str) -> Option<Cidr> {
        let (addr_text, prefix_text) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let parsed = IpAddr::from_str(addr_text).ok()?;
        let width: u8 = if parsed.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix_text {
            None => width,
            Some(digits) => {
                if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                let prefix: u8 = digits.parse().ok()?;
                if prefix > width {
                    return None;
                }
                prefix
            }
        };
        match parsed {
            IpAddr::V4(v4) => Some(Cidr {
                addr: IpAddr::V4(std::net::Ipv4Addr::from(u32::from(v4) & mask32(prefix))),
                prefix,
            }),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) if prefix >= 96 => Some(Cidr {
                    addr: IpAddr::V4(std::net::Ipv4Addr::from(
                        u32::from(v4) & mask32(prefix - 96),
                    )),
                    prefix: prefix - 96,
                }),
                Some(_) => None,
                None => Some(Cidr {
                    addr: IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask128(prefix))),
                    prefix,
                }),
            },
        }
    }

    /// Whether `ip` lies in this range. An IPv4-mapped IPv6 address is matched as its IPv4
    /// address. An IPv4 range never matches an IPv6 address, and the reverse.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(host)) => {
                u32::from(host) & mask32(self.prefix) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(host)) => {
                u128::from(host) & mask128(self.prefix) == u128::from(net)
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for Cidr {
    /// `address/prefix`, always with the prefix, such as `10.0.0.0/8` or `10.0.0.1/32`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// The high `prefix` bits of a 32-bit address, as a mask. A zero prefix is an empty mask.
fn mask32(prefix: u8) -> u32 {
    u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0)
}

/// The high `prefix` bits of a 128-bit address, as a mask. A zero prefix is an empty mask.
fn mask128(prefix: u8) -> u128 {
    u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0)
}

/// The address to key rate limits by. `forwarded_for` is the request's `X-Forwarded-For` value,
/// if any; `trusted` are the configured proxies.
///
/// The header is read only when the peer is trusted. The walk goes right to left, skips trusted
/// hops, and returns the first untrusted address. If every hop is trusted, it returns the
/// leftmost entry. A malformed entry that the walk reaches makes the peer the answer. Entries
/// the walk never reaches are not parsed.
#[must_use]
pub fn client_ip(peer: IpAddr, forwarded_for: Option<&str>, trusted: &[Cidr]) -> IpAddr {
    let peer = peer.to_canonical();
    let Some(header) = forwarded_for else {
        return peer;
    };
    if !is_trusted(peer, trusted) {
        return peer;
    }
    walk_chain(header, trusted).unwrap_or(peer)
}

/// Whether `ip` lies in any of the trusted ranges.
fn is_trusted(ip: IpAddr, trusted: &[Cidr]) -> bool {
    trusted.iter().any(|range| range.contains(ip))
}

/// Walks a forwarded chain from the right. Returns the first untrusted address, or the leftmost
/// address if every entry is trusted. Returns `None` if an entry the walk reaches is malformed.
fn walk_chain(header: &str, trusted: &[Cidr]) -> Option<IpAddr> {
    let mut leftmost = None;
    for entry in header.rsplit(',') {
        let ip = IpAddr::from_str(entry.trim()).ok()?.to_canonical();
        if is_trusted(ip, trusted) {
            leftmost = Some(ip);
            continue;
        }
        return Some(ip);
    }
    leftmost
}

/// The rate-limit bucket text for `ip`. IPv6 is truncated to its /64, since one host can hold a
/// whole /64, and the key is the network address with no prefix suffix: a `/` is outside the
/// bucket key alphabet. An IPv4-mapped IPv6 address is keyed as its IPv4 address. IPv4 keys
/// contain no colon and IPv6 keys always do, so the two families never collide.
#[must_use]
pub fn bucket_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => Ipv6Addr::from(u128::from(v6) & mask128(64)).to_string(),
    }
}

/// The client address for a request: the TCP peer from `ConnectInfo`, adjusted by the trusted
/// proxy configuration and `X-Forwarded-For` as [`client_ip`] describes.
///
/// A request with no `ConnectInfo` (the server was not started with
/// `into_make_service_with_connect_info`) is refused, so a protected route never falls back to
/// a made-up address. A request with more than one `X-Forwarded-For` line has its header ignored
/// and is keyed by the peer, because the order of several lines is not defined.
pub struct ClientIp(pub IpAddr);

/// The request has no peer address. The response is generic and says nothing about the cause.
#[derive(Debug)]
pub struct ClientIpUnavailable;

impl IntoResponse for ClientIpUnavailable {
    fn into_response(self) -> Response {
        // Never cached: the refusal depends on how the server was started, not on the resource.
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(CACHE_CONTROL, "no-store")],
            "The request could not be processed.",
        )
            .into_response()
    }
}

/// The client address of a request, from its extensions and headers. Shared by the extractor and the
/// browser rate-limit gate, so both key on the same address.
///
/// # Errors
///
/// Returns [`ClientIpUnavailable`] when the request carries no `ConnectInfo`.
pub fn client_ip_of(
    extensions: &Extensions,
    headers: &HeaderMap,
    state: &AppState,
) -> Result<IpAddr, ClientIpUnavailable> {
    let peer = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip())
        .ok_or(ClientIpUnavailable)?;
    let mut lines = headers.get_all(&X_FORWARDED_FOR).iter();
    let forwarded = match (lines.next(), lines.next()) {
        (Some(line), None) => line.to_str().ok(),
        _ => None,
    };
    Ok(client_ip(peer, forwarded, &state.config.trusted_proxies))
}

/// The extractor's logic, without the future wrapper.
fn client_from_parts(parts: &Parts, state: &AppState) -> Result<ClientIp, ClientIpUnavailable> {
    client_ip_of(&parts.extensions, &parts.headers, state).map(ClientIp)
}

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = ClientIpUnavailable;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl std::future::Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(client_from_parts(parts, state))
    }
}

#[cfg(test)]
mod tests {
    use super::{Cidr, bucket_key, client_ip};
    use std::net::IpAddr;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("test address")
    }

    fn trusted(list: &[&str]) -> Vec<Cidr> {
        list.iter()
            .map(|text| Cidr::parse(text).expect("test range"))
            .collect()
    }

    #[test]
    fn forwarded_for_is_ignored_when_the_peer_is_not_trusted() {
        let peer = ip("198.51.100.1");
        assert_eq!(client_ip(peer, Some("203.0.113.9"), &[]), peer);
        assert_eq!(
            client_ip(peer, Some("203.0.113.9"), &trusted(&["10.0.0.0/8"])),
            peer
        );
    }

    #[test]
    fn a_spoofed_value_prepended_by_the_client_is_never_used() {
        let proxy = ip("10.0.0.1");
        let chain = trusted(&["10.0.0.0/8"]);
        assert_eq!(
            client_ip(proxy, Some("1.2.3.4, 203.0.113.9"), &chain),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn trusted_hops_are_skipped_from_the_right() {
        let proxy = ip("10.0.0.1");
        assert_eq!(
            client_ip(
                proxy,
                Some("203.0.113.9, 10.0.0.2"),
                &trusted(&["10.0.0.0/8"])
            ),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn a_chain_of_only_trusted_hops_yields_its_leftmost_entry() {
        assert_eq!(
            client_ip(
                ip("10.0.0.1"),
                Some("10.0.0.9, 10.0.0.2"),
                &trusted(&["10.0.0.0/8"])
            ),
            ip("10.0.0.9")
        );
    }

    #[test]
    fn a_malformed_entry_in_the_walked_chain_falls_back_to_the_peer() {
        let proxy = ip("10.0.0.1");
        for header in ["203.0.113.9, not-an-ip", "203.0.113.9,,", " , "] {
            assert_eq!(
                client_ip(proxy, Some(header), &trusted(&["10.0.0.0/8"])),
                proxy,
                "{header:?}"
            );
        }
    }

    #[test]
    fn a_malformed_entry_the_walk_never_reaches_is_ignored() {
        assert_eq!(
            client_ip(
                ip("10.0.0.1"),
                Some("garbage, 203.0.113.9"),
                &trusted(&["10.0.0.0/8"])
            ),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn ipv6_chains_and_ranges_work() {
        assert_eq!(
            client_ip(
                ip("2001:db8:ffff::5"),
                Some("2001:db8:1::abcd"),
                &trusted(&["2001:db8:ffff::/48"])
            ),
            ip("2001:db8:1::abcd")
        );
    }

    #[test]
    fn an_ipv4_range_does_not_trust_an_ipv6_peer() {
        let peer = ip("::1");
        assert_eq!(
            client_ip(peer, Some("203.0.113.9"), &trusted(&["0.0.0.0/0"])),
            peer
        );
    }

    #[test]
    fn cidr_parsing_accepts_hosts_and_ranges_and_refuses_bad_prefixes() {
        assert!(Cidr::parse("10.1.2.3").is_some_and(|c| c.contains(ip("10.1.2.3"))));
        assert!(!Cidr::parse("10.1.2.3").is_some_and(|c| c.contains(ip("10.1.2.4"))));
        assert!(Cidr::parse("10.0.0.0/8").is_some_and(|c| c.contains(ip("10.200.0.1"))));
        assert!(Cidr::parse("10.0.0.0/33").is_none());
        assert!(Cidr::parse("2001:db8::/129").is_none());
        assert!(Cidr::parse("10.0.0.0/").is_none());
        assert!(Cidr::parse("not/8").is_none());
    }

    #[test]
    fn cidr_parsing_refuses_signed_or_padded_prefixes() {
        assert!(Cidr::parse("10.0.0.0/+8").is_none());
        assert!(Cidr::parse("10.0.0.0/ 8").is_none());
        assert!(Cidr::parse("10.0.0.0/-1").is_none());
        assert!(Cidr::parse("10.0.0.0/999").is_none());
        assert!(Cidr::parse("10.0.0.0/8/8").is_none());
    }

    #[test]
    fn cidr_zero_prefix_matches_the_whole_family_only() {
        let all_v4 = Cidr::parse("0.0.0.0/0").expect("range");
        assert!(all_v4.contains(ip("203.0.113.9")));
        assert!(!all_v4.contains(ip("2001:db8::1")));
    }

    #[test]
    fn mapped_ipv6_peers_match_ipv4_ranges_and_chains() {
        let proxy = ip("::ffff:10.0.0.1");
        assert_eq!(
            client_ip(proxy, Some("203.0.113.9"), &trusted(&["10.0.0.0/8"])),
            ip("203.0.113.9")
        );
        assert!(Cidr::parse("::ffff:10.0.0.0/104").is_some_and(|c| c.contains(ip("10.9.9.9"))));
        assert!(Cidr::parse("::ffff:10.0.0.0/64").is_none());
    }

    #[test]
    fn ipv6_is_bucketed_per_64_and_ipv4_per_address() {
        assert_eq!(
            bucket_key(ip("2001:db8:1:2:3:4:5:6")),
            bucket_key(ip("2001:db8:1:2:ffff::1"))
        );
        assert_ne!(
            bucket_key(ip("2001:db8:1:2::1")),
            bucket_key(ip("2001:db8:1:3::1"))
        );
        assert_eq!(bucket_key(ip("203.0.113.9")), "203.0.113.9");
        assert_eq!(bucket_key(ip("::ffff:203.0.113.9")), "203.0.113.9");
    }

    #[test]
    fn every_bucket_key_is_accepted_by_the_store_alphabet() {
        for text in [
            "203.0.113.9",
            "::ffff:203.0.113.9",
            "2001:db8:1:2:3:4:5:6",
            "::1",
            "::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let key = bucket_key(ip(text));
            assert!(
                crate::store::RateBucket::new("ip", &key).is_some(),
                "{text} -> {key}"
            );
        }
        assert_eq!(bucket_key(ip("2001:db8:1:2:3:4:5:6")), "2001:db8:1:2::");
    }

    mod listener {
        use std::net::SocketAddr;
        use std::sync::Arc;

        use axum::Router;
        use axum::routing::get;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        use super::super::ClientIp;
        use crate::config::Config;

        /// The handler reports the client address the extractor computed.
        async fn report(ClientIp(ip): ClientIp) -> String {
            ip.to_string()
        }

        /// Serves `/ip` on a loopback port with the given trusted proxies. `connect_info`
        /// selects whether the listener records the TCP peer.
        async fn serve(trusted: &[&str], connect_info: bool) -> SocketAddr {
            let (mut state, guard) = crate::test_state().await;
            let config = Config {
                trusted_proxies: trusted
                    .iter()
                    .map(|text| super::super::Cidr::parse(text).expect("test range"))
                    .collect(),
                ..(*state.config).clone()
            };
            state.config = Arc::new(config);
            let app: Router = Router::new().route("/ip", get(report)).with_state(state);
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("address");
            tokio::spawn(async move {
                // The data directory lives as long as the server task.
                let _guard = guard;
                if connect_info {
                    axum::serve(
                        listener,
                        app.into_make_service_with_connect_info::<SocketAddr>(),
                    )
                    .await
                } else {
                    axum::serve(listener, app).await
                }
            });
            addr
        }

        /// Sends one raw HTTP/1.1 request with the given header lines and returns the response.
        async fn get_ip(addr: SocketAddr, headers: &[&str]) -> String {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            let mut request =
                String::from("GET /ip HTTP/1.1\r\nHost: test\r\nConnection: close\r\n");
            for line in headers {
                request.push_str(line);
                request.push_str("\r\n");
            }
            request.push_str("\r\n");
            stream.write_all(request.as_bytes()).await.expect("write");
            let mut response = String::new();
            stream.read_to_string(&mut response).await.expect("read");
            response
        }

        #[tokio::test]
        async fn the_tcp_peer_is_used_when_no_proxy_is_trusted() {
            let addr = serve(&[], true).await;
            let response = get_ip(addr, &["X-Forwarded-For: 203.0.113.9"]).await;
            assert!(response.ends_with("127.0.0.1"), "{response}");
        }

        #[tokio::test]
        async fn a_trusted_peer_yields_the_forwarded_client() {
            let addr = serve(&["127.0.0.0/8"], true).await;
            let response = get_ip(addr, &["X-Forwarded-For: 1.2.3.4, 203.0.113.9"]).await;
            assert!(response.ends_with("203.0.113.9"), "{response}");
        }

        #[tokio::test]
        async fn duplicate_forwarded_lines_are_ignored_and_the_peer_is_used() {
            let addr = serve(&["127.0.0.0/8"], true).await;
            let response = get_ip(
                addr,
                &[
                    "X-Forwarded-For: 203.0.113.9",
                    "X-Forwarded-For: 198.51.100.7",
                ],
            )
            .await;
            assert!(response.ends_with("127.0.0.1"), "{response}");
        }

        #[tokio::test]
        async fn a_missing_peer_address_is_a_generic_server_error() {
            let addr = serve(&[], false).await;
            let response = get_ip(addr, &[]).await;
            assert!(response.starts_with("HTTP/1.1 500"), "{response}");
            assert!(
                response
                    .to_ascii_lowercase()
                    .contains("cache-control: no-store"),
                "{response}"
            );
            assert!(!response.contains("127.0.0.1"), "{response}");
        }
    }
}
