//! TLS policy for PostgreSQL connections.
//!
//! The policy judges the destination sqlx will actually dial (a Unix socket, a loopback address,
//! or anything else), not the raw URL. Remote TCP destinations must be encrypted and verified.
//! sqlx's own defaults are not enough: `prefer` falls back to cleartext, and `disable` and `allow`
//! never encrypt.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use sqlx::ConnectOptions;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use tokio::net::{TcpStream, lookup_host};
use url::Url;

use super::StoreError;

/// The message for a remote destination whose `sslmode` can send cleartext.
const REMOTE_NEEDS_TLS: &str = "a non-loopback PostgreSQL server requires sslmode=verify-full, \
    the default when sslmode is unset; disable, allow and prefer can send data in cleartext";

/// How long a loopback candidate may take to accept a TCP connection before the next one is tried.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Where sqlx will dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Destination {
    /// A Unix-domain socket on this machine.
    Socket,
    /// TCP to loopback addresses only. `pin` is set when the host was a name: sqlx then dials the
    /// address that was checked, instead of resolving the name a second time.
    Loopback { pin: Option<IpAddr> },
    /// Any other TCP destination, including a name that does not resolve.
    Remote,
}

/// Facts that sqlx does not expose through a getter.
#[derive(Debug, Default)]
pub(super) struct Facts {
    /// True when the URL names `sslmode` (or `ssl-mode`), or `PGSSLMODE` is set. Otherwise sqlx's
    /// `prefer` is only a default, and the policy chooses `verify-full` for remote servers.
    pub(super) sslmode_explicit: bool,
}

impl Facts {
    /// Reads whether `sslmode` was named, by the URL (`sslmode` or `ssl-mode`) or by `PGSSLMODE`.
    /// Presence is enough: sqlx's effective mode already reflects the URL's last value and any
    /// valid `PGSSLMODE`. A `PGSSLMODE` that sqlx cannot parse falls back to `prefer`, and that
    /// fallback still counts as named, so a remote server is refused rather than given verify-full.
    pub(super) fn from_settings(
        url: &str,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, StoreError> {
        // sqlx has already parsed this URL, so this cannot fail in practice. The error does not
        // echo the URL.
        let parsed = Url::parse(url)
            .map_err(|_| sqlx::Error::Configuration("invalid database URL".into()))?;
        let in_url = parsed
            .query_pairs()
            .any(|(key, _)| key == "sslmode" || key == "ssl-mode");
        Ok(Self {
            sslmode_explicit: in_url || env("PGSSLMODE").is_some(),
        })
    }
}

/// Parses `url` with sqlx and applies the policy. The environment is read by sqlx and by
/// [`Facts::from_settings`].
pub(super) async fn prepare(url: &str) -> Result<PgConnectOptions, StoreError> {
    let options = PgConnectOptions::from_str(url)?;
    let facts = Facts::from_settings(url, |name| std::env::var(name).ok())?;
    secure(options, &facts).await
}

/// Applies the policy to options that sqlx has already parsed. Returns options that are safe to
/// dial, or an error that names the rule without echoing the URL.
pub(super) async fn secure(
    mut options: PgConnectOptions,
    facts: &Facts,
) -> Result<PgConnectOptions, StoreError> {
    match classify(&options).await {
        Destination::Socket => Ok(options),
        Destination::Loopback { pin } => {
            if let Some(ip) = pin {
                options = options.hostaddr(ip);
            }
            Ok(options)
        }
        Destination::Remote => {
            // Without an explicit sslmode, the server gets verify-full, not sqlx's prefer.
            let mode = if facts.sslmode_explicit {
                options.get_ssl_mode()
            } else {
                PgSslMode::VerifyFull
            };
            let mode = match mode {
                PgSslMode::VerifyFull => PgSslMode::VerifyFull,
                PgSslMode::VerifyCa => {
                    tracing::warn!("PostgreSQL sslmode=verify-ca: the server name is not checked");
                    PgSslMode::VerifyCa
                }
                PgSslMode::Require => {
                    tracing::warn!(
                        "PostgreSQL sslmode=require: the server certificate is not verified"
                    );
                    PgSslMode::Require
                }
                PgSslMode::Disable | PgSslMode::Allow | PgSslMode::Prefer => {
                    return Err(StoreError::InsecureConnection(REMOTE_NEEDS_TLS));
                }
            };
            Ok(options.ssl_mode(mode))
        }
    }
}

/// Classifies the destination sqlx will dial. The order matches sqlx: a socket wins over every
/// TCP setting, and `hostaddr` wins over the host name. Every getter used here is sqlx's own
/// decoded value, so percent-encoding and `PGHOST`/`PGHOSTADDR` need no code here.
pub(super) async fn classify(options: &PgConnectOptions) -> Destination {
    if options.get_socket().is_some() || options.get_host().starts_with('/') {
        return Destination::Socket;
    }
    if let Some(ip) = effective_hostaddr(options) {
        return if is_loopback(ip) {
            Destination::Loopback { pin: None }
        } else {
            Destination::Remote
        };
    }
    let host = options.get_host();
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if is_loopback(ip) {
            Destination::Loopback { pin: None }
        } else {
            Destination::Remote
        };
    }
    // A name counts as local only if every address it resolves to is loopback.
    let Ok(resolved) = lookup_host((host, options.get_port())).await else {
        return Destination::Remote;
    };
    let addrs: Vec<IpAddr> = resolved.map(|addr| addr.ip()).collect();
    if addrs.is_empty() || !addrs.iter().all(|ip| is_loopback(*ip)) {
        return Destination::Remote;
    }
    let pin = first_accepting(&addrs, options.get_port())
        .await
        .or(addrs.first().copied());
    Destination::Loopback { pin }
}

/// The `hostaddr` sqlx will dial, from its own effective options: the URL's value, else
/// `PGHOSTADDR`, with an unparseable `PGHOSTADDR` already dropped by sqlx.
///
/// This serializes a copy of the options and reads one parameter from it. The copy gets a fixed
/// username and host, because `to_url_lossy` panics when those cannot form a URL, and the copy
/// keeps the password, so the serialized URL is dropped here and never logged or formatted.
fn effective_hostaddr(options: &PgConnectOptions) -> Option<IpAddr> {
    let probe = options.clone().username("probe").host("localhost");
    let url = probe.to_url_lossy();
    url.query_pairs()
        .find(|(key, _)| key == "hostaddr")
        .and_then(|(_, value)| value.parse().ok())
}

/// The first address, in resolver order, that accepts a TCP connection. Pinning this address keeps
/// IPv4-only and IPv6-only servers working: an unreachable first address is skipped.
async fn first_accepting(addrs: &[IpAddr], port: u16) -> Option<IpAddr> {
    for &ip in addrs {
        let attempt =
            tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(SocketAddr::new(ip, port)))
                .await;
        if matches!(attempt, Ok(Ok(_))) {
            return Some(ip);
        }
    }
    None
}

fn is_loopback(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use sqlx::Connection;
    use sqlx::postgres::{PgConnectOptions, PgConnection, PgSslMode};
    use uuid::Uuid;

    use super::*;

    /// Test addresses from TEST-NET-1 (RFC 5737): never loopback, and the policy never connects
    /// to them, so these tests need no network.
    const REMOTE_IP_URL: &str = "postgres://hatid@192.0.2.10:5432/hatid";

    fn options(url: &str) -> PgConnectOptions {
        PgConnectOptions::from_str(url).expect("valid test URL")
    }

    // ---- destination classification -------------------------------------------------------

    #[tokio::test]
    async fn loopback_ip_literals_are_local() {
        for url in [
            "postgres://u@127.0.0.1:5432/db",
            "postgres://u@[::1]:5432/db",
            "postgres://u@[::ffff:127.0.0.1]:5432/db",
        ] {
            let dest = classify(&options(url)).await;
            assert!(
                matches!(dest, Destination::Loopback { pin: None }),
                "{url} should be loopback, got {dest:?}"
            );
        }
    }

    #[tokio::test]
    async fn private_and_unspecified_addresses_are_remote() {
        for url in [
            "postgres://u@192.168.1.20:5432/db",
            "postgres://u@10.0.0.5:5432/db",
            "postgres://u@0.0.0.0:5432/db",
            "postgres://u@[2001:db8::1]:5432/db",
        ] {
            let dest = classify(&options(url)).await;
            assert!(
                matches!(dest, Destination::Remote),
                "{url} should be remote, got {dest:?}"
            );
        }
    }

    #[tokio::test]
    async fn unix_sockets_are_local_by_directory_or_host_parameter() {
        for url in [
            "postgres://u@%2Fvar%2Frun%2Fpostgresql/db",
            "postgres://u@localhost/db?host=/var/run/postgresql",
        ] {
            let dest = classify(&options(url)).await;
            assert!(
                matches!(dest, Destination::Socket),
                "{url} should be a socket, got {dest:?}"
            );
        }
    }

    #[tokio::test]
    async fn socket_takes_precedence_over_hostaddr() {
        let url = "postgres://u@localhost/db?host=/var/run/postgresql&hostaddr=192.0.2.10";
        let dest = classify(&options(url)).await;
        assert!(matches!(dest, Destination::Socket), "{dest:?}");
    }

    #[tokio::test]
    async fn hostaddr_decides_the_destination_not_the_host_name() {
        // The name is verified by TLS, but the dial goes to the hostaddr.
        let remote = classify(&options("postgres://u@localhost/db?hostaddr=192.0.2.10")).await;
        assert!(matches!(remote, Destination::Remote), "{remote:?}");

        let local = classify(&options(
            "postgres://u@db.example.test/db?hostaddr=127.0.0.1",
        ))
        .await;
        assert!(
            matches!(local, Destination::Loopback { pin: None }),
            "{local:?}"
        );
    }

    #[tokio::test]
    async fn localhost_resolves_to_loopback_and_is_pinned() {
        let dest = classify(&options("postgres://u@localhost:5432/db")).await;
        match dest {
            Destination::Loopback { pin: Some(ip) } => assert!(ip.is_loopback(), "{ip}"),
            other => panic!("localhost should pin a loopback address, got {other:?}"),
        }
    }

    // ---- policy: remote destinations ------------------------------------------------------

    #[tokio::test]
    async fn remote_without_explicit_sslmode_defaults_to_verify_full() {
        let secured = prepare(REMOTE_IP_URL).await.expect("verify-full default");
        assert!(matches!(secured.get_ssl_mode(), PgSslMode::VerifyFull));
    }

    #[tokio::test]
    async fn remote_accepts_verify_full_explicitly() {
        let url = "postgres://hatid@192.0.2.10:5432/hatid?sslmode=verify-full";
        let secured = prepare(url).await.expect("verify-full");
        assert!(matches!(secured.get_ssl_mode(), PgSslMode::VerifyFull));
    }

    #[tokio::test]
    async fn remote_accepts_weaker_modes_only_when_named_explicitly() {
        for (mode, expected) in [
            ("verify-ca", PgSslMode::VerifyCa),
            ("require", PgSslMode::Require),
        ] {
            let url = format!("postgres://hatid@192.0.2.10:5432/hatid?sslmode={mode}");
            let secured = prepare(&url).await.expect(mode);
            assert_eq!(
                std::mem::discriminant(&secured.get_ssl_mode()),
                std::mem::discriminant(&expected),
                "{mode}"
            );
        }
    }

    #[tokio::test]
    async fn remote_refuses_cleartext_capable_modes() {
        for mode in ["disable", "allow", "prefer"] {
            let url = format!("postgres://hatid@192.0.2.10:5432/hatid?sslmode={mode}");
            let err = prepare(&url).await.expect_err(mode);
            assert!(
                matches!(err, StoreError::InsecureConnection(_)),
                "{mode}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn remote_refuses_a_cleartext_mode_set_by_the_environment() {
        let facts = Facts::from_settings(REMOTE_IP_URL, |name| {
            (name == "PGSSLMODE").then(|| "prefer".to_owned())
        })
        .expect("facts");
        let err = secure(options(REMOTE_IP_URL), &facts)
            .await
            .expect_err("PGSSLMODE=prefer is explicit and cleartext-capable");
        assert!(matches!(err, StoreError::InsecureConnection(_)), "{err:?}");
    }

    #[tokio::test]
    async fn remote_refusal_does_not_echo_credentials_or_the_url() {
        // The password is generated per run, so no secret-like literal lives in the source.
        let password = Uuid::new_v4().simple().to_string();
        let url = format!("postgres://hatid:{password}@192.0.2.10:5432/hatid?sslmode=disable");
        let err = prepare(&url).await.expect_err("refused");
        let text = format!("{err} {err:?}");
        assert!(
            !text.contains(&password),
            "the error must not echo the password"
        );
        assert!(
            !text.contains("192.0.2.10"),
            "the error must not echo the host"
        );
        assert!(!text.contains("hatid:"), "the error must not echo the URL");
    }

    #[tokio::test]
    async fn hostaddr_override_to_remote_gets_the_remote_policy() {
        let url = "postgres://hatid@db.example.test/hatid?hostaddr=192.0.2.10&sslmode=prefer";
        let err = prepare(url).await.expect_err("remote dial via hostaddr");
        assert!(matches!(err, StoreError::InsecureConnection(_)), "{err:?}");
    }

    // ---- policy: local destinations are unchanged ----------------------------------------

    #[tokio::test]
    async fn loopback_keeps_the_mode_the_url_asks_for() {
        let secured = prepare("postgres://hatid@127.0.0.1:5432/hatid?sslmode=disable")
            .await
            .expect("loopback disable");
        assert!(matches!(secured.get_ssl_mode(), PgSslMode::Disable));
    }

    #[tokio::test]
    async fn socket_keeps_the_mode_the_url_asks_for() {
        let secured = prepare("postgres://hatid@%2Fvar%2Frun%2Fpostgresql/hatid")
            .await
            .expect("socket");
        assert!(matches!(secured.get_ssl_mode(), PgSslMode::Prefer));
    }

    // ---- aliases and overrides cannot relax the remote policy -----------------------------

    #[tokio::test]
    async fn percent_decoded_host_parameter_selects_the_socket_sqlx_dials() {
        let dest = classify(&options(
            "postgres://u@127.0.0.1/db?host=%2Fvar%2Frun%2Fpostgresql",
        ))
        .await;
        assert!(matches!(dest, Destination::Socket), "{dest:?}");
    }

    #[tokio::test]
    async fn host_parameter_that_points_remote_overrides_a_loopback_url_host() {
        let dest = classify(&options("postgres://u@127.0.0.1/db?host=192.0.2.10")).await;
        assert!(matches!(dest, Destination::Remote), "{dest:?}");
    }

    #[tokio::test]
    async fn ssl_mode_alias_is_policed_like_sslmode() {
        let err = prepare("postgres://hatid@192.0.2.10/hatid?ssl-mode=prefer")
            .await
            .expect_err("ssl-mode is the same setting as sslmode");
        assert!(matches!(err, StoreError::InsecureConnection(_)), "{err:?}");
        let ok = prepare("postgres://hatid@192.0.2.10/hatid?ssl-mode=verify-full")
            .await
            .expect("verify-full alias");
        assert!(matches!(ok.get_ssl_mode(), PgSslMode::VerifyFull));
    }

    #[tokio::test]
    async fn username_that_cannot_form_a_url_does_not_panic_the_policy() {
        // `%5B` is `[`: sqlx accepts it, but a serialized URL cannot hold it unencoded.
        let dest = classify(&options("postgres://a%5Bb@localhost/db")).await;
        assert!(matches!(dest, Destination::Loopback { .. }), "{dest:?}");
    }

    #[tokio::test]
    async fn first_accepting_skips_an_address_with_nothing_listening() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        // ::1 on this port is normally unused, so the probe falls through to 127.0.0.1. If ::1 is
        // not configured at all, the probe also falls through.
        let addrs = [
            IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]),
            IpAddr::from([127, 0, 0, 1]),
        ];
        assert_eq!(
            first_accepting(&addrs, port).await,
            Some(IpAddr::from([127, 0, 0, 1]))
        );
        drop(listener);
    }

    // ---- URL precedence: last value wins, and hostaddr decides the dialled address ---------

    #[tokio::test]
    async fn url_precedence_follows_sqlx_last_value_and_hostaddr_rules() {
        for (url, expected) in [
            // A remote hostaddr overrides a loopback host name.
            (
                "postgres://u@localhost/db?hostaddr=192.0.2.10",
                "Remote VerifyFull",
            ),
            // A loopback hostaddr overrides a remote host name.
            (
                "postgres://u@192.0.2.10/db?hostaddr=127.0.0.1",
                "Loopback Prefer",
            ),
            // Duplicates: the last hostaddr wins.
            (
                "postgres://u@localhost/db?hostaddr=192.0.2.10&hostaddr=127.0.0.1",
                "Loopback Prefer",
            ),
            (
                "postgres://u@localhost/db?hostaddr=127.0.0.1&hostaddr=192.0.2.10",
                "Remote VerifyFull",
            ),
            // Duplicates: the last host wins.
            (
                "postgres://u@localhost/db?host=192.0.2.10&host=127.0.0.1",
                "Loopback Prefer",
            ),
            // Duplicates: the last sslmode wins, and a remote prefer is refused.
            (
                "postgres://u@192.0.2.10/db?sslmode=verify-full&sslmode=prefer",
                "refused",
            ),
            (
                "postgres://u@192.0.2.10/db?sslmode=prefer&sslmode=verify-full",
                "Remote VerifyFull",
            ),
        ] {
            assert_eq!(outcome(url).await, expected, "{url}");
        }
    }

    /// Summarizes the policy's decision for `url` as the destination and sslmode, or `refused`.
    /// The summary never contains the URL.
    async fn outcome(url: &str) -> String {
        match prepare(url).await {
            Err(StoreError::InsecureConnection(_)) => "refused".to_owned(),
            Err(other) => format!("error: {other}"),
            Ok(options) => {
                let name = match classify(&options).await {
                    Destination::Socket => "Socket",
                    Destination::Loopback { .. } => "Loopback",
                    Destination::Remote => "Remote",
                };
                format!("{name} {:?}", options.get_ssl_mode())
            }
        }
    }

    // ---- environment precedence, in child processes with an isolated environment ----------

    const CHILD_MARKER: &str = "HATID_TLS_POLICY_CHILD";
    const CHILD_URL: &str = "HATID_TLS_POLICY_URL";

    /// Runs [`outcome`] in a child process whose environment is exactly `env`. The parent's
    /// environment is cleared, so this test never mutates the shared process environment.
    fn child_outcome(env: &[(&str, &str)], url: &str) -> String {
        let exe = std::env::current_exe().expect("the test binary path");
        let output = std::process::Command::new(exe)
            .env_clear()
            .envs(crate::test_support::child_base_env())
            .env(CHILD_MARKER, "1")
            .env(CHILD_URL, url)
            .envs(env.iter().copied())
            .args([
                "--exact",
                "store::postgres_tls::tests::child_reports_policy_outcome",
                "--nocapture",
                "--test-threads=1",
            ])
            .output()
            .expect("run the policy child");
        assert!(output.status.success(), "the policy child failed");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            // The harness may put its own `test ... ` text on the same line.
            .find_map(|line| {
                line.split_once("POLICY ")
                    .map(|(_, outcome)| outcome.to_owned())
            })
            .expect("the child reported an outcome")
    }

    /// Runs only inside the child started by [`child_outcome`].
    #[tokio::test]
    async fn child_reports_policy_outcome() {
        if std::env::var_os(CHILD_MARKER).is_none() {
            return;
        }
        let url = std::env::var(CHILD_URL).expect("the parent sets the URL");
        println!("POLICY {}", outcome(&url).await);
    }

    #[test]
    fn sqlx_environment_precedence_is_applied_in_child_processes() {
        // (environment, URL, expected outcome)
        type Case = (
            &'static [(&'static str, &'static str)],
            &'static str,
            &'static str,
        );
        let cases: &[Case] = &[
            // PGHOSTADDR is the dialled address when the URL has no hostaddr: remote.
            (
                &[("PGHOSTADDR", "192.0.2.10")],
                "postgres://u@localhost/db",
                "Remote VerifyFull",
            ),
            // An unparseable PGHOSTADDR is dropped, so the loopback host decides.
            (
                &[("PGHOSTADDR", "not-an-ip")],
                "postgres://u@localhost/db",
                "Loopback Prefer",
            ),
            // The URL's hostaddr wins over a remote PGHOSTADDR.
            (
                &[("PGHOSTADDR", "192.0.2.10")],
                "postgres://u@db.example.test/db?hostaddr=127.0.0.1",
                "Loopback Prefer",
            ),
            // PGHOST is the host when the URL has none.
            (
                &[("PGHOST", "192.0.2.10")],
                "postgres:///db",
                "Remote VerifyFull",
            ),
            (
                &[("PGHOST", "/nonexistent-pgsock-dir")],
                "postgres:///db",
                "Socket Prefer",
            ),
            // PGSSLMODE applies when the URL is silent; the URL's sslmode wins over it.
            (
                &[("PGSSLMODE", "verify-full")],
                "postgres://u@192.0.2.10/db",
                "Remote VerifyFull",
            ),
            (
                &[("PGSSLMODE", "require")],
                "postgres://u@192.0.2.10/db?sslmode=verify-full",
                "Remote VerifyFull",
            ),
            (
                &[("PGSSLMODE", "verify-full")],
                "postgres://u@192.0.2.10/db?sslmode=prefer",
                "refused",
            ),
            (
                &[("PGSSLMODE", "prefer")],
                "postgres://u@192.0.2.10/db",
                "refused",
            ),
            // An unparseable PGSSLMODE falls back to prefer, which counts as named: refused.
            (
                &[("PGSSLMODE", "bogus")],
                "postgres://u@192.0.2.10/db",
                "refused",
            ),
        ];
        for (env, url, expected) in cases {
            assert_eq!(child_outcome(env, url), *expected, "env {env:?}, url {url}");
        }
    }

    // ---- real PostgreSQL integration (env-gated, see `just test-pg-tls`) -------------------

    fn env_value(name: &str) -> Option<String> {
        let value = std::env::var(name).ok();
        if value.is_none() {
            eprintln!("skipping TLS integration test: {name} is not set");
        }
        value
    }

    /// Reads whether the session on this connection is encrypted.
    async fn session_uses_tls(conn: &mut PgConnection) -> bool {
        sqlx::query_scalar::<_, bool>("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
            .fetch_one(conn)
            .await
            .expect("pg_stat_ssl row for this session")
    }

    #[tokio::test]
    async fn verify_full_with_trusted_ca_negotiates_tls() {
        let (Some(url), Some(ca)) = (
            env_value("HATID_TEST_POSTGRES_TLS_URL"),
            env_value("HATID_TEST_POSTGRES_TLS_CA"),
        ) else {
            return;
        };
        let options = options(&format!("{url}?sslmode=verify-full")).ssl_root_cert(&ca);
        let mut conn = PgConnection::connect_with(&options)
            .await
            .expect("verified TLS connection");
        assert!(
            session_uses_tls(&mut conn).await,
            "the session must be encrypted"
        );
    }

    #[tokio::test]
    async fn verify_full_refuses_a_hostname_the_certificate_does_not_cover() {
        let (Some(url), Some(ca)) = (
            env_value("HATID_TEST_POSTGRES_TLS_URL"),
            env_value("HATID_TEST_POSTGRES_TLS_CA"),
        ) else {
            return;
        };
        // The dial goes to 127.0.0.1 (hostaddr), but TLS checks the name, which the certificate
        // does not cover.
        let options = options(&format!(
            "{url}?sslmode=verify-full&host=hatid-mismatch.test&hostaddr=127.0.0.1"
        ))
        .ssl_root_cert(&ca);
        let err = PgConnection::connect_with(&options)
            .await
            .expect_err("a name mismatch must fail verify-full");
        assert!(err.to_string().contains("not valid for name"), "{err}");
    }

    #[tokio::test]
    async fn verify_full_refuses_an_untrusted_ca() {
        let (Some(url), Some(wrong_ca)) = (
            env_value("HATID_TEST_POSTGRES_TLS_URL"),
            env_value("HATID_TEST_POSTGRES_TLS_WRONG_CA"),
        ) else {
            return;
        };
        let options = options(&format!("{url}?sslmode=verify-full")).ssl_root_cert(&wrong_ca);
        let err = PgConnection::connect_with(&options)
            .await
            .expect_err("a certificate from an untrusted CA must fail verify-full");
        assert!(
            err.to_string().contains("invalid peer certificate"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn verify_ca_accepts_a_trusted_ca_whatever_the_host_name() {
        let (Some(url), Some(ca)) = (
            env_value("HATID_TEST_POSTGRES_TLS_URL"),
            env_value("HATID_TEST_POSTGRES_TLS_CA"),
        ) else {
            return;
        };
        // verify-ca checks the chain only: the name the certificate does not cover is accepted.
        let options = options(&format!(
            "{url}?sslmode=verify-ca&host=hatid-mismatch.test&hostaddr=127.0.0.1"
        ))
        .ssl_root_cert(&ca);
        let mut conn = PgConnection::connect_with(&options)
            .await
            .expect("verify-ca with a trusted CA must connect");
        assert!(session_uses_tls(&mut conn).await);
    }

    #[tokio::test]
    async fn verify_ca_refuses_an_untrusted_ca() {
        let (Some(url), Some(wrong_ca)) = (
            env_value("HATID_TEST_POSTGRES_TLS_URL"),
            env_value("HATID_TEST_POSTGRES_TLS_WRONG_CA"),
        ) else {
            return;
        };
        let options = options(&format!("{url}?sslmode=verify-ca")).ssl_root_cert(&wrong_ca);
        let err = PgConnection::connect_with(&options)
            .await
            .expect_err("verify-ca must refuse a certificate from an untrusted CA");
        assert!(
            err.to_string().contains("invalid peer certificate"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn verify_full_does_not_fall_back_to_cleartext() {
        let Some(url) = env_value("HATID_TEST_POSTGRES_PLAIN_URL") else {
            return;
        };
        let options = options(&format!("{url}?sslmode=verify-full"));
        let err = PgConnection::connect_with(&options)
            .await
            .expect_err("a server without TLS must be refused");
        assert!(err.to_string().contains("does not support TLS"), "{err}");
    }

    #[tokio::test]
    async fn remote_default_connects_over_verified_tls() {
        let (Some(remote), Some(ca)) = (
            env_value("HATID_TEST_POSTGRES_REMOTE_URL"),
            env_value("HATID_TEST_POSTGRES_TLS_CA"),
        ) else {
            return;
        };
        // REMOTE_URL names a non-loopback address that the server certificate covers. With no
        // sslmode, the policy must choose verify-full, so the handshake succeeds only with the CA.
        let secured = prepare(&remote)
            .await
            .expect("remote default is verify-full");
        let secured = secured.ssl_root_cert(&ca);
        let mut conn = PgConnection::connect_with(&secured)
            .await
            .expect("verified remote TLS");
        assert!(session_uses_tls(&mut conn).await);
    }

    #[tokio::test]
    async fn plain_loopback_server_still_works_through_the_policy() {
        let Some(url) = env_value("HATID_TEST_POSTGRES_PLAIN_URL") else {
            return;
        };
        let secured = prepare(&format!("{url}?sslmode=disable"))
            .await
            .expect("loopback is local");
        let mut conn = PgConnection::connect_with(&secured)
            .await
            .expect("plain loopback connection");
        assert!(!session_uses_tls(&mut conn).await);
    }

    #[tokio::test]
    async fn pg_store_opens_over_the_socket_through_the_policy() {
        let Some(url) = env_value("HATID_TEST_POSTGRES_SOCKET_URL") else {
            return;
        };
        // A schema of its own keeps this run's migrations and rows away from other tests.
        let schema = format!("t_{}", Uuid::new_v4().simple());
        let admin_options = prepare(&url).await.expect("socket is local");
        let mut admin = PgConnection::connect_with(&admin_options)
            .await
            .expect("socket connection");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&mut admin)
            .await
            .expect("create the test schema");

        let store = crate::store::connect(&format!("{url}&options[search_path]={schema}"))
            .await
            .expect("PgStore::open over the socket runs the migrations");
        assert!(store.default_tenant().await.expect("query").is_none());
        store
            .create_tenant("default", "https://issuer.test")
            .await
            .expect("write over the socket");
        assert!(store.default_tenant().await.expect("query").is_some());
    }

    #[tokio::test]
    async fn unix_socket_still_works_through_the_policy() {
        let Some(url) = env_value("HATID_TEST_POSTGRES_SOCKET_URL") else {
            return;
        };
        let secured = prepare(&url).await.expect("socket is local");
        let mut conn = PgConnection::connect_with(&secured)
            .await
            .expect("socket connection");
        assert!(!session_uses_tls(&mut conn).await);
    }
}
