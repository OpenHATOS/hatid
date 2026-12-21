//! `hatid-server healthcheck` probes the readiness endpoint of the server that is actually
//! listening. These tests run the real binary against a real listener: a `TestServer` on each
//! backend, or a raw socket that misbehaves in one specific way. The probe must exit 0 only for a
//! direct HTTP 200, must not echo what it received, and must touch no data.

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

const BIN: &str = env!("CARGO_BIN_EXE_hatid-server");

struct ProbeRun {
    code: Option<i32>,
    stdout: String,
    stderr: String,
    elapsed: Duration,
    data_dir_entries: usize,
}

impl ProbeRun {
    fn succeeded(&self) -> bool {
        self.code == Some(0)
    }

    fn failed_cleanly(&self) -> bool {
        self.code.is_some_and(|code| code != 0)
    }
}

/// Runs `hatid-server healthcheck` with exactly the given environment and a fresh data directory,
/// and reports what it printed and how long it took. The child runs on a blocking thread, so the
/// test runtime can still serve the listener it probes.
async fn run_probe(listen: &str, extra_env: &[(&'static str, String)]) -> ProbeRun {
    let listen = listen.to_owned();
    let extra_env = extra_env.to_vec();
    tokio::task::spawn_blocking(move || {
        let data_dir = tempfile::tempdir().expect("create a data directory");
        let mut cmd = Command::new(BIN);
        cmd.arg("healthcheck")
            .env_clear()
            .envs(child_base_env())
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HATID_DATA_DIR", data_dir.path())
            .env("HATID_LISTEN", listen);
        for (name, value) in &extra_env {
            cmd.env(name, value);
        }
        let started = Instant::now();
        let output = cmd.output().expect("run the probe");
        let elapsed = started.elapsed();
        ProbeRun {
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            elapsed,
            data_dir_entries: count_entries(data_dir.path()),
        }
    })
    .await
    .expect("probe task")
}

fn count_entries(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, Iterator::count)
}

fn port_of(server: &TestServer) -> u16 {
    server.base.port().expect("the test server has a port")
}

/// Binds a raw listener on loopback. Each accepted connection is handed to `handle`, which owns the
/// socket, and the accept count is returned with the address.
async fn raw_listener<F, Fut>(handle: F) -> (SocketAddr, Arc<AtomicUsize>)
where
    F: Fn(tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a raw listener");
    let addr = listener.local_addr().expect("raw listener address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    let handle = Arc::new(handle);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn((handle)(stream));
        }
    });
    (addr, accepted)
}

/// Reads and discards the request head, so the client sees a complete exchange.
async fn drain_head(stream: &mut tokio::net::TcpStream) {
    let mut buf = [0_u8; 1024];
    let mut seen = Vec::new();
    while !seen.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(read) => seen.extend_from_slice(&buf[..read]),
        }
    }
}

async fn probe_succeeds_against_a_ready_server(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let run = run_probe(&format!("127.0.0.1:{}", port_of(&server)), &[]).await;
    assert!(run.succeeded(), "the probe did not exit 0");
    assert!(run.stdout.is_empty(), "the probe wrote to stdout");
    assert!(run.stderr.is_empty(), "the probe wrote to stderr");
    assert_eq!(run.data_dir_entries, 0, "the probe must create nothing");
}

async fn probe_fails_quietly_when_the_database_is_closed(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    server.close_database_for_tests().await;
    let run = run_probe(&format!("127.0.0.1:{}", port_of(&server)), &[]).await;
    assert!(run.failed_cleanly(), "the probe did not fail cleanly");
    // The response body and the database are never printed.
    for text in [&run.stdout, &run.stderr] {
        assert!(
            !text.contains("not ready"),
            "the probe output contained the response body"
        );
    }
}

async fn check_probe_fails_when_nothing_listens() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("reserve a port")
        .local_addr()
        .expect("reserved address");
    let run = run_probe(&closed.to_string(), &[]).await;
    assert!(run.failed_cleanly(), "the probe did not fail cleanly");
}

async fn check_probe_does_not_follow_a_redirect() {
    // The redirect target is a live listener that answers 200 and counts its connections. If the
    // probe followed the redirect, it would connect here, succeed, and exit 0.
    let (target, followed) = raw_listener(|mut stream| async move {
        drain_head(&mut stream).await;
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
    })
    .await;
    let location = format!("http://{target}/readyz");
    let (addr, accepted) = raw_listener(move |mut stream| {
        let location = location.clone();
        async move {
            drain_head(&mut stream).await;
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(response.as_bytes()).await;
        }
    })
    .await;
    let run = run_probe(&addr.to_string(), &[]).await;
    assert!(
        run.failed_cleanly(),
        "a redirect was not treated as a failure"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "exactly one request to the redirecting listener"
    );
    assert_eq!(
        followed.load(Ordering::SeqCst),
        0,
        "the redirect target was contacted"
    );
}

async fn check_probe_ignores_proxy_environment() {
    let Some(server) = start_or_skip(Backend::Sqlite).await else {
        return;
    };
    // A proxy that answers every request with 502. If the probe used it, the probe would fail.
    let (proxy, proxied) = raw_listener(|mut stream| async move {
        drain_head(&mut stream).await;
        let _ = stream
            .write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
    })
    .await;
    let proxy_url = format!("http://{proxy}");
    let run = run_probe(
        &format!("127.0.0.1:{}", port_of(&server)),
        &[
            ("HTTP_PROXY", proxy_url.clone()),
            ("http_proxy", proxy_url.clone()),
            ("ALL_PROXY", proxy_url),
        ],
    )
    .await;
    assert!(run.succeeded(), "the probe did not exit 0");
    assert_eq!(
        proxied.load(Ordering::SeqCst),
        0,
        "the proxy must not be used"
    );
}

async fn check_probe_treats_an_unspecified_bind_as_loopback() {
    let Some(server) = start_or_skip(Backend::Sqlite).await else {
        return;
    };
    let run = run_probe(&format!("0.0.0.0:{}", port_of(&server)), &[]).await;
    assert!(run.succeeded(), "the probe did not exit 0");
}

async fn check_probe_times_out_on_a_silent_server() {
    let (addr, _accepted) = raw_listener(|mut stream| async move {
        drain_head(&mut stream).await;
        // Never answer. Hold the socket open past the probe's own deadline.
        tokio::time::sleep(Duration::from_secs(60)).await;
    })
    .await;
    let run = run_probe(&addr.to_string(), &[]).await;
    assert!(run.failed_cleanly(), "the probe did not fail cleanly");
    assert!(
        run.elapsed < Duration::from_secs(20),
        "the probe outlived its deadline"
    );
}

async fn check_probe_refuses_a_bad_listen_address() {
    const RAW: &str = "bad-listen-marker";
    let run = run_probe(RAW, &[]).await;
    assert!(run.failed_cleanly(), "the probe did not fail cleanly");
    // The fixed line only: the rejected setting is never printed.
    assert!(
        run.stderr.contains("readiness probe failed"),
        "the fixed probe line is missing"
    );
    assert!(
        !run.stderr.contains(RAW),
        "the probe echoed the rejected setting"
    );
    assert!(
        !run.stdout.contains(RAW),
        "the probe echoed the rejected setting"
    );
    assert_eq!(
        run.data_dir_entries, 0,
        "a bad configuration creates nothing"
    );
}

macro_rules! on_both_backends {
    ($($case:ident),+ $(,)?) => {
        mod sqlite {
            use super::*;
            $(
                #[tokio::test]
                async fn $case() {
                    super::$case(Backend::Sqlite).await;
                }
            )+
        }

        mod postgres {
            use super::*;
            $(
                #[tokio::test]
                async fn $case() {
                    super::$case(Backend::Postgres).await;
                }
            )+
        }
    };
}

on_both_backends!(
    probe_succeeds_against_a_ready_server,
    probe_fails_quietly_when_the_database_is_closed,
);

#[tokio::test]
async fn probe_fails_when_nothing_listens() {
    check_probe_fails_when_nothing_listens().await;
}

#[tokio::test]
async fn probe_does_not_follow_a_redirect() {
    check_probe_does_not_follow_a_redirect().await;
}

#[tokio::test]
async fn probe_ignores_proxy_environment() {
    check_probe_ignores_proxy_environment().await;
}

#[tokio::test]
async fn probe_treats_an_unspecified_bind_as_loopback() {
    check_probe_treats_an_unspecified_bind_as_loopback().await;
}

#[tokio::test]
async fn probe_times_out_on_a_silent_server() {
    check_probe_times_out_on_a_silent_server().await;
}

#[tokio::test]
async fn probe_refuses_a_bad_listen_address() {
    check_probe_refuses_a_bad_listen_address().await;
}
