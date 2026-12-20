//! Forward proxies from the environment: loopback requests bypass them, remote HTTPS still uses them.
//!
//! Each scenario runs in a child process whose environment is set here, so the test runner's own
//! environment is never mutated. The parent runs a fake forward proxy that records the first line
//! of every connection it accepts and then closes it. A proxied request therefore shows up in
//! `seen`, and the child fails, so the loopback case proves the request never reached the proxy.

use std::io::{BufRead, BufReader};
use std::net::{Shutdown, TcpListener as StdListener};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use url::Url;

use super::{AdminClient, TokenSet, refresh};

/// Names the scenario a child process runs. Its absence means this is the parent.
const MODE_ENV: &str = "HATID_PROXY_TEST_MODE";

/// This test's name, as the child test binary must be asked to run it.
const TEST_NAME: &str = "client::proxy_tests::proxy_environment_is_scoped_by_destination";

/// Every proxy variable the child must not inherit, in either case.
const PROXY_VARIABLES: [&str; 8] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
];

#[test]
fn proxy_environment_is_scoped_by_destination() {
    if let Ok(mode) = std::env::var(MODE_ENV) {
        run_child(&mode);
        return;
    }

    // Loopback requests must not reach the proxy, and the calls must still succeed directly.
    let (proxy, seen) = recording_proxy();
    let (passed, output) = run_child_process("loopback", &proxy);
    assert!(passed, "the loopback calls failed:\n{output}");
    let seen = seen.lock().expect("the proxy log").clone();
    assert!(
        seen.is_empty(),
        "loopback requests reached the forward proxy: {seen:?}"
    );

    // Remote HTTPS must still tunnel through the proxy, so the proxy sees the CONNECT.
    let (proxy, seen) = recording_proxy();
    let (passed, output) = run_child_process("remote", &proxy);
    assert!(
        passed,
        "the remote call did not go through the proxy:\n{output}"
    );
    let seen = seen.lock().expect("the proxy log").clone();
    assert_eq!(
        seen,
        ["CONNECT id.example.test:443 HTTP/1.1".to_owned()],
        "remote HTTPS must keep using the configured proxy"
    );
}

/// Runs one scenario in this process, which is a child started by `run_child_process`.
fn run_child(mode: &str) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime for the child");
    runtime.block_on(async {
        match mode {
            "loopback" => loopback_child().await,
            "remote" => remote_child().await,
            other => panic!("unknown proxy test mode {other:?}"),
        }
    });
}

/// Admin and token calls to a loopback server succeed while a proxy is configured.
async fn loopback_child() {
    let base = fake_server().await;
    let users = AdminClient::new(base.clone(), "token".to_owned())
        .list_users()
        .await
        .expect("the admin call reaches the loopback server directly");
    assert!(users.is_empty(), "{users:?}");

    let ts = TokenSet {
        access_token: "old".to_owned(),
        refresh_token: Some("rt".to_owned()),
        id_token: None,
        expires_at: OffsetDateTime::now_utc(),
        scope: "openid".to_owned(),
    };
    let renewed = refresh(&base, "hatid-cli", &ts)
        .await
        .expect("discovery and the token call reach the loopback server directly");
    assert_eq!(renewed.access_token, "renewed");
}

/// A remote HTTPS call is sent through the proxy, which refuses the tunnel, so the call fails.
async fn remote_child() {
    let remote = Url::parse("https://id.example.test").expect("a valid URL");
    let result = AdminClient::new(remote, "token".to_owned())
        .list_users()
        .await;
    let Err(error) = result else {
        panic!("the proxy refuses the tunnel, so the remote call must fail");
    };
    eprintln!("remote call failed as expected: {error}");
}

/// Runs this test again as a child process, with the proxy variables set to `proxy` for the
/// scenario `mode`. Returns whether the child passed, and its output for a failure message.
fn run_child_process(mode: &str, proxy: &Url) -> (bool, String) {
    let mut command = Command::new(std::env::current_exe().expect("the test binary"));
    command.args(["--exact", TEST_NAME, "--test-threads=1", "--nocapture"]);
    for name in PROXY_VARIABLES {
        command.env_remove(name);
    }
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
        command.env(name, proxy.as_str());
    }
    command.env(MODE_ENV, mode);
    let output = command.output().expect("the child test process runs");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // A child that matched no test also exits successfully, so the pass line must be there too.
    let passed = output.status.success() && text.contains("1 passed");
    (passed, text)
}

/// A fake forward proxy on loopback. Each connection's first line is recorded, and the connection
/// is closed without an answer. The proxy's URL and the log of first lines are returned.
fn recording_proxy() -> (Url, Arc<Mutex<Vec<String>>>) {
    let listener = StdListener::bind("127.0.0.1:0").expect("bind the fake proxy");
    let port = listener.local_addr().expect("the proxy address").port();
    let url = Url::parse(&format!("http://127.0.0.1:{port}")).expect("a proxy URL");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut line = String::new();
            let _ = BufReader::new(&stream).read_line(&mut line);
            log.lock()
                .expect("the proxy log")
                .push(line.trim_end().to_owned());
            let _ = stream.shutdown(Shutdown::Both);
        }
    });
    (url, seen)
}

/// A loopback server that answers discovery, the token endpoint and the user list, and 404s any
/// other request. Returns its base URL, which is also its issuer.
async fn fake_server() -> Url {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the fake server");
    let base = format!(
        "http://127.0.0.1:{}",
        listener.local_addr().expect("the server address").port()
    );
    let issuer = base.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(answer(stream, issuer.clone()));
        }
    });
    Url::parse(&base).expect("a server URL")
}

/// Answers one request, then closes the connection.
async fn answer(mut stream: TcpStream, issuer: String) {
    let request_line = read_request_line(&mut stream).await;
    let (status, body) = match request_line.as_str() {
        "GET /.well-known/openid-configuration HTTP/1.1" => (
            "200 OK",
            json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "userinfo_endpoint": format!("{issuer}/userinfo"),
                "jwks_uri": format!("{issuer}/jwks"),
                "scopes_supported": ["openid"],
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "id_token_signing_alg_values_supported": ["EdDSA"],
                "token_endpoint_auth_methods_supported": ["none"],
                "subject_types_supported": ["public"],
            })
            .to_string(),
        ),
        "POST /token HTTP/1.1" => (
            "200 OK",
            json!({
                "access_token": "renewed",
                "token_type": "Bearer",
                "expires_in": 600,
                "refresh_token": "rotated",
                "scope": "openid",
            })
            .to_string(),
        ),
        "GET /api/v1/users HTTP/1.1" => ("200 OK", "[]".to_owned()),
        _ => ("404 Not Found", "{}".to_owned()),
    };
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Reads the request head and its body, and returns the head's first line. The body is read so
/// that closing the connection after the answer cannot reset the client's request mid-send.
async fn read_request_line(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 1024];
    let head_end = loop {
        if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break end + 4;
        }
        let read = stream.read(&mut chunk).await.expect("read the request");
        if read == 0 {
            break bytes.len();
        }
        bytes.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&bytes[..head_end]).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while bytes.len() < head_end + length {
        let read = stream.read(&mut chunk).await.expect("read the body");
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
    head.lines().next().unwrap_or_default().to_owned()
}
