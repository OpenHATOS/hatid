//! Graceful shutdown under SIGTERM, on the real `serve` process.
//!
//! A `POST /token` request is sent with its full `Content-Length`, but only part of its form body.
//! The token IP gate runs before the form is read, so its charge is written to the real SQLite
//! `rate_limits` table first. That row is the proof that the request was admitted and is now
//! waiting for the rest of the body. Then SIGTERM is sent. The listener must stop accepting, the
//! process must keep running until the held request is finished, the held request must receive
//! its complete fixed response, and the process must exit 0.
//!
//! The request is a synthetic one with an unknown random client ID. No token is issued and no
//! secret is sent. The response must not echo the client ID.
//!
//! Unix only: the test sends SIGTERM. Elsewhere the file compiles to nothing.

#![cfg(unix)]

use std::fs;
use std::net::TcpListener as StdListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal, kill_process};
use sqlx::ConnectOptions as _;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const BIN: &str = env!("CARGO_BIN_EXE_hatid-server");
/// The upper bound for every wait. Each wait polls for a state and never sleeps for a fixed time.
const DEADLINE: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(20);
/// The part of the form that is sent before SIGTERM. It is harmless and holds no secret.
const FORM_HEAD: &str = "grant_type=authorization_code&client_id=";

/// A running `serve` process with its output in files. Dropping it stops the process if it still runs.
struct Serving {
    child: Child,
    stderr: PathBuf,
    port: u16,
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .expect("reserve a port")
        .local_addr()
        .expect("reserved address")
        .port()
}

/// Starts `hatid-server serve` on a fresh SQLite file under `dir`. The environment is cleared,
/// so the child reads no HOME, XDG or bus setting from this process.
fn start(dir: &Path) -> Serving {
    let port = free_port();
    let stdout = dir.join("stdout.txt");
    let stderr = dir.join("stderr.txt");
    let child = Command::new(BIN)
        .arg("serve")
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HATID_DATA_DIR", dir)
        .env(
            "HATID_DATABASE_URL",
            format!("sqlite://{}/hatid.db?mode=rwc", dir.display()),
        )
        .env("HATID_LISTEN", format!("127.0.0.1:{port}"))
        .env("HATID_ISSUER", format!("http://localhost:{port}"))
        .stdin(Stdio::null())
        .stdout(fs::File::create(&stdout).expect("stdout file"))
        .stderr(fs::File::create(&stderr).expect("stderr file"))
        .spawn()
        .expect("start hatid-server");
    Serving {
        child,
        stderr,
        port,
    }
}

/// Polls `/readyz` until the server answers 200. The process must stay alive while it does.
async fn wait_ready(server: &mut Serving) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("http client");
    let url = format!("http://127.0.0.1:{}/readyz", server.port);
    let started = Instant::now();
    loop {
        if let Ok(response) = client.get(&url).send().await
            && response.status() == reqwest::StatusCode::OK
        {
            return;
        }
        assert!(
            server.child.try_wait().expect("poll the child").is_none(),
            "the server exited before it was ready"
        );
        assert!(
            started.elapsed() < DEADLINE,
            "the server never became ready"
        );
        tokio::time::sleep(POLL).await;
    }
}

/// Opens a `POST /token` request whose `Content-Length` covers the whole form, and sends only
/// `FORM_HEAD`. The client ID tail is sent later, by `finish_held_request`.
async fn open_held_request(port: u16, client_id: &str) -> TcpStream {
    let body_len = FORM_HEAD.len() + client_id.len();
    let head = format!(
        "POST /token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         Content-Length: {body_len}\r\nConnection: close\r\n\r\n{FORM_HEAD}"
    );
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect to the server");
    stream
        .write_all(head.as_bytes())
        .await
        .expect("send the partial request");
    stream
}

/// Waits until the SQLite `rate_limits` table has a `token-ip` charge. The charge is written by
/// the token gate, which runs before the form is read. The database is opened read-only, and
/// its rows are read with no write.
async fn wait_for_admission(db: &Path) {
    let options = SqliteConnectOptions::new().filename(db).read_only(true);
    let started = Instant::now();
    loop {
        if let Ok(mut conn) = options.connect().await
            && let Ok(counts) = query_token_ip_counts(&mut conn).await
            && counts.iter().any(|count| *count >= 1)
        {
            return;
        }
        assert!(
            started.elapsed() < DEADLINE,
            "the held request was never admitted: no token-ip charge was written"
        );
        tokio::time::sleep(POLL).await;
    }
}

async fn query_token_ip_counts(conn: &mut SqliteConnection) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT count FROM rate_limits WHERE scope = 'token-ip'")
        .fetch_all(conn)
        .await
}

/// Polls until a new connection to `port` is refused. Accepting stops when shutdown begins.
async fn wait_until_refused(port: u16) {
    let started = Instant::now();
    loop {
        match TcpStream::connect(("127.0.0.1", port)).await {
            Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => return,
            // Still accepting. The probe connection is dropped at once and nothing is sent on it.
            Ok(probe) => drop(probe),
            Err(_) => {}
        }
        assert!(
            started.elapsed() < DEADLINE,
            "the listener kept accepting new connections after SIGTERM"
        );
        tokio::time::sleep(POLL).await;
    }
}

/// Waits for the process to exit, and returns its status. Polling only: nothing blocks the runtime.
async fn wait_for_exit(child: &mut Child) -> ExitStatus {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("poll the child") {
            return status;
        }
        assert!(
            started.elapsed() < DEADLINE,
            "the server did not exit after the held request finished"
        );
        tokio::time::sleep(POLL).await;
    }
}

#[tokio::test]
async fn sigterm_drains_an_admitted_request_and_then_exits_cleanly() {
    let dir = tempfile::tempdir().expect("data directory");
    let mut server = start(dir.path());
    wait_ready(&mut server).await;

    // A random client ID, unknown to the store, so the response is a fixed refusal with no token.
    let client_id = format!("drain-{}", uuid::Uuid::new_v4().simple());
    let mut held = open_held_request(server.port, &client_id).await;

    // Precondition: the request was admitted (the gate charged it) and no response exists yet.
    wait_for_admission(&dir.path().join("hatid.db")).await;
    let mut early = [0_u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(200), held.read(&mut early))
            .await
            .is_err(),
        "the held request was answered before its body was complete"
    );

    // SIGTERM. The process must keep running and stop accepting, while the held request waits.
    let pid = Pid::from_child(&server.child);
    kill_process(pid, Signal::TERM).expect("send SIGTERM to the server");
    wait_until_refused(server.port).await;
    assert!(
        server.child.try_wait().expect("poll the child").is_none(),
        "the server exited while a request was still in flight"
    );

    // The rest of the body arrives. The held request must complete with its fixed refusal.
    held.write_all(client_id.as_bytes())
        .await
        .expect("send the rest of the body");
    let mut reply = Vec::new();
    tokio::time::timeout(DEADLINE, held.read_to_end(&mut reply))
        .await
        .expect("the held request did not finish")
        .expect("read the held response");
    let text = String::from_utf8_lossy(&reply);
    assert!(
        text.starts_with("HTTP/1.1 401 "),
        "the held request did not get the expected status"
    );
    assert!(
        text.contains("invalid_client"),
        "the held response is not the expected OAuth error"
    );
    assert!(
        !text.contains(&client_id),
        "the response echoed the client ID"
    );

    // The process exits 0 after the drain, and logs both the stop and the completed shutdown.
    let status = wait_for_exit(&mut server.child).await;
    assert!(status.success(), "the server exited with {status}");
    let logs = fs::read_to_string(&server.stderr).unwrap_or_default();
    assert!(
        logs.contains("shutdown signal received"),
        "the stop signal was not logged"
    );
    assert!(
        logs.contains("HTTP server stopped"),
        "the server did not log that it stopped"
    );
}
