//! The commands, one module each, and the sign-in that every server command starts from.

pub mod login;
pub mod logout;
pub mod user;
pub mod whoami;

use hatid::CLI_CLIENT_ID;
use hatid::client::{AdminClient, ClientError, TokenSet, refresh};
use serde::Serialize;
use url::Url;

use crate::lock::StateLock;
use crate::{Context, Failure, binding, profile};

/// A client for the profile's server, with a usable access token.
///
/// Fails with [`Failure::NotSignedIn`] when the profile has no stored sign-in or no server. The
/// stored token must have been issued by the configured server, or nothing is sent. When the
/// access token expires within a minute, it is refreshed and the successor is stored.
pub async fn admin_client(ctx: &Context) -> Result<AdminClient, Failure> {
    let (server, current) = current_sign_in(ctx).await?;
    Ok(AdminClient::new(server, current.access_token))
}

/// The configured server and a sign-in that is fresh enough to use, decided under the state lock.
///
/// Refresh tokens rotate, so two processes that refresh the same token at once make the second a
/// replay, and the server revokes the whole family, including the successor the first one stored.
/// So the lock is taken once, the sign-in is loaded once under it, and any refresh runs while the
/// lock is still held. The lock is therefore held across the refresh request, which is bounded by
/// the HTTP timeout. Login and logout take the same lock, so nothing can replace the sign-in between
/// the load and the store. The lock is released when this returns.
async fn current_sign_in(ctx: &Context) -> Result<(Url, TokenSet), Failure> {
    let _lock = StateLock::acquire(&ctx.hatid_dir)?;
    let (server, snapshot) = load_sign_in(ctx)?;
    if !snapshot.needs_refresh() {
        return Ok((server, snapshot));
    }
    let refreshed = refresh(&server, CLI_CLIENT_ID, &snapshot).await;
    let renewed = store_refreshed_locked(ctx, &snapshot, refreshed, &server)?;
    Ok((server, renewed))
}

/// The configured server and the stored sign-in. The caller must hold the state lock. The server URL
/// must be usable, and the stored token must belong to the server, before anything else happens with it.
fn load_sign_in(ctx: &Context) -> Result<(Url, TokenSet), Failure> {
    let config = profile::load(&ctx.config_file)?;
    let stored = ctx.store.load(&ctx.profile)?;
    let server = profile::server_for(&config, &ctx.profile)
        .cloned()
        .ok_or(Failure::NotSignedIn)?;
    let tokens = stored.ok_or(Failure::NotSignedIn)?;
    binding::check_usable(&server)?;
    binding::require_issued_by(&tokens.access_token, &server)?;
    Ok((server, tokens))
}

/// Decides what a refresh leaves behind, after the request has finished. The lock is taken here,
/// after the HTTP call, and is released when this returns.
///
/// - Nothing is stored any more (a logout won): any successor is discarded, and the result is
///   not signed in, whether the refresh succeeded or failed.
/// - The stored sign-in is still the snapshot: a successful refresh is checked and saved; a failed
///   refresh is reported and nothing is saved.
/// - Anything else changed the stored sign-in: nothing is saved and nothing is used, so the command
///   never runs as a different account than the one it refreshed.
#[cfg(test)]
fn store_refreshed(
    ctx: &Context,
    snapshot: &TokenSet,
    refreshed: Result<TokenSet, ClientError>,
    server: &Url,
) -> Result<TokenSet, Failure> {
    let _lock = StateLock::acquire(&ctx.hatid_dir)?;
    store_refreshed_locked(ctx, snapshot, refreshed, server)
}

/// [`store_refreshed`] for a caller that already holds the state lock.
fn store_refreshed_locked(
    ctx: &Context,
    snapshot: &TokenSet,
    refreshed: Result<TokenSet, ClientError>,
    server: &Url,
) -> Result<TokenSet, Failure> {
    let Some(current) = ctx.store.load(&ctx.profile)? else {
        return Err(Failure::NotSignedIn);
    };
    if current != *snapshot {
        return Err(Failure::Error(
            "the stored sign-in changed during the refresh; run the command again".to_owned(),
        ));
    }
    let renewed = refreshed?;
    binding::require_issued_by(&renewed.access_token, server)?;
    ctx.store.save(&ctx.profile, &renewed)?;
    Ok(renewed)
}

/// Prints `value` as pretty JSON on stdout.
pub fn print_json<T: Serialize>(value: &T) -> Result<(), Failure> {
    let text =
        serde_json::to_string_pretty(value).map_err(|err| Failure::Error(err.to_string()))?;
    println!("{text}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier, Mutex};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hatid::client::FileStore;
    use time::OffsetDateTime;

    use super::*;

    const SERVER: &str = "http://localhost:8080/";

    fn server() -> Url {
        Url::parse(SERVER).expect("a valid URL in the test")
    }

    /// A token whose payload names `issuer`. The signature is not checked by the client.
    fn token(issuer: &str, marker: &str) -> String {
        let payload = serde_json::json!({"iss": issuer, "sub": marker});
        format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#),
            URL_SAFE_NO_PAD.encode(payload.to_string())
        )
    }

    fn sign_in(access: String) -> TokenSet {
        TokenSet {
            access_token: access,
            refresh_token: Some("refresh".to_owned()),
            id_token: None,
            expires_at: OffsetDateTime::now_utc(),
            scope: "openid".to_owned(),
        }
    }

    fn context(hatid_dir: &Path) -> Context {
        Context {
            profile: "default".to_owned(),
            json: false,
            hatid_dir: hatid_dir.to_owned(),
            config_file: hatid_dir.join("config.toml"),
            env_file: false,
            open: |_, dir| Box::new(FileStore::new(dir.join("tokens"))),
            probe: || false,
            store: Box::new(FileStore::new(hatid_dir.join("tokens"))),
        }
    }

    fn refresh_failure() -> ClientError {
        ClientError::OAuth {
            error: "invalid_grant".to_owned(),
            description: None,
        }
    }

    #[test]
    fn a_logout_during_a_failed_refresh_is_not_signed_in() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let ctx = context(&root.path().join("hatid"));
        let snapshot = sign_in(token(SERVER.trim_end_matches('/'), "old"));

        // The stored sign-in is gone: logout ran while the refresh was in flight.
        let result = store_refreshed(&ctx, &snapshot, Err(refresh_failure()), &server());

        assert!(matches!(result, Err(Failure::NotSignedIn)), "{result:?}");
        assert!(ctx.store.load("default").expect("read the store").is_none());
    }

    #[test]
    fn a_logout_during_a_successful_refresh_discards_the_successor() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let ctx = context(&root.path().join("hatid"));
        let snapshot = sign_in(token(SERVER.trim_end_matches('/'), "old"));
        let renewed = sign_in(token(SERVER.trim_end_matches('/'), "new"));

        let result = store_refreshed(&ctx, &snapshot, Ok(renewed), &server());

        assert!(matches!(result, Err(Failure::NotSignedIn)), "{result:?}");
        assert!(ctx.store.load("default").expect("read the store").is_none());
    }

    #[test]
    fn a_failed_refresh_with_the_sign_in_still_stored_keeps_the_snapshot() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let ctx = context(&root.path().join("hatid"));
        let snapshot = sign_in(token(SERVER.trim_end_matches('/'), "old"));
        ctx.store
            .save("default", &snapshot)
            .expect("store the snapshot");

        let result = store_refreshed(&ctx, &snapshot, Err(refresh_failure()), &server());

        assert!(
            matches!(result, Err(Failure::Error(_))),
            "the refresh error is reported: {result:?}"
        );
        assert_eq!(
            ctx.store.load("default").expect("read the store"),
            Some(snapshot),
            "nothing is replaced by a failed refresh"
        );
    }

    #[test]
    fn a_successful_refresh_with_the_sign_in_still_stored_saves_the_successor() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let ctx = context(&root.path().join("hatid"));
        let snapshot = sign_in(token(SERVER.trim_end_matches('/'), "old"));
        let renewed = sign_in(token(SERVER.trim_end_matches('/'), "new"));
        ctx.store
            .save("default", &snapshot)
            .expect("store the snapshot");

        let result = store_refreshed(&ctx, &snapshot, Ok(renewed.clone()), &server());

        assert_eq!(result.expect("the successor is used"), renewed);
        assert_eq!(
            ctx.store.load("default").expect("read the store"),
            Some(renewed)
        );
    }

    /// Another process has already refreshed the sign-in, and its fresh successor is stored. The
    /// refresh that holds the lock must use that successor and send no request. A request with the
    /// old token would be a replay, and the server would revoke the whole family.
    #[test]
    fn an_expiring_sign_in_already_renewed_by_another_process_is_used_without_refreshing() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let ctx = context(&root.path().join("hatid"));
        profile::save_profile(
            &ctx.config_file,
            "default",
            &server(),
            profile::StoreKind::File,
        )
        .expect("configure the profile");
        let issuer = SERVER.trim_end_matches('/');
        let renewed = TokenSet {
            access_token: token(issuer, "new"),
            refresh_token: Some("next".to_owned()),
            id_token: None,
            expires_at: OffsetDateTime::now_utc() + time::Duration::hours(1),
            scope: "openid".to_owned(),
        };
        ctx.store
            .save("default", &renewed)
            .expect("store the successor");

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let (_, current) = runtime
            .block_on(current_sign_in(&ctx))
            .expect("the stored successor is used");
        assert_eq!(current, renewed);
    }

    /// A fake identity provider on a loopback port, for refreshes that really send requests.
    ///
    /// Its token endpoint accepts the refresh token `r0` once, as the real server does with a
    /// rotated token, so a second use of `r0` is a replay and gets `invalid_grant`. Each token
    /// request waits before it answers, so two refreshes overlap if nothing serializes them. Every
    /// request line is recorded.
    struct FakeIdp {
        issuer: String,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for FakeIdp {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    fn start_idp() -> FakeIdp {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        listener
            .set_nonblocking(true)
            .expect("a non-blocking listener");
        let port = listener.local_addr().expect("the local address").port();
        let issuer = format!("http://127.0.0.1:{port}");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (log, halt, base) = (requests.clone(), stop.clone(), issuer.clone());
        let worker = std::thread::spawn(move || {
            let mut spent = false;
            while !halt.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        serve(stream, &base, &log, &mut spent);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        FakeIdp {
            issuer,
            requests,
            stop,
            worker: Some(worker),
        }
    }

    fn serve(mut stream: TcpStream, issuer: &str, log: &Mutex<Vec<String>>, spent: &mut bool) {
        if stream.set_nonblocking(false).is_err() {
            return;
        }
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let Some((line, body)) = read_request(&mut stream) else {
            return;
        };
        log.lock().expect("the request log").push(line.clone());
        let (status, reply) = if line.starts_with("GET /.well-known/openid-configuration ") {
            ("200 OK", discovery(issuer))
        } else if line.starts_with("POST /token ") {
            std::thread::sleep(std::time::Duration::from_millis(300));
            let presented = body.split('&').any(|pair| pair == "refresh_token=r0");
            if presented && !*spent {
                *spent = true;
                (
                    "200 OK",
                    serde_json::json!({
                        "access_token": token(issuer, "new"),
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "refresh_token": "r1",
                        "scope": "openid offline_access"
                    })
                    .to_string(),
                )
            } else {
                ("400 Bad Request", r#"{"error":"invalid_grant"}"#.to_owned())
            }
        } else {
            ("404 Not Found", "{}".to_owned())
        };
        let _ = write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len()
        );
    }

    fn discovery(issuer: &str) -> String {
        serde_json::json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "userinfo_endpoint": format!("{issuer}/userinfo"),
            "jwks_uri": format!("{issuer}/jwks"),
            "scopes_supported": ["openid", "offline_access"],
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "subject_types_supported": ["public"]
        })
        .to_string()
    }

    /// The request line and the body of one HTTP/1.1 request, or `None` when it ends early.
    fn read_request(stream: &mut TcpStream) -> Option<(String, String)> {
        let mut data = Vec::new();
        let mut chunk = [0_u8; 1024];
        loop {
            if let Some(end) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&data[..end]).into_owned();
                let length = head
                    .lines()
                    .skip(1)
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                if data.len() >= end + 4 + length {
                    let line = head.lines().next().unwrap_or_default().to_owned();
                    let body =
                        String::from_utf8_lossy(&data[end + 4..end + 4 + length]).into_owned();
                    return Some((line, body));
                }
            }
            let read = stream.read(&mut chunk).ok()?;
            if read == 0 {
                return None;
            }
            data.extend_from_slice(&chunk[..read]);
        }
    }

    /// Two processes refresh the same expiring sign-in at the same moment. Exactly one refresh request
    /// is sent, and both processes end up with the successor it returned.
    #[test]
    fn overlapping_refreshes_send_one_request_and_both_use_the_successor() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let idp = start_idp();
        let issuer = idp.issuer.clone();
        let renewed_access = token(&issuer, "new");
        let hatid_dir = root.path().join("hatid");
        let setup = context(&hatid_dir);
        let server_url = Url::parse(&format!("{issuer}/")).expect("a valid URL");
        profile::save_profile(
            &setup.config_file,
            "default",
            &server_url,
            profile::StoreKind::File,
        )
        .expect("configure the profile");
        let stale = TokenSet {
            access_token: token(&issuer, "old"),
            refresh_token: Some("r0".to_owned()),
            id_token: None,
            expires_at: OffsetDateTime::now_utc() + time::Duration::seconds(10),
            scope: "openid offline_access".to_owned(),
        };
        setup
            .store
            .save("default", &stale)
            .expect("store the sign-in");

        let barrier = Arc::new(Barrier::new(2));
        let processes: Vec<_> = (0..2)
            .map(|_| {
                let (dir, barrier) = (hatid_dir.clone(), barrier.clone());
                std::thread::spawn(move || {
                    let ctx = context(&dir);
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("a runtime");
                    barrier.wait();
                    runtime
                        .block_on(current_sign_in(&ctx))
                        .map(|(_, current)| current.access_token)
                        .map_err(|err| format!("{err:?}"))
                })
            })
            .collect();
        let results: Vec<_> = processes
            .into_iter()
            .map(|process| process.join().expect("a process thread"))
            .collect();

        let requests = idp.requests.lock().expect("the request log").clone();
        let token_requests = requests
            .iter()
            .filter(|line| line.starts_with("POST /token "))
            .count();
        assert_eq!(token_requests, 1, "one refresh request: {requests:?}");
        for result in results {
            assert_eq!(
                result.expect("both processes use the successor"),
                renewed_access
            );
        }
        let stored = setup
            .store
            .load("default")
            .expect("read the store")
            .expect("a stored sign-in");
        assert_eq!(stored.access_token, renewed_access);
    }

    /// Another account is stored while this process refreshes. Its sign-in is neither used nor
    /// replaced, and the refreshed successor is discarded.
    #[test]
    fn a_different_account_stored_during_the_refresh_is_not_used() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let ctx = context(&root.path().join("hatid"));
        let snapshot = sign_in(token(SERVER.trim_end_matches('/'), "old"));
        let other = sign_in(token(SERVER.trim_end_matches('/'), "someone-else"));
        let renewed = sign_in(token(SERVER.trim_end_matches('/'), "new"));
        ctx.store
            .save("default", &other)
            .expect("store the other account");

        let result = store_refreshed(&ctx, &snapshot, Ok(renewed), &server());

        assert!(matches!(result, Err(Failure::Error(_))), "{result:?}");
        assert_eq!(
            ctx.store.load("default").expect("read the store"),
            Some(other)
        );
    }

    #[test]
    fn a_successor_from_another_server_is_not_saved() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let ctx = context(&root.path().join("hatid"));
        let snapshot = sign_in(token(SERVER.trim_end_matches('/'), "old"));
        let foreign = sign_in(token("https://other.example", "new"));
        ctx.store
            .save("default", &snapshot)
            .expect("store the snapshot");

        let result = store_refreshed(&ctx, &snapshot, Ok(foreign), &server());

        assert!(matches!(result, Err(Failure::Error(_))), "{result:?}");
        assert_eq!(
            ctx.store.load("default").expect("read the store"),
            Some(snapshot)
        );
    }
}
