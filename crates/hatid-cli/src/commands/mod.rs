//! The commands, one module each, and the sign-in that every server command starts from.

pub mod app;
pub mod audit;
pub mod group;
pub mod key;
pub mod login;
pub mod logout;
pub mod session;
pub mod user;
pub mod whoami;

use hatid::CLI_CLIENT_ID;
use hatid::client::{AdminClient, ClientError, TokenSet, refresh};
use serde::Serialize;
use url::Url;

use crate::lock::StateLock;
use crate::profile::{self, StoreKind};
use crate::transaction::{self, Ref};
use crate::{Context, Failure, binding};

/// A client for the profile's server, with a usable access token.
///
/// Fails with [`Failure::NotSignedIn`] when the profile has no stored sign-in or no server. The
/// stored token must have been issued by the configured server, or nothing is sent. When the
/// access token expires within a minute, it is refreshed and the successor is stored.
pub async fn admin_client(ctx: &Context) -> Result<AdminClient, Failure> {
    let (server, current) = current_sign_in(ctx).await?;
    Ok(AdminClient::new(server, current.access_token))
}

/// A sign-in as the configuration names it: the server, the credential it lives in, and its tokens.
/// Read under the state lock, and compared again after any refresh.
#[derive(Debug)]
pub struct SignIn {
    pub server: Url,
    pub cred: Ref,
    pub tokens: TokenSet,
}

/// The configured server and a sign-in that is fresh enough to use, decided under the state lock.
///
/// Refresh tokens rotate, so two processes that refresh the same token at once make the second a
/// replay, and the server revokes the whole family. So the lock is taken once, the configuration
/// and the credential it names are read once under it, and any refresh runs while the lock is still
/// held. The lock is therefore held across the refresh request, which is bounded by the HTTP timeout.
/// Before anything else, a journal left by an interrupted change is settled, so the sign-in read is
/// the one in force.
async fn current_sign_in(ctx: &Context) -> Result<(Url, TokenSet), Failure> {
    let _lock = StateLock::acquire(&ctx.hatid_dir)?;
    transaction::settle(&ctx.hatid_dir, ctx.open, &transaction::no_faults)?;
    let snapshot = load_sign_in(ctx)?;
    if !snapshot.tokens.needs_refresh() {
        return Ok((snapshot.server, snapshot.tokens));
    }
    let refreshed = refresh(&snapshot.server, CLI_CLIENT_ID, &snapshot.tokens).await;
    let renewed = store_refreshed_locked(ctx, &snapshot, refreshed)?;
    Ok((snapshot.server, renewed))
}

/// The sign-in in force, or `None` when the profile is signed out. The caller must hold the state
/// lock. The server URL must be usable, and the stored token must belong to the server, before
/// anything else happens with it.
///
/// The store opened is the one the configuration names for the credential in force, and nothing else.
/// Under `HATID_TOKEN_STORE=file` a file credential is read as it is. A keyring credential is refused
/// before any store is opened: the override does not read the keyring, and a file token at the same
/// key is not the same sign-in, so it is never used in its place. Moving the profile to files is a
/// login with the override, which switches the configuration (see `transaction.rs`).
pub fn load_sign_in_opt(ctx: &Context) -> Result<Option<SignIn>, Failure> {
    transaction::ensure_trusted_dir(&ctx.hatid_dir)?;
    let config = profile::load(&ctx.config_file)?;
    transaction::ensure_no_case_collision(&config, &ctx.profile)?;
    let Some(entry) = config.profiles.get(&ctx.profile) else {
        return Ok(None);
    };
    let Some(cred) = transaction::authoritative(&config, &ctx.profile)?
        .into_iter()
        .next()
    else {
        return Ok(None);
    };
    if ctx.env_file && cred.store == StoreKind::Keyring {
        return Err(Failure::Error(format!(
            "profile {profile:?} keeps its sign-in in the OS credential store, and HATID_TOKEN_STORE=file does not read it; nothing was read. To use the keyring sign-in, unset HATID_TOKEN_STORE. To move this profile to files, sign in again with the override set: HATID_TOKEN_STORE=file hatid --profile {profile} login --server <url>",
            profile = ctx.profile
        )));
    }
    let store = (ctx.open)(cred.store, &ctx.hatid_dir)?;
    let Some(tokens) = store.load(&cred.key)? else {
        return Ok(None);
    };
    binding::check_usable(&entry.server)?;
    binding::require_issued_by(&tokens.access_token, &entry.server)?;
    Ok(Some(SignIn {
        server: entry.server.clone(),
        cred,
        tokens,
    }))
}

/// [`load_sign_in_opt`], where a missing sign-in is [`Failure::NotSignedIn`].
pub fn load_sign_in(ctx: &Context) -> Result<SignIn, Failure> {
    load_sign_in_opt(ctx)?.ok_or(Failure::NotSignedIn)
}

/// Decides what a refresh leaves behind, after the request has finished. The caller holds the state
/// lock, which was held across the request.
///
/// - Nothing is signed in any more (a logout won): any successor is discarded, and the result is
///   not signed in, whether the refresh succeeded or failed.
/// - The same credential and the same tokens are still in force: a successful refresh is checked and
///   saved over that credential; a failed refresh is reported and nothing is saved.
/// - Anything else changed the sign-in: nothing is saved and nothing is used, so the command never
///   runs as a different account than the one it refreshed.
pub fn store_refreshed_locked(
    ctx: &Context,
    snapshot: &SignIn,
    refreshed: Result<TokenSet, ClientError>,
) -> Result<TokenSet, Failure> {
    let Some(current) = load_sign_in_opt(ctx)? else {
        return Err(Failure::NotSignedIn);
    };
    if current.server != snapshot.server
        || current.cred != snapshot.cred
        || current.tokens != snapshot.tokens
    {
        return Err(Failure::Error(
            "the stored sign-in changed during the refresh; run the command again".to_owned(),
        ));
    }
    let renewed = refreshed?;
    binding::require_issued_by(&renewed.access_token, &snapshot.server)?;
    (ctx.open)(snapshot.cred.store, &ctx.hatid_dir)?.save(&snapshot.cred.key, &renewed)?;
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
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier, Mutex};

    use crate::test_keyring::token_store;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hatid::client::TokenStore;
    use time::OffsetDateTime;

    use super::*;
    use crate::profile::StoreKind;
    use crate::transaction::{Change, no_faults};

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

    fn sign_in_tokens(access: String, refresh: &str, expires_in: time::Duration) -> TokenSet {
        TokenSet {
            access_token: access,
            refresh_token: Some(refresh.to_owned()),
            id_token: None,
            expires_at: OffsetDateTime::now_utc() + expires_in,
            scope: "openid offline_access".to_owned(),
        }
    }

    /// Fake stores: the file store, and a directory standing in for the keyring.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches the StoreOpener signature; the fake never fails"
    )]
    fn fake_open(kind: StoreKind, dir: &Path) -> Result<Box<dyn TokenStore>, Failure> {
        Ok(match kind {
            StoreKind::Keyring => token_store(dir.join("fake-keyring")),
            StoreKind::File => token_store(dir.join("tokens")),
        })
    }

    fn context(hatid_dir: &Path, server_url: &Url) -> Context {
        let _ = server_url;
        Context {
            profile: "default".to_owned(),
            json: false,
            hatid_dir: hatid_dir.to_owned(),
            config_file: profile::config_file(hatid_dir),
            env_file: false,
            open: fake_open,
            probe: || false,
        }
    }

    /// Signs `profile` in at `server_url` with `tokens` through the real transaction, so the
    /// configuration names the slot the tokens are saved in.
    fn sign_in(ctx: &Context, server_url: &Url, tokens: TokenSet) {
        crate::lock::make_private_dir(&ctx.hatid_dir);
        transaction::apply(
            &ctx.hatid_dir,
            fake_open,
            &ctx.profile,
            &Change::SignedIn {
                server: server_url.clone(),
                store: StoreKind::File,
                tokens,
            },
            &no_faults,
        )
        .expect("sign in");
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
    }

    fn refresh_failure() -> ClientError {
        ClientError::OAuth {
            error: "invalid_grant".to_owned(),
            description: None,
        }
    }

    fn fixture(root: &Path) -> (Context, PathBuf) {
        let hatid_dir = root.join("hatid");
        (context(&hatid_dir, &server()), hatid_dir)
    }

    #[test]
    fn a_logout_during_a_failed_refresh_is_not_signed_in() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, hatid_dir) = fixture(root.path());
        sign_in(
            &ctx,
            &server(),
            sign_in_tokens(
                token(SERVER.trim_end_matches('/'), "old"),
                "r",
                time::Duration::ZERO,
            ),
        );
        let snapshot = load_sign_in(&ctx).expect("the sign-in");
        // Logout runs while the refresh is in flight.
        transaction::apply(
            &hatid_dir,
            fake_open,
            "default",
            &Change::SignedOut {
                server: server(),
                store: Some(StoreKind::File),
            },
            &no_faults,
        )
        .expect("logout");

        let result = store_refreshed_locked(&ctx, &snapshot, Err(refresh_failure()));

        assert!(matches!(result, Err(Failure::NotSignedIn)), "{result:?}");
        assert!(load_sign_in_opt(&ctx).expect("read").is_none());
    }

    #[test]
    fn a_logout_during_a_successful_refresh_discards_the_successor() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, hatid_dir) = fixture(root.path());
        sign_in(
            &ctx,
            &server(),
            sign_in_tokens(
                token(SERVER.trim_end_matches('/'), "old"),
                "r",
                time::Duration::ZERO,
            ),
        );
        let snapshot = load_sign_in(&ctx).expect("the sign-in");
        transaction::apply(
            &hatid_dir,
            fake_open,
            "default",
            &Change::SignedOut {
                server: server(),
                store: Some(StoreKind::File),
            },
            &no_faults,
        )
        .expect("logout");
        let renewed = sign_in_tokens(
            token(SERVER.trim_end_matches('/'), "new"),
            "r2",
            time::Duration::hours(1),
        );

        let result = store_refreshed_locked(&ctx, &snapshot, Ok(renewed));

        assert!(matches!(result, Err(Failure::NotSignedIn)), "{result:?}");
        assert!(load_sign_in_opt(&ctx).expect("read").is_none());
    }

    #[test]
    fn a_failed_refresh_with_the_sign_in_still_stored_keeps_the_snapshot() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, _) = fixture(root.path());
        sign_in(
            &ctx,
            &server(),
            sign_in_tokens(
                token(SERVER.trim_end_matches('/'), "old"),
                "r",
                time::Duration::ZERO,
            ),
        );
        let snapshot = load_sign_in(&ctx).expect("the sign-in");

        let result = store_refreshed_locked(&ctx, &snapshot, Err(refresh_failure()));

        assert!(matches!(result, Err(Failure::Error(_))), "{result:?}");
        assert_eq!(load_sign_in(&ctx).expect("read").tokens, snapshot.tokens);
    }

    #[test]
    fn a_successful_refresh_with_the_sign_in_still_stored_saves_the_successor() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, _) = fixture(root.path());
        sign_in(
            &ctx,
            &server(),
            sign_in_tokens(
                token(SERVER.trim_end_matches('/'), "old"),
                "r",
                time::Duration::ZERO,
            ),
        );
        let snapshot = load_sign_in(&ctx).expect("the sign-in");
        let renewed = sign_in_tokens(
            token(SERVER.trim_end_matches('/'), "new"),
            "r2",
            time::Duration::hours(1),
        );

        let result = store_refreshed_locked(&ctx, &snapshot, Ok(renewed.clone()));

        assert_eq!(result.expect("the successor is used"), renewed);
        assert_eq!(load_sign_in(&ctx).expect("read").tokens, renewed);
    }

    /// Another process has already refreshed the sign-in, and its fresh successor is in force. The
    /// command uses that successor and sends no request: a request with the old token would be a
    /// replay, and the server would revoke the whole family.
    #[test]
    fn an_expiring_sign_in_already_renewed_by_another_process_is_used_without_refreshing() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, _) = fixture(root.path());
        let issuer = SERVER.trim_end_matches('/');
        let renewed = sign_in_tokens(token(issuer, "new"), "next", time::Duration::hours(1));
        sign_in(&ctx, &server(), renewed.clone());

        let (_, current) = runtime()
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
        let server_url = Url::parse(&format!("{issuer}/")).expect("a valid URL");
        let setup = context(&hatid_dir, &server_url);
        let stale = sign_in_tokens(token(&issuer, "old"), "r0", time::Duration::seconds(10));
        sign_in(&setup, &server_url, stale);

        let barrier = Arc::new(Barrier::new(2));
        let processes: Vec<_> = (0..2)
            .map(|_| {
                let (dir, barrier, issuer) = (hatid_dir.clone(), barrier.clone(), issuer.clone());
                std::thread::spawn(move || {
                    let ctx = context(&dir, &Url::parse(&format!("{issuer}/")).expect("a URL"));
                    let runtime = runtime();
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
        assert_eq!(
            load_sign_in(&setup).expect("read").tokens.access_token,
            renewed_access
        );
    }

    /// Another account is signed in while this process refreshes. Its sign-in is neither used nor
    /// replaced, and the refreshed successor is discarded.
    #[test]
    fn a_different_account_signed_in_during_the_refresh_is_not_used() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, _) = fixture(root.path());
        sign_in(
            &ctx,
            &server(),
            sign_in_tokens(
                token(SERVER.trim_end_matches('/'), "old"),
                "r",
                time::Duration::ZERO,
            ),
        );
        let snapshot = load_sign_in(&ctx).expect("the sign-in");
        let other = sign_in_tokens(
            token(SERVER.trim_end_matches('/'), "someone-else"),
            "o",
            time::Duration::hours(1),
        );
        sign_in(&ctx, &server(), other.clone());
        let renewed = sign_in_tokens(
            token(SERVER.trim_end_matches('/'), "new"),
            "r2",
            time::Duration::hours(1),
        );

        let result = store_refreshed_locked(&ctx, &snapshot, Ok(renewed));

        assert!(matches!(result, Err(Failure::Error(_))), "{result:?}");
        assert_eq!(load_sign_in(&ctx).expect("read").tokens, other);
    }

    #[test]
    fn a_successor_from_another_server_is_not_saved() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, _) = fixture(root.path());
        sign_in(
            &ctx,
            &server(),
            sign_in_tokens(
                token(SERVER.trim_end_matches('/'), "old"),
                "r",
                time::Duration::ZERO,
            ),
        );
        let snapshot = load_sign_in(&ctx).expect("the sign-in");
        let foreign = sign_in_tokens(
            token("https://other.example", "new"),
            "r2",
            time::Duration::hours(1),
        );

        let result = store_refreshed_locked(&ctx, &snapshot, Ok(foreign));

        assert!(matches!(result, Err(Failure::Error(_))), "{result:?}");
        assert_eq!(load_sign_in(&ctx).expect("read").tokens, snapshot.tokens);
    }

    /// A stored token issued by another server is refused before any request leaves: the command
    /// names the mismatch and sends nothing with the token.
    #[test]
    fn a_stored_token_from_another_issuer_is_refused_before_any_request() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, _) = fixture(root.path());
        let foreign = sign_in_tokens(
            token("https://other.example", "x"),
            "r",
            time::Duration::hours(1),
        );
        sign_in(&ctx, &server(), foreign);

        let result = runtime().block_on(current_sign_in(&ctx));

        let Err(Failure::Error(text)) = result else {
            panic!("a mismatched issuer is refused")
        };
        assert_eq!(text, binding::MISMATCH);
    }

    /// The keyring must never be opened for an override read. Its opener fails the test if called.
    fn open_keyring_must_not_be_called(
        kind: StoreKind,
        dir: &Path,
    ) -> Result<Box<dyn TokenStore>, Failure> {
        match kind {
            StoreKind::Keyring => panic!("the keyring was opened for an override read"),
            StoreKind::File => fake_open(kind, dir),
        }
    }

    /// Writes a configuration whose `default` names `store` with `slot`.
    fn write_slot_entry(hatid_dir: &Path, store: &str, slot: &str) {
        crate::lock::make_private_dir(hatid_dir);
        std::fs::write(
            profile::config_file(hatid_dir),
            format!(
                "[profiles.default]\nserver = \"{SERVER}\"\nstore = \"{store}\"\nlayout = 2\nslot = \"{slot}\"\n"
            ),
        )
        .expect("write the configuration");
    }

    const SLOT: &str = "0123456789abcdef0123456789abcdef";

    /// A profile that records the keyring is not read from files under `HATID_TOKEN_STORE=file`, even
    /// when a file token of the same server sits at its slot key. The keyring is not opened either.
    #[test]
    fn a_keyring_sign_in_is_not_read_from_files_under_the_override() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (base, hatid_dir) = fixture(root.path());
        let ctx = Context {
            env_file: true,
            open: open_keyring_must_not_be_called,
            ..base
        };
        write_slot_entry(&hatid_dir, "keyring", SLOT);
        let decoy = sign_in_tokens(
            token(SERVER.trim_end_matches('/'), "decoy"),
            "r",
            time::Duration::hours(1),
        );
        token_store(hatid_dir.join("tokens"))
            .save(&format!("default@{SLOT}"), &decoy)
            .expect("the decoy file");

        let result = load_sign_in_opt(&ctx);

        let Err(Failure::Error(text)) = result else {
            panic!("the override refuses the keyring sign-in")
        };
        assert!(text.contains("HATID_TOKEN_STORE=file"), "{text}");
        assert!(
            text.contains("hatid --profile default login --server"),
            "the login-switch guidance: {text}"
        );
        assert_eq!(
            token_store(hatid_dir.join("tokens"))
                .load(&format!("default@{SLOT}"))
                .expect("read"),
            Some(decoy),
            "the decoy file is untouched"
        );
    }

    /// The real file opener, used only where owner-only files cannot be made.
    #[cfg(not(unix))]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches the StoreOpener signature; the real opener here never fails to open"
    )]
    fn real_file_open(_kind: StoreKind, dir: &Path) -> Result<Box<dyn TokenStore>, Failure> {
        Ok(Box::new(hatid::client::FileStore::new(dir.join("tokens"))))
    }

    /// Off Unix the real file store refuses to save. A file sign-in is refused before any token is
    /// written, and no configuration is committed for it.
    #[cfg(not(unix))]
    #[test]
    fn a_file_sign_in_is_refused_where_owner_only_files_cannot_be_made() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (ctx, hatid_dir) = fixture(root.path());
        crate::lock::make_private_dir(&hatid_dir);
        let tokens = sign_in_tokens(
            token(SERVER.trim_end_matches('/'), "refused"),
            "r",
            time::Duration::hours(1),
        );

        let result = transaction::apply(
            &hatid_dir,
            real_file_open,
            &ctx.profile,
            &Change::SignedIn {
                server: server(),
                store: StoreKind::File,
                tokens,
            },
            &no_faults,
        );

        let Err(failure) = result else {
            panic!("a file sign-in must be refused where owner-only files cannot be made")
        };
        let text = format!("{failure:?}");
        assert!(
            text.contains("owner-only file permissions are not available"),
            "{text}"
        );
        let tokens_dir = hatid_dir.join("tokens");
        assert!(
            !tokens_dir.exists()
                || std::fs::read_dir(&tokens_dir)
                    .expect("list the token directory")
                    .next()
                    .is_none(),
            "no token file is written"
        );
        assert!(
            !profile::config_file(&hatid_dir).exists(),
            "no configuration is committed for the refused sign-in"
        );
    }

    /// A profile that records files keeps reading its file sign-in under the override.
    #[test]
    fn a_file_sign_in_is_still_read_under_the_override() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let (base, hatid_dir) = fixture(root.path());
        let ctx = Context {
            env_file: true,
            ..base
        };
        write_slot_entry(&hatid_dir, "file", SLOT);
        let stored = sign_in_tokens(
            token(SERVER.trim_end_matches('/'), "file"),
            "r",
            time::Duration::hours(1),
        );
        token_store(hatid_dir.join("tokens"))
            .save(&format!("default@{SLOT}"), &stored)
            .expect("the file sign-in");

        let sign_in = load_sign_in_opt(&ctx).expect("read").expect("signed in");

        assert_eq!(sign_in.tokens, stored);
    }
}
