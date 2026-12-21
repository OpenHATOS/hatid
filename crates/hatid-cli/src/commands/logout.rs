//! `hatid logout`: deletes the stored sign-in for the profile. Only the sign-in is removed. The
//! saved server and the recorded store stay in the configuration, and `hatid login` still needs
//! `--server`.
//!
//! Signing out is a change like any other: the configuration stops naming the credential first,
//! and the credential is removed by settling, which syncs before it removes anything. A removal
//! that fails leaves the journal entry in place, and logout reports that the profile may still be
//! signed in until a later command completes it.

use serde::Serialize;

use super::print_json;
use crate::lock::StateLock;
use crate::profile;
use crate::transaction::{self, Change};
use crate::{Context, Failure};

#[derive(Serialize)]
struct SignedOut<'a> {
    profile: &'a str,
    #[serde(rename = "signed_out")]
    signed: bool,
    remote_revocation: Remote,
}

pub async fn run(ctx: &Context) -> Result<(), Failure> {
    let remote = sign_out(ctx).await?;
    if ctx.json {
        print_json(&SignedOut {
            profile: &ctx.profile,
            signed: true,
            remote_revocation: remote,
        })
    } else {
        let status = match remote {
            Remote::Confirmed => "Remote revocation: confirmed by the server.",
            Remote::Unconfirmed => {
                "Remote revocation: not confirmed. The server may still accept the refresh token; the local sign-in was removed."
            }
            Remote::NotApplicable => {
                "Remote revocation: not applicable, no refresh token was stored."
            }
        };
        println!("Signed out.\n{status}");
        Ok(())
    }
}

/// Revokes the stored refresh token at the server, then signs the profile out locally.
///
/// Everything runs under the state lock, which is held across the bounded revocation, so a refresh
/// cannot rotate the token out from under it. The revocation comes first, because the local removal
/// deletes the token it sends. A revocation that cannot be confirmed does not stop the local sign-out.
/// Local failures are reported exactly as they were before the revocation existed.
pub async fn sign_out(ctx: &Context) -> Result<Remote, Failure> {
    let (remote, pending) = {
        let _lock = StateLock::acquire(&ctx.hatid_dir)?;
        transaction::settle(&ctx.hatid_dir, ctx.open, &transaction::no_faults)?;
        let config = profile::load(&ctx.config_file)?;
        transaction::ensure_no_case_collision(&config, &ctx.profile)?;
        let remote = revoke_remotely(ctx).await;
        let pending = match config.profiles.get(&ctx.profile) {
            // No entry: nothing is signed in, so there is nothing to remove.
            None => None,
            Some(entry) => transaction::apply(
                &ctx.hatid_dir,
                ctx.open,
                &ctx.profile,
                &Change::SignedOut {
                    server: entry.server.clone(),
                    store: entry.store,
                },
                &transaction::no_faults,
            )
            .map_err(|err| {
                Failure::Error(format!(
                    "could not sign out: {}; the profile may still be signed in",
                    transaction::failure_text(&err)
                ))
            })?,
        };
        (remote, pending)
    };
    if let Some(note) = pending {
        return Err(Failure::Error(format!(
            "could not sign out: {note}; the profile may still be signed in"
        )));
    }
    Ok(remote)
}

/// The remote part of a sign-out. The caller holds the state lock. The sign-in is read with the
/// preflight that every server command uses, which never refreshes. A preflight that refuses (a
/// foreign issuer, a malformed token, an unusable store) means no request is sent.
async fn revoke_remotely(ctx: &Context) -> Remote {
    let sign_in = match super::load_sign_in_opt(ctx) {
        Ok(Some(sign_in)) => sign_in,
        Ok(None) => return Remote::NotApplicable,
        Err(_) => return Remote::Unconfirmed,
    };
    let Some(refresh) = sign_in.tokens.refresh_token.as_deref() else {
        return Remote::NotApplicable;
    };
    match hatid::client::revoke_refresh_token(&sign_in.server, hatid::CLI_CLIENT_ID, refresh).await
    {
        Ok(()) => Remote::Confirmed,
        Err(_) => Remote::Unconfirmed,
    }
}

/// What the server said about the revocation of the stored refresh token. `Confirmed` is an exact HTTP
/// 200. The server may still hold a token it never issued or that had already ended: a 200 says the
/// request was accepted, not that the token was active. `NotApplicable` means no refresh token was
/// stored, so no request was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Remote {
    Confirmed,
    Unconfirmed,
    NotApplicable,
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hatid::client::{ClientError, FileStore, TokenSet, TokenStore};
    use time::OffsetDateTime;
    use url::Url;

    use super::*;
    use crate::StoreOpener;
    use crate::profile::{Entry, StoreKind};
    use crate::transaction::{Change, authoritative};

    fn tokens(access: &str) -> TokenSet {
        TokenSet {
            access_token: access.to_owned(),
            refresh_token: Some(format!("{access}-refresh")),
            id_token: None,
            expires_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a valid time"),
            scope: "openid".to_owned(),
        }
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches the StoreOpener signature; the fake never fails"
    )]
    fn open_fake(kind: StoreKind, dir: &Path) -> Result<Box<dyn TokenStore>, Failure> {
        Ok(match kind {
            StoreKind::Keyring => Box::new(FileStore::new(dir.join("fake-keyring"))),
            StoreKind::File => Box::new(FileStore::new(dir.join("tokens"))),
        })
    }

    /// Opens the file store, and a keyring that is not available: every keyring operation fails.
    fn open_unavailable_keyring(
        kind: StoreKind,
        dir: &Path,
    ) -> Result<Box<dyn TokenStore>, Failure> {
        match kind {
            StoreKind::Keyring => Err(Failure::Error("the keyring is unavailable".to_owned())),
            StoreKind::File => Ok(Box::new(FileStore::new(dir.join("tokens")))),
        }
    }

    fn ctx(hatid_dir: &Path, open: StoreOpener, json: bool) -> Context {
        Context {
            profile: "default".to_owned(),
            json,
            config_file: profile::config_file(hatid_dir),
            hatid_dir: hatid_dir.to_owned(),
            env_file: false,
            open,
            probe: || false,
        }
    }

    /// The command, run to completion on a current-thread runtime, as `main` runs it.
    fn run(ctx: &Context) -> Result<(), Failure> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(super::run(ctx))
    }

    /// Signs the profile in through the real transaction with `store`, for the server.
    fn sign_in(hatid_dir: &Path, store: StoreKind, access: &str) {
        crate::lock::make_private_dir(hatid_dir);
        transaction::apply(
            hatid_dir,
            open_fake,
            "default",
            &Change::SignedIn {
                server: Url::parse("http://localhost:8080").expect("a URL"),
                store,
                tokens: tokens(access),
            },
            &transaction::no_faults,
        )
        .expect("sign in");
    }

    /// A hand-edited entry of another profile that breaks the layout rules.
    fn add_malformed_entry(hatid_dir: &Path, name: &str) {
        let path = profile::config_file(hatid_dir);
        let mut text = std::fs::read_to_string(&path).expect("read the configuration");
        let _ = write!(
            text,
            "[profiles.{name}]\nserver = \"http://localhost:8080\"\nlayout = 3\n"
        );
        std::fs::write(&path, text).expect("write the configuration");
    }

    /// An unrelated malformed entry does not stop this profile from signing out.
    #[test]
    fn logout_works_beside_an_unrelated_malformed_entry() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        sign_in(&hatid_dir, StoreKind::File, "a");
        add_malformed_entry(&hatid_dir, "broken");

        run(&ctx(&hatid_dir, open_fake, false)).expect("logout still works");

        assert!(in_force(&hatid_dir).is_none());
        assert_eq!(names(&hatid_dir, "tokens"), 0, "the credential is removed");
        assert!(!transaction::journal_path(&hatid_dir).exists());
    }

    fn in_force(hatid_dir: &Path) -> Option<String> {
        let config = profile::load(&profile::config_file(hatid_dir)).expect("config");
        let cred = authoritative(&config, "default")
            .expect("valid")
            .into_iter()
            .next()?;
        open_fake(cred.store, hatid_dir)
            .expect("store")
            .load(&cred.key)
            .expect("read")
            .map(|t| t.access_token)
    }

    fn names(dir: &Path, folder: &str) -> usize {
        std::fs::read_dir(dir.join(folder)).map_or(0, Iterator::count)
    }

    #[test]
    fn logout_removes_the_sign_in_and_keeps_the_server_and_store() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        sign_in(&hatid_dir, StoreKind::File, "a");

        run(&ctx(&hatid_dir, open_fake, true)).expect("logout");

        assert!(in_force(&hatid_dir).is_none());
        assert_eq!(names(&hatid_dir, "tokens"), 0, "the credential is removed");
        let config = profile::load(&profile::config_file(&hatid_dir)).expect("config");
        let entry: &Entry = config.profiles.get("default").expect("the entry is kept");
        assert_eq!(entry.store, Some(StoreKind::File));
        assert_eq!(entry.server.as_str(), "http://localhost:8080/");
        assert!(!transaction::journal_path(&hatid_dir).exists());
    }

    #[test]
    fn logout_is_repeatable_and_a_profile_with_no_entry_succeeds() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        run(&ctx(&hatid_dir, open_fake, false)).expect("no entry: nothing to sign out of");
        sign_in(&hatid_dir, StoreKind::File, "a");
        run(&ctx(&hatid_dir, open_fake, false)).expect("first logout");
        run(&ctx(&hatid_dir, open_fake, false)).expect("second logout");
        assert!(!hatid_dir.join("config.toml").exists() || in_force(&hatid_dir).is_none());
    }

    /// A legacy profile signed in with the plain file key is removed by logout.
    #[test]
    fn logout_removes_a_legacy_file_sign_in() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        crate::lock::make_private_dir(&hatid_dir);
        std::fs::write(
            profile::config_file(&hatid_dir),
            "[profiles.default]\nserver = \"http://localhost:8080\"\n",
        )
        .expect("write a legacy configuration");
        FileStore::new(hatid_dir.join("tokens"))
            .save("default", &tokens("legacy"))
            .expect("store the legacy credential");

        run(&ctx(&hatid_dir, open_fake, true)).expect("logout");

        assert_eq!(
            FileStore::new(hatid_dir.join("tokens"))
                .load("default")
                .expect("read"),
            None
        );
        // The signed-out entry is valid for the layout rules, and names the file store it came from.
        let config =
            profile::load(&profile::config_file(&hatid_dir)).expect("the entry still loads");
        let entry = config.profiles.get("default").expect("the entry is kept");
        assert_eq!(entry.layout, Some(profile::SLOT_LAYOUT));
        assert_eq!(entry.store, Some(StoreKind::File));
        assert_eq!(entry.slot, None);
        assert_eq!(
            authoritative(&config, "default").expect("valid after logout"),
            Vec::new()
        );
        // And signing in again works from that state.
        transaction::apply(
            &hatid_dir,
            open_fake,
            "default",
            &Change::SignedIn {
                server: Url::parse("http://localhost:8080").expect("a URL"),
                store: StoreKind::File,
                tokens: tokens("again"),
            },
            &transaction::no_faults,
        )
        .expect("a fresh sign-in after the legacy logout");
    }

    /// The keyring cannot be cleared: logout fails, does not claim success, and the next command with
    /// a working keyring finishes the removal.
    #[test]
    fn a_keyring_that_cannot_be_cleared_fails_logout_and_the_next_command_finishes_it() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        sign_in(&hatid_dir, StoreKind::Keyring, "a");

        let result = run(&ctx(&hatid_dir, open_unavailable_keyring, false));
        let Err(Failure::Error(text)) = result else {
            panic!("logout must not succeed")
        };
        assert!(text.starts_with("could not sign out"), "{text}");
        assert!(text.contains("keyring"), "{text}");
        assert!(
            in_force(&hatid_dir).is_none(),
            "the configuration no longer names it"
        );
        assert!(
            transaction::journal_path(&hatid_dir).exists(),
            "the removal is still journalled"
        );

        // A later command with a working keyring settles it.
        let settled =
            transaction::settle(&hatid_dir, open_fake, &transaction::no_faults).expect("settle");
        assert_eq!(settled, Vec::new());
        assert!(!transaction::journal_path(&hatid_dir).exists());
        assert_eq!(names(&hatid_dir, "fake-keyring"), 0);
    }

    // ---- Remote revocation (red) ----

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
    }

    /// An access token whose payload names `issuer`. The signature is not checked by the client.
    fn jwt(issuer: &str, marker: &str) -> String {
        let payload = serde_json::json!({"iss": issuer, "sub": marker});
        format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#),
            URL_SAFE_NO_PAD.encode(payload.to_string())
        )
    }

    fn signed_in(access: String, refresh: Option<&str>, expires_at: OffsetDateTime) -> TokenSet {
        TokenSet {
            access_token: access,
            refresh_token: refresh.map(str::to_owned),
            id_token: None,
            expires_at,
            scope: "openid offline_access".to_owned(),
        }
    }

    fn fresh() -> OffsetDateTime {
        OffsetDateTime::now_utc() + time::Duration::hours(1)
    }

    fn five_minutes_ago() -> OffsetDateTime {
        OffsetDateTime::now_utc() - time::Duration::minutes(5)
    }

    /// Signs `profile` in at `server` through the real transaction, with the file store.
    fn sign_in_at(hatid_dir: &Path, profile: &str, server: &str, tokens: TokenSet) {
        crate::lock::make_private_dir(hatid_dir);
        transaction::apply(
            hatid_dir,
            open_fake,
            profile,
            &Change::SignedIn {
                server: Url::parse(server).expect("a URL"),
                store: StoreKind::File,
                tokens,
            },
            &transaction::no_faults,
        )
        .expect("sign in");
    }

    fn in_force_for(hatid_dir: &Path, profile: &str) -> Option<String> {
        let config = profile::load(&profile::config_file(hatid_dir)).expect("config");
        let cred = authoritative(&config, profile)
            .expect("valid")
            .into_iter()
            .next()?;
        open_fake(cred.store, hatid_dir)
            .expect("store")
            .load(&cred.key)
            .expect("read")
            .map(|t| t.access_token)
    }

    /// A context for `profile` with the fake stores, as `ctx` builds one for the default profile.
    fn ctx_for(hatid_dir: &Path, profile: &str, open: StoreOpener) -> Context {
        Context {
            profile: profile.to_owned(),
            ..ctx(hatid_dir, open, false)
        }
    }

    /// Which answer the fake identity provider gives the revocation endpoint.
    #[derive(Clone, Copy)]
    enum Answer {
        Confirm,
        Refuse,
        /// Discovery names no revocation endpoint: an older server.
        Absent,
    }

    /// A loopback fake identity provider. It records every request as `(METHOD path, body)`. Its
    /// token endpoint answers 500 and records the request, so a refresh shows up in the log.
    struct Idp {
        issuer: String,
        log: Arc<Mutex<Vec<(String, String)>>>,
        stop: Arc<AtomicBool>,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for Idp {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    impl Idp {
        /// The configured server URL, with its trailing slash.
        fn server(&self) -> String {
            format!("{}/", self.issuer)
        }

        fn log(&self) -> Vec<(String, String)> {
            self.log.lock().expect("the request log").clone()
        }

        fn routes(&self) -> Vec<String> {
            self.log().into_iter().map(|(route, _)| route).collect()
        }

        /// The `token` value of every revocation request, in order.
        fn revoked(&self) -> Vec<String> {
            self.log()
                .into_iter()
                .filter(|(route, _)| route == "POST /revoke")
                .filter_map(|(_, body)| {
                    url::form_urlencoded::parse(body.as_bytes())
                        .find(|(key, _)| key == "token")
                        .map(|(_, value)| value.into_owned())
                })
                .collect()
        }
    }

    fn start_idp(answer: Answer, delay: Duration) -> Idp {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        listener
            .set_nonblocking(true)
            .expect("a non-blocking listener");
        let port = listener.local_addr().expect("the local address").port();
        let issuer = format!("http://127.0.0.1:{port}");
        let log = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (record, halt, base) = (log.clone(), stop.clone(), issuer.clone());
        let worker = std::thread::spawn(move || {
            while !halt.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => serve_idp(stream, &base, answer, delay, &record),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Idp {
            issuer,
            log,
            stop,
            worker: Some(worker),
        }
    }

    fn serve_idp(
        mut stream: TcpStream,
        base: &str,
        answer: Answer,
        delay: Duration,
        log: &Mutex<Vec<(String, String)>>,
    ) {
        if stream.set_nonblocking(false).is_err() {
            return;
        }
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let Some((line, body)) = read_request(&mut stream) else {
            return;
        };
        let route = line.split(' ').take(2).collect::<Vec<_>>().join(" ");
        log.lock()
            .expect("the request log")
            .push((route.clone(), body));
        let (status, reply) = match route.as_str() {
            "GET /.well-known/openid-configuration" => ("200 OK", discovery(base, answer)),
            "POST /revoke" => {
                std::thread::sleep(delay);
                match answer {
                    Answer::Confirm | Answer::Absent => ("200 OK", String::new()),
                    Answer::Refuse => (
                        "401 Unauthorized",
                        r#"{"error":"invalid_client"}"#.to_owned(),
                    ),
                }
            }
            _ => ("500 Internal Server Error", String::new()),
        };
        let _ = write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len()
        );
    }

    fn discovery(base: &str, answer: Answer) -> String {
        let mut document = serde_json::json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{base}/token"),
            "userinfo_endpoint": format!("{base}/userinfo"),
            "jwks_uri": format!("{base}/jwks"),
            "scopes_supported": ["openid", "offline_access"],
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "subject_types_supported": ["public"]
        });
        if !matches!(answer, Answer::Absent) {
            document["revocation_endpoint"] = serde_json::json!(format!("{base}/revoke"));
            document["revocation_endpoint_auth_methods_supported"] = serde_json::json!(["none"]);
        }
        document.to_string()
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

    /// The server URL of a port nothing listens on: the connection is refused.
    fn closed_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("address").port();
        drop(listener);
        format!("http://127.0.0.1:{port}/")
    }

    fn no_request_to(idp: &Idp, route: &str) -> bool {
        !idp.routes().iter().any(|seen| seen == route)
    }

    #[test]
    fn a_confirmed_revocation_revokes_the_refresh_token_then_removes_the_sign_in() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let idp = start_idp(Answer::Confirm, Duration::ZERO);
        let access = jwt(&idp.issuer, "alice");
        sign_in_at(
            &hatid_dir,
            "default",
            &idp.server(),
            signed_in(access, Some("rt-alice"), fresh()),
        );

        let remote = runtime()
            .block_on(sign_out(&ctx(&hatid_dir, open_fake, false)))
            .expect("logout");

        assert_eq!(remote, Remote::Confirmed);
        assert_eq!(idp.revoked(), ["rt-alice"], "the stored refresh token");
        assert!(
            no_request_to(&idp, "POST /token"),
            "nothing is refreshed first"
        );
        assert!(in_force(&hatid_dir).is_none(), "the sign-in is removed");
    }

    #[test]
    fn an_expired_sign_in_is_revoked_without_refreshing_it_first() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let idp = start_idp(Answer::Confirm, Duration::ZERO);
        let access = jwt(&idp.issuer, "alice");
        sign_in_at(
            &hatid_dir,
            "default",
            &idp.server(),
            signed_in(access, Some("rt-expired"), five_minutes_ago()),
        );

        let remote = runtime()
            .block_on(sign_out(&ctx(&hatid_dir, open_fake, false)))
            .expect("logout");

        assert_eq!(remote, Remote::Confirmed);
        assert_eq!(idp.revoked(), ["rt-expired"]);
        assert!(
            no_request_to(&idp, "POST /token"),
            "the token endpoint is never called"
        );
        assert!(in_force(&hatid_dir).is_none());
    }

    #[test]
    fn a_refused_revocation_still_signs_out_locally_and_is_not_confirmed() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let idp = start_idp(Answer::Refuse, Duration::ZERO);
        let access = jwt(&idp.issuer, "alice");
        sign_in_at(
            &hatid_dir,
            "default",
            &idp.server(),
            signed_in(access, Some("rt-refused"), fresh()),
        );

        let remote = runtime()
            .block_on(sign_out(&ctx(&hatid_dir, open_fake, false)))
            .expect("the local sign-out still succeeds");

        assert_eq!(remote, Remote::Unconfirmed);
        assert_eq!(idp.revoked(), ["rt-refused"], "the request was sent once");
        assert!(in_force(&hatid_dir).is_none());
    }

    #[test]
    fn an_older_server_with_no_revocation_endpoint_is_unconfirmed_and_signed_out() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let idp = start_idp(Answer::Absent, Duration::ZERO);
        let access = jwt(&idp.issuer, "alice");
        sign_in_at(
            &hatid_dir,
            "default",
            &idp.server(),
            signed_in(access, Some("rt-old"), fresh()),
        );

        let remote = runtime()
            .block_on(sign_out(&ctx(&hatid_dir, open_fake, false)))
            .expect("logout");

        assert_eq!(remote, Remote::Unconfirmed);
        assert!(
            no_request_to(&idp, "POST /revoke"),
            "no endpoint, so no revocation"
        );
        assert!(no_request_to(&idp, "POST /token"));
        assert!(in_force(&hatid_dir).is_none());
    }

    #[test]
    fn an_unreachable_server_still_signs_out_locally() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let server = closed_server();
        let issuer = server.trim_end_matches('/').to_owned();
        sign_in_at(
            &hatid_dir,
            "default",
            &server,
            signed_in(jwt(&issuer, "alice"), Some("rt-offline"), fresh()),
        );

        let remote = runtime()
            .block_on(sign_out(&ctx(&hatid_dir, open_fake, false)))
            .expect("the local sign-out still succeeds");

        assert_eq!(remote, Remote::Unconfirmed);
        assert!(in_force(&hatid_dir).is_none());
    }

    /// A stored token issued by another server is never sent anywhere: no request reaches this fake,
    /// and the refresh token stays on this machine until the local removal.
    #[test]
    fn a_stored_token_from_another_issuer_is_never_sent() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let idp = start_idp(Answer::Confirm, Duration::ZERO);
        sign_in_at(
            &hatid_dir,
            "default",
            &idp.server(),
            signed_in(
                jwt("https://other.example", "x"),
                Some("rt-foreign"),
                fresh(),
            ),
        );

        let remote = runtime()
            .block_on(sign_out(&ctx(&hatid_dir, open_fake, false)))
            .expect("the local sign-out still succeeds");

        assert_eq!(remote, Remote::Unconfirmed);
        assert!(
            idp.log().is_empty(),
            "no request at all: {:?}",
            idp.routes()
        );
        assert!(in_force(&hatid_dir).is_none());
    }

    #[test]
    fn a_sign_in_without_a_refresh_token_has_nothing_to_revoke() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let idp = start_idp(Answer::Confirm, Duration::ZERO);
        sign_in_at(
            &hatid_dir,
            "default",
            &idp.server(),
            signed_in(jwt(&idp.issuer, "alice"), None, fresh()),
        );

        let remote = runtime()
            .block_on(sign_out(&ctx(&hatid_dir, open_fake, false)))
            .expect("logout");

        assert_eq!(remote, Remote::NotApplicable);
        assert!(idp.log().is_empty(), "no request: {:?}", idp.routes());
        assert!(in_force(&hatid_dir).is_none());
    }

    #[test]
    fn logout_with_nothing_stored_is_not_applicable_and_sends_nothing() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let idp = start_idp(Answer::Confirm, Duration::ZERO);

        let remote = runtime()
            .block_on(sign_out(&ctx(&hatid_dir, open_fake, false)))
            .expect("nothing to sign out of");

        assert_eq!(remote, Remote::NotApplicable);
        assert_eq!(idp.log(), Vec::<(String, String)>::new());
    }

    /// Only the profile being signed out is revoked. Another profile's sign-in is neither revoked nor
    /// removed.
    #[test]
    fn logout_revokes_only_the_profile_it_signs_out() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let idp = start_idp(Answer::Confirm, Duration::ZERO);
        sign_in_at(
            &hatid_dir,
            "default",
            &idp.server(),
            signed_in(jwt(&idp.issuer, "alice"), Some("rt-default"), fresh()),
        );
        sign_in_at(
            &hatid_dir,
            "work",
            &idp.server(),
            signed_in(jwt(&idp.issuer, "bob"), Some("rt-work"), fresh()),
        );

        let remote = runtime()
            .block_on(sign_out(&ctx_for(&hatid_dir, "default", open_fake)))
            .expect("logout");

        assert_eq!(remote, Remote::Confirmed);
        assert_eq!(idp.revoked(), ["rt-default"]);
        assert!(in_force_for(&hatid_dir, "default").is_none());
        assert!(
            in_force_for(&hatid_dir, "work").is_some(),
            "the other profile stays signed in"
        );
    }

    /// A refresh that starts while a logout holds the state lock waits for it. It finds the profile
    /// signed out and sends no refresh request. The refresh starts only after the logout's revocation
    /// has arrived, so the lock is the only thing that can keep it from the token endpoint.
    #[test]
    fn a_refresh_started_during_a_logout_waits_for_it_and_sends_no_refresh() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let idp = start_idp(Answer::Confirm, Duration::from_millis(400));
        sign_in_at(
            &hatid_dir,
            "default",
            &idp.server(),
            signed_in(
                jwt(&idp.issuer, "alice"),
                Some("rt-race"),
                five_minutes_ago(),
            ),
        );

        let logout = {
            let dir = hatid_dir.clone();
            std::thread::spawn(move || runtime().block_on(sign_out(&ctx(&dir, open_fake, false))))
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !idp.routes().iter().any(|route| route == "POST /revoke") {
            assert!(
                std::time::Instant::now() < deadline,
                "the logout never revoked"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let refresh = {
            let dir = hatid_dir.clone();
            std::thread::spawn(move || {
                runtime()
                    .block_on(crate::commands::admin_client(&ctx(&dir, open_fake, false)))
                    .map(|_| ())
            })
        };

        let remote = logout.join().expect("the logout thread");
        let used = refresh.join().expect("the refresh thread");

        assert_eq!(remote.expect("logout"), Remote::Confirmed);
        assert!(
            matches!(used, Err(Failure::NotSignedIn)),
            "the refresh finds nothing signed in: {used:?}"
        );
        assert!(
            no_request_to(&idp, "POST /token"),
            "no refresh: {:?}",
            idp.routes()
        );
        assert!(in_force(&hatid_dir).is_none());
    }

    /// A file store whose removals fail, as a keyring that refuses to clear does.
    struct RefusesDelete(FileStore);

    impl TokenStore for RefusesDelete {
        fn load(&self, profile: &str) -> Result<Option<TokenSet>, ClientError> {
            self.0.load(profile)
        }

        fn save(&self, profile: &str, ts: &TokenSet) -> Result<(), ClientError> {
            self.0.save(profile, ts)
        }

        fn delete(&self, _profile: &str) -> Result<(), ClientError> {
            Err(ClientError::Io(std::io::Error::other("removal refused")))
        }
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches the StoreOpener signature; the fake never fails"
    )]
    fn open_refusing_delete(kind: StoreKind, dir: &Path) -> Result<Box<dyn TokenStore>, Failure> {
        Ok(match kind {
            StoreKind::Keyring => Box::new(FileStore::new(dir.join("fake-keyring"))),
            StoreKind::File => Box::new(RefusesDelete(FileStore::new(dir.join("tokens")))),
        })
    }

    /// The revocation is confirmed, and then the local removal fails. The local error is reported as it
    /// was before remote revocation existed, and the removal stays journalled for a later command.
    #[test]
    fn a_local_removal_failure_after_a_confirmed_revocation_keeps_the_local_error() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let hatid_dir = root.path().join("hatid");
        let idp = start_idp(Answer::Confirm, Duration::ZERO);
        sign_in_at(
            &hatid_dir,
            "default",
            &idp.server(),
            signed_in(jwt(&idp.issuer, "alice"), Some("rt-local"), fresh()),
        );

        let result = runtime().block_on(sign_out(&ctx(&hatid_dir, open_refusing_delete, false)));

        let Err(Failure::Error(text)) = result else {
            panic!("the local removal failure is reported: {result:?}")
        };
        assert!(text.starts_with("could not sign out"), "{text}");
        assert_eq!(idp.revoked(), ["rt-local"], "the revocation happened first");
        assert!(
            transaction::journal_path(&hatid_dir).exists(),
            "the removal is still journalled"
        );
    }
}
