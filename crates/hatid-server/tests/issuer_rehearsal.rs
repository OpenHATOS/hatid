//! The human recovery rehearsal for an issuer change (issue #27, plan P4 step 2).
//!
//! A live instance on `http://localhost` holds two administrators who have only passkeys, an
//! ordinary passkey user, and a user with a password and authenticator pair. It also holds pending
//! setup, enrollment, reset and sign-in state, and sessions and tokens from before the move. The
//! instance is stopped and moved to `https://id.example.test`, and started. The first move calls the
//! store directly, so its report is counted. Every later move, and the repeat, runs the real
//! `change-issuer` binary on the stopped database. Recovery runs the real `setup-link` binary while
//! the server is still serving, which proves that the shared lease works alongside it. The checks
//! then prove the new discovery, the WebAuthn origin and RP ID, refusal of everything the old issuer
//! made, each with its exact status, preserved user IDs, subjects and roles, the re-enrollment
//! markers, and passkey re-enrollment through the admin API. A move to `https://id2.example.test`
//! and back shows that a token from the first period stays refused. Machine clients, consent and
//! device grants are outside this file. Every case runs on SQLite, and on PostgreSQL when
//! `HATID_TEST_POSTGRES_URL` is set.

use std::collections::HashMap;
use std::fs::{self, File};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::{ADMINS_GROUP, CLI_CLIENT_ID};
use hatid_server::bootstrap::mint_setup_link;
use hatid_server::config::RateLimits;
use hatid_server::issuer::NewIssuer;
use hatid_server::store::issuer_change::{
    IssuerChange, IssuerChangeOutcome, IssuerChangeReport, change_issuer,
};
use hatid_server::test_support::*;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, ORIGIN};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

const BIN: &str = env!("CARGO_BIN_EXE_hatid-server");
/// The upper bound for each run of the binary. Each wait polls for the child's exit and never sleeps
/// for a fixed time.
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);
const POLL: std::time::Duration = std::time::Duration::from_millis(20);
const NEW_ISSUER: &str = "https://id.example.test";
const MOVED_ISSUER: &str = "https://id2.example.test";
/// A password from runtime UUID randomness alone, well over the twelve-character minimum. It is never printed.
fn fresh_password() -> String {
    Uuid::new_v4().simple().to_string()
}
const REDIRECT: &str = "http://127.0.0.1:53817/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// Administrator scope with a refresh token, so the rehearsal can check a refused refresh.
const ADMIN_SCOPE: &str = "openid profile groups hatid:admin offline_access";
const PLAIN_SCOPE: &str = "openid profile groups";
/// Where a signed-out browser is sent from the account page.
const SIGNIN_FOR_ACCOUNT: &str = "/signin?return_to=%2Faccount";
/// The username of the setup request that the expired setup link must refuse. The request is well
/// formed, so only the link can cause the refusal.
const SETUP_RETRY: &str = "setup-retry";
/// The users the seeded instance holds, and no others, outside the temporary administrators.
const SEEDED_USERS: [&str; 5] = ["alice", "bob", "carol", "dana", "erin"];

/// Limits high enough that the rehearsal's own sign-ins never meet them.
fn roomy_limits() -> RateLimits {
    RateLimits {
        ip: 1_000,
        account: 1_000,
        token_ip: 1_000,
        client: 1_000,
    }
}

/// Moves the test clock past the current TOTP step, so the next code is not one already used.
fn next_totp_step(clock: &ManualClock) {
    clock.advance(Duration::seconds(31));
}

/// An issuer URL's text without its trailing slash, as the configuration stores it.
fn text_of(issuer: &Url) -> &str {
    issuer.as_str().trim_end_matches('/')
}

/// A browser's `Origin` for an issuer.
fn origin_of(issuer: &Url) -> String {
    issuer.origin().ascii_serialization()
}

/// The `token` query value of a link.
fn token_of(link: &str) -> String {
    Url::parse(link)
        .expect("a link is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "token").then(|| value.into_owned()))
        .expect("the link carries a token")
}

/// The claims of a JWT, read without checking its signature. The server checks the signature on
/// every request the rehearsal makes with the token.
fn payload_of(token: &str) -> Value {
    let part = token.split('.').nth(1).expect("a JWT has a payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).expect("base64url payload"))
        .expect("JSON payload")
}

fn access_of(tokens: &Value) -> &str {
    tokens["access_token"]
        .as_str()
        .expect("the token response carries an access token")
}

/// The `iss` claim of a token response's access token.
fn issuer_of(tokens: &Value) -> String {
    payload_of(access_of(tokens))["iss"]
        .as_str()
        .expect("the access token names its issuer")
        .to_owned()
}

/// The `sub` claim of a token response's access token.
fn subject_of(tokens: &Value) -> String {
    payload_of(access_of(tokens))["sub"]
        .as_str()
        .expect("the access token names its subject")
        .to_owned()
}

/// The `Authorization` header for a token response.
fn bearer(tokens: &Value) -> String {
    format!("Bearer {}", access_of(tokens))
}

/// The variables that point the binary at an instance's data directory and database.
fn instance_vars(data_dir: &Path, database_url: &str) -> Vec<(&'static str, String)> {
    vec![
        ("HATID_DATA_DIR", data_dir.display().to_string()),
        ("HATID_DATABASE_URL", database_url.to_owned()),
    ]
}

/// One finished run of the binary: its exit code and its standard output. Standard error stays in a
/// private file that is never shown, because a diagnostic can carry a raw setting.
struct Run {
    code: Option<i32>,
    stdout: String,
}

/// A child process that is killed when this value is dropped, so a failed assertion leaves no process
/// behind.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Runs `hatid-server` with `args` in a cleared environment. Only `vars`, the platform's base
/// variables and `PATH` reach it. The child is killed if it outlives [`DEADLINE`].
async fn run_binary(args: &[&str], vars: &[(&str, String)]) -> Run {
    let output = tempfile::tempdir().expect("create a directory for the process output");
    let stdout_path = output.path().join("stdout.txt");
    let child = Command::new(BIN)
        .args(args)
        .env_clear()
        .envs(child_base_env())
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .envs(vars.iter().map(|(key, value)| (*key, value.as_str())))
        .stdin(Stdio::null())
        .stdout(File::create(&stdout_path).expect("stdout file"))
        .stderr(File::create(output.path().join("stderr.txt")).expect("stderr file"))
        .spawn()
        .expect("start the hatid-server process");
    let mut child = KillOnDrop(child);
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("poll the process") {
            break status;
        }
        assert!(
            started.elapsed() < DEADLINE,
            "the process did not finish within the time bound"
        );
        tokio::time::sleep(POLL).await;
    };
    Run {
        code: status.code(),
        stdout: fs::read_to_string(&stdout_path).unwrap_or_default(),
    }
}

/// Runs the real `change-issuer` command on a stopped instance, from `from` to `to`. Returns its exit
/// code. The caller asserts the code.
async fn change_with_binary(
    data_dir: &Path,
    database_url: &str,
    from: &str,
    to: &str,
) -> Option<i32> {
    let vars = instance_vars(data_dir, database_url);
    run_binary(&["change-issuer", "--from", from, "--to", to], &vars)
        .await
        .code
}

/// Runs the real `setup-link` command against the running `server`'s database, data directory and
/// issuer, and returns the token of the link it prints. The link is never shown.
async fn setup_link_from_binary(server: &TestServer) -> String {
    let config = &server.app_state.config;
    let mut vars = instance_vars(&config.data_dir, &config.database_url);
    vars.push(("HATID_ISSUER", text_of(&config.issuer).to_owned()));
    let run = run_binary(&["setup-link"], &vars).await;
    assert_eq!(
        run.code,
        Some(0),
        "setup-link exits 0 while the server serves"
    );
    token_of(run.stdout.trim())
}

/// Sends a request to the admin API with `auth` as its bearer credential. Returns the status and the
/// JSON body, which is `null` when there is none.
async fn api(
    server: &TestServer,
    method: Method,
    path: &str,
    auth: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = plain_client()
        .request(method, server.base.join(path).expect("admin path"))
        .header(AUTHORIZATION, auth);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.expect("send the admin request");
    let status = response.status();
    (
        status,
        response.json::<Value>().await.unwrap_or(Value::Null),
    )
}

/// The user list the admin API returns to `auth`, which must be an administrator.
async fn listed(server: &TestServer, auth: &str) -> Value {
    let (status, body) = api(server, Method::GET, "/api/v1/users", auth, None).await;
    assert_eq!(status, StatusCode::OK, "an administrator lists users");
    body
}

/// The entry for `name` in a user list.
fn row<'a>(users: &'a Value, name: &str) -> &'a Value {
    users
        .as_array()
        .expect("the user list is an array")
        .iter()
        .find(|user| user["username"] == name)
        .unwrap_or_else(|| panic!("the user list holds {name}"))
}

/// The ID of `name` in a user list, as text.
fn id_in(users: &Value, name: &str) -> String {
    row(users, name)["id"]
        .as_str()
        .expect("a user has an ID")
        .to_owned()
}

/// The user list holds exactly `expected`, by username. A refused request that had created a user
/// would fail here.
fn assert_usernames(users: &Value, expected: &[&str]) {
    let mut names: Vec<&str> = users
        .as_array()
        .expect("the user list is an array")
        .iter()
        .map(|user| user["username"].as_str().expect("a user has a username"))
        .collect();
    names.sort_unstable();
    let mut wanted = expected.to_vec();
    wanted.sort_unstable();
    assert_eq!(
        names, wanted,
        "the user list holds exactly the expected users"
    );
}

/// A form body with each value percent-encoded.
fn form_body(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    serializer.finish()
}

/// Posts a form to `/token` without cookies. Returns the status and the JSON body.
async fn token_post(server: &TestServer, body: String) -> (StatusCode, Value) {
    let response = plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("send /token");
    let status = response.status();
    (
        status,
        response.json::<Value>().await.unwrap_or(Value::Null),
    )
}

/// Runs `/authorize` and `/token` for the command-line client as the signed-in `session`, and returns
/// the token response.
async fn tokens_for(server: &TestServer, session: &Client, scope: &str) -> Value {
    let mut target = server.base.join("authorize").expect("authorize path");
    target.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", scope),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let response = session.get(target).send().await.expect("send /authorize");
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .expect("authorize redirects");
    let redirect = server.base.join(&location).expect("Location is a URL");
    let code = redirect
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .expect("the authorize redirect carries a code");
    let body = form_body(&[
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("client_id", CLI_CLIENT_ID),
        ("code_verifier", VERIFIER),
    ]);
    let (status, tokens) = token_post(server, body).await;
    assert_eq!(status, StatusCode::OK, "the code exchanges for tokens");
    tokens
}

/// Sends a refresh token to `/token`, as the command-line client does. Returns the status and the JSON
/// body.
async fn refresh_attempt(server: &TestServer, refresh_token: &str) -> (StatusCode, Value) {
    let body = form_body(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", CLI_CLIENT_ID),
    ]);
    token_post(server, body).await
}

/// Sends a request from a browser session. `origin` is the `Origin` header, which the server checks on
/// every state-changing account request.
async fn account_post(
    server: &TestServer,
    session: &Client,
    path: &str,
    origin: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = session
        .post(server.base.join(path).expect("account path"))
        .header(ORIGIN, origin)
        .json(&body)
        .send()
        .await
        .expect("send the account request");
    let status = response.status();
    (
        status,
        response.json::<Value>().await.unwrap_or(Value::Null),
    )
}

/// Asserts that a ceremony's options name the issuer's host as their relying party ID.
fn assert_rp_id(server: &TestServer, started: &Value) {
    let host = server.issuer.host_str().expect("the issuer has a host");
    assert_eq!(
        started["options"]["publicKey"]["rp"]["id"].as_str(),
        Some(host),
        "the relying party ID is the issuer's host"
    );
}

/// Creates `name` through the admin API. Returns its ID and the token of its enrollment link.
async fn create_user(server: &TestServer, auth: &str, name: &str) -> (String, String) {
    let (status, body) = api(
        server,
        Method::POST,
        "/api/v1/users",
        auth,
        Some(json!({ "username": name })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "the administrator creates a user"
    );
    let id = body["user"]["id"]
        .as_str()
        .expect("the new user's ID")
        .to_owned();
    let token = token_of(body["enrollment_url"].as_str().expect("an enrollment link"));
    (id, token)
}

/// Registers a passkey through an enrollment link over HTTP, and returns it.
async fn enroll_passkey(server: &TestServer, token: &str) -> TestPasskey {
    let client = plain_client();
    let (status, started) = post_json(
        &client,
        server,
        "/enroll/passkey/start",
        json!({ "token": token }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the enrollment link starts a ceremony"
    );
    assert_rp_id(server, &started);
    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.issuer, &started["options"]);
    let (status, _) = post_json(
        &client,
        server,
        "/enroll/passkey/finish",
        json!({
            "token": token,
            "ceremony_id": started["ceremony_id"],
            "credential": credential,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the enrollment finishes");
    passkey
}

/// Creates an administrator through a setup token with a passkey. Returns its session and passkey.
async fn setup_admin(server: &TestServer, token: &str, username: &str) -> (Client, TestPasskey) {
    let client = cookie_client();
    let (status, started) = post_json(
        &client,
        server,
        "/setup/passkey/start",
        json!({ "token": token, "username": username, "display_name": username }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the setup token starts setup");
    assert_rp_id(server, &started);
    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.issuer, &started["options"]);
    let (status, finished) = post_json(
        &client,
        server,
        "/setup/passkey/finish",
        json!({
            "token": token,
            "ceremony_id": started["ceremony_id"],
            "credential": credential,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the setup finishes");
    assert_eq!(finished["redirect"], "/", "setup lands on the home page");
    (client, passkey)
}

/// Adds a passkey to the account of `session`, from the browser origin `origin`, and returns it.
async fn add_passkey(server: &TestServer, session: &Client, origin: &str) -> TestPasskey {
    let (status, started) = account_post(
        server,
        session,
        "account/passkeys/start",
        origin,
        json!({ "name": "Work laptop" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "a recent sign-in starts a passkey");
    assert_rp_id(server, &started);
    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.issuer, &started["options"]);
    let (status, _) = account_post(
        server,
        session,
        "account/passkeys/finish",
        origin,
        json!({
            "name": "Work laptop",
            "ceremony_id": started["ceremony_id"],
            "credential": credential,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the passkey is stored");
    passkey
}

/// Makes the user `id` an administrator through the built-in administrators group.
async fn make_admin(server: &TestServer, auth: &str, id: &str) {
    let (status, groups) = api(server, Method::GET, "/api/v1/groups", auth, None).await;
    assert_eq!(status, StatusCode::OK, "an administrator lists groups");
    let group = groups
        .as_array()
        .expect("the group list is an array")
        .iter()
        .find(|group| group["name"] == ADMINS_GROUP)
        .expect("the built-in administrators group exists")["id"]
        .as_str()
        .expect("the group ID")
        .to_owned();
    let path = format!("/api/v1/groups/{group}/members/{id}");
    let (status, _) = api(server, Method::PUT, &path, auth, None).await;
    assert!(
        status.is_success(),
        "the user joins the administrators group"
    );
}

/// Signs `passkey`'s owner in and returns the subject from the token response.
async fn subject_by_passkey(server: &TestServer, passkey: &mut TestPasskey) -> String {
    let session = signin(server, passkey).await;
    subject_of(&tokens_for(server, &session, PLAIN_SCOPE).await)
}

/// The state the rehearsal keeps from before the move, for the checks after it.
struct Seeded {
    /// The issuer before the move.
    old: Url,
    clock: ManualClock,
    /// The admin API's user list before the move: IDs, roles and markers.
    roster: Value,
    /// Each signed-in user's subject before the move.
    subjects: HashMap<&'static str, String>,
    /// Each passkey-only or passkey user's passkey from before the move.
    passkeys: HashMap<&'static str, TestPasskey>,
    /// The password and authenticator pair of `dana`, and the password itself.
    dana: TestAuthenticator,
    password: String,
    /// Live browser sessions that the move must end.
    alice_session: Client,
    dana_session: Client,
    /// The tokens `alice` held before the move, including a refresh token.
    alice_tokens: Value,
    /// The access token `dana` held before the move.
    dana_access: String,
    /// Unused links, by token.
    setup_token: String,
    enroll_token: String,
    reset_token: String,
    /// The sign-in and enrollment ceremonies left open before the move, with the answers that would
    /// finish them.
    sign_in_ceremony: Value,
    sign_in_answer: Value,
    enroll_ceremony: Value,
    enroll_answer: Value,
}

/// Builds the instance: two passkey-only administrators, an ordinary passkey user, a password pair
/// user, and the pending state listed in [`Seeded`]. Every step goes through HTTP or the admin API,
/// except the setup link, which the server prints at first start.
async fn seed(server: &TestServer, clock: ManualClock) -> Seeded {
    let old = server.issuer.clone();
    let (_, mut alice) = setup_admin(server, &setup_token(server), "alice").await;
    let pending_setup = mint_setup_link(&server.app_state.store)
        .await
        .expect("mint a pending setup link");
    let alice_session = signin(server, &mut alice).await;
    let alice_tokens = tokens_for(server, &alice_session, ADMIN_SCOPE).await;
    let admin = bearer(&alice_tokens);

    let (bob_id, bob_token) = create_user(server, &admin, "bob").await;
    let mut bob = enroll_passkey(server, &bob_token).await;
    make_admin(server, &admin, &bob_id).await;
    let (_, carol_token) = create_user(server, &admin, "carol").await;
    let mut carol = enroll_passkey(server, &carol_token).await;

    let (_, dana_token) = create_user(server, &admin, "dana").await;
    let password = fresh_password();
    let dana = enroll_user_password(server, &dana_token, &password).await;

    let (_, enroll_token) = create_user(server, &admin, "erin").await;
    let (status, enroll_ceremony) = post_json(
        &plain_client(),
        server,
        "/enroll/passkey/start",
        json!({ "token": enroll_token }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "erin's enrollment ceremony starts");
    let enroll_answer = TestPasskey::resident().register(&old, &enroll_ceremony["options"]);

    let users = listed(server, &admin).await;
    let carol_id = id_in(&users, "carol");
    let (status, reset) = api(
        server,
        Method::POST,
        &format!("/api/v1/users/{carol_id}/reset"),
        &admin,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "a reset link is issued for carol"
    );
    let reset_token = token_of(reset["reset_url"].as_str().expect("a reset link"));

    let (status, sign_in_ceremony) = post_json(
        &plain_client(),
        server,
        "/signin/passkey/start",
        json!({ "return_to": "/" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "a sign-in ceremony starts");
    let sign_in_answer = alice.sign_in(&old, &sign_in_ceremony["options"], UserHandle::Owner);

    let mut subjects = HashMap::from([("alice", subject_of(&alice_tokens))]);
    subjects.insert("bob", subject_by_passkey(server, &mut bob).await);
    subjects.insert("carol", subject_by_passkey(server, &mut carol).await);
    next_totp_step(&clock);
    let dana_session = signin_password(server, "dana", &password, &dana).await;
    let dana_tokens = tokens_for(server, &dana_session, PLAIN_SCOPE).await;
    subjects.insert("dana", subject_of(&dana_tokens));

    Seeded {
        old,
        clock,
        roster: listed(server, &admin).await,
        subjects,
        passkeys: HashMap::from([("alice", alice), ("bob", bob), ("carol", carol)]),
        dana,
        password,
        alice_session,
        dana_session,
        alice_tokens,
        dana_access: access_of(&dana_tokens).to_owned(),
        setup_token: token_of(pending_setup.as_str()),
        enroll_token,
        reset_token,
        sign_in_ceremony,
        sign_in_answer,
        enroll_ceremony,
        enroll_answer,
    }
}

/// Runs the change from `from` to `to` on a stopped instance through the store, and returns what it
/// did. Any other outcome fails the rehearsal.
async fn move_issuer(stopped: &StoppedServer, from: &str, to: &str) -> IssuerChangeReport {
    let to = NewIssuer::parse(to).expect("the new issuer is a valid HTTPS origin");
    let change = IssuerChange { from, to: &to };
    let Ok(outcome) = change_issuer(stopped.database_url(), &change).await else {
        panic!("the issuer change is accepted");
    };
    match outcome {
        IssuerChangeOutcome::Changed(report) => report,
        IssuerChangeOutcome::AlreadyCurrent => {
            panic!("the stored issuer was not the old issuer before the move")
        }
    }
}

/// The counts the first move must report for this instance.
fn assert_report(report: &IssuerChangeReport) {
    assert!(
        report.host_changed,
        "the host changed, so passkeys are retired"
    );
    assert_eq!(
        report.passkeys, 3,
        "alice, bob and carol each lose their passkey"
    );
    assert_eq!(
        report.users_to_enroll, 3,
        "only the passkey-only users need enrollment"
    );
    assert_eq!(
        report.links, 3,
        "the pending setup, enrollment and reset links are ended"
    );
    assert_eq!(
        report.ceremonies, 2,
        "the open sign-in and enrollment ceremonies are deleted"
    );
    assert!(
        report.sessions >= 4 && report.refresh_tokens >= 1,
        "live sessions and refresh tokens are ended"
    );
}

/// The discovery document names `issuer` and publishes its endpoints under it.
async fn assert_discovery(server: &TestServer, issuer: &str) {
    let response = plain_client()
        .get(
            server
                .base
                .join(".well-known/openid-configuration")
                .expect("discovery path"),
        )
        .send()
        .await
        .expect("request discovery");
    assert_eq!(response.status(), StatusCode::OK, "discovery answers 200");
    let document = response.json::<Value>().await.expect("discovery JSON");
    assert_eq!(document["issuer"], issuer, "discovery names the issuer");
    for field in ["authorization_endpoint", "token_endpoint", "jwks_uri"] {
        let prefix = format!("{issuer}/");
        assert!(
            document[field]
                .as_str()
                .is_some_and(|url| url.starts_with(&prefix)),
            "discovery publishes {field} under the issuer"
        );
    }
}

/// Posts `body` to `path` without cookies, and asserts the exact status of the refusal.
async fn assert_refused_at(
    server: &TestServer,
    path: &str,
    body: Value,
    expected: StatusCode,
    what: &str,
) {
    let (status, _) = post_json(&plain_client(), server, path, body).await;
    assert_eq!(status, expected, "{what}");
}

/// Checks that everything the old issuer made is refused on the new one, each with its exact status:
/// passkeys, open ceremonies, links, sessions, and tokens including a refresh token.
async fn assert_old_state_refused(server: &TestServer, seeded: &mut Seeded) {
    assert_old_passkeys_refused(server, seeded).await;
    assert_old_ceremonies_and_links_refused(server, seeded).await;
    assert_old_sessions_refused(server, seeded).await;
    assert_old_tokens_refused(server, seeded).await;
}

/// Each passkey the move retired is refused as a failed sign-in.
async fn assert_old_passkeys_refused(server: &TestServer, seeded: &mut Seeded) {
    for (name, passkey) in &mut seeded.passkeys {
        let (_, status, _) = signin_attempt(server, passkey, "/", UserHandle::Owner).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{name}'s old passkey is refused as a failed sign-in"
        );
    }
}

/// The open ceremonies and the links the move ended are refused, each with its exact status.
async fn assert_old_ceremonies_and_links_refused(server: &TestServer, seeded: &Seeded) {
    // The move deleted these ceremonies, so the finish finds nothing to take: 410 Gone.
    assert_refused_at(
        server,
        "/signin/passkey/finish",
        json!({
            "ceremony_id": seeded.sign_in_ceremony["ceremony_id"],
            "credential": seeded.sign_in_answer,
        }),
        StatusCode::GONE,
        "an open sign-in ceremony is refused as expired",
    )
    .await;
    assert_refused_at(
        server,
        "/enroll/passkey/finish",
        json!({
            "token": seeded.enroll_token,
            "ceremony_id": seeded.enroll_ceremony["ceremony_id"],
            "credential": seeded.enroll_answer,
        }),
        StatusCode::GONE,
        "an open enrollment ceremony is refused as expired",
    )
    .await;

    // Each link is well formed for its endpoint, so a refusal can only come from the link itself.
    assert_refused_at(
        server,
        "/enroll/passkey/start",
        json!({ "token": seeded.enroll_token }),
        StatusCode::GONE,
        "an enrollment link ended by the move is refused",
    )
    .await;
    assert_refused_at(
        server,
        "/reset/passkey/start",
        json!({ "token": seeded.reset_token }),
        StatusCode::GONE,
        "a reset link ended by the move is refused",
    )
    .await;
    assert_refused_at(
        server,
        "/setup/passkey/start",
        json!({
            "token": seeded.setup_token,
            "username": SETUP_RETRY,
            "display_name": "Setup Retry",
        }),
        StatusCode::GONE,
        "a setup link ended by the move is refused",
    )
    .await;
}

/// The browser sessions the move ended send their owners to sign in again.
async fn assert_old_sessions_refused(server: &TestServer, seeded: &Seeded) {
    for (name, session) in [
        ("alice", &seeded.alice_session),
        ("dana", &seeded.dana_session),
    ] {
        let page = session
            .get(server.base.join("account").expect("account path"))
            .send()
            .await
            .expect("request the account page");
        assert_eq!(
            page.status(),
            StatusCode::SEE_OTHER,
            "{name}'s old session is ended, so the account page redirects"
        );
        assert_eq!(
            page.headers()
                .get(LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some(SIGNIN_FOR_ACCOUNT),
            "{name}'s old session is sent to sign in"
        );
    }
}

/// The access tokens and the refresh token from before the move are refused.
async fn assert_old_tokens_refused(server: &TestServer, seeded: &Seeded) {
    let (status, _) = api(
        server,
        Method::GET,
        "/api/v1/whoami",
        &bearer(&seeded.alice_tokens),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "alice's old access token is refused"
    );
    let userinfo = plain_client()
        .get(server.base.join("userinfo").expect("userinfo path"))
        .header(AUTHORIZATION, format!("Bearer {}", seeded.dana_access))
        .send()
        .await
        .expect("request userinfo");
    assert_eq!(
        userinfo.status(),
        StatusCode::UNAUTHORIZED,
        "dana's old access token is refused"
    );
    let refresh = seeded.alice_tokens["refresh_token"]
        .as_str()
        .expect("alice's tokens include a refresh token");
    let (status, body) = refresh_attempt(server, refresh).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "alice's old refresh token is refused"
    );
    assert_eq!(
        body["error"], "invalid_grant",
        "the refresh refusal is the invalid_grant answer"
    );
}

/// The pair user signs in at the new address with the same subject, and adds a passkey. A
/// registration bound to the old origin is refused, and the passkey then signs in.
async fn pair_user_signs_in(server: &TestServer, seeded: &Seeded) {
    let origin = origin_of(&server.issuer);
    next_totp_step(&seeded.clock);
    let session = signin_password(server, "dana", &seeded.password, &seeded.dana).await;
    let tokens = tokens_for(server, &session, PLAIN_SCOPE).await;
    assert_eq!(
        issuer_of(&tokens),
        NEW_ISSUER,
        "a new token names the new issuer"
    );
    assert_eq!(
        subject_of(&tokens),
        seeded.subjects["dana"],
        "dana keeps her subject"
    );

    let (status, started) = account_post(
        server,
        &session,
        "account/passkeys/start",
        &origin,
        json!({ "name": "Work laptop" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "dana starts a passkey");
    assert_eq!(
        started["options"]["publicKey"]["rp"]["id"], "id.example.test",
        "the relying party ID is the new host"
    );
    let stray = TestPasskey::resident().register(&seeded.old, &started["options"]);
    let (status, _) = account_post(
        server,
        &session,
        "account/passkeys/finish",
        &origin,
        json!({ "name": "Work laptop", "ceremony_id": started["ceremony_id"], "credential": stray }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a registration bound to the old origin is refused as invalid"
    );

    let mut passkey = add_passkey(server, &session, &origin).await;
    assert_eq!(
        subject_by_passkey(server, &mut passkey).await,
        seeded.subjects["dana"],
        "dana's new passkey signs in as the same subject"
    );
}

/// Recovers an administrator through the real `setup-link` command, run while `server` serves. The
/// link it prints is used once, to create a temporary administrator named `username`. Returns the
/// temporary administrator's passkey and the bearer for its admin API calls.
async fn recover_with_setup_link(server: &TestServer, username: &str) -> (TestPasskey, String) {
    assert!(
        server.setup_link.is_none(),
        "no setup link is created automatically after the move"
    );
    let token = setup_link_from_binary(server).await;
    let (session, passkey) = setup_admin(server, &token, username).await;
    let tokens = tokens_for(server, &session, ADMIN_SCOPE).await;
    assert_eq!(
        issuer_of(&tokens),
        NEW_ISSUER,
        "the recovery administrator's token names the new issuer"
    );
    (passkey, bearer(&tokens))
}

/// Re-enrolls `name` through a link that the temporary administrator issues, then signs in with the
/// new passkey. The subject must match the one held before the move. Returns the new session.
async fn reenroll(server: &TestServer, seeded: &Seeded, auth: &str, name: &str) -> Client {
    let users = listed(server, auth).await;
    let (status, body) = api(
        server,
        Method::POST,
        &format!("/api/v1/users/{}/enrollment", id_in(&users, name)),
        auth,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "an administrator issues an enrollment link"
    );
    let token = token_of(body["enrollment_url"].as_str().expect("an enrollment link"));
    let mut passkey = enroll_passkey(server, &token).await;
    let session = signin(server, &mut passkey).await;
    let tokens = tokens_for(server, &session, PLAIN_SCOPE).await;
    assert_eq!(
        subject_of(&tokens),
        seeded.subjects[name],
        "{name} keeps the subject held before the move"
    );
    session
}

/// The admin API shows the same IDs and roles as before the move, for each seeded user. The
/// re-enrollment marker is set for exactly the users in `marked`: passkey holders whose passkeys an
/// issuer move retired and who have none since.
fn assert_roster(users: &Value, seeded: &Seeded, marked: &[&str]) {
    for name in SEEDED_USERS {
        let before = row(&seeded.roster, name);
        let now = row(users, name);
        assert_eq!(now["id"], before["id"], "{name} keeps the user ID");
        assert_eq!(
            now["is_admin"], before["is_admin"],
            "{name} keeps the original role"
        );
        assert_eq!(
            now["needs_passkey_enrollment"],
            marked.contains(&name),
            "{name}'s re-enrollment marker matches its state"
        );
    }
}

/// An original administrator, signed in with its new passkey, deletes the temporary administrator. The
/// temporary passkey then no longer signs in.
async fn delete_temporary_admin(
    server: &TestServer,
    admin_session: &Client,
    temporary: &mut TestPasskey,
) {
    let tokens = tokens_for(server, admin_session, ADMIN_SCOPE).await;
    let auth = bearer(&tokens);
    let users = listed(server, &auth).await;
    let (status, _) = api(
        server,
        Method::DELETE,
        &format!("/api/v1/users/{}", id_in(&users, "recovery-temp")),
        &auth,
        None,
    )
    .await;
    assert!(
        status.is_success(),
        "an original administrator deletes the temporary one"
    );
    let users = listed(server, &auth).await;
    assert!(
        users
            .as_array()
            .expect("the user list is an array")
            .iter()
            .all(|user| user["username"] != "recovery-temp"),
        "the temporary administrator is gone from the list"
    );
    let (_, status, _) = signin_attempt(server, temporary, "/", UserHandle::Owner).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the deleted administrator's passkey is refused as a failed sign-in"
    );
}

/// Moves to `MOVED_ISSUER` and back to `NEW_ISSUER`, each time with the real `change-issuer` binary on
/// the stopped database. Each start refuses to run unless the stored issuer is the configured one, so
/// a start after a move proves that the command stored it. A token issued before the first move stays
/// refused after the return, and a token issued after it works. The IDs, roles and subjects the first
/// period recorded are still there after the return.
async fn round_trip(server: TestServer, seeded: &mut Seeded, admin_auth: &str) {
    let (status, _) = api(&server, Method::GET, "/api/v1/whoami", admin_auth, None).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the administrator's token works before the round trip"
    );

    let data_dir = server.app_state.config.data_dir.clone();
    let stopped = server.stop().await;
    assert_eq!(
        change_with_binary(&data_dir, stopped.database_url(), NEW_ISSUER, MOVED_ISSUER).await,
        Some(0),
        "change-issuer moves the stopped instance away"
    );
    let moved = stopped.start(MOVED_ISSUER).await;
    assert_discovery(&moved, MOVED_ISSUER).await;

    let stopped = moved.stop().await;
    assert_eq!(
        change_with_binary(&data_dir, stopped.database_url(), MOVED_ISSUER, NEW_ISSUER).await,
        Some(0),
        "change-issuer brings the stopped instance back"
    );
    let server = stopped.start(NEW_ISSUER).await;
    assert_discovery(&server, NEW_ISSUER).await;

    let (status, _) = api(&server, Method::GET, "/api/v1/whoami", admin_auth, None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a token from the first period is refused after the return"
    );
    next_totp_step(&seeded.clock);
    let session = signin_password(&server, "dana", &seeded.password, &seeded.dana).await;
    let tokens = tokens_for(&server, &session, PLAIN_SCOPE).await;
    assert_eq!(
        issuer_of(&tokens),
        NEW_ISSUER,
        "a token issued after the return names the issuer"
    );
    assert_eq!(
        subject_of(&tokens),
        seeded.subjects["dana"],
        "dana keeps her subject"
    );
    let userinfo = plain_client()
        .get(server.base.join("userinfo").expect("userinfo path"))
        .header(AUTHORIZATION, bearer(&tokens))
        .send()
        .await
        .expect("request userinfo");
    assert_eq!(
        userinfo.status(),
        StatusCode::OK,
        "the new token is accepted after the return"
    );

    // Recovery again, through the same command, to read the roster the round trip left behind. The
    // moves retired every passkey enrolled since the first move, so those holders are marked again.
    let (_, auth) = recover_with_setup_link(&server, "recovery-again").await;
    let users = listed(&server, &auth).await;
    assert_roster(&users, seeded, &["alice", "bob", "carol", "dana"]);
}

/// The whole rehearsal on one backend.
async fn the_rehearsal(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let options = TestOptions {
        rate_limits: Some(roomy_limits()),
        rate_clock: Some(clock.clock()),
        ..TestOptions::default()
    };
    let Some(server) = TestServer::try_start_with(backend, options).await else {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
        return;
    };
    let mut seeded = seed(&server, clock).await;
    let data_dir = server.app_state.config.data_dir.clone();
    let stopped = server.stop().await;
    let report = move_issuer(&stopped, text_of(&seeded.old), NEW_ISSUER).await;
    assert_report(&report);

    // A repeat names the original --from and the new --to. The stored issuer is already the new one,
    // so the store and the command both report it current, and the command exits 0.
    let repeat = change_issuer(
        stopped.database_url(),
        &IssuerChange {
            from: text_of(&seeded.old),
            to: &NewIssuer::parse(NEW_ISSUER).expect("a valid issuer"),
        },
    )
    .await;
    assert!(
        matches!(repeat, Ok(IssuerChangeOutcome::AlreadyCurrent)),
        "repeating the change finds the new issuer current"
    );
    assert_eq!(
        change_with_binary(
            &data_dir,
            stopped.database_url(),
            text_of(&seeded.old),
            NEW_ISSUER
        )
        .await,
        Some(0),
        "the command repeated with the original --from exits 0"
    );

    let server = stopped.start(NEW_ISSUER).await;
    assert_discovery(&server, NEW_ISSUER).await;
    assert_old_state_refused(&server, &mut seeded).await;
    pair_user_signs_in(&server, &seeded).await;

    let (mut temporary, auth) = recover_with_setup_link(&server, "recovery-temp").await;
    assert_roster(
        &listed(&server, &auth).await,
        &seeded,
        &["alice", "bob", "carol"],
    );
    let mut admin_sessions = HashMap::new();
    for name in ["alice", "bob", "carol"] {
        admin_sessions.insert(name, reenroll(&server, &seeded, &auth, name).await);
    }
    let users = listed(&server, &auth).await;
    assert_roster(&users, &seeded, &[]);
    assert_eq!(
        row(&users, "recovery-temp")["is_admin"],
        true,
        "the recovery administrator is one"
    );

    let alice = &admin_sessions["alice"];
    delete_temporary_admin(&server, alice, &mut temporary).await;
    let admin_auth = bearer(&tokens_for(&server, alice, ADMIN_SCOPE).await);
    // Only the seeded users remain: the refused setup request created nothing.
    assert_usernames(&listed(&server, &admin_auth).await, &SEEDED_USERS);
    round_trip(server, &mut seeded, &admin_auth).await;
}

#[tokio::test]
async fn sqlite_human_recovery_after_a_host_move() {
    the_rehearsal(Backend::Sqlite).await;
}

#[tokio::test]
async fn postgres_human_recovery_after_a_host_move() {
    the_rehearsal(Backend::Postgres).await;
}
