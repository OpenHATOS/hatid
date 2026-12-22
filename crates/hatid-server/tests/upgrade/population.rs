//! The population a prior release is given before it stops, and the checks that prove a later release
//! still serves it (issue #61, plan Task 2).
//!
//! The driver is written against one base URL, which is also the issuer. It runs unchanged against a
//! real prior process on `localhost` and against an in-process server. Every user, group, passkey,
//! client, session, token and audit row in the upgrade plan is made through HTTP or the admin API, and
//! `verify` reads each one back through the same routes. Nothing here prints a token, code, secret,
//! cookie or response body. Failure messages are fixed labels, and no type that holds a credential
//! implements `Debug`.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::CLI_CLIENT_ID;
use hatid_server::test_support::{TestPasskey, UserHandle, plain_client};
use reqwest::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use url::Url;

const REDIRECT: &str = "http://127.0.0.1:53817/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const ADMIN_SCOPE: &str = "openid profile groups hatid:admin offline_access";
const PLAIN_SCOPE: &str = "openid profile groups";
const RENEWABLE_SCOPE: &str = "openid profile groups offline_access";
const ENGINEERING: &str = "engineering";
const LEDGER: &str = "ledger";
const FORM: &str = "application/x-www-form-urlencoded";
/// The most audit pages the driver reads. A population writes far fewer events than one page holds,
/// so a list that runs past this many pages is a loop and fails.
const MAX_AUDIT_PAGES: usize = 50;

/// The users the population holds at the end of `populate`, as the admin API reports them.
struct Row {
    id: String,
    username: String,
    enabled: bool,
    is_admin: bool,
}

/// What the prior release was given, with the secrets needed to use it. Its passkeys and cookies are
/// credentials, so it has no `Debug`.
pub struct Population {
    subjects: HashMap<&'static str, String>,
    alice: TestPasskey,
    bob: TestPasskey,
    carol: TestPasskey,
    frank: TestPasskey,
    /// Frank's passkey before the reset. The reset replaced it.
    frank_replaced: TestPasskey,
    /// Bob's browser session, active at backup time.
    bob_session: String,
    /// Bob's second session. Alice ended it.
    revoked_session: String,
    /// Bob's third session. Nobody ends it. Its access and refresh tokens are revoked at `/revoke`, so
    /// the session must stay usable after the revoke, and a refused token can only mean the revoke.
    pair_session: String,
    /// Bob's access and refresh token from the command-line client, as they were at backup time.
    bob_access: String,
    bob_refresh: String,
    /// One access token and one refresh token from `pair_session`, both revoked at `/revoke`.
    revoked_access: String,
    revoked_refresh: String,
    /// Carol's refresh token. Carol was disabled after she received it.
    carol_refresh: String,
    /// The confidential client, its first secret, and the secret after one rotation.
    ledger_id: String,
    ledger_first_secret: String,
    ledger_secret: String,
    roster: Vec<Row>,
    audit_ids: Vec<String>,
}

/// The rotating credentials of one database copy. Each copy takes a new one from
/// [`Population::live`], because a refresh token is spent when it is used.
pub struct Live {
    refresh: String,
    access: String,
}

/// One HTTP answer, reduced to what the checks read. It holds bodies and cookies, so it has no `Debug`.
struct Reply {
    status: StatusCode,
    set_cookie: Option<String>,
    location: Option<String>,
    body: Value,
}

/// Sends a request, and reads its status, the session cookie it set, its location and its JSON body.
async fn send(request: reqwest::RequestBuilder) -> Reply {
    let response = request
        .send()
        .await
        .unwrap_or_else(|_| panic!("the request reaches the server"));
    let status = response.status();
    let set_cookie = response
        .headers()
        .get(SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::to_owned);
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Reply {
        status,
        set_cookie,
        location,
        body,
    }
}

/// The URL of a route under `base`.
fn at(base: &Url, path: &str) -> Url {
    base.join(path).expect("a route joins the base")
}

/// A form body with each value percent-encoded.
fn form(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    serializer.finish()
}

/// The `token` query value of an enrollment or reset link.
fn token_in(link: &str) -> String {
    Url::parse(link)
        .expect("a link is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "token").then(|| value.into_owned()))
        .expect("the link carries a token")
}

/// The claims of a JWT, read without checking its signature. The server checks the signature on
/// every request the driver makes with the token.
fn claims(token: &str) -> Value {
    let part = token.split('.').nth(1).expect("a JWT has a payload");
    serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(part)
            .expect("the payload is base64url"),
    )
    .expect("the payload is JSON")
}

fn access_of(tokens: &Value) -> String {
    tokens["access_token"]
        .as_str()
        .expect("the token response carries an access token")
        .to_owned()
}

fn refresh_of(tokens: &Value) -> String {
    tokens["refresh_token"]
        .as_str()
        .expect("the token response carries a refresh token")
        .to_owned()
}

/// The `sub` claim of a token response's access token.
fn subject_of(tokens: &Value) -> String {
    claims(&access_of(tokens))["sub"]
        .as_str()
        .expect("the access token names its subject")
        .to_owned()
}

/// Asserts that a token response names the issuer, the command-line client and `subject`, in both its
/// ID token and its access token.
fn assert_identity(tokens: &Value, issuer: &str, subject: &str) {
    let id = claims(
        tokens["id_token"]
            .as_str()
            .expect("the token response carries an ID token"),
    );
    let access = claims(&access_of(tokens));
    assert!(
        id["iss"] == issuer && access["iss"] == issuer,
        "the tokens name the issuer"
    );
    assert!(
        id["aud"] == CLI_CLIENT_ID,
        "the ID token names the command-line client"
    );
    assert!(
        id["sub"] == subject && access["sub"] == subject,
        "the tokens name the recorded subject"
    );
}

/// Sends a request to the administrator API with a bearer token.
async fn admin_request(
    base: &Url,
    method: Method,
    path: &str,
    bearer: &str,
    body: Option<&Value>,
) -> Reply {
    let mut request = plain_client()
        .request(method, at(base, path))
        .bearer_auth(bearer);
    if let Some(body) = body {
        request = request.json(body);
    }
    send(request).await
}

/// Creates a user through the administrator API. Returns the ID and the token of the enrollment link.
async fn create_user(base: &Url, admin: &str, name: &str) -> (String, String) {
    let created = admin_request(
        base,
        Method::POST,
        "api/v1/users",
        admin,
        Some(&json!({ "username": name })),
    )
    .await;
    assert_eq!(
        created.status,
        StatusCode::CREATED,
        "the administrator creates a user"
    );
    let id = created.body["user"]["id"]
        .as_str()
        .expect("the new user has an ID")
        .to_owned();
    let link = created.body["enrollment_url"]
        .as_str()
        .expect("the new user has an enrollment link");
    (id, token_in(link))
}

/// Creates a group through the administrator API, and returns its ID.
async fn create_group(base: &Url, admin: &str, name: &str) -> String {
    let created = admin_request(
        base,
        Method::POST,
        "api/v1/groups",
        admin,
        Some(&json!({ "name": name })),
    )
    .await;
    assert_eq!(
        created.status,
        StatusCode::CREATED,
        "the administrator creates a group"
    );
    created.body["id"]
        .as_str()
        .expect("the new group has an ID")
        .to_owned()
}

/// Runs a registration ceremony over HTTP and returns the passkey it made. `start` and `finish` are the
/// routes. `start_body` is what the start request sends. The finish request always carries `token`.
async fn register(
    base: &Url,
    start: &str,
    finish: &str,
    start_body: &Value,
    token: &str,
) -> TestPasskey {
    let client = plain_client();
    let started = send(client.post(at(base, start)).json(start_body)).await;
    assert_eq!(
        started.status,
        StatusCode::OK,
        "a registration ceremony starts"
    );
    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(base, &started.body["options"]);
    let finished = send(client.post(at(base, finish)).json(&json!({
        "token": token,
        "ceremony_id": started.body["ceremony_id"],
        "credential": credential,
    })))
    .await;
    assert_eq!(finished.status, StatusCode::OK, "the registration finishes");
    passkey
}

/// Runs a passkey sign-in ceremony from a cookie-less client, and returns the answer to its finish.
async fn sign_in(base: &Url, passkey: &TestPasskey) -> Reply {
    let client = plain_client();
    let started = send(
        client
            .post(at(base, "signin/passkey/start"))
            .json(&json!({ "return_to": "/" })),
    )
    .await;
    assert_eq!(started.status, StatusCode::OK, "a sign-in ceremony starts");
    let credential = passkey.sign_in(base, &started.body["options"], UserHandle::Owner);
    send(client.post(at(base, "signin/passkey/finish")).json(&json!({
        "ceremony_id": started.body["ceremony_id"],
        "credential": credential,
    })))
    .await
}

/// Signs in with `passkey` and returns the session cookie, as `name=value`.
async fn session_for(base: &Url, passkey: &TestPasskey) -> String {
    let reply = sign_in(base, passkey).await;
    assert_eq!(reply.status, StatusCode::OK, "a passkey signs in");
    reply.set_cookie.expect("a sign-in sets the session cookie")
}

/// Asks the server to authorize `client_id` for `scope` as the session in `cookie`, and returns the
/// code. The redirect is read, not followed.
async fn code_for(base: &Url, cookie: &str, client_id: &str, scope: &str) -> String {
    let mut target = at(base, "authorize");
    target.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", REDIRECT),
        ("scope", scope),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let reply = send(plain_client().get(target).header(COOKIE, cookie)).await;
    assert!(reply.status.is_redirection(), "authorize redirects");
    let location = reply.location.expect("authorize names where to go");
    at(base, &location)
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .expect("the redirect carries a code")
}

/// Exchanges a code at `/token`. With a secret the client authenticates by HTTP Basic, and without one
/// it is a public client named in the form.
async fn code_exchange(base: &Url, code: &str, client_id: &str, secret: Option<&str>) -> Reply {
    let mut pairs = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
    ];
    let mut request = plain_client()
        .post(at(base, "token"))
        .header(CONTENT_TYPE, FORM);
    if let Some(secret) = secret {
        request = request.basic_auth(client_id, Some(secret));
    } else {
        pairs.push(("client_id", client_id));
    }
    send(request.body(form(&pairs))).await
}

/// Runs `/authorize` and `/token` for the command-line client as the session in `cookie`, and returns
/// the token response. Any answer other than 200 fails.
async fn tokens_for(base: &Url, cookie: &str, scope: &str) -> Value {
    let code = code_for(base, cookie, CLI_CLIENT_ID, scope).await;
    let reply = code_exchange(base, &code, CLI_CLIENT_ID, None).await;
    assert_eq!(
        reply.status,
        StatusCode::OK,
        "the code exchanges for tokens"
    );
    reply.body
}

/// Sends a refresh token to `/token` as the command-line client.
async fn refresh(base: &Url, token: &str) -> Reply {
    send(
        plain_client()
            .post(at(base, "token"))
            .header(CONTENT_TYPE, FORM)
            .body(form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", token),
                ("client_id", CLI_CLIENT_ID),
            ])),
    )
    .await
}

/// Revokes a token at `/revoke` as the command-line client.
async fn revoke(base: &Url, token: &str) -> Reply {
    send(
        plain_client()
            .post(at(base, "revoke"))
            .header(CONTENT_TYPE, FORM)
            .body(form(&[("token", token), ("client_id", CLI_CLIENT_ID)])),
    )
    .await
}

/// Reads `/userinfo` with an access token.
async fn userinfo(base: &Url, access: &str) -> Reply {
    send(plain_client().get(at(base, "userinfo")).bearer_auth(access)).await
}

/// Opens the account page with a session cookie, without following a redirect.
async fn account(base: &Url, cookie: &str) -> Reply {
    send(
        plain_client()
            .get(at(base, "account"))
            .header(COOKIE, cookie),
    )
    .await
}

/// The IDs of a user's sessions that have not ended.
async fn session_ids(base: &Url, admin: &str, user: &str) -> Vec<String> {
    let listed = admin_request(
        base,
        Method::GET,
        &format!("api/v1/users/{user}/sessions"),
        admin,
        None,
    )
    .await;
    assert_eq!(
        listed.status,
        StatusCode::OK,
        "the administrator lists sessions"
    );
    listed
        .body
        .as_array()
        .expect("the session list is an array")
        .iter()
        .map(|session| {
            session["id"]
                .as_str()
                .expect("a session has an ID")
                .to_owned()
        })
        .collect()
}

/// The user list, as an administrator reads it.
async fn user_list(base: &Url, admin: &str) -> Value {
    let listed = admin_request(base, Method::GET, "api/v1/users", admin, None).await;
    assert_eq!(
        listed.status,
        StatusCode::OK,
        "the administrator lists users"
    );
    listed.body
}

/// Every audit event ID the administrator can read, across all pages.
async fn audit_ids(base: &Url, admin: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_AUDIT_PAGES {
        let mut target = at(base, "api/v1/audit");
        {
            let mut query = target.query_pairs_mut();
            query.append_pair("limit", "200");
            if let Some(cursor) = &cursor {
                query.append_pair("cursor", cursor);
            }
        }
        let page = send(plain_client().get(target).bearer_auth(admin)).await;
        assert_eq!(
            page.status,
            StatusCode::OK,
            "the administrator reads the audit log"
        );
        ids.extend(
            page.body["events"]
                .as_array()
                .expect("the audit page holds events")
                .iter()
                .map(|event| {
                    event["id"]
                        .as_str()
                        .expect("an audit event has an ID")
                        .to_owned()
                }),
        );
        match page.body["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => return ids,
        }
    }
    panic!("the audit log ends within the page limit");
}

/// Reads the rows the admin API reports for the users in `users`.
fn roster_of(users: &Value) -> Vec<Row> {
    users
        .as_array()
        .expect("the user list is an array")
        .iter()
        .map(|user| Row {
            id: user["id"].as_str().expect("a user has an ID").to_owned(),
            username: user["username"]
                .as_str()
                .expect("a user has a username")
                .to_owned(),
            enabled: user["enabled"].as_bool().expect("a user is enabled or not"),
            is_admin: user["is_admin"]
                .as_bool()
                .expect("a user is an admin or not"),
        })
        .collect()
}

/// Creates `name` through the administrator API and enrolls its passkey through the link. Returns the
/// user's ID and the passkey.
async fn enrolled(base: &Url, admin: &str, name: &str) -> (String, TestPasskey) {
    let (id, link) = create_user(base, admin, name).await;
    let passkey = register(
        base,
        "enroll/passkey/start",
        "enroll/passkey/finish",
        &json!({ "token": link }),
        &link,
    )
    .await;
    (id, passkey)
}

/// Resets an enrolled user's passkey through a reset link, and returns the replacement passkey.
async fn reset_passkey(base: &Url, admin: &str, user: &str) -> TestPasskey {
    let reset = admin_request(
        base,
        Method::POST,
        &format!("api/v1/users/{user}/reset"),
        admin,
        None,
    )
    .await;
    assert_eq!(reset.status, StatusCode::CREATED, "a reset link is issued");
    let token = token_in(
        reset.body["reset_url"]
            .as_str()
            .expect("the reset answer carries a link"),
    );
    register(
        base,
        "reset/passkey/start",
        "reset/passkey/finish",
        &json!({ "token": token }),
        &token,
    )
    .await
}

/// Makes the population. Alice is set up with the setup link. Bob is an ordinary user in one group,
/// with a live session, a second session that alice ends, a live and a revoked token pair, and a
/// first and rotated client secret for the confidential client. Carol is enrolled, given a refresh
/// token and disabled. Frank's passkey is replaced through a reset. Erin is created and deleted.
///
/// # Panics
///
/// Panics with a fixed label when the prior release refuses any step, which means the population is
/// not what the upgrade is tested against.
pub async fn populate(base: &Url, setup_token: &str) -> Population {
    let alice = register(
        base,
        "setup/passkey/start",
        "setup/passkey/finish",
        &json!({ "token": setup_token, "username": "alice", "display_name": "alice" }),
        setup_token,
    )
    .await;
    let alice_tokens = tokens_for(base, &session_for(base, &alice).await, ADMIN_SCOPE).await;
    let admin = access_of(&alice_tokens);
    let mut subjects = HashMap::from([("alice", subject_of(&alice_tokens))]);

    let (bob_id, bob) = enrolled(base, &admin, "bob").await;
    let group = create_group(base, &admin, ENGINEERING).await;
    let added = admin_request(
        base,
        Method::PUT,
        &format!("api/v1/groups/{group}/members/{bob_id}"),
        &admin,
        None,
    )
    .await;
    assert_eq!(added.status, StatusCode::OK, "bob joins the group");

    let record = bob_sessions_and_tokens(base, &admin, &bob, &bob_id).await;
    let bob_tokens = tokens_for(base, &record.live_session, RENEWABLE_SCOPE).await;
    subjects.insert("bob", subject_of(&bob_tokens));

    let (carol_id, carol) = enrolled(base, &admin, "carol").await;
    let carol_tokens = tokens_for(base, &session_for(base, &carol).await, RENEWABLE_SCOPE).await;
    subjects.insert("carol", subject_of(&carol_tokens));
    let carol_refresh = refresh_of(&carol_tokens);
    disable(base, &admin, &carol_id).await;

    let (frank_id, frank_replaced) = enrolled(base, &admin, "frank").await;
    let frank = reset_passkey(base, &admin, &frank_id).await;
    let frank_tokens = tokens_for(base, &session_for(base, &frank).await, PLAIN_SCOPE).await;
    subjects.insert("frank", subject_of(&frank_tokens));

    let (erin_id, _) = create_user(base, &admin, "erin").await;
    let deleted = admin_request(
        base,
        Method::DELETE,
        &format!("api/v1/users/{erin_id}"),
        &admin,
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "erin is deleted");

    let (ledger_id, ledger_first_secret, ledger_secret) = ledger(base, &admin).await;
    let roster = roster_of(&user_list(base, &admin).await);
    assert!(!roster.is_empty(), "the population holds users");
    let audit_ids = audit_ids(base, &admin).await;
    assert!(!audit_ids.is_empty(), "the population wrote audit events");

    Population {
        subjects,
        alice,
        bob,
        carol,
        frank,
        frank_replaced,
        bob_session: record.live_session,
        revoked_session: record.ended_session,
        pair_session: record.pair_session,
        bob_access: record.live_access,
        bob_refresh: record.live_refresh,
        revoked_access: record.revoked_access,
        revoked_refresh: record.revoked_refresh,
        carol_refresh,
        ledger_id,
        ledger_first_secret,
        ledger_secret,
        roster,
        audit_ids,
    }
}

/// Bob's sessions and tokens, as the population made them.
struct BobRecord {
    live_session: String,
    ended_session: String,
    pair_session: String,
    live_access: String,
    live_refresh: String,
    revoked_access: String,
    revoked_refresh: String,
}

/// Signs `bob` in again, and returns the cookie of the new session and its ID. The sign-in must make
/// exactly one session that was not there before.
async fn sign_in_again(
    base: &Url,
    admin: &str,
    bob: &TestPasskey,
    bob_id: &str,
) -> (String, String) {
    let before = session_ids(base, admin, bob_id).await;
    let cookie = session_for(base, bob).await;
    let fresh: Vec<String> = session_ids(base, admin, bob_id)
        .await
        .into_iter()
        .filter(|id| !before.contains(id))
        .collect();
    let Ok([id]) = <[String; 1]>::try_from(fresh) else {
        panic!("the sign-in made exactly one session");
    };
    (cookie, id)
}

/// Bob's sessions and tokens. Three sessions are made. The live one keeps the live pair. Alice ends the
/// second. The third is never ended, and it issues the tokens that are revoked at `/revoke`, so a
/// refused token can only be the result of that revoke. The revoked access token and refresh token
/// come from separate issuances, because revoking a refresh token ends its whole family.
async fn bob_sessions_and_tokens(
    base: &Url,
    admin: &str,
    bob: &TestPasskey,
    bob_id: &str,
) -> BobRecord {
    let (live_session, _) = sign_in_again(base, admin, bob, bob_id).await;
    let (ended_session, ended_id) = sign_in_again(base, admin, bob, bob_id).await;
    let (pair_session, _) = sign_in_again(base, admin, bob, bob_id).await;

    // Each revoke gets its own issuance from the same session. Revoking a refresh token ends its whole
    // family, access tokens included, so an access token from the refresh token's family would be
    // refused for the wrong reason.
    let access_pair = tokens_for(base, &pair_session, RENEWABLE_SCOPE).await;
    let revoked_access = access_of(&access_pair);
    let refresh_pair = tokens_for(base, &pair_session, RENEWABLE_SCOPE).await;
    let renewed = refresh(base, &refresh_of(&refresh_pair)).await;
    assert_eq!(
        renewed.status,
        StatusCode::OK,
        "the refresh token renews before it is revoked"
    );
    let revoked_refresh = refresh_of(&renewed.body);
    assert_eq!(
        userinfo(base, &revoked_access).await.status,
        StatusCode::OK,
        "the access token reads userinfo before it is revoked"
    );
    assert_eq!(
        revoke(base, &revoked_access).await.status,
        StatusCode::OK,
        "the access token is revoked"
    );
    assert_eq!(
        revoke(base, &revoked_refresh).await.status,
        StatusCode::OK,
        "the refresh token is revoked"
    );
    assert_eq!(
        account(base, &pair_session).await.status,
        StatusCode::OK,
        "the pair's session stays usable after its tokens are revoked"
    );

    let ended = admin_request(
        base,
        Method::DELETE,
        &format!("api/v1/users/{bob_id}/sessions/{ended_id}"),
        admin,
        None,
    )
    .await;
    assert_eq!(
        ended.status,
        StatusCode::OK,
        "alice ends bob's second session"
    );

    let live = tokens_for(base, &live_session, RENEWABLE_SCOPE).await;
    BobRecord {
        live_session,
        ended_session,
        pair_session,
        live_access: access_of(&live),
        live_refresh: refresh_of(&live),
        revoked_access,
        revoked_refresh,
    }
}

/// Disables a user through the administrator API.
async fn disable(base: &Url, admin: &str, user: &str) {
    let disabled = admin_request(
        base,
        Method::POST,
        &format!("api/v1/users/{user}/disable"),
        admin,
        None,
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK, "the user is disabled");
}

/// Registers the confidential client, rotates its secret once, and returns its ID, its first secret
/// and its rotated secret.
async fn ledger(base: &Url, admin: &str) -> (String, String, String) {
    let created = admin_request(
        base,
        Method::POST,
        "api/v1/clients",
        admin,
        Some(&json!({
            "name": LEDGER,
            "client_type": "confidential",
            "redirect_uris": [REDIRECT],
        })),
    )
    .await;
    assert_eq!(
        created.status,
        StatusCode::CREATED,
        "the administrator registers a confidential client"
    );
    let id = created.body["client"]["id"]
        .as_str()
        .expect("the client has an ID")
        .to_owned();
    let first = created.body["client_secret"]
        .as_str()
        .expect("a confidential client is given a secret")
        .to_owned();
    let rotated = admin_request(
        base,
        Method::POST,
        &format!("api/v1/clients/{id}/rotate-secret"),
        admin,
        None,
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK, "the client secret rotates");
    let current = rotated.body["client_secret"]
        .as_str()
        .expect("a rotation returns the new secret")
        .to_owned();
    assert!(current != first, "the rotation makes a new secret");
    (id, first, current)
}

impl Population {
    /// The live credentials as they were at backup time. Each database copy takes its own.
    #[must_use]
    pub fn live(&self) -> Live {
        Live {
            refresh: self.bob_refresh.clone(),
            access: self.bob_access.clone(),
        }
    }

    /// The subject a user had in the prior release, from the population's own sign-in. A name the
    /// population does not hold is a bug in the caller.
    pub fn subject(&self, name: &str) -> &str {
        self.subjects
            .get(name)
            .map(String::as_str)
            .expect("the population holds this user")
    }

    /// Whether the admin API's user list holds exactly the population's users, with the same IDs,
    /// usernames, enabled flags and admin flags, and no `erin`.
    fn roster_matches(&self, users: &Value) -> bool {
        let Some(listed) = users.as_array() else {
            return false;
        };
        listed.len() == self.roster.len()
            && !listed.iter().any(|user| user["username"] == "erin")
            && self.roster.iter().all(|row| {
                listed.iter().any(|user| {
                    user["id"] == row.id.as_str()
                        && user["username"] == row.username.as_str()
                        && user["enabled"] == row.enabled
                        && user["is_admin"] == row.is_admin
                })
            })
    }

    /// Asserts that a live credential is not one of the population's dead ones. A harness that passed
    /// the wrong credential would otherwise pass for the wrong reason.
    fn assert_live_is_ours(&self, live: &Live) {
        assert!(
            live.refresh != self.revoked_refresh && live.refresh != self.carol_refresh,
            "the live refresh token is the population's live one"
        );
    }

    /// Proves the population on `base`, which may be a candidate that upgraded the same data. It can
    /// run more than once on one database. The live refresh token rotates, and `live` takes the new
    /// one.
    pub async fn verify(&self, base: &Url, live: &mut Live) {
        self.assert_live_is_ours(live);
        let issuer = base.as_str().trim_end_matches('/');
        let alice_tokens =
            tokens_for(base, &session_for(base, &self.alice).await, ADMIN_SCOPE).await;
        assert_identity(&alice_tokens, issuer, self.subject("alice"));
        let admin = access_of(&alice_tokens);
        let users = user_list(base, &admin).await;
        assert!(
            self.roster_matches(&users),
            "the user list holds the same users, IDs and flags"
        );
        self.verify_ordinary_user(base, issuer).await;
        self.verify_ledger(base).await;
        self.verify_live_credentials(base, live).await;
        let present = audit_ids(base, &admin).await;
        assert!(
            self.audit_ids.iter().all(|id| present.contains(id)),
            "every audit event recorded by the population is still listed"
        );
    }

    /// Bob and frank sign in, and a replaced passkey and a disabled user's passkey are refused.
    async fn verify_ordinary_user(&self, base: &Url, issuer: &str) {
        let bob_tokens = tokens_for(base, &session_for(base, &self.bob).await, PLAIN_SCOPE).await;
        assert_identity(&bob_tokens, issuer, self.subject("bob"));
        let id = claims(
            bob_tokens["id_token"]
                .as_str()
                .expect("the token response carries an ID token"),
        );
        assert!(
            id["groups"].as_array().is_some_and(|groups| groups
                .iter()
                .any(|group| group.as_str() == Some(ENGINEERING))),
            "bob is in the engineering group"
        );
        let forbidden = admin_request(
            base,
            Method::GET,
            "api/v1/users",
            &access_of(&bob_tokens),
            None,
        )
        .await;
        assert_eq!(
            forbidden.status,
            StatusCode::FORBIDDEN,
            "an ordinary user cannot list users"
        );

        let frank_tokens =
            tokens_for(base, &session_for(base, &self.frank).await, PLAIN_SCOPE).await;
        assert_identity(&frank_tokens, issuer, self.subject("frank"));

        let replaced = sign_in(base, &self.frank_replaced).await;
        assert!(
            replaced.status.is_client_error() && replaced.set_cookie.is_none(),
            "a replaced passkey is refused without a session"
        );
        let disabled = sign_in(base, &self.carol).await;
        assert!(
            disabled.status.is_client_error() && disabled.set_cookie.is_none(),
            "a disabled user's passkey is refused without a session"
        );
    }

    /// The confidential client refuses the first secret, and exchanges a code with the current one.
    async fn verify_ledger(&self, base: &Url) {
        let first_code = code_for(base, &self.bob_session, &self.ledger_id, PLAIN_SCOPE).await;
        let refused = code_exchange(
            base,
            &first_code,
            &self.ledger_id,
            Some(&self.ledger_first_secret),
        )
        .await;
        assert_eq!(
            refused.status,
            StatusCode::UNAUTHORIZED,
            "the first client secret is refused"
        );
        assert!(
            refused.body["error"] == "invalid_client",
            "the first client secret is refused as an invalid client"
        );

        let code = code_for(base, &self.bob_session, &self.ledger_id, PLAIN_SCOPE).await;
        let exchanged =
            code_exchange(base, &code, &self.ledger_id, Some(&self.ledger_secret)).await;
        assert_eq!(
            exchanged.status,
            StatusCode::OK,
            "the current client secret exchanges a code"
        );
        assert!(
            subject_of(&exchanged.body) == self.subject("bob"),
            "the ledger exchange names bob"
        );
    }

    /// The live credentials, the revoked ones and the ended session.
    async fn verify_live_credentials(&self, base: &Url, live: &mut Live) {
        let page = account(base, &self.bob_session).await;
        assert_eq!(
            page.status,
            StatusCode::OK,
            "bob's recorded session opens the account page"
        );
        assert_eq!(
            userinfo(base, &live.access).await.status,
            StatusCode::OK,
            "the live access token reads userinfo"
        );
        let rotated = refresh(base, &live.refresh).await;
        assert_eq!(
            rotated.status,
            StatusCode::OK,
            "the live refresh token exchanges"
        );
        let next = refresh_of(&rotated.body);
        assert!(next != live.refresh, "the live refresh token rotates");
        live.refresh = next;
        live.access = access_of(&rotated.body);

        let ended = account(base, &self.revoked_session).await;
        assert!(
            ended.status.is_redirection()
                && ended
                    .location
                    .as_deref()
                    .is_some_and(|location| location.starts_with("/signin")),
            "the ended session goes to sign-in"
        );
        assert_eq!(
            account(base, &self.pair_session).await.status,
            StatusCode::OK,
            "the pair's session stays usable after its tokens are revoked"
        );
        assert_eq!(
            userinfo(base, &self.revoked_access).await.status,
            StatusCode::UNAUTHORIZED,
            "a revoked access token is refused"
        );
        assert_invalid_grant(
            &refresh(base, &self.revoked_refresh).await,
            "a revoked refresh token is refused",
        );
        assert_invalid_grant(
            &refresh(base, &self.carol_refresh).await,
            "a refresh token of a disabled user is refused",
        );
    }

    /// Revokes the live refresh token at `/revoke`. The population must be able to refuse it after.
    pub async fn revoke_live_refresh(&self, base: &Url, live: &Live) {
        self.assert_live_is_ours(live);
        let revoked = revoke(base, &live.refresh).await;
        assert_eq!(
            revoked.status,
            StatusCode::OK,
            "the live refresh token is revoked"
        );
    }

    /// Tries the live refresh token. `true` when it renews, and `false` only when the server refuses it
    /// as `invalid_grant`. Any other answer fails, so a server error is never read as a refusal.
    pub async fn refresh_works(&self, base: &Url, live: &mut Live) -> bool {
        self.assert_live_is_ours(live);
        let reply = refresh(base, &live.refresh).await;
        match reply.status {
            StatusCode::OK => {
                live.refresh = refresh_of(&reply.body);
                live.access = access_of(&reply.body);
                true
            }
            StatusCode::BAD_REQUEST => {
                assert_invalid_grant(&reply, "a spent refresh token is refused");
                false
            }
            _ => panic!("the refresh request gets an answer that renews or refuses"),
        }
    }
}

/// Asserts a 400 answer whose error is `invalid_grant`.
fn assert_invalid_grant(reply: &Reply, label: &str) {
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{label}");
    assert!(reply.body["error"] == "invalid_grant", "{label}");
}
