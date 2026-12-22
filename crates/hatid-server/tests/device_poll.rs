//! Device grant polling at `POST /token` (issue 22, checkpoint 2b; RFC 8628 sections 3.4 and 3.5), on both stores.
//!
//! A poll answers with tokens only when the grant is approved and the approval is still live. The grant is
//! consumed, the refresh successor is stored and `token.issued` is written in the same transaction, and the
//! tokens are sent only after that commit. A refusal changes nothing. Approvals are seeded through the public
//! store methods, a session is created by the store, and the timing fields are moved by a fixture so that no
//! case waits for an interval or an expiry. No assertion prints a token, a code or a response body.
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use axum::{
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::Request,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::*;
use hatid::ADMINS_GROUP;
use hatid::UserId;
use hatid_server::config::RateLimits;
use hatid_server::store::{
    AdminAuthority, AuditEvent, ClientRow, DeviceDecision, DeviceDecisionOutcome, NewUser,
    SecretHash, SessionActor, SessionRow, device_code_hash,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt as _;
use uuid::Uuid;

/// The grant type a device client sends at `/token`.
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// The form content type the token endpoint reads.
const FORM: &str = "application/x-www-form-urlencoded";
/// The secret every confidential client in this suite registers.
const SECRET: &str = "s3cret-poll";
/// The public device client.
const PUBLIC: &str = "poll-public";
/// The confidential device client.
const CONFIDENTIAL: &str = "poll-confidential";
/// A client registered without the device grant.
const NO_GRANT: &str = "poll-no-grant";
/// The administrator scope, registered on the device clients so membership decides it.
const ADMIN: &str = "hatid:admin";
/// The scopes every device client is registered for.
const REGISTERED_SCOPES: [&str; 5] = ["openid", "profile", "email", "offline_access", ADMIN];

/// One response: what the endpoint sets and what its body says. It has no `Debug`, so a failure never prints a
/// body, which can hold a token.
struct Reply {
    status: StatusCode,
    cache_control: Option<String>,
    www_authenticate: Option<String>,
    body: Value,
}

impl Reply {
    /// The OAuth error code the body names, or `""` when there is none.
    fn error(&self) -> &str {
        self.body["error"].as_str().unwrap_or("")
    }

    /// Whether the answer is the given status and error, with `no-store` set.
    fn is_refusal(&self, status: StatusCode, error: &str) -> bool {
        self.status == status
            && self.error() == error
            && self.cache_control.as_deref() == Some("no-store")
    }

    /// Whether the answer is a success with `no-store` set and an access token.
    fn is_tokens(&self) -> bool {
        self.status == StatusCode::OK
            && self.cache_control.as_deref() == Some("no-store")
            && self.body["access_token"]
                .as_str()
                .is_some_and(|text| !text.is_empty())
    }
}

/// Reads one response into a [`Reply`].
async fn reply(response: reqwest::Response) -> Reply {
    let header = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let cache_control = header(CACHE_CONTROL);
    let www_authenticate = header(WWW_AUTHENTICATE);
    let status = response.status();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Reply {
        status,
        cache_control,
        www_authenticate,
        body,
    }
}

/// Encodes form pairs, each value percent-encoded.
fn encode(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    serializer.finish()
}

/// The HTTP Basic credential for `id` and `secret`.
fn basic(id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
}

/// Posts a form to `path`, with an optional `Authorization` header.
async fn form(
    server: &TestServer,
    path: &str,
    authorization: Option<String>,
    pairs: &[(&str, &str)],
) -> Reply {
    let mut request = plain_client()
        .post(server.base.join(path).expect("endpoint path"))
        .header(CONTENT_TYPE, FORM)
        .body(encode(pairs));
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    reply(request.send().await.expect("send the request")).await
}

/// Registers the three device clients: a public one, a confidential one, and one without the device grant.
async fn register_clients(server: &TestServer) {
    let tenant = server.app_state.tenant.id.clone();
    let grants = json!(["authorization_code", "refresh_token", DEVICE_GRANT]).to_string();
    let scopes = json!(REGISTERED_SCOPES).to_string();
    let rows = [
        (PUBLIC, "public", None, grants.clone()),
        (
            CONFIDENTIAL,
            "confidential",
            Some(SecretHash::of(SECRET).as_str().to_owned()),
            grants,
        ),
        (
            NO_GRANT,
            "confidential",
            Some(SecretHash::of(SECRET).as_str().to_owned()),
            json!(["authorization_code", "refresh_token"]).to_string(),
        ),
    ];
    for (id, client_type, secret_hash, grant_types_json) in rows {
        server
            .app_state
            .store
            .upsert_client(
                &tenant,
                client_row(id, client_type, secret_hash, grant_types_json, &scopes),
            )
            .await
            .expect("register a device client");
    }
}

/// A device client row with the given identity, credential, grants and scopes.
fn client_row(
    id: &str,
    client_type: &str,
    secret_hash: Option<String>,
    grant_types_json: String,
    scopes_json: &str,
) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: None,
        id: id.to_owned(),
        name: format!("Device {id}"),
        client_type: client_type.to_owned(),
        secret_hash,
        redirect_uris_json: "[]".to_owned(),
        grant_types_json,
        scopes_json: scopes_json.to_owned(),
        skip_consent: true,
        post_logout_redirect_uris_json: "[]".to_owned(),
    }
}

/// A server on the default configuration, with the device clients registered. `None` for PostgreSQL when no
/// test database URL is set.
async fn start(backend: Backend) -> Option<TestServer> {
    let server = start_or_skip(backend).await?;
    register_clients(&server).await;
    Some(server)
}

/// Starts a device-client server whose client budget is `client` requests per window, on the clock `clock`.
async fn start_limited(backend: Backend, client: u32, clock: &ManualClock) -> Option<TestServer> {
    let limits = RateLimits {
        client,
        ..RateLimits::default()
    };
    let server = TestServer::try_start_with(
        backend,
        TestOptions {
            rate_limits: Some(limits),
            rate_clock: Some(clock.clock()),
            ..TestOptions::default()
        },
    )
    .await?;
    register_clients(&server).await;
    Some(server)
}

/// Starts a device grant as `client`, asking for `scope` when given. Returns the device code, which the test
/// holds; the user code is only ever typed by a person.
async fn started(server: &TestServer, client: &str, scope: Option<&str>) -> String {
    let mut pairs = vec![("client_id", client)];
    if client != PUBLIC {
        pairs.push(("client_secret", SECRET));
    }
    if let Some(scope) = scope {
        pairs.push(("scope", scope));
    }
    let reply = form(server, "device_authorization", None, &pairs).await;
    assert!(
        reply.status == StatusCode::OK,
        "the device initiation is answered 200"
    );
    reply.body["device_code"]
        .as_str()
        .expect("the initiation names a device code")
        .to_owned()
}

/// Polls `/token` for `device` as `client`, with the form credentials a confidential client sends.
async fn poll(server: &TestServer, client: &str, device: &str) -> Reply {
    let mut pairs = vec![
        ("grant_type", DEVICE_GRANT),
        ("device_code", device),
        ("client_id", client),
    ];
    if client != PUBLIC {
        pairs.push(("client_secret", SECRET));
    }
    form(server, "token", None, &pairs).await
}

/// Polls `/token` for `device` with an `Authorization` header, and no client credentials in the form.
async fn poll_basic(server: &TestServer, authorization: String, device: &str) -> Reply {
    form(
        server,
        "token",
        Some(authorization),
        &[("grant_type", DEVICE_GRANT), ("device_code", device)],
    )
    .await
}

/// Refreshes a token as the public client.
async fn refresh(server: &TestServer, token: &str) -> Reply {
    form(
        server,
        "token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", token),
            ("client_id", PUBLIC),
        ],
    )
    .await
}

/// The stored row of the grant for `device`, read from the database.
async fn row_of(server: &TestServer, device: &str) -> DeviceGrantRecord {
    let hash = device_code_hash(device);
    server
        .device_grant_rows()
        .await
        .into_iter()
        .find(|row| row.device_code_hash == hash.as_str())
        .expect("the grant is stored")
}

/// The state of the grant for `device`: `pending`, `approved`, `denied` or `consumed`.
async fn state_of(server: &TestServer, device: &str) -> String {
    row_of(server, device).await.state
}

/// The user row, read through the store.
async fn user_row(server: &TestServer, user: &UserId) -> hatid_server::store::UserRow {
    server
        .app_state
        .store
        .get_user(&server.app_state.tenant.id, user)
        .await
        .expect("read the user")
        .expect("the user exists")
}

/// A new enabled user.
async fn live_user(server: &TestServer, name: &str) -> UserId {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .create_user(
            &tenant,
            NewUser {
                username: format!("{name}-{}", Uuid::new_v4().simple()),
                email: None,
                email_verified: false,
                display_name: None,
            },
        )
        .await
        .expect("create the user")
        .id
}

/// A new user who belongs to the administrators group.
async fn live_admin(server: &TestServer, name: &str) -> UserId {
    let user = live_user(server, name).await;
    let tenant = server.app_state.tenant.id.clone();
    let group = server
        .app_state
        .store
        .ensure_group(&tenant, ADMINS_GROUP)
        .await
        .expect("the administrators group");
    server
        .app_state
        .store
        .add_member(&group, &user)
        .await
        .expect("make the user an administrator");
    user
}

/// A live session for `user`, created through the store. Its ID hash is the approval's session.
async fn live_session(server: &TestServer, user: &UserId) -> SecretHash {
    let hash = SecretHash::of(&format!("hatid:poll-session:{}", Uuid::new_v4()));
    server
        .app_state
        .store
        .create_session(SessionRow {
            id_hash: hash.clone(),
            tenant_id: server.app_state.tenant.id.clone(),
            user_id: user.clone(),
            created_at: OffsetDateTime::now_utc(),
            expires_at: OffsetDateTime::now_utc() + Duration::hours(1),
        })
        .await
        .expect("create the session");
    hash
}

/// One decision on the grant for `device`, made as `user` through `session` at the user's current generation.
async fn decide(
    server: &TestServer,
    device: &str,
    user: &UserId,
    session: &SecretHash,
    decision: DeviceDecision,
) -> DeviceDecisionOutcome {
    let user_code = SecretHash::from_hex(&row_of(server, device).await.user_code_hash)
        .expect("the stored user code digest parses");
    let generation = user_row(server, user).await.access_generation;
    server
        .app_state
        .store
        .decide_device_grant(
            &server.app_state.tenant.id,
            &user_code,
            session,
            generation,
            decision,
        )
        .await
        .expect("a decision is an outcome, not an error")
}

/// Starts a grant, has `user` approve it through a fresh session, and makes the next poll due. Returns the device
/// code and the session.
async fn approved(
    server: &TestServer,
    client: &str,
    scope: &str,
    user: &UserId,
) -> (String, SecretHash) {
    let device = started(server, client, Some(scope)).await;
    let session = live_session(server, user).await;
    let outcome = decide(server, &device, user, &session, DeviceDecision::Approve).await;
    assert!(
        matches!(outcome, DeviceDecisionOutcome::Approved { .. }),
        "the approval is granted"
    );
    make_due(server, &device).await;
    (device, session)
}

/// Moves the next poll of `device` to now, and keeps it live.
async fn make_due(server: &TestServer, device: &str) {
    let now = OffsetDateTime::now_utc();
    server
        .set_device_grant_times_for_tests(
            &device_code_hash(device),
            now - Duration::seconds(1),
            now + Duration::seconds(600),
        )
        .await;
}

/// Moves the expiry of `device` into the past, and makes its next poll due.
async fn expire(server: &TestServer, device: &str) {
    let now = OffsetDateTime::now_utc();
    server
        .set_device_grant_times_for_tests(
            &device_code_hash(device),
            now - Duration::seconds(1),
            now - Duration::seconds(1),
        )
        .await;
}

/// Verifies a token against the published JWKS, for `audience`, and returns its claims. The token must carry the
/// issuer, the audience, a subject and an expiry, and its signature must verify.
async fn verified(server: &TestServer, token: &str, audience: &str) -> Value {
    let jwks = plain_client()
        .get(server.base.join("/jwks").expect("jwks path"))
        .send()
        .await
        .expect("request the JWKS")
        .json::<Value>()
        .await
        .expect("JWKS JSON");
    let kid = jsonwebtoken::decode_header(token)
        .expect("the token has a header")
        .kid
        .expect("the token names its key");
    let key = jwks["keys"]
        .as_array()
        .expect("the JWKS lists keys")
        .iter()
        .find(|key| key["kid"] == kid)
        .expect("the JWKS publishes the key the token names");
    let decoding = DecodingKey::from_ec_components(
        key["x"].as_str().expect("x coordinate"),
        key["y"].as_str().expect("y coordinate"),
    )
    .expect("a P-256 key");
    let issuer = server.base.as_str().trim_end_matches('/');
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[audience]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    jsonwebtoken::decode::<Value>(token, &decoding, &validation)
        .expect("the token verifies against the JWKS")
        .claims
}

/// Asserts a refusal with the given status and OAuth error, `no-store` set. The message names only the case.
fn assert_refusal(reply: &Reply, status: StatusCode, error: &str, case: &str) {
    assert!(
        reply.is_refusal(status, error),
        "{case}: the refusal has the expected status, error and no-store"
    );
}

/// Asserts the grant is still in `state`, so the refusal changed nothing.
async fn assert_state(server: &TestServer, device: &str, state: &str, case: &str) {
    assert!(
        state_of(server, device).await == state,
        "{case}: the stored grant is unchanged"
    );
}

/// Asserts that a successful answer carries an ID token with the subject, the session and `auth_time`, and no nonce.
fn assert_id_claims(id: &Value, user: &UserId, client: &str, sid: &str) {
    assert!(
        id["sub"].as_str() == Some(user.0.to_string().as_str()),
        "the ID token names the approving user"
    );
    assert!(
        id["aud"].as_str() == Some(client),
        "the ID token names the client"
    );
    assert!(
        id["sid"].as_str() == Some(sid),
        "the ID token carries the approving session"
    );
    assert!(id["auth_time"].is_i64(), "the ID token carries auth_time");
    assert!(id.get("nonce").is_none(), "the device flow has no nonce");
}

/// Asserts that `token` carries `expected` as its scope and the approving session as `sid`.
fn assert_access_claims(access: &Value, user: &UserId, client: &str, expected: &str) -> String {
    assert!(
        access["sub"].as_str() == Some(user.0.to_string().as_str()),
        "the access token names the approving user"
    );
    assert!(
        access["aud"].as_str() == Some(client),
        "the access token names the client"
    );
    assert!(
        access["scope"].as_str() == Some(expected),
        "the access token carries exactly the approved scope"
    );
    let sid = access["sid"].as_str().unwrap_or("").to_owned();
    assert!(
        !sid.is_empty(),
        "the access token carries the approving session"
    );
    sid
}

/// RFC 8628 §3.4 and §3.5 and the approval: a public client polls an approval once and receives verified tokens with
/// the approved scope, the approving user and session, and no nonce. The grant is then consumed.
async fn public_client_polls_an_approval_once_and_gets_verified_tokens(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let user = live_user(&server, "pat").await;
    let (device, _session) = approved(&server, PUBLIC, "openid profile email", &user).await;

    let start = OffsetDateTime::now_utc().unix_timestamp();
    let reply = poll(&server, PUBLIC, &device).await;
    let end = OffsetDateTime::now_utc().unix_timestamp();
    assert!(
        reply.is_tokens(),
        "the approved poll is answered 200 with tokens"
    );
    assert!(
        reply.body["token_type"].as_str() == Some("Bearer"),
        "the token type is Bearer"
    );
    assert!(
        reply.body["scope"].as_str() == Some("openid profile email"),
        "the response carries the approved scope"
    );
    assert!(
        reply.body.get("refresh_token").is_none(),
        "no refresh token without offline_access"
    );
    let access_text = reply.body["access_token"].as_str().unwrap_or("");
    let id_text = reply.body["id_token"].as_str().unwrap_or("");
    let access = verified(&server, access_text, PUBLIC).await;
    let id = verified(&server, id_text, PUBLIC).await;
    let exp = access["exp"].as_i64().expect("signed exp");
    let iat = access["iat"].as_i64().expect("signed iat");
    assert_eq!(exp - iat, 600, "the signed lifetime is 600 seconds");
    let remaining = reply.body["expires_in"]
        .as_i64()
        .expect("remaining lifetime");
    assert!(
        (exp - end).clamp(1, 600) <= remaining && remaining <= (exp - start).clamp(1, 600),
        "expires_in is the lifetime left on the signed token at the response clock"
    );
    let sid = assert_access_claims(&access, &user, PUBLIC, "openid profile email");
    assert_id_claims(&id, &user, PUBLIC, &sid);
    assert_state(&server, &device, "consumed", "the approved poll").await;

    let again = poll(&server, PUBLIC, &device).await;
    assert_refusal(
        &again,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "a second poll",
    );
    assert!(!again.is_tokens(), "a second poll issues nothing");
}

/// Minimal and broader approved grants disclose only claims allowed by their scopes.
async fn device_claims_follow_approved_scope(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let user = live_admin(&server, "device-claims").await;
    for (scope, profile) in [
        ("openid", false),
        ("openid hatid:admin", false),
        ("openid profile hatid:admin", true),
    ] {
        let (device, _) = approved(&server, PUBLIC, scope, &user).await;
        let result = poll(&server, PUBLIC, &device).await;
        assert!(result.is_tokens(), "approved device grant succeeds");
        assert!(
            result.body["scope"].as_str() == Some(scope),
            "approved scope is retained"
        );
        let id = verified(
            &server,
            result.body["id_token"].as_str().expect("ID token"),
            PUBLIC,
        )
        .await;
        assert!(
            id.get("preferred_username").is_some() == profile,
            "profile controls username"
        );
        assert!(
            id.get("email").is_none(),
            "email omitted without email scope"
        );
        assert!(
            id.get("groups").is_none(),
            "groups omitted without groups scope"
        );
    }
}

/// `offline_access` gives a refresh token that refreshes. A second grant for the same user has its own family: its
/// refresh survives the replay of the first family's rotated token.
async fn offline_access_refreshes_and_sibling_grants_stay_independent(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let user = live_user(&server, "quinn").await;
    let (first, _) = approved(&server, PUBLIC, "openid offline_access", &user).await;
    let (second, _) = approved(&server, PUBLIC, "openid offline_access", &user).await;

    let one = poll(&server, PUBLIC, &first).await;
    assert!(one.is_tokens(), "the first poll issues tokens");
    let first_refresh = one.body["refresh_token"].as_str().unwrap_or("").to_owned();
    assert!(
        !first_refresh.is_empty(),
        "offline_access issues a refresh token"
    );
    let two = poll(&server, PUBLIC, &second).await;
    assert!(two.is_tokens(), "the second poll issues tokens");
    let second_refresh = two.body["refresh_token"].as_str().unwrap_or("").to_owned();
    assert!(
        !second_refresh.is_empty(),
        "the second grant also issues a refresh token"
    );

    let rotated = refresh(&server, &first_refresh).await;
    assert!(rotated.is_tokens(), "the refresh token refreshes");
    let rotated_refresh = rotated.body["refresh_token"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    assert!(
        !rotated_refresh.is_empty(),
        "the refresh rotates to a new refresh token"
    );

    let replay = refresh(&server, &first_refresh).await;
    assert!(
        !replay.is_tokens(),
        "a rotated token presented again is refused"
    );
    let sibling = refresh(&server, &second_refresh).await;
    assert!(
        sibling.is_tokens(),
        "the sibling grant's refresh survives the replay"
    );
}

/// A too-early poll is `slow_down`. A due poll before approval is `authorization_pending`. Once the expiry passes, the
/// answer is `expired_token`, and that is terminal.
async fn pending_then_slow_down_then_expiry(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let device = started(&server, PUBLIC, Some("openid")).await;

    let early = poll(&server, PUBLIC, &device).await;
    assert_refusal(
        &early,
        StatusCode::BAD_REQUEST,
        "slow_down",
        "a poll before the interval",
    );
    assert!(
        row_of(&server, &device).await.interval_secs == 15,
        "slow_down persists the interval raised by 5 seconds"
    );
    make_due(&server, &device).await;

    let pending = poll(&server, PUBLIC, &device).await;
    assert_refusal(
        &pending,
        StatusCode::BAD_REQUEST,
        "authorization_pending",
        "a due poll before approval",
    );
    assert_state(&server, &device, "pending", "the pending poll").await;
    assert!(
        row_of(&server, &device).await.interval_secs == 15,
        "a pending answer leaves the persisted interval unchanged"
    );

    expire(&server, &device).await;
    let expired = poll(&server, PUBLIC, &device).await;
    assert_refusal(
        &expired,
        StatusCode::BAD_REQUEST,
        "expired_token",
        "a poll after expiry",
    );
    let again = poll(&server, PUBLIC, &device).await;
    assert_refusal(
        &again,
        StatusCode::BAD_REQUEST,
        "expired_token",
        "a repeat poll after expiry",
    );
}

/// A denied grant is `access_denied` on every poll until expiry, and then `expired_token`. It issues nothing.
async fn denied_grant_is_access_denied_until_expiry(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let user = live_user(&server, "dana").await;
    let device = started(&server, PUBLIC, Some("openid")).await;
    let session = live_session(&server, &user).await;
    let outcome = decide(&server, &device, &user, &session, DeviceDecision::Deny).await;
    assert!(
        matches!(outcome, DeviceDecisionOutcome::Denied),
        "the grant is denied"
    );
    make_due(&server, &device).await;

    let first = poll(&server, PUBLIC, &device).await;
    assert_refusal(
        &first,
        StatusCode::BAD_REQUEST,
        "access_denied",
        "a poll after denial",
    );
    make_due(&server, &device).await;
    let second = poll(&server, PUBLIC, &device).await;
    assert_refusal(
        &second,
        StatusCode::BAD_REQUEST,
        "access_denied",
        "a repeat poll after denial",
    );
    assert_state(&server, &device, "denied", "the denied poll").await;

    expire(&server, &device).await;
    let expired = poll(&server, PUBLIC, &device).await;
    assert_refusal(
        &expired,
        StatusCode::BAD_REQUEST,
        "expired_token",
        "a poll after denial and expiry",
    );
}

/// A missing device code is `invalid_request`. An unknown code, and another client's code, are `invalid_grant`, and
/// the stored grant is unchanged, including its interval.
async fn unknown_missing_and_foreign_codes_change_nothing(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let device = started(&server, PUBLIC, Some("openid")).await;
    make_due(&server, &device).await;
    let interval_before = row_of(&server, &device).await.interval_secs;

    let missing = form(
        &server,
        "token",
        None,
        &[("grant_type", DEVICE_GRANT), ("client_id", PUBLIC)],
    )
    .await;
    assert_refusal(
        &missing,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a missing device code",
    );

    let unknown = Uuid::new_v4().to_string();
    let unknown_reply = poll(&server, PUBLIC, &unknown).await;
    assert_refusal(
        &unknown_reply,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "an unknown code",
    );

    let foreign = poll(&server, CONFIDENTIAL, &device).await;
    assert_refusal(
        &foreign,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "another client's code",
    );
    assert_state(&server, &device, "pending", "a foreign poll").await;
    assert!(
        row_of(&server, &device).await.interval_secs == interval_before,
        "a foreign poll leaves the interval unchanged"
    );
}

/// Authentication comes before the grant: a client without the device grant is `unauthorized_client`, and a bad
/// secret is `invalid_client` with a Basic challenge. Neither refusal spends an approved grant, and the right client
/// then receives its tokens.
async fn unregistered_grant_and_bad_secret_are_refused_before_the_grant(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let user = live_user(&server, "rhea").await;
    let (device, _session) = approved(&server, CONFIDENTIAL, "openid profile", &user).await;

    let no_grant = poll(&server, NO_GRANT, &device).await;
    assert_refusal(
        &no_grant,
        StatusCode::BAD_REQUEST,
        "unauthorized_client",
        "a client without the grant",
    );

    let bad = poll_basic(&server, basic(CONFIDENTIAL, "wrong-secret"), &device).await;
    assert_refusal(
        &bad,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "a bad secret",
    );
    assert!(
        bad.www_authenticate.as_deref() == Some("Basic"),
        "a Basic client that fails authentication is challenged"
    );
    assert_state(&server, &device, "approved", "the refused polls").await;

    let good = poll_basic(&server, basic(CONFIDENTIAL, SECRET), &device).await;
    assert!(good.is_tokens(), "the right secret receives the tokens");
}

/// After approval, a rotated secret refuses the old secret, and a dropped client scope is `invalid_scope`. Neither
/// refusal spends the approval.
async fn rotated_secret_and_dropped_scope_refuse_an_approval_and_spend_nothing(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let user = live_user(&server, "sam").await;
    let (device, _session) = approved(&server, CONFIDENTIAL, "openid profile", &user).await;
    let tenant = server.app_state.tenant.id.clone();

    let mut row = server
        .app_state
        .store
        .get_client(&tenant, CONFIDENTIAL)
        .await
        .expect("read the client")
        .expect("the client exists");
    let rotated = "rotated-secret";
    row.secret_hash = Some(SecretHash::of(rotated).as_str().to_owned());
    server
        .app_state
        .store
        .upsert_client(&tenant, row.clone())
        .await
        .expect("rotate the secret");

    let old = poll(&server, CONFIDENTIAL, &device).await;
    assert_refusal(
        &old,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "the old secret",
    );
    assert_state(&server, &device, "approved", "the old-secret poll").await;

    row.secret_hash = Some(SecretHash::of(rotated).as_str().to_owned());
    row.scopes_json = json!(["openid", "email"]).to_string();
    server
        .app_state
        .store
        .upsert_client(&tenant, row)
        .await
        .expect("drop the profile scope");
    let dropped = form(
        &server,
        "token",
        None,
        &[
            ("grant_type", DEVICE_GRANT),
            ("device_code", device.as_str()),
            ("client_id", CONFIDENTIAL),
            ("client_secret", rotated),
        ],
    )
    .await;
    assert_refusal(
        &dropped,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
        "a dropped client scope",
    );
    assert_state(&server, &device, "approved", "the dropped-scope poll").await;
}

/// A user disabled after approval is `access_denied`, and nothing is issued. The row stays approved.
async fn disabled_user_after_approval_is_access_denied(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let user = live_user(&server, "theo").await;
    let (device, _session) = approved(&server, PUBLIC, "openid", &user).await;
    let tenant = server.app_state.tenant.id.clone();
    let admin = live_admin(&server, "ops").await;
    let authority = AdminAuthority {
        admin: admin.clone(),
        access_generation: user_row(&server, &admin).await.access_generation,
        session: None,
        access: None,
    };
    server
        .app_state
        .store
        .set_user_enabled_audited(
            &tenant,
            &user,
            false,
            &authority,
            AuditEvent {
                actor: Some(admin),
                action: "user.disabled".to_owned(),
                detail: json!({}),
            },
        )
        .await
        .expect("disable the user");

    let reply = poll(&server, PUBLIC, &device).await;
    assert_refusal(
        &reply,
        StatusCode::BAD_REQUEST,
        "access_denied",
        "a disabled approver",
    );
    assert!(!reply.is_tokens(), "a disabled approver receives no tokens");
    assert_state(&server, &device, "approved", "the disabled-user poll").await;
}

/// `hatid:admin` is issued when the approving user is an administrator at approval, and the token carries it.
async fn admin_scope_is_issued_to_a_member_at_approval(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let member = live_admin(&server, "root").await;
    let (device, _session) = approved(&server, PUBLIC, "openid hatid:admin", &member).await;

    let reply = poll(&server, PUBLIC, &device).await;
    assert!(reply.is_tokens(), "the administrator's poll issues tokens");
    let access = verified(
        &server,
        reply.body["access_token"].as_str().unwrap_or(""),
        PUBLIC,
    )
    .await;
    assert_access_claims(&access, &member, PUBLIC, "openid hatid:admin");
}

/// #16 linkage: the refresh token is bound to the approving session. Revoking that session ends the refresh, and the
/// refusal is `invalid_grant`.
async fn revoking_the_approving_session_ends_its_refresh_token(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let user = live_user(&server, "uma").await;
    let (device, _session) = approved(&server, PUBLIC, "openid offline_access", &user).await;
    let issued = poll(&server, PUBLIC, &device).await;
    assert!(issued.is_tokens(), "the poll issues tokens");
    let refresh_text = issued.body["refresh_token"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    let access = verified(
        &server,
        issued.body["access_token"].as_str().unwrap_or(""),
        PUBLIC,
    )
    .await;
    let sid = Uuid::parse_str(access["sid"].as_str().unwrap_or("")).expect("the sid is a UUID");

    let tenant = server.app_state.tenant.id.clone();
    let admin = live_admin(&server, "ops").await;
    let authority = AdminAuthority {
        admin: admin.clone(),
        access_generation: user_row(&server, &admin).await.access_generation,
        session: None,
        access: None,
    };
    server
        .app_state
        .store
        .revoke_session_audited(
            &tenant,
            &user,
            sid,
            SessionActor::Admin(&authority),
            AuditEvent {
                actor: Some(admin),
                action: "session.revoked".to_owned(),
                detail: json!({}),
            },
        )
        .await
        .expect("revoke the approving session");

    let refused = refresh(&server, &refresh_text).await;
    assert_refusal(
        &refused,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "a refresh after the session ends",
    );
}

/// Each HTTP request spends one unit of the client budget, including the poll that issues: the initiation, the issuing
/// poll and one refused poll fit a budget of three, and the next request is throttled.
async fn each_request_is_charged_once_against_the_client_budget(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let Some(server) = start_limited(backend, 3, &clock).await else {
        return;
    };
    let user = live_user(&server, "vic").await;
    let session = live_session(&server, &user).await;
    let device = started(&server, PUBLIC, Some("openid")).await;
    let outcome = decide(&server, &device, &user, &session, DeviceDecision::Approve).await;
    assert!(
        matches!(outcome, DeviceDecisionOutcome::Approved { .. }),
        "the grant is approved"
    );
    make_due(&server, &device).await;

    let issued = poll(&server, PUBLIC, &device).await;
    assert!(issued.is_tokens(), "the issuing poll is not throttled");
    let refused = poll(&server, PUBLIC, &device).await;
    assert_refusal(
        &refused,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "a poll after issue",
    );
    let throttled = poll(&server, PUBLIC, &device).await;
    assert!(
        throttled.status == StatusCode::TOO_MANY_REQUESTS,
        "the fourth request in the window is throttled"
    );
}

/// A non-form body, and a device code that is never stored, are refused with safe OAuth errors. A long code is not
/// echoed.
async fn malformed_and_oversize_polls_are_refused(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let json_body = plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(CONTENT_TYPE, "application/json")
        .body(
            json!({"grant_type": DEVICE_GRANT, "device_code": "x", "client_id": PUBLIC})
                .to_string(),
        )
        .send()
        .await
        .expect("send the request");
    let json_reply = reply(json_body).await;
    assert_refusal(
        &json_reply,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a JSON body",
    );

    let long = "a".repeat(4096);
    let oversize = poll(&server, PUBLIC, &long).await;
    assert_refusal(
        &oversize,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "a long unknown code",
    );
    assert!(
        !oversize.body.to_string().contains(&"a".repeat(40)),
        "the refusal does not echo the code"
    );
}

/// Send the complete oversized form through the production router without a socket.
async fn oversized_poll(server: &TestServer, excessive: &str) -> Reply {
    let mut request = Request::post("/token")
        .header(CONTENT_TYPE, FORM)
        .body(Body::from(encode(&[
            ("grant_type", DEVICE_GRANT),
            ("device_code", excessive),
            ("client_id", PUBLIC),
        ])))
        .expect("build oversized request");
    request
        .extensions_mut()
        .insert(ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            12345,
        ))));
    let response = hatid_server::web::router(server.app_state.clone())
        .oneshot(request)
        .await
        .expect("route oversized request");
    let status = response.status();
    let cache_control = response
        .headers()
        .get(CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("read refusal");
    Reply {
        status,
        cache_control,
        www_authenticate: None,
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
    }
}

/// Malformed requests are refused with safe OAuth errors and spend nothing: a duplicated parameter, a wrong content
/// type, a bad secret that comes before any grant check, and a device code longer than the endpoint reads. The
/// approved grant then still issues.
async fn malformed_polls_are_refused_and_spend_nothing(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let user = live_user(&server, "wren").await;
    let (device, _session) = approved(&server, PUBLIC, "openid", &user).await;

    let duplicated = form(
        &server,
        "token",
        None,
        &[
            ("grant_type", DEVICE_GRANT),
            ("device_code", device.as_str()),
            ("device_code", device.as_str()),
            ("client_id", PUBLIC),
        ],
    )
    .await;
    assert_refusal(
        &duplicated,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a duplicated parameter",
    );

    let text_plain = plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(CONTENT_TYPE, "text/plain")
        .body(encode(&[
            ("grant_type", DEVICE_GRANT),
            ("device_code", device.as_str()),
            ("client_id", PUBLIC),
        ]))
        .send()
        .await
        .expect("send the request");
    assert_refusal(
        &reply(text_plain).await,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a form body sent as text/plain",
    );

    let bad_secret_no_code = form(
        &server,
        "token",
        None,
        &[
            ("grant_type", DEVICE_GRANT),
            ("client_id", CONFIDENTIAL),
            ("client_secret", "wrong-secret"),
        ],
    )
    .await;
    assert_refusal(
        &bad_secret_no_code,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "a bad secret with no device code is refused before the grant",
    );

    // A device code no endpoint reads: longer than the default form limit. The shared body limit and its mapping
    // are unchanged, so the answer is the existing `invalid_request`, with no echo.
    let excessive = "a".repeat(3 * 1024 * 1024);
    let too_long = oversized_poll(&server, &excessive).await;
    assert_refusal(
        &too_long,
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "a device code longer than the body limit",
    );
    assert!(
        !too_long.body.to_string().contains(&"a".repeat(40)),
        "the refusal does not echo the code"
    );

    assert_state(&server, &device, "approved", "the malformed polls").await;
    let issued = poll(&server, PUBLIC, &device).await;
    assert!(
        issued.is_tokens(),
        "the approved grant still issues after the refusals"
    );
}

/// A throttled poll is refused before any grant is read, and spends nothing: the approved grant stays approved and
/// issues once the client's window has passed. The clock is moved by the test, so nothing waits.
async fn throttled_polls_spend_nothing_and_the_grant_still_issues(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    // A budget of one: the initiation uses it, so the first poll is throttled.
    let Some(server) = start_limited(backend, 1, &clock).await else {
        return;
    };
    let user = live_user(&server, "xan").await;
    let (device, _session) = approved(&server, PUBLIC, "openid", &user).await;

    let throttled = poll(&server, PUBLIC, &device).await;
    assert!(
        throttled.status == StatusCode::TOO_MANY_REQUESTS,
        "the poll over the client budget is throttled"
    );
    assert_state(&server, &device, "approved", "the throttled poll").await;

    clock.advance(Duration::minutes(16));
    let issued = poll(&server, PUBLIC, &device).await;
    assert!(
        issued.is_tokens(),
        "the approved grant issues after the window passes"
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
    public_client_polls_an_approval_once_and_gets_verified_tokens,
    device_claims_follow_approved_scope,
    offline_access_refreshes_and_sibling_grants_stay_independent,
    pending_then_slow_down_then_expiry,
    denied_grant_is_access_denied_until_expiry,
    unknown_missing_and_foreign_codes_change_nothing,
    unregistered_grant_and_bad_secret_are_refused_before_the_grant,
    rotated_secret_and_dropped_scope_refuse_an_approval_and_spend_nothing,
    disabled_user_after_approval_is_access_denied,
    admin_scope_is_issued_to_a_member_at_approval,
    revoking_the_approving_session_ends_its_refresh_token,
    each_request_is_charged_once_against_the_client_budget,
    malformed_and_oversize_polls_are_refused,
    malformed_polls_are_refused_and_spend_nothing,
    throttled_polls_spend_nothing_and_the_grant_still_issues,
);
