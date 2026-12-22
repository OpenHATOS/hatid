//! Checks for the admin signing-key routes, `GET /api/v1/keys` and `POST /api/v1/keys/{kid}/rotate`, and
//! for the client ID token algorithm that the admin client routes accept.
//!
//! Administrators sign in through the normal flow, and every request is raw HTTP against a real test
//! server. The store is read only to pair each response with what was stored. Every case runs on SQLite,
//! and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.
//!
//! The key-route cases need routes that do not exist yet, so they fail until they do. The client cases
//! cover wiring that is already in place and must pass.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use common::*;
use hatid::{ADMIN_SCOPE, ADMINS_GROUP, CLI_CLIENT_ID, UserId};
use hatid_server::crypto::key_material::{self, SigningAlg};
use hatid_server::crypto::master_key::MasterKey;
use hatid_server::store::{AuditRow, ClientRow, SigningKeyRow};
use reqwest::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

/// Asks for the admin scope, which the server grants only to administrators.
const ADMIN_REQUEST: &str = "openid profile groups hatid:admin";
/// Asks for the same identity without the admin scope.
const PLAIN_REQUEST: &str = "openid profile groups";
/// The loopback redirect the built-in CLI client registers. Any port matches.
const CLI_REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// An HTTPS redirect for the applications this file registers.
const APP_REDIRECT: &str = "https://app.example.test/callback";

/// A response from the server, reduced to what the checks need.
struct Reply {
    status: StatusCode,
    cache_control: Option<String>,
    www_authenticate: Option<String>,
    location: Option<String>,
    body: Value,
}

async fn reply(response: reqwest::Response) -> Reply {
    let header = |name: reqwest::header::HeaderName| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let status = response.status();
    let cache_control = header(CACHE_CONTROL);
    let www_authenticate = header(WWW_AUTHENTICATE);
    let location = header(LOCATION);
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Reply {
        status,
        cache_control,
        www_authenticate,
        location,
        body,
    }
}

/// One request to the admin API, with an optional `Authorization` header and JSON body.
async fn api(
    server: &TestServer,
    method: Method,
    path: &str,
    authorization: Option<&str>,
    body: Option<Value>,
) -> Reply {
    let mut request = plain_client().request(method, server.base.join(path).expect("admin path"));
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    reply(request.send().await.expect("send the admin request")).await
}

/// Posts a form to `/token`, without client authentication.
async fn post_token_form(server: &TestServer, pairs: &[(&str, &str)]) -> Reply {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    reply(
        plain_client()
            .post(server.base.join("/token").expect("token path"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(serializer.finish())
            .send()
            .await
            .expect("send the token request"),
    )
    .await
}

/// The `Authorization: Bearer` value for an access token that `session` obtains through the built-in CLI
/// client with `scope`. Only an administrator's session receives `hatid:admin`.
async fn admin_bearer(server: &TestServer, session: &reqwest::Client, scope: &str) -> String {
    let mut url = Url::parse("http://localhost/authorize").expect("a URL");
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", CLI_REDIRECT),
        ("scope", scope),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let path = format!("/authorize?{}", url.query().unwrap_or_default());
    let granted = reply(
        session
            .get(server.base.join(&path).expect("authorize path"))
            .send()
            .await
            .expect("send /authorize"),
    )
    .await;
    assert_eq!(granted.status, StatusCode::FOUND);
    let code = granted
        .location
        .as_deref()
        .and_then(|location| server.base.join(location).ok())
        .and_then(|target| {
            target
                .query_pairs()
                .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        })
        .expect("the redirect carries a code");
    let issued = post_token_form(
        server,
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", CLI_REDIRECT),
            ("code_verifier", VERIFIER),
            ("client_id", CLI_CLIENT_ID),
        ],
    )
    .await;
    assert_eq!(issued.status, StatusCode::OK);
    format!(
        "Bearer {}",
        issued.body["access_token"]
            .as_str()
            .expect("the token response carries an access token")
    )
}

/// An access token that this server's key signs with `subject` and `scope`. It stands in for a token whose
/// subject the store does not confirm as an administrator.
fn sign_access_token(server: &TestServer, subject: &str, scope: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_secs();
    let claims = json!({
        "iss": server.base.as_str().trim_end_matches('/'),
        "sub": subject,
        "aud": CLI_CLIENT_ID,
        "exp": i64::try_from(now).expect("the clock fits an i64") + 600,
        "iat": now,
        "scope": scope,
        "client_id": CLI_CLIENT_ID,
        "jti": "forged",
    });
    let token = server
        .app_state
        .keyring
        .sign(&claims)
        .expect("sign the test token");
    format!("Bearer {token}")
}

/// `GET /api/v1/keys`.
async fn keys_list(server: &TestServer, authorization: Option<&str>) -> Reply {
    api(server, Method::GET, "/api/v1/keys", authorization, None).await
}

/// `POST /api/v1/keys/{kid}/rotate`, with no body.
async fn keys_rotate(server: &TestServer, authorization: Option<&str>, kid: &str) -> Reply {
    api(
        server,
        Method::POST,
        &format!("/api/v1/keys/{kid}/rotate"),
        authorization,
        None,
    )
    .await
}

/// The administrator's user ID, read from `GET /api/v1/whoami`.
async fn whoami_id(server: &TestServer, authorization: &str) -> UserId {
    let whoami = api(
        server,
        Method::GET,
        "/api/v1/whoami",
        Some(authorization),
        None,
    )
    .await;
    assert_eq!(whoami.status, StatusCode::OK);
    serde_json::from_value(whoami.body["user"]["id"].clone()).expect("the administrator's user ID")
}

/// The ID of the `hatid-admins` group, read from the admin API.
async fn admins_group_id(server: &TestServer, authorization: &str) -> String {
    let groups = api(
        server,
        Method::GET,
        "/api/v1/groups",
        Some(authorization),
        None,
    )
    .await;
    assert_eq!(groups.status, StatusCode::OK);
    groups
        .body
        .as_array()
        .and_then(|groups| {
            groups
                .iter()
                .find(|group| group["name"] == ADMINS_GROUP)
                .and_then(|group| group["id"].as_str().map(str::to_owned))
        })
        .expect("the tenant has hatid-admins")
}

/// The keys the store holds for the test tenant, ordered by creation time and then `kid`.
async fn stored_keys(server: &TestServer) -> Vec<SigningKeyRow> {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .signing_keys(&tenant, None)
        .await
        .expect("read the signing keys")
}

/// The stored key with `kid`.
async fn stored_key(server: &TestServer, kid: &str) -> SigningKeyRow {
    stored_keys(server)
        .await
        .into_iter()
        .find(|row| row.kid == kid)
        .expect("the stored key exists")
}

/// The keys that have not been retired.
fn open(rows: &[SigningKeyRow]) -> Vec<&SigningKeyRow> {
    rows.iter().filter(|row| row.retired_at.is_none()).collect()
}

/// Stores an RS256 key with the given timestamps. The admin routes read the store, so the running server
/// needs no reload to see the key. Its private bytes are sealed with the server's master key.
async fn store_rs256(
    server: &TestServer,
    created_at: OffsetDateTime,
    activate_at: OffsetDateTime,
) -> SigningKeyRow {
    let master = MasterKey::load_or_create(&server.app_state.config.data_dir, None)
        .expect("load the test master key");
    let material =
        key_material::generate(SigningAlg::Rs256, &master).expect("generate an RS256 key");
    let row = SigningKeyRow {
        kid: material.kid,
        tenant_id: server.app_state.tenant.id.clone(),
        alg: SigningAlg::Rs256.as_str().to_owned(),
        sealed_private_key: material.sealed_private_key,
        public_jwk_json: material.public_jwk_json,
        created_at,
        activate_at,
        retired_at: None,
        sealed_public_jwk: Some(material.sealed_public_jwk),
    };
    server
        .app_state
        .store
        .add_signing_key(row.clone())
        .await
        .expect("store the RS256 key");
    row
}

/// A timestamp as RFC 3339, the form the admin API uses.
fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).expect("format a timestamp")
}

/// Parses an RFC 3339 timestamp from a key response.
fn parsed(text: Option<&str>) -> OffsetDateTime {
    text.and_then(|text| OffsetDateTime::parse(text, &Rfc3339).ok())
        .expect("a key timestamp is RFC 3339")
}

/// The field names of a JSON object, sorted.
fn field_names(value: &Value) -> Vec<&str> {
    let mut names: Vec<&str> = value
        .as_object()
        .expect("the value is a JSON object")
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    names
}

/// The audit events for `action`, oldest first.
async fn events(server: &TestServer, action: &str) -> Vec<AuditRow> {
    server
        .app_state
        .store
        .list_audit(&server.app_state.tenant.id)
        .await
        .expect("list audit events")
        .into_iter()
        .filter(|event| event.action == action)
        .collect()
}

/// Registers a public client through the API, with the standard scopes and `skip_consent`.
fn public_body(name: &str) -> Value {
    json!({
        "name": name,
        "client_type": "public",
        "redirect_uris": [APP_REDIRECT],
        "scopes": ["openid", "profile", "offline_access"],
        "skip_consent": true,
    })
}

/// Registers a confidential client through the API, with the same policy as [`public_body`].
fn confidential_body(name: &str) -> Value {
    json!({
        "name": name,
        "client_type": "confidential",
        "redirect_uris": [APP_REDIRECT],
        "scopes": ["openid", "profile", "offline_access"],
        "skip_consent": true,
    })
}

/// `body` with its ID token algorithm set to `alg`.
fn with_alg(mut body: Value, alg: &str) -> Value {
    body["id_token_signed_response_alg"] = json!(alg);
    body
}

/// Creates a client through `POST /api/v1/clients`.
async fn create(server: &TestServer, auth: &str, body: Value) -> Reply {
    api(
        server,
        Method::POST,
        "/api/v1/clients",
        Some(auth),
        Some(body),
    )
    .await
}

/// The ID the create response reports for the new client.
fn id_of_created(reply: &Reply) -> String {
    assert_eq!(reply.status, StatusCode::CREATED);
    reply.body["client"]["id"]
        .as_str()
        .expect("the created client has an ID")
        .to_owned()
}

/// The number of clients the admin API lists.
async fn client_count(server: &TestServer, auth: &str) -> usize {
    let listed = api(server, Method::GET, "/api/v1/clients", Some(auth), None).await;
    assert_eq!(listed.status, StatusCode::OK);
    listed.body.as_array().map_or(0, Vec::len)
}

/// The stored client, read directly from the store.
async fn stored_client(server: &TestServer, client_id: &str) -> Option<ClientRow> {
    server
        .app_state
        .store
        .get_client(&server.app_state.tenant.id, client_id)
        .await
        .expect("read the client")
}

async fn key_routes_refuse_missing_or_non_admin_credentials(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;
    let before = stored_keys(&server).await;
    let kid = before[0].kid.clone();

    let missing = keys_list(&server, None).await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    assert_eq!(missing.body["error"], "unauthorized");
    assert_eq!(missing.www_authenticate.as_deref(), Some("Bearer"));

    let plain = admin_bearer(&server, &admin, PLAIN_REQUEST).await;
    let carol = api(
        &server,
        Method::POST,
        "/api/v1/users",
        Some(&auth),
        Some(json!({"username": "carol"})),
    )
    .await;
    assert_eq!(carol.status, StatusCode::CREATED);
    let carol_id = carol.body["user"]["id"]
        .as_str()
        .expect("carol's ID")
        .to_owned();
    let not_member = sign_access_token(&server, &carol_id, ADMIN_SCOPE);
    let ghost = sign_access_token(&server, &Uuid::new_v4().to_string(), ADMIN_SCOPE);

    let cases: [(Option<&str>, StatusCode, &str); 4] = [
        (Some(plain.as_str()), StatusCode::FORBIDDEN, "forbidden"),
        (
            Some(not_member.as_str()),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            Some(ghost.as_str()),
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        ),
        (None, StatusCode::UNAUTHORIZED, "unauthorized"),
    ];
    for (credential, status, error) in cases {
        let listed = keys_list(&server, credential).await;
        assert_eq!(listed.status, status, "GET /api/v1/keys refusal status");
        assert_eq!(listed.body["error"], error, "GET /api/v1/keys refusal code");

        let rotated = keys_rotate(&server, credential, &kid).await;
        assert_eq!(rotated.status, status, "rotate refusal status");
        assert_eq!(rotated.body["error"], error, "rotate refusal code");
    }

    assert!(
        stored_keys(&server).await.len() == before.len(),
        "a refused rotation changes no key"
    );
    assert!(
        events(&server, "key.rotate").await.is_empty(),
        "a refused rotation is not audited"
    );
}

async fn stale_administrator_authority_is_forbidden_on_key_routes(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;
    let me = whoami_id(&server, &auth).await;
    let group = admins_group_id(&server, &auth).await;
    let kid = stored_keys(&server).await[0].kid.clone();

    // A second administrator keeps the built-in group usable when the first one leaves it. The second
    // needs a passkey, which is what makes an administrator usable.
    let bob = api(
        &server,
        Method::POST,
        "/api/v1/users",
        Some(&auth),
        Some(json!({"username": "bob"})),
    )
    .await;
    assert_eq!(bob.status, StatusCode::CREATED);
    let bob_id: UserId =
        serde_json::from_value(bob.body["user"]["id"].clone()).expect("bob's user ID");
    let _bob_passkey = enroll_user_passkey(&server, bob_id.clone()).await;
    let promoted = api(
        &server,
        Method::PUT,
        &format!("/api/v1/groups/{group}/members/{}", bob_id.0),
        Some(&auth),
        None,
    )
    .await;
    assert!(promoted.status.is_success(), "a second administrator joins");

    let left = api(
        &server,
        Method::DELETE,
        &format!("/api/v1/groups/{group}/members/{}", me.0),
        Some(&auth),
        None,
    )
    .await;
    assert!(left.status.is_success(), "the first administrator leaves");

    let listed = keys_list(&server, Some(&auth)).await;
    assert_eq!(listed.status, StatusCode::FORBIDDEN);
    assert_eq!(listed.body["error"], "forbidden");
    let rotated = keys_rotate(&server, Some(&auth), &kid).await;
    assert_eq!(rotated.status, StatusCode::FORBIDDEN);
    assert_eq!(rotated.body["error"], "forbidden");

    assert!(
        events(&server, "key.rotate").await.is_empty(),
        "a refused rotation is not audited"
    );
}

async fn key_list_is_a_bare_array_of_exact_admin_key_fields(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;
    let row = stored_keys(&server).await.remove(0);

    let listed = keys_list(&server, Some(&auth)).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.cache_control.as_deref(), Some("no-store"));
    let list = listed
        .body
        .as_array()
        .expect("the key list is a bare JSON array");
    assert_eq!(list.len(), 1, "one key is stored");

    let entry = &list[0];
    // A key that has no end omits the end fields, so the signing key carries exactly these five.
    assert_eq!(
        field_names(entry),
        ["activates_at", "alg", "created_at", "kid", "status"]
    );
    assert_eq!(entry["alg"], "ES256");
    assert_eq!(entry["status"], "signing");
    assert!(
        entry["kid"].as_str() == Some(row.kid.as_str()),
        "the entry names the stored key"
    );
    assert!(
        entry["created_at"].as_str() == Some(rfc3339(row.created_at).as_str()),
        "created_at is the stored creation time in RFC 3339"
    );
    assert!(
        entry["activates_at"].as_str() == Some(rfc3339(row.activate_at).as_str()),
        "activates_at is the stored activation time in RFC 3339"
    );
}

async fn key_list_is_newest_first_across_both_algorithms(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;
    let es = stored_keys(&server).await.remove(0);
    // Created after the ES256 key and activating a day later, so it is listed first and is pending.
    let rs = store_rs256(
        &server,
        es.created_at + Duration::seconds(1),
        es.created_at + Duration::days(1),
    )
    .await;

    let listed = keys_list(&server, Some(&auth)).await;
    assert_eq!(listed.status, StatusCode::OK);
    let list = listed
        .body
        .as_array()
        .expect("the key list is a bare JSON array");
    assert_eq!(list.len(), 2, "both algorithms are listed");

    assert!(
        list[0]["kid"].as_str() == Some(rs.kid.as_str()),
        "the newest key is first"
    );
    assert_eq!(list[0]["alg"], "RS256");
    assert_eq!(list[0]["status"], "pending");
    assert!(
        list[0]["activates_at"].as_str() == Some(rfc3339(rs.activate_at).as_str()),
        "a pending key reports its activation time"
    );
    assert!(
        list[1]["kid"].as_str() == Some(es.kid.as_str()),
        "the older key is second"
    );
    assert_eq!(list[1]["alg"], "ES256");
    assert_eq!(list[1]["status"], "signing");
    assert_eq!(
        field_names(&list[0]),
        ["activates_at", "alg", "created_at", "kid", "status"]
    );
}

async fn manual_rotation_returns_the_new_key_and_audits_both_events(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;
    let admin_user = whoami_id(&server, &auth).await;
    let old = stored_keys(&server).await.remove(0);

    let rotated = keys_rotate(&server, Some(&auth), &old.kid).await;
    assert_eq!(rotated.status, StatusCode::OK);
    assert_eq!(rotated.cache_control.as_deref(), Some("no-store"));
    assert_eq!(field_names(&rotated.body), ["key", "replaced"]);

    let new = &rotated.body["key"];
    let replaced = &rotated.body["replaced"];
    assert_eq!(
        field_names(new),
        ["activates_at", "alg", "created_at", "kid", "status"]
    );
    assert_eq!(new["alg"], "ES256");
    assert_eq!(new["status"], "signing");
    assert!(
        new["kid"].as_str().is_some_and(|kid| kid != old.kid),
        "the successor has a new kid"
    );

    assert_eq!(
        field_names(replaced),
        [
            "activates_at",
            "alg",
            "created_at",
            "kid",
            "published_until",
            "signing_ends_at",
            "status",
        ]
    );
    assert!(
        replaced["kid"].as_str() == Some(old.kid.as_str()),
        "the replaced key is the one named in the path"
    );
    assert_eq!(replaced["status"], "published");
    assert!(
        replaced["signing_ends_at"] == new["activates_at"],
        "the old key stops signing exactly when the successor starts"
    );
    let ended = parsed(replaced["signing_ends_at"].as_str());
    let published = parsed(replaced["published_until"].as_str());
    assert!(
        published - ended == Duration::minutes(15),
        "the old key stays published for 15 minutes after it stops signing"
    );

    let rows = stored_keys(&server).await;
    let successor = stored_key(&server, new["kid"].as_str().unwrap_or_default()).await;
    let open_rows = open(&rows);
    assert!(
        open_rows.len() == 1 && open_rows[0].kid == successor.kid,
        "exactly one open ES256 key remains, the successor"
    );
    let closed = stored_key(&server, &old.kid).await;
    assert!(
        closed.retired_at == Some(successor.activate_at),
        "the store ends the old key at the successor's activation"
    );
    assert!(
        closed.sealed_private_key.is_empty(),
        "the old private bytes are erased"
    );
    assert!(
        old.sealed_public_jwk.is_some() && closed.sealed_public_jwk == old.sealed_public_jwk,
        "the sealed public copy is kept for verification"
    );

    assert_manual_rotation_audit(
        &server,
        &admin_user,
        &old.kid,
        new["kid"].as_str().unwrap_or_default(),
    )
    .await;
}

/// The audit trail of one manual rotation: one `key.rotate` that names the successor and its
/// predecessor, and one `key.retire` for the predecessor whose private bytes were erased. The
/// administrator is the actor of both.
async fn assert_manual_rotation_audit(
    server: &TestServer,
    admin_user: &UserId,
    old_kid: &str,
    new_kid: &str,
) {
    let rotations = events(server, "key.rotate").await;
    assert_eq!(rotations.len(), 1, "one rotation is audited");
    let rotation = &rotations[0].detail;
    assert_eq!(
        field_names(rotation),
        ["alg", "kid", "previous_kid", "trigger"]
    );
    assert_eq!(rotation["trigger"], "manual");
    assert_eq!(rotation["alg"], "ES256");
    assert!(
        rotation["kid"].as_str() == Some(new_kid),
        "the rotation names the successor"
    );
    assert!(
        rotation["previous_kid"].as_str() == Some(old_kid),
        "the rotation names the key it replaced"
    );
    assert!(
        rotations[0].actor.as_ref() == Some(admin_user),
        "the administrator is the actor"
    );

    let retirements = events(server, "key.retire").await;
    assert_eq!(
        retirements.len(),
        1,
        "erasing the old private bytes is audited"
    );
    assert_eq!(field_names(&retirements[0].detail), ["alg", "kid"]);
    assert!(
        retirements[0].detail["kid"].as_str() == Some(old_kid),
        "the retirement names the erased key"
    );
    assert!(
        retirements[0].actor.as_ref() == Some(admin_user),
        "the administrator is the actor of the retirement"
    );
}

async fn rotating_a_superseded_key_is_a_conflict(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;
    let old = stored_keys(&server).await.remove(0);

    let first = keys_rotate(&server, Some(&auth), &old.kid).await;
    assert_eq!(first.status, StatusCode::OK);
    let successor_kid = first.body["key"]["kid"]
        .as_str()
        .expect("the response names the successor")
        .to_owned();

    let stale = keys_rotate(&server, Some(&auth), &old.kid).await;
    assert_eq!(stale.status, StatusCode::CONFLICT);
    assert_eq!(stale.body["error"], "conflict");

    let rows = stored_keys(&server).await;
    let open_rows = open(&rows);
    assert!(
        open_rows.len() == 1 && open_rows[0].kid == successor_kid,
        "the refused rotation leaves the successor as the only open key"
    );
    assert_eq!(events(&server, "key.rotate").await.len(), 1);
    assert_eq!(events(&server, "key.retire").await.len(), 1);
}

async fn rotating_an_unknown_key_is_not_found(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;
    let before = stored_keys(&server).await.len();

    let missing = keys_rotate(&server, Some(&auth), &Uuid::new_v4().to_string()).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.body["error"], "not_found");

    assert!(
        stored_keys(&server).await.len() == before,
        "an unknown key changes no key"
    );
    assert!(
        events(&server, "key.rotate").await.is_empty(),
        "an unknown key is not audited"
    );
}

async fn rs256_key_rotates_to_rs256_and_leaves_es256_untouched(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;
    let es = stored_keys(&server).await.remove(0);
    let rs = store_rs256(
        &server,
        es.created_at - Duration::hours(1),
        es.created_at - Duration::hours(1),
    )
    .await;

    let rotated = keys_rotate(&server, Some(&auth), &rs.kid).await;
    assert_eq!(rotated.status, StatusCode::OK);
    assert_eq!(rotated.body["key"]["alg"], "RS256");
    assert_eq!(rotated.body["key"]["status"], "signing");
    assert_eq!(rotated.body["replaced"]["alg"], "RS256");
    assert_eq!(rotated.body["replaced"]["status"], "published");

    let successor = stored_key(
        &server,
        rotated.body["key"]["kid"].as_str().unwrap_or_default(),
    )
    .await;
    assert!(
        successor.alg == "RS256" && successor.retired_at.is_none(),
        "the RS256 successor is open"
    );
    let es_now = stored_key(&server, &es.kid).await;
    assert!(
        es_now.retired_at.is_none() && !es_now.sealed_private_key.is_empty(),
        "the ES256 key keeps signing and its private bytes are not erased"
    );
    let rotations = events(&server, "key.rotate").await;
    assert_eq!(rotations.len(), 1);
    assert_eq!(rotations[0].detail["alg"], "RS256");
}

async fn clients_default_to_es256_in_every_view(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;

    let public = create(&server, &auth, public_body("Public app")).await;
    let public_id = id_of_created(&public);
    assert_eq!(
        public.body["client"]["id_token_signed_response_alg"],
        "ES256"
    );
    let confidential = create(&server, &auth, confidential_body("Vault")).await;
    let confidential_id = id_of_created(&confidential);
    assert_eq!(
        confidential.body["client"]["id_token_signed_response_alg"],
        "ES256"
    );

    let shown = api(
        &server,
        Method::GET,
        &format!("/api/v1/clients/{public_id}"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(shown.status, StatusCode::OK);
    assert_eq!(
        field_names(&shown.body),
        [
            "client_type",
            "grant_types",
            "id",
            "id_token_signed_response_alg",
            "name",
            "post_logout_redirect_uris",
            "redirect_uris",
            "scopes",
            "skip_consent",
        ],
        "a human client's JSON has exactly these fields"
    );
    assert_eq!(shown.body["id_token_signed_response_alg"], "ES256");

    let listed = api(&server, Method::GET, "/api/v1/clients", Some(&auth), None).await;
    let algs: Vec<&str> = listed
        .body
        .as_array()
        .expect("the client list is a bare array")
        .iter()
        .filter(|client| {
            client["id"].as_str() == Some(public_id.as_str())
                || client["id"].as_str() == Some(confidential_id.as_str())
        })
        .filter_map(|client| client["id_token_signed_response_alg"].as_str())
        .collect();
    assert_eq!(algs, ["ES256", "ES256"], "the list shows ES256 for both");

    for id in [&public_id, &confidential_id] {
        let row = stored_client(&server, id)
            .await
            .expect("the client is stored");
        assert!(
            row.id_token_signed_response_alg == "ES256",
            "the store keeps ES256 by default"
        );
    }
}

async fn explicit_algorithms_are_stored_and_returned_for_human_clients(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;

    let cases = [
        (with_alg(public_body("Public RS"), "RS256"), "RS256"),
        (with_alg(confidential_body("Vault RS"), "RS256"), "RS256"),
        (with_alg(public_body("Public ES"), "ES256"), "ES256"),
        (with_alg(confidential_body("Vault ES"), "ES256"), "ES256"),
    ];
    for (body, alg) in cases {
        let created = create(&server, &auth, body).await;
        let id = id_of_created(&created);
        assert_eq!(created.body["client"]["id_token_signed_response_alg"], alg);

        let shown = api(
            &server,
            Method::GET,
            &format!("/api/v1/clients/{id}"),
            Some(&auth),
            None,
        )
        .await;
        assert_eq!(shown.status, StatusCode::OK);
        assert_eq!(shown.body["id_token_signed_response_alg"], alg);

        let row = stored_client(&server, &id)
            .await
            .expect("the client is stored");
        assert!(
            row.id_token_signed_response_alg == alg,
            "the store keeps the named algorithm"
        );
    }
}

async fn unsupported_algorithms_are_refused_on_create_and_patch(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;
    let existing = create(&server, &auth, public_body("App")).await;
    let existing_id = id_of_created(&existing);
    let path = format!("/api/v1/clients/{existing_id}");
    let count = client_count(&server, &auth).await;

    for alg in ["HS256", "none", "es256", "PS256"] {
        let created = create(&server, &auth, with_alg(public_body("Refused"), alg)).await;
        assert_eq!(created.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(created.body["error"], "validation");
        assert!(
            created.body["message"]
                .as_str()
                .is_some_and(|message| message.contains("id_token_signed_response_alg")),
            "the refusal names the algorithm field"
        );

        let patched = api(
            &server,
            Method::PATCH,
            &path,
            Some(&auth),
            Some(json!({"id_token_signed_response_alg": alg})),
        )
        .await;
        assert_eq!(patched.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    assert_eq!(
        client_count(&server, &auth).await,
        count,
        "nothing is added"
    );
    let row = stored_client(&server, &existing_id)
        .await
        .expect("the client is stored");
    assert!(
        row.id_token_signed_response_alg == "ES256",
        "a refused update keeps ES256"
    );
    assert_eq!(events(&server, "client.update").await.len(), 0);
}

async fn patch_changes_the_algorithm_and_audits_only_the_named_fields(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;
    let created = create(&server, &auth, public_body("App")).await;
    let id = id_of_created(&created);
    let path = format!("/api/v1/clients/{id}");
    let before = stored_client(&server, &id)
        .await
        .expect("the client is stored");

    let renamed = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"name": "Renamed", "id_token_signed_response_alg": "RS256"})),
    )
    .await;
    assert_eq!(renamed.status, StatusCode::OK);
    assert_eq!(renamed.body["id_token_signed_response_alg"], "RS256");
    assert_eq!(renamed.body["name"], "Renamed");

    let after = stored_client(&server, &id)
        .await
        .expect("the client is stored");
    assert!(
        after.id_token_signed_response_alg == "RS256" && after.name == "Renamed",
        "the named fields change"
    );
    assert!(
        after.redirect_uris_json == before.redirect_uris_json
            && after.scopes_json == before.scopes_json
            && after.grant_types_json == before.grant_types_json,
        "the other fields do not change"
    );
    let updates = events(&server, "client.update").await;
    assert_eq!(updates.len(), 1, "one update is audited");
    assert_eq!(
        updates[0].detail["fields"],
        json!(["name", "id_token_signed_response_alg"]),
        "the audit lists the changed fields in order"
    );
    assert!(
        updates[0].detail["client_id"].as_str() == Some(id.as_str()),
        "the audit names the client"
    );

    let back = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"id_token_signed_response_alg": "ES256"})),
    )
    .await;
    assert_eq!(back.status, StatusCode::OK);
    assert_eq!(back.body["id_token_signed_response_alg"], "ES256");
    let updates = events(&server, "client.update").await;
    assert_eq!(updates.len(), 2);
    assert_eq!(
        updates[1].detail["fields"],
        json!(["id_token_signed_response_alg"]),
        "an algorithm-only update lists only the algorithm"
    );
    let row = stored_client(&server, &id)
        .await
        .expect("the client is stored");
    assert!(
        row.id_token_signed_response_alg == "ES256" && row.name == "Renamed",
        "the algorithm changes back and the name stays"
    );
}

async fn machine_and_resource_clients_refuse_an_id_token_algorithm_even_es256(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;
    let resource_body = json!({
        "name": "Resource",
        "client_type": "confidential",
        "redirect_uris": [],
        "grant_types": [],
        "scopes": [],
        "skip_consent": true,
    });
    let resource = create(&server, &auth, resource_body.clone()).await;
    let resource_id = id_of_created(&resource);
    assert_eq!(
        resource.body["client"]["id_token_signed_response_alg"], "ES256",
        "a resource stores the inert ES256 default"
    );
    let machine_plain = json!({
        "name": "Caller",
        "client_type": "confidential",
        "redirect_uris": [],
        "grant_types": ["client_credentials"],
        "scopes": ["api:read"],
        "target_client_id": resource_id,
    });
    let machine_body = |alg: &str| with_alg(machine_plain.clone(), alg);
    // A machine client is valid only without an algorithm, so the valid registration omits it.
    let machine = create(&server, &auth, machine_plain.clone()).await;
    let machine_id = id_of_created(&machine);
    let before_machine = stored_client(&server, &machine_id)
        .await
        .expect("the machine client is stored");
    let count = client_count(&server, &auth).await;

    for alg in ["ES256", "RS256"] {
        let refused_resource = create(&server, &auth, with_alg(resource_body.clone(), alg)).await;
        assert_eq!(refused_resource.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            refused_resource.body["message"]
                .as_str()
                .is_some_and(|message| message.contains("id_token_signed_response_alg")),
            "a resource refuses an explicit algorithm on create"
        );

        let refused_machine = create(&server, &auth, machine_body(alg)).await;
        assert_eq!(refused_machine.status, StatusCode::UNPROCESSABLE_ENTITY);

        let patched_machine = api(
            &server,
            Method::PATCH,
            &format!("/api/v1/clients/{machine_id}"),
            Some(&auth),
            Some(json!({"id_token_signed_response_alg": alg})),
        )
        .await;
        assert_eq!(patched_machine.status, StatusCode::UNPROCESSABLE_ENTITY);

        let patched_resource = api(
            &server,
            Method::PATCH,
            &format!("/api/v1/clients/{resource_id}"),
            Some(&auth),
            Some(json!({"id_token_signed_response_alg": alg})),
        )
        .await;
        assert_eq!(patched_resource.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    assert_eq!(
        client_count(&server, &auth).await,
        count,
        "nothing is added"
    );
    assert!(
        stored_client(&server, &machine_id).await == Some(before_machine),
        "a refused update leaves the machine client unchanged"
    );
    assert_eq!(
        events(&server, "client.update").await.len(),
        0,
        "no refused update is audited"
    );
}

async fn built_in_client_refuses_an_algorithm_change(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin, ADMIN_REQUEST).await;
    let before = stored_client(&server, CLI_CLIENT_ID)
        .await
        .expect("the built-in client exists");
    let path = format!("/api/v1/clients/{CLI_CLIENT_ID}");

    for alg in ["RS256", "ES256"] {
        let patched = api(
            &server,
            Method::PATCH,
            &path,
            Some(&auth),
            Some(json!({"id_token_signed_response_alg": alg})),
        )
        .await;
        assert_eq!(patched.status, StatusCode::CONFLICT, "built-in refusal");
        assert_eq!(patched.body["error"], "conflict");
    }

    assert!(
        stored_client(&server, CLI_CLIENT_ID).await == Some(before),
        "the built-in row is unchanged"
    );
    assert!(
        events(&server, "client.update").await.is_empty(),
        "a refused built-in change is not audited"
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
    key_routes_refuse_missing_or_non_admin_credentials,
    stale_administrator_authority_is_forbidden_on_key_routes,
    key_list_is_a_bare_array_of_exact_admin_key_fields,
    key_list_is_newest_first_across_both_algorithms,
    manual_rotation_returns_the_new_key_and_audits_both_events,
    rotating_a_superseded_key_is_a_conflict,
    rotating_an_unknown_key_is_not_found,
    rs256_key_rotates_to_rs256_and_leaves_es256_untouched,
    clients_default_to_es256_in_every_view,
    explicit_algorithms_are_stored_and_returned_for_human_clients,
    unsupported_algorithms_are_refused_on_create_and_patch,
    patch_changes_the_algorithm_and_audits_only_the_named_fields,
    machine_and_resource_clients_refuse_an_id_token_algorithm_even_es256,
    built_in_client_refuses_an_algorithm_change,
);
