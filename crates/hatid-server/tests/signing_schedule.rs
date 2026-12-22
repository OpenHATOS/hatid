//! Scheduled and manual signing key rotation seen from outside the server: a manual rotation and a scheduled
//! pass racing across two replicas, a restarted replica over the same database, a relying party that caches
//! the JWKS through a scheduled rotation, and the retirement of a scheduled key after the clock skew.
//!
//! Every case runs on SQLite, and on PostgreSQL 17 when `HATID_TEST_POSTGRES_URL` is set. Time is controlled
//! without sleeping: the stored key times are moved with `shift_signing_keys_for_tests`, which is only called
//! while no other request or pass is running, and passes are run at explicit instants with
//! `key_rotation::run_once`. Tokens come from the real code grant and the admin's real session, and they are
//! verified with the JWKS the server publishes. Assertion messages name no key material, token or claim value.

mod common;

use common::*;
use hatid::{CLI_CLIENT_ID, UserId};
use hatid_server::enrollment::new_token;
use hatid_server::key_rotation::run_once;
use hatid_server::store::{AuditRow, ClientRow, NewUser, SecretHash, SessionRow, SigningKeyRow};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderMap, LOCATION};
use reqwest::redirect::Policy;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// The algorithms bootstrap gives a key to.
const ES256: &str = "ES256";
const RS256: &str = "RS256";
/// The administrator's scope, which only an administrator's session is granted.
const ADMIN_REQUEST: &str = "openid profile groups hatid:admin";
/// The built-in CLI client's loopback redirect and its RFC 7636 appendix B verifier and challenge. These are
/// public test vectors, not secrets.
const CLI_REDIRECT: &str = "http://127.0.0.1:53817/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const NONCE: &str = "n-0S6";
/// How long before a scheduled successor starts that it is published, and the clock skew the server allows.
const LEAD: Duration = Duration::hours(24);
const KEY_SKEW: Duration = Duration::minutes(5);
/// The browser session cookie, and the public relying party these logout checks register.
const SESSION_COOKIE: &str = "hatid_session";
const RP: &str = "rp-app";
const REGISTERED: &str = "http://127.0.0.1:5000/after-logout";

/// `at` cut to whole microseconds, the finest precision both stores keep.
fn whole_micros(at: OffsetDateTime) -> OffsetDateTime {
    at.replace_nanosecond(at.microsecond() * 1_000)
        .expect("a whole microsecond is a valid nanosecond")
}

/// The scheduled period of the server under test.
fn period(server: &TestServer) -> Duration {
    Duration::days(i64::from(server.app_state.config.key_rotation_days))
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

/// The one unretired key of `alg`. Panics unless exactly one exists.
fn open_key(rows: &[SigningKeyRow], alg: &str) -> SigningKeyRow {
    let open: Vec<&SigningKeyRow> = rows
        .iter()
        .filter(|row| row.alg == alg && row.retired_at.is_none())
        .collect();
    assert!(
        open.len() == 1,
        "exactly one unretired key exists per algorithm"
    );
    open[0].clone()
}

/// The stored key with `kid`.
fn key_named<'a>(rows: &'a [SigningKeyRow], kid: &str) -> &'a SigningKeyRow {
    rows.iter()
        .find(|row| row.kid == kid)
        .expect("the stored key exists")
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

/// Runs one scheduled pass at `at` on `server`, and reports whether it finished.
async fn pass(server: &TestServer, at: OffsetDateTime) -> Result<(), String> {
    run_once(&server.app_state, at)
        .await
        .map_err(|_| "the scheduled pass did not finish".to_owned())
}

/// The string at `field` of a JSON object. Panics with a fixed label when it is missing.
fn str_field<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("the response has the field {field}"))
}

/// The `Authorization: Bearer` value for an access token.
fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

/// A form or query string with each value percent-encoded.
fn encode(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    serializer.finish()
}

/// One request to the admin API or another path, with an optional `Authorization` header.
async fn api(
    server: &TestServer,
    method: Method,
    path: &str,
    authorization: &str,
) -> reqwest::Response {
    plain_client()
        .request(method, server.base.join(path).expect("API path"))
        .header(AUTHORIZATION, authorization)
        .send()
        .await
        .expect("send the request")
}

/// One sign-in of `session` through the CLI client with the administrator's scope, redeemed for its token
/// response. The session must belong to an administrator, and it may be any listener of the same database.
async fn tokens(server: &TestServer, session: &reqwest::Client) -> Value {
    let authorize = encode(&[
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", CLI_REDIRECT),
        ("scope", ADMIN_REQUEST),
        ("state", "xyz"),
        ("nonce", NONCE),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let granted = session
        .get(
            server
                .base
                .join(&format!("/authorize?{authorize}"))
                .expect("authorize path"),
        )
        .send()
        .await
        .expect("send /authorize");
    assert_eq!(
        granted.status(),
        StatusCode::FOUND,
        "authorize redirects with a code"
    );
    let location = granted
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("the redirect names a location")
        .to_owned();
    let code = server
        .base
        .join(&location)
        .expect("the redirect is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .expect("the redirect carries a code");
    let body = encode(&[
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", CLI_REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", CLI_CLIENT_ID),
    ]);
    let issued = plain_client()
        .post(server.base.join("/token").expect("token path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("send the token request");
    assert_eq!(
        issued.status(),
        StatusCode::OK,
        "the code redeems for tokens"
    );
    issued
        .json::<Value>()
        .await
        .expect("the token response is JSON")
}

/// The JWKS document as served, byte for byte.
async fn jwks_bytes(server: &TestServer) -> Vec<u8> {
    let response = plain_client()
        .get(server.base.join("/jwks").expect("jwks path"))
        .send()
        .await
        .expect("request the JWKS");
    assert_eq!(response.status(), StatusCode::OK, "the JWKS is served");
    response.bytes().await.expect("read the JWKS body").to_vec()
}

/// The JWKS document parsed from the bytes a relying party saved.
fn jwks_of(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("the JWKS is JSON")
}

/// The `kid` a token's header names.
fn kid_of(token: &str) -> String {
    jsonwebtoken::decode_header(token)
        .expect("the token has a readable header")
        .kid
        .expect("the token names its signing key")
}

/// Verifies `token` against the keys in `jwks`, as a relying party does. The key is the one the token's header
/// names, its algorithm must be the one that key publishes, and the signature must check. Returns the claims.
fn verify(jwks: &Value, token: &str) -> Value {
    let header = jsonwebtoken::decode_header(token).expect("the token has a readable header");
    let alg = match header.alg {
        Algorithm::ES256 => ES256,
        Algorithm::RS256 => RS256,
        _ => panic!("tokens are signed with ES256 or RS256 only"),
    };
    let kid = header.kid.clone().expect("the token names its signing key");
    let key = jwks["keys"]
        .as_array()
        .expect("the JWKS lists keys")
        .iter()
        .find(|key| key["kid"] == kid)
        .expect("the JWKS publishes the key the token names");
    assert!(
        key["alg"] == alg,
        "the published key has the algorithm of the token"
    );
    let decoding = match key["kty"].as_str() {
        Some("EC") => DecodingKey::from_ec_components(
            key["x"].as_str().expect("the EC key has x"),
            key["y"].as_str().expect("the EC key has y"),
        ),
        Some("RSA") => DecodingKey::from_rsa_components(
            key["n"].as_str().expect("the RSA key has n"),
            key["e"].as_str().expect("the RSA key has e"),
        ),
        _ => panic!("the published key has a known type"),
    }
    .expect("the published key is a valid public key");
    let mut validation = Validation::new(header.alg);
    validation.validate_aud = false;
    validation.set_required_spec_claims(&["exp"]);
    jsonwebtoken::decode::<Value>(token, &decoding, &validation)
        .expect("the token verifies against the published key")
        .claims
}

/// Whether `client`'s session still opens the account page on `server`.
async fn account_is_open(server: &TestServer, client: &reqwest::Client) -> bool {
    client
        .get(server.base.join("account").expect("account path"))
        .send()
        .await
        .expect("GET /account")
        .status()
        == StatusCode::OK
}

/// The pending key of `alg`: unretired, and not yet active at `at`. Panics unless exactly one exists.
fn pending_key(rows: &[SigningKeyRow], alg: &str, at: OffsetDateTime) -> SigningKeyRow {
    let pending: Vec<&SigningKeyRow> = rows
        .iter()
        .filter(|row| row.alg == alg && row.retired_at.is_none() && row.activate_at > at)
        .collect();
    assert!(
        pending.len() == 1,
        "exactly one pending key exists per algorithm"
    );
    pending[0].clone()
}

/// The `kid`s of `rows`, sorted.
fn kids_sorted(rows: &[SigningKeyRow]) -> Vec<String> {
    let mut kids: Vec<String> = rows.iter().map(|row| row.kid.clone()).collect();
    kids.sort_unstable();
    kids
}

/// The `kid`s the JWKS publishes, sorted.
fn published_kids(jwks: &Value) -> Vec<String> {
    let mut kids: Vec<String> = jwks["keys"]
        .as_array()
        .expect("the JWKS lists keys")
        .iter()
        .map(|key| str_field(key, "kid").to_owned())
        .collect();
    kids.sort_unstable();
    kids
}

// ---- Logout hint helpers, for the retirement case. They follow the logout tests' session and hint shape.

/// A user with no roles, for an ordinary browser session.
async fn new_user(server: &TestServer, name: &str) -> UserId {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .create_user(
            &tenant,
            NewUser {
                username: name.to_owned(),
                email: None,
                email_verified: false,
                display_name: Some(name.to_owned()),
            },
        )
        .await
        .expect("create the user")
        .id
}

/// A live session for `user`. Returns its raw cookie value.
async fn live_session(server: &TestServer, user: &UserId) -> String {
    let created = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
        .expect("a timestamp");
    let raw = new_token();
    server
        .app_state
        .store
        .create_session(SessionRow {
            id_hash: SecretHash::of(&raw),
            tenant_id: server.app_state.tenant.id.clone(),
            user_id: user.clone(),
            created_at: created,
            expires_at: created + Duration::days(14),
        })
        .await
        .expect("store the session");
    raw
}

/// The public ID and start time of the session `raw`, as listed while it is active.
async fn listed(server: &TestServer, user: &UserId, raw: &str) -> (Uuid, OffsetDateTime) {
    let tenant = server.app_state.tenant.id.clone();
    let row = server
        .app_state
        .store
        .list_sessions(&tenant, user, Some(&SecretHash::of(raw)))
        .await
        .expect("list the sessions")
        .into_iter()
        .find(|session| session.current)
        .expect("the cookie's session is listed as current");
    (row.public_id, row.created_at)
}

/// A browser that presents the session `raw` and does not follow redirects.
fn browser_for(raw: &str) -> reqwest::Client {
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        format!("{SESSION_COOKIE}={raw}")
            .parse()
            .expect("a cookie header"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .redirect(Policy::none())
        .build()
        .expect("build an HTTP client")
}

/// Registers the public relying party with one exact post-logout URI.
async fn register_rp(server: &TestServer) {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id_token_signed_response_alg: ES256.to_owned(),
                target_client_id: None,
                id: RP.to_owned(),
                name: RP.to_owned(),
                client_type: "public".to_owned(),
                secret_hash: None,
                redirect_uris_json: json!(["http://127.0.0.1/callback"]).to_string(),
                grant_types_json: json!(["authorization_code"]).to_string(),
                scopes_json: json!(["openid"]).to_string(),
                skip_consent: true,
                post_logout_redirect_uris_json: json!([REGISTERED]).to_string(),
            },
        )
        .await
        .expect("register the relying party");
}

/// An ID token hint this server signs as `user`, bound to the session `sid` and `auth_time`, valid for ten
/// minutes from now. It is signed by the key that signs at the moment of the call.
async fn id_hint(
    server: &TestServer,
    user: &UserId,
    sid: Uuid,
    auth_time: OffsetDateTime,
) -> String {
    let now = OffsetDateTime::now_utc();
    server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(&json!({
            "iss": server.app_state.config.issuer_str(),
            "sub": user.0.to_string(),
            "aud": RP,
            "iat": now.unix_timestamp(),
            "exp": (now + Duration::minutes(10)).unix_timestamp(),
            "auth_time": auth_time.unix_timestamp(),
            "sid": sid.to_string(),
        }))
        .expect("sign the ID token hint")
}

/// `GET /end_session` with `params`, from `browser`.
async fn get_end_session(
    server: &TestServer,
    browser: &reqwest::Client,
    params: &[(&str, &str)],
) -> reqwest::Response {
    let mut target = server.base.join("end_session").expect("end_session path");
    target
        .query_pairs_mut()
        .extend_pairs(params.iter().copied());
    browser.get(target).send().await.expect("GET /end_session")
}

/// Whether the session `raw` still signs its browser in.
async fn still_signed_in(server: &TestServer, raw: &str) -> bool {
    browser_for(raw)
        .get(server.base.join("account").expect("account path"))
        .send()
        .await
        .expect("GET /account")
        .status()
        == StatusCode::OK
}

// ---- Cases

/// A manual rotation of the signing key, sent to replica A, and a scheduled pass, run on replica B, at the same
/// time. Either order is a valid outcome. Whichever wins, the administrator's request succeeds, exactly one key
/// signs per algorithm, the key named by the administrator is the one that ends first, and the RS256 key rotates
/// once. Tokens from before the race still verify on both replicas, and tokens issued afterwards are signed by
/// the open ES256 key and verify against the JWKS.
async fn manual_and_scheduled_rotation_race_once(backend: Backend) {
    let Some(a) = start_or_skip(backend).await else {
        return;
    };
    let (admin, mut passkey) = register_admin_with_passkey(&a, "alice").await;
    let b = a.replica().await;
    let before = tokens(&a, &admin).await;
    let before_access = str_field(&before, "access_token").to_owned();
    let stored = stored_keys(&a).await;
    let es_prior = open_key(&stored, ES256).kid;
    let rs_prior = open_key(&stored, RS256).kid;

    // Both open keys are due. Nothing else runs while the stored times move.
    a.shift_signing_keys_for_tests(period(&a)).await;
    let at = whole_micros(OffsetDateTime::now_utc());
    let rotate_path = format!("/api/v1/keys/{es_prior}/rotate");
    let admin_authorization = bearer(&before_access);
    let (manual, scheduled) = tokio::join!(
        api(&a, Method::POST, &rotate_path, &admin_authorization),
        pass(&b, at),
    );
    assert!(
        scheduled.is_ok(),
        "the scheduled pass finishes beside the manual rotation"
    );
    assert!(
        manual.status() == StatusCode::OK,
        "the manual rotation of the key that signs now is accepted"
    );
    let rotated: Value = manual.json().await.expect("the rotation response is JSON");
    let successor = str_field(&rotated["key"], "kid").to_owned();

    // Exactly one open key per algorithm. The administrator's successor is the open ES256 key, and the key it
    // replaced ends when it starts.
    let after = stored_keys(&a).await;
    let es_open = open_key(&after, ES256);
    assert!(
        es_open.kid == successor,
        "the administrator's successor is the one open ES256 key"
    );
    assert!(
        key_named(&after, &es_prior).retired_at == Some(es_open.activate_at),
        "the key the administrator named ends when its successor starts"
    );
    let rs_open = open_key(&after, RS256);
    assert!(
        rs_open.kid != rs_prior
            && rs_open.activate_at >= whole_micros(at + LEAD)
            && rs_open.activate_at <= whole_micros(at + LEAD + Duration::minutes(10)),
        "the RS256 key rotates once, as scheduled, with its 24-hour pre-publication"
    );
    assert!(
        key_named(&after, &rs_prior).retired_at == Some(rs_open.activate_at),
        "the RS256 key ends when its scheduled successor starts"
    );

    assert_rotation_counts(&a, &after).await;

    // Tokens. The token from before the race is still accepted on B, and verifies against the JWKS from A. A
    // token issued through B after the race is signed by the open ES256 key.
    assert!(
        api(&b, Method::GET, "/api/v1/keys", &bearer(&before_access))
            .await
            .status()
            == StatusCode::OK,
        "a token from before the race is accepted on the other replica"
    );
    let jwks = jwks_of(&jwks_bytes(&a).await);
    verify(&jwks, &before_access);
    let fresh = tokens(&b, &admin).await;
    let fresh_access = str_field(&fresh, "access_token").to_owned();
    let fresh_id = str_field(&fresh, "id_token").to_owned();
    assert!(
        kid_of(&fresh_access) == es_open.kid && kid_of(&fresh_id) == es_open.kid,
        "a token issued after the race is signed by the open ES256 key"
    );
    verify(&jwks, &fresh_access);
    verify(&jwks, &fresh_id);

    // Sign-in works on both replicas.
    let on_a = signin(&a, &mut passkey).await;
    assert!(account_is_open(&a, &on_a).await, "sign-in works on A");
    let on_b = signin(&b, &mut passkey).await;
    assert!(account_is_open(&b, &on_b).await, "sign-in works on B");
}

/// The rotation counts of the race in `manual_and_scheduled_rotation_race_once`: the stored keys and the audit events
/// agree with whichever order the race took.
async fn assert_rotation_counts(a: &TestServer, after: &[SigningKeyRow]) {
    // Counts per algorithm. A scheduled ES256 rotation is stored at most once, and it is closed by the manual one
    // when it ran first. Every stored rotation is audited once.
    let rotations = events(a, "key.rotate").await;
    let scheduled_es = rotations
        .iter()
        .filter(|event| event.detail["alg"] == ES256 && event.detail["trigger"] == "scheduled")
        .count();
    assert!(
        scheduled_es <= 1,
        "at most one scheduled ES256 rotation is stored"
    );
    let es_rows = after.iter().filter(|row| row.alg == ES256).count();
    assert!(
        es_rows == 2 + scheduled_es,
        "the ES256 keys are the original pair plus one successor per stored rotation"
    );
    let rs_rows = after.iter().filter(|row| row.alg == RS256).count();
    assert!(rs_rows == 2, "the RS256 keys are the original pair");
    let manual_events = rotations
        .iter()
        .filter(|event| event.detail["trigger"] == "manual")
        .count();
    assert!(manual_events == 1, "one manual rotation is audited");
    let rs_scheduled = rotations
        .iter()
        .filter(|event| event.detail["alg"] == RS256 && event.detail["trigger"] == "scheduled")
        .count();
    assert!(rs_scheduled == 1, "one scheduled RS256 rotation is audited");
    assert!(
        rotations.len() == 2 + scheduled_es,
        "every stored rotation has one audit event"
    );
}

/// A replica started again over the same database is a new application state, built from the stored keys. Its
/// JWKS bytes and key rows are identical to the ones before, a pending key keeps its activation, and a pass
/// on the new state changes nothing. A token from before the restart still verifies, and a token issued after it
/// is signed by the key that signs now, not by the pending key.
async fn restart_keeps_keys_and_schedule(backend: Backend) {
    let Some(a) = start_or_skip(backend).await else {
        return;
    };
    let (admin, mut passkey) = register_admin_with_passkey(&a, "alice").await;
    let before = tokens(&a, &admin).await;
    let before_id = str_field(&before, "id_token").to_owned();
    let signer = open_key(&stored_keys(&a).await, ES256).kid;

    a.shift_signing_keys_for_tests(period(&a)).await;
    let at = whole_micros(OffsetDateTime::now_utc());
    pass(&a, at).await.expect("the scheduled pass finishes");
    let rows_before = stored_keys(&a).await;
    let jwks_before = jwks_bytes(&a).await;
    let creates_before = events(&a, "key.create").await.len();
    let rotations_before = events(&a, "key.rotate").await.len();

    // A new application state on the existing database.
    let restarted = a.replica().await;
    let jwks_after = jwks_bytes(&restarted).await;
    assert!(
        jwks_before == jwks_after,
        "a restarted replica publishes identical JWKS bytes"
    );
    assert!(
        stored_keys(&restarted).await == rows_before,
        "a restart leaves every stored key as it was"
    );
    for alg in [ES256, RS256] {
        let pending = pending_key(&rows_before, alg, at);
        assert!(
            pending.activate_at >= whole_micros(at + LEAD)
                && pending.activate_at <= whole_micros(at + LEAD + Duration::minutes(10)),
            "the pending key keeps its 24-hour activation across the restart"
        );
    }
    assert!(
        events(&a, "key.create").await.len() == creates_before,
        "a restart creates no key"
    );

    // A pass on the restarted state is a no-op.
    pass(&restarted, at + Duration::minutes(1))
        .await
        .expect("the pass on the restarted state finishes");
    assert!(
        stored_keys(&restarted).await == rows_before,
        "a pass after the restart changes no key"
    );
    assert!(
        events(&a, "key.rotate").await.len() == rotations_before,
        "a pass after the restart audits nothing"
    );

    // The JWKS lists every stored key, including the pending ones, and a token from before the restart verifies
    // against it.
    let jwks = jwks_of(&jwks_after);
    assert!(
        published_kids(&jwks) == kids_sorted(&rows_before),
        "the JWKS publishes every stored key, pending keys included"
    );
    verify(&jwks, &before_id);

    // The key that signs now is the one before the rotation, not the pending successor.
    let after = tokens(&restarted, &admin).await;
    assert!(
        kid_of(str_field(&after, "id_token")) == signer,
        "a token issued after the restart is signed by the key that signs now"
    );
    verify(&jwks, str_field(&after, "id_token"));
    let on_restarted = signin(&restarted, &mut passkey).await;
    assert!(
        account_is_open(&restarted, &on_restarted).await,
        "sign-in works on the restarted state"
    );
}

/// A relying party that saved the JWKS while a scheduled successor was still pending keeps verifying with it after
/// that successor starts signing. Tokens signed after activation verify against the saved copy, and a token signed
/// before the rotation still does too. The fresh JWKS, read after the old key's publication ended, no longer lists
/// the old key.
async fn cached_jwks_covers_a_scheduled_rotation(backend: Backend) {
    let Some(a) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&a, "alice").await;
    let b = a.replica().await;
    let old = tokens(&b, &admin).await;
    let old_access = str_field(&old, "access_token").to_owned();
    let old_es = open_key(&stored_keys(&a).await, ES256).kid;

    a.shift_signing_keys_for_tests(period(&a)).await;
    let at = whole_micros(OffsetDateTime::now_utc());
    pass(&a, at).await.expect("the scheduled pass finishes");
    let pending = pending_key(&stored_keys(&a).await, ES256, at);
    let cached_bytes = jwks_bytes(&b).await;
    let cached = jwks_of(&cached_bytes);
    assert!(
        published_kids(&cached).contains(&pending.kid),
        "the JWKS saved before activation already publishes the pending key"
    );

    // Time moves on by 25 hours: the successor is active, and the old key ended an hour ago.
    a.shift_signing_keys_for_tests(Duration::hours(25)).await;
    let issued = tokens(&b, &admin).await;
    let issued_access = str_field(&issued, "access_token").to_owned();
    let issued_id = str_field(&issued, "id_token").to_owned();
    assert!(
        kid_of(&issued_access) == pending.kid && kid_of(&issued_id) == pending.kid,
        "a token issued after activation is signed by the scheduled successor"
    );
    verify(&cached, &issued_access);
    verify(&cached, &issued_id);
    verify(&cached, &old_access);

    let fresh = jwks_of(&jwks_bytes(&b).await);
    assert!(
        !published_kids(&fresh).contains(&old_es),
        "the fresh JWKS no longer publishes the old key once its publication has ended"
    );
    assert!(
        published_kids(&fresh).contains(&pending.kid),
        "the fresh JWKS publishes the successor"
    );
}

/// A scheduled key that has ended is erased once, five minutes after its end. Its sealed public copy stays. A
/// logout hint that it signed before the erasure still verifies afterwards, and it ends the live session. The
/// erasure is audited once per key, and another pass at the same instant erases and audits nothing more.
async fn scheduled_retirement_erases_after_skew_and_keeps_public_verification(backend: Backend) {
    let Some(a) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&a, "alice").await;
    let old_token = tokens(&a, &admin).await;
    let old_access = str_field(&old_token, "access_token").to_owned();
    let old_stored = stored_keys(&a).await;
    let es_prior = open_key(&old_stored, ES256);
    let rs_prior = open_key(&old_stored, RS256);

    // A live browser session and a hint that the old ES256 key signs while it still holds its private bytes.
    register_rp(&a).await;
    let user = new_user(&a, "bob").await;
    let raw = live_session(&a, &user).await;
    let (sid, auth_time) = listed(&a, &user, &raw).await;
    let hint = id_hint(&a, &user, sid, auth_time).await;
    assert!(
        kid_of(&hint) == es_prior.kid,
        "the hint is signed by the key that signs before the rotation"
    );

    // Schedule the rotation, then move time so the successors are active and the old keys ended ten minutes ago.
    // The old keys are still published for five more minutes, and the erasure runs at five minutes past the end.
    a.shift_signing_keys_for_tests(period(&a)).await;
    let at = whole_micros(OffsetDateTime::now_utc());
    pass(&a, at).await.expect("the scheduled pass finishes");
    a.shift_signing_keys_for_tests(LEAD + Duration::minutes(10))
        .await;
    let rows = stored_keys(&a).await;
    let retired_at = key_named(&rows, &es_prior.kid)
        .retired_at
        .expect("the old ES256 key has ended");
    // Each algorithm rotates in its own transaction with its own locked clock, so the two ends can differ by a few
    // moments. The erasure pass waits for the later end, so both keys are past their skew.
    let rs_retired_at = key_named(&rows, &rs_prior.kid)
        .retired_at
        .expect("the old RS256 key has ended");
    let latest_end = retired_at.max(rs_retired_at);
    let public_before = key_named(&rows, &es_prior.kid).sealed_public_jwk.clone();
    let old_jwks = jwks_of(&jwks_bytes(&a).await);
    verify(&old_jwks, &old_access);
    assert!(
        !key_named(&rows, &rs_prior.kid)
            .sealed_private_key
            .is_empty(),
        "the ended key keeps its private bytes until an erasure pass runs"
    );

    // Five minutes past the end: the private bytes of both ended keys go, once, and each is audited.
    pass(&a, latest_end + KEY_SKEW)
        .await
        .expect("the erasure pass finishes");
    let erased = stored_keys(&a).await;
    for kid in [&es_prior.kid, &rs_prior.kid] {
        let row = key_named(&erased, kid);
        assert!(
            row.sealed_private_key.is_empty(),
            "the private bytes of an ended key are erased after the skew"
        );
    }
    assert!(
        key_named(&erased, &es_prior.kid).sealed_public_jwk == public_before,
        "the sealed public copy of the erased key is kept"
    );
    let retirements = events(&a, "key.retire").await;
    assert!(
        retirements.len() == 2,
        "one key.retire is audited per erased key"
    );
    for event in &retirements {
        assert!(
            event.actor.is_none(),
            "a scheduled erasure has no administrator"
        );
    }
    pass(&a, latest_end + KEY_SKEW + Duration::minutes(1))
        .await
        .expect("a second erasure pass finishes");
    assert!(
        events(&a, "key.retire").await.len() == 2,
        "a second pass erases and audits nothing more"
    );

    // The public copy still verifies the old ES256 key's tokens and hints. The erased key verifies, but no longer
    // signs.
    let after_erasure = jwks_of(&jwks_bytes(&a).await);
    verify(&after_erasure, &old_access);
    let end = get_end_session(
        &a,
        &browser_for(&raw),
        &[
            ("id_token_hint", hint.as_str()),
            ("client_id", RP),
            ("post_logout_redirect_uri", REGISTERED),
            ("state", "xyz"),
        ],
    )
    .await;
    assert!(
        end.status() == StatusCode::FOUND,
        "a hint from the erased key still ends its live session"
    );
    assert!(
        !still_signed_in(&a, &raw).await,
        "the session ended by the hint no longer signs in"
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
    manual_and_scheduled_rotation_race_once,
    restart_keeps_keys_and_schedule,
    cached_jwks_covers_a_scheduled_rotation,
    scheduled_retirement_erases_after_skew_and_keeps_public_verification,
);
