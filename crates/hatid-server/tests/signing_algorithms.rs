//! Signing algorithms over real HTTP, on both stores. A client chooses whether its ID tokens are signed with
//! ES256 or RS256, access tokens are always ES256, and a logout hint from a retired key still signs its live
//! session out until the key's logout window closes. A hint never ends a session it does not name.
//!
//! The server's own bootstrap creates one ES256 and one RS256 key. Each key is picked by its algorithm and its
//! `signing` status from `GET /api/v1/keys`, and no case inserts one. Tokens are verified against the key set the
//! server publishes at the `jwks_uri` of its discovery document, with the issuer and the client as audience.
//! A retired-key hint is signed through `KeyService` while its key still signs. The tenant's key windows are then
//! moved back with `shift_signing_keys_for_tests`, which runs only while no other writer is active.
//!
//! Nothing here prints a token, a code, a claim, a hash, a cookie, a URL or a response body. Every assertion has a
//! fixed label. Each case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use std::sync::Arc;

use common::*;
use hatid::CLI_CLIENT_ID;
use hatid_server::crypto::key_material::SigningAlg;
use hatid_server::crypto::master_key::MasterKey;
use hatid_server::crypto::signing::KeyService;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, ORIGIN};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use url::Url;

/// The built-in CLI client's loopback callback. Its admin bearer reaches the key and client routes.
const CLI_REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// RFC 7636 appendix B: a verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// Asks for the admin scope, which only an administrator's session receives.
const ADMIN_SCOPE: &str = "openid profile groups hatid:admin";
/// What a relying party asks for: an ID token, the groups, and a refresh token.
const RP_SCOPE: &str = "openid profile groups offline_access";
/// The relying party's HTTPS callback and its post-logout URI. Both are matched exactly.
const RP_REDIRECT: &str = "https://app.example.test/callback";
const RP_LOGOUT: &str = "https://app.example.test/after-logout";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const FORM: &str = "application/x-www-form-urlencoded";
/// The field the device confirmation page carries its one-use ceremony in.
const CONFIRMATION_FIELD: &str = "name=\"confirmation\" value=\"";
const ES256: &str = "ES256";
const RS256: &str = "RS256";

/// A form body, encoded as the browser and the token endpoint read it.
fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs.iter().copied())
        .finish()
}

/// One admin API call with a bearer and an optional JSON body. Returns the status and the parsed body.
async fn admin_call(
    server: &TestServer,
    method: Method,
    path: &str,
    authorization: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = plain_client()
        .request(method, server.base.join(path).expect("admin path"))
        .header(AUTHORIZATION, authorization);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.expect("send the admin request");
    let status = response.status();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    (status, body)
}

/// Runs `GET /authorize` as `browser` and returns the code the redirect carries.
async fn authorization_code(
    server: &TestServer,
    browser: &reqwest::Client,
    client: &str,
    redirect: &str,
    scope: &str,
) -> String {
    let mut target = server.base.join("authorize").expect("authorize path");
    target.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", client),
        ("redirect_uri", redirect),
        ("scope", scope),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let response = browser.get(target).send().await.expect("send /authorize");
    assert!(
        response.status() == StatusCode::FOUND,
        "authorize redirects with a code"
    );
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("authorize names where to go");
    server
        .base
        .join(location)
        .expect("the redirect is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .expect("the redirect carries a code")
}

/// Posts a token request with `body`, without client authentication.
async fn token_form(server: &TestServer, body: &str) -> (StatusCode, Value) {
    let response = plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(CONTENT_TYPE, FORM)
        .body(body.to_owned())
        .send()
        .await
        .expect("send the token request");
    let status = response.status();
    (
        status,
        response.json::<Value>().await.unwrap_or(Value::Null),
    )
}

/// The admin bearer the admin routes accept: the built-in CLI client's access token, for an administrator's
/// session that asks for `hatid:admin`.
async fn admin_bearer(server: &TestServer, browser: &reqwest::Client) -> String {
    let code = authorization_code(server, browser, CLI_CLIENT_ID, CLI_REDIRECT, ADMIN_SCOPE).await;
    let (status, body) = token_form(
        server,
        &form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", CLI_REDIRECT),
            ("code_verifier", VERIFIER),
            ("client_id", CLI_CLIENT_ID),
        ]),
    )
    .await;
    assert!(
        status == StatusCode::OK,
        "the CLI client exchanges its code"
    );
    format!(
        "Bearer {}",
        body["access_token"]
            .as_str()
            .expect("the exchange carries an access token")
    )
}

/// Registers a public relying party through the admin API. It may use the authorization code, refresh and
/// device grants, and it skips consent. Its ID token algorithm is `alg` when given, and the default otherwise.
async fn register_rp(
    server: &TestServer,
    authorization: &str,
    name: &str,
    alg: Option<&str>,
) -> String {
    let mut body = json!({
        "name": name,
        "client_type": "public",
        "redirect_uris": [RP_REDIRECT],
        "grant_types": ["authorization_code", "refresh_token", DEVICE_GRANT],
        "scopes": ["openid", "profile", "groups", "offline_access"],
        "skip_consent": true,
        "post_logout_redirect_uris": [RP_LOGOUT],
    });
    if let Some(alg) = alg {
        body["id_token_signed_response_alg"] = json!(alg);
    }
    let (status, created) = admin_call(
        server,
        Method::POST,
        "/api/v1/clients",
        authorization,
        Some(body),
    )
    .await;
    assert!(
        status == StatusCode::CREATED,
        "the admin API registers the relying party"
    );
    created["client"]["id"]
        .as_str()
        .expect("the created client has an ID")
        .to_owned()
}

/// Sets the relying party's ID token algorithm through `PATCH /api/v1/clients/{id}`.
async fn set_id_token_alg(server: &TestServer, authorization: &str, client: &str, alg: &str) {
    let (status, _) = admin_call(
        server,
        Method::PATCH,
        &format!("/api/v1/clients/{client}"),
        authorization,
        Some(json!({ "id_token_signed_response_alg": alg })),
    )
    .await;
    assert!(
        status == StatusCode::OK,
        "the admin API accepts the algorithm change"
    );
}

/// The one signing key of `alg` that is `signing` now, read from `GET /api/v1/keys`. Exactly one must exist.
async fn signing_kid(server: &TestServer, authorization: &str, alg: &str) -> String {
    let (status, keys) = admin_call(server, Method::GET, "/api/v1/keys", authorization, None).await;
    assert!(
        status == StatusCode::OK,
        "the admin API lists the signing keys"
    );
    let signing: Vec<String> = keys.as_array().map_or_else(Vec::new, |rows| {
        rows.iter()
            .filter(|row| row["alg"] == alg && row["status"] == "signing")
            .filter_map(|row| row["kid"].as_str().map(str::to_owned))
            .collect()
    });
    assert!(
        signing.len() == 1,
        "exactly one signing key of the algorithm exists"
    );
    signing[0].clone()
}

/// The key set the server publishes, fetched through its discovery document's `jwks_uri`.
async fn published_jwks(server: &TestServer) -> Value {
    let discovery: Value = plain_client()
        .get(
            server
                .base
                .join(".well-known/openid-configuration")
                .expect("discovery path"),
        )
        .send()
        .await
        .expect("send discovery")
        .json()
        .await
        .expect("discovery is JSON");
    let uri = discovery["jwks_uri"]
        .as_str()
        .expect("discovery names the key set");
    let path = Url::parse(uri)
        .expect("the key set is named by a URL")
        .path()
        .to_owned();
    let response = plain_client()
        .get(server.base.join(&path).expect("key set path"))
        .send()
        .await
        .expect("send the key set request");
    assert!(
        response.status() == StatusCode::OK,
        "the key set answers 200"
    );
    response.json().await.expect("the key set is JSON")
}

/// Verifies `token` against the published key `kid`, for `alg`, with the issuer and `client` as audience. Returns
/// its claims. The algorithm comes from the header, and must equal `alg`.
fn verified(
    issuer: &str,
    jwks: &Value,
    token: &str,
    client: &str,
    alg: Algorithm,
    kid: &str,
) -> Value {
    let header = decode_header(token).expect("the token has a readable header");
    assert!(
        header.alg == alg,
        "the token is signed with the expected algorithm"
    );
    assert!(
        header.kid.as_deref() == Some(kid),
        "the token names the expected key"
    );
    let published = jwks["keys"]
        .as_array()
        .and_then(|keys| keys.iter().find(|key| key["kid"].as_str() == Some(kid)))
        .expect("the published key set holds the named key");
    let jwk: Jwk = serde_json::from_value(published.clone()).expect("the published key is a JWK");
    let key = DecodingKey::from_jwk(&jwk).expect("the published key can verify");
    let mut validation = Validation::new(alg);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[client]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    decode::<Value>(token, &key, &validation)
        .expect("the token verifies against its published key")
        .claims
}

/// The two tokens of one grant, with the ID token's claims.
struct Checked {
    id_token: String,
    id_claims: Value,
    access_token: String,
}

/// Checks a grant's response: the ID token verifies under `id`, and the access token verifies as ES256 under
/// `access_kid`. Both are checked against the published key set.
fn checked(
    issuer: &str,
    jwks: &Value,
    body: &Value,
    client: &str,
    id: (Algorithm, &str),
    access_kid: &str,
) -> Checked {
    let id_token = body["id_token"]
        .as_str()
        .expect("the grant carries an ID token")
        .to_owned();
    let access_token = body["access_token"]
        .as_str()
        .expect("the grant carries an access token")
        .to_owned();
    let id_claims = verified(issuer, jwks, &id_token, client, id.0, id.1);
    verified(
        issuer,
        jwks,
        &access_token,
        client,
        Algorithm::ES256,
        access_kid,
    );
    Checked {
        id_token,
        id_claims,
        access_token,
    }
}

/// Runs the authorization code grant for `client` as `browser`, with PKCE and the relying party's callback.
async fn code_tokens(
    server: &TestServer,
    browser: &reqwest::Client,
    client: &str,
) -> (StatusCode, Value) {
    let code = authorization_code(server, browser, client, RP_REDIRECT, RP_SCOPE).await;
    token_form(
        server,
        &form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", RP_REDIRECT),
            ("code_verifier", VERIFIER),
            ("client_id", client),
        ]),
    )
    .await
}

/// Runs the device grant for `client`. `browser` is signed in, and approves the user code it is shown.
async fn device_tokens(
    server: &TestServer,
    browser: &reqwest::Client,
    client: &str,
) -> (StatusCode, Value) {
    let origin = server.base.origin().ascii_serialization();
    let started = plain_client()
        .post(
            server
                .base
                .join("device_authorization")
                .expect("device path"),
        )
        .header(CONTENT_TYPE, FORM)
        .body(form(&[("client_id", client), ("scope", RP_SCOPE)]))
        .send()
        .await
        .expect("send the device initiation");
    assert!(
        started.status() == StatusCode::OK,
        "the device initiation answers 200"
    );
    let started: Value = started.json().await.expect("the device initiation is JSON");
    let device = started["device_code"]
        .as_str()
        .expect("a device code")
        .to_owned();
    let user = started["user_code"]
        .as_str()
        .expect("a user code")
        .to_owned();

    let shown = browser
        .post(server.base.join("device").expect("device page path"))
        .header(CONTENT_TYPE, FORM)
        .header(ORIGIN, origin.as_str())
        .body(form(&[("user_code", user.as_str())]))
        .send()
        .await
        .expect("send the user code");
    assert!(
        shown.status() == StatusCode::OK,
        "the user code is shown a confirmation"
    );
    let html = shown.text().await.expect("the confirmation page is text");
    let confirmation = html
        .find(CONFIRMATION_FIELD)
        .and_then(|start| {
            let rest = &html[start + CONFIRMATION_FIELD.len()..];
            rest.find('"').map(|end| rest[..end].to_owned())
        })
        .expect("the confirmation carries its ceremony");

    let decided = browser
        .post(server.base.join("device/decision").expect("decision path"))
        .header(CONTENT_TYPE, FORM)
        .header(ORIGIN, origin.as_str())
        .body(form(&[
            ("confirmation", confirmation.as_str()),
            ("decision", "approve"),
        ]))
        .send()
        .await
        .expect("send the decision");
    assert!(
        decided.status() == StatusCode::OK,
        "the approval is answered 200"
    );

    token_form(
        server,
        &form(&[
            ("grant_type", DEVICE_GRANT),
            ("device_code", device.as_str()),
            ("client_id", client),
        ]),
    )
    .await
}

/// The status of `GET /userinfo` with `bearer` as the token.
async fn userinfo_status(server: &TestServer, bearer: &str) -> StatusCode {
    plain_client()
        .get(server.base.join("userinfo").expect("userinfo path"))
        .header(AUTHORIZATION, format!("Bearer {bearer}"))
        .send()
        .await
        .expect("send GET /userinfo")
        .status()
}

/// `GET /end_session` with `pairs` in the query, sent by `browser`.
async fn end_session(
    server: &TestServer,
    browser: &reqwest::Client,
    pairs: &[(&str, &str)],
) -> reqwest::Response {
    let mut target = server.base.join("end_session").expect("end_session path");
    target.query_pairs_mut().extend_pairs(pairs.iter().copied());
    browser
        .get(target)
        .send()
        .await
        .expect("send GET /end_session")
}

/// The `Location` header of `response`, if it has one.
fn location_of(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

/// Whether `browser` still signs in: `GET /account` answers 200 while its session is live.
async fn still_signed_in(server: &TestServer, browser: &reqwest::Client) -> bool {
    browser
        .get(server.base.join("account").expect("account path"))
        .send()
        .await
        .expect("send GET /account")
        .status()
        == StatusCode::OK
}

/// A browser signed in for real, with the claims of the ID token its code grant issued. Those claims name
/// the browser's own session, so a hint built from them binds to that session and to no other.
struct Live {
    browser: reqwest::Client,
    claims: Value,
}

/// Signs `browser` into `client` through the code grant, and keeps the ID token claims.
async fn live(
    server: &TestServer,
    browser: reqwest::Client,
    client: &str,
    jwks: &Value,
    kid: &str,
) -> Live {
    let (status, body) = code_tokens(server, &browser, client).await;
    assert!(status == StatusCode::OK, "the code grant answers 200");
    let issuer = server.app_state.config.issuer_str();
    let id_token = body["id_token"]
        .as_str()
        .expect("the grant carries an ID token");
    let claims = verified(issuer, jwks, id_token, client, Algorithm::ES256, kid);
    Live { browser, claims }
}

/// An ID hint that has already expired, for the live session of `live`. It is signed by the ES256 key that signs
/// now, through `KeyService` with the server's own store, tenant and master key. Its claims are the session's.
async fn expired_hint(server: &TestServer, live: &Live, client: &str) -> String {
    let now = OffsetDateTime::now_utc();
    let claims = json!({
        "iss": server.app_state.config.issuer_str(),
        "sub": live.claims["sub"].clone(),
        "aud": client,
        "iat": (now - Duration::minutes(15)).unix_timestamp(),
        "exp": (now - Duration::minutes(5)).unix_timestamp(),
        "auth_time": live.claims["auth_time"].clone(),
        "sid": live.claims["sid"].clone(),
    });
    let master = Arc::new(
        MasterKey::load_or_create(&server.app_state.config.data_dir, None)
            .expect("load the test master key from the data directory"),
    );
    let service = KeyService::new(
        server.app_state.store.clone(),
        master,
        server.app_state.tenant.id.clone(),
    );
    let keyring = service.current().await.expect("read the signing keys");
    keyring
        .sign_id_token(SigningAlg::Es256, &claims)
        .expect("sign the expired hint")
}

/// Two live sessions of one relying party, and an expired hint for each, signed while the ES256 key still signs.
/// The key is then retired by hand and its window is moved back 13 days, so the hints are inside their logout
/// window and the key is out of JWKS.
struct Retired {
    client: String,
    live_a: Live,
    live_b: Live,
    hint_a: String,
    hint_b: String,
}

async fn retired_fixture(
    server: &TestServer,
    admin: reqwest::Client,
    passkey: &mut TestPasskey,
) -> Retired {
    let auth = admin_bearer(server, &admin).await;
    let client = register_rp(server, &auth, "rp-retired", None).await;
    let jwks = published_jwks(server).await;
    let kid = signing_kid(server, &auth, ES256).await;
    let live_a = live(server, admin, &client, &jwks, &kid).await;
    let second = signin(server, passkey).await;
    let live_b = live(server, second, &client, &jwks, &kid).await;
    let hint_a = expired_hint(server, &live_a, &client).await;
    let hint_b = expired_hint(server, &live_b, &client).await;

    let (status, _) = admin_call(
        server,
        Method::POST,
        &format!("/api/v1/keys/{kid}/rotate"),
        &auth,
        None,
    )
    .await;
    assert!(status == StatusCode::OK, "the manual rotation answers 200");
    server
        .shift_signing_keys_for_tests(Duration::days(13))
        .await;
    Retired {
        client,
        live_a,
        live_b,
        hint_a,
        hint_b,
    }
}

/// Changes the client's ID token algorithm to ES256, then back to RS256. Each change applies to the next code
/// grant, which must carry an ID token of the new algorithm and an ES256 access token.
async fn switch_applies_to_next_token(
    server: &TestServer,
    browser: &reqwest::Client,
    auth: &str,
    client: &str,
    issuer: &str,
    jwks: &Value,
    (es, rs): (&str, &str),
) {
    set_id_token_alg(server, auth, client, ES256).await;
    let (status, switched) = code_tokens(server, browser, client).await;
    assert!(
        status == StatusCode::OK,
        "the code grant answers 200 after the change"
    );
    checked(issuer, jwks, &switched, client, (Algorithm::ES256, es), es);

    set_id_token_alg(server, auth, client, RS256).await;
    let (status, back) = code_tokens(server, browser, client).await;
    assert!(
        status == StatusCode::OK,
        "the code grant answers 200 after switching back"
    );
    checked(issuer, jwks, &back, client, (Algorithm::RS256, rs), es);
}

async fn rs256_client_gets_rs256_id_tokens_only(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (browser, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &browser).await;
    let issuer = server.app_state.config.issuer_str().to_owned();
    let client = register_rp(&server, &auth, "rp-rs256", Some(RS256)).await;
    let jwks = published_jwks(&server).await;
    let es = signing_kid(&server, &auth, ES256).await;
    let rs = signing_kid(&server, &auth, RS256).await;

    let (status, code) = code_tokens(&server, &browser, &client).await;
    assert!(status == StatusCode::OK, "the code grant answers 200");
    let first = checked(
        &issuer,
        &jwks,
        &code,
        &client,
        (Algorithm::RS256, rs.as_str()),
        &es,
    );
    assert!(
        userinfo_status(&server, &first.access_token).await == StatusCode::OK,
        "the ES256 access token is accepted"
    );
    assert!(
        userinfo_status(&server, &first.id_token).await != StatusCode::OK,
        "an RS256 ID token is never accepted as an access token"
    );
    assert!(
        first.id_claims["sid"].is_string(),
        "the ID token names its session"
    );
    let refresh = code["refresh_token"]
        .as_str()
        .expect("offline_access issues a refresh token")
        .to_owned();

    let (status, refreshed) = token_form(
        &server,
        &form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
            ("client_id", client.as_str()),
        ]),
    )
    .await;
    assert!(status == StatusCode::OK, "the refresh grant answers 200");
    checked(
        &issuer,
        &jwks,
        &refreshed,
        &client,
        (Algorithm::RS256, rs.as_str()),
        &es,
    );

    let (status, device) = device_tokens(&server, &browser, &client).await;
    assert!(status == StatusCode::OK, "the device grant answers 200");
    checked(
        &issuer,
        &jwks,
        &device,
        &client,
        (Algorithm::RS256, rs.as_str()),
        &es,
    );

    switch_applies_to_next_token(
        &server,
        &browser,
        &auth,
        &client,
        &issuer,
        &jwks,
        (es.as_str(), rs.as_str()),
    )
    .await;

    let ended = end_session(
        &server,
        &browser,
        &[
            ("id_token_hint", first.id_token.as_str()),
            ("client_id", client.as_str()),
            ("post_logout_redirect_uri", RP_LOGOUT),
        ],
    )
    .await;
    assert!(
        ended.status() == StatusCode::FOUND,
        "an RS256 hint for its own session redirects"
    );
    assert!(
        location_of(&ended).as_deref() == Some(RP_LOGOUT),
        "the browser returns to the registered post-logout URI"
    );
    assert!(
        !still_signed_in(&server, &browser).await,
        "the RS256 hint ended its session"
    );
}

async fn expired_hint_from_a_retired_key_still_signs_out(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    let retired = retired_fixture(&server, admin, &mut passkey).await;

    let ended = end_session(
        &server,
        &retired.live_a.browser,
        &[
            ("id_token_hint", retired.hint_a.as_str()),
            ("client_id", retired.client.as_str()),
            ("post_logout_redirect_uri", RP_LOGOUT),
        ],
    )
    .await;
    assert!(
        ended.status() == StatusCode::FOUND,
        "an expired hint from a retired key redirects for its live session"
    );
    assert!(
        location_of(&ended).as_deref() == Some(RP_LOGOUT),
        "the browser returns to the registered post-logout URI"
    );
    assert!(
        !still_signed_in(&server, &retired.live_a.browser).await,
        "the hint ended its own session"
    );
    assert!(
        still_signed_in(&server, &retired.live_b.browser).await,
        "the other session stays signed in"
    );

    // Fourteen days and six minutes after the key ended, its logout window has closed.
    server
        .shift_signing_keys_for_tests(Duration::days(1) + Duration::minutes(6))
        .await;
    let refused = end_session(
        &server,
        &retired.live_b.browser,
        &[
            ("id_token_hint", retired.hint_b.as_str()),
            ("client_id", retired.client.as_str()),
            ("post_logout_redirect_uri", RP_LOGOUT),
        ],
    )
    .await;
    assert!(
        refused.status() == StatusCode::BAD_REQUEST,
        "a hint from a key past its logout window is refused"
    );
    assert!(
        still_signed_in(&server, &retired.live_b.browser).await,
        "the refused hint ended nothing"
    );
}

async fn expired_hint_still_needs_its_session(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, mut passkey) = register_admin_with_passkey(&server, "alice").await;
    let retired = retired_fixture(&server, admin, &mut passkey).await;

    // Another session of the same user does not bind to the hint's session, so the expired hint is refused.
    let other = end_session(
        &server,
        &retired.live_b.browser,
        &[
            ("id_token_hint", retired.hint_a.as_str()),
            ("client_id", retired.client.as_str()),
            ("post_logout_redirect_uri", RP_LOGOUT),
        ],
    )
    .await;
    assert!(
        other.status() == StatusCode::BAD_REQUEST,
        "an expired hint from another session is refused"
    );
    assert!(
        still_signed_in(&server, &retired.live_a.browser).await,
        "the hint's own session stays signed in"
    );
    assert!(
        still_signed_in(&server, &retired.live_b.browser).await,
        "the browser of the other session stays signed in"
    );

    // Without a cookie, a GET cannot bind the hint at all, so it is refused the same way.
    let anonymous = end_session(
        &server,
        &plain_client(),
        &[
            ("id_token_hint", retired.hint_a.as_str()),
            ("client_id", retired.client.as_str()),
            ("post_logout_redirect_uri", RP_LOGOUT),
        ],
    )
    .await;
    assert!(
        anonymous.status() == StatusCode::BAD_REQUEST,
        "an expired hint without a session is refused"
    );
    assert!(
        still_signed_in(&server, &retired.live_a.browser).await,
        "the refused anonymous hint ended nothing"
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
    rs256_client_gets_rs256_id_tokens_only,
    expired_hint_from_a_retired_key_still_signs_out,
    expired_hint_still_needs_its_session,
);
