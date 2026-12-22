//! Helpers for the issuer-change rehearsal in `issuer_tokens.rs`: plain protocol calls, an independent check of
//! signed tokens against the published JWKS, the raw epoch header, and a direct read of the stored epoch.
//!
//! Nothing here prints a token, a code, a secret, a database URL or a response body. Failures use fixed labels.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hatid::CLI_CLIENT_ID;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sqlx::Connection as _;
use url::Url;
use uuid::Uuid;

use hatid_server::test_support::{Backend, TestServer, plain_client};

/// The name of the private, non-critical header that carries the issuer epoch on every signed token.
pub const EPOCH_HEADER: &str = "hatid_issuer_epoch";
/// The loopback redirect the CLI client registers. Any port matches.
pub const CLI_REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// The scopes the rehearsal asks for. The admin scope is only granted to an administrator.
pub const ADMIN_SCOPE: &str = "openid profile groups hatid:admin";
pub const USER_SCOPE: &str = "openid profile groups offline_access";
pub const MACHINE_SCOPE: &str = "api:read";
/// The RFC 8628 device grant type.
pub const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// A response from a protocol or admin endpoint, reduced to what the checks need.
pub struct Reply {
    pub status: StatusCode,
    pub www_authenticate: Option<String>,
    pub body: Value,
}

/// Reads a response. A body that is not JSON becomes `null`, so no body text is ever printed.
pub async fn reply(response: reqwest::Response) -> Reply {
    let status = response.status();
    let www_authenticate = response
        .headers()
        .get(WWW_AUTHENTICATE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Reply {
        status,
        www_authenticate,
        body,
    }
}

/// A form body with each value percent-encoded.
fn encode(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    serializer.finish()
}

/// The HTTP Basic credentials for a confidential client.
pub fn basic(client_id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{client_id}:{secret}")))
}

/// Posts a form to a protocol endpoint, with an optional `Authorization` header.
pub async fn form(
    base: &Url,
    path: &str,
    authorization: Option<&str>,
    pairs: &[(&str, &str)],
) -> Reply {
    let mut request = plain_client()
        .post(base.join(path).expect("endpoint path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(encode(pairs));
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    reply(request.send().await.expect("send the form")).await
}

/// A GET with a bearer token, if one is given, and no cookies.
pub async fn get(base: &Url, path: &str, bearer: Option<&str>) -> Reply {
    let mut request = plain_client().get(base.join(path).expect("request path"));
    if let Some(token) = bearer {
        request = request.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    reply(request.send().await.expect("send the request")).await
}

/// A JSON request to the administrator API, with a bearer token.
pub async fn api(
    base: &Url,
    method: Method,
    path: &str,
    bearer: &str,
    body: Option<Value>,
) -> Reply {
    let mut request = plain_client()
        .request(method, base.join(path).expect("admin path"))
        .header(AUTHORIZATION, format!("Bearer {bearer}"));
    if let Some(body) = body {
        request = request.json(&body);
    }
    reply(request.send().await.expect("send the admin request")).await
}

/// The token set of one successful token response. It is never printed.
pub struct Tokens {
    pub access: String,
    pub id: Option<String>,
    pub refresh: Option<String>,
}

/// Reads the tokens of a response that must be a success. `what` is a fixed label for the failure.
pub fn tokens_of(reply: &Reply, what: &str) -> Tokens {
    assert!(
        reply.status == StatusCode::OK,
        "{what}: the token request succeeds"
    );
    let access = reply.body["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("{what}: the response carries an access token"))
        .to_owned();
    Tokens {
        access,
        id: reply.body["id_token"].as_str().map(str::to_owned),
        refresh: reply.body["refresh_token"].as_str().map(str::to_owned),
    }
}

/// The published key set.
pub async fn jwks(base: &Url) -> Value {
    let reply = get(base, "/jwks", None).await;
    assert!(reply.status == StatusCode::OK, "the JWKS is published");
    reply.body
}

/// The key IDs in a JWKS, in the order published, for comparing key sets.
pub fn key_ids(jwks: &Value) -> Vec<String> {
    jwks["keys"]
        .as_array()
        .expect("the JWKS lists keys")
        .iter()
        .map(|key| key["kid"].as_str().expect("each key has a kid").to_owned())
        .collect()
}

/// Verifies `token` against `jwks`, with the key its header names. It checks the signature, the issuer, the
/// audience and the presence of `exp`, `iss`, `aud` and `sub`, and returns the claims. This does not use the
/// server's own verifier.
pub fn verified(token: &str, jwks: &Value, issuer: &str, audience: &str) -> Value {
    let header = jsonwebtoken::decode_header(token).expect("the token has a readable header");
    let kid = header.kid.expect("the token names its key");
    let key = jwks["keys"]
        .as_array()
        .expect("the JWKS lists keys")
        .iter()
        .find(|key| key["kid"].as_str() == Some(kid.as_str()))
        .expect("the JWKS publishes the key the token names");
    let decoding = DecodingKey::from_ec_components(
        key["x"].as_str().expect("the x coordinate"),
        key["y"].as_str().expect("the y coordinate"),
    )
    .expect("a P-256 key");
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[audience]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    jsonwebtoken::decode::<Value>(token, &decoding, &validation)
        .expect("the token verifies against the JWKS for its issuer and audience")
        .claims
}

/// A member of a token's protected header, read from the raw bytes. The member must not be listed as critical.
pub fn header_member(token: &str, name: &str) -> Option<Value> {
    let segment = token.split('.').next().expect("a JWS has a header");
    let bytes = URL_SAFE_NO_PAD
        .decode(segment)
        .expect("the header is base64url");
    let header: Value = serde_json::from_slice(&bytes).expect("the header is JSON");
    assert!(
        !header
            .get("crit")
            .is_some_and(|crit| crit.to_string().contains(EPOCH_HEADER)),
        "the epoch header is not critical"
    );
    header.get(name).cloned()
}

/// Verifies `token` for `issuer` and `audience`, and checks its epoch header: absent when `epoch` is `None`,
/// otherwise exactly the stored epoch text. Returns the verified claims.
pub fn issued_by(
    token: &str,
    jwks: &Value,
    issuer: &str,
    audience: &str,
    epoch: Option<&str>,
    what: &str,
) -> Value {
    let claims = verified(token, jwks, issuer, audience);
    let member = header_member(token, EPOCH_HEADER);
    match epoch {
        None => assert!(member.is_none(), "{what}: no epoch header before a change"),
        Some(text) => assert!(
            member == Some(Value::String(text.to_owned())),
            "{what}: the epoch header is the stored epoch"
        ),
    }
    claims
}

/// The epoch the database stores for the default tenant, read on its own connection. `None` means no epoch.
pub async fn stored_epoch(backend: Backend, database_url: &str) -> Option<String> {
    match backend {
        Backend::Sqlite => {
            let mut conn = sqlx::SqliteConnection::connect(database_url)
                .await
                .expect("open the database");
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT issuer_epoch FROM tenants WHERE slug = 'default'",
            )
            .fetch_one(&mut conn)
            .await
            .expect("read the stored epoch")
        }
        Backend::Postgres => {
            let mut conn = sqlx::PgConnection::connect(database_url)
                .await
                .expect("open the database");
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT issuer_epoch::text FROM tenants WHERE slug = 'default'",
            )
            .fetch_one(&mut conn)
            .await
            .expect("read the stored epoch")
        }
    }
}

/// Checks that `epoch` is a canonical, lower-case, hyphenated version 4 UUID, as the change writes it.
pub fn assert_canonical_v4(epoch: &str) {
    let parsed = Uuid::parse_str(epoch).expect("the stored epoch is a UUID");
    assert!(parsed.to_string() == epoch, "the epoch is canonical text");
    assert!(
        parsed.get_version_num() == 4,
        "the epoch is a version 4 UUID"
    );
}

/// A confidential client's ID and secret, as the admin API returns them at registration.
pub struct Confidential {
    pub id: String,
    pub secret: String,
}

/// Runs `/authorize` as a signed-in browser and returns where it redirects.
pub async fn authorize(
    server: &TestServer,
    session: &reqwest::Client,
    client_id: &str,
    redirect: &str,
    scope: &str,
) -> Url {
    let mut url = server.base.join("/authorize").expect("authorize URL");
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("scope", scope),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let response = session.get(url).send().await.expect("send /authorize");
    assert!(
        response.status() == StatusCode::FOUND,
        "/authorize redirects"
    );
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("the redirect carries a Location");
    server.base.join(location).expect("Location is a URL")
}

/// The authorization code in a redirect target.
pub fn code_in(target: &Url) -> String {
    target
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .expect("the redirect carries a code")
}

/// Exchanges an authorization code for the CLI client, with the verifier the challenge was made from.
pub async fn redeem(base: &Url, code: &str) -> Reply {
    form(
        base,
        "/token",
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", CLI_REDIRECT),
            ("client_id", CLI_CLIENT_ID),
            ("code_verifier", VERIFIER),
        ],
    )
    .await
}

/// Refreshes a token for the CLI client.
pub async fn refresh(base: &Url, refresh_token: &str) -> Reply {
    form(
        base,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", CLI_CLIENT_ID),
        ],
    )
    .await
}

/// Introspects `token` as the resource `caller`.
pub async fn introspect(base: &Url, caller: &Confidential, token: &str) -> Reply {
    form(
        base,
        "/introspect",
        Some(&basic(&caller.id, &caller.secret)),
        &[("token", token)],
    )
    .await
}

/// A client-credentials access token for `client`, with the machine scope.
pub async fn machine_token(base: &Url, client: &Confidential) -> Reply {
    form(
        base,
        "/token",
        Some(&basic(&client.id, &client.secret)),
        &[
            ("grant_type", "client_credentials"),
            ("scope", MACHINE_SCOPE),
        ],
    )
    .await
}

/// Starts a device authorization for the public `client` and returns the device code.
pub async fn device_start(base: &Url, client: &str) -> String {
    let reply = form(
        base,
        "/device_authorization",
        None,
        &[("client_id", client), ("scope", "openid")],
    )
    .await;
    assert!(
        reply.status == StatusCode::OK,
        "the device authorization starts"
    );
    reply.body["device_code"]
        .as_str()
        .expect("the answer carries a device code")
        .to_owned()
}

/// Polls `/token` for a device code as the public `client`.
pub async fn device_poll(base: &Url, client: &str, device_code: &str) -> Reply {
    form(
        base,
        "/token",
        None,
        &[
            ("grant_type", DEVICE_GRANT),
            ("device_code", device_code),
            ("client_id", client),
        ],
    )
    .await
}

/// The `error` member of a refusal, or `None` when the body has none. The text is a fixed protocol code.
pub fn error_of(reply: &Reply) -> Option<&str> {
    reply.body["error"].as_str()
}

/// The admin-API body that registers a resource server, which has no grants and no scopes.
pub fn resource_body(name: &str) -> Value {
    json!({
        "name": name,
        "client_type": "confidential",
        "redirect_uris": [],
        "grant_types": [],
        "scopes": [],
        "skip_consent": false,
    })
}

/// The admin-API body that registers a machine client for the resource `target`.
pub fn machine_body(name: &str, target: &str) -> Value {
    json!({
        "name": name,
        "client_type": "confidential",
        "redirect_uris": [],
        "grant_types": ["client_credentials"],
        "scopes": [MACHINE_SCOPE],
        "skip_consent": false,
        "target_client_id": target,
    })
}

/// Registers a confidential client through the admin API and returns its ID and secret.
pub async fn register_confidential(base: &Url, admin: &str, body: Value) -> Confidential {
    let reply = api(base, Method::POST, "/api/v1/clients", admin, Some(body)).await;
    assert!(
        reply.status == StatusCode::CREATED,
        "the client is registered"
    );
    Confidential {
        id: reply.body["client"]["id"]
            .as_str()
            .expect("the registration names the client")
            .to_owned(),
        secret: reply.body["client_secret"]
            .as_str()
            .expect("the registration returns the secret once")
            .to_owned(),
    }
}

/// Makes the next poll of `device_code` due now and keeps the grant live for ten minutes. A poll that arrives
/// before the server's interval answers `slow_down`, so the rehearsal moves the due time as the device-poll suite does.
pub async fn make_device_poll_due(server: &TestServer, device_code: &str) {
    let now = time::OffsetDateTime::now_utc();
    server
        .set_device_grant_times_for_tests(
            &hatid_server::store::device_code_hash(device_code),
            now - time::Duration::seconds(1),
            now + time::Duration::seconds(600),
        )
        .await;
}
