//! Device authorization initiation over HTTP (issue 22, checkpoint 2a; RFC 8628 sections 3.1 and 3.2), on both stores.
//!
//! `POST /device_authorization` authenticates the client as `/token` does, charges the shared token budgets
//! once per request, and stores one pending grant whose codes are hashes. A refusal writes nothing. The codes
//! and the response body are never printed by an assertion: a failing check names only what it checked.
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::*;
use hatid_server::config::RateLimits;
use hatid_server::store::{ClientRow, SecretHash};
use reqwest::StatusCode;
use reqwest::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;

/// The grant type a device client names.
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// The endpoint under test.
const ENDPOINT: &str = "device_authorization";
/// The secret every confidential client in this suite registers.
const SECRET: &str = "s3cret-device";
/// The form content type the endpoint requires.
const FORM: &str = "application/x-www-form-urlencoded";
/// The user-code alphabet: Crockford base 32, without `I`, `L`, `O` and `U`.
const USER_CODE_ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// The public device client.
const PUBLIC: &str = "device-public";
/// The confidential device client.
const CONFIDENTIAL: &str = "device-confidential";
/// A client registered without the device grant.
const NO_GRANT: &str = "device-no-grant";
/// The scopes the device clients are registered for. `hatid:admin` is not among them.
const REGISTERED_SCOPES: [&str; 3] = ["openid", "profile", "email"];

/// One response: what the endpoint sets and what its body says.
struct Reply {
    status: StatusCode,
    allow: Option<String>,
    cache_control: Option<String>,
    www_authenticate: Option<String>,
    retry_after: Option<String>,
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
    let allow = header(ALLOW);
    let cache_control = header(CACHE_CONTROL);
    let www_authenticate = header(WWW_AUTHENTICATE);
    let retry_after = header(RETRY_AFTER);
    let status = response.status();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Reply {
        status,
        allow,
        cache_control,
        www_authenticate,
        retry_after,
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

/// Posts a raw body to `path` with the given `Content-Type` and optional `Authorization`.
async fn send(
    server: &TestServer,
    path: &str,
    authorization: Option<String>,
    content_type: Option<&str>,
    body: String,
) -> Reply {
    let mut request = plain_client()
        .post(server.base.join(path).expect("endpoint path"))
        .body(body);
    if let Some(value) = content_type {
        request = request.header(CONTENT_TYPE, value);
    }
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    reply(request.send().await.expect("send the request")).await
}

/// Posts a form to the device endpoint.
async fn initiate(
    server: &TestServer,
    authorization: Option<String>,
    pairs: &[(&str, &str)],
) -> Reply {
    send(server, ENDPOINT, authorization, Some(FORM), encode(pairs)).await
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
                ClientRow {
                    id_token_signed_response_alg: "ES256".to_owned(),
                    target_client_id: None,
                    id: id.to_owned(),
                    name: format!("Device {id}"),
                    client_type: client_type.to_owned(),
                    secret_hash,
                    redirect_uris_json: "[]".to_owned(),
                    grant_types_json,
                    scopes_json: scopes.clone(),
                    skip_consent: true,
                    post_logout_redirect_uris_json: "[]".to_owned(),
                },
            )
            .await
            .expect("register a device client");
    }
}

/// Whether a refusal body contains `text`. Used to prove that the body never echoes a secret or a scope the caller
/// sent. The check returns a bool, so a failure never prints the body.
fn echoes(reply: &Reply, text: &str) -> bool {
    reply.body.to_string().contains(text)
}

/// Lowercase hex SHA-256 of `input`.
fn sha256_hex(input: &str) -> String {
    let mut hex = String::new();
    for byte in Sha256::digest(input.as_bytes()) {
        // Writing to a String cannot fail.
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// The device code a successful answer carries.
fn device_code_of(reply: &Reply) -> String {
    reply.body["device_code"].as_str().unwrap_or("").to_owned()
}

/// The user code a successful answer carries.
fn user_code_of(reply: &Reply) -> String {
    reply.body["user_code"].as_str().unwrap_or("").to_owned()
}

/// Checks a successful answer against RFC 8628 §3.2 and the policy, without printing any code.
fn assert_grant_answer(reply: &Reply, server: &TestServer) {
    assert!(reply.status == StatusCode::OK, "the answer is 200");
    assert!(
        reply.cache_control.as_deref() == Some("no-store"),
        "the answer is no-store"
    );
    let keys: BTreeSet<&str> = reply.body.as_object().map_or_else(BTreeSet::new, |object| {
        object.keys().map(String::as_str).collect()
    });
    let expected: BTreeSet<&str> = [
        "device_code",
        "user_code",
        "verification_uri",
        "expires_in",
        "interval",
    ]
    .into_iter()
    .collect();
    assert!(
        keys == expected,
        "the answer carries exactly the five RFC fields and no verification_uri_complete"
    );
    let device_code = device_code_of(reply);
    assert!(
        device_code.len() == 43
            && device_code
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "the device code is 43 unpadded base64url characters"
    );
    assert!(
        URL_SAFE_NO_PAD
            .decode(&device_code)
            .is_ok_and(|bytes| bytes.len() == 32),
        "the device code encodes 256 random bits"
    );
    let user_code = user_code_of(reply);
    assert!(user_code.len() == 9, "the user code is XXXX-XXXX");
    assert!(
        user_code.as_bytes()[4] == b'-',
        "the user code has its display hyphen in the middle"
    );
    assert!(
        user_code
            .bytes()
            .enumerate()
            .filter(|(index, _)| *index != 4)
            .all(|(_, byte)| USER_CODE_ALPHABET.as_bytes().contains(&byte)),
        "the user code uses the Crockford alphabet only"
    );
    let verification = format!("{}/device", server.base.as_str().trim_end_matches('/'));
    assert!(
        reply.body["verification_uri"].as_str() == Some(verification.as_str()),
        "verification_uri is the issuer's /device page"
    );
    assert!(
        reply.body["expires_in"].as_u64() == Some(600),
        "a device code lasts 600 seconds"
    );
    assert!(
        reply.body["interval"].as_u64() == Some(10),
        "the polling interval is 10 seconds"
    );
}

/// Asserts that the stored rows hold only hashes: no raw code appears in any stored text.
async fn assert_hash_only(server: &TestServer, device_code: &str, user_code: &str) {
    let canonical: String = user_code.chars().filter(|c| *c != '-').collect();
    for row in server.device_grant_rows().await {
        for text in [
            &row.device_code_hash,
            &row.user_code_hash,
            &row.client_id,
            &row.requested_scope,
            &row.state,
        ] {
            assert!(
                !text.contains(device_code) && !text.contains(&canonical),
                "no stored column holds a raw device or user code"
            );
        }
        assert!(
            row.device_code_hash == sha256_hex(&format!("hatid:device-code:v1:{device_code}")),
            "the device code is stored as its domain-separated digest"
        );
        assert!(
            row.user_code_hash.len() == 64
                && row
                    .user_code_hash
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "the user code is stored as a 64-character lowercase digest"
        );
        assert!(
            row.user_code_hash != sha256_hex(&canonical),
            "the user code is not stored as an unkeyed digest"
        );
    }
}

/// A server on the default configuration, with the three device clients registered.
async fn start(backend: Backend) -> Option<TestServer> {
    let server = start_or_skip(backend).await?;
    register_clients(&server).await;
    Some(server)
}

/// A server whose token budgets are `limits`, on the clock `clock`. The device clients are registered.
async fn start_limited(
    backend: Backend,
    limits: RateLimits,
    clock: &ManualClock,
) -> Option<TestServer> {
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

/// The number of stored device grants. A refused request must leave it unchanged.
async fn grant_count(server: &TestServer) -> usize {
    server.device_grant_rows().await.len()
}

async fn public_client_starts_a_pending_grant(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let reply = initiate(
        &server,
        None,
        &[("client_id", PUBLIC), ("scope", "openid profile")],
    )
    .await;
    assert_grant_answer(&reply, &server);
    let device_code = device_code_of(&reply);
    let user_code = user_code_of(&reply);
    assert_hash_only(&server, &device_code, &user_code).await;
    let rows = server.device_grant_rows().await;
    assert!(rows.len() == 1, "exactly one grant is stored");
    assert!(
        rows[0].client_id == PUBLIC && rows[0].state == "pending",
        "the grant is pending for the public client"
    );
    assert!(
        rows[0].requested_scope == "openid profile" && rows[0].interval_secs == 10,
        "the grant stores the canonical scope and the 10 second interval"
    );
}

async fn confidential_client_starts_with_basic_or_form(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let by_basic = initiate(
        &server,
        Some(basic(CONFIDENTIAL, SECRET)),
        &[("scope", "openid")],
    )
    .await;
    assert_grant_answer(&by_basic, &server);
    let by_form = initiate(
        &server,
        None,
        &[
            ("client_id", CONFIDENTIAL),
            ("client_secret", SECRET),
            ("scope", "openid"),
        ],
    )
    .await;
    assert_grant_answer(&by_form, &server);
    assert!(
        grant_count(&server).await == 2,
        "each successful request stores one grant"
    );
}

async fn refused_clients_write_nothing(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let unknown = initiate(
        &server,
        Some(basic("no-such-client", SECRET)),
        &[("scope", "openid")],
    )
    .await;
    assert!(
        unknown.is_refusal(StatusCode::UNAUTHORIZED, "invalid_client"),
        "an unknown client is refused as invalid_client"
    );
    assert!(
        unknown.www_authenticate.as_deref() == Some("Basic"),
        "a Basic attempt is answered with the Basic challenge"
    );
    let wrong_basic = initiate(
        &server,
        Some(basic(CONFIDENTIAL, "not-the-secret")),
        &[("scope", "openid")],
    )
    .await;
    assert!(
        wrong_basic.is_refusal(StatusCode::UNAUTHORIZED, "invalid_client"),
        "a wrong Basic secret is refused as invalid_client"
    );
    assert!(
        unknown.body == wrong_basic.body,
        "an unknown client and a wrong secret get the same body"
    );
    let wrong_form = initiate(
        &server,
        None,
        &[
            ("client_id", CONFIDENTIAL),
            ("client_secret", "not-the-secret"),
            ("scope", "openid"),
        ],
    )
    .await;
    assert!(
        wrong_form.is_refusal(StatusCode::UNAUTHORIZED, "invalid_client")
            && wrong_form.www_authenticate.is_none(),
        "a wrong form secret is refused without a Basic challenge"
    );
    let no_secret = initiate(
        &server,
        None,
        &[("client_id", CONFIDENTIAL), ("scope", "openid")],
    )
    .await;
    assert!(
        no_secret.is_refusal(StatusCode::UNAUTHORIZED, "invalid_client"),
        "a confidential client with no secret is refused"
    );
    assert!(
        !echoes(&wrong_basic, "not-the-secret") && !echoes(&wrong_form, "not-the-secret"),
        "a refusal never echoes the secret the caller sent"
    );
    assert!(
        grant_count(&server).await == 0,
        "no refused request stores a grant"
    );
}

async fn client_without_the_device_grant_is_refused(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let reply = initiate(
        &server,
        Some(basic(NO_GRANT, SECRET)),
        &[("scope", "openid")],
    )
    .await;
    assert!(
        reply.is_refusal(StatusCode::BAD_REQUEST, "unauthorized_client"),
        "a client without the device grant is refused as unauthorized_client"
    );
    assert!(
        grant_count(&server).await == 0,
        "the refused client stores no grant"
    );
}

async fn malformed_requests_write_nothing(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let get = plain_client()
        .get(server.base.join(ENDPOINT).expect("endpoint path"))
        .send()
        .await
        .expect("send the request");
    let get = reply(get).await;
    assert!(
        get.status == StatusCode::METHOD_NOT_ALLOWED
            && get.allow.as_deref() == Some("POST")
            && get.cache_control.as_deref() == Some("no-store"),
        "a GET is 405 with Allow: POST and no-store"
    );
    let json_body = send(
        &server,
        ENDPOINT,
        None,
        Some("application/json"),
        encode(&[("client_id", PUBLIC)]),
    )
    .await;
    assert!(
        json_body.is_refusal(StatusCode::BAD_REQUEST, "invalid_request"),
        "a body that is not a form is refused as invalid_request"
    );
    let repeated = initiate(
        &server,
        None,
        &[
            ("client_id", PUBLIC),
            ("client_id", PUBLIC),
            ("scope", "openid"),
        ],
    )
    .await;
    assert!(
        repeated.is_refusal(StatusCode::BAD_REQUEST, "invalid_request"),
        "a repeated parameter is refused as invalid_request"
    );
    let padding = "a".repeat(8 * 1024);
    let oversize = send(
        &server,
        ENDPOINT,
        None,
        Some(FORM),
        format!("client_id={PUBLIC}&scope=openid&pad={padding}"),
    )
    .await;
    assert!(
        oversize.status == StatusCode::PAYLOAD_TOO_LARGE
            && oversize.cache_control.as_deref() == Some("no-store"),
        "a body over 8 KiB is 413 and no-store"
    );
    let missing = initiate(&server, None, &[("scope", "openid")]).await;
    assert!(
        missing.is_refusal(StatusCode::UNAUTHORIZED, "invalid_client")
            && missing.www_authenticate.is_none(),
        "a request with no client is refused without a Basic challenge"
    );
    assert!(
        grant_count(&server).await == 0,
        "no malformed request stores a grant"
    );
}

async fn scopes_are_canonical_or_refused(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let omitted = initiate(&server, None, &[("client_id", PUBLIC)]).await;
    assert_grant_answer(&omitted, &server);
    let repeated = initiate(
        &server,
        None,
        &[("client_id", PUBLIC), ("scope", "profile  openid profile")],
    )
    .await;
    assert_grant_answer(&repeated, &server);
    let rows = server.device_grant_rows().await;
    assert!(
        rows.iter().any(|row| row.requested_scope == "openid")
            && rows
                .iter()
                .any(|row| row.requested_scope == "profile openid"),
        "an omitted scope stores openid, and a repeated list stores its first occurrences"
    );
    let before = grant_count(&server).await;
    for (case, scope) in [
        ("an unregistered scope", "openid bogus-scope-marker"),
        (
            "a scope the server offers but this client did not register",
            "openid hatid:admin",
        ),
        ("an explicit empty scope", ""),
        ("a whitespace-only scope", "   "),
    ] {
        let reply = initiate(&server, None, &[("client_id", PUBLIC), ("scope", scope)]).await;
        assert!(
            reply.is_refusal(StatusCode::BAD_REQUEST, "invalid_scope"),
            "{case} is refused as invalid_scope"
        );
        assert!(
            !echoes(&reply, "bogus-scope-marker"),
            "a scope refusal never echoes the scope the caller sent"
        );
    }
    assert!(
        grant_count(&server).await == before,
        "no refused scope stores a grant"
    );
}

/// A client that registers `hatid:admin` may request it: initiation admits the registered scope set, including
/// the admin scope, and stores it canonically. Membership is checked later, at approval.
async fn a_registered_admin_scope_is_admitted(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: "device-cli".to_owned(),
                name: "Device CLI".to_owned(),
                client_type: "public".to_owned(),
                secret_hash: None,
                redirect_uris_json: "[]".to_owned(),
                grant_types_json: json!([DEVICE_GRANT]).to_string(),
                scopes_json: json!(["openid", "profile", "hatid:admin"]).to_string(),
                skip_consent: true,
                post_logout_redirect_uris_json: "[]".to_owned(),
            },
        )
        .await
        .expect("register a client with the admin scope");
    let reply = initiate(
        &server,
        None,
        &[("client_id", "device-cli"), ("scope", "hatid:admin openid")],
    )
    .await;
    assert_grant_answer(&reply, &server);
    let rows = server.device_grant_rows().await;
    assert!(
        rows.iter()
            .any(|row| row.client_id == "device-cli" && row.requested_scope == "hatid:admin openid"),
        "a registered admin scope is admitted and stored in request order, canonically"
    );
}

async fn omitted_scope_needs_openid_registered(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: "device-profile-only".to_owned(),
                name: "Profile only".to_owned(),
                client_type: "public".to_owned(),
                secret_hash: None,
                redirect_uris_json: "[]".to_owned(),
                grant_types_json: json!([DEVICE_GRANT]).to_string(),
                scopes_json: json!(["profile"]).to_string(),
                skip_consent: true,
                post_logout_redirect_uris_json: "[]".to_owned(),
            },
        )
        .await
        .expect("register a client without openid");
    let reply = initiate(&server, None, &[("client_id", "device-profile-only")]).await;
    assert!(
        reply.is_refusal(StatusCode::BAD_REQUEST, "invalid_scope"),
        "an omitted scope with no openid registration is refused as invalid_scope"
    );
    assert!(
        grant_count(&server).await == 0,
        "the refused request stores no grant"
    );
}

/// Precedence of the checks: authentication first, then the grant, then the scope. A wrong secret is refused as
/// `invalid_client` whatever else the request names, and a client without the grant is refused as
/// `unauthorized_client` before its scope is judged.
async fn authentication_and_grant_precede_scope(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let wrong_secret_bad_scope = initiate(
        &server,
        None,
        &[
            ("client_id", NO_GRANT),
            ("client_secret", "not-the-secret"),
            ("scope", "openid bogus-scope-marker"),
        ],
    )
    .await;
    assert!(
        wrong_secret_bad_scope.is_refusal(StatusCode::UNAUTHORIZED, "invalid_client"),
        "a wrong secret is refused as invalid_client before the grant or scope is judged"
    );
    assert!(
        !echoes(&wrong_secret_bad_scope, "bogus-scope-marker"),
        "the refusal never echoes the scope the caller sent"
    );
    let unknown_bad_scope = initiate(
        &server,
        Some(basic("no-such-client", SECRET)),
        &[("scope", "openid bogus-scope-marker")],
    )
    .await;
    assert!(
        unknown_bad_scope.is_refusal(StatusCode::UNAUTHORIZED, "invalid_client"),
        "an unknown client is refused as invalid_client before the scope is judged"
    );
    let no_grant_bad_scope = initiate(
        &server,
        Some(basic(NO_GRANT, SECRET)),
        &[("scope", "openid bogus-scope-marker")],
    )
    .await;
    assert!(
        no_grant_bad_scope.is_refusal(StatusCode::BAD_REQUEST, "unauthorized_client"),
        "a client without the grant is refused as unauthorized_client before its scope is judged"
    );
    assert!(
        grant_count(&server).await == 0,
        "no request refused by precedence stores a grant"
    );
}

async fn a_shared_ip_budget_is_charged_once_per_request(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let limits = RateLimits {
        token_ip: 2,
        ..RateLimits::default()
    };
    let Some(server) = start_limited(backend, limits, &clock).await else {
        return;
    };
    // A token-endpoint request and an initiation share one per-address budget of two.
    let revoke = send(
        &server,
        "revoke",
        Some(basic(CONFIDENTIAL, SECRET)),
        Some(FORM),
        encode(&[("token", "not-a-token")]),
    )
    .await;
    assert!(
        revoke.status == StatusCode::OK,
        "the revocation spends the first unit of the shared budget"
    );
    let first = initiate(&server, None, &[("client_id", PUBLIC), ("scope", "openid")]).await;
    assert_grant_answer(&first, &server);
    let third = initiate(&server, None, &[("client_id", PUBLIC), ("scope", "openid")]).await;
    assert!(
        third.is_refusal(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable"),
        "the third request in the window is refused by the shared budget"
    );
    assert!(
        third
            .retry_after
            .as_deref()
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|seconds| seconds > 0),
        "the refusal carries a positive whole-second Retry-After"
    );
    assert!(
        grant_count(&server).await == 1,
        "the throttled request stores no grant"
    );
}

async fn malformed_basic_form_only_charges_ip(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let limits = RateLimits {
        token_ip: 2,
        client: 1,
        ..RateLimits::default()
    };
    let Some(server) = start_limited(backend, limits, &clock).await else {
        return;
    };
    // A repeated parameter is a malformed form. It is refused before the client is read, so the Basic
    // credential adds no client charge: the address bucket pays, exactly once.
    let malformed = initiate(
        &server,
        Some(basic(CONFIDENTIAL, SECRET)),
        &[("scope", "openid"), ("scope", "openid")],
    )
    .await;
    assert!(
        malformed.is_refusal(StatusCode::BAD_REQUEST, "invalid_request"),
        "a malformed form with Basic credentials is refused as invalid_request"
    );
    assert!(
        !echoes(&malformed, SECRET),
        "the refusal never echoes the Basic credential"
    );
    // The client bucket was not spent: one wrong-secret request still reaches the secret comparison and is
    // answered invalid_client instead of the throttle.
    let wrong = initiate(
        &server,
        Some(basic(CONFIDENTIAL, "wrong")),
        &[("scope", "openid")],
    )
    .await;
    assert!(
        wrong.is_refusal(StatusCode::UNAUTHORIZED, "invalid_client"),
        "malformed form did not spend client budget"
    );
    // A third request from a different, otherwise valid client is throttled only by the shared address
    // budget, whose second unit the malformed form spent. Its client bucket is fresh, so the throttle
    // cannot be explained by any client charge.
    let third = initiate(&server, None, &[("client_id", PUBLIC), ("scope", "openid")]).await;
    assert!(
        third.is_refusal(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable"),
        "malformed form spent one IP unit"
    );
    assert_eq!(
        grant_count(&server).await,
        0,
        "no request in the window stored a grant"
    );
}

async fn a_known_client_is_charged_before_its_secret_is_compared(backend: Backend) {
    let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
    let limits = RateLimits {
        client: 2,
        ..RateLimits::default()
    };
    let Some(server) = start_limited(backend, limits, &clock).await else {
        return;
    };
    for _ in 0..2 {
        let wrong = initiate(
            &server,
            None,
            &[
                ("client_id", CONFIDENTIAL),
                ("client_secret", "not-the-secret"),
                ("scope", "openid"),
            ],
        )
        .await;
        assert!(
            wrong.is_refusal(StatusCode::UNAUTHORIZED, "invalid_client"),
            "a wrong secret is refused and spends the client's budget"
        );
    }
    let correct = initiate(
        &server,
        Some(basic(CONFIDENTIAL, SECRET)),
        &[("scope", "openid")],
    )
    .await;
    assert!(
        correct.is_refusal(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable"),
        "the client's budget is spent by its wrong secrets, so the correct one is throttled"
    );
    assert!(
        grant_count(&server).await == 0,
        "no request from the throttled client stores a grant"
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
    public_client_starts_a_pending_grant,
    confidential_client_starts_with_basic_or_form,
    refused_clients_write_nothing,
    client_without_the_device_grant_is_refused,
    malformed_requests_write_nothing,
    scopes_are_canonical_or_refused,
    omitted_scope_needs_openid_registered,
    a_registered_admin_scope_is_admitted,
    authentication_and_grant_precede_scope,
    a_shared_ip_budget_is_charged_once_per_request,
    malformed_basic_form_only_charges_ip,
    a_known_client_is_charged_before_its_secret_is_compared,
);
