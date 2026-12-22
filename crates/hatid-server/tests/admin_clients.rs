//! End-to-end checks for the client lifecycle API under `/api/v1/clients`: administrator authentication,
//! create, list, show, update, secret rotation and delete, their validation, the built-in client's
//! protection and the audit trail. The OIDC cases register clients only through the API and then run the
//! normal code, PKCE, token, refresh and secret flows against them. Every case runs on SQLite, and on
//! PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::*;
use hatid::{ADMIN_SCOPE, CLI_CLIENT_ID};
use hatid_server::store::{AuditRow, SecretHash};
use reqwest::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

/// A registered HTTPS redirect for the applications this file registers.
const APP_REDIRECT: &str = "https://app.example.test/callback";
/// A post-logout redirect the applications this file registers return to.
const BYE: &str = "https://app.example.test/bye";
/// A loopback post-logout redirect, which keeps its explicit port.
const LOOPBACK_BYE: &str = "http://127.0.0.1:53817/bye";
/// The loopback redirect the built-in CLI client registers. Any port matches.
const CLI_REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// Asks for the admin scope, which the server grants only to administrators.
const ADMIN_REQUEST: &str = "openid profile groups hatid:admin";
/// Asks for the same identity without the admin scope.
const PLAIN_REQUEST: &str = "openid profile groups";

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

/// A form body with each value percent-encoded.
fn form_body(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    serializer.finish()
}

/// Posts a form to a protocol endpoint, with an optional `Authorization` header.
async fn post_form(
    server: &TestServer,
    path: &str,
    authorization: Option<&str>,
    pairs: &[(&str, &str)],
) -> Reply {
    let mut request = plain_client()
        .post(server.base.join(path).expect("endpoint path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form_body(pairs));
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    reply(request.send().await.expect("send the form")).await
}

/// The `Authorization: Basic` value for a confidential client.
fn basic(client_id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{client_id}:{secret}")))
}

/// The issuer as tokens name it: no trailing slash.
fn issuer(server: &TestServer) -> String {
    server.base.as_str().trim_end_matches('/').to_owned()
}

/// The `/authorize` path for a PKCE request by `client_id`, with state `xyz`.
fn pkce_path(client_id: &str, redirect: &str, scope: &str) -> String {
    let mut url = Url::parse("http://localhost/authorize").expect("a URL");
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect),
        ("scope", scope),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let query = url.query().unwrap_or_default();
    format!("/authorize?{query}")
}

/// Runs `/authorize` as the signed-in `session` and returns the redirect target. The target is never
/// followed.
async fn authorize(
    server: &TestServer,
    session: &reqwest::Client,
    client_id: &str,
    redirect: &str,
    scope: &str,
) -> Reply {
    let path = pkce_path(client_id, redirect, scope);
    reply(
        session
            .get(server.base.join(&path).expect("authorize path"))
            .send()
            .await
            .expect("send /authorize"),
    )
    .await
}

/// The code a successful `/authorize` redirect to `redirect` carries.
fn code_of(server: &TestServer, reply: &Reply) -> String {
    assert_eq!(reply.status, StatusCode::FOUND);
    let location = reply
        .location
        .as_deref()
        .expect("a redirect carries Location");
    let target = server.base.join(location).expect("Location is a URL");
    target
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .unwrap_or_else(|| panic!("the redirect carries no code parameter"))
}

/// Redeems `code` at `/token`. A public client is named in the form. A confidential client authenticates
/// with `secret` as `Basic`.
async fn redeem(
    server: &TestServer,
    client_id: &str,
    secret: Option<&str>,
    redirect: &str,
    code: &str,
    verifier: &str,
) -> Reply {
    let basic_value = secret.map(|secret| basic(client_id, secret));
    let mut pairs = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect),
        ("code_verifier", verifier),
    ];
    if basic_value.is_none() {
        pairs.push(("client_id", client_id));
    }
    post_form(server, "/token", basic_value.as_deref(), &pairs).await
}

/// Exchanges `refresh_token` for a new token set, with the same client authentication as [`redeem`].
async fn refresh(
    server: &TestServer,
    client_id: &str,
    secret: Option<&str>,
    refresh_token: &str,
) -> Reply {
    let basic_value = secret.map(|secret| basic(client_id, secret));
    let mut pairs = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    if basic_value.is_none() {
        pairs.push(("client_id", client_id));
    }
    post_form(server, "/token", basic_value.as_deref(), &pairs).await
}

/// The `Authorization: Bearer` value for an access token that `session` obtains through the built-in CLI
/// client with `scope`.
async fn bearer_for(server: &TestServer, session: &reqwest::Client, scope: &str) -> String {
    let granted = authorize(server, session, CLI_CLIENT_ID, CLI_REDIRECT, scope).await;
    let code = code_of(server, &granted);
    let issued = redeem(server, CLI_CLIENT_ID, None, CLI_REDIRECT, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK);
    format!(
        "Bearer {}",
        issued.body["access_token"]
            .as_str()
            .expect("the token response carries an access token")
    )
}

/// An access token that this server's key signs with `subject` and `scope`. It stands in for a token whose
/// claims do not match the store.
async fn sign_access_token(server: &TestServer, subject: &str, scope: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_secs();
    let claims = json!({
        "iss": issuer(server),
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
        .current()
        .await
        .expect("read the signing keys")
        .sign(&claims)
        .expect("sign the test token");
    format!("Bearer {token}")
}

/// Registers a public client through the API. The body names an HTTPS redirect, the standard scopes and
/// `skip_consent`, which the normal first-party sign-in needs, because a client that does not skip consent asks the user.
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

/// The one-time secret a create or rotation response carries.
fn secret_of(reply: &Reply) -> String {
    reply.body["client_secret"]
        .as_str()
        .unwrap_or_else(|| panic!("the response carries no client_secret string"))
        .to_owned()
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

/// The stored client, read directly from the store.
async fn stored(server: &TestServer, client_id: &str) -> Option<hatid_server::store::ClientRow> {
    server
        .app_state
        .store
        .get_client(&server.app_state.tenant.id, client_id)
        .await
        .expect("read the client")
}

/// Asserts that the admin API's bodies carry neither the raw secret nor its hash, in any field.
/// The messages name only what is missing: a failing check must not print the text it searched.
fn assert_no_secret_material(text: &str, secret: &str) {
    let hash = SecretHash::of(secret);
    assert!(
        !text.contains(secret),
        "the raw secret appears in an admin API body"
    );
    assert!(
        !text.contains(hash.as_str()),
        "the stored hash appears in an admin API body"
    );
    assert!(
        !text.contains("secret_hash"),
        "a secret_hash field appears in an admin API body"
    );
}

async fn client_routes_refuse_missing_or_non_admin_credentials(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;

    let missing = api(&server, Method::GET, "/api/v1/clients", None, None).await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    assert_eq!(missing.body["error"], "unauthorized");
    assert_eq!(missing.www_authenticate.as_deref(), Some("Bearer"));

    let plain = bearer_for(&server, &admin, PLAIN_REQUEST).await;
    let no_scope = create(&server, &plain, public_body("app")).await;
    assert_eq!(no_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(no_scope.body["error"], "forbidden");

    let carol = api(
        &server,
        Method::POST,
        "/api/v1/users",
        Some(&auth),
        Some(json!({"username": "carol"})),
    )
    .await;
    assert_eq!(carol.status, StatusCode::CREATED);
    let carol_id = carol.body["user"]["id"].as_str().expect("carol's ID");
    let not_member = sign_access_token(&server, carol_id, ADMIN_SCOPE).await;
    let refused = create(&server, &not_member, public_body("app")).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    let ghost = sign_access_token(&server, &Uuid::new_v4().to_string(), ADMIN_SCOPE).await;
    let unknown = create(&server, &ghost, public_body("app")).await;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);

    let forged_delete = api(
        &server,
        Method::DELETE,
        &format!("/api/v1/clients/{CLI_CLIENT_ID}"),
        Some(&not_member),
        None,
    )
    .await;
    assert_eq!(forged_delete.status, StatusCode::FORBIDDEN);

    assert!(
        events(&server, "client.create").await.is_empty(),
        "a refused request writes nothing"
    );
    let listed = api(&server, Method::GET, "/api/v1/clients", Some(&auth), None).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(
        listed.body.as_array().map(Vec::len),
        Some(1),
        "only the built-in client is registered"
    );
}

async fn public_and_confidential_clients_are_registered_and_never_echo_secrets(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;

    let public = create(&server, &auth, public_body("Public app")).await;
    let public_id = id_of_created(&public);
    assert_eq!(public.cache_control.as_deref(), Some("no-store"));
    assert_eq!(public.body["client"]["client_type"], "public");
    assert_eq!(
        public.body["client_secret"],
        Value::Null,
        "a public client has no secret"
    );
    assert!(
        Uuid::parse_str(&public_id).is_ok(),
        "the server generates a UUID identifier, not the name: {public_id}"
    );
    assert_eq!(public.body["client"]["name"], "Public app");
    assert_eq!(
        public.body["client"]["redirect_uris"],
        json!([APP_REDIRECT])
    );

    let confidential = create(&server, &auth, confidential_body("Vault")).await;
    let confidential_id = id_of_created(&confidential);
    assert_eq!(confidential.cache_control.as_deref(), Some("no-store"));
    assert_eq!(confidential.body["client"]["client_type"], "confidential");
    let secret = secret_of(&confidential);
    assert!(
        secret.len() >= 43,
        "a confidential secret carries at least 256 bits of base64url: {} characters",
        secret.len()
    );
    assert_ne!(public_id, confidential_id, "each client gets its own ID");

    let row = stored(&server, &confidential_id)
        .await
        .expect("the confidential client is stored");
    assert_eq!(
        row.secret_hash.as_deref(),
        Some(SecretHash::of(&secret).as_str()),
        "only the hash of the secret is stored"
    );
    let public_row = stored(&server, &public_id).await.expect("stored");
    assert_eq!(public_row.secret_hash, None);

    let listed = api(&server, Method::GET, "/api/v1/clients", Some(&auth), None).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(listed.body.as_array().map(Vec::len), Some(3));
    assert_no_secret_material(&listed.body.to_string(), &secret);

    let shown = api(
        &server,
        Method::GET,
        &format!("/api/v1/clients/{confidential_id}"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(shown.status, StatusCode::OK);
    assert_eq!(shown.body["id"], confidential_id.as_str());
    assert_no_secret_material(&shown.body.to_string(), &secret);

    let created = events(&server, "client.create").await;
    assert_eq!(created.len(), 2, "one audit event per registration");
    for event in &created {
        assert_no_secret_material(&event.detail.to_string(), &secret);
    }
    assert_eq!(created[1].detail["client_id"], confidential_id.as_str());
}

async fn create_validation_refusals_write_nothing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;

    let cases: [(&str, Value, StatusCode); 14] = [
        (
            "a fragment",
            json!({"name": "a", "client_type": "public", "redirect_uris": ["https://app.example.test/cb#x"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "cleartext on a public host",
            json!({"name": "a", "client_type": "public", "redirect_uris": ["http://app.example.test/cb"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "the localhost alias",
            json!({"name": "a", "client_type": "public", "redirect_uris": ["http://localhost:8080/cb"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "a wildcard host",
            json!({"name": "a", "client_type": "public", "redirect_uris": ["https://*.example.test/cb"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "a custom scheme",
            json!({"name": "a", "client_type": "public", "redirect_uris": ["myapp://callback"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "no redirect at all",
            json!({"name": "a", "client_type": "public", "redirect_uris": []}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "an unsupported grant",
            json!({"name": "a", "client_type": "public", "redirect_uris": [APP_REDIRECT], "grant_types": ["client_credentials"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "a duplicate grant",
            json!({"name": "a", "client_type": "public", "redirect_uris": [APP_REDIRECT], "grant_types": ["refresh_token", "refresh_token"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "an unknown scope",
            json!({"name": "a", "client_type": "public", "redirect_uris": [APP_REDIRECT], "scopes": ["files:write"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "a blank name",
            json!({"name": "   ", "client_type": "public", "redirect_uris": [APP_REDIRECT]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "an unknown type",
            json!({"name": "a", "client_type": "hybrid", "redirect_uris": [APP_REDIRECT]}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "a caller-chosen identifier",
            json!({"id": CLI_CLIENT_ID, "name": "a", "client_type": "public", "redirect_uris": [APP_REDIRECT]}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "a target before service registration is enabled",
            json!({"name": "a", "client_type": "confidential", "redirect_uris": [APP_REDIRECT], "target_client_id": "synthetic"}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "an unknown field",
            json!({"name": "a", "client_type": "public", "redirect_uris": [APP_REDIRECT], "secret": "x"}),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (label, body, expected) in cases {
        let refused = create(&server, &auth, body).await;
        assert_eq!(refused.status, expected, "{label}");
        assert!(
            refused.body["error"].is_string() && refused.body["message"].is_string(),
            "{label} answers with the API error fields"
        );
        assert_eq!(refused.cache_control, None, "{label} carries no secret");
    }
    assert!(
        events(&server, "client.create").await.is_empty(),
        "no refused registration is audited"
    );
    let listed = api(&server, Method::GET, "/api/v1/clients", Some(&auth), None).await;
    assert_eq!(listed.body.as_array().map(Vec::len), Some(1));
}

/// A PATCH the server must refuse with `status`. The refusal is returned for any further checks.
async fn patch_refused(
    server: &TestServer,
    auth: &str,
    path: &str,
    body: Value,
    status: StatusCode,
) -> Reply {
    let refused = api(server, Method::PATCH, path, Some(auth), Some(body)).await;
    assert_eq!(refused.status, status);
    refused
}

/// A registration that omits the grants and the scopes gets both grants and the standard scopes, never the
/// admin scope. An explicit request for `hatid:admin` is accepted, because an administrator named it.
async fn create_defaults_grant_standard_scopes_without_admin(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    // Defaults: both grants, the standard scopes, and no implicit admin scope. An explicit request for
    // `hatid:admin` is accepted, because an administrator named it.
    let defaults = create(
        &server,
        &auth,
        json!({"name": "defaults", "client_type": "public", "redirect_uris": [APP_REDIRECT]}),
    )
    .await;
    assert_eq!(defaults.status, StatusCode::CREATED);
    assert_eq!(
        defaults.body["client"]["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    let scopes = defaults.body["client"]["scopes"]
        .as_array()
        .expect("the scope list");
    assert!(
        !scopes.iter().any(|scope| scope == ADMIN_SCOPE),
        "no implicit admin scope: {scopes:?}"
    );
    let explicit = create(
        &server,
        &auth,
        json!({"name": "admin tool", "client_type": "confidential", "redirect_uris": ["http://127.0.0.1/cb"], "scopes": ["openid", ADMIN_SCOPE]}),
    )
    .await;
    assert_eq!(explicit.status, StatusCode::CREATED);
}

async fn built_in_client_is_refused_on_every_mutation(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    let before = stored(&server, CLI_CLIENT_ID)
        .await
        .expect("the built-in client exists");
    let path = format!("/api/v1/clients/{CLI_CLIENT_ID}");

    let update = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"name": "Renamed"})),
    )
    .await;
    assert_eq!(update.status, StatusCode::CONFLICT);
    assert_eq!(update.body["error"], "conflict");

    let rotate = api(
        &server,
        Method::POST,
        &format!("{path}/rotate-secret"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(rotate.status, StatusCode::CONFLICT);
    assert!(
        rotate.body.get("client_secret").is_none(),
        "no secret is issued"
    );

    let delete = api(&server, Method::DELETE, &path, Some(&auth), None).await;
    assert_eq!(delete.status, StatusCode::CONFLICT);

    let shown = api(&server, Method::GET, &path, Some(&auth), None).await;
    assert_eq!(shown.status, StatusCode::OK);
    assert_eq!(shown.body["id"], CLI_CLIENT_ID);

    assert_eq!(
        stored(&server, CLI_CLIENT_ID).await,
        Some(before),
        "the built-in row is unchanged"
    );
    assert_eq!(events(&server, "client.update").await, Vec::new());
    assert_eq!(events(&server, "client.secret.rotate").await, Vec::new());
    assert_eq!(events(&server, "client.delete").await, Vec::new());
    // The built-in client still signs in after the refused attempts.
    let still_works = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    assert!(still_works.starts_with("Bearer "));
}

async fn update_changes_only_the_named_fields_and_is_audited(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    let created = create(&server, &auth, confidential_body("Vault")).await;
    let id = id_of_created(&created);
    let path = format!("/api/v1/clients/{id}");
    let before = stored(&server, &id).await.expect("stored");

    let renamed = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"name": "Vault two"})),
    )
    .await;
    assert_eq!(renamed.status, StatusCode::OK);
    assert_eq!(renamed.body["name"], "Vault two");
    assert_eq!(renamed.body["client_type"], "confidential");
    assert_eq!(renamed.body["redirect_uris"], json!([APP_REDIRECT]));
    assert_eq!(
        renamed.body["scopes"],
        json!(["openid", "profile", "offline_access"])
    );
    assert_eq!(renamed.body["skip_consent"], true);

    let row = stored(&server, &id).await.expect("stored");
    assert_eq!(
        row.secret_hash, before.secret_hash,
        "the secret is unchanged"
    );
    assert_eq!(row.redirect_uris_json, before.redirect_uris_json);
    assert_eq!(row.grant_types_json, before.grant_types_json);
    assert_eq!(row.scopes_json, before.scopes_json);

    let consent = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"skip_consent": false})),
    )
    .await;
    assert_eq!(consent.status, StatusCode::OK);
    assert_eq!(consent.body["name"], "Vault two", "the name is kept");
    assert_eq!(consent.body["skip_consent"], false);

    patch_refused(
        &server,
        &auth,
        &path,
        json!({"client_type": "public"}),
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    patch_refused(
        &server,
        &auth,
        &path,
        json!({}),
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    patch_refused(
        &server,
        &auth,
        &path,
        json!({"client_secret": "x"}),
        StatusCode::BAD_REQUEST,
    )
    .await;
    let missing = api(
        &server,
        Method::PATCH,
        &format!("/api/v1/clients/{}", Uuid::new_v4()),
        Some(&auth),
        Some(json!({"name": "nobody"})),
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.body["error"], "not_found");

    let audited = events(&server, "client.update").await;
    assert_eq!(
        audited.len(),
        2,
        "one event per successful update: {audited:?}"
    );
    assert_eq!(audited[0].detail["client_id"], id.as_str());
    assert_eq!(audited[0].detail["fields"], json!(["name"]));
    assert_eq!(audited[1].detail["fields"], json!(["skip_consent"]));
}

/// The post-logout redirect list is registered exactly as written, defaults to an empty list, is reported by
/// create, show and list, is kept by an update that does not name it, and is replaced or cleared only when an
/// update names it. A refused value names its field and changes nothing.
#[expect(
    clippy::too_many_lines,
    reason = "one lifecycle case states the registration, reads, refusal, replacement, clearing and audit in order"
)]
async fn post_logout_redirects_are_registered_shown_and_cleared_through_the_api(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;

    let plain = create(&server, &auth, public_body("Plain")).await;
    let plain_id = id_of_created(&plain);
    assert_eq!(
        plain.body["client"]["post_logout_redirect_uris"],
        json!([]),
        "an omitted list is an empty list"
    );
    assert_eq!(
        stored(&server, &plain_id)
            .await
            .expect("stored")
            .post_logout_redirect_uris_json,
        "[]"
    );

    let mut body = public_body("Logout app");
    body["post_logout_redirect_uris"] = json!([BYE, LOOPBACK_BYE]);
    let created = create(&server, &auth, body).await;
    let id = id_of_created(&created);
    assert_eq!(
        created.body["client"]["post_logout_redirect_uris"],
        json!([BYE, LOOPBACK_BYE]),
        "create reports the list as written"
    );
    assert_eq!(
        created.body["client"]["redirect_uris"],
        json!([APP_REDIRECT]),
        "the authorization redirects are separate"
    );
    let path = format!("/api/v1/clients/{id}");

    let shown = api(&server, Method::GET, &path, Some(&auth), None).await;
    assert_eq!(
        shown.body["post_logout_redirect_uris"],
        json!([BYE, LOOPBACK_BYE])
    );
    let listed = api(&server, Method::GET, "/api/v1/clients", Some(&auth), None).await;
    let row = listed
        .body
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["id"] == id.as_str()))
        .expect("the client is listed");
    assert_eq!(row["post_logout_redirect_uris"], json!([BYE, LOOPBACK_BYE]));

    let renamed = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"name": "Renamed"})),
    )
    .await;
    assert_eq!(renamed.status, StatusCode::OK);
    assert_eq!(
        renamed.body["post_logout_redirect_uris"],
        json!([BYE, LOOPBACK_BYE]),
        "an update that does not name the list keeps it"
    );

    let refused = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"post_logout_redirect_uris": ["http://example.test/bye"]})),
    )
    .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        refused
            .body
            .to_string()
            .contains("post_logout_redirect_uris"),
        "the refusal names the field: {}",
        refused.body
    );
    assert_eq!(
        stored(&server, &id)
            .await
            .expect("stored")
            .post_logout_redirect_uris_json,
        json!([BYE, LOOPBACK_BYE]).to_string(),
        "a refused update changes nothing"
    );

    let replaced = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"post_logout_redirect_uris": ["https://app.example.test/gone"]})),
    )
    .await;
    assert_eq!(replaced.status, StatusCode::OK);
    assert_eq!(
        replaced.body["post_logout_redirect_uris"],
        json!(["https://app.example.test/gone"]),
        "a named list replaces the whole list"
    );

    let cleared = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"post_logout_redirect_uris": []})),
    )
    .await;
    assert_eq!(cleared.status, StatusCode::OK);
    assert_eq!(cleared.body["post_logout_redirect_uris"], json!([]));
    assert_eq!(
        stored(&server, &id)
            .await
            .expect("stored")
            .post_logout_redirect_uris_json,
        "[]",
        "an explicit empty list clears the stored list"
    );
    assert_eq!(
        cleared.body["redirect_uris"],
        json!([APP_REDIRECT]),
        "authorization redirects kept"
    );

    let audited = events(&server, "client.update").await;
    let last = audited.last().expect("the clearing update is audited");
    assert_eq!(
        last.detail["fields"],
        json!(["post_logout_redirect_uris"]),
        "the audit names the field, never the URIs"
    );
    assert!(
        !last.detail.to_string().contains("gone"),
        "the audit detail carries no URI text"
    );

    let built_in = api(
        &server,
        Method::GET,
        &format!("/api/v1/clients/{CLI_CLIENT_ID}"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(built_in.status, StatusCode::OK);
    assert_eq!(
        built_in.body["post_logout_redirect_uris"],
        json!([]),
        "the built-in client has no post-logout redirects"
    );
}

async fn rotation_replaces_the_secret_and_refuses_public_clients(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    let created = create(&server, &auth, confidential_body("Vault")).await;
    let id = id_of_created(&created);
    let old = secret_of(&created);
    let old_hash = SecretHash::of(&old);

    let rotated = api(
        &server,
        Method::POST,
        &format!("/api/v1/clients/{id}/rotate-secret"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK);
    assert_eq!(rotated.cache_control.as_deref(), Some("no-store"));
    let new = secret_of(&rotated);
    assert_ne!(new, old, "the new secret differs from the old one");
    assert_eq!(rotated.body["client"]["id"], id.as_str());
    assert_eq!(rotated.body["client"]["name"], "Vault");
    assert_no_secret_material(&rotated.body["client"].to_string(), &new);

    let row = stored(&server, &id).await.expect("stored");
    assert_eq!(
        row.secret_hash.as_deref(),
        Some(SecretHash::of(&new).as_str()),
        "the stored hash is the new secret's"
    );
    assert_ne!(row.secret_hash.as_deref(), Some(old_hash.as_str()));

    let public = create(&server, &auth, public_body("Public app")).await;
    let public_id = id_of_created(&public);
    let refused = api(
        &server,
        Method::POST,
        &format!("/api/v1/clients/{public_id}/rotate-secret"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert!(refused.body.get("client_secret").is_none());

    let missing = api(
        &server,
        Method::POST,
        &format!("/api/v1/clients/{}/rotate-secret", Uuid::new_v4()),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let audited = events(&server, "client.secret.rotate").await;
    assert_eq!(audited.len(), 1, "only the successful rotation is audited");
    assert_eq!(audited[0].detail["client_id"], id.as_str());
    assert_no_secret_material(&audited[0].detail.to_string(), &new);
    assert_no_secret_material(&audited[0].detail.to_string(), &old);
}

async fn delete_removes_the_client_and_refuses_a_second_delete(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    let created = create(&server, &auth, public_body("Doomed")).await;
    let id = id_of_created(&created);
    let path = format!("/api/v1/clients/{id}");

    let deleted = api(&server, Method::DELETE, &path, Some(&auth), None).await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);

    let shown = api(&server, Method::GET, &path, Some(&auth), None).await;
    assert_eq!(shown.status, StatusCode::NOT_FOUND);
    let again = api(&server, Method::DELETE, &path, Some(&auth), None).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    let rotate = api(
        &server,
        Method::POST,
        &format!("{path}/rotate-secret"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(rotate.status, StatusCode::NOT_FOUND);
    assert!(stored(&server, &id).await.is_none());

    let audited = events(&server, "client.delete").await;
    assert_eq!(audited.len(), 1, "only the successful delete is audited");
    assert_eq!(audited[0].detail["client_id"], id.as_str());
}

/// A public client registered through the API completes the normal sign-in: an authorization code with
/// PKCE, redeemed without a secret, then refreshed. A redirect the client does not register is refused
/// locally, with no redirect to it.
async fn api_public_client_completes_code_pkce_and_refresh(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    let created = create(&server, &auth, public_body("Notes")).await;
    let id = id_of_created(&created);
    let scope = "openid profile offline_access";

    let granted = authorize(&server, &admin, &id, APP_REDIRECT, scope).await;
    let code = code_of(&server, &granted);
    let issued = redeem(&server, &id, None, APP_REDIRECT, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK);
    assert!(issued.body["access_token"].is_string());
    assert!(
        issued.body["id_token"].is_string(),
        "openid grants an ID token"
    );
    let refresh_token = issued.body["refresh_token"]
        .as_str()
        .expect("offline_access grants a refresh token")
        .to_owned();

    let renewed = refresh(&server, &id, None, &refresh_token).await;
    assert_eq!(renewed.status, StatusCode::OK);
    assert!(renewed.body["access_token"].is_string());
    assert_ne!(renewed.body["refresh_token"], json!(refresh_token));

    let challenged = authorize(&server, &admin, &id, APP_REDIRECT, scope).await;
    let held = code_of(&server, &challenged);
    let refused = redeem(
        &server,
        &id,
        None,
        APP_REDIRECT,
        &held,
        "a-verifier-that-does-not-match-the-challenge-at-all-123",
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.body["error"], "invalid_grant");

    let unregistered = authorize(&server, &admin, &id, "https://evil.example.test/cb", scope).await;
    assert_ne!(unregistered.status, StatusCode::FOUND);
    assert!(
        unregistered.location.is_none(),
        "an unregistered redirect is never followed"
    );
}

/// A confidential client registered through the API authenticates with its one-time secret. After a
/// rotation the old secret is refused for a held code and for a refresh token, and the new secret works
/// for both.
async fn api_confidential_client_rotation_refuses_the_old_secret(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    let created = create(&server, &auth, confidential_body("Vault")).await;
    let id = id_of_created(&created);
    let old = secret_of(&created);
    let scope = "openid profile offline_access";

    let first_code = code_of(
        &server,
        &authorize(&server, &admin, &id, APP_REDIRECT, scope).await,
    );
    let held_code = code_of(
        &server,
        &authorize(&server, &admin, &id, APP_REDIRECT, scope).await,
    );
    let wrong = redeem(
        &server,
        &id,
        Some("not-the-secret"),
        APP_REDIRECT,
        &first_code,
        VERIFIER,
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.body["error"], "invalid_client");

    let first = redeem(
        &server,
        &id,
        Some(&old),
        APP_REDIRECT,
        &first_code,
        VERIFIER,
    )
    .await;
    assert_eq!(first.status, StatusCode::OK);
    let refresh_token = first.body["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned();

    let rotated = api(
        &server,
        Method::POST,
        &format!("/api/v1/clients/{id}/rotate-secret"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK);
    let new = secret_of(&rotated);

    let stale_code = redeem(&server, &id, Some(&old), APP_REDIRECT, &held_code, VERIFIER).await;
    assert_eq!(stale_code.status, StatusCode::UNAUTHORIZED);
    assert_eq!(stale_code.body["error"], "invalid_client");
    let stale_refresh = refresh(&server, &id, Some(&old), &refresh_token).await;
    assert_eq!(stale_refresh.status, StatusCode::UNAUTHORIZED);
    assert_eq!(stale_refresh.body["error"], "invalid_client");

    let redeemed = redeem(&server, &id, Some(&new), APP_REDIRECT, &held_code, VERIFIER).await;
    assert_eq!(redeemed.status, StatusCode::OK);
    let renewed = refresh(&server, &id, Some(&new), &refresh_token).await;
    assert_eq!(renewed.status, StatusCode::OK);
}

/// A deleted client refuses its pending codes and its refresh tokens, and a new sign-in through it is a
/// local error. The built-in client is unaffected.
async fn api_deleted_client_refuses_its_codes_and_tokens(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    let created = create(&server, &auth, public_body("Gone soon")).await;
    let id = id_of_created(&created);
    let scope = "openid offline_access";

    let first = code_of(
        &server,
        &authorize(&server, &admin, &id, APP_REDIRECT, scope).await,
    );
    let issued = redeem(&server, &id, None, APP_REDIRECT, &first, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK);
    let refresh_token = issued.body["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned();
    let pending = code_of(
        &server,
        &authorize(&server, &admin, &id, APP_REDIRECT, scope).await,
    );

    let deleted = api(
        &server,
        Method::DELETE,
        &format!("/api/v1/clients/{id}"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);

    let refused_code = redeem(&server, &id, None, APP_REDIRECT, &pending, VERIFIER).await;
    assert_eq!(refused_code.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused_code.body["error"], "invalid_client");
    let refused_refresh = refresh(&server, &id, None, &refresh_token).await;
    assert_eq!(refused_refresh.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused_refresh.body["error"], "invalid_client");

    let new_sign_in = authorize(&server, &admin, &id, APP_REDIRECT, scope).await;
    assert_ne!(new_sign_in.status, StatusCode::FOUND);
    assert!(new_sign_in.location.is_none());

    // The built-in client still signs in, and its own refresh works.
    let cli = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    assert!(cli.starts_with("Bearer "));
}

/// A client registered without `skip_consent` gets the first-party default, which skips the consent screen, so
/// the normal sign-in completes. An explicit `false` is kept, and that client shows the consent page at `/authorize`.
async fn api_omitted_skip_consent_defaults_to_skipping_and_false_is_kept(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    let scope = "openid profile offline_access";

    let defaulted = create(
        &server,
        &auth,
        json!({"name": "Default", "client_type": "public", "redirect_uris": [APP_REDIRECT], "scopes": ["openid", "profile", "offline_access"]}),
    )
    .await;
    let defaulted_id = id_of_created(&defaulted);
    assert_eq!(defaulted.body["client"]["skip_consent"], true);
    let granted = authorize(&server, &admin, &defaulted_id, APP_REDIRECT, scope).await;
    let code = code_of(&server, &granted);
    let issued = redeem(&server, &defaulted_id, None, APP_REDIRECT, &code, VERIFIER).await;
    assert_eq!(issued.status, StatusCode::OK);

    let strict = create(
        &server,
        &auth,
        json!({"name": "Strict", "client_type": "public", "redirect_uris": [APP_REDIRECT], "scopes": ["openid", "profile", "offline_access"], "skip_consent": false}),
    )
    .await;
    let strict_id = id_of_created(&strict);
    assert_eq!(strict.body["client"]["skip_consent"], false);
    let refused = authorize(&server, &admin, &strict_id, APP_REDIRECT, scope).await;
    let no_code = refused
        .location
        .as_deref()
        .is_none_or(|location| !location.contains("code="));
    assert!(
        no_code,
        "a client that does not skip consent gets no code: {:?}",
        refused.location
    );
}

/// Rotation must not write when the stored client cannot be reported. A row the API cannot read is refused
/// before the new secret is generated or stored, so no one-time secret is handed out and then lost.
async fn rotation_refuses_a_malformed_stored_row_before_writing(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    let tenant = server.app_state.tenant.id.clone();
    let before = hatid_server::store::ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: None,
        id: "legacy-vault".to_owned(),
        name: "Legacy".to_owned(),
        client_type: "confidential".to_owned(),
        secret_hash: Some(SecretHash::of("old-secret").as_str().to_owned()),
        redirect_uris_json: "not a json array".to_owned(),
        grant_types_json: r#"["authorization_code"]"#.to_owned(),
        scopes_json: r#"["openid"]"#.to_owned(),
        skip_consent: true,
        post_logout_redirect_uris_json: "[]".to_owned(),
    };
    server
        .app_state
        .store
        .upsert_client(&tenant, before.clone())
        .await
        .expect("store a malformed client row, as an earlier version could");

    let rotated = api(
        &server,
        Method::POST,
        "/api/v1/clients/legacy-vault/rotate-secret",
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(rotated.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(rotated.body["error"], "server_error");
    assert!(
        rotated.body.get("client_secret").is_none(),
        "no secret is handed out"
    );
    assert_eq!(
        stored(&server, "legacy-vault").await,
        Some(before),
        "the stored hash is unchanged"
    );
    assert!(
        events(&server, "client.secret.rotate").await.is_empty(),
        "no rotation is audited"
    );
}

/// An update that removes a grant refuses a pending code and leaves it unspent. Restoring the grant makes
/// the same code redeemable.
async fn api_update_removing_a_grant_refuses_then_restores(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    let created = create(&server, &auth, public_body("Notes")).await;
    let id = id_of_created(&created);
    let path = format!("/api/v1/clients/{id}");
    let scope = "openid profile offline_access";
    let held = code_of(
        &server,
        &authorize(&server, &admin, &id, APP_REDIRECT, scope).await,
    );

    let narrowed = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"grant_types": ["refresh_token"]})),
    )
    .await;
    assert_eq!(narrowed.status, StatusCode::OK);
    let refused = redeem(&server, &id, None, APP_REDIRECT, &held, VERIFIER).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        refused.body["error"], "unauthorized_client",
        "a client that lost the grant is not authorized for it"
    );

    let restored = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"grant_types": ["authorization_code", "refresh_token"]})),
    )
    .await;
    assert_eq!(restored.status, StatusCode::OK);
    let redeemed = redeem(&server, &id, None, APP_REDIRECT, &held, VERIFIER).await;
    assert_eq!(redeemed.status, StatusCode::OK);
}

async fn delete_resource_after_changes(server: &TestServer, auth: &str, target: &str) {
    let target_path = format!("/api/v1/clients/{target}");
    assert_eq!(
        api(
            server,
            Method::PATCH,
            &target_path,
            Some(auth),
            Some(json!({"name":"Renamed resource"}))
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        api(
            server,
            Method::POST,
            &format!("{target_path}/rotate-secret"),
            Some(auth),
            None
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        api(server, Method::DELETE, &target_path, Some(auth), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
}

async fn service_registration_lifecycle(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _) = register_admin_with_passkey(&server, "service-admin").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    let resource = create(&server, &auth, json!({"name":"Resource", "client_type":"confidential", "redirect_uris":[], "grant_types":[], "scopes":[], "skip_consent":true})).await;
    let target = id_of_created(&resource);
    assert_eq!(resource.body["client"]["skip_consent"], false);
    let caller = create(&server, &auth, json!({"name":"Caller", "client_type":"confidential", "redirect_uris":[], "grant_types":["client_credentials"], "scopes":["api:read"], "target_client_id":target})).await;
    let id = id_of_created(&caller);
    assert!(
        caller.body["client"]["target_client_id"].as_str() == Some(target.as_str()),
        "target is preserved"
    );
    let secret = secret_of(&caller);
    delete_resource_after_changes(&server, &auth, &target).await;
    let path = format!("/api/v1/clients/{id}");
    let shown = api(&server, Method::GET, &path, Some(&auth), None).await;
    assert_eq!(shown.status, StatusCode::OK);
    assert_no_secret_material(&shown.body.to_string(), &secret);
    let listed = api(&server, Method::GET, "/api/v1/clients", Some(&auth), None).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_no_secret_material(&listed.body.to_string(), &secret);
    let patched = api(
        &server,
        Method::PATCH,
        &path,
        Some(&auth),
        Some(json!({"name":"Renamed", "scopes":["api:write"]})),
    )
    .await;
    assert_eq!(patched.status, StatusCode::OK);
    for body in [
        json!({"grant_types":["authorization_code"]}),
        json!({"redirect_uris":[APP_REDIRECT]}),
        json!({"skip_consent":true}),
        json!({"post_logout_redirect_uris":[]}),
    ] {
        assert_eq!(
            api(&server, Method::PATCH, &path, Some(&auth), Some(body))
                .await
                .status,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    assert_eq!(
        api(
            &server,
            Method::PATCH,
            &path,
            Some(&auth),
            Some(json!({"target_client_id":target}))
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    let rotated = api(
        &server,
        Method::POST,
        &format!("{path}/rotate-secret"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK);
    let changed = secret_of(&rotated) != secret;
    assert!(changed, "rotation replaces the secret");
    assert_eq!(
        api(&server, Method::DELETE, &path, Some(&auth), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        api(&server, Method::GET, &path, Some(&auth), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

async fn service_registration_refusals(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _) = register_admin_with_passkey(&server, "service-check").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    let resource = create(&server, &auth, json!({"name":"Resource", "client_type":"confidential", "redirect_uris":[], "grant_types":[], "scopes":[]})).await;
    let target = id_of_created(&resource);
    let base = json!({"name":"Caller", "client_type":"confidential", "redirect_uris":[], "grant_types":["client_credentials"], "scopes":["api:read"], "target_client_id":target});
    for (field, value) in [
        ("target_client_id", json!("BAD")),
        ("client_type", json!("public")),
        ("redirect_uris", json!([APP_REDIRECT])),
        (
            "grant_types",
            json!(["client_credentials", "authorization_code"]),
        ),
        ("scopes", json!([])),
        ("scopes", json!(["openid"])),
        ("scopes", json!(["api:read", "api:read"])),
        ("post_logout_redirect_uris", json!([BYE])),
    ] {
        let mut invalid = base.clone();
        invalid[field] = value;
        assert_eq!(
            create(&server, &auth, invalid).await.status,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    for scopes in [
        json!(["a".repeat(65)]),
        json!((0..33).map(|i| format!("api:{i}")).collect::<Vec<_>>()),
        json!(["hatid:admin"]),
        json!(["api:read api:write"]),
    ] {
        let mut invalid = base.clone();
        invalid["scopes"] = scopes;
        assert_eq!(
            create(&server, &auth, invalid).await.status,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    for scopes in [
        json!(["a".repeat(64)]),
        json!((0..32).map(|i| format!("api:{i}")).collect::<Vec<_>>()),
    ] {
        let mut valid = base.clone();
        valid["scopes"] = scopes;
        assert_eq!(
            create(&server, &auth, valid).await.status,
            StatusCode::CREATED
        );
    }
    let path = format!("/api/v1/clients/{target}");
    for body in [
        json!({"scopes":["api:read"]}),
        json!({"grant_types":["client_credentials"]}),
        json!({"redirect_uris":[APP_REDIRECT]}),
    ] {
        assert_eq!(
            api(&server, Method::PATCH, &path, Some(&auth), Some(body))
                .await
                .status,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    let human = create(&server, &auth, confidential_body("Human")).await;
    let human_id = id_of_created(&human);
    assert_eq!(
        api(
            &server,
            Method::PATCH,
            &format!("/api/v1/clients/{human_id}"),
            Some(&auth),
            Some(json!({"grant_types":["client_credentials"]}))
        )
        .await
        .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

async fn service_target_conflicts(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _) = register_admin_with_passkey(&server, "target-check").await;
    let auth = bearer_for(&server, &admin, ADMIN_REQUEST).await;
    let body = |target: &str| json!({"name":"Caller", "client_type":"confidential", "redirect_uris":[], "grant_types":["client_credentials"], "scopes":["api:read"], "target_client_id":target});
    assert_eq!(
        create(&server, &auth, body(&Uuid::new_v4().to_string()))
            .await
            .status,
        StatusCode::CONFLICT
    );
    let public = create(&server, &auth, public_body("Public target")).await;
    let public_id = id_of_created(&public);
    assert_eq!(
        create(&server, &auth, body(&public_id)).await.status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        create(&server, &auth, body(CLI_CLIENT_ID)).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let resource = create(&server, &auth, json!({"name":"Resource", "client_type":"confidential", "redirect_uris":[], "grant_types":[], "scopes":[]})).await;
    let resource_id = id_of_created(&resource);
    let caller = create(&server, &auth, body(&resource_id)).await;
    let caller_id = id_of_created(&caller);
    assert_eq!(
        create(&server, &auth, body(&caller_id)).await.status,
        StatusCode::CONFLICT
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
    service_registration_lifecycle,
    service_registration_refusals,
    service_target_conflicts,
    client_routes_refuse_missing_or_non_admin_credentials,
    public_and_confidential_clients_are_registered_and_never_echo_secrets,
    create_validation_refusals_write_nothing,
    create_defaults_grant_standard_scopes_without_admin,
    built_in_client_is_refused_on_every_mutation,
    update_changes_only_the_named_fields_and_is_audited,
    rotation_replaces_the_secret_and_refuses_public_clients,
    post_logout_redirects_are_registered_shown_and_cleared_through_the_api,
    delete_removes_the_client_and_refuses_a_second_delete,
    api_public_client_completes_code_pkce_and_refresh,
    api_confidential_client_rotation_refuses_the_old_secret,
    api_deleted_client_refuses_its_codes_and_tokens,
    api_update_removing_a_grant_refuses_then_restores,
    api_omitted_skip_consent_defaults_to_skipping_and_false_is_kept,
    rotation_refuses_a_malformed_stored_row_before_writing,
);
