//! Token and revocation rate limits over HTTP, on both stores. `POST /token` and `POST /revoke` charge
//! the client address before their form is read, and the OAuth client before its secret is compared,
//! its grant is spent, its refresh token rotates or its family is revoked. A refused request leaves
//! all of those as they were. A refusal is 429 with a positive whole-second `Retry-After`,
//! `Cache-Control: no-store`, and a fixed body that names neither the client, the account nor the
//! limit. Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

#[expect(
    dead_code,
    reason = "the shared harness has helpers this suite does not use"
)]
mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use hatid::CLI_CLIENT_ID;
use hatid_server::client_ip::Cidr;
use hatid_server::config::RateLimits;
use hatid_server::store::{ClientRow, SecretHash};
use reqwest::StatusCode;
use reqwest::header::{CACHE_CONTROL, CONTENT_TYPE, LOCATION, RETRY_AFTER};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};

/// The redirect the CLI client registers. Any port matches.
const REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CLI_SCOPE: &str = "openid profile groups offline_access hatid:admin";
/// The fixed refusal text, asserted exactly.
const FIXED_REFUSAL: &str = "Too many attempts. Wait before trying again.";
/// The OAuth error code a refusal carries.
const REFUSAL_CODE: &str = "temporarily_unavailable";
/// The length of the fixed window every charge uses.
const WINDOW: Duration = Duration::minutes(15);
/// The same window in seconds, for `Retry-After` checks.
const WINDOW_SECONDS: u64 = 15 * 60;
/// The forwarded-for header a reverse proxy sets.
const X_FORWARDED_FOR: &str = "x-forwarded-for";

/// Limits with `token_ip` and `client` set. The browser limits keep their production defaults.
fn limits(token_ip: u32, client: u32) -> RateLimits {
    RateLimits {
        token_ip,
        client,
        ..RateLimits::default()
    }
}

/// A clock that starts now. Windows are relative to it, so any start works.
fn clock() -> ManualClock {
    ManualClock::starting_at(OffsetDateTime::now_utc())
}

/// A server on `clock`. `trusted` lists the proxies whose `X-Forwarded-For` is read.
async fn start(
    backend: Backend,
    limits: RateLimits,
    trusted: Vec<Cidr>,
    clock: &ManualClock,
) -> Option<TestServer> {
    let server = TestServer::try_start_with(
        backend,
        TestOptions {
            rate_limits: Some(limits),
            trusted_proxies: trusted,
            rate_clock: Some(clock.clock()),
        },
    )
    .await;
    if server.is_none() {
        eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
    }
    server
}

/// One response from a protocol endpoint: what the limiter sets and what the body says.
struct Reply {
    status: StatusCode,
    retry_after: Option<String>,
    cache_control: Option<String>,
    body: Value,
}

impl Reply {
    /// The `Retry-After` value, when it is whole seconds.
    fn retry_seconds(&self) -> Option<u64> {
        self.retry_after.as_deref()?.parse().ok()
    }

    /// Asserts a refusal: 429, a positive whole-second `Retry-After`, `no-store`, and the fixed OAuth
    /// body that names no client, account, limit or token.
    fn assert_refused(&self, context: &str) {
        assert!(
            self.status == StatusCode::TOO_MANY_REQUESTS,
            "{context}: the refusal is 429"
        );
        let seconds = self
            .retry_seconds()
            .unwrap_or_else(|| panic!("{context}: Retry-After is whole seconds"));
        assert!(seconds >= 1, "{context}: Retry-After is positive");
        assert_eq!(self.cache_control.as_deref(), Some("no-store"), "{context}");
        assert!(
            self.body == json!({ "error": REFUSAL_CODE, "error_description": FIXED_REFUSAL }),
            "{context}: the body is the fixed refusal"
        );
    }
}

/// Reads the parts of a response that the tests check.
async fn reply(response: reqwest::Response) -> Reply {
    let header = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let retry_after = header(RETRY_AFTER);
    let cache_control = header(CACHE_CONTROL);
    let status = response.status();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Reply {
        status,
        retry_after,
        cache_control,
        body,
    }
}

/// Encodes form pairs, each value percent-encoded.
fn encode(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(pairs);
    serializer.finish()
}

/// Posts a form to `path`, from `forwarded` when a trusted proxy is named.
async fn post_form(
    server: &TestServer,
    path: &str,
    forwarded: Option<&str>,
    form: &[(&str, &str)],
) -> Reply {
    post_raw(
        server,
        path,
        Some("application/x-www-form-urlencoded"),
        encode(form),
        forwarded,
    )
    .await
}

/// Posts a raw body with the given `Content-Type`, or none. Malformed bodies go through here.
async fn post_raw(
    server: &TestServer,
    path: &str,
    content_type: Option<&str>,
    body: String,
    forwarded: Option<&str>,
) -> Reply {
    let mut request = plain_client()
        .post(server.base.join(path).expect("endpoint path"))
        .body(body);
    if let Some(value) = content_type {
        request = request.header(CONTENT_TYPE, value);
    }
    if let Some(value) = forwarded {
        request = request.header(X_FORWARDED_FOR, value);
    }
    reply(request.send().await.expect("send the request")).await
}

/// Registers the confidential `grafana` client, which authenticates with the secret `s3cret`.
async fn register_grafana(server: &TestServer) {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            ClientRow {
                id_token_signed_response_alg: "ES256".to_owned(),
                target_client_id: None,
                id: "grafana".to_owned(),
                name: "Grafana".to_owned(),
                client_type: "confidential".to_owned(),
                secret_hash: Some(SecretHash::of("s3cret").as_str().to_owned()),
                redirect_uris_json: json!(["https://grafana.example/login"]).to_string(),
                grant_types_json: json!(["authorization_code"]).to_string(),
                scopes_json: json!(["openid", "profile"]).to_string(),
                skip_consent: true,
                post_logout_redirect_uris_json: "[]".to_owned(),
            },
        )
        .await
        .expect("register the confidential client");
}

/// A signed-in session's authorization code for the CLI client, with a fresh PKCE challenge.
async fn cli_code(server: &TestServer, session: &reqwest::Client) -> String {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()));
    let mut url = server.base.join("/authorize").expect("authorize path");
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", CLI_SCOPE),
        ("state", "xyz"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]);
    let response = session.get(url).send().await.expect("send /authorize");
    assert_eq!(response.status(), StatusCode::FOUND, "expected a redirect");
    let raw = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("a redirect carries a Location header");
    let target = server.base.join(raw).expect("Location is a URL");
    target
        .query_pairs()
        .find(|(name, _)| name == "code")
        .map(|(_, value)| value.into_owned())
        .expect("the redirect carries a code")
}

/// Redeems `code` for the CLI client.
async fn redeem(server: &TestServer, code: &str, forwarded: Option<&str>) -> Reply {
    post_form(
        server,
        "/token",
        forwarded,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("client_id", CLI_CLIENT_ID),
            ("code_verifier", VERIFIER),
        ],
    )
    .await
}

/// Rotates `refresh` for the CLI client.
async fn refresh(server: &TestServer, refresh: &str) -> Reply {
    post_form(
        server,
        "/token",
        None,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", CLI_CLIENT_ID),
        ],
    )
    .await
}

/// Revokes `token` for the CLI client.
async fn revoke(server: &TestServer, token: &str) -> Reply {
    post_form(
        server,
        "/revoke",
        None,
        &[("token", token), ("client_id", CLI_CLIENT_ID)],
    )
    .await
}

/// A field of a successful token response, as text.
fn field(body: &Value, name: &str) -> String {
    body[name]
        .as_str()
        .unwrap_or_else(|| panic!("the response carries {name}"))
        .to_owned()
}

async fn token_ip_limit_counts_malformed_requests(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(3, 120), vec![], &clock).await else {
        return;
    };
    for attempt in 1..=3 {
        let reply = post_raw(
            &server,
            "/token",
            Some("application/json"),
            "{".to_owned(),
            None,
        )
        .await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "malformed attempt {attempt} is under the limit"
        );
    }
    // The fourth is malformed too. It is refused before its body is read, not answered as a bad request.
    let refused = post_raw(
        &server,
        "/token",
        Some("application/json"),
        "{".to_owned(),
        None,
    )
    .await;
    refused.assert_refused("the fourth malformed token request");
    assert_eq!(refused.retry_seconds(), Some(WINDOW_SECONDS));

    // Revocation shares the address budget, so a malformed revocation from the same address is refused too.
    post_raw(
        &server,
        "/revoke",
        Some("application/json"),
        "{".to_owned(),
        None,
    )
    .await
    .assert_refused("a revocation from the same address");
}

async fn client_limit_holds_across_addresses(backend: Backend) {
    let clock = clock();
    let trusted = vec![Cidr::parse("127.0.0.0/8").expect("test range")];
    let Some(server) = start(backend, limits(300, 2), trusted, &clock).await else {
        return;
    };
    register_grafana(&server).await;
    // Each request names a different client address through a trusted proxy, so the address limit
    // never applies. Only the client's own budget can refuse the third.
    for address in ["203.0.113.1", "203.0.113.2"] {
        let reply = post_form(
            &server,
            "/token",
            Some(address),
            &[
                ("grant_type", "authorization_code"),
                ("code", "no-such-code"),
                ("redirect_uri", "https://grafana.example/login"),
                ("client_id", "grafana"),
                ("client_secret", "wrong"),
            ],
        )
        .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "from {address}");
    }
    post_form(
        &server,
        "/token",
        Some("203.0.113.3"),
        &[
            ("grant_type", "authorization_code"),
            ("code", "no-such-code"),
            ("redirect_uri", "https://grafana.example/login"),
            ("client_id", "grafana"),
            ("client_secret", "wrong"),
        ],
    )
    .await
    .assert_refused("the third attempt for the client, from a new address");
}

async fn known_and_unknown_clients_share_one_threshold(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(300, 2), vec![], &clock).await else {
        return;
    };
    register_grafana(&server).await;
    let known = [("client_id", "grafana"), ("client_secret", "wrong")];
    let unknown = [("client_id", "no-such-client"), ("client_secret", "wrong")];
    let mut unthrottled = Vec::new();
    for (label, pair) in [("a known client", known), ("an unknown client", unknown)] {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", "no-such-code"),
            ("redirect_uri", "https://grafana.example/login"),
        ];
        form.extend_from_slice(&pair);
        let first = post_form(&server, "/token", None, &form).await;
        let second = post_form(&server, "/token", None, &form).await;
        assert!(
            first.status == StatusCode::UNAUTHORIZED,
            "{label}: the first attempt is refused"
        );
        assert!(
            second.status == StatusCode::UNAUTHORIZED,
            "{label}: the second attempt is refused"
        );
        unthrottled.push(first.body);
        let refused = post_form(&server, "/token", None, &form).await;
        refused.assert_refused(&format!("the third attempt for {label}"));
    }
    assert!(
        unthrottled[0] == unthrottled[1],
        "an unthrottled refusal does not show whether the client exists"
    );
}

async fn code_is_not_spent_when_the_client_is_throttled(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(300, 1), vec![], &clock).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let code = cli_code(&server, &admin).await;

    // The first attempt uses the one allowed charge. It fails on the verifier and spends nothing.
    let wrong = post_form(
        &server,
        "/token",
        None,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("client_id", CLI_CLIENT_ID),
            (
                "code_verifier",
                "wrong-verifier-for-the-test-only-value-0000",
            ),
        ],
    )
    .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);

    // The valid redemption is over the client's limit. It is refused before the code is checked.
    redeem(&server, &code, None)
        .await
        .assert_refused("the valid redemption over the client limit");

    // When the window ends the same code still redeems: the refusal spent nothing.
    clock.advance(WINDOW);
    let issued = redeem(&server, &code, None).await;
    assert!(
        issued.status == StatusCode::OK,
        "the code redeems once the window ends"
    );
}

async fn refresh_is_not_rotated_when_the_client_is_throttled(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(300, 2), vec![], &clock).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let issued = redeem(&server, &cli_code(&server, &admin).await, None).await;
    assert!(
        issued.status == StatusCode::OK,
        "the first redemption succeeds"
    );
    let first = field(&issued.body, "refresh_token");

    let rotated = refresh(&server, &first).await;
    assert!(
        rotated.status == StatusCode::OK,
        "the first refresh succeeds"
    );
    let current = field(&rotated.body, "refresh_token");

    // The third charge is over the limit. The current token must not rotate.
    refresh(&server, &current)
        .await
        .assert_refused("the refresh over the client limit");

    clock.advance(WINDOW);
    let after = refresh(&server, &current).await;
    assert!(
        after.status == StatusCode::OK,
        "the current refresh token still rotates"
    );
}

async fn revoke_leaves_the_family_unchanged_when_the_client_is_throttled(backend: Backend) {
    let clock = clock();
    let Some(server) = start(backend, limits(300, 2), vec![], &clock).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let first = redeem(&server, &cli_code(&server, &admin).await, None).await;
    assert!(
        first.status == StatusCode::OK,
        "the first redemption succeeds"
    );
    let second = redeem(&server, &cli_code(&server, &admin).await, None).await;
    assert!(
        second.status == StatusCode::OK,
        "the second redemption succeeds"
    );
    let target = field(&first.body, "refresh_token");

    // The third charge is over the limit, so the revocation is refused and must end nothing.
    revoke(&server, &target)
        .await
        .assert_refused("the revocation over the client limit");

    clock.advance(WINDOW);
    let after = refresh(&server, &target).await;
    assert!(
        after.status == StatusCode::OK,
        "the refused revocation left the family usable"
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
    token_ip_limit_counts_malformed_requests,
    client_limit_holds_across_addresses,
    known_and_unknown_clients_share_one_threshold,
    code_is_not_spent_when_the_client_is_throttled,
    refresh_is_not_rotated_when_the_client_is_throttled,
    revoke_leaves_the_family_unchanged_when_the_client_is_throttled,
);
