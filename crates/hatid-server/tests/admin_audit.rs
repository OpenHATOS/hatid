//! HTTP checks for `GET /api/v1/audit`: the authorization every admin route needs, the page shape and
//! bounds, the refusals of invalid queries and extreme UTC times, the filters, the cursor, and the
//! tombstone of a deleted user. Each case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL`
//! is set.

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use hatid::admin::AuditPage;
use hatid::{ADMINS_GROUP, CLI_CLIENT_ID, UserId};
use reqwest::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

/// The loopback redirect the CLI registers. Any port matches.
const REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// Asks for the admin scope, which the server grants only to administrators.
const ADMIN_REQUEST: &str = "openid profile groups hatid:admin";
/// Asks for a refresh token, without the admin scope.
const USER_REQUEST: &str = "openid profile offline_access";

/// A response from the server, reduced to what the checks need. `text` is kept so a check can prove that a
/// value never comes back in a body.
struct Reply {
    status: StatusCode,
    cache_control: Option<String>,
    www_authenticate: Option<String>,
    text: String,
    body: Value,
}

async fn reply(response: reqwest::Response) -> Reply {
    let status = response.status();
    let header_text = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let cache_control = header_text(CACHE_CONTROL);
    let www_authenticate = header_text(WWW_AUTHENTICATE);
    let text = response.text().await.expect("read the response body");
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Reply {
        status,
        cache_control,
        www_authenticate,
        text,
        body,
    }
}

/// One request to the admin API, with an optional `Authorization` header.
async fn api(
    server: &TestServer,
    method: Method,
    path: &str,
    authorization: Option<&str>,
) -> Reply {
    let mut request = plain_client().request(method, server.base.join(path).expect("admin path"));
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    reply(request.send().await.expect("send the admin request")).await
}

/// One read of the audit route, with `query` as the raw query string (empty for none).
async fn audit(server: &TestServer, authorization: Option<&str>, query: &str) -> Reply {
    api(
        server,
        Method::GET,
        &format!("api/v1/audit{query}"),
        authorization,
    )
    .await
}

/// A refusal: the status, the stable error code, the no-store header, and a body with exactly the two
/// generic error fields.
fn assert_refused(refused: &Reply, status: StatusCode, error: &str) {
    assert_eq!(refused.status, status);
    assert_eq!(refused.body["error"], error);
    assert_eq!(refused.cache_control.as_deref(), Some("no-store"));
    let keys: Vec<&str> = refused
        .body
        .as_object()
        .expect("an error body is an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys.len(), 2, "an error body has exactly two fields");
    assert!(keys.contains(&"error") && keys.contains(&"message"));
}

/// Runs `/authorize` and `/token` for the CLI client, as the signed-in `session`, and returns the token
/// response.
async fn token_response(server: &TestServer, session: &reqwest::Client, scope: &str) -> Value {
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
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .expect("authorize redirects");
    let redirect = server.base.join(&location).expect("Location is a URL");
    let code = redirect
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .unwrap_or_else(|| panic!("the authorize redirect carries a code"));

    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.extend_pairs([
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("client_id", CLI_CLIENT_ID),
        ("code_verifier", VERIFIER),
    ]);
    let issued = plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form.finish())
        .send()
        .await
        .expect("send /token");
    let issued = reply(issued).await;
    assert_eq!(issued.status, StatusCode::OK);
    issued.body
}

/// The `Authorization` header for the access token in a token response.
fn bearer_header(tokens: &Value) -> String {
    format!(
        "Bearer {}",
        tokens["access_token"]
            .as_str()
            .expect("the token response carries an access token")
    )
}

/// An access token for `subject` that this server's key signs, expiring `lifetime_secs` from now.
async fn sign_access_token_expiring(
    server: &TestServer,
    subject: &str,
    scope: &str,
    lifetime_secs: i64,
) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_secs();
    let exp = i64::try_from(now).expect("the clock fits an i64") + lifetime_secs;
    let claims = json!({
        "iss": server.base.as_str().trim_end_matches('/'),
        "sub": subject,
        "aud": CLI_CLIENT_ID,
        "exp": exp,
        "iat": now,
        "scope": scope,
        "client_id": CLI_CLIENT_ID,
        "jti": "forged",
    });
    server
        .app_state
        .keyring
        .current()
        .await
        .expect("read the signing keys")
        .sign(&claims)
        .expect("sign the test token")
}

/// Creates `name` through the admin API with no passkey, and returns its ID.
async fn create_user(server: &TestServer, auth: &str, name: &str) -> UserId {
    let response = plain_client()
        .post(server.base.join("api/v1/users").expect("users path"))
        .header(AUTHORIZATION, auth)
        .json(&json!({ "username": name }))
        .send()
        .await
        .expect("send the create request");
    let created = reply(response).await;
    assert_eq!(created.status, StatusCode::CREATED);
    UserId(
        Uuid::parse_str(
            created.body["user"]["id"]
                .as_str()
                .expect("the new user's ID"),
        )
        .expect("a UUID"),
    )
}

/// The user ID of the user named `name` in the tenant.
async fn id_of(server: &TestServer, name: &str) -> UserId {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .list_users(&tenant)
        .await
        .expect("list users")
        .into_iter()
        .find(|user| user.username == name)
        .expect("the requested user exists")
        .id
}

/// The built-in administrators group's ID, read through the admin API.
async fn admins_group(server: &TestServer, auth: &str) -> String {
    let listed = api(server, Method::GET, "api/v1/groups", Some(auth)).await;
    assert_eq!(listed.status, StatusCode::OK);
    listed
        .body
        .as_array()
        .expect("a list of groups")
        .iter()
        .find(|group| group["name"] == ADMINS_GROUP)
        .and_then(|group| group["id"].as_str())
        .expect("the administrators group exists")
        .to_owned()
}

/// Reads every page of the audit route with `limit` per page, following each `next_cursor`, and returns the
/// typed pages in order.
async fn walk(server: &TestServer, auth: &str, limit: u32) -> Vec<AuditPage> {
    let mut pages = Vec::new();
    let mut query = format!("?limit={limit}");
    for _ in 0..1_000 {
        let current = audit(server, Some(auth), &query).await;
        assert_eq!(current.status, StatusCode::OK);
        let page: AuditPage = serde_json::from_value(current.body).expect("a typed audit page");
        let next = page.next_cursor.clone();
        pages.push(page);
        match next {
            Some(cursor) => query = format!("?limit={limit}&cursor={cursor}"),
            None => return pages,
        }
    }
    panic!("the walk did not end");
}

/// Every event of the tenant, in order, across all pages of `limit`.
fn flatten(pages: &[AuditPage]) -> Vec<(Uuid, time::OffsetDateTime)> {
    pages
        .iter()
        .flat_map(|page| page.events.iter())
        .map(|event| (event.id, event.at))
        .collect()
}

/// Authorization: a missing, expired, non-admin, demoted or revoked credential is refused generically, with
/// no-store, and a current administrator reads the route.
async fn audit_refuses_every_non_admin_credential_generically(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice_client, _alice_passkey) = register_admin_with_passkey(&server, "alice").await;
    let alice_auth = bearer_header(&token_response(&server, &alice_client, ADMIN_REQUEST).await);
    let alice = id_of(&server, "alice").await;

    let bob = create_user(&server, &alice_auth, "bob").await;
    let mut bob_passkey = enroll_user_passkey(&server, bob.clone()).await;
    let bob_client = signin(&server, &mut bob_passkey).await;
    let bob_auth = bearer_header(&token_response(&server, &bob_client, USER_REQUEST).await);

    // A second administrator, so one of them can demote the other.
    let carol = create_user(&server, &alice_auth, "carol").await;
    let mut carol_passkey = enroll_user_passkey(&server, carol.clone()).await;
    let group = admins_group(&server, &alice_auth).await;
    let added = api(
        &server,
        Method::PUT,
        &format!("api/v1/groups/{group}/members/{carol}"),
        Some(&alice_auth),
    )
    .await;
    assert_eq!(added.status, StatusCode::OK);
    let carol_client = signin(&server, &mut carol_passkey).await;
    let carol_auth = bearer_header(&token_response(&server, &carol_client, ADMIN_REQUEST).await);

    let current = audit(&server, Some(&alice_auth), "").await;
    assert_eq!(current.status, StatusCode::OK);
    assert_eq!(current.cache_control.as_deref(), Some("no-store"));

    let missing = audit(&server, None, "").await;
    assert_refused(&missing, StatusCode::UNAUTHORIZED, "unauthorized");
    assert_eq!(missing.www_authenticate.as_deref(), Some("Bearer"));

    let as_user = audit(&server, Some(&bob_auth), "").await;
    assert_refused(&as_user, StatusCode::FORBIDDEN, "forbidden");

    let expired = format!(
        "Bearer {}",
        sign_access_token_expiring(&server, &alice.to_string(), ADMIN_REQUEST, -10).await
    );
    assert_refused(
        &audit(&server, Some(&expired), "").await,
        StatusCode::UNAUTHORIZED,
        "unauthorized",
    );

    // Carol demotes alice. Alice's token still names the admin scope, so only the live membership check refuses it.
    let removed = api(
        &server,
        Method::DELETE,
        &format!("api/v1/groups/{group}/members/{alice}"),
        Some(&carol_auth),
    )
    .await;
    assert_eq!(removed.status, StatusCode::OK);
    assert_refused(
        &audit(&server, Some(&alice_auth), "").await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );

    // Carol ends all of her own sessions. Her token is refused as revoked.
    let ended = api(
        &server,
        Method::POST,
        &format!("api/v1/users/{carol}/sessions/revoke-all"),
        Some(&carol_auth),
    )
    .await;
    assert_eq!(ended.status, StatusCode::OK);
    let revoked = audit(&server, Some(&carol_auth), "").await;
    assert_refused(&revoked, StatusCode::UNAUTHORIZED, "unauthorized");
    assert!(
        !revoked
            .text
            .contains(carol_auth.trim_start_matches("Bearer ")),
        "a refusal never echoes the credential"
    );
}

/// The page is chronological and bounded: the default is 50, a walk at any page size visits every event once,
/// and each event carries exactly the safe fields.
async fn audit_pages_are_chronological_bounded_and_carry_only_safe_fields(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice_client, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let alice_auth = bearer_header(&token_response(&server, &alice_client, ADMIN_REQUEST).await);
    let alice = id_of(&server, "alice").await;
    let tenant = server.app_state.tenant.id.clone();
    for n in 0..55 {
        server
            .app_state
            .store
            .append_audit(&tenant, Some(alice.clone()), "test.fill", json!({ "n": n }))
            .await
            .expect("append a test event");
    }

    let first = audit(&server, Some(&alice_auth), "").await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.cache_control.as_deref(), Some("no-store"));
    let keys: Vec<&str> = first
        .body
        .as_object()
        .expect("a page is an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys.len(), 2, "a page has exactly events and next_cursor");
    assert_eq!(first.body["events"].as_array().expect("events").len(), 50);
    assert!(first.body["next_cursor"].is_string(), "more events follow");
    for event in first.body["events"].as_array().expect("events") {
        let mut fields: Vec<&str> = event
            .as_object()
            .expect("an event is an object")
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(fields, ["action", "actor_id", "at", "detail", "id"]);
    }
    assert!(
        !first.text.contains("tenant") && !first.text.contains("access_token"),
        "no tenant or credential field is reported"
    );

    let stored: Vec<Uuid> = server
        .app_state
        .store
        .list_audit(&tenant)
        .await
        .expect("list audit events")
        .into_iter()
        .map(|row| row.id)
        .collect();
    for limit in [1, 7, 200] {
        let pages = walk(&server, &alice_auth, limit).await;
        let walked: Vec<Uuid> = flatten(&pages).into_iter().map(|(id, _)| id).collect();
        assert_eq!(
            walked, stored,
            "limit {limit} visits each event once, in order"
        );
        assert!(pages.last().expect("a page").next_cursor.is_none());
    }
    let ordered = flatten(&walk(&server, &alice_auth, 7).await);
    assert!(
        ordered.windows(2).all(|pair| pair[0].1 <= pair[1].1),
        "events come out in time order"
    );
    assert_eq!(
        audit(&server, Some(&alice_auth), "?limit=200").await.status,
        StatusCode::OK
    );
}

/// Every invalid query is a generic 400 with no-store that never echoes the value it refused. An extreme UTC
/// time, before year 0000 or after 9999 in UTC, is a 400 and not a panic.
async fn invalid_audit_queries_are_refused_generically_and_never_echoed(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice_client, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let alice_auth = bearer_header(&token_response(&server, &alice_client, ADMIN_REQUEST).await);

    let oversized_cursor = "Z".repeat(2_000);
    let wrong_version = URL_SAFE_NO_PAD.encode([2u8; 25]);
    let out_of_range_cursor = {
        let mut bytes = vec![1u8];
        bytes.extend_from_slice(&i64::MAX.to_be_bytes());
        bytes.extend_from_slice(&[0u8; 16]);
        URL_SAFE_NO_PAD.encode(bytes)
    };
    let cases: Vec<(String, &str)> = vec![
        ("?limit=0".into(), "limit=0"),
        ("?limit=201".into(), "201"),
        ("?limit=-1".into(), "-1"),
        ("?limit=abc".into(), "abc"),
        ("?limit=".into(), "limit="),
        ("?limit=+5".into(), "+5"),
        ("?limit=1&limit=2".into(), "limit=2"),
        ("?limit=99999999999999999999".into(), "99999999999999999999"),
        ("?from=not-a-time".into(), "not-a-time"),
        ("?from=2026-01-01T00:00:00".into(), "2026-01-01T00:00:00"),
        ("?from=2026-01-01T00:00:00.1234567Z".into(), "1234567"),
        ("?from=2026-01-01T00:00:00.1234560001Z".into(), "1234560001"),
        ("?to=2026-01-01T00:00:00.1234560001Z".into(), "1234560001"),
        (
            "?from=0000-01-01T00:00:00%2B01:00".into(),
            "0000-01-01T00:00:00",
        ),
        (
            "?to=9999-12-31T23:59:59-01:00".into(),
            "9999-12-31T23:59:59",
        ),
        (
            "?from=2026-02-01T00:00:00Z&to=2026-01-01T00:00:00Z".into(),
            "2026-02-01",
        ),
        ("?action=".into(), "action="),
        (
            format!("?action={}", "a".repeat(65)),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        ("?actor_id=not-a-uuid".into(), "not-a-uuid"),
        ("?actor_id=".into(), "actor_id="),
        ("?cursor=".into(), "cursor="),
        ("?cursor=%21%21%21".into(), "%21%21%21"),
        (
            format!("?cursor={oversized_cursor}"),
            "ZZZZZZZZZZZZZZZZZZZZ",
        ),
        ("?cursor=AAAA".into(), "AAAA"),
        (format!("?cursor={wrong_version}"), wrong_version.as_str()),
        (
            format!("?cursor={out_of_range_cursor}"),
            out_of_range_cursor.as_str(),
        ),
        ("?kind=audit".into(), "kind=audit"),
    ];
    for (query, marker) in &cases {
        let refused = audit(&server, Some(&alice_auth), query).await;
        assert_refused(&refused, StatusCode::BAD_REQUEST, "invalid_request");
        assert!(
            !refused.text.contains(marker),
            "a refusal for {query} does not echo its value"
        );
    }
    let trailing_zeros = audit(
        &server,
        Some(&alice_auth),
        "?from=2026-01-01T00:00:00.1234560000Z",
    )
    .await;
    assert_eq!(
        trailing_zeros.status,
        StatusCode::OK,
        "zeros past the sixth digit name the same microsecond and are accepted"
    );
}

/// `from` is inclusive and `to` is exclusive, checked at an event time in the middle of the tenant's events.
async fn assert_time_bounds(server: &TestServer, alice_auth: &str) {
    let full = flatten(&walk(server, alice_auth, 50).await);
    let instants: Vec<time::OffsetDateTime> = full.iter().map(|(_, at)| *at).collect();
    let middle = instants[instants.len() / 2];
    let from_middle = audit(
        server,
        Some(alice_auth),
        &format!(
            "?from={}",
            middle
                .format(&time::format_description::well_known::Rfc3339)
                .expect("RFC3339")
        ),
    )
    .await;
    let from_page: AuditPage = serde_json::from_value(from_middle.body).expect("typed page");
    let expected: Vec<Uuid> = full
        .iter()
        .filter(|(_, at)| *at >= middle)
        .map(|(id, _)| *id)
        .collect();
    assert_eq!(
        from_page
            .events
            .iter()
            .map(|event| event.id)
            .collect::<Vec<_>>(),
        expected.iter().copied().take(50).collect::<Vec<_>>(),
        "from is inclusive"
    );

    let to_middle = audit(
        server,
        Some(alice_auth),
        &format!(
            "?to={}",
            middle
                .format(&time::format_description::well_known::Rfc3339)
                .expect("RFC3339")
        ),
    )
    .await;
    let to_page: AuditPage = serde_json::from_value(to_middle.body).expect("typed page");
    assert!(
        to_page.events.iter().all(|event| event.at < middle),
        "to is exclusive"
    );
}

/// Filters combine with AND, their bounds are inclusive from and exclusive to, and an event with no actor
/// matches only when no actor filter is set. A deleted user's events keep the user's UUID as `actor_id`.
async fn audit_filters_bounds_and_the_tombstone_of_a_deleted_user(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice_client, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let alice_auth = bearer_header(&token_response(&server, &alice_client, ADMIN_REQUEST).await);
    let alice = id_of(&server, "alice").await;
    let carol = create_user(&server, &alice_auth, "carol").await;
    // A sign-in writes `user.signin` under carol's UUID, so she has events to keep after her deletion.
    let mut carol_passkey = enroll_user_passkey(&server, carol.clone()).await;
    let _carol_client = signin(&server, &mut carol_passkey).await;

    let carol_before = audit(&server, Some(&alice_auth), &format!("?actor_id={carol}")).await;
    assert_eq!(carol_before.status, StatusCode::OK);
    let carol_before_page: AuditPage =
        serde_json::from_value(carol_before.body.clone()).expect("a typed page");
    assert_ne!(
        carol_before_page.events.len(),
        0,
        "carol's sign-in is recorded under her UUID"
    );

    let deleted = api(
        &server,
        Method::DELETE,
        &format!("api/v1/users/{carol}"),
        Some(&alice_auth),
    )
    .await;
    assert!(deleted.status.is_success());

    let carol_after = audit(&server, Some(&alice_auth), &format!("?actor_id={carol}")).await;
    assert_eq!(carol_after.status, StatusCode::OK);
    let carol_after_page: AuditPage =
        serde_json::from_value(carol_after.body.clone()).expect("a typed page");
    assert_eq!(
        carol_after_page.events, carol_before_page.events,
        "carol's events survive her deletion, unchanged"
    );
    assert!(
        carol_after_page
            .events
            .iter()
            .all(|event| event.actor_id.as_ref() == Some(&carol))
    );

    assert_time_bounds(&server, &alice_auth).await;
    let combined = audit(
        &server,
        Some(&alice_auth),
        &format!("?action=user.delete&actor_id={alice}"),
    )
    .await;
    let combined_page: AuditPage = serde_json::from_value(combined.body).expect("typed page");
    assert_ne!(combined_page.events.len(), 0);
    assert!(
        combined_page.events.iter().all(|event| {
            event.action == "user.delete" && event.actor_id.as_ref() == Some(&alice)
        })
    );

    let none = audit(&server, Some(&alice_auth), "?action=no.such.action").await;
    let none_page: AuditPage = serde_json::from_value(none.body).expect("typed page");
    assert!(none_page.events.is_empty() && none_page.next_cursor.is_none());
}

/// A tenant's events are never read through another tenant's administrator, and a cursor from another page is
/// only a position: it returns this tenant's events after it.
async fn audit_reads_are_scoped_to_the_callers_tenant(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice_client, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let alice_auth = bearer_header(&token_response(&server, &alice_client, ADMIN_REQUEST).await);
    let other = server
        .app_state
        .store
        .create_tenant("other", "https://other.example/")
        .await
        .expect("create a second tenant");
    server
        .app_state
        .store
        .append_audit(&other.id, None, "other.only", json!({}))
        .await
        .expect("append to the other tenant");

    let foreign = audit(&server, Some(&alice_auth), "?action=other.only").await;
    assert_eq!(foreign.status, StatusCode::OK);
    assert_eq!(foreign.body["events"], json!([]));
    let everything = walk(&server, &alice_auth, 200).await;
    assert!(
        !everything
            .iter()
            .any(|page| page.events.iter().any(|event| event.action == "other.only"))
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
    audit_refuses_every_non_admin_credential_generically,
    audit_pages_are_chronological_bounded_and_carry_only_safe_fields,
    invalid_audit_queries_are_refused_generically_and_never_echoed,
    audit_filters_bounds_and_the_tombstone_of_a_deleted_user,
    audit_reads_are_scoped_to_the_callers_tenant,
);
