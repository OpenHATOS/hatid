//! Scheduled signing key rotation and the erasure that follows it, through a real server on SQLite and, when
//! `HATID_TEST_POSTGRES_URL` is set, on PostgreSQL 17.
//!
//! Time is controlled without sleeping: a pass is run at an instant chosen from the stored keys. A key is due at
//! `period` after its activation, so a pass at `now + period` finds every bootstrapped key due. The successor
//! activates 24 hours after that pass, and the old private bytes go five minutes after the old key ends. Every
//! assertion reads the store or the admin API. No key material appears in an assertion.

mod common;

use common::*;
use hatid::CLI_CLIENT_ID;
use hatid_server::key_rotation::run_once;
use hatid_server::store::{AuditRow, SigningKeyRow};
use reqwest::header::{AUTHORIZATION, CACHE_CONTROL};
use reqwest::{Method, StatusCode};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use url::Url;

/// The two algorithms that bootstrap gives a key to.
const ES256: &str = "ES256";
const RS256: &str = "RS256";
/// Asks for the admin scope, which the server grants only to administrators.
const ADMIN_REQUEST: &str = "openid profile groups hatid:admin";
/// The loopback redirect the built-in CLI client registers. Any port matches.
const CLI_REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// The publication window after a key ends, and the lead time a scheduled successor is published with.
const LEAD: Duration = Duration::hours(24);
const KEY_SKEW: Duration = Duration::minutes(5);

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

/// A timestamp as RFC 3339, the form the admin API uses.
fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).expect("format a timestamp")
}

/// One request to the admin API, with an optional `Authorization` header.
async fn api(
    server: &TestServer,
    method: Method,
    path: &str,
    authorization: &str,
) -> reqwest::Response {
    plain_client()
        .request(method, server.base.join(path).expect("admin path"))
        .header(AUTHORIZATION, authorization)
        .send()
        .await
        .expect("send the admin request")
}

/// The `Authorization: Bearer` value for an access token that `session` obtains through the built-in CLI client
/// with `scope`. Only an administrator's session receives `hatid:admin`.
async fn admin_bearer(server: &TestServer, session: &reqwest::Client) -> String {
    let mut url = Url::parse("http://localhost/authorize").expect("a URL");
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", CLI_REDIRECT),
        ("scope", ADMIN_REQUEST),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let path = format!("/authorize?{}", url.query().unwrap_or_default());
    let granted = session
        .get(server.base.join(&path).expect("authorize path"))
        .send()
        .await
        .expect("send /authorize");
    assert_eq!(granted.status(), StatusCode::FOUND);
    let location = granted
        .headers()
        .get(reqwest::header::LOCATION)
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
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs([
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", CLI_REDIRECT),
        ("code_verifier", VERIFIER),
        ("client_id", CLI_CLIENT_ID),
    ]);
    let issued = plain_client()
        .post(server.base.join("/token").expect("token path"))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(serializer.finish())
        .send()
        .await
        .expect("send the token request");
    assert_eq!(issued.status(), StatusCode::OK);
    let body: Value = issued.json().await.expect("the token response is JSON");
    format!(
        "Bearer {}",
        body["access_token"]
            .as_str()
            .expect("the token response carries an access token")
    )
}

/// Runs one scheduled pass at `at` and asserts it finished.
async fn pass(server: &TestServer, at: OffsetDateTime) {
    run_once(&server.app_state, at)
        .await
        .expect("the scheduled pass finishes");
}

async fn due_rotation_stores_one_successor_per_algorithm_and_is_idempotent(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let before = stored_keys(&server).await;
    let period = period(&server);
    let at = whole_micros(OffsetDateTime::now_utc()) + period;

    pass(&server, at).await;

    let after = stored_keys(&server).await;
    for alg in [ES256, RS256] {
        let old = open_key(&before, alg);
        let successor = open_key(&after, alg);
        assert!(
            successor.kid != old.kid,
            "a due key has a successor of its algorithm"
        );
        // The successor starts at the later of the period's end and 24 hours after the pass, both whole to the
        // microsecond the store keeps.
        let due_end = old.activate_at + period;
        let expected = whole_micros(due_end.max(at + LEAD));
        assert!(
            successor.activate_at == expected,
            "the successor starts at the later of the period's end and the pre-publication lead"
        );
        let ended = key_named(&after, &old.kid);
        assert!(
            ended.retired_at == Some(successor.activate_at),
            "the old key ends exactly when its successor starts"
        );
        assert!(
            !ended.sealed_private_key.is_empty(),
            "a scheduled end keeps its private bytes until erasure"
        );
        assert!(
            !successor.sealed_private_key.is_empty()
                && successor
                    .sealed_public_jwk
                    .as_ref()
                    .is_some_and(|sealed| !sealed.is_empty()),
            "the successor holds its private bytes and sealed public copy"
        );
    }

    let rotations = events(&server, "key.rotate").await;
    assert!(
        rotations.len() == 2,
        "one key.rotate is audited per algorithm"
    );
    for event in &rotations {
        assert_eq!(
            field_names(&event.detail),
            ["alg", "kid", "previous_kid", "trigger"]
        );
        assert_eq!(event.detail["trigger"], "scheduled");
        assert!(
            event.actor.is_none(),
            "a scheduled rotation has no administrator"
        );
    }

    let settled = stored_keys(&server).await;
    pass(&server, at).await;
    pass(&server, at + Duration::minutes(1)).await;
    assert!(
        stored_keys(&server).await == settled,
        "a repeated pass changes no key"
    );
    assert!(
        events(&server, "key.rotate").await.len() == 2,
        "a repeated pass audits nothing"
    );
}

async fn pending_successor_is_listed_as_pending_until_it_starts(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin).await;
    let at = whole_micros(OffsetDateTime::now_utc()) + period(&server);
    pass(&server, at).await;

    let rows = stored_keys(&server).await;
    let listed = api(&server, Method::GET, "/api/v1/keys", &auth).await;
    assert_eq!(listed.status(), StatusCode::OK);
    assert_eq!(
        listed
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let list: Vec<Value> = listed.json().await.expect("the key list is JSON");
    assert_eq!(list.len(), 4, "two keys per algorithm are listed");

    for alg in [ES256, RS256] {
        let successor_entry = list
            .iter()
            .find(|entry| entry["alg"] == alg && entry["status"] == "pending")
            .expect("the scheduled successor is listed as pending");
        let successor = rows
            .iter()
            .find(|row| row.kid == successor_entry["kid"].as_str().unwrap_or_default())
            .expect("the listed successor is stored");
        assert_eq!(
            field_names(successor_entry),
            ["activates_at", "alg", "created_at", "kid", "status"],
            "a pending key has no end fields"
        );
        assert!(
            successor_entry["activates_at"].as_str()
                == Some(rfc3339(successor.activate_at).as_str()),
            "the pending key names its activation exactly"
        );

        let retiring = list
            .iter()
            .find(|entry| {
                entry["alg"] == alg && entry["kid"].as_str() != successor_entry["kid"].as_str()
            })
            .expect("the key it replaces is listed");
        assert_eq!(
            retiring["status"], "signing",
            "the key keeps signing until its successor starts"
        );
        assert!(
            retiring["signing_ends_at"].as_str() == Some(rfc3339(successor.activate_at).as_str()),
            "the key names the moment its signing ends"
        );
    }

    let created: Vec<OffsetDateTime> = list
        .iter()
        .map(|entry| {
            OffsetDateTime::parse(entry["created_at"].as_str().unwrap_or_default(), &Rfc3339)
                .expect("a creation time is RFC 3339")
        })
        .collect();
    assert!(
        created.windows(2).all(|pair| pair[0] >= pair[1]),
        "the pending list is newest first"
    );
}

async fn ended_private_bytes_are_erased_when_the_end_is_five_minutes_past(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let at = whole_micros(OffsetDateTime::now_utc()) + period(&server);
    pass(&server, at).await;
    let rows = stored_keys(&server).await;
    let ends = open_key(&rows, ES256).activate_at;
    let retiring: Vec<SigningKeyRow> = rows
        .iter()
        .filter(|row| row.retired_at.is_some())
        .cloned()
        .collect();
    assert!(retiring.len() == 2, "each algorithm's old key has ended");

    // One microsecond short of five minutes past the end: nothing is erased.
    pass(&server, ends + KEY_SKEW - Duration::microseconds(1)).await;
    let early = stored_keys(&server).await;
    for old in &retiring {
        assert!(
            !key_named(&early, &old.kid).sealed_private_key.is_empty(),
            "private bytes are kept until five minutes past the end"
        );
    }
    assert!(
        events(&server, "key.retire").await.is_empty(),
        "nothing is erased early"
    );

    // Exactly five minutes past the end: both are erased, and the public copies stay.
    pass(&server, ends + KEY_SKEW).await;
    let erased = stored_keys(&server).await;
    for old in &retiring {
        let now = key_named(&erased, &old.kid);
        assert!(
            now.sealed_private_key.is_empty(),
            "private bytes are erased at five minutes past the end"
        );
        assert!(
            now.sealed_public_jwk == old.sealed_public_jwk,
            "the sealed public copy is kept for verification"
        );
    }
    let retirements = events(&server, "key.retire").await;
    assert_eq!(
        retirements.len(),
        2,
        "one key.retire is audited per erased key"
    );
    for event in &retirements {
        assert_eq!(field_names(&event.detail), ["alg", "kid"]);
        assert!(
            event.actor.is_none(),
            "a scheduled erasure has no administrator"
        );
    }
}

/// A failed key read is a server error on both key routes, marked `no-store`, and it changes no key. The read
/// happens inside the administrator check, so the request stops before anything is listed or rotated.
async fn key_reads_that_fail_are_server_errors_and_never_cached(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "alice").await;
    let auth = admin_bearer(&server, &admin).await;
    let before = stored_keys(&server).await;
    let kid = before[0].kid.clone();

    server.inject_signing_key_read_fault().await;
    let mut replies = Vec::new();
    for (method, path) in [
        (Method::GET, "/api/v1/keys".to_owned()),
        (Method::POST, format!("/api/v1/keys/{kid}/rotate")),
    ] {
        let reply = api(&server, method, &path, &auth).await;
        let status = reply.status();
        let cache_control = reply
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body: Value = reply.json().await.unwrap_or(Value::Null);
        replies.push((status, cache_control, body));
    }
    server.clear_signing_key_read_fault().await;

    for (status, cache_control, body) in &replies {
        assert_eq!(*status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(cache_control.as_deref(), Some("no-store"));
        assert_eq!(body["error"], "server_error");
    }
    assert!(
        stored_keys(&server).await == before,
        "a failed read changes no key"
    );
    assert!(
        events(&server, "key.rotate").await.is_empty(),
        "a failed read is not audited as a rotation"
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
    due_rotation_stores_one_successor_per_algorithm_and_is_idempotent,
    pending_successor_is_listed_as_pending_until_it_starts,
    ended_private_bytes_are_erased_when_the_end_is_five_minutes_past,
    key_reads_that_fail_are_server_errors_and_never_cached,
);
