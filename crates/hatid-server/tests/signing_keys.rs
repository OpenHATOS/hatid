//! Signing-key lifecycle across two real replicas that share one database: manual rotation seen by
//! the other replica, concurrent manual rotations, issuance during a rotation, retirement from JWKS
//! and a failed rotation that leaves sign-in working.
//!
//! Every request is real HTTP on loopback. Administrators sign in with a passkey and mint an access
//! token through the built-in CLI client's code flow. Tokens are checked offline against the JWKS a
//! replica publishes, selected by `kid`, with the algorithm the key publishes. Each case runs on SQLite,
//! and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.
//!
//! The cases choose the ES256 key by algorithm and never count bootstrap keys, so they do not depend on
//! how many keys bootstrap creates. Time moves only through `shift_signing_keys_for_tests`.

mod common;

use common::*;
use hatid::CLI_CLIENT_ID;
use hatid_server::store::{AuditRow, SigningKeyRow};
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use serde_json::Value;
use time::Duration;

/// The scope an administrator's token asks for. The server grants `hatid:admin` only to administrators.
const ADMIN_REQUEST: &str = "openid profile groups hatid:admin";
/// The scope for an ordinary identity token and access token.
const PLAIN_REQUEST: &str = "openid profile groups";
/// The loopback redirect the built-in CLI client registers. Any port matches.
const CLI_REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
/// The algorithm of the key that signs access tokens and, by default, ID tokens.
const ES256: &str = "ES256";
/// The audit action a rotation writes, and the fault that refuses it.
const ROTATE_ACTION: &str = "key.rotate";

/// A response reduced to its status and parsed body. A check never prints the body.
struct Reply {
    status: StatusCode,
    body: Value,
}

async fn reply(response: reqwest::Response) -> Reply {
    let status = response.status();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Reply { status, body }
}

/// The string at `key` in `value`. A missing string fails the case with a fixed label.
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .expect("the response carries the named string field")
}

/// The access token in a token response.
fn access_of(tokens: &Value) -> &str {
    text(tokens, "access_token")
}

/// The ID token in a token response.
fn id_of(tokens: &Value) -> &str {
    text(tokens, "id_token")
}

/// The issuer exactly as tokens and discovery spell it: no trailing slash.
fn issuer_of(server: &TestServer) -> String {
    server.issuer.as_str().trim_end_matches('/').to_owned()
}

/// The administrator's bearer: an access token with `hatid:admin`, from the CLI client's code flow in
/// `session`. The session is the one that completed setup, so this is real administrator authority.
async fn administrator(server: &TestServer) -> (reqwest::Client, TestPasskey, String) {
    let (session, passkey) = register_admin_with_passkey(server, "alice").await;
    let tokens = exchange(server, &session, ADMIN_REQUEST).await;
    let bearer = format!("Bearer {}", access_of(&tokens));
    (session, passkey, bearer)
}

/// Runs the built-in CLI client's code flow through `session` with `scope` and returns the token
/// response. A signed-in session gets the code at once, because the client skips consent. The
/// authorize request goes to `server`'s own listener, and the code is exchanged there too.
async fn exchange(server: &TestServer, session: &reqwest::Client, scope: &str) -> Value {
    let mut target = server.base.join("authorize").expect("authorize path");
    target.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", CLI_REDIRECT),
        ("scope", scope),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let granted = session.get(target).send().await.expect("send /authorize");
    assert!(
        granted.status() == StatusCode::FOUND,
        "authorize redirects with a code"
    );
    let location = granted
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("authorize names a location");
    let code = server
        .base
        .join(location)
        .expect("the location is a URL")
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .expect("the redirect carries a code");

    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", CLI_REDIRECT),
            ("code_verifier", VERIFIER),
            ("client_id", CLI_CLIENT_ID),
        ])
        .finish();
    let response = plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("send /token");
    assert!(
        response.status() == StatusCode::OK,
        "the code exchange answers 200"
    );
    response
        .json::<Value>()
        .await
        .expect("the token response is JSON")
}

/// `POST /api/v1/keys/{kid}/rotate` on `server`, with no body and the administrator's bearer.
async fn rotate(server: &TestServer, bearer: &str, kid: &str) -> Reply {
    reply(
        plain_client()
            .post(
                server
                    .base
                    .join(&format!("/api/v1/keys/{kid}/rotate"))
                    .expect("rotate path"),
            )
            .header(AUTHORIZATION, bearer)
            .send()
            .await
            .expect("send the rotation"),
    )
    .await
}

/// The JWKS `server` publishes, reached through its discovery document. The `jwks_uri` must name the
/// issuer's JWKS, and the keys are fetched from this replica's own listener.
async fn jwks(server: &TestServer) -> Value {
    let discovery = plain_client()
        .get(
            server
                .base
                .join("/.well-known/openid-configuration")
                .expect("discovery path"),
        )
        .send()
        .await
        .expect("request discovery")
        .json::<Value>()
        .await
        .expect("discovery is JSON");
    assert!(
        discovery["jwks_uri"].as_str() == Some(format!("{}/jwks", issuer_of(server)).as_str()),
        "discovery names the issuer's JWKS"
    );
    let response = plain_client()
        .get(server.base.join("jwks").expect("jwks path"))
        .send()
        .await
        .expect("request the JWKS");
    assert!(response.status() == StatusCode::OK, "the JWKS answers 200");
    response.json::<Value>().await.expect("the JWKS is JSON")
}

/// The `kid` values a JWKS publishes.
fn kids(jwks: &Value) -> Vec<String> {
    jwks["keys"]
        .as_array()
        .expect("the JWKS lists keys")
        .iter()
        .map(|key| text(key, "kid").to_owned())
        .collect()
}

/// `GET /userinfo` on `server` with `access` as the bearer. Returns the status only.
async fn userinfo(server: &TestServer, access: &str) -> StatusCode {
    plain_client()
        .get(server.base.join("userinfo").expect("userinfo path"))
        .header(AUTHORIZATION, format!("Bearer {access}"))
        .send()
        .await
        .expect("send GET /userinfo")
        .status()
}

/// The `kid` a token's header names.
fn kid_of(token: &str) -> String {
    jsonwebtoken::decode_header(token)
        .expect("the token has a JOSE header")
        .kid
        .expect("the token names its key")
}

/// Verifies `token` offline against `jwks`. The header must name ES256, and the JWKS must publish the
/// key its `kid` names as an ES256 EC key. The signature, issuer and expiry must check out, and the
/// audience too when one is given. Returns the claims, which a check reads without printing.
fn verify_offline(token: &str, jwks: &Value, issuer: &str, audience: Option<&str>) -> Value {
    let header = jsonwebtoken::decode_header(token).expect("the token has a JOSE header");
    assert!(
        header.alg == jsonwebtoken::Algorithm::ES256,
        "the token is signed with ES256"
    );
    let kid = header.kid.expect("the token names its key");
    let key = jwks["keys"]
        .as_array()
        .expect("the JWKS lists keys")
        .iter()
        .find(|key| key["kid"].as_str() == Some(kid.as_str()))
        .expect("the JWKS publishes the key the token names");
    assert!(
        key["kty"].as_str() == Some("EC") && key["alg"].as_str() == Some(ES256),
        "the published key is an ES256 EC key"
    );
    let decoding = jsonwebtoken::DecodingKey::from_ec_components(text(key, "x"), text(key, "y"))
        .expect("a P-256 key");
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
    validation.set_issuer(&[issuer]);
    validation.set_required_spec_claims(&["exp"]);
    match audience {
        Some(audience) => validation.set_audience(&[audience]),
        None => validation.validate_aud = false,
    }
    let Ok(verified) = jsonwebtoken::decode::<Value>(token, &decoding, &validation) else {
        panic!("the token verifies against the JWKS");
    };
    verified.claims
}

/// The keys the store holds for the test tenant.
async fn stored_keys(server: &TestServer) -> Vec<SigningKeyRow> {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .signing_keys(&tenant, None)
        .await
        .expect("read the signing keys")
}

/// The one unretired ES256 key. It is chosen by algorithm, never by position in the list.
fn open_es256(rows: &[SigningKeyRow]) -> &SigningKeyRow {
    let mut open = rows
        .iter()
        .filter(|row| row.alg == ES256 && row.retired_at.is_none());
    let key = open.next().expect("an unretired ES256 key exists");
    assert!(open.next().is_none(), "one unretired ES256 key exists");
    key
}

/// The `kid` of the ES256 key signing now, read from the store.
async fn current_kid(server: &TestServer) -> String {
    open_es256(&stored_keys(server).await).kid.clone()
}

/// The audited ES256 rotations, oldest first.
async fn es256_rotations(server: &TestServer) -> Vec<AuditRow> {
    server
        .app_state
        .store
        .list_audit(&server.app_state.tenant.id)
        .await
        .expect("list audit events")
        .into_iter()
        .filter(|event| {
            event.action == ROTATE_ACTION && event.detail["alg"].as_str() == Some(ES256)
        })
        .collect()
}

async fn rotation_on_one_replica_is_seen_by_the_other(backend: Backend) {
    let Some(a) = start_or_skip(backend).await else {
        return;
    };
    let b = a.replica().await;
    let issuer = issuer_of(&a);
    let (session, _passkey, bearer) = administrator(&a).await;
    let old = current_kid(&a).await;
    let before = exchange(&a, &session, PLAIN_REQUEST).await;
    let before_access = access_of(&before).to_owned();
    assert!(
        kids(&jwks(&b).await).contains(&old),
        "replica B publishes the key that signs before the rotation"
    );

    let rotated = rotate(&a, &bearer, &old).await;
    assert!(
        rotated.status == StatusCode::OK,
        "a manual rotation on A answers 200"
    );
    let new = text(&rotated.body["key"], "kid").to_owned();
    assert!(new != old, "the rotation names a new key");

    let jwks_b = jwks(&b).await;
    assert!(
        kids(&jwks_b).contains(&old) && kids(&jwks_b).contains(&new),
        "replica B publishes both keys after the rotation on A"
    );
    let after = exchange(&b, &session, PLAIN_REQUEST).await;
    assert!(
        kid_of(access_of(&after)) == new,
        "replica B signs with the rotated key without a restart"
    );
    verify_offline(access_of(&after), &jwks_b, &issuer, None);
    verify_offline(id_of(&after), &jwks_b, &issuer, Some(CLI_CLIENT_ID));

    let rows = stored_keys(&b).await;
    let retired = rows
        .iter()
        .find(|row| row.kid == old)
        .expect("the replaced key stays stored");
    assert!(
        retired.sealed_private_key.is_empty(),
        "the rotation erases the replaced key's private bytes"
    );
    assert!(
        retired
            .sealed_public_jwk
            .as_ref()
            .is_some_and(|sealed| !sealed.is_empty()),
        "the replaced key keeps its sealed public copy"
    );

    assert!(
        userinfo(&b, &before_access).await == StatusCode::OK,
        "a token from before the rotation passes UserInfo on replica B"
    );
    verify_offline(&before_access, &jwks_b, &issuer, None);
}

async fn two_manual_rotations_have_one_winner(backend: Backend) {
    let Some(a) = start_or_skip(backend).await else {
        return;
    };
    let b = a.replica().await;
    let (_session, _passkey, bearer) = administrator(&a).await;
    let old = current_kid(&a).await;

    let (on_a, on_b) = tokio::join!(rotate(&a, &bearer, &old), rotate(&b, &bearer, &old));
    let replies = [&on_a, &on_b];
    let winners = replies
        .iter()
        .filter(|reply| reply.status == StatusCode::OK)
        .count();
    let conflicts = replies
        .iter()
        .filter(|reply| reply.status == StatusCode::CONFLICT)
        .count();
    assert!(
        winners == 1 && conflicts == 1,
        "one concurrent manual rotation wins and the other is a conflict"
    );
    let winner = replies
        .iter()
        .find(|reply| reply.status == StatusCode::OK)
        .expect("one rotation succeeded");
    assert!(
        text(&winner.body["replaced"], "kid") == old,
        "the winner replaces the key that was named"
    );

    let rotations = es256_rotations(&a).await;
    assert!(
        rotations.len() == 1,
        "exactly one ES256 rotation is audited"
    );
    let current = current_kid(&b).await;
    assert!(current != old, "a new ES256 key signs after the race");
}

async fn issuance_continues_through_rotation(backend: Backend) {
    let Some(a) = start_or_skip(backend).await else {
        return;
    };
    let b = a.replica().await;
    let issuer = issuer_of(&a);
    let (session, _passkey, bearer) = administrator(&a).await;
    let old = current_kid(&a).await;

    let issue_on_both = async {
        let mut minted = Vec::new();
        for _ in 0..3 {
            minted.push(exchange(&a, &session, PLAIN_REQUEST).await);
            minted.push(exchange(&b, &session, PLAIN_REQUEST).await);
        }
        minted
    };
    let (rotated, minted) = tokio::join!(rotate(&a, &bearer, &old), issue_on_both);
    assert!(
        rotated.status == StatusCode::OK,
        "the manual rotation commits while tokens are issued"
    );
    let new = text(&rotated.body["key"], "kid").to_owned();

    let jwks_a = jwks(&a).await;
    let jwks_b = jwks(&b).await;
    assert!(
        kids(&jwks_a).contains(&old) && kids(&jwks_a).contains(&new),
        "replica A publishes both keys after the rotation"
    );
    assert!(
        kids(&jwks_b).contains(&old) && kids(&jwks_b).contains(&new),
        "replica B publishes both keys after the rotation"
    );
    for tokens in &minted {
        for jwks in [&jwks_a, &jwks_b] {
            verify_offline(access_of(tokens), jwks, &issuer, None);
            verify_offline(id_of(tokens), jwks, &issuer, Some(CLI_CLIENT_ID));
        }
    }
}

async fn retirement_follows_the_last_token(backend: Backend) {
    let Some(a) = start_or_skip(backend).await else {
        return;
    };
    let b = a.replica().await;
    let issuer = issuer_of(&a);
    let (session, _passkey, bearer) = administrator(&a).await;
    let old = current_kid(&a).await;
    let minted = exchange(&a, &session, PLAIN_REQUEST).await;
    let access = access_of(&minted).to_owned();

    let rotated = rotate(&a, &bearer, &old).await;
    assert!(
        rotated.status == StatusCode::OK,
        "a manual rotation on A answers 200"
    );

    // Fourteen minutes after retirement the old key is still published and its token still passes.
    a.shift_signing_keys_for_tests(Duration::minutes(14)).await;
    let at_fourteen = jwks(&b).await;
    assert!(
        kids(&at_fourteen).contains(&old),
        "the retired key is still published at 14 minutes"
    );
    verify_offline(&access, &at_fourteen, &issuer, None);
    assert!(
        userinfo(&b, &access).await == StatusCode::OK,
        "the token from the retired key passes UserInfo at 14 minutes"
    );

    // At 16 minutes the key has left JWKS. The token has not expired, so UserInfo refuses it by its kid.
    a.shift_signing_keys_for_tests(Duration::minutes(2)).await;
    let at_sixteen = jwks(&b).await;
    assert!(
        !kids(&at_sixteen).contains(&old),
        "the retired key leaves JWKS 15 minutes after retirement"
    );
    assert!(
        userinfo(&b, &access).await == StatusCode::UNAUTHORIZED,
        "UserInfo refuses the token once its key is no longer published"
    );
}

async fn failed_rotation_keeps_sign_in_working(backend: Backend) {
    let Some(a) = start_or_skip(backend).await else {
        return;
    };
    let b = a.replica().await;
    let (_session, mut passkey, bearer) = administrator(&a).await;
    let old = current_kid(&a).await;
    let published_before = jwks(&a).await;
    let published_before_on_b = jwks(&b).await;

    a.inject_audit_fault(ROTATE_ACTION).await;
    let failed = rotate(&a, &bearer, &old).await;
    assert!(
        failed.status.is_server_error(),
        "a rotation whose audit write fails answers a server error"
    );
    assert!(
        failed.status == StatusCode::INTERNAL_SERVER_ERROR,
        "a rotation whose audit write fails answers exactly 500"
    );
    assert!(
        current_kid(&a).await == old,
        "the old key still signs after the failed rotation"
    );
    assert!(
        !open_es256(&stored_keys(&a).await)
            .sealed_private_key
            .is_empty(),
        "the old key keeps its private bytes after the failed rotation"
    );
    assert!(
        jwks(&a).await == published_before,
        "the JWKS is unchanged after the failed rotation"
    );
    assert!(
        jwks(&b).await == published_before_on_b,
        "replica B publishes the same JWKS after the failed rotation"
    );

    // Sign-in still works, from a client with no cookies, with the same passkey.
    let fresh = signin(&a, &mut passkey).await;
    let tokens = exchange(&a, &fresh, PLAIN_REQUEST).await;
    let published = jwks(&a).await;
    verify_offline(access_of(&tokens), &published, &issuer_of(&a), None);
    verify_offline(
        id_of(&tokens),
        &published,
        &issuer_of(&a),
        Some(CLI_CLIENT_ID),
    );

    // Replica B signs in and issues tokens while the fault is still installed. Its tokens are on the
    // key that still signs, and they verify offline against B's own JWKS.
    let on_b = signin(&b, &mut passkey).await;
    let issued_on_b = exchange(&b, &on_b, PLAIN_REQUEST).await;
    let published_on_b = jwks(&b).await;
    assert!(
        kid_of(access_of(&issued_on_b)) == old,
        "replica B signs with the old key while the rotation keeps failing"
    );
    verify_offline(
        access_of(&issued_on_b),
        &published_on_b,
        &issuer_of(&b),
        None,
    );
    verify_offline(
        id_of(&issued_on_b),
        &published_on_b,
        &issuer_of(&b),
        Some(CLI_CLIENT_ID),
    );

    // Once the fault clears, the next rotation succeeds, and replica B publishes and signs with it.
    a.clear_audit_fault(ROTATE_ACTION).await;
    let rotated = rotate(&a, &bearer, &old).await;
    assert!(
        rotated.status == StatusCode::OK,
        "the next rotation succeeds once the audit write works again"
    );
    assert!(
        text(&rotated.body["key"], "kid") != old,
        "the next rotation names a new key"
    );
    let new = text(&rotated.body["key"], "kid").to_owned();
    let published_after_retry = jwks(&b).await;
    assert!(
        kids(&published_after_retry).contains(&old) && kids(&published_after_retry).contains(&new),
        "replica B publishes the old and the rotated key after the retry"
    );
    let after_retry = exchange(&b, &on_b, PLAIN_REQUEST).await;
    assert!(
        kid_of(access_of(&after_retry)) == new,
        "replica B signs with the rotated key after the retry"
    );
    verify_offline(
        access_of(&after_retry),
        &published_after_retry,
        &issuer_of(&b),
        None,
    );
    verify_offline(
        id_of(&after_retry),
        &published_after_retry,
        &issuer_of(&b),
        Some(CLI_CLIENT_ID),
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
    rotation_on_one_replica_is_seen_by_the_other,
    two_manual_rotations_have_one_winner,
    issuance_continues_through_rotation,
    retirement_follows_the_last_token,
    failed_rotation_keeps_sign_in_working,
);
