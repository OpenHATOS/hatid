//! End-to-end checks for passkey enrollment: an administrator creates a user, the user registers a
//! passkey through the enrollment link in a browser ceremony, and then signs in through the normal
//! OIDC path without any admin rights. Also covers reissue, expiry, replay, and the refusals.
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use common::*;
use hatid::{ADMINS_GROUP, CLI_CLIENT_ID, UserId};
use hatid_server::store::{AuditEvent, NewEnrollment, NewUser, SecretHash};
use reqwest::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, REFERRER_POLICY};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

/// The loopback redirect the CLI registers. Any port matches.
const REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const ADMIN_REQUEST: &str = "openid profile groups hatid:admin";
const PLAIN_REQUEST: &str = "openid profile groups";

/// The issuer as tokens name it: no trailing slash.
fn issuer(server: &TestServer) -> String {
    server.base.as_str().trim_end_matches('/').to_owned()
}

/// An admin API request with an optional bearer header and JSON body. Returns the status and the
/// parsed JSON body.
async fn api(
    server: &TestServer,
    method: Method,
    path: &str,
    authorization: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = plain_client().request(method, server.base.join(path).expect("path"));
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.expect("send the request");
    let status = response.status();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    (status, body)
}

/// Runs `/authorize` and `/token` for the CLI client as the signed-in `session`.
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
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .expect("authorize redirects");
    let redirect = server.base.join(&location).expect("Location is a URL");
    let code = redirect
        .query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .unwrap_or_else(|| panic!("the authorize redirect carries a code, got {location}"));

    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("client_id", CLI_CLIENT_ID),
            ("code_verifier", VERIFIER),
        ])
        .finish();
    let issued = plain_client()
        .post(server.base.join("token").expect("token path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .expect("send /token");
    assert_eq!(
        issued.status(),
        StatusCode::OK,
        "the token request succeeds"
    );
    issued.json::<Value>().await.expect("a token response")
}

fn bearer(tokens: &Value) -> String {
    format!(
        "Bearer {}",
        tokens["access_token"]
            .as_str()
            .expect("the token response carries an access token")
    )
}

/// Creates `username` through the admin API and returns the `CreateUserResponse` body.
async fn create_user(server: &TestServer, auth: &str, username: &str) -> Value {
    let (status, body) = api(
        server,
        Method::POST,
        "/api/v1/users",
        Some(auth),
        Some(json!({ "username": username, "display_name": username })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body
}

/// The enrollment link the server returned, and its token.
fn link_of(body: &Value) -> (Url, String) {
    let link = body["enrollment_url"]
        .as_str()
        .expect("enrollment_url is a link")
        .to_owned();
    let url = Url::parse(&link).expect("the link is a URL");
    let token = url
        .query_pairs()
        .find_map(|(key, value)| (key == "token").then(|| value.into_owned()))
        .expect("the link carries a token");
    (url, token)
}

/// The browser's GET of the enrollment page for `token`.
async fn open_page(server: &TestServer, token: &str) -> reqwest::Response {
    let mut target = server.base.join("enroll").expect("enroll path");
    target.query_pairs_mut().append_pair("token", token);
    plain_client()
        .get(target)
        .send()
        .await
        .expect("GET /enroll")
}

/// The start request of the enrollment ceremony. Returns the status and the JSON body.
async fn start_enrollment(server: &TestServer, body: Value) -> (StatusCode, Value) {
    post_json(&plain_client(), server, "/enroll/passkey/start", body).await
}

/// Runs the whole browser ceremony for `token` with `passkey`. Returns the finish status and body.
/// A link the start refuses (spent, expired or revoked) ends the ceremony there, and that refusal is
/// what is returned.
async fn enroll(
    server: &TestServer,
    token: &str,
    passkey: &mut TestPasskey,
) -> (StatusCode, Value) {
    let (status, started) = start_enrollment(server, json!({ "token": token })).await;
    if status != StatusCode::OK {
        return (status, started);
    }
    let credential = passkey.register(&server.base, &started["options"]);
    post_json(
        &plain_client(),
        server,
        "/enroll/passkey/finish",
        json!({
            "token": token,
            "ceremony_id": started["ceremony_id"],
            "credential": credential,
        }),
    )
    .await
}

async fn admin_session(server: &TestServer) -> (String, reqwest::Client) {
    let (browser, _passkey) = register_admin_with_passkey(server, "alice").await;
    let tokens = token_response(server, &browser, ADMIN_REQUEST).await;
    (bearer(&tokens), browser)
}

async fn creates_a_usable_enrollment_link(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (auth, _browser) = admin_session(&server).await;

    let created = create_user(&server, &auth, "carol").await;
    let (url, token) = link_of(&created);
    assert!(
        url.as_str()
            .starts_with(&format!("{}/enroll?token=", issuer(&server))),
        "the link is on the issuer: {url}"
    );
    assert_eq!(token.len(), 43, "32 random bytes, unpadded base64url");
    assert_eq!(created["user"]["is_admin"], false);
    assert_eq!(created["user"]["username"], "carol");
}

async fn page_names_the_account_and_is_not_cached(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (auth, _browser) = admin_session(&server).await;
    let created = create_user(&server, &auth, "carol").await;
    let (_, token) = link_of(&created);

    let page = open_page(&server, &token).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(
        page.headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "a page that carries a token is never cached"
    );
    assert_eq!(
        page.headers()
            .get(REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    let html = page.text().await.expect("the page body");
    assert!(html.contains("carol"), "the page names the account: {html}");
    assert!(
        html.contains(&format!("value=\"{token}\"")),
        "the token travels in the form"
    );
    assert!(
        html.contains("data-start=\"/enroll/passkey/start\""),
        "the page posts to the enrollment ceremony"
    );
}

async fn unknown_or_missing_tokens_are_gone(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    assert_eq!(
        open_page(&server, "not-a-real-token").await.status(),
        StatusCode::GONE
    );
    let missing = plain_client()
        .get(server.base.join("enroll").expect("path"))
        .send()
        .await
        .expect("GET /enroll");
    assert_eq!(missing.status(), StatusCode::GONE);
}

async fn enrolled_user_signs_in_without_admin_rights(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (auth, _browser) = admin_session(&server).await;
    let created = create_user(&server, &auth, "carol").await;
    let (_, token) = link_of(&created);

    let mut carol = TestPasskey::resident();
    let (status, body) = enroll(&server, &token, &mut carol).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["redirect"], "/signin",
        "enrollment sends the user to sign in"
    );

    // The normal sign-in path works for the new user.
    let session = signin(&server, &mut carol).await;
    let tokens = token_response(&server, &session, PLAIN_REQUEST).await;
    assert!(tokens["access_token"].is_string(), "{tokens}");

    // The new user is not an administrator: an admin-scoped token is not granted, and the admin
    // API refuses it.
    let admin_attempt = token_response(&server, &session, ADMIN_REQUEST).await;
    let scope = admin_attempt["scope"].as_str().unwrap_or_default();
    assert!(!scope.contains("hatid:admin"), "scope was {scope:?}");
    let (status, _) = api(
        &server,
        Method::GET,
        "/api/v1/users",
        Some(&bearer(&tokens)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (members, _) = api(&server, Method::GET, "/api/v1/users", Some(&auth), None).await;
    assert_eq!(members, StatusCode::OK);
    let carol_id: UserId = serde_json::from_value(created["user"]["id"].clone()).expect("id");
    assert!(
        !server
            .app_state
            .store
            .is_member(&server.app_state.tenant.id, ADMINS_GROUP, &carol_id)
            .await
            .expect("membership"),
        "carol is not in hatid-admins"
    );
}

async fn a_link_enrolls_once(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (auth, _browser) = admin_session(&server).await;
    let created = create_user(&server, &auth, "carol").await;
    let (_, token) = link_of(&created);

    let mut first = TestPasskey::resident();
    assert_eq!(enroll(&server, &token, &mut first).await.0, StatusCode::OK);

    assert_eq!(
        open_page(&server, &token).await.status(),
        StatusCode::GONE,
        "a spent link shows no form"
    );
    let (status, _) = start_enrollment(&server, json!({ "token": token })).await;
    assert_eq!(status, StatusCode::GONE, "a spent link starts no ceremony");
    let mut second = TestPasskey::resident();
    let (status, _) = enroll(&server, &token, &mut second).await;
    assert_eq!(status, StatusCode::GONE, "a replayed link stores nothing");
}

async fn expired_link_is_gone(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (auth, _browser) = admin_session(&server).await;
    let admin_id: UserId = serde_json::from_value(
        api(&server, Method::GET, "/api/v1/whoami", Some(&auth), None)
            .await
            .1["user"]["id"]
            .clone(),
    )
    .expect("alice's ID");
    // A link that expired an hour ago, written through the store as the admin API would write it.
    let carol = UserId(Uuid::new_v4());
    let raw = "expired-link-token-for-the-test";
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .create_user_with_enrollment(
            &tenant,
            carol.clone(),
            NewUser {
                username: "carol".to_owned(),
                email: None,
                email_verified: false,
                display_name: None,
            },
            NewEnrollment {
                token_hash: SecretHash::of(raw),
                expires_at: OffsetDateTime::now_utc() - Duration::hours(1),
            },
            AuditEvent {
                actor: Some(admin_id),
                action: "user.create".to_owned(),
                detail: json!({ "user_id": carol.0.to_string(), "username": "carol" }),
            },
        )
        .await
        .expect("create carol with an expired link");

    assert_eq!(open_page(&server, raw).await.status(), StatusCode::GONE);
    let mut passkey = TestPasskey::resident();
    let (status, _) = enroll(&server, raw, &mut passkey).await;
    assert_eq!(status, StatusCode::GONE, "an expired link enrolls nothing");
}

async fn start_takes_the_user_from_the_link(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (auth, _browser) = admin_session(&server).await;
    let created = create_user(&server, &auth, "carol").await;
    let (_, token) = link_of(&created);
    let carol_id = created["user"]["id"]
        .as_str()
        .expect("carol's ID")
        .to_owned();

    // The browser tries to name another user and another username. The server ignores both.
    let (status, started) = start_enrollment(
        &server,
        json!({
            "token": token,
            "username": "mallory",
            "user_id": Uuid::new_v4().to_string(),
            "display_name": "Mallory",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let key = &started["options"]["publicKey"];
    assert_eq!(
        key["user"]["name"], "carol",
        "the account comes from the link"
    );
    assert_ne!(key["user"]["name"], "mallory");

    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.base, &started["options"]);
    let (status, _) = post_json(
        &plain_client(),
        &server,
        "/enroll/passkey/finish",
        json!({
            "token": token,
            "ceremony_id": started["ceremony_id"],
            "credential": credential,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let owner = UserId(Uuid::parse_str(&carol_id).expect("a UUID"));
    assert_eq!(
        server
            .app_state
            .store
            .passkeys_for_user(&server.app_state.tenant.id, &owner)
            .await
            .expect("passkeys")
            .len(),
        1,
        "the passkey belongs to carol"
    );
}

async fn reissue_outstanding_ceremony_is_refused(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (auth, _browser) = admin_session(&server).await;
    let created = create_user(&server, &auth, "carol").await;
    let (_, first) = link_of(&created);
    let carol_id = created["user"]["id"]
        .as_str()
        .expect("carol's ID")
        .to_owned();

    // A ceremony starts under the first link, then the administrator reissues.
    let (status, started) = start_enrollment(&server, json!({ "token": first })).await;
    assert_eq!(status, StatusCode::OK);
    let mut passkey = TestPasskey::resident();
    let credential = passkey.register(&server.base, &started["options"]);

    let (status, reissued) = api(
        &server,
        Method::POST,
        &format!("/api/v1/users/{carol_id}/enrollment"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reissued}");
    let (_, second) = link_of(&reissued);

    // The outstanding ceremony cannot finish with the revoked link.
    let (status, _) = post_json(
        &plain_client(),
        &server,
        "/enroll/passkey/finish",
        json!({
            "token": first,
            "ceremony_id": started["ceremony_id"],
            "credential": credential,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::GONE,
        "the revoked link finishes nothing"
    );
    let owner = UserId(Uuid::parse_str(&carol_id).expect("a UUID"));
    let passkeys = server
        .app_state
        .store
        .passkeys_for_user(&server.app_state.tenant.id, &owner)
        .await
        .expect("passkeys");
    assert_eq!(passkeys.len(), 0, "the revoked link stores no passkey");

    let mut fresh = TestPasskey::resident();
    assert_eq!(enroll(&server, &second, &mut fresh).await.0, StatusCode::OK);
}

async fn non_resident_passkey_is_refused_and_link_kept(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (auth, _browser) = admin_session(&server).await;
    let created = create_user(&server, &auth, "carol").await;
    let (_, token) = link_of(&created);

    let mut security_key = TestPasskey::non_resident();
    let (status, body) = enroll(&server, &token, &mut security_key).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("on the device"),
        "{body}"
    );
    assert_eq!(
        open_page(&server, &token).await.status(),
        StatusCode::OK,
        "the refused attempt keeps the link usable"
    );
    let mut resident = TestPasskey::resident();
    assert_eq!(
        enroll(&server, &token, &mut resident).await.0,
        StatusCode::OK
    );
}

async fn credential_already_registered_keeps_the_link(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (auth, _browser) = admin_session(&server).await;
    let carol = create_user(&server, &auth, "carol").await;
    let (_, carol_link) = link_of(&carol);
    let dave = create_user(&server, &auth, "dave").await;
    let (_, dave_link) = link_of(&dave);

    let mut shared = TestPasskey::resident();
    assert_eq!(
        enroll(&server, &carol_link, &mut shared).await.0,
        StatusCode::OK
    );

    // The same credential is offered for dave. WebAuthn requires a new credential ID, so it is
    // refused with a clear message, and dave's link still works.
    let (status, body) = enroll(&server, &dave_link, &mut shared).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("already registered"),
        "{body}"
    );
    assert_eq!(
        open_page(&server, &dave_link).await.status(),
        StatusCode::OK
    );
    let mut fresh = TestPasskey::resident();
    assert_eq!(
        enroll(&server, &dave_link, &mut fresh).await.0,
        StatusCode::OK
    );
}

async fn concurrent_finishes_enroll_one_passkey(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (auth, _browser) = admin_session(&server).await;
    let created = create_user(&server, &auth, "carol").await;
    let (_, token) = link_of(&created);

    // Two ceremonies start under the same link, and both finish at once.
    let mut first_key = TestPasskey::resident();
    let mut second_key = TestPasskey::resident();
    let (_, first) = start_enrollment(&server, json!({ "token": token })).await;
    let (_, second) = start_enrollment(&server, json!({ "token": token })).await;
    let first_credential = first_key.register(&server.base, &first["options"]);
    let second_credential = second_key.register(&server.base, &second["options"]);

    let client = plain_client();
    let finish_first = post_json(
        &client,
        &server,
        "/enroll/passkey/finish",
        json!({ "token": token, "ceremony_id": first["ceremony_id"], "credential": first_credential }),
    );
    let finish_second = post_json(
        &client,
        &server,
        "/enroll/passkey/finish",
        json!({ "token": token, "ceremony_id": second["ceremony_id"], "credential": second_credential }),
    );
    let ((status_a, _), (status_b, _)) = tokio::join!(finish_first, finish_second);
    let mut statuses = [status_a, status_b];
    statuses.sort_by_key(StatusCode::as_u16);
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::GONE],
        "exactly one finish enrolls"
    );
}

async fn reissue_admin_api_contract(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (auth, _browser) = admin_session(&server).await;
    let created = create_user(&server, &auth, "carol").await;
    let (_, original) = link_of(&created);
    let carol_id = created["user"]["id"]
        .as_str()
        .expect("carol's ID")
        .to_owned();
    let path = format!("/api/v1/users/{carol_id}/enrollment");

    let (status, body) = api(&server, Method::POST, &path, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    // The reissue response carries a live link, so it must never be cached.
    let response = plain_client()
        .post(server.base.join(&path).expect("admin path"))
        .header(AUTHORIZATION, &auth)
        .send()
        .await
        .expect("send the reissue");
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(
        response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store"),
        "a reissue response is never cached"
    );
    let reissued: Value = response.json().await.expect("a reissue body");
    let (_, fresh) = link_of(&reissued);
    assert_ne!(fresh, original, "a reissue issues a new token");
    assert_eq!(
        open_page(&server, &original).await.status(),
        StatusCode::GONE,
        "the earlier link is invalid"
    );
    assert_eq!(open_page(&server, &fresh).await.status(), StatusCode::OK);

    let (status, body) = api(
        &server,
        Method::POST,
        "/api/v1/users/not-a-uuid/enrollment",
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let unknown = format!("/api/v1/users/{}/enrollment", Uuid::new_v4());
    let (status, body) = api(&server, Method::POST, &unknown, Some(&auth), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    let mut carol = TestPasskey::resident();
    assert_eq!(enroll(&server, &fresh, &mut carol).await.0, StatusCode::OK);
    let (status, body) = api(&server, Method::POST, &path, Some(&auth), None).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "an enrolled user gets no new link: {body}"
    );
}

async fn reissue_requires_an_administrator(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (auth, _browser) = admin_session(&server).await;
    let created = create_user(&server, &auth, "carol").await;
    let (_, token) = link_of(&created);
    let carol_id = created["user"]["id"]
        .as_str()
        .expect("carol's ID")
        .to_owned();
    let mut carol = TestPasskey::resident();
    assert_eq!(enroll(&server, &token, &mut carol).await.0, StatusCode::OK);

    // Carol is signed in but is not an administrator.
    let session = signin(&server, &mut carol).await;
    let tokens = token_response(&server, &session, PLAIN_REQUEST).await;
    let (status, body) = api(
        &server,
        Method::POST,
        &format!("/api/v1/users/{carol_id}/enrollment"),
        Some(&bearer(&tokens)),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

async fn the_raw_token_is_in_no_ceremony_or_audit_row(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let tenant = server.app_state.tenant.id.clone();
    let (auth, _browser) = admin_session(&server).await;
    let created = create_user(&server, &auth, "carol").await;
    let (_, first) = link_of(&created);
    let carol_id = created["user"]["id"]
        .as_str()
        .expect("carol's ID")
        .to_owned();

    let (status, reissued) = api(
        &server,
        Method::POST,
        &format!("/api/v1/users/{carol_id}/enrollment"),
        Some(&auth),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reissued}");
    let (_, second) = link_of(&reissued);

    // The ceremony keeps only the token's hash. Taking it here ends this ceremony, and the finish
    // below starts a new one.
    let (status, started) = start_enrollment(&server, json!({ "token": second })).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let ceremony_id: Uuid =
        serde_json::from_value(started["ceremony_id"].clone()).expect("a ceremony ID");
    let stored = server
        .app_state
        .store
        .take_ceremony(&tenant, ceremony_id, "enroll")
        .await
        .expect("read the ceremony")
        .expect("the started ceremony is stored");
    assert!(
        !stored.state_json.contains(&second),
        "the stored ceremony holds no raw token"
    );
    assert!(
        stored.state_json.contains(SecretHash::of(&second).as_str()),
        "the stored ceremony holds the token's hash"
    );

    let mut carol = TestPasskey::resident();
    let (status, body) = enroll(&server, &second, &mut carol).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // No audit row carries either token in any field: the create, the reissue and the completion.
    let rows = server
        .app_state
        .store
        .list_audit(&tenant)
        .await
        .expect("audit rows");
    let actions: Vec<&str> = rows.iter().map(|row| row.action.as_str()).collect();
    for expected in [
        "user.create",
        "user.enrollment.reissue",
        "user.enrollment.complete",
    ] {
        assert!(
            actions.contains(&expected),
            "{expected} is audited: {actions:?}"
        );
    }
    for row in &rows {
        let text = format!("{row:?}");
        assert!(
            !text.contains(&first) && !text.contains(&second),
            "the audit row {} holds a raw enrollment token",
            row.action
        );
    }
}

async fn finish_response_is_not_cached(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (auth, _browser) = admin_session(&server).await;
    let created = create_user(&server, &auth, "carol").await;
    let (_, token) = link_of(&created);

    let mut carol = TestPasskey::resident();
    let (status, started) = start_enrollment(&server, json!({ "token": token })).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let credential = carol.register(&server.base, &started["options"]);
    let response = plain_client()
        .post(
            server
                .base
                .join("enroll/passkey/finish")
                .expect("finish path"),
        )
        .json(&json!({
            "token": token,
            "ceremony_id": started["ceremony_id"],
            "credential": credential,
        }))
        .send()
        .await
        .expect("send the finish");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store"),
        "the finish response is never cached"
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
    creates_a_usable_enrollment_link,
    page_names_the_account_and_is_not_cached,
    unknown_or_missing_tokens_are_gone,
    enrolled_user_signs_in_without_admin_rights,
    a_link_enrolls_once,
    expired_link_is_gone,
    start_takes_the_user_from_the_link,
    reissue_outstanding_ceremony_is_refused,
    non_resident_passkey_is_refused_and_link_kept,
    credential_already_registered_keeps_the_link,
    concurrent_finishes_enroll_one_passkey,
    reissue_admin_api_contract,
    reissue_requires_an_administrator,
    the_raw_token_is_in_no_ceremony_or_audit_row,
    finish_response_is_not_cached,
);
