//! Account recovery and passkey management over HTTP, on both stores. An administrator issues a reset
//! link out of band; the user registers a replacement passkey on `/reset`, which replaces every
//! credential, session and refresh token. Signed-in users list, add and remove their own passkeys on
//! `/account`. Adding and removing need a sign-in from the last five minutes, checked at the start and
//! again at the finish, and every state-changing request must come from this server's origin.
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use common::*;
use hatid::{CLI_CLIENT_ID, UserId};
use hatid_server::enrollment::{new_enrollment, new_token};
use hatid_server::store::{AuditEvent, NewEnrollment, NewUser, ResetIssue, SecretHash, SessionRow};
use reqwest::StatusCode;
use reqwest::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HeaderMap, LOCATION, ORIGIN,
    REFERRER_POLICY,
};
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

/// The loopback redirect the CLI registers. Any port matches.
const REDIRECT: &str = "http://127.0.0.1:53817/callback";
/// The RFC 7636 appendix B verifier and its S256 challenge.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CLI_SCOPE: &str = "openid profile groups offline_access";
/// The cookie name under a plain-http loopback issuer, which is what these tests run against.
const SESSION_COOKIE: &str = "hatid_session";
/// The recent sign-in window the server enforces for adding and removing passkeys.
const RECENT_SIGN_IN: Duration = Duration::minutes(5);

/// The origin the browser reports for the server, such as `http://localhost:8080`.
fn origin_of(server: &TestServer) -> String {
    server.base.origin().ascii_serialization()
}

/// The ID of the user with this login name.
async fn user_named(server: &TestServer, name: &str) -> UserId {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .list_users(&tenant)
        .await
        .expect("list users")
        .into_iter()
        .find(|user| user.username == name)
        .unwrap_or_else(|| panic!("user {name} exists"))
        .id
}

/// Creates a user with one enrolled passkey, and returns the user's ID and that passkey.
async fn enrolled(server: &TestServer, name: &str) -> (UserId, TestPasskey) {
    let tenant = server.app_state.tenant.id.clone();
    let user = server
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
        .expect("create the user");
    let passkey = enroll_user_passkey(server, user.id.clone()).await;
    (user.id, passkey)
}

/// Stores a reset link for `user`, issued by `admin`, and returns the token.
async fn issue_reset(server: &TestServer, admin: &UserId, user: &UserId) -> String {
    let token = new_token();
    issue_reset_with(server, admin, user, &token, new_enrollment(&token)).await;
    token
}

/// Stores the reset link `token` with the given record, and expects it to be issued.
async fn issue_reset_with(
    server: &TestServer,
    admin: &UserId,
    user: &UserId,
    token: &str,
    record: NewEnrollment,
) {
    let tenant = server.app_state.tenant.id.clone();
    let outcome = server
        .app_state
        .store
        .issue_reset(
            &tenant,
            user,
            record,
            AuditEvent {
                actor: Some(admin.clone()),
                action: "user.reset.issue".to_owned(),
                detail: json!({ "user_id": user.0.to_string() }),
            },
        )
        .await
        .expect("issue the reset link");
    assert_eq!(
        outcome,
        ResetIssue::Issued,
        "the reset link for {token:.4}… is issued"
    );
}

/// A client that sends `raw` as the session cookie and does not follow redirects.
fn browser_with_session(raw: &str) -> reqwest::Client {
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

/// A session for `user` that signed in at `created_at`. It is stored as the server stores a sign-in,
/// so the recent sign-in window can be tested without waiting for a real sign-in to age.
async fn session_signed_in_at(
    server: &TestServer,
    user: &UserId,
    created_at: OffsetDateTime,
) -> reqwest::Client {
    let raw = new_token();
    server
        .app_state
        .store
        .create_session(SessionRow {
            id_hash: SecretHash::of(&raw),
            tenant_id: server.app_state.tenant.id.clone(),
            user_id: user.clone(),
            created_at,
            expires_at: created_at + Duration::days(14),
        })
        .await
        .expect("store the session");
    browser_with_session(&raw)
}

/// Runs `/authorize` and `/token` for the CLI client as the signed-in `browser`.
async fn token_response(server: &TestServer, browser: &reqwest::Client) -> Value {
    let mut target = server.base.join("authorize").expect("authorize path");
    target.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", CLI_SCOPE),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let response = browser.get(target).send().await.expect("send /authorize");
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

/// Exchanges a refresh token. Returns the status and the JSON body.
async fn refresh(server: &TestServer, refresh_token: &str) -> (StatusCode, Value) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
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
    let status = response.status();
    (
        status,
        response.json::<Value>().await.unwrap_or(Value::Null),
    )
}

/// The reset page for `token`, as a browser opens it.
async fn open_reset_page(server: &TestServer, token: &str) -> reqwest::Response {
    let mut target = server.base.join("reset").expect("reset path");
    target.query_pairs_mut().append_pair("token", token);
    plain_client().get(target).send().await.expect("GET /reset")
}

/// Starts a recovery ceremony for `token`. Returns the status and the JSON body.
async fn reset_start(server: &TestServer, token: &str) -> (StatusCode, Value) {
    post_json(
        &plain_client(),
        server,
        "/reset/passkey/start",
        json!({ "token": token }),
    )
    .await
}

/// Runs the whole recovery ceremony for `token` with `passkey`. A refused start ends it there.
async fn reset_with(
    server: &TestServer,
    token: &str,
    passkey: &mut TestPasskey,
) -> (StatusCode, Value) {
    let (status, started) = reset_start(server, token).await;
    if status != StatusCode::OK {
        return (status, started);
    }
    let credential = passkey.register(&server.base, &started["options"]);
    post_json(
        &plain_client(),
        server,
        "/reset/passkey/finish",
        json!({
            "token": token,
            "ceremony_id": started["ceremony_id"],
            "credential": credential,
        }),
    )
    .await
}

/// Starts adding a passkey from the account page of `browser`, as a same-origin request.
async fn add_start(
    server: &TestServer,
    browser: &reqwest::Client,
    origin: Option<&str>,
) -> (StatusCode, Value) {
    let mut request = browser
        .post(server.base.join("account/passkeys/start").expect("path"))
        .json(&json!({ "name": "Work laptop" }));
    if let Some(origin) = origin {
        request = request.header(ORIGIN, origin);
    }
    let response = request.send().await.expect("send the add start");
    let status = response.status();
    (
        status,
        response.json::<Value>().await.unwrap_or(Value::Null),
    )
}

/// Finishes an add ceremony with `credential`, from `browser`, as a same-origin request.
async fn add_finish(
    server: &TestServer,
    browser: &reqwest::Client,
    ceremony_id: &Value,
    credential: Value,
) -> (StatusCode, Value) {
    let response = browser
        .post(server.base.join("account/passkeys/finish").expect("path"))
        .header(ORIGIN, origin_of(server))
        .json(&json!({
            "name": "Work laptop",
            "ceremony_id": ceremony_id,
            "credential": credential,
        }))
        .send()
        .await
        .expect("send the add finish");
    let status = response.status();
    (
        status,
        response.json::<Value>().await.unwrap_or(Value::Null),
    )
}

/// Adds `passkey` from the account page of `browser`: a start, the authenticator's answer, and a
/// finish. A refused start ends it there.
async fn add_passkey(
    server: &TestServer,
    browser: &reqwest::Client,
    passkey: &mut TestPasskey,
) -> (StatusCode, Value) {
    let (status, started) = add_start(server, browser, Some(&origin_of(server))).await;
    if status != StatusCode::OK {
        return (status, started);
    }
    let credential = passkey.register(&server.base, &started["options"]);
    add_finish(server, browser, &started["ceremony_id"], credential).await
}

/// Removes the passkey `id` from the account page of `browser`, with a form post that names
/// `origin` when one is given.
async fn remove_passkey(
    server: &TestServer,
    browser: &reqwest::Client,
    origin: Option<&str>,
    id: Uuid,
) -> reqwest::Response {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("passkey_id", &id.to_string())
        .finish();
    let mut request = browser
        .post(server.base.join("account/passkeys/remove").expect("path"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body);
    if let Some(origin) = origin {
        request = request.header(ORIGIN, origin);
    }
    request.send().await.expect("send the removal")
}

/// The IDs of the user's passkeys, as the store holds them.
async fn passkey_ids(server: &TestServer, user: &UserId) -> Vec<Uuid> {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .passkeys_for_user(&tenant, user)
        .await
        .expect("list the passkeys")
        .into_iter()
        .map(|row| row.id)
        .collect()
}

/// Every audit action the tenant recorded for `action`, with its actor.
async fn audit_actions(server: &TestServer, action: &str) -> Vec<Option<UserId>> {
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .list_audit(&tenant)
        .await
        .expect("list the audit events")
        .into_iter()
        .filter(|row| row.action == action)
        .map(|row| row.actor)
        .collect()
}

/// The `Location` a redirect names, relative to the server.
fn location_of(server: &TestServer, response: &reqwest::Response) -> Url {
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("the response redirects")
        .to_owned();
    server.base.join(&location).expect("Location is a URL")
}

async fn admin_signed_in(server: &TestServer) -> (UserId, reqwest::Client) {
    let (browser, _passkey) = register_admin_with_passkey(server, "alice").await;
    (user_named(server, "alice").await, browser)
}

async fn reset_replaces_every_credential_session_and_refresh_token(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _alice) = admin_signed_in(&server).await;
    let (carol, mut old) = enrolled(&server, "carol").await;
    let carol_browser = signin(&server, &mut old).await;
    let tokens = token_response(&server, &carol_browser).await;
    let old_refresh = tokens["refresh_token"]
        .as_str()
        .expect("offline_access issues a refresh token")
        .to_owned();
    let old_access = tokens["access_token"]
        .as_str()
        .expect("an access token")
        .to_owned();

    let token = issue_reset(&server, &admin, &carol).await;
    let page = open_reset_page(&server, &token).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(
        page.headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "a recovery page that carries a token is never cached"
    );
    assert_eq!(
        page.headers()
            .get(REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
    let html = page.text().await.expect("the page body");
    assert!(html.contains("carol"), "the page names the account");
    assert!(html.contains(&format!("value=\"{token}\"")));
    assert!(html.contains("data-start=\"/reset/passkey/start\""));

    let mut fresh = TestPasskey::resident();
    let (status, finished) = reset_with(&server, &token, &mut fresh).await;
    assert_eq!(status, StatusCode::OK, "the reset completes: {finished}");
    assert!(
        finished["redirect"]
            .as_str()
            .is_some_and(|to| to.starts_with("/signin")),
        "a finished reset sends the user to sign in: {finished}"
    );

    // The superseded passkey can no longer sign in, and the new one can.
    let (_, status, _) = signin_attempt(&server, &mut old, "/", UserHandle::Owner).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the old passkey is refused"
    );
    let _new_browser = signin(&server, &mut fresh).await;

    // The old session is gone: the account page and the authorization endpoint both ask for sign-in.
    let account = carol_browser
        .get(server.base.join("account").expect("path"))
        .send()
        .await
        .expect("GET /account");
    assert_eq!(account.status(), StatusCode::SEE_OTHER);
    assert_eq!(location_of(&server, &account).path(), "/signin");
    let mut authorize = server.base.join("authorize").expect("path");
    authorize.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", CLI_CLIENT_ID),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let authorize = carol_browser
        .get(authorize)
        .send()
        .await
        .expect("GET /authorize");
    assert_eq!(
        location_of(&server, &authorize).path(),
        "/signin",
        "an old session cannot obtain a code"
    );

    // The old refresh token is refused, so the old client cannot renew its access.
    let (status, body) = refresh(&server, &old_refresh).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_grant");

    // A reset moves the user's access generation on, so a bearer minted before it is refused at
    // userinfo. Its signature is still valid offline until it expires, which the keyring's JWKS proves:
    // the server's own check is what ends it, not the signature.
    let claims = verified_access_claims(&server, &old_access).await;
    assert!(
        claims["exp"].as_i64().expect("an expiry") > OffsetDateTime::now_utc().unix_timestamp(),
        "the old access token still verifies offline until it expires"
    );
    let profile = plain_client()
        .get(server.base.join("userinfo").expect("path"))
        .header(AUTHORIZATION, format!("Bearer {old_access}"))
        .send()
        .await
        .expect("GET /userinfo");
    assert_eq!(
        profile.status(),
        StatusCode::UNAUTHORIZED,
        "a bearer minted before the reset is refused at userinfo"
    );

    assert_reset_audit(&server, &admin, &carol, &token).await;
}

/// Verifies an access token's signature against the server's JWKS, offline, and returns its claims. It checks
/// the signature and expiry only; whether the server still honours the token is a separate check.
async fn verified_access_claims(server: &TestServer, access: &str) -> Value {
    let jwks = plain_client()
        .get(server.base.join("/jwks").expect("jwks path"))
        .send()
        .await
        .expect("request the JWKS")
        .json::<Value>()
        .await
        .expect("JWKS JSON");
    let kid = jsonwebtoken::decode_header(access)
        .expect("the access token has a header")
        .kid
        .expect("the access token names its key");
    let key = jwks["keys"]
        .as_array()
        .expect("the JWKS lists keys")
        .iter()
        .find(|key| key["kid"] == kid)
        .expect("the JWKS publishes the key the access token names");
    let decoding = jsonwebtoken::DecodingKey::from_ec_components(
        key["x"].as_str().expect("x coordinate"),
        key["y"].as_str().expect("y coordinate"),
    )
    .expect("a P-256 key");
    let issuer = server.base.as_str().trim_end_matches('/');
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
    validation.set_issuer(&[issuer]);
    validation.validate_aud = false;
    validation.set_required_spec_claims(&["exp"]);
    jsonwebtoken::decode::<Value>(access, &decoding, &validation)
        .expect("the access token verifies against the JWKS")
        .claims
}

/// The reset's audit trail: one issue by the administrator, one completion by the user, and no event that
/// carries the raw token.
async fn assert_reset_audit(server: &TestServer, admin: &UserId, carol: &UserId, token: &str) {
    assert_eq!(
        audit_actions(server, "user.reset.complete").await,
        vec![Some(carol.clone())],
        "one recovery, by carol"
    );
    assert_eq!(
        audit_actions(server, "user.reset.issue").await,
        vec![Some(admin.clone())],
        "the administrator issued it"
    );
    let tenant = server.app_state.tenant.id.clone();
    for row in server
        .app_state
        .store
        .list_audit(&tenant)
        .await
        .expect("audit")
    {
        assert!(
            !row.detail.to_string().contains(token),
            "no audit event carries the raw token"
        );
    }
}

async fn reset_link_is_single_use_expires_and_is_replaced_by_a_reissue(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _alice) = admin_signed_in(&server).await;

    // A used link is refused on the page and at the start.
    let (carol, _carol_passkey) = enrolled(&server, "carol").await;
    let used = issue_reset(&server, &admin, &carol).await;
    let (status, _) = reset_with(&server, &used, &mut TestPasskey::resident()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        open_reset_page(&server, &used).await.status(),
        StatusCode::GONE
    );
    assert_eq!(reset_start(&server, &used).await.0, StatusCode::GONE);

    // An expired link is refused.
    let (dave, _dave_passkey) = enrolled(&server, "dave").await;
    let expired = new_token();
    issue_reset_with(
        &server,
        &admin,
        &dave,
        &expired,
        NewEnrollment {
            token_hash: SecretHash::of(&expired),
            expires_at: OffsetDateTime::now_utc() - Duration::seconds(1),
        },
    )
    .await;
    assert_eq!(
        open_reset_page(&server, &expired).await.status(),
        StatusCode::GONE
    );
    assert_eq!(reset_start(&server, &expired).await.0, StatusCode::GONE);

    // A reissue revokes the earlier link: only the newest one recovers the account.
    let (erin, _erin_passkey) = enrolled(&server, "erin").await;
    let first = issue_reset(&server, &admin, &erin).await;
    let second = issue_reset(&server, &admin, &erin).await;
    assert_eq!(
        reset_start(&server, &first).await.0,
        StatusCode::GONE,
        "superseded link"
    );
    let (status, body) = reset_with(&server, &second, &mut TestPasskey::resident()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn reset_links_and_enrollment_links_do_not_cross(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _alice) = admin_signed_in(&server).await;

    // A reset link for an enrolled user is not an enrollment link.
    let (carol, _carol_passkey) = enrolled(&server, "carol").await;
    let reset = issue_reset(&server, &admin, &carol).await;
    let mut enroll_page = server.base.join("enroll").expect("path");
    enroll_page.query_pairs_mut().append_pair("token", &reset);
    assert_eq!(
        plain_client()
            .get(enroll_page)
            .send()
            .await
            .expect("GET /enroll")
            .status(),
        StatusCode::GONE
    );

    // An enrollment link for an unenrolled user is not a reset link.
    let enrollment = new_token();
    let tenant = server.app_state.tenant.id.clone();
    server
        .app_state
        .store
        .create_user_with_enrollment(
            &tenant,
            UserId(Uuid::new_v4()),
            NewUser {
                username: "frank".to_owned(),
                email: None,
                email_verified: false,
                display_name: None,
            },
            new_enrollment(&enrollment),
            AuditEvent {
                actor: Some(admin.clone()),
                action: "user.create".to_owned(),
                detail: json!({}),
            },
        )
        .await
        .expect("create frank with an enrollment link");
    assert_eq!(
        open_reset_page(&server, &enrollment).await.status(),
        StatusCode::GONE
    );
    assert_eq!(reset_start(&server, &enrollment).await.0, StatusCode::GONE);
}

async fn reset_with_another_users_credential_keeps_the_link(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (admin, _alice) = admin_signed_in(&server).await;
    let (carol, _carol_passkey) = enrolled(&server, "carol").await;
    let (_dave, mut dave_passkey) = enrolled(&server, "dave").await;
    let token = issue_reset(&server, &admin, &carol).await;

    // Dave's authenticator answers the reset: its credential belongs to someone else, so it is refused.
    let (status, body) = reset_with(&server, &token, &mut dave_passkey).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        open_reset_page(&server, &token).await.status(),
        StatusCode::OK
    );

    // The link still recovers carol with a new credential.
    let (status, body) = reset_with(&server, &token, &mut TestPasskey::resident()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn account_page_needs_a_session_and_lists_only_my_passkeys(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (alice, alice_browser) = admin_signed_in(&server).await;
    let (_carol, _carol_passkey) = enrolled(&server, "carol").await;

    let anonymous = plain_client()
        .get(server.base.join("account").expect("path"))
        .send()
        .await
        .expect("GET /account");
    assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
    let sent_to = location_of(&server, &anonymous);
    assert_eq!(
        sent_to.path(),
        "/signin",
        "anonymous visitors are sent to sign in"
    );
    assert_eq!(
        sent_to
            .query_pairs()
            .find(|(k, _)| k == "return_to")
            .map(|(_, v)| v.into_owned())
            .as_deref(),
        Some("/account"),
        "and come back to the account page"
    );

    let page = alice_browser
        .get(server.base.join("account").expect("path"))
        .send()
        .await
        .expect("GET /account");
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(
        page.headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let html = page.text().await.expect("the page body");
    let mine = passkey_ids(&server, &alice).await;
    assert_eq!(mine.len(), 1);
    assert_eq!(
        html.matches("data-passkey=\"").count(),
        mine.len(),
        "the page lists only the signed-in user's passkeys"
    );
    assert!(
        html.contains(&mine[0].to_string()),
        "each row names its passkey"
    );
    assert!(
        !html.contains("\"cred\""),
        "no serialized passkey state is rendered"
    );
    let credential = {
        let tenant = server.app_state.tenant.id.clone();
        server
            .app_state
            .store
            .passkeys_for_user(&tenant, &alice)
            .await
            .expect("list")[0]
            .credential_id
            .clone()
    };
    assert!(
        !html.contains(&credential),
        "credential IDs are not rendered"
    );
}

async fn adding_a_passkey_needs_a_recent_sign_in_at_start(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (carol, mut carol_passkey) = enrolled(&server, "carol").await;

    // No session at all.
    let (status, _) = add_start(&server, &plain_client(), Some(&origin_of(&server))).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "an anonymous add is refused"
    );

    // A session from six minutes ago is older than the five-minute window.
    let stale = session_signed_in_at(
        &server,
        &carol,
        OffsetDateTime::now_utc() - RECENT_SIGN_IN - Duration::minutes(1),
    )
    .await;
    let (status, body) = add_start(&server, &stale, Some(&origin_of(&server))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|text| text.contains("Sign in again")),
        "the refusal tells the user to sign in again: {body}"
    );

    // A sign-in made just now may add a passkey.
    let fresh = signin(&server, &mut carol_passkey).await;
    let (status, started) = add_start(&server, &fresh, Some(&origin_of(&server))).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    assert!(started["options"]["publicKey"]["challenge"].is_string());
}

async fn adding_a_passkey_is_bound_to_its_ceremony_session(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_carol, mut carol_passkey) = enrolled(&server, "carol").await;
    let started_on = signin(&server, &mut carol_passkey).await;
    let other = signin(&server, &mut carol_passkey).await;

    let (status, started) = add_start(&server, &started_on, Some(&origin_of(&server))).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let credential = TestPasskey::resident().register(&server.base, &started["options"]);
    let (status, body) = add_finish(&server, &other, &started["ceremony_id"], credential).await;
    assert_eq!(
        status,
        StatusCode::GONE,
        "a ceremony finished from another session is refused: {body}"
    );

    // The ceremony was spent by that attempt, so the owner starts again and succeeds.
    let (status, body) = add_passkey(&server, &started_on, &mut TestPasskey::resident()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn a_passkey_added_from_the_account_page_signs_in(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (carol, mut carol_passkey) = enrolled(&server, "carol").await;
    let browser = signin(&server, &mut carol_passkey).await;

    let mut second = TestPasskey::resident();
    let (status, body) = add_passkey(&server, &browser, &mut second).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["redirect"]
            .as_str()
            .is_some_and(|to| to.starts_with("/account")),
        "the add returns to the account page: {body}"
    );
    assert_eq!(passkey_ids(&server, &carol).await.len(), 2);
    let _again = signin(&server, &mut second).await;
    let _original = signin(&server, &mut carol_passkey).await;
    assert_eq!(
        audit_actions(&server, "user.passkey.add").await,
        vec![Some(carol)]
    );
}

async fn adding_a_passkey_rechecks_the_recent_sign_in_at_finish(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (carol, _carol_passkey) = enrolled(&server, "carol").await;
    // Signed in four minutes and fifty-eight seconds ago: fresh at the start, stale by the finish.
    let signed_in = OffsetDateTime::now_utc() - RECENT_SIGN_IN + Duration::seconds(2);
    let browser = session_signed_in_at(&server, &carol, signed_in).await;

    let (status, started) = add_start(&server, &browser, Some(&origin_of(&server))).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let credential = TestPasskey::resident().register(&server.base, &started["options"]);
    // Wait for the sign-in to pass the window, by its own timestamp rather than a fixed delay.
    let stale_at = signed_in + RECENT_SIGN_IN + Duration::milliseconds(100);
    let remaining = stale_at - OffsetDateTime::now_utc();
    if remaining.is_positive() {
        tokio::time::sleep(remaining.unsigned_abs()).await;
    }
    let (status, body) = add_finish(&server, &browser, &started["ceremony_id"], credential).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(
        passkey_ids(&server, &carol).await.len(),
        1,
        "nothing was added"
    );
    assert_eq!(
        audit_actions(&server, "user.passkey.add").await,
        Vec::<Option<UserId>>::new()
    );
}

async fn removing_a_passkey_needs_a_recent_sign_in(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (carol, _first) = enrolled(&server, "carol").await;
    let _second = enroll_user_passkey(&server, carol.clone()).await;
    let ids = passkey_ids(&server, &carol).await;
    assert_eq!(ids.len(), 2);

    let stale = session_signed_in_at(
        &server,
        &carol,
        OffsetDateTime::now_utc() - RECENT_SIGN_IN - Duration::minutes(1),
    )
    .await;
    let response = remove_passkey(&server, &stale, Some(&origin_of(&server)), ids[0]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location_of(&server, &response).path(),
        "/signin",
        "a stale sign-in asks again"
    );
    assert_eq!(
        passkey_ids(&server, &carol).await,
        ids,
        "nothing was removed"
    );
    assert_eq!(
        audit_actions(&server, "user.passkey.remove").await,
        Vec::<Option<UserId>>::new()
    );
}

async fn removing_a_passkey_keeps_the_others_and_the_account_working(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (carol, mut first) = enrolled(&server, "carol").await;
    let mut second = TestPasskey::resident();
    let browser = signin(&server, &mut first).await;
    let (status, body) = add_passkey(&server, &browser, &mut second).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let ids = passkey_ids(&server, &carol).await;
    let first_id = ids[0];

    let response = remove_passkey(&server, &browser, Some(&origin_of(&server)), first_id).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location_of(&server, &response).query().unwrap_or_default(),
        "notice=removed"
    );
    assert_eq!(passkey_ids(&server, &carol).await, vec![ids[1]]);
    assert_eq!(
        audit_actions(&server, "user.passkey.remove").await,
        vec![Some(carol.clone())]
    );

    // The removed passkey is refused; the remaining one still signs in.
    let (_, status, _) = signin_attempt(&server, &mut first, "/", UserHandle::Owner).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let _kept = signin(&server, &mut second).await;
    // The browser that removed it keeps its session.
    let page = browser
        .get(server.base.join("account").expect("path"))
        .send()
        .await
        .expect("GET /account");
    assert_eq!(page.status(), StatusCode::OK);
}

async fn the_last_passkey_cannot_be_removed(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (carol, mut only) = enrolled(&server, "carol").await;
    let browser = signin(&server, &mut only).await;
    let ids = passkey_ids(&server, &carol).await;

    let response = remove_passkey(&server, &browser, Some(&origin_of(&server)), ids[0]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location_of(&server, &response).query().unwrap_or_default(),
        "notice=last"
    );
    assert_eq!(
        passkey_ids(&server, &carol).await,
        ids,
        "the only passkey stays"
    );
    assert_eq!(
        audit_actions(&server, "user.passkey.remove").await,
        Vec::<Option<UserId>>::new()
    );
}

async fn a_user_cannot_remove_another_users_passkey(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (_alice, alice_browser) = admin_signed_in(&server).await;
    let (carol, _carol_passkey) = enrolled(&server, "carol").await;
    let carol_ids = passkey_ids(&server, &carol).await;

    let response = remove_passkey(
        &server,
        &alice_browser,
        Some(&origin_of(&server)),
        carol_ids[0],
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location_of(&server, &response).query().unwrap_or_default(),
        "notice=missing"
    );
    assert_eq!(
        passkey_ids(&server, &carol).await,
        carol_ids,
        "carol keeps her passkey"
    );
}

async fn cross_origin_account_writes_are_refused(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (carol, mut first) = enrolled(&server, "carol").await;
    let _second = enroll_user_passkey(&server, carol.clone()).await;
    let browser = signin(&server, &mut first).await;
    let ids = passkey_ids(&server, &carol).await;
    let hostile = "https://evil.example";

    // A JSON add from another origin, and one with no origin at all, are both refused.
    let (status, _) = add_start(&server, &browser, Some(hostile)).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a hostile origin cannot start an add"
    );
    let (status, _) = add_start(&server, &browser, None).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a request with no origin cannot start an add"
    );

    // A removal form from another origin is refused, and the passkey stays.
    let response = remove_passkey(&server, &browser, Some(hostile), ids[0]).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = remove_passkey(&server, &browser, None, ids[0]).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        passkey_ids(&server, &carol).await,
        ids,
        "both passkeys survive"
    );

    // The same request from this server's own origin is accepted.
    let (status, _) = add_start(&server, &browser, Some(&origin_of(&server))).await;
    assert_eq!(status, StatusCode::OK, "the server's own origin may add");
}

/// The account page is the document that posts the removal form, so its own `Referrer-Policy` decides the
/// `Origin` a browser sends with that POST. Under `no-referrer` a browser sends `Origin: null`, which the
/// same-origin check refuses. The account page therefore uses `same-origin`, which keeps the issuer origin on
/// a same-origin POST and still sends no referrer to other sites. The recovery and sign-in pages keep
/// `no-referrer`, and a `null`, missing or hostile origin stays refused.
async fn account_pages_send_same_origin_and_still_refuse_null_origins(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (carol, mut first) = enrolled(&server, "carol").await;
    let _second = enroll_user_passkey(&server, carol.clone()).await;
    let browser = signin(&server, &mut first).await;

    let account = browser
        .get(server.base.join("account").expect("account path"))
        .send()
        .await
        .expect("GET /account");
    assert_eq!(account.status(), StatusCode::OK);
    assert_eq!(
        account
            .headers()
            .get(REFERRER_POLICY)
            .and_then(|value| value.to_str().ok()),
        Some("same-origin"),
        "the account page must send its origin on its own same-origin form POST"
    );

    // The rest of the flow keeps the global policy: sign-in carries no referrer at all.
    let signin_page = plain_client()
        .get(server.base.join("signin").expect("signin path"))
        .send()
        .await
        .expect("GET /signin");
    assert_eq!(
        signin_page
            .headers()
            .get(REFERRER_POLICY)
            .and_then(|value| value.to_str().ok()),
        Some("no-referrer"),
        "pages outside the account page keep no-referrer"
    );

    // A `null` origin, which is what a browser sends under no-referrer, is still refused.
    let ids = passkey_ids(&server, &carol).await;
    let (status, _) = add_start(&server, &browser, Some("null")).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a null origin cannot start an add"
    );
    let response = remove_passkey(&server, &browser, Some("null"), ids[0]).await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "a null origin cannot remove"
    );
    assert_eq!(
        passkey_ids(&server, &carol).await,
        ids,
        "both passkeys survive"
    );

    // The same form from this server's origin removes the passkey.
    let response = remove_passkey(&server, &browser, Some(&origin_of(&server)), ids[0]).await;
    assert!(response.status().is_redirection(), "{}", response.status());
    assert_eq!(passkey_ids(&server, &carol).await.len(), 1);
}

async fn account_success_responses_are_not_cached(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (carol, mut first) = enrolled(&server, "carol").await;
    let browser = signin(&server, &mut first).await;
    let (status, started) = add_start(&server, &browser, Some(&origin_of(&server))).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let credential = TestPasskey::resident().register(&server.base, &started["options"]);
    let finished = browser
        .post(server.base.join("account/passkeys/finish").expect("path"))
        .header(ORIGIN, origin_of(&server))
        .json(&json!({
            "name": "Work laptop",
            "ceremony_id": started["ceremony_id"],
            "credential": credential,
        }))
        .send()
        .await
        .expect("send the add finish");
    assert_eq!(finished.status(), StatusCode::OK);
    assert_eq!(
        finished
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "a successful add is never cached"
    );

    let ids = passkey_ids(&server, &carol).await;
    let removal = remove_passkey(&server, &browser, Some(&origin_of(&server)), ids[1]).await;
    assert_eq!(
        removal
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "a removal's answer is never cached"
    );
}

async fn a_hostile_finish_is_refused_and_the_ceremony_survives(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (carol, mut first) = enrolled(&server, "carol").await;
    let browser = signin(&server, &mut first).await;
    let (status, started) = add_start(&server, &browser, Some(&origin_of(&server))).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let mut second = TestPasskey::resident();
    let credential = second.register(&server.base, &started["options"]);

    let hostile = browser
        .post(server.base.join("account/passkeys/finish").expect("path"))
        .header(ORIGIN, "https://evil.example")
        .json(&json!({
            "name": "Injected",
            "ceremony_id": started["ceremony_id"],
            "credential": credential.clone(),
        }))
        .send()
        .await
        .expect("send the hostile finish");
    assert_eq!(
        hostile.status(),
        StatusCode::FORBIDDEN,
        "a cross-origin finish is refused"
    );
    assert_eq!(
        passkey_ids(&server, &carol).await.len(),
        1,
        "nothing was added"
    );

    // The refusal happens before the ceremony is spent, so this server's own finish still succeeds.
    let (status, body) = add_finish(&server, &browser, &started["ceremony_id"], credential).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(passkey_ids(&server, &carol).await.len(), 2);
    let _signed_in = signin(&server, &mut second).await;
}

async fn a_stale_account_page_offers_sign_in_and_no_changes(backend: Backend) {
    let Some(server) = start_or_skip(backend).await else {
        return;
    };
    let (carol, _passkey) = enrolled(&server, "carol").await;
    let stale = session_signed_in_at(
        &server,
        &carol,
        OffsetDateTime::now_utc() - RECENT_SIGN_IN - Duration::minutes(1),
    )
    .await;
    let response = stale
        .get(server.base.join("account").expect("path"))
        .send()
        .await
        .expect("GET /account");
    assert_eq!(response.status(), StatusCode::OK, "the listing still shows");
    assert_eq!(
        response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let html = response.text().await.expect("the page body");
    assert!(
        html.contains("href=\"/signin?return_to=%2Faccount\""),
        "a stale visitor is offered a sign-in link that returns to the account page"
    );
    assert!(html.contains("Sign in again"), "the reason is stated");
    assert!(
        !html.contains("action=\"/account/passkeys/remove\""),
        "no removal control without a recent sign-in"
    );
    assert!(
        !html.contains("id=\"add-passkey\""),
        "no add form without a recent sign-in"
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
    reset_replaces_every_credential_session_and_refresh_token,
    reset_link_is_single_use_expires_and_is_replaced_by_a_reissue,
    reset_links_and_enrollment_links_do_not_cross,
    reset_with_another_users_credential_keeps_the_link,
    account_page_needs_a_session_and_lists_only_my_passkeys,
    adding_a_passkey_needs_a_recent_sign_in_at_start,
    adding_a_passkey_is_bound_to_its_ceremony_session,
    a_passkey_added_from_the_account_page_signs_in,
    adding_a_passkey_rechecks_the_recent_sign_in_at_finish,
    removing_a_passkey_needs_a_recent_sign_in,
    removing_a_passkey_keeps_the_others_and_the_account_working,
    the_last_passkey_cannot_be_removed,
    a_user_cannot_remove_another_users_passkey,
    cross_origin_account_writes_are_refused,
    account_success_responses_are_not_cached,
    account_pages_send_same_origin_and_still_refuse_null_origins,
    a_hostile_finish_is_refused_and_the_ceremony_survives,
    a_stale_account_page_offers_sign_in_and_no_changes,
);
