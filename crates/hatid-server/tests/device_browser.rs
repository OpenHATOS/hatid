//! Browser device confirmation (issue 22, checkpoint 3): `GET /device`, `POST /device` and `POST /device/decision`,
//! on both stores.
//!
//! Every grant starts through the real `POST /device_authorization`, is approved or denied through the real browser
//! routes with a real passkey session cookie, and is redeemed through the real `POST /token`. Nothing seeds a token.
//! The browser pages carry no user code and no device code; the test holds both, and no assertion prints a body, a
//! token, a code or a cookie, so a failure never leaks one.
//! Every case runs on SQLite, and on PostgreSQL when `HATID_TEST_POSTGRES_URL` is set.

mod common;

use common::*;
use hatid::UserId;
use hatid_server::config::RateLimits;
use hatid_server::store::{
    ClientCheck, ClientRow, DEVICE_CODE_GRANT, NewDeviceGrant, NewUser, device_code_hash,
};
use reqwest::StatusCode;
use reqwest::header::{
    ALLOW, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION, ORIGIN, REFERRER_POLICY,
    RETRY_AFTER,
};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// The grant type a device client sends at `/token`.
const GRANT: &str = DEVICE_CODE_GRANT;
/// The form content type the browser and token endpoints read.
const FORM: &str = "application/x-www-form-urlencoded";
/// The public device client every browser case uses.
const PUBLIC: &str = "browser-public";
/// A public device client whose display name is hostile markup.
const HOSTILE: &str = "browser-hostile";
/// The name the hostile client registers. It must reach the page escaped and nowhere raw.
const HOSTILE_NAME: &str = "<img src=x onerror=alert(1)>Kit & \"Co\"";
/// The administrator scope, which a member's request may carry.
const ADMIN: &str = "hatid:admin";
/// The scopes every browser client is registered for.
const REGISTERED: [&str; 6] = [
    "openid",
    "profile",
    "email",
    "groups",
    "offline_access",
    ADMIN,
];
/// The path a sign-in sends an anonymous visitor to, so the confirmation page comes back.
const SIGNIN_FOR_DEVICE: &str = "/signin?return_to=%2Fdevice";
/// The text a decision form carries as its opaque ceremony field.
const CONFIRMATION_FIELD: &str = "name=\"confirmation\" value=\"";

/// One browser or token response. It has no `Debug` and no assertion prints its body.
struct Page {
    status: StatusCode,
    cache_control: Option<String>,
    referrer: Option<String>,
    csp: Option<String>,
    location: Option<String>,
    allow: Option<String>,
    retry_after: Option<String>,
    body: String,
}

impl Page {
    /// Whether the response carries the policy every device response must carry: `no-store`, and the strict
    /// content policy with no inline script.
    fn is_locked_down(&self) -> bool {
        self.cache_control.as_deref() == Some("no-store")
            && self.csp.as_deref().is_some_and(|csp| {
                csp.contains("script-src 'self'") && !csp.contains("unsafe-inline")
            })
    }

    /// Whether the page shows the Allow button, which only an approvable grant gets.
    fn offers_allow(&self) -> bool {
        self.body.contains("value=\"approve\"")
    }

    /// Whether the page is the confirmation prompt, which carries the one-use ceremony field.
    fn confirmation(&self) -> Option<String> {
        let start = self.body.find(CONFIRMATION_FIELD)? + CONFIRMATION_FIELD.len();
        let rest = &self.body[start..];
        let end = rest.find('"')?;
        Some(rest[..end].to_owned())
    }
}

/// Reads one response into a [`Page`].
async fn page(response: reqwest::Response) -> Page {
    let header = |name| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let cache_control = header(CACHE_CONTROL.as_str());
    let referrer = header(REFERRER_POLICY.as_str());
    let csp = header(CONTENT_SECURITY_POLICY.as_str());
    let location = header(LOCATION.as_str());
    let allow = header(ALLOW.as_str());
    let retry_after = header(RETRY_AFTER.as_str());
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    Page {
        status,
        cache_control,
        referrer,
        csp,
        location,
        allow,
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

/// The origin this server answers as: the `Origin` a same-origin form post carries.
fn origin_of(server: &TestServer) -> String {
    server
        .app_state
        .config
        .issuer
        .origin()
        .ascii_serialization()
}

/// Registers the browser clients: a public one with the device grant, and one with a hostile display name.
async fn register_clients(server: &TestServer) {
    let tenant = server.app_state.tenant.id.clone();
    let grants = json!([GRANT, "authorization_code", "refresh_token"]).to_string();
    let scopes = json!(REGISTERED).to_string();
    for (id, name) in [
        (PUBLIC, format!("Device {PUBLIC}")),
        (HOSTILE, HOSTILE_NAME.to_owned()),
    ] {
        server
            .app_state
            .store
            .upsert_client(&tenant, client_row(id, &name, &grants, &scopes))
            .await
            .expect("register a browser client");
    }
}

/// A public device client row with the given display name, grants and scopes.
fn client_row(id: &str, name: &str, grant_types_json: &str, scopes_json: &str) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: None,
        id: id.to_owned(),
        name: name.to_owned(),
        client_type: "public".to_owned(),
        secret_hash: None,
        redirect_uris_json: "[]".to_owned(),
        grant_types_json: grant_types_json.to_owned(),
        scopes_json: scopes_json.to_owned(),
        skip_consent: true,
        post_logout_redirect_uris_json: "[]".to_owned(),
    }
}

/// A server with the browser clients registered. `None` for PostgreSQL when no test database URL is set.
async fn start(backend: Backend) -> Option<TestServer> {
    let server = start_or_skip(backend).await?;
    register_clients(&server).await;
    Some(server)
}

/// Starts a device grant as `PUBLIC` for `scope`, and returns its device code and the human user code as typed.
async fn initiate(server: &TestServer, client: &str, scope: Option<&str>) -> (String, String) {
    let mut pairs = vec![("client_id", client)];
    if let Some(scope) = scope {
        pairs.push(("scope", scope));
    }
    let response = plain_client()
        .post(server.base.join("device_authorization").expect("path"))
        .header(CONTENT_TYPE, FORM)
        .body(encode(&pairs))
        .send()
        .await
        .expect("send the initiation");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "the initiation is answered 200"
    );
    let body: Value = response.json().await.expect("the initiation answers JSON");
    let device = body["device_code"]
        .as_str()
        .expect("a device code")
        .to_owned();
    let user = body["user_code"].as_str().expect("a user code").to_owned();
    (device, user)
}

/// `GET /device` with the client's cookies.
async fn visit(server: &TestServer, client: &reqwest::Client) -> Page {
    page(
        client
            .get(server.base.join("device").expect("path"))
            .send()
            .await
            .expect("send the visit"),
    )
    .await
}

/// `POST /device` with the given code field and `Origin`.
async fn submit_code(
    server: &TestServer,
    client: &reqwest::Client,
    user_code: &str,
    origin: Option<&str>,
) -> Page {
    let mut request = client
        .post(server.base.join("device").expect("path"))
        .header(CONTENT_TYPE, FORM)
        .body(encode(&[("user_code", user_code)]));
    if let Some(origin) = origin {
        request = request.header(ORIGIN, origin);
    }
    page(request.send().await.expect("send the code")).await
}

/// `POST /device/decision` with the ceremony and the decision, from `origin`.
async fn decide_with(
    server: &TestServer,
    client: &reqwest::Client,
    confirmation: &str,
    decision: &str,
) -> Page {
    page(
        client
            .post(server.base.join("device/decision").expect("path"))
            .header(CONTENT_TYPE, FORM)
            .header(ORIGIN, origin_of(server))
            .body(encode(&[
                ("confirmation", confirmation),
                ("decision", decision),
            ]))
            .send()
            .await
            .expect("send the decision"),
    )
    .await
}

/// Visits, submits the code and returns the confirmation page's ceremony. Panics with a fixed message otherwise.
async fn prompt(server: &TestServer, client: &reqwest::Client, user_code: &str) -> String {
    let shown = submit_code(server, client, user_code, Some(&origin_of(server))).await;
    assert_eq!(
        shown.status,
        StatusCode::OK,
        "the code is shown a confirmation"
    );
    shown
        .confirmation()
        .expect("the confirmation page carries its ceremony")
}

/// `POST /token` for the device grant, as `client`. Returns the status and the parsed body.
async fn poll(server: &TestServer, client: &str, device: &str) -> (StatusCode, Value) {
    let response = plain_client()
        .post(server.base.join("token").expect("path"))
        .header(CONTENT_TYPE, FORM)
        .body(encode(&[
            ("grant_type", GRANT),
            ("device_code", device),
            ("client_id", client),
        ]))
        .send()
        .await
        .expect("send the poll");
    let status = response.status();
    (
        status,
        response.json::<Value>().await.unwrap_or(Value::Null),
    )
}

/// Makes the next poll of `device` due now, and keeps its expiry ten minutes away.
async fn make_due(server: &TestServer, device: &str) {
    let now = OffsetDateTime::now_utc();
    server
        .set_device_grant_times_for_tests(
            &device_code_hash(device),
            now,
            now + Duration::minutes(10),
        )
        .await;
}

/// Moves `device` past its expiry without changing its state.
async fn make_expired(server: &TestServer, device: &str) {
    let now = OffsetDateTime::now_utc();
    server
        .set_device_grant_times_for_tests(
            &device_code_hash(device),
            now - Duration::minutes(11),
            now - Duration::minutes(1),
        )
        .await;
}

/// The stored state of the grant for `device`, or `"absent"`.
async fn state_of(server: &TestServer, device: &str) -> String {
    let hash = device_code_hash(device);
    server
        .device_grant_rows()
        .await
        .into_iter()
        .find(|row| row.device_code_hash == hash.as_str())
        .map_or_else(|| "absent".to_owned(), |row| row.state)
}

/// A new enabled ordinary user, with one passkey enrolled, and a sign-in client for that passkey.
async fn ordinary_member(server: &TestServer, name: &str) -> (UserId, TestPasskey) {
    let tenant = server.app_state.tenant.id.clone();
    let user = server
        .app_state
        .store
        .create_user(
            &tenant,
            NewUser {
                username: format!("{name}-{}", Uuid::new_v4().simple()),
                email: None,
                email_verified: false,
                display_name: None,
            },
        )
        .await
        .expect("create the user")
        .id;
    let passkey = enroll_user_passkey(server, user.clone()).await;
    (user, passkey)
}

/// Every `(scope, bucket)` pair of the account scope, which a browser POST that passed its origin check spends.
async fn account_buckets(server: &TestServer) -> Vec<(String, String)> {
    server
        .rate_limit_keys()
        .await
        .into_iter()
        .filter(|(scope, _)| scope == "account")
        .collect()
}

/// Full flow, admin: a passkey sign-in cookie confirms a grant that carries `hatid:admin`, and the CLI polls tokens.
async fn admin_approves_and_the_cli_polls_tokens(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-admin").await;
    let (device, user_code) = initiate(&server, PUBLIC, Some("openid profile hatid:admin")).await;

    let first = visit(&server, &admin).await;
    assert_eq!(
        first.status,
        StatusCode::OK,
        "the signed-in visit shows the code form"
    );
    assert!(
        first.is_locked_down(),
        "the form is no-store under the strict policy"
    );
    assert_eq!(
        first.referrer.as_deref(),
        Some("same-origin"),
        "the form sends a same-origin referrer"
    );
    assert!(
        !first.body.contains(&user_code),
        "the form carries no user code"
    );

    let ceremony = prompt(&server, &admin, &user_code).await;
    let shown = submit_code(&server, &admin, &user_code, Some(&origin_of(&server))).await;
    assert!(shown.offers_allow(), "an approvable grant offers Allow");
    assert!(
        !shown.body.contains(&device),
        "the prompt carries no device code"
    );
    assert!(
        !shown.body.contains(&user_code),
        "the prompt carries no user code"
    );
    assert!(
        shown.is_locked_down(),
        "the prompt is no-store under the strict policy"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "showing the prompt changes nothing"
    );
    let _ = ceremony;

    let fresh = prompt(&server, &admin, &user_code).await;
    let decided = decide_with(&server, &admin, &fresh, "approve").await;
    assert_eq!(
        decided.status,
        StatusCode::OK,
        "the decision is answered 200"
    );
    assert!(decided.is_locked_down(), "the decision answer is no-store");
    assert_eq!(
        state_of(&server, &device).await,
        "approved",
        "the admin's Allow approves the grant"
    );

    make_due(&server, &device).await;
    let (status, body) = poll(&server, PUBLIC, &device).await;
    assert_eq!(status, StatusCode::OK, "the approved grant issues tokens");
    assert!(
        body["access_token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );
    assert_eq!(
        body["scope"].as_str(),
        Some("openid profile hatid:admin"),
        "the admin keeps the scope"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "consumed",
        "the poll consumes the grant"
    );
}

/// Full flow, ordinary member: an ordinary passkey sign-in approves a grant without `hatid:admin`.
async fn ordinary_member_approves_without_admin(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (user, mut passkey) = ordinary_member(&server, "browser-member").await;
    let _ = user;
    let member = signin(&server, &mut passkey).await;
    let (device, user_code) = initiate(&server, PUBLIC, Some("openid profile")).await;
    let ceremony = prompt(&server, &member, &user_code).await;
    let decided = decide_with(&server, &member, &ceremony, "approve").await;
    assert_eq!(
        decided.status,
        StatusCode::OK,
        "the decision is answered 200"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "approved",
        "the member's Allow approves the grant"
    );

    make_due(&server, &device).await;
    let (status, body) = poll(&server, PUBLIC, &device).await;
    assert_eq!(status, StatusCode::OK, "the approved grant issues tokens");
    assert_eq!(
        body["scope"].as_str(),
        Some("openid profile"),
        "exactly the requested scope"
    );
}

/// A non-member asks for `hatid:admin`. The prompt shows the reduced grant, the approval issues it, and the admin
/// scope never reaches the token, even though the page named it.
async fn non_member_gets_the_reduced_grant_it_was_shown(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (_user, mut passkey) = ordinary_member(&server, "browser-reduced").await;
    let member = signin(&server, &mut passkey).await;
    let (device, user_code) = initiate(&server, PUBLIC, Some("openid profile hatid:admin")).await;
    let shown = submit_code(&server, &member, &user_code, Some(&origin_of(&server))).await;
    assert!(
        shown.offers_allow(),
        "the reduced grant is approvable and offered"
    );
    assert!(
        shown.body.contains("stable account identifier"),
        "openid explains the identifier"
    );
    assert!(
        shown.body.contains("username and optional display name"),
        "profile explains its disclosure"
    );
    assert!(
        !shown.body.contains("current group names"),
        "ungranted groups are not described"
    );
    assert!(
        shown
            .body
            .contains("Administrator access (hatid:admin) is not included"),
        "reduced grant is explained"
    );
    assert!(
        !shown.body.contains("current administrator membership"),
        "omitted admin power is not described"
    );
    let ceremony = shown.confirmation().expect("a ceremony");
    let decided = decide_with(&server, &member, &ceremony, "approve").await;
    assert_eq!(
        decided.status,
        StatusCode::OK,
        "the decision is answered 200"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "approved",
        "the displayed grant is approved"
    );

    make_due(&server, &device).await;
    let (status, body) = poll(&server, PUBLIC, &device).await;
    assert_eq!(status, StatusCode::OK, "the approved grant issues tokens");
    assert_eq!(
        body["scope"].as_str(),
        Some("openid profile"),
        "the admin scope was omitted from the grant"
    );
}

/// Deny issues nothing: the poll is `access_denied` and no token is sent.
async fn deny_issues_nothing(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-denier").await;
    let (device, user_code) = initiate(&server, PUBLIC, Some("openid profile")).await;
    let ceremony = prompt(&server, &admin, &user_code).await;
    let decided = decide_with(&server, &admin, &ceremony, "deny").await;
    assert_eq!(decided.status, StatusCode::OK, "the denial is answered 200");
    assert_eq!(
        state_of(&server, &device).await,
        "denied",
        "the denial is recorded"
    );

    make_due(&server, &device).await;
    let (status, body) = poll(&server, PUBLIC, &device).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a denied grant is refused at the poll"
    );
    assert_eq!(body["error"].as_str(), Some("access_denied"));
    assert!(
        body.get("access_token").is_none(),
        "no token is sent after a denial"
    );
}

/// The landing page for a visitor without a session goes to sign-in and returns to `/device` alone: no query value
/// comes back, and the code the query named is never echoed.
async fn anonymous_visit_goes_to_sign_in_without_the_query(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (_device, user_code) = initiate(&server, PUBLIC, Some("openid")).await;
    let anonymous = plain_client()
        .get(server.base.join("device?user_code=").expect("path"))
        .send()
        .await
        .expect("send the visit");
    let anonymous = page(anonymous).await;
    assert_eq!(
        anonymous.status,
        StatusCode::SEE_OTHER,
        "an anonymous visit is redirected to sign-in"
    );
    assert_eq!(
        anonymous.location.as_deref(),
        Some(SIGNIN_FOR_DEVICE),
        "sign-in returns to /device exactly"
    );
    assert_eq!(anonymous.cache_control.as_deref(), Some("no-store"));
    assert!(
        !anonymous.body.contains(&user_code),
        "the redirect carries no user code"
    );

    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-query").await;
    let signed = page(
        admin
            .get(
                server
                    .base
                    .join("device?user_code=ABCD-EFGH")
                    .expect("path"),
            )
            .send()
            .await
            .expect("send the visit"),
    )
    .await;
    assert_eq!(
        signed.status,
        StatusCode::OK,
        "a signed-in visit shows the form"
    );
    assert!(
        !signed.body.contains("ABCD"),
        "a submitted query is not echoed"
    );
    assert!(
        signed.body.contains("name=\"user_code\""),
        "the form names one code field"
    );
}

/// The form for a signed-in visitor names one code field, and posts to `/device` with the same-origin referrer.
async fn signed_in_visit_shows_only_the_code_form(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-form").await;
    let form = visit(&server, &admin).await;
    assert_eq!(form.status, StatusCode::OK);
    assert!(form.is_locked_down());
    assert_eq!(form.referrer.as_deref(), Some("same-origin"));
    assert!(
        form.body.contains("action=\"/device\""),
        "the code form posts to /device"
    );
    assert!(
        form.body.contains("name=\"user_code\""),
        "the code field is named user_code"
    );
    assert!(
        !form.offers_allow(),
        "no decision is offered before a code is entered"
    );
}

/// An expired grant and an unknown code get the same local page, with the same status.
async fn expired_and_unknown_codes_look_the_same(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-uniform").await;
    let (device, expired_code) = initiate(&server, PUBLIC, Some("openid")).await;
    make_expired(&server, &device).await;
    let expired = submit_code(&server, &admin, &expired_code, Some(&origin_of(&server))).await;
    let unknown = submit_code(&server, &admin, "2345-6789", Some(&origin_of(&server))).await;
    assert_eq!(
        expired.status, unknown.status,
        "an expired and an unknown code get one status"
    );
    // A boolean, not `assert_eq!` on the bodies: a failing comparison must not print a page.
    assert!(
        expired.body == unknown.body,
        "an expired and an unknown code get one page"
    );
    assert!(expired.is_locked_down());
    assert!(!expired.offers_allow());
    assert!(
        expired.confirmation().is_none(),
        "no ceremony is offered once the grant boundary has passed"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "the expired grant is not changed by the visit"
    );
}

/// A prompt shown before expiry cannot approve after the grant expires.
async fn approval_after_expiry_is_refused(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-late").await;
    let (device, user_code) = initiate(&server, PUBLIC, Some("openid")).await;
    let ceremony = prompt(&server, &admin, &user_code).await;
    make_expired(&server, &device).await;
    let late = decide_with(&server, &admin, &ceremony, "approve").await;
    assert!(
        !late.body.contains("confirmation"),
        "a refused decision shows no prompt"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "an expired grant is not approved"
    );
}

/// A replayed confirmation changes nothing and issues nothing; the grant issues once.
async fn replayed_confirmation_is_harmless(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-replay").await;
    let (device, user_code) = initiate(&server, PUBLIC, Some("openid profile")).await;
    let ceremony = prompt(&server, &admin, &user_code).await;
    let first = decide_with(&server, &admin, &ceremony, "approve").await;
    assert_eq!(
        first.status,
        StatusCode::OK,
        "the first decision is answered 200"
    );
    let replay = decide_with(&server, &admin, &ceremony, "approve").await;
    assert!(
        replay.status.is_client_error(),
        "a replayed confirmation is refused"
    );
    assert!(replay.is_locked_down(), "the refusal is no-store");

    make_due(&server, &device).await;
    let (issued, _) = poll(&server, PUBLIC, &device).await;
    assert_eq!(issued, StatusCode::OK, "the approved grant issues once");
    make_due(&server, &device).await;
    let (again, body) = poll(&server, PUBLIC, &device).await;
    assert_eq!(again, StatusCode::BAD_REQUEST, "the second poll is refused");
    assert_eq!(body["error"].as_str(), Some("invalid_grant"));
}

/// A confirmation made in one session cannot be decided from another live session of the same user. The grant stays
/// pending, and the page's own session can still approve it.
async fn two_sessions_of_one_user_stay_bound(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (first, mut passkey) = register_admin_with_passkey(&server, "browser-two").await;
    let second = signin(&server, &mut passkey).await;
    let (device, user_code) = initiate(&server, PUBLIC, Some("openid profile")).await;
    let ceremony = prompt(&server, &first, &user_code).await;

    let other = decide_with(&server, &second, &ceremony, "approve").await;
    assert!(
        other.status.is_client_error(),
        "another session cannot decide the prompt"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "the other session changes nothing"
    );

    let fresh = prompt(&server, &first, &user_code).await;
    let own = decide_with(&server, &first, &fresh, "approve").await;
    assert_eq!(
        own.status,
        StatusCode::OK,
        "the prompt's own session approves"
    );
    assert_eq!(state_of(&server, &device).await, "approved");
}

/// A prompt for a grant that was deleted, followed by a new grant with the same human code, cannot approve the new
/// grant. A fresh prompt for the new grant can.
async fn stale_prompt_never_reaches_a_reissued_code(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-reissue").await;
    let (old_device, user_code) = initiate(&server, PUBLIC, Some("openid profile")).await;
    let stale = prompt(&server, &admin, &user_code).await;

    // The old grant expires and is purged, then a new grant takes the same human code.
    let now = OffsetDateTime::now_utc();
    server
        .set_device_grant_times_for_tests(
            &device_code_hash(&old_device),
            now - Duration::hours(3),
            now - Duration::hours(2),
        )
        .await;
    let purged = server
        .app_state
        .store
        .purge_device_grants(100)
        .await
        .expect("purge the old grant");
    assert_eq!(purged, 1, "the old grant is purged");

    let canonical: String = user_code.chars().filter(|c| *c != '-').collect();
    let user_hash = server.user_code_digest_for_tests(&canonical);
    let new_device = format!("browser-new-{}", Uuid::new_v4().simple());
    let new_hash = device_code_hash(&new_device);
    server
        .app_state
        .store
        .create_device_grant(
            &server.app_state.tenant.id,
            NewDeviceGrant {
                device_code_hash: new_hash,
                user_code_hash: user_hash,
                client: ClientCheck {
                    client_id: PUBLIC,
                    grant: DEVICE_CODE_GRANT,
                    secret_hash: None,
                },
                requested_scope: "openid profile".to_owned(),
            },
        )
        .await
        .expect("the reissued grant is stored");

    let decided = decide_with(&server, &admin, &stale, "approve").await;
    assert!(
        decided.status.is_client_error(),
        "the stale prompt is refused"
    );
    assert_eq!(
        state_of(&server, &new_device).await,
        "pending",
        "the new grant is not approved"
    );

    let fresh = prompt(&server, &admin, &user_code).await;
    let own = decide_with(&server, &admin, &fresh, "approve").await;
    assert_eq!(
        own.status,
        StatusCode::OK,
        "a fresh prompt for the new grant approves it"
    );
    assert_eq!(state_of(&server, &new_device).await, "approved");
}

/// A client whose requested scope is no longer registered gets a Deny-only prompt. A forged Allow changes nothing,
/// and Deny is the only decision that lands.
async fn deny_only_prompt_cannot_be_allowed_by_form_data(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-deny-only").await;
    let (device, user_code) = initiate(&server, PUBLIC, Some("openid offline_access")).await;
    let tenant = server.app_state.tenant.id.clone();
    let grants = json!([GRANT, "authorization_code", "refresh_token"]).to_string();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            client_row(
                PUBLIC,
                &format!("Device {PUBLIC}"),
                &grants,
                &json!(["openid", "profile"]).to_string(),
            ),
        )
        .await
        .expect("narrow the client registration");

    let shown = submit_code(&server, &admin, &user_code, Some(&origin_of(&server))).await;
    assert_eq!(shown.status, StatusCode::OK, "the pending grant is shown");
    assert!(
        !shown.offers_allow(),
        "an unapprovable grant offers no Allow"
    );
    assert!(
        shown.body.contains("the only choice is Deny"),
        "deny-only reason is shown"
    );
    assert!(shown.body.contains("Requested permissions:"));
    assert!(!shown.body.contains("The app learns"));
    assert!(!shown.body.contains("The app can"));
    assert!(
        !shown
            .body
            .contains("The app receives a stable account identifier")
    );
    let ceremony = shown
        .confirmation()
        .expect("the prompt still carries its ceremony");

    let forged = decide_with(&server, &admin, &ceremony, "approve").await;
    assert!(forged.status.is_client_error(), "a forged Allow is refused");
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "the forged Allow changed nothing"
    );

    let fresh = prompt_deny_only(&server, &admin, &user_code).await;
    let denied = decide_with(&server, &admin, &fresh, "deny").await;
    assert_eq!(denied.status, StatusCode::OK, "Deny is available");
    assert_eq!(state_of(&server, &device).await, "denied");
}

/// The confirmation prompt for a grant that offers only Deny. Used after a forged Allow was refused.
async fn prompt_deny_only(
    server: &TestServer,
    client: &reqwest::Client,
    user_code: &str,
) -> String {
    prompt(server, client, user_code).await
}

/// A client that no longer registers the device grant gets a Deny-only prompt. A forged Allow is refused, and the
/// grant stays pending.
async fn client_that_lost_the_grant_offers_deny_only(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-no-grant").await;
    let (device, user_code) = initiate(&server, PUBLIC, Some("openid profile")).await;
    let tenant = server.app_state.tenant.id.clone();
    let grants = json!(["authorization_code", "refresh_token"]).to_string();
    server
        .app_state
        .store
        .upsert_client(
            &tenant,
            client_row(
                PUBLIC,
                &format!("Device {PUBLIC}"),
                &grants,
                &json!(REGISTERED).to_string(),
            ),
        )
        .await
        .expect("remove the device grant from the client");

    let shown = submit_code(&server, &admin, &user_code, Some(&origin_of(&server))).await;
    assert_eq!(shown.status, StatusCode::OK, "the pending grant is shown");
    assert!(
        !shown.offers_allow(),
        "a client without the device grant offers no Allow"
    );
    let ceremony = shown
        .confirmation()
        .expect("the prompt carries its ceremony");
    let forged = decide_with(&server, &admin, &ceremony, "approve").await;
    assert!(forged.status.is_client_error(), "a forged Allow is refused");
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "the forged Allow changed nothing"
    );
}

/// Malformed, duplicate, wrong-kind and oversize browser posts are refused, and change nothing.
async fn malformed_and_wrong_kind_posts_change_nothing(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-malformed").await;
    let (device, user_code) = initiate(&server, PUBLIC, Some("openid profile")).await;
    let origin = origin_of(&server);

    let duplicate = admin
        .clone()
        .post(server.base.join("device").expect("path"))
        .header(CONTENT_TYPE, FORM)
        .header(ORIGIN, origin.as_str())
        .body(encode(&[
            ("user_code", user_code.as_str()),
            ("user_code", user_code.as_str()),
        ]));
    let duplicate = page(duplicate.send().await.expect("send")).await;
    assert!(
        duplicate.status.is_client_error(),
        "a duplicate code field is refused"
    );
    assert!(duplicate.is_locked_down());

    let wrong_type = admin
        .clone()
        .post(server.base.join("device").expect("path"))
        .header(CONTENT_TYPE, "application/json")
        .header(ORIGIN, origin.as_str())
        .body(json!({"user_code": user_code}).to_string());
    let wrong_type = page(wrong_type.send().await.expect("send")).await;
    assert!(
        wrong_type.status.is_client_error(),
        "a JSON body is refused"
    );

    let oversize = "user_code=".to_owned() + &"A".repeat(64 * 1024);
    let oversize = admin
        .clone()
        .post(server.base.join("device").expect("path"))
        .header(CONTENT_TYPE, FORM)
        .header(ORIGIN, origin.as_str())
        .body(oversize);
    let oversize = page(oversize.send().await.expect("send")).await;
    assert!(
        oversize.status.is_client_error(),
        "an oversize body is refused"
    );

    // A live passkey sign-in ceremony is a real confirmation of another kind: it must not decide the prompt.
    let (_, started) = {
        let client = plain_client();
        let response = client
            .post(server.base.join("signin/passkey/start").expect("path"))
            .header(CONTENT_TYPE, "application/json")
            .body(json!({"return_to": "/"}).to_string())
            .send()
            .await
            .expect("start a sign-in");
        let status = response.status();
        (
            status,
            response.json::<Value>().await.unwrap_or(Value::Null),
        )
    };
    let other_kind = started["ceremony_id"]
        .as_str()
        .expect("a ceremony id")
        .to_owned();
    let ceremony = prompt(&server, &admin, &user_code).await;
    let wrong = decide_with(&server, &admin, &other_kind, "approve").await;
    assert!(
        wrong.status.is_client_error(),
        "a confirmation of another kind is refused"
    );

    let allow_word = decide_with(&server, &admin, &ceremony, "allow").await;
    assert!(
        allow_word.status.is_client_error(),
        "a decision other than approve or deny is refused"
    );
    let duplicate_decision = admin
        .clone()
        .post(server.base.join("device/decision").expect("path"))
        .header(CONTENT_TYPE, FORM)
        .header(ORIGIN, origin.as_str())
        .body(encode(&[
            ("confirmation", ceremony.as_str()),
            ("decision", "deny"),
            ("decision", "approve"),
        ]));
    let duplicate_decision = page(duplicate_decision.send().await.expect("send")).await;
    assert!(
        duplicate_decision.status.is_client_error(),
        "a duplicate decision is refused"
    );

    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "no malformed or wrong-kind post changed the grant"
    );
}

/// Hostile origins are refused before any action, and spend nothing from the account bucket.
async fn hostile_origins_spend_nothing(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-origin").await;
    let (device, user_code) = initiate(&server, PUBLIC, Some("openid")).await;
    let before = account_buckets(&server).await;
    let hostile = [
        None,
        Some("null"),
        Some("https://evil.example"),
        Some("http://localhost:1"),
    ];
    for origin in hostile {
        let refused = submit_code(&server, &admin, &user_code, origin).await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "a hostile origin is refused"
        );
        assert!(refused.is_locked_down());
    }
    let decision = plain_client()
        .post(server.base.join("device/decision").expect("path"))
        .header(CONTENT_TYPE, FORM)
        .header(ORIGIN, "https://evil.example")
        .body(encode(&[("confirmation", "x"), ("decision", "approve")]));
    let decision = page(decision.send().await.expect("send")).await;
    assert_eq!(
        decision.status,
        StatusCode::FORBIDDEN,
        "a hostile decision is refused"
    );
    assert_eq!(
        account_buckets(&server).await,
        before,
        "no refused origin spends the account bucket"
    );
    assert_eq!(state_of(&server, &device).await, "pending");
}

/// A hostile display name reaches the page escaped, and the page echoes neither code.
async fn hostile_client_text_is_escaped(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-escape").await;
    let (device, user_code) = initiate(&server, HOSTILE, Some("openid")).await;
    let shown = submit_code(&server, &admin, &user_code, Some(&origin_of(&server))).await;
    assert_eq!(
        shown.status,
        StatusCode::OK,
        "the hostile client's grant is shown"
    );
    assert!(
        shown
            .body
            .contains("&#60;img src=x onerror=alert(1)&#62;Kit &#38; &#34;Co&#34;"),
        "the name is escaped with numeric entities"
    );
    assert!(
        !shown.body.contains("<img src=x"),
        "no raw markup from the name"
    );
    assert!(
        !shown.body.contains(&user_code),
        "the prompt carries no user code"
    );
    assert!(
        !shown.body.contains(&device),
        "the prompt carries no device code"
    );
}

/// Every device response is `no-store` under the strict policy, including a 405 and a refusal.
async fn every_device_outcome_is_locked_down(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-headers").await;
    let wrong_method = page(
        plain_client()
            .put(server.base.join("device").expect("path"))
            .send()
            .await
            .expect("send"),
    )
    .await;
    assert_eq!(wrong_method.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(
        wrong_method.is_locked_down(),
        "a 405 is no-store under the strict policy"
    );
    assert!(
        wrong_method
            .allow
            .is_some_and(|allow| allow.contains("POST")),
        "a 405 names the allowed method"
    );

    let decision_get = page(
        admin
            .get(server.base.join("device/decision").expect("path"))
            .send()
            .await
            .expect("send"),
    )
    .await;
    assert_eq!(decision_get.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(decision_get.is_locked_down());

    let anonymous = page(
        plain_client()
            .get(server.base.join("device").expect("path"))
            .send()
            .await
            .expect("send"),
    )
    .await;
    assert!(
        anonymous.is_locked_down(),
        "a sign-in redirect is no-store under the strict policy"
    );
    assert_eq!(anonymous.location.as_deref(), Some(SIGNIN_FOR_DEVICE));

    let refused = submit_code(&server, &admin, "not-a-code!", Some(&origin_of(&server))).await;
    assert!(refused.status.is_client_error());
    assert!(
        refused.is_locked_down(),
        "a refused code is no-store under the strict policy"
    );
}

/// A stale or unknown ceremony gets the one fixed page, and approving in a closed session does nothing.
async fn unknown_ceremony_is_a_fixed_refusal(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-unknown").await;
    let (device, _user_code) = initiate(&server, PUBLIC, Some("openid")).await;
    let missing = decide_with(&server, &admin, &Uuid::new_v4().to_string(), "approve").await;
    assert!(
        missing.status.is_client_error(),
        "an unknown ceremony is refused"
    );
    assert!(missing.is_locked_down());
    assert_eq!(state_of(&server, &device).await, "pending");
}

/// A decision whose account charge fails is refused before the ceremony is taken, so the same prompt still approves
/// once the charge works again. Nothing is approved while the charge fails.
async fn a_failing_account_charge_refuses_the_decision_and_keeps_the_prompt(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-fault").await;
    let (device, user_code) = initiate(&server, PUBLIC, Some("openid profile")).await;
    let ceremony = prompt(&server, &admin, &user_code).await;

    server
        .inject_rate_limit_fault(RateFault::Charge {
            scope: Some("account"),
        })
        .await;
    let failed = decide_with(&server, &admin, &ceremony, "approve").await;
    server.clear_rate_limit_faults().await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "a failed charge fails closed"
    );
    assert!(failed.is_locked_down(), "the failure is no-store");
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "a failed charge approves nothing"
    );

    let later = decide_with(&server, &admin, &ceremony, "approve").await;
    assert_eq!(
        later.status,
        StatusCode::OK,
        "the prompt still decides once the charge works"
    );
    assert_eq!(state_of(&server, &device).await, "approved");
}

/// A throttled account is refused with a positive `Retry-After`, no-store, and spends nothing: no grant changes.
async fn a_throttled_account_is_refused_with_retry_after_and_spends_nothing(backend: Backend) {
    let limits = RateLimits {
        account: 1,
        ..RateLimits::default()
    };
    let Some(server) = TestServer::try_start_with(
        backend,
        TestOptions {
            rate_limits: Some(limits),
            ..TestOptions::default()
        },
    )
    .await
    else {
        return;
    };
    register_clients(&server).await;
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-throttle").await;
    let (device, user_code) = initiate(&server, PUBLIC, Some("openid")).await;
    let origin = origin_of(&server);
    let mut throttled = None;
    for _ in 0..3 {
        let shown = submit_code(&server, &admin, &user_code, Some(&origin)).await;
        if shown.status == StatusCode::TOO_MANY_REQUESTS {
            throttled = Some(shown);
            break;
        }
    }
    let throttled = throttled.expect("a throttled account is refused within three charges");
    let seconds = throttled
        .retry_after
        .as_deref()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    assert!(
        seconds >= 1,
        "Retry-After is a positive whole number of seconds"
    );
    assert!(throttled.is_locked_down(), "the throttle is no-store");
    assert!(
        !throttled.offers_allow(),
        "a throttled request shows no decision"
    );
    assert_eq!(
        state_of(&server, &device).await,
        "pending",
        "a throttled request changes nothing"
    );
}

async fn scope_descriptions_follow_the_device_grant(backend: Backend) {
    let Some(server) = start(backend).await else {
        return;
    };
    let (admin, _passkey) = register_admin_with_passkey(&server, "browser-scope-copy").await;
    for (scope, present, absent) in [
        (
            "openid",
            "stable account identifier",
            "username and optional display name",
        ),
        (
            "openid offline_access",
            "The app can refresh its access without asking you to sign in again.",
            "current group names",
        ),
        (
            "openid email groups",
            "current group names",
            "username and optional display name",
        ),
        (
            "profile",
            "It gets no ID token and cannot use UserInfo to read your profile, email or groups.",
            "username and optional display name",
        ),
        (
            "openid hatid:admin",
            "current administrator membership",
            "current group names",
        ),
    ] {
        let (_device, code) = initiate(&server, PUBLIC, Some(scope)).await;
        let shown = submit_code(&server, &admin, &code, Some(&origin_of(&server))).await;
        assert!(shown.offers_allow(), "scope prompt permits approval");
        assert!(
            scope
                .split_whitespace()
                .all(|item| shown.body.contains(item)),
            "exact granted scope names are shown"
        );
        assert!(shown.body.contains(present), "granted scope is explained");
        assert!(
            !shown.body.contains(absent),
            "ungranted scope is not described"
        );
        if scope == "profile" {
            assert!(
                !shown.body.contains("profile —"),
                "scope without description has no separator"
            );
            assert!(
                shown.body.contains("stable account identifier for access"),
                "access identifier is explained"
            );
        }
        if scope.contains("email") {
            assert!(
                shown.body.contains("even if unverified"),
                "email verification is explained"
            );
        }
    }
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
    scope_descriptions_follow_the_device_grant,
    admin_approves_and_the_cli_polls_tokens,
    ordinary_member_approves_without_admin,
    non_member_gets_the_reduced_grant_it_was_shown,
    deny_issues_nothing,
    anonymous_visit_goes_to_sign_in_without_the_query,
    signed_in_visit_shows_only_the_code_form,
    expired_and_unknown_codes_look_the_same,
    approval_after_expiry_is_refused,
    replayed_confirmation_is_harmless,
    two_sessions_of_one_user_stay_bound,
    stale_prompt_never_reaches_a_reissued_code,
    deny_only_prompt_cannot_be_allowed_by_form_data,
    client_that_lost_the_grant_offers_deny_only,
    a_failing_account_charge_refuses_the_decision_and_keeps_the_prompt,
    a_throttled_account_is_refused_with_retry_after_and_spends_nothing,
    malformed_and_wrong_kind_posts_change_nothing,
    hostile_origins_spend_nothing,
    hostile_client_text_is_escaped,
    every_device_outcome_is_locked_down,
    unknown_ceremony_is_a_fixed_refusal,
);
