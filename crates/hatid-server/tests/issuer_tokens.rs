//! The issuer-change rehearsal for online tokens and pending OAuth state (issue #27, P4).
//!
//! One instance starts at a loopback issuer with an administrator, an ordinary user with a password and an
//! authenticator, a machine client, and pending state: a device code, an open consent request and an unused
//! authorization code. Every success path is shown working first. Then the instance is stopped, moved to
//! `https://id.example.test`, and started again. The rehearsal then moves it to `https://id2.example.test` and back
//! to `https://id.example.test`, so tokens from the first period sit at the same issuer with the same keys.
//!
//! Each token is checked on its own: the signature against the published JWKS, the issuer, the audience, and the
//! raw epoch header against the epoch the database stores, read on a separate connection. The stored epoch is
//! `None` before the first change and a fresh UUID after each actual change.
//!
//! The rehearsal runs on SQLite and on PostgreSQL. Without `HATID_TEST_POSTGRES_URL` the PostgreSQL case prints a
//! notice and passes without checking anything; the focused gate treats that notice as a failure.

#[path = "issuer_tokens/helpers.rs"]
mod helpers;

use hatid::CLI_CLIENT_ID;
use hatid_server::bootstrap::mint_setup_link;
use hatid_server::issuer::NewIssuer;
use hatid_server::store::ClientRow;
use hatid_server::store::issuer_change::{
    IssuerChange, IssuerChangeOutcome, IssuerChangeReport, change_issuer,
};
use hatid_server::test_support::{
    Backend, ManualClock, TestAuthenticator, TestOptions, TestPasskey, TestServer, UserHandle,
    enroll_user_password, register_admin_with_passkey, signin_attempt, signin_password,
};
use helpers::{
    ADMIN_SCOPE, CLI_REDIRECT, Confidential, DEVICE_GRANT, Tokens, USER_SCOPE, api,
    assert_canonical_v4, authorize, code_in, device_poll, device_start, error_of, get, introspect,
    issued_by, jwks, key_ids, machine_body, machine_token, make_device_poll_due, redeem, refresh,
    register_confidential, resource_body, stored_epoch, tokens_of,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use time::{Duration as TimeDuration, OffsetDateTime};
use url::Url;
use uuid::Uuid;

/// The two new issuers the rehearsal moves to, and the loopback issuer it starts from.
const FIRST: &str = "https://id.example.test";
const SECOND: &str = "https://id2.example.test";
/// The ordinary user, with a password and an authenticator.
const PAIR_USER: &str = "pair-user";
/// A password from runtime UUID randomness alone, well over the twelve-character minimum. It is never printed.
fn fresh_password() -> String {
    Uuid::new_v4().simple().to_string()
}
/// The public client for the device grant, and the public client that asks for consent.
const DEVICE_APP: &str = "device-app";
const CONSENT_APP: &str = "consent-app";
const APP_REDIRECT: &str = "https://app.example.test/callback";

/// What one issuer period handed out. A later period must refuse every entry here.
struct Period {
    /// The subject of the ordinary user, the same in every period.
    sub: String,
    /// The administrator's access token from the start of the rehearsal, when the period had one.
    admin_access: Option<String>,
    /// Access tokens of the ordinary user.
    access: Vec<String>,
    /// The ordinary user's ID tokens. Each one is also a logout hint.
    ids: Vec<String>,
    /// The ordinary user's refresh tokens.
    refresh: Vec<String>,
    /// Machine access tokens for the resource.
    machine: Vec<String>,
}

/// The running instance and the state the rehearsal sets up before the first change.
struct World {
    backend: Backend,
    clock: ManualClock,
    server: TestServer,
    admin_access: String,
    admin_session: reqwest::Client,
    admin_passkey: TestPasskey,
    pair: TestAuthenticator,
    pair_password: String,
    resource: Confidential,
    machine: Confidential,
    device_code: String,
    consent_id: String,
    unused_code: String,
    key_ids: Vec<String>,
}

/// One change, with the epoch the database stored on either side of it.
struct Change {
    before: Option<String>,
    after: Option<String>,
    outcome: IssuerChangeOutcome,
}

/// A public client row. Its redirect and grant lists are given as JSON values.
fn app_row(id: &str, grants: &Value, redirects: &Value, skip_consent: bool) -> ClientRow {
    ClientRow {
        id_token_signed_response_alg: "ES256".to_owned(),
        target_client_id: None,
        id: id.to_owned(),
        name: id.to_owned(),
        client_type: "public".to_owned(),
        secret_hash: None,
        redirect_uris_json: redirects.to_string(),
        grant_types_json: grants.to_string(),
        scopes_json: json!(["openid", "profile"]).to_string(),
        skip_consent,
        post_logout_redirect_uris_json: "[]".to_owned(),
    }
}

/// Registers the device client and the consent client. The consent client does not skip consent, so its
/// authorization requests stop at a pending consent page.
async fn register_apps(server: &TestServer) {
    let tenant = server.app_state.tenant.id.clone();
    let rows = [
        app_row(
            DEVICE_APP,
            &json!([DEVICE_GRANT, "authorization_code", "refresh_token"]),
            &json!([]),
            true,
        ),
        app_row(
            CONSENT_APP,
            &json!(["authorization_code", "refresh_token"]),
            &json!([APP_REDIRECT]),
            false,
        ),
    ];
    for row in rows {
        server
            .app_state
            .store
            .upsert_client(&tenant, row)
            .await
            .expect("register a rehearsal client");
    }
}

/// The administrator's access token, from the CLI client's code grant with the admin scope.
async fn admin_access_token(server: &TestServer, session: &reqwest::Client) -> String {
    let target = authorize(server, session, CLI_CLIENT_ID, CLI_REDIRECT, ADMIN_SCOPE).await;
    tokens_of(
        &redeem(&server.base, &code_in(&target)).await,
        "the administrator code grant",
    )
    .access
}

/// Creates the ordinary user and pairs a password and an authenticator for them through the enrollment link.
async fn create_pair_user(server: &TestServer, admin: &str, password: &str) -> TestAuthenticator {
    let reply = api(
        &server.base,
        Method::POST,
        "/api/v1/users",
        admin,
        Some(json!({"username": PAIR_USER, "display_name": PAIR_USER})),
    )
    .await;
    assert!(
        reply.status == StatusCode::CREATED,
        "the ordinary user is created"
    );
    let link = Url::parse(
        reply.body["enrollment_url"]
            .as_str()
            .expect("the user has an enrollment link"),
    )
    .expect("the enrollment link is a URL");
    let token = link
        .query_pairs()
        .find_map(|(key, value)| (key == "token").then(|| value.into_owned()))
        .expect("the enrollment link carries a token");
    enroll_user_password(server, &token, password).await
}

/// Starts a consent request as `session` and returns the opaque ID of the pending consent page. The page must
/// show before the change.
async fn pending_consent(server: &TestServer, session: &reqwest::Client) -> String {
    let target = authorize(server, session, CONSENT_APP, APP_REDIRECT, "openid").await;
    let id = target
        .path()
        .strip_prefix("/consent/")
        .expect("the redirect goes to the consent page")
        .to_owned();
    let page = session
        .get(server.base.join(target.path()).expect("consent path"))
        .send()
        .await
        .expect("send the consent page request");
    assert!(
        page.status() == StatusCode::OK,
        "the pending consent page shows before the change"
    );
    id
}

/// The report of a change that was applied. Fails for an already-current answer.
fn changed_report(outcome: &IssuerChangeOutcome) -> IssuerChangeReport {
    match outcome {
        IssuerChangeOutcome::Changed(report) => report.clone(),
        IssuerChangeOutcome::AlreadyCurrent => panic!("the change was applied"),
    }
}

impl World {
    /// Starts the instance and sets up the administrator, the ordinary user, the clients and the pending state.
    /// Returns `None` for PostgreSQL when `HATID_TEST_POSTGRES_URL` is unset.
    async fn setup(backend: Backend) -> Option<Self> {
        let clock = ManualClock::starting_at(OffsetDateTime::now_utc());
        let options = TestOptions {
            rate_clock: Some(clock.clock()),
            ..TestOptions::default()
        };
        let Some(server) = TestServer::try_start_with(backend, options).await else {
            eprintln!("skipping {backend:?}: HATID_TEST_POSTGRES_URL is not set");
            return None;
        };
        let (admin_session, admin_passkey) =
            register_admin_with_passkey(&server, "synthetic-admin").await;
        let admin_access = admin_access_token(&server, &admin_session).await;
        let pair_password = fresh_password();
        let pair = create_pair_user(&server, &admin_access, &pair_password).await;
        register_apps(&server).await;
        let resource = register_confidential(
            &server.base,
            &admin_access,
            resource_body("synthetic-resource"),
        )
        .await;
        let machine = register_confidential(
            &server.base,
            &admin_access,
            machine_body("synthetic-machine", &resource.id),
        )
        .await;
        let device_code = device_start(&server.base, DEVICE_APP).await;
        let consent_id = pending_consent(&server, &admin_session).await;
        let unused_code = code_in(
            &authorize(
                &server,
                &admin_session,
                CLI_CLIENT_ID,
                CLI_REDIRECT,
                ADMIN_SCOPE,
            )
            .await,
        );
        let key_ids = key_ids(&jwks(&server.base).await);
        Some(Self {
            backend,
            clock,
            server,
            admin_access,
            admin_session,
            admin_passkey,
            pair,
            pair_password,
            resource,
            machine,
            device_code,
            consent_id,
            unused_code,
            key_ids,
        })
    }

    /// Signs the ordinary user in on the active issuer. The clock moves on first, so each sign-in uses a code
    /// from a new authenticator step and no step is reused.
    async fn sign_in_user(&self) -> reqwest::Client {
        self.clock.advance(TimeDuration::seconds(60));
        signin_password(&self.server, PAIR_USER, &self.pair_password, &self.pair).await
    }

    /// The ordinary user's code grant with the user scope, as `session`.
    async fn user_tokens(&self, session: &reqwest::Client, what: &str) -> Tokens {
        let target = authorize(
            &self.server,
            session,
            CLI_CLIENT_ID,
            CLI_REDIRECT,
            USER_SCOPE,
        )
        .await;
        tokens_of(&redeem(&self.server.base, &code_in(&target)).await, what)
    }

    /// Every success path on the loopback issuer before the first change. Each token verifies against the JWKS for
    /// its issuer and audience, and carries no epoch header. Returns what the period handed out.
    async fn pre_move_controls(&self) -> Period {
        let base = self.server.base.clone();
        let issuer = self.server.issuer.as_str().trim_end_matches('/').to_owned();
        let published = jwks(&base).await;

        let whoami = get(&base, "/api/v1/whoami", Some(&self.admin_access)).await;
        assert!(
            whoami.status == StatusCode::OK,
            "the administrator token opens the admin API before the change"
        );

        make_device_poll_due(&self.server, &self.device_code).await;
        let pending = device_poll(&base, DEVICE_APP, &self.device_code).await;
        assert!(
            error_of(&pending) == Some("authorization_pending"),
            "the device grant is pending before the change"
        );

        let session = self.sign_in_user().await;
        let first = self.user_tokens(&session, "pre-move user grant").await;
        let id = first.id.clone().expect("the code grant issues an ID token");
        let id_claims = issued_by(
            &id,
            &published,
            &issuer,
            CLI_CLIENT_ID,
            None,
            "pre-move ID token",
        );
        let sub = id_claims["sub"]
            .as_str()
            .expect("the ID token names a subject")
            .to_owned();
        let access_claims = issued_by(
            &first.access,
            &published,
            &issuer,
            CLI_CLIENT_ID,
            None,
            "pre-move user access token",
        );
        assert!(
            access_claims["sub"].as_str() == Some(sub.as_str()),
            "the access and ID tokens name the same subject"
        );
        let info = get(&base, "/userinfo", Some(&first.access)).await;
        assert!(
            info.status == StatusCode::OK && info.body["sub"].as_str() == Some(sub.as_str()),
            "userinfo answers the user before the change"
        );

        let refresh_token = first
            .refresh
            .clone()
            .expect("the code grant issues a refresh token");
        let renewed = tokens_of(&refresh(&base, &refresh_token).await, "pre-move refresh");
        issued_by(
            &renewed.access,
            &published,
            &issuer,
            CLI_CLIENT_ID,
            None,
            "pre-move refreshed access token",
        );

        let machine = tokens_of(
            &machine_token(&base, &self.machine).await,
            "pre-move machine grant",
        );
        issued_by(
            &machine.access,
            &published,
            &issuer,
            &self.resource.id,
            None,
            "pre-move machine token",
        );
        let inspected = introspect(&base, &self.resource, &machine.access).await;
        assert!(
            inspected.status == StatusCode::OK && inspected.body["active"] == json!(true),
            "machine introspection is active before the change"
        );

        Period {
            sub,
            admin_access: Some(self.admin_access.clone()),
            access: vec![first.access, renewed.access],
            ids: vec![id],
            refresh: vec![refresh_token, renewed.refresh.expect("the refresh rotates")],
            machine: vec![machine.access],
        }
    }

    /// Stops the instance, runs the change from `from` to `to` on its database, and starts it again at `to`. The
    /// stored epoch is read on either side of the change.
    async fn change(self, from: &str, to: &str) -> (Self, Change) {
        let backend = self.backend;
        let stopped = self.server.stop().await;
        let database_url = stopped.database_url().to_owned();
        let before = stored_epoch(backend, &database_url).await;
        let target = NewIssuer::parse(to).expect("the rehearsal issuer is a valid HTTPS origin");
        let outcome = change_issuer(&database_url, &IssuerChange { from, to: &target })
            .await
            .unwrap_or_else(|_| panic!("the issuer change completes"));
        let server = stopped.start(to).await;
        let after = stored_epoch(backend, &database_url).await;
        (
            Self { server, ..self },
            Change {
                before,
                after,
                outcome,
            },
        )
    }

    /// Discovery on the active server names `issuer`, so clients that read it see the stored issuer.
    async fn assert_discovery_names(&self, issuer: &str) {
        let reply = get(&self.server.base, "/.well-known/openid-configuration", None).await;
        assert!(
            reply.status == StatusCode::OK && reply.body["issuer"].as_str() == Some(issuer),
            "discovery names the stored issuer after the change"
        );
    }

    /// Every token a period handed out is refused on the active server: userinfo and the admin API for access
    /// tokens, refresh for refresh tokens, and introspection for machine tokens.
    async fn assert_period_refused(&self, period: &Period, what: &str) {
        let base = self.server.base.clone();
        for access in &period.access {
            let info = get(&base, "/userinfo", Some(access)).await;
            assert!(
                info.status == StatusCode::UNAUTHORIZED,
                "{what}: userinfo refuses an old access token"
            );
            assert!(
                info.www_authenticate.is_some(),
                "{what}: the refusal carries a bearer challenge"
            );
        }
        if let Some(admin) = &period.admin_access {
            let whoami = get(&base, "/api/v1/whoami", Some(admin)).await;
            assert!(
                whoami.status == StatusCode::UNAUTHORIZED,
                "{what}: the admin API refuses the old administrator token"
            );
        }
        for token in &period.refresh {
            let reply = refresh(&base, token).await;
            assert!(
                reply.status == StatusCode::BAD_REQUEST
                    && error_of(&reply) == Some("invalid_grant"),
                "{what}: refresh refuses an old refresh token"
            );
        }
        for token in &period.machine {
            let reply = introspect(&base, &self.resource, token).await;
            assert!(
                reply.status == StatusCode::OK && reply.body["active"] == json!(false),
                "{what}: machine introspection is inactive for an old token"
            );
        }
    }

    /// The pending state from before the change is refused: the device code, the consent page and the unused code.
    /// `session` is a live browser, so the consent refusal is not caused by a missing cookie.
    async fn assert_pending_refused(&self, session: &reqwest::Client) {
        let base = self.server.base.clone();
        let device = device_poll(&base, DEVICE_APP, &self.device_code).await;
        assert!(
            device.status == StatusCode::BAD_REQUEST && error_of(&device) == Some("invalid_grant"),
            "the device grant is gone after the change"
        );
        let consent = session
            .get(
                self.server
                    .base
                    .join(&format!("/consent/{}", self.consent_id))
                    .expect("consent path"),
            )
            .send()
            .await
            .expect("send the consent request");
        assert!(
            consent.status() == StatusCode::BAD_REQUEST,
            "the pending consent page does not show after the change"
        );
        let code = redeem(&base, &self.unused_code).await;
        assert!(
            code.status == StatusCode::BAD_REQUEST && error_of(&code) == Some("invalid_grant"),
            "the unused authorization code is spent by the change"
        );
    }

    /// The administrator's old browser session and old passkey no longer work after the first change.
    async fn assert_admin_sign_in_refused(&mut self) {
        let account = self
            .admin_session
            .get(self.server.base.join("/account").expect("account path"))
            .send()
            .await
            .expect("send the account request");
        assert!(
            account.status() == StatusCode::SEE_OTHER
                && account
                    .headers()
                    .get("location")
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|target| target.starts_with("/signin")),
            "the old administrator session is sent to sign-in"
        );
        let (_client, status, finished) = signin_attempt(
            &self.server,
            &mut self.admin_passkey,
            "/",
            UserHandle::Owner,
        )
        .await;
        assert!(
            status == StatusCode::UNAUTHORIZED && finished["redirect"].is_null(),
            "the old administrator passkey no longer signs in"
        );
    }

    /// Signs the ordinary user in on the active issuer. The new tokens verify for `issuer` with `epoch` and name
    /// the subject from the first period. Returns the new session and tokens.
    async fn assert_new_sign_in(
        &self,
        issuer: &str,
        epoch: &str,
        sub: &str,
        what: &str,
    ) -> (reqwest::Client, Tokens) {
        let session = self.sign_in_user().await;
        let tokens = self.user_tokens(&session, what).await;
        let published = jwks(&self.server.base).await;
        let access = issued_by(
            &tokens.access,
            &published,
            issuer,
            CLI_CLIENT_ID,
            Some(epoch),
            what,
        );
        assert!(
            access["sub"].as_str() == Some(sub),
            "the subject is unchanged by the change"
        );
        let info = get(&self.server.base, "/userinfo", Some(&tokens.access)).await;
        assert!(
            info.status == StatusCode::OK && info.body["sub"].as_str() == Some(sub),
            "userinfo answers the new sign-in"
        );
        let id = tokens
            .id
            .clone()
            .expect("the code grant issues an ID token");
        let id_claims = issued_by(&id, &published, issuer, CLI_CLIENT_ID, Some(epoch), what);
        assert!(
            id_claims["sub"].as_str() == Some(sub),
            "the ID token names the unchanged subject"
        );
        (session, tokens)
    }

    /// A new machine token for the resource, which verifies for the issuer and epoch and is active at introspection.
    async fn assert_new_machine(&self, issuer: &str, epoch: &str) -> String {
        let token = tokens_of(
            &machine_token(&self.server.base, &self.machine).await,
            "the machine grant after the change",
        )
        .access;
        let published = jwks(&self.server.base).await;
        issued_by(
            &token,
            &published,
            issuer,
            &self.resource.id,
            Some(epoch),
            "the machine token after the change",
        );
        let inspected = introspect(&self.server.base, &self.resource, &token).await;
        assert!(
            inspected.status == StatusCode::OK && inspected.body["active"] == json!(true),
            "machine introspection is active after the change"
        );
        token
    }

    /// Judges logout hints against the live session in `session`, with one request shape: a form POST with the
    /// session cookie and the CLI client. The live ID token `live_id` is the control: it must be accepted and asked
    /// about, so the request parses and the hint verifies. The earlier ID token `old_hint` must be refused with the
    /// invalid-request page, so the refusal comes from the epoch check and not from a parse failure or a 500. A POST
    /// only asks, so the session stays live, which the account page confirms. The earlier access token stays refused.
    async fn assert_hints_judged(
        &self,
        session: &reqwest::Client,
        live_id: &str,
        old_hint: &str,
        old_access: &str,
    ) {
        let end_session = self
            .server
            .base
            .join("/end_session")
            .expect("end-session path");
        let post = |hint: &str| {
            session
                .post(end_session.clone())
                .header(
                    reqwest::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(
                    url::form_urlencoded::Serializer::new(String::new())
                        .extend_pairs([("id_token_hint", hint), ("client_id", CLI_CLIENT_ID)])
                        .finish(),
                )
                .send()
        };

        let accepted = post(live_id).await.expect("send the live hint");
        assert!(
            accepted.status() == StatusCode::SEE_OTHER,
            "the live hint is accepted and asks for confirmation"
        );
        assert!(
            accepted
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|target| target.starts_with("/end_session/confirm/")),
            "the live hint leads to the confirmation page"
        );

        let refused = post(old_hint).await.expect("send the earlier hint");
        assert!(
            refused.status() == StatusCode::BAD_REQUEST,
            "the earlier hint is refused as invalid"
        );
        assert!(
            refused.headers().get("set-cookie").is_none(),
            "the refused hint changes no cookie"
        );
        let page = refused.text().await.expect("read the refusal page");
        assert!(
            page.contains("This sign-out request is not valid. Nothing was signed out."),
            "the refusal is the invalid-request page"
        );

        let account = session
            .get(self.server.base.join("/account").expect("account path"))
            .send()
            .await
            .expect("send the account request");
        assert!(
            account.status() == StatusCode::OK,
            "the live session survives the logout hints"
        );
        let info = get(&self.server.base, "/userinfo", Some(old_access)).await;
        assert!(
            info.status == StatusCode::UNAUTHORIZED,
            "the earlier access token stays refused"
        );
    }
}

/// The first change, from the loopback issuer to `id.example.test`, and everything that must hold after it. Returns
/// the world on the new issuer, the epoch it stored, and the tokens the first period handed out.
async fn move_to_first(
    mut world: World,
    loopback: &str,
    before: &Period,
) -> (World, String, Period) {
    let (moved, change) = world.change(loopback, FIRST).await;
    world = moved;
    assert!(
        change.before.is_none(),
        "no epoch is stored before the first change"
    );
    let epoch_one = change.after.clone().expect("the change stores an epoch");
    assert_canonical_v4(&epoch_one);
    let report = changed_report(&change.outcome);
    assert!(report.host_changed, "a host change is reported");
    assert!(
        report.passkeys == 1,
        "the administrator's passkey is deleted"
    );
    assert!(
        report.users_to_enroll == 1,
        "the administrator must enroll again"
    );
    assert!(
        report.device_grants == 1,
        "the pending device grant is deleted"
    );
    assert!(report.auth_codes == 1, "the unused code is spent");
    assert!(
        report.refresh_tokens == 1,
        "the live refresh token is revoked"
    );
    assert!(
        report.sessions == 2,
        "both live browser sessions are revoked"
    );
    world.assert_discovery_names(FIRST).await;
    let link = mint_setup_link(&world.server.app_state.store)
        .await
        .expect("mint a setup link on the stored issuer");
    assert!(
        link.as_str().starts_with(FIRST),
        "the setup link is minted on the new issuer"
    );

    let keys_after = key_ids(&jwks(&world.server.base).await);
    assert!(
        keys_after == world.key_ids,
        "the signing keys are unchanged"
    );
    world
        .assert_period_refused(before, "the loopback period")
        .await;
    world.assert_admin_sign_in_refused().await;
    let live = world.sign_in_user().await;
    world.assert_pending_refused(&live).await;

    let sub = before.sub.clone();
    let (first_session, first_user) = world
        .assert_new_sign_in(FIRST, &epoch_one, &sub, "the first period user grant")
        .await;
    let first_machine = world.assert_new_machine(FIRST, &epoch_one).await;
    world
        .assert_hints_judged(
            &first_session,
            first_user
                .id
                .as_deref()
                .expect("the sign-in issued an ID token"),
            &before.ids[0],
            &before.access[0],
        )
        .await;
    let period_one = Period {
        sub,
        admin_access: None,
        access: vec![first_user.access.clone()],
        ids: first_user.id.clone().into_iter().collect(),
        refresh: first_user.refresh.clone().into_iter().collect(),
        machine: vec![first_machine],
    };
    (world, epoch_one, period_one)
}

/// The second change, from `id.example.test` to `id2.example.test`. The first period's tokens are refused there.
async fn move_to_second(
    mut world: World,
    epoch_one: &str,
    period_one: &Period,
) -> (World, String, Period) {
    let (moved, change) = world.change(FIRST, SECOND).await;
    world = moved;
    assert!(
        change.before.as_deref() == Some(epoch_one),
        "the second change reads the first epoch"
    );
    let epoch_two = change
        .after
        .clone()
        .expect("the second change stores an epoch");
    assert!(
        epoch_two != epoch_one,
        "a changed issuer gets a fresh epoch"
    );
    assert_canonical_v4(&epoch_two);
    assert!(
        changed_report(&change.outcome).host_changed,
        "a host change is reported on the second change"
    );
    world.assert_discovery_names(SECOND).await;
    world
        .assert_period_refused(period_one, "the first period")
        .await;
    let (_second_session, second_user) = world
        .assert_new_sign_in(
            SECOND,
            &epoch_two,
            &period_one.sub,
            "the second period user grant",
        )
        .await;
    let second_machine = world.assert_new_machine(SECOND, &epoch_two).await;
    let period_two = Period {
        sub: period_one.sub.clone(),
        admin_access: None,
        access: vec![second_user.access.clone()],
        ids: second_user.id.clone().into_iter().collect(),
        refresh: second_user.refresh.clone().into_iter().collect(),
        machine: vec![second_machine],
    };

    // A repeat of the same change is already current, and the epoch does not move.
    let (moved, repeat) = world.change(SECOND, SECOND).await;
    world = moved;
    assert!(
        matches!(repeat.outcome, IssuerChangeOutcome::AlreadyCurrent),
        "a repeat of the change is already current"
    );
    assert!(
        repeat.after.as_deref() == Some(epoch_two.as_str()),
        "a repeat keeps the epoch"
    );
    (world, epoch_two, period_two)
}

/// The third change, back to `id.example.test`. Tokens from every earlier period are refused, and the returned
/// period gets a new epoch.
async fn move_back(
    mut world: World,
    before: &Period,
    epochs: (&str, &str),
    earlier: (&Period, &Period),
) -> World {
    let (epoch_one, epoch_two) = epochs;
    let (period_one, period_two) = earlier;
    let sub = before.sub.clone();
    let (moved, back) = world.change(SECOND, FIRST).await;
    world = moved;
    let epoch_three = back.after.clone().expect("the return stores an epoch");
    assert!(
        epoch_three != epoch_one,
        "the return gets a new epoch, not the first"
    );
    assert!(
        epoch_three != epoch_two,
        "the return gets a new epoch, not the second"
    );
    assert_canonical_v4(&epoch_three);
    world.assert_discovery_names(FIRST).await;
    world
        .assert_period_refused(before, "the loopback period after the return")
        .await;
    world
        .assert_period_refused(period_one, "the first period after the return")
        .await;
    world
        .assert_period_refused(period_two, "the second period after the return")
        .await;
    let (third_session, third_user) = world
        .assert_new_sign_in(FIRST, &epoch_three, &sub, "the returned period user grant")
        .await;
    world.assert_new_machine(FIRST, &epoch_three).await;
    world
        .assert_hints_judged(
            &third_session,
            third_user
                .id
                .as_deref()
                .expect("the sign-in issued an ID token"),
            &period_one.ids[0],
            &period_one.access[0],
        )
        .await;
    world
}

/// The rehearsal from start to finish on one backend.
async fn rehearse(backend: Backend) {
    let Some(world) = World::setup(backend).await else {
        return;
    };
    let loopback = world
        .server
        .issuer
        .as_str()
        .trim_end_matches('/')
        .to_owned();
    let before = world.pre_move_controls().await;
    assert!(
        before.access.len() == 2 && before.machine.len() == 1,
        "the loopback period handed out its tokens"
    );
    let (world, epoch_one, period_one) = move_to_first(world, &loopback, &before).await;
    let (world, epoch_two, period_two) = move_to_second(world, &epoch_one, &period_one).await;
    move_back(
        world,
        &before,
        (&epoch_one, &epoch_two),
        (&period_one, &period_two),
    )
    .await;
}

#[tokio::test]
async fn sqlite_tokens_and_pending_state_follow_the_issuer() {
    rehearse(Backend::Sqlite).await;
}

#[tokio::test]
async fn postgres_tokens_and_pending_state_follow_the_issuer() {
    rehearse(Backend::Postgres).await;
}

/// The port that the round trip moves through. It has the same host as `FIRST`, so the passkeys stay.
const SAME_HOST_PORT: &str = "https://id.example.test:9443";

/// Positive controls in the quiescent state: the first-period human tokens verify and the machine token is active.
async fn assert_quiescent_controls(world: &World, period: &Period, epoch: &str) {
    let published = jwks(&world.server.base).await;
    let id = issued_by(
        &period.ids[0],
        &published,
        FIRST,
        CLI_CLIENT_ID,
        Some(epoch),
        "the quiescent ID token",
    );
    assert!(
        id["sub"].as_str() == Some(period.sub.as_str()),
        "the quiescent ID token names the subject"
    );
    let access = issued_by(
        &period.access[0],
        &published,
        FIRST,
        CLI_CLIENT_ID,
        Some(epoch),
        "the quiescent access token",
    );
    assert!(
        access["sub"].as_str() == Some(period.sub.as_str()),
        "the quiescent access token names the subject"
    );
    let info = get(
        &world.server.base,
        "/userinfo",
        Some(period.access[0].as_str()),
    )
    .await;
    assert!(
        info.status == StatusCode::OK,
        "userinfo accepts the quiescent human token"
    );
    issued_by(
        &period.machine[0],
        &published,
        FIRST,
        &world.resource.id,
        Some(epoch),
        "the quiescent machine token",
    );
    let inspected = introspect(&world.server.base, &world.resource, &period.machine[0]).await;
    assert!(
        inspected.status == StatusCode::OK && inspected.body["active"] == json!(true),
        "machine introspection is active in the quiescent state"
    );
}

/// Checks one same-host step: the host stays, no passkey is deleted, and the marked set is unchanged.
fn assert_same_host_step(report: &IssuerChangeReport) {
    assert!(!report.host_changed, "the host stays on the same-host step");
    assert!(
        report.passkeys == 0,
        "no passkey is deleted on the same-host step"
    );
    assert!(
        report.users_to_enroll == 1,
        "the marked set is unchanged on the same-host step"
    );
}

/// Runs the two same-host changes on a stopped database at `url`, with no startup in between. Returns the epoch
/// stored after the return to `FIRST`.
async fn same_host_round_trip(backend: Backend, url: &str, epoch_one: &str) -> String {
    let port = NewIssuer::parse(SAME_HOST_PORT).expect("the same-host port issuer is valid HTTPS");
    let out = change_issuer(
        url,
        &IssuerChange {
            from: FIRST,
            to: &port,
        },
    )
    .await
    .unwrap_or_else(|_| panic!("the change to the same-host port completes"));
    let out_report = changed_report(&out);
    assert_same_host_step(&out_report);
    assert!(
        out_report.sessions == 2 && out_report.refresh_tokens == 1,
        "the port change ends the two sessions from after the first move and the one live refresh token"
    );
    let epoch_port = stored_epoch(backend, url)
        .await
        .expect("the port change stores an epoch");
    assert_canonical_v4(&epoch_port);
    assert!(
        epoch_port != epoch_one,
        "the port change stores a fresh epoch"
    );

    let home = NewIssuer::parse(FIRST).expect("the first issuer is valid HTTPS");
    let back = change_issuer(
        url,
        &IssuerChange {
            from: SAME_HOST_PORT,
            to: &home,
        },
    )
    .await
    .unwrap_or_else(|_| panic!("the change back to the first issuer completes"));
    let back_report = changed_report(&back);
    assert_same_host_step(&back_report);
    assert!(
        back_report.sessions == 0 && back_report.refresh_tokens == 0,
        "nothing live is left to end after the port change"
    );
    let epoch_back = stored_epoch(backend, url)
        .await
        .expect("the return stores an epoch");
    assert_canonical_v4(&epoch_back);
    assert!(
        epoch_back != epoch_port && epoch_back != epoch_one,
        "the return to the first issuer stores a fresh epoch"
    );
    epoch_back
}

/// After the restart on `FIRST`: discovery, keys, every pre-move token refused, and new tokens usable.
async fn assert_restored_tokens(
    world: &World,
    before: &Period,
    period_one: &Period,
    epoch_back: &str,
) {
    world.assert_discovery_names(FIRST).await;
    assert!(
        key_ids(&jwks(&world.server.base).await) == world.key_ids,
        "the signing keys are unchanged by the round trip"
    );
    world
        .assert_period_refused(period_one, "the first-move period after the round trip")
        .await;
    world
        .assert_period_refused(before, "the pre-move period after the round trip")
        .await;

    let sub = period_one.sub.clone();
    let (_session, new_user) = world
        .assert_new_sign_in(FIRST, epoch_back, &sub, "the restored period user grant")
        .await;
    let new_refresh = new_user
        .refresh
        .clone()
        .expect("the code grant issues a refresh token");
    let renewed = tokens_of(
        &refresh(&world.server.base, &new_refresh).await,
        "the refresh after the round trip",
    );
    issued_by(
        &renewed.access,
        &jwks(&world.server.base).await,
        FIRST,
        CLI_CLIENT_ID,
        Some(epoch_back),
        "the refreshed token after the round trip",
    );
    let renewed_info = get(&world.server.base, "/userinfo", Some(&renewed.access)).await;
    assert!(
        renewed_info.status == StatusCode::OK,
        "userinfo accepts the refreshed token after the round trip"
    );
    world.assert_new_machine(FIRST, epoch_back).await;
}

/// The rollback round trip from a quiescent state on one backend. The state is the instance after the first move
/// to `FIRST`, stopped with nothing in flight. It stands in for a restored pre-move snapshot. No backup is taken
/// here; that is #61. The stopped database then moves to `SAME_HOST_PORT` and back to `FIRST` with no startup
/// in between.
async fn rollback_round_trip(backend: Backend) {
    let Some(world) = World::setup(backend).await else {
        return;
    };
    let loopback = world
        .server
        .issuer
        .as_str()
        .trim_end_matches('/')
        .to_owned();
    let before = world.pre_move_controls().await;
    let (mut world, epoch_one, period_one) = move_to_first(world, &loopback, &before).await;
    assert_quiescent_controls(&world, &period_one, &epoch_one).await;

    let stopped = world.server.stop().await;
    let url = stopped.database_url().to_owned();
    assert!(
        stored_epoch(backend, &url).await.as_deref() == Some(epoch_one.as_str()),
        "the quiescent state stores the first epoch"
    );
    let epoch_back = same_host_round_trip(backend, &url, &epoch_one).await;

    world.server = stopped.start(FIRST).await;
    assert_restored_tokens(&world, &before, &period_one, &epoch_back).await;
}

#[tokio::test]
async fn sqlite_rollback_round_trip_refuses_pre_move_tokens() {
    rollback_round_trip(Backend::Sqlite).await;
}

#[tokio::test]
async fn postgres_rollback_round_trip_refuses_pre_move_tokens() {
    rollback_round_trip(Backend::Postgres).await;
}
