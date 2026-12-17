//! Helpers for tests: a real server on a loopback port, and WebAuthn software authenticators that
//! drive its ceremonies over HTTP. Compiled only with the `test-support` feature.
#![expect(
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    reason = "test helpers panic with a message on any unexpected state"
)]

use std::collections::HashMap;

use hatid::UserId;
use reqwest::StatusCode;
use reqwest::redirect::Policy;
use serde_json::{Value, json};
use sqlx::Connection as _;
use tokio::task::JoinHandle;
use url::Url;
use uuid::Uuid;
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse};

use crate::bootstrap::Bootstrap;
use crate::config::Config;
use crate::crypto::master_key::MasterKey;
use crate::store::PasskeyRow;
use crate::{AppState, build_state, web};

/// Which database backend a test server uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// A SQLite file in a fresh temporary data directory.
    Sqlite,
    /// PostgreSQL, in a fresh schema, from `HATID_TEST_POSTGRES_URL`.
    Postgres,
}

/// A running server on `127.0.0.1`, with its issuer set to `http://localhost:{port}`.
pub struct TestServer {
    /// The issuer URL, with a trailing `/`.
    pub base: Url,
    /// The state the server runs with, for reading the store directly.
    pub app_state: AppState,
    /// The one-hour setup link, present while no administrator exists.
    pub setup_link: Option<Url>,
    _data_dir: tempfile::TempDir,
    task: JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestServer {
    /// Starts a server on a fresh loopback port and a fresh database. Returns `None` for
    /// [`Backend::Postgres`] when `HATID_TEST_POSTGRES_URL` is unset.
    pub async fn try_start(backend: Backend) -> Option<TestServer> {
        let data_dir = tempfile::tempdir().expect("create a temporary data directory");
        let database_url = match backend {
            Backend::Sqlite => format!("sqlite://{}/hatid.db?mode=rwc", data_dir.path().display()),
            Backend::Postgres => {
                let base = std::env::var("HATID_TEST_POSTGRES_URL").ok()?;
                postgres_schema_url(&base).await
            }
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let port = listener.local_addr().expect("bound address").port();
        let issuer = format!("http://localhost:{port}");
        let env = HashMap::from([
            (
                "HATID_DATA_DIR".to_owned(),
                data_dir.path().display().to_string(),
            ),
            ("HATID_ISSUER".to_owned(), issuer.clone()),
            ("HATID_DATABASE_URL".to_owned(), database_url),
        ]);
        let config = Config::load(None, &env).expect("test configuration");
        let master =
            MasterKey::load_or_create(&config.data_dir, None).expect("create a master key");
        let (app_state, Bootstrap { setup_link, .. }) = build_state(config, master)
            .await
            .expect("bootstrap the test server");

        let router = web::router(app_state.clone());
        let task = tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, router).await {
                eprintln!("test server stopped: {err}");
            }
        });
        Some(TestServer {
            base: Url::parse(&format!("{issuer}/")).expect("issuer URL"),
            app_state,
            setup_link,
            _data_dir: data_dir,
            task,
        })
    }
}

/// Creates a fresh PostgreSQL schema and returns a `postgres:` URL that selects it.
async fn postgres_schema_url(base: &str) -> String {
    let schema = format!("t_{}", Uuid::new_v4().simple());
    let mut admin = sqlx::PgConnection::connect(base)
        .await
        .expect("connect to the test PostgreSQL server");
    // `schema` is `t_` plus a UUID generated just above, so it cannot carry SQL.
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&mut admin)
        .await
        .expect("create the test schema");
    let mut url = Url::parse(base).expect("HATID_TEST_POSTGRES_URL is a URL");
    url.query_pairs_mut()
        .append_pair("options[search_path]", &schema);
    url.into()
}

/// The token from the server's setup link.
pub fn setup_token(server: &TestServer) -> String {
    let link = server
        .setup_link
        .as_ref()
        .expect("a server without an administrator has a setup link");
    link.query_pairs()
        .find(|(key, _)| key == "token")
        .map(|(_, value)| value.into_owned())
        .expect("the setup link carries a token")
}

/// A client that keeps cookies and does not follow redirects.
fn cookie_client() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .redirect(Policy::none())
        .build()
        .expect("build an HTTP client")
}

/// A client with no cookie store that does not follow redirects.
pub fn plain_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .expect("build an HTTP client")
}

/// Posts `body` as JSON and returns the status and the parsed JSON response.
pub async fn post_json(
    client: &reqwest::Client,
    server: &TestServer,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = client
        .post(server.base.join(path).expect("request path"))
        .json(&body)
        .send()
        .await
        .expect("send the request");
    let status = response.status();
    let value = response.json::<Value>().await.unwrap_or(Value::Null);
    (status, value)
}

/// Creates the first administrator through `/setup/passkey/*`, registering a software passkey.
/// Returns the cookie-holding client that finished setup, and the passkey for later sign-ins.
pub async fn register_admin_with_soft_passkey(
    server: &TestServer,
    username: &str,
) -> (reqwest::Client, SoftPasskey) {
    let token = setup_token(server);
    let client = cookie_client();
    let (status, started) = post_json(
        &client,
        server,
        "/setup/passkey/start",
        json!({"token": token, "username": username, "display_name": username}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "setup start: {started}");
    let options: CreationChallengeResponse =
        serde_json::from_value(started["options"].clone()).expect("creation options");

    let mut passkey = SoftPasskey::new(true);
    let credential = passkey
        .do_registration(server.base.clone(), options)
        .expect("the software passkey registers");
    let (status, finished) = post_json(
        &client,
        server,
        "/setup/passkey/finish",
        json!({
            "token": token,
            "ceremony_id": started["ceremony_id"],
            "credential": credential,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "setup finish: {finished}");
    assert_eq!(finished["redirect"], "/");
    (client, passkey)
}

/// Registers a passkey for an existing user by running a registration ceremony directly against
/// the server's WebAuthn instance and storing the result. Enrollment pages arrive in a later plan.
pub async fn enroll_user_passkey(server: &TestServer, user: UserId) -> SoftPasskey {
    let webauthn = &server.app_state.webauthn;
    let (options, state) = webauthn
        .start_passkey_registration(user.0, "enrolled", "enrolled", None)
        .expect("start the registration");
    let mut passkey = SoftPasskey::new(true);
    let credential = passkey
        .do_registration(server.base.clone(), options)
        .expect("the software passkey registers");
    let stored = webauthn
        .finish_passkey_registration(&credential, &state)
        .expect("finish the registration");
    let row = PasskeyRow {
        id: Uuid::new_v4(),
        user_id: user,
        credential_id: web::encode_credential_id(stored.cred_id().as_slice()),
        passkey_json: serde_json::to_string(&stored).expect("serialize the passkey"),
        name: "test passkey".to_owned(),
        created_at: crate::store::now(),
        last_used_at: None,
    };
    server
        .app_state
        .store
        .add_passkey(&server.app_state.tenant.id, row)
        .await
        .expect("store the passkey");
    passkey
}

/// Signs in with `passkey` from a cookie-less client, asking for `/` afterwards.
pub async fn signin(server: &TestServer, passkey: &mut SoftPasskey) -> reqwest::Client {
    signin_with_return_to(server, passkey, "/").await.0
}

/// Signs in with `passkey` from a cookie-less client and returns the client holding the session,
/// with the redirect target the server chose for `return_to`.
pub async fn signin_with_return_to(
    server: &TestServer,
    passkey: &mut SoftPasskey,
    return_to: &str,
) -> (reqwest::Client, String) {
    let client = cookie_client();
    let (status, started) = post_json(
        &client,
        server,
        "/signin/passkey/start",
        json!({"return_to": return_to}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "sign-in start: {started}");

    // The server asks for a discoverable credential, so its allow-list is empty. A browser then
    // offers the authenticator's resident credentials. The software authenticator signs only with
    // a credential it holds, and it takes the first listed one it holds, so the harness lists every
    // passkey in the tenant in its place.
    let mut options = started["options"].clone();
    let known: Vec<Value> = server
        .app_state
        .store
        .all_passkeys(&server.app_state.tenant.id)
        .await
        .expect("list the tenant's passkeys")
        .into_iter()
        .map(|row| json!({"type": "public-key", "id": row.credential_id}))
        .collect();
    options["publicKey"]["allowCredentials"] = Value::Array(known);
    let options: RequestChallengeResponse =
        serde_json::from_value(options).expect("request options");

    let credential = passkey
        .do_authentication(server.base.clone(), options)
        .expect("the software passkey signs in");
    let (status, finished) = post_json(
        &client,
        server,
        "/signin/passkey/finish",
        json!({"ceremony_id": started["ceremony_id"], "credential": credential}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "sign-in finish: {finished}");
    let redirect = finished["redirect"]
        .as_str()
        .expect("the finish response names a redirect")
        .to_owned();
    (client, redirect)
}
