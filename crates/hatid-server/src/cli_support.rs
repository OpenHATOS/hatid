//! The command-line side of the client tests: a sign-in against a live server, with a signed-in
//! browser that follows the authorization redirect to the loopback listener and reports what it
//! received. Shared by this crate's integration tests and by `hatid-cli`'s tests. It is behind
//! `test-support-client`, which is the only test feature that compiles the client library, so
//! plain `test-support` consumers do not build it.
#![expect(
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    reason = "test helpers panic with a message on any unexpected state"
)]

use std::time::Duration;

use hatid::client::{ClientError, LoginOptions, TokenSet, login_loopback};
use hatid::{ADMIN_SCOPE, CLI_CLIENT_ID};
use reqwest::StatusCode;
use reqwest::header::{CONTENT_SECURITY_POLICY, LOCATION};
use tokio::task::JoinHandle;
use url::Url;

use crate::test_support::TestServer;

/// The policy the loopback pages must carry, written out here so the tests do not reuse the
/// constant under test.
pub const LOOPBACK_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// What the browser received from the loopback listener.
#[derive(Debug)]
pub struct Delivered {
    pub status: StatusCode,
    pub csp: Option<String>,
    pub body: String,
}

/// The options a command-line sign-in on `server` asks for: the `hatid-cli` client, with every
/// scope it may be granted, the admin scope included.
pub fn cli_login_options(server: &TestServer) -> LoginOptions {
    LoginOptions {
        issuer: server.base.clone(),
        client_id: CLI_CLIENT_ID.to_owned(),
        scopes: [
            "openid",
            "profile",
            "email",
            "groups",
            "offline_access",
            ADMIN_SCOPE,
        ]
        .map(str::to_owned)
        .into(),
    }
}

/// Plays the browser half of a loopback sign-in in a spawned task: it sends `authorize` with
/// `browser`, follows the redirect to the callback, and reports the callback page. `state`
/// replaces the `state` parameter of the authorization request when it is set.
pub fn spawn_loopback_browser(
    browser: reqwest::Client,
    mut authorize: Url,
    state: Option<&str>,
) -> JoinHandle<Result<Delivered, String>> {
    if let Some(state) = state {
        let pairs: Vec<(String, String)> = authorize
            .query_pairs()
            .map(|(key, value)| {
                let value = if key == "state" {
                    state.to_owned()
                } else {
                    value.into_owned()
                };
                (key.into_owned(), value)
            })
            .collect();
        authorize.query_pairs_mut().clear().extend_pairs(pairs);
    }
    tokio::spawn(async move {
        let redirect = browser
            .get(authorize)
            .send()
            .await
            .map_err(|err| format!("the authorization request failed: {err}"))?;
        if redirect.status() != StatusCode::FOUND {
            return Err(format!(
                "the authorization request answered {}",
                redirect.status()
            ));
        }
        let location = redirect
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .ok_or("the redirect has no Location header")?;
        let callback = Url::parse(location).map_err(|err| err.to_string())?;

        let page = browser
            .get(callback)
            .send()
            .await
            .map_err(|err| format!("the callback request failed: {err}"))?;
        let status = page.status();
        let csp = page
            .headers()
            .get(CONTENT_SECURITY_POLICY)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = page.text().await.map_err(|err| err.to_string())?;
        Ok(Delivered { status, csp, body })
    })
}

/// Runs the command-line sign-in against `server`, with `browser` holding the signed-in session.
/// Returns the sign-in's result and what the browser received, with the browser task awaited.
pub async fn sign_in_as_cli(
    server: &TestServer,
    browser: &reqwest::Client,
    state: Option<&str>,
) -> (Result<TokenSet, ClientError>, Result<Delivered, String>) {
    let options = cli_login_options(server);
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let browser = browser.clone();
    let state = state.map(str::to_owned);
    let login = login_loopback(&options, move |authorize| {
        let task = spawn_loopback_browser(browser, authorize.clone(), state.as_deref());
        let _ = sender.send(task);
        Ok(())
    });
    let result = tokio::time::timeout(Duration::from_secs(60), login)
        .await
        .expect("the sign-in finishes within a minute");
    let delivered = match receiver.await {
        Ok(task) => task
            .await
            .unwrap_or_else(|err| Err(format!("the browser task failed: {err}"))),
        Err(_) => Err("the browser was never opened".to_owned()),
    };
    (result, delivered)
}

/// Signs in as the command-line client, with `browser` signed in, and returns the tokens. The
/// callback page must have been delivered: 200, the loopback policy, and the closing text.
pub async fn cli_login(server: &TestServer, browser: &reqwest::Client) -> TokenSet {
    let (result, delivered) = sign_in_as_cli(server, browser, None).await;
    let delivered = delivered.expect("the browser received the callback");
    assert_loopback_page(&delivered, StatusCode::OK, "You can close this tab.");
    result.expect("the loopback sign-in succeeds")
}

/// Checks a loopback page: its status, the global policy header, and a text it must contain.
pub fn assert_loopback_page(delivered: &Delivered, status: StatusCode, text: &str) {
    assert_eq!(delivered.status, status, "{}", delivered.body);
    assert_eq!(
        delivered.csp.as_deref(),
        Some(LOOPBACK_POLICY),
        "the loopback page carries the global policy"
    );
    assert!(delivered.body.contains(text), "{}", delivered.body);
}
