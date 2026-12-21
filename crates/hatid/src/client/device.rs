//! The OAuth 2.0 device authorization grant (RFC 8628) as a typed client call.
//!
//! [`login_device`] asks the issuer for a device code and a human user code, hands exactly one
//! [`DevicePrompt`] to the caller, and then polls the token endpoint until the person approves, the
//! grant is refused, or its lifetime ends. It opens no browser and no listener, and it never
//! restarts on its own. Discovery and the transport rules are the ones the loopback sign-in uses.
//! Only the verification URI and the user code reach the caller: the device code stays in this
//! module, and no server text reaches an error message.

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::time::{Duration as StdDuration, Instant};

use reqwest::header::CONTENT_TYPE;
use serde::Deserialize;
use time::{Duration, OffsetDateTime};
use url::Url;

use super::login::{FORM, LoginOptions, endpoint, fetch_discovery, form_body, validate_discovery};
use super::{ClientError, HTTP_TIMEOUT, HttpClients, TokenSet, check_base, http_client};
use crate::oidc::{Discovery, OAuthError, TokenResponse};

/// The grant type of the device flow, as RFC 8628 §3.4 names it. Discovery must advertise it.
pub(crate) const DEVICE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// RFC 8628 §3.2: the interval when the device authorization response omits it.
const DEFAULT_INTERVAL: u64 = 5;
/// RFC 8628 §3.5: what each `slow_down` adds to the interval.
const SLOW_DOWN_STEP: u64 = 5;
/// The longest device grant the server issues (policy C1).
const MAX_LIFETIME: u64 = 600;
/// The longest interval accepted from the server.
const MAX_INTERVAL: u64 = 600;
/// Consecutive transport timeouts tolerated. The next one after these stops the sign-in with
/// `Unreachable`, so at most `MAX_TIMEOUTS + 1` requests in a row time out.
const MAX_TIMEOUTS: u32 = 3;
/// The longest access token lifetime accepted from a device token response.
const MAX_ACCESS_LIFETIME: u64 = 86_400;
const MAX_USER_CODE: usize = 32;
const MAX_DEVICE_CODE: usize = 512;
/// The OAuth error codes that map to fixed text. Any other code becomes `Unexpected`.
const REJECTED_CODES: [&str; 6] = [
    "invalid_client",
    "invalid_grant",
    "invalid_request",
    "invalid_scope",
    "unauthorized_client",
    "unsupported_grant_type",
];

/// What the person must do to approve the sign-in: open the verification URI and enter the user code.
///
/// `Debug` hides the user code. The device code is not part of this type.
#[derive(Clone)]
pub struct DevicePrompt {
    verification_uri: String,
    user_code: String,
    expires_in: StdDuration,
}

impl DevicePrompt {
    /// The address the person opens. It has passed the issuer's origin and path rules.
    #[must_use]
    pub fn verification_uri(&self) -> &str {
        &self.verification_uri
    }

    /// The code the person enters at the verification URI: ASCII letters, digits and hyphens only.
    #[must_use]
    pub fn user_code(&self) -> &str {
        &self.user_code
    }

    /// How long the code stays valid, counted from when the server issued it.
    #[must_use]
    pub fn expires_in(&self) -> StdDuration {
        self.expires_in
    }
}

impl fmt::Debug for DevicePrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevicePrompt")
            .field("verification_uri", &self.verification_uri)
            .field("user_code", &"[redacted]")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// Why a device sign-in stopped. Each variant has fixed text, so no server text is ever part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceFailure {
    /// The person refused the sign-in (`access_denied`).
    AccessDenied,
    /// The grant's lifetime ended before approval: the server said so, or this client's deadline passed.
    Expired,
    /// The server refused the request with one of the fixed OAuth error codes named here.
    Rejected(&'static str),
    /// The server answered HTTP 429, so the client stops rather than retry.
    RateLimited,
    /// The server did not answer in time, on every attempt allowed.
    Unreachable,
    /// The connection failed before the server answered.
    Transport,
    /// A device response breaks the protocol: a missing field, an out-of-range value, or a bad token.
    Malformed,
    /// The server answered with a status or an error code outside the protocol.
    Unexpected,
}

impl fmt::Display for DeviceFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessDenied => f.write_str("the sign-in was denied"),
            Self::Expired => f.write_str("the device sign-in expired before it was approved"),
            Self::Rejected(code) => write!(f, "the server refused the request ({code})"),
            Self::RateLimited => f.write_str("the server is limiting requests; try again later"),
            Self::Unreachable => f.write_str("the server did not answer in time"),
            Self::Transport => f.write_str("the server could not be reached"),
            Self::Malformed => f.write_str("the server's response is not a valid device response"),
            Self::Unexpected => {
                f.write_str("the server answered in a way the sign-in does not accept")
            }
        }
    }
}

/// A device grant the server issued, checked and ready for exactly one prompt.
pub(crate) struct Grant {
    pub(crate) device_code: String,
    pub(crate) interval: u64,
    pub(crate) deadline: Instant,
    pub(crate) prompt: DevicePrompt,
}

/// The device authorization response (RFC 8628 §3.2), as the server writes it. Unknown fields are ignored.
#[derive(Deserialize)]
pub(crate) struct Authorization {
    device_code: String,
    user_code: String,
    verification_uri: String,
    expires_in: u64,
    #[serde(default)]
    interval: Option<u64>,
}

/// One answer from the token endpoint, reduced to what the poll loop decides on.
#[derive(Clone)]
pub(crate) enum PollAnswer {
    /// The person approved: the token response, not yet validated.
    Token(TokenResponse),
    /// `authorization_pending`: keep waiting at the same interval.
    Pending,
    /// `slow_down`: keep waiting, with a longer interval.
    SlowDown,
    /// The request timed out before any answer.
    NoAnswer,
    /// Stop the sign-in with this failure.
    Failed(DeviceFailure),
}

impl fmt::Debug for PollAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(_) => f.write_str("Token([redacted])"),
            Self::Pending => f.write_str("Pending"),
            Self::SlowDown => f.write_str("SlowDown"),
            Self::NoAnswer => f.write_str("NoAnswer"),
            Self::Failed(failure) => write!(f, "Failed({failure:?})"),
        }
    }
}

/// Signs in with the device grant (RFC 8628) and returns the tokens.
///
/// The call asks the issuer for a device code and a user code, and calls `prompt` once with the
/// verification URI and the user code. Only then does it poll. The poll waits the server's interval
/// before the first request and after each answer, and stops at the lifetime the server gave.
///
/// The issuer, its endpoints and the verification URI must pass the same checks as the loopback
/// sign-in: `https`, or `http` on a loopback host, the issuer's origin and path, and no user
/// information, query or fragment. Discovery must advertise the device grant and an endpoint before
/// anything is sent. No redirect is followed, and no browser or listener is started.
///
/// # Errors
/// Returns [`ClientError::UnsafeUrl`] or [`ClientError::Discovery`] when the issuer, its metadata or
/// the verification URI break the rules, before the prompt is shown. Returns
/// [`ClientError::DeviceSignIn`] when the server stops the sign-in, with a fixed [`DeviceFailure`].
/// Returns [`ClientError::InvalidScope`] for an empty or invalid scope request. An error from `prompt`
/// is returned as is, and no poll is sent.
pub async fn login_device(
    opts: &LoginOptions,
    prompt: impl FnOnce(&DevicePrompt) -> Result<(), ClientError>,
) -> Result<TokenSet, ClientError> {
    device_sign_in(opts, prompt, &SystemClock, HTTP_TIMEOUT).await
}

/// The sign-in with an injected clock and request timeout. `login_device` uses the system clock and
/// the HTTP timeout; tests inject a virtual clock and a short timeout.
pub(crate) async fn device_sign_in<C: DeviceClock>(
    opts: &LoginOptions,
    prompt: impl FnOnce(&DevicePrompt) -> Result<(), ClientError>,
    clock: &C,
    request_timeout: StdDuration,
) -> Result<TokenSet, ClientError> {
    check_base(&opts.issuer, "issuer URL")?;
    let scope = canonical_scope(&opts.scopes)?;
    let http = http_client()?;
    // Every request has its own deadline: discovery and the start request use `request_timeout`
    // as well, so no unbounded network wait precedes the device lifetime.
    let document = fetch_discovery(&http, &opts.issuer, request_timeout)
        .await
        .map_err(device_request_error)?;
    let token_url = validate_discovery(&opts.issuer, &document)?.token;
    let device_url = device_endpoint(&opts.issuer, &document)?;

    let started = clock.now();
    let answer =
        request_authorization(&http, &device_url, &opts.client_id, &scope, request_timeout).await?;
    let grant = Grant::from_answer(answer, &opts.issuer, started)?;
    prompt(&grant.prompt)?;

    let poller = HttpPoller {
        http: &http,
        token: &token_url,
        client_id: &opts.client_id,
        device_code: &grant.device_code,
        timeout: request_timeout,
    };
    run_poll(&poller, clock, grant.deadline, grant.interval, &scope).await
}

/// The device authorization endpoint, once discovery has passed the issuer rules, the device grant is
/// advertised, and the endpoint is under the issuer's origin and path.
pub(crate) fn device_endpoint(issuer: &Url, document: &Discovery) -> Result<Url, ClientError> {
    validate_discovery(issuer, document)?;
    if !document
        .grant_types_supported
        .iter()
        .any(|grant| grant == DEVICE_GRANT_TYPE)
    {
        return Err(ClientError::Discovery(
            "it does not advertise the device grant".to_owned(),
        ));
    }
    let Some(text) = document.device_authorization_endpoint.as_deref() else {
        return Err(ClientError::Discovery(
            "it does not advertise a device authorization endpoint".to_owned(),
        ));
    };
    endpoint(text, issuer, "device authorization endpoint")
}

/// The canonical scope request: each entry a valid RFC 6749 scope token, sorted, de-duplicated, and
/// joined with single spaces. The same string is sent and is the fallback scope of the response.
pub(crate) fn canonical_scope(scopes: &[String]) -> Result<String, ClientError> {
    let mut set = BTreeSet::new();
    for scope in scopes {
        if scope.is_empty() {
            return Err(ClientError::InvalidScope("a scope is empty"));
        }
        if !scope.bytes().all(is_scope_byte) {
            return Err(ClientError::InvalidScope(
                "a scope has a character that is not allowed",
            ));
        }
        set.insert(scope.as_str());
    }
    if set.is_empty() {
        return Err(ClientError::InvalidScope("no scope was requested"));
    }
    Ok(set.into_iter().collect::<Vec<_>>().join(" "))
}

/// RFC 6749 §3.3: `%x21 / %x23-5B / %x5D-7E`.
fn is_scope_byte(byte: u8) -> bool {
    byte == 0x21 || (0x23..=0x5B).contains(&byte) || (0x5D..=0x7E).contains(&byte)
}

/// Whether `text` may be shown to a person as a user code: 1 to 32 ASCII letters, digits or hyphens.
pub(crate) fn is_safe_user_code(text: &str) -> bool {
    (1..=MAX_USER_CODE).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// A device code is 1 to 512 visible ASCII characters. It is opaque and never shown.
fn is_device_code(text: &str) -> bool {
    (1..=MAX_DEVICE_CODE).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_graphic())
}

fn malformed_answer() -> ClientError {
    ClientError::DeviceSignIn(DeviceFailure::Malformed)
}

fn expired() -> ClientError {
    ClientError::DeviceSignIn(DeviceFailure::Expired)
}

impl Grant {
    /// Checks a device authorization response and builds the prompt. `started` is when the request
    /// was sent, so the deadline is never later than the server's own.
    pub(crate) fn from_answer(
        answer: Authorization,
        issuer: &Url,
        started: Instant,
    ) -> Result<Self, ClientError> {
        if !is_device_code(&answer.device_code)
            || !is_safe_user_code(&answer.user_code)
            || !(1..=MAX_LIFETIME).contains(&answer.expires_in)
        {
            return Err(malformed_answer());
        }
        let interval = match answer.interval {
            None => DEFAULT_INTERVAL,
            Some(seconds) if (1..=MAX_INTERVAL).contains(&seconds) => seconds,
            Some(_) => return Err(malformed_answer()),
        };
        let verification = endpoint(&answer.verification_uri, issuer, "verification URI")?;
        let lifetime = StdDuration::from_secs(answer.expires_in);
        Ok(Self {
            device_code: answer.device_code,
            interval,
            deadline: started + lifetime,
            prompt: DevicePrompt {
                verification_uri: verification.to_string(),
                user_code: answer.user_code,
                expires_in: lifetime,
            },
        })
    }
}

/// Maps one token endpoint answer. A 2xx answer is a token response; any other answer must carry a
/// fixed OAuth error code, and only the codes in the table are named. Descriptions, bodies and
/// unknown codes never reach the result.
pub(crate) fn decode_poll(status: u16, body: &[u8]) -> PollAnswer {
    if (200..300).contains(&status) {
        return match serde_json::from_slice::<TokenResponse>(body) {
            Ok(response) => PollAnswer::Token(response),
            Err(_) => PollAnswer::Failed(DeviceFailure::Malformed),
        };
    }
    if status == 429 {
        return PollAnswer::Failed(DeviceFailure::RateLimited);
    }
    let Ok(error) = serde_json::from_slice::<OAuthError>(body) else {
        return PollAnswer::Failed(DeviceFailure::Unexpected);
    };
    match error.error.as_str() {
        "authorization_pending" => PollAnswer::Pending,
        "slow_down" => PollAnswer::SlowDown,
        "access_denied" => PollAnswer::Failed(DeviceFailure::AccessDenied),
        "expired_token" => PollAnswer::Failed(DeviceFailure::Expired),
        code => PollAnswer::Failed(
            REJECTED_CODES
                .iter()
                .copied()
                .find(|known| *known == code)
                .map_or(DeviceFailure::Unexpected, DeviceFailure::Rejected),
        ),
    }
}

/// Builds the token set of a device sign-in. The response must be a bearer token with a non-empty
/// access token and a bounded lifetime. A response without a scope keeps `requested`, the canonical
/// scope that was sent, as RFC 6749 §5.1 allows.
pub(crate) fn token_set_from_device(
    response: TokenResponse,
    requested: &str,
    now: OffsetDateTime,
) -> Result<TokenSet, ClientError> {
    // An access token is a single visible-ASCII token: blank, spaced or control-character values
    // are refused, not stored.
    if response.access_token.is_empty()
        || !response
            .access_token
            .bytes()
            .all(|byte| byte.is_ascii_graphic())
        || !response.token_type.eq_ignore_ascii_case("bearer")
        || !(1..=MAX_ACCESS_LIFETIME).contains(&response.expires_in)
    {
        return Err(malformed_answer());
    }
    // A scope that is present must name at least one scope token. A blank one is refused, not
    // replaced by the requested scope: present-but-blank is a protocol violation, not an omission.
    let scope = match response.scope {
        None => requested.to_owned(),
        Some(scope)
            if !scope.trim().is_empty()
                && scope
                    .bytes()
                    .all(|byte| byte == b' ' || is_scope_byte(byte)) =>
        {
            scope
        }
        Some(_) => return Err(malformed_answer()),
    };
    let seconds = i64::try_from(response.expires_in).map_err(|_| malformed_answer())?;
    Ok(TokenSet {
        access_token: response.access_token,
        refresh_token: response.refresh_token.filter(|token| !token.is_empty()),
        id_token: response.id_token.filter(|token| !token.is_empty()),
        expires_at: now + Duration::seconds(seconds),
        scope,
    })
}

/// One request to the token endpoint.
pub(crate) trait Poller {
    /// Sends one token request and returns its answer.
    fn poll(&self) -> impl Future<Output = PollAnswer> + Send;
}

/// The time the poll loop uses. The system clock sleeps for real. Tests inject a clock that moves
/// only when asked, so the timeline is exact and no test depends on the wall clock.
pub(crate) trait DeviceClock: Sync {
    /// The monotonic time now.
    fn now(&self) -> Instant;
    /// Waits for `duration`.
    fn sleep(&self, duration: StdDuration) -> impl Future<Output = ()> + Send;
    /// Completes when `deadline` is reached. A request still pending then is abandoned.
    fn reached(&self, deadline: Instant) -> impl Future<Output = ()> + Send;
}

struct SystemClock;

impl DeviceClock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, duration: StdDuration) -> impl Future<Output = ()> + Send {
        tokio::time::sleep(duration)
    }

    fn reached(&self, deadline: Instant) -> impl Future<Output = ()> + Send {
        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline))
    }
}

/// Waits `seconds`, or until the deadline if that comes first. An exhausted lifetime is an error.
async fn pause<C: DeviceClock>(
    clock: &C,
    deadline: Instant,
    seconds: u64,
) -> Result<(), ClientError> {
    let remaining = deadline.saturating_duration_since(clock.now());
    if remaining.is_zero() {
        return Err(expired());
    }
    clock
        .sleep(StdDuration::from_secs(seconds).min(remaining))
        .await;
    Ok(())
}

/// RFC 8628 §3.5. Waits an interval before the first request and after each answer. Continues only
/// on `authorization_pending`, `slow_down`, and transport timeouts. Each timeout doubles the interval,
/// and more than `MAX_TIMEOUTS` in a row stop the sign-in. A pending or slow-down answer resets the
/// run. Every other answer stops the sign-in. The deadline is checked before each request, while a
/// request is in flight, and after each answer.
pub(crate) async fn run_poll<P: Poller, C: DeviceClock>(
    poller: &P,
    clock: &C,
    deadline: Instant,
    interval: u64,
    scope: &str,
) -> Result<TokenSet, ClientError> {
    let mut interval = interval;
    let mut timeouts = 0_u32;
    pause(clock, deadline, interval).await?;
    loop {
        if clock.now() >= deadline {
            return Err(expired());
        }
        let answer = tokio::select! {
            biased;
            answer = poller.poll() => answer,
            () = clock.reached(deadline) => return Err(expired()),
        };
        if clock.now() >= deadline {
            return Err(expired());
        }
        match answer {
            PollAnswer::Token(response) => {
                return token_set_from_device(response, scope, OffsetDateTime::now_utc());
            }
            PollAnswer::Pending => timeouts = 0,
            PollAnswer::SlowDown => {
                interval = interval.saturating_add(SLOW_DOWN_STEP);
                timeouts = 0;
            }
            PollAnswer::NoAnswer => {
                timeouts += 1;
                if timeouts > MAX_TIMEOUTS {
                    return Err(ClientError::DeviceSignIn(DeviceFailure::Unreachable));
                }
                interval = interval.saturating_mul(2);
            }
            PollAnswer::Failed(failure) => return Err(ClientError::DeviceSignIn(failure)),
        }
        pause(clock, deadline, interval).await?;
    }
}

/// The token endpoint, polled over HTTP. The device code is sent only to that endpoint.
struct HttpPoller<'a> {
    http: &'a HttpClients,
    token: &'a Url,
    client_id: &'a str,
    device_code: &'a str,
    timeout: StdDuration,
}

impl Poller for HttpPoller<'_> {
    fn poll(&self) -> impl Future<Output = PollAnswer> + Send {
        let body = form_body(&[
            ("client_id", self.client_id),
            ("grant_type", DEVICE_GRANT_TYPE),
            ("device_code", self.device_code),
        ]);
        let request = self
            .http
            .for_url(self.token)
            .post(self.token.clone())
            .header(CONTENT_TYPE, FORM)
            .body(body)
            .timeout(self.timeout)
            .send();
        async move { answer_of(request.await).await }
    }
}

async fn answer_of(result: Result<reqwest::Response, reqwest::Error>) -> PollAnswer {
    let response = match result {
        Ok(response) => response,
        Err(error) => return transport_answer(&error),
    };
    let status = response.status().as_u16();
    match response.bytes().await {
        Ok(body) => decode_poll(status, &body),
        Err(error) => transport_answer(&error),
    }
}

fn transport_answer(error: &reqwest::Error) -> PollAnswer {
    if error.is_timeout() {
        PollAnswer::NoAnswer
    } else {
        PollAnswer::Failed(DeviceFailure::Transport)
    }
}

/// The device authorization request (RFC 8628 §3.1). Transport errors are reduced to fixed failures,
/// so no URL or reqwest text reaches a message.
async fn request_authorization(
    http: &HttpClients,
    endpoint: &Url,
    client_id: &str,
    scope: &str,
    timeout: StdDuration,
) -> Result<Authorization, ClientError> {
    let body = form_body(&[("client_id", client_id), ("scope", scope)]);
    let response = http
        .for_url(endpoint)
        .post(endpoint.clone())
        .header(CONTENT_TYPE, FORM)
        .body(body)
        .timeout(timeout)
        .send()
        .await
        .map_err(|error| ClientError::DeviceSignIn(transport_failure(&error)))?;
    let status = response.status().as_u16();
    let bytes = response
        .bytes()
        .await
        .map_err(|error| ClientError::DeviceSignIn(transport_failure(&error)))?;
    if (200..300).contains(&status) {
        return serde_json::from_slice(&bytes).map_err(|_| malformed_answer());
    }
    match decode_poll(status, &bytes) {
        PollAnswer::Failed(failure) => Err(ClientError::DeviceSignIn(failure)),
        _ => Err(ClientError::DeviceSignIn(DeviceFailure::Unexpected)),
    }
}

/// Discovery failures during a device sign-in: a transport error is reduced to its fixed failure, so no
/// URL or reqwest text reaches a message. Refusals from the checks pass through unchanged.
fn device_request_error(error: ClientError) -> ClientError {
    match error {
        ClientError::Http(transport) => ClientError::DeviceSignIn(transport_failure(&transport)),
        ClientError::Json(_) => ClientError::DeviceSignIn(DeviceFailure::Malformed),
        other => other,
    }
}

fn transport_failure(error: &reqwest::Error) -> DeviceFailure {
    if error.is_timeout() {
        DeviceFailure::Unreachable
    } else {
        DeviceFailure::Transport
    }
}
