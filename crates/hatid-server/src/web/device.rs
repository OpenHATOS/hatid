//! The browser confirmation for the device grant (issue 22, checkpoint 3): `GET /device`, `POST /device` and
//! `POST /device/decision`.
//!
//! A signed-in person types the code their device showed, reads the app and the exact permissions, and chooses Allow
//! or Deny. A visit never acts on a code: `GET /device` takes no query and shows a form. `POST /device` normalises one
//! submitted code, looks up its live pending grant, and writes one one-use confirmation ceremony before it shows the
//! prompt. `POST /device/decision` takes that ceremony once and passes its bound facts to the store, which checks the
//! grant, client, user, session and generation under its own locks. Allow is offered only for a request the server
//! can approve as displayed; otherwise the prompt offers Deny only, and a forged Allow is refused.
//!
//! Every response is `no-store` with a same-origin referrer. Every browser POST passes the IP gate before its body is
//! read, then requires the issuer's own `Origin`, then a live session, then one charge to the account bucket, and only
//! then looks at the submitted fields. No page, URL, redirect or log carries a user code or a device code.

use askama::Template;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::account::current_session_id;
use super::setup::no_store;
use super::{message_page, render, same_origin};
use crate::AppState;
use crate::rate_limit::{self, Refusal, THROTTLED_MESSAGE};
use crate::session::SessionUser;
use crate::store::DEVICE_CODE_GRANT;
use crate::store::{
    ApprovalVariant, CeremonyRow, DeviceConfirmation, DeviceDecision, DeviceDecisionOutcome,
    DeviceGrantIdentity, granted_scopes, normalise_user_code, now, requests_admin,
};
use hatid::{ADMIN_SCOPE, ADMINS_GROUP, TenantId};

/// Where a visitor without a session is sent: passkey sign-in, which returns to the code form and nothing else.
const SIGNIN_FOR_DEVICE: &str = "/signin?return_to=%2Fdevice";
/// The ceremony kind that marks a one-use device confirmation. Other ceremonies never match it.
const CONFIRMATION_KIND: &str = "device_confirm";
/// How long a prompt stays decidable. Never later than the grant itself.
const CONFIRMATION_TTL: Duration = Duration::minutes(5);
/// The largest form either POST reads. A code form is a few dozen bytes, and a decision form is a UUID and a word.
const MAX_FORM: usize = 1024;
/// Expired ceremonies one request reaps at most, so cleanup cost stays bounded.
const REAP_BATCH: u32 = 100;
/// The form media type both POST routes require.
const FORM_TYPE: &str = "application/x-www-form-urlencoded";
/// The fixed text of a refused request from another origin.
const CROSS_ORIGIN: &str =
    "This request did not come from this server's own pages, so it was refused.";
/// The fixed text of every refused code: unknown, expired, decided, consumed, foreign or malformed.
const CODE_REFUSED: &str =
    "That code is not valid or has expired. Check the code on your device and try again.";
/// The fixed text of every refused decision: unknown, replayed, stale, mismatched or forged.
const DECISION_REFUSED: &str =
    "This request is no longer valid. Start the sign-in again on your device to get a new code.";

/// The code form a signed-in person sees first.
#[derive(Template)]
#[template(path = "device.html")]
struct CodePage {
    username: String,
}

/// The confirmation prompt. It shows the app, its identifier and the exact permissions, and carries only the opaque
/// ceremony ID.
#[derive(Template)]
#[template(path = "device_confirm.html")]
struct ConfirmPage {
    username: String,
    client_name: String,
    client_id: String,
    permissions: Vec<String>,
    has_openid: bool,
    omitted_admin: bool,
    can_allow: bool,
    confirmation: String,
}

/// Which approval a prompt displayed. The store takes the matching variant only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Shown {
    /// The full requested scope.
    Strict,
    /// The requested scope without `hatid:admin`, shown to a non-member who asked for it.
    WithoutAdmin,
}

impl Shown {
    fn variant(self) -> ApprovalVariant {
        match self {
            Shown::Strict => ApprovalVariant::Strict,
            Shown::WithoutAdmin => ApprovalVariant::WithoutAdmin,
        }
    }
}

/// The facts one confirmation ceremony is bound to, stored as its `state_json`. It holds the grant's device-code hash
/// (never a raw code) and the session's hash, and it has no `Debug`.
#[derive(Serialize, Deserialize)]
struct StoredConfirmation {
    device_code_hash: String,
    client_id: String,
    user_id: Uuid,
    session_hash: String,
    session_public_id: Uuid,
    auth_time: String,
    generation: i64,
    shown: Shown,
    can_allow: bool,
    expires_at: String,
}

/// A stored confirmation rebuilt for the store, with its displayed facts.
struct Bound {
    confirmation: DeviceConfirmation,
    shown: Shown,
    can_allow: bool,
}

/// What a prompt may offer for one pending grant: the variant shown, whether Allow is offered, and the permissions
/// listed on the page.
struct Plan {
    shown: Shown,
    can_allow: bool,
    permissions: Vec<String>,
    omitted_admin: bool,
}

/// Works out what a prompt may offer. Pure. The full requested scope is offered only when the server would grant
/// exactly that scope. A non-member who asked for `hatid:admin` may be offered the request without that one scope,
/// and only when every other scope is still granted and the admin scope is still registered. Anything else is
/// Deny only.
fn plan(allowed: &[String], requested: &str, admin: bool, admits_grant: bool) -> Plan {
    let listed = |scopes: &str| {
        scopes
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    if !admits_grant {
        return Plan {
            shown: Shown::Strict,
            can_allow: false,
            permissions: listed(requested),
            omitted_admin: false,
        };
    }
    let strict = granted_scopes(allowed, requested, admin).join(" ");
    if !requested.is_empty() && strict == requested {
        return Plan {
            shown: Shown::Strict,
            can_allow: true,
            permissions: listed(requested),
            omitted_admin: false,
        };
    }
    if !admin && requests_admin(requested) && allowed.iter().any(|scope| scope == ADMIN_SCOPE) {
        let rest: Vec<&str> = requested
            .split_whitespace()
            .filter(|scope| *scope != ADMIN_SCOPE)
            .collect();
        let rest = rest.join(" ");
        if !rest.is_empty() && granted_scopes(allowed, &rest, false).join(" ") == rest {
            return Plan {
                shown: Shown::WithoutAdmin,
                can_allow: true,
                permissions: listed(&rest),
                omitted_admin: true,
            };
        }
    }
    Plan {
        shown: Shown::Strict,
        can_allow: false,
        permissions: listed(requested),
        omitted_admin: false,
    }
}

/// Marks a device response `no-store` with a same-origin referrer, so the forms on it send the origin the check needs.
fn device_response(response: Response) -> Response {
    let mut response = no_store(response);
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    response
}

/// Sends a visitor without a session to passkey sign-in, which returns to `/device` with no query.
fn sign_in_again() -> Response {
    device_response(Redirect::to(SIGNIN_FOR_DEVICE).into_response())
}

/// The fixed page for a refused code.
fn code_refused() -> Response {
    device_response(message_page(
        StatusCode::BAD_REQUEST,
        "Code not accepted",
        CODE_REFUSED,
    ))
}

/// The fixed page for a refused decision.
fn decision_refused() -> Response {
    device_response(message_page(
        StatusCode::BAD_REQUEST,
        "Request not completed",
        DECISION_REFUSED,
    ))
}

/// The page for a request from another origin.
fn cross_origin() -> Response {
    device_response(message_page(
        StatusCode::FORBIDDEN,
        "Request refused",
        CROSS_ORIGIN,
    ))
}

/// A generic failure page with a fixed context label in the log. The underlying error is never logged or shown, since
/// a store error can carry database detail.
fn failed(context: &'static str) -> Response {
    tracing::error!(context, "device request could not finish");
    device_response(message_page(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Something went wrong",
        "The server could not finish this request. Try again.",
    ))
}

/// The page for a refused charge: the fixed throttle text with a positive `Retry-After`, or a generic failure that
/// spends nothing.
fn refused_charge(refusal: Refusal) -> Response {
    match refusal {
        Refusal::Throttled(seconds) => {
            let mut response = message_page(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many attempts",
                THROTTLED_MESSAGE,
            );
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
            device_response(response)
        }
        Refusal::Failed => device_response(failed("rate-limit charge")),
    }
}

/// Runs the IP gate on `POST` only, before any body is read. `GET` and other methods are not charged.
pub async fn gate_posts(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if request.method() == Method::POST {
        return rate_limit::ip_gate(State(state), request, next).await;
    }
    next.run(request).await
}

/// `GET /device`: the code form for a signed-in person. It takes no query, names no code, and changes nothing.
pub async fn page(user: Option<SessionUser>) -> Response {
    let Some(user) = user else {
        return sign_in_again();
    };
    device_response(render(
        StatusCode::OK,
        &CodePage {
            username: user.username,
        },
    ))
}

/// `POST /device`: normalises one submitted code, looks up its live pending grant, and shows the prompt that binds
/// one confirmation ceremony to it.
pub async fn submit_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: Option<SessionUser>,
    body: Body,
) -> Response {
    if !same_origin(&state, &headers) {
        return cross_origin();
    }
    let Some(user) = user else {
        return sign_in_again();
    };
    if let Err(refusal) = rate_limit::charge_account(&state, &user.user_id).await {
        return refused_charge(refusal);
    }
    let pairs = match read_form(&headers, body).await {
        Ok(pairs) => pairs,
        Err(response) => return device_response(response),
    };
    let Some(code) = exactly(&pairs, &["user_code"]) else {
        return code_refused();
    };
    let Some(canonical) = normalise_user_code(code[0]) else {
        return code_refused();
    };
    let shown = show_prompt(&state, &user, &canonical).await;
    device_response(shown.unwrap_or_else(|response| response))
}

/// Reaps a bounded batch of expired device confirmations. Best effort, and run before the prompt's final
/// pre-insert clock: a failure is logged and never reported, and the next request tries again.
async fn reap_expired(state: &AppState, tenant: &TenantId) {
    if state
        .store
        .delete_expired_ceremonies(tenant, now(), REAP_BATCH)
        .await
        .is_err()
    {
        tracing::warn!("cannot reap expired device confirmations");
    }
}

// The prompt's test-only clock seam: the two expiry judgments of one prompt render, pinnable per test thread.
#[cfg(test)]
thread_local! {
    /// The boundary a test pinned for the prompt's pre-insert expiry guard, on its own thread. `None` samples
    /// the clock. The pin dies with the calling test's thread, so concurrent tests never share one.
    static PINNED_PROMPT_AT: std::cell::Cell<Option<OffsetDateTime>> =
        const { std::cell::Cell::new(None) };
    /// The boundary a test pinned for the prompt's re-check after the awaited ceremony write.
    static PINNED_PROMPT_AFTER_PUT: std::cell::Cell<Option<OffsetDateTime>> =
        const { std::cell::Cell::new(None) };
}

/// The instant the prompt's pre-insert expiry guard and the ceremony lifetime sample: a test's pinned boundary
/// on the calling thread, or otherwise a fresh reading of the store clock. Production never pins.
fn prompt_at() -> OffsetDateTime {
    #[cfg(test)]
    {
        if let Some(at) = PINNED_PROMPT_AT.get() {
            return at;
        }
    }
    now()
}

/// The instant the prompt's re-check after the awaited ceremony write samples: a test's pinned boundary on the
/// calling thread, or otherwise a fresh reading of the store clock. Production never pins.
fn prompt_at_after_put() -> OffsetDateTime {
    #[cfg(test)]
    {
        if let Some(at) = PINNED_PROMPT_AFTER_PUT.get() {
            return at;
        }
    }
    now()
}

/// Pins (or clears, with `None`) the prompt's two expiry judgments for the calling test thread, so the exact
/// boundary is deterministic with no wait on the wall clock.
#[cfg(test)]
fn pin_prompt_at(pre: Option<OffsetDateTime>, after_put: Option<OffsetDateTime>) {
    PINNED_PROMPT_AT.set(pre);
    PINNED_PROMPT_AFTER_PUT.set(after_put);
}

/// The lookup and the prompt for one canonical code. A refused code returns the fixed page as its `Err`.
async fn show_prompt(
    state: &AppState,
    user: &SessionUser,
    canonical: &str,
) -> Result<Response, Response> {
    let tenant = &state.tenant.id;
    let Some(user_hash) = state.user_code_key.hash(canonical) else {
        return Err(code_refused());
    };
    let view = match state.store.device_grant_view(tenant, &user_hash).await {
        Ok(Some(view)) => view,
        Ok(None) => return Err(code_refused()),
        Err(_) => return Err(failed("device store read")),
    };
    let client = match state.store.get_client(tenant, &view.client_id).await {
        Ok(Some(client)) => client,
        Ok(None) => return Err(code_refused()),
        Err(_) => return Err(failed("device store read")),
    };
    let allowed: Vec<String> = match serde_json::from_str(&client.scopes_json) {
        Ok(allowed) => allowed,
        Err(_) => return Err(failed("device store read")),
    };
    let admin = if requests_admin(&view.requested_scope) {
        match state
            .store
            .is_member(tenant, ADMINS_GROUP, &user.user_id)
            .await
        {
            Ok(admin) => admin,
            Err(_) => return Err(failed("device store read")),
        }
    } else {
        false
    };
    let grants: Vec<String> = match serde_json::from_str(&client.grant_types_json) {
        Ok(grants) => grants,
        Err(_) => return Err(failed("client grants unreadable")),
    };
    let admits_grant = grants.iter().any(|grant| grant == DEVICE_CODE_GRANT);
    let offer = plan(&allowed, &view.requested_scope, admin, admits_grant);

    let session_public_id = match current_session_id(state, user).await {
        Ok(Some(id)) => id,
        Ok(None) => return Err(sign_in_again()),
        Err(_) => return Err(failed("device store read")),
    };
    let generation = match state.store.get_user(tenant, &user.user_id).await {
        Ok(Some(row)) => row.access_generation,
        Ok(None) => return Err(sign_in_again()),
        Err(_) => return Err(failed("device store read")),
    };
    // Best-effort reaping runs before the final pre-insert clock, so a slow reap cannot delay the guard's
    // fresh reading or the ceremony's own lifetime.
    // Best-effort reaping runs before the final pre-insert clock, so a slow reap cannot delay the guard's
    // fresh reading or the ceremony's own lifetime.
    reap_expired(state, tenant).await;
    let at = prompt_at();
    if view.expires_at <= at {
        return Err(code_refused());
    }
    let expires_at = view.expires_at.min(at + CONFIRMATION_TTL);
    let confirmation_id = Uuid::new_v4();
    let stored = StoredConfirmation {
        device_code_hash: view.identity.device_code_hash().as_str().to_owned(),
        client_id: view.client_id.clone(),
        user_id: user.user_id.0,
        session_hash: user.session_hash.as_str().to_owned(),
        session_public_id,
        auth_time: format_time(user.auth_time)?,
        generation,
        shown: offer.shown,
        can_allow: offer.can_allow,
        expires_at: format_time(expires_at)?,
    };
    let state_json = serde_json::to_string(&stored).map_err(|_| failed("device store write"))?;
    state
        .store
        .put_ceremony(CeremonyRow {
            id: confirmation_id,
            tenant_id: tenant.clone(),
            kind: CONFIRMATION_KIND.to_owned(),
            state_json,
            user_id: Some(user.user_id.clone()),
            expires_at,
        })
        .await
        .map_err(|_| failed("device store write"))?;
    // A fresh reading after the awaited write, against the confirmation's own lifetime (the earlier of the
    // grant and the cap, so a very slow insert is covered too): an expired prompt never renders an actionable
    // form. The written ceremony stays unrendered and one-use, and the store refuses its decision on the
    // grant's lifetime under lock, so it can never be approved.
    if expires_at <= prompt_at_after_put() {
        return Err(code_refused());
    }

    Ok(render(
        StatusCode::OK,
        &ConfirmPage {
            username: user.username.clone(),
            client_name: client.name,
            client_id: view.client_id,
            has_openid: offer.permissions.iter().any(|scope| scope == "openid"),
            permissions: offer.permissions,
            omitted_admin: offer.omitted_admin,
            can_allow: offer.can_allow,
            confirmation: confirmation_id.to_string(),
        },
    ))
}

/// `POST /device/decision`: takes the one-use confirmation and makes the decision it displayed. Allow is refused
/// unless the prompt offered it; Deny needs no approval.
pub async fn decide(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: Option<SessionUser>,
    body: Body,
) -> Response {
    if !same_origin(&state, &headers) {
        return cross_origin();
    }
    let Some(user) = user else {
        return sign_in_again();
    };
    if let Err(refusal) = rate_limit::charge_account(&state, &user.user_id).await {
        return refused_charge(refusal);
    }
    let pairs = match read_form(&headers, body).await {
        Ok(pairs) => pairs,
        Err(response) => return device_response(response),
    };
    let Some(fields) = exactly(&pairs, &["confirmation", "decision"]) else {
        return decision_refused();
    };
    let Ok(confirmation_id) = Uuid::parse_str(fields[0]) else {
        return decision_refused();
    };
    let approve = match fields[1] {
        "approve" => true,
        "deny" => false,
        _ => return decision_refused(),
    };
    match decide_now(&state, &user, confirmation_id, approve).await {
        Ok(response) | Err(response) => device_response(response),
    }
}

/// Takes the ceremony once, checks it against the requesting session, and asks the store to decide.
async fn decide_now(
    state: &AppState,
    user: &SessionUser,
    confirmation_id: Uuid,
    approve: bool,
) -> Result<Response, Response> {
    let tenant = &state.tenant.id;
    let row = match state
        .store
        .take_ceremony(tenant, confirmation_id, CONFIRMATION_KIND)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return Err(decision_refused()),
        Err(_) => return Err(failed("device store read")),
    };
    let Some(bound) = serde_json::from_str::<StoredConfirmation>(&row.state_json)
        .ok()
        .and_then(|stored| stored.bind(user))
    else {
        return Err(decision_refused());
    };
    if approve && !bound.can_allow {
        return Err(decision_refused());
    }
    let decision = match (approve, bound.shown) {
        (false, _) => DeviceDecision::Deny,
        (true, Shown::Strict) => DeviceDecision::Approve,
        (true, Shown::WithoutAdmin) => DeviceDecision::ApproveWithoutAdmin,
    };
    let outcome = state
        .store
        .confirm_device_grant(tenant, &bound.confirmation, &user.session_hash, decision)
        .await
        .map_err(|_| failed("device store write"))?;
    match outcome {
        DeviceDecisionOutcome::Approved { .. } => Ok(message_page(
            StatusCode::OK,
            "Device approved",
            "The device can now finish signing in. You can close this page.",
        )),
        DeviceDecisionOutcome::Denied => Ok(message_page(
            StatusCode::OK,
            "Device denied",
            "The device was not given access.",
        )),
        _ => Err(decision_refused()),
    }
}

impl StoredConfirmation {
    /// Rebuilds the store's binding for `user`'s request. `None` when the ceremony names another user, another session,
    /// or a time or hash it cannot read.
    fn bind(&self, user: &SessionUser) -> Option<Bound> {
        if self.user_id != user.user_id.0 || self.session_hash != user.session_hash.as_str() {
            return None;
        }
        let auth_time = OffsetDateTime::parse(&self.auth_time, &Rfc3339).ok()?;
        let expires_at = OffsetDateTime::parse(&self.expires_at, &Rfc3339).ok()?;
        Some(Bound {
            confirmation: DeviceConfirmation {
                identity: DeviceGrantIdentity::from_ceremony_hex(&self.device_code_hash).ok()?,
                client_id: self.client_id.clone(),
                user_id: user.user_id.clone(),
                session: user.session_hash.clone(),
                session_public_id: self.session_public_id,
                auth_time,
                generation: self.generation,
                displayed: self.shown.variant(),
                expires_at,
            },
            shown: self.shown,
            can_allow: self.can_allow,
        })
    }
}

/// Formats a time for the ceremony's stored state. A time that cannot be formatted is a server fault.
fn format_time(at: OffsetDateTime) -> Result<String, Response> {
    at.format(&Rfc3339).map_err(|_| failed("device store"))
}

/// Reads one bounded form body. The media type must be the form type, and a body over [`MAX_FORM`] is refused, so
/// nothing is read past the limit.
async fn read_form(headers: &HeaderMap, body: Body) -> Result<Vec<(String, String)>, Response> {
    let media = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    if !media.is_some_and(|media| media.eq_ignore_ascii_case(FORM_TYPE)) {
        return Err(message_page(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Request not accepted",
            DECISION_REFUSED,
        ));
    }
    let bytes = to_bytes(body, MAX_FORM).await.map_err(|_| {
        message_page(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request too large",
            DECISION_REFUSED,
        )
    })?;
    Ok(url::form_urlencoded::parse(&bytes)
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect())
}

/// The value of each named field, when the form carries exactly those fields, each once, and nothing else. `None`
/// for a missing, duplicated or extra field.
fn exactly<'a>(pairs: &'a [(String, String)], names: &[&str]) -> Option<Vec<&'a str>> {
    if pairs.len() != names.len() {
        return None;
    }
    names
        .iter()
        .map(|name| {
            let mut found = pairs.iter().filter(|(key, _)| key.as_str() == *name);
            let (_, value) = found.next()?;
            found.next().is_none().then_some(value.as_str())
        })
        .collect()
}

/// Gives `GET` and `POST` on `/device` a `405` with the allowed methods, under the same policy as any answer.
pub async fn code_not_allowed() -> Response {
    let mut response = device_response(message_page(
        StatusCode::METHOD_NOT_ALLOWED,
        "Method not allowed",
        "Use the code form to enter a device code.",
    ));
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("GET, POST"));
    response
}

/// Gives `POST` on `/device/decision` a `405` with the allowed method, under the same policy as any answer.
pub async fn decision_not_allowed() -> Response {
    let mut response = device_response(message_page(
        StatusCode::METHOD_NOT_ALLOWED,
        "Method not allowed",
        "A decision is made with the buttons on the confirmation page.",
    ));
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{
        ClientCheck, ClientRow, NewDeviceGrant, NewUser, SecretHash, SessionRow, device_code_hash,
    };
    use serde_json::json;

    fn scopes(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn a_registered_request_is_offered_in_full() {
        let allowed = scopes(&["openid", "profile", "hatid:admin"]);
        let offer = plan(&allowed, "openid profile", false, true);
        assert_eq!(offer.shown, Shown::Strict);
        assert!(offer.can_allow);
        assert!(!offer.omitted_admin);
    }

    #[test]
    fn a_non_member_gets_the_reduced_request_and_nothing_else_is_omitted() {
        let allowed = scopes(&["openid", "profile", "hatid:admin"]);
        let offer = plan(&allowed, "openid profile hatid:admin", false, true);
        assert_eq!(offer.shown, Shown::WithoutAdmin);
        assert!(offer.can_allow);
        assert!(offer.omitted_admin);
        assert_eq!(offer.permissions, vec!["openid", "profile"]);
    }

    #[test]
    fn a_member_is_offered_the_admin_scope_in_full() {
        let allowed = scopes(&["openid", "hatid:admin"]);
        let offer = plan(&allowed, "openid hatid:admin", true, true);
        assert_eq!(offer.shown, Shown::Strict);
        assert!(offer.can_allow);
    }

    #[test]
    fn a_client_that_lost_the_device_grant_is_deny_only() {
        let allowed = scopes(&["openid", "profile", "hatid:admin"]);
        let offer = plan(&allowed, "openid profile", false, false);
        assert!(!offer.can_allow, "the device grant must still be admitted");
    }

    #[test]
    fn a_request_with_nothing_left_after_the_admin_scope_is_deny_only() {
        let allowed = scopes(&["hatid:admin"]);
        let offer = plan(&allowed, "hatid:admin", false, true);
        assert!(!offer.can_allow);
    }

    #[test]
    fn a_request_the_client_no_longer_holds_is_deny_only() {
        let allowed = scopes(&["openid", "profile"]);
        let offer = plan(&allowed, "openid offline_access", false, true);
        assert!(!offer.can_allow);
        assert_eq!(offer.shown, Shown::Strict);
    }

    #[test]
    fn a_dropped_admin_registration_makes_the_reduced_request_deny_only() {
        let allowed = scopes(&["openid", "profile"]);
        let offer = plan(&allowed, "openid profile hatid:admin", false, true);
        assert!(
            !offer.can_allow,
            "the admin scope itself must still be registered"
        );
    }

    #[test]
    fn form_fields_must_be_exactly_the_named_ones_once() {
        let pairs = vec![
            ("confirmation".to_owned(), "a".to_owned()),
            ("decision".to_owned(), "approve".to_owned()),
        ];
        assert_eq!(
            exactly(&pairs, &["confirmation", "decision"]),
            Some(vec!["a", "approve"])
        );
        assert_eq!(exactly(&pairs, &["confirmation"]), None, "an extra field");
        let duplicate = vec![
            ("decision".to_owned(), "deny".to_owned()),
            ("decision".to_owned(), "approve".to_owned()),
        ];
        assert_eq!(exactly(&duplicate, &["decision", "confirmation"]), None);
    }

    /// A state with one device client, one enabled user with a live session, and one pending grant: the real
    /// `show_prompt` path against a real SQLite store. Returns the state, the data directory (which must live
    /// as long as the state), the signed-in user, the canonical code, and the grant's exact expiry. Every
    /// fixture value is synthetic and nothing here is printed.
    async fn prompt_fixture() -> (
        AppState,
        tempfile::TempDir,
        SessionUser,
        String,
        OffsetDateTime,
    ) {
        let (state, dir) = crate::test_state().await;
        let tenant = state.tenant.id.clone();
        state
            .store
            .upsert_client(
                &tenant,
                ClientRow {
                    id_token_signed_response_alg: "ES256".to_owned(),
                    target_client_id: None,
                    id: "prompt-app".to_owned(),
                    name: "Prompt App".to_owned(),
                    client_type: "public".to_owned(),
                    secret_hash: None,
                    redirect_uris_json: "[]".to_owned(),
                    grant_types_json: json!([DEVICE_CODE_GRANT]).to_string(),
                    scopes_json: json!(["openid"]).to_string(),
                    skip_consent: true,
                    post_logout_redirect_uris_json: "[]".to_owned(),
                },
            )
            .await
            .expect("register the prompt client");
        let row = state
            .store
            .create_user(
                &tenant,
                NewUser {
                    username: "prompt-user".to_owned(),
                    email: None,
                    email_verified: false,
                    display_name: None,
                },
            )
            .await
            .expect("create the user");
        let session_hash = SecretHash::of("hatid:test-session:prompt-exact-boundary");
        let created = now();
        state
            .store
            .create_session(SessionRow {
                id_hash: session_hash.clone(),
                tenant_id: tenant.clone(),
                user_id: row.id.clone(),
                created_at: created,
                expires_at: created + Duration::hours(1),
            })
            .await
            .expect("create the session");
        let canonical = "ABCD2345".to_owned();
        state
            .store
            .create_device_grant(
                &tenant,
                NewDeviceGrant {
                    device_code_hash: device_code_hash("prompt-device-code"),
                    user_code_hash: state.user_code_key.hash(&canonical).expect("hash the code"),
                    client: ClientCheck {
                        client_id: "prompt-app",
                        grant: DEVICE_CODE_GRANT,
                        secret_hash: None,
                    },
                    requested_scope: "openid".to_owned(),
                },
            )
            .await
            .expect("create the pending grant");
        let view = state
            .store
            .device_grant_view(
                &tenant,
                &state.user_code_key.hash(&canonical).expect("hash the code"),
            )
            .await
            .expect("view the grant")
            .expect("the grant is live");
        let user = SessionUser {
            user_id: row.id,
            username: row.username,
            auth_time: created,
            session_hash,
        };
        (state, dir, user, canonical, view.expires_at)
    }

    /// Whether a response is the fixed code-refusal page. The body is compared, never printed.
    async fn is_code_refused(response: Response) -> bool {
        if response.status() != StatusCode::BAD_REQUEST {
            return false;
        }
        let expected = code_refused();
        let (Ok(actual), Ok(expected)) = (
            to_bytes(response.into_body(), 4096).await,
            to_bytes(expected.into_body(), 4096).await,
        ) else {
            return false;
        };
        actual == expected
    }

    #[tokio::test]
    async fn the_prompt_refuses_at_the_exact_grant_boundary() {
        let (state, _dir, user, canonical, expires_at) = prompt_fixture().await;
        // Exactly at the boundary the pre-insert guard refuses with the fixed page, before any write.
        pin_prompt_at(Some(expires_at), None);
        let refused = show_prompt(&state, &user, &canonical)
            .await
            .expect_err("the prompt refuses exactly at the boundary");
        assert!(is_code_refused(refused).await, "the fixed refusal page");
        // One microsecond before the boundary the same prompt renders, with its ceremony.
        pin_prompt_at(Some(expires_at - Duration::microseconds(1)), None);
        let shown = show_prompt(&state, &user, &canonical)
            .await
            .expect("the prompt renders one microsecond before the boundary");
        assert_eq!(shown.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn the_prompt_refuses_after_the_ceremony_write_at_the_exact_boundary() {
        let (state, _dir, user, canonical, expires_at) = prompt_fixture().await;
        // The pre-insert guard passes well before the grant boundary, so the confirmation's own lifetime is
        // the earlier of the grant and the five-minute cap. The re-check after the awaited write compares
        // that same lifetime: at its exact boundary the refusal follows the write, and no expired form ever
        // renders.
        let pre = expires_at - Duration::minutes(6);
        let ceremony_expires = pre + CONFIRMATION_TTL;
        assert!(
            ceremony_expires < expires_at,
            "the confirmation's own lifetime binds before the grant's"
        );
        pin_prompt_at(Some(pre), Some(ceremony_expires));
        let refused = show_prompt(&state, &user, &canonical)
            .await
            .expect_err("the re-check after the write refuses at the confirmation's boundary");
        assert!(is_code_refused(refused).await, "the fixed refusal page");
        // One microsecond before the confirmation's own boundary the same prompt renders.
        pin_prompt_at(
            Some(pre),
            Some(ceremony_expires - Duration::microseconds(1)),
        );
        let shown = show_prompt(&state, &user, &canonical)
            .await
            .expect("the prompt renders one microsecond before the confirmation's boundary");
        assert_eq!(shown.status(), StatusCode::OK);
    }
}
