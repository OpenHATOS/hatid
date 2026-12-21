//! `GET` and `POST` `/end_session`: `OpenID` Connect RP-Initiated Logout 1.0, and the local confirmation page it may
//! send the user to.
//!
//! A `GET` ends the browser's session directly only when a signed ID token of this server names that very session:
//! its subject, its `sid`, and its `auth_time` all match the live session the cookie holds, and its `aud` is the
//! client the request names. An expired ID token counts only under that same binding. A token with no `sid` never
//! binds, so a legacy token never ends a session silently.
//!
//! Every other well-formed request asks the user first, through a `303` to `/end_session/confirm/{id}`. A `POST`
//! always asks: it never ends a session on its own, and a cross-site `POST` cannot see the `SameSite=Lax` cookie.
//! A `POST` with no cookie keeps its validated return and the hint's parsed binding claims in the pending record. The
//! confirmation `GET`, which the browser sends with its cookie, then checks those claims against the live session. A
//! matching hint keeps the return. A mismatched one discards it, and an expired mismatch is a local error. A hint that
//! does not bind lends nothing to the confirmation: no client, no redirect, no `state`. A `GET` with no live session
//! gets the local signed-out page, never a redirect. A post-logout redirect is built once, after the session change,
//! from a fresh read of the client's registration. It goes to the exact registered URI, with `state` added once, and
//! only when the registration still names that URI.
//!
//! The raw `id_token_hint` never leaves the request. It is not stored, echoed, placed in a redirect, a form, a log
//! or an audit row. The pending confirmation holds only validated values and parsed binding claims, and it is taken
//! exactly once. Every answer is `no-store`. Pages and redirects keep the default `no-referrer`, except the
//! confirmation page, which sends `same-origin` so its form POST keeps the origin the confirmation check needs. That
//! page's `form-action` also admits the origin of its validated return, and only that origin: a redirect hop after the
//! form POST is checked against `form-action`. Any doubt leaves the strict policy.
//!
//! A `POST` is accepted from any origin, because a relying party's `POST` comes from its own site. The confirmation
//! `POST` requires this server's own origin.

use std::net::{Ipv4Addr, Ipv6Addr};

use askama::Template;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use super::{found, no_store};
use crate::AppState;
use crate::session::{SessionUser, clear_cookie, current_user};
use crate::store::{AuditEvent, ClientRow, SessionActor, SessionRevocation, now};
use crate::web::account::{current_session_id, signed_out};
use crate::web::csp;
use crate::web::{CEREMONY_EXPIRED, message_page, put_ceremony, render, same_origin};

/// The ceremony kind that marks a pending logout confirmation.
const CEREMONY_KIND: &str = "end_session";
/// The largest request the endpoint reads, in its query or its form body.
const MAX_REQUEST: usize = 8 * 1024;
const MAX_HINT: usize = 4 * 1024;
const MAX_URI: usize = 2048;
const MAX_STATE: usize = 512;
const MAX_CLIENT: usize = 255;

/// The claims a logout hint must not carry. An ID token has none of them.
const ACCESS_ONLY_CLAIMS: [&str; 5] = ["client_id", "scope", "jti", "access_generation", "grant"];

const INVALID: &str = "This sign-out request is not valid. Nothing was signed out.";
const CHANGED: &str =
    "This browser's session changed, so nothing was signed out. Start the sign-out again.";
const CROSS_ORIGIN: &str =
    "This request did not come from this server's own pages, so it was refused.";

/// The confirmation page. It names only the path its form posts to, a single-use reference with no secret in it.
#[derive(Template)]
#[template(path = "end_session_confirm.html")]
struct ConfirmPage {
    action: String,
}

/// What a confirmation carries between its two steps. It holds only validated values, never the raw hint. `session` is
/// the hash of the session the user confirms for. It is absent until the confirmation page binds it to the cookie.
/// `binding` is set only by a cross-site POST, which cannot see the cookie: it holds the hint's parsed binding claims,
/// and the confirmation GET checks them against the live session before it keeps the return.
#[derive(Serialize, Deserialize)]
struct Pending {
    client_id: Option<String>,
    redirect: Option<String>,
    state: Option<String>,
    session: Option<String>,
    binding: Option<Hint>,
}

/// The fields of one request, each present at most once. Unknown fields, including `logout_hint` and `ui_locales`,
/// are ignored. The struct has no `Debug`, so a hint or a state cannot reach a log through it.
#[derive(Default)]
struct Params {
    hint: Option<String>,
    client_id: Option<String>,
    redirect: Option<String>,
    state: Option<String>,
}

/// An ID token hint after its signature, issuer and claim shape check out. Only its binding claims are kept.
#[derive(Serialize, Deserialize)]
struct Hint {
    subject: Uuid,
    client: String,
    sid: Option<Uuid>,
    auth_time: i64,
    expires: i64,
}

impl Hint {
    /// Whether `exp` has passed.
    fn expired(&self) -> bool {
        self.expires <= now().unix_timestamp()
    }

    /// Whether the hint names `user`'s session `current`: same subject, same `sid`, same sign-in time. A hint with
    /// no `sid` names no session, so it never binds.
    fn binds(&self, user: &SessionUser, current: Uuid) -> bool {
        self.subject == user.user_id.0
            && self.sid == Some(current)
            && self.auth_time == user.auth_time.unix_timestamp()
    }
}

/// A requested return: the client, the URI the request named, and the RP's `state`. Built only from a redirect that
/// checked out against the registration. Its URI is re-checked before any redirect is sent.
struct Target {
    client: String,
    uri: String,
    state: Option<String>,
}

type Reply = Result<Response, Response>;

/// Handles `GET /end_session`.
pub async fn get_end_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let bytes = query.unwrap_or_default();
    let reply = request(&state, &headers, bytes.as_bytes(), false).await;
    no_store(reply.unwrap_or_else(|response| response))
}

/// Handles `POST /end_session`, the form serialization of the same request.
pub async fn post_end_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let reply = match read_form(&headers, body).await {
        Ok(bytes) => request(&state, &headers, &bytes, true).await,
        Err(response) => Err(response),
    };
    no_store(reply.unwrap_or_else(|response| response))
}

/// Handles `GET /end_session/confirm/{id}`: the page that asks the user, bound to the browser's session.
pub async fn confirm_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let reply = confirm_form(&state, &headers, &id).await;
    no_store(reply.unwrap_or_else(|response| response))
}

/// Handles `POST /end_session/confirm/{id}`: ends the session the page was bound to, once.
pub async fn confirm_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let reply = finish(&state, &headers, &id).await;
    no_store(reply.unwrap_or_else(|response| response))
}

async fn request(state: &AppState, headers: &HeaderMap, bytes: &[u8], from_post: bool) -> Reply {
    let params = parse(bytes)?;
    let hint = match &params.hint {
        None => None,
        Some(token) => Some(read_hint(state, token)?),
    };

    // The client the request names, or the one the hint was issued to. The two must agree.
    let client_id = match (&params.client_id, &hint) {
        (Some(named), Some(hint)) if *named != hint.client => return Err(invalid()),
        (Some(named), _) => Some(named.clone()),
        (None, Some(hint)) => Some(hint.client.clone()),
        (None, None) => None,
    };
    let client = match &client_id {
        Some(id) => Some(registered_client(state, id).await?),
        None => None,
    };
    // A post-logout redirect needs a client, and its exact URI must be one the client registered.
    let redirect = match (&params.redirect, &client) {
        (None, _) => None,
        (Some(uri), Some(client)) if is_registered(client, uri)? => Some(uri.clone()),
        _ => return Err(invalid()),
    };
    let target = match (client_id, redirect) {
        (Some(client), Some(uri)) => Some(Target {
            client,
            uri,
            state: params.state.clone(),
        }),
        _ => None,
    };

    let user = current_user(headers, state)
        .await
        .map_err(crate::web::internal_error)?;
    let bound = match (&hint, &user) {
        (Some(hint), Some(user)) => current_session(state, user)
            .await?
            .is_some_and(|sid| hint.binds(user, sid)),
        _ => false,
    };
    // A POST with no cookie cannot be bound here: a cross-site POST never carries the Lax cookie.
    let blind_post = from_post && user.is_none() && hint.is_some();
    if let Some(hint) = &hint
        && !bound
        && hint.expired()
        && !blind_post
    {
        // An expired hint counts only when it names the live session, so an old hint never ends one.
        return Err(invalid());
    }

    // Only a GET ends a session directly, and only when the hint binds the live cookie. A POST always asks.
    if bound && !from_post {
        let user = user.expect("a bound hint has a session");
        return end_now(state, &user, target).await;
    }
    if user.is_none() && !from_post {
        // A top-level GET with no live session: the browser is already signed out. Nothing is redirected.
        return Ok(leave(state, None));
    }

    // Asking. A hint that did not bind lends nothing: the confirmation carries no client, URI or state. A hint is
    // carried for a cookie-less POST, where its binding is checked at the confirmation GET instead.
    let keep_return = match &hint {
        None => true,
        Some(_) => bound || blind_post,
    };
    let carried = if keep_return { target } else { None };
    let pending = Pending {
        client_id: carried.as_ref().map(|t| t.client.clone()),
        redirect: carried.as_ref().map(|t| t.uri.clone()),
        state: carried.and_then(|t| t.state),
        session: user
            .as_ref()
            .map(|user| user.session_hash.as_str().to_owned()),
        binding: if blind_post { hint } else { None },
    };
    let id = put_ceremony(state, CEREMONY_KIND, &pending)
        .await
        .map_err(|_| internal())?;
    Ok(see_other(&format!("/end_session/confirm/{id}")))
}

async fn confirm_form(state: &AppState, headers: &HeaderMap, id: &str) -> Reply {
    let Some(mut pending) = take_pending(state, id).await? else {
        return Err(gone());
    };
    let user = current_user(headers, state)
        .await
        .map_err(crate::web::internal_error)?;
    match user {
        // No live session: nothing to end. The page does not redirect the browser.
        None => Ok(leave(state, None)),
        Some(user)
            if pending
                .session
                .as_deref()
                .is_some_and(|bound| bound != user.session_hash.as_str()) =>
        {
            Err(changed())
        }
        Some(user) => {
            // A cookie-less POST carried its hint here. The cookie is visible now, so the hint must name this live
            // session before its return is kept. Otherwise the return goes, and an expired one is a local error.
            if let Some(hint) = pending.binding.take() {
                let current = current_session(state, &user).await?;
                if !current.is_some_and(|sid| hint.binds(&user, sid)) {
                    if hint.expired() {
                        return Err(invalid());
                    }
                    pending.client_id = None;
                    pending.redirect = None;
                    pending.state = None;
                }
            }
            // The page's policy is decided before the record is stored. A return whose origin cannot be admitted
            // is dropped here, so the POST can never redirect to it through the strict policy.
            let policy = if let Some(policy) = callback_policy(state, &pending).await {
                policy
            } else {
                pending.client_id = None;
                pending.redirect = None;
                pending.state = None;
                HeaderValue::from_static(csp::POLICY)
            };
            // Bind the page to this session with a fresh one-use record, so its POST can refuse any other session.
            let bound = Pending {
                session: Some(user.session_hash.as_str().to_owned()),
                ..pending
            };
            let next = put_ceremony(state, CEREMONY_KIND, &bound)
                .await
                .map_err(|_| internal())?;
            let action = format!("/end_session/confirm/{next}");
            Ok(confirm_response(
                render(StatusCode::OK, &ConfirmPage { action }),
                policy,
            ))
        }
    }
}

async fn finish(state: &AppState, headers: &HeaderMap, id: &str) -> Reply {
    if !same_origin(state, headers) {
        return Err(message_page(
            StatusCode::FORBIDDEN,
            "Request refused",
            CROSS_ORIGIN,
        ));
    }
    let Some(pending) = take_pending(state, id).await? else {
        return Err(gone());
    };
    let Some(bound) = pending.session.clone() else {
        return Err(gone());
    };
    let target = pending_target(&pending);
    let user = current_user(headers, state)
        .await
        .map_err(crate::web::internal_error)?;
    match user {
        Some(user) if user.session_hash.as_str() == bound => end_now(state, &user, target).await,
        Some(_) => Err(changed()),
        // The browser that confirmed holds no session cookie. Nothing is ended here, and the carried URI and state
        // are not followed from a token that names no live session: the answer is the local signed-out page.
        None => Ok(leave(state, None)),
    }
}

/// Ends the session `user` holds, then answers. The redirect is built only after the session change, from a fresh
/// read of the registration. If the URI was removed meanwhile, the browser gets the signed-out page.
async fn end_now(state: &AppState, user: &SessionUser, target: Option<Target>) -> Reply {
    // The session was live when the hint or the confirmation was checked. If it is no longer listed, it expired in
    // between, and the answer is the changed page: no session is claimed ended and no redirect is made.
    let public_id = listed_session(current_session(state, user).await?)?;
    let audit = AuditEvent {
        actor: Some(user.user_id.clone()),
        action: "user.session.revoke".to_owned(),
        detail: serde_json::json!({
            "user_id": user.user_id.0.to_string(),
            "session_id": public_id.to_string(),
        }),
    };
    let ended = state
        .store
        .revoke_session_audited(
            &state.tenant.id,
            &user.user_id,
            public_id,
            SessionActor::SelfSession {
                current: &user.session_hash,
            },
            audit,
        )
        .await
        .map_err(crate::web::internal_error)?;
    revocation_ended(&ended)?;
    let location = final_location(state, target.as_ref()).await.unwrap_or(None);
    Ok(leave(state, location.as_deref()))
}

/// The session a logout ends, when the lookup still lists it. An unlisted session is a changed one.
fn listed_session(listed: Option<Uuid>) -> Result<Uuid, Response> {
    listed.ok_or_else(changed)
}

/// Checks the store's answer for the session a logout asked to end. Only a revocation counts as the change, so any
/// other answer is the changed page, and no redirect or cookie change is claimed.
fn revocation_ended(ended: &SessionRevocation) -> Result<(), Response> {
    match ended {
        SessionRevocation::Revoked(_) => Ok(()),
        SessionRevocation::AlreadyEnded
        | SessionRevocation::NotFound
        | SessionRevocation::Refused => Err(changed()),
    }
}

/// The answer to a method the logout routes do not take. It is a local page, never cached.
pub async fn method_not_allowed() -> Response {
    no_store(message_page(
        StatusCode::METHOD_NOT_ALLOWED,
        "Method not allowed",
        "This address does not accept that request.",
    ))
}

/// The return a pending confirmation carries, when it has one.
fn pending_target(pending: &Pending) -> Option<Target> {
    match (&pending.client_id, &pending.redirect) {
        (Some(client), Some(uri)) => Some(Target {
            client: client.clone(),
            uri: uri.clone(),
            state: pending.state.clone(),
        }),
        _ => None,
    }
}

/// The URL to send the browser to: the target's URI with `state` added once, if the client still registers that URI
/// now. `None` when there is no target, or when the registration has changed.
async fn final_location(
    state: &AppState,
    target: Option<&Target>,
) -> Result<Option<String>, Response> {
    let Some(target) = target else {
        return Ok(None);
    };
    let client = state
        .store
        .get_client(&state.tenant.id, &target.client)
        .await
        .map_err(crate::web::internal_error)?;
    match client {
        // The URI must still be registered and must have an admissible shape. A legacy stored URI that fails the
        // shape check gets the local page, the same as one that was removed.
        Some(client)
            if is_registered(&client, &target.uri)? && callback_origin(&target.uri).is_some() =>
        {
            Ok(Some(with_state(&target.uri, target.state.as_deref())?))
        }
        _ => Ok(None),
    }
}

/// The current session's public ID, when the cookie's session is listed.
async fn current_session(state: &AppState, user: &SessionUser) -> Result<Option<Uuid>, Response> {
    current_session_id(state, user)
        .await
        .map_err(crate::web::internal_error)
}

/// The end of a logout: a 302 to `location` when there is one, or the signed-out page. Either way the cookie is
/// cleared with the attributes it was set with.
fn leave(state: &AppState, location: Option<&str>) -> Response {
    match location {
        Some(location) => {
            let mut response = found(location);
            response
                .headers_mut()
                .append(header::SET_COOKIE, clear_cookie(&state.config));
            response
        }
        None => signed_out(state),
    }
}

/// `uri` with `state` added once to its query, which is kept. Registered URIs have no fragment.
fn with_state(uri: &str, state_value: Option<&str>) -> Result<String, Response> {
    let mut url = Url::parse(uri).map_err(|_| internal())?;
    if let Some(value) = state_value {
        url.query_pairs_mut().append_pair("state", value);
    }
    Ok(url.into())
}

/// The client with `id`, read now. An unknown client is refused.
async fn registered_client(state: &AppState, id: &str) -> Result<ClientRow, Response> {
    state
        .store
        .get_client(&state.tenant.id, id)
        .await
        .map_err(crate::web::internal_error)?
        .ok_or_else(invalid)
}

/// Whether `uri` is one of the client's post-logout URIs, compared exactly.
fn is_registered(client: &ClientRow, uri: &str) -> Result<bool, Response> {
    let registered: Vec<String> =
        serde_json::from_str(&client.post_logout_redirect_uris_json).map_err(|_| internal())?;
    Ok(registered.iter().any(|candidate| candidate == uri))
}

/// Takes a pending confirmation exactly once. A malformed, missing or foreign one is `None`.
async fn take_pending(state: &AppState, id: &str) -> Result<Option<Pending>, Response> {
    let Ok(id) = Uuid::parse_str(id) else {
        return Ok(None);
    };
    let row = state
        .store
        .take_ceremony(&state.tenant.id, id)
        .await
        .map_err(crate::web::internal_error)?;
    match row {
        Some(row) if row.kind == CEREMONY_KIND => serde_json::from_str(&row.state_json)
            .map(Some)
            .map_err(|_| internal()),
        _ => Ok(None),
    }
}

/// Reads the signed ID token hint. A token that fails any check is refused with the fixed invalid answer, and its
/// contents are not used.
fn read_hint(state: &AppState, token: &str) -> Result<Hint, Response> {
    let claims = state
        .keyring
        .verify_id_hint(token, state.config.issuer_str())
        .map_err(|_| invalid())?;
    let object = claims.as_object().ok_or_else(invalid)?;
    if ACCESS_ONLY_CLAIMS
        .iter()
        .any(|name| object.contains_key(*name))
    {
        return Err(invalid());
    }
    let subject = object
        .get("sub")
        .and_then(|value| value.as_str())
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or_else(invalid)?;
    let client = object
        .get("aud")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty() && value.len() <= MAX_CLIENT)
        .ok_or_else(invalid)?
        .to_owned();
    let auth_time = object
        .get("auth_time")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(invalid)?;
    let issued = object
        .get("iat")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(invalid)?;
    let expires = object
        .get("exp")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(invalid)?;
    if issued > expires {
        return Err(invalid());
    }
    let sid = match object.get("sid") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .and_then(|text| Uuid::parse_str(text).ok())
                .ok_or_else(invalid)?,
        ),
    };
    Ok(Hint {
        subject,
        client,
        sid,
        auth_time,
        expires,
    })
}

/// Parses a query or a form body. Each named field may appear once, and every field has a length limit. An empty
/// `client_id`, hint or redirect is refused. An empty `state` is kept as sent.
fn parse(bytes: &[u8]) -> Result<Params, Response> {
    if bytes.len() > MAX_REQUEST {
        return Err(invalid());
    }
    let mut params = Params::default();
    for (name, value) in url::form_urlencoded::parse(bytes) {
        let (slot, limit) = match name.as_ref() {
            "id_token_hint" => (&mut params.hint, MAX_HINT),
            "client_id" => (&mut params.client_id, MAX_CLIENT),
            "post_logout_redirect_uri" => (&mut params.redirect, MAX_URI),
            "state" => (&mut params.state, MAX_STATE),
            _ => continue,
        };
        if value.is_empty() && name != "state" {
            return Err(invalid());
        }
        if value.len() > limit || slot.replace(value.into_owned()).is_some() {
            return Err(invalid());
        }
    }
    Ok(params)
}

/// Reads a form body. Its content type must be form-encoded, and it is read up to the limit.
async fn read_form(headers: &HeaderMap, body: Body) -> Result<Vec<u8>, Response> {
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !is_form {
        return Err(invalid());
    }
    let bytes = to_bytes(body, MAX_REQUEST).await.map_err(|_| invalid())?;
    Ok(bytes.to_vec())
}

/// The page that answers a request refused for its content. It never repeats what was sent.
fn invalid() -> Response {
    message_page(
        StatusCode::BAD_REQUEST,
        "Sign-out request not valid",
        INVALID,
    )
}

fn changed() -> Response {
    message_page(StatusCode::CONFLICT, "Session changed", CHANGED)
}

fn gone() -> Response {
    message_page(StatusCode::GONE, "Start again", CEREMONY_EXPIRED)
}

fn internal() -> Response {
    crate::web::internal_error("the logout request could not be completed")
}

/// A 303 to `location`, so the next request is a plain GET of a clean path.
fn see_other(location: &str) -> Response {
    let value = HeaderValue::from_str(location).expect("a path is ASCII");
    no_store((StatusCode::SEE_OTHER, [(header::LOCATION, value)]).into_response())
}

/// The confirmation page's policy when its pending return can be followed: the client still registers that exact
/// URI now, and the URI has an admissible shape. The policy then admits that URI's origin. `None` when there is no
/// return or it cannot be admitted, so the caller keeps no return.
async fn callback_policy(state: &AppState, pending: &Pending) -> Option<HeaderValue> {
    let (Some(client_id), Some(uri)) = (&pending.client_id, &pending.redirect) else {
        return None;
    };
    let client = state
        .store
        .get_client(&state.tenant.id, client_id)
        .await
        .ok()??;
    if !is_registered(&client, uri).unwrap_or(false) {
        return None;
    }
    csp::with_callback_origin(&callback_origin(uri)?)
}

/// The exact origin of a post-logout URI, for the confirmation page's `form-action`. `None` unless the URI has a
/// shape the registration allows: `https`, or `http` on the numeric loopback addresses.
fn callback_origin(uri: &str) -> Option<url::Origin> {
    let url = Url::parse(uri).ok()?;
    let allowed = match (url.scheme(), url.host()) {
        ("https", Some(_)) => true,
        ("http", Some(url::Host::Ipv4(address))) => address == Ipv4Addr::LOCALHOST,
        ("http", Some(url::Host::Ipv6(address))) => address == Ipv6Addr::LOCALHOST,
        _ => false,
    };
    let origin = url.origin();
    (allowed && origin.is_tuple()).then_some(origin)
}

/// The confirmation page, with the same-origin referrer policy and the policy the caller chose.
fn confirm_response(mut response: Response, policy: HeaderValue) -> Response {
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    response
        .headers_mut()
        .insert(header::CONTENT_SECURITY_POLICY, policy);
    response
}

#[cfg(test)]
mod tests {
    use axum::http::{StatusCode, header};
    use hatid::TenantId;
    use sqlx::Connection as _;
    use time::Duration;
    use time::format_description::well_known::Rfc3339;
    use uuid::Uuid;

    use super::{Target, callback_origin, end_now, listed_session, revocation_ended};
    use crate::AppState;
    use crate::session::SessionUser;
    use crate::store::{
        ClientRow, NewUser, RefreshTokenRow, SecretHash, SessionEnd, SessionRevocation, SessionRow,
        hash_secret, now,
    };

    /// Expires the stored session row for `session_hash` on the test database in `dir`, without waiting.
    async fn expire_session_row(dir: &std::path::Path, session_hash: &SecretHash) {
        let mut conn = sqlx::SqliteConnection::connect(&format!(
            "sqlite://{}/hatid.db?mode=rw",
            dir.display()
        ))
        .await
        .expect("open the test database");
        let past = (now() - Duration::minutes(1))
            .format(&Rfc3339)
            .expect("a time formats");
        sqlx::query("UPDATE sessions SET expires_at = ? WHERE id_hash = ?")
            .bind(past)
            .bind(session_hash.as_str())
            .execute(&mut conn)
            .await
            .expect("expire the session row");
    }

    async fn revoke_audit_count(state: &AppState, tenant: &TenantId) -> usize {
        state
            .store
            .list_audit(tenant)
            .await
            .expect("list the audit")
            .iter()
            .filter(|row| row.action == "user.session.revoke")
            .count()
    }

    /// Links the stored refresh token `token_hash` to the session `public_id` on the test database in `dir`. The
    /// store ignores a caller's link on write, so the link is set the way a redemption would have stored it.
    async fn link_refresh_token(dir: &std::path::Path, token_hash: &SecretHash, public_id: Uuid) {
        let mut conn = sqlx::SqliteConnection::connect(&format!(
            "sqlite://{}/hatid.db?mode=rw",
            dir.display()
        ))
        .await
        .expect("open the test database");
        sqlx::query("UPDATE refresh_tokens SET session_public_id = ? WHERE token_hash = ?")
            .bind(public_id.to_string())
            .bind(token_hash.as_str())
            .execute(&mut conn)
            .await
            .expect("link the refresh token");
    }

    /// The `revoked_at` of the session row `session_hash` on the test database in `dir`, read without the store.
    async fn raw_session_revoked_at(
        dir: &std::path::Path,
        session_hash: &SecretHash,
    ) -> Option<String> {
        let mut conn = sqlx::SqliteConnection::connect(&format!(
            "sqlite://{}/hatid.db?mode=ro",
            dir.display()
        ))
        .await
        .expect("open the test database");
        let revoked: Option<String> =
            sqlx::query_scalar("SELECT revoked_at FROM sessions WHERE id_hash = ?")
                .bind(session_hash.as_str())
                .fetch_one(&mut conn)
                .await
                .expect("read the session row");
        revoked
    }

    /// The relying party the stale logout names. The built-in CLI client has no post-logout URI, so a stale logout
    /// to it would show the signed-out page whether or not the redirect was refused.
    const LOGOUT_CLIENT: &str = "logout-rp";
    const LOGOUT_REGISTERED: &str = "http://127.0.0.1/signed-out";

    /// Registers [`LOGOUT_CLIENT`] with the one exact post-logout URI [`LOGOUT_REGISTERED`], and checks the stored list.
    async fn register_logout_client(state: &AppState, tenant: &TenantId) {
        state
            .store
            .upsert_client(
                tenant,
                ClientRow {
                    id: LOGOUT_CLIENT.to_owned(),
                    name: LOGOUT_CLIENT.to_owned(),
                    client_type: "public".to_owned(),
                    secret_hash: None,
                    redirect_uris_json: serde_json::json!(["http://127.0.0.1/callback"])
                        .to_string(),
                    grant_types_json: serde_json::json!(["authorization_code", "refresh_token"])
                        .to_string(),
                    scopes_json: serde_json::json!(["openid", "offline_access"]).to_string(),
                    skip_consent: true,
                    post_logout_redirect_uris_json: serde_json::json!([LOGOUT_REGISTERED])
                        .to_string(),
                },
            )
            .await
            .expect("register the relying party");
        let registered = state
            .store
            .get_client(tenant, LOGOUT_CLIENT)
            .await
            .expect("read the relying party")
            .expect("the relying party is registered");
        assert_eq!(
            serde_json::from_str::<Vec<String>>(&registered.post_logout_redirect_uris_json)
                .expect("a JSON list of post-logout URIs"),
            [LOGOUT_REGISTERED],
            "the precondition: the registered post-logout URI is the stale target"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one sequential walk: set up the live grant, expire the session, then check each row"
    )]
    async fn a_stale_logout_of_a_session_expired_with_a_live_linked_grant_changes_nothing() {
        let (state, dir) = crate::test_state().await;
        let tenant = state.tenant.id.clone();
        let user = state
            .store
            .create_user(
                &tenant,
                NewUser {
                    username: "alice".to_owned(),
                    email: None,
                    email_verified: false,
                    display_name: None,
                },
            )
            .await
            .expect("a user");
        register_logout_client(&state, &tenant).await;
        // The browser's session is live, and a refresh token is linked to it.
        let session_hash = hash_secret("session-linked-raw");
        state
            .store
            .create_session(SessionRow {
                id_hash: session_hash.clone(),
                tenant_id: tenant.clone(),
                user_id: user.id.clone(),
                created_at: now() - Duration::hours(1),
                expires_at: now() + Duration::hours(1),
            })
            .await
            .expect("a live session");
        let public_id = state
            .store
            .list_sessions(&tenant, &user.id, Some(&session_hash))
            .await
            .expect("list the sessions")
            .into_iter()
            .find(|session| session.current)
            .expect("the live session is current")
            .public_id;
        let refresh_hash = hash_secret("refresh-linked-raw");
        state
            .store
            .create_refresh_token(RefreshTokenRow {
                token_hash: refresh_hash.clone(),
                tenant_id: tenant.clone(),
                client_id: LOGOUT_CLIENT.to_owned(),
                user_id: user.id.clone(),
                family_id: "family-linked".to_owned(),
                scope: "openid offline_access".to_owned(),
                auth_time: now() - Duration::hours(1),
                expires_at: now() + Duration::days(1),
                revoked_at: None,
                session_public_id: None,
            })
            .await
            .expect("a refresh token");
        link_refresh_token(dir.path(), &refresh_hash, public_id).await;
        let linked = state
            .store
            .peek_refresh_token(&tenant, &refresh_hash)
            .await
            .expect("read the refresh token")
            .expect("the refresh token is stored");
        assert_eq!(
            linked.session_public_id,
            Some(public_id),
            "the precondition: the grant is linked to the live session"
        );
        let browser = SessionUser {
            user_id: user.id.clone(),
            username: "alice".to_owned(),
            auth_time: now() - Duration::hours(1),
            session_hash: session_hash.clone(),
        };
        // The session expires after the browser saw it live. Its linked grant stays live.
        expire_session_row(dir.path(), &session_hash).await;
        let audit_before = revoke_audit_count(&state, &tenant).await;
        let target = Some(Target {
            client: LOGOUT_CLIENT.to_owned(),
            uri: LOGOUT_REGISTERED.to_owned(),
            state: Some("s".to_owned()),
        });

        let Err(response) = end_now(&state, &browser, target).await else {
            panic!("an expired session is not reported as ended");
        };
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert!(
            response.headers().get(header::LOCATION).is_none(),
            "no redirect to the registered URI is claimed"
        );
        assert!(
            response.headers().get(header::SET_COOKIE).is_none(),
            "no cookie change is claimed"
        );
        let refresh = state
            .store
            .peek_refresh_token(&tenant, &refresh_hash)
            .await
            .expect("read the refresh token")
            .expect("the linked refresh token is still stored");
        assert_eq!(refresh.revoked_at, None, "the linked grant stays live");
        assert_eq!(
            refresh.session_public_id,
            Some(public_id),
            "the grant stays linked to its session"
        );
        assert_eq!(
            raw_session_revoked_at(dir.path(), &session_hash).await,
            None,
            "the expired session is not revoked by the stale logout"
        );
        assert_eq!(
            revoke_audit_count(&state, &tenant).await,
            audit_before,
            "no session end is audited"
        );
    }

    #[test]
    fn an_unlisted_session_is_a_changed_session_not_a_success() {
        let id = Uuid::from_u128(7);
        assert_eq!(listed_session(Some(id)).ok(), Some(id));
        let Err(response) = listed_session(None) else {
            panic!("an unlisted session is refused");
        };
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn only_a_revocation_counts_as_the_logout_change() {
        let revoked = SessionRevocation::Revoked(SessionEnd {
            auth_codes: 0,
            refresh_tokens: 0,
        });
        assert!(revocation_ended(&revoked).is_ok());
        for other in [
            SessionRevocation::AlreadyEnded,
            SessionRevocation::NotFound,
            SessionRevocation::Refused,
        ] {
            let Err(response) = revocation_ended(&other) else {
                panic!("a non-revocation is not a success: {other:?}");
            };
            assert_eq!(response.status(), StatusCode::CONFLICT);
        }
    }

    fn serialized(uri: &str) -> Option<String> {
        callback_origin(uri).map(|origin| origin.ascii_serialization())
    }

    #[test]
    fn callback_origin_is_the_exact_origin_only_for_allowed_uris() {
        assert_eq!(
            serialized("https://app.example/callback?x=1#f").as_deref(),
            Some("https://app.example")
        );
        assert_eq!(
            serialized("https://127.0.0.1:8443/cb").as_deref(),
            Some("https://127.0.0.1:8443")
        );
        assert_eq!(
            serialized("http://127.0.0.1:5000/after-logout").as_deref(),
            Some("http://127.0.0.1:5000")
        );
        assert_eq!(
            serialized("http://[::1]:5000/after-logout").as_deref(),
            Some("http://[::1]:5000")
        );
        assert_eq!(serialized("http://app.example/cb"), None);
        assert_eq!(serialized("http://127.0.0.2:5000/cb"), None);
        assert_eq!(serialized("myapp://callback"), None);
        assert_eq!(serialized("not a uri"), None);
    }
}
