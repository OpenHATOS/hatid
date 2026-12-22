//! The account page. A signed-in user lists their own passkeys, adds one and removes another, and sees the
//! status of their password and authenticator-app pair, which they can set up, replace or remove. The page
//! shows the pair's times and never its hash or key. Adding and removing need a sign-in from the last five
//! minutes (see [`session::RECENT_SIGN_IN`]). The add ceremony checks that again when it finishes, and
//! the store checks it under the user's lock when the change is committed, so a sign-in that ages out
//! between the steps cannot make a change.
//!
//! Every state-changing request must name this server's origin (see [`super::same_origin`]). The
//! listing never includes passkey state or credential IDs: each row shows only a name and two times.

use askama::Template;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, CredentialID, PasskeyRegistration, RegisterPublicKeyCredential,
};

use super::setup::{DUPLICATE_PASSKEY, NOT_RESIDENT, no_store};
use super::{
    ApiError, CEREMONY_EXPIRED, Started, encode_credential_id, internal_error, message_page,
    put_ceremony, render, reports_non_resident, require_resident_key, same_origin, take_ceremony,
};
use crate::AppState;
use crate::session::{RECENT_SIGN_IN, SessionUser, clear_cookie, is_recent};
use crate::store::{
    AccountChange, AuditEvent, CREDENTIAL_REGISTERED, FactorRemoval, PasskeyRow, RecentSession,
    SessionActor, SessionRevocation, SessionSummary, StoreError, now,
};

/// Where a sign-in returns the browser to after the account page asked for one.
const ACCOUNT_PATH: &str = "/account";
/// The sign-in link for an account page that needs a recent sign-in.
const SIGNIN_FOR_ACCOUNT: &str = "/signin?return_to=%2Faccount";

/// Shown when a change needs a sign-in from the last five minutes.
const REAUTH_REQUIRED: &str =
    "Sign in again to change your passkeys. Your last sign-in is older than five minutes.";
/// Shown for a state-changing request from another origin.
const CROSS_ORIGIN: &str =
    "This request did not come from this server's own pages, so it was refused.";
/// The name a new passkey gets when the user gives none.
const DEFAULT_PASSKEY_NAME: &str = "Passkey";
/// The longest name a passkey may carry.
const MAX_NAME_CHARS: usize = 64;

#[derive(Template)]
#[template(path = "account.html")]
struct AccountPage {
    username: String,
    passkeys: Vec<PasskeyView>,
    password: PasswordView,
    sessions: Vec<SessionView>,
    recent: bool,
    /// The only passkey is the last factor, because no pair exists. The page shows no removal for it.
    passkey_is_last: bool,
    notice: &'static str,
}

/// One row of the passkey list: the fields the page shows, and nothing else.
struct PasskeyView {
    id: String,
    name: String,
    created: String,
    last_used: String,
}

/// The password and authenticator-app pair as the account page shows it. It has the pair's status and times,
/// never its hash or key.
struct PasswordView {
    /// `set` or `unset`, the status the page states.
    state: &'static str,
    has_password: bool,
    /// The pair's ID, which the removal form posts back so that only this pair can be removed. It is empty
    /// when there is no pair. It is an identifier, never the hash or the key.
    id: String,
    created: String,
    last_used: String,
    /// The pair may be removed: it is not the last factor, because a passkey remains.
    removable: bool,
}

/// One row of the session list. `id` is the session's public ID, the only handle the page names. The page
/// shows when it began, when it expires, and whether it is active or expired but still holding grants.
struct SessionView {
    id: String,
    created: String,
    expires: String,
    current: bool,
    active: bool,
    status: &'static str,
}

/// The sign-out confirmation. It is a page only: the change happens on the POST.
#[derive(Template)]
#[template(path = "signout.html")]
struct SignOutPage {}

/// The page's query: `?notice=`, one of a fixed set of codes that each name a message.
#[derive(Deserialize)]
pub struct PageQuery {
    notice: Option<String>,
}

/// The form that removes a passkey.
#[derive(Deserialize)]
pub struct RemoveForm {
    passkey_id: String,
}

/// The body that finishes an add ceremony. `name` is optional; the form also carries it at start, which is
/// ignored there.
#[derive(Deserialize)]
pub struct AddFinish {
    ceremony_id: Uuid,
    credential: RegisterPublicKeyCredential,
    #[serde(default)]
    name: String,
}

/// Server-held state between the add start and finish. It records whose session started the change, so a
/// finish from another session or for another user is refused.
#[derive(Serialize, Deserialize)]
struct AddState {
    registration: PasskeyRegistration,
    user_id: Uuid,
    /// The session's hash, as its 64 hex characters.
    session_hash: String,
}

/// The account page's referrer policy. Its removal form is a same-origin POST from this page, and under
/// `no-referrer` a browser sends `Origin: null` there, which the same-origin check refuses. `same-origin`
/// keeps the issuer origin on that POST and still sends no referrer to other sites.
const ACCOUNT_REFERRER_POLICY: &str = "same-origin";

/// Marks an account response `no-store` and gives it the account page's referrer policy.
fn account_response(response: Response) -> Response {
    let mut response = no_store(response);
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static(ACCOUNT_REFERRER_POLICY),
    );
    response
}

/// `GET /account`: the signed-in user's passkeys, with the controls for changing them. Anyone without a
/// session is sent to sign in, and comes back here.
pub async fn page(
    State(state): State<AppState>,
    user: Option<SessionUser>,
    Query(query): Query<PageQuery>,
) -> Response {
    let Some(user) = user else {
        return Redirect::to(SIGNIN_FOR_ACCOUNT).into_response();
    };
    let rows = match state
        .store
        .passkeys_for_user(&state.tenant.id, &user.user_id)
        .await
    {
        Ok(rows) => rows,
        Err(err) => return internal_error(err),
    };
    // The pair is read for its status only. Its hash and sealed key are never copied into the page.
    let pair = match state
        .store
        .password_credential(&state.tenant.id, &user.user_id)
        .await
    {
        Ok(pair) => pair,
        Err(err) => return internal_error(err),
    };
    let passkey_count = rows.len();
    let has_password = pair.is_some();
    let password_id = pair
        .as_ref()
        .map_or_else(String::new, |pair| pair.id.to_string());
    let (password_created, password_last_used) = pair.map_or_else(
        || (String::new(), String::new()),
        |pair| {
            (
                format_time(pair.created_at),
                pair.last_used_at.map_or_else(String::new, format_time),
            )
        },
    );
    let passkeys = rows
        .into_iter()
        .map(|row| PasskeyView {
            id: row.id.to_string(),
            name: row.name,
            created: format_time(row.created_at),
            last_used: row.last_used_at.map_or_else(String::new, format_time),
        })
        .collect();
    let sessions = match state
        .store
        .list_sessions(&state.tenant.id, &user.user_id, Some(&user.session_hash))
        .await
    {
        Ok(rows) => rows.iter().map(session_view).collect(),
        Err(err) => return internal_error(err),
    };
    account_response(render(
        StatusCode::OK,
        &AccountPage {
            username: user.username.clone(),
            passkeys,
            password: PasswordView {
                state: if has_password { "set" } else { "unset" },
                has_password,
                id: password_id,
                created: password_created,
                last_used: password_last_used,
                removable: has_password && passkey_count > 0,
            },
            sessions,
            recent: is_recent(user.auth_time, now()),
            passkey_is_last: passkey_count == 1 && !has_password,
            notice: account_notice(query.notice.as_deref(), has_password),
        },
    ))
}

/// `POST /account/passkeys/start`: a registration challenge for an additional passkey. It needs a session
/// from the last five minutes, and it excludes the passkeys the user already has.
///
/// # Errors
///
/// Returns 403 for a request from another origin, 401 when there is no session or it is not recent, and 500
/// when the store or the WebAuthn library fails.
pub async fn add_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: Option<SessionUser>,
    _body: Bytes,
) -> Result<Json<Started<CreationChallengeResponse>>, ApiError> {
    check_origin(&state, &headers)?;
    let user = recent_user(user)?;
    crate::rate_limit::charge_account(&state, &user.user_id).await?;

    let existing = state
        .store
        .passkeys_for_user(&state.tenant.id, &user.user_id)
        .await?;
    let exclude: Vec<CredentialID> = existing
        .iter()
        .filter_map(|row| URL_SAFE_NO_PAD.decode(&row.credential_id).ok())
        .collect();
    let (mut options, registration) = state
        .webauthn
        .start_passkey_registration(
            user.user_id.0,
            &user.username,
            &user.username,
            Some(exclude),
        )
        .map_err(ApiError::internal)?;
    require_resident_key(&mut options);
    let ceremony_id = put_ceremony(
        &state,
        "account-add",
        &AddState {
            registration,
            user_id: user.user_id.0,
            session_hash: user.session_hash.as_str().to_owned(),
        },
    )
    .await?;
    Ok(Json(Started {
        ceremony_id,
        options,
    }))
}

/// `POST /account/passkeys/finish`: verifies the new passkey and stores it, if the ceremony was started by
/// this session and the session is still recent.
///
/// # Errors
///
/// Returns 403 for another origin, 401 when the sign-in is no longer recent, 410 for a ceremony that is
/// expired, spent, or started by another session or user, 400 for a passkey that fails verification, is not
/// resident, or is already registered, and 500 when the store fails.
pub async fn add_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: Option<SessionUser>,
    Json(request): Json<AddFinish>,
) -> Result<Response, ApiError> {
    check_origin(&state, &headers)?;
    let user = recent_user(user)?;
    crate::rate_limit::charge_account(&state, &user.user_id).await?;
    let pending: AddState = take_ceremony(&state, "account-add", request.ceremony_id).await?;
    if pending.user_id != user.user_id.0 || pending.session_hash != user.session_hash.as_str() {
        return Err(ApiError::new(StatusCode::GONE, CEREMONY_EXPIRED));
    }

    let passkey = state
        .webauthn
        .finish_passkey_registration(&request.credential, &pending.registration)
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "The passkey could not be registered. Start again.",
            )
        })?;
    if reports_non_resident(&request.credential) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, NOT_RESIDENT));
    }
    let credential_id = encode_credential_id(passkey.cred_id().as_slice());
    let passkey_json = serde_json::to_string(&passkey).map_err(ApiError::internal)?;
    let row = PasskeyRow {
        id: Uuid::new_v4(),
        user_id: user.user_id.clone(),
        credential_id,
        passkey_json,
        name: clean_name(&request.name),
        created_at: now(),
        last_used_at: None,
    };
    let audit = AuditEvent {
        actor: Some(user.user_id.clone()),
        action: "user.passkey.add".to_owned(),
        detail: json!({ "user_id": user.user_id.0.to_string(), "passkey_id": row.id.to_string() }),
    };
    let session = RecentSession {
        id_hash: &user.session_hash,
        user: &user.user_id,
        max_age: RECENT_SIGN_IN,
    };
    match state
        .store
        .add_passkey_recent(&state.tenant.id, &session, row, audit)
        .await
    {
        Ok(AccountChange::Applied) => Ok(account_response(
            Json(json!({ "redirect": "/account?notice=added" })).into_response(),
        )),
        Ok(AccountChange::ReauthRequired | AccountChange::CeremonyGone) => {
            Err(ApiError::new(StatusCode::UNAUTHORIZED, REAUTH_REQUIRED))
        }
        Err(StoreError::Conflict(message)) if message == CREDENTIAL_REGISTERED => {
            Err(ApiError::new(StatusCode::BAD_REQUEST, DUPLICATE_PASSKEY))
        }
        Err(other) => Err(other.into()),
    }
}

/// `POST /account/passkeys/remove`: deletes one of the user's own passkeys. The store refuses the last one,
/// and a removal of a passkey that is not this user's. The answer is a redirect back to the account page
/// with a notice, or to sign in again when the sign-in is not recent.
pub async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: Option<SessionUser>,
    axum::Form(form): axum::Form<RemoveForm>,
) -> Response {
    account_response(remove_passkey(&state, &headers, user, form).await)
}

async fn remove_passkey(
    state: &AppState,
    headers: &HeaderMap,
    user: Option<SessionUser>,
    form: RemoveForm,
) -> Response {
    if !same_origin(state, headers) {
        return message_page(StatusCode::FORBIDDEN, "Request refused", CROSS_ORIGIN);
    }
    let Some(user) = user else {
        return Redirect::to(SIGNIN_FOR_ACCOUNT).into_response();
    };
    if !is_recent(user.auth_time, now()) {
        return Redirect::to(SIGNIN_FOR_ACCOUNT).into_response();
    }
    let Ok(passkey_id) = Uuid::parse_str(&form.passkey_id) else {
        return see_account("missing");
    };

    let audit = AuditEvent {
        actor: Some(user.user_id.clone()),
        action: "user.passkey.remove".to_owned(),
        detail: json!({ "user_id": user.user_id.0.to_string(), "passkey_id": passkey_id.to_string() }),
    };
    let session = RecentSession {
        id_hash: &user.session_hash,
        user: &user.user_id,
        max_age: RECENT_SIGN_IN,
    };
    match state
        .store
        .remove_passkey_recent(&state.tenant.id, &session, passkey_id, audit)
        .await
    {
        Ok(FactorRemoval::Removed) => see_account("removed"),
        Ok(FactorRemoval::ReauthRequired) => Redirect::to(SIGNIN_FOR_ACCOUNT).into_response(),
        Ok(FactorRemoval::NotFound) => see_account("missing"),
        Ok(FactorRemoval::LastFactor) => see_account("last"),
        Err(err) => internal_error(err),
    }
}

/// `GET /signout`: a confirmation page with the button that signs this browser out. It changes nothing, so a
/// link or an image cannot sign anyone out.
pub async fn sign_out_page() -> Response {
    account_response(render(StatusCode::OK, &SignOutPage {}))
}

/// `POST /signout`: ends the session this browser is using, whatever sign-in it began under, and clears its
/// cookie. It needs no recent sign-in. Without a live session the browser is sent to sign in.
pub async fn sign_out(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: Option<SessionUser>,
) -> Response {
    account_response(sign_out_now(&state, &headers, user).await)
}

async fn sign_out_now(
    state: &AppState,
    headers: &HeaderMap,
    user: Option<SessionUser>,
) -> Response {
    if !same_origin(state, headers) {
        return message_page(StatusCode::FORBIDDEN, "Request refused", CROSS_ORIGIN);
    }
    let Some(user) = user else {
        return Redirect::to(SIGNIN_FOR_ACCOUNT).into_response();
    };
    let current = match current_session_id(state, &user).await {
        Ok(Some(id)) => id,
        Ok(None) => return Redirect::to(SIGNIN_FOR_ACCOUNT).into_response(),
        Err(err) => return internal_error(err),
    };
    match end_session(state, &user, current).await {
        Ok(SessionRevocation::Revoked(_)) => signed_out(state),
        Ok(_) => Redirect::to(SIGNIN_FOR_ACCOUNT).into_response(),
        Err(err) => internal_error(err),
    }
}

/// `POST /account/sessions/{session}/revoke`: ends one of the signed-in user's own sessions. Ending the
/// session this browser is using signs it out and clears its cookie. Another user's session, a malformed
/// ID, and a session already ended are reported on the account page, and nothing else changes.
pub async fn revoke_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: Option<SessionUser>,
    Path(session): Path<String>,
) -> Response {
    account_response(revoke_one(&state, &headers, user, &session).await)
}

async fn revoke_one(
    state: &AppState,
    headers: &HeaderMap,
    user: Option<SessionUser>,
    session: &str,
) -> Response {
    if !same_origin(state, headers) {
        return message_page(StatusCode::FORBIDDEN, "Request refused", CROSS_ORIGIN);
    }
    let Some(user) = user else {
        return Redirect::to(SIGNIN_FOR_ACCOUNT).into_response();
    };
    let Ok(target) = Uuid::parse_str(session) else {
        return see_account("session-missing");
    };
    let current = match current_session_id(state, &user).await {
        Ok(Some(id)) => id,
        Ok(None) => return Redirect::to(SIGNIN_FOR_ACCOUNT).into_response(),
        Err(err) => return internal_error(err),
    };
    match end_session(state, &user, target).await {
        Ok(SessionRevocation::Revoked(_)) if target == current => signed_out(state),
        Ok(SessionRevocation::Revoked(_)) => see_account("session-ended"),
        Ok(SessionRevocation::AlreadyEnded) => see_account("session-already-ended"),
        Ok(SessionRevocation::NotFound) => see_account("session-missing"),
        Ok(SessionRevocation::Refused) => Redirect::to(SIGNIN_FOR_ACCOUNT).into_response(),
        Err(err) => internal_error(err),
    }
}

/// `POST /account/sessions/revoke-all`: ends every session of the signed-in user, this one included, and
/// clears this browser's cookie. Other users are untouched.
pub async fn revoke_all_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: Option<SessionUser>,
) -> Response {
    account_response(revoke_all_now(&state, &headers, user).await)
}

async fn revoke_all_now(
    state: &AppState,
    headers: &HeaderMap,
    user: Option<SessionUser>,
) -> Response {
    if !same_origin(state, headers) {
        return message_page(StatusCode::FORBIDDEN, "Request refused", CROSS_ORIGIN);
    }
    let Some(user) = user else {
        return Redirect::to(SIGNIN_FOR_ACCOUNT).into_response();
    };
    let audit = AuditEvent {
        actor: Some(user.user_id.clone()),
        action: "user.sessions.revoke_all".to_owned(),
        detail: json!({ "user_id": user.user_id.0.to_string() }),
    };
    match state
        .store
        .revoke_user_sessions_audited(
            &state.tenant.id,
            &user.user_id,
            SessionActor::SelfSession {
                current: &user.session_hash,
            },
            audit,
        )
        .await
    {
        Ok(Some(_)) => signed_out(state),
        Ok(None) => Redirect::to(SIGNIN_FOR_ACCOUNT).into_response(),
        Err(err) => internal_error(err),
    }
}

/// Ends one session of the user, acting through the browser's own session. The store checks the acting
/// session under the user's lock, and audits the end only when it happens.
pub(crate) async fn end_session(
    state: &AppState,
    user: &SessionUser,
    target: Uuid,
) -> Result<SessionRevocation, StoreError> {
    let audit = AuditEvent {
        actor: Some(user.user_id.clone()),
        action: "user.session.revoke".to_owned(),
        detail: json!({ "user_id": user.user_id.0.to_string(), "session_id": target.to_string() }),
    };
    state
        .store
        .revoke_session_audited(
            &state.tenant.id,
            &user.user_id,
            target,
            SessionActor::SelfSession {
                current: &user.session_hash,
            },
            audit,
        )
        .await
}

/// The public ID of the session this browser is using, if it is still active.
pub(crate) async fn current_session_id(
    state: &AppState,
    user: &SessionUser,
) -> Result<Option<Uuid>, StoreError> {
    let rows = state
        .store
        .list_sessions(&state.tenant.id, &user.user_id, Some(&user.session_hash))
        .await?;
    Ok(rows
        .into_iter()
        .find(|row| row.current)
        .map(|row| row.public_id))
}

/// The page that follows an end of this browser's session: a fixed message, and the cookie cleared with the
/// attributes the cookie was set with.
pub(crate) fn signed_out(state: &AppState) -> Response {
    let mut response = message_page(
        StatusCode::OK,
        "Signed out",
        "This browser is signed out. Sign in again to continue.",
    );
    response
        .headers_mut()
        .append(header::SET_COOKIE, clear_cookie(&state.config));
    response
}

/// One session as the account page shows it.
fn session_view(row: &SessionSummary) -> SessionView {
    SessionView {
        id: row.public_id.to_string(),
        created: format_time(row.created_at),
        expires: format_time(row.expires_at),
        current: row.current,
        active: row.active,
        status: if row.active { "active" } else { "expired" },
    }
}

/// The session a change may rest on, or the 401 that asks for a sign-in again.
fn recent_user(user: Option<SessionUser>) -> Result<SessionUser, ApiError> {
    match user {
        Some(user) if is_recent(user.auth_time, now()) => Ok(user),
        _ => Err(ApiError::new(StatusCode::UNAUTHORIZED, REAUTH_REQUIRED)),
    }
}

fn check_origin(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    if same_origin(state, headers) {
        Ok(())
    } else {
        Err(ApiError::new(StatusCode::FORBIDDEN, CROSS_ORIGIN))
    }
}

/// A redirect to the account page carrying one notice code.
fn see_account(notice: &str) -> Response {
    Redirect::to(&format!("{ACCOUNT_PATH}?notice={notice}")).into_response()
}

/// The message for a notice on the account page. `last` answers both a passkey removal and a pair removal, and
/// the account's state says which one it was: a pair-only account has a pair and no other factor, so the pair is
/// the one the account keeps. Any other account with `last` is refusing its last passkey.
fn account_notice(code: Option<&str>, has_password: bool) -> &'static str {
    match code {
        Some("last") if has_password => {
            "You cannot remove the password and authenticator app while it is your only sign-in method. Add a passkey first, then remove it."
        }
        _ => notice_text(code),
    }
}

/// The message for a notice code. An unknown code shows nothing, so the query cannot inject text.
fn notice_text(code: Option<&str>) -> &'static str {
    match code {
        Some("added") => "Passkey added.",
        Some("removed") => "Passkey removed.",
        Some("last") => {
            "You cannot remove your last sign-in method. Add a passkey or set up a password and authenticator app first, then remove this one."
        }
        Some("password-set") => {
            "Password and authenticator app saved. Wait for the next code in your app before you sign in with them."
        }
        Some("password-removed") => "Password and authenticator app removed.",
        // Both removals answer `missing` when the factor they named is no longer on the account, so the text names none.
        Some("missing") => "That sign-in method is no longer on this account.",
        Some("session-ended") => "Session ended.",
        Some("session-already-ended") => "That session had already ended.",
        Some("session-missing") => "That session is no longer on this account.",
        _ => "",
    }
}

/// The name a passkey is given: trimmed, without control characters, at most 64 characters, and a default
/// when nothing is left.
fn clean_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        DEFAULT_PASSKEY_NAME.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// An RFC 3339 timestamp, or an empty string if it cannot be formatted.
fn format_time(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use axum::http::header;

    use super::*;

    #[test]
    fn names_are_trimmed_bounded_and_never_empty() {
        assert_eq!(clean_name("  Work laptop  "), "Work laptop");
        assert_eq!(clean_name("   "), DEFAULT_PASSKEY_NAME);
        assert_eq!(clean_name("a\nb\u{7}c"), "abc");
        assert_eq!(clean_name(&"x".repeat(200)).chars().count(), MAX_NAME_CHARS);
    }

    #[test]
    fn only_fixed_notice_codes_show_text() {
        assert_eq!(notice_text(Some("removed")), "Passkey removed.");
        assert_eq!(notice_text(Some("<script>")), "");
        assert_eq!(notice_text(None), "");
    }

    #[test]
    fn redirects_to_the_account_page_carry_only_fixed_codes() {
        let response = see_account("last");
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/account?notice=last")
        );
    }
}
