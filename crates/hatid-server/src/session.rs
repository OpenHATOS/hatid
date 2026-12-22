//! Browser sessions. The cookie carries a random value. The store keeps only its SHA-256, and a
//! session lasts 14 days from sign-in.

use axum::extract::{FromRequestParts, OptionalFromRequestParts};
use axum::http::{HeaderMap, HeaderValue, header::COOKIE, request::Parts};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::UserId;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::AppState;
use crate::config::Config;
use crate::store::{
    AuditEvent, PasswordSession, SecretHash, SessionRow, StoreError, VerifiedPasskey,
    VerifiedPassword, now,
};
use crate::web::internal_error;

/// How long a session stays valid after sign-in.
pub const SESSION_TTL: Duration = Duration::days(14);

/// How long after sign-in a session may still add or remove a passkey. The account page checks it when a
/// change starts and again when it is committed, against the session's own sign-in time. A longer-ago
/// sign-in must sign in again first.
pub const RECENT_SIGN_IN: Duration = Duration::minutes(5);

/// Cookie name under https. The `__Host-` prefix makes the browser require `Secure`, `Path=/`, and
/// no `Domain`.
const SECURE_COOKIE: &str = "__Host-hatid_session";
/// Cookie name under plain http, which is only allowed for loopback issuers.
const PLAIN_COOKIE: &str = "hatid_session";

/// The signed-in user behind a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionUser {
    /// The user's ID.
    pub user_id: UserId,
    /// The user's login name.
    pub username: String,
    /// When the session began, which is when the user authenticated. ID tokens report it as
    /// `auth_time`.
    pub auth_time: OffsetDateTime,
    /// SHA-256 of the session ID, the value the store checks a session by. Account changes and
    /// authorization codes are bound to it.
    pub session_hash: SecretHash,
}

/// A session that a sign-in has just created: its `Set-Cookie` value, its sign-in time, and its hash.
pub struct NewSession {
    /// The `Set-Cookie` value that carries the session.
    pub cookie: HeaderValue,
    /// When the session began.
    pub auth_time: OffsetDateTime,
    /// SHA-256 of the session ID.
    pub session_hash: SecretHash,
}

/// The session cookie's name for this configuration.
#[must_use]
pub fn cookie_name(config: &Config) -> &'static str {
    if is_https(config) {
        SECURE_COOKIE
    } else {
        PLAIN_COOKIE
    }
}

fn is_https(config: &Config) -> bool {
    config.issuer.scheme() == "https"
}

/// Creates a session for `user_id`. Returns the `Set-Cookie` value that carries it, and the session's
/// creation time, which is the moment of authentication.
///
/// # Errors
///
/// Returns [`StoreError`] if the session cannot be stored.
///
/// # Panics
///
/// Never panics in practice: the cookie is built only from ASCII text.
pub async fn start(
    state: &AppState,
    user_id: UserId,
) -> Result<(HeaderValue, OffsetDateTime), StoreError> {
    let raw = random_value();
    let created_at = now();
    state
        .store
        .create_session(session_row(state, &raw, user_id, created_at))
        .await?;
    Ok((session_cookie(state, &raw), created_at))
}

/// Starts a session for a passkey sign-in, in one store transaction that also records the passkey's
/// new state and last use, and `audit`. The store refuses the session unless the passkey still belongs to
/// `user_id`, so a reset that completed after the assertion was verified leaves no session behind. `Ok(None)`
/// means the passkey is no longer registered to the user (or its state moved), and nothing was stored,
/// including `audit`.
///
/// # Errors
///
/// Returns [`StoreError`] if the store fails, including when `audit` cannot be stored. Nothing is stored then.
pub async fn start_with_passkey(
    state: &AppState,
    user_id: UserId,
    verified: &VerifiedPasskey,
    passkey_json: &str,
    audit: AuditEvent,
) -> Result<Option<NewSession>, StoreError> {
    let raw = random_value();
    let created_at = now();
    let stored = state
        .store
        .create_session_with_passkey(
            session_row(state, &raw, user_id, created_at),
            verified,
            passkey_json,
            created_at,
            audit,
        )
        .await?;
    Ok(stored.then(|| new_session(state, &raw, created_at)))
}

/// The outcome of a password and code sign-in at the store.
pub enum PasswordStart {
    /// The session is stored and the pair's step is recorded.
    Started(NewSession),
    /// The code's step was already used, so nothing was stored.
    Replayed,
    /// The pair, the user or the step no longer qualifies, so nothing was stored.
    Rejected,
}

/// Starts a session for a password and code sign-in, in one store transaction that records the pair's
/// step and `audit`. The store checks the pair against the user under the user's lock and checks the
/// step against the wall clock in `state.rate_clock`. Nothing is stored unless the outcome is
/// [`PasswordStart::Started`].
///
/// # Errors
///
/// Returns [`StoreError`] if the store fails. Nothing is stored then.
pub async fn start_with_password(
    state: &AppState,
    user_id: UserId,
    verified: &VerifiedPassword,
    audit: AuditEvent,
) -> Result<PasswordStart, StoreError> {
    let raw = random_value();
    let created_at = now();
    let outcome = state
        .store
        .create_session_with_password(
            session_row(state, &raw, user_id, created_at),
            verified,
            audit,
            &state.rate_clock,
        )
        .await?;
    Ok(match outcome {
        PasswordSession::Started => PasswordStart::Started(new_session(state, &raw, created_at)),
        PasswordSession::Replayed => PasswordStart::Replayed,
        PasswordSession::Rejected => PasswordStart::Rejected,
    })
}

/// Starts a session for the passkey setup has just registered, identified by its row `passkey_id`. The
/// store checks only that the row still belongs to `user_id`; it never writes the passkey's state, so a
/// newer state from a concurrent sign-in is kept. `Ok(None)` means the row is gone, and nothing was stored.
///
/// # Errors
///
/// Returns [`StoreError`] if the store fails.
pub async fn start_for_passkey(
    state: &AppState,
    user_id: UserId,
    passkey_id: Uuid,
) -> Result<Option<NewSession>, StoreError> {
    let raw = random_value();
    let created_at = now();
    let stored = state
        .store
        .create_session_for_passkey(session_row(state, &raw, user_id, created_at), passkey_id)
        .await?;
    Ok(stored.then(|| new_session(state, &raw, created_at)))
}

/// The session a store just wrote for `raw`, which started at `created_at`.
fn new_session(state: &AppState, raw: &str, created_at: OffsetDateTime) -> NewSession {
    NewSession {
        cookie: session_cookie(state, raw),
        auth_time: created_at,
        session_hash: SecretHash::of(raw),
    }
}

/// The row for a session whose ID is `raw`, which started at `created_at`.
fn session_row(
    state: &AppState,
    raw: &str,
    user_id: UserId,
    created_at: OffsetDateTime,
) -> SessionRow {
    SessionRow {
        id_hash: SecretHash::of(raw),
        tenant_id: state.tenant.id.clone(),
        user_id,
        created_at,
        expires_at: created_at + SESSION_TTL,
    }
}

/// The `Set-Cookie` value that carries the session `raw`.
fn session_cookie(state: &AppState, raw: &str) -> HeaderValue {
    let secure = secure_attribute(&state.config);
    let cookie = format!(
        "{}={raw}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure}",
        cookie_name(&state.config),
        SESSION_TTL.whole_seconds(),
    );
    HeaderValue::from_str(&cookie).expect("the cookie is built from ASCII")
}

/// The `Set-Cookie` value that ends the session cookie in the browser. It has the same name, path, and
/// attributes as the cookie a sign-in sets, so the browser replaces that cookie with an empty one that
/// expires now. It names no session value.
///
/// # Panics
///
/// Never panics in practice: the cookie is built only from ASCII text.
#[must_use]
pub fn clear_cookie(config: &Config) -> HeaderValue {
    let cookie = format!(
        "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{}",
        cookie_name(config),
        secure_attribute(config),
    );
    HeaderValue::from_str(&cookie).expect("the cookie is built from ASCII")
}

/// `; Secure` under https, and nothing under plain http.
fn secure_attribute(config: &Config) -> &'static str {
    if is_https(config) { "; Secure" } else { "" }
}

/// Whether a sign-in at `auth_time` is still recent at `at`: not older than [`RECENT_SIGN_IN`], and not
/// from the future.
#[must_use]
pub fn is_recent(auth_time: OffsetDateTime, at: OffsetDateTime) -> bool {
    let age = at - auth_time;
    age >= Duration::ZERO && age <= RECENT_SIGN_IN
}

/// 32 random bytes as unpadded base64url. Session IDs, authorization codes and refresh tokens use it.
pub(crate) fn random_value() -> String {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes[..]);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The user behind the session cookie in `headers`. `Ok(None)` means no valid session. A store
/// failure is an error, so a caller can tell "signed out" from "could not check".
///
/// # Errors
///
/// Returns [`StoreError`] if the session or user cannot be read.
pub(crate) async fn current_user(
    headers: &HeaderMap,
    state: &AppState,
) -> Result<Option<SessionUser>, StoreError> {
    let name = cookie_name(&state.config);
    let value = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|header| header.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(key, value)| (key == name).then_some(value));
    let Some(value) = value else {
        return Ok(None);
    };

    let hash = SecretHash::of(value);
    let Some(session) = state.store.get_session(&state.tenant.id, &hash).await? else {
        return Ok(None);
    };
    let Some(user) = state
        .store
        .get_user(&state.tenant.id, &session.user_id)
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(SessionUser {
        user_id: user.id,
        username: user.username,
        auth_time: session.created_at,
        session_hash: hash,
    }))
}

/// Requires a session. Without one, the request is redirected to sign-in.
impl FromRequestParts<AppState> for SessionUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        match current_user(&parts.headers, state)
            .await
            .map_err(internal_error)?
        {
            Some(user) => Ok(user),
            None => Err(Redirect::to("/signin").into_response()),
        }
    }
}

/// Takes the session if there is one, and `None` otherwise.
impl OptionalFromRequestParts<AppState> for SessionUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Option<Self>, Self::Rejection> {
        current_user(&parts.headers, state)
            .await
            .map_err(internal_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(issuer: &str) -> Config {
        let env = std::collections::HashMap::from([("HATID_ISSUER".to_owned(), issuer.to_owned())]);
        Config::load(None, &env).expect("valid test issuer")
    }

    #[test]
    fn https_issuer_uses_the_host_prefixed_cookie() {
        assert_eq!(
            cookie_name(&config("https://id.example.org")),
            "__Host-hatid_session"
        );
    }

    #[test]
    fn loopback_http_issuer_uses_the_plain_cookie() {
        assert_eq!(
            cookie_name(&config("http://localhost:8080")),
            "hatid_session"
        );
    }

    #[test]
    fn clear_cookie_matches_the_session_cookie_under_https() {
        assert_eq!(
            clear_cookie(&config("https://id.example.org"))
                .to_str()
                .expect("ASCII"),
            "__Host-hatid_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Secure"
        );
    }

    #[test]
    fn clear_cookie_under_loopback_http_has_no_secure_attribute() {
        assert_eq!(
            clear_cookie(&config("http://localhost:8080"))
                .to_str()
                .expect("ASCII"),
            "hatid_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
        );
    }

    #[test]
    fn random_values_are_unique_and_unpadded() {
        let first = random_value();
        let second = random_value();
        assert_ne!(first, second);
        assert_eq!(first.len(), 43, "32 bytes as unpadded base64url");
        assert!(!first.contains('='));
    }
}
