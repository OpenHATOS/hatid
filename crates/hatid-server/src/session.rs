//! Browser sessions. The cookie carries a random value. The store keeps only its SHA-256, and a
//! session lasts 14 days from sign-in.

use axum::extract::{FromRequestParts, OptionalFromRequestParts};
use axum::http::{HeaderMap, HeaderValue, header::COOKIE, request::Parts};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::UserId;
use time::{Duration, OffsetDateTime};

use crate::AppState;
use crate::config::Config;
use crate::store::{SecretHash, SessionRow, StoreError, now};
use crate::web::internal_error;

/// How long a session stays valid after sign-in.
pub const SESSION_TTL: Duration = Duration::days(14);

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
        .create_session(SessionRow {
            id_hash: SecretHash::of(&raw),
            tenant_id: state.tenant.id.clone(),
            user_id,
            created_at,
            expires_at: created_at + SESSION_TTL,
        })
        .await?;

    let secure = if is_https(&state.config) {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{}={raw}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure}",
        cookie_name(&state.config),
        SESSION_TTL.whole_seconds(),
    );
    let value = HeaderValue::from_str(&cookie).expect("the cookie is built from ASCII");
    Ok((value, created_at))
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
    fn random_values_are_unique_and_unpadded() {
        let first = random_value();
        let second = random_value();
        assert_ne!(first, second);
        assert_eq!(first.len(), 43, "32 bytes as unpadded base64url");
        assert!(!first.contains('='));
    }
}
