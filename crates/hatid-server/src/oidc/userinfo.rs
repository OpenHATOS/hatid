//! `GET /userinfo`: the claims that an access token's scope allows, for the subject it names.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use hatid::UserId;
use hatid::oidc::OAuthError;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    AccessClaims, access_identity, access_is_current, access_is_revoked, has_scope, no_store,
    user_claims,
};
use crate::AppState;

/// Handles `GET /userinfo` with a bearer access token. An ID token is refused, because it is not an
/// access token. A token without `openid` gets 403, as `OpenID` Connect requires.
///
/// The subject must still be enabled and at the token's access generation, so a disabled user's token,
/// or one from before a disable, is refused before any scope is judged. The groups come from the
/// membership as it is now, not as it was when the token was minted.
pub async fn userinfo(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(token) = bearer(&headers) else {
        return unauthorized(None);
    };
    let issuer = state.config.issuer_str();
    // The keys are read before the token is judged: a failed read is a server error, not an invalid token.
    let claims = {
        let Ok(keys) = state.keyring.current().await else {
            return crate::web::internal_error("signing keys unavailable");
        };
        keys.verify::<AccessClaims>(token, issuer, None)
    };
    let Ok(claims) = claims else {
        return unauthorized(Some("invalid_token"));
    };
    let Ok(subject) = Uuid::parse_str(&claims.sub) else {
        return unauthorized(Some("invalid_token"));
    };
    let user_id = UserId(subject);

    let user = match state.store.get_user(&state.tenant.id, &user_id).await {
        Ok(Some(user)) if access_is_current(&claims, &user) => user,
        Ok(_) => return unauthorized(Some("invalid_token")),
        Err(err) => return crate::web::internal_error(err),
    };
    // The token's own JTI, and its family's grant when it names one, must not be revoked. A malformed grant is refused.
    let Some(identity) = access_identity(&claims) else {
        return unauthorized(Some("invalid_token"));
    };
    match access_is_revoked(&state, &user_id, &identity).await {
        Ok(false) => {}
        Ok(true) => return unauthorized(Some("invalid_token")),
        Err(err) => return crate::web::internal_error(err),
    }
    // A token minted in a session is refused once that session is explicitly revoked, whatever its expiry.
    if let Some(sid) = &claims.sid {
        let Ok(session) = Uuid::parse_str(sid) else {
            return unauthorized(Some("invalid_token"));
        };
        match state
            .store
            .session_not_revoked(&state.tenant.id, &user_id, session)
            .await
        {
            Ok(true) => {}
            Ok(false) => return unauthorized(Some("invalid_token")),
            Err(err) => return crate::web::internal_error(err),
        }
    }
    if !has_scope(&claims.scope, "openid") {
        return no_store(error(
            StatusCode::FORBIDDEN,
            "insufficient_scope",
            "the token lacks the openid scope",
        ));
    }
    // Groups are read only when the claims will include them.
    let groups = if has_scope(&claims.scope, "groups") {
        match state.store.user_groups(&state.tenant.id, &user_id).await {
            Ok(groups) => groups,
            Err(err) => return crate::web::internal_error(err),
        }
    } else {
        Vec::new()
    };

    let mut body = user_claims(&claims.scope, &user, &groups);
    body.insert("sub".to_owned(), json!(claims.sub));
    no_store((StatusCode::OK, Json(Value::Object(body))).into_response())
}

/// The token from `Authorization: Bearer`, if the header carries one.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let text = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = text.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// A 401 with a `WWW-Authenticate: Bearer` challenge. `error` is omitted when no token was sent.
fn unauthorized(error_code: Option<&str>) -> Response {
    let challenge = match error_code {
        Some(code) => format!("Bearer error=\"{code}\""),
        None => "Bearer".to_owned(),
    };
    let mut response = error(
        StatusCode::UNAUTHORIZED,
        error_code.unwrap_or("invalid_request"),
        "the access token is missing or invalid",
    );
    if let Ok(value) = challenge.parse() {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    }
    no_store(response)
}

fn error(status: StatusCode, code: &str, description: &str) -> Response {
    (
        status,
        Json(OAuthError {
            error: code.to_owned(),
            error_description: Some(description.to_owned()),
        }),
    )
        .into_response()
}
