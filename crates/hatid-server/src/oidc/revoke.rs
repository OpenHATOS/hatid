//! `POST /revoke`: RFC 7009 token revocation.
//!
//! The client authenticates exactly as it does at `/token`: `client_secret_basic`, `client_secret_post`, or
//! no secret for a public client. The token is then revoked by its kind:
//!
//! - A signed access JWT that verifies for this client (issuer, audience, `client_id`, subject, JTI and
//!   expiry) ends that one access token, by its JTI. Its refresh family keeps working.
//! - An opaque value of the exact shape this server issues as a refresh token (32 random bytes, unpadded
//!   base64url) is a refresh token, and its whole family ends: the current token, the rotated ones, and every
//!   access token the family issued. That shape is checked without reading the signing keys, because no signed
//!   JWT has it. A key read that fails therefore cannot change the answer for a real refresh token.
//! - Anything else is judged with the signing keys first, and then is a refresh token by the same rule. A
//!   failed key read is a server error for such a value, and it is never taken as a refresh token.
//!
//! Every answer that is not a refusal is `200` with an empty body, whatever became of the token: unknown,
//! forged, expired, already ended, an ID token, or another client's token. Only a `401 invalid_client`
//! reveals anything, and only about the client. Every answer carries `Cache-Control: no-store`.
//!
//! An access token whose family or session has already ended is still given its own JTI tombstone when it is
//! presented. The store does not read the family's state first, so the one write stays lock-ordered and
//! simple. The row is precise (one JTI, expiring with the token), and the `token.access_revoked` audit event
//! is written only when that row is new. Nothing else changes, and nothing is revoked beyond the token itself.
//!
//! The `token_type_hint` parameter is ignored (RFC 7009 §2.1 lets a server do so). RFC 7009 §2.2.1 requires
//! a server that cannot find a token under the hinted type to search its other types. This server searches
//! both kinds for every token, so the hint can never change the outcome. Unsupported token types are never
//! refused, because none is refused by name.

use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::UserId;
use uuid::Uuid;

use super::token::{Failure, authenticate_client, basic_credentials};
use super::{AccessClaims, access_identity, no_store};
use crate::AppState;
use crate::crypto::signing::Keyring;
use crate::store::{AccessIdentity, ClientCredentialCheck, ClientRow, Revocation, SecretHash, now};

/// The largest body the endpoint reads. A revocation form carries one token and the client's credentials,
/// so this is far above any real request and far below what a body could cost to hold.
const MAX_BODY: usize = 8 * 1024;
/// Tombstones deleted per table by the purge that follows each successful request. The purge is bounded, so
/// a request never does unbounded cleanup work.
const PURGE_BATCH: u32 = 100;

/// The fields the endpoint reads from its form. Unknown fields and the hint are ignored. The struct has no
/// `Debug`, so a token or secret cannot reach a log through it.
#[derive(Default)]
pub(super) struct RevokeForm {
    pub(super) token: Option<String>,
    pub(super) client_id: Option<String>,
    pub(super) client_secret: Option<String>,
}

/// Handles `POST /revoke`.
pub async fn revoke(State(state): State<AppState>, headers: HeaderMap, body: Body) -> Response {
    match revoke_request(&state, &headers, body).await {
        Ok(()) => {
            purge_expired(&state).await;
            no_store(StatusCode::OK.into_response())
        }
        Err(failure) => failure.into_response(),
    }
}

/// Handles a request whose method is not `POST`. Nothing is read or revoked. RFC 9110 requires the `Allow`
/// header on a 405, and the response stays `no-store` like every other answer here.
pub async fn method_not_allowed() -> Response {
    let mut response = Failure::method_not_allowed().into_response();
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST"));
    response
}

/// Parses the form, then authenticates the client, then checks that a token was sent, as `/token` does: client
/// authentication comes before any check of the request's own parameters. A refused client is the only
/// failure that is reported as such.
async fn revoke_request(state: &AppState, headers: &HeaderMap, body: Body) -> Result<(), Failure> {
    let form = read_form(headers, body).await?;
    let client = authenticate_client(
        state,
        headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
    .await?;
    let token = form
        .token
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Failure::invalid_request("token is required"))?;
    let credential = ClientCredentialCheck {
        client_id: &client.id,
        secret_hash: client.secret_hash.as_deref(),
    };

    let stored = if is_issued_refresh_token(token) {
        // An issued refresh token is never a signed JWT, so nothing about it needs the keys. Its family ends
        // directly, and a key failure cannot change the answer.
        state
            .store
            .revoke_refresh_family(&state.tenant.id, credential, &SecretHash::of(token))
            .await
    } else {
        // Any other value is judged with the keys first. A failed read is a server error, never a revocation of
        // the value as a refresh token, so the snapshot is read first and dropped before the store call.
        let keys = state
            .keyring
            .current()
            .await
            .map_err(|_| Failure::server("signing keys unavailable"))?;
        let owned = super::service::owned_token(state, &keys, &client, token);
        let human = if owned.is_none() {
            access_token_of(state, &keys, &client, token)
        } else {
            None
        };
        drop(keys);
        if let Some((jti, expires)) = owned {
            state
                .store
                .revoke_service_token(
                    &state.tenant.id,
                    credential,
                    client.target_client_id.as_deref().unwrap_or_default(),
                    &jti,
                    expires,
                )
                .await
        } else {
            match human {
                Some((user, identity)) => {
                    state
                        .store
                        .revoke_access_token(
                            &state.tenant.id,
                            &user,
                            credential,
                            &identity.jti,
                            identity.expires_at,
                        )
                        .await
                }
                None => {
                    state
                        .store
                        .revoke_refresh_family(&state.tenant.id, credential, &SecretHash::of(token))
                        .await
                }
            }
        }
    };
    match stored.map_err(|_| Failure::server("revocation failed"))? {
        // The credential the client authenticated with was changed under the store's lock. That is a
        // refused client, answered as the token endpoint answers one.
        Revocation::ClientRefused => Err(Failure::invalid_client(
            basic_credentials(headers).is_ok_and(|basic| basic.is_some()),
        )),
        Revocation::Revoked | Revocation::Unchanged => Ok(()),
    }
}

/// Whether `token` has the exact shape of a refresh token this server issues: 32 random bytes as unpadded base64url,
/// which is 43 characters. The decode is strict, so only the canonical encoding passes, and a signed JWT never
/// passes because its dots are outside the alphabet. The shape is all that is read. A value that has it is judged
/// as a refresh token, and the store finds nothing when it names none.
fn is_issued_refresh_token(token: &str) -> bool {
    token.len() == 43
        && URL_SAFE_NO_PAD
            .decode(token)
            .is_ok_and(|bytes| bytes.len() == 32)
}

/// The verified identity of an access token this client was issued, with the subject it names. `None` for
/// anything else: a token from another issuer, a token for another audience or client, an ID token, an
/// expired token, or a token whose claims are malformed. Such a token is then judged as a refresh token.
fn access_token_of(
    state: &AppState,
    keys: &Keyring,
    client: &ClientRow,
    token: &str,
) -> Option<(UserId, AccessIdentity)> {
    let claims: AccessClaims = keys
        .verify(token, state.config.issuer_str(), Some(&client.id))
        .ok()?;
    let identity = access_identity(&claims)?;
    if identity.client_id != client.id {
        return None;
    }
    let subject = Uuid::parse_str(&claims.sub).ok()?;
    Some((UserId(subject), identity))
}

/// Reads the form. The content type and the size are checked before the body is parsed, and a repeated
/// parameter is refused. Nothing from the body is echoed in an error.
pub(super) async fn read_form(headers: &HeaderMap, body: Body) -> Result<RevokeForm, Failure> {
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if declared.is_some_and(|length| length > MAX_BODY) {
        return Err(Failure::payload_too_large());
    }
    if !is_form(headers) {
        return Err(Failure::invalid_request(
            "the body must be a form-encoded request",
        ));
    }
    // A body that is not complete within the limit is refused as too large, whether it was longer or cut short.
    let bytes = to_bytes(body, MAX_BODY)
        .await
        .map_err(|_| Failure::payload_too_large())?;

    let mut form = RevokeForm::default();
    for (name, value) in url::form_urlencoded::parse(&bytes) {
        let slot = match name.as_ref() {
            "token" => &mut form.token,
            "client_id" => &mut form.client_id,
            "client_secret" => &mut form.client_secret,
            _ => continue,
        };
        if slot.replace(value.into_owned()).is_some() {
            return Err(Failure::invalid_request("a parameter is repeated"));
        }
    }
    Ok(form)
}

/// Whether the request declares `application/x-www-form-urlencoded`, ignoring any parameters.
fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

/// Deletes a bounded batch of expired tombstones after a successful revocation. A failure is logged and not
/// reported: the revocation already happened, and the next request tries again.
async fn purge_expired(state: &AppState) {
    if let Err(err) = state
        .store
        .purge_revocation_tombstones(now(), PURGE_BATCH)
        .await
    {
        tracing::warn!(error = %err, "purging expired revocation tombstones failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::random_value;

    #[test]
    fn issued_refresh_tokens_have_the_shape_judged_without_keys() {
        for _ in 0..64 {
            let issued = random_value();
            assert!(
                is_issued_refresh_token(&issued),
                "a value the session module issues has the refresh token shape"
            );
        }
    }

    #[test]
    fn other_values_do_not_have_the_refresh_token_shape() {
        let dotted = format!("{}.{}", "a".repeat(21), "b".repeat(21));
        assert!(
            !is_issued_refresh_token(&dotted),
            "a value with dots is never a refresh token shape"
        );
        assert!(
            !is_issued_refresh_token("not-a-token"),
            "a short value is not judged as a refresh token shape"
        );
        assert!(
            !is_issued_refresh_token(&"A".repeat(44)),
            "one character too long is not the refresh token shape"
        );
        assert!(
            !is_issued_refresh_token(&format!("{}!", "A".repeat(42))),
            "a character outside the base64url alphabet is refused"
        );
    }
}
