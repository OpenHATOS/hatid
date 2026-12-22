//! `POST /device_authorization`: RFC 8628 §3.1 and §3.2, device authorization initiation (issue 22, checkpoint 2a).
//!
//! The client authenticates exactly as it does at `/token` and `/revoke`: `client_secret_basic`, `client_secret_post`,
//! or no secret for a public client. The shared token IP gate charges the request once, before the form is read.
//! A client that did not register the device grant is refused before anything is generated or stored.
//!
//! The requested scope is canonical: whitespace-separated, first occurrence kept, no repeats. Every scope must be one
//! the server offers and the client registered, or the request is refused as `invalid_scope`. An omitted scope
//! defaults to `openid`, when the client registered it. An explicit empty scope is refused.
//!
//! The answer carries a 256-bit random device code and an 8-character human user code, displayed as `XXXX-XXXX`.
//! Only their hashes are stored: the device code as a domain-separated SHA-256, the user code as an HMAC under the
//! user-code key. The answer has no `verification_uri_complete`, so the user code appears in no URL. Every answer
//! carries `Cache-Control: no-store`, and no answer or diagnostic carries a code, a token, a secret or a body.

use std::future::Future;

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use hatid::oidc::TokenResponse;
use uuid::Uuid;

use super::token::{
    Failure, Issued, authenticate_client, basic_credentials, build_tokens, finish_response,
};
use super::{SCOPES_SUPPORTED, no_store};
use crate::AppState;
use crate::session::random_value;
use crate::store::{
    CLIENT_CHANGED, ClientCheck, ClientRow, DEVICE_CODE_GRANT, DEVICE_CODE_TTL,
    DEVICE_INTERVAL_SECS, DEVICE_PROOF_MISMATCH, DEVICE_SUCCESSOR_MISMATCH, DeviceIssue,
    DevicePoll, NewDeviceGrant, StoreError, USER_CODE_COLLISION, UserRow, device_code_hash, now,
};

/// The attempts one device-token request may make: each is one peek and at most one poll (policy, reviewer §19).
/// A request spends one rate unit however many attempts it makes.
const POLL_ATTEMPTS: usize = 2;

/// The largest body the endpoint reads. An initiation form carries the client's credentials and one scope, so this
/// is far above any real request and far below what a body could cost to hold.
const MAX_BODY: usize = 8 * 1024;
/// Expired grants deleted after each successful initiation. The purge is bounded, so a request never does unbounded
/// cleanup work.
const PURGE_BATCH: u32 = 100;
/// How many times a user code collision is redrawn before the request fails (policy: five).
const USER_CODE_ATTEMPTS: usize = 5;
/// The user-code alphabet: Crockford base 32, `0-9A-Z` without `I L O U`. Its size divides 256, so a random byte
/// reduced modulo 32 is uniform.
const USER_CODE_ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// The length of a user code, before the display hyphen.
const USER_CODE_LEN: usize = 8;
/// The path of the human confirmation page, appended to the issuer.
const VERIFICATION_PATH: &str = "/device";

/// The fields the endpoint reads from its form. Unknown fields are ignored. The struct has no `Debug`, so a secret or
/// a scope cannot reach a log through it.
#[derive(Default)]
struct DeviceForm {
    client_id: Option<String>,
    client_secret: Option<String>,
    scope: Option<String>,
}

/// The RFC 8628 §3.2 answer. Its codes are secrets, so it has no `Debug`.
#[derive(Serialize)]
struct DeviceAuthorization {
    device_code: String,
    user_code: String,
    verification_uri: String,
    expires_in: i64,
    interval: u32,
}

/// The codes a placed grant was made with, kept until the answer is built.
struct Placed {
    device_code: String,
    user_code: String,
}

/// Handles `POST /device_authorization`.
pub async fn device_authorization(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match initiate_request(&state, &headers, body).await {
        Ok(answer) => {
            purge_expired(&state).await;
            no_store((StatusCode::OK, Json(answer)).into_response())
        }
        Err(failure) => failure.into_response(),
    }
}

/// Handles a request whose method is not `POST`. Nothing is read or stored. The answer carries `Allow: POST`, as
/// RFC 9110 requires on a 405, and stays `no-store`.
pub async fn method_not_allowed() -> Response {
    let mut response = Failure::method_not_allowed().into_response();
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST"));
    response
}

/// Parses the form, then authenticates the client, then checks its grant and scope, then stores the grant. Client
/// authentication comes before any check of the request's own parameters.
async fn initiate_request(
    state: &AppState,
    headers: &HeaderMap,
    body: Body,
) -> Result<DeviceAuthorization, Failure> {
    let form = read_form(headers, body).await?;
    let client = authenticate_client(
        state,
        headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
    .await?;
    if !allows_device_grant(&client)? {
        return Err(Failure::bad_request(
            "unauthorized_client",
            "this client may not use this grant type",
        ));
    }
    let scope = requested_scope(&client, form.scope.as_deref())?;
    let placed = place_with_retries(|| place_once(state, &client, &scope)).await;
    match placed {
        Ok(placed) => Ok(answer(state, placed)),
        // The client's registration changed under the store's lock. That is a refused client, answered as the token
        // endpoint answers one.
        Err(StoreError::Conflict(reason)) if reason == CLIENT_CHANGED => Err(
            Failure::invalid_client(basic_credentials(headers).is_ok_and(|basic| basic.is_some())),
        ),
        Err(err) => Err(Failure::server(err)),
    }
}

/// Draws one pair of codes, hashes them and stores the pending grant under the client's lock.
async fn place_once(
    state: &AppState,
    client: &ClientRow,
    scope: &str,
) -> Result<Placed, StoreError> {
    let check = ClientCheck {
        client_id: &client.id,
        grant: DEVICE_CODE_GRANT,
        secret_hash: client.secret_hash.as_deref(),
    };
    let device_code = random_value();
    let user_code = draw_user_code();
    let user_hash = state
        .user_code_key
        .hash(&user_code)
        .ok_or(StoreError::InvalidHash)?;
    state
        .store
        .create_device_grant(
            &state.tenant.id,
            NewDeviceGrant {
                device_code_hash: device_code_hash(&device_code),
                user_code_hash: user_hash,
                client: check,
                requested_scope: scope.to_owned(),
            },
        )
        .await?;
    Ok(Placed {
        device_code,
        user_code,
    })
}

/// Runs `place` until it stores a grant, redrawing the codes only on a user-code collision. After
/// [`USER_CODE_ATTEMPTS`] collisions the last collision is returned, and nothing is stored. Any other error is returned
/// at once.
async fn place_with_retries<T, F, Fut>(mut place: F) -> Result<T, StoreError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, StoreError>>,
{
    for _ in 0..USER_CODE_ATTEMPTS {
        match place().await {
            Err(StoreError::Conflict(reason)) if reason == USER_CODE_COLLISION => {}
            other => return other,
        }
    }
    Err(StoreError::Conflict(USER_CODE_COLLISION.to_owned()))
}

/// Draws an 8-character canonical user code from the Crockford alphabet.
fn draw_user_code() -> String {
    let mut bytes = [0u8; USER_CODE_LEN];
    rand::fill(&mut bytes[..]);
    bytes
        .iter()
        .map(|byte| char::from(USER_CODE_ALPHABET[usize::from(byte % 32)]))
        .collect()
}

/// Builds the answer. The user code is displayed with its hyphen in the middle, and the verification page is the
/// issuer's `/device`, with no complete URI.
fn answer(state: &AppState, placed: Placed) -> DeviceAuthorization {
    let (first, second) = placed.user_code.split_at(USER_CODE_LEN / 2);
    DeviceAuthorization {
        device_code: placed.device_code,
        user_code: format!("{first}-{second}"),
        verification_uri: format!("{}{VERIFICATION_PATH}", state.config.issuer_str()),
        expires_in: DEVICE_CODE_TTL.whole_seconds(),
        interval: DEVICE_INTERVAL_SECS,
    }
}

/// Whether the client's registration lists the device grant.
fn allows_device_grant(client: &ClientRow) -> Result<bool, Failure> {
    let grants: Vec<String> =
        serde_json::from_str(&client.grant_types_json).map_err(Failure::server)?;
    Ok(grants.iter().any(|grant| grant == DEVICE_CODE_GRANT))
}

/// The canonical scope a request asks for. Every scope must be one the server offers and the client registered. An
/// omitted scope is `openid` when the client registered it. Anything else is `invalid_scope`, with nothing stored.
fn requested_scope(client: &ClientRow, requested: Option<&str>) -> Result<String, Failure> {
    let registered: Vec<String> =
        serde_json::from_str(&client.scopes_json).map_err(Failure::server)?;
    let asked = match requested {
        Some(text) => text,
        None if registered.iter().any(|scope| scope == "openid") => "openid",
        None => return Err(invalid_scope()),
    };
    let mut canonical: Vec<&str> = Vec::new();
    for scope in asked.split_whitespace() {
        let offered = SCOPES_SUPPORTED.contains(&scope);
        let granted = registered.iter().any(|item| item == scope);
        if !offered || !granted {
            return Err(invalid_scope());
        }
        if !canonical.contains(&scope) {
            canonical.push(scope);
        }
    }
    if canonical.is_empty() {
        return Err(invalid_scope());
    }
    Ok(canonical.join(" "))
}

/// The one refusal for every scope a request may not have. It does not say which scope failed.
fn invalid_scope() -> Failure {
    Failure::bad_request(
        "invalid_scope",
        "the requested scope is not one this client may request",
    )
}

/// Polls a device grant at `/token` for the authenticated `client` (RFC 8628 sections 3.4 and 3.5).
///
/// Each attempt reads the approval with a peek, builds the tokens from that proof only, and spends the grant with a
/// poll that takes the same proof. The tokens are sent only when the poll commits as `Issued`; any other outcome
/// discards them. A poll with no proof can never issue. Client authentication and the device-grant check came first.
pub(super) async fn poll(
    state: &AppState,
    client: &ClientRow,
    device_code: Option<&str>,
) -> Result<TokenResponse, Failure> {
    let code = device_code
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Failure::invalid_request("device_code is required"))?;
    let hash = device_code_hash(code);
    let check = ClientCheck {
        client_id: &client.id,
        grant: DEVICE_CODE_GRANT,
        secret_hash: client.secret_hash.as_deref(),
    };
    let tenant = &state.tenant.id;
    for attempt in 1..=POLL_ATTEMPTS {
        let last = attempt == POLL_ATTEMPTS;
        let outcome = match state
            .store
            .peek_approved_device_grant(tenant, &hash, check)
            .await
            .map_err(Failure::server)?
        {
            Some(proof) => match fresh_user(state, &proof).await? {
                Some(user) => {
                    let Issued {
                        response,
                        successor,
                        access_exp,
                    } = build_tokens(
                        state,
                        client,
                        &user,
                        &proof.scope,
                        None,
                        proof.auth_time,
                        &Uuid::new_v4().to_string(),
                        Some(proof.session_public_id),
                    )
                    .await?;
                    match state
                        .store
                        .poll_device_grant(tenant, &hash, check, Some(proof), successor)
                        .await
                    {
                        Ok(DevicePoll::Issued(_)) => {
                            return finish_response(response, access_exp, now());
                        }
                        other => other,
                    }
                }
                // The approver is no longer valid for this proof. A poll with no proof cannot issue.
                None => {
                    state
                        .store
                        .poll_device_grant(tenant, &hash, check, None, None)
                        .await
                }
            },
            None => {
                state
                    .store
                    .poll_device_grant(tenant, &hash, check, None, None)
                    .await
            }
        };
        match outcome {
            Ok(DevicePoll::Retry) if !last => {}
            Ok(DevicePoll::Retry) => return Err(refusal(&DevicePoll::Retry)),
            // The proof was stale or not built from this approval. Retry once, and fail closed after that.
            Err(StoreError::Conflict(reason)) if is_proof_conflict(&reason) => {
                if last {
                    return Err(Failure::server(reason));
                }
            }
            Ok(other) => return Err(refusal(&other)),
            Err(err) => return Err(Failure::server(err)),
        }
    }
    Err(Failure::server("the device poll ended without an answer"))
}

/// Whether a conflict is one of the two proof and successor contract conflicts.
fn is_proof_conflict(reason: &str) -> bool {
    reason == DEVICE_PROOF_MISMATCH || reason == DEVICE_SUCCESSOR_MISMATCH
}

/// The approving user, read before any token is built. A user who is missing, disabled, or at another generation
/// than the proof is not a usable proof, so the attempt polls with none.
async fn fresh_user(state: &AppState, proof: &DeviceIssue) -> Result<Option<UserRow>, Failure> {
    let user = state
        .store
        .get_user(&state.tenant.id, &proof.user_id)
        .await
        .map_err(Failure::server)?;
    Ok(user.filter(|user| user.enabled && user.access_generation == proof.generation))
}

/// The RFC answer for a poll outcome that ends the request. `authorization_pending` carries no interval, as RFC 8628
/// defines it; the interval a client waits is the one it was given, raised by each `slow_down`.
fn refusal(outcome: &DevicePoll) -> Failure {
    match outcome {
        DevicePoll::Pending { .. } | DevicePoll::Retry => Failure::bad_request(
            "authorization_pending",
            "the user has not yet approved this request",
        ),
        DevicePoll::SlowDown { interval_secs } => Failure::bad_request(
            "slow_down",
            &format!("poll no more often than every {interval_secs} seconds"),
        ),
        DevicePoll::AccessDenied => Failure::bad_request(
            "access_denied",
            "the user denied the request, or the approval is no longer valid",
        ),
        DevicePoll::ExpiredToken => {
            Failure::bad_request("expired_token", "the device code has expired")
        }
        DevicePoll::InvalidScope => Failure::bad_request(
            "invalid_scope",
            "the approved scope is no longer available to this client",
        ),
        // A client whose registration changed under the lock is refused as a bad grant, as `/token` refuses it.
        DevicePoll::InvalidGrant | DevicePoll::ClientRefused => Failure::invalid_grant(),
        DevicePoll::Issued(_) => Failure::server("a device poll issued outside its own attempt"),
    }
}

/// Reads the form. The content type and the size are checked before the body is parsed, and a repeated parameter is
/// refused. Nothing from the body is echoed in an error.
async fn read_form(headers: &HeaderMap, body: Body) -> Result<DeviceForm, Failure> {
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

    let mut form = DeviceForm::default();
    for (name, value) in url::form_urlencoded::parse(&bytes) {
        let slot = match name.as_ref() {
            "client_id" => &mut form.client_id,
            "client_secret" => &mut form.client_secret,
            "scope" => &mut form.scope,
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

/// Deletes a bounded batch of expired grants after a successful initiation. A failure is logged and not reported:
/// the grant was stored, and the next request tries again.
async fn purge_expired(state: &AppState) {
    if state.store.purge_device_grants(PURGE_BATCH).await.is_err() {
        tracing::warn!("purging expired device grants failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_collision_is_redrawn_at_most_five_times_then_fails() {
        let mut calls = 0usize;
        let result: Result<(), StoreError> = place_with_retries(|| {
            calls += 1;
            async { Err(StoreError::Conflict(USER_CODE_COLLISION.to_owned())) }
        })
        .await;
        assert!(
            matches!(&result, Err(StoreError::Conflict(reason)) if reason == USER_CODE_COLLISION),
            "every attempt collided, so the collision is returned"
        );
        assert!(
            calls == USER_CODE_ATTEMPTS,
            "exactly five attempts are made"
        );
    }

    #[tokio::test]
    async fn a_grant_placed_after_collisions_is_kept() {
        let mut calls = 0usize;
        let result = place_with_retries(|| {
            calls += 1;
            let attempt = calls;
            async move {
                if attempt < 3 {
                    Err(StoreError::Conflict(USER_CODE_COLLISION.to_owned()))
                } else {
                    Ok(attempt)
                }
            }
        })
        .await;
        assert!(
            result.is_ok_and(|attempt| attempt == 3),
            "the third draw is stored"
        );
        assert!(calls == 3, "no attempt after success is made");
    }

    #[tokio::test]
    async fn a_refusal_other_than_a_collision_is_not_redrawn() {
        let mut calls = 0usize;
        let result: Result<(), StoreError> = place_with_retries(|| {
            calls += 1;
            async { Err(StoreError::Conflict(CLIENT_CHANGED.to_owned())) }
        })
        .await;
        assert!(result.is_err(), "the refusal is returned");
        assert!(calls == 1, "a client refusal is not redrawn");
    }

    #[test]
    fn drawn_user_codes_are_canonical_crockford() {
        for _ in 0..200 {
            let code = draw_user_code();
            assert!(code.len() == USER_CODE_LEN, "eight characters");
            assert!(
                code.bytes().all(|byte| USER_CODE_ALPHABET.contains(&byte)),
                "only the Crockford alphabet"
            );
        }
    }
}
