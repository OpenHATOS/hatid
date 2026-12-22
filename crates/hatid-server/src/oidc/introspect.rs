//! `POST /introspect`: RFC 7662 token introspection.
//!
//! The caller authenticates exactly as it does at `/revoke`: the form is read by the same parser, then the
//! client is authenticated by the same credential rules. A public client is refused here, since introspection is
//! for confidential callers only. Only then is the `token` parameter required.
//!
//! The token is classified from its signature and claims, with the caller known. A signed access token that names
//! its caller as its audience and client is a human access token. A signed machine token from this issuer, for any
//! other audience, is a machine token. Anything else is judged as a refresh token by its hash. The store then
//! decides everything that depends on state, from one snapshot. The HTTP layer never combines separate reads.
//!
//! Answers: `active: true` with the fields for the token's kind, or exactly `{"active":false}` for any token not
//! active for this caller. An unknown caller is `401 invalid_client`. A store fault is `500 server_error`, never
//! `active: false`. The token parameter is never echoed, and nothing here logs it.

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use hatid::UserId;
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use super::revoke::read_form;
use super::service::{MachineClaims, blank, valid_bounds, verified_claims};
use super::token::{Failure, authenticate_client, basic_credentials};
use super::{AccessClaims, access_identity, no_store};
use crate::AppState;
use crate::crypto::signing::Keyring;
use crate::store::{
    AccessIdentity, ClientCredentialCheck, ClientRow, InspectedToken, Introspection, RefreshFacts,
    SecretHash, StoreError,
};

/// The one message for a store fault. The cause is logged by the failure type and never sent.
const INTROSPECTION_FAILED: &str = "introspection failed";

/// The introspection answer. Optional fields are omitted when absent, so an inactive answer is exactly
/// `{"active":false}`, and a refresh answer has no `aud`, `token_type` or `iat`.
#[derive(Serialize, Default)]
struct Answer {
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exp: Option<i64>,
}

impl Answer {
    fn inactive() -> Self {
        Self::default()
    }
}

/// The token's kind, with the verified data the store needs. It never reaches a log, and it has no `Debug`.
enum Classified {
    Human {
        claims: AccessClaims,
        user: UserId,
        identity: AccessIdentity,
        session: Option<Uuid>,
    },
    Service {
        claims: MachineClaims,
        expires_at: OffsetDateTime,
    },
    Refresh {
        hash: SecretHash,
    },
}

impl Classified {
    fn inspected(&self) -> InspectedToken<'_> {
        match self {
            Self::Human {
                claims,
                user,
                identity,
                session,
            } => InspectedToken::Human {
                user,
                access: identity,
                access_generation: claims.access_generation,
                session: *session,
            },
            Self::Service { claims, expires_at } => InspectedToken::Service {
                client_id: &claims.client_id,
                target_client_id: &claims.aud,
                jti: &claims.jti,
                scope: &claims.scope,
                expires_at: *expires_at,
            },
            Self::Refresh { hash } => InspectedToken::Refresh { token_hash: hash },
        }
    }
}

/// Handles `POST /introspect`.
pub async fn introspect(State(state): State<AppState>, headers: HeaderMap, body: Body) -> Response {
    match introspect_request(&state, &headers, body).await {
        Ok(answer) => no_store(Json(answer).into_response()),
        Err(failure) => failure.into_response(),
    }
}

async fn introspect_request(
    state: &AppState,
    headers: &HeaderMap,
    body: Body,
) -> Result<Answer, Failure> {
    let form = read_form(headers, body).await?;
    let client = authenticate_client(
        state,
        headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
    .await?;
    let basic = basic_credentials(headers).is_ok_and(|credentials| credentials.is_some());
    // Only a confidential client may introspect. A public client, which holds no secret, is refused before any token
    // is read, and the refusal is the same one a bad credential gets.
    if client.client_type != "confidential" {
        return Err(Failure::invalid_client(basic));
    }
    let token = form
        .token
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Failure::invalid_request("token is required"))?;
    // The keys are read once, after the caller and the token are checked. A failed read is a server error, never an
    // inactive answer, and the snapshot is dropped before the store call.
    let classified = {
        let keys = state
            .keyring
            .current()
            .await
            .map_err(|_| Failure::server("signing keys unavailable"))?;
        classify(state, &keys, &client, token)
    };
    let credential = ClientCredentialCheck {
        client_id: &client.id,
        secret_hash: client.secret_hash.as_deref(),
    };
    let outcome = state
        .store
        .introspect_token(&state.tenant.id, credential, classified.inspected())
        .await;
    answer(
        outcome,
        &classified,
        state.config.issuer_str(),
        &client.id,
        basic,
    )
}

/// Classifies the token for this caller. The caller's ID is the expected audience of a human access token, so a
/// token for another client is not one of these. Anything not verified as an access token is a refresh token.
fn classify(state: &AppState, keys: &Keyring, client: &ClientRow, token: &str) -> Classified {
    human_of(state, keys, client, token)
        .or_else(|| service_of(state, keys, token))
        .unwrap_or_else(|| Classified::Refresh {
            hash: SecretHash::of(token),
        })
}

/// A human access token: a signed access token whose subject is a user and whose audience and client are this caller.
fn human_of(
    state: &AppState,
    keys: &Keyring,
    client: &ClientRow,
    token: &str,
) -> Option<Classified> {
    let claims: AccessClaims = keys
        .verify(token, state.config.issuer_str(), Some(&client.id))
        .ok()?;
    if claims.aud != client.id
        || claims.client_id != client.id
        || blank(&claims.sub)
        || blank(&claims.jti)
        || blank(&claims.scope)
        || !valid_bounds(claims.iat, claims.exp)
    {
        return None;
    }
    let user = UserId(Uuid::parse_str(&claims.sub).ok()?);
    let identity = access_identity(&claims)?;
    let session = match claims.sid.as_deref() {
        Some(sid) => Some(Uuid::parse_str(sid).ok()?),
        None => None,
    };
    Some(Classified::Human {
        claims,
        user,
        identity,
        session,
    })
}

/// A machine access token from this issuer, for any audience.
fn service_of(state: &AppState, keys: &Keyring, token: &str) -> Option<Classified> {
    let claims = verified_claims(state, keys, token)?;
    let expires_at = OffsetDateTime::from_unix_timestamp(claims.exp).ok()?;
    Some(Classified::Service { claims, expires_at })
}

/// Maps the store's outcome to the answer. A refused caller is `401`. Anything the store did not judge for
/// the token's own kind is a fault, and is never reported as inactive.
fn answer(
    outcome: Result<Introspection, StoreError>,
    classified: &Classified,
    issuer: &str,
    caller: &str,
    basic: bool,
) -> Result<Answer, Failure> {
    let outcome = outcome.map_err(|_| Failure::server(INTROSPECTION_FAILED))?;
    match (outcome, classified) {
        (Introspection::ClientRefused, _) => Err(Failure::invalid_client(basic)),
        (Introspection::Inactive, _) => Ok(Answer::inactive()),
        (Introspection::Active, Classified::Human { claims, .. }) => Ok(access_answer(
            issuer,
            &claims.sub,
            &claims.aud,
            &claims.client_id,
            &claims.scope,
            claims.iat,
            claims.exp,
        )),
        (Introspection::Active, Classified::Service { claims, .. }) => Ok(access_answer(
            issuer,
            &claims.sub,
            &claims.aud,
            &claims.client_id,
            &claims.scope,
            claims.iat,
            claims.exp,
        )),
        (Introspection::ActiveRefresh(facts), Classified::Refresh { .. }) => {
            Ok(refresh_answer(issuer, caller, facts))
        }
        _ => Err(Failure::server(INTROSPECTION_FAILED)),
    }
}

fn access_answer(
    issuer: &str,
    sub: &str,
    aud: &str,
    client_id: &str,
    scope: &str,
    iat: i64,
    exp: i64,
) -> Answer {
    Answer {
        active: true,
        iss: Some(issuer.to_owned()),
        sub: Some(sub.to_owned()),
        aud: Some(aud.to_owned()),
        client_id: Some(client_id.to_owned()),
        scope: Some(scope.to_owned()),
        token_type: Some("Bearer"),
        iat: Some(iat),
        exp: Some(exp),
    }
}

/// A refresh token's answer. The owner is the caller, which the store checked. The expiry is whole seconds, floored.
fn refresh_answer(issuer: &str, caller: &str, facts: RefreshFacts) -> Answer {
    Answer {
        active: true,
        iss: Some(issuer.to_owned()),
        sub: Some(facts.user_id.0.to_string()),
        client_id: Some(caller.to_owned()),
        scope: Some(facts.scope),
        exp: Some(facts.expires_at.unix_timestamp()),
        ..Answer::default()
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::*;

    fn body_of(answer: &Answer) -> String {
        serde_json::to_string(answer).expect("the answer serializes")
    }

    fn refresh_kind() -> Classified {
        Classified::Refresh {
            hash: SecretHash::of("synthetic-refresh"),
        }
    }

    #[test]
    fn an_inactive_answer_is_exactly_the_fixed_body() {
        assert!(
            body_of(&Answer::inactive()) == r#"{"active":false}"#,
            "an inactive answer is exactly the fixed body"
        );
    }

    #[test]
    fn a_refresh_answer_has_no_token_type_audience_or_issue_time() {
        let answer = refresh_answer(
            "https://issuer.example.test",
            "caller",
            RefreshFacts {
                user_id: UserId(Uuid::nil()),
                scope: "openid".to_owned(),
                expires_at: OffsetDateTime::from_unix_timestamp(1_800_000_000)
                    .expect("a valid time"),
            },
        );
        let value: serde_json::Value =
            serde_json::from_str(&body_of(&answer)).expect("the answer is JSON");
        let mut keys: Vec<&str> = value
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert!(
            keys == ["active", "client_id", "exp", "iss", "scope", "sub"],
            "a refresh answer has exactly the refresh fields"
        );
    }

    #[test]
    fn a_store_fault_is_a_server_error_and_never_inactive() {
        let result = answer(
            Err(StoreError::NotFound),
            &refresh_kind(),
            "https://issuer.example.test",
            "caller",
            false,
        );
        match result {
            Ok(_) => panic!("a store fault is not an answer"),
            Err(failure) => assert!(
                failure.into_response().status() == StatusCode::INTERNAL_SERVER_ERROR,
                "a store fault is a 500"
            ),
        }
    }

    #[test]
    fn a_refused_caller_is_unauthorized() {
        let result = answer(
            Ok(Introspection::ClientRefused),
            &refresh_kind(),
            "https://issuer.example.test",
            "caller",
            true,
        );
        match result {
            Ok(_) => panic!("a refused caller is not an answer"),
            Err(failure) => assert!(
                failure.into_response().status() == StatusCode::UNAUTHORIZED,
                "a refused caller is a 401"
            ),
        }
    }

    #[test]
    fn a_kind_the_store_did_not_judge_is_a_fault() {
        let result = answer(
            Ok(Introspection::Active),
            &refresh_kind(),
            "https://issuer.example.test",
            "caller",
            false,
        );
        match result {
            Ok(_) => panic!("an active answer for a refresh token is a store fault"),
            Err(failure) => assert!(
                failure.into_response().status() == StatusCode::INTERNAL_SERVER_ERROR,
                "a mismatched outcome is a 500"
            ),
        }
    }
}
