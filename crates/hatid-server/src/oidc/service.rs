//! Machine access token issuance and ownership checks.
use hatid::oidc::TokenResponse;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{ACCESS_TOKEN_TTL, token::Failure};
use crate::{
    AppState,
    crypto::signing::Keyring,
    store::{ClientCredentialCheck, ClientRow, ServiceIssuance, now},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MachineClaims {
    pub(super) iss: String,
    pub(super) sub: String,
    pub(super) aud: String,
    pub(super) exp: i64,
    pub(super) iat: i64,
    pub(super) scope: String,
    pub(super) client_id: String,
    pub(super) jti: String,
}

/// The claims of a signed machine token from this issuer, whoever its audience is. Used by introspection, which
/// has no expected audience: the token's target is judged by the store. The subject must be the issuing client,
/// the audience another client, and the JTI and scope nonempty. The times must be valid Unix timestamps in order.
/// `None` for anything else, so the token is judged as a refresh token and is not active.
pub(super) fn verified_claims(
    state: &AppState,
    keys: &Keyring,
    token: &str,
) -> Option<MachineClaims> {
    let claims: MachineClaims = keys.verify(token, state.config.issuer_str(), None).ok()?;
    if claims.sub != format!("client:{}", claims.client_id)
        || blank(&claims.client_id)
        || blank(&claims.aud)
        || claims.aud == claims.client_id
        || blank(&claims.jti)
        || blank(&claims.scope)
        || !valid_bounds(claims.iat, claims.exp)
    {
        return None;
    }
    Some(claims)
}

/// Whether `value` is empty or only whitespace. An identifier, JTI or scope like that is not a real one.
pub(super) fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

/// Whether `iat` and `exp` are both valid Unix timestamps and `iat` is strictly before `exp`.
pub(super) fn valid_bounds(iat: i64, exp: i64) -> bool {
    iat < exp
        && time::OffsetDateTime::from_unix_timestamp(iat).is_ok()
        && time::OffsetDateTime::from_unix_timestamp(exp).is_ok()
}

pub(super) async fn issue(
    state: &AppState,
    client: &ClientRow,
    scope: &str,
    basic: bool,
) -> Result<TokenResponse, Failure> {
    let target = client.target_client_id.as_deref().ok_or_else(|| {
        Failure::bad_request(
            "unauthorized_client",
            "this client may not use this grant type",
        )
    })?;
    let issued = now();
    let exp = (issued + ACCESS_TOKEN_TTL).unix_timestamp();
    let expires = time::OffsetDateTime::from_unix_timestamp(exp)
        .map_err(|_| Failure::server("service expiry failed"))?;
    let scopes: Vec<String> = if scope.len() <= 32 * 64 + 31 {
        scope.split(' ').map(str::to_owned).collect()
    } else {
        Vec::new()
    };
    let allowed: Vec<String> = serde_json::from_str(&client.scopes_json).unwrap_or_default();
    let locally_valid =
        crate::store::valid_service_scopes(&scopes) && scopes.iter().all(|s| allowed.contains(s));
    let signed = if locally_valid {
        let claims = MachineClaims {
            iss: state.config.issuer_str().to_owned(),
            sub: format!("client:{}", client.id),
            aud: target.to_owned(),
            exp,
            iat: issued.unix_timestamp(),
            scope: scope.to_owned(),
            client_id: client.id.clone(),
            jti: Uuid::new_v4().to_string(),
        };
        // One snapshot, read under the signing key lock for this signature only. A failed read is a server error,
        // like a failed signature.
        let keys = state
            .keyring
            .for_signing()
            .await
            .map_err(|_| Failure::server("signing keys unavailable"))?;
        Some(
            keys.sign(&claims)
                .map_err(|_| Failure::server("service signing failed"))?,
        )
    } else {
        None
    };
    let credential = ClientCredentialCheck {
        client_id: &client.id,
        secret_hash: client.secret_hash.as_deref(),
    };
    let outcome = state
        .store
        .issue_service_token_audited(
            &state.tenant.id,
            credential,
            target,
            if locally_valid { scope } else { "" },
            expires,
        )
        .await
        .map_err(|_| Failure::server("service issuance failed"))?;
    match outcome {
        ServiceIssuance::ClientRefused => return Err(Failure::invalid_client(basic)),
        ServiceIssuance::Unauthorized => {
            return Err(Failure::bad_request(
                "unauthorized_client",
                "this client may not use this grant type",
            ));
        }
        ServiceIssuance::InvalidScope => {
            return Err(Failure::bad_request("invalid_scope", "invalid scope"));
        }
        ServiceIssuance::Expired => return Err(Failure::server("service issuance expired")),
        ServiceIssuance::Issued => {}
    }
    let response_clock = now();
    let access_token =
        signed.ok_or_else(|| Failure::server("service issuance invariant failed"))?;
    token_response(access_token, scope, exp, response_clock)
}

fn token_response(
    access_token: String,
    scope: &str,
    exp: i64,
    clock: time::OffsetDateTime,
) -> Result<TokenResponse, Failure> {
    let remaining = exp
        .saturating_sub(clock.unix_timestamp())
        .min(ACCESS_TOKEN_TTL.whole_seconds());
    if remaining <= 0 {
        return Err(Failure::server("service issuance expired"));
    }
    Ok(TokenResponse {
        access_token,
        token_type: "Bearer".to_owned(),
        expires_in: u64::try_from(remaining)
            .map_err(|_| Failure::server("service issuance expired"))?,
        id_token: None,
        refresh_token: None,
        scope: Some(scope.to_owned()),
    })
}

pub(super) fn owned_token(
    state: &AppState,
    keys: &Keyring,
    client: &ClientRow,
    token: &str,
) -> Option<(String, time::OffsetDateTime)> {
    let target = client.target_client_id.as_deref()?;
    let claims: MachineClaims = keys
        .verify(token, state.config.issuer_str(), Some(target))
        .ok()?;
    if claims.aud != target
        || claims.client_id != client.id
        || claims.sub != format!("client:{}", client.id)
        || claims.jti.is_empty()
        || claims.scope.is_empty()
    {
        return None;
    }
    Some((
        claims.jti,
        time::OffsetDateTime::from_unix_timestamp(claims.exp).ok()?,
    ))
}

#[cfg(test)]
mod response_tests {
    use super::*;

    #[test]
    fn remaining_lifetime_uses_response_clock() {
        let exp = 1_700_000_600;
        for (clock, expected) in [
            (exp - 600, 600),
            (exp - 570, 570),
            (exp - 1, 1),
            (exp - 900, 600),
        ] {
            let response = token_response(
                "synthetic".to_owned(),
                "api:read",
                exp,
                time::OffsetDateTime::from_unix_timestamp(clock).unwrap(),
            )
            .ok()
            .unwrap();
            assert_eq!(response.expires_in, expected);
        }
        let fractional = time::OffsetDateTime::from_unix_timestamp(exp - 1).unwrap()
            + time::Duration::milliseconds(500);
        assert_eq!(
            token_response("synthetic".to_owned(), "api:read", exp, fractional)
                .ok()
                .unwrap()
                .expires_in,
            1
        );
        for clock in [exp, exp + 1] {
            assert!(
                token_response(
                    "synthetic".to_owned(),
                    "api:read",
                    exp,
                    time::OffsetDateTime::from_unix_timestamp(clock).unwrap()
                )
                .is_err()
            );
        }
    }
}
