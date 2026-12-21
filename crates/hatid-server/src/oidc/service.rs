//! Machine access token issuance and ownership checks.
use hatid::oidc::TokenResponse;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{ACCESS_TOKEN_TTL, token::Failure};
use crate::{
    AppState,
    store::{ClientCredentialCheck, ClientRow, ServiceIssuance, now},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MachineClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    scope: String,
    client_id: String,
    jti: String,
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
        Some(
            state
                .keyring
                .sign(&claims)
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
    let access_token =
        signed.ok_or_else(|| Failure::server("service issuance invariant failed"))?;
    Ok(TokenResponse {
        access_token,
        token_type: "Bearer".to_owned(),
        expires_in: u64::try_from(ACCESS_TOKEN_TTL.whole_seconds()).unwrap_or_default(),
        id_token: None,
        refresh_token: None,
        scope: Some(scope.to_owned()),
    })
}

pub(super) fn owned_token(
    state: &AppState,
    client: &ClientRow,
    token: &str,
) -> Option<(String, time::OffsetDateTime)> {
    let target = client.target_client_id.as_deref()?;
    let claims: MachineClaims = state
        .keyring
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
