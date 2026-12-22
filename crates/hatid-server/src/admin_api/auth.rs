//! Bearer authentication for the admin API, and `GET /api/v1/whoami`.
//!
//! [`AdminPrincipal`] is the extractor every admin route takes. It accepts exactly one
//! `Authorization: Bearer` credential and verifies it as an access token of this issuer. It then
//! requires the subject to be a user of the tenant who is enabled and still at the token's access
//! generation, the token to carry `hatid:admin`, and the user to be a current member of
//! `hatid-admins`. The last checks read the database, so a claim alone never grants access.

use axum::Json;
use axum::extract::{FromRequestParts, State};
use axum::http::{HeaderMap, header, request::Parts};
use hatid::admin::WhoAmI;
use hatid::{ADMIN_SCOPE, ADMINS_GROUP, UserId};
use uuid::Uuid;

use super::{Failure, users};
use crate::AppState;
use crate::oidc::{AccessClaims, access_identity, access_is_current, access_is_revoked, has_scope};
use crate::store::AdminAuthority;

/// The administrator behind an admin API request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminPrincipal {
    /// The administrator's user ID.
    pub user_id: UserId,
    /// The authority the request acts with. It is taken from the verified token, and the check above
    /// has matched its generation to the user's current one, so a mutation that carries it is refused
    /// by the store once the administrator has been disabled or demoted.
    pub authority: AdminAuthority,
}

impl FromRequestParts<AppState> for AdminPrincipal {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Failure> {
        let token = bearer_token(&parts.headers).ok_or_else(Failure::unauthorized)?;
        // The keys are read first, so a failed read is a server error and never an unauthorized answer. The
        // snapshot is dropped before the database awaits below.
        // The claims type requires `client_id`, `scope` and `jti`, so an ID token does not verify as
        // one and is refused here.
        let claims = {
            let keys = state
                .keyring
                .current()
                .await
                .map_err(|_| Failure::internal("signing keys unavailable"))?;
            keys.verify::<AccessClaims>(token, state.config.issuer_str(), None)
                .map_err(|_| Failure::unauthorized())?
        };
        let subject = Uuid::parse_str(&claims.sub).map_err(|_| Failure::unauthorized())?;
        let user_id = UserId(subject);

        // The subject must be a user of this tenant who is enabled and still at the token's generation.
        // A token for an unknown subject, a disabled user, or a token from before a disable is
        // unauthorized, whatever its scope says.
        let user = state
            .store
            .get_user(&state.tenant.id, &user_id)
            .await
            .map_err(Failure::internal)?
            .ok_or_else(Failure::unauthorized)?;
        if !access_is_current(&claims, &user) {
            return Err(Failure::unauthorized());
        }
        // A token minted in a session is refused once that session is explicitly revoked. The store checks the
        // same session again under its own lock before any mutation, so this check is the early refusal.
        let session = match &claims.sid {
            None => None,
            Some(sid) => {
                let session = Uuid::parse_str(sid).map_err(|_| Failure::unauthorized())?;
                let live = state
                    .store
                    .session_not_revoked(&state.tenant.id, &user_id, session)
                    .await
                    .map_err(Failure::internal)?;
                if !live {
                    return Err(Failure::unauthorized());
                }
                Some(session)
            }
        };

        // The token's JTI, and its family's grant when it names one, must not be revoked. The store checks the same
        // tombstones again under the actor's lock before any mutation.
        let access = access_identity(&claims).ok_or_else(Failure::unauthorized)?;
        if access_is_revoked(state, &user_id, &access)
            .await
            .map_err(Failure::internal)?
        {
            return Err(Failure::unauthorized());
        }

        if !has_scope(&claims.scope, ADMIN_SCOPE) {
            return Err(Failure::forbidden());
        }
        let is_admin = state
            .store
            .is_member(&state.tenant.id, ADMINS_GROUP, &user_id)
            .await
            .map_err(Failure::internal)?;
        if !is_admin {
            return Err(Failure::forbidden());
        }
        let authority = AdminAuthority {
            admin: user_id.clone(),
            access_generation: claims.access_generation,
            session,
            access: Some(access),
        };
        Ok(Self { user_id, authority })
    }
}

/// The token from the request's `Authorization` header. Only one such header is accepted, the
/// scheme is matched without regard to case, and the credential must be a single run of visible
/// ASCII. Anything else is no credential.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let text = value.to_str().ok()?;
    let (scheme, token) = text.split_once(' ')?;
    let single_credential = !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic());
    (scheme.eq_ignore_ascii_case("bearer") && single_credential).then_some(token)
}

/// `GET /api/v1/whoami`: the administrator who made the request, and the issuer that minted the
/// token.
pub(crate) async fn whoami(
    admin: AdminPrincipal,
    State(state): State<AppState>,
) -> Result<Json<WhoAmI>, Failure> {
    let row = state
        .store
        .get_user(&state.tenant.id, &admin.user_id)
        .await
        .map_err(Failure::internal)?
        .ok_or_else(Failure::unauthorized)?;
    let awaiting = users::awaiting_passkey(&state).await?;
    let user = users::api_user(&state, row, &awaiting).await?;
    Ok(Json(WhoAmI {
        user,
        issuer: state.config.issuer_str().to_owned(),
    }))
}
