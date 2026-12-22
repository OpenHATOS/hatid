//! Read-only token introspection policy (RFC 7662). A backend judges the caller and the token in one
//! snapshot on one connection, then ends that transaction and settles the judgment against a fresh
//! clock. This module holds the row-only rules both backends share and the settlement. It never
//! touches the database and never sees a raw access token.

use hatid::UserId;
use time::OffsetDateTime;
use uuid::Uuid;

use super::service::{
    canonical_uuid, machine_caller_shape, service_issue_scope_valid, service_target_eligible,
};
use super::{
    AccessIdentity, ClientCredentialCheck, ClientRow, SecretHash, UserRow, admits_credential,
    client_allows_grant, client_allows_scope,
};

/// The grant a refresh token needs from its client to be accepted at `/token`.
const REFRESH_GRANT: &str = "refresh_token";

/// A token the HTTP layer has classified, with the identifiers the store needs. A raw token never
/// reaches the store.
pub enum InspectedToken<'a> {
    /// A human access token minted for `access.client_id`, which is its audience.
    Human {
        /// The subject user.
        user: &'a UserId,
        /// The token's client, JTI and grant reference.
        access: &'a AccessIdentity,
        /// The subject's access generation when the token was minted.
        access_generation: i64,
        /// The session named by `sid`, when the token carries one.
        session: Option<Uuid>,
    },
    /// A machine access token issued to `client_id` for its exact audience `target_client_id`.
    Service {
        /// The issuing client.
        client_id: &'a str,
        /// The audience the token names.
        target_client_id: &'a str,
        /// The token's JTI.
        jti: &'a str,
        /// The token's space-separated scope.
        scope: &'a str,
        /// The token's verified expiry.
        expires_at: OffsetDateTime,
    },
    /// A refresh token, by its stored hash.
    Refresh {
        /// The hash of the presented refresh token.
        token_hash: &'a SecretHash,
    },
}

/// What an active refresh token reports to its owning client.
pub struct RefreshFacts {
    /// The user the token represents.
    pub user_id: UserId,
    /// The token's space-separated scope.
    pub scope: String,
    /// The stored expiry.
    pub expires_at: OffsetDateTime,
}

/// The store's answer. Only `ClientRefused` is an authentication outcome; `Inactive` covers every token
/// the caller is not entitled to know about or that is not usable now.
pub enum Introspection {
    /// The caller is missing, public, or no longer holds its presented secret. Nothing was read about the token.
    ClientRefused,
    /// The token is not active for this caller.
    Inactive,
    /// An access token is active for this caller.
    Active,
    /// A refresh token is active for its owning client.
    ActiveRefresh(RefreshFacts),
}

/// A backend's judgment inside its snapshot, before the expiry recheck on a fresh clock.
pub(super) enum Judged {
    /// The caller was refused before any token state was read.
    ClientRefused,
    /// The token is not active for this caller.
    Inactive,
    /// An access token passed every rule at the snapshot time; it stays active only if it has not expired since.
    Active {
        /// The token's expiry.
        expires_at: OffsetDateTime,
    },
    /// A refresh token passed every rule at the snapshot time; it stays active only if it has not expired since.
    Refresh(RefreshFacts),
}

/// Whether the caller row, read in the snapshot, is a confidential client that still holds the presented
/// secret. A public client, a rotated secret or a different client is refused.
pub(super) fn caller_admitted(caller: &ClientRow, credential: ClientCredentialCheck<'_>) -> bool {
    caller.client_type == "confidential" && admits_credential(caller, credential)
}

/// Whether the caller may ask about a service token: its issuer or its exact audience. Checked before
/// any token state is read.
pub(super) fn service_entitled(caller_id: &str, client_id: &str, target_client_id: &str) -> bool {
    caller_id == client_id || caller_id == target_client_id
}

/// Whether an unexpired token is still within its lifetime at `at`. Expiry is exclusive: at the
/// expiry instant the token is already over.
pub(super) fn unexpired(expires_at: OffsetDateTime, at: OffsetDateTime) -> bool {
    expires_at > at
}

/// Whether a human access token's subject is current: the user exists, is enabled, and is at the
/// generation the token was minted under.
pub(super) fn human_user_current(user: Option<&UserRow>, access_generation: i64) -> bool {
    user.is_some_and(|row| row.enabled && row.access_generation == access_generation)
}

/// Whether a machine token still holds against its issuer and target rows: the issuer keeps its
/// current machine shape and names this exact audience, the target is still an eligible audience for
/// the issuer, and every token scope is still allowed to the issuer.
pub(super) fn service_token_holds(
    issuer: Option<&ClientRow>,
    target: Option<&ClientRow>,
    client_id: &str,
    target_client_id: &str,
    scope: &str,
) -> bool {
    canonical_uuid(target_client_id)
        && issuer.is_some_and(|issuer| {
            machine_caller_shape(issuer)
                && issuer.target_client_id.as_deref() == Some(target_client_id)
                && service_issue_scope_valid(issuer, scope)
        })
        && target.is_some_and(|target| service_target_eligible(target, client_id))
}

/// Whether the owning client still allows a refresh token: the refresh grant and every token scope,
/// under the same rules `/token` applies before it accepts a rotation.
pub(super) fn refresh_client_allows(client: &ClientRow, scope: &str) -> bool {
    client_allows_grant(client, REFRESH_GRANT) && client_allows_scope(client, scope)
}

/// Settles a snapshot judgment against a clock read after the snapshot ended. A token whose expiry is
/// at or before `at` is inactive, whatever the snapshot saw.
pub(super) fn settle(judged: Judged, at: OffsetDateTime) -> Introspection {
    match judged {
        Judged::ClientRefused => Introspection::ClientRefused,
        Judged::Inactive => Introspection::Inactive,
        Judged::Active { expires_at } if unexpired(expires_at, at) => Introspection::Active,
        Judged::Refresh(facts) if unexpired(facts.expires_at, at) => {
            Introspection::ActiveRefresh(facts)
        }
        Judged::Active { .. } | Judged::Refresh(_) => Introspection::Inactive,
    }
}
