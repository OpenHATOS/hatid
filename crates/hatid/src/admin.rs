//! Request and response types for the admin API.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::ids::{ClientId, UserId};

/// Request body for creating a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
}

/// A user account as the admin API reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub username: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub is_admin: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Response body after a user is created. `enrollment_url` is the one-time passkey enrollment link
/// for the new user. It is always present for a created user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateUserResponse {
    pub user: User,
    pub enrollment_url: Option<String>,
}

/// A fresh one-time enrollment link for an existing user, as the reissue endpoint returns it. The
/// link replaces any earlier one for that user, and it works once before `expires_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentLink {
    pub enrollment_url: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// A fresh one-time account-recovery link for an enrolled user, as the reset endpoint returns it. It
/// works once before `expires_at`, and reissuing it revokes the earlier one. Opening it and registering
/// a new passkey replaces every passkey of the user and ends the user's sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetLink {
    pub reset_url: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Identity of the caller, with the issuer that minted the token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoAmI {
    pub user: User,
    pub issuer: String,
}

/// Error body returned by the admin API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
    pub message: String,
}

/// Request body for registering an OAuth client. The server generates the client ID, and for a
/// confidential client the secret. The body cannot name either: an unknown field, including `id`, is
/// refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateClientRequest {
    /// Display name, 1 to 100 characters. It is never the identifier.
    pub name: String,
    /// `public` (no secret, PKCE required) or `confidential` (one secret, shown once).
    pub client_type: String,
    /// Exact redirect URIs. At least one is required.
    pub redirect_uris: Vec<String>,
    /// Grant types, from `authorization_code` and `refresh_token`. Omitted means both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
    /// Scopes the client may request. Omitted means the standard scopes, never `hatid:admin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    /// Whether the consent screen is skipped. Omitted means `true`: a first-party client skips consent
    /// (design §5.4). An explicit `false` is kept, and interactive consent is not implemented yet (#19), so
    /// such a client is refused at `/authorize` with `consent_required`.
    #[serde(default = "skip_consent_by_default")]
    pub skip_consent: bool,
}

/// The first-party default for `skip_consent` when a registration omits it.
fn skip_consent_by_default() -> bool {
    true
}

/// Request body for updating a client. Only the fields that are present change. The type is fixed:
/// naming another type is refused, and so is an update that names no field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateClientRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Accepted only when it equals the client's current type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_consent: Option<bool>,
}

/// An OAuth client as the admin API reports it. It never carries a secret or a secret's hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Client {
    pub id: ClientId,
    pub name: String,
    /// `public` or `confidential`.
    pub client_type: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub scopes: Vec<String>,
    pub skip_consent: bool,
}

/// Response body after a client is created. `client_secret` is present only for a confidential client,
/// and it is shown once: the server keeps only its hash. The response is never cached.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateClientResponse {
    pub client: Client,
    pub client_secret: Option<String>,
}

// Manual `Debug`: the one-time secret is never printed.
impl std::fmt::Debug for CreateClientResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateClientResponse")
            .field("client", &self.client)
            .field("client_secret", &redacted(self.client_secret.as_deref()))
            .finish()
    }
}

/// Response body after a confidential client's secret is rotated. The old secret stops working at once.
/// The response is never cached.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateSecretResponse {
    pub client: Client,
    pub client_secret: String,
}

// Manual `Debug`: the one-time secret is never printed.
impl std::fmt::Debug for RotateSecretResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotateSecretResponse")
            .field("client", &self.client)
            .field("client_secret", &"[redacted]")
            .finish()
    }
}

fn redacted(secret: Option<&str>) -> &'static str {
    if secret.is_some() {
        "Some([redacted])"
    } else {
        "None"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;
    use uuid::Uuid;

    #[test]
    fn user_roundtrips_json() {
        let user = User {
            id: UserId(Uuid::parse_str("8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d").unwrap()),
            username: "kerry".to_owned(),
            email: Some("kerry@example.test".to_owned()),
            email_verified: true,
            display_name: None,
            is_admin: true,
            created_at: datetime!(2026-12-16 0:00 UTC),
        };

        let json = serde_json::to_value(&user).unwrap();
        assert_eq!(json["created_at"], "2026-12-16T00:00:00Z");
        assert_eq!(json["id"], "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d");

        let back: User = serde_json::from_value(json).unwrap();
        assert_eq!(back, user);
    }

    fn sample_client() -> Client {
        Client {
            id: ClientId("8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d".to_owned()),
            name: "Vault".to_owned(),
            client_type: "confidential".to_owned(),
            redirect_uris: vec!["https://app.example.test/callback".to_owned()],
            grant_types: vec!["authorization_code".to_owned()],
            scopes: vec!["openid".to_owned()],
            skip_consent: true,
        }
    }

    #[test]
    fn secret_bearing_responses_hide_the_secret_in_debug() {
        let created = CreateClientResponse {
            client: sample_client(),
            client_secret: Some("created-secret-value".to_owned()),
        };
        // A failing check names the response it found, never its Debug text, which holds the secret.
        let debug = format!("{created:?}");
        assert!(
            !debug.contains("created-secret-value"),
            "a create response's Debug output shows its secret"
        );
        assert!(
            debug.contains("Some([redacted])"),
            "a create response's Debug output does not show the secret as present"
        );

        let rotated = RotateSecretResponse {
            client: sample_client(),
            client_secret: "rotated-secret-value".to_owned(),
        };
        let debug = format!("{rotated:?}");
        assert!(
            !debug.contains("rotated-secret-value"),
            "a rotate response's Debug output shows its secret"
        );
        assert!(
            debug.contains("[redacted]"),
            "a rotate response's Debug output does not show the secret as redacted"
        );
    }

    #[test]
    fn a_public_create_response_has_no_secret_to_show() {
        let created = CreateClientResponse {
            client: sample_client(),
            client_secret: None,
        };
        assert!(format!("{created:?}").contains("client_secret: \"None\""));
    }

    #[test]
    fn omitted_skip_consent_defaults_to_true_and_false_is_kept() {
        let base = serde_json::json!({
            "name": "Notes",
            "client_type": "public",
            "redirect_uris": ["https://app.example.test/cb"],
        });
        let omitted: CreateClientRequest = serde_json::from_value(base.clone()).unwrap();
        assert!(omitted.skip_consent, "first-party default");

        let mut explicit = base;
        explicit["skip_consent"] = serde_json::json!(false);
        let explicit: CreateClientRequest = serde_json::from_value(explicit).unwrap();
        assert!(!explicit.skip_consent, "an explicit false is kept");
    }

    #[test]
    fn create_request_refuses_a_caller_chosen_identifier() {
        let body = serde_json::json!({
            "id": "hatid-cli",
            "name": "Mine",
            "client_type": "public",
            "redirect_uris": ["https://app.example.test/cb"],
        });
        assert!(serde_json::from_value::<CreateClientRequest>(body).is_err());
    }

    #[test]
    fn update_request_omits_the_fields_it_does_not_name() {
        let request = UpdateClientRequest {
            name: Some("Renamed".to_owned()),
            ..UpdateClientRequest::default()
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json, serde_json::json!({"name": "Renamed"}));
    }
}
