//! Request and response types for the admin API.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::ids::UserId;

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
}
