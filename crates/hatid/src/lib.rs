//! Shared types and client library for hatid.

pub mod admin;
#[cfg(feature = "client")]
pub mod client;
pub mod ids;
pub mod oidc;

pub use ids::{ClientId, GroupId, SessionId, TenantId, UserId};

/// Scope a bearer access token must carry to call the admin API.
pub const ADMIN_SCOPE: &str = "hatid:admin";

/// Group whose current members are administrators.
pub const ADMINS_GROUP: &str = "hatid-admins";

/// Client ID of the built-in command-line client.
pub const CLI_CLIENT_ID: &str = "hatid-cli";
