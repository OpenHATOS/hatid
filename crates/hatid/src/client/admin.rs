//! Client for the admin API: `whoami`, users. Every call sends the access token as a bearer token,
//! and only to a server URL that passes the transport rules.

use std::sync::OnceLock;

use reqwest::Method;
use serde::de::DeserializeOwned;
use url::Url;

use crate::admin::{
    AdminSession, ApiError, Client, CreateClientRequest, CreateClientResponse, CreateGroupRequest,
    CreateUserRequest, CreateUserResponse, EnrollmentLink, Group, MembershipChange,
    RenameGroupRequest, ResetLink, RevokeAllSessionsResponse, RevokeSessionResponse,
    RotateSecretResponse, UpdateClientRequest, UpdateUserRequest, User, WhoAmI,
};
use crate::{ClientId, GroupId, SessionId, UserId};

use super::{ClientError, HttpClients, http_client, is_loopback, join_path, unsafe_url};

/// Calls the admin API at `server` with one bearer access token.
///
/// The server URL and the token are checked when a request is made, so construction cannot fail.
/// `Debug` is implemented by hand so that the token never reaches logs.
#[derive(Clone)]
pub struct AdminClient {
    server: Url,
    access_token: String,
    /// Built on the first request, and reused by later ones.
    http: OnceLock<HttpClients>,
}

impl AdminClient {
    /// A client for the server at `server`, such as `https://id.example.test`.
    #[must_use]
    pub fn new(server: Url, access_token: String) -> Self {
        Self {
            server,
            access_token,
            http: OnceLock::new(),
        }
    }

    /// The caller's identity and the issuer that minted the token.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules (no request
    /// is sent), [`ClientError::Api`] for a refused token, and transport or decoding errors
    /// otherwise.
    pub async fn whoami(&self) -> Result<WhoAmI, ClientError> {
        let response = self
            .request(Method::GET, &["api", "v1", "whoami"])?
            .send()
            .await?;
        decode(response).await
    }

    /// Every user in the tenant.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] when the server refuses the call, and transport errors otherwise.
    pub async fn list_users(&self) -> Result<Vec<User>, ClientError> {
        let response = self
            .request(Method::GET, &["api", "v1", "users"])?
            .send()
            .await?;
        decode(response).await
    }

    /// Creates a user.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] when the server refuses the request, for example a duplicate username,
    /// and transport errors otherwise.
    pub async fn create_user(
        &self,
        request: &CreateUserRequest,
    ) -> Result<CreateUserResponse, ClientError> {
        let response = self
            .request(Method::POST, &["api", "v1", "users"])?
            .json(request)
            .send()
            .await?;
        decode(response).await
    }

    /// One user of the tenant.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown user (404) or a refused token, and transport errors otherwise.
    pub async fn show_user(&self, user: &UserId) -> Result<User, ClientError> {
        let id = user.to_string();
        let response = self
            .request(Method::GET, &["api", "v1", "users", &id])?
            .send()
            .await?;
        decode(response).await
    }

    /// Changes the fields `request` names. An omitted field is kept. A null clears `display_name` or
    /// `email`. A refused change is a [`ClientError::Api`] error.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for a refused change (409 for a taken username, 422 for a rule such as a
    /// verified address without an address, 404 for an unknown user), and transport errors otherwise.
    pub async fn update_user(
        &self,
        user: &UserId,
        request: &UpdateUserRequest,
    ) -> Result<User, ClientError> {
        let id = user.to_string();
        let response = self
            .request(Method::PATCH, &["api", "v1", "users", &id])?
            .json(request)
            .send()
            .await?;
        decode(response).await
    }

    /// Disables a user, ending the user's live sessions, codes, refresh tokens and links. The server's
    /// admin API and `/userinfo` refuse the user's access tokens at once. An offline check verifies an
    /// access or ID token until it expires, so that check may keep accepting one. Disabling a disabled
    /// user changes nothing.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown user (404), the last usable administrator (409), or a refused
    /// token, and transport errors otherwise.
    pub async fn disable_user(&self, user: &UserId) -> Result<User, ClientError> {
        self.user_state(user, "disable").await
    }

    /// Enables a user. Enabling restores sign-in, and no credential that a disable ended comes back.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown user (404) or a refused token, and transport errors otherwise.
    pub async fn enable_user(&self, user: &UserId) -> Result<User, ClientError> {
        self.user_state(user, "enable").await
    }

    /// Deletes a user and everything that depends on the user. The audit trail is kept.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown user (404), the last usable administrator (409), or a refused
    /// token, and transport errors otherwise.
    pub async fn delete_user(&self, user: &UserId) -> Result<(), ClientError> {
        let id = user.to_string();
        let response = self
            .request(Method::DELETE, &["api", "v1", "users", &id])?
            .send()
            .await?;
        ensure_success(response).await
    }

    /// Issues a fresh enrollment link for an existing user who has no passkey yet. The link replaces
    /// any earlier one for that user.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] when the server refuses the request (unknown user, already enrolled, or
    /// not an administrator), and transport errors otherwise.
    pub async fn reissue_enrollment(&self, user: &UserId) -> Result<EnrollmentLink, ClientError> {
        let id = user.to_string();
        let response = self
            .request(Method::POST, &["api", "v1", "users", &id, "enrollment"])?
            .send()
            .await?;
        decode(response).await
    }

    /// Issues a one-hour account-recovery link for an existing user who has at least one passkey. The
    /// link replaces any earlier reset link for that user. Opening it and registering a new passkey
    /// replaces the user's passkeys and ends their sessions.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] when the server refuses the request (unknown user, no passkey yet, or not an
    /// administrator), and transport errors otherwise.
    pub async fn reset_user(&self, user: &UserId) -> Result<ResetLink, ClientError> {
        let id = user.to_string();
        let response = self
            .request(Method::POST, &["api", "v1", "users", &id, "reset"])?
            .send()
            .await?;
        decode(response).await
    }

    /// The browser sessions of a user that are not ended, as the administrator sees them. An expired session
    /// that still holds a live code or refresh token is listed as inactive.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown user (404) or a refused token, and transport errors otherwise.
    pub async fn list_user_sessions(
        &self,
        user: &UserId,
    ) -> Result<Vec<AdminSession>, ClientError> {
        let id = user.to_string();
        let response = self
            .request(Method::GET, &["api", "v1", "users", &id, "sessions"])?
            .send()
            .await?;
        decode(response).await
    }

    /// Ends one session of a user. Ending a session that was already ended answers `already_ended`, with zero
    /// counts, and is not an error.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown user or session (404) or a refused token, and transport errors
    /// otherwise.
    pub async fn revoke_user_session(
        &self,
        user: &UserId,
        session: &SessionId,
    ) -> Result<RevokeSessionResponse, ClientError> {
        let id = user.to_string();
        let session_id = session.to_string();
        let response = self
            .request(
                Method::DELETE,
                &["api", "v1", "users", &id, "sessions", &session_id],
            )?
            .send()
            .await?;
        decode(response).await
    }

    /// Ends every session of a user, spends the user's unused codes and revokes the user's refresh tokens. The
    /// user's access generation is bumped, so the admin API and `/userinfo` refuse every access token the user
    /// holds from now on. An offline check verifies an access or ID token until it expires, so that check may
    /// keep accepting one.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown user (404) or a refused token, and transport errors otherwise.
    pub async fn revoke_all_user_sessions(
        &self,
        user: &UserId,
    ) -> Result<RevokeAllSessionsResponse, ClientError> {
        let id = user.to_string();
        let response = self
            .request(
                Method::POST,
                &["api", "v1", "users", &id, "sessions", "revoke-all"],
            )?
            .send()
            .await?;
        decode(response).await
    }

    /// Every group of the tenant, ordered by name. The built-in administrators group is included.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] when the server refuses the call, and transport errors otherwise.
    pub async fn list_groups(&self) -> Result<Vec<Group>, ClientError> {
        let response = self
            .request(Method::GET, &["api", "v1", "groups"])?
            .send()
            .await?;
        decode(response).await
    }

    /// Creates a group with the name `request` gives.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for a name another group holds (409), a name the rules refuse, such as the
    /// built-in name or a blank one (422), or a refused token, and transport errors otherwise.
    pub async fn create_group(&self, request: &CreateGroupRequest) -> Result<Group, ClientError> {
        let response = self
            .request(Method::POST, &["api", "v1", "groups"])?
            .json(request)
            .send()
            .await?;
        decode(response).await
    }

    /// The group with this ID.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown group (404) or a refused token, and transport errors otherwise.
    pub async fn show_group(&self, group: &GroupId) -> Result<Group, ClientError> {
        let id = group.to_string();
        let response = self
            .request(Method::GET, &["api", "v1", "groups", &id])?
            .send()
            .await?;
        decode(response).await
    }

    /// Renames a group. Its ID is kept.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown group (404), a name another group holds (409), the built-in
    /// group (409), a name the rules refuse (422), or a refused token, and transport errors otherwise.
    pub async fn rename_group(
        &self,
        group: &GroupId,
        request: &RenameGroupRequest,
    ) -> Result<Group, ClientError> {
        let id = group.to_string();
        let response = self
            .request(Method::PATCH, &["api", "v1", "groups", &id])?
            .json(request)
            .send()
            .await?;
        decode(response).await
    }

    /// Deletes a group and its memberships. The users are kept.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown group (404), the built-in group (409), or a refused token, and
    /// transport errors otherwise.
    pub async fn delete_group(&self, group: &GroupId) -> Result<(), ClientError> {
        let id = group.to_string();
        let response = self
            .request(Method::DELETE, &["api", "v1", "groups", &id])?
            .send()
            .await?;
        ensure_success(response).await
    }

    /// The members of a group, ordered by username.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown group (404) or a refused token, and transport errors otherwise.
    pub async fn list_group_members(&self, group: &GroupId) -> Result<Vec<User>, ClientError> {
        let id = group.to_string();
        let response = self
            .request(Method::GET, &["api", "v1", "groups", &id, "members"])?
            .send()
            .await?;
        decode(response).await
    }

    /// Adds a user to a group. Adding a member who already belongs changes nothing.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown group or user (404) or a refused token, and transport errors
    /// otherwise.
    pub async fn add_group_member(
        &self,
        group: &GroupId,
        user: &UserId,
    ) -> Result<MembershipChange, ClientError> {
        self.membership(Method::PUT, group, user).await
    }

    /// Removes a user from a group. Removing a user who is not a member changes nothing. Removing the last
    /// usable administrator from the built-in group is refused.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown group or user (404), the last usable administrator (409), or a
    /// refused token, and transport errors otherwise.
    pub async fn remove_group_member(
        &self,
        group: &GroupId,
        user: &UserId,
    ) -> Result<MembershipChange, ClientError> {
        self.membership(Method::DELETE, group, user).await
    }

    /// Every registered client of the tenant, including the built-in `hatid-cli` client.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] when the server refuses the call, and transport errors otherwise.
    pub async fn list_clients(&self) -> Result<Vec<Client>, ClientError> {
        let response = self
            .request(Method::GET, &["api", "v1", "clients"])?
            .send()
            .await?;
        decode(response).await
    }

    /// Registers a client. The server generates its ID, and for a confidential client its secret. The
    /// secret is in the response once, and is never shown again.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] when the server refuses the registration (for example a redirect the rules
    /// refuse, reported as 422), and transport errors otherwise.
    pub async fn create_client(
        &self,
        request: &CreateClientRequest,
    ) -> Result<CreateClientResponse, ClientError> {
        let response = self
            .request(Method::POST, &["api", "v1", "clients"])?
            .json(request)
            .send()
            .await?;
        decode(response).await
    }

    /// One registered client.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown client (404) or a refused token, and transport errors otherwise.
    pub async fn show_client(&self, id: &ClientId) -> Result<Client, ClientError> {
        let response = self
            .request(Method::GET, &["api", "v1", "clients", id.0.as_str()])?
            .send()
            .await?;
        decode(response).await
    }

    /// Changes the fields `request` names. The type cannot change, and the built-in client cannot be changed.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for a refused change (409 for the built-in client, 422 for a rule, 404 for an
    /// unknown client), and transport errors otherwise.
    pub async fn update_client(
        &self,
        id: &ClientId,
        request: &UpdateClientRequest,
    ) -> Result<Client, ClientError> {
        let response = self
            .request(Method::PATCH, &["api", "v1", "clients", id.0.as_str()])?
            .json(request)
            .send()
            .await?;
        decode(response).await
    }

    /// Replaces a confidential client's secret. The old secret stops working when the server commits the
    /// rotation, and the new one is in the response once.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for a public or built-in client (409) or an unknown client (404), and transport
    /// errors otherwise.
    pub async fn rotate_client_secret(
        &self,
        id: &ClientId,
    ) -> Result<RotateSecretResponse, ClientError> {
        let response = self
            .request(
                Method::POST,
                &["api", "v1", "clients", id.0.as_str(), "rotate-secret"],
            )?
            .send()
            .await?;
        decode(response).await
    }

    /// Deletes a client with its authorization codes and refresh tokens.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown client (404) or the built-in client (409), and transport errors
    /// otherwise.
    pub async fn delete_client(&self, id: &ClientId) -> Result<(), ClientError> {
        let response = self
            .request(Method::DELETE, &["api", "v1", "clients", id.0.as_str()])?
            .send()
            .await?;
        ensure_success(response).await
    }

    /// The HTTP clients, built on first use. A failure to build them is an error from the request.
    fn clients(&self) -> Result<&HttpClients, ClientError> {
        if let Some(clients) = self.http.get() {
            return Ok(clients);
        }
        let built = http_client()?;
        Ok(self.http.get_or_init(|| built))
    }

    /// Adds or removes one membership, by `method`, and decodes the change it reports.
    async fn membership(
        &self,
        method: Method,
        group: &GroupId,
        user: &UserId,
    ) -> Result<MembershipChange, ClientError> {
        let group_id = group.to_string();
        let user_id = user.to_string();
        let response = self
            .request(
                method,
                &["api", "v1", "groups", &group_id, "members", &user_id],
            )?
            .send()
            .await?;
        decode(response).await
    }

    /// POSTs the enable or disable action of one user and decodes the user it returns.
    async fn user_state(&self, user: &UserId, action: &str) -> Result<User, ClientError> {
        let id = user.to_string();
        let response = self
            .request(Method::POST, &["api", "v1", "users", &id, action])?
            .send()
            .await?;
        decode(response).await
    }

    /// A request to `segments` under the server's path, with the bearer token. The URL is built
    /// from components, after the server URL is checked, and the client is chosen for that URL.
    fn request(
        &self,
        method: Method,
        segments: &[&str],
    ) -> Result<reqwest::RequestBuilder, ClientError> {
        let url = join_path(&self.server, "server URL", segments)?;
        if url.scheme() != "https" && !(url.scheme() == "http" && is_loopback(&url)) {
            return Err(unsafe_url(
                "server URL",
                "the scheme must be https, or http on a loopback host",
            ));
        }
        let http = self.clients()?.for_url(&url);
        Ok(http.request(method, url).bearer_auth(&self.access_token))
    }
}

impl std::fmt::Debug for AdminClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminClient")
            .field("server", &self.server.as_str())
            .field("access_token", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Decodes a successful admin response. Any other status becomes [`ClientError::Api`], from the
/// error body when it has one.
async fn decode<T: DeserializeOwned>(response: reqwest::Response) -> Result<T, ClientError> {
    let status = response.status();
    let body = response.text().await?;
    if status.is_success() {
        return Ok(serde_json::from_str(&body)?);
    }
    Err(api_error(status, &body))
}

/// Accepts a success status whose body is not read, such as a delete's empty 204. Any other status becomes
/// [`ClientError::Api`], from its error body.
async fn ensure_success(response: reqwest::Response) -> Result<(), ClientError> {
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let body = response.text().await?;
    Err(api_error(status, &body))
}

/// The API error for a refused request. A body that is not an API error still yields a typed error.
fn api_error(status: reqwest::StatusCode, body: &str) -> ClientError {
    let (error, message) = match serde_json::from_str::<ApiError>(body) {
        Ok(err) => (err.error, err.message),
        Err(_) => (
            "unexpected_response".to_owned(),
            "the server answered without an API error body".to_owned(),
        ),
    };
    ClientError::Api {
        status: status.as_u16(),
        error,
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> Url {
        Url::parse(text).expect("a valid URL in the test")
    }

    #[test]
    fn requests_keep_the_server_path_prefix() {
        let client = AdminClient::new(url("https://id.example.test/tenant/"), "token".to_owned());
        let target = join_path(&client.server, "server URL", &["api", "v1", "whoami"])
            .expect("a joined URL");
        assert_eq!(
            target.as_str(),
            "https://id.example.test/tenant/api/v1/whoami"
        );
    }

    #[test]
    fn reissue_targets_the_user_enrollment_path() {
        let id =
            UserId(uuid::Uuid::parse_str("8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d").expect("uuid"));
        let client = AdminClient::new(url("https://id.example.test/tenant/"), "token".to_owned());
        let id_text = id.to_string();
        let target = join_path(
            &client.server,
            "server URL",
            &["api", "v1", "users", &id_text, "enrollment"],
        )
        .expect("a joined URL");
        assert_eq!(
            target.as_str(),
            "https://id.example.test/tenant/api/v1/users/8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d/enrollment"
        );
    }

    #[tokio::test]
    async fn a_plain_http_server_is_refused_before_any_request() {
        let client = AdminClient::new(url("http://id.example.test"), "token".to_owned());
        let result = client.whoami().await;
        assert!(
            matches!(result, Err(ClientError::UnsafeUrl { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn debug_hides_the_access_token() {
        let client = AdminClient::new(url("https://id.example.test"), "bearer-secret".to_owned());
        let debug = format!("{client:?}");
        // The message names the check only: a failing check must not print the Debug text it searched.
        assert!(
            !debug.contains("bearer-secret"),
            "the client's Debug output shows the access token"
        );
        assert!(
            debug.contains("[redacted]"),
            "the client's Debug output does not show the access token as redacted"
        );
    }
}
