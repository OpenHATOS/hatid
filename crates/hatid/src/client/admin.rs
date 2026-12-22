//! Client for the admin API: `whoami`, users. Every call sends the access token as a bearer token,
//! and only to a server URL that passes the transport rules.

use std::sync::OnceLock;

use reqwest::Method;
use serde::de::DeserializeOwned;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;

use crate::admin::{
    AdminSession, ApiError, AuditPage, AuditQuery, Client, CreateClientRequest,
    CreateClientResponse, CreateGroupRequest, CreateUserRequest, CreateUserResponse,
    EnrollmentLink, Group, MembershipChange, RenameGroupRequest, ResetLink,
    RevokeAllSessionsResponse, RevokeSessionResponse, RotateKeyResponse, RotateSecretResponse,
    SigningKey, UpdateClientRequest, UpdateUserRequest, User, WhoAmI,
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

    /// Issues a fresh enrollment link for an existing user who has no usable sign-in factor. The link
    /// replaces any earlier one for that user.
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

    /// Issues a one-hour account-recovery link for an existing user who has at least one passkey or
    /// password and authenticator pair. The link replaces any earlier reset link for that user. Opening
    /// it and completing a new factor replaces the user's passkeys and pair and ends their sessions.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] when the server refuses the request (unknown user, no usable factor yet, or
    /// not an administrator), and transport errors otherwise.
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

    /// Every signing key of the tenant, newest first. Key material is never in the answer.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] when the server refuses the call, and transport or decoding errors otherwise.
    pub async fn list_keys(&self) -> Result<Vec<SigningKey>, ClientError> {
        let response = self
            .request(Method::GET, &["api", "v1", "keys"])?
            .send()
            .await?;
        decode(response).await
    }

    /// Rotates the signing key. `kid` must be the key signing now, as [`Self::list_keys`] reports it. The new
    /// key signs at once, and tokens the old key signed stay valid for their normal life. The key ID is sent as
    /// one escaped path segment, and no body is sent.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::Api`] for an unknown key (404), a key that is not the one signing now (409), a stale
    /// administrator authority (403), or a refused token, and transport or decoding errors otherwise.
    /// An empty ID, `.` or `..` is refused with [`ClientError::UnsafeUrl`] before any request, since URL
    /// parsing would turn it into another route.
    pub async fn rotate_key(&self, kid: &str) -> Result<RotateKeyResponse, ClientError> {
        if kid.is_empty() || kid == "." || kid == ".." {
            return Err(unsafe_url(
                "key ID",
                "a key ID must be one non-empty path segment that is not . or ..",
            ));
        }
        let response = self
            .request(Method::POST, &["api", "v1", "keys", kid, "rotate"])?
            .send()
            .await?;
        decode(response).await
    }

    /// A page of the tenant's audit events, oldest first by time and then by event ID. Only an
    /// administrator can read it. Each filter in `query` is sent as a query parameter, percent-encoded,
    /// and an omitted filter is not sent. The page's `next_cursor` is `None` when no further event matches.
    ///
    /// # Errors
    /// Returns [`ClientError::UnsafeUrl`] if the server URL breaks the transport rules,
    /// [`ClientError::InvalidQueryTime`] if a time cannot be written as RFC 3339 (no request is sent),
    /// [`ClientError::Api`] for a query the server refuses (400) or a refused token (401 or 403), and
    /// transport errors otherwise.
    pub async fn list_audit(&self, query: &AuditQuery) -> Result<AuditPage, ClientError> {
        let mut url = join_path(&self.server, "server URL", &["api", "v1", "audit"])?;
        let params = audit_parameters(query)?;
        if !params.is_empty() {
            url.query_pairs_mut().extend_pairs(params);
        }
        // The query carries actor IDs, cursors and actions, so a transport error here drops its URL.
        let response = self
            .request_to(Method::GET, url)?
            .send()
            .await
            .map_err(|err| ClientError::Http(err.without_url()))?;
        decode_without_url(response).await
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
        self.request_to(method, url)
    }

    /// A request to the built `url`, under the same transport rules and with the same bearer token as
    /// [`Self::request`].
    fn request_to(&self, method: Method, url: Url) -> Result<reqwest::RequestBuilder, ClientError> {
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

/// The query parameters of an audit read, in the order the server documents. An omitted filter has no
/// entry, so the server applies no such filter.
fn audit_parameters(query: &AuditQuery) -> Result<Vec<(&'static str, String)>, ClientError> {
    let mut params = Vec::new();
    if let Some(from) = query.from {
        params.push(("from", rfc3339_time(from, "from")?));
    }
    if let Some(to) = query.to {
        params.push(("to", rfc3339_time(to, "to")?));
    }
    if let Some(action) = &query.action {
        params.push(("action", action.clone()));
    }
    if let Some(actor) = &query.actor_id {
        params.push(("actor_id", actor.to_string()));
    }
    if let Some(limit) = query.limit {
        params.push(("limit", limit.to_string()));
    }
    if let Some(cursor) = &query.cursor {
        params.push(("cursor", cursor.clone()));
    }
    Ok(params)
}

/// The RFC 3339 text of a filter time, which keeps every digit of its microseconds.
fn rfc3339_time(time: OffsetDateTime, name: &'static str) -> Result<String, ClientError> {
    time.format(&Rfc3339)
        .map_err(|_| ClientError::InvalidQueryTime(name))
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

/// [`decode`] for a response whose request carried a query: a body read error drops its URL.
async fn decode_without_url<T: DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, ClientError> {
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|err| ClientError::Http(err.without_url()))?;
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
    fn the_request_guard_refuses_remote_http_and_builds_loopback_http() {
        // Checked at the request itself, not only through `join_path`: remote plain http gets no
        // request at all, and loopback plain http is built with the bearer token. Nothing is sent.
        let client = AdminClient::new(url("https://id.example.test"), "token".to_owned());
        let refused = client.request_to(
            reqwest::Method::GET,
            url("http://id.example.test/api/v1/whoami"),
        );
        assert!(
            matches!(refused, Err(ClientError::UnsafeUrl { .. })),
            "remote plain http must be refused at the request"
        );
        let built = client
            .request_to(
                reqwest::Method::GET,
                url("http://127.0.0.1:9/api/v1/whoami"),
            )
            .expect("a loopback http request is built")
            .build()
            .expect("a built request");
        assert_eq!(built.url().as_str(), "http://127.0.0.1:9/api/v1/whoami");
        assert!(built.headers().contains_key(reqwest::header::AUTHORIZATION));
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
