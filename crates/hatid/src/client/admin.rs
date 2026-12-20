//! Client for the admin API: `whoami`, users. Every call sends the access token as a bearer token,
//! and only to a server URL that passes the transport rules.

use std::sync::OnceLock;

use reqwest::Method;
use serde::de::DeserializeOwned;
use url::Url;

use crate::UserId;
use crate::admin::{
    ApiError, CreateUserRequest, CreateUserResponse, EnrollmentLink, ResetLink, User, WhoAmI,
};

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

    /// The HTTP clients, built on first use. A failure to build them is an error from the request.
    fn clients(&self) -> Result<&HttpClients, ClientError> {
        if let Some(clients) = self.http.get() {
            return Ok(clients);
        }
        let built = http_client()?;
        Ok(self.http.get_or_init(|| built))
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
    let (error, message) = match serde_json::from_str::<ApiError>(&body) {
        Ok(err) => (err.error, err.message),
        Err(_) => (
            "unexpected_response".to_owned(),
            "the server answered without an API error body".to_owned(),
        ),
    };
    Err(ClientError::Api {
        status: status.as_u16(),
        error,
        message,
    })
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
        assert!(!debug.contains("bearer-secret"), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");
    }
}
