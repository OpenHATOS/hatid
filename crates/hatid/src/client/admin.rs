//! Client for the admin API: `whoami`, users. Every call sends the access token as a bearer token.

use reqwest::Method;
use serde::de::DeserializeOwned;
use url::Url;

use crate::admin::{ApiError, CreateUserRequest, CreateUserResponse, User, WhoAmI};

use super::{ClientError, http_client};

/// Calls the admin API at `server` with one bearer access token.
///
/// `Debug` is implemented by hand so that the token never reaches logs.
#[derive(Clone)]
pub struct AdminClient {
    server: Url,
    access_token: String,
    http: reqwest::Client,
}

impl AdminClient {
    /// A client for the server at `server`, such as `https://id.example.test`.
    ///
    /// # Panics
    /// Panics if the HTTP client cannot be built, which happens only when the TLS roots cannot
    /// be loaded.
    #[must_use]
    pub fn new(server: Url, access_token: String) -> Self {
        Self {
            server,
            access_token,
            http: http_client().expect("the HTTP client builds with its TLS roots"),
        }
    }

    /// The caller's identity and the issuer that minted the token.
    ///
    /// # Errors
    /// Returns [`ClientError::Api`] for a refused token, and transport or decoding errors otherwise.
    pub async fn whoami(&self) -> Result<WhoAmI, ClientError> {
        let response = self.request(Method::GET, "/api/v1/whoami").send().await?;
        decode(response).await
    }

    /// Every user in the tenant.
    ///
    /// # Errors
    /// Returns [`ClientError::Api`] when the server refuses the call.
    pub async fn list_users(&self) -> Result<Vec<User>, ClientError> {
        let response = self.request(Method::GET, "/api/v1/users").send().await?;
        decode(response).await
    }

    /// Creates a user.
    ///
    /// # Errors
    /// Returns [`ClientError::Api`] when the server refuses the request, for example a duplicate
    /// username.
    pub async fn create_user(
        &self,
        request: &CreateUserRequest,
    ) -> Result<CreateUserResponse, ClientError> {
        let response = self
            .request(Method::POST, "/api/v1/users")
            .json(request)
            .send()
            .await?;
        decode(response).await
    }

    /// A request to `path` on the server, with the bearer token. The server's address may or may
    /// not end in `/`, so the join is done on the text.
    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        let base = self.server.as_str().trim_end_matches('/');
        self.http
            .request(method, format!("{base}{path}"))
            .bearer_auth(&self.access_token)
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
