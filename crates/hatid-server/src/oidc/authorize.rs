//! `GET /authorize`: checks the request, signs the user in when needed, and issues an authorization
//! code bound to the client, the redirect URI and the PKCE challenge.
//!
//! The request is checked in two stages. The routing parameters, `client_id` and `redirect_uri`, come
//! first. Each must appear exactly once, name a known client, and match one of its registered URIs.
//! Until all of that holds, the answer is an HTML page and never a redirect, because the server cannot
//! yet tell where an error should go. Once it holds, every error is an OAuth error sent to the
//! redirect URI with `error`, and `state` is carried back when the request had one.

use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use hatid::{ADMIN_SCOPE, ADMINS_GROUP};
use time::OffsetDateTime;
use url::Url;

use super::{AUTH_CODE_TTL, found, is_s256_challenge, redirect};
use crate::AppState;
use crate::session::{SessionUser, current_user, random_value};
use crate::store::{AuthCodeRow, ClientRow, SecretHash, now};
use crate::web::{internal_error, message_page};

/// The parameters that may appear at most once. Once the client and redirect URI are trusted, a
/// repeat is an `invalid_request` redirect.
const SINGLE_VALUED: [&str; 8] = [
    "response_type",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "max_age",
    "prompt",
];

/// The parsed query. Repeats are kept, so a caller can tell an absent parameter from a single one
/// and from a repeated one.
struct Params(Vec<(String, String)>);

impl Params {
    fn parse(raw: &str) -> Self {
        Self(
            url::form_urlencoded::parse(raw.as_bytes())
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect(),
        )
    }

    fn count(&self, name: &str) -> usize {
        self.0.iter().filter(|(key, _)| key == name).count()
    }

    /// The first value of `name`, if there is one.
    fn first(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// The value of `name` only when it appears exactly once.
    fn once(&self, name: &str) -> Option<&str> {
        if self.count(name) == 1 {
            self.first(name)
        } else {
            None
        }
    }

    /// The first single-valued parameter that was repeated.
    fn repeated(&self) -> Option<&'static str> {
        SINGLE_VALUED.into_iter().find(|name| self.count(name) > 1)
    }
}

/// Handles `GET /authorize`.
pub async fn authorize(
    State(state): State<AppState>,
    uri: Uri,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Response {
    let params = Params::parse(raw.as_deref().unwrap_or_default());

    // Stage one: the routing parameters. An error here is a page, because it cannot be redirected.
    let (Some(client_id), Some(redirect_uri)) =
        (params.once("client_id"), params.once("redirect_uri"))
    else {
        return untrusted_request(
            "The request must name exactly one client and exactly one redirect URI.",
        );
    };
    let client = match state.store.get_client(&state.tenant.id, client_id).await {
        Ok(Some(client)) => client,
        Ok(None) => return untrusted_request("The client is not known to this server."),
        Err(err) => return internal_error(err),
    };
    let registered: Vec<String> = match serde_json::from_str(&client.redirect_uris_json) {
        Ok(uris) => uris,
        Err(err) => return internal_error(err),
    };
    if !redirect::matches(&registered, redirect_uri) {
        return untrusted_request("The redirect URI is not registered for this client.");
    }

    // Stage two: the client and redirect URI are trusted, so every error is a redirect.
    let state_param = params.first("state");
    let fail = |error: &str, description: &str| {
        error_redirect(redirect_uri, state_param, error, description)
    };
    if let Some(name) = params.repeated() {
        return fail(
            "invalid_request",
            &format!("the parameter {name} appears more than once"),
        );
    }
    if let Err((error, description)) = check_request(&params, &client) {
        return fail(error, description);
    }
    let requirements = match signin_requirements(&params) {
        Ok(requirements) => requirements,
        Err((error, description)) => return fail(error, description),
    };

    // Signing in comes after the request is checked, so a bad request never leads to a sign-in. A
    // session older than `max_age` counts as no session. `prompt=none` never shows a sign-in page, so
    // it answers `login_required` instead.
    let session = match current_user(&headers, &state).await {
        Ok(session) => session,
        Err(err) => return server_failure(redirect_uri, state_param, &err),
    };
    let user = match session {
        Some(user) if within_max_age(user.auth_time, requirements.max_age, now()) => user,
        _ if requirements.no_interaction => {
            return fail(
                "login_required",
                "the user must sign in, and prompt=none does not show a sign-in page",
            );
        }
        _ => return signin_redirect(&uri),
    };
    let granted = match granted_scope(&state, &client, &user, params.first("scope")).await {
        Ok(granted) => granted,
        Err(detail) => return server_failure(redirect_uri, state_param, &detail),
    };
    if granted.is_empty() {
        return fail(
            "invalid_scope",
            "none of the requested scopes is allowed for this client",
        );
    }
    if !client.skip_consent {
        return fail(
            "consent_required",
            "this client needs the user's consent, which this server does not ask for yet",
        );
    }

    let code = random_value();
    let issued_at = now();
    let stored = state
        .store
        .create_auth_code(AuthCodeRow {
            code_hash: SecretHash::of(&code),
            tenant_id: state.tenant.id.clone(),
            client_id: client.id.clone(),
            user_id: user.user_id,
            redirect_uri: redirect_uri.to_owned(),
            scope: granted.join(" "),
            nonce: params.first("nonce").map(str::to_owned),
            code_challenge: params.first("code_challenge").map(str::to_owned),
            auth_time: user.auth_time,
            expires_at: issued_at + AUTH_CODE_TTL,
            used_at: None,
        })
        .await;
    if let Err(err) = stored {
        return server_failure(redirect_uri, state_param, &err);
    }
    code_redirect(redirect_uri, &code, state_param)
}

/// The request checks that do not need the user: the response type and the PKCE parameters. The
/// result is the OAuth error code and its description.
///
/// PKCE is S256 or nothing. A challenge needs `code_challenge_method=S256` and a canonical digest. A
/// method without a challenge is refused, and so is `plain`. A public client must send a challenge. A
/// confidential client may send neither.
fn check_request(params: &Params, client: &ClientRow) -> Result<(), (&'static str, &'static str)> {
    match params.first("response_type") {
        Some("code") => {}
        Some(_) => {
            return Err((
                "unsupported_response_type",
                "only response_type=code is supported",
            ));
        }
        None => return Err(("invalid_request", "response_type is required")),
    }
    match (
        params.first("code_challenge"),
        params.first("code_challenge_method"),
    ) {
        (None, None) if client.client_type == "public" => Err((
            "invalid_request",
            "this client must send a PKCE code_challenge",
        )),
        (None, None) => Ok(()),
        (Some(challenge), Some("S256")) if is_s256_challenge(challenge) => Ok(()),
        (Some(_), Some("S256")) => Err((
            "invalid_request",
            "code_challenge is not a canonical S256 value",
        )),
        (Some(_), _) => Err(("invalid_request", "code_challenge_method must be S256")),
        (None, Some(_)) => Err((
            "invalid_request",
            "code_challenge is required with code_challenge_method",
        )),
    }
}

/// What the request asks of the user's sign-in, from `max_age` and `prompt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SigninRequirements {
    /// The most seconds since authentication. `None` when `max_age` is absent.
    max_age: Option<u64>,
    /// `prompt=none`: no sign-in page may be shown.
    no_interaction: bool,
}

/// Reads `max_age` and `prompt`. `max_age` is a decimal, non-negative integer, and a value too large
/// for 64 bits is clamped to the largest. `prompt=none` cannot be combined with other values. Other
/// `prompt` values are not implemented, so they are ignored.
fn signin_requirements(
    params: &Params,
) -> Result<SigninRequirements, (&'static str, &'static str)> {
    let max_age = match params.first("max_age") {
        None => None,
        Some(text) if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) => {
            Some(text.parse::<u64>().unwrap_or(u64::MAX))
        }
        Some(_) => {
            return Err(("invalid_request", "max_age must be a non-negative integer"));
        }
    };
    let values: Vec<&str> = params
        .first("prompt")
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    let no_interaction = values.contains(&"none");
    if no_interaction && values.len() > 1 {
        return Err((
            "invalid_request",
            "prompt=none cannot be combined with other values",
        ));
    }
    Ok(SigninRequirements {
        max_age,
        no_interaction,
    })
}

/// Whether a session that authenticated at `auth_time` is within `max_age` seconds at `at`. The
/// limit has one second of grace. Without it, `max_age=0` would send the browser back to sign in
/// whenever a second boundary passed between the sign-in and its return to the request. That would
/// loop. Sessions are otherwise judged at full precision.
fn within_max_age(auth_time: OffsetDateTime, max_age: Option<u64>, at: OffsetDateTime) -> bool {
    let Some(max_age) = max_age else {
        return true;
    };
    let elapsed_micros = (at - auth_time).whole_microseconds();
    elapsed_micros < (i128::from(max_age) + 1) * 1_000_000
}

/// The scopes the request may have, in the order requested and without repeats. A scope is kept if
/// the client may use it, and `hatid:admin` only for a member of `hatid-admins`. The membership comes
/// from the database, not from any token claim. A storage or parsing failure is returned as its
/// detail, for the log.
async fn granted_scope(
    state: &AppState,
    client: &ClientRow,
    user: &SessionUser,
    requested: Option<&str>,
) -> Result<Vec<String>, String> {
    let allowed: Vec<String> =
        serde_json::from_str(&client.scopes_json).map_err(|err| err.to_string())?;
    let requested: Vec<&str> = requested.unwrap_or_default().split_whitespace().collect();
    let is_admin = if requested.contains(&ADMIN_SCOPE) {
        state
            .store
            .is_member(&state.tenant.id, ADMINS_GROUP, &user.user_id)
            .await
            .map_err(|err| err.to_string())?
    } else {
        false
    };

    let mut granted: Vec<String> = Vec::new();
    for scope in requested {
        let permitted =
            allowed.iter().any(|item| item == scope) && (scope != ADMIN_SCOPE || is_admin);
        if permitted && !granted.iter().any(|item| item == scope) {
            granted.push(scope.to_owned());
        }
    }
    Ok(granted)
}

/// Sends the browser to sign in, with the original request, query included, to come back to.
fn signin_redirect(uri: &Uri) -> Response {
    let return_to = uri
        .path_and_query()
        .map_or_else(|| "/authorize".to_owned(), |path| path.as_str().to_owned());
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("return_to", &return_to);
    found(&format!("/signin?{}", query.finish()))
}

/// An HTML error page for a request whose client or redirect URI cannot be trusted. Status 400.
fn untrusted_request(message: &str) -> Response {
    message_page(
        StatusCode::BAD_REQUEST,
        "Authorization request failed",
        message,
    )
}

/// The redirect with the authorization code, and `state` when the request had one.
fn code_redirect(redirect_uri: &str, code: &str, state: Option<&str>) -> Response {
    let Ok(mut target) = Url::parse(redirect_uri) else {
        return untrusted_request("The redirect URI is not a URL.");
    };
    {
        let mut pairs = target.query_pairs_mut();
        pairs.append_pair("code", code);
        if let Some(state) = state {
            pairs.append_pair("state", state);
        }
    }
    found(target.as_str())
}

/// The redirect with an OAuth error, and `state` when the request had one.
fn error_redirect(
    redirect_uri: &str,
    state: Option<&str>,
    error: &str,
    description: &str,
) -> Response {
    let Ok(mut target) = Url::parse(redirect_uri) else {
        return untrusted_request("The redirect URI is not a URL.");
    };
    {
        let mut pairs = target.query_pairs_mut();
        pairs
            .append_pair("error", error)
            .append_pair("error_description", description);
        if let Some(state) = state {
            pairs.append_pair("state", state);
        }
    }
    found(target.as_str())
}

/// A storage failure after the client and redirect URI are trusted. The redirect carries
/// `server_error`, and the cause goes to the log only.
fn server_failure(
    redirect_uri: &str,
    state: Option<&str>,
    detail: &impl std::fmt::Display,
) -> Response {
    tracing::error!(error = %detail, "authorization request failed");
    error_redirect(
        redirect_uri,
        state,
        "server_error",
        "the server could not complete the request",
    )
}
