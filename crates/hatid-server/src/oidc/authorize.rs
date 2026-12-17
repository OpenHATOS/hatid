//! `GET /authorize`: checks the request, signs the user in when needed, and issues an authorization
//! code bound to the client, the redirect URI and the PKCE challenge.
//!
//! Errors are shown in one of two ways. When the client or the redirect URI cannot be trusted, the
//! answer is an HTML page and never a redirect, so the server does not send codes or errors to an
//! address it does not know. Every other error is a redirect to the registered URI with `error`.

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{StatusCode, Uri};
use axum::response::Response;
use hatid::{ADMIN_SCOPE, ADMINS_GROUP};
use serde::Deserialize;
use url::Url;

use super::{AUTH_CODE_TTL, found, is_pkce_value, redirect};
use crate::AppState;
use crate::session::{SessionUser, random_value};
use crate::store::{AuthCodeRow, ClientRow, SecretHash, now};
use crate::web::{internal_error, message_page};

/// The query parameters of an authorization request. Each is optional here, so the checks below
/// decide what an absent parameter means and which error it produces.
#[derive(Debug, Deserialize)]
pub struct AuthorizeParams {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

/// Handles `GET /authorize`.
pub async fn authorize(
    State(state): State<AppState>,
    uri: Uri,
    query: Result<Query<AuthorizeParams>, QueryRejection>,
    user: Option<SessionUser>,
) -> Response {
    let Ok(Query(params)) = query else {
        return untrusted_request("The authorization request is malformed.");
    };
    let Some(client_id) = params.client_id.as_deref() else {
        return untrusted_request("The authorization request names no client.");
    };
    let client = match state.store.get_client(&state.tenant.id, client_id).await {
        Ok(Some(client)) => client,
        Ok(None) => return untrusted_request("The client is not known to this server."),
        Err(err) => return internal_error(err),
    };
    let Some(redirect_uri) = params.redirect_uri.as_deref() else {
        return untrusted_request("The authorization request names no redirect URI.");
    };
    let registered: Vec<String> = match serde_json::from_str(&client.redirect_uris_json) {
        Ok(uris) => uris,
        Err(err) => return internal_error(err),
    };
    if !redirect::matches(&registered, redirect_uri) {
        return untrusted_request("The redirect URI is not registered for this client.");
    }

    // From here on the redirect URI is trusted, so errors go back to it.
    if let Err((error, description)) = check_request(&params, &client) {
        return error_redirect(redirect_uri, params.state.as_deref(), error, description);
    }

    // Signing in comes after the request is checked, so a bad request never leads to a sign-in.
    let Some(user) = user else {
        let return_to = uri
            .path_and_query()
            .map_or_else(|| "/authorize".to_owned(), |path| path.as_str().to_owned());
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair("return_to", &return_to);
        return found(&format!("/signin?{}", query.finish()));
    };

    let granted = match granted_scope(&state, &client, &user, params.scope.as_deref()).await {
        Ok(granted) => granted,
        Err(response) => return response,
    };
    if granted.is_empty() {
        return error_redirect(
            redirect_uri,
            params.state.as_deref(),
            "invalid_scope",
            "none of the requested scopes is allowed for this client",
        );
    }
    if !client.skip_consent {
        return error_redirect(
            redirect_uri,
            params.state.as_deref(),
            "consent_required",
            "this client needs the user's consent, which this server does not ask for yet",
        );
    }

    let code = random_value();
    let issued_at = now();
    if let Err(err) = state
        .store
        .create_auth_code(AuthCodeRow {
            code_hash: SecretHash::of(&code),
            tenant_id: state.tenant.id.clone(),
            client_id: client.id.clone(),
            user_id: user.user_id,
            redirect_uri: redirect_uri.to_owned(),
            scope: granted.join(" "),
            nonce: params.nonce.clone(),
            code_challenge: params.code_challenge.clone(),
            auth_time: issued_at,
            expires_at: issued_at + AUTH_CODE_TTL,
            used_at: None,
        })
        .await
    {
        return internal_error(err);
    }

    let Ok(mut target) = Url::parse(redirect_uri) else {
        return untrusted_request("The redirect URI is not a URL.");
    };
    {
        let mut pairs = target.query_pairs_mut();
        pairs.append_pair("code", &code);
        if let Some(state_param) = &params.state {
            pairs.append_pair("state", state_param);
        }
    }
    found(target.as_str())
}

/// The request checks that do not need the user: the response type and the PKCE parameters. The
/// error is the OAuth code and its description.
fn check_request(
    params: &AuthorizeParams,
    client: &ClientRow,
) -> Result<(), (&'static str, &'static str)> {
    match params.response_type.as_deref() {
        Some("code") => {}
        Some(_) => {
            return Err((
                "unsupported_response_type",
                "only response_type=code is supported",
            ));
        }
        None => return Err(("invalid_request", "response_type is required")),
    }
    let method = params.code_challenge_method.as_deref();
    if method.is_some_and(|method| method != "S256") {
        return Err(("invalid_request", "code_challenge_method must be S256"));
    }
    match params.code_challenge.as_deref() {
        Some(challenge) => {
            if method != Some("S256") {
                return Err(("invalid_request", "code_challenge_method must be S256"));
            }
            if !is_pkce_value(challenge) {
                return Err(("invalid_request", "code_challenge is malformed"));
            }
        }
        None if client.client_type == "public" => {
            return Err((
                "invalid_request",
                "this client must send a PKCE code_challenge",
            ));
        }
        None => {}
    }
    Ok(())
}

/// The scopes the request may have: the ones the client is allowed, with `hatid:admin` only for a
/// member of `hatid-admins`. The membership comes from the database, not from any token claim.
/// Returns the scopes in the order requested, without repeats.
async fn granted_scope(
    state: &AppState,
    client: &ClientRow,
    user: &SessionUser,
    requested: Option<&str>,
) -> Result<Vec<String>, Response> {
    let allowed: Vec<String> = serde_json::from_str(&client.scopes_json).map_err(internal_error)?;
    let requested: Vec<&str> = requested.unwrap_or_default().split_whitespace().collect();
    let wants_admin = requested.contains(&ADMIN_SCOPE);
    let is_admin = wants_admin
        && state
            .store
            .is_member(&state.tenant.id, ADMINS_GROUP, &user.user_id)
            .await
            .map_err(internal_error)?;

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

/// An HTML error page for a request whose client or redirect URI cannot be trusted. Status 400.
fn untrusted_request(message: &str) -> Response {
    message_page(
        StatusCode::BAD_REQUEST,
        "Authorization request failed",
        message,
    )
}

/// A redirect to the registered `redirect_uri` that carries the error and the caller's `state`.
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
