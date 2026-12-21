//! `GET /authorize`: checks the request, signs the user in when needed, and issues an authorization
//! code bound to the client, the redirect URI and the PKCE challenge.
//!
//! The request is checked in two stages. The routing parameters, `client_id` and `redirect_uri`, come
//! first. Each must appear exactly once, name a known client, and match one of its registered URIs.
//! Until all of that holds, the answer is an HTML page and never a redirect, because the server cannot
//! yet tell where an error should go. Once it holds, every error is an OAuth error sent to the
//! redirect URI with `error`, and `state` is carried back when the request had one.

use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::Response;
use hatid::ADMINS_GROUP;
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

use super::{AUTH_CODE_TTL, found, is_s256_challenge, redirect};
use crate::AppState;
use crate::session::{SessionUser, current_user, random_value};
use crate::store::{
    AuthCodeRow, ClientRow, NewConsentRequest, SecretHash, StoreError, granted_scopes, now,
    requests_admin,
};
use crate::web::{ApiError, internal_error, message_page};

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

/// Who the authorization request is for.
pub(crate) enum Who<'a> {
    /// The browser's session cookie. It must satisfy `max_age`.
    Cookie(&'a HeaderMap),
    /// The user who has just completed a passkey sign-in in this same server operation. That
    /// authentication is the proof for `max_age`, so it is never refused for age.
    JustSignedIn(SessionUser),
}

/// Handles `GET /authorize`.
pub async fn authorize(
    State(state): State<AppState>,
    uri: Uri,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Response {
    let return_to = uri
        .path_and_query()
        .map_or_else(|| "/authorize".to_owned(), |path| path.as_str().to_owned());
    respond(
        &state,
        raw.as_deref().unwrap_or_default(),
        Who::Cookie(&headers),
        &return_to,
    )
    .await
    .into_response()
}

/// Completes the authorization request that a passkey sign-in was started for, as the user who has
/// just signed in. `return_to` is the sign-in's checked local path. The result is the redirect the
/// browser should follow: the client's callback with a code or an error, or the server's own consent page.
///
/// `Ok(None)` means the path is not an authorization request, or the request fails a deterministic
/// check before any session is judged (an unknown client, an unregistered redirect URI). The caller
/// then sends the browser to `return_to`. That is loop-free, because the same request fails the same
/// way on a GET, before it reaches the session check.
///
/// `Err` means the server could not complete the request: a local failure after the sign-in, or a transient
/// lookup or store failure. The browser is not sent to `return_to` then: that would send it to `/authorize`
/// again, which checks `max_age` and `prompt=login` anew and can ask for another sign-in.
pub(crate) async fn continue_after_signin(
    state: &AppState,
    return_to: &str,
    user: SessionUser,
) -> Result<Option<String>, ApiError> {
    let (path, query) = return_to.split_once('?').unwrap_or((return_to, ""));
    if path != "/authorize" {
        return Ok(None);
    }
    continuation_of(respond(state, query, Who::JustSignedIn(user), return_to).await)
}

/// How an authorization request was answered. Only an answer given before the session was judged may send the
/// browser back to `/authorize` from a sign-in: it depends on the request alone, so the GET shows the same page.
enum Answer {
    /// Decided by the request alone, before any session is judged: an untrusted request, a malformed parameter, or a
    /// consent request that a non-canonical callback cannot receive.
    Before(Response),
    /// Decided after the session was judged. A continuation never resends the browser to `/authorize` for it, because
    /// the freshness rules there could ask for a sign-in again.
    After(Response),
}

impl Answer {
    fn into_response(self) -> Response {
        match self {
            Self::Before(response) | Self::After(response) => response,
        }
    }
}

/// The sign-in continuation's reading of an answer. A redirect is followed. A `Before` `400` is the same page the
/// browser would get on `/authorize`, so the browser goes back there. Any other local answer is a failure of the
/// sign-in: the browser is never sent back to `/authorize`, which would sign it in again for `max_age=0` or
/// `prompt=login`.
fn continuation_of(answer: Answer) -> Result<Option<String>, ApiError> {
    match answer {
        Answer::Before(response) if response.status() == StatusCode::BAD_REQUEST => Ok(None),
        Answer::Before(response) | Answer::After(response) => {
            if response.status() != StatusCode::FOUND {
                return Err(ApiError::internal(
                    "the authorization request was not answered with a redirect after sign-in",
                ));
            }
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .map(|location| Some(location.to_owned()))
                .ok_or_else(|| ApiError::internal("an authorization redirect has no Location"))
        }
    }
}

/// A request whose client and redirect URI are trusted and whose parameters are checked.
#[derive(Clone, Copy)]
struct Checked<'a> {
    params: &'a Params,
    client: &'a ClientRow,
    redirect_uri: &'a str,
    state: Option<&'a str>,
    requirements: SigninRequirements,
}

/// Checks the request and answers it for `who`. `return_to` is where a sign-in sends the browser afterwards.
async fn respond(state: &AppState, raw: &str, who: Who<'_>, return_to: &str) -> Answer {
    let params = Params::parse(raw);

    // Stage one: the routing parameters. An error here is a page, because it cannot be redirected.
    let (Some(client_id), Some(redirect_uri)) =
        (params.once("client_id"), params.once("redirect_uri"))
    else {
        return Answer::Before(untrusted_request(
            "The request must name exactly one client and exactly one redirect URI.",
        ));
    };
    let client = match state.store.get_client(&state.tenant.id, client_id).await {
        Ok(Some(client)) => client,
        Ok(None) => {
            return Answer::Before(untrusted_request("The client is not known to this server."));
        }
        Err(err) => return Answer::Before(internal_error(err)),
    };
    let registered: Vec<String> = match serde_json::from_str(&client.redirect_uris_json) {
        Ok(uris) => uris,
        Err(err) => return Answer::Before(internal_error(err)),
    };
    if !redirect::matches(&registered, redirect_uri) {
        return Answer::Before(untrusted_request(
            "The redirect URI is not registered for this client.",
        ));
    }
    // A consent request is answered at its redirect URI, and the consent page's policy admits only that URI's canonical
    // origin. A consent request whose callback has none gets a local page, before any error redirect or sign-in. A
    // skip request keeps its existing behaviour.
    if (!client.skip_consent || prompt_values(&params).contains(&"consent"))
        && redirect::canonical_origin(redirect_uri).is_none()
    {
        return Answer::Before(untrusted_request(
            "The redirect URI cannot receive a consent request for this client.",
        ));
    }

    // Stage two: the client and redirect URI are trusted, so every error is a redirect.
    let state_param = params.first("state");
    let fail = |error: &str, description: &str| {
        Answer::Before(error_redirect(
            redirect_uri,
            state_param,
            error,
            description,
        ))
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

    let checked = Checked {
        params: &params,
        client: &client,
        redirect_uri,
        state: state_param,
        requirements,
    };
    Answer::After(judge(state, checked, who, return_to).await)
}

/// The session judgment and the answer for a trusted, checked request. Signing in comes after the request is checked,
/// so a bad request never leads to a sign-in.
async fn judge(state: &AppState, checked: Checked<'_>, who: Who<'_>, return_to: &str) -> Response {
    let Checked {
        params,
        client,
        redirect_uri,
        state: state_param,
        requirements,
    } = checked;
    let from_cookie = matches!(who, Who::Cookie(_));
    let fresh_login = matches!(who, Who::JustSignedIn(_));

    // A cookie session that does not satisfy `max_age`, or `prompt=login`, counts as no session. `prompt=none` never
    // shows a sign-in page, so it answers `login_required` instead.
    let user = match who {
        Who::JustSignedIn(user) => user,
        Who::Cookie(headers) => match current_user(headers, state).await {
            Ok(Some(user))
                if !requirements.force_login
                    && within_max_age(user.auth_time, requirements.max_age, now()) =>
            {
                user
            }
            Ok(_) if requirements.no_interaction => {
                return error_redirect(
                    redirect_uri,
                    state_param,
                    "login_required",
                    "the user must sign in, and prompt=none does not show a sign-in page",
                );
            }
            Ok(_) => return signin_redirect(return_to),
            Err(err) => return server_failure(redirect_uri, state_param, &err),
        },
    };
    let granted = match granted_scope(state, client, &user, params.first("scope")).await {
        Ok(granted) => granted,
        Err(detail) => return server_failure(redirect_uri, state_param, &detail),
    };
    if granted.is_empty() {
        return error_redirect(
            redirect_uri,
            state_param,
            "invalid_scope",
            "none of the requested scopes is allowed for this client",
        );
    }
    // Consent is asked of a client that requires it, and of any client when the request forces it with prompt=consent.
    if !client.skip_consent || requirements.force_consent {
        return consent_request(state, checked, &user, from_cookie, fresh_login, return_to).await;
    }

    let code = random_value();
    let issued_at = now();
    // The code is stored only while the session that asked for it is still live. A reset that ended the
    // session after `user` was read therefore cannot be followed by a code.
    let stored = state
        .store
        .create_auth_code_for_session(
            AuthCodeRow {
                session_public_id: None,
                code_hash: SecretHash::of(&code),
                tenant_id: state.tenant.id.clone(),
                client_id: client.id.clone(),
                user_id: user.user_id.clone(),
                redirect_uri: redirect_uri.to_owned(),
                scope: granted.join(" "),
                nonce: params.first("nonce").map(str::to_owned),
                code_challenge: params.first("code_challenge").map(str::to_owned),
                auth_time: user.auth_time,
                expires_at: issued_at + AUTH_CODE_TTL,
                used_at: None,
            },
            &user.session_hash,
        )
        .await;
    let outcome = Issued {
        code: &code,
        redirect_uri,
        state: state_param,
        return_to,
        from_cookie,
        no_interaction: requirements.no_interaction,
    };
    issued_outcome(stored, &outcome)
}

/// The consent path. The request is stored as a pending request for the session, and the browser is sent to the clean
/// consent path of that request. Nothing from the request travels with it, and no code is issued here.
async fn consent_request(
    state: &AppState,
    checked: Checked<'_>,
    user: &SessionUser,
    from_cookie: bool,
    fresh_login: bool,
    return_to: &str,
) -> Response {
    let Checked {
        params,
        client,
        redirect_uri,
        state: state_param,
        requirements,
    } = checked;
    // `prompt=none` never creates a pending request and never shows a page.
    if requirements.no_interaction {
        return error_redirect(
            redirect_uri,
            state_param,
            "consent_required",
            "this client needs the user's consent, and prompt=none does not show a consent page",
        );
    }
    let request = NewConsentRequest {
        client_id: client.id.clone(),
        redirect_uri: redirect_uri.to_owned(),
        requested_scope: params.first("scope").unwrap_or_default().to_owned(),
        state: state_param.map(str::to_owned),
        nonce: params.first("nonce").map(str::to_owned),
        code_challenge: params.first("code_challenge").map(str::to_owned),
        forced: requirements.force_consent,
        max_age: requirements.max_age,
        fresh_login,
    };
    let stored = state
        .store
        .create_consent_request(&state.tenant.id, &user.user_id, &user.session_hash, request)
        .await;
    consent_answer(&stored, from_cookie, return_to)
}

/// The answer to a consent creation. A pure mapping, so each outcome is tested without a store.
///
/// - A pending request: a clean `302` to its consent path, which carries only the opaque ID.
/// - No live session, from a cookie: a sign-in again. The store checked the client and redirect under its locks.
/// - No live session, from a fresh sign-in: a local page. The redirect URI may be superseded, and a sign-in redirect
///   would send the browser to `/authorize` again. Neither is safe to follow, and neither is a loop.
/// - A registration or grant that changed: a local page.
/// - Any other store failure: a local `500` with a fixed diagnostic. The database detail is not logged or shown, and no
///   callback receives a redirect, because the failure may have happened before the client was revalidated.
fn consent_answer(
    stored: &Result<Option<Uuid>, StoreError>,
    from_cookie: bool,
    return_to: &str,
) -> Response {
    match stored {
        Ok(Some(id)) => found(&format!("/consent/{id}")),
        Ok(None) if from_cookie => signin_redirect(return_to),
        Ok(None) => untrusted_request(SESSION_ENDED),
        Err(StoreError::Conflict(_) | StoreError::NotFound) => {
            untrusted_request(REGISTRATION_CHANGED)
        }
        Err(_) => internal_error(CONSENT_NOT_STORED),
    }
}

/// Where an issue attempt's answer goes: the code, the redirect and its `state`, and what a lost session
/// should do.
struct Issued<'a> {
    code: &'a str,
    redirect_uri: &'a str,
    state: Option<&'a str>,
    return_to: &'a str,
    from_cookie: bool,
    no_interaction: bool,
}

/// The local page for a client whose registration changed while the request was processed.
/// The local page for a sign-in whose session ended before its consent request could be stored.
const SESSION_ENDED: &str = "The sign-in ended before the request could be completed. Start the sign-in again from the application.";
/// The fixed diagnostic for a consent request that could not be stored. The database detail is not shown or logged.
const CONSENT_NOT_STORED: &str = "the consent request could not be stored";
const REGISTRATION_CHANGED: &str = "The application's registration changed while this request was processed. Start the sign-in again from the application.";

/// Turns the store's answer to a code issue into the response. A lost session keeps the sign-in path. A
/// client whose registration changed is a local page, never a redirect, because the URI may be superseded.
/// The store answers `Ok(false)` only for a client that still admits the redirect URI, under the client's
/// lock, so a lost session may answer at that URI.
fn issued_outcome(stored: Result<bool, StoreError>, outcome: &Issued<'_>) -> Response {
    match stored {
        Ok(true) => code_redirect(outcome.redirect_uri, outcome.code, outcome.state),
        // The cookie's session ended while the request was checked, as a reset does. Signing in again is
        // the answer, unless `prompt=none` forbids a sign-in page.
        Ok(false) if outcome.from_cookie && !outcome.no_interaction => {
            signin_redirect(outcome.return_to)
        }
        Ok(false) => error_redirect(
            outcome.redirect_uri,
            outcome.state,
            "login_required",
            "the sign-in ended before the request could be completed; sign in again",
        ),
        // The client's registration changed after the request was checked: the redirect URI, grant, scope
        // or consent setting it was checked against may be superseded, or the client may be gone. The
        // superseded URI is never used, so this is a local page and not a redirect, errors included.
        Err(StoreError::Conflict(_) | StoreError::NotFound) => {
            untrusted_request(REGISTRATION_CHANGED)
        }
        Err(err) => server_failure(outcome.redirect_uri, outcome.state, &err),
    }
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
    /// `prompt=none`: no sign-in page and no consent page may be shown.
    no_interaction: bool,
    /// `prompt=login`: a cookie session does not satisfy the request. Only a sign-in that completes it does.
    force_login: bool,
    /// `prompt=consent`: consent is asked even of a client that skips it.
    force_consent: bool,
}

/// The space-separated values of `prompt`, in order. A value this server does not implement is kept here and has no
/// effect.
fn prompt_values(params: &Params) -> Vec<&str> {
    params
        .first("prompt")
        .unwrap_or_default()
        .split_whitespace()
        .collect()
}

/// Reads `max_age` and `prompt`. `max_age` is a decimal, non-negative integer, and a value too large
/// for 64 bits is clamped to the largest. `prompt=none` cannot be combined with other values. The values
/// `login` and `consent` are honoured; any other value is ignored.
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
    let values = prompt_values(params);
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
        force_login: values.contains(&"login"),
        force_consent: values.contains(&"consent"),
    })
}

/// Whether a session cookie that authenticated at `auth_time` satisfies `max_age` at `at`. A
/// cookie never satisfies `max_age=0`, however fresh: that demands an interactive authentication for
/// this request, which only the sign-in continuation provides. A positive limit is compared with the
/// exact age, in microseconds. There is no grace.
fn within_max_age(auth_time: OffsetDateTime, max_age: Option<u64>, at: OffsetDateTime) -> bool {
    match max_age {
        None => true,
        Some(0) => false,
        Some(max_age) => (at - auth_time).whole_microseconds() <= i128::from(max_age) * 1_000_000,
    }
}

/// The scopes the request may have, in the order requested and without repeats. The rule is the store's
/// `granted_scopes`, which the consent path also uses, so both answer the same grant. `hatid:admin` is kept only for a
/// member of `hatid-admins`, read from the database and not from any token claim. A storage or parsing failure is
/// returned as its detail, for the log.
async fn granted_scope(
    state: &AppState,
    client: &ClientRow,
    user: &SessionUser,
    requested: Option<&str>,
) -> Result<Vec<String>, String> {
    let allowed: Vec<String> =
        serde_json::from_str(&client.scopes_json).map_err(|err| err.to_string())?;
    let requested = requested.unwrap_or_default();
    let is_admin = if requests_admin(requested) {
        state
            .store
            .is_member(&state.tenant.id, ADMINS_GROUP, &user.user_id)
            .await
            .map_err(|err| err.to_string())?
    } else {
        false
    };
    Ok(granted_scopes(&allowed, requested, is_admin))
}

/// Sends the browser to sign in, with the original request, query included, to come back to.
fn signin_redirect(return_to: &str) -> Response {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("return_to", return_to);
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
pub(crate) fn code_redirect(redirect_uri: &str, code: &str, state: Option<&str>) -> Response {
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
pub(crate) fn error_redirect(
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

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    #[test]
    fn a_cookie_is_within_max_age_only_by_its_exact_age() {
        let auth_time = OffsetDateTime::UNIX_EPOCH;
        let at = |seconds: Duration| auth_time + seconds;

        assert!(within_max_age(auth_time, None, at(Duration::days(3))));
        // max_age=0 demands an interactive sign-in, so even a session from this instant fails.
        assert!(!within_max_age(auth_time, Some(0), auth_time));
        assert!(!within_max_age(
            auth_time,
            Some(0),
            at(Duration::microseconds(1))
        ));
        // A positive limit is inclusive at its exact boundary and refuses one microsecond beyond.
        assert!(within_max_age(auth_time, Some(3), at(Duration::seconds(3))));
        assert!(!within_max_age(
            auth_time,
            Some(3),
            at(Duration::seconds(3) + Duration::microseconds(1))
        ));
    }

    fn lost_session(from_cookie: bool, no_interaction: bool) -> Issued<'static> {
        Issued {
            code: "code-value",
            redirect_uri: "https://app.example/callback",
            state: Some("xyz"),
            return_to: "/authorize?client_id=app",
            from_cookie,
            no_interaction,
        }
    }

    fn location(response: &Response) -> Option<String> {
        response
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    }

    #[test]
    fn a_lost_session_under_prompt_none_answers_login_required_at_the_redirect() {
        let response = issued_outcome(Ok(false), &lost_session(false, true));
        assert_eq!(response.status(), StatusCode::FOUND);
        let target = location(&response).expect("an error redirect");
        assert!(
            target.starts_with("https://app.example/callback?"),
            "{target}"
        );
        assert!(target.contains("error=login_required"), "{target}");
        assert!(target.contains("state=xyz"), "{target}");
    }

    #[test]
    fn a_lost_cookie_session_that_may_sign_in_answers_with_the_sign_in_page() {
        let response = issued_outcome(Ok(false), &lost_session(true, false));
        assert_eq!(response.status(), StatusCode::FOUND);
        let target = location(&response).expect("a sign-in redirect");
        assert!(target.starts_with("/signin"), "{target}");
    }

    #[test]
    fn a_client_that_changed_during_the_issue_answers_locally() {
        for stored in [
            Err(StoreError::Conflict(
                crate::store::CLIENT_CHANGED.to_owned(),
            )),
            Err(StoreError::NotFound),
        ] {
            let response = issued_outcome(stored, &lost_session(false, true));
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(location(&response).is_none());
        }
    }

    fn status_and_location(response: &Response) -> (StatusCode, Option<String>) {
        (response.status(), location(response))
    }

    #[test]
    fn a_consent_creation_answers_only_with_a_pending_path_or_a_local_page() {
        let id = Uuid::nil();
        let pending = consent_answer(&Ok(Some(id)), false, "/authorize?x=1");
        assert_eq!(
            status_and_location(&pending),
            (StatusCode::FOUND, Some(format!("/consent/{id}")))
        );

        // A cookie session that ended is signed in again. A fresh sign-in has no such fallback.
        let cookie = consent_answer(&Ok(None), true, "/authorize?x=1");
        assert!(
            location(&cookie).is_some_and(|target| target.starts_with("/signin")),
            "a lost cookie session signs in again"
        );
        let fresh = consent_answer(&Ok(None), false, "/authorize?x=1");
        assert_eq!(
            status_and_location(&fresh),
            (StatusCode::BAD_REQUEST, None),
            "a lost fresh sign-in is local, with no redirect"
        );

        for stored in [
            Err(StoreError::Conflict(
                crate::store::CLIENT_CHANGED.to_owned(),
            )),
            Err(StoreError::NotFound),
        ] {
            assert_eq!(
                status_and_location(&consent_answer(&stored, false, "/authorize")),
                (StatusCode::BAD_REQUEST, None)
            );
        }
        // Any other store failure is a fixed local 500, never a callback redirect.
        assert_eq!(
            status_and_location(&consent_answer(
                &Err(StoreError::Db(sqlx::Error::RowNotFound)),
                false,
                "/authorize"
            )),
            (StatusCode::INTERNAL_SERVER_ERROR, None)
        );
    }

    #[test]
    fn the_continuation_never_resends_a_local_consent_failure_to_authorize() {
        let id = Uuid::nil();
        // A pending request continues to its consent path.
        let pending = consent_answer(&Ok(Some(id)), false, "/authorize");
        assert_eq!(
            continuation_of(Answer::After(pending)).expect("a redirect"),
            Some(format!("/consent/{id}"))
        );
        // Every local failure after the sign-in is an error, not `Ok(None)`, which would send the browser to
        // `/authorize` where `max_age=0` or `prompt=login` asks for a sign-in again.
        for stored in [
            Ok(None),
            Err(StoreError::Conflict(
                crate::store::CLIENT_CHANGED.to_owned(),
            )),
            Err(StoreError::NotFound),
            Err(StoreError::Db(sqlx::Error::RowNotFound)),
        ] {
            let answer = Answer::After(consent_answer(&stored, false, "/authorize"));
            assert!(
                continuation_of(answer).is_err(),
                "a local failure is an error"
            );
        }
        // A request refused before the session was judged keeps the existing loop-free return.
        let untrusted = Answer::Before(untrusted_request("unknown"));
        assert!(matches!(continuation_of(untrusted), Ok(None)));
    }

    #[test]
    fn max_age_values_are_decimal_and_clamped() {
        let params = Params::parse("max_age=18446744073709551616&prompt=none");
        let requirements = signin_requirements(&params).expect("a clamped max_age is valid");
        assert_eq!(requirements.max_age, Some(u64::MAX));
        assert!(requirements.no_interaction);

        for raw in ["max_age=+5", "max_age=5.0", "max_age=0x10"] {
            assert!(signin_requirements(&Params::parse(raw)).is_err(), "{raw}");
        }
    }
}
