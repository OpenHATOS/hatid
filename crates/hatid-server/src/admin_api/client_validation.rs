//! Validation of OAuth client registrations: the fields an administrator sets when a client is added or
//! updated. The checks are the server's policy, so the admin API and the CLI both rely on them and the
//! store never sees an unchecked value from them.
//!
//! What is checked:
//!
//! - **Name**: trimmed, 1 to [`MAX_NAME_CHARS`] characters, no control characters.
//! - **Type**: `public` or `confidential`. The type is fixed at creation: an update that names a different
//!   type is refused, so a registration never changes between a public client, which has no secret, and a
//!   confidential one.
//! - **Redirect URIs**: at least one and at most [`MAX_REDIRECT_URIS`]. Each one is stored as it was written,
//!   and must be a canonical absolute URI, with no fragment, user information or wildcard. `https` is allowed
//!   for any host. Cleartext `http` is allowed only on the loopback spellings `127.0.0.1` and `[::1]`, so a
//!   host alias such as `localhost` is refused. A registration with no port accepts any port in a request
//!   (see [`crate::oidc::redirect`]). Other schemes, such as `javascript:` or a custom app scheme, are refused.
//! - **Grant types**: at least one, from the grants this server implements: `authorization_code`,
//!   `refresh_token`, and the device grant, which a client may register only when it names it. A grant that is
//!   named later (client credentials) is refused until its issue lands. Each name appears once. When the field is
//!   omitted, the defaults are the first two grants only.
//! - **Scopes**: at least one, from the scopes the discovery document advertises, each once. The defaults are
//!   the standard scopes. `hatid:admin` is never a default: it is accepted only when an administrator names it
//!   explicitly, and a user still gets it only while a member of `hatid-admins`.
//! - **Consent**: `skip_consent` is stored as given. A client that does not skip consent shows the user a consent
//!   page on each authorization, and the user's decision is not remembered.
//! - **Secret rotation**: only a confidential client has a secret to rotate.
//!
//! Every check returns the field it failed on, and all failures are collected, so a request is reported in one
//! pass.

use std::collections::HashSet;

use serde_json::json;
use url::Url;

use crate::store::{ClientPatch, ClientRow, valid_service_scopes};

/// The longest display name, in characters.
pub const MAX_NAME_CHARS: usize = 100;
/// The most redirect URIs one client may register.
pub const MAX_REDIRECT_URIS: usize = 10;
/// The longest redirect URI, in bytes.
pub const MAX_REDIRECT_URI_BYTES: usize = 2048;
/// The client types an administrator may register.
pub const CLIENT_TYPES: [&str; 2] = ["public", "confidential"];
/// The grant types this server implements.
pub const SUPPORTED_GRANTS: [&str; 3] = [
    "authorization_code",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:device_code",
];
/// The grant types a new client receives when none are named.
pub const DEFAULT_GRANTS: [&str; 2] = ["authorization_code", "refresh_token"];
/// The scopes a new client receives when none are named. `hatid:admin` is deliberately absent.
pub const DEFAULT_SCOPES: [&str; 5] = ["openid", "profile", "email", "groups", "offline_access"];

/// One refused field, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    /// The request field that failed, such as `redirect_uris`.
    pub field: &'static str,
    /// A message for the administrator. It never contains a secret.
    pub message: String,
}

impl FieldError {
    fn new(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            field,
            message: message.into(),
        }
    }
}

/// A new client as an administrator named it. A list that is `None` takes the default.
#[derive(Debug, Clone, Copy)]
pub struct NewClient<'a> {
    /// The display name.
    pub name: &'a str,
    /// `public` or `confidential`.
    pub client_type: &'a str,
    /// The redirect URIs, exactly as they will be matched.
    pub redirect_uris: &'a [String],
    /// The grant types, or `None` for the defaults.
    pub grant_types: Option<&'a [String]>,
    /// The scopes, or `None` for the defaults.
    pub scopes: Option<&'a [String]>,
    /// Whether the consent screen is skipped.
    pub skip_consent: bool,
    /// The post-logout redirect URIs, or `None` for none. An empty list is allowed.
    pub post_logout_redirect_uris: Option<&'a [String]>,
    /// The ID token algorithm, or `None` for the default, `ES256`.
    pub id_token_signed_response_alg: Option<&'a str>,
}

/// A registration that passed every check, with the lists as the JSON the store keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidClient {
    /// The trimmed display name.
    pub name: String,
    /// `public` or `confidential`.
    pub client_type: String,
    /// The redirect URIs as a JSON array, in the order given and each exactly as written.
    pub redirect_uris_json: String,
    /// The grant types as a JSON array.
    pub grant_types_json: String,
    /// The scopes as a JSON array.
    pub scopes_json: String,
    /// Whether the consent screen is skipped.
    pub skip_consent: bool,
    /// The post-logout redirect URIs as a JSON array. `[]` when none are registered.
    pub post_logout_redirect_uris_json: String,
    /// The ID token algorithm, `ES256` or `RS256`.
    pub id_token_signed_response_alg: String,
}

/// An update. A `None` field is left as it is. Naming the client's current type is allowed; naming another
/// type is refused.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClientUpdate<'a> {
    /// A new display name.
    pub name: Option<&'a str>,
    /// The type the administrator expects the client to have. It must equal the current type.
    pub client_type: Option<&'a str>,
    /// A new list of redirect URIs.
    pub redirect_uris: Option<&'a [String]>,
    /// A new list of grant types.
    pub grant_types: Option<&'a [String]>,
    /// A new list of scopes.
    pub scopes: Option<&'a [String]>,
    /// A new consent setting.
    pub skip_consent: Option<bool>,
    /// A new list of post-logout redirect URIs. An explicit empty list clears it.
    pub post_logout_redirect_uris: Option<&'a [String]>,
    /// A new ID token algorithm, `ES256` or `RS256`. Machine and resource clients refuse any value.
    pub id_token_signed_response_alg: Option<&'a str>,
}

/// Checks a new registration. Every failing field is returned.
///
/// # Errors
///
/// Returns one [`FieldError`] per failing field, in field order.
pub fn validate_new(input: &NewClient<'_>) -> Result<ValidClient, Vec<FieldError>> {
    let mut errors = Vec::new();
    let name = check_name(input.name, &mut errors);
    let client_type = check_type(input.client_type, &mut errors);
    let redirect_uris_json = check_redirects(input.redirect_uris, &mut errors);
    let grant_types_json = match input.grant_types {
        Some(grants) => check_grants(grants, &mut errors),
        None => check_grants(&owned(&DEFAULT_GRANTS), &mut errors),
    };
    let scopes_json = match input.scopes {
        Some(scopes) => check_scopes(scopes, &mut errors),
        None => check_scopes(&owned(&DEFAULT_SCOPES), &mut errors),
    };
    let post_logout_redirect_uris_json = match input.post_logout_redirect_uris {
        Some(uris) => check_post_logout(uris, &mut errors),
        None => Some("[]".to_owned()),
    };
    let id_token_signed_response_alg =
        check_id_token_alg(input.id_token_signed_response_alg, &mut errors);
    match (
        name,
        client_type,
        redirect_uris_json,
        grant_types_json,
        scopes_json,
        post_logout_redirect_uris_json,
        id_token_signed_response_alg,
    ) {
        (
            Some(name),
            Some(client_type),
            Some(redirect_uris_json),
            Some(grant_types_json),
            Some(scopes_json),
            Some(post_logout_redirect_uris_json),
            Some(id_token_signed_response_alg),
        ) if errors.is_empty() => Ok(ValidClient {
            name,
            client_type,
            redirect_uris_json,
            grant_types_json,
            scopes_json,
            skip_consent: input.skip_consent,
            post_logout_redirect_uris_json,
            id_token_signed_response_alg,
        }),
        _ => Err(errors),
    }
}

/// Validate a machine caller or resource registration, preserving human defaults separately.
///
/// # Errors
///
/// Returns the invalid registration fields.
pub fn validate_service_new(
    input: &NewClient<'_>,
    target: Option<&str>,
) -> Result<ValidClient, Vec<FieldError>> {
    let mut errors = Vec::new();
    let name = check_name(input.name, &mut errors);
    // A machine caller or resource never signs an ID token, so it refuses any algorithm named on create,
    // ES256 included. A missing value stores the ES256 default.
    if input.id_token_signed_response_alg.is_some() {
        errors.push(FieldError::new(
            "id_token_signed_response_alg",
            "machine and resource clients do not name an ID token algorithm",
        ));
    }
    if input.client_type != "confidential" {
        errors.push(FieldError::new("client_type", "must be confidential"));
    }
    if !input.redirect_uris.is_empty() {
        errors.push(FieldError::new("redirect_uris", "must be empty"));
    }
    if input
        .post_logout_redirect_uris
        .is_some_and(|v| !v.is_empty())
    {
        errors.push(FieldError::new(
            "post_logout_redirect_uris",
            "must be empty",
        ));
    }
    let grants = input.grant_types.unwrap_or_default();
    let scopes = input.scopes.unwrap_or_default();
    if let Some(id) = target {
        if uuid::Uuid::parse_str(id)
            .ok()
            .is_none_or(|u| u.to_string() != id)
        {
            errors.push(FieldError::new(
                "target_client_id",
                "must be a canonical UUID",
            ));
        }
        if grants.len() != 1 || grants[0] != "client_credentials" {
            errors.push(FieldError::new(
                "grant_types",
                "must contain only client_credentials",
            ));
        }
        if !valid_service_scopes(scopes) {
            errors.push(FieldError::new("scopes", "invalid service scopes"));
        }
    } else {
        if input.grant_types.is_none() || !grants.is_empty() {
            errors.push(FieldError::new("grant_types", "must be explicitly empty"));
        }
        if input.scopes.is_none() || !scopes.is_empty() {
            errors.push(FieldError::new("scopes", "must be explicitly empty"));
        }
    }
    let Some(name) = name else {
        return Err(errors);
    };
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(ValidClient {
        name,
        client_type: "confidential".into(),
        redirect_uris_json: "[]".into(),
        grant_types_json: json!(grants).to_string(),
        scopes_json: json!(scopes).to_string(),
        skip_consent: false,
        post_logout_redirect_uris_json: "[]".into(),
        id_token_signed_response_alg: "ES256".into(),
    })
}

/// Validate an update to an existing machine or resource registration.
///
/// # Errors
///
/// Returns the invalid update fields.
pub fn validate_service_update(
    row: &ClientRow,
    update: &ClientUpdate<'_>,
) -> Result<ClientPatch, Vec<FieldError>> {
    let mut errors = Vec::new();
    if update.client_type.is_some_and(|v| v != row.client_type) {
        errors.push(FieldError::new("client_type", "cannot change"));
    }
    if update.redirect_uris.is_some() {
        errors.push(FieldError::new("redirect_uris", "cannot change"));
    }
    if update.grant_types.is_some() {
        errors.push(FieldError::new("grant_types", "cannot change"));
    }
    if update.skip_consent.is_some() {
        errors.push(FieldError::new("skip_consent", "cannot change"));
    }
    if update.post_logout_redirect_uris.is_some() {
        errors.push(FieldError::new(
            "post_logout_redirect_uris",
            "cannot change",
        ));
    }
    if update.id_token_signed_response_alg.is_some() {
        errors.push(FieldError::new(
            "id_token_signed_response_alg",
            "machine and resource clients keep ES256",
        ));
    }
    if update.name.is_none() && update.scopes.is_none() {
        errors.push(FieldError::new("update", "no allowed field to change"));
    }
    let name = update.name.and_then(|v| check_name(v, &mut errors));
    let scopes_json = update.scopes.and_then(|v| {
        if row.target_client_id.is_none() || !valid_service_scopes(v) {
            errors.push(FieldError::new(
                "scopes",
                "cannot change or invalid service scopes",
            ));
            None
        } else {
            Some(json!(v).to_string())
        }
    });
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(ClientPatch {
        id_token_signed_response_alg: None,
        name,
        scopes_json,
        redirect_uris_json: None,
        grant_types_json: None,
        skip_consent: None,
        post_logout_redirect_uris_json: None,
    })
}

/// Checks a requested ID token algorithm. `None` is the default, ES256. Only ES256 and RS256 are accepted.
fn check_id_token_alg(requested: Option<&str>, errors: &mut Vec<FieldError>) -> Option<String> {
    match requested {
        None => Some("ES256".to_owned()),
        Some(alg) if alg == "ES256" || alg == "RS256" => Some(alg.to_owned()),
        Some(_) => {
            errors.push(FieldError::new(
                "id_token_signed_response_alg",
                "must be ES256 or RS256",
            ));
            None
        }
    }
}

/// Checks an update against the client's current type. The update must name at least one field, and a
/// type other than `current_type` is refused.
///
/// # Errors
///
/// Returns one [`FieldError`] per failing field, in field order.
pub fn validate_update(
    current_type: &str,
    update: &ClientUpdate<'_>,
) -> Result<ClientPatch, Vec<FieldError>> {
    let mut errors = Vec::new();
    let changes_something = update.name.is_some()
        || update.redirect_uris.is_some()
        || update.grant_types.is_some()
        || update.scopes.is_some()
        || update.skip_consent.is_some()
        || update.post_logout_redirect_uris.is_some()
        || update.id_token_signed_response_alg.is_some();
    if !changes_something {
        errors.push(FieldError::new(
            "update",
            "the update names no field to change",
        ));
    }
    if update
        .client_type
        .is_some_and(|requested| requested != current_type)
    {
        errors.push(FieldError::new(
            "client_type",
            "the client type cannot change; register a new application for another type",
        ));
    }
    let name = update.name.and_then(|raw| check_name(raw, &mut errors));
    let redirect_uris_json = update
        .redirect_uris
        .and_then(|uris| check_redirects(uris, &mut errors));
    let grant_types_json = update
        .grant_types
        .and_then(|grants| check_grants(grants, &mut errors));
    let scopes_json = update
        .scopes
        .and_then(|scopes| check_scopes(scopes, &mut errors));
    let post_logout_redirect_uris_json = update
        .post_logout_redirect_uris
        .and_then(|uris| check_post_logout(uris, &mut errors));
    let id_token_signed_response_alg = update
        .id_token_signed_response_alg
        .and_then(|alg| check_id_token_alg(Some(alg), &mut errors));
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(ClientPatch {
        id_token_signed_response_alg,
        name,
        redirect_uris_json,
        grant_types_json,
        scopes_json,
        skip_consent: update.skip_consent,
        post_logout_redirect_uris_json,
    })
}

/// Refuses a secret rotation for anything but a confidential client.
///
/// # Errors
///
/// Returns the `client_secret` field error for a public client.
pub fn validate_rotation(client_type: &str) -> Result<(), FieldError> {
    if client_type == "confidential" {
        Ok(())
    } else {
        Err(FieldError::new(
            "client_secret",
            "only a confidential client has a secret to rotate",
        ))
    }
}

/// Checks one redirect URI as it will be stored.
///
/// # Errors
///
/// Returns why the URI is refused.
pub fn validate_redirect_uri(uri: &str) -> Result<(), String> {
    if uri.is_empty() {
        return Err("is empty".to_owned());
    }
    if uri.len() > MAX_REDIRECT_URI_BYTES {
        return Err(format!("is longer than {MAX_REDIRECT_URI_BYTES} bytes"));
    }
    if uri.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("contains whitespace or a control character".to_owned());
    }
    if uri.contains('*') {
        return Err("wildcards are not allowed".to_owned());
    }
    if uri.contains('#') {
        return Err("fragments are not allowed".to_owned());
    }
    let parsed = Url::parse(uri).map_err(|_| "is not an absolute URI".to_owned())?;
    // The stored text is matched exactly, so it must already be the form the parser produces. A host
    // alias, a default port or a dot segment would otherwise be stored as one thing and matched as another.
    if parsed.as_str() != uri {
        return Err(
            "must be written as the URI parser writes it: lowercase scheme and host, no default port, no dot segments, and an explicit path, such as https://app.example/ for the root"
                .to_owned(),
        );
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("user information is not allowed".to_owned());
    }
    if parsed.port() == Some(0) {
        return Err("port 0 is not allowed".to_owned());
    }
    if parsed.host().is_none() {
        return Err("needs a host".to_owned());
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => match parsed.host_str() {
            Some("127.0.0.1" | "[::1]") => Ok(()),
            _ => Err("cleartext http is allowed only on 127.0.0.1 or [::1]".to_owned()),
        },
        _ => Err("only https, or http on 127.0.0.1 or [::1], is allowed".to_owned()),
    }
}

/// The name, trimmed, or `None` after a `name` error.
fn check_name(raw: &str, errors: &mut Vec<FieldError>) -> Option<String> {
    let name = raw.trim();
    let problem = if name.is_empty() {
        "the name is required"
    } else if name.chars().count() > MAX_NAME_CHARS {
        "the name is longer than 100 characters"
    } else if name.chars().any(char::is_control) {
        "the name contains a control character"
    } else {
        return Some(name.to_owned());
    };
    errors.push(FieldError::new("name", problem));
    None
}

/// The client type, or `None` after a `client_type` error.
fn check_type(raw: &str, errors: &mut Vec<FieldError>) -> Option<String> {
    if CLIENT_TYPES.contains(&raw) {
        Some(raw.to_owned())
    } else {
        errors.push(FieldError::new(
            "client_type",
            "the client type must be public or confidential",
        ));
        None
    }
}

/// The redirect URI list as JSON, or `None` after a `redirect_uris` error. Every problem in the list is
/// reported under the one field.
fn check_redirects(uris: &[String], errors: &mut Vec<FieldError>) -> Option<String> {
    let mut problems = Vec::new();
    if uris.is_empty() {
        problems.push("at least one redirect URI is required".to_owned());
    }
    if uris.len() > MAX_REDIRECT_URIS {
        // The count is the problem: an oversized list is refused without checking each entry.
        problems.push(format!(
            "at most {MAX_REDIRECT_URIS} redirect URIs are allowed"
        ));
        return list_or_problems("redirect_uris", json!(uris).to_string(), &problems, errors);
    }
    let mut seen = HashSet::new();
    for (index, uri) in uris.iter().enumerate() {
        if let Err(why) = validate_redirect_uri(uri) {
            problems.push(format!("redirect URI {} {why}", index + 1));
        }
        if !seen.insert(uri.as_str()) {
            problems.push(format!(
                "redirect URI {} is listed more than once",
                index + 1
            ));
        }
    }
    list_or_problems("redirect_uris", json!(uris).to_string(), &problems, errors)
}

/// The post-logout redirect list as JSON, or `None` after a `post_logout_redirect_uris` error. An empty list is
/// allowed: it means none are registered. Each URI is checked by the same rules as a sign-in redirect and is kept
/// exactly as written. Matching is exact, so no loopback port wildcard applies to these.
fn check_post_logout(uris: &[String], errors: &mut Vec<FieldError>) -> Option<String> {
    let mut problems = Vec::new();
    if uris.len() > MAX_REDIRECT_URIS {
        problems.push(format!(
            "at most {MAX_REDIRECT_URIS} post-logout redirect URIs are allowed"
        ));
        return list_or_problems(
            "post_logout_redirect_uris",
            json!(uris).to_string(),
            &problems,
            errors,
        );
    }
    let mut seen = HashSet::new();
    for (index, uri) in uris.iter().enumerate() {
        if let Err(why) = validate_redirect_uri(uri) {
            problems.push(format!("post-logout redirect URI {} {why}", index + 1));
        }
        if !seen.insert(uri.as_str()) {
            problems.push(format!(
                "post-logout redirect URI {} is listed more than once",
                index + 1
            ));
        }
    }
    list_or_problems(
        "post_logout_redirect_uris",
        json!(uris).to_string(),
        &problems,
        errors,
    )
}

/// The grant type list as JSON, or `None` after a `grant_types` error.
fn check_grants(grants: &[String], errors: &mut Vec<FieldError>) -> Option<String> {
    let mut problems = Vec::new();
    if grants.is_empty() {
        problems.push("at least one grant type is required".to_owned());
    }
    let mut seen = HashSet::new();
    for grant in grants {
        if grant.is_empty() {
            problems.push("a grant type is empty".to_owned());
        } else if !SUPPORTED_GRANTS.contains(&grant.as_str()) {
            problems.push(format!(
                "{grant} is not supported; this server supports {}",
                SUPPORTED_GRANTS.join(" and ")
            ));
        }
        if !seen.insert(grant.as_str()) {
            problems.push(format!("{grant} is listed more than once"));
        }
    }
    list_or_problems("grant_types", json!(grants).to_string(), &problems, errors)
}

/// The scope list as JSON, or `None` after a `scopes` error. Only scopes the discovery document advertises
/// are accepted.
fn check_scopes(scopes: &[String], errors: &mut Vec<FieldError>) -> Option<String> {
    let mut problems = Vec::new();
    if scopes.is_empty() {
        problems.push("at least one scope is required".to_owned());
    }
    let mut seen = HashSet::new();
    for scope in scopes {
        if scope.is_empty() || scope.chars().any(char::is_whitespace) {
            problems.push("a scope is a single non-empty word".to_owned());
        } else if !crate::oidc::SCOPES_SUPPORTED.contains(&scope.as_str()) {
            problems.push(format!("{scope} is not a scope this server offers"));
        }
        if !seen.insert(scope.as_str()) {
            problems.push(format!("{scope} is listed more than once"));
        }
    }
    list_or_problems("scopes", json!(scopes).to_string(), &problems, errors)
}

/// Returns the JSON list when no problem was found. Otherwise it records one error for `field`, with every
/// problem in it, and returns `None`.
fn list_or_problems(
    field: &'static str,
    json: String,
    problems: &[String],
    errors: &mut Vec<FieldError>,
) -> Option<String> {
    if problems.is_empty() {
        Some(json)
    } else {
        errors.push(FieldError::new(field, problems.join("; ")));
        None
    }
}

/// The owned form of a list of string constants.
fn owned(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uris(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn strings(values: &[&str]) -> Vec<String> {
        uris(values)
    }

    fn new_app(redirects: &[String]) -> NewClient<'_> {
        NewClient {
            id_token_signed_response_alg: None,
            name: "Grafana",
            client_type: "confidential",
            redirect_uris: redirects,
            grant_types: None,
            scopes: None,
            skip_consent: false,
            post_logout_redirect_uris: None,
        }
    }

    fn fields(errors: &[FieldError]) -> Vec<&'static str> {
        errors.iter().map(|error| error.field).collect()
    }

    #[test]
    fn https_and_explicit_loopback_redirects_are_accepted() {
        for uri in [
            "https://app.example/callback",
            "https://app.example/a/b?x=1",
            "https://127.0.0.1:8443/cb",
            "http://127.0.0.1/callback",
            "http://127.0.0.1:53817/callback",
            "http://[::1]/callback",
            "http://[::1]:9000/cb",
        ] {
            assert!(validate_redirect_uri(uri).is_ok(), "{uri} is allowed");
        }
    }

    #[test]
    fn loopback_aliases_and_numeric_variants_are_refused() {
        for uri in [
            "http://localhost/callback",
            "http://127.1/callback",
            "http://127.0.1/callback",
            "http://0x7f.0.0.1/callback",
            "http://2130706433/callback",
            "http://[0::1]/callback",
            "http://0.0.0.0/callback",
            "http://127.0.0.1.nip.io/callback",
            "http://app.example/callback",
        ] {
            assert!(
                validate_redirect_uri(uri).is_err(),
                "{uri} is refused: cleartext is only for 127.0.0.1 or [::1]"
            );
        }
    }

    #[test]
    fn fragments_user_information_and_wildcards_are_refused() {
        for uri in [
            "https://app.example/cb#frag",
            "https://user@app.example/cb",
            "https://user:pass@app.example/cb",
            "https://*.app.example/cb",
            "https://app.example/*",
            "http://127.0.0.1/cb#frag",
        ] {
            assert!(validate_redirect_uri(uri).is_err(), "{uri} is refused");
        }
    }

    #[test]
    fn unsafe_and_custom_schemes_are_refused() {
        for uri in [
            "javascript:alert(1)",
            "data:text/html,hi",
            "file:///etc/passwd",
            "ftp://files.example/cb",
            "com.example.app:/callback",
        ] {
            assert!(validate_redirect_uri(uri).is_err(), "{uri} is refused");
        }
    }

    #[test]
    fn redirects_must_be_written_in_the_parser_canonical_form() {
        // The URI is stored as written, so text the parser would rewrite is refused rather than changed.
        for uri in [
            "HTTPS://app.example/cb",
            "https://App.example/cb",
            "https://app.example:443/cb",
            "https://app.example",
            "http://127.0.0.1:80/cb",
            "https://app.example/a/../cb",
        ] {
            assert!(validate_redirect_uri(uri).is_err(), "{uri} is refused");
        }
    }

    #[test]
    fn a_redirect_has_no_zero_port_whitespace_or_excess_length() {
        assert!(validate_redirect_uri("https://app.example:0/cb").is_err());
        assert!(validate_redirect_uri("").is_err());
        assert!(validate_redirect_uri(" https://app.example/cb").is_err());
        assert!(validate_redirect_uri("https://app.example/c b").is_err());
        assert!(validate_redirect_uri("https://app.example/cb\n").is_err());
        let long = format!("https://app.example/{}", "a".repeat(MAX_REDIRECT_URI_BYTES));
        assert!(validate_redirect_uri(&long).is_err());
    }

    #[test]
    fn a_valid_registration_stores_the_redirects_exactly_as_written() {
        let redirects = uris(&["https://app.example/cb", "http://127.0.0.1/callback"]);
        let valid = validate_new(&new_app(&redirects)).expect("a valid registration");
        assert_eq!(
            valid.redirect_uris_json,
            json!(["https://app.example/cb", "http://127.0.0.1/callback"]).to_string()
        );
        assert_eq!(valid.client_type, "confidential");
        assert_eq!(valid.name, "Grafana");
    }

    #[test]
    fn name_is_trimmed_and_bounded_in_characters() {
        let redirects = uris(&["https://app.example/cb"]);
        let mut input = new_app(&redirects);
        input.name = "  Grafana  ";
        assert_eq!(validate_new(&input).expect("valid").name, "Grafana");

        input.name = "   ";
        let errors = validate_new(&input).expect_err("a blank name is refused");
        assert_eq!(fields(&errors), ["name"]);

        let exactly = "é".repeat(MAX_NAME_CHARS);
        input.name = &exactly;
        assert!(validate_new(&input).is_ok(), "100 characters, not bytes");

        let too_long = "é".repeat(MAX_NAME_CHARS + 1);
        input.name = &too_long;
        assert_eq!(
            fields(&validate_new(&input).expect_err("too long")),
            ["name"]
        );

        input.name = "Graf\tana";
        assert_eq!(
            fields(&validate_new(&input).expect_err("control")),
            ["name"]
        );
    }

    #[test]
    fn omitted_lists_take_the_defaults_and_no_default_is_admin() {
        let redirects = uris(&["https://app.example/cb"]);
        let valid = validate_new(&new_app(&redirects)).expect("valid");
        assert_eq!(
            valid.grant_types_json,
            json!(["authorization_code", "refresh_token"]).to_string()
        );
        assert_eq!(
            valid.scopes_json,
            json!(["openid", "profile", "email", "groups", "offline_access"]).to_string()
        );
        assert!(
            !valid.scopes_json.contains("hatid:admin"),
            "a new client never gets the admin scope by default"
        );
        assert!(!DEFAULT_SCOPES.contains(&hatid::ADMIN_SCOPE));
    }

    #[test]
    fn an_explicitly_named_admin_scope_is_accepted() {
        let redirects = uris(&["https://app.example/cb"]);
        let scopes = strings(&["openid", "hatid:admin"]);
        let input = NewClient {
            id_token_signed_response_alg: None,
            scopes: Some(&scopes),
            ..new_app(&redirects)
        };
        let valid = validate_new(&input).expect("an admin selects the scope explicitly");
        assert_eq!(
            valid.scopes_json,
            json!(["openid", "hatid:admin"]).to_string()
        );
    }

    #[test]
    fn the_device_grant_is_accepted_only_when_named() {
        let redirects = uris(&["https://app.example/cb"]);
        let grants = strings(&[
            "authorization_code",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
        ]);
        let input = NewClient {
            id_token_signed_response_alg: None,
            grant_types: Some(&grants),
            ..new_app(&redirects)
        };
        let valid = validate_new(&input).expect("an admin may register the device grant");
        assert!(
            valid
                .grant_types_json
                .contains("urn:ietf:params:oauth:grant-type:device_code"),
            "the named device grant is stored"
        );
        let defaults = validate_new(&NewClient {
            id_token_signed_response_alg: None,
            grant_types: None,
            ..new_app(&redirects)
        })
        .expect("the defaults are valid");
        assert!(
            !defaults
                .grant_types_json
                .contains("urn:ietf:params:oauth:grant-type:device_code"),
            "registration defaults are unchanged: the device grant is never a default"
        );
    }

    #[test]
    fn grants_must_be_implemented_non_empty_and_unique() {
        let redirects = uris(&["https://app.example/cb"]);
        for bad in [
            vec![],
            strings(&["client_credentials"]),
            strings(&["urn:ietf:params:oauth:grant-type:saml2-bearer"]),
            strings(&["implicit"]),
            strings(&["authorization_code", "authorization_code"]),
            strings(&[""]),
        ] {
            let grants = bad.clone();
            let input = NewClient {
                id_token_signed_response_alg: None,
                grant_types: Some(&grants),
                ..new_app(&redirects)
            };
            let errors = validate_new(&input).expect_err("refused");
            assert_eq!(fields(&errors), ["grant_types"], "{bad:?}");
        }
    }

    #[test]
    fn scopes_must_be_advertised_non_empty_unique_and_single_tokens() {
        let redirects = uris(&["https://app.example/cb"]);
        for bad in [
            vec![],
            strings(&["admin"]),
            strings(&["openid", "openid"]),
            strings(&["openid profile"]),
            strings(&[""]),
        ] {
            let scopes = bad.clone();
            let input = NewClient {
                id_token_signed_response_alg: None,
                scopes: Some(&scopes),
                ..new_app(&redirects)
            };
            let errors = validate_new(&input).expect_err("refused");
            assert_eq!(fields(&errors), ["scopes"], "{bad:?}");
        }
    }

    #[test]
    fn redirect_list_must_be_non_empty_and_bounded() {
        let empty: Vec<String> = Vec::new();
        assert_eq!(
            fields(&validate_new(&new_app(&empty)).expect_err("empty")),
            ["redirect_uris"]
        );
        let many: Vec<String> = (0..=MAX_REDIRECT_URIS)
            .map(|n| format!("https://app.example/{n}"))
            .collect();
        assert_eq!(
            fields(&validate_new(&new_app(&many)).expect_err("too many")),
            ["redirect_uris"]
        );
        let duplicated = uris(&["https://app.example/cb", "https://app.example/cb"]);
        assert_eq!(
            fields(&validate_new(&new_app(&duplicated)).expect_err("duplicate")),
            ["redirect_uris"]
        );
    }

    #[test]
    fn type_must_be_public_or_confidential() {
        let redirects = uris(&["https://app.example/cb"]);
        for bad in ["Public", "", "secret", "bearer"] {
            let input = NewClient {
                id_token_signed_response_alg: None,
                client_type: bad,
                ..new_app(&redirects)
            };
            assert_eq!(
                fields(&validate_new(&input).expect_err("refused")),
                ["client_type"],
                "{bad}"
            );
        }
    }

    #[test]
    fn every_failing_field_is_reported_in_one_pass() {
        let empty: Vec<String> = Vec::new();
        let input = NewClient {
            id_token_signed_response_alg: None,
            name: "",
            client_type: "weird",
            redirect_uris: &empty,
            grant_types: None,
            scopes: None,
            post_logout_redirect_uris: None,
            skip_consent: false,
        };
        assert_eq!(
            fields(&validate_new(&input).expect_err("refused")),
            ["name", "client_type", "redirect_uris"]
        );
    }

    #[test]
    fn an_oversized_redirect_list_is_refused_once_without_scanning_it() {
        // 40,000 well-formed, distinct entries: the count alone is the reported problem.
        let many: Vec<String> = (0..40_000)
            .map(|i| format!("https://a.test/{i:08}"))
            .collect();
        let errors = validate_new(&new_app(&many)).expect_err("refused");
        assert_eq!(fields(&errors), ["redirect_uris"]);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.contains("at most 10"));
    }

    #[test]
    fn duplicate_redirects_are_still_reported_by_position() {
        let dup = uris(&["https://a.test/x", "https://a.test/y", "https://a.test/x"]);
        let errors = validate_new(&new_app(&dup)).expect_err("refused");
        assert_eq!(fields(&errors), ["redirect_uris"]);
        assert!(
            errors[0]
                .message
                .contains("redirect URI 3 is listed more than once")
        );
    }

    #[test]
    fn skip_consent_is_stored_as_given() {
        let redirects = uris(&["https://app.example/cb"]);
        for skip in [true, false] {
            let input = NewClient {
                id_token_signed_response_alg: None,
                skip_consent: skip,
                ..new_app(&redirects)
            };
            assert_eq!(validate_new(&input).expect("valid").skip_consent, skip);
        }
    }

    #[test]
    fn update_keeps_the_type_fixed() {
        let same = validate_update(
            "confidential",
            &ClientUpdate {
                id_token_signed_response_alg: None,
                client_type: Some("confidential"),
                ..ClientUpdate::default()
            },
        );
        assert!(same.is_err(), "an update must name a field to change");

        let changed = validate_update(
            "confidential",
            &ClientUpdate {
                id_token_signed_response_alg: None,
                client_type: Some("public"),
                name: Some("Renamed"),
                ..ClientUpdate::default()
            },
        );
        assert_eq!(
            fields(&changed.expect_err("type change refused")),
            ["client_type"]
        );

        let kept = validate_update(
            "public",
            &ClientUpdate {
                id_token_signed_response_alg: None,
                client_type: Some("public"),
                name: Some("Renamed"),
                ..ClientUpdate::default()
            },
        )
        .expect("naming the current type is allowed");
        assert_eq!(kept.name.as_deref(), Some("Renamed"));
    }

    #[test]
    fn update_patch_carries_only_the_fields_it_names() {
        let scopes = strings(&["openid"]);
        let patch = validate_update(
            "public",
            &ClientUpdate {
                id_token_signed_response_alg: None,
                scopes: Some(&scopes),
                skip_consent: Some(false),
                ..ClientUpdate::default()
            },
        )
        .expect("valid");
        assert_eq!(patch.scopes_json.as_deref(), Some(r#"["openid"]"#));
        assert_eq!(patch.skip_consent, Some(false));
        assert!(patch.name.is_none());
        assert!(patch.redirect_uris_json.is_none());
        assert!(patch.grant_types_json.is_none());
    }

    #[test]
    fn update_applies_the_same_field_rules() {
        let bad_redirects = uris(&["http://localhost/cb"]);
        let errors = validate_update(
            "public",
            &ClientUpdate {
                id_token_signed_response_alg: None,
                redirect_uris: Some(&bad_redirects),
                grant_types: Some(&[]),
                ..ClientUpdate::default()
            },
        )
        .expect_err("refused");
        assert_eq!(fields(&errors), ["redirect_uris", "grant_types"]);
    }

    #[test]
    fn post_logout_redirects_are_stored_exactly_as_written_in_the_given_order() {
        let redirects = uris(&["https://app.example/cb"]);
        let post = uris(&[
            "https://app.example/bye",
            "http://127.0.0.1:53817/bye",
            "http://[::1]/bye",
        ]);
        let valid = validate_new(&NewClient {
            id_token_signed_response_alg: None,
            post_logout_redirect_uris: Some(&post),
            ..new_app(&redirects)
        })
        .expect("valid registration with post-logout redirects");
        assert_eq!(
            valid.post_logout_redirect_uris_json,
            json!([
                "https://app.example/bye",
                "http://127.0.0.1:53817/bye",
                "http://[::1]/bye"
            ])
            .to_string()
        );
        assert_eq!(
            valid.redirect_uris_json,
            json!(["https://app.example/cb"]).to_string(),
            "the authorization redirects are unchanged"
        );
    }

    #[test]
    fn post_logout_redirects_default_to_empty_and_an_empty_list_is_allowed() {
        let redirects = uris(&["https://app.example/cb"]);
        let omitted =
            validate_new(&new_app(&redirects)).expect("valid without post-logout redirects");
        assert_eq!(omitted.post_logout_redirect_uris_json, "[]");

        let empty: Vec<String> = Vec::new();
        let explicit = validate_new(&NewClient {
            id_token_signed_response_alg: None,
            post_logout_redirect_uris: Some(&empty),
            ..new_app(&redirects)
        })
        .expect("an empty post-logout list is a valid choice");
        assert_eq!(explicit.post_logout_redirect_uris_json, "[]");
    }

    #[test]
    fn post_logout_redirects_follow_the_redirect_rules_and_name_their_field() {
        let redirects = uris(&["https://app.example/cb"]);
        for bad in [
            "http://localhost/bye",
            "https://app.example/bye#fragment",
            "https://*.example/bye",
            "https://user@app.example/bye",
            "https://app.example:0/bye",
            "myapp://bye",
            "https://app.example/bye/../x",
            " https://app.example/bye",
        ] {
            let post = uris(&[bad]);
            let errors = validate_new(&NewClient {
                id_token_signed_response_alg: None,
                post_logout_redirect_uris: Some(&post),
                ..new_app(&redirects)
            })
            .expect_err("a bad post-logout redirect is refused");
            assert_eq!(
                fields(&errors),
                ["post_logout_redirect_uris"],
                "{bad} is refused under its own field"
            );
        }
    }

    #[test]
    fn post_logout_redirects_refuse_duplicates_and_oversized_lists() {
        let redirects = uris(&["https://app.example/cb"]);
        let duplicate = uris(&["https://app.example/bye", "https://app.example/bye"]);
        let errors = validate_new(&NewClient {
            id_token_signed_response_alg: None,
            post_logout_redirect_uris: Some(&duplicate),
            ..new_app(&redirects)
        })
        .expect_err("a duplicate is refused");
        assert_eq!(fields(&errors), ["post_logout_redirect_uris"]);
        assert!(
            errors[0]
                .message
                .contains("redirect URI 2 is listed more than once")
        );

        let too_many: Vec<String> = (0..=MAX_REDIRECT_URIS)
            .map(|index| format!("https://app.example/bye{index}"))
            .collect();
        let errors = validate_new(&NewClient {
            id_token_signed_response_alg: None,
            post_logout_redirect_uris: Some(&too_many),
            ..new_app(&redirects)
        })
        .expect_err("one more than the limit is refused");
        assert_eq!(fields(&errors), ["post_logout_redirect_uris"]);
    }

    #[test]
    fn update_keeps_post_logout_redirects_when_omitted_and_clears_them_when_empty() {
        let kept = validate_update(
            "public",
            &ClientUpdate {
                id_token_signed_response_alg: None,
                name: Some("Renamed"),
                ..ClientUpdate::default()
            },
        )
        .expect("valid");
        assert!(
            kept.post_logout_redirect_uris_json.is_none(),
            "omitted keeps the list"
        );

        let empty: Vec<String> = Vec::new();
        let cleared = validate_update(
            "public",
            &ClientUpdate {
                id_token_signed_response_alg: None,
                post_logout_redirect_uris: Some(&empty),
                ..ClientUpdate::default()
            },
        )
        .expect("an empty list is an update that changes something");
        assert_eq!(
            cleared.post_logout_redirect_uris_json.as_deref(),
            Some("[]"),
            "an explicit empty list clears the stored list"
        );
        assert!(cleared.redirect_uris_json.is_none());
    }

    #[test]
    fn update_checks_post_logout_redirects_under_their_own_field() {
        let bad = uris(&["http://example.test/bye"]);
        let errors = validate_update(
            "public",
            &ClientUpdate {
                id_token_signed_response_alg: None,
                post_logout_redirect_uris: Some(&bad),
                ..ClientUpdate::default()
            },
        )
        .expect_err("a non-loopback cleartext post-logout redirect is refused");
        assert_eq!(fields(&errors), ["post_logout_redirect_uris"]);
    }

    #[test]
    fn rotation_is_for_confidential_clients_only() {
        assert!(validate_rotation("confidential").is_ok());
        let error = validate_rotation("public").expect_err("a public client has no secret");
        assert_eq!(error.field, "client_secret");
    }
}

#[cfg(test)]
mod id_token_alg_tests {
    use super::{NewClient, validate_new, validate_service_new};

    const MACHINE_TARGET: &str = "8f3c2a1e-6b4d-4e2a-9c1f-0d5e7a9b2c3d";

    /// A resource registration: confidential, with no redirects, grants or scopes.
    fn resource(alg: Option<&str>) -> NewClient<'_> {
        NewClient {
            name: "Resource target",
            client_type: "confidential",
            redirect_uris: &[],
            grant_types: Some(&[]),
            scopes: Some(&[]),
            skip_consent: false,
            post_logout_redirect_uris: None,
            id_token_signed_response_alg: alg,
        }
    }

    /// A machine caller with the given grant and scope lists, which the caller owns.
    fn machine<'a>(
        alg: Option<&'a str>,
        grants: &'a [String],
        scopes: &'a [String],
    ) -> NewClient<'a> {
        NewClient {
            name: "Service caller",
            client_type: "confidential",
            redirect_uris: &[],
            grant_types: Some(grants),
            scopes: Some(scopes),
            skip_consent: false,
            post_logout_redirect_uris: None,
            id_token_signed_response_alg: alg,
        }
    }

    /// A human relying party with the default grant and scope lists.
    fn human<'a>(alg: Option<&'a str>, redirects: &'a [String]) -> NewClient<'a> {
        NewClient {
            name: "Human relying party",
            client_type: "public",
            redirect_uris: redirects,
            grant_types: None,
            scopes: None,
            skip_consent: false,
            post_logout_redirect_uris: None,
            id_token_signed_response_alg: alg,
        }
    }

    /// A machine caller or resource refuses any algorithm named on create, ES256 included.
    #[test]
    fn a_resource_refuses_any_named_algorithm_including_es256() {
        for alg in ["ES256", "RS256"] {
            let errors = validate_service_new(&resource(Some(alg)), None)
                .err()
                .unwrap_or_default();
            assert!(
                errors
                    .iter()
                    .any(|e| e.field == "id_token_signed_response_alg"),
                "a resource refuses an explicit algorithm on create"
            );
        }
    }

    /// A machine caller refuses any algorithm named on create, ES256 included.
    #[test]
    fn a_machine_caller_refuses_any_named_algorithm_including_es256() {
        let grants = vec!["client_credentials".to_owned()];
        let scopes = vec!["api:read".to_owned()];
        for alg in ["ES256", "RS256"] {
            let errors =
                validate_service_new(&machine(Some(alg), &grants, &scopes), Some(MACHINE_TARGET))
                    .err()
                    .unwrap_or_default();
            assert!(
                errors
                    .iter()
                    .any(|e| e.field == "id_token_signed_response_alg"),
                "a machine caller refuses an explicit algorithm on create"
            );
        }
    }

    /// A missing value on a machine caller or resource stores the ES256 default.
    #[test]
    fn a_missing_value_on_a_machine_or_resource_stores_es256() {
        let grants = vec!["client_credentials".to_owned()];
        let scopes = vec!["api:read".to_owned()];
        let resource = validate_service_new(&resource(None), None)
            .expect("a resource without an algorithm is valid");
        assert_eq!(resource.id_token_signed_response_alg, "ES256");
        let caller = validate_service_new(&machine(None, &grants, &scopes), Some(MACHINE_TARGET))
            .expect("a machine caller without an algorithm is valid");
        assert_eq!(caller.id_token_signed_response_alg, "ES256");
    }

    /// A human relying party defaults to ES256, may name RS256, and may not name anything else.
    #[test]
    fn a_human_relying_party_defaults_to_es256_and_accepts_only_known_names() {
        let redirects = vec!["https://app.example.test/cb".to_owned()];
        let default = validate_new(&human(None, &redirects))
            .expect("a human client without an algorithm is valid");
        assert_eq!(default.id_token_signed_response_alg, "ES256");
        let rs =
            validate_new(&human(Some("RS256"), &redirects)).expect("a human client may name RS256");
        assert_eq!(rs.id_token_signed_response_alg, "RS256");
        let errors = validate_new(&human(Some("EdDSA"), &redirects))
            .err()
            .unwrap_or_default();
        assert!(
            errors
                .iter()
                .any(|e| e.field == "id_token_signed_response_alg"),
            "an unknown algorithm is refused"
        );
    }
}
