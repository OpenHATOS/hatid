//! Password and authenticator-code routes. A password and its TOTP key form one pair, and a
//! sign-in needs both: the password is checked first, then one code, in a single POST.
//!
//! Sign-in lives in [`signin`]. Enrollment and recovery reuse the passkey links in [`link`], and
//! account changes live in [`account`]. This module holds what they share: the setup ceremony that
//! carries a new key until its first code is proved, the wrong-code budget, and the request helpers.
//!
//! Every answer is JSON with `no-store` and a fixed message, except the account removal form.
//! No password, code, key or username is ever echoed, logged or put in an audit detail.

pub mod account;
pub mod link;
pub mod signin;

use axum::body::Body;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hatid::UserId;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{ApiError, CEREMONY_EXPIRED, store_ceremony};
use crate::AppState;
use crate::crypto::password::{PasswordError, PasswordRule, Secret, check_new_password};
use crate::crypto::totp::{TotpBinding, TotpKey};
use crate::store::{NewPasswordTotp, SecretHash, StoreError, now};

/// The setup kind of an enrollment link's pair. The ceremony must hold this kind when it is proved.
pub(crate) const ENROLL_KIND: &str = "enroll-password";
/// The setup kind of a reset link's pair.
pub(crate) const RESET_KIND: &str = "reset-password";
/// The setup kind of a pair set from the account page.
pub(crate) const ACCOUNT_KIND: &str = "account-password";

/// Wrong codes one setup may spend before it must restart. Counted on the setup's own ceremony.
pub(crate) const SETUP_CODE_LIMIT: u32 = 5;
/// Wrong codes one pair may spend in a day before password sign-in refuses it. A right code costs nothing.
pub(crate) const SIGN_IN_CODE_LIMIT: u32 = 20;

/// Shown for every sign-in refusal after the request is read. One text, so no refusal is told apart.
pub(crate) const SIGN_IN_REFUSED: &str =
    "Those details did not sign you in. Check them, wait for a new code, and try again.";
/// Shown when a setup code does not match. The setup survives, so the same key still works.
const WRONG_CODE: &str = "That code did not match. Wait for the next code and try again.";
/// Shown when a setup code is not six digits. Nothing is counted for it.
const CODE_SHAPE: &str = "Enter the six digits your authenticator app shows.";
/// Shown when a request body cannot be read as the expected JSON. The parser's text is never sent.
const MALFORMED: &str = "The request could not be read. Reload the page and try again.";
/// Shown for a request from another origin, which is refused before any account is charged.
pub(crate) const CROSS_ORIGIN: &str =
    "This request did not come from this server's own pages, so it was refused.";

/// The most bytes one password request body may hold.
const BODY_LIMIT: usize = 8 * 1024;

/// The setup ceremony's stored state. It keeps the binding it was started under and the sealed key.
/// The sealed key opens only for this tenant, user and pair (the ceremony ID).
#[derive(serde::Serialize, Deserialize)]
struct SetupState {
    /// The link's token hash, or the session's hash, as 64 hex characters.
    binding: String,
    user_id: Uuid,
    /// The sealed TOTP key, base64url without padding.
    sealed_key: String,
}

/// What a setup start returns: the ceremony ID, and the key in the form an app takes by hand.
pub(crate) struct SetupStart {
    pub ceremony_id: Uuid,
    pub key: String,
}

/// A setup whose password and code both passed, ready to be stored with its ceremony.
pub(crate) struct Proof {
    pub id: Uuid,
    pub password_hash: String,
    pub sealed_key: Vec<u8>,
    pub used_step: i64,
    pub created_at: OffsetDateTime,
}

/// The outcome of checking one code against a pair's budget.
pub(crate) enum CodeCheck {
    /// The code matched this time step. The matched charge was given back.
    Match(i64),
    /// The code did not match, and the budget still has room.
    Wrong,
    /// The budget is used up. The code was not looked at.
    Spent,
}

/// Reads a JSON body of at most [`BODY_LIMIT`] bytes. Any failure is the same fixed 400, so no parser
/// text reaches the response.
pub(crate) async fn read_json<T: DeserializeOwned>(body: Body) -> Result<T, ApiError> {
    let bytes = axum::body::to_bytes(body, BODY_LIMIT)
        .await
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, MALFORMED))?;
    serde_json::from_slice(&bytes).map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, MALFORMED))
}

/// The code a person typed, with its spaces removed, when it is exactly six ASCII digits.
#[must_use]
pub(crate) fn six_digits(raw: &str) -> Option<String> {
    let code: String = raw.chars().filter(|c| *c != ' ').collect();
    (code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())).then_some(code)
}

/// Maps a store failure to a fixed 500. The store's own text is dropped, never logged.
pub(crate) fn store_fail(_: StoreError) -> ApiError {
    ApiError::internal_labeled("password store operation failed")
}

/// Maps a hashing failure. A full set of slots is a retryable 503; anything else is a fixed 500.
pub(crate) fn hash_error(err: PasswordError) -> ApiError {
    match err {
        PasswordError::Busy => ApiError::busy(),
        PasswordError::Corrupt | PasswordError::Failed => {
            ApiError::internal_labeled("password hashing failed")
        }
    }
}

/// The fixed answer for a new password that breaks the rules. It never names the password.
fn rule_message(rule: PasswordRule) -> &'static str {
    match rule {
        PasswordRule::TooShort => "The password must be at least 12 characters.",
        PasswordRule::TooLong => "The password must be at most 1024 bytes.",
        PasswordRule::IsUsername => "The password cannot be the same as the username.",
    }
}

/// Starts a setup: makes a key, seals it for `user` and the new ceremony, and stores the ceremony for
/// `kind`, bound to `binding` (a link's token hash or a session's hash). The key is returned once, for
/// the person to type into an app. Nothing is stored that is not sealed.
pub(crate) async fn begin_setup(
    state: &AppState,
    kind: &'static str,
    binding: &SecretHash,
    user: &UserId,
) -> Result<SetupStart, ApiError> {
    let id = Uuid::new_v4();
    let totp = TotpKey::generate();
    let sealed = totp.seal(
        &state.master,
        &TotpBinding {
            tenant: &state.tenant.id,
            user,
            credential: id,
        },
    );
    let key = totp.manual_entry().as_str().to_owned();
    let pending = SetupState {
        binding: binding.as_str().to_owned(),
        user_id: user.0,
        sealed_key: URL_SAFE_NO_PAD.encode(&sealed),
    };
    store_ceremony(state, id, kind, &pending, Some(user.clone())).await?;
    Ok(SetupStart {
        ceremony_id: id,
        key,
    })
}

/// Checks a setup's password and first code, and returns what to store. The order matters. The password
/// rules come first, so a refusal counts no miss. The setup must be live, of `kind`, bound to `binding`
/// and owned by `user`. Only then is the code checked against the setup's own budget of
/// [`SETUP_CODE_LIMIT`]. The password is hashed last, so a bad code never reaches the hash.
/// The ceremony is not spent here: the store deletes it when the pair is committed.
pub(crate) async fn prove_setup(
    state: &AppState,
    kind: &'static str,
    binding: &SecretHash,
    user: &UserId,
    username: &str,
    ceremony_id: Uuid,
    password: String,
    code: &str,
) -> Result<Proof, ApiError> {
    let secret = Secret::new(password);
    check_new_password(&secret, username)
        .map_err(|rule| ApiError::new(StatusCode::BAD_REQUEST, rule_message(rule)))?;
    let Some(code) = six_digits(code) else {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, CODE_SHAPE));
    };

    let row = state
        .store
        .peek_ceremony(&state.tenant.id, ceremony_id, kind)
        .await
        .map_err(store_fail)?
        .filter(|row| row.user_id.as_ref() == Some(user))
        .ok_or_else(|| ApiError::new(StatusCode::GONE, CEREMONY_EXPIRED))?;
    let pending: SetupState = serde_json::from_str(&row.state_json)
        .map_err(|_| ApiError::internal_labeled("setup state could not be read"))?;
    if pending.binding != binding.as_str() || pending.user_id != user.0 {
        return Err(ApiError::new(StatusCode::GONE, CEREMONY_EXPIRED));
    }
    let sealed = URL_SAFE_NO_PAD
        .decode(&pending.sealed_key)
        .map_err(|_| ApiError::internal_labeled("setup key could not be decoded"))?;

    let step = match check_code(
        state,
        &TotpBinding {
            tenant: &state.tenant.id,
            user,
            credential: ceremony_id,
        },
        &sealed,
        SETUP_CODE_LIMIT,
        &code,
    )
    .await?
    {
        CodeCheck::Match(step) => step,
        CodeCheck::Wrong => return Err(ApiError::new(StatusCode::BAD_REQUEST, WRONG_CODE)),
        CodeCheck::Spent => return Err(ApiError::new(StatusCode::GONE, CEREMONY_EXPIRED)),
    };

    let password_hash = state.passwords.hash(secret).await.map_err(hash_error)?;
    Ok(Proof {
        id: ceremony_id,
        password_hash,
        sealed_key: sealed,
        used_step: step,
        created_at: now(),
    })
}

/// Turns a proof into the pair the store commits.
pub(crate) fn new_pair(proof: Proof, user: &UserId, kind: &'static str) -> NewPasswordTotp {
    NewPasswordTotp {
        id: proof.id,
        user_id: user.clone(),
        ceremony_kind: kind,
        password_hash: proof.password_hash,
        sealed_totp_key: proof.sealed_key,
        used_step: proof.used_step,
        created_at: proof.created_at,
    }
}

/// Checks a six-digit code against a sealed key, after charging the pair's budget. The charge comes
/// first, so parallel guesses on any number of replicas cannot pass the limit. A match gives its
/// charge back. A miss keeps it. A spent budget returns [`CodeCheck::Spent`] without the code being
/// looked at. This is the only place that compares a code.
pub(crate) async fn check_code(
    state: &AppState,
    binding: &TotpBinding<'_>,
    sealed: &[u8],
    limit: u32,
    code: &str,
) -> Result<CodeCheck, ApiError> {
    let charge = crate::rate_limit::charge_code(state, binding.credential, limit).await?;
    if charge.count > limit {
        return Ok(CodeCheck::Spent);
    }
    let key = TotpKey::open(sealed, &state.master, binding)
        .map_err(|_| ApiError::internal_labeled("sealed TOTP key did not open"))?;
    let at = (state.rate_clock)();
    match key
        .matching_step(code, at)
        .map_err(|_| ApiError::internal_labeled("TOTP check failed"))?
    {
        Some(step) => {
            crate::rate_limit::refund_code(state, binding.credential, charge.window_end).await;
            Ok(CodeCheck::Match(step))
        }
        None => Ok(CodeCheck::Wrong),
    }
}
