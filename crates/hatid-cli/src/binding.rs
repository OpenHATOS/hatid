//! Binds a stored sign-in to the server it came from. The access token is a JWT whose `iss` claim
//! names the issuing server. The signature is not checked here: the server verifies the token on
//! use. This check only decides where a token may be sent, so no request leaves for a server that
//! did not issue the token.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use url::Url;

use crate::Failure;

/// The issuer string a server writes into its tokens: the server URL without a trailing slash.
#[must_use]
pub fn expected_issuer(server: &Url) -> String {
    server.as_str().trim_end_matches('/').to_owned()
}

/// The `iss` claim of an access token, read without verifying the signature.
///
/// # Errors
/// Returns a failure when the token is not three dot-separated segments, its payload is not
/// base64url-encoded JSON, or the payload has no string `iss` claim.
pub fn issuer_of(access_token: &str) -> Result<String, Failure> {
    let malformed = || Failure::Error("the access token is malformed".to_owned());
    let mut parts = access_token.split('.');
    let (Some(_header), Some(payload), Some(_signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(malformed());
    };
    let bytes = URL_SAFE_NO_PAD.decode(payload).map_err(|_| malformed())?;
    let claims: Value = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
    claims
        .get("iss")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(malformed)
}

/// Fails unless `access_token` was issued by `server`. Callers check this before any request is
/// sent with the token.
///
/// # Errors
/// Returns a failure when the token is malformed, or names another issuer.
pub fn require_issued_by(access_token: &str, server: &Url) -> Result<(), Failure> {
    if issuer_of(access_token)? == expected_issuer(server) {
        Ok(())
    } else {
        Err(Failure::Error(format!(
            "stored token does not match the configured server; run: hatid login --server {server}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> Url {
        Url::parse(text).expect("a valid URL in the test")
    }

    /// A token-shaped string whose payload carries `payload` as JSON. The signature is not checked.
    fn token(payload: &str) -> String {
        format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#),
            URL_SAFE_NO_PAD.encode(payload)
        )
    }

    #[test]
    fn the_issuer_is_read_from_the_payload() {
        let issuer =
            issuer_of(&token(r#"{"iss":"http://localhost:8080","sub":"u"}"#)).expect("an issuer");
        assert_eq!(issuer, "http://localhost:8080");
    }

    #[test]
    fn a_trailing_slash_on_the_configured_server_is_ignored() {
        assert_eq!(
            expected_issuer(&url("http://localhost:8080/")),
            "http://localhost:8080"
        );
        assert!(
            require_issued_by(
                &token(r#"{"iss":"http://localhost:8080"}"#),
                &url("http://localhost:8080/")
            )
            .is_ok()
        );
    }

    #[test]
    fn a_token_from_another_server_is_refused() {
        let error = require_issued_by(
            &token(r#"{"iss":"https://other.example"}"#),
            &url("http://localhost:8080/"),
        )
        .expect_err("another issuer is refused");
        let Failure::Error(message) = error else {
            panic!("a mismatch is an error, not a missing sign-in");
        };
        assert!(
            message.starts_with("stored token does not match the configured server"),
            "{message}"
        );
    }

    #[test]
    fn malformed_tokens_are_refused() {
        for bad in [
            "not-a-jwt",
            "a.b",
            "a.b.c.d",
            "a.!!!.c",
            &token("not json"),
            &token(r#"{"sub":"no issuer"}"#),
            &token(r#"{"iss":42}"#),
        ] {
            assert!(issuer_of(bad).is_err(), "{bad} should be malformed");
        }
    }
}
