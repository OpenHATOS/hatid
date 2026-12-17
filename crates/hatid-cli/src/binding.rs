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
/// The message is fixed text. The token's `iss` claim and the configured URL are both left out:
/// the claim is data from a token, and the URL may carry credentials.
///
/// # Errors
/// Returns a failure when the token is malformed, or names another issuer.
pub fn require_issued_by(access_token: &str, server: &Url) -> Result<(), Failure> {
    if issuer_of(access_token)? == expected_issuer(server) {
        Ok(())
    } else {
        Err(Failure::Error(MISMATCH.to_owned()))
    }
}

/// The message for a stored token that belongs to another server, or a server URL that is not
/// usable. Fixed text, so no part of a token or a URL can reach the output.
pub const MISMATCH: &str =
    "stored token does not match the configured server; run: hatid login --server <url>";

/// The message for a configured server URL that may not receive a credential.
pub const UNUSABLE: &str = "configured server URL is not usable; run: hatid login --server <url>";

/// Whether the configured server may receive a credential: `https`, or `http` on a loopback host,
/// with no user information, query or fragment. This mirrors the client library's transport rule,
/// so no credential is read from the configuration for a URL the library would refuse. The library
/// still checks every URL it uses.
///
/// # Errors
/// Returns a fixed message, which never includes the URL.
pub fn check_usable(server: &Url) -> Result<(), Failure> {
    let loopback = matches!(server.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    let scheme_ok = server.scheme() == "https" || (server.scheme() == "http" && loopback);
    let plain = server.username().is_empty()
        && server.password().is_none()
        && server.query().is_none()
        && server.fragment().is_none();
    if scheme_ok && plain {
        Ok(())
    } else {
        Err(Failure::Error(UNUSABLE.to_owned()))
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
    fn a_hostile_issuer_claim_never_reaches_the_message() {
        let hostile = token(r#"{"iss":"https://evil.example/\u001b[2J SECRET-MARKER"}"#);
        let error = require_issued_by(&hostile, &url("http://localhost:8080/"))
            .expect_err("another issuer is refused");
        let Failure::Error(message) = error else {
            panic!("a mismatch is an error");
        };
        assert_eq!(message, MISMATCH);
        assert!(!message.contains("SECRET-MARKER"), "{message}");
        assert!(!message.chars().any(char::is_control), "{message:?}");
    }

    #[test]
    fn a_configured_url_with_credentials_is_not_usable_and_never_echoed() {
        for hostile in [
            "https://user:SECRET-MARKER@id.example.test/",
            "https://SECRET-MARKER@id.example.test/",
            "https://id.example.test/?token=SECRET-MARKER",
            "https://id.example.test/#SECRET-MARKER",
            "http://id.example.test/",
        ] {
            let error = check_usable(&url(hostile)).expect_err("the URL is refused");
            let Failure::Error(message) = error else {
                panic!("an unusable URL is an error");
            };
            assert_eq!(message, UNUSABLE, "{hostile}");
            assert!(!message.contains("SECRET-MARKER"), "{message}");
            assert!(!message.contains("user:"), "{message}");
        }
        assert!(check_usable(&url("https://id.example.test")).is_ok());
        assert!(check_usable(&url("http://localhost:8080")).is_ok());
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
