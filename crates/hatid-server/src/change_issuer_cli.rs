//! The `change-issuer` command line (issue #27). Both flags are checked before any configuration or
//! database is read. The change then runs, and only the two public issuers, counts and next steps are
//! printed.
//!
//! Every error here is fixed text. A flag value, a database URL, a data directory path, a username and a
//! password are never echoed, so a refusal cannot leak them.

use hatid_server::config::ConfigError;
use hatid_server::issuer::{self, NewIssuer, NewIssuerError};
use hatid_server::store::issuer_change::{
    IssuerChange, IssuerChangeError, IssuerChangeOutcome, IssuerChangeReport, change_issuer,
};
use thiserror::Error;

/// Both checked flags. `from` is in the stored form, and `to` has passed [`NewIssuer::parse`].
pub(crate) struct Request {
    from: String,
    to: NewIssuer,
}

/// Why the command did not change anything, or what it changed when it failed late. Every variant is
/// fixed text.
#[derive(Debug, Error)]
pub(crate) enum CliError {
    /// Neither flag was given.
    #[error("--from and --to are both required")]
    MissingBoth,
    /// `--from` was not given.
    #[error("--from is required and names the issuer the database stores now")]
    MissingFrom,
    /// `--to` was not given.
    #[error("--to is required and names the new issuer, such as https://id.example.org")]
    MissingTo,
    /// `--from` fails the policy serving applies to the configured issuer.
    #[error("--from is not a valid current issuer ({0})")]
    FromInvalid(ConfigError),
    /// `--to` is not a new issuer that can host passkeys.
    #[error("--to is not a valid new issuer ({0})")]
    ToInvalid(NewIssuerError),
    /// `--from` and `--to` name the same issuer after normalization.
    #[error("--from and --to name the same issuer, so nothing was changed")]
    SameIssuer,
    /// The configuration could not be read. Its text can name a raw setting, so it is not shown.
    #[error(
        "the configuration could not be loaded, so check the HATID_* settings and any --config file"
    )]
    Config,
    /// The change did not happen, or its outcome is unknown. The inner error is fixed text.
    #[error(transparent)]
    Change(IssuerChangeError),
}

/// Checks both flags without touching the database. The order of the checks is fixed, so the first
/// missing or malformed flag is the one named.
///
/// # Errors
///
/// Returns [`CliError`] for a missing flag, a malformed `--from` or `--to`, or equal normalized issuers.
pub(crate) fn request(from: Option<&str>, to: Option<&str>) -> Result<Request, CliError> {
    if from.is_none() && to.is_none() {
        return Err(CliError::MissingBoth);
    }
    let from_raw = from.ok_or(CliError::MissingFrom)?;
    let to_raw = to.ok_or(CliError::MissingTo)?;
    let from = issuer::current(from_raw).map_err(CliError::FromInvalid)?;
    let to = NewIssuer::parse(to_raw).map_err(CliError::ToInvalid)?;
    if from == to.as_str() {
        return Err(CliError::SameIssuer);
    }
    Ok(Request { from, to })
}

/// Runs the change on `database_url` and prints the result. A repeat of a finished change prints that the
/// database is already current and exits successfully.
///
/// # Errors
///
/// Returns [`CliError::Change`] with the fixed text of the failure.
pub(crate) async fn apply(database_url: &str, request: &Request) -> Result<(), CliError> {
    let change = IssuerChange {
        from: &request.from,
        to: &request.to,
    };
    match change_issuer(database_url, &change)
        .await
        .map_err(CliError::Change)?
    {
        IssuerChangeOutcome::AlreadyCurrent => {
            println!(
                "The database already stores {}. Nothing was changed.",
                request.to.as_str()
            );
        }
        IssuerChangeOutcome::Changed(report) => print_report(request, &report),
    }
    Ok(())
}

fn print_report(request: &Request, report: &IssuerChangeReport) {
    println!(
        "Issuer changed from {} to {}.",
        request.from,
        request.to.as_str()
    );
    if report.host_changed {
        println!(
            "Retired {} passkeys. {} users need to enroll.",
            report.passkeys, report.users_to_enroll
        );
    } else {
        println!("Kept passkeys because only the scheme or port changed.");
    }
    println!(
        "Ended {} sessions, {} refresh tokens, {} authorization codes, {} setup and enrollment links, {} device grants, and {} sign-in ceremonies.",
        report.sessions,
        report.refresh_tokens,
        report.auth_codes,
        report.links,
        report.device_grants,
        report.ceremonies
    );
    println!("Next steps");
    println!(
        "  1. Keep the public listener closed. Set HATID_ISSUER to {} and start the server.",
        request.to.as_str()
    );
    println!(
        "  2. If needed, use setup-link to create a temporary administrator. Enroll users who lost access. Verify an original administrator can sign in before deleting the temporary account."
    );
    println!(
        "  3. Update each application's issuer, discovery and JWKS settings, then restart it."
    );
    println!(
        "  4. Each CLI profile signs in again with hatid login --server {}.",
        request.to.as_str()
    );
    println!("  5. Open public traffic only after steps 1 to 4 pass.");
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROBE: &str = "leakprobe";

    fn refusal(from: Option<&str>, to: Option<&str>) -> String {
        match request(from, to) {
            Ok(_) => panic!("the flags must be refused"),
            Err(err) => err.to_string(),
        }
    }

    #[test]
    fn a_missing_flag_is_named_before_anything_else() {
        let both = refusal(None, None);
        assert!(both.contains("--from"), "{both}");
        assert!(both.contains("--to"), "{both}");
        assert!(refusal(None, Some("https://id.example.org")).contains("--from"));
        assert!(refusal(None, Some("https://id.example.org")).contains("--from"));
        assert!(refusal(Some("http://localhost:8080"), None).contains("--to"));
    }

    #[test]
    fn a_valid_pair_is_normalized_and_kept_in_stored_form() {
        let request = request(
            Some("http://LOCALHOST:8080/"),
            Some("https://ID.Example.org:443/"),
        )
        .expect("a loopback source and an https target are accepted");
        assert_eq!(request.from, "http://localhost:8080");
        assert_eq!(request.to.as_str(), "https://id.example.org");
    }

    #[test]
    fn a_legacy_path_source_is_accepted_as_stored() {
        let request = request(
            Some("https://sso.example.org/hatid/"),
            Some("https://id.example.org"),
        )
        .expect("a legacy path is accepted for --from");
        assert_eq!(request.from, "https://sso.example.org/hatid");
    }

    #[test]
    fn equal_normalized_issuers_are_refused() {
        let text = refusal(
            Some("https://id.example.org/"),
            Some("HTTPS://id.example.org:443"),
        );
        assert!(text.contains("same issuer"), "{text}");
    }

    #[test]
    fn malformed_targets_never_echo_their_input() {
        for target in [
            "http://id.example.test",
            "https://id.example.test/leakprobe",
            "https://user:leakprobe@id.example.test",
            "https://id.example.test/?leakprobe=1",
            "leakprobe not a url",
        ] {
            let text = refusal(Some("http://localhost:8080"), Some(target));
            assert!(text.contains("--to"), "{text}");
            assert!(
                !text.contains(PROBE),
                "the refusal echoes the target: {text}"
            );
        }
    }

    #[test]
    fn a_malformed_source_never_echoes_its_input() {
        let text = refusal(
            Some("ftp://leakprobe.example.org"),
            Some("https://id.example.org"),
        );
        assert!(text.contains("--from"), "{text}");
        assert!(
            !text.contains(PROBE),
            "the refusal echoes the source: {text}"
        );
    }
}
