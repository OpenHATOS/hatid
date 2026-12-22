//! `hatid key ...`: the tenant's signing keys, as a table or JSON, and the manual rotation. A key is named
//! by its key ID only, as `hatid key list` prints it.

use comfy_table::Table;
use hatid::admin::{RotateKeyResponse, SigningKey};
use hatid::client::ClientError;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{admin_client, print_json};
use crate::display::escape_control;
use crate::{Context, Failure};

/// Shown in place of a time that a key does not have, such as the end of a key that still signs.
const NO_TIME: &str = "-";

/// The message for a key ID that the server does not know. Fixed text, so the server's text stays out.
const UNKNOWN_KEY: &str = "no signing key has that key ID; list the keys with: hatid key list";

/// The message for a key that is not the one signing now. Fixed text, so the server's text stays out.
const NOT_SIGNING: &str =
    "that key is not the one signing now, so nothing changed; list the keys with: hatid key list";

/// The key ID an argument names. An empty argument is refused before any request.
pub fn key_id(text: &str) -> Result<&str, Failure> {
    if text.is_empty() {
        return Err(Failure::Error("a key ID is required".to_owned()));
    }
    Ok(text)
}

/// `hatid key list`: every signing key of the tenant, newest first.
pub async fn list(ctx: &Context) -> Result<(), Failure> {
    let keys = admin_client(ctx).await?.list_keys().await?;
    if ctx.json {
        return print_json(&keys);
    }
    println!("{}", render_keys(&keys));
    Ok(())
}

/// `hatid key rotate <key ID>`: rotates the key that is signing now. The new key signs at once.
pub async fn rotate(ctx: &Context, kid: &str) -> Result<(), Failure> {
    let kid = key_id(kid)?;
    let rotated = admin_client(ctx)
        .await?
        .rotate_key(kid)
        .await
        .map_err(rotation_failure)?;
    if ctx.json {
        return print_json(&rotated);
    }
    println!("{}", render_rotation(&rotated));
    Ok(())
}

/// The failure for a refused rotation. An unknown key (404) and a key that is not signing now (409) have
/// fixed messages, so no server text is printed for them. Other refusals keep the client's own text.
#[must_use]
pub fn rotation_failure(err: ClientError) -> Failure {
    match err {
        ClientError::Api { status: 404, .. } => Failure::Error(UNKNOWN_KEY.to_owned()),
        ClientError::Api { status: 409, .. } => Failure::Error(NOT_SIGNING.to_owned()),
        other => Failure::from(other),
    }
}

/// A time as RFC 3339, or the dash for a key that does not have it.
fn time_text(at: Option<OffsetDateTime>) -> String {
    match at {
        Some(at) => at
            .format(&Rfc3339)
            .map_or_else(|_| NO_TIME.to_owned(), |text| escape_control(&text)),
        None => NO_TIME.to_owned(),
    }
}

/// The signing keys as a table. Every value from the server is escaped.
#[must_use]
pub fn render_keys(keys: &[SigningKey]) -> String {
    let mut table = Table::new();
    table.set_header([
        "key ID",
        "algorithm",
        "status",
        "created",
        "signs from",
        "signs until",
        "published until",
    ]);
    for key in keys {
        table.add_row([
            escape_control(&key.kid),
            escape_control(&key.alg),
            escape_control(&key.status),
            time_text(Some(key.created_at)),
            time_text(Some(key.activates_at)),
            time_text(key.signing_ends_at),
            time_text(key.published_until),
        ]);
    }
    table.to_string()
}

/// The rotation, as labelled lines. It names the new key and the one it replaced, and warns that apps which
/// cached the key set may refuse sign-ins until they fetch it again.
#[must_use]
pub fn render_rotation(rotated: &RotateKeyResponse) -> String {
    format!(
        "Rotated the signing key.\nNew key ID: {}\nAlgorithm: {}\nSigns from: {}\nReplaced key ID: {}\nApps that cached the key set may refuse sign-ins until they fetch it again.",
        escape_control(&rotated.key.kid),
        escape_control(&rotated.key.alg),
        time_text(Some(rotated.key.activates_at)),
        escape_control(&rotated.replaced.kid),
    )
}

#[cfg(test)]
mod tests {
    use hatid::admin::{RotateKeyResponse, SigningKey};
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;

    use super::*;

    fn at(text: &str) -> OffsetDateTime {
        OffsetDateTime::parse(text, &Rfc3339).expect("a fixed RFC 3339 fixture")
    }

    fn key(kid: &str, status: &str) -> SigningKey {
        SigningKey {
            kid: kid.to_owned(),
            alg: "ES256".to_owned(),
            status: status.to_owned(),
            created_at: at("2026-12-01T00:00:00Z"),
            activates_at: at("2026-12-01T00:00:00Z"),
            signing_ends_at: None,
            published_until: None,
        }
    }

    #[test]
    fn the_key_table_shows_every_field_and_a_dash_for_an_open_end() {
        let mut old = key("kid-old", "published");
        old.signing_ends_at = Some(at("2026-12-22T00:00:00Z"));
        old.published_until = Some(at("2026-12-22T00:15:00Z"));
        let table = render_keys(&[key("kid-new", "signing"), old]);
        for header in [
            "key ID",
            "algorithm",
            "status",
            "created",
            "signs from",
            "signs until",
            "published until",
        ] {
            assert!(table.contains(header), "the table has {header}: {table}");
        }
        assert!(table.contains("2026-12-22T00:15:00Z"), "{table}");
        assert!(table.contains("signing"), "{table}");
        assert!(table.contains('-'), "an open end is a dash: {table}");
    }

    #[test]
    fn server_text_in_the_key_table_is_escaped() {
        let hostile = key("kid\n\u{1b}[2J", "sign\ting");
        let table = render_keys(std::slice::from_ref(&hostile));
        assert!(table.contains("kid\\u{a}\\u{1b}[2J"), "{table}");
        assert!(table.contains("sign\\u{9}ing"), "{table}");
        assert!(
            table.chars().filter(|c| c.is_control()).all(|c| c == '\n'),
            "only the table's own line breaks are control characters: {table:?}"
        );
    }

    #[test]
    fn the_rotation_names_the_new_key_and_warns_about_cached_key_sets() {
        let rotated = RotateKeyResponse {
            key: key("kid-new", "signing"),
            replaced: key("kid-old", "published"),
        };
        let text = render_rotation(&rotated);
        assert!(text.contains("New key ID: kid-new"), "{text}");
        assert!(text.contains("Replaced key ID: kid-old"), "{text}");
        assert!(
            text.contains(
                "Apps that cached the key set may refuse sign-ins until they fetch it again."
            ),
            "{text}"
        );
    }

    #[test]
    fn a_missing_key_id_is_refused_before_any_request() {
        assert!(matches!(key_id(""), Err(Failure::Error(_))));
        assert_eq!(key_id("kid-1").expect("an ID"), "kid-1");
    }

    #[test]
    fn an_unknown_key_is_a_fixed_message_that_never_echoes_the_server() {
        let refused = rotation_failure(ClientError::Api {
            status: 404,
            error: "not_found".to_owned(),
            message: "no key named secret-kid-value".to_owned(),
        });
        let Failure::Error(text) = refused else {
            panic!("a 404 is a failure with text");
        };
        assert!(text.contains("hatid key list"), "{text}");
        assert!(
            !text.contains("secret-kid-value"),
            "the server text stays out: {text}"
        );
    }

    #[test]
    fn a_key_that_is_not_signing_now_is_a_fixed_message() {
        let refused = rotation_failure(ClientError::Api {
            status: 409,
            error: "not_current".to_owned(),
            message: "signing key secret-kid-value is not current".to_owned(),
        });
        let Failure::Error(text) = refused else {
            panic!("a 409 is a failure with text");
        };
        assert!(text.contains("not the one signing now"), "{text}");
        assert!(text.contains("hatid key list"), "{text}");
        assert!(
            !text.contains("secret-kid-value"),
            "the server text stays out: {text}"
        );
    }

    #[test]
    fn other_refusals_keep_the_client_error_text() {
        let refused = rotation_failure(ClientError::Api {
            status: 403,
            error: "forbidden".to_owned(),
            message: "not an administrator".to_owned(),
        });
        let Failure::Error(text) = refused else {
            panic!("a 403 is a failure with text");
        };
        assert!(text.contains("403"), "{text}");
    }
}
