//! Static assets embedded in the binary, so the server needs no files or CDN at run time.

use axum::extract::Path;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

/// Assets are embedded at build time, so a new binary may change them under the same name. A day
/// bounds how long a stale copy can be reused.
const CACHE_CONTROL: &str = "public, max-age=86400";

/// The content type and bytes of an embedded asset, by its file name.
fn asset(name: &str) -> Option<(&'static str, &'static [u8])> {
    match name {
        "htmx.min.js" => Some((
            "text/javascript; charset=utf-8",
            include_bytes!("../../assets/htmx.min.js"),
        )),
        "passkey.js" => Some((
            "text/javascript; charset=utf-8",
            include_bytes!("../../assets/passkey.js"),
        )),
        "password.js" => Some((
            "text/javascript; charset=utf-8",
            include_bytes!("../../assets/password.js"),
        )),
        "hatid.css" => Some((
            "text/css; charset=utf-8",
            include_bytes!("../../assets/hatid.css"),
        )),
        _ => None,
    }
}

/// Serves one embedded asset by its file name.
pub async fn serve(Path(name): Path<String>) -> Response {
    let Some((content_type, bytes)) = asset(&name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static(CACHE_CONTROL),
            ),
        ],
        bytes,
    )
        .into_response()
}
