//! Security headers for every response: the strict content policy, no MIME sniffing, and no
//! referrer unless a handler sets its own policy. A handler may also set its own content policy, which
//! then stands in place of [`POLICY`].

use axum::extract::Request;
use axum::http::{HeaderValue, header};
use axum::middleware::Next;
use axum::response::Response;

/// The policy every HTML response carries. Scripts come only from this origin, so the pages use no
/// inline script and no `eval`.
pub const POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// The `form-action` source list the strict policy names: this server only.
const FORM_ACTION_SELF: &str = "form-action 'self'";

/// The policy for a page whose form posts through a redirect to one RP origin: every other directive of [`POLICY`]
/// is kept, and `form-action` also admits `origin`. `None` unless `origin` is a tuple origin (scheme, host and port),
/// and the result is a valid header value. The caller then keeps no return and uses [`POLICY`].
#[must_use]
pub fn with_callback_origin(origin: &url::Origin) -> Option<HeaderValue> {
    if !origin.is_tuple() {
        return None;
    }
    let source = origin.ascii_serialization();
    let policy = POLICY.replacen(FORM_ACTION_SELF, &format!("{FORM_ACTION_SELF} {source}"), 1);
    HeaderValue::from_str(&policy).ok()
}

/// Adds the security headers to the response. A content policy the handler already set stays as it is.
pub async fn apply(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    if !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(POLICY),
        );
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    // A handler may choose its own referrer policy, such as the account page's same-origin policy. Every
    // other response sends no referrer.
    if !headers.contains_key(header::REFERRER_POLICY) {
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
    }
    response
}
