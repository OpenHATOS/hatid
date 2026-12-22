//! Tests for `AdminClient::list_keys` and `AdminClient::rotate_key`: the request each sends (method, the
//! server's path prefix, the key ID as one escaped path segment, and no body for a rotation) and the
//! response each decodes. A loopback fake answers each request in turn and sends back the request line
//! and body it received, so the wire is checked as sent.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;

use url::Url;

use super::{AdminClient, ClientError};
use crate::admin::RotateKeyResponse;

const KEYS: &str = r#"[{"kid":"kid-new","alg":"RS256","status":"signing","created_at":"2026-12-22T00:00:00Z","activates_at":"2026-12-22T00:00:00Z"},{"kid":"kid-old","alg":"ES256","status":"published","created_at":"2026-12-01T00:00:00Z","activates_at":"2026-12-01T00:00:00Z","signing_ends_at":"2026-12-22T00:00:00Z","published_until":"2026-12-22T00:15:00Z"}]"#;

const ROTATED: &str = r#"{"key":{"kid":"kid-new","alg":"ES256","status":"signing","created_at":"2026-12-22T00:00:00Z","activates_at":"2026-12-22T00:00:00Z"},"replaced":{"kid":"kid-old","alg":"ES256","status":"published","created_at":"2026-12-01T00:00:00Z","activates_at":"2026-12-01T00:00:00Z","signing_ends_at":"2026-12-22T00:00:00Z","published_until":"2026-12-22T00:15:00Z"}}"#;

/// One request as the fake received it: the request line and the body after the blank line.
struct Seen {
    request_line: String,
    body: String,
}

/// A loopback server that answers one request per reply, in order.
fn serve(replies: Vec<(&'static str, &'static str)>) -> (Url, mpsc::Receiver<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let address = listener.local_addr().expect("the bound address");
    let (sent, received) = mpsc::channel();
    std::thread::spawn(move || {
        for (status, body) in replies {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut raw = Vec::new();
            let mut chunk = [0_u8; 1024];
            let split = loop {
                if let Some(at) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
                    break at;
                }
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break raw.len(),
                    Ok(read) => raw.extend_from_slice(&chunk[..read]),
                }
            };
            let head = String::from_utf8_lossy(&raw[..split]).into_owned();
            let request_line = head.lines().next().unwrap_or_default().to_owned();
            let length = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut body_bytes = raw.get(split + 4..).unwrap_or_default().to_vec();
            while body_bytes.len() < length {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => body_bytes.extend_from_slice(&chunk[..read]),
                }
            }
            let _ = sent.send(Seen {
                request_line,
                body: String::from_utf8_lossy(&body_bytes).into_owned(),
            });
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    let server = Url::parse(&format!("http://{address}/tenant/")).expect("a server URL");
    (server, received)
}

fn client(server: Url) -> AdminClient {
    AdminClient::new(server, "access-token-for-test".to_owned())
}

#[tokio::test]
async fn list_keys_gets_every_key_from_the_prefixed_path() {
    let (server, seen) = serve(vec![("200 OK", KEYS)]);
    let keys = client(server)
        .list_keys()
        .await
        .expect("the keys are listed");

    let request = seen.recv().expect("the request was received");
    assert_eq!(request.request_line, "GET /tenant/api/v1/keys HTTP/1.1");
    assert!(request.body.is_empty(), "a list sends no body");
    assert_eq!(keys.len(), 2, "every key is decoded");
    assert_eq!(keys[0].kid, "kid-new", "the order the server sent is kept");
    assert_eq!(keys[0].alg, "RS256");
    assert_eq!(keys[1].status, "published");
    assert_eq!(
        keys[1]
            .published_until
            .map(time::OffsetDateTime::unix_timestamp),
        Some(1_797_898_500),
        "the end of publication is read as RFC 3339"
    );
}

#[tokio::test]
async fn rotate_key_posts_to_the_key_and_sends_no_body() {
    let (server, seen) = serve(vec![("200 OK", ROTATED)]);
    let response: RotateKeyResponse = client(server)
        .rotate_key("kid-old")
        .await
        .expect("the rotation is answered");

    let request = seen.recv().expect("the request was received");
    assert_eq!(
        request.request_line,
        "POST /tenant/api/v1/keys/kid-old/rotate HTTP/1.1"
    );
    assert!(request.body.is_empty(), "a rotation sends no body");
    assert_eq!(response.key.kid, "kid-new");
    assert_eq!(response.replaced.kid, "kid-old");
    assert_eq!(response.replaced.status, "published");
}

/// A key ID is one path segment, so characters that would change the path are escaped.
#[tokio::test]
async fn a_key_id_is_escaped_as_one_path_segment() {
    let cases = [
        ("a/b", "/tenant/api/v1/keys/a%2Fb/rotate"),
        ("a?b#c", "/tenant/api/v1/keys/a%3Fb%23c/rotate"),
        ("a%2Fb", "/tenant/api/v1/keys/a%252Fb/rotate"),
    ];
    for (kid, expected) in cases {
        let (server, seen) = serve(vec![(
            "404 Not Found",
            r#"{"error":"not_found","message":"no key"}"#,
        )]);
        let result = client(server).rotate_key(kid).await;
        let request = seen.recv().expect("the request was received");
        assert_eq!(
            request.request_line,
            format!("POST {expected} HTTP/1.1"),
            "the kid is one escaped segment"
        );
        assert!(
            matches!(result, Err(ClientError::Api { status: 404, .. })),
            "a missing key is an API error"
        );
    }
}

/// An empty key ID or a dot segment would be normalized by URL parsing into another route, such as
/// `/api/v1/keys/rotate`. Such an ID is refused before any request is built, and nothing is sent.
#[tokio::test]
async fn an_empty_or_dot_key_id_is_refused_before_any_request() {
    let (server, _seen) = serve(Vec::new());
    for kid in ["", ".", ".."] {
        let result = client(server.clone()).rotate_key(kid).await;
        assert!(
            matches!(result, Err(ClientError::UnsafeUrl { what: "key ID", .. })),
            "an unusable key ID is refused before a request"
        );
    }
}

#[tokio::test]
async fn a_refused_rotation_is_an_api_error_with_its_status() {
    let (server, seen) = serve(vec![(
        "409 Conflict",
        r#"{"error":"not_current","message":"the key is not the one signing now"}"#,
    )]);
    let result = client(server).rotate_key("kid-old").await;
    let _ = seen.recv();
    match result {
        Err(ClientError::Api { status, error, .. }) => {
            assert_eq!(status, 409, "the status is kept");
            assert_eq!(error, "not_current", "the error code is kept");
        }
        other => panic!("a 409 must be an API error, got {other:?}"),
    }
}

#[tokio::test]
async fn a_key_list_that_is_not_json_is_a_decoding_error() {
    let (server, seen) = serve(vec![("200 OK", "not json")]);
    let result = client(server).list_keys().await;
    let _ = seen.recv();
    assert!(
        matches!(result, Err(ClientError::Json(_))),
        "an unreadable success body is a decoding error"
    );
}
