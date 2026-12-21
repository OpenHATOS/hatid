//! Tests for `AdminClient::list_audit`: the request it sends (the server's path prefix, every filter
//! percent-encoded, omitted filters left out) and the page it decodes. A loopback fake answers each
//! request in turn and sends back the request target it received, so the URL is checked as sent.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;

use serde_json::json;
use time::macros::datetime;
use url::Url;
use uuid::Uuid;

use super::{AdminClient, ClientError};
use crate::admin::{AuditEvent, AuditPage, AuditQuery};
use crate::ids::UserId;

const EMPTY_PAGE: &str = r#"{"events":[],"next_cursor":null}"#;

const TWO_EVENTS: &str = r#"{"events":[{"id":"00000000-0000-0000-0000-000000000001","at":"2026-12-01T10:00:00Z","actor_id":null,"action":"key.create","detail":{"kid":"k1","alg":"ES256"}},{"id":"00000000-0000-0000-0000-000000000002","at":"2026-12-01T10:00:01.5Z","actor_id":"00000000-0000-0000-0000-000000000007","action":"user.signin","detail":{"method":"passkey"}}],"next_cursor":"AQ"}"#;

/// A loopback server that answers one request per reply, in order. Each request's target (its path and
/// query, as sent) is sent back on the returned channel.
fn serve(replies: Vec<(&'static str, &'static str)>) -> (Url, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let address = listener.local_addr().expect("the bound address");
    let (sent, received) = mpsc::channel();
    std::thread::spawn(move || {
        for (status, body) in replies {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut request = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => request.extend_from_slice(&chunk[..read]),
                }
            }
            let head = String::from_utf8_lossy(&request);
            let target = head
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or_default()
                .to_owned();
            let _ = sent.send(target);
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

fn full_query() -> AuditQuery {
    AuditQuery {
        from: Some(datetime!(2026-12-01 0:00:00.000001 +1)),
        to: Some(datetime!(2026-12-31 23:59:59 -5)),
        action: Some("user.signin & more".to_owned()),
        actor_id: Some(UserId(Uuid::from_u128(7))),
        limit: Some(7),
        cursor: Some("AQ-_09".to_owned()),
    }
}

/// The decoded `(name, value)` pairs of a request target's query string.
fn decoded_pairs(target: &str) -> Vec<(String, String)> {
    Url::parse(&format!("http://fake{target}"))
        .expect("a request target")
        .query_pairs()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

#[tokio::test]
async fn audit_query_keeps_the_path_prefix_and_encodes_every_filter() {
    let (server, requests) = serve(vec![("200 OK", EMPTY_PAGE)]);
    let client = AdminClient::new(server, "token-for-test".to_owned());

    client
        .list_audit(&full_query())
        .await
        .expect("the audit page");

    let target = requests.recv().expect("the request target");
    let (path, query) = target.split_once('?').expect("a query string");
    assert_eq!(path, "/tenant/api/v1/audit");
    // The offset's `+` must travel as `%2B`, or the server reads it as a space and refuses the time.
    assert!(query.contains("%2B01%3A00"), "{query}");
    assert_eq!(
        decoded_pairs(&target),
        vec![
            (
                "from".to_owned(),
                "2026-12-01T00:00:00.000001+01:00".to_owned()
            ),
            ("to".to_owned(), "2026-12-31T23:59:59-05:00".to_owned()),
            ("action".to_owned(), "user.signin & more".to_owned()),
            ("actor_id".to_owned(), Uuid::from_u128(7).to_string()),
            ("limit".to_owned(), "7".to_owned()),
            ("cursor".to_owned(), "AQ-_09".to_owned()),
        ]
    );
}

#[tokio::test]
async fn omitted_audit_filters_send_no_parameter() {
    let (server, requests) = serve(vec![("200 OK", EMPTY_PAGE)]);
    let client = AdminClient::new(server, "token-for-test".to_owned());

    client
        .list_audit(&AuditQuery::default())
        .await
        .expect("the audit page");

    assert_eq!(
        requests.recv().expect("the request target"),
        "/tenant/api/v1/audit",
        "no filter and no query string"
    );
}

#[tokio::test]
async fn audit_page_decodes_to_the_shared_type() {
    let (server, _requests) = serve(vec![("200 OK", TWO_EVENTS)]);
    let client = AdminClient::new(server, "token-for-test".to_owned());

    let page = client
        .list_audit(&AuditQuery::default())
        .await
        .expect("the audit page");

    let expected = AuditPage {
        events: vec![
            AuditEvent {
                id: Uuid::from_u128(1),
                at: datetime!(2026-12-01 10:00:00 UTC),
                actor_id: None,
                action: "key.create".to_owned(),
                detail: json!({"kid": "k1", "alg": "ES256"}),
            },
            AuditEvent {
                id: Uuid::from_u128(2),
                at: datetime!(2026-12-01 10:00:01.5 UTC),
                actor_id: Some(UserId(Uuid::from_u128(7))),
                action: "user.signin".to_owned(),
                detail: json!({"method": "passkey"}),
            },
        ],
        next_cursor: Some("AQ".to_owned()),
    };
    assert_eq!(page, expected);
}

#[tokio::test]
async fn a_refused_audit_query_is_a_typed_api_error() {
    let (server, _requests) = serve(vec![(
        "400 Bad Request",
        r#"{"error":"invalid_request","message":"limit must be a whole number from 1 to 200"}"#,
    )]);
    let client = AdminClient::new(server, "token-for-test".to_owned());

    let refused = client
        .list_audit(&AuditQuery {
            limit: Some(0),
            ..AuditQuery::default()
        })
        .await;

    let Err(ClientError::Api {
        status,
        error,
        message,
    }) = refused
    else {
        panic!("a refused query is a typed API error");
    };
    assert_eq!(status, 400);
    assert_eq!(error, "invalid_request");
    assert_eq!(message, "limit must be a whole number from 1 to 200");
}

#[test]
fn audit_query_debug_does_not_show_the_cursor() {
    let shown = format!("{:?}", full_query());
    assert!(!shown.contains("AQ-_09"), "the cursor is redacted: {shown}");
}

/// A transport failure: the fake accepts the connection, reads nothing and closes it, so the request
/// fails before any status arrives. The error must not carry the query's actions, actors or cursor.
#[tokio::test]
async fn a_transport_failure_of_an_audit_read_drops_the_url_and_the_query() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let address = listener.local_addr().expect("the bound address");
    std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            drop(stream);
        }
    });
    let server = Url::parse(&format!("http://{address}/tenant/")).expect("a server URL");
    let client = AdminClient::new(server, "token-for-test".to_owned());
    let query = AuditQuery {
        action: Some("marker-action-text".to_owned()),
        actor_id: Some(UserId(Uuid::from_u128(0x0bad_a11e))),
        cursor: Some("marker-cursor-text".to_owned()),
        ..AuditQuery::default()
    };

    let Err(err) = client.list_audit(&query).await else {
        panic!("a dropped connection is a failed read");
    };

    let shown = format!("{err} {err:?}");
    for marker in [
        "marker-action-text",
        "marker-cursor-text",
        "0bad-a11e",
        "/tenant/",
        "api/v1/audit",
        &address.port().to_string(),
    ] {
        assert!(
            !shown.contains(marker),
            "the error names a query or URL part"
        );
    }
}
