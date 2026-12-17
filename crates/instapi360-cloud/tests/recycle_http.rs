//! The recycle-bin endpoints against a local fake server: exact method, path,
//! body and headers, and how error envelopes surface. No real host is called.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

use instapi360_cloud::{Client, ClientConfig, EditAction, MediaId, PageCursor, Region, Session};

/// One captured request.
#[derive(Debug)]
struct Seen {
    request_line: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Serve the given (status, body) replies in order, one per connection, and
/// report each request seen. Returns the base URL.
fn fake(replies: Vec<(u16, &'static str)>) -> (String, mpsc::Receiver<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for (status, body) in replies {
            let (stream, _) = listener.accept().unwrap();
            let mut r = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            r.read_line(&mut request_line).unwrap();
            let mut headers = Vec::new();
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                let line = line.trim_end().to_string();
                if line.is_empty() {
                    break;
                }
                let (k, v) = line.split_once(':').unwrap();
                let (k, v) = (k.trim().to_string(), v.trim().to_string());
                if k.eq_ignore_ascii_case("content-length") {
                    len = v.parse().unwrap();
                }
                headers.push((k, v));
            }
            let mut buf = vec![0u8; len];
            r.read_exact(&mut buf).unwrap();
            tx.send(Seen {
                request_line: request_line.trim_end().to_string(),
                headers,
                body: String::from_utf8(buf).unwrap(),
            })
            .unwrap();
            let mut w = stream;
            write!(
                w,
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    (base, rx)
}

fn client(base: &str) -> Client {
    Client::with_hosts(ClientConfig::windows(Region::Us), base, base).unwrap()
}

fn session() -> Session {
    Session::from_token("tok")
}

#[tokio::test]
async fn recycle_posts_to_recycle_for_one_id() {
    let (base, rx) = fake(vec![(200, r#"{"code":0,"msg":"ok"}"#)]);
    client(&base)
        .recycle_media(&session(), &MediaId("m1".into()))
        .await
        .unwrap();
    let seen = rx.recv().unwrap();
    assert_eq!(
        seen.request_line,
        "POST /cloud/service/media/edit/one HTTP/1.1"
    );
    let body: serde_json::Value = serde_json::from_str(&seen.body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"mediaId": "m1", "action": "to_recycle"})
    );
    assert_eq!(seen.header("Authentication"), Some("tok"));
    assert_eq!(seen.header("X-User-Token"), Some("tok"));
    assert!(seen
        .header("content-type")
        .unwrap()
        .starts_with("application/json"));
}

#[tokio::test]
async fn recover_posts_recover() {
    let (base, rx) = fake(vec![(200, r#"{"code":0,"data":null}"#)]);
    client(&base)
        .recover_media(&session(), &MediaId("m1".into()))
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_str(&rx.recv().unwrap().body).unwrap();
    assert_eq!(body["action"], "recover");
}

#[tokio::test]
async fn error_envelope_is_an_error() {
    let (base, _rx) = fake(vec![(200, r#"{"code":40001,"msg":"no such media"}"#)]);
    let e = client(&base)
        .recycle_media(&session(), &MediaId("m1".into()))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("40001"), "{e}");
}

#[tokio::test]
async fn http_401_is_an_auth_error() {
    let (base, _rx) = fake(vec![(401, r#"{}"#)]);
    let e = client(&base)
        .recycle_media(&session(), &MediaId("m1".into()))
        .await
        .unwrap_err();
    assert!(e.is_auth(), "{e}");
}

#[tokio::test]
async fn non_json_reply_is_an_error() {
    let (base, _rx) = fake(vec![(502, "<html>bad gateway</html>")]);
    assert!(client(&base)
        .recycle_media(&session(), &MediaId("m1".into()))
        .await
        .is_err());
}

#[tokio::test]
async fn recycle_bin_listing_uses_recycle_tag() {
    let (base, rx) = fake(vec![(
        200,
        r#"{"code":0,"data":{"list":[{"mediaId":"m1","mediaName":"VID_1.insv"}],"total":1}}"#,
    )]);
    let page = client(&base)
        .list_recycle_bin(&session(), PageCursor::first(50))
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].id, MediaId("m1".into()));
    let seen = rx.recv().unwrap();
    assert!(seen
        .request_line
        .starts_with("GET /cloud/service/media/view/deleteList?"));
    assert!(seen.request_line.contains("tag=recycle"));
    assert!(seen.request_line.contains("pageNumber=1"));
    assert!(seen.request_line.contains("pageSize=50"));
}

#[test]
fn only_soft_actions_exist() {
    // The permanent `delete` action is not representable.
    let all = [EditAction::ToRecycle, EditAction::Recover];
    for a in all {
        assert_ne!(a.wire(), "delete");
    }
    assert_eq!(EditAction::ToRecycle.wire(), "to_recycle");
    assert_eq!(EditAction::Recover.wire(), "recover");
}
