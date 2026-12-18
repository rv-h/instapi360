//! The recycle-bin endpoints against a local fake server: exact method, path,
//! body and headers, and how error envelopes surface. No real host is called.

mod common;
use common::fake;

use instapi360_cloud::{Client, ClientConfig, EditAction, MediaId, PageCursor, Region, Session};

fn client(base: &str) -> Client {
    Client::with_hosts(ClientConfig::windows(Region::Us), base, base).unwrap()
}

fn session() -> Session {
    Session::from_token("tok")
}

#[tokio::test]
async fn recycle_puts_to_recycle_for_one_id() {
    let (base, rx) = fake(vec![(200, r#"{"code":0,"msg":"ok"}"#)]);
    client(&base)
        .recycle_media(&session(), &MediaId("m1".into()))
        .await
        .unwrap();
    let seen = rx.recv().unwrap();
    // PUT with request parameters (the server rejects POST and a JSON body).
    assert_eq!(
        seen.request_line,
        "PUT /cloud/service/media/edit/one?mediaId=m1&action=to_recycle HTTP/1.1"
    );
    assert_eq!(seen.body, "");
    assert_eq!(seen.header("Authentication"), Some("tok"));
    assert_eq!(seen.header("X-User-Token"), Some("tok"));
}

#[tokio::test]
async fn recover_puts_recover() {
    let (base, rx) = fake(vec![(200, r#"{"code":0,"data":null}"#)]);
    client(&base)
        .recover_media(&session(), &MediaId("m1".into()))
        .await
        .unwrap();
    let seen = rx.recv().unwrap();
    assert_eq!(
        seen.request_line,
        "PUT /cloud/service/media/edit/one?mediaId=m1&action=recover HTTP/1.1"
    );
    assert_eq!(seen.body, "");
}

#[tokio::test]
async fn media_id_is_url_encoded() {
    let (base, rx) = fake(vec![(200, r#"{"code":0}"#)]);
    client(&base)
        .recycle_media(&session(), &MediaId("a b&c".into()))
        .await
        .unwrap();
    assert_eq!(
        rx.recv().unwrap().request_line,
        "PUT /cloud/service/media/edit/one?mediaId=a+b%26c&action=to_recycle HTTP/1.1"
    );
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
async fn mutating_calls_need_explicit_success() {
    // A JSON body without `code`, or a non-2xx status, is never success.
    for (status, body) in [
        (200, "{}"),
        (200, r#"{"status":500,"error":"Internal"}"#),
        (500, r#"{"code":0}"#),
        (404, r#"{"code":0,"msg":"ok"}"#),
    ] {
        let (base, _rx) = fake(vec![(status, body)]);
        let r = client(&base)
            .recycle_media(&session(), &MediaId("m1".into()))
            .await;
        assert!(r.is_err(), "{status} {body} was read as success");
        let (base, _rx) = fake(vec![(status, body)]);
        assert!(client(&base)
            .recover_media(&session(), &MediaId("m1".into()))
            .await
            .is_err());
    }
}

#[tokio::test]
async fn error_text_never_carries_signed_urls() {
    let (base, _rx) = fake(vec![(
        502,
        r#"<html>see https://cdn.example/x.insv?Expires=1&Signature=SECRET</html>"#,
    )]);
    let e = client(&base)
        .recycle_media(&session(), &MediaId("m1".into()))
        .await
        .unwrap_err()
        .to_string();
    assert!(!e.contains("SECRET"), "{e}");
    assert!(e.contains("<url>"), "{e}");
}

#[tokio::test]
async fn reads_stay_lenient_about_a_missing_code() {
    // Listing keeps its old behaviour: no `code` with data is fine.
    let (base, _rx) = fake(vec![(200, r#"{"data":{"list":[],"total":0}}"#)]);
    let page = client(&base)
        .list_recycle_bin(&session(), PageCursor::first(10))
        .await
        .unwrap();
    assert!(page.items.is_empty());
}

#[tokio::test]
async fn recycle_bin_listing_uses_recycle_tag() {
    let (base, rx) = fake(vec![(
        200,
        r#"{"code":0,"data":{"page_number":1,"total_count":1,"total_page":1,"list":[{"mediaId":"m1","mediaName":"VID_1.insv"}]}}"#,
    )]);
    let page = client(&base)
        .list_recycle_bin(&session(), PageCursor::first(50))
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].id, MediaId("m1".into()));
    // The live `total_count` is read, so the bin can be shown complete.
    assert_eq!(page.total, Some(1));
    assert!(page.next.is_none());
    let seen = rx.recv().unwrap();
    assert!(seen
        .request_line
        .starts_with("GET /cloud/service/media/view/list?"));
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
