//! The read endpoints and the download path against a local fake server:
//! request shape, headers, envelope decoding and error mapping. No real host
//! is called.

mod common;
use common::fake;

use instapi360_cloud::{
    Client, ClientConfig, Error, FilePart, MediaId, MediaKind, PageCursor, Region, Session,
};

fn client(base: &str) -> Client {
    Client::with_hosts(ClientConfig::windows(Region::Us), base, base).unwrap()
}

fn session() -> Session {
    Session::from_token("tok")
}

/// A JWT with the given payload (signature not checked by the client).
fn jwt(payload: &str) -> String {
    use base64::Engine;
    let b = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    format!(
        "{}.{}.sig",
        b.encode(r#"{"alg":"none"}"#),
        b.encode(payload)
    )
}

#[tokio::test]
async fn identity_headers_are_sent() {
    let (base, rx) = fake(vec![(200, r#"{"code":0,"data":{"account":{}}}"#)]);
    let mut cfg = ClientConfig::windows(Region::Us);
    cfg.equipment_code = "AA:BB:CC:DD:EE:FF".into();
    let c = Client::with_hosts(cfg, &base, &base).unwrap();
    c.profile(&session()).await.unwrap();
    let seen = rx.recv().unwrap();
    assert_eq!(seen.header("app_version"), Some("6.0.2"));
    assert_eq!(seen.header("X-Equipment-Code"), Some("AA:BB:CC:DD:EE:FF"));
    assert_eq!(seen.header("x-insta360-platform"), Some("pc/windows"));
    assert_eq!(seen.header("X-MainLand"), Some("0"));
    assert_eq!(seen.header("Referer"), Some("https://cloud.insta360.com/"));
    let trace = seen.header("X-Insta360-Trace-Id").unwrap();
    assert!(trace.starts_with("pc") && trace.len() == 34, "{trace}");
    assert_eq!(seen.header("user-agent"), Some("insta360/studio"));
}

#[tokio::test]
async fn trace_ids_differ_between_requests() {
    let (base, rx) = fake(vec![
        (200, r#"{"code":0,"data":{}}"#),
        (200, r#"{"code":0,"data":{}}"#),
    ]);
    let c = client(&base);
    c.profile(&session()).await.unwrap();
    c.profile(&session()).await.unwrap();
    let a = rx
        .recv()
        .unwrap()
        .header("X-Insta360-Trace-Id")
        .unwrap()
        .to_string();
    let b = rx
        .recv()
        .unwrap()
        .header("X-Insta360-Trace-Id")
        .unwrap()
        .to_string();
    assert_ne!(a, b);
}

#[tokio::test]
async fn profile_reads_nested_account_by_hand() {
    let (base, rx) = fake(vec![(
        200,
        r#"{"code":0,"data":{"account":{"userId":"u1","userEmail":"a@example.com","nickName":"Rider","name":"ignored"}}}"#,
    )]);
    let p = client(&base).profile(&session()).await.unwrap();
    assert_eq!(p.user_id.as_deref(), Some("u1"));
    assert_eq!(p.email.as_deref(), Some("a@example.com"));
    assert_eq!(p.name.as_deref(), Some("Rider"));
    assert_eq!(
        rx.recv().unwrap().request_line,
        "GET /account/v2/getProfile HTTP/1.1"
    );
}

#[tokio::test]
async fn profile_without_account_wrapper() {
    let (base, _rx) = fake(vec![(200, r#"{"code":0,"data":{"id":"u2"}}"#)]);
    let p = client(&base).profile(&session()).await.unwrap();
    assert_eq!(p.user_id.as_deref(), Some("u2"));
    assert_eq!(p.email, None);
}

#[tokio::test]
async fn refresh_mints_a_new_session_and_keeps_the_rest() {
    let fresh = jwt(r#"{"openId":"o","exp":1900000000}"#);
    let body: &'static str =
        Box::leak(format!(r#"{{"code":0,"data":{{"token":"{fresh}"}}}}"#).into_boxed_str());
    let (base, rx) = fake(vec![(200, body)]);
    let mut old = session();
    old.refresh_token = Some("r".into());
    old.user_id = Some("u".into());
    let s = client(&base).refresh(&old).await.unwrap();
    assert_eq!(s.user_token, fresh);
    assert_eq!(s.expires_at, Some(1_900_000_000));
    assert_eq!(s.refresh_token.as_deref(), Some("r"));
    assert_eq!(s.user_id.as_deref(), Some("u"));
    let seen = rx.recv().unwrap();
    assert_eq!(seen.request_line, "GET /account/v2/refreshToken HTTP/1.1");
    assert_eq!(seen.header("Authentication"), Some("tok"));
}

#[tokio::test]
async fn token_errors_map_to_auth() {
    for body in [
        r#"{"code":401,"msg":"unauthorized"}"#,
        r#"{"code":1003,"msg":"Token expired"}"#,
    ] {
        let (base, _rx) = fake(vec![(200, body)]);
        let e = client(&base).profile(&session()).await.unwrap_err();
        assert!(e.is_auth(), "{body}: {e}");
    }
    let (base, _rx) = fake(vec![(200, r#"{"errCode":7,"errInfo":"other"}"#)]);
    match client(&base).profile(&session()).await.unwrap_err() {
        Error::Api { code, message } => assert_eq!((code, message.as_str()), (7, "other")),
        e => panic!("{e}"),
    }
}

#[tokio::test]
async fn success_without_data_is_an_error_for_reads() {
    let (base, _rx) = fake(vec![(200, r#"{"code":0}"#)]);
    let e = client(&base).profile(&session()).await.unwrap_err();
    assert!(e.to_string().contains("empty data"), "{e}");
}

#[tokio::test]
async fn list_media_parses_items_and_pages() {
    let (base, rx) = fake(vec![(
        200,
        r#"{"code":0,"data":{"total":3,"list":[
            {"mediaId":"m1","mediaName":"VID_1_00_001.insv","mediaType":"pano_video","mediaSize":"1000","createTime":1787429512249,"cameraType":"X5","fileItems":["VID_1_00_001.insv","LRV_1_01_001.lrv"]},
            {"mediaId":"m2","mediaName":"IMG_2.insp","size":5,"createTime":1787429512}
        ]}}"#,
    )]);
    let page = client(&base)
        .list_media(&session(), PageCursor::first(2))
        .await
        .unwrap();
    assert_eq!(page.total, Some(3));
    assert_eq!(page.next.as_ref().map(|c| c.page), Some(2));
    let m1 = &page.items[0];
    assert_eq!(m1.id, MediaId("m1".into()));
    assert_eq!(m1.kind, MediaKind::Insv360);
    assert_eq!(m1.size_original, 1000);
    assert_eq!(m1.time_unix, Some(1_787_429_512));
    assert_eq!(m1.camera.as_deref(), Some("X5"));
    assert_eq!(m1.parts.len(), 2);
    assert!(m1.parts.iter().all(|p| p.url.is_empty() && p.md5.is_none()));
    let m2 = &page.items[1];
    assert_eq!(m2.kind, MediaKind::Photo);
    assert_eq!(m2.time_unix, Some(1_787_429_512));
    let line = rx.recv().unwrap().request_line;
    assert!(
        line.starts_with("GET /cloud/service/media/view/list?"),
        "{line}"
    );
    assert!(line.contains("pageNumber=1") && line.contains("pageSize=2"));
}

#[tokio::test]
async fn list_media_last_page_and_unknown_total() {
    // Total reached: no next page.
    let (base, _rx) = fake(vec![(
        200,
        r#"{"code":0,"data":{"totalCount":1,"mediaVos":[{"mediaId":"a"}]}}"#,
    )]);
    let p = client(&base)
        .list_media(&session(), PageCursor::first(1))
        .await
        .unwrap();
    assert!(p.next.is_none());
    // No total, full page: assume more.
    let (base, _rx) = fake(vec![(
        200,
        r#"{"code":0,"data":[{"mediaId":"a"},{"id":"b"}]}"#,
    )]);
    let p = client(&base)
        .list_media(&session(), PageCursor::first(2))
        .await
        .unwrap();
    assert_eq!(p.items.len(), 2);
    assert!(p.next.is_some());
    // No total, short page: done. Items without an id are skipped.
    let (base, _rx) = fake(vec![(200, r#"{"code":0,"data":{"items":[{"name":"x"}]}}"#)]);
    let p = client(&base)
        .list_media(&session(), PageCursor::first(2))
        .await
        .unwrap();
    assert!(p.items.is_empty() && p.next.is_none());
}

#[tokio::test]
async fn media_detail_and_missing_media() {
    let (base, rx) = fake(vec![
        (
            200,
            r#"{"code":0,"data":{"mediaId":"m1","mediaName":"clip.mp4"}}"#,
        ),
        (200, r#"{"code":0,"data":{"nothing":true}}"#),
    ]);
    let c = client(&base);
    let m = c
        .media_detail(&session(), &MediaId("m1".into()))
        .await
        .unwrap();
    assert_eq!(m.kind, MediaKind::FlatVideo);
    let line = rx.recv().unwrap().request_line;
    assert!(
        line.contains("/cloud/service/media/view/detail?mediaId=m1"),
        "{line}"
    );
    let e = c
        .media_detail(&session(), &MediaId("m1".into()))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("no media"));
}

#[tokio::test]
async fn resolve_download_returns_parts() {
    let (base, rx) = fake(vec![(
        200,
        r#"{"code":0,"data":{"paths":[
            {"index":0,"name":"VID_1_00_001.insv","size":100,"url":"https://cdn.example/a/VID_1_00_001.insv?resourceKey=K","md5":"0123456789abcdef0123456789abcdef"},
            {"index":1,"url":"https://cdn.example/a/LRV_1_01_001.lrv?resourceKey=K","fileSize":"10"}
        ]}}"#,
    )]);
    let parts = client(&base)
        .resolve_download(&session(), &MediaId("m1".into()))
        .await
        .unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].file_name, "VID_1_00_001.insv");
    assert!(parts[0].md5.is_some());
    assert_eq!(parts[1].file_name, "LRV_1_01_001.lrv");
    assert_eq!(parts[1].size, 10);
    let line = rx.recv().unwrap().request_line;
    assert!(
        line.contains("/cloud/service/media/download?mediaId=m1"),
        "{line}"
    );
}

#[tokio::test]
async fn resolve_download_shapes() {
    // Nested under data.data, and the single-file shape.
    let (base, _rx) = fake(vec![
        (
            200,
            r#"{"code":0,"data":{"data":{"files":[{"downloadUrl":"https://x/f.mp4","fileName":"f.mp4"}]}}}"#,
        ),
        (
            200,
            r#"{"code":0,"data":{"downloadUrl":"https://x/one.mp4","mediaName":"one.mp4","downOriginalSize":7}}"#,
        ),
        (200, r#"{"code":0,"data":{"paths":[]}}"#),
    ]);
    let c = client(&base);
    let id = MediaId("m".into());
    assert_eq!(
        c.resolve_download(&session(), &id).await.unwrap()[0].file_name,
        "f.mp4"
    );
    let one = c.resolve_download(&session(), &id).await.unwrap();
    assert_eq!((one[0].file_name.as_str(), one[0].size), ("one.mp4", 7));
    let e = c.resolve_download(&session(), &id).await.unwrap_err();
    assert!(e.to_string().contains("no file parts"));
}

fn part(base: &str, size: u64) -> FilePart {
    FilePart {
        file_name: "f.bin".into(),
        size,
        url: format!("{base}/cdn/f.bin?resourceKey=K"),
        md5: None,
    }
}

#[tokio::test]
async fn download_streams_and_reports_progress() {
    let (base, rx) = fake(vec![(200, "0123456789")]);
    let mut sink = Vec::new();
    let mut last = (0, None);
    client(&base)
        .download_part(&part(&base, 10), &mut sink, 0, |d, t| last = (d, t))
        .await
        .unwrap();
    assert_eq!(sink, b"0123456789");
    assert_eq!(last, (10, Some(10)));
    let seen = rx.recv().unwrap();
    assert!(seen
        .request_line
        .starts_with("GET /cdn/f.bin?resourceKey=K"));
    assert_eq!(seen.header("range"), None);
    // API identity headers are not sent to the CDN.
    assert_eq!(seen.header("Authentication"), None);
}

#[tokio::test]
async fn download_resume_sends_range_and_unknown_size_uses_length() {
    let (base, rx) = fake(vec![(206, "6789")]);
    let mut sink = Vec::new();
    let mut last = (0, None);
    client(&base)
        .download_part(&part(&base, 0), &mut sink, 6, |d, t| last = (d, t))
        .await
        .unwrap();
    assert_eq!(sink, b"6789");
    assert_eq!(last, (10, Some(10)));
    assert_eq!(rx.recv().unwrap().header("range"), Some("bytes=6-"));
}

#[tokio::test]
async fn download_errors() {
    let (base, _rx) = fake(vec![(403, "expired"), (500, "boom"), (200, "short")]);
    let c = client(&base);
    let e = c
        .download_part(&part(&base, 5), Vec::new(), 0, |_, _| {})
        .await
        .unwrap_err();
    assert!(e.is_auth(), "{e}");
    let e = c
        .download_part(&part(&base, 5), Vec::new(), 0, |_, _| {})
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Http(_)), "{e}");
    let e = c
        .download_part(&part(&base, 99), Vec::new(), 0, |_, _| {})
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            Error::Partial {
                got: 5,
                expected: 99
            }
        ),
        "{e}"
    );
}

#[tokio::test]
async fn read_error_messages_are_redacted() {
    let (base, _rx) = fake(vec![(
        200,
        r#"{"code":9,"msg":"retry https://cdn.example/x?Signature=SECRET"}"#,
    )]);
    let e = client(&base)
        .profile(&session())
        .await
        .unwrap_err()
        .to_string();
    assert!(!e.contains("SECRET") && e.contains("<url>"), "{e}");
}
