//! The response calls of an [`Inspection`].

use fastwaf_core::RouteKind;
use fastwaf_ir::ResponseBodyMode;

use super::*;
use crate::testutil::words_snapshot;

pub(super) fn waf(mode: ResponseBodyMode) -> EmbeddedWaf {
    let mut cfg = DataPlaneConfig::default();
    cfg.audit.stdout = false;
    let (registry, snapshot) = words_snapshot(mode);
    let waf = EmbeddedWaf::new(registry, cfg).expect("waf");
    waf.applier().apply(|_| Ok(snapshot)).expect("apply");
    waf
}

fn list(headers: &[(&str, &str)]) -> HeaderList {
    let mut list = HeaderList::new();
    for (k, v) in headers {
        list.push(k.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    list
}

pub(super) async fn request(
    waf: &EmbeddedWaf,
    headers: &[(&str, &str)],
) -> (Inspection, HeadChanges) {
    let route = BindingKey::Route {
        kind: RouteKind::HttpRoute,
        namespace: "demo".into(),
        name: "orders".into(),
        rule: None,
    };
    let (tx, d) = waf
        .inspect(
            vec![route],
            EmbeddedHead {
                method: "GET".into(),
                path_and_query: "/orders".into(),
                authority: "www.example.com".into(),
                scheme: "https".into(),
                headers: list(headers),
                client_ip: "203.0.113.5".parse().ok(),
                client_ip_source: Some(ClientIpSource::Peer),
                client_ja4: None,
                end_of_stream: true,
                grpc: false,
            },
        )
        .await
        .expect("decision");
    let HeadDecision::Allow(c) = d else {
        panic!("{d:?}")
    };
    (tx, c)
}

const TEXT: &[(&str, &str)] = &[("content-type", "text/plain")];

#[tokio::test]
async fn the_request_is_prepared_for_an_inspected_body() {
    let waf = waf(ResponseBodyMode::Buffered);
    let (_tx, c) = request(
        &waf,
        &[("range", "bytes=0-1"), ("accept-encoding", "zstd, gzip")],
    )
    .await;
    assert!(c.response);
    assert_eq!(c.remove, vec!["range"]);
    assert_eq!(c.set[0].value.as_ref(), b"gzip");
}

#[tokio::test]
async fn a_buffered_body_is_replaced_with_its_head() {
    let waf = waf(ResponseBodyMode::Buffered);
    let (tx, _) = request(&waf, &[]).await;
    let d = tx.response(200, list(TEXT), false).await.expect("head");
    assert!(
        matches!(
            d,
            ResponseDecision::NeedBody(_, BodyDelivery::Buffered { .. })
        ),
        "{d:?}"
    );
    let d = tx
        .response_body("a secret".into(), true)
        .await
        .expect("body");
    let ResponseBodyDecision::Allow(edit, Some(body)) = d else {
        panic!("{d:?}")
    };
    assert_eq!(body.as_ref(), b"a ******");
    assert_eq!(edit.set[0].value.as_ref(), b"8");
    tx.finish(StreamEnd::Completed);
}

#[tokio::test]
async fn a_streamed_body_ends_with_trailers() {
    let waf = waf(ResponseBodyMode::Streamed);
    let (tx, _) = request(&waf, &[]).await;
    let d = tx.response(200, list(TEXT), false).await.expect("head");
    assert!(
        matches!(d, ResponseDecision::NeedBody(_, BodyDelivery::Streamed)),
        "{d:?}"
    );
    let d = tx
        .response_body("one sec".into(), false)
        .await
        .expect("part");
    let ResponseBodyDecision::Continue {
        with: Some(first), ..
    } = d
    else {
        panic!("{d:?}")
    };
    let d = tx
        .response_body("ret two".into(), false)
        .await
        .expect("part");
    let ResponseBodyDecision::Continue {
        with: Some(second), ..
    } = d
    else {
        panic!("{d:?}")
    };
    let d = tx
        .response_trailers(list(&[("x-checksum", "1")]))
        .await
        .expect("trailers");
    let ResponseTrailersDecision::Allow {
        body: Some(rest), ..
    } = d
    else {
        panic!("{d:?}")
    };
    assert_eq!([first, second, rest].concat(), b"one ****** two");
    tx.finish(StreamEnd::Completed);
}

#[tokio::test]
async fn a_refused_response_is_denied() {
    let waf = waf(ResponseBodyMode::Buffered);
    let (tx, _) = request(&waf, &[]).await;
    tx.response(200, list(TEXT), false).await.expect("head");
    let d = tx
        .response_body("forbidden".into(), true)
        .await
        .expect("body");
    assert!(
        matches!(&d, ResponseBodyDecision::Deny(r) if r.status == 403),
        "{d:?}"
    );
    tx.finish(StreamEnd::Completed);
    let mut text = String::new();
    for _ in 0..50 {
        text = waf.encode_metrics();
        if text.contains("response_violation") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(text.contains("response_violation"), "{text}");
}

#[tokio::test]
async fn a_response_without_a_body_ends_at_its_head() {
    let waf = waf(ResponseBodyMode::Buffered);
    let (tx, _) = request(&waf, &[]).await;
    let d = tx.response(200, list(TEXT), true).await.expect("head");
    assert!(matches!(d, ResponseDecision::Allow(_)), "{d:?}");
}
