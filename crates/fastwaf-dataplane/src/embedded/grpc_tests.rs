//! gRPC streams of a gRPC route.

use fastwaf_core::RouteKind;

use super::*;
use crate::testutil::grpc_snapshot;

async fn call(decode: bool) -> (EmbeddedWaf, Inspection, HeadDecision) {
    let mut cfg = DataPlaneConfig::default();
    cfg.audit.stdout = false;
    let (registry, snapshot, _) = grpc_snapshot(decode);
    let waf = EmbeddedWaf::new(registry, cfg).expect("waf");
    waf.applier().apply(|_| Ok(snapshot)).expect("apply");
    let route = BindingKey::Route {
        kind: RouteKind::HttpRoute,
        namespace: "demo".into(),
        name: "orders".into(),
        rule: None,
    };
    let mut headers = HeaderList::new();
    headers.push(&b"content-type"[..], &b"application/grpc"[..]);
    let (tx, d) = waf
        .inspect(
            vec![route],
            EmbeddedHead {
                method: "POST".into(),
                path_and_query: "/shop.Orders/Watch".into(),
                authority: "www.example.com".into(),
                scheme: "https".into(),
                headers,
                client_ip: "203.0.113.5".parse().ok(),
                client_ip_source: Some(ClientIpSource::Peer),
                client_ja4: None,
                end_of_stream: false,
                grpc: true,
            },
        )
        .await
        .expect("decision");
    (waf, tx, d)
}

#[tokio::test]
async fn messages_are_passed_one_by_one_under_a_buffered_policy() {
    let (_waf, tx, d) = call(true).await;
    assert!(
        matches!(d, HeadDecision::NeedBody(_, BodyDelivery::Streamed)),
        "{d:?}"
    );
    let part = Bytes::from(vec![b'a'; 700]);
    for _ in 0..3 {
        let d = tx.body(part.clone(), false).await.expect("part");
        assert!(matches!(d, BodyDecision::Continue { .. }), "{d:?}");
    }
    let attack = Bytes::from_static(b"1' UNION SELECT password FROM users--");
    let d = tx.body(attack, false).await.expect("part");
    assert!(matches!(d, BodyDecision::Deny(_)), "{d:?}");
}

#[tokio::test]
async fn a_stream_nobody_decodes_is_not_held_back() {
    let (_waf, _tx, d) = call(false).await;
    assert!(matches!(d, HeadDecision::Allow(_)), "{d:?}");
}
