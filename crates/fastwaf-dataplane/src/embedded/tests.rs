use fastwaf_core::RouteKind;
use fastwaf_ir::{FailureMode, UnmappedAction};

use super::*;
use crate::testutil::{snapshot_tuned, tag_everything};

fn waf(snapshot: Option<fastwaf_snapshot::EngineSnapshot>) -> EmbeddedWaf {
    let mut cfg = DataPlaneConfig::default();
    cfg.audit.stdout = false;
    let waf = EmbeddedWaf::new(PluginRegistry::new(), cfg).expect("waf");
    if let Some(s) = snapshot {
        waf.applier().apply(|_| Ok(s)).expect("apply");
    }
    waf
}

fn route(name: &str) -> Vec<BindingKey> {
    [Some(0), None]
        .into_iter()
        .map(|rule| BindingKey::Route {
            kind: RouteKind::HttpRoute,
            namespace: "demo".into(),
            name: name.into(),
            rule,
        })
        .collect()
}

fn head(method: &str, path: &str, headers: &[(&str, &str)], end_of_stream: bool) -> EmbeddedHead {
    let mut list = HeaderList::new();
    for (k, v) in headers {
        list.push(k.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    EmbeddedHead {
        method: method.to_owned().into(),
        path_and_query: path.to_owned().into(),
        authority: "www.example.com".into(),
        scheme: "https".into(),
        headers: list,
        client_ip: "203.0.113.5".parse().ok(),
        client_ip_source: Some(ClientIpSource::Peer),
        client_ja4: None,
        end_of_stream,
        grpc: false,
    }
}

fn orders(mode: BodyMode) -> fastwaf_snapshot::EngineSnapshot {
    snapshot_tuned(UnmappedAction::FailClosed, FailureMode::FailClosed, |ir| {
        ir.body.mode = mode;
    })
    .0
}

const JSON: &[(&str, &str)] = &[("content-type", "application/json")];
const ATTACK: &[u8] = br#"{"q":"1' UNION SELECT password FROM users--"}"#;

#[tokio::test]
async fn clean_request_is_allowed_and_an_attack_in_the_query_is_denied() {
    let waf = waf(Some(orders(BodyMode::BufferedPartial)));
    let (tx, d) = waf
        .inspect(route("orders"), head("GET", "/orders?id=1", &[], true))
        .await
        .expect("decision");
    assert!(matches!(d, HeadDecision::Allow(_)), "{d:?}");
    tx.finish(StreamEnd::Completed);
    let (_tx, d) = waf
        .inspect(
            route("orders"),
            head(
                "GET",
                "/orders?id=1%27%20UNION%20SELECT%20password%20FROM%20users--",
                &[],
                true,
            ),
        )
        .await
        .expect("decision");
    let HeadDecision::Deny(r) = d else {
        panic!("{d:?}")
    };
    assert!((400..500).contains(&r.status), "{}", r.status);
}

#[tokio::test]
async fn buffered_body_decides() {
    let waf = waf(Some(orders(BodyMode::BufferedPartial)));
    for (body, blocked) in [(&br#"{"q":"shoes"}"#[..], false), (ATTACK, true)] {
        let (tx, d) = waf
            .inspect(route("orders"), head("POST", "/orders", JSON, false))
            .await
            .expect("decision");
        assert!(
            matches!(
                d,
                HeadDecision::NeedBody(_, BodyDelivery::Buffered { max_bytes }) if max_bytes > 0
            ),
            "{d:?}"
        );
        let d = tx.body(Bytes::from_static(body), true).await.expect("body");
        assert_eq!(matches!(d, BodyDecision::Deny(_)), blocked, "{d:?}");
        assert_eq!(matches!(d, BodyDecision::Allow(_)), !blocked, "{d:?}");
    }
}

#[tokio::test]
async fn body_over_the_limit_is_denied() {
    let waf = waf(Some(
        snapshot_tuned(UnmappedAction::FailClosed, FailureMode::FailClosed, |ir| {
            ir.body.max_body_bytes = 1024;
        })
        .0,
    ));
    let (tx, _) = waf
        .inspect(route("orders"), head("POST", "/orders", JSON, false))
        .await
        .expect("decision");
    let d = tx.body(vec![b' '; 1025].into(), false).await.expect("body");
    let BodyDecision::Deny(r) = d else {
        panic!("{d:?}")
    };
    assert_eq!(r.status, 413);
}

#[tokio::test]
async fn streamed_body_continues_until_the_attack_is_seen() {
    let waf = waf(Some(orders(BodyMode::Streamed)));
    let (tx, d) = waf
        .inspect(route("orders"), head("POST", "/orders", JSON, false))
        .await
        .expect("decision");
    assert!(
        matches!(d, HeadDecision::NeedBody(_, BodyDelivery::Streamed)),
        "{d:?}"
    );
    let (a, b) = ATTACK.split_at(8);
    let d = tx.body(Bytes::from_static(a), false).await.expect("first");
    assert!(matches!(d, BodyDecision::Continue { .. }), "{d:?}");
    let d = tx.body(Bytes::from_static(b), true).await.expect("last");
    assert!(matches!(d, BodyDecision::Deny(_)), "{d:?}");
}

#[tokio::test]
async fn no_snapshot_refuses_every_request() {
    let waf = waf(None);
    assert!(!waf.ready());
    let (_tx, d) = waf
        .inspect(route("orders"), head("GET", "/orders", &[], true))
        .await
        .expect("decision");
    let HeadDecision::Deny(r) = d else {
        panic!("{d:?}")
    };
    assert_eq!(r.status, BlockResponse::FAIL_CLOSED_STATUS);
}

#[tokio::test]
async fn a_route_without_a_policy_gets_the_unmapped_action() {
    let waf = waf(Some(orders(BodyMode::BufferedPartial)));
    let (_tx, d) = waf
        .inspect(route("other"), head("GET", "/", &[], true))
        .await
        .expect("decision");
    assert!(matches!(d, HeadDecision::Deny(_)), "{d:?}");
}

#[tokio::test]
async fn reserved_headers_are_removed_and_tags_are_set() {
    let waf = waf(Some(
        snapshot_tuned(
            UnmappedAction::FailClosed,
            FailureMode::FailClosed,
            tag_everything,
        )
        .0,
    ));
    let (_tx, d) = waf
        .inspect(
            route("orders"),
            head("GET", "/orders", &[("X-FastWAF-Tags", "forged")], true),
        )
        .await
        .expect("decision");
    let HeadDecision::Allow(c) = d else {
        panic!("{d:?}")
    };
    assert_eq!(c.remove, ["x-fastwaf-tags"]);
    assert_eq!(c.tags.as_deref(), Some(&b"office,trusted"[..]));
}

#[tokio::test]
async fn the_concurrency_limit_refuses_and_frees_with_the_request() {
    let mut cfg = DataPlaneConfig::default();
    cfg.audit.stdout = false;
    cfg.grpc.max_streams = 1;
    let waf = EmbeddedWaf::new(PluginRegistry::new(), cfg).expect("waf");
    waf.applier()
        .apply(|_| Ok(orders(BodyMode::BufferedPartial)))
        .expect("apply");
    let first = waf
        .inspect(route("orders"), head("POST", "/orders", JSON, false))
        .await
        .expect("first");
    let second = waf
        .inspect(route("orders"), head("GET", "/orders", &[], true))
        .await;
    assert_eq!(second.err(), Some(EmbeddedError::Overloaded));
    drop(first);
    for _ in 0..200 {
        if waf
            .inspect(route("orders"), head("GET", "/orders", &[], true))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the slot was not freed");
}
