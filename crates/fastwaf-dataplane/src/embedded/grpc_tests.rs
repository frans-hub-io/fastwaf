//! gRPC streams of a gRPC route.

use std::sync::Arc;

use fastwaf_core::{
    BodySession, CompileError, CompiledDetector, Decoded, Detector, Feature, FieldRef, Findings,
    InspectError, RouteKind, TxView,
};
use fastwaf_ir::{ExtensionIr, ExtensionRef, FailureMode, MediaRange, UnmappedAction};

use super::*;
use crate::testutil::snapshot_plugins;

/// Every part is one message.
struct Messages;

impl Detector for Messages {
    fn id(&self) -> &'static str {
        GRPC
    }
    fn feature(&self) -> Option<Feature> {
        None
    }
    fn compile(&self, _: &serde_json::Value) -> Result<Box<dyn CompiledDetector>, CompileError> {
        Ok(Box::new(Messages))
    }
}

impl CompiledDetector for Messages {
    fn media_types(&self) -> &[MediaRange] {
        &[]
    }
    fn inspect_field(&self, _: &FieldRef<'_>, _: &mut Findings) {}
    fn inspect_body(&self, _: &[u8], _: &TxView<'_>, _: &mut Findings) -> Result<(), InspectError> {
        Ok(())
    }
    fn decodes_bodies(&self) -> bool {
        true
    }
    fn begin_body(&self, _: &TxView<'_>, _: Option<&MediaRange>) -> Option<Box<dyn BodySession>> {
        Some(Box::new(Messages))
    }
}

impl BodySession for Messages {
    fn feed(&mut self, data: &[u8], _: bool, out: &mut Decoded) -> Result<(), InspectError> {
        out.field("/message", data.to_vec());
        Ok(())
    }
    fn unbounded_stream(&self) -> bool {
        true
    }
}

async fn call(decode: bool) -> (EmbeddedWaf, Inspection, HeadDecision) {
    let mut cfg = DataPlaneConfig::default();
    cfg.audit.stdout = false;
    let mut registry = PluginRegistry::new();
    registry.detectors.push(Arc::new(Messages));
    let (snapshot, _) = snapshot_plugins(
        UnmappedAction::FailClosed,
        FailureMode::FailClosed,
        &registry,
        |b, ir| {
            assert_eq!(ir.body.mode, BodyMode::BufferedPartial);
            ir.body.max_body_bytes = 1024;
            if decode {
                let digest = b
                    .add_extension(&ExtensionIr {
                        plugin: GRPC.into(),
                        version: 1,
                        config: serde_json::json!({}),
                    })
                    .expect("extension");
                ir.extensions.push(ExtensionRef {
                    plugin: GRPC.into(),
                    digest,
                });
            }
        },
    );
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
        assert!(matches!(d, BodyDecision::Continue), "{d:?}");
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
