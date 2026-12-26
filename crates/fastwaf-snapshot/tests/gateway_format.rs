//! Gateway manifests never reach a WAF pod (L4 gateway contract §3.3, three layers): the
//! pusher's format negotiation, `verify()` on the pod and `verify_gateway()` on the gateway side.

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use common::*;
use fastwaf_core::Digest;
use fastwaf_snapshot::proto::Offer;
use fastwaf_snapshot::proto::controller_message::Msg as C;
use fastwaf_snapshot::{
    GATEWAY_MANIFEST_FORMAT, Manifest, ObjectKind, ObjectRef, PodEndpoint, PublishError,
    SUPPORTED_GATEWAY_MANIFEST_FORMATS,
};

struct GatewaySnap {
    manifest: Manifest,
    objects: HashMap<Digest, Arc<[u8]>>,
}

fn gateway_snapshot(epoch: u64, sequence: u64) -> GatewaySnap {
    let list = [
        (ObjectKind::GwSettings, &b"{\"settings\":1}"[..]),
        (
            ObjectKind::GwTopology,
            &b"{\"listeners\":[],\"routes\":[]}"[..],
        ),
        (ObjectKind::GwPolicy, &b"{\"protocol\":\"mqtt\"}"[..]),
    ];
    let mut objects = HashMap::new();
    let mut refs = Vec::new();
    for (kind, bytes) in list {
        let digest = Digest::sha256(bytes);
        refs.push(ObjectRef {
            digest,
            kind,
            format: 1,
            size: bytes.len() as u64,
            plugin: None,
        });
        objects.insert(digest, Arc::from(bytes));
    }
    let manifest = Manifest {
        format: GATEWAY_MANIFEST_FORMAT,
        epoch,
        sequence,
        created_at: "2026-12-19T10:00:00Z".parse().unwrap(),
        controller: "0.1.4".into(),
        settings: refs[0].digest,
        bindings: refs[1].digest,
        objects: refs,
        digest: Digest::from_bytes([0; 32]),
    }
    .seal()
    .unwrap();
    GatewaySnap { manifest, objects }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_pusher_and_waf_pod_have_no_common_format() {
    let pod = start_pod("waf-pod").await;
    let mut config = pusher_config(1);
    config.formats = SUPPORTED_GATEWAY_MANIFEST_FORMATS.to_vec();
    let tls = fastwaf_snapshot::ClientTls::new(
        files("controller", "ca.crt"),
        DATAPLANE_NAME,
        std::time::Duration::from_secs(60),
    )
    .unwrap();
    let pusher = fastwaf_snapshot::SnapshotPusher::new(config, tls);
    let snap = gateway_snapshot(1, 1);
    pusher
        .publish(snap.manifest.clone(), &snap.objects)
        .await
        .unwrap();
    pusher.set_pods([PodEndpoint {
        name: "waf-pod".into(),
        addr: pod.addr,
    }]);
    eventually("negotiation failure", || {
        pusher.pods()[0]
            .last_error
            .as_deref()
            .is_some_and(|e| e.starts_with("no common format"))
    })
    .await;
    let status = &pusher.pods()[0];
    assert_eq!(status.info.as_ref().unwrap().formats, vec![1]);
    assert_eq!(status.offers, 0);
    assert_eq!(status.objects_sent, 0);
    assert!(pod.service.store().load().is_none());
    assert_eq!(pod.service.stats().objects_received, 0);
    assert!(pod.service.cached().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waf_pod_refuses_an_offered_gateway_manifest() {
    let pod = start_pod("waf-pod").await;
    let mut c = raw(pod.addr, 1).await;
    let snap = gateway_snapshot(1, 1);
    c.send(C::Offer(Offer {
        manifest_json: snap.manifest.to_canonical_bytes().unwrap(),
    }))
    .await;
    let applied = c.applied().await;
    assert!(!applied.ok);
    assert!(
        applied.errors[0].message.contains("manifest format 2"),
        "{:?}",
        applied.errors
    );
    assert!(pod.service.store().load().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publish_checks_each_family_with_its_own_rules() {
    let pusher = pusher(1);
    let snap = gateway_snapshot(1, 1);
    pusher
        .publish(snap.manifest.clone(), &snap.objects)
        .await
        .unwrap();

    let mut mixed = snap.manifest.clone();
    mixed.objects[2].kind = ObjectKind::Policy;
    let mixed = mixed.seal().unwrap();
    assert!(matches!(
        pusher.publish(mixed, &snap.objects).await,
        Err(PublishError::Manifest(_))
    ));

    let waf = snapshot(1, 2, 0);
    pusher
        .publish(waf.manifest.clone(), &waf.objects)
        .await
        .unwrap();
    let mut smuggled = waf.manifest.clone();
    smuggled.objects[2].kind = ObjectKind::GwPolicy;
    let smuggled = smuggled.seal().unwrap();
    assert!(matches!(
        pusher.publish(smuggled, &waf.objects).await,
        Err(PublishError::Manifest(_))
    ));
}
