//! `SnapshotSink.Sync` over real TCP and mTLS on 127.0.0.1 (contract §5.2–§5.5, §10.3).

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use fastwaf_core::Digest;
use fastwaf_ir::PolicyIr;
use fastwaf_snapshot::codec::{chunks, compress};
use fastwaf_snapshot::proto::controller_message::Msg as C;
use fastwaf_snapshot::proto::data_plane_message::Msg as D;
use fastwaf_snapshot::proto::{Fetch, ObjectChunk, Offer, Ping};
use fastwaf_snapshot::{PodEndpoint, Programmed, PublishError};
use tonic::Code;

fn endpoint(pod: &Pod) -> PodEndpoint {
    PodEndpoint {
        name: "pod-a".into(),
        addr: pod.addr,
    }
}

fn digest_of(pod: &Pod) -> Option<Digest> {
    pod.service.store().load().map(|s| s.manifest.digest)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_sync_to_an_empty_pod() {
    let pod = start_pod("pod-a").await;
    let pusher = pusher(1);
    let snap = snapshot(1, 1, 0);
    assert_eq!(pusher.status(&snap.route), Programmed::NoDataPlane);
    pusher.set_pods([endpoint(&pod)]);
    eventually("stream", || pusher.pods()[0].connected).await;
    assert_eq!(
        pusher.status(&snap.route),
        Programmed::Pending {
            pods: vec!["pod-a".into()]
        }
    );
    let info = pusher.pods()[0].info.clone().unwrap();
    assert_eq!(info.pod_name, "pod-a");
    assert_eq!(info.pod_uid, "uid-pod-a");
    assert_eq!(info.edition, "community");
    assert_eq!(info.formats, vec![1]);
    assert!(info.cached.is_empty());
    let source = pod.service.source();
    assert!(!source.is_ready());
    assert!(source.load().is_none());

    pusher
        .publish(snap.manifest.clone(), &snap.objects)
        .await
        .unwrap();
    tokio::time::timeout(WAIT, source.wait_ready())
        .await
        .unwrap();
    assert_eq!(digest_of(&pod), Some(snap.manifest.digest));
    eventually("programmed", || pusher.programmed(&snap.route)).await;
    assert!(pusher.programmed(&snap.baseline));
    let status = &pusher.pods()[0];
    let need: HashSet<Digest> = status.last_need.iter().copied().collect();
    assert_eq!(need, snap.objects.keys().copied().collect());
    assert_eq!(status.objects_sent, 5);
    let stats = pod.service.stats();
    assert_eq!(
        (
            stats.objects_received,
            stats.applied_ok,
            stats.applied_error
        ),
        (5, 1, 0)
    );
    assert_eq!(pod.service.cached().len(), 5);
    let loaded = source.load().unwrap();
    assert!(loaded.policy(&snap.route).is_some());
    assert_eq!(pod.service.open_streams(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn second_manifest_sends_only_changed_objects() {
    let pod = start_pod("pod-a").await;
    let pusher = pusher(1);
    pusher.set_pods([endpoint(&pod)]);
    let first = snapshot(1, 1, 0);
    pusher
        .publish(first.manifest.clone(), &first.objects)
        .await
        .unwrap();
    eventually("first", || pusher.programmed(&first.route)).await;
    let before = pod.service.store().load().unwrap();

    let second = snapshot(1, 2, 1);
    assert_ne!(first.route, second.route);
    assert_eq!(first.baseline, second.baseline);
    pusher
        .publish(second.manifest.clone(), &second.objects)
        .await
        .unwrap();
    eventually("second", || pusher.programmed(&second.route)).await;
    assert!(!pusher.programmed(&first.route));
    assert_eq!(digest_of(&pod), Some(second.manifest.digest));
    let need: HashSet<Digest> = pusher.pods()[0].last_need.iter().copied().collect();
    assert_eq!(
        need,
        HashSet::from([second.route, second.manifest.bindings])
    );
    assert_eq!(pod.service.stats().objects_received, 7);
    assert_eq!(pusher.pods()[0].objects_sent, 7);
    let after = pod.service.store().load().unwrap();
    assert!(
        Arc::ptr_eq(&before.unmapped, &after.unmapped),
        "unchanged baseline policy is reused, not recompiled"
    );
    assert_eq!(pod.service.store().stats().generation, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_offer_is_a_noop() {
    let pod = start_pod("pod-a").await;
    let mut c = raw(pod.addr, 1).await;
    let snap = snapshot(1, 1, 0);
    let (need, applied) = c.push(&snap).await;
    assert_eq!(need.len(), 5);
    assert!(applied.ok, "{applied:?}");
    assert_eq!(applied.digest, snap.manifest.digest.to_string());
    let generation = pod.service.store().stats().generation;

    let (need, applied) = c.push(&snap).await;
    assert!(need.is_empty());
    assert!(applied.ok);
    assert_eq!((applied.epoch, applied.sequence), (1, 1));
    assert_eq!(pod.service.store().stats().generation, generation);
    assert_eq!(pod.service.stats().noops, 1);

    let mut again = raw(pod.addr, 1).await;
    assert_eq!(
        again.ack.current.as_ref().map(|c| c.digest.clone()),
        Some(snap.manifest.digest.to_string())
    );
    assert_eq!(again.ack.cached.len(), 5);
    let (need, applied) = again.push(&snap).await;
    assert!(need.is_empty() && applied.ok);
    assert_eq!(pod.service.store().stats().generation, generation);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corrupt_or_failing_snapshots_keep_the_last_good_one() {
    let pod = start_pod("pod-a").await;
    let mut c = raw(pod.addr, 1).await;
    let good = snapshot(1, 1, 0);
    assert!(c.push(&good).await.1.ok);

    let next = snapshot(1, 2, 1);
    c.offer(&next).await;
    let need = c.need().await;
    assert_eq!(need.len(), 2);
    let target = need[0];
    let mut forged = next.objects[&target].to_vec();
    let last = forged.len() - 2;
    forged[last] ^= 1;
    c.send_object(&target, &forged).await;
    let applied = c.applied().await;
    assert!(!applied.ok);
    assert_eq!(applied.errors[0].code, "digest");
    assert_eq!(applied.errors[0].object, target.to_string());
    assert_eq!(applied.digest, next.manifest.digest.to_string());
    assert_eq!(digest_of(&pod), Some(good.manifest.digest));
    assert!(!pod.service.cached().contains(&target));

    let other = need[1];
    c.send_object(&other, &next.objects[&other]).await;
    c.send(C::Ping(Ping {})).await;
    assert!(
        matches!(c.next().await.unwrap(), D::Pong(_)),
        "late chunks are ignored"
    );

    c.offer(&next).await;
    let need = c.need().await;
    let z = compress(&next.objects[&need[0]]);
    let mut cs: Vec<ObjectChunk> = chunks(&need[0], &z).collect();
    cs[0].offset = 7;
    c.send(C::Chunk(cs.remove(0))).await;
    let applied = c.applied().await;
    assert!(!applied.ok);
    assert_eq!(applied.errors[0].code, "format");

    c.offer(&next).await;
    let need = c.need().await;
    let mut huge = chunks(&need[0], &z).next().unwrap();
    huge.data = vec![0; (1 << 20) + 1];
    c.send(C::Chunk(huge)).await;
    assert_eq!(c.applied().await.errors[0].code, "budget");

    let mut broken = PolicyIr::with_defaults(Digest::sha256(b"no such rule set"));
    broken.limits.max_headers = 77;
    let mut baseline = PolicyIr::with_defaults(good.rule_set);
    baseline.limits.max_headers = 40;
    let rules = good.objects[&good.rule_set].clone();
    let failing = snapshot_from(
        1,
        3,
        broken,
        baseline,
        vec![(good.rule_set, fastwaf_snapshot::ObjectKind::Ruleset, rules)],
    );
    let (_, applied) = c.push(&failing).await;
    assert!(!applied.ok);
    assert_eq!(applied.errors[0].code, "compile");
    assert_eq!(applied.errors[0].object, failing.route.to_string());
    assert_eq!(digest_of(&pod), Some(good.manifest.digest));

    c.send(C::Offer(Offer {
        manifest_json: b"{\"not\":\"a manifest\"}".to_vec(),
    }))
    .await;
    let applied = c.applied().await;
    assert!(!applied.ok);
    assert_eq!(applied.errors[0].code, "decode");

    let mut tampered = String::from_utf8(next.manifest.to_canonical_bytes().unwrap()).unwrap();
    tampered = tampered.replace("\"sequence\":2", "\"sequence\":9");
    c.send(C::Offer(Offer {
        manifest_json: tampered.into_bytes(),
    }))
    .await;
    assert_eq!(c.applied().await.errors[0].code, "digest");

    let stats = pod.service.stats();
    assert_eq!(stats.applied_ok, 1);
    assert_eq!(stats.applied_error, 6);
    assert!(stats.ignored_chunks >= 1);
    assert_eq!(pod.service.store().stats().generation, 1);
    assert!(pod.service.source().is_ready());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_epochs_and_sequences_are_refused() {
    let pod = start_pod("pod-a").await;
    let mut c = raw(pod.addr, 2).await;
    let snap = snapshot(2, 10, 0);
    assert!(c.push(&snap).await.1.ok);

    let older = snapshot(2, 9, 1);
    c.offer(&older).await;
    let applied = c.applied().await;
    assert!(!applied.ok);
    assert_eq!(applied.errors[0].code, "stale");

    let other_epoch = snapshot(3, 1, 1);
    c.offer(&other_epoch).await;
    assert_eq!(c.applied().await.errors[0].code, "stale");

    let refused = raw_with(pod.addr, files("controller", "ca.crt"), 1)
        .await
        .err()
        .unwrap();
    assert_eq!(refused.code(), Code::FailedPrecondition);
    assert_eq!(digest_of(&pod), Some(snap.manifest.digest));

    let mut newer = raw(pod.addr, 3).await;
    assert_eq!(c.next().await.unwrap_err().code(), Code::Aborted);
    let refused = raw_with(pod.addr, files("controller", "ca.crt"), 2)
        .await
        .err()
        .unwrap();
    assert_eq!(refused.code(), Code::FailedPrecondition);
    let (_, applied) = newer.push(&snapshot(3, 1, 2)).await;
    assert!(applied.ok);
    assert!(pod.service.stats().refused >= 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn second_controller_stream_replaces_the_first() {
    let pod = start_pod("pod-a").await;
    let mut first = raw(pod.addr, 1).await;
    first.send(C::Ping(Ping {})).await;
    assert!(matches!(first.next().await.unwrap(), D::Pong(_)));
    let mut second = raw(pod.addr, 1).await;
    let status = first.next().await.unwrap_err();
    assert_eq!(status.code(), Code::Aborted);
    second.send(C::Ping(Ping {})).await;
    assert!(matches!(second.next().await.unwrap(), D::Pong(_)));
    eventually("one stream", || pod.service.open_streams() == 1).await;
    assert_eq!(pod.service.stats().replaced, 1);
    assert!(second.push(&snapshot(1, 1, 0)).await.1.ok);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pod_restart_recovers() {
    let pod = start_pod("pod-a").await;
    let addr = pod.addr;
    let pusher = pusher(1);
    pusher.set_pods([endpoint(&pod)]);
    let snap = snapshot(1, 1, 0);
    pusher
        .publish(snap.manifest.clone(), &snap.objects)
        .await
        .unwrap();
    eventually("first sync", || pusher.programmed(&snap.route)).await;

    pod.server.shutdown().await;
    eventually("disconnect", || !pusher.pods()[0].connected).await;
    let restarted = start_pod_at(
        "pod-a",
        addr,
        files("server", "ca.crt"),
        Duration::from_secs(60),
    )
    .await;
    tokio::time::timeout(WAIT, restarted.service.source().wait_ready())
        .await
        .unwrap();
    assert_eq!(digest_of(&restarted), Some(snap.manifest.digest));
    eventually("programmed again", || pusher.programmed(&snap.route)).await;
    let status = &pusher.pods()[0];
    assert!(status.connects >= 2);
    assert_eq!(status.last_need.len(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_restart_recovers_frozen_objects_by_fetch() {
    let pod = start_pod("pod-a").await;
    let first = snapshot(1, 1, 0);
    {
        let leader = pusher(1);
        leader.set_pods([endpoint(&pod)]);
        leader
            .publish(first.manifest.clone(), &first.objects)
            .await
            .unwrap();
        eventually("first leader", || leader.programmed(&first.route)).await;
    }
    let frozen = first.rule_set;

    let leader = pusher(2);
    leader.set_pods([endpoint(&pod)]);
    eventually("second leader connected", || leader.pods()[0].connected).await;
    let info = leader.pods()[0].info.clone().unwrap();
    assert!(info.cached.contains(&frozen));
    assert_eq!(
        leader.pods()[0].current.map(|c| c.2),
        Some(first.manifest.digest)
    );
    assert!(
        !leader.programmed(&first.route),
        "objects of an unknown manifest are not assumed"
    );

    let second = snapshot(2, 1, 0);
    let mut rebuilt = second.objects.clone();
    rebuilt.remove(&frozen);
    match leader.publish(second.manifest.clone(), &rebuilt).await {
        Err(PublishError::Missing(missing)) => assert_eq!(missing, vec![frozen]),
        other => panic!("expected Missing, got {other:?}"),
    }
    let unknown = Digest::sha256(b"never existed");
    let recovered = leader.fetch(&[frozen, unknown]).await;
    assert_eq!(recovered.len(), 1);
    assert_eq!(Digest::sha256(&recovered[&frozen]), frozen);
    rebuilt.extend(recovered);
    leader
        .publish(second.manifest.clone(), &rebuilt)
        .await
        .unwrap();
    eventually("second leader programmed", || {
        leader.programmed(&second.route)
    })
    .await;
    assert_eq!(digest_of(&pod), Some(second.manifest.digest));
    assert!(
        leader.pods()[0].last_need.is_empty(),
        "every object was cached"
    );

    let mut c = raw(pod.addr, 2).await;
    c.send(C::Fetch(Fetch {
        digests: vec![unknown.to_string(), "garbage".into()],
    }))
    .await;
    match c.next().await.unwrap() {
        D::Chunk(chunk) => {
            assert_eq!(chunk.digest, unknown.to_string());
            assert!(chunk.last && chunk.data.is_empty() && chunk.offset == 0);
        }
        other => panic!("expected an empty chunk, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_client_identity_is_rejected() {
    let pod = start_pod("pod-a").await;
    for name in ["intruder", "wildcard"] {
        let status = raw_with(pod.addr, files(name, "ca.crt"), 1)
            .await
            .err()
            .unwrap();
        assert_eq!(status.code(), Code::PermissionDenied, "{name}");
    }
    let foreign = raw_with(pod.addr, files("server-ca2", "ca.crt"), 1)
        .await
        .err()
        .unwrap();
    assert_ne!(foreign.code(), Code::Ok);
    let wrong_ca = raw_with(pod.addr, files("controller", "ca2.crt"), 1)
        .await
        .err()
        .unwrap();
    assert_ne!(wrong_ca.code(), Code::Ok);
    assert_eq!(pod.service.store().stats().generation, 0);
    assert_eq!(pod.service.open_streams(), 0);
    assert_eq!(
        pod.service.stats().streams,
        0,
        "denied by the per-call authorization before the service"
    );
    raw(pod.addr, 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_certificate_rotation_is_picked_up() {
    let server_files = copy_files("server-rotation", "server-ca2", "ca.crt");
    let pod = start_pod_at(
        "pod-a",
        "127.0.0.1:0".parse().unwrap(),
        server_files.clone(),
        Duration::from_millis(100),
    )
    .await;
    let pusher = pusher(1);
    pusher.set_pods([endpoint(&pod)]);
    let snap = snapshot(1, 1, 0);
    pusher
        .publish(snap.manifest.clone(), &snap.objects)
        .await
        .unwrap();
    eventually("handshake failure", || {
        pusher.pods()[0].last_error.is_some()
    })
    .await;
    assert!(!pusher.pods()[0].connected);
    assert_eq!(pod.server.tls_generation(), 0);

    replace_files(&server_files, "server", "ca.crt");
    eventually("reload", || pod.server.tls_generation() >= 1).await;
    eventually("programmed after rotation", || {
        pusher.programmed(&snap.route)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_certificate_rotation_is_picked_up() {
    let pod = start_pod("pod-a").await;
    let client_files = copy_files("client-rotation", "intruder", "ca.crt");
    let pusher = pusher_with(1, client_files.clone(), Duration::from_millis(100));
    pusher.set_pods([endpoint(&pod)]);
    let snap = snapshot(1, 1, 0);
    pusher
        .publish(snap.manifest.clone(), &snap.objects)
        .await
        .unwrap();
    eventually("permission denied", || {
        pusher.pods()[0]
            .last_error
            .as_deref()
            .is_some_and(|e| e.contains("PermissionDenied"))
    })
    .await;
    replace_files(&client_files, "controller", "ca.crt");
    eventually("programmed after rotation", || {
        pusher.programmed(&snap.route)
    })
    .await;
    assert_eq!(digest_of(&pod), Some(snap.manifest.digest));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_apply_is_reported_as_apply_failed() {
    let pod = start_pod("pod-a").await;
    let other = start_pod("pod-b").await;
    let pusher = pusher(1);
    pusher.set_pods([
        endpoint(&pod),
        PodEndpoint {
            name: "pod-b".into(),
            addr: other.addr,
        },
    ]);
    let good = snapshot(1, 1, 0);
    pusher
        .publish(good.manifest.clone(), &good.objects)
        .await
        .unwrap();
    eventually("both programmed", || pusher.programmed(&good.route)).await;

    let mut baseline = PolicyIr::with_defaults(good.rule_set);
    baseline.limits.max_headers = 40;
    let rules = good.objects[&good.rule_set].clone();
    let failing = snapshot_from(
        1,
        2,
        PolicyIr::with_defaults(Digest::sha256(b"missing rule set")),
        baseline,
        vec![(good.rule_set, fastwaf_snapshot::ObjectKind::Ruleset, rules)],
    );
    pusher
        .publish(failing.manifest.clone(), &failing.objects)
        .await
        .unwrap();
    eventually("apply failed", || {
        matches!(
            pusher.status(&failing.route),
            Programmed::ApplyFailed { count: 2, .. }
        )
    })
    .await;
    assert_eq!(
        pusher.status(&good.route),
        Programmed::ApplyFailed {
            count: 2,
            first_error: "compile".into()
        }
    );
    assert_eq!(digest_of(&pod), Some(good.manifest.digest));
    assert_eq!(digest_of(&other), Some(good.manifest.digest));

    let fixed = snapshot(1, 3, 5);
    pusher
        .publish(fixed.manifest.clone(), &fixed.objects)
        .await
        .unwrap();
    eventually("recovered", || pusher.programmed(&fixed.route)).await;
    pusher.set_pods([]);
    assert_eq!(pusher.status(&fixed.route), Programmed::NoDataPlane);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observer_sees_every_offer_outcome() {
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&events);
    let mut config = fastwaf_snapshot::SinkConfig::new("pod-a", "uid", CONTROLLER_SAN);
    config.observer = Some(Arc::new(move |e: &fastwaf_snapshot::ApplyEvent| {
        sink.lock()
            .unwrap()
            .push((e.ok, e.noop, e.snapshot.is_some(), e.errors.len()));
    }));
    let pod = start_pod_with(
        config,
        "127.0.0.1:0".parse().unwrap(),
        files("server", "ca.crt"),
        Duration::from_secs(60),
    )
    .await;
    let mut c = raw(pod.addr, 1).await;
    let snap = snapshot(1, 2, 0);
    assert!(c.push(&snap).await.1.ok);
    assert!(c.push(&snap).await.1.ok);
    c.offer(&snapshot(1, 1, 3)).await;
    assert!(!c.applied().await.ok);
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            (true, false, true, 0),
            (true, true, false, 0),
            (false, false, false, 1)
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_epochs_far_above_the_highest_seen_are_refused() {
    let pod = start_pod("pod-a").await;
    let mut c = raw(pod.addr, 5).await;
    assert!(c.push(&snapshot(5, 1, 0)).await.1.ok);
    let far = 5 + fastwaf_snapshot::MAX_EPOCH_STEP + 1;
    let refused = raw_with(pod.addr, files("controller", "ca.crt"), far)
        .await
        .err()
        .unwrap();
    assert_eq!(refused.code(), Code::FailedPrecondition);
    assert!(refused.message().contains("above epoch 5"), "{refused:?}");
    assert_eq!(pod.service.stats().epoch_jumps, 1);
    c.send(C::Ping(Ping {})).await;
    assert!(
        matches!(c.next().await.unwrap(), D::Pong(_)),
        "a refused Hello leaves the open stream alone"
    );
    let mut next = raw(pod.addr, 5 + fastwaf_snapshot::MAX_EPOCH_STEP).await;
    assert!(
        next.push(&snapshot(5 + fastwaf_snapshot::MAX_EPOCH_STEP, 1, 1))
            .await
            .1
            .ok
    );
    let restarted = start_pod("pod-b").await;
    raw(restarted.addr, u64::MAX / 2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_ca_change_closes_open_streams() {
    let server_files = copy_files("client-ca-change", "server", "ca.crt");
    let pod = start_pod_at(
        "pod-a",
        "127.0.0.1:0".parse().unwrap(),
        server_files.clone(),
        Duration::from_millis(100),
    )
    .await;
    let mut c = raw(pod.addr, 1).await;
    assert!(c.push(&snapshot(1, 1, 0)).await.1.ok);
    replace_files(&server_files, "server", "ca2.crt");
    eventually("reload", || pod.server.tls_generation() >= 1).await;
    let status = c.next().await.unwrap_err();
    assert_eq!(status.code(), Code::Unavailable, "{status:?}");
    assert_eq!(pod.service.stats().closed, 1);
    eventually("no open stream", || pod.service.open_streams() == 0).await;
    let again = raw_with(pod.addr, files("controller", "ca.crt"), 1)
        .await
        .err()
        .unwrap();
    assert_ne!(again.code(), Code::Ok);
}

/// A stream authorized under the old client CA that still waits for `Hello` when the CA
/// changes is refused once the `Hello` arrives, and its epoch is not recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_ca_change_refuses_streams_waiting_for_hello() {
    use fastwaf_snapshot::ClientTls;
    use fastwaf_snapshot::proto::snapshot_sink_client::SnapshotSinkClient;
    use fastwaf_snapshot::proto::{ControllerMessage, Hello};
    use tokio_stream::wrappers::ReceiverStream;

    let server_files = copy_files("client-ca-change-pending", "server", "ca.crt");
    let pod = start_pod_at(
        "pod-a",
        "127.0.0.1:0".parse().unwrap(),
        server_files.clone(),
        Duration::from_millis(100),
    )
    .await;
    let tls = ClientTls::new(
        files("controller", "ca.crt"),
        DATAPLANE_NAME,
        Duration::from_secs(60),
    )
    .unwrap();
    let channel = tls.endpoint(pod.addr).unwrap().connect().await.unwrap();
    let mut client = SnapshotSinkClient::new(channel);
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let call = tokio::spawn(async move { client.sync(ReceiverStream::new(rx)).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    replace_files(&server_files, "server", "ca2.crt");
    eventually("reload", || pod.server.tls_generation() >= 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let epoch = 1000;
    tx.send(ControllerMessage::new(C::Hello(Hello {
        epoch,
        controller_version: "test".into(),
        formats: vec![1],
    })))
    .await
    .unwrap();
    let status = call.await.unwrap().expect_err("stream refused");
    assert_eq!(status.code(), Code::Unavailable, "{status:?}");
    assert_eq!(pod.service.open_streams(), 0);
    assert!(!pod.service.store().has_snapshot());
    replace_files(&server_files, "server", "ca.crt");
    eventually("reload back", || pod.server.tls_generation() >= 2).await;
    let mut fresh = raw_with(pod.addr, files("controller", "ca.crt"), 1)
        .await
        .expect("an epoch below the refused Hello is accepted: the refused epoch was not recorded");
    assert!(fresh.push(&snapshot(1, 1, 0)).await.1.ok);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_ends_when_the_client_certificate_expires() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("short-lived-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("openssl")
            .args(args)
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    std::fs::write(dir.join("index.txt"), "").unwrap();
    std::fs::write(dir.join("serial"), "01\n").unwrap();
    std::fs::write(
        dir.join("ca.cnf"),
        format!(
            "[ca]\ndefault_ca = d\n[d]\ndatabase = index.txt\nnew_certs_dir = .\nserial = serial\ndefault_md = sha256\npolicy = p\nunique_subject = no\n[p]\ncommonName = supplied\n[ext]\nbasicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\nextendedKeyUsage = clientAuth\nsubjectAltName = DNS:{CONTROLLER_SAN}\n"
        ),
    )
    .unwrap();
    run(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        "ca.key",
        "-out",
        "ca.crt",
        "-days",
        "1",
        "-subj",
        "/CN=short-lived test CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign",
    ]);
    run(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        "client.key",
        "-out",
        "client.csr",
        "-subj",
        &format!("/CN={CONTROLLER_SAN}"),
    ]);
    let stamp = |offset: i64| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        chrono::DateTime::from_timestamp(now + offset, 0)
            .unwrap()
            .format("%y%m%d%H%M%SZ")
            .to_string()
    };
    run(&[
        "ca",
        "-batch",
        "-config",
        "ca.cnf",
        "-cert",
        "ca.crt",
        "-keyfile",
        "ca.key",
        "-in",
        "client.csr",
        "-out",
        "client.crt",
        "-notext",
        "-extensions",
        "ext",
        "-startdate",
        &stamp(-60),
        "-enddate",
        &stamp(8),
    ]);
    let pod = start_pod_at(
        "pod-a",
        "127.0.0.1:0".parse().unwrap(),
        fastwaf_snapshot::TlsFiles::new(
            certs().join("server.crt"),
            certs().join("server.key"),
            dir.join("ca.crt"),
        ),
        Duration::from_secs(60),
    )
    .await;
    let client = fastwaf_snapshot::TlsFiles::new(
        dir.join("client.crt"),
        dir.join("client.key"),
        certs().join("ca.crt"),
    );
    let mut c = raw_with(pod.addr, client, 1).await.unwrap();
    c.send(C::Ping(Ping {})).await;
    assert!(matches!(c.next().await.unwrap(), D::Pong(_)));
    let status = tokio::time::timeout(Duration::from_secs(30), c.next())
        .await
        .expect("the stream ends at the certificate's notAfter")
        .unwrap_err();
    assert_eq!(status.code(), Code::Unauthenticated, "{status:?}");
    assert_eq!(pod.service.stats().closed, 1);
}
