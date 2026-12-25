#![allow(missing_docs)]

mod common;
#[path = "common/pki.rs"]
mod pki;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use fastwaf_core::Digest;
use fastwaf_gw_model::ir::{L4Protocol, RouteKindIr};
use fastwaf_gw_proxy::PodIdentity;
use fastwaf_snapshot::codec::{chunks, compress};
use fastwaf_snapshot::proto::controller_message::Msg as C;
use fastwaf_snapshot::proto::data_plane_message::Msg as D;
use fastwaf_snapshot::proto::snapshot_sink_client::SnapshotSinkClient;
use fastwaf_snapshot::proto::{
    Applied, ControllerMessage, DataPlaneMessage, Fetch, Hello, HelloAck, Offer,
};
use fastwaf_snapshot::{ClientTls, Manifest, ObjectKind, TlsFiles};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Streaming;

const SAN: &str = "controller.example.com";

struct Raw {
    tx: mpsc::Sender<ControllerMessage>,
    rx: Streaming<DataPlaneMessage>,
    ack: HelloAck,
}

impl Raw {
    async fn open(addr: SocketAddr, client: &str, epoch: u64) -> Result<Raw, tonic::Status> {
        let d = certs_dir();
        let files = TlsFiles::new(
            d.join(format!("{client}.crt")),
            d.join(format!("{client}.key")),
            d.join("ca.crt"),
        );
        Self::open_with(addr, files, epoch).await
    }

    async fn open_with(
        addr: SocketAddr,
        files: TlsFiles,
        epoch: u64,
    ) -> Result<Raw, tonic::Status> {
        let tls = ClientTls::new(files, "gw-proxy.example.com", Duration::from_secs(60)).unwrap();
        let channel = tls
            .endpoint(addr)
            .unwrap()
            .connect()
            .await
            .map_err(|e| tonic::Status::unavailable(format!("{e:?}")))?;
        let mut client = SnapshotSinkClient::new(channel);
        let (tx, rx) = mpsc::channel(64);
        tx.send(ControllerMessage::new(C::Hello(Hello {
            epoch,
            controller_version: "test".into(),
            formats: vec![2],
        })))
        .await
        .unwrap();
        let mut rx = client.sync(ReceiverStream::new(rx)).await?.into_inner();
        match rx.message().await? {
            Some(DataPlaneMessage {
                msg: Some(D::HelloAck(ack)),
            }) => Ok(Raw { tx, rx, ack }),
            other => panic!("expected HelloAck, got {other:?}"),
        }
    }

    async fn send(&self, m: C) {
        self.tx.send(ControllerMessage::new(m)).await.unwrap();
    }

    async fn next(&mut self) -> D {
        match tokio::time::timeout(Duration::from_secs(10), self.rx.message()).await {
            Ok(Ok(Some(DataPlaneMessage { msg: Some(m) }))) => m,
            other => panic!("no message: {other:?}"),
        }
    }

    async fn need(&mut self) -> Vec<Digest> {
        match self.next().await {
            D::Need(n) => n.digests.iter().map(|d| d.parse().unwrap()).collect(),
            other => panic!("expected Need, got {other:?}"),
        }
    }

    async fn applied(&mut self) -> Applied {
        match self.next().await {
            D::Applied(a) => a,
            other => panic!("expected Applied, got {other:?}"),
        }
    }

    async fn push(
        &mut self,
        m: &Manifest,
        objects: &HashMap<Digest, Arc<[u8]>>,
    ) -> (Vec<Digest>, Applied) {
        self.send(C::Offer(Offer {
            manifest_json: m.to_canonical_bytes().unwrap(),
        }))
        .await;
        let need = self.need().await;
        for d in &need {
            for c in chunks(d, &compress(&objects[d])) {
                self.send(C::Chunk(c)).await;
            }
        }
        (need, self.applied().await)
    }
}

async fn start() -> (
    fastwaf_gw_proxy::Proxy,
    fastwaf_gw_proxy::sink::GatewaySink,
    fastwaf_snapshot::SinkServer,
) {
    start_with(certs_dir().join("ca.crt")).await
}

async fn start_with(
    client_ca: std::path::PathBuf,
) -> (
    fastwaf_gw_proxy::Proxy,
    fastwaf_gw_proxy::sink::GatewaySink,
    fastwaf_snapshot::SinkServer,
) {
    let (proxy, _) = start_proxy();
    let d = certs_dir();
    let listener = tokio::net::TcpListener::bind((LOCAL, 0)).await.unwrap();
    let (sink, server) = fastwaf_gw_proxy::serve_snapshot_sink(
        &proxy,
        &PodIdentity {
            name: "gw-0".into(),
            uid: "uid-0".into(),
        },
        listener,
        TlsFiles::new(d.join("sink.crt"), d.join("sink.key"), client_ca),
        SAN,
    )
    .await
    .unwrap();
    (proxy, sink, server)
}

fn tls_world(be: SocketAddr, port: u16) -> (World, Digest) {
    let mut w = World::new();
    let e = w.endpoints("echo", be);
    let c = w.cert("a");
    w.listener(1, "tls", port, L4Protocol::Tls);
    w.terminate(1, vec![c]);
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    (w, c)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keys_are_delivered_once_never_advertised_never_served() {
    let (proxy, sink, server) = start().await;
    let addr = server.local_addr();
    let be = backend(None).await;
    let port = free_port();
    let (mut w, cert) = tls_world(be.addr, port);
    let login = w.login_credentials("login-secret");

    let mut raw = Raw::open(addr, "controller", 1).await.unwrap();
    assert_eq!(raw.ack.formats, vec![2]);
    assert!(raw.ack.current.is_none());
    assert!(
        !proxy.ctx.ready(),
        "not ready and nothing bound before the first snapshot"
    );
    let (m, o) = w.seal();
    let (need, applied) = raw.push(&m, &o).await;
    assert!(applied.ok, "{:?}", applied.errors);
    assert!(applied.errors.is_empty());
    assert!(need.contains(&cert) && need.contains(&login));
    assert_eq!(need.len(), m.objects.len());
    assert!(proxy.ctx.ready());
    let mut t = tls_connect(port, "a.example.com", client_config(None))
        .await
        .unwrap();
    assert!(echo_roundtrip(&mut t, b"via the sink").await);

    let cached = sink.cached();
    assert!(
        !cached.contains(&cert) && !cached.contains(&login),
        "secret objects are not in the object cache"
    );
    assert_eq!(cached.len(), m.objects.len() - 2);

    let mut raw2 = Raw::open(addr, "controller", 1).await.unwrap();
    let advertised: Vec<Digest> = raw2.ack.cached.iter().map(|d| d.parse().unwrap()).collect();
    assert!(
        !advertised.contains(&cert) && !advertised.contains(&login),
        "HelloAck.cached never lists a secret"
    );
    assert_eq!(
        raw2.ack.current.as_ref().unwrap().digest,
        m.digest.to_string()
    );
    let endpoints = m
        .objects
        .iter()
        .find(|r| r.kind == ObjectKind::GwEndpoints)
        .unwrap()
        .digest;
    raw2.send(C::Fetch(Fetch {
        digests: vec![cert.to_string(), login.to_string(), endpoints.to_string()],
    }))
    .await;
    for secret in [cert, login] {
        match raw2.next().await {
            D::Chunk(c) => {
                assert_eq!(c.digest, secret.to_string());
                assert!(
                    c.data.is_empty() && c.last,
                    "a fetch of a secret gets the unavailable chunk"
                );
            }
            other => panic!("{other:?}"),
        }
    }
    match raw2.next().await {
        D::Chunk(c) => {
            assert_eq!(c.digest, endpoints.to_string());
            assert!(!c.data.is_empty());
        }
        other => panic!("{other:?}"),
    }

    w.settings.drain.window_ms = 2000;
    let (m2, o2) = w.seal();
    let (need2, applied2) = raw2.push(&m2, &o2).await;
    assert!(applied2.ok);
    assert!(
        !need2.contains(&cert) && !need2.contains(&login),
        "the key store already holds them"
    );
    assert_eq!(need2.len(), 1, "only the changed settings object");

    let stats = sink.stats();
    assert_eq!(stats.secrets_received, 2);
    assert_eq!(stats.fetch_unavailable, 2);
    assert_eq!(stats.applied_ok, 2);
    assert!(echo_roundtrip(&mut t, b"open session kept").await);
    let text = proxy.ctx.metrics.render();
    assert!(!text.contains("PRIVATE KEY") && !text.contains("login-secret"));
    assert!(!format!("{:?}", proxy.ctx.keys).contains("PRIVATE"));
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bind_failures_come_back_in_applied_and_bad_offers_keep_last_good() {
    let (proxy, _sink, server) = start().await;
    let addr = server.local_addr();
    let be = backend(None).await;
    let taken = std::net::TcpListener::bind((LOCAL, 0)).unwrap();
    let busy = taken.local_addr().unwrap().port();
    let free = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "ok", free, L4Protocol::Tcp);
    w.listener(2, "busy", busy, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.route(2, RouteKindIr::Tcp, &[2], &[(e, 1)], &[]);
    let mut raw = Raw::open(addr, "controller", 1).await.unwrap();
    let (m, o) = w.seal();
    let (_, applied) = raw.push(&m, &o).await;
    assert!(applied.ok, "the snapshot is current");
    assert_eq!(applied.errors.len(), 1);
    assert_eq!(applied.errors[0].code, "bind");
    assert!(!proxy.ctx.ready());

    let mut bad = w.clone();
    bad.route(3, RouteKindIr::Tcp, &[7], &[(e, 1)], &[]);
    let (mb, ob) = bad.seal();
    let (_, applied) = raw.push(&mb, &ob).await;
    assert!(!applied.ok);
    assert_eq!(applied.errors[0].code, "compile");
    assert_eq!(
        proxy.ctx.store.load().unwrap().manifest.digest,
        m.digest,
        "last good kept"
    );
    let mut s = connect(free).await;
    assert!(echo_roundtrip(&mut s, b"last good serves").await);

    w.sequence = bad.sequence;
    w.listener_mut(2).port = free_port();
    let (m3, o3) = w.seal();
    let (_, applied) = raw.push(&m3, &o3).await;
    assert!(applied.ok && applied.errors.is_empty());
    assert!(proxy.ctx.ready());
    drop(taken);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshots_of_another_gateway_are_refused_and_their_keys_dropped() {
    let (proxy, _) = start_proxy();
    let d = certs_dir();
    let listener = tokio::net::TcpListener::bind((LOCAL, 0)).await.unwrap();
    let (sink, server) = fastwaf_gw_proxy::serve_gateway_sink(
        &proxy,
        &PodIdentity {
            name: "gw-0".into(),
            uid: "uid-0".into(),
        },
        Some(fastwaf_gw_proxy::GatewayIdentity {
            namespace: "iot".into(),
            name: "edge".into(),
            uid: "00000000-0000-0000-0000-000000000001".into(),
        }),
        listener,
        TlsFiles::new(d.join("sink.crt"), d.join("sink.key"), d.join("ca.crt")),
        SAN,
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    let be = backend(None).await;
    let port = free_port();
    let mut raw = Raw::open(addr, "controller", 1).await.unwrap();

    for (ns, name, uid) in [
        ("iot", "other", "00000000-0000-0000-0000-000000000001"),
        ("app", "edge", "00000000-0000-0000-0000-000000000001"),
        ("iot", "edge", "00000000-0000-0000-0000-000000000002"),
    ] {
        let (mut w, cert) = tls_world(be.addr, port);
        w.settings.gateway.namespace = ns.into();
        w.settings.gateway.name = name.into();
        w.settings.gateway.uid = uid.into();
        let (m, o) = w.seal();
        let (_, applied) = raw.push(&m, &o).await;
        assert!(!applied.ok, "{ns}/{name} {uid} applied");
        assert_eq!(applied.errors[0].code, "gateway", "{:?}", applied.errors);
        assert!(proxy.ctx.store.load().is_none());
        assert!(
            !proxy.ctx.keys.contains(&cert),
            "the refused offer's key is dropped"
        );
        assert!(proxy.ctx.keys.is_empty());
    }

    let (mut w, cert) = tls_world(be.addr, port);
    w.settings.gateway.generation = 5;
    w.sequence = 10;
    let (m, o) = w.seal();
    let (_, applied) = raw.push(&m, &o).await;
    assert!(applied.ok, "{:?}", applied.errors);
    assert!(proxy.ctx.keys.contains(&cert));
    let mut t = tls_connect(port, "a.example.com", client_config(None))
        .await
        .unwrap();
    assert!(echo_roundtrip(&mut t, b"own gateway").await);

    w.settings.gateway.generation = 4;
    w.settings.drain.window_ms = 3000;
    let (m2, o2) = w.seal();
    let (_, applied) = raw.push(&m2, &o2).await;
    assert!(!applied.ok);
    assert_eq!(applied.errors[0].code, "gateway");
    assert!(
        applied.errors[0].message.contains("generation 4"),
        "{:?}",
        applied.errors
    );
    assert_eq!(proxy.ctx.store.load().unwrap().manifest.digest, m.digest);
    assert!(echo_roundtrip(&mut t, b"last good serves").await);
    assert!(sink.stats().applied_error >= 4);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pusher_for_another_gateway_name_cannot_connect() {
    let (_proxy, sink, server) = start().await;
    let d = certs_dir();
    let files = || {
        TlsFiles::new(
            d.join("controller.crt"),
            d.join("controller.key"),
            d.join("ca.crt"),
        )
    };
    let other = ClientTls::new(
        files(),
        "00000000-0000-0000-0000-000000000002.gateway.gw-proxy.example.com",
        Duration::from_secs(60),
    )
    .unwrap();
    let refused = other.endpoint(server.local_addr()).unwrap().connect().await;
    assert!(
        refused.is_err(),
        "the server certificate does not carry the name this pusher expects"
    );
    let own = ClientTls::new(files(), "gw-proxy.example.com", Duration::from_secs(60)).unwrap();
    assert!(
        own.endpoint(server.local_addr())
            .unwrap()
            .connect()
            .await
            .is_ok()
    );
    assert_eq!(sink.stats().streams, 0);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_controller_identity_may_sync() {
    let (_proxy, sink, server) = start().await;
    let addr = server.local_addr();
    let r = Raw::open(addr, "sink", 1).await;
    assert!(
        r.is_err(),
        "a certificate without the controller SAN is refused"
    );
    let ok = Raw::open(addr, "controller", 5).await.unwrap();
    assert!(
        Raw::open(addr, "controller", 4).await.is_err(),
        "older epoch refused"
    );
    drop(ok);
    assert!(sink.stats().refused >= 1);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_ends_when_the_controller_certificate_expires() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("controller-expiry-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pki = pki::ClientPki::new();
    std::fs::write(dir.join("ca.crt"), pki.root_pem()).unwrap();
    let files = |name: &str, not_after: u64| {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = pki.issue_named(&key, name, &[SAN.to_owned()], not_after);
        let (crt, key) = (
            dir.join(format!("{name}.crt")),
            dir.join(format!("{name}.key")),
        );
        std::fs::write(&crt, &cert.leaf_pem).unwrap();
        std::fs::write(&key, &cert.key_pem).unwrap();
        TlsFiles::new(crt, key, certs_dir().join("ca.crt"))
    };
    let (_proxy, _sink, server) = start_with(dir.join("ca.crt")).await;
    let addr = server.local_addr();

    let end = pki::now_s() + 4;
    let mut short = Raw::open_with(addr, files("short", end), 1).await.unwrap();
    let status = tokio::time::timeout(Duration::from_secs(10), short.rx.message())
        .await
        .expect("the stream ends with the certificate")
        .unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unauthenticated, "{status:?}");
    assert!(pki::now_s() >= end, "not before");

    let mut long = Raw::open_with(addr, files("long", pki::NEVER), 2)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), long.rx.message())
            .await
            .is_err(),
        "a stream with a valid certificate stays"
    );
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pusher_keeps_bind_errors_of_a_successful_apply_as_warnings() {
    let (proxy, _sink, server) = start().await;
    let addr = server.local_addr();
    let be = backend(None).await;
    let taken = std::net::TcpListener::bind((LOCAL, 0)).unwrap();
    let busy = taken.local_addr().unwrap().port();
    let free = free_port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "ok", free, L4Protocol::Tcp);
    w.listener(2, "busy", busy, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.route(2, RouteKindIr::Tcp, &[2], &[(e, 1)], &[]);
    let d = certs_dir();
    let tls = ClientTls::new(
        TlsFiles::new(
            d.join("controller.crt"),
            d.join("controller.key"),
            d.join("ca.crt"),
        ),
        "gw-proxy.example.com",
        Duration::from_secs(60),
    )
    .unwrap();
    let mut config = fastwaf_snapshot::pusher::PusherConfig::new(1);
    config.formats = vec![2];
    let pusher = fastwaf_snapshot::SnapshotPusher::new(config, tls);
    pusher.set_pods([fastwaf_snapshot::pusher::PodEndpoint {
        name: "gw-0".into(),
        addr,
    }]);
    let (m, o) = w.seal();
    pusher.publish(m.clone(), &o).await.unwrap();
    eventually("applied with a warning", Duration::from_secs(10), || {
        pusher.pods().iter().any(|p| {
            p.current.is_some_and(|c| c.2 == m.digest)
                && p.failure.is_none()
                && p.warnings.iter().any(|e| e.code == "bind")
        })
    })
    .await;
    let warning = pusher.pods()[0].warnings[0].clone();
    assert_eq!(warning.object, "listener/2");
    assert!(!proxy.ctx.ready());

    w.listener_mut(2).port = free_port();
    let (m2, o2) = w.seal();
    pusher.publish(m2.clone(), &o2).await.unwrap();
    eventually("warnings cleared", Duration::from_secs(10), || {
        pusher
            .pods()
            .iter()
            .any(|p| p.current.is_some_and(|c| c.2 == m2.digest) && p.warnings.is_empty())
    })
    .await;
    assert!(proxy.ctx.ready());
    drop(taken);
    server.shutdown().await;
}

fn test_pusher(addr: SocketAddr) -> fastwaf_snapshot::SnapshotPusher {
    let d = certs_dir();
    let tls = ClientTls::new(
        TlsFiles::new(
            d.join("controller.crt"),
            d.join("controller.key"),
            d.join("ca.crt"),
        ),
        "gw-proxy.example.com",
        Duration::from_secs(60),
    )
    .unwrap();
    let mut config = fastwaf_snapshot::pusher::PusherConfig::new(1);
    config.formats = vec![2];
    let pusher = fastwaf_snapshot::SnapshotPusher::new(config, tls);
    pusher.set_pods([fastwaf_snapshot::pusher::PodEndpoint {
        name: "gw-0".into(),
        addr,
    }]);
    pusher
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bind_retry_clears_the_pod_warning_without_a_new_snapshot() {
    let (proxy, _sink, server) = start().await;
    let addr = server.local_addr();
    let be = backend(None).await;
    let taken = std::net::TcpListener::bind((LOCAL, 0)).unwrap();
    let busy = taken.local_addr().unwrap().port();
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "ok", free_port(), L4Protocol::Tcp);
    w.listener(2, "busy", busy, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    w.route(2, RouteKindIr::Tcp, &[2], &[(e, 1)], &[]);
    let (m, o) = w.seal();
    let pusher = test_pusher(addr);
    pusher.publish(m.clone(), &o).await.unwrap();
    eventually("applied with a warning", Duration::from_secs(10), || {
        pusher.pods().iter().any(|p| {
            p.current.is_some_and(|c| c.2 == m.digest)
                && p.warnings.iter().any(|e| e.object == "listener/2")
        })
    })
    .await;
    let offers = pusher.pods()[0].offers;
    drop(pusher);

    let restarted = test_pusher(addr);
    restarted.publish(m.clone(), &o).await.unwrap();
    eventually(
        "a new controller stream learns the warning unasked",
        Duration::from_secs(10),
        || {
            restarted.pods().iter().any(|p| {
                p.current.is_some_and(|c| c.2 == m.digest)
                    && p.warnings.iter().any(|e| e.object == "listener/2")
            })
        },
    )
    .await;
    assert_eq!(restarted.pods()[0].offers, 0, "the pod already serves m");
    assert!(!proxy.ctx.ready());

    drop(taken);
    eventually(
        "the retry binds and the warning clears without a new snapshot",
        Duration::from_secs(10),
        || {
            restarted
                .pods()
                .iter()
                .any(|p| p.current.is_some_and(|c| c.2 == m.digest) && p.warnings.is_empty())
        },
    )
    .await;
    assert_eq!(restarted.pods()[0].offers, 0);
    assert!(offers >= 1);
    assert!(proxy.ctx.ready());
    let mut s = connect(busy).await;
    assert!(echo_roundtrip(&mut s, b"bound by the retry").await);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_in_sync_controller_stream_keeps_the_snapshot_age_low_without_changes() {
    let (_proxy, sink, server) = start().await;
    let addr = server.local_addr();
    let be = backend(None).await;
    let mut w = World::new();
    let e = w.endpoints("echo", be.addr);
    w.listener(1, "ok", free_port(), L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    let mut raw = Raw::open(addr, "controller", 1).await.unwrap();
    assert_eq!(sink.last_confirmed_ms(), 0, "nothing applied yet");
    let (m, o) = w.seal();
    let (_, applied) = raw.push(&m, &o).await;
    assert!(applied.ok);
    let applied_at = sink.last_apply_ms();
    assert_eq!(sink.last_confirmed_ms(), applied_at);

    tokio::time::sleep(Duration::from_millis(30)).await;
    raw.send(C::Ping(Default::default())).await;
    assert!(matches!(raw.next().await, D::Pong(_)));
    let pinged = sink.last_confirmed_ms();
    assert!(
        pinged > applied_at,
        "a ping on a stream whose last offer applied confirms the snapshot"
    );
    assert_eq!(sink.last_apply_ms(), applied_at, "nothing was applied");

    tokio::time::sleep(Duration::from_millis(30)).await;
    let (need, applied) = raw.push(&m, &o).await;
    assert!(applied.ok && need.is_empty(), "the same digest is a no-op");
    assert!(sink.last_confirmed_ms() > pinged, "a no-op offer confirms");
    assert_eq!(sink.last_apply_ms(), applied_at);

    let mut bad = w.clone();
    bad.route(3, RouteKindIr::Tcp, &[7], &[(e, 1)], &[]);
    let (mb, ob) = bad.seal();
    let (_, applied) = raw.push(&mb, &ob).await;
    assert!(!applied.ok);
    let failed_at = sink.last_confirmed_ms();
    tokio::time::sleep(Duration::from_millis(30)).await;
    raw.send(C::Ping(Default::default())).await;
    assert!(matches!(raw.next().await, D::Pong(_)));
    assert_eq!(
        sink.last_confirmed_ms(),
        failed_at,
        "after a failed offer the pod runs an older snapshot than the controller's: pings do not confirm it"
    );
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn superseded_objects_leave_the_object_cache() {
    let (_proxy, sink, server) = start().await;
    let be = backend(None).await;
    let port = free_port();
    let (mut w, _) = tls_world(be.addr, port);
    let mut raw = Raw::open(server.local_addr(), "controller", 1)
        .await
        .unwrap();
    let (m, o) = w.seal();
    let (_, applied) = raw.push(&m, &o).await;
    assert!(applied.ok, "{:?}", applied.errors);
    let current = m.objects.len() - 1;
    assert_eq!(sink.cache_usage().1, current);
    let mut held = Vec::new();
    for i in 0..20 {
        w.settings.drain.window_ms = 2000 + i;
        let (m, o) = w.seal();
        let (need, applied) = raw.push(&m, &o).await;
        assert!(applied.ok, "{:?}", applied.errors);
        assert_eq!(need.len(), 1, "only the new settings object");
        held.push(sink.cache_usage().1);
    }
    eprintln!("NUMBERS object cache: objects held after each of 20 applies: {held:?}");
    assert!(
        held.iter().all(|n| *n == current + 1),
        "the current manifest's objects and the one superseded settings object: {held:?}"
    );
    w.settings.drain.window_ms = 2017;
    let (m, o) = w.seal();
    let (need, applied) = raw.push(&m, &o).await;
    assert!(applied.ok, "{:?}", applied.errors);
    assert_eq!(
        need.len(),
        1,
        "a settings object three manifests old was dropped and is sent again"
    );
    w.settings.drain.window_ms = 2019;
    let (m, o) = w.seal();
    let (need, applied) = raw.push(&m, &o).await;
    assert!(applied.ok, "{:?}", applied.errors);
    assert!(
        need.is_empty(),
        "the previous manifest's objects stay cached"
    );
    server.shutdown().await;
}

struct Events;

impl fastwaf_dataplane::PeerService for Events {
    fn id(&self) -> &'static str {
        "events"
    }
    fn feature(&self) -> Option<fastwaf_core::Feature> {
        None
    }
    fn methods(&self) -> &[(&'static str, fastwaf_dataplane::PeerIdentity)] {
        &[(
            "/test.Events/Watch",
            fastwaf_dataplane::PeerIdentity::Console,
        )]
    }
    fn routes(&self, _: &fastwaf_dataplane::PeerContext, _: &mut tonic::service::RoutesBuilder) {}
}

#[tokio::test]
async fn plugin_services_are_served_with_their_configuration() {
    let waf = |plugin: &str| fastwaf_gw_proxy::WafOptions {
        services: vec![std::sync::Arc::new(Events)],
        config: fastwaf_dataplane::DataPlaneConfig {
            plugins: [(plugin.to_owned(), serde_json::json!({}))].into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let pod = fastwaf_gw_proxy::PodIdentity::default();
    let start = |plugin| {
        fastwaf_gw_proxy::Proxy::new(fastwaf_gw_proxy::ProxyOptions {
            waf: waf(plugin),
            ..Default::default()
        })
    };
    let extras = start("events").ctx.http.listener_extras(&pod).unwrap();
    assert_eq!(extras.len(), 1);
    assert_eq!(extras[0].methods[0].0, "/test.Events/Watch");
    let refused = start("other").ctx.http.listener_extras(&pod);
    assert!(refused.unwrap_err().to_string().contains("plugins.other"));
}
