//! Shared fixtures for the delivery tests: test certificates, snapshots, pods, pushers and a
//! raw controller that speaks the protocol message by message.

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use fastwaf_core::{Digest, RouteKind};
use fastwaf_ir::{
    BindingTableIr, PolicyIr, RouteBindingIr, RuleSet, SettingsIr, TestModeIr, UnmappedAction,
    UnmappedBindingIr, to_canonical_vec,
};
use fastwaf_snapshot::codec::{chunks, compress};
use fastwaf_snapshot::proto::controller_message::Msg as C;
use fastwaf_snapshot::proto::data_plane_message::Msg as D;
use fastwaf_snapshot::proto::snapshot_sink_client::SnapshotSinkClient;
use fastwaf_snapshot::proto::{
    Applied, ControllerMessage, DataPlaneMessage, Hello, HelloAck, Offer,
};
use fastwaf_snapshot::{
    ClientTls, Manifest, ObjectKind, ObjectRef, PusherConfig, SinkConfig, SinkServer,
    SinkServerConfig, SnapshotPusher, SnapshotSinkService, TlsFiles, serve_sink,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Status, Streaming};

pub const CONTROLLER_SAN: &str = "fastwaf-controller.fastwaf-system.svc";
pub const DATAPLANE_NAME: &str = "fastwaf-dataplane.fastwaf-system.svc";
pub const WAIT: Duration = Duration::from_secs(20);

pub fn certs() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/certs")
}

pub fn files(name: &str, ca: &str) -> TlsFiles {
    let dir = certs();
    TlsFiles::new(
        dir.join(format!("{name}.crt")),
        dir.join(format!("{name}.key")),
        dir.join(ca),
    )
}

/// A private copy of a certificate set that a test can rewrite.
pub fn copy_files(test: &str, name: &str, ca: &str) -> TlsFiles {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "{test}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let out = TlsFiles::new(dir.join("tls.crt"), dir.join("tls.key"), dir.join("ca.crt"));
    replace_files(&out, name, ca);
    out
}

/// Overwrites a copied set with another certificate and bumps the modification times.
pub fn replace_files(target: &TlsFiles, name: &str, ca: &str) {
    let src = files(name, ca);
    let later = SystemTime::now() + Duration::from_secs(5);
    for (from, to) in [
        (&src.cert, &target.cert),
        (&src.key, &target.key),
        (&src.ca, &target.ca),
    ] {
        std::fs::copy(from, to).unwrap();
        touch(to, later);
    }
}

fn touch(path: &Path, when: SystemTime) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(when)
        .unwrap();
}

pub async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !f() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A snapshot: two policies (route and baseline) over one empty rule set.
pub struct Snap {
    pub manifest: Manifest,
    pub objects: HashMap<Digest, Arc<[u8]>>,
    pub route: Digest,
    pub baseline: Digest,
    pub rule_set: Digest,
}

pub fn bytes_of<T: serde::Serialize>(v: &T) -> (Digest, Arc<[u8]>) {
    let b = to_canonical_vec(v).unwrap();
    (Digest::sha256(&b), b.into())
}

pub fn snapshot(epoch: u64, sequence: u64, variant: u32) -> Snap {
    let rules = RuleSet {
        name: "crs".into(),
        version: "0".into(),
        rules: vec![],
    };
    let (rule_set, rules_bytes) = bytes_of(&rules);
    let mut route = PolicyIr::with_defaults(rule_set);
    route.limits.max_headers = 50 + variant;
    let mut baseline = PolicyIr::with_defaults(rule_set);
    baseline.limits.max_headers = 40;
    snapshot_from(
        epoch,
        sequence,
        route,
        baseline,
        vec![(rule_set, ObjectKind::Ruleset, rules_bytes)],
    )
}

pub fn snapshot_from(
    epoch: u64,
    sequence: u64,
    route: PolicyIr,
    baseline: PolicyIr,
    extra: Vec<(Digest, ObjectKind, Arc<[u8]>)>,
) -> Snap {
    let (route_d, route_b) = bytes_of(&route);
    let (base_d, base_b) = bytes_of(&baseline);
    let bindings = BindingTableIr {
        routes: vec![RouteBindingIr {
            kind: RouteKind::HttpRoute,
            namespace: "shop".into(),
            name: "orders".into(),
            rule: None,
            policy: route_d,
        }],
        glue: vec![],
        unmapped: UnmappedBindingIr {
            action: UnmappedAction::Baseline,
            policy: Some(base_d),
        },
    };
    let settings = SettingsIr {
        unmapped_action: UnmappedAction::Baseline,
        baseline_policy: base_d,
        allow_sample_permille: 0,
        test_mode: TestModeIr::default(),
        runtime: None,
    };
    let (bind_d, bind_b) = bytes_of(&bindings);
    let (set_d, set_b) = bytes_of(&settings);
    let mut list = vec![
        (set_d, ObjectKind::Settings, set_b),
        (bind_d, ObjectKind::Bindings, bind_b),
        (route_d, ObjectKind::Policy, route_b),
        (base_d, ObjectKind::Policy, base_b),
    ];
    list.extend(extra);
    let rule_set = list
        .iter()
        .find(|o| o.1 == ObjectKind::Ruleset)
        .map_or(Digest::from_bytes([0; 32]), |o| o.0);
    let mut objects = HashMap::new();
    let mut refs = Vec::new();
    for (d, kind, b) in list {
        if objects.contains_key(&d) {
            continue;
        }
        refs.push(ObjectRef {
            digest: d,
            kind,
            format: 1,
            size: b.len() as u64,
            plugin: None,
        });
        objects.insert(d, b);
    }
    let manifest = Manifest {
        format: 1,
        epoch,
        sequence,
        created_at: "2026-12-12T10:00:00Z".parse().unwrap(),
        controller: "0.1.0".into(),
        settings: set_d,
        bindings: bind_d,
        objects: refs,
        digest: Digest::from_bytes([0; 32]),
    }
    .seal()
    .unwrap();
    Snap {
        manifest,
        objects,
        route: route_d,
        baseline: base_d,
        rule_set,
    }
}

pub struct Pod {
    pub service: SnapshotSinkService,
    pub server: SinkServer,
    pub addr: SocketAddr,
}

pub async fn start_pod_at(name: &str, addr: SocketAddr, tls: TlsFiles, reload: Duration) -> Pod {
    let config = SinkConfig::new(name, format!("uid-{name}"), CONTROLLER_SAN);
    start_pod_with(config, addr, tls, reload).await
}

pub async fn start_pod_with(
    config: SinkConfig,
    addr: SocketAddr,
    tls: TlsFiles,
    reload: Duration,
) -> Pod {
    let listener = TcpListener::bind(addr).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let service = SnapshotSinkService::new(config);
    let mut config = SinkServerConfig::new(tls);
    config.reload_interval = reload;
    let server = serve_sink(service.clone(), listener, config).await.unwrap();
    Pod {
        service,
        server,
        addr,
    }
}

pub async fn start_pod(name: &str) -> Pod {
    start_pod_at(
        name,
        "127.0.0.1:0".parse().unwrap(),
        files("server", "ca.crt"),
        Duration::from_secs(60),
    )
    .await
}

pub fn pusher_config(epoch: u64) -> PusherConfig {
    let mut c = PusherConfig::new(epoch);
    c.backoff_initial = Duration::from_millis(50);
    c.backoff_max = Duration::from_millis(400);
    c
}

pub fn pusher_with(epoch: u64, tls: TlsFiles, reload: Duration) -> SnapshotPusher {
    let tls = ClientTls::new(tls, DATAPLANE_NAME, reload).unwrap();
    SnapshotPusher::new(pusher_config(epoch), tls)
}

pub fn pusher(epoch: u64) -> SnapshotPusher {
    pusher_with(
        epoch,
        files("controller", "ca.crt"),
        Duration::from_secs(60),
    )
}

/// A controller driven message by message.
pub struct Raw {
    pub tx: mpsc::Sender<ControllerMessage>,
    pub rx: Streaming<DataPlaneMessage>,
    pub ack: HelloAck,
}

pub async fn raw_with(addr: SocketAddr, tls: TlsFiles, epoch: u64) -> Result<Raw, Status> {
    let tls = ClientTls::new(tls, DATAPLANE_NAME, Duration::from_secs(60)).unwrap();
    let channel = tls
        .endpoint(addr)
        .unwrap()
        .connect()
        .await
        .map_err(|e| Status::unavailable(format!("connect: {e:?}")))?;
    let mut client = SnapshotSinkClient::new(channel)
        .max_decoding_message_size(4 << 20)
        .max_encoding_message_size(4 << 20);
    let (tx, rx) = mpsc::channel(64);
    tx.send(ControllerMessage::new(C::Hello(Hello {
        epoch,
        controller_version: "test".into(),
        formats: vec![1],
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

pub async fn raw(addr: SocketAddr, epoch: u64) -> Raw {
    raw_with(addr, files("controller", "ca.crt"), epoch)
        .await
        .unwrap()
}

impl Raw {
    pub async fn send(&self, msg: C) {
        self.tx.send(ControllerMessage::new(msg)).await.unwrap();
    }

    pub async fn next(&mut self) -> Result<D, Status> {
        match tokio::time::timeout(WAIT, self.rx.message()).await {
            Ok(Ok(Some(DataPlaneMessage { msg: Some(m) }))) => Ok(m),
            Ok(Ok(other)) => Err(Status::unknown(format!("stream gave {other:?}"))),
            Ok(Err(s)) => Err(s),
            Err(_) => panic!("no message from the pod"),
        }
    }

    pub async fn offer(&self, snap: &Snap) {
        self.send(C::Offer(Offer {
            manifest_json: snap.manifest.to_canonical_bytes().unwrap(),
        }))
        .await;
    }

    pub async fn need(&mut self) -> Vec<Digest> {
        match self.next().await.unwrap() {
            D::Need(n) => n.digests.iter().map(|d| d.parse().unwrap()).collect(),
            other => panic!("expected Need, got {other:?}"),
        }
    }

    pub async fn applied(&mut self) -> Applied {
        match self.next().await.unwrap() {
            D::Applied(a) => a,
            other => panic!("expected Applied, got {other:?}"),
        }
    }

    pub async fn send_object(&self, digest: &Digest, bytes: &[u8]) {
        for chunk in chunks(digest, &compress(bytes)) {
            self.send(C::Chunk(chunk)).await;
        }
    }

    /// Offer, answer `Need` with the snapshot's objects, return `Applied`.
    pub async fn push(&mut self, snap: &Snap) -> (Vec<Digest>, Applied) {
        self.offer(snap).await;
        let need = self.need().await;
        for d in &need {
            self.send_object(d, &snap.objects[d]).await;
        }
        (need, self.applied().await)
    }
}
