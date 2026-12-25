//! The controller push end to end in process: a `SnapshotPusher` delivers snapshots over mTLS to
//! a running `DataPlane` (`snapshot.source: sink`), and ext_proc decisions follow the pushed
//! policy. A second push changes the decision for new requests while a stream that started on
//! the first snapshot keeps it and completes.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use envoy_types::pb::envoy::config::core::v3::{HeaderMap, HeaderValue};
use envoy_types::pb::envoy::extensions::filters::http::ext_proc::v3::processing_mode::BodySendMode;
use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_client::ExternalProcessorClient;
use envoy_types::pb::envoy::service::ext_proc::v3::processing_request::Request as Req;
use envoy_types::pb::envoy::service::ext_proc::v3::processing_response::Response as Resp;
use envoy_types::pb::envoy::service::ext_proc::v3::{
    HttpBody, HttpHeaders, ProcessingRequest, ProcessingResponse, ProtocolConfiguration,
};
use envoy_types::pb::google::protobuf::{Struct, Value, value::Kind};
use fastwaf_core::{Digest, Mode, PluginRegistry, PolicyKey, RouteKind};
use fastwaf_dataplane::config::NoSnapshotAction;
use fastwaf_dataplane::{DataPlane, DataPlaneConfig, PodIdentity, SnapshotBuilder, SourceKind};
use fastwaf_ir::{
    BindingTableIr, Level, PolicyIr, PolicyOrigin, RouteBindingIr, SettingsIr, TestModeIr,
    UnmappedAction, UnmappedBindingIr,
};
use fastwaf_snapshot::{
    ClientTls, EngineStore, Manifest, PodEndpoint, PusherConfig, SnapshotPusher, TlsFiles,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;

const ROUTE: &str = "httproute/demo/orders/rule/0/match/0/www_example_com";
const DATAPLANE_SAN: &str = "fastwaf-dataplane.fastwaf-system.svc";
const ATTRIBUTES_KEY: &str = "envoy.filters.http.ext_proc";

fn certs() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fastwaf-snapshot/tests/certs")
}

/// A snapshot binding `demo/orders` to the base rules, enforced or in monitor mode.
fn snapshot(sequence: u64, monitor: bool) -> (Manifest, HashMap<Digest, Arc<[u8]>>) {
    let rules = fastwaf_rules::load_rule_set_yaml(
        fastwaf_rules::BASE_RULES_YAML.as_bytes(),
        &fastwaf_rules::LoadLimits::default(),
    )
    .expect("base rules")
    .rule_set;
    let mut b = SnapshotBuilder::new();
    let rules = b.add_rule_set(&rules).expect("rules");
    let mut ir = PolicyIr::with_defaults(rules);
    ir.origins = vec![PolicyOrigin {
        key: PolicyKey::new("demo", "orders-api"),
        uid: "orders-api".into(),
        generation: i64::try_from(sequence).expect("generation"),
        level: Level::Route,
    }];
    if monitor {
        ir.mode = Mode::Monitor;
    }
    let policy = b.add_policy(&ir).expect("policy");
    let baseline = b
        .add_policy(&PolicyIr::with_defaults(rules))
        .expect("baseline");
    b.set_bindings(&BindingTableIr {
        routes: vec![RouteBindingIr {
            kind: RouteKind::HttpRoute,
            namespace: "demo".into(),
            name: "orders".into(),
            rule: None,
            policy,
        }],
        glue: vec![],
        unmapped: UnmappedBindingIr {
            action: UnmappedAction::Baseline,
            policy: Some(baseline),
        },
    })
    .expect("bindings");
    b.set_settings(&SettingsIr {
        unmapped_action: UnmappedAction::Baseline,
        baseline_policy: baseline,
        allow_sample_permille: 0,
        test_mode: TestModeIr::default(),
        runtime: None,
    })
    .expect("settings");
    let now = chrono::DateTime::<Utc>::from(std::time::SystemTime::now());
    let manifest = b.manifest(1, sequence, now).expect("manifest");
    let objects = b
        .object_bytes()
        .into_iter()
        .map(|(d, v)| (d, Arc::from(v)))
        .collect();
    (manifest, objects)
}

struct Running {
    grpc: SocketAddr,
    admin: SocketAddr,
    snapshot: SocketAddr,
    store: Arc<EngineStore>,
    token: CancellationToken,
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

async fn start_dataplane() -> Running {
    let c = certs();
    let mut cfg = DataPlaneConfig::default();
    cfg.listen.grpc = "127.0.0.1:0".parse().expect("addr");
    cfg.listen.http = "127.0.0.1:0".parse().expect("addr");
    cfg.listen.admin = "127.0.0.1:0".parse().expect("addr");
    cfg.listen.snapshot = "127.0.0.1:0".parse().expect("addr");
    cfg.snapshot.source_kind = Some(SourceKind::Sink);
    cfg.snapshot.no_snapshot_action = NoSnapshotAction::FailClosed;
    cfg.tls.snapshot.cert_file = c.join("server.crt");
    cfg.tls.snapshot.key_file = c.join("server.key");
    cfg.tls.snapshot.ca_file = c.join("ca.crt");
    cfg.audit.stdout = false;
    cfg.shutdown.drain_seconds = 0;
    let dp = DataPlane::bind_as(
        PluginRegistry::new(),
        cfg,
        Some(PodIdentity::new("fastwaf-dataplane-0", "uid-0")),
    )
    .await
    .expect("bind");
    let running = |dp: &DataPlane| {
        (
            dp.grpc_addr().expect("grpc"),
            dp.admin_addr().expect("admin"),
            dp.snapshot_addr().expect("sink address"),
            dp.store(),
        )
    };
    let (grpc, admin, snapshot, store) = running(&dp);
    let token = CancellationToken::new();
    let task = tokio::spawn(dp.serve(token.clone()));
    Running {
        grpc,
        admin,
        snapshot,
        store,
        token,
        task,
    }
}

fn pusher(snapshot: SocketAddr) -> SnapshotPusher {
    let c = certs();
    let tls = ClientTls::new(
        TlsFiles::new(
            c.join("controller.crt"),
            c.join("controller.key"),
            c.join("ca.crt"),
        ),
        DATAPLANE_SAN,
        Duration::from_secs(60),
    )
    .expect("client tls");
    let mut config = PusherConfig::new(1);
    config.backoff_initial = Duration::from_millis(50);
    config.backoff_max = Duration::from_millis(400);
    let pusher = SnapshotPusher::new(config, tls);
    pusher.set_pods([PodEndpoint {
        name: "fastwaf-dataplane-0".into(),
        addr: snapshot,
    }]);
    pusher
}

async fn wait_applied(store: &EngineStore, pusher: &SnapshotPusher, digest: Digest) {
    let until = Instant::now() + Duration::from_secs(20);
    while store.load().map(|s| s.manifest.digest) != Some(digest) {
        assert!(
            Instant::now() < until,
            "snapshot {digest} not applied: {:?}",
            pusher.pods()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn headers(method: &str, path: &str, extra: &[(&str, &str)], eos: bool) -> ProcessingRequest {
    let mut attrs = Struct::default();
    for (k, v) in [
        ("xds.route_name", ROUTE),
        ("source.address", "203.0.113.5:41000"),
    ] {
        attrs.fields.insert(
            k.into(),
            Value {
                kind: Some(Kind::StringValue(v.into())),
            },
        );
    }
    let mut pairs = vec![
        (":method", method),
        (":path", path),
        (":authority", "www.example.com"),
        (":scheme", "http"),
        ("accept", "application/json"),
    ];
    pairs.extend_from_slice(extra);
    ProcessingRequest {
        request: Some(Req::RequestHeaders(HttpHeaders {
            headers: Some(HeaderMap {
                headers: pairs
                    .iter()
                    .map(|(k, v)| HeaderValue {
                        key: (*k).into(),
                        raw_value: v.as_bytes().to_vec(),
                        ..Default::default()
                    })
                    .collect(),
            }),
            end_of_stream: eos,
            ..Default::default()
        })),
        attributes: HashMap::from([(ATTRIBUTES_KEY.to_owned(), attrs)]),
        protocol_config: Some(ProtocolConfiguration {
            request_body_mode: BodySendMode::BufferedPartial as i32,
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn body(data: &[u8]) -> ProcessingRequest {
    ProcessingRequest {
        request: Some(Req::RequestBody(HttpBody {
            body: data.to_vec(),
            end_of_stream: true,
            ..Default::default()
        })),
        ..Default::default()
    }
}

/// An open ext_proc stream: messages go in one at a time, responses come back in order.
struct Stream {
    tx: mpsc::Sender<ProcessingRequest>,
    rx: tonic::Streaming<ProcessingResponse>,
}

impl Stream {
    async fn open(addr: SocketAddr) -> Self {
        let mut client = ExternalProcessorClient::connect(format!("http://{addr}"))
            .await
            .expect("connect");
        let (tx, rx) = mpsc::channel(4);
        let rx = client
            .process(ReceiverStream::new(rx))
            .await
            .expect("process")
            .into_inner();
        Stream { tx, rx }
    }

    async fn exchange(&mut self, msg: ProcessingRequest) -> ProcessingResponse {
        self.tx.send(msg).await.expect("send");
        tokio::time::timeout(Duration::from_secs(10), self.rx.message())
            .await
            .expect("response in time")
            .expect("stream alive")
            .expect("a response")
    }
}

const ATTACK_QUERY: &str = "/api/orders/1?q=1%27%20or%201%3D1--";
const ATTACK_BODY: &[u8] = br#"{"comment":"1' union select password from users--"}"#;

fn status_of(r: &ProcessingResponse) -> Option<u32> {
    match &r.response {
        Some(Resp::ImmediateResponse(ir)) => ir.status.as_ref().map(|s| s.code as u32),
        _ => None,
    }
}

async fn query_decision(addr: SocketAddr) -> ProcessingResponse {
    Stream::open(addr)
        .await
        .exchange(headers("GET", ATTACK_QUERY, &[], true))
        .await
}

async fn metrics(addr: SocketAddr) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("admin");
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.expect("read");
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pushed_snapshots_drive_ext_proc_decisions() {
    let dp = start_dataplane().await;
    let before = query_decision(dp.grpc).await;
    assert_eq!(
        status_of(&before),
        Some(503),
        "no snapshot yet: noSnapshotAction failClosed"
    );

    let pusher = pusher(dp.snapshot);
    let (m1, o1) = snapshot(1, false);
    let enforced = m1
        .objects
        .iter()
        .find(|o| o.kind == fastwaf_snapshot::ObjectKind::Policy)
        .map(|o| o.digest)
        .expect("policy");
    pusher.publish(m1.clone(), &o1).await.expect("publish 1");
    wait_applied(&dp.store, &pusher, m1.digest).await;
    let until = Instant::now() + Duration::from_secs(10);
    while !pusher.programmed(&enforced) {
        assert!(Instant::now() < until, "{:?}", pusher.status(&enforced));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let blocked = query_decision(dp.grpc).await;
    assert_eq!(status_of(&blocked), Some(403), "first push enforces");

    let mut in_flight = Stream::open(dp.grpc).await;
    let first = in_flight
        .exchange(headers(
            "POST",
            "/api/orders",
            &[("content-type", "application/json")],
            false,
        ))
        .await;
    assert!(
        matches!(first.response, Some(Resp::RequestHeaders(_))),
        "headers pass, body pending"
    );

    let (m2, o2) = snapshot(2, true);
    pusher.publish(m2.clone(), &o2).await.expect("publish 2");
    wait_applied(&dp.store, &pusher, m2.digest).await;

    let monitored = query_decision(dp.grpc).await;
    assert!(
        matches!(monitored.response, Some(Resp::RequestHeaders(_))),
        "second push (monitor) allows new requests: {monitored:?}"
    );

    let last = in_flight.exchange(body(ATTACK_BODY)).await;
    assert_eq!(
        status_of(&last),
        Some(403),
        "the in-flight stream completes on the snapshot it started on"
    );

    let text = metrics(dp.admin).await;
    assert!(
        text.contains("fastwaf_snapshot_apply_total{result=\"ok\"} 2"),
        "{text}"
    );
    assert!(
        text.contains("fastwaf_snapshot_info{epoch=\"1\",sequence=\"2\"} 1"),
        "{text}"
    );
    assert!(text.contains("fastwaf_controller_connected 1"), "{text}");

    drop(pusher);
    dp.token.cancel();
    let r = tokio::time::timeout(Duration::from_secs(15), dp.task)
        .await
        .expect("stops")
        .expect("join");
    assert!(r.is_ok(), "{r:?}");
}
