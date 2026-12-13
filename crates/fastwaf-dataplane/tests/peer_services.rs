//! Plugin services on the internal listener: per-method identities, `fastwaf_peer_rpc_total`,
//! plugin metrics, the `plugins` configuration keys and the listener under `source: dir`.

use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use fastwaf_core::{Feature, PluginRegistry};
use fastwaf_dataplane::{
    DataPlane, DataPlaneConfig, PeerContext, PeerIdentity, PeerService, PodIdentity,
};
use fastwaf_snapshot::{ClientTls, TlsFiles};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::registry::Registry;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use tonic::Code;
use tonic::codegen::{BoxFuture, Context, Poll, Service, http};
use tonic::service::RoutesBuilder;

const DESCRIBE: &str = "/fastwaf.events.v1.DecisionStream/Describe";

fn cert(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fastwaf-snapshot/tests/certs/peer")
        .join(name)
}

#[derive(Clone, Default)]
struct Answer;

struct Unary;

impl tonic::server::UnaryService<()> for Unary {
    type Response = ();
    type Future = BoxFuture<tonic::Response<()>, tonic::Status>;
    fn call(&mut self, _: tonic::Request<()>) -> Self::Future {
        Box::pin(async { Ok(tonic::Response::new(())) })
    }
}

impl<B> Service<http::Request<B>> for Answer
where
    B: tonic::codegen::Body + Send + 'static,
    B::Error: Into<tonic::codegen::StdError> + Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        Box::pin(async move {
            let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::<(), ()>::default());
            Ok(grpc.unary(Unary, req).await)
        })
    }
}

impl tonic::server::NamedService for Answer {
    const NAME: &'static str = "fastwaf.events.v1.DecisionStream";
}

#[derive(Default)]
struct Fake {
    routed: AtomicUsize,
    config_seen: std::sync::Mutex<Option<serde_json::Value>>,
    registered: Counter,
}

impl PeerService for Fake {
    fn id(&self) -> &'static str {
        "fake-stream"
    }
    fn feature(&self) -> Option<Feature> {
        None
    }
    fn methods(&self) -> &[(&'static str, PeerIdentity)] {
        &[(DESCRIBE, PeerIdentity::Console)]
    }
    fn routes(&self, ctx: &PeerContext, routes: &mut RoutesBuilder) {
        self.routed.fetch_add(1, Ordering::Relaxed);
        *self.config_seen.lock().unwrap() = ctx.config.clone();
        assert_eq!(ctx.pod.name, "dp-0");
        routes.add_service(Answer);
    }
    fn register_metrics(&self, registry: &mut Registry) {
        registry.register(
            "fastwaf_fake_stream_registered",
            "test",
            self.registered.clone(),
        );
        self.registered.inc();
    }
}

fn config() -> DataPlaneConfig {
    let mut cfg = DataPlaneConfig::default();
    cfg.listen.grpc = "127.0.0.1:0".parse().unwrap();
    cfg.listen.http = "127.0.0.1:0".parse().unwrap();
    cfg.listen.admin = "127.0.0.1:0".parse().unwrap();
    cfg.listen.snapshot = "127.0.0.1:0".parse().unwrap();
    cfg.snapshot.dir = Some(std::env::temp_dir().join("fastwaf-peer-services-none"));
    cfg.tls.snapshot.cert_file = cert("server.crt");
    cfg.tls.snapshot.key_file = cert("server.key");
    cfg.tls.snapshot.ca_file = cert("controller-ca.crt");
    cfg.tls.snapshot.console.ca_file = Some(cert("console-ca.crt"));
    cfg.tls.snapshot.console.san = "fastwaf-console-collector.fastwaf-console.svc".into();
    cfg.audit.stdout = false;
    cfg.shutdown.drain_seconds = 0;
    cfg
}

fn pod() -> Option<PodIdentity> {
    Some(PodIdentity::new(
        "dp-0",
        "00000000-0000-4000-8000-000000000001",
    ))
}

async fn describe(addr: std::net::SocketAddr, name: &str) -> Code {
    let tls = ClientTls::new(
        TlsFiles::new(
            cert(&format!("{name}.crt")),
            cert(&format!("{name}.key")),
            cert("controller-ca.crt"),
        ),
        "fastwaf-dataplane.fastwaf-system.svc",
        Duration::from_secs(60),
    )
    .unwrap();
    let Ok(ch) = tls.endpoint(addr).unwrap().connect().await else {
        return Code::Unavailable;
    };
    let mut grpc = tonic::client::Grpc::new(ch);
    if grpc.ready().await.is_err() {
        return Code::Unavailable;
    }
    let r: Result<tonic::Response<()>, tonic::Status> = grpc
        .unary(
            tonic::Request::new(()),
            http::uri::PathAndQuery::from_static(DESCRIBE),
            tonic_prost::ProstCodec::<(), ()>::default(),
        )
        .await;
    r.map_or_else(|s| s.code(), |_| Code::Ok)
}

async fn metrics(addr: std::net::SocketAddr) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plugin_services_are_served_by_identity_under_a_dir_source() {
    let fake = Arc::new(Fake::default());
    let mut cfg = config();
    cfg.plugins
        .insert("fake-stream".into(), serde_json::json!({"enabled": true}));
    let dp = DataPlane::bind_with(
        PluginRegistry::new(),
        vec![Arc::clone(&fake) as Arc<dyn PeerService>],
        cfg,
        pod(),
    )
    .await
    .unwrap();
    let addr = dp.snapshot_addr().expect("the internal listener runs");
    let admin = dp.admin_addr().unwrap();
    let token = CancellationToken::new();
    let task = tokio::spawn(dp.serve(token.clone()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(describe(addr, "console").await, Code::Ok);
    assert_eq!(describe(addr, "controller").await, Code::PermissionDenied);
    assert_eq!(fake.routed.load(Ordering::Relaxed), 1);
    assert_eq!(
        fake.config_seen.lock().unwrap().clone(),
        Some(serde_json::json!({"enabled": true}))
    );
    let text = metrics(admin).await;
    assert!(
        text.contains(&format!(
            "fastwaf_peer_rpc_total{{method=\"{DESCRIBE}\",identity=\"console\",result=\"ok\"}} 1"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "fastwaf_peer_rpc_total{{method=\"{DESCRIBE}\",identity=\"controller\",result=\"denied\"}} 1"
        )),
        "{text}"
    );
    assert!(
        text.contains("fastwaf_fake_stream_registered_total 1"),
        "{text}"
    );
    token.cancel();
    tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn plugin_configuration_keys_must_name_a_registered_plugin() {
    let mut cfg = config();
    cfg.plugins
        .insert("decision-stream".into(), serde_json::json!({}));
    let err = DataPlane::bind_with(PluginRegistry::new(), Vec::new(), cfg, pod())
        .await
        .err()
        .expect("unknown plugin key");
    assert!(err.to_string().contains("plugins.decision-stream"), "{err}");
}

#[tokio::test]
async fn console_identity_settings_are_validated() {
    let mut cfg = config();
    cfg.tls.snapshot.console.san.clear();
    assert!(cfg.validate().is_err(), "a CA without a SAN");
    let mut cfg = config();
    cfg.tls.snapshot.console.ca_file = None;
    assert!(cfg.validate().is_err(), "a SAN without a CA");
    let mut cfg = config();
    cfg.tls.snapshot.console.san = cfg.tls.snapshot.controller_san.clone();
    assert!(cfg.validate().is_err(), "the controller SAN");
    let mut cfg = config();
    cfg.tls.snapshot.console.ca_file = Some(cert("controller-ca-same-key.crt"));
    let fake = Arc::new(Fake::default());
    assert!(
        DataPlane::bind_with(PluginRegistry::new(), vec![fake], cfg, pod())
            .await
            .is_err(),
        "a console CA sharing the controller CA key fails start-up"
    );
}
