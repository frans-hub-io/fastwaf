//! Per-RPC authorization of the internal listener by identity (contract §15.5): the required
//! negative tests, the start-up checks and the console CA reload.

use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastwaf_snapshot::peer::{OTHER_METHOD, PeerRpc};
use fastwaf_snapshot::proto::controller_message::Msg as C;
use fastwaf_snapshot::proto::snapshot_sink_client::SnapshotSinkClient;
use fastwaf_snapshot::proto::{ControllerMessage, Hello};
use fastwaf_snapshot::{
    ClientTls, ConsoleTrust, PeerExtra, PeerIdentity, PeerServerConfig, PeerTrust, SinkConfig,
    SinkServer, SnapshotSinkService, TlsError, TlsFiles, serve_peer,
};
use tokio::net::TcpListener;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
use tonic::codegen::{BoxFuture, Context, Poll, Service, http};

const CONTROLLER_SAN: &str = "fastwaf-controller.fastwaf-system.svc";
const CONSOLE_SAN: &str = "fastwaf-console-collector.fastwaf-console.svc";
const DATAPLANE: &str = "fastwaf-dataplane.fastwaf-system.svc";
const SUBSCRIBE: &str = "/fastwaf.events.v1.DecisionStream/Subscribe";
const DESCRIBE: &str = "/fastwaf.events.v1.DecisionStream/Describe";
const UNDECLARED: &str = "/fastwaf.events.v1.DecisionStream/Replay";

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/certs/peer")
}

fn cert(name: &str) -> PathBuf {
    dir().join(name)
}

/// Answers every unary call on `fastwaf.events.v1.DecisionStream` with an empty message.
#[derive(Clone, Default)]
struct FakeStream {
    calls: Arc<AtomicUsize>,
}

struct Unary;

impl tonic::server::UnaryService<()> for Unary {
    type Response = ();
    type Future = BoxFuture<tonic::Response<()>, tonic::Status>;

    fn call(&mut self, _: tonic::Request<()>) -> Self::Future {
        Box::pin(async { Ok(tonic::Response::new(())) })
    }
}

impl<B> Service<http::Request<B>> for FakeStream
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
        self.calls.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move {
            let mut grpc = tonic::server::Grpc::new(tonic_prost::ProstCodec::<(), ()>::default());
            Ok(grpc.unary(Unary, req).await)
        })
    }
}

impl tonic::server::NamedService for FakeStream {
    const NAME: &'static str = "fastwaf.events.v1.DecisionStream";
}

struct Pod {
    server: SinkServer,
    calls: Arc<AtomicUsize>,
    trust_changes: Arc<Mutex<Vec<PeerIdentity>>>,
    rpcs: Arc<Mutex<Vec<PeerRpc>>>,
}

fn config(console_ca: Option<PathBuf>, reload: Duration) -> PeerServerConfig {
    let mut c = PeerServerConfig::new(
        TlsFiles::new(
            cert("server.crt"),
            cert("server.key"),
            cert("controller-ca.crt"),
        ),
        CONTROLLER_SAN,
    );
    c.reload_interval = reload;
    c.console = console_ca.map(|ca_file| ConsoleTrust {
        ca_file,
        san: CONSOLE_SAN.into(),
    });
    c
}

async fn start(console_ca: Option<PathBuf>, reload: Duration) -> Pod {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink = SnapshotSinkService::new(SinkConfig::new("pod-a", "uid-a", CONTROLLER_SAN));
    let fake = FakeStream::default();
    let calls = Arc::clone(&fake.calls);
    let trust_changes = Arc::new(Mutex::new(Vec::new()));
    let changes = Arc::clone(&trust_changes);
    let rpcs = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&rpcs);
    let mut cfg = config(console_ca, reload);
    cfg.observer = Some(Arc::new(move |r| seen.lock().unwrap().push(r)));
    let extra = PeerExtra {
        methods: vec![
            (SUBSCRIBE, PeerIdentity::Console),
            (DESCRIBE, PeerIdentity::Console),
        ],
        add_routes: Arc::new(move |b| {
            b.add_service(fake.clone());
        }),
        on_trust_change: Some(Arc::new(move |id| changes.lock().unwrap().push(id))),
    };
    let server = serve_peer(Some(sink), vec![extra], listener, cfg)
        .await
        .unwrap();
    Pod {
        server,
        calls,
        trust_changes,
        rpcs,
    }
}

fn client(name: &str) -> ClientTls {
    ClientTls::new(
        TlsFiles::new(
            cert(&format!("{name}.crt")),
            cert(&format!("{name}.key")),
            cert("controller-ca.crt"),
        ),
        DATAPLANE,
        Duration::from_secs(60),
    )
    .unwrap()
}

async fn channel(pod: &Pod, name: &str) -> Result<tonic::transport::Channel, String> {
    client(name)
        .endpoint(pod.server.local_addr())
        .unwrap()
        .connect()
        .await
        .map_err(|e| format!("{e:?}"))
}

/// Calls `path` with an empty unary message; the outcome's code.
async fn unary(pod: &Pod, name: &str, path: &'static str) -> Code {
    let channel = match channel(pod, name).await {
        Ok(c) => c,
        Err(_) => return Code::Unavailable,
    };
    let mut grpc = tonic::client::Grpc::new(channel);
    if grpc.ready().await.is_err() {
        return Code::Unavailable;
    }
    let r: Result<tonic::Response<()>, tonic::Status> = grpc
        .unary(
            tonic::Request::new(()),
            http::uri::PathAndQuery::from_static(path),
            tonic_prost::ProstCodec::<(), ()>::default(),
        )
        .await;
    match r {
        Ok(_) => Code::Ok,
        Err(s) => s.code(),
    }
}

/// Opens `Sync` and returns the code of the first answer (`Ok` = `HelloAck` received).
async fn sync(pod: &Pod, name: &str) -> Code {
    let channel = match channel(pod, name).await {
        Ok(c) => c,
        Err(_) => return Code::Unavailable,
    };
    let mut c = SnapshotSinkClient::new(channel);
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(ControllerMessage::new(C::Hello(Hello {
        epoch: 1,
        controller_version: "test".into(),
        formats: vec![1],
    })))
    .await
    .unwrap();
    match c.sync(ReceiverStream::new(rx)).await {
        Ok(resp) => match resp.into_inner().message().await {
            Ok(Some(_)) => Code::Ok,
            Ok(None) => Code::Unknown,
            Err(s) => s.code(),
        },
        Err(s) => s.code(),
    }
}

/// A chain no configured CA verifies is refused by TLS itself (with TLS 1.3 the refusal
/// surfaces on the first call), never by the authorization layer.
fn handshake_refused(code: Code) -> bool {
    !matches!(code, Code::Ok | Code::PermissionDenied)
}

async fn pod() -> Pod {
    start(Some(cert("console-ca.crt")), Duration::from_secs(60)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn positive_rows() {
    let pod = pod().await;
    assert_eq!(sync(&pod, "controller").await, Code::Ok);
    assert_eq!(unary(&pod, "console", SUBSCRIBE).await, Code::Ok);
    assert_eq!(unary(&pod, "console", DESCRIBE).await, Code::Ok);
    assert_eq!(pod.calls.load(Ordering::Relaxed), 2);
}

/// (1) The console certificate calling `Sync` is denied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn console_certificate_cannot_sync() {
    let pod = pod().await;
    assert_eq!(sync(&pod, "console").await, Code::PermissionDenied);
    let rpcs = pod.rpcs.lock().unwrap().clone();
    assert!(rpcs.contains(&PeerRpc {
        method: "/fastwaf.snapshot.v1.SnapshotSink/Sync",
        identity: Some(PeerIdentity::Console),
        allowed: false,
    }));
}

/// (2) A certificate signed by the console CA that carries the controller SAN is denied on
/// `Sync` (and is no console identity either).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn console_ca_with_controller_san_cannot_sync() {
    let pod = pod().await;
    assert_eq!(
        sync(&pod, "console-as-controller").await,
        Code::PermissionDenied
    );
    assert_eq!(
        unary(&pod, "console-as-controller", DESCRIBE).await,
        Code::PermissionDenied
    );
    let rpcs = pod.rpcs.lock().unwrap().clone();
    assert!(rpcs.iter().all(|r| r.identity.is_none() && !r.allowed));
    assert_eq!(pod.calls.load(Ordering::Relaxed), 0);
}

/// (3) The controller certificate calling `Subscribe` and `Describe` is denied; so is a
/// certificate of the controller CA that carries the console SAN.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn controller_certificate_cannot_read_streams() {
    let pod = pod().await;
    for name in ["controller", "controller-as-console"] {
        assert_eq!(
            unary(&pod, name, SUBSCRIBE).await,
            Code::PermissionDenied,
            "{name}"
        );
        assert_eq!(
            unary(&pod, name, DESCRIBE).await,
            Code::PermissionDenied,
            "{name}"
        );
    }
    assert_eq!(
        sync(&pod, "controller-as-console").await,
        Code::PermissionDenied
    );
    assert_eq!(pod.calls.load(Ordering::Relaxed), 0);
}

/// (4) A certificate from an unconfigured CA fails the handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unconfigured_ca_fails_the_handshake() {
    let pod = pod().await;
    let r = async {
        let ch = channel(&pod, "other").await?;
        let mut c = SnapshotSinkClient::new(ch);
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(tx);
        c.sync(ReceiverStream::new(rx))
            .await
            .map(|_| ())
            .map_err(|s| format!("{s:?}"))
    }
    .await;
    let err = r.expect_err("handshake must fail");
    assert!(!err.contains("PermissionDenied"), "{err}");
    assert!(
        pod.rpcs.lock().unwrap().is_empty(),
        "never reached authorization"
    );
}

/// (5) Two CAs with identical subject names are told apart: the controller CA and the console
/// CA share their subject name in these fixtures, and each certificate gets exactly its row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identical_ca_names_are_told_apart() {
    let read = |n: &str| std::fs::read(cert(n)).unwrap();
    let subject = |n: &str| {
        let out = std::process::Command::new("openssl")
            .args(["x509", "-noout", "-subject", "-in"])
            .arg(cert(n))
            .output();
        out.ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    };
    if let (Some(a), Some(b)) = (subject("controller-ca.crt"), subject("console-ca.crt")) {
        assert_eq!(a, b, "the fixtures share the CA subject name");
    }
    let trust = PeerTrust::from_pem(
        (&cert("controller-ca.crt"), &read("controller-ca.crt")),
        CONTROLLER_SAN,
        Some((
            &cert("console-ca.crt"),
            &read("console-ca.crt"),
            CONSOLE_SAN,
        )),
    )
    .unwrap();
    let chain = |n: &str| {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;
        vec![
            CertificateDer::from_pem_slice(&read(&format!("{n}.crt")))
                .unwrap()
                .into_owned(),
        ]
    };
    assert_eq!(
        trust.identify(&chain("controller")),
        Some(PeerIdentity::Controller)
    );
    assert_eq!(
        trust.identify(&chain("console")),
        Some(PeerIdentity::Console)
    );
    assert_eq!(trust.identify(&chain("console-as-controller")), None);
    assert_eq!(trust.identify(&chain("controller-as-console")), None);
    assert_eq!(trust.identify(&chain("other")), None);
    assert_eq!(trust.identify(&[]), None);

    let pod = pod().await;
    assert_eq!(sync(&pod, "controller").await, Code::Ok);
    assert_eq!(unary(&pod, "console", DESCRIBE).await, Code::Ok);
    assert_eq!(sync(&pod, "console").await, Code::PermissionDenied);
}

/// A console CA issued by the controller CA cannot hand out the controller identity: a chain
/// that both anchors verify gets no identity.
#[test]
fn console_ca_under_the_controller_ca_gives_no_controller_identity() {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let read = |n: &str| std::fs::read(cert(n)).unwrap();
    let trust = PeerTrust::from_pem(
        (
            &cert("nested-controller-ca.crt"),
            &read("nested-controller-ca.crt"),
        ),
        CONTROLLER_SAN,
        Some((
            &cert("nested-console-ca.crt"),
            &read("nested-console-ca.crt"),
            CONSOLE_SAN,
        )),
    )
    .unwrap();
    let chain = |n: &str| -> Vec<CertificateDer<'static>> {
        CertificateDer::pem_slice_iter(&read(n))
            .map(|c| c.unwrap().into_owned())
            .collect()
    };
    let crafted = chain("nested-console-as-controller-chain.crt");
    assert_eq!(crafted.len(), 2);
    assert_eq!(trust.identify(&crafted), None);
    assert_eq!(trust.identify(&crafted[..1]), None);
    assert_eq!(
        trust.identify(&chain("nested-controller.crt")),
        Some(PeerIdentity::Controller)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn undeclared_methods_are_denied() {
    let pod = pod().await;
    assert_eq!(
        unary(&pod, "console", UNDECLARED).await,
        Code::PermissionDenied
    );
    assert_eq!(
        unary(&pod, "controller", "/grpc.health.v1.Health/Check").await,
        Code::PermissionDenied
    );
    let rpcs = pod.rpcs.lock().unwrap().clone();
    assert!(
        rpcs.iter()
            .filter(|r| r.method == OTHER_METHOD)
            .all(|r| !r.allowed)
    );
    assert_eq!(rpcs.iter().filter(|r| r.method == OTHER_METHOD).count(), 2);
    assert_eq!(pod.calls.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn console_identity_is_disabled_without_its_ca() {
    let pod = start(None, Duration::from_secs(60)).await;
    assert!(handshake_refused(unary(&pod, "console", DESCRIBE).await));
    assert_eq!(
        unary(&pod, "controller-as-console", DESCRIBE).await,
        Code::PermissionDenied
    );
    assert_eq!(sync(&pod, "controller").await, Code::Ok);
}

fn start_up_error(controller_ca: &Path, console_ca: &Path) -> String {
    let read = |p: &Path| std::fs::read(p).unwrap();
    match PeerTrust::from_pem(
        (controller_ca, &read(controller_ca)),
        CONTROLLER_SAN,
        Some((console_ca, &read(console_ca), CONSOLE_SAN)),
    ) {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    }
}

fn bundle(name: &str, parts: &[&str]) -> PathBuf {
    let out = std::env::temp_dir().join(format!("fastwaf-peer-{}-{name}.crt", std::process::id()));
    let mut pem = Vec::new();
    for p in parts {
        pem.extend(std::fs::read(cert(p)).unwrap());
    }
    std::fs::write(&out, pem).unwrap();
    out
}

#[test]
fn start_up_checks() {
    let e = start_up_error(
        &cert("controller-ca.crt"),
        &cert("controller-ca-same-key.crt"),
    );
    assert!(e.contains("shares its public key"), "{e}");
    let three = bundle(
        "three",
        &["console-ca.crt", "console-ca-next.crt", "other-ca.crt"],
    );
    let e = start_up_error(&cert("controller-ca.crt"), &three);
    assert!(e.contains("at most 2"), "{e}");
    let two_controller = bundle("two-controller", &["controller-ca.crt", "other-ca.crt"]);
    let e = start_up_error(&two_controller, &cert("console-ca.crt"));
    assert!(e.contains("exactly one"), "{e}");
    let rotation = bundle("rotation", &["console-ca.crt", "console-ca-next.crt"]);
    assert_eq!(start_up_error(&cert("controller-ca.crt"), &rotation), "");
    let read = |p: &Path| std::fs::read(p).unwrap();
    let same_san = PeerTrust::from_pem(
        (
            &cert("controller-ca.crt"),
            &read(&cert("controller-ca.crt")),
        ),
        CONTROLLER_SAN,
        Some((
            &cert("console-ca.crt"),
            &read(&cert("console-ca.crt")),
            CONTROLLER_SAN,
        )),
    );
    assert!(matches!(same_san, Err(TlsError::Pem { .. })));
    PeerTrust::from_pem(
        (&two_controller, &read(&two_controller)),
        CONTROLLER_SAN,
        None,
    )
    .expect("without the console identity a controller CA bundle is accepted as before");
    for p in [three, two_controller, rotation] {
        let _ = std::fs::remove_file(p);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_trust_fails_start_up() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r = serve_peer(
        None,
        Vec::new(),
        listener,
        config(
            Some(cert("controller-ca-same-key.crt")),
            Duration::from_secs(60),
        ),
    )
    .await;
    assert!(r.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn console_ca_reload_switches_trust_and_closes_console_streams() {
    let ca = std::env::temp_dir().join(format!("fastwaf-peer-{}-reload.crt", std::process::id()));
    std::fs::copy(cert("console-ca.crt"), &ca).unwrap();
    let pod = start(Some(ca.clone()), Duration::from_millis(100)).await;
    assert_eq!(unary(&pod, "console", DESCRIBE).await, Code::Ok);
    assert!(handshake_refused(
        unary(&pod, "console-next", DESCRIBE).await
    ));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut pem = std::fs::read(cert("console-ca-next.crt")).unwrap();
    pem.extend(std::fs::read(cert("console-ca.crt")).unwrap());
    std::fs::write(&ca, pem).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !pod
        .trust_changes
        .lock()
        .unwrap()
        .contains(&PeerIdentity::Console)
    {
        assert!(tokio::time::Instant::now() < deadline, "no trust change");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(unary(&pod, "console-next", DESCRIBE).await, Code::Ok);
    assert_eq!(unary(&pod, "console", DESCRIBE).await, Code::Ok);
    assert_eq!(sync(&pod, "controller").await, Code::Ok);
    assert!(
        !pod.trust_changes
            .lock()
            .unwrap()
            .contains(&PeerIdentity::Controller)
    );
    let _ = std::fs::remove_file(ca);
}
