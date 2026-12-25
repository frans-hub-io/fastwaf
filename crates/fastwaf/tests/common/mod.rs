//! Shared helpers of the gated end-to-end tests: a data plane in-process on a snapshot built by
//! `fastwaf snapshot build`, an echo backend, a raw HTTP/1.1 client and child-process guards.

#![allow(dead_code, missing_docs)]

use std::net::{SocketAddr, TcpListener as StdListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::{HeaderMap, HeaderValue};
use axum::response::IntoResponse;
use axum::routing::any;
use fastwaf_core::{AuditEvent, DecisionExporter, Feature, PluginRegistry};
use fastwaf_dataplane::config::NoSnapshotAction;
use fastwaf_dataplane::{DataPlane, DataPlaneConfig};
use fastwaf_snapshot::EngineStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

pub const OPENAPI: &str = r#"openapi: 3.0.3
info: {title: orders, version: "1"}
paths:
  /api/orders/{id}:
    get:
      operationId: getOrder
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
        - {name: q, in: query, schema: {type: string}}
      responses: {"200": {description: ok}}
  /api/orders:
    post:
      operationId: createOrder
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [item]
              properties:
                item: {type: string}
                qty: {type: integer}
      responses: {"201": {description: created}}
"#;

pub const POLICY: &str = r#"policy:
  name: demo/orders-api
  mode: enforce-known
  failureMode: failClosed
  messageTimeoutMs: 1000
  openapi: [orders.yaml]
bindings:
  routes:
    - {kind: HTTPRoute, namespace: demo, name: orders}
    - {kind: HTTPRoute, namespace: demo, name: ws}
  glue:
    - {namespace: demo, name: fastwaf-kg, gatewayKind: kgateway, glueKind: TrafficPolicy}
    - {namespace: demo, name: fastwaf-traefik, gatewayKind: traefik, glueKind: Middleware, forwardSource: xForwardedHeaders}
unmapped: {action: baseline}
"#;

pub fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("fastwaf-e2e")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// A port below those the system gives to outgoing connections, so nothing takes it before the
/// gateway binds it, and another one on every call.
pub fn free_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let base = std::process::id() * 64;
    (0..5000)
        .map(|_| NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
        .map(|n| u16::try_from(20_000 + (base + n) % 10_000).expect("a port"))
        .find(|p| StdListener::bind(("127.0.0.1", *p)).is_ok())
        .expect("free port")
}

#[derive(Default)]
pub struct Capture {
    pub events: Mutex<Vec<AuditEvent>>,
}

pub struct CaptureExporter(pub Arc<Capture>);

impl DecisionExporter for CaptureExporter {
    fn id(&self) -> &'static str {
        "test-capture"
    }
    fn feature(&self) -> Option<Feature> {
        None
    }
    fn export(&self, event: &AuditEvent) {
        if let Ok(mut g) = self.0.events.lock() {
            g.push(event.clone());
        }
    }
}

impl Capture {
    /// Waits until at least `n` events were captured and returns them.
    pub async fn wait_count(&self, n: usize) -> Vec<AuditEvent> {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let events = self.events.lock().map(|g| g.clone()).unwrap_or_default();
            if events.len() >= n || Instant::now() >= until {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn wait_for(&self, request_id: &str) -> Option<AuditEvent> {
        let until = Instant::now() + Duration::from_secs(5);
        while Instant::now() < until {
            if let Some(e) = self.events.lock().ok().and_then(|g| {
                g.iter()
                    .find(|e| e.request_id.as_str() == request_id)
                    .cloned()
            }) {
                return Some(e);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        None
    }
}

pub struct RunningDataPlane {
    pub grpc: SocketAddr,
    pub http: SocketAddr,
    pub admin: SocketAddr,
    pub capture: Arc<Capture>,
    pub store: Arc<EngineStore>,
    pub token: CancellationToken,
    pub task: tokio::task::JoinHandle<anyhow::Result<()>>,
}

pub fn build_snapshot(dir: &Path) -> PathBuf {
    build_snapshot_into(dir, &dir.join("snapshot"))
}

/// Builds the demo snapshot next to `out` and renames it into place, so a data plane polling
/// `out` never reads a half-written directory.
pub fn build_snapshot_into(dir: &Path, out: &Path) -> PathBuf {
    build_policy_snapshot_into(dir, out, POLICY)
}

/// [`build_snapshot_into`] with another policy file next to the demo OpenAPI document.
pub fn build_policy_snapshot_into(dir: &Path, out: &Path, policy: &str) -> PathBuf {
    std::fs::write(dir.join("orders.yaml"), OPENAPI).expect("spec");
    std::fs::write(dir.join("policy.yaml"), policy).expect("policy");
    let staging = dir.join("snapshot-staging");
    let _ = std::fs::remove_dir_all(&staging);
    fastwaf::devsnap::build_snapshot(&dir.join("policy.yaml"), &[], &staging)
        .expect("snapshot build");
    std::fs::rename(&staging, out).expect("snapshot into place");
    out.to_path_buf()
}

/// Waits until the data plane has applied a snapshot.
pub async fn wait_snapshot(dp: &RunningDataPlane) {
    let until = Instant::now() + Duration::from_secs(10);
    while !dp.store.has_snapshot() {
        assert!(Instant::now() < until, "snapshot not applied");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub async fn start_dataplane(snapshot: &Path) -> RunningDataPlane {
    let dp = start_dataplane_with(snapshot, NoSnapshotAction::Gateway).await;
    wait_snapshot(&dp).await;
    dp
}

/// A data plane on `snapshot` (which may not exist yet) with `noSnapshotAction`, without
/// waiting for a snapshot.
pub async fn start_dataplane_with(snapshot: &Path, action: NoSnapshotAction) -> RunningDataPlane {
    start_dataplane_configured(snapshot, |cfg| cfg.snapshot.no_snapshot_action = action).await
}

/// A data plane on `snapshot` with the test defaults changed by `edit`, without waiting for a
/// snapshot.
pub async fn start_dataplane_configured(
    snapshot: &Path,
    edit: impl FnOnce(&mut DataPlaneConfig),
) -> RunningDataPlane {
    let capture = Arc::new(Capture::default());
    let mut registry = PluginRegistry::new();
    registry
        .exporters
        .push(Arc::new(CaptureExporter(Arc::clone(&capture))));
    let mut cfg = DataPlaneConfig::default();
    cfg.listen.grpc = "127.0.0.1:0".parse().expect("addr");
    cfg.listen.http = "127.0.0.1:0".parse().expect("addr");
    cfg.listen.admin = "127.0.0.1:0".parse().expect("addr");
    cfg.snapshot.dir = Some(snapshot.to_path_buf());
    cfg.snapshot.poll_millis = 50;
    cfg.shutdown.drain_seconds = 0;
    cfg.audit.stdout = false;
    edit(&mut cfg);
    let dp = DataPlane::bind(registry, cfg).await.expect("bind");
    let grpc = dp.grpc_addr().expect("grpc");
    let http = dp.http_addr().expect("http");
    let admin = dp.admin_addr().expect("admin");
    let store = dp.store();
    let token = CancellationToken::new();
    let task = tokio::spawn(dp.serve(token.clone()));
    RunningDataPlane {
        grpc,
        http,
        admin,
        capture,
        store,
        token,
        task,
    }
}

async fn echo(headers: HeaderMap, body: axum::body::Bytes) -> impl IntoResponse {
    let mut out = HeaderMap::new();
    if let Some(id) = headers.get("x-request-id") {
        out.insert("x-echo-request-id", id.clone());
    }
    let reserved = headers
        .keys()
        .filter(|k| k.as_str().starts_with("x-fastwaf-") && k.as_str() != "x-fastwaf-tags")
        .count();
    out.insert(
        "x-echo-reserved",
        HeaderValue::from_str(&reserved.to_string()).expect("value"),
    );
    out.insert(
        "x-echo-body-bytes",
        HeaderValue::from_str(&body.len().to_string()).expect("value"),
    );
    (out, "backend ok")
}

pub async fn start_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("backend");
    let addr = listener.local_addr().expect("addr");
    let app = Router::new().fallback(any(echo));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

pub async fn start_ws_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("ws backend");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0_u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let _ = s
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                    )
                    .await;
                loop {
                    match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if s.write_all(&tmp[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = b.windows(2).position(|w| w == b"\r\n") else {
            return out;
        };
        let size_txt = String::from_utf8_lossy(&b[..pos]);
        let size = usize::from_str_radix(size_txt.split(';').next().unwrap_or("0").trim(), 16)
            .unwrap_or(0);
        b = &b[pos + 2..];
        if size == 0 || b.len() < size {
            return out;
        }
        out.extend_from_slice(&b[..size]);
        b = &b[(size + 2).min(b.len())..];
    }
}

pub fn parse_response(raw: &[u8]) -> HttpResponse {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = raw.get(split + 4..).unwrap_or(&[]).to_vec();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked"));
    let body = if chunked { dechunk(&body) } else { body };
    HttpResponse {
        status,
        headers,
        body,
    }
}

/// Sends one HTTP/1.1 request with `Connection: close` and reads the whole response.
pub async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResponse {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.expect("write");
    let _ = s.write_all(body).await;
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut raw)).await;
    parse_response(&raw)
}

pub struct ChildGuard {
    pub name: &'static str,
    pub child: Child,
    pub log: PathBuf,
}

impl ChildGuard {
    pub fn spawn(name: &'static str, cmd: &mut Command, log: PathBuf) -> Self {
        let file = std::fs::File::create(&log).expect("log file");
        let err = file.try_clone().expect("log clone");
        let child = cmd
            .stdout(Stdio::from(file))
            .stderr(Stdio::from(err))
            .spawn()
            .unwrap_or_else(|e| panic!("cannot start {name}: {e}"));
        ChildGuard { name, child, log }
    }

    pub fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// How long [`wait_http_ok`] waits for a child process to answer `200`: 20 s was too short for
/// the shared GitHub runners, where Envoy takes longer to start.
pub const READY_TIMEOUT: Duration = Duration::from_secs(90);

pub async fn wait_http_ok(addr: SocketAddr, path: &str, what: &str) {
    let until = Instant::now() + READY_TIMEOUT;
    loop {
        if TcpStream::connect(addr).await.is_ok() {
            let r = http(addr, "GET", path, &[], b"").await;
            if r.status == 200 {
                return;
            }
        }
        assert!(
            Instant::now() < until,
            "{what} did not become ready: no 200 from {addr}{path} within {} s",
            READY_TIMEOUT.as_secs()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub fn problem_request_id(r: &HttpResponse) -> String {
    let v: serde_json::Value = serde_json::from_slice(&r.body).expect("problem json");
    v["requestId"].as_str().unwrap_or_default().to_owned()
}
