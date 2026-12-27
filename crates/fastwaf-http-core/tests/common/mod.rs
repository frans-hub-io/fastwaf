//! A proxy on loopback with scripted backends and a scripted inspection.
#![allow(dead_code)]

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use fastwaf_http_core::{
    Backend, BackendProtocol, BodyDecision, BodyDelivery, BodyMode, ConnectionInfo, DenyResponse,
    HeadDecision, HeaderChanges, HookFuture, Inspection, Inspector, Listener, ListenerOptions,
    MemoryBudget, Protocol, Proxy, RequestEnd, RequestHead, Reservation, RouteSpec, RouteTable,
    RuleSpec, RuleTimeouts, TcpConnector, UpstreamOptions, WeightedBackend,
};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

pub const WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Script {
    Allow,
    AllowWithHeader,
    StartPanics,
    HeadDenies,
    HeadFails,
    HeadPanics,
    HeadPanicsLate,
    HeadHangs,
    ReservedHeader,
    /// Asks for the whole body and denies one with `attack` in it.
    Buffered(u64),
    /// Asks for the body in parts and denies one with `attack` in it.
    Streamed,
    Duplex,
    BodyFails,
    BodyPanics,
    BodyHangs,
    BodyUndecided,
}

pub struct Hook {
    pub script: Mutex<Script>,
    pub log: Arc<Mutex<Vec<String>>>,
}

impl Hook {
    pub fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    pub fn ends(&self) -> Vec<String> {
        let mut log = self.log();
        log.retain(|l| l.starts_with("end "));
        log
    }
}

struct One {
    script: Script,
    head: Arc<RequestHead>,
    log: Arc<Mutex<Vec<String>>>,
}

impl One {
    fn note(&self, text: String) {
        self.log.lock().unwrap().push(text);
    }
}

impl Inspector for Hook {
    fn start(&self, head: Arc<RequestHead>) -> Box<dyn Inspection> {
        let script = *self.script.lock().unwrap();
        assert_ne!(script, Script::StartPanics, "scripted");
        Box::new(One {
            script,
            head,
            log: Arc::clone(&self.log),
        })
    }
}

fn deny() -> DenyResponse {
    DenyResponse {
        status: StatusCode::FORBIDDEN,
        headers: HeaderMap::from_iter([(
            HeaderName::from_static("x-waf"),
            HeaderValue::from_static("denied"),
        )]),
        body: Bytes::from_static(b"no"),
    }
}

fn set(name: &'static str) -> HeaderChanges {
    HeaderChanges {
        set: vec![(
            HeaderName::from_static(name),
            HeaderValue::from_static("yes"),
        )],
        ..HeaderChanges::default()
    }
}

impl Inspection for One {
    fn head(&mut self) -> HookFuture<'_, HeadDecision> {
        self.note(format!("head {} {}", self.head.method, self.head.target()));
        assert_ne!(self.script, Script::HeadPanics, "scripted");
        Box::pin(async move {
            let ask = |d| Ok(HeadDecision::InspectBody(HeaderChanges::default(), d));
            match self.script {
                Script::AllowWithHeader => Ok(HeadDecision::Allow(set("x-tag"))),
                Script::ReservedHeader => Ok(HeadDecision::Allow(set("content-length"))),
                Script::HeadDenies => Ok(HeadDecision::Deny(deny())),
                Script::HeadFails => Err("scripted".into()),
                Script::HeadPanicsLate => {
                    tokio::task::yield_now().await;
                    panic!("scripted")
                }
                Script::HeadHangs => std::future::pending().await,
                Script::Buffered(max_bytes) => ask(BodyDelivery::Buffered { max_bytes }),
                Script::BodyFails
                | Script::BodyPanics
                | Script::BodyHangs
                | Script::BodyUndecided => ask(BodyDelivery::Buffered { max_bytes: 1000 }),
                Script::Streamed => ask(BodyDelivery::Streamed),
                Script::Duplex => ask(BodyDelivery::Duplex),
                _ => Ok(HeadDecision::Allow(HeaderChanges::default())),
            }
        })
    }

    fn body(&mut self, data: Bytes, end: bool) -> HookFuture<'_, BodyDecision> {
        self.note(format!("body {} {end}", data.len()));
        Box::pin(async move {
            match self.script {
                Script::BodyFails => return Err("scripted".into()),
                Script::BodyPanics => panic!("scripted"),
                Script::BodyHangs => std::future::pending().await,
                Script::BodyUndecided => return Ok(BodyDecision::Continue),
                _ => {}
            }
            if data.windows(6).any(|w| w == b"attack") {
                return Ok(BodyDecision::Deny(deny()));
            }
            if matches!(self.script, Script::Streamed | Script::Duplex) && !end {
                return Ok(BodyDecision::Continue);
            }
            Ok(BodyDecision::Allow(set("x-tag")))
        })
    }

    fn trailers(&mut self, trailers: HeaderMap) -> HookFuture<'_, BodyDecision> {
        self.note(format!("trailers {}", trailers.len()));
        Box::pin(async move {
            Ok(if trailers.contains_key("x-attack") {
                BodyDecision::Deny(deny())
            } else {
                BodyDecision::Allow(HeaderChanges::default())
            })
        })
    }

    fn finish(self: Box<Self>, end: RequestEnd) {
        self.note(format!("end {end:?}"));
    }
}

pub struct Budget {
    pub limit: AtomicU64,
    pub used: Arc<AtomicU64>,
}

struct Taken(Arc<AtomicU64>, u64);

impl Drop for Taken {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::SeqCst);
    }
}

impl MemoryBudget for Budget {
    fn try_reserve(&self, bytes: u64) -> Option<Reservation> {
        let limit = self.limit.load(Ordering::SeqCst);
        self.used
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |u| {
                (u + bytes <= limit).then_some(u + bytes)
            })
            .ok()?;
        Some(Box::new(Taken(Arc::clone(&self.used), bytes)))
    }

    /// Takes every reservation for the only one of its client.
    fn try_reserve_for(&self, client: IpAddr, percent: u8, bytes: u64) -> Option<Reservation> {
        assert!(client.is_loopback());
        let most = self.limit.load(Ordering::SeqCst) / 100 * u64::from(percent);
        (bytes <= most).then(|| self.try_reserve(bytes)).flatten()
    }
}

pub struct Setup {
    pub options: ListenerOptions,
    pub upstream: UpstreamOptions,
    pub script: Script,
    pub body: BodyMode,
    pub timeouts: RuleTimeouts,
    pub protocol: Protocol,
}

impl Default for Setup {
    fn default() -> Self {
        Setup {
            options: ListenerOptions::default(),
            upstream: UpstreamOptions::default(),
            script: Script::Allow,
            body: BodyMode::Inspect { max_bytes: 100_000 },
            timeouts: RuleTimeouts::default(),
            protocol: Protocol::Detect,
        }
    }
}

pub struct Running {
    pub addr: SocketAddr,
    pub hook: Arc<Hook>,
    pub budget: Arc<Budget>,
    pub drain: CancellationToken,
    pub listener: Arc<Listener>,
    pub proxy: Proxy,
}

pub fn rule(backend: Arc<Backend>, body: BodyMode) -> RuleSpec {
    RuleSpec {
        index: None,
        matches: Vec::new(),
        filters: Vec::new(),
        backends: vec![WeightedBackend::new(backend)],
        timeouts: RuleTimeouts::default(),
        connect_attempts: None,
        body,
    }
}

pub fn table(rules: Vec<RuleSpec>) -> RouteTable {
    RouteTable::compile(&[RouteSpec {
        id: "test/route".into(),
        created: 0,
        hostnames: Vec::new(),
        rules,
    }])
    .unwrap()
}

impl Setup {
    pub async fn start(self, backend: Arc<Backend>) -> Running {
        let mut rule = rule(backend, self.body);
        rule.timeouts = self.timeouts;
        self.start_with(table(vec![rule])).await
    }

    pub async fn start_with(self, routes: RouteTable) -> Running {
        let hook = Arc::new(Hook {
            script: Mutex::new(self.script),
            log: Arc::default(),
        });
        let budget = Arc::new(Budget {
            limit: AtomicU64::new(1 << 20),
            used: Arc::default(),
        });
        let proxy = Proxy::new(
            hook.clone(),
            budget.clone(),
            Arc::new(TcpConnector),
            self.upstream,
        );
        let listener = Listener::new(self.options, routes);
        let drain = CancellationToken::new();
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let running = Running {
            addr,
            hook,
            budget,
            drain: drain.clone(),
            listener: listener.clone(),
            proxy: proxy.clone(),
        };
        let protocol = self.protocol;
        tokio::spawn(async move {
            while let Ok((stream, peer)) = socket.accept().await {
                let (proxy, listener) = (proxy.clone(), listener.clone());
                let drain = drain.clone();
                tokio::spawn(async move {
                    let conn = ConnectionInfo {
                        peer,
                        local_port: addr.port(),
                        tls: false,
                        tls_scope: None,
                        tls_fingerprint: None,
                    };
                    proxy.serve(stream, conn, protocol, listener, drain).await
                });
            }
        });
        running
    }
}

impl Running {
    /// The same loopback set-up with another proxy and listener.
    pub async fn with(self, proxy: Proxy, listener: Arc<Listener>) -> Running {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let drain = self.drain.clone();
        let (p, l) = (proxy.clone(), listener.clone());
        tokio::spawn(async move {
            while let Ok((stream, peer)) = socket.accept().await {
                let (proxy, listener, drain) = (p.clone(), l.clone(), drain.clone());
                let conn = ConnectionInfo {
                    peer,
                    local_port: addr.port(),
                    tls: false,
                    tls_scope: None,
                    tls_fingerprint: None,
                };
                tokio::spawn(async move {
                    proxy
                        .serve(stream, conn, Protocol::Detect, listener, drain)
                        .await
                });
            }
        });
        Running {
            addr,
            proxy,
            listener,
            ..self
        }
    }

    pub async fn connect(&self) -> TcpStream {
        TcpStream::connect(self.addr).await.unwrap()
    }

    /// Sends `request` and reads until the proxy closes.
    pub async fn exchange(&self, request: &[u8]) -> String {
        let mut c = self.connect().await;
        c.write_all(request).await.unwrap();
        read_all(&mut c).await
    }

    pub async fn wait_ends(&self, n: usize) -> Vec<String> {
        for _ in 0..500 {
            let ends = self.hook.ends();
            if ends.len() >= n {
                return ends;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the inspection was not finished: {:?}", self.hook.log());
    }
}

pub async fn read_all(c: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let read = tokio::time::timeout(WAIT, c.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(read.is_ok(), "the connection stayed open after {text:?}");
    text
}

pub async fn read_until(c: &mut TcpStream, end: &str) -> String {
    let mut out = Vec::new();
    while !out.ends_with(end.as_bytes()) {
        let b = tokio::time::timeout(WAIT, c.read_u8()).await;
        let b = b.unwrap_or_else(|_| panic!("no {end:?} in {:?}", String::from_utf8_lossy(&out)));
        out.push(b.unwrap());
    }
    String::from_utf8(out).unwrap()
}

/// What a raw backend saw.
#[derive(Default)]
pub struct Seen {
    pub connections: AtomicUsize,
    pub requests: Mutex<Vec<String>>,
}

impl Seen {
    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

async fn read_request(c: &mut TcpStream) -> Option<String> {
    let mut out = Vec::new();
    while !out.ends_with(b"\r\n\r\n") {
        out.push(c.read_u8().await.ok()?);
    }
    let head = String::from_utf8(out.clone()).unwrap().to_lowercase();
    if head.contains("transfer-encoding: chunked") {
        let from = out.len();
        while !(out[from..].ends_with(b"0\r\n\r\n")) {
            out.push(c.read_u8().await.ok()?);
        }
    } else if let Some((_, rest)) = head.split_once("content-length: ") {
        let n: usize = rest.split("\r\n").next().unwrap().parse().unwrap();
        let mut body = vec![0; n];
        c.read_exact(&mut body).await.ok()?;
        out.extend(body);
    }
    Some(String::from_utf8(out).unwrap())
}

/// An HTTP/1.1 backend that answers every complete request with `response`; an empty response
/// closes the connection instead.
pub async fn h1_backend(response: &'static str) -> (Arc<Backend>, Arc<Seen>) {
    let (backend, seen, _) = plain_server(response).await;
    (backend, seen)
}

/// The same with its URL.
pub async fn plain_server(response: &'static str) -> (Arc<Backend>, Arc<Seen>, String) {
    let seen = Arc::new(Seen::default());
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let s = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = socket.accept().await {
            s.connections.fetch_add(1, Ordering::SeqCst);
            let s = s.clone();
            tokio::spawn(async move {
                while let Some(r) = read_request(&mut c).await {
                    s.requests.lock().unwrap().push(r);
                    if response.is_empty() || c.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let backend = Backend::new(BackendProtocol::Http1, None, vec![addr]);
    (backend, seen, format!("http://{addr}"))
}

/// A backend whose one connection the test plays itself.
pub async fn manual_backend() -> (Arc<Backend>, TcpListener) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    (
        Backend::new(BackendProtocol::Http1, None, vec![addr]),
        socket,
    )
}

/// An address nothing listens on.
pub async fn dead_address() -> SocketAddr {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    socket.local_addr().unwrap()
}

/// Waits until no more than `n` tasks are alive.
pub async fn tasks_back_to(n: usize) {
    let metrics = tokio::runtime::Handle::current().metrics();
    for _ in 0..300 {
        if metrics.num_alive_tasks() <= n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{} tasks alive, {n} expected", metrics.num_alive_tasks());
}

pub fn alive_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}
