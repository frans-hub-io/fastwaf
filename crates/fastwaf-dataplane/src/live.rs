//! Live view: every decision as it is made, allowed requests included, for operators who watch.
//!
//! [`LiveTap`] is a bounded broadcast that costs one atomic load per request while nobody
//! watches. A watcher that cannot keep up loses the oldest events and is told how many
//! ([`GAP`]); requests never wait for it.
//!
//! [`serve`] streams the events as JSON lines on a loopback listener. Only processes in the
//! pod's network namespace reach it, which is where `kubectl port-forward` connects from, so
//! Kubernetes RBAC on `pods/portforward` decides who may watch. An event holds the fields of an
//! audit event that identify a request and its decision: no query, no header, no body.

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use fastwaf_core::{Action, RequestId};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use tokio_util::sync::CancellationToken;

/// Events a watcher may lag behind before it loses the oldest.
const QUEUE: usize = 4096;
/// Watchers per pod.
pub const MAX_WATCHERS: usize = 4;
/// Port of the live view.
pub const PORT: u16 = 9091;
/// Path of the stream.
pub const PATH: &str = "/live";
/// Path of the endpoints seen by `apiDiscovery`, one JSON document
/// ([`fastwaf_core::inventory::Listing`]).
pub const APIS_PATH: &str = "/apis";
/// Path of the scripts seen by `pageScripts`, one JSON document
/// ([`fastwaf_core::scripts::ScriptListing`]).
pub const SCRIPTS_PATH: &str = "/scripts";
/// An idle stream gets an empty line this often, so that a dead connection is noticed.
const KEEPALIVE: Duration = Duration::from_secs(10);
/// Rule ids per event.
const MAX_RULES: usize = 16;
/// `kind` of the line that reports lost events.
pub const GAP: &str = "gap";

/// `kind` of an answer to a client.
pub const RESPONSE: &str = "response";
/// `kind` of a TCP or TLS connection, or a UDP session.
pub const CONNECTION: &str = "connection";
/// `kind` of an MQTT operation.
pub const MQTT: &str = "mqtt";

/// One decision.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveEvent {
    /// `request`, `message` for a message of an upgraded connection, or [`RESPONSE`],
    /// [`CONNECTION`] or [`MQTT`].
    pub kind: &'static str,
    /// Unix time in milliseconds.
    pub at_ms: u64,
    /// Request id, the search key of the audit log; none before the inspection starts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<RequestId>,
    /// Gateway kind.
    pub gateway: &'static str,
    /// Listener of a connection or MQTT operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listener: Option<String>,
    /// What the request was bound to, such as `httproute/<ns>/<name>/<rule>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding: Option<String>,
    /// Policy that decided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Client address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<IpAddr>,
    /// Country of the client, with a country database.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<fastwaf_core::Country>,
    /// Autonomous system number of the client, with a network database.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    /// JA4 fingerprint of the TLS client, on FastWAF's own gateway.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja4: Option<fastwaf_core::Ja4>,
    /// Method, the transport of a connection, or the MQTT operation.
    pub method: String,
    /// Host, or the server name of a TLS connection.
    pub host: String,
    /// Path without the query, or the MQTT topic; at most 256 bytes. Normalized once the
    /// request is inspected, as received before.
    pub path: String,
    /// `allow`, `tag`, `log` or `block`.
    pub action: &'static str,
    /// What a monitoring policy would have done.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub would_be: Option<&'static str>,
    /// Status of a block or of a response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Reason of the decision.
    pub reason: Cow<'static, str>,
    /// Anomaly score.
    pub score: u32,
    /// Rules that counted, at most 16.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// Inspection time in microseconds.
    pub waf_micros: u64,
}

impl LiveEvent {
    /// An event of `kind` that happens now.
    pub fn now(kind: &'static str) -> Self {
        LiveEvent {
            kind,
            at_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            ..LiveEvent::default()
        }
    }
}

/// Where decisions are offered to watchers.
#[derive(Clone, Debug)]
pub struct LiveTap {
    watchers: Arc<AtomicUsize>,
    tx: broadcast::Sender<Arc<LiveEvent>>,
}

impl Default for LiveTap {
    fn default() -> Self {
        LiveTap {
            watchers: Arc::default(),
            tx: broadcast::Sender::new(QUEUE),
        }
    }
}

impl LiveTap {
    /// True while somebody watches; build an event only then.
    pub fn active(&self) -> bool {
        self.watchers.load(Ordering::Relaxed) > 0
    }

    /// Hands an event to the watchers without waiting.
    pub fn send(&self, event: LiveEvent) {
        let _ = self.tx.send(Arc::new(event));
    }

    /// A new watcher, or `None` when [`MAX_WATCHERS`] already watch.
    pub fn watch(&self) -> Option<Watcher> {
        self.watchers
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < MAX_WATCHERS).then_some(n + 1)
            })
            .ok()?;
        Some(Watcher {
            watchers: Arc::clone(&self.watchers),
            rx: self.tx.subscribe(),
        })
    }
}

/// A subscription; watching ends when it is dropped.
#[derive(Debug)]
pub struct Watcher {
    watchers: Arc<AtomicUsize>,
    rx: broadcast::Receiver<Arc<LiveEvent>>,
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.watchers.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What a watcher receives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Received {
    /// A decision.
    Event(Arc<LiveEvent>),
    /// This many events were lost because the watcher was too slow.
    Gap(u64),
}

impl Watcher {
    /// The next event; `None` when the process ends.
    pub async fn next(&mut self) -> Option<Received> {
        match self.rx.recv().await {
            Ok(e) => Some(Received::Event(e)),
            Err(RecvError::Lagged(n)) => Some(Received::Gap(n)),
            Err(RecvError::Closed) => None,
        }
    }
}

/// Events per second a watcher gets at most, so that watching a busy pod without a filter does
/// not take the time of the inspection.
pub const MAX_EVENTS_PER_SECOND: u32 = 1000;

/// The events of a [`Watcher`] that match a filter, at most [`MAX_EVENTS_PER_SECOND`].
#[derive(Debug)]
pub struct Feed {
    watcher: Watcher,
    filter: Filter,
    second: tokio::time::Instant,
    sent: u32,
    lost: u64,
}

impl Feed {
    /// The events of `watcher` that match `filter`.
    pub fn new(watcher: Watcher, filter: Filter) -> Self {
        Feed {
            watcher,
            filter,
            second: tokio::time::Instant::now(),
            sent: 0,
            lost: 0,
        }
    }

    /// The next event or gap; `None` when the process ends. Cancel safe.
    pub async fn next(&mut self) -> Option<Received> {
        loop {
            let ends = self.second + Duration::from_secs(1);
            let next = if self.lost > 0 {
                tokio::select! {
                    biased;
                    () = tokio::time::sleep_until(ends) => None,
                    n = self.watcher.next() => Some(n?),
                }
            } else {
                Some(self.watcher.next().await?)
            };
            let now = tokio::time::Instant::now();
            if now >= ends {
                self.second = now;
                self.sent = 0;
            }
            match next {
                Some(Received::Gap(n)) if self.lost == 0 => return Some(Received::Gap(n)),
                Some(Received::Gap(n)) => self.lost += n,
                Some(Received::Event(e)) if self.filter.matches(&e) => {
                    if self.sent < MAX_EVENTS_PER_SECOND && self.lost == 0 {
                        self.sent += 1;
                        return Some(Received::Event(e));
                    }
                    self.lost += 1;
                }
                Some(Received::Event(_)) => {}
                None => return Some(Received::Gap(std::mem::take(&mut self.lost))),
            }
        }
    }
}

/// Query of the stream: an event must match every given field.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Filter {
    /// Decisions, comma-separated: `allow`, `tag`, `log`, `block`.
    pub action: Option<String>,
    /// Exact host, ignoring case.
    pub host: Option<String>,
    /// Path prefix.
    pub path: Option<String>,
    /// Text the binding contains, such as `httproute/shop/`.
    pub binding: Option<String>,
    /// Client address.
    pub client: Option<IpAddr>,
    /// Countries of the client, comma-separated: two-letter codes, or `ZZ` for an unknown one.
    pub country: Option<String>,
    /// Request id.
    pub request_id: Option<String>,
}

impl Filter {
    /// Whether every given decision exists and every country is a code.
    pub fn valid(&self) -> bool {
        self.country.as_deref().is_none_or(|c| {
            c.split(',')
                .all(|c| c.parse::<fastwaf_core::Country>().is_ok())
        }) && self.action.as_deref().is_none_or(|a| {
            a.split(',').all(|a| {
                [Action::Allow, Action::Tag, Action::Log, Action::Block]
                    .iter()
                    .any(|k| k.as_str() == a)
            })
        })
    }

    /// True when `e` matches.
    pub fn matches(&self, e: &LiveEvent) -> bool {
        self.action
            .as_deref()
            .is_none_or(|a| a.split(',').any(|a| a == e.action))
            && self
                .host
                .as_deref()
                .is_none_or(|h| h.eq_ignore_ascii_case(&e.host))
            && self.path.as_deref().is_none_or(|p| e.path.starts_with(p))
            && self
                .binding
                .as_deref()
                .is_none_or(|b| e.binding.as_deref().is_some_and(|r| r.contains(b)))
            && self.client.is_none_or(|c| e.client_ip == Some(c))
            && self.country.as_deref().is_none_or(|all| {
                let country = e.country.map(|c| c.to_string());
                all.split(',')
                    .any(|c| c == country.as_deref().unwrap_or("ZZ"))
            })
            && self
                .request_id
                .as_deref()
                .is_none_or(|r| e.request_id.as_ref().is_some_and(|id| r == id.as_str()))
    }
}

/// Rule ids for an event: each once, at most 16.
pub(crate) fn rule_ids<'a>(rules: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for r in rules {
        if out.len() == MAX_RULES {
            break;
        }
        if !out.iter().any(|o| o == r) {
            out.push(r.to_owned());
        }
    }
    out
}

fn line(value: &impl Serialize) -> Option<Bytes> {
    let mut v = serde_json::to_vec(value).ok()?;
    v.push(b'\n');
    Some(v.into())
}

#[derive(Clone)]
struct LiveState {
    tap: LiveTap,
    stop: CancellationToken,
}

fn router(state: LiveState) -> Router {
    Router::new()
        .route(PATH, get(stream))
        .route(APIS_PATH, get(apis))
        .route(SCRIPTS_PATH, get(scripts))
        .with_state(state)
}

/// Browsers are refused: a page must not read the stream through a port an operator forwarded.
fn from_browser(headers: &HeaderMap) -> bool {
    headers.contains_key(header::ORIGIN)
        || headers.contains_key("sec-fetch-site")
        || !headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(|h| h.rsplit_once(':').map_or(h, |(name, _)| name))
            .is_some_and(|name| matches!(name, "localhost" | "127.0.0.1" | "[::1]"))
}

async fn apis(headers: HeaderMap) -> Response {
    if from_browser(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    axum::Json(fastwaf_core::inventory::listing()).into_response()
}

async fn scripts(headers: HeaderMap) -> Response {
    if from_browser(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    axum::Json(fastwaf_core::scripts::listing()).into_response()
}

async fn stream(
    State(state): State<LiveState>,
    headers: HeaderMap,
    query: Result<Query<Filter>, axum::extract::rejection::QueryRejection>,
) -> Response {
    if from_browser(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let filter = match query {
        Ok(Query(f)) if f.valid() => f,
        _ => return (StatusCode::BAD_REQUEST, "unknown filter\n").into_response(),
    };
    let Some(watcher) = state.tap.watch() else {
        return (StatusCode::TOO_MANY_REQUESTS, "too many watchers\n").into_response();
    };
    let body = lines(Feed::new(watcher, filter), state.stop);
    (
        [(header::CONTENT_TYPE, "application/x-ndjson")],
        Body::from_stream(body),
    )
        .into_response()
}

fn lines(
    mut feed: Feed,
    stop: CancellationToken,
) -> impl tokio_stream::Stream<Item = Result<Bytes, std::convert::Infallible>> {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        if tx.send(Ok(Bytes::from_static(b"\n"))).await.is_err() {
            return;
        }
        loop {
            let next = tokio::select! {
                () = stop.cancelled() => return,
                () = tx.closed() => return,
                n = tokio::time::timeout(KEEPALIVE, feed.next()) => n,
            };
            let out = match next {
                Err(_) => Some(Bytes::from_static(b"\n")),
                Ok(None) => return,
                Ok(Some(Received::Gap(lost))) => {
                    line(&serde_json::json!({"kind": GAP, "lost": lost}))
                }
                Ok(Some(Received::Event(e))) => line(&*e),
            };
            if let Some(b) = out {
                tokio::select! {
                    () = stop.cancelled() => return,
                    r = tx.send(Ok(b)) => if r.is_err() { return },
                }
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// A running live listener.
#[derive(Debug)]
pub struct LiveServer {
    /// Bound address.
    pub addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for LiveServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Serves the stream of `tap` on `addr` until `stop`. Traffic matters more than watching it: an
/// address that is not loopback or cannot be bound is logged and nothing is served.
pub async fn serve(addr: SocketAddr, tap: LiveTap, stop: CancellationToken) -> Option<LiveServer> {
    if !addr.ip().is_loopback() {
        tracing::error!(%addr, "the live view is served on a loopback address only");
        return None;
    }
    let bound = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l.local_addr().map(|a| (l, a)),
        Err(e) => Err(e),
    };
    let (listener, addr) = match bound {
        Ok(b) => b,
        Err(error) => {
            tracing::warn!(%addr, %error, "the live view is not available");
            return None;
        }
    };
    let app = router(LiveState {
        tap,
        stop: stop.clone(),
    });
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(stop.cancelled_owned())
            .await;
    });
    Some(LiveServer { addr, task })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    fn event(action: &'static str, host: &str, path: &str) -> LiveEvent {
        LiveEvent {
            kind: "request",
            at_ms: 1,
            request_id: Some(RequestId::generate()),
            gateway: "envoy-gateway",
            binding: Some("httproute/shop/orders/rule/0".into()),
            policy: Some("shop/base".into()),
            client_ip: Some("192.0.2.7".parse().expect("ip")),
            method: "GET".into(),
            host: host.into(),
            path: path.into(),
            action,
            reason: "allowed".into(),
            waf_micros: 10,
            ..LiveEvent::default()
        }
    }

    async fn open(addr: SocketAddr, target: &str, extra: &str) -> BufReader<TcpStream> {
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n{extra}\r\n").as_bytes())
            .await
            .expect("write");
        BufReader::new(s)
    }

    async fn status(addr: SocketAddr, target: &str, extra: &str) -> String {
        let mut l = String::new();
        open(addr, target, extra)
            .await
            .read_line(&mut l)
            .await
            .expect("status line");
        l.split(' ').nth(1).unwrap_or_default().to_owned()
    }

    async fn until(r: &mut BufReader<TcpStream>, needle: &str) -> String {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let mut l = String::new();
                assert!(r.read_line(&mut l).await.expect("read") > 0, "stream ended");
                if l.contains(needle) {
                    return l;
                }
            }
        })
        .await
        .expect("line in time")
    }

    async fn idle(tap: &LiveTap) {
        for _ in 0..500 {
            if !tap.active() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the watcher was not released");
    }

    #[tokio::test]
    async fn streams_matching_events_and_releases_the_watcher() {
        let tap = LiveTap::default();
        let stop = CancellationToken::new();
        let srv = serve("127.0.0.1:0".parse().expect("addr"), tap.clone(), stop)
            .await
            .expect("bound");
        assert!(!tap.active());
        let mut r = open(
            srv.addr,
            "/live?action=allow,block&host=A.example&path=/v1",
            "",
        )
        .await;
        until(&mut r, "x-ndjson").await;
        assert!(tap.active());
        tap.send(event("log", "a.example", "/v1/x"));
        tap.send(event("allow", "b.example", "/v1/x"));
        tap.send(event("allow", "a.example", "/v2/x"));
        tap.send(event("block", "a.example", "/v1/hit"));
        let first = until(&mut r, "{").await;
        assert!(first.contains("\"path\":\"/v1/hit\""), "{first}");
        assert!(first.contains("\"requestId\":"), "{first}");
        drop(r);
        idle(&tap).await;
    }

    #[tokio::test]
    async fn refuses_browsers_unknown_filters_and_too_many_watchers() {
        let tap = LiveTap::default();
        let srv = serve(
            "127.0.0.1:0".parse().expect("addr"),
            tap.clone(),
            CancellationToken::new(),
        )
        .await
        .expect("bound");
        let a = srv.addr;
        assert_eq!(
            status(a, "/live", "Origin: https://evil.example\r\n").await,
            "403"
        );
        assert_eq!(status(a, "/live", "Sec-Fetch-Site: none\r\n").await, "403");
        assert_eq!(status(a, "/apis", "Sec-Fetch-Site: none\r\n").await, "403");
        assert_eq!(status(a, "/apis", "").await, "200");
        assert_eq!(
            status(a, "/scripts", "Sec-Fetch-Site: none\r\n").await,
            "403"
        );
        assert_eq!(status(a, "/scripts", "").await, "200");
        assert_eq!(status(a, "/live?hots=x", "").await, "400");
        assert_eq!(status(a, "/live?action=drop", "").await, "400");
        assert_eq!(status(a, "/live?country=ua", "").await, "400");
        idle(&tap).await;
        let held: Vec<_> = (0..MAX_WATCHERS)
            .map(|_| tap.watch().expect("slot"))
            .collect();
        assert_eq!(status(a, "/live", "").await, "429");
        drop(held);
        assert_eq!(status(a, "/live", "").await, "200");
    }

    #[tokio::test]
    async fn refuses_a_rebound_host() {
        let srv = serve(
            "127.0.0.1:0".parse().expect("addr"),
            LiveTap::default(),
            CancellationToken::new(),
        )
        .await
        .expect("bound");
        let mut s = TcpStream::connect(srv.addr).await.expect("connect");
        s.write_all(b"GET /live HTTP/1.1\r\nHost: evil.example:9091\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut out = String::new();
        s.read_to_string(&mut out).await.expect("read");
        assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    }

    #[tokio::test]
    async fn a_slow_watcher_is_told_what_it_lost() {
        let tap = LiveTap::default();
        let mut w = tap.watch().expect("slot");
        for _ in 0..QUEUE + 10 {
            tap.send(event("allow", "a.example", "/"));
        }
        assert_eq!(w.next().await, Some(Received::Gap(10)));
        assert!(matches!(w.next().await, Some(Received::Event(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn a_watcher_gets_a_limited_rate_and_the_number_left_out() {
        let tap = LiveTap::default();
        let only = Filter {
            action: Some("block".into()),
            ..Filter::default()
        };
        let mut feed = Feed::new(tap.watch().expect("slot"), only);
        for _ in 0..MAX_EVENTS_PER_SECOND + 7 {
            tap.send(event("allow", "a.example", "/"));
            tap.send(event("block", "a.example", "/"));
        }
        for _ in 0..MAX_EVENTS_PER_SECOND {
            assert!(matches!(feed.next().await, Some(Received::Event(e)) if e.action == "block"));
        }
        assert_eq!(feed.next().await, Some(Received::Gap(7)));
        tap.send(event("block", "b.example", "/"));
        assert!(matches!(feed.next().await, Some(Received::Event(e)) if e.host == "b.example"));
    }

    #[test]
    fn countries_are_compared_as_codes() {
        let filter = |c: &str| Filter {
            country: Some(c.into()),
            ..Filter::default()
        };
        let unknown = event("allow", "a.example", "/");
        let known = LiveEvent {
            country: "UA".parse().ok(),
            ..unknown.clone()
        };
        for (codes, of_known, of_unknown) in [
            ("UA", true, false),
            ("PL,ZZ", false, true),
            ("PL,UA", true, false),
        ] {
            let f = filter(codes);
            assert!(f.valid());
            assert_eq!(
                (f.matches(&known), f.matches(&unknown)),
                (of_known, of_unknown)
            );
        }
        assert!(!filter("UA,").valid() && !filter("Ukraine").valid());
    }

    #[tokio::test]
    async fn serves_on_loopback_only() {
        let tap = LiveTap::default();
        let any = "0.0.0.0:0".parse().expect("addr");
        assert!(serve(any, tap, CancellationToken::new()).await.is_none());
    }

    #[test]
    fn rules_are_listed_once_and_bounded() {
        let many: Vec<String> = (0..40).map(|i| (i / 2).to_string()).collect();
        let ids = rule_ids(many.iter().map(String::as_str));
        assert_eq!(ids.len(), MAX_RULES);
        assert_eq!(ids[..2], ["0", "1"]);
    }
}
