//! FastWAF Gateway proxy: the data plane (L4 gateway contract §3.1, §3.2).
//!
//! Listener set and rebinding, TLS terminate and SNI peek, TCP and UDP forwarding, L4 limits,
//! memory budget and admission, backpressure, staged drain, the gateway snapshot sink on
//! 9444 and its `KeyStore`, the MQTT host (an adapter from `fastwaf_mqtt::Subject` to
//! `fastwaf_gw_model::MessageCtx`), metrics on 9090 and audit.
//!
//! Modules:
//!
//! - [`sink`]: the gateway `SnapshotSink` and [`keystore`]: listener keys in memory only;
//! - [`listeners`]: the listener manager (rebinding by diff), admission and the connection
//!   handlers; [`tls`]: handshakes and the ClientHello peek; [`udp`]: UDP sessions;
//! - [`forward`]: raw forwarding with backpressure; [`budget`]: the pod memory budget;
//!   [`memguard`]: the guard on the container's real memory use;
//! - [`conn`]: open connections and per-listener limits; [`evict`]: which connection or UDP
//!   session makes room on a full listener; [`drain`]: the staged drain;
//! - [`mqtt`]: the MQTT host on `fastwaf_mqtt::Session`; [`certid`]: the names of a verified
//!   client certificate for the MQTT identity binding;
//! - [`http`]: HTTP and HTTPS listeners on the HTTP core; [`waf`]: the WAF engine behind its
//!   inspection hook;
//! - [`metrics`], [`audit`], and the admin server ([`admin_router`]).
//!
//! [`Proxy`] is the in-process runtime: tests build it with [`ProxyOptions`], apply snapshots
//! with [`Proxy::apply`] (the same path the sink takes) and drive real sockets.

pub mod audit;
pub mod backend_tls;
pub mod budget;
pub mod certid;
pub mod conn;
pub mod drain;
pub mod evict;
mod features;
pub mod forward;
pub mod hello;
pub mod http;
pub mod ja4;
pub mod keystore;
pub mod linger;
pub mod listeners;
pub mod memguard;
pub mod metrics;
pub mod mqtt;
mod quic;
pub mod sink;
mod sources;
pub mod tls;
pub mod udp;
pub mod waf;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use fastwaf_core::{Digest, SnapshotError};
use fastwaf_gw_model::GatewayStore;
use fastwaf_gw_model::ir::ListenerMode;
use fastwaf_snapshot::codec::MAX_MESSAGE_BYTES;
use fastwaf_snapshot::proto::SYNC_PATH;
use fastwaf_snapshot::proto::snapshot_sink_server::SnapshotSinkServer;
use fastwaf_snapshot::{
    Manifest, PeerExtra, PeerIdentity, PeerServerConfig, SinkServer, TlsFiles, serve_peer,
};
use tokio_util::sync::CancellationToken;

use crate::audit::{Audit, AuditFn};
use crate::budget::{Budget, cgroup_memory_limit, pod_budget};
use crate::conn::ConnTable;
use crate::drain::SplitMix;
use crate::http::HttpRuntime;
pub use crate::http::WafOptions;
use crate::keystore::KeyStore;
use crate::listeners::{BindFailure, ListenerManager};
use crate::metrics::{Metrics, l1};
pub use crate::sink::GatewayIdentity;
use crate::sink::{GatewaySink, GatewaySinkConfig};

/// The pod this proxy runs as (downward API).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodIdentity {
    /// `POD_NAME`.
    pub name: String,
    /// `POD_UID`.
    pub uid: String,
}

/// Configuration of `fastwaf gateway proxy`.
#[derive(Clone, Debug)]
pub struct GatewayProxyConfig {
    /// Snapshot sink listen address (0.0.0.0:9444).
    pub snapshot_listen: SocketAddr,
    /// Server certificate, key and CA of the snapshot sink.
    pub snapshot_tls: TlsFiles,
    /// SAN the controller's client certificate must carry.
    pub controller_san: String,
    /// Admin listen address: metrics and probes (0.0.0.0:9090).
    pub admin_listen: SocketAddr,
    /// Listen address of the live view, a loopback address (127.0.0.1:9091).
    pub live_listen: SocketAddr,
    /// Pod identity.
    pub pod: PodIdentity,
    /// Memory limit; `None` reads the cgroup `memory.max`.
    pub memory_limit_bytes: Option<u64>,
    /// The Gateway this proxy serves; required by [`run`], which refuses snapshots of any other
    /// Gateway (contract amendment A23-C).
    pub gateway: Option<GatewayIdentity>,
    /// The WAF of HTTP and HTTPS listeners.
    pub waf: WafOptions,
}

/// Listener mode as a label.
pub fn mode_label(mode: ListenerMode) -> &'static str {
    match mode {
        ListenerMode::Enforce => "ENFORCE",
        ListenerMode::Observe => "OBSERVE",
        ListenerMode::Passthrough => "PASSTHROUGH",
    }
}

/// Readiness inputs: a snapshot applied, every listener of it bound, not draining.
#[derive(Debug, Default)]
pub struct Readiness {
    listeners_ok: AtomicBool,
    draining: AtomicBool,
}

impl Readiness {
    /// Records whether every listener of the current snapshot is bound.
    pub fn set_listeners_ok(&self, ok: bool) {
        self.listeners_ok.store(ok, Ordering::Release);
    }

    /// Readiness off for good (SIGTERM).
    pub fn set_draining(&self) {
        self.draining.store(true, Ordering::Release);
    }

    /// True after [`Readiness::set_draining`].
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }
}

/// State shared by the sink, the listener manager, every connection and the admin server.
pub struct Ctx {
    /// The snapshot store (one `load()` per decision).
    pub store: Arc<GatewayStore>,
    /// Listener keys.
    pub keys: Arc<KeyStore>,
    /// Metrics.
    pub metrics: Arc<Metrics>,
    /// Audit output.
    pub audit: Audit,
    /// Pod memory budget.
    pub budget: Arc<Budget>,
    /// Open connections.
    pub conns: Arc<ConnTable>,
    /// HTTP and HTTPS listeners.
    pub http: Arc<HttpRuntime>,
    /// Readiness.
    pub readiness: Readiness,
    /// Address listeners bind to.
    pub bind_ip: IpAddr,
    /// Per-pod seed (drain order, backend picks).
    pub seed: u64,
    /// Process clock origin.
    pub epoch: Instant,
    /// Turns to wait for the memory of a connection closed to make room.
    pub(crate) room_waiters: Arc<conn::SourceSlots>,
    memory_limit: Option<u64>,
    rng: Mutex<SplitMix>,
}

impl std::fmt::Debug for Ctx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ctx")
            .field("bind_ip", &self.bind_ip)
            .field("conns", &self.conns.len())
            .finish_non_exhaustive()
    }
}

impl Ctx {
    /// The shared generator.
    pub fn rng(&self) -> MutexGuard<'_, SplitMix> {
        conn::lock(&self.rng)
    }

    /// `/readyz`.
    pub fn ready(&self) -> bool {
        self.store.load().is_some()
            && self.readiness.listeners_ok.load(Ordering::Acquire)
            && !self.readiness.is_draining()
    }
}

/// Options of an in-process proxy.
#[derive(Clone)]
pub struct ProxyOptions {
    /// Address listeners bind to (0.0.0.0 in a pod, 127.0.0.1 in tests).
    pub bind_ip: IpAddr,
    /// Memory limit for the default pod budget.
    pub memory_limit: Option<u64>,
    /// Audit output; `None` writes JSON lines to stdout.
    pub audit: Option<AuditFn>,
    /// Seed; `None` draws one.
    pub seed: Option<u64>,
    /// The WAF of HTTP and HTTPS listeners.
    pub waf: WafOptions,
}

impl Default for ProxyOptions {
    fn default() -> Self {
        ProxyOptions {
            bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            memory_limit: None,
            audit: None,
            seed: None,
            waf: WafOptions::default(),
        }
    }
}

impl std::fmt::Debug for ProxyOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyOptions")
            .field("bind_ip", &self.bind_ip)
            .field("memory_limit", &self.memory_limit)
            .finish_non_exhaustive()
    }
}

/// The in-process proxy runtime.
#[derive(Clone, Debug)]
pub struct Proxy {
    /// Shared state.
    pub ctx: Arc<Ctx>,
    /// The listener manager.
    pub manager: Arc<ListenerManager>,
}

impl Proxy {
    /// A proxy with no snapshot and nothing bound.
    pub fn new(opts: ProxyOptions) -> Self {
        fastwaf_snapshot::tls::ensure_crypto_provider();
        let metrics = Arc::new(Metrics::default());
        let audit = match opts.audit {
            Some(f) => Audit::with(f, Arc::clone(&metrics)),
            None => Audit::stdout(Arc::clone(&metrics)),
        };
        let budget = Budget::new(pod_budget(None, opts.memory_limit));
        let http = Arc::new(HttpRuntime::new(opts.waf, Arc::clone(&budget)));
        let audit = audit.with_live(http.live().clone());
        let seed = opts.seed.unwrap_or_else(drain::random_seed);
        let ctx = Arc::new(Ctx {
            store: Arc::new(GatewayStore::new()),
            keys: Arc::new(KeyStore::new()),
            http,
            budget,
            metrics,
            audit,
            conns: Arc::new(ConnTable::default()),
            readiness: Readiness::default(),
            bind_ip: opts.bind_ip,
            seed,
            epoch: Instant::now(),
            room_waiters: Arc::default(),
            memory_limit: opts.memory_limit,
            rng: Mutex::new(SplitMix::new(seed ^ 0x5EED)),
        });
        let manager = ListenerManager::new(Arc::clone(&ctx));
        Proxy { ctx, manager }
    }

    /// After a swap: the budget limit from the new settings, then the listener manager.
    pub async fn after_apply(&self) -> Vec<BindFailure> {
        if let Some(snap) = self.ctx.store.load() {
            self.ctx.budget.set_limit(pod_budget(
                snap.settings.budget.pod_bytes,
                self.ctx.memory_limit,
            ));
            self.ctx
                .metrics
                .snapshot_generation
                .set(i64::try_from(self.ctx.store.generation()).unwrap_or(i64::MAX));
        }
        self.manager.sync().await
    }

    /// Applies a sealed snapshot directly (tests, and the same steps the sink takes):
    /// certificates into the key store, build with last-good, then [`Proxy::after_apply`].
    pub async fn apply(
        &self,
        manifest: &Manifest,
        objects: &HashMap<Digest, Arc<[u8]>>,
    ) -> Result<Vec<BindFailure>, Vec<SnapshotError>> {
        let mut plain = HashMap::new();
        for o in &manifest.objects {
            let Some(bytes) = objects.get(&o.digest) else {
                continue;
            };
            if o.kind.is_secret() {
                self.ctx
                    .keys
                    .insert_object(o.kind, o.digest, bytes.to_vec())
                    .map_err(|e| vec![e])?;
            } else {
                plain.insert(o.digest, Arc::clone(bytes));
            }
        }
        let secrets = self.ctx.keys.secrets_for(manifest);
        let store = Arc::clone(&self.ctx.store);
        let target = manifest.clone();
        let http = Arc::clone(&self.ctx.http);
        let built = tokio::task::spawn_blocking(move || {
            let mut all = Vec::new();
            let r = store.apply(|current| {
                crate::sink::build(&target, &plain, &secrets, current, Some(&http)).map_err(
                    |errors| {
                        let first = errors[0].clone();
                        all = errors;
                        first
                    },
                )
            });
            r.map(|_| ())
                .map_err(|first| if all.is_empty() { vec![first] } else { all })
        })
        .await
        .map_err(|_| {
            vec![SnapshotError::Format {
                message: "snapshot build panicked".into(),
            }]
        })?;
        match built {
            Ok(()) => {
                self.ctx.keys.commit(manifest);
                self.ctx
                    .metrics
                    .apply
                    .get_or_create(&l1("result", "ok"))
                    .inc();
                Ok(self.after_apply().await)
            }
            Err(e) => {
                self.ctx
                    .metrics
                    .apply
                    .get_or_create(&l1("result", "error"))
                    .inc();
                Err(e)
            }
        }
    }

    /// The gateway sink over this proxy's store and key store; every successful swap runs
    /// [`Proxy::after_apply`] and reports its bind failures.
    pub fn sink(&self, pod: &PodIdentity, controller_san: &str) -> GatewaySink {
        self.sink_for(pod, controller_san, None)
    }

    /// [`Proxy::sink`] that refuses snapshots of any Gateway but `gateway`.
    pub fn sink_for(
        &self,
        pod: &PodIdentity,
        controller_san: &str,
        gateway: Option<GatewayIdentity>,
    ) -> GatewaySink {
        let mut config = GatewaySinkConfig::new(pod.name.clone(), pod.uid.clone(), controller_san);
        config.gateway = gateway;
        config.http = Some(Arc::clone(&self.ctx.http));
        config.warnings = Some(self.manager.warnings());
        let me = self.clone();
        config.after_apply = Some(Arc::new(move || {
            let me = me.clone();
            Box::pin(async move {
                me.after_apply()
                    .await
                    .iter()
                    .map(BindFailure::to_apply_error)
                    .collect()
            })
        }));
        GatewaySink::new(
            config,
            Arc::clone(&self.ctx.store),
            Arc::clone(&self.ctx.keys),
            Arc::clone(&self.ctx.metrics),
        )
    }

    /// Updates the gauges that summarise state (before a scrape).
    pub fn refresh_metrics(&self, last_confirmed_ms: Option<u64>) {
        let m = &self.ctx.metrics;
        if let Some(snap) = self.ctx.store.load() {
            self.ctx.http.count_caches(&snap, m);
        }
        let conns = self.ctx.conns.all();
        m.conn_buffered_max
            .set(conns.iter().map(|c| c.buffered()).max().unwrap_or(0) as i64);
        m.buffered_total
            .set(conns.iter().map(|c| c.buffered()).sum::<u64>() as i64);
        m.conn_buffered_peak
            .set(self.ctx.conns.peak_buffered() as i64);
        m.budget
            .get_or_create(&l1("kind", "limit"))
            .set(i64::try_from(self.ctx.budget.limit()).unwrap_or(i64::MAX));
        m.budget
            .get_or_create(&l1("kind", "reserved"))
            .set(i64::try_from(self.ctx.budget.used()).unwrap_or(i64::MAX));
        m.ready.set(i64::from(self.ctx.ready()));
        if let Some(rss) = metrics::resident_memory() {
            m.rss.set(i64::try_from(rss).unwrap_or(i64::MAX));
        }
        if let Some(anon) = metrics::anon_resident_memory() {
            m.rss_anon.set(i64::try_from(anon).unwrap_or(i64::MAX));
        }
        if let Some(huge) = metrics::anon_huge_memory() {
            m.anon_huge.set(i64::try_from(huge).unwrap_or(i64::MAX));
        }
        let (capacity, state) = self.ctx.conns.capacity_totals();
        m.conn_buffer_capacity
            .set(i64::try_from(capacity).unwrap_or(i64::MAX));
        m.mqtt_state.set(i64::try_from(state).unwrap_or(i64::MAX));
        m.keystore_certs
            .set(i64::try_from(self.ctx.keys.len()).unwrap_or(i64::MAX));
        if let Some(h) = metrics::heap_stats() {
            m.heap_live
                .set(i64::try_from(h.live_bytes).unwrap_or(i64::MAX));
            m.heap_live_allocations
                .set(i64::try_from(h.live_allocations).unwrap_or(i64::MAX));
        }
        match last_confirmed_ms {
            Some(t) if t > 0 => {
                m.snapshot_age.set(
                    i64::try_from(audit::now_ms().saturating_sub(t) / 1000).unwrap_or(i64::MAX),
                );
            }
            _ => {
                m.snapshot_age.set(-1);
            }
        }
    }

    /// The staged shutdown (GW-12): readiness off; keep accepting for `acceptGrace`; close the
    /// listeners; spread the open sessions over `window` (each drains: stop reading from the
    /// client, flush for at most `flush`, goodbye, close); wait for them, at most `window +
    /// flush + 5 s`.
    pub async fn shutdown(&self) {
        self.ctx.readiness.set_draining();
        let d = self
            .ctx
            .store
            .load()
            .map(|s| s.settings.drain.clone())
            .unwrap_or_default();
        let ms = |v: u32| Duration::from_millis(u64::from(v));
        tracing::info!(
            sessions = self.ctx.conns.len(),
            "draining: readiness off, accepting for the grace period"
        );
        tokio::time::sleep(ms(d.accept_grace_ms)).await;
        self.manager.close_all().await;
        let conns = self.ctx.conns.all();
        let deadline =
            tokio::time::Instant::now() + ms(d.window_ms) + ms(d.flush_ms) + Duration::from_secs(5);
        drain::run(
            conns,
            ms(d.window_ms),
            self.ctx.seed,
            Arc::clone(&self.ctx.metrics),
            self.ctx.audit.clone(),
            "shutdown",
        )
        .await;
        while !self.ctx.conns.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.ctx.http.drain(ms(d.flush_ms)).await;
        tracing::info!(left = self.ctx.conns.len(), "drain finished");
    }
}

#[derive(Clone)]
struct AdminState {
    proxy: Proxy,
    sink: Option<GatewaySink>,
}

/// `/metrics`, `/readyz` and `/healthz`.
pub fn admin_router(proxy: Proxy, sink: Option<GatewaySink>) -> Router {
    async fn metrics(State(s): State<AdminState>) -> String {
        s.proxy
            .refresh_metrics(s.sink.as_ref().map(GatewaySink::last_confirmed_ms));
        if let Some(sink) = &s.sink {
            let (bytes, objects) = sink.cache_usage();
            let m = &s.proxy.ctx.metrics;
            m.object_cache_bytes
                .set(i64::try_from(bytes).unwrap_or(i64::MAX));
            m.object_cache_objects
                .set(i64::try_from(objects).unwrap_or(i64::MAX));
        }
        s.proxy.ctx.http.encode_metrics() + &s.proxy.ctx.metrics.render()
    }
    async fn ready(State(s): State<AdminState>) -> StatusCode {
        if s.proxy.ctx.ready() {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
    Router::new()
        .route("/metrics", get(metrics))
        .route("/readyz", get(ready))
        .route("/healthz", get(|| async { StatusCode::OK }))
        .with_state(AdminState { proxy, sink })
}

/// Serves the gateway sink of `proxy` on `listener` with the snapshot mTLS files: the
/// existing internal listener (`serve_peer`) with one extra method, `SYNC_PATH`, allowed for the
/// controller identity, and the services of the WAF plugins. A change of the controller CA closes
/// the open snapshot streams.
pub async fn serve_snapshot_sink(
    proxy: &Proxy,
    pod: &PodIdentity,
    listener: tokio::net::TcpListener,
    tls: TlsFiles,
    controller_san: &str,
) -> anyhow::Result<(GatewaySink, SinkServer)> {
    serve_gateway_sink(proxy, pod, None, listener, tls, controller_san).await
}

/// [`serve_snapshot_sink`] for the proxy of `gateway`: snapshots of any other Gateway are
/// refused.
pub async fn serve_gateway_sink(
    proxy: &Proxy,
    pod: &PodIdentity,
    gateway: Option<GatewayIdentity>,
    listener: tokio::net::TcpListener,
    tls: TlsFiles,
    controller_san: &str,
) -> anyhow::Result<(GatewaySink, SinkServer)> {
    let sink = proxy.sink_for(pod, controller_san, gateway);
    let routes_sink = sink.clone();
    let trust_sink = sink.clone();
    let extra = PeerExtra {
        methods: vec![(SYNC_PATH, PeerIdentity::Controller)],
        add_routes: Arc::new(move |b| {
            b.add_service(
                SnapshotSinkServer::new(routes_sink.clone())
                    .max_decoding_message_size(MAX_MESSAGE_BYTES)
                    .max_encoding_message_size(MAX_MESSAGE_BYTES),
            );
        }),
        on_trust_change: Some(Arc::new(move |id| {
            if id == PeerIdentity::Controller {
                let closed = trust_sink.close_streams();
                tracing::info!(closed, "controller CA changed; snapshot streams closed");
            }
        })),
    };
    let mut extras = vec![extra];
    extras.extend(
        proxy
            .ctx
            .http
            .listener_extras(pod)
            .map_err(anyhow::Error::from)?,
    );
    let mut config = PeerServerConfig::new(tls, controller_san);
    config.console = proxy.ctx.http.console();
    let server = serve_peer(None, extras, listener, config)
        .await
        .context("snapshot sink")?;
    Ok((sink, server))
}

/// Runs the proxy until `shutdown` is cancelled, then drains. Transparent huge pages are turned
/// off for the process first ([`budget::disable_transparent_huge_pages`]).
pub async fn run(cfg: GatewayProxyConfig, shutdown: CancellationToken) -> anyhow::Result<()> {
    let gateway = cfg
        .gateway
        .clone()
        .filter(|g| !g.namespace.is_empty() && !g.name.is_empty() && !g.uid.is_empty())
        .context("the Gateway identity is required: FASTWAF_GATEWAY_NAMESPACE, FASTWAF_GATEWAY_NAME and FASTWAF_GATEWAY_UID")?;
    let thp_off = budget::disable_transparent_huge_pages();
    tracing::info!(
        transparent_huge_pages_off = thp_off,
        "memory: transparent huge pages for the proxy process"
    );
    let memory_limit = cfg.memory_limit_bytes.or_else(cgroup_memory_limit);
    let proxy = Proxy::new(ProxyOptions {
        memory_limit,
        waf: cfg.waf,
        ..ProxyOptions::default()
    });
    if proxy.ctx.conns.probe.works().await == Some(false) {
        linger::warn_blind();
    }
    let guard = tokio::spawn(memguard::run(
        Arc::clone(&proxy.ctx),
        memguard::CGROUP.into(),
    ));
    let listener = tokio::net::TcpListener::bind(cfg.snapshot_listen)
        .await
        .with_context(|| format!("snapshot listen {}", cfg.snapshot_listen))?;
    tracing::info!(gateway = %format!("{}/{}", gateway.namespace, gateway.name), uid = %gateway.uid, "serving one Gateway");
    let (sink, server) = serve_gateway_sink(
        &proxy,
        &cfg.pod,
        Some(gateway),
        listener,
        cfg.snapshot_tls,
        &cfg.controller_san,
    )
    .await?;
    let admin_listener = tokio::net::TcpListener::bind(cfg.admin_listen)
        .await
        .with_context(|| format!("admin listen {}", cfg.admin_listen))?;
    let admin_stop = CancellationToken::new();
    let admin = {
        let router = admin_router(proxy.clone(), Some(sink.clone()));
        let stop = admin_stop.clone();
        tokio::spawn(async move {
            let _ = axum::serve(admin_listener, router)
                .with_graceful_shutdown(stop.cancelled_owned())
                .await;
        })
    };
    let live = fastwaf_dataplane::live::serve(
        cfg.live_listen,
        proxy.ctx.http.live().clone(),
        admin_stop.clone(),
    )
    .await;
    tracing::info!(snapshot = %server.local_addr(), admin = %cfg.admin_listen, "gateway proxy started; no listener is bound before the first snapshot");
    shutdown.cancelled().await;
    proxy.shutdown().await;
    guard.abort();
    sink.close_all();
    server.shutdown().await;
    admin_stop.cancel();
    drop(live);
    let _ = admin.await;
    Ok(())
}
