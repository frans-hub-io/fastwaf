//! FastWAF data plane (contract §0, §2.3, §7, §9, §10).
//!
//! Gateways call the data plane per request:
//!
//! - [`ext_proc`]: `envoy.service.ext_proc.v3.ExternalProcessor` on 9002 (Envoy Gateway,
//!   kgateway, Istio);
//! - [`ext_authz`]: `envoy.service.auth.v3.Authorization` on 9002 (request-only);
//! - [`forward_auth`]: `ANY /v1/check/{namespace}/{name}[/{*original}]` on 8081 (Traefik
//!   ForwardAuth, Gateway API `ExternalAuth`);
//! - [`embedded`]: the same lifecycle in the process of FastWAF's own HTTP proxy;
//! - [`admin`]: `/metrics`, `/healthz`, `/readyz` on 9090.
//!
//! Requests map to policies only through gateway-provided data ([`mapping`]) and the snapshot's
//! binding table; each request keeps the `Arc` of the snapshot it started on ([`exchange`]).
//! Snapshots come from the [`SnapshotSource`] chosen by `snapshot.source`: the controller push
//! ([`SinkSnapshotSource`], `SnapshotSink` on 9444 with mTLS, §5.2) or the directory source
//! ([`DirSource`], used by tests, the go-ftw harness and `--snapshot-dir`). Both build with
//! `fastwaf_snapshot::apply::build_snapshot` and swap into one store.
//!
//! Never logged: header values, cookies, query values, bodies.

pub mod admin;
pub mod audit;
pub mod client_ip;
pub mod config;
pub mod detail;
pub mod embedded;
pub mod exchange;
pub mod ext_authz;
pub mod ext_proc;
pub mod forward_auth;
pub mod gateway_tls;
pub mod limiter;
pub mod mapping;
pub mod metrics;
pub mod payload;
pub mod peer;
pub mod rate_metrics;
pub mod runtime;
pub mod saturation;
pub mod sink;
pub mod source;
pub mod state;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use fastwaf_core::PluginRegistry;
use fastwaf_snapshot::EngineStore;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

pub use config::{DataPlaneConfig, SourceKind};
pub use peer::{PeerContext, PeerIdentity, PeerService, SnapshotView};
pub use sink::{PodIdentity, SinkSnapshotSource};
pub use source::{DirSource, SnapshotApplier, SnapshotBuilder, SnapshotSource, load_snapshot_dir};

use crate::audit::AuditSink;
use crate::client_ip::{ClientIpResolver, ClientIpStats};
use crate::config::TlsListener;
use crate::gateway_tls::{GatewayTls, TlsIncoming, spawn_acceptor};
use crate::limiter::EvalLimiter;
use crate::metrics::Metrics;
use crate::state::{Readiness, Shared};

/// Time allowed for servers to stop after the drain period.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// Time exporters get to flush after the request listeners stopped.
const EXPORTER_DRAIN: Duration = Duration::from_secs(5);

/// A data plane with its listeners bound, ready to serve.
pub struct DataPlane {
    shared: Arc<Shared>,
    applier: SnapshotApplier,
    sources: Vec<Box<dyn SnapshotSource>>,
    snapshot_addr: Option<SocketAddr>,
    grpc: TcpListener,
    http: TcpListener,
    admin: TcpListener,
    gateway_tls: Option<Arc<GatewayTls>>,
}

fn edition(registry: &PluginRegistry) -> &'static str {
    if registry.plugin_ids().iter().any(|p| p.feature.is_some()) {
        "enterprise"
    } else {
        "community"
    }
}

impl DataPlane {
    /// Validates the configuration and binds the gRPC, HTTP and admin listeners and the
    /// snapshot source of `snapshot.source`: the sink (with the pod identity from `POD_NAME` and
    /// `POD_UID`, required) or the directory source.
    pub async fn bind(registry: PluginRegistry, cfg: DataPlaneConfig) -> anyhow::Result<Self> {
        Self::bind_as(registry, cfg, PodIdentity::from_env()).await
    }

    /// [`DataPlane::bind`] with an explicit pod identity (needed by the sink source).
    pub async fn bind_as(
        registry: PluginRegistry,
        cfg: DataPlaneConfig,
        pod: Option<PodIdentity>,
    ) -> anyhow::Result<Self> {
        Self::bind_with(registry, Vec::new(), cfg, pod).await
    }

    /// [`DataPlane::bind_as`] with plugin services on the internal listener (contract §15.10).
    /// Every key of `plugins` must name a registered plugin. With plugin services the listener
    /// also runs under `snapshot.source: dir` (serving only them), and the pod identity is
    /// required.
    pub async fn bind_with(
        registry: PluginRegistry,
        extras: Vec<Arc<dyn PeerService>>,
        cfg: DataPlaneConfig,
        pod: Option<PodIdentity>,
    ) -> anyhow::Result<Self> {
        cfg.validate()?;
        fastwaf_engine::ratelimit::set_max_keys_per_limit(cfg.rate_limits.max_keys_per_limit);
        fastwaf_engine::ratelimit::set_process_max_keys(cfg.rate_limits.max_keys);
        let known: Vec<String> = registry
            .plugin_ids()
            .into_iter()
            .map(|p| p.id)
            .chain(extras.iter().map(|e| e.id().to_owned()))
            .collect();
        if let Some(unknown) = cfg.plugins.keys().find(|k| !known.contains(k)) {
            anyhow::bail!("plugins.{unknown}: no registered plugin has this id");
        }
        let edition = if extras.iter().any(|e| e.feature().is_some()) {
            "enterprise"
        } else {
            edition(&registry)
        };
        let mut metrics = Metrics::new(edition);
        fastwaf_observe::register_metrics(metrics.registry_mut());
        for e in &extras {
            e.register_metrics(metrics.registry_mut());
        }
        let metrics = Arc::new(metrics);
        let store = Arc::new(EngineStore::new());
        let process_start = std::time::SystemTime::now();
        let audit = AuditSink::new(
            cfg.audit.stdout,
            registry.exporters.clone(),
            Arc::clone(&metrics),
        )
        .with_payload_envelopes(cfg.audit.payload_envelopes);
        let adapters = cfg
            .adapters
            .order
            .iter()
            .filter_map(|k| mapping::ext_proc_adapter(*k))
            .collect();
        let gateway_tls = if cfg.tls.gateway.enabled {
            Some(GatewayTls::load(&cfg.tls.gateway, Arc::clone(&metrics))?)
        } else {
            None
        };
        let client_ip_stats = Arc::new(ClientIpStats::default());
        let pong_stats = Arc::clone(&client_ip_stats);
        let pong: fastwaf_snapshot::sink::PongSource =
            Arc::new(move || fastwaf_snapshot::proto::Pong {
                client_ip: pong_stats.report(),
            });
        let grpc = TcpListener::bind(cfg.listen.grpc).await?;
        let http = TcpListener::bind(cfg.listen.http).await?;
        let admin = TcpListener::bind(cfg.listen.admin).await?;
        let mut sources: Vec<Box<dyn SnapshotSource>> = Vec::new();
        let mut snapshot_addr = None;
        let peer_extras = |pod: &PodIdentity| -> Vec<fastwaf_snapshot::PeerExtra> {
            extras
                .iter()
                .map(|svc| {
                    let ctx = PeerContext {
                        pod: pod.clone(),
                        process_start,
                        version: env!("CARGO_PKG_VERSION"),
                        edition,
                        plugins: registry.plugin_ids(),
                        snapshot: SnapshotView::new(Arc::clone(&store)),
                        config: cfg.plugins.get(svc.id()).cloned(),
                        audit_dropped: metrics
                            .audit_dropped
                            .get_or_create(&crate::metrics::ExporterLabels {
                                exporter: svc.id().replace('-', "_"),
                            })
                            .clone(),
                        drain_seconds: cfg.shutdown.drain_seconds,
                    };
                    let routes_svc = Arc::clone(svc);
                    let trust_svc = Arc::clone(svc);
                    fastwaf_snapshot::PeerExtra {
                        methods: svc.methods().to_vec(),
                        add_routes: Arc::new(move |b| routes_svc.routes(&ctx, b)),
                        on_trust_change: Some(Arc::new(move |id| trust_svc.trust_changed(id))),
                    }
                })
                .collect()
        };
        match (cfg.snapshot.source(), &cfg.snapshot.dir) {
            (SourceKind::Dir, Some(dir)) => {
                sources.push(Box::new(DirSource::new(
                    dir.clone(),
                    Duration::from_millis(cfg.snapshot.poll_millis),
                )));
                if !extras.is_empty() {
                    let pod = pod.ok_or_else(|| {
                        anyhow::anyhow!(
                            "POD_NAME and POD_UID must be set when plugins serve on the internal listener"
                        )
                    })?;
                    let peer = SinkSnapshotSource::bind_with(
                        &cfg,
                        pod.clone(),
                        edition,
                        false,
                        peer_extras(&pod),
                        Some(Arc::clone(&metrics)),
                    )
                    .await?
                    .with_pong(Arc::clone(&pong));
                    snapshot_addr = Some(peer.local_addr()?);
                    sources.push(Box::new(peer));
                }
            }
            (SourceKind::Dir, None) => anyhow::bail!("snapshot.dir: required with source: dir"),
            (SourceKind::Sink, _) => {
                let pod = pod.ok_or_else(|| {
                    anyhow::anyhow!("POD_NAME and POD_UID must be set for snapshot.source: sink")
                })?;
                let sink = SinkSnapshotSource::bind_with(
                    &cfg,
                    pod.clone(),
                    edition,
                    true,
                    peer_extras(&pod),
                    Some(Arc::clone(&metrics)),
                )
                .await?
                .with_pong(Arc::clone(&pong));
                snapshot_addr = Some(sink.local_addr()?);
                sources.push(Box::new(sink));
            }
        }
        let applier = SnapshotApplier::new(Arc::clone(&store), Arc::clone(&metrics), registry);
        let client_ip = ClientIpResolver::from_config(&cfg.client_ip);
        let payload = crate::payload::PayloadCapturer::new(&cfg.payload_capture)
            .map_err(|m| anyhow::anyhow!("payloadCapture: {m}"))?
            .map(Arc::new);
        let shared = Arc::new(Shared {
            streams: Arc::new(Semaphore::new(cfg.grpc.max_streams)),
            limiter: EvalLimiter::from_config(&cfg.evaluation),
            client_ip,
            client_ip_stats,
            cfg,
            store,
            metrics,
            audit,
            adapters,
            readiness: Readiness::default(),
            payload,
        });
        let applier =
            applier.with_runtime(Arc::new(runtime::RuntimeApplier::new(Arc::clone(&shared))));
        shared
            .metrics
            .eval_slots
            .set(i64::try_from(shared.limiter.slots()).unwrap_or(i64::MAX));
        let cpus = limiter::cpu_capacity();
        shared.metrics.cpus.set(cpus);
        tracing::info!(
            cpus,
            slots = shared.limiter.slots(),
            max_queued = shared.cfg.evaluation.max_queued,
            "evaluation slots"
        );
        Ok(DataPlane {
            shared,
            applier,
            sources,
            snapshot_addr,
            grpc,
            http,
            admin,
            gateway_tls,
        })
    }

    /// Adds another snapshot source.
    pub fn add_source(&mut self, source: Box<dyn SnapshotSource>) {
        self.sources.push(source);
    }

    /// Applies snapshots directly (tests, embedding).
    pub fn applier(&self) -> SnapshotApplier {
        self.applier.clone()
    }

    /// The snapshot store.
    pub fn store(&self) -> Arc<EngineStore> {
        Arc::clone(&self.shared.store)
    }

    /// Bound gRPC address (ext_proc, ext_authz).
    pub fn grpc_addr(&self) -> std::io::Result<SocketAddr> {
        self.grpc.local_addr()
    }

    /// Bound forward-auth address.
    pub fn http_addr(&self) -> std::io::Result<SocketAddr> {
        self.http.local_addr()
    }

    /// Bound admin address.
    pub fn admin_addr(&self) -> std::io::Result<SocketAddr> {
        self.admin.local_addr()
    }

    /// Bound `SnapshotSink` address (`snapshot.source: sink` only).
    pub fn snapshot_addr(&self) -> Option<SocketAddr> {
        self.snapshot_addr
    }

    /// Serves until `shutdown`, then turns readiness off, keeps serving for
    /// `shutdown.drainSeconds`, and stops (§10.1).
    pub async fn serve(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        let DataPlane {
            shared,
            applier,
            sources,
            snapshot_addr: _,
            grpc,
            http,
            admin,
            gateway_tls,
        } = self;
        let cfg = &shared.cfg;
        let stop = CancellationToken::new();
        let sources_stop = CancellationToken::new();
        let admin_stop = CancellationToken::new();
        for s in sources {
            let name = s.name();
            let fut = s.run(applier.clone(), sources_stop.clone());
            tokio::spawn(async move {
                if let Err(e) = fut.await {
                    tracing::error!(source = name, error = %e, "snapshot source stopped");
                }
            });
        }
        let per_conn = cfg.grpc.max_concurrent_streams_per_connection;
        let grpc_stop = stop.clone();
        let tls_stop = CancellationToken::new();
        if let Some(tls) = &gateway_tls {
            tls.spawn_reloader(tls_stop.clone());
        }
        let grpc_router = tonic::transport::Server::builder()
            .http2_keepalive_interval(Some(Duration::from_secs(cfg.grpc.keepalive_seconds.max(1))))
            .max_concurrent_streams(per_conn)
            .concurrency_limit_per_connection(usize::try_from(per_conn).unwrap_or(usize::MAX))
            .tcp_nodelay(true)
            .add_service(ext_proc::ExtProcService::server(Arc::clone(&shared)))
            .add_service(ext_authz::ExtAuthzService::server(Arc::clone(&shared)));
        let grpc_signal = async move { grpc_stop.cancelled().await };
        let mut grpc_task = match gateway_tls
            .as_ref()
            .filter(|_| cfg.tls.gateway.serves(TlsListener::Grpc))
        {
            Some(tls) => {
                let rx = spawn_acceptor(grpc, Arc::clone(tls), TlsListener::Grpc, stop.clone());
                let incoming = tokio_stream::StreamExt::map(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                    |(s, _)| Ok::<_, std::io::Error>(s),
                );
                tokio::spawn(grpc_router.serve_with_incoming_shutdown(incoming, grpc_signal))
            }
            None => tokio::spawn(grpc_router.serve_with_incoming_shutdown(
                tonic::transport::server::TcpIncoming::from(grpc).with_nodelay(Some(true)),
                grpc_signal,
            )),
        };
        let http_stop = stop.clone();
        let http_signal = async move { http_stop.cancelled().await };
        let fa_router = forward_auth::router(Arc::clone(&shared));
        let mut http_task = match gateway_tls
            .as_ref()
            .filter(|_| cfg.tls.gateway.serves(TlsListener::Http))
        {
            Some(tls) => {
                let local = http.local_addr()?;
                let rx = spawn_acceptor(http, Arc::clone(tls), TlsListener::Http, stop.clone());
                tokio::spawn(std::future::IntoFuture::into_future(
                    axum::serve(TlsIncoming::new(rx, local), fa_router)
                        .with_graceful_shutdown(http_signal),
                ))
            }
            None => tokio::spawn(std::future::IntoFuture::into_future(
                axum::serve(http, fa_router).with_graceful_shutdown(http_signal),
            )),
        };
        let admin_stop2 = admin_stop.clone();
        let admin_server = axum::serve(admin, admin::router(Arc::clone(&shared)))
            .with_graceful_shutdown(async move { admin_stop2.cancelled().await });
        let mut admin_task = tokio::spawn(std::future::IntoFuture::into_future(admin_server));
        shared.readiness.set_listeners_up();
        let probe = saturation::AdmissionProbe::start(Arc::clone(&shared));
        tracing::info!("data plane serving");

        let early: Option<anyhow::Error> = tokio::select! {
            () = shutdown.cancelled() => None,
            r = &mut grpc_task => Some(anyhow::anyhow!("gRPC server stopped: {r:?}")),
            r = &mut http_task => Some(anyhow::anyhow!("forward-auth server stopped: {r:?}")),
            r = &mut admin_task => Some(anyhow::anyhow!("admin server stopped: {r:?}")),
        };
        shared.readiness.set_draining();
        if early.is_none() {
            tracing::info!(seconds = cfg.shutdown.drain_seconds, "draining");
            tokio::time::sleep(Duration::from_secs(cfg.shutdown.drain_seconds)).await;
        }
        stop.cancel();
        let _ = tokio::time::timeout(STOP_GRACE, async {
            if !grpc_task.is_finished() {
                let _ = (&mut grpc_task).await;
            }
            if !http_task.is_finished() {
                let _ = (&mut http_task).await;
            }
        })
        .await;
        grpc_task.abort();
        http_task.abort();
        shared
            .audit
            .drain(std::time::Instant::now() + EXPORTER_DRAIN)
            .await;
        probe.stop();
        sources_stop.cancel();
        tls_stop.cancel();
        admin_stop.cancel();
        let _ = tokio::time::timeout(STOP_GRACE, &mut admin_task).await;
        admin_task.abort();
        tracing::info!("data plane stopped");
        match early {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// Runs the data plane until `shutdown` (contract §2.3).
pub async fn run_dataplane(
    registry: PluginRegistry,
    cfg: DataPlaneConfig,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    run_dataplane_with(registry, Vec::new(), cfg, shutdown).await
}

/// [`run_dataplane`] with plugin services on the internal listener (contract §15.10).
pub async fn run_dataplane_with(
    registry: PluginRegistry,
    extras: Vec<Arc<dyn PeerService>>,
    cfg: DataPlaneConfig,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    DataPlane::bind_with(registry, extras, cfg, PodIdentity::from_env())
        .await?
        .serve(shutdown)
        .await
}

#[cfg(test)]
mod testutil;

#[cfg(test)]
mod lifecycle_tests {
    use std::time::{Duration, Instant};

    use fastwaf_ir::{FailureMode, UnmappedAction};

    use super::*;
    use crate::testutil::{http, snapshot_with};

    fn local() -> DataPlaneConfig {
        let certs = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fastwaf-snapshot/tests/certs");
        let mut cfg = DataPlaneConfig::default();
        cfg.listen.grpc = "127.0.0.1:0".parse().expect("addr");
        cfg.listen.http = "127.0.0.1:0".parse().expect("addr");
        cfg.listen.admin = "127.0.0.1:0".parse().expect("addr");
        cfg.listen.snapshot = "127.0.0.1:0".parse().expect("addr");
        cfg.tls.snapshot.cert_file = certs.join("server.crt");
        cfg.tls.snapshot.key_file = certs.join("server.key");
        cfg.tls.snapshot.ca_file = certs.join("ca.crt");
        cfg.audit.stdout = false;
        cfg.shutdown.drain_seconds = 1;
        cfg
    }

    async fn status(addr: SocketAddr, path: &str) -> u16 {
        http(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
            b"",
        )
        .await
        .0
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn readiness_snapshot_and_drain() {
        let pod = PodIdentity::new("dp-0", "uid-0");
        let dp = DataPlane::bind_as(PluginRegistry::new(), local(), Some(pod))
            .await
            .expect("bind");
        assert!(dp.snapshot_addr().is_some());
        let admin = dp.admin_addr().expect("admin");
        let fa = dp.http_addr().expect("http");
        let applier = dp.applier();
        let token = CancellationToken::new();
        let task = tokio::spawn(dp.serve(token.clone()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(status(admin, "/healthz").await, 200);
        assert_eq!(
            status(admin, "/readyz").await,
            503,
            "not ready before the first snapshot"
        );
        let (snap, _) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
        applier.apply(|_| Ok(snap)).expect("apply");
        assert_eq!(status(admin, "/readyz").await, 200);
        let (_, _, body) = http(
            admin,
            "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            b"",
        )
        .await;
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains(
                "fastwaf_build_info{version=\"0.1.4\",edition=\"community\",role=\"dataplane\"} 1"
            ),
            "{text}"
        );
        assert!(text.contains("fastwaf_snapshot_info{epoch=\"1\",sequence=\"1\"} 1"));
        assert!(text.contains("fastwaf_snapshot_apply_total{result=\"ok\"} 1"));

        let started = Instant::now();
        token.cancel();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            status(admin, "/readyz").await,
            503,
            "draining turns readiness off"
        );
        assert_eq!(
            status(fa, "/v1/check/demo/nope").await,
            404,
            "still serving while draining"
        );
        let r = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("stops")
            .expect("join");
        assert!(r.is_ok());
        assert!(
            started.elapsed() >= Duration::from_secs(1),
            "drain period honoured"
        );
        assert!(
            tokio::net::TcpStream::connect(fa).await.is_err(),
            "listener closed"
        );
    }

    #[tokio::test]
    async fn invalid_config_is_rejected_before_binding() {
        let pod = || Some(PodIdentity::new("dp-0", "uid-0"));
        let mut cfg = local();
        cfg.grpc.max_message_bytes = 1024;
        assert!(
            DataPlane::bind_as(PluginRegistry::new(), cfg, pod())
                .await
                .is_err()
        );
        assert!(
            DataPlane::bind_as(PluginRegistry::new(), local(), None)
                .await
                .is_err(),
            "the sink needs the pod identity"
        );
        let mut cfg = local();
        cfg.tls.snapshot.cert_file = cfg.tls.snapshot.cert_file.with_file_name("missing.crt");
        assert!(
            DataPlane::bind_as(PluginRegistry::new(), cfg, pod())
                .await
                .is_err(),
            "unreadable snapshot TLS files fail start-up"
        );
    }

    #[tokio::test]
    async fn snapshot_settings_apply_without_a_restart() {
        let mut cfg = local();
        cfg.evaluation.queue_timeout_millis = 70;
        let dp = DataPlane::bind_as(
            PluginRegistry::new(),
            cfg,
            Some(PodIdentity::new("dp-0", "uid-0")),
        )
        .await
        .expect("bind");
        let apply = |sequence: u64, runtime: Option<fastwaf_ir::RuntimeSettingsIr>| {
            let (mut snap, _) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
            snap.manifest.sequence = sequence;
            Arc::make_mut(&mut snap.settings).runtime = runtime;
            dp.applier().apply(|_| Ok(snap)).expect("apply");
        };
        let shared = &dp.shared;
        apply(
            1,
            Some(fastwaf_ir::RuntimeSettingsIr {
                queue_timeout_millis: Some(900),
                wall_ceiling_millis: Some(800),
                ..Default::default()
            }),
        );
        assert_eq!(shared.limiter.queue_timeout(), Duration::from_millis(900));
        assert_eq!(shared.limiter.wall_ceiling(), Duration::from_millis(800));
        apply(
            2,
            Some(fastwaf_ir::RuntimeSettingsIr {
                queue_timeout_millis: Some(0),
                ..Default::default()
            }),
        );
        assert_eq!(
            shared.limiter.queue_timeout(),
            Duration::from_millis(900),
            "refused settings leave those in force"
        );
        apply(3, None);
        assert_eq!(shared.limiter.queue_timeout(), Duration::from_millis(70));
    }
}
