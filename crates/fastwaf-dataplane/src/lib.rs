//! FastWAF data plane (contract §0, §2.3, §7, §9, §10).
//!
//! Gateways call the data plane per request:
//!
//! - [`ext_proc`]: `envoy.service.ext_proc.v3.ExternalProcessor` on 9002 (Envoy Gateway,
//!   kgateway, Istio);
//! - [`ext_authz`]: `envoy.service.auth.v3.Authorization` on 9002 (request-only);
//! - [`forward_auth`]: `ANY /v1/check/{namespace}/{name}[/{*original}]` on 8081 (Traefik
//!   ForwardAuth, Gateway API `ExternalAuth`);
//! - [`admin`]: `/metrics`, `/healthz`, `/readyz` on 9090.
//!
//! Requests map to policies only through gateway-provided data ([`mapping`]) and the snapshot's
//! binding table; each request keeps the `Arc` of the snapshot it started on ([`exchange`]).
//! Snapshots come from a [`SnapshotSource`]: the directory source here ([`DirSource`], used by
//! tests, the go-ftw harness and `--snapshot-dir`), the controller push (`SnapshotSink`, §5.2)
//! later through the same trait.
//!
//! Never logged: header values, cookies, query values, bodies.

pub mod admin;
pub mod audit;
pub mod config;
pub mod exchange;
pub mod ext_authz;
pub mod ext_proc;
pub mod forward_auth;
pub mod mapping;
pub mod metrics;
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

pub use config::DataPlaneConfig;
pub use source::{
    DirSource, SnapshotApplier, SnapshotBuilder, SnapshotSource, build_engine_snapshot,
    load_snapshot_dir,
};

use crate::audit::AuditSink;
use crate::metrics::Metrics;
use crate::state::{Readiness, Shared};

/// Time allowed for servers to stop after the drain period.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// A data plane with its listeners bound, ready to serve.
pub struct DataPlane {
    shared: Arc<Shared>,
    applier: SnapshotApplier,
    sources: Vec<Box<dyn SnapshotSource>>,
    grpc: TcpListener,
    http: TcpListener,
    admin: TcpListener,
}

fn edition(registry: &PluginRegistry) -> &'static str {
    if registry.plugin_ids().iter().any(|p| p.feature.is_some()) {
        "enterprise"
    } else {
        "community"
    }
}

impl DataPlane {
    /// Validates the configuration and binds the gRPC, HTTP and admin listeners. A directory
    /// source is added when `snapshot.dir` is set.
    pub async fn bind(registry: PluginRegistry, cfg: DataPlaneConfig) -> anyhow::Result<Self> {
        cfg.validate()?;
        let metrics = Arc::new(Metrics::new(edition(&registry)));
        let store = Arc::new(EngineStore::new());
        let audit = AuditSink::new(
            cfg.audit.stdout,
            registry.exporters.clone(),
            Arc::clone(&metrics),
        );
        let adapters = cfg
            .adapters
            .order
            .iter()
            .filter_map(|k| mapping::ext_proc_adapter(*k))
            .collect();
        let grpc = TcpListener::bind(cfg.listen.grpc).await?;
        let http = TcpListener::bind(cfg.listen.http).await?;
        let admin = TcpListener::bind(cfg.listen.admin).await?;
        let mut sources: Vec<Box<dyn SnapshotSource>> = Vec::new();
        if let Some(dir) = &cfg.snapshot.dir {
            sources.push(Box::new(DirSource::new(
                dir.clone(),
                Duration::from_millis(cfg.snapshot.poll_millis),
            )));
        }
        let applier = SnapshotApplier::new(Arc::clone(&store), Arc::clone(&metrics), registry);
        let shared = Arc::new(Shared {
            streams: Arc::new(Semaphore::new(cfg.grpc.max_streams)),
            cfg,
            store,
            metrics,
            audit,
            adapters,
            readiness: Readiness::default(),
        });
        Ok(DataPlane {
            shared,
            applier,
            sources,
            grpc,
            http,
            admin,
        })
    }

    /// Adds a snapshot source (the controller push plugs in here).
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

    /// Serves until `shutdown`, then turns readiness off, keeps serving for
    /// `shutdown.drainSeconds`, and stops (§10.1).
    pub async fn serve(self, shutdown: CancellationToken) -> anyhow::Result<()> {
        let DataPlane {
            shared,
            applier,
            sources,
            grpc,
            http,
            admin,
        } = self;
        let cfg = &shared.cfg;
        let stop = CancellationToken::new();
        let admin_stop = CancellationToken::new();
        for s in sources {
            let name = s.name();
            let fut = s.run(applier.clone(), stop.clone());
            tokio::spawn(async move {
                if let Err(e) = fut.await {
                    tracing::error!(source = name, error = %e, "snapshot source stopped");
                }
            });
        }
        let per_conn = cfg.grpc.max_concurrent_streams_per_connection;
        let grpc_stop = stop.clone();
        let grpc_server = tonic::transport::Server::builder()
            .http2_keepalive_interval(Some(Duration::from_secs(cfg.grpc.keepalive_seconds.max(1))))
            .max_concurrent_streams(per_conn)
            .concurrency_limit_per_connection(usize::try_from(per_conn).unwrap_or(usize::MAX))
            .tcp_nodelay(true)
            .add_service(ext_proc::ExtProcService::server(Arc::clone(&shared)))
            .add_service(ext_authz::ExtAuthzService::server(Arc::clone(&shared)))
            .serve_with_incoming_shutdown(
                tonic::transport::server::TcpIncoming::from(grpc).with_nodelay(Some(true)),
                async move { grpc_stop.cancelled().await },
            );
        let http_stop = stop.clone();
        let http_server = axum::serve(http, forward_auth::router(Arc::clone(&shared)))
            .with_graceful_shutdown(async move { http_stop.cancelled().await });
        let admin_stop2 = admin_stop.clone();
        let admin_server = axum::serve(admin, admin::router(Arc::clone(&shared)))
            .with_graceful_shutdown(async move { admin_stop2.cancelled().await });
        let mut grpc_task = tokio::spawn(grpc_server);
        let mut http_task = tokio::spawn(std::future::IntoFuture::into_future(http_server));
        let mut admin_task = tokio::spawn(std::future::IntoFuture::into_future(admin_server));
        shared.readiness.set_listeners_up();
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
    DataPlane::bind(registry, cfg).await?.serve(shutdown).await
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
        let mut cfg = DataPlaneConfig::default();
        cfg.listen.grpc = "127.0.0.1:0".parse().expect("addr");
        cfg.listen.http = "127.0.0.1:0".parse().expect("addr");
        cfg.listen.admin = "127.0.0.1:0".parse().expect("addr");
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
        let dp = DataPlane::bind(PluginRegistry::new(), local())
            .await
            .expect("bind");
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
                "fastwaf_build_info{version=\"0.1.0\",edition=\"community\",role=\"dataplane\"} 1"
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
        let mut cfg = local();
        cfg.grpc.max_message_bytes = 1024;
        assert!(DataPlane::bind(PluginRegistry::new(), cfg).await.is_err());
    }
}
