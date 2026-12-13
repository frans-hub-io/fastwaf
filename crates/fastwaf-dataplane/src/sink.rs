//! The controller push as a [`SnapshotSource`] (contract §5.2, §5.3, §10.1, §10.2).
//!
//! [`SinkSnapshotSource`] serves `fastwaf.snapshot.v1.SnapshotSink` on `listen.snapshot` (9444)
//! with mTLS from `tls.snapshot` (server certificate, key, the CA that signs controller
//! certificates, and the required controller SAN). The sink swaps every applied snapshot into
//! the store the request path loads from, compiles with the applier's plugin registry and
//! reports each apply outcome to the applier, which records the data-plane apply metrics.
//! `fastwaf_controller_connected` is set by every offer outcome and follows the number of open
//! `Sync` streams (polled every second).
//!
//! The same listener serves the services plugins register ([`crate::peer::PeerService`]); every
//! call is authorized per method by identity (`tls.snapshot.caFile` + `controllerSan` for the
//! controller, `tls.snapshot.console` for the console) and counted in `fastwaf_peer_rpc_total`.
//! With `snapshot.source: dir` and plugin services, the listener serves only those services.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use fastwaf_core::BoxFut;
use fastwaf_snapshot::sink::PongSource;
use fastwaf_snapshot::tls::{DEFAULT_RELOAD_INTERVAL, TlsMaterial};
use fastwaf_snapshot::{
    ApplyEvent, ConsoleTrust, PeerExtra, PeerServerConfig, PeerTrust, SinkConfig,
    SnapshotSinkService, TlsFiles, serve_peer,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::config::DataPlaneConfig;
use crate::metrics::Metrics;
use crate::source::{SnapshotApplier, SnapshotSource};

/// How often `fastwaf_controller_connected` is refreshed.
const CONNECTED_POLL: Duration = Duration::from_secs(1);

/// The pod identity reported in `HelloAck` (downward API `POD_NAME`, `POD_UID`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodIdentity {
    /// `POD_NAME`.
    pub name: String,
    /// `POD_UID`.
    pub uid: String,
}

impl PodIdentity {
    /// An identity.
    pub fn new(name: impl Into<String>, uid: impl Into<String>) -> Self {
        PodIdentity {
            name: name.into(),
            uid: uid.into(),
        }
    }

    /// `POD_NAME` and `POD_UID` from the environment; `None` unless both are set and not
    /// empty.
    pub fn from_env() -> Option<Self> {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Some(PodIdentity::new(get("POD_NAME")?, get("POD_UID")?))
    }
}

/// The internal listener as a snapshot source: a bound listener, the mTLS files, the identity
/// table, the sink settings and the plugin services.
pub struct SinkSnapshotSource {
    listener: TcpListener,
    files: TlsFiles,
    reload_interval: Duration,
    controller_san: String,
    console: Option<ConsoleTrust>,
    cache_bytes: u64,
    edition: String,
    pod: PodIdentity,
    serve_sink: bool,
    extras: Vec<PeerExtra>,
    metrics: Option<Arc<Metrics>>,
    pong: Option<PongSource>,
}

impl std::fmt::Debug for SinkSnapshotSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkSnapshotSource")
            .field("files", &self.files)
            .field("controller_san", &self.controller_san)
            .field("console", &self.console)
            .field("serve_sink", &self.serve_sink)
            .field("extras", &self.extras)
            .finish_non_exhaustive()
    }
}

impl SinkSnapshotSource {
    /// Loads the `tls.snapshot` files once (so a bad certificate fails start-up, not the first
    /// stream) and binds `listen.snapshot`.
    pub async fn bind(
        cfg: &DataPlaneConfig,
        pod: PodIdentity,
        edition: &str,
    ) -> anyhow::Result<Self> {
        Self::bind_with(cfg, pod, edition, true, Vec::new(), None).await
    }

    /// [`SinkSnapshotSource::bind`] with plugin services; with `serve_sink: false` the listener
    /// serves only `extras` (`snapshot.source: dir`). The identity table is checked here, so a
    /// console CA that shares a key with the controller CA fails start-up.
    pub async fn bind_with(
        cfg: &DataPlaneConfig,
        pod: PodIdentity,
        edition: &str,
        serve_sink: bool,
        extras: Vec<PeerExtra>,
        metrics: Option<Arc<Metrics>>,
    ) -> anyhow::Result<Self> {
        let t = &cfg.tls.snapshot;
        let files = TlsFiles::new(&t.cert_file, &t.key_file, &t.ca_file);
        TlsMaterial::load(&files).context("tls.snapshot")?;
        let console = t.console.trust();
        PeerTrust::load(&t.ca_file, &t.controller_san, console.as_ref())
            .context("tls.snapshot: client identities")?;
        let listener = TcpListener::bind(cfg.listen.snapshot)
            .await
            .with_context(|| format!("listen.snapshot {}", cfg.listen.snapshot))?;
        Ok(SinkSnapshotSource {
            listener,
            files,
            reload_interval: DEFAULT_RELOAD_INTERVAL,
            controller_san: t.controller_san.clone(),
            console,
            cache_bytes: cfg.snapshot.object_cache_bytes,
            edition: edition.to_owned(),
            pod,
            serve_sink,
            extras,
            metrics,
            pong: None,
        })
    }

    /// The bound snapshot address.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Changes the certificate file poll interval (default 60 s).
    pub fn with_reload_interval(mut self, interval: Duration) -> Self {
        self.reload_interval = interval;
        self
    }

    /// Answers every `Ping` with a `Pong` from `pong` (the pod's client-address observations).
    pub fn with_pong(mut self, pong: PongSource) -> Self {
        self.pong = Some(pong);
        self
    }

    fn sink_config(&self, applier: &SnapshotApplier) -> SinkConfig {
        let mut config = SinkConfig::new(
            self.pod.name.clone(),
            self.pod.uid.clone(),
            self.controller_san.clone(),
        );
        config.edition = self.edition.clone();
        config.cache_bytes = self.cache_bytes;
        config.registry = applier.registry().clone();
        let recorder = applier.clone();
        config.observer = Some(Arc::new(move |event: &ApplyEvent| {
            recorder.set_controller_connected(true);
            recorder.record(event);
        }));
        config.pong = self.pong.clone();
        config
    }
}

impl SnapshotSource for SinkSnapshotSource {
    fn name(&self) -> &'static str {
        if self.serve_sink { "sink" } else { "peer" }
    }

    fn run(
        self: Box<Self>,
        applier: SnapshotApplier,
        shutdown: CancellationToken,
    ) -> BoxFut<'static, anyhow::Result<()>> {
        Box::pin(async move {
            let service = self.serve_sink.then(|| {
                SnapshotSinkService::with_store(
                    self.sink_config(&applier),
                    Arc::clone(applier.store()),
                )
            });
            let SinkSnapshotSource {
                listener,
                files,
                reload_interval,
                controller_san,
                console,
                extras,
                metrics,
                ..
            } = *self;
            let mut config = PeerServerConfig::new(files, controller_san);
            config.reload_interval = reload_interval;
            config.console = console;
            config.observer = metrics.map(|m| {
                let f: fastwaf_snapshot::PeerRpcObserver = Arc::new(move |rpc| m.peer_rpc(rpc));
                f
            });
            let server = serve_peer(service.clone(), extras, listener, config)
                .await
                .context("internal listener")?;
            tracing::info!(addr = %server.local_addr(), sink = service.is_some(), "internal listener serving");
            loop {
                if let Some(service) = &service {
                    applier.set_controller_connected(service.open_streams() > 0);
                }
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep(CONNECTED_POLL) => {}
                }
            }
            server.shutdown().await;
            applier.set_controller_connected(false);
            Ok(())
        })
    }
}
