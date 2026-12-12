//! The controller push as a [`SnapshotSource`] (contract §5.2, §5.3, §10.1, §10.2).
//!
//! [`SinkSnapshotSource`] serves `fastwaf.snapshot.v1.SnapshotSink` on `listen.snapshot` (9444)
//! with mTLS from `tls.snapshot` (server certificate, key, the CA that signs controller
//! certificates, and the required controller SAN). The sink swaps every applied snapshot into
//! the store the request path loads from, compiles with the applier's plugin registry and
//! reports each apply outcome to the applier, which records the data-plane apply metrics.
//! `fastwaf_controller_connected` is set by every offer outcome and follows the number of open
//! `Sync` streams (polled every second).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use fastwaf_core::BoxFut;
use fastwaf_snapshot::tls::{DEFAULT_RELOAD_INTERVAL, TlsMaterial};
use fastwaf_snapshot::{
    ApplyEvent, SinkConfig, SinkServerConfig, SnapshotSinkService, TlsFiles, serve_sink,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::config::DataPlaneConfig;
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

/// The `SnapshotSink` source: a bound listener, the mTLS files and the sink settings.
#[derive(Debug)]
pub struct SinkSnapshotSource {
    listener: TcpListener,
    files: TlsFiles,
    reload_interval: Duration,
    controller_san: String,
    cache_bytes: u64,
    edition: String,
    pod: PodIdentity,
}

impl SinkSnapshotSource {
    /// Loads the `tls.snapshot` files once (so a bad certificate fails start-up, not the first
    /// stream) and binds `listen.snapshot`.
    pub async fn bind(
        cfg: &DataPlaneConfig,
        pod: PodIdentity,
        edition: &str,
    ) -> anyhow::Result<Self> {
        let t = &cfg.tls.snapshot;
        let files = TlsFiles::new(&t.cert_file, &t.key_file, &t.ca_file);
        TlsMaterial::load(&files).context("tls.snapshot")?;
        let listener = TcpListener::bind(cfg.listen.snapshot)
            .await
            .with_context(|| format!("listen.snapshot {}", cfg.listen.snapshot))?;
        Ok(SinkSnapshotSource {
            listener,
            files,
            reload_interval: DEFAULT_RELOAD_INTERVAL,
            controller_san: t.controller_san.clone(),
            cache_bytes: cfg.snapshot.object_cache_bytes,
            edition: edition.to_owned(),
            pod,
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
        config
    }
}

impl SnapshotSource for SinkSnapshotSource {
    fn name(&self) -> &'static str {
        "sink"
    }

    fn run(
        self: Box<Self>,
        applier: SnapshotApplier,
        shutdown: CancellationToken,
    ) -> BoxFut<'static, anyhow::Result<()>> {
        Box::pin(async move {
            let service = SnapshotSinkService::with_store(
                self.sink_config(&applier),
                Arc::clone(applier.store()),
            );
            let SinkSnapshotSource {
                listener,
                files,
                reload_interval,
                ..
            } = *self;
            let server = serve_sink(
                service.clone(),
                listener,
                SinkServerConfig {
                    files,
                    reload_interval,
                },
            )
            .await
            .context("snapshot sink")?;
            tracing::info!(addr = %server.local_addr(), "snapshot sink serving");
            loop {
                applier.set_controller_connected(service.open_streams() > 0);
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
