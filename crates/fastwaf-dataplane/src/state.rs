//! State shared by every listener of one data-plane process.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use fastwaf_snapshot::{EngineSnapshot, EngineStore};
use tokio::sync::Semaphore;

use crate::audit::AuditSink;
use crate::client_ip::{ClientIpResolver, ClientIpStats};
use crate::config::DataPlaneConfig;
use crate::limiter::EvalLimiter;
use crate::mapping::GatewayAdapter;
use crate::metrics::Metrics;

/// Readiness inputs (§5.3, §10.1): first snapshot applied, listeners up, not draining.
#[derive(Debug, Default)]
pub struct Readiness {
    listeners_up: AtomicBool,
    draining: AtomicBool,
}

impl Readiness {
    /// Marks every listener as bound.
    pub fn set_listeners_up(&self) {
        self.listeners_up.store(true, Ordering::Release);
    }

    /// Starts draining (readiness off, existing work continues).
    pub fn set_draining(&self) {
        self.draining.store(true, Ordering::Release);
    }

    /// True while draining.
    pub fn draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    fn listeners_up(&self) -> bool {
        self.listeners_up.load(Ordering::Acquire)
    }
}

/// Shared by the ext_proc, ext_authz, forward-auth and admin servers.
pub struct Shared {
    /// Configuration.
    pub cfg: DataPlaneConfig,
    /// The snapshot store.
    pub store: Arc<EngineStore>,
    /// Metrics.
    pub metrics: Arc<Metrics>,
    /// Audit output.
    pub audit: AuditSink,
    /// ext_proc adapters in configured order.
    pub adapters: Vec<Arc<dyn GatewayAdapter>>,
    /// Concurrent gRPC streams per pod.
    pub streams: Arc<Semaphore>,
    /// Concurrent evaluations and their queue (`evaluation`).
    pub limiter: EvalLimiter,
    /// Readiness.
    pub readiness: Readiness,
    /// Client address resolution (`clientIp`).
    pub client_ip: ClientIpResolver,
    /// Client address observations for the controller.
    pub client_ip_stats: Arc<ClientIpStats>,
    /// Scanner of uploaded files (`fileScan`).
    pub scanner: Arc<crate::scan::Scanner>,
    /// Keys that sign browser challenges (`challenge`).
    pub challenge: Arc<fastwaf_core::ChallengeKeys>,
    /// Country and network of client addresses (`geo`).
    pub geo: Arc<crate::geo::GeoDatabases>,
    /// Encrypted payload capture, when configured.
    pub payload: Option<Arc<crate::payload::PayloadCapturer>>,
    /// Decisions for operators who watch.
    pub live: crate::live::LiveTap,
}

impl Shared {
    /// The current snapshot (taken once per request).
    pub fn snapshot(&self) -> Option<Arc<EngineSnapshot>> {
        self.store.load()
    }

    /// `/readyz`.
    pub fn ready(&self) -> bool {
        self.store.has_snapshot() && self.readiness.listeners_up() && !self.readiness.draining()
    }
}
