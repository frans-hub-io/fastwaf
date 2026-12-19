//! The compiled gateway snapshot and its atomic store.
//!
//! Track B owns this module; track 0 wrote the skeleton. Per GW-1, nothing keeps an
//! `Arc<GatewaySnapshot>` across two decisions: every decision calls [`GatewayStore::load`].

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwapOption;
use fastwaf_core::SnapshotError;
use fastwaf_snapshot::{Admission, Manifest};

use crate::ids::{ListenerId, RouteId};
use crate::ir::{EndpointsIr, GwSettingsIr, ListenerIr, RouteIr};
use crate::policy::CompiledMqttPolicy;

/// One compiled listener.
#[derive(Debug)]
pub struct CompiledListener {
    /// The listener IR.
    pub ir: ListenerIr,
    /// TLS server configuration of a Terminate listener.
    pub tls: Option<Arc<rustls::ServerConfig>>,
}

/// One compiled route.
#[derive(Debug)]
pub struct CompiledRoute {
    /// The route IR.
    pub ir: RouteIr,
    /// Backends with their weights, in IR order.
    pub backends: Vec<(Arc<EndpointsIr>, u32)>,
    /// The compiled policy when the route inspects MQTT.
    pub policy: Option<Arc<CompiledMqttPolicy>>,
}

/// What the gateway `ArcSwap` holds.
#[derive(Debug)]
pub struct GatewaySnapshot {
    /// The manifest this snapshot was built from.
    pub manifest: Manifest,
    /// Settings.
    pub settings: Arc<GwSettingsIr>,
    /// Listeners, sorted by id.
    pub listeners: Vec<CompiledListener>,
    /// Routes, sorted by id.
    pub routes: Vec<CompiledRoute>,
}

impl GatewaySnapshot {
    /// The listener with this id.
    pub fn listener(&self, id: ListenerId) -> Option<&CompiledListener> {
        self.listeners
            .binary_search_by_key(&id, |l| l.ir.id)
            .ok()
            .map(|i| &self.listeners[i])
    }

    /// The route with this id.
    pub fn route(&self, id: RouteId) -> Option<&CompiledRoute> {
        self.routes
            .binary_search_by_key(&id, |r| r.ir.id)
            .ok()
            .map(|i| &self.routes[i])
    }

    /// The route that carries traffic for `listener` and, on TLS listeners, `sni`.
    pub fn route_for(&self, listener: ListenerId, sni: Option<&str>) -> Option<&CompiledRoute> {
        let _ = (listener, sni);
        todo!("track B: route selection by listener and SNI")
    }
}

/// The atomic gateway snapshot store: lock-free [`GatewayStore::load`], one
/// [`GatewayStore::apply`] at a time, last good snapshot kept on failure.
#[derive(Default)]
pub struct GatewayStore {
    current: ArcSwapOption<GatewaySnapshot>,
    apply_lock: Mutex<()>,
    generation: AtomicU64,
}

impl GatewayStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// The current snapshot, if any. Call it once per decision; never keep the result across
    /// two decisions (GW-1).
    pub fn load(&self) -> Option<Arc<GatewaySnapshot>> {
        self.current.load_full()
    }

    /// Successful swaps since start.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Builds and installs a snapshot, one apply at a time. `build` receives the current
    /// snapshot to reuse compiled objects by digest. On error the current snapshot stays.
    pub fn apply<F>(&self, build: F) -> Result<Arc<GatewaySnapshot>, SnapshotError>
    where
        F: FnOnce(Option<&GatewaySnapshot>) -> Result<GatewaySnapshot, SnapshotError>,
    {
        let _guard = self
            .apply_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.load();
        let snapshot = Arc::new(build(current.as_deref())?);
        self.current.store(Some(Arc::clone(&snapshot)));
        self.generation.fetch_add(1, Ordering::AcqRel);
        Ok(snapshot)
    }

    /// Whether an offered (verified) manifest should be applied, as on the WAF path.
    pub fn admission(&self, offered: &Manifest) -> Admission {
        match self.current.load().as_deref() {
            None => Admission::Apply,
            Some(c) if c.manifest.digest == offered.digest => Admission::NoOp,
            Some(c) if offered.position() > c.manifest.position() => Admission::Apply,
            Some(_) => Admission::Stale,
        }
    }
}
