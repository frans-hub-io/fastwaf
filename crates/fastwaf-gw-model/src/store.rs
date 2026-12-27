//! The compiled gateway snapshot and its atomic store.
//!
//! Track B owns this module; track 0 wrote the skeleton. Per GW-1, nothing keeps an
//! `Arc<GatewaySnapshot>` across two decisions: every decision calls [`GatewayStore::load`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use arc_swap::ArcSwapOption;
use fastwaf_core::{Digest, SnapshotError};
use fastwaf_snapshot::{Admission, Manifest};

use crate::http::{BackendTlsIr, HttpRouteIr};
use crate::ids::{ListenerId, RouteId};
use crate::ir::{EndpointsIr, GwSettingsIr, L4Protocol, ListenerIr, RouteIr};
use crate::policy::CompiledMqttPolicy;

/// One compiled listener.
#[derive(Debug)]
pub struct CompiledListener {
    /// The listener IR.
    pub ir: ListenerIr,
    /// TLS server configuration of a Terminate listener.
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// The client certificate verifier of a Terminate listener with client authentication,
    /// the same one `tls` uses. Parsed connections re-check their stored peer chain with it
    /// after the client CA or `clientSans` changed (reload matrix).
    pub client_verifier: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
}

/// TLS to a backend of an L4 route.
#[derive(Debug)]
pub struct BackendTls {
    /// The IR.
    pub ir: BackendTlsIr,
    /// Trust anchors.
    pub roots: Arc<rustls::RootCertStore>,
    /// The client configuration, made by the proxy at the first connection.
    pub config: OnceLock<Result<Arc<rustls::ClientConfig>, String>>,
}

/// One compiled route.
#[derive(Debug)]
pub struct CompiledRoute {
    /// The route IR.
    pub ir: RouteIr,
    /// Backends with their weights, in IR order.
    pub backends: Vec<(Arc<EndpointsIr>, u32)>,
    /// TLS to each of `backends`, in the same order.
    pub backend_tls: Vec<Option<BackendTls>>,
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
    /// L4 routes, sorted by id.
    pub routes: Vec<CompiledRoute>,
    /// `HTTPRoute`s and `GRPCRoute`s, sorted by id.
    pub http_routes: Vec<HttpRouteIr>,
    /// Every backend Service of `http_routes`, by digest.
    pub http_endpoints: HashMap<Digest, Arc<EndpointsIr>>,
    /// Every backend CA bundle of `http_routes`, by digest.
    pub backend_cas: HashMap<Digest, Arc<rustls::RootCertStore>>,
    /// The secrets of every OpenID Connect login of `http_routes`, by digest.
    pub oidc_credentials: HashMap<Digest, Arc<crate::apply::OidcCredentials>>,
    /// The users of every rule with basic authentication, by digest.
    pub basic_users: HashMap<Digest, Arc<crate::apply::BasicUsersFile>>,
    /// The verified manifest of the WAF part; set whenever there is an HTTP or HTTPS listener.
    /// `fastwaf_snapshot::build_snapshot` takes it with the objects of this snapshot.
    pub waf: Option<Manifest>,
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

    /// The listeners bound to one socket: the same port and protocol (several only for TLS
    /// or HTTP listeners with distinct hostnames), in id order.
    pub fn listeners_on(
        &self,
        port: u16,
        protocol: L4Protocol,
    ) -> impl Iterator<Item = &CompiledListener> {
        self.listeners
            .iter()
            .filter(move |l| l.ir.port == port && l.ir.protocol == protocol)
    }

    /// The listener of a socket that serves `sni`. With one listener on the socket, that
    /// listener (its routes check the name). With several (TLS listeners told apart by
    /// hostname), the one whose hostname matches `sni` most specifically: an exact name, then
    /// the longest wildcard suffix, then the listener without a hostname; `None` when none
    /// matches.
    ///
    /// `TLS` and `HTTPS` listeners on one port are told apart by hostname together: a name
    /// that belongs to a listener of the other protocol gives `None`, so an HTTPS name is
    /// never carried by a wider passthrough listener. [`GatewaySnapshot::tls_listener_for`]
    /// gives the listener of either protocol.
    pub fn listener_for(
        &self,
        port: u16,
        protocol: L4Protocol,
        sni: Option<&str>,
    ) -> Option<&CompiledListener> {
        if protocol.is_tls() {
            return self
                .tls_listener_for(port, sni)
                .filter(|l| l.ir.protocol == protocol);
        }
        Self::by_hostname(self.listeners_on(port, protocol), sni)
    }

    /// The `TLS` or `HTTPS` listener of a port that serves `sni`, as in
    /// [`GatewaySnapshot::listener_for`].
    pub fn tls_listener_for(&self, port: u16, sni: Option<&str>) -> Option<&CompiledListener> {
        let on = self
            .listeners
            .iter()
            .filter(|l| l.ir.port == port && l.ir.protocol.is_tls());
        Self::by_hostname(on, sni)
    }

    /// The `HTTP` listener of a port that serves the `Host` `host`: the most specific hostname
    /// wins, `None` when none matches (404). `HTTPS` listeners are chosen by SNI.
    pub fn http_listener_for(&self, port: u16, host: &str) -> Option<&CompiledListener> {
        let host = normalize_host(host)?;
        self.listeners_on(port, L4Protocol::Http)
            .filter_map(|l| match &l.ir.hostname {
                None => Some((0, l)),
                Some(h) => host_score(h, &host).map(|s| (s, l)),
            })
            .max_by_key(|(score, _)| *score)
            .map(|(_, l)| l)
    }

    fn by_hostname<'a>(
        mut on: impl Iterator<Item = &'a CompiledListener>,
        sni: Option<&str>,
    ) -> Option<&'a CompiledListener> {
        let first = on.next()?;
        let Some(second) = on.next() else {
            return Some(first);
        };
        let sni = sni.and_then(normalize_host);
        let mut best: Option<(u32, &CompiledListener)> = None;
        for l in [first, second].into_iter().chain(on) {
            let score = match (&l.ir.hostname, &sni) {
                (None, _) => Some(0),
                (Some(h), Some(name)) => host_score(h, name),
                (Some(_), None) => None,
            };
            if let Some(score) = score
                && best.is_none_or(|(b, _)| score > b)
            {
                best = Some((score, l));
            }
        }
        best.map(|(_, l)| l)
    }

    /// The route that carries traffic for `listener` and, on TLS listeners, `sni`.
    ///
    /// TCP and UDP listeners carry at most one route (the controller picks the oldest), and
    /// `sni` is ignored. A TLS listener needs `sni`: the attached route whose hostnames match
    /// it most specifically wins (exact name over wildcard, longer wildcard suffix over
    /// shorter, any-name last), ties go to the lower route id (the controller numbers routes
    /// by age). A route without hostnames matches the listener hostname, or any name when the
    /// listener has none.
    pub fn route_for(&self, listener: ListenerId, sni: Option<&str>) -> Option<&CompiledRoute> {
        let l = self.listener(listener)?;
        let attached = self
            .routes
            .iter()
            .filter(move |r| r.ir.listeners.contains(&listener));
        if l.ir.protocol != L4Protocol::Tls {
            return attached.into_iter().next();
        }
        let sni = normalize_host(sni?)?;
        let mut best: Option<(u32, &CompiledRoute)> = None;
        for r in attached {
            let score = if r.ir.hostnames.is_empty() {
                match &l.ir.hostname {
                    Some(h) => host_score(h, &sni),
                    None => Some(0),
                }
            } else {
                r.ir.hostnames
                    .iter()
                    .filter_map(|h| host_score(h, &sni))
                    .max()
            };
            if let Some(score) = score
                && best.is_none_or(|(b, _)| score > b)
            {
                best = Some((score, r));
            }
        }
        best.map(|(_, r)| r)
    }
}

/// Lower-cased host name without a trailing dot; `None` for an empty name.
pub fn normalize_host(host: &str) -> Option<String> {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    (!h.is_empty()).then_some(h)
}

/// How specifically `pattern` (an exact name or `*.suffix`) matches the normalized `host`:
/// `None` when it does not match, `u32::MAX` for an exact match, `1 + suffix length` for a
/// wildcard. A wildcard matches one or more leading labels, as Gateway API hostnames do.
pub fn host_score(pattern: &str, host: &str) -> Option<u32> {
    let pattern = normalize_host(pattern)?;
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let rest = host.strip_suffix(suffix)?.strip_suffix('.')?;
        (!rest.is_empty()).then(|| 1 + u32::try_from(suffix.len()).unwrap_or(u32::MAX - 1))
    } else {
        (pattern == host).then_some(u32::MAX)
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
