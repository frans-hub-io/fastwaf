//! HTTP and HTTPS listeners: the gateway snapshot as routes of the HTTP core
//! ([`fastwaf_http_core`]), each with the WAF policies of the same snapshot.
//!
//! [`HttpRuntime::install`] runs while a snapshot is applied, before it becomes the current one.
//! It compiles the routes first, then the WAF part, and only then swaps the scopes of each
//! listener, so a snapshot that cannot be served changes nothing. Every route table carries the
//! [`RouteContext`] with the policies it was delivered with: a request is inspected by the
//! policies of the table that routed it, also while the next snapshot arrives.
//!
//! The core listener of a connection outlives a change of its connection settings: open
//! connections keep the settings they started with and get the routes of every later snapshot.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use fastwaf_core::{ClientGeo, PluginRegistry, SnapshotError};
use fastwaf_dataplane::embedded::EmbeddedWaf;
use fastwaf_dataplane::live::LiveTap;
use fastwaf_dataplane::{DataPlaneConfig, PeerService};
use fastwaf_gw_model::apply::ObjectBytes;
use fastwaf_gw_model::http::{
    AppProtocolIr, AuthenticationIr, BackendTlsIr, ClientAddressHeader, HeaderChangesIr, HeaderIr,
    HttpActionIr, HttpBackendIr, HttpListenerIr, HttpMatchIr, HttpPathIr, HttpRuleIr, HttpTargetIr,
    ParsingRelaxation, PathChangeIr, RedirectIr, RefuseReason, RuleFeaturesIr, SchemeIr,
    ValueMatchIr,
};
use fastwaf_gw_model::ir::{L4Protocol, ListenerIr, ListenerLimitsIr, ListenerMode, UpstreamIr};
use fastwaf_gw_model::{GatewaySnapshot, ListenerId};
use fastwaf_http_core::{
    AltSvc, Backend, BackendProtocol, BackendTarget, BackendTls, BodyMode, ClientAddrOptions,
    ClientAddressSource, ConnectFuture, Connector, Filter, FramingOptions, HeadLimits,
    HeaderChanges, HostScope, Http2Options, Io, Listener, ListenerOptions, LoginCookies, MatchSpec,
    MemoryBudget, Mirror, PathMatch, PathModifier, Proxy, Redirect, Reservation, RouteSpec,
    RouteTable, RuleSpec, RuleTimeouts, SourceFilter, StringMatch, Timeouts, UpstreamOptions,
    WeightedBackend,
};
use fastwaf_snapshot::{ConsoleTrust, EngineSnapshot, PeerExtra};
use http::{HeaderName, HeaderValue, Method, StatusCode};
use prometheus_client::metrics::counter::Counter;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::backend_tls::client_config;
use crate::budget::Budget;
use crate::conn::{ConnInfo, lock};
use crate::features::{self, Features, NextCaches};
use crate::metrics::{Metrics, l1, l2};
use crate::sources::refusal;
use crate::waf::{WafInspector, route_id};

/// The most a rule buffers of a request body for the inspection. The policy's own limit, which
/// decides in practice, cannot be larger.
const MAX_INSPECTED_BODY: usize = 16 * 1024 * 1024;
/// Time for a whole connection attempt to a backend, TLS and the HTTP/2 preface included; the
/// TCP part has the shorter `upstream.connectTimeoutMs`.
const BACKEND_SETUP: Duration = Duration::from_secs(10);

/// What a route table belongs to, handed to the inspector with each request.
#[derive(Debug)]
pub struct RouteContext {
    /// The policies delivered with the routes.
    pub policies: Arc<EngineSnapshot>,
    /// The peer address comes from a PROXY protocol header.
    pub proxied: bool,
    mode: ListenerMode,
    override_until: Option<i64>,
}

impl RouteContext {
    /// A context for a listener that enforces.
    pub fn enforcing(policies: Arc<EngineSnapshot>) -> Self {
        RouteContext {
            policies,
            proxied: false,
            mode: ListenerMode::Enforce,
            override_until: None,
        }
    }

    /// Whether the listener is under an `Observe` override now.
    pub fn observes(&self) -> bool {
        self.mode == ListenerMode::Observe
            && self.override_until.is_some_and(|until| unix_now() < until)
    }
}

fn unix_now() -> i64 {
    i64::try_from(crate::audit::now_ms() / 1000).unwrap_or(i64::MAX)
}

/// The WAF of a proxy process: which plugins it has and how it is set up.
#[derive(Clone, Default)]
pub struct WafOptions {
    /// Plugins; policies that need another one are refused with their snapshot.
    pub plugins: PluginRegistry,
    /// Plugin services, served next to the snapshot sink.
    pub services: Vec<Arc<dyn PeerService>>,
    /// Settings; the listen addresses and the snapshot source are not used.
    pub config: DataPlaneConfig,
}

impl std::fmt::Debug for WafOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WafOptions")
            .field("plugins", &self.plugins)
            .field("services", &self.services.len())
            .field("config", &self.config)
            .finish()
    }
}

/// Where a core listener belongs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Place {
    /// A port with `HTTP` listeners, told apart by `Host`.
    Port(u16),
    /// An `HTTPS` listener, already chosen by SNI.
    Listener(ListenerId),
}

struct Served {
    settings: ConnectionSettings,
    listener: Arc<Listener>,
    /// Listeners with earlier connection settings that still have connections.
    older: Vec<Weak<Listener>>,
}

impl Served {
    /// Every core listener that has or may get connections.
    fn live(&mut self) -> Vec<Arc<Listener>> {
        let mut out = vec![Arc::clone(&self.listener)];
        self.older.retain(|old| match old.upgrade() {
            Some(l) => {
                out.push(l);
                true
            }
            None => false,
        });
        out
    }
}

/// What a connection keeps from its start.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ConnectionSettings {
    port: u16,
    http: HttpListenerIr,
    idle_ms: u32,
    write_stall_ms: u32,
    drain_ms: u32,
    memory_percent: u8,
}

impl ConnectionSettings {
    fn new(port: u16, http: &HttpListenerIr, limits: &ListenerLimitsIr, drain_ms: u32) -> Self {
        ConnectionSettings {
            port,
            http: http.clone(),
            idle_ms: limits.idle_timeout_ms,
            write_stall_ms: limits.write_stall_ms,
            drain_ms,
            memory_percent: limits.memory_percent_per_source(),
        }
    }
}

struct Core {
    waf: Arc<EmbeddedWaf>,
    proxy: Proxy,
}

/// The HTTP side of a proxy process. Nothing of it runs before the first snapshot with an
/// `HTTP` or `HTTPS` listener.
pub struct HttpRuntime {
    options: WafOptions,
    budget: Arc<Budget>,
    dial: Arc<Dial>,
    core: OnceLock<Core>,
    served: Mutex<HashMap<Place, Served>>,
    tls: Mutex<HashMap<String, Arc<rustls::ClientConfig>>>,
    features: Features,
    live: LiveTap,
}

/// What a snapshot uses of the state that is kept between snapshots.
#[derive(Default)]
struct Used {
    tls: HashSet<String>,
    features: features::Used,
}

impl std::fmt::Debug for HttpRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRuntime")
            .field("started", &self.core.get().is_some())
            .finish_non_exhaustive()
    }
}

fn format_error(message: impl std::fmt::Display) -> SnapshotError {
    SnapshotError::Format {
        message: message.to_string(),
    }
}

/// The routes of one listener, before the WAF part is known.
struct Planned {
    hostname: Option<String>,
    options: Arc<ListenerOptions>,
    routes: Vec<RouteSpec>,
    proxied: bool,
    mode: ListenerMode,
    override_until: Option<i64>,
}

impl Planned {
    /// The scope with its policies; without them it only shows whether it compiles.
    /// `logins` are those of all listeners.
    fn scope(
        &self,
        policies: Option<&Arc<EngineSnapshot>>,
        logins: &[LoginCookies],
    ) -> Result<HostScope, SnapshotError> {
        let table = RouteTable::compile(&self.routes).map_err(format_error)?;
        let mut table = table.with_logins(logins);
        if let Some(policies) = policies {
            table = table.with_context(Arc::new(RouteContext {
                policies: Arc::clone(policies),
                proxied: self.proxied,
                mode: self.mode,
                override_until: self.override_until,
            }));
        }
        Ok(HostScope {
            hostname: self.hostname.clone(),
            options: Arc::clone(&self.options),
            routes: Arc::new(table),
        })
    }
}

impl HttpRuntime {
    /// A runtime that has started nothing yet.
    pub fn new(options: WafOptions, budget: Arc<Budget>) -> Self {
        let dial = Arc::<Dial>::default();
        HttpRuntime {
            options,
            budget,
            features: Features::new(Arc::clone(&dial) as Arc<dyn Connector>),
            dial,
            core: OnceLock::new(),
            live: LiveTap::default(),
            served: Mutex::default(),
            tls: Mutex::default(),
        }
    }

    /// The decisions of the WAF for operators who watch; it exists before the WAF starts.
    pub fn live(&self) -> &LiveTap {
        &self.live
    }

    fn core(&self) -> Result<&Core, SnapshotError> {
        if let Some(core) = self.core.get() {
            return Ok(core);
        }
        let options = &self.options;
        let waf = EmbeddedWaf::with_live(
            options.plugins.clone(),
            options.services.clone(),
            options.config.clone(),
            self.live.clone(),
        );
        let waf = Arc::new(waf.map_err(|e| format_error(format!("WAF: {e:#}")))?);
        let proxy = Proxy::new(
            Arc::new(WafInspector::new(Arc::clone(&waf), self.live.clone())),
            Arc::new(PodMemory(Arc::clone(&self.budget))),
            Arc::clone(&self.dial) as Arc<dyn Connector>,
            UpstreamOptions {
                connect_timeout: BACKEND_SETUP,
                ..UpstreamOptions::default()
            },
        );
        Ok(self.core.get_or_init(|| Core { waf, proxy }))
    }

    /// What the internal listener serves for the plugins. With services the WAF starts here.
    pub fn listener_extras(
        &self,
        pod: &crate::PodIdentity,
    ) -> Result<Vec<PeerExtra>, SnapshotError> {
        if self.options.services.is_empty() {
            return Ok(Vec::new());
        }
        let pod = fastwaf_dataplane::PodIdentity::new(&pod.name, &pod.uid);
        Ok(self.core()?.waf.listener_extras(&pod))
    }

    /// The console identity the internal listener accepts, when one is configured.
    pub fn console(&self) -> Option<ConsoleTrust> {
        self.options.config.tls.snapshot.console.trust()
    }

    /// The HTTP proxy, once a snapshot needed it.
    pub fn proxy(&self) -> Option<&Proxy> {
        self.core.get().map(|c| &c.proxy)
    }

    /// The core listener for a connection on an `HTTP` port.
    pub fn on_port(&self, port: u16) -> Option<Arc<Listener>> {
        self.listener(Place::Port(port))
    }

    /// The core listener for a connection of an `HTTPS` listener.
    pub fn on_listener(&self, id: ListenerId) -> Option<Arc<Listener>> {
        self.listener(Place::Listener(id))
    }

    fn listener(&self, place: Place) -> Option<Arc<Listener>> {
        lock(&self.served)
            .get(&place)
            .map(|s| Arc::clone(&s.listener))
    }

    /// Adds what the response caches did since the last call to the metrics.
    pub fn count_caches(&self, snapshot: &GatewaySnapshot, metrics: &Metrics) {
        for news in self.features.cache_news() {
            let Some(l) = snapshot.listener(news.listener) else {
                continue;
            };
            for (result, n) in news.results {
                metrics
                    .cache
                    .get_or_create(&l2("listener", l.ir.name.clone(), "result", result))
                    .inc_by(n);
            }
            metrics
                .cache_bytes
                .get_or_create(&l1("listener", l.ir.name.clone()))
                .set(i64::try_from(news.bytes).unwrap_or(i64::MAX));
        }
    }

    /// The WAF metrics in the text format, without the end marker.
    pub fn encode_metrics(&self) -> String {
        let mut text = self
            .core
            .get()
            .map(|c| c.waf.encode_metrics())
            .unwrap_or_default();
        if let Some(end) = text.rfind("# EOF") {
            text.truncate(end);
        }
        text
    }

    /// Flushes the audit exporters of the WAF.
    pub async fn drain(&self, within: Duration) {
        if let Some(core) = self.core.get() {
            core.waf.drain(within).await;
        }
    }

    /// Serves the HTTP part of `snapshot` from now on. On an error everything stays as it was.
    pub fn install(
        &self,
        snapshot: &GatewaySnapshot,
        objects: &ObjectBytes,
    ) -> Result<(), Vec<SnapshotError>> {
        if snapshot
            .listeners
            .iter()
            .any(|l| !l.ir.limits.source_rules.is_empty())
        {
            // The address databases are part of the WAF.
            self.core().map_err(|e| vec![e])?;
        }
        let has_http = snapshot.listeners.iter().any(|l| l.ir.protocol.is_http());
        if !has_http {
            self.swap(HashMap::new()).map_err(|e| vec![e])?;
            self.features.clear();
            return Ok(());
        }
        let core = self.core().map_err(|e| vec![e])?;
        let waf = snapshot
            .waf
            .as_ref()
            .ok_or_else(|| vec![format_error("an HTTP listener without a WAF part")])?;
        let caches = self
            .features
            .caches(snapshot, &PodMemory(Arc::clone(&self.budget)));
        let mut used = Used::default();
        let mut places: HashMap<Place, (ConnectionSettings, Vec<Planned>)> = HashMap::new();
        let mut errors = Vec::new();
        for l in snapshot
            .listeners
            .iter()
            .filter(|l| l.ir.protocol.is_http())
        {
            match self.plan(snapshot, &l.ir, &caches, &mut used) {
                Ok((settings, planned)) => {
                    let place = if l.ir.protocol == L4Protocol::Http {
                        Place::Port(l.ir.port)
                    } else {
                        Place::Listener(l.ir.id)
                    };
                    // Listeners come by id: the first one of a port gives the settings.
                    let entry = places
                        .entry(place)
                        .or_insert_with(|| (settings, Vec::new()));
                    entry.1.push(planned);
                }
                Err(e) => errors.push(format_error(format!(
                    "listener {} ({}): {e}",
                    l.ir.id.0, l.ir.name
                ))),
            }
        }
        // Routes that cannot be served must not cost the current policies.
        for (settings, planned) in places.values() {
            let tried = planned
                .iter()
                .map(|p| p.scope(None, &[]))
                .collect::<Result<Vec<_>, _>>()
                .and_then(|scopes| core_listener(settings, scopes));
            if let Err(e) = tried {
                errors.push(e);
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let mut all = Vec::new();
        // The registry of the running WAF: it also has what the WAF adds at its start.
        let applier = core.waf.applier();
        let policies = applier
            .apply(|current| {
                fastwaf_snapshot::apply::build_snapshot(
                    waf,
                    objects,
                    current,
                    applier.registry(),
                    &fastwaf_engine::CompileLimits::default(),
                )
                .map_err(|e| {
                    all = e;
                    all.first()
                        .cloned()
                        .unwrap_or_else(|| format_error("WAF part"))
                })
            })
            .map_err(|first| if all.is_empty() { vec![first] } else { all })?;
        self.dial.configure(snapshot);
        // Cookies do not know ports, so a login is hidden on every listener with its host.
        let logins: Vec<LoginCookies> = places
            .values()
            .flat_map(|(_, planned)| planned)
            .flat_map(|p| LoginCookies::of(p.hostname.as_deref(), &p.routes))
            .collect();
        let mut next = HashMap::new();
        for (place, (settings, planned)) in places {
            let scopes = planned
                .iter()
                .map(|p| p.scope(Some(&policies), &logins))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| vec![e])?;
            next.insert(place, (settings, scopes));
        }
        self.swap(next).map_err(|e| vec![e])?;
        lock(&self.tls).retain(|key, _| used.tls.contains(key));
        self.features.commit(snapshot, &used.features, caches);
        Ok(())
    }

    fn swap(
        &self,
        next: HashMap<Place, (ConnectionSettings, Vec<HostScope>)>,
    ) -> Result<(), SnapshotError> {
        let mut served = lock(&self.served);
        served.retain(|place, s| {
            let keep = next.contains_key(place);
            if !keep {
                // Its connections drain; until then no route answers them.
                for l in s.live() {
                    l.set_routes(RouteTable::default());
                }
            }
            keep
        });
        for (place, (settings, scopes)) in next {
            let Some(s) = served.get_mut(&place) else {
                let listener = core_listener(&settings, scopes)?;
                served.insert(
                    place,
                    Served {
                        settings,
                        listener,
                        older: Vec::new(),
                    },
                );
                continue;
            };
            for l in s.live() {
                l.set_scopes(scopes.clone()).map_err(format_error)?;
            }
            if s.settings != settings {
                let old = std::mem::replace(&mut s.listener, core_listener(&settings, scopes)?);
                s.older.push(Arc::downgrade(&old));
                s.settings = settings;
            }
        }
        Ok(())
    }

    /// Country and network of a client; unknown before the WAF runs.
    pub(crate) fn client_geo(&self, ip: IpAddr) -> ClientGeo {
        self.core
            .get()
            .map(|c| c.waf.client_geo(ip))
            .unwrap_or_default()
    }

    /// The sources of a listener, for the requests to its hosts: a connection to a shared port
    /// is accepted when any listener of the port allows it.
    fn source_filter(&self, limits: &ListenerLimitsIr) -> Option<SourceFilter> {
        let blocks = limits.source_rules.iter().any(|r| r.block);
        if limits.allow_cidrs.is_empty() && limits.deny_cidrs.is_empty() && !blocks {
            return None;
        }
        let limits = limits.clone();
        let waf = self.core.get().map(|c| Arc::clone(&c.waf));
        Some(SourceFilter::new(move |ip| {
            let place = || waf.as_ref().map(|w| w.client_geo(ip)).unwrap_or_default();
            refusal(&limits, ip, place).is_none()
        }))
    }

    fn plan(
        &self,
        snapshot: &GatewaySnapshot,
        l: &ListenerIr,
        caches: &NextCaches,
        used: &mut Used,
    ) -> Result<(ConnectionSettings, Planned), String> {
        let http = l.http.as_ref().ok_or("no HTTP settings")?;
        let drain_ms = snapshot.settings.drain.flush_ms;
        let settings = ConnectionSettings::new(l.port, http, &l.limits, drain_ms);
        let mut routes = Vec::new();
        for r in &snapshot.http_routes {
            let Some(at) = r.attachments.iter().find(|a| a.listener == l.id) else {
                continue;
            };
            let rules = r
                .rules
                .iter()
                .map(|rule| {
                    self.rule(snapshot, http, rule, used).map_err(|e| {
                        format!("route {}/{} rule {}: {e}", r.namespace, r.name, rule.index)
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let kind = r.kind.binding_kind().ok_or("not an HTTP route")?;
            routes.push(RouteSpec {
                id: route_id(kind, &r.namespace, &r.name),
                created: i64::from(r.id.0),
                hostnames: at.hostnames.clone(),
                rules,
            });
        }
        let planned = Planned {
            hostname: l.hostname.clone(),
            options: Arc::new(ListenerOptions {
                cache: caches.of(l.id),
                sources: self.source_filter(&l.limits),
                ..listener_options(&settings)
            }),
            routes,
            proxied: http.client_address.proxy_protocol,
            mode: l.mode,
            override_until: l.override_until,
        };
        Ok((settings, planned))
    }

    fn rule(
        &self,
        snapshot: &GatewaySnapshot,
        listener: &HttpListenerIr,
        rule: &HttpRuleIr,
        used: &mut Used,
    ) -> Result<RuleSpec, String> {
        let mut filters = Vec::new();
        let mut action = &rule.action;
        if let Some(f) = &rule.features {
            match self.feature_filters(snapshot, f, used) {
                Ok(list) => filters = list,
                Err(e) => {
                    // The controller checks the same; a rule must not run without what it asks
                    // for, and its fault must not hold up the rest.
                    tracing::warn!(rule = rule.index, "the rule answers 500: {e}");
                    action = &HttpActionIr::Refuse {
                        reason: RefuseReason::Policy,
                    };
                }
            }
        }
        if let Some(c) = &rule.request_headers {
            filters.push(Filter::RequestHeaders(header_changes(c)?));
        }
        if let Some(c) = &rule.response_headers {
            filters.push(Filter::ResponseHeaders(header_changes(c)?));
        }
        if let Some(r) = &rule.rewrite {
            filters.push(Filter::Rewrite {
                hostname: r.hostname.clone(),
                path: r.path.as_ref().map(path_modifier),
            });
        }
        let mut backends = Vec::new();
        match action {
            HttpActionIr::Forward { backends: refs } => {
                for b in refs {
                    backends.push(self.backend(snapshot, b, &mut used.tls)?);
                }
            }
            HttpActionIr::Redirect { redirect } => {
                filters.push(Filter::Redirect(redirect_of(redirect)?))
            }
            // Without a backend the core answers 500, or UNAVAILABLE to gRPC.
            HttpActionIr::Refuse { .. } => {}
        }
        let ms = |own: Option<u32>, inherited: u32| match own.unwrap_or(inherited) {
            0 => None,
            ms => Some(Duration::from_millis(u64::from(ms))),
        };
        Ok(RuleSpec {
            matches: rule
                .matches
                .iter()
                .map(match_spec)
                .collect::<Result<_, _>>()?,
            filters,
            backends,
            timeouts: RuleTimeouts {
                request: ms(rule.timeouts.request_ms, listener.timeouts.request_ms),
                backend_request: ms(
                    rule.timeouts.backend_request_ms,
                    listener.timeouts.backend_request_ms,
                ),
            },
            body: BodyMode::Inspect {
                max_bytes: MAX_INSPECTED_BODY,
            },
            index: Some(rule.index as usize),
            connect_attempts: Some(connect_attempts(
                &snapshot.settings.upstream,
                rule.connect_retries,
            )),
        })
    }

    fn backend(
        &self,
        snapshot: &GatewaySnapshot,
        b: &HttpBackendIr,
        used_tls: &mut HashSet<String>,
    ) -> Result<WeightedBackend, String> {
        Ok(WeightedBackend {
            weight: b.weight,
            target: self
                .service(snapshot, &b.target, used_tls)?
                .map_or(BackendTarget::Invalid, BackendTarget::Backend),
            request_headers: HeaderChanges::default(),
            response_headers: HeaderChanges::default(),
        })
    }

    fn feature_filters(
        &self,
        snapshot: &GatewaySnapshot,
        f: &RuleFeaturesIr,
        used: &mut Used,
    ) -> Result<Vec<Filter>, String> {
        let mut out = Vec::new();
        if let Some(a) = &f.authentication {
            let filter = if let AuthenticationIr::External(e) = a {
                let service = self.service(snapshot, &e.target, &mut used.tls)?;
                features::external(e, service.ok_or("no service for the authentication")?)?
            } else {
                self.features
                    .authentication(snapshot, a, &mut used.features)?
            };
            out.push(filter);
        }
        if let Some(a) = &f.session_affinity {
            out.push(features::session_affinity(a)?);
        }
        out.extend(f.cors.as_ref().map(features::cors));
        for m in &f.mirrors {
            if let Some(backend) = self.service(snapshot, &m.target, &mut used.tls)? {
                out.push(Filter::Mirror(Mirror {
                    backend,
                    numerator: m.numerator,
                    denominator: m.denominator,
                }));
            }
        }
        out.extend(f.web_socket.as_ref().map(features::web_socket));
        out.extend(f.compression.as_ref().map(features::compression));
        if let Some(c) = &f.cache {
            out.push(features::cache_rule(c)?);
        }
        Ok(out)
    }

    /// The backend a reference names; `None` when the controller could not resolve it.
    fn service(
        &self,
        snapshot: &GatewaySnapshot,
        target: &HttpTargetIr,
        used_tls: &mut HashSet<String>,
    ) -> Result<Option<Arc<Backend>>, String> {
        Ok(match target {
            HttpTargetIr::Invalid => None,
            HttpTargetIr::Service {
                endpoints,
                protocol,
                tls,
            } => {
                let endpoints = snapshot
                    .http_endpoints
                    .get(endpoints)
                    .ok_or("endpoints missing")?;
                let protocol = match protocol {
                    AppProtocolIr::Http1 | AppProtocolIr::WebSocket => BackendProtocol::Http1,
                    AppProtocolIr::H2c => BackendProtocol::Http2,
                };
                let tls = tls
                    .as_ref()
                    .map(|t| self.backend_tls(snapshot, t, used_tls))
                    .transpose()?;
                Some(Backend::new(protocol, tls, endpoints.addresses.clone()))
            }
        })
    }

    /// The same settings give the same configuration in every snapshot: the core keeps
    /// connections to a backend by it.
    fn backend_tls(
        &self,
        snapshot: &GatewaySnapshot,
        tls: &BackendTlsIr,
        used: &mut HashSet<String>,
    ) -> Result<BackendTls, String> {
        let key = serde_json::to_string(tls).map_err(|e| e.to_string())?;
        let server_name = rustls::pki_types::ServerName::try_from(tls.hostname.clone())
            .map_err(|e| format!("TLS hostname {:?}: {e}", tls.hostname))?;
        let mut configs = lock(&self.tls);
        let config = match configs.get(&key) {
            Some(c) => Arc::clone(c),
            None => {
                let roots = snapshot
                    .backend_cas
                    .get(&tls.ca)
                    .ok_or("backend CA missing")?;
                let c = client_config(Arc::clone(roots), &tls.sans)?;
                configs.insert(key.clone(), Arc::clone(&c));
                c
            }
        };
        used.insert(key);
        Ok(BackendTls {
            config,
            server_name,
        })
    }
}

fn core_listener(
    settings: &ConnectionSettings,
    scopes: Vec<HostScope>,
) -> Result<Arc<Listener>, SnapshotError> {
    let listener = Listener::new(listener_options(settings), RouteTable::default());
    listener.set_scopes(scopes).map_err(format_error)?;
    Ok(listener)
}

/// Attempts to reach a backend: the rule's retries, or the Gateway's, as far as they fit into
/// `upstream.retryBudgetMs`.
fn connect_attempts(up: &UpstreamIr, retries: Option<u32>) -> u32 {
    let fit = up
        .retry_budget_ms
        .div_ceil(up.connect_timeout_ms.max(1))
        .max(1);
    retries.unwrap_or(up.retries).saturating_add(1).min(fit)
}

fn listener_options(s: &ConnectionSettings) -> ListenerOptions {
    let ms = |v: u32| Duration::from_millis(u64::from(v));
    let size = |v: u32| usize::try_from(v).unwrap_or(usize::MAX);
    let http = &s.http;
    let relaxed = |r| http.relaxations.contains(&r);
    let a = &http.client_address;
    ListenerOptions {
        framing: FramingOptions {
            allow_chunk_extensions: relaxed(ParsingRelaxation::ChunkExtensions),
            allow_obs_fold: relaxed(ParsingRelaxation::FoldedHeaders),
            allow_repeated_content_length: relaxed(ParsingRelaxation::RepeatedContentLength),
            ..FramingOptions::default()
        },
        limits: HeadLimits {
            max_bytes: size(http.headers.max_bytes),
            max_headers: size(http.headers.max_count),
            max_request_line_bytes: size(http.headers.max_request_line_bytes),
        },
        timeouts: Timeouts {
            head: ms(http.timeouts.request_header_ms),
            idle: ms(http.timeouts.keep_alive_ms),
            stream_idle: ms(s.idle_ms.max(1)),
            body_idle: Some(ms(http.timeouts.body_idle_ms)),
            write_stall: Some(ms(s.write_stall_ms.max(1))),
            request: None,
            drain: ms(s.drain_ms),
            ..Timeouts::default()
        },
        http2: Http2Options {
            max_concurrent_streams: http.http2.max_concurrent_streams,
            stream_window: http.http2.stream_window_bytes,
            connection_window: http.http2.connection_window_bytes,
            max_frame_size: http.http2.max_frame_bytes,
            max_pending_resets: size(http.http2.max_pending_resets),
            websocket: http.web_socket_over_http2,
            ..Http2Options::default()
        },
        alt_svc: http
            .http3
            .as_ref()
            .filter(|h| h.advertised_seconds > 0)
            .map(|h| AltSvc {
                port: h.advertised_port.unwrap_or(s.port),
                max_age: Duration::from_secs(u64::from(h.advertised_seconds)),
            }),
        client_addr: match &a.header {
            None => ClientAddrOptions::default(),
            Some(header) => ClientAddrOptions {
                trusted_peers: a.trusted_proxies.clone(),
                trusted_hops: u32::from(a.trusted_hops),
                header: match header {
                    ClientAddressHeader::XForwardedFor => ClientAddressSource::XForwardedFor,
                    ClientAddressHeader::Forwarded => ClientAddressSource::Forwarded,
                    ClientAddressHeader::XRealIp => {
                        ClientAddressSource::Single(HeaderName::from_static("x-real-ip"))
                    }
                    ClientAddressHeader::Custom { name } => {
                        // The snapshot validation admits lowercase tokens only.
                        HeaderName::from_bytes(name.as_bytes()).map_or(
                            ClientAddressSource::XForwardedFor,
                            ClientAddressSource::Single,
                        )
                    }
                },
            },
        },
        client_memory_percent: Some(s.memory_percent),
        ..ListenerOptions::default()
    }
}

fn header_name(name: &str) -> Result<HeaderName, String> {
    HeaderName::from_bytes(name.as_bytes()).map_err(|_| format!("header name {name:?}"))
}

fn header_changes(c: &HeaderChangesIr) -> Result<HeaderChanges, String> {
    let values = |list: &[HeaderIr]| {
        list.iter()
            .map(|h| {
                let value = HeaderValue::from_str(&h.value)
                    .map_err(|_| format!("value of header {:?}", h.name))?;
                Ok((header_name(&h.name)?, value))
            })
            .collect::<Result<Vec<_>, String>>()
    };
    Ok(HeaderChanges {
        remove: c
            .remove
            .iter()
            .map(|n| header_name(n))
            .collect::<Result<_, _>>()?,
        set: values(&c.set)?,
        add: values(&c.add)?,
    })
}

fn value_match(v: &ValueMatchIr) -> StringMatch {
    match &v.value {
        Some(value) => StringMatch::Exact(value.clone()),
        None => StringMatch::Regex("(?s).*".into()),
    }
}

fn match_spec(m: &HttpMatchIr) -> Result<MatchSpec, String> {
    let exact = |s: &Option<String>| s.clone().map(StringMatch::Exact);
    Ok(MatchSpec {
        path: Some(match &m.path {
            HttpPathIr::Exact { value } => PathMatch::Exact(value.clone()),
            HttpPathIr::Prefix { value } => PathMatch::Prefix(value.clone()),
            HttpPathIr::Grpc { service, method } => PathMatch::Grpc {
                service: exact(service),
                method: exact(method),
            },
        }),
        method: m
            .method
            .as_ref()
            .map(|m| Method::from_bytes(m.as_bytes()).map_err(|_| format!("method {m:?}")))
            .transpose()?,
        headers: m
            .headers
            .iter()
            .map(|h| Ok((header_name(&h.name)?, value_match(h))))
            .collect::<Result<_, String>>()?,
        query: m
            .query
            .iter()
            .map(|q| (q.name.clone(), value_match(q)))
            .collect(),
    })
}

fn path_modifier(p: &PathChangeIr) -> PathModifier {
    match p {
        PathChangeIr::Full { value } => PathModifier::ReplaceFull(value.clone()),
        PathChangeIr::Prefix { value } => PathModifier::ReplacePrefix(value.clone()),
    }
}

fn redirect_of(r: &RedirectIr) -> Result<Redirect, String> {
    Ok(Redirect {
        scheme: r.scheme.map(|s| match s {
            SchemeIr::Http => "http".to_owned(),
            SchemeIr::Https => "https".to_owned(),
        }),
        hostname: r.hostname.clone(),
        path: r.path.as_ref().map(path_modifier),
        port: r.port,
        status: StatusCode::from_u16(r.status).map_err(|e| e.to_string())?,
    })
}

/// The pod's memory budget as the core sees it.
struct PodMemory(Arc<Budget>);

impl MemoryBudget for PodMemory {
    fn try_reserve(&self, bytes: u64) -> Option<Reservation> {
        self.0
            .try_reserve(bytes)
            .map(|r| Box::new(r) as Reservation)
    }

    fn try_reserve_for(&self, client: IpAddr, percent: u8, bytes: u64) -> Option<Reservation> {
        self.0
            .try_reserve_for(client, percent, bytes)
            .map(|r| Box::new(r) as Reservation)
    }

    fn count_for(&self, client: IpAddr, percent: u8, bytes: u64) -> Option<Reservation> {
        self.0
            .count_for(client, percent, bytes)
            .map(|r| Box::new(r) as Reservation)
    }

    fn is_short(&self) -> bool {
        self.0.is_short()
    }
}

/// Connections to backends, with the timeout and the socket buffers of the current snapshot.
#[derive(Default)]
struct Dial {
    timeout_ms: AtomicU32,
    socket_buffer: AtomicU32,
}

impl Dial {
    fn configure(&self, snapshot: &GatewaySnapshot) {
        let s = &snapshot.settings;
        self.timeout_ms
            .store(s.upstream.connect_timeout_ms.max(1), Ordering::Relaxed);
        self.socket_buffer
            .store(s.budget.socket_buffer(), Ordering::Relaxed);
    }
}

impl Connector for Dial {
    fn connect(&self, addr: SocketAddr) -> ConnectFuture {
        let timeout = Duration::from_millis(u64::from(self.timeout_ms.load(Ordering::Relaxed)));
        let buffer = self.socket_buffer.load(Ordering::Relaxed);
        Box::pin(async move {
            let stream = tokio::time::timeout(timeout, crate::forward::connect(addr, buffer))
                .await
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
            stream.set_nodelay(true)?;
            Ok(Box::new(stream) as Box<dyn Io>)
        })
    }
}

/// The client side of an HTTP connection: every transferred byte counts as traffic of the
/// connection, for the eviction of idle ones and the metrics.
#[derive(Debug)]
pub(crate) struct Watched<S> {
    io: S,
    conn: Arc<ConnInfo>,
    up: Counter,
    down: Counter,
}

impl<S> Watched<S> {
    pub(crate) fn new(io: S, conn: &Arc<ConnInfo>, up: Counter, down: Counter) -> Self {
        Watched {
            io,
            conn: Arc::clone(conn),
            up,
            down,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.io).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        if n > 0 {
            self.conn.mark_spoke();
            self.conn.touch();
            self.up.inc_by(n as u64);
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.io).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = r {
            self.conn.touch();
            self.down.inc_by(n as u64);
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use fastwaf_gw_model::http::{Http3Ir, ListenerCacheIr};
    use serde_json::{Value, json};

    use super::*;

    /// Settings of a listener that something other than the connection applies.
    const ELSEWHERE: &[&str] = &[
        // The rules.
        "/http/timeouts/requestMs",
        "/http/timeouts/backendRequestMs",
        // The response cache.
        "/http/cache/",
        // The door of the listener: TCP, TLS and QUIC connections before HTTP.
        "/http/http3/maxConnections",
        "/http/http3/maxConcurrentStreams",
        "/http/clientAddress/proxyProtocol",
        "/limits/maxConnections",
        "/limits/maxConnectionsPerSource",
        "/limits/connRatePerSource",
        "/limits/allowCidrs",
        "/limits/denyCidrs",
        "/limits/maxSilentPerSource",
        "/limits/socketBufferBytes",
    ];

    fn leaves(at: &str, value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                for (name, v) in map {
                    leaves(&format!("{at}/{name}"), v, out);
                }
            }
            _ => out.push(at.to_owned()),
        }
    }

    fn options(settings: &Value) -> String {
        let http: HttpListenerIr = serde_json::from_value(settings["http"].clone()).unwrap();
        let limits: ListenerLimitsIr = serde_json::from_value(settings["limits"].clone()).unwrap();
        let settings = ConnectionSettings::new(443, &http, &limits, 1000);
        let connection = core_listener(&settings, Vec::new()).unwrap();
        format!("{connection:?}")
    }

    /// Every setting of a listener changes how its connections are served, or is known to be
    /// applied elsewhere. HTTP/1.1, HTTP/2 and HTTP/3 take their settings from the same value.
    #[test]
    fn every_setting_reaches_the_connections() {
        let http = HttpListenerIr {
            http3: Some(Http3Ir {
                advertised_seconds: 60,
                advertised_port: Some(8443),
                ..Http3Ir::default()
            }),
            cache: Some(ListenerCacheIr::default()),
            ..HttpListenerIr::default()
        };
        let limits = ListenerLimitsIr {
            max_memory_percent_per_source: Some(25),
            max_silent_per_source: Some(16),
            socket_buffer_bytes: Some(32768),
            ..ListenerLimitsIr::default()
        };
        let mut all = json!({"http": http, "limits": limits});
        all["http"]["relaxations"] = json!([]);
        all["http"]["webSocketOverHttp2"] = json!(false);
        all["http"]["clientAddress"] = json!({
            "header": {"type": "X_FORWARDED_FOR"},
            "trustedProxies": ["198.51.100.0/24"],
            "trustedHops": 1,
            "proxyProtocol": false,
        });
        let before = options(&all);
        let mut names = Vec::new();
        leaves("", &all, &mut names);
        assert!(names.len() > 25, "{names:?}");
        for name in names {
            if ELSEWHERE.iter().any(|e| name.starts_with(e)) {
                continue;
            }
            let mut changed = all.clone();
            let value = changed.pointer_mut(&name).unwrap();
            *value = match (name.as_str(), &*value) {
                ("/http/relaxations", _) => json!(["CHUNK_EXTENSIONS"]),
                ("/http/clientAddress/trustedProxies", _) => json!(["203.0.113.0/24"]),
                ("/http/clientAddress/header/type", _) => json!("FORWARDED"),
                (_, Value::Bool(b)) => json!(!b),
                (_, Value::Number(n)) => json!(n.as_u64().unwrap() + 1),
                (_, other) => panic!("{name}: say how to change {other}"),
            };
            assert_ne!(options(&changed), before, "{name} is not used");
        }
    }
}
