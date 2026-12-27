//! The pure, Kubernetes-free reconcile of one Gateway (§4.4, §5.2).
//!
//! [`plan_gateway`] reads a [`GwWorld`] (the watched objects as typed views plus what the
//! runtime observed about each data plane) and decides everything for one Gateway: the
//! GatewayClass, Gateway, listener and route status, the data-plane objects, the snapshot
//! objects and the events. It performs no I/O.
//!
//! Identifiers in the snapshot:
//!
//! - a listener id is `protocol << 16 | port` (TCP 1, TLS 2, UDP 3, HTTP 4, HTTPS 5), so it stays
//!   the same for one `(port, protocol)` across snapshots and renames, and the proxy does not
//!   rebind. An HTTP, HTTPS or TLS listener with a hostname adds `slot << 19`, where `slot` is
//!   `1 + fnv1a(hostname) mod 8191`, probed upwards on a collision in hostname order, so several
//!   of them can share a port (contract amendment A2) and each keeps its id for one
//!   `(port, protocol, hostname)`;
//! - route ids follow age: lower id = older route (`creationTimestamp`, then namespace/name),
//!   which the proxy uses to break ties between equal routes. A route's id is the seconds
//!   from 2020-01-01 to its creation, raised to one above the previous (older) route's id when
//!   that is taken, so an id changes only when routes created within the same few seconds
//!   appear or go;
//! - a TLSRoute has one topology entry per TLS mode of its listeners: the route's id for the
//!   Terminate listeners, where its traffic can be inspected, and the next id for the
//!   Passthrough listeners. A TLSRoute reserves both ids, so neither changes when a listener of
//!   the other mode comes or goes.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use fastwaf_controller::config::GeoDatabases;
use fastwaf_controller::crd::{PatchActionSpec, parse_duration_ms};
use fastwaf_core::{Digest, PlaceConditions, RateLimitIr, RateLimitKey, SnapshotError};
use fastwaf_gw_model::builder::{SealedSnapshot, SnapshotBuilder};
use fastwaf_gw_model::http::{HttpAttachmentIr, HttpListenerIr, HttpRouteIr, hosts_intersect};
use fastwaf_gw_model::ids::{ListenerId, RouteId};
use fastwaf_gw_model::ir::{
    AuditIr, BackendIr, ClientAuth, ClientCaIr, ClientRulesIr, EndpointsIr, GatewayRefIr,
    GwPolicyIr, GwSettingsIr, GwTopologyIr, L4Protocol, ListenerIr, ListenerLimitsIr, ListenerMode,
    ListenerTlsIr, MqttLimitsIr, MqttPolicyIr, NsNameIr, PolicyAction, ProtocolIr, RouteIr,
    RouteKindIr, SourceRuleIr, TlsMode, UdpDefaultsIr, WafRefIr,
};
use fastwaf_snapshot::ObjectKind;
use rustls::pki_types::CertificateDer;
use serde_json::{Value, json};

use crate::DataPlaneTemplate;
use crate::certs::{ListenerCert, LoginSecret};
use crate::endpoints::ReadyEndpoints;
use crate::http::{BackendTls, BackendTlsPlans, HttpRoutePlan, connects_itself, plan_route};
use crate::listener_http;
use crate::model::{
    BackendRef, BackendTlsPolicyView, BrokerPolicyView, ClassView, FromNamespaces,
    FrontendValidation, GATEWAY_GROUP, GatewayView, GrantView, ListenerOverrideView,
    ListenerPolicyView, ListenerSpec, ProxyConfigView, RoutePolicyView, RouteView, ServiceView,
    route_kind_name, route_kind_of,
};
use crate::params::{class_template, gateway_template};
pub use crate::provision::ProvisionSpec;
use crate::provision::{self, EgressTarget, ServingPort};
use crate::refs::{Loaded, MAX_GATEWAY_REFS, SharedDigests, gateway_refs, is_object_name};
use crate::route_policy::RoutePolicies;
use crate::status::{Condition, find, reasons, types};
pub use crate::status::{
    GatewayClassStatusPatch, GatewayStatusPatch, ListenerStatusPatch, PolicyStatusPatch,
    RouteParentStatusPatch,
};
use crate::waf::{WafHandle, WafRequest, WafRoute};

/// The `controllerName` this controller implements.
pub const CONTROLLER_NAME: &str = fastwaf_controller::GATEWAY_CONTROLLER_NAME;
/// `GatewayClass.status.supportedFeatures` (GW-23, plus `TLSRouteModeMixed` after the kind
/// conformance run of amendment A2), sorted.
pub const SUPPORTED_FEATURES: [&str; 36] = [
    "BackendTLSPolicy",
    "BackendTLSPolicySANValidation",
    "GRPCRoute",
    "GRPCRouteNamedRouteRule",
    "GRPCRouteRequestHeaderModifier",
    "Gateway",
    "GatewayHTTPListenerIsolation",
    "HTTPRoute",
    "HTTPRoute303RedirectStatusCode",
    "HTTPRoute307RedirectStatusCode",
    "HTTPRoute308RedirectStatusCode",
    "HTTPRouteBackendProtocolH2C",
    "HTTPRouteBackendProtocolWebSocket",
    "HTTPRouteBackendTimeout",
    "HTTPRouteCORS",
    "HTTPRouteHostRewrite",
    "HTTPRouteMethodMatching",
    "HTTPRouteNamedRouteRule",
    "HTTPRouteParentRefPort",
    "HTTPRoutePathRedirect",
    "HTTPRoutePathRewrite",
    "HTTPRoutePortRedirect",
    "HTTPRouteQueryParamMatching",
    "HTTPRouteRequestMirror",
    "HTTPRouteRequestMultipleMirrors",
    "HTTPRouteRequestPercentageMirror",
    "HTTPRouteRequestTimeout",
    "HTTPRouteResponseHeaderModification",
    "HTTPRouteRetryConnectionError",
    "HTTPRouteSchemeRedirect",
    "ReferenceGrant",
    "TCPRoute",
    "TLSRoute",
    "TLSRouteModeMixed",
    "TLSRouteModeTerminate",
    "UDPRoute",
];
/// Oldest supported Gateway API bundle (§5.1).
pub const MIN_BUNDLE_VERSION: (u64, u64, u64) = (1, 6, 0);
/// Ports the data plane uses itself; a listener on them gets `PortUnavailable`.
pub const RESERVED_PORTS: [u16; 3] = [
    provision::ADMIN_PORT,
    provision::LIVE_PORT,
    provision::SNAPSHOT_PORT,
];
/// Backend `appProtocol` that turns MQTT parsing on without a policy.
pub const MQTT_APP_PROTOCOL: &str = "mqtt";
/// Longest time a `FastWafListenerOverride` may be in force, counted from its creation (GW-15).
pub const MAX_OVERRIDE_SECONDS: i64 = 7 * 24 * 60 * 60;

/// A namespaced name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NsName {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
}

impl NsName {
    /// A namespaced name.
    pub fn new(namespace: impl Into<String>, name: impl Into<String>) -> Self {
        NsName {
            namespace: namespace.into(),
            name: name.into(),
        }
    }
}

impl std::fmt::Display for NsName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.namespace, self.name)
    }
}

/// A route by kind and name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouteKey {
    /// Kind.
    pub kind: RouteKindIr,
    /// Namespace and name.
    pub name: NsName,
}

/// What the runtime observed about one Gateway's data plane.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataPlaneObservation {
    /// Addresses of the Gateway's Service: `(IPAddress | Hostname, value)`.
    pub addresses: Vec<(String, String)>,
    /// For each Ready data-plane pod, the objects of the snapshot it currently serves (as
    /// published by this controller).
    pub ready_applied: Vec<BTreeSet<Digest>>,
    /// Data-plane pods.
    pub pods: usize,
    /// Data-plane pods that are Ready.
    pub ready_pods: usize,
    /// Why the last snapshot could not be published, if it could not.
    pub snapshot_error: Option<String>,
    /// Listeners a data-plane pod could not bind (`Applied.errors` with code `bind`, object
    /// `listener/<id>`), with the pod's message.
    pub bind_failures: BTreeMap<ListenerId, String>,
    /// The Gateway has no Deployment, so no proxy serves any of its listeners.
    pub absent: bool,
    /// A data-plane object with this Gateway's name belongs to another Gateway; it is never
    /// adopted (contract amendment A23-C).
    pub name_conflict: Option<String>,
    /// Why the owner of a data-plane object with this Gateway's name is not known. The
    /// Gateway's objects are not written until it is.
    pub owner_unknown: Option<String>,
    /// Why the Gateway's proxy certificate cannot be issued (contract amendment A24-C).
    pub identity_error: Option<String>,
}

/// Everything the controller has observed that one plan may read.
#[derive(Clone, Debug, Default)]
pub struct GwWorld {
    /// `controllerName` (normally [`CONTROLLER_NAME`]).
    pub controller_name: String,
    /// The controller's (release) namespace.
    pub controller_namespace: String,
    /// Namespaces whose Secrets the controller may read (`gateway.namespaces`).
    pub gateway_namespaces: Vec<String>,
    /// The data plane to provision.
    pub dataplane: DataPlaneTemplate,
    /// `gateway.networking.k8s.io/bundle-version` of the Gateway CRD, when readable.
    pub bundle_version: Option<String>,
    /// GatewayClasses by name.
    pub classes: BTreeMap<String, ClassView>,
    /// Gateways.
    pub gateways: BTreeMap<NsName, GatewayView>,
    /// Routes of every kind.
    pub routes: Vec<RouteView>,
    /// ReferenceGrants.
    pub grants: Vec<GrantView>,
    /// Services.
    pub services: BTreeMap<NsName, ServiceView>,
    /// Namespace labels by namespace.
    pub namespaces: BTreeMap<String, BTreeMap<String, String>>,
    /// Certificates of the Secrets that Gateways reference. A key that is neither here nor in
    /// `unread_secrets` does not exist.
    pub secrets: BTreeMap<NsName, Loaded<ListenerCert>>,
    /// Certificates of the ConfigMaps that Gateways name as client CA bundles, and
    /// `BackendTLSPolicy` objects as backend CA bundles. A key that is neither here nor in
    /// `unread_ca_config_maps` does not exist.
    pub ca_config_maps: BTreeMap<NsName, Loaded<Vec<CertificateDer<'static>>>>,
    /// Referenced Secrets that were never read, and why.
    pub unread_secrets: BTreeMap<NsName, String>,
    /// Referenced CA ConfigMaps that were never read, and why.
    pub unread_ca_config_maps: BTreeMap<NsName, String>,
    /// `FastWafBrokerPolicy` objects.
    pub policies: Vec<BrokerPolicyView>,
    /// `FastWafListenerPolicy` objects.
    pub listener_policies: Vec<ListenerPolicyView>,
    /// `FastWafListenerOverride` objects.
    pub overrides: Vec<ListenerOverrideView>,
    /// `BackendTLSPolicy` objects.
    pub backend_tls: Vec<BackendTlsPolicyView>,
    /// `FastWafRoutePolicy` objects.
    pub route_policies: Vec<RoutePolicyView>,
    /// Secrets of the logins that `FastWafRoutePolicy` objects name. A key that is neither here
    /// nor in `unread_logins` does not exist.
    pub logins: BTreeMap<NsName, Loaded<LoginSecret>>,
    /// Login Secrets that were never read, and why.
    pub unread_logins: BTreeMap<NsName, String>,
    /// `FastWafProxyConfig` objects.
    pub proxy_configs: BTreeMap<NsName, ProxyConfigView>,
    /// Where the WAF part of a Gateway with HTTP listeners comes from.
    pub waf: WafHandle,
    /// Backend Services whose endpoints are not, or may not be, the pods they select, and why
    /// (contract amendments A26-C and A42-C).
    pub refused_backends: BTreeMap<NsName, String>,
    /// Ready endpoints of the Services in [`GwWorld::direct_backends`].
    pub endpoints: ReadyEndpoints,
    /// Gateways this leader has published a snapshot of.
    pub published: BTreeSet<NsName>,
    /// Data-plane observations by Gateway.
    pub dataplanes: BTreeMap<NsName, DataPlaneObservation>,
}

impl GwWorld {
    /// The backends that the proxies reach at their endpoints: headless Services, and those of
    /// routes with session affinity.
    pub(crate) fn direct_backends(&self) -> BTreeSet<NsName> {
        let sticky = crate::route_policy::routes_with_affinity(self);
        let external = crate::route_policy::external_services(self);
        let named = self.routes.iter().flat_map(|r| {
            let sticky = sticky.contains(&(r.kind, r.meta.key.clone()));
            r.backends.iter().map(move |b| (b, sticky))
        });
        named
            .map(|(b, sticky)| (NsName::new(b.namespace.clone(), b.name.clone()), sticky))
            .chain(external.into_iter().map(|k| (k, false)))
            .filter(|(k, sticky)| {
                let service = self.services.get(k);
                service.is_some_and(|s| *sticky || s.headless())
            })
            .map(|(k, _)| k)
            .collect()
    }

    /// Where the proxies connect to for `port` of `service`: its cluster addresses, or the ready
    /// endpoints of a headless Service.
    pub(crate) fn addresses(&self, service: &ServiceView, port: i64) -> Vec<SocketAddr> {
        if service.headless() {
            return self.endpoint_addresses(service, port);
        }
        let Ok(port) = u16::try_from(port) else {
            return Vec::new();
        };
        let ips = service.cluster_ips.iter();
        ips.filter_map(|ip| ip.parse::<IpAddr>().ok())
            .map(|ip| SocketAddr::new(ip, port))
            .collect()
    }

    /// The ready endpoints for `port` of a Service in [`GwWorld::direct_backends`].
    pub(crate) fn endpoint_addresses(&self, service: &ServiceView, port: i64) -> Vec<SocketAddr> {
        let name = service.ports.iter().find(|p| p.port == port);
        let name = name.and_then(|p| p.name.as_deref()).unwrap_or_default();
        let ports = self.endpoints.get(&service.key);
        ports
            .and_then(|p| p.get(name))
            .map(|a| a.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Names of the GatewayClasses whose `controllerName` is ours.
    pub fn our_classes(&self) -> Vec<String> {
        self.classes
            .values()
            .filter(|c| c.controller_name == self.controller_name)
            .map(|c| c.name.clone())
            .collect()
    }

    /// Gateways of our classes.
    pub fn our_gateways(&self) -> Vec<NsName> {
        self.gateways
            .iter()
            .filter(|(_, g)| {
                self.classes
                    .get(&g.class)
                    .is_some_and(|c| c.controller_name == self.controller_name)
            })
            .map(|(k, _)| k.clone())
            .collect()
    }
}

/// The gateway objects of one Gateway's snapshot, before sealing. `Debug` shows digests only:
/// the builder holds certificate keys (GW-18).
#[derive(Clone)]
pub struct GatewaySnapshotInput {
    /// `GW_SETTINGS`.
    pub settings: GwSettingsIr,
    /// `GW_TOPOLOGY`.
    pub topology: GwTopologyIr,
    /// Digest of `settings`.
    pub settings_digest: Digest,
    /// Digest of `topology`.
    pub topology_digest: Digest,
    builder: SnapshotBuilder,
    digests: BTreeSet<Digest>,
}

impl std::fmt::Debug for GatewaySnapshotInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewaySnapshotInput")
            .field("settings", &self.settings_digest)
            .field("topology", &self.topology_digest)
            .field("objects", &self.builder.len())
            .finish()
    }
}

impl Drop for GatewaySnapshotInput {
    fn drop(&mut self) {
        self.builder.zero_secrets();
    }
}

impl PartialEq for GatewaySnapshotInput {
    fn eq(&self, other: &Self) -> bool {
        self.object_digests() == other.object_digests()
            && self.settings_digest == other.settings_digest
            && self.topology_digest == other.topology_digest
    }
}

impl GatewaySnapshotInput {
    /// Digests of every object.
    pub fn object_digests(&self) -> BTreeSet<Digest> {
        self.digests.clone()
    }

    /// The kind and canonical bytes of an object.
    pub fn object(&self, digest: &Digest) -> Option<(ObjectKind, &std::sync::Arc<[u8]>)> {
        self.builder.get(digest)
    }

    /// Seals the manifest.
    pub fn seal(
        &self,
        epoch: u64,
        sequence: u64,
        controller: &str,
    ) -> Result<SealedSnapshot, SnapshotError> {
        self.builder.clone().seal(
            self.settings_digest,
            self.topology_digest,
            epoch,
            sequence,
            controller,
        )
    }

    /// [`GatewaySnapshotInput::seal`] with a fixed creation time.
    pub fn seal_at(
        &self,
        epoch: u64,
        sequence: u64,
        controller: &str,
        at: chrono::DateTime<chrono::Utc>,
    ) -> Result<SealedSnapshot, SnapshotError> {
        self.builder.clone().seal_at(
            self.settings_digest,
            self.topology_digest,
            epoch,
            sequence,
            controller,
            at,
        )
    }
}

/// One Kubernetes Event to emit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventSpec {
    /// Warning (true) or Normal.
    pub warning: bool,
    /// Kind of the object the event is about.
    pub kind: String,
    /// The object.
    pub object: NsName,
    /// Reason.
    pub reason: String,
    /// Note.
    pub note: String,
}

/// A FastWAF policy kind the controller reports status on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PolicyKind {
    /// `FastWafBrokerPolicy`.
    Broker,
    /// `FastWafListenerPolicy`.
    Listener,
    /// `FastWafListenerOverride`.
    Override,
}

impl PolicyKind {
    /// Every kind.
    pub const ALL: [PolicyKind; 3] = [
        PolicyKind::Broker,
        PolicyKind::Listener,
        PolicyKind::Override,
    ];

    /// The kind name.
    pub fn kind_name(self) -> &'static str {
        match self {
            PolicyKind::Broker => "FastWafBrokerPolicy",
            PolicyKind::Listener => "FastWafListenerPolicy",
            PolicyKind::Override => "FastWafListenerOverride",
        }
    }

    /// The resource name.
    pub fn plural(self) -> &'static str {
        match self {
            PolicyKind::Broker => "fastwafbrokerpolicies",
            PolicyKind::Listener => "fastwaflistenerpolicies",
            PolicyKind::Override => "fastwaflisteneroverrides",
        }
    }
}

/// What one Gateway's plan decided about one target of a policy or override.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyNote {
    /// Kind of the policy.
    pub kind: PolicyKind,
    /// The policy.
    pub policy: NsName,
    /// The policy applies to this target.
    pub applied: bool,
    /// Reason (`Accepted` when applied).
    pub reason: &'static str,
    /// Message.
    pub message: String,
}

/// Pure, k8s-free: everything the controller decides for one Gateway.
#[derive(Clone, Debug)]
pub struct GatewayPlan {
    /// GatewayClass status, when this plan owns it.
    pub class_status: Option<GatewayClassStatusPatch>,
    /// Conditions, listeners[], addresses.
    pub gateway_status: GatewayStatusPatch,
    /// Status per route and parent.
    pub route_status: Vec<(RouteKey, Vec<RouteParentStatusPatch>)>,
    /// Deployment, Service, NetworkPolicy, PDB (rendered objects). `None` when the Gateway is
    /// refused or none of its listeners could ever be served: its data plane is then deleted,
    /// unless `hold` is set. Listeners that do not resolve keep the data plane.
    pub provision: Option<ProvisionSpec>,
    /// What the data plane serves; set whenever `provision` is, with no listener when none can
    /// be programmed, so the proxies unbind what is no longer allowed.
    pub snapshot: Option<GatewaySnapshotInput>,
    /// Why nothing about the data plane may change now. `provision` and `snapshot` are then
    /// `None` and the data plane stays as it is. The reasons are:
    ///
    /// - a referenced object was never read successfully, and this leader has published nothing
    ///   for the Gateway yet, so it does not know what the running proxies serve, or there are
    ///   no proxies and no other listener to serve;
    /// - the WAF part for the HTTP routes is missing or was compiled for other routes;
    /// - a `FastWafProxyConfig` the class or the Gateway names is missing or not valid.
    pub hold: Option<String>,
    /// Events to emit.
    pub events: Vec<EventSpec>,
    /// What this plan decided about the policies and overrides that target the Gateway or its
    /// routes; [`plan_policy_statuses`] turns them into status.
    pub policy_notes: Vec<PolicyNote>,
    /// Conditions of every `BackendTLSPolicy` the routes use, for this Gateway as ancestor.
    pub backend_tls: Vec<(NsName, Vec<Condition>)>,
    /// The same for every `FastWafRoutePolicy` that targets one of the routes.
    pub route_policies: Vec<(NsName, Vec<Condition>)>,
}

fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let v = v.trim().trim_start_matches('v');
    let core = v.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    Some((
        parts.next()??,
        parts.next()??,
        parts.next().flatten().unwrap_or(0),
    ))
}

/// The status of one of our GatewayClasses.
pub fn plan_class(world: &GwWorld, name: &str) -> Option<GatewayClassStatusPatch> {
    let class = world.classes.get(name)?;
    if class.controller_name != world.controller_name {
        return None;
    }
    let g = class.generation;
    let version = match world.bundle_version.as_deref() {
        None => Condition::new(
            types::SUPPORTED_VERSION,
            true,
            reasons::SUPPORTED_VERSION,
            "Gateway API bundle version not readable; assuming a supported bundle",
            g,
        ),
        Some(v) => match parse_version(v) {
            Some(p) if p >= MIN_BUNDLE_VERSION => Condition::new(
                types::SUPPORTED_VERSION,
                true,
                reasons::SUPPORTED_VERSION,
                format!("Gateway API bundle {v} is supported"),
                g,
            ),
            _ => Condition::new(
                types::SUPPORTED_VERSION,
                false,
                reasons::UNSUPPORTED_VERSION,
                format!(
                    "Gateway API bundle {v} is older than v{}.{}.{}",
                    MIN_BUNDLE_VERSION.0, MIN_BUNDLE_VERSION.1, MIN_BUNDLE_VERSION.2
                ),
                g,
            ),
        },
    };
    let accepted = if let Err(why) = class_template(world, class) {
        Condition::new(types::ACCEPTED, false, reasons::INVALID_PARAMETERS, why, g)
    } else if !version.status {
        Condition::new(
            types::ACCEPTED,
            false,
            reasons::UNSUPPORTED_VERSION,
            version.message.clone(),
            g,
        )
    } else {
        Condition::new(
            types::ACCEPTED,
            true,
            reasons::ACCEPTED,
            "accepted by the FastWAF gateway controller",
            g,
        )
    };
    Some(GatewayClassStatusPatch {
        name: name.to_owned(),
        conditions: vec![accepted, version],
        supported_features: SUPPORTED_FEATURES.iter().map(|s| (*s).to_owned()).collect(),
    })
}

/// The listener id of a `(port, protocol)` pair.
pub fn listener_id(port: u16, protocol: Option<L4Protocol>) -> ListenerId {
    let p: u32 = match protocol {
        Some(L4Protocol::Tcp) => 1,
        Some(L4Protocol::Tls) => 2,
        Some(L4Protocol::Udp) => 3,
        Some(L4Protocol::Http) => 4,
        Some(L4Protocol::Https) => 5,
        None => 0,
    };
    ListenerId((p << 16) | u32::from(port))
}

/// Hostname slots of listener ids: 13 bits above the protocol, 0 for no hostname.
const HOSTNAME_SLOTS: u32 = (1 << 13) - 1;

/// The id slot of a listener hostname before collision probing (1..=8191).
pub fn hostname_slot(hostname: &str) -> u32 {
    let h = hostname.trim_end_matches('.').to_ascii_lowercase();
    let mut hash: u32 = 0x811c_9dc5;
    for b in h.bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    1 + hash % HOSTNAME_SLOTS
}

/// The id of an HTTP, HTTPS or TLS listener with a hostname slot.
pub fn hostname_listener_id(port: u16, protocol: L4Protocol, slot: u32) -> ListenerId {
    ListenerId((slot << 19) | listener_id(port, Some(protocol)).0)
}

/// Whether listeners of `protocol` share a port by hostname.
fn has_hostname(protocol: L4Protocol) -> bool {
    protocol.is_tls() || protocol.is_http()
}

/// Start of the route id clock (2020-01-01T00:00:00Z).
const ROUTE_ID_EPOCH: i64 = 1_577_836_800;

/// The age-ordered id of the next route, given the id of the previous (older) one.
fn route_id(created: chrono::DateTime<chrono::Utc>, previous: Option<u32>) -> u32 {
    let secs = (created.timestamp() - ROUTE_ID_EPOCH).clamp(0, i64::from(u32::MAX));
    let base = u32::try_from(secs).unwrap_or(u32::MAX);
    match previous {
        Some(p) => base.max(p.saturating_add(1)),
        None => base,
    }
}

/// Gateway API hostname intersection; `None` when they do not intersect.
pub fn intersect_hostname(listener: Option<&str>, route: &str) -> Option<String> {
    let Some(listener) = listener else {
        return Some(route.to_owned());
    };
    if listener == route {
        return Some(route.to_owned());
    }
    if let Some(suffix) = listener.strip_prefix('*') {
        if route.ends_with(suffix) && route.len() > suffix.len() {
            return Some(route.to_owned());
        }
        if let Some(rs) = route.strip_prefix('*')
            && listener.ends_with(rs)
        {
            return Some(listener.to_owned());
        }
        return None;
    }
    if let Some(rs) = route.strip_prefix('*')
        && listener.ends_with(rs)
        && listener.len() > rs.len()
    {
        return Some(listener.to_owned());
    }
    None
}

#[derive(Clone, Debug)]
struct ListenerEval<'a> {
    spec: &'a ListenerSpec,
    id: ListenerId,
    protocol: Option<L4Protocol>,
    accepted: Condition,
    kinds: Vec<RouteKindIr>,
    resolved: Condition,
    conflict: Option<&'static str>,
    tls_mode: Option<TlsMode>,
    certs: Vec<Arc<ListenerCert>>,
    client_ca: Option<Arc<ClientCaIr>>,
    /// The data plane can serve the listener's port and protocol once its references resolve.
    servable: bool,
    /// References that were never read, and why.
    unread: Vec<String>,
    /// The listener has unread references and those that were read are not enough to serve it,
    /// while the rest of the Gateway is served.
    left_out: bool,
    /// The listener is not served, and a wider one on its port would take its hostname.
    refusing: bool,
    in_topology: bool,
    shadowed_by: Option<String>,
}

impl ListenerEval<'_> {
    /// Nothing is known to be wrong with the listener.
    fn programmable(&self) -> bool {
        self.accepted.status
            && self.conflict.is_none()
            && (self.resolved.status || (self.waiting() && !self.left_out))
    }

    /// Only references that were never read keep the listener from resolving.
    fn waiting(&self) -> bool {
        !self.unread.is_empty() && self.resolved.reason == reasons::PENDING
    }

    fn transport(&self) -> &'static str {
        match self.protocol {
            Some(L4Protocol::Udp) => "UDP",
            _ => "TCP",
        }
    }

    /// The protocol of the listener in the snapshot. A refusing HTTPS listener is written as a
    /// TLS listener without a route: it needs no certificate to close its connections.
    fn served_protocol(&self) -> L4Protocol {
        match self.protocol {
            Some(L4Protocol::Https) if self.refusing => L4Protocol::Tls,
            p => p.unwrap_or(L4Protocol::Tcp),
        }
    }

    fn is_http(&self) -> bool {
        self.protocol.is_some_and(L4Protocol::is_http)
    }
}

/// Why a listener's client certificate validation cannot be set up. The listener is then not
/// programmed: it never accepts clients without the check its Gateway asks for.
#[derive(Clone)]
struct FrontendProblem {
    /// Reason of `ResolvedRefs=False`.
    unresolved: Option<&'static str>,
    /// Reason of `Accepted=False`.
    not_accepted: Option<&'static str>,
    message: String,
}

/// A `spec.tls.frontend` validation, evaluated once for all listeners it applies to.
#[derive(Clone, Default)]
struct FrontendEval {
    /// Set when every reference resolves.
    ca: Option<Arc<ClientCaIr>>,
    problem: Option<FrontendProblem>,
    /// References that were never read, and why.
    unread: Vec<String>,
    /// References whose data may be older than the object, and why.
    outdated: Vec<String>,
}

/// Client CA certificates (DER) one Gateway's validations may hold together.
pub const MAX_GATEWAY_CA_BYTES: usize = 1024 * 1024;

/// Evaluates a `spec.tls.frontend` validation. Every reference must resolve; while some are
/// unread, the client CA holds the certificates of the others. `room` is what is left of
/// [`MAX_GATEWAY_CA_BYTES`].
fn frontend_ca(
    world: &GwWorld,
    ns: &str,
    v: &FrontendValidation,
    room: &mut usize,
) -> FrontendEval {
    let mut out = FrontendEval::default();
    if v.mode != "AllowValidOnly" {
        out.problem = Some(FrontendProblem {
            unresolved: None,
            not_accepted: Some(reasons::UNSUPPORTED_VALUE),
            message: format!(
                "client certificate validation mode {} is not supported; supported: AllowValidOnly",
                v.mode
            ),
        });
        return out;
    }
    let mut certs: Vec<CertificateDer<'_>> = Vec::new();
    let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
    let mut valid = 0_usize;
    let mut problems: Vec<(&'static str, String)> = Vec::new();
    for r in &v.ca_refs {
        let shown = format!("{}/{}", r.namespace, r.name);
        let key = NsName::new(r.namespace.clone(), r.name.clone());
        let bad = reasons::INVALID_CA_CERTIFICATE_REF;
        if !(r.group.is_empty() && r.kind == "ConfigMap") {
            problems.push((
                reasons::INVALID_CA_CERTIFICATE_KIND,
                format!(
                    "{shown}: only core ConfigMaps are supported as client CA, not {}/{}",
                    r.group, r.kind
                ),
            ));
        } else if r.namespace != ns {
            problems.push((
                reasons::REF_NOT_PERMITTED,
                format!("{shown}: client CAs are read only from the Gateway's namespace"),
            ));
        } else if !world.gateway_namespaces.iter().any(|n| n == ns) {
            problems.push((
                bad,
                format!("{shown}: namespace {ns} is not in gateway.namespaces, so the controller cannot read its ConfigMaps"),
            ));
        } else if !is_object_name(&r.name) {
            problems.push((bad, format!("{shown}: not a valid object name")));
        } else if let Some(why) = world.unread_ca_config_maps.get(&key) {
            out.unread.push(format!("{shown}: ConfigMap {why}"));
        } else {
            match world.ca_config_maps.get(&key) {
                None => problems.push((bad, format!("{shown}: ConfigMap not found"))),
                Some(l) => {
                    if let Some(why) = &l.outdated {
                        out.outdated.push(format!("{shown}: {why}"));
                    }
                    match &l.data {
                        Ok(list) => {
                            valid += 1;
                            for c in list.iter() {
                                if seen.insert(c.as_ref()) {
                                    certs.push(CertificateDer::from_slice(c.as_ref()));
                                }
                            }
                        }
                        Err(e) => problems.push((bad, format!("{shown}: {e}"))),
                    }
                }
            }
        }
    }
    if v.ca_refs.is_empty() {
        problems.push((
            reasons::INVALID_CA_CERTIFICATE_REF,
            "client certificate validation needs a caCertificateRef".into(),
        ));
    }
    let size: usize = certs.iter().map(|c| c.len()).sum();
    if problems.is_empty() && size > *room {
        problems.push((
            reasons::INVALID_CA_CERTIFICATE_REF,
            format!(
                "the client CA certificates of the Gateway's validations are larger than {MAX_GATEWAY_CA_BYTES} bytes together"
            ),
        ));
    }
    match (problems.first(), v.ca_refs.first()) {
        (None, Some(first)) => {
            if !certs.is_empty() {
                *room -= size;
                out.ca = Some(Arc::new(ClientCaIr {
                    source: NsNameIr {
                        namespace: first.namespace.clone(),
                        name: first.name.clone(),
                    },
                    bundle_pem: crate::certs::bundle_pem(&certs),
                }));
            }
        }
        (problem, _) => {
            out.problem = Some(FrontendProblem {
                unresolved: Some(problem.map_or(reasons::INVALID_CA_CERTIFICATE_REF, |(r, _)| *r)),
                not_accepted: (valid == 0 && out.unread.is_empty())
                    .then_some(reasons::NO_VALID_CA_CERTIFICATE),
                message: problems
                    .iter()
                    .map(|(_, m)| m.as_str())
                    .collect::<Vec<_>>()
                    .join("; "),
            });
        }
    }
    out
}

/// Evaluates the listeners of `gw`. The references of a refused Gateway are not looked at.
fn eval_listeners<'a>(
    world: &GwWorld,
    gw: &'a GatewayView,
    refused: bool,
    events: &mut Vec<EventSpec>,
) -> Vec<ListenerEval<'a>> {
    let g = gw.meta.generation;
    let ns = &gw.meta.key.namespace;
    let over = if refused {
        BTreeSet::new()
    } else {
        gateway_refs(world, gw).over
    };
    let mut validations: Vec<(&FrontendValidation, FrontendEval)> = Vec::new();
    let mut ca_room = MAX_GATEWAY_CA_BYTES;
    let mut out: Vec<ListenerEval<'a>> = Vec::with_capacity(gw.listeners.len());
    for (index, l) in gw.listeners.iter().enumerate() {
        let protocol = match l.protocol.as_str() {
            "TCP" => Some(L4Protocol::Tcp),
            "TLS" => Some(L4Protocol::Tls),
            "UDP" => Some(L4Protocol::Udp),
            "HTTP" => Some(L4Protocol::Http),
            "HTTPS" => Some(L4Protocol::Https),
            _ => None,
        };
        let port_ok = u16::try_from(l.port).ok().filter(|p| *p > 0);
        let id = listener_id(port_ok.unwrap_or(0), protocol);
        let mut accepted = Condition::new(
            types::ACCEPTED,
            true,
            reasons::ACCEPTED,
            "listener accepted",
            g,
        );
        let mut tls_mode = None;
        if protocol.is_none() {
            accepted = Condition::new(
                types::ACCEPTED,
                false,
                reasons::UNSUPPORTED_PROTOCOL,
                format!(
                    "protocol {} is not supported; supported: HTTP, HTTPS, TLS, TCP, UDP",
                    l.protocol
                ),
                g,
            );
        } else if port_ok.is_none_or(|p| RESERVED_PORTS.contains(&p)) {
            accepted = Condition::new(
                types::ACCEPTED,
                false,
                reasons::PORT_UNAVAILABLE,
                format!(
                    "port {} is used by the data plane itself (9090, 9091 and 9444 are reserved)",
                    l.port
                ),
                g,
            );
        } else if protocol.is_some_and(L4Protocol::is_tls) {
            match l
                .tls
                .as_ref()
                .map(|t| t.mode.as_str())
                .unwrap_or("Terminate")
            {
                "Terminate" => tls_mode = Some(TlsMode::Terminate),
                "Passthrough" if protocol == Some(L4Protocol::Tls) => {
                    tls_mode = Some(TlsMode::Passthrough);
                }
                other => {
                    accepted = Condition::new(
                        types::ACCEPTED,
                        false,
                        reasons::UNSUPPORTED_VALUE,
                        format!(
                            "TLS mode {other} is not supported on {} listeners",
                            l.protocol
                        ),
                        g,
                    );
                }
            }
        }
        let supported: Vec<RouteKindIr> = [
            RouteKindIr::Http,
            RouteKindIr::Grpc,
            RouteKindIr::Tls,
            RouteKindIr::Tcp,
            RouteKindIr::Udp,
        ]
        .into_iter()
        .filter(|k| protocol.is_some_and(|p| k.attaches_to(p)))
        .collect();
        let mut kinds = Vec::new();
        let mut resolved = Condition::new(
            types::RESOLVED_REFS,
            true,
            reasons::RESOLVED_REFS,
            "all references resolved",
            g,
        );
        match &l.kinds {
            None => kinds = supported,
            Some(listed) => {
                let mut invalid = Vec::new();
                for gk in listed {
                    let kind = (gk.group == GATEWAY_GROUP)
                        .then(|| route_kind_of(&gk.kind))
                        .flatten()
                        .filter(|k| supported.contains(k));
                    match kind {
                        Some(k) if !kinds.contains(&k) => kinds.push(k),
                        Some(_) => {}
                        None => invalid.push(format!("{}/{}", gk.group, gk.kind)),
                    }
                }
                if !invalid.is_empty() {
                    resolved = Condition::new(
                        types::RESOLVED_REFS,
                        false,
                        reasons::INVALID_ROUTE_KINDS,
                        format!(
                            "route kinds not supported on this listener: {}",
                            invalid.join(", ")
                        ),
                        g,
                    );
                }
            }
        }
        let servable = accepted.status;
        let terminates = servable && tls_mode == Some(TlsMode::Terminate);
        let mut certs = Vec::new();
        let mut client_ca = None;
        let mut unread = Vec::new();
        let mut left_out = false;
        let mut outdated = Vec::new();
        if terminates && refused {
            if resolved.status {
                resolved = Condition::new(
                    types::RESOLVED_REFS,
                    false,
                    reasons::PENDING,
                    "the Gateway is not accepted, so its references are not read",
                    g,
                );
            }
        } else if terminates && over.contains(&index) {
            let message = format!(
                "the listeners of the Gateway reference more than {MAX_GATEWAY_REFS} distinct certificate Secrets and client CA ConfigMaps; the references of this listener are not read"
            );
            if resolved.status {
                resolved = Condition::new(
                    types::RESOLVED_REFS,
                    false,
                    reasons::INVALID_CERTIFICATE_REF,
                    message.clone(),
                    g,
                );
            }
            events.push(EventSpec {
                warning: true,
                kind: "Gateway".into(),
                object: gw.meta.key.clone(),
                reason: reasons::LIMIT_EXCEEDED.into(),
                note: format!("listener {}: {message}", l.name),
            });
        } else if terminates {
            let refs = l
                .tls
                .as_ref()
                .map(|t| t.certificate_refs.as_slice())
                .unwrap_or(&[]);
            let mut problems: Vec<(&'static str, String)> = Vec::new();
            if refs.is_empty() {
                problems.push((
                    reasons::INVALID_CERTIFICATE_REF,
                    "a Terminate listener needs a certificateRef".into(),
                ));
            }
            let mut seen = BTreeSet::new();
            for r in refs {
                if !seen.insert((&r.group, &r.kind, &r.namespace, &r.name)) {
                    continue;
                }
                let shown = format!("{}/{}", r.namespace, r.name);
                let key = NsName::new(r.namespace.clone(), r.name.clone());
                let bad = reasons::INVALID_CERTIFICATE_REF;
                if !(r.group.is_empty() && r.kind == "Secret") {
                    problems.push((
                        bad,
                        format!(
                            "{shown}: only core Secrets are supported, not {}/{}",
                            r.group, r.kind
                        ),
                    ));
                } else if &r.namespace != ns {
                    problems.push((
                        reasons::REF_NOT_PERMITTED,
                        format!("{shown}: certificates are read only from the Gateway's namespace"),
                    ));
                } else if !world.gateway_namespaces.iter().any(|n| n == ns) {
                    problems.push((
                        bad,
                        format!("{shown}: namespace {ns} is not in gateway.namespaces, so the controller cannot read its Secrets"),
                    ));
                } else if !is_object_name(&r.name) {
                    problems.push((bad, format!("{shown}: not a valid object name")));
                } else if let Some(why) = world.unread_secrets.get(&key) {
                    unread.push(format!("{shown}: Secret {why}"));
                } else {
                    match world.secrets.get(&key) {
                        None => problems.push((bad, format!("{shown}: Secret not found"))),
                        Some(s) => {
                            if let Some(why) = &s.outdated {
                                outdated.push(format!("{shown}: {why}"));
                            }
                            match &s.data {
                                Ok(c) => certs.push(Arc::clone(c)),
                                Err(e) => problems.push((bad, format!("{shown}: {e}"))),
                            }
                        }
                    }
                }
            }
            if let Some((reason, _)) = problems.first() {
                let message = problems
                    .iter()
                    .map(|(_, m)| m.as_str())
                    .collect::<Vec<_>>()
                    .join("; ");
                if resolved.status || *reason == reasons::REF_NOT_PERMITTED {
                    resolved =
                        Condition::new(types::RESOLVED_REFS, false, reason, message.clone(), g);
                }
                events.push(EventSpec {
                    warning: true,
                    kind: "Gateway".into(),
                    object: gw.meta.key.clone(),
                    reason: (*reason).to_owned(),
                    note: format!("listener {}: {message}", l.name),
                });
                certs.clear();
            }
            if let Some(v) = gw.frontend.for_port(l.port) {
                let known = validations
                    .iter()
                    .position(|(o, _)| std::ptr::eq(*o, v))
                    .unwrap_or_else(|| {
                        validations.push((v, frontend_ca(world, ns, v, &mut ca_room)));
                        validations.len() - 1
                    });
                let eval = &validations[known].1;
                client_ca = eval.ca.clone();
                unread.extend(eval.unread.iter().cloned());
                outdated.extend(eval.outdated.iter().cloned());
                if let Some(e) = &eval.problem {
                    if resolved.status
                        && let Some(reason) = e.unresolved
                    {
                        resolved = Condition::new(
                            types::RESOLVED_REFS,
                            false,
                            reason,
                            e.message.clone(),
                            g,
                        );
                    }
                    if let Some(reason) = e.not_accepted {
                        accepted =
                            Condition::new(types::ACCEPTED, false, reason, e.message.clone(), g);
                    }
                    events.push(EventSpec {
                        warning: true,
                        kind: "Gateway".into(),
                        object: gw.meta.key.clone(),
                        reason: e
                            .unresolved
                            .or(e.not_accepted)
                            .unwrap_or(reasons::INVALID)
                            .to_owned(),
                        note: format!("listener {}: {}", l.name, e.message),
                    });
                    certs.clear();
                }
            }
            if !unread.is_empty() && resolved.status {
                resolved = Condition::new(
                    types::RESOLVED_REFS,
                    false,
                    reasons::PENDING,
                    unread.join("; "),
                    g,
                );
                let absent = world.dataplanes.get(&gw.meta.key).is_some_and(|o| o.absent);
                if absent || world.published.contains(&gw.meta.key) {
                    let asks = gw.frontend.for_port(l.port).is_some();
                    left_out = certs.is_empty() || (asks && client_ca.is_none());
                    resolved.message.push_str(if left_out {
                        "; the listener is not served until it can be read"
                    } else {
                        "; the listener is served with its other references"
                    });
                }
            }
            if !outdated.is_empty() {
                let message = outdated.join("; ");
                if resolved.status {
                    resolved.message = format!("all references resolved, but {message}");
                }
                events.push(EventSpec {
                    warning: true,
                    kind: "Gateway".into(),
                    object: gw.meta.key.clone(),
                    reason: reasons::REFERENCE_OUTDATED.into(),
                    note: format!("listener {}: {message}", l.name),
                });
            }
        }
        out.push(ListenerEval {
            spec: l,
            id,
            protocol,
            accepted,
            kinds,
            resolved,
            conflict: None,
            tls_mode,
            certs,
            client_ca,
            servable,
            unread,
            left_out,
            refusing: false,
            in_topology: false,
            shadowed_by: None,
        });
    }
    let mut groups: BTreeMap<(&'static str, i64), Vec<usize>> = BTreeMap::new();
    for (i, e) in out.iter().enumerate() {
        if e.accepted.status {
            groups
                .entry((e.transport(), e.spec.port))
                .or_default()
                .push(i);
        }
    }
    for members in groups.values() {
        let protocols: Vec<L4Protocol> = members.iter().filter_map(|i| out[*i].protocol).collect();
        let by_name = protocols.iter().all(|p| p.is_tls())
            || protocols.iter().all(|p| *p == L4Protocol::Http);
        if !by_name && protocols.windows(2).any(|w| w[0] != w[1]) {
            for i in members {
                out[*i].conflict = Some(reasons::PROTOCOL_CONFLICT);
            }
            continue;
        }
        for i in members {
            let host = &out[*i].spec.hostname;
            if members
                .iter()
                .any(|j| j != i && &out[*j].spec.hostname == host)
            {
                out[*i].conflict = Some(reasons::HOSTNAME_CONFLICT);
            }
        }
        if by_name {
            let mut named: Vec<(String, usize)> = members
                .iter()
                .filter_map(|i| {
                    out[*i]
                        .spec
                        .hostname
                        .as_deref()
                        .map(|h| (h.trim_end_matches('.').to_ascii_lowercase(), *i))
                })
                .collect();
            named.sort();
            let mut used = BTreeSet::new();
            for (h, i) in named {
                let mut slot = hostname_slot(&h);
                while !used.insert(slot) {
                    slot = slot % HOSTNAME_SLOTS + 1;
                }
                out[i].id = hostname_listener_id(
                    u16::try_from(out[i].spec.port).unwrap_or(0),
                    out[i].served_protocol(),
                    slot,
                );
            }
        }
        let mut first: Option<usize> = None;
        for i in members {
            if !out[*i].programmable() {
                continue;
            }
            if by_name {
                out[*i].in_topology = true;
                continue;
            }
            match first {
                None => {
                    first = Some(*i);
                    out[*i].in_topology = true;
                }
                Some(f) => out[*i].shadowed_by = Some(out[f].spec.name.clone()),
            }
        }
    }
    keep_names(&mut out);
    out
}

/// Marks the HTTP, HTTPS and TLS listeners that are not served but whose hostname a served
/// listener on the same port also covers, so that the wider listener does not take over their
/// names.
fn keep_names(listeners: &mut [ListenerEval<'_>]) {
    let host = |l: &ListenerEval<'_>| {
        let h = l.spec.hostname.as_deref();
        h.map(|h| h.trim_end_matches('.').to_ascii_lowercase())
    };
    for i in 0..listeners.len() {
        let l = &listeners[i];
        let shares = |o: &ListenerEval<'_>| o.protocol.is_some_and(has_hostname);
        let Some(name) = host(l).filter(|_| l.servable && !l.in_topology && shares(l)) else {
            continue;
        };
        let port = u16::try_from(l.spec.port).unwrap_or(0);
        let same_port: Vec<&ListenerEval<'_>> = listeners
            .iter()
            .filter(|o| o.spec.port == l.spec.port && shares(o))
            .filter(|o| o.in_topology || o.refusing)
            .collect();
        let covered = same_port.iter().any(|o| {
            o.in_topology && intersect_hostname(host(o).as_deref(), &name).as_ref() == Some(&name)
        });
        if !covered || same_port.iter().any(|o| host(o).as_ref() == Some(&name)) {
            continue;
        }
        let protocol = if l.is_http() && l.tls_mode.is_none() {
            L4Protocol::Http
        } else {
            L4Protocol::Tls
        };
        let mut slot = hostname_slot(&name);
        while same_port
            .iter()
            .any(|o| o.id == hostname_listener_id(port, protocol, slot))
        {
            slot = slot % HOSTNAME_SLOTS + 1;
        }
        listeners[i].id = hostname_listener_id(port, protocol, slot);
        listeners[i].refusing = true;
    }
}

/// Whether `allowedRoutes.namespaces` of a listener admits routes of `route_ns`.
pub(crate) fn namespace_allowed(
    world: &GwWorld,
    gw: &GatewayView,
    l: &ListenerSpec,
    route_ns: &str,
) -> bool {
    match &l.from {
        FromNamespaces::Same => route_ns == gw.meta.key.namespace,
        FromNamespaces::All => true,
        FromNamespaces::Selector(s) => world
            .namespaces
            .get(route_ns)
            .is_some_and(|labels| s.matches(labels)),
        FromNamespaces::Unknown(_) => false,
    }
}

/// A backend reference with its weight: the Service when it resolves, `None` when it does
/// not (it then rejects its share of the connections, contract amendment A3).
#[derive(Clone, Debug)]
struct ResolvedBackend<'a> {
    service: Option<&'a ServiceView>,
    namespace: String,
    name: String,
    port: i64,
    weight: u32,
    /// Its `BackendTLSPolicy`; `Some(None)` when that cannot be used.
    tls: Option<Option<Arc<BackendTls>>>,
}

/// The Service a `backendRef` of a route of `kind` in namespace `ns` names, or why the reference
/// cannot be used.
pub(crate) fn resolve_backend<'a>(
    world: &'a GwWorld,
    kind: RouteKindIr,
    ns: &str,
    b: &BackendRef,
) -> Result<&'a ServiceView, Problem> {
    let shown = format!("{}/{}", b.namespace, b.name);
    if !(b.group.is_empty() && b.kind == "Service") {
        return Err((
            reasons::INVALID_KIND,
            format!(
                "{shown}: backend kind {}/{} is not supported",
                b.group, b.kind
            ),
        ));
    }
    if b.namespace != ns
        && !world.grants.iter().any(|gr| {
            gr.namespace == b.namespace
                && gr.permits(
                    (GATEWAY_GROUP, route_kind_name(kind), ns),
                    "",
                    "Service",
                    &b.name,
                )
        })
    {
        return Err((
            reasons::REF_NOT_PERMITTED,
            format!("{shown}: no ReferenceGrant allows this reference"),
        ));
    }
    let not_found = |what: String| Err((reasons::BACKEND_NOT_FOUND, format!("{shown}: {what}")));
    let Some(svc) = world
        .services
        .get(&NsName::new(b.namespace.clone(), b.name.clone()))
    else {
        return not_found("Service not found".into());
    };
    let Some(port) = b.port else {
        return not_found("port is required".into());
    };
    if !svc.ports.iter().any(|p| p.port == port) {
        return not_found(format!("the Service has no port {port}"));
    }
    if svc.cluster_ips.is_empty() {
        return Err((
            reasons::UNSUPPORTED_VALUE,
            format!(
                "{shown}: the Service has no cluster address (type {})",
                svc.type_
            ),
        ));
    }
    if !world.dataplane.tenancy.allow_unmanaged_endpoints {
        let why = if svc.selector.is_empty() {
            Some("the Service has no selector")
        } else {
            world.refused_backends.get(&svc.key).map(String::as_str)
        };
        if let Some(why) = why {
            return Err((
                reasons::UNSUPPORTED_VALUE,
                format!("{shown}: {why}; backends must be the pods the Service selects"),
            ));
        }
    }
    Ok(svc)
}

fn resolve_backends<'a>(
    world: &'a GwWorld,
    route: &RouteView,
    mut tls: Option<&mut BackendTlsPlans<'a>>,
) -> (Condition, Vec<ResolvedBackend<'a>>) {
    let g = route.meta.generation;
    let mut problems: Vec<Problem> = Vec::new();
    let out = route
        .backends
        .iter()
        .map(|b| {
            let port = b.port.unwrap_or(0);
            let service = resolve_backend(world, route.kind, &route.meta.key.namespace, b)
                .map_err(|p| problems.push(p))
                .ok();
            let tls = match (service, tls.as_mut()) {
                (Some(svc), Some(plans)) => {
                    let mut ports = svc.ports.iter();
                    let named = ports.find(|p| p.port == port && p.protocol == "TCP");
                    plans.get(world, &svc.key, named.and_then(|p| p.name.as_deref()))
                }
                _ => None,
            };
            ResolvedBackend {
                service,
                namespace: b.namespace.clone(),
                name: b.name.clone(),
                port,
                weight: b.weight,
                tls: tls.map(|t| {
                    t.map_err(|(reason, why)| {
                        problems.push((reason, format!("{}/{}: {why}", b.namespace, b.name)));
                    })
                    .ok()
                }),
            }
        })
        .collect();
    let cond = match problems.first() {
        None => Condition::new(
            types::RESOLVED_REFS,
            true,
            reasons::RESOLVED_REFS,
            "all backend references resolved",
            g,
        ),
        Some((reason, _)) => Condition::new(
            types::RESOLVED_REFS,
            false,
            reason,
            problems
                .iter()
                .map(|(_, m)| m.as_str())
                .collect::<Vec<_>>()
                .join("; "),
            g,
        ),
    };
    (cond, out)
}

/// The spelling the snapshot has for a value of the policy.
fn wire(v: &mut Value) {
    let text = match v.as_str() {
        Some("Allow") => "ALLOW",
        Some("Deny") => "DENY",
        Some("Publish") => "PUBLISH",
        Some("Subscribe") => "SUBSCRIBE",
        Some("Deliver") => "DELIVER",
        Some("Will") => "WILL",
        Some("ClientID") => "CLIENT_ID",
        Some("ClientIP") => "SOURCE_IP",
        _ => return,
    };
    *v = text.into();
}

fn mqtt_policy(value: &Value, default_allow: bool) -> Result<MqttPolicyIr, String> {
    let mut base = json!({
        "default": if default_allow { "ALLOW" } else { "DENY" },
        "clients": {"allowIds": [], "denyIds": [], "allowUsernames": [], "denyUsernames": []},
        "rules": [],
        "maxQos": 2,
        "allowRetain": true,
        "rateLimits": [],
        "audit": {"allows": false, "samplePermille": 0},
    });
    if let Some(user) = value.as_object() {
        for (k, v) in user {
            match (base.get_mut(k), v) {
                (Some(Value::Object(b)), Value::Object(u)) => {
                    for (k2, v2) in u {
                        b.insert(k2.clone(), v2.clone());
                    }
                }
                _ => {
                    base[k] = v.clone();
                }
            }
        }
    } else if !value.is_null() {
        return Err("spec.mqtt must be an object".into());
    }
    wire(&mut base["default"]);
    for rule in base
        .get_mut("rules")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        if let Some(action) = rule.get_mut("action") {
            wire(action);
        }
        rule.get_mut("operations")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
            .for_each(wire);
    }
    if let Some(limits) = base.get_mut("rateLimits").and_then(Value::as_array_mut) {
        for l in limits {
            let unset = l
                .get("burst")
                .is_none_or(|b| b.is_null() || b.as_u64() == Some(0));
            if unset && let Some(requests) = l.get("requests").cloned() {
                l["burst"] = requests;
            }
            let Some(l) = l.as_object_mut() else { continue };
            if let Some(key) = l.get_mut("key") {
                wire(key);
            }
            let name = l.get("name").and_then(Value::as_str).unwrap_or_default();
            let period = l.get("period").and_then(Value::as_str);
            let ms = period.and_then(parse_duration_ms).ok_or_else(|| {
                format!("spec.mqtt.rateLimits {name:?}: period must be a duration, such as 1s")
            })?;
            l.remove("period");
            l.insert("periodMs".into(), ms.into());
        }
    }
    let p: MqttPolicyIr = serde_json::from_value(base).map_err(|e| e.to_string())?;
    if p.max_qos > 2 {
        return Err("maxQos must be 0, 1 or 2".into());
    }
    if let Err(diags) = fastwaf_gw_model::policy::compile_mqtt_policy(&p) {
        return Err(diags
            .iter()
            .map(|d| match &d.pointer {
                Some(at) => format!("spec.mqtt{at}: {}", d.message),
                None => d.message.clone(),
            })
            .collect::<Vec<_>>()
            .join("; "));
    }
    Ok(p)
}

/// The policy an invalid `FastWafBrokerPolicy` is replaced with: every topic operation is
/// denied until the policy is fixed (fail closed).
fn deny_all_policy() -> MqttPolicyIr {
    MqttPolicyIr {
        default: PolicyAction::Deny,
        ..default_mqtt_policy()
    }
}

/// A condition reason and message.
pub type Problem = (&'static str, String);

/// Whether an override is in force at `now`: its mode and end, or the reason it is not.
pub fn override_window(
    o: &ListenerOverrideView,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(ListenerMode, i64), Problem> {
    let mode = match o.mode.as_str() {
        "Observe" => ListenerMode::Observe,
        "Passthrough" => ListenerMode::Passthrough,
        other => {
            return Err((
                reasons::INVALID,
                format!("mode {other:?} is not Observe or Passthrough"),
            ));
        }
    };
    if o.reason.trim().is_empty() {
        return Err((reasons::INVALID, "reason is required".into()));
    }
    let Some(until) = o.expires_at else {
        return Err((
            reasons::INVALID,
            "expiresAt is missing or not an RFC 3339 time".into(),
        ));
    };
    let latest = o.meta.created + chrono::Duration::seconds(MAX_OVERRIDE_SECONDS);
    if until > latest {
        return Err((
            reasons::INVALID,
            format!(
                "expiresAt {} is more than 7 days after the override was created ({}); create a new override to extend it",
                rfc3339(until),
                rfc3339(o.meta.created)
            ),
        ));
    }
    if until <= now {
        return Err((reasons::EXPIRED, format!("expired at {}", rfc3339(until))));
    }
    Ok((mode, until.timestamp()))
}

fn rfc3339(t: chrono::DateTime<chrono::Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn mode_name(mode: ListenerMode) -> &'static str {
    match mode {
        ListenerMode::Enforce => "Enforce",
        ListenerMode::Observe => "Observe",
        ListenerMode::Passthrough => "Passthrough",
    }
}

fn note(
    kind: PolicyKind,
    policy: &NsName,
    applied: bool,
    reason: &'static str,
    message: impl Into<String>,
) -> PolicyNote {
    PolicyNote {
        kind,
        policy: policy.clone(),
        applied,
        reason,
        message: message.into(),
    }
}

/// An override in force on one listener.
struct ActiveOverride {
    mode: ListenerMode,
    until: i64,
    by: NsName,
}

fn plan_overrides(
    world: &GwWorld,
    gw: &GatewayView,
    listeners: &[ListenerEval<'_>],
    gateway_ok: bool,
    now: chrono::DateTime<chrono::Utc>,
    notes: &mut Vec<PolicyNote>,
    events: &mut Vec<EventSpec>,
) -> BTreeMap<usize, ActiveOverride> {
    let key = &gw.meta.key;
    let mut ours: Vec<&ListenerOverrideView> = world
        .overrides
        .iter()
        .filter(|o| {
            o.target
                .as_ref()
                .is_some_and(|t| t.is_gateway(&o.meta.key.namespace, key))
        })
        .collect();
    ours.sort_by(|a, b| a.meta.age_key().cmp(&b.meta.age_key()));
    let mut candidates: BTreeMap<usize, Vec<(&ListenerOverrideView, ListenerMode, i64)>> =
        BTreeMap::new();
    for o in ours {
        let k = PolicyKind::Override;
        let section = o
            .target
            .as_ref()
            .and_then(|t| t.section_name.as_deref())
            .unwrap_or_default();
        match override_window(o, now) {
            Err((reason, message)) => {
                if reason == reasons::EXPIRED {
                    events.push(EventSpec {
                        warning: true,
                        kind: k.kind_name().into(),
                        object: o.meta.key.clone(),
                        reason: "OverrideExpired".into(),
                        note: format!(
                            "{message}; listener {section} of Gateway {key} is no longer under this override"
                        ),
                    });
                }
                notes.push(note(k, &o.meta.key, false, reason, message));
            }
            Ok((mode, until)) => match listeners.iter().position(|l| l.spec.name == section) {
                None => notes.push(note(
                    k,
                    &o.meta.key,
                    false,
                    reasons::TARGET_NOT_FOUND,
                    format!("Gateway {key} has no listener {section:?}"),
                )),
                Some(i) if !(gateway_ok && listeners[i].in_topology) => notes.push(note(
                    k,
                    &o.meta.key,
                    false,
                    reasons::TARGET_NOT_FOUND,
                    format!("listener {section} of Gateway {key} is not programmed"),
                )),
                Some(i) if mode == ListenerMode::Passthrough && listeners[i].is_http() => {
                    notes.push(note(
                        k,
                        &o.meta.key,
                        false,
                        reasons::INVALID,
                        format!("listener {section} of Gateway {key} serves HTTP, which has no Passthrough mode; use Observe"),
                    ));
                }
                Some(i) => candidates.entry(i).or_default().push((o, mode, until)),
            },
        }
    }
    let mut out = BTreeMap::new();
    for (i, list) in candidates {
        let name = &listeners[i].spec.name;
        let (winner, mode, until) = list[0];
        for (o, _, _) in &list[1..] {
            notes.push(note(
                PolicyKind::Override,
                &o.meta.key,
                false,
                reasons::CONFLICTED,
                format!(
                    "the older override {} already applies to listener {name} of Gateway {key}",
                    winner.meta.key
                ),
            ));
        }
        let when = chrono::DateTime::from_timestamp(until, 0)
            .map(rfc3339)
            .unwrap_or_default();
        let shown = mode_name(mode);
        notes.push(note(
            PolicyKind::Override,
            &winner.meta.key,
            true,
            reasons::ACCEPTED,
            format!("listener {name} of Gateway {key} is in {shown} mode until {when}"),
        ));
        events.push(EventSpec {
            warning: true,
            kind: "Gateway".into(),
            object: key.clone(),
            reason: "ListenerOverride".into(),
            note: format!(
                "listener {name} is in {shown} mode until {when} (FastWafListenerOverride {}): {}",
                winner.meta.key,
                winner.reason.trim()
            ),
        });
        out.insert(
            i,
            ActiveOverride {
                mode,
                until,
                by: winner.meta.key.clone(),
            },
        );
    }
    out
}

#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct LimitsSpec {
    max_connections: Option<u32>,
    max_connections_per_source: Option<u32>,
    connection_rate_per_source: Option<RateSpec>,
    #[serde(rename = "allowCIDRs")]
    allow_cidrs: Option<Vec<String>>,
    #[serde(rename = "denyCIDRs")]
    deny_cidrs: Option<Vec<String>>,
    source_rules: Option<Vec<SourceRuleSpec>>,
    #[serde(default, deserialize_with = "crate::duration::millis")]
    idle_timeout: Option<u32>,
    #[serde(default, deserialize_with = "crate::duration::millis")]
    write_stall_timeout: Option<u32>,
    socket_buffer_bytes: Option<u32>,
    max_silent_connections_per_source: Option<u32>,
    max_memory_percent_per_source: Option<u8>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RateSpec {
    requests: u32,
    period: String,
    burst: Option<u32>,
}

#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct UdpSpec {
    max_sessions: Option<u32>,
    max_sessions_per_source: Option<u32>,
    #[serde(default, deserialize_with = "crate::duration::millis")]
    idle_timeout: Option<u32>,
    max_datagram_bytes: Option<u32>,
    reply_ratio: Option<u32>,
    reply_allowance_bytes: Option<u32>,
    max_unconfirmed_sessions: Option<u32>,
}

/// `spec.limits.sourceRules[]`.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct SourceRuleSpec {
    name: String,
    #[serde(default)]
    countries: Vec<String>,
    #[serde(default)]
    not_countries: Vec<String>,
    #[serde(default)]
    asns: Vec<u32>,
    #[serde(default)]
    not_asns: Vec<u32>,
    action: PatchActionSpec,
}

impl SourceRuleSpec {
    fn lower(self) -> Result<SourceRuleIr, String> {
        let of = PlaceConditions::new(
            &self.countries,
            &self.not_countries,
            self.asns,
            self.not_asns,
        )
        .map_err(|e| format!("spec.limits.sourceRules[{}]: {e}", self.name))?;
        Ok(SourceRuleIr {
            name: self.name,
            of,
            block: self.action == PatchActionSpec::Block,
        })
    }
}

fn cidrs(list: &[String], field: &str) -> Result<Vec<ipnet::IpNet>, String> {
    list.iter()
        .map(|c| {
            c.parse::<ipnet::IpNet>()
                .map_err(|_| format!("spec.limits.{field}: {c:?} is not a CIDR"))
        })
        .collect()
}

/// What policies set on one listener.
#[derive(Clone)]
struct ListenerSettings {
    limits: ListenerLimitsIr,
    /// Used on HTTP and HTTPS listeners.
    http: HttpListenerIr,
}

/// `base` with the fields `p` sets. `spec.udp` applies to UDP listeners only, `spec.http` to
/// HTTP and HTTPS listeners. A result above the platform maxima is refused (contract amendment
/// A28-C).
fn apply_listener_policy(
    base: &ListenerSettings,
    udp_base: &UdpDefaultsIr,
    maxima: &crate::tenancy::LimitMaxima,
    p: &ListenerPolicyView,
    protocol: Option<L4Protocol>,
) -> Result<ListenerSettings, String> {
    let http = match protocol.filter(|p| p.is_http()) {
        Some(protocol) => listener_http::apply(&base.http, maxima, &p.http, protocol)?,
        None => base.http.clone(),
    };
    let base = &base.limits;
    let spec: LimitsSpec = if p.limits.is_null() {
        LimitsSpec::default()
    } else {
        serde_json::from_value(p.limits.clone()).map_err(|e| format!("spec.limits: {e}"))?
    };
    let mut out = base.clone();
    if let Some(v) = spec.max_connections {
        out.max_connections = v;
    }
    if let Some(v) = spec.max_connections_per_source {
        out.max_connections_per_source = v;
    }
    if let Some(r) = spec.connection_rate_per_source {
        out.conn_rate_per_source = Some(RateLimitIr {
            name: "connectionRatePerSource".into(),
            key: RateLimitKey::ClientIp,
            requests: r.requests,
            period_ms: parse_duration_ms(&r.period).ok_or_else(|| {
                format!(
                    "spec.limits.connectionRatePerSource.period: {:?} is not a duration, such as 1s",
                    r.period
                )
            })?,
            burst: r.burst.filter(|b| *b > 0).unwrap_or(r.requests),
        });
    }
    if let Some(v) = &spec.allow_cidrs {
        out.allow_cidrs = cidrs(v, "allowCIDRs")?;
    }
    if let Some(v) = &spec.deny_cidrs {
        out.deny_cidrs = cidrs(v, "denyCIDRs")?;
    }
    if let Some(rules) = spec.source_rules {
        out.source_rules = rules
            .into_iter()
            .map(SourceRuleSpec::lower)
            .collect::<Result<_, _>>()?;
    }
    if let Some(v) = spec.idle_timeout {
        out.idle_timeout_ms = v;
    }
    if let Some(v) = spec.write_stall_timeout {
        out.write_stall_ms = v;
    }
    if let Some(v) = spec.socket_buffer_bytes {
        out.socket_buffer_bytes = Some(v);
    }
    if let Some(v) = spec.max_silent_connections_per_source {
        out.max_silent_per_source = Some(v);
    }
    if let Some(v) = spec.max_memory_percent_per_source {
        out.max_memory_percent_per_source = Some(v);
    }
    if protocol == Some(L4Protocol::Udp) && !p.udp.is_null() {
        let u: UdpSpec =
            serde_json::from_value(p.udp.clone()).map_err(|e| format!("spec.udp: {e}"))?;
        let mut udp = out.udp.clone().unwrap_or_else(|| udp_base.clone());
        if let Some(v) = u.max_sessions {
            udp.max_sessions = v;
        }
        if let Some(v) = u.max_sessions_per_source {
            udp.max_sessions_per_source = v;
        }
        if let Some(v) = u.idle_timeout {
            udp.idle_ms = v;
        }
        if let Some(v) = u.max_datagram_bytes {
            udp.max_datagram = v;
        }
        if let Some(v) = u.reply_ratio {
            udp.reply_ratio = v;
        }
        if let Some(v) = u.reply_allowance_bytes {
            udp.reply_allowance = v;
        }
        if let Some(v) = u.max_unconfirmed_sessions {
            udp.max_unconfirmed_sessions = Some(v);
        }
        out.udp = Some(udp);
    }
    let problems = out.problems();
    if !problems.is_empty() {
        return Err(format!(
            "the merged limits are not valid: {}",
            problems.join("; ")
        ));
    }
    let over = maxima.exceeded(&out, udp_base);
    if !over.is_empty() {
        return Err(over.join("; "));
    }
    Ok(ListenerSettings { limits: out, http })
}

/// Why listener `i` shares the settings that apply before its connections are told apart by
/// name: the listener on its port with the lowest id decides them.
fn shared_port(listeners: &[ListenerEval<'_>], i: usize, served: impl Fn(usize) -> bool) -> String {
    let l = &listeners[i];
    let first = |same: &dyn Fn(&ListenerEval<'_>) -> bool| {
        listeners
            .iter()
            .enumerate()
            .filter(|(j, o)| served(*j) && o.spec.port == l.spec.port && same(o))
            .min_by_key(|(_, o)| o.id)
            .filter(|(j, _)| *j != i)
            .map(|(_, o)| o.spec.name.clone())
    };
    let Some(protocol) = l.protocol.filter(|p| has_hostname(*p)) else {
        return String::new();
    };
    let tls = protocol.is_tls();
    let mut out = String::new();
    let selector = if tls { "SNI" } else { "Host" };
    if let Some(f) = first(&|o| {
        o.protocol
            .is_some_and(|p| has_hostname(p) && p.is_tls() == tls)
    }) {
        out.push_str(&format!(
            "; port {} is shared with listener {f}, whose connection caps, per-source rate and handshake slots are checked before the {selector} selects this listener",
            l.spec.port
        ));
    }
    if l.is_http()
        && let Some(f) = first(&|o| o.protocol == l.protocol)
    {
        out.push_str(&format!(
            "; PROXY protocol{} on port {} follow listener {f}",
            if tls {
                ""
            } else {
                " and the request head limits"
            },
            l.spec.port
        ));
    }
    out
}

/// What a policy's `spec.http` means for `on`, for its status.
fn http_note(
    p: &ListenerPolicyView,
    listeners: &[ListenerEval<'_>],
    settings: &[ListenerSettings],
    on: &[usize],
) -> String {
    if p.http.is_null() {
        return String::new();
    }
    let http: Vec<usize> = on
        .iter()
        .copied()
        .filter(|i| listeners[*i].is_http())
        .collect();
    if http.is_empty() {
        return "; spec.http has no effect: it applies to HTTP and HTTPS listeners only".into();
    }
    let relaxed: BTreeSet<String> = http
        .iter()
        .filter_map(|i| listener_http::relaxed(&settings[*i].http))
        .collect();
    relaxed.iter().map(|r| format!("; {r}")).collect()
}

/// What a policy with source rules needs and the proxies do not have.
fn place_note(p: &ListenerPolicyView, limits: &ListenerLimitsIr, has: GeoDatabases) -> String {
    if p.limits["sourceRules"].is_null() {
        return String::new();
    }
    let rules = &limits.source_rules;
    let country = |r: &SourceRuleIr| !(r.of.countries.is_empty() && r.of.not_countries.is_empty());
    let network = |r: &SourceRuleIr| !(r.of.asns.is_empty() && r.of.not_asns.is_empty());
    [
        (rules.iter().any(country) && !has.country, "country"),
        (rules.iter().any(network) && !has.network, "network"),
    ]
    .iter()
    .filter(|(missing, _)| *missing)
    .map(|(_, what)| {
        format!("; sourceRules: the proxies have no {what} database, so the {what} of every client is unknown; set geo.{what}Database in the Helm values")
    })
    .collect()
}

/// The limits and HTTP settings of every listener: the chart defaults (amendment A12), then the oldest
/// `FastWafListenerPolicy` for the whole Gateway, then the oldest one for the listener.
fn plan_listener_settings(
    world: &GwWorld,
    gw: &GatewayView,
    listeners: &[ListenerEval<'_>],
    gateway_ok: bool,
    notes: &mut Vec<PolicyNote>,
) -> Vec<ListenerSettings> {
    let key = &gw.meta.key;
    let k = PolicyKind::Listener;
    let mut base = world.dataplane.listener_limits.clone();
    base.udp = None;
    let maxima = &world.dataplane.limit_maxima;
    let base = ListenerSettings {
        limits: base,
        http: listener_http::defaults(maxima),
    };
    let mut out = vec![base; listeners.len()];
    let mut policies: Vec<&ListenerPolicyView> = world
        .listener_policies
        .iter()
        .filter(|p| {
            p.target_refs
                .iter()
                .any(|t| t.is_gateway(&p.meta.key.namespace, key))
        })
        .collect();
    policies.sort_by(|a, b| a.meta.age_key().cmp(&b.meta.age_key()));
    let programmed = |i: usize| gateway_ok && listeners[i].in_topology;
    let refusing = |i: usize| gateway_ok && listeners[i].refusing;
    let mut refusing_level: BTreeMap<usize, &ListenerPolicyView> = BTreeMap::new();
    let mut gateway_level: Option<&ListenerPolicyView> = None;
    let mut set_by: Vec<Vec<&ListenerPolicyView>> = vec![Vec::new(); listeners.len()];
    let mut listener_level: BTreeMap<usize, &ListenerPolicyView> = BTreeMap::new();
    for p in &policies {
        for t in p
            .target_refs
            .iter()
            .filter(|t| t.is_gateway(&p.meta.key.namespace, key))
        {
            match &t.section_name {
                None => match gateway_level {
                    Some(w) => notes.push(note(
                        k,
                        &p.meta.key,
                        false,
                        reasons::CONFLICTED,
                        format!(
                            "the older FastWafListenerPolicy {} already sets the limits of Gateway {key}",
                            w.meta.key
                        ),
                    )),
                    None => gateway_level = Some(p),
                },
                Some(section) => match listeners.iter().position(|l| &l.spec.name == section) {
                    None => notes.push(note(
                        k,
                        &p.meta.key,
                        false,
                        reasons::TARGET_NOT_FOUND,
                        format!("Gateway {key} has no listener {section:?}"),
                    )),
                    Some(i) if !programmed(i) => {
                        if refusing(i) {
                            refusing_level.entry(i).or_insert(p);
                        }
                        notes.push(note(
                            k,
                            &p.meta.key,
                            false,
                            reasons::TARGET_NOT_FOUND,
                            format!("listener {section} of Gateway {key} is not programmed"),
                        ));
                    }
                    Some(i) => match listener_level.get(&i) {
                        Some(w) => notes.push(note(
                            k,
                            &p.meta.key,
                            false,
                            reasons::CONFLICTED,
                            format!(
                                "the older FastWafListenerPolicy {} already sets the limits of listener {section} of Gateway {key}",
                                w.meta.key
                            ),
                        )),
                        None => {
                            listener_level.insert(i, p);
                        }
                    },
                },
            }
        }
    }
    let udp_base = &world.dataplane.udp;
    if let Some(p) = gateway_level {
        let targets: Vec<usize> = (0..listeners.len()).filter(|i| programmed(*i)).collect();
        if targets.is_empty() {
            notes.push(note(
                k,
                &p.meta.key,
                false,
                reasons::TARGET_NOT_FOUND,
                format!("Gateway {key} has no programmed listener"),
            ));
        } else {
            let merged: Result<Vec<(usize, ListenerSettings)>, String> = targets
                .iter()
                .map(|i| {
                    apply_listener_policy(&out[*i], udp_base, maxima, p, listeners[*i].protocol)
                        .map(|l| (*i, l))
                        .map_err(|e| format!("listener {}: {e}", listeners[*i].spec.name))
                })
                .collect();
            match merged {
                Ok(list) => {
                    for (i, l) in list {
                        out[i] = l;
                        set_by[i].push(p);
                    }
                    for i in (0..listeners.len()).filter(|i| refusing(*i)) {
                        let protocol = listeners[i].protocol;
                        if let Ok(l) = apply_listener_policy(&out[i], udp_base, maxima, p, protocol)
                        {
                            out[i] = l;
                        }
                    }
                    notes.push(note(
                        k,
                        &p.meta.key,
                        true,
                        reasons::ACCEPTED,
                        format!(
                            "sets the limits of every listener of Gateway {key}{}{}",
                            http_note(p, listeners, &out, &targets),
                            place_note(p, &out[targets[0]].limits, world.dataplane.geo)
                        ),
                    ));
                }
                Err(e) => notes.push(note(k, &p.meta.key, false, reasons::INVALID, e)),
            }
        }
    }
    // A refusing entry shares the port's admission, so its policies count; their status still
    // says that the listener is not programmed.
    for (i, p) in refusing_level {
        if let Ok(l) = apply_listener_policy(&out[i], udp_base, maxima, p, listeners[i].protocol) {
            out[i] = l;
        }
    }
    for (i, p) in listener_level {
        let l = &listeners[i];
        match apply_listener_policy(&out[i], udp_base, maxima, p, l.protocol) {
            Ok(settings) => {
                out[i] = settings;
                set_by[i].push(p);
                notes.push(note(
                    k,
                    &p.meta.key,
                    true,
                    reasons::ACCEPTED,
                    format!(
                        "sets the limits of listener {} of Gateway {key}{}{}{}",
                        l.spec.name,
                        shared_port(listeners, i, |j| programmed(j) || refusing(j)),
                        http_note(p, listeners, &out, &[i]),
                        place_note(p, &out[i].limits, world.dataplane.geo)
                    ),
                ));
            }
            Err(e) => notes.push(note(
                k,
                &p.meta.key,
                false,
                reasons::INVALID,
                format!("listener {}: {e}", l.spec.name),
            )),
        }
    }
    let budget = cache_budget(world, gw);
    let mut cached = 0;
    for (i, l) in listeners.iter().enumerate() {
        let http = &mut out[i].http;
        let mut without = |field: &str, reason, why: String| {
            let set = |p: &&&ListenerPolicyView| !p.http[field].is_null();
            if let Some(p) = set_by[i].iter().rev().find(set) {
                let message = format!("listener {}: {why}", l.spec.name);
                notes.push(note(k, &p.meta.key, false, reason, message));
            }
        };
        if http.http3.is_some()
            && let Some(udp) = listeners.iter().find(|o| {
                o.accepted.status
                    && o.protocol == Some(L4Protocol::Udp)
                    && o.spec.port == l.spec.port
            })
        {
            http.http3 = None;
            let why = format!(
                "HTTP/3 is not served, because listener {} has UDP port {}",
                udp.spec.name, udp.spec.port
            );
            without("http3", reasons::CONFLICTED, why);
        }
        let Some(bytes) = http.cache.as_ref().map(|c| c.max_bytes) else {
            continue;
        };
        if !programmed(i) || !l.is_http() {
            continue;
        }
        if cached + bytes > budget {
            http.cache = None;
            let why = format!(
                "no response cache, because its {bytes} bytes and the {cached} bytes of the caches of other listeners exceed the {budget} bytes for caches in a proxy with this memory limit"
            );
            without("cache", reasons::INVALID, why);
        } else {
            cached += bytes;
        }
    }
    out
}

/// What the response caches of a proxy may use together: half of the memory it gives to
/// connections and buffers, which is 70 % of its memory limit, or 1 GiB without a limit.
fn cache_budget(world: &GwWorld, gw: &GatewayView) -> u64 {
    let template = gateway_template(world, gw).unwrap_or_else(|_| world.dataplane.clone());
    let limit = template
        .resources
        .as_ref()
        .and_then(|r| crate::params::milli(&r.limits.as_ref()?.get("memory")?.0))
        .and_then(|m| u64::try_from(m / 1000).ok());
    let pod = world.dataplane.budget.pod_bytes;
    pod.or(limit.map(|l| l / 100 * 70)).unwrap_or(1 << 30) / 2
}

/// The `status` of every FastWAF policy and override, from the notes of every Gateway plan.
/// A policy no plan mentions targets nothing this controller serves (`TargetNotFound`). An
/// override that is expired or invalid reports that first.
pub fn plan_policy_statuses<'a>(
    world: &GwWorld,
    plans: impl IntoIterator<Item = &'a GatewayPlan>,
    now: chrono::DateTime<chrono::Utc>,
) -> Vec<(PolicyKind, NsName, PolicyStatusPatch)> {
    let mut notes: BTreeMap<(PolicyKind, NsName), Vec<&PolicyNote>> = BTreeMap::new();
    for plan in plans {
        for n in &plan.policy_notes {
            notes.entry((n.kind, n.policy.clone())).or_default().push(n);
        }
    }
    let mut objects: Vec<(PolicyKind, NsName, i64, Option<Problem>)> = Vec::new();
    for p in &world.policies {
        objects.push((
            PolicyKind::Broker,
            p.meta.key.clone(),
            p.meta.generation,
            None,
        ));
    }
    for p in &world.listener_policies {
        objects.push((
            PolicyKind::Listener,
            p.meta.key.clone(),
            p.meta.generation,
            None,
        ));
    }
    for o in &world.overrides {
        objects.push((
            PolicyKind::Override,
            o.meta.key.clone(),
            o.meta.generation,
            override_window(o, now).err(),
        ));
    }
    let rank = |r: &str| match r {
        reasons::INVALID => 0,
        reasons::EXPIRED => 1,
        reasons::NOT_INSPECTABLE => 2,
        reasons::CONFLICTED => 3,
        _ => 4,
    };
    objects
        .into_iter()
        .map(|(kind, key, generation, own_problem)| {
            let mine: &[&PolicyNote] = notes
                .get(&(kind, key.clone()))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let applied: Vec<&str> = mine
                .iter()
                .filter(|n| n.applied)
                .map(|n| n.message.as_str())
                .collect();
            let mut problems: Vec<&&PolicyNote> = mine.iter().filter(|n| !n.applied).collect();
            problems.sort_by_key(|n| rank(n.reason));
            let problem_text = problems
                .iter()
                .map(|n| n.message.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            let accepted = if let Some((reason, message)) = own_problem {
                Condition::new(types::ACCEPTED, false, reason, message, generation)
            } else if !applied.is_empty() {
                let mut message = applied.join("; ");
                if !problems.is_empty() {
                    message = format!("{message}; not applied: {problem_text}");
                }
                Condition::new(
                    types::ACCEPTED,
                    true,
                    reasons::ACCEPTED,
                    message,
                    generation,
                )
            } else if let Some(first) = problems.first() {
                Condition::new(
                    types::ACCEPTED,
                    false,
                    first.reason,
                    problem_text,
                    generation,
                )
            } else {
                let what = match kind {
                    PolicyKind::Broker => {
                        "no target route is attached to a programmed listener of a FastWAF Gateway"
                    }
                    PolicyKind::Listener | PolicyKind::Override => {
                        "no target is a Gateway of a FastWAF GatewayClass in this namespace"
                    }
                };
                Condition::new(
                    types::ACCEPTED,
                    false,
                    reasons::TARGET_NOT_FOUND,
                    what,
                    generation,
                )
            };
            (
                kind,
                key,
                PolicyStatusPatch {
                    conditions: vec![accepted],
                },
            )
        })
        .collect()
}

fn default_mqtt_policy() -> MqttPolicyIr {
    MqttPolicyIr {
        default: PolicyAction::Allow,
        clients: ClientRulesIr::default(),
        rules: Vec::new(),
        max_qos: 2,
        allow_retain: true,
        rate_limits: Vec::new(),
        audit: AuditIr::default(),
        identity: None,
    }
}

/// The objects of a snapshot being built.
#[derive(Default)]
pub(crate) struct Objects {
    builder: SnapshotBuilder,
    digests: BTreeSet<Digest>,
}

impl Objects {
    pub(crate) fn add<T: serde::Serialize>(
        &mut self,
        kind: ObjectKind,
        value: &T,
    ) -> Result<Digest, SnapshotError> {
        let d = self.builder.add(kind, value)?;
        self.digests.insert(d);
        Ok(d)
    }

    /// Adds the WAF part and returns its reference for the settings.
    fn add_waf(&mut self, part: &crate::waf::WafPart) -> Result<WafRefIr, String> {
        let waf = part.add_to(&mut self.builder)?;
        self.digests.extend(part.objects.keys().copied());
        Ok(waf)
    }

    /// Adds the settings and the topology, which complete the snapshot.
    fn finish(
        mut self,
        settings: GwSettingsIr,
        topology: GwTopologyIr,
    ) -> Result<GatewaySnapshotInput, Vec<String>> {
        match (
            self.add(ObjectKind::GwSettings, &settings),
            self.add(ObjectKind::GwTopology, &topology),
        ) {
            (Ok(settings_digest), Ok(topology_digest)) => Ok(GatewaySnapshotInput {
                settings,
                topology,
                settings_digest,
                topology_digest,
                builder: self.builder,
                digests: self.digests,
            }),
            (s, t) => Err([s.err(), t.err()]
                .into_iter()
                .flatten()
                .map(|e| e.to_string())
                .collect()),
        }
    }
}

/// Where one route attaches: listener indices, the route hostnames each of them serves
/// (TLSRoute, HTTPRoute and GRPCRoute; for the last two no name is any name) and the listeners behind each of the route's parentRefs, in status order.
#[derive(Default)]
struct Attachment {
    listeners: Vec<usize>,
    hostnames: BTreeMap<usize, BTreeSet<String>>,
    by_parent: Vec<Vec<usize>>,
}

/// What an attached route sends its traffic to.
enum RouteBackends<'a> {
    L4(Vec<ResolvedBackend<'a>>),
    Http(Box<HttpRoutePlan<'a>>),
}

/// The HTTPRoutes and GRPCRoutes one listener serves so far: kind, name and hostnames.
type Served = Vec<(RouteKindIr, NsName, BTreeSet<String>)>;

/// The older route of the other HTTP kind that serves one of `hosts` on this listener.
fn other_kind<'s>(
    served: &'s Served,
    kind: RouteKindIr,
    hosts: &BTreeSet<String>,
) -> Option<(RouteKindIr, &'s NsName)> {
    let any = [None];
    let names = |set: &BTreeSet<String>| -> Vec<Option<String>> {
        if set.is_empty() {
            any.to_vec()
        } else {
            set.iter().cloned().map(Some).collect()
        }
    };
    let mine = names(hosts);
    served
        .iter()
        .filter(|(k, _, _)| *k != kind)
        .find(|(_, _, theirs)| {
            names(theirs).iter().any(|a| {
                mine.iter()
                    .any(|b| hosts_intersect(a.as_deref(), b.as_deref()))
            })
        })
        .map(|(k, name, _)| (*k, name))
}

fn empty_plan(class_status: Option<GatewayClassStatusPatch>) -> GatewayPlan {
    GatewayPlan {
        class_status,
        gateway_status: GatewayStatusPatch::default(),
        route_status: Vec::new(),
        provision: None,
        snapshot: None,
        hold: None,
        events: Vec::new(),
        policy_notes: Vec::new(),
        backend_tls: Vec::new(),
        route_policies: Vec::new(),
    }
}

/// Why the controller does not accept a Gateway.
pub(crate) struct Refusal {
    reason: &'static str,
    message: String,
    /// The data plane stays as it is. Otherwise the Gateway has none.
    pub(crate) hold: bool,
}

/// Why the controller does not serve `gw` at all, whatever its listeners look like: the class
/// is not accepted, the controller's settings do not admit the Gateway, or it asks for static
/// addresses. A refused Gateway has no data plane, and none of its references is read. When only
/// a `FastWafProxyConfig` is at fault, its data plane is held instead: a mistake in that object
/// must not take running proxies away.
pub(crate) fn refusal(world: &GwWorld, gw: &GatewayView) -> Option<Refusal> {
    let refused = |reason, message, hold| {
        Some(Refusal {
            reason,
            message,
            hold,
        })
    };
    if let Some((reason, message)) = gateway_admission(world, gw) {
        return refused(reason, message, false);
    }
    if gw.has_addresses {
        return refused(
            reasons::UNSUPPORTED_ADDRESS,
            "spec.addresses is not supported; addresses come from the provisioned Service".into(),
            false,
        );
    }
    let class = plan_class(world, &gw.class);
    let accepted = class
        .as_ref()
        .and_then(|c| find(&c.conditions, types::ACCEPTED));
    if !accepted.is_some_and(|c| c.status) {
        return refused(
            reasons::PENDING,
            format!("GatewayClass {} is not accepted", gw.class),
            accepted.is_some_and(|c| c.reason == reasons::INVALID_PARAMETERS),
        );
    }
    match gateway_template(world, gw) {
        Ok(_) => None,
        Err(why) => refused(reasons::INVALID_PARAMETERS, why, true),
    }
}

/// Plans one Gateway.
pub fn plan_gateway(
    world: &GwWorld,
    gateway: &NsName,
    now: chrono::DateTime<chrono::Utc>,
) -> GatewayPlan {
    let Some(gw) = world.gateways.get(gateway) else {
        return empty_plan(None);
    };
    let class_status = plan_class(world, &gw.class);
    if class_status.is_none() {
        return empty_plan(None);
    }
    let g = gw.meta.generation;
    let refused = refusal(world, gw);
    let mut events = Vec::new();
    let mut listeners = eval_listeners(world, gw, refused.is_some(), &mut events);
    let any_listener = listeners.iter().any(|l| l.accepted.status);
    let all_listeners = listeners.iter().all(|l| l.accepted.status);
    let accepted = if let Some(r) = &refused {
        Condition::new(types::ACCEPTED, false, r.reason, r.message.clone(), g)
    } else if !any_listener {
        Condition::new(
            types::ACCEPTED,
            false,
            reasons::LISTENERS_NOT_VALID,
            "no listener is valid",
            g,
        )
    } else if !all_listeners {
        Condition::new(
            types::ACCEPTED,
            true,
            reasons::LISTENERS_NOT_VALID,
            "some listeners are not valid",
            g,
        )
    } else {
        Condition::new(
            types::ACCEPTED,
            true,
            reasons::ACCEPTED,
            "Gateway accepted",
            g,
        )
    };
    let mut policy_notes = Vec::new();
    let overrides = plan_overrides(
        world,
        gw,
        &listeners,
        accepted.status,
        now,
        &mut policy_notes,
        &mut events,
    );
    let settings_of =
        plan_listener_settings(world, gw, &listeners, accepted.status, &mut policy_notes);

    let mut routes: Vec<&RouteView> = world.routes.iter().collect();
    routes.sort_by(|a, b| {
        a.meta
            .age_key()
            .cmp(&b.meta.age_key())
            .then(a.kind.cmp(&b.kind))
    });
    let mut route_status = Vec::new();
    let mut attachments: Vec<(&RouteView, Attachment, RouteBackends<'_>)> = Vec::new();
    let mut attached_count = vec![0i32; listeners.len()];
    let mut served: Vec<Served> = vec![Vec::new(); listeners.len()];
    let mut backend_tls = BackendTlsPlans::new(world, gw);
    let mut route_policies = RoutePolicies::new(world, gw);
    let mut budget = RouteBudget::new(world, &listeners);
    // Routes that cannot attach come last, so that they never take a shared budget from others.
    routes.sort_by_key(|r| !(accepted.status && may_attach(world, gw, &listeners, r)));
    for route in &routes {
        let refs: Vec<_> = route
            .parent_refs
            .iter()
            .filter(|p| p.is_gateway(gateway))
            .collect();
        if refs.is_empty() {
            continue;
        }
        let taken = route_policies.taken();
        let rg = route.meta.generation;
        let (resolved, backends) = if route.kind.is_http() {
            let plan = plan_route(world, route, &mut backend_tls, &mut route_policies);
            (plan.resolved.clone(), RouteBackends::Http(Box::new(plan)))
        } else {
            let tls = connects_itself(gw, route).then_some(&mut backend_tls);
            let (resolved, backends) = resolve_backends(world, route, tls);
            (resolved, RouteBackends::L4(backends))
        };
        let mut parents = Vec::new();
        let mut attachment = Attachment::default();
        for p in refs {
            let mut through = Vec::new();
            let candidates: Vec<usize> = listeners
                .iter()
                .enumerate()
                .filter(|(_, l)| {
                    p.section_name.as_ref().is_none_or(|s| *s == l.spec.name)
                        && p.port.is_none_or(|port| port == l.spec.port)
                })
                .map(|(i, _)| i)
                .collect();
            let cond = if !accepted.status {
                Condition::new(
                    types::ACCEPTED,
                    false,
                    reasons::NO_MATCHING_PARENT,
                    "the Gateway is not accepted",
                    rg,
                )
            } else if candidates.is_empty() {
                Condition::new(
                    types::ACCEPTED,
                    false,
                    reasons::NO_MATCHING_PARENT,
                    "no listener matches the parentRef's sectionName and port",
                    rg,
                )
            } else {
                let allowed: Vec<usize> = candidates
                    .iter()
                    .copied()
                    .filter(|i| {
                        let l = &listeners[*i];
                        l.accepted.status
                            && l.kinds.contains(&route.kind)
                            && namespace_allowed(world, gw, l.spec, &route.meta.key.namespace)
                    })
                    .collect();
                if allowed.is_empty() {
                    Condition::new(
                        types::ACCEPTED,
                        false,
                        reasons::NOT_ALLOWED_BY_LISTENERS,
                        format!(
                            "no matching listener allows {} from namespace {}",
                            route_kind_name(route.kind),
                            route.meta.key.namespace
                        ),
                        rg,
                    )
                } else {
                    let mut matched = Vec::new();
                    let mut lost: Vec<String> = Vec::new();
                    for i in allowed {
                        let l = &listeners[i];
                        if route.kind == RouteKindIr::Tls || route.kind.is_http() {
                            let own = l.spec.hostname.as_deref();
                            let mut hosts: BTreeSet<String> = route
                                .hostnames
                                .iter()
                                .filter_map(|h| intersect_hostname(own, h))
                                .collect();
                            if route.kind.is_http() && route.hostnames.is_empty() {
                                hosts.extend(own.map(str::to_ascii_lowercase));
                            } else if hosts.is_empty() {
                                continue;
                            }
                            if route.kind.is_http()
                                && let Some((k, other)) = other_kind(&served[i], route.kind, &hosts)
                            {
                                lost.push(format!(
                                    "the older {} {other} has the same hostname on listener {}",
                                    route_kind_name(k),
                                    l.spec.name
                                ));
                                continue;
                            }
                            attachment.hostnames.entry(i).or_default().extend(hosts);
                        }
                        matched.push(i);
                    }
                    if matched.is_empty() && !lost.is_empty() {
                        Condition::new(
                            types::ACCEPTED,
                            false,
                            reasons::CONFLICTED,
                            lost.join("; "),
                            rg,
                        )
                    } else if matched.is_empty() {
                        Condition::new(
                            types::ACCEPTED,
                            false,
                            reasons::NO_MATCHING_LISTENER_HOSTNAME,
                            "no route hostname intersects a listener hostname",
                            rg,
                        )
                    } else {
                        for i in &matched {
                            if !attachment.listeners.contains(i) {
                                attachment.listeners.push(*i);
                            }
                        }
                        through = matched;
                        Condition::new(
                            types::ACCEPTED,
                            true,
                            reasons::ACCEPTED,
                            if lost.is_empty() {
                                "route accepted".to_owned()
                            } else {
                                format!("route accepted, except where {}", lost.join("; "))
                            },
                            rg,
                        )
                    }
                }
            };
            attachment.by_parent.push(through);
            parents.push(RouteParentStatusPatch {
                parent_ref: p.raw.clone(),
                conditions: vec![cond, resolved.clone()],
            });
        }
        if !attachment.listeners.is_empty()
            && let Some(message) = budget.admit(route, &backends, gateway)
        {
            for p in parents.iter_mut() {
                for c in p.conditions.iter_mut() {
                    if c.type_ == types::ACCEPTED && c.status {
                        *c = Condition::new(
                            types::ACCEPTED,
                            false,
                            reasons::LIMIT_EXCEEDED,
                            message.clone(),
                            rg,
                        );
                    }
                }
            }
            attachment.listeners.clear();
        }
        if attachment.listeners.is_empty() {
            route_policies.give_back(taken);
        }
        if let RouteBackends::Http(plan) = &backends
            && let Some(attached) = &plan.policy
        {
            for p in parents.iter_mut() {
                p.conditions.push(attached.clone());
            }
        }
        let verdict = match &backends {
            RouteBackends::Http(plan) => plan.verdict(rg),
            RouteBackends::L4(_) => None,
        };
        if let Some(v) = &verdict {
            for p in parents.iter_mut() {
                let accepted = p
                    .conditions
                    .iter_mut()
                    .find(|c| c.type_ == types::ACCEPTED && c.status);
                match accepted {
                    Some(a) if v.type_ == types::ACCEPTED => *a = v.clone(),
                    Some(_) => p.conditions.push(v.clone()),
                    None => {}
                }
            }
        }
        let counts = verdict.is_none_or(|v| v.type_ != types::ACCEPTED);
        for i in &attachment.listeners {
            attached_count[*i] += i32::from(counts);
            if route.kind.is_http() {
                let hosts = attachment.hostnames.get(i).cloned().unwrap_or_default();
                served[*i].push((route.kind, route.meta.key.clone(), hosts));
            }
        }
        route_status.push((
            RouteKey {
                kind: route.kind,
                name: route.meta.key.clone(),
            },
            parents,
        ));
        if !attachment.listeners.is_empty() {
            attachments.push((route, attachment, backends));
        }
    }

    let unread: BTreeSet<&str> = listeners
        .iter()
        .flat_map(|l| l.unread.iter())
        .chain(&backend_tls.unread)
        .chain(&route_policies.unread)
        .map(String::as_str)
        .collect();
    let unread = (!unread.is_empty()).then(|| unread.into_iter().collect::<Vec<_>>().join("; "));
    let mut hold = unread
        .clone()
        .filter(|_| !world.published.contains(gateway))
        .filter(|_| {
            let absent = world.dataplanes.get(gateway).is_some_and(|o| o.absent);
            !(absent && listeners.iter().any(|l| l.in_topology))
        })
        .map(|why| format!("{why}; the data plane is not changed until it can be read"));
    if let Some(r) = refused.as_ref().filter(|r| r.hold) {
        hold = Some(r.message.clone());
    }
    let obs = world.dataplanes.get(gateway).cloned().unwrap_or_default();
    let mut snapshot = None;
    let mut provision = None;
    let mut invalid = None;
    if refused.is_none() && listeners.iter().any(|l| l.servable) {
        let mut builder = Objects::default();
        let mut shared = SharedDigests::default();
        let mut problems = Vec::new();
        let mut listener_irs = Vec::new();
        for (i, l) in listeners.iter().enumerate() {
            if !(l.in_topology || l.refusing) {
                continue;
            }
            let tls = match l.tls_mode {
                // Without a route, the proxy closes the connections of a Passthrough listener.
                Some(_) if l.refusing => Some(ListenerTlsIr {
                    mode: TlsMode::Passthrough,
                    certificates: Vec::new(),
                    client_ca: None,
                    client_sans: Vec::new(),
                    client_auth: ClientAuth::None,
                }),
                Some(mode) => {
                    let mut digests = Vec::new();
                    for c in &l.certs {
                        match shared.get(c, |c| builder.add(ObjectKind::GwTlsCert, &**c)) {
                            Ok(d) => digests.push(d),
                            Err(e) => problems.push(e.to_string()),
                        }
                    }
                    let client_ca = match &l.client_ca {
                        Some(ca) => {
                            match shared.get(ca, |ca| builder.add(ObjectKind::GwClientCa, ca)) {
                                Ok(d) => Some(d),
                                Err(e) => {
                                    problems.push(e.to_string());
                                    None
                                }
                            }
                        }
                        None => None,
                    };
                    Some(ListenerTlsIr {
                        mode,
                        certificates: digests,
                        client_ca,
                        client_sans: Vec::new(),
                        client_auth: if l.client_ca.is_some() {
                            ClientAuth::Required
                        } else {
                            ClientAuth::None
                        },
                    })
                }
                None => None,
            };
            listener_irs.push(ListenerIr {
                id: l.id,
                name: l.spec.name.clone(),
                port: u16::try_from(l.spec.port).unwrap_or(0),
                protocol: l.served_protocol(),
                hostname: l
                    .spec
                    .hostname
                    .clone()
                    .filter(|_| has_hostname(l.served_protocol())),
                tls,
                mode: overrides.get(&i).map_or(ListenerMode::Enforce, |o| o.mode),
                override_until: overrides.get(&i).map(|o| o.until),
                limits: settings_of[i].limits.clone(),
                http: l
                    .served_protocol()
                    .is_http()
                    .then(|| settings_of[i].http.clone()),
            });
        }
        listener_irs.sort_by_key(|l| l.id);
        let mut taken: BTreeSet<usize> = BTreeSet::new();
        let mut previous_route: Option<u32> = None;
        let mut route_irs = Vec::new();
        let mut http_irs = Vec::new();
        let mut waf_routes = Vec::new();
        let mut egress = Vec::new();
        let mut fetch_ports = BTreeSet::new();
        let mut attached: Vec<(RouteKey, Condition, BTreeSet<usize>)> = Vec::new();
        for (route, att, backends) in &attachments {
            let backends = match backends {
                RouteBackends::L4(b) => b,
                RouteBackends::Http(plan) => {
                    let mut on: Vec<&ListenerEval<'_>> = Vec::new();
                    let mut attachments: Vec<HttpAttachmentIr> = Vec::new();
                    for i in att.listeners.iter().filter(|i| listeners[**i].in_topology) {
                        on.push(&listeners[*i]);
                        attachments.push(HttpAttachmentIr {
                            listener: listeners[*i].id,
                            hostnames: att
                                .hostnames
                                .get(i)
                                .into_iter()
                                .flatten()
                                .cloned()
                                .collect(),
                        });
                    }
                    if on.is_empty() {
                        continue;
                    }
                    attachments.sort_by_key(|a| a.listener);
                    let id = route_id(route.meta.created, previous_route);
                    previous_route = Some(id);
                    let mut names: Vec<String> = on.iter().map(|l| l.spec.name.clone()).collect();
                    names.sort();
                    waf_routes.push(WafRoute {
                        kind: route.kind,
                        name: route.meta.key.clone(),
                        generation: route.meta.generation,
                        rules: plan.rule_count(),
                        listeners: names,
                    });
                    http_irs.push(HttpRouteIr {
                        id: RouteId(id),
                        kind: route.kind,
                        namespace: route.meta.key.namespace.clone(),
                        name: route.meta.key.name.clone(),
                        attachments,
                        rules: plan.build(
                            &mut builder,
                            &mut shared,
                            &mut egress,
                            &mut fetch_ports,
                            &mut problems,
                        ),
                    });
                    continue;
                }
            };
            let mut inspected: BTreeSet<usize> = BTreeSet::new();
            let mut sealed: BTreeSet<usize> = BTreeSet::new();
            for i in &att.listeners {
                let l = &listeners[*i];
                if !l.in_topology {
                    continue;
                }
                if route.kind != RouteKindIr::Tls && !taken.insert(*i) {
                    continue;
                }
                if l.tls_mode == Some(TlsMode::Passthrough) {
                    sealed.insert(*i);
                } else {
                    inspected.insert(*i);
                }
            }
            if inspected.is_empty() && sealed.is_empty() {
                continue;
            }
            let raw = route_id(route.meta.created, previous_route);
            let sealed_id = raw.saturating_add(1);
            previous_route = Some(if route.kind == RouteKindIr::Tls {
                sealed_id
            } else {
                raw
            });
            let mut backend_irs = Vec::new();
            let mut sealed_irs = Vec::new();
            for b in backends {
                let addresses = b
                    .service
                    .map(|svc| world.addresses(svc, b.port))
                    .unwrap_or_default();
                if let Some(svc) = b.service {
                    egress.push(EgressTarget {
                        service: svc.clone(),
                        port: b.port,
                    });
                }
                let mut ep = EndpointsIr {
                    service: NsNameIr {
                        namespace: b.namespace.clone(),
                        name: b.name.clone(),
                    },
                    port: u16::try_from(b.port).unwrap_or(0),
                    addresses,
                };
                let weight = b.weight.min(fastwaf_gw_model::ir::MAX_WEIGHT);
                if !sealed.is_empty() {
                    match builder.add(ObjectKind::GwEndpoints, &ep) {
                        Ok(endpoints) => sealed_irs.push(BackendIr {
                            endpoints,
                            weight,
                            tls: None,
                        }),
                        Err(e) => problems.push(e.to_string()),
                    }
                }
                if inspected.is_empty() {
                    continue;
                }
                if b.tls.as_ref().is_some_and(Option::is_none) {
                    ep.addresses.clear();
                }
                let tls = match b.tls.iter().flatten().next() {
                    None => Ok(None),
                    Some(t) => builder
                        .add(ObjectKind::GwClientCa, &*t.ca)
                        .map(|ca| Some(t.ir(ca))),
                };
                match (builder.add(ObjectKind::GwEndpoints, &ep), tls) {
                    (Ok(endpoints), Ok(tls)) => backend_irs.push(BackendIr {
                        endpoints,
                        weight,
                        tls,
                    }),
                    (Err(e), _) | (_, Err(e)) => problems.push(e.to_string()),
                }
            }
            let mut protocol = None;
            let route_shown = format!("{} {}", route_kind_name(route.kind), route.meta.key);
            let mut candidates: Vec<&BrokerPolicyView> = world
                .policies
                .iter()
                .filter(|p| {
                    p.meta.key.namespace == route.meta.key.namespace
                        && p.target_refs.iter().any(|(gr, k, n)| {
                            gr == GATEWAY_GROUP
                                && k == route_kind_name(route.kind)
                                && *n == route.meta.key.name
                        })
                })
                .collect();
            candidates.sort_by(|a, b| a.meta.age_key().cmp(&b.meta.age_key()));
            if !sealed.is_empty() {
                for p in &candidates {
                    policy_notes.push(note(
                        PolicyKind::Broker,
                        &p.meta.key,
                        false,
                        reasons::NOT_INSPECTABLE,
                        format!("{route_shown} is served by a TLS Passthrough listener of Gateway {gateway}, so its traffic cannot be inspected"),
                    ));
                }
            }
            if route.kind != RouteKindIr::Udp && !inspected.is_empty() {
                if let Some(winner) = candidates.first() {
                    for p in &candidates[1..] {
                        policy_notes.push(note(
                            PolicyKind::Broker,
                            &p.meta.key,
                            false,
                            reasons::CONFLICTED,
                            format!(
                                "the older FastWafBrokerPolicy {} already applies to {route_shown}",
                                winner.meta.key
                            ),
                        ));
                    }
                }
                let rg = route.meta.generation;
                let ir = match candidates.first() {
                    Some(p) => match mqtt_policy(&p.mqtt, false) {
                        Ok(ir) => {
                            policy_notes.push(note(
                                PolicyKind::Broker,
                                &p.meta.key,
                                true,
                                reasons::ACCEPTED,
                                format!("inspects {route_shown} on Gateway {gateway}"),
                            ));
                            attached.push((
                                route_key(route),
                                Condition::new(
                                    types::POLICY_ATTACHED,
                                    true,
                                    reasons::ATTACHED,
                                    format!("FastWafBrokerPolicy {} applies", p.meta.key),
                                    rg,
                                ),
                                inspected.clone(),
                            ));
                            Some(ir)
                        }
                        Err(e) => {
                            events.push(EventSpec {
                                warning: true,
                                kind: "FastWafBrokerPolicy".into(),
                                object: p.meta.key.clone(),
                                reason: "Invalid".into(),
                                note: format!("spec.mqtt: {e}"),
                            });
                            policy_notes.push(note(
                                PolicyKind::Broker,
                                &p.meta.key,
                                false,
                                reasons::INVALID,
                                format!("{e}; every MQTT operation on {route_shown} is denied until the policy is fixed"),
                            ));
                            attached.push((
                                route_key(route),
                                Condition::new(
                                    types::POLICY_ATTACHED,
                                    false,
                                    reasons::INVALID,
                                    format!("FastWafBrokerPolicy {} is not valid; every MQTT operation is denied until it is fixed", p.meta.key),
                                    rg,
                                ),
                                inspected.clone(),
                            ));
                            Some(deny_all_policy())
                        }
                    },
                    None => {
                        let by_app_protocol = backends.iter().any(|b| {
                            b.service.is_some_and(|svc| {
                                svc.ports.iter().any(|p| {
                                    p.port == b.port
                                        && p.app_protocol.as_deref() == Some(MQTT_APP_PROTOCOL)
                                })
                            })
                        });
                        by_app_protocol.then(|| {
                            attached.push((
                                route_key(route),
                                Condition::new(
                                    types::POLICY_ATTACHED,
                                    false,
                                    reasons::APP_PROTOCOL,
                                    "MQTT is parsed because a backend port has appProtocol mqtt; no FastWafBrokerPolicy targets this route, so every operation is allowed",
                                    rg,
                                ),
                                inspected.clone(),
                            ));
                            default_mqtt_policy()
                        })
                    }
                };
                if let Some(ir) = ir {
                    match builder.add(ObjectKind::GwPolicy, &GwPolicyIr::Mqtt(ir)) {
                        Ok(d) => {
                            protocol = Some(ProtocolIr::Mqtt {
                                policy: d,
                                limits: MqttLimitsIr::default(),
                            });
                        }
                        Err(e) => problems.push(e.to_string()),
                    }
                }
            }
            for (id, on, protocol, backends) in [
                (raw, &inspected, protocol, backend_irs),
                (sealed_id, &sealed, None, sealed_irs),
            ] {
                if on.is_empty() {
                    continue;
                }
                let mut ids: Vec<ListenerId> = on.iter().map(|i| listeners[*i].id).collect();
                ids.sort();
                let hostnames: BTreeSet<&String> = on
                    .iter()
                    .filter_map(|i| att.hostnames.get(i))
                    .flatten()
                    .collect();
                route_irs.push(RouteIr {
                    id: RouteId(id),
                    kind: route.kind,
                    namespace: route.meta.key.namespace.clone(),
                    name: route.meta.key.name.clone(),
                    listeners: ids,
                    hostnames: hostnames.into_iter().cloned().collect(),
                    backends,
                    protocol,
                });
            }
        }
        route_irs.sort_by_key(|r| r.id);
        for (rk, c, on) in attached {
            let through = attachments
                .iter()
                .find(|(r, _, _)| route_key(r) == rk)
                .map(|(_, a, _)| a.by_parent.as_slice())
                .unwrap_or_default();
            if let Some((_, parents)) = route_status.iter_mut().find(|(k, _)| *k == rk) {
                for (p, _) in parents.iter_mut().zip(through).filter(|(p, t)| {
                    find(&p.conditions, types::ACCEPTED).is_some_and(|a| a.status)
                        && t.iter().any(|i| on.contains(i))
                }) {
                    p.conditions.push(c.clone());
                }
            }
        }
        let mut settings = GwSettingsIr::new(GatewayRefIr {
            namespace: gateway.namespace.clone(),
            name: gateway.name.clone(),
            uid: gw.meta.uid.clone(),
            generation: g,
        });
        settings.budget = world.dataplane.budget.clone();
        settings.drain = world.dataplane.drain.clone();
        settings.udp = world.dataplane.udp.clone();
        settings.fetch = (!fetch_ports.is_empty()).then(|| world.dataplane.tenancy.fetch());
        if listener_irs.iter().any(|l| l.protocol.is_http()) {
            let request = WafRequest {
                gateway: gateway.clone(),
                gateway_uid: gw.meta.uid.clone(),
                listeners: listeners
                    .iter()
                    .filter(|l| l.in_topology && l.is_http())
                    .map(|l| l.spec.name.clone())
                    .collect(),
                routes: waf_routes,
            };
            let part = world
                .waf
                .0
                .waf_part(&request)
                .and_then(|part| match part.gap(&request) {
                    Some(gap) => Err(gap),
                    None => builder.add_waf(&part),
                });
            match part {
                Ok(waf) => settings.waf = Some(waf),
                Err(why) => {
                    let why = format!(
                        "no WAF policies for the HTTP routes: {why}; the data plane keeps its last snapshot"
                    );
                    hold.get_or_insert(why);
                }
            }
        }
        let topology = GwTopologyIr {
            listeners: listener_irs,
            routes: route_irs,
            http_routes: http_irs,
        };
        let mut built = builder.finish(settings.clone(), topology);
        if !problems.is_empty() {
            built = Err(problems);
        }
        snapshot = match built {
            Ok(s) => Some(s),
            Err(problems) => {
                events.push(EventSpec {
                    warning: true,
                    kind: "Gateway".into(),
                    object: gateway.clone(),
                    reason: "SnapshotInvalid".into(),
                    note: problems.join("; "),
                });
                // The proxies go on with what they have: an empty snapshot would stop every
                // route because of one.
                let why = problems.join("; ");
                hold.get_or_insert_with(|| why.clone());
                invalid = Some(why);
                None
            }
        };
        let serving: Vec<ServingPort> = listeners
            .iter()
            .zip(&settings_of)
            .filter(|(l, _)| l.servable)
            .flat_map(|(l, s)| {
                let http3 = l.protocol == Some(L4Protocol::Https)
                    && l.in_topology
                    && s.http.http3.is_some();
                [Some(l.transport()), http3.then_some("UDP")]
                    .into_iter()
                    .flatten()
                    .map(|protocol| ServingPort {
                        port: u16::try_from(l.spec.port).unwrap_or(0),
                        protocol,
                    })
            })
            .collect();
        let template = gateway_template(world, gw).unwrap_or_else(|_| world.dataplane.clone());
        provision = Some(provision::render(
            gateway,
            &gw.meta.uid,
            &world.controller_namespace,
            &template,
            &serving,
            &egress,
            &fetch_ports,
        ));
    }
    if hold.is_some() {
        provision = None;
        snapshot = None;
    }

    if let Some(owner) = &obs.name_conflict {
        provision = None;
        snapshot = None;
        events.push(EventSpec {
            warning: true,
            kind: "Gateway".into(),
            object: gateway.clone(),
            reason: reasons::NAME_IN_USE.into(),
            note: owner.clone(),
        });
    }
    let applied = snapshot.as_ref().is_some_and(|s| {
        obs.ready_applied
            .iter()
            .any(|set| set.contains(&s.settings_digest) && set.contains(&s.topology_digest))
    });
    let programmed = if !accepted.status {
        Condition::new(
            types::PROGRAMMED,
            false,
            reasons::INVALID,
            "the Gateway is not accepted",
            g,
        )
    } else if let Some(owner) = &obs.name_conflict {
        Condition::new(
            types::PROGRAMMED,
            false,
            reasons::NAME_IN_USE,
            owner.clone(),
            g,
        )
    } else if let Some(e) = &obs.owner_unknown {
        Condition::new(types::PROGRAMMED, false, reasons::PENDING, e.clone(), g)
    } else if let Some(why) = &invalid {
        Condition::new(
            types::PROGRAMMED,
            false,
            reasons::INVALID,
            format!(
                "the Gateway's snapshot cannot be built; the data plane keeps its last one: {why}"
            ),
            g,
        )
    } else if let Some(why) = &hold {
        Condition::new(types::PROGRAMMED, false, reasons::PENDING, why.clone(), g)
    } else if snapshot
        .as_ref()
        .is_none_or(|s| s.topology.listeners.is_empty())
        && let Some(why) = &unread
    {
        Condition::new(
            types::PROGRAMMED,
            false,
            reasons::PENDING,
            format!("no listener can be programmed yet: {why}"),
            g,
        )
    } else if snapshot
        .as_ref()
        .is_none_or(|s| s.topology.listeners.is_empty())
    {
        Condition::new(
            types::PROGRAMMED,
            false,
            reasons::INVALID,
            "no listener can be programmed",
            g,
        )
    } else if obs.addresses.is_empty() {
        Condition::new(
            types::PROGRAMMED,
            false,
            reasons::ADDRESS_NOT_ASSIGNED,
            "the Gateway's Service has no address yet",
            g,
        )
    } else if let Some(e) = &obs.identity_error {
        Condition::new(types::PROGRAMMED, false, reasons::PENDING, e.clone(), g)
    } else if let Some(e) = &obs.snapshot_error {
        Condition::new(types::PROGRAMMED, false, reasons::PENDING, e.clone(), g)
    } else if !applied {
        Condition::new(
            types::PROGRAMMED,
            false,
            reasons::PENDING,
            format!(
                "waiting for a Ready data-plane pod to apply the current snapshot ({} of {} pods Ready)",
                obs.ready_pods, obs.pods
            ),
            g,
        )
    } else {
        Condition::new(
            types::PROGRAMMED,
            true,
            reasons::PROGRAMMED,
            "Gateway programmed",
            g,
        )
    };

    let listener_status = listeners
        .iter_mut()
        .zip(attached_count)
        .enumerate()
        .map(|(i, (l, attached))| {
            let conflicted = match l.conflict {
                Some(r) => Condition::new(
                    types::CONFLICTED,
                    true,
                    r,
                    "another listener uses this port with a conflicting protocol or hostname",
                    g,
                ),
                None => Condition::new(types::CONFLICTED, false, reasons::NO_CONFLICTS, "", g),
            };
            let lp = if l.waiting() && l.accepted.status && l.conflict.is_none() {
                Condition::new(
                    types::PROGRAMMED,
                    false,
                    reasons::PENDING,
                    l.resolved.message.clone(),
                    g,
                )
            } else if !l.programmable() {
                Condition::new(
                    types::PROGRAMMED,
                    false,
                    reasons::INVALID,
                    "the listener is not valid",
                    g,
                )
            } else if let Some(e) = l.in_topology.then(|| obs.bind_failures.get(&l.id)).flatten() {
                Condition::new(
                    types::PROGRAMMED,
                    false,
                    reasons::INVALID,
                    format!("a data-plane pod cannot bind the port: {e}"),
                    g,
                )
            } else if let Some(first) = &l.shadowed_by {
                Condition::new(
                    types::PROGRAMMED,
                    false,
                    reasons::PENDING,
                    format!("listener {first} already serves this port: TCP and UDP listeners have no hostname, so only HTTP, HTTPS and TLS listeners can share a port"),
                    g,
                )
            } else if programmed.status {
                Condition::new(types::PROGRAMMED, true, reasons::PROGRAMMED, "listener programmed", g)
            } else {
                Condition::new(
                    types::PROGRAMMED,
                    false,
                    programmed.reason.as_str(),
                    programmed.message.clone(),
                    g,
                )
            };
            let mut conditions = vec![l.accepted.clone(), l.resolved.clone(), conflicted, lp];
            if let Some(o) = overrides.get(&i) {
                let when = chrono::DateTime::from_timestamp(o.until, 0)
                    .map(rfc3339)
                    .unwrap_or_default();
                conditions.push(Condition::new(
                    types::OVERRIDE,
                    true,
                    reasons::OVERRIDE_ACTIVE,
                    format!(
                        "{} mode until {when} by FastWafListenerOverride {}",
                        mode_name(o.mode),
                        o.by
                    ),
                    g,
                ));
            }
            ListenerStatusPatch {
                name: l.spec.name.clone(),
                supported_kinds: l
                    .kinds
                    .iter()
                    .map(|k| route_kind_name(*k).to_owned())
                    .collect(),
                attached_routes: attached,
                conditions,
            }
        })
        .collect();

    GatewayPlan {
        class_status,
        gateway_status: GatewayStatusPatch {
            conditions: vec![accepted, programmed],
            listeners: listener_status,
            addresses: obs.addresses.clone(),
        },
        route_status,
        provision,
        snapshot,
        hold,
        events,
        policy_notes,
        backend_tls: backend_tls.statuses(),
        route_policies: route_policies.statuses(),
    }
}

/// Whether the controller's settings admit `gw`: its namespace is allowed for the class, and
/// it is among the oldest `maxGatewaysPerNamespace` Gateways of our classes there (contract
/// amendment A25-C).
fn gateway_admission(world: &GwWorld, gw: &GatewayView) -> Option<Problem> {
    let t = &world.dataplane.tenancy;
    let ns = &gw.meta.key.namespace;
    if !t.namespace_allowed(ns, world.namespaces.get(ns), &gw.class) {
        return Some((
            reasons::NAMESPACE_NOT_ALLOWED,
            format!(
                "Gateways of class {} are accepted only in {}",
                gw.class,
                t.describe(&gw.class)
            ),
        ));
    }
    let first = NsName::new(ns.clone(), "");
    let rank = world
        .gateways
        .range(first..)
        .take_while(|(k, _)| k.namespace == *ns)
        .filter(|(_, o)| {
            o.meta.age_key() < gw.meta.age_key()
                && world
                    .classes
                    .get(&o.class)
                    .is_some_and(|c| c.controller_name == world.controller_name)
        })
        .count();
    let max = t.max_gateways_per_namespace;
    (rank >= usize::try_from(max).unwrap_or(usize::MAX)).then(|| {
        (
            reasons::LIMIT_EXCEEDED,
            format!(
                "namespace {ns} already has {max} older Gateways of FastWAF classes; at most {max} per namespace are accepted"
            ),
        )
    })
}

/// The per-Gateway route budgets (contract amendment A25-C): routes per namespace, backendRefs
/// per route, and snapshot objects. Routes are admitted oldest first, so a new route that does
/// not fit never displaces an older one.
struct RouteBudget<'w> {
    tenancy: &'w crate::tenancy::TenancyConfig,
    per_namespace: BTreeMap<String, u32>,
    objects: usize,
    /// Bytes of the routes, by namespace and all together.
    bytes: (BTreeMap<String, usize>, usize),
}

/// Bytes the routes of one namespace may take in the snapshot of a Gateway.
const MAX_NAMESPACE_ROUTE_BYTES: usize = 12 * 1024 * 1024;
/// Bytes all routes of a Gateway may take. They are one object of the snapshot, whose limit is
/// 64 MiB.
const MAX_GATEWAY_ROUTE_BYTES: usize = 48 * 1024 * 1024;

/// Whether a listener of the Gateway may take the route: the checks that decide it do not need
/// the backends and policies.
fn may_attach(
    world: &GwWorld,
    gw: &GatewayView,
    listeners: &[ListenerEval<'_>],
    route: &RouteView,
) -> bool {
    let parents = route.parent_refs.iter();
    let mut parents = parents.filter(|p| p.is_gateway(&gw.meta.key));
    parents.any(|p| {
        listeners.iter().any(|l| {
            let own = l.spec.hostname.as_deref();
            p.section_name.as_ref().is_none_or(|s| *s == l.spec.name)
                && p.port.is_none_or(|port| port == l.spec.port)
                && l.accepted.status
                && l.kinds.contains(&route.kind)
                && namespace_allowed(world, gw, l.spec, &route.meta.key.namespace)
                && (route.hostnames.is_empty()
                    || !(route.kind == RouteKindIr::Tls || route.kind.is_http())
                    || route
                        .hostnames
                        .iter()
                        .any(|h| intersect_hostname(own, h).is_some()))
        })
    })
}

impl<'w> RouteBudget<'w> {
    fn new(world: &'w GwWorld, listeners: &[ListenerEval<'_>]) -> Self {
        RouteBudget {
            tenancy: &world.dataplane.tenancy,
            per_namespace: BTreeMap::new(),
            bytes: (BTreeMap::new(), 0),
            objects: 2 + listeners
                .iter()
                .map(|l| l.certs.len() + usize::from(l.client_ca.is_some()))
                .sum::<usize>(),
        }
    }

    /// `None` admits the route and counts it; otherwise why it is over budget.
    fn admit(
        &mut self,
        route: &RouteView,
        backends: &RouteBackends<'_>,
        gateway: &NsName,
    ) -> Option<String> {
        let t = self.tenancy;
        let ns = &route.meta.key.namespace;
        let (refs, objects, what) = match backends {
            RouteBackends::L4(b) => {
                let policies = b.iter().filter_map(|b| b.tls.as_ref()?.as_ref());
                let cas: BTreeSet<&NsName> = policies.map(|t| &t.policy).collect();
                (b.len(), b.len() + cas.len(), "backendRefs")
            }
            RouteBackends::Http(p) => (p.service_ports(), p.objects(), "different backends"),
        };
        if refs > usize::try_from(t.max_backend_refs_per_route).unwrap_or(usize::MAX) {
            return Some(format!(
                "the route has {refs} {what}; at most {} per route are accepted",
                t.max_backend_refs_per_route
            ));
        }
        let used = self.per_namespace.get(ns).copied().unwrap_or(0);
        if used >= t.max_routes_per_namespace {
            return Some(format!(
                "namespace {ns} already has {used} older routes on Gateway {gateway}; at most {} per namespace are accepted",
                t.max_routes_per_namespace
            ));
        }
        let cost = objects + 1;
        let max = usize::try_from(t.max_snapshot_objects).unwrap_or(usize::MAX);
        if self.objects + cost > max {
            return Some(format!(
                "Gateway {gateway} would hold more than {max} snapshot objects; older routes keep their place"
            ));
        }
        let bytes = match backends {
            RouteBackends::L4(_) => 0,
            RouteBackends::Http(p) => p.bytes(),
        };
        let own = self.bytes.0.get(ns).copied().unwrap_or(0);
        let own = own.saturating_add(bytes);
        let all = self.bytes.1.saturating_add(bytes);
        for (sum, max, whose) in [
            (own, MAX_NAMESPACE_ROUTE_BYTES, format!("namespace {ns}")),
            (all, MAX_GATEWAY_ROUTE_BYTES, format!("Gateway {gateway}")),
        ] {
            if sum > max {
                return Some(format!(
                    "the routes of {whose} would take more than {max} bytes; older routes keep their place"
                ));
            }
        }
        self.bytes.0.insert(ns.clone(), own);
        self.bytes.1 = all;
        self.objects += cost;
        self.per_namespace.insert(ns.clone(), used + 1);
        None
    }
}

fn route_key(route: &RouteView) -> RouteKey {
    RouteKey {
        kind: route.kind,
        name: route.meta.key.clone(),
    }
}

#[cfg(test)]
mod tests;
