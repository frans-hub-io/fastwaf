//! The pure, Kubernetes-free reconcile of one Gateway (§4.4, §5.2).
//!
//! [`plan_gateway`] reads a [`GwWorld`] (the watched objects as typed views plus what the
//! runtime observed about each data plane) and decides everything for one Gateway: the
//! GatewayClass, Gateway, listener and route status, the data-plane objects, the snapshot
//! objects and the events. It performs no I/O.
//!
//! Identifiers in the snapshot:
//!
//! - a listener id is `protocol << 16 | port` (TCP 1, TLS 2, UDP 3), so it stays the same for one
//!   `(port, protocol)` across snapshots and renames, and the proxy does not rebind. A TLS
//!   listener with a hostname adds `slot << 18`, where `slot` is `1 + fnv1a(hostname) mod
//!   16383`, probed upwards on a collision in hostname order, so several TLS listeners can
//!   share a port (contract amendment A2) and each keeps its id for one
//!   `(port, protocol, hostname)`;
//! - route ids follow age: lower id = older route (`creationTimestamp`, then namespace/name),
//!   which the proxy uses to break ties between equal TLS routes. A route's id is the seconds
//!   from 2020-01-01 to its creation, raised to one above the previous (older) route's id when
//!   that is taken, so an id changes only when routes created within the same few seconds
//!   appear or go.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

use fastwaf_core::{Digest, SnapshotError};
use fastwaf_gw_model::builder::{SealedSnapshot, SnapshotBuilder};
use fastwaf_gw_model::ids::{ListenerId, RouteId};
use fastwaf_gw_model::ir::{
    AuditIr, BackendIr, ClientAuth, ClientRulesIr, EndpointsIr, GatewayRefIr, GwPolicyIr,
    GwSettingsIr, GwTopologyIr, L4Protocol, ListenerIr, ListenerMode, ListenerTlsIr, MqttLimitsIr,
    MqttPolicyIr, NsNameIr, PolicyAction, ProtocolIr, RouteIr, RouteKindIr, TlsCertIr, TlsMode,
};
use fastwaf_snapshot::ObjectKind;
use serde_json::{Value, json};

use crate::DataPlaneTemplate;
use crate::model::{
    BrokerPolicyView, ClassView, FromNamespaces, GATEWAY_GROUP, GatewayView, GrantView,
    ListenerSpec, RouteView, SecretView, ServiceView, route_kind_name, route_kind_of,
};
pub use crate::provision::ProvisionSpec;
use crate::provision::{self, EgressTarget, ServingPort};
use crate::status::{Condition, find, reasons, types};
pub use crate::status::{
    GatewayClassStatusPatch, GatewayStatusPatch, ListenerStatusPatch, RouteParentStatusPatch,
};

/// The `controllerName` this controller implements.
pub const CONTROLLER_NAME: &str = "fastwaf.franshub.io/gateway";
/// `GatewayClass.status.supportedFeatures` (GW-23, plus `TLSRouteModeMixed` after the kind
/// conformance run of amendment A2), sorted.
pub const SUPPORTED_FEATURES: [&str; 7] = [
    "Gateway",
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
pub const RESERVED_PORTS: [u16; 2] = [provision::ADMIN_PORT, provision::SNAPSHOT_PORT];
/// Backend `appProtocol` that turns MQTT parsing on without a policy.
pub const MQTT_APP_PROTOCOL: &str = "mqtt";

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
    /// Random key of the current leadership; salts certificate objects (GW-18).
    pub salt_key: Vec<u8>,
    /// GatewayClasses by name.
    pub classes: BTreeMap<String, ClassView>,
    /// Gateways.
    pub gateways: BTreeMap<NsName, GatewayView>,
    /// TLSRoutes, TCPRoutes and UDPRoutes.
    pub routes: Vec<RouteView>,
    /// ReferenceGrants.
    pub grants: Vec<GrantView>,
    /// Services.
    pub services: BTreeMap<NsName, ServiceView>,
    /// Namespace labels by namespace.
    pub namespaces: BTreeMap<String, BTreeMap<String, String>>,
    /// `kubernetes.io/tls` Secrets of `gateway_namespaces`.
    pub secrets: BTreeMap<NsName, SecretView>,
    /// `FastWafBrokerPolicy` objects.
    pub policies: Vec<BrokerPolicyView>,
    /// Data-plane observations by Gateway.
    pub dataplanes: BTreeMap<NsName, DataPlaneObservation>,
}

impl GwWorld {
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

/// Pure, k8s-free: everything the controller decides for one Gateway.
#[derive(Clone, Debug)]
pub struct GatewayPlan {
    /// GatewayClass status, when this plan owns it.
    pub class_status: Option<GatewayClassStatusPatch>,
    /// Conditions, listeners[], addresses.
    pub gateway_status: GatewayStatusPatch,
    /// Status per route and parent.
    pub route_status: Vec<(RouteKey, Vec<RouteParentStatusPatch>)>,
    /// Deployment, Service, NetworkPolicy, PDB (rendered objects).
    pub provision: Option<ProvisionSpec>,
    /// `None` while the Gateway is not accepted.
    pub snapshot: Option<GatewaySnapshotInput>,
    /// Events to emit.
    pub events: Vec<EventSpec>,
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
    let accepted = if class.has_parameters {
        Condition::new(
            types::ACCEPTED,
            false,
            reasons::INVALID_PARAMETERS,
            "parametersRef is not supported",
            g,
        )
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
        None => 0,
    };
    ListenerId((p << 16) | u32::from(port))
}

/// Hostname slots of TLS listener ids: 14 bits above the protocol, 0 for no hostname.
const HOSTNAME_SLOTS: u32 = (1 << 14) - 1;

/// The id slot of a TLS listener hostname before collision probing (1..=16383).
pub fn hostname_slot(hostname: &str) -> u32 {
    let h = hostname.trim_end_matches('.').to_ascii_lowercase();
    let mut hash: u32 = 0x811c_9dc5;
    for b in h.bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    1 + hash % HOSTNAME_SLOTS
}

/// The id of a TLS listener with a hostname slot.
pub fn tls_listener_id(port: u16, slot: u32) -> ListenerId {
    ListenerId((slot << 18) | listener_id(port, Some(L4Protocol::Tls)).0)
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
    certs: Vec<TlsCertIr>,
    in_topology: bool,
    shadowed_by: Option<String>,
}

impl ListenerEval<'_> {
    fn programmable(&self) -> bool {
        self.accepted.status && self.resolved.status && self.conflict.is_none()
    }

    fn transport(&self) -> &'static str {
        match self.protocol {
            Some(L4Protocol::Udp) => "UDP",
            _ => "TCP",
        }
    }
}

fn eval_listeners<'a>(
    world: &GwWorld,
    gw: &'a GatewayView,
    events: &mut Vec<EventSpec>,
) -> Vec<ListenerEval<'a>> {
    let g = gw.meta.generation;
    let ns = &gw.meta.key.namespace;
    let mut out: Vec<ListenerEval<'a>> = Vec::with_capacity(gw.listeners.len());
    for l in &gw.listeners {
        let protocol = match l.protocol.as_str() {
            "TCP" => Some(L4Protocol::Tcp),
            "TLS" => Some(L4Protocol::Tls),
            "UDP" => Some(L4Protocol::Udp),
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
                    "protocol {} is not supported; supported: TCP, TLS, UDP",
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
                    "port {} is used by the data plane itself (9090 and 9444 are reserved)",
                    l.port
                ),
                g,
            );
        } else if protocol == Some(L4Protocol::Tls) {
            match l
                .tls
                .as_ref()
                .map(|t| t.mode.as_str())
                .unwrap_or("Terminate")
            {
                "Terminate" => tls_mode = Some(TlsMode::Terminate),
                "Passthrough" => tls_mode = Some(TlsMode::Passthrough),
                other => {
                    accepted = Condition::new(
                        types::ACCEPTED,
                        false,
                        reasons::UNSUPPORTED_VALUE,
                        format!("TLS mode {other} is not supported"),
                        g,
                    );
                }
            }
        }
        let supported = protocol.map(|p| match p {
            L4Protocol::Tls => RouteKindIr::Tls,
            L4Protocol::Tcp => RouteKindIr::Tcp,
            L4Protocol::Udp => RouteKindIr::Udp,
        });
        let mut kinds = Vec::new();
        let mut resolved = Condition::new(
            types::RESOLVED_REFS,
            true,
            reasons::RESOLVED_REFS,
            "all references resolved",
            g,
        );
        match (&l.kinds, supported) {
            (None, Some(k)) => kinds.push(k),
            (None, None) => {}
            (Some(listed), _) => {
                let mut invalid = Vec::new();
                for gk in listed {
                    let kind = (gk.group == GATEWAY_GROUP)
                        .then(|| route_kind_of(&gk.kind))
                        .flatten()
                        .filter(|k| Some(*k) == supported);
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
        let mut certs = Vec::new();
        if accepted.status && tls_mode == Some(TlsMode::Terminate) {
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
            for r in refs {
                let shown = format!("{}/{}", r.namespace, r.name);
                if !(r.group.is_empty() && r.kind == "Secret") {
                    problems.push((
                        reasons::INVALID_CERTIFICATE_REF,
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
                        reasons::INVALID_CERTIFICATE_REF,
                        format!("{shown}: namespace {ns} is not in gateway.namespaces, so the controller cannot read its Secrets"),
                    ));
                } else {
                    match world
                        .secrets
                        .get(&NsName::new(r.namespace.clone(), r.name.clone()))
                    {
                        None => problems.push((
                            reasons::INVALID_CERTIFICATE_REF,
                            format!("{shown}: Secret not found (or not of type kubernetes.io/tls)"),
                        )),
                        Some(s) => match crate::certs::certificate(s, &world.salt_key) {
                            Ok(c) => certs.push(c),
                            Err(e) => problems
                                .push((reasons::INVALID_CERTIFICATE_REF, format!("{shown}: {e}"))),
                        },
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
        let protocols: BTreeSet<&str> = members
            .iter()
            .map(|i| out[*i].spec.protocol.as_str())
            .collect();
        if protocols.len() > 1 {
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
        let tls = protocols.len() == 1 && protocols.contains("TLS");
        if tls {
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
                out[i].id = tls_listener_id(u16::try_from(out[i].spec.port).unwrap_or(0), slot);
            }
        }
        let mut first: Option<usize> = None;
        for i in members {
            if !out[*i].programmable() {
                continue;
            }
            if tls {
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
    out
}

fn namespace_allowed(world: &GwWorld, gw: &GatewayView, l: &ListenerSpec, route_ns: &str) -> bool {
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
}

fn resolve_backends<'a>(
    world: &'a GwWorld,
    route: &RouteView,
) -> (Condition, Vec<ResolvedBackend<'a>>) {
    let g = route.meta.generation;
    let mut problems: Vec<(&'static str, String)> = Vec::new();
    let mut out = Vec::new();
    for b in &route.backends {
        let shown = format!("{}/{}", b.namespace, b.name);
        let unresolved = ResolvedBackend {
            service: None,
            namespace: b.namespace.clone(),
            name: b.name.clone(),
            port: b.port.unwrap_or(0),
            weight: b.weight,
        };
        if !(b.group.is_empty() && b.kind == "Service") {
            problems.push((
                reasons::INVALID_KIND,
                format!(
                    "{shown}: backend kind {}/{} is not supported",
                    b.group, b.kind
                ),
            ));
            out.push(unresolved);
            continue;
        }
        if b.namespace != route.meta.key.namespace
            && !world.grants.iter().any(|gr| {
                gr.namespace == b.namespace
                    && gr.permits(
                        (
                            GATEWAY_GROUP,
                            route_kind_name(route.kind),
                            &route.meta.key.namespace,
                        ),
                        "",
                        "Service",
                        &b.name,
                    )
            })
        {
            problems.push((
                reasons::REF_NOT_PERMITTED,
                format!("{shown}: no ReferenceGrant allows this reference"),
            ));
            out.push(unresolved);
            continue;
        }
        let Some(svc) = world
            .services
            .get(&NsName::new(b.namespace.clone(), b.name.clone()))
        else {
            problems.push((
                reasons::BACKEND_NOT_FOUND,
                format!("{shown}: Service not found"),
            ));
            out.push(unresolved);
            continue;
        };
        let Some(port) = b.port else {
            problems.push((
                reasons::BACKEND_NOT_FOUND,
                format!("{shown}: port is required"),
            ));
            out.push(unresolved);
            continue;
        };
        if !svc.ports.iter().any(|p| p.port == port) {
            problems.push((
                reasons::BACKEND_NOT_FOUND,
                format!("{shown}: the Service has no port {port}"),
            ));
            out.push(unresolved);
            continue;
        }
        if svc.headless() {
            problems.push((
                reasons::UNSUPPORTED_VALUE,
                format!("{shown}: headless Services are not supported"),
            ));
            out.push(unresolved);
            continue;
        }
        out.push(ResolvedBackend {
            service: Some(svc),
            ..unresolved
        });
    }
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
    let p: MqttPolicyIr = serde_json::from_value(base).map_err(|e| e.to_string())?;
    if p.max_qos > 2 {
        return Err("maxQos must be 0, 1 or 2".into());
    }
    Ok(p)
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
    }
}

#[derive(Default)]
struct Objects {
    builder: SnapshotBuilder,
    digests: BTreeSet<Digest>,
}

impl Objects {
    fn add<T: serde::Serialize>(
        &mut self,
        kind: ObjectKind,
        value: &T,
    ) -> Result<Digest, SnapshotError> {
        let d = self.builder.add(kind, value)?;
        self.digests.insert(d);
        Ok(d)
    }
}

struct Attachment {
    listeners: Vec<usize>,
    hostnames: BTreeSet<String>,
}

fn empty_plan(class_status: Option<GatewayClassStatusPatch>) -> GatewayPlan {
    GatewayPlan {
        class_status,
        gateway_status: GatewayStatusPatch::default(),
        route_status: Vec::new(),
        provision: None,
        snapshot: None,
        events: Vec::new(),
    }
}

/// Plans one Gateway.
pub fn plan_gateway(
    world: &GwWorld,
    gateway: &NsName,
    now: chrono::DateTime<chrono::Utc>,
) -> GatewayPlan {
    let _ = now;
    let Some(gw) = world.gateways.get(gateway) else {
        return empty_plan(None);
    };
    let class_status = plan_class(world, &gw.class);
    let Some(class_patch) = class_status.clone() else {
        return empty_plan(None);
    };
    let g = gw.meta.generation;
    let mut events = Vec::new();
    let mut listeners = eval_listeners(world, gw, &mut events);
    let class_accepted = find(&class_patch.conditions, types::ACCEPTED).is_some_and(|c| c.status);
    let any_listener = listeners.iter().any(|l| l.accepted.status);
    let all_listeners = listeners.iter().all(|l| l.accepted.status);
    let accepted = if !class_accepted {
        Condition::new(
            types::ACCEPTED,
            false,
            reasons::PENDING,
            format!("GatewayClass {} is not accepted", gw.class),
            g,
        )
    } else if gw.has_addresses {
        Condition::new(
            types::ACCEPTED,
            false,
            reasons::UNSUPPORTED_ADDRESS,
            "spec.addresses is not supported; addresses come from the provisioned Service",
            g,
        )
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

    let mut routes: Vec<&RouteView> = world.routes.iter().collect();
    routes.sort_by(|a, b| {
        a.meta
            .age_key()
            .cmp(&b.meta.age_key())
            .then(a.kind.cmp(&b.kind))
    });
    let mut route_status = Vec::new();
    let mut attachments: Vec<(&RouteView, Attachment, Vec<ResolvedBackend<'_>>)> = Vec::new();
    let mut attached_count = vec![0i32; listeners.len()];
    for route in &routes {
        let refs: Vec<_> = route
            .parent_refs
            .iter()
            .filter(|p| {
                p.group == GATEWAY_GROUP
                    && p.kind == "Gateway"
                    && p.namespace == gateway.namespace
                    && p.name == gateway.name
            })
            .collect();
        if refs.is_empty() {
            continue;
        }
        let rg = route.meta.generation;
        let (resolved, backends) = resolve_backends(world, route);
        let mut parents = Vec::new();
        let mut attachment = Attachment {
            listeners: Vec::new(),
            hostnames: BTreeSet::new(),
        };
        for p in refs {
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
                    for i in allowed {
                        let l = &listeners[i];
                        if route.kind == RouteKindIr::Tls {
                            let hosts: Vec<String> = route
                                .hostnames
                                .iter()
                                .filter_map(|h| intersect_hostname(l.spec.hostname.as_deref(), h))
                                .collect();
                            if hosts.is_empty() {
                                continue;
                            }
                            attachment.hostnames.extend(hosts);
                        }
                        matched.push(i);
                    }
                    if matched.is_empty() {
                        Condition::new(
                            types::ACCEPTED,
                            false,
                            reasons::NO_MATCHING_LISTENER_HOSTNAME,
                            "no route hostname intersects a listener hostname",
                            rg,
                        )
                    } else {
                        for i in matched {
                            if !attachment.listeners.contains(&i) {
                                attachment.listeners.push(i);
                            }
                        }
                        Condition::new(
                            types::ACCEPTED,
                            true,
                            reasons::ACCEPTED,
                            "route accepted",
                            rg,
                        )
                    }
                }
            };
            parents.push(RouteParentStatusPatch {
                parent_ref: p.raw.clone(),
                conditions: vec![cond, resolved.clone()],
            });
        }
        for i in &attachment.listeners {
            attached_count[*i] += 1;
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

    let obs = world.dataplanes.get(gateway).cloned().unwrap_or_default();
    let mut snapshot = None;
    let mut provision = None;
    if accepted.status {
        let mut builder = Objects::default();
        let mut problems = Vec::new();
        let mut listener_irs = Vec::new();
        for l in listeners.iter().filter(|l| l.in_topology) {
            let tls = match l.tls_mode {
                Some(mode) => {
                    let mut digests = Vec::new();
                    for c in &l.certs {
                        match builder.add(ObjectKind::GwTlsCert, c) {
                            Ok(d) => digests.push(d),
                            Err(e) => problems.push(e.to_string()),
                        }
                    }
                    Some(ListenerTlsIr {
                        mode,
                        certificates: digests,
                        client_ca: None,
                        client_sans: Vec::new(),
                        client_auth: ClientAuth::None,
                    })
                }
                None => None,
            };
            listener_irs.push(ListenerIr {
                id: l.id,
                name: l.spec.name.clone(),
                port: u16::try_from(l.spec.port).unwrap_or(0),
                protocol: l.protocol.unwrap_or(L4Protocol::Tcp),
                hostname: if l.protocol == Some(L4Protocol::Tls) {
                    l.spec.hostname.clone()
                } else {
                    None
                },
                tls,
                mode: ListenerMode::Enforce,
                override_until: None,
                limits: world.dataplane.listener_limits.clone(),
            });
        }
        listener_irs.sort_by_key(|l| l.id);
        let mut taken: BTreeSet<usize> = BTreeSet::new();
        let mut previous_route: Option<u32> = None;
        let mut route_irs = Vec::new();
        let mut egress = Vec::new();
        for (route, att, backends) in &attachments {
            let mut ids = Vec::new();
            for i in &att.listeners {
                let l = &listeners[*i];
                if !l.in_topology {
                    continue;
                }
                if route.kind != RouteKindIr::Tls && !taken.insert(*i) {
                    continue;
                }
                ids.push(l.id);
            }
            if ids.is_empty() {
                continue;
            }
            ids.sort();
            let raw = route_id(route.meta.created, previous_route);
            previous_route = Some(raw);
            let id = RouteId(raw);
            let mut backend_irs = Vec::new();
            for b in backends {
                let addresses: Vec<SocketAddr> = b
                    .service
                    .iter()
                    .flat_map(|svc| svc.cluster_ips.iter())
                    .filter_map(|ip| ip.parse::<IpAddr>().ok())
                    .filter_map(|ip| Some(SocketAddr::new(ip, u16::try_from(b.port).ok()?)))
                    .collect();
                if let Some(svc) = b.service
                    && !addresses.is_empty()
                {
                    egress.push(EgressTarget {
                        service: svc.clone(),
                        port: b.port,
                    });
                }
                let ep = EndpointsIr {
                    service: NsNameIr {
                        namespace: b.namespace.clone(),
                        name: b.name.clone(),
                    },
                    port: u16::try_from(b.port).unwrap_or(0),
                    addresses,
                };
                match builder.add(ObjectKind::GwEndpoints, &ep) {
                    Ok(d) => backend_irs.push(BackendIr {
                        endpoints: d,
                        weight: b.weight.min(fastwaf_gw_model::ir::MAX_WEIGHT),
                    }),
                    Err(e) => problems.push(e.to_string()),
                }
            }
            let passthrough = ids.iter().any(|lid| {
                listeners.iter().any(|l| {
                    l.in_topology && l.id == *lid && l.tls_mode == Some(TlsMode::Passthrough)
                })
            });
            let mut protocol = None;
            if route.kind != RouteKindIr::Udp && !passthrough {
                let policy = world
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
                    .min_by(|a, b| a.meta.age_key().cmp(&b.meta.age_key()));
                let ir = match policy {
                    Some(p) => match mqtt_policy(&p.mqtt, false) {
                        Ok(ir) => Some(ir),
                        Err(e) => {
                            events.push(EventSpec {
                                warning: true,
                                kind: "FastWafBrokerPolicy".into(),
                                object: p.meta.key.clone(),
                                reason: "Invalid".into(),
                                note: format!("spec.mqtt: {e}"),
                            });
                            None
                        }
                    },
                    None => backends
                        .iter()
                        .any(|b| {
                            b.service.is_some_and(|svc| {
                                svc.ports.iter().any(|p| {
                                    p.port == b.port
                                        && p.app_protocol.as_deref() == Some(MQTT_APP_PROTOCOL)
                                })
                            })
                        })
                        .then(default_mqtt_policy),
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
            route_irs.push(RouteIr {
                id,
                kind: route.kind,
                namespace: route.meta.key.namespace.clone(),
                name: route.meta.key.name.clone(),
                listeners: ids,
                hostnames: if route.kind == RouteKindIr::Tls {
                    att.hostnames.iter().cloned().collect()
                } else {
                    Vec::new()
                },
                backends: backend_irs,
                protocol,
            });
        }
        route_irs.sort_by_key(|r| r.id);
        let mut settings = GwSettingsIr::new(GatewayRefIr {
            namespace: gateway.namespace.clone(),
            name: gateway.name.clone(),
            uid: gw.meta.uid.clone(),
            generation: g,
        });
        settings.budget = world.dataplane.budget.clone();
        settings.drain = world.dataplane.drain.clone();
        settings.udp = world.dataplane.udp.clone();
        let topology = GwTopologyIr {
            listeners: listener_irs,
            routes: route_irs,
        };
        match (
            builder.add(ObjectKind::GwSettings, &settings),
            builder.add(ObjectKind::GwTopology, &topology),
        ) {
            (Ok(s), Ok(t)) if problems.is_empty() => {
                let serving: Vec<ServingPort> = topology
                    .listeners
                    .iter()
                    .map(|l| ServingPort {
                        port: l.port,
                        protocol: if l.protocol == L4Protocol::Udp {
                            "UDP"
                        } else {
                            "TCP"
                        },
                    })
                    .collect();
                if !serving.is_empty() {
                    provision = Some(provision::render(
                        gateway,
                        &world.controller_namespace,
                        &world.dataplane,
                        &serving,
                        &egress,
                    ));
                }
                snapshot = Some(GatewaySnapshotInput {
                    settings,
                    topology,
                    settings_digest: s,
                    topology_digest: t,
                    builder: builder.builder,
                    digests: builder.digests,
                });
            }
            (s, t) => {
                problems.extend(s.err().map(|e| e.to_string()));
                problems.extend(t.err().map(|e| e.to_string()));
                events.push(EventSpec {
                    warning: true,
                    kind: "Gateway".into(),
                    object: gateway.clone(),
                    reason: "SnapshotInvalid".into(),
                    note: problems.join("; "),
                });
            }
        }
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
    } else if snapshot.is_none() {
        Condition::new(
            types::PROGRAMMED,
            false,
            reasons::INVALID,
            "the Gateway's snapshot cannot be built",
            g,
        )
    } else if provision.is_none() {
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
        .map(|(l, attached)| {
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
            let lp = if !l.programmable() {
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
                    format!("listener {first} already serves this port: TCP and UDP listeners have no hostname, so only TLS listeners can share a port"),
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
            ListenerStatusPatch {
                name: l.spec.name.clone(),
                supported_kinds: l
                    .kinds
                    .iter()
                    .map(|k| route_kind_name(*k).to_owned())
                    .collect(),
                attached_routes: attached,
                conditions: vec![l.accepted.clone(), l.resolved.clone(), conflicted, lp],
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
        events,
    }
}

#[cfg(test)]
mod tests;
