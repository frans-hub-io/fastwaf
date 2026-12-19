//! The pure, Kubernetes-free reconcile of one Gateway (§4.4).
//!
//! Track C owns this module and defines the fields of every type here except
//! [`GatewayPlan`], whose fields and [`plan_gateway`] are frozen.

use fastwaf_gw_model::ir::RouteKindIr;

/// A namespaced name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NsName {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
}

/// A route by kind and name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouteKey {
    /// Kind.
    pub kind: RouteKindIr,
    /// Namespace and name.
    pub name: NsName,
}

/// Everything the controller has observed that one plan may read.
#[derive(Clone, Debug, Default)]
pub struct GwWorld {}

/// GatewayClass status to write.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GatewayClassStatusPatch {}

/// Gateway status to write: conditions, listeners, addresses.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GatewayStatusPatch {}

/// One `status.parents[]` entry of a route.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RouteParentStatusPatch {}

/// The rendered data-plane objects: Deployment, Service, NetworkPolicy, PDB.
#[derive(Clone, Debug, Default)]
pub struct ProvisionSpec {}

/// The gateway objects of the Gateway's snapshot, before sealing.
#[derive(Clone, Debug, Default)]
pub struct GatewaySnapshotInput {}

/// One Kubernetes Event to emit.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EventSpec {}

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

/// Plans one Gateway.
pub fn plan_gateway(
    world: &GwWorld,
    gateway: &NsName,
    now: chrono::DateTime<chrono::Utc>,
) -> GatewayPlan {
    let _ = (world, gateway, now);
    todo!("track C: plan_gateway")
}
