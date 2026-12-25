//! Status values the controller writes, and the merge with the current status: condition
//! `lastTransitionTime` changes only when the status changes, conditions of other types are
//! kept, and `status.parents[]` entries of other controllers are kept.

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};

/// Condition types.
pub mod types {
    /// `Accepted`.
    pub const ACCEPTED: &str = "Accepted";
    /// `Programmed`.
    pub const PROGRAMMED: &str = "Programmed";
    /// `ResolvedRefs`.
    pub const RESOLVED_REFS: &str = "ResolvedRefs";
    /// `PartiallyInvalid` (route parent), only ever `True`: some rules are not served.
    pub const PARTIALLY_INVALID: &str = "PartiallyInvalid";
    /// `Conflicted`.
    pub const CONFLICTED: &str = "Conflicted";
    /// `SupportedVersion` (GatewayClass).
    pub const SUPPORTED_VERSION: &str = "SupportedVersion";
    /// `fastwaf.franshub.io/Override` (listener): a `FastWafListenerOverride` is in force.
    pub const OVERRIDE: &str = "fastwaf.franshub.io/Override";
    /// `fastwaf.franshub.io/PolicyAttached` (route parent): how MQTT inspection is configured.
    pub const POLICY_ATTACHED: &str = "fastwaf.franshub.io/PolicyAttached";
}

/// Condition reasons.
pub mod reasons {
    /// `Accepted`.
    pub const ACCEPTED: &str = "Accepted";
    /// `Programmed`.
    pub const PROGRAMMED: &str = "Programmed";
    /// `ResolvedRefs`.
    pub const RESOLVED_REFS: &str = "ResolvedRefs";
    /// `Pending`.
    pub const PENDING: &str = "Pending";
    /// `Invalid`.
    pub const INVALID: &str = "Invalid";
    /// `InvalidParameters`.
    pub const INVALID_PARAMETERS: &str = "InvalidParameters";
    /// `SupportedVersion`.
    pub const SUPPORTED_VERSION: &str = "SupportedVersion";
    /// `UnsupportedVersion`.
    pub const UNSUPPORTED_VERSION: &str = "UnsupportedVersion";
    /// `ListenersNotValid`.
    pub const LISTENERS_NOT_VALID: &str = "ListenersNotValid";
    /// `UnsupportedAddress`.
    pub const UNSUPPORTED_ADDRESS: &str = "UnsupportedAddress";
    /// `AddressNotAssigned`.
    pub const ADDRESS_NOT_ASSIGNED: &str = "AddressNotAssigned";
    /// `UnsupportedProtocol`.
    pub const UNSUPPORTED_PROTOCOL: &str = "UnsupportedProtocol";
    /// `PortUnavailable`.
    pub const PORT_UNAVAILABLE: &str = "PortUnavailable";
    /// `UnsupportedValue`.
    pub const UNSUPPORTED_VALUE: &str = "UnsupportedValue";
    /// `IncompatibleFilters` (route): a rule combines filters that exclude each other.
    pub const INCOMPATIBLE_FILTERS: &str = "IncompatibleFilters";
    /// `NoConflicts`.
    pub const NO_CONFLICTS: &str = "NoConflicts";
    /// `ProtocolConflict`.
    pub const PROTOCOL_CONFLICT: &str = "ProtocolConflict";
    /// `HostnameConflict`.
    pub const HOSTNAME_CONFLICT: &str = "HostnameConflict";
    /// `InvalidCertificateRef`.
    pub const INVALID_CERTIFICATE_REF: &str = "InvalidCertificateRef";
    /// `InvalidCACertificateRef`.
    pub const INVALID_CA_CERTIFICATE_REF: &str = "InvalidCACertificateRef";
    /// `InvalidCACertificateKind`.
    pub const INVALID_CA_CERTIFICATE_KIND: &str = "InvalidCACertificateKind";
    /// `NoValidCACertificate`.
    pub const NO_VALID_CA_CERTIFICATE: &str = "NoValidCACertificate";
    /// `ReferenceOutdated` (event): a certificate or client CA in use may be older than the
    /// object it comes from.
    pub const REFERENCE_OUTDATED: &str = "ReferenceOutdated";
    /// `InvalidSecretRef`.
    pub const INVALID_SECRET_REF: &str = "InvalidSecretRef";
    /// `RefNotPermitted`.
    pub const REF_NOT_PERMITTED: &str = "RefNotPermitted";
    /// `InvalidRouteKinds`.
    pub const INVALID_ROUTE_KINDS: &str = "InvalidRouteKinds";
    /// `NotAllowedByListeners`.
    pub const NOT_ALLOWED_BY_LISTENERS: &str = "NotAllowedByListeners";
    /// `NoMatchingListenerHostname`.
    pub const NO_MATCHING_LISTENER_HOSTNAME: &str = "NoMatchingListenerHostname";
    /// `NoMatchingParent`.
    pub const NO_MATCHING_PARENT: &str = "NoMatchingParent";
    /// `BackendNotFound`.
    pub const BACKEND_NOT_FOUND: &str = "BackendNotFound";
    /// `InvalidKind`.
    pub const INVALID_KIND: &str = "InvalidKind";
    /// `TargetNotFound` (policies and overrides).
    pub const TARGET_NOT_FOUND: &str = "TargetNotFound";
    /// `Conflicted` (policies, overrides and routes): an older object has the same target, or
    /// an older route of the other HTTP kind has the same hostname.
    pub const CONFLICTED: &str = "Conflicted";
    /// `Expired` (overrides).
    pub const EXPIRED: &str = "Expired";
    /// `NotInspectable` (broker policies on Passthrough routes).
    pub const NOT_INSPECTABLE: &str = "NotInspectable";
    /// `OverrideActive` (listener `fastwaf.franshub.io/Override=True`).
    pub const OVERRIDE_ACTIVE: &str = "OverrideActive";
    /// `Attached` (route `fastwaf.franshub.io/PolicyAttached=True`).
    pub const ATTACHED: &str = "Attached";
    /// `AppProtocol` (route `fastwaf.franshub.io/PolicyAttached=False`: parsed because of the
    /// backend's `appProtocol: mqtt`, with the default allow policy).
    pub const APP_PROTOCOL: &str = "AppProtocol";
    /// `NamespaceNotAllowed` (Gateway `Accepted=False`: the controller's settings do not admit
    /// Gateways of the class in this namespace).
    pub const NAMESPACE_NOT_ALLOWED: &str = "NamespaceNotAllowed";
    /// `LimitExceeded` (Gateway or route `Accepted=False`: over a platform budget).
    pub const LIMIT_EXCEEDED: &str = "LimitExceeded";
    /// `NameInUse` (Gateway `Programmed=False`: a data-plane object with the Gateway's name
    /// belongs to another Gateway).
    pub const NAME_IN_USE: &str = "NameInUse";
}

/// One condition, without its transition time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    /// `type`.
    pub type_: String,
    /// `status`.
    pub status: bool,
    /// `reason`.
    pub reason: String,
    /// `message`.
    pub message: String,
    /// `observedGeneration`.
    pub observed_generation: i64,
}

impl Condition {
    /// A condition.
    pub fn new(
        type_: &str,
        status: bool,
        reason: &str,
        message: impl Into<String>,
        observed_generation: i64,
    ) -> Self {
        Condition {
            type_: type_.to_owned(),
            status,
            reason: reason.to_owned(),
            message: message.into(),
            observed_generation,
        }
    }

    fn status_str(&self) -> &'static str {
        if self.status { "True" } else { "False" }
    }
}

/// Finds a condition by type.
pub fn find<'a>(conditions: &'a [Condition], type_: &str) -> Option<&'a Condition> {
    conditions.iter().find(|c| c.type_ == type_)
}

fn time(now: DateTime<Utc>) -> String {
    now.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Merges `ours` into the `existing` condition list: our types are replaced (keeping
/// `lastTransitionTime` when the status is unchanged), types in `owned` that we no longer set
/// are dropped, other types are kept. Our conditions come first, in our order.
pub fn merge_conditions(
    existing: Option<&Value>,
    ours: &[Condition],
    owned: &[&str],
    now: DateTime<Utc>,
) -> Value {
    let existing: &[Value] = existing
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut out = Vec::with_capacity(ours.len() + existing.len());
    for c in ours {
        let previous = existing
            .iter()
            .find(|e| e.get("type").and_then(Value::as_str) == Some(c.type_.as_str()));
        let transition = previous
            .filter(|p| p.get("status").and_then(Value::as_str) == Some(c.status_str()))
            .and_then(|p| p.get("lastTransitionTime").cloned())
            .unwrap_or_else(|| Value::from(time(now)));
        out.push(json!({
            "type": c.type_,
            "status": c.status_str(),
            "reason": c.reason,
            "message": truncate(&c.message, 32_768),
            "observedGeneration": c.observed_generation,
            "lastTransitionTime": transition,
        }));
    }
    for e in existing {
        let Some(t) = e.get("type").and_then(Value::as_str) else {
            continue;
        };
        if ours.iter().any(|c| c.type_ == t) || owned.contains(&t) {
            continue;
        }
        out.push(e.clone());
    }
    Value::Array(out)
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// GatewayClass status to write.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GatewayClassStatusPatch {
    /// Class name.
    pub name: String,
    /// Conditions.
    pub conditions: Vec<Condition>,
    /// `status.supportedFeatures` names, sorted.
    pub supported_features: Vec<String>,
}

impl GatewayClassStatusPatch {
    /// The full status, merged with `current`.
    pub fn render(&self, current: &Value, now: DateTime<Utc>) -> Value {
        let mut status = current.as_object().cloned().unwrap_or_default();
        status.insert(
            "conditions".into(),
            merge_conditions(
                current.get("conditions"),
                &self.conditions,
                &[types::ACCEPTED, types::SUPPORTED_VERSION],
                now,
            ),
        );
        status.insert(
            "supportedFeatures".into(),
            Value::Array(
                self.supported_features
                    .iter()
                    .map(|f| json!({ "name": f }))
                    .collect(),
            ),
        );
        Value::Object(status)
    }
}

/// One listener status.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ListenerStatusPatch {
    /// Listener name.
    pub name: String,
    /// `supportedKinds` (route kind names, Gateway API group).
    pub supported_kinds: Vec<String>,
    /// `attachedRoutes`.
    pub attached_routes: i32,
    /// Conditions.
    pub conditions: Vec<Condition>,
}

/// Gateway status to write: conditions, listeners, addresses.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GatewayStatusPatch {
    /// Conditions.
    pub conditions: Vec<Condition>,
    /// Listener statuses, in spec order.
    pub listeners: Vec<ListenerStatusPatch>,
    /// `status.addresses`: `(type, value)`.
    pub addresses: Vec<(String, String)>,
}

const GATEWAY_OWNED: [&str; 2] = [types::ACCEPTED, types::PROGRAMMED];
const LISTENER_OWNED: [&str; 5] = [
    types::ACCEPTED,
    types::PROGRAMMED,
    types::RESOLVED_REFS,
    types::CONFLICTED,
    types::OVERRIDE,
];

impl GatewayStatusPatch {
    /// The full status, merged with `current`.
    pub fn render(&self, current: &Value, now: DateTime<Utc>) -> Value {
        let mut status = current.as_object().cloned().unwrap_or_default();
        status.insert(
            "conditions".into(),
            merge_conditions(
                current.get("conditions"),
                &self.conditions,
                &GATEWAY_OWNED,
                now,
            ),
        );
        let previous: &[Value] = current
            .get("listeners")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let listeners: Vec<Value> = self
            .listeners
            .iter()
            .map(|l| {
                let prev = previous
                    .iter()
                    .find(|p| p.get("name").and_then(Value::as_str) == Some(l.name.as_str()));
                json!({
                    "name": l.name,
                    "supportedKinds": l.supported_kinds.iter().map(|k| json!({"group": crate::model::GATEWAY_GROUP, "kind": k})).collect::<Vec<_>>(),
                    "attachedRoutes": l.attached_routes,
                    "conditions": merge_conditions(prev.and_then(|p| p.get("conditions")), &l.conditions, &LISTENER_OWNED, now),
                })
            })
            .collect();
        status.insert("listeners".into(), Value::Array(listeners));
        if self.addresses.is_empty() {
            status.remove("addresses");
        } else {
            status.insert(
                "addresses".into(),
                Value::Array(
                    self.addresses
                        .iter()
                        .map(|(t, v)| json!({"type": t, "value": v}))
                        .collect(),
                ),
            );
        }
        Value::Object(status)
    }
}

/// One `status.parents[]` entry of a route.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RouteParentStatusPatch {
    /// The parentRef as written in the route spec.
    pub parent_ref: Value,
    /// Conditions.
    pub conditions: Vec<Condition>,
}

const ROUTE_OWNED: [&str; 4] = [
    types::ACCEPTED,
    types::RESOLVED_REFS,
    types::PARTIALLY_INVALID,
    types::POLICY_ATTACHED,
];

/// Status of a `FastWafBrokerPolicy`, `FastWafListenerPolicy` or `FastWafListenerOverride`:
/// `status.conditions` (only `Accepted` is ours; other condition types are kept).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PolicyStatusPatch {
    /// Conditions.
    pub conditions: Vec<Condition>,
}

impl PolicyStatusPatch {
    /// The full status, merged with `current`.
    pub fn render(&self, current: &Value, now: DateTime<Utc>) -> Value {
        let mut status = current.as_object().cloned().unwrap_or_default();
        status.insert(
            "conditions".into(),
            merge_conditions(
                current.get("conditions"),
                &self.conditions,
                &[types::ACCEPTED],
                now,
            ),
        );
        Value::Object(status)
    }
}

/// Entries one policy may have in `status.ancestors[]` (Gateway API).
const MAX_ANCESTORS: usize = 16;
const ANCESTOR_OWNED: [&str; 2] = [types::ACCEPTED, types::RESOLVED_REFS];

/// The full status of a `BackendTLSPolicy`: `status.ancestors[]` entries of other controllers
/// from `current`, then ours: one per Gateway (reference and conditions). An empty list removes
/// ours. The API allows 16 entries; ours take the room the others leave.
pub fn render_ancestor_status(
    current: &Value,
    controller_name: &str,
    ours: &[(Value, Vec<Condition>)],
    now: DateTime<Utc>,
) -> Value {
    let mut status = current.as_object().cloned().unwrap_or_default();
    let previous: &[Value] = current
        .get("ancestors")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let is_ours =
        |a: &&Value| a.get("controllerName").and_then(Value::as_str) == Some(controller_name);
    let mut ancestors: Vec<Value> = previous.iter().filter(|a| !is_ours(a)).cloned().collect();
    for (ancestor, conditions) in ours {
        if ancestors.len() >= MAX_ANCESTORS {
            break;
        }
        let before = previous.iter().filter(is_ours).find(|a| {
            a.get("ancestorRef")
                .is_some_and(|r| same_parent(r, ancestor))
        });
        ancestors.push(json!({
            "ancestorRef": ancestor,
            "controllerName": controller_name,
            "conditions": merge_conditions(before.and_then(|b| b.get("conditions")), conditions, &ANCESTOR_OWNED, now),
        }));
    }
    status.insert("ancestors".into(), Value::Array(ancestors));
    Value::Object(status)
}

fn same_parent(a: &Value, b: &Value) -> bool {
    let norm = |v: &Value| -> Map<String, Value> {
        let mut m = v.as_object().cloned().unwrap_or_default();
        m.retain(|_, v| !v.is_null());
        m
    };
    norm(a) == norm(b)
}

/// The full route status: entries of other controllers from `current`, then ours (`ours` is
/// every entry this controller wants on the route; an empty list removes ours).
pub fn render_route_status(
    current: &Value,
    controller_name: &str,
    ours: &[RouteParentStatusPatch],
    now: DateTime<Utc>,
) -> Value {
    let mut status = current.as_object().cloned().unwrap_or_default();
    let previous: &[Value] = current
        .get("parents")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut parents: Vec<Value> = previous
        .iter()
        .filter(|p| p.get("controllerName").and_then(Value::as_str) != Some(controller_name))
        .cloned()
        .collect();
    for o in ours {
        let prev = previous.iter().find(|p| {
            p.get("controllerName").and_then(Value::as_str) == Some(controller_name)
                && p.get("parentRef")
                    .is_some_and(|r| same_parent(r, &o.parent_ref))
        });
        parents.push(json!({
            "parentRef": o.parent_ref,
            "controllerName": controller_name,
            "conditions": merge_conditions(prev.and_then(|p| p.get("conditions")), &o.conditions, &ROUTE_OWNED, now),
        }));
    }
    status.insert("parents".into(), Value::Array(parents));
    Value::Object(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn transition_time_is_kept_while_the_status_holds() {
        let first = merge_conditions(
            None,
            &[Condition::new("Accepted", true, "Accepted", "", 1)],
            &[],
            t("2026-01-01T00:00:00Z"),
        );
        let same = merge_conditions(
            Some(&first),
            &[Condition::new(
                "Accepted",
                true,
                "Accepted",
                "new message",
                2,
            )],
            &[],
            t("2026-01-02T00:00:00Z"),
        );
        assert_eq!(same[0]["lastTransitionTime"], "2026-01-01T00:00:00Z");
        assert_eq!(same[0]["observedGeneration"], 2);
        let flipped = merge_conditions(
            Some(&same),
            &[Condition::new("Accepted", false, "Invalid", "", 2)],
            &[],
            t("2026-01-03T00:00:00Z"),
        );
        assert_eq!(flipped[0]["lastTransitionTime"], "2026-01-03T00:00:00Z");
    }

    #[test]
    fn foreign_conditions_stay_and_owned_ones_go() {
        let existing = json!([
            {"type": "example.com/Custom", "status": "True"},
            {"type": "Programmed", "status": "True"}
        ]);
        let merged = merge_conditions(
            Some(&existing),
            &[Condition::new("Accepted", true, "Accepted", "", 1)],
            &["Programmed"],
            t("2026-01-01T00:00:00Z"),
        );
        let types: Vec<&str> = merged
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["type"].as_str().unwrap())
            .collect();
        assert_eq!(types, ["Accepted", "example.com/Custom"]);
    }

    #[test]
    fn route_parents_of_other_controllers_are_kept() {
        let current = json!({"parents": [
            {"controllerName": "example.com/other", "parentRef": {"name": "a"}, "conditions": []},
            {"controllerName": "fastwaf.franshub.io/gateway", "parentRef": {"name": "gone"}, "conditions": []}
        ]});
        let out = render_route_status(
            &current,
            "fastwaf.franshub.io/gateway",
            &[RouteParentStatusPatch {
                parent_ref: json!({"name": "gw"}),
                conditions: vec![Condition::new("Accepted", true, "Accepted", "", 1)],
            }],
            t("2026-01-01T00:00:00Z"),
        );
        let parents = out["parents"].as_array().unwrap();
        assert_eq!(parents.len(), 2);
        assert_eq!(parents[0]["controllerName"], "example.com/other");
        assert_eq!(parents[1]["parentRef"]["name"], "gw");
    }

    #[test]
    fn ancestors_of_other_controllers_are_kept() {
        let theirs = |i: usize| json!({"ancestorRef": {"name": format!("gw{i}")}, "controllerName": "example.com/other", "conditions": []});
        let gw = |name: &str| json!({"group": "gateway.networking.k8s.io", "kind": "Gateway", "namespace": "app", "name": name});
        let accepted = vec![Condition::new(types::ACCEPTED, true, "Accepted", "", 1)];
        let now = DateTime::parse_from_rfc3339("2026-12-19T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let ours = [(gw("a"), accepted.clone()), (gw("b"), accepted)];
        let first = render_ancestor_status(&json!({"ancestors": [theirs(0)]}), "me", &ours, now);
        assert_eq!(first["ancestors"].as_array().unwrap().len(), 3);
        let later = now + chrono::Duration::hours(1);
        assert_eq!(
            render_ancestor_status(&first, "me", &ours, later),
            first,
            "nothing changed"
        );
        let removed = render_ancestor_status(&first, "me", &[], later);
        assert_eq!(removed["ancestors"], json!([theirs(0)]));
        let full: Vec<Value> = (0..15).map(theirs).collect();
        let full = render_ancestor_status(&json!({"ancestors": full}), "me", &ours, now);
        assert_eq!(full["ancestors"].as_array().unwrap().len(), 16);
    }
}
