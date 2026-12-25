//! RBAC of the gateway controller (§5.3), printed by `fastwaf gateway rbac` and rendered the
//! same way by the chart (`templates/gateway-rbac.yaml`).
//!
//! | Object | Scope | What |
//! |---|---|---|
//! | ClusterRole `fastwaf-gateway-controller` | cluster | Gateway API kinds (read) and their status, Services, Namespaces and EndpointSlices (read; Namespaces as metadata only), the seven Gateway API CRDs by name (`get`, bundle version), the FastWAF gateway policy and override kinds (read) and their status, `FastWafProxyConfig` (read), events |
//! | Role `fastwaf-gateway-controller` | release namespace | Deployments, Services, NetworkPolicies, PodDisruptionBudgets (full), Pods (read), Secrets (`create`, `get`, `patch`: the per-Gateway proxy certificates; no list or watch), the Lease and the state ConfigMap by name (create unrestricted) |
//! | Role `fastwaf-gateway-controller-secrets` | each of `gateway.namespaces` | Secrets and ConfigMaps (`get` only: referenced listener certificates and CA bundles are read by name, never listed or watched) |
//! | ClusterRole `fastwaf-gateway-override-editor` | cluster, not bound | `FastWafListenerOverride` (write), for admins to bind |
//! | ServiceAccount `fastwaf-gateway-proxy` | release namespace | identity of the data-plane pods, no token, no bindings |
//!
//! The data plane has no token and no RBAC.

use serde_json::{Value, json};

/// Name of the ServiceAccount, ClusterRole, Roles and bindings.
pub const NAME: &str = "fastwaf-gateway-controller";
/// ServiceAccount of the data-plane pods (no token, no bindings).
pub const PROXY_SERVICE_ACCOUNT: &str = "fastwaf-gateway-proxy";
/// Role in each Gateway namespace.
pub const SECRETS_ROLE: &str = "fastwaf-gateway-controller-secrets";
/// Unbound ClusterRole for admins who may set listener overrides.
pub const OVERRIDE_EDITOR: &str = "fastwaf-gateway-override-editor";
/// The leader Lease.
pub const LEASE: &str = "fastwaf-gateway-controller";
/// The leader state ConfigMap (epoch).
pub const STATE_CONFIG_MAP: &str = "fastwaf-gateway-controller-state";
/// Gateway API CRDs the controller reads the bundle version from.
pub const GATEWAY_API_CRDS: [&str; 7] = [
    "gateways.gateway.networking.k8s.io",
    "httproutes.gateway.networking.k8s.io",
    "grpcroutes.gateway.networking.k8s.io",
    "backendtlspolicies.gateway.networking.k8s.io",
    "tlsroutes.gateway.networking.k8s.io",
    "tcproutes.gateway.networking.k8s.io",
    "udproutes.gateway.networking.k8s.io",
];

const READ: [&str; 3] = ["get", "list", "watch"];
const STATUS_WRITE: [&str; 2] = ["update", "patch"];
const FULL: [&str; 7] = [
    "get", "list", "watch", "create", "update", "patch", "delete",
];

fn labels() -> Value {
    json!({
        "app.kubernetes.io/name": "fastwaf",
        "app.kubernetes.io/component": "gateway-controller",
        "app.kubernetes.io/part-of": "fastwaf",
    })
}

fn proxy_labels() -> Value {
    json!({
        "app.kubernetes.io/name": "fastwaf",
        "app.kubernetes.io/component": "gateway-proxy",
        "app.kubernetes.io/part-of": "fastwaf",
    })
}

fn subject(namespace: &str) -> Value {
    json!([{"kind": "ServiceAccount", "name": NAME, "namespace": namespace}])
}

/// Every RBAC object, in apply order.
pub fn rbac_objects(namespace: &str, gateway_namespaces: &[String]) -> Vec<Value> {
    let mut out = vec![
        json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": NAME, "namespace": namespace, "labels": labels()},
        }),
        json!({
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": PROXY_SERVICE_ACCOUNT, "namespace": namespace, "labels": proxy_labels()},
            "automountServiceAccountToken": false,
        }),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": NAME, "labels": labels()},
            "rules": [
                {"apiGroups": ["gateway.networking.k8s.io"], "resources": ["gatewayclasses", "gateways", "httproutes", "grpcroutes", "tlsroutes", "tcproutes", "udproutes", "backendtlspolicies", "referencegrants"], "verbs": READ},
                {"apiGroups": ["gateway.networking.k8s.io"], "resources": ["gatewayclasses/status", "gateways/status", "httproutes/status", "grpcroutes/status", "tlsroutes/status", "tcproutes/status", "udproutes/status", "backendtlspolicies/status"], "verbs": STATUS_WRITE},
                {"apiGroups": [""], "resources": ["services", "namespaces"], "verbs": READ},
                {"apiGroups": ["discovery.k8s.io"], "resources": ["endpointslices"], "verbs": READ},
                {"apiGroups": ["apiextensions.k8s.io"], "resources": ["customresourcedefinitions"], "resourceNames": GATEWAY_API_CRDS, "verbs": ["get"]},
                {"apiGroups": ["fastwaf.franshub.io"], "resources": ["fastwafbrokerpolicies", "fastwaflistenerpolicies", "fastwaflisteneroverrides", "fastwafproxyconfigs"], "verbs": READ},
                {"apiGroups": ["fastwaf.franshub.io"], "resources": ["fastwafbrokerpolicies/status", "fastwaflistenerpolicies/status", "fastwaflisteneroverrides/status"], "verbs": STATUS_WRITE},
                {"apiGroups": ["", "events.k8s.io"], "resources": ["events"], "verbs": ["create", "patch"]},
            ],
        }),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": NAME, "labels": labels()},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": NAME},
            "subjects": subject(namespace),
        }),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": OVERRIDE_EDITOR, "labels": labels()},
            "rules": [
                {"apiGroups": ["fastwaf.franshub.io"], "resources": ["fastwaflisteneroverrides"], "verbs": FULL},
            ],
        }),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": NAME, "namespace": namespace, "labels": labels()},
            "rules": [
                {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": FULL},
                {"apiGroups": [""], "resources": ["services"], "verbs": FULL},
                {"apiGroups": ["networking.k8s.io"], "resources": ["networkpolicies"], "verbs": FULL},
                {"apiGroups": ["policy"], "resources": ["poddisruptionbudgets"], "verbs": FULL},
                {"apiGroups": [""], "resources": ["pods"], "verbs": READ},
                {"apiGroups": [""], "resources": ["secrets"], "verbs": ["create", "get", "patch"]},
                {"apiGroups": ["coordination.k8s.io"], "resources": ["leases"], "verbs": ["create"]},
                {"apiGroups": ["coordination.k8s.io"], "resources": ["leases"], "resourceNames": [LEASE], "verbs": ["get", "update", "patch"]},
                {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["create"]},
                {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [STATE_CONFIG_MAP], "verbs": ["get", "update", "patch"]},
            ],
        }),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": NAME, "namespace": namespace, "labels": labels()},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": NAME},
            "subjects": subject(namespace),
        }),
    ];
    let mut namespaces: Vec<&String> = gateway_namespaces.iter().collect();
    namespaces.sort();
    namespaces.dedup();
    for ns in namespaces {
        out.push(json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": SECRETS_ROLE, "namespace": ns, "labels": labels()},
            "rules": [
                {"apiGroups": [""], "resources": ["secrets", "configmaps"], "verbs": ["get"]},
            ],
        }));
        out.push(json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": {"name": SECRETS_ROLE, "namespace": ns, "labels": labels()},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": SECRETS_ROLE},
            "subjects": subject(namespace),
        }));
    }
    out
}

/// [`rbac_objects`] as one multi-document YAML stream (JSON documents, which are YAML).
pub fn rbac_yaml(namespace: &str, gateway_namespaces: &[String]) -> String {
    rbac_objects(namespace, gateway_namespaces)
        .iter()
        .map(|o| {
            format!(
                "---\n{}\n",
                serde_json::to_string_pretty(o).unwrap_or_default()
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules_of<'a>(objs: &'a [Value], kind: &str, name: &str, ns: Option<&str>) -> &'a Value {
        &objs
            .iter()
            .find(|o| {
                o["kind"] == kind
                    && o["metadata"]["name"] == name
                    && ns.is_none_or(|n| o["metadata"]["namespace"] == n)
            })
            .unwrap_or_else(|| panic!("{kind} {name} {ns:?}"))["rules"]
    }

    /// With `FASTWAF_GATEWAY_CHART_RENDER` (a `helm template` of the gateway templates with
    /// `gateway.namespaces` from `FASTWAF_GATEWAY_CHART_NAMESPACES`, comma-separated, and the
    /// release namespace `FASTWAF_GATEWAY_CHART_RELEASE_NAMESPACE`), checks that the chart renders
    /// exactly the generated rules, role references and subjects. `tests/kind-gateway/chart-check.sh`
    /// sets them.
    #[test]
    fn chart_renders_the_generated_rbac() {
        let Ok(path) = std::env::var("FASTWAF_GATEWAY_CHART_RENDER") else {
            return;
        };
        let ns = std::env::var("FASTWAF_GATEWAY_CHART_RELEASE_NAMESPACE")
            .unwrap_or_else(|_| "fastwaf-system".into());
        let namespaces: Vec<String> = std::env::var("FASTWAF_GATEWAY_CHART_NAMESPACES")
            .unwrap_or_default()
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let text = std::fs::read_to_string(&path).unwrap();
        let docs: Vec<Value> = serde_saphyr::from_str_multiple(&text).unwrap();
        let rbac_kinds = [
            "ServiceAccount",
            "ClusterRole",
            "ClusterRoleBinding",
            "Role",
            "RoleBinding",
        ];
        let key = |o: &Value| {
            (
                o["kind"].as_str().unwrap_or_default().to_owned(),
                o["metadata"]["name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                o["metadata"]["namespace"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )
        };
        let rendered: Vec<&Value> = docs
            .iter()
            .filter(|d| rbac_kinds.contains(&d["kind"].as_str().unwrap_or_default()))
            .filter(|d| {
                d["metadata"]["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("fastwaf-gateway-"))
            })
            .collect();
        let want = rbac_objects(&ns, &namespaces);
        assert_eq!(rendered.len(), want.len(), "object count");
        for w in &want {
            let r = rendered
                .iter()
                .find(|r| key(r) == key(w))
                .unwrap_or_else(|| panic!("chart lacks {:?}", key(w)));
            for field in [
                "rules",
                "roleRef",
                "subjects",
                "automountServiceAccountToken",
            ] {
                assert_eq!(r.get(field), w.get(field), "{field} of {:?}", key(w));
            }
        }
    }

    #[test]
    fn secrets_only_in_gateway_namespaces() {
        let objs = rbac_objects(
            "fastwaf-system",
            &["app".into(), "app".into(), "iot".into()],
        );
        let cluster = serde_json::to_string(rules_of(&objs, "ClusterRole", NAME, None)).unwrap();
        assert!(!cluster.contains("secrets"));
        assert!(!cluster.contains("\"*\""));
        let own = rules_of(&objs, "Role", NAME, Some("fastwaf-system"));
        let own_secrets: Vec<&Value> = own
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["resources"].to_string().contains("secrets"))
            .collect();
        assert_eq!(own_secrets.len(), 1);
        assert_eq!(own_secrets[0]["verbs"], json!(["create", "get", "patch"]));
        assert!(own_secrets[0].get("resourceNames").is_none());
        for ns in ["app", "iot"] {
            let r = rules_of(&objs, "Role", SECRETS_ROLE, Some(ns));
            assert_eq!(r.as_array().unwrap().len(), 1);
            assert_eq!(r[0]["resources"], json!(["secrets", "configmaps"]));
            assert_eq!(
                r[0]["verbs"],
                json!(["get"]),
                "no list or watch of tenant Secrets or ConfigMaps"
            );
        }
        for o in &objs {
            for r in o["rules"].as_array().into_iter().flatten() {
                let res = r["resources"].to_string();
                if res.contains("secrets") || res.contains("configmaps") {
                    let verbs = r["verbs"].to_string();
                    assert!(
                        !verbs.contains("list") && !verbs.contains("watch"),
                        "{} {}: {r}",
                        o["kind"],
                        o["metadata"]["name"]
                    );
                }
            }
        }
        assert_eq!(
            objs.iter()
                .filter(|o| o["metadata"]["name"] == SECRETS_ROLE)
                .count(),
            4
        );
        let bound: Vec<&Value> = objs
            .iter()
            .filter(|o| o["kind"] == "ClusterRoleBinding" || o["kind"] == "RoleBinding")
            .map(|o| &o["roleRef"]["name"])
            .collect();
        assert!(!bound.contains(&&json!(OVERRIDE_EDITOR)));
        assert!(rbac_yaml("fastwaf-system", &[]).starts_with("---\n"));
    }
}
