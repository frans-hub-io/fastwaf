//! Controller RBAC (contract §10.3, §14), generated into `deploy/rbac/` as an example for
//! installations without the chart and checked against the envtest suite, which runs the
//! controller with exactly these rules.
//!
//! | Object | Scope | What |
//! |---|---|---|
//! | ClusterRole `fastwaf-controller` | cluster | GatewayClasses, ReferenceGrants, glue kinds (listed cluster-wide), the `kube-system` Namespace (cluster UID), events; with an empty `watchNamespaces` also FastWafPolicies, Gateways, routes and ConfigMaps |
//! | Role `fastwaf-controller-watch` | each of `watchNamespaces` | FastWafPolicies (and status), Gateways (and status), routes, ConfigMaps (spec sources) |
//! | Role `fastwaf-controller` | controller namespace | Lease, data-plane Pods, state ConfigMaps (`fastwaf-controller-state`, `fastwaf-license-state`, `fastwaf-ee-accepted-*`), the data-plane ReferenceGrant |
//! | Role `fastwaf-controller-license` | controller namespace | the license Secret by name (only for an edition that evaluates licenses) |

use serde_json::{Value, json};

/// Name of the controller's ClusterRole, Roles and ServiceAccount.
pub const NAME: &str = "fastwaf-controller";

/// The subject the rules are bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RbacSubject {
    /// A ServiceAccount in the controller namespace.
    ServiceAccount(String),
    /// A user (tests).
    User(String),
}

/// What to generate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RbacOptions {
    /// Controller namespace.
    pub namespace: String,
    /// Bound subject.
    pub subject: RbacSubject,
    /// `watchNamespaces` (empty: cluster-wide).
    pub watch_namespaces: Vec<String>,
    /// License Secret name, for an edition that evaluates licenses.
    pub license_secret: Option<String>,
    /// Traefik `routeAttachment: patch` (HTTPRoute patch rights).
    pub traefik_patch: bool,
    /// Emit the ServiceAccount (for [`RbacSubject::ServiceAccount`]).
    pub service_account: bool,
    /// Leader-election Lease name (`leaderElection.leaseName`); `get`/`update` are limited to it.
    pub lease_name: String,
}

impl Default for RbacOptions {
    fn default() -> Self {
        RbacOptions {
            namespace: "fastwaf-system".into(),
            subject: RbacSubject::ServiceAccount(NAME.into()),
            watch_namespaces: Vec::new(),
            license_secret: None,
            traefik_patch: false,
            service_account: true,
            lease_name: NAME.into(),
        }
    }
}

fn rule(groups: &[&str], resources: &[&str], verbs: &[&str]) -> Value {
    json!({"apiGroups": groups, "resources": resources, "verbs": verbs})
}

const READ: [&str; 3] = ["get", "list", "watch"];
const WRITE_ALL: [&str; 7] = [
    "get", "list", "watch", "create", "update", "patch", "delete",
];
const GW: &str = "gateway.networking.k8s.io";

fn namespaced_watch_rules(traefik_patch: bool) -> Vec<Value> {
    let mut rules = vec![
        rule(&[GW], &["gateways", "httproutes", "grpcroutes"], &READ),
        rule(&[GW], &["gateways/status"], &["patch"]),
        rule(&["fastwaf.franshub.io"], &["fastwafpolicies"], &READ),
        rule(
            &["fastwaf.franshub.io"],
            &["fastwafpolicies/status"],
            &["patch"],
        ),
        rule(&[""], &["configmaps"], &READ),
    ];
    if traefik_patch {
        rules.push(rule(&[GW], &["httproutes"], &["patch"]));
    }
    rules
}

fn subject(o: &RbacOptions) -> Value {
    match &o.subject {
        RbacSubject::ServiceAccount(name) => {
            json!({"kind": "ServiceAccount", "name": name, "namespace": o.namespace})
        }
        RbacSubject::User(name) => {
            json!({"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": name})
        }
    }
}

fn role(name: &str, ns: &str, rules: Vec<Value>) -> Value {
    json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
           "metadata": {"name": name, "namespace": ns}, "rules": rules})
}

fn role_binding(name: &str, ns: &str, o: &RbacOptions) -> Value {
    json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
           "metadata": {"name": name, "namespace": ns},
           "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
           "subjects": [subject(o)]})
}

/// The RBAC objects.
pub fn rbac_objects(o: &RbacOptions) -> Vec<Value> {
    let mut out = Vec::new();
    if o.service_account
        && let RbacSubject::ServiceAccount(name) = &o.subject
    {
        out.push(json!({"apiVersion": "v1", "kind": "ServiceAccount",
                        "metadata": {"name": name, "namespace": o.namespace}}));
    }
    let mut cluster = vec![
        rule(&[GW], &["gatewayclasses", "referencegrants"], &READ),
        rule(
            &["gateway.envoyproxy.io"],
            &[
                "envoyextensionpolicies",
                "clienttrafficpolicies",
                "backendtrafficpolicies",
            ],
            &WRITE_ALL,
        ),
        rule(
            &["gateway.kgateway.dev"],
            &[
                "gatewayextensions",
                "trafficpolicies",
                "listenerpolicies",
                "backendconfigpolicies",
            ],
            &WRITE_ALL,
        ),
        rule(
            &["networking.istio.io"],
            &["envoyfilters", "destinationrules"],
            &WRITE_ALL,
        ),
        rule(&["traefik.io"], &["middlewares"], &WRITE_ALL),
        json!({"apiGroups": [""], "resources": ["namespaces"], "resourceNames": ["kube-system"], "verbs": ["get"]}),
        rule(&["events.k8s.io"], &["events"], &["create", "patch"]),
    ];
    if o.watch_namespaces.is_empty() {
        cluster.extend(namespaced_watch_rules(o.traefik_patch));
    }
    out.push(
        json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                    "metadata": {"name": NAME}, "rules": cluster}),
    );
    out.push(json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
                    "metadata": {"name": NAME},
                    "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": NAME},
                    "subjects": [subject(o)]}));
    let watch_name = format!("{NAME}-watch");
    for ns in &o.watch_namespaces {
        out.push(role(
            &watch_name,
            ns,
            namespaced_watch_rules(o.traefik_patch),
        ));
        out.push(role_binding(&watch_name, ns, o));
    }
    out.push(role(
        NAME,
        &o.namespace,
        vec![
            rule(&["coordination.k8s.io"], &["leases"], &["create"]),
            json!({"apiGroups": ["coordination.k8s.io"], "resources": ["leases"],
                    "resourceNames": [o.lease_name], "verbs": ["get", "update"]}),
            rule(&[""], &["pods"], &["list", "watch"]),
            rule(
                &[""],
                &["configmaps"],
                &["get", "list", "watch", "create", "update", "delete"],
            ),
            rule(
                &[GW],
                &["referencegrants"],
                &["create", "update", "patch", "delete"],
            ),
        ],
    ));
    out.push(role_binding(NAME, &o.namespace, o));
    if let Some(secret) = &o.license_secret {
        let name = format!("{NAME}-license");
        out.push(role(
            &name,
            &o.namespace,
            vec![
                json!({"apiGroups": [""], "resources": ["secrets"], "resourceNames": [secret],
                        "verbs": ["get", "list", "watch"]}),
            ],
        ));
        out.push(role_binding(&name, &o.namespace, o));
    }
    out
}

/// The RBAC objects as a multi-document YAML stream.
pub fn rbac_yaml(o: &RbacOptions) -> String {
    let mut out = String::new();
    for v in rbac_objects(o) {
        out.push_str("---\n");
        out.push_str(&serde_saphyr::to_string(&v).unwrap_or_default());
    }
    out
}

/// The committed examples under `deploy/rbac/`: `(file name, options)`.
pub fn examples() -> Vec<(&'static str, RbacOptions)> {
    vec![
        ("controller-cluster-wide.yaml", RbacOptions::default()),
        (
            "controller-watch-namespaces.yaml",
            RbacOptions {
                watch_namespaces: vec!["shop".into(), "infra".into()],
                ..RbacOptions::default()
            },
        ),
        (
            "controller-license-secret.yaml",
            RbacOptions {
                license_secret: Some("fastwaf-license".into()),
                ..RbacOptions::default()
            },
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(o: &RbacOptions) -> Vec<String> {
        rbac_objects(o)
            .iter()
            .map(|v| {
                format!(
                    "{}/{}/{}",
                    v["kind"].as_str().unwrap_or_default(),
                    v["metadata"]["namespace"].as_str().unwrap_or("-"),
                    v["metadata"]["name"].as_str().unwrap_or_default()
                )
            })
            .collect()
    }

    #[test]
    fn watch_namespaces_get_roles_and_the_cluster_role_shrinks() {
        let o = RbacOptions {
            watch_namespaces: vec!["shop".into(), "infra".into()],
            ..RbacOptions::default()
        };
        let k = kinds(&o);
        assert!(k.contains(&"Role/shop/fastwaf-controller-watch".to_owned()));
        assert!(k.contains(&"RoleBinding/infra/fastwaf-controller-watch".to_owned()));
        let cr = &rbac_objects(&o)[1];
        assert_eq!(cr["kind"], "ClusterRole");
        let text = cr.to_string();
        assert!(!text.contains("fastwafpolicies"));
        assert!(!text.contains("configmaps"));
        let full = rbac_objects(&RbacOptions::default())[1].to_string();
        assert!(full.contains("fastwafpolicies"));
    }

    #[test]
    fn license_secret_is_named_and_no_pods_get() {
        let o = RbacOptions {
            license_secret: Some("fastwaf-license".into()),
            ..RbacOptions::default()
        };
        let y = rbac_yaml(&o);
        assert!(y.contains("fastwaf-controller-license"));
        assert!(y.contains("- fastwaf-license"));
        assert!(!rbac_yaml(&RbacOptions::default()).contains("secrets"));
        let role = rbac_objects(&o)
            .into_iter()
            .find(|v| v["kind"] == "Role" && v["metadata"]["name"] == NAME)
            .unwrap();
        assert_eq!(role["rules"][0]["verbs"], json!(["create"]));
        assert_eq!(role["rules"][1]["resourceNames"], json!([NAME]));
        assert_eq!(role["rules"][1]["verbs"], json!(["get", "update"]));
        assert_eq!(role["rules"][2]["verbs"], json!(["list", "watch"]));
    }
}
