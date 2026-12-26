//! Controller RBAC (contract §10.3, §14), generated into `deploy/rbac/` as an example for
//! installations without the chart and checked against the envtest suite, which runs the
//! controller with exactly these rules. The chart renders the same rules
//! (`scripts/chart-check.sh` compares them).
//!
//! | Object | Scope | What |
//! |---|---|---|
//! | ClusterRole `fastwaf-controller` | cluster | GatewayClasses, ReferenceGrants (read), the `kube-system` Namespace (cluster UID), Namespaces (read, for the labels `allowedRoutes` selectors match; with `watchNamespaces` only those by name), events; with an empty `watchNamespaces` also glue kinds (write), FastWafPolicies, Gateways, routes and ConfigMaps |
//! | Role `fastwaf-controller-watch` | each of `watchNamespaces` | FastWafPolicies (and status), Gateways (and status), routes, ConfigMaps (spec sources) |
//! | Role `fastwaf-controller-glue` | each glue namespace ([`GlueScope::namespaces`]) | policy and Gateway glue kinds (write); `EnvoyFilter` not in the Istio root namespace unless `glueNamespaces` lists it |
//! | Role `fastwaf-controller` | controller namespace | Lease, data-plane Pods, ConfigMaps (read, create; update and delete only `fastwaf-controller-state`, `fastwaf-license-state` and `fastwaf-entitlements`), ReferenceGrants (create; update, patch and delete only `fastwaf-glue`, `fastwaf-glue-2`, ...), with `watchNamespaces` also the data-plane glue kinds |
//! | Role `fastwaf-controller-license` | controller namespace | the license Secret by name and ConfigMap update and delete for the accepted Enterprise subsets (only for an edition that evaluates licenses) |
//! | Role `fastwaf-controller-sources` | controller namespace | `get` on the credential Secrets of remote spec sources by name (`sources.remote.credentialSecrets`; only for an edition that evaluates licenses) |
//!
//! The accepted Enterprise subsets (`fastwaf-ee-accepted-<policy uid>`) cannot be named in
//! RBAC: their names follow policy uids. The controller creates them, and updates or deletes
//! only ConfigMaps it found by the `fastwaf.franshub.io/state=accepted-subset` label.

use fastwaf_glue::reference_grant_names;
use serde_json::{Value, json};

use crate::entitlements::LICENSE_STATE_CONFIG_MAP;
use crate::leader::STATE_CONFIG_MAP;
use crate::summary::ENTITLEMENTS_CONFIG_MAP;

/// Name of the controller's ClusterRole, Roles and ServiceAccount.
pub const NAME: &str = "fastwaf-controller";

/// Glue kinds written only in the controller namespace (data-plane health objects).
pub const DATA_PLANE_GLUE_KINDS: [&str; 2] = ["DestinationRule", "BackendConfigPolicy"];

/// Where a controller writes glue.
///
/// Cluster-wide (empty `watchNamespaces`): every namespace, through the ClusterRole. With
/// `watchNamespaces`: policy and Gateway glue in [`GlueScope::namespaces`] (`glueNamespaces`,
/// or `watchNamespaces` when that is empty), except `EnvoyFilter` in the Istio root namespace
/// unless `glueNamespaces` lists it; data-plane glue ([`DATA_PLANE_GLUE_KINDS`]) in the
/// controller namespace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GlueScope {
    /// `watchNamespaces`.
    pub watch_namespaces: Vec<String>,
    /// `glueNamespaces`.
    pub glue_namespaces: Vec<String>,
    /// Controller namespace.
    pub controller_namespace: String,
    /// `istio.rootNamespace`.
    pub istio_root_namespace: String,
}

impl GlueScope {
    /// True without `watchNamespaces`.
    pub fn cluster_wide(&self) -> bool {
        self.watch_namespaces.is_empty()
    }

    /// Namespaces that get policy and Gateway glue rights (empty when cluster-wide).
    pub fn namespaces(&self) -> &[String] {
        if self.cluster_wide() {
            &[]
        } else if self.glue_namespaces.is_empty() {
            &self.watch_namespaces
        } else {
            &self.glue_namespaces
        }
    }

    /// True when `EnvoyFilter` may be written in `namespace` (one of [`Self::namespaces`]).
    pub fn envoy_filters_in(&self, namespace: &str) -> bool {
        namespace != self.istio_root_namespace || !self.glue_namespaces.is_empty()
    }

    /// Namespaces glue of `kind` is listed and written in; `None` = cluster-wide.
    pub fn namespaces_for(&self, kind: &str) -> Option<Vec<String>> {
        if self.cluster_wide() {
            return None;
        }
        if DATA_PLANE_GLUE_KINDS.contains(&kind) {
            return Some(vec![self.controller_namespace.clone()]);
        }
        Some(
            self.namespaces()
                .iter()
                .filter(|ns| kind != "EnvoyFilter" || self.envoy_filters_in(ns))
                .cloned()
                .collect(),
        )
    }
}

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
    /// Name of the ClusterRole and Roles (and their bindings); default [`NAME`].
    pub name: String,
    /// Controller namespace.
    pub namespace: String,
    /// Bound subject.
    pub subject: RbacSubject,
    /// `watchNamespaces` (empty: cluster-wide).
    pub watch_namespaces: Vec<String>,
    /// `glueNamespaces` (empty: `watchNamespaces`).
    pub glue_namespaces: Vec<String>,
    /// `istio.rootNamespace`.
    pub istio_root_namespace: String,
    /// License Secret name, for an edition that evaluates licenses.
    pub license_secret: Option<String>,
    /// Credential Secrets of remote spec sources (`sources.remote.credentialSecrets`); only
    /// with `license_secret` (an edition that has remote sources).
    pub source_secrets: Vec<String>,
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
            name: NAME.into(),
            namespace: "fastwaf-system".into(),
            subject: RbacSubject::ServiceAccount(NAME.into()),
            watch_namespaces: Vec::new(),
            glue_namespaces: Vec::new(),
            istio_root_namespace: "istio-system".into(),
            license_secret: None,
            source_secrets: Vec::new(),
            traefik_patch: false,
            service_account: true,
            lease_name: NAME.into(),
        }
    }
}

impl RbacOptions {
    /// The glue scope these options grant.
    pub fn glue_scope(&self) -> GlueScope {
        GlueScope {
            watch_namespaces: self.watch_namespaces.clone(),
            glue_namespaces: self.glue_namespaces.clone(),
            controller_namespace: self.namespace.clone(),
            istio_root_namespace: self.istio_root_namespace.clone(),
        }
    }
}

fn rule(groups: &[&str], resources: &[&str], verbs: &[&str]) -> Value {
    json!({"apiGroups": groups, "resources": resources, "verbs": verbs})
}

fn named_rule(groups: &[&str], resources: &[&str], names: &[String], verbs: &[&str]) -> Value {
    json!({"apiGroups": groups, "resources": resources, "resourceNames": names, "verbs": verbs})
}

const READ: [&str; 3] = ["get", "list", "watch"];
const WRITE_ALL: [&str; 7] = [
    "get", "list", "watch", "create", "update", "patch", "delete",
];
const GW: &str = "gateway.networking.k8s.io";
const EG: &str = "gateway.envoyproxy.io";
const KG: &str = "gateway.kgateway.dev";
const ISTIO: &str = "networking.istio.io";
const TRAEFIK: &str = "traefik.io";
const FW: &str = crate::crd::GROUP;

fn namespaced_watch_rules(traefik_patch: bool) -> Vec<Value> {
    let mut rules = vec![
        rule(&[GW], &["gateways", "httproutes", "grpcroutes"], &READ),
        rule(&[GW], &["gateways/status"], &["patch"]),
        rule(
            &[FW],
            &["fastwafpolicies", "fastwafapispecs", "fastwafrulesets"],
            &READ,
        ),
        rule(
            &[FW],
            &[
                "fastwafpolicies/status",
                "fastwafapispecs/status",
                "fastwafrulesets/status",
            ],
            &["patch"],
        ),
    ];
    if traefik_patch {
        rules.push(rule(&[GW], &["httproutes"], &["patch"]));
    }
    rules
}

/// Policy and Gateway glue rules of one glue namespace.
fn tenant_glue_rules(envoy_filters: bool) -> Vec<Value> {
    let mut rules = vec![
        rule(
            &[EG],
            &[
                "envoyextensionpolicies",
                "clienttrafficpolicies",
                "backendtrafficpolicies",
            ],
            &WRITE_ALL,
        ),
        rule(
            &[KG],
            &["gatewayextensions", "trafficpolicies", "listenerpolicies"],
            &WRITE_ALL,
        ),
    ];
    if envoy_filters {
        rules.push(rule(&[ISTIO], &["envoyfilters"], &WRITE_ALL));
    }
    rules.push(rule(&[TRAEFIK], &["middlewares"], &WRITE_ALL));
    rules
}

/// Data-plane glue rules of the controller namespace.
fn data_plane_glue_rules() -> Vec<Value> {
    vec![
        rule(&[KG], &["backendconfigpolicies"], &WRITE_ALL),
        rule(&[ISTIO], &["destinationrules"], &WRITE_ALL),
    ]
}

/// Glue rules of a cluster-wide controller.
fn cluster_glue_rules() -> Vec<Value> {
    vec![
        rule(
            &[EG],
            &[
                "envoyextensionpolicies",
                "clienttrafficpolicies",
                "backendtrafficpolicies",
            ],
            &WRITE_ALL,
        ),
        rule(
            &[KG],
            &[
                "gatewayextensions",
                "trafficpolicies",
                "listenerpolicies",
                "backendconfigpolicies",
            ],
            &WRITE_ALL,
        ),
        rule(&[ISTIO], &["envoyfilters", "destinationrules"], &WRITE_ALL),
        rule(&[TRAEFIK], &["middlewares"], &WRITE_ALL),
    ]
}

/// Names of the state ConfigMaps the controller updates.
fn state_config_map_names() -> Vec<String> {
    [
        STATE_CONFIG_MAP,
        LICENSE_STATE_CONFIG_MAP,
        ENTITLEMENTS_CONFIG_MAP,
    ]
    .into_iter()
    .map(str::to_owned)
    .chain((0..crate::last_good::SLOTS).map(crate::last_good::slot_name))
    .collect()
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
    let name = o.name.as_str();
    let scope = o.glue_scope();
    let mut out = Vec::new();
    if o.service_account
        && let RbacSubject::ServiceAccount(sa) = &o.subject
    {
        out.push(json!({"apiVersion": "v1", "kind": "ServiceAccount",
                        "metadata": {"name": sa, "namespace": o.namespace}}));
    }
    let mut cluster = vec![rule(&[GW], &["gatewayclasses", "referencegrants"], &READ)];
    cluster.push(rule(&[FW], &["fastwafinstallations"], &READ));
    cluster.push(rule(&[FW], &["fastwafinstallations/status"], &["patch"]));
    if scope.cluster_wide() {
        cluster.extend(cluster_glue_rules());
    }
    cluster.push(json!({"apiGroups": [""], "resources": ["namespaces"], "resourceNames": ["kube-system"], "verbs": ["get"]}));
    if scope.cluster_wide() {
        cluster.push(rule(&[""], &["namespaces"], &READ));
    } else {
        cluster.push(named_rule(
            &[""],
            &["namespaces"],
            &o.watch_namespaces,
            &READ,
        ));
    }
    cluster.push(rule(&["events.k8s.io"], &["events"], &["create", "patch"]));
    if scope.cluster_wide() {
        cluster.extend(namespaced_watch_rules(o.traefik_patch));
    }
    out.push(
        json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                    "metadata": {"name": name}, "rules": cluster}),
    );
    out.push(json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
                    "metadata": {"name": name},
                    "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": name},
                    "subjects": [subject(o)]}));
    let watch_name = format!("{name}-watch");
    for ns in &o.watch_namespaces {
        out.push(role(
            &watch_name,
            ns,
            namespaced_watch_rules(o.traefik_patch),
        ));
        out.push(role_binding(&watch_name, ns, o));
    }
    let glue_name = format!("{name}-glue");
    for ns in scope.namespaces() {
        out.push(role(
            &glue_name,
            ns,
            tenant_glue_rules(scope.envoy_filters_in(ns)),
        ));
        out.push(role_binding(&glue_name, ns, o));
    }
    let mut own = vec![
        rule(&["coordination.k8s.io"], &["leases"], &["create"]),
        named_rule(
            &["coordination.k8s.io"],
            &["leases"],
            std::slice::from_ref(&o.lease_name),
            &["get", "update"],
        ),
        rule(&[""], &["pods"], &["list", "watch"]),
        rule(&[""], &["configmaps"], &["get", "list", "create"]),
        named_rule(
            &[""],
            &["configmaps"],
            &state_config_map_names(),
            &["update", "delete"],
        ),
        rule(
            &[FW],
            &["fastwafrulesets"],
            &["get", "list", "watch", "create", "patch", "delete"],
        ),
        rule(&[FW], &["fastwafrulesets/status"], &["patch"]),
        rule(&[GW], &["referencegrants"], &["create"]),
        named_rule(
            &[GW],
            &["referencegrants"],
            &reference_grant_names(),
            &["update", "patch", "delete"],
        ),
    ];
    if !scope.cluster_wide() {
        own.extend(data_plane_glue_rules());
    }
    out.push(role(name, &o.namespace, own));
    out.push(role_binding(name, &o.namespace, o));
    if let Some(secret) = &o.license_secret {
        let license = format!("{name}-license");
        out.push(role(
            &license,
            &o.namespace,
            vec![
                named_rule(
                    &[""],
                    &["secrets"],
                    std::slice::from_ref(secret),
                    &["get", "list", "watch"],
                ),
                rule(&[""], &["configmaps"], &["update", "delete"]),
            ],
        ));
        out.push(role_binding(&license, &o.namespace, o));
        if !o.source_secrets.is_empty() {
            let sources = format!("{name}-sources");
            out.push(role(
                &sources,
                &o.namespace,
                vec![named_rule(&[""], &["secrets"], &o.source_secrets, &["get"])],
            ));
            out.push(role_binding(&sources, &o.namespace, o));
        }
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
            "controller-glue-namespaces.yaml",
            RbacOptions {
                watch_namespaces: vec!["shop".into(), "infra".into(), "istio-system".into()],
                glue_namespaces: vec!["infra".into(), "istio-system".into()],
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
        (
            "controller-source-secrets.yaml",
            RbacOptions {
                license_secret: Some("fastwaf-license".into()),
                source_secrets: vec!["spec-registry".into(), "spec-git".into()],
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
        assert!(!full.contains("configmaps"));
        for text in [&text, &full] {
            assert!(text.contains("fastwafinstallations"));
        }
    }

    fn find<'a>(objs: &'a [Value], kind: &str, ns: &str, name: &str) -> Option<&'a Value> {
        objs.iter().find(|v| {
            v["kind"] == kind
                && v["metadata"]["name"] == name
                && v["metadata"]["namespace"].as_str().unwrap_or("-") == ns
        })
    }

    #[test]
    fn glue_rights_move_into_glue_namespaces() {
        let o = RbacOptions {
            watch_namespaces: vec!["shop".into(), "infra".into(), "istio-system".into()],
            ..RbacOptions::default()
        };
        let objs = rbac_objects(&o);
        let cr = find(&objs, "ClusterRole", "-", NAME).unwrap().to_string();
        for kind in ["envoyextensionpolicies", "envoyfilters", "middlewares"] {
            assert!(!cr.contains(kind), "{kind} in the ClusterRole");
        }
        let shop = find(&objs, "Role", "shop", "fastwaf-controller-glue")
            .unwrap()
            .to_string();
        assert!(shop.contains("envoyextensionpolicies") && shop.contains("envoyfilters"));
        assert!(!shop.contains("destinationrules") && !shop.contains("backendconfigpolicies"));
        let root = find(&objs, "Role", "istio-system", "fastwaf-controller-glue")
            .unwrap()
            .to_string();
        assert!(
            !root.contains("envoyfilters"),
            "derived glue namespaces never grant EnvoyFilter in the Istio root namespace"
        );
        assert!(
            find(
                &objs,
                "RoleBinding",
                "istio-system",
                "fastwaf-controller-glue"
            )
            .is_some()
        );
        let own = find(&objs, "Role", "fastwaf-system", NAME)
            .unwrap()
            .to_string();
        assert!(own.contains("destinationrules") && own.contains("backendconfigpolicies"));
        let full = rbac_objects(&RbacOptions::default());
        assert!(
            find(&full, "ClusterRole", "-", NAME)
                .unwrap()
                .to_string()
                .contains("envoyfilters")
        );
        assert!(
            !full
                .iter()
                .any(|v| v["metadata"]["name"] == "fastwaf-controller-glue")
        );
        assert!(
            !find(&full, "Role", "fastwaf-system", NAME)
                .unwrap()
                .to_string()
                .contains("destinationrules")
        );

        let explicit = RbacOptions {
            glue_namespaces: vec!["infra".into(), "istio-system".into()],
            ..o
        };
        let objs = rbac_objects(&explicit);
        assert!(find(&objs, "Role", "shop", "fastwaf-controller-glue").is_none());
        assert!(find(&objs, "Role", "shop", "fastwaf-controller-watch").is_some());
        assert!(
            find(&objs, "Role", "istio-system", "fastwaf-controller-glue")
                .unwrap()
                .to_string()
                .contains("envoyfilters")
        );
    }

    #[test]
    fn controller_namespace_writes_are_limited_to_owned_names() {
        let objs = rbac_objects(&RbacOptions::default());
        let own = find(&objs, "Role", "fastwaf-system", NAME).unwrap();
        let rules = own["rules"].as_array().unwrap();
        for r in rules {
            let res = r["resources"][0].as_str().unwrap();
            if !matches!(res, "configmaps" | "referencegrants") {
                continue;
            }
            let verbs: Vec<&str> = r["verbs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            let named = r.get("resourceNames").is_some();
            for v in &verbs {
                if matches!(*v, "update" | "patch" | "delete") {
                    assert!(named, "{res} {v} without resourceNames");
                }
            }
        }
        let cm_names = &rules
            .iter()
            .find(|r| r["resources"][0] == "configmaps" && r.get("resourceNames").is_some())
            .unwrap()["resourceNames"];
        let cm_names = cm_names.as_array().unwrap();
        assert_eq!(
            cm_names[..3],
            [
                json!("fastwaf-controller-state"),
                json!("fastwaf-license-state"),
                json!("fastwaf-entitlements")
            ]
        );
        assert_eq!(cm_names[3], "fastwaf-last-good-0");
        assert_eq!(cm_names.len(), 3 + crate::last_good::SLOTS);
        let rg_names = rules
            .iter()
            .find(|r| r["resources"][0] == "referencegrants" && r.get("resourceNames").is_some())
            .unwrap()["resourceNames"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(rg_names.len(), fastwaf_glue::MAX_REFERENCE_GRANTS);
        assert_eq!(rg_names[0], "fastwaf-glue");
        assert_eq!(rg_names[63], "fastwaf-glue-64");
        let lic = rbac_objects(&RbacOptions {
            license_secret: Some("fastwaf-license".into()),
            ..RbacOptions::default()
        });
        let lic_role = find(&lic, "Role", "fastwaf-system", "fastwaf-controller-license")
            .unwrap()
            .to_string();
        assert!(lic_role.contains("configmaps"), "accepted subsets need it");
        assert!(!format!("{objs:?}").contains("fastwaf-controller-license"));
    }

    #[test]
    fn glue_scope_per_kind() {
        let scope = GlueScope {
            watch_namespaces: vec!["shop".into(), "istio-system".into()],
            glue_namespaces: Vec::new(),
            controller_namespace: "fastwaf-system".into(),
            istio_root_namespace: "istio-system".into(),
        };
        assert_eq!(
            scope.namespaces_for("EnvoyFilter"),
            Some(vec!["shop".to_owned()])
        );
        assert_eq!(
            scope.namespaces_for("Middleware"),
            Some(vec!["shop".to_owned(), "istio-system".to_owned()])
        );
        assert_eq!(
            scope.namespaces_for("DestinationRule"),
            Some(vec!["fastwaf-system".to_owned()])
        );
        assert_eq!(GlueScope::default().namespaces_for("EnvoyFilter"), None);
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
