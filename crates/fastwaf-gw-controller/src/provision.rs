//! The data plane of one Gateway (§5.3, GW-12, GW-16, GW-21): a Deployment, Service,
//! NetworkPolicy and PDB in the controller's namespace, rendered as JSON for server-side apply.

use std::collections::{BTreeMap, BTreeSet};

use fastwaf_gw_model::http::{NOT_PUBLIC_V4, NOT_PUBLIC_V6};

use fastwaf_core::Digest;
use serde_json::{Value, json};

use crate::DataPlaneTemplate;
use crate::model::{NAMESPACE_NAME_LABEL, ServiceView};
use crate::plan::NsName;

/// `app.kubernetes.io/managed-by` of every provisioned object.
pub const MANAGED_BY: &str = "fastwaf-gateway";
/// `app.kubernetes.io/name` of the data-plane pods.
pub const PROXY_NAME: &str = "fastwaf-gateway-proxy";
/// Label carrying the Gateway hash (selectors use it: Gateway names may exceed 63 characters).
pub const GATEWAY_HASH_LABEL: &str = "fastwaf.franshub.io/gateway";
/// Annotation carrying `namespace/name` of the Gateway.
pub const GATEWAY_ANNOTATION: &str = "fastwaf.franshub.io/gateway";
/// Annotation carrying the Gateway's `metadata.uid`.
pub const GATEWAY_UID_ANNOTATION: &str = "fastwaf.franshub.io/gateway-uid";
/// Pod label carrying the Gateway's `metadata.uid` (not in the selector, which is immutable).
pub const GATEWAY_UID_LABEL: &str = "fastwaf.franshub.io/gateway-uid";
/// Hex digits of the Gateway hash: the most that keep `fwgw-<hash>` within 63 characters.
pub const HASH_HEX_DIGITS: usize = 58;
/// Gateway API label: Gateway name.
pub const GATEWAY_NAME_LABEL: &str = "gateway.networking.k8s.io/gateway-name";
/// Gateway API label: Gateway namespace.
pub const GATEWAY_NAMESPACE_LABEL: &str = "gateway.networking.k8s.io/gateway-namespace";
/// Snapshot sink port of the data plane.
pub const SNAPSHOT_PORT: u16 = 9444;
/// Admin port of the data plane (metrics and probes).
pub const ADMIN_PORT: u16 = 9090;
/// Loopback port of the live view.
pub const LIVE_PORT: u16 = 9091;
/// Mount path of the snapshot server certificate.
pub const TLS_MOUNT: &str = "/etc/fastwaf/tls";

/// The first [`HASH_HEX_DIGITS`] hex digits (232 bits) of `sha256("namespace/name")`.
pub fn gateway_hash(gateway: &NsName) -> String {
    Digest::sha256(format!("{}/{}", gateway.namespace, gateway.name).as_bytes()).to_hex()
        [..HASH_HEX_DIGITS]
        .to_owned()
}

/// `fwgw-<hash>`, 63 characters.
pub fn object_name(gateway: &NsName) -> String {
    format!("fwgw-{}", gateway_hash(gateway))
}

/// Whether a provisioned object with these annotations belongs to `gateway`: its
/// [`GATEWAY_ANNOTATION`] names the Gateway. An object of another Gateway is never adopted.
pub fn owned_by(annotations: &BTreeMap<String, String>, gateway: &NsName) -> bool {
    annotations.get(GATEWAY_ANNOTATION) == Some(&gateway.to_string())
}

fn label_value_ok(v: &str) -> bool {
    v.len() <= 63
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        && v.chars().next().is_none_or(|c| c.is_ascii_alphanumeric())
        && v.chars().last().is_none_or(|c| c.is_ascii_alphanumeric())
}

/// Selector labels of a Gateway's pods.
pub fn selector(gateway: &NsName) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("app.kubernetes.io/name".to_owned(), PROXY_NAME.to_owned()),
        (GATEWAY_HASH_LABEL.to_owned(), gateway_hash(gateway)),
    ])
}

/// Labels of every object of a Gateway. The Gateway API name and namespace labels are set when
/// they are valid label values (a Gateway name may be longer than 63 characters).
pub fn labels(gateway: &NsName) -> BTreeMap<String, String> {
    let mut l = selector(gateway);
    l.insert("app.kubernetes.io/managed-by".into(), MANAGED_BY.into());
    l.insert("app.kubernetes.io/component".into(), "gateway-proxy".into());
    if label_value_ok(&gateway.name) {
        l.insert(GATEWAY_NAME_LABEL.into(), gateway.name.clone());
    }
    if label_value_ok(&gateway.namespace) {
        l.insert(GATEWAY_NAMESPACE_LABEL.into(), gateway.namespace.clone());
    }
    l
}

/// One port the data plane serves for a listener.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServingPort {
    /// Port.
    pub port: u16,
    /// `TCP` or `UDP`.
    pub protocol: &'static str,
}

/// A backend the data plane may dial: the Service and its port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressTarget {
    /// The Service.
    pub service: ServiceView,
    /// The Service port.
    pub port: i64,
}

/// The rendered data-plane objects: Deployment, Service, NetworkPolicy, PDB.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProvisionSpec {
    /// Object name (`fwgw-<hash>`).
    pub name: String,
    /// Namespace (the controller's).
    pub namespace: String,
    /// Deployment.
    pub deployment: Value,
    /// Service.
    pub service: Value,
    /// NetworkPolicy.
    pub network_policy: Value,
    /// PodDisruptionBudget (replicas ≥ 2 only).
    pub pdb: Option<Value>,
}

impl ProvisionSpec {
    /// Every object, in apply order.
    pub fn objects(&self) -> Vec<&Value> {
        let mut out = vec![&self.network_policy, &self.service, &self.deployment];
        if let Some(p) = &self.pdb {
            out.push(p);
        }
        out
    }
}

fn metadata(name: &str, namespace: &str, gateway: &NsName, uid: &str) -> Value {
    json!({
        "name": name,
        "namespace": namespace,
        "labels": labels(gateway),
        "annotations": {
            GATEWAY_ANNOTATION: gateway.to_string(),
            GATEWAY_UID_ANNOTATION: uid,
        },
    })
}

/// Pod spec keys a template may set for scheduling the proxies.
pub const SCHEDULING_KEYS: [&str; 3] = ["nodeSelector", "affinity", "tolerations"];

/// Keeps the scheduling keys of `v` that are set and not empty; anything else is dropped.
pub fn scheduling_fields(v: Value) -> serde_json::Map<String, Value> {
    let Value::Object(map) = v else {
        return serde_json::Map::new();
    };
    map.into_iter()
        .filter(|(k, v)| {
            SCHEDULING_KEYS.contains(&k.as_str())
                && match v {
                    Value::Object(o) => !o.is_empty(),
                    Value::Array(a) => !a.is_empty(),
                    _ => false,
                }
        })
        .collect()
}

/// `terminationGracePeriodSeconds` = accept grace + window + 10 + 5 (GW-12).
pub fn grace_seconds(t: &DataPlaneTemplate) -> u64 {
    (u64::from(t.drain.accept_grace_ms) + u64::from(t.drain.window_ms)).div_ceil(1000) + 15
}

/// `minReadySeconds` = accept grace + window, rounded up (GW-12, amendment A11): in a rolling
/// update a new pod counts as available only after one staged drain has had time to finish,
/// so the Deployment terminates the next old pod after the previous one has drained.
pub fn min_ready_seconds(t: &DataPlaneTemplate) -> u64 {
    (u64::from(t.drain.accept_grace_ms) + u64::from(t.drain.window_ms)).div_ceil(1000)
}

/// Egress to the servers of signing keys and identity providers on `ports`: public addresses
/// and the allowed ranges, and the DNS that resolves them.
fn fetch_egress(t: &DataPlaneTemplate, ports: &BTreeSet<u16>) -> Vec<Value> {
    if ports.is_empty() {
        return Vec::new();
    }
    let dns = if t.dns_selector.is_object() {
        t.dns_selector.clone()
    } else {
        json!({
            "namespaceSelector": {"matchLabels": {NAMESPACE_NAME_LABEL: "kube-system"}},
            "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
        })
    };
    let mut to = vec![
        json!({"ipBlock": {"cidr": "0.0.0.0/0", "except": NOT_PUBLIC_V4}}),
        json!({"ipBlock": {"cidr": "2000::/3", "except": NOT_PUBLIC_V6}}),
    ];
    to.extend(
        t.tenancy
            .identity_provider_cidrs
            .iter()
            .map(|n| json!({"ipBlock": {"cidr": n.trunc().to_string()}})),
    );
    vec![
        json!({
            "to": [dns],
            "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}],
        }),
        json!({
            "to": to,
            "ports": ports.iter().map(|p| json!({"port": p, "protocol": "TCP"})).collect::<Vec<_>>(),
        }),
    ]
}

/// Renders the data plane of `gateway` (with `metadata.uid` `uid`) serving `ports`, allowed to
/// reach `egress` and, on `fetch_ports`, key servers and identity providers. The proxy container gets the Gateway identity (`FASTWAF_GATEWAY_NAMESPACE`,
/// `FASTWAF_GATEWAY_NAME`, `FASTWAF_GATEWAY_UID`; it refuses snapshots of any other Gateway) and
/// mounts the Gateway's own certificate Secret (`<name>-tls`, issued by the controller). It also
/// gets `MIMALLOC_ALLOW_THP=0`, so the allocator turns transparent huge pages off when the
/// process starts; the proxy turns them off again itself before it builds its working set, which
/// covers a proxy started some other way.
pub fn render(
    gateway: &NsName,
    uid: &str,
    controller_namespace: &str,
    t: &DataPlaneTemplate,
    ports: &[ServingPort],
    egress: &[EgressTarget],
    fetch_ports: &BTreeSet<u16>,
) -> ProvisionSpec {
    let name = object_name(gateway);
    let sel = selector(gateway);
    let mut ports: Vec<ServingPort> = ports.to_vec();
    ports.sort();
    ports.dedup();
    let mut container_ports: Vec<Value> = ports
        .iter()
        .map(|p| json!({"containerPort": p.port, "protocol": p.protocol}))
        .collect();
    container_ports
        .push(json!({"name": "snapshot", "containerPort": SNAPSHOT_PORT, "protocol": "TCP"}));
    container_ports.push(json!({"name": "admin", "containerPort": ADMIN_PORT, "protocol": "TCP"}));
    let mut container = json!({
        "name": "proxy",
        "image": t.image,
        "imagePullPolicy": if t.image_pull_policy.is_empty() { "IfNotPresent" } else { t.image_pull_policy.as_str() },
        "args": ["gateway", "proxy"],
        "env": [
            {"name": "POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
            {"name": "POD_UID", "valueFrom": {"fieldRef": {"fieldPath": "metadata.uid"}}},
            {"name": "FASTWAF_CONTROLLER_SAN", "value": t.controller_san},
            {"name": "FASTWAF_GATEWAY_NAMESPACE", "value": gateway.namespace},
            {"name": "FASTWAF_GATEWAY_NAME", "value": gateway.name},
            {"name": "FASTWAF_GATEWAY_UID", "value": uid},
            {"name": "FASTWAF_LOG_FORMAT", "value": "json"},
            {"name": "MIMALLOC_ALLOW_THP", "value": "0"},
        ],
        "ports": container_ports,
        "readinessProbe": {"httpGet": {"path": "/readyz", "port": ADMIN_PORT}, "periodSeconds": 2, "failureThreshold": 1},
        "livenessProbe": {"httpGet": {"path": "/healthz", "port": ADMIN_PORT}, "periodSeconds": 10, "failureThreshold": 3},
        "securityContext": {
            "runAsNonRoot": true,
            "runAsUser": 65532,
            "runAsGroup": 65532,
            "allowPrivilegeEscalation": false,
            "privileged": false,
            "readOnlyRootFilesystem": true,
            "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"},
        },
        "volumeMounts": [{"name": "snapshot-tls", "mountPath": TLS_MOUNT, "readOnly": true}],
    });
    let append = |list: &mut Value, more: &[Value]| {
        if let Value::Array(list) = list {
            list.extend_from_slice(more);
        }
    };
    if !t.waf.config_file.is_empty() {
        append(
            &mut container["env"],
            &[json!({"name": "FASTWAF_CONFIG", "value": t.waf.config_file})],
        );
    }
    append(&mut container["env"], &t.waf.env);
    append(&mut container["volumeMounts"], &t.waf.volume_mounts);
    if let Some(r) = &t.resources {
        container["resources"] = serde_json::to_value(r).unwrap_or(Value::Null);
    }
    let mut pod_spec = json!({
        "automountServiceAccountToken": false,
        "enableServiceLinks": false,
        "terminationGracePeriodSeconds": grace_seconds(t),
        "securityContext": {
            "runAsNonRoot": true,
            "runAsUser": 65532,
            "runAsGroup": 65532,
            "fsGroup": 65532,
            "fsGroupChangePolicy": "OnRootMismatch",
            "seccompProfile": {"type": "RuntimeDefault"},
            "sysctls": [{"name": "net.ipv4.ip_unprivileged_port_start", "value": "0"}],
        },
        "containers": [container],
        "volumes": [{"name": "snapshot-tls", "secret": {"secretName": crate::identity::secret_name(&name), "defaultMode": 0o440}}],
    });
    append(&mut pod_spec["volumes"], &t.waf.volumes);
    if !t.service_account.is_empty() {
        pod_spec["serviceAccountName"] = json!(t.service_account);
    }
    for (k, v) in scheduling_fields(Value::Object(t.scheduling.clone())) {
        pod_spec[k] = v;
    }
    if !t.image_pull_secrets.is_empty() {
        pod_spec["imagePullSecrets"] = t
            .image_pull_secrets
            .iter()
            .map(|n| json!({ "name": n }))
            .collect();
    }
    let mut pod_labels = labels(gateway);
    pod_labels.remove("app.kubernetes.io/managed-by");
    if label_value_ok(uid) {
        pod_labels.insert(GATEWAY_UID_LABEL.into(), uid.to_owned());
    }
    let mut pod_metadata = json!({ "labels": pod_labels });
    if !t.waf.pod_annotations.is_empty() {
        pod_metadata["annotations"] = json!(t.waf.pod_annotations);
    }
    let deployment = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": metadata(&name, controller_namespace, gateway, uid),
        "spec": {
            "replicas": t.replicas,
            "minReadySeconds": min_ready_seconds(t),
            "selector": {"matchLabels": sel},
            "strategy": {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 0, "maxSurge": 1}},
            "template": {"metadata": pod_metadata, "spec": pod_spec},
        },
    });
    let lb = t.service_type == "LoadBalancer";
    let mut service_spec = json!({
        "type": if lb { "LoadBalancer" } else { "ClusterIP" },
        "selector": sel,
        "ports": ports.iter().map(|p| json!({
            "name": format!("{}-{}", p.protocol.to_ascii_lowercase(), p.port),
            "port": p.port,
            "targetPort": p.port,
            "protocol": p.protocol,
        })).collect::<Vec<_>>(),
    });
    if lb {
        service_spec["externalTrafficPolicy"] = json!("Local");
    }
    let service = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": metadata(&name, controller_namespace, gateway, uid),
        "spec": service_spec,
    });
    let mut ingress = vec![json!({
        "ports": ports.iter().map(|p| json!({"port": p.port, "protocol": p.protocol})).collect::<Vec<_>>(),
    })];
    ingress.push(json!({
        "from": [{
            "namespaceSelector": {"matchLabels": {NAMESPACE_NAME_LABEL: controller_namespace}},
            "podSelector": {"matchLabels": t.controller_pod_labels},
        }],
        "ports": [{"port": SNAPSHOT_PORT, "protocol": "TCP"}],
    }));
    if !t.waf.callers.is_empty() {
        ingress.push(json!({
            "from": t.waf.callers,
            "ports": [{"port": SNAPSHOT_PORT, "protocol": "TCP"}],
        }));
    }
    if !t.monitoring_selectors.is_empty() {
        ingress.push(json!({
            "from": t.monitoring_selectors,
            "ports": [{"port": ADMIN_PORT, "protocol": "TCP"}],
        }));
    }
    let mut egress_rules: BTreeMap<(String, String), Vec<Value>> = BTreeMap::new();
    let mut selectors: BTreeMap<(String, String), &BTreeMap<String, String>> = BTreeMap::new();
    for e in egress {
        if e.service.selector.is_empty() {
            continue;
        }
        let Some(sp) = e.service.ports.iter().find(|p| p.port == e.port) else {
            continue;
        };
        let key = (e.service.key.namespace.clone(), e.service.key.name.clone());
        selectors.insert(key.clone(), &e.service.selector);
        let entry = json!({"port": sp.target_port, "protocol": sp.protocol});
        let list = egress_rules.entry(key).or_default();
        if !list.contains(&entry) {
            list.push(entry);
        }
    }
    let egress: Vec<Value> = egress_rules
        .into_iter()
        .map(|(key, ports)| {
            json!({
                "to": [{
                    "namespaceSelector": {"matchLabels": {NAMESPACE_NAME_LABEL: key.0}},
                    "podSelector": {"matchLabels": selectors[&key]},
                }],
                "ports": ports,
            })
        })
        .chain(fetch_egress(t, fetch_ports))
        .chain(t.waf.egress.iter().cloned())
        .collect();
    let network_policy = json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": metadata(&name, controller_namespace, gateway, uid),
        "spec": {
            "podSelector": {"matchLabels": sel},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": ingress,
            "egress": egress,
        },
    });
    let pdb = (t.replicas >= 2).then(|| {
        json!({
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": metadata(&name, controller_namespace, gateway, uid),
            "spec": {"minAvailable": 1, "selector": {"matchLabels": sel}},
        })
    });
    ProvisionSpec {
        name,
        namespace: controller_namespace.to_owned(),
        deployment,
        service,
        network_policy,
        pdb,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ServicePortView;

    fn gw(name: &str) -> NsName {
        NsName {
            namespace: "app".into(),
            name: name.into(),
        }
    }

    fn template() -> DataPlaneTemplate {
        DataPlaneTemplate {
            image: "example.com/fastwaf:dev".into(),
            replicas: 2,
            service_type: "LoadBalancer".into(),
            controller_san: "fastwaf-gateway-controller.fastwaf-system.svc".into(),
            controller_pod_labels: BTreeMap::from([(
                "app.kubernetes.io/component".into(),
                "gateway-controller".into(),
            )]),
            ..DataPlaneTemplate::default()
        }
    }

    #[test]
    fn names_are_stable_hashes() {
        assert_eq!(object_name(&gw("a")), object_name(&gw("a")));
        assert_ne!(object_name(&gw("a")), object_name(&gw("b")));
        assert_eq!(object_name(&gw("a")).len(), 63);
        assert!(label_value_ok(&gateway_hash(&gw(&"y".repeat(253)))));
        let mut ann = BTreeMap::new();
        ann.insert(GATEWAY_ANNOTATION.to_owned(), "app/a".to_owned());
        assert!(owned_by(&ann, &gw("a")));
        assert!(!owned_by(&ann, &gw("b")));
        assert!(!owned_by(&BTreeMap::new(), &gw("a")));
        let long = gw(&"x".repeat(200));
        let l = labels(&long);
        assert!(!l.contains_key(GATEWAY_NAME_LABEL));
        assert_eq!(l[GATEWAY_NAMESPACE_LABEL], "app");
        assert_eq!(labels(&gw("a"))[GATEWAY_NAME_LABEL], "a");
    }

    #[test]
    fn deployment_is_hardened_and_drains() {
        let p = render(
            &gw("a"),
            "uid-a",
            "fastwaf-system",
            &template(),
            &[ServingPort {
                port: 443,
                protocol: "TCP",
            }],
            &[],
            &BTreeSet::new(),
        );
        let pod = &p.deployment["spec"]["template"]["spec"];
        assert_eq!(pod["automountServiceAccountToken"], false);
        assert_eq!(pod["terminationGracePeriodSeconds"], 50);
        assert_eq!(
            pod["securityContext"]["sysctls"][0]["name"],
            "net.ipv4.ip_unprivileged_port_start"
        );
        let c = &pod["containers"][0];
        assert_eq!(c["securityContext"]["readOnlyRootFilesystem"], true);
        let tls = pod["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == "snapshot-tls")
            .unwrap();
        assert_eq!(tls["secret"]["defaultMode"], 0o440);
        assert_eq!(
            tls["secret"]["secretName"],
            format!("{}-tls", object_name(&gw("a")))
        );
        let env = c["env"].as_array().unwrap();
        for (k, v) in [
            ("FASTWAF_GATEWAY_NAMESPACE", "app"),
            ("FASTWAF_GATEWAY_NAME", "a"),
            ("FASTWAF_GATEWAY_UID", "uid-a"),
        ] {
            assert!(env.contains(&json!({"name": k, "value": v})), "{k}");
        }
        assert_eq!(
            p.deployment["spec"]["template"]["metadata"]["labels"][GATEWAY_UID_LABEL],
            "uid-a"
        );
        assert!(
            p.deployment["spec"]["selector"]["matchLabels"]
                .get(GATEWAY_UID_LABEL)
                .is_none()
        );
        for o in p.objects() {
            assert_eq!(
                o["metadata"]["annotations"][GATEWAY_UID_ANNOTATION],
                "uid-a"
            );
            assert_eq!(o["metadata"]["annotations"][GATEWAY_ANNOTATION], "app/a");
        }
        assert_eq!(
            pod["securityContext"]["fsGroup"], c["securityContext"]["runAsUser"],
            "the 0440 snapshot TLS files must be group-readable by the non-root user"
        );
        assert!(
            pod["volumes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| v.get("emptyDir").is_none())
        );
        assert_eq!(
            p.deployment["spec"]["strategy"]["rollingUpdate"],
            json!({"maxUnavailable": 0, "maxSurge": 1})
        );
        assert_eq!(p.pdb.as_ref().unwrap()["spec"]["minAvailable"], 1);
        assert_eq!(p.service["spec"]["externalTrafficPolicy"], "Local");
        assert_eq!(p.deployment["spec"]["minReadySeconds"], 35);
        assert!(
            c["env"]
                .as_array()
                .unwrap()
                .contains(&json!({"name": "MIMALLOC_ALLOW_THP", "value": "0"})),
            "the allocator starts with transparent huge pages off, before the proxy's own switch"
        );
        assert_eq!(p.objects().len(), 4);
        let mut one = template();
        one.replicas = 1;
        one.service_type = "ClusterIP".into();
        let p1 = render(
            &gw("a"),
            "uid-a",
            "fastwaf-system",
            &one,
            &[],
            &[],
            &BTreeSet::new(),
        );
        assert!(p1.pdb.is_none());
        assert!(p1.service["spec"].get("externalTrafficPolicy").is_none());
    }

    #[test]
    fn proxy_pods_get_the_waf_configuration_and_what_its_plugins_need() {
        let mut t = template();
        t.waf = serde_json::from_value(json!({
            "configFile": "/etc/fastwaf/config/dataplane.yaml",
            "env": [{"name": "A", "value": "b"}],
            "volumes": [{"name": "config", "configMap": {"name": "waf"}}],
            "volumeMounts": [{"name": "config", "mountPath": "/etc/fastwaf/config", "readOnly": true}],
            "podAnnotations": {"checksum/config": "1"},
            "callers": [{"podSelector": {"matchLabels": {"app": "console"}}}],
            "egress": [{"ports": [{"port": 6379, "protocol": "TCP"}]}],
        }))
        .unwrap();
        let none = BTreeSet::new();
        let p = render(&gw("a"), "uid-a", "fastwaf-system", &t, &[], &[], &none);
        let template = &p.deployment["spec"]["template"];
        assert_eq!(template["metadata"]["annotations"]["checksum/config"], "1");
        let (pod, container) = (&template["spec"], &template["spec"]["containers"][0]);
        let env = container["env"].as_array().unwrap();
        assert!(env.contains(
            &json!({"name": "FASTWAF_CONFIG", "value": "/etc/fastwaf/config/dataplane.yaml"})
        ));
        assert!(env.contains(&json!({"name": "A", "value": "b"})));
        assert_eq!(pod["volumes"][0]["name"], "snapshot-tls");
        assert_eq!(pod["volumes"][1], t.waf.volumes[0]);
        assert_eq!(container["volumeMounts"][1], t.waf.volume_mounts[0]);
        let policy = &p.network_policy["spec"];
        assert!(policy["ingress"].as_array().unwrap().contains(&json!({
            "from": t.waf.callers,
            "ports": [{"port": SNAPSHOT_PORT, "protocol": "TCP"}],
        })));
        assert_eq!(policy["egress"], json!(t.waf.egress));
        assert!(serde_json::from_value::<crate::ProxyWaf>(json!({"volume": []})).is_err());
    }

    #[test]
    fn proxy_pods_use_the_configured_service_account_and_scheduling() {
        let plain = render(
            &gw("a"),
            "uid-a",
            "fastwaf-system",
            &template(),
            &[],
            &[],
            &BTreeSet::new(),
        );
        let pod = &plain.deployment["spec"]["template"]["spec"];
        for k in [
            "serviceAccountName",
            "nodeSelector",
            "affinity",
            "tolerations",
        ] {
            assert!(pod.get(k).is_none(), "{k} set without configuration");
        }
        let mut t = template();
        t.service_account = "fastwaf-gateway-proxy".into();
        t.scheduling = scheduling_fields(json!({
            "nodeSelector": {"kubernetes.io/os": "linux"},
            "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                "nodeSelectorTerms": [{"matchExpressions": [{
                    "key": "kubernetes.io/hostname", "operator": "In", "values": ["node-a"]}]}]}}},
            "tolerations": [],
            "hostNetwork": true,
            "containers": [],
        }));
        let p = render(
            &gw("a"),
            "uid-a",
            "fastwaf-system",
            &t,
            &[],
            &[],
            &BTreeSet::new(),
        );
        let pod = &p.deployment["spec"]["template"]["spec"];
        assert_eq!(pod["serviceAccountName"], "fastwaf-gateway-proxy");
        assert_eq!(pod["automountServiceAccountToken"], false);
        assert_eq!(pod["nodeSelector"], json!({"kubernetes.io/os": "linux"}));
        assert_eq!(
            pod["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
                [0]["matchExpressions"][0]["values"],
            json!(["node-a"])
        );
        assert!(pod.get("tolerations").is_none());
        assert!(pod.get("hostNetwork").is_none());
        assert_eq!(pod["containers"].as_array().unwrap().len(), 1);
        assert_eq!(
            scheduling_fields(json!(["nodeSelector"])),
            serde_json::Map::new()
        );
    }

    #[test]
    fn rollout_waits_one_drain_between_old_pods() {
        let mut t = template();
        t.drain.accept_grace_ms = 7_000;
        t.drain.window_ms = 60_500;
        let p = render(
            &gw("a"),
            "uid-a",
            "fastwaf-system",
            &t,
            &[],
            &[],
            &BTreeSet::new(),
        );
        let spec = &p.deployment["spec"];
        assert_eq!(spec["minReadySeconds"], 68, "ceil(7 s + 60.5 s)");
        assert_eq!(
            spec["template"]["spec"]["terminationGracePeriodSeconds"],
            68 + 15
        );
        assert!(
            spec["minReadySeconds"].as_u64().unwrap()
                >= (u64::from(t.drain.accept_grace_ms) + u64::from(t.drain.window_ms)) / 1000,
            "a new pod is available only after the previous old pod's drain"
        );
        assert_eq!(
            spec["strategy"]["rollingUpdate"],
            json!({"maxUnavailable": 0, "maxSurge": 1})
        );
    }

    #[test]
    fn network_policy_allows_only_backends_and_the_controller() {
        let svc = ServiceView {
            key: NsName {
                namespace: "mqtt".into(),
                name: "broker".into(),
            },
            type_: "ClusterIP".into(),
            cluster_ips: vec!["198.51.100.10".into()],
            ports: vec![ServicePortView {
                name: Some("mqtt".into()),
                port: 1883,
                protocol: "TCP".into(),
                target_port: json!("mqtt"),
                app_protocol: None,
            }],
            selector: BTreeMap::from([("app".into(), "broker".into())]),
            ingress: vec![],
        };
        let p = render(
            &gw("a"),
            "uid-a",
            "fastwaf-system",
            &template(),
            &[
                ServingPort {
                    port: 1883,
                    protocol: "TCP",
                },
                ServingPort {
                    port: 5683,
                    protocol: "UDP",
                },
            ],
            &[
                EgressTarget {
                    service: svc.clone(),
                    port: 1883,
                },
                EgressTarget {
                    service: svc,
                    port: 1883,
                },
            ],
            &BTreeSet::new(),
        );
        let spec = &p.network_policy["spec"];
        assert_eq!(spec["policyTypes"], json!(["Ingress", "Egress"]));
        let egress = spec["egress"].as_array().unwrap();
        assert_eq!(egress.len(), 1);
        assert_eq!(
            egress[0]["ports"],
            json!([{"port": "mqtt", "protocol": "TCP"}])
        );
        assert_eq!(
            egress[0]["to"][0]["namespaceSelector"]["matchLabels"][NAMESPACE_NAME_LABEL],
            "mqtt"
        );
        let ingress = spec["ingress"].as_array().unwrap();
        assert_eq!(ingress[1]["ports"][0]["port"], SNAPSHOT_PORT);
        assert_eq!(ingress.len(), 2);
        let svc_ports = p.service["spec"]["ports"].as_array().unwrap();
        assert_eq!(svc_ports.len(), 2);
        assert_eq!(svc_ports[1]["protocol"], "UDP");
    }
}
