//! Reading the cluster with the caller's kubeconfig: FastWafPolicy objects, the Gateway API
//! objects they attach to, the API specs and rule sets they reference, the installed CVE rule
//! packs, and the controller's configuration with the installation settings. Only `get` and `list`; nothing is written.

use std::collections::BTreeSet;
use std::path::PathBuf;

use fastwaf_controller::config::ControllerConfig;
use fastwaf_controller::model::gateway_api_resource;
use fastwaf_controller::{apispec, installation, ruleset};
use k8s_openapi::api::core::v1::ConfigMap;
use kube::api::{Api, ApiResource, DynamicObject, ListParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use kube::{Client, Config};
use serde_json::{Value, json};

use super::ToolError;

/// How to reach the cluster and where FastWAF is installed.
#[derive(Clone, Debug)]
pub struct ClusterOptions {
    /// Kubeconfig file (default: `KUBECONFIG`, `~/.kube/config`, then in-cluster).
    pub kubeconfig: Option<PathBuf>,
    /// Kubeconfig context (default: the current context).
    pub context: Option<String>,
    /// Namespace FastWAF is installed in.
    pub namespace: String,
    /// The controller's configuration ConfigMap (key `controller.yaml`).
    pub controller_config_map: String,
}

impl Default for ClusterOptions {
    fn default() -> Self {
        ClusterOptions {
            kubeconfig: None,
            context: None,
            namespace: "fastwaf-system".to_owned(),
            controller_config_map: "fastwaf-controller-config".to_owned(),
        }
    }
}

/// A client from the caller's kubeconfig.
pub async fn client(opts: &ClusterOptions) -> Result<Client, String> {
    let kco = KubeConfigOptions {
        context: opts.context.clone(),
        cluster: None,
        user: None,
    };
    let config = match &opts.kubeconfig {
        Some(path) => {
            let kc = Kubeconfig::read_from(path)
                .map_err(|e| format!("kubeconfig {}: {e}", path.display()))?;
            Config::from_custom_kubeconfig(kc, &kco)
                .await
                .map_err(|e| format!("kubeconfig {}: {e}", path.display()))?
        }
        None if opts.context.is_some() => Config::from_kubeconfig(&kco)
            .await
            .map_err(|e| format!("kubeconfig: {e}"))?,
        None => Config::infer()
            .await
            .map_err(|e| format!("no Kubernetes configuration: {e}"))?,
    };
    Client::try_from(config).map_err(|e| format!("Kubernetes client: {e}"))
}

/// A Kubernetes API error as a tool error (RBAC refusals keep the API server's message).
pub fn api_error(what: &str, e: kube::Error) -> ToolError {
    match e {
        kube::Error::Api(s) if s.code == 401 || s.code == 403 => ToolError::Denied(format!(
            "{what}: the API server refused ({} {}): {}",
            s.code, s.reason, s.message
        )),
        kube::Error::Api(s) => ToolError::Cluster(format!(
            "{what}: HTTP {} {}: {}",
            s.code, s.reason, s.message
        )),
        other => ToolError::Cluster(format!("{what}: {other}")),
    }
}

fn not_found(e: &kube::Error) -> bool {
    matches!(e, kube::Error::Api(s) if s.code == 404)
}

/// The FastWafPolicy API resource.
pub fn policy_resource() -> ApiResource {
    ApiResource {
        group: fastwaf_controller::crd::GROUP.to_owned(),
        version: fastwaf_controller::crd::VERSION.to_owned(),
        api_version: fastwaf_controller::crd::API_VERSION.to_owned(),
        kind: fastwaf_controller::crd::KIND.to_owned(),
        plural: "fastwafpolicies".to_owned(),
    }
}

/// Lists objects of a resource as documents with `apiVersion` and `kind` (list items carry
/// neither) and without `managedFields`.
async fn list_docs(
    client: &Client,
    ar: &ApiResource,
    namespace: Option<&str>,
) -> Result<Vec<Value>, kube::Error> {
    let api: Api<DynamicObject> = match namespace {
        Some(ns) => Api::namespaced_with(client.clone(), ns, ar),
        None => Api::all_with(client.clone(), ar),
    };
    let list = api.list(&ListParams::default()).await?;
    Ok(list
        .items
        .into_iter()
        .filter_map(|o| document(o, ar))
        .collect())
}

fn document(mut o: DynamicObject, ar: &ApiResource) -> Option<Value> {
    o.metadata.managed_fields = None;
    let mut v = serde_json::to_value(&o).ok()?;
    let m = v.as_object_mut()?;
    m.insert("apiVersion".into(), json!(ar.api_version));
    m.insert("kind".into(), json!(ar.kind));
    Some(v)
}

/// FastWafPolicy objects, of one namespace or of all.
pub async fn list_policies(
    client: &Client,
    namespace: Option<&str>,
) -> Result<Vec<Value>, ToolError> {
    list_docs(client, &policy_resource(), namespace)
        .await
        .map_err(|e| api_error("list fastwafpolicies", e))
}

/// What the controller reads, gathered from the cluster for an offline reconcile.
#[derive(Debug, Default)]
pub struct ClusterWorld {
    /// Policies, Gateway API objects, referenced API specs and rule sets, installed CVE rule packs
    /// and the FastWafInstallation as documents.
    pub documents: Vec<Value>,
    /// The controller's configuration, when readable.
    pub config: Option<ControllerConfig>,
    /// The merge-code version the controller publishes, when readable.
    pub controller_merge_code: Option<String>,
    /// What could not be read and what was assumed instead.
    pub notes: Vec<String>,
}

/// `(kind, namespace, name)` of every FastWafApiSpec and FastWafRuleSet a policy references,
/// the namespace defaulting to the policy's.
pub fn referenced_objects(policy: &Value) -> BTreeSet<(&'static str, String, String)> {
    let own = policy
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let mut out = BTreeSet::new();
    for block in ["defaults", "overrides"] {
        for (path, field, kind) in [
            ("openapi/sources", "/apiSpecRef", apispec::KIND),
            ("signatures/ruleSetRefs", "", ruleset::KIND),
            ("virtualPatchRefs", "", ruleset::KIND),
            ("ipReputation/ruleSetRefs", "", ruleset::KIND),
            ("protocols/graphql/schemaRef", "", apispec::KIND),
            ("protocols/grpc/descriptorSetRef", "", apispec::KIND),
        ] {
            let items = match policy.pointer(&format!("/spec/{block}/{path}")) {
                Some(Value::Array(list)) => list.as_slice(),
                Some(one) => std::slice::from_ref(one),
                None => &[],
            };
            for r in items.iter().filter_map(|i| i.pointer(field)) {
                if let Some(name) = r.get("name").and_then(Value::as_str) {
                    let ns = r.get("namespace").and_then(Value::as_str).unwrap_or(own);
                    out.insert((kind, ns.to_owned(), name.to_owned()));
                }
            }
        }
    }
    out
}

/// The API resource of a FastWAF kind other than the policy.
fn fastwaf_resource(kind: &str) -> ApiResource {
    ApiResource {
        kind: kind.to_owned(),
        plural: format!("{}s", kind.to_ascii_lowercase()),
        ..policy_resource()
    }
}

async fn get_config_map(
    client: &Client,
    namespace: &str,
    name: &str,
) -> Result<Option<ConfigMap>, kube::Error> {
    let api: Api<ConfigMap> = Api::namespaced(client.clone(), namespace);
    api.get_opt(name).await
}

/// Reads what the controller reads. Missing optional kinds (GRPCRoute, ReferenceGrant) and
/// unreadable FastWAF objects become notes; the policies and the Gateway API core kinds are
/// required.
pub async fn read_world(client: &Client, opts: &ClusterOptions) -> Result<ClusterWorld, ToolError> {
    let mut w = ClusterWorld::default();
    let policies = list_policies(client, None).await?;
    for kind in [
        "GatewayClass",
        "Gateway",
        "HTTPRoute",
        "GRPCRoute",
        "ReferenceGrant",
    ] {
        let ar = gateway_api_resource(kind);
        match list_docs(client, &ar, None).await {
            Ok(docs) => w.documents.extend(docs),
            Err(e) if not_found(&e) && matches!(kind, "GRPCRoute" | "ReferenceGrant") => {
                w.notes.push(format!(
                    "{kind} ({}) is not served by this cluster; none were read",
                    ar.api_version
                ));
            }
            Err(e) => return Err(api_error(&format!("list {}", ar.plural), e)),
        }
    }
    let mut wanted = BTreeSet::new();
    for p in &policies {
        wanted.extend(referenced_objects(p));
    }
    w.documents.extend(policies);
    let packs = fastwaf_resource(ruleset::KIND);
    match list_docs(client, &packs, Some(&opts.namespace)).await {
        Ok(docs) => {
            for d in &docs {
                if let Some(name) = d.pointer("/metadata/name").and_then(Value::as_str) {
                    wanted.remove(&(ruleset::KIND, opts.namespace.clone(), name.to_owned()));
                }
            }
            w.documents.extend(docs);
        }
        Err(e) => w.notes.push(format!(
            "installed CVE rule packs of namespace {} could not be read ({}); computed without them",
            opts.namespace,
            api_error("list", e)
        )),
    }
    for (kind, ns, name) in wanted {
        let ar = fastwaf_resource(kind);
        let api: Api<DynamicObject> = Api::namespaced_with(client.clone(), &ns, &ar);
        match api.get_opt(&name).await {
            Ok(Some(o)) => w.documents.extend(document(o, &ar)),
            Ok(None) => w.notes.push(format!(
                "{kind} {ns}/{name} referenced by a policy does not exist"
            )),
            Err(e) => w.notes.push(format!(
                "{kind} {ns}/{name} referenced by a policy could not be read: {}",
                api_error("get", e)
            )),
        }
    }
    match list_docs(client, &fastwaf_resource(installation::KIND), None).await {
        Ok(docs) => w.documents.extend(docs),
        Err(e) => w.notes.push(format!(
            "the FastWafInstallation could not be read ({}); the controller configuration alone applies",
            api_error("list", e)
        )),
    }
    let mut config = None;
    match get_config_map(client, &opts.namespace, &opts.controller_config_map).await {
        Ok(Some(cm)) => {
            let text = cm
                .data
                .as_ref()
                .and_then(|d| d.get("controller.yaml"))
                .cloned()
                .unwrap_or_default();
            match ControllerConfig::from_yaml(text.as_bytes()) {
                Ok(c) => config = Some(c),
                Err(e) => w.notes.push(format!(
                    "controller configuration {}/{} does not parse ({}: {}); built-in defaults used",
                    opts.namespace, opts.controller_config_map, e.path, e.message
                )),
            }
        }
        Ok(None) => w.notes.push(format!(
            "controller configuration ConfigMap {}/{} not found; built-in defaults used (set --controller-config-map)",
            opts.namespace, opts.controller_config_map
        )),
        Err(e) => w.notes.push(format!(
            "controller configuration {}/{} could not be read ({}); built-in defaults used",
            opts.namespace,
            opts.controller_config_map,
            api_error("get", e)
        )),
    }
    if let Ok(Some(cm)) = get_config_map(
        client,
        &opts.namespace,
        fastwaf_controller::summary::ENTITLEMENTS_CONFIG_MAP,
    )
    .await
    {
        w.controller_merge_code = cm
            .data
            .as_ref()
            .and_then(|d| d.get(fastwaf_controller::summary::SUMMARY_KEY))
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .and_then(|v| {
                v.get("mergeCodeVersion")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
    } else {
        w.notes.push(format!(
            "the controller's merge-code version could not be read ({}/{}); effective settings are computed with this binary's merge code",
            opts.namespace,
            fastwaf_controller::summary::ENTITLEMENTS_CONFIG_MAP
        ));
    }
    w.config = config;
    Ok(w)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_references_default_to_the_policy_namespace() {
        let p = json!({"metadata": {"namespace": "shop", "name": "p"}, "spec": {
            "defaults": {
                "openapi": {"sources": [{"name": "o", "apiSpecRef": {"name": "orders"}}, {"name": "i", "inline": "x"}]},
                "signatures": {"ruleSetRefs": [{"name": "rules", "namespace": "sec"}]},
                "protocols": {"graphql": {"schemaRef": {"name": "schema"}}},
                "ipReputation": {"ruleSetRefs": [{"name": "lists"}]},
            },
            "overrides": {"virtualPatchRefs": [{"name": "strapi", "namespace": "sec"}]},
        }});
        let own = |k: &'static str, ns: &str, n: &str| (k, ns.to_owned(), n.to_owned());
        assert_eq!(
            referenced_objects(&p).into_iter().collect::<Vec<_>>(),
            [
                own(apispec::KIND, "shop", "orders"),
                own(apispec::KIND, "shop", "schema"),
                own(ruleset::KIND, "sec", "rules"),
                own(ruleset::KIND, "sec", "strapi"),
                own(ruleset::KIND, "shop", "lists"),
            ]
        );
        assert_eq!(fastwaf_resource(ruleset::KIND).plural, "fastwafrulesets");
    }
}
