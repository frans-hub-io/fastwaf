//! Integration suite against a real kube-apiserver + etcd (envtest binaries).
//!
//! Gated: runs only when `FASTWAF_ENVTEST_DIR` (etcd, kube-apiserver) is set. Also reads
//! `FASTWAF_TEST_CRDS` (colon-separated CRD files: Gateway API standard and experimental, Envoy
//! Gateway, kgateway, Istio, Traefik) and `FASTWAF_TEST_HOST_IP` (a non-loopback address of
//! this host: fake data-plane Pods point at in-process snapshot sinks listening there).
//!
//! One apiserver serves every scenario in order; each scenario cleans up after itself.

mod support;

use std::collections::HashMap;
use std::io::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastwaf_controller::ControllerPlugins;
use fastwaf_controller::config::{PackSource, RouteAttachment};
use fastwaf_controller::ruleset::{
    ANNOTATION_FEED_SEQUENCE, FEED, FastWafRuleSet, LABEL_DEFAULT_PACK, LABEL_MANAGED_BY,
    MANAGED_BY,
};
use fastwaf_core::{Digest, RouteKind};
use fastwaf_snapshot::ObjectKind;
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::ConfigMap;
use kube::api::DeleteParams;
use serde_json::{Value, json};
use support::licensing::{
    NOOP, NoopExtension, RecordedUids, TestClock, TestEntitlements, TestUrlSource, UrlDocs,
    noop_registry,
};
use support::*;

const EG: &str = "gateway.envoyproxy.io/gatewayclass-controller";
const KG: &str = "kgateway.dev/kgateway";
const ISTIO: &str = "istio.io/gateway-controller";
const TRAEFIK: &str = "traefik.io/gateway-controller";
const GW: &str = "gateway.networking.k8s.io/v1";
const FWP: &str = "fastwaf.franshub.io/v1beta1";
const PROGRAMMED: &str = "fastwaf.franshub.io/Programmed";
const RESOLVED: &str = "fastwaf.franshub.io/ResolvedRefs";
const LICENSED: &str = "fastwaf.franshub.io/Licensed";
const FAIL_MODE: &str = "fastwaf.franshub.io/GatewayFailMode";
const KGW: &str = "gateway.kgateway.dev/v1alpha1";
const FAIL_OPEN_EXT_PROC: &str =
    "fastwaf_controller_fail_open_extensions{gateway=\"kgateway\",filter=\"ext_proc\"}";
const ORDERS_URL: &str = "https://example.com/specs/orders.json";
const ORDERS_SPEC: &str = r#"{"openapi":"3.1.0","info":{"title":"orders","version":"1"},"paths":{"/orders":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#;
const REMOTE_URL: &str = "https://specs.example.com/orders.json";
const ORDERS_SPEC_V2: &str = r#"{"openapi":"3.1.0","info":{"title":"orders","version":"2"},"paths":{"/orders":{"get":{"responses":{"200":{"description":"ok"}}}},"/orders/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}],"responses":{"200":{"description":"ok"}}}}}}"#;

struct Env {
    cluster: Cluster,
    host: IpAddr,
}

fn env() -> Option<(PathBuf, Vec<PathBuf>, IpAddr)> {
    let dir = std::env::var_os("FASTWAF_ENVTEST_DIR")?;
    let crds = std::env::var("FASTWAF_TEST_CRDS")
        .expect("FASTWAF_TEST_CRDS is required with FASTWAF_ENVTEST_DIR");
    let host: IpAddr = std::env::var("FASTWAF_TEST_HOST_IP")
        .expect("FASTWAF_TEST_HOST_IP is required with FASTWAF_ENVTEST_DIR")
        .parse()
        .expect("FASTWAF_TEST_HOST_IP");
    assert!(
        !host.is_loopback(),
        "FASTWAF_TEST_HOST_IP must not be a loopback address"
    );
    Some((
        PathBuf::from(dir),
        crds.split(':')
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect(),
        host,
    ))
}

async fn gateway_class(e: &Env, name: &str, controller: &str) {
    apply(&e.cluster.client, json!({"apiVersion": GW, "kind": "GatewayClass", "metadata": {"name": name}, "spec": {"controllerName": controller}})).await;
}

async fn gateway(e: &Env, name: &str, class: &str) {
    apply(
        &e.cluster.client,
        json!({"apiVersion": GW, "kind": "Gateway", "metadata": {"name": name, "namespace": "infra"},
               "spec": {"gatewayClassName": class, "listeners": [
                   {"name": "http", "port": 80, "protocol": "HTTP", "allowedRoutes": {"namespaces": {"from": "All"}}},
                   {"name": "https", "port": 8443, "protocol": "HTTP", "allowedRoutes": {"namespaces": {"from": "All"}}}]}}),
    )
    .await;
}

async fn route(
    e: &Env,
    name: &str,
    gw: &str,
    controller: &str,
    rules: &[&str],
    filters: Option<Value>,
) {
    let rules: Vec<Value> = rules
        .iter()
        .map(|r| {
            let mut v = json!({"name": r, "backendRefs": [{"name": "orders", "port": 8080}]});
            if let Some(f) = &filters {
                v["filters"] = f.clone();
            }
            v
        })
        .collect();
    apply(
        &e.cluster.client,
        json!({"apiVersion": GW, "kind": "HTTPRoute", "metadata": {"name": name, "namespace": "shop"},
               "spec": {"parentRefs": [{"name": gw, "namespace": "infra"}], "hostnames": ["shop.example.com"], "rules": rules}}),
    )
    .await;
    accept_route(
        &e.cluster.client,
        "HTTPRoute",
        "shop",
        name,
        &[("infra", gw, controller)],
    )
    .await;
}

async fn fwp(e: &Env, ns: &str, name: &str, targets: Value, defaults: Value) {
    apply(
        &e.cluster.client,
        json!({"apiVersion": FWP, "kind": "FastWafPolicy", "metadata": {"name": name, "namespace": ns},
               "spec": {"targetRefs": targets, "defaults": defaults}}),
    )
    .await;
}

fn route_target(name: &str) -> Value {
    json!([{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": name}])
}

fn gw_target(name: &str) -> Value {
    json!([{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": name}])
}

/// The route binding's policy in the sink's applied snapshot.
fn sink_route_policy(
    sink: &Sink,
    name: &str,
) -> Option<(Digest, std::sync::Arc<fastwaf_ir::PolicyIr>, u64, u64)> {
    let s = sink.snapshot()?;
    let b = s.bindings.routes.iter().find(|r| {
        r.kind == RouteKind::HttpRoute
            && r.namespace == "shop"
            && r.name == name
            && r.rule.is_none()
    })?;
    let p = s.policy(&b.policy)?;
    Some((
        b.policy,
        std::sync::Arc::clone(&p.ir),
        s.manifest.epoch,
        s.manifest.sequence,
    ))
}

async fn cleanup(e: &Env) {
    let c = &e.cluster.client;
    for (ns, kind, av) in [
        ("shop", "FastWafPolicy", FWP),
        ("infra", "FastWafPolicy", FWP),
        ("shop", "HTTPRoute", GW),
        ("infra", "Gateway", GW),
        ("shop", "FastWafApiSpec", FWP),
        ("infra", "FastWafApiSpec", FWP),
    ] {
        for n in list_names(c, av, kind).await {
            let (ons, name) = n.split_once('/').unwrap();
            if ons == ns {
                delete(c, av, kind, ns, name).await;
            }
        }
    }
    eventually("glue cleaned up", || async {
        let mut left = Vec::new();
        for (av, kind) in [
            ("gateway.envoyproxy.io/v1alpha1", "EnvoyExtensionPolicy"),
            ("gateway.envoyproxy.io/v1alpha1", "ClientTrafficPolicy"),
            ("gateway.kgateway.dev/v1alpha1", "TrafficPolicy"),
            ("gateway.kgateway.dev/v1alpha1", "GatewayExtension"),
            ("networking.istio.io/v1alpha3", "EnvoyFilter"),
            ("traefik.io/v1alpha1", "Middleware"),
            ("gateway.networking.k8s.io/v1beta1", "ReferenceGrant"),
        ] {
            left.extend(list_names(c, av, kind).await);
        }
        left.is_empty().then_some(())
    })
    .await;
}

async fn license_secret(e: &Env, content: Option<&[u8]>) {
    let c = &e.cluster.client;
    match content {
        Some(bytes) => {
            apply(
                c,
                json!({"apiVersion": "v1", "kind": "Secret",
                       "metadata": {"name": "fastwaf-license", "namespace": CONTROLLER_NS},
                       "data": {"license.json": base64_encode(bytes)}}),
            )
            .await
        }
        None => delete(c, "v1", "Secret", CONTROLLER_NS, "fastwaf-license").await,
    }
}

async fn config_map(e: &Env, name: &str) -> Option<ConfigMap> {
    kube::Api::<ConfigMap>::namespaced(e.cluster.client.clone(), CONTROLLER_NS)
        .get_opt(name)
        .await
        .ok()
        .flatten()
}

/// Keys the entitlement summary may carry (no license document, signature or reason text).
const SUMMARY_KEYS: [&str; 16] = [
    "edition",
    "state",
    "licenseId",
    "licensee",
    "notBefore",
    "expiresAt",
    "graceDays",
    "graceEndsAt",
    "features",
    "freeze",
    "frozenSince",
    "clusterBinding",
    "productionClusters",
    "controllerVersion",
    "mergeCodeVersion",
    "updatedAt",
];

/// The parsed `summary.json` of ConfigMap `fastwaf-entitlements`.
async fn entitlement_summary(e: &Env) -> Option<Value> {
    let cm = config_map(e, "fastwaf-entitlements").await?;
    let v: Value = serde_json::from_str(cm.data?.get("summary.json")?).ok()?;
    for k in v.as_object()?.keys() {
        assert!(
            SUMMARY_KEYS.contains(&k.as_str()),
            "unexpected key {k}: {v}"
        );
    }
    Some(v)
}

async fn policy_uid(e: &Env, ns: &str, name: &str) -> String {
    policy(&e.cluster.client, ns, name)
        .await
        .and_then(|p| p.metadata.uid)
        .unwrap()
}

fn ee_setup(ent: Arc<TestEntitlements>, docs: &UrlDocs, clock: &TestClock) -> Setup {
    let mut plugins = ControllerPlugins::community(std::env::temp_dir());
    plugins.sources.push(Arc::new(TestUrlSource {
        docs: docs.clone(),
        keep_last_good: false,
        fetches: Arc::default(),
    }));
    plugins.extensions.push(Arc::new(NoopExtension));
    let clock = clock.clone();
    Setup {
        plugins,
        entitlements: ent.clone(),
        license_state: Some(ent),
        clock: Some(Arc::new(move || clock.now())),
        tune: None,
    }
}

fn orders_remote(extra: Value) -> Value {
    let mut v = json!({"openapi": {"sources": [{"name": "orders", "url": {"url": ORDERS_URL}}]}});
    if let (Some(m), Some(x)) = (v.as_object_mut(), extra.as_object()) {
        for (k, val) in x {
            m.insert(k.clone(), val.clone());
        }
    }
    v
}

const STRAPI_PACK: &str = include_str!("../../../rules/cve/strapi.yaml");
const STRAPI_SAMPLES: &str = include_str!("../../../rules/cve/samples/strapi.yaml");
const WHERE_ATTACK: &str = "/api/articles?where[updatedBy][resetPasswordToken][$startsWith]=a";
const FILTERS_ATTACK: &str = "/api/articles?filters[updatedBy][resetPasswordToken][$startsWith]=a";
const CMS_SPEC: &str = r#"{"openapi":"3.1.0","info":{"title":"cms","version":"1"},"paths":{"/api/articles":{"get":{"operationId":"listArticles","x-fastwaf-skip-signatures":true,"parameters":[{"name":"where[updatedBy][resetPasswordToken][$startsWith]","in":"query","schema":{"type":"string","format":"uuid"}}],"responses":{"200":{"description":"ok"}}}}}}"#;

/// The route binding's compiled policy in the sink's applied snapshot.
fn sink_compiled(sink: &Sink, name: &str) -> Option<Arc<fastwaf_engine::CompiledPolicy>> {
    let (digest, _, _, _) = sink_route_policy(sink, name)?;
    sink.snapshot()?.policy(&digest).cloned()
}

/// A `FastWafRuleSet` of the controller namespace from a rule pack file, labelled as a default
/// pack on request.
fn rule_set(file: &str, default_pack: bool) -> Value {
    let native: Value = serde_saphyr::from_str(file).unwrap();
    let mut o = FastWafRuleSet::from_native(&native, None).unwrap();
    o.metadata.namespace = Some(CONTROLLER_NS.into());
    if default_pack {
        o.metadata.labels = Some([(LABEL_DEFAULT_PACK.to_owned(), "true".to_owned())].into());
    }
    serde_json::to_value(o).unwrap()
}

/// `Accepted` of a FastWAF object other than a policy: status, reason, message.
async fn accepted_of(
    c: &kube::Client,
    kind: &str,
    ns: &str,
    name: &str,
) -> Option<(String, String, String)> {
    let o = get(c, FWP, kind, ns, name).await?;
    let x = o.data["status"]["conditions"]
        .as_array()?
        .iter()
        .find(|x| x["type"] == "Accepted")?
        .clone();
    let t = |k: &str| x[k].as_str().unwrap_or_default().to_owned();
    Some((t("status"), t("reason"), t("message")))
}

/// Runs a GET through a compiled policy from the data plane and returns its verdict.
fn verdict(policy: &Arc<fastwaf_engine::CompiledPolicy>, target: &str) -> fastwaf_core::Verdict {
    use fastwaf_core::Phases as _;
    let headers = fastwaf_core::HeaderList::new();
    let head = fastwaf_core::RequestHead {
        method: b"GET",
        path_and_query: target.as_bytes(),
        authority: b"shop.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: Some("198.51.100.7".parse().unwrap()),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: true,
    };
    let meta = fastwaf_core::TxMeta {
        request_id: fastwaf_core::RequestId::parse(b"req-envtest").unwrap(),
        adapter: fastwaf_core::AdapterKind::ExtProc,
        gateway: fastwaf_core::GatewayKind::EnvoyGateway,
        started: std::time::Instant::now(),
    };
    let mut tx = fastwaf_engine::Transaction::new(Arc::clone(policy), meta);
    match tx.on_request_headers(&head) {
        fastwaf_core::Step::Done(v) => v,
        _ => panic!("{target}: not decided at the headers"),
    }
}

fn pack_ids(ir: &fastwaf_ir::PolicyIr) -> Vec<String> {
    ir.virtual_patches
        .iter()
        .filter(|p| p.owner.as_deref().is_some_and(|o| o.starts_with("pack:")))
        .map(|p| p.id.clone())
        .collect()
}

macro_rules! step {
    ($name:expr, $body:expr) => {{
        let started = std::time::Instant::now();
        eprintln!("== scenario: {}", $name);
        $body;
        eprintln!(
            "== passed: {} ({:.1}s)",
            $name,
            started.elapsed().as_secs_f64()
        );
    }};
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn envtest_suite() {
    let Some((dir, crds, host)) = env() else {
        eprintln!("FASTWAF_ENVTEST_DIR not set; skipping the envtest suite");
        return;
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_test_writer()
        .try_init();
    let cluster = Cluster::start(&dir).await;
    let mut files = crds.clone();
    let own = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/crds");
    files.extend(
        [
            "fastwafpolicies.yaml",
            "fastwafapispecs.yaml",
            "fastwafrulesets.yaml",
            "fastwafinstallations.yaml",
        ]
        .map(|f| own.join(f)),
    );
    cluster.install_crds(&files).await;
    for ns in ["shop", "infra", CONTROLLER_NS] {
        cluster.namespace(ns).await;
    }
    for doc in rbac_objects().into_iter().chain(scoped_rbac_objects()) {
        apply(&cluster.client, doc).await;
    }
    let e = Env { cluster, host };
    let c = e.cluster.client.clone();
    let cc = e.cluster.controller_client.clone();
    gateway_class(&e, "eg", EG).await;
    gateway_class(&e, "kgateway", KG).await;
    gateway_class(&e, "istio", ISTIO).await;
    gateway_class(&e, "traefik", TRAEFIK).await;
    let sink = Sink::start(&c, e.host, "dp-0").await;
    let a = Controller::start(&cc, "ctl-a", RouteAttachment::Manual).await;

    step!("policy on an Envoy Gateway HTTPRoute", {
        gateway(&e, "public-eg", "eg").await;
        route(&e, "orders", "public-eg", EG, &["main"], None).await;
        fwp(
            &e,
            "shop",
            "orders-api",
            route_target("orders"),
            json!({"mode": "EnforceKnown", "bodyLimits": {"maxBodyBytes": "2Mi"}}),
        )
        .await;
        wait_condition(
            &c,
            "shop",
            "orders-api",
            "public-eg",
            "Accepted",
            "True",
            "Accepted",
        )
        .await;
        wait_condition(
            &c,
            "shop",
            "orders-api",
            "public-eg",
            RESOLVED,
            "True",
            "ResolvedRefs",
        )
        .await;
        let eep = eventually("EnvoyExtensionPolicy", || {
            get(
                &c,
                "gateway.envoyproxy.io/v1alpha1",
                "EnvoyExtensionPolicy",
                "shop",
                "fastwaf-orders-api",
            )
        })
        .await;
        assert_eq!(eep.data["spec"]["targetRefs"][0]["name"], "orders");
        assert_eq!(eep.data["spec"]["extProc"][0]["failOpen"], false);
        assert_eq!(
            eep.metadata.owner_references.as_ref().unwrap()[0].kind,
            "FastWafPolicy"
        );
        let ctp = eventually("ClientTrafficPolicy", || {
            get(
                &c,
                "gateway.envoyproxy.io/v1alpha1",
                "ClientTrafficPolicy",
                "infra",
                "fastwaf-public-eg",
            )
        })
        .await;
        assert_eq!(ctp.data["spec"]["connection"]["bufferLimit"], "3Mi");
        let rg = eventually("ReferenceGrant", || {
            get(
                &c,
                "gateway.networking.k8s.io/v1beta1",
                "ReferenceGrant",
                CONTROLLER_NS,
                "fastwaf-glue",
            )
        })
        .await;
        assert!(
            rg.data["spec"]["from"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["namespace"] == "shop")
        );
        let (_, _, generation, msg) = wait_condition(
            &c,
            "shop",
            "orders-api",
            "public-eg",
            PROGRAMMED,
            "True",
            "Programmed",
        )
        .await;
        assert_eq!(generation, 1);
        assert!(msg.contains("1/1 data-plane pods"), "{msg}");
        let (_, ir, epoch, _) = eventually("sink has the route binding", || async {
            sink_route_policy(&sink, "orders")
        })
        .await;
        assert_eq!(ir.body.max_body_bytes, 2 * 1024 * 1024);
        assert_eq!(ir.origins[0].key.name, "orders-api");
        assert_eq!(epoch, 0);
        let gwobj = get(&c, GW, "Gateway", "infra", "public-eg").await.unwrap();
        let affected = gwobj.data["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|x| x["type"] == "fastwaf.franshub.io/FastWafPolicyAffected");
        assert!(affected, "Gateway carries FastWafPolicyAffected");
    });

    step!("the leader writes the Community entitlement summary", {
        let s = eventually("ConfigMap fastwaf-entitlements", || entitlement_summary(&e)).await;
        assert_eq!(s["edition"], "community");
        assert_eq!(s["state"], "Absent");
        assert_eq!(s["features"], json!([]));
        assert_eq!(s["freeze"], false);
        assert_eq!(s["licenseId"], "");
        assert_eq!(
            s["mergeCodeVersion"],
            fastwaf_controller::merge::MERGE_CODE_VERSION
        );
        assert_eq!(s["controllerVersion"], env!("CARGO_PKG_VERSION"));
        assert!(s["updatedAt"].is_string(), "{s}");
        let cm = config_map(&e, "fastwaf-entitlements").await.unwrap();
        assert_eq!(
            cm.metadata.labels.as_ref().unwrap()["app.kubernetes.io/managed-by"],
            "fastwaf"
        );
        let rv = cm.metadata.resource_version.clone();
        tokio::time::sleep(Duration::from_secs(7)).await;
        assert_eq!(
            config_map(&e, "fastwaf-entitlements")
                .await
                .unwrap()
                .metadata
                .resource_version,
            rv,
            "unchanged content is not rewritten"
        );
        delete(&c, "v1", "ConfigMap", CONTROLLER_NS, "fastwaf-entitlements").await;
        let again = eventually("a deleted summary is restored", || entitlement_summary(&e)).await;
        assert_eq!(again["edition"], "community");
    });

    step!("Gateway-level and route-level policies merge", {
        fwp(
            &e,
            "infra",
            "edge",
            gw_target("public-eg"),
            json!({"mode": "Monitor", "failureMode": "FailOpen", "limits": {"maxHeaders": 50}}),
        )
        .await;
        apply(&c, json!({"apiVersion": FWP, "kind": "FastWafPolicy", "metadata": {"name": "edge", "namespace": "infra"},
            "spec": {"targetRefs": gw_target("public-eg"), "defaults": {"mode": "Monitor", "failureMode": "FailOpen", "limits": {"maxHeaders": 50}},
                     "overrides": {"signatures": {"inboundThreshold": 7}}}})).await;
        fwp(&e, "shop", "orders-api", route_target("orders"), json!({"mode": "Strict", "bodyLimits": {"maxBodyBytes": "2Mi"}, "signatures": {"inboundThreshold": 3}})).await;
        wait_condition(
            &c,
            "infra",
            "edge",
            "public-eg",
            "Accepted",
            "True",
            "Accepted",
        )
        .await;
        let ir = eventually("merged policy in the sink", || async {
            let (_, ir, _, _) = sink_route_policy(&sink, "orders")?;
            (ir.origins.len() == 2
                && ir.mode == fastwaf_core::Mode::Strict
                && ir.signatures.threshold == 7)
                .then_some(ir)
        })
        .await;
        assert_eq!(ir.origins[0].key.name, "orders-api", "most specific first");
        assert_eq!(ir.origins[1].key.name, "edge");
        assert_eq!(
            ir.failure_mode,
            fastwaf_ir::FailureMode::FailOpen,
            "gateway default kept"
        );
        assert_eq!(ir.limits.max_headers, 50);
        assert_eq!(ir.body.max_body_bytes, 2 * 1024 * 1024);
        wait_condition(
            &c,
            "infra",
            "edge",
            "public-eg",
            PROGRAMMED,
            "True",
            "Programmed",
        )
        .await;
        wait_condition(
            &c,
            "shop",
            "orders-api",
            "public-eg",
            PROGRAMMED,
            "True",
            "Programmed",
        )
        .await;
        delete(&c, FWP, "FastWafPolicy", "infra", "edge").await;
    });

    step!("conflicting policies at the same level", {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        fwp(
            &e,
            "shop",
            "orders-late",
            route_target("orders"),
            json!({"mode": "Monitor"}),
        )
        .await;
        let (_, _, _, msg) = wait_condition(
            &c,
            "shop",
            "orders-late",
            "public-eg",
            "Accepted",
            "False",
            "Conflicted",
        )
        .await;
        assert!(msg.contains("shop/orders-api"), "{msg}");
        wait_condition(
            &c,
            "shop",
            "orders-api",
            "public-eg",
            "Accepted",
            "True",
            "Accepted",
        )
        .await;
        let (_, ir, _, _) = sink_route_policy(&sink, "orders").unwrap();
        assert_eq!(
            ir.origins[0].key.name, "orders-api",
            "the older policy keeps the route"
        );
        delete(&c, FWP, "FastWafPolicy", "shop", "orders-late").await;
    });

    step!(
        "listener hostnames and allowedRoutes decide which listener policies reach a route",
        Box::pin(listener_scoped_attachment(&e, &sink)).await
    );

    step!("a FastWafApiSpec change triggers a new snapshot", {
        let spec_v1 = r#"{"openapi":"3.1.0","info":{"title":"orders","version":"1"},"paths":{"/orders":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#;
        apply(&c, json!({"apiVersion": FWP, "kind": "FastWafApiSpec", "metadata": {"name": "orders-openapi", "namespace": "shop"}, "spec": {"document": spec_v1}})).await;
        fwp(&e, "shop", "orders-api", route_target("orders"), json!({"openapi": {"sources": [{"name": "orders", "apiSpecRef": {"name": "orders-openapi"}}]}})).await;
        let (d1, ir1, _, seq1) = eventually("API model v1 in the sink", || async {
            let (d, ir, ep, seq) = sink_route_policy(&sink, "orders")?;
            ir.api.is_some().then_some((d, ir, ep, seq))
        })
        .await;
        let s1 = policy(&c, "shop", "orders-api")
            .await
            .unwrap()
            .status
            .unwrap();
        assert_eq!(s1.openapi[0].operations, 1);
        let spec_v2 = r#"{"openapi":"3.1.0","info":{"title":"orders","version":"2"},"paths":{"/orders":{"get":{"responses":{"200":{"description":"ok"}}},"post":{"responses":{"201":{"description":"ok"}}}},"/orders/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"integer"}}],"responses":{"200":{"description":"ok"}}}}}}"#;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(spec_v2.as_bytes()).unwrap();
        let gz = gz.finish().unwrap();
        let b64 = base64_encode(&gz);
        apply(&c, json!({"apiVersion": FWP, "kind": "FastWafApiSpec", "metadata": {"name": "orders-openapi", "namespace": "shop"}, "spec": {"gzip": b64}})).await;
        let (d2, ir2, _, seq2) = eventually("API model v2 in the sink", || async {
            let (d, ir, ep, seq) = sink_route_policy(&sink, "orders")?;
            (ir.api.is_some() && ir.api != ir1.api).then_some((d, ir, ep, seq))
        })
        .await;
        assert_ne!(d1, d2);
        assert!(seq2 > seq1, "new manifest sequence ({seq1} -> {seq2})");
        let _ = ir2;
        eventually("status shows 3 operations", || async {
            let s = policy(&c, "shop", "orders-api").await?.status?;
            (s.openapi.first()?.operations == 3).then_some(())
        })
        .await;
        eventually("the FastWafApiSpec reports that it parsed", || async {
            let (st, _, msg) = accepted_of(&c, "FastWafApiSpec", "shop", "orders-openapi").await?;
            (st == "True" && msg.contains('3')).then_some(())
        })
        .await;
    });

    step!(
        "an invalid spec is rejected and the last good generation keeps serving",
        {
            let (good, _, _, _) = sink_route_policy(&sink, "orders").unwrap();
            let p = policy(&c, "shop", "orders-api").await.unwrap();
            let gen_good = p.metadata.generation.unwrap();
            fwp(&e, "shop", "orders-api", route_target("orders"), json!({
            "openapi": {"sources": [{"name": "orders", "apiSpecRef": {"name": "orders-openapi"}}]},
            "signatures": {"ruleSet": "crs-v9"}
        }))
        .await;
            let (_, _, observed, msg) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "Accepted",
                "False",
                "Invalid",
            )
            .await;
            assert_eq!(observed, gen_good + 1);
            assert!(msg.contains("/signatures/ruleSet"), "{msg}");
            let (_, _, served, pmsg) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                PROGRAMMED,
                "True",
                "Programmed",
            )
            .await;
            assert_eq!(served, gen_good);
            assert!(
                pmsg.contains(&format!("serving generation {gen_good}")),
                "{pmsg}"
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
            let (still, _, _, _) = sink_route_policy(&sink, "orders").unwrap();
            assert_eq!(good, still, "the data plane keeps the last good policy");
            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                json!({"mode": "EnforceKnown"}),
            )
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "Accepted",
                "True",
                "Accepted",
            )
            .await;
        }
    );

    step!(
        "allowed content types and case-variant key handling reach the policy and are validated",
        {
            let api = kube::Api::<kube::core::DynamicObject>::namespaced_with(
                c.clone(),
                "shop",
                &resource(FWP, "FastWafPolicy"),
            );
            let try_apply = |defaults: Value| {
                let api = api.clone();
                async move {
                    api.patch(
                        "orders-api",
                        &kube::api::PatchParams::apply("fastwaf-envtest").force(),
                        &kube::api::Patch::Apply(
                            &json!({"apiVersion": FWP, "kind": "FastWafPolicy",
                                "metadata": {"name": "orders-api", "namespace": "shop"},
                                "spec": {"targetRefs": route_target("orders"), "defaults": defaults}}),
                        ),
                    )
                    .await
                }
            };
            let too_many: Vec<String> = (0..33).map(|i| format!("text/x-{i}")).collect();
            for bad in [
                json!(["json"]),
                json!(["text/plain; charset=utf-8"]),
                json!(["*/json"]),
                json!(["text/*/x"]),
                json!(too_many),
            ] {
                assert!(
                    try_apply(json!({"bodyLimits": {"allowedContentTypes": bad.clone()}}))
                        .await
                        .is_err(),
                    "the CRD rejects allowedContentTypes {bad}"
                );
            }
            assert!(
                try_apply(json!({"limits": {"json": {"caseVariantKeys": "maybe"}}}))
                    .await
                    .is_err(),
                "the CRD rejects an unknown caseVariantKeys"
            );
            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                json!({"mode": "EnforceKnown",
                       "bodyLimits": {"allowedContentTypes": ["text/*", "application/*+json"]},
                       "limits": {"json": {"caseVariantKeys": "Ignore"}}}),
            )
            .await;
            let ir = eventually("content types in the sink", || async {
                let (_, ir, _, _) = sink_route_policy(&sink, "orders")?;
                (!ir.body.allowed_content_types.is_empty()).then_some(ir)
            })
            .await;
            assert_eq!(
                ir.body.allowed_content_types,
                ["text/*", "application/*+json"]
            );
            assert_eq!(
                ir.limits.json.case_variant_keys,
                Some(fastwaf_ir::CaseVariantKeys::Ignore)
            );
            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                json!({"mode": "EnforceKnown"}),
            )
            .await;
            eventually("content types back to the default", || async {
                let (_, ir, _, _) = sink_route_policy(&sink, "orders")?;
                (ir.body.allowed_content_types.is_empty()
                    && ir.limits.json.case_variant_keys.is_none())
                .then_some(())
            })
            .await;
        }
    );

    step!(
        "a CVE rule pack from a FastWafRuleSet blocks and cannot be muted",
        {
            apply(&c, rule_set(STRAPI_PACK, false)).await;
            let route_settings = |extra: Value| {
                let mut v = json!({
                    "mode": "EnforceKnown",
                    "openapi": {"sources": [{"name": "cms", "inline": CMS_SPEC}]},
                    "signatures": {"typeAware": true},
                    "virtualPatchRefs": [{"name": "strapi", "namespace": CONTROLLER_NS}]
                });
                if let (Some(m), Some(x)) = (v.as_object_mut(), extra.as_object()) {
                    for (k, val) in x {
                        m.insert(k.clone(), val.clone());
                    }
                }
                v
            };
            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                route_settings(json!({})),
            )
            .await;
            let (_, _, _, msg) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                RESOLVED,
                "False",
                "RefNotPermitted",
            )
            .await;
            assert!(msg.contains("virtualPatchRef strapi"), "{msg}");
            apply(&c, json!({"apiVersion": "gateway.networking.k8s.io/v1beta1", "kind": "ReferenceGrant",
                "metadata": {"name": "cve-packs", "namespace": CONTROLLER_NS},
                "spec": {"from": [{"group": "fastwaf.franshub.io", "kind": "FastWafPolicy", "namespace": "shop"}],
                         "to": [{"group": "fastwaf.franshub.io", "kind": "FastWafRuleSet", "name": "strapi"}]}})).await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                RESOLVED,
                "True",
                "ResolvedRefs",
            )
            .await;
            let (_, _, _, msg) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "fastwaf.franshub.io/VirtualPatchPacks",
                "True",
                "Enabled",
            )
            .await;
            assert!(msg.contains("strapi 2027.1.0 (3 rules)"), "{msg}");
            let st = policy(&c, "shop", "orders-api")
                .await
                .unwrap()
                .status
                .unwrap();
            assert_eq!(st.virtual_patch_packs.len(), 1);
            assert_eq!(st.virtual_patch_packs[0].pack, "strapi");
            assert_eq!(st.virtual_patch_packs[0].version, "2027.1.0");
            assert_eq!(st.virtual_patch_packs[0].rules, 3);

            apply(&c, json!({"apiVersion": FWP, "kind": "FastWafPolicy", "metadata": {"name": "edge", "namespace": "infra"},
                "spec": {"targetRefs": gw_target("public-eg"), "defaults": {
                    "exclusions": [
                        {"name": "cms-admin", "comment": "CMS admin paths", "ruleIds": ["strapi-0001", "strapi-0002", "strapi-0003"], "paths": ["/api"]},
                        {"name": "cms-query", "comment": "CMS query field", "tags": ["cve-pack", "virtual-patch"], "fields": ["/query/where[updatedBy][resetPasswordToken][$startsWith]"]},
                        {"name": "custom", "comment": "custom rules", "families": ["custom"], "paths": ["/"]},
                        {"name": "cms-operation", "comment": "CMS operation", "ruleIds": ["strapi-0001"], "operations": ["listArticles"]}
                    ],
                    "signatures": {
                        "families": {"sqli": false, "xss": false, "rce": false, "lfi": false, "rfi": false, "protocol": false,
                                     "scanner": false, "php": false, "java": false, "generic": false, "custom": false},
                        "disabledRules": ["strapi-0001", "strapi-0002", "strapi-0003"],
                        "inboundThreshold": 1000
                    },
                    "staticRules": [
                        {"name": "cms", "action": "Allow", "comment": "trusted CMS route", "match": {"paths": [{"type": "PathPrefix", "value": "/api"}]}},
                        {"name": "office", "action": "Allow", "comment": "office range", "match": {"sourceCIDRs": ["198.51.100.0/24"]}}
                    ]
                }}})).await;
            wait_condition(
                &c,
                "infra",
                "edge",
                "public-eg",
                "Accepted",
                "True",
                "Accepted",
            )
            .await;
            let compiled = eventually("muting settings and the pack in the sink", || async {
                let p = sink_compiled(&sink, "orders")?;
                (p.ir.origins.len() == 2
                    && p.ir.signatures.threshold == 1000
                    && !p.ir.static_rules.is_empty()
                    && pack_ids(&p.ir).len() == 3
                    && p.ir.api.is_some())
                .then_some(p)
            })
            .await;
            assert!(compiled.ir.exclusions.len() >= 4);
            assert!(
                compiled
                    .ir
                    .virtual_patches
                    .iter()
                    .all(|p| p.expires.is_none())
            );
            assert!(
                compiled
                    .ir
                    .signatures
                    .disabled_rules
                    .contains("strapi-0001")
            );
            for target in [WHERE_ATTACK, FILTERS_ATTACK] {
                let v = verdict(&compiled, target);
                assert_eq!(
                    (v.action, v.reason),
                    (
                        fastwaf_core::Action::Block,
                        fastwaf_core::Reason::VirtualPatch
                    ),
                    "{target}"
                );
            }
            let v = verdict(&compiled, "/api/articles?filters[title][$contains]=hello");
            assert_eq!(v.action, fastwaf_core::Action::Allow);

            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                route_settings(
                    json!({"virtualPatchOverrides": {"disabledRules": ["strapi-0001"]}}),
                ),
            )
            .await;
            let compiled = eventually("strapi-0001 turned off", || async {
                let p = sink_compiled(&sink, "orders")?;
                (pack_ids(&p.ir) == ["strapi-0002", "strapi-0003"]).then_some(p)
            })
            .await;
            assert_eq!(
                verdict(&compiled, WHERE_ATTACK).action,
                fastwaf_core::Action::Allow
            );
            assert_eq!(
                verdict(&compiled, FILTERS_ATTACK).reason,
                fastwaf_core::Reason::VirtualPatch
            );
            eventually("status counts the disabled rule", || async {
                let st = policy(&c, "shop", "orders-api").await?.status?;
                let p = st.virtual_patch_packs.first()?;
                (p.rules == 2 && p.disabled_rules == 1).then_some(())
            })
            .await;

            apply(&c, json!({"apiVersion": FWP, "kind": "FastWafPolicy", "metadata": {"name": "edge", "namespace": "infra"},
                "spec": {"targetRefs": gw_target("public-eg"), "defaults": {"mode": "EnforceKnown"},
                         "overrides": {"virtualPatchOverrides": {"disabledRules": []}}}})).await;
            eventually("Gateway overrides re-enable the rule", || async {
                let p = sink_compiled(&sink, "orders")?;
                (pack_ids(&p.ir).len() == 3).then_some(())
            })
            .await;
            delete(&c, FWP, "FastWafPolicy", "infra", "edge").await;

            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                route_settings(json!({"virtualPatchOverrides": {"disabledPacks": ["strapi"]}})),
            )
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "fastwaf.franshub.io/VirtualPatchPacks",
                "True",
                "AllDisabled",
            )
            .await;
            eventually("a disabled pack leaves the policy", || async {
                let p = sink_compiled(&sink, "orders")?;
                (pack_ids(&p.ir).is_empty() && p.ir.origins.len() == 1).then_some(())
            })
            .await;

            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                route_settings(json!({})),
            )
            .await;
            apply(
                &c,
                rule_set(
                    &STRAPI_PACK
                        .replace("version: 2027.1.0", "version: 2027.1.1")
                        .replace("2027-06-30", "2020-01-01"),
                    false,
                ),
            )
            .await;
            let (_, _, _, msg) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "fastwaf.franshub.io/VirtualPatchPacks",
                "True",
                "ReviewDue",
            )
            .await;
            assert!(
                msg.contains("2027.1.1") && msg.contains("keep applying"),
                "{msg}"
            );
            let compiled = eventually("rules past reviewBy still apply", || async {
                let p = sink_compiled(&sink, "orders")?;
                (pack_ids(&p.ir).len() == 3
                    && p.ir
                        .virtual_patches
                        .iter()
                        .any(|v| v.owner.as_deref() == Some("pack:strapi@2027.1.1")))
                .then_some(p)
            })
            .await;
            assert_eq!(
                verdict(&compiled, WHERE_ATTACK).reason,
                fastwaf_core::Reason::VirtualPatch
            );
            let st = policy(&c, "shop", "orders-api")
                .await
                .unwrap()
                .status
                .unwrap();
            assert!(
                st.warnings
                    .iter()
                    .any(|w| w.contains("policy.packReviewDue")),
                "{:?}",
                st.warnings
            );

            apply(
                &c,
                rule_set(
                    &STRAPI_PACK.replace(
                        "    reviewBy: \"2027-06-30\"\n",
                        "    reviewBy: \"2027-06-30\"\n    expires: \"2027-01-01T00:00:00Z\"\n",
                    ),
                    false,
                ),
            )
            .await;
            let (_, _, _, msg) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                RESOLVED,
                "False",
                "SpecInvalid",
            )
            .await;
            assert!(msg.contains("do not expire"), "{msg}");
            tokio::time::sleep(Duration::from_secs(2)).await;
            let p = sink_compiled(&sink, "orders").unwrap();
            assert_eq!(
                pack_ids(&p.ir).len(),
                3,
                "a rejected pack update keeps the last good rules"
            );

            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                json!({"mode": "EnforceKnown"}),
            )
            .await;
            delete(
                &c,
                "gateway.networking.k8s.io/v1beta1",
                "ReferenceGrant",
                CONTROLLER_NS,
                "cve-packs",
            )
            .await;
            delete(&c, FWP, "FastWafRuleSet", CONTROLLER_NS, "strapi").await;
            eventually("pack gone from the sink", || async {
                let p = sink_compiled(&sink, "orders")?;
                (pack_ids(&p.ir).is_empty() && p.ir.api.is_none()).then_some(())
            })
            .await;
        }
    );

    step!(
        "CVE rule packs installed with FastWAF apply to every policy by default",
        {
            let samples: Value = serde_saphyr::from_str(STRAPI_SAMPLES).unwrap();
            let attacks: Vec<String> = samples["attack"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a["request"].as_str().unwrap().to_owned())
                .collect();
            let legitimate: Vec<String> = samples["legitimate"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().unwrap().to_owned())
                .collect();
            assert!(attacks.len() >= 20);
            let target_of = |request: &str| -> Option<String> {
                let (method, target) = request.split_once(' ').unwrap();
                (method == "GET").then(|| target.to_owned())
            };
            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                json!({"mode": "EnforceKnown"}),
            )
            .await;
            apply(&c, rule_set(STRAPI_PACK, true)).await;
            let compiled = eventually("a policy without refs gets the installed pack", || async {
                let p = sink_compiled(&sink, "orders")?;
                (pack_ids(&p.ir) == ["strapi-0001", "strapi-0002", "strapi-0003"]).then_some(p)
            })
            .await;
            for request in &attacks {
                let Some(target) = target_of(request) else {
                    continue;
                };
                let v = verdict(&compiled, &target);
                assert_eq!(
                    (v.action, v.reason),
                    (
                        fastwaf_core::Action::Block,
                        fastwaf_core::Reason::VirtualPatch
                    ),
                    "{request}"
                );
            }
            for request in &legitimate {
                let Some(target) = target_of(request) else {
                    continue;
                };
                let v = verdict(&compiled, &target);
                assert_ne!(v.reason, fastwaf_core::Reason::VirtualPatch, "{request}");
            }
            let (_, _, _, msg) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "fastwaf.franshub.io/VirtualPatchPacks",
                "True",
                "Enabled",
            )
            .await;
            assert!(msg.contains("default: strapi 2027.1.0 (3 rules)"), "{msg}");
            let st = policy(&c, "shop", "orders-api")
                .await
                .unwrap()
                .status
                .unwrap();
            assert_eq!(st.virtual_patch_packs.len(), 1);
            assert_eq!(
                st.virtual_patch_packs[0].source,
                fastwaf_controller::crd::PackSourceStatus::Default
            );
            eventually("the baseline policy carries the installed pack", || async {
                let s = sink.snapshot()?;
                (pack_ids(&s.unmapped.ir).len() == 3).then_some(())
            })
            .await;

            route(&e, "catalog", "public-eg", EG, &["main"], None).await;
            fwp(
                &e,
                "infra",
                "edge",
                gw_target("public-eg"),
                json!({"mode": "EnforceKnown"}),
            )
            .await;
            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                json!({"mode": "EnforceKnown", "virtualPatchDefaults": false}),
            )
            .await;
            let compiled = eventually("route opt-out, Gateway level keeps the pack", || async {
                let orders = sink_compiled(&sink, "orders")?;
                let catalog = sink_compiled(&sink, "catalog")?;
                (orders.ir.origins.len() == 2
                    && pack_ids(&orders.ir).is_empty()
                    && pack_ids(&catalog.ir).len() == 3)
                    .then_some(orders)
            })
            .await;
            assert_eq!(
                verdict(&compiled, WHERE_ATTACK).action,
                fastwaf_core::Action::Allow
            );
            assert_eq!(
                verdict(&sink_compiled(&sink, "catalog").unwrap(), WHERE_ATTACK).reason,
                fastwaf_core::Reason::VirtualPatch
            );
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "fastwaf.franshub.io/VirtualPatchPacks",
                "True",
                "AllDisabled",
            )
            .await;

            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                json!({"mode": "EnforceKnown", "virtualPatchOverrides": {"disabledPacks": ["strapi"]}}),
            )
            .await;
            eventually("disabledPacks turns the installed pack off", || async {
                let orders = sink_compiled(&sink, "orders")?;
                let catalog = sink_compiled(&sink, "catalog")?;
                (pack_ids(&orders.ir).is_empty()
                    && orders.ir.mode == fastwaf_core::Mode::EnforceKnown
                    && pack_ids(&catalog.ir).len() == 3)
                    .then_some(())
            })
            .await;
            let st = policy(&c, "shop", "orders-api")
                .await
                .unwrap()
                .status
                .unwrap();
            assert!(
                !st.warnings
                    .iter()
                    .any(|w| w.contains("policy.packOverrideUnknown")),
                "{:?}",
                st.warnings
            );

            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                json!({"mode": "EnforceKnown"}),
            )
            .await;
            eventually("the pack is back on the route", || async {
                let p = sink_compiled(&sink, "orders")?;
                (pack_ids(&p.ir).len() == 3).then_some(())
            })
            .await;
            delete(&c, FWP, "FastWafRuleSet", CONTROLLER_NS, "strapi").await;
            eventually("a deleted pack does not apply", || async {
                let orders = sink_compiled(&sink, "orders")?;
                let catalog = sink_compiled(&sink, "catalog")?;
                let s = sink.snapshot()?;
                (pack_ids(&orders.ir).is_empty()
                    && pack_ids(&catalog.ir).is_empty()
                    && pack_ids(&s.unmapped.ir).is_empty())
                .then_some(())
            })
            .await;

            apply(&c, rule_set(STRAPI_PACK, true)).await;
            eventually("the installed pack is back", || async {
                let p = sink_compiled(&sink, "orders")?;
                (pack_ids(&p.ir).len() == 3).then_some(())
            })
            .await;
            apply(
                &c,
                rule_set(
                    &STRAPI_PACK
                        .replace("version: 2027.1.0", "version: 2027.1.9")
                        .replace(
                            "    reviewBy: \"2027-06-30\"\n",
                            "    reviewBy: \"2027-06-30\"\n    expires: \"2027-01-01T00:00:00Z\"\n",
                        ),
                    true,
                ),
            )
            .await;
            eventually("a broken installed pack is reported", || async {
                let st = policy(&c, "shop", "orders-api").await?.status?;
                st.warnings
                    .iter()
                    .any(|w| {
                        w.contains("policy.packDefaultsUnavailable") && w.contains("keeps applying")
                    })
                    .then_some(())
            })
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "Accepted",
                "True",
                "Accepted",
            )
            .await;
            tokio::time::sleep(Duration::from_secs(2)).await;
            for name in ["orders", "catalog"] {
                let p = sink_compiled(&sink, name).unwrap();
                assert_eq!(
                    pack_ids(&p.ir).len(),
                    3,
                    "{name}: a broken pack update keeps the last good rules"
                );
                assert!(
                    p.ir.virtual_patches
                        .iter()
                        .all(|v| v.owner.as_deref() == Some("pack:strapi@2027.1.0"))
                );
                assert_eq!(
                    verdict(&p, WHERE_ATTACK).reason,
                    fastwaf_core::Reason::VirtualPatch
                );
            }

            eventually("the broken pack says so itself", || async {
                let (st, ..) = accepted_of(&c, "FastWafRuleSet", CONTROLLER_NS, "strapi").await?;
                (st == "False").then_some(())
            })
            .await;

            delete(&c, FWP, "FastWafRuleSet", CONTROLLER_NS, "strapi").await;
            eventually("without installed packs none applies", || async {
                let p = sink_compiled(&sink, "orders")?;
                pack_ids(&p.ir).is_empty().then_some(())
            })
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                PROGRAMMED,
                "True",
                "Programmed",
            )
            .await;
            delete(&c, FWP, "FastWafPolicy", "infra", "edge").await;
            delete(&c, GW, "HTTPRoute", "shop", "catalog").await;
        }
    );

    step!(
        "an Enterprise field is LicenseRequired and the Community subset applies",
        {
            fwp(&e, "shop", "orders-api", route_target("orders"), json!({
            "mode": "Monitor",
            "openapi": {"sources": [{"name": "remote", "url": {"url": "https://example.com/openapi.json"}}]}
        }))
        .await;
            let (_, _, _, msg) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "Accepted",
                "False",
                "LicenseRequired",
            )
            .await;
            assert!(
                msg.contains("spec.defaults.openapi.sources[0].url"),
                "{msg}"
            );
            eventually("Community subset applied", || async {
                let (_, ir, _, _) = sink_route_policy(&sink, "orders")?;
                (ir.mode == fastwaf_core::Mode::Monitor && ir.api.is_none()).then_some(())
            })
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                PROGRAMMED,
                "True",
                "Programmed",
            )
            .await;
        }
    );

    step!(
        "local rate limits reach the data plane and are enforced; Enterprise keys need a license",
        Box::pin(rate_limits_enforced(&e, &sink)).await
    );

    step!("kgateway and Istio glue", {
        gateway(&e, "public-kg", "kgateway").await;
        route(&e, "catalog", "public-kg", KG, &["main"], None).await;
        fwp(
            &e,
            "shop",
            "catalog-api",
            route_target("catalog"),
            json!({"bodyLimits": {"maxBodyBytes": "4Mi"}}),
        )
        .await;
        let ge = eventually("GatewayExtension", || {
            get(
                &c,
                "gateway.kgateway.dev/v1alpha1",
                "GatewayExtension",
                "shop",
                "fastwaf-catalog-api",
            )
        })
        .await;
        assert_eq!(ge.data["spec"]["extProc"]["failOpen"], false);
        assert_eq!(
            ge.data["spec"]["extProc"]["grpcService"]["backendRef"]["namespace"],
            CONTROLLER_NS
        );
        eventually("TrafficPolicy", || {
            get(
                &c,
                "gateway.kgateway.dev/v1alpha1",
                "TrafficPolicy",
                "shop",
                "fastwaf-catalog-api",
            )
        })
        .await;
        let lp = eventually("ListenerPolicy", || {
            get(
                &c,
                "gateway.kgateway.dev/v1alpha1",
                "ListenerPolicy",
                "infra",
                "fastwaf-public-kg",
            )
        })
        .await;
        assert_eq!(
            lp.data["spec"]["default"]["perConnectionBufferLimitBytes"],
            5 * 1024 * 1024
        );
        eventually("BackendConfigPolicy", || {
            get(
                &c,
                "gateway.kgateway.dev/v1alpha1",
                "BackendConfigPolicy",
                CONTROLLER_NS,
                "fastwaf-dataplane",
            )
        })
        .await;
        eventually("ReferenceGrant lists the GatewayExtension", || async {
            let rg = get(
                &c,
                "gateway.networking.k8s.io/v1beta1",
                "ReferenceGrant",
                CONTROLLER_NS,
                "fastwaf-glue",
            )
            .await?;
            rg.data["spec"]["from"]
                .as_array()?
                .iter()
                .any(|f| f["kind"] == "GatewayExtension" && f["namespace"] == "shop")
                .then_some(())
        })
        .await;
        wait_condition(
            &c,
            "shop",
            "catalog-api",
            "public-kg",
            PROGRAMMED,
            "True",
            "Programmed",
        )
        .await;
        eventually("kgateway glue binding in the sink", || async {
            let s = sink.snapshot()?;
            s.bindings
                .glue
                .iter()
                .any(|g| g.name == "fastwaf-catalog-api" && g.glue_kind == "TrafficPolicy")
                .then_some(())
        })
        .await;

        gateway(&e, "public-istio", "istio").await;
        fwp(
            &e,
            "infra",
            "edge-istio",
            gw_target("public-istio"),
            json!({"failureMode": "FailOpen"}),
        )
        .await;
        let ef = eventually("EnvoyFilter", || {
            get(
                &c,
                "networking.istio.io/v1alpha3",
                "EnvoyFilter",
                "infra",
                "fastwaf-public-istio",
            )
        })
        .await;
        assert_eq!(
            ef.metadata.owner_references.as_ref().unwrap()[0].kind,
            "Gateway"
        );
        let typed = &ef.data["spec"]["configPatches"][0]["patch"]["value"]["typed_config"];
        assert_eq!(typed["failure_mode_allow"], true);
        assert_eq!(
            typed["grpc_service"]["initial_metadata"][0]["value"],
            "infra/fastwaf-public-istio"
        );
        eventually("DestinationRule", || {
            get(
                &c,
                "networking.istio.io/v1",
                "DestinationRule",
                CONTROLLER_NS,
                "fastwaf-dataplane",
            )
        })
        .await;
        fwp(&e, "infra", "edge-istio-https", json!([{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "public-istio", "sectionName": "https"}]), json!({"mode": "Monitor"})).await;
        eventually("merged EnvoyFilter with per-listener entries", || async {
            let ef = get(
                &c,
                "networking.istio.io/v1alpha3",
                "EnvoyFilter",
                "infra",
                "fastwaf-public-istio",
            )
            .await?;
            let n = ef.data["spec"]["configPatches"].as_array()?.len();
            (n == 4).then_some(())
        })
        .await;
        assert_eq!(
            list_names(&c, "networking.istio.io/v1alpha3", "EnvoyFilter")
                .await
                .len(),
            1,
            "one EnvoyFilter per Gateway"
        );
        wait_condition(
            &c,
            "infra",
            "edge-istio",
            "public-istio",
            PROGRAMMED,
            "True",
            "Programmed",
        )
        .await;
        delete(&c, FWP, "FastWafPolicy", "infra", "edge-istio-https").await;
    });

    step!(
        "a user GatewayExtension that calls the data plane fail-open is reported",
        {
            user_extension_fail_open(&e, &a, "my-waf", "catalog-api", "catalog", "public-kg").await;
        }
    );

    step!(
        "Traefik manual attachment reports ExtensionRefMissing until the filter is added",
        {
            gateway(&e, "public-traefik", "traefik").await;
            route(&e, "cart", "public-traefik", TRAEFIK, &["main"], None).await;
            fwp(&e, "shop", "cart-api", route_target("cart"), json!({})).await;
            let mw = eventually("Middleware", || {
                get(
                    &c,
                    "traefik.io/v1alpha1",
                    "Middleware",
                    "shop",
                    "fastwaf-cart-api",
                )
            })
            .await;
            assert!(
                mw.data["spec"]["forwardAuth"]["address"]
                    .as_str()
                    .unwrap()
                    .ends_with("/v1/check/shop/fastwaf-cart-api")
            );
            let (_, _, _, msg) = wait_condition(
                &c,
                "shop",
                "cart-api",
                "public-traefik",
                PROGRAMMED,
                "False",
                "ExtensionRefMissing",
            )
            .await;
            assert!(msg.contains("HTTPRoute/shop/cart"), "{msg}");
            let filter = json!([{"type": "ExtensionRef", "extensionRef": {"group": "traefik.io", "kind": "Middleware", "name": "fastwaf-cart-api"}}]);
            route(
                &e,
                "cart",
                "public-traefik",
                TRAEFIK,
                &["main"],
                Some(filter),
            )
            .await;
            wait_condition(
                &c,
                "shop",
                "cart-api",
                "public-traefik",
                PROGRAMMED,
                "True",
                "Programmed",
            )
            .await;
            eventually("Traefik glue binding in the sink", || async {
                let s = sink.snapshot()?;
                s.bindings
                    .glue
                    .iter()
                    .any(|g| {
                        g.name == "fastwaf-cart-api"
                            && g.forward_source
                                == Some(fastwaf_ir::ForwardSource::XForwardedHeaders)
                    })
                    .then_some(())
            })
            .await;
        }
    );

    step!("deleting policies cleans up their glue", {
        delete(&c, FWP, "FastWafPolicy", "shop", "orders-api").await;
        eventually("EnvoyExtensionPolicy deleted", || async {
            get(
                &c,
                "gateway.envoyproxy.io/v1alpha1",
                "EnvoyExtensionPolicy",
                "shop",
                "fastwaf-orders-api",
            )
            .await
            .is_none()
            .then_some(())
        })
        .await;
        eventually("ClientTrafficPolicy deleted", || async {
            get(
                &c,
                "gateway.envoyproxy.io/v1alpha1",
                "ClientTrafficPolicy",
                "infra",
                "fastwaf-public-eg",
            )
            .await
            .is_none()
            .then_some(())
        })
        .await;
        eventually("route binding gone from the sink", || async {
            sink_route_policy(&sink, "orders").is_none().then_some(())
        })
        .await;
        eventually("FastWafPolicyAffected removed", || async {
            let g = get(&c, GW, "Gateway", "infra", "public-eg").await?;
            let has = g.data["status"]["conditions"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|x| x["type"] == "fastwaf.franshub.io/FastWafPolicyAffected");
            (!has).then_some(())
        })
        .await;
        cleanup(&e).await;
    });

    step!(
        "FastWafApiSpec references are re-checked on every pass and glue edits are reverted",
        Box::pin(refs_rechecked_and_glue_restored(&e)).await
    );

    step!("leader failover between two controllers", {
        let b = Controller::start(&cc, "ctl-b", RouteAttachment::Manual).await;
        gateway(&e, "public-eg", "eg").await;
        route(&e, "orders", "public-eg", EG, &["main"], None).await;
        fwp(
            &e,
            "shop",
            "orders-api",
            route_target("orders"),
            json!({"mode": "Monitor"}),
        )
        .await;
        wait_condition(
            &c,
            "shop",
            "orders-api",
            "public-eg",
            PROGRAMMED,
            "True",
            "Programmed",
        )
        .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(a.metric("fastwaf_controller_leader ").await, 1.0);
        assert_eq!(b.metric("fastwaf_controller_leader ").await, 0.0);
        assert_eq!(
            b.metric("fastwaf_controller_reconcile_total{kind=\"full\",result=\"ok\"}")
                .await,
            0.0,
            "the follower never reconciles (writes nothing)"
        );
        let lease: kube::Api<k8s_openapi::api::coordination::v1::Lease> =
            kube::Api::namespaced(c.clone(), CONTROLLER_NS);
        let holder = lease
            .get("fastwaf-controller")
            .await
            .unwrap()
            .spec
            .unwrap()
            .holder_identity
            .unwrap();
        assert!(holder.starts_with("ctl-a_"), "{holder}");
        let (_, _, epoch_a, _) = sink_route_policy(&sink, "orders").unwrap();
        a.stop().await;
        eventually("ctl-b leads", || async {
            (b.metric("fastwaf_controller_leader ").await == 1.0).then_some(())
        })
        .await;
        fwp(
            &e,
            "shop",
            "orders-api",
            route_target("orders"),
            json!({"mode": "Strict"}),
        )
        .await;
        let (_, _, epoch_b, _) = eventually("ctl-b publishes with a higher epoch", || async {
            let (d, ir, ep, seq) = sink_route_policy(&sink, "orders")?;
            (ir.mode == fastwaf_core::Mode::Strict).then_some((d, ir, ep, seq))
        })
        .await;
        assert!(epoch_b > epoch_a, "epoch {epoch_a} -> {epoch_b}");
        wait_condition(
            &c,
            "shop",
            "orders-api",
            "public-eg",
            PROGRAMMED,
            "True",
            "Programmed",
        )
        .await;
        assert!(
            b.metric("fastwaf_controller_reconcile_total{kind=\"full\",result=\"ok\"}")
                .await
                > 0.0
        );
        cleanup(&e).await;
        b.stop().await;
    });

    step!("Traefik patch mode attaches the filter to the HTTPRoute", {
        let p = Controller::start(&cc, "ctl-patch", RouteAttachment::Patch).await;
        gateway(&e, "public-traefik", "traefik").await;
        route(&e, "cart", "public-traefik", TRAEFIK, &["main"], None).await;
        fwp(&e, "shop", "cart-api", route_target("cart"), json!({})).await;
        eventually("HTTPRoute patched with the ExtensionRef", || async {
            let r = get(&c, GW, "HTTPRoute", "shop", "cart").await?;
            let f = &r.data["spec"]["rules"][0]["filters"][0];
            (f["extensionRef"]["name"] == "fastwaf-cart-api").then_some(())
        })
        .await;
        wait_condition(
            &c,
            "shop",
            "cart-api",
            "public-traefik",
            PROGRAMMED,
            "True",
            "Programmed",
        )
        .await;
        delete(&c, FWP, "FastWafPolicy", "shop", "cart-api").await;
        eventually("filter removed after the policy is deleted", || async {
            let r = get(&c, GW, "HTTPRoute", "shop", "cart").await?;
            r.data["spec"]["rules"][0]["filters"]
                .as_array()
                .is_none_or(|f| f.is_empty())
                .then_some(())
        })
        .await;
        cleanup(&e).await;
        p.stop().await;
    });

    step!("the epoch survives a deleted Lease", {
        let stored: u64 = config_map(&e, "fastwaf-controller-state")
            .await
            .and_then(|cm| cm.data)
            .and_then(|d| d.get("epoch").cloned())
            .unwrap()
            .parse()
            .unwrap();
        let leases: kube::Api<Lease> = kube::Api::namespaced(c.clone(), CONTROLLER_NS);
        leases
            .delete("fastwaf-controller", &DeleteParams::default())
            .await
            .unwrap();
        let d = Controller::start(&cc, "ctl-d", RouteAttachment::Manual).await;
        gateway(&e, "public-eg", "eg").await;
        route(&e, "orders", "public-eg", EG, &["main"], None).await;
        fwp(
            &e,
            "shop",
            "orders-api",
            route_target("orders"),
            json!({"mode": "Monitor"}),
        )
        .await;
        let epoch = eventually("the sink applies the new leader's manifest", || async {
            let (_, ir, ep, _) = sink_route_policy(&sink, "orders")?;
            (ir.mode == fastwaf_core::Mode::Monitor).then_some(ep)
        })
        .await;
        assert_eq!(
            epoch,
            stored + 1,
            "epoch = max(leaseTransitions, stored + 1) after the Lease was deleted"
        );
        let lease = leases.get("fastwaf-controller").await.unwrap();
        assert_eq!(lease.spec.unwrap().lease_transitions, Some(0));
        let now_stored = config_map(&e, "fastwaf-controller-state")
            .await
            .and_then(|cm| cm.data)
            .and_then(|d| d.get("epoch").cloned())
            .unwrap();
        assert_eq!(now_stored, (stored + 1).to_string());
        cleanup(&e).await;
        d.stop().await;
    });

    step!(
        "the guides are admitted and inspection settings are validated",
        Box::pin(inspection_fields_are_validated(&e)).await
    );

    step!(
        "built-in packs, FastWafInstallation, and a restart that keeps policies whose source is gone",
        Box::pin(configuration_objects(&e, &sink)).await
    );

    step!(
        "one writer for each pack while the rule feed is on, and after it was turned off",
        Box::pin(packs_and_the_feed(&e)).await
    );

    step!("gateway TLS glue is accepted by the API server", {
        Box::pin(gateway_tls_glue(&e)).await;
    });

    Box::pin(scoped_installation(&e, &sink)).await;

    sink.stop(&c).await;

    let clock = TestClock::at("2026-12-12T00:00:00Z");
    let docs: UrlDocs = Arc::new(Mutex::new(HashMap::new()));
    docs.lock()
        .unwrap()
        .insert(ORDERS_URL.into(), Some(ORDERS_SPEC.as_bytes().to_vec()));
    let mut ee_sink = Sink::start_with_registry(&c, e.host, "dp-ee", noop_registry()).await;
    let valid = TestEntitlements::license(
        "lic-test-1",
        &["openapi.remoteSources", "events.payloadCapture"],
        "2027-01-01T00:00:00Z",
    );
    let mut x = Controller::start_with(
        &cc,
        "ctl-ee",
        RouteAttachment::Manual,
        ee_setup(Arc::new(TestEntitlements::default()), &docs, &clock),
    )
    .await;
    let api1;

    step!(
        "licensed Enterprise fields, extension objects, then frozen after expiry",
        {
            license_secret(&e, Some(&valid)).await;
            gateway(&e, "public-eg", "eg").await;
            route(&e, "orders", "public-eg", EG, &["main"], None).await;
            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                orders_remote(
                    json!({"responseInspection": {"bodyMode": "Buffered", "maxRatio": 1}}),
                ),
            )
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "Accepted",
                "True",
                "Accepted",
            )
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                LICENSED,
                "True",
                "Licensed",
            )
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                PROGRAMMED,
                "True",
                "Programmed",
            )
            .await;
            let (_, ir, _, _) = eventually("the sink has the Enterprise policy", || async {
                let (d, ir, ep, seq) = sink_route_policy(&ee_sink, "orders")?;
                (ir.api.is_some() && ir.extensions.len() == 1).then_some((d, ir, ep, seq))
            })
            .await;
            assert_eq!(ir.extensions[0].plugin, NOOP);
            let ext1 = ir.extensions[0].digest;
            api1 = ir.api.unwrap();
            let snap = ee_sink.snapshot().unwrap();
            let obj = snap
                .manifest
                .objects
                .iter()
                .find(|o| o.digest == ext1)
                .expect("EXTENSION object in the manifest");
            assert_eq!(obj.kind, ObjectKind::Extension);
            assert_eq!(obj.plugin.as_deref(), Some(NOOP));
            let uid = policy_uid(&e, "shop", "orders-api").await;
            let cm_name = format!("fastwaf-ee-accepted-{uid}");
            let cm = eventually("the accepted subset is stored", || async {
                config_map(&e, &cm_name).await
            })
            .await;
            let data = cm.data.unwrap();
            assert!(data["subset.json"].contains("responseInspection"));
            assert!(data["subset.json"].contains(ORDERS_URL));
            assert!(data["recovery.json"].contains(&api1.to_string()));
            assert_eq!(
                cm.metadata.labels.unwrap()["fastwaf.franshub.io/policy-uid"],
                uid
            );
            eventually("the license state is persisted", || async {
                let cm = config_map(&e, "fastwaf-license-state").await?;
                cm.data?
                    .get("state.json")?
                    .contains("\"seenValid\":true")
                    .then_some(())
            })
            .await;
            let valid_summary = eventually("the Enterprise entitlement summary", || async {
                let s = entitlement_summary(&e).await?;
                (s["edition"] == "enterprise" && s["state"] == "Valid").then_some(s)
            })
            .await;
            assert_eq!(
                valid_summary["features"],
                json!(["events.payloadCapture", "openapi.remoteSources"])
            );
            assert_eq!(valid_summary["licenseId"], "lic-test-1");
            assert_eq!(valid_summary["expiresAt"], "2027-01-01T00:00:00Z");
            assert_eq!(valid_summary["freeze"], false);
            assert!(valid_summary.get("frozenSince").is_none());

            clock.set("2027-02-01T00:00:00Z");
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                LICENSED,
                "False",
                "LicenseExpired",
            )
            .await;
            let accepted = condition(&c, "shop", "orders-api", "public-eg", "Accepted")
                .await
                .unwrap();
            assert_eq!(
                accepted.1, "Accepted",
                "unchanged Enterprise subset applies"
            );
            let frozen = eventually("the summary reports the freeze", || async {
                let s = entitlement_summary(&e).await?;
                (s["state"] == "Frozen").then_some(s)
            })
            .await;
            assert_eq!(frozen["edition"], "enterprise");
            assert_eq!(frozen["freeze"], true);
            assert_eq!(frozen["features"], json!([]));
            assert_eq!(frozen["frozenSince"], "2027-01-01T00:00:00Z");
            assert_eq!(frozen["graceEndsAt"], "2027-01-01T00:00:00Z");
            assert_ne!(frozen["updatedAt"], Value::Null);
            let (_, ir, _, _) = sink_route_policy(&ee_sink, "orders").unwrap();
            assert_eq!(ir.extensions[0].digest, ext1);
            assert_eq!(ir.api, Some(api1));

            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                orders_remote(
                    json!({"responseInspection": {"bodyMode": "Buffered", "maxRatio": 2},
                                     "bodyLimits": {"maxBodyBytes": "4Mi"}}),
                ),
            )
            .await;
            let (_, _, generation, msg) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "Accepted",
                "False",
                "LicenseRequired",
            )
            .await;
            assert_eq!(generation, 2);
            assert!(msg.contains("spec.defaults.responseInspection"), "{msg}");
            assert!(msg.contains("last accepted"), "{msg}");
            eventually(
                "Community change applies, stored extension config keeps applying",
                || async {
                    let (_, ir, _, _) = sink_route_policy(&ee_sink, "orders")?;
                    (ir.body.max_body_bytes == 4 * 1024 * 1024
                        && ir.extensions.len() == 1
                        && ir.extensions[0].digest == ext1
                        && ir.api == Some(api1))
                    .then_some(())
                },
            )
            .await;

            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                orders_remote(json!({"bodyLimits": {"maxBodyBytes": "4Mi"}})),
            )
            .await;
            let (_, _, generation, _) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "Accepted",
                "True",
                "Accepted",
            )
            .await;
            assert_eq!(
                generation, 3,
                "removing Enterprise fields applies while frozen"
            );
            eventually(
                "the removed extension is gone from the data plane",
                || async {
                    let (_, ir, _, _) = sink_route_policy(&ee_sink, "orders")?;
                    (ir.extensions.is_empty() && ir.api == Some(api1)).then_some(())
                },
            )
            .await;
            eventually("the stored subset shrinks", || async {
                let cm = config_map(&e, &cm_name).await?;
                (!cm.data?.get("subset.json")?.contains("responseInspection")).then_some(())
            })
            .await;
        }
    );

    step!(
        "an invalid license after a valid one freezes, across restarts",
        {
            clock.set("2026-12-20T00:00:00Z");
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                LICENSED,
                "True",
                "Licensed",
            )
            .await;
            license_secret(&e, Some(b"{not a license")).await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                LICENSED,
                "False",
                "LicenseInvalid",
            )
            .await;
            x.stop().await;
            x = Controller::start_with(
                &cc,
                "ctl-ee2",
                RouteAttachment::Manual,
                ee_setup(Arc::new(TestEntitlements::default()), &docs, &clock),
            )
            .await;
            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                orders_remote(json!({"bodyLimits": {"maxBodyBytes": "3Mi"}})),
            )
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                LICENSED,
                "False",
                "LicenseInvalid",
            )
            .await;
            eventually(
                "the restored state keeps the freeze: the unchanged url source still applies",
                || async {
                    let (st, reason, generation, _) =
                        condition(&c, "shop", "orders-api", "public-eg", "Accepted").await?;
                    (st == "True" && reason == "Accepted" && generation == 4).then_some(())
                },
            )
            .await;
            eventually("the restarted leader serves the frozen source", || async {
                let (_, ir, _, _) = sink_route_policy(&ee_sink, "orders")?;
                (ir.body.max_body_bytes == 3 * 1024 * 1024 && ir.api == Some(api1)).then_some(())
            })
            .await;
            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                orders_remote(json!({"bodyLimits": {"maxBodyBytes": "3Mi"},
                                     "openapi": {"sources": [{"name": "orders", "url": {"url": ORDERS_URL}, "refreshInterval": "5m"}]}})),
            )
            .await;
            let (_, _, _, msg) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "Accepted",
                "False",
                "LicenseRequired",
            )
            .await;
            assert!(msg.contains("frozen"), "{msg}");
            assert!(msg.contains("openapi.sources[orders]"), "{msg}");
            fwp(
                &e,
                "shop",
                "orders-api",
                route_target("orders"),
                orders_remote(json!({"bodyLimits": {"maxBodyBytes": "3Mi"}})),
            )
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "Accepted",
                "True",
                "Accepted",
            )
            .await;
        }
    );

    step!(
        "frozen objects are recovered from the data plane or the stored documents, else EnterpriseStateLost",
        {
            let (_, _, epoch_before, _) = sink_route_policy(&ee_sink, "orders").unwrap();
            x.stop().await;
            docs.lock().unwrap().insert(ORDERS_URL.into(), None);
            x = Controller::start_with(
                &cc,
                "ctl-ee3",
                RouteAttachment::Manual,
                ee_setup(Arc::new(TestEntitlements::default()), &docs, &clock),
            )
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                PROGRAMMED,
                "True",
                "Programmed",
            )
            .await;
            eventually("the recovered model is reported", || async {
                let p = policy(&c, "shop", "orders-api").await?;
                p.status?
                    .warnings
                    .iter()
                    .any(|w| w.contains("recovered from the data plane"))
                    .then_some(())
            })
            .await;
            eventually("the new leader publishes the recovered model", || async {
                let (_, ir, ep, _) = sink_route_policy(&ee_sink, "orders")?;
                (ep > epoch_before && ir.api == Some(api1)).then_some(())
            })
            .await;

            x.stop().await;
            ee_sink.stop(&c).await;
            ee_sink = Sink::start_with_registry(&c, e.host, "dp-ee-new", noop_registry()).await;
            x = Controller::start_with(
                &cc,
                "ctl-ee4",
                RouteAttachment::Manual,
                ee_setup(Arc::new(TestEntitlements::default()), &docs, &clock),
            )
            .await;
            eventually(
                "a new data plane gets the model from the stored documents",
                || async {
                    let (_, ir, _, _) = sink_route_policy(&ee_sink, "orders")?;
                    (ir.api == Some(api1)).then_some(())
                },
            )
            .await;

            x.stop().await;
            ee_sink.stop(&c).await;
            for n in list_names(&c, "v1", "ConfigMap").await {
                let (ns, name) = n.split_once('/').unwrap();
                if name.starts_with("fastwaf-last-good-") {
                    delete(&c, "v1", "ConfigMap", ns, name).await;
                }
            }
            ee_sink = Sink::start_with_registry(&c, e.host, "dp-ee-last", noop_registry()).await;
            x = Controller::start_with(
                &cc,
                "ctl-ee5",
                RouteAttachment::Manual,
                ee_setup(Arc::new(TestEntitlements::default()), &docs, &clock),
            )
            .await;
            let (_, _, _, msg) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                PROGRAMMED,
                "False",
                "EnterpriseStateLost",
            )
            .await;
            assert!(msg.contains("no longer fetchable"), "{msg}");
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(
                ee_sink.snapshot().is_none(),
                "publishing is held instead of silently dropping the frozen settings"
            );
            docs.lock()
                .unwrap()
                .insert(ORDERS_URL.into(), Some(ORDERS_SPEC.as_bytes().to_vec()));
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                PROGRAMMED,
                "True",
                "Programmed",
            )
            .await;
            eventually("the source is fetchable again", || async {
                let (_, ir, _, _) = sink_route_policy(&ee_sink, "orders")?;
                (ir.api == Some(api1)).then_some(())
            })
            .await;
            let uid = policy_uid(&e, "shop", "orders-api").await;
            cleanup(&e).await;
            eventually(
                "the accepted subset of the deleted policy is removed",
                || async {
                    config_map(&e, &format!("fastwaf-ee-accepted-{uid}"))
                        .await
                        .is_none()
                        .then_some(())
                },
            )
            .await;
            license_secret(&e, None).await;
        }
    );

    x.stop().await;
    Box::pin(remote_sources(&e, &ee_sink, &clock)).await;
    Box::pin(starts_while_the_api_fails(&e, &ee_sink, &clock)).await;
    ee_sink.stop(&c).await;
}

/// Regression rc.6-1: hostname-scoped listeners with contradicting overrides on one Gateway deny
/// only the route both listeners serve; a `Selector` listener follows the namespace labels.
async fn listener_scoped_attachment(e: &Env, sink: &Sink) {
    let c = e.cluster.client.clone();
    let all = json!({"namespaces": {"from": "All"}});
    apply(
        &c,
        json!({"apiVersion": GW, "kind": "Gateway", "metadata": {"name": "public-amb", "namespace": "infra"},
               "spec": {"gatewayClassName": "eg", "listeners": [
                   {"name": "http", "port": 80, "protocol": "HTTP", "allowedRoutes": all},
                   {"name": "amb-a", "port": 80, "protocol": "HTTP", "hostname": "a.amb.example.com", "allowedRoutes": all},
                   {"name": "amb-b", "port": 80, "protocol": "HTTP", "hostname": "*.amb.example.com", "allowedRoutes": all},
                   {"name": "tenants", "port": 8080, "protocol": "HTTP", "hostname": "sel.example.com",
                    "allowedRoutes": {"namespaces": {"from": "Selector", "selector": {"matchLabels": {"fastwaf.test/tenant": "yes"}}}}}]}}),
    )
    .await;
    for (name, host) in [
        ("web-amb", "www.example.com"),
        ("amb", "a.amb.example.com"),
        ("sel", "sel.example.com"),
    ] {
        apply(
            &c,
            json!({"apiVersion": GW, "kind": "HTTPRoute", "metadata": {"name": name, "namespace": "shop"},
                   "spec": {"parentRefs": [{"name": "public-amb", "namespace": "infra"}], "hostnames": [host],
                            "rules": [{"name": "main", "backendRefs": [{"name": "orders", "port": 8080}]}]}}),
        )
        .await;
        accept_route(
            &c,
            "HTTPRoute",
            "shop",
            name,
            &[("infra", "public-amb", EG)],
        )
        .await;
        fwp(
            e,
            "shop",
            name,
            route_target(name),
            json!({"mode": "Monitor"}),
        )
        .await;
    }
    for (name, listener, mode) in [
        ("amb-a", "amb-a", "Strict"),
        ("amb-b", "amb-b", "Monitor"),
        ("tenants", "tenants", "Strict"),
    ] {
        apply(
            &c,
            json!({"apiVersion": FWP, "kind": "FastWafPolicy", "metadata": {"name": name, "namespace": "infra"},
                   "spec": {"targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "public-amb", "sectionName": listener}],
                            "overrides": {"mode": mode}}}),
        )
        .await;
    }
    let refused = |ir: &fastwaf_ir::PolicyIr| {
        ir.static_rules
            .iter()
            .any(|r| r.name == "fastwaf-conflicting-overrides")
    };
    wait_condition(
        &c,
        "shop",
        "amb",
        "public-amb",
        PROGRAMMED,
        "False",
        "AmbiguousRoute",
    )
    .await;
    for name in ["web-amb", "sel"] {
        wait_condition(
            &c,
            "shop",
            name,
            "public-amb",
            PROGRAMMED,
            "True",
            "Programmed",
        )
        .await;
    }
    eventually(
        "only the route on both hostname listeners is refused",
        || async {
            let (_, web, _, _) = sink_route_policy(sink, "web-amb")?;
            let (_, amb, _, _) = sink_route_policy(sink, "amb")?;
            let (_, sel, _, _) = sink_route_policy(sink, "sel")?;
            (!refused(&web)
                && web.mode == fastwaf_core::Mode::Monitor
                && refused(&amb)
                && !refused(&sel)
                && sel.mode == fastwaf_core::Mode::Monitor)
                .then_some(())
        },
    )
    .await;
    let namespaces: kube::Api<k8s_openapi::api::core::v1::Namespace> = kube::Api::all(c.clone());
    let label = |value: Value| {
        let namespaces = namespaces.clone();
        async move {
            namespaces
                .patch(
                    "shop",
                    &kube::api::PatchParams::default(),
                    &kube::api::Patch::Merge(
                        json!({"metadata": {"labels": {"fastwaf.test/tenant": value}}}),
                    ),
                )
                .await
                .unwrap();
        }
    };
    label(json!("yes")).await;
    eventually(
        "a labelled namespace attaches to the Selector listener",
        || async {
            let (_, sel, _, _) = sink_route_policy(sink, "sel")?;
            (sel.mode == fastwaf_core::Mode::Strict && !refused(&sel)).then_some(())
        },
    )
    .await;
    label(Value::Null).await;
    eventually("removing the label detaches it again", || async {
        let (_, sel, _, _) = sink_route_policy(sink, "sel")?;
        (sel.mode == fastwaf_core::Mode::Monitor).then_some(())
    })
    .await;
    for name in ["web-amb", "amb", "sel"] {
        delete(&c, FWP, "FastWafPolicy", "shop", name).await;
        delete(&c, GW, "HTTPRoute", "shop", name).await;
    }
    for name in ["amb-a", "amb-b", "tenants"] {
        delete(&c, FWP, "FastWafPolicy", "infra", name).await;
    }
    delete(&c, GW, "Gateway", "infra", "public-amb").await;
    eventually("route bindings gone from the sink", || async {
        ["web-amb", "amb", "sel"]
            .iter()
            .all(|n| sink_route_policy(sink, n).is_none())
            .then_some(())
    })
    .await;
}

/// Remote sources that keep their last good document (a stand-in for the Enterprise
/// fetchers) with a valid license, and `openapi.violations`.
async fn remote_sources(e: &Env, ee_sink: &Sink, clock: &TestClock) {
    let c = e.cluster.client.clone();
    let cc = e.cluster.controller_client.clone();
    let remote_docs: UrlDocs = Arc::new(Mutex::new(HashMap::new()));
    remote_docs
        .lock()
        .unwrap()
        .insert(REMOTE_URL.into(), Some(ORDERS_SPEC.as_bytes().to_vec()));
    let fetches: Arc<std::sync::atomic::AtomicUsize> = Arc::default();
    let remote_ent = Arc::new(TestEntitlements::default());
    let mut remote_plugins = ControllerPlugins::community(std::env::temp_dir());
    remote_plugins.sources.push(Arc::new(TestUrlSource {
        docs: remote_docs.clone(),
        keep_last_good: true,
        fetches: fetches.clone(),
    }));
    let remote_clock = clock.clone();
    let x = Controller::start_with(
        &cc,
        "ctl-ee-remote",
        RouteAttachment::Manual,
        Setup {
            plugins: remote_plugins,
            entitlements: remote_ent.clone(),
            license_state: Some(remote_ent),
            clock: Some(Arc::new(move || remote_clock.now())),
            tune: None,
        },
    )
    .await;

    step!(
        "remote sources refresh on their interval, keep the last good document and report their state; violation actions reach the data plane",
        {
            clock.set("2027-06-01T00:00:00Z");
            license_secret(
                e,
                Some(&TestEntitlements::license(
                    "lic-test-2",
                    &["openapi.remoteSources"],
                    "2030-01-01T00:00:00Z",
                )),
            )
            .await;
            gateway(e, "public-eg", "eg").await;
            route(e, "orders", "public-eg", EG, &["main"], None).await;
            fwp(
                e,
                "shop",
                "orders-api",
                route_target("orders"),
                json!({"openapi": {"sources": [{"name": "orders", "url": {"url": REMOTE_URL}, "refreshInterval": "2s"}],
                                   "violations": {"undefinedEndpoint": {"action": "Block"}, "undefinedParameter": {"action": "Log"}}}}),
            )
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                "Accepted",
                "True",
                "Accepted",
            )
            .await;
            let (_, ir, _, _) =
                eventually("the sink has the remote model and the actions", || async {
                    let (d, ir, ep, seq) = sink_route_policy(ee_sink, "orders")?;
                    (ir.api.is_some() && !ir.violation_actions.is_empty())
                        .then_some((d, ir, ep, seq))
                })
                .await;
            assert_eq!(
                ir.violation_actions,
                std::collections::BTreeMap::from([
                    (
                        fastwaf_core::ViolationClass::UndefinedEndpoint,
                        fastwaf_ir::ViolationAction::Block
                    ),
                    (
                        fastwaf_core::ViolationClass::UndefinedParameter,
                        fastwaf_ir::ViolationAction::Log
                    ),
                ])
            );
            let first_api = ir.api.unwrap();
            let st = eventually("the source state is in the status", || async {
                let p = policy(&c, "shop", "orders-api").await?;
                let o = p.status?.openapi.first().cloned()?;
                (o.fetched_at.is_some() && o.next_refresh_at.is_some()).then_some(o)
            })
            .await;
            assert!(st.revision.is_some(), "{st:?}");
            assert!(st.last_error.is_none(), "{st:?}");
            let before = fetches.load(std::sync::atomic::Ordering::Relaxed);
            eventually(
                "the refresh interval (2s) schedules fetches between resyncs",
                || async {
                    (fetches.load(std::sync::atomic::Ordering::Relaxed) >= before + 2).then_some(())
                },
            )
            .await;

            remote_docs
                .lock()
                .unwrap()
                .insert(REMOTE_URL.into(), Some(ORDERS_SPEC_V2.as_bytes().to_vec()));
            let second_api = eventually(
                "a changed document is picked up without a policy change",
                || async {
                    let (_, ir, _, _) = sink_route_policy(ee_sink, "orders")?;
                    ir.api.filter(|a| *a != first_api)
                },
            )
            .await;

            remote_docs.lock().unwrap().insert(REMOTE_URL.into(), None);
            let failed = eventually(
                "the fetch error is reported while the last good copy serves",
                || async {
                    let p = policy(&c, "shop", "orders-api").await?;
                    let st = p.status?;
                    let o = st.openapi.first().cloned()?;
                    let warned = st
                        .warnings
                        .iter()
                        .any(|w| w.contains("serving the last good document"));
                    (o.last_error
                        .as_deref()
                        .is_some_and(|e| e.contains("unreachable"))
                        && warned)
                        .then_some(o)
                },
            )
            .await;
            assert_eq!(
                failed.digest,
                Digest::sha256(ORDERS_SPEC_V2.as_bytes()).to_string()
            );
            let (st, reason, _, _) = condition(&c, "shop", "orders-api", "public-eg", RESOLVED)
                .await
                .unwrap();
            assert_eq!((st.as_str(), reason.as_str()), ("True", "ResolvedRefs"));
            let (_, ir, _, _) = sink_route_policy(ee_sink, "orders").unwrap();
            assert_eq!(
                ir.api,
                Some(second_api),
                "the last good model keeps serving"
            );

            remote_docs
                .lock()
                .unwrap()
                .insert(REMOTE_URL.into(), Some(ORDERS_SPEC_V2.as_bytes().to_vec()));
            eventually(
                "the error clears after the next successful fetch",
                || async {
                    let p = policy(&c, "shop", "orders-api").await?;
                    let o = p.status?.openapi.first().cloned()?;
                    o.last_error.is_none().then_some(())
                },
            )
            .await;
            cleanup(e).await;
            license_secret(e, None).await;
        }
    );
    x.stop().await;
}

/// A controller that starts while a read of the API fails: nothing changes until it works.
async fn starts_while_the_api_fails(e: &Env, ee_sink: &Sink, clock: &TestClock) {
    let c = e.cluster.client.clone();
    let cc = e.cluster.controller_client.clone();
    let docs: UrlDocs = Arc::new(Mutex::new(HashMap::from([(
        ORDERS_URL.to_owned(),
        Some(ORDERS_SPEC.as_bytes().to_vec()),
    )])));
    let errors = "fastwaf_controller_reconcile_total{kind=\"full\",result=\"error\"}";
    let licensed = |status: &'static str, reason: &'static str| {
        let c = &c;
        async move {
            wait_condition(
                c,
                "shop",
                "orders-api",
                "public-eg",
                LICENSED,
                status,
                reason,
            )
            .await;
        }
    };

    step!(
        "a start at which the accepted settings cannot be listed changes nothing",
        {
            clock.set("2027-06-01T00:00:00Z");
            let valid = TestEntitlements::license(
                "lic-test-3",
                &["openapi.remoteSources"],
                "2030-01-01T00:00:00Z",
            );
            license_secret(e, Some(&valid)).await;
            let setup = || ee_setup(Arc::new(TestEntitlements::default()), &docs, clock);
            let x =
                Controller::start_with(&cc, "ctl-ee-list", RouteAttachment::Manual, setup()).await;
            gateway(e, "public-eg", "eg").await;
            route(e, "orders", "public-eg", EG, &["main"], None).await;
            fwp(
                e,
                "shop",
                "orders-api",
                route_target("orders"),
                orders_remote(json!({})),
            )
            .await;
            licensed("True", "Licensed").await;
            let served = eventually("the source is served", || async {
                let (digest, ir, _, _) = sink_route_policy(ee_sink, "orders")?;
                ir.api.is_some().then_some(digest)
            })
            .await;
            let name = format!(
                "fastwaf-ee-accepted-{}",
                policy_uid(e, "shop", "orders-api").await
            );
            eventually("the settings are stored", || config_map(e, &name)).await;
            license_secret(e, Some(b"{not a license")).await;
            licensed("False", "LicenseInvalid").await;
            x.stop().await;

            let api = Flaky::start(&cc, "accepted-subset").await;
            let x = Controller::start_with(
                &api.client,
                "ctl-ee-list2",
                RouteAttachment::Manual,
                setup(),
            )
            .await;
            fwp(
                e,
                "shop",
                "orders-api",
                route_target("orders"),
                orders_remote(json!({"bodyLimits": {"maxBodyBytes": "3Mi"}})),
            )
            .await;
            api.failures(3).await;
            assert!(x.metric(errors).await >= 2.0);
            let (digest, _, _, _) = sink_route_policy(ee_sink, "orders").unwrap();
            assert_eq!(digest, served, "nothing is published");
            assert!(config_map(e, &name).await.is_some());

            api.repair();
            eventually("the change is served with the source", || async {
                let (_, ir, _, _) = sink_route_policy(ee_sink, "orders")?;
                (ir.body.max_body_bytes == 3 * 1024 * 1024 && ir.api.is_some()).then_some(())
            })
            .await;
            assert!(config_map(e, &name).await.is_some());
            x.stop().await;
        }
    );

    step!(
        "the UID of the cluster is asked for until it is known, and the license ends meanwhile",
        {
            let valid = TestEntitlements::license(
                "lic-test-4",
                &["openapi.remoteSources"],
                "2028-01-01T00:00:00Z",
            );
            license_secret(e, Some(&valid)).await;
            let ent = Arc::new(RecordedUids::default());
            let api = Flaky::start(&cc, "/api/v1/namespaces/kube-system").await;
            let x = Controller::start_with(
                &api.client,
                "ctl-ee-uid",
                RouteAttachment::Manual,
                Setup {
                    entitlements: ent.clone(),
                    license_state: None,
                    ..ee_setup(Arc::new(TestEntitlements::default()), &docs, clock)
                },
            )
            .await;
            licensed("True", "Licensed").await;
            api.failures(2).await;
            clock.set("2028-02-01T00:00:00Z");
            licensed("False", "LicenseExpired").await;
            assert!(ent.uids.lock().unwrap().iter().all(String::is_empty));

            api.repair();
            let uid = get(&c, "v1", "Namespace", "", "kube-system")
                .await
                .and_then(|n| n.metadata.uid)
                .unwrap();
            eventually("the UID reaches the license check", || async {
                (ent.uids.lock().unwrap().last() == Some(&uid)).then_some(())
            })
            .await;
            cleanup(e).await;
            license_secret(e, None).await;
            x.stop().await;
        }
    );
}

/// A controller with `watchNamespaces` under the namespaced RBAC: glue in the watched
/// namespaces, the tenant buffer ceiling, installation-scoped orphan cleanup and per-namespace
/// `file` sources.
/// `rateLimits` through the controller: a limit reaches the sink's compiled policy
/// and refuses the third request with 429 and `Retry-After`; a shared limit without a license
/// is `LicenseRequired` and counts in each pod (FW-R28).
async fn rate_limits_enforced(e: &Env, sink: &Sink) {
    let c = e.cluster.client.clone();
    fwp(
        e,
        "shop",
        "orders-api",
        route_target("orders"),
        json!({
            "rateLimits": [
                {"name": "per-client", "key": "ClientIP", "requests": 2, "period": "1m"},
                {"name": "shared", "key": "ClientIP", "requests": 100, "distributed": true}
            ]
        }),
    )
    .await;
    eventually("LicenseRequired names the shared limit", || async {
        let (status, reason, _, msg) =
            condition(&c, "shop", "orders-api", "public-eg", "Accepted").await?;
        (status == "False"
            && reason == "LicenseRequired"
            && msg.contains("spec.defaults.rateLimits[1].distributed"))
        .then_some(())
    })
    .await;
    let compiled = eventually("both limits are compiled in the sink", || async {
        let p = sink_compiled(sink, "orders")?;
        (p.ir.rate_limits.len() == 2 && p.limiters.len() == 2).then_some(p)
    })
    .await;
    let rl = &compiled.ir.rate_limits[0];
    assert_eq!(rl.name, "per-client");
    assert!(
        compiled.ir.rate_limit_options.is_empty(),
        "without a license every pod counts alone"
    );
    assert_eq!(rl.key, fastwaf_core::RateLimitKey::ClientIp);
    assert_eq!((rl.requests, rl.period_ms, rl.burst), (2, 60_000, 2));
    for _ in 0..2 {
        assert_eq!(
            verdict(&compiled, "/orders").action,
            fastwaf_core::Action::Allow
        );
    }
    let v = verdict(&compiled, "/orders");
    assert_eq!(v.reason, fastwaf_core::Reason::RateLimited);
    assert_eq!(v.status, 429);
    let retry = v
        .block
        .as_ref()
        .and_then(|b| b.headers.iter().find(|h| h.name.as_ref() == b"retry-after"))
        .map(|h| String::from_utf8_lossy(&h.value).into_owned());
    assert_eq!(retry.as_deref(), Some("30"));
    wait_condition(
        &c,
        "shop",
        "orders-api",
        "public-eg",
        PROGRAMMED,
        "True",
        "Programmed",
    )
    .await;
}

async fn scoped_installation(e: &Env, sink: &Sink) {
    let c = e.cluster.client.clone();
    let file_root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("envtest-files-{}", std::process::id()));
    for dir in ["shop", "infra", "shared"] {
        std::fs::create_dir_all(file_root.join(dir)).unwrap();
        std::fs::write(file_root.join(dir).join("orders.json"), ORDERS_SPEC).unwrap();
    }
    let scoped_setup = Setup {
        plugins: ControllerPlugins::community_with_files(
            fastwaf_controller::sources::FileSource::new(&file_root, vec!["shared".into()]),
        ),
        tune: Some(Arc::new(
            |cfg: &mut fastwaf_controller::config::ControllerConfig| {
                cfg.watch_namespaces = vec!["shop".into(), "infra".into()];
                cfg.sources.file_sources_shared_dirs = vec!["shared".into()];
            },
        )),
        ..Setup::community()
    };
    let s = Controller::start_with(
        &e.cluster.scoped_client,
        "ctl-scoped",
        RouteAttachment::Manual,
        scoped_setup,
    )
    .await;

    step!("watchNamespaces mode under the namespaced RBAC", {
        gateway(e, "public-eg", "eg").await;
        route(e, "orders", "public-eg", EG, &["main"], None).await;
        fwp(
            e,
            "shop",
            "orders-api",
            route_target("orders"),
            json!({"mode": "EnforceKnown", "bodyLimits": {"maxBodyBytes": "2Mi"}}),
        )
        .await;
        let (_, _, _, msg) = wait_condition(
            &c,
            "shop",
            "orders-api",
            "public-eg",
            PROGRAMMED,
            "True",
            "Programmed",
        )
        .await;
        assert!(msg.contains("1/1 data-plane pods"), "{msg}");
        let eep = get(
            &c,
            "gateway.envoyproxy.io/v1alpha1",
            "EnvoyExtensionPolicy",
            "shop",
            "fastwaf-orders-api",
        )
        .await
        .unwrap();
        assert_eq!(
            eep.metadata.labels.as_ref().unwrap()["fastwaf.franshub.io/installation"],
            CONTROLLER_NS,
            "the installation id defaults to the controller namespace"
        );
        let ctp = eventually("ClientTrafficPolicy", || {
            get(
                &c,
                "gateway.envoyproxy.io/v1alpha1",
                "ClientTrafficPolicy",
                "infra",
                "fastwaf-public-eg",
            )
        })
        .await;
        assert_eq!(ctp.data["spec"]["connection"]["bufferLimit"], "3Mi");
        eventually("ReferenceGrant", || {
            get(
                &c,
                "gateway.networking.k8s.io/v1beta1",
                "ReferenceGrant",
                CONTROLLER_NS,
                "fastwaf-glue",
            )
        })
        .await;
        let (_, ir, _, _) = eventually("sink has the route binding", || async {
            sink_route_policy(sink, "orders")
        })
        .await;
        assert_eq!(ir.body.max_body_bytes, 2 * 1024 * 1024);
    });

    step!(
        "a route-level policy does not raise the shared Gateway buffer above the ceiling",
        {
            fwp(
                e,
                "shop",
                "orders-api",
                route_target("orders"),
                json!({"mode": "EnforceKnown", "bodyLimits": {"maxBodyBytes": "8Mi"}}),
            )
            .await;
            let (_, _, _, msg) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                PROGRAMMED,
                "False",
                "BufferLimitTooSmall",
            )
            .await;
            assert!(msg.contains("ceiling 4194304"), "{msg}");
            let ctp = get(
                &c,
                "gateway.envoyproxy.io/v1alpha1",
                "ClientTrafficPolicy",
                "infra",
                "fastwaf-public-eg",
            )
            .await
            .unwrap();
            assert_eq!(
                ctp.data["spec"]["connection"]["bufferLimit"], "5Mi",
                "4Mi maxTenantBodyBytes + 1Mi headroom, not 9Mi"
            );
            eventually("the data plane keeps the policy's body limit", || async {
                let (_, ir, _, _) = sink_route_policy(sink, "orders")?;
                (ir.body.max_body_bytes == 8 * 1024 * 1024).then_some(())
            })
            .await;
        }
    );

    step!(
        "watchNamespaces mode reports a fail-open user GatewayExtension",
        {
            gateway(e, "public-kg", "kgateway").await;
            route(e, "catalog", "public-kg", KG, &["main"], None).await;
            fwp(e, "shop", "catalog-api", route_target("catalog"), json!({})).await;
            user_extension_fail_open(
                e,
                &s,
                "my-waf-scoped",
                "catalog-api",
                "catalog",
                "public-kg",
            )
            .await;
            delete(&c, FWP, "FastWafPolicy", "shop", "catalog-api").await;
            delete(&c, GW, "HTTPRoute", "shop", "catalog").await;
        }
    );

    step!("orphan cleanup leaves another installation's glue alone", {
        let eep = get(
            &c,
            "gateway.envoyproxy.io/v1alpha1",
            "EnvoyExtensionPolicy",
            "shop",
            "fastwaf-orders-api",
        )
        .await
        .unwrap();
        for (name, installation) in [
            ("fastwaf-stale-own", CONTROLLER_NS),
            ("fastwaf-stale-other", "edge-b"),
        ] {
            apply(
                &c,
                json!({"apiVersion": "gateway.envoyproxy.io/v1alpha1", "kind": "EnvoyExtensionPolicy",
                       "metadata": {"name": name, "namespace": "shop", "labels": {
                           "app.kubernetes.io/managed-by": "fastwaf",
                           "fastwaf.franshub.io/installation": installation}},
                       "spec": eep.data["spec"].clone()}),
            )
            .await;
        }
        eventually("own orphan deleted", || async {
            get(
                &c,
                "gateway.envoyproxy.io/v1alpha1",
                "EnvoyExtensionPolicy",
                "shop",
                "fastwaf-stale-own",
            )
            .await
            .is_none()
            .then_some(())
        })
        .await;
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert!(
            get(
                &c,
                "gateway.envoyproxy.io/v1alpha1",
                "EnvoyExtensionPolicy",
                "shop",
                "fastwaf-stale-other",
            )
            .await
            .is_some(),
            "glue labelled with another installation id is not deleted"
        );
        delete(
            &c,
            "gateway.envoyproxy.io/v1alpha1",
            "EnvoyExtensionPolicy",
            "shop",
            "fastwaf-stale-other",
        )
        .await;
    });

    step!(
        "file sources are limited to the policy's namespace directory",
        {
            let file = |path: &str| json!({"mode": "EnforceKnown", "openapi": {"sources": [{"name": "orders", "file": {"path": path}}]}});
            fwp(
                e,
                "shop",
                "orders-api",
                route_target("orders"),
                file("shop/orders.json"),
            )
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                RESOLVED,
                "True",
                "ResolvedRefs",
            )
            .await;
            fwp(
                e,
                "shop",
                "orders-api",
                route_target("orders"),
                file("infra/orders.json"),
            )
            .await;
            let (_, _, _, msg) = wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                RESOLVED,
                "False",
                "RefNotPermitted",
            )
            .await;
            assert!(msg.contains("must start with shop/"), "{msg}");
            fwp(
                e,
                "shop",
                "orders-api",
                route_target("orders"),
                file("shared/orders.json"),
            )
            .await;
            wait_condition(
                &c,
                "shop",
                "orders-api",
                "public-eg",
                RESOLVED,
                "True",
                "ResolvedRefs",
            )
            .await;
            cleanup(e).await;
        }
    );

    s.stop().await;
    let _ = std::fs::remove_dir_all(&file_root);
}

/// A user `GatewayExtension` that sends `route`'s traffic to the data plane without `failOpen`
/// (the CRD default makes it fail open) is reported on the policy (condition and warning), as
/// Events on the extension and the policy, and in the metric, until it sets `failOpen: false`.
async fn user_extension_fail_open(
    e: &Env,
    ctl: &Controller,
    ext: &str,
    name: &str,
    route: &str,
    gateway: &str,
) {
    let c = e.cluster.client.clone();
    wait_condition(&c, "shop", name, gateway, PROGRAMMED, "True", "Programmed").await;
    let glue_name = format!("fastwaf-{name}");
    let glue = eventually("generated GatewayExtension", || {
        get(&c, KGW, "GatewayExtension", "shop", &glue_name)
    })
    .await;
    let backend = glue.data["spec"]["extProc"]["grpcService"]["backendRef"].clone();
    let extension = |fail_open: Option<bool>| {
        let mut ext_proc = json!({"grpcService": {"backendRef": backend.clone()}});
        if let Some(f) = fail_open {
            ext_proc["failOpen"] = f.into();
        }
        json!({"apiVersion": KGW, "kind": "GatewayExtension",
               "metadata": {"name": ext, "namespace": "shop"},
               "spec": {"extProc": ext_proc}})
    };
    apply(&c, extension(None)).await;
    let stored = get(&c, KGW, "GatewayExtension", "shop", ext).await.unwrap();
    assert_eq!(
        stored.data["spec"]["extProc"]["failOpen"], true,
        "the CRD defaults failOpen to true"
    );
    apply(
        &c,
        json!({"apiVersion": KGW, "kind": "TrafficPolicy",
               "metadata": {"name": ext, "namespace": "shop"},
               "spec": {"targetRefs": route_target(route), "extProc": {"extensionRef": {"name": ext}}}}),
    )
    .await;
    let (_, _, _, msg) = wait_condition(
        &c,
        "shop",
        name,
        gateway,
        FAIL_MODE,
        "False",
        "GatewayFailOpen",
    )
    .await;
    assert!(
        msg.contains(&format!(
            "GatewayExtension shop/{ext} (TrafficPolicy shop/{ext})"
        )),
        "{msg}"
    );
    wait_condition(&c, "shop", name, gateway, PROGRAMMED, "True", "Programmed").await;
    let warnings = policy(&c, "shop", name)
        .await
        .and_then(|p| p.status)
        .map(|s| s.warnings)
        .unwrap_or_default();
    assert!(
        warnings.iter().any(|w| w.starts_with(&format!(
            "glue.userExtensionFailOpen: GatewayExtension shop/{ext} "
        ))),
        "{warnings:?}"
    );
    eventually("fail-open metric 1", || async {
        (ctl.metric(FAIL_OPEN_EXT_PROC).await == 1.0).then_some(())
    })
    .await;
    eventually("Events on the extension and the policy", || async {
        let events =
            kube::Api::<k8s_openapi::api::events::v1::Event>::namespaced(c.clone(), "shop")
                .list(&kube::api::ListParams::default())
                .await
                .ok()?;
        let has = |kind: &str, obj: &str| {
            events.items.iter().any(|ev| {
                ev.reason.as_deref() == Some("GatewayFailOpen")
                    && ev.regarding.as_ref().is_some_and(|r| {
                        r.kind.as_deref() == Some(kind) && r.name.as_deref() == Some(obj)
                    })
            })
        };
        (has("GatewayExtension", ext) && has("FastWafPolicy", name)).then_some(())
    })
    .await;
    apply(&c, extension(Some(false))).await;
    eventually("GatewayFailMode cleared", || async {
        condition(&c, "shop", name, gateway, FAIL_MODE)
            .await
            .is_none()
            .then_some(())
    })
    .await;
    eventually("fail-open metric 0", || async {
        (ctl.metric(FAIL_OPEN_EXT_PROC).await == 0.0).then_some(())
    })
    .await;
    delete(&c, KGW, "TrafficPolicy", "shop", ext).await;
    delete(&c, KGW, "GatewayExtension", "shop", ext).await;
    eventually("user extension deleted", || async {
        get(&c, KGW, "GatewayExtension", "shop", ext)
            .await
            .is_none()
            .then_some(())
    })
    .await;
}

/// Grants and pins are checked on cached documents, revoking a grant takes effect, edited glue
/// is restored, and the CRD rejects object names that are not DNS subdomains.
/// `dataPlane.tls` on: a controller writes TLS glue for Envoy Gateway (a `Backend` reference
/// and its ReferenceGrant entry), kgateway (`BackendConfigPolicy.tls`), Istio
/// (`DestinationRule` `MUTUAL`) and Traefik (`https` address, `forwardAuth.tls`), and the API
/// server accepts every object (CRD schemas and CEL rules). The variants this configuration
/// does not produce (kgateway `simpleTLS`, Istio `SIMPLE` and `ISTIO_MUTUAL`) and the chart's
/// `Backend` shape are applied directly.
async fn gateway_tls_glue(e: &Env) {
    use fastwaf_controller::ControllerConfig;
    use fastwaf_controller::config::DataPlaneTlsSettings;
    use fastwaf_glue::{DataPlaneEndpoint, DataPlaneTls, IstioTlsMode};

    let c = e.cluster.client.clone();
    let cc = e.cluster.controller_client.clone();
    let server_name = format!("fastwaf-dataplane.{CONTROLLER_NS}.svc");
    apply(
        &c,
        json!({"apiVersion": "gateway.envoyproxy.io/v1alpha1", "kind": "Backend",
               "metadata": {"name": "fastwaf-dataplane", "namespace": CONTROLLER_NS},
               "spec": {"type": "KubernetesService",
                        "kubernetesService": {"name": "fastwaf-dataplane", "port": 9002},
                        "tls": {"caCertificateRefs": [{"group": "", "kind": "Secret", "name": "fastwaf-gateway-ca"}],
                                "sni": server_name,
                                "clientCertificateRef": {"name": "fastwaf-gateway-client"},
                                "alpnProtocols": ["h2"]}}}),
    )
    .await;
    let setup = Setup {
        tune: Some(Arc::new(|cfg: &mut ControllerConfig| {
            cfg.data_plane.tls = DataPlaneTlsSettings {
                enabled: true,
                ca_secret: "fastwaf-gateway-ca".into(),
                client_secret: "fastwaf-gateway-client".into(),
                envoy_gateway_backend: "fastwaf-dataplane".into(),
                ..DataPlaneTlsSettings::default()
            };
        })),
        ..Setup::community()
    };
    let t = Controller::start_with(&cc, "ctl-tls", RouteAttachment::Manual, setup).await;

    gateway(e, "public-eg", "eg").await;
    route(e, "orders", "public-eg", EG, &["main"], None).await;
    fwp(e, "shop", "orders-api", route_target("orders"), json!({})).await;
    gateway(e, "public-kg", "kgateway").await;
    route(e, "catalog", "public-kg", KG, &["main"], None).await;
    fwp(e, "shop", "catalog-api", route_target("catalog"), json!({})).await;
    gateway(e, "public-istio", "istio").await;
    fwp(
        e,
        "infra",
        "edge-istio",
        gw_target("public-istio"),
        json!({}),
    )
    .await;
    gateway(e, "public-traefik", "traefik").await;
    route(e, "cart", "public-traefik", TRAEFIK, &["main"], None).await;
    fwp(e, "shop", "cart-api", route_target("cart"), json!({})).await;

    eventually("EnvoyExtensionPolicy references the Backend", || async {
        let eep = get(
            &c,
            "gateway.envoyproxy.io/v1alpha1",
            "EnvoyExtensionPolicy",
            "shop",
            "fastwaf-orders-api",
        )
        .await?;
        let entry = &eep.data["spec"]["extProc"][0];
        (entry["backendRefs"][0]["kind"] == "Backend"
            && entry["backendSettings"]["healthCheck"]
                .get("active")
                .is_none())
        .then_some(())
    })
    .await;
    eventually("ReferenceGrant allows the Backend", || async {
        let rg = get(
            &c,
            "gateway.networking.k8s.io/v1beta1",
            "ReferenceGrant",
            CONTROLLER_NS,
            "fastwaf-glue",
        )
        .await?;
        rg.data["spec"]["to"]
            .as_array()?
            .iter()
            .any(|t| t["kind"] == "Backend" && t["name"] == "fastwaf-dataplane")
            .then_some(())
    })
    .await;
    eventually("BackendConfigPolicy carries TLS", || async {
        let bcp = get(
            &c,
            "gateway.kgateway.dev/v1alpha1",
            "BackendConfigPolicy",
            CONTROLLER_NS,
            "fastwaf-dataplane",
        )
        .await?;
        (bcp.data["spec"]["tls"]["secretRef"]["name"] == "fastwaf-gateway-client").then_some(())
    })
    .await;
    eventually("DestinationRule carries MUTUAL TLS", || async {
        let dr = get(
            &c,
            "networking.istio.io/v1",
            "DestinationRule",
            CONTROLLER_NS,
            "fastwaf-dataplane",
        )
        .await?;
        (dr.data["spec"]["trafficPolicy"]["tls"]["mode"] == "MUTUAL").then_some(())
    })
    .await;
    eventually("Middleware calls the data plane over https", || async {
        let mw = get(
            &c,
            "traefik.io/v1alpha1",
            "Middleware",
            "shop",
            "fastwaf-cart-api",
        )
        .await?;
        let fa = &mw.data["spec"]["forwardAuth"];
        (fa["address"].as_str()?.starts_with("https://")
            && fa["tls"]["certSecret"] == "fastwaf-gateway-client")
            .then_some(())
    })
    .await;
    for (ns, name) in [
        ("shop", "orders-api"),
        ("shop", "catalog-api"),
        ("shop", "cart-api"),
    ] {
        let p = policy(&c, ns, name).await.expect("policy");
        let status = p.status.unwrap_or_default();
        for a in &status.ancestors {
            assert!(
                a.conditions
                    .iter()
                    .all(|c| !(c.r#type == PROGRAMMED && c.reason == "ApplyFailed")),
                "{ns}/{name}: {:?}",
                a.conditions
            );
        }
    }

    let variant = |client_certificate: bool, istio_mode: IstioTlsMode| DataPlaneEndpoint {
        namespace: CONTROLLER_NS.into(),
        tls: Some(DataPlaneTls {
            server_name: format!("fastwaf-dataplane.{CONTROLLER_NS}.svc"),
            ca_secret: "fastwaf-gateway-ca".into(),
            client_secret: "fastwaf-gateway-client".into(),
            client_certificate,
            envoy_gateway_backend: None,
            istio_mode,
        }),
        ..DataPlaneEndpoint::default()
    };
    let checks = [
        fastwaf_glue::kgateway::backend_config_policy(&variant(false, IstioTlsMode::Mutual)),
        fastwaf_glue::istio::destination_rule(&variant(false, IstioTlsMode::Mutual)),
        fastwaf_glue::istio::destination_rule(&variant(true, IstioTlsMode::IstioMutual)),
    ];
    for (i, o) in checks.into_iter().enumerate() {
        let mut v = serde_json::to_value(&o).unwrap();
        let name = format!("fastwaf-tls-check-{i}");
        v["metadata"]["name"] = json!(name);
        let av = v["apiVersion"].as_str().unwrap().to_owned();
        let kind = v["kind"].as_str().unwrap().to_owned();
        apply(&c, v).await;
        delete(&c, &av, &kind, CONTROLLER_NS, &name).await;
    }

    cleanup(e).await;
    t.stop().await;
    for (av, kind) in [
        ("gateway.kgateway.dev/v1alpha1", "BackendConfigPolicy"),
        ("networking.istio.io/v1", "DestinationRule"),
        ("gateway.envoyproxy.io/v1alpha1", "Backend"),
    ] {
        delete(&c, av, kind, CONTROLLER_NS, "fastwaf-dataplane").await;
    }
}

/// The leader installs the built-in packs, a `FastWafInstallation` reaches the data plane and an
/// invalid one leaves the settings in force, and a new leader serves the last good policy although
/// its `FastWafApiSpec` is gone.
async fn configuration_objects(e: &Env, sink: &Sink) {
    let c = e.cluster.client.clone();
    let cc = e.cluster.controller_client.clone();
    let setup = || Setup {
        tune: Some(Arc::new(|cfg| cfg.cve_packs.source = PackSource::Builtin)),
        ..Setup::community()
    };
    let first = Controller::start_with(&cc, "ctl-obj-1", RouteAttachment::Manual, setup()).await;
    let installed = || async {
        let mut names: Vec<String> = list_names(&c, FWP, "FastWafRuleSet").await;
        names.retain(|n| n.starts_with(CONTROLLER_NS));
        names
    };
    eventually("the built-in packs are installed and accepted", || async {
        let (st, ..) = accepted_of(&c, "FastWafRuleSet", CONTROLLER_NS, "strapi").await?;
        (st == "True" && installed().await.len() == fastwaf_rules::CVE_PACKS.len()).then_some(())
    })
    .await;

    gateway(e, "public-eg", "eg").await;
    route(e, "orders", "public-eg", EG, &["main"], None).await;
    apply(&c, json!({"apiVersion": FWP, "kind": "FastWafApiSpec", "metadata": {"name": "orders-api", "namespace": "shop"}, "spec": {"document": ORDERS_SPEC}})).await;
    fwp(
        e,
        "shop",
        "orders-api",
        route_target("orders"),
        json!({"mode": "Strict", "openapi": {"sources": [{"name": "orders", "apiSpecRef": {"name": "orders-api"}}]}}),
    )
    .await;
    let served = eventually("the policy with its API model is served", || async {
        let (digest, ir, ..) = sink_route_policy(sink, "orders")?;
        (ir.api.is_some() && ir.mode == fastwaf_core::Mode::Strict).then_some(digest)
    })
    .await;

    let installation = |spec: Value| json!({"apiVersion": FWP, "kind": "FastWafInstallation", "metadata": {"name": "default"}, "spec": spec});
    apply(
        &c,
        installation(json!({"engine": {"queueTimeout": "77ms"}, "audit": {"stdout": false}})),
    )
    .await;
    eventually("the installation is accepted", || async {
        let (st, ..) = accepted_of(&c, "FastWafInstallation", "", "default").await?;
        (st == "True").then_some(())
    })
    .await;
    let o = get(&c, FWP, "FastWafInstallation", "", "default")
        .await
        .unwrap();
    let source_of = |name: &str| {
        o.data["status"]["settings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == name)
            .unwrap_or_else(|| panic!("{name}: {}", o.data["status"]))["source"]
            .clone()
    };
    assert_ne!(
        source_of("engine.queueTimeout"),
        source_of("engine.wallCeiling")
    );

    apply(
        &c,
        installation(json!({"clientAddress": {"default": {"trustedProxies": ["198.51.100.0/99"], "trustedHops": 1}}})),
    )
    .await;
    eventually("an invalid installation is reported", || async {
        let (st, _, msg) = accepted_of(&c, "FastWafInstallation", "", "default").await?;
        (st == "False" && msg.contains("last good settings stay in force")).then_some(())
    })
    .await;

    delete(&c, FWP, "FastWafApiSpec", "shop", "orders-api").await;
    let (_, _, _, msg) = wait_condition(
        &c,
        "shop",
        "orders-api",
        "public-eg",
        RESOLVED,
        "False",
        "RefNotFound",
    )
    .await;
    assert!(msg.contains("FastWafApiSpec shop/orders-api"), "{msg}");
    let epoch = sink_route_policy(sink, "orders").unwrap().2;
    first.stop().await;
    let second = Controller::start_with(&cc, "ctl-obj-2", RouteAttachment::Manual, setup()).await;
    let digest = eventually("the new leader publishes", || async {
        let (digest, _, ep, _) = sink_route_policy(sink, "orders")?;
        (ep > epoch).then_some(digest)
    })
    .await;
    assert_eq!(digest, served, "a restart keeps the served policy");
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(sink_route_policy(sink, "orders").unwrap().0, served);

    delete(&c, FWP, "FastWafInstallation", "", "default").await;
    cleanup(e).await;
    second.stop().await;
    for n in installed().await {
        let name = n.split_once('/').unwrap().1;
        delete(&c, FWP, "FastWafRuleSet", CONTROLLER_NS, name).await;
    }
}

/// The rights of the controller are enough to take a pack back, and it touches no other.
async fn packs_and_the_feed(e: &Env) {
    let c = e.cluster.client.clone();
    let cc = e.cluster.controller_client.clone();
    let builtin = |name: &str| {
        fastwaf_controller::ruleset::builtin_packs(&Default::default())
            .into_iter()
            .find(|o| o.metadata.name.as_deref() == Some(name))
            .unwrap()
    };
    let put = async |name: &str, owner: Option<&str>, version: &str| {
        let mut o = builtin(name);
        o.metadata.namespace = Some(CONTROLLER_NS.to_owned());
        o.metadata.annotations = Some([(ANNOTATION_FEED_SEQUENCE.into(), "7".into())].into());
        o.metadata.labels = Some(
            [(LABEL_DEFAULT_PACK.to_owned(), "true".to_owned())]
                .into_iter()
                .chain(owner.map(|v| (LABEL_MANAGED_BY.to_owned(), v.to_owned())))
                .collect(),
        );
        o.spec.version = Some(version.to_owned());
        o.spec.product = Some("from elsewhere".to_owned());
        kube::Api::<FastWafRuleSet>::namespaced(c.clone(), CONTROLLER_NS)
            .create(&Default::default(), &o)
            .await
            .unwrap();
    };
    let pack = async |name: &str| {
        kube::Api::<FastWafRuleSet>::namespaced(c.clone(), CONTROLLER_NS)
            .get_opt(name)
            .await
            .unwrap()
    };
    let owner = |o: &FastWafRuleSet| {
        let labels = o.metadata.labels.as_ref().unwrap();
        labels.get(LABEL_MANAGED_BY).cloned().unwrap_or_default()
    };
    put("strapi", Some(FEED), "9999.1.0").await;
    put("drupal", Some(FEED), "2000.1.0").await;
    put("gitlab", None, "0.1").await;
    let on = Setup {
        tune: Some(Arc::new(|cfg| {
            cfg.cve_packs.source = PackSource::Builtin;
            cfg.cve_packs.feed.enabled = true;
            cfg.cve_packs.feed.virtual_patches = true;
        })),
        ..Setup::community()
    };
    let first = Controller::start_with(&cc, "ctl-feed-1", RouteAttachment::Manual, on).await;
    let drupal = eventually("the controller takes the older pack back", || async {
        pack("drupal").await.filter(|o| owner(o) == MANAGED_BY)
    })
    .await;
    assert_eq!(drupal.spec, builtin("drupal").spec, "nothing is left over");
    let annotations = drupal.metadata.annotations.unwrap_or_default();
    assert!(!annotations.contains_key(ANNOTATION_FEED_SEQUENCE));
    eventually("the missing packs are installed", || async {
        pack("wordpress").await
    })
    .await;
    let strapi = pack("strapi").await.unwrap();
    assert_eq!(strapi.spec.version.as_deref(), Some("9999.1.0"));
    assert_eq!(owner(&strapi), FEED);
    first.stop().await;

    let off = Setup {
        tune: Some(Arc::new(|cfg| {
            cfg.cve_packs.source = PackSource::Builtin;
            cfg.cve_packs
                .packs
                .entry("strapi".into())
                .or_default()
                .action = fastwaf_controller::crd::PatchActionSpec::Log;
        })),
        ..Setup::community()
    };
    let second = Controller::start_with(&cc, "ctl-feed-2", RouteAttachment::Manual, off).await;
    let strapi = eventually("the action of the settings is applied", || async {
        pack("strapi")
            .await
            .filter(|o| o.spec.action == fastwaf_controller::crd::PatchActionSpec::Log)
    })
    .await;
    assert_eq!(strapi.spec.version.as_deref(), Some("9999.1.0"));
    assert_eq!(owner(&strapi), FEED);
    let gitlab = pack("gitlab").await.unwrap();
    assert_eq!(gitlab.spec.version.as_deref(), Some("0.1"));
    assert_eq!(owner(&gitlab), "");
    second.stop().await;
    for (name, _) in fastwaf_rules::CVE_PACKS {
        delete(&c, FWP, "FastWafRuleSet", CONTROLLER_NS, name).await;
    }
}

/// The API server admits the example of every guide and refuses inspection settings that do not
/// fit together.
async fn inspection_fields_are_validated(e: &Env) {
    let dry_run = |o: Value| {
        let api = kube::Api::<kube::core::DynamicObject>::namespaced_with(
            e.cluster.client.clone(),
            o["metadata"]["namespace"].as_str().unwrap(),
            &resource(FWP, o["kind"].as_str().unwrap()),
        );
        let params = kube::api::PatchParams {
            dry_run: true,
            force: true,
            ..kube::api::PatchParams::apply("test")
        };
        async move {
            let name = o["metadata"]["name"].as_str().unwrap().to_owned();
            api.patch(&name, &params, &kube::api::Patch::Apply(o))
                .await
                .map(drop)
                .map_err(|e| e.to_string())
        }
    };
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/guides");
    for f in std::fs::read_dir(dir).unwrap() {
        let path = f.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        let example = text
            .split("```yaml\n")
            .skip(1)
            .filter_map(|b| b.split("```").next())
            .find(|b| b.starts_with("apiVersion:"))
            .unwrap();
        for o in fastwaf_controller::offline::read_documents(example).unwrap() {
            dry_run(o).await.unwrap_or_else(|m| panic!("{path:?}: {m}"));
        }
    }
    let limit = |v: Value| {
        let mut l = json!({"name": "a", "requests": 5});
        l.as_object_mut()
            .unwrap()
            .extend(v.as_object().unwrap().clone());
        json!({"rateLimits": [l]})
    };
    for (defaults, why) in [
        (
            json!({"responseInspection": {"bodyMode": "Buffered", "dlp": {"rules": [{"name": "a", "detect": "Secrets", "pattern": {"regex": "a"}, "action": "Mask"}]}}}),
            "a detector and a pattern",
        ),
        (
            limit(json!({"key": "APIKey"})),
            "an API key without its place",
        ),
        (
            limit(json!({"key": "ClientIP", "identity": {"apiKey": {"header": "X-Api-Key"}}})),
            "identity with an address key",
        ),
        (
            limit(json!({"key": "APIKey", "identity": {"apiKey": {"header": "a", "query": "b"}}})),
            "a header and a query parameter",
        ),
        (
            json!({"callerIdentity": {"jwt": {"issuers": [{"issuer": "a", "audiences": ["b"], "jwks": {}}]}}}),
            "a key set without a source",
        ),
        (
            json!({"callerIdentity": {"jwt": {"issuers": [{"issuer": "a", "jwks": {"inline": "{}"}}]}}}),
            "an issuer without audiences",
        ),
        (
            json!({"ipReputation": {"categories": {"a": {"action": "Tag"}}}}),
            "a tag action without a tag",
        ),
        (
            json!({"ddosProtection": {"action": "other"}}),
            "an unknown action",
        ),
    ] {
        let o = json!({"apiVersion": FWP, "kind": "FastWafPolicy", "metadata": {"name": "a", "namespace": "shop"},
                       "spec": {"targetRefs": route_target("orders"), "defaults": defaults}});
        assert!(dry_run(o).await.is_err(), "admitted: {why}");
    }
    for spec in [
        json!({"type": "ProtobufDescriptorSet", "document": "x"}),
        json!({"type": "GraphQLSchema"}),
    ] {
        let o = json!({"apiVersion": FWP, "kind": "FastWafApiSpec", "metadata": {"name": "a", "namespace": "shop"}, "spec": spec});
        assert!(dry_run(o).await.is_err());
    }
    let o = json!({"apiVersion": FWP, "kind": "FastWafRuleSet", "metadata": {"name": "a", "namespace": "shop"},
                   "spec": {"type": "IPReputation"}});
    assert!(dry_run(o).await.is_err());
}

async fn refs_rechecked_and_glue_restored(e: &Env) {
    let c = e.cluster.client.clone();
    let eep_api = "gateway.envoyproxy.io/v1alpha1";
    gateway(e, "public-eg", "eg").await;
    route(e, "orders", "public-eg", EG, &["main"], None).await;
    apply(&c, json!({"apiVersion": FWP, "kind": "FastWafApiSpec", "metadata": {"name": "orders-shared", "namespace": "infra"}, "spec": {"document": ORDERS_SPEC}})).await;
    let shared =
        json!({"name": "orders", "apiSpecRef": {"namespace": "infra", "name": "orders-shared"}});
    fwp(
        e,
        "infra",
        "edge",
        gw_target("public-eg"),
        json!({"openapi": {"sources": [shared.clone()]}}),
    )
    .await;
    wait_condition(
        &c,
        "infra",
        "edge",
        "public-eg",
        RESOLVED,
        "True",
        "ResolvedRefs",
    )
    .await;
    fwp(
        e,
        "shop",
        "orders-api",
        route_target("orders"),
        json!({"openapi": {"sources": [shared.clone()]}}),
    )
    .await;
    let (_, _, _, msg) = wait_condition(
        &c,
        "shop",
        "orders-api",
        "public-eg",
        RESOLVED,
        "False",
        "RefNotPermitted",
    )
    .await;
    assert!(msg.contains("no ReferenceGrant"), "{msg}");
    tokio::time::sleep(Duration::from_secs(7)).await;
    let still = condition(&c, "shop", "orders-api", "public-eg", RESOLVED)
        .await
        .unwrap();
    assert_eq!(
        still.1, "RefNotPermitted",
        "a cached document does not skip the grant check"
    );

    let grant = json!({"apiVersion": "gateway.networking.k8s.io/v1beta1", "kind": "ReferenceGrant",
            "metadata": {"name": "orders-shared", "namespace": "infra"},
            "spec": {"from": [{"group": "fastwaf.franshub.io", "kind": "FastWafPolicy", "namespace": "shop"}],
                     "to": [{"group": "fastwaf.franshub.io", "kind": "FastWafApiSpec", "name": "orders-shared"}]}});
    apply(&c, grant).await;
    wait_condition(
        &c,
        "shop",
        "orders-api",
        "public-eg",
        RESOLVED,
        "True",
        "ResolvedRefs",
    )
    .await;

    let eep = eventually("EnvoyExtensionPolicy", || {
        get(
            &c,
            eep_api,
            "EnvoyExtensionPolicy",
            "shop",
            "fastwaf-orders-api",
        )
    })
    .await;
    assert_eq!(eep.data["spec"]["extProc"][0]["failOpen"], false);
    let mut ext = eep.data["spec"]["extProc"].clone();
    ext[0]["failOpen"] = json!(true);
    let api: kube::Api<kube::core::DynamicObject> = kube::Api::namespaced_with(
        c.clone(),
        "shop",
        &resource(eep_api, "EnvoyExtensionPolicy"),
    );
    api.patch(
        "fastwaf-orders-api",
        &kube::api::PatchParams::default(),
        &kube::api::Patch::Merge(json!({"spec": {"extProc": ext}})),
    )
    .await
    .unwrap();
    eventually("the edited glue is restored", || async {
        let o = get(
            &c,
            eep_api,
            "EnvoyExtensionPolicy",
            "shop",
            "fastwaf-orders-api",
        )
        .await?;
        (o.data["spec"]["extProc"][0]["failOpen"] == false).then_some(())
    })
    .await;

    delete(
        &c,
        "gateway.networking.k8s.io/v1beta1",
        "ReferenceGrant",
        "infra",
        "orders-shared",
    )
    .await;
    wait_condition(
        &c,
        "shop",
        "orders-api",
        "public-eg",
        RESOLVED,
        "False",
        "RefNotPermitted",
    )
    .await;

    fwp(
        e,
        "shop",
        "orders-api",
        route_target("orders"),
        json!({"mode": "Monitor"}),
    )
    .await;
    wait_condition(
        &c,
        "shop",
        "orders-api",
        "public-eg",
        RESOLVED,
        "True",
        "ResolvedRefs",
    )
    .await;
    wait_condition(
        &c,
        "shop",
        "orders-api",
        "public-eg",
        PROGRAMMED,
        "True",
        "Programmed",
    )
    .await;

    let mut pinned = shared.clone();
    pinned["sha256"] = json!("0".repeat(64));
    fwp(
        e,
        "infra",
        "edge",
        gw_target("public-eg"),
        json!({"openapi": {"sources": [pinned]}}),
    )
    .await;
    let (_, _, _, msg) = wait_condition(
        &c,
        "infra",
        "edge",
        "public-eg",
        RESOLVED,
        "False",
        "SpecInvalid",
    )
    .await;
    assert!(msg.contains("pinned digest"), "{msg}");

    let traversal = json!({"apiVersion": FWP, "kind": "FastWafPolicy", "metadata": {"name": "orders-api", "namespace": "shop"},
            "spec": {"targetRefs": route_target("orders"), "defaults": {"openapi": {"sources": [
                {"name": "orders", "apiSpecRef": {"name": "../../infra/fastwafapispecs/orders-shared"}}]}}}});
    let rejected = kube::Api::<kube::core::DynamicObject>::namespaced_with(
        c.clone(),
        "shop",
        &resource(FWP, "FastWafPolicy"),
    )
    .patch(
        "orders-api",
        &kube::api::PatchParams::apply("fastwaf-envtest").force(),
        &kube::api::Patch::Apply(&traversal),
    )
    .await;
    assert!(
        rejected.is_err(),
        "the CRD rejects object names that are not DNS subdomains"
    );
    delete(&c, FWP, "FastWafApiSpec", "infra", "orders-shared").await;
    cleanup(e).await;
}

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}
