//! A route-level policy whose merge with the Gateway owner's policy fails must not take the
//! route out of the owner's policy: the route stays bound to the owner's settings, the route
//! policy reports `Invalid` and the owner's policy reports `RoutePolicies=False`.
use fastwaf_controller::offline::{self, OfflineInput, OfflineResult};
use fastwaf_controller::status::{ROUTE_POLICIES, TENANT_MERGE_FAILED};

const WORLD: &str = r#"
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: public, namespace: infra}
spec:
  gatewayClassName: eg
  listeners:
    - {name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: login, namespace: tenant}
spec:
  parentRefs: [{name: public, namespace: infra}]
  rules:
    - backendRefs: [{name: login, port: 8080}]
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: gw, namespace: infra}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: Gateway, name: public}
  overrides:
    mode: OWNER_MODE
    failureMode: failClosed
    rateLimits:
      - {name: owner-login, key: clientIP, requests: 5, period: 1m}
"#;

fn limits_policy(n: usize) -> String {
    let limits: Vec<String> = (0..n)
        .map(|i| format!("      - {{name: t{i}, key: route, requests: 1000000}}"))
        .collect();
    format!(
        r#"
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {{name: mine, namespace: tenant}}
spec:
  targetRefs:
    - {{group: gateway.networking.k8s.io, kind: HTTPRoute, name: login}}
  defaults:
    mode: monitor
    rateLimits:
{}
"#,
        limits.join("\n")
    )
}

const SHADOW_POLICY: &str = r#"
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: mine, namespace: tenant}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: login}
  defaults:
    mode: monitor
    shadow: true
"#;

async fn reconcile(owner_mode: &str, tenant: &str) -> OfflineResult {
    let text = format!("{}{tenant}", WORLD.replace("OWNER_MODE", owner_mode));
    let mut input = OfflineInput::new(offline::read_documents(&text).unwrap());
    input.builtin = Some(
        fastwaf_controller::build::BuiltinRules::from_rule_set(fastwaf_ir::RuleSet {
            name: "test".into(),
            version: "0".into(),
            rules: Vec::new(),
        })
        .unwrap(),
    );
    offline::run(input).await.unwrap()
}

/// The `POLICY` object bound to route `tenant/login`.
fn route_policy(r: &OfflineResult) -> Option<serde_json::Value> {
    let b = serde_json::to_value(&r.plan.bindings).unwrap();
    let d = b["routes"]
        .as_array()?
        .iter()
        .find(|rb| rb["name"] == "login" && rb["namespace"] == "tenant")?["policy"]
        .as_str()?
        .to_owned();
    let key = r.objects.keys().find(|k| k.to_string() == d)?;
    serde_json::from_slice(&r.objects[key]).ok()
}

fn state(r: &OfflineResult, ns: &str) -> &'static str {
    r.states()
        .into_iter()
        .find(|(k, _)| k.namespace == ns)
        .map(|(_, s)| s)
        .unwrap()
}

fn owner_condition(r: &OfflineResult) -> Option<(String, String, String)> {
    let (_, st) = r.statuses.iter().find(|(k, _)| k.namespace == "infra")?;
    st.ancestors
        .iter()
        .flat_map(|a| a.conditions.iter())
        .find(|c| c.r#type == ROUTE_POLICIES)
        .map(|c| (c.status.clone(), c.reason.clone(), c.message.clone()))
}

#[tokio::test]
async fn route_policy_within_the_merged_limit_merges() {
    let r = reconcile("strict", &limits_policy(15)).await;
    let p = route_policy(&r).expect("route binding");
    assert_eq!(p["rateLimits"].as_array().map(Vec::len), Some(16));
    assert_eq!(state(&r, "tenant"), state(&r, "infra"));
    assert!(owner_condition(&r).is_none());
}

#[tokio::test]
async fn route_policy_that_breaks_the_merge_keeps_the_owner_overrides() {
    let r = reconcile("strict", &limits_policy(16)).await;
    let p = route_policy(&r).expect("the route keeps a binding");
    assert_eq!(p["mode"], "strict");
    let limits = p["rateLimits"].as_array().expect("rate limits");
    assert_eq!(limits.len(), 1);
    assert_eq!(limits[0]["name"], "owner-login");
    assert!(
        r.plan
            .merge_errors
            .keys()
            .any(|k| k.namespace == "tenant" && k.name == "mine")
    );
    assert!(!r.plan.merge_errors.keys().any(|k| k.namespace == "infra"));
    assert_eq!(state(&r, "tenant"), "invalid");
    let (status, reason, message) = owner_condition(&r).expect("RoutePolicies on the owner");
    assert_eq!(status, "False");
    assert_eq!(reason, TENANT_MERGE_FAILED);
    assert!(message.contains("tenant/login"), "{message}");
    assert!(message.contains("tenant/mine"), "{message}");
}

#[tokio::test]
async fn shadow_route_policy_against_enforce_overrides_keeps_the_owner_mode() {
    let r = reconcile("enforce-known", SHADOW_POLICY).await;
    let p = route_policy(&r).expect("the route keeps a binding");
    assert_eq!(p["mode"], "enforce-known");
    assert_ne!(p["shadow"], true);
    assert_eq!(state(&r, "tenant"), "invalid");
    assert!(owner_condition(&r).is_some());
}
