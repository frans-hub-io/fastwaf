//! What a route policy adds to lists that a Gateway policy sets in `overrides`.

use fastwaf_controller::build::BuiltinRules;
use fastwaf_controller::offline::{self, OfflineInput};
use fastwaf_ir::{PolicyIr, RuleSet};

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
metadata: {name: cms, namespace: shop}
spec:
  parentRefs: [{name: public, namespace: infra}]
  rules:
    - backendRefs: [{name: cms, port: 8080}]
---
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafPolicy
metadata: {name: public, namespace: infra}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: Gateway, name: public}
  overrides:
    mode: EnforceKnown
    staticRules:
      - {name: closed, action: Block, comment: closed, match: {paths: [{type: PathPrefix, value: /admin}]}}
      - {name: health, action: Allow, comment: probes, match: {paths: [{type: Exact, value: /healthz}]}}
---
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafPolicy
metadata: {name: cms, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: cms}
  defaults:
    staticRules:
      - {name: health, action: Allow, comment: wider, match: {paths: [{type: PathPrefix, value: /}]}}
      - {name: import, action: Allow, comment: import, match: {paths: [{type: PathPrefix, value: /import}]}}
"#;

/// `docs/concepts/merging.md` describes this.
#[tokio::test]
async fn overrides_replace_static_rules_by_name_and_keep_the_others() {
    let mut input = OfflineInput::new(offline::read_documents(WORLD).unwrap());
    let rules = RuleSet {
        name: "test".into(),
        version: "0".into(),
        rules: Vec::new(),
    };
    input.builtin = Some(BuiltinRules::from_rule_set(rules).unwrap());
    let r = offline::run(input).await.unwrap();
    let b = serde_json::to_value(&r.plan.bindings).unwrap();
    let routes = b["routes"].as_array().unwrap();
    let route = routes.iter().find(|x| x["name"] == "cms").unwrap();
    let digest = route["policy"].as_str().unwrap();
    let key = r.objects.keys().find(|k| k.to_string() == digest).unwrap();
    let ir: PolicyIr = serde_json::from_slice(&r.objects[key]).unwrap();
    let mut rules: Vec<(String, String)> = ir
        .static_rules
        .iter()
        .map(|s| (s.name.clone(), s.comment.clone()))
        .collect();
    rules.sort();
    let expected = [
        ("closed", "closed"),
        ("health", "probes"),
        ("import", "import"),
    ];
    assert_eq!(rules, expected.map(|(n, c)| (n.to_owned(), c.to_owned())));
}
