//! `virtualPatchOverrides.enforcedPacks` of a Gateway policy and packs that a route policy
//! references.

use std::collections::BTreeMap;

use fastwaf_controller::build::BuiltinRules;
use fastwaf_controller::offline::{self, OfflineInput, OfflineResult};
use fastwaf_ir::{PolicyIr, RuleSet};

const ROUTES: &str = r#"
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
metadata: {name: cms, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: cms}
  defaults:
    virtualPatchRefs:
      - {name: strapi}
"#;

fn pack(namespace: &str, rule: &str) -> String {
    format!(
        r#"
---
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafRuleSet
metadata: {{name: strapi, namespace: {namespace}}}
spec:
  type: VirtualPatches
  version: "1"
  product: Strapi
  rules:
    - id: {rule}
      advisories: [CVE-2026-00001]
      reviewBy: "2099-01-01"
      targets: [query.names]
      match: {{eq: "x"}}
"#
    )
}

fn gateway_policy(settings: &str) -> String {
    format!(
        r#"
---
apiVersion: fastwaf.franshub.io/v1beta1
kind: FastWafPolicy
metadata: {{name: public, namespace: infra}}
spec:
  targetRefs:
    - {{group: gateway.networking.k8s.io, kind: Gateway, name: public}}
{settings}
"#
    )
}

fn no_signatures() -> BuiltinRules {
    let rules = RuleSet {
        name: "test".into(),
        version: "0".into(),
        rules: Vec::new(),
    };
    BuiltinRules::from_rule_set(rules).unwrap()
}

async fn reconcile(more: &[String]) -> OfflineResult {
    let text = format!("{ROUTES}{}{}", pack("shop", "strapi-shop"), more.concat());
    let mut input = OfflineInput::new(offline::read_documents(&text).unwrap());
    input.builtin = Some(no_signatures());
    input.installed_packs = fastwaf_controller::ruleset::builtin_packs(&BTreeMap::new())
        .into_iter()
        .filter(|p| p.metadata.name.as_deref() == Some("strapi"))
        .collect();
    offline::run(input).await.unwrap()
}

/// Ids of the pack rules on the route.
fn rules_on_route(r: &OfflineResult) -> Vec<String> {
    let b = serde_json::to_value(&r.plan.bindings).unwrap();
    let routes = b["routes"].as_array().unwrap();
    let route = routes.iter().find(|x| x["name"] == "cms").unwrap();
    let digest = route["policy"].as_str().unwrap();
    let key = r.objects.keys().find(|k| k.to_string() == digest).unwrap();
    let ir: PolicyIr = serde_json::from_slice(&r.objects[key]).unwrap();
    ir.virtual_patches.into_iter().map(|p| p.id).collect()
}

fn warnings(r: &OfflineResult) -> String {
    let all = r.statuses.iter();
    all.map(|(_, s)| serde_json::to_string(s).unwrap())
        .collect()
}

#[tokio::test]
async fn a_reference_replaces_an_installed_pack_that_is_not_enforced() {
    let r = reconcile(&[]).await;
    assert_eq!(rules_on_route(&r), ["strapi-shop"]);
}

#[tokio::test]
async fn an_enforced_installed_pack_is_not_replaced_by_a_route_policy() {
    let policy =
        gateway_policy("  overrides:\n    virtualPatchOverrides:\n      enforcedPacks: [strapi]\n");
    let r = reconcile(&[policy]).await;
    let rules = rules_on_route(&r);
    assert!(rules.contains(&"strapi-0001".to_owned()), "{rules:?}");
    assert!(!rules.contains(&"strapi-shop".to_owned()), "{rules:?}");
    let said = warnings(&r);
    assert!(
        said.contains("enforcedPacks keeps the installed pack on"),
        "{said}"
    );
}

#[tokio::test]
async fn an_enforced_reference_of_the_gateway_policy_is_not_replaced_by_a_route_policy() {
    for place in ["defaults", "overrides"] {
        let enforced = "    virtualPatchOverrides:\n      enforcedPacks: [strapi]\n";
        let reference = "    virtualPatchRefs:\n      - {name: strapi}\n";
        let settings = match place {
            "defaults" => format!("  defaults:\n{reference}  overrides:\n{enforced}"),
            _ => format!("  overrides:\n{reference}{enforced}"),
        };
        let r = reconcile(&[pack("infra", "strapi-infra"), gateway_policy(&settings)]).await;
        assert_eq!(rules_on_route(&r), ["strapi-infra"], "{place}");
    }
}

#[tokio::test]
async fn a_route_policy_may_bring_an_enforced_pack_that_is_not_installed() {
    let policy =
        gateway_policy("  overrides:\n    virtualPatchOverrides:\n      enforcedPacks: [strapi]\n");
    let text = format!("{ROUTES}{}{policy}", pack("shop", "strapi-shop"));
    let mut input = OfflineInput::new(offline::read_documents(&text).unwrap());
    input.installed_packs = Vec::new();
    input.builtin = Some(no_signatures());
    let r = offline::run(input).await.unwrap();
    assert_eq!(rules_on_route(&r), ["strapi-shop"]);
}
