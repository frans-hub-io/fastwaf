//! Policies with the inspection fields, compiled by the controller with the plugins of this binary
//! and without a license. The examples are the ones of the public guides (`docs/guides`).

use std::path::Path;

use fastwaf_controller::build::BuiltinRules;
use fastwaf_controller::offline::{self, OfflineInput, OfflineResult};

async fn run(text: &str) -> OfflineResult {
    let mut input = OfflineInput::new(offline::read_documents(text).unwrap());
    input.builtin = Some(BuiltinRules::from_rule_set(no_rules()).unwrap());
    input.plugins = fastwaf::community_registry();
    offline::run(input).await.unwrap()
}

fn no_rules() -> fastwaf_ir::RuleSet {
    fastwaf_ir::RuleSet {
        name: "test".into(),
        version: "0".into(),
        rules: Vec::new(),
    }
}

fn accepted(r: &OfflineResult) -> (String, String) {
    r.statuses
        .iter()
        .flat_map(|(_, s)| &s.ancestors)
        .flat_map(|a| &a.conditions)
        .find(|c| c.r#type == "Accepted")
        .map(|c| (c.status.clone(), c.message.clone()))
        .unwrap()
}

fn policy(defaults: &str) -> String {
    format!(
        "apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {{name: orders, namespace: shop}}
spec:
  targetRefs:
    - {{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}}
  defaults: {defaults}
"
    )
}

#[tokio::test]
async fn the_guides_compile_with_the_real_plugins() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/guides");
    let mut seen = 0;
    for f in std::fs::read_dir(dir).unwrap() {
        let path = f.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        let Some(example) = text
            .split("```yaml\n")
            .skip(1)
            .filter_map(|b| b.split("```").next())
            .find(|b| b.starts_with("apiVersion:"))
        else {
            continue;
        };
        // Shared counters are the one limit that needs a license.
        if path.ends_with("shared-rate-limits.md") {
            continue;
        }
        let r = run(example).await;
        assert_eq!(accepted(&r).0, "True", "{path:?}: {}", accepted(&r).1);
        assert!(r.failures().is_empty(), "{path:?}: {:?}", r.failures());
        seen += 1;
    }
    assert!(seen >= 8, "{seen} guides");
}

#[tokio::test]
async fn an_error_of_a_plugin_names_the_field() {
    for (defaults, field) in [
        (
            r#"{responseInspection: {bodyMode: Buffered, dlp: {rules: [{name: a, action: Log, pattern: {regex: "(", maxLength: 5}}]}}}"#,
            "/responseInspection/dlp",
        ),
        (
            r#"{callerIdentity: {jwt: {issuers: [{issuer: a, audiences: [b], jwks: {inline: '{"keys": [{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}]}'}}]}}}"#,
            "/callerIdentity",
        ),
        (
            "{rateLimits: [{name: a, key: JWTClaim, requests: 5}]}",
            "/rateLimits/0/key",
        ),
    ] {
        let (status, message) = accepted(&run(&policy(defaults)).await);
        assert_eq!(status, "False", "{defaults}");
        assert!(message.contains(field), "{message}");
    }
}
