//! The inspection fields from a policy to the plugin objects of the snapshot, with
//! stand-in plugins that only read their configuration objects. The example of every guide in
//! `docs/guides` compiles here.

use std::path::Path;
use std::sync::Arc;

use fastwaf_controller::build::BuiltinRules;
use fastwaf_controller::config::RouteAttachment;
use fastwaf_controller::offline::{self, OfflineInput, OfflineResult};
use fastwaf_core::diag::codes;
use fastwaf_core::{
    CompileError, CompiledDetector, Detector, Diagnostic, Feature, FieldRef, Findings, GatewayKind,
    InspectError, MediaRange, PluginRegistry, TxView,
};
use fastwaf_ir::plugins::{self, ids};
use serde_json::{Value, json};

type Read = fn(&Value) -> Result<(), String>;

/// A plugin that reads its object and inspects nothing.
struct Stub(&'static str, Read);

struct Nothing;

impl CompiledDetector for Nothing {
    fn media_types(&self) -> &[MediaRange] {
        &[]
    }

    fn inspect_field(&self, _: &FieldRef<'_>, _: &mut Findings) {}

    fn inspect_body(&self, _: &[u8], _: &TxView<'_>, _: &mut Findings) -> Result<(), InspectError> {
        Ok(())
    }
}

impl Detector for Stub {
    fn id(&self) -> &'static str {
        self.0
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, config: &Value) -> Result<Box<dyn CompiledDetector>, CompileError> {
        (self.1)(config).map_err(|m| {
            CompileError::from_diagnostic(Diagnostic::error(codes::POLICY_INVALID, m))
        })?;
        Ok(Box::new(Nothing))
    }
}

fn read<T: serde::de::DeserializeOwned>(v: &Value) -> Result<(), String> {
    serde_json::from_value::<T>(v.clone())
        .map(drop)
        .map_err(|e| e.to_string())
}

fn stubs() -> PluginRegistry {
    let mut r = PluginRegistry::new();
    for (id, f) in [
        (
            ids::RESPONSE_VALIDATION,
            read::<plugins::ResponseValidationIr> as Read,
        ),
        (ids::RESPONSE_DLP, read::<plugins::DlpIr>),
        (
            ids::RATE_LIMIT_IDENTITY,
            read::<plugins::RateLimitIdentityIr>,
        ),
        (ids::GRAPHQL, read::<plugins::GraphQlIr>),
        (ids::GRPC, read::<plugins::GrpcIr>),
        (ids::WEBSOCKET, read::<plugins::WebSocketIr>),
        (ids::AI_TRAFFIC, read::<plugins::AiTrafficIr>),
        (ids::IP_REPUTATION, read::<plugins::IpReputationIr>),
        (ids::IP_REPUTATION_SET, read::<plugins::IpSetIr>),
        (ids::GEO, read::<plugins::GeoIr>),
        (ids::TLS_FINGERPRINT, read::<plugins::TlsFingerprintIr>),
        (ids::LOGIN_PROTECTION, read::<plugins::LoginProtectionIr>),
        (ids::CALLER, read::<plugins::TokenIr>),
        (ids::ACCESS_CONTROL, read::<plugins::AccessControlIr>),
        (ids::WEBHOOKS, read::<plugins::WebhooksIr>),
        (ids::PAGE_SCRIPTS, read::<plugins::PageScriptsIr>),
        (ids::CSRF, read::<plugins::CsrfIr>),
        (ids::SECURITY_HEADERS, read::<plugins::SecurityHeadersIr>),
        (ids::FILE_SCAN, read::<plugins::FileScanIr>),
        (ids::API_DISCOVERY, read::<plugins::ApiDiscoveryIr>),
        (ids::BOT_PROTECTION, read::<plugins::BotProtectionIr>),
        (ids::ADAPTIVE, read::<plugins::AdaptiveIr>),
    ] {
        r.detectors.push(Arc::new(Stub(id, f)));
    }
    r
}

fn input(text: &str) -> OfflineInput {
    let mut input = OfflineInput::new(offline::read_documents(text).unwrap());
    input.builtin = Some(
        BuiltinRules::from_rule_set(fastwaf_ir::RuleSet {
            name: "test".into(),
            version: "0".into(),
            rules: Vec::new(),
        })
        .unwrap(),
    );
    input.plugins = stubs();
    input.granted = Feature::ALL.iter().copied().collect();
    input
}

/// The policy of the only route binding.
fn route_policy(r: &OfflineResult) -> Value {
    let b = serde_json::to_value(&r.plan.bindings).unwrap();
    let d = b["routes"][0]["policy"].as_str().unwrap().to_owned();
    let key = r.objects.keys().find(|k| k.to_string() == d).unwrap();
    serde_json::from_slice(&r.objects[key]).unwrap()
}

fn plugin_ids(policy: &Value) -> Vec<&str> {
    policy["extensions"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| e["plugin"].as_str().unwrap())
        .collect()
}

fn condition(r: &OfflineResult, kind: &str) -> (String, String, String) {
    r.statuses
        .iter()
        .flat_map(|(_, s)| &s.ancestors)
        .flat_map(|a| &a.conditions)
        .find(|c| c.r#type.ends_with(kind))
        .map(|c| (c.status.clone(), c.reason.clone(), c.message.clone()))
        .unwrap_or_else(|| panic!("no condition {kind}"))
}

fn warnings(r: &OfflineResult) -> String {
    r.statuses
        .iter()
        .map(|(_, s)| serde_json::to_value(s).unwrap()["warnings"].to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

fn policy(defaults: &str) -> String {
    let body: String = defaults.lines().map(|l| format!("    {l}\n")).collect();
    format!(
        r#"
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {{name: orders, namespace: shop}}
spec:
  targetRefs:
    - {{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}}
  defaults:
{body}"#
    )
}

#[tokio::test]
async fn the_examples_of_the_guides_compile() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/guides");
    let expected = [
        ("ai-traffic", vec![ids::AI_TRAFFIC]),
        ("api-discovery", vec![ids::API_DISCOVERY]),
        ("bot-protection", vec![ids::BOT_PROTECTION]),
        ("ddos-protection", vec![ids::ADAPTIVE]),
        ("access-control", vec![ids::CALLER, ids::ACCESS_CONTROL]),
        ("browser-security", vec![ids::CSRF, ids::SECURITY_HEADERS]),
        ("file-scan", vec![ids::FILE_SCAN]),
        ("geo", vec![ids::GEO]),
        ("graphql", vec![ids::GRAPHQL]),
        ("login-protection", vec![ids::LOGIN_PROTECTION]),
        ("tls-fingerprint", vec![ids::TLS_FINGERPRINT]),
        ("grpc", vec![ids::GRPC]),
        (
            "ip-reputation",
            vec![ids::IP_REPUTATION, ids::IP_REPUTATION_SET],
        ),
        (
            "rate-limit-identity",
            vec![ids::RATE_LIMIT_IDENTITY, ids::CALLER],
        ),
        (
            "response-inspection",
            vec![ids::RESPONSE_VALIDATION, ids::RESPONSE_DLP],
        ),
        ("shared-rate-limits", vec![]),
        ("webhooks", vec![ids::WEBHOOKS]),
        ("page-scripts", vec![ids::PAGE_SCRIPTS]),
        ("websocket", vec![ids::WEBSOCKET]),
    ];
    for (name, want) in expected {
        let text = std::fs::read_to_string(dir.join(format!("{name}.md"))).unwrap();
        let example = text
            .split("```yaml\n")
            .skip(1)
            .filter_map(|b| b.split("```").next())
            .find(|b| b.starts_with("apiVersion:"))
            .unwrap();
        let r = offline::run(input(example)).await.unwrap();
        assert!(r.failures().is_empty(), "{name}: {:?}", r.failures());
        assert_eq!(plugin_ids(&route_policy(&r)), want, "{name}");
        if name != "shared-rate-limits" {
            assert_eq!(warnings(&r), "null", "{name}");
        }
    }
}

const EVERYTHING: &str = r#"openapi: {sources: [{name: a, inline: '{"openapi": "3.1.0", "info": {"title": "a", "version": "1"}, "paths": {}}'}]}
signatures: {enabled: false}
responseInspection: {bodyMode: buffered, maxBodyBytes: 3Mi, dlp: {leaks: {}}}
protocols: {websocket: {}, graphql: {}}
tlsFingerprint: {rules: [{name: a, ja4: [none], action: log}]}
ddosProtection: {mode: enforce}
"#;

#[tokio::test]
async fn a_gateway_that_misses_a_phase_is_reported_with_the_field() {
    let run = |kind| {
        let mut i = input(&policy(EVERYTHING));
        i.gateway_kind = kind;
        i.config.traefik.route_attachment = RouteAttachment::Patch;
        offline::run(i)
    };
    let issues = |r: &OfflineResult| -> Vec<String> {
        r.plan
            .issues
            .values()
            .flat_map(|m| m.values())
            .flatten()
            .filter(|i| i.reason == "FieldUnsupported")
            .map(|i| i.message.split(' ').next().unwrap().to_owned())
            .collect()
    };
    let r = run(GatewayKind::Traefik).await.unwrap();
    assert_eq!(
        issues(&r),
        [
            "ddosProtection",
            "protocols.websocket",
            "responseInspection.dlp",
            "tlsFingerprint"
        ]
    );
    let (status, reason, message) = condition(&r, "Programmed");
    assert_eq!(
        (status.as_str(), reason.as_str()),
        ("False", "FieldUnsupported")
    );
    assert!(message.contains("traefik"), "{message}");
    for field in [
        "ddosProtection",
        "protocols.websocket",
        "responseInspection.dlp",
    ] {
        assert!(message.contains(field), "{field}: {message}");
    }
    assert_eq!(condition(&r, "Accepted").0, "True");

    let r = run(GatewayKind::EnvoyGateway).await.unwrap();
    assert_eq!(issues(&r), ["protocols.websocket", "tlsFingerprint"]);
    let objects = serde_json::to_string(&r.plan.glue_objects).unwrap();
    assert!(objects.contains("\"response\""), "{objects}");
    assert!(objects.contains("\"bufferLimit\":\"4Mi\""), "{objects}");
}

#[tokio::test]
async fn inspection_needs_no_license() {
    let limits = r#"rateLimits: [{name: a, key: apiKey, requests: 5, distributed: true, identity: {apiKey: {header: X-Api-Key}}}]"#;
    let mut i = input(&policy(&format!("{EVERYTHING}{limits}\n")));
    i.granted.clear();
    let r = offline::run(i).await.unwrap();
    let (status, reason, message) = condition(&r, "Accepted");
    assert_eq!(
        (status.as_str(), reason.as_str()),
        ("False", "LicenseRequired")
    );
    assert!(message.contains("rateLimits[0].distributed"), "{message}");
    for field in ["responseInspection", "protocols", "ddosProtection", ".key"] {
        assert!(!message.contains(field), "{field}: {message}");
    }
    let p = route_policy(&r);
    let ids = plugin_ids(&p);
    for id in [
        ids::RESPONSE_DLP,
        ids::RATE_LIMIT_IDENTITY,
        ids::GRAPHQL,
        ids::WEBSOCKET,
        ids::ADAPTIVE,
    ] {
        assert!(ids.contains(&id), "{id}: {ids:?}");
    }

    let mut i = input(&policy(EVERYTHING));
    i.granted.clear();
    let r = offline::run(i).await.unwrap();
    assert_eq!(condition(&r, "Accepted").0, "True");
}

#[tokio::test]
async fn a_missing_or_failing_plugin_is_named_with_the_field() {
    let mut i = input(&policy("protocols: {graphql: {}}"));
    i.plugins = PluginRegistry::new();
    let r = offline::run(i).await.unwrap();
    let (status, reason, message) = condition(&r, "Accepted");
    assert_eq!((status.as_str(), reason.as_str()), ("False", "Invalid"));
    assert!(message.contains("protocols.graphql"), "{message}");
    assert!(message.contains("plugin graphql"), "{message}");

    let mut i = input(&policy("protocols: {graphql: {}}"));
    i.plugins = PluginRegistry::new();
    i.plugins
        .detectors
        .push(Arc::new(Stub(ids::GRAPHQL, |_| Err("no good".into()))));
    let r = offline::run(i).await.unwrap();
    let (_, _, message) = condition(&r, "Accepted");
    assert!(message.contains("no good"), "{message}");
}

#[tokio::test]
async fn references_must_have_the_right_type() {
    for (defaults, object, want) in [
        (
            "protocols: {grpc: {descriptorSetRef: {name: x}}}",
            "kind: FastWafApiSpec\nmetadata: {name: x, namespace: shop}\nspec: {type: graphqlSchema, document: 'type Query { a: Int }'}",
            "has type graphqlSchema, not protobufDescriptorSet",
        ),
        (
            "openapi: {sources: [{name: a, apiSpecRef: {name: x}}]}",
            "kind: FastWafApiSpec\nmetadata: {name: x, namespace: shop}\nspec: {type: graphqlSchema, document: 'type Query { a: Int }'}",
            "has type graphqlSchema, not openapi",
        ),
        (
            "ipReputation: {ruleSetRefs: [{name: x}], categories: {a: {action: log}}}",
            "kind: FastWafRuleSet\nmetadata: {name: x, namespace: shop}\nspec: {type: signatures, rules: [{id: a, targets: [path], match: {contains: a}}]}",
            "has type signatures, not ipReputation or virtualPatches",
        ),
        (
            "protocols: {graphql: {schemaRef: {name: x, namespace: other}}}",
            "kind: FastWafApiSpec\nmetadata: {name: x, namespace: other}\nspec: {type: graphqlSchema, document: 'type Query { a: Int }'}",
            "no ReferenceGrant",
        ),
    ] {
        let text = format!(
            "{}---\napiVersion: fastwaf.franshub.io/v1alpha1\n{object}\n",
            policy(defaults)
        );
        let r = offline::run(input(&text)).await.unwrap();
        let (status, _, message) = condition(&r, "ResolvedRefs");
        assert_eq!(status, "False", "{defaults}");
        assert!(message.contains(want), "{message}");
    }
}

#[tokio::test]
async fn shared_counting_follows_the_installation_setting() {
    struct Store;
    impl fastwaf_core::LimiterBackend for Store {
        fn id(&self) -> &'static str {
            ids::VALKEY
        }
        fn feature(&self) -> Option<Feature> {
            None
        }
        fn compile(
            &self,
            _: &fastwaf_core::RateLimitIr,
        ) -> Result<Box<dyn fastwaf_core::CompiledLimiter>, CompileError> {
            unreachable!("the controller does not compile with the store")
        }
    }
    let text = policy("rateLimits: [{name: a, key: route, requests: 5, distributed: true}]");
    let r = offline::run(input(&text)).await.unwrap();
    assert!(route_policy(&r).get("rateLimitOptions").is_none());
    assert!(warnings(&r).contains("each pod counts on its own"));

    let mut i = input(&text);
    i.config
        .data_plane
        .distributed_rate_limits
        .shared_data_plane = true;
    i.plugins.limiter_backends.push(Arc::new(Store));
    let r = offline::run(i).await.unwrap();
    assert_eq!(
        route_policy(&r)["rateLimitOptions"],
        json!({"a": {"backend": "valkey"}})
    );
    assert_eq!(warnings(&r), "null");
}

#[tokio::test]
async fn a_block_that_lacks_a_setting_warns() {
    let r = offline::run(input(&policy(
        "responseInspection: {bodyMode: streamed, validation: {}}\nprotocols: {grpc: {maxDepth: 5}}",
    )))
    .await
    .unwrap();
    assert!(r.failures().is_empty());
    let w = warnings(&r);
    assert!(
        w.contains("responseInspection.validation has no effect"),
        "{w}"
    );
    assert!(w.contains("protocols.grpc has no effect"), "{w}");
}
