//! Test helpers: in-memory snapshots, shared state with a capturing exporter, a raw HTTP client.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastwaf_core::{
    AuditEvent, BodySession, CompileError, CompiledDetector, DecisionExporter, Decoded, Detector,
    Digest, Feature, FieldRef, Findings, GatewayKind, InspectError, PluginRegistry, PolicyKey,
    RouteKind, TxView,
};
use fastwaf_ir::{
    BindingTableIr, FailureMode, ForwardSource, GlueBindingIr, Level, PolicyIr, PolicyOrigin,
    RouteBindingIr, RuleSet, SettingsIr, TestModeIr, UnmappedAction, UnmappedBindingIr,
};
use fastwaf_snapshot::{EngineSnapshot, EngineStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

use crate::audit::AuditSink;
use crate::config::DataPlaneConfig;
use crate::mapping;
use crate::metrics::Metrics;
use crate::source::SnapshotBuilder;
use crate::state::{Readiness, Shared};

pub(crate) fn base_rules() -> RuleSet {
    fastwaf_rules::load_rule_set_yaml(
        fastwaf_rules::BASE_RULES_YAML.as_bytes(),
        &fastwaf_rules::LoadLimits::default(),
    )
    .expect("base rules")
    .rule_set
}

/// Policies of a test snapshot.
pub(crate) struct TestPolicies {
    pub policy: Digest,
    pub specific: Digest,
    pub baseline: Digest,
}

pub(crate) fn policy_ir(rules: Digest, name: &str, level: Level, failure: FailureMode) -> PolicyIr {
    let mut ir = PolicyIr::with_defaults(rules);
    ir.origins = vec![PolicyOrigin {
        key: PolicyKey::new("demo", name),
        uid: name.into(),
        generation: 1,
        level,
    }];
    ir.failure_mode = failure;
    ir
}

/// A snapshot with: route `demo/orders` (route-wide) and `demo/orders` rule 2, glue entries for
/// kgateway (`demo/kg-gw` gateway level, `demo/kg-route` route-rule level), Istio, Traefik and
/// external-auth, and the baseline.
pub(crate) fn snapshot_with(
    unmapped: UnmappedAction,
    failure: FailureMode,
) -> (EngineSnapshot, TestPolicies) {
    snapshot_tuned(unmapped, failure, |_| {})
}

/// A static `tag` rule that matches every request.
pub(crate) fn tag_everything(ir: &mut PolicyIr) {
    ir.static_rules.push(fastwaf_ir::StaticRuleIr {
        name: "tag-all".into(),
        action: fastwaf_ir::StaticAction::Tag,
        comment: "tag every request".into(),
        tags: vec!["office".into(), "trusted".into()],
        r#match: fastwaf_ir::StaticMatchIr::default(),
    });
}

/// [`snapshot_with`] with `tune` applied to the `demo/orders-api` policy.
pub(crate) fn snapshot_tuned(
    unmapped: UnmappedAction,
    failure: FailureMode,
    tune: impl FnOnce(&mut PolicyIr),
) -> (EngineSnapshot, TestPolicies) {
    snapshot_plugins(unmapped, failure, &PluginRegistry::new(), |_, ir| tune(ir))
}

/// [`snapshot_tuned`] for a registry; `tune` can also add objects.
pub(crate) fn snapshot_plugins(
    unmapped: UnmappedAction,
    failure: FailureMode,
    registry: &PluginRegistry,
    tune: impl FnOnce(&mut SnapshotBuilder, &mut PolicyIr),
) -> (EngineSnapshot, TestPolicies) {
    let mut b = SnapshotBuilder::new();
    let rules = b.add_rule_set(&base_rules()).expect("rules");
    let mut orders = policy_ir(rules, "orders-api", Level::Route, failure);
    tune(&mut b, &mut orders);
    let policy = b.add_policy(&orders).expect("policy");
    let specific = b
        .add_policy(&policy_ir(rules, "orders-admin", Level::RouteRule, failure))
        .expect("policy");
    let gateway_level = b
        .add_policy(&policy_ir(rules, "edge", Level::Gateway, failure))
        .expect("policy");
    let baseline = b
        .add_policy(&PolicyIr::with_defaults(rules))
        .expect("baseline");
    let glue =
        |name: &str, kind: GatewayKind, glue_kind: &str, fs: Option<ForwardSource>, p: Digest| {
            GlueBindingIr {
                forward_source: fs,
                ..GlueBindingIr::new("demo", name, kind, glue_kind, p)
            }
        };
    let table = BindingTableIr {
        routes: vec![
            RouteBindingIr {
                kind: RouteKind::HttpRoute,
                namespace: "demo".into(),
                name: "orders".into(),
                rule: None,
                policy,
            },
            RouteBindingIr {
                kind: RouteKind::HttpRoute,
                namespace: "demo".into(),
                name: "orders".into(),
                rule: Some(2),
                policy: specific,
            },
        ],
        glue: vec![
            glue(
                "kg-gw",
                GatewayKind::Kgateway,
                "TrafficPolicy",
                None,
                gateway_level,
            ),
            glue(
                "kg-route",
                GatewayKind::Kgateway,
                "TrafficPolicy",
                None,
                specific,
            ),
            glue("edge", GatewayKind::Istio, "EnvoyFilter", None, policy),
            glue(
                "mw",
                GatewayKind::Traefik,
                "Middleware",
                Some(ForwardSource::XForwardedHeaders),
                policy,
            ),
            glue(
                "mw",
                GatewayKind::ExternalAuth,
                "ExternalAuth",
                Some(ForwardSource::PathSuffix),
                specific,
            ),
            glue(
                "ea",
                GatewayKind::ExternalAuth,
                "ExternalAuth",
                None,
                policy,
            ),
        ],
        unmapped: UnmappedBindingIr {
            action: unmapped,
            policy: (unmapped == UnmappedAction::Baseline).then_some(baseline),
        },
    };
    b.set_bindings(&table).expect("bindings");
    b.set_settings(&SettingsIr {
        unmapped_action: unmapped,
        baseline_policy: baseline,
        allow_sample_permille: 0,
        test_mode: TestModeIr::default(),
        runtime: None,
    })
    .expect("settings");
    let snap = b.build(1, 1, registry).expect("snapshot");
    (
        snap,
        TestPolicies {
            policy,
            specific,
            baseline,
        },
    )
}

#[derive(Default)]
pub(crate) struct Capture(
    pub Mutex<Vec<AuditEvent>>,
    pub Mutex<Vec<(fastwaf_core::Action, fastwaf_core::Reason, bool)>>,
);

pub(crate) struct CaptureExporter(pub Arc<Capture>);

impl DecisionExporter for CaptureExporter {
    fn id(&self) -> &'static str {
        "capture"
    }
    fn feature(&self) -> Option<Feature> {
        None
    }
    fn export(&self, event: &AuditEvent) {
        if let Ok(mut g) = self.0.0.lock() {
            g.push(event.clone());
        }
    }
    fn observe(&self, key: &fastwaf_core::DecisionKey<'_>) {
        if let Ok(mut g) = self.0.1.lock() {
            g.push((key.action, key.reason, key.audited));
        }
    }
}

impl Capture {
    pub(crate) fn events(&self) -> Vec<AuditEvent> {
        self.0.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub(crate) async fn wait(&self, n: usize) -> Vec<AuditEvent> {
        for _ in 0..250 {
            let e = self.events();
            if e.len() >= n {
                return e;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.events()
    }
}

/// Shared state with an optional snapshot and a capturing exporter.
pub(crate) fn shared(
    cfg: DataPlaneConfig,
    snapshot: Option<EngineSnapshot>,
) -> (Arc<Shared>, Arc<Capture>) {
    let capture = Arc::new(Capture::default());
    let metrics = Arc::new(Metrics::new("community"));
    let store = Arc::new(EngineStore::new());
    if let Some(s) = snapshot {
        store.swap(Arc::new(s));
    }
    let audit = AuditSink::new(
        false,
        vec![Arc::new(CaptureExporter(Arc::clone(&capture)))],
        Arc::clone(&metrics),
    );
    let adapters = cfg
        .adapters
        .order
        .iter()
        .filter_map(|k| mapping::ext_proc_adapter(*k))
        .collect();
    let client_ip = crate::client_ip::ClientIpResolver::from_config(&cfg.client_ip);
    let payload_cfg = cfg.payload_capture.clone();
    let shared = Arc::new(Shared {
        streams: Arc::new(Semaphore::new(cfg.grpc.max_streams)),
        limiter: crate::limiter::EvalLimiter::from_config(&cfg.evaluation),
        cfg,
        store,
        scanner: Arc::new(crate::scan::Scanner::new(
            &Default::default(),
            Arc::clone(&metrics),
        )),
        metrics,
        audit,
        adapters,
        readiness: Readiness::default(),
        client_ip,
        client_ip_stats: Arc::default(),
        geo: Arc::default(),
        challenge: Arc::new(fastwaf_core::ChallengeKeys::of_process([7; 32])),
        payload: crate::payload::PayloadCapturer::new(&payload_cfg)
            .ok()
            .flatten()
            .map(Arc::new),
        live: crate::live::LiveTap::default(),
    });
    shared
        .metrics
        .eval_slots
        .set(i64::try_from(shared.limiter.slots()).unwrap_or(i64::MAX));
    (shared, capture)
}

/// A raw HTTP/1.1 exchange: returns status, lowercase headers and body.
pub(crate) async fn http(
    addr: SocketAddr,
    request_head: &str,
    body: &[u8],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(request_head.as_bytes()).await.expect("write");
    s.write_all(body).await.expect("write body");
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut raw)).await;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    (
        status,
        headers,
        raw.get(split + 4..).unwrap_or(&[]).to_vec(),
    )
}

pub(crate) fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// A response processor that masks `secret` and refuses `forbidden`.
pub(crate) struct Words;

impl fastwaf_core::ResponseProcessor for Words {
    fn id(&self) -> &'static str {
        "words"
    }
    fn feature(&self) -> Option<Feature> {
        None
    }
    fn compile(
        &self,
        _cx: &fastwaf_core::PluginContext<'_>,
    ) -> Result<Box<dyn fastwaf_core::CompiledResponseProcessor>, fastwaf_core::CompileError> {
        Ok(Box::new(Words))
    }
}

impl fastwaf_core::CompiledResponseProcessor for Words {
    fn needs(&self) -> fastwaf_core::ResponseNeeds {
        fastwaf_core::ResponseNeeds {
            body: true,
            edits: true,
        }
    }
    fn begin(&self) -> Box<dyn fastwaf_core::ResponseSession> {
        Box::new(Words)
    }
}

impl fastwaf_core::ResponseSession for Words {
    fn on_headers(
        &mut self,
        _head: &fastwaf_core::ResponseHead<'_>,
        _tx: &fastwaf_core::TxView<'_>,
        _out: &mut fastwaf_core::ResponseOutput,
    ) -> Result<bool, fastwaf_core::InspectError> {
        Ok(true)
    }
    fn on_body(
        &mut self,
        window: &[u8],
        end: bool,
        _tx: &fastwaf_core::TxView<'_>,
        out: &mut fastwaf_core::ResponseOutput,
    ) -> Result<(), fastwaf_core::InspectError> {
        let text = String::from_utf8_lossy(window);
        if text.contains("forbidden") {
            out.deny(fastwaf_core::Reason::ResponseViolation, "words.forbidden");
        }
        for (i, m) in text.match_indices("secret") {
            assert!(out.replace(i..i + m.len(), &b"******"[..]));
        }
        if !end {
            out.hold(8);
        }
        Ok(())
    }
}

impl fastwaf_core::MessageInspector for Words {
    fn id(&self) -> &'static str {
        "words"
    }
    fn feature(&self) -> Option<Feature> {
        None
    }
    fn compile(
        &self,
        _cx: &fastwaf_core::PluginContext<'_>,
    ) -> Result<Box<dyn fastwaf_core::CompiledMessageInspector>, fastwaf_core::CompileError> {
        Ok(Box::new(Words))
    }
}

impl fastwaf_core::CompiledMessageInspector for Words {
    fn max_message_bytes(&self) -> u64 {
        64
    }
    fn begin(
        &self,
        _handshake: &fastwaf_core::TxView<'_>,
    ) -> Box<dyn fastwaf_core::MessageSession> {
        Box::new(Words)
    }
}

impl fastwaf_core::MessageSession for Words {
    fn on_message(
        &mut self,
        message: &fastwaf_core::Message<'_>,
        out: &mut fastwaf_core::Decoded,
    ) -> Result<(), fastwaf_core::InspectError> {
        assert_ne!(message.data, b"panic");
        if message.data == b"forbidden" {
            out.deny(fastwaf_core::Reason::ContentPolicy, "words.forbidden");
        }
        out.field("/message", message.data.to_vec());
        Ok(())
    }
}

/// A registry with [`Words`], and a snapshot whose `orders` policy uses it.
pub(crate) fn words_snapshot(
    mode: fastwaf_ir::ResponseBodyMode,
) -> (PluginRegistry, EngineSnapshot) {
    let mut registry = PluginRegistry::new();
    registry.response_processors.push(Arc::new(Words));
    registry.message_inspectors.push(Arc::new(Words));
    let (snapshot, _) = snapshot_plugins(
        UnmappedAction::FailClosed,
        FailureMode::FailClosed,
        &registry,
        |b, ir| {
            let digest = b
                .add_extension(&fastwaf_ir::ExtensionIr {
                    plugin: "words".into(),
                    version: 1,
                    config: serde_json::json!({}),
                })
                .expect("extension");
            ir.extensions.push(fastwaf_ir::ExtensionRef {
                plugin: "words".into(),
                digest,
            });
            ir.response = Some(fastwaf_ir::ResponseIr::new(mode));
            // The tests are not built with optimization.
            ir.timeouts.request_cpu_budget_ms = 20_000;
        },
    );
    (registry, snapshot)
}

/// A gRPC decoder for which every part is one message.
pub(crate) struct Messages;

impl Detector for Messages {
    fn id(&self) -> &'static str {
        fastwaf_ir::plugins::ids::GRPC
    }
    fn feature(&self) -> Option<Feature> {
        None
    }
    fn compile(&self, _: &serde_json::Value) -> Result<Box<dyn CompiledDetector>, CompileError> {
        Ok(Box::new(Messages))
    }
}

impl CompiledDetector for Messages {
    fn media_types(&self) -> &[fastwaf_ir::MediaRange] {
        &[]
    }
    fn inspect_field(&self, _: &FieldRef<'_>, _: &mut Findings) {}
    fn inspect_body(&self, _: &[u8], _: &TxView<'_>, _: &mut Findings) -> Result<(), InspectError> {
        Ok(())
    }
    fn decodes_bodies(&self) -> bool {
        true
    }
    fn begin_body(
        &self,
        _: &TxView<'_>,
        _: Option<&fastwaf_ir::MediaRange>,
    ) -> Option<Box<dyn BodySession>> {
        Some(Box::new(Messages))
    }
}

impl BodySession for Messages {
    fn feed(&mut self, data: &[u8], _: bool, out: &mut Decoded) -> Result<(), InspectError> {
        out.field("/message", data.to_vec());
        Ok(())
    }
    fn unbounded_stream(&self) -> bool {
        true
    }
}

/// A registry with [`Messages`] and a snapshot whose `demo/orders-api` policy uses it when
/// `decode` is set.
pub(crate) fn grpc_snapshot(decode: bool) -> (PluginRegistry, EngineSnapshot, TestPolicies) {
    let mut registry = PluginRegistry::new();
    registry.detectors.push(Arc::new(Messages));
    let (snapshot, policies) = snapshot_plugins(
        UnmappedAction::FailClosed,
        FailureMode::FailClosed,
        &registry,
        |b, ir| {
            assert_eq!(ir.body.mode, fastwaf_ir::BodyMode::BufferedPartial);
            ir.body.max_body_bytes = 1024;
            if decode {
                let plugin = fastwaf_ir::plugins::ids::GRPC;
                let digest = b
                    .add_extension(&fastwaf_ir::ExtensionIr {
                        plugin: plugin.into(),
                        version: 1,
                        config: serde_json::json!({}),
                    })
                    .expect("extension");
                ir.extensions.push(fastwaf_ir::ExtensionRef {
                    plugin: plugin.into(),
                    digest,
                });
            }
        },
    );
    (registry, snapshot, policies)
}
