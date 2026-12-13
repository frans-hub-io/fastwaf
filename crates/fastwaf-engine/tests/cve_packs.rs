//! CVE rule packs cannot be muted by signature tuning (contract §4.1 step 2).
//!
//! Every shipped pack (`rules/cve/<pack>.yaml`) is loaded with the pack loader and lowered into
//! virtual patches exactly as the controller does ([`fastwaf_rules::VirtualPatchPack::virtual_patches`]).
//! Each single-request attack sample in `rules/cve/samples/<pack>.yaml` must block with reason
//! `virtual_patch` under every signature-tuning knob an operator has (exclusions by id, tag,
//! family, path, field and operation; every family off; signatures off; signature
//! `disabledRules`; type-aware skipping of a declared typed parameter; very low and very high
//! thresholds and paranoia levels; `x-fastwaf-skip-signatures`; a static `allow`), and each
//! legitimate sample must pass. Only leaving the rule out (`virtualPatchOverrides`) skips it.
//!
//! A pack rule with a `scope` runs only on requests whose method and path match it: in scope it
//! blocks under every knob as above, out of scope it does not fire (head and body targets).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use fastwaf_core::{
    Action, AdapterKind, BodyChunk, GatewayKind, HeaderList, Mode, Phases, PluginRegistry, Reason,
    RequestHead, RequestId, Step, TxMeta, Verdict,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::{
    ApiModel, ApiSpec, ExclusionIr, Family, FastwafExt, Format, Method, Operation, Param, ParamIn,
    PatchStage, PathMatchIr, PathMatchType, PolicyIr, Schema, SchemaId, SchemaNode, ServerBinding,
    SpecVersion, StaticAction, StaticMatchIr, StaticRuleIr, StringC, Style, TypeSet,
    VirtualPatchIr,
};
use fastwaf_rules::{
    BASE_RULES_YAML, LoadLimits, load_rule_set_yaml, load_virtual_patch_pack_yaml,
};
use serde_json::Value;

const CLIENT: &str = "198.51.100.7";

fn cve_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules/cve")
}

struct Samples {
    pack: fastwaf_rules::VirtualPatchPack,
    attack: Vec<(String, String)>,
    legitimate: Vec<String>,
}

fn packs() -> Vec<Samples> {
    let mut out = Vec::new();
    let mut names: Vec<PathBuf> = std::fs::read_dir(cve_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("yaml"))
        .collect();
    names.sort();
    for path in names {
        let loaded =
            load_virtual_patch_pack_yaml(&std::fs::read(&path).unwrap(), &LoadLimits::default())
                .unwrap();
        assert!(loaded.is_clean(), "{:?}", loaded.diagnostics);
        let samples_path = cve_dir().join("samples").join(path.file_name().unwrap());
        let text = std::fs::read_to_string(&samples_path)
            .unwrap_or_else(|_| panic!("{} has samples", path.display()));
        let v: Value = serde_saphyr::from_str(&text).unwrap();
        assert_eq!(v["pack"].as_str(), Some(loaded.pack.name.as_str()));
        let attack: Vec<(String, String)> = v["attack"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                (
                    a["rule"].as_str().unwrap().to_owned(),
                    a["request"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        let legitimate: Vec<String> = v["legitimate"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap().to_owned())
            .collect();
        for r in &loaded.pack.rules {
            assert!(
                attack.iter().any(|(id, _)| *id == r.rule.id),
                "rule {} has an attack sample",
                r.rule.id
            );
        }
        assert!(!legitimate.is_empty());
        out.push(Samples {
            pack: loaded.pack,
            attack,
            legitimate,
        });
    }
    assert!(!out.is_empty());
    out
}

fn node(s: Schema) -> SchemaNode {
    SchemaNode::Schema(Box::new(s))
}

/// An API model whose operation declares the attack parameter names as typed (uuid) query
/// parameters, so type-aware scanning would skip their values.
fn api(typed: &[String], skip_signatures: bool) -> ApiModel {
    let schemas = vec![node(Schema {
        types: TypeSet::STRING,
        string: Some(StringC {
            format: Some(Format::Uuid),
            ..StringC::default()
        }),
        ..Schema::default()
    })];
    let params = typed
        .iter()
        .map(|name| Param {
            name: name.clone(),
            location: ParamIn::Query,
            required: false,
            style: Style::Form,
            explode: true,
            schema: SchemaId(0),
            allow_empty: false,
            allow_reserved: false,
        })
        .collect();
    ApiModel {
        specs: vec![ApiSpec {
            name: "cms".into(),
            source_digest: fastwaf_core::Digest::sha256(b"cms"),
            version: SpecVersion::Oas31,
            servers: vec![ServerBinding {
                hosts: vec![],
                base_path: String::new(),
                match_hosts: false,
            }],
            operations: vec![Operation {
                id: "listArticles".into(),
                method: Method::Get,
                template: "/api/articles".into(),
                params,
                body: None,
                security: Vec::new(),
                ext: FastwafExt {
                    skip_signatures,
                    ..FastwafExt::default()
                },
            }],
            schemas,
            patterns: vec![],
            security_schemes: vec![],
        }],
    }
}

fn compile(
    patches: Vec<VirtualPatchIr>,
    api_model: Option<ApiModel>,
    f: impl FnOnce(&mut PolicyIr),
) -> Arc<CompiledPolicy> {
    let mut store = ObjectStore::new();
    let rules = store
        .add_rule_set(
            load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
                .unwrap()
                .rule_set,
        )
        .unwrap();
    let mut ir = PolicyIr::with_defaults(rules);
    if let Some(m) = api_model {
        ir.api = Some(store.add_api_model(m).unwrap());
    }
    ir.virtual_patches = patches;
    f(&mut ir);
    Arc::new(
        compile_policy(
            &ir,
            &store,
            &PluginRegistry::new(),
            &CompileLimits::default(),
        )
        .unwrap_or_else(|d| panic!("policy compiles: {d:?}")),
    )
}

fn drive(policy: &Arc<CompiledPolicy>, request: &str) -> (Verdict, Transaction) {
    drive_with(policy, request, &[], None)
}

/// Drives one request with extra headers and an optional body.
fn drive_with(
    policy: &Arc<CompiledPolicy>,
    request: &str,
    extra: &[(&str, &str)],
    body: Option<&str>,
) -> (Verdict, Transaction) {
    let (method, target) = request.split_once(' ').unwrap();
    let mut headers = HeaderList::new();
    for (n, v) in extra {
        headers.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    if let Some(b) = body {
        headers.push(b"content-type".to_vec(), b"application/json".to_vec());
        headers.push(b"content-length".to_vec(), b.len().to_string().into_bytes());
    }
    let head = RequestHead {
        method: method.as_bytes(),
        path_and_query: target.as_bytes(),
        authority: b"cms.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: Some(CLIENT.parse().unwrap()),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: body.is_none(),
    };
    let meta = TxMeta {
        request_id: RequestId::parse(b"req-cve-1").unwrap(),
        adapter: AdapterKind::ExtProc,
        gateway: GatewayKind::EnvoyGateway,
        started: Instant::now(),
    };
    let mut tx = Transaction::new(policy.clone(), meta);
    let mut step = tx.on_request_headers(&head);
    if let (Some(b), Step::NeedBody) = (body, &step) {
        step = tx.on_request_body(BodyChunk {
            data: b.as_bytes(),
            end_of_stream: true,
            last_delivery: true,
        });
    }
    match step {
        Step::Done(v) => (v, tx),
        _ => panic!("{request}: not decided"),
    }
}

fn query_names(request: &str) -> Vec<String> {
    let q = request.split_once('?').map(|(_, q)| q).unwrap_or("");
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').map_or(p, |(n, _)| n).to_owned())
        .collect()
}

type Tune = Box<dyn Fn(&mut PolicyIr)>;
type Knob = (&'static str, Tune);

/// Every signature-tuning knob, alone and all together.
fn knobs(attack: &[(String, String)]) -> Vec<Knob> {
    let ids: Vec<String> = {
        let mut s: Vec<String> = attack.iter().map(|(id, _)| id.clone()).collect();
        s.dedup();
        s
    };
    let fields: Vec<String> = attack
        .iter()
        .flat_map(|(_, r)| query_names(r))
        .map(|n| format!("/query/{n}"))
        .take(256)
        .collect();
    let exclusions = move |ir: &mut PolicyIr| {
        let base = ExclusionIr {
            comment: "Gateway-level exclusion for the CMS".into(),
            rule_ids: vec![],
            tags: vec![],
            operations: vec![],
            paths: vec![],
            fields: vec![],
        };
        ir.exclusions = vec![
            ExclusionIr {
                rule_ids: ids.clone(),
                paths: vec!["/api".into(), "/api/articles".into()],
                ..base.clone()
            },
            ExclusionIr {
                rule_ids: ids.clone(),
                fields: fields.clone(),
                ..base.clone()
            },
            ExclusionIr {
                tags: vec![
                    "virtual-patch".into(),
                    "cve-pack".into(),
                    "family/custom".into(),
                ],
                paths: vec!["/".into()],
                ..base.clone()
            },
            ExclusionIr {
                rule_ids: ids.clone(),
                operations: vec!["listArticles".into()],
                ..base
            },
        ];
    };
    let ids2: Vec<String> = attack.iter().map(|(id, _)| id.clone()).collect();
    let signatures_off = move |ir: &mut PolicyIr| {
        ir.signatures.families = Family::ALL.into_iter().map(|f| (f, false)).collect();
        ir.signatures.disabled_rules = ids2.iter().cloned().collect();
        ir.signatures.enabled = false;
    };
    let high = |ir: &mut PolicyIr| {
        ir.signatures.threshold = 1000;
        ir.signatures.detection_pl = 1;
        ir.signatures.blocking_pl = 1;
    };
    let low = |ir: &mut PolicyIr| {
        ir.signatures.threshold = 1;
        ir.signatures.detection_pl = 4;
        ir.signatures.blocking_pl = 4;
        ir.signatures.early_blocking = true;
    };
    let type_aware = |ir: &mut PolicyIr| ir.signatures.type_aware = true;
    let static_allow = |ir: &mut PolicyIr| {
        ir.static_rules = vec![
            StaticRuleIr {
                name: "cms-api".into(),
                action: StaticAction::Allow,
                comment: "trusted CMS route".into(),
                r#match: StaticMatchIr {
                    paths: vec![PathMatchIr {
                        r#type: PathMatchType::PathPrefix,
                        value: "/api".into(),
                    }],
                    ..StaticMatchIr::default()
                },
            },
            StaticRuleIr {
                name: "office".into(),
                action: StaticAction::Allow,
                comment: "office range".into(),
                r#match: StaticMatchIr {
                    source_cidrs: vec!["198.51.100.0/24".parse().unwrap()],
                    ..StaticMatchIr::default()
                },
            },
        ];
    };
    let all = {
        let e = exclusions.clone();
        let s = signatures_off.clone();
        move |ir: &mut PolicyIr| {
            e(ir);
            s(ir);
            high(ir);
            static_allow(ir);
        }
    };
    vec![
        ("no tuning", Box::new(|_: &mut PolicyIr| {})),
        (
            "Gateway-level exclusions (id, tag, family, path, field, operation)",
            Box::new(exclusions),
        ),
        (
            "every family off, signature disabledRules, signatures off",
            Box::new(signatures_off),
        ),
        ("threshold 1000 at paranoia 1", Box::new(high)),
        ("threshold 1 at paranoia 4", Box::new(low)),
        (
            "type-aware skipping of declared typed parameters",
            Box::new(type_aware),
        ),
        (
            "static allow for the route and the client",
            Box::new(static_allow),
        ),
        ("all of the above", Box::new(all)),
    ]
}

fn assert_patch_block(v: &Verdict, tx: &Transaction, rule: &str, what: &str) {
    assert_eq!(
        (v.action, v.reason, v.status),
        (Action::Block, Reason::VirtualPatch, 403),
        "{what}: findings {:?}",
        tx.findings()
    );
    assert!(
        tx.findings()
            .iter()
            .any(|f| f.rule.as_deref() == Some(rule)),
        "{what}: {rule} did not fire: {:?}",
        tx.findings()
    );
}

#[test]
fn attack_samples_block_under_every_tuning_knob() {
    for s in packs() {
        let patches = s.pack.virtual_patches(&BTreeSet::new());
        let typed: Vec<String> = s
            .attack
            .iter()
            .flat_map(|(_, r)| query_names(r))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for (name, knob) in knobs(&s.attack) {
            for skip in [false, true] {
                let policy = compile(patches.clone(), Some(api(&typed, skip)), |ir| knob(ir));
                for (rule, request) in &s.attack {
                    let (v, tx) = drive(&policy, request);
                    let what = format!(
                        "{} / {name} / skip-signatures {skip} / {request}",
                        s.pack.name
                    );
                    assert_patch_block(&v, &tx, rule, &what);
                }
            }
        }
    }
}

#[test]
fn legitimate_samples_pass() {
    for s in packs() {
        let patches = s.pack.virtual_patches(&BTreeSet::new());
        let policy = compile(patches, None, |ir| ir.signatures.enabled = false);
        for request in &s.legitimate {
            let (v, tx) = drive(&policy, request);
            assert_eq!(
                v.action,
                Action::Allow,
                "{} legitimate {request}: {:?}",
                s.pack.name,
                tx.findings()
            );
        }
    }
}

#[test]
fn only_leaving_a_rule_out_skips_it() {
    for s in packs() {
        let ids: BTreeSet<String> = s.pack.rules.iter().map(|r| r.rule.id.clone()).collect();
        for off in &ids {
            let patches = s.pack.virtual_patches(&BTreeSet::from([off.clone()]));
            let policy = compile(patches, None, |ir| ir.signatures.enabled = false);
            for (rule, request) in &s.attack {
                let (v, tx) = drive(&policy, request);
                let fired: Vec<&str> = tx
                    .findings()
                    .iter()
                    .filter_map(|f| f.rule.as_deref())
                    .collect();
                assert!(!fired.contains(&off.as_str()), "{off} is off: {request}");
                if rule != off {
                    assert_patch_block(&v, &tx, rule, request);
                }
            }
        }
        let none = compile(s.pack.virtual_patches(&ids), None, |ir| {
            ir.signatures.enabled = false
        });
        assert!(none.patches.is_empty(), "a disabled pack adds no patches");
        for (_, request) in &s.attack {
            assert_eq!(drive(&none, request).0.action, Action::Allow, "{request}");
        }
    }
}

#[test]
fn count_stage_logs_and_monitor_mode_suppresses() {
    for s in packs() {
        let mut patches = s.pack.virtual_patches(&BTreeSet::new());
        for p in &mut patches {
            p.stage = PatchStage::Count;
        }
        let count = compile(patches, None, |ir| ir.signatures.enabled = false);
        for (rule, request) in &s.attack {
            let (v, tx) = drive(&count, request);
            assert_eq!((v.action, v.would_be), (Action::Log, None), "{request}");
            let f = tx
                .findings()
                .iter()
                .find(|f| f.rule.as_deref() == Some(rule.as_str()))
                .unwrap_or_else(|| panic!("{rule} logged for {request}"));
            assert!(!f.counted);
        }
        let monitor = compile(s.pack.virtual_patches(&BTreeSet::new()), None, |ir| {
            ir.mode = Mode::Monitor;
            ir.signatures.enabled = false;
        });
        let (v, _) = drive(&monitor, &s.attack[0].1);
        assert_eq!(
            (v.action, v.would_be),
            (Action::Log, Some(Action::Block)),
            "monitor mode is a policy-wide dry run"
        );
    }
}

#[test]
fn pack_rules_are_never_expired_patches() {
    for s in packs() {
        let patches = s.pack.virtual_patches(&BTreeSet::new());
        assert!(patches.iter().all(|p| p.expires.is_none()));
        let policy = compile(patches, None, |_| {});
        assert!(
            policy
                .warnings
                .iter()
                .all(|d| d.code != "policy.patchExpired"),
            "{:?}",
            policy.warnings
        );
    }
}

/// Contrast: the same rules loaded as signatures (the `signatures.ruleSetRefs` path) are muted
/// by ordinary tuning, which is why packs load only into the virtual-patch stage.
#[test]
fn the_same_rules_as_signatures_would_be_muted() {
    for s in packs() {
        let mut store = ObjectStore::new();
        let mut set = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
            .unwrap()
            .rule_set;
        set.rules
            .extend(s.pack.rules.iter().map(|r| r.rule.clone()));
        let rules = store.add_rule_set(set).unwrap();
        let build = |f: &dyn Fn(&mut PolicyIr)| {
            let mut ir = PolicyIr::with_defaults(rules);
            f(&mut ir);
            Arc::new(
                compile_policy(
                    &ir,
                    &store,
                    &PluginRegistry::new(),
                    &CompileLimits::default(),
                )
                .unwrap(),
            )
        };
        let (rule, request) = &s.attack[0];
        let plain = build(&|_| {});
        assert_eq!(drive(&plain, request).0.reason, Reason::SignatureScore);
        let rule = rule.clone();
        let muted: [Tune; 3] = [
            Box::new(move |ir| ir.signatures.disabled_rules = BTreeSet::from([rule.clone()])),
            Box::new(|ir| ir.signatures.threshold = 1000),
            Box::new(|ir| {
                ir.static_rules = vec![StaticRuleIr {
                    name: "cms-api".into(),
                    action: StaticAction::Allow,
                    comment: "trusted CMS route".into(),
                    r#match: StaticMatchIr {
                        paths: vec![PathMatchIr {
                            r#type: PathMatchType::PathPrefix,
                            value: "/api".into(),
                        }],
                        ..StaticMatchIr::default()
                    },
                }]
            }),
        ];
        for f in muted {
            let p = build(&*f);
            assert_ne!(drive(&p, request).0.action, Action::Block, "{request}");
        }
    }
}

const SCOPED_PACK: &str = r#"apiVersion: rules.fastwaf.franshub.io/v1
kind: VirtualPatchPack
metadata: {name: demo, version: "1", product: Demo}
rules:
  - id: demo-0001
    advisories: [CVE-2026-00001]
    reviewBy: "2027-01-31"
    targets: [query.names]
    transforms: [lowercase]
    match: {beginsWith: "debug["}
    scope:
      methods: [POST]
      paths:
        - {value: /admin}
        - {type: RegularExpression, value: '/api/[^/]+/export'}
  - id: demo-0002
    advisories: [CVE-2026-00002]
    reviewBy: "2027-01-31"
    targets: [body.names]
    transforms: [lowercase]
    match: {eq: "isadmin"}
    scope:
      methods: [PUT]
      paths:
        - {type: Exact, value: /api/users/me}
"#;

fn scoped_patches() -> Vec<VirtualPatchIr> {
    let loaded = load_virtual_patch_pack_yaml(SCOPED_PACK.as_bytes(), &LoadLimits::default())
        .expect("pack loads");
    assert!(loaded.is_clean(), "{:?}", loaded.diagnostics);
    let patches = loaded.pack.virtual_patches(&BTreeSet::new());
    assert!(patches.iter().all(|p| p.scope.is_some()));
    patches
}

fn fired(tx: &Transaction, rule: &str) -> bool {
    tx.findings()
        .iter()
        .any(|f| f.rule.as_deref() == Some(rule))
}

#[test]
fn scoped_rule_blocks_in_scope_under_every_tuning_knob() {
    let attack: Vec<(String, String)> = [
        "POST /admin?debug[sql]=1",
        "POST /admin/settings?debug[sql]=1",
        "POST /api/orders/export?debug[sql]=1",
    ]
    .iter()
    .map(|r| ("demo-0001".to_owned(), (*r).to_owned()))
    .collect();
    let typed: Vec<String> = vec!["debug[sql]".into()];
    for (name, knob) in knobs(&attack) {
        for skip in [false, true] {
            let policy = compile(scoped_patches(), Some(api(&typed, skip)), |ir| knob(ir));
            for (rule, request) in &attack {
                let what = format!("scoped / {name} / skip-signatures {skip} / {request}");
                let (v, tx) = drive(&policy, request);
                assert_patch_block(&v, &tx, rule, &what);
            }
        }
    }
}

#[test]
fn scoped_rule_does_not_fire_out_of_scope() {
    let policy = compile(scoped_patches(), None, |ir| ir.signatures.enabled = false);
    for request in [
        "post /admin?debug[sql]=1",
        "POST /ADMIN/Settings?debug[sql]=1",
        "POST /admin/?debug[sql]=1",
        "POST /admin;jsessionid=1/settings?debug[sql]=1",
        "POST /api/Orders/EXPORT?debug[sql]=1",
    ] {
        let (v, tx) = drive(&policy, request);
        assert_patch_block(&v, &tx, "demo-0001", request);
    }
    for request in [
        "GET /admin?debug[sql]=1",
        "PUT /admin/settings?debug[sql]=1",
        "POST /public?debug[sql]=1",
        "POST /administrator?debug[sql]=1",
        "POST /x/admin?debug[sql]=1",
        "POST /api/orders/export/all?debug[sql]=1",
        "POST /admin?page=1",
    ] {
        let (v, tx) = drive(&policy, request);
        assert_eq!(v.action, Action::Allow, "{request}: {:?}", tx.findings());
        assert!(!fired(&tx, "demo-0001"), "{request}");
    }
    let (v, tx) = drive_with(
        &policy,
        "GET /admin?debug[sql]=1",
        &[("x-http-method-override", "POST")],
        None,
    );
    assert_patch_block(&v, &tx, "demo-0001", "method override header");
}

#[test]
fn scope_applies_to_body_targets_too() {
    let policy = compile(scoped_patches(), None, |ir| ir.signatures.enabled = false);
    let body = r#"{"name":"a","isAdmin":true}"#;
    let (v, tx) = drive_with(&policy, "PUT /api/users/me", &[], Some(body));
    assert_patch_block(&v, &tx, "demo-0002", "in scope, body field");
    for request in [
        "POST /api/users/me",
        "PUT /api/users/other",
        "PUT /api/users",
    ] {
        let (v, tx) = drive_with(&policy, request, &[], Some(body));
        assert_eq!(v.action, Action::Allow, "{request}: {:?}", tx.findings());
        assert!(!fired(&tx, "demo-0002"), "{request}");
    }
}

#[test]
fn unscoped_copy_of_the_rule_fires_everywhere() {
    let mut patches = scoped_patches();
    for p in &mut patches {
        p.scope = None;
    }
    let policy = compile(patches, None, |ir| ir.signatures.enabled = false);
    for request in ["GET /admin?debug[sql]=1", "POST /public?debug[sql]=1"] {
        let (v, tx) = drive(&policy, request);
        assert_patch_block(&v, &tx, "demo-0001", request);
    }
}

#[test]
fn bad_scope_in_the_ir_fails_the_policy() {
    let mut patches = scoped_patches();
    patches[0].scope.as_mut().unwrap().paths[1].value = "/a(?=b)".into();
    let mut store = ObjectStore::new();
    let rules = store
        .add_rule_set(
            load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
                .unwrap()
                .rule_set,
        )
        .unwrap();
    let mut ir = PolicyIr::with_defaults(rules);
    ir.virtual_patches = patches;
    let err = compile_policy(
        &ir,
        &store,
        &PluginRegistry::new(),
        &CompileLimits::default(),
    )
    .expect_err("an uncompilable scope fails the policy");
    assert!(
        err.iter()
            .any(|d| d.pointer.as_deref() == Some("/virtualPatches/0/scope/paths/1/value")),
        "{err:?}"
    );
}
