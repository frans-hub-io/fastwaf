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
//! Samples are `METHOD target` strings or maps with `method`, `target`, `headers` and `body`.
//! Rules shipped in the `count` stage are driven as `block` here, as the rule gate does (the
//! samples decide what a rule matches), and separately checked to only log as shipped.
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
use fastwaf_engine::normalize::DEFAULT_ALLOWED_CONTENT_TYPES;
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

/// One sample request: `METHOD target`, or a map with headers and a body.
#[derive(Clone, Debug)]
struct Req {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Option<String>,
}

impl Req {
    fn from_value(v: &Value) -> Req {
        if let Some(line) = v.as_str() {
            let (method, target) = line.split_once(' ').unwrap();
            return Req {
                method: method.to_owned(),
                target: target.to_owned(),
                headers: Vec::new(),
                body: None,
            };
        }
        let text = |k: &str| {
            v[k].as_str()
                .unwrap_or_else(|| panic!("{v}: {k}"))
                .to_owned()
        };
        let headers = v["headers"]
            .as_array()
            .map(|hs| {
                hs.iter()
                    .map(|h| {
                        (
                            h[0].as_str().unwrap().to_owned(),
                            h[1].as_str().unwrap().to_owned(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        Req {
            method: text("method"),
            target: text("target"),
            headers,
            body: v["body"].as_str().map(str::to_owned),
        }
    }

    fn line(&self) -> String {
        format!("{} {}", self.method, self.target)
    }
}

impl std::fmt::Display for Req {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.body {
            Some(b) => write!(f, "{} (body {} bytes)", self.line(), b.len()),
            None => f.write_str(&self.line()),
        }
    }
}

struct Samples {
    pack: fastwaf_rules::VirtualPatchPack,
    attack: Vec<(String, Req)>,
    legitimate: Vec<Req>,
}

impl Samples {
    /// `(rule, METHOD target)` pairs, for the knobs that read query parameter names.
    fn attack_lines(&self) -> Vec<(String, String)> {
        self.attack
            .iter()
            .map(|(rule, r)| (rule.clone(), r.line()))
            .collect()
    }

    /// The pack's patches with every rule in `block`, as the rule gate evaluates them.
    fn blocking(&self, off: &BTreeSet<String>) -> Vec<VirtualPatchIr> {
        let mut patches = self.pack.virtual_patches(off);
        for p in &mut patches {
            p.stage = PatchStage::Block;
        }
        patches
    }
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
        let attack: Vec<(String, Req)> = v["attack"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                (
                    a["rule"].as_str().unwrap().to_owned(),
                    Req::from_value(&a["request"]),
                )
            })
            .collect();
        let legitimate: Vec<Req> = v["legitimate"]
            .as_array()
            .unwrap()
            .iter()
            .map(Req::from_value)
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

/// The built-in request body types plus `text/plain`, which an operator protecting Next.js
/// Server Actions allows (`bodyLimits.allowedContentTypes`), so that samples with such bodies
/// reach the body phase under every knob.
fn allowed_content_types() -> Vec<String> {
    DEFAULT_ALLOWED_CONTENT_TYPES
        .iter()
        .map(|t| (*t).to_owned())
        .chain(["text/plain".to_owned()])
        .collect()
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
    ir.body.allowed_content_types = allowed_content_types();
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

/// Drives one sample request with its own headers and body.
fn drive_req(policy: &Arc<CompiledPolicy>, r: &Req) -> (Verdict, Transaction) {
    let mut headers = HeaderList::new();
    for (n, v) in &r.headers {
        headers.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    if let Some(b) = &r.body {
        headers.push(b"content-length".to_vec(), b.len().to_string().into_bytes());
    }
    drive_head(policy, &r.method, &r.target, headers, r.body.as_deref())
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
    drive_head(policy, method, target, headers, body)
}

fn drive_head(
    policy: &Arc<CompiledPolicy>,
    method: &str,
    target: &str,
    headers: HeaderList,
    body: Option<&str>,
) -> (Verdict, Transaction) {
    let request = format!("{method} {target}");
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
    let mut fields: Vec<String> = attack
        .iter()
        .flat_map(|(_, r)| query_names(r))
        .map(|n| format!("/query/{n}"))
        .take(256)
        .collect();
    if fields.is_empty() {
        fields.push("/query/page".into());
    }
    let exclusions = move |ir: &mut PolicyIr| {
        let base = ExclusionIr {
            name: String::new(),
            comment: "Gateway-level exclusion for the CMS".into(),
            rule_ids: vec![],
            tags: vec![],
            operations: vec![],
            paths: vec![],
            fields: vec![],
        };
        ir.exclusions = vec![
            ExclusionIr {
                name: "a".into(),
                rule_ids: ids.clone(),
                paths: vec!["/api".into(), "/api/articles".into()],
                ..base.clone()
            },
            ExclusionIr {
                name: "b".into(),
                rule_ids: ids.clone(),
                fields: fields.clone(),
                ..base.clone()
            },
            ExclusionIr {
                name: "c".into(),
                tags: vec![
                    "virtual-patch".into(),
                    "cve-pack".into(),
                    "family/custom".into(),
                ],
                paths: vec!["/".into()],
                ..base.clone()
            },
            ExclusionIr {
                name: "d".into(),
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
                tags: Vec::new(),
                r#match: StaticMatchIr {
                    paths: vec![
                        PathMatchIr {
                            r#type: PathMatchType::PathPrefix,
                            value: "/api".into(),
                        },
                        PathMatchIr {
                            r#type: PathMatchType::PathPrefix,
                            value: "/".into(),
                        },
                    ],
                    ..StaticMatchIr::default()
                },
            },
            StaticRuleIr {
                name: "office".into(),
                action: StaticAction::Allow,
                comment: "office range".into(),
                tags: Vec::new(),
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
        let patches = s.blocking(&BTreeSet::new());
        let lines = s.attack_lines();
        let typed: Vec<String> = lines
            .iter()
            .flat_map(|(_, r)| query_names(r))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for (name, knob) in knobs(&lines) {
            for skip in [false, true] {
                let policy = compile(patches.clone(), Some(api(&typed, skip)), |ir| knob(ir));
                for (rule, request) in &s.attack {
                    let (v, tx) = drive_req(&policy, request);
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
        let patches = s.blocking(&BTreeSet::new());
        let policy = compile(patches, None, |ir| ir.signatures.enabled = false);
        for request in &s.legitimate {
            let (v, tx) = drive_req(&policy, request);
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
            let patches = s.blocking(&BTreeSet::from([off.clone()]));
            let policy = compile(patches, None, |ir| ir.signatures.enabled = false);
            for (rule, request) in &s.attack {
                let (v, tx) = drive_req(&policy, request);
                let fired: Vec<&str> = tx
                    .findings()
                    .iter()
                    .filter_map(|f| f.rule.as_deref())
                    .collect();
                assert!(!fired.contains(&off.as_str()), "{off} is off: {request}");
                if rule != off {
                    assert_patch_block(&v, &tx, rule, &request.to_string());
                }
            }
        }
        let none = compile(s.pack.virtual_patches(&ids), None, |ir| {
            ir.signatures.enabled = false
        });
        assert!(none.patches.is_empty(), "a disabled pack adds no patches");
        for (_, request) in &s.attack {
            let (v, tx) = drive_req(&none, request);
            assert_ne!(v.action, Action::Block, "{request}");
            assert!(ids.iter().all(|id| !fired(&tx, id)), "{request}");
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
            let (v, tx) = drive_req(&count, request);
            assert_eq!((v.action, v.would_be), (Action::Log, None), "{request}");
            let f = tx
                .findings()
                .iter()
                .find(|f| f.rule.as_deref() == Some(rule.as_str()))
                .unwrap_or_else(|| panic!("{rule} logged for {request}"));
            assert!(!f.counted);
        }
        let monitor = compile(s.blocking(&BTreeSet::new()), None, |ir| {
            ir.mode = Mode::Monitor;
            ir.signatures.enabled = false;
        });
        let (v, _) = drive_req(&monitor, &s.attack[0].1);
        assert_eq!(
            (v.action, v.would_be),
            (Action::Log, Some(Action::Block)),
            "monitor mode is a policy-wide dry run"
        );
    }
}

/// Rules shipped in `count` only log their own samples; a sample blocks only when a `block`
/// rule of the pack matches it too.
#[test]
fn shipped_count_rules_only_log() {
    for s in packs() {
        let staged: Vec<(String, PatchStage)> = s
            .pack
            .virtual_patches(&BTreeSet::new())
            .iter()
            .map(|p| (p.id.clone(), p.stage))
            .collect();
        let count: BTreeSet<&str> = staged
            .iter()
            .filter(|(_, st)| *st == PatchStage::Count)
            .map(|(id, _)| id.as_str())
            .collect();
        let policy = compile(s.pack.virtual_patches(&BTreeSet::new()), None, |ir| {
            ir.signatures.enabled = false
        });
        for (rule, request) in s.attack.iter().filter(|(r, _)| count.contains(r.as_str())) {
            let (v, tx) = drive_req(&policy, request);
            assert!(fired(&tx, rule), "{rule} logged for {request}");
            let blocking_rule_fired =
                tx.findings()
                    .iter()
                    .filter_map(|f| f.rule.as_deref())
                    .any(|id| {
                        staged
                            .iter()
                            .any(|(s, st)| s == id && *st == PatchStage::Block)
                    });
            if !blocking_rule_fired {
                assert_eq!(v.action, Action::Log, "{rule} is count only: {request}");
            }
        }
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

/// Published attack requests that the embedded CRS at its default paranoia level, or a default
/// limit, already blocks: no pack carries a rule for them.
#[test]
fn published_requests_are_blocked_by_the_default_rules() {
    let mut store = ObjectStore::new();
    let crs = fastwaf_rules::load_crs_v4_31_0().unwrap().rule_set;
    let ir = PolicyIr::with_defaults(store.add_rule_set(crs).unwrap());
    let limits = CompileLimits::default();
    let policy = Arc::new(compile_policy(&ir, &store, &PluginRegistry::new(), &limits).unwrap());
    let long_name = format!(
        "--b\r\nContent-Disposition: form-data; name=\"tx_form_formframework[contact-1][file-1]\"; \
         filename=\"{}.pdf\"\r\nContent-Type: application/pdf\r\n\r\nsample\r\n--b--\r\n",
        "a".repeat(252)
    );
    let get = |t: &str| serde_json::json!(format!("GET {t}"));
    let post = |t: &str, content_type: &str, body: &str| {
        serde_json::json!({
            "method": "POST", "target": t,
            "headers": [["content-type", content_type]], "body": body,
        })
    };
    let cases = [
        (
            "CVE-2025-4576",
            Some("941110"),
            get(
                "/o/blogs-web/blogs/entry_cover_image_caption.jsp?coverImageURL=%22%3E%3Cscript%3Ealert(1)%3C/script%3E",
            ),
        ),
        (
            "CVE-2025-4388",
            Some("941120"),
            get(
                "/o/marketplace-app-manager-web/icon.jsp?iconURL=https:///%22%3E%3Cimg%20src=x%20onerror=alert(1)%3E",
            ),
        ),
        (
            "CVE-2025-4123",
            Some("930100"),
            get("/public/..%2F%5cexample.com%2F%3f%2F..%2F.."),
        ),
        (
            "CVE-2025-4123",
            Some("930100"),
            get("/render/public/..%252f%255Cexample.com%252f%253F%252f..%252f.."),
        ),
        (
            "CVE-2026-140097",
            Some("930130"),
            get("/@id/__vite-browser-external:sample%60"),
        ),
        (
            "CVE-2026-140097",
            Some("930130"),
            get("/@id/__vite-optional-peer-dep:sample%60:parent:false"),
        ),
        (
            "CVE-2016-3081",
            Some("944130"),
            get(
                "/index.action?method:%23_memberAccess%3d@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS,sample",
            ),
        ),
        (
            "CVE-2016-3081",
            Some("944130"),
            post(
                "/index.action",
                "application/x-www-form-urlencoded",
                "method:%23_memberAccess%3d@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS,sample=1",
            ),
        ),
        (
            "CVE-2026-125160",
            None,
            post("/contact", "multipart/form-data; boundary=b", &long_name),
        ),
    ];
    for (cve, rule, request) in cases {
        let (v, tx) = drive_req(&policy, &Req::from_value(&request));
        assert_eq!(v.action, Action::Block, "{cve}: {request}");
        match rule {
            Some(id) => assert!(
                tx.findings().iter().any(|f| f.rule.as_deref() == Some(id)),
                "{cve}: {id} did not fire"
            ),
            None => assert_eq!(v.reason, Reason::LimitExceeded, "{cve}"),
        }
    }
}

/// Contrast: the same rules loaded as signatures (the `signatures.ruleSetRefs` path) are muted
/// by ordinary tuning, which is why packs load only into the virtual-patch stage. Each pack is
/// checked on its first attack sample that the base rules alone do not block.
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
            ir.body.allowed_content_types = allowed_content_types();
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
        let base = {
            let mut store = ObjectStore::new();
            let set = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
                .unwrap()
                .rule_set;
            let mut ir = PolicyIr::with_defaults(store.add_rule_set(set).unwrap());
            ir.body.allowed_content_types = allowed_content_types();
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
        let Some((_, request)) = s
            .attack
            .iter()
            .find(|(_, r)| drive_req(&base, r).0.action != Action::Block)
        else {
            continue;
        };
        let plain = build(&|_| {});
        assert_eq!(drive_req(&plain, request).0.reason, Reason::SignatureScore);
        let ids: BTreeSet<String> = s.pack.rules.iter().map(|r| r.rule.id.clone()).collect();
        let muted: [Tune; 3] = [
            Box::new(move |ir| ir.signatures.disabled_rules = ids.clone()),
            Box::new(|ir| ir.signatures.threshold = 1000),
            Box::new(|ir| {
                ir.static_rules = vec![StaticRuleIr {
                    name: "whole-site".into(),
                    action: StaticAction::Allow,
                    comment: "trusted site".into(),
                    tags: Vec::new(),
                    r#match: StaticMatchIr {
                        paths: vec![PathMatchIr {
                            r#type: PathMatchType::PathPrefix,
                            value: "/".into(),
                        }],
                        ..StaticMatchIr::default()
                    },
                }]
            }),
        ];
        for f in muted {
            let p = build(&*f);
            assert_ne!(drive_req(&p, request).0.action, Action::Block, "{request}");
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
