//! End-to-end inspection tests (contract §4.1 steps 1, 2, 5, 7, 8; ADR-21; FW-R15, R30–R34,
//! R40–R44): policies with the built-in base rules, driven through `Phases` from headers to
//! body chunks to the verdict.

use std::io::Write as _;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use fastwaf_core::{
    Action, AdapterKind, BodyChunk, CompileError, CompiledDetector, Detector, Digest, Feature,
    FieldRef, Finding, FindingKind, Findings, GatewayKind, HeaderList, InspectError, Location,
    MediaRange, Mode, Phases, PluginRegistry, Reason, RequestHead, RequestId, Step, TxMeta, TxView,
    Verdict, ViolationClass,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::{
    Additional, ApiModel, ApiSpec, DecompressionMode, ExclusionIr, ExtensionIr, ExtensionRef,
    FailureMode, FastwafExt, Format, HeaderMatchIr, HeaderMatchType, JsonLiteral, MatchIr, Method,
    NumberC, ObjectC, Operation, Operator, Param, ParamIn, PatchStage, PathMatchIr, PathMatchType,
    PolicyIr, RequestBodyIr, RuleIr, RuleSet, RuleSeverity, Schema, SchemaId, SchemaNode,
    ServerBinding, SpecVersion, StaticAction, StaticMatchIr, StaticRuleIr, StringC, Style, TypeSet,
    VirtualPatchIr,
};
use fastwaf_rules::{BASE_RULES_YAML, LoadLimits, load_rule_set_yaml};

const SQLI: &str = "1' OR '1'='1";

fn node(s: Schema) -> SchemaNode {
    SchemaNode::Schema(Box::new(s))
}

fn spec() -> ApiSpec {
    let schemas = vec![
        node(Schema {
            types: TypeSet::OBJECT,
            object: Some(ObjectC {
                properties: [
                    ("meta".to_owned(), SchemaId(1)),
                    ("note".to_owned(), SchemaId(3)),
                    ("file".to_owned(), SchemaId(3)),
                ]
                .into(),
                additional: Additional::Allow,
                ..ObjectC::default()
            }),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::OBJECT,
            object: Some(ObjectC {
                properties: [("count".to_owned(), SchemaId(2))].into(),
                ..ObjectC::default()
            }),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::INTEGER,
            number: Some(NumberC::default()),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::STRING,
            string: Some(StringC::default()),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::STRING,
            enum_values: Some(vec![
                JsonLiteral::String("asc".into()),
                JsonLiteral::String("desc".into()),
            ]),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::STRING,
            string: Some(StringC {
                format: Some(Format::Uuid),
                ..StringC::default()
            }),
            ..Schema::default()
        }),
    ];
    let param = |name: &str, schema: u32| Param {
        name: name.into(),
        location: ParamIn::Query,
        required: false,
        style: Style::Form,
        explode: true,
        schema: SchemaId(schema),
        allow_empty: false,
        allow_reserved: false,
    };
    let op = |id: &str, method: Method, template: &str| Operation {
        id: id.into(),
        method,
        template: template.into(),
        params: Vec::new(),
        body: None,
        security: Vec::new(),
        ext: FastwafExt::default(),
    };
    let mut list = op("listItems", Method::Get, "/items");
    list.params = vec![param("sort", 4), param("q", 3), param("ref", 5)];
    let mut upload = op("upload", Method::Post, "/upload");
    upload.body = Some(RequestBodyIr {
        required: true,
        content: vec![(
            MediaRange::parse("multipart/form-data").unwrap(),
            SchemaId(0),
        )],
    });
    ApiSpec {
        name: "shop".into(),
        source_digest: Digest::sha256(b"shop"),
        version: SpecVersion::Oas31,
        servers: vec![ServerBinding {
            hosts: vec![],
            base_path: "/api".into(),
            match_hosts: false,
        }],
        operations: vec![list, upload],
        schemas,
        patterns: vec![],
        security_schemes: vec![],
    }
}

fn custom_rule(id: &str, targets: &[&str], op: Operator) -> RuleIr {
    RuleIr {
        id: id.into(),
        family: fastwaf_ir::Family::Custom,
        paranoia: 1,
        severity: RuleSeverity::Critical,
        targets: targets.iter().map(|t| (*t).to_owned()).collect(),
        transforms: vec![],
        r#match: MatchIr {
            op,
            prefilter: vec![],
        },
        tags: vec!["custom-test".into()],
        engine: Default::default(),
    }
}

fn base_rules() -> RuleSet {
    let mut set = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
        .expect("base rules load")
        .rule_set;
    set.rules.push(custom_rule(
        "t-900",
        &["multipart.filenames"],
        Operator::Contains("../".into()),
    ));
    set.rules.push(custom_rule(
        "t-920",
        &["body.raw"],
        Operator::Detect("sqli".into()),
    ));
    set.rules.push(custom_rule(
        "t-930",
        &["query.values"],
        Operator::Eq("desc".into()),
    ));
    set.rules.push(custom_rule(
        "t-910",
        &["multipart.partHeaders"],
        Operator::Contains("x-evil".into()),
    ));
    set
}

struct Setup {
    store: ObjectStore,
    registry: PluginRegistry,
}

fn setup() -> Setup {
    Setup {
        store: ObjectStore::new(),
        registry: PluginRegistry::new(),
    }
}

impl Setup {
    fn compile(self, f: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
        self.compile_rules(base_rules(), f)
    }

    fn compile_rules(mut self, set: RuleSet, f: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
        let rules = self.store.add_rule_set(set).unwrap();
        let api = self
            .store
            .add_api_model(ApiModel {
                specs: vec![spec()],
            })
            .unwrap();
        let mut ir = PolicyIr::with_defaults(rules);
        ir.api = Some(api);
        ir.signatures.detection_pl = 2;
        f(&mut ir);
        Arc::new(
            compile_policy(&ir, &self.store, &self.registry, &CompileLimits::default())
                .unwrap_or_else(|d| panic!("policy compiles: {d:?}")),
        )
    }
}

fn policy(f: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
    setup().compile(f)
}

fn meta() -> TxMeta {
    TxMeta {
        request_id: RequestId::parse(b"req-0002").unwrap(),
        adapter: AdapterKind::ExtProc,
        gateway: GatewayKind::EnvoyGateway,
        started: Instant::now(),
    }
}

/// One request as an adapter would deliver it.
struct Req {
    method: &'static str,
    path: String,
    headers: Vec<(String, Vec<u8>)>,
    client_ip: Option<IpAddr>,
    end_of_stream: Option<bool>,
    chunks: Vec<Vec<u8>>,
}

fn req(method: &'static str, path: &str) -> Req {
    Req {
        method,
        path: path.to_owned(),
        headers: vec![],
        client_ip: None,
        end_of_stream: None,
        chunks: vec![],
    }
}

impl Req {
    fn header(mut self, n: &str, v: impl AsRef<[u8]>) -> Self {
        self.headers.push((n.to_owned(), v.as_ref().to_vec()));
        self
    }

    fn ip(mut self, ip: &str) -> Self {
        self.client_ip = Some(ip.parse().unwrap());
        self
    }

    /// HTTP/1.1 style: `content-length` set, headers end the stream only for an empty body.
    fn body(self, ct: &str, body: impl AsRef<[u8]>) -> Self {
        let b = body.as_ref().to_vec();
        let mut r = self
            .header("content-type", ct)
            .header("content-length", b.len().to_string());
        r.end_of_stream = Some(b.is_empty());
        r.chunks = vec![b];
        r
    }

    /// HTTP/2 style: no `content-length`, the stream stays open after the headers.
    fn h2_body(self, ct: &str, chunks: &[&[u8]]) -> Self {
        let mut r = self.header("content-type", ct);
        r.end_of_stream = Some(false);
        r.chunks = chunks.iter().map(|c| c.to_vec()).collect();
        r
    }
}

struct Outcome {
    verdict: Verdict,
    tx: Transaction,
    need_body: bool,
}

impl Outcome {
    fn rules(&self) -> Vec<String> {
        self.tx
            .findings()
            .iter()
            .filter_map(|f| f.rule.clone())
            .collect()
    }

    fn finding(&self, rule: &str) -> &Finding {
        self.tx
            .findings()
            .iter()
            .find(|f| f.rule.as_deref() == Some(rule))
            .unwrap_or_else(|| panic!("no finding {rule}: {:?}", self.tx.findings()))
    }
}

fn drive(policy: &Arc<CompiledPolicy>, r: Req) -> Outcome {
    let mut headers = HeaderList::new();
    for (n, v) in &r.headers {
        headers.push(n.clone(), v.clone());
    }
    let end_of_stream = r.end_of_stream.unwrap_or(r.chunks.is_empty());
    let head = RequestHead {
        method: r.method.as_bytes(),
        path_and_query: r.path.as_bytes(),
        authority: b"api.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: r.client_ip,
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream,
    };
    let mut tx = Transaction::new(policy.clone(), meta());
    let mut step = tx.on_request_headers(&head);
    let mut need_body = false;
    let mut chunks = r.chunks;
    if chunks.is_empty() && !end_of_stream {
        chunks.push(Vec::new());
    }
    let n = chunks.len();
    for (i, c) in chunks.iter().enumerate() {
        if !matches!(step, Step::NeedBody) {
            break;
        }
        need_body = true;
        step = tx.on_request_body(BodyChunk {
            data: c,
            end_of_stream: i + 1 == n,
            last_delivery: i + 1 == n,
        });
    }
    let verdict = match step {
        Step::Done(v) => v,
        Step::NeedBody => panic!("engine still waits for the body"),
        _ => panic!("unexpected step"),
    };
    verdict.validate().expect("verdict invariants");
    Outcome {
        verdict,
        tx,
        need_body,
    }
}

fn assert_block(o: &Outcome, reason: Reason, status: u16) {
    assert_eq!(
        (o.verdict.action, o.verdict.reason, o.verdict.status),
        (Action::Block, reason, status),
        "findings {:?} detail {:?}",
        o.tx.findings(),
        o.tx.detail()
    );
}

fn json(v: &str) -> String {
    v.to_owned()
}

#[test]
fn sqli_in_query_blocks_at_the_headers() {
    let p = policy(|_| {});
    let o = drive(
        &p,
        req("GET", &format!("/other?id={}", SQLI.replace(' ', "%20"))),
    );
    assert!(!o.need_body, "decided at the headers");
    assert_block(&o, Reason::SignatureScore, 403);
    let f = o.finding("fw-100");
    assert_eq!(
        (f.location, f.field.as_deref()),
        (Location::Query, Some("id"))
    );
    assert_eq!(f.kind, FindingKind::Signature);
    assert!(f.counted);
}

#[test]
fn sqli_in_header_and_cookie() {
    let p = policy(|_| {});
    let o = drive(&p, req("GET", "/other").header("referer", SQLI));
    assert_block(&o, Reason::SignatureScore, 403);
    assert_eq!(o.finding("fw-100").location, Location::Header);
    let o = drive(
        &p,
        req("GET", "/other").header("cookie", format!("sid={SQLI}")),
    );
    assert_block(&o, Reason::SignatureScore, 403);
    let f = o.finding("fw-100");
    assert_eq!(
        (f.location, f.field.as_deref()),
        (Location::Cookie, Some("sid"))
    );
    let o = drive(
        &p,
        req("GET", "/other?q=hello").header("referer", "https://example.com/"),
    );
    assert_eq!(o.verdict.action, Action::Allow, "{:?}", o.tx.findings());
}

#[test]
fn sqli_in_body_blocks_after_the_body() {
    let p = policy(|_| {});
    let body = json(&format!(r#"{{"comment":"{SQLI}","n":1}}"#));
    let o = drive(&p, req("POST", "/other").body("application/json", &body));
    assert!(o.need_body);
    assert_block(&o, Reason::SignatureScore, 403);
    let f = o.finding("fw-100");
    assert_eq!(
        (f.location, f.field.as_deref()),
        (Location::Body, Some("/comment"))
    );
    let o = drive(
        &p,
        req("POST", "/other").body(
            "application/x-www-form-urlencoded",
            "a=1&comment=1%27%20OR%20%271%27%3D%271",
        ),
    );
    assert_block(&o, Reason::SignatureScore, 403);
    assert_eq!(o.finding("fw-100").field.as_deref(), Some("/comment"));
    let o = drive(&p, req("POST", "/other").body("text/plain", SQLI));
    assert_block(&o, Reason::SignatureScore, 403);
    let o = drive(
        &p,
        req("POST", "/other").body("application/octet-stream", "<script>x</script>"),
    );
    assert_eq!(
        o.verdict.action,
        Action::Block,
        "a textual body of another type is scanned as text"
    );
    let o = drive(
        &p,
        req("POST", "/other").body("application/octet-stream", "\0\x01<script>x</script>"),
    );
    assert_ne!(
        o.verdict.action,
        Action::Block,
        "binary bodies are not scanned past their leading text"
    );
    let o = drive(
        &p,
        req("POST", "/other").body("application/json", r#"{"__proto__":{"a":1}}"#),
    );
    assert_block(&o, Reason::SignatureScore, 403);
    assert_eq!(o.finding("fw-230").field.as_deref(), Some("/__proto__"));
}

#[test]
fn early_blocking_decides_before_the_body() {
    let p = policy(|ir| ir.signatures.early_blocking = true);
    let o = drive(
        &p,
        req("POST", "/other")
            .header("referer", SQLI)
            .body("application/json", r#"{"a":1}"#),
    );
    assert!(!o.need_body);
    assert_block(&o, Reason::SignatureScore, 403);
}

#[test]
fn type_aware_head_parameters() {
    let p = policy(|_| {});
    let o = drive(&p, req("GET", "/api/items?sort=desc"));
    assert!(
        o.rules().iter().all(|r| r != "t-930"),
        "valid enum value not scanned: {:?}",
        o.rules()
    );
    assert_eq!(o.verdict.action, Action::Allow);
    let o = drive(&p, req("GET", "/other?sort=desc"));
    assert_eq!(
        o.finding("t-930").field.as_deref(),
        Some("sort"),
        "undeclared: scanned"
    );
    let sqli = SQLI.replace(' ', "%20").replace('=', "%3D");
    let o = drive(&p, req("GET", &format!("/api/items?sort={sqli}")));
    assert!(
        o.tx.findings()
            .iter()
            .any(|f| f.class == Some(ViolationClass::TypeMismatch))
    );
    assert!(
        o.rules().iter().any(|r| r == "fw-100"),
        "a value failing its enum is free text again"
    );
    let o = drive(&p, req("GET", &format!("/api/items?q={sqli}")));
    assert_eq!(o.finding("fw-100").field.as_deref(), Some("q"));
    assert_block(&o, Reason::SignatureScore, 403);
}

#[test]
fn h2_body_without_length_is_inspected() {
    let p = policy(|_| {});
    let body = format!(r#"{{"comment":"{SQLI}"}}"#);
    let (a, b) = body.as_bytes().split_at(7);
    let o = drive(
        &p,
        req("POST", "/other").h2_body("application/json", &[a, b]),
    );
    assert!(
        o.need_body,
        "no content-length, stream open: the engine asks for the body"
    );
    assert_block(&o, Reason::SignatureScore, 403);
    assert_eq!(o.finding("fw-100").field.as_deref(), Some("/comment"));
    let o = drive(
        &p,
        req("POST", "/other").h2_body("text/plain", &[SQLI.as_bytes()]),
    );
    assert_block(&o, Reason::SignatureScore, 403);
    let o = drive(
        &p,
        req("POST", "/other").h2_body("application/json", &[b""]),
    );
    assert!(o.need_body);
    assert_eq!(o.verdict.action, Action::Allow);
    let mut r = req("POST", "/other").header("content-length", "0");
    r.end_of_stream = Some(false);
    r.chunks = vec![SQLI.as_bytes().to_vec()];
    let r = r.header("content-type", "text/plain");
    let o = drive(&p, r);
    assert!(
        o.need_body,
        "content-length: 0 does not hide a body the gateway announces"
    );
    assert_block(&o, Reason::SignatureScore, 403);
    let mut r = req("POST", "/other").header("content-type", "text/plain");
    r.end_of_stream = Some(true);
    let o = drive(&p, r);
    assert!(!o.need_body, "headers ended the stream");
    assert_eq!(o.verdict.action, Action::Allow);
}

fn static_rule(name: &str, action: StaticAction, m: StaticMatchIr) -> StaticRuleIr {
    StaticRuleIr {
        name: name.into(),
        action,
        comment: "test".into(),
        tags: Vec::new(),
        r#match: m,
    }
}

#[test]
fn static_deny_rules() {
    let p = policy(|ir| {
        ir.static_rules = vec![
            static_rule(
                "block-range",
                StaticAction::Deny,
                StaticMatchIr {
                    source_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
                    ..StaticMatchIr::default()
                },
            ),
            static_rule(
                "no-delete-admin",
                StaticAction::Deny,
                StaticMatchIr {
                    methods: vec!["DELETE".into()],
                    paths: vec![PathMatchIr {
                        r#type: PathMatchType::PathPrefix,
                        value: "/admin/".into(),
                    }],
                    ..StaticMatchIr::default()
                },
            ),
            static_rule(
                "bad-agent",
                StaticAction::Deny,
                StaticMatchIr {
                    headers: vec![HeaderMatchIr {
                        r#type: HeaderMatchType::RegularExpression,
                        name: "User-Agent".into(),
                        value: "evil-bot/[0-9]+".into(),
                    }],
                    ..StaticMatchIr::default()
                },
            ),
        ];
    });
    let o = drive(&p, req("GET", "/x").ip("203.0.113.10"));
    assert_block(&o, Reason::StaticDeny, 403);
    assert_eq!(o.tx.static_rule(), Some("block-range"));
    let o = drive(&p, req("GET", "/x").ip("::ffff:203.0.113.10"));
    assert_block(&o, Reason::StaticDeny, 403);
    let o = drive(&p, req("GET", "/x").ip("198.51.100.1"));
    assert_eq!(o.verdict.action, Action::Allow);
    let o = drive(&p, req("DELETE", "/admin/users/1"));
    assert_block(&o, Reason::StaticDeny, 403);
    let o = drive(&p, req("DELETE", "/administrator"));
    assert_eq!(o.verdict.action, Action::Allow, "segment prefix");
    let o = drive(&p, req("GET", "/admin/users/1"));
    assert_eq!(o.verdict.action, Action::Allow);
    let o = drive(&p, req("GET", "/").header("user-agent", "evil-bot/7"));
    assert_block(&o, Reason::StaticDeny, 403);
    let o = drive(&p, req("GET", "/").header("user-agent", "evil-bot/7 extra"));
    assert_eq!(
        o.verdict.action,
        Action::Allow,
        "regex matches the whole value"
    );
}

fn tag_rule(name: &str, tags: &[&str], m: StaticMatchIr) -> StaticRuleIr {
    let mut r = static_rule(name, StaticAction::Tag, m);
    r.tags = tags.iter().map(|t| (*t).to_owned()).collect();
    r
}

#[test]
fn static_tag_rules_tag_requests_that_are_not_blocked() {
    let office = || StaticMatchIr {
        source_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
        ..StaticMatchIr::default()
    };
    let rules = || {
        vec![
            tag_rule("office", &["office", "trusted"], office()),
            tag_rule(
                "api",
                &["api", "office"],
                StaticMatchIr {
                    paths: vec![PathMatchIr {
                        r#type: PathMatchType::PathPrefix,
                        value: "/api".into(),
                    }],
                    ..StaticMatchIr::default()
                },
            ),
        ]
    };
    let p = policy(|ir| ir.static_rules = rules());
    let o = drive(&p, req("GET", "/other").ip("203.0.113.5"));
    assert_eq!(
        (o.verdict.action, o.verdict.reason),
        (Action::Tag, Reason::Allowed)
    );
    assert_eq!(o.verdict.tags, ["office", "trusted"]);
    let o = drive(&p, req("GET", "/api/items").ip("203.0.113.5"));
    assert_eq!(o.verdict.tags, ["office", "trusted", "api"], "deduplicated");
    let o = drive(&p, req("GET", "/other").ip("198.51.100.1"));
    assert_eq!((o.verdict.action, o.verdict.tags.len()), (Action::Allow, 0));

    let o = drive(
        &p,
        req("GET", "/other")
            .ip("203.0.113.5")
            .header("referer", SQLI),
    );
    assert_block(&o, Reason::SignatureScore, 403);
    assert!(o.verdict.tags.is_empty(), "a blocked request is not tagged");

    let monitor = policy(|ir| {
        ir.static_rules = rules();
        ir.mode = Mode::Monitor;
    });
    let o = drive(
        &monitor,
        req("GET", "/other")
            .ip("203.0.113.5")
            .header("referer", SQLI),
    );
    assert_eq!(
        (o.verdict.action, o.verdict.would_be),
        (Action::Log, Some(Action::Block))
    );
    assert_eq!(o.verdict.tags, ["office", "trusted"]);

    let with_allow = policy(|ir| {
        ir.static_rules = rules();
        ir.static_rules
            .push(static_rule("office-allow", StaticAction::Allow, office()));
        ir.static_rules.push(static_rule(
            "no-admin",
            StaticAction::Deny,
            StaticMatchIr {
                paths: vec![PathMatchIr {
                    r#type: PathMatchType::PathPrefix,
                    value: "/admin".into(),
                }],
                ..StaticMatchIr::default()
            },
        ));
    });
    let o = drive(
        &with_allow,
        req("GET", "/other")
            .ip("203.0.113.5")
            .header("referer", SQLI),
    );
    assert_eq!(o.verdict.action, Action::Tag, "allow skips signatures");
    assert_eq!(o.verdict.tags, ["office", "trusted"]);
    let o = drive(&with_allow, req("GET", "/admin").ip("203.0.113.5"));
    assert_block(&o, Reason::StaticDeny, 403);
    assert!(o.verdict.tags.is_empty());
}

#[test]
fn tag_rules_are_validated() {
    let mut ir = PolicyIr::with_defaults(Digest::sha256(b"rules"));
    ir.static_rules = vec![
        tag_rule("empty", &[], StaticMatchIr::default()),
        tag_rule("comma", &["a,b"], StaticMatchIr::default()),
        {
            let mut r = static_rule("deny", StaticAction::Deny, StaticMatchIr::default());
            r.tags = vec!["x".into()];
            r
        },
        tag_rule(
            "ok",
            &["team:orders", "v1.2/beta"],
            StaticMatchIr::default(),
        ),
    ];
    let pointers: Vec<String> = ir
        .validate()
        .into_iter()
        .filter(|d| d.is_error())
        .filter_map(|d| d.pointer)
        .collect();
    assert_eq!(
        pointers,
        [
            "/staticRules/0/tags",
            "/staticRules/1/tags",
            "/staticRules/2/tags"
        ]
    );
}

#[test]
fn static_allow_skips_signatures_but_not_protocol_checks_or_limits() {
    let p = policy(|ir| {
        ir.limits.max_headers = 5;
        ir.static_rules = vec![static_rule(
            "health",
            StaticAction::Allow,
            StaticMatchIr {
                source_cidrs: vec!["198.51.100.0/28".parse().unwrap()],
                ..StaticMatchIr::default()
            },
        )];
    });
    let path = format!("/healthz?id={}", SQLI.replace(' ', "%20"));
    let o = drive(&p, req("GET", &path).ip("198.51.100.3"));
    assert_eq!(o.verdict.action, Action::Allow, "{:?}", o.tx.findings());
    assert!(o.tx.inspection_skipped());
    assert_eq!(o.tx.static_rule(), Some("health"));
    let o = drive(&p, req("GET", &path).ip("198.51.100.200"));
    assert_block(&o, Reason::SignatureScore, 403);

    let o = drive(
        &p,
        req("POST", "/healthz")
            .ip("198.51.100.3")
            .header("content-length", "3")
            .header("content-length", "4"),
    );
    assert_block(&o, Reason::ProtocolViolation, 400);
    let mut r = req("GET", "/healthz").ip("198.51.100.3");
    for i in 0..6 {
        r = r.header(&format!("x-h{i}"), "v");
    }
    assert_block(&drive(&p, r), Reason::HeaderLimit, 431);
    let big = vec![b'a'; 2 * 1024 * 1024];
    let o = drive(
        &p,
        req("POST", "/healthz")
            .ip("198.51.100.3")
            .body("text/plain", &big),
    );
    assert_block(&o, Reason::BodyOversize, 413);
    let o = drive(
        &p,
        req("POST", "/healthz")
            .ip("198.51.100.3")
            .body("application/json", "{\"a\":"),
    );
    assert_block(&o, Reason::ParseError, 400);
    let o = drive(
        &p,
        req("POST", "/healthz")
            .ip("198.51.100.3")
            .body("application/json", format!(r#"{{"c":"{SQLI}"}}"#)),
    );
    assert_eq!(
        o.verdict.action,
        Action::Allow,
        "body signatures skipped too"
    );
}

fn patch(id: &str, stage: PatchStage, targets: &[&str], op: Operator) -> VirtualPatchIr {
    let mut rule = custom_rule(id, targets, op);
    rule.tags = vec!["virtual-patch".into()];
    VirtualPatchIr {
        id: id.into(),
        comment: "CVE-2026-00000 until the fix ships".into(),
        owner: Some("team-orders".into()),
        expires: None,
        stage,
        rule,
        scope: None,
    }
}

#[test]
fn virtual_patches() {
    let p = policy(|ir| {
        ir.virtual_patches = vec![
            patch(
                "vp-0042",
                PatchStage::Block,
                &["body.names"],
                Operator::Contains("constructor".into()),
            ),
            patch(
                "vp-0043",
                PatchStage::Block,
                &["headers.values:x-import-mode"],
                Operator::Eq("legacy".into()),
            ),
            patch(
                "vp-0044",
                PatchStage::Count,
                &["path.normalized"],
                Operator::BeginsWith("/api/old".into()),
            ),
        ];
    });
    let o = drive(
        &p,
        req("POST", "/api/upload").body("application/json", r#"{"a":{"constructor":1}}"#),
    );
    assert_block(&o, Reason::VirtualPatch, 403);
    assert_eq!(
        o.finding("vp-0042").field.as_deref(),
        Some("/a/constructor")
    );
    let o = drive(
        &p,
        req("POST", "/nowhere")
            .header("x-import-mode", "legacy")
            .body("application/json", "{}"),
    );
    assert!(
        !o.need_body,
        "patch decided at step 2, before routing and the body"
    );
    assert_block(&o, Reason::VirtualPatch, 403);
    let o = drive(&p, req("GET", "/api/old/thing"));
    assert_eq!((o.verdict.action, o.verdict.would_be), (Action::Log, None));
    assert!(!o.finding("vp-0044").counted);

    let expired = policy(|ir| {
        let mut vp = patch(
            "vp-old",
            PatchStage::Block,
            &["path.normalized"],
            Operator::BeginsWith("/".into()),
        );
        vp.expires = Some("2020-01-01T00:00:00Z".parse().unwrap());
        ir.virtual_patches = vec![vp];
    });
    assert!(
        expired
            .warnings
            .iter()
            .any(|d| d.code == "policy.patchExpired")
    );
    assert_eq!(
        drive(&expired, req("GET", "/x")).verdict.action,
        Action::Allow
    );
}

fn exclusion(f: impl FnOnce(&mut ExclusionIr)) -> ExclusionIr {
    let mut e = ExclusionIr {
        name: "notes".into(),
        comment: "notes legitimately contain SQL".into(),
        rule_ids: vec![],
        tags: vec![],
        operations: vec![],
        paths: vec![],
        fields: vec![],
    };
    f(&mut e);
    e
}

#[test]
fn exclusions_by_id_tag_family_and_field() {
    let body = format!(r#"{{"notes":"{SQLI}","other":"x"}}"#);
    let by_id = policy(|ir| {
        ir.exclusions = vec![exclusion(|e| {
            e.rule_ids = vec!["fw-100".into()];
            e.fields = vec!["/body/notes".into()];
        })];
    });
    let o = drive(
        &by_id,
        req("POST", "/other").body("application/json", &body),
    );
    assert_eq!(o.verdict.action, Action::Log, "{:?}", o.tx.findings());
    let f = o.finding("fw-100");
    assert_eq!(f.excluded_by.as_deref(), Some("exclusions/notes"));
    let other = format!(r#"{{"notes":"x","other":"{SQLI}"}}"#);
    let o = drive(
        &by_id,
        req("POST", "/other").body("application/json", &other),
    );
    assert_block(&o, Reason::SignatureScore, 403);

    let by_tag = policy(|ir| {
        ir.exclusions = vec![exclusion(|e| {
            e.tags = vec!["attack-sqli".into()];
            e.paths = vec!["/reports/*".into()];
        })];
    });
    let o = drive(
        &by_tag,
        req("POST", "/reports/q1").body("application/json", &body),
    );
    assert_eq!(o.verdict.action, Action::Log);
    let o = drive(
        &by_tag,
        req("POST", "/other").body("application/json", &body),
    );
    assert_block(&o, Reason::SignatureScore, 403);

    let by_template = policy(|ir| {
        ir.exclusions = vec![exclusion(|e| {
            e.rule_ids = vec!["fw-100".into()];
            e.paths = vec!["/orders/{id}/notes".into()];
        })];
    });
    for (path, excluded) in [
        ("/orders/7/notes", true),
        ("/orders/notes", false),
        ("/orders/7/8/notes", false),
        ("/orders/7/notes/9", false),
    ] {
        let o = drive(
            &by_template,
            req("POST", path).body("application/json", &body),
        );
        assert_eq!(
            o.finding("fw-100").excluded_by.is_some(),
            excluded,
            "{path}"
        );
    }

    let by_family_param = policy(|ir| {
        ir.exclusions = vec![exclusion(|e| {
            e.tags = vec!["family/sqli".into()];
            e.fields = vec!["id".into()];
        })];
    });
    let o = drive(
        &by_family_param,
        req("GET", &format!("/x?id={}", SQLI.replace(' ', "%20"))),
    );
    assert_eq!(o.verdict.action, Action::Log);
    assert_eq!(
        o.finding("fw-100").excluded_by.as_deref(),
        Some("exclusions/notes")
    );
    let o = drive(
        &by_family_param,
        req("GET", &format!("/x?other={}", SQLI.replace(' ', "%20"))),
    );
    assert_block(&o, Reason::SignatureScore, 403);

    let by_op = policy(|ir| {
        ir.exclusions = vec![exclusion(|e| {
            e.rule_ids = vec!["fw-100".into(), "no-such-rule".into()];
            e.operations = vec!["listItems".into()];
        })];
    });
    assert!(
        by_op
            .warnings
            .iter()
            .any(|d| d.code == "policy.exclusionUnknownRule")
    );
    let o = drive(
        &by_op,
        req("GET", &format!("/api/items?q={}", SQLI.replace(' ', "%20"))),
    );
    assert_eq!(o.verdict.action, Action::Log);
}

fn multipart(parts: &[(&str, &str)], boundary: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for (headers, body) in parts {
        out.extend_from_slice(format!("--{boundary}\r\n{headers}\r\n\r\n{body}\r\n").as_bytes());
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    out
}

const B: &str = "----fwBoundary7MA4YWxk";

fn mp_type() -> String {
    format!("multipart/form-data; boundary={B}")
}

#[test]
fn multipart_filenames_json_parts_and_schema() {
    let p = policy(|_| {});
    let body = multipart(
        &[
            ("Content-Disposition: form-data; name=\"note\"", "hello"),
            (
                "Content-Disposition: form-data; name=\"file\"; filename=\"../../etc/passwd\"\r\nContent-Type: application/octet-stream",
                "binary \u{1} data <script>",
            ),
        ],
        B,
    );
    let o = drive(&p, req("POST", "/api/upload").body(&mp_type(), &body));
    assert_block(&o, Reason::SignatureScore, 403);
    let f = o.finding("t-900");
    assert_eq!(
        (f.location, f.field.as_deref()),
        (Location::Body, Some("file"))
    );
    assert_eq!(
        o.tx.multipart_filenames(),
        &[("file".to_owned(), "../../etc/passwd".to_owned())]
    );
    assert!(
        o.rules().iter().all(|r| r != "fw-120"),
        "file content is not scanned"
    );

    let body = multipart(
        &[
            (
                "Content-Disposition: form-data; name=\"meta\"\r\nContent-Type: application/json",
                &format!(r#"{{"count":2,"q":"{SQLI}"}}"#),
            ),
            ("Content-Disposition: form-data; name=\"note\"", "fine"),
        ],
        B,
    );
    let (a, b) = body.split_at(body.len() / 2);
    let mut r = req("POST", "/api/upload").header("content-type", mp_type());
    r.end_of_stream = Some(false);
    r.chunks = vec![a.to_vec(), b.to_vec()];
    let o = drive(&p, r);
    assert_block(&o, Reason::SignatureScore, 403);
    assert_eq!(o.finding("fw-100").field.as_deref(), Some("/meta/q"));

    let body = multipart(
        &[(
            "Content-Disposition: form-data; name=\"meta\"\r\nContent-Type: application/json",
            r#"{"count":"many"}"#,
        )],
        B,
    );
    let o = drive(&p, req("POST", "/api/upload").body(&mp_type(), &body));
    assert_block(&o, Reason::OpenapiViolation, 403);
    assert!(
        o.tx.findings()
            .iter()
            .any(|f| f.class == Some(ViolationClass::BodySchema)
                && f.field.as_deref() == Some("/meta/count")),
        "{:?}",
        o.tx.findings()
    );

    let body = multipart(
        &[(
            "Content-Disposition: form-data; name=\"meta\"\r\nContent-Type: application/json",
            r#"{"count":1,"count":2}"#,
        )],
        B,
    );
    let o = drive(&p, req("POST", "/api/upload").body(&mp_type(), &body));
    assert_block(&o, Reason::ParseError, 400);

    let body = multipart(
        &[(
            "Content-Disposition: form-data; name=\"note\"\r\nX-Evil: 1",
            "ok",
        )],
        B,
    );
    let o = drive(&p, req("POST", "/api/upload").body(&mp_type(), &body));
    assert_block(&o, Reason::SignatureScore, 403);
    assert_eq!(o.finding("t-910").field.as_deref(), Some("note"));

    let body = multipart(
        &[(
            "Content-Disposition: form-data; name=\"note\"\r\nContent-Type: application/octet-stream",
            SQLI,
        )],
        B,
    );
    let o = drive(&p, req("POST", "/api/upload").body(&mp_type(), &body));
    assert_block(&o, Reason::SignatureScore, 403);
    assert_eq!(
        o.finding("fw-100").field.as_deref(),
        Some("/note"),
        "fields are scanned whatever their type"
    );
}

#[test]
fn multipart_limits_and_syntax() {
    let p = policy(|ir| {
        ir.limits.multipart.max_parts = 3;
        ir.limits.multipart.max_filename_bytes = 16;
        ir.limits.multipart.max_part_header_bytes = 256;
    });
    let cd = |n: usize| format!("Content-Disposition: form-data; name=\"p{n}\"");
    let names: Vec<String> = (0..4).map(cd).collect();
    let parts: Vec<(&str, &str)> = names.iter().map(|h| (h.as_str(), "v")).collect();
    let o = drive(&p, req("POST", "/x").body(&mp_type(), multipart(&parts, B)));
    assert_block(&o, Reason::LimitExceeded, 400);
    assert_eq!(o.tx.detail(), Some("multipart.parts"));

    let long =
        "Content-Disposition: form-data; name=\"f\"; filename=\"aaaaaaaaaaaaaaaaaaaaaaaa.txt\"";
    let o = drive(
        &p,
        req("POST", "/x").body(&mp_type(), multipart(&[(long, "x")], B)),
    );
    assert_eq!(o.tx.detail(), Some("multipart.filename"));

    let big = format!(
        "Content-Disposition: form-data; name=\"f\"\r\nX-Pad: {}",
        "a".repeat(300)
    );
    let o = drive(
        &p,
        req("POST", "/x").body(&mp_type(), multipart(&[(&big, "x")], B)),
    );
    assert_eq!(o.tx.detail(), Some("multipart.partHeaderBytes"));

    let nested = "Content-Disposition: form-data; name=\"f\"\r\nContent-Type: multipart/mixed; boundary=inner";
    let o = drive(
        &p,
        req("POST", "/x").body(&mp_type(), multipart(&[(nested, "x")], B)),
    );
    assert_block(&o, Reason::LimitExceeded, 400);
    assert_eq!(o.tx.detail(), Some("multipart.nested"));

    let dup = "Content-Disposition: form-data; name=\"a\"; name=\"b\"";
    let o = drive(
        &p,
        req("POST", "/x").body(&mp_type(), multipart(&[(dup, "x")], B)),
    );
    assert_block(&o, Reason::ParseError, 400);
    assert_eq!(o.tx.detail(), Some("multipart.disposition"));

    let mut unterminated = multipart(&[(names[0].as_str(), "v")], B);
    unterminated.truncate(unterminated.len() - 4);
    let o = drive(&p, req("POST", "/x").body(&mp_type(), unterminated));
    assert_eq!(o.tx.detail(), Some("multipart.unterminated"));

    let o = drive(
        &p,
        req("POST", "/x").body("multipart/form-data", multipart(&[], B)),
    );
    assert_eq!(o.tx.detail(), Some("multipart.boundary"));

    let ok = multipart(&[(names[0].as_str(), "v"), (names[1].as_str(), "w")], B);
    for split in [1, 5, B.len() + 3, ok.len() - 3] {
        let (a, b) = ok.split_at(split);
        let mut r = req("POST", "/x").header("content-type", mp_type());
        r.end_of_stream = Some(false);
        r.chunks = vec![a.to_vec(), b.to_vec()];
        let o = drive(&p, r);
        assert_eq!(
            o.verdict.action,
            Action::Allow,
            "split {split}: {:?}",
            o.tx.detail()
        );
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn raw_deflate(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn br(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut out, 4096, 9, 22);
        w.write_all(data).unwrap();
    }
    out
}

fn chunked(data: &[u8], size: usize) -> Vec<Vec<u8>> {
    data.chunks(size).map(<[u8]>::to_vec).collect()
}

fn compressed(enc: &str, data: Vec<u8>, chunk: usize) -> Req {
    let mut r = req("POST", "/other")
        .header("content-type", "application/json")
        .header("content-encoding", enc);
    r.end_of_stream = Some(false);
    r.chunks = chunked(&data, chunk);
    r
}

#[test]
fn compressed_bodies_are_inspected() {
    let p = policy(|_| {});
    let attack = format!(r#"{{"comment":"{SQLI}"}}"#);
    for (enc, data) in [
        ("gzip", gzip(attack.as_bytes())),
        ("x-gzip", gzip(attack.as_bytes())),
        ("deflate", zlib(attack.as_bytes())),
        ("deflate", raw_deflate(attack.as_bytes())),
        ("br", br(attack.as_bytes())),
    ] {
        for chunk in [1, 7, 4096] {
            let o = drive(&p, compressed(enc, data.clone(), chunk));
            assert_block(&o, Reason::SignatureScore, 403);
            assert_eq!(
                o.finding("fw-100").field.as_deref(),
                Some("/comment"),
                "{enc}"
            );
        }
    }
    let clean = r#"{"comment":"hello"}"#.as_bytes();
    for (enc, data) in [
        ("gzip", gzip(clean)),
        ("br", br(clean)),
        ("deflate", zlib(clean)),
    ] {
        let o = drive(&p, compressed(enc, data, 5));
        assert_eq!(
            o.verdict.action,
            Action::Allow,
            "{enc}: {:?}",
            o.tx.detail()
        );
    }
}

#[test]
fn decompression_bombs_and_corrupt_streams() {
    let p = policy(|ir| ir.body.max_body_bytes = 4 * 1024 * 1024);
    let zeros = vec![b' '; 9 * 1024 * 1024];
    let mut doc = b"[".to_vec();
    doc.extend_from_slice(&zeros);
    doc.extend_from_slice(b"]");
    for (enc, data) in [
        ("gzip", gzip(&doc)),
        ("br", br(&doc)),
        ("deflate", zlib(&doc)),
    ] {
        let o = drive(&p, compressed(enc, data, 16 * 1024));
        assert_eq!(o.verdict.action, Action::Block, "{enc}");
        assert_eq!(o.verdict.reason, Reason::LimitExceeded, "{enc}");
        assert!(
            matches!(
                o.tx.detail(),
                Some("body.decompressionRatio" | "body.decompressedTooLarge")
            ),
            "{enc}: {:?}",
            o.tx.detail()
        );
    }
    let lax = policy(|ir| {
        ir.body.max_body_bytes = 4 * 1024 * 1024;
        ir.body.decompression.max_ratio = 100_000;
        ir.body.decompression.max_bytes = 1024 * 1024;
    });
    let o = drive(&lax, compressed("gzip", gzip(&doc), 64 * 1024));
    assert_block(&o, Reason::LimitExceeded, 413);
    assert_eq!(o.tx.detail(), Some("body.decompressedTooLarge"));

    let good = gzip(r#"{"a":"b"}"#.as_bytes());
    let mut truncated = good.clone();
    truncated.truncate(good.len() - 4);
    let o = drive(&p, compressed("gzip", truncated, 3));
    assert_block(&o, Reason::ParseError, 400);
    assert_eq!(o.tx.detail(), Some("body.decompressionTruncated"));
    let mut corrupt = good.clone();
    let n = corrupt.len();
    corrupt[n - 6] ^= 0xff;
    let o = drive(&p, compressed("gzip", corrupt, 3));
    assert_block(&o, Reason::ParseError, 400);
    let mut trailing = good.clone();
    trailing.extend_from_slice(&good);
    let o = drive(&p, compressed("gzip", trailing, 5));
    assert_eq!(o.tx.detail(), Some("body.decompressionTrailingData"));
    let o = drive(
        &p,
        compressed("br", b"\xff\xff\xff\xffnot brotli".to_vec(), 4),
    );
    assert_block(&o, Reason::ParseError, 400);
    let o = drive(&p, compressed("zstd", good.clone(), 4));
    assert_eq!(o.tx.detail(), Some("body.encodingUnsupported"));
    let o = drive(&p, compressed("gzip, br", good.clone(), 4));
    assert_eq!(o.tx.detail(), Some("body.encodingUnsupported"));
}

#[test]
fn decompression_modes() {
    let attack = gzip(format!(r#"{{"comment":"{SQLI}"}}"#).as_bytes());
    let pass = policy(|ir| ir.body.decompression.mode = DecompressionMode::PassThrough);
    let o = drive(&pass, compressed("gzip", attack.clone(), 8));
    assert_eq!(o.verdict.action, Action::Log);
    assert!(o.tx.body_uninspected());
    let block = policy(|ir| ir.body.decompression.mode = DecompressionMode::Block);
    let o = drive(&block, compressed("gzip", attack, 8));
    assert_block(&o, Reason::ParseError, 400);
    assert_eq!(o.tx.detail(), Some("body.encodingBlocked"));
}

fn big_json(bytes: usize) -> String {
    let item = format!("\"{}\"", "a".repeat(1000));
    let n = bytes / (item.len() + 1) + 1;
    let mut s = String::from("[");
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&item);
    }
    s.push(']');
    s
}

#[test]
fn budget_exhaustion_follows_the_failure_mode() {
    let body = big_json(5 * 1024 * 1024);
    let closed = policy(|ir| {
        ir.body.max_body_bytes = 8 * 1024 * 1024;
        ir.timeouts.request_cpu_budget_ms = 1;
    });
    let o = drive(
        &closed,
        req("POST", "/other").body("application/json", &body),
    );
    assert_eq!(
        (o.verdict.action, o.verdict.reason, o.verdict.status),
        (Action::Block, Reason::BudgetExceeded, 503),
        "{:?}",
        o.tx.detail()
    );
    assert_eq!(o.tx.failure(), Some(Reason::BudgetExceeded));
    let open = policy(|ir| {
        ir.body.max_body_bytes = 8 * 1024 * 1024;
        ir.timeouts.request_cpu_budget_ms = 1;
        ir.failure_mode = FailureMode::FailOpen;
    });
    let o = drive(&open, req("POST", "/other").body("application/json", &body));
    assert_eq!(
        (o.verdict.action, o.verdict.reason),
        (Action::Log, Reason::BudgetExceeded)
    );
    let roomy = policy(|ir| {
        ir.body.max_body_bytes = 8 * 1024 * 1024;
        ir.timeouts.request_cpu_budget_ms = 10_000;
    });
    let o = drive(
        &roomy,
        req("POST", "/other").body("application/json", &body),
    );
    assert_eq!(o.verdict.action, Action::Allow, "{:?}", o.tx.detail());
    assert!(
        o.tx.budget_bytes() >= body.len() as u64,
        "validator work is charged"
    );
}

#[test]
fn monitor_mode_logs_would_be_blocks() {
    let p = policy(|ir| ir.mode = Mode::Monitor);
    let o = drive(
        &p,
        req("POST", "/other").body("application/json", format!(r#"{{"c":"{SQLI}"}}"#)),
    );
    assert_eq!(
        (o.verdict.action, o.verdict.would_be, o.verdict.reason),
        (Action::Log, Some(Action::Block), Reason::SignatureScore)
    );
    assert!(o.verdict.block.is_none());
    let p = policy(|ir| {
        ir.mode = Mode::Monitor;
        ir.static_rules = vec![static_rule(
            "deny-all",
            StaticAction::Deny,
            StaticMatchIr::default(),
        )];
    });
    let o = drive(&p, req("GET", "/"));
    assert_eq!(
        (o.verdict.action, o.verdict.would_be, o.verdict.reason),
        (Action::Log, Some(Action::Block), Reason::StaticDeny)
    );
    let p = policy(|ir| {
        ir.mode = Mode::Monitor;
        ir.body.max_body_bytes = 8 * 1024 * 1024;
        ir.timeouts.request_cpu_budget_ms = 1;
    });
    let o = drive(
        &p,
        req("POST", "/other").body("application/json", big_json(5 * 1024 * 1024)),
    );
    assert_eq!(
        (o.verdict.action, o.verdict.would_be, o.verdict.reason),
        (Action::Log, Some(Action::Block), Reason::BudgetExceeded)
    );
}

struct XmlEntityDetector;

struct CompiledXml {
    media: Vec<MediaRange>,
}

impl Detector for XmlEntityDetector {
    fn id(&self) -> &'static str {
        "xml-entity"
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(
        &self,
        _config: &serde_json::Value,
    ) -> Result<Box<dyn CompiledDetector>, CompileError> {
        Ok(Box::new(CompiledXml {
            media: vec![MediaRange::parse("application/xml").unwrap()],
        }))
    }
}

impl CompiledDetector for CompiledXml {
    fn media_types(&self) -> &[MediaRange] {
        &self.media
    }

    fn inspect_field(&self, _field: &FieldRef<'_>, _out: &mut Findings) {}

    fn inspect_body(
        &self,
        body: &[u8],
        ctx: &TxView<'_>,
        out: &mut Findings,
    ) -> Result<(), InspectError> {
        assert_eq!(ctx.method, b"POST");
        if body.windows(8).any(|w| w == b"<!ENTITY") {
            out.push(Finding {
                kind: FindingKind::Detector,
                rule: Some("xml-entity".into()),
                family: Some("generic".into()),
                paranoia: Some(1),
                class: None,
                keyword: None,
                score: 5,
                counted: true,
                location: Location::Body,
                field: None,
                transforms: vec![],
                excluded_by: None,
                severity: None,
                above_blocking_paranoia: false,
                match_meta: None,
            });
        }
        Ok(())
    }
}

#[test]
fn body_level_detector_plugins() {
    let mut s = setup();
    s.registry.detectors.push(Arc::new(XmlEntityDetector));
    let ext = ExtensionIr {
        plugin: "xml-entity".into(),
        version: 1,
        config: serde_json::Value::Null,
    };
    let digest = Digest::sha256(b"xml-entity-config");
    s.store.insert_extension(digest, ext);
    let p = s.compile(|ir| {
        ir.extensions = vec![ExtensionRef {
            plugin: "xml-entity".into(),
            digest,
        }]
    });
    assert_eq!(p.detectors.len(), 1);
    let xml =
        "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><a>&x;</a>";
    let o = drive(&p, req("POST", "/other").body("application/xml", xml));
    assert_block(&o, Reason::ParseError, 400);
    assert_eq!(o.tx.detail(), Some("xml.entityDeclaration"));
    let cdata =
        "<?xml version=\"1.0\"?><a><![CDATA[<!ENTITY x SYSTEM \"file:///etc/passwd\">]]></a>";
    let o = drive(&p, req("POST", "/other").body("application/xml", cdata));
    assert_block(&o, Reason::SignatureScore, 403);
    assert_eq!(o.finding("xml-entity").kind, FindingKind::Detector);
    let o = drive(
        &p,
        req("POST", "/other").body("application/xml", "<a>fine</a>"),
    );
    assert_eq!(o.verdict.action, Action::Allow);

    let missing = setup();
    let ir_err = {
        let mut store = missing.store;
        let rules = store.add_rule_set(base_rules()).unwrap();
        let mut ir = PolicyIr::with_defaults(rules);
        ir.extensions = vec![ExtensionRef {
            plugin: "nope".into(),
            digest,
        }];
        compile_policy(&ir, &store, &missing.registry, &CompileLimits::default()).unwrap_err()
    };
    assert!(ir_err.iter().any(|d| d.code == "dataplane.missingPlugin"));
}

#[test]
fn missing_rule_set_fails_compile() {
    let ir = PolicyIr::with_defaults(Digest::sha256(b"absent"));
    let err = compile_policy(
        &ir,
        &ObjectStore::new(),
        &PluginRegistry::new(),
        &CompileLimits::default(),
    )
    .unwrap_err();
    assert!(
        err.iter().any(|d| d.code == "policy.missingObject"
            && d.pointer.as_deref() == Some("/signatures/ruleSet"))
    );
}

#[test]
fn builtin_detectors_are_registered_without_a_registry() {
    let p = policy(|_| {});
    let set = p.signatures.rule_set().unwrap();
    assert!(
        set.rule("fw-100").is_some(),
        "detect: sqli compiled with the built-in detector"
    );
    assert!(p.signatures.len() >= 15);
    assert!(!p.warnings.iter().any(|d| d.code == "rule.unknownDetector"));
}

fn parity_rules() -> RuleSet {
    let rule = |id: &str, targets: &[&str], op: Operator| custom_rule(id, targets, op);
    RuleSet {
        name: "parity".into(),
        version: "1".into(),
        rules: vec![
            rule("p-raw-q", &["query.raw"], Operator::Contains("%27".into())),
            rule(
                "p-raw-u",
                &["uri.raw"],
                Operator::Contains("/%61dmin".into()),
            ),
            rule(
                "p-ip",
                &["client.ip"],
                Operator::IpMatch(vec!["198.51.100.0/24".into()]),
            ),
            rule(
                "p-sel",
                &["body.freeText:/tag"],
                Operator::Contains("evil".into()),
            ),
            rule("p-name", &["body.names:/tag"], Operator::Eq("tag".into())),
            rule(
                "p-split",
                &["query.values"],
                Operator::Contains("boom".into()),
            ),
            rule(
                "p-split.full",
                &["query.values"],
                Operator::Contains("boom".into()),
            ),
        ],
    }
}

fn parity_policy(f: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
    setup().compile_rules(parity_rules(), f)
}

#[test]
fn raw_query_and_request_target_are_rule_targets() {
    let p = parity_policy(|_| {});
    let o = drive(&p, req("GET", "/a/%61dmin/b?x=1%27%20or%201"));
    assert_eq!(o.rules(), vec!["p-raw-q", "p-raw-u"]);
    let q = o.finding("p-raw-q");
    assert_eq!((q.location, q.field.as_deref()), (Location::Query, None));
    let u = o.finding("p-raw-u");
    assert_eq!((u.location, u.field.as_deref()), (Location::Path, None));
    let o = drive(&p, req("GET", "/a/b?x=1'"));
    assert!(
        o.rules().is_empty(),
        "query.raw is undecoded: {:?}",
        o.rules()
    );
}

#[test]
fn client_ip_findings_use_the_client_ip_location() {
    let p = parity_policy(|_| {});
    let o = drive(&p, req("GET", "/").ip("198.51.100.7"));
    let f = o.finding("p-ip");
    assert_eq!((f.location, f.field.as_deref()), (Location::ClientIp, None));
    let o = drive(&p, req("GET", "/").ip("203.0.113.9"));
    assert!(o.rules().is_empty());
    let o = drive(&p, req("GET", "/"));
    assert!(o.rules().is_empty());
}

#[test]
fn form_and_multipart_fields_are_named_like_args() {
    let p = parity_policy(|_| {});
    let form = "application/x-www-form-urlencoded";
    let o = drive(
        &p,
        req("POST", "/f").body(form, "tag=ok&tag=evil&other=evil"),
    );
    let f = o.finding("p-sel");
    assert_eq!(
        (f.location, f.field.as_deref()),
        (Location::Body, Some("/tag")),
        "a repeated form field keeps its name"
    );
    assert_eq!(o.finding("p-name").field.as_deref(), Some("/tag"));
    let o = drive(&p, req("POST", "/f").body(form, "other=evil"));
    assert!(o.rules().is_empty(), "{:?}", o.rules());

    let body = multipart(
        &[
            ("Content-Disposition: form-data; name=\"tag\"", "fine"),
            ("Content-Disposition: form-data; name=\"tag\"", "evil"),
        ],
        B,
    );
    let o = drive(&p, req("POST", "/f").body(&mp_type(), &body));
    assert_eq!(o.finding("p-sel").field.as_deref(), Some("/tag"));

    let body = multipart(
        &[(
            "Content-Disposition: form-data; name=\"tag\"\r\nContent-Type: application/json",
            r#"{"x":"evil"}"#,
        )],
        B,
    );
    let o = drive(&p, req("POST", "/f").body(&mp_type(), &body));
    assert!(
        o.rules().iter().all(|r| r != "p-sel"),
        "JSON parts keep their pointers (/tag/x): {:?}",
        o.tx.findings()
    );

    let o = drive(
        &p,
        req("POST", "/f").body("application/json", r#"{"tag":["a","evil"]}"#),
    );
    assert!(
        o.rules().iter().all(|r| r != "p-sel"),
        "JSON arrays keep their indexes (/tag/1)"
    );
}

#[test]
fn rule_id_exclusions_and_disabled_ids_cover_split_rules() {
    let excluded = parity_policy(|ir| {
        ir.exclusions = vec![exclusion(|e| {
            e.rule_ids = vec!["p-split".into()];
            e.paths = vec!["/*".into()];
        })];
    });
    let o = drive(&excluded, req("GET", "/?x=boom"));
    assert_eq!(o.rules(), vec!["p-split", "p-split.full"]);
    assert!(
        o.tx.findings()
            .iter()
            .all(|f| f.excluded_by.as_deref() == Some("exclusions/notes")),
        "{:?}",
        o.tx.findings()
    );
    let only_full = parity_policy(|ir| {
        ir.exclusions = vec![exclusion(|e| {
            e.rule_ids = vec!["p-split.full".into()];
            e.paths = vec!["/*".into()];
        })];
    });
    let o = drive(&only_full, req("GET", "/?x=boom"));
    assert_eq!(o.finding("p-split").excluded_by, None);
    assert_eq!(
        o.finding("p-split.full").excluded_by.as_deref(),
        Some("exclusions/notes")
    );
    let disabled = parity_policy(|ir| {
        ir.signatures.disabled_rules = ["p-split".to_owned()].into();
    });
    let o = drive(&disabled, req("GET", "/?x=boom"));
    assert!(o.rules().is_empty(), "{:?}", o.rules());
}

fn round2_rules() -> RuleSet {
    let mut set = base_rules();
    set.rules.push(custom_rule(
        "r2-xname",
        &["body.names"],
        Operator::Contains("java.lang".into()),
    ));
    set.rules.push(custom_rule(
        "r2-file",
        &["multipart.filenames"],
        Operator::Contains("..\\".into()),
    ));
    set
}

fn round2_policy(f: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
    setup().compile_rules(round2_rules(), f)
}

fn count(o: &Outcome, rule: &str) -> usize {
    o.rules().iter().filter(|r| *r == rule).count()
}

#[test]
fn authority_is_fed_to_rules_as_host() {
    let mut set = base_rules();
    set.rules.push(custom_rule(
        "r2-host",
        &["headers.values:host"],
        Operator::Eq("api.example.com".into()),
    ));
    set.rules.push(custom_rule(
        "r2-hname",
        &["headers.names"],
        Operator::Eq("host".into()),
    ));
    let p = setup().compile_rules(set, |_| {});
    let o = drive(&p, req("GET", "/other"));
    assert_eq!(count(&o, "r2-host"), 1, "{:?}", o.tx.findings());
    assert_eq!(count(&o, "r2-hname"), 1);
    assert_eq!(
        o.finding("r2-host").location,
        Location::Header,
        "the authority is reported as the host header"
    );
    let o = drive(&p, req("GET", "/other").header("host", "api.example.com"));
    assert_eq!(count(&o, "r2-host"), 1);
    let o = drive(&p, req("GET", "/other").header("host", "evil.example.com"));
    assert_block(&o, Reason::ProtocolViolation, 400);
    assert_eq!(o.tx.detail(), Some("protocol.hostAuthorityMismatch"));
}

#[test]
fn form_decoding_problems_are_scored_and_fields_still_inspected() {
    let p = round2_policy(|_| {});
    let form = "application/x-www-form-urlencoded";
    let o = drive(&p, req("POST", "/other").body(form, "a=%zz&b=50%"));
    assert_eq!(o.verdict.action, Action::Log);
    assert_eq!(o.verdict.reason, Reason::ParseError);
    let f = o.finding("form.invalidEscape");
    assert_eq!(
        (f.kind, f.score, f.location, f.field.as_deref()),
        (FindingKind::Normalization, 3, Location::Body, Some("/a"))
    );
    assert_eq!(count(&o, "form.invalidEscape"), 1, "one finding per code");

    let o = drive(
        &p,
        req("POST", "/other").body(form, "x=%lbsod;&q=1%27%20OR%20%271%27%3D%271"),
    );
    assert_block(&o, Reason::SignatureScore, 403);
    assert!(o.rules().contains(&"fw-100".to_owned()), "{:?}", o.rules());
    assert_eq!(o.finding("fw-100").field.as_deref(), Some("/q"));

    let o = drive(
        &p,
        req("POST", "/other").body(form, "q=%ff%27%20OR%20%271%27%3D%271"),
    );
    assert!(o.rules().contains(&"form.invalidUtf8".to_owned()));
    assert!(o.rules().contains(&"fw-100".to_owned()), "{:?}", o.rules());

    let strict = round2_policy(|ir| ir.mode = Mode::Strict);
    let o = drive(&strict, req("POST", "/other").body(form, "a=%zz"));
    assert_block(&o, Reason::ParseError, 400);
    assert_eq!(o.tx.detail(), Some("form.invalidEscape"));
    let strict_norm = round2_policy(|ir| ir.normalization.strict = true);
    let o = drive(&strict_norm, req("POST", "/other").body(form, "a=%zz"));
    assert_block(&o, Reason::ParseError, 400);
}

#[test]
fn query_decoding_problems_are_scored() {
    let p = round2_policy(|_| {});
    let o = drive(&p, req("GET", "/other?x=%zz&y=1"));
    let f = o.finding("query.invalidEscape");
    assert_eq!(
        (f.score, f.location, f.field.as_deref()),
        (3, Location::Query, Some("x"))
    );
    assert_eq!(o.verdict.reason, Reason::ParseError);
    let o = drive(&p, req("GET", "/other?q=%zz1%27%20OR%20%271%27%3D%271"));
    assert!(o.rules().contains(&"fw-100".to_owned()), "{:?}", o.rules());
    let strict = round2_policy(|ir| ir.mode = Mode::Strict);
    let o = drive(&strict, req("GET", "/other?x=%zz"));
    assert_block(&o, Reason::ParseError, 400);
    assert_eq!(o.tx.detail(), Some("query.invalidEscape"));
}

#[test]
fn xml_text_and_attribute_values_reach_signatures() {
    let p = round2_policy(|_| {});
    let o = drive(
        &p,
        req("POST", "/other").body(
            "application/xml",
            "<?xml version=\"1.0\"?><r><a v=\"1&apos; OR &apos;1&apos;=&apos;1\">ok</a></r>",
        ),
    );
    assert_block(&o, Reason::SignatureScore, 403);
    assert_eq!(o.finding("fw-100").field.as_deref(), Some("/r/a/@v"));
    assert!(
        !o.rules().contains(&"t-920".to_owned()),
        "a parsed XML body is not scanned raw"
    );

    let o = drive(
        &p,
        req("POST", "/other").body("text/xml", format!("<r><t>{SQLI}</t></r>")),
    );
    assert_eq!(o.finding("fw-100").field.as_deref(), Some("/r/t"));

    let o = drive(
        &p,
        req("POST", "/other").body(
            "application/soap+xml",
            "<r><java.lang.Runtime java.lang.x=\"v\">fine</java.lang.Runtime></r>",
        ),
    );
    assert!(
        o.rules().is_empty(),
        "XML names are not body.names (CRS ARGS_NAMES): {:?}",
        o.rules()
    );
    assert!(
        o.tx.body_free_text()
            .names()
            .any(|n| n.value() == "java.lang.Runtime" && n.pointer() == "/r/java.lang.Runtime"),
        "names stay available in the free-text set"
    );
}

#[test]
fn xml_errors_limits_and_entities() {
    let p = round2_policy(|_| {});
    let o = drive(
        &p,
        req("POST", "/other").body("application/xml", format!("<r>{SQLI}")),
    );
    assert!(
        o.rules().contains(&"xml.syntax".to_owned()),
        "{:?}",
        o.rules()
    );
    assert!(
        o.rules().contains(&"t-920".to_owned()),
        "an ill-formed XML body is scanned raw: {:?}",
        o.rules()
    );
    let o = drive(
        &p,
        req("POST", "/other").body("application/xml; charset=utf-16", "<r>x</r>"),
    );
    assert!(o.rules().contains(&"xml.charset".to_owned()));

    let strict = round2_policy(|ir| ir.mode = Mode::Strict);
    let o = drive(
        &strict,
        req("POST", "/other").body("application/xml", "<r>"),
    );
    assert_block(&o, Reason::ParseError, 400);
    assert_eq!(o.tx.detail(), Some("xml.syntax"));

    let bomb = "<?xml version=\"1.0\"?><!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;&lol;\">]><lolz>&lol2;</lolz>";
    let o = drive(&p, req("POST", "/other").body("application/xml", bomb));
    assert_block(&o, Reason::ParseError, 400);
    assert_eq!(o.tx.detail(), Some("xml.entityDeclaration"));

    let deep = format!("{}{}", "<a>".repeat(40), "</a>".repeat(40));
    let o = drive(&p, req("POST", "/other").body("application/xml", deep));
    assert_block(&o, Reason::LimitExceeded, 400);
    assert_eq!(o.tx.detail(), Some("xml.depth"));
}

#[test]
fn multipart_filenames_keep_backslashes() {
    let p = round2_policy(|_| {});
    let body = multipart(
        &[(
            "Content-Disposition: form-data; name=\"file\"; filename=\"..\\1.7z\"",
            "data",
        )],
        B,
    );
    let o = drive(&p, req("POST", "/other").body(&mp_type(), &body));
    assert_eq!(o.tx.multipart_filenames()[0].1, "..\\1.7z");
    assert!(o.rules().contains(&"r2-file".to_owned()), "{:?}", o.rules());
}

/// A body detector that waits (no CPU) or spins (CPU) for a while, as a request evaluation
/// that is descheduled under contention or genuinely expensive.
#[derive(Clone, Copy)]
enum Stall {
    Sleep(std::time::Duration),
    Spin(std::time::Duration),
}

struct StallDetector(Stall);

struct CompiledStall {
    stall: Stall,
    media: Vec<MediaRange>,
}

impl Detector for StallDetector {
    fn id(&self) -> &'static str {
        "stall"
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(
        &self,
        _config: &serde_json::Value,
    ) -> Result<Box<dyn CompiledDetector>, CompileError> {
        Ok(Box::new(CompiledStall {
            stall: self.0,
            media: vec![MediaRange::parse("application/x-stall").unwrap()],
        }))
    }
}

impl CompiledDetector for CompiledStall {
    fn media_types(&self) -> &[MediaRange] {
        &self.media
    }

    fn inspect_field(&self, _field: &FieldRef<'_>, _out: &mut Findings) {}

    fn inspect_body(
        &self,
        _body: &[u8],
        _ctx: &TxView<'_>,
        _out: &mut Findings,
    ) -> Result<(), InspectError> {
        match self.stall {
            Stall::Sleep(d) => std::thread::sleep(d),
            Stall::Spin(d) => {
                // CPU time where it can be read: a busy machine gives less of it than wall time.
                let wall = Instant::now();
                let cpu = fastwaf_rules::clock::thread_cpu_time;
                let start = cpu();
                let spent = || match (cpu(), start) {
                    (Some(now), Some(start)) => now.saturating_sub(start),
                    _ => wall.elapsed(),
                };
                let mut x = 0u64;
                while spent() < d {
                    x = std::hint::black_box(x.wrapping_add(1));
                }
            }
        }
        Ok(())
    }
}

fn stall_policy(stall: Stall, budget_ms: u64) -> Arc<CompiledPolicy> {
    let mut s = setup();
    s.registry.detectors.push(Arc::new(StallDetector(stall)));
    let digest = Digest::sha256(b"stall-config");
    s.store.insert_extension(
        digest,
        ExtensionIr {
            plugin: "stall".into(),
            version: 1,
            config: serde_json::Value::Null,
        },
    );
    s.compile(|ir| {
        ir.extensions = vec![ExtensionRef {
            plugin: "stall".into(),
            digest,
        }];
        ir.timeouts.request_cpu_budget_ms = budget_ms;
    })
}

fn drive_stall(
    p: &Arc<CompiledPolicy>,
    wall_ceiling: Option<std::time::Duration>,
) -> (Verdict, Transaction) {
    let mut headers = HeaderList::new();
    headers.push("content-type", "application/x-stall");
    let head = RequestHead {
        method: b"POST",
        path_and_query: b"/other",
        authority: b"api.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: None,
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: false,
    };
    let mut tx = Transaction::new(p.clone(), meta());
    if let Some(c) = wall_ceiling {
        tx.set_wall_ceiling(c);
    }
    assert!(matches!(tx.on_request_headers(&head), Step::NeedBody));
    let Step::Done(v) = tx.on_request_body(BodyChunk {
        data: b"payload",
        end_of_stream: true,
        last_delivery: true,
    }) else {
        panic!("expected a verdict");
    };
    (v, tx)
}

#[test]
fn cpu_budget_counts_cpu_time_not_wall_time() {
    if fastwaf_rules::clock::thread_cpu_time().is_none() {
        return;
    }
    let ms = std::time::Duration::from_millis;
    let waits = stall_policy(Stall::Sleep(ms(120)), 30);
    let (v, tx) = drive_stall(&waits, None);
    assert!(
        v.action != Action::Block && v.reason != Reason::BudgetExceeded,
        "120 ms off the CPU under a 30 ms CPU budget: {v:?} {:?}",
        tx.detail()
    );
    assert!(tx.cpu_spent() < ms(30), "{:?}", tx.cpu_spent());

    let burns = stall_policy(Stall::Spin(ms(120)), 30);
    let (v, tx) = drive_stall(&burns, None);
    assert_eq!(
        (v.action, v.reason, v.status),
        (Action::Block, Reason::BudgetExceeded, 503)
    );
    assert_eq!(tx.detail(), Some("budget.exceeded"));
    assert!(tx.cpu_spent() >= ms(100), "{:?}", tx.cpu_spent());

    let (v, tx) = drive_stall(&waits, Some(ms(60)));
    assert_eq!(
        (v.action, v.reason),
        (Action::Block, Reason::BudgetExceeded),
        "the wall-clock ceiling stops an evaluation that makes no CPU progress"
    );
    assert_eq!(tx.detail(), Some("budget.wallClock"));
    let roomy = stall_policy(Stall::Sleep(ms(120)), 200);
    let (v, _) = drive_stall(&roomy, Some(ms(10)));
    assert_ne!(
        v.reason,
        Reason::BudgetExceeded,
        "the ceiling is never below the CPU budget (10 ms is raised to 200 ms)"
    );
}
