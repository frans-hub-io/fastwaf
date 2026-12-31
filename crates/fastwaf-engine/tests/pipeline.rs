//! Pipeline tests (contract §4.1, FW-R10..R13, ADR-08): a small policy and `ApiModel` built in
//! the test, driven through `Phases` from headers to body chunks to the verdict.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use fastwaf_core::{
    Action, AdapterKind, BindingResolution, BodyChunk, Digest, EngineHandle, FindingKind,
    GatewayKind, HeaderList, MediaRange, Mode, Phases, PluginRegistry, Reason, RequestHead,
    RequestId, Step, StreamEnd, TxMeta, UnmappedReason, Verdict, ViolationClass,
};
use fastwaf_engine::{
    CompileLimits, CompiledPolicy, Engine, NearLookup, ObjectStore, PolicySelection, PolicySource,
    Transaction, compile_policy,
};
use fastwaf_ir::{
    Additional, ApiModel, ApiSpec, ArrayC, FastwafExt, Format, JsonLiteral, Method, NumberC,
    NumericBound, ObjectC, Operation, OversizeAction, Param, ParamIn, PatternId, PolicyIr,
    RequestBodyIr, RuleSet, Schema, SchemaId, SchemaNode, SecurityReq, SecuritySchemeIr,
    ServerBinding, SpecVersion, StringC, Style, TypeSet, ViolationAction,
};

fn node(s: Schema) -> SchemaNode {
    SchemaNode::Schema(Box::new(s))
}

fn int(min: Option<&str>, max: Option<&str>) -> SchemaNode {
    node(Schema {
        types: TypeSet::INTEGER,
        number: Some(NumberC {
            minimum: min.map(|v| NumericBound {
                value: v.into(),
                exclusive: false,
            }),
            maximum: max.map(|v| NumericBound {
                value: v.into(),
                exclusive: false,
            }),
            multiple_of: None,
        }),
        ..Schema::default()
    })
}

fn string(c: StringC) -> SchemaNode {
    node(Schema {
        types: TypeSet::STRING,
        string: Some(c),
        ..Schema::default()
    })
}

fn param(name: &str, location: ParamIn, schema: u32, required: bool) -> Param {
    let style = match location {
        ParamIn::Path | ParamIn::Header => Style::Simple,
        _ => Style::Form,
    };
    Param {
        name: name.into(),
        location,
        required,
        style,
        explode: location == ParamIn::Query,
        schema: SchemaId(schema),
        allow_empty: false,
        allow_reserved: false,
    }
}

fn op(id: &str, method: Method, template: &str) -> Operation {
    Operation {
        id: id.into(),
        method,
        template: template.into(),
        params: Vec::new(),
        body: None,
        security: Vec::new(),
        ext: FastwafExt::default(),
    }
}

fn orders_spec() -> ApiSpec {
    let schemas = vec![
        node(Schema {
            types: TypeSet::OBJECT,
            object: Some(ObjectC {
                properties: [
                    ("id".to_owned(), SchemaId(1)),
                    ("qty".to_owned(), SchemaId(2)),
                    ("note".to_owned(), SchemaId(3)),
                    ("items".to_owned(), SchemaId(4)),
                ]
                .into(),
                required: ["qty".to_owned()].into(),
                additional: Additional::Deny,
                ..ObjectC::default()
            }),
            ..Schema::default()
        }),
        string(StringC {
            format: Some(Format::Uuid),
            ..StringC::default()
        }),
        int(Some("1"), Some("100")),
        string(StringC {
            max_len: Some(200),
            ..StringC::default()
        }),
        node(Schema {
            types: TypeSet::ARRAY,
            array: Some(ArrayC {
                items: Some(SchemaId(5)),
                ..ArrayC::default()
            }),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::OBJECT,
            object: Some(ObjectC {
                properties: [("sku".to_owned(), SchemaId(6))].into(),
                required: ["sku".to_owned()].into(),
                ..ObjectC::default()
            }),
            ..Schema::default()
        }),
        string(StringC {
            pattern: Some(PatternId(0)),
            ..StringC::default()
        }),
        int(None, None),
        int(Some("1"), Some("50")),
        node(Schema {
            types: TypeSet::STRING,
            enum_values: Some(vec![
                JsonLiteral::String("asc".into()),
                JsonLiteral::String("desc".into()),
            ]),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::ARRAY,
            array: Some(ArrayC {
                items: Some(SchemaId(7)),
                max_items: Some(3),
                ..ArrayC::default()
            }),
            ..Schema::default()
        }),
        string(StringC::default()),
        node(Schema {
            types: TypeSet::OBJECT,
            object: Some(ObjectC {
                properties: [
                    ("qty".to_owned(), SchemaId(2)),
                    ("note".to_owned(), SchemaId(3)),
                ]
                .into(),
                required: ["qty".to_owned()].into(),
                ..ObjectC::default()
            }),
            ..Schema::default()
        }),
    ];
    let mut get = op("getOrder", Method::Get, "/orders/{orderId}");
    get.params = vec![
        param("orderId", ParamIn::Path, 7, true),
        param("limit", ParamIn::Query, 8, false),
        param("sort", ParamIn::Query, 9, false),
        param("ids", ParamIn::Query, 10, false),
        param("x-trace", ParamIn::Header, 11, false),
    ];
    get.security = vec![vec![SecurityReq {
        scheme: "apiKey".into(),
    }]];
    let mut post = op("createOrder", Method::Post, "/orders");
    post.body = Some(RequestBodyIr {
        required: true,
        content: vec![
            (MediaRange::parse("application/json").unwrap(), SchemaId(0)),
            (
                MediaRange::parse("application/x-www-form-urlencoded").unwrap(),
                SchemaId(12),
            ),
        ],
    });
    let new = op("newOrderForm", Method::Get, "/orders/new");
    let mut quiet = op("monitorOnly", Method::Get, "/quiet/{n}");
    quiet.params = vec![param("n", ParamIn::Path, 7, true)];
    quiet.ext.mode = Some(Mode::Monitor);
    let mut small = op("small", Method::Post, "/small");
    small.ext.max_body = Some(16);
    ApiSpec {
        name: "orders".into(),
        source_digest: Digest::sha256(b"orders"),
        version: SpecVersion::Oas31,
        servers: vec![ServerBinding {
            hosts: vec!["api.example.com".into()],
            base_path: "/v1".into(),
            match_hosts: false,
        }],
        operations: vec![get, post, new, quiet, small],
        schemas,
        patterns: vec!["^[A-Z]-[0-9]+$".into()],
        security_schemes: vec![SecuritySchemeIr {
            name: "apiKey".into(),
            location: ParamIn::Header,
            key: "x-api-key".into(),
        }],
    }
}

fn shadow_spec() -> ApiSpec {
    let mut get = op("shadowGet", Method::Get, "/orders/{other}");
    get.params = vec![param("other", ParamIn::Path, 0, true)];
    ApiSpec {
        name: "shadow".into(),
        source_digest: Digest::sha256(b"shadow"),
        version: SpecVersion::Oas30,
        servers: vec![ServerBinding {
            hosts: vec![],
            base_path: "/v1".into(),
            match_hosts: false,
        }],
        operations: vec![get],
        schemas: vec![string(StringC::default())],
        patterns: vec![],
        security_schemes: vec![],
    }
}

fn policy_with(f: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
    let mut store = ObjectStore::new();
    let api = store
        .add_api_model(ApiModel {
            specs: vec![orders_spec(), shadow_spec()],
        })
        .unwrap();
    store.insert_rule_set(
        Digest::sha256(b"crs"),
        RuleSet {
            name: "crs".into(),
            version: "0".into(),
            rules: vec![],
        },
    );
    let mut ir = PolicyIr::with_defaults(Digest::sha256(b"crs"));
    ir.api = Some(api);
    f(&mut ir);
    Arc::new(
        compile_policy(
            &ir,
            &store,
            &PluginRegistry::new(),
            &CompileLimits::default(),
        )
        .expect("policy compiles"),
    )
}

fn meta() -> TxMeta {
    TxMeta {
        request_id: RequestId::parse(b"req-0001").unwrap(),
        adapter: AdapterKind::ExtProc,
        gateway: GatewayKind::EnvoyGateway,
        started: Instant::now(),
    }
}

struct Req<'a> {
    method: &'a str,
    path: &'a str,
    headers: Vec<(&'a str, String)>,
    body: Option<Vec<Vec<u8>>>,
    partial: bool,
}

fn req<'a>(method: &'a str, path: &'a str) -> Req<'a> {
    Req {
        method,
        path,
        headers: vec![("x-api-key", "k".into())],
        body: None,
        partial: false,
    }
}

impl<'a> Req<'a> {
    fn header(mut self, n: &'a str, v: &str) -> Self {
        self.headers.push((n, v.to_owned()));
        self
    }

    fn without_key(mut self) -> Self {
        self.headers.retain(|(n, _)| *n != "x-api-key");
        self
    }

    fn json(self, body: &str) -> Self {
        let len = body.len().to_string();
        let mut r = self
            .header("content-type", "application/json")
            .header("content-length", &len);
        r.body = Some(vec![body.as_bytes().to_vec()]);
        r
    }

    fn chunks(mut self, ct: &str, chunks: &[&[u8]]) -> Self {
        self.headers.push(("content-type", ct.to_owned()));
        self.headers.push(("transfer-encoding", "chunked".into()));
        self.body = Some(chunks.iter().map(|c| c.to_vec()).collect());
        self
    }
}

struct Outcome {
    verdict: Verdict,
    tx: Transaction,
    steps: Vec<&'static str>,
}

fn drive(policy: &Arc<CompiledPolicy>, r: Req<'_>) -> Outcome {
    let mut headers = HeaderList::new();
    for (n, v) in &r.headers {
        headers.push(n.to_string(), v.clone());
    }
    let content_length = headers.first(b"content-length");
    let end_of_stream = match content_length {
        Some(v) => v == b"0",
        None => headers.first(b"transfer-encoding").is_none(),
    };
    let head = RequestHead {
        method: r.method.as_bytes(),
        path_and_query: r.path.as_bytes(),
        authority: b"api.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: None,
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream,
    };
    let mut tx = Transaction::new(policy.clone(), meta());
    let mut steps = Vec::new();
    let mut step = tx.on_request_headers(&head);
    let chunks = r.body.unwrap_or_default();
    let n = chunks.len();
    for (i, c) in chunks.iter().enumerate() {
        match step {
            Step::NeedBody => steps.push("need_body"),
            _ => break,
        }
        let last = i + 1 == n;
        step = tx.on_request_body(BodyChunk {
            data: c,
            end_of_stream: last && !r.partial,
            last_delivery: last,
        });
    }
    let verdict = match step {
        Step::Done(v) => v,
        Step::NeedBody => panic!("engine still waits for the body"),
        _ => panic!("unexpected step"),
    };
    verdict.validate().expect("verdict invariants");
    Outcome { verdict, tx, steps }
}

fn classes(o: &Outcome) -> Vec<(ViolationClass, String, u32)> {
    o.tx.findings()
        .iter()
        .filter_map(|f| {
            f.class.map(|c| {
                (
                    c,
                    format!(
                        "{}:{}",
                        f.keyword.clone().unwrap_or_default(),
                        f.field.clone().unwrap_or_default()
                    ),
                    f.score,
                )
            })
        })
        .collect()
}

#[test]
fn compile_reports_route_conflict() {
    let p = policy_with(|_| {});
    assert!(
        p.warnings.iter().any(|d| d.code == "route.conflict"),
        "{:?}",
        p.warnings
    );
}

#[test]
fn passing_requests() {
    let p = policy_with(|_| {});
    let o = drive(
        &p,
        req("GET", "/v1/orders/42?limit=10&sort=asc&ids=1&ids=2"),
    );
    assert_eq!(o.verdict.action, Action::Allow, "{:?}", classes(&o));
    assert_eq!(o.tx.operation_id(), Some("getOrder"));
    let o = drive(&p, req("GET", "/v1/orders/new"));
    assert_eq!(
        o.tx.operation_id(),
        Some("newOrderForm"),
        "static before params"
    );
    let o = drive(&p, req("GET", "/v1/%6Frders/%34%32"));
    assert_eq!(
        o.tx.operation_id(),
        Some("getOrder"),
        "decoded once before matching"
    );
    assert_eq!(o.verdict.action, Action::Allow);
    let body = r#"{"id":"4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18","qty":3,"note":"leave at the door","items":[{"sku":"A-1"}]}"#;
    let o = drive(&p, req("POST", "/v1/orders").json(body));
    assert_eq!(o.verdict.action, Action::Allow, "{:?}", classes(&o));
    assert_eq!(o.steps, vec!["need_body"]);
    let free: Vec<(String, String)> =
        o.tx.body_free_text()
            .iter()
            .map(|f| (f.pointer(), f.value().to_owned()))
            .collect();
    assert_eq!(
        free,
        vec![("/note".to_owned(), "leave at the door".to_owned())]
    );
}

#[test]
fn enforce_known_violations_block() {
    let p = policy_with(|_| {});
    let o = drive(&p, req("GET", "/v1/orders/abc"));
    assert_eq!(o.verdict.action, Action::Block);
    assert_eq!(o.verdict.reason, Reason::OpenapiViolation);
    assert_eq!(o.verdict.status, 403);
    assert_eq!(
        classes(&o),
        vec![(ViolationClass::TypeMismatch, "type:orderId".into(), 5)]
    );
    let body = o.verdict.block.as_ref().unwrap().body.clone();
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("req-0001") && !text.contains("orderId"),
        "{text}"
    );

    let o = drive(
        &p,
        req(
            "GET",
            "/v1/orders/1?limit=51&sort=up&ids=1&ids=2&ids=3&ids=4",
        ),
    );
    assert_eq!(o.verdict.action, Action::Block);
    assert_eq!(
        classes(&o),
        vec![
            (ViolationClass::TypeMismatch, "maximum:limit".into(), 5),
            (ViolationClass::TypeMismatch, "enum:sort".into(), 0),
            (ViolationClass::TypeMismatch, "maxItems:ids".into(), 0),
        ],
        "each class scores once"
    );
    let o = drive(&p, req("GET", "/v1/orders/1?limit=1&limit=2"));
    assert_eq!(
        classes(&o),
        vec![(
            ViolationClass::TypeMismatch,
            "duplicateParameter:limit".into(),
            5
        )]
    );

    let o = drive(&p, req("GET", "/v1/orders/1").without_key());
    assert_eq!(
        classes(&o),
        vec![(ViolationClass::AuthMissing, "security:".into(), 5)]
    );
    assert_eq!(o.verdict.action, Action::Block);

    let o = drive(
        &p,
        req("POST", "/v1/orders").json(r#"{"qty":0,"items":[{"sku":"b"}],"x":1}"#),
    );
    assert_eq!(o.verdict.action, Action::Block);
    assert_eq!(
        classes(&o),
        vec![
            (ViolationClass::BodySchema, "minimum:/qty".into(), 5),
            (ViolationClass::BodySchema, "pattern:/items/0/sku".into(), 0),
            (
                ViolationClass::BodySchema,
                "additionalProperties:/x".into(),
                0
            ),
        ]
    );

    let o = drive(
        &p,
        req("POST", "/v1/orders").chunks("text/plain", &[b"hello"]),
    );
    assert_eq!(o.verdict.reason, Reason::ContentTypeMismatch);
    assert_eq!(o.verdict.action, Action::Block);

    let o = drive(&p, req("POST", "/v1/orders").header("content-length", "0"));
    assert_eq!(
        classes(&o),
        vec![(ViolationClass::RequiredMissing, "requestBody:".into(), 5)]
    );
}

#[test]
fn enforce_known_unknown_routes_and_params() {
    let p = policy_with(|_| {});
    let o = drive(&p, req("GET", "/v1/nothing/here"));
    assert_eq!(o.verdict.action, Action::Allow);
    assert!(o.tx.findings().is_empty());
    let o = drive(&p, req("DELETE", "/v1/orders/1"));
    assert_eq!(o.verdict.action, Action::Log, "known path, unknown method");
    assert_eq!(
        classes(&o),
        vec![(
            ViolationClass::UndefinedEndpoint,
            "method:/orders/{orderId}".into(),
            0
        )]
    );
    let o = drive(&p, req("GET", "/v1/orders/1?debug=1"));
    assert_eq!(o.verdict.action, Action::Log);
    assert_eq!(
        classes(&o),
        vec![(
            ViolationClass::UndefinedParameter,
            "undefined:debug".into(),
            0
        )]
    );
    assert!(o.tx.head_free_text().iter().any(|f| f.name == "debug"));
}

#[test]
fn strict_mode_blocks_unknown() {
    let p = policy_with(|ir| ir.mode = Mode::Strict);
    let o = drive(&p, req("GET", "/v1/nothing"));
    assert_eq!(o.verdict.action, Action::Block);
    assert_eq!(
        classes(&o),
        vec![(ViolationClass::UndefinedEndpoint, "operation:".into(), 5)]
    );
    let o = drive(&p, req("GET", "/v1/orders/1?debug=1"));
    assert_eq!(o.verdict.action, Action::Block);
    let o = drive(&p, req("GET", "/v1/orders/1?limit=3"));
    assert_eq!(o.verdict.action, Action::Allow);
}

#[test]
fn monitor_mode_never_blocks() {
    let p = policy_with(|ir| ir.mode = Mode::Monitor);
    let o = drive(&p, req("GET", "/v1/orders/abc"));
    assert_eq!(o.verdict.action, Action::Log);
    assert_eq!(o.verdict.would_be, Some(Action::Block));
    assert!(o.verdict.block.is_none());
    let o = drive(&p, req("GET", "/v1/nothing"));
    assert_eq!(o.verdict.action, Action::Log);
    assert_eq!(o.verdict.would_be, None);
    assert_eq!(
        classes(&o),
        vec![(ViolationClass::UndefinedEndpoint, "operation:".into(), 0)]
    );
    let o = drive(&p, req("POST", "/v1/orders").json(r#"{"qty":1,"qty":2}"#));
    assert_eq!(o.verdict.reason, Reason::ParseError);
    assert_eq!(o.verdict.action, Action::Log);
    assert_eq!(o.verdict.would_be, Some(Action::Block));

    let p = policy_with(|_| {});
    let o = drive(&p, req("GET", "/v1/quiet/abc"));
    assert_eq!(
        o.tx.mode(),
        Mode::Monitor,
        "x-fastwaf-mode on the operation"
    );
    assert_eq!(o.verdict.action, Action::Log);
    assert_eq!(o.verdict.would_be, Some(Action::Block));
}

#[test]
fn hard_reasons() {
    let p = policy_with(|_| {});
    let o = drive(&p, req("POST", "/v1/orders").json(r#"{"qty":1,"qty":2}"#));
    assert_eq!(
        (o.verdict.reason, o.verdict.status),
        (Reason::ParseError, 400)
    );
    assert_eq!(o.tx.detail(), Some("json.duplicateKey"));

    let o = drive(
        &p,
        req("POST", "/v1/orders").chunks("application/json", &[b"{\"qty\":", b"1"]),
    );
    assert_eq!(o.tx.detail(), Some("json.truncated"));
    assert_eq!(o.verdict.reason, Reason::ParseError);

    let deep = format!("{}1{}", "[".repeat(40), "]".repeat(40));
    let o = drive(&p, req("POST", "/v1/nothing").json(&deep));
    assert_eq!(
        (o.verdict.reason, o.verdict.status),
        (Reason::LimitExceeded, 400)
    );
    assert_eq!(o.tx.detail(), Some("json.depth"));

    let o = drive(&p, req("POST", "/v1/nothing").json("{\"a\":\"\\ud800\"}"));
    assert_eq!(
        o.verdict.reason,
        Reason::ParseError,
        "parse errors on unknown routes too"
    );

    let o = drive(
        &p,
        req("GET", "/v1/orders/1")
            .header("content-length", "1")
            .header("content-length", "1"),
    );
    assert_eq!(
        (o.verdict.reason, o.verdict.status),
        (Reason::ProtocolViolation, 400)
    );
    assert_eq!(o.tx.detail(), Some("protocol.duplicateContentLength"));

    let o = drive(
        &p,
        req("POST", "/v1/orders")
            .header("content-length", "5")
            .header("transfer-encoding", "chunked"),
    );
    assert_eq!(o.verdict.reason, Reason::ProtocolViolation);

    let big = "x".repeat(17_000);
    let o = drive(&p, req("GET", "/v1/orders/1").header("x-big", &big));
    assert_eq!(
        (o.verdict.reason, o.verdict.status),
        (Reason::HeaderLimit, 431)
    );

    let q: String = (0..1001).map(|i| format!("a{i}=1&")).collect();
    let path = format!("/v1/nothing?{q}");
    let o = drive(&p, req("GET", &path));
    assert_eq!(
        (o.verdict.reason, o.verdict.status),
        (Reason::LimitExceeded, 400)
    );

    let o = drive(
        &p,
        req("POST", "/v1/orders").chunks("application/json; charset=utf-7", &[b"{}"]),
    );
    assert_eq!(o.tx.detail(), Some("body.charset"));
}

#[test]
fn mixed_case_content_type_uses_the_json_parser() {
    let p = policy_with(|_| {});
    let o = drive(
        &p,
        req("POST", "/v1/orders").chunks("Application/JSON", &[br#"{"qty":"many"}"#]),
    );
    assert_eq!(
        classes(&o),
        vec![(ViolationClass::BodySchema, "type:/qty".into(), 5)]
    );
    let o = drive(
        &p,
        req("POST", "/v1/orders").chunks("APPLICATION/JSON", &[b"{'qty':1}"]),
    );
    assert_eq!(o.verdict.reason, Reason::ParseError);
}

#[test]
fn form_bodies_use_the_same_validator() {
    let p = policy_with(|_| {});
    let ct = "application/x-www-form-urlencoded";
    let o = drive(
        &p,
        req("POST", "/v1/orders").chunks(ct, &[b"qty=5&note=hi+there"]),
    );
    assert_eq!(o.verdict.action, Action::Allow, "{:?}", classes(&o));
    let free: Vec<String> =
        o.tx.body_free_text()
            .iter()
            .map(|f| f.value().to_owned())
            .collect();
    assert_eq!(free, vec!["hi there".to_owned()]);
    let o = drive(&p, req("POST", "/v1/orders").chunks(ct, &[b"qty=abc"]));
    assert_eq!(
        classes(&o),
        vec![(ViolationClass::BodySchema, "type:/qty".into(), 5)]
    );
    let o = drive(&p, req("POST", "/v1/orders").chunks(ct, &[b"note=x"]));
    assert_eq!(
        classes(&o),
        vec![(ViolationClass::BodySchema, "required:/qty".into(), 5)]
    );
    let o = drive(
        &p,
        req("POST", "/v1/orders").chunks(ct, &[b"qty=1&note=%zz"]),
    );
    assert_eq!(o.verdict.reason, Reason::ParseError);
}

#[test]
fn oversize_and_partial_bodies_adr08() {
    let p = policy_with(|_| {});
    let o = drive(
        &p,
        req("POST", "/v1/orders")
            .header("content-type", "application/json")
            .header("content-length", "2000000"),
    );
    assert_eq!(
        (o.verdict.reason, o.verdict.status),
        (Reason::BodyOversize, 413)
    );
    assert_eq!(o.tx.detail(), Some("body.contentLength"));

    let mut r = req("POST", "/v1/orders").chunks(
        "application/json",
        &[br#"{"qty":1,"note":"<a tail that never arrives"#],
    );
    r.partial = true;
    let o = drive(&p, r);
    assert_eq!(
        (o.verdict.reason, o.verdict.status),
        (Reason::BodyOversize, 413)
    );
    assert_eq!(o.tx.detail(), Some("body.partial"));

    let o = drive(
        &p,
        req("POST", "/v1/small").chunks("application/json", &[b"{\"a\":\"0123456789abcdef\"}"]),
    );
    assert_eq!(o.verdict.reason, Reason::BodyOversize, "x-fastwaf-max-body");

    let p = policy_with(|ir| ir.body.oversize_action = OversizeAction::AllowUninspected);
    let mut r = req("POST", "/v1/orders").chunks("application/json", &[br#"{"qty":1"#]);
    r.partial = true;
    let o = drive(&p, r);
    assert_eq!(o.verdict.action, Action::Log);
    assert_eq!(o.verdict.reason, Reason::BodyOversize);
    assert!(o.tx.body_uninspected());
}

#[test]
fn streamed_chunks() {
    let p = policy_with(|_| {});
    let body = br#"{"qty":7,"note":"split across chunks","items":[{"sku":"B-22"}]}"#;
    let parts: Vec<&[u8]> = body.chunks(5).collect();
    let o = drive(
        &p,
        req("POST", "/v1/orders").chunks("application/json", &parts),
    );
    assert_eq!(o.verdict.action, Action::Allow, "{:?}", classes(&o));
    assert_eq!(o.steps.len(), parts.len());
}

#[test]
fn path_normalization_modes() {
    let p = policy_with(|_| {});
    let o = drive(&p, req("GET", "/v1/nothing/%252e%252e/etc"));
    assert_eq!(o.verdict.action, Action::Log);
    assert!(
        o.tx.findings()
            .iter()
            .any(|f| f.kind == FindingKind::Normalization && f.score == 3)
    );
    let o = drive(&p, req("GET", "/v1/nothing/a%00b"));
    assert_eq!(o.verdict.action, Action::Block, "NUL scores 5");
    assert_eq!(o.verdict.reason, Reason::PathNormalization);
    let o = drive(&p, req("GET", "/v1/a%2Fb"));
    assert_eq!(
        o.verdict.action,
        Action::Allow,
        "%2F only counts in strict normalization"
    );

    let p = policy_with(|ir| ir.normalization.strict = true);
    for path in [
        "/v1/a%2Fb",
        "/v1/a%5Cb",
        "/v1/%252e",
        "/v1/%C0%AF",
        "/v1/%zz",
        "/v1/a%00",
    ] {
        let o = drive(&p, req("GET", path));
        assert_eq!(
            (o.verdict.reason, o.verdict.status),
            (Reason::PathNormalization, 400),
            "{path}"
        );
    }
    let o = drive(&p, req("GET", "/v1/orders/../orders/42"));
    assert_eq!(
        o.verdict.action,
        Action::Allow,
        "dot segments are normalized, not blocked"
    );
    assert_eq!(o.tx.operation_id(), Some("getOrder"));
}

#[test]
fn spike_finding_encoded_attack_path_is_normalized() {
    let p = policy_with(|_| {});
    let o = drive(&p, req("GET", "/%61ttack"));
    assert_eq!(o.tx.normalized_path().unwrap().canonical, "/attack");
}

struct OneSnapshot {
    policy: Arc<CompiledPolicy>,
}

impl PolicySource for OneSnapshot {
    fn select(&self, binding: &BindingResolution) -> PolicySelection {
        match binding {
            BindingResolution::Bound { .. } => PolicySelection::Policy(self.policy.clone()),
            BindingResolution::NoPolicy { .. } => PolicySelection::Allow,
            BindingResolution::Unmapped { .. } | BindingResolution::Refused { .. } => {
                PolicySelection::FailClosed
            }
        }
    }
}

#[test]
fn engine_handle_and_unmapped() {
    let snap = Arc::new(OneSnapshot {
        policy: policy_with(|_| {}),
    });
    let headers = HeaderList::new();
    let head = RequestHead {
        method: b"GET",
        path_and_query: b"/v1/orders/abc",
        authority: b"api.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: None,
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: true,
    };
    let mut tx = Engine.begin(
        snap.clone(),
        BindingResolution::Unmapped {
            reason: UnmappedReason::NotBound,
        },
        meta(),
    );
    match tx.on_request_headers(&head) {
        Step::Done(v) => {
            assert_eq!(
                (v.action, v.status, v.reason),
                (Action::Block, 503, Reason::Unmapped)
            );
        }
        _ => panic!("expected a verdict"),
    }
    let s = tx.finish(StreamEnd::Completed);
    assert_eq!(s.action, Action::Block);

    let mut tx = Engine.begin(
        snap,
        BindingResolution::Bound {
            key: fastwaf_core::BindingKey::Glue {
                namespace: "shop".into(),
                name: "orders".into(),
            },
            policy: Digest::sha256(b"x"),
        },
        meta(),
    );
    match tx.on_request_headers(&head) {
        Step::Done(v) => assert_eq!(v.reason, Reason::OpenapiViolation),
        _ => panic!("expected a verdict"),
    }
    assert!(matches!(
        tx.on_request_body(BodyChunk {
            data: b"x",
            end_of_stream: true,
            last_delivery: true
        }),
        Step::Continue
    ));
    let s = tx.finish(StreamEnd::Completed);
    assert_eq!(
        (s.action, s.reason),
        (Action::Block, Reason::OpenapiViolation)
    );
}

#[test]
fn missing_api_object_fails_compile() {
    let mut ir = PolicyIr::with_defaults(Digest::sha256(b"crs"));
    ir.api = Some(Digest::sha256(b"missing"));
    let err = compile_policy(
        &ir,
        &ObjectStore::new(),
        &PluginRegistry::new(),
        &CompileLimits::default(),
    )
    .unwrap_err();
    assert!(err.iter().any(|d| d.code == "policy.missingObject"));
}

#[test]
fn route_trie_bindings() {
    use fastwaf_engine::{CompiledApi, RouteLookup, schema::PatternLimits};
    let spec =
        |name: &str, hosts: Vec<&str>, base: &str, match_hosts: bool, ops: Vec<Operation>| {
            ApiSpec {
                name: name.into(),
                source_digest: Digest::sha256(name.as_bytes()),
                version: SpecVersion::Oas31,
                servers: vec![ServerBinding {
                    hosts: hosts.into_iter().map(str::to_owned).collect(),
                    base_path: base.into(),
                    match_hosts,
                }],
                operations: ops,
                schemas: vec![SchemaNode::True],
                patterns: vec![],
                security_schemes: vec![],
            }
        };
    let model = ApiModel {
        specs: vec![
            spec(
                "root",
                vec![],
                "/",
                false,
                vec![
                    op("catchAll", Method::Get, "/{a}/{b}"),
                    op("getUser", Method::Get, "/users/{id}"),
                    op("delUser", Method::Delete, "/users/{name}"),
                ],
            ),
            spec(
                "v2",
                vec![],
                "/v2/",
                false,
                vec![op("v2x", Method::Get, "/x")],
            ),
            spec(
                "admin",
                vec!["admin.example.com"],
                "/",
                true,
                vec![op("adminUsers", Method::Get, "/users/{id}")],
            ),
            spec(
                "wild",
                vec!["{tenant}.tenants.example.com"],
                "/",
                true,
                vec![op("tenant", Method::Get, "/t")],
            ),
        ],
    };
    let mut diags = Vec::new();
    let api = CompiledApi::compile(
        &model,
        PatternLimits {
            size_limit: 1 << 20,
            dfa_size_limit: 2 << 20,
        },
        &mut diags,
    );
    assert!(diags.is_empty(), "{diags:?}");
    let id = |m: &str, host: &str, path: &str| match api.route(m.as_bytes(), host.as_bytes(), path)
    {
        RouteLookup::Matched {
            operation,
            path_params,
        } => Some((api.operations[operation].id.clone(), path_params)),
        RouteLookup::NotFound => None,
    };
    assert_eq!(
        id("GET", "api.example.com", "/v2/x").map(|x| x.0),
        Some("v2x".into()),
        "longer base path first"
    );
    assert_eq!(
        id("GET", "api.example.com", "/v2/y").map(|x| x.0),
        Some("catchAll".into())
    );
    assert_eq!(
        id("GET", "admin.example.com:8443", "/users/7").map(|x| x.0),
        Some("adminUsers".into())
    );
    assert_eq!(
        id("DELETE", "api.example.com", "/users/bob"),
        Some(("delUser".into(), vec![("name".into(), "bob".into())])),
        "same shape, other method, own parameter names"
    );
    assert_eq!(
        id("GET", "api.example.com", "/users/a%2Fb"),
        Some(("getUser".into(), vec![("id".into(), "a%2Fb".into())])),
        "an encoded slash stays inside one segment"
    );
    assert_eq!(
        id("GET", "acme.tenants.example.com", "/t").map(|x| x.0),
        Some("tenant".into())
    );
    assert_eq!(id("GET", "tenants.example.com", "/t"), None);
    assert_eq!(id("PROPFIND", "api.example.com", "/users/1"), None);
}

#[test]
fn violation_actions_override_the_mode_per_class() {
    let p = policy_with(|ir| {
        ir.violation_actions = BTreeMap::from([
            (ViolationClass::UndefinedParameter, ViolationAction::Block),
            (ViolationClass::UndefinedEndpoint, ViolationAction::Block),
            (ViolationClass::TypeMismatch, ViolationAction::Log),
            (ViolationClass::AuthMissing, ViolationAction::Ignore),
            (ViolationClass::ContentType, ViolationAction::Block),
        ]);
        ir.violation_scores.undefined_parameter = 0;
    });
    let o = drive(&p, req("GET", "/v1/orders/1?debug=1"));
    assert_eq!(o.verdict.action, Action::Block, "{:?}", classes(&o));
    assert_eq!(o.verdict.reason, Reason::OpenapiViolation);
    assert_eq!(o.tx.detail(), Some("openapi.violationAction"));
    let o = drive(&p, req("GET", "/v1/nothing/here"));
    assert_eq!(
        o.verdict.action,
        Action::Block,
        "block applies even where enforce-known does not treat the class as a violation"
    );
    assert_eq!(
        classes(&o),
        vec![(ViolationClass::UndefinedEndpoint, "operation:".into(), 5)]
    );
    let o = drive(&p, req("GET", "/v1/orders/abc"));
    assert_eq!(o.verdict.action, Action::Log);
    assert_eq!(
        classes(&o),
        vec![(ViolationClass::TypeMismatch, "type:orderId".into(), 0)]
    );
    let o = drive(&p, req("GET", "/v1/orders/1").without_key());
    assert_eq!(o.verdict.action, Action::Allow);
    assert!(classes(&o).is_empty());
    let o = drive(
        &p,
        req("POST", "/v1/orders").chunks("text/plain", &[b"hello"]),
    );
    assert_eq!(o.verdict.action, Action::Block);
    assert_eq!(o.verdict.reason, Reason::ContentTypeMismatch);

    let p = policy_with(|ir| {
        ir.mode = Mode::Monitor;
        ir.violation_actions =
            BTreeMap::from([(ViolationClass::UndefinedEndpoint, ViolationAction::Block)]);
    });
    let o = drive(&p, req("GET", "/v1/nothing"));
    assert_eq!(o.verdict.action, Action::Log, "monitor never blocks");
    assert_eq!(o.verdict.would_be, Some(Action::Block));
}

const BAD_ORDER: &str = r#"{"qty":-5,"admin":true}"#;

#[test]
fn a_path_that_resembles_a_declared_one_is_validated() {
    let p = policy_with(|_| {});
    let loose = (
        ViolationClass::UndefinedEndpoint,
        "loosePath:/orders".to_owned(),
        0,
    );
    for path in [
        "/v1/orders/",
        "/v1/ORDERS",
        "/V1/Orders/",
        "/v1/orders;x=1",
        "/v1;a=b/orders;x=1/",
        "/v1/;x/orders",
        "/v1/orders.json",
        "/v1/orders.XML/",
        "/v1/orders.do",
        "/v1/orders/.",
        "/v1/%4Frders",
    ] {
        let o = drive(&p, req("POST", path).json(BAD_ORDER));
        assert_eq!(o.verdict.action, Action::Block, "{path}");
        assert_eq!(o.verdict.reason, Reason::OpenapiViolation, "{path}");
        assert_eq!(o.tx.operation_id(), Some("createOrder"), "{path}");
        assert_eq!(classes(&o)[0], loose, "{path}");
        let o = drive(&p, req("POST", path).json(r#"{"qty":5}"#));
        assert_eq!(o.verdict.action, Action::Log, "{path}");
        assert_eq!(classes(&o), std::slice::from_ref(&loose), "{path}");
    }
    // The exact path has no such record.
    let o = drive(&p, req("POST", "/v1/orders").json(r#"{"qty":5}"#));
    assert_eq!(o.verdict.action, Action::Allow);
    // Other paths are not declared.
    for path in [
        "/v1/ordersx",
        "/v1/orders//x/y",
        "/v2/orders",
        "/v1/orders.verylongsuffix",
        "/v1/.json",
        "/",
        "/;a",
    ] {
        let o = drive(&p, req("POST", path).json(BAD_ORDER));
        assert_eq!(o.verdict.action, Action::Allow, "{path}");
        assert_eq!(o.tx.operation_id(), None, "{path}");
    }
}

#[test]
fn values_of_a_loose_path_keep_their_case() {
    let p = policy_with(|_| {});
    let o = drive(&p, req("GET", "/v1/Orders/42/"));
    assert_eq!(o.verdict.action, Action::Log, "{:?}", classes(&o));
    assert_eq!(o.tx.operation_id(), Some("getOrder"));
    let o = drive(&p, req("GET", "/v1/Orders/abC;v=1"));
    assert_eq!(o.verdict.action, Action::Block);
    let api = p.api.as_ref().unwrap();
    let near = |m: &str, path: &str| api.near(m.as_bytes(), b"api.example.com", path);
    let NearLookup::Operation { path_params, .. } = near("GET", "/v1/Orders/aB%2FcD;v=1/") else {
        panic!("no operation")
    };
    assert_eq!(path_params, [("orderId".to_owned(), "aB%2FcD".to_owned())]);
}

#[test]
fn only_known_formats_are_ignored_for_methods_that_read() {
    let p = policy_with(|_| {});
    let o = drive(&p, req("GET", "/v1/Orders/new.json"));
    assert_eq!(o.tx.operation_id(), Some("getOrder"), "a parameter first");
    let mut store = ObjectStore::new();
    let mut spec = orders_spec();
    spec.operations = vec![op("status", Method::Get, "/status")];
    let digest = store.add_api_model(ApiModel { specs: vec![spec] }).unwrap();
    store.insert_rule_set(
        Digest::sha256(b"crs"),
        RuleSet {
            name: "crs".into(),
            version: "0".into(),
            rules: vec![],
        },
    );
    let mut ir = PolicyIr::with_defaults(Digest::sha256(b"crs"));
    ir.api = Some(digest);
    let p = compile_policy(
        &ir,
        &store,
        &PluginRegistry::new(),
        &CompileLimits::default(),
    )
    .map(Arc::new)
    .unwrap();
    let id = |path: &str| {
        drive(&p, req("GET", path))
            .tx
            .operation_id()
            .map(str::to_owned)
    };
    assert_eq!(id("/v1/status.json").as_deref(), Some("status"));
    assert_eq!(id("/v1/status.css"), None);
    assert_eq!(id("/v1/status.html"), None);
}

#[test]
fn a_loose_path_relaxes_nothing() {
    let p = policy_with(|_| {});
    let o = drive(&p, req("GET", "/v1/QUIET/abc"));
    assert_eq!(o.tx.operation_id(), Some("monitorOnly"));
    assert_eq!(o.tx.mode(), Mode::EnforceKnown);
    assert_eq!(o.verdict.action, Action::Block);
    let o = drive(
        &p,
        req("POST", "/v1/SMALL").json(r#"{"a":"0123456789abcdef"}"#),
    );
    assert_eq!(
        o.verdict.reason,
        Reason::BodyOversize,
        "a lower limit stays"
    );
}

#[test]
fn the_record_of_a_loose_path_never_counts() {
    let mut spec = orders_spec();
    spec.operations[2].ext.mode = Some(Mode::Strict);
    let mut store = ObjectStore::new();
    let digest = store.add_api_model(ApiModel { specs: vec![spec] }).unwrap();
    store.insert_rule_set(
        Digest::sha256(b"crs"),
        RuleSet {
            name: "crs".into(),
            version: "0".into(),
            rules: vec![],
        },
    );
    let mut ir = PolicyIr::with_defaults(Digest::sha256(b"crs"));
    ir.api = Some(digest);
    let limits = CompileLimits::default();
    let p = Arc::new(compile_policy(&ir, &store, &PluginRegistry::new(), &limits).unwrap());
    let o = drive(&p, req("GET", "/v1/ORDERS/new;v=1"));
    assert_eq!(o.tx.operation_id(), Some("newOrderForm"));
    assert_eq!(o.tx.mode(), Mode::Strict);
    assert_eq!(o.verdict.action, Action::Log, "{:?}", classes(&o));
    assert_eq!(classes(&o)[0].2, 0);
    let o = drive(&p, req("GET", "/v1/ORDERS/new;v=1?x=1"));
    assert_eq!(o.verdict.action, Action::Block, "the operation is strict");
}

#[test]
fn loose_paths_and_methods_per_mode() {
    let strict = policy_with(|ir| ir.mode = Mode::Strict);
    let refuse = policy_with(|ir| {
        ir.violation_actions =
            BTreeMap::from([(ViolationClass::UndefinedEndpoint, ViolationAction::Block)])
    });
    for p in [&strict, &refuse] {
        for (m, path) in [("POST", "/v1/orders/"), ("PUT", "/v1/orders")] {
            let o = drive(p, req(m, path).json(r#"{"qty":5}"#));
            assert_eq!(o.verdict.action, Action::Block, "{m} {path}");
            assert_eq!(
                classes(&o)[0],
                (ViolationClass::UndefinedEndpoint, "operation:".into(), 5)
            );
            assert_eq!(o.tx.operation_id(), None);
        }
    }
    let monitor = policy_with(|ir| ir.mode = Mode::Monitor);
    let o = drive(&monitor, req("POST", "/v1/Orders").json(BAD_ORDER));
    assert_eq!(o.verdict.would_be, Some(Action::Block));

    let p = policy_with(|_| {});
    for (m, path, template) in [
        ("PUT", "/v1/orders", "/orders"),
        ("PATCH", "/v1/ORDERS/", "/orders"),
        ("PUT", "/v1/orders/abc", "/orders/{orderId}"),
    ] {
        let o = drive(&p, req(m, path));
        assert_eq!(o.verdict.action, Action::Log, "{m} {path}");
        assert_eq!(
            classes(&o),
            [(
                ViolationClass::UndefinedEndpoint,
                format!("method:{template}"),
                0
            )]
        );
    }
    let preflight = req("OPTIONS", "/v1/orders").header("access-control-request-method", "POST");
    for quiet in [preflight, req("HEAD", "/v1/orders/abc")] {
        let o = drive(&p, quiet);
        assert_eq!(o.verdict.action, Action::Allow);
        assert!(classes(&o).is_empty());
    }
}

#[test]
fn a_body_that_the_operation_does_not_declare() {
    let body = r#"{"qty":1}"#;
    let record = |score| {
        vec![(
            ViolationClass::UndefinedParameter,
            "requestBody:".to_owned(),
            score,
        )]
    };
    let p = policy_with(|_| {});
    let o = drive(&p, req("GET", "/v1/orders/new").json(body));
    assert_eq!((o.verdict.action, classes(&o)), (Action::Log, record(0)));
    let strict = policy_with(|ir| ir.mode = Mode::Strict);
    let o = drive(&strict, req("GET", "/v1/orders/new").json(body));
    assert_eq!((o.verdict.action, classes(&o)), (Action::Block, record(5)));
    let o = drive(
        &strict,
        req("GET", "/v1/orders/new").chunks("application/x-www-form-urlencoded", &[b"a=b"]),
    );
    assert_eq!((o.verdict.action, classes(&o)), (Action::Block, record(5)));
    // An empty body is no body.
    let o = drive(
        &strict,
        req("GET", "/v1/orders/new").chunks("application/json", &[b""]),
    );
    assert_eq!(o.verdict.action, Action::Allow, "{:?}", classes(&o));
    let o = drive(
        &strict,
        req("GET", "/v1/orders/new").header("content-length", "0"),
    );
    assert_eq!(o.verdict.action, Action::Allow);
}

#[test]
fn spellings_of_an_integer() {
    let p = policy_with(|_| {});
    let path = |n: &str| {
        drive(&p, req("GET", &format!("/v1/orders/{n}")))
            .verdict
            .action
    };
    for n in [
        "1",
        "-1",
        "1.0",
        "1e3",
        "1E+3",
        "10e-1",
        "1e308",
        "99999999999999999999999",
    ] {
        assert_eq!(path(n), Action::Allow, "{n}");
    }
    let long = "9".repeat(400);
    assert_eq!(path(&long), Action::Allow);
    for n in [
        "1e400",
        "-1e400",
        "1.5E999999999",
        "1.5",
        "15e-1",
        "0x1",
        "+1",
        "1e",
        " 1",
    ] {
        assert_eq!(path(n), Action::Block, "{n}");
    }
    let body = |n: &str| {
        drive(
            &p,
            req("POST", "/v1/orders").json(&format!(r#"{{"qty":{n}}}"#)),
        )
    };
    assert_eq!(body("1e1").verdict.action, Action::Allow);
    let o = body("1e400");
    assert_eq!(o.verdict.action, Action::Block);
    assert!(classes(&o)[0].1.starts_with("type:"), "{:?}", classes(&o));
}
