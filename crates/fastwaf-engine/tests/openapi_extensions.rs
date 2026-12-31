//! `x-fastwaf-*` OpenAPI extensions end to end (FW-R55): an OpenAPI document imported by
//! `fastwaf-openapi`, compiled into a policy and driven through `Phases`.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use fastwaf_core::{
    Action, AdapterKind, BodyChunk, GatewayKind, HardContext, HeaderList, Location, Phases,
    PluginRegistry, RateLimitIr, RateLimitKey, Reason, RequestHead, RequestId, Step, TxMeta,
    Verdict, ViolationClass,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::{ApiModel, PolicyIr, StaticAction, StaticMatchIr, StaticRuleIr};
use fastwaf_openapi::{ImportOptions, import};
use fastwaf_rules::{BASE_RULES_YAML, LoadLimits, load_rule_set_yaml};

const SQLI: &str = "1' OR '1'='1";
const SQLI_Q: &str = "1%27%20OR%20%271%27%3D%271";

const SPEC: &str = r#"
openapi: 3.1.0
info: {title: extensions, version: "1"}
servers: [{url: "https://api.example.com/v1"}]
paths:
  /notes:
    post:
      operationId: createNote
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                body: {type: string, x-fastwaf-skip-signatures: true}
                title: {type: string}
                count: {type: integer, x-fastwaf-skip-signatures: true}
                meta:
                  type: object
                  x-fastwaf-skip-signatures: true
                  properties:
                    inner: {type: string}
                lines:
                  type: array
                  x-fastwaf-skip-signatures: true
                  items: {type: string}
                nested:
                  type: object
                  properties:
                    text: {type: string, x-fastwaf-skip-signatures: true}
                    other: {type: string}
  /search:
    get:
      operationId: search
      parameters:
        - {name: q, in: query, schema: {type: string}, x-fastwaf-skip-signatures: true}
        - {name: term, in: query, schema: {type: string}}
        - {name: n, in: query, schema: {type: integer}, x-fastwaf-skip-signatures: true}
        - {name: referer, in: header, schema: {type: string}, x-fastwaf-skip-signatures: true}
        - {name: user-agent, in: header, schema: {type: string}}
        - {name: pref, in: cookie, schema: {type: string}, x-fastwaf-skip-signatures: true}
        - {name: sid, in: cookie, schema: {type: string}}
  /items/{id}:
    get:
      operationId: getItem
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}, x-fastwaf-skip-signatures: true}
  /login:
    post:
      operationId: login
      x-fastwaf-rate-limit: login
      responses: {"204": {description: ok}}
  /logout:
    post:
      operationId: logout
      x-fastwaf-rate-limit: login
      responses: {"204": {description: ok}}
  /status:
    get:
      operationId: status
      x-fastwaf-rate-limit: nowhere
      responses: {"200": {description: ok}}
  /uploads:
    post:
      operationId: upload
      x-fastwaf-max-body: 1Ki
      requestBody:
        content:
          application/json:
            schema: {type: object}
  /legacy:
    get:
      operationId: legacy
      x-fastwaf-mode: Monitor
      parameters:
        - {name: term, in: query, schema: {type: string}}
  /tokens:
    post:
      operationId: createToken
      x-fastwaf-sensitive: true
      parameters:
        - {name: term, in: query, schema: {type: string}}
  /cards:
    post:
      operationId: addCard
      parameters:
        - {name: user-agent, in: header, schema: {type: string}, x-fastwaf-sensitive: true}
        - {name: referer, in: header, schema: {type: string}}
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                card: {type: string, x-fastwaf-sensitive: true}
                note: {type: string}
"#;

fn api_model() -> ApiModel {
    let imported = import(SPEC.as_bytes(), &ImportOptions::new("extensions")).expect("imports");
    ApiModel {
        specs: vec![imported.spec],
    }
}

fn policy_with(f: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
    policy_with_rules(Vec::new(), f)
}

fn policy_with_rules(
    extra: Vec<fastwaf_ir::RuleIr>,
    f: impl FnOnce(&mut PolicyIr),
) -> Arc<CompiledPolicy> {
    let mut set = load_rule_set_yaml(BASE_RULES_YAML.as_bytes(), &LoadLimits::default())
        .unwrap()
        .rule_set;
    set.rules.extend(extra);
    let mut store = ObjectStore::new();
    let rules = store.add_rule_set(set).unwrap();
    let api = store.add_api_model(api_model()).unwrap();
    let mut ir = PolicyIr::with_defaults(rules);
    ir.api = Some(api);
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

fn policy() -> Arc<CompiledPolicy> {
    policy_with(|_| {})
}

struct Req {
    method: &'static str,
    target: String,
    headers: Vec<(String, Vec<u8>)>,
    ip: Option<IpAddr>,
    body: Option<Vec<u8>>,
    capture: usize,
}

fn req(method: &'static str, target: &str) -> Req {
    Req {
        method,
        target: target.to_owned(),
        headers: Vec::new(),
        ip: None,
        body: None,
        capture: 0,
    }
}

impl Req {
    fn header(mut self, n: &str, v: &str) -> Self {
        self.headers.push((n.to_owned(), v.as_bytes().to_vec()));
        self
    }

    fn ip(mut self, ip: &str) -> Self {
        self.ip = Some(ip.parse().unwrap());
        self
    }

    fn json(self, body: &str) -> Self {
        let mut r = self
            .header("content-type", "application/json")
            .header("content-length", &body.len().to_string());
        r.body = Some(body.as_bytes().to_vec());
        r
    }

    fn capture(mut self, bytes: usize) -> Self {
        self.capture = bytes;
        self
    }
}

fn drive(policy: &Arc<CompiledPolicy>, r: Req) -> (Verdict, Transaction) {
    let mut headers = HeaderList::new();
    for (n, v) in &r.headers {
        headers.push(n.clone(), v.clone());
    }
    let head = RequestHead {
        method: r.method.as_bytes(),
        path_and_query: r.target.as_bytes(),
        authority: b"api.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: r.ip,
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: r.body.is_none(),
    };
    let meta = TxMeta {
        request_id: RequestId::parse(b"req-ext-0001").unwrap(),
        adapter: AdapterKind::ExtProc,
        gateway: GatewayKind::EnvoyGateway,
        started: Instant::now(),
    };
    let mut tx = Transaction::new(policy.clone(), meta);
    tx.set_capture(r.capture);
    let mut step = tx.on_request_headers(&head);
    if let (Step::NeedBody, Some(body)) = (&step, &r.body) {
        step = tx.on_request_body(BodyChunk {
            data: body,
            end_of_stream: true,
            last_delivery: true,
        });
    }
    let Step::Done(v) = step else {
        panic!("request not decided");
    };
    v.validate().expect("verdict invariants");
    (v, tx)
}

fn signature_fields(tx: &Transaction) -> Vec<(Location, String)> {
    tx.findings()
        .iter()
        .filter(|f| f.rule.as_deref() == Some("fw-100"))
        .map(|f| (f.location, f.field.clone().unwrap_or_default()))
        .collect()
}

fn has_class(tx: &Transaction, class: ViolationClass) -> bool {
    tx.findings().iter().any(|f| f.class == Some(class))
}

fn esc(s: &str) -> String {
    s.replace('\'', "\\u0027")
}

#[test]
fn skip_signatures_on_a_property_skips_only_that_field() {
    let p = policy();
    let body = format!(r#"{{"body":"{}","title":"hello"}}"#, esc(SQLI));
    let (v, tx) = drive(&p, req("POST", "/v1/notes").json(&body));
    assert_eq!(v.action, Action::Allow, "{:?}", tx.findings());
    assert!(signature_fields(&tx).is_empty());

    let body = format!(r#"{{"body":"hello","title":"{}"}}"#, esc(SQLI));
    let (v, tx) = drive(&p, req("POST", "/v1/notes").json(&body));
    assert_eq!(
        (v.action, v.reason),
        (Action::Block, Reason::SignatureScore)
    );
    assert_eq!(
        signature_fields(&tx),
        [(Location::Body, "/title".to_owned())]
    );
}

#[test]
fn skip_signatures_keeps_schema_validation() {
    let p = policy();
    let body = format!(r#"{{"count":"{}"}}"#, esc(SQLI));
    let (v, tx) = drive(&p, req("POST", "/v1/notes").json(&body));
    assert!(signature_fields(&tx).is_empty(), "{:?}", tx.findings());
    assert!(has_class(&tx, ViolationClass::BodySchema));
    assert_eq!(
        (v.action, v.reason),
        (Action::Block, Reason::OpenapiViolation)
    );
}

#[test]
fn skip_signatures_covers_nested_objects_and_arrays() {
    let p = policy();
    let attack = esc(SQLI);
    let body = format!(
        r#"{{"meta":{{"inner":"{attack}","{attack}":"x"}},"lines":["ok","{attack}"],"nested":{{"text":"{attack}"}}}}"#
    );
    let (v, tx) = drive(&p, req("POST", "/v1/notes").json(&body));
    assert!(signature_fields(&tx).is_empty(), "{:?}", tx.findings());
    assert!(
        !has_class(&tx, ViolationClass::BodySchema),
        "{:?}",
        tx.findings()
    );
    assert_eq!(v.action, Action::Allow);

    let body = format!(r#"{{"nested":{{"text":"ok","other":"{attack}"}}}}"#);
    let (v, tx) = drive(&p, req("POST", "/v1/notes").json(&body));
    assert_eq!(v.action, Action::Block);
    assert_eq!(
        signature_fields(&tx),
        [(Location::Body, "/nested/other".to_owned())]
    );
}

#[test]
fn skip_signatures_on_query_header_and_cookie_parameters() {
    let p = policy();
    let (v, tx) = drive(
        &p,
        req("GET", &format!("/v1/search?q={SQLI_Q}&term=shoes"))
            .header("referer", SQLI)
            .header("cookie", &format!("pref={SQLI_Q}")),
    );
    assert_eq!(v.action, Action::Allow, "{:?}", tx.findings());
    assert!(signature_fields(&tx).is_empty());

    let (v, tx) = drive(&p, req("GET", &format!("/v1/search?q=shoes&term={SQLI_Q}")));
    assert_eq!(v.action, Action::Block);
    assert_eq!(
        signature_fields(&tx),
        [(Location::Query, "term".to_owned())]
    );
    let (_, tx) = drive(&p, req("GET", "/v1/search").header("user-agent", SQLI));
    assert_eq!(
        signature_fields(&tx),
        [(Location::Header, "user-agent".to_owned())]
    );
    let (_, tx) = drive(
        &p,
        req("GET", "/v1/search").header("cookie", &format!("sid={SQLI_Q}")),
    );
    assert_eq!(
        signature_fields(&tx),
        [(Location::Cookie, "sid".to_owned())]
    );

    let (v, tx) = drive(&p, req("GET", &format!("/v1/search?n={SQLI_Q}")));
    assert!(signature_fields(&tx).is_empty());
    assert!(has_class(&tx, ViolationClass::TypeMismatch));
    assert_eq!(v.action, Action::Block, "the schema still applies");
}

#[test]
fn skip_signatures_on_a_path_parameter_warns_and_the_path_is_still_inspected() {
    let imported = import(SPEC.as_bytes(), &ImportOptions::new("extensions")).unwrap();
    assert!(imported.diagnostics.iter().any(|d| {
        d.code == "spec.extensionInvalid"
            && d.pointer.as_deref()
                == Some("/paths/~1items~1{id}/get/parameters/0/x-fastwaf-skip-signatures")
    }));
    let path_rule = custom_rule("t-path", "path.segments", "sqli");
    let p = policy_with_rules(vec![path_rule], |_| {});
    let (v, tx) = drive(&p, req("GET", &format!("/v1/items/{SQLI_Q}")));
    assert_eq!(v.action, Action::Block, "{:?}", tx.findings());
}

fn custom_rule(id: &str, target: &str, detect: &str) -> fastwaf_ir::RuleIr {
    fastwaf_ir::RuleIr {
        id: id.into(),
        family: fastwaf_ir::Family::Custom,
        paranoia: 1,
        severity: fastwaf_ir::RuleSeverity::Critical,
        targets: vec![target.into()],
        transforms: vec!["urlDecodeUni".into()],
        r#match: fastwaf_ir::MatchIr {
            op: fastwaf_ir::Operator::Detect(detect.into()),
            prefilter: vec![],
        },
        tags: vec![],
        engine: Default::default(),
    }
}

#[test]
fn skip_signatures_does_not_hide_values_from_virtual_patches() {
    let p = policy_with(|ir| {
        let mut rule = custom_rule("vp-1", "body.freeText", "sqli");
        rule.transforms = vec![];
        rule.r#match.op = fastwaf_ir::Operator::Contains("legacy-exploit".into());
        rule.tags = vec!["virtual-patch".into()];
        ir.virtual_patches = vec![fastwaf_ir::VirtualPatchIr {
            id: "vp-1".into(),
            comment: "CVE-2026-00000 until the fix ships".into(),
            owner: None,
            expires: None,
            stage: fastwaf_ir::PatchStage::Block,
            rule,
            scope: None,
        }];
    });
    let (v, _) = drive(
        &p,
        req("POST", "/v1/notes").json(r#"{"body":"legacy-exploit"}"#),
    );
    assert_eq!((v.action, v.reason), (Action::Block, Reason::VirtualPatch));
}

fn login_limits(ir: &mut PolicyIr) {
    ir.rate_limits.push(RateLimitIr {
        name: "login".into(),
        key: RateLimitKey::ClientIp,
        requests: 2,
        period_ms: 60_000,
        burst: 2,
    });
}

fn retry_after(v: &Verdict) -> Option<u64> {
    v.block.as_ref()?.headers.iter().find_map(|h| {
        (h.name.as_ref() == b"retry-after")
            .then(|| std::str::from_utf8(&h.value).unwrap().parse().unwrap())
    })
}

#[test]
fn rate_limit_counts_per_operation_and_client() {
    let p = policy_with(login_limits);
    let ip = "198.51.100.10";
    for i in 0..2 {
        let (v, _) = drive(&p, req("POST", "/v1/login").ip(ip));
        assert_eq!(v.action, Action::Allow, "request {i}");
    }
    let (v, tx) = drive(&p, req("POST", "/v1/login").ip(ip));
    assert_eq!(
        (v.action, v.reason, v.status),
        (Action::Block, Reason::RateLimited, 429)
    );
    assert!(retry_after(&v).is_some_and(|s| (29..=30).contains(&s)));
    assert_eq!(tx.detail(), Some("rateLimit.exceeded"));
    let Some(HardContext::RateLimit(c)) = tx.hard_context() else {
        panic!("no hard context");
    };
    assert_eq!((c.name.as_str(), c.limit, c.observed), ("login", 2, 3));

    let (v, _) = drive(&p, req("POST", "/v1/logout").ip(ip));
    assert_eq!(v.action, Action::Allow, "each operation counts on its own");
    let (v, _) = drive(&p, req("POST", "/v1/login").ip("198.51.100.11"));
    assert_eq!(v.action, Action::Allow, "another client");
    for _ in 0..5 {
        let (v, _) = drive(&p, req("GET", "/v1/search?term=x").ip(ip));
        assert_eq!(
            v.action,
            Action::Allow,
            "a named limit is not a policy-wide limit"
        );
    }
}

#[test]
fn policy_and_operation_limits_both_apply() {
    let p = policy_with(|ir| {
        login_limits(ir);
        ir.rate_limits.push(RateLimitIr {
            name: "per-client".into(),
            key: RateLimitKey::ClientIp,
            requests: 3,
            period_ms: 60_000,
            burst: 3,
        });
    });
    let ip = "198.51.100.20";
    drive(&p, req("POST", "/v1/login").ip(ip));
    drive(&p, req("POST", "/v1/login").ip(ip));
    let (v, tx) = drive(&p, req("POST", "/v1/login").ip(ip));
    assert_eq!(v.reason, Reason::RateLimited);
    let Some(HardContext::RateLimit(c)) = tx.hard_context() else {
        panic!("no hard context");
    };
    assert_eq!(c.name, "login", "the operation limit refused first");
    let (v, tx) = drive(&p, req("POST", "/v1/logout").ip(ip));
    assert_eq!(v.reason, Reason::RateLimited);
    let Some(HardContext::RateLimit(c)) = tx.hard_context() else {
        panic!("no hard context");
    };
    assert_eq!(
        c.name, "per-client",
        "the policy limit refuses before routing"
    );
}

#[test]
fn rate_limit_applies_after_a_static_allow_and_in_monitor_mode() {
    let p = policy_with(|ir| {
        login_limits(ir);
        ir.static_rules.push(StaticRuleIr {
            name: "office".into(),
            action: StaticAction::Allow,
            comment: "office network".into(),
            tags: Vec::new(),
            r#match: StaticMatchIr {
                source_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
                ..StaticMatchIr::default()
            },
        });
    });
    let ip = "203.0.113.5";
    drive(&p, req("POST", "/v1/login").ip(ip));
    drive(&p, req("POST", "/v1/login").ip(ip));
    let (v, _) = drive(&p, req("POST", "/v1/login").ip(ip));
    assert_eq!((v.action, v.status), (Action::Block, 429));

    let p = policy_with(|ir| {
        login_limits(ir);
        ir.mode = fastwaf_core::Mode::Monitor;
    });
    let ip = "198.51.100.30";
    drive(&p, req("POST", "/v1/login").ip(ip));
    drive(&p, req("POST", "/v1/login").ip(ip));
    let (v, _) = drive(&p, req("POST", "/v1/login").ip(ip));
    assert_eq!(
        (v.action, v.would_be, v.reason),
        (Action::Log, Some(Action::Block), Reason::RateLimited)
    );
}

#[test]
fn rate_limit_name_not_in_the_policy_warns() {
    let p = policy_with(login_limits);
    let w: Vec<&str> = p
        .warnings
        .iter()
        .filter(|d| d.code == "policy.rateLimitUnknown")
        .map(|d| d.message.as_str())
        .collect();
    assert_eq!(w.len(), 1, "{:?}", p.warnings);
    assert!(w[0].contains("status") && w[0].contains("nowhere"), "{w:?}");
    for _ in 0..5 {
        let (v, _) = drive(&p, req("GET", "/v1/status").ip("198.51.100.40"));
        assert_eq!(v.action, Action::Allow);
    }
}

#[test]
fn max_body_applies_per_operation() {
    let p = policy();
    let big = format!(r#"{{"data":"{}"}}"#, "a".repeat(2048));
    let (v, tx) = drive(&p, req("POST", "/v1/uploads").json(&big));
    assert_eq!(
        (v.action, v.reason, v.status),
        (Action::Block, Reason::BodyOversize, 413),
        "{:?}",
        tx.detail()
    );
    let (v, _) = drive(&p, req("POST", "/v1/uploads").json(r#"{"data":"small"}"#));
    assert_eq!(v.action, Action::Allow);
    let big_note = format!(r#"{{"title":"{}"}}"#, "a".repeat(2048));
    let (v, _) = drive(&p, req("POST", "/v1/notes").json(&big_note));
    assert_eq!(
        v.action,
        Action::Allow,
        "other operations keep the policy limit"
    );
}

#[test]
fn mode_applies_per_operation() {
    let p = policy();
    let (v, _) = drive(&p, req("GET", &format!("/v1/legacy?term={SQLI_Q}")));
    assert_eq!((v.action, v.would_be), (Action::Log, Some(Action::Block)));
    let (v, _) = drive(&p, req("GET", &format!("/v1/search?term={SQLI_Q}")));
    assert_eq!(v.action, Action::Block);
}

#[test]
fn sensitive_fields_keep_no_payload_snippet() {
    let p = policy();
    let snippet = |tx: &Transaction, loc: Location, field: &str| {
        let f = tx
            .findings()
            .iter()
            .find(|f| {
                f.rule.as_deref() == Some("fw-100")
                    && f.location == loc
                    && f.field.as_deref() == Some(field)
            })
            .unwrap_or_else(|| panic!("no finding in {field}: {:?}", tx.findings()));
        f.match_meta.as_ref().is_some_and(|m| m.snippet.is_some())
    };
    let post = |field: &str| {
        let body = format!(r#"{{"{field}":"{}"}}"#, esc(SQLI));
        let (v, tx) = drive(&p, req("POST", "/v1/cards").json(&body).capture(64));
        assert_eq!(v.action, Action::Block);
        tx
    };
    assert!(
        !snippet(&post("card"), Location::Body, "/card"),
        "sensitive"
    );
    assert!(snippet(&post("note"), Location::Body, "/note"));
    let head = |name: &str| {
        let (v, tx) = drive(&p, req("POST", "/v1/cards").header(name, SQLI).capture(64));
        assert_eq!(v.action, Action::Block);
        tx
    };
    assert!(
        !snippet(&head("user-agent"), Location::Header, "user-agent"),
        "sensitive"
    );
    assert!(snippet(&head("referer"), Location::Header, "referer"));
}

#[test]
fn sensitive_operation_keeps_no_payload_snippet() {
    let p = policy();
    let (v, tx) = drive(
        &p,
        req("POST", &format!("/v1/tokens?term={SQLI_Q}"))
            .header("referer", SQLI)
            .capture(64),
    );
    assert_eq!(v.action, Action::Block);
    let sig: Vec<_> = tx
        .findings()
        .iter()
        .filter(|f| f.rule.as_deref() == Some("fw-100"))
        .collect();
    assert!(!sig.is_empty());
    assert!(
        sig.iter()
            .all(|f| f.match_meta.as_ref().is_some_and(|m| m.snippet.is_none()))
    );
}

#[test]
fn every_value_of_a_repeated_declared_query_parameter_is_scanned() {
    let once = format!("/v1/search?term={SQLI_Q}");
    let twice = format!("/v1/search?term=x&term={SQLI_Q}");
    let p = policy();
    let (v, tx) = drive(&p, req("GET", &twice));
    assert_eq!(v.action, Action::Block);
    assert!(has_class(&tx, ViolationClass::TypeMismatch));
    assert!(
        signature_fields(&tx).contains(&(Location::Query, "term".to_owned())),
        "{:?}",
        tx.findings()
    );
    let p = policy_with(|ir| ir.signatures.threshold = 10);
    let (v1, tx1) = drive(&p, req("GET", &once));
    let (v2, tx2) = drive(&p, req("GET", &twice));
    assert_eq!(v1.action, Action::Log);
    assert_eq!(v2.action, Action::Block, "violation and signature add up");
    assert!(v2.score > v1.score);
    assert_eq!(signature_fields(&tx1), signature_fields(&tx2));
    let p = policy_with(|ir| {
        ir.violation_actions.insert(
            ViolationClass::TypeMismatch,
            fastwaf_ir::ViolationAction::Log,
        );
    });
    let (v, tx) = drive(&p, req("GET", &twice));
    assert_eq!(v.action, Action::Block, "{:?}", tx.findings());
    let (v, tx) = drive(&p, req("GET", &format!("/v1/search?q=x&q={SQLI_Q}")));
    assert!(
        signature_fields(&tx).is_empty(),
        "a parameter that skips signatures stays skipped: {:?} {:?}",
        v,
        tx.findings()
    );
}

fn assets_allow(ir: &mut PolicyIr) {
    ir.static_rules.push(StaticRuleIr {
        name: "assets".into(),
        action: StaticAction::Allow,
        comment: "static assets".into(),
        tags: Vec::new(),
        r#match: StaticMatchIr {
            paths: vec![fastwaf_ir::PathMatchIr {
                r#type: fastwaf_ir::PathMatchType::PathPrefix,
                value: "/assets".into(),
            }],
            ..StaticMatchIr::default()
        },
    });
}

#[test]
fn relaxations_do_not_apply_to_paths_fastwaf_resolved_itself() {
    let p = policy_with(assets_allow);
    let (v, tx) = drive(&p, req("GET", &format!("/assets/x?term={SQLI_Q}")));
    assert!(tx.inspection_skipped());
    assert_eq!(v.action, Action::Allow);
    for t in [
        format!("/v1/search/%2e%2e/%2e%2e/assets/x?term={SQLI_Q}"),
        format!("/v1/search/.%2e/.%2e/assets/x?term={SQLI_Q}"),
        format!("/v1/search/x/../../../assets/x?term={SQLI_Q}"),
        format!("//assets/x?term={SQLI_Q}"),
        format!("/x/../assets/x?term={SQLI_Q}"),
    ] {
        let (v, tx) = drive(&p, req("GET", &t));
        assert!(!tx.inspection_skipped(), "{t}");
        assert_eq!(v.action, Action::Block, "{t}");
    }
    let p = policy();
    for t in [
        format!("/v1/items/%2e%2e/legacy?term={SQLI_Q}"),
        format!("/v1//legacy?term={SQLI_Q}"),
        format!("/v1/x/../legacy?term={SQLI_Q}"),
    ] {
        let (v, tx) = drive(&p, req("GET", &t));
        assert_eq!(tx.operation_id(), Some("legacy"), "{t}");
        assert_eq!(
            (v.action, v.would_be),
            (Action::Block, None),
            "x-fastwaf-mode: Monitor does not apply: {t}"
        );
    }
    let (v, tx) = drive(&p, req("GET", &format!("/v1/x/../search?q={SQLI_Q}")));
    assert_eq!(tx.operation_id(), Some("search"));
    assert_eq!(
        v.action,
        Action::Block,
        "x-fastwaf-skip-signatures does not apply"
    );
    let (v, _) = drive(&p, req("GET", &format!("/v1/search?q={SQLI_Q}")));
    assert_eq!(v.action, Action::Allow);
    let big = format!(r#"{{"data":"{}"}}"#, "a".repeat(2048));
    let (v, _) = drive(&p, req("POST", "/v1/x/../uploads").json(&big));
    assert_eq!(
        (v.action, v.status),
        (Action::Block, 413),
        "a lower x-fastwaf-max-body still applies"
    );
}

#[test]
fn relaxations_do_not_apply_to_paths_that_only_resemble_the_declared_one() {
    let p = policy();
    for path in ["/v1/search/", "/v1/Search", "/v1/search;x=1"] {
        let (v, tx) = drive(&p, req("GET", &format!("{path}?q={SQLI_Q}")));
        assert_eq!(tx.operation_id(), Some("search"), "{path}");
        assert_eq!(v.action, Action::Block, "{path}");
    }
    let (v, _) = drive(&p, req("GET", &format!("/v1/LEGACY?term={SQLI_Q}")));
    assert_eq!((v.action, v.would_be), (Action::Block, None));
}
