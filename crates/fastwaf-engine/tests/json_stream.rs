//! Streaming JSON tokenizer and validator tests (ADR-16, FW-R30, FW-R31, FW-R43, FW-R56).

use std::time::Instant;

use fastwaf_engine::json::{Event, JsonErrorKind, JsonLimits, JsonSink, JsonTokenizer, SinkStop};
use fastwaf_engine::schema::{CompiledSchemas, PatternLimits, ValidatorConfig, ValidatorState};
use fastwaf_ir::{
    Additional, ArrayC, Format, JsonLiteral, NumberC, NumericBound, ObjectC, PatternId, Schema,
    SchemaId, SchemaNode, StringC, TypeSet,
};

#[derive(Default)]
struct Rec(Vec<String>);

impl JsonSink for Rec {
    fn event(&mut self, ev: Event<'_>) -> Result<(), SinkStop> {
        self.0.push(format!("{ev:?}"));
        Ok(())
    }
}

fn run_chunks(
    doc: &[u8],
    cuts: &[usize],
    limits: JsonLimits,
) -> (Vec<String>, Option<JsonErrorKind>) {
    let mut t = JsonTokenizer::new(limits);
    let mut r = Rec::default();
    let mut prev = 0;
    for &c in cuts.iter().chain(std::iter::once(&doc.len())) {
        if let Err(e) = t.feed(&doc[prev..c], &mut r) {
            return (r.0, Some(e.kind));
        }
        prev = c;
    }
    match t.finish(&mut r) {
        Ok(()) => (r.0, None),
        Err(e) => (r.0, Some(e.kind)),
    }
}

fn run(doc: &[u8]) -> (Vec<String>, Option<JsonErrorKind>) {
    run_chunks(doc, &[], JsonLimits::default())
}

#[test]
fn tokens() {
    let (ev, err) =
        run(br#" {"a": [1, -2.5e3, "x\u00e9\ud83d\ude00", true, false, null], "b": {}} "#);
    assert_eq!(err, None);
    assert_eq!(
        ev,
        vec![
            "StartObject",
            "Key(\"a\")",
            "StartArray",
            "Number(\"1\")",
            "Number(\"-2.5e3\")",
            "String(\"x\u{e9}\u{1f600}\")",
            "Bool(true)",
            "Bool(false)",
            "Null",
            "EndArray",
            "Key(\"b\")",
            "StartObject",
            "EndObject",
            "EndObject",
        ]
    );
    assert_eq!(run(b"42").0, vec!["Number(\"42\")"]);
    assert_eq!(run(b"\"\"").0, vec!["String(\"\")"]);
}

#[test]
fn rejects() {
    let cases: &[(&[u8], JsonErrorKind)] = &[
        (b"", JsonErrorKind::Truncated),
        (b"   ", JsonErrorKind::Truncated),
        (b"{", JsonErrorKind::Truncated),
        (b"[1,", JsonErrorKind::Truncated),
        (b"\"abc", JsonErrorKind::Truncated),
        (b"[1,]", JsonErrorKind::Syntax),
        (b"{\"a\":1,}", JsonErrorKind::Syntax),
        (b"{'a':1}", JsonErrorKind::Syntax),
        (b"{a:1}", JsonErrorKind::Syntax),
        (b"01", JsonErrorKind::Syntax),
        (b"1.", JsonErrorKind::Truncated),
        (b"[1.]", JsonErrorKind::Syntax),
        (b"-", JsonErrorKind::Truncated),
        (b"[-]", JsonErrorKind::Syntax),
        (b"1e", JsonErrorKind::Truncated),
        (b"+1", JsonErrorKind::Syntax),
        (b"NaN", JsonErrorKind::Syntax),
        (b"tru", JsonErrorKind::Truncated),
        (b"trUe", JsonErrorKind::Syntax),
        (b"nul l", JsonErrorKind::Syntax),
        (b"1 2", JsonErrorKind::Syntax),
        (b"{} {}", JsonErrorKind::Syntax),
        (b"[1]]", JsonErrorKind::Syntax),
        (b"\"a\tb\"", JsonErrorKind::ControlCharacter),
        (b"\"\\x41\"", JsonErrorKind::InvalidEscape),
        (b"\"\\u12g4\"", JsonErrorKind::InvalidEscape),
        (b"\"\\ud800\"", JsonErrorKind::LoneSurrogate),
        (b"\"\\udc00\"", JsonErrorKind::LoneSurrogate),
        (b"\"\\ud800\\u0041\"", JsonErrorKind::LoneSurrogate),
        (b"\"\xff\"", JsonErrorKind::InvalidUtf8),
        (b"\"\xc0\xaf\"", JsonErrorKind::InvalidUtf8),
        (b"\"\xed\xa0\x80\"", JsonErrorKind::InvalidUtf8),
        (b"\xef\xbb\xbf{}", JsonErrorKind::InvalidUtf8),
        (b"{\"a\":1,\"a\":2}", JsonErrorKind::DuplicateKey),
        (b"{\"a\":1,\"\\u0061\":2}", JsonErrorKind::DuplicateKey),
        (b"[{\"a\":{\"b\":1,\"b\":1}}]", JsonErrorKind::DuplicateKey),
    ];
    for (doc, kind) in cases {
        assert_eq!(
            run(doc).1,
            Some(*kind),
            "{:?}",
            String::from_utf8_lossy(doc)
        );
    }
    assert_eq!(run(b"[{\"a\":1},{\"a\":2}]").1, None);
    assert_eq!(run(b"{\"a\":{\"a\":1}}").1, None);
}

#[test]
fn limits_trip_with_the_right_reason() {
    let l = JsonLimits {
        max_depth: 3,
        max_keys_per_object: 2,
        max_array_length: 3,
        max_string_bytes: 4,
        max_number_bytes: 5,
        max_total_bytes: 64,
    };
    let cases: &[(&[u8], Option<JsonErrorKind>)] = &[
        (b"[[[1]]]", None),
        (b"[[[[1]]]]", Some(JsonErrorKind::Depth)),
        (b"{\"a\":1,\"b\":2}", None),
        (
            b"{\"a\":1,\"b\":2,\"c\":3}",
            Some(JsonErrorKind::TooManyKeys),
        ),
        (b"[1,2,3]", None),
        (b"[1,2,3,4]", Some(JsonErrorKind::ArrayTooLong)),
        (b"\"abcd\"", None),
        (b"\"abcde\"", Some(JsonErrorKind::StringTooLong)),
        (b"\"ab\\u00e9\"", None),
        (b"\"abc\\u00e9\"", Some(JsonErrorKind::StringTooLong)),
        (b"{\"abcde\":1}", Some(JsonErrorKind::StringTooLong)),
        (b"12345", None),
        (b"123456", Some(JsonErrorKind::NumberTooLong)),
        (b"[1.5e10]", Some(JsonErrorKind::NumberTooLong)),
    ];
    for (doc, want) in cases {
        assert_eq!(
            run_chunks(doc, &[], l).1,
            *want,
            "{:?}",
            String::from_utf8_lossy(doc)
        );
        assert!(JsonErrorKind::Depth.is_limit() && !JsonErrorKind::DuplicateKey.is_limit());
    }
    let big = vec![b' '; 65];
    assert_eq!(run_chunks(&big, &[], l).1, Some(JsonErrorKind::TooLarge));
}

const DOCS: &[&[u8]] = &[
    br#"{"name":"caf\u00e9 \ud83d\ude00","tags":["a","b",{"x":[1,2.5e-3,-0]}],"ok":true,"n":null,"deep":{"k":{"k":{"k":"v"}}}}"#,
    br#"[1,-2,3.25,1e10,"\"\\\/\b\f\n\r\t",[],{}]"#,
    br#"{"a":1,"a":2}"#,
    br#"{"a":"x","b":"\ud800"}"#,
    b"{\"a\":\"\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80\"}",
    b"{\"a\":\"\xc3\"}",
    br#"  [true , false , null ]  "#,
    br#"[1,2,3"#,
    br#"123"#,
    br#"{"id":"4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18","qty":3,"note":"hello","items":[{"sku":"A-1","qty":1},{"sku":"b","qty":0}]}"#,
];

#[test]
fn split_at_every_byte_boundary_gives_the_same_tokens() {
    for doc in DOCS {
        let whole = run(doc);
        for cut in 0..=doc.len() {
            assert_eq!(
                run_chunks(doc, &[cut], JsonLimits::default()),
                whole,
                "doc {:?} cut {cut}",
                String::from_utf8_lossy(doc)
            );
        }
        let ones: Vec<usize> = (1..doc.len()).collect();
        assert_eq!(run_chunks(doc, &ones, JsonLimits::default()), whole);
    }
}

fn node(s: Schema) -> SchemaNode {
    SchemaNode::Schema(Box::new(s))
}

fn order_schemas() -> (Vec<SchemaNode>, Vec<String>) {
    let arena = vec![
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
                required: ["id".to_owned(), "qty".to_owned()].into(),
                additional: Additional::Deny,
                ..ObjectC::default()
            }),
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
        node(Schema {
            types: TypeSet::INTEGER,
            number: Some(NumberC {
                minimum: Some(NumericBound {
                    value: "1".into(),
                    exclusive: false,
                }),
                maximum: Some(NumericBound {
                    value: "100".into(),
                    exclusive: false,
                }),
                multiple_of: None,
            }),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::STRING,
            string: Some(StringC {
                max_len: Some(20),
                ..StringC::default()
            }),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::ARRAY,
            array: Some(ArrayC {
                items: Some(SchemaId(5)),
                max_items: Some(10),
                ..ArrayC::default()
            }),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::OBJECT,
            object: Some(ObjectC {
                properties: [
                    ("sku".to_owned(), SchemaId(6)),
                    ("qty".to_owned(), SchemaId(2)),
                ]
                .into(),
                required: ["sku".to_owned()].into(),
                ..ObjectC::default()
            }),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::STRING,
            string: Some(StringC {
                pattern: Some(PatternId(0)),
                ..StringC::default()
            }),
            ..Schema::default()
        }),
    ];
    (arena, vec!["^[A-Z]-[0-9]+$".to_owned()])
}

fn compile(arena: &[SchemaNode], patterns: &[String]) -> CompiledSchemas {
    let mut d = Vec::new();
    let s = CompiledSchemas::compile(
        arena,
        patterns,
        PatternLimits {
            size_limit: 1 << 20,
            dfa_size_limit: 2 << 20,
        },
        "test",
        &mut d,
    );
    assert!(d.is_empty(), "{d:?}");
    s
}

type Outcome = (
    Option<bool>,
    Vec<(String, &'static str)>,
    Vec<(String, String)>,
    Option<JsonErrorKind>,
);

fn validate_chunks(s: &CompiledSchemas, doc: &[u8], cuts: &[usize]) -> Outcome {
    let mut t = JsonTokenizer::new(JsonLimits::default());
    let mut v = ValidatorState::new(Some(0), ValidatorConfig::default());
    let mut prev = 0;
    let mut err = None;
    for &c in cuts.iter().chain(std::iter::once(&doc.len())) {
        if let Err(e) = t.feed(&doc[prev..c], &mut v.sink(s)) {
            err = Some(e.kind);
            break;
        }
        prev = c;
    }
    if err.is_none()
        && let Err(e) = t.finish(&mut v.sink(s))
    {
        err = Some(e.kind);
    }
    (
        v.result(),
        v.violations()
            .iter()
            .map(|x| (x.pointer.clone(), x.keyword))
            .collect(),
        v.free_text()
            .iter()
            .map(|f| (f.pointer(), f.value().to_owned()))
            .collect(),
        err,
    )
}

#[test]
fn validator_violations_and_free_text() {
    let (arena, pats) = order_schemas();
    let s = compile(&arena, &pats);
    let good = DOCS[9];
    let (ok, viol, free, err) = validate_chunks(&s, good, &[]);
    assert_eq!(err, None);
    assert_eq!(ok, Some(false), "{viol:?}");
    assert_eq!(
        viol,
        vec![
            ("/items/1/sku".to_owned(), "pattern"),
            ("/items/1/qty".to_owned(), "minimum")
        ]
    );
    assert_eq!(
        free,
        vec![
            ("/note".to_owned(), "hello".to_owned()),
            ("/items/1/sku".to_owned(), "b".to_owned()),
        ],
        "uuid and the anchored pattern match are not free text; a failed pattern is"
    );
    let doc = br#"{"id":"nope","qty":"3","extra":{"x":"y"},"items":[{"qty":2}]}"#;
    let (ok, viol, free, _) = validate_chunks(&s, doc, &[]);
    assert_eq!(ok, Some(false));
    assert_eq!(
        viol,
        vec![
            ("/id".to_owned(), "format"),
            ("/qty".to_owned(), "type"),
            ("/extra".to_owned(), "additionalProperties"),
            ("/items/0/sku".to_owned(), "required"),
        ]
    );
    assert_eq!(
        free,
        vec![
            ("/id".to_owned(), "nope".to_owned()),
            ("/qty".to_owned(), "3".to_owned()),
            ("/extra/x".to_owned(), "y".to_owned()),
        ]
    );
    let ok_doc =
        br#"{"id":"4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18","qty":100,"items":[{"sku":"A-12"}]}"#;
    let (ok, viol, free, _) = validate_chunks(&s, ok_doc, &[]);
    assert_eq!((ok, viol.len(), free.len()), (Some(true), 0, 0));
}

#[test]
fn validator_split_at_every_byte_boundary() {
    let (arena, pats) = order_schemas();
    let s = compile(&arena, &pats);
    let docs: &[&[u8]] = &[
        DOCS[9],
        br#"{"id":"nope","qty":"3","extra":{"x":"y"},"items":[{"qty":2}]}"#,
        br#"{"id":"4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18","qty":1e2,"items":[]}"#,
        br#"{"id":"x","id":"y"}"#,
    ];
    for doc in docs {
        let whole = validate_chunks(&s, doc, &[]);
        for cut in 0..=doc.len() {
            assert_eq!(validate_chunks(&s, doc, &[cut]), whole, "cut {cut}");
        }
        let ones: Vec<usize> = (1..doc.len()).collect();
        assert_eq!(validate_chunks(&s, doc, &ones), whole);
    }
}

#[test]
fn combinators_enum_const_unique() {
    let arena = vec![
        node(Schema {
            types: TypeSet::ARRAY,
            array: Some(ArrayC {
                items: Some(SchemaId(1)),
                unique_items: true,
                ..ArrayC::default()
            }),
            ..Schema::default()
        }),
        node(Schema {
            one_of: vec![SchemaId(2), SchemaId(3)],
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::INTEGER,
            ..Schema::default()
        }),
        node(Schema {
            enum_values: Some(vec![
                JsonLiteral::String("a".into()),
                JsonLiteral::Object([("k".to_owned(), JsonLiteral::Number("1.0".into()))].into()),
            ]),
            ..Schema::default()
        }),
    ];
    let s = compile(&arena, &[]);
    let check = |doc: &[u8]| validate_chunks(&s, doc, &[]).0;
    assert_eq!(check(br#"[1, "a", {"k": 1}]"#), Some(true));
    assert_eq!(
        check(br#"[1, 1.0]"#),
        Some(false),
        "1 and 1.0 are equal for uniqueItems"
    );
    assert_eq!(check(br#"[{"k":10e-1}, {"k":1}]"#), Some(false));
    assert_eq!(check(br#"["b"]"#), Some(false));
    assert_eq!(check(br#"[1.5]"#), Some(false));
    assert_eq!(check(br#"[{"k":1,"j":2}]"#), Some(false));
    let (_, viol, _, _) = validate_chunks(&s, br#"[2, 2, "z"]"#, &[]);
    assert_eq!(
        viol,
        vec![
            ("/1".to_owned(), "uniqueItems"),
            ("/2".to_owned(), "oneOf"),
            ("/2".to_owned(), "type"),
        ],
        "oneOf is followed by the first declared of the equally close branches"
    );
}

#[test]
fn instance_budget_is_a_limit_and_branching_is_shared() {
    let mut arena = Vec::new();
    for i in 0..20_u32 {
        arena.push(node(Schema {
            any_of: vec![SchemaId(i + 1), SchemaId(i + 1)],
            array: Some(ArrayC {
                items: Some(SchemaId(0)),
                ..ArrayC::default()
            }),
            ..Schema::default()
        }));
    }
    arena.push(SchemaNode::True);
    let s = compile(&arena, &[]);
    let doc = b"[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]";
    let mut t = JsonTokenizer::new(JsonLimits::default());
    let mut v = ValidatorState::new(Some(0), ValidatorConfig::default());
    t.feed(doc, &mut v.sink(&s)).unwrap();
    t.finish(&mut v.sink(&s)).unwrap();
    assert_eq!(
        v.result(),
        Some(true),
        "2^20 branch paths per level share 20 instances"
    );
    let small = ValidatorConfig {
        max_instances: 10,
        ..ValidatorConfig::default()
    };
    let mut t = JsonTokenizer::new(JsonLimits::default());
    let mut v = ValidatorState::new(Some(0), small);
    let r = t
        .feed(b"1", &mut v.sink(&s))
        .and_then(|()| t.finish(&mut v.sink(&s)));
    assert_eq!(r.map_err(|e| e.kind), Err(JsonErrorKind::Stopped));
    assert_eq!(v.limit().map(|l| l.code()), Some("schema.instances"));
}

fn big_doc(target: usize) -> Vec<u8> {
    let mut out = b"{\"items\":[".to_vec();
    let mut i = 0;
    while out.len() < target {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(
            format!(
                r#"{{"sku":"A-{i}","qty":{},"note":"free text number {i} with some words"}}"#,
                i % 100 + 1
            )
            .as_bytes(),
        );
        i += 1;
    }
    out.extend_from_slice(b"],\"id\":\"4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18\",\"qty\":1}");
    out
}

#[test]
fn one_mib_bodies_validate_in_linear_time() {
    let (mut arena, pats) = order_schemas();
    if let SchemaNode::Schema(s) = &mut arena[4]
        && let Some(a) = &mut s.array
    {
        a.max_items = None;
    }
    if let SchemaNode::Schema(s) = &mut arena[5]
        && let Some(o) = &mut s.object
    {
        o.properties.insert("note".to_owned(), SchemaId(3));
    }
    if let SchemaNode::Schema(s) = &mut arena[3]
        && let Some(st) = &mut s.string
    {
        st.max_len = Some(100);
    }
    let s = compile(&arena, &pats);
    let limits = JsonLimits {
        max_array_length: 1_000_000,
        ..JsonLimits::default()
    };
    let mut times = Vec::new();
    for mib in [1_usize, 4] {
        let doc = big_doc(mib << 20);
        let start = Instant::now();
        let mut t = JsonTokenizer::new(limits);
        let mut v = ValidatorState::new(Some(0), ValidatorConfig::default());
        for chunk in doc.chunks(16 * 1024) {
            t.feed(chunk, &mut v.sink(&s)).unwrap();
        }
        t.finish(&mut v.sink(&s)).unwrap();
        let el = start.elapsed();
        assert_eq!(v.result(), Some(true), "{:?}", v.violations());
        assert!(v.free_text().len() > 1000);
        let mbs = doc.len() as f64 / (1 << 20) as f64 / el.as_secs_f64();
        println!(
            "validate {} bytes in {:?}: {mbs:.1} MiB/s ({} free-text fields)",
            doc.len(),
            el,
            v.free_text().len()
        );
        times.push(el.as_secs_f64() / doc.len() as f64);
    }
    struct Null;
    impl JsonSink for Null {
        fn event(&mut self, _: Event<'_>) -> Result<(), SinkStop> {
            Ok(())
        }
    }
    let doc = big_doc(4 << 20);
    let start = Instant::now();
    let mut t = JsonTokenizer::new(limits);
    for chunk in doc.chunks(16 * 1024) {
        t.feed(chunk, &mut Null).unwrap();
    }
    t.finish(&mut Null).unwrap();
    let el = start.elapsed();
    println!(
        "tokenize only {} bytes in {:?}: {:.1} MiB/s",
        doc.len(),
        el,
        doc.len() as f64 / (1 << 20) as f64 / el.as_secs_f64()
    );
    let ratio = times[1] / times[0];
    println!("per-byte time ratio 4 MiB / 1 MiB: {ratio:.2}");
    assert!(ratio < 3.0, "not linear: {ratio}");
}

mod properties {
    use super::*;
    use fastwaf_engine::normalize::{decode_canonical, normalize_path};
    use proptest::prelude::*;

    fn jsonish() -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(
            prop::sample::select(
                b"{}[]:,\"\\ -.0123456789eEtrufalsn\x00\x1f\xc3\xa9\xff\xedab/u".to_vec(),
            ),
            0..80,
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 4000, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn chunking_never_changes_the_outcome(doc in jsonish(), cut in 0_usize..80, step in 1_usize..9) {
            let (arena, pats) = order_schemas();
            let s = compile(&arena, &pats);
            let cut = cut.min(doc.len());
            let whole = validate_chunks(&s, &doc, &[]);
            prop_assert_eq!(&validate_chunks(&s, &doc, &[cut]), &whole);
            let steps: Vec<usize> = (step..doc.len()).step_by(step).collect();
            prop_assert_eq!(&validate_chunks(&s, &doc, &steps), &whole);
            prop_assert_eq!(run_chunks(&doc, &steps, JsonLimits::default()), run(&doc));
        }

        #[test]
        fn path_canonical_round_trips(raw in prop::collection::vec(prop::sample::select(b"/%.2fFeE5cC0aA\\?zu\x00\xc0\xaf\xff".to_vec()), 0..40)) {
            let n = normalize_path(&raw);
            prop_assert!(n.canonical.starts_with('/'));
            prop_assert_eq!(decode_canonical(&n.canonical), n.decoded);
        }
    }
}

#[test]
fn free_text_rule_follows_section_4_5() {
    let enum_ab = node(Schema {
        types: TypeSet::STRING,
        enum_values: Some(vec![
            JsonLiteral::String("a".into()),
            JsonLiteral::String("b".into()),
        ]),
        ..Schema::default()
    });
    let arena = vec![
        node(Schema {
            types: TypeSet::OBJECT,
            object: Some(ObjectC {
                properties: [
                    ("kind".to_owned(), SchemaId(1)),
                    ("choice".to_owned(), SchemaId(2)),
                    ("code".to_owned(), SchemaId(5)),
                    ("free".to_owned(), SchemaId(6)),
                    ("n".to_owned(), SchemaId(7)),
                ]
                .into(),
                additional: Additional::Schema(SchemaId(1)),
                ..ObjectC::default()
            }),
            ..Schema::default()
        }),
        enum_ab,
        node(Schema {
            any_of: vec![SchemaId(1), SchemaId(3)],
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::STRING,
            ..Schema::default()
        }),
        SchemaNode::True,
        node(Schema {
            types: TypeSet::STRING,
            string: Some(StringC {
                pattern: Some(PatternId(0)),
                ..StringC::default()
            }),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::STRING,
            string: Some(StringC {
                pattern: Some(PatternId(1)),
                ..StringC::default()
            }),
            ..Schema::default()
        }),
        node(Schema {
            types: TypeSet::NUMBER,
            ..Schema::default()
        }),
    ];
    let s = compile(
        &arena,
        &["^[A-Z]{2}-[0-9]+$".to_owned(), "^[a-z ]+$".to_owned()],
    );
    let doc = br#"{"kind":"a","choice":"a","code":"AB-12","free":"drop table","n":5,"extra":"b","other":{"x":"y"}}"#;
    let (_, _, free, _) = validate_chunks(&s, doc, &[]);
    let ptrs: Vec<&str> = free.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(
        ptrs,
        vec!["/choice", "/free", "/extra", "/other/x"],
        "enum and the safe anchored pattern are not scanned; anyOf branches, an unsafe pattern, additionalProperties values and undeclared nested fields are"
    );
    let mut v = ValidatorState::new(
        Some(0),
        ValidatorConfig {
            type_aware: false,
            ..ValidatorConfig::default()
        },
    );
    fastwaf_engine::json::tokenize(doc, JsonLimits::default(), &mut v.sink(&s)).unwrap();
    assert_eq!(v.free_text().len(), 6, "type_aware off scans every string");
}

#[test]
fn case_variant_keys_are_recorded_when_enabled() {
    let check = |doc: &str, on: bool| {
        let mut t = JsonTokenizer::new(JsonLimits::default()).with_case_variant_keys(on);
        let mut rec = Rec(Vec::new());
        t.feed(doc.as_bytes(), &mut rec).unwrap();
        t.finish(&mut rec).unwrap();
        t.case_variant_key()
    };
    assert_eq!(check(r#"{"role":"user","Role":"admin"}"#, false), None);
    assert_eq!(check(r#"{"role":"user","Role":"admin"}"#, true), Some(20));
    assert!(check("{\"key\":1,\"\u{212a}EY\":2}", true).is_some());
    assert!(check("{\"s\":1,\"\u{17f}\":2}", true).is_some());
    assert!(check(r#"[{"a":1},{"A":2}]"#, true).is_none());
    assert!(check(r#"{"a":{"A":1}}"#, true).is_none());
    assert!(check(r#"{"stra\u00dfe":1,"STRASSE":2}"#, true).is_none());
}
