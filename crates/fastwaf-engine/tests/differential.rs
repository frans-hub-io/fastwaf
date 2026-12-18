//! Differential tests: the streaming validator against the `jsonschema` crate (draft 2020-12,
//! formats asserted) on generated IR schemas and generated JSON values (ADR-16: `jsonschema` is
//! the oracle).
//!
//! The generator covers the IR subset the engine supports: boolean schemas, `type` sets,
//! `enum`/`const` (scalar and container literals), string length/pattern/format, numeric
//! bounds with exclusive variants and `multipleOf`, `items`/`prefixItems`/`minItems`/`maxItems`/
//! `uniqueItems`, `properties`/`required`/`additionalProperties`/`patternProperties`/
//! `minProperties`/`maxProperties`, `allOf`/`anyOf`/`oneOf`/`not`, and references between arena
//! nodes, including recursion through properties and items. Combinator edges only point
//! forward in the arena: a schema that reaches itself through combinators on the same value
//! loops forever in a tree validator and is rejected by the engine's compile
//! (`spec.refCycle`), so it is not a meaningful comparison.
//!
//! Intentional differences, tested separately below and excluded from generation:
//! - duplicate object keys: the engine rejects the document (`json.duplicateKey`, FW-R31);
//!   `serde_json` keeps the last value and `jsonschema` validates that;
//! - numbers: the engine compares bounds and `multipleOf` exactly on the decimal text;
//!   `jsonschema` uses `f64`, so values beyond `f64` precision can differ (generated numbers
//!   are exactly representable);
//! - `format` on strings: the engine asserts `uuid`, `date`, `date-time`, `time`, `duration`,
//!   `ipv4`, `ipv6`, `email`, `hostname`, `byte`; generation uses `uuid`, `ipv4`, `date`.

use std::sync::atomic::{AtomicUsize, Ordering};

use fastwaf_engine::json::{JsonErrorKind, JsonLimits, tokenize};
use fastwaf_engine::schema::{CompiledSchemas, PatternLimits, ValidatorConfig, ValidatorState};
use fastwaf_ir::{
    Additional, ArrayC, Format, JsonLiteral, NumberC, NumericBound, ObjectC, PatternId, Schema,
    SchemaId, SchemaNode, StringC, TypeSet,
};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

const PATTERNS: [&str; 5] = ["^a", "b$", "^[a-c]+$", "ab", "^[0-9]{2}$"];
const KEYS: [&str; 4] = ["a", "b", "c", "bb"];
const NUMS: [&str; 8] = ["-1", "0", "1", "1.0", "2", "2.5", "3", "7"];
const STRS: [&str; 12] = [
    "",
    "a",
    "b",
    "ab",
    "abc",
    "cab",
    "42",
    "\u{e9}t\u{e9}",
    "4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18",
    "198.51.100.7",
    "2024-02-29",
    "2023-02-29",
];

fn lit_strategy() -> impl Strategy<Value = JsonLiteral> {
    let leaf = prop_oneof![
        Just(JsonLiteral::Null),
        any::<bool>().prop_map(JsonLiteral::Bool),
        prop::sample::select(&NUMS[..]).prop_map(|n| JsonLiteral::Number(n.to_owned())),
        prop::sample::select(&STRS[..6]).prop_map(|s| JsonLiteral::String(s.to_owned())),
    ];
    leaf.prop_recursive(2, 6, 2, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..3).prop_map(JsonLiteral::Array),
            prop::collection::btree_map(
                prop::sample::select(&KEYS[..]).prop_map(str::to_owned),
                inner,
                0..3
            )
            .prop_map(JsonLiteral::Object),
        ]
    })
}

fn bound() -> impl Strategy<Value = Option<NumericBound>> {
    prop::option::weighted(
        0.3,
        (prop::sample::select(&NUMS[..]), any::<bool>()).prop_map(|(v, exclusive)| NumericBound {
            value: v.to_owned(),
            exclusive,
        }),
    )
}

fn small() -> impl Strategy<Value = Option<u64>> {
    prop::option::weighted(0.25, 0_u64..4)
}

fn forward(n: usize, i: usize, max: usize) -> BoxedStrategy<Vec<SchemaId>> {
    if i + 1 >= n {
        Just(Vec::new()).boxed()
    } else {
        prop::collection::vec(((i + 1) as u32..n as u32).prop_map(SchemaId), 0..=max).boxed()
    }
}

fn any_id(n: usize) -> impl Strategy<Value = SchemaId> {
    (0..n as u32).prop_map(SchemaId)
}

fn schema_strategy(n: usize, i: usize) -> BoxedStrategy<SchemaNode> {
    let types = prop::option::weighted(0.6, 1_u8..128).prop_map(|b| match b {
        Some(bits) => TypeSet::from_bits(bits).unwrap_or_default(),
        None => TypeSet::any(),
    });
    let enums = prop::option::weighted(0.12, prop::collection::vec(lit_strategy(), 1..4));
    let konst = prop::option::weighted(0.06, lit_strategy());
    let string = prop::option::weighted(
        0.35,
        (
            small(),
            small(),
            prop::option::weighted(0.4, 0_u32..PATTERNS.len() as u32),
            prop::option::weighted(
                0.2,
                prop::sample::select(vec![Format::Uuid, Format::Ipv4, Format::Date]),
            ),
        )
            .prop_map(|(min_len, max_len, pattern, format)| StringC {
                min_len,
                max_len,
                pattern: pattern.map(PatternId),
                format,
            }),
    );
    let number = prop::option::weighted(
        0.35,
        (
            bound(),
            bound(),
            prop::option::weighted(0.3, prop::sample::select(vec!["1", "2", "0.5"])),
        )
            .prop_map(|(minimum, maximum, m)| NumberC {
                minimum,
                maximum,
                multiple_of: m.map(str::to_owned),
            }),
    );
    let array = prop::option::weighted(
        0.35,
        (
            prop::option::weighted(0.7, any_id(n)),
            prop::collection::vec(any_id(n), 0..3),
            small(),
            small(),
            prop::bool::weighted(0.3),
        )
            .prop_map(
                |(items, prefix_items, min_items, max_items, unique_items)| ArrayC {
                    items,
                    prefix_items,
                    min_items,
                    max_items,
                    unique_items,
                },
            ),
    );
    let object = prop::option::weighted(
        0.45,
        (
            prop::collection::btree_map(
                prop::sample::select(&KEYS[..]).prop_map(str::to_owned),
                any_id(n),
                0..3,
            ),
            prop::collection::btree_set(
                prop::sample::select(&KEYS[..]).prop_map(str::to_owned),
                0..2,
            ),
            prop_oneof![
                3 => Just(Additional::Allow),
                1 => Just(Additional::Deny),
                1 => any_id(n).prop_map(Additional::Schema),
            ],
            prop::option::weighted(0.25, any_id(n)),
            small(),
            small(),
        )
            .prop_map(
                |(properties, required, additional, pp, min_properties, max_properties)| ObjectC {
                    properties,
                    required,
                    additional,
                    pattern_properties: pp.map(|s| vec![(PatternId(1), s)]).unwrap_or_default(),
                    property_names: None,
                    min_properties,
                    max_properties,
                },
            ),
    );
    let combos = (
        forward(n, i, 2),
        forward(n, i, 2),
        forward(n, i, 2),
        forward(n, i, 1),
    );
    let schema = (types, enums, konst, string, number, array, object, combos).prop_map(
        |(
            types,
            enum_values,
            const_value,
            string,
            number,
            array,
            object,
            (all_of, any_of, one_of, not),
        )| {
            SchemaNode::Schema(Box::new(Schema {
                types,
                enum_values,
                const_value,
                string,
                number,
                array,
                object,
                all_of,
                any_of,
                one_of,
                not: not.into_iter().next(),
                ..Schema::default()
            }))
        },
    );
    prop_oneof![
        1 => Just(SchemaNode::True),
        1 => Just(SchemaNode::False),
        12 => schema,
    ]
    .boxed()
}

fn arena_strategy() -> impl Strategy<Value = Vec<SchemaNode>> {
    (1_usize..=6).prop_flat_map(|n| (0..n).map(|i| schema_strategy(n, i)).collect::<Vec<_>>())
}

fn value_strategy() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        prop::sample::select(&NUMS[..])
            .prop_map(|n| serde_json::from_str::<Value>(n).unwrap_or(Value::Null)),
        prop::sample::select(&STRS[..]).prop_map(|s| Value::String(s.to_owned())),
    ];
    leaf.prop_recursive(3, 16, 3, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map(
                prop::sample::select(&KEYS[..]).prop_map(str::to_owned),
                inner,
                0..4
            )
            .prop_map(|m| Value::Object(m.into_iter().collect::<Map<_, _>>())),
        ]
    })
}

fn lit_to_json(l: &JsonLiteral) -> Value {
    match l {
        JsonLiteral::Null => Value::Null,
        JsonLiteral::Bool(b) => Value::Bool(*b),
        JsonLiteral::Number(n) => serde_json::from_str(n).unwrap_or(Value::Null),
        JsonLiteral::String(s) => Value::String(s.clone()),
        JsonLiteral::Array(a) => Value::Array(a.iter().map(lit_to_json).collect()),
        JsonLiteral::Object(o) => {
            Value::Object(o.iter().map(|(k, v)| (k.clone(), lit_to_json(v))).collect())
        }
    }
}

fn r(id: SchemaId) -> Value {
    json!({ "$ref": format!("#/$defs/n{}", id.0) })
}

fn num(s: &str) -> Value {
    serde_json::from_str(s).unwrap_or(Value::Null)
}

fn to_json_schema(arena: &[SchemaNode]) -> Value {
    let mut defs = Map::new();
    for (i, node) in arena.iter().enumerate() {
        let v = match node {
            SchemaNode::True => Value::Bool(true),
            SchemaNode::False => Value::Bool(false),
            SchemaNode::Schema(s) => {
                let mut m = Map::new();
                if !s.types.is_any() {
                    m.insert(
                        "type".into(),
                        Value::Array(s.types.names().map(|t| Value::String(t.into())).collect()),
                    );
                }
                if let Some(e) = &s.enum_values {
                    m.insert(
                        "enum".into(),
                        Value::Array(e.iter().map(lit_to_json).collect()),
                    );
                }
                if let Some(c) = &s.const_value {
                    m.insert("const".into(), lit_to_json(c));
                }
                if let Some(st) = &s.string {
                    if let Some(x) = st.min_len {
                        m.insert("minLength".into(), json!(x));
                    }
                    if let Some(x) = st.max_len {
                        m.insert("maxLength".into(), json!(x));
                    }
                    if let Some(p) = st.pattern {
                        m.insert("pattern".into(), json!(PATTERNS[p.0 as usize]));
                    }
                    if let Some(f) = st.format {
                        m.insert("format".into(), json!(f.as_str()));
                    }
                }
                if let Some(nc) = &s.number {
                    if let Some(b) = &nc.minimum {
                        m.insert(
                            if b.exclusive {
                                "exclusiveMinimum"
                            } else {
                                "minimum"
                            }
                            .into(),
                            num(&b.value),
                        );
                    }
                    if let Some(b) = &nc.maximum {
                        m.insert(
                            if b.exclusive {
                                "exclusiveMaximum"
                            } else {
                                "maximum"
                            }
                            .into(),
                            num(&b.value),
                        );
                    }
                    if let Some(x) = &nc.multiple_of {
                        m.insert("multipleOf".into(), num(x));
                    }
                }
                if let Some(a) = &s.array {
                    if let Some(it) = a.items {
                        m.insert("items".into(), r(it));
                    }
                    if !a.prefix_items.is_empty() {
                        m.insert(
                            "prefixItems".into(),
                            Value::Array(a.prefix_items.iter().map(|x| r(*x)).collect()),
                        );
                    }
                    if let Some(x) = a.min_items {
                        m.insert("minItems".into(), json!(x));
                    }
                    if let Some(x) = a.max_items {
                        m.insert("maxItems".into(), json!(x));
                    }
                    if a.unique_items {
                        m.insert("uniqueItems".into(), json!(true));
                    }
                }
                if let Some(o) = &s.object {
                    if !o.properties.is_empty() {
                        m.insert(
                            "properties".into(),
                            Value::Object(
                                o.properties
                                    .iter()
                                    .map(|(k, v)| (k.clone(), r(*v)))
                                    .collect(),
                            ),
                        );
                    }
                    if !o.required.is_empty() {
                        m.insert("required".into(), json!(o.required));
                    }
                    match o.additional {
                        Additional::Allow => {}
                        Additional::Deny => {
                            m.insert("additionalProperties".into(), json!(false));
                        }
                        Additional::Schema(id) => {
                            m.insert("additionalProperties".into(), r(id));
                        }
                    }
                    if !o.pattern_properties.is_empty() {
                        m.insert(
                            "patternProperties".into(),
                            Value::Object(
                                o.pattern_properties
                                    .iter()
                                    .map(|(p, id)| (PATTERNS[p.0 as usize].to_owned(), r(*id)))
                                    .collect(),
                            ),
                        );
                    }
                    if let Some(x) = o.min_properties {
                        m.insert("minProperties".into(), json!(x));
                    }
                    if let Some(x) = o.max_properties {
                        m.insert("maxProperties".into(), json!(x));
                    }
                }
                for (name, list) in [
                    ("allOf", &s.all_of),
                    ("anyOf", &s.any_of),
                    ("oneOf", &s.one_of),
                ] {
                    if !list.is_empty() {
                        m.insert(
                            name.into(),
                            Value::Array(list.iter().map(|x| r(*x)).collect()),
                        );
                    }
                }
                if let Some(x) = s.not {
                    m.insert("not".into(), r(x));
                }
                Value::Object(m)
            }
        };
        defs.insert(format!("n{i}"), v);
    }
    json!({ "$schema": "https://json-schema.org/draft/2020-12/schema", "$ref": "#/$defs/n0", "$defs": defs })
}

fn compile(arena: &[SchemaNode]) -> Option<CompiledSchemas> {
    let mut d = Vec::new();
    let patterns: Vec<String> = PATTERNS.iter().map(|s| (*s).to_owned()).collect();
    let s = CompiledSchemas::compile(
        arena,
        &patterns,
        PatternLimits {
            size_limit: 1 << 20,
            dfa_size_limit: 2 << 20,
        },
        "prop",
        &mut d,
    );
    d.is_empty().then_some(s)
}

fn engine_accepts(s: &CompiledSchemas, doc: &[u8]) -> Result<bool, JsonErrorKind> {
    let mut v = ValidatorState::new(Some(0), ValidatorConfig::default());
    tokenize(doc, JsonLimits::default(), &mut v.sink(s)).map_err(|e| e.kind)?;
    Ok(v.result() == Some(true))
}

static CASES: AtomicUsize = AtomicUsize::new(0);
static ACCEPTED: AtomicUsize = AtomicUsize::new(0);

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 3000,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn validator_matches_jsonschema(arena in arena_strategy(), values in prop::collection::vec(value_strategy(), 8)) {
        let Some(compiled) = compile(&arena) else {
            return Ok(());
        };
        let schema = to_json_schema(&arena);
        let oracle = jsonschema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .should_validate_formats(true)
            .build(&schema)
            .expect("oracle builds the schema");
        for value in &values {
            let doc = serde_json::to_vec(value).expect("serializes");
            let mine = engine_accepts(&compiled, &doc);
            let theirs = oracle.is_valid(value);
            CASES.fetch_add(1, Ordering::Relaxed);
            if theirs {
                ACCEPTED.fetch_add(1, Ordering::Relaxed);
            }
            prop_assert_eq!(mine, Ok(theirs), "schema {}\nvalue {}", schema, value);
        }
    }
}

#[test]
fn zz_report_acceptance_ratio() {
    let cases = CASES.load(Ordering::Relaxed);
    let accepted = ACCEPTED.load(Ordering::Relaxed);
    println!(
        "differential: {accepted}/{cases} values accepted by the oracle (ratio is informative; 0 cases if run alone)"
    );
}

#[test]
fn intentional_difference_duplicate_keys() {
    let arena = vec![
        SchemaNode::Schema(Box::new(Schema {
            types: TypeSet::OBJECT,
            object: Some(ObjectC {
                properties: [("a".to_owned(), SchemaId(1))].into(),
                ..ObjectC::default()
            }),
            ..Schema::default()
        })),
        SchemaNode::Schema(Box::new(Schema {
            types: TypeSet::INTEGER,
            ..Schema::default()
        })),
    ];
    let compiled = compile(&arena).expect("compiles");
    let doc = br#"{"a":"<script>","a":1}"#;
    let value: Value = serde_json::from_slice(doc).expect("serde_json keeps the last key");
    let oracle = jsonschema::validator_for(&to_json_schema(&arena)).expect("builds");
    assert!(
        oracle.is_valid(&value),
        "the oracle sees only the last value"
    );
    assert_eq!(
        engine_accepts(&compiled, doc),
        Err(JsonErrorKind::DuplicateKey)
    );
}

#[test]
fn intentional_difference_exact_decimals() {
    let arena = vec![SchemaNode::Schema(Box::new(Schema {
        number: Some(NumberC {
            maximum: Some(NumericBound {
                value: "0.3".into(),
                exclusive: false,
            }),
            ..NumberC::default()
        }),
        ..Schema::default()
    }))];
    let compiled = compile(&arena).expect("compiles");
    assert_eq!(engine_accepts(&compiled, b"0.30000000000000001"), Ok(false));
    let value: Value = serde_json::from_slice(b"0.30000000000000001").expect("parses");
    let oracle = jsonschema::validator_for(&to_json_schema(&arena)).expect("builds");
    assert!(oracle.is_valid(&value), "f64 rounds the value to 0.3");
}
