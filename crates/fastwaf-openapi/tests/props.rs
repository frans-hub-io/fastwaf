//! Property tests: the importer never panics on arbitrary JSON values, arbitrary bytes, or
//! random OpenAPI-shaped documents, and an accepted spec passes the IR self-checks.

use fastwaf_core::Digest;
use fastwaf_openapi::{
    ImportOptions, PatternLimits, analyze_pattern, compile_pattern, import, import_value,
    translate_pattern,
};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

fn arb_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        (-1e6f64..1e6).prop_map(|f| json!(f)),
        "[a-z$/#~{}]{0,8}".prop_map(Value::String),
    ];
    leaf.prop_recursive(8, 256, 8, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
            prop::collection::vec(("[a-z$]{0,6}", inner), 0..8)
                .prop_map(|kv| Value::Object(kv.into_iter().collect())),
        ]
    })
}

const KEYWORDS: [&str; 32] = [
    "type",
    "nullable",
    "enum",
    "const",
    "format",
    "pattern",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "items",
    "prefixItems",
    "additionalItems",
    "properties",
    "required",
    "additionalProperties",
    "patternProperties",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "readOnly",
    "writeOnly",
    "discriminator",
    "$ref",
    "$defs",
    "x-fastwaf-sensitive",
    "x-fastwaf-skip-signatures",
    "x-fastwaf-mode",
];

fn arb_keyword_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(json!("string")),
        Just(json!("object")),
        Just(json!(["integer", "null"])),
        Just(json!("#/components/schemas/A")),
        Just(json!("#/components/schemas/B")),
        Just(json!("#/components/schemas/A/properties/a")),
        Just(json!("#/nowhere")),
        Just(json!("other.yaml#/A")),
        Just(json!("^[a-z]+$")),
        Just(json!("(?=x)")),
        Just(json!("uuid")),
        Just(json!(true)),
        Just(json!(false)),
        Just(json!(0)),
        Just(json!(-1)),
        Just(json!(2.5)),
        Just(json!(["a"])),
        Just(json!([1, "x", null])),
        Just(json!({})),
    ]
}

fn arb_schema() -> impl Strategy<Value = Value> {
    let leaf = prop::collection::vec(
        (prop::sample::select(KEYWORDS.to_vec()), arb_keyword_value()),
        0..5,
    )
    .prop_map(|kv| {
        Value::Object(
            kv.into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect::<Map<String, Value>>(),
        )
    });
    leaf.prop_recursive(5, 64, 4, |inner| {
        prop_oneof![
            (inner.clone(), inner.clone())
                .prop_map(|(a, b)| json!({"type": "object", "properties": {"a": a, "b": b}})),
            inner
                .clone()
                .prop_map(|a| json!({"type": "array", "items": a})),
            prop::collection::vec(inner.clone(), 0..3).prop_map(|v| json!({"oneOf": v})),
            inner
                .clone()
                .prop_map(|a| json!({"additionalProperties": a, "$ref": "#/components/schemas/B"})),
            inner.prop_map(|a| json!({"not": a, "prefixItems": [a]})),
        ]
    })
}

fn arb_doc() -> impl Strategy<Value = Value> {
    (
        prop::sample::select(vec!["2.0", "3.0.3", "3.1.0"]),
        arb_schema(),
        arb_schema(),
        arb_schema(),
        prop::sample::select(vec!["/a", "/a/{id}", "/{x}/{y}", "/b/{", "c"]),
        prop::sample::select(vec!["query", "path", "header", "cookie", "body", "formData"]),
    )
        .prop_map(|(version, a, b, param, path, loc)| {
            let op = json!({
                "operationId": "op",
                "parameters": [
                    {"name": "id", "in": loc, "required": true, "schema": param.clone(), "type": "string"},
                    {"$ref": "#/components/parameters/P"}
                ],
                "requestBody": {"content": {"application/json": {"schema": b.clone()}}},
                "security": [{"k": []}, {}]
            });
            let mut doc = json!({
                "info": {"title": "p", "version": "1"},
                "paths": {path: {"get": op.clone(), "post": op}},
                "components": {
                    "schemas": {"A": a.clone(), "B": b.clone()},
                    "parameters": {"P": {"name": "p", "in": "query", "schema": a.clone()}},
                    "securitySchemes": {"k": {"type": "apiKey", "in": "header", "name": "K"}}
                },
                "definitions": {"A": a, "B": b},
                "parameters": {"P": {"name": "p", "in": "query", "type": "integer"}},
                "servers": [{"url": "https://{v}.example.com/{p}", "variables": {"v": {"default": "a", "enum": ["a", "b"]}}}]
            });
            if version == "2.0" {
                doc["swagger"] = json!(version);
            } else {
                doc["openapi"] = json!(version);
            }
            doc
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_json_values_never_panic(v in arb_json()) {
        let _ = import_value(&v, Digest::sha256(b""), &ImportOptions::new("p"));
        let mut doc = json!({"openapi": "3.1.0", "paths": {"/x": {"post": {"requestBody": {"content": {"application/json": {"schema": v.clone()}}}}}}});
        let _ = import_value(&doc, Digest::sha256(b""), &ImportOptions::new("p"));
        doc["openapi"] = json!("3.0.0");
        doc["components"] = json!({"schemas": {"A": v}});
        let _ = import_value(&doc, Digest::sha256(b""), &ImportOptions::new("p"));
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = import(&bytes, &ImportOptions::new("p"));
        let mut yaml = b"openapi: 3.1.0\npaths:\n  /x: ".to_vec();
        yaml.extend_from_slice(&bytes);
        let _ = import(&yaml, &ImportOptions::new("p"));
    }

    #[test]
    fn arbitrary_yaml_text_never_panics(text in "[a-z:&*\\-\\[\\]{}#!|>'\" \n<,0-9.~]{0,400}") {
        let _ = import(text.as_bytes(), &ImportOptions::new("p"));
        let doc = format!("openapi: 3.0.3\npaths:\n{text}");
        let _ = import(doc.as_bytes(), &ImportOptions::new("p"));
    }

    #[test]
    fn openapi_shaped_documents_import_cleanly(doc in arb_doc()) {
        for strict in [false, true] {
            let mut options = ImportOptions::new("p");
            options.strict = strict;
            if let Ok(imported) = import_value(&doc, Digest::sha256(b""), &options) {
                let errors: Vec<_> = imported.spec.validate().into_iter().filter(|d| d.is_error()).collect();
                prop_assert!(errors.is_empty(), "{:?}", errors);
                prop_assert_eq!(imported.pattern_info.len(), imported.spec.patterns.len());
                let bytes = serde_json::to_vec(&doc).unwrap();
                let again = import(&bytes, &options).unwrap();
                prop_assert_eq!(again.spec.operations, imported.spec.operations);
                prop_assert_eq!(again.spec.schemas, imported.spec.schemas);
            }
        }
    }

    #[test]
    fn patterns_never_panic(src in "[a-z0-9\\\\^$.|?*+(){}\\[\\]<>=!:,\\-ukpxcdDwWsSbB ]{0,40}") {
        let limits = PatternLimits::default();
        if let Ok(t) = translate_pattern(&src, &limits)
            && compile_pattern(&t, &limits).is_ok()
        {
            let _ = analyze_pattern(&t);
        }
    }
}
