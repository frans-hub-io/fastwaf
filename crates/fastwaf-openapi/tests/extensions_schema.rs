//! The published JSON Schema of the `x-fastwaf-*` extensions
//! (`docs/reference/openapi-extensions.schema.json`, FW-R55) lists exactly the extensions the
//! importer reads, at the places it reads them, and its examples import without warnings.

use std::collections::BTreeSet;
use std::path::PathBuf;

use fastwaf_core::Digest;
use fastwaf_ir::{OPERATION_EXTENSIONS, VALUE_EXTENSIONS};
use fastwaf_openapi::{ImportOptions, import_value};
use serde_json::{Value, json};

fn schema() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/reference/openapi-extensions.schema.json");
    let text = std::fs::read_to_string(&path).expect("the published schema exists");
    serde_json::from_str(&text).expect("the published schema is JSON")
}

fn validator(def: &str) -> jsonschema::Validator {
    let root = schema();
    let wrapped = json!({
        "$schema": root["$schema"],
        "$defs": root["$defs"],
        "$ref": format!("#/$defs/{def}"),
    });
    jsonschema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .build(&wrapped)
        .expect("the published schema compiles")
}

fn names(v: &Value) -> BTreeSet<String> {
    v.as_object()
        .map(|m| m.keys().cloned().collect())
        .or_else(|| {
            v.as_array().map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
        })
        .unwrap_or_default()
}

fn set(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn the_schema_lists_exactly_the_extensions_the_importer_reads() {
    let s = schema();
    assert_eq!(s["$schema"], "https://json-schema.org/draft/2020-12/schema");
    let defs: BTreeSet<String> = names(&s["$defs"])
        .into_iter()
        .filter(|n| n.starts_with("x-fastwaf-"))
        .collect();
    assert_eq!(defs, set(&OPERATION_EXTENSIONS));
    let op = &s["$defs"]["operation"];
    assert_eq!(names(&op["properties"]), set(&OPERATION_EXTENSIONS));
    assert_eq!(
        names(&op["propertyNames"]["anyOf"][1]["enum"]),
        set(&OPERATION_EXTENSIONS)
    );
    let value = &s["$defs"]["value"];
    assert_eq!(names(&value["properties"]), set(&VALUE_EXTENSIONS));
    assert_eq!(
        names(&value["propertyNames"]["anyOf"][1]["enum"]),
        set(&VALUE_EXTENSIONS)
    );
}

#[test]
fn examples_validate_and_misuse_does_not() {
    let s = schema();
    for def in ["operation", "value", "document"] {
        let v = validator(def);
        let examples = s["$defs"][def]["examples"].as_array().unwrap();
        assert!(!examples.is_empty(), "{def} has examples");
        for ex in examples {
            assert!(v.is_valid(ex), "{def}: {ex}");
        }
    }
    let op = validator("operation");
    for bad in [
        json!({"x-fastwaf-made-up": true}),
        json!({"x-fastwaf-mode": "block"}),
        json!({"x-fastwaf-max-body": 0}),
        json!({"x-fastwaf-max-body": 16_777_217}),
        json!({"x-fastwaf-max-body": "1Ti"}),
        json!({"x-fastwaf-rate-limit": ""}),
        json!({"x-fastwaf-skip-signatures": "yes"}),
    ] {
        assert!(!op.is_valid(&bad), "{bad}");
    }
    let value = validator("value");
    assert!(!value.is_valid(&json!({"type": "string", "x-fastwaf-mode": "monitor"})));
    assert!(value.is_valid(&json!({"type": "string", "x-custom": 1})));
    assert!(!validator("document").is_valid(&json!({"x-fastwaf-mode": "monitor"})));
}

fn sample(name: &str) -> Value {
    match name {
        "x-fastwaf-mode" => json!("monitor"),
        "x-fastwaf-max-body" => json!("1Ki"),
        "x-fastwaf-rate-limit" => json!("login"),
        _ => json!(true),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Document,
    PathItem,
    Operation,
    Parameter,
    Schema,
}

fn document(place: Place, name: &str) -> Value {
    let ext = |p: Place| {
        let mut m = serde_json::Map::new();
        if p == place {
            m.insert(name.to_owned(), sample(name));
        }
        m
    };
    let mut schema = json!({"type": "string"});
    schema.as_object_mut().unwrap().extend(ext(Place::Schema));
    let mut param = json!({"name": "q", "in": "query", "schema": schema});
    param.as_object_mut().unwrap().extend(ext(Place::Parameter));
    let mut op = json!({
        "operationId": "search",
        "parameters": [param],
        "responses": {"200": {"description": "ok"}}
    });
    op.as_object_mut().unwrap().extend(ext(Place::Operation));
    let mut item = json!({"get": op});
    item.as_object_mut().unwrap().extend(ext(Place::PathItem));
    let mut doc = json!({
        "openapi": "3.1.0",
        "info": {"title": "t", "version": "1"},
        "servers": [{"url": "https://api.example.com/v1"}],
        "paths": {"/search": item}
    });
    doc.as_object_mut().unwrap().extend(ext(Place::Document));
    doc
}

fn extension_warnings(doc: &Value) -> Vec<String> {
    let imported =
        import_value(doc, Digest::sha256(b"t"), &ImportOptions::new("t")).expect("imports");
    imported
        .diagnostics
        .iter()
        .filter(|d| d.code == "spec.unknownExtension" || d.code == "spec.extensionInvalid")
        .map(ToString::to_string)
        .collect()
}

#[test]
fn placements_match_the_importer() {
    for name in OPERATION_EXTENSIONS {
        for place in [
            Place::Document,
            Place::PathItem,
            Place::Operation,
            Place::Parameter,
            Place::Schema,
        ] {
            let def = match place {
                Place::Document => "document",
                Place::PathItem | Place::Operation => "operation",
                Place::Parameter | Place::Schema => "value",
            };
            let object = json!({ name: sample(name) });
            let schema_ok = validator(def).is_valid(&object);
            let warnings = extension_warnings(&document(place, name));
            assert_eq!(
                schema_ok,
                warnings.is_empty(),
                "{name} on {place:?}: schema {schema_ok}, importer {warnings:?}"
            );
        }
    }
}

#[test]
fn operation_examples_import_without_warnings() {
    let s = schema();
    let mut paths = serde_json::Map::new();
    for (i, ex) in s["$defs"]["operation"]["examples"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        paths.insert(format!("/example{i}"), json!({"post": ex}));
    }
    let mut value_props = serde_json::Map::new();
    let mut params = Vec::new();
    for (i, ex) in s["$defs"]["value"]["examples"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        if ex.get("in").is_some() {
            params.push(ex.clone());
        } else {
            value_props.insert(format!("field{i}"), ex.clone());
        }
    }
    paths.insert(
        "/values".to_owned(),
        json!({"post": {
            "operationId": "values",
            "parameters": params,
            "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": value_props}}}},
            "responses": {"204": {"description": "ok"}}
        }}),
    );
    let mut doc = s["$defs"]["document"]["examples"][0].clone();
    doc["paths"] = Value::Object(paths);
    assert_eq!(extension_warnings(&doc), Vec::<String>::new());
}
