//! Budget tests with generated documents: every hostile input ends quickly with the right
//! diagnostic, never a panic, OOM or stack overflow.

use std::fmt::Write as _;
use std::io::Write as _;
use std::time::{Duration, Instant};

use fastwaf_core::diag::codes;
use fastwaf_core::{Digest, ImportError};
use fastwaf_openapi::{ImportLimits, ImportOptions, Imported, import, import_value};

const FAST: Duration = Duration::from_secs(10);

fn run(doc: &[u8], options: &ImportOptions) -> (Result<Imported, ImportError>, Duration) {
    let started = Instant::now();
    let r = import(doc, options);
    (r, started.elapsed())
}

#[track_caller]
fn expect_error(doc: &[u8], options: &ImportOptions, code: &str) {
    let (r, took) = run(doc, options);
    assert!(took < FAST, "took {took:?}");
    match r {
        Ok(i) => panic!("expected {code}, imported with {:?}", i.diagnostics),
        Err(e) => assert!(
            e.diagnostics.iter().any(|d| d.is_error() && d.code == code),
            "expected {code}, got {:?}",
            e.diagnostics
        ),
    }
}

fn opts() -> ImportOptions {
    ImportOptions::new("budget")
}

fn openapi_with_schemas(schemas: &str, body_ref: &str) -> String {
    format!(
        r##"{{"openapi":"3.0.3","info":{{"title":"t","version":"1"}},
        "paths":{{"/x":{{"post":{{"requestBody":{{"content":{{"application/json":{{"schema":{{"$ref":"#/components/schemas/{body_ref}"}}}}}}}}}}}}}},
        "components":{{"schemas":{{{schemas}}}}}}}"##
    )
}

#[test]
fn document_size_is_checked_before_parsing() {
    let mut doc = vec![b' '; 8 * 1024 * 1024 + 1];
    doc[0] = b'{';
    expect_error(&doc, &opts(), codes::SPEC_TOO_LARGE);

    let mut small = opts();
    small.limits.max_document_bytes = 1024;
    let doc = format!("{{\"openapi\":\"3.0.3\",\"x\":\"{}\"}}", "a".repeat(2000));
    expect_error(doc.as_bytes(), &small, codes::SPEC_TOO_LARGE);
}

#[test]
fn gzip_size_is_checked_after_decompression() {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let chunk = vec![b' '; 1024 * 1024];
    enc.write_all(b"{").unwrap();
    for _ in 0..16 {
        enc.write_all(&chunk).unwrap();
    }
    let bomb = enc.finish().unwrap();
    assert!(bomb.len() < 100 * 1024);
    expect_error(&bomb, &opts(), codes::SPEC_TOO_LARGE);

    let plain = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/petstore-2.0.json"
    ))
    .unwrap();
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&plain).unwrap();
    let gz = enc.finish().unwrap();
    let imported = import(&gz, &opts()).unwrap();
    assert_eq!(imported.spec.operations.len(), 6);
    assert_eq!(imported.stats.document_bytes, plain.len());
    assert_eq!(imported.spec.source_digest, Digest::sha256(&gz));

    expect_error(&[0x1f, 0x8b, 0, 1, 2, 3], &opts(), codes::SPEC_PARSE);
}

#[test]
fn deep_json_nesting() {
    let doc = "[".repeat(200_000);
    expect_error(doc.as_bytes(), &opts(), codes::SPEC_DEPTH);
    let doc = "{\"a\":".repeat(200_000);
    expect_error(doc.as_bytes(), &opts(), codes::SPEC_DEPTH);
    let mut doc = String::from(r#"{"openapi":"3.0.3","paths":"#);
    for _ in 0..70 {
        doc.push_str(r#"{"a":"#);
    }
    doc.push('1');
    for _ in 0..71 {
        doc.push('}');
    }
    expect_error(doc.as_bytes(), &opts(), codes::SPEC_DEPTH);
}

#[test]
fn deep_yaml_nesting() {
    let mut doc = String::from("openapi: 3.0.3\npaths:\n");
    for i in 0..100 {
        let _ = writeln!(doc, "{}a:", "  ".repeat(i + 1));
    }
    expect_error(doc.as_bytes(), &opts(), codes::SPEC_DEPTH);
    let doc = format!("openapi: 3.0.3\npaths: {}", "[".repeat(100_000));
    let (r, took) = run(doc.as_bytes(), &opts());
    assert!(took < FAST);
    let e = r.unwrap_err();
    assert!(
        e.diagnostics
            .iter()
            .any(|d| d.code == codes::SPEC_DEPTH || d.code == codes::SPEC_PARSE),
        "{:?}",
        e.diagnostics
    );
}

#[test]
fn yaml_alias_bomb() {
    let mut doc =
        String::from("openapi: 3.0.3\nlol0: &l0 [lol, lol, lol, lol, lol, lol, lol, lol, lol]\n");
    for i in 1..10 {
        let refs = vec![format!("*l{}", i - 1); 9].join(", ");
        let _ = writeln!(doc, "lol{i}: &l{i} [{refs}]");
    }
    doc.push_str("paths: {}\n");
    expect_error(doc.as_bytes(), &opts(), codes::SPEC_ALIAS_BUDGET);
}

#[test]
fn yaml_alias_count() {
    let mut doc = String::from("openapi: 3.0.3\nx: &x 1\nmany:\n");
    for _ in 0..1001 {
        doc.push_str("  - *x\n");
    }
    doc.push_str("paths: {}\n");
    expect_error(doc.as_bytes(), &opts(), codes::SPEC_ALIAS_BUDGET);

    let mut ok = String::from("openapi: 3.0.3\ninfo: {title: t, version: '1'}\nx: &x 1\nfew:\n");
    for _ in 0..50 {
        ok.push_str("  - *x\n");
    }
    ok.push_str("paths: {}\n");
    let imported = import(ok.as_bytes(), &opts()).unwrap();
    assert_eq!(imported.stats.yaml_aliases, 50);
}

#[test]
fn node_count() {
    let mut doc = String::with_capacity(4_300_000);
    doc.push_str(r#"{"openapi":"3.0.3","x":["#);
    for i in 0..2_000_001 {
        if i > 0 {
            doc.push(',');
        }
        doc.push('0');
    }
    doc.push_str("]}");
    expect_error(doc.as_bytes(), &opts(), codes::SPEC_NODES);

    let mut small = opts();
    small.limits.max_nodes = 1000;
    let mut yaml = String::from("openapi: 3.0.3\nx:\n");
    for _ in 0..2000 {
        yaml.push_str("  - 0\n");
    }
    expect_error(yaml.as_bytes(), &small, codes::SPEC_NODES);
}

#[test]
fn ref_chain_length() {
    let mut schemas = Vec::new();
    for i in 0..40 {
        schemas.push(format!(
            r##""S{i}":{{"$ref":"#/components/schemas/S{}"}}"##,
            i + 1
        ));
    }
    schemas.push(r#""S40":{"type":"string"}"#.to_owned());
    let doc = openapi_with_schemas(&schemas.join(","), "S0");
    expect_error(doc.as_bytes(), &opts(), codes::SPEC_REF_CYCLE);

    let short = openapi_with_schemas(
        r##""S0":{"$ref":"#/components/schemas/S1"},"S1":{"type":"string"}"##,
        "S0",
    );
    let imported = import(short.as_bytes(), &opts()).unwrap();
    assert_eq!(imported.spec.schemas.len(), 1);
}

#[test]
fn long_chain_of_distinct_schemas_is_iterative() {
    let n = 20_000;
    let mut schemas = Vec::with_capacity(n);
    for i in 0..n {
        schemas.push(format!(
            r##""S{i}":{{"type":"object","properties":{{"next":{{"$ref":"#/components/schemas/S{}"}}}}}}"##,
            (i + 1) % n
        ));
    }
    let doc = openapi_with_schemas(&schemas.join(","), "S0");
    expect_error(doc.as_bytes(), &opts(), codes::SPEC_DEPTH);

    let mut loose = opts();
    loose.limits.max_depth = 100_000;
    let (r, took) = run(doc.as_bytes(), &loose);
    assert!(took < FAST, "took {took:?}");
    let imported = r.unwrap();
    assert_eq!(imported.spec.schemas.len(), n);
}

#[test]
fn operation_count() {
    let mut doc =
        String::from(r#"{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"#);
    for i in 0..10_001 {
        if i > 0 {
            doc.push(',');
        }
        let _ = write!(doc, r#""/p{i}":{{"get":{{}}}}"#);
    }
    doc.push_str("}}");
    expect_error(doc.as_bytes(), &opts(), codes::SPEC_OPERATIONS);

    let mut fewer = opts();
    fewer.limits.max_operations = 20_000;
    let (r, took) = run(doc.as_bytes(), &fewer);
    assert!(took < FAST, "took {took:?}");
    assert_eq!(r.unwrap().spec.operations.len(), 10_001);
}

#[test]
fn schema_count() {
    let mut props = Vec::new();
    for i in 0..150 {
        props.push(format!(r#""p{i}":{{"type":"string"}}"#));
    }
    let doc = openapi_with_schemas(
        &format!(
            r#""Big":{{"type":"object","properties":{{{}}}}}"#,
            props.join(",")
        ),
        "Big",
    );
    let mut small = opts();
    small.limits.max_schemas = 100;
    expect_error(doc.as_bytes(), &small, codes::SPEC_NODES);
    assert_eq!(
        import(doc.as_bytes(), &opts()).unwrap().spec.schemas.len(),
        151
    );
}

#[test]
fn pattern_length_and_strict_mode() {
    let doc = openapi_with_schemas(
        &format!(
            r#""P":{{"type":"string","pattern":"^{}$"}}"#,
            "a".repeat(100)
        ),
        "P",
    );
    let mut short = opts();
    short.limits.max_pattern_bytes = 64;
    let imported = import(doc.as_bytes(), &short).unwrap();
    assert!(imported.spec.patterns.is_empty());
    assert_eq!(imported.stats.patterns_rejected, 1);
    assert!(
        imported
            .diagnostics
            .iter()
            .any(|d| d.code == codes::SPEC_PATTERN_REJECTED && !d.is_error())
    );
    short.strict = true;
    expect_error(doc.as_bytes(), &short, codes::SPEC_PATTERN_REJECTED);

    let remote = openapi_with_schemas(r#""R":{"$ref":"https://example.com/other.json#/R"}"#, "R");
    let imported = import(remote.as_bytes(), &opts()).unwrap();
    assert_eq!(imported.stats.remote_refs, 1);
    let mut strict = opts();
    strict.strict = true;
    expect_error(remote.as_bytes(), &strict, codes::SPEC_REMOTE_REF);
}

#[test]
fn import_value_checks_budgets() {
    let mut v = serde_json::json!(1);
    for _ in 0..70 {
        v = serde_json::json!([v]);
    }
    let e = import_value(&v, Digest::sha256(b""), &opts()).unwrap_err();
    assert_eq!(e.diagnostics[0].code, codes::SPEC_DEPTH);

    let limits = ImportLimits {
        max_nodes: 10,
        ..ImportLimits::default()
    };
    let mut o = opts();
    o.limits = limits;
    let v = serde_json::json!({"openapi": "3.0.3", "x": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]});
    let e = import_value(&v, Digest::sha256(b""), &o).unwrap_err();
    assert_eq!(e.diagnostics[0].code, codes::SPEC_NODES);
}

#[test]
fn diagnostics_are_capped() {
    let mut props = Vec::new();
    for i in 0..3000 {
        props.push(format!(r#""p{i}":{{"type":"string","format":"weird{i}"}}"#));
    }
    let doc = openapi_with_schemas(
        &format!(
            r#""Big":{{"type":"object","properties":{{{}}}}}"#,
            props.join(",")
        ),
        "Big",
    );
    let imported = import(doc.as_bytes(), &opts()).unwrap();
    assert_eq!(imported.diagnostics.len(), 1001);
    assert_eq!(imported.stats.suppressed_diagnostics, 2000);
}
