//! Cross-checks against `openapiv3` (3.0) and `oas3` (3.1), and an optional run on large
//! public specs.
//!
//! Large specs are never committed. Set `FASTWAF_BIG_SPECS_DIR` to a directory holding
//! `api.github.com.json` (GitHub REST) and/or `spec3.json` (Stripe); missing files are
//! skipped, and without the variable the test does nothing. Run with `--nocapture` to see
//! counts, import time and peak memory (Linux `VmHWM`).

use std::path::{Path, PathBuf};
use std::time::Instant;

use fastwaf_openapi::{ImportLimits, ImportOptions, import, load_document};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

fn openapiv3_ops(bytes: &[u8], limits: &ImportLimits) -> usize {
    let value = load_document(bytes, limits).unwrap().value;
    let spec: openapiv3::OpenAPI = serde_json::from_value(value).unwrap();
    spec.operations().count()
}

#[test]
fn petstore_30_matches_openapiv3() {
    let bytes = fixture("petstore-3.0.yaml");
    let ours = import(&bytes, &ImportOptions::new("p")).unwrap();
    let limits = ImportLimits::default();
    assert_eq!(ours.spec.operations.len(), openapiv3_ops(&bytes, &limits));

    let value = load_document(&bytes, &limits).unwrap().value;
    let spec: openapiv3::OpenAPI = serde_json::from_value(value).unwrap();
    for (path, method, op) in spec.operations() {
        let id = op.operation_id.clone().unwrap();
        let mine = ours.spec.operations.iter().find(|o| o.id == id).unwrap();
        assert_eq!(mine.template, path);
        assert_eq!(mine.method.as_str().to_ascii_lowercase(), method);
        assert_eq!(mine.body.is_some(), op.request_body.is_some(), "{id}");
    }
}

#[test]
fn petstore_31_matches_oas3() {
    let bytes = fixture("petstore-3.1.yaml");
    let ours = import(&bytes, &ImportOptions::new("p")).unwrap();
    let value = load_document(&bytes, &ImportLimits::default())
        .unwrap()
        .value;
    let spec: oas3::OpenApiV3Spec = serde_json::from_value(value).unwrap();
    let theirs: Vec<(String, String)> = spec
        .operations()
        .map(|(path, method, op)| {
            assert!(
                ours.spec
                    .operations
                    .iter()
                    .any(|o| o.template == path && Some(&o.id) == op.operation_id.as_ref())
            );
            (path, method.to_string())
        })
        .collect();
    assert_eq!(theirs.len(), ours.spec.operations.len());
}

fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find(|l| l.starts_with("VmHWM:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn big_spec(dir: &Path, name: &str) {
    let path: PathBuf = dir.join(name);
    let Ok(bytes) = std::fs::read(&path) else {
        eprintln!("{name}: not present, skipped");
        return;
    };
    let mut options = ImportOptions::new(name);
    options.limits.max_document_bytes = 32 * 1024 * 1024;
    let before = peak_rss_kib();
    let started = Instant::now();
    let imported = match import(&bytes, &options) {
        Ok(i) => i,
        Err(e) => panic!(
            "{name}: {e}\n{:#?}",
            &e.diagnostics[..e.diagnostics.len().min(20)]
        ),
    };
    let took = started.elapsed();
    let after = peak_rss_kib();
    let mut by_code: std::collections::BTreeMap<&str, usize> = Default::default();
    for d in &imported.diagnostics {
        *by_code.entry(d.code).or_default() += 1;
    }
    let expected_ops = openapiv3_ops(&bytes, &options.limits);
    eprintln!(
        "{name}: {} bytes, {} nodes, {} operations (openapiv3: {expected_ops}), {} schemas, {} patterns ({} rejected), import {took:?}, VmHWM before {:?} KiB after {:?} KiB, warnings {by_code:?}",
        bytes.len(),
        imported.stats.document_nodes,
        imported.spec.operations.len(),
        imported.spec.schemas.len(),
        imported.spec.patterns.len(),
        imported.stats.patterns_rejected,
        before,
        after,
    );
    assert_eq!(imported.spec.operations.len(), expected_ops);
    assert!(imported.spec.validate().iter().all(|d| !d.is_error()));
}

#[test]
fn big_public_specs() {
    let Some(dir) = std::env::var_os("FASTWAF_BIG_SPECS_DIR") else {
        eprintln!("FASTWAF_BIG_SPECS_DIR not set; skipped");
        return;
    };
    let dir = PathBuf::from(dir);
    let only = std::env::var("FASTWAF_BIG_SPECS_ONLY").ok();
    for name in ["api.github.com.json", "spec3.json"] {
        if only.as_deref().is_none_or(|o| o == name) {
            big_spec(&dir, name);
        }
    }
}
