//! Golden IR per fixture: canonical JSON of `ApiModel { specs: [spec] }` and the diagnostics,
//! compared byte for byte. `UPDATE_GOLDEN=1` rewrites the files.

use std::path::{Path, PathBuf};

use fastwaf_core::Diagnostic;
use fastwaf_ir::{ApiModel, ApiSpec, CanonicalJson, SpecVersion};
use fastwaf_openapi::{ImportOptions, Imported, import};

fn dir(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(sub)
}

fn options_for(stem: &str) -> ImportOptions {
    let mut o = ImportOptions::new(stem);
    if stem == "servers-override" {
        o.base_path = Some("/api/".into());
        o.match_hosts = true;
    }
    o
}

fn render_diags(diags: &[Diagnostic]) -> String {
    let mut out = String::new();
    for d in diags {
        let sev = if d.is_error() { "error" } else { "warning" };
        out.push_str(&format!("{sev} {d}\n"));
    }
    out
}

fn check(path: &Path, actual: &[u8], update: bool, failures: &mut Vec<String>) {
    if update {
        std::fs::write(path, actual).unwrap();
        return;
    }
    match std::fs::read(path) {
        Ok(expected) if expected == actual => {}
        Ok(_) => failures.push(format!(
            "{} differs (UPDATE_GOLDEN=1 to rewrite)",
            path.display()
        )),
        Err(_) => failures.push(format!("{} is missing", path.display())),
    }
}

#[test]
fn golden_fixtures() {
    let update = std::env::var("UPDATE_GOLDEN").is_ok_and(|v| v == "1");
    let mut fixtures: Vec<PathBuf> = std::fs::read_dir(dir("fixtures"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    fixtures.sort();
    assert!(fixtures.len() >= 8, "fixtures missing");
    let mut failures = Vec::new();
    for path in fixtures {
        let stem = path.file_stem().unwrap().to_str().unwrap().to_owned();
        let bytes = std::fs::read(&path).unwrap();
        let (ir, diags) = match import(&bytes, &options_for(&stem)) {
            Ok(Imported {
                spec, diagnostics, ..
            }) => {
                let model = ApiModel { specs: vec![spec] };
                let mut ir = model.canonical_bytes().unwrap();
                ir.push(b'\n');
                (Some(ir), render_diags(&diagnostics))
            }
            Err(e) => (None, format!("FAILED\n{}", render_diags(&e.diagnostics))),
        };
        let golden_ir = dir("golden").join(format!("{stem}.json"));
        match ir {
            Some(ir) => check(&golden_ir, &ir, update, &mut failures),
            None => {
                if update {
                    let _ = std::fs::remove_file(&golden_ir);
                } else if golden_ir.exists() {
                    failures.push(format!("{stem}: import failed but golden IR exists"));
                }
            }
        }
        check(
            &dir("golden").join(format!("{stem}.diag")),
            diags.as_bytes(),
            update,
            &mut failures,
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn load(name: &str) -> ApiSpec {
    let bytes = std::fs::read(dir("fixtures").join(name)).unwrap();
    let imported = import(&bytes, &ImportOptions::new("petstore")).unwrap();
    assert!(
        imported.diagnostics.is_empty(),
        "{name}: {:?}",
        imported.diagnostics
    );
    imported.spec
}

#[test]
fn petstore_versions_are_equivalent() {
    let mut v20 = load("petstore-2.0.json");
    let mut v30 = load("petstore-3.0.yaml");
    let mut v31 = load("petstore-3.1.yaml");
    assert_eq!(v20.version, SpecVersion::Swagger20);
    assert_eq!(v30.version, SpecVersion::Oas30);
    assert_eq!(v31.version, SpecVersion::Oas31);
    for s in [&mut v20, &mut v30, &mut v31] {
        s.version = SpecVersion::Oas31;
        s.source_digest = fastwaf_core::Digest::sha256(b"");
    }
    let a = v20.canonical_bytes().unwrap();
    let b = v30.canonical_bytes().unwrap();
    let c = v31.canonical_bytes().unwrap();
    assert_eq!(String::from_utf8_lossy(&a), String::from_utf8_lossy(&b));
    assert_eq!(String::from_utf8_lossy(&b), String::from_utf8_lossy(&c));
}
