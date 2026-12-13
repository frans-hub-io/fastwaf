//! `rules/catalog.json` is what `fastwaf-crs catalog` generates from the committed inputs, the
//! generation is deterministic, and inconsistent curated text is rejected.

use std::path::{Path, PathBuf};

use fastwaf_crs::catalog::{CatalogError, advisory_url, check_url, generate};

fn rules_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules")
}

#[test]
fn committed_catalog_is_up_to_date() {
    let generated = generate(&rules_dir()).unwrap_or_else(|e| panic!("{e}"));
    let committed = std::fs::read_to_string(rules_dir().join("catalog.json")).unwrap();
    assert!(
        generated == committed,
        "rules/catalog.json is out of date: run `cargo run -p fastwaf-crs -- catalog` and commit the result"
    );
}

#[test]
fn generation_is_deterministic() {
    let a = generate(&rules_dir()).unwrap();
    let b = generate(&rules_dir()).unwrap();
    assert_eq!(a, b);
}

/// A scratch copy of the inputs under the target directory.
fn copy_inputs(name: &str) -> PathBuf {
    let dst = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dst);
    copy_dir(&rules_dir(), &dst);
    dst
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for e in std::fs::read_dir(src).unwrap() {
        let e = e.unwrap();
        let to = dst.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &to);
        } else {
            std::fs::copy(e.path(), to).unwrap();
        }
    }
}

fn invalid(dir: &Path) -> String {
    match generate(dir) {
        Err(CatalogError::Invalid(errs)) => errs.join("\n"),
        Err(e) => panic!("expected an invalid catalog, got {e}"),
        Ok(_) => panic!("expected an invalid catalog"),
    }
}

#[test]
fn curated_text_for_an_unknown_rule_is_rejected() {
    let dir = copy_inputs("catalog-unknown-rule");
    let path = dir.join("catalog/rules.yaml");
    let text = std::fs::read_to_string(&path).unwrap().replacen(
        "rules:\n",
        "rules:\n  - id: \"999999\"\n    summary: no such rule\n",
        1,
    );
    std::fs::write(&path, text).unwrap();
    assert!(invalid(&dir).contains("999999"));
}

#[test]
fn curated_text_for_an_unused_family_is_rejected() {
    let dir = copy_inputs("catalog-unknown-family");
    let path = dir.join("catalog/families.yaml");
    let text = std::fs::read_to_string(&path).unwrap().replacen(
        "families:\n",
        "families:\n  - family: nosuch\n    summary: x\n    danger: y\n",
        1,
    );
    std::fs::write(&path, text).unwrap();
    assert!(invalid(&dir).contains("family nosuch"));
}

#[test]
fn a_family_without_text_is_rejected() {
    let dir = copy_inputs("catalog-missing-family");
    let path = dir.join("catalog/families.yaml");
    let text = std::fs::read_to_string(&path).unwrap();
    let start = text.find("  - family: scanner\n").unwrap();
    let end = start + text[start + 1..].find("  - family: ").unwrap() + 1;
    std::fs::write(&path, format!("{}{}", &text[..start], &text[end..])).unwrap();
    assert!(invalid(&dir).contains("family scanner has no curated text"));
}

#[test]
fn a_pack_rule_without_curated_text_is_rejected() {
    let dir = copy_inputs("catalog-pack-text");
    let path = dir.join("catalog/rules.yaml");
    let text = std::fs::read_to_string(&path).unwrap();
    let start = text.find("  - id: gitlab-0001\n").unwrap();
    let end = start + text[start + 1..].find("  - id: ").unwrap() + 1;
    std::fs::write(&path, format!("{}{}", &text[..start], &text[end..])).unwrap();
    assert!(invalid(&dir).contains("gitlab-0001: needs curated text"));
}

#[test]
fn a_missing_upstream_line_is_rejected() {
    let dir = copy_inputs("catalog-upstream");
    let path = dir.join("crs/v4.31.0/upstream.yaml");
    let text = std::fs::read_to_string(&path).unwrap();
    let start = text.find("  - id: \"942100\"\n").unwrap();
    let end = start + text[start + 1..].find("  - id: ").unwrap() + 1;
    std::fs::write(&path, format!("{}{}", &text[..start], &text[end..])).unwrap();
    assert!(invalid(&dir).contains("942100: no entry"));
}

#[test]
fn advisory_links() {
    assert_eq!(
        advisory_url("CVE-2026-27886").as_deref(),
        Some("https://nvd.nist.gov/vuln/detail/CVE-2026-27886")
    );
    assert_eq!(
        advisory_url("GHSA-rjg2-95x7-8qmx").as_deref(),
        Some("https://github.com/advisories/GHSA-rjg2-95x7-8qmx")
    );
    assert_eq!(
        advisory_url("SA-CORE-2026-004").as_deref(),
        Some("https://www.drupal.org/sa-core-2026-004")
    );
    for bad in [
        "CVE-26-1",
        "CVE-2026-12",
        "GHSA-xxxx",
        "GHSA-ABCD-1234-5678",
        "VENDOR-1",
        "",
    ] {
        assert_eq!(advisory_url(bad), None, "{bad}");
    }
}

#[test]
fn url_check() {
    assert!(check_url("https://github.com/frans-hub-io/fastwaf/blob/main/rules/a.yaml#L3").is_ok());
    for bad in [
        "http://example.com/",
        "https:///x",
        "https://localhost/x",
        "https://example.com/a b",
        "https://example.com/a#b#c",
        "https://example.com/<x>",
    ] {
        assert!(check_url(bad).is_err(), "{bad}");
    }
}
