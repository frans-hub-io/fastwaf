//! `fastwaf rules gate`: the shipped packs pass; a broad rule, a missed variant, a broken pack,
//! a corpus that CRS blocks and a missed time budget each fail the gate.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use fastwaf::gate::{GateOptions, GateReport, run_gate};

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/gate")
}

fn corpora() -> Vec<PathBuf> {
    vec![
        fixtures().join("corpus/strapi"),
        fixtures().join("corpus/shop"),
    ]
}

fn strapi() -> GateOptions {
    GateOptions {
        packs: vec![repo().join("rules/cve/strapi.yaml")],
        samples: vec![repo().join("rules/cve/samples/strapi.yaml")],
        corpora: corpora(),
        crs_paranoia: 1,
        budget_iterations: 2,
        ..GateOptions::default()
    }
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, text).expect("write");
    p
}

const BROAD_PACK: &str = r#"apiVersion: rules.fastwaf.franshub.io/v1
kind: VirtualPatchPack
metadata: {name: broad, version: "1", product: Strapi}
rules:
  - id: broad-0001
    advisories: [CVE-2026-27886]
    reviewBy: "2027-06-30"
    targets: [query.raw]
    transforms: [urlDecodeUni, lowercase]
    match: {rx: '(?:^|&)filters\['}
"#;

const BROAD_SAMPLES: &str = r#"pack: broad
attack:
  - rule: broad-0001
    request: "GET /api/articles?filters[updatedBy][password][$startsWith]=a"
legitimate:
  - "GET /api/articles"
"#;

fn assert_failed(r: &GateReport, needle: &str) {
    assert!(!r.passed, "{}", r.summary());
    assert!(
        r.problems.iter().any(|p| p.contains(needle)),
        "{needle}: {:?}",
        r.problems
    );
}

#[test]
fn the_strapi_pack_passes() {
    let mut opts = strapi();
    opts.budget_us = Some(if cfg!(debug_assertions) { 5000.0 } else { 50.0 });
    let r = run_gate(&opts).expect("inputs load");
    assert!(r.passed, "{}", r.summary());
    assert_eq!(r.attack.blocked, r.attack.total);
    assert!(r.attack.total >= 20);
    assert_eq!(r.corpora.len(), 2);
    for c in &r.corpora {
        assert_eq!(c.clean, c.total, "{}", c.product);
        assert_eq!(c.hits_by_rule.len(), 2, "every rule against every corpus");
    }
    let b = r.budget.as_ref().expect("budget measured");
    assert_eq!(b.rules.len(), 2);
    assert!(b.rules.iter().all(|t| t.ok && t.p99_us <= t.max_us));
    assert!(r.summary().contains("result: PASS"));
}

#[test]
fn a_broad_rule_fails_on_the_corpus() {
    let dir = common::scratch("gate-broad");
    let opts = GateOptions {
        packs: vec![write(&dir, "broad.yaml", BROAD_PACK)],
        samples: vec![write(&dir, "broad-samples.yaml", BROAD_SAMPLES)],
        corpora: corpora(),
        crs_paranoia: 1,
        ..GateOptions::default()
    };
    let r = run_gate(&opts).expect("inputs load");
    assert_eq!(r.attack.blocked, 1, "the attack itself blocks");
    assert_failed(&r, "corpus strapi");
    let strapi = &r.corpora[0];
    assert!(strapi.hits_by_rule["broad-0001"] > 5, "{strapi:?}");
    assert!(
        strapi
            .failures
            .iter()
            .all(|f| f.problem.contains("broad-0001")),
    );
    let shop = &r.corpora[1];
    assert_eq!(
        shop.clean, shop.total,
        "the form body is not the query string"
    );
}

#[test]
fn a_missed_variant_fails() {
    let dir = common::scratch("gate-variant");
    let variants = write(
        &dir,
        "variants.json",
        r#"{"pack":"strapi","attack":[
            {"rule":"strapi-0001","request":"GET /api/articles?where%5BupdatedBy%5D%5Bemail%5D%5B%24eq%5D=a","variant":"pct-brackets","of":0},
            {"rule":"strapi-0001","request":"GET /api/articles?sort[updatedBy][password]=asc","variant":"other-param","of":0},
            {"rule":"strapi-0002","request":"GET /api/articles?where[updatedBy][email]=a","variant":"wrong-rule","of":0}
        ]}"#,
    );
    let mut opts = strapi();
    opts.variants = vec![variants];
    let r = run_gate(&opts).expect("inputs load");
    assert_eq!((r.variants.total, r.variants.blocked), (3, 1));
    assert_eq!(r.variants.by_variant["pct-brackets"], [1, 1]);
    assert_eq!(r.variants.by_variant["other-param"], [1, 0]);
    assert!(
        r.variants.failures[1]
            .problem
            .contains("not by strapi-0002")
    );
    assert_failed(&r, "2 of 3 variants not blocked");
}

#[test]
fn variants_with_bodies_go_through_body_parsing() {
    let dir = common::scratch("gate-bodies");
    let pack = write(
        &dir,
        "body.yaml",
        r#"apiVersion: rules.fastwaf.franshub.io/v1
kind: VirtualPatchPack
metadata: {name: body, version: "1", product: Shop}
rules:
  - id: body-0001
    advisories: [CVE-2000-0001]
    reviewBy: "2030-01-01"
    targets: [body.names, query.names]
    transforms: [urlDecodeUni, lowercase]
    match: {rx: 'resetpasswordtoken'}
"#,
    );
    let samples = write(
        &dir,
        "body-samples.yaml",
        r#"pack: body
attack:
  - rule: body-0001
    request:
      method: POST
      target: /shop/users/search
      headers:
        - [content-type, application/json]
      body: '{"where":{"owner":{"resetPasswordToken":{"$startsWith":"a"}}}}'
  - rule: body-0001
    request:
      method: POST
      target: /shop/users/search
      headers:
        - [content-type, application/x-www-form-urlencoded]
      body: "where%5Bowner%5D%5BresetPassword%54oken%5D=a"
  - rule: body-0001
    request: "GET /shop/users?RESETPASSWORDTOKEN=a"
"#,
    );
    let r = run_gate(&GateOptions {
        packs: vec![pack],
        samples: vec![samples],
        corpora: corpora(),
        crs_paranoia: 1,
        ..GateOptions::default()
    })
    .expect("inputs load");
    assert!(r.passed, "{}", r.summary());
    assert_eq!(r.attack.blocked, 3);
}

#[test]
fn broken_packs_and_rules_without_samples_fail() {
    let dir = common::scratch("gate-broken");
    let expiring = BROAD_PACK.replace(
        "    reviewBy:",
        "    expires: \"2027-01-01\"\n    reviewBy:",
    );
    let r = run_gate(&GateOptions {
        packs: vec![write(&dir, "expiring.yaml", &expiring)],
        samples: vec![write(&dir, "s.yaml", BROAD_SAMPLES)],
        crs_paranoia: 1,
        ..GateOptions::default()
    })
    .expect("inputs load");
    assert_failed(&r, "has errors");
    assert!(!r.packs[0].clean);

    let r = run_gate(&GateOptions {
        packs: vec![write(&dir, "broad.yaml", BROAD_PACK)],
        crs_paranoia: 1,
        ..GateOptions::default()
    })
    .expect("inputs load");
    assert_failed(&r, "broad-0001 has no attack sample");

    let missing = run_gate(&GateOptions {
        packs: vec![dir.join("absent.yaml")],
        crs_paranoia: 1,
        ..GateOptions::default()
    });
    assert!(missing.is_err());
    let bad_corpus = run_gate(&GateOptions {
        packs: vec![write(&dir, "broad2.yaml", BROAD_PACK)],
        corpora: vec![dir.join("no-such-corpus")],
        crs_paranoia: 1,
        ..GateOptions::default()
    });
    assert!(bad_corpus.is_err());
}

#[test]
fn crs_baseline_flags_corpus_requests_and_counts_attacks() {
    let dir = common::scratch("gate-crs");
    let noisy = dir.join("noisy");
    std::fs::create_dir_all(&noisy).expect("dir");
    write(
        &noisy,
        "c.yaml",
        "product: noisy\nrequests:\n  - \"GET /api/articles?filters[title][$eq]=hello\"\n  - \"GET /api/articles?filters[title][$contains]=hello\"\n",
    );
    let mut opts = strapi();
    opts.crs_baseline = true;
    opts.corpora = vec![fixtures().join("corpus/strapi"), noisy];
    let r = run_gate(&opts).expect("inputs load");
    let c = r.crs_baseline.as_ref().expect("baseline ran");
    assert_eq!((c.paranoia, c.threshold), (1, 5));
    assert_eq!(c.corpus.blocked, 1, "{:?}", c.corpus_failures);
    assert!(c.corpus_failures[0].request.target.contains("$eq"));
    assert!(
        c.corpus_failures[0]
            .outcome
            .rules
            .contains(&"942290".to_owned())
    );
    assert_eq!(c.attack.total, r.attack.total);
    assert!(
        c.attack.blocked < c.attack.total,
        "CRS alone misses part of the attack"
    );
    assert_failed(&r, "CRS baseline at paranoia 1: 1 of");
    assert_eq!(
        r.corpora.iter().map(|c| c.clean).sum::<usize>(),
        r.corpora.iter().map(|c| c.total).sum::<usize>(),
        "the pack itself is clean"
    );
}

#[test]
fn a_missed_budget_fails() {
    let mut opts = strapi();
    opts.corpora = vec![fixtures().join("corpus/strapi")];
    opts.budget_us = Some(1e-6);
    let r = run_gate(&opts).expect("inputs load");
    let b = r.budget.as_ref().expect("budget measured");
    for t in &b.rules {
        assert_eq!(t.ok, t.mean_us <= 1e-6);
    }
    assert_eq!(r.passed, b.rules.iter().all(|t| t.ok));
}

#[test]
fn the_binary_exits_by_result() {
    let dir = common::scratch("gate-cli");
    let report = dir.join("report.json");
    let run = |args: &[&std::ffi::OsStr]| {
        Command::new(env!("CARGO_BIN_EXE_fastwaf"))
            .args(["rules", "gate"])
            .args(args)
            .output()
            .expect("run")
    };
    let pack = repo().join("rules/cve/strapi.yaml");
    let samples = repo().join("rules/cve/samples/strapi.yaml");
    let corpus = fixtures().join("corpus/strapi");
    let ok = run(&[
        "--pack".as_ref(),
        pack.as_os_str(),
        "--samples".as_ref(),
        samples.as_os_str(),
        "--corpus".as_ref(),
        corpus.as_os_str(),
        "--report".as_ref(),
        report.as_os_str(),
    ]);
    let text = String::from_utf8_lossy(&ok.stdout);
    assert_eq!(ok.status.code(), Some(0), "{text}");
    assert!(text.contains("result: PASS"), "{text}");
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).expect("report")).expect("json");
    assert_eq!(json["passed"], true);
    assert_eq!(json["packs"][0]["name"], "strapi");

    let broad = write(&dir, "broad.yaml", BROAD_PACK);
    let broad_samples = write(&dir, "broad-samples.yaml", BROAD_SAMPLES);
    let fail = run(&[
        "--pack".as_ref(),
        broad.as_os_str(),
        "--samples".as_ref(),
        broad_samples.as_os_str(),
        "--corpus".as_ref(),
        corpus.as_os_str(),
    ]);
    assert_eq!(fail.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&fail.stdout).contains("result: FAIL"));

    let absent = dir.join("absent.yaml");
    let input = run(&["--pack".as_ref(), absent.as_os_str()]);
    assert_eq!(input.status.code(), Some(2));
    let budget = run(&[
        "--pack".as_ref(),
        pack.as_os_str(),
        "--budget-us".as_ref(),
        "-1".as_ref(),
    ]);
    assert_eq!(budget.status.code(), Some(2));
}
