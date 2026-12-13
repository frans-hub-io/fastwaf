//! `fastwaf rules gate`: the shipped packs pass; a broad rule, a missed variant, a broken pack,
//! a corpus that CRS blocks outside its `crsExpected` and a missed time budget each fail the
//! gate; a corpus file's `contentTypes` apply to that file only.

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
    assert_eq!(c.corpus_failures.len(), 1, "{:?}", c.corpus_failures);
    assert!(c.corpus_failures[0].request.target.contains("$eq"));
    assert!(
        c.corpus_failures[0].origin.contains("noisy"),
        "the same request is expected only in the file that lists 942290"
    );
    assert_eq!(c.corpus_expected, 5, "{:?}", c.corpus_expected_blocks);
    assert_eq!(c.corpus.blocked, 6);
    assert_eq!(c.expected_by_rule["942290"], 5);
    assert_eq!(c.by_corpus["strapi"].expected, 5);
    assert_eq!(c.by_corpus["strapi"].expected_rules["942290"], 5);
    assert_eq!(c.by_corpus["noisy"].expected, 0);
    assert_eq!(c.by_corpus["noisy"].rules["942290"], 1);
    assert!(c.corpus_expected_blocks.iter().all(|f| {
        f.problem
            .starts_with("expected CRS false positive (942290)")
    }));
    assert!(
        r.summary()
            .contains("expected CRS false positives 5 (per rule: 942290 5)")
    );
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

fn git_corpus(dir: &Path, name: &str, settings: &str) {
    std::fs::create_dir_all(dir).expect("dir");
    write(
        dir,
        name,
        &format!(
            r#"product: gitlab
{settings}
requests:
  - "GET /example-group/example-project.git/info/refs?service=git-upload-pack"
  - method: POST
    target: /example-group/example-project.git/git-upload-pack
    headers:
      - [content-type, application/x-git-upload-pack-request]
      - [git-protocol, version=2]
    body: "0014command=ls-refs\n0000"
  - "GET /api/v4/projects/42"
"#
        ),
    );
}

const GIT_EXPECTED: &str = r#"crsExpected:
  - rule: 930130
    reason: "Git smart HTTP paths end in .git/info/refs and .git/git-upload-pack"
  - rule: "942290"
    reason: "not needed by any request here"
"#;

#[test]
fn crs_expected_and_content_types_apply_per_file() {
    let dir = common::scratch("gate-crs-expected");
    let git = dir.join("git");
    git_corpus(
        &git,
        "a-configured.yaml",
        &format!(
            "contentTypes: [application/x-git-upload-pack-request]
{GIT_EXPECTED}"
        ),
    );
    git_corpus(&git, "b-default-types.yaml", GIT_EXPECTED);
    let mut opts = strapi();
    opts.crs_baseline = true;
    opts.corpora = vec![fixtures().join("corpus/strapi"), git.clone()];
    let r = run_gate(&opts).expect("inputs load");
    let c = r.crs_baseline.as_ref().expect("baseline ran");
    let g = &c.by_corpus["gitlab"];
    assert_eq!((g.total, g.blocked, g.expected), (6, 4, 3), "{g:?}");
    assert_eq!(g.expected_rules["930130"], 3);
    assert_eq!(c.corpus_failures.len(), 1, "{:?}", c.corpus_failures);
    let f = &c.corpus_failures[0];
    assert!(f.origin.contains("b-default-types.yaml"), "{}", f.origin);
    assert_eq!(f.request.method, "POST");
    assert!(
        f.outcome
            .scored
            .contains(&"body.contentTypeNotAllowed".to_owned()),
        "without contentTypes the git body type scores: {:?}",
        f.outcome
    );
    assert_eq!(
        g.unused_expected.len(),
        2,
        "942290 is listed in both files and needed by neither: {:?}",
        g.unused_expected
    );
    assert!(g.unused_expected.iter().all(|u| u.starts_with("942290 (")));
    assert_failed(
        &r,
        "paranoia 1: 1 of 42 corpus requests blocked outside crsExpected",
    );
    let gitlab = r
        .corpora
        .iter()
        .find(|c| c.product == "gitlab")
        .expect("gitlab");
    assert_eq!((gitlab.files, gitlab.total), (Some(2), 6));

    let ok = dir.join("git-ok");
    git_corpus(
        &ok,
        "git.yaml",
        &format!(
            "contentTypes: [Application/X-Git-Upload-Pack-Request]
{GIT_EXPECTED}"
        ),
    );
    opts.corpora = vec![fixtures().join("corpus/strapi"), ok];
    let r = run_gate(&opts).expect("inputs load");
    assert!(r.passed, "{}", r.summary());
    assert_eq!(
        r.crs_baseline.as_ref().expect("baseline").corpus_expected,
        7
    );
}

#[test]
fn malformed_crs_expected_and_content_types_are_input_errors() {
    let dir = common::scratch("gate-crs-expected-bad");
    let cases = [
        (
            "unknown-rule",
            "crsExpected:\n  - {rule: \"999999\", reason: \"no such rule\"}\n",
            "crsExpected rule 999999 is not a rule of CRS",
        ),
        (
            "engine-finding",
            "crsExpected:\n  - {rule: body.contentTypeNotAllowed, reason: \"use contentTypes\"}\n",
            "is not a rule of CRS",
        ),
        (
            "no-reason",
            "crsExpected:\n  - {rule: \"930130\"}\n",
            "reason (one line) is required",
        ),
        (
            "two-lines",
            "crsExpected:\n  - {rule: \"930130\", reason: \"a\\nb\"}\n",
            "reason (one line) is required",
        ),
        (
            "twice",
            "crsExpected:\n  - {rule: \"930130\", reason: a}\n  - {rule: 930130, reason: b}\n",
            "listed twice",
        ),
        (
            "bad-type",
            "contentTypes: [git-upload-pack]\n",
            "not a media range",
        ),
        (
            "type-with-parameters",
            "contentTypes: [\"text/plain; charset=utf-8\"]\n",
            "not a media range",
        ),
    ];
    for (name, settings, needle) in cases {
        let d = dir.join(name);
        git_corpus(&d, "c.yaml", settings);
        let mut opts = strapi();
        opts.crs_baseline = true;
        opts.corpora = vec![d];
        let e = run_gate(&opts).expect_err(name);
        assert!(e.contains(needle), "{name}: {e}");
    }
    let many: Vec<String> = (0..22).map(|i| format!("application/x-t{i}")).collect();
    let d = dir.join("too-many");
    git_corpus(
        &d,
        "c.yaml",
        &format!(
            "contentTypes: [{}]
",
            many.join(", ")
        ),
    );
    let mut opts = strapi();
    opts.corpora = vec![d];
    let e = run_gate(&opts).expect_err("too many");
    assert!(e.contains("at most 32"), "{e}");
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
