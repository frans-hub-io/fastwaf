//! Built-in detectors through the core traits and through `detect:` rules, on samples from the
//! vendored libinjection corpus.

mod common;

use common::{compile_yaml, rule};
use fastwaf_core::{Detector, FieldRef, FindingKind, Findings, Location, PluginRegistry};
use fastwaf_rules::{Pair, RequestFields, SqliDetector, Transform, XssDetector, builtin_detectors};

const SQLI_SQLMAP: &str =
    include_str!("../../fastwaf-libinjection/tests/data/samples/sqli-sqlmap_examples.txt");
const SQLI_MISC: &str = include_str!("../../fastwaf-libinjection/tests/data/samples/sqli-misc.txt");
const XSS_OWASP: &str =
    include_str!("../../fastwaf-libinjection/tests/data/samples/xss-owasp-cheatsheet-20131120.txt");
const FALSE_POSITIVES: &str =
    include_str!("../../fastwaf-libinjection/tests/data/samples/false_positives.txt");

fn samples(file: &str) -> Vec<Vec<u8>> {
    file.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut out = Vec::new();
            if Transform::UrlDecode.apply(l.as_bytes(), &mut out) {
                out
            } else {
                l.as_bytes().to_vec()
            }
        })
        .collect()
}

fn inspect(det: &dyn Detector, value: &[u8]) -> Findings {
    let compiled = det.compile(&serde_json::Value::Null).unwrap();
    assert!(compiled.media_types().is_empty());
    let mut out = Findings::new();
    compiled.inspect_field(
        &FieldRef {
            location: Location::Query,
            name: "q",
            value,
        },
        &mut out,
    );
    out
}

#[test]
fn detectors_through_core_traits() {
    let sqli = SqliDetector;
    assert_eq!(sqli.id(), "sqli");
    assert_eq!(sqli.feature(), None);
    let f = inspect(&sqli, b"1' OR '1'='1");
    assert_eq!(f.len(), 1);
    let finding = f.iter().next().unwrap();
    assert_eq!(finding.kind, FindingKind::Detector);
    assert_eq!(finding.rule.as_deref(), Some("sqli"));
    assert_eq!(finding.field.as_deref(), Some("q"));
    assert_eq!(finding.score, 0);
    assert!(!finding.counted);
    for benign in [
        &b"shoes size 42"[..],
        b"https://example.com/search?q=rust",
        b"O'Reilly",
        b"",
    ] {
        assert!(inspect(&sqli, benign).is_empty(), "{benign:?}");
    }
    for attack in [
        &b"1 UNION SELECT username, password FROM users--"[..],
        b"admin'--",
        b"1; DROP TABLE users",
        b"1) AND (SELECT 1 FROM (SELECT SLEEP(5))x)--",
    ] {
        assert_eq!(
            inspect(&sqli, attack).len(),
            1,
            "{:?}",
            String::from_utf8_lossy(attack)
        );
    }
    let xss = XssDetector;
    assert_eq!(xss.id(), "xss");
    for attack in [
        &b"<script>alert(1)</script>"[..],
        b"<img src=x onerror=alert(1)>",
        b"<svg/onload=alert(1)>",
        b"<a href=\"javascript:alert(1)\">x</a>",
    ] {
        assert_eq!(
            inspect(&xss, attack).len(),
            1,
            "{:?}",
            String::from_utf8_lossy(attack)
        );
    }
    for benign in [
        &b"see https://example.com for details"[..],
        b"1 < 2 and 3 > 2",
        b"",
    ] {
        assert!(inspect(&xss, benign).is_empty(), "{benign:?}");
    }
    assert!(sqli.compile(&serde_json::json!({})).is_ok());
    assert!(sqli.compile(&serde_json::json!({"level": 2})).is_err());
    let body = inspect(&sqli, b"x");
    assert!(body.is_empty());
}

#[test]
fn registry_assembly() {
    let mut reg = PluginRegistry::new();
    reg.detectors.extend(builtin_detectors());
    let ids: Vec<String> = reg.plugin_ids().into_iter().map(|p| p.id).collect();
    assert_eq!(ids, vec!["sqli", "xss"]);
    assert!(reg.detector("sqli").is_some());
}

fn rate(det: &dyn Detector, file: &str) -> (usize, usize) {
    let s = samples(file);
    let hits = s.iter().filter(|v| !inspect(det, v).is_empty()).count();
    (hits, s.len())
}

#[test]
fn corpus_samples() {
    let (hits, total) = rate(&SqliDetector, SQLI_SQLMAP);
    println!("sqlmap {hits}/{total}");
    assert!(total >= 5 && hits == total, "sqlmap {hits}/{total}");
    let (hits, total) = rate(&SqliDetector, SQLI_MISC);
    println!("misc {hits}/{total}");
    assert!(
        total >= 5 && hits * 100 >= total * 90,
        "misc {hits}/{total}"
    );
    let (hits, total) = rate(&XssDetector, XSS_OWASP);
    println!("xss {hits}/{total}");
    assert!(total > 10 && hits * 100 >= total * 80, "xss {hits}/{total}");
    let (hits, total) = rate(&SqliDetector, FALSE_POSITIVES);
    println!("false positives {hits}/{total}");
    assert!(
        total > 10 && hits * 100 <= total * 5,
        "false positives {hits}/{total}"
    );
}

#[test]
fn detect_rules_report_the_rule_finding() {
    let set = compile_yaml(&format!(
        "{}{}",
        rule(
            "d-sqli",
            "[query.values]",
            "[urlDecodeUni]",
            "{detect: sqli}"
        ),
        rule(
            "d-xss",
            "[query.values]",
            "[urlDecodeUni, htmlEntityDecode]",
            "{detect: xss}"
        ),
    ));
    for line in samples(SQLI_SQLMAP).iter().take(20) {
        let query = [Pair::new(b"id", line)];
        let f = common::eval(
            &set,
            &RequestFields {
                query: &query,
                ..RequestFields::default()
            },
        );
        if fastwaf_libinjection::detect_sqli(line).is_some() {
            let s = f
                .iter()
                .find(|x| x.rule.as_deref() == Some("d-sqli"))
                .unwrap();
            assert_eq!(s.kind, FindingKind::Signature);
            assert_eq!(s.score, 5);
            assert_eq!(s.field.as_deref(), Some("id"));
            assert_eq!(s.transforms, vec!["urlDecodeUni"]);
        }
    }
    let query = [Pair::new(b"q", b"%3Csvg%2Fonload%3Dalert(1)%3E")];
    let f = common::eval(
        &set,
        &RequestFields {
            query: &query,
            ..RequestFields::default()
        },
    );
    assert_eq!(common::ids(&f), vec!["d-xss"]);
}
