//! Summary of a go-ftw run against the data plane (`scripts/ftw/run.sh`): per CRS test family,
//! test outcomes (pass, unexpected failure, expected failure from `ftw-overrides.yaml`,
//! unexpected pass), the expectation tally in the same terms as the offline [`crate::smoke`]
//! replay (from the rule ids go-ftw found in the WAF log per stage), failure causes, and the
//! rule-level comparison with the replay.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::Path;

use serde_json::Value;

use crate::smoke::{Replay, Tally, crs_id, ids_of};

/// Expectations of one stage.
#[derive(Clone, Debug, Default)]
pub struct StageExpect {
    /// `log.expect_ids`.
    pub expect: BTreeSet<String>,
    /// `log.no_expect_ids`.
    pub no_expect: BTreeSet<String>,
    /// `status` (one or more codes).
    pub status: Vec<u64>,
    /// The stage sends `encoded_request`/`raw_request` (the replay skips these).
    pub raw: bool,
}

/// One go-ftw test.
#[derive(Clone, Debug)]
pub struct TestCase {
    /// Test directory (CRS file family), e.g. `REQUEST-942-APPLICATION-ATTACK-SQLI`.
    pub family: String,
    /// `<rule_id>` of the test file.
    pub file_rule: String,
    /// `test_id`.
    pub test_id: u64,
    /// Stages.
    pub stages: Vec<StageExpect>,
}

impl TestCase {
    /// go-ftw's test name, `<rule_id>-<test_id>`.
    pub fn name(&self) -> String {
        format!("{}-{}", self.file_rule, self.test_id)
    }
}

fn status_of(v: Option<&Value>) -> Vec<u64> {
    match v {
        Some(Value::Number(n)) => n.as_u64().into_iter().collect(),
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_u64).collect(),
        _ => Vec::new(),
    }
}

/// Reads every test file under `tests_dir` (`<family>/<rule>.yaml` or `.yml`, as go-ftw's
/// default glob).
pub fn load_tests(tests_dir: &Path) -> std::io::Result<Vec<TestCase>> {
    let mut out = Vec::new();
    let mut dirs: Vec<_> = std::fs::read_dir(tests_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for d in dirs {
        let family = d
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut files: Vec<_> = std::fs::read_dir(&d)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "yaml" || x == "yml"))
            .collect();
        files.sort();
        for f in files {
            let text = std::fs::read_to_string(&f)?;
            let Ok(doc) = serde_saphyr::from_str::<Value>(&text) else {
                continue;
            };
            let file_rule = doc
                .get("rule_id")
                .map(|v| v.to_string().trim_matches('"').to_owned())
                .unwrap_or_default();
            for t in doc
                .get("tests")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(test_id) = t.get("test_id").and_then(Value::as_u64) else {
                    continue;
                };
                let stages = t
                    .get("stages")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|s| {
                        let input = s.get("input");
                        let output = s.get("output");
                        let log = output.and_then(|o| o.get("log"));
                        StageExpect {
                            expect: ids_of(log.and_then(|l| l.get("expect_ids"))),
                            no_expect: ids_of(log.and_then(|l| l.get("no_expect_ids"))),
                            status: status_of(output.and_then(|o| o.get("status"))),
                            raw: input.is_some_and(|i| {
                                i.get("encoded_request").is_some() || i.get("raw_request").is_some()
                            }),
                        }
                    })
                    .collect();
                out.push(TestCase {
                    family: family.clone(),
                    file_rule: file_rule.clone(),
                    test_id,
                    stages,
                });
            }
        }
    }
    Ok(out)
}

/// The go-ftw JSON result (`-o json -f <file> --report-triggered-rules`).
#[derive(Clone, Debug, Default)]
pub struct FtwResults {
    /// Passed tests.
    pub success: BTreeSet<String>,
    /// Failed tests (including forced failures).
    pub failed: BTreeSet<String>,
    /// Skipped or ignored tests.
    pub skipped: BTreeSet<String>,
    /// Rule ids found in the log per test and stage.
    pub triggered: HashMap<String, Vec<BTreeSet<String>>>,
}

fn names(v: &Value, key: &str) -> BTreeSet<String> {
    v.get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

/// Parses the go-ftw JSON result.
pub fn parse_results(text: &str) -> Result<FtwResults, serde_json::Error> {
    let v: Value = serde_json::from_str(text)?;
    let mut r = FtwResults {
        success: names(&v, "success"),
        failed: names(&v, "failed"),
        skipped: names(&v, "skipped"),
        triggered: HashMap::new(),
    };
    r.success.extend(names(&v, "forced-pass"));
    r.failed.extend(names(&v, "forced-fail"));
    r.skipped.extend(names(&v, "ignored"));
    if let Some(map) = v.get("triggered-rules").and_then(Value::as_object) {
        for (test, stages) in map {
            let stages = stages
                .as_array()
                .into_iter()
                .flatten()
                .map(|s| {
                    s.as_array()
                        .into_iter()
                        .flatten()
                        .map(|id| id.to_string())
                        .collect()
                })
                .collect();
            r.triggered.insert(test.clone(), stages);
        }
    }
    Ok(r)
}

/// Test names (`<rule_id>-<test_id>`) listed in `ftw-overrides.yaml`.
pub fn parse_overrides(text: &str) -> BTreeSet<String> {
    let Ok(doc) = serde_saphyr::from_str::<Value>(text) else {
        return BTreeSet::new();
    };
    let mut out = BTreeSet::new();
    for o in doc
        .get("test_overrides")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(rule) = o
            .get("rule_id")
            .map(|v| v.to_string().trim_matches('"').to_owned())
        else {
            continue;
        };
        for t in o
            .get("test_ids")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_u64)
        {
            out.insert(format!("{rule}-{t}"));
        }
    }
    out
}

/// Outcome counts of one family.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcomes {
    /// Tests that ran.
    pub run: usize,
    /// Passed, not listed as expected failures.
    pub pass: usize,
    /// Failed, not listed.
    pub fail: usize,
    /// Failed and listed in `ftw-overrides.yaml`.
    pub expected_fail: usize,
    /// Passed although listed.
    pub unexpected_pass: usize,
    /// Skipped or ignored.
    pub skipped: usize,
}

/// Why an unexpected failure failed (first matching cause).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cause {
    /// The test expects a rule id outside the translated rule set (response rules, blocking
    /// evaluation, correlation, initialization), not listed in `ftw-overrides.yaml`.
    UntranslatedRule,
    /// Nothing was logged for any stage although a rule was expected.
    NothingLogged,
    /// An expected rule of the set did not fire.
    MissedRule,
    /// A rule the test says must not fire fired.
    FalseHit,
    /// Log expectations held; the status or response check failed.
    StatusOrResponse,
}

impl Cause {
    /// Short label.
    pub fn label(self) -> &'static str {
        match self {
            Cause::UntranslatedRule => "expects a rule outside the translated set",
            Cause::NothingLogged => "no rule logged (request blocked or rejected earlier?)",
            Cause::MissedRule => "expected rule did not fire",
            Cause::FalseHit => "unexpected rule fired",
            Cause::StatusOrResponse => "log ok; status/response check failed",
        }
    }
}

/// The report.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// Outcomes per family.
    pub outcomes: BTreeMap<String, Outcomes>,
    /// Expectation tally per family from the log (stages with raw requests are skipped, as in
    /// the replay).
    pub tally: BTreeMap<String, Tally>,
    /// Unexpected failures by cause: (cause, test names).
    pub causes: BTreeMap<Cause, Vec<String>>,
    /// Expected rules of the set that did not fire: (rule, test file rule, test id).
    pub misses: BTreeSet<(String, String, u64)>,
    /// Rules that fired against `no_expect_ids`: (rule, test file rule, test id).
    pub false_hits: BTreeSet<(String, String, u64)>,
    /// Tests with no result in the go-ftw output (not run).
    pub not_run: usize,
}

/// Builds the report. `known` holds the rule ids of the translated set (CRS ids, no `.full`).
pub fn build(
    tests: &[TestCase],
    results: &FtwResults,
    expected_failures: &BTreeSet<String>,
    known: &BTreeSet<String>,
) -> Report {
    let mut r = Report::default();
    let empty = Vec::new();
    for t in tests {
        let name = t.name();
        let o = r.outcomes.entry(t.family.clone()).or_default();
        let listed = expected_failures.contains(&name);
        let passed = results.success.contains(&name);
        let failed = results.failed.contains(&name);
        if results.skipped.contains(&name) {
            o.skipped += 1;
            continue;
        }
        if !passed && !failed {
            r.not_run += 1;
            continue;
        }
        o.run += 1;
        match (passed, listed) {
            (true, false) => o.pass += 1,
            (true, true) => o.unexpected_pass += 1,
            (false, true) => o.expected_fail += 1,
            (false, false) => o.fail += 1,
        }
        let triggered = results.triggered.get(&name).unwrap_or(&empty);
        let fired_at = |i: usize| -> BTreeSet<String> {
            triggered
                .get(i)
                .map(|s| s.iter().map(|x| crs_id(x).to_owned()).collect())
                .unwrap_or_default()
        };
        let tally = r.tally.entry(t.family.clone()).or_default();
        let mut cause: Option<Cause> = None;
        let mut any_logged = false;
        let mut expects_any = false;
        let mut missed_known = false;
        let mut false_hit = false;
        let mut untranslated = false;
        for (i, s) in t.stages.iter().enumerate() {
            let fired = fired_at(i);
            any_logged |= !fired.is_empty();
            expects_any |= !s.expect.is_empty();
            for e in &s.expect {
                if !known.contains(e) {
                    untranslated |= !fired.contains(e);
                    continue;
                }
                if !s.raw {
                    tally.expected += 1;
                }
                if fired.contains(e) {
                    if !s.raw {
                        tally.hit += 1;
                    }
                } else {
                    missed_known = true;
                    r.misses.insert((e.clone(), t.file_rule.clone(), t.test_id));
                }
            }
            for n in s.no_expect.iter().filter(|n| known.contains(*n)) {
                if !s.raw {
                    tally.not_expected += 1;
                }
                if fired.contains(n) {
                    if !s.raw {
                        tally.false_hits += 1;
                    }
                    false_hit = true;
                    r.false_hits
                        .insert((n.clone(), t.file_rule.clone(), t.test_id));
                }
            }
            if s.raw {
                tally.skipped += 1;
            }
        }
        if passed || listed {
            continue;
        }
        if untranslated {
            cause = Some(Cause::UntranslatedRule);
        } else if expects_any && !any_logged {
            cause = Some(Cause::NothingLogged);
        } else if missed_known {
            cause = Some(Cause::MissedRule);
        } else if false_hit {
            cause = Some(Cause::FalseHit);
        }
        r.causes
            .entry(cause.unwrap_or(Cause::StatusOrResponse))
            .or_default()
            .push(name);
    }
    r
}

fn top(items: impl Iterator<Item = String>, n: usize) -> Vec<(String, usize)> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for i in items {
        *counts.entry(i).or_default() += 1;
    }
    let mut v: Vec<(String, usize)> = counts.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

/// Renders the report; with `replay`, adds the replay tally per family and the rule-level
/// comparison of misses.
pub fn render(r: &Report, replay: Option<&Replay>) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "{:<40} {:>5} {:>5} {:>5} {:>6} {:>7} {:>5}",
        "family", "run", "pass", "fail", "xfail", "xpass", "skip"
    );
    let mut total = Outcomes::default();
    for (f, o) in &r.outcomes {
        let _ = writeln!(
            s,
            "{f:<40} {:>5} {:>5} {:>5} {:>6} {:>7} {:>5}",
            o.run, o.pass, o.fail, o.expected_fail, o.unexpected_pass, o.skipped
        );
        total.run += o.run;
        total.pass += o.pass;
        total.fail += o.fail;
        total.expected_fail += o.expected_fail;
        total.unexpected_pass += o.unexpected_pass;
        total.skipped += o.skipped;
    }
    let _ = writeln!(
        s,
        "{:<40} {:>5} {:>5} {:>5} {:>6} {:>7} {:>5}",
        "total",
        total.run,
        total.pass,
        total.fail,
        total.expected_fail,
        total.unexpected_pass,
        total.skipped
    );
    if r.not_run > 0 {
        let _ = writeln!(s, "tests without a go-ftw result: {}", r.not_run);
    }
    let _ = writeln!(s, "\nunexpected failures by cause:");
    for (c, tests) in &r.causes {
        let sample: Vec<&str> = tests.iter().take(8).map(String::as_str).collect();
        let _ = writeln!(
            s,
            "  {:>5}  {:<55} e.g. {}",
            tests.len(),
            c.label(),
            sample.join(" ")
        );
    }
    let _ = writeln!(s, "\nmost missed rules (go-ftw): ");
    for (rule, n) in top(r.misses.iter().map(|m| m.0.clone()), 15) {
        let _ = writeln!(s, "  {rule} x{n}");
    }
    let _ = writeln!(s, "most frequent false hits (go-ftw): ");
    for (rule, n) in top(r.false_hits.iter().map(|m| m.0.clone()), 15) {
        let _ = writeln!(s, "  {rule} x{n}");
    }
    let _ = writeln!(
        s,
        "\nexpectation tally (stages without raw requests, as in the replay):"
    );
    let _ = writeln!(
        s,
        "{:<40} {:>14} {:>14} {:>14}",
        "family", "hit/expected", "falseHit/neg", "replay hit/exp"
    );
    let mut ft = Tally::default();
    let mut rt = Tally::default();
    for (f, t) in &r.tally {
        let rep = replay.and_then(|x| x.tallies.get(f));
        let rep_s = rep.map_or_else(|| "-".to_owned(), |x| format!("{}/{}", x.hit, x.expected));
        let _ = writeln!(
            s,
            "{f:<40} {:>14} {:>14} {:>14}",
            format!("{}/{}", t.hit, t.expected),
            format!("{}/{}", t.false_hits, t.not_expected),
            rep_s
        );
        ft.hit += t.hit;
        ft.expected += t.expected;
        ft.false_hits += t.false_hits;
        ft.not_expected += t.not_expected;
        if let Some(x) = rep {
            rt.hit += x.hit;
            rt.expected += x.expected;
            rt.false_hits += x.false_hits;
            rt.not_expected += x.not_expected;
        }
    }
    let _ = writeln!(
        s,
        "{:<40} {:>14} {:>14} {:>14}",
        "total",
        format!("{}/{}", ft.hit, ft.expected),
        format!("{}/{}", ft.false_hits, ft.not_expected),
        if replay.is_some() {
            format!("{}/{}", rt.hit, rt.expected)
        } else {
            "-".to_owned()
        }
    );
    if let Some(rep) = replay {
        let rep_misses: BTreeSet<(String, String, u64)> = rep.misses.iter().cloned().collect();
        let rep_false: BTreeSet<(String, String, u64)> = rep.false_hits.iter().cloned().collect();
        let both = r.misses.intersection(&rep_misses).count();
        let ftw_only: Vec<&(String, String, u64)> = r.misses.difference(&rep_misses).collect();
        let replay_only = rep_misses.difference(&r.misses).count();
        let _ = writeln!(
            s,
            "\nreplay vs go-ftw misses: {both} in both (rule level), {} only through the gateway, {replay_only} only in the replay",
            ftw_only.len()
        );
        let _ = writeln!(s, "rules missed only through the gateway:");
        for (rule, n) in top(ftw_only.iter().map(|m| m.0.clone()), 15) {
            let _ = writeln!(s, "  {rule} x{n}");
        }
        let _ = writeln!(s, "misses only through the gateway (rule in test):");
        for (rule, file, test) in &ftw_only {
            let _ = writeln!(s, "  {rule} in {file}-{test}");
        }
        let fboth = r.false_hits.intersection(&rep_false).count();
        let _ = writeln!(
            s,
            "false hits: {fboth} in both, {} only through the gateway, {} only in the replay",
            r.false_hits.difference(&rep_false).count(),
            rep_false.difference(&r.false_hits).count()
        );
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_outcomes_and_causes() {
        let st = |e: &[&str], n: &[&str]| StageExpect {
            expect: e.iter().map(|x| (*x).to_owned()).collect(),
            no_expect: n.iter().map(|x| (*x).to_owned()).collect(),
            status: vec![],
            raw: false,
        };
        let tc = |rule: &str, id: u64, s: StageExpect| TestCase {
            family: "F".into(),
            file_rule: rule.into(),
            test_id: id,
            stages: vec![s],
        };
        let tests = vec![
            tc("1", 1, st(&["1"], &[])),
            tc("1", 2, st(&["1"], &[])),
            tc("1", 3, st(&[], &["1"])),
            tc("2", 1, st(&["9"], &[])),
            tc("1", 4, st(&["1"], &[])),
            tc("1", 5, st(&["1"], &[])),
        ];
        let results = parse_results(
            r#"{"success":["1-1","1-5"],"failed":["1-2","1-3","2-1","1-4"],"skipped":[],
               "triggered-rules":{"1-1":[[1]],"1-2":[[]],"1-3":[[1]],"2-1":[[]],"1-4":[[1]],"1-5":[[1]]}}"#,
        )
        .unwrap();
        let known: BTreeSet<String> = ["1".to_owned()].into();
        let listed: BTreeSet<String> = ["1-4".to_owned(), "1-5".to_owned()].into();
        let r = build(&tests, &results, &listed, &known);
        let o = &r.outcomes["F"];
        assert_eq!(
            (o.run, o.pass, o.fail, o.expected_fail, o.unexpected_pass),
            (6, 1, 3, 1, 1)
        );
        assert_eq!(r.causes[&Cause::NothingLogged], vec!["1-2".to_owned()]);
        assert_eq!(r.causes[&Cause::FalseHit], vec!["1-3".to_owned()]);
        assert_eq!(r.causes[&Cause::UntranslatedRule], vec!["2-1".to_owned()]);
        assert_eq!(r.tally["F"].expected, 4);
        assert_eq!(r.tally["F"].hit, 3);
        assert_eq!(r.tally["F"].false_hits, 1);
        assert_eq!(
            parse_overrides("test_overrides:\n  - rule_id: 7\n    test_ids: [1, 2]\n"),
            ["7-1".to_owned(), "7-2".to_owned()].into()
        );
        assert!(render(&r, None).contains("total"));
    }
}
