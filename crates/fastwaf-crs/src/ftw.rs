//! Reads the CRS regression tests (`tests/regression/tests/<FILE>/<id>.yaml`, go-ftw format) and
//! lists the tests expected to fail because a rule they expect is not translated.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use serde_json::Value;

use crate::emit::FtwOverride;
use crate::translate::{FileResult, Status};

/// Tests of one go-ftw file: (test id, rule ids the test expects).
pub type FileTests = Vec<(u64, BTreeSet<String>)>;

/// Parses one go-ftw test file into (rule id, tests).
pub fn parse_test_file(text: &str) -> Option<(String, FileTests)> {
    let v: Value = serde_saphyr::from_str(text).ok()?;
    let rule_id = match v.get("rule_id")? {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        _ => return None,
    };
    let mut tests = Vec::new();
    for t in v.get("tests")?.as_array()? {
        let Some(id) = t.get("test_id").and_then(Value::as_u64) else {
            continue;
        };
        let mut expected = BTreeSet::new();
        for stage in t
            .get("stages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let log = stage.get("output").and_then(|o| o.get("log"));
            for e in log
                .and_then(|l| l.get("expect_ids"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                match e {
                    Value::Number(n) => {
                        expected.insert(n.to_string());
                    }
                    Value::String(s) => {
                        expected.insert(s.clone());
                    }
                    _ => {}
                }
            }
        }
        tests.push((id, expected));
    }
    Some((rule_id, tests))
}

/// Builds the go-ftw overrides: tests whose `expect_ids` name a rule that is not translated.
/// Returns the overrides and the number of test files read.
pub fn overrides(
    tests_dir: &Path,
    files: &[FileResult],
) -> std::io::Result<(Vec<FtwOverride>, usize)> {
    let mut missing: HashMap<String, String> = HashMap::new();
    for f in files {
        for o in &f.outcomes {
            if o.status == Status::NotTranslated {
                missing.insert(o.id.clone(), o.reason.clone().unwrap_or_default());
            }
        }
    }
    let mut dirs: Vec<_> = std::fs::read_dir(tests_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    let mut by_rule: BTreeMap<String, (BTreeSet<u64>, BTreeSet<String>)> = BTreeMap::new();
    let mut read = 0usize;
    for d in dirs {
        let mut entries: Vec<_> = std::fs::read_dir(&d)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "yaml" || x == "yml"))
            .collect();
        entries.sort();
        for p in entries {
            let text = std::fs::read_to_string(&p)?;
            let Some((rule_id, tests)) = parse_test_file(&text) else {
                continue;
            };
            read += 1;
            for (id, expected) in tests {
                let why: Vec<String> = expected
                    .iter()
                    .filter_map(|e| missing.get(e).map(|r| format!("{e} ({r})")))
                    .collect();
                if !why.is_empty() {
                    let entry = by_rule.entry(rule_id.clone()).or_default();
                    entry.0.insert(id);
                    entry.1.extend(why);
                }
            }
        }
    }
    let out = by_rule
        .into_iter()
        .map(|(rule_id, (ids, why))| FtwOverride {
            rule_id,
            test_ids: ids.into_iter().collect(),
            reason: format!(
                "expects rules not translated (testoverride.yaml): {}",
                why.into_iter().collect::<Vec<_>>().join(", ")
            ),
        })
        .collect();
    Ok((out, read))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_go_ftw_files() {
        let text = "---\nrule_id: 942100\ntests:\n  - test_id: 1\n    stages:\n      - input:\n          uri: \"/\"\n        output:\n          log:\n            expect_ids: [942100, 949110]\n  - test_id: 2\n    stages:\n      - output:\n          log:\n            no_expect_ids: [942100]\n";
        let (id, tests) = parse_test_file(text).unwrap();
        assert_eq!(id, "942100");
        assert_eq!(tests.len(), 2);
        assert!(tests[0].1.contains("949110"));
        assert!(tests[1].1.is_empty());
    }
}
