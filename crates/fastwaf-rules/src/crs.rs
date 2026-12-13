//! The embedded OWASP CRS rule set (ADR-13): the native rule files the `fastwaf-crs`
//! transpiler wrote to `rules/crs/v4.31.0/` (CRS v4.31.0, commit
//! `af4996c059bb1bdfc269f685b5c816d33027f242`), compiled into the binary with `include_str!`.
//!
//! - [`CRS_V4_31_0`]: `(file name, YAML)` pairs, one native `RuleSet` document per CRS file;
//! - [`CRS_V4_31_0_TESTOVERRIDE`]: the transpiler's `testoverride.yaml` (rules not translated,
//!   translated with a difference, or on the backtracking engine);
//! - [`CRS_V4_31_0_NOTICE`]: CRS attribution and licence, to ship with the binary;
//! - [`load_crs_v4_31_0`]: every document loaded and merged into one rule set named `crs`;
//! - [`crs_v4_31_0_compile_limits`]: the default [`CompileLimits`] with the backtrack allow list
//!   taken from `testoverride.yaml` (only listed rules may use `engine: backtrack`).
//!
//! ```
//! use fastwaf_rules::crs::{crs_v4_31_0_compile_limits, load_crs_v4_31_0};
//! use fastwaf_rules::{CompiledRuleSet, builtin_detectors};
//!
//! let loaded = load_crs_v4_31_0().unwrap();
//! assert!(loaded.diagnostics.is_empty());
//! let out = CompiledRuleSet::compile(&loaded.rule_set, &builtin_detectors(),
//!     &crs_v4_31_0_compile_limits()).unwrap();
//! assert_eq!(out.rule_set.len(), loaded.rule_set.rules.len());
//! ```
//!
//! Regenerate with `fastwaf-crs transpile <crs>/rules --out rules/crs/v4.31.0 --crs-commit <sha>`
//! and update the file list below when the set of files changes (a test checks it against the
//! directory); then regenerate the rule catalog with `fastwaf-crs catalog` (see [`crate::catalog`]).

use std::collections::BTreeSet;

use fastwaf_core::CompileError;
use fastwaf_ir::RuleSet;
use serde_json::Value;

use crate::limits::{CompileLimits, LoadLimits};
use crate::loader::{LoadedRuleSet, load_rule_set_yaml};

/// Version of the embedded CRS rule set (`<crs version>-fw.<revision>`).
pub const CRS_V4_31_0_VERSION: &str = "4.31.0-fw.4";

/// The native rule files of CRS v4.31.0: `(file name, YAML document)`.
pub const CRS_V4_31_0: &[(&str, &str)] = &[
    (
        "request-913-scanner-detection.yaml",
        include_str!("../../../rules/crs/v4.31.0/request-913-scanner-detection.yaml"),
    ),
    (
        "request-920-protocol-enforcement.yaml",
        include_str!("../../../rules/crs/v4.31.0/request-920-protocol-enforcement.yaml"),
    ),
    (
        "request-921-protocol-attack.yaml",
        include_str!("../../../rules/crs/v4.31.0/request-921-protocol-attack.yaml"),
    ),
    (
        "request-922-multipart-attack.yaml",
        include_str!("../../../rules/crs/v4.31.0/request-922-multipart-attack.yaml"),
    ),
    (
        "request-930-application-attack-lfi.yaml",
        include_str!("../../../rules/crs/v4.31.0/request-930-application-attack-lfi.yaml"),
    ),
    (
        "request-931-application-attack-rfi.yaml",
        include_str!("../../../rules/crs/v4.31.0/request-931-application-attack-rfi.yaml"),
    ),
    (
        "request-932-application-attack-rce.yaml",
        include_str!("../../../rules/crs/v4.31.0/request-932-application-attack-rce.yaml"),
    ),
    (
        "request-933-application-attack-php.yaml",
        include_str!("../../../rules/crs/v4.31.0/request-933-application-attack-php.yaml"),
    ),
    (
        "request-934-application-attack-generic.yaml",
        include_str!("../../../rules/crs/v4.31.0/request-934-application-attack-generic.yaml"),
    ),
    (
        "request-941-application-attack-xss.yaml",
        include_str!("../../../rules/crs/v4.31.0/request-941-application-attack-xss.yaml"),
    ),
    (
        "request-942-application-attack-sqli.yaml",
        include_str!("../../../rules/crs/v4.31.0/request-942-application-attack-sqli.yaml"),
    ),
    (
        "request-943-application-attack-session-fixation.yaml",
        include_str!(
            "../../../rules/crs/v4.31.0/request-943-application-attack-session-fixation.yaml"
        ),
    ),
    (
        "request-944-application-attack-java.yaml",
        include_str!("../../../rules/crs/v4.31.0/request-944-application-attack-java.yaml"),
    ),
];

/// `testoverride.yaml` of CRS v4.31.0.
pub const CRS_V4_31_0_TESTOVERRIDE: &str =
    include_str!("../../../rules/crs/v4.31.0/testoverride.yaml");

/// `NOTICE` of the embedded CRS rule set (attribution, licence, CRS commit).
pub const CRS_V4_31_0_NOTICE: &str = include_str!("../../../rules/crs/v4.31.0/NOTICE");

/// Loads every embedded CRS document and merges the rules into one rule set named `crs` with
/// version [`CRS_V4_31_0_VERSION`]. Diagnostics of all documents are concatenated.
pub fn load_crs_v4_31_0() -> Result<LoadedRuleSet, CompileError> {
    let limits = LoadLimits::default();
    let mut rules = Vec::new();
    let mut diagnostics = Vec::new();
    for (_, yaml) in CRS_V4_31_0 {
        let loaded = load_rule_set_yaml(yaml.as_bytes(), &limits)?;
        rules.extend(loaded.rule_set.rules);
        diagnostics.extend(loaded.diagnostics);
    }
    Ok(LoadedRuleSet {
        rule_set: RuleSet {
            name: "crs".to_owned(),
            version: CRS_V4_31_0_VERSION.to_owned(),
            rules,
        },
        diagnostics,
    })
}

/// Rule ids `testoverride.yaml` lists with `status: backtrack`.
pub fn crs_v4_31_0_backtrack_allow_list() -> BTreeSet<String> {
    let Ok(doc) = serde_saphyr::from_str::<Value>(CRS_V4_31_0_TESTOVERRIDE) else {
        return BTreeSet::new();
    };
    doc.get("rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("backtrack"))
        .filter_map(|r| r.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

/// The default compile limits with the CRS backtrack allow list.
pub fn crs_v4_31_0_compile_limits() -> CompileLimits {
    CompileLimits {
        backtrack_allow_list: Some(crs_v4_31_0_backtrack_allow_list()),
        ..CompileLimits::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_list_matches_the_directory() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules/crs/v4.31.0");
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("request-") && n.ends_with(".yaml"))
            .collect();
        on_disk.sort();
        let mut embedded: Vec<String> = CRS_V4_31_0.iter().map(|(n, _)| (*n).to_owned()).collect();
        embedded.sort();
        assert_eq!(embedded, on_disk);
    }

    #[test]
    fn backtrack_rules_are_listed() {
        let allow = crs_v4_31_0_backtrack_allow_list();
        let loaded = load_crs_v4_31_0().unwrap();
        let bt: BTreeSet<String> = loaded
            .rule_set
            .rules
            .iter()
            .filter(|r| r.engine == fastwaf_ir::RegexEngine::Backtrack)
            .map(|r| r.id.clone())
            .collect();
        assert_eq!(bt, allow);
        assert!(CRS_V4_31_0_NOTICE.contains("af4996c059bb1bdfc269f685b5c816d33027f242"));
    }
}
