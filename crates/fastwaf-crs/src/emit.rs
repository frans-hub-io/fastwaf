//! Writers for the committed rule set: native YAML per CRS file, `testoverride.yaml`, `NOTICE`
//! and `ftw-overrides.yaml`.
//!
//! Every string scalar is written as a JSON string, which is a valid YAML double-quoted scalar,
//! so regexes and messages round-trip byte for byte without YAML escaping rules of its own.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use fastwaf_ir::AllOfItem;

use crate::translate::{FileResult, NativeOp, RuleOutcome, Status};

/// Metadata written into every document.
#[derive(Clone, Debug)]
pub struct SetInfo {
    /// CRS version, e.g. `4.31.0`.
    pub crs_version: String,
    /// CRS git commit.
    pub crs_commit: String,
    /// Native rule set version, e.g. `4.31.0-fw.1`.
    pub set_version: String,
}

fn q(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
}

fn flow(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| q(s)).collect();
    format!("[{}]", parts.join(", "))
}

/// Output file name for a CRS file: `REQUEST-942-APPLICATION-ATTACK-SQLI.conf` →
/// `request-942-application-attack-sqli.yaml`.
pub fn yaml_name(conf: &str) -> String {
    format!(
        "{}.yaml",
        conf.trim_end_matches(".conf").to_ascii_lowercase()
    )
}

/// `metadata.name` for a CRS file: `crs-942-application-attack-sqli`.
pub fn set_name(conf: &str) -> String {
    let base = conf.trim_end_matches(".conf").to_ascii_lowercase();
    let rest = base
        .strip_prefix("request-")
        .or_else(|| base.strip_prefix("response-"))
        .unwrap_or(&base);
    let mut name = format!("crs-{rest}");
    name.truncate(63);
    name
}

/// The native YAML document for one CRS file, or `None` when nothing was translated.
pub fn rule_file(f: &FileResult, info: &SetInfo) -> Option<String> {
    let rules: Vec<_> = f
        .outcomes
        .iter()
        .flat_map(|o| o.native.iter().chain(o.extra.iter()))
        .collect();
    if rules.is_empty() {
        return None;
    }
    let mut y = String::new();
    y.push_str("apiVersion: rules.fastwaf.franshub.io/v1\nkind: RuleSet\nmetadata:\n");
    let _ = writeln!(y, "  name: {}", q(&set_name(&f.file)));
    let _ = writeln!(y, "  version: {}", q(&info.set_version));
    let _ = writeln!(
        y,
        "  source: {}",
        q(&format!(
            "OWASP CRS v{} (Apache-2.0), commit {}, rules/{}; translated by fastwaf-crs, see NOTICE",
            info.crs_version, info.crs_commit, f.file
        ))
    );
    y.push_str("rules:\n");
    for r in rules {
        let _ = writeln!(y, "  - id: {}", q(&r.id));
        if !r.description.is_empty() {
            let _ = writeln!(y, "    description: {}", q(&r.description));
        }
        let _ = writeln!(y, "    family: {}", r.family.as_str());
        let _ = writeln!(y, "    paranoia: {}", r.paranoia);
        let sev = match r.severity {
            fastwaf_ir::RuleSeverity::Critical => "critical",
            fastwaf_ir::RuleSeverity::Error => "error",
            fastwaf_ir::RuleSeverity::Warning => "warning",
            fastwaf_ir::RuleSeverity::Notice => "notice",
        };
        let _ = writeln!(y, "    severity: {sev}");
        let _ = writeln!(y, "    targets: {}", flow(&r.targets));
        if !r.transforms.is_empty() {
            let _ = writeln!(y, "    transforms: {}", flow(&r.transforms));
        }
        y.push_str("    match:\n");
        match &r.op {
            NativeOp::Rx(p) => {
                let _ = writeln!(y, "      rx: {}", q(p));
            }
            NativeOp::Pm(list) | NativeOp::IpMatch(list) => {
                let key = if matches!(r.op, NativeOp::Pm(_)) {
                    "pm"
                } else {
                    "ipMatch"
                };
                let _ = writeln!(y, "      {key}:");
                for p in list {
                    let _ = writeln!(y, "        - {}", q(p));
                }
            }
            NativeOp::Contains(s) => {
                let _ = writeln!(y, "      contains: {}", q(s));
            }
            NativeOp::BeginsWith(s) => {
                let _ = writeln!(y, "      beginsWith: {}", q(s));
            }
            NativeOp::EndsWith(s) => {
                let _ = writeln!(y, "      endsWith: {}", q(s));
            }
            NativeOp::Eq(s) => {
                let _ = writeln!(y, "      eq: {}", q(s));
            }
            NativeOp::Detect(s) => {
                let _ = writeln!(y, "      detect: {}", q(s));
            }
            NativeOp::LengthGt(n) => {
                let _ = writeln!(y, "      lengthGt: {n}");
            }
            NativeOp::AllOf(items) => {
                y.push_str("      allOf:\n");
                for item in items {
                    all_of_item(&mut y, item);
                }
            }
        }
        if !r.tags.is_empty() {
            let _ = writeln!(y, "    tags: {}", flow(&r.tags));
        }
        if r.backtrack {
            y.push_str("    engine: backtrack\n");
        }
    }
    Some(y)
}

/// One `allOf` element as a block sequence entry under `      allOf:`.
fn all_of_item(y: &mut String, item: &AllOfItem) {
    let (prefix, indent, inner) = match item {
        AllOfItem::Not(inner) => {
            y.push_str("        - not:\n");
            ("            ", "            ", inner.as_ref())
        }
        other => ("        - ", "          ", other),
    };
    match inner {
        AllOfItem::Rx(p) => {
            let _ = writeln!(y, "{prefix}rx: {}", q(p));
        }
        AllOfItem::Pm(list) => {
            let _ = writeln!(y, "{prefix}pm:");
            for p in list {
                let _ = writeln!(y, "{indent}  - {}", q(p));
            }
        }
        AllOfItem::Not(_) => {}
    }
}

/// Counts by reason code over outcomes that are not plainly translated.
pub fn reason_counts<'a>(
    outcomes: impl Iterator<Item = &'a RuleOutcome>,
) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for o in outcomes {
        if let Some(r) = &o.reason {
            *m.entry(r.clone()).or_insert(0) += 1;
        }
    }
    m
}

/// `testoverride.yaml`: every rule not translated or translated with a difference or on the
/// backtracking engine, with its reason.
pub fn testoverride(files: &[FileResult], info: &SetInfo) -> String {
    let all: Vec<&RuleOutcome> = files.iter().flat_map(|f| f.outcomes.iter()).collect();
    let count = |s: Status| all.iter().filter(|o| o.status == s).count();
    let mut y = String::new();
    y.push_str("apiVersion: rules.fastwaf.franshub.io/v1\nkind: TestOverride\nmetadata:\n");
    y.push_str("  name: \"crs\"\n");
    let _ = writeln!(y, "  version: {}", q(&info.set_version));
    let _ = writeln!(
        y,
        "  source: {}",
        q(&format!(
            "OWASP CRS v{} (Apache-2.0), commit {}",
            info.crs_version, info.crs_commit
        ))
    );
    y.push_str("summary:\n");
    let _ = writeln!(y, "  rules: {}", all.len());
    let _ = writeln!(y, "  translated: {}", count(Status::Translated));
    let _ = writeln!(y, "  differs: {}", count(Status::Differs));
    let _ = writeln!(y, "  backtrack: {}", count(Status::Backtrack));
    let _ = writeln!(y, "  notTranslated: {}", count(Status::NotTranslated));
    y.push_str("  reasons:\n");
    let mut reasons: Vec<(String, usize)> =
        reason_counts(all.iter().copied()).into_iter().collect();
    reasons.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    for (r, n) in reasons {
        let _ = writeln!(y, "    {}: {n}", q(&r));
    }
    y.push_str("variableMappings:\n");
    for (var, targets, note) in crate::translate::VARIABLE_MAPPINGS {
        let _ = writeln!(y, "  - variable: {}", q(var));
        let _ = writeln!(y, "    targets: {}", q(targets));
        if !note.is_empty() {
            let _ = writeln!(y, "    note: {}", q(note));
        }
    }
    y.push_str("rules:\n");
    for o in all.iter().filter(|o| o.status != Status::Translated) {
        let _ = writeln!(y, "  - id: {}", q(&o.id));
        let _ = writeln!(y, "    file: {}", q(&o.file));
        let _ = writeln!(y, "    line: {}", o.line);
        if let Some(pl) = o.paranoia {
            let _ = writeln!(y, "    paranoia: {pl}");
        }
        let _ = writeln!(y, "    status: {}", o.status.as_str());
        if let Some(r) = &o.reason {
            let _ = writeln!(y, "    reason: {}", q(r));
        }
        if !o.detail.is_empty() {
            let _ = writeln!(y, "    detail: {}", q(&o.detail));
        }
        if o.status == Status::Backtrack {
            y.push_str("    engine: backtrack\n");
        }
        if !o.differences.is_empty() {
            y.push_str("    differences:\n");
            for d in &o.differences {
                let _ = writeln!(y, "      - code: {}", q(&d.code));
                let _ = writeln!(y, "        detail: {}", q(&d.detail));
            }
        }
    }
    y
}

/// `upstream.yaml`: for every native rule (split rules `<id>.full` included) the CRS file and
/// line it was translated from, its translation status and the notes on how the native form
/// expresses it. The rule catalog (`fastwaf-crs catalog`) reads it, so the catalog can link
/// every rule to its upstream source without the CRS checkout.
pub fn upstream_index(files: &[FileResult], info: &SetInfo) -> String {
    let mut y = String::new();
    y.push_str("apiVersion: rules.fastwaf.franshub.io/v1\nkind: UpstreamIndex\nmetadata:\n");
    y.push_str("  name: \"crs\"\n");
    let _ = writeln!(y, "  version: {}", q(&info.set_version));
    let _ = writeln!(
        y,
        "  source: {}",
        q(&format!(
            "OWASP CRS v{} (Apache-2.0), commit {}",
            info.crs_version, info.crs_commit
        ))
    );
    let _ = writeln!(
        y,
        "  repository: \"https://github.com/coreruleset/coreruleset\""
    );
    let _ = writeln!(y, "  tag: {}", q(&format!("v{}", info.crs_version)));
    let _ = writeln!(y, "  commit: {}", q(&info.crs_commit));
    y.push_str("rules:\n");
    for o in files.iter().flat_map(|f| f.outcomes.iter()) {
        for r in o.native.iter().chain(o.extra.iter()) {
            let _ = writeln!(y, "  - id: {}", q(&r.id));
            let _ = writeln!(y, "    file: {}", q(&o.file));
            let _ = writeln!(y, "    line: {}", o.line);
            let _ = writeln!(y, "    status: {}", o.status.as_str());
            if !o.notes.is_empty() {
                y.push_str("    notes:\n");
                for n in &o.notes {
                    let _ = writeln!(y, "      - {}", q(n));
                }
            }
        }
    }
    y
}

/// The `NOTICE` file.
pub fn notice(info: &SetInfo, copyright: &[String]) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "FastWAF CRS rule set {}", info.set_version);
    s.push('\n');
    let _ = writeln!(
        s,
        "The rule files in this directory are translated from the OWASP CRS (Core Rule Set)"
    );
    let _ = writeln!(
        s,
        "version {} (https://github.com/coreruleset/coreruleset, tag v{}, commit {})",
        info.crs_version, info.crs_version, info.crs_commit
    );
    let _ = writeln!(
        s,
        "into the FastWAF native rule format by the fastwaf-crs tool. Rule ids, messages, tags,"
    );
    let _ = writeln!(
        s,
        "regular expressions and the phrase lists of the CRS data files are copied as CRS ships"
    );
    let _ = writeln!(
        s,
        "them; FastWAF adds regex flags, maps variables, operators and transforms onto native"
    );
    let _ = writeln!(
        s,
        "targets, and lists every rule it did not translate or translated with a difference in"
    );
    let _ = writeln!(s, "testoverride.yaml.");
    s.push('\n');
    for c in copyright {
        let _ = writeln!(s, "{c}");
    }
    s.push('\n');
    let _ = writeln!(
        s,
        "The OWASP CRS is licensed under the Apache License, Version 2.0. You may obtain a copy"
    );
    let _ = writeln!(
        s,
        "of the License at https://www.apache.org/licenses/LICENSE-2.0"
    );
    s.push('\n');
    let _ = writeln!(
        s,
        "Unless required by applicable law or agreed to in writing, software distributed under"
    );
    let _ = writeln!(
        s,
        "the License is distributed on an \"AS IS\" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY"
    );
    let _ = writeln!(
        s,
        "KIND, either express or implied. See the License for the specific language governing"
    );
    let _ = writeln!(s, "permissions and limitations under the License.");
    s.push('\n');
    let _ = writeln!(
        s,
        "The translation and the FastWAF additions are Copyright FransHub and licensed under the"
    );
    let _ = writeln!(s, "Apache License, Version 2.0, like the rest of FastWAF.");
    s
}

/// One expected go-ftw failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtwOverride {
    /// The test file's rule id.
    pub rule_id: String,
    /// Test ids in that file.
    pub test_ids: Vec<u64>,
    /// Why they are expected to fail.
    pub reason: String,
}

/// `ftw-overrides.yaml` in the go-ftw overrides format.
pub fn ftw_overrides(overrides: &[FtwOverride], info: &SetInfo) -> String {
    let mut y = String::new();
    let _ = writeln!(y, "version: {}", q(&format!("v{}", info.crs_version)));
    y.push_str("meta:\n  engine: \"fastwaf\"\n  platform: \"fastwaf\"\n  annotations:\n");
    let _ = writeln!(
        y,
        "    - purpose: {}",
        q("CRS regression tests expected to fail because the rule is listed in testoverride.yaml")
    );
    let _ = writeln!(
        y,
        "    - source: {}",
        q(&format!(
            "OWASP CRS v{} commit {}",
            info.crs_version, info.crs_commit
        ))
    );
    y.push_str("test_overrides:\n");
    for o in overrides {
        let _ = writeln!(y, "  - rule_id: {}", o.rule_id);
        let ids: Vec<String> = o.test_ids.iter().map(u64::to_string).collect();
        let _ = writeln!(y, "    test_ids: [{}]", ids.join(", "));
        let _ = writeln!(y, "    reason: {}", q(&o.reason));
        y.push_str("    expect_failure: true\n");
    }
    y
}
