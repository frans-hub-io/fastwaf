//! Native rules (object kind `RULESET`, contract §4.4).
//!
//! Targets and transforms stay strings in the IR: the rule compiler (`fastwaf-rules`) rejects
//! unknown ones per rule with `rule.unknownTarget` / `rule.unknownTransform`.

use serde::{Deserialize, Serialize};

/// A rule set (built-in CRS or user).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleSet {
    /// Name, e.g. `crs`.
    pub name: String,
    /// Version, e.g. `4.31.0-fw.1`.
    pub version: String,
    /// Rules.
    pub rules: Vec<RuleIr>,
}

/// One native rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleIr {
    /// Rule id, e.g. `942100`.
    pub id: String,
    /// Family.
    pub family: Family,
    /// Paranoia level 1–4.
    pub paranoia: u8,
    /// Severity (score: critical 5, error 4, warning 3, notice 2).
    pub severity: RuleSeverity,
    /// Targets, e.g. `query.values`, `headers.values:referer`.
    pub targets: Vec<String>,
    /// Transform chain, applied in order.
    #[serde(default)]
    pub transforms: Vec<String>,
    /// Operator.
    pub r#match: MatchIr,
    /// Tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Regex engine.
    #[serde(default)]
    pub engine: RegexEngine,
}

/// Rule family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    /// SQL injection.
    Sqli,
    /// Cross-site scripting.
    Xss,
    /// Remote command execution.
    Rce,
    /// Local file inclusion.
    Lfi,
    /// Remote file inclusion.
    Rfi,
    /// Protocol enforcement.
    Protocol,
    /// Scanner detection.
    Scanner,
    /// PHP attacks.
    Php,
    /// Java attacks.
    Java,
    /// Generic attacks.
    Generic,
    /// User rules and virtual patches.
    Custom,
}

impl Family {
    /// Every family.
    pub const ALL: [Family; 11] = [
        Family::Sqli,
        Family::Xss,
        Family::Rce,
        Family::Lfi,
        Family::Rfi,
        Family::Protocol,
        Family::Scanner,
        Family::Php,
        Family::Java,
        Family::Generic,
        Family::Custom,
    ];

    /// Metric label / audit spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Family::Sqli => "sqli",
            Family::Xss => "xss",
            Family::Rce => "rce",
            Family::Lfi => "lfi",
            Family::Rfi => "rfi",
            Family::Protocol => "protocol",
            Family::Scanner => "scanner",
            Family::Php => "php",
            Family::Java => "java",
            Family::Generic => "generic",
            Family::Custom => "custom",
        }
    }
}

/// Rule severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleSeverity {
    /// Score 5.
    Critical,
    /// Score 4.
    Error,
    /// Score 3.
    Warning,
    /// Score 2.
    Notice,
}

impl RuleSeverity {
    /// Anomaly score contribution (FW-R11).
    pub fn score(self) -> u32 {
        match self {
            RuleSeverity::Critical => 5,
            RuleSeverity::Error => 4,
            RuleSeverity::Warning => 3,
            RuleSeverity::Notice => 2,
        }
    }
}

/// Regex engine for `rx`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegexEngine {
    /// Linear `regex` (default).
    #[default]
    Linear,
    /// `fancy-regex` with a backtrack limit; only if listed in `testoverride.yaml`.
    Backtrack,
}

/// `match:` of a rule: one operator plus optional prefilter literals,
/// e.g. `{"rx": "...", "prefilter": ["union", "select"]}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchIr {
    /// The operator.
    #[serde(flatten)]
    pub op: Operator,
    /// Aho-Corasick prefilter literals (`rx` only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefilter: Vec<String>,
}

/// Rule operator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Operator {
    /// Regex.
    Rx(String),
    /// Phrase set (Aho-Corasick).
    Pm(Vec<String>),
    /// Substring.
    Contains(String),
    /// Prefix.
    BeginsWith(String),
    /// Suffix.
    EndsWith(String),
    /// Equality.
    Eq(String),
    /// Detector id.
    Detect(String),
    /// CIDR list.
    IpMatch(Vec<String>),
    /// Length greater than.
    LengthGt(u64),
    /// Every element must hold on the same transformed field value (linear engines only).
    AllOf(Vec<AllOfItem>),
}

/// One element of an [`Operator::AllOf`] list, e.g. `{"rx": "..."}`, `{"pm": [..]}` or
/// `{"not": {"rx": "..."}}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AllOfItem {
    /// The regex matches somewhere in the value.
    Rx(String),
    /// One of the phrases occurs in the value (ASCII case-insensitive).
    Pm(Vec<String>),
    /// The inner element does not hold (one level only: the inner element is `rx` or `pm`).
    Not(Box<AllOfItem>),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_shape() {
        let m: MatchIr = serde_json::from_str(r#"{"rx":"a+","prefilter":["a"]}"#).unwrap();
        assert_eq!(m.op, Operator::Rx("a+".into()));
        assert_eq!(
            serde_json::to_string(&m).unwrap(),
            r#"{"rx":"a+","prefilter":["a"]}"#
        );
        let d: MatchIr = serde_json::from_str(r#"{"detect":"sqli"}"#).unwrap();
        assert_eq!(serde_json::to_string(&d).unwrap(), r#"{"detect":"sqli"}"#);
        assert!(serde_json::from_str::<MatchIr>(r#"{"unknownOp":"x"}"#).is_err());
        let all: MatchIr =
            serde_json::from_str(r#"{"allOf":[{"rx":"a"},{"pm":["b"]},{"not":{"rx":"c"}}]}"#)
                .unwrap();
        assert_eq!(
            all.op,
            Operator::AllOf(vec![
                AllOfItem::Rx("a".into()),
                AllOfItem::Pm(vec!["b".into()]),
                AllOfItem::Not(Box::new(AllOfItem::Rx("c".into()))),
            ])
        );
        assert_eq!(
            serde_json::to_string(&all).unwrap(),
            r#"{"allOf":[{"rx":"a"},{"pm":["b"]},{"not":{"rx":"c"}}]}"#
        );
        let rule: RuleIr = serde_json::from_str(
            r#"{"id":"942100","family":"sqli","paranoia":1,"severity":"critical",
                "targets":["query.values"],"match":{"detect":"sqli"}}"#,
        )
        .unwrap();
        assert_eq!(rule.engine, RegexEngine::Linear);
        assert_eq!(rule.severity.score(), 5);
    }
}
