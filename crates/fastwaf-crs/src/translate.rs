//! SecLang → native rule translation (ADR-13, FW-R41).
//!
//! Each CRS rule (a `SecRule` with its chain links) is either translated into one native rule,
//! translated with recorded semantic differences, translated onto the `fancy-regex` engine, or
//! not translated, always with a reason code and a human-readable detail. The decision rules:
//!
//! - paranoia level comes from the `TX:DETECTION_PARANOIA_LEVEL "@lt N"` gates and their
//!   `skipAfter` markers; the gates themselves are control flow and not translated;
//! - severity comes from the anomaly score the rule adds
//!   (`setvar:tx.inbound_anomaly_score_plN=+%{tx.<severity>_anomaly_score}`); a rule that adds no
//!   inbound anomaly score is a helper or flow rule and not translated;
//! - rules reading runtime transaction state (`TX`, `MATCHED_VAR(S)`, counts, macros in operator
//!   arguments), chained rules, negated operators, `ctl` side effects and response phases are not
//!   translated rather than half-translated;
//! - variables FastWAF has no exact target for are approximated (recorded as differences) when
//!   the native target inspects a superset or an equivalent split of the same bytes, and dropped
//!   with a difference when there is nothing to map them to; a rule with no mappable variable is
//!   not translated;
//! - every SecLang transform CRS uses on the request side has a native equivalent; an unknown
//!   transform rejects the rule;
//! - `multiMatch` rules whose chain contains a destructive transform (`base64Decode`,
//!   `cmdLine`) are split into `<id>` (the transforms before it) and `<id>.full` (the whole
//!   chain), so both the plain and the decoded form are inspected; other `multiMatch` rules
//!   inspect only the final result (a recorded difference);
//! - chains whose later links test `MATCHED_VARS` with `@rx`/`@pm` (possibly negated) and no
//!   transforms of their own become one `allOf` operator on the linear engines: the head's
//!   operator and every link's operator (negated links as `not`) must hold on the same
//!   transformed field, which is what the chain means (`MATCHED_VARS` of a link holds the
//!   fields the previous link matched, after the head's transforms); a chain proven redundant
//!   (the link's pattern implies the head's, see [`REDUNDANT_CHAINS`]) becomes the link's
//!   pattern alone; only when the `allOf` does not compile on the linear engine is the chain
//!   expressed as anchored look-aheads on `engine: backtrack`;
//! - regexes run in byte mode with PCRE's `DOTALL|MULTILINE` (ModSecurity v3, Coraza):
//!   `(?sm-u)` is prepended; a pattern the linear engine rejects (look-around, backreferences)
//!   is moved to `engine: backtrack` if `fancy-regex` accepts it;
//! - every translated rule is compiled with `fastwaf-rules` under the default limits; a rule that
//!   does not compile is not translated.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fastwaf_core::Detector;
use fastwaf_ir::{
    AllOfItem, Family, MatchIr, Operator, RegexEngine, RuleIr, RuleSet, RuleSeverity,
};
use fastwaf_rules::{CompileLimits, CompiledRuleSet, builtin_detectors};

use crate::seclang::{self, Directive, DirectiveKind, SecRule, Selector, Variable};

/// Flags prepended to every CRS regex: dot matches newline, multiline anchors, byte semantics.
pub const RX_FLAGS: &str = "(?sm-u)";

/// Outcome status of one CRS rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// Translated with the same semantics.
    Translated,
    /// Translated with recorded semantic differences.
    Differs,
    /// Translated onto `engine: backtrack` (possibly with differences too).
    Backtrack,
    /// Not translated.
    NotTranslated,
}

impl Status {
    /// Spelling in `testoverride.yaml`.
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Translated => "translated",
            Status::Differs => "differs",
            Status::Backtrack => "backtrack",
            Status::NotTranslated => "notTranslated",
        }
    }
}

/// A recorded semantic difference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Difference {
    /// Stable code, e.g. `multimatch`, `variable-dropped`.
    pub code: String,
    /// Explanation.
    pub detail: String,
}

/// The native operator of a translated rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeOp {
    /// `rx`.
    Rx(String),
    /// `pm`.
    Pm(Vec<String>),
    /// `contains`.
    Contains(String),
    /// `beginsWith`.
    BeginsWith(String),
    /// `endsWith`.
    EndsWith(String),
    /// `eq`.
    Eq(String),
    /// `detect`.
    Detect(String),
    /// `ipMatch`.
    IpMatch(Vec<String>),
    /// `lengthGt`.
    LengthGt(u64),
    /// `allOf` (a chain on `MATCHED_VARS`).
    AllOf(Vec<AllOfItem>),
}

/// A translated rule in the native format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeRule {
    /// CRS rule id.
    pub id: String,
    /// CRS `msg`.
    pub description: String,
    /// Family.
    pub family: Family,
    /// Paranoia level 1–4.
    pub paranoia: u8,
    /// Severity (from the anomaly score the CRS rule adds).
    pub severity: RuleSeverity,
    /// Native targets, exclusions last.
    pub targets: Vec<String>,
    /// Native transform chain.
    pub transforms: Vec<String>,
    /// Operator.
    pub op: NativeOp,
    /// CRS tags.
    pub tags: Vec<String>,
    /// `engine: backtrack`.
    pub backtrack: bool,
}

impl NativeRule {
    /// The rule as IR (for compile checks).
    pub fn to_ir(&self) -> RuleIr {
        let op = match &self.op {
            NativeOp::Rx(p) => Operator::Rx(p.clone()),
            NativeOp::Pm(l) => Operator::Pm(l.clone()),
            NativeOp::Contains(s) => Operator::Contains(s.clone()),
            NativeOp::BeginsWith(s) => Operator::BeginsWith(s.clone()),
            NativeOp::EndsWith(s) => Operator::EndsWith(s.clone()),
            NativeOp::Eq(s) => Operator::Eq(s.clone()),
            NativeOp::Detect(s) => Operator::Detect(s.clone()),
            NativeOp::IpMatch(l) => Operator::IpMatch(l.clone()),
            NativeOp::LengthGt(n) => Operator::LengthGt(*n),
            NativeOp::AllOf(items) => Operator::AllOf(items.clone()),
        };
        RuleIr {
            id: self.id.clone(),
            family: self.family,
            paranoia: self.paranoia,
            severity: self.severity,
            targets: self.targets.clone(),
            transforms: self.transforms.clone(),
            r#match: MatchIr {
                op,
                prefilter: Vec::new(),
            },
            tags: self.tags.clone(),
            engine: if self.backtrack {
                RegexEngine::Backtrack
            } else {
                RegexEngine::Linear
            },
        }
    }
}

/// The outcome for one CRS rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleOutcome {
    /// CRS rule id.
    pub id: String,
    /// CRS file name.
    pub file: String,
    /// Line of the rule in the file.
    pub line: usize,
    /// Paranoia level from the gates (request files).
    pub paranoia: Option<u8>,
    /// Status.
    pub status: Status,
    /// Primary reason code (not translated, backtrack, or the first difference).
    pub reason: Option<String>,
    /// Explanation of the primary reason.
    pub detail: String,
    /// Recorded differences of a translated rule.
    pub differences: Vec<Difference>,
    /// The native rule, when translated.
    pub native: Option<NativeRule>,
    /// Additional native rules of a split CRS rule (`<id>.full`, see the `multimatch-split`
    /// difference).
    pub extra: Vec<NativeRule>,
    /// How the translation expresses the CRS rule where the native form is not a plain copy
    /// with the same meaning (a phrase list read from a data file, a chain written as `allOf`,
    /// an operator expressed as a regex, PCRE escapes rewritten). Written to `upstream.yaml`
    /// for the rule catalog; not a semantic difference (those are in `differences`).
    pub notes: Vec<String>,
}

/// One processed CRS file.
#[derive(Clone, Debug)]
pub struct FileResult {
    /// File name, e.g. `REQUEST-942-APPLICATION-ATTACK-SQLI.conf`.
    pub file: String,
    /// Native family of the file's rules.
    pub family: Family,
    /// True for `RESPONSE-*` files (out of scope for 0.1).
    pub response: bool,
    /// Outcomes in file order.
    pub outcomes: Vec<RuleOutcome>,
}

/// Errors that stop the transpiler.
#[derive(Debug)]
pub enum Error {
    /// I/O.
    Io(PathBuf, std::io::Error),
    /// SecLang syntax.
    Parse(seclang::ParseError),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(p, e) => write!(f, "{}: {e}", p.display()),
            Error::Parse(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

/// Native family of a CRS file, from its number.
pub fn family_of(file: &str) -> Family {
    match file_number(file) {
        Some(911 | 920 | 921 | 922) => Family::Protocol,
        Some(913) => Family::Scanner,
        Some(930) => Family::Lfi,
        Some(931) => Family::Rfi,
        Some(932) => Family::Rce,
        Some(933) => Family::Php,
        Some(941) => Family::Xss,
        Some(942) => Family::Sqli,
        Some(944) => Family::Java,
        _ => Family::Generic,
    }
}

/// The three-digit number of a CRS file name.
pub fn file_number(file: &str) -> Option<u32> {
    file.split('-').nth(1).and_then(|n| n.parse().ok())
}

/// Lists the CRS rule files (`REQUEST-9*.conf`, `RESPONSE-9*.conf`) of `dir`, sorted.
pub fn list_rule_files(dir: &Path) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    let rd = std::fs::read_dir(dir).map_err(|e| Error::Io(dir.to_owned(), e))?;
    for entry in rd {
        let entry = entry.map_err(|e| Error::Io(dir.to_owned(), e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if (name.starts_with("REQUEST-9") || name.starts_with("RESPONSE-9"))
            && name.ends_with(".conf")
        {
            out.push(name);
        }
    }
    out.sort();
    Ok(out)
}

struct Group<'a> {
    line: usize,
    head: &'a SecRule,
    links: Vec<&'a SecRule>,
}

/// Cross-file facts collected before translation.
#[derive(Default)]
struct Global {
    updates: HashMap<String, Vec<Variable>>,
    removed_by: HashMap<String, String>,
    tag_target_removals: Vec<(String, String, String)>,
}

/// The transpiler over one CRS `rules/` directory.
pub struct Transpiler {
    dir: PathBuf,
    detectors: Vec<Arc<dyn Detector>>,
    limits: CompileLimits,
    data: HashMap<String, Vec<String>>,
}

impl Transpiler {
    /// A transpiler reading `.conf` and `.data` files from `dir`.
    pub fn new(dir: &Path) -> Self {
        Transpiler {
            dir: dir.to_owned(),
            detectors: builtin_detectors(),
            limits: CompileLimits::default(),
            data: HashMap::new(),
        }
    }

    /// Translates every rule file of the directory.
    pub fn run(&mut self) -> Result<Vec<FileResult>, Error> {
        let files = list_rule_files(&self.dir)?;
        let mut parsed = Vec::new();
        for f in &files {
            let path = self.dir.join(f);
            let text = std::fs::read_to_string(&path).map_err(|e| Error::Io(path.clone(), e))?;
            parsed.push((
                f.clone(),
                seclang::parse_file(f, &text).map_err(Error::Parse)?,
            ));
        }
        let global = collect_global(&parsed);
        let mut out = Vec::new();
        for (f, directives) in &parsed {
            out.push(self.file(f, directives, &global));
        }
        Ok(out)
    }

    fn file(&mut self, file: &str, directives: &[Directive], global: &Global) -> FileResult {
        let response = file.starts_with("RESPONSE-");
        let family = family_of(file);
        let mut outcomes = Vec::new();
        let mut pl: u8 = 1;
        for g in groups(directives) {
            let Some(id) = g.head.action("id").map(str::to_owned) else {
                continue;
            };
            let mut o = RuleOutcome {
                id,
                file: file.to_owned(),
                line: g.line,
                paranoia: (!response).then_some(pl),
                status: Status::NotTranslated,
                reason: None,
                detail: String::new(),
                differences: Vec::new(),
                native: None,
                extra: Vec::new(),
                notes: Vec::new(),
            };
            if let Some(n) = pl_gate(g.head) {
                pl = pl.max(n.clamp(1, 4));
                o.paranoia = None;
                not(
                    &mut o,
                    "paranoia-gate",
                    format!(
                        "control flow: skips the rest of the file below paranoia level {n}; \
                         replaced by the native paranoia field"
                    ),
                );
            } else if response {
                not(
                    &mut o,
                    "out-of-scope-0.1",
                    "response inspection is out of scope for 0.1 (ADR-09)".to_owned(),
                );
            } else {
                self.rule(&mut o, &g, family, pl, global);
            }
            outcomes.push(o);
        }
        mark_skip_regions(&mut outcomes, directives);
        FileResult {
            file: file.to_owned(),
            family,
            response,
            outcomes,
        }
    }

    fn rule(&mut self, o: &mut RuleOutcome, g: &Group<'_>, family: Family, pl: u8, gl: &Global) {
        let head = g.head;
        let num = file_number(&o.file).unwrap_or(0);
        if num == 901 {
            return not(o, "control", "initialization: sets defaults and transaction variables; native policy settings replace it".into());
        }
        if num == 949 {
            return not(
                o,
                "control",
                "blocking evaluation: native anomaly scoring and thresholds replace it".into(),
            );
        }
        let phase = head.action("phase").unwrap_or("2");
        if matches!(phase, "3" | "4" | "5" | "response" | "logging") {
            return not(
                o,
                "response-phase",
                format!("phase {phase} (response or logging)"),
            );
        }
        let ctls: Vec<&str> = head.action_values("ctl").collect();
        if let Some(c) = ctls
            .iter()
            .find(|c| !c.to_ascii_lowercase().starts_with("auditlog"))
        {
            return not(
                o,
                "ctl",
                format!("runtime engine control ctl:{c} has no native equivalent"),
            );
        }
        let all: Vec<&SecRule> = std::iter::once(head)
            .chain(g.links.iter().copied())
            .collect();
        let severity = match anomaly_severity(&all) {
            Some(s) => s,
            None => {
                return not(
                    o,
                    "no-anomaly-score",
                    "adds no inbound anomaly score (helper or flow rule)".into(),
                );
            }
        };
        let chain = if g.links.is_empty() {
            None
        } else {
            match chain_lookaheads(&g.links) {
                Ok(c) => Some(c),
                Err(why) => {
                    let desc = describe_links(&g.links);
                    let state = g.links.iter().any(|l| {
                        l.variables
                            .iter()
                            .any(|v| is_state_var(v) && !v.name.starts_with("MATCHED_VAR"))
                    }) || head.variables.iter().any(is_state_var);
                    let code = if state { "chain-tx-state" } else { "chain" };
                    return not(
                        o,
                        code,
                        format!(
                            "chained rule (all {} conditions must hold): {desc}; {why}",
                            g.links.len() + 1
                        ),
                    );
                }
            }
        };
        if let Some(v) = head
            .variables
            .iter()
            .find(|v| !v.negated && is_state_var(v))
        {
            let code = if v.count {
                "count-variable"
            } else {
                "tx-state"
            };
            return not(o, code, format!("reads runtime state {v}"));
        }
        if head.operator.negated {
            return not(
                o,
                "negated-operator",
                format!(
                    "negated operator !@{} has no native equivalent",
                    head.operator.name
                ),
            );
        }
        if head.operator.argument.contains("%{") {
            return not(
                o,
                "tx-state",
                format!(
                    "operator argument expands transaction variables: {}",
                    head.operator.argument
                ),
            );
        }

        let mut transforms: Vec<String> = Vec::new();
        let mut length = false;
        for t in head.action_values("t") {
            match map_transform(t) {
                TMap::Reset => {
                    transforms.clear();
                    length = false;
                }
                TMap::Native(n) => transforms.push(n.to_owned()),
                TMap::Length => length = true,
                TMap::Unsupported => {
                    return not(o, "unsupported-transform", format!("transform {t}"));
                }
            }
        }
        if head.has_action("multimatch") {
            o.differences.push(Difference {
                code: "multimatch".into(),
                detail: "multiMatch: CRS also matches intermediate transform results; FastWAF \
                         inspects the final result only"
                    .into(),
            });
        }

        let mut op = match self.map_operator(head, length) {
            Ok((op, diff)) => {
                o.differences.extend(diff);
                op
            }
            Err((code, detail)) => return not(o, code, detail),
        };
        o.notes.extend(operator_note(head, &op));
        let mut chain_fallback: Option<NativeOp> = None;
        if let Some(c) = &chain {
            let (main, head_item) = match &op {
                NativeOp::Rx(p) => (
                    p.strip_prefix(RX_FLAGS).unwrap_or(p).to_owned(),
                    AllOfItem::Rx(p.clone()),
                ),
                NativeOp::Pm(list) => (pm_regex(list), AllOfItem::Pm(list.clone())),
                _ => {
                    return not(
                        o,
                        "chain",
                        format!(
                            "chained rule on MATCHED_VARS whose first operator @{} is not a regex or phrase list",
                            head.operator.name
                        ),
                    );
                }
            };
            chain_fallback = Some(NativeOp::Rx(format!(
                "{RX_FLAGS}\\A{}(?s:.)*?(?:{main})",
                c.lookaheads.concat()
            )));
            op = match redundant_chain(&o.id, &head_item, &c.items) {
                Some(single) => {
                    o.notes.push(format!(
                        "CRS chain of {} rules on MATCHED_VARS: every value the chained pattern matches is also matched \
                         by the first rule's pattern (proved for this CRS release), so the native rule is the chained \
                         pattern alone",
                        g.links.len() + 1
                    ));
                    NativeOp::Rx(single)
                }
                None => {
                    o.notes.push(format!(
                        "CRS chain of {} rules on MATCHED_VARS written as one allOf operator: the first rule's \
                         operator and every chained operator (negated ones as not) must hold on the same transformed \
                         value; it runs on the linear engines, with no look-around and no backtracking",
                        g.links.len() + 1
                    ));
                    NativeOp::AllOf(
                        std::iter::once(head_item)
                            .chain(c.items.iter().cloned())
                            .collect(),
                    )
                }
            };
            if c.dropped_xml {
                o.differences.push(Difference {
                    code: "chain-xml".into(),
                    detail: "the chained condition also reads XML:/* in CRS; FastWAF checks it on the matched field only".into(),
                });
            }
        }

        let mut targets: Vec<String> = Vec::new();
        let mut dropped: Vec<String> = Vec::new();
        let extra = gl.updates.get(&o.id).cloned().unwrap_or_default();
        for v in head.variables.iter().chain(extra.iter()) {
            match map_variable(v) {
                VarMap::Targets(ts, diff) => {
                    for t in ts {
                        if !targets.contains(&t) {
                            targets.push(t);
                        }
                    }
                    if let Some(d) = diff
                        && !o.differences.contains(&d)
                    {
                        o.differences.push(d);
                    }
                }
                VarMap::Drop(why) => dropped.push(format!("{v} ({why})")),
                VarMap::State => {
                    return not(o, "tx-state", format!("reads runtime state {v}"));
                }
            }
        }
        targets.sort_by_key(|t| t.starts_with('!'));
        if !targets.iter().any(|t| !t.starts_with('!')) {
            return not(
                o,
                "unsupported-variable",
                format!("no native target for {}", dropped.join(", ")),
            );
        }
        if !dropped.is_empty() {
            o.differences.push(Difference {
                code: "variable-dropped".into(),
                detail: format!("not inspected: {}", dropped.join(", ")),
            });
        }
        if let Some(by) = gl.removed_by.get(&o.id) {
            o.differences.push(Difference {
                code: "ctl-dependency".into(),
                detail: format!("CRS rule {by} removes this rule at runtime under a condition FastWAF does not evaluate"),
            });
        }
        let tags: Vec<String> = dedup(head.action_values("tag").map(str::to_owned).collect());
        for (tag, var, by) in &gl.tag_target_removals {
            if tags.contains(tag) {
                o.differences.push(Difference {
                    code: "ctl-dependency".into(),
                    detail: format!(
                        "CRS rule {by} removes {var} from this rule at runtime (ctl:ruleRemoveTargetByTag={tag}); FastWAF always inspects it"
                    ),
                });
            }
        }
        if let Some(tag_pl) = tags
            .iter()
            .find_map(|t| t.strip_prefix("paranoia-level/"))
            .and_then(|n| n.parse::<u8>().ok())
            && tag_pl != pl
        {
            o.differences.push(Difference {
                code: "paranoia-tag".into(),
                detail: format!(
                    "tag says paranoia level {tag_pl}, the gates say {pl}; the gates win"
                ),
            });
        }
        let mut native = NativeRule {
            id: o.id.clone(),
            description: head.action("msg").unwrap_or("").to_owned(),
            family,
            paranoia: pl,
            severity,
            targets,
            transforms,
            op,
            tags,
            backtrack: false,
        };
        match self.check(&native) {
            Ok(()) => {}
            Err(linear_err) => {
                if let Some(f) = chain_fallback.take() {
                    native.op = f;
                }
                let NativeOp::Rx(p) = &native.op else {
                    return not(o, "compile-error", linear_err);
                };
                let base = p.strip_prefix(RX_FLAGS).unwrap_or(p).to_owned();
                let mut ok = false;
                for flags in [RX_FLAGS, "(?sm)"] {
                    let mut bt = native.clone();
                    bt.op = NativeOp::Rx(format!("{flags}{base}"));
                    bt.backtrack = true;
                    if self.check(&bt).is_ok() {
                        native = bt;
                        ok = true;
                        if flags != RX_FLAGS {
                            o.differences.push(Difference {
                                code: "unicode-mode".into(),
                                detail: "fancy-regex runs the pattern in Unicode mode over bytes"
                                    .into(),
                            });
                        }
                        break;
                    }
                }
                if !ok {
                    return not(o, "regex", linear_err);
                }
                o.status = Status::Backtrack;
                if chain.is_some() {
                    o.notes.retain(|n| !n.starts_with("CRS chain of"));
                    o.reason = Some("chain-matched-vars".into());
                    o.detail = format!(
                        "chained rule: allOf does not compile on the linear engine ({linear_err}); the {} chained \
                         condition(s) on MATCHED_VARS are checked on the same transformed field with anchored \
                         look-aheads on fancy-regex with the backtrack limit",
                        g.links.len()
                    );
                } else {
                    o.reason = Some("backtrack".into());
                    o.detail = format!(
                        "the linear engine rejects the pattern ({linear_err}); runs on fancy-regex with the backtrack limit"
                    );
                }
            }
        }
        let multimatch = head.has_action("multimatch");
        if multimatch
            && let Some(pos) = native
                .transforms
                .iter()
                .position(|t| t == "base64Decode" || t == "cmdLine")
        {
            let mut full = native.clone();
            full.id = format!("{}.full", native.id);
            native.transforms.truncate(pos);
            if self.check(&full).is_ok() && self.check(&native).is_ok() {
                o.differences.retain(|d| d.code != "multimatch");
                o.differences.insert(
                    0,
                    Difference {
                        code: "multimatch-split".into(),
                        detail: format!(
                            "multiMatch with {}: split into {} (transforms before it) and {} (the full chain); \
                             other intermediate results are not inspected, and both may add a score",
                            full.transforms[pos], native.id, full.id
                        ),
                    },
                );
                o.extra.push(full);
            } else {
                native.transforms = full.transforms;
            }
        }
        if o.status != Status::Backtrack {
            if o.differences.is_empty() {
                o.status = Status::Translated;
            } else {
                o.status = Status::Differs;
                o.reason = Some(o.differences[0].code.clone());
                o.detail = o.differences[0].detail.clone();
            }
        }
        o.native = Some(native);
    }

    /// Compiles one rule with `fastwaf-rules`; returns the first error diagnostic.
    fn check(&self, rule: &NativeRule) -> Result<(), String> {
        let set = RuleSet {
            name: "check".into(),
            version: String::new(),
            rules: vec![rule.to_ir()],
        };
        let mut limits = self.limits.clone();
        limits.backtrack_allow_list = None;
        match CompiledRuleSet::compile(&set, &self.detectors, &limits) {
            Ok(out) => match out
                .diagnostics
                .iter()
                .find(|d| d.severity == fastwaf_core::Severity::Error)
            {
                Some(d) => Err(format!("{}: {}", d.code, d.message)),
                None if out.rule_set.len() == 1 => Ok(()),
                None => Err("rule dropped by the compiler".into()),
            },
            Err(e) => Err(e
                .diagnostics
                .first()
                .map(|d| format!("{}: {}", d.code, d.message))
                .unwrap_or_else(|| "compile failed".into())),
        }
    }

    fn data_file(&mut self, name: &str) -> Result<Vec<String>, String> {
        if let Some(v) = self.data.get(name) {
            return Ok(v.clone());
        }
        if name.contains('/') || name.contains("..") {
            return Err(format!("data file {name} outside the rules directory"));
        }
        let path = self.dir.join(name);
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{name}: {e}"))?;
        let lines: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_owned)
            .collect();
        self.data.insert(name.to_owned(), lines.clone());
        Ok(lines)
    }

    fn map_operator(
        &mut self,
        r: &SecRule,
        length: bool,
    ) -> Result<(NativeOp, Option<Difference>), (&'static str, String)> {
        let arg = r.operator.argument.as_str();
        let name = r.operator.name.to_ascii_lowercase();
        if length && !matches!(name.as_str(), "gt" | "ge") {
            return Err((
                "unsupported-operator",
                format!(
                    "t:length with @{} (only @gt/@ge map to lengthGt)",
                    r.operator.name
                ),
            ));
        }
        let op = match name.as_str() {
            "rx" => NativeOp::Rx(format!("{RX_FLAGS}{}", rewrite_pcre(arg))),
            "pm" => {
                let list: Vec<String> = arg.split_whitespace().map(str::to_owned).collect();
                if list.is_empty() {
                    return Err(("unsupported-operator", "@pm without phrases".into()));
                }
                NativeOp::Pm(list)
            }
            "pmfromfile" | "pmf" => {
                let mut list = Vec::new();
                for f in arg.split_whitespace() {
                    list.extend(self.data_file(f).map_err(|e| ("unsupported-operator", e))?);
                }
                let list = dedup(list);
                if list.is_empty() {
                    return Err((
                        "unsupported-operator",
                        "@pmFromFile with an empty file".into(),
                    ));
                }
                NativeOp::Pm(list)
            }
            "detectsqli" => NativeOp::Detect("sqli".into()),
            "detectxss" => NativeOp::Detect("xss".into()),
            "contains" => NativeOp::Contains(arg.to_owned()),
            "beginswith" => NativeOp::BeginsWith(arg.to_owned()),
            "endswith" => NativeOp::EndsWith(arg.to_owned()),
            "streq" => NativeOp::Eq(arg.to_owned()),
            "ipmatch" => {
                let list: Vec<String> = arg
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                NativeOp::IpMatch(list)
            }
            "gt" | "ge" if length => {
                let n: u64 = arg
                    .parse()
                    .map_err(|_| ("unsupported-operator", format!("@{name} {arg}")))?;
                NativeOp::LengthGt(if name == "ge" { n.saturating_sub(1) } else { n })
            }
            "validatebyterange" => match byte_range_regex(arg) {
                Some(rx) => NativeOp::Rx(rx),
                None => {
                    return Err((
                        "unsupported-operator",
                        format!("@validateByteRange {arg} (unparsable or allows every byte)"),
                    ));
                }
            },
            "validateurlencoding" => NativeOp::Rx(URL_ENCODING_RX.to_owned()),
            "validateutf8encoding" => NativeOp::Rx(UTF8_INVALID_RX.to_owned()),
            "unconditionalmatch" => NativeOp::Rx(format!("{RX_FLAGS}(?:)")),
            "eq" | "ge" | "gt" | "lt" | "le" => {
                return Err((
                    "unsupported-operator",
                    format!("numeric @{} on a value without t:length", r.operator.name),
                ));
            }
            _ => {
                return Err((
                    "unsupported-operator",
                    format!("operator @{}", r.operator.name),
                ));
            }
        };
        Ok((op, None))
    }
}

struct ChainParts {
    items: Vec<AllOfItem>,
    lookaheads: Vec<String>,
    dropped_xml: bool,
}

/// Chains proven redundant: `(rule id, head regex, chained regex)`, both as written after
/// [`RX_FLAGS`] in the translation of CRS v4.31.0, where every value the chained regex matches
/// is also matched by the head regex, so "head and chain" is the chained regex alone. A rule
/// whose texts differ (a new CRS release) falls back to `allOf`.
///
/// - 941310 (US-ASCII malformed encoding XSS). Head `H = \xbc[^>\xbe]*[>\xbe]|<[^\xbe]*\xbe`,
///   chain `C = \xbc[\s\x0b]*/[\s\x0b]*[^>\xbe]*[>\xbe]|<[\s\x0b]*/[\s\x0b]*[^\xbe]*\xbe`,
///   byte mode. A match of C's first branch is `\xbc`, then bytes from `[\s\x0b]`, `/`,
///   `[\s\x0b]` and `[^>\xbe]`, then one of `[>\xbe]`; ASCII whitespace, `\x0b` and `/` are
///   neither `>` nor `\xbe`, so the middle part is in `[^>\xbe]*` and the same bytes match H's
///   first branch. Likewise a match of C's second branch is `<`, then bytes that are not `\xbe`,
///   then `\xbe`, which matches H's second branch. So every match of C is a match of H.
pub const REDUNDANT_CHAINS: &[(&str, &str, &str)] = &[(
    "941310",
    "\\xbc[^>\\xbe]*[>\\xbe]|<[^\\xbe]*\\xbe",
    "\\xbc[\\s\\x0b]*/[\\s\\x0b]*[^>\\xbe]*[>\\xbe]|<[\\s\\x0b]*/[\\s\\x0b]*[^\\xbe]*\\xbe",
)];

/// The chained regex alone (with flags) when the chain of rule `id` is listed in
/// [`REDUNDANT_CHAINS`] with exactly these texts.
fn redundant_chain(id: &str, head: &AllOfItem, links: &[AllOfItem]) -> Option<String> {
    let (AllOfItem::Rx(h), [AllOfItem::Rx(c)]) = (head, links) else {
        return None;
    };
    let h = h.strip_prefix(RX_FLAGS)?;
    let c = c.strip_prefix(RX_FLAGS)?;
    REDUNDANT_CHAINS
        .iter()
        .any(|(rid, rh, rc)| *rid == id && *rh == h && *rc == c)
        .then(|| format!("{RX_FLAGS}{c}"))
}

fn describe_links(links: &[&SecRule]) -> String {
    links
        .iter()
        .map(|l| {
            let vars: Vec<String> = l.variables.iter().map(|v| v.to_string()).collect();
            format!(
                "{} {}@{}",
                vars.join("|"),
                if l.operator.negated { "!" } else { "" },
                l.operator.name
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// A case-insensitive regex for a phrase list.
fn pm_regex(list: &[String]) -> String {
    let alts: Vec<String> = list.iter().map(|p| regex_syntax::escape(p)).collect();
    format!("(?i:{})", alts.join("|"))
}

/// Translates chain links that test `MATCHED_VARS` / `MATCHED_VAR` (the fields the first link
/// matched, after its transforms) with `@rx` / `@pm` (possibly negated) and no transforms of
/// their own into `allOf` elements over the same field, and into anchored look-aheads for the
/// backtracking fallback.
fn chain_lookaheads(links: &[&SecRule]) -> Result<ChainParts, String> {
    let mut out = ChainParts {
        items: Vec::new(),
        lookaheads: Vec::new(),
        dropped_xml: false,
    };
    for l in links {
        let mut matched = false;
        for v in &l.variables {
            match v.name.as_str() {
                "MATCHED_VARS" | "MATCHED_VAR"
                    if !v.negated && !v.count && v.selector.is_none() =>
                {
                    matched = true
                }
                "XML" if !v.negated => out.dropped_xml = true,
                _ => return Err(format!("a chained condition reads {v}")),
            }
        }
        if !matched {
            return Err("a chained condition does not read MATCHED_VARS".into());
        }
        let mut transforms = Vec::new();
        for t in l.action_values("t") {
            if t.eq_ignore_ascii_case("none") {
                transforms.clear();
            } else {
                transforms.push(t);
            }
        }
        if !transforms.is_empty() {
            return Err(format!(
                "a chained condition applies its own transforms ({})",
                transforms.join(",")
            ));
        }
        if l.operator.argument.contains("%{") {
            return Err("a chained condition expands transaction variables".into());
        }
        let (body, item) = match l.operator.name.to_ascii_lowercase().as_str() {
            "rx" => {
                let body = rewrite_pcre(&l.operator.argument);
                let item = AllOfItem::Rx(format!("{RX_FLAGS}{body}"));
                (body, item)
            }
            "pm" => {
                let list: Vec<String> = l
                    .operator
                    .argument
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect();
                if list.is_empty() {
                    return Err("a chained condition uses @pm without phrases".into());
                }
                (pm_regex(&list), AllOfItem::Pm(list))
            }
            other => return Err(format!("a chained condition uses @{other}")),
        };
        out.items.push(if l.operator.negated {
            AllOfItem::Not(Box::new(item))
        } else {
            item
        });
        let look = if l.operator.negated { "?!" } else { "?=" };
        out.lookaheads.push(format!("({look}(?s:.)*?(?:{body}))"));
    }
    Ok(out)
}

fn not(o: &mut RuleOutcome, code: &str, detail: String) {
    o.status = Status::NotTranslated;
    o.reason = Some(code.to_owned());
    o.detail = detail;
    o.differences.clear();
    o.native = None;
    o.extra.clear();
    o.notes.clear();
}

/// A note on how the native operator expresses the CRS operator, when it is not a copy.
fn operator_note(r: &SecRule, op: &NativeOp) -> Option<String> {
    let arg = r.operator.argument.as_str();
    match r.operator.name.to_ascii_lowercase().as_str() {
        "rx" if rewrite_pcre(arg) != arg => Some(
            "PCRE-only escapes (\\Z, \\e, \\h or \\x{..}) rewritten into the equivalent byte-mode syntax of the \
             linear regex engine"
                .to_owned(),
        ),
        "pmfromfile" | "pmf" => {
            let n = match op {
                NativeOp::Pm(list) => list.len(),
                _ => 0,
            };
            let files: Vec<&str> = arg.split_whitespace().collect();
            Some(format!(
                "@pmFromFile {}: the {n} phrases of the CRS data file are inlined as a pm list (blank lines, \
                 comments and duplicates removed)",
                files.join(" ")
            ))
        }
        "detectsqli" => Some(
            "@detectSQLi runs FastWAF's Rust port of the libinjection SQLi tokenizer (detect: sqli)".to_owned(),
        ),
        "detectxss" => Some(
            "@detectXSS runs FastWAF's Rust port of the libinjection HTML5 tokenizer (detect: xss)".to_owned(),
        ),
        "validatebyterange" => Some(format!(
            "@validateByteRange {arg} expressed as a regex that matches a byte outside the allowed ranges"
        )),
        "validateurlencoding" => Some(
            "@validateUrlEncoding expressed as a regex that matches a % not followed by two hex digits"
                .to_owned(),
        ),
        "validateutf8encoding" => Some(
            "@validateUtf8Encoding expressed as a regex that matches when the value is not well-formed UTF-8"
                .to_owned(),
        ),
        "streq" => Some("@streq written as eq".to_owned()),
        "gt" | "ge" => Some(format!(
            "t:length with @{} {arg} written as lengthGt",
            r.operator.name
        )),
        "unconditionalmatch" => {
            Some("@unconditionalMatch written as a regex that matches every value".to_owned())
        }
        _ => None,
    }
}

fn dedup(v: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    v.into_iter().filter(|s| seen.insert(s.clone())).collect()
}

/// Adds a `skip-region` difference to translated rules inside a region that a non-gate rule
/// with `skipAfter:M` skips when it matches (up to `SecMarker M`).
fn mark_skip_regions(outcomes: &mut [RuleOutcome], directives: &[Directive]) {
    let by_line: HashMap<usize, usize> = outcomes
        .iter()
        .enumerate()
        .map(|(i, o)| (o.line, i))
        .collect();
    let mut open: Vec<(String, String)> = Vec::new();
    let mut in_chain = false;
    for d in directives {
        match &d.kind {
            DirectiveKind::Marker(m) => open.retain(|(r, _)| r != m),
            DirectiveKind::Rule(r) => {
                let link = in_chain;
                in_chain = r.has_action("chain");
                if link {
                    continue;
                }
                let Some(&i) = by_line.get(&d.line) else {
                    continue;
                };
                let o = &mut outcomes[i];
                if let Some((marker, by)) = open.last()
                    && o.native.is_some()
                {
                    o.differences.push(Difference {
                        code: "skip-region".into(),
                        detail: format!(
                            "CRS skips this rule when rule {by} matches (skipAfter:{marker}); \
                             FastWAF always evaluates it"
                        ),
                    });
                    if o.status == Status::Translated {
                        o.status = Status::Differs;
                        o.reason = Some("skip-region".into());
                        o.detail = o.differences[0].detail.clone();
                    }
                }
                if let Some(m) = r.action("skipafter")
                    && pl_gate(r).is_none()
                {
                    open.push((m.to_owned(), o.id.clone()));
                }
            }
            _ => {}
        }
    }
}

fn groups(directives: &[Directive]) -> Vec<Group<'_>> {
    let mut out: Vec<Group<'_>> = Vec::new();
    let mut open = false;
    for d in directives {
        if let DirectiveKind::Rule(r) = &d.kind {
            if open {
                if let Some(g) = out.last_mut() {
                    g.links.push(r);
                }
            } else {
                out.push(Group {
                    line: d.line,
                    head: r,
                    links: Vec::new(),
                });
            }
            open = r.has_action("chain");
        } else if let DirectiveKind::Action(actions) = &d.kind {
            open = false;
            let _ = actions;
        }
    }
    out
}

fn collect_global(parsed: &[(String, Vec<Directive>)]) -> Global {
    let mut g = Global::default();
    for (_, directives) in parsed {
        for d in directives {
            match &d.kind {
                DirectiveKind::UpdateTarget { id, targets } => {
                    g.updates
                        .entry(id.clone())
                        .or_default()
                        .extend(targets.iter().cloned());
                }
                DirectiveKind::Rule(r) => {
                    let by = r.action("id").unwrap_or("?").to_owned();
                    for c in r.action_values("ctl") {
                        if let Some(ids) = c.strip_prefix("ruleRemoveById=") {
                            for id in ids.split(',') {
                                g.removed_by.insert(id.trim().to_owned(), by.clone());
                            }
                        }
                        if let Some(rest) = c.strip_prefix("ruleRemoveTargetByTag=")
                            && let Some((tag, var)) = rest.split_once(';')
                        {
                            g.tag_target_removals.push((
                                tag.to_owned(),
                                var.to_owned(),
                                by.clone(),
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    g
}

fn pl_gate(r: &SecRule) -> Option<u8> {
    let [v] = r.variables.as_slice() else {
        return None;
    };
    let is_gate = v.name == "TX"
        && !v.count
        && !v.negated
        && matches!(&v.selector, Some(Selector::Name(n)) if n.eq_ignore_ascii_case("DETECTION_PARANOIA_LEVEL"));
    if !is_gate || r.operator.negated || !r.operator.name.eq_ignore_ascii_case("lt") {
        return None;
    }
    r.action("skipafter")?;
    r.operator.argument.trim().parse().ok()
}

fn anomaly_severity(rules: &[&SecRule]) -> Option<RuleSeverity> {
    for r in rules {
        for v in r.action_values("setvar") {
            let v = v.to_ascii_lowercase();
            let Some((lhs, rhs)) = v.split_once('=') else {
                continue;
            };
            if !lhs.trim().starts_with("tx.inbound_anomaly_score") {
                continue;
            }
            let rhs = rhs.trim().trim_start_matches('+');
            let sev = rhs
                .strip_prefix("%{tx.")
                .and_then(|s| s.strip_suffix("_anomaly_score}"));
            return match sev {
                Some("critical") => Some(RuleSeverity::Critical),
                Some("error") => Some(RuleSeverity::Error),
                Some("warning") => Some(RuleSeverity::Warning),
                Some("notice") => Some(RuleSeverity::Notice),
                _ => match r.action("severity").map(str::to_ascii_lowercase).as_deref() {
                    Some("critical" | "2") => Some(RuleSeverity::Critical),
                    Some("error" | "3") => Some(RuleSeverity::Error),
                    Some("warning" | "4") => Some(RuleSeverity::Warning),
                    _ => Some(RuleSeverity::Notice),
                },
            };
        }
    }
    None
}

fn is_state_var(v: &Variable) -> bool {
    v.count
        || matches!(
            v.name.as_str(),
            "TX" | "MATCHED_VAR"
                | "MATCHED_VARS"
                | "MATCHED_VAR_NAME"
                | "MATCHED_VARS_NAMES"
                | "REQBODY_PROCESSOR"
                | "REQBODY_ERROR"
                | "MULTIPART_STRICT_ERROR"
                | "MULTIPART_UNMATCHED_BOUNDARY"
                | "UNIQUE_ID"
                | "IP"
                | "SESSION"
                | "GLOBAL"
                | "RULE"
                | "ENV"
                | "DURATION"
                | "TIME"
                | "WEBSERVER_ERROR_LOG"
        )
}

enum TMap {
    Reset,
    Native(&'static str),
    Length,
    Unsupported,
}

fn map_transform(t: &str) -> TMap {
    match t.to_ascii_lowercase().as_str() {
        "none" => TMap::Reset,
        "lowercase" => TMap::Native("lowercase"),
        "urldecode" => TMap::Native("urlDecode"),
        "urldecodeuni" => TMap::Native("urlDecodeUni"),
        "htmlentitydecode" => TMap::Native("htmlEntityDecode"),
        "jsdecode" => TMap::Native("jsDecode"),
        "cssdecode" => TMap::Native("cssDecode"),
        "utf8tounicode" => TMap::Native("utf8ToUnicode"),
        "removenulls" => TMap::Native("removeNulls"),
        "removewhitespace" => TMap::Native("removeWhitespace"),
        "compresswhitespace" => TMap::Native("compressWhitespace"),
        "replacecomments" => TMap::Native("replaceComments"),
        "normalizepath" | "normalisepath" => TMap::Native("normalizePath"),
        "normalizepathwin" | "normalisepathwin" => TMap::Native("normalizePathWin"),
        "cmdline" => TMap::Native("cmdLine"),
        "base64decode" => TMap::Native("base64Decode"),
        "escapeseqdecode" => TMap::Native("escapeSeqDecode"),
        "removecommentschar" => TMap::Native("removeCommentsChar"),
        "length" => TMap::Length,
        _ => TMap::Unsupported,
    }
}

/// How SecLang variables map onto native targets: (variable, native targets, note). Written to
/// `testoverride.yaml` as `variableMappings`; rule entries carry a difference only where a
/// mapping loses or splits what CRS inspects.
pub const VARIABLE_MAPPINGS: &[(&str, &str, &str)] = &[
    (
        "ARGS",
        "query.values, body.freeText",
        "query values decoded once; body fields of JSON, urlencoded and multipart bodies (form fields and multipart text parts are named /<name>)",
    ),
    (
        "ARGS:<name> / ARGS:/regex/",
        "query.values:<name>, body.freeText:/<name> / query.values:/regex/, body.freeText:/<regex over the pointer>/",
        "body selectors compare JSON pointers: /<name> is exactly a form field or multipart text part <name> (and the top-level JSON member <name>, which ModSecurity names json.<name>); regex selectors are rewritten for the leading / (^x becomes ^/x, an unanchored x becomes ^/(?s:.)*?(?:x)); selectors written for ModSecurity JSON names (^json\\.) or other shapes are kept with a body-field-names difference",
    ),
    (
        "ARGS_GET / ARGS_GET_NAMES",
        "query.values / query.names",
        "",
    ),
    (
        "ARGS_POST / ARGS_POST_NAMES",
        "body.freeText / body.names",
        "",
    ),
    ("ARGS_NAMES", "query.names, body.names", ""),
    (
        "REQUEST_COOKIES[:name] / REQUEST_COOKIES_NAMES",
        "cookies.values[:name] / cookies.names",
        "",
    ),
    (
        "REQUEST_HEADERS[:name] / REQUEST_HEADERS_NAMES",
        "headers.values[:name] / headers.names",
        "header names that are not tokens become anchored regex selectors",
    ),
    (
        "!VAR:<name> and SecRuleUpdateTargetById exclusions",
        "!<target>:<name> or !<target>:/regex/",
        "exclusions; regex selectors are case-insensitive",
    ),
    (
        "XML:/* and XML://@*",
        "body.freeText",
        "the engine's XML parser feeds element text as /root/child and attribute values as /root/child/@attr; XML element and attribute names are not body.names (CRS engines never expose them as ARGS_NAMES)",
    ),
    (
        "REQUEST_FILENAME",
        "path.raw, path.normalized",
        "superset: CRS engines inspect the decoded path; FastWAF inspects the raw path and the normalized (decoded, dot segments removed) path",
    ),
    (
        "REQUEST_BASENAME",
        "path.segments",
        "difference: every segment, not only the last",
    ),
    (
        "REQUEST_URI_RAW",
        "uri.raw",
        "the raw request target (:path with the query); an absolute-form target arrives from the gateway as its path",
    ),
    (
        "REQUEST_URI",
        "uri.raw, path.normalized, query.names, query.values",
        "difference: Coraza keeps it raw (uri.raw), ModSecurity v3 decodes it once (approximated by the decoded parts)",
    ),
    (
        "QUERY_STRING",
        "query.raw",
        "the raw query string after ?, undecoded",
    ),
    (
        "REQUEST_LINE",
        "method, uri.raw",
        "difference: split into method and raw target, the protocol is not inspected",
    ),
    ("REQUEST_METHOD", "method", ""),
    (
        "REQUEST_BODY",
        "body.raw",
        "difference: fed only for text bodies without a structured parser (JSON, urlencoded, multipart and well-formed XML bodies are inspected as fields)",
    ),
    ("FILES", "multipart.filenames", ""),
    ("MULTIPART_PART_HEADERS", "multipart.partHeaders", ""),
    ("REMOTE_ADDR", "client.ip", ""),
    (
        "FILES_NAMES, REQUEST_PROTOCOL",
        "none",
        "dropped from the rule (difference) or the rule is not translated",
    ),
    (
        "TX, &VAR, MATCHED_VAR(S), REQBODY_PROCESSOR, other runtime state",
        "none",
        "the rule is not translated, except MATCHED_VARS chains (look-aheads)",
    ),
];

enum VarMap {
    Targets(Vec<String>, Option<Difference>),
    Drop(&'static str),
    State,
}

fn diff(code: &str, detail: &str) -> Option<Difference> {
    Some(Difference {
        code: code.to_owned(),
        detail: detail.to_owned(),
    })
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn regex_escape_name(n: &str) -> String {
    let mut out = String::from("^");
    out.push_str(&regex_syntax::escape(n));
    out.push('$');
    out
}

fn pointer_escape(n: &str) -> String {
    format!("/{}", n.replace('~', "~0").replace('/', "~1"))
}

/// Native spelling for `kind` with a SecLang selector.
fn with_selector(kind: &str, sel: &Option<Selector>, header: bool, pointer: bool) -> String {
    match sel {
        None => kind.to_owned(),
        Some(Selector::Regex(r)) if pointer => match pointer_regex(r) {
            Some(pr) => format!("{kind}:/{pr}/"),
            None => format!("{kind}:/{r}/"),
        },
        Some(Selector::Regex(r)) => format!("{kind}:/{r}/"),
        Some(Selector::Name(n)) => {
            if header {
                if n.bytes().all(is_tchar) && !n.is_empty() {
                    format!("{kind}:{}", n.to_ascii_lowercase())
                } else {
                    format!("{kind}:/{}/", regex_escape_name(n))
                }
            } else if pointer {
                let p = pointer_escape(n);
                if p.ends_with('/') && p.len() > 1 {
                    format!("{kind}:/{}/", regex_escape_name(&p))
                } else {
                    format!("{kind}:{p}")
                }
            } else if n.starts_with('/') && n.ends_with('/') && n.len() > 1 {
                format!("{kind}:/{}/", regex_escape_name(n))
            } else {
                format!("{kind}:{n}")
            }
        }
    }
}

/// Positions of unescaped `^` and top-level `|` outside character classes in a regex.
fn regex_shape(r: &str) -> (Vec<usize>, bool) {
    let b = r.as_bytes();
    let (mut carets, mut alt) = (Vec::new(), false);
    let (mut depth, mut class, mut i) = (0usize, false, 0usize);
    while i < b.len() {
        match b[i] {
            b'\\' => i += 1,
            b'[' if !class => {
                class = true;
                if b.get(i + 1) == Some(&b'^') {
                    i += 1;
                }
                if b.get(i + 1) == Some(&b']') {
                    i += 1;
                }
            }
            b']' if class => class = false,
            b'(' if !class => depth += 1,
            b')' if !class => depth = depth.saturating_sub(1),
            b'|' if !class && depth == 0 => alt = true,
            b'^' if !class => carets.push(i),
            _ => {}
        }
        i += 1;
    }
    (carets, alt)
}

/// Rewrites an `ARGS` regex selector (over a parameter name) into one over the body field's
/// JSON pointer (`/<name>`): `^x` → `^/x` when the only `^` starts the pattern and there is no
/// top-level alternation; an unanchored pattern `x` → `^/(?s:.)*?(?:x)`. Returns `None` for
/// other shapes and for selectors written for ModSecurity's JSON names (`^json\.`).
pub fn pointer_regex(r: &str) -> Option<String> {
    if r.starts_with("^json\\.") || r.contains("\\A") {
        return None;
    }
    let (carets, alt) = regex_shape(r);
    match carets.as_slice() {
        [] => Some(format!("^/(?s:.)*?(?:{r})")),
        [0] if !alt => Some(format!("^/{}", &r[1..])),
        _ => None,
    }
}

fn body_selector_difference(sel: &Option<Selector>) -> Option<Difference> {
    match sel {
        Some(Selector::Regex(r)) if pointer_regex(r).is_none() => diff(
            "body-field-names",
            &format!(
                "the ARGS selector /{r}/ is not rewritten for body fields, whose names are JSON pointers (/a/b) in FastWAF; ModSecurity names JSON members json.a.b, so the selector does not apply to body fields as in CRS"
            ),
        ),
        _ => None,
    }
}

fn map_variable(v: &Variable) -> VarMap {
    if is_state_var(v) {
        return VarMap::State;
    }
    let neg = if v.negated { "!" } else { "" };
    let sel = &v.selector;
    let t = |kind: &str| format!("{neg}{}", with_selector(kind, sel, false, false));
    let h = |kind: &str| format!("{neg}{}", with_selector(kind, sel, true, false));
    let p = |kind: &str| format!("{neg}{}", with_selector(kind, sel, false, true));
    let body_names = body_selector_difference(sel);
    match v.name.as_str() {
        "ARGS" => VarMap::Targets(
            vec![t("query.values"), p("body.freeText")],
            sel.as_ref().and(body_names),
        ),
        "ARGS_GET" => VarMap::Targets(vec![t("query.values")], None),
        "ARGS_POST" => VarMap::Targets(vec![p("body.freeText")], sel.as_ref().and(body_names)),
        "ARGS_NAMES" => VarMap::Targets(
            vec![t("query.names"), p("body.names")],
            sel.as_ref().and(body_names),
        ),
        "ARGS_GET_NAMES" => VarMap::Targets(vec![t("query.names")], None),
        "ARGS_POST_NAMES" => VarMap::Targets(vec![p("body.names")], sel.as_ref().and(body_names)),
        "REQUEST_COOKIES" => VarMap::Targets(vec![t("cookies.values")], None),
        "REQUEST_COOKIES_NAMES" if sel.is_none() => {
            VarMap::Targets(vec![format!("{neg}cookies.names")], None)
        }
        "REQUEST_HEADERS" => VarMap::Targets(vec![h("headers.values")], None),
        "REQUEST_HEADERS_NAMES" if sel.is_none() => {
            VarMap::Targets(vec![format!("{neg}headers.names")], None)
        }
        "XML" if !v.negated => VarMap::Targets(vec!["body.freeText".to_owned()], None),
        _ if v.negated => VarMap::Drop("exclusion without a native target"),
        "REQUEST_FILENAME" => VarMap::Targets(
            vec!["path.raw".to_owned(), "path.normalized".to_owned()],
            None,
        ),
        "REQUEST_BASENAME" => VarMap::Targets(
            vec!["path.segments".to_owned()],
            diff(
                "target-approximation",
                "REQUEST_BASENAME inspected as every path segment (path.segments), not only the last",
            ),
        ),
        "REQUEST_URI_RAW" => VarMap::Targets(vec!["uri.raw".to_owned()], None),
        "REQUEST_URI" => VarMap::Targets(
            vec![
                "uri.raw".to_owned(),
                "path.normalized".to_owned(),
                "query.names".to_owned(),
                "query.values".to_owned(),
            ],
            diff(
                "target-approximation",
                "REQUEST_URI inspected raw (uri.raw, as Coraza) and as its decoded parts (path.normalized, query names and values), not as one decoded string (ModSecurity v3)",
            ),
        ),
        "QUERY_STRING" => VarMap::Targets(vec!["query.raw".to_owned()], None),
        "REQUEST_LINE" => VarMap::Targets(
            vec!["method".to_owned(), "uri.raw".to_owned()],
            diff(
                "target-approximation",
                "REQUEST_LINE inspected as method and uri.raw, not as one string; the protocol is not inspected",
            ),
        ),
        "REQUEST_METHOD" => VarMap::Targets(vec!["method".to_owned()], None),
        "REQUEST_BODY" => VarMap::Targets(
            vec!["body.raw".to_owned()],
            diff(
                "target-approximation",
                "REQUEST_BODY maps to body.raw, which the engine feeds only for text bodies without a structured parser (JSON, urlencoded, multipart and well-formed XML bodies are inspected as fields)",
            ),
        ),
        "FILES" => VarMap::Targets(vec!["multipart.filenames".to_owned()], None),
        "MULTIPART_PART_HEADERS" => VarMap::Targets(vec!["multipart.partHeaders".to_owned()], None),
        "REMOTE_ADDR" => VarMap::Targets(vec!["client.ip".to_owned()], None),
        "FILES_NAMES" => VarMap::Drop("multipart part names are not a native target"),
        "REQUEST_PROTOCOL" => VarMap::Drop("the protocol version is not a native target"),
        _ => VarMap::Drop("no native target"),
    }
}

/// Rewrites PCRE-only escapes Rust's regex syntax lacks, outside character classes: `\Z` →
/// `(?:\n?\z)`, `\e` → `\x1b`, `\h` → `[\t\x20]` (ASCII horizontal space; CRS patterns run in
/// byte mode), `\x{HH}` with a value up to `0xff` → `\xHH` (a byte, as in PCRE without UTF;
/// regex-syntax rejects the braced form in byte classes). Everything else is kept verbatim.
pub fn rewrite_pcre(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    let mut chars = p.chars().peekable();
    let mut in_class = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let Some(n) = chars.next() else {
                    out.push('\\');
                    break;
                };
                if n == 'x' && chars.peek() == Some(&'{') {
                    let rest: String = chars.clone().take(10).collect();
                    if let Some(end) = rest.find('}')
                        && let Ok(v) = u32::from_str_radix(&rest[1..end], 16)
                        && v <= 0xff
                    {
                        out.push_str(&format!("\\x{v:02x}"));
                        for _ in 0..=end {
                            chars.next();
                        }
                        continue;
                    }
                }
                match (n, in_class) {
                    ('Z', false) => out.push_str("(?:\\n?\\z)"),
                    ('e', _) => out.push_str("\\x1b"),
                    ('h', false) => out.push_str("[\\t\\x20]"),
                    ('h', true) => out.push_str("\\t\\x20"),
                    _ => {
                        out.push('\\');
                        out.push(n);
                    }
                }
            }
            '[' if !in_class => {
                in_class = true;
                out.push(c);
                if chars.peek() == Some(&'^') {
                    out.push(chars.next().unwrap_or('^'));
                }
                if chars.peek() == Some(&']') {
                    out.push(chars.next().unwrap_or(']'));
                }
            }
            '[' if in_class && chars.peek() == Some(&':') => {
                out.push(c);
                for x in chars.by_ref() {
                    out.push(x);
                    if x == ']' {
                        break;
                    }
                }
            }
            ']' if in_class => {
                in_class = false;
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// `@validateUrlEncoding`: matches a `%` not followed by two hex digits.
pub const URL_ENCODING_RX: &str = "(?s-u)%[0-9A-Fa-f]?(?:[^0-9A-Fa-f]|\\z)";

/// `@validateUtf8Encoding`: matches when the value is not well-formed UTF-8 (truncated or
/// invalid sequences, overlong forms, surrogates, code points above U+10FFFF). The pattern is
/// anchored and consumes the longest valid prefix, which is unambiguous because well-formed
/// sequences form a prefix code.
pub const UTF8_INVALID_RX: &str = concat!(
    "(?s-u)\\A(?:[\\x00-\\x7F]|[\\xC2-\\xDF][\\x80-\\xBF]|\\xE0[\\xA0-\\xBF][\\x80-\\xBF]",
    "|[\\xE1-\\xEC\\xEE\\xEF][\\x80-\\xBF]{2}|\\xED[\\x80-\\x9F][\\x80-\\xBF]",
    "|\\xF0[\\x90-\\xBF][\\x80-\\xBF]{2}|[\\xF1-\\xF3][\\x80-\\xBF]{3}|\\xF4[\\x80-\\x8F][\\x80-\\xBF]{2})*",
    "(?:[\\x80-\\xC1\\xF5-\\xFF]",
    "|[\\xC2-\\xDF](?:[^\\x80-\\xBF]|\\z)",
    "|\\xE0(?:[^\\xA0-\\xBF]|\\z|[\\xA0-\\xBF](?:[^\\x80-\\xBF]|\\z))",
    "|[\\xE1-\\xEC\\xEE\\xEF](?:[^\\x80-\\xBF]|\\z|[\\x80-\\xBF](?:[^\\x80-\\xBF]|\\z))",
    "|\\xED(?:[^\\x80-\\x9F]|\\z|[\\x80-\\x9F](?:[^\\x80-\\xBF]|\\z))",
    "|\\xF0(?:[^\\x90-\\xBF]|\\z|[\\x90-\\xBF](?:[^\\x80-\\xBF]|\\z|[\\x80-\\xBF](?:[^\\x80-\\xBF]|\\z)))",
    "|[\\xF1-\\xF3](?:[^\\x80-\\xBF]|\\z|[\\x80-\\xBF](?:[^\\x80-\\xBF]|\\z|[\\x80-\\xBF](?:[^\\x80-\\xBF]|\\z)))",
    "|\\xF4(?:[^\\x80-\\x8F]|\\z|[\\x80-\\x8F](?:[^\\x80-\\xBF]|\\z|[\\x80-\\xBF](?:[^\\x80-\\xBF]|\\z))))"
);

/// `@validateByteRange a-b,c,...`: a regex matching any byte outside the allowed ranges, or
/// `None` when the list does not parse or allows every byte.
pub fn byte_range_regex(arg: &str) -> Option<String> {
    let mut allowed = [false; 256];
    for part in arg.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (a.trim().parse::<u8>().ok()?, b.trim().parse::<u8>().ok()?),
            None => {
                let x = part.parse::<u8>().ok()?;
                (x, x)
            }
        };
        if a > b {
            return None;
        }
        for x in a..=b {
            allowed[x as usize] = true;
        }
    }
    if allowed.iter().all(|a| *a) {
        return None;
    }
    let mut class = String::new();
    let mut i = 0usize;
    while i < 256 {
        if allowed[i] {
            let start = i;
            while i + 1 < 256 && allowed[i + 1] {
                i += 1;
            }
            if start == i {
                class.push_str(&format!("\\x{start:02x}"));
            } else {
                class.push_str(&format!("\\x{start:02x}-\\x{i:02x}"));
            }
        }
        i += 1;
    }
    if class.is_empty() {
        return Some("(?s-u)[\\x00-\\xff]".to_owned());
    }
    Some(format!("(?s-u)[^{class}]"))
}

/// Counts by status for a set of outcomes.
pub fn status_counts<'a>(
    outcomes: impl Iterator<Item = &'a RuleOutcome>,
) -> BTreeMap<Status, usize> {
    let mut m = BTreeMap::new();
    for o in outcomes {
        *m.entry(o.status).or_insert(0) += 1;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_ranges() {
        assert_eq!(
            byte_range_regex("1-255").as_deref(),
            Some("(?s-u)[^\\x01-\\xff]")
        );
        assert_eq!(
            byte_range_regex("9,10,13,32-126,128-255").as_deref(),
            Some("(?s-u)[^\\x09-\\x0a\\x0d\\x20-\\x7e\\x80-\\xff]")
        );
        assert_eq!(byte_range_regex("0-255"), None);
        assert_eq!(byte_range_regex("x"), None);
        assert_eq!(byte_range_regex("9-1"), None);
    }

    fn rx_matches(p: &str, hay: &[u8]) -> bool {
        regex::bytes::Regex::new(p).unwrap().is_match(hay)
    }

    #[test]
    fn url_encoding_validation() {
        for (v, bad) in [
            (&b"a%20b"[..], false),
            (b"%41%4a", false),
            (b"plain", false),
            (b"%", true),
            (b"%4", true),
            (b"%zz", true),
            (b"%4z", true),
            (b"ok%2", true),
        ] {
            assert_eq!(rx_matches(URL_ENCODING_RX, v), bad, "{v:?}");
        }
    }

    #[test]
    fn utf8_validation() {
        for (v, bad) in [
            ("plain ascii".as_bytes(), false),
            ("é ü 日本 😀".as_bytes(), false),
            (b"", false),
            (b"\xff", true),
            (b"\xc3", true),
            (b"a\xc3(", true),
            (b"\xc0\xaf", true),
            (b"\xe0\x80\xaf", true),
            (b"\xed\xa0\x80", true),
            (b"\xf4\x90\x80\x80", true),
            (b"\xe6\x97", true),
            (b"\x80", true),
        ] {
            assert_eq!(rx_matches(UTF8_INVALID_RX, v), bad, "{v:?}");
            assert_eq!(std::str::from_utf8(v).is_err(), bad, "oracle {v:?}");
        }
    }

    #[test]
    fn pointer_regexes() {
        assert_eq!(pointer_regex("^a|^b"), None);
        assert_eq!(pointer_regex("^(?:a|b)$").as_deref(), Some("^/(?:a|b)$"));
        assert_eq!(
            pointer_regex("[^a]b").as_deref(),
            Some("^/(?s:.)*?(?:[^a]b)")
        );
        assert_eq!(
            pointer_regex("a\\^b").as_deref(),
            Some("^/(?s:.)*?(?:a\\^b)")
        );
        assert_eq!(pointer_regex("x(^y)"), None);
        assert_eq!(pointer_regex("^json\\.a"), None);
        let re = |p: &str| regex::Regex::new(&format!("(?i){p}")).unwrap();
        for (sel, name, hit) in [
            ("^utm_", "utm_source", true),
            ("^utm_", "x_utm_source", false),
            ("token", "csrf_token", true),
            ("^[\\w]+\\[x\\]$", "a[x]", true),
        ] {
            let p = pointer_regex(sel).unwrap();
            assert_eq!(re(&p).is_match(&format!("/{name}")), hit, "{sel} {name}");
            assert_eq!(re(sel).is_match(name), hit, "{sel} {name}");
        }
    }

    #[test]
    fn pcre_rewrites() {
        assert_eq!(rewrite_pcre("a\\Z"), "a(?:\\n?\\z)");
        assert_eq!(rewrite_pcre("[\\Z]"), "[\\Z]");
        assert_eq!(rewrite_pcre("\\e[\\e]"), "\\x1b[\\x1b]");
        assert_eq!(rewrite_pcre("[]\\h]\\h"), "[]\\t\\x20][\\t\\x20]");
        assert_eq!(
            rewrite_pcre("[[:alpha:]\\Z]\\Z"),
            "[[:alpha:]\\Z](?:\\n?\\z)"
        );
        assert_eq!(
            rewrite_pcre("[\\x7f-\\x{ff}]\\x{bE}\\x{100}"),
            "[\\x7f-\\xff]\\xbe\\x{100}"
        );
    }

    #[test]
    fn variable_mapping() {
        let vars = seclang::parse_variables(
            "ARGS|!ARGS:foo|REQUEST_HEADERS:User-Agent|!REQUEST_COOKIES:/^_ga/|REQUEST_HEADERS:'X Y'|TX:a",
        )
        .unwrap();
        let spell = |v: &Variable| match map_variable(v) {
            VarMap::Targets(t, _) => t.join(" "),
            VarMap::Drop(_) => "drop".into(),
            VarMap::State => "state".into(),
        };
        assert_eq!(spell(&vars[0]), "query.values body.freeText");
        assert_eq!(spell(&vars[1]), "!query.values:foo !body.freeText:/foo");
        let more = seclang::parse_variables(
            "!ARGS_NAMES:/^[\\w]+\\[x\\]$/|ARGS:/token/|!ARGS_NAMES:/^json\\.profile$/|QUERY_STRING|REQUEST_URI_RAW|REQUEST_LINE",
        )
        .unwrap();
        assert_eq!(
            spell(&more[0]),
            "!query.names:/^[\\w]+\\[x\\]$/ !body.names:/^/[\\w]+\\[x\\]$/"
        );
        assert_eq!(
            spell(&more[1]),
            "query.values:/token/ body.freeText:/^/(?s:.)*?(?:token)/"
        );
        assert_eq!(
            spell(&more[2]),
            "!query.names:/^json\\.profile$/ !body.names:/^json\\.profile$/"
        );
        assert!(matches!(
            map_variable(&more[2]),
            VarMap::Targets(_, Some(_))
        ));
        assert!(matches!(map_variable(&more[0]), VarMap::Targets(_, None)));
        assert_eq!(spell(&more[3]), "query.raw");
        assert_eq!(spell(&more[4]), "uri.raw");
        assert_eq!(spell(&more[5]), "method uri.raw");
        for v in &more {
            if let VarMap::Targets(ts, _) = map_variable(v) {
                for t in ts {
                    assert!(fastwaf_rules::Target::parse(&t).is_some(), "{t}");
                }
            }
        }
        assert_eq!(spell(&vars[2]), "headers.values:user-agent");
        assert_eq!(spell(&vars[3]), "!cookies.values:/^_ga/");
        assert_eq!(spell(&vars[4]), "headers.values:/^X Y$/");
        assert_eq!(spell(&vars[5]), "state");
        for v in &vars {
            if let VarMap::Targets(ts, _) = map_variable(v) {
                for t in ts {
                    assert!(fastwaf_rules::Target::parse(&t).is_some(), "{t}");
                }
            }
        }
    }
}
