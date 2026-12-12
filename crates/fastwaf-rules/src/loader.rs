//! Loader for the native rule format (`rules.fastwaf.franshub.io/v1`, `kind: RuleSet`, §4.4,
//! ADR-14).
//!
//! The document is parsed with `serde-saphyr` under a budget derived from [`LoadLimits`] into a
//! `serde_json::Value`, the loader re-checks depth and node counts on that tree, and then reads
//! each rule on its own: a rule with an unknown target, transform or operator, or any other
//! invalid field, is rejected with a diagnostic and the rest of the set still loads. Problems
//! with the document itself (size, depth, YAML syntax, `apiVersion`, `kind`, `metadata`,
//! `rules` not a list) reject the whole document with a [`CompileError`].
//!
//! Targets may carry selectors and exclusions (`query.values:id`, `!cookies.values:/^_ga/`,
//! see [`crate::target::Target`]); a rule needs at least one positive target.
//!
//! Accepted rule keys: `id`, `family`, `paranoia` (default 1), `severity`, `targets`,
//! `transforms` (default empty), `match`, `tags` (default empty), `engine` (default `linear`)
//! and `description` (free text for humans, not kept in the IR). Any other key rejects the rule,
//! so a misspelt `transform:` cannot silently drop a chain. `metadata.source` is accepted and
//! not kept in the IR either.

use std::collections::HashSet;

use fastwaf_core::diag::codes;
use fastwaf_core::{CompileError, Diagnostic};
use fastwaf_ir::{
    AllOfItem, Family, MatchIr, Operator, RegexEngine, RuleIr, RuleSet, RuleSeverity,
};
use serde_json::{Map, Value};

use crate::limits::LoadLimits;
use crate::target::Target;
use crate::transform::Transform;

/// `apiVersion` of the native format.
pub const API_VERSION: &str = "rules.fastwaf.franshub.io/v1";
/// `kind` of the native format.
pub const KIND: &str = "RuleSet";

/// Operator keys of `match:`.
pub const OPERATORS: [&str; 10] = [
    "rx",
    "pm",
    "contains",
    "beginsWith",
    "endsWith",
    "eq",
    "detect",
    "ipMatch",
    "lengthGt",
    "allOf",
];

/// Most elements in one `allOf` list.
pub const MAX_ALL_OF_ITEMS: usize = 16;

const RULE_KEYS: [&str; 10] = [
    "id",
    "family",
    "paranoia",
    "severity",
    "targets",
    "transforms",
    "match",
    "tags",
    "engine",
    "description",
];

/// A loaded rule set and the diagnostics of the rules that were rejected (errors) or of
/// tolerated oddities (warnings).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedRuleSet {
    /// The rules that loaded.
    pub rule_set: RuleSet,
    /// Diagnostics; source `rules:<name>`, pointer into the document.
    pub diagnostics: Vec<Diagnostic>,
}

/// Loads a native rule YAML document.
pub fn load_rule_set_yaml(
    input: &[u8],
    limits: &LoadLimits,
) -> Result<LoadedRuleSet, CompileError> {
    let doc_err = |code: &'static str, msg: String| {
        CompileError::from_diagnostic(Diagnostic::error(code, msg).with_source("rules"))
    };
    if input.len() > limits.max_bytes {
        return Err(doc_err(
            codes::RULES_TOO_LARGE,
            format!(
                "document is {} bytes, limit {}",
                input.len(),
                limits.max_bytes
            ),
        ));
    }
    let value = parse_yaml(input, limits).map_err(|m| doc_err(codes::RULES_INVALID, m))?;
    let mut nodes = 0usize;
    check_tree(&value, 1, limits, &mut nodes).map_err(|(code, m)| doc_err(code, m))?;
    from_value(&value, limits)
}

pub(crate) fn parse_yaml(input: &[u8], limits: &LoadLimits) -> Result<Value, String> {
    let mut budget = serde_saphyr::Budget::default();
    budget.max_reader_input_bytes = Some(limits.max_bytes);
    budget.max_depth = limits.max_depth;
    budget.max_nodes = limits.max_nodes;
    budget.max_aliases = limits.max_aliases;
    budget.max_anchors = limits.max_aliases;
    budget.max_documents = 1;
    budget.max_events = limits.max_nodes.saturating_mul(4);
    budget.max_total_scalar_bytes = limits.max_bytes;
    let mut options = serde_saphyr::Options::default();
    options.budget = Some(budget);
    options.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::Error;
    options.with_snippet = false;
    options.alias_limits.max_total_replayed_events = limits.max_alias_replay_events;
    options.alias_limits.max_alias_expansions_per_anchor = limits.max_aliases;
    serde_saphyr::from_slice_with_options::<Value>(input, options).map_err(|e| format!("YAML: {e}"))
}

pub(crate) fn check_tree(
    v: &Value,
    depth: usize,
    limits: &LoadLimits,
    nodes: &mut usize,
) -> Result<(), (&'static str, String)> {
    *nodes += 1;
    if *nodes > limits.max_nodes {
        return Err((
            codes::RULES_NODES,
            format!("more than {} nodes", limits.max_nodes),
        ));
    }
    if depth > limits.max_depth {
        return Err((
            codes::RULES_DEPTH,
            format!("nesting deeper than {}", limits.max_depth),
        ));
    }
    match v {
        Value::Array(items) => {
            if items.len() > limits.max_list_len {
                return Err((
                    codes::RULES_NODES,
                    format!("list longer than {}", limits.max_list_len),
                ));
            }
            for item in items {
                check_tree(item, depth + 1, limits, nodes)?;
            }
        }
        Value::Object(map) => {
            for (k, item) in map {
                if k.len() > limits.max_string_bytes {
                    return Err((codes::RULES_TOO_LARGE, "mapping key too long".to_owned()));
                }
                check_tree(item, depth + 1, limits, nodes)?;
            }
        }
        Value::String(s) if s.len() > limits.max_string_bytes => {
            return Err((
                codes::RULES_TOO_LARGE,
                format!("string longer than {} bytes", limits.max_string_bytes),
            ));
        }
        _ => {}
    }
    Ok(())
}

/// Builds a rule set from an already parsed document tree (the same checks as
/// [`load_rule_set_yaml`] after parsing, without the parser budget).
pub fn from_value(value: &Value, limits: &LoadLimits) -> Result<LoadedRuleSet, CompileError> {
    let doc_err = |msg: String| {
        CompileError::from_diagnostic(
            Diagnostic::error(codes::RULES_INVALID, msg).with_source("rules"),
        )
    };
    let root = value
        .as_object()
        .ok_or_else(|| doc_err("document is not a mapping".to_owned()))?;
    match root.get("apiVersion").and_then(Value::as_str) {
        Some(API_VERSION) => {}
        _ => return Err(doc_err(format!("apiVersion must be {API_VERSION}"))),
    }
    match root.get("kind").and_then(Value::as_str) {
        Some(KIND) => {}
        _ => return Err(doc_err(format!("kind must be {KIND}"))),
    }
    let meta = root
        .get("metadata")
        .and_then(Value::as_object)
        .ok_or_else(|| doc_err("metadata must be a mapping".to_owned()))?;
    let name = match meta.get("name").and_then(Value::as_str) {
        Some(n) if valid_name(n) => n.to_owned(),
        _ => {
            return Err(doc_err(
                "metadata.name must match ^[a-z0-9][a-z0-9.-]{0,62}$".to_owned(),
            ));
        }
    };
    let version = match meta.get("version") {
        None => String::new(),
        Some(Value::String(s)) if s.len() <= 128 => s.clone(),
        Some(_) => return Err(doc_err("metadata.version must be a string".to_owned())),
    };
    let source = format!("rules:{name}");
    let mut diagnostics = Vec::new();
    for k in meta.keys() {
        if !matches!(k.as_str(), "name" | "version" | "source") {
            diagnostics.push(
                Diagnostic::warning(codes::RULES_INVALID, "unknown metadata field ignored")
                    .with_source(source.clone())
                    .with_pointer(format!("/metadata/{}", escape_pointer(k))),
            );
        }
    }
    for k in root.keys() {
        if !matches!(k.as_str(), "apiVersion" | "kind" | "metadata" | "rules") {
            diagnostics.push(
                Diagnostic::warning(codes::RULES_INVALID, "unknown top-level field ignored")
                    .with_source(source.clone())
                    .with_pointer(format!("/{}", escape_pointer(k))),
            );
        }
    }
    let items = match root.get("rules") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(items)) => items.as_slice(),
        Some(_) => return Err(doc_err("rules must be a list".to_owned())),
    };
    if items.len() > limits.max_rules {
        return Err(CompileError::from_diagnostic(
            Diagnostic::error(
                codes::RULES_NODES,
                format!("{} rules, limit {}", items.len(), limits.max_rules),
            )
            .with_source(source),
        ));
    }
    let mut rules = Vec::with_capacity(items.len());
    let mut seen = HashSet::new();
    for (i, item) in items.iter().enumerate() {
        let ptr = format!("/rules/{i}");
        match parse_rule(item, &ptr) {
            Ok(rule) => {
                if !seen.insert(rule.id.clone()) {
                    diagnostics.push(
                        Diagnostic::error(codes::RULE_INVALID, "duplicate rule id; rule rejected")
                            .with_source(source.clone())
                            .with_pointer(format!("{ptr}/id")),
                    );
                } else {
                    rules.push(rule);
                }
            }
            Err(errs) => diagnostics.extend(errs.into_iter().map(|(code, p, m)| {
                Diagnostic::error(code, m)
                    .with_source(source.clone())
                    .with_pointer(p)
            })),
        }
    }
    Ok(LoadedRuleSet {
        rule_set: RuleSet {
            name,
            version,
            rules,
        },
        diagnostics,
    })
}

pub(crate) type RuleErr = (&'static str, String, String);

pub(crate) fn parse_rule(item: &Value, ptr: &str) -> Result<RuleIr, Vec<RuleErr>> {
    let mut errs: Vec<RuleErr> = Vec::new();
    let Some(obj) = item.as_object() else {
        return Err(vec![(
            codes::RULE_INVALID,
            ptr.to_owned(),
            "rule must be a mapping".to_owned(),
        )]);
    };
    let mut bad = |code: &'static str, field: &str, msg: &str| {
        errs.push((
            code,
            format!("{ptr}/{field}"),
            format!("{msg}; rule rejected"),
        ));
    };
    for k in obj.keys() {
        if !RULE_KEYS.contains(&k.as_str()) {
            bad(
                codes::RULE_INVALID,
                &escape_pointer(k),
                "unknown rule field",
            );
        }
    }
    let id = match obj.get("id") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) if n.is_u64() => n.to_string(),
        _ => String::new(),
    };
    if !valid_rule_id(&id) {
        bad(
            codes::RULE_INVALID,
            "id",
            "id must match ^[0-9A-Za-z_.-]{1,32}$",
        );
    }
    let family = match obj
        .get("family")
        .and_then(Value::as_str)
        .and_then(parse_family)
    {
        Some(f) => f,
        None => {
            bad(codes::RULE_INVALID, "family", "unknown or missing family");
            Family::Custom
        }
    };
    let paranoia = match obj.get("paranoia") {
        None => 1,
        Some(v) => match v.as_u64() {
            Some(p @ 1..=4) => p as u8,
            _ => {
                bad(codes::RULE_INVALID, "paranoia", "paranoia must be 1-4");
                1
            }
        },
    };
    let severity = match obj
        .get("severity")
        .and_then(Value::as_str)
        .and_then(parse_severity)
    {
        Some(s) => s,
        None => {
            bad(
                codes::RULE_INVALID,
                "severity",
                "unknown or missing severity",
            );
            RuleSeverity::Notice
        }
    };
    let targets = match string_list(obj.get("targets")) {
        Some(list) if !list.is_empty() => {
            let mut positive = false;
            let mut unknown = false;
            for (j, t) in list.iter().enumerate() {
                match Target::parse(t) {
                    Some(t) => positive |= !t.negated,
                    None => {
                        unknown = true;
                        bad(
                            codes::RULE_UNKNOWN_TARGET,
                            &format!("targets/{j}"),
                            "unknown target",
                        );
                    }
                }
            }
            if !positive && !unknown {
                bad(
                    codes::RULE_INVALID,
                    "targets",
                    "only exclusions, no positive target",
                );
            }
            list
        }
        _ => {
            bad(
                codes::RULE_INVALID,
                "targets",
                "targets must be a non-empty list of strings",
            );
            Vec::new()
        }
    };
    let transforms = match obj.get("transforms") {
        None | Some(Value::Null) => Vec::new(),
        v => match string_list(v) {
            Some(list) => {
                let mut parsed = Vec::with_capacity(list.len());
                for (j, t) in list.iter().enumerate() {
                    match Transform::from_name(t) {
                        Some(tr) => parsed.push(tr),
                        None => bad(
                            codes::RULE_UNKNOWN_TRANSFORM,
                            &format!("transforms/{j}"),
                            "unknown transform",
                        ),
                    }
                }
                if let Err(m) = check_chain(&parsed) {
                    bad(codes::RULE_INVALID, "transforms", m);
                }
                list
            }
            None => {
                bad(
                    codes::RULE_INVALID,
                    "transforms",
                    "transforms must be a list of strings",
                );
                Vec::new()
            }
        },
    };
    let tags = match obj.get("tags") {
        None | Some(Value::Null) => Vec::new(),
        v => string_list(v).unwrap_or_else(|| {
            bad(
                codes::RULE_INVALID,
                "tags",
                "tags must be a list of strings",
            );
            Vec::new()
        }),
    };
    let engine = match obj.get("engine") {
        None => RegexEngine::Linear,
        Some(v) => match v.as_str() {
            Some("linear") => RegexEngine::Linear,
            Some("backtrack") => RegexEngine::Backtrack,
            _ => {
                bad(
                    codes::RULE_INVALID,
                    "engine",
                    "engine must be linear or backtrack",
                );
                RegexEngine::Linear
            }
        },
    };
    if let Some(d) = obj.get("description")
        && !d.is_string()
    {
        bad(
            codes::RULE_INVALID,
            "description",
            "description must be a string",
        );
    }
    let r#match = match obj.get("match").and_then(Value::as_object) {
        Some(m) => match parse_match(m) {
            Ok(m) => Some(m),
            Err((code, field, msg)) => {
                let f = if field.is_empty() {
                    "match".to_owned()
                } else {
                    format!("match/{field}")
                };
                bad(code, &f, &msg);
                None
            }
        },
        None => {
            bad(codes::RULE_INVALID, "match", "match must be a mapping");
            None
        }
    };
    if let Some(m) = &r#match
        && !m.prefilter.is_empty()
        && !matches!(m.op, Operator::Rx(_))
    {
        bad(
            codes::RULE_INVALID,
            "match/prefilter",
            "prefilter is only valid with rx",
        );
    }
    if let Some(m) = &r#match
        && engine == RegexEngine::Backtrack
        && !matches!(m.op, Operator::Rx(_))
    {
        bad(
            codes::RULE_INVALID,
            "engine",
            "engine backtrack is only valid with rx",
        );
    }
    match r#match {
        Some(r#match) if errs.is_empty() => Ok(RuleIr {
            id,
            family,
            paranoia,
            severity,
            targets,
            transforms,
            r#match,
            tags,
            engine,
        }),
        _ => Err(errs),
    }
}

/// Checks a transform chain's shape: at most one `utf8ToUnicode` after `none` resets (keeps the
/// chain's output within 2 × input).
pub(crate) fn check_chain(chain: &[Transform]) -> Result<(), &'static str> {
    let norm = crate::transform::normalize_chain(chain);
    if norm
        .iter()
        .filter(|t| **t == Transform::Utf8ToUnicode)
        .count()
        > 1
    {
        return Err("utf8ToUnicode may appear at most once in a chain");
    }
    Ok(())
}

fn parse_match(m: &Map<String, Value>) -> Result<MatchIr, (&'static str, String, String)> {
    let mut op_key: Option<&str> = None;
    for k in m.keys() {
        if k == "prefilter" {
            continue;
        }
        if !OPERATORS.contains(&k.as_str()) {
            return Err((
                codes::RULE_UNKNOWN_OPERATOR,
                escape_pointer(k),
                "unknown operator".to_owned(),
            ));
        }
        if op_key.is_some() {
            return Err((
                codes::RULE_INVALID,
                String::new(),
                "match must have exactly one operator".to_owned(),
            ));
        }
        op_key = Some(k.as_str());
    }
    let Some(key) = op_key else {
        return Err((
            codes::RULE_INVALID,
            String::new(),
            "match has no operator".to_owned(),
        ));
    };
    let v = &m[key];
    let wrong = |what: &str| {
        Err((
            codes::RULE_INVALID,
            key.to_owned(),
            format!("{key} must be {what}"),
        ))
    };
    let op = match key {
        "rx" => match v.as_str() {
            Some(s) if !s.is_empty() => Operator::Rx(s.to_owned()),
            _ => return wrong("a non-empty string"),
        },
        "pm" => match string_list(Some(v)) {
            Some(list) if !list.is_empty() && list.iter().all(|s| !s.is_empty()) => {
                Operator::Pm(list)
            }
            _ => return wrong("a non-empty list of non-empty strings"),
        },
        "contains" | "beginsWith" | "endsWith" | "eq" => {
            let Some(s) = v.as_str() else {
                return wrong("a string");
            };
            let s = s.to_owned();
            match key {
                "contains" => Operator::Contains(s),
                "beginsWith" => Operator::BeginsWith(s),
                "endsWith" => Operator::EndsWith(s),
                _ => Operator::Eq(s),
            }
        }
        "detect" => match v.as_str() {
            Some(s) if !s.is_empty() && s.len() <= 64 => Operator::Detect(s.to_owned()),
            _ => return wrong("a detector id"),
        },
        "ipMatch" => match string_list(Some(v)) {
            Some(list) if !list.is_empty() => {
                if let Some(j) = list.iter().position(|s| parse_net(s).is_none()) {
                    return Err((
                        codes::RULE_INVALID,
                        format!("ipMatch/{j}"),
                        "ipMatch entries must be IP addresses or CIDRs".to_owned(),
                    ));
                }
                Operator::IpMatch(list)
            }
            _ => return wrong("a non-empty list of IP addresses or CIDRs"),
        },
        "lengthGt" => match v.as_u64() {
            Some(n) => Operator::LengthGt(n),
            None => return wrong("a non-negative integer"),
        },
        "allOf" => Operator::AllOf(parse_all_of(v)?),
        _ => return wrong("a known operator"),
    };
    let prefilter = match m.get("prefilter") {
        None | Some(Value::Null) => Vec::new(),
        Some(p) => match string_list(Some(p)) {
            Some(list) if list.iter().all(|s| !s.is_empty()) => list,
            _ => {
                return Err((
                    codes::RULE_INVALID,
                    "prefilter".to_owned(),
                    "prefilter must be a list of non-empty strings".to_owned(),
                ));
            }
        },
    };
    Ok(MatchIr { op, prefilter })
}

/// Parses an `allOf` list: 1 to [`MAX_ALL_OF_ITEMS`] elements, each a mapping with exactly one
/// of `rx`, `pm` or `not` (whose value is a mapping with exactly one of `rx` or `pm`), at least
/// one element not negated.
fn parse_all_of(v: &Value) -> Result<Vec<AllOfItem>, (&'static str, String, String)> {
    let invalid = |at: String, msg: &str| Err((codes::RULE_INVALID, at, msg.to_owned()));
    let Some(list) = v.as_array() else {
        return invalid(
            "allOf".to_owned(),
            "allOf must be a list of {rx}, {pm} or {not} elements",
        );
    };
    if list.is_empty() || list.len() > MAX_ALL_OF_ITEMS {
        return invalid(
            "allOf".to_owned(),
            &format!("allOf must have 1 to {MAX_ALL_OF_ITEMS} elements"),
        );
    }
    let mut items = Vec::with_capacity(list.len());
    for (j, item) in list.iter().enumerate() {
        items.push(parse_all_of_item(item, &format!("allOf/{j}"), true)?);
    }
    if items.iter().all(|i| matches!(i, AllOfItem::Not(_))) {
        return invalid(
            "allOf".to_owned(),
            "allOf needs at least one element that is not negated",
        );
    }
    Ok(items)
}

fn parse_all_of_item(
    v: &Value,
    at: &str,
    allow_not: bool,
) -> Result<AllOfItem, (&'static str, String, String)> {
    let keys = if allow_not {
        "rx, pm or not"
    } else {
        "rx or pm"
    };
    let shape = || {
        Err((
            codes::RULE_INVALID,
            at.to_owned(),
            format!("element must be a mapping with exactly one of {keys}"),
        ))
    };
    let Some(m) = v.as_object() else {
        return shape();
    };
    if m.len() != 1 {
        return shape();
    }
    let Some((k, v)) = m.iter().next() else {
        return shape();
    };
    let here = format!("{at}/{}", escape_pointer(k));
    match k.as_str() {
        "rx" => match v.as_str() {
            Some(s) if !s.is_empty() => Ok(AllOfItem::Rx(s.to_owned())),
            _ => Err((
                codes::RULE_INVALID,
                here,
                "rx must be a non-empty string".to_owned(),
            )),
        },
        "pm" => match string_list(Some(v)) {
            Some(list) if !list.is_empty() && list.iter().all(|s| !s.is_empty()) => {
                Ok(AllOfItem::Pm(list))
            }
            _ => Err((
                codes::RULE_INVALID,
                here,
                "pm must be a non-empty list of non-empty strings".to_owned(),
            )),
        },
        "not" if allow_not => Ok(AllOfItem::Not(Box::new(parse_all_of_item(
            v, &here, false,
        )?))),
        _ => Err((
            codes::RULE_UNKNOWN_OPERATOR,
            here,
            format!("unknown allOf element; use {keys}"),
        )),
    }
}

/// Parses an `ipMatch` entry: an IP address (a host network) or a CIDR.
pub(crate) fn parse_net(s: &str) -> Option<ipnet::IpNet> {
    let s = s.trim();
    if let Ok(net) = s.parse::<ipnet::IpNet>() {
        return Some(net.trunc());
    }
    s.parse::<std::net::IpAddr>().ok().map(ipnet::IpNet::from)
}

pub(crate) fn string_list(v: Option<&Value>) -> Option<Vec<String>> {
    let items = v?.as_array()?;
    items
        .iter()
        .map(|i| i.as_str().map(str::to_owned))
        .collect()
}

/// Parses a family spelling.
pub fn parse_family(s: &str) -> Option<Family> {
    const ALL: [Family; 11] = [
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
    ALL.into_iter().find(|f| f.as_str() == s)
}

fn parse_severity(s: &str) -> Option<RuleSeverity> {
    match s {
        "critical" => Some(RuleSeverity::Critical),
        "error" => Some(RuleSeverity::Error),
        "warning" => Some(RuleSeverity::Warning),
        "notice" => Some(RuleSeverity::Notice),
        _ => None,
    }
}

/// Rule id syntax (same as `signatures.disabledRules`, §6.3).
pub fn valid_rule_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub(crate) fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    (1..=63).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-'))
}

pub(crate) fn escape_pointer(s: &str) -> String {
    let s: String = s.chars().take(64).collect();
    s.replace('~', "~0").replace('/', "~1")
}
