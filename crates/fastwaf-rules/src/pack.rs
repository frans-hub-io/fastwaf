//! Loader for CVE rule packs (`rules.fastwaf.franshub.io/v1`, `kind: VirtualPatchPack`).
//!
//! A pack is a versioned set of virtual patches for one protected product (Strapi, Spring,
//! ...). Its rules load into pipeline step 2 (virtual patches: a single hit blocks, a static
//! `allow` does not skip them), never into the scored signature stage, so the ordinary
//! false-positive tuning of signatures (exclusions, families, type-aware skipping, the
//! threshold, `x-fastwaf-skip-signatures`) cannot mute them. A policy turns a pack or a rule off
//! only explicitly (`virtualPatchOverrides`).
//!
//! ```yaml
//! apiVersion: rules.fastwaf.franshub.io/v1
//! kind: VirtualPatchPack
//! metadata: {name: strapi, version: 2026.12.0, product: Strapi}
//! rules:
//!   - id: strapi-0001
//!     advisories: [CVE-2026-27886, GHSA-rjg2-95x7-8qmx]
//!     affects: "strapi < 5.37.0"
//!     reviewBy: "2027-06-30"
//!     targets: [query.names]
//!     transforms: [urlDecodeUni, lowercase]
//!     match: {rx: '^filters\[createdby\]'}
//! ```
//!
//! Rules use the native format (`family` defaults to `custom`, `severity` to `critical`) plus
//! the pack keys `advisories` (required), `reviewBy` (required, `YYYY-MM-DD`), `stage`
//! (`block`, the default, or `count`), `affects` (free text) and `scope` (`methods` and
//! `paths`: the rule runs only on requests that match, see [`crate::scope`]). Rule ids must
//! start with `<metadata.name>-`, which keeps ids unique across packs.
//!
//! What packs may not contain, because each of these can silently unprotect a user: `expires`
//! (a pack rule stays until the pack drops it; a `reviewBy` date in the past is reported, the
//! rule keeps applying), `allow` actions (or any `action`), `exclusions` (top level or per
//! rule), target exclusions (`!target`) and `engine: backtrack`. Each is an error diagnostic;
//! the controller rejects a pack with any error as a whole.

use std::collections::{BTreeSet, HashSet};
use std::fmt;

use fastwaf_core::diag::codes;
use fastwaf_core::{CompileError, Diagnostic};
use fastwaf_ir::{
    PatchScopeIr, PatchStage, PathMatchIr, PathMatchType, RegexEngine, RuleIr, VirtualPatchIr,
};
use serde_json::{Map, Value};

use crate::limits::{CompileLimits, LoadLimits};
use crate::loader::{
    API_VERSION, check_tree, escape_pointer, parse_rule, parse_yaml, string_list, valid_name,
};
use crate::scope::CompiledScope;
use crate::target::Target;

/// `kind` of a CVE rule pack.
pub const PACK_KIND: &str = "VirtualPatchPack";
/// Most rules in one pack.
pub const MAX_PACK_RULES: usize = 256;
/// Most advisory ids on one rule.
pub const MAX_ADVISORIES: usize = 16;

const PACK_RULE_KEYS: [&str; 5] = ["advisories", "reviewBy", "stage", "affects", "scope"];

/// A loaded CVE rule pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualPatchPack {
    /// Pack id (`metadata.name`), e.g. `strapi`.
    pub name: String,
    /// Pack version (`metadata.version`).
    pub version: String,
    /// Protected product (`metadata.product`).
    pub product: String,
    /// Rules.
    pub rules: Vec<PackRule>,
}

/// One pack rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackRule {
    /// The native rule.
    pub rule: RuleIr,
    /// Advisory ids (CVE, GHSA, vendor ids).
    pub advisories: Vec<String>,
    /// Date by which the rule is reviewed again. Passing it never removes the rule.
    pub review_by: ReviewDate,
    /// `block` (default) or `count`.
    pub stage: PatchStage,
    /// Affected versions, free text.
    pub affects: Option<String>,
    /// Request scope (methods, paths); the rule runs only on requests that match it.
    pub scope: Option<PatchScopeIr>,
    /// Description, free text.
    pub description: Option<String>,
}

/// A version: two to four numbers with dots, compared number by number.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PackVersion(Vec<u32>, String);

impl PackVersion {
    /// Parses `2026.12.0`.
    pub fn parse(s: &str) -> Option<Self> {
        let mut parts = s
            .split('.')
            .map(|p| {
                (p.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| p.parse::<u32>().ok())
                    .flatten()
            })
            .collect::<Option<Vec<_>>>()?;
        if !(2..=4).contains(&parts.len()) {
            return None;
        }
        parts.resize(4, 0);
        Some(PackVersion(parts, s.to_owned()))
    }

    /// True when both name the same version.
    pub fn same(&self, other: &PackVersion) -> bool {
        self.0 == other.0
    }

    /// True when `self` is newer.
    pub fn newer_than(&self, other: &PackVersion) -> bool {
        self.0 > other.0
    }
}

impl std::fmt::Display for PackVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}

/// A calendar date (`YYYY-MM-DD`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReviewDate {
    /// Year.
    pub year: u16,
    /// Month 1–12.
    pub month: u8,
    /// Day 1–31 (valid for the month).
    pub day: u8,
}

impl ReviewDate {
    /// Parses `YYYY-MM-DD` (a real calendar date, year 2000–9999).
    pub fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return None;
        }
        let num = |r: std::ops::Range<usize>| -> Option<u16> {
            let part = s.get(r)?;
            if !part.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            part.parse().ok()
        };
        let year = num(0..4)?;
        let month = u8::try_from(num(5..7)?).ok()?;
        let day = u8::try_from(num(8..10)?).ok()?;
        if !(2000..=9999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
            return None;
        }
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let days = match month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        (day <= days).then_some(ReviewDate { year, month, day })
    }
}

impl fmt::Display for ReviewDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// A loaded pack and its diagnostics (errors reject rules; the controller rejects a pack with
/// any error as a whole).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedPack {
    /// The pack (rules with errors left out).
    pub pack: VirtualPatchPack,
    /// Diagnostics; source `pack:<name>`, pointer into the document.
    pub diagnostics: Vec<Diagnostic>,
}

impl LoadedPack {
    /// True when no diagnostic is an error.
    pub fn is_clean(&self) -> bool {
        !self.diagnostics.iter().any(Diagnostic::is_error)
    }
}

impl VirtualPatchPack {
    /// The pack's rules as virtual patches (no `expires`, ever), leaving out the rules whose
    /// ids `disabled` contains.
    pub fn virtual_patches(&self, disabled: &BTreeSet<String>) -> Vec<VirtualPatchIr> {
        self.rules
            .iter()
            .filter(|r| !disabled.contains(&r.rule.id))
            .map(|r| r.virtual_patch(self))
            .collect()
    }
}

impl PackRule {
    /// This rule as a virtual patch of `pack`.
    pub fn virtual_patch(&self, pack: &VirtualPatchPack) -> VirtualPatchIr {
        let mut rule = self.rule.clone();
        for t in ["virtual-patch", "cve-pack", &format!("pack/{}", pack.name)] {
            if !rule.tags.iter().any(|x| x == t) {
                rule.tags.push(t.to_owned());
            }
        }
        for a in &self.advisories {
            let t = format!("advisory/{a}");
            if !rule.tags.contains(&t) {
                rule.tags.push(t);
            }
        }
        let mut comment = format!(
            "{} {}: {} (pack {} {})",
            pack.product,
            self.rule.id,
            self.advisories.join(", "),
            pack.name,
            pack.version
        );
        truncate(&mut comment, 1024);
        let mut owner = format!("pack:{}@{}", pack.name, pack.version);
        truncate(&mut owner, 253);
        VirtualPatchIr {
            id: self.rule.id.clone(),
            comment,
            owner: Some(owner),
            expires: None,
            stage: self.stage,
            rule,
            scope: self.scope.clone(),
        }
    }
}

fn truncate(s: &mut String, max: usize) {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
}

/// Loads a CVE rule pack YAML document.
pub fn load_virtual_patch_pack_yaml(
    input: &[u8],
    limits: &LoadLimits,
) -> Result<LoadedPack, CompileError> {
    let doc_err = |code: &'static str, msg: String| {
        CompileError::from_diagnostic(Diagnostic::error(code, msg).with_source("pack"))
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
    pack_from_value(&value)
}

/// Builds a pack from an already parsed document tree (the checks of
/// [`load_virtual_patch_pack_yaml`] after parsing).
pub fn pack_from_value(value: &Value) -> Result<LoadedPack, CompileError> {
    let doc_err = |msg: String| {
        CompileError::from_diagnostic(
            Diagnostic::error(codes::RULES_INVALID, msg).with_source("pack"),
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
        Some(PACK_KIND) => {}
        Some(crate::loader::KIND) => {
            return Err(doc_err(format!(
                "kind must be {PACK_KIND}; a RuleSet is a signature rule set (signatures.ruleSetRefs)"
            )));
        }
        _ => return Err(doc_err(format!("kind must be {PACK_KIND}"))),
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
    let text = |key: &str| -> Result<String, CompileError> {
        match meta.get(key) {
            Some(Value::String(s)) if !s.is_empty() && s.len() <= 128 => Ok(s.clone()),
            _ => Err(doc_err(format!(
                "metadata.{key} must be a non-empty string of at most 128 bytes"
            ))),
        }
    };
    let version = text("version")?;
    let product = text("product")?;
    if meta.contains_key("expires") {
        return Err(doc_err(
            "packs do not expire; drop rules in a new pack version instead".to_owned(),
        ));
    }
    if root.contains_key("exclusions") {
        return Err(doc_err("exclusions are not allowed in packs".to_owned()));
    }
    let source = format!("pack:{name}");
    let mut diagnostics = Vec::new();
    for k in meta.keys() {
        if !matches!(k.as_str(), "name" | "version" | "product" | "source") {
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
    if items.len() > MAX_PACK_RULES {
        return Err(CompileError::from_diagnostic(
            Diagnostic::error(
                codes::RULES_NODES,
                format!("{} rules, limit {MAX_PACK_RULES}", items.len()),
            )
            .with_source(source),
        ));
    }
    let prefix = format!("{name}-");
    let mut rules = Vec::with_capacity(items.len());
    let mut seen = HashSet::new();
    for (i, item) in items.iter().enumerate() {
        let ptr = format!("/rules/{i}");
        match parse_pack_rule(item, &ptr, &prefix) {
            Ok(rule) => {
                if !seen.insert(rule.rule.id.clone()) {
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
    Ok(LoadedPack {
        pack: VirtualPatchPack {
            name,
            version,
            product,
            rules,
        },
        diagnostics,
    })
}

type RuleErr = crate::loader::RuleErr;

fn parse_pack_rule(item: &Value, ptr: &str, prefix: &str) -> Result<PackRule, Vec<RuleErr>> {
    let Some(obj) = item.as_object() else {
        return Err(vec![(
            codes::RULE_INVALID,
            ptr.to_owned(),
            "rule must be a mapping".to_owned(),
        )]);
    };
    let mut errs: Vec<RuleErr> = Vec::new();
    let mut bad = |field: &str, msg: &str| {
        errs.push((
            codes::RULE_INVALID,
            format!("{ptr}/{field}"),
            format!("{msg}; rule rejected"),
        ));
    };
    let mut native = Map::new();
    for (k, v) in obj {
        match k.as_str() {
            "expires" => bad(
                "expires",
                "pack rules do not expire (use reviewBy; a past date never removes a rule)",
            ),
            "action" => bad(
                "action",
                "pack rules block or count (stage); allow and other actions are not available",
            ),
            "exclusions" => bad("exclusions", "exclusions are not allowed in packs"),
            "engine" if v.as_str() == Some("backtrack") => {
                bad("engine", "engine backtrack is not allowed in packs")
            }
            k if PACK_RULE_KEYS.contains(&k) => {}
            _ => {
                native.insert(k.clone(), v.clone());
            }
        }
    }
    native
        .entry("family")
        .or_insert_with(|| Value::String("custom".to_owned()));
    native
        .entry("severity")
        .or_insert_with(|| Value::String("critical".to_owned()));
    let advisories = match string_list(obj.get("advisories")) {
        Some(list)
            if (1..=MAX_ADVISORIES).contains(&list.len())
                && list.iter().all(|a| valid_advisory(a)) =>
        {
            list
        }
        _ => {
            bad(
                "advisories",
                "advisories must list 1-16 ids of at most 64 characters from [A-Za-z0-9._:-]",
            );
            Vec::new()
        }
    };
    let review_by = match obj.get("reviewBy").and_then(Value::as_str) {
        Some(s) => match ReviewDate::parse(s) {
            Some(d) => Some(d),
            None => {
                bad("reviewBy", "reviewBy must be a date YYYY-MM-DD");
                None
            }
        },
        None => {
            bad("reviewBy", "reviewBy (YYYY-MM-DD) is required");
            None
        }
    };
    let stage = match obj.get("stage") {
        None => PatchStage::Block,
        Some(v) => match v.as_str() {
            Some("block") => PatchStage::Block,
            Some("count") => PatchStage::Count,
            _ => {
                bad("stage", "stage must be block or count");
                PatchStage::Block
            }
        },
    };
    let affects = match obj.get("affects") {
        None => None,
        Some(Value::String(s)) if s.len() <= 256 => Some(s.clone()),
        Some(_) => {
            bad("affects", "affects must be a string of at most 256 bytes");
            None
        }
    };
    if let Some(targets) = string_list(obj.get("targets")) {
        for (j, t) in targets.iter().enumerate() {
            if Target::parse(t).is_some_and(|t| t.negated) {
                bad(
                    &format!("targets/{j}"),
                    "target exclusions are not allowed in packs",
                );
            }
        }
    }
    let scope = match obj.get("scope") {
        None => None,
        Some(v) => match parse_scope(v, &format!("{ptr}/scope")) {
            Ok(s) => Some(s),
            Err(e) => {
                errs.extend(e);
                None
            }
        },
    };
    let rule = match parse_rule(&Value::Object(native), ptr) {
        Ok(r) => Some(r),
        Err(e) => {
            errs.extend(e);
            None
        }
    };
    if let Some(r) = &rule {
        if !r.id.starts_with(prefix) || r.id.len() == prefix.len() {
            errs.push((
                codes::RULE_INVALID,
                format!("{ptr}/id"),
                format!("pack rule ids must start with {prefix:?}; rule rejected"),
            ));
        }
        if r.engine == RegexEngine::Backtrack && !errs.iter().any(|e| e.1.ends_with("/engine")) {
            errs.push((
                codes::RULE_INVALID,
                format!("{ptr}/engine"),
                "engine backtrack is not allowed in packs; rule rejected".to_owned(),
            ));
        }
    }
    match (rule, review_by) {
        (Some(rule), Some(review_by)) if errs.is_empty() => Ok(PackRule {
            description: obj
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned),
            rule,
            advisories,
            review_by,
            stage,
            affects,
            scope,
        }),
        _ => Err(errs),
    }
}

/// Parses `scope: {methods: [...], paths: [{type, value}, ...]}`. Methods are matched without
/// regard to case and stored uppercase; a path entry's `type` is `PathPrefix` (the default),
/// `Exact` or `RegularExpression`. Unknown keys, empty lists, bad methods and regular
/// expressions that do not compile are errors.
fn parse_scope(v: &Value, ptr: &str) -> Result<PatchScopeIr, Vec<RuleErr>> {
    let mut errs: Vec<RuleErr> = Vec::new();
    let mut bad = |at: String, msg: &str| {
        errs.push((codes::RULE_INVALID, at, format!("{msg}; rule rejected")));
    };
    let Some(obj) = v.as_object() else {
        bad(ptr.to_owned(), "scope must be a mapping");
        return Err(errs);
    };
    let mut scope = PatchScopeIr::default();
    for (k, val) in obj {
        let at = format!("{ptr}/{}", escape_pointer(k));
        match k.as_str() {
            "methods" => match val.as_array() {
                Some(list) if !list.is_empty() => {
                    for (i, m) in list.iter().enumerate() {
                        match m.as_str() {
                            Some(m) => scope.methods.push(m.to_ascii_uppercase()),
                            None => bad(format!("{at}/{i}"), "method must be a string"),
                        }
                    }
                }
                _ => bad(at, "methods must be a non-empty list"),
            },
            "paths" => match val.as_array() {
                Some(list) if !list.is_empty() => {
                    for (i, p) in list.iter().enumerate() {
                        match parse_scope_path(p) {
                            Ok(p) => scope.paths.push(p),
                            Err((sub, msg)) => bad(format!("{at}/{i}{sub}"), msg),
                        }
                    }
                }
                _ => bad(at, "paths must be a non-empty list"),
            },
            _ => bad(at, "unknown scope field (methods, paths)"),
        }
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    if let Err(e) = CompiledScope::compile(&scope, &CompileLimits::default()) {
        return Err(e
            .into_iter()
            .map(|(code, sub, msg)| (code, format!("{ptr}{sub}"), msg))
            .collect());
    }
    Ok(scope)
}

fn parse_scope_path(v: &Value) -> Result<PathMatchIr, (String, &'static str)> {
    let obj = v
        .as_object()
        .ok_or((String::new(), "path must be a mapping {type, value}"))?;
    if let Some(k) = obj.keys().find(|k| !matches!(k.as_str(), "type" | "value")) {
        return Err((
            format!("/{}", escape_pointer(k)),
            "unknown path field (type, value)",
        ));
    }
    let r#type = match obj.get("type") {
        None => PathMatchType::PathPrefix,
        Some(t) => match t.as_str() {
            Some("PathPrefix") => PathMatchType::PathPrefix,
            Some("Exact") => PathMatchType::Exact,
            Some("RegularExpression") => PathMatchType::RegularExpression,
            _ => {
                return Err((
                    "/type".to_owned(),
                    "type must be PathPrefix, Exact or RegularExpression",
                ));
            }
        },
    };
    let value = obj
        .get("value")
        .and_then(Value::as_str)
        .ok_or(("/value".to_owned(), "value must be a string"))?;
    Ok(PathMatchIr {
        r#type,
        value: value.to_owned(),
    })
}

fn valid_advisory(a: &str) -> bool {
    (1..=64).contains(&a.len())
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_number() {
        let v = |s| PackVersion::parse(s).unwrap();
        assert!(v("2026.12.0").newer_than(&v("2026.9.4")));
        assert!(v("2026.12").same(&v("2026.12.0")));
        for bad in ["1", "1.x", "1..2", "v1.2", "1.2.3.4.5", "1.-2", "1.+2"] {
            assert!(PackVersion::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn dates() {
        assert_eq!(
            ReviewDate::parse("2027-06-30").unwrap().to_string(),
            "2027-06-30"
        );
        assert!(ReviewDate::parse("2028-02-29").is_some());
        assert!(ReviewDate::parse("2027-02-29").is_none());
        assert!(ReviewDate::parse("2027-13-01").is_none());
        assert!(ReviewDate::parse("2027-6-30").is_none());
        assert!(ReviewDate::parse("27-06-30xx").is_none());
        assert!(ReviewDate::parse("2027-06-31").is_none());
        assert!(ReviewDate::parse("2027-06-30") < ReviewDate::parse("2027-07-01"));
    }
}
