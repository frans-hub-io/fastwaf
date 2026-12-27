//! Step 8: exclusions (contract §4.1, §6.3, FW-R15).
//!
//! An exclusion suppresses a finding when one of its rule selectors matches the finding and
//! every scope selector it lists matches the request and the finding:
//!
//! - rule selectors (at least one is required): `ruleIds` (the finding's rule id: signature
//!   rules, detectors and normalization codes; an id `X` also matches the split rule `X.full`
//!   that the CRS transpiler emits for `multiMatch` rules), `tags` (any of the rule's tags; the pseudo-tag
//!   `family/<family>` matches the rule family, e.g. `family/sqli`);
//! - scope selectors: `operations` (matched operation id), `paths` (normalized path, exact, or a
//!   prefix when the entry ends with `*`; `{name}` stands for one segment), `fields`.
//!
//! `fields` entries: `/body` or `/body/<pointer>` (a body field and everything under it),
//! `/query/<name>`, `/headers/<name>` (case-insensitive), `/cookies/<name>`, `/path`, any other
//! JSON pointer (`/notes`: a body field), or a bare name (`id`: a query, header, cookie or path
//! parameter of that name, or the top-level body member `/id`, with everything under it).
//!
//! In a body pointer the segment `*` matches any one array index (`/body/*/error/message` or
//! `/*/error/message` covers `/0/error/message`, `/1/error/message`, ...); it does not match an
//! object member name, and `*` elsewhere in a segment is literal.
//!
//! Suppressed findings stay in the list with `excludedBy` = `exclusions/<index>` (the position
//! in the effective policy), so the audit event shows them and which exclusion matched; the
//! exclusion comment is not part of the event.
//! OpenAPI violations are never excluded (they have no rule id).

use std::collections::HashSet;

use fastwaf_core::{Diagnostic, Finding, FindingKind, Location, diag::codes};
use fastwaf_ir::ExclusionIr;
use fastwaf_rules::split_base;

#[derive(Clone, Debug)]
enum PathSel {
    Exact(String),
    Prefix(String),
    /// Segments; `None` is any one segment.
    Template(Vec<Option<String>>),
}

impl PathSel {
    fn new(raw: &str) -> Self {
        if let Some(prefix) = raw.strip_suffix('*') {
            return PathSel::Prefix(prefix.to_owned());
        }
        let any = |s: &str| s.len() > 2 && s.starts_with('{') && s.ends_with('}');
        if !raw.split('/').any(any) {
            return PathSel::Exact(raw.to_owned());
        }
        PathSel::Template(
            raw.split('/')
                .map(|s| (!any(s)).then(|| s.to_owned()))
                .collect(),
        )
    }

    fn matches(&self, path: &str) -> bool {
        match self {
            PathSel::Exact(v) => path == v,
            PathSel::Prefix(v) => path.starts_with(v.as_str()),
            PathSel::Template(segments) => {
                let mut path = path.split('/');
                segments.iter().all(|s| match (s, path.next()) {
                    (Some(s), Some(p)) => s == p,
                    (None, Some(p)) => !p.is_empty(),
                    (_, None) => false,
                }) && path.next().is_none()
            }
        }
    }
}

#[derive(Clone, Debug)]
struct FieldSel {
    location: Option<Location>,
    name: String,
}

#[derive(Clone, Debug)]
struct Exclusion {
    label: String,
    rule_ids: Vec<String>,
    tags: Vec<String>,
    families: Vec<String>,
    operations: Vec<String>,
    paths: Vec<PathSel>,
    fields: Vec<FieldSel>,
}

/// Request context for matching scope selectors.
#[derive(Clone, Copy, Debug)]
pub struct ExclusionContext<'a> {
    /// Matched operation id.
    pub operation_id: Option<&'a str>,
    /// Normalized path.
    pub path: &'a str,
}

/// Tags of a rule id (signature rule set or virtual patches), for `tags` selectors.
pub type TagLookup<'a> = dyn Fn(&str) -> Option<&'a [String]> + 'a;

/// Compiled exclusions.
#[derive(Clone, Debug, Default)]
pub struct ExclusionIndex {
    entries: Vec<Exclusion>,
}

fn parse_field(raw: &str) -> FieldSel {
    let loc = |l: Location, rest: &str| FieldSel {
        location: Some(l),
        name: rest.to_owned(),
    };
    if raw == "/body" {
        return loc(Location::Body, "");
    }
    if let Some(rest) = raw.strip_prefix("/body/") {
        return loc(Location::Body, &format!("/{rest}"));
    }
    for (prefix, l) in [
        ("/query/", Location::Query),
        ("/headers/", Location::Header),
        ("/header/", Location::Header),
        ("/cookies/", Location::Cookie),
        ("/cookie/", Location::Cookie),
    ] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            return loc(l, rest);
        }
    }
    if raw == "/path" {
        return loc(Location::Path, "");
    }
    if raw.starts_with('/') {
        return loc(Location::Body, raw);
    }
    FieldSel {
        location: None,
        name: raw.to_owned(),
    }
}

fn under(field: &str, sel: &str, case_insensitive: bool) -> bool {
    if sel.is_empty() {
        return true;
    }
    let eq = |a: &str, b: &str| {
        if case_insensitive {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    if field.len() == sel.len() {
        return eq(field, sel);
    }
    field.len() > sel.len()
        && field.is_char_boundary(sel.len())
        && eq(&field[..sel.len()], sel)
        && field.as_bytes()[sel.len()] == b'/'
}

/// Like [`under`] for body pointers: a `*` segment in `sel` matches any array index (a
/// non-empty run of ASCII digits).
fn under_pointer(field: &str, sel: &str) -> bool {
    if !sel.split('/').any(|seg| seg == "*") {
        return under(field, sel, false);
    }
    let mut sel_segs = sel.split('/');
    let mut field_segs = field.split('/');
    loop {
        match (sel_segs.next(), field_segs.next()) {
            (None, _) => return true,
            (Some(_), None) => return false,
            (Some("*"), Some(f)) => {
                if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                    return false;
                }
            }
            (Some(s), Some(f)) => {
                if s != f {
                    return false;
                }
            }
        }
    }
}

fn body_pointer(field: &str) -> std::borrow::Cow<'_, str> {
    if field.starts_with('/') {
        std::borrow::Cow::Borrowed(field)
    } else {
        std::borrow::Cow::Owned(format!("/{field}"))
    }
}

impl FieldSel {
    fn matches(&self, f: &Finding) -> bool {
        let field = f.field.as_deref().unwrap_or("");
        match self.location {
            Some(Location::Body) => {
                f.location == Location::Body && under_pointer(&body_pointer(field), &self.name)
            }
            Some(Location::Path) => f.location == Location::Path,
            Some(l) => f.location == l && under(field, &self.name, l == Location::Header),
            None => match f.location {
                Location::Body => under(&body_pointer(field), &format!("/{}", self.name), false),
                Location::Method => false,
                l => !field.is_empty() && under(field, &self.name, l == Location::Header),
            },
        }
    }
}

impl ExclusionIndex {
    /// Compiles the policy's exclusions. `known_rule` answers whether a rule id exists (in the
    /// signature rule set or the virtual patches); unknown ids are warnings
    /// (`policy.exclusionUnknownRule`), not errors, so a rule set update never breaks a policy.
    pub fn compile(
        exclusions: &[ExclusionIr],
        known_rule: &dyn Fn(&str) -> bool,
        diags: &mut Vec<Diagnostic>,
    ) -> Self {
        let mut entries = Vec::with_capacity(exclusions.len());
        for (i, e) in exclusions.iter().enumerate() {
            for (j, id) in e.rule_ids.iter().enumerate() {
                if !known_rule(id) {
                    diags.push(
                        Diagnostic::warning(
                            codes::POLICY_EXCLUSION_UNKNOWN_RULE,
                            format!("exclusion names unknown rule {id}"),
                        )
                        .with_source("policy")
                        .with_pointer(format!("/exclusions/{i}/ruleIds/{j}")),
                    );
                }
            }
            let (families, tags): (Vec<String>, Vec<String>) = e
                .tags
                .iter()
                .cloned()
                .partition(|t| t.starts_with("family/"));
            entries.push(Exclusion {
                label: format!("exclusions/{i}"),
                rule_ids: e.rule_ids.clone(),
                tags,
                families: families
                    .into_iter()
                    .map(|f| f.trim_start_matches("family/").to_owned())
                    .collect(),
                operations: e.operations.clone(),
                paths: e.paths.iter().map(|p| PathSel::new(p)).collect(),
                fields: e.fields.iter().map(|f| parse_field(f)).collect(),
            });
        }
        ExclusionIndex { entries }
    }

    /// True when there are no exclusions.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of exclusions.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Marks matching findings with `excluded_by`; returns how many were suppressed.
    pub fn apply<'f>(
        &self,
        findings: impl Iterator<Item = &'f mut Finding>,
        ctx: &ExclusionContext<'_>,
        tags: &TagLookup<'_>,
    ) -> usize {
        if self.entries.is_empty() {
            return 0;
        }
        let live: Vec<&Exclusion> = self
            .entries
            .iter()
            .filter(|e| {
                (e.operations.is_empty()
                    || ctx
                        .operation_id
                        .is_some_and(|op| e.operations.iter().any(|o| o == op)))
                    && (e.paths.is_empty() || e.paths.iter().any(|p| p.matches(ctx.path)))
            })
            .collect();
        if live.is_empty() {
            return 0;
        }
        let mut seen_unknown: HashSet<String> = HashSet::new();
        let mut n = 0;
        for f in findings {
            if f.excluded_by.is_some() || f.kind == FindingKind::Openapi {
                continue;
            }
            let Some(rule) = f.rule.as_deref() else {
                continue;
            };
            let rule_tags = if seen_unknown.contains(rule) {
                None
            } else {
                let t = tags(rule);
                if t.is_none() {
                    seen_unknown.insert(rule.to_owned());
                }
                t
            };
            for e in &live {
                let base = split_base(rule);
                let by_rule = e
                    .rule_ids
                    .iter()
                    .any(|r| r == rule || base == Some(r.as_str()))
                    || rule_tags.is_some_and(|ts| e.tags.iter().any(|t| ts.contains(t)))
                    || f.family
                        .as_deref()
                        .is_some_and(|fam| e.families.iter().any(|x| x == fam));
                if !by_rule {
                    continue;
                }
                if !e.fields.is_empty() && !e.fields.iter().any(|s| s.matches(f)) {
                    continue;
                }
                f.excluded_by = Some(e.label.clone());
                n += 1;
                break;
            }
        }
        n
    }
}
