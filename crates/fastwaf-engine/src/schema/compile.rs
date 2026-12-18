//! Compiles the `SchemaNode` arena of one spec into validator nodes.

use std::collections::HashSet;

use fastwaf_core::Diagnostic;
use fastwaf_core::diag::codes;
use fastwaf_ir::{Additional, Format, JsonLiteral, SchemaNode};
use regex_syntax::hir::{Class, Hir, HirKind, Look};

use crate::decimal::Decimal;

/// A JSON value in canonical form (numbers normalized, object keys sorted), for `enum`,
/// `const` and `uniqueItems`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Canon {
    /// `null`.
    Null,
    /// Boolean.
    Bool(bool),
    /// Number.
    Num(Decimal),
    /// String.
    Str(Box<str>),
    /// Array.
    Arr(Vec<Canon>),
    /// Object, keys sorted.
    Obj(Vec<(Box<str>, Canon)>),
}

impl Canon {
    /// Size estimate in bytes for budgets.
    pub fn weight(&self) -> usize {
        match self {
            Canon::Null | Canon::Bool(_) => 8,
            Canon::Num(d) => d.weight(),
            Canon::Str(s) => s.len() + 8,
            Canon::Arr(v) => 8 + v.iter().map(Canon::weight).sum::<usize>(),
            Canon::Obj(v) => {
                8 + v
                    .iter()
                    .map(|(k, c)| k.len() + 8 + c.weight())
                    .sum::<usize>()
            }
        }
    }

    /// True for arrays and objects.
    pub fn is_container(&self) -> bool {
        matches!(self, Canon::Arr(_) | Canon::Obj(_))
    }

    /// Converts an IR literal; `None` for malformed numbers or nesting deeper than 64.
    pub fn from_literal(lit: &JsonLiteral) -> Option<Canon> {
        Self::from_literal_at(lit, 0)
    }

    fn from_literal_at(lit: &JsonLiteral, depth: usize) -> Option<Canon> {
        if depth > 64 {
            return None;
        }
        Some(match lit {
            JsonLiteral::Null => Canon::Null,
            JsonLiteral::Bool(b) => Canon::Bool(*b),
            JsonLiteral::Number(n) => Canon::Num(Decimal::parse(n)?),
            JsonLiteral::String(s) => Canon::Str(s.as_str().into()),
            JsonLiteral::Array(items) => Canon::Arr(
                items
                    .iter()
                    .map(|i| Self::from_literal_at(i, depth + 1))
                    .collect::<Option<Vec<_>>>()?,
            ),
            JsonLiteral::Object(map) => Canon::Obj(
                map.iter()
                    .map(|(k, v)| Some((k.as_str().into(), Self::from_literal_at(v, depth + 1)?)))
                    .collect::<Option<Vec<_>>>()?,
            ),
        })
    }
}

/// Type bits (same order as `TypeSet`).
pub(crate) mod tbits {
    pub const NULL: u8 = 1;
    pub const BOOLEAN: u8 = 1 << 1;
    pub const INTEGER: u8 = 1 << 2;
    pub const NUMBER: u8 = 1 << 3;
    pub const STRING: u8 = 1 << 4;
    pub const ARRAY: u8 = 1 << 5;
    pub const OBJECT: u8 = 1 << 6;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeKind {
    True,
    False,
    Schema,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CAdditional {
    Allow,
    Deny,
    Schema(u32),
}

/// One compiled schema node.
#[derive(Clone, Debug)]
pub(crate) struct CNode {
    pub kind: NodeKind,
    pub types: u8,
    pub enum_set: Option<HashSet<Canon>>,
    pub const_val: Option<Canon>,
    pub lit_budget: usize,
    pub min_len: Option<u64>,
    pub max_len: Option<u64>,
    pub pattern: Option<u32>,
    pub format: Option<Format>,
    pub minimum: Option<(Decimal, bool)>,
    pub maximum: Option<(Decimal, bool)>,
    pub multiple_of: Option<Decimal>,
    pub items: Option<u32>,
    pub prefix: Vec<u32>,
    pub min_items: Option<u64>,
    pub max_items: Option<u64>,
    pub unique: bool,
    pub props: Vec<(Box<str>, u32)>,
    pub required: Vec<Box<str>>,
    pub additional: CAdditional,
    pub pattern_props: Vec<(u32, u32)>,
    pub property_names: Option<u32>,
    pub min_props: Option<u64>,
    pub max_props: Option<u64>,
    pub all_of: Vec<u32>,
    pub any_of: Vec<u32>,
    pub one_of: Vec<u32>,
    pub not: Option<u32>,
    pub string_constrained: bool,
    pub skip_signatures: bool,
    pub sensitive: bool,
    pub has_object_kw: bool,
    pub has_array_kw: bool,
    pub discriminator: Option<Box<str>>,
}

impl CNode {
    fn boolean(value: bool) -> Self {
        CNode {
            kind: if value {
                NodeKind::True
            } else {
                NodeKind::False
            },
            types: 0,
            enum_set: None,
            const_val: None,
            lit_budget: 0,
            min_len: None,
            max_len: None,
            pattern: None,
            format: None,
            minimum: None,
            maximum: None,
            multiple_of: None,
            items: None,
            prefix: Vec::new(),
            min_items: None,
            max_items: None,
            unique: false,
            props: Vec::new(),
            required: Vec::new(),
            additional: CAdditional::Allow,
            pattern_props: Vec::new(),
            property_names: None,
            min_props: None,
            max_props: None,
            all_of: Vec::new(),
            any_of: Vec::new(),
            one_of: Vec::new(),
            not: None,
            string_constrained: false,
            skip_signatures: false,
            sensitive: false,
            has_object_kw: false,
            has_array_kw: false,
            discriminator: None,
        }
    }
}

/// The compiled schemas and patterns of one spec.
#[derive(Clone, Debug, Default)]
pub struct CompiledSchemas {
    pub(crate) nodes: Vec<CNode>,
    pub(crate) regexes: Vec<Option<regex::Regex>>,
}

/// Regex size limits for schema patterns (contract §4.4 compile limits).
#[derive(Clone, Copy, Debug)]
pub struct PatternLimits {
    /// `regex` `size_limit`.
    pub size_limit: usize,
    /// `regex` `dfa_size_limit`.
    pub dfa_size_limit: usize,
}

impl CompiledSchemas {
    /// Number of nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// True when there are no nodes.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Compiled patterns (`None` where a pattern was rejected).
    pub fn patterns(&self) -> &[Option<regex::Regex>] {
        &self.regexes
    }

    /// The derived free-text flag of a node (§4.5): `false` when strings there are not
    /// signature-scanned because of `enum`/`const`, a constrained format or a safe anchored
    /// pattern.
    pub fn string_constrained(&self, id: u32) -> bool {
        self.nodes
            .get(id as usize)
            .is_some_and(|n| n.string_constrained)
    }

    /// True when the node carries `x-fastwaf-skip-signatures`.
    pub(crate) fn skips_signatures(&self, id: u32) -> bool {
        self.nodes
            .get(id as usize)
            .is_some_and(|n| n.skip_signatures)
    }

    /// True when the node carries `x-fastwaf-sensitive`.
    pub(crate) fn is_sensitive(&self, id: u32) -> bool {
        self.nodes.get(id as usize).is_some_and(|n| n.sensitive)
    }

    /// True when the node declares an opaque binary string (`format: binary`).
    pub(crate) fn is_binary(&self, id: u32) -> bool {
        self.nodes
            .get(id as usize)
            .is_some_and(|n| n.format == Some(Format::Binary))
    }

    /// Effective type bits of a node for parameter coercion: its own `type`, or the union of
    /// the types of its `allOf`/`anyOf`/`oneOf` members (one level) when it has none.
    pub(crate) fn coercion_types(&self, id: u32) -> u8 {
        let Some(n) = self.nodes.get(id as usize) else {
            return 0;
        };
        if n.types != 0 {
            return n.types;
        }
        let mut t = 0;
        for c in n.all_of.iter().chain(&n.any_of).chain(&n.one_of) {
            if let Some(cn) = self.nodes.get(*c as usize) {
                t |= cn.types;
            }
        }
        t
    }

    pub(crate) fn node(&self, id: u32) -> Option<&CNode> {
        self.nodes.get(id as usize)
    }

    /// Compiles a spec's arena. Errors (out-of-range ids, combinator cycles) and warnings
    /// (rejected patterns and numeric keywords) go to `diags`; erroneous references become
    /// `false` schemas so the result is always usable.
    pub fn compile(
        arena: &[SchemaNode],
        patterns: &[String],
        limits: PatternLimits,
        source: &str,
        diags: &mut Vec<Diagnostic>,
    ) -> Self {
        let regexes: Vec<Option<regex::Regex>> = patterns
            .iter()
            .enumerate()
            .map(|(i, p)| {
                match regex::RegexBuilder::new(p)
                    .size_limit(limits.size_limit)
                    .dfa_size_limit(limits.dfa_size_limit)
                    .build()
                {
                    Ok(r) => Some(r),
                    Err(_) => {
                        diags.push(
                            Diagnostic::warning(
                                codes::SPEC_PATTERN_REJECTED,
                                "pattern does not compile within the size limits; constraint dropped",
                            )
                            .with_source(source.to_owned())
                            .with_pointer(format!("/patterns/{i}")),
                        );
                        None
                    }
                }
            })
            .collect();
        let safe_patterns: Vec<bool> = patterns.iter().map(|p| is_safe_anchored(p)).collect();
        let n = arena.len();
        let mut false_id: Option<u32> = None;
        let mut nodes: Vec<CNode> = Vec::with_capacity(n + 1);
        let mut bad_ref = false;
        let mut fix = |id: u32, bad: &mut bool| -> u32 {
            if (id as usize) < n {
                id
            } else {
                *bad = true;
                *false_id.get_or_insert(n as u32)
            }
        };
        for (idx, node) in arena.iter().enumerate() {
            let s = match node {
                SchemaNode::True => {
                    nodes.push(CNode::boolean(true));
                    continue;
                }
                SchemaNode::False => {
                    nodes.push(CNode::boolean(false));
                    continue;
                }
                SchemaNode::Schema(s) => s,
            };
            let ptr = |field: &str| format!("/schemas/{idx}/{field}");
            let mut c = CNode::boolean(true);
            c.kind = NodeKind::Schema;
            c.types = s.types.bits() & 0x7f;
            let mut lit_budget = 0;
            if let Some(values) = &s.enum_values {
                let mut set = HashSet::with_capacity(values.len());
                for v in values {
                    match Canon::from_literal(v) {
                        Some(cv) => {
                            if cv.is_container() {
                                lit_budget = lit_budget.max(cv.weight());
                            }
                            set.insert(cv);
                        }
                        None => diags.push(
                            Diagnostic::error(codes::IR_INVALID, "malformed enum literal")
                                .with_source(source.to_owned())
                                .with_pointer(ptr("enumValues")),
                        ),
                    }
                }
                c.enum_set = Some(set);
            }
            if let Some(v) = &s.const_value {
                match Canon::from_literal(v) {
                    Some(cv) => {
                        if cv.is_container() {
                            lit_budget = lit_budget.max(cv.weight());
                        }
                        c.const_val = Some(cv);
                    }
                    None => {
                        diags.push(
                            Diagnostic::error(codes::IR_INVALID, "malformed const literal")
                                .with_source(source.to_owned())
                                .with_pointer(ptr("constValue")),
                        );
                        c.kind = NodeKind::False;
                    }
                }
            }
            c.lit_budget = lit_budget;
            let mut safe_pattern = false;
            if let Some(st) = &s.string {
                c.min_len = st.min_len;
                c.max_len = st.max_len;
                c.format = st.format;
                if let Some(p) = st.pattern {
                    if (p.0 as usize) < regexes.len() {
                        if regexes[p.0 as usize].is_some() {
                            c.pattern = Some(p.0);
                            safe_pattern = safe_patterns[p.0 as usize];
                        }
                    } else {
                        bad_ref = true;
                    }
                }
            }
            if let Some(num) = &s.number {
                let bound = |b: &Option<fastwaf_ir::NumericBound>,
                             name: &str,
                             diags: &mut Vec<Diagnostic>| {
                    b.as_ref().and_then(|b| match Decimal::parse(&b.value) {
                        Some(d) => Some((d, b.exclusive)),
                        None => {
                            diags.push(
                                Diagnostic::warning(codes::IR_INVALID, "malformed numeric bound")
                                    .with_source(source.to_owned())
                                    .with_pointer(ptr(name)),
                            );
                            None
                        }
                    })
                };
                c.minimum = bound(&num.minimum, "number/minimum", diags);
                c.maximum = bound(&num.maximum, "number/maximum", diags);
                if let Some(m) = &num.multiple_of {
                    match Decimal::parse(m) {
                        Some(d)
                            if !d.is_zero()
                                && !d.is_negative()
                                && d.significant_digits() <= Decimal::MAX_MULTIPLE_DIGITS =>
                        {
                            c.multiple_of = Some(d)
                        }
                        _ => diags.push(
                            Diagnostic::warning(
                                codes::IR_INVALID,
                                "multipleOf must be positive with at most 36 significant digits; dropped",
                            )
                            .with_source(source.to_owned())
                            .with_pointer(ptr("number/multipleOf")),
                        ),
                    }
                }
            }
            if let Some(a) = &s.array {
                c.has_array_kw = true;
                c.items = a.items.map(|i| fix(i.0, &mut bad_ref));
                c.prefix = a
                    .prefix_items
                    .iter()
                    .map(|i| fix(i.0, &mut bad_ref))
                    .collect();
                c.min_items = a.min_items;
                c.max_items = a.max_items;
                c.unique = a.unique_items;
            }
            if let Some(o) = &s.object {
                c.has_object_kw = true;
                c.props = o
                    .properties
                    .iter()
                    .map(|(k, v)| (k.as_str().into(), fix(v.0, &mut bad_ref)))
                    .collect();
                c.required = o.required.iter().map(|k| k.as_str().into()).collect();
                c.additional = match o.additional {
                    Additional::Allow => CAdditional::Allow,
                    Additional::Deny => CAdditional::Deny,
                    Additional::Schema(id) => CAdditional::Schema(fix(id.0, &mut bad_ref)),
                };
                for (p, sid) in &o.pattern_properties {
                    let sid = fix(sid.0, &mut bad_ref);
                    match regexes.get(p.0 as usize) {
                        Some(Some(_)) => c.pattern_props.push((p.0, sid)),
                        Some(None) => {}
                        None => bad_ref = true,
                    }
                }
                c.property_names = o.property_names.map(|i| fix(i.0, &mut bad_ref));
                c.min_props = o.min_properties;
                c.max_props = o.max_properties;
            }
            c.all_of = s.all_of.iter().map(|i| fix(i.0, &mut bad_ref)).collect();
            c.any_of = s.any_of.iter().map(|i| fix(i.0, &mut bad_ref)).collect();
            c.one_of = s.one_of.iter().map(|i| fix(i.0, &mut bad_ref)).collect();
            c.not = s.not.map(|i| fix(i.0, &mut bad_ref));
            c.string_constrained = c.enum_set.is_some()
                || c.const_val.is_some()
                || c.format.is_some_and(Format::is_constrained)
                || safe_pattern;
            c.skip_signatures = s.skip_signatures;
            c.sensitive = s.sensitive;
            c.discriminator = s.discriminator.as_deref().map(Into::into);
            nodes.push(c);
        }
        if false_id.is_some() {
            nodes.push(CNode::boolean(false));
        }
        if bad_ref {
            diags.push(
                Diagnostic::error(codes::IR_SCHEMA_INDEX, "schema or pattern id out of range")
                    .with_source(source.to_owned()),
            );
        }
        let mut out = CompiledSchemas { nodes, regexes };
        out.break_combinator_cycles(source, diags);
        out
    }

    /// A schema that reaches itself through `allOf`/`anyOf`/`oneOf`/`not` without descending
    /// into a property or item would expand forever on one value; such edges are reported
    /// (`spec.refCycle`, error) and replaced by `false`.
    fn break_combinator_cycles(&mut self, source: &str, diags: &mut Vec<Diagnostic>) {
        let n = self.nodes.len();
        let mut color = vec![0_u8; n];
        let mut cut: Vec<(usize, u32)> = Vec::new();
        for root in 0..n {
            if color[root] != 0 {
                continue;
            }
            let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
            color[root] = 1;
            while let Some((node, idx)) = stack.last_mut() {
                let kids = combinator_children(&self.nodes[*node]);
                if let Some(&kid) = kids.get(*idx) {
                    *idx += 1;
                    let k = kid as usize;
                    if k >= n {
                        continue;
                    }
                    match color[k] {
                        0 => {
                            color[k] = 1;
                            stack.push((k, 0));
                        }
                        1 => cut.push((*node, kid)),
                        _ => {}
                    }
                } else {
                    color[*node] = 2;
                    stack.pop();
                }
            }
        }
        if cut.is_empty() {
            return;
        }
        let false_id = self.nodes.len() as u32;
        self.nodes.push(CNode::boolean(false));
        for (node, kid) in cut {
            diags.push(
                Diagnostic::error(
                    codes::SPEC_REF_CYCLE,
                    "schema reaches itself through allOf/anyOf/oneOf/not on the same value",
                )
                .with_source(source.to_owned())
                .with_pointer(format!("/schemas/{node}")),
            );
            let c = &mut self.nodes[node];
            for v in c
                .all_of
                .iter_mut()
                .chain(c.any_of.iter_mut())
                .chain(c.one_of.iter_mut())
            {
                if *v == kid {
                    *v = false_id;
                }
            }
            if c.not == Some(kid) {
                c.not = Some(false_id);
            }
        }
    }
}

fn combinator_children(c: &CNode) -> Vec<u32> {
    let mut v: Vec<u32> = Vec::new();
    v.extend(&c.all_of);
    v.extend(&c.any_of);
    v.extend(&c.one_of);
    v.extend(c.not);
    v
}

/// The §4.5 pattern rule: anchored at both ends, and every literal and character class within
/// `[A-Za-z0-9_.:+-]`, computed on the parsed pattern.
pub fn is_safe_anchored(pattern: &str) -> bool {
    let Ok(hir) = regex_syntax::Parser::new().parse(pattern) else {
        return false;
    };
    anchored(&hir) && within_safe_set(&hir)
}

fn safe_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'+' | b'-')
}

fn safe_char(c: u32) -> bool {
    u8::try_from(c).is_ok_and(safe_byte)
}

fn starts_anchored(h: &Hir) -> bool {
    match h.kind() {
        HirKind::Look(Look::Start) => true,
        HirKind::Concat(v) => v.first().is_some_and(starts_anchored),
        HirKind::Capture(c) => starts_anchored(&c.sub),
        HirKind::Alternation(v) => !v.is_empty() && v.iter().all(starts_anchored),
        _ => false,
    }
}

fn ends_anchored(h: &Hir) -> bool {
    match h.kind() {
        HirKind::Look(Look::End) => true,
        HirKind::Concat(v) => v.last().is_some_and(ends_anchored),
        HirKind::Capture(c) => ends_anchored(&c.sub),
        HirKind::Alternation(v) => !v.is_empty() && v.iter().all(ends_anchored),
        _ => false,
    }
}

fn anchored(h: &Hir) -> bool {
    starts_anchored(h) && ends_anchored(h)
}

fn within_safe_set(h: &Hir) -> bool {
    let mut stack = vec![h];
    while let Some(h) = stack.pop() {
        match h.kind() {
            HirKind::Empty | HirKind::Look(_) => {}
            HirKind::Literal(lit) => {
                if !lit.0.iter().all(|b| safe_byte(*b)) {
                    return false;
                }
            }
            HirKind::Class(Class::Unicode(cls)) => {
                if !cls
                    .ranges()
                    .iter()
                    .all(|r| range_safe(r.start() as u32, r.end() as u32))
                {
                    return false;
                }
            }
            HirKind::Class(Class::Bytes(cls)) => {
                if !cls
                    .ranges()
                    .iter()
                    .all(|r| range_safe(u32::from(r.start()), u32::from(r.end())))
                {
                    return false;
                }
            }
            HirKind::Repetition(r) => stack.push(&r.sub),
            HirKind::Capture(c) => stack.push(&c.sub),
            HirKind::Concat(v) | HirKind::Alternation(v) => stack.extend(v.iter()),
        }
    }
    true
}

fn range_safe(start: u32, end: u32) -> bool {
    if end > 0x7f {
        return false;
    }
    (start..=end).all(safe_char)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_patterns() {
        for p in [
            "^[a-z0-9]+$",
            "^[A-Z]{2}-[0-9]{4}$",
            "^(abc|def)$",
            r"^\d{3}$",
            "^v[0-9]+\\.[0-9]+$",
        ] {
            let ok = is_safe_anchored(p);
            if p == r"^\d{3}$" {
                assert!(!ok, "{p}: unicode digits are outside the set");
            } else {
                assert!(ok, "{p}");
            }
        }
        for p in [
            "[a-z]+",
            "^[a-z]+",
            "[a-z]+$",
            "^.+$",
            "^[a-z ]+$",
            "^[^/]+$",
            "^[a-z]+$|foo",
            "^(?i)[a-z]+$",
        ] {
            assert!(!is_safe_anchored(p), "{p}");
        }
        assert!(is_safe_anchored("^[0-9]+$|^[a-f]+$"));
    }
}
