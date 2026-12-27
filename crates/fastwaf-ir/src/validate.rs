//! IR self-checks. They never panic and return diagnostics; any error-severity diagnostic means
//! the value must not be published or applied.

use std::collections::{BTreeSet, HashSet};

use fastwaf_core::Diagnostic;
use fastwaf_core::diag::codes;

use crate::api::{ApiModel, ApiSpec};
use crate::policy::{PathMatchType, PolicyIr, StaticAction, is_static_tag};
use crate::rules::RuleSet;
use crate::schema::{JsonLiteral, Schema, SchemaId, SchemaNode, is_lexical_number};

/// Most virtual patches in one policy: 256 inline patches plus 1024 rules from CVE rule packs.
pub const MAX_VIRTUAL_PATCHES: usize = 1280;

/// Budgets checked on an [`ApiSpec`] (defaults from the import limits, §4.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiLimits {
    /// Operations per spec.
    pub max_operations: usize,
    /// Schema arena entries per spec.
    pub max_schemas: usize,
    /// Pattern length in bytes.
    pub max_pattern_bytes: usize,
    /// Longest chain of nested schema references from a parameter or body root (cycles are cut
    /// at the back edge), and the nesting of `enum`/`const` literals.
    pub max_depth: usize,
}

impl Default for ApiLimits {
    fn default() -> Self {
        ApiLimits {
            max_operations: 10_000,
            max_schemas: 100_000,
            max_pattern_bytes: 4 * 1024,
            max_depth: 64,
        }
    }
}

fn err(
    code: &'static str,
    source: &str,
    pointer: String,
    message: impl Into<String>,
) -> Diagnostic {
    Diagnostic::error(code, message)
        .with_source(source.to_owned())
        .with_pointer(pointer)
}

impl ApiModel {
    /// Checks every spec with default limits.
    pub fn validate(&self) -> Vec<Diagnostic> {
        self.validate_with(&ApiLimits::default())
    }

    /// Checks every spec.
    pub fn validate_with(&self, limits: &ApiLimits) -> Vec<Diagnostic> {
        let mut out = Vec::new();
        for (i, spec) in self.specs.iter().enumerate() {
            spec.validate_into(&format!("openapi:{}/{i}", spec.name), limits, &mut out);
        }
        out
    }
}

impl ApiSpec {
    /// Checks this spec with default limits.
    pub fn validate(&self) -> Vec<Diagnostic> {
        let mut out = Vec::new();
        self.validate_into(
            &format!("openapi:{}", self.name),
            &ApiLimits::default(),
            &mut out,
        );
        out
    }

    fn validate_into(&self, source: &str, limits: &ApiLimits, out: &mut Vec<Diagnostic>) {
        let before = out.len();
        if self.operations.len() > limits.max_operations {
            out.push(err(
                codes::SPEC_OPERATIONS,
                source,
                "/operations".into(),
                format!(
                    "{} operations, limit {}",
                    self.operations.len(),
                    limits.max_operations
                ),
            ));
        }
        if self.schemas.len() > limits.max_schemas {
            out.push(err(
                codes::SPEC_NODES,
                source,
                "/schemas".into(),
                format!(
                    "{} schemas, limit {}",
                    self.schemas.len(),
                    limits.max_schemas
                ),
            ));
            return;
        }
        for (i, p) in self.patterns.iter().enumerate() {
            if p.len() > limits.max_pattern_bytes {
                out.push(err(
                    codes::SPEC_PATTERN_REJECTED,
                    source,
                    format!("/patterns/{i}"),
                    format!(
                        "pattern is {} bytes, limit {}",
                        p.len(),
                        limits.max_pattern_bytes
                    ),
                ));
            }
        }

        let n_schemas = self.schemas.len();
        let n_patterns = self.patterns.len();
        let check_schema = |id: SchemaId, pointer: String, out: &mut Vec<Diagnostic>| {
            if id.0 as usize >= n_schemas {
                out.push(err(
                    codes::IR_SCHEMA_INDEX,
                    source,
                    pointer,
                    format!("schema {} outside arena of {n_schemas}", id.0),
                ));
            }
        };

        let scheme_names: HashSet<&str> = self
            .security_schemes
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        for (oi, op) in self.operations.iter().enumerate() {
            for (pi, param) in op.params.iter().enumerate() {
                check_schema(
                    param.schema,
                    format!("/operations/{oi}/params/{pi}/schema"),
                    out,
                );
            }
            if let Some(body) = &op.body {
                for (ci, (_, id)) in body.content.iter().enumerate() {
                    check_schema(*id, format!("/operations/{oi}/body/content/{ci}"), out);
                }
            }
            for (ai, alt) in op.security.iter().enumerate() {
                for (ri, req) in alt.iter().enumerate() {
                    if !scheme_names.contains(req.scheme.as_str()) {
                        out.push(err(
                            codes::IR_INVALID,
                            source,
                            format!("/operations/{oi}/security/{ai}/{ri}"),
                            "unknown security scheme",
                        ));
                    }
                }
            }
        }

        for (si, node) in self.schemas.iter().enumerate() {
            let SchemaNode::Schema(schema) = node else {
                continue;
            };
            let base = format!("/schemas/{si}");
            for (ci, child) in schema.children().into_iter().enumerate() {
                check_schema(child, format!("{base}/children/{ci}"), out);
            }
            let mut patterns = Vec::new();
            if let Some(p) = schema.string.as_ref().and_then(|s| s.pattern) {
                patterns.push(p);
            }
            if let Some(o) = &schema.object {
                patterns.extend(o.pattern_properties.iter().map(|(p, _)| *p));
            }
            for p in patterns {
                if p.0 as usize >= n_patterns {
                    out.push(err(
                        codes::IR_PATTERN_INDEX,
                        source,
                        format!("{base}/pattern"),
                        format!("pattern {} outside table of {n_patterns}", p.0),
                    ));
                }
            }
            check_numbers(schema, source, &base, out);
            let literals = schema
                .enum_values
                .iter()
                .flatten()
                .chain(schema.const_value.iter());
            if literals.map(JsonLiteral::depth).max().unwrap_or(0) > limits.max_depth {
                out.push(err(
                    codes::SPEC_DEPTH,
                    source,
                    base.clone(),
                    "enum/const literal too deep",
                ));
            }
        }

        if out[before..]
            .iter()
            .any(|d| d.code == codes::IR_SCHEMA_INDEX)
        {
            return;
        }
        let roots: Vec<SchemaId> = self
            .operations
            .iter()
            .flat_map(|op| {
                op.params.iter().map(|p| p.schema).chain(
                    op.body
                        .iter()
                        .flat_map(|b| b.content.iter().map(|(_, id)| *id)),
                )
            })
            .collect();
        let depth = max_reference_depth(&self.schemas, &roots);
        if depth > limits.max_depth {
            out.push(err(
                codes::SPEC_DEPTH,
                source,
                "/schemas".into(),
                format!("schema nesting depth {depth}, limit {}", limits.max_depth),
            ));
        }
    }
}

fn check_numbers(schema: &Schema, source: &str, base: &str, out: &mut Vec<Diagnostic>) {
    let Some(n) = &schema.number else {
        return;
    };
    let mut values: Vec<(&str, &str)> = Vec::new();
    if let Some(b) = &n.minimum {
        values.push(("minimum", &b.value));
    }
    if let Some(b) = &n.maximum {
        values.push(("maximum", &b.value));
    }
    if let Some(m) = &n.multiple_of {
        values.push(("multipleOf", m));
    }
    for (field, value) in values {
        if !is_lexical_number(value) {
            out.push(err(
                codes::IR_INVALID,
                source,
                format!("{base}/number/{field}"),
                "not a JSON number",
            ));
        }
    }
    let literals = schema
        .enum_values
        .iter()
        .flatten()
        .chain(schema.const_value.iter());
    for lit in literals {
        if !literal_numbers_ok(lit) {
            out.push(err(
                codes::IR_INVALID,
                source,
                format!("{base}/enumValues"),
                "not a JSON number",
            ));
        }
    }
}

fn literal_numbers_ok(lit: &JsonLiteral) -> bool {
    let mut stack = vec![lit];
    while let Some(l) = stack.pop() {
        match l {
            JsonLiteral::Number(n) if !is_lexical_number(n) => return false,
            JsonLiteral::Array(items) => stack.extend(items.iter()),
            JsonLiteral::Object(map) => stack.extend(map.values()),
            _ => {}
        }
    }
    true
}

/// Longest chain of schema references from any root, counting the root as 1; edges that close
/// a cycle are not followed. Iterative, so deep arenas cannot overflow the stack. All ids must
/// be in range (unchecked ids are skipped).
pub fn max_reference_depth(schemas: &[SchemaNode], roots: &[SchemaId]) -> usize {
    const UNVISITED: u32 = 0;
    const ON_STACK: u32 = u32::MAX;
    let children = |id: usize| -> Vec<usize> {
        match schemas.get(id) {
            Some(SchemaNode::Schema(s)) => s
                .children()
                .into_iter()
                .map(|c| c.0 as usize)
                .filter(|c| *c < schemas.len())
                .collect(),
            _ => Vec::new(),
        }
    };
    let mut depth = vec![UNVISITED; schemas.len()];
    let mut max = 0_usize;
    for root in roots {
        let root = root.0 as usize;
        if root >= schemas.len() {
            continue;
        }
        let mut stack: Vec<(usize, Vec<usize>, usize)> = Vec::new();
        if depth[root] == UNVISITED {
            depth[root] = ON_STACK;
            stack.push((root, children(root), 0));
        }
        while let Some((node, kids, idx)) = stack.last_mut() {
            if let Some(&kid) = kids.get(*idx) {
                *idx += 1;
                if depth[kid] == UNVISITED {
                    depth[kid] = ON_STACK;
                    let grandkids = children(kid);
                    stack.push((kid, grandkids, 0));
                }
            } else {
                let node = *node;
                let best = kids
                    .iter()
                    .map(|k| depth[*k])
                    .filter(|d| *d != ON_STACK && *d != UNVISITED)
                    .max()
                    .unwrap_or(0);
                depth[node] = best.saturating_add(1);
                stack.pop();
            }
        }
        max = max.max(depth[root] as usize);
    }
    max
}

impl RuleSet {
    /// Checks paranoia levels and id uniqueness.
    pub fn validate(&self) -> Vec<Diagnostic> {
        let source = format!("rules:{}", self.name);
        let mut out = Vec::new();
        let mut ids = HashSet::new();
        for (i, rule) in self.rules.iter().enumerate() {
            if rule.id.is_empty() || !ids.insert(rule.id.as_str()) {
                out.push(err(
                    codes::IR_INVALID,
                    &source,
                    format!("/rules/{i}/id"),
                    "empty or duplicate rule id",
                ));
            }
            if !(1..=4).contains(&rule.paranoia) {
                out.push(err(
                    codes::IR_INVALID,
                    &source,
                    format!("/rules/{i}/paranoia"),
                    "paranoia must be 1-4",
                ));
            }
        }
        out
    }
}

fn rule_id_ok(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

impl PolicyIr {
    /// Re-validates the merged policy against the §6.3 ranges (CEL cannot see merged results).
    pub fn validate(&self) -> Vec<Diagnostic> {
        let mut out = Vec::new();
        let mut bad = |pointer: &str, message: &str| {
            out.push(err(
                codes::POLICY_INVALID,
                "policy",
                pointer.to_owned(),
                message.to_owned(),
            ));
        };

        if self.shadow && self.mode != fastwaf_core::Mode::Monitor {
            bad("/shadow", "shadow requires mode monitor");
        }
        let br = &self.block_response;
        if !(400..=499).contains(&br.status) {
            bad("/blockResponse/status", "status must be 400-499");
        }
        if let Some(body) = &br.body {
            if br.content_type.is_none() {
                bad("/blockResponse/body", "body requires contentType");
            }
            if body.len() > fastwaf_core::BlockResponse::MAX_CUSTOM_BODY {
                bad("/blockResponse/body", "body larger than 8 KiB");
            }
        }
        if !(1024..=16 * 1024 * 1024).contains(&self.body.max_body_bytes) {
            bad("/body/maxBodyBytes", "maxBodyBytes must be 1Ki-16Mi");
        }
        if self.body.decompression.max_bytes == 0 || self.body.decompression.max_ratio == 0 {
            bad(
                "/body/decompression",
                "decompression limits must be at least 1",
            );
        }
        if let Some(r) = &self.response {
            if !(1024..=16 * 1024 * 1024).contains(&r.max_body_bytes) {
                bad("/response/maxBodyBytes", "maxBodyBytes must be 1Ki-16Mi");
            }
            if r.max_ratio == 0 {
                bad("/response/maxRatio", "maxRatio must be at least 1");
            }
        }
        for name in self.rate_limit_options.keys() {
            if !self.rate_limits.iter().any(|r| r.name == *name) {
                bad(
                    "/rateLimitOptions",
                    "rateLimitOptions names a limit that is not in rateLimits",
                );
            }
        }
        let l = &self.limits;
        let mins = [
            ("/limits/maxHeaders", u64::from(l.max_headers)),
            ("/limits/maxHeaderBytes", l.max_header_bytes),
            ("/limits/maxTotalHeaderBytes", l.max_total_header_bytes),
            ("/limits/maxArgs", u64::from(l.max_args)),
            ("/limits/json/maxDepth", u64::from(l.json.max_depth)),
            (
                "/limits/json/maxKeysPerObject",
                u64::from(l.json.max_keys_per_object),
            ),
            (
                "/limits/json/maxArrayLength",
                u64::from(l.json.max_array_length),
            ),
            ("/limits/json/maxStringBytes", l.json.max_string_bytes),
            (
                "/limits/multipart/maxParts",
                u64::from(l.multipart.max_parts),
            ),
            (
                "/limits/multipart/maxPartHeaderBytes",
                l.multipart.max_part_header_bytes,
            ),
            (
                "/limits/multipart/maxFilenameBytes",
                l.multipart.max_filename_bytes,
            ),
        ];
        for (pointer, value) in mins {
            if value == 0 {
                bad(pointer, "limit must be at least 1");
            }
        }
        if l.json.max_depth > 256 {
            bad("/limits/json/maxDepth", "maxDepth must be at most 256");
        }
        if l.max_args > 100_000 {
            bad("/limits/maxArgs", "maxArgs must be at most 100000");
        }
        let s = &self.signatures;
        if !(1..=4).contains(&s.detection_pl) || !(1..=4).contains(&s.blocking_pl) {
            bad("/signatures", "paranoia levels must be 1-4");
        }
        if s.blocking_pl > s.detection_pl {
            bad(
                "/signatures/blockingPl",
                "blockingPl must not exceed detectionPl",
            );
        }
        if !(1..=1000).contains(&s.threshold) {
            bad("/signatures/threshold", "threshold must be 1-1000");
        }
        if s.disabled_rules.len() > 1000 || !s.disabled_rules.iter().all(|r| rule_id_ok(r)) {
            bad(
                "/signatures/disabledRules",
                "at most 1000 ids of [0-9A-Za-z_.-]{1,32}",
            );
        }
        for (name, score) in self.violation_scores.entries() {
            if score > 1000 {
                bad(&format!("/violationScores/{name}"), "score must be 0-1000");
            }
        }
        if self.static_rules.len() > 256 {
            bad("/staticRules", "at most 256 static rules");
        }
        let mut names = BTreeSet::new();
        for (i, r) in self.static_rules.iter().enumerate() {
            if r.comment.is_empty() {
                bad(&format!("/staticRules/{i}/comment"), "comment is required");
            }
            if !names.insert(r.name.as_str()) {
                bad(&format!("/staticRules/{i}/name"), "duplicate name");
            }
            match (r.action, r.tags.len()) {
                (StaticAction::Tag, 1..=8) => {
                    if !r.tags.iter().all(|t| is_static_tag(t)) {
                        bad(
                            &format!("/staticRules/{i}/tags"),
                            "a tag is 1 to 63 letters, digits and ._:/- starting with a letter or digit",
                        );
                    }
                }
                (StaticAction::Tag, _) => bad(
                    &format!("/staticRules/{i}/tags"),
                    "action tag needs 1 to 8 tags",
                ),
                (_, 0) => {}
                _ => bad(&format!("/staticRules/{i}/tags"), "tags need action tag"),
            }
            for (j, p) in r.r#match.paths.iter().enumerate() {
                if p.r#type == PathMatchType::RegularExpression && p.value.len() > 1024 {
                    bad(
                        &format!("/staticRules/{i}/match/paths/{j}"),
                        "regex larger than 1 KiB",
                    );
                }
            }
        }
        if self.virtual_patches.len() > MAX_VIRTUAL_PATCHES {
            bad(
                "/virtualPatches",
                "at most 1280 virtual patches (256 inline plus 1024 from rule packs)",
            );
        }
        let mut ids = BTreeSet::new();
        for (i, p) in self.virtual_patches.iter().enumerate() {
            if p.comment.is_empty() {
                bad(
                    &format!("/virtualPatches/{i}/comment"),
                    "comment is required",
                );
            }
            if !ids.insert(p.id.as_str()) {
                bad(&format!("/virtualPatches/{i}/id"), "duplicate id");
            }
            if let Some(scope) = &p.scope {
                for (ptr, msg) in scope.check() {
                    bad(&format!("/virtualPatches/{i}/scope{ptr}"), msg);
                }
            }
        }
        if self.exclusions.len() > 512 {
            bad("/exclusions", "at most 512 exclusions");
        }
        let mut names = BTreeSet::new();
        for (i, e) in self.exclusions.iter().enumerate() {
            if e.name.is_empty() {
                bad(&format!("/exclusions/{i}/name"), "name is required");
            }
            if !names.insert(e.name.as_str()) {
                bad(&format!("/exclusions/{i}/name"), "duplicate name");
            }
            if e.comment.is_empty() {
                bad(&format!("/exclusions/{i}/comment"), "comment is required");
            }
            if e.rule_ids.is_empty() && e.tags.is_empty() {
                bad(&format!("/exclusions/{i}"), "ruleIds or tags required");
            }
            if e.operations.is_empty() && e.paths.is_empty() && e.fields.is_empty() {
                bad(&format!("/exclusions/{i}"), "a selector is required");
            }
        }
        if self.rate_limits.len() > 16 {
            bad("/rateLimits", "at most 16 rate limits");
        }
        let mut limit_names = BTreeSet::new();
        for (i, r) in self.rate_limits.iter().enumerate() {
            if r.requests == 0 || r.period_ms == 0 {
                bad(
                    &format!("/rateLimits/{i}"),
                    "requests and period must be at least 1",
                );
            }
            if !limit_names.insert(r.name.as_str()) {
                bad(&format!("/rateLimits/{i}/name"), "duplicate name");
            }
        }
        if !(50..=5000).contains(&self.timeouts.message_timeout_ms) {
            bad(
                "/timeouts/messageTimeoutMs",
                "messageTimeout must be 50ms-5s",
            );
        }
        if self.audit.allow_sample_permille > 1000 {
            bad("/audit/allowSamplePermille", "must be 0-1000");
        }
        out
    }
}
