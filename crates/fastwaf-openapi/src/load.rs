//! Budgeted loading of a spec document into a [`serde_json::Value`] (FW-R51).
//!
//! Order of checks: raw size, gzip decompression bounded by the size budget, UTF-8, then
//! parsing. JSON is parsed by `serde_json`; YAML is first scanned by the streaming
//! `serde-saphyr` budget checker (aliases, depth, nodes, one document) without building a tree,
//! then deserialized with alias replay capped at the expansion factor. In both cases the tree
//! is built by [`ValueSeed`], which counts nodes (after alias expansion) and nesting depth and
//! stops at the first breach, rejects duplicate keys and non-finite numbers, and turns YAML
//! scalar keys (`200:`) into strings.

use std::cell::Cell;
use std::fmt;
use std::io::Read;

use fastwaf_core::Diagnostic;
use fastwaf_core::diag::codes;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::ImportLimits;

/// Source format of a document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocumentFormat {
    /// JSON text.
    Json,
    /// YAML text (one document).
    Yaml,
}

/// A parsed document.
#[derive(Clone, Debug, PartialEq)]
pub struct LoadedDocument {
    /// The document tree.
    pub value: Value,
    /// Format detected.
    pub format: DocumentFormat,
    /// Bytes after decompression.
    pub document_bytes: usize,
    /// Nodes after YAML alias expansion.
    pub nodes: usize,
    /// YAML aliases in the text (0 for JSON).
    pub yaml_aliases: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trip {
    Nodes,
    Depth,
    DuplicateKey,
    KeyType,
    NonFinite,
    Bytes,
}

struct Budget {
    nodes: Cell<usize>,
    max_nodes: usize,
    max_depth: usize,
    trip: Cell<Option<Trip>>,
}

impl Budget {
    fn new(max_nodes: usize, max_depth: usize) -> Self {
        Budget {
            nodes: Cell::new(0),
            max_nodes,
            max_depth,
            trip: Cell::new(None),
        }
    }

    fn fail<E: de::Error>(&self, trip: Trip) -> E {
        if self.trip.get().is_none() {
            self.trip.set(Some(trip));
        }
        E::custom(match trip {
            Trip::Nodes => "node budget exceeded",
            Trip::Depth => "depth budget exceeded",
            Trip::DuplicateKey => "duplicate key",
            Trip::KeyType => "mapping key is not a scalar",
            Trip::NonFinite => "non-finite number",
            Trip::Bytes => "binary value",
        })
    }

    fn count<E: de::Error>(&self) -> Result<(), E> {
        let n = self.nodes.get() + 1;
        self.nodes.set(n);
        if n > self.max_nodes {
            return Err(self.fail(Trip::Nodes));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ValueSeed<'b> {
    budget: &'b Budget,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for ValueSeed<'_> {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for ValueSeed<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON-compatible value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        self.budget.count()?;
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        self.budget.count()?;
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        self.budget.count()?;
        Ok(Value::Number(v.into()))
    }

    fn visit_i128<E: de::Error>(self, v: i128) -> Result<Value, E> {
        if let Ok(i) = i64::try_from(v) {
            return self.visit_i64(i);
        }
        if let Ok(u) = u64::try_from(v) {
            return self.visit_u64(u);
        }
        self.visit_f64(v as f64)
    }

    fn visit_u128<E: de::Error>(self, v: u128) -> Result<Value, E> {
        if let Ok(u) = u64::try_from(v) {
            return self.visit_u64(u);
        }
        self.visit_f64(v as f64)
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        self.budget.count()?;
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| self.budget.fail(Trip::NonFinite))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        self.budget.count()?;
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        self.budget.count()?;
        Ok(Value::String(v))
    }

    fn visit_bytes<E: de::Error>(self, _v: &[u8]) -> Result<Value, E> {
        Err(self.budget.fail(Trip::Bytes))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        self.budget.count()?;
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        self.visit_unit()
    }

    fn visit_some<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        self.deserialize(deserializer)
    }

    fn visit_newtype_struct<D: de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Value, D::Error> {
        self.deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        self.budget.count()?;
        let depth = self.depth + 1;
        if depth > self.budget.max_depth {
            return Err(self.budget.fail(Trip::Depth));
        }
        let child = ValueSeed {
            budget: self.budget,
            depth,
        };
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(1024));
        while let Some(v) = seq.next_element_seed(child)? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        self.budget.count()?;
        let depth = self.depth + 1;
        if depth > self.budget.max_depth {
            return Err(self.budget.fail(Trip::Depth));
        }
        let child = ValueSeed {
            budget: self.budget,
            depth,
        };
        let mut out = Map::new();
        while let Some(key) = map.next_key_seed(KeySeed {
            budget: self.budget,
        })? {
            if out.contains_key(&key) {
                return Err(self.budget.fail(Trip::DuplicateKey));
            }
            let v = map.next_value_seed(child)?;
            out.insert(key, v);
        }
        Ok(Value::Object(out))
    }
}

#[derive(Clone, Copy)]
struct KeySeed<'b> {
    budget: &'b Budget,
}

impl<'de> DeserializeSeed<'de> for KeySeed<'_> {
    type Value = String;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for KeySeed<'_> {
    type Value = String;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a scalar mapping key")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<String, E> {
        Ok(v.to_string())
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<String, E> {
        Ok(v.to_string())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<String, E> {
        Ok(v.to_string())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<String, E> {
        match Number::from_f64(v) {
            Some(n) => Ok(n.to_string()),
            None => Err(self.budget.fail(Trip::NonFinite)),
        }
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
        Ok(v.to_owned())
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<String, E> {
        Ok(v)
    }

    fn visit_unit<E: de::Error>(self) -> Result<String, E> {
        Ok("null".to_owned())
    }

    fn visit_none<E: de::Error>(self) -> Result<String, E> {
        Ok("null".to_owned())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, _seq: A) -> Result<String, A::Error> {
        Err(self.budget.fail(Trip::KeyType))
    }

    fn visit_map<A: MapAccess<'de>>(self, _map: A) -> Result<String, A::Error> {
        Err(self.budget.fail(Trip::KeyType))
    }

    fn visit_bytes<E: de::Error>(self, _v: &[u8]) -> Result<String, E> {
        Err(self.budget.fail(Trip::KeyType))
    }
}

fn trip_diagnostic(trip: Trip, limits: &ImportLimits, alias_bound: bool) -> Diagnostic {
    match trip {
        Trip::Nodes if alias_bound => Diagnostic::error(
            codes::SPEC_ALIAS_BUDGET,
            format!(
                "YAML alias expansion exceeds {}x the document nodes",
                limits.max_alias_expansion
            ),
        ),
        Trip::Nodes => Diagnostic::error(
            codes::SPEC_NODES,
            format!("more than {} nodes", limits.max_nodes),
        ),
        Trip::Depth => Diagnostic::error(
            codes::SPEC_DEPTH,
            format!("nesting deeper than {}", limits.max_depth),
        ),
        Trip::DuplicateKey => Diagnostic::error(codes::SPEC_PARSE, "duplicate mapping key"),
        Trip::KeyType => Diagnostic::error(codes::SPEC_PARSE, "mapping key is not a scalar"),
        Trip::NonFinite => Diagnostic::error(codes::SPEC_PARSE, "non-finite number"),
        Trip::Bytes => Diagnostic::error(codes::SPEC_PARSE, "binary values are not supported"),
    }
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("").chars().take(200).collect()
}

fn too_large(limits: &ImportLimits) -> Diagnostic {
    Diagnostic::error(
        codes::SPEC_TOO_LARGE,
        format!("document larger than {} bytes", limits.max_document_bytes),
    )
}

fn decompress(input: &[u8], limits: &ImportLimits) -> Result<Vec<u8>, Diagnostic> {
    let cap = u64::try_from(limits.max_document_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut out = Vec::new();
    let mut reader = flate2::read::MultiGzDecoder::new(input).take(cap);
    reader.read_to_end(&mut out).map_err(|e| {
        Diagnostic::error(
            codes::SPEC_PARSE,
            format!("gzip: {}", first_line(&e.to_string())),
        )
    })?;
    if out.len() > limits.max_document_bytes {
        return Err(too_large(limits));
    }
    Ok(out)
}

/// Parses a spec document under the budgets of `limits`. Errors are single diagnostics
/// (`spec.tooLarge`, `spec.depth`, `spec.nodes`, `spec.aliasBudget`, `spec.parse`) without a
/// source; [`crate::import`] adds it.
pub fn load_document(input: &[u8], limits: &ImportLimits) -> Result<LoadedDocument, Diagnostic> {
    if input.len() > limits.max_document_bytes {
        return Err(too_large(limits));
    }
    let owned;
    let bytes: &[u8] = if input.starts_with(&[0x1f, 0x8b]) {
        owned = decompress(input, limits)?;
        &owned
    } else {
        input
    };
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Diagnostic::error(codes::SPEC_PARSE, "document is not UTF-8"))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let document_bytes = bytes.len();

    if text.trim_start().starts_with(['{', '[']) {
        match parse_json(text, limits) {
            Ok((value, nodes)) => {
                return Ok(LoadedDocument {
                    value,
                    format: DocumentFormat::Json,
                    document_bytes,
                    nodes,
                    yaml_aliases: 0,
                });
            }
            Err((d, true)) => return Err(d),
            Err((json_err, false)) => {
                return match parse_yaml(text, limits) {
                    Ok((value, nodes, yaml_aliases)) => Ok(LoadedDocument {
                        value,
                        format: DocumentFormat::Yaml,
                        document_bytes,
                        nodes,
                        yaml_aliases,
                    }),
                    Err(d) if d.code == codes::SPEC_PARSE => Err(json_err),
                    Err(d) => Err(d),
                };
            }
        }
    }
    let (value, nodes, yaml_aliases) = parse_yaml(text, limits)?;
    Ok(LoadedDocument {
        value,
        format: DocumentFormat::Yaml,
        document_bytes,
        nodes,
        yaml_aliases,
    })
}

fn parse_json(text: &str, limits: &ImportLimits) -> Result<(Value, usize), (Diagnostic, bool)> {
    let budget = Budget::new(limits.max_nodes, limits.max_depth);
    let mut de = serde_json::Deserializer::from_str(text);
    let result = ValueSeed {
        budget: &budget,
        depth: 0,
    }
    .deserialize(&mut de)
    .and_then(|v| de.end().map(|()| v));
    match result {
        Ok(v) => Ok((v, budget.nodes.get())),
        Err(e) => {
            if let Some(trip) = budget.trip.get() {
                return Err((trip_diagnostic(trip, limits, false), true));
            }
            if e.to_string().contains("recursion limit") {
                return Err((trip_diagnostic(Trip::Depth, limits, false), true));
            }
            Err((
                Diagnostic::error(
                    codes::SPEC_PARSE,
                    format!(
                        "JSON parse error at line {} column {}",
                        e.line(),
                        e.column()
                    ),
                ),
                false,
            ))
        }
    }
}

fn saphyr_budget(limits: &ImportLimits) -> serde_saphyr::Budget {
    let mut b = serde_saphyr::Budget::default();
    b.max_reader_input_bytes = Some(limits.max_document_bytes);
    b.max_events = limits.max_nodes.saturating_mul(2).saturating_add(16);
    b.max_aliases = limits.max_yaml_aliases;
    b.max_anchors = limits.max_yaml_aliases.max(1).saturating_mul(16);
    b.max_depth = limits.max_depth;
    b.flow_nesting_limit = limits.max_depth.saturating_add(1);
    b.max_documents = 1;
    b.max_nodes = limits.max_nodes;
    b.max_total_scalar_bytes = limits.max_document_bytes;
    b.max_merge_keys = limits.max_yaml_aliases;
    b.max_inclusion_depth = 0;
    b.enforce_alias_anchor_ratio = false;
    b
}

fn breach_diagnostic(
    breach: &serde_saphyr::budget::BudgetBreach,
    limits: &ImportLimits,
) -> Diagnostic {
    use serde_saphyr::budget::BudgetBreach as B;
    match breach {
        B::Aliases { .. }
        | B::Anchors { .. }
        | B::AliasAnchorRatio { .. }
        | B::RecordedAnchorEvents { .. }
        | B::RecordedAnchorBytes { .. }
        | B::MergeKeys { .. } => Diagnostic::error(
            codes::SPEC_ALIAS_BUDGET,
            format!(
                "YAML aliases or anchors over budget ({} aliases allowed)",
                limits.max_yaml_aliases
            ),
        ),
        B::Depth { .. } => trip_diagnostic(Trip::Depth, limits, false),
        B::Nodes { .. } | B::Events { .. } => trip_diagnostic(Trip::Nodes, limits, false),
        B::ScalarBytes { .. } | B::InputBytes { .. } => too_large(limits),
        B::Documents { .. } => Diagnostic::error(codes::SPEC_PARSE, "more than one YAML document"),
        _ => Diagnostic::error(codes::SPEC_PARSE, "YAML budget exceeded"),
    }
}

fn parse_yaml(text: &str, limits: &ImportLimits) -> Result<(Value, usize, usize), Diagnostic> {
    let report = serde_saphyr::budget::check_yaml_budget(
        text,
        saphyr_budget(limits),
        serde_saphyr::budget::EnforcingPolicy::AllContent,
    )
    .map_err(|e| {
        let msg = e.to_string();
        if msg.contains("recursion limit") || msg.contains("nesting limit") {
            return trip_diagnostic(Trip::Depth, limits, false);
        }
        Diagnostic::error(
            codes::SPEC_PARSE,
            format!("YAML parse error: {}", first_line(&msg)),
        )
    })?;
    if let Some(breach) = &report.breached {
        return Err(breach_diagnostic(breach, limits));
    }
    let text_nodes = report.nodes.max(1);
    let expansion_cap = text_nodes.saturating_mul(limits.max_alias_expansion.max(1));
    let alias_bound = expansion_cap < limits.max_nodes;
    let max_nodes = expansion_cap.min(limits.max_nodes);

    let mut options = serde_saphyr::Options::default();
    options.budget = Some(saphyr_budget(limits));
    options.alias_limits.max_total_replayed_events = max_nodes.saturating_mul(2);
    options.alias_limits.max_replay_stack_depth = 16;
    options.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::Error;
    options.strict_booleans = true;
    options.with_snippet = false;

    let budget = Budget::new(max_nodes, limits.max_depth);
    let result = serde_saphyr::with_deserializer_from_str_with_options(text, options, |de| {
        ValueSeed {
            budget: &budget,
            depth: 0,
        }
        .deserialize(de)
    });
    match result {
        Ok(v) => Ok((v, budget.nodes.get(), report.aliases)),
        Err(e) => {
            if let Some(trip) = budget.trip.get() {
                return Err(trip_diagnostic(trip, limits, alias_bound));
            }
            let msg = e.to_string();
            if msg.contains("alias") && msg.contains("limit") {
                return Err(trip_diagnostic(Trip::Nodes, limits, true));
            }
            let at = e
                .location()
                .map(|l| format!(" at line {} column {}", l.line(), l.column()))
                .unwrap_or_default();
            Err(Diagnostic::error(
                codes::SPEC_PARSE,
                format!("YAML parse error{at}: {}", first_line(&msg)),
            ))
        }
    }
}

/// Checks the depth and node budgets of an already parsed value without recursion; returns
/// the node count.
pub fn check_value_budget(value: &Value, limits: &ImportLimits) -> Result<usize, Diagnostic> {
    let mut nodes = 0_usize;
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((v, depth)) = stack.pop() {
        nodes += 1;
        if nodes > limits.max_nodes {
            return Err(trip_diagnostic(Trip::Nodes, limits, false));
        }
        match v {
            Value::Array(items) => {
                if depth + 1 > limits.max_depth {
                    return Err(trip_diagnostic(Trip::Depth, limits, false));
                }
                stack.extend(items.iter().map(|i| (i, depth + 1)));
            }
            Value::Object(map) => {
                if depth + 1 > limits.max_depth {
                    return Err(trip_diagnostic(Trip::Depth, limits, false));
                }
                stack.extend(map.values().map(|i| (i, depth + 1)));
            }
            _ => {}
        }
    }
    Ok(nodes)
}
