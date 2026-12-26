//! GraphQL over HTTP: operations out of a URL or a JSON body.

use std::fmt;

use fastwaf_core::{Decoded, Reason};
use serde::de::{Deserialize, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use crate::graphql::Config;
use crate::graphql::measure::measure;

/// One requested operation.
#[derive(Debug, Default)]
pub(super) struct Operation {
    pub(super) query: Option<String>,
    pub(super) name: Option<String>,
    pub(super) variables: Option<Value>,
}

/// Servers differ in how they treat a repeated key and in whether they look at its case, so a
/// key that occurs twice in any case is refused: FastWAF and the server must read the same
/// document.
impl<'de> Deserialize<'de> for Operation {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Operation;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a GraphQL request")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Operation, A::Error> {
                let mut op = Operation::default();
                let mut seen = [false; 3];
                while let Some(key) = m.next_key::<String>()? {
                    let i = match key.to_ascii_lowercase().as_str() {
                        "query" => 0,
                        "operationname" => 1,
                        "variables" => 2,
                        _ => {
                            m.next_value::<IgnoredAny>()?;
                            continue;
                        }
                    };
                    if std::mem::replace(&mut seen[i], true) {
                        return Err(A::Error::custom("repeated key"));
                    }
                    match i {
                        0 => op.query = m.next_value()?,
                        1 => op.name = m.next_value()?,
                        _ => op.variables = m.next_value()?,
                    }
                }
                Ok(op)
            }
        }
        d.deserialize_map(V)
    }
}

/// One operation or a batch.
struct Body(Vec<Operation>, bool);

struct BodyVisitor {
    max: usize,
}

impl<'de> Visitor<'de> for BodyVisitor {
    type Value = Body;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of GraphQL requests")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<Body, A::Error> {
        let mut out = Vec::new();
        while out.len() < self.max {
            match s.next_element()? {
                Some(op) => out.push(op),
                None => return Ok(Body(out, false)),
            }
        }
        let more = s.next_element::<IgnoredAny>()?.is_some();
        while s.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Body(out, more))
    }
}

/// The operations of a JSON body.
pub(super) fn parse_json(
    body: &[u8],
    max_batch: u32,
) -> Result<Vec<Operation>, (Reason, &'static str)> {
    let bad = |_| (Reason::ParseError, "graphql.json");
    if body.trim_ascii_start().first() != Some(&b'[') {
        return serde_json::from_slice(body).map(|op| vec![op]).map_err(bad);
    }
    let mut d = serde_json::Deserializer::from_slice(body);
    let Body(ops, more) = d
        .deserialize_seq(BodyVisitor {
            max: usize::try_from(max_batch).unwrap_or(usize::MAX),
        })
        .map_err(bad)?;
    d.end().map_err(bad)?;
    if more {
        return Err((Reason::LimitExceeded, "graphql.batch"));
    }
    Ok(ops)
}

impl Operation {
    /// The operation in the URL, if there is one.
    pub(super) fn from_query(query: &[(&[u8], &[u8])], out: &mut Decoded) -> Option<Self> {
        let mut op = Operation::default();
        let mut seen = [false; 5];
        for (name, value) in query {
            let i = match name.to_ascii_lowercase().as_slice() {
                b"query" => 0,
                b"operationname" => 1,
                b"variables" => 2,
                b"extensions" => 3,
                // A stored query by its name.
                b"documentid" | b"id" => 4,
                _ => continue,
            };
            if std::mem::replace(&mut seen[i], true) {
                out.deny(Reason::ParseError, "graphql.repeatedArgument");
                return None;
            }
            let Ok(text) = std::str::from_utf8(value) else {
                out.deny(Reason::ParseError, "graphql.encoding");
                return None;
            };
            match i {
                0 => op.query = Some(text.to_owned()),
                1 => op.name = Some(text.to_owned()),
                2 if !text.trim().is_empty() => match serde_json::from_str(text) {
                    Ok(v) => op.variables = Some(v),
                    Err(_) => {
                        out.deny(Reason::ParseError, "graphql.json");
                        return None;
                    }
                },
                _ => {}
            }
        }
        (seen[0] || seen[3] || seen[4]).then_some(op)
    }
}

/// What the operations of one request add up to.
#[derive(Default)]
pub(super) struct Totals {
    cost: u64,
    aliases: u64,
}

impl Totals {
    /// Checks one more operation. `scan_variables` when nothing else scans them (a JSON body is
    /// scanned by the engine).
    pub(super) fn add(
        &mut self,
        config: &Config,
        op: &Operation,
        scan_variables: bool,
        out: &mut Decoded,
    ) {
        let ir = &config.ir;
        if scan_variables && let Some(v) = &op.variables {
            strings(v, &mut "/variables".to_owned(), out);
        }
        let Some(query) = op.query.as_deref().filter(|q| !q.trim().is_empty()) else {
            if !ir.persisted_queries {
                out.deny(Reason::ContentPolicy, "graphql.persistedQuery");
            }
            return;
        };
        let Some(m) = measure(config, query, op, out) else {
            return;
        };
        self.cost = self.cost.saturating_add(m.cost);
        self.aliases = self.aliases.saturating_add(m.aliases);
        if m.introspection && !ir.introspection {
            out.deny(Reason::ContentPolicy, "graphql.introspection");
        }
        if m.depth > ir.max_depth {
            out.deny(Reason::LimitExceeded, "graphql.depth");
        }
        if self.aliases > u64::from(ir.max_aliases) {
            out.deny(Reason::LimitExceeded, "graphql.aliases");
        }
        if self.cost > ir.max_cost {
            out.deny(Reason::LimitExceeded, "graphql.cost");
        }
    }
}

/// Strings and keys of a JSON value as fields; its depth is bounded by the parser.
fn strings(v: &Value, at: &mut String, out: &mut Decoded) {
    let len = at.len();
    match v {
        Value::String(s) => out.field(at.clone(), s.clone().into_bytes()),
        Value::Array(all) => {
            at.push_str("/*");
            for v in all {
                strings(v, at, out);
            }
        }
        Value::Object(all) => {
            for (k, v) in all {
                out.field(at.clone(), k.clone().into_bytes());
                at.push('/');
                at.extend(k.chars().take(64));
                strings(v, at, out);
                at.truncate(len);
            }
        }
        _ => {}
    }
    at.truncate(len);
}
