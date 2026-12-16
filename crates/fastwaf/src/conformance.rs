//! `fastwaf conformance --policy … --out dir/` (FW-R54): per-endpoint positive and negative
//! tests generated from the OpenAPI specs of a policy, written in go-ftw YAML for a run against
//! the user's own deployment (`go-ftw run --cloud`, which checks HTTP status codes only).
//!
//! For every operation the generator builds one valid request (positive) and requests that
//! break one rule of the spec each (negatives): an undefined method, a missing required
//! parameter, a parameter of the wrong type, an undefined query parameter, a body that violates
//! the schema, an undeclared content type, a missing required body, missing credentials. Every
//! candidate is evaluated offline through the policy as the data plane would evaluate it; a
//! positive is kept when the policy lets it through, a negative when the policy blocks it, with
//! the block status the policy answers. Candidates the policy does not decide that way are
//! listed in the summary instead (a negative the mode does not block, a positive the generator
//! could not make valid).
//!
//! Each candidate is decided as the only request the policy has seen: the evaluation snapshot
//! compiles `rateLimits` with [`OneRequestLimits`], which admits every request, because a rate
//! limit admits at least one request per period and the expectations must not depend on how many
//! candidates were evaluated before (with the built-in limiter a policy with `rateLimits` started
//! answering `rate_limited` after a burst of candidates, dropped positives and wrote 429 negatives).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use std::sync::Arc;

use clap::Args;
use fastwaf_core::{
    CompileError, CompiledLimiter, Feature, LimitCheck, LimitKey, LimitOutcome, LimiterBackend,
    PluginRegistry, RateLimitIr,
};
use fastwaf_ir::{
    Additional, ApiModel, ApiSpec, Format, JsonLiteral, Method, Operation, ParamIn, Schema,
    SchemaId, SchemaNode, Style, TypeSet,
};
use regex_syntax::hir::{Class, Hir, HirKind};
use serde_json::{Map, Value, json};

use crate::tooling::{
    HttpRequest, OfflineArgs, default_route, engine_snapshot_with, evaluate, offline_input,
    parse_route, policy_arc, print_notes, printable, resolve_route, route_text, run_offline,
};

/// `fastwaf conformance` flags.
#[derive(Debug, Clone, Args)]
pub struct ConformanceArgs {
    /// Inputs (the policy and its OpenAPI specs).
    #[command(flatten)]
    pub input: OfflineArgs,
    /// Output directory (created; files are overwritten).
    #[arg(long)]
    pub out: PathBuf,
    /// Route whose effective policy decides the expectations,
    /// `[httproute/|grpcroute/]<ns>/<name>[/rule/<n>]`; default: the first target of the first
    /// policy.
    #[arg(long)]
    pub route: Option<String>,
    /// `Host` of every request; default: the first server host of the spec, else example.com.
    #[arg(long)]
    pub host: Option<String>,
    /// Status a positive test expects from the backend behind the gateway.
    #[arg(long, default_value_t = 200)]
    pub positive_status: u16,
    /// `rule_id` of the first generated file; each operation takes the next id.
    #[arg(long, default_value_t = 1_000_000)]
    pub rule_id_base: u64,
    /// `dest_addr` of every stage (go-ftw `testoverride.input` replaces it).
    #[arg(long, default_value = "127.0.0.1")]
    pub dest_addr: String,
    /// `port` of every stage.
    #[arg(long, default_value_t = 80)]
    pub port: u16,
    /// `protocol` of every stage (`http` or `https`).
    #[arg(long, default_value = "http")]
    pub protocol: String,
}

/// One generated request before evaluation.
#[derive(Clone, Debug)]
pub struct Candidate {
    /// Expected to pass.
    pub positive: bool,
    /// What it tests.
    pub title: String,
    /// The request.
    pub request: HttpRequest,
}

const UNRESERVED: &[u8] = b"-._~";

fn pct(s: &str, keep: &[u8]) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || UNRESERVED.contains(&b) || keep.contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn literal(l: &JsonLiteral) -> Value {
    match l {
        JsonLiteral::Null => Value::Null,
        JsonLiteral::Bool(b) => Value::Bool(*b),
        JsonLiteral::Number(n) => serde_json::from_str(n).unwrap_or(Value::Null),
        JsonLiteral::String(s) => Value::String(s.clone()),
        JsonLiteral::Array(a) => Value::Array(a.iter().map(literal).collect()),
        JsonLiteral::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| (k.clone(), literal(v)))
                .collect::<Map<_, _>>(),
        ),
    }
}

fn format_sample(f: Format) -> Option<&'static str> {
    Some(match f {
        Format::Uuid => "123e4567-e89b-42d3-a456-426614174000",
        Format::Date => "2026-01-01",
        Format::DateTime => "2026-01-01T00:00:00Z",
        Format::Time => "12:00:00Z",
        Format::Duration => "P1D",
        Format::Email | Format::IdnEmail => "user@example.com",
        Format::Hostname | Format::IdnHostname => "example.com",
        Format::Ipv4 => "198.51.100.7",
        Format::Ipv6 => "2001:db8::7",
        Format::Uri | Format::Iri => "https://example.com/",
        Format::UriReference | Format::IriReference => "/example",
        Format::Byte => "ZXhhbXBsZQ==",
        Format::Int32 | Format::Int64 => "1",
        Format::Float | Format::Double => "1.5",
        Format::JsonPointer => "/example",
        Format::RelativeJsonPointer => "0",
        Format::Regex => "^example$",
        Format::UriTemplate => "/example/{id}",
        Format::Password | Format::Binary => return None,
    })
}

/// Longest sample string; a schema that needs a longer one gets no sample.
pub const MAX_SAMPLE_CHARS: usize = 4096;
/// Most array items in a sample; a schema that needs more gets no sample.
pub const MAX_SAMPLE_ITEMS: usize = 16;
/// Most schema nodes visited for one sample (recursive `$ref` and `required` chains).
pub const MAX_SAMPLE_NODES: usize = 10_000;

/// A short string matching a linear regex (first alternative, one repetition, first class
/// member); `None` when the pattern does not parse or the sample would be longer than
/// [`MAX_SAMPLE_CHARS`].
pub fn pattern_sample(pattern: &str) -> Option<String> {
    fn walk(h: &Hir, out: &mut String) {
        if out.len() > MAX_SAMPLE_CHARS {
            return;
        }
        match h.kind() {
            HirKind::Empty | HirKind::Look(_) => {}
            HirKind::Literal(l) => out.push_str(&String::from_utf8_lossy(&l.0)),
            HirKind::Class(Class::Unicode(c)) => {
                if let Some(r) = c.ranges().iter().find(|r| r.start().is_alphanumeric()) {
                    out.push(r.start());
                } else if let Some(r) = c.ranges().first() {
                    out.push(r.start());
                }
            }
            HirKind::Class(Class::Bytes(c)) => {
                if let Some(r) = c.ranges().first() {
                    out.push(r.start() as char);
                }
            }
            HirKind::Repetition(r) => {
                let n = r.min.max(1).min(r.max.unwrap_or(u32::MAX)).min(64);
                for _ in 0..n {
                    walk(&r.sub, out);
                }
            }
            HirKind::Capture(c) => walk(&c.sub, out),
            HirKind::Concat(items) => items.iter().for_each(|i| walk(i, out)),
            HirKind::Alternation(items) => {
                if let Some(first) = items.first() {
                    walk(first, out);
                }
            }
        }
    }
    let hir = regex_syntax::parse(pattern).ok()?;
    let mut out = String::new();
    walk(&hir, &mut out);
    (out.len() <= MAX_SAMPLE_CHARS).then_some(out)
}

fn number(s: &Schema, integer: bool) -> Value {
    let n = s.number.as_ref();
    let parse = |v: &str| v.parse::<f64>().ok();
    let mut value = 1.0_f64;
    if let Some(m) = n.and_then(|n| n.multiple_of.as_deref()).and_then(parse) {
        value = m;
    }
    if let Some(b) = n.and_then(|n| n.minimum.as_ref())
        && let Some(min) = parse(&b.value)
        && (value < min || (b.exclusive && value <= min))
    {
        value = if b.exclusive {
            if integer {
                min.floor() + 1.0
            } else {
                min + 0.5
            }
        } else {
            min
        };
    }
    if let Some(b) = n.and_then(|n| n.maximum.as_ref())
        && let Some(max) = parse(&b.value)
        && (value > max || (b.exclusive && value >= max))
    {
        value = if b.exclusive {
            if integer { max.ceil() - 1.0 } else { max - 0.5 }
        } else {
            max
        };
    }
    if integer || s.string.as_ref().and_then(|c| c.format) == Some(Format::Int32) {
        json!(value.round() as i64)
    } else {
        json!(value)
    }
}

fn string(spec: &ApiSpec, s: &Schema) -> Option<Value> {
    let c = s.string.clone().unwrap_or_default();
    let mut v = match (c.format.and_then(format_sample), c.pattern) {
        (Some(f), _) => f.to_owned(),
        (None, Some(p)) => pattern_sample(spec.patterns.get(p.0 as usize)?)?,
        (None, None) => "example".to_owned(),
    };
    let min = usize::try_from(c.min_len.unwrap_or(0)).unwrap_or(usize::MAX);
    if min > MAX_SAMPLE_CHARS {
        return None;
    }
    if v.chars().count() < min {
        if c.pattern.is_some() || c.format.is_some() {
            return None;
        }
        v.extend(std::iter::repeat_n('a', min - v.chars().count()));
    }
    if let Some(max) = c.max_len.and_then(|m| usize::try_from(m).ok())
        && v.chars().count() > max
    {
        if c.pattern.is_some() || c.format.is_some() {
            return None;
        }
        v = v.chars().take(max).collect();
    }
    Some(Value::String(v))
}

/// A value valid against a schema, as far as the generator can tell; `None` when it cannot
/// make one, or when it would be too large ([`MAX_SAMPLE_CHARS`], [`MAX_SAMPLE_ITEMS`],
/// [`MAX_SAMPLE_NODES`]).
pub fn sample(spec: &ApiSpec, id: SchemaId, depth: usize) -> Option<Value> {
    let mut budget = MAX_SAMPLE_NODES;
    sample_within(spec, id, depth, &mut budget)
}

fn sample_within(spec: &ApiSpec, id: SchemaId, depth: usize, budget: &mut usize) -> Option<Value> {
    if depth > 12 || *budget == 0 {
        return None;
    }
    *budget -= 1;
    let s = match spec.schemas.get(id.0 as usize)? {
        SchemaNode::True => return Some(Value::String("example".into())),
        SchemaNode::False => return None,
        SchemaNode::Schema(s) => s,
    };
    if let Some(c) = &s.const_value {
        return Some(literal(c));
    }
    if let Some(e) = s.enum_values.as_ref().and_then(|e| e.first()) {
        return Some(literal(e));
    }
    if !s.all_of.is_empty() {
        let mut merged = Map::new();
        for part in &s.all_of {
            match sample_within(spec, *part, depth + 1, budget)? {
                Value::Object(m) => merged.extend(m),
                other if s.all_of.len() == 1 => return Some(other),
                _ => return None,
            }
        }
        if let Some(Value::Object(own)) = own_sample(spec, s, depth, budget) {
            merged.extend(own);
        }
        return Some(Value::Object(merged));
    }
    for alt in s.one_of.iter().chain(s.any_of.iter()) {
        if let Some(v) = sample_within(spec, *alt, depth + 1, budget) {
            return Some(v);
        }
    }
    own_sample(spec, s, depth, budget)
}

fn own_sample(spec: &ApiSpec, s: &Schema, depth: usize, budget: &mut usize) -> Option<Value> {
    let t = s.types;
    let pick = |k: TypeSet| t.contains(k);
    let any = t.is_any();
    if pick(TypeSet::OBJECT) || (any && s.object.is_some()) {
        let mut m = Map::new();
        if let Some(o) = &s.object {
            for name in &o.required {
                let id = match o.properties.get(name) {
                    Some(id) => *id,
                    None => match o.additional {
                        Additional::Schema(id) => id,
                        _ => {
                            m.insert(name.clone(), Value::String("example".into()));
                            continue;
                        }
                    },
                };
                m.insert(name.clone(), sample_within(spec, id, depth + 1, budget)?);
            }
        }
        return Some(Value::Object(m));
    }
    if pick(TypeSet::ARRAY) || (any && s.array.is_some()) {
        let a = s.array.clone().unwrap_or_default();
        if a.prefix_items.len() > MAX_SAMPLE_ITEMS {
            return None;
        }
        let mut items: Vec<Value> = Vec::new();
        for p in &a.prefix_items {
            items.push(sample_within(spec, *p, depth + 1, budget)?);
        }
        let want = usize::try_from(a.min_items.unwrap_or(1).max(1)).unwrap_or(usize::MAX);
        if want > MAX_SAMPLE_ITEMS {
            return None;
        }
        if let Some(i) = a.items {
            while items.len() < want {
                items.push(sample_within(spec, i, depth + 1, budget)?);
            }
        }
        return Some(Value::Array(items));
    }
    if pick(TypeSet::STRING) || (any && s.string.is_some()) {
        return string(spec, s);
    }
    if pick(TypeSet::INTEGER) {
        return Some(number(s, true));
    }
    if pick(TypeSet::NUMBER) || (any && s.number.is_some()) {
        return Some(number(s, false));
    }
    if pick(TypeSet::BOOLEAN) {
        return Some(Value::Bool(true));
    }
    if pick(TypeSet::NULL) {
        return Some(Value::Null);
    }
    Some(Value::String("example".into()))
}

fn scalar_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => Some(String::new()),
        _ => None,
    }
}

/// Query pairs of a parameter value (form style, exploded arrays repeat the name).
fn query_pairs(
    name: &str,
    style: Style,
    explode: bool,
    v: &Value,
) -> Option<Vec<(String, String)>> {
    match v {
        Value::Array(items) => {
            let texts: Vec<String> = items.iter().map(scalar_text).collect::<Option<_>>()?;
            let sep = match style {
                Style::SpaceDelimited => " ",
                Style::PipeDelimited => "|",
                _ => ",",
            };
            if explode && matches!(style, Style::Form) {
                Some(texts.into_iter().map(|t| (name.to_owned(), t)).collect())
            } else {
                Some(vec![(name.to_owned(), texts.join(sep))])
            }
        }
        Value::Object(m) => {
            let mut out = Vec::new();
            for (k, val) in m {
                let t = scalar_text(val)?;
                match style {
                    Style::DeepObject => out.push((format!("{name}[{k}]"), t)),
                    _ if explode => out.push((k.clone(), t)),
                    _ => return None,
                }
            }
            Some(out)
        }
        _ => Some(vec![(name.to_owned(), scalar_text(v)?)]),
    }
}

fn simple_text(v: &Value) -> Option<String> {
    match v {
        Value::Array(items) => Some(
            items
                .iter()
                .map(scalar_text)
                .collect::<Option<Vec<_>>>()?
                .join(","),
        ),
        _ => scalar_text(v),
    }
}

/// The parts of a request an operation needs, before rendering.
#[derive(Clone, Debug, Default)]
struct Parts {
    path: BTreeMap<String, String>,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    cookies: Vec<(String, String)>,
    body: Option<(String, Vec<u8>)>,
}

fn base_path(spec: &ApiSpec) -> String {
    spec.servers
        .first()
        .map(|s| s.base_path.trim_end_matches('/').to_owned())
        .unwrap_or_default()
}

fn render(spec: &ApiSpec, op: &Operation, method: &str, parts: &Parts, host: &str) -> HttpRequest {
    let mut path = base_path(spec);
    for seg in op.template.split('/').skip(1) {
        path.push('/');
        let name = seg
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .map(|s| s.trim_start_matches('*'));
        match name {
            Some(n) => path.push_str(&pct(
                parts.path.get(n).map_or("example", String::as_str),
                b"",
            )),
            None => path.push_str(seg),
        }
    }
    if path.is_empty() {
        path.push('/');
    }
    if !parts.query.is_empty() {
        path.push('?');
        let q: Vec<String> = parts
            .query
            .iter()
            .map(|(k, v)| format!("{}={}", pct(k, b"[]"), pct(v, b"")))
            .collect();
        path.push_str(&q.join("&"));
    }
    let mut headers = vec![
        ("user-agent".to_owned(), "FastWAF-conformance/1".to_owned()),
        ("accept".to_owned(), "*/*".to_owned()),
    ];
    headers.extend(parts.headers.iter().cloned());
    if !parts.cookies.is_empty() {
        let c: Vec<String> = parts
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={}", pct(v, b"")))
            .collect();
        headers.push(("cookie".to_owned(), c.join("; ")));
    }
    let mut body = Vec::new();
    if let Some((ct, b)) = &parts.body {
        headers.push(("content-type".to_owned(), ct.clone()));
        headers.push(("content-length".to_owned(), b.len().to_string()));
        body.clone_from(b);
    }
    HttpRequest {
        method: method.to_owned(),
        target: path,
        authority: host.to_owned(),
        scheme: "https".to_owned(),
        headers,
        body,
        client_ip: "198.51.100.7".parse().ok(),
    }
}

fn concrete_media(spec_range: &fastwaf_core::MediaRange) -> Option<String> {
    let (m, s) = (spec_range.main_type(), spec_range.subtype());
    match (m, s) {
        ("*", _) => Some("application/json".into()),
        ("application", "*") => Some("application/json".into()),
        (m, "*") => Some(format!("{m}/plain")),
        (m, s) if s.starts_with('*') => Some(format!("{m}/example{}", &s[1..])),
        (m, s) => Some(format!("{m}/{s}")),
    }
}

fn is_json(ct: &str) -> bool {
    ct == "application/json" || ct.ends_with("+json")
}

fn body_bytes(ct: &str, v: &Value) -> Option<Vec<u8>> {
    if is_json(ct) {
        return serde_json::to_vec(v).ok();
    }
    if ct == "application/x-www-form-urlencoded" {
        let Value::Object(m) = v else {
            return None;
        };
        let pairs: Vec<String> = m
            .iter()
            .map(|(k, val)| Some(format!("{}={}", pct(k, b""), pct(&scalar_text(val)?, b""))))
            .collect::<Option<_>>()?;
        return Some(pairs.join("&").into_bytes());
    }
    if ct.starts_with("text/") {
        return Some(
            scalar_text(v)
                .unwrap_or_else(|| "example".into())
                .into_bytes(),
        );
    }
    None
}

/// Builds the valid parts of an operation; `Err` names what could not be generated.
fn valid_parts(spec: &ApiSpec, op: &Operation) -> Result<Parts, String> {
    let mut p = Parts::default();
    for param in &op.params {
        if !param.required && param.location != ParamIn::Path {
            continue;
        }
        let v = sample(spec, param.schema, 0).ok_or_else(|| {
            format!(
                "no valid value for {} parameter {}",
                loc(param.location),
                param.name
            )
        })?;
        match param.location {
            ParamIn::Path => {
                let t = simple_text(&v).ok_or_else(|| format!("path parameter {}", param.name))?;
                p.path.insert(param.name.clone(), t);
            }
            ParamIn::Query => p.query.extend(
                query_pairs(&param.name, param.style, param.explode, &v)
                    .ok_or_else(|| format!("query parameter {}", param.name))?,
            ),
            ParamIn::Header => p.headers.push((
                param.name.to_ascii_lowercase(),
                simple_text(&v).ok_or_else(|| format!("header {}", param.name))?,
            )),
            ParamIn::Cookie => p.cookies.push((
                param.name.clone(),
                simple_text(&v).ok_or_else(|| format!("cookie {}", param.name))?,
            )),
        }
    }
    if let Some(alt) = op.security.first() {
        for req in alt {
            let Some(s) = spec.security_schemes.iter().find(|s| s.name == req.scheme) else {
                continue;
            };
            let value = if s.key == "authorization" {
                "Bearer example-token".to_owned()
            } else {
                "example-key".to_owned()
            };
            match s.location {
                ParamIn::Header => p.headers.push((s.key.clone(), value)),
                ParamIn::Query => p.query.push((s.key.clone(), value)),
                ParamIn::Cookie => p.cookies.push((s.key.clone(), value)),
                ParamIn::Path => {}
            }
        }
    }
    if let Some(b) = &op.body {
        let mut chosen = None;
        for (range, schema) in &b.content {
            let Some(ct) = concrete_media(range) else {
                continue;
            };
            if let Some(v) = sample(spec, *schema, 0)
                && let Some(bytes) = body_bytes(&ct, &v)
            {
                chosen = Some((ct, bytes));
                break;
            }
        }
        match chosen {
            Some(c) => p.body = Some(c),
            None if b.required => return Err("no valid request body".to_owned()),
            None => {}
        }
    }
    Ok(p)
}

fn loc(l: ParamIn) -> &'static str {
    match l {
        ParamIn::Path => "path",
        ParamIn::Query => "query",
        ParamIn::Header => "header",
        ParamIn::Cookie => "cookie",
    }
}

fn wrong_type_value(spec: &ApiSpec, id: SchemaId) -> Option<&'static str> {
    let SchemaNode::Schema(s) = spec.schemas.get(id.0 as usize)? else {
        return None;
    };
    if s.enum_values.is_some() || s.const_value.is_some() {
        return Some("fastwaf-not-in-enum");
    }
    let t = s.types;
    if t.contains(TypeSet::INTEGER) || t.contains(TypeSet::NUMBER) {
        return Some("fastwaf-not-a-number");
    }
    if t.contains(TypeSet::BOOLEAN) {
        return Some("fastwaf-not-a-boolean");
    }
    if s.string
        .as_ref()
        .is_some_and(|c| c.format.is_some() || c.pattern.is_some())
    {
        return Some("fastwaf not matching");
    }
    None
}

/// The candidates of one operation (positive first) and why a positive was not generated.
pub fn candidates(spec: &ApiSpec, op: &Operation, host: &str) -> (Vec<Candidate>, Option<String>) {
    let method = op.method.as_str();
    let valid = match valid_parts(spec, op) {
        Ok(p) => p,
        Err(e) => return (Vec::new(), Some(e)),
    };
    let mut out = Vec::new();
    let mut push = |positive: bool, title: String, parts: &Parts, m: &str| {
        out.push(Candidate {
            positive,
            title,
            request: render(spec, op, m, parts, host),
        });
    };
    push(true, "valid request".into(), &valid, method);

    let defined: Vec<Method> = spec
        .operations
        .iter()
        .filter(|o| o.template == op.template)
        .map(|o| o.method)
        .collect();
    if let Some(m) = [
        Method::Delete,
        Method::Patch,
        Method::Put,
        Method::Post,
        Method::Get,
    ]
    .into_iter()
    .find(|m| !defined.contains(m))
    {
        let mut parts = valid.clone();
        if matches!(m, Method::Get | Method::Delete) {
            parts.body = None;
        }
        push(
            false,
            format!("undefined method {}", m.as_str()),
            &parts,
            m.as_str(),
        );
    }

    if let Some(param) = op
        .params
        .iter()
        .find(|p| p.required && p.location != ParamIn::Path)
    {
        let mut parts = valid.clone();
        match param.location {
            ParamIn::Query => parts
                .query
                .retain(|(k, _)| k != &param.name && !k.starts_with(&format!("{}[", param.name))),
            ParamIn::Header => parts
                .headers
                .retain(|(k, _)| !k.eq_ignore_ascii_case(&param.name)),
            ParamIn::Cookie => parts.cookies.retain(|(k, _)| k != &param.name),
            ParamIn::Path => {}
        }
        push(
            false,
            format!(
                "required {} parameter {} missing",
                loc(param.location),
                param.name
            ),
            &parts,
            method,
        );
    }

    if let Some((param, bad)) = op
        .params
        .iter()
        .filter(|p| matches!(p.location, ParamIn::Path | ParamIn::Query))
        .find_map(|p| wrong_type_value(spec, p.schema).map(|b| (p, b)))
    {
        let mut parts = valid.clone();
        match param.location {
            ParamIn::Path => {
                parts.path.insert(param.name.clone(), bad.to_owned());
            }
            _ => {
                parts.query.retain(|(k, _)| k != &param.name);
                parts.query.push((param.name.clone(), bad.to_owned()));
            }
        }
        push(
            false,
            format!(
                "{} parameter {} of the wrong type",
                loc(param.location),
                param.name
            ),
            &parts,
            method,
        );
    }

    let mut parts = valid.clone();
    parts.query.push(("fastwaf_undefined".into(), "1".into()));
    push(false, "undefined query parameter".into(), &parts, method);

    if let Some((ct, bytes)) = &valid.body {
        if is_json(ct) {
            let mut broken = None;
            if let Ok(Value::Object(mut m)) = serde_json::from_slice::<Value>(bytes)
                && let Some(k) = m.keys().next().cloned()
            {
                m.remove(&k);
                broken = Some((
                    format!("body without required property {k}"),
                    Value::Object(m),
                ));
            }
            let mut parts = valid.clone();
            match broken {
                Some((title, v)) => {
                    parts.body = Some((ct.clone(), serde_json::to_vec(&v).unwrap_or_default()));
                    push(false, title, &parts, method);
                }
                None => {
                    parts.body = Some((ct.clone(), b"{\"fastwaf\":".to_vec()));
                    push(false, "malformed JSON body".into(), &parts, method);
                }
            }
        }
        let mut parts = valid.clone();
        parts.body = Some(("application/x-fastwaf-undeclared".into(), bytes.clone()));
        push(false, "undeclared content type".into(), &parts, method);
        if op.body.as_ref().is_some_and(|b| b.required) {
            let mut parts = valid.clone();
            parts.body = None;
            push(false, "required body missing".into(), &parts, method);
        }
    }

    if !op.security.is_empty() && op.security.iter().all(|alt| !alt.is_empty()) {
        let keys: Vec<String> = op
            .security
            .iter()
            .flatten()
            .filter_map(|r| spec.security_schemes.iter().find(|s| s.name == r.scheme))
            .map(|s| s.key.to_ascii_lowercase())
            .collect();
        let mut parts = valid.clone();
        parts.headers.retain(|(k, _)| !keys.contains(k));
        parts
            .query
            .retain(|(k, _)| !keys.contains(&k.to_ascii_lowercase()));
        parts
            .cookies
            .retain(|(k, _)| !keys.contains(&k.to_ascii_lowercase()));
        push(false, "credentials missing".into(), &parts, method);
    }
    (out, None)
}

/// One go-ftw stage.
/// The `local` limiter backend of the conformance evaluation: every request is the first of its
/// key, so it is admitted.
pub struct OneRequestLimits;

impl LimiterBackend for OneRequestLimits {
    fn id(&self) -> &'static str {
        "local"
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, _rule: &RateLimitIr) -> Result<Box<dyn CompiledLimiter>, CompileError> {
        Ok(Box::new(Admit))
    }
}

struct Admit;

impl CompiledLimiter for Admit {
    fn check<'a>(&'a self, _key: &'a LimitKey) -> LimitCheck<'a> {
        LimitCheck::Ready(LimitOutcome::Allowed)
    }
}

fn stage(args: &ConformanceArgs, c: &Candidate, status: u16) -> Value {
    let mut headers = Map::new();
    headers.insert("Host".into(), Value::String(c.request.authority.clone()));
    for (k, v) in &c.request.headers {
        if k == "content-length" {
            continue;
        }
        headers.insert(k.clone(), Value::String(v.clone()));
    }
    let mut input = json!({
        "dest_addr": args.dest_addr,
        "port": args.port,
        "protocol": args.protocol,
        "method": c.request.method,
        "uri": c.request.target,
        "version": "HTTP/1.1",
        "headers": headers,
    });
    if !c.request.body.is_empty() {
        input["data"] = Value::String(String::from_utf8_lossy(&c.request.body).into_owned());
    }
    json!({
        "description": c.title,
        "input": input,
        "output": {"status": status},
    })
}

/// Counts and skipped candidates of a run.
#[derive(Debug, Default)]
pub struct Summary {
    /// Files written.
    pub files: usize,
    /// Positive tests.
    pub positive: usize,
    /// Negative tests.
    pub negative: usize,
    /// Left out, with the reason.
    pub skipped: Vec<String>,
}

/// Writes `v` as YAML to `path` through a new temporary file renamed over it, so an existing
/// file or symbolic link at `path` is replaced, never written through.
fn write_file(path: &Path, v: &Value) -> Result<(), String> {
    use std::io::Write;
    let text = serde_saphyr::to_string(v).map_err(|e| e.to_string())?;
    let shown = |e: std::io::Error| format!("{}: {e}", path.display());
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(shown(e)),
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(shown)?;
    f.write_all(format!("---\n{text}").as_bytes())
        .map_err(shown)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(shown)
}

/// Refuses an output directory that is a symbolic link (files would land wherever it points).
fn real_dir(dir: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => {
            Err(format!("{}: is a symbolic link", dir.display()))
        }
        Ok(m) if !m.is_dir() => Err(format!("{}: not a directory", dir.display())),
        Ok(_) => Ok(()),
        Err(e) => Err(format!("{}: {e}", dir.display())),
    }
}

/// Runs `fastwaf conformance`: 0 when files were written, 1 when the policies do not compile or
/// carry no OpenAPI model, 2 for an input error.
pub fn run_conformance(args: &ConformanceArgs) -> ExitCode {
    let result = match offline_input(&args.input, true).and_then(run_offline) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("conformance: {e}");
            return ExitCode::from(2);
        }
    };
    print_notes(&result);
    let failures = result.failures();
    if !failures.is_empty() {
        for (k, list) in &failures {
            for (t, reason, message) in list {
                eprintln!(
                    "error: {}: {} {reason}: {}",
                    printable(&k.to_string()),
                    printable(t),
                    printable(message)
                );
            }
        }
        return ExitCode::FAILURE;
    }
    let mut registry = PluginRegistry::new();
    registry.limiter_backends.push(Arc::new(OneRequestLimits));
    let snapshot = match engine_snapshot_with(&result, &registry) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("conformance: {e}");
            return ExitCode::FAILURE;
        }
    };
    let route = match args
        .route
        .as_deref()
        .map_or_else(|| default_route(&result), parse_route)
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("conformance: {e}");
            return ExitCode::from(2);
        }
    };
    let resolved = resolve_route(&result, &snapshot, &route);
    let Some(policy) = policy_arc(&snapshot, &resolved) else {
        eprintln!("conformance: the route has no policy (unmapped action is not baseline)");
        return ExitCode::FAILURE;
    };
    let Some(model) = policy
        .ir
        .api
        .and_then(|d| result.objects.get(&d))
        .and_then(|b| serde_json::from_slice::<ApiModel>(b).ok())
    else {
        eprintln!(
            "conformance: the effective policy has no OpenAPI model; add openapi.sources or --spec"
        );
        return ExitCode::FAILURE;
    };
    let tests_dir = args.out.join("tests");
    if let Err(e) = std::fs::create_dir_all(&tests_dir) {
        eprintln!("conformance: {}: {e}", tests_dir.display());
        return ExitCode::from(2);
    }
    if let Err(e) = real_dir(&args.out).and_then(|()| real_dir(&tests_dir)) {
        eprintln!("conformance: {e}");
        return ExitCode::from(2);
    }
    let mut summary = Summary::default();
    let mut rule_id = args.rule_id_base;
    for spec in &model.specs {
        let host = args
            .host
            .clone()
            .or_else(|| {
                spec.servers
                    .iter()
                    .flat_map(|s| s.hosts.iter())
                    .next()
                    .cloned()
            })
            .unwrap_or_else(|| "example.com".to_owned());
        for op in &spec.operations {
            let (cands, why) = candidates(spec, op, &host);
            if let Some(why) = why {
                summary
                    .skipped
                    .push(format!("{}/{}: positive: {why}", spec.name, op.id));
            }
            let mut tests = Vec::new();
            for c in &cands {
                let d = evaluate(&snapshot, &resolved, &c.request);
                let blocked = d.action == "block";
                let (keep, status) = if c.positive {
                    (!blocked, args.positive_status)
                } else {
                    (blocked, d.status)
                };
                if !keep {
                    summary.skipped.push(format!(
                        "{}/{}: {} ({}): the policy answers {} {}",
                        spec.name,
                        op.id,
                        if c.positive { "positive" } else { "negative" },
                        c.title,
                        d.action,
                        d.reason
                    ));
                    continue;
                }
                if c.positive {
                    summary.positive += 1;
                } else {
                    summary.negative += 1;
                }
                let desc = if c.positive {
                    format!("{} {}: {} passes", op.method.as_str(), op.template, c.title)
                } else {
                    format!(
                        "{} {}: {} is blocked ({} {})",
                        op.method.as_str(),
                        op.template,
                        c.title,
                        d.status,
                        d.reason
                    )
                };
                tests.push(json!({
                    "test_id": tests.len() + 1,
                    "desc": desc,
                    "stages": [stage(args, c, status)],
                }));
            }
            if tests.is_empty() {
                continue;
            }
            let doc = json!({
                "meta": {
                    "author": "fastwaf conformance",
                    "description": format!("{} {} {} ({})", spec.name, op.method.as_str(), op.template, op.id),
                },
                "rule_id": rule_id,
                "tests": tests,
            });
            let path = tests_dir.join(format!("{rule_id}.yaml"));
            if let Err(e) = write_file(&path, &doc) {
                eprintln!("conformance: {e}");
                return ExitCode::from(2);
            }
            summary.files += 1;
            rule_id += 1;
        }
    }
    let cfg = json!({
        "testoverride": {"input": {"dest_addr": args.dest_addr, "port": args.port, "protocol": args.protocol}},
    });
    if let Err(e) = write_file(&args.out.join("ftw.yaml"), &cfg) {
        eprintln!("conformance: {e}");
        return ExitCode::from(2);
    }
    for s in &summary.skipped {
        println!("skipped: {}", printable(s));
    }
    println!(
        "{} files, {} positive and {} negative tests in {} (route {}); run: go-ftw run --cloud --config {} -d {}",
        summary.files,
        summary.positive,
        summary.negative,
        tests_dir.display(),
        route_text(&route),
        args.out.join("ftw.yaml").display(),
        tests_dir.display()
    );
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = r#"
openapi: 3.1.0
info: {title: t, version: "1"}
servers: [{url: "https://api.example.com/base"}]
components:
  securitySchemes:
    key: {type: apiKey, in: header, name: X-Api-Key}
paths:
  /items/{id}:
    get:
      operationId: getItem
      security: [{key: []}]
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer, minimum: 10}}
        - {name: tag, in: query, required: true, schema: {type: string, enum: [red, blue]}}
        - {name: ids, in: query, schema: {type: array, items: {type: string}}}
      responses: {"200": {description: ok}}
    put:
      operationId: putItem
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [code, when]
              properties:
                code: {type: string, pattern: "^[A-Z]{2}-[0-9]+$"}
                when: {type: string, format: date-time}
                size: {type: number, exclusiveMinimum: 0}
      responses: {"200": {description: ok}}
"#;

    fn spec() -> ApiSpec {
        fastwaf_openapi::import(SPEC.as_bytes(), &fastwaf_openapi::ImportOptions::new("t"))
            .unwrap()
            .spec
    }

    #[test]
    fn patterns_get_matching_samples() {
        for (p, want) in [
            ("^[A-Z]{2}-[0-9]+$", "AA-0"),
            ("^(abc|def)x?$", "abcx"),
            ("^[a-z0-9-]{3,8}$", "000"),
            ("[", ""),
        ] {
            assert_eq!(pattern_sample(p).unwrap_or_default(), want, "{p}");
        }
    }

    #[test]
    fn samples_respect_formats_bounds_and_required_properties() {
        let s = spec();
        let put = s.operations.iter().find(|o| o.id == "putItem").unwrap();
        let schema = put.body.as_ref().unwrap().content[0].1;
        let v = sample(&s, schema, 0).unwrap();
        assert_eq!(v["code"], "AA-0");
        assert_eq!(v["when"], "2026-01-01T00:00:00Z");
        assert!(v.get("size").is_none(), "only required properties");
        let get = s.operations.iter().find(|o| o.id == "getItem").unwrap();
        let id = get.params.iter().find(|p| p.name == "id").unwrap();
        assert_eq!(sample(&s, id.schema, 0).unwrap(), json!(10));
        let tag = get.params.iter().find(|p| p.name == "tag").unwrap();
        assert_eq!(sample(&s, tag.schema, 0).unwrap(), json!("red"));
    }

    #[test]
    fn candidates_cover_the_negative_classes() {
        let s = spec();
        let get = s.operations.iter().find(|o| o.id == "getItem").unwrap();
        let (c, why) = candidates(&s, get, "api.example.com");
        assert!(why.is_none());
        assert!(c[0].positive);
        assert_eq!(c[0].request.target, "/base/items/10?tag=red");
        assert_eq!(c[0].request.header("x-api-key"), Some("example-key"));
        let titles: Vec<&str> = c.iter().skip(1).map(|c| c.title.as_str()).collect();
        assert_eq!(
            titles,
            vec![
                "undefined method DELETE",
                "required query parameter tag missing",
                "path parameter id of the wrong type",
                "undefined query parameter",
                "credentials missing"
            ]
        );
        let missing = &c[2].request;
        assert_eq!(missing.target, "/base/items/10");
        assert!(c[5].request.header("x-api-key").is_none());

        let put = s.operations.iter().find(|o| o.id == "putItem").unwrap();
        let (c, _) = candidates(&s, put, "api.example.com");
        let titles: Vec<&str> = c.iter().map(|c| c.title.as_str()).collect();
        assert!(
            titles.contains(&"body without required property code"),
            "{titles:?}"
        );
        assert!(titles.contains(&"undeclared content type"));
        assert!(titles.contains(&"required body missing"));
        assert!(titles.contains(&"undefined method DELETE"));
        let body = &c[0].request;
        assert_eq!(body.header("content-type"), Some("application/json"));
        assert!(!body.body.is_empty());
    }
}
