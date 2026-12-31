//! Document walk: version dispatch, servers, security, paths, operations, parameters and
//! request bodies. Schemas are in [`crate::schema`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use fastwaf_core::diag::codes;
use fastwaf_core::{Diagnostic, Digest, ImportError, MediaRange, Mode};
use fastwaf_ir::plugins::{ResponseEntryIr, ResponseModelIr};
use fastwaf_ir::{
    ApiLimits, ApiSpec, FastwafExt, Method, OPERATION_EXTENSIONS, ObjectC, Operation, Param,
    ParamIn, PatternId, RequestBodyIr, Schema, SchemaId, SchemaNode, SecurityReq, SecuritySchemeIr,
    ServerBinding, SpecVersion, Style, TypeSet, VALUE_EXTENSIONS,
};
use serde_json::{Map, Value};

use crate::pattern::PatternInfo;
use crate::pointer::{self, RefTarget, push};
use crate::{ImportOptions, ImportStats, Imported, source_label};

/// A budget was exceeded; the error diagnostic is already recorded.
#[derive(Debug)]
pub(crate) struct Fatal;

pub(crate) struct Diags {
    list: Vec<Diagnostic>,
    max: usize,
    suppressed: usize,
    has_error: bool,
    source: String,
}

impl Diags {
    fn new(source: String, max: usize) -> Self {
        Diags {
            list: Vec::new(),
            max,
            suppressed: 0,
            has_error: false,
            source,
        }
    }

    pub(crate) fn push(&mut self, d: Diagnostic) {
        if d.is_error() {
            self.has_error = true;
        }
        if self.list.len() < self.max {
            let d = if d.source.is_none() {
                d.with_source(self.source.clone())
            } else {
                d
            };
            self.list.push(d);
        } else {
            self.suppressed += 1;
        }
    }

    pub(crate) fn warn(&mut self, code: &'static str, pointer: &str, message: impl Into<String>) {
        self.push(Diagnostic::warning(code, message).with_pointer(pointer));
    }

    pub(crate) fn error(&mut self, code: &'static str, pointer: &str, message: impl Into<String>) {
        self.push(Diagnostic::error(code, message).with_pointer(pointer));
    }

    fn finish(mut self) -> (Vec<Diagnostic>, bool, usize) {
        if self.suppressed > 0 {
            let n = self.suppressed;
            self.list.push(
                Diagnostic::warning(
                    codes::SPEC_INVALID,
                    format!("{n} further diagnostics suppressed"),
                )
                .with_source(self.source.clone()),
            );
        }
        (self.list, self.has_error, self.suppressed)
    }
}

/// The import state of one document.
pub(crate) struct Ctx<'a> {
    pub(crate) root: &'a Value,
    pub(crate) version: SpecVersion,
    pub(crate) opts: &'a ImportOptions,
    pub(crate) diags: Diags,
    pub(crate) schemas: Vec<SchemaNode>,
    pub(crate) ref_ids: HashMap<String, SchemaId>,
    pub(crate) pending: VecDeque<(SchemaId, String)>,
    pub(crate) patterns: Vec<String>,
    pub(crate) pattern_info: Vec<PatternInfo>,
    pub(crate) pattern_by_source: HashMap<String, Option<PatternId>>,
    pub(crate) pattern_by_translation: HashMap<String, PatternId>,
    pub(crate) true_id: Option<SchemaId>,
    pub(crate) stats: ImportStats,
    /// Set while the response side is imported: the documented responses by operation id.
    pub(crate) responses: Option<BTreeMap<String, Vec<ResponseEntryIr>>>,
}

impl<'a> Ctx<'a> {
    /// A lossy problem: error in strict mode, warning otherwise.
    pub(crate) fn lossy(&mut self, code: &'static str, pointer: &str, message: impl Into<String>) {
        if self.opts.strict {
            self.diags.error(code, pointer, message);
        } else {
            self.diags.warn(code, pointer, message);
        }
    }

    /// Follows a chain of references starting at `value` (located at `pointer`) while
    /// `is_link` says the current object is a pure reference. Returns the first non-link value
    /// and its canonical pointer, or `None` after recording a diagnostic.
    pub(crate) fn follow<'v>(
        &mut self,
        value: &'v Value,
        pointer: &str,
        is_link: impl Fn(&Ctx<'a>, &Value) -> bool,
    ) -> Option<(&'v Value, String)>
    where
        'a: 'v,
    {
        let mut cur: &'v Value = value;
        let mut cur_ptr = pointer.to_owned();
        let mut seen: Vec<String> = Vec::new();
        let mut hops = 0_usize;
        loop {
            if !is_link(self, cur) {
                return Some((cur, cur_ptr));
            }
            let ref_ptr = push(&cur_ptr, "$ref");
            let Some(reference) = cur.get("$ref").and_then(Value::as_str) else {
                self.diags
                    .warn(codes::SPEC_INVALID, &ref_ptr, "$ref must be a string");
                return None;
            };
            if hops >= self.opts.limits.max_ref_chain {
                self.diags.error(
                    codes::SPEC_REF_CYCLE,
                    &ref_ptr,
                    format!("$ref chain longer than {}", self.opts.limits.max_ref_chain),
                );
                return None;
            }
            hops += 1;
            let tokens = match pointer::parse_ref(reference) {
                RefTarget::Local(t) => t,
                RefTarget::Remote => {
                    self.stats.remote_refs += 1;
                    self.lossy(
                        codes::SPEC_REMOTE_REF,
                        &ref_ptr,
                        "remote $ref is not resolved by the importer; treated as accept-all",
                    );
                    return None;
                }
                RefTarget::Invalid(why) => {
                    self.lossy(codes::SPEC_REF_UNRESOLVED, &ref_ptr, why);
                    return None;
                }
            };
            let canon = pointer::canonical(&tokens);
            if seen.contains(&canon) {
                self.diags.error(
                    codes::SPEC_REF_CYCLE,
                    &ref_ptr,
                    "$ref cycle without content",
                );
                return None;
            }
            let root: &'a Value = self.root;
            let Some(target) = pointer::resolve(root, &tokens) else {
                self.lossy(
                    codes::SPEC_REF_UNRESOLVED,
                    &ref_ptr,
                    "$ref does not resolve in this document",
                );
                return None;
            };
            seen.push(canon.clone());
            cur = target;
            cur_ptr = canon;
        }
    }

    /// Resolves a non-schema object that may be a Reference Object.
    fn deref<'v>(&mut self, value: &'v Value, pointer: &str) -> Option<(&'v Value, String)>
    where
        'a: 'v,
    {
        self.follow(value, pointer, |_, v| v.get("$ref").is_some())
    }
}

fn is_ext(key: &str) -> bool {
    key.starts_with("x-")
}

/// Map entries sorted by key bytes, independent of `serde_json` map ordering features.
pub(crate) fn sorted(map: &Map<String, Value>) -> Vec<(&String, &Value)> {
    let mut v: Vec<(&String, &Value)> = map.iter().collect();
    v.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    v
}

pub(crate) fn detect_version(root: &Value) -> Result<SpecVersion, Diagnostic> {
    let Some(map) = root.as_object() else {
        return Err(
            Diagnostic::error(codes::SPEC_INVALID, "document root is not an object")
                .with_pointer(""),
        );
    };
    if let Some(s) = map.get("swagger") {
        return match s.as_str() {
            Some("2.0") => Ok(SpecVersion::Swagger20),
            _ => Err(
                Diagnostic::error(codes::SPEC_UNSUPPORTED_VERSION, "swagger must be \"2.0\"")
                    .with_pointer("/swagger"),
            ),
        };
    }
    let Some(v) = map.get("openapi") else {
        return Err(Diagnostic::error(
            codes::SPEC_UNSUPPORTED_VERSION,
            "neither swagger nor openapi is present",
        )
        .with_pointer(""));
    };
    let s = v.as_str().unwrap_or("");
    let minor =
        |prefix: &str| s == prefix || s.strip_prefix(prefix).is_some_and(|r| r.starts_with('.'));
    if minor("3.0") {
        Ok(SpecVersion::Oas30)
    } else if minor("3.1") {
        Ok(SpecVersion::Oas31)
    } else {
        Err(Diagnostic::error(
            codes::SPEC_UNSUPPORTED_VERSION,
            "openapi must be 3.0.x or 3.1.x",
        )
        .with_pointer("/openapi"))
    }
}

pub(crate) fn run(
    root: &Value,
    source_digest: Digest,
    opts: &ImportOptions,
) -> Result<Imported, ImportError> {
    run_side(root, source_digest, opts, false).map(|(imported, _)| imported)
}

/// The response side: the same walk, with the documented responses instead of the parameters
/// and request bodies, so operation ids are the ones [`run`] gives.
pub(crate) fn run_responses(
    root: &Value,
    opts: &ImportOptions,
) -> Result<(ResponseModelIr, Vec<Diagnostic>), ImportError> {
    let (imported, operations) = run_side(root, Digest::sha256(b""), opts, true)?;
    Ok((
        ResponseModelIr {
            schemas: imported.spec.schemas,
            patterns: imported.spec.patterns,
            operations,
        },
        imported.diagnostics,
    ))
}

type Responses = BTreeMap<String, Vec<ResponseEntryIr>>;

fn run_side(
    root: &Value,
    source_digest: Digest,
    opts: &ImportOptions,
    responses: bool,
) -> Result<(Imported, Responses), ImportError> {
    let source = source_label(&opts.name);
    let version = detect_version(root)
        .map_err(|d| ImportError::from_diagnostic(d.with_source(source.clone())))?;
    let mut cx = Ctx {
        root,
        version,
        opts,
        diags: Diags::new(source, opts.limits.max_diagnostics.max(1)),
        schemas: Vec::new(),
        ref_ids: HashMap::new(),
        pending: VecDeque::new(),
        patterns: Vec::new(),
        pattern_info: Vec::new(),
        pattern_by_source: HashMap::new(),
        pattern_by_translation: HashMap::new(),
        true_id: None,
        stats: ImportStats::default(),
        responses: responses.then(BTreeMap::new),
    };
    match build(&mut cx, source_digest) {
        Ok(spec) => {
            let Ctx {
                diags,
                pattern_info,
                mut stats,
                responses,
                ..
            } = cx;
            let (diagnostics, has_error, suppressed) = diags.finish();
            stats.suppressed_diagnostics = suppressed;
            if has_error {
                return Err(ImportError { diagnostics });
            }
            Ok((
                Imported {
                    spec,
                    pattern_info,
                    diagnostics,
                    stats,
                },
                responses.unwrap_or_default(),
            ))
        }
        Err(Fatal) => {
            let (diagnostics, _, _) = cx.diags.finish();
            Err(ImportError { diagnostics })
        }
    }
}

fn build(cx: &mut Ctx<'_>, source_digest: Digest) -> Result<ApiSpec, Fatal> {
    let root = cx.root.as_object().ok_or(Fatal)?;
    check_ext_keys(cx, root, "", ExtScope::Root);
    let (security_schemes, scheme_names) = security_schemes(cx);
    let servers = servers(cx);
    let root_security = match root.get("security") {
        Some(v) => security_reqs(cx, v, "/security", &scheme_names),
        None => Vec::new(),
    };
    let operations = paths(cx, &root_security, &scheme_names)?;
    cx.drain_pending()?;
    cx.post_passes();

    cx.stats.operations = operations.len();
    cx.stats.schemas = cx.schemas.len();
    cx.stats.patterns = cx.patterns.len();
    cx.stats.skip_signatures += cx
        .schemas
        .iter()
        .filter(|n| matches!(n, SchemaNode::Schema(s) if s.skip_signatures))
        .count();

    let spec = ApiSpec {
        name: cx.opts.name.clone(),
        source_digest,
        version: cx.version,
        servers,
        operations,
        schemas: std::mem::take(&mut cx.schemas),
        patterns: std::mem::take(&mut cx.patterns),
        security_schemes,
    };
    let limits = ApiLimits {
        max_operations: cx.opts.limits.max_operations,
        max_schemas: cx.opts.limits.max_schemas,
        max_pattern_bytes: cx.opts.limits.max_pattern_bytes,
        max_depth: cx.opts.limits.max_depth,
    };
    let model = fastwaf_ir::ApiModel { specs: vec![spec] };
    for d in model.validate_with(&limits) {
        let d = Diagnostic {
            source: Some(source_label(&cx.opts.name)),
            ..d
        };
        cx.diags.push(d);
    }
    let mut specs = model.specs;
    specs.pop().ok_or(Fatal)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtScope {
    Root,
    PathItem,
    Operation,
    Schema,
    Parameter,
}

#[derive(Default, Clone)]
pub(crate) struct ExtRaw {
    pub(crate) mode: Option<Mode>,
    pub(crate) max_body: Option<u64>,
    pub(crate) skip_signatures: Option<bool>,
    pub(crate) rate_limit: Option<String>,
    pub(crate) sensitive: Option<bool>,
}

impl ExtRaw {
    fn over(self, base: &ExtRaw) -> ExtRaw {
        ExtRaw {
            mode: self.mode.or(base.mode),
            max_body: self.max_body.or(base.max_body),
            skip_signatures: self.skip_signatures.or(base.skip_signatures),
            rate_limit: self.rate_limit.or_else(|| base.rate_limit.clone()),
            sensitive: self.sensitive.or(base.sensitive),
        }
    }

    fn into_ir(self) -> FastwafExt {
        FastwafExt {
            mode: self.mode,
            max_body: self.max_body,
            skip_signatures: self.skip_signatures.unwrap_or(false),
            rate_limit: self.rate_limit,
            sensitive: self.sensitive.unwrap_or(false),
        }
    }
}

const MAX_BODY_LIMIT: u64 = 16 * 1024 * 1024;

fn parse_quantity(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    let s = v.as_str()?.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num, suffix) = s.split_at(split);
    let n: u64 = num.parse().ok()?;
    let mult: u64 = match suffix {
        "" => 1,
        "k" => 1_000,
        "M" => 1_000_000,
        "G" => 1_000_000_000,
        "Ki" => 1 << 10,
        "Mi" => 1 << 20,
        "Gi" => 1 << 30,
        _ => return None,
    };
    n.checked_mul(mult)
}

pub(crate) fn has_fastwaf_ext(map: &Map<String, Value>) -> bool {
    map.keys().any(|k| k.starts_with("x-fastwaf-"))
}

/// Reads the `x-fastwaf-*` keys of an object for a scope; reports unknown and misplaced ones.
pub(crate) fn check_ext_keys(
    cx: &mut Ctx<'_>,
    map: &Map<String, Value>,
    pointer: &str,
    scope: ExtScope,
) -> ExtRaw {
    let mut ext = ExtRaw::default();
    if !has_fastwaf_ext(map) {
        return ext;
    }
    for (key, value) in sorted(map) {
        let Some(name) = key.strip_prefix("x-fastwaf-") else {
            continue;
        };
        let ptr = push(pointer, key);
        let op_level = matches!(scope, ExtScope::PathItem | ExtScope::Operation);
        let value_level = op_level || matches!(scope, ExtScope::Schema | ExtScope::Parameter);
        if !OPERATION_EXTENSIONS.contains(&key.as_str()) {
            cx.diags.warn(
                codes::SPEC_UNKNOWN_EXTENSION,
                &ptr,
                format!("unknown extension {key}"),
            );
            continue;
        }
        let allowed = if VALUE_EXTENSIONS.contains(&key.as_str()) {
            value_level
        } else {
            op_level
        };
        if !allowed {
            cx.diags.warn(
                codes::SPEC_EXTENSION_INVALID,
                &ptr,
                format!("{key} is not allowed here"),
            );
            continue;
        }
        let ok = match name {
            "mode" => {
                ext.mode = match value.as_str() {
                    Some("Monitor") => Some(Mode::Monitor),
                    Some("EnforceKnown") => Some(Mode::EnforceKnown),
                    Some("Strict") => Some(Mode::Strict),
                    _ => None,
                };
                ext.mode.is_some()
            }
            "max-body" => {
                ext.max_body = parse_quantity(value).filter(|n| (1..=MAX_BODY_LIMIT).contains(n));
                ext.max_body.is_some()
            }
            "rate-limit" => {
                ext.rate_limit = value
                    .as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 63)
                    .map(str::to_owned);
                ext.rate_limit.is_some()
            }
            "skip-signatures" => {
                ext.skip_signatures = value.as_bool();
                ext.skip_signatures.is_some()
            }
            "sensitive" => {
                ext.sensitive = value.as_bool();
                ext.sensitive.is_some()
            }
            _ => false,
        };
        if !ok {
            let expected = match name {
                "mode" => "Monitor, EnforceKnown or Strict",
                "max-body" => "a byte count or quantity from 1 to 16Mi",
                "rate-limit" => "a rate limit name of 1-63 characters",
                _ => "a boolean",
            };
            cx.diags.warn(
                codes::SPEC_EXTENSION_INVALID,
                &ptr,
                format!("{key} must be {expected}"),
            );
        }
    }
    ext
}

fn security_schemes(cx: &mut Ctx<'_>) -> (Vec<SecuritySchemeIr>, HashSet<String>) {
    let root = cx.root;
    let (defs, base) = match cx.version {
        SpecVersion::Swagger20 => (
            root.get("securityDefinitions"),
            "/securityDefinitions".to_owned(),
        ),
        _ => (
            root.get("components")
                .and_then(|c| c.get("securitySchemes")),
            "/components/securitySchemes".to_owned(),
        ),
    };
    let mut out = Vec::new();
    let mut names = HashSet::new();
    let Some(defs) = defs else {
        return (out, names);
    };
    let Some(map) = defs.as_object() else {
        cx.diags.warn(
            codes::SPEC_INVALID,
            &base,
            "security schemes must be an object",
        );
        return (out, names);
    };
    for (name, raw) in sorted(map) {
        let ptr = push(&base, name);
        let Some((def, def_ptr)) = cx.deref(raw, &ptr) else {
            continue;
        };
        let kind = def.get("type").and_then(Value::as_str).unwrap_or("");
        let entry = match kind {
            "apiKey" => {
                let location = match def.get("in").and_then(Value::as_str) {
                    Some("header") => Some(ParamIn::Header),
                    Some("query") => Some(ParamIn::Query),
                    Some("cookie") if cx.version != SpecVersion::Swagger20 => Some(ParamIn::Cookie),
                    _ => None,
                };
                let key = def
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                match (location, key) {
                    (Some(location), Some(key)) => Some(SecuritySchemeIr {
                        name: name.clone(),
                        location,
                        key: if location == ParamIn::Header {
                            key.to_ascii_lowercase()
                        } else {
                            key.to_owned()
                        },
                    }),
                    _ => {
                        cx.diags.warn(
                            codes::SPEC_INVALID,
                            &def_ptr,
                            "apiKey scheme needs in and name",
                        );
                        None
                    }
                }
            }
            "http" | "oauth2" | "openIdConnect" | "basic" => Some(SecuritySchemeIr {
                name: name.clone(),
                location: ParamIn::Header,
                key: "authorization".to_owned(),
            }),
            "mutualTLS" => {
                cx.diags.warn(
                    codes::SPEC_UNSUPPORTED,
                    &def_ptr,
                    "mutualTLS has no presence check; requirements on it are dropped",
                );
                None
            }
            _ => {
                cx.diags.warn(
                    codes::SPEC_INVALID,
                    &def_ptr,
                    "unknown security scheme type",
                );
                None
            }
        };
        if let Some(e) = entry {
            names.insert(e.name.clone());
            out.push(e);
        }
    }
    (out, names)
}

fn security_reqs(
    cx: &mut Ctx<'_>,
    value: &Value,
    pointer: &str,
    known: &HashSet<String>,
) -> Vec<Vec<SecurityReq>> {
    let Some(items) = value.as_array() else {
        cx.diags
            .warn(codes::SPEC_INVALID, pointer, "security must be an array");
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let ptr = push(pointer, &i.to_string());
        let Some(map) = item.as_object() else {
            cx.diags.warn(
                codes::SPEC_INVALID,
                &ptr,
                "security requirement must be an object",
            );
            continue;
        };
        let mut all = Vec::new();
        let mut undefined = false;
        for (name, _) in sorted(map) {
            if known.contains(name.as_str()) {
                all.push(SecurityReq {
                    scheme: name.clone(),
                });
            } else if !scheme_defined(cx, name) {
                undefined = true;
                cx.diags.warn(
                    codes::SPEC_INVALID,
                    &push(&ptr, name),
                    "undefined security scheme; this alternative is dropped",
                );
            }
        }
        if !undefined {
            out.push(all);
        }
    }
    out
}

fn scheme_defined(cx: &Ctx<'_>, name: &str) -> bool {
    let defs = match cx.version {
        SpecVersion::Swagger20 => cx.root.get("securityDefinitions"),
        _ => cx
            .root
            .get("components")
            .and_then(|c| c.get("securitySchemes")),
    };
    defs.and_then(|d| d.get(name)).is_some()
}

fn split_host(host: &str) -> String {
    let host = host.trim();
    let no_port = if let Some(rest) = host.strip_prefix('[') {
        match rest.find(']') {
            Some(i) => &host[..i + 2],
            None => host,
        }
    } else {
        match host.rfind(':') {
            Some(i) if host[i + 1..].bytes().all(|b| b.is_ascii_digit()) => &host[..i],
            _ => host,
        }
    };
    no_port.to_ascii_lowercase()
}

fn normalize_base_path(p: &str) -> String {
    let mut s = if p.starts_with('/') {
        p.to_owned()
    } else {
        format!("/{p}")
    };
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    s
}

#[derive(Default)]
struct ServerAcc {
    hosts: BTreeSet<String>,
    any_host: bool,
}

const MAX_SERVER_EXPANSIONS: usize = 64;

fn servers(cx: &mut Ctx<'_>) -> Vec<ServerBinding> {
    let mut acc: BTreeMap<String, ServerAcc> = BTreeMap::new();
    let root = cx.root;
    match cx.version {
        SpecVersion::Swagger20 => {
            let host = match root.get("host") {
                Some(Value::String(h)) if !h.is_empty() => Some(split_host(h)),
                Some(Value::String(_)) | None => None,
                Some(_) => {
                    cx.diags
                        .warn(codes::SPEC_INVALID, "/host", "host must be a string");
                    None
                }
            };
            let base = root.get("basePath").and_then(Value::as_str).unwrap_or("/");
            let e = acc.entry(normalize_base_path(base)).or_default();
            match host {
                Some(h) => {
                    e.hosts.insert(h);
                }
                None => e.any_host = true,
            }
        }
        _ => {
            let list = match root.get("servers") {
                Some(Value::Array(items)) if !items.is_empty() => items.as_slice(),
                Some(Value::Array(_)) | None => &[],
                Some(_) => {
                    cx.diags
                        .warn(codes::SPEC_INVALID, "/servers", "servers must be an array");
                    &[]
                }
            };
            if list.is_empty() {
                acc.entry("/".to_owned()).or_default().any_host = true;
            }
            for (i, server) in list.iter().enumerate() {
                let ptr = format!("/servers/{i}");
                server_entry(cx, server, &ptr, &mut acc);
            }
        }
    }
    if let Some(bp) = &cx.opts.base_path {
        let mut merged = ServerAcc::default();
        for (_, a) in std::mem::take(&mut acc) {
            merged.any_host |= a.any_host;
            merged.hosts.extend(a.hosts);
        }
        acc.insert(normalize_base_path(bp), merged);
    }
    acc.into_iter()
        .map(|(base_path, a)| ServerBinding {
            hosts: if a.any_host {
                Vec::new()
            } else {
                a.hosts.into_iter().collect()
            },
            base_path,
            match_hosts: cx.opts.match_hosts,
        })
        .collect()
}

enum Piece {
    Lit(String),
    Var(String),
}

fn server_entry(
    cx: &mut Ctx<'_>,
    server: &Value,
    ptr: &str,
    acc: &mut BTreeMap<String, ServerAcc>,
) {
    let Some(url) = server.get("url").and_then(Value::as_str) else {
        cx.diags
            .warn(codes::SPEC_INVALID, ptr, "server url must be a string");
        return;
    };
    let vars = server.get("variables").and_then(Value::as_object);
    let mut pieces = Vec::new();
    let mut rest = url;
    while let Some(open) = rest.find('{') {
        let Some(close) = rest[open..].find('}') else {
            cx.diags.warn(
                codes::ROUTE_SERVER_VARIABLE,
                ptr,
                "unbalanced { in server url",
            );
            return;
        };
        pieces.push(Piece::Lit(rest[..open].to_owned()));
        pieces.push(Piece::Var(rest[open + 1..open + close].to_owned()));
        rest = &rest[open + close + 1..];
    }
    pieces.push(Piece::Lit(rest.to_owned()));

    let mut choices: Vec<(String, Option<Vec<String>>)> = Vec::new();
    for p in &pieces {
        if let Piece::Var(name) = p {
            if choices.iter().any(|(n, _)| n == name) {
                continue;
            }
            let def = vars.and_then(|v| v.get(name));
            let values = def
                .and_then(|d| d.get("enum"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .filter(|v| !v.is_empty());
            if def.is_none() {
                cx.diags.warn(
                    codes::ROUTE_SERVER_VARIABLE,
                    ptr,
                    format!("server variable {name} is not declared"),
                );
            }
            choices.push((name.clone(), values));
        }
    }
    let mut combos = 1_usize;
    for (_, v) in &choices {
        if let Some(v) = v {
            combos = combos.saturating_mul(v.len());
        }
    }
    if combos > MAX_SERVER_EXPANSIONS {
        cx.diags.warn(
            codes::ROUTE_SERVER_VARIABLE,
            ptr,
            format!("more than {MAX_SERVER_EXPANSIONS} server variable combinations; variables kept as wildcards"),
        );
        for c in &mut choices {
            c.1 = None;
        }
    }
    let mut assignments: Vec<HashMap<String, String>> = vec![HashMap::new()];
    for (name, values) in &choices {
        if let Some(values) = values {
            let mut next = Vec::new();
            for a in &assignments {
                for v in values {
                    let mut a = a.clone();
                    a.insert(name.clone(), v.clone());
                    next.push(a);
                }
            }
            assignments = next;
        }
    }
    for a in assignments {
        let mut text = String::new();
        for p in &pieces {
            match p {
                Piece::Lit(s) => text.push_str(s),
                Piece::Var(n) => match a.get(n) {
                    Some(v) => text.push_str(v),
                    None => {
                        text.push('\u{0}');
                        text.push_str(n);
                        text.push('\u{1}');
                    }
                },
            }
        }
        let (host, path) = split_url(&text);
        let host = host.and_then(|h| host_pattern(cx, ptr, &h));
        let path = path_pattern(cx, ptr, &path);
        let e = acc.entry(path).or_default();
        match host {
            Some(h) => {
                e.hosts.insert(h);
            }
            None => e.any_host = true,
        }
    }
}

fn split_url(text: &str) -> (Option<String>, String) {
    let after_scheme = match text.find("://") {
        Some(i) => Some(&text[i + 3..]),
        None => text.strip_prefix("//"),
    };
    match after_scheme {
        Some(rest) => {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let path = &rest[end..];
            let path = path.split(['?', '#']).next().unwrap_or("");
            (Some(rest[..end].to_owned()), path.to_owned())
        }
        None => (None, text.split(['?', '#']).next().unwrap_or("").to_owned()),
    }
}

fn host_pattern(cx: &mut Ctx<'_>, ptr: &str, host: &str) -> Option<String> {
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = split_host(host);
    if host.is_empty() {
        return None;
    }
    if !host.contains('\u{0}') {
        return Some(host);
    }
    if let Some((first, rest)) = host.split_once('.')
        && first.starts_with('\u{0}')
        && first.ends_with('\u{1}')
        && first.matches('\u{0}').count() == 1
        && !rest.contains('\u{0}')
    {
        return Some(format!("*.{rest}"));
    }
    cx.diags.warn(
        codes::ROUTE_SERVER_VARIABLE,
        ptr,
        "server variable in the host is not a whole leftmost label; host not bound",
    );
    None
}

fn path_pattern(cx: &mut Ctx<'_>, ptr: &str, path: &str) -> String {
    let mut out = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        if !seg.contains('\u{0}') {
            out.push('/');
            out.push_str(seg);
            continue;
        }
        if seg.starts_with('\u{0}') && seg.ends_with('\u{1}') && seg.matches('\u{0}').count() == 1 {
            out.push_str("/{");
            out.push_str(&seg[1..seg.len() - 1]);
            out.push('}');
            continue;
        }
        cx.diags.warn(
            codes::ROUTE_SERVER_VARIABLE,
            ptr,
            "server variable inside a path segment; base path cut before it",
        );
        break;
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

const METHODS: [(&str, Method); 8] = [
    ("get", Method::Get),
    ("put", Method::Put),
    ("post", Method::Post),
    ("delete", Method::Delete),
    ("options", Method::Options),
    ("head", Method::Head),
    ("patch", Method::Patch),
    ("trace", Method::Trace),
];

/// Parses a path template; returns the parameter names, or `None` when malformed.
fn template_params(template: &str) -> Option<Vec<String>> {
    let mut names = Vec::new();
    let mut chars = template.chars();
    while let Some(c) = chars.next() {
        match c {
            '{' => {
                let mut name = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some('{') | Some('/') | None => return None,
                        Some(c) => name.push(c),
                    }
                }
                if name.is_empty() || name.starts_with('*') || names.contains(&name) {
                    return None;
                }
                names.push(name);
            }
            '}' => return None,
            _ => {}
        }
    }
    Some(names)
}

fn paths(
    cx: &mut Ctx<'_>,
    root_security: &[Vec<SecurityReq>],
    schemes: &HashSet<String>,
) -> Result<Vec<Operation>, Fatal> {
    let root = cx.root;
    let mut out = Vec::new();
    let Some(paths) = root.get("paths") else {
        if cx.version != SpecVersion::Oas31 {
            cx.diags
                .warn(codes::SPEC_INVALID, "/paths", "paths is missing");
        }
        return Ok(out);
    };
    let Some(paths) = paths.as_object() else {
        cx.diags
            .warn(codes::SPEC_INVALID, "/paths", "paths must be an object");
        return Ok(out);
    };
    let mut ids: HashSet<String> = HashSet::new();
    for (template, raw_item) in sorted(paths) {
        let ptr = push("/paths", template);
        if is_ext(template) {
            continue;
        }
        if !template.starts_with('/') {
            cx.diags
                .warn(codes::SPEC_INVALID, &ptr, "path must start with /");
            continue;
        }
        let Some(names) = template_params(template) else {
            cx.diags.warn(
                codes::SPEC_INVALID,
                &ptr,
                "malformed path template; path skipped",
            );
            continue;
        };
        let Some((item, item_ptr)) = cx.deref(raw_item, &ptr) else {
            continue;
        };
        let Some(item_map) = item.as_object() else {
            cx.diags.warn(
                codes::SPEC_INVALID,
                &item_ptr,
                "path item must be an object",
            );
            continue;
        };
        let path_ext = check_ext_keys(cx, item_map, &item_ptr, ExtScope::PathItem);
        if item_map.contains_key("servers") {
            cx.diags.warn(
                codes::SPEC_UNSUPPORTED,
                &push(&item_ptr, "servers"),
                "path-level servers are ignored",
            );
        }
        let path_params = item_map.get("parameters");
        for (key, method) in METHODS {
            let Some(op) = item_map.get(key) else {
                continue;
            };
            let op_ptr = push(&item_ptr, key);
            cx.stats.operations += 1;
            if cx.stats.operations > cx.opts.limits.max_operations {
                cx.diags.error(
                    codes::SPEC_OPERATIONS,
                    &op_ptr,
                    format!("more than {} operations", cx.opts.limits.max_operations),
                );
                return Err(Fatal);
            }
            let Some(op_map) = op.as_object() else {
                cx.diags
                    .warn(codes::SPEC_INVALID, &op_ptr, "operation must be an object");
                continue;
            };
            let input = OpInput {
                template,
                names: &names,
                method,
                op: op_map,
                op_ptr: &op_ptr,
                path_params: path_params.map(|p| (p, push(&item_ptr, "parameters"))),
                path_ext: &path_ext,
                root_security,
                schemes,
            };
            let operation = operation(cx, input, &mut ids)?;
            out.push(operation);
        }
    }
    Ok(out)
}

struct OpInput<'o> {
    template: &'o str,
    names: &'o [String],
    method: Method,
    op: &'o Map<String, Value>,
    op_ptr: &'o str,
    path_params: Option<(&'o Value, String)>,
    path_ext: &'o ExtRaw,
    root_security: &'o [Vec<SecurityReq>],
    schemes: &'o HashSet<String>,
}

struct RawParam<'v> {
    value: &'v Value,
    ptr: String,
    name: String,
    location: String,
}

fn operation(
    cx: &mut Ctx<'_>,
    input: OpInput<'_>,
    ids: &mut HashSet<String>,
) -> Result<Operation, Fatal> {
    let fallback_id = format!("{} {}", input.method.as_str(), input.template);
    let id = match input.op.get("operationId") {
        Some(Value::String(s)) if !s.is_empty() => {
            if ids.contains(s) {
                cx.diags.warn(
                    codes::SPEC_INVALID,
                    &push(input.op_ptr, "operationId"),
                    "duplicate operationId; using METHOD template",
                );
                fallback_id.clone()
            } else {
                s.clone()
            }
        }
        _ => fallback_id.clone(),
    };
    ids.insert(id.clone());
    let ext = check_ext_keys(cx, input.op, input.op_ptr, ExtScope::Operation).over(input.path_ext);
    if ext.skip_signatures == Some(true) {
        cx.stats.skip_signatures += 1;
    }
    if input.op.contains_key("servers") {
        cx.diags.warn(
            codes::SPEC_UNSUPPORTED,
            &push(input.op_ptr, "servers"),
            "operation-level servers are ignored",
        );
    }

    if cx.responses.is_some() {
        let found = responses(cx, input.op, input.op_ptr)?;
        if let Some(all) = cx.responses.as_mut() {
            all.insert(id.clone(), found);
        }
        return Ok(Operation {
            id,
            method: input.method,
            template: input.template.to_owned(),
            params: Vec::new(),
            body: None,
            security: Vec::new(),
            ext: ext.into_ir(),
        });
    }

    let mut merged: BTreeMap<(String, String), RawParam<'_>> = BTreeMap::new();
    let path_list = input.path_params.as_ref().map(|(v, p)| (*v, p.clone()));
    let op_list = input
        .op
        .get("parameters")
        .map(|v| (v, push(input.op_ptr, "parameters")));
    for (list, base) in [path_list, op_list].into_iter().flatten() {
        let Some(items) = list.as_array() else {
            cx.diags
                .warn(codes::SPEC_INVALID, &base, "parameters must be an array");
            continue;
        };
        for (i, raw) in items.iter().enumerate() {
            let ptr = push(&base, &i.to_string());
            let Some((value, vptr)) = cx.deref(raw, &ptr) else {
                continue;
            };
            let name = value.get("name").and_then(Value::as_str);
            let location = value.get("in").and_then(Value::as_str);
            let (Some(name), Some(location)) = (name, location) else {
                cx.diags
                    .warn(codes::SPEC_INVALID, &vptr, "parameter needs name and in");
                continue;
            };
            let key_name = if location == "header" {
                name.to_ascii_lowercase()
            } else {
                name.to_owned()
            };
            merged.insert(
                (location.to_owned(), key_name.clone()),
                RawParam {
                    value,
                    ptr: vptr,
                    name: key_name,
                    location: location.to_owned(),
                },
            );
        }
    }

    let consumes = consumes(cx, input.op, input.op_ptr);
    let mut ordered: Vec<RawParam<'_>> = merged.into_values().collect();
    ordered.sort_by(|a, b| {
        (loc_rank(&a.location), a.name.as_bytes()).cmp(&(loc_rank(&b.location), b.name.as_bytes()))
    });
    let mut params = Vec::new();
    let mut body_param: Option<RawParam<'_>> = None;
    let mut form_params: Vec<RawParam<'_>> = Vec::new();
    for p in ordered {
        match p.location.as_str() {
            "body" if cx.version == SpecVersion::Swagger20 => {
                if body_param.is_some() {
                    cx.diags
                        .warn(codes::SPEC_INVALID, &p.ptr, "more than one body parameter");
                } else {
                    body_param = Some(p);
                }
            }
            "formData" if cx.version == SpecVersion::Swagger20 => form_params.push(p),
            _ => {
                if let Some(param) = parameter(cx, &p)? {
                    params.push(param);
                }
            }
        }
    }

    let declared: HashSet<&str> = params
        .iter()
        .filter(|p| p.location == ParamIn::Path)
        .map(|p| p.name.as_str())
        .collect();
    let undeclared: Vec<String> = input
        .names
        .iter()
        .filter(|n| !declared.contains(n.as_str()))
        .cloned()
        .collect();
    let stray: Vec<String> = params
        .iter()
        .filter(|p| p.location == ParamIn::Path && !input.names.contains(&p.name))
        .map(|p| p.name.clone())
        .collect();
    for name in &stray {
        cx.diags.warn(
            codes::SPEC_INVALID,
            input.op_ptr,
            format!("path parameter {name} is not in the template; dropped"),
        );
    }
    params.retain(|p| p.location != ParamIn::Path || input.names.contains(&p.name));
    for name in undeclared {
        cx.diags.warn(
            codes::SPEC_INVALID,
            input.op_ptr,
            format!("path parameter {name} is not declared; accepting any value"),
        );
        let schema = cx.true_id()?;
        params.push(Param {
            name,
            location: ParamIn::Path,
            required: true,
            style: Style::Simple,
            explode: false,
            schema,
            allow_empty: false,
            allow_reserved: false,
        });
        params.sort_by(|a, b| {
            (param_rank(a.location), a.name.as_bytes())
                .cmp(&(param_rank(b.location), b.name.as_bytes()))
        });
    }

    let body = if cx.version == SpecVersion::Swagger20 {
        swagger_body(cx, body_param, form_params, &consumes)?
    } else {
        match input.op.get("requestBody") {
            Some(rb) => request_body(cx, rb, &push(input.op_ptr, "requestBody"))?,
            None => None,
        }
    };

    let security = match input.op.get("security") {
        Some(v) => security_reqs(cx, v, &push(input.op_ptr, "security"), input.schemes),
        None => input.root_security.to_vec(),
    };

    Ok(Operation {
        id,
        method: input.method,
        template: input.template.to_owned(),
        params,
        body,
        security,
        ext: ext.into_ir(),
    })
}

fn loc_rank(location: &str) -> u8 {
    match location {
        "path" => 0,
        "query" => 1,
        "header" => 2,
        "cookie" => 3,
        "formData" => 4,
        "body" => 5,
        _ => 6,
    }
}

fn param_rank(p: ParamIn) -> u8 {
    match p {
        ParamIn::Path => 0,
        ParamIn::Query => 1,
        ParamIn::Header => 2,
        ParamIn::Cookie => 3,
    }
}

fn consumes(cx: &mut Ctx<'_>, op: &Map<String, Value>, op_ptr: &str) -> Vec<MediaRange> {
    if cx.version != SpecVersion::Swagger20 {
        return Vec::new();
    }
    let (list, ptr) = match op.get("consumes") {
        Some(v) => (Some(v), push(op_ptr, "consumes")),
        None => (cx.root.get("consumes"), "/consumes".to_owned()),
    };
    let mut out: Vec<MediaRange> = Vec::new();
    if let Some(list) = list {
        let Some(items) = list.as_array() else {
            cx.diags
                .warn(codes::SPEC_INVALID, &ptr, "consumes must be an array");
            return out;
        };
        for (i, item) in items.iter().enumerate() {
            match item.as_str().map(MediaRange::parse) {
                Some(Ok(m)) => {
                    if !out.contains(&m) {
                        out.push(m);
                    }
                }
                _ => cx.diags.warn(
                    codes::SPEC_INVALID,
                    &push(&ptr, &i.to_string()),
                    "invalid media range",
                ),
            }
        }
    }
    out.sort_by_key(ToString::to_string);
    out
}

fn style_of(name: &str) -> Option<Style> {
    Some(match name {
        "matrix" => Style::Matrix,
        "label" => Style::Label,
        "form" => Style::Form,
        "simple" => Style::Simple,
        "spaceDelimited" => Style::SpaceDelimited,
        "pipeDelimited" => Style::PipeDelimited,
        "deepObject" => Style::DeepObject,
        _ => return None,
    })
}

fn default_style(location: ParamIn) -> Style {
    match location {
        ParamIn::Path | ParamIn::Header => Style::Simple,
        ParamIn::Query | ParamIn::Cookie => Style::Form,
    }
}

fn style_allowed(location: ParamIn, style: Style) -> bool {
    match location {
        ParamIn::Path => matches!(style, Style::Matrix | Style::Label | Style::Simple),
        ParamIn::Query => matches!(
            style,
            Style::Form | Style::SpaceDelimited | Style::PipeDelimited | Style::DeepObject
        ),
        ParamIn::Header => style == Style::Simple,
        ParamIn::Cookie => style == Style::Form,
    }
}

const SWAGGER_SCHEMA_KEYS: [&str; 16] = [
    "type",
    "format",
    "items",
    "enum",
    "maximum",
    "exclusiveMaximum",
    "minimum",
    "exclusiveMinimum",
    "maxLength",
    "minLength",
    "pattern",
    "maxItems",
    "minItems",
    "uniqueItems",
    "multipleOf",
    "x-nullable",
];

/// The schema-like part of a Swagger 2.0 non-body parameter.
fn swagger_param_schema(value: &Value) -> Value {
    let mut m = Map::new();
    if let Some(src) = value.as_object() {
        for k in SWAGGER_SCHEMA_KEYS {
            if let Some(v) = src.get(k) {
                m.insert(k.to_owned(), v.clone());
            }
        }
    }
    Value::Object(m)
}

fn parameter(cx: &mut Ctx<'_>, p: &RawParam<'_>) -> Result<Option<Param>, Fatal> {
    let location = match p.location.as_str() {
        "path" => ParamIn::Path,
        "query" => ParamIn::Query,
        "header" => ParamIn::Header,
        "cookie" if cx.version != SpecVersion::Swagger20 => ParamIn::Cookie,
        _ => {
            cx.diags.warn(
                codes::SPEC_INVALID,
                &push(&p.ptr, "in"),
                "unknown parameter location; parameter skipped",
            );
            return Ok(None);
        }
    };
    if location == ParamIn::Header
        && cx.version != SpecVersion::Swagger20
        && matches!(p.name.as_str(), "accept" | "content-type" | "authorization")
    {
        return Ok(None);
    }
    let Some(map) = p.value.as_object() else {
        return Ok(None);
    };
    let mut required = map
        .get("required")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if location == ParamIn::Path && !required {
        cx.diags.warn(
            codes::SPEC_INVALID,
            &push(&p.ptr, "required"),
            "path parameters are always required",
        );
        required = true;
    }
    let allow_empty = map
        .get("allowEmptyValue")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let allow_reserved = map
        .get("allowReserved")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let pext = check_ext_keys(cx, map, &p.ptr, ExtScope::Parameter);
    if location == ParamIn::Path && pext.skip_signatures == Some(true) {
        cx.diags.warn(
            codes::SPEC_EXTENSION_INVALID,
            &push(&p.ptr, "x-fastwaf-skip-signatures"),
            "x-fastwaf-skip-signatures has no effect on a path parameter: signatures inspect the request path as a whole",
        );
    }

    let (style, explode, schema) = if cx.version == SpecVersion::Swagger20 {
        let is_array = map.get("type").and_then(Value::as_str) == Some("array");
        let (style, explode) = if is_array {
            let cf = map
                .get("collectionFormat")
                .and_then(Value::as_str)
                .unwrap_or("csv");
            match (cf, location) {
                ("csv", _) => (default_style(location), false),
                ("ssv", ParamIn::Query) => (Style::SpaceDelimited, false),
                ("pipes", ParamIn::Query) => (Style::PipeDelimited, false),
                ("multi", ParamIn::Query) => (Style::Form, true),
                _ => {
                    cx.diags.warn(
                        codes::SPEC_UNSUPPORTED,
                        &push(&p.ptr, "collectionFormat"),
                        "collectionFormat not supported here; using csv",
                    );
                    (default_style(location), false)
                }
            }
        } else {
            let s = default_style(location);
            (s, s == Style::Form)
        };
        let synthetic = swagger_param_schema(p.value);
        let schema = cx.schema(&synthetic, &p.ptr, 0)?;
        (style, explode, schema)
    } else {
        let style = match map.get("style") {
            None => default_style(location),
            Some(v) => match v.as_str().and_then(style_of) {
                Some(s) if style_allowed(location, s) => s,
                _ => {
                    cx.diags.warn(
                        codes::SPEC_INVALID,
                        &push(&p.ptr, "style"),
                        "style not allowed for this location; using the default",
                    );
                    default_style(location)
                }
            },
        };
        let explode = map
            .get("explode")
            .and_then(Value::as_bool)
            .unwrap_or(style == Style::Form);
        let schema = if let Some(s) = map.get("schema") {
            cx.schema(s, &push(&p.ptr, "schema"), 0)?
        } else if let Some(content) = map.get("content").and_then(Value::as_object) {
            let entries = sorted(content);
            if entries.len() != 1 {
                cx.diags.warn(
                    codes::SPEC_INVALID,
                    &push(&p.ptr, "content"),
                    "parameter content must have exactly one entry",
                );
            }
            match entries.first() {
                Some((mt, media)) => match media.get("schema") {
                    Some(s) => {
                        let ptr = push(&push(&push(&p.ptr, "content"), mt), "schema");
                        cx.schema(s, &ptr, 0)?
                    }
                    None => cx.true_id()?,
                },
                None => cx.true_id()?,
            }
        } else {
            cx.diags.warn(
                codes::SPEC_INVALID,
                &p.ptr,
                "parameter without schema or content; accepting any value",
            );
            cx.true_id()?
        };
        (style, explode, schema)
    };
    let schema = cx.wrap_ext(schema, &pext)?;
    Ok(Some(Param {
        name: p.name.clone(),
        location,
        required,
        style,
        explode,
        schema,
        allow_empty,
        allow_reserved,
    }))
}

fn is_form(m: &MediaRange) -> bool {
    m.main_type() == "multipart" && m.subtype() == "form-data"
        || m.main_type() == "application" && m.subtype() == "x-www-form-urlencoded"
}

fn swagger_body(
    cx: &mut Ctx<'_>,
    body: Option<RawParam<'_>>,
    form: Vec<RawParam<'_>>,
    consumes: &[MediaRange],
) -> Result<Option<RequestBodyIr>, Fatal> {
    if let Some(b) = body {
        if !form.is_empty() {
            cx.diags.warn(
                codes::SPEC_INVALID,
                &b.ptr,
                "body and formData parameters together; formData ignored",
            );
        }
        let required = b
            .value
            .get("required")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let schema = match b.value.get("schema") {
            Some(s) => cx.schema(s, &push(&b.ptr, "schema"), 0)?,
            None => {
                cx.diags
                    .warn(codes::SPEC_INVALID, &b.ptr, "body parameter without schema");
                cx.true_id()?
            }
        };
        let mut media: Vec<MediaRange> = consumes.to_vec();
        if media.is_empty() {
            media.push(json_media());
        }
        return Ok(Some(RequestBodyIr {
            required,
            content: media.into_iter().map(|m| (m, schema)).collect(),
        }));
    }
    if form.is_empty() {
        return Ok(None);
    }
    let has_file = form
        .iter()
        .any(|p| p.value.get("type").and_then(Value::as_str) == Some("file"));
    let mut media: Vec<MediaRange> = consumes.iter().filter(|m| is_form(m)).cloned().collect();
    if media.is_empty() {
        let name = if has_file {
            "multipart/form-data"
        } else {
            "application/x-www-form-urlencoded"
        };
        media.extend(MediaRange::parse(name).ok());
    }
    let obj_id = cx.alloc()?;
    let mut object = ObjectC::default();
    let mut any_required = false;
    for p in &form {
        let synthetic = swagger_param_schema(p.value);
        let id = cx.schema(&synthetic, &p.ptr, 0)?;
        let pext = match p.value.as_object() {
            Some(m) => check_ext_keys(cx, m, &p.ptr, ExtScope::Parameter),
            None => ExtRaw::default(),
        };
        let id = cx.wrap_ext(id, &pext)?;
        object.properties.insert(p.name.clone(), id);
        if p.value.get("required").and_then(Value::as_bool) == Some(true) {
            object.required.insert(p.name.clone());
            any_required = true;
        }
    }
    cx.schemas[obj_id.0 as usize] = SchemaNode::Schema(Box::new(Schema {
        types: TypeSet::OBJECT,
        object: Some(object),
        ..Schema::default()
    }));
    Ok(Some(RequestBodyIr {
        required: any_required,
        content: media.into_iter().map(|m| (m, obj_id)).collect(),
    }))
}

fn json_media() -> MediaRange {
    MediaRange::parse("application/json").expect("constant media range parses")
}

fn request_body(cx: &mut Ctx<'_>, raw: &Value, ptr: &str) -> Result<Option<RequestBodyIr>, Fatal> {
    // A body that cannot be read from the document is declared, with any type and content.
    let any = |required| {
        Ok(Some(RequestBodyIr {
            required,
            content: Vec::new(),
        }))
    };
    let Some((rb, rb_ptr)) = cx.deref(raw, ptr) else {
        return any(false);
    };
    let required = rb.get("required").and_then(Value::as_bool).unwrap_or(false);
    let Some(content) = rb.get("content").and_then(Value::as_object) else {
        cx.diags
            .warn(codes::SPEC_INVALID, &rb_ptr, "requestBody needs content");
        return any(required);
    };
    let out = media_content(cx, content, &push(&rb_ptr, "content"))?;
    Ok(Some(RequestBodyIr {
        required,
        content: out,
    }))
}

fn media_content(
    cx: &mut Ctx<'_>,
    content: &Map<String, Value>,
    content_ptr: &str,
) -> Result<Vec<(MediaRange, SchemaId)>, Fatal> {
    let mut out: Vec<(MediaRange, SchemaId)> = Vec::new();
    for (key, media) in sorted(content) {
        let mptr = push(content_ptr, key);
        let Ok(range) = MediaRange::parse(key) else {
            cx.diags
                .warn(codes::SPEC_INVALID, &mptr, "invalid media range; skipped");
            continue;
        };
        if out.iter().any(|(m, _)| *m == range) {
            cx.diags
                .warn(codes::SPEC_INVALID, &mptr, "duplicate media range; skipped");
            continue;
        }
        let schema = match media.get("schema") {
            Some(s) => cx.schema(s, &push(&mptr, "schema"), 0)?,
            None => cx.true_id()?,
        };
        out.push((range, schema));
    }
    Ok(out)
}

/// The documented responses of an operation, by status in key order.
fn responses(
    cx: &mut Ctx<'_>,
    op: &Map<String, Value>,
    op_ptr: &str,
) -> Result<Vec<ResponseEntryIr>, Fatal> {
    let ptr = push(op_ptr, "responses");
    let Some(map) = op.get("responses").and_then(Value::as_object) else {
        cx.diags.warn(
            codes::SPEC_INVALID,
            &ptr,
            "operation documents no responses",
        );
        return Ok(Vec::new());
    };
    let produces: Vec<MediaRange> = if cx.version == SpecVersion::Swagger20 {
        op.get("produces")
            .or_else(|| cx.root.get("produces"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| MediaRange::parse(v.as_str()?).ok())
            .collect()
    } else {
        Vec::new()
    };
    let mut out = Vec::new();
    for (key, raw) in sorted(map) {
        if is_ext(key) {
            continue;
        }
        let rptr = push(&ptr, key);
        let status = key.to_ascii_uppercase();
        let known = key == "default"
            || (status.len() == 3
                && matches!(status.as_bytes()[0], b'1'..=b'5')
                && (status.ends_with("XX") || status.bytes().all(|b| b.is_ascii_digit())));
        if !known {
            cx.diags
                .warn(codes::SPEC_INVALID, &rptr, "not a response status; skipped");
            continue;
        }
        let Some((value, vptr)) = cx.deref(raw, &rptr) else {
            continue;
        };
        let content = if cx.version == SpecVersion::Swagger20 {
            match value.get("schema") {
                Some(s) => {
                    let id = cx.schema(s, &push(&vptr, "schema"), 0)?;
                    let media = if produces.is_empty() {
                        vec![json_media()]
                    } else {
                        produces.clone()
                    };
                    media.into_iter().map(|m| (m, id)).collect()
                }
                None => Vec::new(),
            }
        } else {
            match value.get("content").and_then(Value::as_object) {
                Some(c) => media_content(cx, c, &push(&vptr, "content"))?,
                None => Vec::new(),
            }
        };
        out.push(ResponseEntryIr {
            status: if key == "default" {
                key.clone()
            } else {
                status
            },
            content,
        });
    }
    Ok(out)
}
