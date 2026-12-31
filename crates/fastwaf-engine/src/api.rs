//! Positive model compile output (contract §4.5, FW-R52, FW-R53): route trie per server
//! binding, parameter decoders, body schemas per media range, security presence checks.

use std::collections::HashMap;
use std::sync::Arc;

use fastwaf_core::diag::codes;
use fastwaf_core::{Diagnostic, MediaRange, Mode};
use fastwaf_ir::{ApiModel, Method, ParamIn, Style};
use fastwaf_rules::bounded::BoundedRegex;

use crate::normalize::content_type::range_specificity;
use crate::schema::compile::tbits;
use crate::schema::{CompiledSchemas, PVal, PatternLimits};

/// The compiled positive model of a policy (shared by `ApiModel` digest).
#[derive(Debug)]
pub struct CompiledApi {
    /// Server bindings in match order (host-bound first, then longer base paths first, then
    /// source order).
    pub bindings: Vec<CompiledServer>,
    /// Operations, indexed by the trie.
    pub operations: Vec<CompiledOperation>,
    /// Every compiled schema pattern of every spec (`None` where rejected), in spec order.
    pub patterns: Vec<Option<Arc<BoundedRegex>>>,
    /// Compiled schemas per spec (index = `CompiledOperation::spec`).
    pub specs: Vec<CompiledSchemas>,
}

/// One host set + base path with its route trie.
pub struct CompiledServer {
    /// Lowercase host patterns (`{var}` labels match any one label).
    pub hosts: Vec<String>,
    /// Match the authority against `hosts`.
    pub match_hosts: bool,
    /// Base path without a trailing slash (`/` for none).
    pub base_path: String,
    router: matchit::Router<u32>,
    shapes: Vec<ShapeEntry>,
    shape_index: HashMap<String, u32>,
    /// The templates as [`loose_template`] writes them, with an index into `loose_shapes`.
    loose: matchit::Router<u32>,
    /// The entries of `shapes` with the same loose template, in spec order.
    loose_shapes: Vec<Vec<u32>>,
}

impl std::fmt::Debug for CompiledServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledServer")
            .field("hosts", &self.hosts)
            .field("match_hosts", &self.match_hosts)
            .field("base_path", &self.base_path)
            .field("routes", &self.shapes.len())
            .finish()
    }
}

#[derive(Debug, Default)]
struct ShapeEntry {
    methods: [Option<u32>; 9],
}

fn method_index(m: Method) -> usize {
    Method::ALL.iter().position(|x| *x == m).unwrap_or(0)
}

/// Shape of a parameter value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    Primitive,
    Array,
    Object,
}

/// A compiled parameter decoder.
#[derive(Clone, Debug)]
pub(crate) struct CParam {
    pub name: String,
    pub location: ParamIn,
    pub required: bool,
    pub style: Style,
    pub explode: bool,
    pub node: u32,
    pub shape: Shape,
}

/// One compiled operation.
#[derive(Clone, Debug)]
pub struct CompiledOperation {
    /// `operationId` or `"<METHOD> <template>"`.
    pub id: String,
    /// Method.
    pub method: Method,
    /// Template as in the spec.
    pub template: String,
    /// Spec index in the `ApiModel`.
    pub spec: usize,
    /// `x-fastwaf-mode`.
    pub mode: Option<Mode>,
    /// `x-fastwaf-max-body`.
    pub max_body: Option<u64>,
    /// `x-fastwaf-skip-signatures`.
    pub skip_signatures: bool,
    /// `x-fastwaf-rate-limit`: the name of a policy rate limit.
    pub rate_limit: Option<String>,
    /// `x-fastwaf-sensitive` on the operation: no finding of its requests keeps a payload
    /// snippet.
    pub sensitive: bool,
    pub(crate) params: Vec<CParam>,
    pub(crate) path_names: Vec<String>,
    pub(crate) body: Option<CBody>,
    pub(crate) security: Vec<Vec<Option<(ParamIn, String)>>>,
    pub(crate) query_any_name: bool,
}

/// Request body: required flag and a schema per declared media range.
#[derive(Clone, Debug)]
pub(crate) struct CBody {
    pub required: bool,
    pub content: Vec<(MediaRange, u32)>,
}

impl CBody {
    /// The most specific declared range containing `media` and its schema (ties: spec order).
    pub fn select_entry(&self, media: &MediaRange) -> Option<(&MediaRange, u32)> {
        self.content
            .iter()
            .filter(|(r, _)| r.matches(media))
            .max_by(|a, b| {
                range_specificity(&a.0)
                    .cmp(&range_specificity(&b.0))
                    .then(std::cmp::Ordering::Greater)
            })
            .map(|(r, s)| (r, *s))
    }
}

/// A route lookup result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteLookup {
    /// An operation matched.
    Matched {
        /// Index into [`CompiledApi::operations`].
        operation: usize,
        /// Path parameters: name and the raw value in canonical form.
        path_params: Vec<(String, String)>,
    },
    /// No operation (unknown path, or known path with another method).
    NotFound,
}

/// What [`CompiledApi::near`] found for a request that [`CompiledApi::route`] did not match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NearLookup {
    /// The path is that of an operation when case, one `/` at the end, `;` parameters and a
    /// format suffix are ignored.
    Operation {
        /// Index into [`CompiledApi::operations`].
        operation: usize,
        /// Path parameters: name and the raw value in canonical form.
        path_params: Vec<(String, String)>,
    },
    /// The path is declared, the method is not.
    Method {
        /// Template of the path.
        template: String,
    },
    /// The path is not declared.
    None,
}

/// Suffixes that name the format of an answer.
const FORMAT_SUFFIXES: [&str; 5] = ["json", "xml", "yaml", "yml", "csv"];
/// Longest suffix that is ignored for a method that does not only read.
const MAX_SUFFIX: usize = 8;

/// A template in lower case and without the `/` at the end.
fn loose_template(shape: &str) -> String {
    let t = shape.strip_suffix('/').filter(|t| !t.is_empty());
    t.unwrap_or(shape).to_ascii_lowercase()
}

/// The path without `;` parameters and without the `/` at the end, case kept.
fn loose_path(canonical: &str) -> String {
    let mut out = String::with_capacity(canonical.len());
    for segment in canonical.split('/').skip(1) {
        let name = segment.split(';').next().unwrap_or_default();
        if !name.is_empty() || segment.is_empty() {
            out.push('/');
            out.push_str(name);
        }
    }
    if out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// The path without the format suffix of its last segment. A file such as `/orders.css` is no
/// format of `/orders`, so a method that only reads has a fixed list.
fn without_suffix(path: &str, method: Method) -> Option<&str> {
    let (rest, suffix) = path.rsplit_once('.')?;
    let reads = matches!(method, Method::Get | Method::Head);
    let known = FORMAT_SUFFIXES
        .iter()
        .any(|s| s.eq_ignore_ascii_case(suffix));
    let any = !reads
        && (1..=MAX_SUFFIX).contains(&suffix.len())
        && suffix.bytes().all(|b| b.is_ascii_alphanumeric());
    ((known || any) && !rest.ends_with('/')).then_some(rest)
}

fn host_of(authority: &[u8]) -> String {
    let a = String::from_utf8_lossy(authority).to_ascii_lowercase();
    if let Some(rest) = a.strip_prefix('[') {
        return match rest.find(']') {
            Some(i) => format!("[{}]", &rest[..i]),
            None => a,
        };
    }
    match a.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h.to_owned(),
        _ => a,
    }
}

fn host_matches(pattern: &str, host: &str) -> bool {
    if !pattern.contains('{') {
        return pattern == host;
    }
    let p: Vec<&str> = pattern.split('.').collect();
    let h: Vec<&str> = host.split('.').collect();
    p.len() == h.len()
        && p.iter()
            .zip(&h)
            .all(|(a, b)| (a.starts_with('{') && a.ends_with('}') && !b.is_empty()) || a == b)
}

fn normalize_base(base: &str) -> String {
    let mut b = base.trim().to_owned();
    if !b.starts_with('/') {
        b.insert(0, '/');
    }
    while b.len() > 1 && b.ends_with('/') {
        b.pop();
    }
    b
}

/// Rewrites `{name}` parameters to positional `{pN}` so two templates that differ only in
/// parameter names share a trie entry. Returns the shape and the parameter names in order.
fn template_shape(template: &str) -> Option<(String, Vec<String>)> {
    let b = template.as_bytes();
    let mut out = String::with_capacity(template.len());
    let mut names = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'{' if b.get(i + 1) == Some(&b'{') => {
                out.push_str("{{");
                i += 2;
            }
            b'}' if b.get(i + 1) == Some(&b'}') => {
                out.push_str("}}");
                i += 2;
            }
            b'{' => {
                let end = template[i + 1..].find('}')? + i + 1;
                let name = &template[i + 1..end];
                if name.is_empty() {
                    return None;
                }
                let (star, name) = match name.strip_prefix('*') {
                    Some(n) => ("*", n),
                    None => ("", name),
                };
                out.push('{');
                out.push_str(star);
                out.push_str(&format!("p{}", names.len()));
                out.push('}');
                names.push(name.to_owned());
                i = end + 1;
            }
            b'}' => return None,
            _ => {
                let ch = template[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Some((out, names))
}

impl CompiledServer {
    /// Another template that conflicts stays out: a loose match is an addition.
    fn insert_loose(&mut self, shape: &str, entry: u32) {
        let loose = loose_template(shape);
        let next = self.loose_shapes.len() as u32;
        if self.loose.insert(loose.clone(), next).is_ok() {
            self.loose_shapes.push(vec![entry]);
        } else if let Ok(found) = self.loose.at(&loose)
            && let Some(same) = self.loose_shapes.get_mut(*found.value as usize)
        {
            same.push(entry);
        }
    }

    fn serves(&self, host: &str) -> bool {
        !self.match_hosts || self.hosts.iter().any(|p| host_matches(p, host))
    }

    /// `path` below the base path, compared with or without case.
    fn below_base<'p>(&self, path: &'p str, ignore_case: bool) -> Option<&'p str> {
        if self.base_path == "/" {
            return Some(path);
        }
        let head = path.get(..self.base_path.len())?;
        let same = if ignore_case {
            head.eq_ignore_ascii_case(&self.base_path)
        } else {
            head == self.base_path
        };
        let rest = &path[head.len()..];
        match (same, rest.is_empty()) {
            (true, true) => Some("/"),
            (true, false) if rest.starts_with('/') => Some(rest),
            _ => None,
        }
    }
}

impl CompiledApi {
    /// Compiles an `ApiModel`. Warnings (route conflicts, rejected patterns) and errors
    /// (invalid IR) go to `diags`.
    pub fn compile(
        model: &ApiModel,
        limits: PatternLimits,
        diags: &mut Vec<Diagnostic>,
    ) -> CompiledApi {
        let mut specs = Vec::with_capacity(model.specs.len());
        let mut operations: Vec<CompiledOperation> = Vec::new();
        let mut servers: Vec<(CompiledServer, usize)> = Vec::new();
        for (si, spec) in model.specs.iter().enumerate() {
            let source = format!("openapi:{}/{si}", spec.name);
            let schemas =
                CompiledSchemas::compile(&spec.schemas, &spec.patterns, limits, &source, diags);
            let bindings: Vec<(Vec<String>, bool, String)> = if spec.servers.is_empty() {
                vec![(Vec::new(), false, "/".to_owned())]
            } else {
                spec.servers
                    .iter()
                    .map(|s| {
                        let mut hosts: Vec<String> =
                            s.hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
                        hosts.sort();
                        hosts.dedup();
                        (hosts, s.match_hosts, normalize_base(&s.base_path))
                    })
                    .collect()
            };
            let mut server_ids = Vec::new();
            for (hosts, match_hosts, base) in bindings {
                let hosts = if match_hosts { hosts } else { Vec::new() };
                let pos = servers.iter().position(|(s, _)| {
                    s.hosts == hosts && s.match_hosts == match_hosts && s.base_path == base
                });
                let id = match pos {
                    Some(p) => p,
                    None => {
                        servers.push((
                            CompiledServer {
                                hosts,
                                match_hosts,
                                base_path: base,
                                router: matchit::Router::new(),
                                shapes: Vec::new(),
                                shape_index: HashMap::new(),
                                loose: matchit::Router::new(),
                                loose_shapes: Vec::new(),
                            },
                            servers.len(),
                        ));
                        servers.len() - 1
                    }
                };
                if !server_ids.contains(&id) {
                    server_ids.push(id);
                }
            }
            for (oi, op) in spec.operations.iter().enumerate() {
                let pointer = format!("/operations/{oi}");
                let Some((shape, names)) = template_shape(&op.template) else {
                    diags.push(
                        Diagnostic::warning(
                            codes::IR_INVALID,
                            "operation template is malformed; operation skipped",
                        )
                        .with_source(source.clone())
                        .with_pointer(pointer),
                    );
                    continue;
                };
                if !shape.starts_with('/') {
                    diags.push(
                        Diagnostic::warning(
                            codes::IR_INVALID,
                            "operation template must start with /; operation skipped",
                        )
                        .with_source(source.clone())
                        .with_pointer(pointer),
                    );
                    continue;
                }
                let compiled =
                    compile_operation(op, si, &schemas, spec, &names, &source, &pointer, diags);
                let op_index = operations.len() as u32;
                let mut inserted = false;
                for &sid in &server_ids {
                    let server = &mut servers[sid].0;
                    let entry = match server.shape_index.get(&shape) {
                        Some(e) => Some(*e),
                        None => {
                            let e = server.shapes.len() as u32;
                            match server.router.insert(shape.clone(), e) {
                                Ok(()) => {
                                    server.shapes.push(ShapeEntry::default());
                                    server.shape_index.insert(shape.clone(), e);
                                    server.insert_loose(&shape, e);
                                    Some(e)
                                }
                                Err(err) => {
                                    diags.push(
                                        Diagnostic::warning(
                                            codes::ROUTE_CONFLICT,
                                            format!("{} {} conflicts with an earlier route ({}); the earlier route wins", op.method.as_str(), op.template, conflict_text(&err)),
                                        )
                                        .with_source(source.clone())
                                        .with_pointer(pointer.clone()),
                                    );
                                    None
                                }
                            }
                        }
                    };
                    let Some(e) = entry else { continue };
                    let slot = &mut server.shapes[e as usize].methods[method_index(op.method)];
                    if slot.is_some() {
                        diags.push(
                            Diagnostic::warning(
                                codes::ROUTE_CONFLICT,
                                format!("{} {} is already defined by an earlier operation; the earlier one wins", op.method.as_str(), op.template),
                            )
                            .with_source(source.clone())
                            .with_pointer(pointer.clone()),
                        );
                        continue;
                    }
                    *slot = Some(op_index);
                    inserted = true;
                }
                if inserted {
                    operations.push(compiled);
                }
            }
            specs.push(schemas);
        }
        servers.sort_by(|(a, ai), (b, bi)| {
            b.match_hosts
                .cmp(&a.match_hosts)
                .then(b.base_path.len().cmp(&a.base_path.len()))
                .then(ai.cmp(bi))
        });
        let patterns = specs
            .iter()
            .flat_map(|s| s.patterns().iter().cloned())
            .collect();
        CompiledApi {
            bindings: servers.into_iter().map(|(s, _)| s).collect(),
            operations,
            patterns,
            specs,
        }
    }

    /// Finds the operation for a request. `canonical_path` is [`crate::NormalizedPath::canonical`].
    pub fn route(&self, method: &[u8], authority: &[u8], canonical_path: &str) -> RouteLookup {
        let Some(m) = Method::from_bytes(method) else {
            return RouteLookup::NotFound;
        };
        let host = host_of(authority);
        for server in &self.bindings {
            if !server.serves(&host) {
                continue;
            }
            let Some(rel) = server.below_base(canonical_path, false) else {
                continue;
            };
            let Ok(found) = server.router.at(rel) else {
                continue;
            };
            let Some(entry) = server.shapes.get(*found.value as usize) else {
                continue;
            };
            let Some(op_index) = entry.methods[method_index(m)] else {
                continue;
            };
            let Some(op) = self.operations.get(op_index as usize) else {
                continue;
            };
            let path_params = found
                .params
                .iter()
                .enumerate()
                .map(|(i, (_, v))| {
                    (
                        op.path_names.get(i).cloned().unwrap_or_default(),
                        v.to_owned(),
                    )
                })
                .collect();
            return RouteLookup::Matched {
                operation: op_index as usize,
                path_params,
            };
        }
        RouteLookup::NotFound
    }

    /// For a request that [`CompiledApi::route`] did not match: whether its path is declared with
    /// other methods, or else which operation it is for a server that ignores case, one `/` at
    /// the end, `;` parameters and a format suffix. The operation declared first wins.
    pub fn near(&self, method: &[u8], authority: &[u8], canonical_path: &str) -> NearLookup {
        let Some(m) = Method::from_bytes(method) else {
            return NearLookup::None;
        };
        let host = host_of(authority);
        let template = |s: &CompiledServer, shape: u32| {
            let entry = s.shapes.get(shape as usize)?;
            let op = entry.methods.iter().flatten().next()?;
            Some(self.operations.get(*op as usize)?.template.clone())
        };
        let servers = || self.bindings.iter().filter(|s| s.serves(&host));
        for server in servers() {
            if let Some(rel) = server.below_base(canonical_path, false)
                && let Ok(found) = server.router.at(rel)
                && let Some(template) = template(server, *found.value)
            {
                return NearLookup::Method { template };
            }
        }
        let path = loose_path(canonical_path);
        let mut declared = None;
        for path in [Some(path.as_str()), without_suffix(&path, m)] {
            let Some(path) = path else { continue };
            for server in servers() {
                let Some(rel) = server.below_base(path, true) else {
                    continue;
                };
                let lower = rel.to_ascii_lowercase();
                let Ok(found) = server.loose.at(&lower) else {
                    continue;
                };
                let Some(shapes) = server.loose_shapes.get(*found.value as usize) else {
                    continue;
                };
                let op = shapes.iter().find_map(|e| {
                    let index = server.shapes.get(*e as usize)?.methods[method_index(m)]?;
                    Some((index as usize, self.operations.get(index as usize)?))
                });
                let Some((operation, op)) = op else {
                    declared = declared.or_else(|| template(server, *shapes.first()?));
                    continue;
                };
                // The values as sent: `lower` has the same length as `rel`.
                let sent = |v: &str| {
                    let at = v.as_ptr() as usize - lower.as_ptr() as usize;
                    rel.get(at..at + v.len()).unwrap_or(v).to_owned()
                };
                let path_params = found
                    .params
                    .iter()
                    .enumerate()
                    .map(|(i, (_, v))| (op.path_names.get(i).cloned().unwrap_or_default(), sent(v)))
                    .collect();
                return NearLookup::Operation {
                    operation,
                    path_params,
                };
            }
        }
        declared.map_or(NearLookup::None, |template| NearLookup::Method { template })
    }
}

fn conflict_text(err: &matchit::InsertError) -> String {
    err.to_string().chars().take(120).collect()
}

pub(crate) fn shape_of(schemas: &CompiledSchemas, node: u32) -> Shape {
    let t = schemas.coercion_types(node);
    let non_null = t & !tbits::NULL;
    if non_null == tbits::ARRAY {
        Shape::Array
    } else if non_null == tbits::OBJECT {
        Shape::Object
    } else {
        Shape::Primitive
    }
}

#[allow(clippy::too_many_arguments)]
fn compile_operation(
    op: &fastwaf_ir::Operation,
    spec_index: usize,
    schemas: &CompiledSchemas,
    spec: &fastwaf_ir::ApiSpec,
    path_names: &[String],
    source: &str,
    pointer: &str,
    diags: &mut Vec<Diagnostic>,
) -> CompiledOperation {
    let n_nodes = spec.schemas.len() as u32;
    let mut params = Vec::new();
    let mut query_any_name = false;
    for p in &op.params {
        if p.schema.0 >= n_nodes {
            continue;
        }
        if p.location == ParamIn::Header {
            let lower = p.name.to_ascii_lowercase();
            if matches!(lower.as_str(), "accept" | "content-type" | "authorization") {
                continue;
            }
        }
        let shape = shape_of(schemas, p.schema.0);
        if p.location == ParamIn::Query
            && shape == Shape::Object
            && p.explode
            && p.style == Style::Form
        {
            let open = schemas
                .node(p.schema.0)
                .is_none_or(|n| !matches!(n.additional, crate::schema::compile::CAdditional::Deny));
            if open {
                query_any_name = true;
            }
        }
        params.push(CParam {
            name: if p.location == ParamIn::Header {
                p.name.to_ascii_lowercase()
            } else {
                p.name.clone()
            },
            location: p.location,
            required: p.required || p.location == ParamIn::Path,
            style: p.style,
            explode: p.explode,
            node: p.schema.0,
            shape,
        });
    }
    let body = op.body.as_ref().map(|b| CBody {
        required: b.required,
        content: b
            .content
            .iter()
            .filter(|(_, s)| s.0 < n_nodes)
            .map(|(r, s)| (r.clone(), s.0))
            .collect(),
    });
    let security = op
        .security
        .iter()
        .map(|and| {
            and.iter()
                .map(|req| {
                    let found = spec
                        .security_schemes
                        .iter()
                        .find(|s| s.name == req.scheme)
                        .map(|s| {
                            let key = if s.location == ParamIn::Header {
                                s.key.to_ascii_lowercase()
                            } else {
                                s.key.clone()
                            };
                            (s.location, key)
                        });
                    if found.is_none() {
                        diags.push(
                            Diagnostic::warning(
                                codes::IR_INVALID,
                                format!("unknown security scheme {}", req.scheme),
                            )
                            .with_source(source.to_owned())
                            .with_pointer(pointer.to_owned()),
                        );
                    }
                    found
                })
                .collect()
        })
        .collect();
    CompiledOperation {
        id: op.id.clone(),
        method: op.method,
        template: op.template.clone(),
        spec: spec_index,
        mode: op.ext.mode,
        max_body: op.ext.max_body,
        skip_signatures: op.ext.skip_signatures,
        rate_limit: op.ext.rate_limit.clone(),
        sensitive: op.ext.sensitive,
        params,
        path_names: path_names.to_vec(),
        body,
        security,
        query_any_name,
    }
}

/// Coerces a decoded string to the type a schema expects (§4.5 parameter decoders):
/// numbers and booleans when the schema allows them and the text parses, `null` for an empty
/// value of a nullable non-string schema, otherwise a string.
pub(crate) fn coerce(schemas: &CompiledSchemas, node: Option<u32>, raw: &str) -> PVal {
    let t = node.map_or(0, |n| schemas.coercion_types(n));
    if t & (tbits::INTEGER | tbits::NUMBER) != 0 && fastwaf_ir::is_lexical_number(raw) {
        return PVal::Num(raw.to_owned());
    }
    if t & tbits::BOOLEAN != 0 && (raw == "true" || raw == "false") {
        return PVal::Bool(raw == "true");
    }
    if t & tbits::NULL != 0 && t & tbits::STRING == 0 && (raw.is_empty() || raw == "null") {
        return PVal::Null;
    }
    PVal::Str(raw.to_owned())
}

pub(crate) fn items_node(schemas: &CompiledSchemas, node: u32) -> Option<u32> {
    schemas.node(node).and_then(|n| n.items)
}

pub(crate) fn property_node(schemas: &CompiledSchemas, node: u32, name: &str) -> Option<u32> {
    let n = schemas.node(node)?;
    if let Ok(i) = n.props.binary_search_by(|(k, _)| k.as_ref().cmp(name)) {
        return Some(n.props[i].1);
    }
    match n.additional {
        crate::schema::compile::CAdditional::Schema(s) => Some(s),
        _ => None,
    }
}

/// Builds a value of `shape` from delimited text.
pub(crate) fn build_delimited(
    schemas: &CompiledSchemas,
    node: u32,
    shape: Shape,
    text: &str,
    sep: char,
    pairs_with_eq: bool,
) -> PVal {
    match shape {
        Shape::Primitive => coerce(schemas, Some(node), text),
        Shape::Array => {
            if text.is_empty() {
                return PVal::Arr(Vec::new());
            }
            let item = items_node(schemas, node);
            PVal::Arr(text.split(sep).map(|v| coerce(schemas, item, v)).collect())
        }
        Shape::Object => {
            let mut props: Vec<(String, PVal)> = Vec::new();
            if pairs_with_eq {
                for kv in text.split(sep).filter(|s| !s.is_empty()) {
                    let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                    push_prop(schemas, node, &mut props, k, v);
                }
            } else {
                let parts: Vec<&str> = text.split(sep).collect();
                for pair in parts.chunks(2) {
                    let k = pair[0];
                    let v = pair.get(1).copied().unwrap_or("");
                    push_prop(schemas, node, &mut props, k, v);
                }
            }
            PVal::Obj(props)
        }
    }
}

pub(crate) fn push_prop(
    schemas: &CompiledSchemas,
    node: u32,
    props: &mut Vec<(String, PVal)>,
    k: &str,
    v: &str,
) {
    let val = coerce(schemas, property_node(schemas, node, k), v);
    if let Some(slot) = props.iter_mut().find(|(name, _)| name == k) {
        let old = std::mem::replace(&mut slot.1, PVal::Null);
        slot.1 = match old {
            PVal::Arr(mut a) => {
                a.push(val);
                PVal::Arr(a)
            }
            other => PVal::Arr(vec![other, val]),
        };
    } else {
        props.push((k.to_owned(), val));
    }
}

/// Builds a property value for a field that occurs `values.len()` times (form explode): an
/// array when the property schema is an array or the field repeats, else a scalar.
pub(crate) fn build_repeated(
    schemas: &CompiledSchemas,
    node: Option<u32>,
    values: &[&str],
) -> PVal {
    let is_array = node.is_some_and(|n| shape_of(schemas, n) == Shape::Array);
    if is_array {
        let item = node.and_then(|n| items_node(schemas, n));
        return PVal::Arr(values.iter().map(|v| coerce(schemas, item, v)).collect());
    }
    if values.len() == 1 {
        return coerce(schemas, node, values[0]);
    }
    PVal::Arr(values.iter().map(|v| coerce(schemas, node, v)).collect())
}
