//! The request pipeline (contract §4.1, FW-R10..R13, ADR-08, ADR-21) as a [`Phases`]
//! implementation.
//!
//! Headers: 0 parse and normalize; 1 static rules (deny → `static_deny`, allow → skip steps 4–7,
//! never protocol checks or limits); 2 virtual patches on head fields (own `ScanState`; patches
//! whose scope the method and path do not match are left out of this request's selection, for
//! step 7 too); 3 protocol checks, header limits and local rate limits (`rate_limited`, 429 with
//! `Retry-After`; before any route matching or signature work); 4 route match, parameters,
//! security presence; 5 signatures on head fields (type-aware: constrained parameter values are
//! not scanned; the raw targets `path.raw`, `query.raw`, `uri.raw` and `client.ip` are always fed
//! as received; a request without a `host` header has its `:authority` fed as `host`); 5a early
//! blocking.
//! Body: 6 body limits, decompression (`gzip`, `deflate`, `br` with output and ratio limits, or
//! pass-through / block by policy), content type, parse (JSON, form, multipart, XML) with schema
//! validation and free-text extraction; 7 virtual patches and signatures on body fields (free
//! text, member names, multipart file names and part headers, the raw body only for text types
//! without a structured parser; form fields and multipart text parts are named `/<name>` even
//! when repeated, like ModSecurity `ARGS:<name>`; XML text and attribute values are named
//! `/root/child` and `/root/child/@attr`), body-level detectors. End: 8 exclusions; 9 scoring
//! and the decision per mode.
//!
//! Content type (step 6): a `Content-Type` that does not parse is read leniently
//! ([`MediaType::parse_lenient`]) to pick the parser, and is itself a finding
//! (`body.contentTypeInvalid`, critical 5; hard `parse_error` in strict parsing). When no
//! matched OpenAPI operation declares the body's types, a type outside
//! `body.allowedContentTypes` is a finding (`body.contentTypeNotAllowed`, warning 3,
//! `content_type_mismatch` when it dominates; hard in strict parsing). A body without a
//! structured parser is still inspected: as JSON when it is a JSON document, otherwise its text
//! in free-text fields named `""` ([`Transaction::other_body`]), except when the operation's
//! schema for the type is `format: binary`.
//!
//! Lenient decoding (CRS parity): invalid percent escapes and invalid UTF-8 in the query string
//! or a form body, and ill-formed XML, are scored `parse_error`-class findings outside strict
//! parsing (`strict` mode or strict normalization), and the leniently decoded fields (invalid
//! escapes kept literally, as ModSecurity and Coraza do) are still inspected; in strict parsing
//! they are hard `parse_error`s.
//!
//! Body presence comes from the gateway ([`RequestHead::end_of_stream`]), never from
//! `content-length` / `transfer-encoding`, so HTTP/2 and HTTP/3 bodies without a length are
//! inspected.
//!
//! One [`ScanBudget`] per request, from `timeouts.requestCpuBudget`: rule scans, regex calls,
//! decompression input and output, and every byte the body parsers and validator consume are
//! charged to it. Time is charged per phase call, each a synchronous segment on one thread:
//! the CPU time that thread consumed ([`fastwaf_rules::clock::thread_cpu_time`]; calls shorter
//! than [`ScanBudget::CPU_CLOCK_AFTER`] count their wall time), summed
//! over the request's phase calls, is bounded by the CPU budget, so evaluations that share a
//! CPU quota do not pay for each other's work. The wall time of the phase calls, summed, is
//! bounded by a much larger ceiling ([`Transaction::set_wall_ceiling`], default
//! [`DEFAULT_WALL_CEILING`]) as a safety net. Exhaustion gives `budget_exceeded` (audit detail
//! `budget.exceeded`, or `budget.wallClock` for the ceiling) and the policy's failure mode
//! (unless a hard reason or the threshold already decided the request).

use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use fastwaf_core::{
    Action, BindingResolution, BlockResponse, BodyChunk, BodyFlavor, BodySession, Enforcement,
    EngineHandle, Finding, FindingKind, Findings, HardContext, HeaderList, Location, Mode,
    PendingOutcome, Phases, RateLimitContext, RateLimitKey, Reason, RequestHead, ResponseChanges,
    ResponseHead, RouteKind, Step, StreamEnd, TxMeta, TxSummary, TxView, Verdict, ViolationClass,
};
use fastwaf_ir::{
    CaseVariantKeys, DecompressionMode, FailureMode, OversizeAction, ParamIn, PatchStage, Style,
    ViolationAction,
};
use fastwaf_rules::clock::thread_cpu_time;
use fastwaf_rules::eval::VENDOR_COOKIE_FIELD;
use fastwaf_rules::{
    BudgetLimit, CompiledRuleSet as RulesSet, EvalError, FieldExclusions, FieldHit,
    METHOD_OVERRIDE_HEADERS, Pair, RequestFields, RuleSelection, ScanBudget, ScanState, Suppressed,
};

use crate::api::{
    CParam, CompiledApi, CompiledOperation, NearLookup, RouteLookup, Shape, build_delimited,
    build_repeated, coerce, items_node, property_node, push_prop, shape_of,
};
use crate::decompress::{DecodeError, DecodeLimits, Decoder, parse_content_encoding};
use crate::exclusions::{ExclusionContext, LiveExclusions};
use crate::json::{Event, JsonErrorKind, JsonLimits, JsonSink, JsonTokenizer};
use crate::multipart::{MultipartError, MultipartLimits, MultipartParser, Part, PartKind};
use crate::normalize::{
    Arg, BodyKind, Cookie, MediaType, NormalizedPath, PathIssues, check_header_limits,
    check_protocol, decode_canonical, normalize_path, other_paths, parse_args, parse_cookies,
    split_path_query,
};
use crate::policy::{CompiledPolicy, CompiledRules};
use crate::ratelimit::retry_after_seconds;
use crate::schema::{
    CompiledSchemas, FreeTextField, FreeTextSet, PVal, PointerWriter, ValidatorConfig,
    ValidatorState, Violation, emit_pval,
};
use crate::statics::{StaticOutcome, StaticRequest};
use crate::text_runs;
use crate::vendor_cookies::skips_value;
use crate::xml::{XmlBody, XmlError, XmlLimits, decode_xml_body, is_xml_media, parse_xml_until};

mod decoders;
mod detail;
mod limits;
mod message;
mod response;

use limits::LimitFlow;

pub use detail::DecisionTrace;
pub use message::{MessageInspection, MessageVerdict};

/// Chooses the policy for a request from the snapshot (implemented by the snapshot type).
pub trait PolicySource: Send + Sync + 'static {
    /// The policy (or the unmapped action) for this binding resolution.
    fn select(&self, binding: &BindingResolution) -> PolicySelection;
}

/// What [`PolicySource::select`] decided.
#[derive(Clone, Debug)]
pub enum PolicySelection {
    /// Run this policy.
    Policy(Arc<CompiledPolicy>),
    /// Unmapped action `failClosed`: 503.
    FailClosed,
    /// Unmapped action `allow`.
    Allow,
}

/// The engine handle adapters call per request.
#[derive(Clone, Copy, Debug, Default)]
pub struct Engine;

impl<S: PolicySource> EngineHandle<S> for Engine {
    fn begin(&self, snapshot: Arc<S>, binding: BindingResolution, meta: TxMeta) -> Box<dyn Phases> {
        Box::new(Transaction::from_selection(snapshot.select(&binding), meta))
    }
}

/// A head-phase free-text field (type-aware signatures scan only these parameter values).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadField {
    /// Where.
    pub location: Location,
    /// Parameter name plus JSON pointer inside the decoded value (`ids/0`).
    pub name: String,
    /// Decoded value.
    pub value: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TxPhase {
    Head,
    Body,
    Done,
}

#[derive(Clone, Copy, Debug)]
struct Hard {
    reason: Reason,
    status: u16,
}

/// The rate limit that refused the request (step 3).
#[derive(Clone, Copy, Debug)]
struct RateLimitHit {
    /// Index into `ir.rate_limits`.
    index: usize,
    retry_after: Duration,
    observed: u32,
    /// What a verified identity key was derived from (`jwtClaim`, `apiKey`).
    identity: Option<&'static str>,
}

enum BodyParser {
    Json {
        tok: Box<JsonTokenizer>,
        val: Box<ValidatorState>,
        spec: Option<usize>,
    },
    Buffer {
        kind: BodyKind,
        buf: Vec<u8>,
        schema: Option<(usize, u32)>,
    },
    Multipart {
        parser: Box<MultipartParser>,
        schema: Option<(usize, u32)>,
    },
    Ndjson(Box<NdjsonState>),
    Count,
    Skip,
}

/// An NDJSON body in progress: the unfinished line, and the free text of the lines read so far
/// under `/<line index>` (the index counts the non-blank lines).
struct NdjsonState {
    line: Vec<u8>,
    records: u32,
    free: FreeTextSet,
    cfg: ValidatorConfig,
    case_variant: bool,
    invalid_reported: bool,
}

struct BodyState {
    parser: BodyParser,
    decoder: Option<Box<Decoder>>,
    received: u64,
    decoded: u64,
    /// Bytes the budget grew with ([`growth`]).
    grown: u64,
    limit: u64,
    tee: Option<Vec<u8>>,
    /// See [`Transaction::raw_body`]; a [`BodyParser::Buffer`] has the bytes itself.
    raw: Option<Vec<u8>>,
    keep_raw: bool,
    /// The body is a file for the scanner.
    is_file: bool,
    raw_text: bool,
}

/// Normalization finding scores outside strict mode (severity critical 5 for NUL, warning 3
/// for the others; FW-R11 severity scale).
fn normalization_score(issue: PathIssues) -> u32 {
    if issue == PathIssues::NUL { 5 } else { 3 }
}

/// Score of a lenient decoding finding outside strict parsing (severity warning).
const PARSE_ISSUE_SCORE: u32 = 3;

/// Keyword of the violation of a request that no operation describes.
const ENDPOINT: &str = "operation";
/// Keyword of the record of a path that only [`CompiledApi::near`] matched.
const LOOSE_PATH: &str = "loosePath";
/// Keyword of the record of a declared path with a method that is not declared.
const UNDECLARED_METHOD: &str = "method";

/// Family of the decoding problems of [`Transaction::parse_issues`].
const ISSUE_FAMILY: &str = "protocol";
/// Code of the finding for a query parameter with an invalid percent escape.
const QUERY_INVALID_ESCAPE: &str = "query.invalidEscape";

/// Code of the finding for a line of an NDJSON body that does not parse.
const NDJSON_INVALID_LINE: &str = "ndjson.invalidLine";

fn issue_hit<'a>(code: &'a str, location: Location, field: &'a str) -> FieldHit<'a> {
    FieldHit {
        rule: code,
        tags: &[],
        family: ISSUE_FAMILY,
        location,
        field: Some(field),
    }
}

fn issue_finding(code: &str, location: Location, field: &str) -> Finding {
    Finding {
        kind: FindingKind::Normalization,
        rule: Some(code.to_owned()),
        family: Some(ISSUE_FAMILY.to_owned()),
        paranoia: Some(1),
        class: None,
        keyword: None,
        score: PARSE_ISSUE_SCORE,
        counted: true,
        location,
        field: Some(field.chars().take(512).collect()),
        transforms: Vec::new(),
        excluded_by: None,
        severity: None,
        above_blocking_paranoia: false,
        match_meta: None,
    }
}

/// Default wall-clock ceiling of one request's evaluation (the sum of its phase calls), the
/// safety net behind the CPU budget; never below the CPU budget.
pub const DEFAULT_WALL_CEILING: Duration = Duration::from_secs(1);

/// Body bytes that add a part of the budget ([`Transaction::grow_budget`]).
const GROWTH_STEP: u64 = 64 * 1024;
/// That part of `timeouts.requestCpuBudget`.
const GROWTH_PART: u32 = 5;
/// Decoded bytes of a compressed body that count for each received one.
const GROWTH_RATIO: u64 = 4;

/// The bytes of a body that the budget grows with.
fn growth(received: u64, decoded: u64) -> u64 {
    decoded.min(received.saturating_mul(GROWTH_RATIO))
}

/// Whether the operator, and not only the client, says that bodies of this type are data: the
/// policy lists the type, or a range narrower than `*/*` and `application/*`, in
/// `body.allowedContentTypes`, or it is a gRPC type on a `GRPCRoute`. Never for a text type.
fn expects_data(policy: &CompiledPolicy, route: Option<RouteKind>, media: &MediaType) -> bool {
    if media.kind() != BodyKind::Other || is_text_media(media) {
        return false;
    }
    if route == Some(RouteKind::GrpcRoute) && media.is_grpc() {
        return true;
    }
    !policy.ir.body.allowed_content_types.is_empty()
        && media.as_range().is_some_and(|m| {
            policy.allowed_content_types.iter().any(|r| {
                let broad =
                    r.subtype() == "*" && matches!(r.main_type(), "*" | "application" | "text");
                !broad && r.matches(&m)
            })
        })
}

/// Media types whose raw body is scanned (`body.raw`) when no structured parser applies.
fn is_text_media(m: &MediaType) -> bool {
    m.main == "text"
        || m.sub == "xml"
        || m.sub.ends_with("+xml")
        || matches!(
            m.sub.as_str(),
            "javascript" | "x-javascript" | "ecmascript" | "graphql" | "yaml" | "x-yaml"
        )
}

/// JSON errors that mean "this is not JSON", as opposed to a limit or a duplicate key.
fn is_syntax_error(kind: JsonErrorKind) -> bool {
    matches!(
        kind,
        JsonErrorKind::Syntax
            | JsonErrorKind::InvalidUtf8
            | JsonErrorKind::InvalidEscape
            | JsonErrorKind::ControlCharacter
            | JsonErrorKind::LoneSurrogate
            | JsonErrorKind::Truncated
    )
}

/// Detail of a request whose headers announce a body (`content-length` above 0 or
/// `transfer-encoding: chunked`) that the gateway did not send although the policy inspects
/// bodies: the request is decided on its head, and a request that is not blocked gets the
/// decision `log`. The same code as `fastwaf_core::AuditNote::BODY_NOT_DELIVERED`.
pub const BODY_NOT_DELIVERED: &str = "body.notDelivered";
/// Keyword of a finding in the text of a body that is one whole file of a type the policy does not
/// list ([`Transaction::file_signatures`]).
const UNDECLARED_FILE: &str = "undeclaredFile";
/// Code of the finding for such a file when the time for its text ended before the text did.
const FILE_UNFINISHED: &str = "body.undeclaredFileUnfinished";
/// Code of the finding for a body `Content-Type` outside `body.allowedContentTypes`.
const CT_NOT_ALLOWED: &str = "body.contentTypeNotAllowed";
/// Violation keyword of a parameter that is not an array and is sent more than once.
const DUPLICATE_PARAMETER: &str = "duplicateParameter";
/// Code of the finding for a `Content-Type` that does not parse.
const CT_INVALID: &str = "body.contentTypeInvalid";
/// Code of the finding for JSON keys equal under case folding.
const JSON_CASE_VARIANT: &str = "json.caseVariantKey";
/// Score of [`CT_INVALID`] outside strict parsing (critical).
const CT_INVALID_SCORE: u32 = 5;

/// Owned head facts kept for plugins that run after the request headers ([`TxView`]).
#[derive(Clone)]
struct ViewFacts {
    method: Vec<u8>,
    authority: Vec<u8>,
    headers: HeaderList,
    client_ip: Option<IpAddr>,
}

impl ViewFacts {
    fn of(head: &RequestHead<'_>) -> Self {
        ViewFacts {
            method: head.method.to_vec(),
            authority: head.authority.to_vec(),
            headers: head.headers.clone(),
            client_ip: head.client_ip,
        }
    }
}

/// Borrowed head fields for rule evaluation.
struct HeadPairs<'a> {
    query: Vec<Pair<'a>>,
    headers: Vec<Pair<'a>>,
    cookies: Vec<Pair<'a>>,
    segments: Vec<&'a [u8]>,
}

/// Raw head facts that are not name/value pairs: the request target and the client address.
#[derive(Clone, Copy)]
struct HeadRaw<'a> {
    path: &'a [u8],
    query: Option<&'a [u8]>,
    target: &'a [u8],
    normalized: Option<&'a [u8]>,
    client_ip: Option<&'a [u8]>,
}

impl<'a> HeadPairs<'a> {
    fn fields(&'a self, head: &RequestHead<'a>, raw: HeadRaw<'a>) -> RequestFields<'a> {
        RequestFields {
            method: Some(head.method),
            path_raw: Some(raw.path),
            path_normalized: raw.normalized,
            path_segments: &self.segments,
            query: &self.query,
            headers: &self.headers,
            cookies: &self.cookies,
            client_ip: raw.client_ip,
            query_raw: raw.query,
            uri_raw: Some(raw.target),
            ..RequestFields::default()
        }
    }
}

/// Body members whose pointers are flattened to `/<name>` for rule evaluation (form fields and
/// multipart text parts, like ModSecurity `ARGS:<name>`): repeated names validate as arrays
/// (`/a/0`, `/a/1`) but are inspected as `/a`.
#[derive(Clone, Debug, Default)]
enum FlatBody {
    /// JSON and other bodies: pointers as the validator reports them.
    #[default]
    None,
    /// Form bodies: every top-level member.
    All,
    /// Multipart bodies: the listed top-level members (escaped, `/<name>`), i.e. names that
    /// have no JSON part.
    Members(Vec<String>),
}

impl FlatBody {
    /// Length of the part of body field pointer `p` a rule sees: all of it, or its first
    /// segment for a flattened member.
    fn visible_len(&self, p: &str) -> usize {
        let Some(end) = p.get(1..).and_then(|r| r.find('/')).map(|i| i + 1) else {
            return p.len();
        };
        let top = &p[..end];
        let flat = match self {
            FlatBody::None => false,
            FlatBody::All => true,
            FlatBody::Members(m) => m.iter().any(|x| x == top),
        };
        if flat { end } else { p.len() }
    }

    /// Appends the pointer a rule sees for `field` to `buf`; returns its byte range in `buf`
    /// and the field's value.
    fn push_pointer<'v>(
        &self,
        field: FreeTextField<'v>,
        pointers: &mut PointerWriter,
        buf: &mut String,
    ) -> (usize, usize, &'v str) {
        let start = buf.len();
        pointers.push(field, buf);
        let keep = self.visible_len(&buf[start..]);
        buf.truncate(start + keep);
        (start, buf.len(), field.value())
    }
}

/// When to look at the time while the names of body fields are written: a document can have many
/// short ones, or a few that repeat a long key.
#[derive(Default)]
struct NamePace {
    fields: usize,
    written: usize,
}

impl NamePace {
    /// Counts a field; false once the time is over. `written` is the size of all names so far.
    fn goes_on(&mut self, written: usize, budget: &ScanBudget) -> bool {
        self.fields += 1;
        if self.fields < 1024 && written - self.written < 64 * 1024 {
            return true;
        }
        self.fields = 0;
        self.written = written;
        !budget.is_over()
    }
}

/// Raw head facts for rule evaluation: `path.raw`, `query.raw` (after the first `?`,
/// undecoded), `uri.raw` (the whole `:path`), the normalized path and `client.ip` as text.
fn head_raw<'h>(
    head: &RequestHead<'h>,
    path: Option<&'h NormalizedPath>,
    client_ip: Option<&'h str>,
) -> HeadRaw<'h> {
    let (raw_path, query) = split_path_query(head.path_and_query);
    HeadRaw {
        path: raw_path,
        query,
        target: head.path_and_query,
        normalized: path.map(|p| p.canonical.as_bytes()),
        client_ip: client_ip.map(str::as_bytes),
    }
}

fn pointer_segment(name: &str) -> String {
    format!("/{}", name.replace('~', "~0").replace('/', "~1"))
}

fn segments(path: Option<&NormalizedPath>) -> Vec<&[u8]> {
    path.map(|p| {
        p.canonical
            .as_bytes()
            .split(|b| *b == b'/')
            .filter(|s| !s.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

/// The `:authority` value fed to rules as a `host` header when the request has no `host`
/// header (HTTP/2 and HTTP/3, or a gateway that moved `Host` to `:authority`), so rules on
/// `headers.values:host` and `headers.names` see the host as CRS engines do. Protocol checks
/// read the head directly and never see this pair.
fn synthetic_host<'a>(head: &RequestHead<'a>) -> Option<Pair<'a>> {
    (!head.authority.is_empty() && head.headers.first(b"host").is_none())
        .then(|| Pair::new(b"host", head.authority))
}

/// Every head field, untyped (virtual patches, and signatures without a matched operation).
fn all_head_pairs<'a>(
    query: &'a [Arg],
    cookies: &'a [Cookie],
    head: &RequestHead<'a>,
    path: Option<&'a NormalizedPath>,
) -> HeadPairs<'a> {
    let headers = head.headers;
    HeadPairs {
        query: query.iter().map(|a| Pair::new(&a.name, &a.value)).collect(),
        headers: synthetic_host(head)
            .into_iter()
            .chain(headers.iter().map(|h| Pair::new(&h.name[..], &h.value[..])))
            .collect(),
        cookies: cookies
            .iter()
            .map(|c| Pair::new(&c.name, &c.value))
            .collect(),
        segments: segments(path),
    }
}

/// Type-aware head fields for a matched operation: declared parameters are scanned only where
/// their decoded values are free text (FW-R43); names are always scanned.
fn typed_head_pairs<'a>(
    op: &'a CompiledOperation,
    free: &'a [HeadField],
    query: &'a [Arg],
    cookies: &'a [Cookie],
    head: &RequestHead<'a>,
    path: Option<&'a NormalizedPath>,
) -> HeadPairs<'a> {
    let headers = head.headers;
    let is_free = |loc: Location, name: &[u8]| {
        free.iter().any(|f| {
            f.location == loc
                && (f.name.as_bytes().eq_ignore_ascii_case(name)
                    || f.name
                        .as_bytes()
                        .strip_prefix(name)
                        .is_some_and(|r| r.first() == Some(&b'/')))
        })
    };
    // The names of cookies are case-sensitive, also where they are validated.
    let declared = |loc: ParamIn, name: &[u8]| {
        op.params.iter().any(|p| {
            p.location == loc
                && if loc == ParamIn::Cookie {
                    p.name.as_bytes() == name
                } else {
                    p.name.as_bytes().eq_ignore_ascii_case(name)
                }
        })
    };
    let mut q: Vec<Pair<'a>> = free
        .iter()
        .filter(|f| f.location == Location::Query)
        .map(|f| Pair::new(f.name.as_bytes(), f.value.as_bytes()))
        .collect();
    q.extend(query.iter().map(|a| Pair::new(&a.name, b"")));
    let hs = synthetic_host(head)
        .into_iter()
        .chain(headers.iter().map(|h| {
            let n = &h.name[..];
            if declared(ParamIn::Header, n) && !is_free(Location::Header, n) {
                Pair::new(n, b"")
            } else {
                Pair::new(n, &h.value[..])
            }
        }))
        .collect();
    let cs = cookies
        .iter()
        .map(|c| {
            if declared(ParamIn::Cookie, &c.name) && !is_free(Location::Cookie, &c.name) {
                Pair::new(&c.name, b"")
            } else {
                Pair::new(&c.name, &c.value)
            }
        })
        .collect();
    HeadPairs {
        query: q,
        headers: hs,
        cookies: cs,
        segments: segments(path),
    }
}

/// Signatures do not see the values of the built-in vendor cookies
/// ([`crate::vendor_cookies`]) that have their vendor's format as cookie values, unless the
/// matched operation declares the cookie (`signatures.inspectVendorCookies: false`, the
/// default). Names stay inspected, and a value of any other shape is scanned like every other
/// cookie. A skipped value is passed on as a header value named [`VENDOR_COOKIE_FIELD`], so
/// the rules that read every header value (the CRS rules that read cookies and every header
/// exclude the `Cookie` header itself, as in the CRS) still read it.
fn blank_vendor_cookies(pairs: &mut HeadPairs<'_>, op: Option<&CompiledOperation>) {
    for c in &mut pairs.cookies {
        if skips_value(c.name, c.value)
            && !op.is_some_and(|o| {
                o.params
                    .iter()
                    .any(|p| p.location == ParamIn::Cookie && p.name.as_bytes() == c.name)
            })
        {
            pairs.headers.push(Pair {
                name: VENDOR_COOKIE_FIELD,
                value: c.value,
            });
            c.value = b"";
        }
    }
}

/// The virtual-patch selection for this request's scope facts (step 2): the method and the
/// method-override header values, the normalized path and its other readings.
fn scope_selection(
    policy: &CompiledPolicy,
    head: &RequestHead<'_>,
    path: Option<&NormalizedPath>,
    budget: &ScanBudget,
) -> Option<RuleSelection> {
    let mut methods: Vec<&[u8]> = vec![head.method];
    for name in METHOD_OVERRIDE_HEADERS {
        methods.extend(head.headers.get_all(name.as_bytes()));
    }
    let canonical = path.map_or("/", |p| p.canonical.as_str());
    let others = path.map(other_paths).unwrap_or_default();
    let mut paths: Vec<&str> = vec![canonical];
    paths.extend(others.iter().map(String::as_str));
    policy
        .patches
        .scoped_selection(&methods, &paths, &|| budget.is_over())
}

/// Runs one rule set over `fields` into a fresh findings list.
fn eval_rules(
    set: &RulesSet,
    selection: &RuleSelection,
    fields: &RequestFields<'_>,
    exclusions: Option<&dyn FieldExclusions>,
    state: &mut ScanState,
    budget: &mut ScanBudget,
) -> (Findings, Result<(), EvalError>) {
    let mut out = Findings::new();
    let r = set.evaluate_with(selection, fields, exclusions, state, budget, &mut out);
    (out, r)
}

/// The exclusions of the policy whose operations and paths match the request; `None` when no
/// exclusion does.
fn live_exclusions<'p>(
    policy: &'p CompiledPolicy,
    op: Option<&CompiledOperation>,
    path: Option<&NormalizedPath>,
) -> Option<LiveExclusions<'p>> {
    if policy.exclusions.is_empty() {
        return None;
    }
    let live = policy.exclusions.live(&ExclusionContext {
        operation_id: op.map(|o| o.id.as_str()),
        path: path.map_or("/", |p| p.canonical.as_str()),
    });
    (!live.is_empty()).then_some(live)
}

/// Marks the findings that exclusions suppress. Matches of the signature rules are left out:
/// those rules asked for the exclusions while they ran.
fn exclude_findings(policy: &CompiledPolicy, ctx: &ExclusionContext<'_>, findings: &mut Findings) {
    let judged = |f: &Finding| {
        f.rule.as_deref().is_some_and(|r| {
            policy.signatures.tags(r).is_some() && policy.patches.patch(r).is_none()
        })
    };
    policy.exclusions.apply(
        findings.iter_mut().filter(|f| !judged(f)),
        ctx,
        &|id: &str| policy.patches.tags(id),
    );
}

/// The exclusions for the policy's own virtual patches. They act on patches that only count: a
/// patch that blocks is not switched off by an exclusion.
struct PatchExclusions<'a> {
    live: &'a LiveExclusions<'a>,
    patches: &'a CompiledRules,
}

impl FieldExclusions for PatchExclusions<'_> {
    fn suppressed(&self, hit: &FieldHit<'_>) -> Option<Suppressed<'_>> {
        self.patches
            .patch(hit.rule)
            .is_some_and(|p| p.stage == PatchStage::Count)
            .then(|| self.live.suppressed(hit))
            .flatten()
    }
}

/// The exclusions for head fields. A field that a decoder read out of a query parameter
/// (`/variables/id` of the parameter `variables`) belongs to that parameter.
struct HeadExclusions<'a> {
    live: &'a LiveExclusions<'a>,
    query: &'a [Arg],
    decoded: &'a [(String, Vec<u8>)],
}

impl FieldExclusions for HeadExclusions<'_> {
    fn suppressed(&self, hit: &FieldHit<'_>) -> Option<Suppressed<'_>> {
        self.live.suppressed(hit).or_else(|| {
            let name = hit.field.filter(|_| hit.location == Location::Query)?;
            let inner = name.strip_prefix('/')?;
            let decoded = self.decoded.iter().any(|(n, _)| n == name)
                && !self.query.iter().any(|a| a.name == name.as_bytes());
            decoded.then(|| {
                self.live.suppressed(&FieldHit {
                    field: Some(inner),
                    ..*hit
                })
            })?
        })
    }
}

/// `query.raw` and `uri.raw` hold every query parameter, also those an exclusion names. A rule
/// that was suppressed in a parameter and then matched one of the two keeps that match only when
/// it also matches without the parameter.
fn recheck_raw_query(
    set: &RulesSet,
    selection: &RuleSelection,
    fields: &RequestFields<'_>,
    exclusions: &dyn FieldExclusions,
    state: &mut ScanState,
    budget: &mut ScanBudget,
    found: &Findings,
) -> Result<Vec<Finding>, EvalError> {
    let mut found = found.clone().into_vec();
    let mut only_excluded: Vec<String> = Vec::new();
    for f in &found {
        let raw = f.excluded_by.is_none()
            && f.field.is_none()
            && matches!(f.location, Location::Query | Location::Path);
        let Some(rule) = f.rule.as_deref().filter(|_| raw) else {
            continue;
        };
        let suppressed = |g: &Finding| {
            g.excluded_by.is_some()
                && g.location == Location::Query
                && g.rule.as_deref() == Some(rule)
        };
        if !found.iter().any(suppressed) {
            continue;
        }
        let (Some(info), Some(sel)) = (set.rule(rule), selection.only(set, rule)) else {
            continue;
        };
        let keep = |name: &[u8]| {
            exclusions
                .suppressed(&FieldHit {
                    rule,
                    tags: info.tags,
                    family: info.family.as_str(),
                    location: Location::Query,
                    field: Some(&String::from_utf8_lossy(name)),
                })
                .is_none()
        };
        let query: Vec<Pair<'_>> = fields
            .query
            .iter()
            .filter(|p| keep(p.name))
            .copied()
            .collect();
        let raw_query = fields.query_raw.unwrap_or(b"");
        budget.charge(raw_query.len() as u64, 0)?;
        let kept: Vec<&[u8]> = raw_query
            .split(|b| *b == b'&')
            .filter(|part| parse_args(part, 1).is_ok_and(|a| a.iter().all(|a| keep(&a.name))))
            .collect();
        let raw_query = kept.join(&b'&');
        let mut uri = fields.path_raw.unwrap_or(b"").to_vec();
        uri.push(b'?');
        uri.extend_from_slice(&raw_query);
        let rest = RequestFields {
            query: &query,
            query_raw: Some(&raw_query),
            uri_raw: Some(&uri),
            ..*fields
        };
        let mut fresh = ScanState::new();
        fresh.set_match_metadata(false);
        let (again, r) = eval_rules(set, &sel, &rest, None, &mut fresh, budget);
        r?;
        if again.is_empty() {
            state.unfire(set, rule);
            only_excluded.push(rule.to_owned());
        }
    }
    found.retain(|f| {
        f.excluded_by.is_some()
            || f.field.is_some()
            || !matches!(f.location, Location::Query | Location::Path)
            || !f.rule.as_ref().is_some_and(|r| only_excluded.contains(r))
    });
    Ok(found)
}

/// Findings of the policy's own virtual patches, without expired ones, and whether one of them
/// blocks.
fn patch_findings(policy: &CompiledPolicy, found: Findings) -> (Vec<Finding>, bool) {
    let mut out = Vec::new();
    let mut blocked = false;
    let mut now = None;
    for mut f in found.into_vec() {
        let Some(p) = f.rule.as_deref().and_then(|id| policy.patches.patch(id)) else {
            continue;
        };
        if let Some(exp) = p.expires
            && *now.get_or_insert_with(|| DateTime::<Utc>::from(std::time::SystemTime::now()))
                >= exp
        {
            continue;
        }
        f.counted = false;
        blocked |= p.stage == PatchStage::Block;
        out.push(f);
    }
    (out, blocked)
}

/// One request's inspection state.
pub struct Transaction {
    policy: Option<Arc<CompiledPolicy>>,
    fixed: Option<PolicySelection>,
    meta: TxMeta,
    phase: TxPhase,
    findings: Findings,
    hard: Option<Hard>,
    failure: Option<Reason>,
    detail: Option<&'static str>,
    accept: Option<Vec<u8>>,
    mode: Mode,
    enforcement: Enforcement,
    path: Option<NormalizedPath>,
    query: Vec<Arg>,
    cookies: Vec<Cookie>,
    operation: Option<usize>,
    scored_classes: Vec<ViolationClass>,
    body: Option<BodyState>,
    head_free: Vec<HeadField>,
    /// Fields under `x-fastwaf-sensitive` (parameter names, body pointers): their findings
    /// keep no payload snippet.
    sensitive: Vec<(Location, String)>,
    /// Tags of the matching static `tag` rules, for `x-fastwaf-tags`.
    tags: Vec<String>,
    body_free: FreeTextSet,
    flat_body: FlatBody,
    xml_body: bool,
    client_ip_text: Option<String>,
    multipart_filenames: Vec<(String, String)>,
    multipart_headers: Vec<(String, String)>,
    body_text: Vec<(String, Vec<u8>)>,
    /// Text inside a body that is one whole file ([`Transaction::file_signatures`]).
    file_text: Vec<(String, Vec<u8>)>,
    body_raw: Option<Vec<u8>>,
    body_copy: Option<Vec<u8>>,
    body_media: Option<MediaType>,
    view: Option<ViewFacts>,
    client_geo: fastwaf_core::ClientGeo,
    client_ja4: Option<fastwaf_core::Ja4>,
    challenge_keys: Option<Arc<fastwaf_core::ChallengeKeys>>,
    file_scanner: Option<Arc<dyn fastwaf_core::FileScanner>>,
    /// Who sends the request, when the policy verifies tokens.
    caller: Option<fastwaf_core::Caller>,
    /// A visit wants the uploaded files; the complete ones; they are being scanned.
    keep_files: bool,
    /// A visit reads a field of the body.
    keep_field: bool,
    /// A visit wants the body as it is on the wire.
    feed_raw: bool,
    /// The operation declares the media type of the body.
    declared_media: bool,
    /// The operation declares the body as binary.
    opaque: bool,
    /// The operator expects binary data of this type ([`expects_data`]): of data without a parser
    /// only the leading text is inspected.
    data_type: bool,
    /// A line of an NDJSON body is not JSON.
    ndjson_invalid: bool,
    /// The decoded body, for that field or for the scan of the file it is.
    raw_body: Option<Vec<u8>>,
    raw_is_file: bool,
    /// Names and values of the parts of a multipart body.
    part_values: Option<Vec<(String, String)>>,
    files: Vec<bytes::Bytes>,
    scanning: bool,
    /// Page of a guard's challenge.
    challenge: Option<String>,
    static_rule: Option<String>,
    skip_inspection: bool,
    /// The path as sent resolves to the routing form the same way on every server
    /// ([`PathIssues::UNRESOLVED`] not set): the matched operation's relaxations
    /// (`x-fastwaf-mode: monitor`, `x-fastwaf-skip-signatures`, an `x-fastwaf-max-body` above
    /// the policy's, `x-fastwaf-skip-signatures` on a parameter or schema) apply only then.
    op_relaxed: bool,
    /// The operation was found by [`CompiledApi::near`]. It adds checks and relaxes nothing: what
    /// the document or an exclusion switches off for the operation stays on.
    loose_path: bool,
    oversize_allowed: bool,
    uninspected_body: bool,
    budget: ScanBudget,
    cancel: Option<Arc<AtomicBool>>,
    /// See [`Transaction::set_deadline`]: the deadline and the window.
    deadline: Option<(Instant, Duration)>,
    cpu_budget: Duration,
    cpu_spent: Duration,
    wall_ceiling: Duration,
    wall_spent: Duration,
    call_started: Option<Instant>,
    sig_state: ScanState,
    patch_state: ScanState,
    /// Virtual-patch selection narrowed by patch scopes at step 2 (`None`: every patch).
    patch_selection: Option<RuleSelection>,
    /// The binding reference: the route part of rate-limit keys.
    route_key: Option<Arc<str>>,
    /// See [`Transaction::set_route_kind`].
    route_kind: Option<RouteKind>,
    rate_limit: Option<RateLimitHit>,
    verdict: Option<Verdict>,
    /// Context of a hard reason recorded where it was decided (static, protocol, header and
    /// body limits); rate limits and parser limits are derived in [`Transaction::hard_context`].
    hard_ctx: Option<Box<HardContext>>,
    /// Declared `content-length`.
    content_length: Option<u64>,
    /// The body limit in force (operation or policy).
    body_limit: u64,
    /// Body bytes received.
    body_seen: u64,
    body_decoded: u64,
    /// Pipeline step in progress, for the decision trace.
    cur_step: detail::TraceStep,
    /// The step the failure mode was set in.
    failure_step: Option<detail::TraceStep>,
    /// Guards and rate limits (step 3): the position in them, across pending checks.
    limits: limits::LimitState,
    /// Protocol decoders of the request body.
    decoders: Vec<Box<dyn BodySession>>,
    /// The body is a message stream without a total limit, judged part by part.
    message_stream: bool,
    /// The adapter passes a message stream part by part whatever the policy's body mode is.
    parts: bool,
    /// Findings that were judged with an earlier part of the message stream.
    scored_until: usize,
    /// Query values decoders found.
    decoded_query: Vec<(String, Vec<u8>)>,
    /// Response phases (policies with a response processor or a guard that learns from
    /// responses).
    response: Option<Box<response::ResponseState>>,
    response_changes: ResponseChanges,
    response_decided: bool,
    response_bodyless: bool,
    /// When the request was decided; set only when the response is wanted.
    decided_at: Option<Instant>,
    /// Guards that learn from outcomes and let this request through (indexes in the policy).
    admitted_by: Vec<usize>,
    /// Guards that follow this request until its response.
    visits: Vec<Box<dyn fastwaf_core::GuardVisit>>,
    /// Shape of the JSON body, when a visit wants it.
    shape: Option<fastwaf_core::shape::ShapeBuilder>,
    /// Decoded bytes the decoders produced for what is judged next.
    decoded_bytes: usize,
}

impl Transaction {
    fn blank(meta: TxMeta) -> Self {
        Transaction {
            policy: None,
            fixed: None,
            meta,
            phase: TxPhase::Head,
            findings: Findings::new(),
            hard: None,
            failure: None,
            detail: None,
            accept: None,
            mode: Mode::EnforceKnown,
            enforcement: Enforcement::Enforced,
            path: None,
            query: Vec::new(),
            cookies: Vec::new(),
            operation: None,
            scored_classes: Vec::new(),
            body: None,
            head_free: Vec::new(),
            sensitive: Vec::new(),
            tags: Vec::new(),
            body_free: FreeTextSet::default(),
            flat_body: FlatBody::None,
            xml_body: false,
            client_ip_text: None,
            multipart_filenames: Vec::new(),
            multipart_headers: Vec::new(),
            body_text: Vec::new(),
            file_text: Vec::new(),
            body_raw: None,
            body_copy: None,
            body_media: None,
            view: None,
            static_rule: None,
            skip_inspection: false,
            op_relaxed: true,
            loose_path: false,
            oversize_allowed: false,
            uninspected_body: false,
            client_geo: fastwaf_core::ClientGeo::default(),
            client_ja4: None,
            challenge_keys: None,
            file_scanner: None,
            caller: None,
            keep_files: false,
            keep_field: false,
            feed_raw: false,
            declared_media: false,
            opaque: false,
            data_type: false,
            ndjson_invalid: false,
            raw_body: None,
            raw_is_file: false,
            part_values: None,
            files: Vec::new(),
            scanning: false,
            challenge: None,
            budget: ScanBudget::unlimited(),
            cancel: None,
            deadline: None,
            cpu_budget: Duration::MAX,
            cpu_spent: Duration::ZERO,
            wall_ceiling: Duration::MAX,
            wall_spent: Duration::ZERO,
            call_started: None,
            sig_state: ScanState::new(),
            patch_state: ScanState::new(),
            patch_selection: None,
            route_key: None,
            route_kind: None,
            rate_limit: None,
            verdict: None,
            hard_ctx: None,
            content_length: None,
            body_limit: 0,
            body_seen: 0,
            body_decoded: 0,
            cur_step: detail::TraceStep::Route,
            failure_step: None,
            limits: limits::LimitState::default(),
            decoders: Vec::new(),
            message_stream: false,
            parts: false,
            scored_until: 0,
            decoded_query: Vec::new(),
            response: None,
            response_changes: ResponseChanges::default(),
            response_decided: false,
            response_bodyless: false,
            decided_at: None,
            admitted_by: Vec::new(),
            visits: Vec::new(),
            shape: None,
            decoded_bytes: 0,
        }
    }

    /// A transaction for one policy.
    pub fn new(policy: Arc<CompiledPolicy>, meta: TxMeta) -> Self {
        let mode = policy.ir.mode;
        let enforcement = if policy.ir.shadow {
            Enforcement::Shadow
        } else if mode == Mode::Monitor {
            Enforcement::Monitor
        } else {
            Enforcement::Enforced
        };
        let ms = policy.ir.timeouts.request_cpu_budget_ms;
        let mut tx = Self::blank(meta);
        tx.mode = mode;
        tx.enforcement = enforcement;
        tx.budget = ScanBudget::from_cpu_budget_ms(ms);
        tx.cpu_budget = Duration::from_millis(ms);
        tx.wall_ceiling = DEFAULT_WALL_CEILING.max(tx.cpu_budget);
        tx.policy = Some(policy);
        tx
    }

    /// Evaluates the policy in monitor mode, whatever its own mode is: the gateway put the
    /// listener under an `Observe` override.
    pub fn observe_only(&mut self) {
        if self.enforcement == Enforcement::Enforced {
            self.mode = Mode::Monitor;
            self.enforcement = Enforcement::Monitor;
        }
    }

    /// A body that a decoder reads as a stream of messages (gRPC) comes part by part, also
    /// under a policy with a buffered body mode: such a stream may never end, and the client
    /// may wait for an answer to each message.
    pub fn pass_messages_in_parts(&mut self) {
        self.parts = true;
    }

    /// Whether a decoder reads the request body as a stream of messages, so that every part is
    /// decided on its own. Known after the request headers.
    pub fn reads_body_messages(&self) -> bool {
        self.message_stream
    }

    /// Sets the wall-clock ceiling of the request's evaluation: the safety net for an
    /// evaluation that makes no CPU progress, never shorter than the CPU budget (default
    /// [`DEFAULT_WALL_CEILING`]). The CPU budget itself (`timeouts.requestCpuBudget`) counts
    /// only the CPU time the evaluating thread consumed.
    pub fn set_wall_ceiling(&mut self, ceiling: Duration) {
        if self.policy.is_some() {
            self.wall_ceiling = ceiling.max(self.cpu_budget);
        }
    }

    /// Sets a flag that ends the evaluation once it is set, within milliseconds: the caller has
    /// answered without it.
    pub fn set_cancel(&mut self, cancel: Arc<AtomicBool>) {
        self.budget = std::mem::replace(&mut self.budget, ScanBudget::unlimited())
            .with_cancel(Some(Arc::clone(&cancel)));
        self.cancel = Some(cancel);
    }

    /// Sets when the caller needs the answer to its next call; an evaluation that is still
    /// running then ends with the failure mode. `window` is the time from the arrival of the
    /// message to the deadline. Without a deadline only the budget and the ceiling count.
    pub fn set_deadline(&mut self, deadline: Instant, window: Duration) {
        self.deadline = Some((deadline, window));
    }

    /// Whether the request body or the response body is compressed, so that a small part of it
    /// can be a lot of work.
    pub fn reads_coded_body(&self) -> bool {
        self.body.as_ref().is_some_and(|b| b.decoder.is_some())
            || self.response.as_ref().is_some_and(|r| r.coded())
    }

    /// Sets the country and network of the client address, for guards. Before the head.
    pub fn set_client_geo(&mut self, geo: fastwaf_core::ClientGeo) {
        self.client_geo = geo;
    }

    /// Sets the keys that sign browser challenges. Before the head.
    pub fn set_challenge_keys(&mut self, keys: Arc<fastwaf_core::ChallengeKeys>) {
        self.challenge_keys = Some(keys);
    }

    /// Sets the scanner of uploaded files. Before the head.
    pub fn set_file_scanner(&mut self, scanner: Arc<dyn fastwaf_core::FileScanner>) {
        self.file_scanner = Some(scanner);
    }

    /// Sets the TLS fingerprint of the client, for guards. Before the head.
    pub fn set_client_ja4(&mut self, ja4: Option<fastwaf_core::Ja4>) {
        self.client_ja4 = ja4;
    }

    /// Sets the reference of the binding the request resolved to (`httproute/<ns>/<name>/rule/0`,
    /// `middleware/<ns>/<name>`): the route that `route` and `clientIPAndRoute` rate limits
    /// count per. Without it every request of the policy counts as one route.
    pub fn set_route_key(&mut self, key: Arc<str>) {
        self.route_key = Some(key);
    }

    /// Sets the kind of the route, when it is known. gRPC media types are accepted on a
    /// `GRPCRoute`; on an `HTTPRoute` without gRPC inspection they are types without a parser
    /// like any other. Before the head.
    pub fn set_route_kind(&mut self, kind: Option<RouteKind>) {
        self.route_kind = kind;
    }

    /// Match metadata on findings (contract §15.12.3), on by default; off only for
    /// measurements.
    pub fn set_match_metadata(&mut self, on: bool) {
        self.sig_state.set_match_metadata(on);
        self.patch_state.set_match_metadata(on);
    }

    /// Payload capture (contract §15.12.5): findings with a match position keep a plaintext
    /// snippet of at most `max_bytes` (≤ 256) around the match for the data plane to seal; 0
    /// (the default) keeps none.
    pub fn set_capture(&mut self, max_bytes: usize) {
        self.sig_state.set_capture(max_bytes);
        self.patch_state.set_capture(max_bytes);
    }

    /// The context of the hard reason for the audit event (`hardContext`, contract §15.12.3),
    /// also when monitor or shadow mode let the request through.
    pub fn hard_context(&self) -> Option<HardContext> {
        if self.rate_limit.is_none() {
            return self.other_hard_context();
        }
        let hit = self.rate_limit?;
        let rule = self.policy.as_ref()?.ir.rate_limits.get(hit.index)?;
        let key_value = match (hit.identity, rule.key) {
            (Some(kind), _) => Some(kind.to_owned()),
            (None, RateLimitKey::ClientIp) => None,
            (None, RateLimitKey::Route | RateLimitKey::ClientIpAndRoute) => {
                Some(self.route_key.as_deref().unwrap_or("").to_owned())
            }
        };
        Some(HardContext::RateLimit(RateLimitContext {
            name: rule.name.clone(),
            limit: rule.requests,
            window_millis: rule.period_ms,
            burst: rule.burst,
            key: rule.key,
            key_value,
            observed: hit.observed,
            retry_after_seconds: retry_after_seconds(hit.retry_after),
            scope: self
                .policy
                .as_ref()?
                .limiters
                .get(hit.index)
                .map_or(RateLimitContext::SCOPE_POD, |l| l.scope()),
        }))
    }

    /// CPU time charged to the request budget so far (thread CPU time of every phase call).
    pub fn cpu_spent(&self) -> Duration {
        self.cpu_spent
    }

    /// A transaction for a policy selection (unmapped actions answer at the headers).
    pub fn from_selection(selection: PolicySelection, meta: TxMeta) -> Self {
        match selection {
            PolicySelection::Policy(p) => Self::new(p, meta),
            other => {
                let mut tx = Self::blank(meta);
                tx.fixed = Some(other);
                tx
            }
        }
    }

    /// Findings so far.
    pub fn findings(&self) -> &Findings {
        &self.findings
    }

    /// Stable code of the hard reason or notable condition (`protocol.duplicateContentLength`,
    /// `json.duplicateKey`, `body.partial`, `static.deny`, `budget.exceeded`, ...), for the
    /// audit event.
    pub fn detail(&self) -> Option<&'static str> {
        self.detail
    }

    /// Ids of signature and virtual-patch rules that hit their backtrack limit during this
    /// request, each once. They counted as not matching the field and did not fail the
    /// request; the data plane counts them in `fastwaf_rule_backtrack_limit_total` and adds an
    /// audit note.
    pub fn backtrack_limited_rules(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for id in self
            .sig_state
            .backtrack_limited()
            .iter()
            .chain(self.patch_state.backtrack_limited())
        {
            if !out.contains(id) {
                out.push(id.clone());
            }
        }
        out
    }

    /// The verdict, once decided.
    pub fn verdict(&self) -> Option<&Verdict> {
        self.verdict.as_ref()
    }

    /// The normalized path, after the headers.
    pub fn normalized_path(&self) -> Option<&NormalizedPath> {
        self.path.as_ref()
    }

    /// Parsed query arguments.
    pub fn query(&self) -> &[Arg] {
        &self.query
    }

    /// Parsed cookies.
    pub fn cookies(&self) -> &[Cookie] {
        &self.cookies
    }

    /// The matched operation id.
    pub fn operation_id(&self) -> Option<&str> {
        let api = self.policy.as_ref()?.api.as_ref()?;
        Some(api.operations.get(self.operation?)?.id.as_str())
    }

    /// Effective mode (policy mode or `x-fastwaf-mode` of the operation).
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Free-text head fields (parameters and undeclared query arguments).
    pub fn head_free_text(&self) -> &[HeadField] {
        &self.head_free
    }

    /// Free-text body fields (and body member names, [`FreeTextSet::names`]).
    pub fn body_free_text(&self) -> &FreeTextSet {
        &self.body_free
    }

    /// Multipart file names: (part name, file name).
    pub fn multipart_filenames(&self) -> &[(String, String)] {
        &self.multipart_filenames
    }

    /// Multipart part header lines: (part name, `name: value`).
    pub fn multipart_part_headers(&self) -> &[(String, String)] {
        &self.multipart_headers
    }

    /// The static rule that matched (deny or allow), if any.
    pub fn static_rule(&self) -> Option<&str> {
        self.static_rule.as_deref()
    }

    /// True when a static `allow` rule matched (steps 4–7 skipped, ADR-21).
    pub fn inspection_skipped(&self) -> bool {
        self.skip_inspection
    }

    /// The failure-mode reason (`budget_exceeded`, `internal_error`), if one occurred.
    pub fn failure(&self) -> Option<Reason> {
        self.failure
    }

    /// Bytes charged to the request budget so far.
    pub fn budget_bytes(&self) -> u64 {
        self.budget.bytes_scanned()
    }

    /// The CPU time the evaluation may use, with what the body added so far.
    pub fn cpu_budget(&self) -> Duration {
        self.cpu_budget
    }

    /// True when the body was not inspected (oversize allowed, pass-through encoding).
    pub fn body_uninspected(&self) -> bool {
        self.uninspected_body || self.oversize_allowed
    }

    fn set_hard(&mut self, reason: Reason, status: u16, code: &'static str) {
        if self.hard.is_none() {
            self.hard = Some(Hard { reason, status });
            self.detail = Some(code);
        }
    }

    fn set_failure(&mut self, reason: Reason, code: &'static str) {
        if self.failure.is_none() {
            let reason = self.late_reason(reason);
            self.failure = Some(reason);
            self.failure_step = Some(self.cur_step);
            self.detail.get_or_insert(code);
        }
    }

    /// Charges parser/validator work to the request budget.
    fn charge(&mut self, bytes: usize) -> bool {
        if self.failure.is_some() {
            return false;
        }
        if self.budget.charge(bytes as u64, 0).is_err() {
            self.set_failure(Reason::BudgetExceeded, self.budget_detail());
            return false;
        }
        true
    }

    /// True when the time of the request is over; the reason is then set.
    fn out_of_time(&mut self) -> bool {
        let over = self.budget.check_time().is_err();
        if over {
            self.set_failure(Reason::BudgetExceeded, self.budget_detail());
        }
        over
    }

    /// `overloaded` instead of `budget_exceeded` for an evaluation that the deadline ended before
    /// it had the CPU time of the policy, although the message left room for it.
    fn late_reason(&self, reason: Reason) -> Reason {
        let (Some((deadline, window)), Some(policy)) = (self.deadline, self.policy.as_ref()) else {
            return reason;
        };
        if reason != Reason::BudgetExceeded
            || !matches!(
                self.budget.exhausted_by(),
                None | Some(BudgetLimit::WallClock)
            )
            || Instant::now() < deadline
        {
            return reason;
        }
        let base = Duration::from_millis(policy.ir.timeouts.request_cpu_budget_ms);
        let used = self.cpu_spent + self.budget.segment_cpu().unwrap_or(window);
        if used < base && window >= base {
            Reason::Overloaded
        } else {
            reason
        }
    }

    /// Starts a phase call: a synchronous segment on the calling thread, charged by that
    /// thread's CPU time (see [`ScanBudget::with_segment`]) and bounded in wall time by what is
    /// left of the ceiling.
    fn enter(&mut self) {
        let now = Instant::now();
        self.call_started = Some(now);
        let cpu_left = self.cpu_budget.saturating_sub(self.cpu_spent);
        let wall_left = self.wall_ceiling.saturating_sub(self.wall_spent);
        let b = std::mem::replace(&mut self.budget, ScanBudget::unlimited());
        self.budget = b.with_segment(now, thread_cpu_time(), cpu_left, wall_left);
        if let Some((deadline, _)) = self.deadline {
            let b = std::mem::replace(&mut self.budget, ScanBudget::unlimited());
            self.budget = b.with_deadline(deadline);
        }
    }

    /// Adds time for a body that grew from `before` to `now` bytes: for every full
    /// [`GROWTH_STEP`] a fifth of the budget of the policy. `before` and `now` are [`growth`].
    /// The wall-clock ceiling and the deadline of the caller stay.
    fn grow_budget(&mut self, before: u64, now: u64) {
        let steps = now / GROWTH_STEP - before / GROWTH_STEP;
        if steps == 0 {
            return;
        }
        let Some(policy) = self.policy.as_ref() else {
            return;
        };
        let base = Duration::from_millis(policy.ir.timeouts.request_cpu_budget_ms);
        let steps = u32::try_from(steps).unwrap_or(u32::MAX);
        let more = (base / GROWTH_PART).saturating_mul(steps);
        self.cpu_budget = self.cpu_budget.saturating_add(more);
        self.budget.extend(more);
    }

    fn leave(&mut self) {
        if let Some(t) = self.call_started.take() {
            let wall = t.elapsed();
            let used = self.budget.segment_cpu().unwrap_or(wall).min(wall);
            self.cpu_spent = self.cpu_spent.saturating_add(used);
            self.wall_spent = self.wall_spent.saturating_add(wall);
        }
    }

    /// The audit detail of a budget stop: `budget.wallClock` when the wall-clock ceiling or the
    /// caller's deadline stopped it, else `budget.exceeded` (CPU time, bytes or regex calls).
    fn budget_detail(&self) -> &'static str {
        if matches!(
            self.budget.exhausted_by(),
            Some(BudgetLimit::WallClock | BudgetLimit::Cancelled)
        ) {
            "budget.wallClock"
        } else {
            "budget.exceeded"
        }
    }

    fn push_violation(
        &mut self,
        class: ViolationClass,
        keyword: &str,
        location: Location,
        field: Option<String>,
    ) {
        let Some(policy) = self.policy.as_ref() else {
            return;
        };
        let action = policy.ir.violation_actions.get(&class).copied();
        let block_status = policy.ir.block_response.status;
        let s = &policy.ir.violation_scores;
        let base = match class {
            ViolationClass::UndefinedEndpoint => s.undefined_endpoint,
            ViolationClass::UndefinedParameter => s.undefined_parameter,
            ViolationClass::TypeMismatch => s.type_mismatch,
            ViolationClass::RequiredMissing => s.required_missing,
            ViolationClass::BodySchema => s.body_schema,
            ViolationClass::ContentType => s.content_type,
            ViolationClass::AuthMissing => s.auth_missing,
        };
        let score = match (action, self.mode, class) {
            (Some(ViolationAction::Ignore), _, _) => return,
            (Some(ViolationAction::Log), _, _) => 0,
            (Some(ViolationAction::Block), _, _) => {
                let reason = if class == ViolationClass::ContentType {
                    Reason::ContentTypeMismatch
                } else {
                    Reason::OpenapiViolation
                };
                self.set_hard(reason, block_status, "openapi.violationAction");
                base
            }
            // Records: a request of a strict operation is not refused for them.
            (None, _, ViolationClass::UndefinedEndpoint) if keyword != ENDPOINT => 0,
            (None, Mode::EnforceKnown, ViolationClass::UndefinedEndpoint) => return,
            (None, Mode::Monitor, ViolationClass::UndefinedEndpoint) => 0,
            (None, Mode::Monitor | Mode::EnforceKnown, ViolationClass::UndefinedParameter) => 0,
            (None, _, _) => base,
        };
        let score = if self.scored_classes.contains(&class) {
            0
        } else {
            self.scored_classes.push(class);
            score
        };
        self.findings.push(Finding {
            kind: FindingKind::Openapi,
            rule: None,
            family: None,
            paranoia: None,
            class: Some(class),
            keyword: Some(keyword.chars().take(64).collect()),
            score,
            counted: true,
            location,
            field: field.map(|f| f.chars().take(512).collect()),
            transforms: Vec::new(),
            excluded_by: None,
            severity: None,
            above_blocking_paranoia: false,
            match_meta: None,
        });
    }

    fn block_response(&self, status: u16) -> Option<BlockResponse> {
        let policy = self.policy.as_ref()?;
        let br = &policy.ir.block_response;
        if let (Some(ct), Some(body)) = (br.content_type, br.body.as_deref())
            && let Ok(r) = BlockResponse::custom(status, ct, body, &self.meta.request_id)
        {
            return Some(r);
        }
        BlockResponse::builtin(
            status,
            &self.meta.request_id,
            BodyFlavor::from_accept(self.accept.as_deref()),
        )
        .ok()
    }

    fn dominant_reason(&self) -> Option<Reason> {
        let mut best: Option<&Finding> = None;
        for f in self.findings.iter() {
            if !f.counted || f.excluded_by.is_some() {
                continue;
            }
            if best.is_none_or(|b| f.score > b.score) {
                best = Some(f);
            }
        }
        best.map(|f| match f.kind {
            FindingKind::Normalization if f.location == Location::Path => Reason::PathNormalization,
            FindingKind::Normalization if f.rule.as_deref() == Some(CT_NOT_ALLOWED) => {
                Reason::ContentTypeMismatch
            }
            FindingKind::Normalization => Reason::ParseError,
            FindingKind::Openapi if f.class == Some(ViolationClass::ContentType) => {
                Reason::ContentTypeMismatch
            }
            FindingKind::Openapi => Reason::OpenapiViolation,
            FindingKind::Signature | FindingKind::Detector => Reason::SignatureScore,
        })
    }

    fn failure_verdict(&self, reason: Reason, score: u32, threshold: u32) -> Verdict {
        let mode = self
            .policy
            .as_ref()
            .map_or(FailureMode::FailClosed, |p| p.ir.failure_mode);
        match mode {
            FailureMode::FailOpen => Verdict::log(reason, score, threshold),
            FailureMode::FailClosed if self.enforcement != Enforcement::Enforced => {
                Verdict::suppressed_block(reason, score, threshold)
            }
            FailureMode::FailClosed => BlockResponse::fail_closed(
                reason,
                &self.meta.request_id,
                BodyFlavor::from_accept(self.accept.as_deref()),
            )
            .and_then(|r| Verdict::fail_closed(reason, r))
            .unwrap_or_else(|_| Verdict::suppressed_block(reason, score, threshold)),
        }
    }

    /// Step 9: anomaly score and the decision per mode.
    fn decide(&mut self) -> Verdict {
        if let Some(fixed) = &self.fixed {
            return match fixed {
                PolicySelection::FailClosed => BlockResponse::fail_closed(
                    Reason::Unmapped,
                    &self.meta.request_id,
                    BodyFlavor::from_accept(self.accept.as_deref()),
                )
                .and_then(|r| Verdict::fail_closed(Reason::Unmapped, r))
                .unwrap_or_else(|_| Verdict::allow()),
                _ => Verdict::allow(),
            };
        }
        let Some(policy) = self.policy.as_ref() else {
            return Verdict::allow();
        };
        let threshold = policy.ir.signatures.threshold;
        let block_status = policy.ir.block_response.status;
        let score = self.findings.score();
        let block = if let Some(h) = self.hard {
            Some((h.reason, h.status))
        } else if score >= threshold && score > 0 {
            Some((
                self.dominant_reason().unwrap_or(Reason::OpenapiViolation),
                block_status,
            ))
        } else {
            None
        };
        if block.is_none()
            && let Some(reason) = self.failure
        {
            return self.failure_verdict(reason, score, threshold);
        }
        match block {
            Some((reason, status)) => {
                if self.enforcement != Enforcement::Enforced {
                    return Verdict::suppressed_block(reason, score, threshold);
                }
                let page = self
                    .challenge
                    .as_ref()
                    .filter(|_| reason == Reason::BotProtection)
                    .and_then(|p| BlockResponse::page(403, p.clone(), &self.meta.request_id).ok());
                let mut response = page
                    .or_else(|| self.block_response(status))
                    .or_else(|| self.block_response(400));
                if reason == Reason::RateLimited
                    && let Some(hit) = self.rate_limit
                {
                    response =
                        response.map(|r| r.with_retry_after(retry_after_seconds(hit.retry_after)));
                }
                if status == 401 {
                    response = response.map(BlockResponse::with_challenge);
                }
                if let Some(after) = self.limits.guard_retry_after(reason) {
                    response = response.map(|r| r.with_retry_after(retry_after_seconds(after)));
                }
                match response.map(|r| Verdict::block(reason, r, score, threshold)) {
                    Some(Ok(v)) => v,
                    _ => Verdict::suppressed_block(reason, score, threshold),
                }
            }
            None if self.oversize_allowed => Verdict::log(Reason::BodyOversize, score, threshold),
            None if !self.findings.is_empty() || self.uninspected_body => Verdict::log(
                self.dominant_reason().unwrap_or(Reason::Allowed),
                score,
                threshold,
            ),
            None => Verdict::allow(),
        }
    }

    fn done(&mut self) -> Step {
        self.cur_step = detail::TraceStep::Score;
        self.withhold_sensitive();
        self.step8_exclusions();
        let mut v = self.decide();
        if !self.tags.is_empty() && v.action != Action::Block {
            if v.would_be.is_none() {
                v = Verdict::tag(
                    v.reason,
                    std::mem::take(&mut self.tags),
                    v.score,
                    v.threshold,
                );
            } else {
                v.tags = std::mem::take(&mut self.tags);
            }
        }
        if v.action == Action::Block {
            self.release_guards();
        }
        self.verdict = Some(v.clone());
        self.phase = TxPhase::Done;
        self.body = None;
        self.release_body();
        if self
            .policy
            .as_ref()
            .is_some_and(|p| p.needs.response_headers)
        {
            self.decided_at = Some(Instant::now());
        }
        Step::Done(v)
    }

    /// Drops the payload snippets of findings in `x-fastwaf-sensitive` fields.
    fn withhold_sensitive(&mut self) {
        let whole = self
            .policy
            .as_ref()
            .and_then(|p| p.api.as_ref())
            .and_then(|a| a.operations.get(self.operation?))
            .is_some_and(|op| op.sensitive);
        if whole {
            for f in self.findings.iter_mut() {
                if let Some(m) = f.match_meta.as_mut() {
                    m.snippet = None;
                }
            }
            return;
        }
        if self.sensitive.is_empty() {
            return;
        }
        for f in self.findings.iter_mut() {
            if f.match_meta.as_ref().is_none_or(|m| m.snippet.is_none()) {
                continue;
            }
            let Some(field) = f.field.as_deref() else {
                continue;
            };
            let hit = self.sensitive.iter().any(|(loc, name)| {
                *loc == f.location
                    && match field.get(..name.len()) {
                        Some(head) => {
                            let same = if *loc == Location::Header {
                                head.eq_ignore_ascii_case(name)
                            } else {
                                head == name
                            };
                            same && matches!(
                                field.as_bytes().get(name.len()),
                                None | Some(b'/' | b'[')
                            )
                        }
                        None => false,
                    }
            });
            if hit && let Some(m) = f.match_meta.as_mut() {
                m.snippet = None;
            }
        }
    }

    /// Step 1: static deny/allow/tag rules. Returns true when a deny rule decided the request.
    fn step1_static_rules(&mut self, policy: &CompiledPolicy, head: &RequestHead<'_>) -> bool {
        if policy.statics.is_empty() {
            return false;
        }
        let path = self.path.as_ref().map_or("/", |p| p.canonical.as_str());
        let others = self.path.as_ref().map(other_paths).unwrap_or_default();
        let req = StaticRequest {
            client_ip: head.client_ip,
            method: head.method,
            path,
            other_paths: &others,
            resolved: self
                .path
                .as_ref()
                .is_none_or(|p| !p.issues.intersects(PathIssues::UNRESOLVED)),
            headers: head.headers,
        };
        let stop = || self.budget.is_over();
        let outcome = policy.statics.evaluate_until(&req, &stop);
        let tags = match &outcome {
            Ok(StaticOutcome::Deny(_)) => Ok(Vec::new()),
            _ => policy.statics.tags_until(&req, &stop),
        };
        let (Ok(outcome), Ok(tags)) = (outcome, tags) else {
            self.out_of_time();
            return true;
        };
        if !matches!(outcome, StaticOutcome::Deny(_)) {
            self.tags = tags;
        }
        match outcome {
            StaticOutcome::None => false,
            StaticOutcome::Deny(name) => {
                self.hard_ctx = detail::static_context(policy, name, head)
                    .map(|c| Box::new(HardContext::Static(c)));
                self.static_rule = Some(name.to_owned());
                let status = policy.ir.block_response.status;
                self.set_hard(Reason::StaticDeny, status, "static.deny");
                true
            }
            StaticOutcome::Allow(name) => {
                self.static_rule = Some(name.to_owned());
                self.skip_inspection = true;
                self.detail.get_or_insert("static.allow");
                false
            }
        }
    }

    /// Takes virtual patch findings: `block` stage patches set the hard reason, `count` stage
    /// patches are logged (not counted). Returns true when a patch blocks.
    fn take_patch_findings(&mut self, policy: &CompiledPolicy, found: Findings) -> bool {
        let (found, blocked) = patch_findings(policy, found);
        self.findings.extend(found);
        if blocked {
            let status = policy.ir.block_response.status;
            self.set_hard(Reason::VirtualPatch, status, "virtualPatch.block");
        }
        blocked
    }

    fn eval_error(&mut self, e: &EvalError) {
        match e {
            EvalError::BudgetExceeded => self.set_failure(e.reason(), self.budget_detail()),
        }
    }

    /// Step 2: virtual patches on head fields. Returns true when the request is decided.
    fn step2_virtual_patches(&mut self, policy: &CompiledPolicy, head: &RequestHead<'_>) -> bool {
        let Some((set, sel)) = policy.patches.parts() else {
            return false;
        };
        if policy.patches.has_scopes() {
            self.patch_selection = scope_selection(policy, head, self.path.as_ref(), &self.budget);
        }
        let sel = self.patch_selection.as_ref().unwrap_or(sel);
        let (found, r) = {
            let pairs = all_head_pairs(&self.query, &self.cookies, head, self.path.as_ref());
            let raw = head_raw(head, self.path.as_ref(), self.client_ip_text.as_deref());
            let fields = pairs.fields(head, raw);
            let live = live_exclusions(policy, None, self.path.as_ref());
            let judge = live.as_ref().map(|live| PatchExclusions {
                live,
                patches: &policy.patches,
            });
            let judge = judge.as_ref().map(|j| j as &dyn FieldExclusions);
            eval_rules(
                set,
                sel,
                &fields,
                judge,
                &mut self.patch_state,
                &mut self.budget,
            )
        };
        let blocked = self.take_patch_findings(policy, found);
        if let Err(e) = r {
            self.eval_error(&e);
            return true;
        }
        blocked
    }

    /// Step 5: signatures on head fields (type-aware for a matched operation).
    fn step5_head_signatures(
        &mut self,
        policy: &CompiledPolicy,
        head: &RequestHead<'_>,
        op: Option<&CompiledOperation>,
    ) -> bool {
        if self.skip_inspection || op.is_some_and(|o| o.skip_signatures && self.op_relaxed) {
            return false;
        }
        let (Some(set), Some(sel)) = (policy.signatures.rule_set(), policy.signatures.selection())
        else {
            return false;
        };
        let (found, r) = {
            let pairs = match op {
                Some(op) => typed_head_pairs(
                    op,
                    &self.head_free,
                    &self.query,
                    &self.cookies,
                    head,
                    self.path.as_ref(),
                ),
                None => all_head_pairs(&self.query, &self.cookies, head, self.path.as_ref()),
            };
            let mut pairs = pairs;
            pairs.query.extend(
                self.decoded_query
                    .iter()
                    .map(|(n, v)| Pair::new(n.as_bytes(), v)),
            );
            if !policy.ir.signatures.inspect_vendor_cookies {
                blank_vendor_cookies(&mut pairs, op);
            }
            let raw = head_raw(head, self.path.as_ref(), self.client_ip_text.as_deref());
            let fields = pairs.fields(head, raw);
            let named = op.filter(|_| !self.loose_path);
            let live = live_exclusions(policy, named, self.path.as_ref());
            let judge = live.as_ref().map(|live| HeadExclusions {
                live,
                query: &self.query,
                decoded: &self.decoded_query,
            });
            let judge = judge.as_ref().map(|j| j as &dyn FieldExclusions);
            let (state, budget) = (&mut self.sig_state, &mut self.budget);
            match (eval_rules(set, sel, &fields, judge, state, budget), judge) {
                ((found, Ok(())), Some(j)) => {
                    match recheck_raw_query(set, sel, &fields, j, state, budget, &found) {
                        Ok(kept) => (kept, Ok(())),
                        Err(e) => (found.into_vec(), Err(e)),
                    }
                }
                ((found, r), _) => (found.into_vec(), r),
            }
        };
        self.findings.extend(found);
        if let Err(e) = r {
            self.eval_error(&e);
            return true;
        }
        false
    }

    /// Step 7: virtual patches and signatures on body fields, then body-level detectors.
    fn step7_body_signatures(&mut self) {
        let Some(policy) = self.policy.clone() else {
            return;
        };
        if self.hard.is_some() || self.failure.is_some() {
            return;
        }
        self.cur_step = detail::TraceStep::Signatures;
        let skip_sigs = self.skip_inspection
            || self
                .policy
                .as_ref()
                .and_then(|p| p.api.as_ref())
                .and_then(|a| a.operations.get(self.operation?))
                .is_some_and(|op| op.skip_signatures && self.op_relaxed);
        if policy.patches.parts().is_none() && (skip_sigs || policy.signatures.is_empty()) {
            if !skip_sigs {
                self.body_detectors(&policy);
            }
            return;
        }
        let mut pointers = String::new();
        let mut writer = PointerWriter::default();
        let mut pace = NamePace::default();
        let mut free: Vec<(usize, usize, &str, bool)> = Vec::with_capacity(self.body_free.len());
        free.extend(self.body_free.iter().map_while(|f| {
            if !pace.goes_on(pointers.len(), &self.budget) {
                return None;
            }
            let (s, e, v) = self.flat_body.push_pointer(f, &mut writer, &mut pointers);
            Some((s, e, v, f.skips_signatures() && self.op_relaxed))
        }));
        let mut names: Vec<(usize, usize, &str, bool)> = Vec::new();
        if !self.xml_body {
            names.reserve_exact(self.body_free.names_len());
            names.extend(self.body_free.names().map_while(|f| {
                if !pace.goes_on(pointers.len(), &self.budget) {
                    return None;
                }
                let (s, e, v) = self.flat_body.push_pointer(f, &mut writer, &mut pointers);
                Some((s, e, v, f.skips_signatures() && self.op_relaxed))
            }));
        }
        if self.budget.check_time().is_err() {
            self.set_failure(Reason::BudgetExceeded, self.budget_detail());
            return;
        }
        let partial = free.iter().chain(&names).any(|x| x.3);
        for (f, &(s, e, _, _)) in self.body_free.iter().zip(&free) {
            if f.is_sensitive() {
                let ptr = pointers.get(s..e).unwrap_or("").to_owned();
                self.sensitive.push((Location::Body, ptr));
            }
        }
        let pointer = |s: usize, e: usize| pointers.get(s..e).unwrap_or("").as_bytes();
        let free_pairs: Vec<Pair<'_>> = free
            .iter()
            .map(|&(s, e, v, _)| Pair::new(pointer(s, e), v.as_bytes()))
            .chain(
                self.body_text
                    .iter()
                    .map(|(n, v)| Pair::new(n.as_bytes(), v.as_slice())),
            )
            .collect();
        let name_pairs: Vec<Pair<'_>> = names
            .iter()
            .map(|&(s, e, v, _)| Pair::new(pointer(s, e), v.as_bytes()))
            .collect();
        let (sig_free, sig_names): (Vec<Pair<'_>>, Vec<Pair<'_>>) = if partial {
            (
                free.iter()
                    .filter(|x| !x.3)
                    .map(|&(s, e, v, _)| Pair::new(pointer(s, e), v.as_bytes()))
                    .chain(
                        self.body_text
                            .iter()
                            .map(|(n, v)| Pair::new(n.as_bytes(), v.as_slice())),
                    )
                    .collect(),
                names
                    .iter()
                    .filter(|x| !x.3)
                    .map(|&(s, e, v, _)| Pair::new(pointer(s, e), v.as_bytes()))
                    .collect(),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        let file_pairs: Vec<Pair<'_>> = self
            .multipart_filenames
            .iter()
            .map(|(n, v)| Pair::new(n.as_bytes(), v.as_bytes()))
            .collect();
        let header_pairs: Vec<Pair<'_>> = self
            .multipart_headers
            .iter()
            .map(|(n, v)| Pair::new(n.as_bytes(), v.as_bytes()))
            .collect();
        let fields = RequestFields {
            body_raw: self.body_raw.as_deref(),
            body_names: &name_pairs,
            body_free_text: &free_pairs,
            multipart_filenames: &file_pairs,
            multipart_part_headers: &header_pairs,
            ..RequestFields::default()
        };
        let live = live_exclusions(&policy, self.matched_operation(), self.path.as_ref());
        let mut patch_result = (Findings::new(), Ok(()));
        if let Some((set, sel)) = policy.patches.parts() {
            let sel = self.patch_selection.as_ref().unwrap_or(sel);
            let judge = live.as_ref().map(|live| PatchExclusions {
                live,
                patches: &policy.patches,
            });
            patch_result = eval_rules(
                set,
                sel,
                &fields,
                judge.as_ref().map(|j| j as &dyn FieldExclusions),
                &mut self.patch_state,
                &mut self.budget,
            );
        }
        let mut sig_result = (Findings::new(), Ok(()));
        if !skip_sigs
            && patch_result.1.is_ok()
            && let (Some(set), Some(sel)) =
                (policy.signatures.rule_set(), policy.signatures.selection())
        {
            let sig_fields = if partial {
                RequestFields {
                    body_names: &sig_names,
                    body_free_text: &sig_free,
                    ..fields
                }
            } else {
                fields
            };
            sig_result = eval_rules(
                set,
                sel,
                &sig_fields,
                live.as_ref().map(|l| l as &dyn FieldExclusions),
                &mut self.sig_state,
                &mut self.budget,
            );
        }
        drop(sig_free);
        drop(sig_names);
        drop(free_pairs);
        drop(name_pairs);
        drop(file_pairs);
        drop(header_pairs);
        drop(free);
        drop(names);
        drop(pointers);
        let (pf, pr) = patch_result;
        if self.take_patch_findings(&policy, pf) {
            return;
        }
        if let Err(e) = pr {
            self.eval_error(&e);
            return;
        }
        let (sf, sr) = sig_result;
        self.findings.extend(sf.into_vec());
        if let Err(e) = sr {
            self.eval_error(&e);
            return;
        }
        self.file_signatures(&policy, skip_sigs);
        if self.hard.is_some() || self.failure.is_some() {
            return;
        }
        if !skip_sigs {
            self.body_detectors(&policy);
        }
    }

    /// The rules on the text inside a body that is one whole file of a type the policy does not
    /// list. Virtual patches act as on every other field. `Strict` counts the findings of
    /// signatures; the other modes record them with score 0, because honest files have such text.
    /// This comes after all other fields, so that a match here hides none there; a rule that matched there is not reported again. Outside `Strict` half of the
    /// time that is left is for this, and a file that needs more is logged and not refused.
    fn file_signatures(&mut self, policy: &CompiledPolicy, skip_sigs: bool) {
        let text = std::mem::take(&mut self.file_text);
        if text.is_empty() {
            return;
        }
        let strict = self.mode == Mode::Strict;
        let pairs: Vec<Pair<'_>> = text
            .iter()
            .map(|(n, v)| Pair::new(n.as_bytes(), v))
            .collect();
        let fields = RequestFields {
            body_free_text: &pairs,
            ..RequestFields::default()
        };
        let mut budget = if strict {
            std::mem::replace(&mut self.budget, ScanBudget::unlimited())
        } else {
            self.half_budget()
        };
        let live = live_exclusions(policy, self.matched_operation(), self.path.as_ref());
        let mut patched = (Findings::new(), Ok(()));
        if let Some((set, sel)) = policy.patches.parts() {
            let sel = self.patch_selection.as_ref().unwrap_or(sel);
            let judge = live.as_ref().map(|live| PatchExclusions {
                live,
                patches: &policy.patches,
            });
            let judge = judge.as_ref().map(|j| j as &dyn FieldExclusions);
            patched = eval_rules(set, sel, &fields, judge, &mut self.patch_state, &mut budget);
        }
        let mut signed = (Findings::new(), Ok(()));
        if !skip_sigs
            && patched.1.is_ok()
            && let (Some(set), Some(sel)) =
                (policy.signatures.rule_set(), policy.signatures.selection())
        {
            let judge = live.as_ref().map(|l| l as &dyn FieldExclusions);
            signed = eval_rules(set, sel, &fields, judge, &mut self.sig_state, &mut budget);
        }
        let (mut patches, blocked) = patch_findings(policy, patched.0);
        let mut found = signed.0.into_vec();
        for f in patches.iter_mut().chain(&mut found) {
            f.keyword = Some(UNDECLARED_FILE.to_owned());
        }
        self.findings.extend(patches);
        if blocked {
            let status = policy.ir.block_response.status;
            self.set_hard(Reason::VirtualPatch, status, "virtualPatch.block");
        }
        let ended = patched.1.and(signed.1);
        if strict {
            self.budget = budget;
            self.findings.extend(found);
            if let (false, Err(e)) = (blocked, ended) {
                self.eval_error(&e);
            }
            return;
        }
        if ended.is_err() {
            found.push(issue_finding(FILE_UNFINISHED, Location::Body, ""));
        }
        for f in &mut found {
            f.score = 0;
            f.counted = false;
        }
        self.findings.extend(found);
        self.charge_scan(&budget);
    }

    /// A budget with half of the time that is left, also of the time to the deadline of the caller.
    fn half_budget(&self) -> ScanBudget {
        let used = self.budget.segment_cpu().unwrap_or_default();
        let cpu = self.cpu_budget.saturating_sub(self.cpu_spent + used) / 2;
        let now = Instant::now();
        let wall = self
            .call_started
            .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
        let mut wall = self.wall_ceiling.saturating_sub(self.wall_spent + wall) / 2;
        if let Some((deadline, _)) = self.deadline {
            wall = wall.min(deadline.saturating_duration_since(now) / 2);
        }
        let ms = u64::try_from(cpu.as_millis()).unwrap_or(u64::MAX);
        ScanBudget::from_cpu_budget_ms(ms)
            .with_cancel(self.cancel.clone())
            .with_segment(now, thread_cpu_time(), cpu, wall)
    }

    /// Charges what a scan with a budget of its own did.
    fn charge_scan(&mut self, scan: &ScanBudget) {
        let (bytes, calls) = (scan.bytes_scanned(), scan.regex_calls());
        if self.budget.charge(bytes, calls).is_err() {
            self.set_failure(Reason::BudgetExceeded, self.budget_detail());
        } else {
            self.out_of_time();
        }
    }

    /// Body-level detector plugins for the media types they claim.
    fn body_detectors(&mut self, policy: &CompiledPolicy) {
        if policy.detectors.is_empty() {
            return;
        }
        let Some(range) = self.body_media.as_ref().and_then(MediaType::as_range) else {
            return;
        };
        let Some(body) = self.body_copy.take() else {
            return;
        };
        let Some(view) = self.view.take() else {
            return;
        };
        let path = self
            .path
            .as_ref()
            .map_or(&b"/"[..], |p| p.canonical.as_bytes());
        let op_id = self
            .policy
            .as_ref()
            .and_then(|p| p.api.as_ref())
            .and_then(|a| a.operations.get(self.operation?))
            .map(|o| o.id.clone());
        for d in &policy.detectors {
            if !d.media_types().iter().any(|r| r.matches(&range)) {
                continue;
            }
            if self.budget.charge(body.len() as u64, 0).is_err() {
                self.set_failure(Reason::BudgetExceeded, self.budget_detail());
                break;
            }
            let tx = TxView {
                request_id: &self.meta.request_id,
                method: &view.method,
                path,
                other_paths: &[],
                body_bytes: 0,
                path_resolved: self.path_resolved(),
                authority: &view.authority,
                headers: &view.headers,
                client_ip: view.client_ip,
                client_geo: self.client_geo,
                client_ja4: self.client_ja4,
                challenge_keys: self.challenge_keys.as_deref(),
                caller: self.caller.as_ref(),
                file_scanner: self.file_scanner.as_ref(),
                operation_id: op_id.as_deref(),
            };
            let mut out = Findings::new();
            let r = d.inspect_body(&body, &tx, &mut out);
            self.findings.extend(out.into_vec());
            if r.is_ok() && self.budget.check_time().is_err() {
                self.set_failure(Reason::BudgetExceeded, self.budget_detail());
                break;
            }
            if let Err(e) = r {
                self.detector_error(e);
                break;
            }
        }
        self.view = Some(view);
    }

    /// The operation whose exclusions apply.
    fn matched_operation(&self) -> Option<&CompiledOperation> {
        if self.loose_path {
            return None;
        }
        let api = self.policy.as_ref()?.api.as_ref()?;
        api.operations.get(self.operation?)
    }

    /// Step 8: exclusions suppress findings (kept with `excludedBy`). The signature rules asked
    /// for their exclusions while they ran.
    fn step8_exclusions(&mut self) {
        let Some(policy) = self.policy.clone() else {
            return;
        };
        if policy.exclusions.is_empty() || self.findings.is_empty() {
            return;
        }
        let op = self.matched_operation().map(|o| o.id.clone());
        let path = self
            .path
            .as_ref()
            .map_or_else(|| "/".to_owned(), |p| p.canonical.clone());
        let ctx = ExclusionContext {
            operation_id: op.as_deref(),
            path: &path,
        };
        exclude_findings(&policy, &ctx, &mut self.findings);
        self.next_query_issue(&policy, &ctx);
    }

    /// Of all parameters with an invalid escape only the first is reported. When an exclusion
    /// suppressed that one, the next parameter it does not name is reported too.
    fn next_query_issue(&mut self, policy: &CompiledPolicy, ctx: &ExclusionContext<'_>) {
        let mut reported = self
            .findings
            .iter()
            .filter(|f| f.rule.as_deref() == Some(QUERY_INVALID_ESCAPE))
            .peekable();
        if reported.peek().is_none() || reported.any(|f| f.excluded_by.is_none()) {
            return;
        }
        let live = policy.exclusions.live(ctx);
        let next = self.query.iter().filter(|a| a.malformed).find_map(|a| {
            let name = String::from_utf8_lossy(&a.name);
            live.suppressed(&issue_hit(QUERY_INVALID_ESCAPE, Location::Query, &name))
                .is_none()
                .then(|| name.into_owned())
        });
        if let Some(name) = next {
            self.findings
                .push(issue_finding(QUERY_INVALID_ESCAPE, Location::Query, &name));
        }
    }

    fn finish_body_phase(&mut self) -> Step {
        if self.body_seen > 0 {
            self.undeclared_body();
        }
        if let Some(policy) = self.policy.clone() {
            self.guard_body(&policy);
        }
        self.step7_body_signatures();
        if let Some(p) = self.guard_files() {
            return Step::Pending(p);
        }
        self.done()
    }

    fn head(&mut self, head: &RequestHead<'_>) -> Step {
        let Some(policy) = self.policy.clone() else {
            return self.done();
        };
        let ir = &policy.ir;
        self.accept = head.headers.first(b"accept").map(<[u8]>::to_vec);
        if policy.keep_head {
            self.view = Some(ViewFacts::of(head));
        }

        let (raw_path, raw_query) = split_path_query(head.path_and_query);
        let np = normalize_path(raw_path);
        let strict = ir.normalization.strict;
        let blocking = strict
            && (np.issues.intersects(PathIssues::ALWAYS)
                || np.issues.intersects(PathIssues::STRICT_ONLY));
        if blocking {
            let code = np
                .issues
                .codes()
                .find(|(f, _)| {
                    f.intersects(PathIssues::ALWAYS) || f.intersects(PathIssues::STRICT_ONLY)
                })
                .map_or("path.invalid", |(_, c)| c);
            self.set_hard(Reason::PathNormalization, 400, code);
            self.path = Some(np);
            return self.done();
        }
        for (flag, code) in np.issues.codes() {
            if flag.intersects(PathIssues::ALWAYS) {
                self.findings.push(Finding {
                    kind: FindingKind::Normalization,
                    rule: Some(code.to_owned()),
                    family: Some("protocol".to_owned()),
                    paranoia: Some(1),
                    class: None,
                    keyword: None,
                    score: normalization_score(flag),
                    counted: true,
                    location: Location::Path,
                    field: None,
                    transforms: Vec::new(),
                    excluded_by: None,
                    severity: None,
                    above_blocking_paranoia: false,
                    match_meta: None,
                });
            }
        }
        match parse_args(raw_query.unwrap_or(&[]), ir.limits.max_args) {
            Ok(args) => self.query = args,
            Err(_) => {
                self.set_hard(Reason::LimitExceeded, 400, "limit.args");
                self.path = Some(np);
                return self.done();
            }
        }
        let issues: Vec<(&'static str, String)> = self
            .query
            .iter()
            .filter(|a| a.malformed)
            .map(|a| {
                (
                    QUERY_INVALID_ESCAPE,
                    String::from_utf8_lossy(&a.name).into_owned(),
                )
            })
            .collect();
        if self.parse_issues(Location::Query, issues) {
            self.path = Some(np);
            return self.done();
        }
        self.cookies = parse_cookies(head.headers);
        self.op_relaxed = !np.issues.intersects(PathIssues::UNRESOLVED);
        self.path = Some(np);
        self.client_ip_text = head.client_ip.map(|ip| ip.to_string());

        self.cur_step = detail::TraceStep::Static;
        if self.step1_static_rules(&policy, head) {
            return self.done();
        }
        self.cur_step = detail::TraceStep::Vpatch;
        if self.step2_virtual_patches(&policy, head) {
            return self.done();
        }

        self.cur_step = detail::TraceStep::Limits;
        let framing = match check_protocol(head) {
            Ok(f) => f,
            Err(issue) => {
                self.set_hard(Reason::ProtocolViolation, 400, issue.code());
                return self.done();
            }
        };
        self.content_length = framing.content_length;
        if let Err(issue) = check_header_limits(head, &ir.limits) {
            self.hard_ctx = Some(Box::new(detail::header_limit_context(
                issue, head, &ir.limits,
            )));
            self.set_hard(Reason::HeaderLimit, 431, issue.code());
            return self.done();
        }
        self.caller = policy.caller.as_ref().map(|c| c.verify(head.headers));
        if self.step3_guards(&policy, head) {
            return self.done();
        }
        self.limits_and_route(&policy, head)
    }

    /// The request head from the rate limits on. Entered again after a pending rate limit was
    /// answered; the limits answered before are not counted twice, and nothing before the last
    /// pending limit changes the transaction in a way that a second pass would not repeat.
    fn limits_and_route(&mut self, policy: &Arc<CompiledPolicy>, head: &RequestHead<'_>) -> Step {
        let ir = &policy.ir;
        let framing = check_protocol(head).unwrap_or_default();
        self.cur_step = detail::TraceStep::Limits;
        match self.step3_rate_limits(policy, head) {
            LimitFlow::Pass => {}
            LimitFlow::Decided => return self.done(),
            LimitFlow::Pending(p) => return Step::Pending(p),
        }
        self.cur_step = detail::TraceStep::Positive;

        let mut op_ref: Option<(&CompiledApi, &CompiledOperation)> = None;
        if !self.skip_inspection
            && let Some(api) = policy.api.as_ref()
        {
            let mut near = None;
            match self.find_operation(policy, api, head, &mut near) {
                RouteLookup::Matched {
                    operation,
                    path_params,
                } => {
                    if let Some(op) = api.operations.get(operation) {
                        if self.loose_path {
                            self.op_relaxed = false;
                            near = Some((LOOSE_PATH, op.template.clone()));
                        }
                        self.operation = Some(operation);
                        if let Some(m) = op.mode.filter(|m| self.op_relaxed || *m != Mode::Monitor)
                        {
                            self.mode = m;
                            if self.enforcement != Enforcement::Shadow {
                                self.enforcement = if m == Mode::Monitor {
                                    Enforcement::Monitor
                                } else {
                                    Enforcement::Enforced
                                };
                            }
                        }
                        match self.operation_rate_limit(policy, head, operation) {
                            LimitFlow::Pass => {}
                            LimitFlow::Decided => return self.done(),
                            LimitFlow::Pending(p) => return Step::Pending(p),
                        }
                        op_ref = Some((api, op));
                        if let Some((keyword, template)) = near {
                            self.near_endpoint(keyword, template);
                        }
                        self.validate_params(api, op, head.headers, &path_params);
                    }
                }
                RouteLookup::NotFound => match near {
                    Some((keyword, template)) => self.near_endpoint(keyword, template),
                    None => self.push_violation(
                        ViolationClass::UndefinedEndpoint,
                        ENDPOINT,
                        Location::Path,
                        None,
                    ),
                },
            }
        }
        if self.skip_inspection
            && policy.op_limits.iter().any(Option::is_some)
            && let Some(api) = policy.api.as_ref()
            && let RouteLookup::Matched { operation, .. } =
                self.find_operation(policy, api, head, &mut None)
        {
            match self.operation_rate_limit(policy, head, operation) {
                LimitFlow::Pass => {}
                LimitFlow::Decided => return self.done(),
                LimitFlow::Pending(p) => return Step::Pending(p),
            }
        }
        if op_ref.is_none() && !self.skip_inspection {
            for a in &self.query {
                self.head_free.push(HeadField {
                    location: Location::Query,
                    name: String::from_utf8_lossy(&a.name).into_owned(),
                    value: String::from_utf8_lossy(&a.value).into_owned(),
                });
            }
        }

        if self.decode_head(policy, head) {
            return self.done();
        }
        self.cur_step = detail::TraceStep::Signatures;
        if self.step5_head_signatures(policy, head, op_ref.map(|(_, op)| op)) {
            return self.done();
        }
        self.cur_step = detail::TraceStep::Limits;

        if head.end_of_stream {
            // Access rules and signatures are checked although an allow rule matched.
            let wanted = !self.skip_inspection || !self.visits.is_empty();
            if !framing.no_body() && wanted && policy.needs.request_body {
                self.uninspected_body = true;
                self.detail.get_or_insert(BODY_NOT_DELIVERED);
            }
            if !framing.no_body() {
                self.undeclared_body();
            }
            self.guard_body(policy);
            if self.hard.is_some() {
                return self.done();
            }
            if let Some((_, op)) = op_ref
                && op.body.as_ref().is_some_and(|b| b.required)
            {
                self.push_violation(
                    ViolationClass::RequiredMissing,
                    "requestBody",
                    Location::Body,
                    None,
                );
            }
            return self.done();
        }
        let limit = op_ref
            .and_then(|(_, op)| op.max_body)
            .filter(|m| self.op_relaxed || *m <= ir.body.max_body_bytes)
            .unwrap_or(ir.body.max_body_bytes);
        self.body_limit = limit;
        if let Some(cl) = framing.content_length
            && cl > limit
        {
            if ir.body.oversize_action == OversizeAction::AllowUninspected {
                let media = head.headers.first(b"content-type");
                let media = media.and_then(|m| MediaType::parse(m).ok());
                self.begin_decoders(policy, media.as_ref());
            }
            return self.oversize("body.contentLength");
        }
        let media = head.headers.first(b"content-type");
        if let Some(step) = self.setup_body(policy, op_ref, media, head, limit) {
            return step;
        }
        if ir.signatures.early_blocking {
            self.step8_exclusions();
            if self.findings.score() >= ir.signatures.threshold {
                return self.done();
            }
        }
        self.phase = TxPhase::Body;
        Step::NeedBody
    }

    /// The operation of the request. Outside strict mode a path that is not declared is looked up
    /// loosely too ([`CompiledApi::near`]), unless the policy refuses undeclared endpoints. `near`
    /// gets the record for a declared path with another method; a CORS preflight has none.
    fn find_operation(
        &mut self,
        policy: &CompiledPolicy,
        api: &CompiledApi,
        head: &RequestHead<'_>,
        near: &mut Option<(&'static str, String)>,
    ) -> RouteLookup {
        self.loose_path = false;
        let canonical = self.path.as_ref().map_or("/", |p| p.canonical.as_str());
        let found = api.route(head.method, head.authority, canonical);
        let actions = &policy.ir.violation_actions;
        if found != RouteLookup::NotFound
            || policy.ir.mode == Mode::Strict
            || actions.get(&ViolationClass::UndefinedEndpoint) == Some(&ViolationAction::Block)
        {
            return found;
        }
        match api.near(head.method, head.authority, canonical) {
            NearLookup::Operation {
                operation,
                path_params,
            } => {
                self.loose_path = true;
                RouteLookup::Matched {
                    operation,
                    path_params,
                }
            }
            NearLookup::Method { template } => {
                let preflight = head.method == b"OPTIONS"
                    && head
                        .headers
                        .first(b"access-control-request-method")
                        .is_some();
                if !preflight && head.method != b"HEAD" {
                    *near = Some((UNDECLARED_METHOD, template));
                }
                found
            }
            NearLookup::None => found,
        }
    }

    /// Records with score 0 how the request differs from the declared path `template`.
    fn near_endpoint(&mut self, keyword: &'static str, template: String) {
        self.push_violation(
            ViolationClass::UndefinedEndpoint,
            keyword,
            Location::Path,
            Some(template),
        );
    }

    /// A body on an operation that declares none.
    fn undeclared_body(&mut self) {
        let undeclared = self
            .policy
            .as_ref()
            .and_then(|p| p.api.as_ref())
            .and_then(|a| a.operations.get(self.operation?))
            .is_some_and(|op| op.body.is_none());
        if undeclared {
            self.push_violation(
                ViolationClass::UndefinedParameter,
                "requestBody",
                Location::Body,
                None,
            );
        }
    }

    fn oversize(&mut self, code: &'static str) -> Step {
        let action = self
            .policy
            .as_ref()
            .map_or(OversizeAction::Block, |p| p.ir.body.oversize_action);
        match action {
            OversizeAction::AllowUninspected if !self.must_read_body() => {
                self.oversize_allowed = true;
                self.detail.get_or_insert(code);
                if let Some(policy) = self.policy.clone() {
                    self.guard_field(&policy);
                }
            }
            _ => self.set_hard(Reason::BodyOversize, 413, code),
        }
        self.done()
    }

    /// Whether a decoder decides who may do what by the body, so it cannot pass unread.
    fn must_read_body(&self) -> bool {
        self.decoders.iter().any(|d| d.must_read())
    }

    fn skip_body(&mut self, limit: u64, code: &'static str) {
        self.uninspected_body = true;
        self.detail.get_or_insert(code);
        self.body = Some(BodyState {
            parser: BodyParser::Skip,
            decoder: None,
            received: 0,
            decoded: 0,
            grown: 0,
            limit,
            tee: None,
            raw: None,
            keep_raw: false,
            is_file: false,
            raw_text: false,
        });
    }

    fn setup_body(
        &mut self,
        policy: &Arc<CompiledPolicy>,
        op_ref: Option<(&CompiledApi, &CompiledOperation)>,
        raw_media: Option<&[u8]>,
        head: &RequestHead<'_>,
        limit: u64,
    ) -> Option<Step> {
        let ir = &policy.ir;
        let headers = head.headers;
        let media = match raw_media.map(|raw| (raw, MediaType::parse(raw))) {
            None => None,
            Some((_, Ok(m))) => Some(m),
            Some((raw, Err(_))) => {
                if self.strict_parsing() {
                    self.set_hard(Reason::ParseError, 400, CT_INVALID);
                    return Some(self.done());
                }
                self.scored_finding(
                    CT_INVALID,
                    CT_INVALID_SCORE,
                    Location::Header,
                    String::new(),
                );
                MediaType::parse_lenient(raw)
            }
        };
        self.begin_decoders(policy, media.as_ref());
        let declares_types = op_ref
            .and_then(|(_, op)| op.body.as_ref())
            .is_some_and(|b| !b.content.is_empty());
        // The list of a policy decides about gRPC types as about every other.
        let stray_grpc = self.route_kind == Some(RouteKind::HttpRoute)
            && ir.body.allowed_content_types.is_empty()
            && media.as_ref().is_some_and(MediaType::is_grpc);
        if !declares_types
            && self.decoders.is_empty()
            && let Some(range) = media.as_ref().and_then(MediaType::as_range)
            && (stray_grpc
                || !policy
                    .allowed_content_types
                    .iter()
                    .any(|r| r.matches(&range)))
        {
            if self.strict_parsing() && !stray_grpc {
                self.set_hard(Reason::ContentTypeMismatch, 415, CT_NOT_ALLOWED);
                return Some(self.done());
            }
            self.scored_finding(
                CT_NOT_ALLOWED,
                PARSE_ISSUE_SCORE,
                Location::Header,
                format!("{}/{}", range.main_type(), range.subtype()),
            );
        }
        let mut schema: Option<(usize, u32)> = None;
        let mut open_range = false;
        if let Some((_, op)) = op_ref
            && let Some(body) = &op.body
            && !body.content.is_empty()
        {
            match media.as_ref().and_then(MediaType::as_range) {
                Some(range) => match body.select_entry(&range) {
                    Some((declared, s)) => {
                        schema = Some((op.spec, s));
                        open_range = declared.subtype().contains('*')
                            || (declared.main_type() == "application"
                                && declared.subtype() == "octet-stream");
                    }
                    None => self.push_violation(
                        ViolationClass::ContentType,
                        "contentType",
                        Location::Body,
                        None,
                    ),
                },
                None => self.push_violation(
                    ViolationClass::ContentType,
                    "contentType",
                    Location::Body,
                    None,
                ),
            }
        }
        let kind = media.as_ref().map_or(BodyKind::Other, MediaType::kind);
        let declared_binary = schema.is_some_and(|(spec, node)| {
            policy
                .api
                .as_ref()
                .and_then(|a| a.specs.get(spec))
                .is_some_and(|s| s.is_binary(node))
        });
        // Bytes that the document leaves unread are read when the path only resembles its path.
        let unread = declared_binary && self.loose_path;
        let schema = schema.filter(|_| !unread);
        let declared_binary = declared_binary && !unread;
        let opaque = declared_binary && (kind == BodyKind::Other || open_range);
        if matches!(kind, BodyKind::Json | BodyKind::Form)
            && !opaque
            && media.as_ref().is_some_and(|m| !m.charset_is_utf8())
        {
            self.set_hard(Reason::ParseError, 400, "body.charset");
            return Some(self.done());
        }
        let dec = &ir.body.decompression;
        let decoder = match parse_content_encoding(headers) {
            Ok(None) => None,
            Ok(Some(coding)) => match dec.mode {
                DecompressionMode::PassThrough if self.must_read_body() => {
                    self.set_hard(Reason::ParseError, 400, "body.encodingBlocked");
                    return Some(self.done());
                }
                DecompressionMode::PassThrough => {
                    if self.keep_files {
                        self.set_failure(Reason::InternalError, "fileScan.encoded");
                        return Some(self.done());
                    }
                    self.skip_body(limit, "body.encodingPassThrough");
                    return None;
                }
                DecompressionMode::Block => {
                    self.set_hard(Reason::ParseError, 400, "body.encodingBlocked");
                    return Some(self.done());
                }
                DecompressionMode::Decompress => Some(Box::new(Decoder::new(
                    coding,
                    DecodeLimits {
                        max_bytes: dec.max_bytes,
                        max_ratio: dec.max_ratio,
                    },
                ))),
            },
            Err(_) => match dec.mode {
                DecompressionMode::PassThrough if self.must_read_body() => {
                    self.set_hard(Reason::ParseError, 400, "body.encodingBlocked");
                    return Some(self.done());
                }
                DecompressionMode::PassThrough => {
                    if self.keep_files {
                        self.set_failure(Reason::InternalError, "fileScan.encoded");
                        return Some(self.done());
                    }
                    self.skip_body(limit, "body.encodingPassThrough");
                    return None;
                }
                DecompressionMode::Block => {
                    self.set_hard(Reason::ParseError, 400, "body.encodingBlocked");
                    return Some(self.done());
                }
                DecompressionMode::Decompress => {
                    self.set_hard(Reason::ParseError, 400, "body.encodingUnsupported");
                    return Some(self.done());
                }
            },
        };
        let decoded_limit = if decoder.is_some() {
            dec.max_bytes
        } else {
            limit
        };
        let skip = self.op_relaxed && op_ref.is_some_and(|(_, op)| op.skip_signatures);
        let collect = !skip || !policy.patches.is_empty();
        let cfg = ValidatorConfig {
            max_instances: policy.limits.max_schema_instances,
            max_violations: policy.limits.max_violations,
            unique_budget: policy.limits.unique_items_bytes,
            collect_free_text: collect,
            type_aware: ir.signatures.type_aware,
        };
        let mut raw_text = false;
        // Bodies that are data by their type keep it: what is no such data after all is found
        // out at the end ([`Transaction::is_data`]).
        let is_file = self.keep_files
            && !self.message_stream
            && (opaque || !matches!(kind, BodyKind::Json | BodyKind::Multipart));
        self.opaque = opaque;
        self.data_type = media
            .as_ref()
            .is_some_and(|m| expects_data(policy, self.route_kind, m));
        self.declared_media = schema.is_some() && !open_range;
        let parser = match kind {
            _ if opaque || self.message_stream => BodyParser::Count,
            // Framed messages (`application/grpc+json`): their decoder reads the JSON.
            BodyKind::Json if self.decoders.iter().any(|d| d.unbounded_stream()) => {
                BodyParser::Count
            }
            BodyKind::Json => {
                let j = &ir.limits.json;
                let limits = JsonLimits {
                    max_depth: j.max_depth,
                    max_keys_per_object: j.max_keys_per_object,
                    max_array_length: j.max_array_length,
                    max_string_bytes: j.max_string_bytes,
                    max_number_bytes: policy.limits.max_number_bytes,
                    max_total_bytes: decoded_limit,
                };
                BodyParser::Json {
                    tok: Box::new(JsonTokenizer::new(limits).with_case_variant_keys(
                        self.case_variant_keys() != CaseVariantKeys::Ignore,
                    )),
                    val: Box::new(ValidatorState::new(schema.map(|(_, n)| n), cfg)),
                    spec: schema.map(|(s, _)| s),
                }
            }
            BodyKind::Form => BodyParser::Buffer {
                kind,
                buf: Vec::new(),
                schema,
            },
            BodyKind::Ndjson => BodyParser::Ndjson(Box::new(NdjsonState {
                line: Vec::new(),
                records: 0,
                free: FreeTextSet::default(),
                cfg,
                case_variant: false,
                invalid_reported: false,
            })),
            BodyKind::Multipart => {
                let m = &ir.limits.multipart;
                let limits = MultipartLimits {
                    max_parts: m.max_parts,
                    max_part_header_bytes: m.max_part_header_bytes,
                    max_filename_bytes: m.max_filename_bytes,
                };
                let boundary = media.as_ref().and_then(|m| m.boundary.as_deref());
                match MultipartParser::new(boundary, limits) {
                    Ok(p) => BodyParser::Multipart {
                        parser: Box::new(p.keep_files(self.keep_files)),
                        schema,
                    },
                    Err(e) => {
                        self.multipart_error(e);
                        return Some(self.done());
                    }
                }
            }
            BodyKind::Other => {
                raw_text = media.as_ref().is_none_or(is_text_media);
                BodyParser::Buffer {
                    kind,
                    buf: Vec::new(),
                    schema: None,
                }
            }
        };
        let wants_tee = !policy.detectors.is_empty()
            && media
                .as_ref()
                .and_then(MediaType::as_range)
                .is_some_and(|r| {
                    policy
                        .detectors
                        .iter()
                        .any(|d| d.media_types().iter().any(|m| m.matches(&r)))
                });
        if wants_tee && self.view.is_none() {
            self.view = Some(ViewFacts::of(head));
        }
        self.body_media = media;
        let buffered = matches!(parser, BodyParser::Buffer { .. });
        let keep_raw = !self.message_stream
            && (is_file || self.keep_field && (opaque || kind != BodyKind::Multipart));
        self.body = Some(BodyState {
            parser,
            decoder,
            received: 0,
            decoded: 0,
            grown: 0,
            limit,
            tee: wants_tee.then(Vec::new),
            raw: (keep_raw && !buffered).then(Vec::new),
            keep_raw,
            is_file,
            raw_text,
        });
        None
    }

    fn validator_cfg(&self, collect: bool) -> ValidatorConfig {
        let (limits, type_aware) = match self.policy.as_ref() {
            Some(p) => (p.limits.clone(), p.ir.signatures.type_aware),
            None => (crate::policy::CompileLimits::default(), true),
        };
        ValidatorConfig {
            max_instances: limits.max_schema_instances,
            max_violations: limits.max_violations,
            unique_budget: limits.unique_items_bytes,
            collect_free_text: collect,
            type_aware,
        }
    }

    fn collect_body(&self, skip: bool) -> bool {
        !skip || self.policy.as_ref().is_some_and(|p| !p.patches.is_empty())
    }

    fn validate_params(
        &mut self,
        api: &CompiledApi,
        op: &CompiledOperation,
        headers: &HeaderList,
        path_params: &[(String, String)],
    ) {
        let Some(schemas) = api.specs.get(op.spec) else {
            return;
        };
        let mut used_query: Vec<bool> = vec![false; self.query.len()];
        for p in &op.params {
            if schemas.is_sensitive(p.node) {
                let location = match p.location {
                    ParamIn::Path => Location::Path,
                    ParamIn::Query => Location::Query,
                    ParamIn::Header => Location::Header,
                    ParamIn::Cookie => Location::Cookie,
                };
                self.sensitive.push((location, p.name.clone()));
            }
        }
        for p in &op.params {
            let location = match p.location {
                ParamIn::Path => Location::Path,
                ParamIn::Query => Location::Query,
                ParamIn::Header => Location::Header,
                ParamIn::Cookie => Location::Cookie,
            };
            if p.location == ParamIn::Cookie {
                let values: Vec<Vec<u8>> = self
                    .cookies
                    .iter()
                    .filter(|c| c.name.as_slice() == p.name.as_bytes())
                    .map(|c| c.value.clone())
                    .collect();
                if values.len() > 1 {
                    self.push_violation(
                        ViolationClass::TypeMismatch,
                        DUPLICATE_PARAMETER,
                        location,
                        Some(p.name.clone()),
                    );
                    for v in &values {
                        let value = cookie_text_value(schemas, p, v);
                        self.check_param_value(schemas, op, p, location, Some(value));
                        if !(op.skip_signatures && self.op_relaxed)
                            && !(schemas.skips_signatures(p.node) && self.op_relaxed)
                        {
                            self.head_free.push(HeadField {
                                location,
                                name: p.name.clone(),
                                value: String::from_utf8_lossy(v).into_owned(),
                            });
                        }
                    }
                    continue;
                }
            }
            let value = match p.location {
                ParamIn::Path => path_value(schemas, p, path_params),
                ParamIn::Query => query_value(schemas, p, &self.query, &mut used_query),
                ParamIn::Header => header_value(schemas, p, headers),
                ParamIn::Cookie => cookie_value(schemas, p, &self.cookies),
            };
            if matches!(value, Some(Err(DUPLICATE_PARAMETER)))
                && !(op.skip_signatures && self.op_relaxed)
                && !(schemas.skips_signatures(p.node) && self.op_relaxed)
            {
                for a in self.query.iter().filter(|a| a.name == p.name.as_bytes()) {
                    self.head_free.push(HeadField {
                        location,
                        name: p.name.clone(),
                        value: String::from_utf8_lossy(&a.value).into_owned(),
                    });
                }
            }
            self.check_param_value(schemas, op, p, location, value);
        }
        let deep_prefixes: Vec<String> = op
            .params
            .iter()
            .filter(|p| p.location == ParamIn::Query && p.style == Style::DeepObject)
            .map(|p| format!("{}[", p.name))
            .collect();
        let mut reported: Vec<Vec<u8>> = Vec::new();
        for (i, a) in self.query.clone().iter().enumerate() {
            if used_query.get(i).copied().unwrap_or(false) {
                continue;
            }
            let name = String::from_utf8_lossy(&a.name).into_owned();
            if !(op.skip_signatures && self.op_relaxed) {
                self.head_free.push(HeadField {
                    location: Location::Query,
                    name: name.clone(),
                    value: String::from_utf8_lossy(&a.value).into_owned(),
                });
            }
            let declared =
                op.params.iter().any(|p| {
                    p.location == ParamIn::Query && p.name.as_bytes() == a.name.as_slice()
                }) || deep_prefixes.iter().any(|d| name.starts_with(d.as_str()))
                    || op.query_any_name;
            if !declared && !reported.contains(&a.name) {
                reported.push(a.name.clone());
                self.push_violation(
                    ViolationClass::UndefinedParameter,
                    "undefined",
                    Location::Query,
                    Some(name),
                );
            }
        }
        if !op.security.is_empty() {
            let present = |loc: &ParamIn, key: &str| match loc {
                ParamIn::Header => headers.first(key.as_bytes()).is_some(),
                ParamIn::Query => self.query.iter().any(|a| a.name == key.as_bytes()),
                ParamIn::Cookie => self.cookies.iter().any(|c| c.name == key.as_bytes()),
                ParamIn::Path => false,
            };
            let ok = op.security.iter().any(|and| {
                and.iter().all(|req| match req {
                    Some((loc, key)) => present(loc, key),
                    None => false,
                })
            });
            if !ok {
                self.push_violation(
                    ViolationClass::AuthMissing,
                    "security",
                    Location::Header,
                    None,
                );
            }
        }
    }

    /// Validates one parameter value against its schema: a missing required value, a value
    /// that does not decode, or schema violations are violations; free-text parts of the value
    /// become head fields for the signatures.
    fn check_param_value(
        &mut self,
        schemas: &CompiledSchemas,
        op: &CompiledOperation,
        p: &CParam,
        location: Location,
        value: Option<Result<PVal, &'static str>>,
    ) {
        match value {
            None => {
                if p.required {
                    self.push_violation(
                        ViolationClass::RequiredMissing,
                        "required",
                        location,
                        Some(p.name.clone()),
                    );
                }
            }
            Some(Err(keyword)) => self.push_violation(
                ViolationClass::TypeMismatch,
                keyword,
                location,
                Some(p.name.clone()),
            ),
            Some(Ok(v)) => {
                let skip = op.skip_signatures && self.op_relaxed;
                let mut state = ValidatorState::new(Some(p.node), self.validator_cfg(!skip));
                let stopped =
                    emit_pval(&v, &mut state.sink(schemas).with_budget(&self.budget)).is_err();
                if stopped && self.out_of_time() {
                    return;
                }
                if stopped || state.limit().is_some() {
                    self.set_hard(
                        Reason::LimitExceeded,
                        400,
                        state.limit().map_or("schema.limit", |l| l.code()),
                    );
                    return;
                }
                if state.result() == Some(false) {
                    let vs: Vec<Violation> = state.violations().to_vec();
                    if vs.is_empty() {
                        self.push_violation(
                            ViolationClass::TypeMismatch,
                            "schema",
                            location,
                            Some(p.name.clone()),
                        );
                    }
                    for viol in vs {
                        self.push_violation(
                            ViolationClass::TypeMismatch,
                            viol.keyword,
                            location,
                            Some(format!("{}{}", p.name, viol.pointer)),
                        );
                    }
                }
                for f in state
                    .free_text()
                    .iter()
                    .filter(|f| !(f.skips_signatures() && self.op_relaxed))
                {
                    self.head_free.push(HeadField {
                        location,
                        name: format!("{}{}", p.name, f.pointer()),
                        value: f.value().to_owned(),
                    });
                }
            }
        }
    }

    fn body_error(&mut self, kind: JsonErrorKind, limit: Option<&'static str>) {
        if kind == JsonErrorKind::Stopped && self.out_of_time() {
            return;
        }
        if kind == JsonErrorKind::Stopped {
            self.set_hard(Reason::LimitExceeded, 400, limit.unwrap_or("schema.limit"));
        } else if kind == JsonErrorKind::TooLarge {
            self.set_hard(Reason::BodyOversize, 413, kind.code());
        } else if kind.is_limit() {
            self.set_hard(Reason::LimitExceeded, 400, kind.code());
        } else {
            self.set_hard(Reason::ParseError, 400, kind.code());
        }
    }

    fn decode_error(&mut self, e: DecodeError) {
        match e {
            DecodeError::Stopped => {}
            DecodeError::TooLarge => self.set_hard(Reason::LimitExceeded, 413, e.code()),
            DecodeError::Ratio => self.set_hard(Reason::LimitExceeded, 400, e.code()),
            DecodeError::Corrupt | DecodeError::Truncated | DecodeError::TrailingData => {
                self.set_hard(Reason::ParseError, 400, e.code())
            }
        }
    }

    fn multipart_error(&mut self, e: MultipartError) {
        if e.is_limit() {
            self.set_hard(Reason::LimitExceeded, 400, e.code());
        } else {
            self.set_hard(Reason::ParseError, 400, e.code());
        }
    }

    /// Feeds decoded body bytes to the parser; false stops the body (reason recorded).
    fn feed_decoded(&mut self, policy: &CompiledPolicy, body: &mut BodyState, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        if !self.charge(data.len()) {
            return false;
        }
        body.decoded = body.decoded.saturating_add(data.len() as u64);
        let before = std::mem::replace(&mut body.grown, growth(body.received, body.decoded));
        self.grow_budget(before, body.grown);
        if let Some(t) = body.tee.as_mut() {
            t.extend_from_slice(data);
        }
        if let Some(t) = body.raw.as_mut() {
            t.extend_from_slice(data);
        }
        if !self.decoders.is_empty() && !self.feed_decoders(data, false) {
            return false;
        }
        match &mut body.parser {
            BodyParser::Json { tok, val, spec } => {
                let empty = CompiledSchemas::default();
                let schemas = spec
                    .and_then(|s| policy.api.as_ref().and_then(|a| a.specs.get(s)))
                    .unwrap_or(&empty);
                if let Err(e) = with_shape(
                    self.shape.as_mut(),
                    &mut val.sink(schemas).with_budget(&self.budget),
                    |s| tok.feed(data, s),
                ) {
                    let limit = val.limit().map(|l| l.code());
                    self.body_error(e.kind, limit);
                    return false;
                }
            }
            BodyParser::Buffer { buf, .. } => buf.extend_from_slice(data),
            BodyParser::Multipart { parser, .. } => {
                if let Err(e) = parser.feed(data) {
                    self.multipart_error(e);
                    return false;
                }
            }
            BodyParser::Ndjson(nd) => {
                if !self.ndjson_feed(policy, nd, data) {
                    return false;
                }
            }
            BodyParser::Count | BodyParser::Skip => {}
        }
        true
    }

    /// Splits decoded NDJSON bytes into lines and inspects each complete one. A line longer
    /// than `max_ndjson_line_bytes` is a hard `limit_exceeded` (`ndjson.lineTooLong`).
    fn ndjson_feed(&mut self, policy: &CompiledPolicy, nd: &mut NdjsonState, data: &[u8]) -> bool {
        let max = policy.limits.max_ndjson_line_bytes;
        let mut rest = data;
        while !rest.is_empty() {
            let (head, tail, complete) = match memchr::memchr(b'\n', rest) {
                Some(p) => (&rest[..p], &rest[p + 1..], true),
                None => (rest, &rest[rest.len()..], false),
            };
            rest = tail;
            if nd.line.len().saturating_add(head.len()) > max {
                self.set_hard(Reason::LimitExceeded, 400, "ndjson.lineTooLong");
                return false;
            }
            if !complete {
                nd.line.extend_from_slice(head);
                break;
            }
            let ok = if nd.line.is_empty() {
                self.ndjson_line(policy, nd, head, false)
            } else {
                nd.line.extend_from_slice(head);
                let line = std::mem::take(&mut nd.line);
                self.ndjson_line(policy, nd, &line, false)
            };
            if !ok {
                return false;
            }
        }
        true
    }

    /// Inspects one NDJSON line as a JSON document under the `limits.json` limits, its free
    /// text at `/<index>/...`. Blank lines are skipped. A line that is not valid JSON is a
    /// `ndjson.invalidLine` parse issue (hard `parse_error` in strict parsing, one scored
    /// finding otherwise) and is inspected as raw text like any other body without a parser;
    /// limit errors and duplicate keys are hard, as in a JSON body. `partial`: the line is the
    /// last one of a truncated body and may be cut, so it is not an issue.
    fn ndjson_line(
        &mut self,
        policy: &CompiledPolicy,
        nd: &mut NdjsonState,
        raw: &[u8],
        partial: bool,
    ) -> bool {
        let line = raw.trim_ascii();
        if line.is_empty() {
            return true;
        }
        let j = &policy.ir.limits.json;
        if nd.records >= j.max_array_length {
            self.body_error(JsonErrorKind::ArrayTooLong, None);
            return false;
        }
        let index = nd.records;
        nd.records += 1;
        let limits = JsonLimits {
            max_depth: j.max_depth,
            max_keys_per_object: j.max_keys_per_object,
            max_array_length: j.max_array_length,
            max_string_bytes: j.max_string_bytes,
            max_number_bytes: policy.limits.max_number_bytes,
            max_total_bytes: line.len() as u64,
        };
        let mut tok = JsonTokenizer::new(limits)
            .with_case_variant_keys(self.case_variant_keys() != CaseVariantKeys::Ignore);
        let mut val = ValidatorState::new(None, nd.cfg);
        let empty = CompiledSchemas::default();
        let parsed = tok
            .feed(line, &mut val.sink(&empty).with_budget(&self.budget))
            .and_then(|()| tok.finish(&mut val.sink(&empty).with_budget(&self.budget)));
        match parsed {
            Ok(()) => {
                if tok.case_variant_key().is_some() {
                    nd.case_variant = true;
                }
                nd.free
                    .append_under(&val.take_free_text(), &index.to_string());
                true
            }
            Err(e) if is_syntax_error(e.kind) => {
                if partial {
                    self.ndjson_text(index, line);
                    return true;
                }
                self.ndjson_invalid = true;
                if !nd.invalid_reported {
                    if self.parse_issues(
                        Location::Body,
                        vec![(NDJSON_INVALID_LINE, format!("/{index}"))],
                    ) {
                        return false;
                    }
                    nd.invalid_reported = self.findings.iter().any(|f| {
                        f.rule.as_deref() == Some(NDJSON_INVALID_LINE) && f.excluded_by.is_none()
                    });
                }
                self.ndjson_text(index, line);
                true
            }
            Err(e) => {
                let limit = val.limit().map(|l| l.code());
                self.body_error(e.kind, limit);
                false
            }
        }
    }

    /// A line that did not parse: its text, and with JSON string escapes decoded, as free-text
    /// fields `/<index>` (see [`Transaction::free_text`]).
    fn ndjson_text(&mut self, index: u32, line: &[u8]) {
        self.free_text(&format!("/{index}"), line, false);
    }

    fn feed_body(&mut self, data: &[u8]) -> bool {
        let Some(policy) = self.policy.clone() else {
            return true;
        };
        let Some(mut body) = self.body.take() else {
            return true;
        };
        if matches!(body.parser, BodyParser::Skip) {
            self.body = Some(body);
            return true;
        }
        let ok = match body.decoder.take() {
            Some(mut dec) => {
                let r = if self.charge(data.len()) {
                    let mut emit = |chunk: &[u8]| -> Result<(), ()> {
                        if self.feed_decoded(&policy, &mut body, chunk) {
                            Ok(())
                        } else {
                            Err(())
                        }
                    };
                    dec.feed(data, &mut emit)
                } else {
                    Err(DecodeError::Stopped)
                };
                body.decoder = Some(dec);
                match r {
                    Ok(()) => true,
                    Err(e) => {
                        self.decode_error(e);
                        false
                    }
                }
            }
            None => self.feed_decoded(&policy, &mut body, data),
        };
        self.body = Some(body);
        ok
    }

    fn end_body(&mut self) {
        self.close_body(false);
    }

    /// Finishes the body parsers. `truncated`: the gateway delivered only the start of the body
    /// ([`Transaction::partial_body`]), so the end of the content coding, the JSON document
    /// and the multipart stream is not required and the detectors do not run; what was
    /// received is collected as for a complete body, and the string value a JSON body was cut
    /// in becomes a free-text field `""`.
    fn close_body(&mut self, truncated: bool) {
        let Some(policy) = self.policy.clone() else {
            return;
        };
        let Some(mut body) = self.body.take() else {
            return;
        };
        if let Some(mut dec) = body.decoder.take().filter(|_| !truncated) {
            let r = {
                let mut emit = |chunk: &[u8]| -> Result<(), ()> {
                    if self.feed_decoded(&policy, &mut body, chunk) {
                        Ok(())
                    } else {
                        Err(())
                    }
                };
                dec.finish(&mut emit)
            };
            if let Err(e) = r {
                self.decode_error(e);
                return;
            }
        }
        if self.hard.is_some() || self.failure.is_some() {
            return;
        }
        if !truncated && !self.decoders.is_empty() && !self.feed_decoders(&[], true) {
            return;
        }
        let empty = CompiledSchemas::default();
        let decoded = body.decoded;
        self.body_decoded = decoded;
        let raw_text = body.raw_text;
        let tee = body.tee.take();
        self.raw_body = body.raw.take();
        self.raw_is_file = body.is_file && !truncated;
        match body.parser {
            BodyParser::Json {
                mut tok,
                mut val,
                spec,
            } => {
                let schemas = spec
                    .and_then(|s| policy.api.as_ref().and_then(|a| a.specs.get(s)))
                    .unwrap_or(&empty);
                if decoded == 0 && !truncated {
                    return self.empty_body();
                }
                if !truncated
                    && let Err(e) = with_shape(
                        self.shape.as_mut(),
                        &mut val.sink(schemas).with_budget(&self.budget),
                        |s| tok.finish(s),
                    )
                {
                    let limit = val.limit().map(|l| l.code());
                    self.body_error(e.kind, limit);
                    return;
                }
                if tok.case_variant_key().is_some() {
                    self.case_variant_found();
                }
                self.collect_body_result(&mut val);
                if truncated && let Some(text) = tok.unfinished_string() {
                    self.body_text.push((String::new(), text.to_vec()));
                }
            }
            BodyParser::Buffer { kind, buf, schema } => {
                if decoded == 0 {
                    if !truncated {
                        self.empty_body();
                    }
                    return;
                }
                if kind == BodyKind::Form {
                    self.form_body(&policy, &buf, schema);
                    self.raw_body = body.keep_raw.then_some(buf);
                    if !truncated {
                        self.body_copy = tee;
                    }
                    return;
                }
                self.raw_body = body.keep_raw.then(|| buf.clone());
                if raw_text
                    && self
                        .body_media
                        .as_ref()
                        .is_some_and(|m| is_xml_media(&m.main, &m.sub))
                {
                    self.xml_body(&policy, buf);
                } else {
                    self.other_body(&policy, buf, raw_text);
                }
            }
            BodyParser::Multipart { mut parser, schema } => {
                if !truncated && let Err(e) = parser.finish() {
                    self.multipart_error(e);
                    return;
                }
                let outside = parser.take_outside();
                let more = !outside.trim_ascii().is_empty();
                if more
                    && self.parse_issues(
                        Location::Body,
                        vec![("multipart.outsideParts", String::new())],
                    )
                {
                    return;
                }
                self.multipart_body(&policy, parser.into_parts(), schema);
                if more {
                    self.body_text.push((String::new(), outside.clone()));
                    if self.keep_field {
                        self.raw_body = Some(outside.clone());
                    }
                    if self.keep_files {
                        self.files.push(outside.into());
                    }
                }
            }
            BodyParser::Ndjson(mut nd) => {
                if decoded == 0 && !truncated {
                    return self.empty_body();
                }
                if !nd.line.is_empty() {
                    let line = std::mem::take(&mut nd.line);
                    if !self.ndjson_line(&policy, &mut nd, &line, truncated) {
                        return;
                    }
                }
                if nd.case_variant {
                    self.case_variant_found();
                }
                self.body_free = std::mem::take(&mut nd.free);
            }
            BodyParser::Count => {
                if decoded == 0 && !truncated {
                    self.empty_body();
                }
            }
            BodyParser::Skip => {}
        }
        if !truncated {
            self.body_copy = tee;
        }
    }

    /// Whether a complete body is data that a program reads and not a file: a form as browsers
    /// and libraries write it, lines of JSON, or XML of an operation that declares it.
    /// The client picks the media type, so the type alone does not keep a file from the scanner.
    pub(super) fn is_data(&self, raw: &[u8]) -> bool {
        let Some(m) = self.body_media.as_ref().filter(|_| !self.opaque) else {
            return false;
        };
        match m.kind() {
            BodyKind::Form => crate::field::is_form(raw),
            BodyKind::Ndjson => !self.ndjson_invalid,
            _ => {
                self.declared_media
                    && self.xml_body
                    && is_xml_media(&m.main, &m.sub)
                    && !m.sub.eq_ignore_ascii_case("svg+xml")
            }
        }
    }

    fn empty_body(&mut self) {
        let required = self
            .policy
            .as_ref()
            .and_then(|p| p.api.as_ref())
            .and_then(|a| a.operations.get(self.operation?))
            .and_then(|op| op.body.as_ref())
            .is_some_and(|b| b.required);
        if required {
            self.push_violation(
                ViolationClass::RequiredMissing,
                "requestBody",
                Location::Body,
                None,
            );
        }
    }

    fn collect_body_result(&mut self, val: &mut ValidatorState) {
        if val.result() == Some(false) {
            let vs: Vec<Violation> = val.violations().to_vec();
            if vs.is_empty() {
                self.push_violation(
                    ViolationClass::BodySchema,
                    "schema",
                    Location::Body,
                    Some(String::new()),
                );
            }
            for v in vs {
                self.push_violation(
                    ViolationClass::BodySchema,
                    v.keyword,
                    Location::Body,
                    Some(v.pointer),
                );
            }
        }
        self.body_free = val.take_free_text();
    }

    /// A body without a parser of its own, or without a `Content-Type`.
    ///
    /// When the whole body is one JSON object or array that parses within `limits.json`, without
    /// duplicate keys or keys equal under case folding, its keys and values are inspected as for
    /// `application/json`, whatever the type says. UTF-16, UTF-32, a byte order mark, invalid
    /// UTF-8 and control bytes are accepted, as many JSON parsers do. Every other body is free text
    /// ([`Transaction::free_text`]); so is a body whose bytes and charset leave room for another
    /// reading. A failed attempt adds no finding and no error of its own; only the scan budget
    /// stays hard, as everywhere.
    ///
    /// `body.raw` holds the body of a text type, and one without a type when it is UTF-8.
    fn other_body(&mut self, policy: &CompiledPolicy, buf: Vec<u8>, text_type: bool) {
        let utf8 = self
            .body_media
            .as_ref()
            .is_none_or(MediaType::charset_is_utf8);
        let mut parsed = false;
        let mut exact = false;
        let wide = text_runs::decode_wide(&buf);
        if let Some(json) = text_runs::maybe_json(wide.as_deref().unwrap_or(&buf)) {
            if !self.charge(json.len()) {
                return;
            }
            let text = String::from_utf8_lossy(json);
            let mut free = self.sniff_json(policy, text.as_bytes());
            exact = free.is_some() && utf8 && wide.is_none() && matches!(text, Cow::Borrowed(_));
            if free.is_none() && !text_runs::is_clean(json) {
                if !self.charge(json.len()) {
                    return;
                }
                let text = text_runs::without_noise(json, Some(b' '), false);
                free = self.sniff_json(policy, &text);
            }
            if let Some(free) = free {
                self.body_free = free;
                parsed = true;
            } else if let Some(strings) = text_runs::json_strings(json) {
                let strings = strings.into_iter().map(|s| (String::new(), s));
                self.body_text.extend(strings);
            }
        }
        let whole = text_type && self.body_media.is_some();
        if !exact {
            self.free_text("", &buf, whole);
        }
        if let Some(w) = wide.filter(|_| !parsed) {
            self.free_text("", &w, true);
        }
        if whole || text_type && std::str::from_utf8(&buf).is_ok() {
            self.body_raw = Some(buf);
        }
    }

    /// Adds the text of `buf` as free-text fields `name`: its [`text_runs::text`], and with
    /// `whole` also `buf` itself (only that and its form fields when it is long). When a reading
    /// has JSON string escapes, one more field holds it with the escapes decoded
    /// ([`crate::json::unescaped`]): a backend that parses the body as JSON sees the decoded
    /// values.
    fn free_text(&mut self, name: &str, buf: &[u8], whole: bool) {
        if !self.charge(buf.len()) {
            return;
        }
        let mut found = if whole && buf.len() > text_runs::MANY_READINGS {
            text_runs::form_text(buf)
        } else if name.is_empty() {
            text_runs::text(buf, self.data_type)
        } else {
            text_runs::field_text(buf)
        };
        if whole && !found.readings.iter().any(|t| t == buf) {
            found.readings.insert(0, buf.to_vec());
        }
        for (texts, to) in [
            (found.readings, &mut self.body_text),
            (found.file, &mut self.file_text),
        ] {
            for text in texts.into_iter().filter(|t| !t.is_empty()) {
                let unescaped = crate::json::unescaped(&text);
                to.push((name.to_owned(), text));
                to.extend(unescaped.map(|u| (name.to_owned(), u)));
            }
        }
        let strings = found.strings.into_iter().map(|s| (name.to_owned(), s));
        self.body_text.extend(strings);
    }

    /// The free-text set of `buf` parsed as JSON without a schema, or `None` when it does not
    /// parse cleanly ([`Transaction::other_body`]).
    fn sniff_json(&self, policy: &CompiledPolicy, buf: &[u8]) -> Option<FreeTextSet> {
        let j = &policy.ir.limits.json;
        let limits = JsonLimits {
            max_depth: j.max_depth,
            max_keys_per_object: j.max_keys_per_object,
            max_array_length: j.max_array_length,
            max_string_bytes: j.max_string_bytes,
            max_number_bytes: policy.limits.max_number_bytes,
            max_total_bytes: buf.len() as u64,
        };
        let mut tok = JsonTokenizer::new(limits).with_case_variant_keys(true);
        let collect = self.collect_body(self.op_skips_signatures());
        let mut val = ValidatorState::new(None, self.validator_cfg(collect));
        let empty = CompiledSchemas::default();
        tok.feed(buf, &mut val.sink(&empty).with_budget(&self.budget))
            .ok()?;
        tok.finish(&mut val.sink(&empty).with_budget(&self.budget))
            .ok()?;
        if tok.case_variant_key().is_some() || val.limit().is_some() {
            return None;
        }
        Some(val.take_free_text())
    }

    /// Inspects an XML body that did not parse as raw text: `body.raw` and one free-text
    /// field `""`.
    fn xml_as_text(&mut self, text: Vec<u8>) {
        self.body_text.push((String::new(), text.clone()));
        self.body_raw = Some(text);
    }

    /// XML bodies: text and attribute values become free-text fields (`/root/child`,
    /// `/root/child/@attr`). Element and attribute names are kept in the free-text set
    /// ([`FreeTextSet::names`]) but not fed to `body.names`, because CRS engines never expose
    /// XML names as `ARGS_NAMES` (the CRS regression tests assert it). The body is decoded
    /// first ([`decode_xml_body`]: UTF-8, UTF-16 and ISO-8859-1). Limits, refused `DOCTYPE`s and
    /// encodings that are neither decoded nor ASCII-compatible are hard `parse_error`s. An
    /// ill-formed body, invalid sequences in its encoding, or an ASCII-compatible encoding that
    /// is not decoded are parse issues ([`Transaction::parse_issues`]); outside strict parsing
    /// an undecoded body is parsed with its bytes read as ISO-8859-1 (markup and ASCII text
    /// intact), and a body that still does not parse is inspected as raw text.
    fn xml_body(&mut self, policy: &CompiledPolicy, buf: Vec<u8>) {
        let j = &policy.ir.limits.json;
        let limits = XmlLimits {
            max_depth: j.max_depth,
            max_attributes: j.max_keys_per_object,
            max_text_bytes: j.max_string_bytes,
            ..XmlLimits::default()
        };
        let charset = self.body_media.as_ref().and_then(|m| m.charset.clone());
        let (text, clean, undecoded) = match decode_xml_body(&buf, charset.as_deref()) {
            XmlBody::Unsupported => {
                self.set_hard(Reason::ParseError, 400, XmlError::Encoding.code());
                return;
            }
            XmlBody::Undecoded => {
                if self.parse_issues(
                    Location::Body,
                    vec![(XmlError::Encoding.code(), String::new())],
                ) {
                    return;
                }
                let latin: String = buf.iter().map(|b| char::from(*b)).collect();
                (latin.into_bytes(), true, true)
            }
            XmlBody::Utf8 { text, clean } => (text.into_owned(), clean, false),
        };
        if text.len() > buf.len() && !self.charge(text.len() - buf.len()) {
            return;
        }
        if !clean {
            if !self.parse_issues(Location::Body, vec![("xml.invalidEncoding", String::new())]) {
                self.xml_as_text(text);
            }
            return;
        }
        match parse_xml_until(&text, &limits, &|| self.budget.is_over()) {
            Ok(set) => {
                self.body_free = set;
                self.xml_body = true;
            }
            Err(XmlError::Stopped) => {
                self.out_of_time();
            }
            Err(e) if e.is_limit() => self.set_hard(Reason::LimitExceeded, 400, e.code()),
            Err(e) if e.is_ill_formed() => {
                if undecoded || !self.parse_issues(Location::Body, vec![(e.code(), String::new())])
                {
                    self.xml_as_text(if undecoded { buf } else { text });
                }
            }
            Err(e) => self.set_hard(Reason::ParseError, 400, e.code()),
        }
    }

    /// `limits.json.caseVariantKeys` in force: the policy's value, or `reject` in strict
    /// parsing and `score` otherwise.
    fn case_variant_keys(&self) -> CaseVariantKeys {
        let set = self
            .policy
            .as_ref()
            .and_then(|p| p.ir.limits.json.case_variant_keys);
        set.unwrap_or(if self.strict_parsing() {
            CaseVariantKeys::Reject
        } else {
            CaseVariantKeys::Score
        })
    }

    /// A JSON object had keys equal under case folding.
    fn case_variant_found(&mut self) {
        match self.case_variant_keys() {
            CaseVariantKeys::Ignore => {}
            CaseVariantKeys::Score => self.scored_finding(
                JSON_CASE_VARIANT,
                PARSE_ISSUE_SCORE,
                Location::Body,
                String::new(),
            ),
            CaseVariantKeys::Reject => self.set_hard(Reason::ParseError, 400, JSON_CASE_VARIANT),
        }
    }

    /// One scored normalization-class finding (`code`, `score`) outside a rule set.
    fn scored_finding(
        &mut self,
        code: &'static str,
        score: u32,
        location: Location,
        field: String,
    ) {
        self.findings.push(Finding {
            kind: FindingKind::Normalization,
            rule: Some(code.to_owned()),
            family: Some("protocol".to_owned()),
            paranoia: Some(1),
            class: None,
            keyword: None,
            score,
            counted: true,
            location,
            field: Some(field.chars().take(512).collect()),
            transforms: Vec::new(),
            excluded_by: None,
            severity: None,
            above_blocking_paranoia: false,
            match_meta: None,
        });
    }

    fn op_skips_signatures(&self) -> bool {
        self.policy
            .as_ref()
            .and_then(|p| p.api.as_ref())
            .and_then(|a| a.operations.get(self.operation?))
            .is_some_and(|op| op.skip_signatures && self.op_relaxed)
    }

    fn form_body(
        &mut self,
        policy: &Arc<CompiledPolicy>,
        buf: &[u8],
        schema: Option<(usize, u32)>,
    ) {
        let args = match parse_args(buf, policy.ir.limits.max_args) {
            Ok(a) => a,
            Err(_) => {
                self.set_hard(Reason::LimitExceeded, 400, "limit.args");
                return;
            }
        };
        let mut groups: Vec<(String, Vec<String>)> = Vec::new();
        let mut issues: Vec<(&'static str, String)> = Vec::new();
        for a in &args {
            let name = String::from_utf8_lossy(&a.name).into_owned();
            let value = String::from_utf8_lossy(&a.value).into_owned();
            if a.malformed {
                issues.push(("form.invalidEscape", pointer_segment(&name)));
            }
            if a.name_str().is_none() || a.value_str().is_none() {
                issues.push(("form.invalidUtf8", pointer_segment(&name)));
            }
            match groups.iter_mut().find(|(n, _)| *n == name) {
                Some((_, vs)) => vs.push(value),
                None => groups.push((name, vec![value])),
            }
        }
        if !issues.is_empty() && self.parse_issues(Location::Body, issues) {
            return;
        }
        let empty = CompiledSchemas::default();
        let (schemas, root) = match schema {
            Some((s, n)) => (
                policy
                    .api
                    .as_ref()
                    .and_then(|a| a.specs.get(s))
                    .unwrap_or(&empty),
                Some(n),
            ),
            None => (&empty, None),
        };
        let props: Vec<(String, PVal)> = groups
            .iter()
            .map(|(name, vs)| {
                let node = root.and_then(|r| property_node(schemas, r, name));
                let refs: Vec<&str> = vs.iter().map(String::as_str).collect();
                let v = if root.is_some() {
                    build_repeated(schemas, node, &refs)
                } else if refs.len() == 1 {
                    PVal::Str(refs[0].to_owned())
                } else {
                    PVal::Arr(refs.iter().map(|s| PVal::Str((*s).to_owned())).collect())
                };
                (name.clone(), v)
            })
            .collect();
        let collect = self.collect_body(self.op_skips_signatures());
        self.flat_body = FlatBody::All;
        let mut val = ValidatorState::new(root, self.validator_cfg(collect));
        if emit_pval(
            &PVal::Obj(props),
            &mut val.sink(schemas).with_budget(&self.budget),
        )
        .is_err()
        {
            if self.out_of_time() {
                return;
            }
            self.set_hard(
                Reason::LimitExceeded,
                400,
                val.limit().map_or("schema.limit", |l| l.code()),
            );
            return;
        }
        self.collect_body_result(&mut val);
    }

    /// True when structural decoding problems are hard (`strict` mode or strict
    /// normalization); otherwise they are scored findings and inspection goes on.
    fn strict_parsing(&self) -> bool {
        self.mode == Mode::Strict
            || self
                .policy
                .as_ref()
                .is_some_and(|p| p.ir.normalization.strict)
    }

    /// Records decoding problems of a query string, form body or XML body (invalid percent
    /// escapes, invalid UTF-8 after decoding, ill-formed XML). In strict parsing the first one
    /// is a hard `parse_error` and true is returned; otherwise each distinct code is one scored
    /// normalization finding (warning, 3; [`Reason::ParseError`] when it dominates), for the
    /// first field that no exclusion names, and the leniently decoded fields are still
    /// inspected.
    fn parse_issues(&mut self, location: Location, issues: Vec<(&'static str, String)>) -> bool {
        let Some((code, _)) = issues.first() else {
            return false;
        };
        if self.strict_parsing() {
            self.set_hard(Reason::ParseError, 400, code);
            return true;
        }
        let policy = self.policy.clone();
        // The operation is not known yet when the query is parsed; step 8 looks at it.
        let live = policy
            .as_ref()
            .filter(|_| location == Location::Body)
            .and_then(|p| live_exclusions(p, self.matched_operation(), self.path.as_ref()));
        for (code, field) in issues {
            let excluded_by = live
                .as_ref()
                .and_then(|l| l.suppressed(&issue_hit(code, location, &field)))
                .map(|s| s.label.to_owned());
            let seen = self.findings.iter().any(|f| {
                f.location == location
                    && f.rule.as_deref() == Some(code)
                    && f.excluded_by.is_some() == excluded_by.is_some()
            });
            if !seen {
                self.findings.push(Finding {
                    excluded_by,
                    ..issue_finding(code, location, &field)
                });
            }
        }
        false
    }

    /// Validates a parsed multipart body as one object keyed by part name: text fields are
    /// coerced like form fields, JSON parts are tokenized into the same validator (so their
    /// pointers are `/<part>/...`), file parts count as empty strings; repeated names form an
    /// array. Exposes file names and part headers as rule targets, and the text
    /// of field-like file parts ([`Part::field_like`]) as free-text fields `/<part>`.
    fn multipart_body(
        &mut self,
        policy: &Arc<CompiledPolicy>,
        mut parts: Vec<Part>,
        schema: Option<(usize, u32)>,
    ) {
        if self.keep_field {
            let fields = parts.iter().filter(|p| !p.data.is_empty());
            self.part_values = Some(
                fields
                    .map(|p| {
                        (
                            p.name.clone(),
                            String::from_utf8_lossy(&p.data).into_owned(),
                        )
                    })
                    .collect(),
            );
        }
        if self.keep_files {
            for p in parts.iter_mut().filter(|p| p.may_be_file()) {
                let data = if p.field_like || p.kind != PartKind::File {
                    p.data.clone()
                } else {
                    std::mem::take(&mut p.data)
                };
                if !data.is_empty() {
                    self.files.push(data.into());
                }
            }
        }
        for p in &parts {
            for f in &p.filenames {
                self.multipart_filenames.push((p.name.clone(), f.clone()));
            }
            for h in &p.headers {
                self.multipart_headers.push((p.name.clone(), h.clone()));
            }
            if p.field_like {
                self.free_text(&pointer_segment(&p.name), &p.data, false);
            }
        }
        let empty = CompiledSchemas::default();
        let (schemas, root) = match schema {
            Some((s, n)) => (
                policy
                    .api
                    .as_ref()
                    .and_then(|a| a.specs.get(s))
                    .unwrap_or(&empty),
                Some(n),
            ),
            None => (&empty, None),
        };
        let mut groups: Vec<(&str, Vec<&Part>)> = Vec::new();
        for p in &parts {
            match groups.iter_mut().find(|(n, _)| *n == p.name) {
                Some((_, v)) => v.push(p),
                None => groups.push((p.name.as_str(), vec![p])),
            }
        }
        self.flat_body = FlatBody::Members(
            groups
                .iter()
                .filter(|(_, ps)| ps.iter().all(|p| p.kind != PartKind::Json))
                .map(|(n, _)| pointer_segment(n))
                .collect(),
        );
        let j = &policy.ir.limits.json;
        let json_limits = JsonLimits {
            max_depth: j.max_depth,
            max_keys_per_object: j.max_keys_per_object,
            max_array_length: j.max_array_length,
            max_string_bytes: j.max_string_bytes,
            max_number_bytes: policy.limits.max_number_bytes,
            max_total_bytes: policy
                .ir
                .body
                .max_body_bytes
                .max(policy.ir.body.decompression.max_bytes),
        };
        let collect = self.collect_body(self.op_skips_signatures());
        let mut val = ValidatorState::new(root, self.validator_cfg(collect));
        let mut failure: Option<(JsonErrorKind, Option<&'static str>)> = None;
        let case_fold = self.case_variant_keys() != CaseVariantKeys::Ignore;
        let mut case_variant = false;
        {
            let mut sink = val.sink(schemas).with_budget(&self.budget);
            let mut emit = |sink: &mut dyn JsonSink| -> Result<(), JsonErrorKind> {
                sink.event(Event::StartObject)
                    .map_err(|_| JsonErrorKind::Stopped)?;
                for (name, ps) in &groups {
                    sink.event(Event::Key(name))
                        .map_err(|_| JsonErrorKind::Stopped)?;
                    let prop = root.and_then(|r| property_node(schemas, r, name));
                    let (many, node) = if ps.len() > 1 {
                        let item = prop
                            .filter(|n| shape_of(schemas, *n) == Shape::Array)
                            .and_then(|n| items_node(schemas, n))
                            .or(prop);
                        (true, item)
                    } else {
                        (false, prop)
                    };
                    if many {
                        sink.event(Event::StartArray)
                            .map_err(|_| JsonErrorKind::Stopped)?;
                    }
                    for p in ps {
                        match p.kind {
                            PartKind::Json => {
                                let mut tok = JsonTokenizer::new(json_limits)
                                    .with_case_variant_keys(case_fold);
                                tok.feed(&p.data, sink).map_err(|e| e.kind)?;
                                tok.finish(sink).map_err(|e| e.kind)?;
                                case_variant |= tok.case_variant_key().is_some();
                            }
                            PartKind::Field => {
                                let text = std::str::from_utf8(&p.data)
                                    .map_err(|_| JsonErrorKind::InvalidUtf8)?;
                                emit_pval(&coerce(schemas, node, text), sink)
                                    .map_err(|_| JsonErrorKind::Stopped)?;
                            }
                            PartKind::File => {
                                sink.event(Event::String(""))
                                    .map_err(|_| JsonErrorKind::Stopped)?;
                            }
                        }
                    }
                    if many {
                        sink.event(Event::EndArray)
                            .map_err(|_| JsonErrorKind::Stopped)?;
                    }
                }
                sink.event(Event::EndObject)
                    .map_err(|_| JsonErrorKind::Stopped)
            };
            if let Err(kind) = emit(&mut sink) {
                failure = Some((kind, None));
            }
        }
        if let Some((kind, _)) = failure {
            let limit = val.limit().map(|l| l.code());
            self.body_error(kind, limit);
            return;
        }
        if case_variant {
            self.case_variant_found();
        }
        self.collect_body_result(&mut val);
    }

    fn summary(&self, end: StreamEnd) -> TxSummary {
        let v = self.verdict.clone().unwrap_or_else(Verdict::allow);
        TxSummary {
            request_id: self.meta.request_id.clone(),
            policy: self
                .policy
                .as_ref()
                .and_then(|p| p.ir.origins.first().map(|o| o.key.clone())),
            action: v.action,
            enforcement: self.enforcement,
            reason: v.reason,
            score: v.score,
            duration: self.meta.started.elapsed(),
            end,
        }
    }
}

/// Passes tokens on and builds the shape of the document from them.
struct ShapeSink<'a> {
    shape: &'a mut fastwaf_core::shape::ShapeBuilder,
    next: &'a mut dyn JsonSink,
}

impl JsonSink for ShapeSink<'_> {
    fn event(&mut self, ev: Event<'_>) -> Result<(), crate::json::SinkStop> {
        use fastwaf_core::shape::Shape;
        let b = &mut *self.shape;
        match ev {
            Event::StartObject => b.start(true),
            Event::StartArray => b.start(false),
            Event::EndObject | Event::EndArray => b.end(),
            Event::Key(k) => b.key(k),
            Event::String(s) => b.value(Shape::string(s)),
            Event::Number(n) => b.value(Shape::number(n)),
            Event::Bool(_) => b.value(Shape {
                booleans: 1,
                ..Shape::default()
            }),
            Event::Null => b.value(Shape {
                nulls: 1,
                ..Shape::default()
            }),
        }
        self.next.event(ev)
    }
}

/// Runs `f` with `sink`, through a [`ShapeSink`] when the shape is wanted.
fn with_shape<R>(
    shape: Option<&mut fastwaf_core::shape::ShapeBuilder>,
    sink: &mut dyn JsonSink,
    f: impl FnOnce(&mut dyn JsonSink) -> R,
) -> R {
    match shape {
        Some(shape) => f(&mut ShapeSink { shape, next: sink }),
        None => f(sink),
    }
}

fn utf8(bytes: Vec<u8>) -> Result<String, &'static str> {
    String::from_utf8(bytes).map_err(|_| "encoding")
}

fn path_value(
    schemas: &CompiledSchemas,
    p: &CParam,
    path_params: &[(String, String)],
) -> Option<Result<PVal, &'static str>> {
    let raw = &path_params.iter().find(|(n, _)| *n == p.name)?.1;
    let text = match utf8(decode_canonical(raw)) {
        Ok(t) => t,
        Err(e) => return Some(Err(e)),
    };
    let node = p.node;
    Some(match p.style {
        Style::Label => match text.strip_prefix('.') {
            None => Err("style"),
            Some(rest) => {
                let sep = if p.explode { '.' } else { ',' };
                Ok(build_delimited(
                    schemas,
                    node,
                    p.shape,
                    rest,
                    sep,
                    p.explode && p.shape == Shape::Object,
                ))
            }
        },
        Style::Matrix => matrix_value(schemas, p, &text),
        _ => Ok(build_delimited(
            schemas, node, p.shape, &text, ',', p.explode,
        )),
    })
}

fn matrix_value(schemas: &CompiledSchemas, p: &CParam, text: &str) -> Result<PVal, &'static str> {
    let Some(rest) = text.strip_prefix(';') else {
        return Err("style");
    };
    match (p.shape, p.explode) {
        (Shape::Object, true) => Ok(build_delimited(
            schemas,
            p.node,
            Shape::Object,
            rest,
            ';',
            true,
        )),
        (Shape::Array, true) => {
            let prefix = format!("{}=", p.name);
            let mut items = Vec::new();
            for piece in rest.split(';') {
                let Some(v) = piece.strip_prefix(prefix.as_str()) else {
                    return Err("style");
                };
                items.push(v);
            }
            Ok(build_repeated(schemas, Some(p.node), &items))
        }
        _ => {
            let prefix = format!("{}=", p.name);
            match rest.strip_prefix(prefix.as_str()) {
                Some(v) => Ok(build_delimited(schemas, p.node, p.shape, v, ',', false)),
                None if rest == p.name => Ok(coerce(schemas, Some(p.node), "")),
                None => Err("style"),
            }
        }
    }
}

fn query_value(
    schemas: &CompiledSchemas,
    p: &CParam,
    args: &[Arg],
    used: &mut [bool],
) -> Option<Result<PVal, &'static str>> {
    if p.style == Style::DeepObject {
        let prefix = format!("{}[", p.name);
        let mut props: Vec<(String, PVal)> = Vec::new();
        for (i, a) in args.iter().enumerate() {
            let Some(name) = a.name_str() else { continue };
            let Some(inner) = name
                .strip_prefix(prefix.as_str())
                .and_then(|r| r.strip_suffix(']'))
            else {
                continue;
            };
            let Some(v) = a.value_str() else {
                return Some(Err("encoding"));
            };
            if let Some(u) = used.get_mut(i) {
                *u = true;
            }
            push_prop(schemas, p.node, &mut props, inner, v);
        }
        return (!props.is_empty()).then_some(Ok(PVal::Obj(props)));
    }
    if p.shape == Shape::Object && p.explode && matches!(p.style, Style::Form) {
        let node = schemas.node(p.node)?;
        let mut props: Vec<(String, PVal)> = Vec::new();
        for (i, a) in args.iter().enumerate() {
            if used.get(i).copied().unwrap_or(false) {
                continue;
            }
            let Some(name) = a.name_str() else { continue };
            let declared = node
                .props
                .binary_search_by(|(k, _)| k.as_ref().cmp(name))
                .is_ok();
            let open = !matches!(node.additional, crate::schema::compile::CAdditional::Deny);
            if !declared && !open {
                continue;
            }
            let Some(v) = a.value_str() else {
                return Some(Err("encoding"));
            };
            if let Some(u) = used.get_mut(i) {
                *u = true;
            }
            push_prop(schemas, p.node, &mut props, name, v);
        }
        return (!props.is_empty()).then_some(Ok(PVal::Obj(props)));
    }
    let mut values: Vec<&str> = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if a.name.as_slice() != p.name.as_bytes() {
            continue;
        }
        if let Some(u) = used.get_mut(i) {
            *u = true;
        }
        match a.value_str() {
            Some(v) => values.push(v),
            None => return Some(Err("encoding")),
        }
    }
    if values.is_empty() {
        return None;
    }
    let exploded_array = p.shape == Shape::Array
        && p.explode
        && matches!(
            p.style,
            Style::Form | Style::SpaceDelimited | Style::PipeDelimited
        );
    if exploded_array {
        return Some(Ok(build_repeated(schemas, Some(p.node), &values)));
    }
    if values.len() > 1 {
        return Some(Err(DUPLICATE_PARAMETER));
    }
    let sep = match p.style {
        Style::SpaceDelimited => ' ',
        Style::PipeDelimited => '|',
        _ => ',',
    };
    Some(Ok(build_delimited(
        schemas, p.node, p.shape, values[0], sep, false,
    )))
}

fn header_value(
    schemas: &CompiledSchemas,
    p: &CParam,
    headers: &HeaderList,
) -> Option<Result<PVal, &'static str>> {
    let mut parts: Vec<String> = Vec::new();
    for v in headers.get_all(p.name.as_bytes()) {
        match std::str::from_utf8(v) {
            Ok(s) => parts.push(s.trim().to_owned()),
            Err(_) => return Some(Err("encoding")),
        }
    }
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join(",");
    let text = if p.shape == Shape::Primitive {
        joined
    } else {
        joined
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(",")
    };
    Some(Ok(build_delimited(
        schemas, p.node, p.shape, &text, ',', p.explode,
    )))
}

fn cookie_value(
    schemas: &CompiledSchemas,
    p: &CParam,
    cookies: &[Cookie],
) -> Option<Result<PVal, &'static str>> {
    let c = cookies
        .iter()
        .find(|c| c.name.as_slice() == p.name.as_bytes())?;
    Some(cookie_text_value(schemas, p, &c.value))
}

fn cookie_text_value(
    schemas: &CompiledSchemas,
    p: &CParam,
    raw: &[u8],
) -> Result<PVal, &'static str> {
    let text = std::str::from_utf8(raw).map_err(|_| "encoding")?;
    Ok(build_delimited(schemas, p.node, p.shape, text, ',', false))
}

impl Transaction {
    fn body_chunk(&mut self, chunk: BodyChunk<'_>) -> Step {
        let Some(body) = self.body.as_mut() else {
            return self.done();
        };
        body.received = body.received.saturating_add(chunk.data.len() as u64);
        self.body_seen = body.received;
        self.body_limit = body.limit;
        if body.received > body.limit && !self.message_stream {
            return self.oversize("body.tooLarge");
        }
        if self.feed_raw {
            for v in self.visits.iter_mut().filter(|v| v.wants_raw()) {
                v.on_raw(chunk.data);
            }
        }
        if !self.feed_body(chunk.data) {
            return self.done();
        }
        if self.message_stream && !self.judge_messages() {
            return self.done();
        }
        if chunk.end_of_stream {
            self.end_body();
            return self.finish_body_phase();
        }
        if chunk.last_delivery {
            return self.partial_body();
        }
        Step::NeedBody
    }

    /// The gateway sent its last delivery without the end of the body (ext_proc
    /// `BUFFERED_PARTIAL`): the body was cut at the gateway's buffer, or the stream ends with
    /// trailers (HTTP/2 and HTTP/3), which the gateway does not forward. When a declared
    /// `content-length` equals the bytes received the body is complete and finishes normally.
    /// Otherwise what was received is inspected first ([`Transaction::close_body`]: a cut
    /// JSON document, multipart stream or content coding is not an error); when that decides a block,
    /// the request is blocked, and only then does `oversizeAction` apply (`body.partial`), so
    /// `allowUninspected` never lets through bytes that were not scanned.
    fn partial_body(&mut self) -> Step {
        if self.content_length.is_some() && self.content_length == Some(self.body_seen) {
            self.end_body();
            return self.finish_body_phase();
        }
        self.close_body(true);
        self.step7_body_signatures();
        self.step8_exclusions();
        let threshold = self
            .policy
            .as_ref()
            .map_or(u32::MAX, |p| p.ir.signatures.threshold);
        let score = self.findings.score();
        if self.hard.is_some() || self.failure.is_some() || (score > 0 && score >= threshold) {
            return self.done();
        }
        self.oversize("body.partial")
    }
}

impl Phases for Transaction {
    fn on_request_headers(&mut self, head: &RequestHead<'_>) -> Step {
        if self.phase != TxPhase::Head {
            return Step::Continue;
        }
        if self.fixed.is_some() {
            self.accept = head.headers.first(b"accept").map(<[u8]>::to_vec);
            return self.done();
        }
        self.enter();
        let step = self.head(head);
        self.leave();
        step
    }

    fn on_request_body(&mut self, chunk: BodyChunk<'_>) -> Step {
        if self.phase != TxPhase::Body {
            return Step::Continue;
        }
        if self.message_stream {
            self.renew_budget();
        }
        self.enter();
        let step = self.body_chunk(chunk);
        self.leave();
        step
    }

    fn on_request_trailers(&mut self, _trailers: &HeaderList) -> Step {
        if self.phase != TxPhase::Body {
            return Step::Continue;
        }
        self.enter();
        self.end_body();
        let step = self.finish_body_phase();
        self.leave();
        step
    }

    fn on_response_headers(&mut self, head: &ResponseHead<'_>) -> Step {
        self.response_call(|tx, state| tx.response_head(state, head))
    }

    fn on_response_body(&mut self, chunk: BodyChunk<'_>) -> Step {
        self.response_call(|tx, state| tx.response_part(state, chunk))
    }

    fn on_response_trailers(&mut self, trailers: &HeaderList) -> Step {
        self.response_call(|tx, state| tx.response_end(state, trailers))
    }

    fn take_response_changes(&mut self) -> ResponseChanges {
        std::mem::take(&mut self.response_changes)
    }

    fn resume(&mut self, outcome: PendingOutcome) -> Step {
        if std::mem::take(&mut self.scanning) {
            return self.resume_files(outcome);
        }
        self.resume_limit(outcome)
    }

    fn finish(self: Box<Self>, end: StreamEnd) -> TxSummary {
        let mut me = *self;
        if me.verdict.is_none() && me.phase != TxPhase::Head {
            me.step8_exclusions();
            let v = me.decide();
            me.verdict = Some(v);
        }
        let mut s = me.summary(end);
        if me.verdict.is_none() {
            s.action = Action::Allow;
        }
        s
    }
}
