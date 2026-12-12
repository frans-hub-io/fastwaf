//! The request pipeline (contract §4.1, FW-R10..R13) as a [`Phases`] implementation.
//!
//! Real tonight: step 0 (parse and normalize), 3 (protocol checks, header limits), 4 (route
//! match, parameters, security presence), 6 (body limits, content type, streaming parse,
//! schema validation, free-text extraction) and 9 (scoring and the decision per mode).
//! Steps 1, 2, 5, 7 and 8 are hooks that find nothing until night 2.

use std::sync::Arc;

use fastwaf_core::{
    Action, BindingResolution, BlockResponse, BodyChunk, BodyFlavor, Enforcement, EngineHandle,
    Finding, FindingKind, Findings, HeaderList, Location, Mode, PendingOutcome, Phases, Reason,
    RequestHead, ResponseHead, Step, StreamEnd, TxMeta, TxSummary, Verdict, ViolationClass,
};
use fastwaf_ir::{DecompressionMode, OversizeAction, ParamIn, Style};

use crate::api::{
    CParam, CompiledApi, CompiledOperation, RouteLookup, Shape, build_delimited, build_repeated,
    coerce, property_node, push_prop,
};
use crate::json::{JsonErrorKind, JsonLimits, JsonTokenizer};
use crate::normalize::{
    Arg, BodyKind, Cookie, Framing, MediaType, NormalizedPath, PathIssues, check_header_limits,
    check_protocol, decode_canonical, normalize_path, parse_args, parse_cookies, split_path_query,
};
use crate::policy::CompiledPolicy;
use crate::schema::{
    CompiledSchemas, FreeTextSet, PVal, ValidatorConfig, ValidatorState, Violation, emit_pval,
};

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

/// A head-phase field kept for type-aware signatures (night 2): only free-text values.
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
    Skip,
}

struct BodyState {
    parser: BodyParser,
    received: u64,
    limit: u64,
}

/// Normalization finding scores outside strict mode (severity critical 5 for NUL, warning 3
/// for the others; FW-R11 severity scale).
fn normalization_score(issue: PathIssues) -> u32 {
    if issue == PathIssues::NUL { 5 } else { 3 }
}

/// One request's inspection state.
pub struct Transaction {
    policy: Option<Arc<CompiledPolicy>>,
    fixed: Option<PolicySelection>,
    meta: TxMeta,
    phase: TxPhase,
    findings: Findings,
    hard: Option<Hard>,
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
    body_free: FreeTextSet,
    oversize_allowed: bool,
    uninspected_body: bool,
    verdict: Option<Verdict>,
}

impl Transaction {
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
        Transaction {
            policy: Some(policy),
            fixed: None,
            meta,
            phase: TxPhase::Head,
            findings: Findings::new(),
            hard: None,
            detail: None,
            accept: None,
            mode,
            enforcement,
            path: None,
            query: Vec::new(),
            cookies: Vec::new(),
            operation: None,
            scored_classes: Vec::new(),
            body: None,
            head_free: Vec::new(),
            body_free: FreeTextSet::default(),
            oversize_allowed: false,
            uninspected_body: false,
            verdict: None,
        }
    }

    /// A transaction for a policy selection (unmapped actions answer at the headers).
    pub fn from_selection(selection: PolicySelection, meta: TxMeta) -> Self {
        match selection {
            PolicySelection::Policy(p) => Self::new(p, meta),
            other => Transaction {
                policy: None,
                fixed: Some(other),
                meta,
                phase: TxPhase::Head,
                findings: Findings::new(),
                hard: None,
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
                body_free: FreeTextSet::default(),
                oversize_allowed: false,
                uninspected_body: false,
                verdict: None,
            },
        }
    }

    /// Findings so far.
    pub fn findings(&self) -> &Findings {
        &self.findings
    }

    /// Stable code of the hard reason or notable condition (`protocol.duplicateContentLength`,
    /// `json.duplicateKey`, `body.partial`, ...), for the audit event.
    pub fn detail(&self) -> Option<&'static str> {
        self.detail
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

    /// Free-text body fields.
    pub fn body_free_text(&self) -> &FreeTextSet {
        &self.body_free
    }

    /// True when the body was not inspected (oversize allowed, pass-through encoding,
    /// multipart until night 2).
    pub fn body_uninspected(&self) -> bool {
        self.uninspected_body || self.oversize_allowed
    }

    fn set_hard(&mut self, reason: Reason, status: u16, code: &'static str) {
        if self.hard.is_none() {
            self.hard = Some(Hard { reason, status });
            self.detail = Some(code);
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
        let score = match (self.mode, class) {
            (Mode::EnforceKnown, ViolationClass::UndefinedEndpoint) => return,
            (Mode::Monitor, ViolationClass::UndefinedEndpoint) => 0,
            (Mode::Monitor | Mode::EnforceKnown, ViolationClass::UndefinedParameter) => 0,
            _ => base,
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
            FindingKind::Normalization => Reason::PathNormalization,
            FindingKind::Openapi if f.class == Some(ViolationClass::ContentType) => {
                Reason::ContentTypeMismatch
            }
            FindingKind::Openapi => Reason::OpenapiViolation,
            FindingKind::Signature | FindingKind::Detector => Reason::SignatureScore,
        })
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
        match block {
            Some((reason, status)) => {
                if self.enforcement != Enforcement::Enforced {
                    return Verdict::suppressed_block(reason, score, threshold);
                }
                let response = self
                    .block_response(status)
                    .or_else(|| self.block_response(400));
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
        let v = self.decide();
        self.verdict = Some(v.clone());
        self.phase = TxPhase::Done;
        self.body = None;
        Step::Done(v)
    }

    /// Step 1 hook: static deny/allow rules (night 2).
    fn step1_static_rules(&mut self) {}

    /// Step 2 hook: virtual patches before routing (night 2).
    fn step2_virtual_patches(&mut self) {}

    /// Step 5 hook: signatures on head free-text fields (night 2).
    fn step5_head_signatures(&mut self) {}

    /// Step 7 hook: signatures on body free-text fields and body-level detectors (night 2).
    fn step7_body_signatures(&mut self) {}

    /// Step 8 hook: exclusions suppress findings (night 2).
    fn step8_exclusions(&mut self) {}

    fn finish_body_phase(&mut self) -> Step {
        self.step7_body_signatures();
        self.step8_exclusions();
        self.done()
    }

    fn head(&mut self, head: &RequestHead<'_>) -> Step {
        let Some(policy) = self.policy.clone() else {
            return self.done();
        };
        let ir = &policy.ir;
        self.accept = head.headers.first(b"accept").map(<[u8]>::to_vec);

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
        self.cookies = parse_cookies(head.headers);
        self.path = Some(np);

        self.step1_static_rules();
        self.step2_virtual_patches();

        let framing = match check_protocol(head) {
            Ok(f) => f,
            Err(issue) => {
                self.set_hard(Reason::ProtocolViolation, 400, issue.code());
                return self.done();
            }
        };
        if let Err(issue) = check_header_limits(head, &ir.limits) {
            self.set_hard(Reason::HeaderLimit, 431, issue.code());
            return self.done();
        }

        let mut op_ref: Option<(&CompiledApi, &CompiledOperation)> = None;
        if let Some(api) = policy.api.as_ref() {
            let canonical = self.path.as_ref().map_or("/", |p| p.canonical.as_str());
            match api.route(head.method, head.authority, canonical) {
                RouteLookup::Matched {
                    operation,
                    path_params,
                } => {
                    if let Some(op) = api.operations.get(operation) {
                        self.operation = Some(operation);
                        if let Some(m) = op.mode {
                            self.mode = m;
                            if self.enforcement != Enforcement::Shadow {
                                self.enforcement = if m == Mode::Monitor {
                                    Enforcement::Monitor
                                } else {
                                    Enforcement::Enforced
                                };
                            }
                        }
                        op_ref = Some((api, op));
                        self.validate_params(api, op, head.headers, &path_params);
                    }
                }
                RouteLookup::NotFound => {
                    self.push_violation(
                        ViolationClass::UndefinedEndpoint,
                        "operation",
                        Location::Path,
                        None,
                    );
                }
            }
        }
        if op_ref.is_none() {
            for a in &self.query {
                self.head_free.push(HeadField {
                    location: Location::Query,
                    name: String::from_utf8_lossy(&a.name).into_owned(),
                    value: String::from_utf8_lossy(&a.value).into_owned(),
                });
            }
        }

        self.step5_head_signatures();

        let media = head.headers.first(b"content-type").map(MediaType::parse);
        if framing.no_body() {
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
            self.step8_exclusions();
            return self.done();
        }
        let limit = op_ref
            .and_then(|(_, op)| op.max_body)
            .unwrap_or(ir.body.max_body_bytes);
        if let Some(cl) = framing.content_length
            && cl > limit
        {
            return self.oversize("body.contentLength");
        }
        if let Some(step) = self.setup_body(&policy, op_ref, media, head.headers, &framing, limit) {
            return step;
        }
        if ir.signatures.early_blocking && self.findings.score() >= ir.signatures.threshold {
            self.step8_exclusions();
            return self.done();
        }
        self.phase = TxPhase::Body;
        Step::NeedBody
    }

    fn oversize(&mut self, code: &'static str) -> Step {
        let action = self
            .policy
            .as_ref()
            .map_or(OversizeAction::Block, |p| p.ir.body.oversize_action);
        match action {
            OversizeAction::Block => self.set_hard(Reason::BodyOversize, 413, code),
            OversizeAction::AllowUninspected => {
                self.oversize_allowed = true;
                self.detail.get_or_insert(code);
            }
        }
        self.done()
    }

    fn setup_body(
        &mut self,
        policy: &Arc<CompiledPolicy>,
        op_ref: Option<(&CompiledApi, &CompiledOperation)>,
        media: Option<Result<MediaType, crate::normalize::InvalidContentType>>,
        headers: &HeaderList,
        _framing: &Framing,
        limit: u64,
    ) -> Option<Step> {
        let ir = &policy.ir;
        let media = media.and_then(Result::ok);
        let mut schema: Option<(usize, u32)> = None;
        if let Some((_, op)) = op_ref
            && let Some(body) = &op.body
            && !body.content.is_empty()
        {
            match media.as_ref().and_then(MediaType::as_range) {
                Some(range) => match body.select(&range) {
                    Some(s) => schema = Some((op.spec, s)),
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
        if matches!(kind, BodyKind::Json | BodyKind::Form)
            && media.as_ref().is_some_and(|m| !m.charset_is_utf8())
        {
            self.set_hard(Reason::ParseError, 400, "body.charset");
            return Some(self.done());
        }
        if let Some(enc) = headers.first(b"content-encoding")
            && !enc.trim_ascii().eq_ignore_ascii_case(b"identity")
        {
            match ir.body.decompression.mode {
                DecompressionMode::PassThrough => {
                    self.uninspected_body = true;
                    self.detail.get_or_insert("body.encodingPassThrough");
                    self.body = Some(BodyState {
                        parser: BodyParser::Skip,
                        received: 0,
                        limit,
                    });
                    return None;
                }
                DecompressionMode::Block => {
                    self.set_hard(Reason::ParseError, 400, "body.encodingBlocked");
                    return Some(self.done());
                }
                DecompressionMode::Decompress => {
                    self.set_hard(Reason::ParseError, 400, "body.decompressionUnsupported");
                    return Some(self.done());
                }
            }
        }
        let skip = op_ref.is_some_and(|(_, op)| op.skip_signatures);
        let cfg = ValidatorConfig {
            max_instances: policy.limits.max_schema_instances,
            max_violations: policy.limits.max_violations,
            unique_budget: policy.limits.unique_items_bytes,
            collect_free_text: !skip,
            type_aware: ir.signatures.type_aware,
        };
        let parser = match kind {
            BodyKind::Json => {
                let j = &ir.limits.json;
                let limits = JsonLimits {
                    max_depth: j.max_depth,
                    max_keys_per_object: j.max_keys_per_object,
                    max_array_length: j.max_array_length,
                    max_string_bytes: j.max_string_bytes,
                    max_number_bytes: policy.limits.max_number_bytes,
                    max_total_bytes: limit,
                };
                BodyParser::Json {
                    tok: Box::new(JsonTokenizer::new(limits)),
                    val: Box::new(ValidatorState::new(schema.map(|(_, n)| n), cfg)),
                    spec: schema.map(|(s, _)| s),
                }
            }
            BodyKind::Form => BodyParser::Buffer {
                kind,
                buf: Vec::new(),
                schema,
            },
            BodyKind::Multipart => {
                self.uninspected_body = true;
                self.detail.get_or_insert("body.multipartTodo");
                BodyParser::Buffer {
                    kind,
                    buf: Vec::new(),
                    schema: None,
                }
            }
            BodyKind::Other => BodyParser::Buffer {
                kind,
                buf: Vec::new(),
                schema: None,
            },
        };
        self.body = Some(BodyState {
            parser,
            received: 0,
            limit,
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
            let location = match p.location {
                ParamIn::Path => Location::Path,
                ParamIn::Query => Location::Query,
                ParamIn::Header => Location::Header,
                ParamIn::Cookie => Location::Cookie,
            };
            let value = match p.location {
                ParamIn::Path => path_value(schemas, p, path_params),
                ParamIn::Query => query_value(schemas, p, &self.query, &mut used_query),
                ParamIn::Header => header_value(schemas, p, headers),
                ParamIn::Cookie => cookie_value(schemas, p, &self.cookies),
            };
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
                    let skip = op.skip_signatures;
                    let mut state = ValidatorState::new(Some(p.node), self.validator_cfg(!skip));
                    let stopped = emit_pval(&v, &mut state.sink(schemas)).is_err();
                    if stopped || state.limit().is_some() {
                        self.set_hard(
                            Reason::LimitExceeded,
                            400,
                            state.limit().map_or("schema.limit", |l| l.code()),
                        );
                        continue;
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
                    for f in state.free_text().iter() {
                        self.head_free.push(HeadField {
                            location,
                            name: format!("{}{}", p.name, f.pointer()),
                            value: f.value().to_owned(),
                        });
                    }
                }
            }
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
            if !op.skip_signatures {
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

    fn body_error(&mut self, kind: JsonErrorKind, limit: Option<&'static str>) {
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

    fn feed_body(&mut self, data: &[u8]) -> bool {
        let Some(policy) = self.policy.clone() else {
            return true;
        };
        let Some(body) = self.body.as_mut() else {
            return true;
        };
        match &mut body.parser {
            BodyParser::Json { tok, val, spec } => {
                let empty = CompiledSchemas::default();
                let schemas = spec
                    .and_then(|s| policy.api.as_ref().and_then(|a| a.specs.get(s)))
                    .unwrap_or(&empty);
                if let Err(e) = tok.feed(data, &mut val.sink(schemas)) {
                    let limit = val.limit().map(|l| l.code());
                    self.body_error(e.kind, limit);
                    return false;
                }
            }
            BodyParser::Buffer { buf, .. } => buf.extend_from_slice(data),
            BodyParser::Skip => {}
        }
        true
    }

    fn end_body(&mut self) {
        let Some(policy) = self.policy.clone() else {
            return;
        };
        let Some(body) = self.body.take() else {
            return;
        };
        let empty = CompiledSchemas::default();
        match body.parser {
            BodyParser::Json {
                mut tok,
                mut val,
                spec,
            } => {
                let schemas = spec
                    .and_then(|s| policy.api.as_ref().and_then(|a| a.specs.get(s)))
                    .unwrap_or(&empty);
                if body.received == 0 {
                    return self.empty_body();
                }
                if let Err(e) = tok.finish(&mut val.sink(schemas)) {
                    let limit = val.limit().map(|l| l.code());
                    self.body_error(e.kind, limit);
                    return;
                }
                self.collect_body_result(&mut val);
            }
            BodyParser::Buffer { kind, buf, schema } => {
                if body.received == 0 {
                    return self.empty_body();
                }
                if kind == BodyKind::Form {
                    self.form_body(&policy, &buf, schema);
                }
            }
            BodyParser::Skip => {}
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
        for a in &args {
            if a.malformed {
                self.set_hard(Reason::ParseError, 400, "form.invalidEscape");
                return;
            }
            let (Some(name), Some(value)) = (a.name_str(), a.value_str()) else {
                self.set_hard(Reason::ParseError, 400, "form.invalidUtf8");
                return;
            };
            match groups.iter_mut().find(|(n, _)| n == name) {
                Some((_, vs)) => vs.push(value.to_owned()),
                None => groups.push((name.to_owned(), vec![value.to_owned()])),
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
        let skip = self
            .policy
            .as_ref()
            .and_then(|p| p.api.as_ref())
            .and_then(|a| a.operations.get(self.operation?))
            .is_some_and(|op| op.skip_signatures);
        let mut val = ValidatorState::new(root, self.validator_cfg(!skip));
        if emit_pval(&PVal::Obj(props), &mut val.sink(schemas)).is_err() {
            self.set_hard(
                Reason::LimitExceeded,
                400,
                val.limit().map_or("schema.limit", |l| l.code()),
            );
            return;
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
        return Some(Err("duplicateParameter"));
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
    let text = match std::str::from_utf8(&c.value) {
        Ok(t) => t,
        Err(_) => return Some(Err("encoding")),
    };
    Some(Ok(build_delimited(
        schemas, p.node, p.shape, text, ',', false,
    )))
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
        self.head(head)
    }

    fn on_request_body(&mut self, chunk: BodyChunk<'_>) -> Step {
        if self.phase != TxPhase::Body {
            return Step::Continue;
        }
        let Some(body) = self.body.as_mut() else {
            return self.done();
        };
        body.received = body.received.saturating_add(chunk.data.len() as u64);
        if body.received > body.limit {
            return self.oversize("body.tooLarge");
        }
        if !self.feed_body(chunk.data) {
            return self.done();
        }
        if chunk.end_of_stream {
            self.end_body();
            return self.finish_body_phase();
        }
        if chunk.last_delivery {
            return self.oversize("body.partial");
        }
        Step::NeedBody
    }

    fn on_request_trailers(&mut self, _trailers: &HeaderList) -> Step {
        if self.phase != TxPhase::Body {
            return Step::Continue;
        }
        self.end_body();
        self.finish_body_phase()
    }

    fn on_response_headers(&mut self, _head: &ResponseHead<'_>) -> Step {
        Step::Continue
    }

    fn on_response_body(&mut self, _chunk: BodyChunk<'_>) -> Step {
        Step::Continue
    }

    fn on_response_trailers(&mut self, _trailers: &HeaderList) -> Step {
        Step::Continue
    }

    fn resume(&mut self, _outcome: PendingOutcome) -> Step {
        Step::Continue
    }

    fn finish(self: Box<Self>, end: StreamEnd) -> TxSummary {
        let mut me = *self;
        if me.verdict.is_none() && me.phase != TxPhase::Head {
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
