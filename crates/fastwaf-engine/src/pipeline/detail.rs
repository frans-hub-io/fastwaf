//! Event detail v2 of a finished transaction (contract §15.12): the decision trace, the
//! hard-rule context and the body field names. Computed only when the data plane builds an
//! audit event, from state the pipeline keeps anyway; nothing here runs for unlogged requests.

use fastwaf_core::{
    FailureContext, FindingKind, HardContext, Location, ParseContext, ProtocolContext, Reason,
    RequestHead, RuleSetRef, SizeLimitContext, StaticContext, StaticMatch, VirtualPatchContext,
};
use fastwaf_ir::{FailureMode, LimitsIr, PatchStage, StaticAction};
use fastwaf_rules::ScanState;

use super::{CT_NOT_ALLOWED, PolicySelection, Transaction};
use crate::normalize::protocol::HeaderLimitIssue;
use crate::policy::CompiledPolicy;

/// A pipeline step of the decision trace, in pipeline order (contract §15.12.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum TraceStep {
    Route,
    Binding,
    Policy,
    Static,
    Vpatch,
    Limits,
    Positive,
    Signatures,
    Score,
    Decision,
}

impl TraceStep {
    const ALL: [TraceStep; 10] = [
        TraceStep::Route,
        TraceStep::Binding,
        TraceStep::Policy,
        TraceStep::Static,
        TraceStep::Vpatch,
        TraceStep::Limits,
        TraceStep::Positive,
        TraceStep::Signatures,
        TraceStep::Score,
        TraceStep::Decision,
    ];

    /// Compact code: `rt`, `bd`, `po`, `st`, `vp`, `lm`, `pm`, `sg`, `sc`, `dc`.
    pub(crate) fn code(self) -> &'static str {
        match self {
            TraceStep::Route => "rt",
            TraceStep::Binding => "bd",
            TraceStep::Policy => "po",
            TraceStep::Static => "st",
            TraceStep::Vpatch => "vp",
            TraceStep::Limits => "lm",
            TraceStep::Positive => "pm",
            TraceStep::Signatures => "sg",
            TraceStep::Score => "sc",
            TraceStep::Decision => "dc",
        }
    }

    fn of_hard(reason: Reason) -> TraceStep {
        match reason {
            Reason::StaticDeny => TraceStep::Static,
            Reason::VirtualPatch => TraceStep::Vpatch,
            Reason::ProtocolViolation
            | Reason::PathNormalization
            | Reason::HeaderLimit
            | Reason::BodyOversize
            | Reason::LimitExceeded
            | Reason::ParseError
            | Reason::RateLimited
            | Reason::IpReputation
            | Reason::Geo
            | Reason::TlsFingerprint
            | Reason::LoginProtection
            | Reason::BotProtection
            | Reason::FileScan
            | Reason::Csrf
            | Reason::Unauthenticated
            | Reason::AccessDenied
            | Reason::AdaptiveProtection => TraceStep::Limits,
            Reason::ContentTypeMismatch | Reason::OpenapiViolation | Reason::ContentPolicy => {
                TraceStep::Positive
            }
            _ => TraceStep::Decision,
        }
    }
}

/// The decision trace of a transaction: the step that decided and one compact entry per step
/// (`<step>:<outcome>[<findings>|:<skip>]`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecisionTrace {
    /// The step that decided (outcome `d`), or the step that failed (`e`).
    pub decided_by: Option<&'static str>,
    /// Entries in pipeline order.
    pub entries: Vec<std::borrow::Cow<'static, str>>,
}

/// Every fixed trace entry: step × (`p`, `d`, `e`, `h`, skips), so the usual entry is not
/// allocated.
const FIXED: [[&str; 10]; 10] = [
    [
        "rt:p",
        "rt:d",
        "rt:e",
        "rt:h",
        "rt:s:decided_earlier",
        "rt:s:static_allow",
        "rt:s:no_spec",
        "rt:s:no_operation",
        "rt:s:no_rules",
        "rt:s:unmapped",
    ],
    [
        "bd:p",
        "bd:d",
        "bd:e",
        "bd:h",
        "bd:s:decided_earlier",
        "bd:s:static_allow",
        "bd:s:no_spec",
        "bd:s:no_operation",
        "bd:s:no_rules",
        "bd:s:unmapped",
    ],
    [
        "po:p",
        "po:d",
        "po:e",
        "po:h",
        "po:s:decided_earlier",
        "po:s:static_allow",
        "po:s:no_spec",
        "po:s:no_operation",
        "po:s:no_rules",
        "po:s:unmapped",
    ],
    [
        "st:p",
        "st:d",
        "st:e",
        "st:h",
        "st:s:decided_earlier",
        "st:s:static_allow",
        "st:s:no_spec",
        "st:s:no_operation",
        "st:s:no_rules",
        "st:s:unmapped",
    ],
    [
        "vp:p",
        "vp:d",
        "vp:e",
        "vp:h",
        "vp:s:decided_earlier",
        "vp:s:static_allow",
        "vp:s:no_spec",
        "vp:s:no_operation",
        "vp:s:no_rules",
        "vp:s:unmapped",
    ],
    [
        "lm:p",
        "lm:d",
        "lm:e",
        "lm:h",
        "lm:s:decided_earlier",
        "lm:s:static_allow",
        "lm:s:no_spec",
        "lm:s:no_operation",
        "lm:s:no_rules",
        "lm:s:unmapped",
    ],
    [
        "pm:p",
        "pm:d",
        "pm:e",
        "pm:h",
        "pm:s:decided_earlier",
        "pm:s:static_allow",
        "pm:s:no_spec",
        "pm:s:no_operation",
        "pm:s:no_rules",
        "pm:s:unmapped",
    ],
    [
        "sg:p",
        "sg:d",
        "sg:e",
        "sg:h",
        "sg:s:decided_earlier",
        "sg:s:static_allow",
        "sg:s:no_spec",
        "sg:s:no_operation",
        "sg:s:no_rules",
        "sg:s:unmapped",
    ],
    [
        "sc:p",
        "sc:d",
        "sc:e",
        "sc:h",
        "sc:s:decided_earlier",
        "sc:s:static_allow",
        "sc:s:no_spec",
        "sc:s:no_operation",
        "sc:s:no_rules",
        "sc:s:unmapped",
    ],
    [
        "dc:p",
        "dc:d",
        "dc:e",
        "dc:h",
        "dc:s:decided_earlier",
        "dc:s:static_allow",
        "dc:s:no_spec",
        "dc:s:no_operation",
        "dc:s:no_rules",
        "dc:s:unmapped",
    ],
];

const TAILS: [&str; 10] = [
    "p",
    "d",
    "e",
    "h",
    "s:decided_earlier",
    "s:static_allow",
    "s:no_spec",
    "s:no_operation",
    "s:no_rules",
    "s:unmapped",
];

fn fixed(step: TraceStep, tail: &str) -> std::borrow::Cow<'static, str> {
    match TAILS.iter().position(|t| *t == tail) {
        Some(i) => std::borrow::Cow::Borrowed(FIXED[step as usize][i]),
        None => std::borrow::Cow::Owned(format!("{}:{tail}", step.code())),
    }
}

/// Fixed text per protocol check.
fn protocol_text(check: &str) -> &'static str {
    match check {
        "duplicateContentLength" => "more than one Content-Length header",
        "invalidContentLength" => "Content-Length is not a decimal number",
        "contentLengthWithTransferEncoding" => {
            "both Content-Length and Transfer-Encoding: a request smuggling pattern"
        }
        "duplicateHost" => "more than one Host header",
        "hostAuthorityMismatch" => "the Host header differs from the request authority",
        "invalidHeaderName" => "a header name is not a valid token",
        "invalidHeaderValue" => "a header value contains CR, LF or NUL",
        "duplicateContentType" => "more than one Content-Type header",
        "unsupportedTransferEncoding" => "a Transfer-Encoding other than chunked, or repeated",
        "invalidMethod" => "the method is not a valid token",
        "invalidTarget" => "the request target is not an origin-form path",
        _ => "the request is ambiguous or invalid",
    }
}

fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max.saturating_sub(3);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// The `hardContext` of a static deny rule: the rule's own CIDR, method or path, or the
/// header name only (a header value in a rule can be a secret).
#[cold]
pub(super) fn static_context(
    policy: &CompiledPolicy,
    name: &str,
    head: &RequestHead<'_>,
) -> Option<StaticContext> {
    let rule = policy
        .ir
        .static_rules
        .iter()
        .find(|r| r.name == name && r.action == StaticAction::Deny)?;
    let m = &rule.r#match;
    let client = head.client_ip.map(|ip| match ip {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
        v4 => v4,
    });
    let matched =
        if let Some(net) = client.and_then(|ip| m.source_cidrs.iter().find(|n| n.contains(&ip))) {
            Some(StaticMatch {
                kind: "cidr",
                value: net.to_string(),
            })
        } else if let Some(method) = m
            .methods
            .iter()
            .find(|x| x.as_bytes().eq_ignore_ascii_case(head.method))
            .or(m.methods.first())
        {
            Some(StaticMatch {
                kind: "method",
                value: cut(method, 32),
            })
        } else if let Some(p) = m.paths.first() {
            Some(StaticMatch {
                kind: "path",
                value: cut(&p.value, 256),
            })
        } else {
            m.headers.first().map(|h| StaticMatch {
                kind: "header",
                value: cut(&h.name.to_ascii_lowercase(), 64),
            })
        };
    Some(StaticContext {
        name: cut(&rule.name, 128),
        effect: "deny",
        matched,
        comment: (!rule.comment.is_empty()).then(|| cut(&rule.comment, 1024)),
        expires: None,
    })
}

/// The `hardContext` of a header limit: the setting, its value, what the request had and,
/// for one oversized header, its name.
#[cold]
pub(super) fn header_limit_context(
    issue: HeaderLimitIssue,
    head: &RequestHead<'_>,
    limits: &LimitsIr,
) -> HardContext {
    let one = |n: &[u8], v: &[u8]| (n.len() + v.len()) as u64;
    let (setting, limit, actual, header) = match issue {
        HeaderLimitIssue::Count => (
            "limits.maxHeaders",
            u64::from(limits.max_headers),
            head.headers.len() as u64,
            None,
        ),
        HeaderLimitIssue::HeaderBytes => {
            let big = head
                .headers
                .iter()
                .find(|p| one(&p.name, &p.value) > limits.max_header_bytes);
            match big {
                Some(p) => (
                    "limits.maxHeaderBytes",
                    limits.max_header_bytes,
                    one(&p.name, &p.value),
                    Some(cut(
                        &String::from_utf8_lossy(&p.name).to_ascii_lowercase(),
                        64,
                    )),
                ),
                None => (
                    "limits.maxHeaderBytes",
                    limits.max_header_bytes,
                    head.path_and_query.len() as u64,
                    Some(":path".to_owned()),
                ),
            }
        }
        HeaderLimitIssue::TotalBytes => (
            "limits.maxTotalHeaderBytes",
            limits.max_total_header_bytes,
            head.headers
                .iter()
                .map(|p| one(&p.name, &p.value))
                .sum::<u64>()
                + (head.path_and_query.len() + head.authority.len()) as u64,
            None,
        ),
    };
    HardContext::HeaderLimit(SizeLimitContext {
        setting: setting.to_owned(),
        limit,
        actual,
        measured_by: None,
        action: None,
        header,
        at_least: false,
    })
}

/// Setting and value of a parser limit by its stable code.
fn parser_limit(code: &str, l: &LimitsIr) -> Option<(&'static str, u64)> {
    Some(match code {
        "limit.args" => ("limits.maxArgs", u64::from(l.max_args)),
        "json.depth" => ("limits.json.maxDepth", u64::from(l.json.max_depth)),
        "json.tooManyKeys" => (
            "limits.json.maxKeysPerObject",
            u64::from(l.json.max_keys_per_object),
        ),
        "json.arrayTooLong" => (
            "limits.json.maxArrayLength",
            u64::from(l.json.max_array_length),
        ),
        "json.stringTooLong" => ("limits.json.maxStringBytes", l.json.max_string_bytes),
        "multipart.parts" => (
            "limits.multipart.maxParts",
            u64::from(l.multipart.max_parts),
        ),
        "multipart.partHeaderBytes" => (
            "limits.multipart.maxPartHeaderBytes",
            l.multipart.max_part_header_bytes,
        ),
        "multipart.filename" => (
            "limits.multipart.maxFilenameBytes",
            l.multipart.max_filename_bytes,
        ),
        _ => return None,
    })
}

fn parse_context(code: &str) -> HardContext {
    let parser = code.split('.').next().unwrap_or("body");
    HardContext::Parse(ParseContext {
        parser: parser.to_owned(),
        error: code.to_owned(),
    })
}

impl Transaction {
    /// The hard-rule context of every hard reason other than a rate limit.
    pub(super) fn other_hard_context(&self) -> Option<HardContext> {
        if let Some(c) = &self.hard_ctx {
            return Some((**c).clone());
        }
        let policy = self.policy.as_ref()?;
        let ir = &policy.ir;
        let code = self.detail.unwrap_or("");
        let body_setting = || {
            if self.body_limit == ir.body.max_body_bytes {
                "bodyLimits.maxBodyBytes"
            } else {
                "x-fastwaf-max-body"
            }
        };
        let body = |action: &'static str| {
            let declared = code == "body.contentLength";
            HardContext::BodyLimit(SizeLimitContext {
                setting: body_setting().to_owned(),
                limit: self.body_limit,
                actual: if declared {
                    self.content_length.unwrap_or(0)
                } else {
                    self.body_seen
                },
                measured_by: Some(if declared {
                    "content-length"
                } else {
                    "streamed"
                }),
                action: Some(action),
                header: None,
                at_least: !declared,
            })
        };
        if let Some(h) = self.hard {
            return Some(match h.reason {
                Reason::ProtocolViolation => {
                    let check = code.strip_prefix("protocol.").unwrap_or(code);
                    HardContext::Protocol(ProtocolContext {
                        check: check.to_owned(),
                        detail: protocol_text(check),
                    })
                }
                Reason::BodyOversize if code == "body.decompressedTooLarge" => {
                    HardContext::BodyLimit(SizeLimitContext {
                        setting: "bodyLimits.decompression.maxBytes".to_owned(),
                        limit: ir.body.decompression.max_bytes,
                        actual: ir.body.decompression.max_bytes.saturating_add(1),
                        measured_by: Some("streamed"),
                        action: Some("block"),
                        header: None,
                        at_least: true,
                    })
                }
                Reason::BodyOversize => body("block"),
                Reason::LimitExceeded => match parser_limit(code, &ir.limits) {
                    Some((setting, limit)) => HardContext::ParserLimit(SizeLimitContext {
                        setting: setting.to_owned(),
                        limit,
                        actual: limit.saturating_add(1),
                        measured_by: None,
                        action: None,
                        header: None,
                        at_least: true,
                    }),
                    None if code == "body.decompressedTooLarge" => {
                        HardContext::BodyLimit(SizeLimitContext {
                            setting: "bodyLimits.decompression.maxBytes".to_owned(),
                            limit: ir.body.decompression.max_bytes,
                            actual: ir.body.decompression.max_bytes.saturating_add(1),
                            measured_by: Some("streamed"),
                            action: Some("block"),
                            header: None,
                            at_least: true,
                        })
                    }
                    None => parse_context(code),
                },
                Reason::ParseError | Reason::PathNormalization | Reason::ContentTypeMismatch
                    if !code.is_empty() && code != "openapi.violationAction" =>
                {
                    parse_context(code)
                }
                Reason::VirtualPatch => {
                    let p = self.findings.iter().find_map(|f| {
                        let p = policy.patches.patch(f.rule.as_deref()?)?;
                        (p.stage == PatchStage::Block).then_some(p)
                    })?;
                    HardContext::VirtualPatch(VirtualPatchContext {
                        pack: cut(&p.id, 64),
                        pack_version: None,
                        rule: cut(&p.rule_id, 128),
                        stage: "block",
                        inline: None,
                    })
                }
                _ => return None,
            });
        }
        if self.failure.is_some() {
            return Some(HardContext::Failure(FailureContext {
                failure_mode: match ir.failure_mode {
                    FailureMode::FailOpen => "failOpen",
                    FailureMode::FailClosed => "failClosed",
                },
                budget_micros: Some(u64::try_from(self.cpu_budget.as_micros()).unwrap_or(u64::MAX)),
                spent_micros: Some(u64::try_from(self.cpu_spent.as_micros()).unwrap_or(u64::MAX)),
                rule: [&self.patch_state, &self.sig_state]
                    .into_iter()
                    .find_map(ScanState::ended_by)
                    .map(|r| cut(r, 128)),
            }));
        }
        self.oversize_allowed.then(|| body("allowUninspected"))
    }

    /// The rule sets the request ran on (`[{name, version}]`).
    pub fn rule_sets(&self) -> Vec<RuleSetRef> {
        let Some(policy) = self.policy.as_ref() else {
            return Vec::new();
        };
        policy
            .signatures
            .rule_set()
            .filter(|_| !policy.signatures.is_empty())
            .map(|s| RuleSetRef {
                name: s.name().to_owned(),
                version: s.version().to_owned(),
            })
            .into_iter()
            .collect()
    }

    /// Body field names the parsers saw: JSON pointers or form and multipart field names, in
    /// first-seen order, one per parser path node (a repeated key can appear twice), at most
    /// `count`, each cut to `max` bytes with `…`.
    pub fn body_names(&self, count: usize, max: usize) -> Vec<String> {
        let mut out: Vec<String> = Vec::with_capacity(count.min(16));
        let mut nodes: Vec<u32> = Vec::with_capacity(count.min(16));
        let mut buf = String::new();
        for f in self.body_free.iter() {
            if out.len() >= count {
                return out;
            }
            let node = f.node();
            if nodes.contains(&node) {
                continue;
            }
            nodes.push(node);
            buf.clear();
            f.push_pointer_within(&mut buf, max.saturating_mul(4));
            out.push(cut(&buf, max));
        }
        for (n, _) in &self.body_text {
            if out.len() >= count {
                break;
            }
            if !out.iter().any(|x| x == n) {
                out.push(cut(n, max));
            }
        }
        out
    }

    /// The decision trace (contract §15.12.2). Steps after the deciding one that produced no
    /// finding are `decided_earlier`; a failure-mode outcome marks the step it happened in
    /// with `e` and has no `d`.
    pub fn decision_trace(&self) -> DecisionTrace {
        let mut t = DecisionTrace::default();
        if let Some(sel) = &self.fixed {
            let closed = matches!(sel, PolicySelection::FailClosed);
            for s in TraceStep::ALL {
                t.entries.push(fixed(
                    s,
                    match s {
                        TraceStep::Binding if closed => "d",
                        TraceStep::Binding => "p",
                        TraceStep::Decision if closed => "h",
                        TraceStep::Decision => "d",
                        _ => "s:unmapped",
                    },
                ));
            }
            t.decided_by = Some(if closed { "bd" } else { "dc" });
            return t;
        }
        let Some(policy) = self.policy.as_ref() else {
            return t;
        };
        let threshold = policy.ir.signatures.threshold;
        let score = self.findings.score();
        let failed = self.failure_step.filter(|_| self.hard.is_none());
        let decided = if self.response_decided {
            Some(TraceStep::Decision)
        } else if let Some(h) = self.hard {
            Some(TraceStep::of_hard(h.reason))
        } else if failed.is_some() || self.verdict.is_none() {
            None
        } else if score >= threshold && score > 0 {
            Some(TraceStep::Score)
        } else {
            Some(TraceStep::Decision)
        };
        let failed = failed
            .or_else(|| (decided.is_none() && self.verdict.is_none()).then_some(self.cur_step));
        let stop = decided.or(failed);
        let mut counts = [0usize; 10];
        for f in self.findings.iter() {
            let step = match f.kind {
                FindingKind::Openapi => TraceStep::Positive,
                FindingKind::Normalization if f.rule.as_deref() == Some(CT_NOT_ALLOWED) => {
                    TraceStep::Positive
                }
                FindingKind::Normalization => TraceStep::Limits,
                FindingKind::Signature | FindingKind::Detector
                    if f.location != Location::ClientIp
                        && f.rule
                            .as_deref()
                            .is_some_and(|r| policy.patches.patch(r).is_some()) =>
                {
                    TraceStep::Vpatch
                }
                _ => TraceStep::Signatures,
            };
            counts[step as usize] += 1;
        }
        for s in TraceStep::ALL {
            let n = counts[s as usize];
            let code = s.code();
            let e = if Some(s) == decided {
                fixed(s, "d")
            } else if Some(s) == failed {
                fixed(s, "e")
            } else if n > 0 {
                std::borrow::Cow::Owned(format!("{code}:h{n}"))
            } else if s == TraceStep::Decision {
                fixed(s, "h")
            } else if stop.is_some_and(|d| s > d) {
                fixed(s, "s:decided_earlier")
            } else {
                let skip = match s {
                    TraceStep::Static if policy.statics.is_empty() => Some("no_rules"),
                    TraceStep::Vpatch if policy.patches.is_empty() => Some("no_rules"),
                    TraceStep::Positive | TraceStep::Signatures if self.skip_inspection => {
                        Some("static_allow")
                    }
                    TraceStep::Positive if policy.api.is_none() => Some("no_spec"),
                    TraceStep::Positive if self.operation.is_none() => Some("no_operation"),
                    TraceStep::Signatures
                        if policy.signatures.is_empty() || self.op_skips_signatures() =>
                    {
                        Some("no_rules")
                    }
                    _ => None,
                };
                match skip {
                    Some("no_rules") => fixed(s, "s:no_rules"),
                    Some("static_allow") => fixed(s, "s:static_allow"),
                    Some("no_spec") => fixed(s, "s:no_spec"),
                    Some("no_operation") => fixed(s, "s:no_operation"),
                    Some(k) => std::borrow::Cow::Owned(format!("{code}:s:{k}")),
                    None => fixed(s, "p"),
                }
            };
            t.entries.push(e);
        }
        t.decided_by = stop.map(TraceStep::code);
        t
    }
}
