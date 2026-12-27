//! Decisions, verdicts and block responses (contract §3.3, §9.3, ADR-25, ADR-34).

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::ids::{HeaderPair, RequestId};
use crate::shared::BlockContentType;

/// What is enforced for a request (FW-R12). Challenge is out of scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Allowed without an audit event (unless sampled).
    Allow,
    /// Allowed with an audit event (score under the threshold, `count` findings, or a
    /// would-be block in Monitor/Shadow).
    Log,
    /// Blocked with a [`BlockResponse`].
    Block,
    /// Allowed; tags are passed upstream in `x-fastwaf-tags`.
    Tag,
}

impl Action {
    /// Metric label value.
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Log => "log",
            Action::Block => "block",
            Action::Tag => "tag",
        }
    }
}

/// How a decision was enforced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Enforcement {
    /// Decisions are enforced.
    Enforced,
    /// Inline, never blocks.
    Monitor,
    /// Envoy `observability_mode`: FastWAF sees a copy and cannot block.
    Shadow,
}

impl Enforcement {
    /// Metric label value.
    pub fn as_str(self) -> &'static str {
        match self {
            Enforcement::Enforced => "enforced",
            Enforcement::Monitor => "monitor",
            Enforcement::Shadow => "shadow",
        }
    }
}

/// Why a decision was taken. Also the `reason` metric label (snake_case).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Static deny rule (hard).
    StaticDeny,
    /// Virtual patch (hard in stage `block`, log in stage `count`).
    VirtualPatch,
    /// Protocol ambiguity or violation (hard, FW-R20).
    ProtocolViolation,
    /// Path normalization problem (hard in strict normalization, else scored).
    PathNormalization,
    /// Header count or size limit (hard).
    HeaderLimit,
    /// Body over `maxBodyBytes` (hard, `oversizeAction`).
    BodyOversize,
    /// Args, JSON, multipart or decompression limit (hard).
    LimitExceeded,
    /// Body or field does not parse (hard, never silently allowed).
    ParseError,
    /// Content type not allowed by the operation (scored).
    ContentTypeMismatch,
    /// OpenAPI violation (scored).
    OpenapiViolation,
    /// Signature anomaly score at or over the threshold (scored).
    SignatureScore,
    /// Rate limit (hard, 429 with `Retry-After`).
    RateLimited,
    /// The client address is in a refused category of the address reputation set (hard).
    IpReputation,
    /// The country or network of the client is refused (hard).
    Geo,
    /// The TLS fingerprint of the client is refused (hard).
    TlsFingerprint,
    /// Too many failed logins (hard, 429 with `Retry-After`).
    LoginProtection,
    /// A rule for automated clients refuses the request or asks for a challenge (hard).
    BotProtection,
    /// The scanner found something in an uploaded file (hard).
    FileScan,
    /// Another site made the browser send the request (hard).
    Csrf,
    /// The policy asks for a token, and the request has none that is valid (hard, 401).
    Unauthenticated,
    /// The caller may not reach what the request asks for (hard; 429 with `Retry-After` for a
    /// caller that asked for too many objects).
    AccessDenied,
    /// The adaptive protection of the route sheds the request (hard, 429 with `Retry-After`).
    AdaptiveProtection,
    /// A protocol-aware policy refuses what the request asks for: a GraphQL introspection, an
    /// MCP method or tool that is not allowed (hard).
    ContentPolicy,
    /// The response breaks its contract or would leak data (hard).
    ResponseViolation,
    /// No binding and the unmapped action is `failClosed`.
    Unmapped,
    /// Request CPU budget exhausted (failure mode).
    BudgetExceeded,
    /// The data plane's evaluation queue was full or the wait for an evaluation slot timed
    /// out (failure mode).
    Overloaded,
    /// Panic or internal error caught per request (failure mode, FW-R92).
    InternalError,
    /// No snapshot loaded yet (failure mode).
    NoSnapshot,
    /// Nothing found.
    Allowed,
}

impl Reason {
    /// Every reason, in contract order.
    pub const ALL: [Reason; 30] = [
        Reason::StaticDeny,
        Reason::VirtualPatch,
        Reason::ProtocolViolation,
        Reason::PathNormalization,
        Reason::HeaderLimit,
        Reason::BodyOversize,
        Reason::LimitExceeded,
        Reason::ParseError,
        Reason::ContentTypeMismatch,
        Reason::OpenapiViolation,
        Reason::SignatureScore,
        Reason::RateLimited,
        Reason::IpReputation,
        Reason::Geo,
        Reason::TlsFingerprint,
        Reason::LoginProtection,
        Reason::BotProtection,
        Reason::FileScan,
        Reason::Csrf,
        Reason::Unauthenticated,
        Reason::AccessDenied,
        Reason::AdaptiveProtection,
        Reason::ContentPolicy,
        Reason::ResponseViolation,
        Reason::Unmapped,
        Reason::BudgetExceeded,
        Reason::Overloaded,
        Reason::InternalError,
        Reason::NoSnapshot,
        Reason::Allowed,
    ];

    /// Metric label / audit spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::StaticDeny => "static_deny",
            Reason::VirtualPatch => "virtual_patch",
            Reason::ProtocolViolation => "protocol_violation",
            Reason::PathNormalization => "path_normalization",
            Reason::HeaderLimit => "header_limit",
            Reason::BodyOversize => "body_oversize",
            Reason::LimitExceeded => "limit_exceeded",
            Reason::ParseError => "parse_error",
            Reason::ContentTypeMismatch => "content_type_mismatch",
            Reason::OpenapiViolation => "openapi_violation",
            Reason::SignatureScore => "signature_score",
            Reason::RateLimited => "rate_limited",
            Reason::IpReputation => "ip_reputation",
            Reason::Geo => "geo",
            Reason::TlsFingerprint => "tls_fingerprint",
            Reason::LoginProtection => "login_protection",
            Reason::BotProtection => "bot_protection",
            Reason::FileScan => "file_scan",
            Reason::Csrf => "csrf",
            Reason::Unauthenticated => "unauthenticated",
            Reason::AccessDenied => "access_denied",
            Reason::AdaptiveProtection => "adaptive_protection",
            Reason::ContentPolicy => "content_policy",
            Reason::ResponseViolation => "response_violation",
            Reason::Unmapped => "unmapped",
            Reason::BudgetExceeded => "budget_exceeded",
            Reason::Overloaded => "overloaded",
            Reason::InternalError => "internal_error",
            Reason::NoSnapshot => "no_snapshot",
            Reason::Allowed => "allowed",
        }
    }

    /// Default block status from the contract table; `None` for `allowed`.
    ///
    /// `static_deny` uses the policy's block status (default 403); `limit_exceeded` is 413 for
    /// decompressed size, which the caller selects.
    pub fn default_status(self) -> Option<u16> {
        Some(match self {
            Reason::StaticDeny
            | Reason::VirtualPatch
            | Reason::ContentTypeMismatch
            | Reason::OpenapiViolation
            | Reason::SignatureScore
            | Reason::IpReputation
            | Reason::Geo
            | Reason::TlsFingerprint
            | Reason::BotProtection
            | Reason::FileScan
            | Reason::Csrf
            | Reason::AccessDenied
            | Reason::ContentPolicy
            | Reason::ResponseViolation => 403,
            Reason::ProtocolViolation
            | Reason::PathNormalization
            | Reason::LimitExceeded
            | Reason::ParseError => 400,
            Reason::Unauthenticated => 401,
            Reason::HeaderLimit => 431,
            Reason::BodyOversize => 413,
            Reason::RateLimited | Reason::AdaptiveProtection | Reason::LoginProtection => 429,
            Reason::Unmapped
            | Reason::BudgetExceeded
            | Reason::Overloaded
            | Reason::InternalError
            | Reason::NoSnapshot => 503,
            Reason::Allowed => return None,
        })
    }

    /// Reasons that come from the failure mode or the unmapped action rather than from policy
    /// content; the only ones that may answer 503 when failing closed.
    pub fn is_failure_mode(self) -> bool {
        matches!(
            self,
            Reason::Unmapped
                | Reason::BudgetExceeded
                | Reason::Overloaded
                | Reason::InternalError
                | Reason::NoSnapshot
        )
    }
}

/// A verdict or block response that breaks the contract invariants.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerdictError {
    /// Block statuses are 400–499 (ADR-34); 503 only for failure-mode reasons failing closed.
    #[error("block status {0} is not allowed")]
    Status(u16),
    /// Body larger than the allowed size.
    #[error("block body is {actual} bytes, limit {limit}")]
    BodyTooLarge {
        /// Body size.
        actual: usize,
        /// Limit.
        limit: usize,
    },
    /// `block` must be `Some` exactly when `action == Block`, with the same status.
    #[error("block response does not match the action")]
    BlockMismatch,
    /// `would_be` is only set when Monitor/Shadow suppressed a block, as `Some(Block)` on a Log.
    #[error("would_be is only allowed as Some(Block) on a Log verdict")]
    WouldBe,
}

/// Body flavour of a built-in block response, chosen by the `Accept` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFlavor {
    /// `application/problem+json` (API clients).
    Problem,
    /// Minimal HTML page (`Accept` contains `text/html`).
    Html,
}

impl BodyFlavor {
    /// Picks the flavour from a raw `Accept` header value.
    pub fn from_accept(accept: Option<&[u8]>) -> Self {
        let html =
            accept.is_some_and(|a| a.windows(9).any(|w| w.eq_ignore_ascii_case(b"text/html")));
        if html {
            BodyFlavor::Html
        } else {
            BodyFlavor::Problem
        }
    }
}

/// The immediate response for a blocked request: 4xx (ADR-34); body at most 8 KiB for a
/// policy template and at most 512 bytes for the built-in bodies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockResponse {
    /// HTTP status.
    pub status: u16,
    /// Response headers (always `content-type`, `cache-control: no-store`, `x-request-id`).
    pub headers: Vec<HeaderPair>,
    /// Response body.
    pub body: Bytes,
}

impl BlockResponse {
    /// Largest custom (template) body.
    pub const MAX_CUSTOM_BODY: usize = 8 * 1024;
    /// Largest built-in body.
    pub const MAX_BUILTIN_BODY: usize = 512;
    /// The one non-4xx status, for failure-mode reasons failing closed.
    pub const FAIL_CLOSED_STATUS: u16 = 503;

    /// Builds a response from parts; the status must be 400–499.
    pub fn new(status: u16, headers: Vec<HeaderPair>, body: Bytes) -> Result<Self, VerdictError> {
        check_block_status(status)?;
        check_body(&body, Self::MAX_CUSTOM_BODY)?;
        Ok(BlockResponse {
            status,
            headers,
            body,
        })
    }

    /// The built-in response for a 4xx status: problem+json or the minimal HTML page.
    pub fn builtin(
        status: u16,
        request_id: &RequestId,
        flavor: BodyFlavor,
    ) -> Result<Self, VerdictError> {
        check_block_status(status)?;
        Ok(Self::builtin_unchecked(status, request_id, flavor))
    }

    /// The built-in 503 for a failure-mode reason (`unmapped`, `budget_exceeded`,
    /// `overloaded`, `internal_error`, `no_snapshot`) when failing closed.
    pub fn fail_closed(
        reason: Reason,
        request_id: &RequestId,
        flavor: BodyFlavor,
    ) -> Result<Self, VerdictError> {
        if !reason.is_failure_mode() {
            return Err(VerdictError::Status(Self::FAIL_CLOSED_STATUS));
        }
        Ok(Self::builtin_unchecked(
            Self::FAIL_CLOSED_STATUS,
            request_id,
            flavor,
        ))
    }

    /// A policy-defined response: the template may use `{requestId}` and `{status}` only.
    pub fn custom(
        status: u16,
        content_type: BlockContentType,
        template: &str,
        request_id: &RequestId,
    ) -> Result<Self, VerdictError> {
        check_block_status(status)?;
        let body = template
            .replace("{requestId}", request_id.as_str())
            .replace("{status}", &status.to_string());
        check_body(body.as_bytes(), Self::MAX_CUSTOM_BODY)?;
        Ok(BlockResponse {
            status,
            headers: standard_headers(content_type.header_value(), request_id),
            body: Bytes::from(body),
        })
    }

    /// A page of a guard in place of the policy's response.
    pub fn page(status: u16, html: String, request_id: &RequestId) -> Result<Self, VerdictError> {
        check_block_status(status)?;
        check_body(html.as_bytes(), Self::MAX_CUSTOM_BODY)?;
        Ok(BlockResponse {
            status,
            headers: standard_headers(BlockContentType::Html.header_value(), request_id),
            body: Bytes::from(html),
        })
    }

    /// Adds `Retry-After` (seconds), used with 429.
    pub fn with_retry_after(mut self, seconds: u64) -> Self {
        self.headers
            .push(HeaderPair::new("retry-after", seconds.to_string()));
        self
    }

    /// Adds `WWW-Authenticate`, used with 401.
    #[must_use]
    pub fn with_challenge(mut self) -> Self {
        self.headers
            .push(HeaderPair::new("www-authenticate", "Bearer"));
        self
    }

    /// Checks the status and body size invariants.
    pub fn validate(&self) -> Result<(), VerdictError> {
        if self.status != Self::FAIL_CLOSED_STATUS {
            check_block_status(self.status)?;
        }
        check_body(&self.body, Self::MAX_CUSTOM_BODY)
    }

    fn builtin_unchecked(status: u16, request_id: &RequestId, flavor: BodyFlavor) -> Self {
        let title = status_title(status);
        let id = request_id.as_str();
        let (content_type, body) = match flavor {
            BodyFlavor::Problem => (
                "application/problem+json",
                format!(
                    "{{\"type\":\"about:blank\",\"title\":\"{title}\",\"status\":{status},\"requestId\":\"{id}\"}}"
                ),
            ),
            BodyFlavor::Html => (
                "text/html; charset=utf-8",
                format!(
                    "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{title}</title></head><body>\
                     <p>Access denied. This request was blocked by the site's security policy.</p>\
                     <p>Request ID: {id}</p></body></html>"
                ),
            ),
        };
        BlockResponse {
            status,
            headers: standard_headers(content_type, request_id),
            body: Bytes::from(body),
        }
    }
}

fn standard_headers(content_type: &str, request_id: &RequestId) -> Vec<HeaderPair> {
    vec![
        HeaderPair::new("content-type", content_type.to_owned()),
        HeaderPair::new("cache-control", "no-store"),
        HeaderPair::new("x-request-id", request_id.as_str().to_owned()),
    ]
}

/// Fixed titles from §9.3; other 4xx use the standard reason phrase.
fn status_title(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => http::StatusCode::from_u16(status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("Client Error"),
    }
}

fn check_block_status(status: u16) -> Result<(), VerdictError> {
    if (400..=499).contains(&status) {
        Ok(())
    } else {
        Err(VerdictError::Status(status))
    }
}

fn check_body(body: &[u8], limit: usize) -> Result<(), VerdictError> {
    if body.len() > limit {
        Err(VerdictError::BodyTooLarge {
            actual: body.len(),
            limit,
        })
    } else {
        Ok(())
    }
}

/// Final verdict for a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// What is enforced.
    pub action: Action,
    /// Set when Monitor/Shadow suppressed a Block.
    pub would_be: Option<Action>,
    /// Only meaningful for Block (0 otherwise).
    pub status: u16,
    /// Why.
    pub reason: Reason,
    /// Anomaly score.
    pub score: u32,
    /// Inbound threshold in force.
    pub threshold: u32,
    /// Values for `x-fastwaf-tags` (static `tag` rules): with [`Action::Tag`], or with a
    /// [`Action::Log`] whose block monitor or shadow mode suppressed.
    pub tags: Vec<String>,
    /// Some iff action == Block.
    pub block: Option<BlockResponse>,
    /// ext_proc `dynamic_metadata` under namespace `fastwaf.franshub.io`.
    pub gateway_metadata: Vec<(String, String)>,
}

impl Verdict {
    fn base(action: Action, reason: Reason, score: u32, threshold: u32) -> Self {
        Verdict {
            action,
            would_be: None,
            status: 0,
            reason,
            score,
            threshold,
            tags: Vec::new(),
            block: None,
            gateway_metadata: Vec::new(),
        }
    }

    /// Allowed, nothing found.
    pub fn allow() -> Self {
        Self::base(Action::Allow, Reason::Allowed, 0, 0)
    }

    /// Allowed with an audit event.
    pub fn log(reason: Reason, score: u32, threshold: u32) -> Self {
        Self::base(Action::Log, reason, score, threshold)
    }

    /// A block suppressed by Monitor/Shadow: `Log` with `would_be: Some(Block)`.
    pub fn suppressed_block(reason: Reason, score: u32, threshold: u32) -> Self {
        let mut v = Self::base(Action::Log, reason, score, threshold);
        v.would_be = Some(Action::Block);
        v
    }

    /// Allowed with tags for upstream.
    pub fn tag(reason: Reason, tags: Vec<String>, score: u32, threshold: u32) -> Self {
        let mut v = Self::base(Action::Tag, reason, score, threshold);
        v.tags = tags;
        v
    }

    /// A block with a 4xx response.
    pub fn block(
        reason: Reason,
        response: BlockResponse,
        score: u32,
        threshold: u32,
    ) -> Result<Self, VerdictError> {
        check_block_status(response.status)?;
        Self::block_unchecked(reason, response, score, threshold)
    }

    /// A failure-mode block (`unmapped`, `budget_exceeded`, `overloaded`, `internal_error`,
    /// `no_snapshot`) failing closed; the response may be 503.
    pub fn fail_closed(reason: Reason, response: BlockResponse) -> Result<Self, VerdictError> {
        if !reason.is_failure_mode() {
            return Err(VerdictError::Status(response.status));
        }
        Self::block_unchecked(reason, response, 0, 0)
    }

    fn block_unchecked(
        reason: Reason,
        response: BlockResponse,
        score: u32,
        threshold: u32,
    ) -> Result<Self, VerdictError> {
        let mut v = Self::base(Action::Block, reason, score, threshold);
        v.status = response.status;
        v.block = Some(response);
        v.validate()?;
        Ok(v)
    }

    /// Checks the contract invariants (fields are public, so callers that build a verdict by
    /// hand should call this).
    pub fn validate(&self) -> Result<(), VerdictError> {
        match (&self.action, &self.block) {
            (Action::Block, Some(block)) => {
                if block.status != self.status {
                    return Err(VerdictError::BlockMismatch);
                }
                let fail_closed = self.status == BlockResponse::FAIL_CLOSED_STATUS
                    && self.reason.is_failure_mode();
                if !fail_closed {
                    check_block_status(self.status)?;
                }
                check_body(&block.body, BlockResponse::MAX_CUSTOM_BODY)?;
            }
            (Action::Block, None) | (_, Some(_)) => return Err(VerdictError::BlockMismatch),
            _ => {}
        }
        match self.would_be {
            None => Ok(()),
            Some(Action::Block) if self.action == Action::Log => Ok(()),
            Some(_) => Err(VerdictError::WouldBe),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid() -> RequestId {
        RequestId::parse(b"4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18").unwrap()
    }

    #[test]
    fn block_response_rejects_non_4xx() {
        for status in [0, 200, 302, 399, 500, 503, 599] {
            assert_eq!(
                BlockResponse::new(status, vec![], Bytes::new()),
                Err(VerdictError::Status(status))
            );
            assert!(BlockResponse::builtin(status, &rid(), BodyFlavor::Problem).is_err());
            assert!(BlockResponse::custom(status, BlockContentType::Text, "x", &rid()).is_err());
        }
        for status in [400, 403, 418, 429, 499] {
            assert!(BlockResponse::new(status, vec![], Bytes::new()).is_ok());
        }
    }

    #[test]
    fn verdict_rejects_non_4xx() {
        let mut ok = BlockResponse::builtin(403, &rid(), BodyFlavor::Problem).unwrap();
        ok.status = 500;
        assert!(Verdict::block(Reason::SignatureScore, ok.clone(), 5, 5).is_err());
        ok.status = 200;
        assert!(Verdict::block(Reason::SignatureScore, ok, 5, 5).is_err());

        let fc =
            BlockResponse::fail_closed(Reason::NoSnapshot, &rid(), BodyFlavor::Problem).unwrap();
        assert_eq!(fc.status, 503);
        assert!(Verdict::block(Reason::NoSnapshot, fc.clone(), 0, 0).is_err());
        assert!(Verdict::fail_closed(Reason::SignatureScore, fc.clone()).is_err());
        let v = Verdict::fail_closed(Reason::NoSnapshot, fc).unwrap();
        assert_eq!(v.status, 503);
        assert!(BlockResponse::fail_closed(Reason::StaticDeny, &rid(), BodyFlavor::Html).is_err());

        let mut hand = Verdict::allow();
        hand.action = Action::Block;
        hand.status = 403;
        assert_eq!(hand.validate(), Err(VerdictError::BlockMismatch));
        let mut v = Verdict::block(
            Reason::StaticDeny,
            BlockResponse::builtin(403, &rid(), BodyFlavor::Html).unwrap(),
            0,
            0,
        )
        .unwrap();
        assert!(v.validate().is_ok());
        v.status = 502;
        if let Some(b) = v.block.as_mut() {
            b.status = 502;
        }
        assert_eq!(v.validate(), Err(VerdictError::Status(502)));
    }

    #[test]
    fn would_be_only_on_log() {
        assert!(
            Verdict::suppressed_block(Reason::SignatureScore, 10, 5)
                .validate()
                .is_ok()
        );
        let mut v = Verdict::allow();
        v.would_be = Some(Action::Block);
        assert_eq!(v.validate(), Err(VerdictError::WouldBe));
    }

    #[test]
    fn builtin_bodies() {
        let p = BlockResponse::builtin(403, &rid(), BodyFlavor::Problem).unwrap();
        assert_eq!(
            p.body.as_ref(),
            br#"{"type":"about:blank","title":"Forbidden","status":403,"requestId":"4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18"}"#
        );
        let names: Vec<_> = p.headers.iter().map(|h| h.name.as_ref()).collect();
        assert_eq!(
            names,
            vec![&b"content-type"[..], b"cache-control", b"x-request-id"]
        );
        let long = RequestId::parse("a".repeat(64).as_bytes()).unwrap();
        for status in [400, 403, 413, 418, 429, 431, 499] {
            for flavor in [BodyFlavor::Problem, BodyFlavor::Html] {
                let r = BlockResponse::builtin(status, &long, flavor).unwrap();
                assert!(r.body.len() <= BlockResponse::MAX_BUILTIN_BODY, "{status}");
                let text = std::str::from_utf8(&r.body).unwrap().to_ascii_lowercase();
                assert!(!text.contains("fastwaf"));
            }
        }
        let html = BlockResponse::builtin(429, &rid(), BodyFlavor::Html)
            .unwrap()
            .with_retry_after(7);
        assert!(
            html.headers
                .iter()
                .any(|h| h.name.as_ref() == b"retry-after" && h.value.as_ref() == b"7")
        );
        assert_eq!(
            BodyFlavor::from_accept(Some(b"text/HTML,*/*")),
            BodyFlavor::Html
        );
        assert_eq!(
            BodyFlavor::from_accept(Some(b"application/json")),
            BodyFlavor::Problem
        );
        assert_eq!(BodyFlavor::from_accept(None), BodyFlavor::Problem);
    }

    #[test]
    fn custom_template() {
        let r = BlockResponse::custom(
            451,
            BlockContentType::Json,
            r#"{"error":"blocked","id":"{requestId}","s":{status},"x":"{other}"}"#,
            &rid(),
        )
        .unwrap();
        assert_eq!(
            r.body.as_ref(),
            br#"{"error":"blocked","id":"4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18","s":451,"x":"{other}"}"#
        );
        let big = "x".repeat(BlockResponse::MAX_CUSTOM_BODY + 1);
        assert!(matches!(
            BlockResponse::custom(403, BlockContentType::Text, &big, &rid()),
            Err(VerdictError::BodyTooLarge { .. })
        ));
    }

    #[test]
    fn reason_labels() {
        for r in Reason::ALL {
            let json = serde_json::to_string(&r).unwrap();
            assert_eq!(json, format!("\"{}\"", r.as_str()));
        }
        assert_eq!(Reason::RateLimited.default_status(), Some(429));
        assert_eq!(Reason::Allowed.default_status(), None);
    }
}
