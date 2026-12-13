//! The audit event (contract §9.2, FW-R16, FW-R82).
//!
//! This is the `fields` object of the audit JSON line (the logger adds `timestamp`, `level` and
//! `target`). It never holds field values, matched text, header values, cookies, query values
//! or bodies.

use std::net::IpAddr;

use serde::Serialize;

use crate::decision::{Action, Enforcement, Reason};
use crate::finding::Finding;
use crate::ids::{Digest, RequestId};
use crate::phase::{AdapterKind, GatewayKind};
use crate::shared::{Mode, RateLimitKey};

/// One decision event, passed to every `DecisionExporter`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    /// Event schema version ([`crate::names::AUDIT_SCHEMA`]).
    pub schema: u32,
    /// Event name, [`crate::names::audit::DECISION`] for requests.
    pub event: &'static str,
    /// Request id (search key).
    pub request_id: RequestId,
    /// The gateway's own `x-request-id` when it differs or was rejected (logged only).
    pub gateway_request_id: Option<String>,
    /// W3C trace id.
    pub trace_id: Option<String>,
    /// Adapter.
    pub adapter: AdapterKind,
    /// Gateway kind.
    pub gateway: GatewayKind,
    /// How the request was bound.
    pub binding: AuditBinding,
    /// Effective policy; `None` before the first snapshot.
    pub policy: Option<AuditPolicy>,
    /// Request summary.
    pub request: AuditRequest,
    /// Decision.
    pub decision: AuditDecision,
    /// Context of the hard reason that decided the request (contract §15.12); only when one
    /// applies (rate limits so far).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hard: Option<HardContext>,
    /// Findings, including excluded ones.
    pub findings: Vec<Finding>,
    /// WAF time in microseconds.
    pub duration_micros: u64,
    /// `X-CRS-Test` header value in test mode (FW-R83).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ftw_marker: Option<String>,
    /// Notable conditions that did not change the decision (omitted when empty).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<AuditNote>,
}

/// A notable condition of a request that did not change its decision.
///
/// The rule id is serialized as `ruleId`, not `rule`, so that tools reading fired rules from
/// `"rule":"<id>"` in findings (go-ftw's `custom_log_id_regex`) do not count a note as a hit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditNote {
    /// Stable code, e.g. [`AuditNote::RULE_BACKTRACK_LIMIT`].
    pub code: &'static str,
    /// The rule the note is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
}

impl AuditNote {
    /// An `engine: backtrack` rule hit its backtrack limit; it counted as not matching.
    pub const RULE_BACKTRACK_LIMIT: &'static str = "rule.backtrackLimit";
    /// The data plane gave no verdict (no snapshot, `noSnapshotAction: gateway`): the gateway
    /// applied its own fail mode for the route, so the outcome is in the gateway's logs.
    pub const GATEWAY_FAIL_MODE: &'static str = "failureMode.gateway";

    /// The note for a decision left to the gateway's fail mode.
    pub fn gateway_fail_mode() -> Self {
        AuditNote {
            code: Self::GATEWAY_FAIL_MODE,
            rule_id: None,
        }
    }

    /// The note for a rule that hit its backtrack limit.
    pub fn backtrack_limit(rule: &str) -> Self {
        AuditNote {
            code: Self::RULE_BACKTRACK_LIMIT,
            rule_id: Some(rule.to_owned()),
        }
    }
}

/// Binding kind in the audit event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditBindingKind {
    /// Bound by route.
    Route,
    /// Bound by glue object.
    Glue,
    /// No binding.
    Unmapped,
}

/// Binding in the audit event, e.g. `{"kind":"route","ref":"httproute/shop/orders/rule/0"}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditBinding {
    /// Kind.
    pub kind: AuditBindingKind,
    /// Reference string.
    #[serde(rename = "ref")]
    pub reference: Option<String>,
}

/// Policy in the audit event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditPolicy {
    /// `<ns>/<name>` of the most specific contributing policy, or `unmapped`.
    pub name: String,
    /// Effective policy digest.
    pub digest: Digest,
    /// Contributing policies.
    pub origins: Vec<AuditOrigin>,
    /// Snapshot the request ran on.
    pub snapshot: SnapshotRef,
}

/// A contributing policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditOrigin {
    /// `<ns>/<name>`.
    pub name: String,
    /// `metadata.generation`.
    pub generation: i64,
}

/// Snapshot position.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SnapshotRef {
    /// Leader epoch.
    pub epoch: u64,
    /// Sequence within the epoch.
    pub sequence: u64,
}

/// Request summary in the audit event. `path` is normalized, without query, at most 256 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRequest {
    /// Method.
    pub method: String,
    /// Host.
    pub host: String,
    /// Normalized path, no query, truncated to 256 bytes.
    pub path: String,
    /// Matched route template.
    pub route: Option<String>,
    /// Matched operation id.
    pub operation_id: Option<String>,
    /// Client IP: the resolved client address (contract §7.9).
    pub client_ip: Option<IpAddr>,
    /// Where [`AuditRequest::client_ip`] came from; omitted without a client IP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip_source: Option<ClientIpSource>,
    /// Request content type.
    pub content_type: Option<String>,
    /// Body bytes seen.
    pub body_bytes: u64,
    /// Query parameter names (no values).
    pub query_names: Vec<String>,
}

/// Where the client address of a request came from (contract §7.9). Serialized as `peer`,
/// `proxy-protocol`, `gateway`, `xff[n]`, `forwarded[n]` or a lowercase header name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ClientIpSource {
    /// The address the gateway reports for its downstream connection.
    Peer,
    /// The peer address, which the gateway took from PROXY protocol (declared in the
    /// configuration; FastWAF cannot see the PROXY header itself).
    ProxyProtocol,
    /// The gateway replaced the address with its own client IP detection (Envoy trusted hops,
    /// trusted CIDRs or a custom header).
    Gateway,
    /// `X-Forwarded-For`, `n` trusted hops left of the peer (n >= 1).
    XForwardedFor(u8),
    /// `Forwarded` (RFC 7239) `for=`, `n` trusted hops left of the peer (n >= 1).
    Forwarded(u8),
    /// A single-value header (`x-real-ip`, `cf-connecting-ip`, ...), lowercase.
    Header(std::sync::Arc<str>),
}

impl ClientIpSource {
    /// Bounded metric label: `peer`, `proxy_protocol`, `gateway`, `xff`, `forwarded`, `header`.
    pub fn label(&self) -> &'static str {
        match self {
            ClientIpSource::Peer => "peer",
            ClientIpSource::ProxyProtocol => "proxy_protocol",
            ClientIpSource::Gateway => "gateway",
            ClientIpSource::XForwardedFor(_) => "xff",
            ClientIpSource::Forwarded(_) => "forwarded",
            ClientIpSource::Header(_) => "header",
        }
    }
}

impl std::fmt::Display for ClientIpSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientIpSource::Peer => f.write_str("peer"),
            ClientIpSource::ProxyProtocol => f.write_str("proxy-protocol"),
            ClientIpSource::Gateway => f.write_str("gateway"),
            ClientIpSource::XForwardedFor(n) => write!(f, "xff[{n}]"),
            ClientIpSource::Forwarded(n) => write!(f, "forwarded[{n}]"),
            ClientIpSource::Header(h) => f.write_str(h),
        }
    }
}

impl Serialize for ClientIpSource {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Context of a hard reason (`hard` of the audit event, contract §15.12), tagged by `kind`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum HardContext {
    /// A local rate limit answered 429 (or would have, outside enforcement).
    RateLimit(RateLimitContext),
}

/// `hard` of kind `rateLimit`: which limit, its settings and what was counted. Never a
/// credential; the client address is not repeated (the console derives and masks it from
/// `request.clientIp`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimitContext {
    /// `rateLimits[].name` (the merge key; the rule catalog card is `rateLimits.*`).
    pub name: String,
    /// Requests allowed per period.
    pub limit: u32,
    /// Period in milliseconds, written as `windowSeconds` (a decimal number of seconds).
    #[serde(rename = "windowSeconds", serialize_with = "millis_as_seconds")]
    pub window_millis: u64,
    /// Burst size.
    pub burst: u32,
    /// Key kind.
    pub key: RateLimitKey,
    /// The binding reference for `route` and `clientIPAndRoute` keys; omitted for `clientIP`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_value: Option<String>,
    /// Requests counted for the key in the current period, this one included.
    pub observed: u32,
    /// The `Retry-After` value in seconds.
    pub retry_after_seconds: u64,
    /// Where the limit is counted: `pod` (each data-plane pod counts on its own).
    pub scope: &'static str,
}

impl RateLimitContext {
    /// `scope` of a local (per-pod) limit.
    pub const SCOPE_POD: &'static str = "pod";
}

fn millis_as_seconds<S: serde::Serializer>(ms: &u64, s: S) -> Result<S::Ok, S::Error> {
    #[allow(clippy::cast_precision_loss)]
    let secs = *ms as f64 / 1000.0;
    s.serialize_f64(secs)
}

/// Decision in the audit event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditDecision {
    /// Enforced action.
    pub action: Action,
    /// Enforcement.
    pub enforcement: Enforcement,
    /// Suppressed action in Monitor/Shadow.
    pub would_be: Option<Action>,
    /// Block status.
    pub status: Option<u16>,
    /// Reason.
    pub reason: Reason,
    /// Anomaly score.
    pub score: u32,
    /// Threshold.
    pub threshold: u32,
    /// Policy mode.
    pub mode: Option<Mode>,
}

impl AuditRequest {
    /// Longest logged path.
    pub const MAX_PATH_BYTES: usize = 256;

    /// Truncates `path` to [`AuditRequest::MAX_PATH_BYTES`] at a character boundary.
    pub fn truncate_path(path: &str) -> String {
        let mut cut = path.len().min(Self::MAX_PATH_BYTES);
        while !path.is_char_boundary(cut) {
            cut -= 1;
        }
        path[..cut].to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_ip_source_strings() {
        for (s, text, label) in [
            (ClientIpSource::Peer, "peer", "peer"),
            (
                ClientIpSource::ProxyProtocol,
                "proxy-protocol",
                "proxy_protocol",
            ),
            (ClientIpSource::Gateway, "gateway", "gateway"),
            (ClientIpSource::XForwardedFor(2), "xff[2]", "xff"),
            (ClientIpSource::Forwarded(1), "forwarded[1]", "forwarded"),
            (
                ClientIpSource::Header("cf-connecting-ip".into()),
                "cf-connecting-ip",
                "header",
            ),
        ] {
            assert_eq!(s.to_string(), text);
            assert_eq!(s.label(), label);
            assert_eq!(serde_json::to_value(&s).unwrap(), text);
        }
    }

    #[test]
    fn serializes_contract_field_names() {
        let ev = AuditEvent {
            schema: crate::names::AUDIT_SCHEMA,
            event: crate::names::audit::DECISION,
            request_id: RequestId::parse(b"k3vq7m2h5xw4n6p7r2t5y7z3ab").unwrap(),
            gateway_request_id: None,
            trace_id: None,
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            binding: AuditBinding {
                kind: AuditBindingKind::Route,
                reference: Some("httproute/shop/orders/rule/0".into()),
            },
            policy: None,
            request: AuditRequest {
                method: "POST".into(),
                host: "api.example.com".into(),
                path: AuditRequest::truncate_path(&"/a".repeat(200)),
                route: Some("/orders".into()),
                operation_id: Some("createOrder".into()),
                client_ip: Some("203.0.113.10".parse().unwrap()),
                client_ip_source: Some(ClientIpSource::XForwardedFor(1)),
                content_type: None,
                body_bytes: 0,
                query_names: vec![],
            },
            decision: AuditDecision {
                action: Action::Block,
                enforcement: Enforcement::Enforced,
                would_be: None,
                status: Some(403),
                reason: Reason::SignatureScore,
                score: 10,
                threshold: 5,
                mode: Some(Mode::EnforceKnown),
            },
            hard: None,
            findings: vec![],
            duration_micros: 412,
            ftw_marker: None,
            notes: vec![],
        };
        assert_eq!(ev.request.path.len(), 256);
        let v = serde_json::to_value(&ev).unwrap();
        assert_eq!(v["requestId"], "k3vq7m2h5xw4n6p7r2t5y7z3ab");
        assert_eq!(v["adapter"], "ext_proc");
        assert_eq!(v["gateway"], "envoy-gateway");
        assert_eq!(v["binding"]["ref"], "httproute/shop/orders/rule/0");
        assert_eq!(v["request"]["operationId"], "createOrder");
        assert_eq!(v["request"]["clientIp"], "203.0.113.10");
        assert_eq!(v["request"]["clientIpSource"], "xff[1]");
        assert_eq!(v["decision"]["mode"], "enforce-known");
        assert_eq!(v["decision"]["reason"], "signature_score");
        assert_eq!(v["durationMicros"], 412);
        assert!(v.get("ftwMarker").is_none());
        assert!(v.get("notes").is_none());
        let mut ev = ev;
        ev.notes.push(AuditNote::backtrack_limit("941310"));
        let line = serde_json::to_string(&ev).unwrap();
        assert!(line.contains(r#""notes":[{"code":"rule.backtrackLimit","ruleId":"941310"}]"#));
        assert!(!line.contains(r#""rule":"941310""#));
        assert!(v.get("hard").is_none());
    }

    #[test]
    fn rate_limit_context_shape() {
        let h = HardContext::RateLimit(RateLimitContext {
            name: "per-route".into(),
            limit: 100,
            window_millis: 1500,
            burst: 200,
            key: RateLimitKey::ClientIpAndRoute,
            key_value: Some("httproute/shop/orders/rule/0".into()),
            observed: 201,
            retry_after_seconds: 1,
            scope: RateLimitContext::SCOPE_POD,
        });
        let v = serde_json::to_value(&h).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"kind": "rateLimit", "name": "per-route", "limit": 100,
                "windowSeconds": 1.5, "burst": 200, "key": "clientIPAndRoute",
                "keyValue": "httproute/shop/orders/rule/0", "observed": 201,
                "retryAfterSeconds": 1, "scope": "pod"})
        );
        let HardContext::RateLimit(mut c) = h;
        c.key = RateLimitKey::ClientIp;
        c.key_value = None;
        let v = serde_json::to_value(HardContext::RateLimit(c)).unwrap();
        assert!(v.get("keyValue").is_none());
    }
}
