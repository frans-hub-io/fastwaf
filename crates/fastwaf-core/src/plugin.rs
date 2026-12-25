//! Data-plane plugin traits (contract §2.3, FW-L1).
//!
//! Community registers built-ins, Enterprise adds its own; both only through these traits.
//! The built-ins (sqli, xss, local governor limiter, stdout exporter) live in downstream crates,
//! so the binary assembles the Community registry; core only provides the container.

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditBinding, AuditEvent};
use crate::decision::{Action, Enforcement, Reason};
use crate::decode::{BodySession, Decoded, HeadFacts};
use crate::error::{CompileError, InspectError};
use crate::finding::{FieldRef, Finding, Findings};
use crate::guard::{LimitKeyer, RequestGuard};
use crate::message::MessageInspector;
use crate::phase::TxView;
use crate::response::ResponseProcessor;
use crate::shared::{MediaRange, RateLimitIr};

/// Async without extra crates.
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Enterprise feature ids (§8.1). Serialized as the license feature id string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Feature {
    /// `openapi.remoteSources`.
    #[serde(rename = "openapi.remoteSources")]
    OpenapiRemoteSources,
    /// `openapi.violationActions`.
    #[serde(rename = "openapi.violationActions")]
    OpenapiViolationActions,
    /// `response.validation`.
    #[serde(rename = "response.validation")]
    ResponseValidation,
    /// `response.dlp`.
    #[serde(rename = "response.dlp")]
    ResponseDlp,
    /// `graphql.schema`.
    #[serde(rename = "graphql.schema")]
    GraphqlSchema,
    /// `grpc.schema`.
    #[serde(rename = "grpc.schema")]
    GrpcSchema,
    /// `ratelimit.distributed`.
    #[serde(rename = "ratelimit.distributed")]
    RatelimitDistributed,
    /// `ratelimit.identityKeys`.
    #[serde(rename = "ratelimit.identityKeys")]
    RatelimitIdentityKeys,
    /// `feeds.virtualPatches`.
    #[serde(rename = "feeds.virtualPatches")]
    FeedsVirtualPatches,
    /// `feeds.ipReputation`.
    #[serde(rename = "feeds.ipReputation")]
    FeedsIpReputation,
    /// `export.siem`.
    #[serde(rename = "export.siem")]
    ExportSiem,
    /// `console`.
    #[serde(rename = "console")]
    Console,
    /// `compliance.evidence`.
    #[serde(rename = "compliance.evidence")]
    ComplianceEvidence,
    /// `events.payloadCapture` (encrypted payload capture, contract §15.12.5).
    #[serde(rename = "events.payloadCapture")]
    EventsPayloadCapture,
    /// `websocket.messages`.
    #[serde(rename = "websocket.messages")]
    WebsocketMessages,
    /// `ddos.adaptive`.
    #[serde(rename = "ddos.adaptive")]
    DdosAdaptive,
    /// `ai.traffic` (MCP and LLM requests).
    #[serde(rename = "ai.traffic")]
    AiTraffic,
}

impl Feature {
    /// Every feature.
    pub const ALL: [Feature; 17] = [
        Feature::OpenapiRemoteSources,
        Feature::OpenapiViolationActions,
        Feature::ResponseValidation,
        Feature::ResponseDlp,
        Feature::GraphqlSchema,
        Feature::GrpcSchema,
        Feature::RatelimitDistributed,
        Feature::RatelimitIdentityKeys,
        Feature::FeedsVirtualPatches,
        Feature::FeedsIpReputation,
        Feature::ExportSiem,
        Feature::Console,
        Feature::ComplianceEvidence,
        Feature::EventsPayloadCapture,
        Feature::WebsocketMessages,
        Feature::DdosAdaptive,
        Feature::AiTraffic,
    ];

    /// The feature id string.
    pub fn as_str(self) -> &'static str {
        match self {
            Feature::OpenapiRemoteSources => "openapi.remoteSources",
            Feature::OpenapiViolationActions => "openapi.violationActions",
            Feature::ResponseValidation => "response.validation",
            Feature::ResponseDlp => "response.dlp",
            Feature::GraphqlSchema => "graphql.schema",
            Feature::GrpcSchema => "grpc.schema",
            Feature::RatelimitDistributed => "ratelimit.distributed",
            Feature::RatelimitIdentityKeys => "ratelimit.identityKeys",
            Feature::FeedsVirtualPatches => "feeds.virtualPatches",
            Feature::FeedsIpReputation => "feeds.ipReputation",
            Feature::ExportSiem => "export.siem",
            Feature::Console => "console",
            Feature::ComplianceEvidence => "compliance.evidence",
            Feature::EventsPayloadCapture => "events.payloadCapture",
            Feature::WebsocketMessages => "websocket.messages",
            Feature::DdosAdaptive => "ddos.adaptive",
            Feature::AiTraffic => "ai.traffic",
        }
    }

    /// Looks up a feature id; unknown ids return `None` (licenses ignore them).
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == id)
    }
}

impl fmt::Display for Feature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Feature {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Feature::from_id(s).ok_or(())
    }
}

/// Registered once at startup by the binary. Community registers built-ins; Enterprise adds its own.
#[derive(Clone, Default)]
pub struct PluginRegistry {
    /// Detectors.
    pub detectors: Vec<Arc<dyn Detector>>,
    /// Response processors.
    pub response_processors: Vec<Arc<dyn ResponseProcessor>>,
    /// Decision exporters.
    pub exporters: Vec<Arc<dyn DecisionExporter>>,
    /// Rate limiter backends.
    pub limiter_backends: Vec<Arc<dyn LimiterBackend>>,
    /// Identity keys for rate limits.
    pub limit_keyers: Vec<Arc<dyn LimitKeyer>>,
    /// Request guards.
    pub guards: Vec<Arc<dyn RequestGuard>>,
    /// Message inspectors.
    pub message_inspectors: Vec<Arc<dyn MessageInspector>>,
}

impl PluginRegistry {
    /// Plugin version advertised for every plugin: the traits carry no version, so it is the
    /// config format version 1.
    pub const PLUGIN_VERSION: u32 = 1;

    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Advertised to the controller in HelloAck.
    pub fn plugin_ids(&self) -> Vec<PluginId> {
        let mk = |id: &'static str, feature: Option<Feature>| PluginId {
            id: id.to_owned(),
            version: Self::PLUGIN_VERSION,
            feature,
        };
        let mut ids: Vec<PluginId> = Vec::new();
        ids.extend(self.detectors.iter().map(|p| mk(p.id(), p.feature())));
        ids.extend(
            self.response_processors
                .iter()
                .map(|p| mk(p.id(), p.feature())),
        );
        ids.extend(self.exporters.iter().map(|p| mk(p.id(), p.feature())));
        ids.extend(
            self.limiter_backends
                .iter()
                .map(|p| mk(p.id(), p.feature())),
        );
        ids.extend(self.limit_keyers.iter().map(|p| mk(p.id(), p.feature())));
        for g in &self.guards {
            ids.push(mk(g.id(), g.feature()));
            ids.extend(g.data_ids().iter().map(|id| mk(id, g.feature())));
        }
        ids.extend(
            self.message_inspectors
                .iter()
                .map(|p| mk(p.id(), p.feature())),
        );
        ids
    }

    /// The detector with this id.
    pub fn detector(&self, id: &str) -> Option<&Arc<dyn Detector>> {
        self.detectors.iter().find(|d| d.id() == id)
    }

    /// The limiter backend with this id.
    pub fn limiter_backend(&self, id: &str) -> Option<&Arc<dyn LimiterBackend>> {
        self.limiter_backends.iter().find(|d| d.id() == id)
    }
}

impl fmt::Debug for PluginRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginRegistry")
            .field("plugins", &self.plugin_ids())
            .finish()
    }
}

/// A plugin as advertised to the controller.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PluginId {
    /// Plugin id.
    pub id: String,
    /// Plugin config format version.
    pub version: u32,
    /// feature None = Community
    pub feature: Option<Feature>,
}

/// A detector plugin (sqli, xss, graphql-schema, ...).
pub trait Detector: Send + Sync + 'static {
    /// "sqli", "xss", "graphql-schema", ...
    fn id(&self) -> &'static str;
    /// Enterprise feature, `None` for Community.
    fn feature(&self) -> Option<Feature>;
    /// `config` is the detector's object from the snapshot (already validated by the controller).
    fn compile(
        &self,
        config: &serde_json::Value,
    ) -> Result<Box<dyn CompiledDetector>, CompileError>;
}

/// A compiled detector, part of a compiled policy.
pub trait CompiledDetector: Send + Sync {
    /// empty = field-level only
    fn media_types(&self) -> &[MediaRange];
    /// Field-level: called for each scanned field after transforms (rule op `detect: <id>`).
    fn inspect_field(&self, field: &FieldRef<'_>, out: &mut Findings);
    /// True when [`Self::inspect_field`] depends only on the field's location and value, not
    /// on its name, so the evaluator may reuse its outcome for a repeated value of the same
    /// kind instead of calling it again. The default is `false`.
    fn value_only(&self) -> bool {
        false
    }
    /// Body-level: whole body for a claimed media type, within the request byte budget.
    fn inspect_body(
        &self,
        body: &[u8],
        ctx: &TxView<'_>,
        out: &mut Findings,
    ) -> Result<(), InspectError>;
    /// True when the detector looks at request heads ([`Self::inspect_head`]).
    fn wants_head(&self) -> bool {
        false
    }
    /// The request head, after route matching and before the head signatures. Fields added to
    /// `out` are scanned as query values.
    fn inspect_head(&self, head: &HeadFacts<'_>, out: &mut Decoded) -> Result<(), InspectError> {
        let _ = (head, out);
        Ok(())
    }
    /// True when the detector decodes request bodies ([`Self::begin_body`]).
    fn decodes_bodies(&self) -> bool {
        false
    }
    /// Opens a decoder for a request body with the given media type (`None`: absent or not
    /// valid), or `None` when the request is not this detector's.
    fn begin_body(
        &self,
        tx: &TxView<'_>,
        media: Option<&MediaRange>,
    ) -> Option<Box<dyn BodySession>> {
        let _ = (tx, media);
        None
    }
}

/// One decision as [`DecisionExporter::observe`] sees it: every request, allows that are not
/// logged included. Everything is borrowed from the request's own record; nothing here comes
/// from a client-chosen key space except through the bounded configuration (binding, policy,
/// operation id and rule ids are names from the snapshot).
#[derive(Clone, Copy, Debug)]
pub struct DecisionKey<'a> {
    /// Binding of the request.
    pub binding: &'a AuditBinding,
    /// Effective policy name (`<ns>/<name>`), empty when no policy ran.
    pub policy: &'a str,
    /// Matched OpenAPI operation id.
    pub operation_id: Option<&'a str>,
    /// Enforced action.
    pub action: Action,
    /// Enforcement.
    pub enforcement: Enforcement,
    /// Reason.
    pub reason: Reason,
    /// Findings of the request (signature, detector, OpenAPI).
    pub findings: &'a [Finding],
    /// WAF time of the request (the `fastwaf_request_duration_seconds` observation).
    pub waf_time: Duration,
    /// An audit event follows for this request ([`DecisionExporter::export`]).
    pub audited: bool,
}

/// An audit event serialised once by the data plane, handed to every exporter that asks for it
/// ([`DecisionExporter::wants_line`]) and reused for the stdout line.
#[derive(Clone, Debug)]
pub struct AuditLine {
    /// The `fields` object of the audit line (contract §9.2) as JSON.
    pub fields: Bytes,
    /// When the event was emitted (the line's `timestamp`).
    pub at: SystemTime,
}

/// A decision exporter plugin (stdout built-in; SIEM in Enterprise).
///
/// Every method runs on the request path except [`DecisionExporter::drain`]: none may block or
/// wait; enqueue and return.
pub trait DecisionExporter: Send + Sync + 'static {
    /// Plugin id.
    fn id(&self) -> &'static str;
    /// Enterprise feature, `None` for Community.
    fn feature(&self) -> Option<Feature>;
    /// Must not block: enqueue and return. Dropped events are counted, never retried on the hot path.
    fn export(&self, event: &AuditEvent);
    /// True when the exporter wants the serialised event through
    /// [`DecisionExporter::export_line`] instead of [`DecisionExporter::export`]. The default is
    /// `false`.
    fn wants_line(&self) -> bool {
        false
    }
    /// Called instead of [`DecisionExporter::export`] when [`DecisionExporter::wants_line`] is
    /// true; `line` is shared with the stdout writer and other exporters (cloning it is a
    /// reference count). The default calls [`DecisionExporter::export`].
    fn export_line(&self, event: &AuditEvent, line: &AuditLine) {
        let _ = line;
        self.export(event);
    }
    /// Called for every decision, before the audit event (if any). Must not allocate per call
    /// beyond bounded tables, and must not block. The default does nothing.
    fn observe(&self, key: &DecisionKey<'_>) {
        let _ = key;
    }
    /// Called once on shutdown after the request listeners stopped: flush what is queued
    /// before `deadline`. The default does nothing.
    fn drain(&self, deadline: Instant) -> BoxFut<'_, ()> {
        let _ = deadline;
        Box::pin(std::future::ready(()))
    }
}

/// A rate limiter backend plugin.
pub trait LimiterBackend: Send + Sync + 'static {
    /// "local" (the engine's built-in GCRA limiter), "valkey"
    fn id(&self) -> &'static str;
    /// Enterprise feature, `None` for Community.
    fn feature(&self) -> Option<Feature>;
    /// Compiles one rate limit of a policy.
    fn compile(&self, rule: &RateLimitIr) -> Result<Box<dyn CompiledLimiter>, CompileError>;
    /// Compiles one rate limit of the policy or limit set `scope`: a backend that shares its
    /// counters between processes keeps equal names of different scopes apart. The default
    /// ignores the scope.
    fn compile_scoped(
        &self,
        scope: &str,
        rule: &RateLimitIr,
    ) -> Result<Box<dyn CompiledLimiter>, CompileError> {
        let _ = scope;
        self.compile(rule)
    }
}

/// A compiled rate limiter.
pub trait CompiledLimiter: Send + Sync {
    /// Synchronous backends return Ready; network backends return Pending, which the adapter
    /// awaits through `Step::Pending`. A pending future must do nothing before it is first
    /// polled: the engine may drop it and ask again.
    fn check<'a>(&'a self, key: &'a LimitKey) -> LimitCheck<'a>;
    /// The answer when the wait for a pending check passed its deadline. The default is
    /// [`LimitOutcome::BackendError`], which the policy's failure mode decides.
    fn fallback(&self, key: &LimitKey) -> LimitOutcome {
        let _ = key;
        LimitOutcome::BackendError
    }
    /// How long a pending check may take.
    fn timeout(&self) -> Duration {
        Duration::from_millis(50)
    }
    /// Where the limit is counted, for the audit event.
    fn scope(&self) -> &'static str {
        crate::audit::RateLimitContext::SCOPE_POD
    }
}

/// The key a request is counted under. Opaque bytes built by the engine from the rule's key
/// kind, so backends can hash or send it without knowing how it was derived.
///
/// Binary and injective: a kind tag (`i` client, `r` route, `b` both), for client keys the
/// address family (`4` or `6`) and the address bytes, or `?` for a request without a client
/// address (all of them share one key), then the route bytes. An IPv6 address that carries an
/// IPv4 address counts as that IPv4 address: IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible
/// (`::/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/96`), 6to4 (`2002::/16`) and Teredo
/// (`2001::/32`, the client's public address). Any other IPv6 client counts by its /64 prefix
/// (the block one subscriber or site usually has), so a client cannot escape its limit by
/// rotating addresses inside its prefix.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LimitKey(pub Bytes);

/// What an identity key was derived from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdentityKind {
    /// A claim of a token whose signature was verified.
    JwtClaim,
    /// An API key.
    ApiKey,
}

/// The IPv4 address an IPv6 address carries, for the translation and tunnelling prefixes that
/// stand for one IPv4 host.
fn embedded_v4(v6: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let s = v6.segments();
    let o = v6.octets();
    let low = std::net::Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    match s {
        [0, 0, 0, 0, 0, 0xffff, _, _] => Some(low),
        [0, 0, 0, 0, 0, 0, hi, _] if hi != 0 => Some(low),
        [0x64, 0xff9b, 0, 0, 0, 0, _, _] | [0x64, 0xff9b, 1, 0, 0, 0, _, _] => Some(low),
        [0x2002, _, _, ..] => Some(std::net::Ipv4Addr::new(o[2], o[3], o[4], o[5])),
        [0x2001, 0, ..] => Some(std::net::Ipv4Addr::from(!u32::from(low))),
        _ => None,
    }
}

fn client_part(out: &mut Vec<u8>, ip: IpAddr) {
    let ip = match ip {
        IpAddr::V6(v6) => embedded_v4(v6).map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            out.push(b'4');
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(b'6');
            out.extend_from_slice(&v6.octets()[..8]);
        }
    }
}

impl LimitKey {
    /// `clientIP` key.
    pub fn client_ip(ip: IpAddr) -> Self {
        let mut out = Vec::with_capacity(10);
        out.push(b'i');
        client_part(&mut out, ip);
        LimitKey(Bytes::from(out))
    }

    /// `clientIP` key of a request without a client address.
    pub fn unknown_client() -> Self {
        LimitKey(Bytes::from_static(b"i?"))
    }

    /// `clientIPAndRoute` key of a request without a client address.
    pub fn unknown_client_and_route(route: &str) -> Self {
        let mut out = Vec::with_capacity(2 + route.len());
        out.extend_from_slice(b"b?");
        out.extend_from_slice(route.as_bytes());
        LimitKey(Bytes::from(out))
    }

    /// `route` key.
    pub fn route(route: &str) -> Self {
        let mut out = Vec::with_capacity(1 + route.len());
        out.push(b'r');
        out.extend_from_slice(route.as_bytes());
        LimitKey(Bytes::from(out))
    }

    /// `clientIPAndRoute` key.
    pub fn client_ip_and_route(ip: IpAddr, route: &str) -> Self {
        let mut out = Vec::with_capacity(10 + route.len());
        out.push(b'b');
        client_part(&mut out, ip);
        out.extend_from_slice(route.as_bytes());
        LimitKey(Bytes::from(out))
    }

    /// Key of a verified identity: tag `j` (a JWT claim) or `k` (an API key), then `id`, which
    /// must be a digest: the key may leave the process.
    pub fn identity(tag: IdentityKind, id: &[u8; 32]) -> Self {
        let mut out = Vec::with_capacity(33);
        out.push(match tag {
            IdentityKind::JwtClaim => b'j',
            IdentityKind::ApiKey => b'k',
        });
        out.extend_from_slice(id);
        LimitKey(Bytes::from(out))
    }

    /// What an identity key was derived from: `jwtClaim`, `apiKey`; `None` for other keys.
    pub fn identity_kind(&self) -> Option<&'static str> {
        match self.0.first() {
            Some(b'j') => Some("jwtClaim"),
            Some(b'k') => Some("apiKey"),
            _ => None,
        }
    }

    /// `key` counted for one operation (`x-fastwaf-rate-limit`): tag `o`, the operation index
    /// (4 bytes, big-endian), then `key`.
    pub fn for_operation(operation: u32, key: &LimitKey) -> Self {
        let mut out = Vec::with_capacity(5 + key.0.len());
        out.push(b'o');
        out.extend_from_slice(&operation.to_be_bytes());
        out.extend_from_slice(&key.0);
        LimitKey(Bytes::from(out))
    }
}

/// Result of [`CompiledLimiter::check`].
pub enum LimitCheck<'a> {
    /// Answered synchronously.
    Ready(LimitOutcome),
    /// Answer pending (network backend).
    Pending(BoxFut<'a, LimitOutcome>),
}

/// Outcome of a rate limit check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitOutcome {
    /// Under the limit.
    Allowed,
    /// Over the limit.
    Limited {
        /// When to retry.
        retry_after: Duration,
        /// Requests counted for the key in the current period, this one included (the audit
        /// event's `observed`).
        observed: u32,
    },
    /// The backend failed (failure mode decides).
    BackendError,
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Noop;
    impl Detector for Noop {
        fn id(&self) -> &'static str {
            "noop"
        }
        fn feature(&self) -> Option<Feature> {
            None
        }
        fn compile(
            &self,
            _: &serde_json::Value,
        ) -> Result<Box<dyn CompiledDetector>, CompileError> {
            Ok(Box::new(NoopCompiled))
        }
    }
    struct NoopCompiled;
    impl CompiledDetector for NoopCompiled {
        fn media_types(&self) -> &[MediaRange] {
            &[]
        }
        fn inspect_field(&self, _: &FieldRef<'_>, _: &mut Findings) {}
        fn inspect_body(
            &self,
            _: &[u8],
            _: &TxView<'_>,
            _: &mut Findings,
        ) -> Result<(), InspectError> {
            Ok(())
        }
    }

    struct Local;
    impl LimiterBackend for Local {
        fn id(&self) -> &'static str {
            "local"
        }
        fn feature(&self) -> Option<Feature> {
            Some(Feature::RatelimitDistributed)
        }
        fn compile(&self, _: &RateLimitIr) -> Result<Box<dyn CompiledLimiter>, CompileError> {
            Ok(Box::new(Always))
        }
    }
    struct Always;
    impl CompiledLimiter for Always {
        fn check<'a>(&'a self, _: &'a LimitKey) -> LimitCheck<'a> {
            LimitCheck::Ready(LimitOutcome::Allowed)
        }
    }

    #[test]
    fn registry_advertises_plugins() {
        let mut reg = PluginRegistry::new();
        reg.detectors.push(Arc::new(Noop));
        reg.limiter_backends.push(Arc::new(Local));
        let ids = reg.plugin_ids();
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[0].id, "noop");
        assert_eq!(ids[1].feature, Some(Feature::RatelimitDistributed));
        assert!(reg.detector("noop").is_some());
        let lim = reg
            .limiter_backend("local")
            .unwrap()
            .compile(&RateLimitIr {
                name: "per-client".into(),
                key: crate::shared::RateLimitKey::ClientIp,
                requests: 100,
                period_ms: 1000,
                burst: 200,
            })
            .unwrap();
        let key = LimitKey::client_ip("203.0.113.10".parse().unwrap());
        assert!(matches!(
            lim.check(&key),
            LimitCheck::Ready(LimitOutcome::Allowed)
        ));
    }

    #[test]
    fn limit_keys_are_injective_and_group_ipv6_by_prefix() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let a = LimitKey::client_ip(ip("203.0.113.10"));
        assert_eq!(a, LimitKey::client_ip(ip("::ffff:203.0.113.10")));
        assert_ne!(a, LimitKey::client_ip(ip("203.0.113.11")));
        assert_eq!(
            LimitKey::client_ip(ip("2001:db8:1:2::1")),
            LimitKey::client_ip(ip("2001:db8:1:2:ffff::9"))
        );
        assert_ne!(
            LimitKey::client_ip(ip("2001:db8:1:2::1")),
            LimitKey::client_ip(ip("2001:db8:1:3::1"))
        );
        let r = "httproute/a/b/rule/0";
        let keys = [
            a.clone(),
            LimitKey::route(r),
            LimitKey::client_ip_and_route(ip("203.0.113.10"), r),
            LimitKey::client_ip_and_route(ip("203.0.113.10"), "httproute/a/b/rule/1"),
            LimitKey::route(""),
            LimitKey::unknown_client(),
            LimitKey::unknown_client_and_route(r),
            LimitKey::route("?"),
        ];
        for (i, x) in keys.iter().enumerate() {
            for y in &keys[i + 1..] {
                assert_ne!(x, y);
            }
        }
    }

    #[test]
    fn ipv6_forms_of_one_ipv4_host_share_its_key() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let v4 = LimitKey::client_ip(ip("198.51.100.7"));
        for form in [
            "::ffff:198.51.100.7",
            "::198.51.100.7",
            "64:ff9b::198.51.100.7",
            "64:ff9b:1::198.51.100.7",
            "2002:c633:6407:12::1",
            "2001:0:4136:e378:8000:63bf:39cc:9bf8",
        ] {
            assert_eq!(LimitKey::client_ip(ip(form)), v4, "{form}");
        }
        assert_ne!(
            LimitKey::client_ip(ip("64:ff9b::198.51.100.7")),
            LimitKey::client_ip(ip("64:ff9b::198.51.100.8"))
        );
        assert_eq!(
            LimitKey::client_ip(ip("::1")),
            LimitKey::client_ip(ip("::2"))
        );
        assert_ne!(
            LimitKey::client_ip(ip("2001:db8::1")),
            LimitKey::client_ip(ip("::ffff:32.1.13.184"))
        );
    }

    #[test]
    fn feature_ids_round_trip() {
        for f in Feature::ALL {
            assert_eq!(Feature::from_id(f.as_str()), Some(f));
            assert_eq!(
                serde_json::to_string(&f).unwrap(),
                format!("\"{}\"", f.as_str())
            );
        }
        assert_eq!(Feature::from_id("future.thing"), None);
    }
}
