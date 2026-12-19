//! The protocol-neutral policy core (L4 gateway contract §4.2): what the proxy asks per
//! message, and the compiled MQTT policy that answers.
//!
//! Track A owns this module; track 0 froze its public API.

use std::net::IpAddr;
use std::sync::Arc;

use fastwaf_core::Diagnostic;

use crate::ids::{ListenerId, RouteId};
use crate::ir::MqttPolicyIr;
use crate::store::GatewaySnapshot;

/// The connection a message belongs to.
#[derive(Clone, Copy, Debug)]
pub struct ConnCtx<'a> {
    /// Listener the connection was accepted on.
    pub listener: ListenerId,
    /// Route it was matched to.
    pub route: RouteId,
    /// Peer address (the socket peer; no PROXY protocol in spike 1).
    pub source: IpAddr,
    /// Verified client certificate DNS SANs, empty without mTLS.
    pub tls_peer_sans: &'a [String],
    /// MQTT client id, once known.
    pub client_id: Option<&'a str>,
    /// MQTT username, once known.
    pub username: Option<&'a str>,
    /// The broker returned CONNACK success.
    pub authenticated: bool,
}

/// What a message does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// CONNECT (client identity).
    Connect,
    /// The Will of a CONNECT.
    Will,
    /// Client to broker PUBLISH.
    Publish,
    /// Broker to client PUBLISH.
    Deliver,
    /// One SUBSCRIBE filter.
    Subscribe,
}

/// The message being judged.
#[derive(Clone, Copy, Debug)]
pub struct MessageCtx<'a> {
    /// Operation.
    pub op: Operation,
    /// Topic name or filter (empty for `Connect`).
    pub topic: &'a str,
    /// QoS 0-2.
    pub qos: u8,
    /// RETAIN flag.
    pub retain: bool,
    /// Payload length in bytes.
    pub payload_len: usize,
}

/// The policy decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Allowed.
    Allow,
    /// Denied by a rule (`rule`) or by a default or a cap (`None`).
    Deny {
        /// Name of the deciding rule.
        rule: Option<Arc<str>>,
        /// Why.
        reason: DenyReason,
    },
    /// Over a publish rate limit.
    RateLimited {
        /// Milliseconds until the next publish would pass.
        retry_after_ms: u64,
    },
    /// The client or identity is no longer allowed, or the route is gone.
    CloseSession {
        /// Why.
        reason: DenyReason,
    },
}

/// Why a message or session is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    /// Client id or username not allowed.
    ClientNotAllowed,
    /// Topic not allowed.
    TopicNotAllowed,
    /// QoS above `maxQos`.
    QosTooHigh,
    /// Retain not allowed.
    RetainNotAllowed,
    /// Rate limited.
    RateLimited,
    /// The route is no longer in the snapshot.
    RouteGone,
    /// The policy default.
    Default,
}

/// A decision with the listener mode applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The policy decision.
    pub decision: Decision,
    /// False under `OBSERVE`: the proxy logs and does not apply a denial.
    pub enforced: bool,
    /// Whether this decision is audited.
    pub audit: bool,
}

/// A compiled MQTT policy: topic-filter trie by level, client patterns, limiter tables.
#[derive(Debug)]
pub struct CompiledMqttPolicy {
    _private: (),
}

/// Compiles an MQTT policy.
pub fn compile_mqtt_policy(ir: &MqttPolicyIr) -> Result<CompiledMqttPolicy, Vec<Diagnostic>> {
    let _ = ir;
    todo!("track A: compile_mqtt_policy")
}

impl CompiledMqttPolicy {
    /// Deny-overrides: any matching deny rule denies; else any matching allow rule allows; else `default`.
    pub fn decide(&self, conn: &ConnCtx<'_>, msg: &MessageCtx<'_>, now_ms: u64) -> Decision {
        let _ = (conn, msg, now_ms, self._private);
        todo!("track A: decide")
    }
}

impl GatewaySnapshot {
    /// The single per-message entry point (GW-1). Looks up the route and its policy in *this*
    /// snapshot, applies the listener mode, and returns `CloseSession{RouteGone}` when the
    /// route is no longer present.
    pub fn decide(&self, conn: &ConnCtx<'_>, msg: &MessageCtx<'_>, now_ms: u64) -> Outcome {
        let _ = (conn, msg, now_ms);
        todo!("track A: GatewaySnapshot::decide")
    }
}
