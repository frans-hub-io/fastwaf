//! The protocol-neutral policy core (L4 gateway contract §4.2): what the proxy asks per
//! message, and the compiled MQTT policy that answers.
//!
//! Track A owns this module; track 0 froze its public API.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fastwaf_core::{Diagnostic, LimitKey, LimitOutcome};
use fastwaf_engine::ratelimit::{DEFAULT_MAX_KEYS, LocalLimiter};

use crate::ids::{ListenerId, RouteId};
use crate::ir::{ListenerMode, MqttPolicyIr, MqttRateKey, PolicyAction, TopicOperation};
use crate::store::GatewaySnapshot;

mod trie;

use trie::{Ids, Trie, Var, Visit};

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

/// Diagnostic code of [`compile_mqtt_policy`].
pub const MQTT_POLICY_CODE: &str = "gateway.mqttPolicy";

/// Most topic rules in one policy.
pub const MAX_RULES: usize = 10_000;
/// Most topic filters in one rule.
pub const MAX_RULE_TOPICS: usize = 256;
/// Most rate limits in one policy.
pub const MAX_RATE_LIMITS: usize = 16;
/// Longest rule topic filter in bytes.
pub const MAX_RULE_TOPIC_LEN: usize = 4096;

/// Client id or username patterns: exact, a prefix with a trailing `*`, or `*` alone.
#[derive(Debug, Default)]
struct Patterns {
    any: bool,
    exact: HashSet<Box<str>>,
    prefixes: Vec<Box<str>>,
}

impl Patterns {
    fn compile(list: &[String], pointer: &str, diags: &mut Vec<Diagnostic>) -> Self {
        let mut p = Patterns::default();
        for (i, entry) in list.iter().enumerate() {
            match entry.find('*') {
                None => {
                    p.exact.insert(entry.as_str().into());
                }
                Some(at) if at + 1 == entry.len() => {
                    if at == 0 {
                        p.any = true;
                    } else {
                        p.prefixes.push(entry[..at].into());
                    }
                }
                Some(_) => diags.push(
                    Diagnostic::error(MQTT_POLICY_CODE, "'*' is allowed only at the end")
                        .with_pointer(format!("{pointer}/{i}")),
                ),
            }
        }
        p
    }

    fn is_empty(&self) -> bool {
        !self.any && self.exact.is_empty() && self.prefixes.is_empty()
    }

    fn matches(&self, s: &str) -> bool {
        self.any || self.exact.contains(s) || self.prefixes.iter().any(|p| s.starts_with(&**p))
    }
}

#[derive(Debug)]
struct Rule {
    name: Arc<str>,
    allow: bool,
    clients: Option<Patterns>,
}

impl Rule {
    /// Whether the rule applies to `client_id`. A deny rule limited to some clients also applies
    /// when the client id is not known (fail closed); an allow rule does not.
    fn applies(&self, client_id: Option<&str>) -> bool {
        match (&self.clients, client_id) {
            (None, _) => true,
            (Some(p), Some(c)) => p.matches(c),
            (Some(_), None) => !self.allow,
        }
    }
}

/// A compiled MQTT policy: topic-filter trie by level, client patterns, limiter tables.
///
/// Decision order ([`CompiledMqttPolicy::decide`]): client identity (on every operation, so a
/// revoked client id is closed at its next message); for `Connect` nothing else; `maxQos`;
/// retain (PUBLISH and WILL); the publish rate limits (PUBLISH); then the topic rules, deny
/// overriding allow, and the default.
#[derive(Debug)]
pub struct CompiledMqttPolicy {
    default_allow: bool,
    allow_ids: Patterns,
    deny_ids: Patterns,
    allow_usernames: Patterns,
    deny_usernames: Patterns,
    rules: Vec<Rule>,
    tries: [Trie; 4],
    max_qos: u8,
    allow_retain: bool,
    limiters: Vec<(MqttRateKey, LocalLimiter)>,
    audit_allows: bool,
    sample_permille: u16,
    audit_counter: AtomicU64,
}

fn trie_index(op: TopicOperation) -> usize {
    match op {
        TopicOperation::Publish => 0,
        TopicOperation::Subscribe => 1,
        TopicOperation::Deliver => 2,
        TopicOperation::Will => 3,
    }
}

/// Compiles an MQTT policy.
///
/// Refused, with one diagnostic per problem: `maxQos` above 2; more than [`MAX_RULES`] rules;
/// rule names empty or not unique; a rule without operations or topics, or with more than
/// [`MAX_RULE_TOPICS`] topics; topic filters that are empty, longer than
/// [`MAX_RULE_TOPIC_LEN`], deeper than 64 levels, with misplaced wildcards, with `%c` or `%u`
/// inside a level, or with a `$share/` or `$queue/` prefix; patterns with `*` anywhere but at
/// the end; rate limits with a zero count, period or burst, duplicate names, or more than
/// [`MAX_RATE_LIMITS`]; `samplePermille` above 1000.
pub fn compile_mqtt_policy(ir: &MqttPolicyIr) -> Result<CompiledMqttPolicy, Vec<Diagnostic>> {
    let mut diags = Vec::new();
    let mut err = |pointer: String, message: String| {
        diags.push(Diagnostic::error(MQTT_POLICY_CODE, message).with_pointer(pointer));
    };
    if ir.max_qos > 2 {
        err("/maxQos".into(), format!("maxQos {} above 2", ir.max_qos));
    }
    if ir.audit.sample_permille > 1000 {
        err("/audit/samplePermille".into(), "above 1000".into());
    }
    if ir.rules.len() > MAX_RULES {
        err("/rules".into(), format!("more than {MAX_RULES} rules"));
    }
    if ir.rate_limits.len() > MAX_RATE_LIMITS {
        err(
            "/rateLimits".into(),
            format!("more than {MAX_RATE_LIMITS} rate limits"),
        );
    }
    let mut names = HashSet::new();
    let mut tries: [Trie; 4] = Default::default();
    let mut rules = Vec::with_capacity(ir.rules.len().min(MAX_RULES));
    let mut pattern_diags = Vec::new();
    for (i, r) in ir.rules.iter().enumerate().take(MAX_RULES) {
        let at = format!("/rules/{i}");
        if r.name.is_empty() || !names.insert(r.name.as_str()) {
            err(format!("{at}/name"), "rule name empty or not unique".into());
        }
        if r.operations.is_empty() {
            err(format!("{at}/operations"), "no operations".into());
        }
        if r.topics.is_empty() || r.topics.len() > MAX_RULE_TOPICS {
            err(
                format!("{at}/topics"),
                format!("between 1 and {MAX_RULE_TOPICS} topics"),
            );
        }
        let index = rules.len() as u32;
        for (t, topic) in r.topics.iter().enumerate().take(MAX_RULE_TOPICS) {
            if topic.len() > MAX_RULE_TOPIC_LEN {
                err(
                    format!("{at}/topics/{t}"),
                    format!("longer than {MAX_RULE_TOPIC_LEN} bytes"),
                );
                continue;
            }
            match trie::parse(topic) {
                Ok(levels) => {
                    let mut ops: Vec<TopicOperation> = r.operations.clone();
                    ops.sort_unstable();
                    ops.dedup();
                    for op in ops {
                        tries[trie_index(op)].insert(&levels, index);
                    }
                }
                Err(m) => err(format!("{at}/topics/{t}"), m),
            }
        }
        let clients = r
            .clients
            .as_ref()
            .map(|c| Patterns::compile(c, &format!("{at}/clients"), &mut pattern_diags));
        rules.push(Rule {
            name: r.name.as_str().into(),
            allow: r.action == PolicyAction::Allow,
            clients,
        });
    }
    for trie in &mut tries {
        trie.finish(&|r| {
            rules
                .get(r as usize)
                .filter(|rule: &&Rule| !rule.allow)
                .map(|rule| rule.clients.is_none())
        });
    }
    let mut limit_names = HashSet::new();
    let mut limiters = Vec::new();
    for (i, l) in ir.rate_limits.iter().enumerate().take(MAX_RATE_LIMITS) {
        if l.requests == 0 || l.period_ms == 0 || l.burst == 0 {
            err(
                format!("/rateLimits/{i}"),
                "requests, periodMs and burst must be positive".into(),
            );
            continue;
        }
        if l.name.is_empty() || !limit_names.insert(l.name.as_str()) {
            err(
                format!("/rateLimits/{i}/name"),
                "name empty or not unique".into(),
            );
            continue;
        }
        limiters.push((
            l.key,
            LocalLimiter::new(&l.limiter_rule(), DEFAULT_MAX_KEYS),
        ));
    }
    let c = &ir.clients;
    let allow_ids = Patterns::compile(&c.allow_ids, "/clients/allowIds", &mut pattern_diags);
    let deny_ids = Patterns::compile(&c.deny_ids, "/clients/denyIds", &mut pattern_diags);
    let allow_usernames = Patterns::compile(
        &c.allow_usernames,
        "/clients/allowUsernames",
        &mut pattern_diags,
    );
    let deny_usernames = Patterns::compile(
        &c.deny_usernames,
        "/clients/denyUsernames",
        &mut pattern_diags,
    );
    diags.extend(pattern_diags);
    if !diags.is_empty() {
        return Err(diags);
    }
    Ok(CompiledMqttPolicy {
        default_allow: ir.default == PolicyAction::Allow,
        allow_ids,
        deny_ids,
        allow_usernames,
        deny_usernames,
        rules,
        tries,
        max_qos: ir.max_qos,
        allow_retain: ir.allow_retain,
        limiters,
        audit_allows: ir.audit.allows,
        sample_permille: ir.audit.sample_permille,
        audit_counter: AtomicU64::new(0),
    })
}

/// Collects the lowest-numbered deny rule and whether an allow rule applies.
struct Acc<'p> {
    rules: &'p [Rule],
    client_id: Option<&'p str>,
    deny: Option<u32>,
    allow: bool,
    take_allow: bool,
    take_deny: bool,
}

impl Visit for Acc<'_> {
    fn deny_bound(&self) -> u32 {
        if self.take_deny {
            self.deny.unwrap_or(u32::MAX)
        } else {
            0
        }
    }

    fn deny_open(&mut self, rule: u32) {
        if self.take_deny && self.deny.is_none_or(|d| rule < d) {
            self.deny = Some(rule);
        }
    }

    fn rules(&mut self, found: &[u32], deny_only: bool) {
        for &i in found {
            let Some(rule) = self.rules.get(i as usize) else {
                continue;
            };
            if rule.allow {
                if self.take_allow && !deny_only && !self.allow && rule.applies(self.client_id) {
                    self.allow = true;
                }
            } else if self.take_deny
                && self.deny.is_none_or(|d| i < d)
                && rule.applies(self.client_id)
            {
                self.deny = Some(i);
            }
        }
    }
}

/// The rate-limit key of a client id: tag `m`, then `=` and the id, or `?` without one.
fn client_key(client_id: Option<&str>) -> LimitKey {
    let mut out = Vec::with_capacity(2 + client_id.map_or(0, str::len));
    out.push(b'm');
    match client_id {
        Some(c) => {
            out.push(b'=');
            out.extend_from_slice(c.as_bytes());
        }
        None => out.push(b'?'),
    }
    LimitKey(bytes::Bytes::from(out))
}

impl CompiledMqttPolicy {
    fn client_allowed(&self, client_id: Option<&str>, username: Option<&str>) -> bool {
        let id_ok = match client_id {
            Some(c) => {
                !self.deny_ids.matches(c)
                    && (self.allow_ids.is_empty() || self.allow_ids.matches(c))
            }
            None => self.allow_ids.is_empty(),
        };
        let user_ok = match username {
            Some(u) => {
                !self.deny_usernames.matches(u)
                    && (self.allow_usernames.is_empty() || self.allow_usernames.matches(u))
            }
            None => self.allow_usernames.is_empty(),
        };
        id_ok && user_ok
    }

    /// Counts one PUBLISH against each limit in order; the first limit that refuses decides.
    /// `now_ms` is a monotonic millisecond clock; the limiter tables run on it.
    fn rate_limited(&self, conn: &ConnCtx<'_>, now_ms: u64) -> Option<u64> {
        let now = now_ms.saturating_mul(1_000_000);
        for (key, limiter) in &self.limiters {
            let k = match key {
                MqttRateKey::ClientId => client_key(conn.client_id),
                MqttRateKey::SourceIp => LimitKey::client_ip(conn.source),
            };
            if let LimitOutcome::Limited { retry_after, .. } = limiter.check_at(&k, now) {
                let ms = retry_after.as_nanos().div_ceil(1_000_000);
                return Some(u64::try_from(ms).unwrap_or(u64::MAX).max(1));
            }
        }
        None
    }

    /// Whether an allowed decision is audited (`audit.allows`, sampled per mille).
    fn sample_allow(&self) -> bool {
        if !self.audit_allows || self.sample_permille == 0 {
            return false;
        }
        let n = self.audit_counter.fetch_add(1, Ordering::Relaxed);
        n % 1000 < u64::from(self.sample_permille)
    }

    /// Deny-overrides: any matching deny rule denies; else any matching allow rule allows; else `default`.
    ///
    /// PUBLISH, DELIVER and WILL match the topic name against the rule filters (MQTT §4.7).
    /// SUBSCRIBE takes the filter without its `$share/{name}/` prefix: an allow rule applies
    /// when its filter covers every topic the subscription can receive, a deny rule when its
    /// filter shares any topic with it. Deliveries are judged one by one as well, so an allowed
    /// wide subscription still receives only what the DELIVER rules allow.
    pub fn decide(&self, conn: &ConnCtx<'_>, msg: &MessageCtx<'_>, now_ms: u64) -> Decision {
        if !self.client_allowed(conn.client_id, conn.username) {
            let reason = DenyReason::ClientNotAllowed;
            return match msg.op {
                Operation::Connect => Decision::Deny { rule: None, reason },
                _ => Decision::CloseSession { reason },
            };
        }
        let topic_op = match msg.op {
            Operation::Connect => return Decision::Allow,
            Operation::Publish => TopicOperation::Publish,
            Operation::Deliver => TopicOperation::Deliver,
            Operation::Subscribe => TopicOperation::Subscribe,
            Operation::Will => TopicOperation::Will,
        };
        if msg.qos > self.max_qos {
            return Decision::Deny {
                rule: None,
                reason: DenyReason::QosTooHigh,
            };
        }
        if msg.retain
            && !self.allow_retain
            && matches!(msg.op, Operation::Publish | Operation::Will)
        {
            return Decision::Deny {
                rule: None,
                reason: DenyReason::RetainNotAllowed,
            };
        }
        if msg.op == Operation::Publish
            && let Some(retry_after_ms) = self.rate_limited(conn, now_ms)
        {
            return Decision::RateLimited { retry_after_ms };
        }
        let ids = Ids {
            client: Var::of(conn.client_id),
            user: Var::of(conn.username),
        };
        let trie = &self.tries[trie_index(topic_op)];
        let mut acc = Acc {
            rules: &self.rules,
            client_id: conn.client_id,
            deny: None,
            allow: false,
            take_allow: true,
            take_deny: true,
        };
        if msg.op == Operation::Subscribe {
            acc.take_allow = false;
            trie.overlap(msg.topic, ids, &mut acc);
            if acc.deny.is_none() {
                acc.take_allow = true;
                acc.take_deny = false;
                trie.subset(msg.topic, ids, &mut acc);
            }
        } else {
            trie.name(msg.topic, ids, &mut acc);
        }
        if let Some(i) = acc.deny {
            return Decision::Deny {
                rule: Some(Arc::clone(&self.rules[i as usize].name)),
                reason: DenyReason::TopicNotAllowed,
            };
        }
        if acc.allow || self.default_allow {
            Decision::Allow
        } else {
            Decision::Deny {
                rule: None,
                reason: DenyReason::Default,
            }
        }
    }
}

impl GatewaySnapshot {
    /// The single per-message entry point (GW-1). Looks up the route and its policy in *this*
    /// snapshot, applies the listener mode, and returns `CloseSession{RouteGone}` when the
    /// route is no longer present.
    ///
    /// The route is gone when its id is not in this snapshot or it no longer attaches to the
    /// connection's listener, and when that listener is not in this snapshot. `RouteGone` is
    /// enforced in every mode; policy decisions are enforced only under `ENFORCE`. A route
    /// without protocol inspection allows; one that inspects MQTT but has no compiled policy
    /// denies. Every decision but `Allow` is audited, and allows as the policy's audit setting
    /// samples them.
    pub fn decide(&self, conn: &ConnCtx<'_>, msg: &MessageCtx<'_>, now_ms: u64) -> Outcome {
        let gone = Outcome {
            decision: Decision::CloseSession {
                reason: DenyReason::RouteGone,
            },
            enforced: true,
            audit: true,
        };
        let Some(route) = self.route(conn.route) else {
            return gone;
        };
        if !route.ir.listeners.contains(&conn.listener) {
            return gone;
        }
        let Some(listener) = self.listener(conn.listener) else {
            return gone;
        };
        let policy = route.policy.as_deref();
        let decision = match (&route.ir.protocol, policy) {
            (None, _) => Decision::Allow,
            (Some(_), Some(p)) => p.decide(conn, msg, now_ms),
            (Some(_), None) => Decision::Deny {
                rule: None,
                reason: DenyReason::Default,
            },
        };
        let audit = match decision {
            Decision::Allow => policy.is_some_and(CompiledMqttPolicy::sample_allow),
            _ => true,
        };
        Outcome {
            decision,
            enforced: listener.ir.current_mode() == ListenerMode::Enforce,
            audit,
        }
    }
}

#[cfg(test)]
mod bench;
#[cfg(test)]
mod tests;
