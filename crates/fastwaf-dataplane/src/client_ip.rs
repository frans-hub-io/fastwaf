//! Client address resolution behind proxies (contract §7.9).
//!
//! The gateway reports one address for the connection it received (the peer): ext_proc and
//! ext_authz `source.address`, which Envoy already rewrites with its own client IP detection
//! (EG `ClientTrafficPolicy.clientIPDetection`, kgateway `xffNumTrustedHops` / `xffTrustedCIDRs`,
//! Istio `numTrustedProxies`, PROXY protocol); forward-auth: the last `X-Forwarded-For` entry,
//! which Traefik (`trustForwardHeader: false`) sets to its direct peer. By default that peer is
//! the client: headers the client may have written are never trusted. With `clientIp`
//! (`trustedProxies`, `trustedHops`, `header`) the [`ClientIpResolver`] walks the forwarding
//! chain from the right and stops at the first hop that is not a trusted proxy:
//!
//! 1. ext_proc/ext_authz: when `X-Forwarded-For` is present and its last entry differs from the
//!    peer, the gateway replaced the address itself; the peer is used (`gateway`). A loopback
//!    peer is the exception: Envoy then appends its own host address instead of the peer, so
//!    the last entry stands for the peer.
//! 2. A hop is trusted when it is inside `trustedProxies`, or among the last `trustedHops` hops
//!    counting the peer as the first; with both set it must satisfy both.
//! 3. `xForwardedFor` / `forwarded`: chain = the header's addresses in order, without a last
//!    entry equal to the peer (the gateway appended it), then the peer. Starting at the peer,
//!    move left while the current hop is trusted. An entry that is not an address stops the
//!    walk at the hop to its right. Source `xff[n]` / `forwarded[n]` (n hops moved), or `peer`.
//! 4. `xRealIp` / `custom`: one address, used only when the peer is trusted.
//! 5. Otherwise the peer (`proxy-protocol` when the gateway is declared to receive it).
//!
//! The resolved address feeds `RequestHead::client_ip`, so rate limits, static CIDR rules, the
//! rules target `client.ip`, the audit event and exporters all see the same address.
//!
//! [`ClientIpStats`] keeps per-binding counts over about ten minutes for the controller's
//! shared-peer warning, sent in every `Pong` of the snapshot stream.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use fastwaf_core::{ClientIpSource, GatewayKind, HeaderList};
use fastwaf_snapshot::proto::ClientIpObservation;
use ipnet::IpNet;

use crate::config::{ClientIpConfig, ClientIpRule, ForwardHeader};

/// Most chain entries read from one request (the rightmost ones).
pub const MAX_CHAIN: usize = 32;
/// Largest number of bindings tracked per pod; the rest count under binding "".
pub const MAX_TRACKED_BINDINGS: usize = 256;
/// Length of one observation bucket; a report covers the current and the previous bucket.
pub const BUCKET: Duration = Duration::from_secs(300);

/// Headers that carry forwarding information (for the shared-peer signal).
const FORWARDING_HEADERS: [&str; 4] = [
    "forwarded",
    "x-real-ip",
    "cf-connecting-ip",
    "true-client-ip",
];

/// Request headers as the resolver reads them (names lowercase).
pub trait HeaderSource {
    /// Every value of `name`, in order.
    fn values(&self, name: &str) -> Vec<&[u8]>;
}

impl HeaderSource for HeaderList {
    fn values(&self, name: &str) -> Vec<&[u8]> {
        self.iter()
            .filter(|p| p.name.eq_ignore_ascii_case(name.as_bytes()))
            .map(|p| &p.value[..])
            .collect()
    }
}

impl HeaderSource for http::HeaderMap {
    fn values(&self, name: &str) -> Vec<&[u8]> {
        self.get_all(name)
            .iter()
            .map(http::HeaderValue::as_bytes)
            .collect()
    }
}

/// The resolved client address of one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    /// The client address (`None` without a peer).
    pub ip: Option<IpAddr>,
    /// Where it came from (`None` without a peer).
    pub source: Option<ClientIpSource>,
    /// The peer is private and the request carries forwarding headers FastWAF did not use.
    pub shared_peer: bool,
}

/// Where the peer address comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerKind {
    /// Envoy's `source.address` (ext_proc, ext_authz): Envoy may have replaced it already.
    Envoy,
    /// The last `X-Forwarded-For` entry of a forward-auth call.
    ForwardAuth,
}

#[derive(Clone, Debug)]
struct Rule {
    trusted: Vec<IpNet>,
    hops: u8,
    header: ForwardHeader,
    header_name: Arc<str>,
    proxy_protocol: bool,
}

impl Rule {
    fn from_config(r: &ClientIpRule) -> Self {
        let header_name: Arc<str> = match r.header {
            ForwardHeader::XForwardedFor => "x-forwarded-for".into(),
            ForwardHeader::Forwarded => "forwarded".into(),
            ForwardHeader::XRealIp => "x-real-ip".into(),
            ForwardHeader::Custom => r.custom_header.to_ascii_lowercase().into(),
        };
        Rule {
            trusted: r.trusted_networks(),
            hops: r.trusted_hops,
            header: r.header,
            header_name,
            proxy_protocol: r.proxy_protocol,
        }
    }

    /// Whether the hop `ip` at position `pos` from the right (the peer is 1) is trusted.
    fn trusted(&self, ip: IpAddr, pos: usize) -> bool {
        let by_cidr =
            (!self.trusted.is_empty()).then(|| self.trusted.iter().any(|n| n.contains(&ip)));
        let by_hops = (self.hops > 0).then(|| pos <= usize::from(self.hops));
        match (by_cidr, by_hops) {
            (None, None) => false,
            (Some(c), None) => c,
            (None, Some(h)) => h,
            (Some(c), Some(h)) => c && h,
        }
    }

    fn peer_source(&self) -> ClientIpSource {
        if self.proxy_protocol {
            ClientIpSource::ProxyProtocol
        } else {
            ClientIpSource::Peer
        }
    }
}

/// Resolves client addresses with the `clientIp` configuration. The rules can be replaced
/// while requests are served ([`ClientIpResolver::replace`]).
#[derive(Debug)]
pub struct ClientIpResolver {
    rules: ArcSwap<Rules>,
}

#[derive(Debug)]
struct Rules {
    default: Rule,
    per_kind: Vec<(GatewayKind, Rule)>,
    /// Istio Gateways by namespace and name.
    istio: HashMap<(String, String), Rule>,
}

/// Parses one chain entry: an IPv4 or IPv6 address, optionally with a port (`ip:port`,
/// `[v6]:port`, `[v6]`), surrounding spaces ignored. IPv4-mapped IPv6 becomes IPv4.
pub fn parse_hop(s: &[u8]) -> Option<IpAddr> {
    let s = std::str::from_utf8(s).ok()?.trim();
    let s = s
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(s);
    let ip = s
        .parse::<IpAddr>()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
        .or_else(|| {
            s.strip_prefix('[')
                .and_then(|x| x.strip_suffix(']'))
                .and_then(|x| x.parse::<IpAddr>().ok())
        })?;
    Some(ip.to_canonical())
}

fn xff_entries(headers: &dyn HeaderSource) -> Vec<Option<IpAddr>> {
    headers
        .values("x-forwarded-for")
        .into_iter()
        .flat_map(|v| v.split(|c| *c == b','))
        .filter(|e| !e.trim_ascii().is_empty())
        .map(parse_hop)
        .collect()
}

/// Splits on `sep` outside quoted strings (RFC 7230 `quoted-string`, with `\` quoted pairs).
/// A value whose quote is still open at the end is not valid; it is split on every `sep`, so
/// the elements after the broken one keep their own boundaries.
fn split_unquoted(v: &[u8], sep: u8) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    for (i, c) in v.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match *c {
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            c if c == sep && !quoted => {
                out.push(&v[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if quoted || escaped {
        return v.split(|c| *c == sep).collect();
    }
    out.push(&v[start..]);
    out
}

/// The `for=` addresses of every `Forwarded` element (RFC 7239), in order; an element without
/// `for=` or with an obfuscated or unknown value gives `None`.
pub fn forwarded_entries(headers: &dyn HeaderSource) -> Vec<Option<IpAddr>> {
    headers
        .values("forwarded")
        .into_iter()
        .flat_map(|v| split_unquoted(v, b','))
        .filter(|e| !e.trim_ascii().is_empty())
        .map(|element| {
            split_unquoted(element, b';').into_iter().find_map(|pair| {
                let pair = pair.trim_ascii();
                let (k, v) = pair.split_at(pair.iter().position(|c| *c == b'=')?);
                k.trim_ascii()
                    .eq_ignore_ascii_case(b"for")
                    .then(|| parse_hop(&v[1..]))
                    .flatten()
            })
        })
        .collect()
}

/// RFC 1918, CGNAT, loopback, link-local and unique-local addresses.
pub fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

impl Rules {
    fn from_config(cfg: &ClientIpConfig) -> Self {
        Rules {
            default: Rule::from_config(&cfg.default),
            per_kind: cfg
                .gateways
                .iter()
                .map(|(k, r)| (*k, Rule::from_config(r)))
                .collect(),
            istio: cfg
                .istio_gateways
                .iter()
                .map(|g| {
                    (
                        (g.namespace.clone(), g.name.clone()),
                        Rule::from_config(&g.rule),
                    )
                })
                .collect(),
        }
    }

    fn rule(&self, kind: GatewayKind, gateway: Option<&(String, String)>) -> &Rule {
        if kind == GatewayKind::Istio
            && let Some(rule) = gateway.and_then(|g| self.istio.get(g))
        {
            return rule;
        }
        self.per_kind
            .iter()
            .find(|(k, _)| *k == kind)
            .map_or(&self.default, |(_, r)| r)
    }
}

impl ClientIpResolver {
    /// Builds the resolver from a validated configuration.
    pub fn from_config(cfg: &ClientIpConfig) -> Self {
        ClientIpResolver {
            rules: ArcSwap::from_pointee(Rules::from_config(cfg)),
        }
    }

    /// Replaces the rules with those of a validated configuration.
    pub fn replace(&self, cfg: &ClientIpConfig) {
        self.rules.store(Arc::new(Rules::from_config(cfg)));
    }

    /// Resolves the client address of one request that came through a Gateway of `kind`.
    pub fn resolve(
        &self,
        kind: GatewayKind,
        peer_kind: PeerKind,
        peer: Option<IpAddr>,
        headers: &dyn HeaderSource,
    ) -> Resolution {
        self.resolve_at(kind, None, peer_kind, peer, headers)
    }

    /// [`Self::resolve`] with the namespace and name of the Gateway, when the gateway's data
    /// proves them.
    pub fn resolve_at(
        &self,
        kind: GatewayKind,
        gateway: Option<&(String, String)>,
        peer_kind: PeerKind,
        peer: Option<IpAddr>,
        headers: &dyn HeaderSource,
    ) -> Resolution {
        let Some(peer) = peer.map(|p| p.to_canonical()) else {
            return Resolution {
                ip: None,
                source: None,
                shared_peer: false,
            };
        };
        let rules = self.rules.load();
        let rule = rules.rule(kind, gateway);
        let mut xff = xff_entries(headers);
        if peer_kind == PeerKind::Envoy && !xff.is_empty() {
            if peer.is_loopback() {
                // Envoy appends its host address, not a loopback peer: that entry is the peer.
                xff.pop();
            } else if xff.last() != Some(&Some(peer)) {
                return Resolution {
                    ip: Some(peer),
                    source: Some(ClientIpSource::Gateway),
                    shared_peer: false,
                };
            }
        }
        let (ip, source) = match rule.header {
            ForwardHeader::XForwardedFor => {
                walk(rule, peer, xff.clone(), ClientIpSource::XForwardedFor)
            }
            ForwardHeader::Forwarded => walk(
                rule,
                peer,
                forwarded_entries(headers),
                ClientIpSource::Forwarded,
            ),
            ForwardHeader::XRealIp | ForwardHeader::Custom => {
                let values = headers.values(&rule.header_name);
                match (rule.trusted(peer, 1), values.as_slice()) {
                    (true, [one]) => match parse_hop(one) {
                        Some(ip) => (ip, ClientIpSource::Header(Arc::clone(&rule.header_name))),
                        None => (peer, rule.peer_source()),
                    },
                    _ => (peer, rule.peer_source()),
                }
            }
        };
        let used_header = !matches!(source, ClientIpSource::Peer | ClientIpSource::ProxyProtocol);
        let shared_peer = !used_header
            && is_private(peer)
            && (xff.iter().any(|e| *e != Some(peer))
                || FORWARDING_HEADERS
                    .iter()
                    .any(|h| !headers.values(h).is_empty()));
        Resolution {
            ip: Some(ip),
            source: Some(source),
            shared_peer,
        }
    }
}

/// Walks `entries` + the peer from the right (step 3 of the module docs).
fn walk(
    rule: &Rule,
    peer: IpAddr,
    mut entries: Vec<Option<IpAddr>>,
    label: fn(u8) -> ClientIpSource,
) -> (IpAddr, ClientIpSource) {
    if entries.last() == Some(&Some(peer)) {
        entries.pop();
    }
    if entries.len() > MAX_CHAIN {
        entries.drain(..entries.len() - MAX_CHAIN);
    }
    entries.push(Some(peer));
    let n = entries.len();
    let mut idx = n - 1;
    let mut current = peer;
    while idx > 0 && rule.trusted(current, n - idx) {
        match entries[idx - 1] {
            Some(ip) => {
                idx -= 1;
                current = ip;
            }
            None => break,
        }
    }
    let moved = n - 1 - idx;
    if moved == 0 {
        (peer, rule.peer_source())
    } else {
        (current, label(u8::try_from(moved).unwrap_or(u8::MAX)))
    }
}

#[derive(Clone, Debug)]
struct Counts {
    gateway: GatewayKind,
    binding: String,
    /// `[requests, shared_peer]` of the previous and the current bucket.
    previous: [u64; 2],
    current: [u64; 2],
}

#[derive(Debug)]
struct StatsInner {
    started: Instant,
    entries: HashMap<u64, Counts>,
}

/// Per-binding request and shared-peer counts over about ten minutes (two buckets of
/// [`BUCKET`]), reported to the controller in every `Pong`.
#[derive(Debug)]
pub struct ClientIpStats {
    inner: Mutex<StatsInner>,
}

impl Default for ClientIpStats {
    fn default() -> Self {
        ClientIpStats {
            inner: Mutex::new(StatsInner {
                started: Instant::now(),
                entries: HashMap::new(),
            }),
        }
    }
}

fn key(gateway: GatewayKind, binding: &str) -> u64 {
    let mut h = DefaultHasher::new();
    gateway.hash(&mut h);
    binding.hash(&mut h);
    h.finish()
}

impl StatsInner {
    fn rotate(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.started);
        if elapsed < BUCKET {
            return;
        }
        let two = elapsed >= BUCKET * 2;
        self.entries.retain(|_, c| {
            c.previous = if two { [0, 0] } else { c.current };
            c.current = [0, 0];
            c.previous != [0, 0]
        });
        self.started = now;
    }
}

impl ClientIpStats {
    /// Counts one request on `binding` (the audit binding reference; `None` = unmapped).
    pub fn record(&self, gateway: GatewayKind, binding: Option<&str>, shared_peer: bool) {
        self.record_at(gateway, binding, shared_peer, Instant::now());
    }

    fn record_at(
        &self,
        gateway: GatewayKind,
        binding: Option<&str>,
        shared_peer: bool,
        now: Instant,
    ) {
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        g.rotate(now);
        let mut binding = binding.unwrap_or("");
        let mut k = key(gateway, binding);
        if !g.entries.contains_key(&k) && g.entries.len() >= MAX_TRACKED_BINDINGS {
            binding = "";
            k = key(gateway, binding);
        }
        let c = g.entries.entry(k).or_insert_with(|| Counts {
            gateway,
            binding: binding.to_owned(),
            previous: [0, 0],
            current: [0, 0],
        });
        c.current[0] += 1;
        if shared_peer {
            c.current[1] += 1;
        }
    }

    /// The observation window per binding, for a `Pong`.
    pub fn report(&self) -> Vec<ClientIpObservation> {
        self.report_at(Instant::now())
    }

    fn report_at(&self, now: Instant) -> Vec<ClientIpObservation> {
        let Ok(mut g) = self.inner.lock() else {
            return Vec::new();
        };
        g.rotate(now);
        let mut out: Vec<ClientIpObservation> = g
            .entries
            .values()
            .map(|c| ClientIpObservation {
                gateway: c.gateway.as_str().to_owned(),
                binding: c.binding.clone(),
                requests: c.previous[0] + c.current[0],
                shared_peer: c.previous[1] + c.current[1],
            })
            .filter(|o| o.requests > 0)
            .collect();
        out.sort_by(|a, b| (&a.gateway, &a.binding).cmp(&(&b.gateway, &b.binding)));
        out
    }
}

#[cfg(test)]
mod tests;
