//! The per-connection session: what the host judges and what it writes.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};

use crate::codec::{Decoded, Decoder};
use crate::encode::encode;
use crate::error::{MqttError, connack_refusal, disconnect_v5, rc};
use crate::packet::{
    ConnAck, Connect, Frame, Packet, Properties, PubResp, Publish, SubAck, Subscribe,
};
use crate::topic::effective_filter;
use crate::types::{Direction, Limits, MqttStr, QoS, Version};

/// What the host must judge. Topics are alias-resolved; filters are judged one by one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject<'a> {
    /// A CONNECT (judged once, before it is forwarded).
    Connect {
        /// Client Identifier.
        client_id: &'a str,
        /// User Name.
        username: Option<&'a str>,
        /// Protocol version.
        version: Version,
        /// Clean Start.
        clean_start: bool,
        /// Keep Alive in seconds.
        keep_alive: u16,
        /// The Will, judged with the CONNECT.
        will: Option<WillView<'a>>,
    },
    /// A PUBLISH in either direction (`ServerToClient` is a delivery).
    Publish {
        /// Direction.
        dir: Direction,
        /// Topic name, alias-resolved.
        topic: &'a str,
        /// QoS.
        qos: QoS,
        /// RETAIN flag.
        retain: bool,
        /// Payload length in bytes.
        payload_len: usize,
    },
    /// One filter of a SUBSCRIBE.
    Subscribe {
        /// Topic filter.
        filter: &'a str,
        /// Requested maximum QoS.
        qos: QoS,
    },
}

/// The Will of a CONNECT, as judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WillView<'a> {
    /// Will Topic.
    pub topic: &'a str,
    /// Will QoS.
    pub qos: QoS,
    /// Will Retain.
    pub retain: bool,
    /// Will Payload length in bytes.
    pub payload_len: usize,
}

/// The host's answer for one subject.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Forward.
    Allow,
    /// Refuse this subject with the QoS-consistent deny of the behaviour table.
    Deny,
    /// Identity revoked: end the session (v5 DISCONNECT 0x87).
    Close,
}

/// The host's policy hook.
pub trait Judge {
    /// Called synchronously; the proxy loads the current snapshot inside (GW-1).
    fn judge(&mut self, session: &SessionView<'_>, subject: &Subject<'_>) -> Verdict;
}

/// What the session knows about its client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionView<'a> {
    /// Protocol version, once CONNECT was accepted.
    pub version: Option<Version>,
    /// Client Identifier, once CONNECT was accepted.
    pub client_id: Option<&'a str>,
    /// User Name, once CONNECT was accepted.
    pub username: Option<&'a str>,
    /// True after the broker's CONNACK success.
    pub authenticated: bool,
}

/// Why the session ends a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// The client sent DISCONNECT.
    ClientDisconnect,
    /// The broker sent DISCONNECT, or refused the CONNECT.
    ServerDisconnect,
    /// CONNECT or Will denied by policy.
    Denied,
    /// `Verdict::Close`: the identity is no longer allowed.
    Revoked,
    /// A denied QoS 1 or 2 PUBLISH under MQTT 3.1.1 (no negative acknowledgement exists).
    DeniedNoNack,
    /// A codec or session error ([`MqttError`]).
    Protocol,
    /// Connect timeout or keep-alive expiry.
    Timeout,
    /// Staged drain ([`Session::goodbye`]).
    Drain,
}

impl CloseReason {
    /// Metric label, from a static set.
    pub fn label(self) -> &'static str {
        match self {
            CloseReason::ClientDisconnect => "client",
            CloseReason::ServerDisconnect => "server",
            CloseReason::Denied => "denied",
            CloseReason::Revoked => "revoked",
            CloseReason::DeniedNoNack => "denied_no_nack",
            CloseReason::Protocol => "protocol",
            CloseReason::Timeout => "timeout",
            CloseReason::Drain => "drain",
        }
    }
}

/// One thing for the host to do, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Write these bytes to the broker.
    ToServer(bytes::Bytes),
    /// Write these bytes to the client.
    ToClient(bytes::Bytes),
    /// Write `to_client` (if any), then close both sides.
    Close {
        /// Last frame for the client (MQTT 5 DISCONNECT or CONNACK).
        to_client: Option<bytes::Bytes>,
        /// Why.
        reason: CloseReason,
    },
}

/// The actions of one call. A `Vec`, so the crate keeps only `bytes` and `thiserror` as
/// dependencies (GW-6).
pub type Actions = Vec<Action>;
/// Where the session is in the connection's life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Waiting for the client's CONNECT.
    AwaitConnect,
    /// CONNECT forwarded; waiting for the broker's CONNACK (GW-7: client packets other than
    /// AUTH are held until it, within the pre-CONNACK caps).
    AwaitConnAck,
    /// CONNACK success forwarded.
    Active,
    /// Closed, by an error, a close action, a deadline or the drain.
    Closed,
}

/// One topic alias mapping (MQTT 5 §3.3.2.3.4) and whether the receiving peer has it.
#[derive(Debug)]
struct AliasSlot {
    topic: String,
    peer_knows: bool,
}

/// The topic aliases of one direction. `max` is the Topic Alias Maximum the receiver announced,
/// as the session clamped it (at most `Limits::max_topic_aliases`).
#[derive(Debug, Default)]
struct Aliases {
    max: u16,
    slots: Vec<Option<AliasSlot>>,
}

/// How a PUBLISH uses a topic alias.
#[derive(Debug)]
enum AliasUse {
    /// No alias.
    None,
    /// Topic and alias: the PUBLISH sets the mapping.
    Set(u16),
    /// Alias only: the topic comes from the table.
    Use {
        alias: u16,
        topic: String,
        known: bool,
    },
}

impl Aliases {
    /// Resolves the alias of `p` (v5 §3.3.2.3.4): 0 and values above the maximum are invalid
    /// [MQTT-3.3.2-8], [MQTT-3.3.2-9], [MQTT-3.3.2-10]; an alias without a mapping is a Protocol
    /// Error.
    fn resolve(&mut self, p: &Publish) -> Result<AliasUse, MqttError> {
        let Some(alias) = p.properties.topic_alias else {
            return Ok(AliasUse::None);
        };
        if alias == 0 || alias > self.max {
            return Err(MqttError::TopicAlias);
        }
        let i = usize::from(alias - 1);
        if !p.topic.as_str().is_empty() {
            if self.slots.len() <= i {
                self.slots.resize_with(i + 1, || None);
            }
            self.slots[i] = Some(AliasSlot {
                topic: p.topic.as_str().to_owned(),
                peer_knows: false,
            });
            return Ok(AliasUse::Set(alias));
        }
        match self.slots.get(i).and_then(Option::as_ref) {
            Some(s) => Ok(AliasUse::Use {
                alias,
                topic: s.topic.clone(),
                known: s.peer_knows,
            }),
            None => Err(MqttError::Protocol("topic alias without a mapping")),
        }
    }

    fn mark_known(&mut self, alias: u16) {
        if let Some(Some(s)) = self.slots.get_mut(usize::from(alias - 1)) {
            s.peer_knows = true;
        }
    }
}

/// A forwarded SUBSCRIBE waiting for its SUBACK.
#[derive(Debug)]
struct PendingSub {
    packet_id: u16,
    total: u16,
    /// Positions of the filters the session refused, ascending.
    denied: Vec<u16>,
}

/// The per-connection MQTT state machine.
///
/// The host decodes frames with [`Session::decoder`], passes each one to [`Session::process`]
/// and writes the returned [`Action`]s in order. Bytes the session returns are either the
/// `raw` bytes of a frame it accepted or a whole frame it encoded itself (GW-4).
#[derive(Debug)]
pub struct Session {
    limits: Limits,
    client: Decoder,
    server: Decoder,
    phase: Phase,
    version: Option<Version>,
    authenticated: bool,
    client_id: Option<String>,
    username: Option<String>,
    auth_method: bool,
    auth_steps: u8,
    keep_alive: u16,
    connect_forwarded: bool,
    deadline: Instant,
    last_client: Instant,
    aliases_in: Aliases,
    aliases_out: Aliases,
    pending_subs: Vec<PendingSub>,
    denied_qos2_out: Vec<u16>,
    denied_qos2_in: VecDeque<u16>,
    held: VecDeque<BytesMut>,
    held_bytes: usize,
}

fn rewrite(packet: &Packet, v: Version) -> Result<Bytes, MqttError> {
    let mut out = BytesMut::new();
    encode(packet, v, &mut out)?;
    Ok(out.freeze())
}

fn pub_resp(packet_id: u16, reason_code: u8) -> PubResp {
    PubResp {
        packet_id,
        reason_code,
        properties: Properties::default(),
    }
}

/// Clamps the client's CONNECT properties to `limits`: Maximum Packet Size (so the broker never
/// sends a frame above the decoder cap, v5 §3.1.2.11.4), Topic Alias Maximum and Receive
/// Maximum (so the broker never has more QoS 1 and 2 deliveries in flight than the session
/// tracks). Returns whether anything changed.
fn clamp_connect(p: &mut Properties, limits: &Limits) -> bool {
    let mut changed = clamp_common(p, limits);
    if let Some(t) = p.topic_alias_maximum
        && t > limits.max_topic_aliases
    {
        p.topic_alias_maximum = Some(limits.max_topic_aliases);
        changed = true;
    }
    changed
}

/// Clamps the broker's CONNACK properties: Maximum Packet Size, Receive Maximum and Topic Alias
/// Maximum (v5 §3.2.2.3).
fn clamp_connack(p: &mut Properties, limits: &Limits) -> bool {
    clamp_connect(p, limits)
}

fn clamp_common(p: &mut Properties, limits: &Limits) -> bool {
    let mut changed = false;
    let mps = p
        .maximum_packet_size
        .map_or(limits.max_packet, |m| m.min(limits.max_packet));
    if p.maximum_packet_size != Some(mps) {
        p.maximum_packet_size = Some(mps);
        changed = true;
    }
    let rm = p
        .receive_maximum
        .unwrap_or(u16::MAX)
        .min(limits.max_inflight);
    if p.receive_maximum.unwrap_or(u16::MAX) != rm {
        p.receive_maximum = Some(rm);
        changed = true;
    }
    changed
}

/// Forwards an accepted PUBLISH. When it uses an alias the receiver does not have (the PUBLISH
/// that set it was refused), the session rewrites it with the topic name, which sets the alias
/// at the receiver again.
fn forward_publish(
    p: Publish,
    raw: Bytes,
    alias: AliasUse,
    table: &mut Aliases,
    v: Version,
) -> Result<Bytes, MqttError> {
    match alias {
        AliasUse::None => Ok(raw),
        AliasUse::Set(a) => {
            table.mark_known(a);
            Ok(raw)
        }
        AliasUse::Use { known: true, .. } => Ok(raw),
        AliasUse::Use {
            alias,
            topic,
            known: false,
        } => {
            table.mark_known(alias);
            let p = Publish {
                topic: MqttStr::new(Bytes::from(topic))?,
                ..p
            };
            rewrite(&Packet::Publish(p), v)
        }
    }
}

impl Session {
    /// A session whose transport was established at `now`.
    pub fn new(limits: Limits, now: std::time::Instant) -> Self {
        Session {
            client: Decoder::new(Direction::ClientToServer, limits.clone()),
            server: Decoder::new(Direction::ServerToClient, limits.clone()),
            phase: Phase::AwaitConnect,
            version: None,
            authenticated: false,
            client_id: None,
            username: None,
            auth_method: false,
            auth_steps: 0,
            keep_alive: 0,
            connect_forwarded: false,
            deadline: now + Duration::from_millis(u64::from(limits.connect_timeout_ms)),
            last_client: now,
            aliases_in: Aliases::default(),
            aliases_out: Aliases::default(),
            pending_subs: Vec::new(),
            denied_qos2_out: Vec::new(),
            denied_qos2_in: VecDeque::new(),
            held: VecDeque::new(),
            held_bytes: 0,
            limits,
        }
    }

    /// The decoder for frames travelling in `dir`.
    pub fn decoder(&mut self, dir: Direction) -> &mut Decoder {
        match dir {
            Direction::ClientToServer => &mut self.client,
            Direction::ServerToClient => &mut self.server,
        }
    }

    /// Feeds one decoded frame. Returns what to write. Never returns bytes of a frame it did
    /// not accept. On Err the host sends `err.goodbye(version)` (if any) and closes both sides.
    pub fn process(
        &mut self,
        dir: Direction,
        frame: Frame,
        now: std::time::Instant,
        judge: &mut dyn Judge,
    ) -> Result<Actions, MqttError> {
        if self.is_closed() {
            self.close();
            return Err(MqttError::Protocol("frame after the session closed"));
        }
        let result = match dir {
            Direction::ClientToServer => {
                self.last_client = now;
                self.client_frame(frame, now, judge)
            }
            Direction::ServerToClient => self.server_frame(frame, now, judge),
        };
        match &result {
            Err(_) => self.close(),
            Ok(actions) if actions.iter().any(|a| matches!(a, Action::Close { .. })) => {
                self.close();
            }
            Ok(_) => {}
        }
        result
    }

    fn close(&mut self) {
        self.phase = Phase::Closed;
        self.held = VecDeque::new();
        self.held_bytes = 0;
    }

    /// Whether client packets after the CONNECT are held until the CONNACK: both caps are
    /// above 0 and the CONNECT carries no Authentication Method ([MQTT-4.12.0-6]).
    fn pipelining(&self) -> bool {
        self.limits.max_pre_connack_bytes > 0
            && self.limits.max_pre_connack_packets > 0
            && !self.auth_method
    }

    /// Holds a client packet that came after the CONNECT and before the CONNACK
    /// (MQTT 5 §3.1.4, MQTT 3.1.1 §3.1.4); over either cap the session ends with
    /// [`MqttError::Limit`] (CONNACK 0x97 for MQTT 5).
    fn hold(&mut self, raw: &Bytes) -> Result<Actions, MqttError> {
        if self.held.len() >= usize::from(self.limits.max_pre_connack_packets)
            || self.held_bytes + raw.len() > self.limits.max_pre_connack_bytes as usize
        {
            return Err(MqttError::Limit("packets before CONNACK"));
        }
        self.held.push_back(BytesMut::from(&raw[..]));
        self.held_bytes += raw.len();
        Ok(Vec::new())
    }

    /// Runs the held packets through the session in order, as if they had arrived right after
    /// the CONNACK. The first packet that closes the session or fails stops the replay; the
    /// packets after it are dropped (GW-4).
    fn replay(&mut self, now: Instant, judge: &mut dyn Judge, out: &mut Actions) {
        let held = std::mem::take(&mut self.held);
        self.held_bytes = 0;
        let v = self.v();
        for mut buf in held {
            let mut d = Decoder::new(Direction::ClientToServer, self.limits.clone());
            d.set_version(v);
            d.set_authenticated();
            let result = match d.decode(&mut buf) {
                Ok(Decoded::Frame(frame)) if buf.is_empty() => self.client_frame(frame, now, judge),
                Ok(_) => Err(MqttError::Malformed("held packet is not one frame")),
                Err(e) => Err(e),
            };
            match result {
                Ok(actions) => {
                    let closes = actions.iter().any(|a| matches!(a, Action::Close { .. }));
                    out.extend(actions);
                    if closes {
                        return;
                    }
                }
                Err(e) => {
                    out.push(Action::Close {
                        to_client: self.goodbye_for(&e),
                        reason: CloseReason::Protocol,
                    });
                    return;
                }
            }
        }
    }

    /// Bytes of the client packets held until the broker's CONNACK. Hosts count them in the
    /// connection's live accounting (GW-9); [`Session::state_bytes`] includes them.
    pub fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    fn v(&self) -> Version {
        self.version.unwrap_or(Version::V311)
    }

    fn client_frame(
        &mut self,
        frame: Frame,
        now: Instant,
        judge: &mut dyn Judge,
    ) -> Result<Actions, MqttError> {
        let Frame { packet, raw } = frame;
        match (self.phase, packet) {
            (Phase::AwaitConnect, Packet::Connect(c)) => self.on_connect(c, raw, now, judge),
            (Phase::AwaitConnAck | Phase::Active, Packet::Auth(_)) => {
                if !self.auth_method {
                    return Err(MqttError::Protocol(
                        "AUTH without an Authentication Method in CONNECT",
                    ));
                }
                if self.phase == Phase::AwaitConnAck {
                    self.auth_steps = self.auth_steps.saturating_add(1);
                    if self.auth_steps > self.limits.max_auth_steps {
                        return Err(MqttError::Limit("AUTH packets before CONNACK"));
                    }
                    self.deadline = now + self.connect_timeout();
                }
                Ok(vec![Action::ToServer(raw)])
            }
            (Phase::Active, Packet::Publish(p)) => self.on_publish(p, raw, judge),
            (Phase::Active, Packet::Subscribe(s)) => self.on_subscribe(s, raw, judge),
            (Phase::Active, Packet::PubRel(r)) => {
                match self.denied_qos2_in.iter().position(|id| *id == r.packet_id) {
                    Some(i) => {
                        self.denied_qos2_in.remove(i);
                        let comp = Packet::PubComp(pub_resp(r.packet_id, rc::PACKET_ID_NOT_FOUND));
                        Ok(vec![Action::ToClient(rewrite(&comp, self.v())?)])
                    }
                    None => Ok(vec![Action::ToServer(raw)]),
                }
            }
            (
                Phase::Active,
                Packet::Unsubscribe(_)
                | Packet::PubAck(_)
                | Packet::PubRec(_)
                | Packet::PubComp(_)
                | Packet::PingReq,
            ) => Ok(vec![Action::ToServer(raw)]),
            (Phase::Active, Packet::Disconnect(_)) => Ok(vec![
                Action::ToServer(raw),
                Action::Close {
                    to_client: None,
                    reason: CloseReason::ClientDisconnect,
                },
            ]),
            (Phase::AwaitConnAck, p) if self.pipelining() && !matches!(p, Packet::Connect(_)) => {
                self.hold(&raw)
            }
            _ => Err(MqttError::Protocol(
                "client packet not allowed in this state",
            )),
        }
    }

    fn server_frame(
        &mut self,
        frame: Frame,
        now: Instant,
        judge: &mut dyn Judge,
    ) -> Result<Actions, MqttError> {
        let Frame { packet, raw } = frame;
        match (self.phase, packet) {
            (Phase::AwaitConnAck, Packet::ConnAck(a)) => self.on_connack(a, raw, now, judge),
            (Phase::AwaitConnAck | Phase::Active, Packet::Auth(_)) => {
                Ok(vec![Action::ToClient(raw)])
            }
            (Phase::AwaitConnAck | Phase::Active, Packet::Disconnect(_)) => {
                Ok(vec![Action::Close {
                    to_client: Some(raw),
                    reason: CloseReason::ServerDisconnect,
                }])
            }
            (Phase::Active, Packet::Publish(p)) => self.on_deliver(p, raw, judge),
            (Phase::Active, Packet::PubRel(r)) => {
                match self
                    .denied_qos2_out
                    .iter()
                    .position(|id| *id == r.packet_id)
                {
                    Some(i) => {
                        self.denied_qos2_out.swap_remove(i);
                        let comp = Packet::PubComp(pub_resp(r.packet_id, rc::SUCCESS));
                        Ok(vec![Action::ToServer(rewrite(&comp, self.v())?)])
                    }
                    None => Ok(vec![Action::ToClient(raw)]),
                }
            }
            (Phase::Active, Packet::SubAck(s)) => self.on_suback(s, raw),
            (
                Phase::Active,
                Packet::UnsubAck(_)
                | Packet::PubAck(_)
                | Packet::PubRec(_)
                | Packet::PubComp(_)
                | Packet::PingResp,
            ) => Ok(vec![Action::ToClient(raw)]),
            _ => Err(MqttError::Protocol(
                "server packet not allowed in this state",
            )),
        }
    }

    fn connect_timeout(&self) -> Duration {
        Duration::from_millis(u64::from(self.limits.connect_timeout_ms))
    }

    /// CONNECT: judged once with its Will; refused with CONNACK 0x87 (MQTT 3.1.1 return code
    /// 5); MQTT 5 properties clamped.
    fn on_connect(
        &mut self,
        c: Connect,
        raw: Bytes,
        now: Instant,
        judge: &mut dyn Judge,
    ) -> Result<Actions, MqttError> {
        let v = c.version;
        self.version = Some(v);
        self.client.set_version(v);
        self.server.set_version(v);
        let will = c.will.as_ref().map(|w| WillView {
            topic: w.topic.as_str(),
            qos: w.qos,
            retain: w.retain,
            payload_len: w.payload.len(),
        });
        let subject = Subject::Connect {
            client_id: c.client_id.as_str(),
            username: c.username.as_ref().map(MqttStr::as_str),
            version: v,
            clean_start: c.clean_start,
            keep_alive: c.keep_alive,
            will,
        };
        if judge.judge(&self.view(), &subject) != Verdict::Allow {
            return Ok(vec![Action::Close {
                to_client: Some(connack_refusal(
                    v,
                    rc::NOT_AUTHORIZED,
                    rc::V311_NOT_AUTHORIZED,
                )),
                reason: CloseReason::Denied,
            }]);
        }
        self.client_id = Some(c.client_id.as_str().to_owned());
        self.username = c.username.as_ref().map(|u| u.as_str().to_owned());
        self.auth_method = c.properties.authentication_method.is_some();
        self.keep_alive = c.keep_alive;
        self.connect_forwarded = true;
        self.phase = Phase::AwaitConnAck;
        self.deadline = now + self.connect_timeout();
        if self.pipelining() {
            self.client.set_pipelined();
        }
        if v == Version::V311 {
            return Ok(vec![Action::ToServer(raw)]);
        }
        let mut c = c;
        let changed = clamp_connect(&mut c.properties, &self.limits);
        self.aliases_out.max = c.properties.topic_alias_maximum.unwrap_or(0);
        let out = if changed {
            rewrite(&Packet::Connect(c), v)?
        } else {
            raw
        };
        Ok(vec![Action::ToServer(out)])
    }

    /// CONNACK: success moves both decoders to `max_packet`, then the held client packets
    /// run in order; a refusal is forwarded and ends the session.
    fn on_connack(
        &mut self,
        a: ConnAck,
        raw: Bytes,
        now: Instant,
        judge: &mut dyn Judge,
    ) -> Result<Actions, MqttError> {
        if a.reason_code != rc::SUCCESS {
            return Ok(vec![Action::Close {
                to_client: Some(raw),
                reason: CloseReason::ServerDisconnect,
            }]);
        }
        self.authenticated = true;
        self.phase = Phase::Active;
        self.client.set_authenticated();
        self.server.set_authenticated();
        let v = self.v();
        if v == Version::V311 {
            let mut out = vec![Action::ToClient(raw)];
            self.replay(now, judge, &mut out);
            return Ok(out);
        }
        let mut a = a;
        if let Some(k) = a.properties.server_keep_alive {
            self.keep_alive = k;
        }
        if let Some(id) = &a.properties.assigned_client_identifier {
            self.client_id = Some(id.as_str().to_owned());
        }
        let changed = clamp_connack(&mut a.properties, &self.limits);
        self.aliases_in.max = a.properties.topic_alias_maximum.unwrap_or(0);
        let out = if changed {
            rewrite(&Packet::ConnAck(a), v)?
        } else {
            raw
        };
        let mut out = vec![Action::ToClient(out)];
        self.replay(now, judge, &mut out);
        Ok(out)
    }

    /// The close for `Verdict::Close`: MQTT 5 DISCONNECT 0x87, MQTT 3.1.1 a plain close.
    fn revoked(&self) -> Action {
        Action::Close {
            to_client: (self.v() == Version::V5).then(|| disconnect_v5(rc::NOT_AUTHORIZED)),
            reason: CloseReason::Revoked,
        }
    }

    /// Client PUBLISH. Denied: QoS 0 dropped; QoS 1 and 2 get PUBACK or PUBREC 0x87 in MQTT 5,
    /// and close the connection in MQTT 3.1.1, which has no negative acknowledgement.
    ///
    /// A PUBREC of 0x80 or above ends the QoS 2 exchange (v5 §4.3.3), but some clients (Eclipse
    /// Paho Python 2.1 among them) still send PUBREL. The session remembers the ids it refused
    /// (at most `max_inflight`, oldest dropped first) and answers such a PUBREL with PUBCOMP
    /// 0x92 (Packet Identifier not found) instead of passing it to the broker. A new PUBLISH
    /// with the same id releases it.
    fn on_publish(
        &mut self,
        p: Publish,
        raw: Bytes,
        judge: &mut dyn Judge,
    ) -> Result<Actions, MqttError> {
        if let Some(id) = p.packet_id
            && let Some(i) = self.denied_qos2_in.iter().position(|x| *x == id)
        {
            self.denied_qos2_in.remove(i);
        }
        let alias = self.aliases_in.resolve(&p)?;
        let topic = match &alias {
            AliasUse::Use { topic, .. } => topic.as_str(),
            _ => p.topic.as_str(),
        };
        let subject = Subject::Publish {
            dir: Direction::ClientToServer,
            topic,
            qos: p.qos,
            retain: p.retain,
            payload_len: p.payload.len(),
        };
        let v = self.v();
        match judge.judge(&self.view(), &subject) {
            Verdict::Allow => {
                let out = forward_publish(p, raw, alias, &mut self.aliases_in, v)?;
                Ok(vec![Action::ToServer(out)])
            }
            Verdict::Close => Ok(vec![self.revoked()]),
            Verdict::Deny => {
                let id = p.packet_id.unwrap_or(0);
                Ok(match (p.qos, v) {
                    (QoS::AtMostOnce, _) => Vec::new(),
                    (_, Version::V311) => vec![Action::Close {
                        to_client: None,
                        reason: CloseReason::DeniedNoNack,
                    }],
                    (QoS::AtLeastOnce, Version::V5) => vec![Action::ToClient(rewrite(
                        &Packet::PubAck(pub_resp(id, rc::NOT_AUTHORIZED)),
                        v,
                    )?)],
                    (QoS::ExactlyOnce, Version::V5) => {
                        if self.denied_qos2_in.len() >= usize::from(self.limits.max_inflight) {
                            self.denied_qos2_in.pop_front();
                        }
                        self.denied_qos2_in.push_back(id);
                        vec![Action::ToClient(rewrite(
                            &Packet::PubRec(pub_resp(id, rc::NOT_AUTHORIZED)),
                            v,
                        )?)]
                    }
                })
            }
        }
    }

    /// Broker PUBLISH (delivery). Denied: not forwarded; the session acknowledges it to the
    /// broker itself (PUBACK for QoS 1; PUBREC for QoS 2, then PUBCOMP for the broker's PUBREL).
    fn on_deliver(
        &mut self,
        p: Publish,
        raw: Bytes,
        judge: &mut dyn Judge,
    ) -> Result<Actions, MqttError> {
        let alias = self.aliases_out.resolve(&p)?;
        let topic = match &alias {
            AliasUse::Use { topic, .. } => topic.as_str(),
            _ => p.topic.as_str(),
        };
        let subject = Subject::Publish {
            dir: Direction::ServerToClient,
            topic,
            qos: p.qos,
            retain: p.retain,
            payload_len: p.payload.len(),
        };
        let v = self.v();
        match judge.judge(&self.view(), &subject) {
            Verdict::Allow => {
                let out = forward_publish(p, raw, alias, &mut self.aliases_out, v)?;
                Ok(vec![Action::ToClient(out)])
            }
            Verdict::Close => Ok(vec![self.revoked()]),
            Verdict::Deny => {
                let id = p.packet_id.unwrap_or(0);
                let ack = match p.qos {
                    QoS::AtMostOnce => return Ok(Vec::new()),
                    QoS::AtLeastOnce => Packet::PubAck(pub_resp(id, rc::SUCCESS)),
                    QoS::ExactlyOnce => {
                        if !self.denied_qos2_out.contains(&id) {
                            if self.denied_qos2_out.len() >= usize::from(self.limits.max_inflight) {
                                return Err(MqttError::Limit("refused QoS 2 deliveries in flight"));
                            }
                            self.denied_qos2_out.push(id);
                        }
                        Packet::PubRec(pub_resp(id, rc::SUCCESS))
                    }
                };
                Ok(vec![Action::ToServer(rewrite(&ack, v)?)])
            }
        }
    }

    /// SUBSCRIBE: each filter is judged on its effective filter (a `$share/{name}/` prefix
    /// removed). Allowed filters are forwarded under the same packet id; the SUBACK is spliced.
    fn on_subscribe(
        &mut self,
        s: Subscribe,
        raw: Bytes,
        judge: &mut dyn Judge,
    ) -> Result<Actions, MqttError> {
        if self.pending_subs.iter().any(|p| p.packet_id == s.packet_id) {
            return Err(MqttError::Protocol(
                "SUBSCRIBE packet identifier in use [MQTT-2.2.1-3]",
            ));
        }
        if self.pending_subs.len() >= usize::from(self.limits.max_inflight) {
            return Err(MqttError::Limit("SUBSCRIBE packets in flight"));
        }
        let mut denied: Vec<u16> = Vec::new();
        for (i, f) in s.filters.iter().enumerate() {
            let subject = Subject::Subscribe {
                filter: effective_filter(f.filter.as_str()),
                qos: f.options.qos,
            };
            match judge.judge(&self.view(), &subject) {
                Verdict::Allow => {}
                Verdict::Deny => denied.push(u16::try_from(i).unwrap_or(u16::MAX)),
                Verdict::Close => return Ok(vec![self.revoked()]),
            }
        }
        let v = self.v();
        let packet_id = s.packet_id;
        let total = s.filters.len();
        if denied.len() == total {
            let ack = Packet::SubAck(SubAck {
                packet_id,
                properties: Properties::default(),
                reason_codes: vec![self.subscribe_refusal(); total],
            });
            return Ok(vec![Action::ToClient(rewrite(&ack, v)?)]);
        }
        let out = if denied.is_empty() {
            raw
        } else {
            let mut s = s;
            let mut i = 0u16;
            s.filters.retain(|_| {
                let keep = !denied.contains(&i);
                i = i.saturating_add(1);
                keep
            });
            rewrite(&Packet::Subscribe(s), v)?
        };
        self.pending_subs.push(PendingSub {
            packet_id,
            total: u16::try_from(total).unwrap_or(u16::MAX),
            denied,
        });
        Ok(vec![Action::ToServer(out)])
    }

    fn subscribe_refusal(&self) -> u8 {
        match self.v() {
            Version::V5 => rc::NOT_AUTHORIZED,
            Version::V311 => rc::V311_SUBACK_FAILURE,
        }
    }

    /// SUBACK: the broker's codes go to the allowed positions, the refusal code to the denied
    /// ones. The count must match the forwarded filters [MQTT-3.8.4-6].
    fn on_suback(&mut self, s: SubAck, raw: Bytes) -> Result<Actions, MqttError> {
        let Some(i) = self
            .pending_subs
            .iter()
            .position(|p| p.packet_id == s.packet_id)
        else {
            return Err(MqttError::Protocol("SUBACK without a pending SUBSCRIBE"));
        };
        let pending = self.pending_subs.swap_remove(i);
        let total = usize::from(pending.total);
        if s.reason_codes.len() != total - pending.denied.len() {
            return Err(MqttError::Protocol(
                "SUBACK reason codes do not match the SUBSCRIBE [MQTT-3.8.4-6]",
            ));
        }
        if pending.denied.is_empty() {
            return Ok(vec![Action::ToClient(raw)]);
        }
        let refusal = self.subscribe_refusal();
        let mut broker = s.reason_codes.iter();
        let mut codes = Vec::with_capacity(total);
        for pos in 0..pending.total {
            if pending.denied.contains(&pos) {
                codes.push(refusal);
            } else {
                codes.push(*broker.next().unwrap_or(&refusal));
            }
        }
        let ack = Packet::SubAck(SubAck {
            reason_codes: codes,
            ..s
        });
        Ok(vec![Action::ToClient(rewrite(&ack, self.v())?)])
    }

    /// The next time [`Session::on_deadline`] must run: connect timeout, 1.5 × keep-alive.
    ///
    /// Before the CONNECT, the deadline is `connect_timeout` after the transport was
    /// established (GW-7). Until the CONNACK, each CONNECT or AUTH from the client starts a
    /// new `connect_timeout`. After it, the deadline is one and a half Keep Alive periods after
    /// the client's last packet ([MQTT-3.1.2-24]); the Server Keep Alive of an MQTT 5 CONNACK
    /// replaces the client's value (v5 §3.2.2.3.14). A Keep Alive of 0 has no deadline.
    pub fn next_deadline(&self) -> Option<std::time::Instant> {
        if self.is_closed() {
            return None;
        }
        match self.phase {
            Phase::AwaitConnect | Phase::AwaitConnAck => Some(self.deadline),
            Phase::Active if self.keep_alive > 0 => {
                Some(self.last_client + Duration::from_millis(u64::from(self.keep_alive) * 1500))
            }
            Phase::Active | Phase::Closed => None,
        }
    }

    /// Runs the deadline checks at `now`.
    pub fn on_deadline(&mut self, now: std::time::Instant) -> Result<Actions, MqttError> {
        let Some(deadline) = self.next_deadline() else {
            return Ok(Vec::new());
        };
        if now < deadline {
            return Ok(Vec::new());
        }
        let what = match self.phase {
            Phase::AwaitConnect => "no CONNECT within the connect timeout",
            Phase::AwaitConnAck => "no CONNACK within the connect timeout",
            _ => "keep alive",
        };
        self.close();
        Err(MqttError::Timeout(what))
    }

    /// Staged drain: MQTT 5 DISCONNECT 0x8B to the client, then close. MQTT 3.1.1, and any
    /// session before the CONNACK ([MQTT-3.14.0-1]), are closed without a frame.
    pub fn goodbye(&mut self) -> Actions {
        if self.is_closed() {
            self.close();
            return Vec::new();
        }
        let to_client = (self.authenticated && self.version == Some(Version::V5))
            .then(|| disconnect_v5(rc::SHUTTING_DOWN));
        self.close();
        vec![Action::Close {
            to_client,
            reason: CloseReason::Drain,
        }]
    }

    /// A DISCONNECT with reason 0x00 (Normal disconnection; MQTT 3.1.1 DISCONNECT) for the
    /// broker, once the session has forwarded a CONNECT; `None` before. A host writes it when
    /// it ends the connection itself (revocation, a refused MQTT 3.1.1 QoS 1 or 2 PUBLISH, a
    /// protocol error), so the broker discards the client's Will instead of publishing it.
    /// The staged drain does not use it: there the broker applies the Will as for any network
    /// loss.
    pub fn server_goodbye(&self) -> Option<Bytes> {
        self.connect_forwarded
            .then(|| Bytes::from_static(&[0xE0, 0x00]))
    }

    /// The Keep Alive in seconds now: the client's, or the broker's Server Keep Alive after an
    /// MQTT 5 CONNACK that sets one; 0 before the CONNECT and when keep-alive is off.
    pub fn keep_alive(&self) -> u16 {
        self.keep_alive
    }

    /// The frame to send to the client before closing for `err`: a CONNACK refusal before the
    /// broker's CONNACK (an MQTT 5 server must not send DISCONNECT then, [MQTT-3.14.0-1]), and
    /// [`MqttError::goodbye`] after it. Hosts should prefer this to `err.goodbye(version)`.
    pub fn goodbye_for(&self, err: &MqttError) -> Option<Bytes> {
        if self.authenticated {
            err.goodbye(self.version)
        } else {
            err.goodbye_pre_auth(self.version)
        }
    }

    /// The broker could not be dialled, or closed before its CONNACK: a CONNACK refusal with
    /// Server unavailable (MQTT 5 reason 0x88, MQTT 3.1.1 return code 3) for the client, so it
    /// does not see a bare close. `unread` is a client frame the host decoded with
    /// [`Session::decoder`] but did not pass to [`Session::process`] because there is no broker
    /// to forward it to; it is used only when it is the client's first CONNECT. `None` when no
    /// CONNECT is known (nothing was read, or `unread` is not a CONNECT), after the broker's
    /// CONNACK, and once the session has closed. The session is closed afterwards and the held
    /// packets are dropped.
    pub fn server_unavailable(&mut self, unread: Option<&Frame>) -> Option<Bytes> {
        let version = if self.is_closed() {
            None
        } else {
            match (self.phase, unread) {
                (Phase::AwaitConnAck, _) => self.version,
                (
                    Phase::AwaitConnect,
                    Some(Frame {
                        packet: Packet::Connect(c),
                        ..
                    }),
                ) => Some(c.version),
                _ => None,
            }
        };
        self.close();
        version.map(|v| connack_refusal(v, rc::SERVER_UNAVAILABLE, rc::V311_SERVER_UNAVAILABLE))
    }

    /// Heap bytes the session state holds now: the topic alias tables of both directions, the
    /// SUBSCRIBEs waiting for their SUBACK, the refused QoS 2 packet ids, the client identity
    /// and the client packets held until the CONNACK. Frame buffers are the host's and are not
    /// included. Hosts charge this against their memory budget (GW-9): it is bounded by
    /// `2 × max_topic_aliases × (max_topic_len + 48) + max_inflight × (64 + 2 × max_filters_per_subscribe)`
    /// plus a few hundred bytes, and before the CONNACK by
    /// `max_pre_connack_bytes + 32 × max_pre_connack_packets` more.
    pub fn state_bytes(&self) -> usize {
        fn aliases(a: &Aliases) -> usize {
            a.slots.capacity() * std::mem::size_of::<Option<AliasSlot>>()
                + a.slots
                    .iter()
                    .flatten()
                    .map(|s| s.topic.capacity())
                    .sum::<usize>()
        }
        aliases(&self.aliases_in)
            + aliases(&self.aliases_out)
            + self.pending_subs.capacity() * std::mem::size_of::<PendingSub>()
            + self
                .pending_subs
                .iter()
                .map(|p| p.denied.capacity() * 2)
                .sum::<usize>()
            + self.denied_qos2_out.capacity() * 2
            + self.denied_qos2_in.capacity() * 2
            + self.client_id.as_ref().map_or(0, String::capacity)
            + self.username.as_ref().map_or(0, String::capacity)
            + self.held.capacity() * std::mem::size_of::<BytesMut>()
            + self.held.iter().map(BytesMut::capacity).sum::<usize>()
    }

    /// True once the session has closed: an error of the session or of either decoder, a
    /// close action, a deadline or the drain.
    pub fn is_closed(&self) -> bool {
        self.phase == Phase::Closed
            || self.client.failed().is_some()
            || self.server.failed().is_some()
    }

    /// What the session knows about its client.
    pub fn view(&self) -> SessionView<'_> {
        SessionView {
            version: self.version,
            client_id: self.client_id.as_deref(),
            username: self.username.as_deref(),
            authenticated: self.authenticated,
        }
    }
}
