//! The per-connection session: what the host judges and what it writes.

use std::time::{Duration, Instant};

use crate::codec::Decoder;
use crate::error::MqttError;
use crate::packet::Frame;
use crate::types::{Direction, Limits, QoS, Version};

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

/// The per-connection MQTT state machine.
#[derive(Debug)]
pub struct Session {
    limits: Limits,
    client: Decoder,
    server: Decoder,
    connect_deadline: Instant,
}

impl Session {
    /// A session whose transport was established at `now`.
    pub fn new(limits: Limits, now: std::time::Instant) -> Self {
        Session {
            client: Decoder::new(Direction::ClientToServer, limits.clone()),
            server: Decoder::new(Direction::ServerToClient, limits.clone()),
            connect_deadline: now + Duration::from_millis(u64::from(limits.connect_timeout_ms)),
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
        let _ = (dir, frame, now, judge, &self.limits);
        todo!("track A: session state machine")
    }

    /// The next time [`Session::on_deadline`] must run: connect timeout, 1.5 × keep-alive.
    pub fn next_deadline(&self) -> Option<std::time::Instant> {
        let _ = self.connect_deadline;
        todo!("track A: deadlines")
    }

    /// Runs the deadline checks at `now`.
    pub fn on_deadline(&mut self, now: std::time::Instant) -> Result<Actions, MqttError> {
        let _ = now;
        todo!("track A: deadlines")
    }

    /// Staged drain: MQTT 5 DISCONNECT 0x8B to the client, then close.
    pub fn goodbye(&mut self) -> Actions {
        todo!("track A: goodbye")
    }

    /// What the session knows about its client.
    pub fn view(&self) -> SessionView<'_> {
        todo!("track A: session view")
    }
}
