//! Test support: packet builders, judges and a minimal host loop.

#![allow(dead_code)]

use std::time::Instant;

use bytes::{Bytes, BytesMut};
use fastwaf_mqtt::*;

pub fn s(v: &str) -> MqttStr {
    MqttStr::new(Bytes::copy_from_slice(v.as_bytes())).unwrap()
}

pub fn enc(p: &Packet, v: Version) -> Bytes {
    let mut out = BytesMut::new();
    encode(p, v, &mut out).unwrap();
    out.freeze()
}

pub fn connect(v: Version, client_id: &str) -> Connect {
    Connect {
        version: v,
        clean_start: true,
        keep_alive: 30,
        properties: Properties::default(),
        client_id: s(client_id),
        will: None,
        username: None,
        password: None,
    }
}

pub fn connack(reason: u8) -> Packet {
    Packet::ConnAck(ConnAck {
        session_present: false,
        reason_code: reason,
        properties: Properties::default(),
    })
}

pub fn publish(topic: &str, qos: QoS, id: Option<u16>) -> Publish {
    Publish {
        dup: false,
        qos,
        retain: false,
        topic: s(topic),
        packet_id: id,
        properties: Properties::default(),
        payload: Bytes::from_static(b"payload"),
    }
}

pub fn resp(id: u16, reason: u8) -> PubResp {
    PubResp {
        packet_id: id,
        reason_code: reason,
        properties: Properties::default(),
    }
}

pub fn subscribe(id: u16, filters: &[(&str, QoS)]) -> Packet {
    Packet::Subscribe(Subscribe {
        packet_id: id,
        properties: Properties::default(),
        filters: filters
            .iter()
            .map(|(f, q)| SubscriptionFilter {
                filter: s(f),
                options: SubscriptionOptions {
                    qos: *q,
                    no_local: false,
                    retain_as_published: false,
                    retain_handling: 0,
                },
            })
            .collect(),
    })
}

pub fn suback(id: u16, codes: &[u8]) -> Packet {
    Packet::SubAck(SubAck {
        packet_id: id,
        properties: Properties::default(),
        reason_codes: codes.to_vec(),
    })
}

/// Decodes `bytes` as exactly one frame with a decoder in the given state.
pub fn decode_one(
    bytes: &[u8],
    dir: Direction,
    v: Option<Version>,
    authenticated: bool,
) -> Result<Frame, MqttError> {
    let mut d = Decoder::new(dir, Limits::default());
    if let Some(v) = v {
        d.set_version(v);
    }
    if authenticated {
        d.set_authenticated();
    }
    let mut buf = BytesMut::from(bytes);
    match d.decode(&mut buf)? {
        Decoded::Frame(f) if buf.is_empty() => Ok(f),
        Decoded::Frame(_) => Err(MqttError::Malformed("trailing bytes")),
        Decoded::NeedMore { .. } => Err(MqttError::Malformed("incomplete")),
    }
}

pub struct AllowAll;
impl Judge for AllowAll {
    fn judge(&mut self, _: &SessionView<'_>, _: &Subject<'_>) -> Verdict {
        Verdict::Allow
    }
}

/// Denies subjects whose topic, filter or client id starts with `deny/` or is `denied`;
/// returns `Close` for topics starting with `close/`.
#[derive(Default)]
pub struct Rules {
    pub seen: Vec<String>,
}
impl Judge for Rules {
    fn judge(&mut self, _: &SessionView<'_>, subject: &Subject<'_>) -> Verdict {
        let key = match subject {
            Subject::Connect {
                client_id, will, ..
            } => {
                if let Some(w) = will
                    && w.topic.starts_with("deny/")
                {
                    return Verdict::Deny;
                }
                client_id.to_string()
            }
            Subject::Publish { topic, .. } => topic.to_string(),
            Subject::Subscribe { filter, .. } => filter.to_string(),
        };
        self.seen.push(key.clone());
        if key.starts_with("close/") {
            Verdict::Close
        } else if key.starts_with("deny/") || key == "denied" {
            Verdict::Deny
        } else {
            Verdict::Allow
        }
    }
}

/// What a host wrote and whether it closed.
#[derive(Debug, Default)]
pub struct Out {
    pub to_server: Vec<Bytes>,
    pub to_client: Vec<Bytes>,
    pub closed: Option<(Option<Bytes>, CloseReason)>,
    pub error: Option<MqttError>,
}

/// A minimal host: buffers per direction, decode and process until `NeedMore`, apply actions.
pub struct Host {
    pub session: Session,
    pub bufs: [BytesMut; 2],
    pub out: Out,
    pub now: Instant,
}

fn idx(dir: Direction) -> usize {
    match dir {
        Direction::ClientToServer => 0,
        Direction::ServerToClient => 1,
    }
}

impl Host {
    pub fn new(limits: Limits) -> Self {
        let now = Instant::now();
        Host {
            session: Session::new(limits, now),
            bufs: [BytesMut::new(), BytesMut::new()],
            out: Out::default(),
            now,
        }
    }

    pub fn done(&self) -> bool {
        self.out.closed.is_some() || self.out.error.is_some()
    }

    /// Feeds `chunk` read in `dir`. Returns the frames accepted (their raw bytes).
    pub fn feed(&mut self, dir: Direction, chunk: &[u8], judge: &mut dyn Judge) -> Vec<Bytes> {
        let mut accepted = Vec::new();
        if self.done() {
            return accepted;
        }
        self.bufs[idx(dir)].extend_from_slice(chunk);
        loop {
            let decoded = {
                let mut buf = std::mem::take(&mut self.bufs[idx(dir)]);
                let r = self.session.decoder(dir).decode(&mut buf);
                self.bufs[idx(dir)] = buf;
                r
            };
            let frame = match decoded {
                Ok(Decoded::NeedMore { .. }) => return accepted,
                Ok(Decoded::Frame(f)) => f,
                Err(e) => {
                    self.out.error = Some(e);
                    return accepted;
                }
            };
            let raw = frame.raw.clone();
            match self.session.process(dir, frame, self.now, judge) {
                Ok(actions) => {
                    accepted.push(raw);
                    for a in actions {
                        match a {
                            Action::ToServer(b) => self.out.to_server.push(b),
                            Action::ToClient(b) => self.out.to_client.push(b),
                            Action::Close { to_client, reason } => {
                                self.out.closed = Some((to_client, reason));
                                return accepted;
                            }
                        }
                    }
                }
                Err(e) => {
                    self.out.error = Some(e);
                    return accepted;
                }
            }
        }
    }

    pub fn client(&mut self, p: &Packet, v: Version, judge: &mut dyn Judge) -> Vec<Bytes> {
        let b = enc(p, v);
        self.feed(Direction::ClientToServer, &b, judge)
    }

    pub fn server(&mut self, p: &Packet, v: Version, judge: &mut dyn Judge) -> Vec<Bytes> {
        let b = enc(p, v);
        self.feed(Direction::ServerToClient, &b, judge)
    }

    /// CONNECT and CONNACK success.
    pub fn established(v: Version, judge: &mut dyn Judge) -> Self {
        let mut h = Host::new(Limits::default());
        h.client(&Packet::Connect(connect(v, "c1")), v, judge);
        h.server(&connack(0), v, judge);
        assert!(!h.done(), "{:?}", h.out);
        h.out = Out::default();
        h
    }
}
