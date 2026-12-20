//! The incremental frame decoder (the fixed header, the caps and the direction and state rules
//! that can be checked before the frame is buffered).

use bytes::BytesMut;

use crate::decode;
use crate::error::MqttError;
use crate::packet::{Frame, Packet};
use crate::types::{Direction, Limits, Version};
use crate::wire::{VarInt, parse_varint};

/// What [`Decoder::decode`] found at the front of the buffer.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decoded {
    /// Not a whole frame yet; `total` is the frame length once known, otherwise the bytes
    /// needed to read the fixed header.
    NeedMore {
        /// Bytes the frame (or its fixed header) needs in total.
        total: usize,
    },
    /// One whole, valid frame, removed from the buffer.
    Frame(Frame),
}

/// MQTT Control Packet types (v3.1.1 §2.2.1, v5 §2.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Connect = 1,
    ConnAck = 2,
    Publish = 3,
    PubAck = 4,
    PubRec = 5,
    PubRel = 6,
    PubComp = 7,
    Subscribe = 8,
    SubAck = 9,
    Unsubscribe = 10,
    UnsubAck = 11,
    PingReq = 12,
    PingResp = 13,
    Disconnect = 14,
    Auth = 15,
}

impl Kind {
    fn from_type(t: u8) -> Option<Kind> {
        Some(match t {
            1 => Kind::Connect,
            2 => Kind::ConnAck,
            3 => Kind::Publish,
            4 => Kind::PubAck,
            5 => Kind::PubRec,
            6 => Kind::PubRel,
            7 => Kind::PubComp,
            8 => Kind::Subscribe,
            9 => Kind::SubAck,
            10 => Kind::Unsubscribe,
            11 => Kind::UnsubAck,
            12 => Kind::PingReq,
            13 => Kind::PingResp,
            14 => Kind::Disconnect,
            15 => Kind::Auth,
            _ => return None,
        })
    }

    /// Whether a client may send this type (v5 Table 2-1, v3.1.1 Table 2.1).
    fn sent_by_client(self, v: Version) -> bool {
        match self {
            Kind::ConnAck | Kind::SubAck | Kind::UnsubAck | Kind::PingResp => false,
            Kind::Auth => v == Version::V5,
            _ => true,
        }
    }

    /// Whether a server may send this type. MQTT 3.1.1 has no server DISCONNECT (§3.14).
    fn sent_by_server(self, v: Version) -> bool {
        match self {
            Kind::Connect | Kind::Subscribe | Kind::Unsubscribe | Kind::PingReq => false,
            Kind::Disconnect | Kind::Auth => v == Version::V5,
            _ => true,
        }
    }
}

/// Incremental decoder for one direction of one connection.
///
/// The host feeds the bytes it read into a `BytesMut` and calls [`Decoder::decode`] until it
/// returns `NeedMore`. Each frame must go through [`crate::Session::process`] before the next
/// one of the same direction is decoded, because the session moves the decoder from the
/// pre-auth state to the authenticated one.
#[derive(Clone, Debug)]
pub struct Decoder {
    dir: Direction,
    version: Option<Version>,
    authenticated: bool,
    pipelined: bool,
    limits: Limits,
    failed: Option<MqttError>,
}

impl Decoder {
    /// A decoder in the pre-auth state: the cap is `limits.max_packet_pre_auth`.
    pub fn new(dir: Direction, limits: Limits) -> Self {
        Decoder {
            dir,
            version: None,
            authenticated: false,
            pipelined: false,
            limits,
            failed: None,
        }
    }

    /// The current cap on a whole frame (fixed header included).
    pub fn cap(&self) -> u32 {
        if self.authenticated {
            self.limits.max_packet
        } else {
            self.limits.max_packet_pre_auth
        }
    }

    /// Checks the first byte: a known type [MQTT-2.1.3-1], the reserved flags of v5 Table 2-2
    /// (v3.1.1 Table 2.2, [MQTT-2.2.2-1], [MQTT-2.2.2-2]), the direction, and the types the
    /// state allows (GW-7).
    fn check_first_byte(&self, b0: u8) -> Result<Kind, MqttError> {
        let Some(kind) = Kind::from_type(b0 >> 4) else {
            return Err(MqttError::Malformed("reserved packet type 0"));
        };
        if kind == Kind::Auth && self.version == Some(Version::V311) {
            return Err(MqttError::Malformed(
                "reserved packet type 15 in MQTT 3.1.1",
            ));
        }
        let flags = b0 & 0x0f;
        let expected = match kind {
            Kind::Publish => None,
            Kind::PubRel | Kind::Subscribe | Kind::Unsubscribe => Some(0b0010),
            _ => Some(0),
        };
        match expected {
            Some(e) if flags != e => {
                return Err(MqttError::Malformed("reserved flag bits [MQTT-2.2.2-2]"));
            }
            None if (flags >> 1) & 0b11 == 3 => {
                return Err(MqttError::Malformed("PUBLISH QoS 3 [MQTT-3.3.1-4]"));
            }
            _ => {}
        }
        let Some(v) = self.version else {
            return match self.dir {
                Direction::ClientToServer if kind == Kind::Connect => Ok(kind),
                Direction::ClientToServer => Err(MqttError::Protocol(
                    "first packet is not CONNECT [MQTT-3.1.0-1]",
                )),
                Direction::ServerToClient => {
                    Err(MqttError::Protocol("server packet before CONNECT"))
                }
            };
        };
        let direction_ok = match self.dir {
            Direction::ClientToServer => kind.sent_by_client(v),
            Direction::ServerToClient => kind.sent_by_server(v),
        };
        if !direction_ok {
            return Err(MqttError::Protocol(
                "packet type not allowed in this direction",
            ));
        }
        if kind == Kind::Connect {
            return Err(MqttError::Protocol("second CONNECT [MQTT-3.1.0-2]"));
        }
        if kind == Kind::ConnAck && self.authenticated {
            return Err(MqttError::Protocol("second CONNACK"));
        }
        if !self.authenticated {
            let pre_auth_ok = match self.dir {
                Direction::ClientToServer => kind == Kind::Auth || self.pipelined,
                Direction::ServerToClient => {
                    matches!(kind, Kind::ConnAck | Kind::Auth | Kind::Disconnect)
                }
            };
            if !pre_auth_ok {
                return Err(MqttError::Protocol(
                    "packet type not allowed before CONNACK",
                ));
            }
        }
        Ok(kind)
    }

    /// Consumes at most one frame from the front of `buf`. Checks the fixed header and the
    /// declared length against the current cap before asking for more bytes. Never allocates
    /// beyond the declared frame length plus a constant.
    ///
    /// An error is final: every later call returns it again and consumes nothing, so no byte
    /// after a refused frame is ever delimited (GW-4).
    pub fn decode(&mut self, buf: &mut BytesMut) -> Result<Decoded, MqttError> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        let result = self.decode_frame(buf);
        if let Err(e) = &result {
            self.failed = Some(e.clone());
        }
        result
    }

    /// The error that stopped this decoder, if any.
    pub fn failed(&self) -> Option<&MqttError> {
        self.failed.as_ref()
    }

    fn decode_frame(&mut self, buf: &mut BytesMut) -> Result<Decoded, MqttError> {
        let Some(&b0) = buf.first() else {
            return Ok(Decoded::NeedMore { total: 2 });
        };
        let kind = self.check_first_byte(b0)?;
        let cap = u64::from(self.cap());
        let too_large = |declared: u64| MqttError::TooLarge {
            declared: u32::try_from(declared).unwrap_or(u32::MAX),
            limit: u32::try_from(cap).unwrap_or(u32::MAX),
        };
        let (remaining, len) = match parse_varint(&buf[1..])? {
            VarInt::Value { value, len } => (value, len),
            VarInt::Incomplete { read, partial } => {
                // The smallest frame these bytes can still start: one more length byte of 1.
                let least = 1 + read as u64 + 1 + u64::from(partial) + 128u64.pow(read as u32);
                let least = if read == 0 { 2 } else { least };
                if least > cap {
                    return Err(too_large(least));
                }
                return Ok(Decoded::NeedMore {
                    total: 1 + read + 1,
                });
            }
        };
        let total = 1 + len as u64 + u64::from(remaining);
        if total > cap {
            return Err(too_large(total));
        }
        let total = total as usize;
        if buf.len() < total {
            return Ok(Decoded::NeedMore { total });
        }
        let raw = buf.split_to(total).freeze();
        let body = raw.slice(1 + len..);
        let packet = decode::body(kind, b0 & 0x0f, body, self.dir, self.version, &self.limits)?;
        if let Packet::Connect(c) = &packet {
            self.version = Some(c.version);
        }
        Ok(Decoded::Frame(Frame { packet, raw }))
    }

    /// Sets the protocol version (from CONNECT).
    pub fn set_version(&mut self, v: Version) {
        self.version = Some(v);
    }

    /// Switches the cap to `max_packet` (after CONNACK success).
    pub fn set_authenticated(&mut self) {
        self.authenticated = true;
    }

    /// Lets a client decoder delimit every packet type a client may send, still at the
    /// pre-auth cap, before the broker's CONNACK. The session calls it once it has forwarded
    /// the CONNECT and holds such packets until the CONNACK (GW-7, amendment A10).
    pub fn set_pipelined(&mut self) {
        self.pipelined = true;
    }

    /// The direction this decoder reads.
    pub fn direction(&self) -> Direction {
        self.dir
    }
}
