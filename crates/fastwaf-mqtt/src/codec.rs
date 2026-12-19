//! The frame decoder and the encoder.

use crate::error::MqttError;
use crate::packet::{Frame, Packet};
use crate::types::{Direction, Limits, Version};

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

/// Incremental decoder for one direction of one connection.
#[derive(Clone, Debug)]
pub struct Decoder {
    dir: Direction,
    version: Option<Version>,
    authenticated: bool,
    limits: Limits,
}

impl Decoder {
    /// A decoder in the pre-auth state: the cap is `limits.max_packet_pre_auth`.
    pub fn new(dir: Direction, limits: Limits) -> Self {
        Decoder {
            dir,
            version: None,
            authenticated: false,
            limits,
        }
    }

    /// Consumes at most one frame from the front of `buf`. Checks the fixed header and the
    /// declared length against the current cap before asking for more bytes. Never allocates
    /// beyond the declared frame length plus a constant.
    pub fn decode(&mut self, buf: &mut bytes::BytesMut) -> Result<Decoded, MqttError> {
        let _ = (
            buf,
            self.dir,
            self.version,
            self.authenticated,
            &self.limits,
        );
        todo!("track A: frame decoder")
    }

    /// Sets the protocol version (from CONNECT).
    pub fn set_version(&mut self, v: Version) {
        self.version = Some(v);
    }

    /// Switches the cap to `max_packet` (after CONNACK success).
    pub fn set_authenticated(&mut self) {
        self.authenticated = true;
    }
}

/// Encodes `packet` for `version` and appends it to `out`.
pub fn encode(
    packet: &Packet,
    version: Version,
    out: &mut bytes::BytesMut,
) -> Result<(), MqttError> {
    let _ = (packet, version, out);
    todo!("track A: encoder")
}
