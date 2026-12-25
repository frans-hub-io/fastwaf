//! Codec and session errors. Each one ends the connection.

use bytes::Bytes;

use crate::encode::encode;
use crate::packet::{ConnAck, Disconnect, Packet, Properties};
use crate::types::Version;

/// Why a connection is closed. The comment on each variant is the MQTT 5 DISCONNECT (or
/// CONNACK) reason code the host sends first.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MqttError {
    /// Malformed packet (0x81).
    #[error("malformed: {0}")]
    Malformed(&'static str),
    /// Protocol error (0x82).
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    /// Declared length above the current cap (0x95).
    #[error("packet too large: {declared} > {limit}")]
    TooLarge {
        /// Declared frame length.
        declared: u32,
        /// Current cap.
        limit: u32,
    },
    /// Unsupported protocol level or feature (CONNACK 0x84, 3.1.1 return code 1).
    #[error("unsupported: {0}")]
    Unsupported(&'static str),
    /// A count or rate limit (0x97, or 0x93 for Receive Maximum).
    #[error("limit exceeded: {0}")]
    Limit(&'static str),
    /// Topic alias invalid (0x94).
    #[error("topic alias invalid")]
    TopicAlias,
    /// Keep-alive or connect timeout (0x8D).
    #[error("timeout: {0}")]
    Timeout(&'static str),
}

/// MQTT 5 reason codes the gateway sends itself (v5 §2.4).
pub(crate) mod rc {
    /// Success.
    pub const SUCCESS: u8 = 0x00;
    /// Malformed Packet.
    pub const MALFORMED: u8 = 0x81;
    /// Protocol Error.
    pub const PROTOCOL: u8 = 0x82;
    /// Unsupported Protocol Version (CONNACK).
    pub const UNSUPPORTED_VERSION: u8 = 0x84;
    /// Not authorized.
    pub const NOT_AUTHORIZED: u8 = 0x87;
    /// Server unavailable (CONNACK).
    pub const SERVER_UNAVAILABLE: u8 = 0x88;
    /// Server shutting down (DISCONNECT).
    pub const SHUTTING_DOWN: u8 = 0x8B;
    /// Keep Alive timeout (DISCONNECT).
    pub const KEEP_ALIVE_TIMEOUT: u8 = 0x8D;
    /// Topic Alias invalid (DISCONNECT).
    pub const TOPIC_ALIAS_INVALID: u8 = 0x94;
    /// Packet Identifier not found (PUBREL, PUBCOMP).
    pub const PACKET_ID_NOT_FOUND: u8 = 0x92;
    /// Packet too large.
    pub const PACKET_TOO_LARGE: u8 = 0x95;
    /// Quota exceeded.
    pub const QUOTA_EXCEEDED: u8 = 0x97;
    /// MQTT 3.1.1 CONNACK: unacceptable protocol version.
    pub const V311_UNACCEPTABLE_VERSION: u8 = 0x01;
    /// MQTT 3.1.1 CONNACK: server unavailable.
    pub const V311_SERVER_UNAVAILABLE: u8 = 0x03;
    /// MQTT 3.1.1 CONNACK: not authorized.
    pub const V311_NOT_AUTHORIZED: u8 = 0x05;
    /// MQTT 3.1.1 SUBACK failure.
    pub const V311_SUBACK_FAILURE: u8 = 0x80;
}

/// Encodes a packet the gateway generates. These packets are small and well formed, so this
/// cannot fail; an empty frame would be a bug and is never sent.
pub(crate) fn frame(packet: &Packet, v: Version) -> Bytes {
    let mut out = bytes::BytesMut::new();
    match encode(packet, v, &mut out) {
        Ok(()) => out.freeze(),
        Err(_) => Bytes::new(),
    }
}

/// A CONNACK refusal: MQTT 5 with `reason`, MQTT 3.1.1 with return code `v311`.
pub(crate) fn connack_refusal(v: Version, reason: u8, v311: u8) -> Bytes {
    let reason_code = if v == Version::V5 { reason } else { v311 };
    frame(
        &Packet::ConnAck(ConnAck {
            session_present: false,
            reason_code,
            properties: Properties::default(),
        }),
        v,
    )
}

/// An MQTT 5 DISCONNECT with `reason`.
pub(crate) fn disconnect_v5(reason: u8) -> Bytes {
    frame(
        &Packet::Disconnect(Disconnect {
            reason_code: reason,
            properties: Properties::default(),
        }),
        Version::V5,
    )
}

impl MqttError {
    /// The MQTT 5 reason code of this error in a DISCONNECT.
    pub fn disconnect_reason(&self) -> u8 {
        match self {
            MqttError::Malformed(_) => rc::MALFORMED,
            MqttError::Protocol(_) | MqttError::Unsupported(_) => rc::PROTOCOL,
            MqttError::TooLarge { .. } => rc::PACKET_TOO_LARGE,
            MqttError::Limit(_) => rc::QUOTA_EXCEEDED,
            MqttError::TopicAlias => rc::TOPIC_ALIAS_INVALID,
            MqttError::Timeout(_) => rc::KEEP_ALIVE_TIMEOUT,
        }
    }

    /// The frame to send to the client before closing, if the version has one, for a session
    /// past the broker's CONNACK: an MQTT 5 DISCONNECT with the mapped reason code. MQTT 3.1.1
    /// has no server DISCONNECT, so the connection is closed without a frame (v3.1.1 §4.8).
    /// With no version (no CONNECT accepted), only `Unsupported` has a frame: the MQTT 3.1.1
    /// CONNACK with return code 1, which clients of every level read [MQTT-3.1.2-2].
    ///
    /// Before the CONNACK an MQTT 5 server must not send DISCONNECT [MQTT-3.14.0-1]; the host
    /// should call [`crate::Session::goodbye_for`], which picks a CONNACK refusal then.
    pub fn goodbye(&self, v: Option<Version>) -> Option<Bytes> {
        match (v, self) {
            (Some(Version::V5), _) => Some(disconnect_v5(self.disconnect_reason())),
            (None, MqttError::Unsupported(_)) => Some(connack_refusal(
                Version::V311,
                rc::UNSUPPORTED_VERSION,
                rc::V311_UNACCEPTABLE_VERSION,
            )),
            _ => None,
        }
    }

    /// The frame for this error before the broker's CONNACK: a CONNACK refusal. `None` when no
    /// CONNECT was accepted yet (except `Unsupported`), and for MQTT 3.1.1 errors that have no
    /// return code.
    pub(crate) fn goodbye_pre_auth(&self, v: Option<Version>) -> Option<Bytes> {
        let code = match self {
            MqttError::Malformed(_) => rc::MALFORMED,
            MqttError::Protocol(_) => rc::PROTOCOL,
            MqttError::TooLarge { .. } => rc::PACKET_TOO_LARGE,
            MqttError::Limit(_) => rc::QUOTA_EXCEEDED,
            MqttError::Unsupported(_) => return self.goodbye(None),
            MqttError::TopicAlias | MqttError::Timeout(_) => return None,
        };
        match v {
            Some(Version::V5) => Some(connack_refusal(Version::V5, code, 0)),
            _ => None,
        }
    }

    /// Metric label, from a static set.
    pub fn label(&self) -> &'static str {
        match self {
            MqttError::Malformed(_) => "malformed",
            MqttError::Protocol(_) => "protocol",
            MqttError::TooLarge { .. } => "too_large",
            MqttError::Unsupported(_) => "unsupported",
            MqttError::Limit(_) => "limit",
            MqttError::TopicAlias => "topic_alias",
            MqttError::Timeout(_) => "timeout",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn goodbye_frames() {
        let e = MqttError::Malformed("x");
        assert_eq!(
            e.goodbye(Some(Version::V5)).unwrap(),
            Bytes::from_static(&[0xE0, 0x01, 0x81])
        );
        assert_eq!(e.goodbye(Some(Version::V311)), None);
        assert_eq!(e.goodbye(None), None);
        assert_eq!(
            MqttError::Unsupported("level").goodbye(None).unwrap(),
            Bytes::from_static(&[0x20, 0x02, 0x00, 0x01])
        );
        for (e, code) in [
            (MqttError::Protocol("x"), 0x82),
            (
                MqttError::TooLarge {
                    declared: 9,
                    limit: 1,
                },
                0x95,
            ),
            (MqttError::Limit("x"), 0x97),
            (MqttError::TopicAlias, 0x94),
            (MqttError::Timeout("x"), 0x8D),
        ] {
            assert_eq!(
                e.goodbye(Some(Version::V5)).unwrap(),
                Bytes::from(vec![0xE0, 0x01, code])
            );
        }
    }

    #[test]
    fn mqtt_3_14_0_1_no_disconnect_before_connack() {
        assert_eq!(
            MqttError::Malformed("x")
                .goodbye_pre_auth(Some(Version::V5))
                .unwrap(),
            Bytes::from_static(&[0x20, 0x03, 0x00, 0x81, 0x00])
        );
        assert_eq!(
            MqttError::Malformed("x").goodbye_pre_auth(Some(Version::V311)),
            None
        );
        assert_eq!(
            MqttError::Timeout("x").goodbye_pre_auth(Some(Version::V5)),
            None
        );
        assert_eq!(
            MqttError::Unsupported("x").goodbye_pre_auth(None).unwrap(),
            Bytes::from_static(&[0x20, 0x02, 0x00, 0x01])
        );
    }
}
