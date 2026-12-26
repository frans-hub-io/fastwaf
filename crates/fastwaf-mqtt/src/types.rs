//! Protocol versions, directions, QoS, limits and validated strings.

use crate::error::MqttError;

/// Largest remaining length a fixed header can declare (four varint bytes).
pub const MAX_REMAINING_LENGTH: u32 = 268_435_455;

/// Protocol version of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// MQTT 3.1.1 (protocol level 4).
    V311,
    /// MQTT 5 (protocol level 5).
    V5,
}

/// Direction of a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// From the client to the broker.
    ClientToServer,
    /// From the broker to the client.
    ServerToClient,
}

/// Quality of service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum QoS {
    /// QoS 0.
    AtMostOnce = 0,
    /// QoS 1.
    AtLeastOnce = 1,
    /// QoS 2.
    ExactlyOnce = 2,
}

/// Codec and session caps. The defaults are the contract's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Largest frame before the broker's CONNACK success (16 KiB).
    pub max_packet_pre_auth: u32,
    /// Largest frame after it (256 KiB); at most `MAX_REMAINING_LENGTH + 5`.
    pub max_packet: u32,
    /// Longest topic name or filter in bytes (1024).
    pub max_topic_len: u16,
    /// Most levels in a topic name or filter (32).
    pub max_topic_levels: u16,
    /// Longest client identifier in bytes (128).
    pub max_client_id_len: u16,
    /// Most properties per packet (32).
    pub max_properties: u16,
    /// Most user properties per packet (16).
    pub max_user_properties: u16,
    /// Most property bytes per packet (8 KiB).
    pub max_property_bytes: u32,
    /// Most filters in one SUBSCRIBE (32).
    pub max_filters_per_subscribe: u16,
    /// Most topic aliases per direction (64); the proxy clamps Topic Alias Maximum to this.
    pub max_topic_aliases: u16,
    /// Most tracked packet ids per direction (1024).
    pub max_inflight: u16,
    /// Most AUTH packets before CONNACK (4).
    pub max_auth_steps: u8,
    /// Time from transport establishment to CONNECT, in milliseconds (5000).
    pub connect_timeout_ms: u32,
    /// Bytes of client packets held between CONNECT and the broker's CONNACK (64 KiB); 0
    /// refuses any packet there except AUTH.
    pub max_pre_connack_bytes: u32,
    /// Client packets held between CONNECT and the broker's CONNACK (32); 0 refuses any
    /// packet there except AUTH.
    pub max_pre_connack_packets: u16,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_packet_pre_auth: 16 * 1024,
            max_packet: 256 * 1024,
            max_topic_len: 1024,
            max_topic_levels: 32,
            max_client_id_len: 128,
            max_properties: 32,
            max_user_properties: 16,
            max_property_bytes: 8 * 1024,
            max_filters_per_subscribe: 32,
            max_topic_aliases: 64,
            max_inflight: 1024,
            max_auth_steps: 4,
            connect_timeout_ms: 5000,
            max_pre_connack_bytes: 64 * 1024,
            max_pre_connack_packets: 32,
        }
    }
}

/// Validated UTF-8 MQTT string, zero-copy over the frame buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MqttStr(bytes::Bytes);

impl MqttStr {
    /// Validates `bytes` as an MQTT UTF-8 string: well-formed UTF-8 without U+0000.
    pub fn new(bytes: bytes::Bytes) -> Result<Self, MqttError> {
        match std::str::from_utf8(&bytes) {
            Ok(s) if !s.contains('\0') => Ok(MqttStr(bytes)),
            Ok(_) => Err(MqttError::Malformed("U+0000 in a string")),
            Err(_) => Err(MqttError::Malformed("invalid UTF-8 in a string")),
        }
    }

    /// The string.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }

    /// The underlying bytes.
    pub fn as_bytes(&self) -> &bytes::Bytes {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_strings() {
        let l = Limits::default();
        assert_eq!((l.max_packet_pre_auth, l.max_packet), (16384, 262_144));
        assert!(l.max_packet <= MAX_REMAINING_LENGTH + 5);
        assert!(QoS::AtMostOnce < QoS::ExactlyOnce);
        assert_eq!(
            MqttStr::new(bytes::Bytes::from_static(b"t/a"))
                .unwrap()
                .as_str(),
            "t/a"
        );
        assert!(MqttStr::new(bytes::Bytes::from_static(b"a\0b")).is_err());
        assert!(MqttStr::new(bytes::Bytes::from_static(b"\xff")).is_err());
    }
}
