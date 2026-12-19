//! Codec and session errors. Each one ends the connection.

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

impl MqttError {
    /// The frame to send to the client before closing, if the version has one.
    pub fn goodbye(&self, v: Option<Version>) -> Option<bytes::Bytes> {
        let _ = v;
        todo!("track A: goodbye frames")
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
