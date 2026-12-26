//! Decoded packets. Field names follow MQTT 5; MQTT 3.1.1 leaves v5-only fields empty.

use bytes::Bytes;

use crate::types::{MqttStr, QoS, Version};

/// One decoded frame and its exact wire bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The decoded packet.
    pub packet: Packet,
    /// Exact wire bytes of this packet, forwarded unless the session rewrites it.
    pub raw: Bytes,
}

/// An MQTT control packet.
///
/// Variants are not boxed: a packet is built once per frame and moved, and boxing would add an
/// allocation per frame.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet {
    /// CONNECT.
    Connect(Connect),
    /// CONNACK.
    ConnAck(ConnAck),
    /// PUBLISH.
    Publish(Publish),
    /// PUBACK.
    PubAck(PubResp),
    /// PUBREC.
    PubRec(PubResp),
    /// PUBREL.
    PubRel(PubResp),
    /// PUBCOMP.
    PubComp(PubResp),
    /// SUBSCRIBE.
    Subscribe(Subscribe),
    /// SUBACK.
    SubAck(SubAck),
    /// UNSUBSCRIBE.
    Unsubscribe(Unsubscribe),
    /// UNSUBACK.
    UnsubAck(UnsubAck),
    /// PINGREQ.
    PingReq,
    /// PINGRESP.
    PingResp,
    /// DISCONNECT.
    Disconnect(Disconnect),
    /// AUTH (MQTT 5 only).
    Auth(Auth),
}

/// MQTT 5 properties. Single-instance properties are `Option`s; a duplicate is malformed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Properties {
    /// Payload Format Indicator (0x01).
    pub payload_format_indicator: Option<u8>,
    /// Message Expiry Interval (0x02).
    pub message_expiry_interval: Option<u32>,
    /// Content Type (0x03).
    pub content_type: Option<MqttStr>,
    /// Response Topic (0x08).
    pub response_topic: Option<MqttStr>,
    /// Correlation Data (0x09).
    pub correlation_data: Option<Bytes>,
    /// Subscription Identifier (0x0B); PUBLISH may carry several, SUBSCRIBE at most one.
    pub subscription_identifiers: Vec<u32>,
    /// Session Expiry Interval (0x11).
    pub session_expiry_interval: Option<u32>,
    /// Assigned Client Identifier (0x12).
    pub assigned_client_identifier: Option<MqttStr>,
    /// Server Keep Alive (0x13).
    pub server_keep_alive: Option<u16>,
    /// Authentication Method (0x15).
    pub authentication_method: Option<MqttStr>,
    /// Authentication Data (0x16).
    pub authentication_data: Option<Bytes>,
    /// Request Problem Information (0x17).
    pub request_problem_information: Option<u8>,
    /// Will Delay Interval (0x18).
    pub will_delay_interval: Option<u32>,
    /// Request Response Information (0x19).
    pub request_response_information: Option<u8>,
    /// Response Information (0x1A).
    pub response_information: Option<MqttStr>,
    /// Server Reference (0x1C).
    pub server_reference: Option<MqttStr>,
    /// Reason String (0x1F).
    pub reason_string: Option<MqttStr>,
    /// Receive Maximum (0x21).
    pub receive_maximum: Option<u16>,
    /// Topic Alias Maximum (0x22).
    pub topic_alias_maximum: Option<u16>,
    /// Topic Alias (0x23).
    pub topic_alias: Option<u16>,
    /// Maximum QoS (0x24).
    pub maximum_qos: Option<u8>,
    /// Retain Available (0x25).
    pub retain_available: Option<u8>,
    /// Maximum Packet Size (0x27).
    pub maximum_packet_size: Option<u32>,
    /// Wildcard Subscription Available (0x28).
    pub wildcard_subscription_available: Option<u8>,
    /// Subscription Identifier Available (0x29).
    pub subscription_identifier_available: Option<u8>,
    /// Shared Subscription Available (0x2A).
    pub shared_subscription_available: Option<u8>,
    /// User Properties (0x26), in wire order.
    pub user: Vec<(MqttStr, MqttStr)>,
}

/// CONNECT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connect {
    /// Protocol version (from the protocol level).
    pub version: Version,
    /// Clean Start (Clean Session in 3.1.1).
    pub clean_start: bool,
    /// Keep Alive in seconds.
    pub keep_alive: u16,
    /// CONNECT properties.
    pub properties: Properties,
    /// Client Identifier.
    pub client_id: MqttStr,
    /// Will message.
    pub will: Option<Will>,
    /// User Name.
    pub username: Option<MqttStr>,
    /// Password.
    pub password: Option<Bytes>,
}

/// The Will of a CONNECT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Will {
    /// Will properties.
    pub properties: Properties,
    /// Will Topic.
    pub topic: MqttStr,
    /// Will Payload.
    pub payload: Bytes,
    /// Will QoS.
    pub qos: QoS,
    /// Will Retain.
    pub retain: bool,
}

/// CONNACK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnAck {
    /// Session Present.
    pub session_present: bool,
    /// Reason Code (Connect Return Code in 3.1.1).
    pub reason_code: u8,
    /// CONNACK properties.
    pub properties: Properties,
}

/// PUBLISH.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Publish {
    /// DUP flag.
    pub dup: bool,
    /// QoS.
    pub qos: QoS,
    /// RETAIN flag.
    pub retain: bool,
    /// Topic Name as sent (empty when an MQTT 5 topic alias stands for it).
    pub topic: MqttStr,
    /// Packet Identifier (QoS 1 and 2).
    pub packet_id: Option<u16>,
    /// PUBLISH properties.
    pub properties: Properties,
    /// Payload.
    pub payload: Bytes,
}

/// PUBACK, PUBREC, PUBREL or PUBCOMP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PubResp {
    /// Packet Identifier.
    pub packet_id: u16,
    /// Reason Code (0 when absent and in 3.1.1).
    pub reason_code: u8,
    /// Properties.
    pub properties: Properties,
}

/// Subscription options of one filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubscriptionOptions {
    /// Maximum QoS.
    pub qos: QoS,
    /// No Local (MQTT 5).
    pub no_local: bool,
    /// Retain As Published (MQTT 5).
    pub retain_as_published: bool,
    /// Retain Handling 0..=2 (MQTT 5).
    pub retain_handling: u8,
}

/// One topic filter of a SUBSCRIBE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionFilter {
    /// Topic Filter.
    pub filter: MqttStr,
    /// Subscription options.
    pub options: SubscriptionOptions,
}

/// SUBSCRIBE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscribe {
    /// Packet Identifier.
    pub packet_id: u16,
    /// Properties.
    pub properties: Properties,
    /// Topic filters, in wire order.
    pub filters: Vec<SubscriptionFilter>,
}

/// SUBACK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubAck {
    /// Packet Identifier.
    pub packet_id: u16,
    /// Properties.
    pub properties: Properties,
    /// One reason code per filter, in order.
    pub reason_codes: Vec<u8>,
}

/// UNSUBSCRIBE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsubscribe {
    /// Packet Identifier.
    pub packet_id: u16,
    /// Properties.
    pub properties: Properties,
    /// Topic filters, in wire order.
    pub filters: Vec<MqttStr>,
}

/// UNSUBACK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsubAck {
    /// Packet Identifier.
    pub packet_id: u16,
    /// Properties.
    pub properties: Properties,
    /// One reason code per filter (MQTT 5; empty in 3.1.1).
    pub reason_codes: Vec<u8>,
}

/// DISCONNECT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disconnect {
    /// Reason Code (0 when absent and in 3.1.1).
    pub reason_code: u8,
    /// Properties.
    pub properties: Properties,
}

/// AUTH.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Auth {
    /// Reason Code.
    pub reason_code: u8,
    /// Properties.
    pub properties: Properties,
}
