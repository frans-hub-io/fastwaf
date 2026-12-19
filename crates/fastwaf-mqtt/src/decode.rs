//! Decoding of the variable header and payload of each packet type (MQTT 3.1.1 §3,
//! MQTT 5 §3).
//!
//! Vectors are sized from counts that were checked against a cap and against the bytes present
//! (GW-8). Trailing bytes after the last field are malformed.

use bytes::Bytes;

use crate::codec::Kind;
use crate::error::MqttError;
use crate::packet::{
    Auth, ConnAck, Connect, Disconnect, Packet, Properties, PubResp, Publish, SubAck, Subscribe,
    SubscriptionFilter, SubscriptionOptions, UnsubAck, Unsubscribe, Will,
};
use crate::props::{self, PropBudget, PropCtx};
use crate::topic;
use crate::types::{Direction, Limits, QoS, Version};
use crate::wire::Reader;

/// MQTT 5 CONNACK reason codes (v5 §3.2.2.2).
const CONNACK_V5: &[u8] = &[
    0x00, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8C, 0x90, 0x95, 0x97,
    0x9A, 0x9B, 0x9C, 0x9D, 0x9F,
];
/// PUBACK and PUBREC reason codes (v5 §3.4.2.1, §3.5.2.1).
const PUBACK_V5: &[u8] = &[0x00, 0x10, 0x80, 0x83, 0x87, 0x90, 0x91, 0x97, 0x99];
/// PUBREL and PUBCOMP reason codes (v5 §3.6.2.1, §3.7.2.1).
const PUBREL_V5: &[u8] = &[0x00, 0x92];
/// SUBACK reason codes (v5 §3.9.3).
const SUBACK_V5: &[u8] = &[
    0x00, 0x01, 0x02, 0x80, 0x83, 0x87, 0x8F, 0x91, 0x97, 0x9E, 0xA1, 0xA2,
];
/// SUBACK return codes of MQTT 3.1.1 [MQTT-3.9.3-2].
const SUBACK_V311: &[u8] = &[0x00, 0x01, 0x02, 0x80];
/// UNSUBACK reason codes (v5 §3.11.3).
const UNSUBACK_V5: &[u8] = &[0x00, 0x11, 0x80, 0x83, 0x87, 0x8F, 0x91];
/// DISCONNECT reason codes (v5 §3.14.2.1).
const DISCONNECT_V5: &[u8] = &[
    0x00, 0x04, 0x80, 0x81, 0x82, 0x83, 0x87, 0x89, 0x8B, 0x8D, 0x8E, 0x8F, 0x90, 0x93, 0x94, 0x95,
    0x96, 0x97, 0x98, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F, 0xA0, 0xA1, 0xA2,
];
/// AUTH reason codes (v5 §3.15.2.1).
const AUTH_V5: &[u8] = &[0x00, 0x18, 0x19];

fn reason(code: u8, valid: &[u8]) -> Result<u8, MqttError> {
    if valid.contains(&code) {
        Ok(code)
    } else {
        Err(MqttError::Malformed("reason code not valid for the packet"))
    }
}

fn qos(bits: u8) -> Result<QoS, MqttError> {
    match bits {
        0 => Ok(QoS::AtMostOnce),
        1 => Ok(QoS::AtLeastOnce),
        2 => Ok(QoS::ExactlyOnce),
        _ => Err(MqttError::Malformed("QoS 3")),
    }
}

fn packet_id(r: &mut Reader) -> Result<u16, MqttError> {
    let id = r.u16()?;
    if id == 0 {
        return Err(MqttError::Protocol("packet identifier 0 [MQTT-2.2.1-3]"));
    }
    Ok(id)
}

fn end(r: &Reader) -> Result<(), MqttError> {
    if r.is_empty() {
        Ok(())
    } else {
        Err(MqttError::Malformed("bytes after the last field"))
    }
}

struct Ctx<'a> {
    dir: Direction,
    limits: &'a Limits,
    budget: PropBudget,
}

impl Ctx<'_> {
    fn props(&mut self, r: &mut Reader, ctx: PropCtx) -> Result<Properties, MqttError> {
        props::decode(r, ctx, self.dir, &mut self.budget, self.limits)
    }
}

/// Decodes the body of one frame. `version` is `None` only for the client's first packet,
/// which the decoder has already checked is a CONNECT.
pub(crate) fn body(
    kind: Kind,
    flags: u8,
    body: Bytes,
    dir: Direction,
    version: Option<Version>,
    limits: &Limits,
) -> Result<Packet, MqttError> {
    let mut r = Reader::new(body);
    let mut cx = Ctx {
        dir,
        limits,
        budget: PropBudget::new(),
    };
    if kind == Kind::Connect {
        return connect(&mut r, &mut cx);
    }
    let v = version.ok_or(MqttError::Protocol("packet before CONNECT"))?;
    let v5 = v == Version::V5;
    let packet = match kind {
        Kind::Connect => unreachable!("handled above"),
        Kind::ConnAck => connack(&mut r, &mut cx, v5)?,
        Kind::Publish => publish(&mut r, &mut cx, v5, flags)?,
        Kind::PubAck => Packet::PubAck(pub_resp(&mut r, &mut cx, v5, PropCtx::PubAck)?),
        Kind::PubRec => Packet::PubRec(pub_resp(&mut r, &mut cx, v5, PropCtx::PubRec)?),
        Kind::PubRel => Packet::PubRel(pub_resp(&mut r, &mut cx, v5, PropCtx::PubRel)?),
        Kind::PubComp => Packet::PubComp(pub_resp(&mut r, &mut cx, v5, PropCtx::PubComp)?),
        Kind::Subscribe => subscribe(&mut r, &mut cx, v5)?,
        Kind::SubAck => suback(&mut r, &mut cx, v5)?,
        Kind::Unsubscribe => unsubscribe(&mut r, &mut cx, v5)?,
        Kind::UnsubAck => unsuback(&mut r, &mut cx, v5)?,
        Kind::PingReq => Packet::PingReq,
        Kind::PingResp => Packet::PingResp,
        Kind::Disconnect => {
            let (reason_code, properties) =
                short_tail(&mut r, &mut cx, v5, PropCtx::Disconnect, DISCONNECT_V5)?;
            Packet::Disconnect(Disconnect {
                reason_code,
                properties,
            })
        }
        Kind::Auth => {
            let (reason_code, properties) =
                short_tail(&mut r, &mut cx, v5, PropCtx::Auth, AUTH_V5)?;
            Packet::Auth(Auth {
                reason_code,
                properties,
            })
        }
    };
    end(&r)?;
    Ok(packet)
}

/// CONNECT (v3.1.1 §3.1, v5 §3.1).
fn connect(r: &mut Reader, cx: &mut Ctx<'_>) -> Result<Packet, MqttError> {
    let name = r.binary()?;
    if &name[..] != b"MQTT" {
        return Err(MqttError::Unsupported("protocol name other than MQTT"));
    }
    let version = match r.u8()? {
        4 => Version::V311,
        5 => Version::V5,
        _ => return Err(MqttError::Unsupported("protocol level other than 4 or 5")),
    };
    let v5 = version == Version::V5;
    let flags = r.u8()?;
    if flags & 0x01 != 0 {
        return Err(MqttError::Malformed("CONNECT reserved flag [MQTT-3.1.2-3]"));
    }
    let clean_start = flags & 0x02 != 0;
    let will_flag = flags & 0x04 != 0;
    let will_qos = (flags >> 3) & 0x03;
    let will_retain = flags & 0x20 != 0;
    let has_password = flags & 0x40 != 0;
    let has_username = flags & 0x80 != 0;
    if !will_flag && (will_qos != 0 || will_retain) {
        return Err(MqttError::Malformed(
            "will QoS or retain without a will [MQTT-3.1.2-11]",
        ));
    }
    let will_qos = qos(will_qos)?;
    if !v5 && has_password && !has_username {
        return Err(MqttError::Malformed(
            "password without user name [MQTT-3.1.2-22]",
        ));
    }
    let keep_alive = r.u16()?;
    let properties = if v5 {
        cx.props(r, PropCtx::Connect)?
    } else {
        Properties::default()
    };
    let client_id = r.string()?;
    if client_id.as_str().len() > usize::from(cx.limits.max_client_id_len) {
        return Err(MqttError::Limit("client identifier length"));
    }
    let will = if will_flag {
        let properties = if v5 {
            cx.props(r, PropCtx::Will)?
        } else {
            Properties::default()
        };
        let topic = r.string()?;
        topic::check_name(topic.as_str(), cx.limits)?;
        let payload = r.binary()?;
        Some(Will {
            properties,
            topic,
            payload,
            qos: will_qos,
            retain: will_retain,
        })
    } else {
        None
    };
    let username = if has_username {
        Some(r.string()?)
    } else {
        None
    };
    let password = if has_password {
        Some(r.binary()?)
    } else {
        None
    };
    end(r)?;
    Ok(Packet::Connect(Connect {
        version,
        clean_start,
        keep_alive,
        properties,
        client_id,
        will,
        username,
        password,
    }))
}

/// CONNACK (v3.1.1 §3.2, v5 §3.2).
fn connack(r: &mut Reader, cx: &mut Ctx<'_>, v5: bool) -> Result<Packet, MqttError> {
    let ack_flags = r.u8()?;
    if ack_flags & 0xfe != 0 {
        return Err(MqttError::Malformed(
            "CONNACK reserved flags [MQTT-3.2.2-1]",
        ));
    }
    let session_present = ack_flags & 0x01 != 0;
    let code = r.u8()?;
    let reason_code = if v5 {
        reason(code, CONNACK_V5)?
    } else if code <= 5 {
        code
    } else {
        return Err(MqttError::Malformed("CONNACK return code above 5"));
    };
    if reason_code != 0 && session_present {
        return Err(MqttError::Malformed(
            "session present with a refusal [MQTT-3.2.2-4]",
        ));
    }
    let properties = if v5 {
        cx.props(r, PropCtx::ConnAck)?
    } else {
        Properties::default()
    };
    Ok(Packet::ConnAck(ConnAck {
        session_present,
        reason_code,
        properties,
    }))
}

/// PUBLISH (v3.1.1 §3.3, v5 §3.3).
fn publish(r: &mut Reader, cx: &mut Ctx<'_>, v5: bool, flags: u8) -> Result<Packet, MqttError> {
    let dup = flags & 0x08 != 0;
    let qos = qos((flags >> 1) & 0x03)?;
    let retain = flags & 0x01 != 0;
    if dup && qos == QoS::AtMostOnce {
        return Err(MqttError::Malformed("DUP set on QoS 0 [MQTT-3.3.1-2]"));
    }
    let topic = r.string()?;
    let packet_id = if qos == QoS::AtMostOnce {
        None
    } else {
        Some(packet_id(r)?)
    };
    let properties = if v5 {
        cx.props(r, PropCtx::Publish)?
    } else {
        Properties::default()
    };
    if topic.as_str().is_empty() {
        if properties.topic_alias.is_none() {
            return Err(MqttError::Protocol(
                "empty topic name without a topic alias",
            ));
        }
    } else {
        topic::check_name(topic.as_str(), cx.limits)?;
    }
    let payload = r.rest();
    Ok(Packet::Publish(Publish {
        dup,
        qos,
        retain,
        topic,
        packet_id,
        properties,
        payload,
    }))
}

/// PUBACK, PUBREC, PUBREL, PUBCOMP. In MQTT 5 the Reason Code and the properties may be
/// omitted (v5 §3.4.2.1: "If the Remaining Length is less than 4 there is no Property Length").
fn pub_resp(
    r: &mut Reader,
    cx: &mut Ctx<'_>,
    v5: bool,
    ctx: PropCtx,
) -> Result<PubResp, MqttError> {
    let packet_id = packet_id(r)?;
    let valid = match ctx {
        PropCtx::PubAck | PropCtx::PubRec => PUBACK_V5,
        _ => PUBREL_V5,
    };
    let (reason_code, properties) = if v5 && !r.is_empty() {
        let code = reason(r.u8()?, valid)?;
        let properties = if r.is_empty() {
            Properties::default()
        } else {
            cx.props(r, ctx)?
        };
        (code, properties)
    } else {
        (0, Properties::default())
    };
    Ok(PubResp {
        packet_id,
        reason_code,
        properties,
    })
}

/// The optional Reason Code and properties of DISCONNECT and AUTH (v5 §3.14.2.1, §3.15.2.1).
fn short_tail(
    r: &mut Reader,
    cx: &mut Ctx<'_>,
    v5: bool,
    ctx: PropCtx,
    valid: &[u8],
) -> Result<(u8, Properties), MqttError> {
    if !v5 || r.is_empty() {
        return Ok((0, Properties::default()));
    }
    let code = reason(r.u8()?, valid)?;
    let properties = if r.is_empty() {
        Properties::default()
    } else {
        cx.props(r, ctx)?
    };
    Ok((code, properties))
}

fn filter_cap(cx: &Ctx<'_>, r: &Reader, min_entry: usize) -> usize {
    usize::from(cx.limits.max_filters_per_subscribe).min(r.remaining() / min_entry)
}

/// SUBSCRIBE (v3.1.1 §3.8, v5 §3.8).
fn subscribe(r: &mut Reader, cx: &mut Ctx<'_>, v5: bool) -> Result<Packet, MqttError> {
    let packet_id = packet_id(r)?;
    let properties = if v5 {
        cx.props(r, PropCtx::Subscribe)?
    } else {
        Properties::default()
    };
    let mut filters = Vec::with_capacity(filter_cap(cx, r, 3));
    while !r.is_empty() {
        if filters.len() >= usize::from(cx.limits.max_filters_per_subscribe) {
            return Err(MqttError::Limit("topic filters per SUBSCRIBE"));
        }
        let filter = r.string()?;
        topic::check_filter(filter.as_str(), cx.limits)?;
        let o = r.u8()?;
        let reserved = if v5 { 0xc0 } else { 0xfc };
        if o & reserved != 0 {
            return Err(MqttError::Malformed(
                "subscription options reserved bits [MQTT-3.8.3-5]",
            ));
        }
        let options = SubscriptionOptions {
            qos: qos(o & 0x03)?,
            no_local: v5 && o & 0x04 != 0,
            retain_as_published: v5 && o & 0x08 != 0,
            retain_handling: if v5 { (o >> 4) & 0x03 } else { 0 },
        };
        if options.retain_handling == 3 {
            return Err(MqttError::Protocol("retain handling 3"));
        }
        if options.no_local && topic::is_shared(filter.as_str()) {
            return Err(MqttError::Protocol(
                "no local on a shared subscription [MQTT-3.8.3-4]",
            ));
        }
        filters.push(SubscriptionFilter { filter, options });
    }
    if filters.is_empty() {
        return Err(MqttError::Protocol(
            "SUBSCRIBE without a filter [MQTT-3.8.3-3]",
        ));
    }
    Ok(Packet::Subscribe(Subscribe {
        packet_id,
        properties,
        filters,
    }))
}

fn reason_codes(r: &mut Reader, cx: &Ctx<'_>, valid: &[u8]) -> Result<Vec<u8>, MqttError> {
    if r.remaining() > usize::from(cx.limits.max_filters_per_subscribe) {
        return Err(MqttError::Limit("reason codes per acknowledgement"));
    }
    if r.is_empty() {
        return Err(MqttError::Protocol("acknowledgement without a reason code"));
    }
    let codes = r.rest();
    codes.iter().map(|c| reason(*c, valid)).collect()
}

/// SUBACK (v3.1.1 §3.9, v5 §3.9).
fn suback(r: &mut Reader, cx: &mut Ctx<'_>, v5: bool) -> Result<Packet, MqttError> {
    let packet_id = packet_id(r)?;
    let properties = if v5 {
        cx.props(r, PropCtx::SubAck)?
    } else {
        Properties::default()
    };
    let reason_codes = reason_codes(r, cx, if v5 { SUBACK_V5 } else { SUBACK_V311 })?;
    Ok(Packet::SubAck(SubAck {
        packet_id,
        properties,
        reason_codes,
    }))
}

/// UNSUBSCRIBE (v3.1.1 §3.10, v5 §3.10).
fn unsubscribe(r: &mut Reader, cx: &mut Ctx<'_>, v5: bool) -> Result<Packet, MqttError> {
    let packet_id = packet_id(r)?;
    let properties = if v5 {
        cx.props(r, PropCtx::Unsubscribe)?
    } else {
        Properties::default()
    };
    let mut filters = Vec::with_capacity(filter_cap(cx, r, 2));
    while !r.is_empty() {
        if filters.len() >= usize::from(cx.limits.max_filters_per_subscribe) {
            return Err(MqttError::Limit("topic filters per UNSUBSCRIBE"));
        }
        let filter = r.string()?;
        topic::check_filter(filter.as_str(), cx.limits)?;
        filters.push(filter);
    }
    if filters.is_empty() {
        return Err(MqttError::Protocol(
            "UNSUBSCRIBE without a filter [MQTT-3.10.3-2]",
        ));
    }
    Ok(Packet::Unsubscribe(Unsubscribe {
        packet_id,
        properties,
        filters,
    }))
}

/// UNSUBACK (v3.1.1 §3.11, v5 §3.11). MQTT 3.1.1 has no payload.
fn unsuback(r: &mut Reader, cx: &mut Ctx<'_>, v5: bool) -> Result<Packet, MqttError> {
    let packet_id = packet_id(r)?;
    let (properties, reason_codes) = if v5 {
        let p = cx.props(r, PropCtx::UnsubAck)?;
        (p, reason_codes(r, cx, UNSUBACK_V5)?)
    } else {
        (Properties::default(), Vec::new())
    };
    Ok(Packet::UnsubAck(UnsubAck {
        packet_id,
        properties,
        reason_codes,
    }))
}
