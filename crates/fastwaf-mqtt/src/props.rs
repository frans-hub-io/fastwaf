//! MQTT 5 properties (v5 §2.2.2): decoding with the per-packet caps of [`Limits`], and
//! encoding.
//!
//! Decoding is fail-closed: an identifier that is unknown, or not valid for the packet type, is a
//! Malformed Packet (v5 §2.2.2.2); a second instance of a single-instance property is a Protocol
//! Error (v5 §3.x.2.x "It is a Protocol Error to include ... more than once"); out-of-range values
//! are Protocol Errors as the property sections say.

use bytes::{BufMut, BytesMut};

use crate::error::MqttError;
use crate::packet::Properties;
use crate::types::{Direction, Limits};
use crate::wire::{Reader, put_binary, put_str, put_varint};

/// The property block being decoded or encoded (the columns of v5 Table 2-4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PropCtx {
    Connect,
    ConnAck,
    Publish,
    Will,
    PubAck,
    PubRec,
    PubRel,
    PubComp,
    Subscribe,
    SubAck,
    Unsubscribe,
    UnsubAck,
    Disconnect,
    Auth,
}

/// What one packet may still spend on properties: the caps apply to the whole packet (CONNECT
/// has two property blocks).
#[derive(Clone, Debug)]
pub(crate) struct PropBudget {
    properties: u32,
    user: u32,
    bytes: u64,
}

impl PropBudget {
    pub(crate) fn new() -> Self {
        PropBudget {
            properties: 0,
            user: 0,
            bytes: 0,
        }
    }
}

/// Whether property `id` may appear in `ctx` (v5 Table 2-4). `None` for unknown identifiers.
fn allowed(id: u8, ctx: PropCtx) -> Option<bool> {
    use PropCtx::*;
    let ok = match id {
        0x01..=0x03 | 0x08 | 0x09 => matches!(ctx, Publish | Will),
        0x0B => matches!(ctx, Publish | Subscribe),
        0x11 => matches!(ctx, Connect | ConnAck | Disconnect),
        0x12 | 0x13 | 0x1A | 0x24 | 0x25 | 0x28 | 0x29 | 0x2A => ctx == ConnAck,
        0x15 | 0x16 => matches!(ctx, Connect | ConnAck | Auth),
        0x17 | 0x19 => ctx == Connect,
        0x18 => ctx == Will,
        0x1C => matches!(ctx, ConnAck | Disconnect),
        0x1F => !matches!(ctx, Connect | Publish | Will | Subscribe | Unsubscribe),
        0x21 | 0x22 | 0x27 => matches!(ctx, Connect | ConnAck),
        0x23 => ctx == Publish,
        0x26 => true,
        _ => return None,
    };
    Some(ok)
}

fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), MqttError> {
    if slot.is_some() {
        return Err(MqttError::Protocol("property included more than once"));
    }
    *slot = Some(value);
    Ok(())
}

fn flag(v: u8) -> Result<u8, MqttError> {
    if v > 1 {
        return Err(MqttError::Protocol("property value other than 0 or 1"));
    }
    Ok(v)
}

/// Reads a property block: its Property Length, then the properties.
pub(crate) fn decode(
    r: &mut Reader,
    ctx: PropCtx,
    dir: Direction,
    budget: &mut PropBudget,
    limits: &Limits,
) -> Result<Properties, MqttError> {
    let len = r.varint()? as usize;
    if len > r.remaining() {
        return Err(MqttError::Malformed("property length beyond the packet"));
    }
    budget.bytes += len as u64;
    if budget.bytes > u64::from(limits.max_property_bytes) {
        return Err(MqttError::Limit("property bytes per packet"));
    }
    let mut pr = r.sub(len)?;
    let mut p = Properties::default();
    while !pr.is_empty() {
        let id = pr.u8()?;
        budget.properties += 1;
        if budget.properties > u32::from(limits.max_properties) {
            return Err(MqttError::Limit("properties per packet"));
        }
        match allowed(id, ctx) {
            None => return Err(MqttError::Malformed("unknown property identifier")),
            Some(false) => return Err(MqttError::Malformed("property not valid in this packet")),
            Some(true) => {}
        }
        match id {
            0x01 => once(&mut p.payload_format_indicator, flag(pr.u8()?)?)?,
            0x02 => once(&mut p.message_expiry_interval, pr.u32()?)?,
            0x03 => once(&mut p.content_type, pr.string()?)?,
            0x08 => once(&mut p.response_topic, pr.string()?)?,
            0x09 => once(&mut p.correlation_data, pr.binary()?)?,
            0x0B => {
                let v = pr.varint()?;
                if v == 0 {
                    return Err(MqttError::Protocol("subscription identifier 0"));
                }
                if ctx == PropCtx::Subscribe && !p.subscription_identifiers.is_empty() {
                    return Err(MqttError::Protocol("property included more than once"));
                }
                if ctx == PropCtx::Publish && dir == Direction::ClientToServer {
                    return Err(MqttError::Protocol(
                        "subscription identifier in a client PUBLISH [MQTT-3.3.4-6]",
                    ));
                }
                p.subscription_identifiers.push(v);
            }
            0x11 => once(&mut p.session_expiry_interval, pr.u32()?)?,
            0x12 => once(&mut p.assigned_client_identifier, pr.string()?)?,
            0x13 => once(&mut p.server_keep_alive, pr.u16()?)?,
            0x15 => once(&mut p.authentication_method, pr.string()?)?,
            0x16 => once(&mut p.authentication_data, pr.binary()?)?,
            0x17 => once(&mut p.request_problem_information, flag(pr.u8()?)?)?,
            0x18 => once(&mut p.will_delay_interval, pr.u32()?)?,
            0x19 => once(&mut p.request_response_information, flag(pr.u8()?)?)?,
            0x1A => once(&mut p.response_information, pr.string()?)?,
            0x1C => once(&mut p.server_reference, pr.string()?)?,
            0x1F => once(&mut p.reason_string, pr.string()?)?,
            0x21 => {
                let v = pr.u16()?;
                if v == 0 {
                    return Err(MqttError::Protocol("receive maximum 0"));
                }
                once(&mut p.receive_maximum, v)?;
            }
            0x22 => once(&mut p.topic_alias_maximum, pr.u16()?)?,
            0x23 => {
                let v = pr.u16()?;
                if v == 0 {
                    return Err(MqttError::Protocol("topic alias 0 [MQTT-3.3.2-8]"));
                }
                once(&mut p.topic_alias, v)?;
            }
            0x24 => once(&mut p.maximum_qos, flag(pr.u8()?)?)?,
            0x25 => once(&mut p.retain_available, flag(pr.u8()?)?)?,
            0x26 => {
                budget.user += 1;
                if budget.user > u32::from(limits.max_user_properties) {
                    return Err(MqttError::Limit("user properties per packet"));
                }
                let k = pr.string()?;
                let v = pr.string()?;
                p.user.push((k, v));
            }
            0x27 => {
                let v = pr.u32()?;
                if v == 0 {
                    return Err(MqttError::Protocol("maximum packet size 0"));
                }
                once(&mut p.maximum_packet_size, v)?;
            }
            0x28 => once(&mut p.wildcard_subscription_available, flag(pr.u8()?)?)?,
            0x29 => once(&mut p.subscription_identifier_available, flag(pr.u8()?)?)?,
            0x2A => once(&mut p.shared_subscription_available, flag(pr.u8()?)?)?,
            _ => return Err(MqttError::Malformed("unknown property identifier")),
        }
    }
    Ok(p)
}

/// Appends a property block (Property Length, then the properties in identifier order; user
/// properties keep their order, v5 §3.3.2.3.7).
pub(crate) fn encode(p: &Properties, out: &mut BytesMut) -> Result<(), MqttError> {
    let mut b = BytesMut::new();
    let u8p = |b: &mut BytesMut, id: u8, v: Option<u8>| {
        if let Some(v) = v {
            b.put_u8(id);
            b.put_u8(v);
        }
    };
    let u16p = |b: &mut BytesMut, id: u8, v: Option<u16>| {
        if let Some(v) = v {
            b.put_u8(id);
            b.put_u16(v);
        }
    };
    let u32p = |b: &mut BytesMut, id: u8, v: Option<u32>| {
        if let Some(v) = v {
            b.put_u8(id);
            b.put_u32(v);
        }
    };
    let strp = |b: &mut BytesMut, id: u8, v: &Option<crate::MqttStr>| -> Result<(), MqttError> {
        if let Some(v) = v {
            b.put_u8(id);
            put_str(b, v.as_str())?;
        }
        Ok(())
    };
    let binp = |b: &mut BytesMut, id: u8, v: &Option<bytes::Bytes>| -> Result<(), MqttError> {
        if let Some(v) = v {
            b.put_u8(id);
            put_binary(b, v)?;
        }
        Ok(())
    };
    u8p(&mut b, 0x01, p.payload_format_indicator);
    u32p(&mut b, 0x02, p.message_expiry_interval);
    strp(&mut b, 0x03, &p.content_type)?;
    strp(&mut b, 0x08, &p.response_topic)?;
    binp(&mut b, 0x09, &p.correlation_data)?;
    for id in &p.subscription_identifiers {
        b.put_u8(0x0B);
        put_varint(&mut b, *id)?;
    }
    u32p(&mut b, 0x11, p.session_expiry_interval);
    strp(&mut b, 0x12, &p.assigned_client_identifier)?;
    u16p(&mut b, 0x13, p.server_keep_alive);
    strp(&mut b, 0x15, &p.authentication_method)?;
    binp(&mut b, 0x16, &p.authentication_data)?;
    u8p(&mut b, 0x17, p.request_problem_information);
    u32p(&mut b, 0x18, p.will_delay_interval);
    u8p(&mut b, 0x19, p.request_response_information);
    strp(&mut b, 0x1A, &p.response_information)?;
    strp(&mut b, 0x1C, &p.server_reference)?;
    strp(&mut b, 0x1F, &p.reason_string)?;
    u16p(&mut b, 0x21, p.receive_maximum);
    u16p(&mut b, 0x22, p.topic_alias_maximum);
    u16p(&mut b, 0x23, p.topic_alias);
    u8p(&mut b, 0x24, p.maximum_qos);
    u8p(&mut b, 0x25, p.retain_available);
    for (k, v) in &p.user {
        b.put_u8(0x26);
        put_str(&mut b, k.as_str())?;
        put_str(&mut b, v.as_str())?;
    }
    u32p(&mut b, 0x27, p.maximum_packet_size);
    u8p(&mut b, 0x28, p.wildcard_subscription_available);
    u8p(&mut b, 0x29, p.subscription_identifier_available);
    u8p(&mut b, 0x2A, p.shared_subscription_available);
    let len = u32::try_from(b.len()).map_err(|_| MqttError::Malformed("properties too long"))?;
    put_varint(out, len)?;
    out.put_slice(&b);
    Ok(())
}

/// True when no property is set.
pub(crate) fn is_empty(p: &Properties) -> bool {
    *p == Properties::default()
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;

    fn dec(bytes: &'static [u8], ctx: PropCtx) -> Result<Properties, MqttError> {
        let mut r = Reader::new(Bytes::from_static(bytes));
        decode(
            &mut r,
            ctx,
            Direction::ServerToClient,
            &mut PropBudget::new(),
            &Limits::default(),
        )
    }

    #[test]
    fn v5_2_2_2_2_property_not_valid_for_the_packet_is_malformed() {
        assert_eq!(
            dec(&[2, 0x23, 0x00], PropCtx::Connect),
            Err(MqttError::Malformed("property not valid in this packet"))
        );
        assert_eq!(
            dec(&[2, 0x7f, 0x00], PropCtx::Publish),
            Err(MqttError::Malformed("unknown property identifier"))
        );
        assert_eq!(
            dec(&[2, 0x80, 0x01], PropCtx::Publish),
            Err(MqttError::Malformed("unknown property identifier"))
        );
    }

    #[test]
    fn duplicate_single_instance_property_is_a_protocol_error() {
        assert_eq!(
            dec(&[4, 0x01, 0x00, 0x01, 0x01], PropCtx::Publish),
            Err(MqttError::Protocol("property included more than once"))
        );
        let p = dec(&[4, 0x0B, 0x01, 0x0B, 0x02], PropCtx::Publish).unwrap();
        assert_eq!(p.subscription_identifiers, vec![1, 2]);
        assert!(dec(&[4, 0x0B, 0x01, 0x0B, 0x02], PropCtx::Subscribe).is_err());
    }

    #[test]
    fn value_ranges() {
        assert!(dec(&[2, 0x01, 0x02], PropCtx::Publish).is_err());
        assert!(dec(&[3, 0x21, 0x00, 0x00], PropCtx::Connect).is_err());
        assert!(dec(&[3, 0x23, 0x00, 0x00], PropCtx::Publish).is_err());
        assert!(dec(&[5, 0x27, 0, 0, 0, 0], PropCtx::Connect).is_err());
        assert!(dec(&[2, 0x0B, 0x00], PropCtx::Publish).is_err());
    }

    #[test]
    fn length_beyond_the_packet_is_malformed() {
        assert!(dec(&[5, 0x01, 0x00], PropCtx::Publish).is_err());
        assert!(dec(&[2, 0x02, 0x00], PropCtx::Publish).is_err());
    }

    #[test]
    fn caps_are_per_packet() {
        let limits = Limits {
            max_user_properties: 1,
            ..Limits::default()
        };
        let mut budget = PropBudget::new();
        let block = Bytes::from_static(&[5, 0x26, 0, 0, 0, 0]);
        decode(
            &mut Reader::new(block.clone()),
            PropCtx::Will,
            Direction::ClientToServer,
            &mut budget,
            &limits,
        )
        .unwrap();
        assert_eq!(
            decode(
                &mut Reader::new(block),
                PropCtx::Connect,
                Direction::ClientToServer,
                &mut budget,
                &limits,
            ),
            Err(MqttError::Limit("user properties per packet"))
        );
    }
}
