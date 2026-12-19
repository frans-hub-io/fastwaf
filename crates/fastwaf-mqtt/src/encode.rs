//! The encoder, for the frames the session writes or rewrites itself.
//!
//! MQTT 3.1.1 has no properties, no reason codes on PUBACK to PUBCOMP and UNSUBACK, and no
//! payload on DISCONNECT: those fields are not written. MQTT 5 acknowledgements use the short
//! forms when the Reason Code is 0 and there are no properties (v5 §3.4.2.1, §3.14.2.1,
//! §3.15.2.1).

use bytes::{BufMut, BytesMut};

use crate::error::MqttError;
use crate::packet::{Packet, Properties, PubResp};
use crate::props;
use crate::types::{QoS, Version};
use crate::wire::{put_binary, put_str, put_varint, varint_len};

/// Encodes `packet` for `version` and appends it to `out`.
pub fn encode(packet: &Packet, version: Version, out: &mut BytesMut) -> Result<(), MqttError> {
    let v5 = version == Version::V5;
    let mut b = BytesMut::new();
    let first = match packet {
        Packet::Connect(c) => {
            put_str(&mut b, "MQTT")?;
            b.put_u8(if v5 { 5 } else { 4 });
            let mut flags = 0u8;
            if c.clean_start {
                flags |= 0x02;
            }
            if let Some(w) = &c.will {
                flags |= 0x04 | ((w.qos as u8) << 3);
                if w.retain {
                    flags |= 0x20;
                }
            }
            if c.password.is_some() {
                if !v5 && c.username.is_none() {
                    return Err(MqttError::Malformed(
                        "password without user name [MQTT-3.1.2-22]",
                    ));
                }
                flags |= 0x40;
            }
            if c.username.is_some() {
                flags |= 0x80;
            }
            b.put_u8(flags);
            b.put_u16(c.keep_alive);
            if v5 {
                props::encode(&c.properties, &mut b)?;
            }
            put_str(&mut b, c.client_id.as_str())?;
            if let Some(w) = &c.will {
                if v5 {
                    props::encode(&w.properties, &mut b)?;
                }
                put_str(&mut b, w.topic.as_str())?;
                put_binary(&mut b, &w.payload)?;
            }
            if let Some(u) = &c.username {
                put_str(&mut b, u.as_str())?;
            }
            if let Some(p) = &c.password {
                put_binary(&mut b, p)?;
            }
            0x10
        }
        Packet::ConnAck(a) => {
            b.put_u8(u8::from(a.session_present));
            b.put_u8(a.reason_code);
            if v5 {
                props::encode(&a.properties, &mut b)?;
            }
            0x20
        }
        Packet::Publish(p) => {
            put_str(&mut b, p.topic.as_str())?;
            if p.qos != QoS::AtMostOnce {
                let id = p.packet_id.ok_or(MqttError::Protocol(
                    "QoS 1 or 2 PUBLISH without a packet id",
                ))?;
                b.put_u16(id);
            }
            if v5 {
                props::encode(&p.properties, &mut b)?;
            }
            b.put_slice(&p.payload);
            0x30 | (u8::from(p.dup) << 3) | ((p.qos as u8) << 1) | u8::from(p.retain)
        }
        Packet::PubAck(r) => pub_resp(&mut b, r, v5, 0x40)?,
        Packet::PubRec(r) => pub_resp(&mut b, r, v5, 0x50)?,
        Packet::PubRel(r) => pub_resp(&mut b, r, v5, 0x62)?,
        Packet::PubComp(r) => pub_resp(&mut b, r, v5, 0x70)?,
        Packet::Subscribe(s) => {
            b.put_u16(s.packet_id);
            if v5 {
                props::encode(&s.properties, &mut b)?;
            }
            for f in &s.filters {
                put_str(&mut b, f.filter.as_str())?;
                let o = &f.options;
                let mut byte = o.qos as u8;
                if v5 {
                    byte |= (u8::from(o.no_local) << 2)
                        | (u8::from(o.retain_as_published) << 3)
                        | ((o.retain_handling & 0x03) << 4);
                }
                b.put_u8(byte);
            }
            0x82
        }
        Packet::SubAck(s) => {
            b.put_u16(s.packet_id);
            if v5 {
                props::encode(&s.properties, &mut b)?;
            }
            b.put_slice(&s.reason_codes);
            0x90
        }
        Packet::Unsubscribe(u) => {
            b.put_u16(u.packet_id);
            if v5 {
                props::encode(&u.properties, &mut b)?;
            }
            for f in &u.filters {
                put_str(&mut b, f.as_str())?;
            }
            0xA2
        }
        Packet::UnsubAck(u) => {
            b.put_u16(u.packet_id);
            if v5 {
                props::encode(&u.properties, &mut b)?;
                b.put_slice(&u.reason_codes);
            }
            0xB0
        }
        Packet::PingReq => 0xC0,
        Packet::PingResp => 0xD0,
        Packet::Disconnect(d) => {
            if v5 {
                short_tail(&mut b, d.reason_code, &d.properties)?;
            }
            0xE0
        }
        Packet::Auth(a) => {
            if !v5 {
                return Err(MqttError::Protocol("AUTH in MQTT 3.1.1"));
            }
            short_tail(&mut b, a.reason_code, &a.properties)?;
            0xF0
        }
    };
    let len = u32::try_from(b.len())
        .ok()
        .filter(|n| *n <= crate::MAX_REMAINING_LENGTH)
        .ok_or(MqttError::TooLarge {
            declared: u32::try_from(b.len()).unwrap_or(u32::MAX),
            limit: crate::MAX_REMAINING_LENGTH,
        })?;
    out.reserve(1 + varint_len(b.len()) + b.len());
    out.put_u8(first);
    put_varint(out, len)?;
    out.put_slice(&b);
    Ok(())
}

fn pub_resp(b: &mut BytesMut, r: &PubResp, v5: bool, first: u8) -> Result<u8, MqttError> {
    b.put_u16(r.packet_id);
    if v5 && (r.reason_code != 0 || !props::is_empty(&r.properties)) {
        b.put_u8(r.reason_code);
        if !props::is_empty(&r.properties) {
            props::encode(&r.properties, b)?;
        }
    }
    Ok(first)
}

fn short_tail(b: &mut BytesMut, reason: u8, p: &Properties) -> Result<(), MqttError> {
    if reason != 0 || !props::is_empty(p) {
        b.put_u8(reason);
        if !props::is_empty(p) {
            props::encode(p, b)?;
        }
    }
    Ok(())
}
