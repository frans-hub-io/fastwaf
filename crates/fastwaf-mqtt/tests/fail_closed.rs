//! GW-5 and GW-7: one case per fail-closed rule, with the frame the client gets.

mod common;

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use common::*;
use fastwaf_mqtt::*;

const C2S: Direction = Direction::ClientToServer;
const S2C: Direction = Direction::ServerToClient;

fn decode_err(bytes: &[u8], dir: Direction, v: Option<Version>, auth: bool) -> MqttError {
    decode_one(bytes, dir, v, auth).expect_err("must be refused")
}

fn v5_publish_with_props(props: &[u8]) -> Vec<u8> {
    let mut body = vec![0x00, 0x01, b't'];
    body.push(props.len() as u8);
    body.extend_from_slice(props);
    let mut out = vec![0x30, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

#[test]
fn gw5_unknown_packet_type_mqtt_2_1_2() {
    assert!(matches!(
        decode_err(&[0x00, 0x00], C2S, Some(Version::V5), true),
        MqttError::Malformed(_)
    ));
    assert!(matches!(
        decode_err(&[0xF0, 0x00], C2S, Some(Version::V311), true),
        MqttError::Malformed(_)
    ));
}

#[test]
fn gw5_reserved_flag_bits_mqtt_2_2_2_2() {
    for bytes in [
        &[0x41, 0x02, 0x00, 0x01][..],
        &[0x60, 0x02, 0x00, 0x01],
        &[0x80, 0x06, 0x00, 0x01, 0x00, 0x01, b'a', 0x00],
        &[0xC1, 0x00],
        &[0xE2, 0x00],
    ] {
        assert!(
            matches!(
                decode_err(bytes, C2S, Some(Version::V311), true),
                MqttError::Malformed(_)
            ),
            "{bytes:x?}"
        );
    }
    assert!(matches!(
        decode_err(
            &[0x36, 0x05, 0x00, 0x01, b't', 0x00, 0x01],
            C2S,
            Some(Version::V311),
            true
        ),
        MqttError::Malformed(_)
    ));
    assert!(matches!(
        decode_err(
            &[0x38, 0x03, 0x00, 0x01, b't'],
            C2S,
            Some(Version::V311),
            true
        ),
        MqttError::Malformed(_)
    ));
}

#[test]
fn gw5_non_minimal_or_five_byte_remaining_length_mqtt_1_5_5_1() {
    assert!(matches!(
        decode_err(&[0xC0, 0x80, 0x00], C2S, Some(Version::V5), true),
        MqttError::Malformed(_)
    ));
    let mut d = Decoder::new(C2S, Limits::default());
    d.set_version(Version::V5);
    d.set_authenticated();
    let mut buf = BytesMut::from(&[0x30, 0xff, 0xff, 0xff, 0xff, 0x01][..]);
    assert!(matches!(d.decode(&mut buf), Err(MqttError::Malformed(_))));
}

#[test]
fn gw5_declared_length_above_the_cap_is_refused_before_buffering() {
    let mut d = Decoder::new(C2S, Limits::default());
    let mut buf = BytesMut::from(&[0x10, 0x81, 0x80, 0x01][..]);
    assert_eq!(
        d.decode(&mut buf),
        Err(MqttError::TooLarge {
            declared: 1 + 3 + 16_385,
            limit: 16_384
        })
    );
    assert_eq!(buf.len(), 4, "nothing consumed, nothing buffered");
    let mut buf = BytesMut::from(&[0x10, 0x80, 0x80][..]);
    assert!(matches!(
        Decoder::new(C2S, Limits::default()).decode(&mut buf),
        Err(MqttError::TooLarge { .. })
    ));
    let mut buf = BytesMut::from(&[0x10, 0x80][..]);
    assert_eq!(
        Decoder::new(C2S, Limits::default()).decode(&mut buf),
        Ok(Decoded::NeedMore { total: 3 })
    );
    let mut d = Decoder::new(C2S, Limits::default());
    d.set_version(Version::V311);
    d.set_authenticated();
    let mut buf = BytesMut::from(&[0x30, 0xfd, 0xff, 0x0f][..]);
    assert_eq!(
        d.decode(&mut buf),
        Err(MqttError::TooLarge {
            declared: 1 + 3 + 262_141,
            limit: 262_144
        })
    );
    let mut buf = BytesMut::from(&[0x30, 0xfc, 0xff, 0x0f][..]);
    assert!(d.decode(&mut buf).is_err(), "a decoder error is final");
    assert_eq!(buf.len(), 4);
    let mut d = Decoder::new(C2S, Limits::default());
    d.set_version(Version::V311);
    d.set_authenticated();
    assert_eq!(d.decode(&mut buf), Ok(Decoded::NeedMore { total: 262_144 }));
}

#[test]
fn gw5_unknown_or_duplicate_property_v5_2_2_2_2() {
    let unknown = v5_publish_with_props(&[0x7f, 0x00]);
    assert!(matches!(
        decode_err(&unknown, C2S, Some(Version::V5), true),
        MqttError::Malformed(_)
    ));
    let dup = v5_publish_with_props(&[0x01, 0x00, 0x01, 0x01]);
    assert!(matches!(
        decode_err(&dup, C2S, Some(Version::V5), true),
        MqttError::Protocol(_)
    ));
    let wrong_packet = v5_publish_with_props(&[0x11, 0, 0, 0, 1]);
    assert!(matches!(
        decode_err(&wrong_packet, C2S, Some(Version::V5), true),
        MqttError::Malformed(_)
    ));
}

#[test]
fn gw5_invalid_utf8_or_nul_mqtt_1_5_4() {
    for topic in [&b"\xff"[..], b"a\0b", b"\xed\xa0\x80"] {
        let mut b = vec![0x30, (2 + topic.len()) as u8, 0x00, topic.len() as u8];
        b.extend_from_slice(topic);
        assert!(matches!(
            decode_err(&b, C2S, Some(Version::V311), true),
            MqttError::Malformed(_)
        ));
    }
}

#[test]
fn gw5_wildcard_in_publish_topic_mqtt_3_3_2_2() {
    for t in ["a/+", "#", "a/#"] {
        let p = Packet::Publish(publish("x", QoS::AtMostOnce, None));
        let mut b = enc(&p, Version::V311).to_vec();
        let mut raw = vec![0x30, (2 + t.len()) as u8, 0x00, t.len() as u8];
        raw.extend_from_slice(t.as_bytes());
        b.clear();
        b.extend_from_slice(&raw);
        assert!(matches!(
            decode_err(&b, C2S, Some(Version::V311), true),
            MqttError::Protocol(_)
        ));
    }
}

#[test]
fn gw5_packet_type_not_allowed_in_its_direction() {
    let suback = enc(&suback(1, &[0]), Version::V311);
    assert!(matches!(
        decode_err(&suback, C2S, Some(Version::V311), true),
        MqttError::Protocol(_)
    ));
    let sub = enc(&subscribe(1, &[("a", QoS::AtMostOnce)]), Version::V311);
    assert!(matches!(
        decode_err(&sub, S2C, Some(Version::V311), true),
        MqttError::Protocol(_)
    ));
    assert!(matches!(
        decode_err(&[0xE0, 0x00], S2C, Some(Version::V311), true),
        MqttError::Protocol(_)
    ));
    assert!(matches!(
        decode_err(&[0xD0, 0x00], C2S, Some(Version::V5), true),
        MqttError::Protocol(_)
    ));
}

#[test]
fn gw5_protocol_level_other_than_4_or_5() {
    let mut level3 = vec![0x10, 0x0f, 0x00, 0x06];
    level3.extend_from_slice(b"MQIsdp");
    level3.extend_from_slice(&[0x03, 0x02, 0x00, 0x3c, 0x00, 0x01, b'c']);
    let e = decode_err(&level3, C2S, None, false);
    assert!(matches!(e, MqttError::Unsupported(_)));
    assert_eq!(
        Session::new(Limits::default(), std::time::Instant::now()).goodbye_for(&e),
        Some(Bytes::from_static(&[0x20, 0x02, 0x00, 0x01]))
    );
    let mut c = enc(&Packet::Connect(connect(Version::V311, "c")), Version::V311).to_vec();
    c[8] = 6;
    assert!(matches!(
        decode_err(&c, C2S, None, false),
        MqttError::Unsupported(_)
    ));
}

#[test]
fn gw5_v5_disconnect_with_the_mapped_reason_code_after_connack() {
    let h = Host::established(Version::V5, &mut AllowAll);
    for (e, code) in [
        (MqttError::Malformed("x"), 0x81),
        (MqttError::Protocol("x"), 0x82),
        (MqttError::TopicAlias, 0x94),
        (
            MqttError::TooLarge {
                declared: 2,
                limit: 1,
            },
            0x95,
        ),
        (MqttError::Limit("x"), 0x97),
    ] {
        assert_eq!(
            h.session.goodbye_for(&e),
            Some(Bytes::from(vec![0xE0, 0x01, code]))
        );
    }
    let h = Host::established(Version::V311, &mut AllowAll);
    assert_eq!(h.session.goodbye_for(&MqttError::Malformed("x")), None);
}

#[test]
fn gw5_connect_field_rules_mqtt_3_1_2() {
    let ok = enc(&Packet::Connect(connect(Version::V311, "c")), Version::V311).to_vec();
    let mut reserved = ok.clone();
    reserved[9] |= 0x01;
    assert!(matches!(
        decode_err(&reserved, C2S, None, false),
        MqttError::Malformed(_)
    ));
    let mut will_qos_without_will = ok.clone();
    will_qos_without_will[9] |= 0x08;
    assert!(matches!(
        decode_err(&will_qos_without_will, C2S, None, false),
        MqttError::Malformed(_)
    ));
    let mut long_id = connect(Version::V311, "c");
    long_id.client_id = s(&"x".repeat(129));
    assert!(matches!(
        decode_err(
            &enc(&Packet::Connect(long_id), Version::V311),
            C2S,
            None,
            false
        ),
        MqttError::Limit(_)
    ));
    let mut trailing = ok.clone();
    trailing[1] += 1;
    trailing.push(0);
    assert!(matches!(
        decode_err(&trailing, C2S, None, false),
        MqttError::Malformed(_)
    ));
}

#[test]
fn gw7_first_packet_must_be_connect_mqtt_3_1_0_1() {
    let mut h = Host::new(Limits::default());
    h.client(
        &Packet::Publish(publish("t", QoS::AtMostOnce, None)),
        Version::V311,
        &mut AllowAll,
    );
    assert!(matches!(h.out.error, Some(MqttError::Protocol(_))));
    assert!(h.out.to_server.is_empty());
}

#[test]
fn gw7_connect_exactly_once_mqtt_3_1_0_2() {
    let mut h = Host::new(Limits::default());
    let c = Packet::Connect(connect(Version::V311, "c"));
    h.client(&c, Version::V311, &mut AllowAll);
    h.client(&c, Version::V311, &mut AllowAll);
    assert!(matches!(h.out.error, Some(MqttError::Protocol(_))));
    assert_eq!(h.out.to_server.len(), 1);
}

#[test]
fn gw7_client_sends_nothing_else_before_connack() {
    for v in [Version::V311, Version::V5] {
        let mut h = Host::new(Limits::default());
        h.client(&Packet::Connect(connect(v, "c")), v, &mut AllowAll);
        h.client(
            &Packet::Publish(publish("t", QoS::AtMostOnce, None)),
            v,
            &mut AllowAll,
        );
        assert!(matches!(h.out.error, Some(MqttError::Protocol(_))));
        assert_eq!(h.out.to_server.len(), 1, "only the CONNECT");
        assert_eq!(
            h.session.goodbye_for(h.out.error.as_ref().unwrap()),
            (v == Version::V5).then(|| Bytes::from_static(&[0x20, 0x03, 0x00, 0x82, 0x00]))
        );
    }
}

#[test]
fn gw7_broker_sends_only_connack_auth_or_disconnect_before_connack() {
    let mut h = Host::new(Limits::default());
    h.client(
        &Packet::Connect(connect(Version::V5, "c")),
        Version::V5,
        &mut AllowAll,
    );
    h.server(
        &Packet::Publish(publish("t", QoS::AtMostOnce, None)),
        Version::V5,
        &mut AllowAll,
    );
    assert!(matches!(h.out.error, Some(MqttError::Protocol(_))));
    assert!(h.out.to_client.is_empty());
    let mut h = Host::new(Limits::default());
    h.server(&connack(0), Version::V5, &mut AllowAll);
    assert!(matches!(h.out.error, Some(MqttError::Protocol(_))));
}

fn auth() -> Packet {
    Packet::Auth(Auth {
        reason_code: 0x18,
        properties: Properties {
            authentication_method: Some(s("SCRAM-SHA-1")),
            ..Properties::default()
        },
    })
}

#[test]
fn gw7_at_most_max_auth_steps_auth_packets() {
    let mut c = connect(Version::V5, "c");
    c.properties.authentication_method = Some(s("SCRAM-SHA-1"));
    let mut h = Host::new(Limits::default());
    h.client(&Packet::Connect(c), Version::V5, &mut AllowAll);
    for _ in 0..4 {
        h.client(&auth(), Version::V5, &mut AllowAll);
        h.server(&auth(), Version::V5, &mut AllowAll);
    }
    assert!(!h.done(), "{:?}", h.out);
    assert_eq!(h.out.to_server.len(), 5);
    assert_eq!(h.out.to_client.len(), 4);
    h.client(&auth(), Version::V5, &mut AllowAll);
    assert_eq!(
        h.out.error,
        Some(MqttError::Limit("AUTH packets before CONNACK"))
    );
    assert_eq!(h.out.to_server.len(), 5);
}

#[test]
fn v5_4_12_auth_without_authentication_method_is_a_protocol_error() {
    let mut h = Host::new(Limits::default());
    h.client(
        &Packet::Connect(connect(Version::V5, "c")),
        Version::V5,
        &mut AllowAll,
    );
    h.client(&auth(), Version::V5, &mut AllowAll);
    assert!(matches!(h.out.error, Some(MqttError::Protocol(_))));
}

#[test]
fn gw7_pre_auth_frame_cap_then_max_packet() {
    let big = Packet::Publish(Publish {
        payload: Bytes::from(vec![0u8; 20_000]),
        ..publish("t", QoS::AtMostOnce, None)
    });
    let mut c = connect(Version::V311, "c");
    c.password = Some(Bytes::from(vec![0u8; 16_400]));
    c.username = Some(s("u"));
    let mut h = Host::new(Limits::default());
    h.client(&Packet::Connect(c), Version::V311, &mut AllowAll);
    assert!(matches!(h.out.error, Some(MqttError::TooLarge { .. })));
    let mut h = Host::established(Version::V311, &mut AllowAll);
    h.client(&big, Version::V311, &mut AllowAll);
    assert!(!h.done());
    assert_eq!(h.out.to_server.len(), 1);
}

#[test]
fn gw7_connect_within_connect_timeout() {
    let now = std::time::Instant::now();
    let mut s = Session::new(Limits::default(), now);
    assert_eq!(s.next_deadline(), Some(now + Duration::from_secs(5)));
    assert_eq!(s.on_deadline(now + Duration::from_millis(4999)), Ok(vec![]));
    let e = s.on_deadline(now + Duration::from_secs(5)).unwrap_err();
    assert!(matches!(e, MqttError::Timeout(_)));
    assert_eq!(s.goodbye_for(&e), None);
    assert!(s.is_closed());
    assert_eq!(s.next_deadline(), None);
}
