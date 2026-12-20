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
fn gw7_client_sends_nothing_else_before_connack_when_holding_is_off() {
    for v in [Version::V311, Version::V5] {
        let mut h = Host::new(Limits {
            max_pre_connack_packets: 0,
            ..Limits::default()
        });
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

/// Records whether each judged PUBLISH or SUBSCRIBE saw an authenticated session; denies
/// topics and filters under `deny/`.
#[derive(Default)]
struct SeenAuth(Vec<(String, bool)>);

impl Judge for SeenAuth {
    fn judge(&mut self, session: &SessionView<'_>, subject: &Subject<'_>) -> Verdict {
        let key = match subject {
            Subject::Connect { .. } => return Verdict::Allow,
            Subject::Publish { topic, .. } => topic.to_string(),
            Subject::Subscribe { filter, .. } => filter.to_string(),
        };
        self.0.push((key.clone(), session.authenticated));
        if key.starts_with("deny/") {
            Verdict::Deny
        } else {
            Verdict::Allow
        }
    }
}

fn pipelined(v: Version, deny_qos: QoS) -> Vec<u8> {
    let mut out = BytesMut::new();
    for p in [
        Packet::Connect(connect(v, "c")),
        subscribe(1, &[("t/#", QoS::AtLeastOnce)]),
        Packet::Publish(publish("deny/x", deny_qos, Some(7))),
        Packet::Publish(publish("t/a", QoS::AtLeastOnce, Some(8))),
        Packet::PingReq,
    ] {
        encode(&p, v, &mut out).unwrap();
    }
    out.to_vec()
}

#[test]
fn gw7_a10_pipelined_packets_wait_for_the_connack_and_meet_the_policy() {
    for (v, deny_qos) in [
        (Version::V5, QoS::AtLeastOnce),
        (Version::V311, QoS::AtMostOnce),
    ] {
        let mut judge = SeenAuth::default();
        let mut h = Host::new(Limits::default());
        let accepted = h.feed(C2S, &pipelined(v, deny_qos), &mut judge);
        assert_eq!(accepted.len(), 5, "{v:?}: {:?}", h.out);
        assert_eq!(
            h.out.to_server.len(),
            1,
            "only the CONNECT before the CONNACK"
        );
        assert!(h.out.to_client.is_empty());
        assert!(judge.0.is_empty(), "nothing judged before the CONNACK");
        let held: usize = accepted[1..].iter().map(Bytes::len).sum();
        assert_eq!(h.session.held_bytes(), held);
        assert!(h.session.state_bytes() >= held);
        h.server(&connack(0), v, &mut judge);
        assert!(!h.done(), "{v:?}: {:?}", h.out);
        assert_eq!(h.session.held_bytes(), 0);
        assert_eq!(
            judge.0,
            vec![
                ("t/#".to_owned(), true),
                ("deny/x".to_owned(), true),
                ("t/a".to_owned(), true)
            ]
        );
        assert_eq!(
            h.out.to_server[1..],
            [
                accepted[1].clone(),
                accepted[3].clone(),
                accepted[4].clone()
            ],
            "SUBSCRIBE, the allowed PUBLISH and PINGREQ, in order"
        );
        assert!(matches!(
            decode_one(&h.out.to_client[0], S2C, Some(v), false)
                .unwrap()
                .packet,
            Packet::ConnAck(ConnAck { reason_code: 0, .. })
        ));
        if v == Version::V5 {
            assert_eq!(h.out.to_client.len(), 2);
            assert_eq!(
                decode_one(&h.out.to_client[1], S2C, Some(v), true)
                    .unwrap()
                    .packet,
                Packet::PubAck(resp(7, 0x87))
            );
        } else {
            assert_eq!(
                h.out.to_client.len(),
                1,
                "a denied QoS 0 PUBLISH is dropped"
            );
        }
    }
}

#[test]
fn gw7_a10_packet_cap_before_connack() {
    for v in [Version::V311, Version::V5] {
        let mut h = Host::new(Limits::default());
        h.client(&Packet::Connect(connect(v, "c")), v, &mut AllowAll);
        for _ in 0..32 {
            h.client(&Packet::PingReq, v, &mut AllowAll);
        }
        assert!(!h.done(), "32 packets are held");
        assert_eq!(h.session.held_bytes(), 64);
        h.client(&Packet::PingReq, v, &mut AllowAll);
        let e = h.out.error.clone().expect("the 33rd packet is refused");
        assert_eq!(e, MqttError::Limit("packets before CONNACK"));
        assert_eq!(
            h.session.goodbye_for(&e),
            (v == Version::V5).then(|| Bytes::from_static(&[0x20, 0x03, 0x00, 0x97, 0x00]))
        );
        assert!(h.session.is_closed());
        assert_eq!(h.session.held_bytes(), 0);
        assert_eq!(h.out.to_server.len(), 1);
    }
}

#[test]
fn gw7_a10_byte_cap_before_connack() {
    let limits = Limits {
        max_pre_connack_bytes: 1000,
        ..Limits::default()
    };
    let big = Packet::Publish(Publish {
        payload: Bytes::from(vec![0u8; 600]),
        ..publish("t", QoS::AtMostOnce, None)
    });
    let mut h = Host::new(limits);
    h.client(
        &Packet::Connect(connect(Version::V5, "c")),
        Version::V5,
        &mut AllowAll,
    );
    h.client(&big, Version::V5, &mut AllowAll);
    assert!(!h.done());
    h.client(&big, Version::V5, &mut AllowAll);
    assert_eq!(
        h.out.error,
        Some(MqttError::Limit("packets before CONNACK"))
    );
    assert_eq!(h.out.to_server.len(), 1);
}

#[test]
fn gw7_a10_refused_connack_drops_the_held_packets() {
    let mut h = Host::new(Limits::default());
    h.client(
        &Packet::Connect(connect(Version::V5, "c")),
        Version::V5,
        &mut AllowAll,
    );
    h.client(
        &Packet::Publish(publish("t", QoS::AtMostOnce, None)),
        Version::V5,
        &mut AllowAll,
    );
    h.server(&connack(0x87), Version::V5, &mut AllowAll);
    let (bye, reason) = h.out.closed.clone().expect("closed");
    assert_eq!(reason, CloseReason::ServerDisconnect);
    assert_eq!(bye.unwrap()[3], 0x87);
    assert_eq!(
        h.out.to_server.len(),
        1,
        "the held PUBLISH never reaches the broker"
    );
    assert_eq!(h.session.held_bytes(), 0);
    let f = decode_one(
        &enc(&Packet::PingReq, Version::V5),
        C2S,
        Some(Version::V5),
        true,
    )
    .unwrap();
    assert!(h.session.process(C2S, f, h.now, &mut AllowAll).is_err());
}

#[test]
fn gw7_a10_held_packet_failing_after_connack_stops_the_replay() {
    let mut aliased = publish("", QoS::AtMostOnce, None);
    aliased.properties.topic_alias = Some(5);
    let mut h = Host::new(Limits::default());
    h.client(
        &Packet::Connect(connect(Version::V5, "c")),
        Version::V5,
        &mut AllowAll,
    );
    h.client(&Packet::Publish(aliased), Version::V5, &mut AllowAll);
    h.client(&Packet::PingReq, Version::V5, &mut AllowAll);
    assert!(!h.done());
    h.server(&connack(0), Version::V5, &mut AllowAll);
    let (bye, reason) = h.out.closed.clone().expect("closed");
    assert_eq!(reason, CloseReason::Protocol);
    assert_eq!(bye, Some(Bytes::from_static(&[0xE0, 0x01, 0x94])));
    assert_eq!(h.out.to_client.len(), 1, "the CONNACK first");
    assert_eq!(h.out.to_server.len(), 1, "nothing after the refused packet");
}

#[test]
fn gw7_a10_enhanced_auth_keeps_the_strict_rule() {
    let mut c = connect(Version::V5, "c");
    c.properties.authentication_method = Some(s("SCRAM-SHA-1"));
    let mut h = Host::new(Limits::default());
    h.client(&Packet::Connect(c), Version::V5, &mut AllowAll);
    h.client(
        &Packet::Publish(publish("t", QoS::AtMostOnce, None)),
        Version::V5,
        &mut AllowAll,
    );
    assert!(matches!(h.out.error, Some(MqttError::Protocol(_))));
    assert_eq!(h.out.to_server.len(), 1);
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

#[test]
fn a14_server_unavailable_after_the_connect_was_forwarded() {
    for (v, frame) in [
        (Version::V5, vec![0x20, 0x03, 0x00, 0x88, 0x00]),
        (Version::V311, vec![0x20, 0x02, 0x00, 0x03]),
    ] {
        let mut h = Host::new(Limits::default());
        h.client(&Packet::Connect(connect(v, "c")), v, &mut AllowAll);
        h.client(
            &Packet::Publish(publish("t", QoS::AtMostOnce, None)),
            v,
            &mut AllowAll,
        );
        assert_eq!(h.out.to_server.len(), 1);
        assert!(h.session.held_bytes() > 0);
        assert_eq!(
            h.session.server_unavailable(None),
            Some(Bytes::from(frame)),
            "{v:?}"
        );
        assert!(h.session.is_closed());
        assert_eq!(h.session.held_bytes(), 0);
        assert_eq!(h.session.server_unavailable(None), None, "only once");
    }
}

#[test]
fn a14_server_unavailable_for_a_connect_that_was_never_forwarded() {
    for (v, code) in [(Version::V5, 0x88), (Version::V311, 0x03)] {
        let mut s = Session::new(Limits::default(), std::time::Instant::now());
        let mut buf = BytesMut::from(&enc(&Packet::Connect(connect(v, "c")), v)[..]);
        let Ok(Decoded::Frame(f)) = s.decoder(C2S).decode(&mut buf) else {
            panic!("CONNECT decodes");
        };
        let bye = s.server_unavailable(Some(&f)).expect("refusal");
        assert_eq!(bye[0], 0x20);
        assert_eq!(bye[3], code, "{v:?}");
        assert!(s.is_closed());
    }
}

#[test]
fn a14_no_server_unavailable_without_a_connect_or_after_the_connack() {
    let mut s = Session::new(Limits::default(), std::time::Instant::now());
    assert_eq!(s.server_unavailable(None), None);
    let mut s = Session::new(Limits::default(), std::time::Instant::now());
    let ping = decode_one(
        &enc(&Packet::PingReq, Version::V5),
        C2S,
        Some(Version::V5),
        true,
    )
    .unwrap();
    assert_eq!(s.server_unavailable(Some(&ping)), None);
    for v in [Version::V5, Version::V311] {
        let mut h = Host::established(v, &mut AllowAll);
        assert_eq!(h.session.server_unavailable(None), None, "{v:?}");
        assert!(h.session.is_closed());
    }
}
