//! The session behaviour table of contract §4.1, row by row, for both versions.

mod common;

use std::time::Duration;

use bytes::Bytes;
use common::*;
use fastwaf_mqtt::*;

const V5: Version = Version::V5;
const V311: Version = Version::V311;
const C2S: Direction = Direction::ClientToServer;
const S2C: Direction = Direction::ServerToClient;

fn packet(b: &Bytes, dir: Direction, v: Version) -> Packet {
    let connack = b[0] >> 4 == 2;
    decode_one(b, dir, Some(v), !connack).unwrap().packet
}

#[test]
fn connect_denied() {
    for (v, expected) in [
        (V5, &[0x20, 0x03, 0x00, 0x87, 0x00][..]),
        (V311, &[0x20, 0x02, 0x00, 0x05]),
    ] {
        let mut h = Host::new(Limits::default());
        h.client(
            &Packet::Connect(connect(v, "denied")),
            v,
            &mut Rules::default(),
        );
        assert!(h.out.to_server.is_empty());
        assert_eq!(
            h.out.closed,
            Some((Some(Bytes::copy_from_slice(expected)), CloseReason::Denied))
        );
        assert!(h.session.is_closed());
    }
}

#[test]
fn will_topic_denied() {
    for v in [V5, V311] {
        let mut c = connect(v, "c");
        c.will = Some(Will {
            properties: Properties::default(),
            topic: s("deny/will"),
            payload: Bytes::from_static(b"bye"),
            qos: QoS::AtLeastOnce,
            retain: true,
        });
        let mut h = Host::new(Limits::default());
        h.client(&Packet::Connect(c), v, &mut Rules::default());
        let (frame, reason) = h.out.closed.clone().unwrap();
        assert_eq!(reason, CloseReason::Denied);
        match packet(&frame.unwrap(), S2C, v) {
            Packet::ConnAck(a) => assert_eq!(a.reason_code, if v == V5 { 0x87 } else { 5 }),
            p => panic!("{p:?}"),
        }
    }
}

#[test]
fn connect_allowed_is_forwarded_and_judged_with_its_will() {
    struct Capture(Vec<String>);
    impl Judge for Capture {
        fn judge(&mut self, view: &SessionView<'_>, s: &Subject<'_>) -> Verdict {
            assert_eq!(view.client_id, None, "identity is stored after the verdict");
            self.0.push(format!("{s:?}"));
            Verdict::Allow
        }
    }
    let mut c = connect(V311, "dev-1");
    c.username = Some(s("alice"));
    c.password = Some(Bytes::from_static(b"pw"));
    c.will = Some(Will {
        properties: Properties::default(),
        topic: s("status/dev-1"),
        payload: Bytes::from_static(b"offline"),
        qos: QoS::AtLeastOnce,
        retain: true,
    });
    let mut h = Host::new(Limits::default());
    let mut j = Capture(Vec::new());
    let raw = h.client(&Packet::Connect(c), V311, &mut j);
    assert_eq!(
        h.out.to_server, raw,
        "MQTT 3.1.1 CONNECT is forwarded unchanged"
    );
    assert!(j.0[0].contains("status/dev-1") && j.0[0].contains("alice"));
    let view = h.session.view();
    assert_eq!(view.client_id, Some("dev-1"));
    assert_eq!(view.username, Some("alice"));
    assert!(!view.authenticated);
    h.server(&connack(0), V311, &mut j);
    assert!(h.session.view().authenticated);
}

#[test]
fn inbound_publish_denied() {
    for v in [V5, V311] {
        let mut h = Host::established(v, &mut AllowAll);
        let mut j = Rules::default();
        h.client(
            &Packet::Publish(publish("deny/a", QoS::AtMostOnce, None)),
            v,
            &mut j,
        );
        assert!(h.out.to_server.is_empty() && h.out.to_client.is_empty() && !h.done());
        h.client(
            &Packet::Publish(publish("deny/a", QoS::AtLeastOnce, Some(7))),
            v,
            &mut j,
        );
        if v == V5 {
            assert_eq!(
                packet(&h.out.to_client[0], S2C, v),
                Packet::PubAck(resp(7, 0x87))
            );
            h.client(
                &Packet::Publish(publish("deny/a", QoS::ExactlyOnce, Some(8))),
                v,
                &mut j,
            );
            assert_eq!(
                packet(&h.out.to_client[1], S2C, v),
                Packet::PubRec(resp(8, 0x87))
            );
            assert!(h.out.to_server.is_empty() && !h.done());
            h.client(&Packet::PubRel(resp(8, 0)), v, &mut j);
            assert_eq!(
                packet(&h.out.to_client[2], S2C, v),
                Packet::PubComp(resp(8, 0x92)),
                "a PUBREL after a refused PUBREC is answered, not forwarded"
            );
            assert!(h.out.to_server.is_empty());
            h.client(
                &Packet::Publish(publish("deny/a", QoS::ExactlyOnce, Some(8))),
                v,
                &mut j,
            );
            h.client(
                &Packet::Publish(publish("ok/a", QoS::ExactlyOnce, Some(8))),
                v,
                &mut j,
            );
            h.client(&Packet::PubRel(resp(8, 0)), v, &mut j);
            assert_eq!(
                h.out.to_server.len(),
                2,
                "PUBLISH and PUBREL of the reused id go up"
            );
        } else {
            assert!(h.out.to_client.is_empty() && h.out.to_server.is_empty());
            assert_eq!(h.out.closed, Some((None, CloseReason::DeniedNoNack)));
        }
    }
}

#[test]
fn outbound_publish_denied_is_acknowledged_upstream() {
    for v in [V5, V311] {
        let mut h = Host::established(v, &mut AllowAll);
        let mut j = Rules::default();
        h.server(
            &Packet::Publish(publish("deny/x", QoS::AtMostOnce, None)),
            v,
            &mut j,
        );
        h.server(
            &Packet::Publish(publish("deny/x", QoS::AtLeastOnce, Some(3))),
            v,
            &mut j,
        );
        h.server(
            &Packet::Publish(publish("deny/x", QoS::ExactlyOnce, Some(4))),
            v,
            &mut j,
        );
        assert!(h.out.to_client.is_empty());
        assert_eq!(
            packet(&h.out.to_server[0], C2S, v),
            Packet::PubAck(resp(3, 0))
        );
        assert_eq!(
            packet(&h.out.to_server[1], C2S, v),
            Packet::PubRec(resp(4, 0))
        );
        h.server(&Packet::PubRel(resp(4, 0)), v, &mut j);
        assert_eq!(
            packet(&h.out.to_server[2], C2S, v),
            Packet::PubComp(resp(4, 0))
        );
        assert!(h.out.to_client.is_empty(), "the client never saw id 4");
        h.server(
            &Packet::Publish(publish("ok/x", QoS::ExactlyOnce, Some(4))),
            v,
            &mut j,
        );
        h.server(&Packet::PubRel(resp(4, 0)), v, &mut j);
        assert_eq!(
            h.out.to_client.len(),
            2,
            "id 4 reused: PUBLISH and PUBREL reach the client"
        );
        assert!(!h.done());
    }
}

#[test]
fn denied_qos2_deliveries_in_flight_are_bounded() {
    let mut h = Host::established(V5, &mut AllowAll);
    let mut j = Rules::default();
    for id in 1..=1024u16 {
        h.server(
            &Packet::Publish(publish("deny/x", QoS::ExactlyOnce, Some(id))),
            V5,
            &mut j,
        );
    }
    assert!(!h.done());
    h.server(
        &Packet::Publish(publish("deny/x", QoS::ExactlyOnce, Some(1))),
        V5,
        &mut j,
    );
    assert!(!h.done(), "a duplicate of a tracked id is answered again");
    h.server(
        &Packet::Publish(publish("deny/x", QoS::ExactlyOnce, Some(1025))),
        V5,
        &mut j,
    );
    assert!(matches!(h.out.error, Some(MqttError::Limit(_))));
}

#[test]
fn subscribe_some_filters_denied_suback_spliced() {
    for (v, refusal) in [(V5, 0x87u8), (V311, 0x80)] {
        let mut h = Host::established(v, &mut AllowAll);
        let mut j = Rules::default();
        h.client(
            &subscribe(
                9,
                &[
                    ("ok/1", QoS::AtLeastOnce),
                    ("deny/2", QoS::AtMostOnce),
                    ("ok/3", QoS::ExactlyOnce),
                    ("$share/g/deny/4", QoS::AtMostOnce),
                ],
            ),
            v,
            &mut j,
        );
        assert_eq!(
            j.seen,
            vec!["ok/1", "deny/2", "ok/3", "deny/4"],
            "share prefix removed"
        );
        match packet(&h.out.to_server[0], C2S, v) {
            Packet::Subscribe(s) => {
                assert_eq!(s.packet_id, 9);
                let f: Vec<_> = s
                    .filters
                    .iter()
                    .map(|f| f.filter.as_str().to_owned())
                    .collect();
                assert_eq!(f, vec!["ok/1", "ok/3"]);
                assert_eq!(s.filters[1].options.qos, QoS::ExactlyOnce);
            }
            p => panic!("{p:?}"),
        }
        h.server(&suback(9, &[0x01, 0x02]), v, &mut j);
        assert_eq!(
            packet(&h.out.to_client[0], S2C, v),
            suback(9, &[0x01, refusal, 0x02, refusal])
        );
    }
}

#[test]
fn subscribe_all_allowed_is_forwarded_unchanged() {
    let mut h = Host::established(V5, &mut AllowAll);
    let raw = h.client(
        &subscribe(2, &[("a/#", QoS::AtLeastOnce)]),
        V5,
        &mut AllowAll,
    );
    assert_eq!(h.out.to_server, raw);
    let raw = h.server(&suback(2, &[1]), V5, &mut AllowAll);
    assert_eq!(h.out.to_client, raw);
}

#[test]
fn subscribe_all_filters_denied_suback_from_the_session() {
    for (v, refusal) in [(V5, 0x87u8), (V311, 0x80)] {
        let mut h = Host::established(v, &mut AllowAll);
        h.client(
            &subscribe(
                5,
                &[("deny/a", QoS::AtMostOnce), ("deny/b", QoS::AtMostOnce)],
            ),
            v,
            &mut Rules::default(),
        );
        assert!(h.out.to_server.is_empty());
        assert_eq!(
            packet(&h.out.to_client[0], S2C, v),
            suback(5, &[refusal, refusal])
        );
        h.server(&suback(5, &[0]), v, &mut AllowAll);
        assert!(
            matches!(h.out.error, Some(MqttError::Protocol(_))),
            "no SUBSCRIBE is pending for id 5"
        );
    }
}

#[test]
fn suback_count_must_match_mqtt_3_8_4_6() {
    let mut h = Host::established(V5, &mut AllowAll);
    h.client(
        &subscribe(2, &[("a", QoS::AtMostOnce), ("b", QoS::AtMostOnce)]),
        V5,
        &mut AllowAll,
    );
    h.server(&suback(2, &[0]), V5, &mut AllowAll);
    assert!(matches!(h.out.error, Some(MqttError::Protocol(_))));
    assert!(h.out.to_client.is_empty());
}

#[test]
fn subscribe_packet_id_in_use_and_in_flight_cap() {
    let mut h = Host::established(V5, &mut AllowAll);
    h.client(&subscribe(2, &[("a", QoS::AtMostOnce)]), V5, &mut AllowAll);
    h.client(&subscribe(2, &[("b", QoS::AtMostOnce)]), V5, &mut AllowAll);
    assert!(matches!(h.out.error, Some(MqttError::Protocol(_))));
    let mut h = Host::established(V5, &mut AllowAll);
    for id in 1..=1024u16 {
        h.client(&subscribe(id, &[("a", QoS::AtMostOnce)]), V5, &mut AllowAll);
    }
    assert!(!h.done());
    h.client(
        &subscribe(1025, &[("a", QoS::AtMostOnce)]),
        V5,
        &mut AllowAll,
    );
    assert!(matches!(h.out.error, Some(MqttError::Limit(_))));
}

#[test]
fn verdict_close_revokes_the_session() {
    for (v, frame) in [
        (V5, Some(Bytes::from_static(&[0xE0, 0x01, 0x87]))),
        (V311, None),
    ] {
        let mut h = Host::established(v, &mut AllowAll);
        h.client(
            &Packet::Publish(publish("close/now", QoS::AtLeastOnce, Some(1))),
            v,
            &mut Rules::default(),
        );
        assert_eq!(h.out.closed, Some((frame.clone(), CloseReason::Revoked)));
        assert!(h.out.to_server.is_empty());
        let mut h = Host::established(v, &mut AllowAll);
        h.server(
            &Packet::Publish(publish("close/now", QoS::AtMostOnce, None)),
            v,
            &mut Rules::default(),
        );
        assert_eq!(h.out.closed, Some((frame, CloseReason::Revoked)));
        assert!(h.out.to_client.is_empty());
    }
}

#[test]
fn server_goodbye_once_a_connect_was_forwarded() {
    for v in [V5, V311] {
        let mut h = Host::new(Limits::default());
        assert_eq!(h.session.server_goodbye(), None);
        assert_eq!(h.session.keep_alive(), 0);
        h.client(
            &Packet::Connect(connect(v, "denied")),
            v,
            &mut Rules::default(),
        );
        assert_eq!(
            h.session.server_goodbye(),
            None,
            "a refused CONNECT never reached the broker"
        );
        let mut h = Host::established(v, &mut AllowAll);
        assert!(h.session.keep_alive() > 0);
        h.client(
            &Packet::Publish(publish("close/now", QoS::AtLeastOnce, Some(1))),
            v,
            &mut Rules::default(),
        );
        assert_eq!(
            h.out.closed.as_ref().map(|c| c.1),
            Some(CloseReason::Revoked)
        );
        let bye = h
            .session
            .server_goodbye()
            .expect("after a forwarded CONNECT");
        assert_eq!(&bye[..], &[0xE0, 0x00]);
        match packet(&bye, C2S, v) {
            Packet::Disconnect(d) => assert_eq!(d.reason_code, 0),
            p => panic!("{p:?}"),
        }
    }
}

fn with_alias(topic: &str, alias: u16, qos: QoS, id: Option<u16>) -> Packet {
    let mut p = publish(topic, qos, id);
    p.properties.topic_alias = Some(alias);
    Packet::Publish(p)
}

/// CONNECT with Topic Alias Maximum 10 and a CONNACK with 10.
fn alias_session() -> Host {
    let mut h = Host::new(Limits::default());
    let mut c = connect(V5, "c");
    c.properties.topic_alias_maximum = Some(10);
    h.client(&Packet::Connect(c), V5, &mut AllowAll);
    let mut a = ConnAck {
        session_present: false,
        reason_code: 0,
        properties: Properties::default(),
    };
    a.properties.topic_alias_maximum = Some(10);
    h.server(&Packet::ConnAck(a), V5, &mut AllowAll);
    h.out = Out::default();
    h
}

#[test]
fn v5_3_3_2_3_4_topic_alias_resolved_per_direction_before_judging() {
    for dir in [C2S, S2C] {
        let mut h = alias_session();
        let mut j = Rules::default();
        let send = |h: &mut Host, p: &Packet, j: &mut Rules| match dir {
            C2S => h.client(p, V5, j),
            S2C => h.server(p, V5, j),
        };
        send(
            &mut h,
            &with_alias("ok/a", 1, QoS::AtMostOnce, None),
            &mut j,
        );
        let raw = send(&mut h, &with_alias("", 1, QoS::AtMostOnce, None), &mut j);
        assert_eq!(j.seen, vec!["ok/a", "ok/a"]);
        let out = match dir {
            C2S => &h.out.to_server,
            S2C => &h.out.to_client,
        };
        assert_eq!(
            out[1], raw[0],
            "receiver knows the alias: forwarded unchanged"
        );
        send(&mut h, &with_alias("", 2, QoS::AtMostOnce, None), &mut j);
        assert!(
            matches!(h.out.error, Some(MqttError::Protocol(_))),
            "alias 2 not set"
        );
    }
}

#[test]
fn topic_alias_above_the_maximum_is_refused() {
    let mut h = alias_session();
    h.client(
        &with_alias("a", 11, QoS::AtMostOnce, None),
        V5,
        &mut AllowAll,
    );
    assert_eq!(h.out.error, Some(MqttError::TopicAlias));
    assert_eq!(
        h.session.goodbye_for(&MqttError::TopicAlias),
        Some(Bytes::from_static(&[0xE0, 0x01, 0x94]))
    );
    let mut h = Host::established(V5, &mut AllowAll);
    h.client(
        &with_alias("a", 1, QoS::AtMostOnce, None),
        V5,
        &mut AllowAll,
    );
    assert_eq!(
        h.out.error,
        Some(MqttError::TopicAlias),
        "no Topic Alias Maximum: 0"
    );
}

#[test]
fn alias_set_by_a_refused_publish_is_sent_with_its_topic_next_time() {
    let mut h = alias_session();
    struct Flip(bool);
    impl Judge for Flip {
        fn judge(&mut self, _: &SessionView<'_>, _: &Subject<'_>) -> Verdict {
            if self.0 {
                Verdict::Allow
            } else {
                Verdict::Deny
            }
        }
    }
    h.client(
        &with_alias("t/1", 3, QoS::AtMostOnce, None),
        V5,
        &mut Flip(true),
    );
    h.client(
        &with_alias("t/2", 3, QoS::AtMostOnce, None),
        V5,
        &mut Flip(false),
    );
    assert_eq!(h.out.to_server.len(), 1);
    h.client(
        &with_alias("", 3, QoS::AtLeastOnce, Some(5)),
        V5,
        &mut Flip(true),
    );
    match packet(&h.out.to_server[1], C2S, V5) {
        Packet::Publish(p) => {
            assert_eq!(p.topic.as_str(), "t/2");
            assert_eq!(p.properties.topic_alias, Some(3));
            assert_eq!(p.packet_id, Some(5));
        }
        p => panic!("{p:?}"),
    }
    let raw = h.client(
        &with_alias("", 3, QoS::AtMostOnce, None),
        V5,
        &mut Flip(true),
    );
    assert_eq!(h.out.to_server[2], raw[0], "now known: unchanged");
}

#[test]
fn connect_and_connack_clamped_to_limits() {
    let mut h = Host::new(Limits::default());
    let mut c = connect(V5, "c");
    c.properties.topic_alias_maximum = Some(500);
    c.properties.maximum_packet_size = Some(10_000_000);
    h.client(&Packet::Connect(c), V5, &mut AllowAll);
    let Packet::Connect(sent) = decode_one(&h.out.to_server[0], C2S, None, false)
        .unwrap()
        .packet
    else {
        panic!()
    };
    assert_eq!(sent.properties.topic_alias_maximum, Some(64));
    assert_eq!(sent.properties.maximum_packet_size, Some(262_144));
    assert_eq!(sent.properties.receive_maximum, Some(1024));
    let mut a = ConnAck {
        session_present: false,
        reason_code: 0,
        properties: Properties::default(),
    };
    a.properties.topic_alias_maximum = Some(65_535);
    a.properties.receive_maximum = Some(20);
    a.properties.server_keep_alive = Some(10);
    a.properties.assigned_client_identifier = Some(s("auto-1"));
    h.server(&Packet::ConnAck(a), V5, &mut AllowAll);
    let Packet::ConnAck(got) = packet(&h.out.to_client[0], S2C, V5) else {
        panic!()
    };
    assert_eq!(got.properties.topic_alias_maximum, Some(64));
    assert_eq!(got.properties.receive_maximum, Some(20));
    assert_eq!(got.properties.maximum_packet_size, Some(262_144));
    assert_eq!(got.properties.assigned_client_identifier, Some(s("auto-1")));
    assert_eq!(h.session.view().client_id, Some("auto-1"));
    let start = h.now;
    assert_eq!(
        h.session.next_deadline(),
        Some(start + Duration::from_secs(15))
    );
}

#[test]
fn v311_connect_and_connack_are_not_rewritten() {
    let mut h = Host::new(Limits::default());
    let raw = h.client(&Packet::Connect(connect(V311, "c")), V311, &mut AllowAll);
    assert_eq!(h.out.to_server, raw);
    let raw = h.server(&connack(0), V311, &mut AllowAll);
    assert_eq!(h.out.to_client, raw);
}

#[test]
fn broker_refusal_is_forwarded_and_closes() {
    for (v, code) in [(V5, 0x86u8), (V311, 4)] {
        let mut h = Host::new(Limits::default());
        h.client(&Packet::Connect(connect(v, "c")), v, &mut AllowAll);
        let raw = h.server(&connack(code), v, &mut AllowAll);
        assert_eq!(
            h.out.closed,
            Some((Some(raw[0].clone()), CloseReason::ServerDisconnect))
        );
        assert!(!h.session.view().authenticated);
    }
}

#[test]
fn keep_alive_one_and_a_half_times_mqtt_3_1_2_24() {
    let mut h = Host::established(V311, &mut AllowAll);
    let t0 = h.now;
    assert_eq!(
        h.session.next_deadline(),
        Some(t0 + Duration::from_secs(45))
    );
    h.now = t0 + Duration::from_secs(40);
    h.client(&Packet::PingReq, V311, &mut AllowAll);
    assert_eq!(
        h.session.next_deadline(),
        Some(t0 + Duration::from_secs(85))
    );
    h.server(&Packet::PingResp, V311, &mut AllowAll);
    assert_eq!(
        h.session.next_deadline(),
        Some(t0 + Duration::from_secs(85)),
        "server traffic does not count"
    );
    assert_eq!(
        h.session.on_deadline(t0 + Duration::from_secs(84)),
        Ok(vec![])
    );
    let e = h
        .session
        .on_deadline(t0 + Duration::from_secs(85))
        .unwrap_err();
    assert!(matches!(e, MqttError::Timeout(_)));
    let mut h5 = Host::established(V5, &mut AllowAll);
    let e = h5
        .session
        .on_deadline(h5.now + Duration::from_secs(45))
        .unwrap_err();
    assert_eq!(
        h5.session.goodbye_for(&e),
        Some(Bytes::from_static(&[0xE0, 0x01, 0x8D]))
    );
    let mut c = connect(V311, "c");
    c.keep_alive = 0;
    let mut h = Host::new(Limits::default());
    h.client(&Packet::Connect(c), V311, &mut AllowAll);
    h.server(&connack(0), V311, &mut AllowAll);
    assert_eq!(h.session.next_deadline(), None);
}

#[test]
fn connack_must_follow_within_connect_timeout() {
    let mut h = Host::new(Limits::default());
    h.now += Duration::from_secs(3);
    h.client(&Packet::Connect(connect(V5, "c")), V5, &mut AllowAll);
    assert_eq!(
        h.session.next_deadline(),
        Some(h.now + Duration::from_secs(5))
    );
    let e = h
        .session
        .on_deadline(h.now + Duration::from_secs(5))
        .unwrap_err();
    assert!(matches!(e, MqttError::Timeout(_)));
}

#[test]
fn goodbye_for_the_staged_drain() {
    let mut h = Host::established(V5, &mut AllowAll);
    assert_eq!(
        h.session.goodbye(),
        vec![Action::Close {
            to_client: Some(Bytes::from_static(&[0xE0, 0x01, 0x8B])),
            reason: CloseReason::Drain
        }]
    );
    assert!(h.session.goodbye().is_empty());
    let mut h = Host::established(V311, &mut AllowAll);
    assert_eq!(
        h.session.goodbye(),
        vec![Action::Close {
            to_client: None,
            reason: CloseReason::Drain
        }]
    );
    let mut h = Host::new(Limits::default());
    h.client(&Packet::Connect(connect(V5, "c")), V5, &mut AllowAll);
    assert_eq!(
        h.session.goodbye(),
        vec![Action::Close {
            to_client: None,
            reason: CloseReason::Drain
        }],
        "no DISCONNECT before CONNACK [MQTT-3.14.0-1]"
    );
}

#[test]
fn disconnects() {
    let mut h = Host::established(V5, &mut AllowAll);
    let raw = h.client(
        &Packet::Disconnect(Disconnect {
            reason_code: 4,
            properties: Properties::default(),
        }),
        V5,
        &mut AllowAll,
    );
    assert_eq!(h.out.to_server, raw);
    assert_eq!(h.out.closed, Some((None, CloseReason::ClientDisconnect)));
    let mut h = Host::established(V5, &mut AllowAll);
    let raw = h.server(
        &Packet::Disconnect(Disconnect {
            reason_code: 0x8B,
            properties: Properties::default(),
        }),
        V5,
        &mut AllowAll,
    );
    assert_eq!(
        h.out.closed,
        Some((Some(raw[0].clone()), CloseReason::ServerDisconnect))
    );
}

#[test]
fn frames_after_close_are_refused() {
    let mut h = Host::established(V5, &mut AllowAll);
    h.session.goodbye();
    let f = decode_one(&enc(&Packet::PingReq, V5), C2S, Some(V5), true).unwrap();
    assert!(h.session.process(C2S, f, h.now, &mut AllowAll).is_err());
}

#[test]
fn passthrough_packets_are_forwarded_unchanged() {
    let mut h = Host::established(V5, &mut AllowAll);
    let mut raws = Vec::new();
    for p in [
        Packet::PubAck(resp(1, 0)),
        Packet::PubRec(resp(2, 0x10)),
        Packet::PubRel(resp(2, 0)),
        Packet::PubComp(resp(2, 0)),
        Packet::PingReq,
        Packet::Unsubscribe(Unsubscribe {
            packet_id: 4,
            properties: Properties::default(),
            filters: vec![s("a/#")],
        }),
    ] {
        raws.extend(h.client(&p, V5, &mut AllowAll));
    }
    assert_eq!(h.out.to_server, raws);
    let mut raws = Vec::new();
    for p in [
        Packet::PubAck(resp(1, 0x87)),
        Packet::PubRec(resp(2, 0)),
        Packet::PubComp(resp(2, 0x92)),
        Packet::PingResp,
        Packet::UnsubAck(UnsubAck {
            packet_id: 4,
            properties: Properties::default(),
            reason_codes: vec![0x11],
        }),
    ] {
        raws.extend(h.server(&p, V5, &mut AllowAll));
    }
    assert_eq!(h.out.to_client, raws);
    assert!(!h.done());
}

#[test]
fn state_bytes_grow_with_the_alias_tables_and_stay_within_their_bound() {
    let mut h = alias_session();
    let start = h.session.state_bytes();
    let long = "x".repeat(1000);
    for alias in 1..=10_u16 {
        h.client(
            &with_alias(&format!("t/{alias}/{long}"), alias, QoS::AtMostOnce, None),
            V5,
            &mut AllowAll,
        );
        h.server(
            &with_alias(&format!("d/{alias}/{long}"), alias, QoS::AtMostOnce, None),
            V5,
            &mut AllowAll,
        );
    }
    assert!(!h.done(), "{:?}", h.out);
    let grown = h.session.state_bytes();
    assert!(
        grown >= start + 20 * 1000,
        "two tables of 10 topics: {start} -> {grown}"
    );
    let limits = Limits::default();
    let bound =
        2 * usize::from(limits.max_topic_aliases) * (usize::from(limits.max_topic_len) + 48)
            + usize::from(limits.max_inflight)
                * (64 + 2 * usize::from(limits.max_filters_per_subscribe))
            + 1024;
    assert!(grown <= bound);
}
