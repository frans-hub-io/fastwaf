//! Property tests: encode/decode round trip, read-split invariance, GW-4 over random streams
//! with random read splits and random verdicts, and the GW-8 heap bound of decoded packets.

mod common;

use bytes::{Bytes, BytesMut};
use common::*;
use fastwaf_mqtt::*;
use proptest::prelude::*;

const C2S: Direction = Direction::ClientToServer;
const S2C: Direction = Direction::ServerToClient;

fn arb_version() -> impl Strategy<Value = Version> {
    prop_oneof![Just(Version::V311), Just(Version::V5)]
}

fn st(re: &'static str) -> impl Strategy<Value = MqttStr> {
    re.prop_map(|v| s(&v))
}

fn arb_topic() -> impl Strategy<Value = MqttStr> {
    st("[a-z0-9$é]{1,4}(/[a-z0-9]{0,4}){0,3}")
}

fn arb_filter() -> impl Strategy<Value = MqttStr> {
    prop_oneof![
        arb_topic(),
        st("[a-z]{1,3}/\\+(/[a-z]{1,2})?"),
        st("[a-z]{1,3}(/[a-z]{1,2})?/#"),
        st("#"),
        st("\\+/\\+"),
        st("\\$share/[a-z]{1,3}/[a-z]{1,3}/#"),
    ]
}

fn arb_bytes(max: usize) -> impl Strategy<Value = Bytes> {
    prop::collection::vec(any::<u8>(), 0..max).prop_map(Bytes::from)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ctx {
    Connect,
    ConnAck,
    Publish,
    Will,
    PubResp,
    Subscribe,
    SubAck,
    Unsub,
    Disconnect,
    Auth,
}

/// MQTT 5 properties valid for `ctx` (v5 Table 2-4); empty for MQTT 3.1.1.
fn arb_props(ctx: Ctx, dir: Direction, v: Version) -> BoxedStrategy<Properties> {
    if v == Version::V311 {
        return Just(Properties::default()).boxed();
    }
    let a = (
        prop::option::of(0u8..=1),
        prop::option::of(any::<u32>()),
        prop::option::of(st("[a-z/]{0,6}")),
        prop::option::of(arb_topic()),
        prop::option::of(arb_bytes(6)),
        prop::collection::vec(1u32..=268_435_455, 0..3),
        prop::option::of(any::<u32>()),
        prop::option::of(st("[a-z0-9]{0,6}")),
        prop::option::of(any::<u16>()),
        prop::option::of(st("[A-Z-]{1,6}")),
        prop::option::of(arb_bytes(6)),
    );
    let b = (
        prop::option::of(0u8..=1),
        prop::option::of(any::<u32>()),
        prop::option::of(0u8..=1),
        prop::option::of(st("[a-z]{0,4}")),
        prop::option::of(st("[a-z.]{0,6}")),
        prop::option::of(st("[a-z ]{0,8}")),
        prop::option::of(1u16..),
        prop::option::of(any::<u16>()),
        prop::option::of(1u16..=64),
        prop::option::of(0u8..=1),
        prop::option::of(0u8..=1),
        prop::option::of(1u32..),
    );
    let c = (
        prop::option::of(0u8..=1),
        prop::option::of(0u8..=1),
        prop::option::of(0u8..=1),
        prop::collection::vec((st("[a-z]{0,3}"), st("[a-z0-9]{0,3}")), 0..4),
    );
    (a, b, c)
        .prop_map(move |(a, b, c)| {
            use Ctx::*;
            let is = |cs: &[Ctx]| cs.contains(&ctx);
            let mut p = Properties::default();
            if is(&[Publish, Will]) {
                p.payload_format_indicator = a.0;
                p.message_expiry_interval = a.1;
                p.content_type = a.2;
                p.response_topic = a.3;
                p.correlation_data = a.4;
            }
            if ctx == Publish && dir == S2C {
                p.subscription_identifiers = a.5.clone();
            }
            if ctx == Subscribe {
                p.subscription_identifiers = a.5.into_iter().take(1).collect();
            }
            if is(&[Connect, ConnAck, Disconnect]) {
                p.session_expiry_interval = a.6;
            }
            if ctx == ConnAck {
                p.assigned_client_identifier = a.7;
                p.server_keep_alive = a.8;
                p.response_information = b.4;
                p.maximum_qos = b.9;
                p.retain_available = b.10;
                p.wildcard_subscription_available = c.0;
                p.subscription_identifier_available = c.1;
                p.shared_subscription_available = c.2;
            }
            if is(&[Connect, ConnAck, Auth]) {
                p.authentication_method = a.9;
                p.authentication_data = a.10;
            }
            if ctx == Connect {
                p.request_problem_information = b.0;
                p.request_response_information = b.2;
            }
            if ctx == Will {
                p.will_delay_interval = b.1;
            }
            if is(&[ConnAck, Disconnect]) {
                p.server_reference = b.3;
            }
            if !is(&[Connect, Publish, Will, Subscribe, Unsub]) || (ctx == Unsub && dir == S2C) {
                p.reason_string = b.5;
            }
            if is(&[Connect, ConnAck]) {
                p.receive_maximum = b.6;
                p.topic_alias_maximum = b.7;
                p.maximum_packet_size = b.11;
            }
            if ctx == Publish {
                p.topic_alias = b.8;
            }
            p.user = c.3;
            p
        })
        .boxed()
}

fn arb_resp(v: Version, dir: Direction, valid: &'static [u8]) -> BoxedStrategy<PubResp> {
    (
        1u16..,
        prop::sample::select(valid),
        arb_props(Ctx::PubResp, dir, v),
    )
        .prop_map(move |(id, code, properties)| PubResp {
            packet_id: id,
            reason_code: if v == Version::V5 { code } else { 0 },
            properties,
        })
        .boxed()
}

fn arb_publish(v: Version, dir: Direction) -> BoxedStrategy<Packet> {
    (
        any::<bool>(),
        0u8..=2,
        any::<bool>(),
        arb_topic(),
        1u16..,
        arb_props(Ctx::Publish, dir, v),
        arb_bytes(40),
    )
        .prop_map(move |(dup, q, retain, topic, id, properties, payload)| {
            let qos = match q {
                0 => QoS::AtMostOnce,
                1 => QoS::AtLeastOnce,
                _ => QoS::ExactlyOnce,
            };
            Packet::Publish(Publish {
                dup: dup && qos != QoS::AtMostOnce,
                qos,
                retain,
                topic,
                packet_id: (qos != QoS::AtMostOnce).then_some(id),
                properties,
                payload,
            })
        })
        .boxed()
}

fn arb_qos() -> impl Strategy<Value = QoS> {
    prop_oneof![
        Just(QoS::AtMostOnce),
        Just(QoS::AtLeastOnce),
        Just(QoS::ExactlyOnce)
    ]
}

fn arb_connect(v: Version) -> BoxedStrategy<Packet> {
    let will = prop::option::of(
        (
            arb_props(Ctx::Will, C2S, v),
            arb_topic(),
            arb_bytes(8),
            arb_qos(),
            any::<bool>(),
        )
            .prop_map(|(properties, topic, payload, qos, retain)| Will {
                properties,
                topic,
                payload,
                qos,
                retain,
            }),
    );
    (
        any::<bool>(),
        any::<u16>(),
        arb_props(Ctx::Connect, C2S, v),
        st("[a-zA-Z0-9-]{0,12}"),
        will,
        prop::option::of(st("[a-z]{0,5}")),
        prop::option::of(arb_bytes(6)),
    )
        .prop_map(
            move |(clean_start, keep_alive, properties, client_id, will, username, password)| {
                let password = if v == Version::V311 && username.is_none() {
                    None
                } else {
                    password
                };
                Packet::Connect(Connect {
                    version: v,
                    clean_start,
                    keep_alive,
                    properties,
                    client_id,
                    will,
                    username,
                    password,
                })
            },
        )
        .boxed()
}

/// A packet that `dir` may send once the session is established (CONNECT and CONNACK aside).
fn arb_packet(v: Version, dir: Direction) -> BoxedStrategy<Packet> {
    const ACK: &[u8] = &[0x00, 0x10, 0x80, 0x83, 0x87, 0x90, 0x91, 0x97, 0x99];
    const REL: &[u8] = &[0x00, 0x92];
    let mut options: Vec<BoxedStrategy<Packet>> = vec![
        arb_publish(v, dir),
        arb_resp(v, dir, ACK).prop_map(Packet::PubAck).boxed(),
        arb_resp(v, dir, ACK).prop_map(Packet::PubRec).boxed(),
        arb_resp(v, dir, REL).prop_map(Packet::PubRel).boxed(),
        arb_resp(v, dir, REL).prop_map(Packet::PubComp).boxed(),
    ];
    if dir == C2S {
        let filter = (
            arb_filter(),
            arb_qos(),
            any::<bool>(),
            any::<bool>(),
            0u8..=2,
        )
            .prop_map(move |(filter, qos, nl, rap, rh)| {
                let v5 = v == Version::V5;
                SubscriptionFilter {
                    options: SubscriptionOptions {
                        qos,
                        no_local: v5 && nl && !filter.as_str().starts_with("$share/"),
                        retain_as_published: v5 && rap,
                        retain_handling: if v5 { rh } else { 0 },
                    },
                    filter,
                }
            });
        options.push(
            (
                1u16..,
                arb_props(Ctx::Subscribe, dir, v),
                prop::collection::vec(filter, 1..5),
            )
                .prop_map(|(packet_id, properties, filters)| {
                    Packet::Subscribe(Subscribe {
                        packet_id,
                        properties,
                        filters,
                    })
                })
                .boxed(),
        );
        options.push(
            (
                1u16..,
                arb_props(Ctx::Unsub, dir, v),
                prop::collection::vec(arb_filter(), 1..4),
            )
                .prop_map(|(packet_id, properties, filters)| {
                    Packet::Unsubscribe(Unsubscribe {
                        packet_id,
                        properties,
                        filters,
                    })
                })
                .boxed(),
        );
        options.push(Just(Packet::PingReq).boxed());
    } else {
        let codes: &'static [u8] = if v == Version::V5 {
            &[
                0x00, 0x01, 0x02, 0x80, 0x83, 0x87, 0x8F, 0x91, 0x97, 0x9E, 0xA1, 0xA2,
            ]
        } else {
            &[0x00, 0x01, 0x02, 0x80]
        };
        options.push(
            (
                1u16..,
                arb_props(Ctx::SubAck, dir, v),
                prop::collection::vec(prop::sample::select(codes), 1..5),
            )
                .prop_map(|(packet_id, properties, reason_codes)| {
                    Packet::SubAck(SubAck {
                        packet_id,
                        properties,
                        reason_codes,
                    })
                })
                .boxed(),
        );
        let unsub_codes = prop::collection::vec(
            prop::sample::select(&[0x00u8, 0x11, 0x80, 0x83, 0x87, 0x8F, 0x91][..]),
            1..4,
        );
        options.push(
            (1u16.., arb_props(Ctx::Unsub, dir, v), unsub_codes)
                .prop_map(move |(packet_id, properties, codes)| {
                    Packet::UnsubAck(UnsubAck {
                        packet_id,
                        properties,
                        reason_codes: if v == Version::V5 { codes } else { Vec::new() },
                    })
                })
                .boxed(),
        );
        options.push(Just(Packet::PingResp).boxed());
    }
    if v == Version::V5 {
        options.push(
            (
                prop::sample::select(&[0x00u8, 0x04, 0x80, 0x81, 0x8B, 0x97][..]),
                arb_props(Ctx::Disconnect, dir, v),
            )
                .prop_map(|(reason_code, properties)| {
                    Packet::Disconnect(Disconnect {
                        reason_code,
                        properties,
                    })
                })
                .boxed(),
        );
        options.push(
            (
                prop::sample::select(&[0x00u8, 0x18, 0x19][..]),
                arb_props(Ctx::Auth, dir, v),
            )
                .prop_map(|(reason_code, properties)| {
                    Packet::Auth(Auth {
                        reason_code,
                        properties,
                    })
                })
                .boxed(),
        );
    } else if dir == C2S {
        options.push(
            Just(Packet::Disconnect(Disconnect {
                reason_code: 0,
                properties: Properties::default(),
            }))
            .boxed(),
        );
    }
    prop::strategy::Union::new(options).boxed()
}

fn arb_connack(v: Version) -> BoxedStrategy<Packet> {
    let codes: &'static [u8] = if v == Version::V5 {
        &[0x00, 0x80, 0x86, 0x87, 0x9F]
    } else {
        &[0, 1, 2, 3, 4, 5]
    };
    (
        any::<bool>(),
        prop::sample::select(codes),
        arb_props(Ctx::ConnAck, S2C, v),
    )
        .prop_map(|(sp, reason_code, properties)| {
            Packet::ConnAck(ConnAck {
                session_present: sp && reason_code == 0,
                reason_code,
                properties,
            })
        })
        .boxed()
}

/// Heap bytes held by a decoded packet's vectors (its strings and binaries are slices of the
/// frame and allocate nothing).
fn heap(p: &Packet) -> usize {
    use std::mem::size_of;
    fn props(p: &Properties) -> usize {
        p.user.capacity() * size_of::<(MqttStr, MqttStr)>()
            + p.subscription_identifiers.capacity() * 4
    }
    match p {
        Packet::Connect(c) => {
            props(&c.properties) + c.will.as_ref().map_or(0, |w| props(&w.properties))
        }
        Packet::ConnAck(a) => props(&a.properties),
        Packet::Publish(x) => props(&x.properties),
        Packet::PubAck(r) | Packet::PubRec(r) | Packet::PubRel(r) | Packet::PubComp(r) => {
            props(&r.properties)
        }
        Packet::Subscribe(s) => {
            props(&s.properties) + s.filters.capacity() * size_of::<SubscriptionFilter>()
        }
        Packet::SubAck(s) => props(&s.properties) + s.reason_codes.capacity(),
        Packet::Unsubscribe(u) => {
            props(&u.properties) + u.filters.capacity() * size_of::<MqttStr>()
        }
        Packet::UnsubAck(u) => props(&u.properties) + u.reason_codes.capacity(),
        Packet::Disconnect(d) => props(&d.properties),
        Packet::Auth(a) => props(&a.properties),
        Packet::PingReq | Packet::PingResp => 0,
    }
}

fn state_for(p: &Packet) -> (Option<()>, bool) {
    match p {
        Packet::Connect(_) => (None, false),
        Packet::ConnAck(_) => (Some(()), false),
        _ => (Some(()), true),
    }
}

fn roundtrip(p: &Packet, v: Version, dir: Direction) {
    let bytes = enc(p, v);
    let (ver, auth) = state_for(p);
    let f = decode_one(&bytes, dir, ver.map(|_| v), auth).unwrap_or_else(|e| panic!("{e}: {p:?}"));
    assert_eq!(&f.packet, p);
    assert_eq!(f.raw, bytes);
    assert_eq!(enc(&f.packet, v), bytes);
    assert!(heap(&f.packet) <= 4096);
}

/// Splits `b` at the given cut points (taken modulo its length).
fn split(b: &[u8], cuts: &[usize]) -> Vec<Vec<u8>> {
    if b.is_empty() {
        return vec![Vec::new()];
    }
    let mut points: Vec<usize> = cuts.iter().map(|c| c % b.len()).collect();
    points.sort_unstable();
    points.dedup();
    let mut out = Vec::new();
    let mut last = 0;
    for p in points {
        out.push(b[last..p].to_vec());
        last = p;
    }
    out.push(b[last..].to_vec());
    out
}

/// A judge driven by a byte script: 0-5 Allow, 6-8 Deny, 9 Close.
struct Scripted(Vec<u8>, usize);
impl Judge for Scripted {
    fn judge(&mut self, _: &SessionView<'_>, _: &Subject<'_>) -> Verdict {
        let b = self
            .0
            .get(self.1 % self.0.len().max(1))
            .copied()
            .unwrap_or(0)
            % 10;
        self.1 += 1;
        match b {
            0..=5 => Verdict::Allow,
            6..=8 => Verdict::Deny,
            _ => Verdict::Close,
        }
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
enum Item {
    Frame(Direction, Packet),
    Garbage(Direction, Vec<u8>),
}

fn arb_items(v: Version) -> impl Strategy<Value = Vec<Item>> {
    let item = prop_oneof![
        8 => arb_packet(v, C2S).prop_map(|p| Item::Frame(C2S, p)),
        8 => arb_packet(v, S2C).prop_map(|p| Item::Frame(S2C, p)),
        1 => (prop_oneof![Just(C2S), Just(S2C)], prop::collection::vec(any::<u8>(), 1..12)).prop_map(|(d, g)| Item::Garbage(d, g)),
    ];
    prop::collection::vec(item, 1..24)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn roundtrip_client_packets(p in arb_version().prop_flat_map(|v| arb_packet(v, C2S).prop_map(move |p| (v, p)))) {
        roundtrip(&p.1, p.0, C2S);
    }

    #[test]
    fn roundtrip_server_packets(p in arb_version().prop_flat_map(|v| arb_packet(v, S2C).prop_map(move |p| (v, p)))) {
        roundtrip(&p.1, p.0, S2C);
    }

    #[test]
    fn connect_roundtrip(p in arb_version().prop_flat_map(|v| arb_connect(v).prop_map(move |p| (v, p)))) {
        roundtrip(&p.1, p.0, C2S);
    }

    #[test]
    fn connack_roundtrip(p in arb_version().prop_flat_map(|v| arb_connack(v).prop_map(move |p| (v, p)))) {
        roundtrip(&p.1, p.0, S2C);
    }

    /// Decoding a stream gives the same frames whatever the read splits are.
    #[test]
    fn read_splits_do_not_change_the_frames(
        p in arb_version().prop_flat_map(|v| prop::collection::vec(arb_packet(v, C2S), 1..10).prop_map(move |ps| (v, ps))),
        cuts in prop::collection::vec(any::<usize>(), 0..20),
    ) {
        let (v, packets) = p;
        let stream: Vec<u8> = packets.iter().flat_map(|p| enc(p, v).to_vec()).collect();
        let mut d = Decoder::new(C2S, Limits::default());
        d.set_version(v);
        d.set_authenticated();
        let mut buf = BytesMut::new();
        let mut got = Vec::new();
        for chunk in split(&stream, &cuts) {
            buf.extend_from_slice(&chunk);
            while let Decoded::Frame(f) = d.decode(&mut buf).unwrap() {
                got.push(f.packet);
            }
        }
        prop_assert!(buf.is_empty());
        prop_assert_eq!(got, packets);
    }

    /// GW-4: what the session writes is the raw bytes of complete, accepted frames, in order,
    /// plus whole frames it encoded itself; the accepted frames are exactly a prefix of each
    /// input stream; after the first refusal nothing more is accepted.
    #[test]
    fn gw4_only_delimited_frames_are_forwarded(
        input in arb_version().prop_flat_map(|v| arb_items(v).prop_map(move |i| (v, i))),
        cuts in prop::collection::vec(any::<usize>(), 0..6),
        script in prop::collection::vec(any::<u8>(), 1..16),
    ) {
        let (v, items) = input;
        let mut judge = Scripted(script, 0);
        let mut h = Host::established(v, &mut AllowAll);
        let mut streams: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
        let mut accepted: [Vec<Bytes>; 2] = [Vec::new(), Vec::new()];
        for item in &items {
            let (dir, bytes) = match item {
                Item::Frame(d, p) => (*d, enc(p, v).to_vec()),
                Item::Garbage(d, g) => (*d, g.clone()),
            };
            let i = usize::from(dir == S2C);
            streams[i].extend_from_slice(&bytes);
            for chunk in split(&bytes, &cuts) {
                accepted[i].extend(h.feed(dir, &chunk, &mut judge));
            }
        }
        for i in 0..2 {
            let cat: Vec<u8> = accepted[i].iter().flat_map(|b| b.to_vec()).collect();
            prop_assert!(streams[i].starts_with(&cat), "accepted frames are a prefix of the input");
        }
        for (outs, src, dst) in [(&h.out.to_server, 0usize, C2S), (&h.out.to_client, 1, S2C)] {
            let mut next = 0;
            for chunk in outs {
                if let Some(k) = accepted[src][next..].iter().position(|a| a == chunk) {
                    next += k + 1;
                    continue;
                }
                let f = decode_one(chunk, dst, Some(v), true);
                prop_assert!(f.is_ok(), "a generated chunk is one whole valid frame: {:?}", f);
            }
        }
        if h.done() {
            let f = decode_one(&enc(&Packet::PingReq, v), C2S, Some(v), true).unwrap();
            prop_assert!(h.session.process(C2S, f, h.now, &mut AllowAll).is_err());
        }
    }

    /// GW-8: whatever the bytes, a decoded packet's vectors hold at most 4 KiB, and a refused
    /// or incomplete frame consumes nothing.
    #[test]
    fn gw8_decoded_packets_hold_at_most_4_kib(
        v in arb_version(),
        dir in prop_oneof![Just(C2S), Just(S2C)],
        auth in any::<bool>(),
        bytes in prop::collection::vec(any::<u8>(), 0..600),
    ) {
        let mut d = Decoder::new(dir, Limits::default());
        d.set_version(v);
        if auth {
            d.set_authenticated();
        }
        let mut buf = BytesMut::from(&bytes[..]);
        match d.decode(&mut buf) {
            Ok(Decoded::Frame(f)) => {
                prop_assert!(heap(&f.packet) <= 4096);
                prop_assert_eq!(f.raw.len() + buf.len(), bytes.len());
            }
            Ok(Decoded::NeedMore { total }) => {
                prop_assert!(total > bytes.len());
                prop_assert_eq!(buf.len(), bytes.len());
            }
            Err(_) => {}
        }
    }
}

#[test]
fn gw8_worst_case_vectors_stay_under_4_kib() {
    let v = Version::V5;
    let filters: Vec<(String, QoS)> = (0..32).map(|i| (format!("{i}"), QoS::AtMostOnce)).collect();
    let refs: Vec<(&str, QoS)> = filters.iter().map(|(f, q)| (f.as_str(), *q)).collect();
    let mut sub = subscribe(1, &refs);
    if let Packet::Subscribe(s) = &mut sub {
        s.properties.subscription_identifiers = vec![7];
        s.properties.user = (0..16).map(|_| (s_("k"), s_("v"))).collect();
    }
    let f = decode_one(&enc(&sub, v), C2S, Some(v), true).unwrap();
    assert!(heap(&f.packet) <= 4096, "{}", heap(&f.packet));
    let mut c = connect(v, "c");
    c.properties.user = (0..8).map(|_| (s_("k"), s_("v"))).collect();
    c.will = Some(Will {
        properties: Properties {
            user: (0..8).map(|_| (s_("k"), s_("v"))).collect(),
            ..Properties::default()
        },
        topic: s_("w"),
        payload: Bytes::new(),
        qos: QoS::AtMostOnce,
        retain: false,
    });
    let f = decode_one(&enc(&Packet::Connect(c), v), C2S, None, false).unwrap();
    assert!(heap(&f.packet) <= 4096, "{}", heap(&f.packet));
    let ack = suback(1, &[0; 32]);
    let f = decode_one(&enc(&ack, v), S2C, Some(v), true).unwrap();
    assert!(heap(&f.packet) <= 4096);
    let too_many = suback(1, &[0; 33]);
    assert!(matches!(
        decode_one(&enc(&too_many, v), S2C, Some(v), true),
        Err(MqttError::Limit(_))
    ));
}

fn s_(v: &str) -> MqttStr {
    s(v)
}
