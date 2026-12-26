//! Decode and session throughput on one core: a stream of PUBLISH frames read in 16 KiB
//! chunks, decoded, and passed through an established `Session` with an allow-all judge.
//! Run with `cargo bench -p fastwaf-mqtt --bench decode`.

use std::hint::black_box;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use fastwaf_mqtt::*;

struct AllowAll;

impl Judge for AllowAll {
    fn judge(&mut self, _: &SessionView<'_>, _: &Subject<'_>) -> Verdict {
        Verdict::Allow
    }
}

fn frame(p: &Packet, v: Version) -> Bytes {
    let mut out = BytesMut::new();
    encode(p, v, &mut out).expect("encode");
    out.freeze()
}

fn publish(i: usize, payload: usize, v: Version) -> Bytes {
    let mut properties = Properties::default();
    if v == Version::V5 {
        properties.user = vec![(
            MqttStr::new(Bytes::from_static(b"trace")).expect("str"),
            MqttStr::new(Bytes::from_static(b"0af7651916cd43dd")).expect("str"),
        )];
    }
    frame(
        &Packet::Publish(Publish {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: MqttStr::new(Bytes::from(format!(
                "tenant{}/devices/dev{}/telemetry",
                i % 100,
                i % 1000
            )))
            .expect("str"),
            packet_id: Some((i % 65_535) as u16 + 1),
            properties,
            payload: Bytes::from(vec![0x5a; payload]),
        }),
        v,
    )
}

fn established(v: Version) -> Session {
    let now = Instant::now();
    let mut s = Session::new(Limits::default(), now);
    let connect = Packet::Connect(Connect {
        version: v,
        clean_start: true,
        keep_alive: 0,
        properties: Properties::default(),
        client_id: MqttStr::new(Bytes::from_static(b"bench")).expect("str"),
        will: None,
        username: None,
        password: None,
    });
    let connack = Packet::ConnAck(ConnAck {
        session_present: false,
        reason_code: 0,
        properties: Properties::default(),
    });
    for (dir, p) in [
        (Direction::ClientToServer, connect),
        (Direction::ServerToClient, connack),
    ] {
        let mut buf = BytesMut::from(&frame(&p, v)[..]);
        let Ok(Decoded::Frame(f)) = s.decoder(dir).decode(&mut buf) else {
            panic!("handshake frame")
        };
        s.process(dir, f, now, &mut AllowAll).expect("handshake");
    }
    s
}

fn run(v: Version, payload: usize, with_session: bool) -> (Duration, usize, usize) {
    let frames = 200_000;
    let stream: Vec<u8> = (0..frames)
        .flat_map(|i| publish(i, payload, v).to_vec())
        .collect();
    let mut session = established(v);
    let now = Instant::now();
    let start = Instant::now();
    let mut buf = BytesMut::with_capacity(64 * 1024);
    let mut decoded = 0usize;
    for chunk in stream.chunks(16 * 1024) {
        buf.extend_from_slice(chunk);
        loop {
            match session.decoder(Direction::ClientToServer).decode(&mut buf) {
                Ok(Decoded::Frame(f)) => {
                    decoded += 1;
                    if with_session {
                        let actions = session
                            .process(Direction::ClientToServer, f, now, &mut AllowAll)
                            .expect("process");
                        black_box(actions);
                    } else {
                        black_box(f);
                    }
                }
                Ok(Decoded::NeedMore { .. }) => break,
                Err(e) => panic!("{e}"),
            }
        }
    }
    (start.elapsed(), decoded, stream.len())
}

fn main() {
    for v in [Version::V311, Version::V5] {
        for payload in [64usize, 256, 4096] {
            for with_session in [false, true] {
                let (t, n, bytes) = run(v, payload, with_session);
                let secs = t.as_secs_f64();
                println!(
                    "{:<5} payload {:>5} B {:<16} {:>9.0} frames/s {:>8.1} MiB/s {:>6.0} ns/frame",
                    format!("{v:?}"),
                    payload,
                    if with_session {
                        "decode+session"
                    } else {
                        "decode"
                    },
                    n as f64 / secs,
                    bytes as f64 / secs / (1024.0 * 1024.0),
                    t.as_nanos() as f64 / n as f64
                );
            }
        }
    }
}
