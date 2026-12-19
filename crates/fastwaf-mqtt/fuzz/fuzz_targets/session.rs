//! Runs frame sequences in both directions through a `Session` with a random `Judge`, random
//! read splits and random deadlines. Asserts GW-4: what the session writes is the raw bytes of
//! frames it accepted or one whole frame it encoded itself; the accepted frames are exactly a
//! prefix of each direction's input; nothing is accepted after a refusal or a close.
//!
//! Input: byte 0 selects the start (0 fresh, 1 MQTT 3.1.1 established, 2 MQTT 5 established
//! with topic aliases), bytes 1-8 are the judge's script, then records of a control byte
//! (bit 0 direction, bit 1 run the deadline check, bits 2-7 time step) and a length byte.

#![no_main]

use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use fastwaf_mqtt::{
    Action, Decoded, Direction, Judge, Limits, Session, SessionView, Subject, Verdict, Version,
};
use fastwaf_mqtt_fuzz::is_written_frame;
use libfuzzer_sys::fuzz_target;

struct Scripted<'a>(&'a [u8], usize);

impl Judge for Scripted<'_> {
    fn judge(&mut self, _: &SessionView<'_>, _: &Subject<'_>) -> Verdict {
        let b = self
            .0
            .get(self.1 % self.0.len().max(1))
            .copied()
            .unwrap_or(0);
        self.1 += 1;
        match b % 10 {
            0..=5 => Verdict::Allow,
            6..=8 => Verdict::Deny,
            _ => Verdict::Close,
        }
    }
}

const CONNECT_V311: &[u8] = &[
    0x10, 0x0e, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 0x3c, 0x00, 0x02, b'c', b'1',
];
const CONNACK_V311: &[u8] = &[0x20, 0x02, 0x00, 0x00];
const CONNECT_V5: &[u8] = &[
    0x10, 0x12, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x05, 0x02, 0x00, 0x3c, 0x03, 0x22, 0x00, 0x0a,
    0x00, 0x02, b'c', b'1',
];
const CONNACK_V5: &[u8] = &[0x20, 0x06, 0x00, 0x00, 0x03, 0x22, 0x00, 0x0a];

struct Host {
    session: Session,
    bufs: [BytesMut; 2],
    accepted: [Vec<u8>; 2],
    now: Instant,
    done: bool,
    version: Option<Version>,
}

fn idx(dir: Direction) -> usize {
    match dir {
        Direction::ClientToServer => 0,
        Direction::ServerToClient => 1,
    }
}

impl Host {
    fn check(&self, b: &Bytes, dir: Direction, raw: &Bytes, from: Direction) {
        if from != dir || b != raw {
            let v = self
                .session
                .view()
                .version
                .expect("a written frame has a version");
            assert!(
                is_written_frame(b, dir, v),
                "GW-4: {dir:?} write is not one frame: {b:x?}"
            );
        }
    }

    fn feed(&mut self, dir: Direction, chunk: &[u8], judge: &mut dyn Judge) {
        if self.done {
            return;
        }
        self.bufs[idx(dir)].extend_from_slice(chunk);
        loop {
            let mut buf = std::mem::take(&mut self.bufs[idx(dir)]);
            let r = self.session.decoder(dir).decode(&mut buf);
            self.bufs[idx(dir)] = buf;
            let frame = match r {
                Ok(Decoded::NeedMore { .. }) => return,
                Ok(Decoded::Frame(f)) => f,
                Err(e) => {
                    let _ = self.session.goodbye_for(&e);
                    self.done = true;
                    return;
                }
            };
            let raw = frame.raw.clone();
            match self.session.process(dir, frame, self.now, judge) {
                Ok(actions) => {
                    self.accepted[idx(dir)].extend_from_slice(&raw);
                    self.version = self.session.view().version;
                    for a in actions {
                        match a {
                            Action::ToServer(b) => {
                                self.check(&b, Direction::ClientToServer, &raw, dir)
                            }
                            Action::ToClient(b) => {
                                self.check(&b, Direction::ServerToClient, &raw, dir)
                            }
                            Action::Close { to_client, .. } => {
                                if let Some(b) = to_client {
                                    self.check(&b, Direction::ServerToClient, &raw, dir);
                                }
                                assert!(self.session.is_closed());
                                self.done = true;
                                return;
                            }
                        }
                    }
                }
                Err(e) => {
                    if let Some(b) = self.session.goodbye_for(&e) {
                        let v = self.version.unwrap_or(Version::V311);
                        assert!(is_written_frame(&b, Direction::ServerToClient, v));
                    }
                    assert!(self.session.is_closed());
                    self.done = true;
                    return;
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 9 {
        return;
    }
    let start = data[0] % 3;
    let mut judge = Scripted(&data[1..9], 0);
    let now = Instant::now();
    let mut h = Host {
        session: Session::new(Limits::default(), now),
        bufs: [BytesMut::new(), BytesMut::new()],
        accepted: [Vec::new(), Vec::new()],
        now,
        done: false,
        version: None,
    };
    let mut allow = Scripted(&[0], 0);
    let mut inputs: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
    let pre: Option<(&[u8], &[u8])> = match start {
        1 => Some((CONNECT_V311, CONNACK_V311)),
        2 => Some((CONNECT_V5, CONNACK_V5)),
        _ => None,
    };
    if let Some((c, a)) = pre {
        inputs[0].extend_from_slice(c);
        inputs[1].extend_from_slice(a);
        h.feed(Direction::ClientToServer, c, &mut allow);
        h.feed(Direction::ServerToClient, a, &mut allow);
        assert!(!h.done && h.session.view().authenticated);
    }
    let mut rest = &data[9..];
    while let [ctl, len, tail @ ..] = rest {
        let n = usize::from(*len).min(tail.len());
        let (chunk, next) = tail.split_at(n);
        rest = next;
        let dir = if ctl & 1 == 0 {
            Direction::ClientToServer
        } else {
            Direction::ServerToClient
        };
        h.now += Duration::from_millis(u64::from(ctl >> 2) * 250);
        if ctl & 2 != 0 && !h.done {
            if h.session.on_deadline(h.now).is_err() {
                assert!(h.session.is_closed());
                h.done = true;
            }
        }
        if !h.done {
            inputs[idx(dir)].extend_from_slice(chunk);
        }
        h.feed(dir, chunk, &mut judge);
    }
    for i in 0..2 {
        assert!(
            inputs[i].starts_with(&h.accepted[i]),
            "GW-4: accepted frames are a prefix of the input"
        );
    }
    let bye = h.session.goodbye();
    if h.done {
        assert!(bye.is_empty());
    }
    for a in bye {
        if let Action::Close {
            to_client: Some(b), ..
        } = a
        {
            assert_eq!(&b[..], &[0xE0, 0x01, 0x8B]);
        }
    }
    let mut buf = BytesMut::from(&[0xC0u8, 0x00][..]);
    if let Ok(Decoded::Frame(f)) = h
        .session
        .decoder(Direction::ClientToServer)
        .decode(&mut buf)
    {
        assert!(
            h.session
                .process(Direction::ClientToServer, f, h.now, &mut allow)
                .is_err()
        );
    }
});
