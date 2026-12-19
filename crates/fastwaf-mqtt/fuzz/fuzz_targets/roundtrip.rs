//! For every frame the decoder accepts: encoding the packet and decoding the result gives the
//! same packet, and encoding is stable (encode, decode, encode gives the same bytes).
//!
//! Input: byte 0 selects the state as in `decode_stream`, the rest is one frame.

#![no_main]

use bytes::BytesMut;
use fastwaf_mqtt::{Decoded, Decoder, Direction, Limits, Packet, Version, encode};
use libfuzzer_sys::fuzz_target;

fn decoder(dir: Direction, v: Option<Version>, auth: bool) -> Decoder {
    let mut d = Decoder::new(dir, Limits::default());
    if let Some(v) = v {
        d.set_version(v);
    }
    if auth {
        d.set_authenticated();
    }
    d
}

fuzz_target!(|data: &[u8]| {
    let [mode, frame @ ..] = data else {
        return;
    };
    let dir = if mode & 1 == 0 {
        Direction::ClientToServer
    } else {
        Direction::ServerToClient
    };
    let v = match (mode >> 1) & 3 {
        0 => None,
        1 => Some(Version::V311),
        _ => Some(Version::V5),
    };
    let auth = mode & 8 != 0;
    let mut buf = BytesMut::from(frame);
    let Ok(Decoded::Frame(f)) = decoder(dir, v, auth).decode(&mut buf) else {
        return;
    };
    let version = match &f.packet {
        Packet::Connect(c) => c.version,
        _ => v.expect("only CONNECT decodes without a version"),
    };
    let mut once = BytesMut::new();
    encode(&f.packet, version, &mut once).expect("an accepted packet encodes");
    assert!(once.len() <= f.raw.len(), "re-encoding never grows a frame");
    let mut again = once.clone();
    match decoder(dir, v, auth).decode(&mut again) {
        Ok(Decoded::Frame(g)) => {
            assert_eq!(g.packet, f.packet, "decode(encode(p)) == p");
            assert!(again.is_empty());
            let mut twice = BytesMut::new();
            encode(&g.packet, version, &mut twice).unwrap();
            assert_eq!(twice, once, "encoding is stable");
        }
        other => panic!("re-encoded frame refused: {other:?}"),
    }
});
