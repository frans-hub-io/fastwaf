//! Decodes arbitrary bytes in both directions and versions, pre-auth and authenticated, with
//! random read splits. Asserts GW-4 (the frames are exactly a prefix of the input, nothing is
//! consumed by a refusal or an incomplete frame, an error is final) and GW-8 (one `decode`
//! call allocates at most the frame length plus 4 KiB).
//!
//! Input: byte 0 selects the state (bit 0 direction, bits 1-2 version: 0 none, 1 3.1.1,
//! 2-3 5; bit 3 authenticated), byte 1 seeds the read splits, the rest is the stream.

#![no_main]

use bytes::BytesMut;
use fastwaf_mqtt::{Decoded, Decoder, Direction, Limits, Version};
use fastwaf_mqtt_fuzz::{FRAME_SLACK, allocated, chunks, reset};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [mode, seed, stream @ ..] = data else {
        return;
    };
    let dir = if mode & 1 == 0 {
        Direction::ClientToServer
    } else {
        Direction::ServerToClient
    };
    let mut d = Decoder::new(dir, Limits::default());
    match (mode >> 1) & 3 {
        0 => {}
        1 => d.set_version(Version::V311),
        _ => d.set_version(Version::V5),
    }
    if mode & 8 != 0 {
        d.set_authenticated();
    }
    let cap = d.cap() as usize;
    let mut buf = BytesMut::with_capacity(stream.len());
    let mut consumed: Vec<u8> = Vec::with_capacity(stream.len());
    'outer: for chunk in chunks(stream, *seed) {
        buf.extend_from_slice(chunk);
        loop {
            let before = buf.len();
            reset();
            let r = d.decode(&mut buf);
            let used = allocated();
            match r {
                Ok(Decoded::Frame(f)) => {
                    assert!(f.raw.len() <= cap, "frame above the cap");
                    assert_eq!(before - buf.len(), f.raw.len());
                    assert!(
                        used <= f.raw.len() + FRAME_SLACK,
                        "GW-8: {used} bytes for a {} byte frame",
                        f.raw.len()
                    );
                    consumed.extend_from_slice(&f.raw);
                }
                Ok(Decoded::NeedMore { total }) => {
                    assert_eq!(buf.len(), before, "nothing consumed");
                    assert!(total > before && total <= cap + 5);
                    assert!(
                        used <= FRAME_SLACK,
                        "GW-8: {used} bytes for an incomplete frame"
                    );
                    break;
                }
                Err(_) => {
                    assert!(
                        used <= before + FRAME_SLACK,
                        "GW-8: {used} bytes on a refusal"
                    );
                    let again = buf.len();
                    assert!(d.decode(&mut buf).is_err(), "a decoder error is final");
                    assert_eq!(buf.len(), again);
                    break 'outer;
                }
            }
        }
    }
    assert!(
        stream.starts_with(&consumed),
        "GW-4: frames are a prefix of the input"
    );
});
