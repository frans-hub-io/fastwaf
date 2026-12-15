//! Fuzzes request body decompression (gzip, deflate, br) with small limits: no panics, output
//! never exceeds `maxBytes`, and the result does not depend on how the input is chunked.

#![no_main]

use fastwaf_engine::decompress::{Coding, DecodeError, DecodeLimits, Decoder};
use libfuzzer_sys::fuzz_target;

const MAX_BYTES: u64 = 1 << 20;

fn run(coding: Coding, data: &[u8], chunk: usize) -> (Result<(), DecodeError>, Vec<u8>) {
    let mut out = Vec::new();
    let mut dec = Decoder::new(
        coding,
        DecodeLimits {
            max_bytes: MAX_BYTES,
            max_ratio: 100,
        },
    );
    let mut emit = |b: &[u8]| {
        out.extend_from_slice(b);
        Ok(())
    };
    let mut res = Ok(());
    for c in data.chunks(chunk.max(1)) {
        res = dec.feed(c, &mut emit);
        if res.is_err() {
            break;
        }
    }
    if res.is_ok() {
        res = dec.finish(&mut emit);
    }
    assert!(dec.total_out() <= MAX_BYTES);
    (res, out)
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let coding = match sel % 3 {
        0 => Coding::Gzip,
        1 => Coding::Deflate,
        _ => Coding::Brotli,
    };
    let chunk = usize::from(sel >> 2) % 19 + 1;
    let whole = run(coding, rest, rest.len().max(1));
    assert!(whole.1.len() as u64 <= MAX_BYTES);
    let split = run(coding, rest, chunk);
    assert_eq!(whole.0.is_ok(), split.0.is_ok());
    if whole.0.is_ok() {
        assert_eq!(whole.1, split.1);
    }
});
