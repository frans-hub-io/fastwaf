//! Fuzzes the multipart body parser with the policy's default limits: no panics, and the parts
//! and the outcome do not depend on how the body is split into chunks.

#![no_main]

use fastwaf_engine::multipart::{MultipartError, MultipartLimits, MultipartParser, Part};
use fastwaf_engine::normalize::MediaType;
use libfuzzer_sys::fuzz_target;

const BOUNDARIES: [&str; 4] = [
    "b",
    "----WebKitFormBoundaryAbc123",
    "xyz",
    "a b'()+_,-./:=?",
];

fn run(boundary: &str, data: &[u8], chunk: usize) -> (Option<MultipartError>, Vec<Part>) {
    let limits = MultipartLimits {
        max_parts: 100,
        max_part_header_bytes: 4 * 1024,
        max_filename_bytes: 255,
    };
    let mut p = MultipartParser::new(Some(boundary), limits).expect("valid boundary");
    for c in data.chunks(chunk.max(1)) {
        if let Err(e) = p.feed(c) {
            return (Some(e), p.into_parts().into_iter().map(strip).collect());
        }
    }
    let err = p.finish().err();
    (err, p.into_parts())
}

fn strip(mut p: Part) -> Part {
    p.data.clear();
    p.size = 0;
    p
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    if sel & 0x80 != 0 {
        if let Ok(m) = MediaType::parse(rest) {
            if let Some(b) = m.boundary.as_deref() {
                let _ = MultipartParser::new(
                    Some(b),
                    MultipartLimits {
                        max_parts: 8,
                        max_part_header_bytes: 1024,
                        max_filename_bytes: 64,
                    },
                );
            }
        }
        return;
    }
    let boundary = BOUNDARIES[usize::from(sel & 3)];
    let chunk = usize::from(sel >> 2) % 23 + 1;
    let whole = run(boundary, rest, rest.len().max(1));
    if whole.0.is_none() {
        let split = run(boundary, rest, chunk);
        assert_eq!(whole, split);
    } else {
        let split = run(boundary, rest, chunk);
        assert_eq!(whole.0, split.0);
    }
});
