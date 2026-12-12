//! Fuzzes path normalization and query parsing: no panics, the canonical form starts with `/`,
//! and decoding the canonical form gives the decoded form.

#![no_main]

use fastwaf_engine::normalize::{decode_canonical, normalize_path, parse_args, split_path_query};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (path, query) = split_path_query(data);
    let n = normalize_path(path);
    assert!(n.canonical.starts_with('/'));
    assert_eq!(decode_canonical(&n.canonical), n.decoded);
    if let Some(q) = query {
        if let Ok(args) = parse_args(q, 1000) {
            assert!(args.len() <= 1000);
        }
    }
});
