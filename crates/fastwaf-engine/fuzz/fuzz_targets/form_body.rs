//! Fuzzes the urlencoded form body parser the pipeline calls (`parse_args` with the policy's
//! `maxArgs`): no panics, the argument count never exceeds the limit, and re-parsing is stable.

#![no_main]

use fastwaf_engine::normalize::{form_decode, parse_args};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, body)) = data.split_first() else {
        return;
    };
    let max_args = u32::from(sel % 32) + 1;
    match parse_args(body, max_args) {
        Ok(args) => {
            assert!(args.len() <= max_args as usize);
            for a in &args {
                assert!(a.has_value || a.value.is_empty());
            }
            let again = parse_args(body, max_args).expect("deterministic");
            assert_eq!(args, again);
        }
        Err(_) => {
            let all = parse_args(body, u32::MAX).expect("unbounded parse");
            assert!(all.len() > max_args as usize);
        }
    }
    let (decoded, _) = form_decode(body);
    assert!(decoded.len() <= body.len());
});
