//! Fuzzes the SecLang parser (`fastwaf migrate` reads untrusted rule files with it): no panics,
//! and the result is deterministic.

#![no_main]

use fastwaf_crs::seclang::{
    parse_actions, parse_file, parse_operator, parse_variables, split_args,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let first = parse_file("fuzz.conf", text);
    assert_eq!(first, parse_file("fuzz.conf", text));
    let _ = split_args(text);
    let _ = parse_variables(text);
    let _ = parse_actions(text);
    let _ = parse_operator(text);
});
