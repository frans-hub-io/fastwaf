//! The boundaries of the strict framing filter against those of hyper, on arbitrary bytes
//! (`tests/differential/mod.rs`).

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/differential/mod.rs"]
mod differential;

fuzz_target!(|data: &[u8]| {
    differential::compare(data);
});
