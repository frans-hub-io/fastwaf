#![no_main]

use fastwaf_openapi::{ImportOptions, import};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let options = ImportOptions::new("fuzz");
    let _ = import(data, &options);
    let mut doc = b"openapi: 3.0.3\ninfo: {title: f, version: '1'}\npaths:\n".to_vec();
    doc.extend_from_slice(data);
    let _ = import(&doc, &options);
});
