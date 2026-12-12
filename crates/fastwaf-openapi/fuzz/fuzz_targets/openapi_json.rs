#![no_main]

use fastwaf_openapi::{ImportOptions, import};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let options = ImportOptions::new("fuzz");
    let mut doc = Vec::with_capacity(data.len() + 64);
    doc.extend_from_slice(br#"{"openapi":"3.1.0","info":{"title":"f","version":"1"},"paths":"#);
    doc.extend_from_slice(data);
    doc.push(b'}');
    let _ = import(&doc, &options);
    if data.first() == Some(&b'{') {
        let _ = import(data, &options);
    }
});
