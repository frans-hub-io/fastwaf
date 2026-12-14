//! Fuzzes XML body decoding and extraction with the pipeline's limits: no panics.

#![no_main]

use fastwaf_engine::xml::{XmlBody, XmlLimits, decode_xml_body, parse_xml};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, body)) = data.split_first() else {
        return;
    };
    let charset = match sel % 4 {
        0 => None,
        1 => Some("utf-8"),
        2 => Some("utf-16"),
        _ => Some("iso-8859-1"),
    };
    let limits = XmlLimits {
        max_depth: 16,
        max_elements: 10_000,
        max_attributes: 64,
        max_text_bytes: 64 * 1024,
    };
    match decode_xml_body(body, charset) {
        XmlBody::Utf8 { text, clean: true } => {
            let _ = parse_xml(&text, &limits);
        }
        _ => {}
    }
});
