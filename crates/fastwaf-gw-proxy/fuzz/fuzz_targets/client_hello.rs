//! The Passthrough ClientHello parser on arbitrary bytes: it never panics, and a name it
//! returns is a non-empty, lower-case host name of at most 253 bytes. A parse is a pure
//! function of its input.

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../src/hello.rs"]
#[allow(dead_code)]
mod hello;

fuzz_target!(|data: &[u8]| {
    let first = hello::parse_client_hello_sni(data);
    if let Ok(Some(name)) = &first {
        assert!(!name.is_empty() && name.len() <= 253);
        assert!(
            name.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
        );
    }
    assert_eq!(first, hello::parse_client_hello_sni(data));
    let joined = hello::handshake_bytes(data);
    assert!(joined.len() <= data.len());
    for bytes in [data, &joined] {
        if let Ok(facts) = hello::parse_client_hello_facts(bytes) {
            assert!(2 * (facts.ciphers.len() + facts.extensions.len()) <= bytes.len());
        }
    }
});
