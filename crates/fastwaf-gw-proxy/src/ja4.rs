//! JA4 fingerprints of TLS clients, from the ClientHello as it was received.

use std::fmt::Write as _;

use fastwaf_core::Ja4;
use sha2::{Digest, Sha256};

use crate::hello::{HelloFacts, handshake_bytes, parse_client_hello_facts};

const SNI: u16 = 0x0000;
const ALPN: u16 = 0x0010;

/// The fingerprint of the client whose first TLS records over TCP are `records`; `None` when
/// they do not hold one whole ClientHello.
pub fn of_records(records: &[u8]) -> Option<Ja4> {
    let facts = parse_client_hello_facts(&handshake_bytes(records)).ok()?;
    fingerprint(&facts).parse().ok()
}

fn version(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        _ => "00",
    }
}

fn alpn(name: Option<&[u8]>) -> String {
    let (Some(first), Some(last)) = (
        name.and_then(|n| n.first()).copied(),
        name.and_then(|n| n.last()).copied(),
    ) else {
        return "00".into();
    };
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        [char::from(first), char::from(last)].iter().collect()
    } else {
        format!("{:x}{:x}", first >> 4, last & 0x0f)
    }
}

fn list(values: &[u16]) -> String {
    let mut out = String::with_capacity(values.len() * 5);
    for (i, v) in values.iter().enumerate() {
        let comma = if i == 0 { "" } else { "," };
        let _ = write!(out, "{comma}{v:04x}");
    }
    out
}

fn short_hash(text: &str) -> String {
    if text.is_empty() {
        return "0".repeat(12);
    }
    Sha256::digest(text.as_bytes())
        .iter()
        .take(6)
        .fold(String::with_capacity(12), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn fingerprint(f: &HelloFacts) -> String {
    let mut ciphers = f.ciphers.clone();
    ciphers.sort_unstable();
    let mut extensions: Vec<u16> = f
        .extensions
        .iter()
        .copied()
        .filter(|e| *e != SNI && *e != ALPN)
        .collect();
    extensions.sort_unstable();
    let mut rest = list(&extensions);
    if !rest.is_empty() && !f.signatures.is_empty() {
        rest = format!("{rest}_{}", list(&f.signatures));
    }
    format!(
        "t{}{}{:02}{:02}{}_{}_{}",
        version(f.version),
        if f.extensions.contains(&SNI) {
            'd'
        } else {
            'i'
        },
        f.ciphers.len().min(99),
        f.extensions.len().min(99),
        alpn(f.alpn.as_deref()),
        short_hash(&list(&ciphers)),
        short_hash(&rest),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec16(b: &[u8]) -> Vec<u8> {
        let mut out = u16::try_from(b.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(b);
        out
    }

    fn words(v: &[u16]) -> Vec<u8> {
        v.iter().flat_map(|w| w.to_be_bytes()).collect()
    }

    /// The hello of the example in the JA4 specification, with GREASE values added.
    fn hello() -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.push(0);
        body.extend(vec16(&words(&[
            0x1a1a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ])));
        body.extend([1, 0]);
        let mut ext = Vec::new();
        for kind in [
            0x2a2a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023,
            0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
        ] {
            let data = match kind {
                0x000d => vec16(&words(&[
                    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
                ])),
                0x0010 => vec16(b"\x02h2\x08http/1.1"),
                0x002b => vec![6, 0x3a, 0x3a, 3, 4, 3, 3],
                _ => Vec::new(),
            };
            ext.extend(words(&[kind]));
            ext.extend(vec16(&data));
        }
        body.extend(vec16(&ext));
        let mut msg = vec![1, 0];
        msg.extend(vec16(&body));
        msg
    }

    fn records(msg: &[u8], size: usize) -> Vec<u8> {
        msg.chunks(size)
            .flat_map(|c| [vec![22, 3, 1], vec16(c)].concat())
            .collect()
    }

    #[test]
    fn the_example_of_the_specification() {
        for size in [16_384, 100, 3] {
            assert_eq!(
                of_records(&records(&hello(), size)).unwrap().as_str(),
                "t13d1516h2_8daaf6152771_e5627efa2ab1",
                "records of {size}"
            );
        }
    }

    #[test]
    fn a_cut_or_foreign_hello_has_no_fingerprint() {
        let whole = records(&hello(), 200);
        for cut in 0..whole.len() {
            assert_eq!(of_records(&whole[..cut]), None, "cut at {cut}");
        }
        assert_eq!(of_records(b"GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn odd_protocol_names_and_missing_parts() {
        assert_eq!(alpn(None), "00");
        assert_eq!(alpn(Some(b"")), "00");
        assert_eq!(alpn(Some(b"h")), "hh");
        assert_eq!(alpn(Some(b"http/1.1")), "h1");
        assert_eq!(alpn(Some(&[0xab, 0xcd])), "ad");
        let bare = HelloFacts {
            version: 0x0303,
            ..HelloFacts::default()
        };
        assert_eq!(fingerprint(&bare), "t12i000000_000000000000_000000000000");
    }
}
