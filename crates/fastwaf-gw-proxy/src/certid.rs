//! Names of a verified client certificate for the MQTT identity binding: the subject common
//! names and the DNS and URI subject alternative names, read from the leaf's DER. Only
//! certificates the handshake verified are read; an element that does not parse is skipped.

use fastwaf_gw_model::policy::PeerCert;

const CN_OID: &[u8] = &[0x55, 0x04, 0x03];
const SAN_OID: &[u8] = &[0x55, 0x1d, 0x11];

fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n]
            .iter()
            .fold(0_usize, |acc, x| (acc << 8) | usize::from(*x));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

fn elements(mut b: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (tag, value, rest) = tlv(b)?;
        b = rest;
        Some((tag, value))
    })
}

fn text(tag: u8, value: &[u8]) -> Option<String> {
    match tag {
        0x0c | 0x13 | 0x16 | 0x14 => std::str::from_utf8(value).ok().map(str::to_owned),
        _ => None,
    }
}

/// The names of the certificate `der`.
pub fn peer_cert(der: &[u8]) -> PeerCert {
    let mut out = PeerCert::default();
    let Some((0x30, cert, _)) = tlv(der) else {
        return out;
    };
    let Some((0x30, tbs, _)) = tlv(cert) else {
        return out;
    };
    let mut fields = elements(tbs).peekable();
    if fields.peek().is_some_and(|(tag, _)| *tag == 0xa0) {
        fields.next();
    }
    let subject = fields.nth(4);
    if let Some((0x30, subject)) = subject {
        for (tag, set) in elements(subject) {
            if tag != 0x31 {
                continue;
            }
            for (tag, attr) in elements(set) {
                if tag != 0x30 {
                    continue;
                }
                let mut parts = elements(attr);
                if parts.next() != Some((0x06, CN_OID)) {
                    continue;
                }
                if let Some(cn) = parts.next().and_then(|(t, v)| text(t, v)) {
                    out.common_names.push(cn);
                }
            }
        }
    }
    for (tag, value) in fields {
        if tag != 0xa3 {
            continue;
        }
        let Some((0x30, exts, _)) = tlv(value) else {
            break;
        };
        for (tag, ext) in elements(exts) {
            if tag != 0x30 {
                continue;
            }
            let mut parts = elements(ext);
            if parts.next() != Some((0x06, SAN_OID)) {
                continue;
            }
            let Some(octets) = parts.find(|(tag, _)| *tag == 0x04).map(|(_, v)| v) else {
                continue;
            };
            let Some((0x30, names, _)) = tlv(octets) else {
                continue;
            };
            for (tag, name) in elements(names) {
                let Ok(s) = std::str::from_utf8(name) else {
                    continue;
                };
                match tag {
                    0x82 => out.dns.push(s.to_owned()),
                    0x86 => out.uris.push(s.to_owned()),
                    _ => {}
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_input_gives_no_names() {
        assert_eq!(peer_cert(&[]), PeerCert::default());
        assert_eq!(peer_cert(&[0x30, 0x82, 0xff]), PeerCert::default());
        assert_eq!(
            peer_cert(&[0x30, 0x03, 0x30, 0x01, 0x00]),
            PeerCert::default()
        );
        for n in 0..64 {
            let junk: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            let _ = peer_cert(&junk);
        }
    }
}
