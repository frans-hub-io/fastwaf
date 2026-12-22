//! Names of a verified client certificate for the MQTT identity binding: the subject common
//! names and the DNS and URI subject alternative names, read from the leaf's DER. Only
//! certificates the handshake verified are read; an element that does not parse is skipped.
//! [`not_after`] reads when the certificate expires. A certificate with more names than
//! [`MAX_NAMES`] or [`MAX_NAME_BYTES`] is refused before its names are copied ([`names_kept`]),
//! so an identity rule never sees only a part of them.

use fastwaf_gw_model::policy::PeerCert;

/// Most names (common names, DNS and URI names together) of a client certificate.
pub const MAX_NAMES: usize = 256;
/// Most bytes of those names together.
pub const MAX_NAME_BYTES: usize = 8 * 1024;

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

fn text(tag: u8, value: &[u8]) -> Option<&str> {
    match tag {
        0x0c | 0x13 | 0x16 | 0x14 => std::str::from_utf8(value).ok(),
        _ => None,
    }
}

/// The fields of the certificate's `TBSCertificate` from the serial number on.
fn tbs_fields(der: &[u8]) -> Option<impl Iterator<Item = (u8, &[u8])>> {
    let (0x30, cert, _) = tlv(der)? else {
        return None;
    };
    let (0x30, tbs, _) = tlv(cert)? else {
        return None;
    };
    let mut fields = elements(tbs).peekable();
    if fields.peek().is_some_and(|(tag, _)| *tag == 0xa0) {
        fields.next();
    }
    Some(fields)
}

/// Unix seconds of a `UTCTime` or `GeneralizedTime` in the form RFC 5280 requires (seconds and
/// `Z`).
fn unix_time(tag: u8, value: &[u8]) -> Option<i64> {
    let digits = value.strip_suffix(b"Z")?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = |d: &[u8]| d.iter().fold(0_i64, |n, b| n * 10 + i64::from(b - b'0'));
    let (year, rest) = match (tag, digits.len()) {
        (0x17, 12) => {
            let yy = n(&digits[..2]);
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &digits[2..])
        }
        (0x18, 14) => (n(&digits[..4]), &digits[4..]),
        _ => return None,
    };
    let (month, day) = (n(&rest[..2]), n(&rest[2..4]));
    let (hour, minute, second) = (n(&rest[4..6]), n(&rest[6..8]), n(&rest[8..10]));
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days =
        365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + day_of_year - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// `notAfter` of the certificate `der`, in unix seconds; `None` when it cannot be read.
pub fn not_after(der: &[u8]) -> Option<i64> {
    let (0x30, validity) = tbs_fields(der)?.nth(3)? else {
        return None;
    };
    let (tag, value) = elements(validity).nth(1)?;
    unix_time(tag, value)
}

enum Name<'a> {
    Cn(&'a str),
    Dns(&'a str),
    Uri(&'a str),
}

/// The names of the certificate `der`.
pub fn peer_cert(der: &[u8]) -> PeerCert {
    let mut out = PeerCert::default();
    each_name(der, |name| match name {
        Name::Cn(s) => out.common_names.push(s.to_owned()),
        Name::Dns(s) => out.dns.push(s.to_owned()),
        Name::Uri(s) => out.uris.push(s.to_owned()),
    });
    out
}

/// Heap bytes of the names the proxy keeps of the certificate `der` (the DNS names twice, for
/// `clientSans` and for the policy); `None` when it has more than [`MAX_NAMES`] or
/// [`MAX_NAME_BYTES`].
pub fn names_kept(der: &[u8]) -> Option<u64> {
    let (mut names, mut bytes, mut kept) = (0_usize, 0_usize, 0_usize);
    each_name(der, |name| {
        let (s, copies) = match name {
            Name::Dns(s) => (s, 2),
            Name::Cn(s) | Name::Uri(s) => (s, 1),
        };
        names += 1;
        bytes += s.len();
        kept += copies * (2 * std::mem::size_of::<String>() + s.len().next_multiple_of(16));
    });
    (names <= MAX_NAMES && bytes <= MAX_NAME_BYTES).then_some(kept as u64)
}

fn each_name<'a>(der: &'a [u8], mut f: impl FnMut(Name<'a>)) {
    let Some(mut fields) = tbs_fields(der) else {
        return;
    };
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
                    f(Name::Cn(cn));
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
                    0x82 => f(Name::Dns(s)),
                    0x86 => f(Name::Uri(s)),
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_times_are_unix_seconds() {
        for (tag, text, want) in [
            (0x17, "700101000000Z", Some(0)),
            (0x17, "000229235959Z", Some(951_868_799)),
            (0x17, "491231235959Z", Some(2_524_607_999)),
            (0x17, "500101000000Z", Some(-631_152_000)),
            (0x18, "20261222120000Z", Some(1_797_940_800)),
            (0x18, "21000301000000Z", Some(4_107_542_400)),
            (0x18, "99991231235959Z", Some(253_402_300_799)),
            (0x17, "7001010000Z", None),
            (0x17, "700101000000", None),
            (0x18, "20261322120000Z", None),
            (0x18, "2026122212000xZ", None),
            (0x18, "", None),
        ] {
            assert_eq!(unix_time(tag, text.as_bytes()), want, "{text}");
        }
        assert_eq!(not_after(&[0x30, 0x03, 0x30, 0x01, 0x00]), None);
    }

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
            let _ = not_after(&junk);
        }
    }
}
