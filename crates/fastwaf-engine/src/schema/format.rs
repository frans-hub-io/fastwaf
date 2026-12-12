//! `format` checks. Asserted formats: `uuid`, `date`, `date-time`, `time`, `duration`, `ipv4`,
//! `ipv6`, `email`, `hostname`, `byte` on strings and `int32`, `int64` on numbers. The rest are
//! annotations. `int32`/`int64` on a string are checked only for the free-text rule (§4.5).

use fastwaf_ir::Format;

use crate::decimal::Decimal;

/// Result of a string format check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatCheck {
    /// Format asserted and the value conforms.
    Valid,
    /// Format asserted and the value does not conform.
    Invalid,
    /// Not asserted for strings; `bool` says whether the value would conform (free-text rule).
    Annotation(bool),
}

/// Checks a string against a format.
pub fn check_string(format: Format, s: &str) -> FormatCheck {
    let ok = |b: bool| {
        if b {
            FormatCheck::Valid
        } else {
            FormatCheck::Invalid
        }
    };
    match format {
        Format::Uuid => ok(is_uuid(s)),
        Format::Date => ok(is_date(s)),
        Format::DateTime => ok(is_date_time(s)),
        Format::Time => ok(is_time(s)),
        Format::Duration => ok(is_duration(s)),
        Format::Ipv4 => ok(is_ipv4(s)),
        Format::Ipv6 => ok(s.parse::<std::net::Ipv6Addr>().is_ok()),
        Format::Email | Format::IdnEmail => ok(is_email(s)),
        Format::Hostname => ok(is_hostname(s)),
        Format::Byte => ok(is_base64(s)),
        Format::Int32 => FormatCheck::Annotation(int_in_range(s, "-2147483648", "2147483647")),
        Format::Int64 => FormatCheck::Annotation(int_in_range(
            s,
            "-9223372036854775808",
            "9223372036854775807",
        )),
        _ => FormatCheck::Annotation(false),
    }
}

/// Checks a number against a format; `None` when the format does not apply to numbers.
pub fn check_number(format: Format, n: &Decimal) -> Option<bool> {
    let (lo, hi) = match format {
        Format::Int32 => ("-2147483648", "2147483647"),
        Format::Int64 => ("-9223372036854775808", "9223372036854775807"),
        _ => return None,
    };
    let lo = Decimal::parse(lo)?;
    let hi = Decimal::parse(hi)?;
    Some(n.is_integer() && *n >= lo && *n <= hi)
}

fn int_in_range(s: &str, lo: &str, hi: &str) -> bool {
    let b = s.as_bytes();
    let digits = b.strip_prefix(b"-").unwrap_or(b);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return false;
    }
    match (Decimal::parse(s), Decimal::parse(lo), Decimal::parse(hi)) {
        (Some(v), Some(lo), Some(hi)) => v >= lo && v <= hi,
        _ => false,
    }
}

fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn digits(b: &[u8]) -> Option<u32> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(b.iter().fold(0_u32, |a, d| a * 10 + u32::from(d - b'0')))
}

fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let (Some(y), Some(m), Some(d)) = (digits(&b[0..4]), digits(&b[5..7]), digits(&b[8..10]))
    else {
        return false;
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let max = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max).contains(&d)
}

fn is_time(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 9 || b[2] != b':' || b[5] != b':' {
        return false;
    }
    let (Some(h), Some(m), Some(sec)) = (digits(&b[0..2]), digits(&b[3..5]), digits(&b[6..8]))
    else {
        return false;
    };
    if h > 23 || m > 59 || sec > 60 {
        return false;
    }
    let mut i = 8;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    match b.get(i) {
        Some(b'Z' | b'z') => i + 1 == b.len(),
        Some(b'+' | b'-') => {
            let rest = &b[i + 1..];
            if rest.len() != 5 || rest[2] != b':' {
                return false;
            }
            matches!((digits(&rest[0..2]), digits(&rest[3..5])), (Some(oh), Some(om)) if oh <= 23 && om <= 59)
        }
        _ => false,
    }
}

fn is_date_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() > 11
        && matches!(b[10], b'T' | b't')
        && s.is_char_boundary(10)
        && is_date(&s[..10])
        && is_time(&s[11..])
}

fn is_duration(s: &str) -> bool {
    let b = s.as_bytes();
    if b.first() != Some(&b'P') || b.len() < 3 {
        return false;
    }
    let mut i = 1;
    let mut in_time = false;
    let mut last_unit = 0_u8;
    let mut any = false;
    let mut time_any = false;
    let order_date = b"YMWD";
    let order_time = b"HMS";
    while i < b.len() {
        if b[i] == b'T' {
            if in_time {
                return false;
            }
            in_time = true;
            last_unit = 0;
            i += 1;
            continue;
        }
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return false;
        }
        let Some(&unit) = b.get(i) else { return false };
        let order: &[u8] = if in_time { order_time } else { order_date };
        let Some(pos) = order.iter().position(|u| *u == unit) else {
            return false;
        };
        let rank = pos as u8 + 1;
        if rank <= last_unit {
            return false;
        }
        if unit == b'W' && (any || i + 1 != b.len()) {
            return false;
        }
        last_unit = rank;
        any = true;
        if in_time {
            time_any = true;
        }
        i += 1;
    }
    any && (!in_time || time_any)
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|c| c.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'))
                && p.parse::<u16>().is_ok_and(|v| v <= 255)
        })
}

fn is_email(s: &str) -> bool {
    let Some((local, domain)) = s.rsplit_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && !domain.is_empty()
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
        && !local.contains('@')
        && (is_hostname(domain) || (domain.starts_with('[') && domain.ends_with(']')))
}

fn is_hostname(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn is_base64(s: &str) -> bool {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(4) {
        return false;
    }
    let pad = b.iter().rev().take_while(|c| **c == b'=').count();
    if pad > 2 {
        return false;
    }
    b[..b.len() - pad]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(
            check_string(Format::Uuid, "4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18"),
            FormatCheck::Valid
        );
        assert_eq!(check_string(Format::Uuid, "x"), FormatCheck::Invalid);
        assert_eq!(check_string(Format::Date, "2024-02-29"), FormatCheck::Valid);
        assert_eq!(
            check_string(Format::Date, "2023-02-29"),
            FormatCheck::Invalid
        );
        assert_eq!(
            check_string(Format::DateTime, "2026-12-12T10:00:00.5Z"),
            FormatCheck::Valid
        );
        assert_eq!(
            check_string(Format::DateTime, "2026-12-12 10:00:00Z"),
            FormatCheck::Invalid
        );
        assert_eq!(
            check_string(Format::Ipv4, "198.51.100.7"),
            FormatCheck::Valid
        );
        assert_eq!(
            check_string(Format::Ipv4, "198.051.100.7"),
            FormatCheck::Invalid
        );
        assert_eq!(
            check_string(Format::Ipv6, "2001:db8::1"),
            FormatCheck::Valid
        );
        assert_eq!(check_string(Format::Duration, "P1DT2H"), FormatCheck::Valid);
        assert_eq!(check_string(Format::Duration, "PT"), FormatCheck::Invalid);
        assert_eq!(check_string(Format::Byte, "aGk="), FormatCheck::Valid);
        assert_eq!(
            check_string(Format::Int32, "2147483648"),
            FormatCheck::Annotation(false)
        );
        assert_eq!(
            check_string(Format::Int32, "-12"),
            FormatCheck::Annotation(true)
        );
        assert_eq!(
            check_number(Format::Int32, &Decimal::parse("2147483648").unwrap()),
            Some(false)
        );
    }
}
