//! The readable text of a body that has no parser of its own.
//!
//! A body may mix text with bytes that are no text: control bytes and invalid UTF-8, here called
//! noise. Noise does not end the text: all text of the body is inspected, once with nothing and
//! once with a space in place of the noise, because backends do either (a long body only with
//! nothing). The exceptions are binary data, where chance and metadata look like attacks: of an
//! image or an archive only the text at its start is inspected. Of a Protocol Buffers message each
//! string is inspected on its own, without the tag and the length in front of it.
//!
//! The work is linear in the body, and so is the text.

/// A body with fewer control bytes than this is text, unless [`is_short_binary`] says otherwise.
const BINARY_MIN: usize = 32;
/// Binary data has at least one control byte in this many bytes (random data has one in nine).
const BINARY_SHARE: usize = 100;
/// Above this number, and one invalid byte in ten, a body is text in another 8-bit encoding.
const LEGACY_MIN: usize = 64;
/// A longer body gets one reading, so that it costs no more than clean text.
pub(crate) const MANY_READINGS: usize = 256 * 1024;
/// Messages inside messages.
const PROTO_DEPTH: u8 = 8;
/// Strings of messages that are inspected one by one; the others are inspected together.
const MAX_STRINGS: usize = 4096;

fn is_control(b: u8) -> bool {
    (b < 0x20 && !matches!(b, b'\t' | b'\n' | 0x0b | 0x0c | b'\r')) || b == 0x7f
}

/// Whether the body is UTF-8 text without control bytes.
pub(crate) fn is_clean(body: &[u8]) -> bool {
    std::str::from_utf8(body).is_ok() && !body.iter().any(|b| is_control(*b))
}

/// The text of a body.
#[derive(Debug, Default)]
pub(crate) struct Text {
    /// The body as text, in each reading that has to be inspected.
    pub(crate) readings: Vec<Vec<u8>>,
    /// The strings of a Protocol Buffers message.
    pub(crate) strings: Vec<Vec<u8>>,
}

/// Collects the text of a body.
pub(crate) fn text(body: &[u8]) -> Text {
    let message = (!is_clean(body)).then(|| message_text(body)).flatten();
    message.unwrap_or_else(|| Text {
        readings: readings(body),
        strings: Vec::new(),
    })
}

fn readings(body: &[u8]) -> Vec<Vec<u8>> {
    if is_clean(body) {
        return vec![body.to_vec()];
    }
    let control = body.iter().filter(|b| is_control(**b)).count();
    let format = [&b"%PDF-"[..], b"PK\x03\x04"]
        .iter()
        .any(|m| body.starts_with(m))
        || body.get(257..262) == Some(b"ustar");
    if format || control >= BINARY_MIN.max(body.len() / BINARY_SHARE) {
        return vec![start(body).to_vec()];
    }
    let invalid: usize = body.utf8_chunks().map(|c| c.invalid().len()).sum();
    if is_short_binary(body.len(), control, invalid) {
        return vec![start(body).to_vec()];
    }
    let legacy = invalid >= LEGACY_MIN.max(body.len() / 10);
    let mut out = vec![without_noise(body, None, legacy)];
    if body.len() <= MANY_READINGS {
        out.push(without_noise(body, Some(b' '), legacy));
    }
    out
}

/// Keys, hashes and other short data: a third of the bytes is noise.
fn is_short_binary(len: usize, control: usize, invalid: usize) -> bool {
    len < 512 && (control >= 3 && invalid >= 16 || control >= 16) && (control + invalid) * 3 >= len
}

/// The text before the first byte of noise.
fn start(body: &[u8]) -> &[u8] {
    let text = body.utf8_chunks().next().map_or("", |c| c.valid());
    let end = text.bytes().position(is_control).unwrap_or(text.len());
    &body[..end]
}

/// The body with `gap` for each run of noise. With `keep_invalid` only control bytes are noise.
pub(crate) fn without_noise(body: &[u8], gap: Option<u8>, keep_invalid: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut in_gap = false;
    let mut add = |bytes: &[u8], noise: bool| {
        if !noise {
            out.extend_from_slice(bytes);
        } else if !in_gap {
            out.extend(gap);
        }
        in_gap = noise;
    };
    for chunk in body.utf8_chunks() {
        for part in chunk
            .valid()
            .as_bytes()
            .chunk_by(|a, b| is_control(*a) == is_control(*b))
        {
            add(part, is_control(part[0]));
        }
        if !chunk.invalid().is_empty() {
            add(chunk.invalid(), !keep_invalid);
        }
    }
    out
}

fn varint(b: &mut &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let (first, rest) = b.split_first()?;
        *b = rest;
        v |= u64::from(first & 0x7f) << (7 * i);
        if first & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// The text of a Protocol Buffers message, or of the gRPC messages of a call; `None` when the
/// body is neither from its first to its last byte. The strings are those of the message and the
/// text at the start of each bytes value; the reading is the text at the start of the body with a
/// line break for each of these fields.
fn message_text(body: &[u8]) -> Option<Text> {
    // Zero for a call: its first byte is a control byte.
    let start_len = start(body).len();
    let mut reading = Vec::new();
    let mut todo: Vec<(&[u8], u8)> = Vec::new();
    let mut rest = body;
    while let [compressed @ (0 | 1), a, b, c, d, more @ ..] = rest {
        let len = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
        let message = more.get(..len)?;
        if *compressed == 0 {
            todo.push((message, 0));
        }
        rest = &more[len..];
    }
    if !rest.is_empty() {
        if rest.len() != body.len() {
            return None;
        }
        todo.push((body, 0));
    }
    let mut out = Vec::new();
    while let Some((message, depth)) = todo.pop() {
        let mark = (out.len(), todo.len());
        let mut m = message;
        let ok = loop {
            if m.is_empty() {
                break true;
            }
            let at = body.len() - m.len();
            let Some(tag) = varint(&mut m) else {
                break false;
            };
            let len = match tag & 7 {
                0 if varint(&mut m).is_some() => 0,
                1 => 8,
                2 => match varint(&mut m).map(usize::try_from) {
                    Some(Ok(n)) => n,
                    _ => break false,
                },
                5 => 4,
                _ => break false,
            };
            let Some((value, more)) = m.split_at_checked(len).filter(|_| tag >> 3 != 0) else {
                break false;
            };
            m = more;
            if depth == 0 && at < start_len {
                if tag & 7 == 2 {
                    reading.push(b'\n');
                } else {
                    reading.extend(&body[at..start_len.min(body.len() - m.len())]);
                }
            }
            if tag & 7 == 2 && !value.is_empty() {
                if is_clean(value) {
                    out.push(value.to_vec());
                } else if depth < PROTO_DEPTH {
                    todo.push((value, depth + 1));
                }
            }
        };
        if !ok {
            if depth == 0 {
                return None;
            }
            // Bytes, not a message.
            out.truncate(mark.0);
            todo.truncate(mark.1);
            let text = start(message);
            if !text.is_empty() {
                out.push(text.to_vec());
            }
        }
    }
    if out.len() > MAX_STRINGS {
        let rest = out.split_off(MAX_STRINGS).join(&b'\n');
        out.push(rest);
    }
    Some(Text {
        readings: vec![reading],
        strings: out,
    })
}

/// The body as UTF-8 when it is UTF-16 or UTF-32: with a byte order mark, or with zero bytes
/// where such text has them for ASCII. `None` for every other body.
pub(crate) fn decode_wide(body: &[u8]) -> Option<Vec<u8>> {
    let (width, big, skip) = match body {
        [0, 0, 0xfe, 0xff, ..] => (4, true, 4),
        [0xff, 0xfe, 0, 0, ..] => (4, false, 4),
        [0xfe, 0xff, ..] => (2, true, 2),
        [0xff, 0xfe, ..] => (2, false, 2),
        _ => {
            let sample = &body[..body.len().min(256)];
            // Whether most units are an ASCII character, its byte at `at` and zeros around it.
            let ascii = |width: usize, at: usize| {
                let units = sample.chunks_exact(width);
                let n = units.len();
                let good = units
                    .filter(|u| {
                        u.iter().enumerate().all(|(i, b)| {
                            if i == at {
                                b.is_ascii() && !is_control(*b)
                            } else {
                                *b == 0
                            }
                        })
                    })
                    .count();
                n > 0 && good * 4 >= n * 3
            };
            match () {
                () if ascii(4, 0) => (4, false, 0),
                () if ascii(4, 3) => (4, true, 0),
                () if ascii(2, 0) => (2, false, 0),
                () if ascii(2, 1) => (2, true, 0),
                () => return None,
            }
        }
    };
    let units = body[skip..].chunks_exact(width);
    let text: String = if width == 2 {
        let units = units.map(|u| {
            let u = [u[0], u[1]];
            if big {
                u16::from_be_bytes(u)
            } else {
                u16::from_le_bytes(u)
            }
        });
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    } else {
        units
            .map(|u| {
                let u = [u[0], u[1], u[2], u[3]];
                let c = if big {
                    u32::from_be_bytes(u)
                } else {
                    u32::from_le_bytes(u)
                };
                char::from_u32(c).unwrap_or(char::REPLACEMENT_CHARACTER)
            })
            .collect()
    };
    Some(text.into_bytes())
}

/// A body that may be a JSON object or array: without a byte order mark, and `None` when its
/// first character says that it is neither.
pub(crate) fn maybe_json(body: &[u8]) -> Option<&[u8]> {
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    body.iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        .is_some_and(|b| matches!(b, b'{' | b'['))
        .then_some(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(body: &[u8]) -> Vec<String> {
        let t = text(body);
        t.readings
            .into_iter()
            .chain(t.strings)
            .map(|r| String::from_utf8_lossy(&r).into_owned())
            .collect()
    }

    #[test]
    fn noise_does_not_end_the_text() {
        assert_eq!(
            texts(b"\0hello\0wor\x01\x02ld\xffagain"),
            ["helloworldagain", " hello wor ld again"]
        );
        let clean = "рядок\tone\r\ntwo\x0bthree";
        assert_eq!(texts(clean.as_bytes()), [clean]);
    }

    #[test]
    fn every_position_and_every_noise_byte_is_covered() {
        let words = b"the quick brown fox jumps over";
        for noise in (0..=255u8).filter(|b| !is_clean(&[*b])) {
            for at in 0..=words.len() {
                let mut body = words.to_vec();
                body.insert(at, noise);
                assert!(
                    readings(&body).iter().any(|r| r == words),
                    "{noise} at {at}"
                );
            }
        }
    }

    #[test]
    fn text_in_an_8_bit_encoding_keeps_its_bytes() {
        let body: Vec<u8> = [&[0xcf, 0xf0, 0xe8, b' '][..]; 60].concat();
        assert_eq!(
            readings(&[&body[..], b"\0end"].concat())[0],
            [&body[..], b"end"].concat()
        );
    }

    #[test]
    fn a_long_body_is_read_once_and_to_its_end() {
        let mut body = b"word ".repeat(MANY_READINGS / 5 + 1);
        assert_eq!(text(&body).readings.len(), 1);
        body[9] = 1;
        body.extend(b"last");
        let t = texts(&body);
        assert_eq!(t.len(), 1);
        assert!(t[0].starts_with("word wordword ") && t[0].ends_with("last"));
        assert_eq!(text(&body[..1000]).readings.len(), 2);
    }

    #[test]
    fn many_strings_of_a_message_are_joined() {
        let mut body = vec![0x08, 1];
        for _ in 0..MAX_STRINGS + 3 {
            body.extend(b"\x12\x05a bcd");
        }
        let t = text(&body);
        assert_eq!(t.strings.len(), MAX_STRINGS + 1);
        assert_eq!(t.strings[MAX_STRINGS], b"a bcd\na bcd\na bcd");
    }

    #[test]
    fn of_binary_data_the_start_is_read() {
        let mut body = b"GIF89a".to_vec();
        body.extend((0..4000u32).map(|i| ((i * 7919) >> 5) as u8));
        body.extend(b"some words");
        assert_eq!(texts(&body)[0].get(..6), Some("GIF89a"));
        assert!(!texts(&body).concat().contains("some words"));
        assert_eq!(texts(b"%PDF-1.7\n\xe2\xe3 words"), ["%PDF-1.7\n"]);
    }

    #[test]
    fn strings_of_messages_are_read_one_by_one() {
        let inner = b"\x0a\x05inner\x10\x01";
        let mut m = b"\x08\x96\x01\x12\x05first\x1a".to_vec();
        m.push(inner.len() as u8);
        m.extend(inner);
        m.extend(b"\x22\x03\xff\x00\x01\x2d\0\0\0\0");
        assert_eq!(texts(&m), ["", "first", "inner"]);
        let mut call = vec![0, 0, 0, 0, m.len() as u8];
        call.extend(&m);
        let two = [&call[..], &call].concat();
        assert_eq!(texts(&two), ["", "first", "inner", "first", "inner"]);
        call.push(b'x');
        assert!(text(&call).strings.is_empty());
    }

    #[test]
    fn tags_and_lengths_are_no_text() {
        // The length of the first string is the character `&`.
        let first = "a string of thirty-eight characters ok";
        let mut m = b"\x0a&".to_vec();
        m.extend(first.as_bytes());
        m.extend(b"z\x20and one more string of thirty-two");
        assert_eq!(m[2 + 38 + 1], 32);
        m.truncate(2 + 38 + 2 + 32);
        m.extend(b"a12345678(x");
        m.extend(b"\x22\x07bytes\0\xff");
        assert_eq!(
            texts(&m),
            [
                "\n\na12345678(x\n",
                first,
                "and one more string of thirty-tw",
                "bytes"
            ]
        );
    }

    #[test]
    fn wide_text_is_decoded() {
        let s = "{\"name\":\"value ї\"}";
        for big in [false, true] {
            for mark in ["", "\u{feff}"] {
                let s = format!("{mark}{s}");
                let u16s: Vec<u8> = s
                    .encode_utf16()
                    .flat_map(|u| {
                        if big {
                            u.to_be_bytes()
                        } else {
                            u.to_le_bytes()
                        }
                    })
                    .collect();
                let u32s: Vec<u8> = s
                    .chars()
                    .map(u32::from)
                    .flat_map(|u| {
                        if big {
                            u.to_be_bytes()
                        } else {
                            u.to_le_bytes()
                        }
                    })
                    .collect();
                for b in [u16s, u32s] {
                    assert_eq!(
                        decode_wide(&b).as_deref(),
                        Some("{\"name\":\"value ї\"}".as_bytes())
                    );
                }
            }
        }
        for b in [
            &b"plain text"[..],
            b"",
            b"\0\0\0\0\0\0\0\0",
            b"\x01\0\0\0\x02\0\0\0",
            b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR",
        ] {
            assert_eq!(decode_wide(b), None);
        }
    }
}
