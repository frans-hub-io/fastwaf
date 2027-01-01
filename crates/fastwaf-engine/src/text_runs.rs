//! The readable text of a body that has no parser of its own.
//!
//! A body may mix text with bytes that are no text: control bytes and invalid UTF-8, here called
//! noise. Noise does not end the text: all text of the body is inspected, once with nothing and
//! once with a space in place of the noise, because backends do either (a long body only with
//! nothing).
//!
//! In binary data chance looks like attacks, so it is read in another way, but also to its end:
//! the values of form fields, and every run of text that is too long for chance. Of a Protocol
//! Buffers message each string is inspected on its own, and each run of text that is more than
//! one string. The text inside one whole file of a known format ([`is_file`]) is kept apart,
//! because honest files have text that looks like an attack.
//!
//! The client chooses the bytes, so no property of them reduces the inspection to the start of
//! the body. The operator can: of types expected to be binary only the text at the start is
//! inspected, and of messages the strings.
//!
//! The work is linear in the body (times the depth of a message), and so is the text.

use std::ops::Range;

use crate::file_formats::is_file;
use crate::normalize::query::form_decode;

/// A body with fewer control bytes than this is text, unless [`is_short_binary`] says otherwise.
const BINARY_MIN: usize = 32;
/// Binary data has at least one control byte in this many bytes (random data has one in nine).
const BINARY_SHARE: usize = 100;
/// Above this number, and one invalid byte in ten, a body is text in another 8-bit encoding.
const LEGACY_MIN: usize = 64;
/// A longer body gets one reading, so that it costs no more than clean text.
pub(crate) const MANY_READINGS: usize = 256 * 1024;
/// A shorter run of text in binary data is chance; see [`shortest_run`].
const MIN_RUN: usize = 6;
/// So few runs of text are hardly random data, so shorter ones count.
const FEW_RUNS: usize = 4;
const MIN_FEW_RUNS: usize = 3;
/// With so few invalid bytes the body is a text.
const FEW_INVALID: usize = 2;
/// Noise between two runs that a reader without control bytes joins: at most this many bytes,
/// and one for so many bytes of text.
const MAX_GAP: usize = 8;
const GAP_SHARE: usize = 4;
/// Longest plain name of a form field.
const MAX_FIELD_NAME: usize = 64;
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
    /// Text inside a whole file of a known format.
    pub(crate) file: Vec<Vec<u8>>,
}

/// Collects the text of a body. `data` says that the operator expects binary data here; nothing
/// in the bytes says so, because the client chooses them.
pub(crate) fn text(body: &[u8], data: bool) -> Text {
    text_of(body, data, !data)
}

/// Collects the text of a field or a line: a part of a body is never a file by its bytes.
pub(crate) fn field_text(value: &[u8]) -> Text {
    text_of(value, false, false)
}

fn text_of(body: &[u8], data: bool, file: bool) -> Text {
    if is_clean(body) {
        let mut readings = vec![body.to_vec()];
        if !data {
            add_form_values(body, FormIn::Text, &mut readings);
        }
        return Text {
            readings: at_most(readings),
            ..Text::default()
        };
    }
    if let Some(text) = message_text(body, data) {
        return text;
    }
    if file && is_file(body) {
        return file_text(body);
    }
    Text {
        readings: readings(body, data),
        ..Text::default()
    }
}

/// The form fields of a long body of a text type, which itself is inspected as it is.
pub(crate) fn form_text(body: &[u8]) -> Text {
    let mut readings = Vec::new();
    add_form_values(body, FormIn::Text, &mut readings);
    Text {
        readings: at_most(readings),
        ..Text::default()
    }
}

fn readings(body: &[u8], data: bool) -> Vec<Vec<u8>> {
    let binary = || {
        if data {
            vec![start(body).to_vec()]
        } else {
            data_readings(body)
        }
    };
    let control = body.iter().filter(|b| is_control(**b)).count();
    let format = data
        && (is_file(body)
            || body.starts_with(b"%PDF-")
            || body.starts_with(b"PK\x03\x04")
            || body.get(257..262) == Some(b"ustar"));
    if format || control >= BINARY_MIN.max(body.len() / BINARY_SHARE) {
        return binary();
    }
    let invalid: usize = body.utf8_chunks().map(|c| c.invalid().len()).sum();
    if is_short_binary(body.len(), control, invalid) {
        return binary();
    }
    let legacy = invalid >= LEGACY_MIN.max(body.len() / 10);
    let mut out = vec![without_noise(body, None, legacy)];
    if body.len() <= MANY_READINGS {
        out.push(without_noise(body, Some(b' '), legacy));
    }
    if !data {
        add_form_values(body, FormIn::Text, &mut out);
    }
    at_most(out)
}

/// The text of binary data for readers of text and of forms.
fn data_readings(body: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![start(body).to_vec()];
    add_form_values(body, FormIn::Data, &mut out);
    Runs::of(body).add(body, |_| true, &mut out);
    at_most(out)
}

/// The text of a whole file, apart from what belongs to a form: the readings are the text at the
/// start and the form fields.
fn file_text(body: &[u8]) -> Text {
    let mut readings = vec![start(body).to_vec()];
    let mut file = Vec::new();
    let form = pairs(start(body))
        .next()
        .is_some_and(|(name, _)| !trim_name(name).iter().any(u8::is_ascii_whitespace));
    for (name, value) in pairs(body) {
        let to = if form || is_plain(trim_name(name)) {
            &mut readings
        } else {
            &mut file
        };
        add_form_value(value, to);
    }
    // For readers that split at `;` too. The values above are whole.
    for pair in body.split(|b| *b == b'&').filter(|p| p.contains(&b';')) {
        for (name, value) in pairs_at(pair, b';') {
            if form || is_plain(trim_name(name)) {
                add_form_value(value, &mut readings);
            }
        }
    }
    Runs::of(body).add(body, |_| true, &mut file);
    Text {
        readings: at_most(readings),
        file: at_most(file),
        ..Text::default()
    }
}

/// The name of a form field without the white space around it, also when it is encoded.
fn trim_name(mut name: &[u8]) -> &[u8] {
    loop {
        name = match name {
            [b' ' | b'+' | b'\t'..=b'\r', rest @ ..]
            | [b'%', b'2', b'0', rest @ ..]
            | [b'%', b'0', b'9' | b'a'..=b'd' | b'A'..=b'D', rest @ ..]
            | [rest @ .., b' ' | b'+' | b'\t'..=b'\r']
            | [rest @ .., b'%', b'2', b'0']
            | [rest @ .., b'%', b'0', b'9' | b'a'..=b'd' | b'A'..=b'D'] => rest,
            _ => return name,
        };
    }
}

/// Whether a form field has a name as programs give it.
fn is_plain(name: &[u8]) -> bool {
    name.len() <= MAX_FIELD_NAME
        && name.iter().any(u8::is_ascii_alphanumeric)
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:$[]%+".contains(b))
}

/// Where form fields are looked for.
#[derive(Clone, Copy, PartialEq)]
enum FormIn {
    /// Only values that the decoding changes are added: the others are in the text as they are.
    Text,
    /// Every value is added: a short one is no run of its own.
    Data,
}

/// Adds the decoded value of each form field.
fn add_form_values(body: &[u8], place: FormIn, out: &mut Vec<Vec<u8>>) {
    for (_, raw) in pairs(body) {
        if place == FormIn::Data || raw.iter().any(|b| matches!(b, b'%' | b'+')) {
            add_form_value(raw, out);
        }
    }
}

/// Adds the decoded value of a form field. Of a value with noise in it the text at the start and
/// each run are added.
fn add_form_value(raw: &[u8], out: &mut Vec<Vec<u8>>) {
    let (value, _) = form_decode(raw);
    if is_clean(&value) {
        out.push(value);
        return;
    }
    let runs = Runs::of(&value);
    if runs.count > FEW_RUNS {
        out.push(start(&value).to_vec());
    }
    runs.add(&value, |_| true, out);
}

/// The pairs `name=value` at the start of the body and after each `&`. The name is text.
fn pairs(body: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    pairs_at(body, b'&')
}

fn pairs_at(body: &[u8], separator: u8) -> impl Iterator<Item = (&[u8], &[u8])> {
    body.split(move |b| *b == separator).filter_map(|pair| {
        let at = memchr::memchr(b'=', pair)?;
        let (name, value) = (&pair[..at], &pair[at + 1..]);
        (!value.is_empty() && is_clean(name)).then_some((name, value))
    })
}

/// The length from which a run of text is no chance in data with `runs` of them: twice as many
/// runs have a run of chance that is one byte longer.
fn shortest_run(runs: usize) -> usize {
    match runs {
        0..=FEW_RUNS => MIN_FEW_RUNS,
        _ => MIN_RUN + runs.ilog2() as usize,
    }
}

/// The runs of text in a body.
#[derive(Default)]
struct Runs {
    count: usize,
    invalid: usize,
    /// The runs that can be long enough ([`shortest_run`]).
    long: Vec<Range<usize>>,
    /// Runs with a few control bytes between them, with the length of their text.
    joined: Vec<(Range<usize>, usize)>,
}

impl Runs {
    fn of(body: &[u8]) -> Self {
        let mut runs = Self::default();
        let mut group = 0..0;
        let mut text = 0;
        let mut at = 0;
        while let Some(b) = body.get(at) {
            let run = at..at + text_len(&body[at..]);
            if run.is_empty() {
                at += 1;
                if !is_control(*b) {
                    runs.invalid += 1;
                    runs.join(&group, text);
                    text = 0;
                }
                continue;
            }
            at = run.end;
            runs.count += 1;
            if text > 0 && run.start - group.end > MAX_GAP {
                runs.join(&group, text);
                text = 0;
            }
            if text == 0 {
                group.start = run.start;
            }
            group.end = run.end;
            text += run.len();
            if run.len() >= shortest_run(runs.count) {
                runs.long.push(run);
            }
        }
        runs.join(&group, text);
        runs
    }

    fn join(&mut self, group: &Range<usize>, text: usize) {
        let gaps = group.len().saturating_sub(text);
        if gaps > 0 && gaps * GAP_SHARE <= text && text >= shortest_run(self.count) {
            self.joined.push((group.clone(), text));
        }
    }

    /// Adds each long run that `wanted` accepts by its place in `body`, and runs with control
    /// bytes between them as one text.
    fn add(mut self, body: &[u8], wanted: impl Fn(&Range<usize>) -> bool, out: &mut Vec<Vec<u8>>) {
        if self.invalid <= FEW_INVALID {
            // The control bytes are noise in a text, however many.
            self.joined.clear();
            let mut at = 0;
            for chunk in body.utf8_chunks() {
                let text = chunk.valid();
                let noise = text.bytes().filter(|b| is_control(*b)).count();
                let place = at..at + text.len();
                let one =
                    |r: &Range<usize>| place.contains(&r.start) && r.len() == text.len() - noise;
                if noise > 0 && !self.long.iter().any(one) {
                    self.joined.push((place, text.len() - noise));
                }
                at += text.len() + chunk.invalid().len();
            }
        }
        let min = shortest_run(self.count);
        for (place, text) in self.joined {
            if text >= min && wanted(&place) {
                out.push(without_noise(&body[place], None, false));
            }
        }
        for run in self.long {
            if run.len() >= min && wanted(&run) {
                out.push(body[run].to_vec());
            }
        }
    }
}

/// The length of the text at the start of `body`, up to the first control or invalid byte.
fn text_len(body: &[u8]) -> usize {
    let mut at = 0;
    while let Some(b) = body.get(at) {
        let char = match b {
            0..0x80 if is_control(*b) => break,
            0..0x80 => 1,
            0xc2..0xe0 => 2,
            0xe0..0xf0 => 3,
            0xf0..0xf5 => 4,
            _ => break,
        };
        if char > 1
            && body
                .get(at..at + char)
                .is_none_or(|c| std::str::from_utf8(c).is_err())
        {
            break;
        }
        at += char;
    }
    at
}

/// The first [`MAX_STRINGS`] texts, and the others as one.
fn at_most(mut texts: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    if texts.len() > MAX_STRINGS {
        let rest = texts.split_off(MAX_STRINGS).join(&b'\n');
        texts.push(rest);
    }
    texts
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
/// body is neither from its first to its last byte.
///
/// The strings are those of the message. The readings are those of each bytes value, and the runs
/// of text that are more than one value with a few bytes of framing around it. With `data` they
/// are only the text at the start of each bytes value.
fn message_text(body: &[u8], data: bool) -> Option<Text> {
    let place = |part: &[u8]| {
        let at = part.as_ptr() as usize - body.as_ptr() as usize;
        at..at + part.len()
    };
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
    let mut strings: Vec<&[u8]> = Vec::new();
    let mut bytes: Vec<&[u8]> = Vec::new();
    while let Some((message, depth)) = todo.pop() {
        let mark = (strings.len(), todo.len());
        let mut m = message;
        let ok = loop {
            if m.is_empty() {
                break true;
            }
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
            if tag & 7 == 2 && !value.is_empty() {
                if is_clean(value) {
                    strings.push(value);
                } else if depth < PROTO_DEPTH {
                    todo.push((value, depth + 1));
                } else {
                    bytes.push(value);
                }
            }
        };
        if !ok {
            if depth == 0 {
                return None;
            }
            // Bytes, not a message.
            strings.truncate(mark.0);
            todo.truncate(mark.1);
            bytes.push(message);
        }
    }
    let mut out: Vec<Vec<u8>> = Vec::new();
    for value in &bytes {
        if data {
            out.push(start(value).to_vec());
        } else {
            out.append(&mut readings(value, data));
        }
    }
    if !data {
        let mut values: Vec<_> = strings.iter().chain(&bytes).map(|v| place(v)).collect();
        values.sort_by_key(|v| v.start);
        let more_than_one = |run: &Range<usize>| {
            let first = values.partition_point(|v| v.end <= run.start);
            let mut inside = values[first..].iter().take_while(|v| v.start < run.end);
            match (inside.next(), inside.next()) {
                (Some(v), None) => {
                    run.len() - (v.end.min(run.end) - v.start.max(run.start)) >= MIN_RUN
                }
                _ => true,
            }
        };
        // The tag of the first field is a line feed, which would make each string a line.
        let mut framed = body.to_vec();
        let blank = |part: &mut [u8]| {
            for b in part.iter_mut().filter(|b| **b == b'\n') {
                *b = b' ';
            }
        };
        let mut from = 0;
        for v in &values {
            blank(&mut framed[from..v.start]);
            from = v.end;
        }
        blank(&mut framed[from..]);
        Runs::of(&framed).add(&framed, more_than_one, &mut out);
    }
    Some(Text {
        readings: at_most(out),
        strings: at_most(strings.into_iter().map(<[u8]>::to_vec).collect()),
        ..Text::default()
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

/// Whether one of the first strings stands between the punctuation of JSON.
fn has_json_string(text: &[u8]) -> bool {
    let mut opened = false;
    memchr::memchr_iter(b'"', text).take(64).any(|at| {
        let before = text[..at].trim_ascii_end().last();
        let after = text[at + 1..].trim_ascii_start().first();
        let closes = after.is_none_or(|b| b",:}]".contains(b));
        let found = opened && closes;
        opened = before.is_some_and(|b| b"{[,:".contains(b));
        found
    })
}

/// Whether each of two or more lines begins and ends like a JSON object or array.
fn is_json_lines(body: &[u8]) -> bool {
    let lines = body.split(|b| *b == b'\n').map(<[u8]>::trim_ascii);
    let mut count = 0;
    lines.filter(|l| !l.is_empty()).all(|l| {
        count += 1;
        matches!(l, [b'{', .., b'}'] | [b'[', .., b']'])
    }) && count > 1
}

/// The texts between the quotes of a body that looks like JSON and does not parse, with their
/// escapes decoded. A lenient parser takes some of them for strings; which ones does not matter.
/// `None` for a body that does not start as JSON, and for plain text with one JSON document on each
/// line, as logs and telemetry are sent: that is one text. Data that starts with a bracket by
/// chance is no JSON either.
pub(crate) fn json_strings(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let clean = is_clean(body);
    if clean && is_json_lines(body) {
        return None;
    }
    let text = without_noise(body, None, false);
    let text = maybe_json(&text)?;
    if !clean && !has_json_string(text) {
        return None;
    }
    let mut out = Vec::new();
    let mut from = 0;
    let mut i = 0;
    loop {
        match text.get(i) {
            Some(b'\\') => {
                i += 2;
                continue;
            }
            Some(b'"') | None => {}
            Some(_) => {
                i += 1;
                continue;
            }
        }
        let s = &text[from..i.min(text.len())];
        // Numbers, literals and punctuation are no strings.
        if s.iter().any(|b| !b",:{}[] \t\r\n.0123456789".contains(b)) {
            out.push(crate::json::unescaped(s).unwrap_or_else(|| s.to_vec()));
        }
        if i >= text.len() {
            return Some(at_most(out));
        }
        i += 1;
        from = i;
    }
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
        let t = text(body, false);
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
                    readings(&body, false).iter().any(|r| r == words),
                    "{noise} at {at}"
                );
            }
        }
    }

    #[test]
    fn text_in_an_8_bit_encoding_keeps_its_bytes() {
        let body: Vec<u8> = [&[0xcf, 0xf0, 0xe8, b' '][..]; 60].concat();
        assert_eq!(
            readings(&[&body[..], b"\0end"].concat(), false)[0],
            [&body[..], b"end"].concat()
        );
    }

    #[test]
    fn a_long_body_is_read_once_and_to_its_end() {
        let mut body = b"word ".repeat(MANY_READINGS / 5 + 1);
        assert_eq!(text(&body, false).readings.len(), 1);
        body[9] = 1;
        body.extend(b"last");
        let t = texts(&body);
        assert_eq!(t.len(), 1);
        assert!(t[0].starts_with("word wordword ") && t[0].ends_with("last"));
        assert_eq!(text(&body[..1000], false).readings.len(), 2);
    }

    #[test]
    fn many_strings_of_a_message_are_joined() {
        let mut body = vec![0x08, 1];
        for _ in 0..MAX_STRINGS + 3 {
            body.extend(b"\x12\x05a bcd");
        }
        let t = text(&body, true);
        assert_eq!(t.strings.len(), MAX_STRINGS + 1);
        assert_eq!(t.strings[MAX_STRINGS], b"a bcd\na bcd\na bcd");
    }

    /// Deterministic noise as in compressed data.
    fn random(len: usize) -> Vec<u8> {
        let mut x = 88_172_645_463_325_252_u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        };
        (0..len).map(|_| next()).collect()
    }

    #[test]
    fn of_binary_data_every_long_run_is_read() {
        let words = "a few words in a row, longer than chance";
        let noise = random(40_000);
        assert!(texts(&noise).len() < 4);
        for (before, after) in [(0, 400), (400, 0), (20_000, 20_000)] {
            for start in [&b"GIF89a"[..], b"\x89PNG\r\n\x1a\n", b""] {
                let (a, b) = (&noise[..before], &noise[40_000 - after..]);
                let body = [start, a, b"\0", words.as_bytes(), b"\x01", b].concat();
                let t = texts(&body);
                assert!(t.iter().any(|t| t == words), "{before} {after}: {t:?}");
                let data = text(&body, true);
                assert_eq!(data.readings.len(), 1);
                assert!(data.strings.is_empty() && data.readings[0].len() < 20);
            }
        }
        // A few control bytes inside.
        let split = words.replace(' ', "\x01 ");
        let body = [&noise[..2000], b"\xff", split.as_bytes(), b"\xff"].concat();
        assert!(texts(&body).iter().any(|t| t == words));
        let few = [&[1; 50][..], b"ab cdef", &[2; 50]].concat();
        assert_eq!(texts(&few), ["", "ab cdef"]);
    }

    #[test]
    fn of_binary_data_every_form_value_is_read() {
        let body = [
            &b"PK\x03\x04=1&q=a b&$long name=x&\x01no=y&r%5B%5D=\x01c=d&s=&t"[..],
            &[1; 40],
        ]
        .concat();
        assert_eq!(
            pairs(&body).map(|p| p.1).collect::<Vec<_>>(),
            [&b"a b"[..], b"x", b"\x01c=d"]
        );
        assert!(texts(&body).iter().any(|t| t == "a b"));
        let split: Vec<u8> = b"&q=some text".iter().flat_map(|b| [*b, 1, 2]).collect();
        let body = [&[1; 40][..], b"&q=", &split[9..], b"&"].concat();
        assert!(texts(&body).iter().any(|t| t == "some text"));
        assert_eq!(
            pairs(b"=1&a==b").map(|p| p.1).collect::<Vec<_>>(),
            [&b"1"[..], b"=b"]
        );
    }

    #[test]
    fn a_short_form_value_is_read_in_any_data() {
        let noise = random(40_000);
        for value in [&b"short\xff"[..], b"\xff\x01short", b"short", b"sh\x01ort"] {
            let body = [&noise[..20_000], b"&a=", value, b"&", &noise[20_000..]].concat();
            assert!(texts(&body).iter().any(|t| t == "short"), "{value:?}");
        }
    }

    #[test]
    fn strings_of_messages_are_read_one_by_one() {
        let inner = b"\x0a\x05inner\x10\x01";
        let mut m = b"\x08\x96\x01\x12\x05first\x1a".to_vec();
        m.push(inner.len() as u8);
        m.extend(inner);
        m.extend(b"\x22\x07bytes\0\xff\x2d\0\0\0\0");
        let data = text(&m, true);
        assert_eq!(data.strings, [&b"first"[..], b"inner"]);
        assert_eq!(data.readings, [b"bytes"]);
        // Without the word of the operator all of a bytes value is read.
        let client = text(&m, false);
        assert_eq!(client.strings, data.strings);
        assert_eq!(client.readings[..2], [&b"bytes"[..], b"bytes "]);
        let mut call = vec![0, 0, 0, 0, m.len() as u8];
        call.extend(&m);
        let two = [&call[..], &call].concat();
        assert_eq!(text(&two, true).strings.len(), 4);
        call.push(b'x');
        assert!(text(&call, true).strings.is_empty());
    }

    #[test]
    fn text_in_more_than_one_field_is_read_as_one() {
        let field = |s: &str| [b"\n", &[s.len() as u8][..], s.as_bytes()].concat();
        let (a, b) = (
            "a string of thirty-two bytes or so",
            "and one more of about that length",
        );
        let body = [&field(a)[..], &field(b), b"\x10\x01"].concat();
        let t = text(&body, false);
        assert_eq!(t.strings, [a.as_bytes(), b.as_bytes()]);
        assert_eq!(t.readings, [format!(" \"{a} !{b}").into_bytes()]);
        assert!(text(&body, true).readings.is_empty());
        // One string with its tag and length is no other text.
        let one = [&field(a)[..], b"\x10\x01"].concat();
        assert!(text(&one, false).readings.is_empty());
    }

    #[test]
    fn strings_of_broken_json_are_found() {
        let found = |s: &str| -> Option<Vec<String>> {
            let t = json_strings(s.as_bytes())?;
            Some(
                t.into_iter()
                    .map(|t| String::from_utf8(t).unwrap())
                    .collect(),
            )
        };
        assert_eq!(
            found("\x01 {\"a\":1,\"a\": \"x \\\"y\\u003c\\\\\", b: 'z', }"),
            Some(
                ["a", "a", "x \"y<\\", ", b: 'z', }"]
                    .map(String::from)
                    .to_vec()
            )
        );
        assert_eq!(found("[\"cut"), Some(vec!["cut".to_owned()]));
        assert_eq!(found("[\"cut\\"), Some(vec!["cut\\".to_owned()]));
        assert_eq!(
            found("{\x01\"a\" : 1, /*\"*/ \"b\"").map(|t| t.len()),
            Some(4)
        );
        assert_eq!(found("{\x01k\"a; b\"c"), None);
        assert_eq!(found("text \"a\""), None);
        // A document on each line is one text, unless there is noise in it.
        assert_eq!(found("{\"a\":1}\r\n\n[\"b\"]\n"), None);
        assert_eq!(found("{\"a\":1}\x01\n[\"b\"]\n").map(|t| t.len()), Some(2));
        assert_eq!(found("{\"a\":\n1,\"a\":2}\n").map(|t| t.len()), Some(2));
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
