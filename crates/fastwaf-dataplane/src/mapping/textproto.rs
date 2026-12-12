//! Strict parser for the protobuf text format that Envoy uses for message-valued ext_proc
//! attributes such as `xds.route_metadata` (measured on Envoy 1.40: `ShortDebugString` of
//! `envoy.config.core.v3.Metadata`, one line).
//!
//! The input is gateway-provided but still treated as untrusted (§7.1): at most
//! [`MAX_INPUT_BYTES`] bytes, at most [`MAX_DEPTH`] nested messages, no panics, and anything
//! outside the grammar below is rejected rather than skipped.
//!
//! ```text
//! message := field*
//! field   := name ( ":" scalar | ":"? "{" message "}" | ":"? "<" message ">"
//!                 | ":" "[" ( value ( "," value )* )? "]"
//!                 | "[" ( msg ( "," msg )* )? "]" ) ( "," | ";" )?
//! name    := ident | "[" type-url "]"
//! value   := scalar | "{" message "}" | "<" message ">"
//! scalar  := string+ | atom
//! ```
//!
//! Strings support the C escapes of the text format (`\n`, `\t`, octal, `\x`, `\u`, `\U`),
//! adjacent strings are concatenated, `#` starts a comment, and list values are flattened into
//! repeated fields.

/// Largest accepted input.
pub const MAX_INPUT_BYTES: usize = 16 * 1024;
/// Deepest accepted message nesting.
pub const MAX_DEPTH: usize = 16;

/// A parse failure. Never carries input bytes (they may be logged).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TextError {
    /// The input is larger than [`MAX_INPUT_BYTES`].
    #[error("input larger than {MAX_INPUT_BYTES} bytes")]
    TooLarge,
    /// Messages nest deeper than [`MAX_DEPTH`].
    #[error("nesting deeper than {MAX_DEPTH}")]
    TooDeep,
    /// The input does not follow the grammar.
    #[error("syntax error at byte {offset}: expected {expected}")]
    Syntax {
        /// Byte offset of the problem.
        offset: usize,
        /// What was expected.
        expected: &'static str,
    },
}

/// A field value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TextValue {
    /// A quoted string (bytes after unescaping).
    Str(Vec<u8>),
    /// An identifier, enum value or number, as written.
    Atom(String),
    /// A nested message.
    Msg(TextMessage),
}

/// A message: fields in input order, repeated fields kept as repeated entries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TextMessage {
    /// `(name, value)` pairs in input order.
    pub fields: Vec<(String, TextValue)>,
}

impl TextMessage {
    /// Every value of the field `name`.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a TextValue> + 'a {
        self.fields
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, v)| v)
    }

    /// The single value of the field `name`; `Ok(None)` when absent, an error when repeated.
    pub fn single(&self, name: &str) -> Result<Option<&TextValue>, TextError> {
        let mut it = self
            .fields
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v);
        let first = it.next();
        if it.next().is_some() {
            return Err(TextError::Syntax {
                offset: 0,
                expected: "a field that is not repeated",
            });
        }
        Ok(first)
    }
}

/// Parses `input` as a text-format message.
pub fn parse(input: &[u8]) -> Result<TextMessage, TextError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(TextError::TooLarge);
    }
    let mut p = Parser { b: input, i: 0 };
    let msg = p.message(None, 0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err(p.err("end of input"));
    }
    Ok(msg)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn err(&self, expected: &'static str) -> TextError {
        TextError::Syntax {
            offset: self.i,
            expected,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn ws(&mut self) {
        while let Some(c) = self.peek() {
            match c {
                b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c => self.i += 1,
                b'#' => {
                    while let Some(c) = self.peek() {
                        self.i += 1;
                        if c == b'\n' {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
    }

    fn message(&mut self, close: Option<u8>, depth: usize) -> Result<TextMessage, TextError> {
        let mut msg = TextMessage::default();
        loop {
            self.ws();
            match self.peek() {
                None if close.is_none() => return Ok(msg),
                None => return Err(self.err("closing bracket")),
                Some(c) if Some(c) == close => {
                    self.i += 1;
                    return Ok(msg);
                }
                _ => {}
            }
            let name = self.field_name()?;
            self.ws();
            let colon = self.eat(b':');
            self.ws();
            match self.peek() {
                Some(open @ (b'{' | b'<')) => {
                    self.i += 1;
                    let nested = self.nested(open, depth)?;
                    msg.fields.push((name, TextValue::Msg(nested)));
                }
                Some(b'[') => {
                    self.i += 1;
                    self.ws();
                    if !self.eat(b']') {
                        loop {
                            self.ws();
                            if !colon && !matches!(self.peek(), Some(b'{' | b'<')) {
                                return Err(self.err("message list element"));
                            }
                            let v = self.value(depth)?;
                            msg.fields.push((name.clone(), v));
                            self.ws();
                            if self.eat(b',') {
                                continue;
                            }
                            if self.eat(b']') {
                                break;
                            }
                            return Err(self.err("',' or ']'"));
                        }
                    }
                }
                Some(_) if colon => {
                    let v = self.scalar()?;
                    msg.fields.push((name, v));
                }
                _ => return Err(self.err("':' or '{'")),
            }
            self.ws();
            if !self.eat(b',') {
                self.eat(b';');
            }
        }
    }

    fn nested(&mut self, open: u8, depth: usize) -> Result<TextMessage, TextError> {
        let depth = depth + 1;
        if depth > MAX_DEPTH {
            return Err(TextError::TooDeep);
        }
        let close = if open == b'{' { b'}' } else { b'>' };
        self.message(Some(close), depth)
    }

    fn value(&mut self, depth: usize) -> Result<TextValue, TextError> {
        match self.peek() {
            Some(open @ (b'{' | b'<')) => {
                self.i += 1;
                Ok(TextValue::Msg(self.nested(open, depth)?))
            }
            _ => self.scalar(),
        }
    }

    fn field_name(&mut self) -> Result<String, TextError> {
        let start = self.i;
        if self.eat(b'[') {
            while let Some(c) = self.peek() {
                if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'/' | b'-') {
                    self.i += 1;
                } else {
                    break;
                }
            }
            if self.i == start + 1 || !self.eat(b']') {
                return Err(self.err("extension name"));
            }
        } else {
            match self.peek() {
                Some(c) if c.is_ascii_alphabetic() || c == b'_' => self.i += 1,
                _ => return Err(self.err("field name")),
            }
            while let Some(c) = self.peek() {
                if c.is_ascii_alphanumeric() || c == b'_' {
                    self.i += 1;
                } else {
                    break;
                }
            }
        }
        Ok(String::from_utf8_lossy(&self.b[start..self.i]).into_owned())
    }

    fn scalar(&mut self) -> Result<TextValue, TextError> {
        match self.peek() {
            Some(b'"' | b'\'') => {
                let mut out = Vec::new();
                while let Some(q @ (b'"' | b'\'')) = self.peek() {
                    self.i += 1;
                    self.string_body(q, &mut out)?;
                    self.ws();
                }
                Ok(TextValue::Str(out))
            }
            _ => {
                let start = self.i;
                while let Some(c) = self.peek() {
                    if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'+' | b'-') {
                        self.i += 1;
                    } else {
                        break;
                    }
                }
                if self.i == start {
                    return Err(self.err("value"));
                }
                Ok(TextValue::Atom(
                    String::from_utf8_lossy(&self.b[start..self.i]).into_owned(),
                ))
            }
        }
    }

    fn string_body(&mut self, quote: u8, out: &mut Vec<u8>) -> Result<(), TextError> {
        loop {
            let Some(c) = self.peek() else {
                return Err(self.err("closing quote"));
            };
            self.i += 1;
            match c {
                c if c == quote => return Ok(()),
                b'\n' | b'\r' | 0 => {
                    self.i -= 1;
                    return Err(self.err("closing quote"));
                }
                b'\\' => self.escape(out)?,
                c => out.push(c),
            }
        }
    }

    fn escape(&mut self, out: &mut Vec<u8>) -> Result<(), TextError> {
        let Some(c) = self.peek() else {
            return Err(self.err("escape"));
        };
        self.i += 1;
        match c {
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'a' => out.push(0x07),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'v' => out.push(0x0b),
            b'\\' | b'\'' | b'"' | b'?' => out.push(c),
            b'0'..=b'7' => {
                let mut v = u32::from(c - b'0');
                for _ in 0..2 {
                    match self.peek() {
                        Some(d @ b'0'..=b'7') => {
                            self.i += 1;
                            v = v * 8 + u32::from(d - b'0');
                        }
                        _ => break,
                    }
                }
                let byte = u8::try_from(v).map_err(|_| self.err("octal escape below 256"))?;
                out.push(byte);
            }
            b'x' | b'X' => {
                let v = self.hex_digits(1, 2)?;
                let byte = u8::try_from(v).map_err(|_| self.err("hex escape"))?;
                out.push(byte);
            }
            b'u' => self.unicode(4, out)?,
            b'U' => self.unicode(8, out)?,
            _ => {
                self.i -= 1;
                return Err(self.err("known escape"));
            }
        }
        Ok(())
    }

    fn hex_digits(&mut self, min: usize, max: usize) -> Result<u32, TextError> {
        let mut v: u32 = 0;
        let mut n = 0;
        while n < max {
            let Some(d) = self.peek().and_then(|c| char::from(c).to_digit(16)) else {
                break;
            };
            self.i += 1;
            v = (v << 4) | d;
            n += 1;
        }
        if n < min {
            return Err(self.err("hex digit"));
        }
        Ok(v)
    }

    fn unicode(&mut self, digits: usize, out: &mut Vec<u8>) -> Result<(), TextError> {
        let v = self.hex_digits(digits, digits)?;
        let ch = char::from_u32(v).ok_or_else(|| self.err("unicode scalar value"))?;
        let mut buf = [0_u8; 4];
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENVOY_SAMPLE: &str = "filter_metadata { key: \"envoy-gateway\" value { fields { key: \"resources\" value { list_value { values { struct_value { fields { key: \"kind\" value { string_value: \"HTTPRoute\" } } fields { key: \"name\" value { string_value: \"backend\" } } fields { key: \"namespace\" value { string_value: \"demo\" } } } } } } } } } filter_metadata { key: \"merge.TrafficPolicy.gateway.kgateway.dev\" value { fields { key: \"extProc\" value { list_value { values { string_value: \"gateway.kgateway.dev/TrafficPolicy/demo/fastwaf-spike\" } } } } } } ";

    #[test]
    fn parses_measured_envoy_output() {
        let m = parse(ENVOY_SAMPLE.as_bytes()).unwrap();
        assert_eq!(m.get_all("filter_metadata").count(), 2);
    }

    #[test]
    fn grammar_variants() {
        let m = parse(
            b"a: 1, b: \"x\" 'y'; c < d: -2.5e3 > e [ {f: g}, {f: h} ] # comment\n i: [1, 2] j {} [type.googleapis.com/x.Y] { z: TRUE }",
        )
        .unwrap();
        assert_eq!(m.fields.len(), 9);
        assert_eq!(
            m.single("b").unwrap(),
            Some(&TextValue::Str(b"xy".to_vec()))
        );
        assert_eq!(m.get_all("i").count(), 2);
        assert!(m.single("i").is_err());
    }

    #[test]
    fn escapes() {
        let m = parse(br#"s: "\n\t\\\"\'\101\x41\u00e9\U0001F600""#).unwrap();
        let Some(TextValue::Str(s)) = m.single("s").unwrap() else {
            panic!("string");
        };
        assert_eq!(s, &"\n\t\\\"'AA\u{e9}\u{1F600}".as_bytes().to_vec());
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            &b"a"[..],
            b"a:",
            b"a: \"x",
            b"a { b: 1",
            b"a: 1 }",
            b"1a: 2",
            b"a: [1 2]",
            b"a: \"\\q\"",
            b"a: \"\\777\"",
            b"a: \"\\uD800\"",
            b"a: \"x\ny\"",
            b"a: {",
            b"[]: 1",
            b"a: @",
            b"a < b: 1 }",
        ] {
            assert!(parse(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn limits() {
        let deep = format!("{}{}", "a { ".repeat(MAX_DEPTH), "} ".repeat(MAX_DEPTH));
        assert!(parse(deep.as_bytes()).is_ok());
        let deeper = format!(
            "{}{}",
            "a { ".repeat(MAX_DEPTH + 1),
            "} ".repeat(MAX_DEPTH + 1)
        );
        assert_eq!(parse(deeper.as_bytes()), Err(TextError::TooDeep));
        let big = "a: 1 ".repeat(MAX_INPUT_BYTES / 5 + 1);
        assert_eq!(parse(big.as_bytes()), Err(TextError::TooLarge));
    }
}
