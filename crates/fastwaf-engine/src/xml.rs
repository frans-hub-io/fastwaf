//! XML request bodies (step 6, contract §4.1; CRS `XML:/*` and `XML://@*`).
//!
//! `application/xml`, `text/xml` and every `*/*+xml` body is pull-parsed with `quick-xml`
//! (events only, no tree) after it was received within the body limit. Element text and
//! attribute values become free-text fields with pointer-like paths: `/root/child` for the text
//! of `child`, `/root/child/@attr` for an attribute value (segments escaped as in RFC 6901).
//! Element and attribute names are kept as member names (the element's or attribute's path).
//! Text runs are split at child elements, trimmed of XML white space and skipped when empty, as
//! in Coraza's XML body processor; predefined entities, character references and CDATA sections
//! are decoded; comments and processing instructions are ignored.
//!
//! Character encodings ([`decode_xml_body`]): the encoding comes from a byte order mark, the
//! XML 1.0 Appendix F byte patterns, the `charset` parameter or the XML declaration, in that
//! order. UTF-8 (a UTF-8 byte order mark is dropped), UTF-16LE, UTF-16BE and ISO-8859-1 are
//! decoded to UTF-8 before parsing. Other ASCII-compatible encodings are not decoded; the
//! pipeline scans such a body as raw text. Encodings that are neither decoded nor
//! ASCII-compatible (UTF-7, UTF-32, EBCDIC, ...) are refused.
//!
//! Safe by construction: nothing is ever fetched or expanded beyond the five predefined
//! entities and character references. A `DOCTYPE` may only name the root element: one with an
//! external identifier (`SYSTEM` or `PUBLIC`) or an internal subset is refused
//! ([`XmlError::Doctype`]; [`XmlError::EntityDeclaration`] when the subset declares entities),
//! always as a hard `parse_error`, which rules out external entities and external DTDs (XXE)
//! and entity expansion bombs; any reference to an entity other than the predefined five is
//! ill-formed. Depth, element count, attributes per element and the size of one text run or
//! attribute value are bounded ([`XmlLimits`]); the stored text is never larger than the
//! decoded body, and the work is linear in it.

use std::borrow::Cow;

use fastwaf_rules::bounded::StopFn;
use quick_xml::XmlVersion;
use quick_xml::escape::resolve_xml_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::reader::Reader;

use crate::schema::FreeTextSet;

/// Bounds for one XML body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XmlLimits {
    /// Element nesting depth.
    pub max_depth: u32,
    /// Elements per document.
    pub max_elements: u32,
    /// Attributes on one element.
    pub max_attributes: u32,
    /// Bytes of one decoded text run or attribute value.
    pub max_text_bytes: u64,
}

impl Default for XmlLimits {
    fn default() -> Self {
        XmlLimits {
            max_depth: 32,
            max_elements: 100_000,
            max_attributes: 1000,
            max_text_bytes: 1024 * 1024,
        }
    }
}

/// Why an XML body was not extracted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum XmlError {
    /// Not well-formed XML (syntax, mismatched or missing end tags, text outside the root,
    /// more than one root, no root, duplicate attributes, undeclared entities, invalid
    /// character references).
    Syntax,
    /// The body is not UTF-8.
    InvalidUtf8,
    /// A `DOCTYPE` declares entities (XXE and entity expansion are refused).
    EntityDeclaration,
    /// A `DOCTYPE` with an external identifier (`SYSTEM`, `PUBLIC`) or an internal subset.
    Doctype,
    /// The body's character encoding is neither decoded nor ASCII-compatible.
    Encoding,
    /// Deeper than [`XmlLimits::max_depth`].
    Depth,
    /// More elements than [`XmlLimits::max_elements`].
    Elements,
    /// More attributes on one element than [`XmlLimits::max_attributes`].
    Attributes,
    /// A text run or attribute value over [`XmlLimits::max_text_bytes`].
    TextTooLong,
    /// The caller stopped the parser ([`parse_xml_until`]).
    Stopped,
}

impl XmlError {
    /// Stable code for the audit log.
    pub fn code(self) -> &'static str {
        match self {
            XmlError::Syntax => "xml.syntax",
            XmlError::InvalidUtf8 => "xml.invalidUtf8",
            XmlError::EntityDeclaration => "xml.entityDeclaration",
            XmlError::Doctype => "xml.doctype",
            XmlError::Encoding => "xml.charset",
            XmlError::Depth => "xml.depth",
            XmlError::Elements => "xml.elements",
            XmlError::Attributes => "xml.attributes",
            XmlError::TextTooLong => "xml.textTooLong",
            XmlError::Stopped => "xml.stopped",
        }
    }

    /// True for limit errors (`limit_exceeded`).
    pub fn is_limit(self) -> bool {
        matches!(
            self,
            XmlError::Depth | XmlError::Elements | XmlError::Attributes | XmlError::TextTooLong
        )
    }

    /// True when the body is ill-formed rather than refused for safety or size: lenient
    /// policies score these and inspect the raw body instead.
    pub fn is_ill_formed(self) -> bool {
        matches!(self, XmlError::Syntax | XmlError::InvalidUtf8)
    }
}

/// True for the media types the XML parser handles: `application/xml`, `text/xml` and every
/// `+xml` subtype (lowercase input, as [`crate::normalize::MediaType`] holds it).
pub fn is_xml_media(main: &str, sub: &str) -> bool {
    sub.ends_with("+xml") || (sub == "xml" && (main == "application" || main == "text"))
}

fn escape_segment(name: &str) -> Cow<'_, str> {
    if name.contains(['~', '/']) {
        Cow::Owned(name.replace('~', "~0").replace('/', "~1"))
    } else {
        Cow::Borrowed(name)
    }
}

fn is_xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

struct Builder<'l> {
    limits: &'l XmlLimits,
    out: FreeTextSet,
    stack: Vec<u32>,
    text: String,
    elements: u32,
    root_seen: bool,
}

impl Builder<'_> {
    fn push_text(&mut self, s: &str) -> Result<(), XmlError> {
        if self.stack.is_empty() {
            return if s.chars().all(is_xml_space) {
                Ok(())
            } else {
                Err(XmlError::Syntax)
            };
        }
        if (self.text.len() + s.len()) as u64 > self.limits.max_text_bytes {
            return Err(XmlError::TextTooLong);
        }
        self.text.push_str(s);
        Ok(())
    }

    fn flush(&mut self) {
        if let Some(&node) = self.stack.last() {
            let t = self.text.trim_matches(is_xml_space);
            if !t.is_empty() {
                self.out.push_field(node, t);
            }
        }
        self.text.clear();
    }

    fn element(&mut self, e: &BytesStart<'_>, open: bool) -> Result<(), XmlError> {
        self.flush();
        if self.stack.is_empty() {
            if self.root_seen {
                return Err(XmlError::Syntax);
            }
            self.root_seen = true;
        }
        if self.stack.len() as u64 >= u64::from(self.limits.max_depth) {
            return Err(XmlError::Depth);
        }
        self.elements += 1;
        if self.elements > self.limits.max_elements {
            return Err(XmlError::Elements);
        }
        let name = e.name().into_inner();
        let parent = self.stack.last().copied().unwrap_or(FreeTextSet::ROOT);
        let node = self.out.push_node(parent, &escape_segment(name));
        self.out.push_name(node, name);
        let mut count: u32 = 0;
        for attr in e.attributes() {
            let attr = attr.map_err(|_| XmlError::Syntax)?;
            count += 1;
            if count > self.limits.max_attributes {
                return Err(XmlError::Attributes);
            }
            let key = attr.key.into_inner();
            if key.len() as u64 > self.limits.max_text_bytes
                || attr.value.len() as u64 > self.limits.max_text_bytes
            {
                return Err(XmlError::TextTooLong);
            }
            let value = attr
                .normalized_value_with(XmlVersion::Implicit1_0, 1, resolve_xml_entity)
                .map_err(|_| XmlError::Syntax)?;
            let seg = format!("@{}", escape_segment(key));
            let anode = self.out.push_node(node, &seg);
            self.out.push_name(anode, key);
            if !value.is_empty() {
                self.out.push_field(anode, &value);
            }
        }
        if open {
            self.stack.push(node);
        }
        Ok(())
    }
}

/// True when a `DOCTYPE` declaration's content is a root element name only (no external
/// identifier, no internal subset).
fn doctype_names_root_only(decl: &[u8]) -> bool {
    let rest = decl.trim_ascii_start();
    let name_len = rest
        .iter()
        .position(|b| b.is_ascii_whitespace() || *b == b'[')
        .unwrap_or(rest.len());
    rest[name_len..].trim_ascii().is_empty()
}

/// An XML body prepared for [`parse_xml`] by [`decode_xml_body`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum XmlBody<'a> {
    /// UTF-8 bytes (decoded from the body's encoding, byte order mark dropped). `clean` is
    /// false when the body had byte sequences invalid in its encoding (replaced by U+FFFD) or
    /// an odd length in UTF-16.
    Utf8 {
        /// The UTF-8 document.
        text: Cow<'a, [u8]>,
        /// No invalid sequence was replaced.
        clean: bool,
    },
    /// An ASCII-compatible encoding that is not decoded, or a declared UTF-16 body whose
    /// bytes are not UTF-16: the raw bytes are inspected as text.
    Undecoded,
    /// An encoding that is neither decoded nor ASCII-compatible.
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Enc {
    Utf8,
    Utf16Le,
    Utf16Be,
    Utf16Unknown,
    Latin1,
    AsciiCompatible,
    Unsupported,
}

fn encoding_by_name(name: &str) -> Enc {
    let n = name.trim().to_ascii_lowercase();
    match n.as_str() {
        "utf-8" | "utf8" | "us-ascii" | "ascii" => return Enc::Utf8,
        "utf-16" | "utf16" => return Enc::Utf16Unknown,
        "utf-16le" => return Enc::Utf16Le,
        "utf-16be" => return Enc::Utf16Be,
        "iso-8859-1" | "iso8859-1" | "iso_8859-1" | "latin1" | "latin-1" | "l1" | "cp819"
        | "iso-ir-100" => return Enc::Latin1,
        _ => {}
    }
    const ASCII_COMPATIBLE: [&str; 15] = [
        "iso-8859-",
        "iso8859-",
        "iso_8859-",
        "windows-125",
        "cp125",
        "koi8",
        "shift_jis",
        "shift-jis",
        "sjis",
        "windows-31j",
        "euc-",
        "gb2312",
        "gbk",
        "gb18030",
        "big5",
    ];
    if ASCII_COMPATIBLE.iter().any(|p| n.starts_with(p)) {
        Enc::AsciiCompatible
    } else {
        Enc::Unsupported
    }
}

/// The `encoding` pseudo-attribute of an XML declaration written in ASCII-compatible bytes.
fn declared_encoding(body: &[u8]) -> Option<&str> {
    let head = body.get(..body.len().min(256))?;
    if !head.starts_with(b"<?xml") {
        return None;
    }
    let end = memchr::memmem::find(head, b"?>")?;
    let decl = std::str::from_utf8(&head[..end]).ok()?;
    let at = decl.find("encoding")?;
    let rest = decl[at + "encoding".len()..].trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    let quote = rest.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let value = &rest[1..];
    let close = value.find(quote)?;
    Some(&value[..close])
}

fn decode_utf16(body: &[u8], little: bool) -> (Vec<u8>, bool) {
    let mut clean = body.len().is_multiple_of(2);
    let units = body.as_chunks::<2>().0.iter().map(|c| {
        if little {
            u16::from_le_bytes(*c)
        } else {
            u16::from_be_bytes(*c)
        }
    });
    let mut out = String::with_capacity(body.len() + body.len() / 2);
    for r in char::decode_utf16(units) {
        match r {
            Ok(c) => out.push(c),
            Err(_) => {
                clean = false;
                out.push(char::REPLACEMENT_CHARACTER);
            }
        }
    }
    (out.into_bytes(), clean)
}

/// Prepares an XML body for [`parse_xml`]: finds its encoding (byte order mark, XML 1.0
/// Appendix F byte patterns, then `charset`, then the XML declaration; UTF-8 when none says
/// otherwise) and decodes UTF-16 and ISO-8859-1 to UTF-8. The decoded document is at most
/// 1.5 times the body (UTF-16 to UTF-8) or 2 times (ISO-8859-1).
pub fn decode_xml_body<'a>(body: &'a [u8], charset: Option<&str>) -> XmlBody<'a> {
    let (enc, skip) = match body {
        [0xEF, 0xBB, 0xBF, ..] => (Enc::Utf8, 3),
        [0x00, 0x00, 0xFE, 0xFF, ..] | [0xFF, 0xFE, 0x00, 0x00, ..] => (Enc::Unsupported, 0),
        [0xFF, 0xFE, ..] => (Enc::Utf16Le, 2),
        [0xFE, 0xFF, ..] => (Enc::Utf16Be, 2),
        [0x00, 0x00, 0x00, 0x3C, ..] | [0x3C, 0x00, 0x00, 0x00, ..] => (Enc::Unsupported, 0),
        [0x4C, 0x6F, 0xA7, 0x94, ..] => (Enc::Unsupported, 0),
        [0x3C, 0x00, _, 0x00, ..] => (Enc::Utf16Le, 0),
        [0x00, 0x3C, 0x00, _, ..] => (Enc::Utf16Be, 0),
        _ => {
            let named = charset
                .map(encoding_by_name)
                .or_else(|| declared_encoding(body).map(encoding_by_name))
                .unwrap_or(Enc::Utf8);
            (named, 0)
        }
    };
    let rest = &body[skip..];
    match enc {
        Enc::Utf8 => XmlBody::Utf8 {
            text: Cow::Borrowed(rest),
            clean: true,
        },
        Enc::Utf16Le | Enc::Utf16Be => {
            let (text, clean) = decode_utf16(rest, enc == Enc::Utf16Le);
            XmlBody::Utf8 {
                text: Cow::Owned(text),
                clean,
            }
        }
        Enc::Utf16Unknown => XmlBody::Undecoded,
        Enc::Latin1 => XmlBody::Utf8 {
            text: Cow::Owned(
                rest.iter()
                    .map(|b| char::from(*b))
                    .collect::<String>()
                    .into_bytes(),
            ),
            clean: true,
        },
        Enc::AsciiCompatible => XmlBody::Undecoded,
        Enc::Unsupported => XmlBody::Unsupported,
    }
}

/// Parses one XML body and returns its text and attribute values as free-text fields and its
/// element and attribute names as member names.
pub fn parse_xml(body: &[u8], limits: &XmlLimits) -> Result<FreeTextSet, XmlError> {
    parse_xml_until(body, limits, &|| false)
}

/// Bytes of a document read between two questions whether to stop.
const STOP_CHECK_BYTES: u64 = 16 * 1024;

/// [`parse_xml`] that asks `stop` every 16 KiB and gives [`XmlError::Stopped`] once it returns
/// true.
pub fn parse_xml_until(
    body: &[u8],
    limits: &XmlLimits,
    stop: StopFn<'_>,
) -> Result<FreeTextSet, XmlError> {
    let text = std::str::from_utf8(body).map_err(|_| XmlError::InvalidUtf8)?;
    let mut reader = Reader::from_str(text);
    {
        let cfg = reader.config_mut();
        cfg.check_end_names = true;
        cfg.allow_unmatched_ends = false;
        cfg.allow_dangling_amp = false;
        cfg.expand_empty_elements = false;
        cfg.trim_text(false);
    }
    let mut b = Builder {
        limits,
        out: FreeTextSet::default(),
        stack: Vec::new(),
        text: String::new(),
        elements: 0,
        root_seen: false,
    };
    let mut ask_at = STOP_CHECK_BYTES;
    loop {
        if reader.buffer_position() >= ask_at {
            ask_at = reader.buffer_position() + STOP_CHECK_BYTES;
            if stop() {
                return Err(XmlError::Stopped);
            }
        }
        let ev = reader.read_event().map_err(|_| XmlError::Syntax)?;
        match ev {
            Event::Start(e) => b.element(&e, true)?,
            Event::Empty(e) => b.element(&e, false)?,
            Event::End(_) => {
                b.flush();
                if b.stack.pop().is_none() {
                    return Err(XmlError::Syntax);
                }
            }
            Event::Text(t) => b.push_text(&t.xml10_content())?,
            Event::CData(c) => {
                if b.stack.is_empty() {
                    return Err(XmlError::Syntax);
                }
                b.push_text(&c.xml10_content())?
            }
            Event::GeneralRef(r) => {
                if r.is_char_ref() {
                    match r.resolve_char_ref() {
                        Ok(Some(c)) => {
                            let mut buf = [0u8; 4];
                            b.push_text(c.encode_utf8(&mut buf))?
                        }
                        _ => return Err(XmlError::Syntax),
                    }
                } else {
                    let name = r.into_inner();
                    match resolve_xml_entity(&name) {
                        Some(v) => b.push_text(v)?,
                        None => return Err(XmlError::Syntax),
                    }
                }
            }
            Event::DocType(d) => {
                if b.root_seen {
                    return Err(XmlError::Syntax);
                }
                let decl = d.into_inner();
                let declares = decl
                    .as_bytes()
                    .windows(8)
                    .any(|w| w.eq_ignore_ascii_case(b"<!ENTITY"));
                if declares {
                    return Err(XmlError::EntityDeclaration);
                }
                if !doctype_names_root_only(decl.as_bytes()) {
                    return Err(XmlError::Doctype);
                }
            }
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
            Event::Eof => break,
        }
    }
    if !b.stack.is_empty() || !b.root_seen {
        return Err(XmlError::Syntax);
    }
    Ok(b.out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(set: &FreeTextSet) -> Vec<(String, String)> {
        set.iter()
            .map(|f| (f.pointer(), f.value().to_owned()))
            .collect()
    }

    fn names(set: &FreeTextSet) -> Vec<(String, String)> {
        set.names()
            .map(|f| (f.pointer(), f.value().to_owned()))
            .collect()
    }

    fn parse(s: &str) -> Result<FreeTextSet, XmlError> {
        parse_xml(s.as_bytes(), &XmlLimits::default())
    }

    #[test]
    fn extracts_text_attributes_and_names() {
        let set = parse(
            "<?xml version=\"1.0\"?>\n<root a=\"x &amp; y\"><child id=\"7\">  hi <!-- c --> there </child>\
             <e/><m>one<b>two</b>three</m><![CDATA[<script>]]></root>",
        )
        .unwrap();
        assert_eq!(
            fields(&set),
            vec![
                ("/root/@a".to_owned(), "x & y".to_owned()),
                ("/root/child/@id".to_owned(), "7".to_owned()),
                ("/root/child".to_owned(), "hi  there".to_owned()),
                ("/root/m".to_owned(), "one".to_owned()),
                ("/root/m/b".to_owned(), "two".to_owned()),
                ("/root/m".to_owned(), "three".to_owned()),
                ("/root".to_owned(), "<script>".to_owned()),
            ]
        );
        let n = names(&set);
        assert_eq!(n[0], ("/root".to_owned(), "root".to_owned()));
        assert_eq!(n[1], ("/root/@a".to_owned(), "a".to_owned()));
        assert!(n.contains(&("/root/e".to_owned(), "e".to_owned())));
    }

    #[test]
    fn decodes_character_references_in_text_and_attributes() {
        let set = parse(
            "<root><a probe=\"&#10;POST / HTTP/1.1\">&lt;meta&#x20;x&gt;</a><b v=\"l1\nl2\"/></root>",
        )
        .unwrap();
        let f = fields(&set);
        assert_eq!(f[0].1, "\nPOST / HTTP/1.1");
        assert_eq!(f[1].1, "<meta x>");
        assert_eq!(f[2].1, "l1 l2");
    }

    #[test]
    fn refuses_entity_declarations() {
        let xxe = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>";
        assert_eq!(parse(xxe).err(), Some(XmlError::EntityDeclaration));
        let lol = "<!DOCTYPE l [<!ENTITY a \"aaaa\"><!entity b \"&a;&a;\">]><l>&b;</l>";
        assert_eq!(parse(lol).err(), Some(XmlError::EntityDeclaration));
        let pe = "<!DOCTYPE r [<!ENTITY % p SYSTEM \"http://example.com/x.dtd\"> %p;]><r/>";
        assert_eq!(parse(pe).err(), Some(XmlError::EntityDeclaration));
        assert!(parse("<!DOCTYPE html><html>ok</html>").is_ok());
        assert_eq!(parse("<r>&undeclared;</r>").err(), Some(XmlError::Syntax));
    }

    #[test]
    fn doctype_may_only_name_the_root() {
        assert!(parse("<!DOCTYPE r ><r/>").is_ok());
        for doc in [
            "<?xml version=\"1.0\"?><!DOCTYPE r SYSTEM \"http://example.com/x.dtd\"><r>ok</r>",
            "<!DOCTYPE r PUBLIC \"-//x//y\" \"http://example.com/x.dtd\"><r>ok</r>",
            "<!DOCTYPE r system 'x.dtd'><r/>",
            "<!DOCTYPE r [<!ELEMENT r ANY>]><r/>",
            "<!DOCTYPE r[]><r/>",
        ] {
            assert_eq!(parse(doc).err(), Some(XmlError::Doctype), "{doc}");
        }
    }

    fn utf16(s: &str, little: bool, bom: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if bom {
            out.extend_from_slice(if little { &[0xFF, 0xFE] } else { &[0xFE, 0xFF] });
        }
        for u in s.encode_utf16() {
            out.extend_from_slice(&if little {
                u.to_le_bytes()
            } else {
                u.to_be_bytes()
            });
        }
        out
    }

    fn decoded(body: &[u8], charset: Option<&str>) -> Option<(String, bool)> {
        match decode_xml_body(body, charset) {
            XmlBody::Utf8 { text, clean } => {
                Some((String::from_utf8(text.into_owned()).ok()?, clean))
            }
            _ => None,
        }
    }

    #[test]
    fn decodes_utf16_and_latin1() {
        let doc = "<?xml version=\"1.0\" encoding=\"UTF-16\"?><r>caf\u{e9}</r>";
        for (little, bom) in [(true, true), (false, true), (true, false), (false, false)] {
            let body = utf16(doc, little, bom);
            assert_eq!(
                decoded(&body, None),
                Some((doc.to_owned(), true)),
                "{little} {bom}"
            );
            assert_eq!(decoded(&body, Some("utf-16")), Some((doc.to_owned(), true)));
        }
        let le = utf16("<r>x</r>", true, false);
        assert_eq!(
            decoded(&le, Some("utf-16le")).map(|d| d.0),
            Some("<r>x</r>".to_owned())
        );
        let mut odd = utf16("<r>x</r>", true, true);
        odd.push(0x41);
        assert_eq!(decoded(&odd, None).map(|d| d.1), Some(false));
        let lone = [0xFF, 0xFE, 0x3C, 0x00, 0x00, 0xD8, 0x3E, 0x00];
        assert_eq!(decoded(&lone, None).map(|d| d.1), Some(false));
        let latin = b"<r>caf\xe9</r>";
        assert_eq!(
            decoded(latin, Some("iso-8859-1")),
            Some(("<r>caf\u{e9}</r>".to_owned(), true))
        );
        let declared = b"<?xml version=\"1.0\" encoding='ISO-8859-1'?><r>\xe9</r>";
        assert!(decoded(declared, None).is_some_and(|d| d.0.ends_with("<r>\u{e9}</r>")));
        let bom8 = b"\xEF\xBB\xBF<r/>";
        assert_eq!(decoded(bom8, None), Some(("<r/>".to_owned(), true)));
    }

    #[test]
    fn other_encodings_are_undecoded_or_unsupported() {
        assert_eq!(
            decode_xml_body(b"<r/>", Some("windows-1251")),
            XmlBody::Undecoded
        );
        assert_eq!(
            decode_xml_body(b"<r/>", Some("shift_jis")),
            XmlBody::Undecoded
        );
        assert_eq!(decode_xml_body(b"<r/>", Some("utf-16")), XmlBody::Undecoded);
        assert_eq!(
            decode_xml_body(b"<r/>", Some("utf-7")),
            XmlBody::Unsupported
        );
        assert_eq!(
            decode_xml_body(b"<r/>", Some("utf-32")),
            XmlBody::Unsupported
        );
        let decl7 = b"<?xml version=\"1.0\" encoding=\"UTF-7\"?><r/>";
        assert_eq!(decode_xml_body(decl7, None), XmlBody::Unsupported);
        assert_eq!(
            decode_xml_body(&[0x00, 0x00, 0xFE, 0xFF, 0, 0, 0, 0x3C], None),
            XmlBody::Unsupported
        );
        assert_eq!(
            decode_xml_body(&[0x4C, 0x6F, 0xA7, 0x94], None),
            XmlBody::Unsupported
        );
    }

    #[test]
    fn rejects_ill_formed_documents() {
        for bad in [
            "",
            "plain text",
            "<a><b></a></b>",
            "<a>",
            "<a></a><b></b>",
            "<a></a>tail",
            "<a x=\"1\" x=\"2\"/>",
            "<a>&#0;</a>",
            "<a>& b</a>",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            parse_xml(b"<a>\xff</a>", &XmlLimits::default()).err(),
            Some(XmlError::InvalidUtf8)
        );
    }

    #[test]
    fn enforces_limits() {
        let l = XmlLimits {
            max_depth: 3,
            max_elements: 5,
            max_attributes: 2,
            max_text_bytes: 8,
        };
        assert!(parse_xml(b"<a><b><c/></b></a>", &l).is_ok());
        assert_eq!(
            parse_xml(b"<a><b><c><d/></c></b></a>", &l).err(),
            Some(XmlError::Depth)
        );
        assert_eq!(
            parse_xml(b"<a><b/><b/><b/><b/><b/></a>", &l).err(),
            Some(XmlError::Elements)
        );
        assert_eq!(
            parse_xml(b"<a x=\"1\" y=\"2\" z=\"3\"/>", &l).err(),
            Some(XmlError::Attributes)
        );
        assert_eq!(
            parse_xml(b"<a>123456789</a>", &l).err(),
            Some(XmlError::TextTooLong)
        );
        let deep = format!("{}{}", "<a>".repeat(100_000), "</a>".repeat(100_000));
        assert_eq!(
            parse_xml(deep.as_bytes(), &XmlLimits::default()).err(),
            Some(XmlError::Depth)
        );
    }

    #[test]
    fn media_types() {
        assert!(is_xml_media("application", "xml"));
        assert!(is_xml_media("text", "xml"));
        assert!(is_xml_media("application", "soap+xml"));
        assert!(is_xml_media("image", "svg+xml"));
        assert!(!is_xml_media("application", "json"));
        assert!(!is_xml_media("model", "xml"));
    }

    #[test]
    fn random_input_never_panics() {
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let alphabet = b"<>/=\"'&#;x!-[]?abAB DOCTYPE ENTITY CDATA \n";
        for _ in 0..3000 {
            let len = (x % 200) as usize;
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                buf.push(alphabet[(x % alphabet.len() as u64) as usize]);
            }
            let _ = parse_xml(&buf, &XmlLimits::default());
        }
    }
}
