//! Streaming `multipart/form-data` parser (step 6, FW-R32, RFC 7578, RFC 2046 §5.1).
//!
//! Fed body chunks in order, it finds delimiters with a precompiled `memmem` finder and keeps at
//! most one delimiter's length (or one part's header block) between chunks, so work is linear
//! in the body and memory is bounded by the limits plus the stored field values. A part is a
//! file part when its `Content-Disposition` carries a non-empty `filename` and, if it also
//! carries `filename*`, that decodes to a non-empty name; file parts are counted but not
//! stored. A part with a file name parameter that does not meet this rule (only `filename*`,
//! an empty `filename`, an empty or malformed `filename*`) is read as a file by some
//! frameworks and as a form field by others: it is kept as a file part with
//! [`Part::field_like`] set, and its content is stored (bounded by the body limit) so the
//! pipeline inspects it like a field value. Field parts are stored for validation and
//! signatures; JSON parts (`application/json` or `+json`, no file name parameter) are stored and
//! validated as JSON by the pipeline.
//!
//! Strictness, chosen to avoid parser differentials with backends: CRLF line endings only; one
//! `Content-Disposition: form-data` with a `name` per part; duplicate `name` / `filename` /
//! `filename*` parameters, obsolete header folding, header names outside the RFC 9110 token
//! alphabet and NUL bytes are syntax errors; a part may not be multipart itself (no nesting);
//! `Content-Transfer-Encoding` other than `7bit`, `8bit` or `binary` is refused; field names and
//! field values must be UTF-8; a field or JSON part with a `charset` other than UTF-8 is
//! refused; the body must end with the closing delimiter. What stands before the first and after
//! the last delimiter is kept for the pipeline ([`MultipartParser::take_outside`]).
//!
//! Quoted `Content-Disposition` parameters (`name`, `filename`): a backslash escapes only a
//! double quote or another backslash; any other backslash is kept literally, as ModSecurity
//! does and as browsers send Windows paths (RFC 7578 §4.2 does not define backslash escapes),
//! so `filename="..\1.7z"` keeps its backslash for the rules.

use memchr::memmem::Finder;

use crate::normalize::{MediaType, is_tchar};

/// `limits.multipart`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MultipartLimits {
    /// Parts per body.
    pub max_parts: u32,
    /// Header block of one part in bytes.
    pub max_part_header_bytes: u64,
    /// File name in bytes.
    pub max_filename_bytes: u64,
}

/// Why a multipart body was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultipartError {
    /// Missing or invalid `boundary` parameter.
    Boundary,
    /// Malformed delimiter line or part headers.
    Syntax,
    /// Missing, repeated or malformed `Content-Disposition`.
    Disposition,
    /// More parts than `maxParts`.
    TooManyParts,
    /// A part's header block over `maxPartHeaderBytes`.
    HeaderTooLarge,
    /// A file name over `maxFilenameBytes`.
    FilenameTooLong,
    /// A part is itself multipart.
    Nested,
    /// The closing delimiter never came.
    Unterminated,
    /// A field name or value is not UTF-8.
    InvalidUtf8,
    /// A part charset other than UTF-8.
    Charset,
    /// `Content-Transfer-Encoding` other than `7bit` / `8bit` / `binary`.
    TransferEncoding,
}

impl MultipartError {
    /// Stable code for the audit log.
    pub fn code(self) -> &'static str {
        match self {
            MultipartError::Boundary => "multipart.boundary",
            MultipartError::Syntax => "multipart.syntax",
            MultipartError::Disposition => "multipart.disposition",
            MultipartError::TooManyParts => "multipart.parts",
            MultipartError::HeaderTooLarge => "multipart.partHeaderBytes",
            MultipartError::FilenameTooLong => "multipart.filename",
            MultipartError::Nested => "multipart.nested",
            MultipartError::Unterminated => "multipart.unterminated",
            MultipartError::InvalidUtf8 => "multipart.invalidUtf8",
            MultipartError::Charset => "multipart.charset",
            MultipartError::TransferEncoding => "multipart.transferEncoding",
        }
    }

    /// True for limit violations (`limit_exceeded`); the rest are `parse_error`.
    pub fn is_limit(self) -> bool {
        matches!(
            self,
            MultipartError::TooManyParts
                | MultipartError::HeaderTooLarge
                | MultipartError::FilenameTooLong
                | MultipartError::Nested
        )
    }
}

/// What a part holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartKind {
    /// A form field (no file name).
    Field,
    /// A JSON field (`application/json` or `+json`, no file name).
    Json,
    /// A file upload (content counted, not stored).
    File,
}

/// One parsed part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// The `name` parameter.
    pub name: String,
    /// File names: `filename` and the decoded `filename*`, as given.
    pub filenames: Vec<String>,
    /// Header lines as `name: value` (name lowercase, value lossy UTF-8).
    pub headers: Vec<String>,
    /// Kind.
    pub kind: PartKind,
    /// Stored content (fields, JSON parts and field-like file parts).
    pub data: Vec<u8>,
    /// A file part whose file name parameters do not make it a file for every common
    /// framework (see the module docs): its content is stored and inspected as a field value.
    pub field_like: bool,
    /// Content bytes, also for files.
    pub size: u64,
}

impl Part {
    /// True for a file, and for a part without a file name whose media type is not one of a
    /// form field: some servers store it as a file.
    pub fn may_be_file(&self) -> bool {
        self.kind == PartKind::File
            || self.kind == PartKind::Field
                && self.headers.iter().any(|h| {
                    h.strip_prefix("content-type:").is_some_and(|v| {
                        let main = v.split(';').next().unwrap_or_default().trim();
                        !main.is_empty() && !main.eq_ignore_ascii_case("text/plain")
                    })
                })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Preamble,
    AfterDelimiter,
    Headers,
    Body,
    Epilogue,
}

const MAX_PADDING: usize = 64;

/// The parser for one body.
pub struct MultipartParser {
    delim: Vec<u8>,
    finder: Finder<'static>,
    state: State,
    carry: Vec<u8>,
    header_buf: Vec<u8>,
    parts: Vec<Part>,
    limits: MultipartLimits,
    keep_files: bool,
    outside: Vec<u8>,
}

impl std::fmt::Debug for MultipartParser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultipartParser")
            .field("state", &self.state)
            .field("parts", &self.parts.len())
            .finish()
    }
}

fn valid_boundary(b: &str) -> bool {
    let bytes = b.as_bytes();
    (1..=70).contains(&bytes.len())
        && bytes.last() != Some(&b' ')
        && bytes
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(c))
}

impl MultipartParser {
    /// A parser for the `boundary` parameter of the request's `Content-Type`.
    pub fn new(boundary: Option<&str>, limits: MultipartLimits) -> Result<Self, MultipartError> {
        let b = boundary.ok_or(MultipartError::Boundary)?;
        if !valid_boundary(b) {
            return Err(MultipartError::Boundary);
        }
        let mut delim = b"\r\n--".to_vec();
        delim.extend_from_slice(b.as_bytes());
        let finder = Finder::new(&delim).into_owned();
        Ok(MultipartParser {
            delim,
            finder,
            state: State::Preamble,
            carry: b"\r\n".to_vec(),
            header_buf: Vec::new(),
            parts: Vec::new(),
            limits,
            keep_files: false,
            outside: Vec::new(),
        })
    }

    /// Also stores the content of file parts.
    pub fn keep_files(mut self, on: bool) -> Self {
        self.keep_files = on;
        self
    }

    /// Parts so far (the last one may still be open).
    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    /// Takes the parts after [`MultipartParser::finish`].
    pub fn into_parts(self) -> Vec<Part> {
        self.parts
    }

    /// Takes the bytes before the first and after the last delimiter.
    pub fn take_outside(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.outside)
    }

    /// Feeds one body chunk.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(), MultipartError> {
        if self.state == State::Epilogue {
            self.outside.extend_from_slice(chunk);
            return Ok(());
        }
        let mut data = std::mem::take(&mut self.carry);
        data.extend_from_slice(chunk);
        let mut i = 0;
        while i < data.len() {
            match self.state {
                State::Epilogue => {
                    self.outside.extend_from_slice(&data[i..]);
                    i = data.len();
                }
                State::Preamble => match self.finder.find(&data[i..]) {
                    Some(k) => {
                        self.outside.extend_from_slice(&data[i..i + k]);
                        i += k + self.delim.len();
                        self.state = State::AfterDelimiter;
                    }
                    None => {
                        let keep = (self.delim.len() - 1).min(data.len() - i);
                        self.outside.extend_from_slice(&data[i..data.len() - keep]);
                        i = data.len() - keep;
                        break;
                    }
                },
                State::AfterDelimiter => {
                    let rest = &data[i..];
                    if rest.first() == Some(&b'-') {
                        if rest.len() < 2 {
                            break;
                        }
                        if rest[1] != b'-' {
                            return Err(MultipartError::Syntax);
                        }
                        self.close_part()?;
                        self.state = State::Epilogue;
                        i += 2;
                        continue;
                    }
                    let pad = rest
                        .iter()
                        .take_while(|b| matches!(b, b' ' | b'\t'))
                        .count();
                    if pad > MAX_PADDING {
                        return Err(MultipartError::Syntax);
                    }
                    if rest.len() < pad + 2 {
                        break;
                    }
                    if &rest[pad..pad + 2] != b"\r\n" {
                        return Err(MultipartError::Syntax);
                    }
                    self.close_part()?;
                    if self.parts.len() >= self.limits.max_parts as usize {
                        return Err(MultipartError::TooManyParts);
                    }
                    i += pad + 2;
                    self.header_buf.clear();
                    self.state = State::Headers;
                }
                State::Headers => {
                    let old = self.header_buf.len();
                    let room = usize::try_from(self.limits.max_part_header_bytes)
                        .unwrap_or(usize::MAX)
                        .saturating_add(4)
                        .saturating_sub(old);
                    let take = room.min(data.len() - i);
                    self.header_buf.extend_from_slice(&data[i..i + take]);
                    let end = if self.header_buf.starts_with(b"\r\n") {
                        Some((0, 2))
                    } else {
                        let from = old.saturating_sub(3);
                        memchr::memmem::find(&self.header_buf[from..], b"\r\n\r\n")
                            .map(|p| (from + p, from + p + 4))
                    };
                    match end {
                        Some((block_end, consumed_total)) => {
                            if block_end as u64 > self.limits.max_part_header_bytes {
                                return Err(MultipartError::HeaderTooLarge);
                            }
                            let block = std::mem::take(&mut self.header_buf);
                            self.start_part(&block[..block_end])?;
                            i += consumed_total.saturating_sub(old);
                            self.state = State::Body;
                        }
                        None => {
                            if self.header_buf.len() as u64 > self.limits.max_part_header_bytes {
                                return Err(MultipartError::HeaderTooLarge);
                            }
                            i += take;
                        }
                    }
                }
                State::Body => match self.finder.find(&data[i..]) {
                    Some(k) => {
                        self.append(&data[i..i + k]);
                        i += k + self.delim.len();
                        self.state = State::AfterDelimiter;
                    }
                    None => {
                        let keep = (self.delim.len() - 1).min(data.len() - i);
                        let upto = data.len() - keep;
                        self.append(&data[i..upto]);
                        i = upto;
                        break;
                    }
                },
            }
        }
        if i < data.len() {
            data.drain(..i);
            self.carry = data;
        }
        Ok(())
    }

    /// The body ended: the closing delimiter must have been seen.
    pub fn finish(&mut self) -> Result<(), MultipartError> {
        if self.state != State::Epilogue {
            return Err(MultipartError::Unterminated);
        }
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) {
        if let Some(p) = self.parts.last_mut() {
            p.size = p.size.saturating_add(bytes.len() as u64);
            if p.kind != PartKind::File || p.field_like || self.keep_files {
                p.data.extend_from_slice(bytes);
            }
        }
    }

    fn close_part(&mut self) -> Result<(), MultipartError> {
        if let Some(p) = self.parts.last()
            && p.kind == PartKind::Field
            && std::str::from_utf8(&p.data).is_err()
        {
            return Err(MultipartError::InvalidUtf8);
        }
        Ok(())
    }

    fn start_part(&mut self, block: &[u8]) -> Result<(), MultipartError> {
        let mut headers = Vec::new();
        let mut disposition: Option<Disposition> = None;
        let mut content_type: Option<MediaType> = None;
        if !block.is_empty() {
            let mut lines: Vec<&[u8]> = Vec::new();
            let mut rest = block;
            while let Some(p) = memchr::memmem::find(rest, b"\r\n") {
                lines.push(&rest[..p]);
                rest = &rest[p + 2..];
            }
            lines.push(rest);
            let malformed = |l: &&[u8]| {
                matches!(l.first(), Some(b' ' | b'\t'))
                    || l.contains(&b'\r')
                    || l.contains(&b'\n')
                    || l.contains(&0)
            };
            if lines.iter().any(malformed) {
                return Err(MultipartError::Syntax);
            }
            for line in lines {
                let colon = memchr::memchr(b':', line).ok_or(MultipartError::Syntax)?;
                let name = &line[..colon];
                if name.is_empty() || !name.iter().all(|b| is_tchar(*b)) {
                    return Err(MultipartError::Syntax);
                }
                let value = line[colon + 1..].trim_ascii();
                let lname = name.to_ascii_lowercase();
                headers.push(format!(
                    "{}: {}",
                    String::from_utf8_lossy(&lname),
                    String::from_utf8_lossy(value)
                ));
                match lname.as_slice() {
                    b"content-disposition" => {
                        if disposition.is_some() {
                            return Err(MultipartError::Disposition);
                        }
                        disposition = Some(parse_disposition(value)?);
                    }
                    b"content-type" => {
                        if content_type.is_some() {
                            return Err(MultipartError::Syntax);
                        }
                        let mt = MediaType::parse(value).map_err(|_| MultipartError::Syntax)?;
                        if mt.main == "multipart" {
                            return Err(MultipartError::Nested);
                        }
                        content_type = Some(mt);
                    }
                    b"content-transfer-encoding" => {
                        let ok = [&b"7bit"[..], b"8bit", b"binary"]
                            .iter()
                            .any(|e| value.eq_ignore_ascii_case(e));
                        if !ok {
                            return Err(MultipartError::TransferEncoding);
                        }
                    }
                    _ => {}
                }
            }
        }
        let d = disposition.ok_or(MultipartError::Disposition)?;
        for f in &d.filenames {
            if f.len() as u64 > self.limits.max_filename_bytes {
                return Err(MultipartError::FilenameTooLong);
            }
        }
        let kind = if d.file != FileName::None {
            PartKind::File
        } else if content_type
            .as_ref()
            .is_some_and(|m| m.sub == "json" || m.sub.ends_with("+json"))
        {
            PartKind::Json
        } else {
            PartKind::Field
        };
        if kind != PartKind::File && content_type.as_ref().is_some_and(|m| !m.charset_is_utf8()) {
            return Err(MultipartError::Charset);
        }
        self.parts.push(Part {
            name: d.name,
            filenames: d.filenames,
            headers,
            kind,
            data: Vec::new(),
            size: 0,
            field_like: d.file == FileName::Ambiguous,
        });
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileName {
    /// No `filename` or `filename*` parameter.
    None,
    /// A file for every common framework.
    Definite,
    /// A file name parameter that some frameworks do not read as a file name.
    Ambiguous,
}

struct Disposition {
    name: String,
    filenames: Vec<String>,
    file: FileName,
}

/// The value of an RFC 5987 / RFC 2231 extended parameter (`charset'language'pct-encoded`), or
/// `None` when it is not in that form.
fn decode_ext_value(raw: &[u8]) -> Option<Vec<u8>> {
    let first = raw.iter().position(|b| *b == b'\'')?;
    let second = first + 1 + raw[first + 1..].iter().position(|b| *b == b'\'')?;
    if first == 0 {
        return None;
    }
    Some(percent_decode(&raw[second + 1..]))
}

fn percent_decode(raw: &[u8]) -> Vec<u8> {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && let (Some(h), Some(l)) = (
                raw.get(i + 1).copied().and_then(hex),
                raw.get(i + 2).copied().and_then(hex),
            )
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

fn parse_disposition(v: &[u8]) -> Result<Disposition, MultipartError> {
    let mut i = 0;
    let token = |i: &mut usize| -> &[u8] {
        let start = *i;
        while *i < v.len() && is_tchar(v[*i]) {
            *i += 1;
        }
        &v[start..*i]
    };
    let kind = token(&mut i);
    if !kind.eq_ignore_ascii_case(b"form-data") {
        return Err(MultipartError::Disposition);
    }
    let mut name: Option<Vec<u8>> = None;
    let mut filename: Option<Vec<u8>> = None;
    let mut filename_star: Option<Vec<u8>> = None;
    loop {
        while i < v.len() && matches!(v[i], b' ' | b'\t') {
            i += 1;
        }
        if i == v.len() {
            break;
        }
        if v[i] != b';' {
            return Err(MultipartError::Disposition);
        }
        i += 1;
        while i < v.len() && matches!(v[i], b' ' | b'\t') {
            i += 1;
        }
        if i == v.len() {
            break;
        }
        let pname = token(&mut i).to_ascii_lowercase();
        if pname.is_empty() || v.get(i) != Some(&b'=') {
            return Err(MultipartError::Disposition);
        }
        i += 1;
        let value = if v.get(i) == Some(&b'"') {
            i += 1;
            let mut out = Vec::new();
            loop {
                match v.get(i) {
                    None => return Err(MultipartError::Disposition),
                    Some(b'"') => {
                        i += 1;
                        break;
                    }
                    Some(b'\\') => match v.get(i + 1) {
                        Some(c @ (b'"' | b'\\')) => {
                            out.push(*c);
                            i += 2;
                        }
                        Some(_) => {
                            out.push(b'\\');
                            i += 1;
                        }
                        None => return Err(MultipartError::Disposition),
                    },
                    Some(c) => {
                        out.push(*c);
                        i += 1;
                    }
                }
            }
            out
        } else {
            let start = i;
            while i < v.len() && !matches!(v[i], b';' | b' ' | b'\t') {
                i += 1;
            }
            v[start..i].to_vec()
        };
        let slot = match pname.as_slice() {
            b"name" => &mut name,
            b"filename" => &mut filename,
            b"filename*" => &mut filename_star,
            _ => continue,
        };
        if slot.is_some() {
            return Err(MultipartError::Disposition);
        }
        *slot = Some(value);
    }
    let name = name.ok_or(MultipartError::Disposition)?;
    let name = String::from_utf8(name).map_err(|_| MultipartError::InvalidUtf8)?;
    let star = filename_star.as_deref().map(decode_ext_value);
    let file = match (filename.as_deref(), &star) {
        (None, None) => FileName::None,
        (Some(f), None) if !f.is_empty() => FileName::Definite,
        (Some(f), Some(Some(s))) if !f.is_empty() && !s.is_empty() => FileName::Definite,
        _ => FileName::Ambiguous,
    };
    let mut filenames = Vec::new();
    if let Some(f) = filename {
        filenames.push(String::from_utf8_lossy(&f).into_owned());
    }
    if let Some(f) = filename_star {
        let decoded = match star {
            Some(Some(d)) => d,
            _ => percent_decode(&f),
        };
        filenames.push(String::from_utf8_lossy(&decoded).into_owned());
    }
    Ok(Disposition {
        name,
        filenames,
        file,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> MultipartLimits {
        MultipartLimits {
            max_parts: 10,
            max_part_header_bytes: 1024,
            max_filename_bytes: 64,
        }
    }

    fn sample() -> Vec<u8> {
        b"preamble\r\n--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nalpha\r\n--XyZ \t\r\n\
Content-Disposition: form-data; name=\"f\"; filename=\"x.txt\"; filename*=UTF-8''r%C3%A9sum%C3%A9.txt\r\n\
Content-Type: text/plain\r\n\r\nfile\r\n--body\r\n--XyZ\r\n\r\nno-headers\r\n--XyZ--\r\nepilogue"
            .to_vec()
    }

    fn parse(chunks: &[&[u8]]) -> Result<Vec<Part>, MultipartError> {
        let mut p = MultipartParser::new(Some("XyZ"), limits())?;
        for c in chunks {
            p.feed(c)?;
        }
        p.finish()?;
        Ok(p.into_parts())
    }

    #[test]
    fn every_split_gives_the_same_parts() {
        let body = sample();
        let whole = parse(&[&body]);
        assert_eq!(
            whole,
            Err(MultipartError::Disposition),
            "a part without Content-Disposition"
        );
        let body = String::from_utf8(body)
            .unwrap()
            .replace("\r\n--XyZ\r\n\r\nno-headers", "")
            .into_bytes();
        let whole = parse(&[&body]).unwrap();
        assert_eq!(whole.len(), 2);
        assert_eq!(whole[0].data, b"alpha");
        assert_eq!(whole[1].kind, PartKind::File);
        assert_eq!(whole[1].size, b"file\r\n--body".len() as u64);
        assert_eq!(
            whole[1].filenames,
            vec!["x.txt".to_owned(), "résumé.txt".to_owned()]
        );
        for i in 0..body.len() {
            for j in i..body.len() {
                let got = parse(&[&body[..i], &body[i..j], &body[j..]]).unwrap();
                assert_eq!(got, whole, "split at {i}/{j}");
            }
        }
    }

    #[test]
    fn file_name_parameters_decide_the_part_kind() {
        let kind = |cd: &[u8]| parse_disposition(cd).map(|d| d.file).unwrap();
        assert_eq!(kind(b"form-data; name=\"a\""), FileName::None);
        assert_eq!(
            kind(b"form-data; name=\"a\"; filename=\"x.txt\""),
            FileName::Definite
        );
        assert_eq!(
            kind(b"form-data; name=\"a\"; filename=\"x.txt\"; filename*=UTF-8''y.txt"),
            FileName::Definite
        );
        for ambiguous in [
            &b"form-data; name=\"a\"; filename*=UTF-8''a.txt"[..],
            b"form-data; name=\"a\"; filename=\"\"",
            b"form-data; name=\"a\"; filename=\"\"; filename*=UTF-8''a.txt",
            b"form-data; name=\"a\"; filename=\"x.txt\"; filename*=UTF-8''",
            b"form-data; name=\"a\"; filename=\"x.txt\"; filename*=a.txt",
        ] {
            assert_eq!(
                kind(ambiguous),
                FileName::Ambiguous,
                "{}",
                String::from_utf8_lossy(ambiguous)
            );
        }
        let body = b"--XyZ\r\nContent-Disposition: form-data; name=\"id\"; filename*=UTF-8''a.txt\r\n\r\nvalue\r\n--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"b.bin\"\r\n\r\n\xff\x00\r\n--XyZ--";
        let parts = parse(&[body]).unwrap();
        assert_eq!(parts[0].kind, PartKind::File);
        assert!(parts[0].field_like);
        assert_eq!(parts[0].data, b"value");
        assert_eq!(parts[0].filenames, vec!["a.txt".to_owned()]);
        assert!(!parts[1].field_like);
        assert!(parts[1].data.is_empty());
        assert_eq!(parts[1].size, 2);
    }

    #[test]
    fn quoted_parameters_keep_lone_backslashes() {
        let d = parse_disposition(br#"form-data; name="a\b"; filename="..\1.7z""#).unwrap();
        assert_eq!(d.name, "a\\b");
        assert_eq!(d.filenames, vec!["..\\1.7z".to_owned()]);
        let d = parse_disposition(br#"form-data; name="q\"x"; filename="C:\\dir\\f.txt""#).unwrap();
        assert_eq!(d.name, "q\"x");
        assert_eq!(d.filenames, vec!["C:\\dir\\f.txt".to_owned()]);
        assert!(parse_disposition(br#"form-data; name="a\"#).is_err());
    }

    #[test]
    fn bare_lf_and_folding_are_refused() {
        let lf = b"--XyZ\nContent-Disposition: form-data; name=\"a\"\n\nv\n--XyZ--";
        assert!(parse(&[lf]).is_err());
        let fold = b"--XyZ\r\nContent-Disposition: form-data;\r\n name=\"a\"\r\n\r\nv\r\n--XyZ--";
        assert_eq!(parse(&[fold]), Err(MultipartError::Syntax));
        let bad_te = b"--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: base64\r\n\r\nv\r\n--XyZ--";
        assert_eq!(parse(&[bad_te]), Err(MultipartError::TransferEncoding));
        let utf16 = b"--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain; charset=utf-16\r\n\r\nv\r\n--XyZ--";
        assert_eq!(parse(&[utf16]), Err(MultipartError::Charset));
        let binary =
            b"--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\xff\xfe\r\n--XyZ--";
        assert_eq!(parse(&[binary]), Err(MultipartError::InvalidUtf8));
        assert_eq!(
            MultipartParser::new(Some(&"b".repeat(71)), limits()).err(),
            Some(MultipartError::Boundary)
        );
    }

    #[test]
    fn random_input_never_panics() {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let alphabet = b"-XyZ\r\n\"=;: abcContent-Disposition form-data name filename";
        for _ in 0..2000 {
            let mut p = MultipartParser::new(Some("XyZ"), limits()).unwrap();
            let len = (x % 300) as usize;
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                buf.push(alphabet[(x % alphabet.len() as u64) as usize]);
            }
            let mid = buf.len() / 2;
            let _ = p
                .feed(&buf[..mid])
                .and_then(|()| p.feed(&buf[mid..]))
                .and_then(|()| p.finish());
        }
    }
}
