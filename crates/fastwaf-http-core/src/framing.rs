//! The strict HTTP/1.1 framing filter.
//!
//! [`FramingFilter`] runs over the raw bytes of a connection before the HTTP library sees any
//! of them. It decides where every request starts and ends, for pipelined requests too, and
//! refuses a request whose boundaries two parsers could read differently. What it lets
//! through is written anew: a minimal head with one framing header ([`Head::write_framing`]),
//! chunk sizes in plain hex, and body bytes unchanged. The library behind it therefore never
//! parses a byte of a client's head, and a relaxed rule cannot reach it or a backend.
//!
//! Relaxations are explicit ([`FramingOptions`]) and off by default.

use bytes::{Buf, BytesMut};
use http::header::{
    CONNECTION, CONTENT_LENGTH, EXPECT, HOST, HeaderMap, HeaderName, HeaderValue, TE,
    TRANSFER_ENCODING, UPGRADE,
};
use http::{Method, StatusCode, Version};

/// Longest chunk-size, in hex digits.
const MAX_CHUNK_DIGITS: usize = 16;

/// Why a request was refused before it was routed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
#[non_exhaustive]
pub enum Reject {
    /// The request line is not `METHOD SP target SP HTTP/1.x`.
    #[error("malformed request line")]
    RequestLine,
    /// The HTTP version is not served.
    #[error("unsupported HTTP version")]
    Version,
    /// A header line is not `name: value` with allowed characters.
    #[error("malformed header")]
    Header,
    /// White space between a header name and its colon.
    #[error("white space before the colon")]
    SpaceBeforeColon,
    /// A header value continued on the next line.
    #[error("folded header")]
    ObsFold,
    /// A CR that no LF follows.
    #[error("bare CR")]
    BareCr,
    /// An LF that no CR precedes.
    #[error("bare LF")]
    BareLf,
    /// `Transfer-Encoding` together with `Content-Length`.
    #[error("both Transfer-Encoding and Content-Length")]
    TransferEncodingWithLength,
    /// A `Transfer-Encoding` other than one `chunked`.
    #[error("unsupported Transfer-Encoding")]
    TransferEncoding,
    /// A repeated or non-numeric `Content-Length`.
    #[error("invalid Content-Length")]
    ContentLength,
    /// The body is longer or shorter than its declared length.
    #[error("body does not match Content-Length")]
    LengthMismatch,
    /// A malformed chunk size, chunk end or trailer.
    #[error("malformed chunk")]
    Chunk,
    /// A chunk extension.
    #[error("chunk extension")]
    ChunkExtension,
    /// `Host` is missing, repeated, malformed or differs from the target's authority.
    #[error("invalid Host")]
    Host,
    /// A `CONNECT` request.
    #[error("CONNECT is not served")]
    Connect,
    /// An `Upgrade` other than a well-formed WebSocket handshake.
    #[error("unsupported Upgrade")]
    Upgrade,
    /// An `Expect` other than `100-continue`.
    #[error("unsupported Expect")]
    Expect,
    /// A `Connection` option or connection header that is not allowed here.
    #[error("invalid Connection header")]
    Connection,
    /// The request target is malformed.
    #[error("malformed request target")]
    Target,
    /// The path cannot be normalised.
    #[error("malformed path")]
    Path,
    /// The request line, or `:path` of HTTP/2, is over its limit.
    #[error("request line too long")]
    RequestLineTooLong,
    /// The head is over the byte or count limit.
    #[error("request head too large")]
    HeadTooLarge,
    /// The head did not arrive in time.
    #[error("request head timed out")]
    HeadTimeout,
}

impl Reject {
    /// The status sent to the client.
    pub fn status(self) -> StatusCode {
        match self {
            Reject::Version => StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            Reject::Expect => StatusCode::EXPECTATION_FAILED,
            Reject::RequestLineTooLong => StatusCode::URI_TOO_LONG,
            Reject::HeadTooLarge => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            Reject::HeadTimeout => StatusCode::REQUEST_TIMEOUT,
            _ => StatusCode::BAD_REQUEST,
        }
    }

    /// A stable label for metrics and logs.
    pub fn label(self) -> &'static str {
        match self {
            Reject::RequestLine => "request_line",
            Reject::Version => "version",
            Reject::Header => "header",
            Reject::SpaceBeforeColon => "space_before_colon",
            Reject::ObsFold => "obs_fold",
            Reject::BareCr => "bare_cr",
            Reject::BareLf => "bare_lf",
            Reject::TransferEncodingWithLength => "te_with_cl",
            Reject::TransferEncoding => "transfer_encoding",
            Reject::ContentLength => "content_length",
            Reject::LengthMismatch => "length_mismatch",
            Reject::Chunk => "chunk",
            Reject::ChunkExtension => "chunk_extension",
            Reject::Host => "host",
            Reject::Connect => "connect",
            Reject::Upgrade => "upgrade",
            Reject::Expect => "expect",
            Reject::Connection => "connection",
            Reject::Target => "target",
            Reject::Path => "path",
            Reject::RequestLineTooLong => "request_line_too_long",
            Reject::HeadTooLarge => "head_too_large",
            Reject::HeadTimeout => "head_timeout",
        }
    }
}

/// Rules of the filter that a listener may relax. The default relaxes nothing. A relaxed
/// request is still written anew, so neither the HTTP library nor a backend sees the
/// irregular form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FramingOptions {
    /// Accepts lines of the head that end in LF without CR. Chunked bodies stay strict.
    pub allow_bare_lf: bool,
    /// Accepts folded header values and joins them with one space.
    pub allow_obs_fold: bool,
    /// Accepts white space between a header name and its colon and drops it.
    pub allow_space_before_colon: bool,
    /// Accepts chunk extensions and drops them.
    pub allow_chunk_extensions: bool,
    /// Accepts several `Content-Length` values when all are the same number.
    pub allow_repeated_content_length: bool,
    /// Accepts `Content-Length` next to `Transfer-Encoding: chunked`: the length is dropped
    /// and the connection closes after the response.
    pub allow_length_with_chunked: bool,
    /// Ignores an `Upgrade` other than WebSocket and serves the request without it.
    pub ignore_other_upgrades: bool,
    /// The host of an HTTP/1.0 request that has no `Host` header.
    pub http10_default_host: Option<String>,
}

/// Bounds of a request head, for HTTP/1.1 and HTTP/2, and of the trailers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadLimits {
    /// Bytes of the head, the request line and line ends included.
    pub max_bytes: usize,
    /// Header lines.
    pub max_headers: usize,
    /// Bytes of the request line without its line end, or of `:path` in HTTP/2. The default
    /// leaves only `max_bytes`.
    pub max_request_line_bytes: usize,
}

impl Default for HeadLimits {
    fn default() -> Self {
        HeadLimits {
            max_bytes: 32 * 1024,
            max_headers: 100,
            max_request_line_bytes: usize::MAX,
        }
    }
}

/// How the body of a request is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// No body.
    None,
    /// `Content-Length` bytes.
    Length(u64),
    /// Chunked.
    Chunked,
}

/// One accepted HTTP/1.1 request head.
#[derive(Clone, Debug)]
pub struct Head {
    /// The method.
    pub method: Method,
    /// The request target as received.
    pub target: String,
    /// `HTTP/1.1` or `HTTP/1.0`.
    pub version: Version,
    /// The headers as received, with relaxed forms already repaired.
    pub headers: HeaderMap,
    /// How the body is delimited.
    pub framing: Framing,
    /// The connection must close after this request.
    pub close: bool,
    /// A WebSocket handshake.
    pub websocket: bool,
    /// The client waits for `100 Continue`.
    pub expect_continue: bool,
}

impl Head {
    /// Writes the head the HTTP library sees in place of the client's: the method, the
    /// version and the framing, and nothing else of the request.
    pub fn write_framing(&self, out: &mut BytesMut) {
        out.extend_from_slice(self.method.as_str().as_bytes());
        out.extend_from_slice(if self.version == Version::HTTP_10 {
            b" / HTTP/1.0\r\nhost: h\r\n"
        } else {
            b" / HTTP/1.1\r\nhost: h\r\n"
        });
        match self.framing {
            Framing::None => {}
            Framing::Length(n) => {
                out.extend_from_slice(format!("content-length: {n}\r\n").as_bytes());
            }
            Framing::Chunked => out.extend_from_slice(b"transfer-encoding: chunked\r\n"),
        }
        if self.websocket {
            out.extend_from_slice(b"connection: upgrade\r\nupgrade: websocket\r\n");
        } else if self.close {
            out.extend_from_slice(b"connection: close\r\n");
        }
        if self.expect_continue {
            out.extend_from_slice(b"expect: 100-continue\r\n");
        }
        if te_trailers(&self.headers) {
            out.extend_from_slice(b"te: trailers\r\n");
        }
        out.extend_from_slice(b"\r\n");
    }
}

/// Whether `TE` announces trailers.
pub(crate) fn te_trailers(headers: &HeaderMap) -> bool {
    tokens(headers, &TE).any(|t| t.eq_ignore_ascii_case("trailers"))
}

/// The comma-separated members of all lines of a header; members that are not visible ASCII
/// come out empty.
pub(crate) fn tokens<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
) -> impl Iterator<Item = &'a str> + use<'a> {
    headers
        .get_all(name)
        .iter()
        .flat_map(|v| v.to_str().unwrap_or("").split(','))
        .map(|t| t.trim_matches([' ', '\t']))
}

/// What [`FramingFilter::push`] did.
#[derive(Debug)]
pub enum Step {
    /// The input is used up; more is needed. Body bytes may have been written.
    NeedMore,
    /// A complete head was read. The input behind it is untouched.
    Head(Box<Head>),
    /// The body of the last head ended. The input behind it is untouched.
    End,
    /// A WebSocket handshake was read: the bytes behind it belong to the tunnel.
    Tunnel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Head,
    Length(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers,
    Tunnel,
    Failed(Reject),
}

/// The framing state of one HTTP/1.1 connection.
#[derive(Debug)]
pub struct FramingFilter {
    options: FramingOptions,
    limits: HeadLimits,
    state: State,
    /// Bytes of the input already searched for a line end.
    scanned: usize,
    /// Ends of the lines found in the input: (content end, start of the next line).
    lines: Vec<(usize, usize)>,
    leading_line: bool,
}

impl FramingFilter {
    /// A filter at the start of a connection.
    pub fn new(options: FramingOptions, limits: HeadLimits) -> Self {
        FramingFilter {
            options,
            limits,
            state: State::Head,
            scanned: 0,
            lines: Vec::new(),
            leading_line: false,
        }
    }

    /// Whether the next byte belongs to a new request.
    pub fn at_head(&self) -> bool {
        self.state == State::Head
    }

    /// Reads from `input` and writes the clean body framing to `out`. Consumed bytes are
    /// removed from `input`; an unfinished head or line stays in it. After an error every
    /// further call returns the same error.
    pub fn push(&mut self, input: &mut BytesMut, out: &mut BytesMut) -> Result<Step, Reject> {
        let step = self.advance(input, out);
        if let Err(r) = step {
            self.state = State::Failed(r);
        }
        step
    }

    fn advance(&mut self, input: &mut BytesMut, out: &mut BytesMut) -> Result<Step, Reject> {
        loop {
            match self.state {
                State::Failed(r) => return Err(r),
                State::Tunnel => return Ok(Step::Tunnel),
                State::Head => {
                    if !self.leading_line && self.lines.is_empty() && input.starts_with(b"\r\n") {
                        input.advance(2);
                        self.scanned = 0;
                        self.leading_line = true;
                    }
                    if !self.read_block(input, self.options.allow_bare_lf, true)? {
                        return Ok(Step::NeedMore);
                    }
                    let lines = std::mem::take(&mut self.lines);
                    let end = lines.last().map_or(0, |l| l.1);
                    let raw = input.split_to(end);
                    self.scanned = 0;
                    self.leading_line = false;
                    let head = parse_head(&raw, &lines, &self.options)?;
                    self.state = match head.framing {
                        _ if head.websocket => State::Tunnel,
                        Framing::None | Framing::Length(0) => State::Head,
                        Framing::Length(n) => State::Length(n),
                        Framing::Chunked => State::ChunkSize,
                    };
                    return Ok(Step::Head(Box::new(head)));
                }
                State::Length(left) => {
                    if input.is_empty() {
                        return Ok(Step::NeedMore);
                    }
                    let left = copy(input, out, left);
                    if left == 0 {
                        self.state = State::Head;
                        return Ok(Step::End);
                    }
                    self.state = State::Length(left);
                }
                State::ChunkSize => {
                    let Some((size, used)) = self.chunk_size(input)? else {
                        return Ok(Step::NeedMore);
                    };
                    input.advance(used);
                    if size == 0 {
                        out.extend_from_slice(b"0\r\n");
                        self.state = State::Trailers;
                    } else {
                        out.extend_from_slice(format!("{size:x}\r\n").as_bytes());
                        self.state = State::ChunkData(size);
                    }
                }
                State::ChunkData(left) => {
                    if input.is_empty() {
                        return Ok(Step::NeedMore);
                    }
                    let left = copy(input, out, left);
                    self.state = if left == 0 {
                        State::ChunkEnd
                    } else {
                        State::ChunkData(left)
                    };
                }
                State::ChunkEnd => {
                    let n = input.len().min(2);
                    if input[..n] != b"\r\n"[..n] {
                        return Err(Reject::Chunk);
                    }
                    if n < 2 {
                        return Ok(Step::NeedMore);
                    }
                    input.advance(2);
                    out.extend_from_slice(b"\r\n");
                    self.state = State::ChunkSize;
                }
                State::Trailers => {
                    if !self.read_block(input, false, false)? {
                        return Ok(Step::NeedMore);
                    }
                    let lines = std::mem::take(&mut self.lines);
                    let end = lines.last().map_or(0, |l| l.1);
                    let raw = input.split_to(end);
                    self.scanned = 0;
                    let trailers = parse_headers(&raw, &lines, 0, &FramingOptions::default())?;
                    for (name, value) in &trailers {
                        if forbidden_trailer(name) {
                            return Err(Reject::Chunk);
                        }
                        out.extend_from_slice(name.as_str().as_bytes());
                        out.extend_from_slice(b": ");
                        out.extend_from_slice(value.as_bytes());
                        out.extend_from_slice(b"\r\n");
                    }
                    out.extend_from_slice(b"\r\n");
                    self.state = State::Head;
                    return Ok(Step::End);
                }
            }
        }
    }

    /// Finds the lines of a head or trailer block; `true` once its empty line is there.
    fn read_block(&mut self, input: &[u8], bare_lf: bool, head: bool) -> Result<bool, Reject> {
        while let Some(&b) = input.get(self.scanned) {
            let at = self.scanned;
            if at >= self.limits.max_bytes {
                return Err(Reject::HeadTooLarge);
            }
            self.scanned += 1;
            if head
                && self.lines.is_empty()
                && at >= self.limits.max_request_line_bytes
                && !matches!(b, b'\r' | b'\n')
            {
                return Err(Reject::RequestLineTooLong);
            }
            match b {
                b'\n' => {
                    let start = self.lines.last().map_or(0, |l| l.1);
                    let end = if at > start && input[at - 1] == b'\r' {
                        at - 1
                    } else if bare_lf {
                        at
                    } else {
                        return Err(Reject::BareLf);
                    };
                    self.lines.push((end, at + 1));
                    if end == start {
                        return Ok(true);
                    }
                    if self.lines.len() > self.limits.max_headers.saturating_add(1) {
                        return Err(Reject::HeadTooLarge);
                    }
                }
                _ if at > 0
                    && input[at - 1] == b'\r'
                    && at > self.lines.last().map_or(0, |l| l.1) =>
                {
                    return Err(Reject::BareCr);
                }
                0 => return Err(Reject::Header),
                _ => {}
            }
        }
        Ok(false)
    }

    /// Reads a chunk-size line: the size and the bytes it takes.
    fn chunk_size(&self, input: &[u8]) -> Result<Option<(u64, usize)>, Reject> {
        let digits = input
            .iter()
            .take(MAX_CHUNK_DIGITS + 1)
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        if digits > MAX_CHUNK_DIGITS {
            return Err(Reject::Chunk);
        }
        let Some(&next) = input.get(digits) else {
            return Ok(None);
        };
        if digits == 0 {
            return Err(Reject::Chunk);
        }
        let end = match next {
            b'\r' => digits,
            b'\n' => return Err(Reject::BareLf),
            b';' | b' ' | b'\t' if self.options.allow_chunk_extensions => {
                let rest = &input[digits..];
                match rest.iter().position(|b| matches!(b, b'\r' | b'\n' | 0)) {
                    Some(i) if rest[i] == b'\r' => digits + i,
                    Some(_) => return Err(Reject::BareLf),
                    None if rest.len() > 1024 => return Err(Reject::ChunkExtension),
                    None => return Ok(None),
                }
            }
            b';' => return Err(Reject::ChunkExtension),
            _ => return Err(Reject::Chunk),
        };
        match input.get(end + 1) {
            None => Ok(None),
            Some(b'\n') => {
                let text = std::str::from_utf8(&input[..digits]).map_err(|_| Reject::Chunk)?;
                let size = u64::from_str_radix(text, 16).map_err(|_| Reject::Chunk)?;
                if size > u64::MAX / 4 {
                    return Err(Reject::Chunk);
                }
                Ok(Some((size, end + 2)))
            }
            Some(_) => Err(Reject::BareCr),
        }
    }
}

fn copy(input: &mut BytesMut, out: &mut BytesMut, left: u64) -> u64 {
    let n = usize::try_from(left).unwrap_or(usize::MAX).min(input.len());
    out.extend_from_slice(&input[..n]);
    input.advance(n);
    left - n as u64
}

/// Trailers that would change framing, routing or authentication are never accepted.
pub(crate) fn forbidden_trailer(name: &HeaderName) -> bool {
    use http::header as h;
    *name == h::TRANSFER_ENCODING
        || *name == h::CONTENT_LENGTH
        || *name == h::HOST
        || *name == h::CONNECTION
        || *name == h::UPGRADE
        || *name == h::TE
        || *name == h::TRAILER
        || *name == h::EXPECT
        || *name == h::AUTHORIZATION
        || *name == h::COOKIE
        || *name == h::SET_COOKIE
        || *name == h::CONTENT_TYPE
        || *name == h::CONTENT_ENCODING
        || *name == h::CONTENT_RANGE
        || name.as_str() == "keep-alive"
        || name.as_str() == "proxy-connection"
        || name.as_str() == "forwarded"
        || name.as_str().starts_with("x-forwarded-")
}

/// Request trailers with a name whose header only the proxy may set, or, spelled with `_`, one
/// that is never accepted. Some backends merge trailers into the headers.
pub(crate) fn imitates_header(name: &HeaderName, guarded: &[HeaderName]) -> bool {
    let plain = name.as_str().replace('_', "-");
    plain.starts_with("x-fastwaf-")
        || matches!(plain.as_str(), "x-real-ip" | "x-request-id")
        || crate::headers::ORIGINAL_REQUEST.contains(&plain.as_str())
        || guarded
            .iter()
            .any(|g| g.as_str().replace('_', "-") == plain)
        || HeaderName::from_bytes(plain.as_bytes()).is_ok_and(|n| forbidden_trailer(&n))
}

/// Removes the headers named like one of `guarded`. A name with `_` for `-` counts as the same
/// one, because some backends cannot tell them apart.
pub(crate) fn remove_alike<'a>(
    headers: &mut HeaderMap,
    guarded: impl IntoIterator<Item = &'a HeaderName>,
) {
    let plain = |n: &HeaderName| n.as_str().replace('_', "-");
    let ours: Vec<String> = guarded.into_iter().map(plain).collect();
    let sent = headers.keys().filter(|n| ours.contains(&plain(n)));
    for name in sent.cloned().collect::<Vec<_>>() {
        headers.remove(name);
    }
}

fn parse_headers(
    raw: &[u8],
    lines: &[(usize, usize)],
    first: usize,
    options: &FramingOptions,
) -> Result<HeaderMap, Reject> {
    let mut fields: Vec<(HeaderName, Vec<u8>)> = Vec::with_capacity(lines.len());
    let mut start = if first == 0 { 0 } else { lines[first - 1].1 };
    for &(end, next) in &lines[first..] {
        let line = &raw[start..end];
        start = next;
        if line.is_empty() {
            break;
        }
        if matches!(line[0], b' ' | b'\t') {
            let Some(last) = fields.last_mut().filter(|_| options.allow_obs_fold) else {
                return Err(Reject::ObsFold);
            };
            last.1.push(b' ');
            last.1.extend_from_slice(line.trim_ascii());
            continue;
        }
        let colon = line.iter().position(|b| *b == b':').ok_or(Reject::Header)?;
        let mut name = &line[..colon];
        if name.last().is_some_and(|b| matches!(b, b' ' | b'\t')) {
            if !options.allow_space_before_colon {
                return Err(Reject::SpaceBeforeColon);
            }
            name = name.trim_ascii_end();
        }
        let name = HeaderName::from_bytes(name).map_err(|_| Reject::Header)?;
        fields.push((name, trim_ows(&line[colon + 1..]).to_vec()));
    }
    let mut headers = HeaderMap::with_capacity(fields.len());
    for (name, value) in fields {
        let value = HeaderValue::from_bytes(&value).map_err(|_| Reject::Header)?;
        headers
            .try_append(name, value)
            .map_err(|_| Reject::HeadTooLarge)?;
    }
    Ok(headers)
}

fn trim_ows(mut v: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = v {
        v = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = v {
        v = rest;
    }
    v
}

fn parse_head(
    raw: &[u8],
    lines: &[(usize, usize)],
    options: &FramingOptions,
) -> Result<Head, Reject> {
    let line = &raw[..lines.first().ok_or(Reject::RequestLine)?.0];
    let mut parts = line.split(|b| *b == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Reject::RequestLine);
    };
    let method = Method::from_bytes(method).map_err(|_| Reject::RequestLine)?;
    if !target.iter().all(|b| b.is_ascii_graphic() && *b != b'#') {
        return Err(Reject::Target);
    }
    let target = String::from_utf8(target.to_vec()).map_err(|_| Reject::Target)?;
    let version = match version {
        b"HTTP/1.1" => Version::HTTP_11,
        b"HTTP/1.0" => Version::HTTP_10,
        [b'H', b'T', b'T', b'P', b'/', a, b'.', b] if a.is_ascii_digit() && b.is_ascii_digit() => {
            return Err(Reject::Version);
        }
        _ => return Err(Reject::RequestLine),
    };
    if method == Method::CONNECT {
        return Err(Reject::Connect);
    }
    let absolute = ["http://", "https://"].iter().any(|scheme| {
        target
            .get(..scheme.len())
            .is_some_and(|t| t.eq_ignore_ascii_case(scheme))
    });
    if !target.starts_with('/') && !absolute {
        return Err(Reject::Target);
    }
    let mut headers = parse_headers(raw, lines, 1, options)?;

    match headers.get_all(HOST).iter().count() {
        1 => {}
        0 if version == Version::HTTP_10 => {
            let host = options.http10_default_host.as_deref().ok_or(Reject::Host)?;
            headers.insert(HOST, HeaderValue::from_str(host).map_err(|_| Reject::Host)?);
        }
        _ => return Err(Reject::Host),
    }

    let mut close = version == Version::HTTP_10
        || tokens(&headers, &CONNECTION).any(|t| t.eq_ignore_ascii_case("close"));
    let mut length = content_length(&headers, options.allow_repeated_content_length)?;
    let chunked = {
        let mut values = headers.get_all(TRANSFER_ENCODING).iter();
        match (values.next(), values.next()) {
            (None, _) => false,
            (Some(v), None)
                if version == Version::HTTP_11 && v.as_bytes().eq_ignore_ascii_case(b"chunked") =>
            {
                true
            }
            _ => return Err(Reject::TransferEncoding),
        }
    };
    if chunked && length.is_some() {
        if !options.allow_length_with_chunked {
            return Err(Reject::TransferEncodingWithLength);
        }
        headers.remove(CONTENT_LENGTH);
        length = None;
        close = true;
    }
    let framing = match (chunked, length) {
        (true, _) => Framing::Chunked,
        (false, Some(n)) => Framing::Length(n),
        (false, None) => Framing::None,
    };

    let mut websocket = false;
    if headers.contains_key(UPGRADE) {
        websocket = is_websocket(&method, version, &headers, framing);
        if !websocket {
            let names_websocket =
                tokens(&headers, &UPGRADE).any(|t| t.eq_ignore_ascii_case("websocket"));
            if names_websocket || !options.ignore_other_upgrades {
                return Err(Reject::Upgrade);
            }
            headers.remove(UPGRADE);
        }
    }
    let expect_continue = expects_continue(&headers)?
        && version == Version::HTTP_11
        && !matches!(framing, Framing::None | Framing::Length(0));
    Ok(Head {
        method,
        target,
        version,
        headers,
        framing,
        close,
        websocket,
        expect_continue,
    })
}

/// `Expect`: absent, or exactly one `100-continue`.
pub(crate) fn expects_continue(headers: &HeaderMap) -> Result<bool, Reject> {
    let mut values = headers.get_all(EXPECT).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(false),
        (Some(v), None) if v.as_bytes().eq_ignore_ascii_case(b"100-continue") => Ok(true),
        _ => Err(Reject::Expect),
    }
}

/// The one `Content-Length`; repeated equal values only when allowed.
pub(crate) fn content_length(headers: &HeaderMap, repeated: bool) -> Result<Option<u64>, Reject> {
    let mut found = None;
    let mut values = headers.get_all(CONTENT_LENGTH).iter();
    let first = values.next();
    if !repeated && values.next().is_some() {
        return Err(Reject::ContentLength);
    }
    let Some(first) = first else {
        return Ok(None);
    };
    if !repeated {
        return digits(first.as_bytes()).map(Some);
    }
    for value in headers.get_all(CONTENT_LENGTH) {
        for member in value.as_bytes().split(|b| *b == b',') {
            let n = digits(trim_ows(member))?;
            if found.is_some_and(|f| f != n) {
                return Err(Reject::ContentLength);
            }
            found = Some(n);
        }
    }
    Ok(found)
}

fn digits(v: &[u8]) -> Result<u64, Reject> {
    if v.is_empty() || v.len() > 18 || !v.iter().all(u8::is_ascii_digit) {
        return Err(Reject::ContentLength);
    }
    Ok(v.iter().fold(0_u64, |n, d| n * 10 + u64::from(d - b'0')))
}

fn is_websocket(method: &Method, version: Version, headers: &HeaderMap, framing: Framing) -> bool {
    let one = |name: &HeaderName| {
        let mut v = headers.get_all(name).iter();
        v.next().filter(|_| v.next().is_none())
    };
    *method == Method::GET
        && version == Version::HTTP_11
        && matches!(framing, Framing::None | Framing::Length(0))
        && one(&UPGRADE).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && tokens(headers, &CONNECTION).any(|t| t.eq_ignore_ascii_case("upgrade"))
        && one(&http::header::SEC_WEBSOCKET_VERSION).is_some_and(|v| v == "13")
        && one(&http::header::SEC_WEBSOCKET_KEY).is_some_and(|v| v.len() == 24)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Seen = (Vec<Head>, Vec<u8>, Option<Reject>);

    fn run_with(input: &[u8], step: usize, options: FramingOptions) -> Seen {
        let mut f = FramingFilter::new(options, HeadLimits::default());
        let (mut buf, mut out) = (BytesMut::new(), BytesMut::new());
        let mut heads = Vec::new();
        for part in input.chunks(step) {
            buf.extend_from_slice(part);
            loop {
                match f.push(&mut buf, &mut out) {
                    Ok(Step::NeedMore | Step::Tunnel) => break,
                    Ok(Step::Head(h)) => heads.push(*h),
                    Ok(Step::End) => {}
                    Err(r) => return (heads, out.to_vec(), Some(r)),
                }
            }
        }
        (heads, out.to_vec(), None)
    }

    fn run(input: &[u8]) -> Seen {
        let whole = run_with(input, input.len().max(1), FramingOptions::default());
        let bytewise = run_with(input, 1, FramingOptions::default());
        assert_eq!(whole.0.len(), bytewise.0.len());
        assert_eq!((&whole.1, whole.2), (&bytewise.1, bytewise.2));
        whole
    }

    #[test]
    fn ambiguous_requests_are_refused() {
        let cases: &[(&str, Reject)] = &[
            (
                "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
                Reject::TransferEncodingWithLength,
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
                Reject::TransferEncoding,
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: identity\r\n\r\n",
                Reject::TransferEncoding,
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \x0bchunked\r\n\r\n",
                Reject::Header,
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
                Reject::TransferEncoding,
            ),
            (
                "POST / HTTP/1.0\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
                Reject::TransferEncoding,
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n",
                Reject::ContentLength,
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3, 3\r\n\r\n",
                Reject::ContentLength,
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +3\r\n\r\n",
                Reject::ContentLength,
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0x3\r\n\r\n",
                Reject::ContentLength,
            ),
            (
                "POST / HTTP/1.1\r\nHost: a\r\nContent-Length:\r\n\r\n",
                Reject::ContentLength,
            ),
            ("GET / HTTP/1.1\nHost: a\r\n\r\n", Reject::BareLf),
            ("GET / HTTP/1.1\r\nHost: a\n\r\n", Reject::BareLf),
            ("GET / HTTP/1.1\r\nHost: a\r\n\n", Reject::BareLf),
            ("GET / HTTP/1.1\r\nHost: a\rX: b\r\n\r\n", Reject::BareCr),
            ("GET / HTTP/1.1\r\nHost: a\r\r\n\r\n", Reject::BareCr),
            (
                "GET / HTTP/1.1\r\nHost: a\r\nX: b\r\n c\r\n\r\n",
                Reject::ObsFold,
            ),
            ("GET / HTTP/1.1\r\n Host: a\r\n\r\n", Reject::ObsFold),
            (
                "GET / HTTP/1.1\r\nHost : a\r\n\r\n",
                Reject::SpaceBeforeColon,
            ),
            (
                "GET / HTTP/1.1\r\nHost: a\r\nX\0: b\r\n\r\n",
                Reject::Header,
            ),
            (
                "GET / HTTP/1.1\r\nHost: a\r\nNoColon\r\n\r\n",
                Reject::Header,
            ),
            ("GET / HTTP/1.1\r\nHost: a\r\n: x\r\n\r\n", Reject::Header),
            ("GET / HTTP/1.1\r\n\r\n", Reject::Host),
            ("GET / HTTP/1.0\r\n\r\n", Reject::Host),
            ("GET / HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n", Reject::Host),
            ("CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n", Reject::Connect),
            (
                "GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: h2c\r\n\r\n",
                Reject::Upgrade,
            ),
            (
                "GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n",
                Reject::Upgrade,
            ),
            (
                "GET / HTTP/1.1\r\nHost: a\r\nExpect: 200-ok\r\n\r\n",
                Reject::Expect,
            ),
            ("GET  / HTTP/1.1\r\nHost: a\r\n\r\n", Reject::RequestLine),
            ("GET / HTTP/1.1 \r\nHost: a\r\n\r\n", Reject::RequestLine),
            ("GET /\r\nHost: a\r\n\r\n", Reject::RequestLine),
            ("GET / HTTP/2.0\r\nHost: a\r\n\r\n", Reject::Version),
            ("G(T / HTTP/1.1\r\nHost: a\r\n\r\n", Reject::RequestLine),
            ("GET /\x7f HTTP/1.1\r\nHost: a\r\n\r\n", Reject::Target),
            ("GET /a#b HTTP/1.1\r\nHost: a\r\n\r\n", Reject::Target),
            ("GET a HTTP/1.1\r\nHost: a\r\n\r\n", Reject::Target),
            ("GET ftp://a/ HTTP/1.1\r\nHost: a\r\n\r\n", Reject::Target),
            ("OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n", Reject::Target),
        ];
        for (input, want) in cases {
            let (heads, _, got) = run(input.as_bytes());
            assert_eq!(got, Some(*want), "{input:?}");
            assert!(heads.is_empty(), "{input:?}");
        }
    }

    #[test]
    fn bad_chunks_are_refused_after_the_head() {
        let head = "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
        for (body, want) in [
            ("3;x=y\r\nabc\r\n0\r\n\r\n", Reject::ChunkExtension),
            ("3 \r\nabc\r\n0\r\n\r\n", Reject::Chunk),
            ("0x3\r\nabc\r\n0\r\n\r\n", Reject::Chunk),
            ("-1\r\n", Reject::Chunk),
            ("\r\n", Reject::Chunk),
            ("3\nabc\r\n0\r\n\r\n", Reject::BareLf),
            ("3\rabc\r\n0\r\n\r\n", Reject::BareCr),
            ("3\r\nabcd\r\n0\r\n\r\n", Reject::Chunk),
            ("3\r\nabc\n0\r\n\r\n", Reject::Chunk),
            ("FFFFFFFFFFFFFFFF\r\n", Reject::Chunk),
            ("00000000000000003\r\n", Reject::Chunk),
            ("0\r\nContent-Length: 5\r\n\r\n", Reject::Chunk),
            ("0\r\nX: y\n\r\n", Reject::BareLf),
        ] {
            let (heads, _, got) = run(format!("{head}{body}").as_bytes());
            assert_eq!((heads.len(), got), (1, Some(want)), "{body:?}");
        }
    }

    #[test]
    fn pipelined_requests_keep_their_boundaries() {
        let input = b"POST /1 HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nGET /\
            POST /2 HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n003\r\nabc\r\n0\r\nX-Sum: 1\r\n\r\n\
            GET /3 HTTP/1.1\r\nHost: a\r\n\r\nGET /4 HTTP/1.1\r\nHost: a\nX: y\r\n\r\n";
        let (heads, out, reject) = run(input);
        let targets: Vec<_> = heads.iter().map(|h| h.target.as_str()).collect();
        assert_eq!(targets, ["/1", "/2", "/3"]);
        assert_eq!(out, b"GET /3\r\nabc\r\n0\r\nx-sum: 1\r\n\r\n");
        assert_eq!(reject, Some(Reject::BareLf));
    }

    #[test]
    fn relaxed_forms_are_repaired() {
        let all = FramingOptions {
            allow_bare_lf: true,
            allow_obs_fold: true,
            allow_space_before_colon: true,
            allow_chunk_extensions: true,
            allow_repeated_content_length: true,
            allow_length_with_chunked: true,
            ignore_other_upgrades: true,
            http10_default_host: Some("d".into()),
        };
        let input = b"POST / HTTP/1.1\nHost : a\nX: b\n  c\nContent-Length: 3, 3\nTransfer-Encoding: chunked\nUpgrade: h2c\n\n3;x=y\r\nabc\r\n0\r\n\r\nGET / HTTP/1.0\r\n\r\n";
        let (heads, out, reject) = run_with(input, 7, all.clone());
        assert_eq!(reject, None);
        assert_eq!(heads[0].headers["x"], "b c");
        assert_eq!(heads[0].framing, Framing::Chunked);
        assert!(heads[0].close && !heads[0].headers.contains_key(CONTENT_LENGTH));
        assert_eq!(out, b"3\r\nabc\r\n0\r\n\r\n");
        assert_eq!(heads[1].headers[HOST], "d");
        let mismatch = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3, 4\r\n\r\n";
        assert_eq!(run_with(mismatch, 9, all).2, Some(Reject::ContentLength));
    }

    #[test]
    fn heads_are_bounded() {
        let limits = HeadLimits {
            max_bytes: 100,
            max_headers: 3,
            ..HeadLimits::default()
        };
        let check = |text: String| {
            let mut f = FramingFilter::new(FramingOptions::default(), limits);
            f.push(&mut BytesMut::from(text.as_bytes()), &mut BytesMut::new())
                .err()
        };
        let long = format!("GET /{} HTTP/1.1\r\n", "a".repeat(100));
        assert_eq!(check(long), Some(Reject::HeadTooLarge));
        let many = "GET / HTTP/1.1\r\nHost: a\r\nA: 1\r\nB: 1\r\n";
        assert_eq!(check(many.to_owned()), None);
        assert_eq!(check(format!("{many}\r\n")), None);
        assert_eq!(check(format!("{many}C: 1\r\n")), Some(Reject::HeadTooLarge));
    }

    #[test]
    fn the_request_line_has_its_own_bound() {
        let limits = HeadLimits {
            max_request_line_bytes: 16,
            ..HeadLimits::default()
        };
        let check = |text: &str| {
            let mut f = FramingFilter::new(FramingOptions::default(), limits);
            f.push(&mut BytesMut::from(text), &mut BytesMut::new())
                .err()
        };
        let long = "GET /ab HTTP/1.1\r\nHost: a-long-enough-name\r\n\r\n";
        assert_eq!(check(long), None);
        assert_eq!(check("GET /abc HTTP/1.1"), Some(Reject::RequestLineTooLong));
        assert_eq!(
            Reject::RequestLineTooLong.status(),
            StatusCode::URI_TOO_LONG
        );
    }

    #[test]
    fn a_websocket_handshake_ends_the_http_part() {
        let ws = b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n\x81\x01x";
        let (heads, out, reject) = run(ws);
        assert!(heads[0].websocket && reject.is_none() && out.is_empty());
    }
}
