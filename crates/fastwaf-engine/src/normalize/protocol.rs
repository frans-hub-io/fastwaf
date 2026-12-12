//! Protocol checks (FW-R20, contract §4.6) and header limits (FW-R30). All are hard reasons.

use fastwaf_core::{HeaderList, RequestHead};
use fastwaf_ir::LimitsIr;

/// An ambiguity or violation in the request metadata (`protocol_violation`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProtocolIssue {
    /// More than one `content-length`.
    DuplicateContentLength,
    /// `content-length` is not a decimal number.
    InvalidContentLength,
    /// `content-length` together with `transfer-encoding`.
    ContentLengthWithTransferEncoding,
    /// More than one `host`.
    DuplicateHost,
    /// `host` and `:authority` both present and different.
    HostAuthorityMismatch,
    /// Header name outside the RFC 9110 token alphabet.
    InvalidHeaderName,
    /// Header value with CR, LF or NUL.
    InvalidHeaderValue,
    /// More than one `content-type`.
    DuplicateContentType,
    /// `transfer-encoding` other than a single `chunked`.
    UnsupportedTransferEncoding,
    /// Method is not a token.
    InvalidMethod,
    /// Request target is empty, not origin-form, or has bytes not allowed in a request target.
    InvalidTarget,
}

impl ProtocolIssue {
    /// Stable code for the audit log.
    pub fn code(self) -> &'static str {
        match self {
            ProtocolIssue::DuplicateContentLength => "protocol.duplicateContentLength",
            ProtocolIssue::InvalidContentLength => "protocol.invalidContentLength",
            ProtocolIssue::ContentLengthWithTransferEncoding => {
                "protocol.contentLengthWithTransferEncoding"
            }
            ProtocolIssue::DuplicateHost => "protocol.duplicateHost",
            ProtocolIssue::HostAuthorityMismatch => "protocol.hostAuthorityMismatch",
            ProtocolIssue::InvalidHeaderName => "protocol.invalidHeaderName",
            ProtocolIssue::InvalidHeaderValue => "protocol.invalidHeaderValue",
            ProtocolIssue::DuplicateContentType => "protocol.duplicateContentType",
            ProtocolIssue::UnsupportedTransferEncoding => "protocol.unsupportedTransferEncoding",
            ProtocolIssue::InvalidMethod => "protocol.invalidMethod",
            ProtocolIssue::InvalidTarget => "protocol.invalidTarget",
        }
    }
}

/// A header limit exceeded (`header_limit`, 431).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HeaderLimitIssue {
    /// More headers than `limits.maxHeaders`.
    Count,
    /// One header (name + value, or the request target) over `limits.maxHeaderBytes`.
    HeaderBytes,
    /// All headers together over `limits.maxTotalHeaderBytes`.
    TotalBytes,
}

impl HeaderLimitIssue {
    /// Stable code for the audit log.
    pub fn code(self) -> &'static str {
        match self {
            HeaderLimitIssue::Count => "limit.headerCount",
            HeaderLimitIssue::HeaderBytes => "limit.headerBytes",
            HeaderLimitIssue::TotalBytes => "limit.totalHeaderBytes",
        }
    }
}

/// What the checks learned about the body framing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Framing {
    /// `content-length`, when present.
    pub content_length: Option<u64>,
    /// `transfer-encoding: chunked`.
    pub chunked: bool,
}

impl Framing {
    /// True when the HTTP/1.1 framing headers announce no body (`content-length: 0`, or neither
    /// `content-length` nor `transfer-encoding`). A framing hint only: the pipeline takes body
    /// presence from the gateway (`RequestHead::end_of_stream`), because HTTP/2 and HTTP/3
    /// bodies need neither header.
    pub fn no_body(&self) -> bool {
        match self.content_length {
            Some(n) => n == 0,
            None => !self.chunked,
        }
    }
}

/// RFC 9110 `tchar`.
pub fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|b| is_tchar(*b))
}

fn single<'a>(headers: &'a HeaderList, name: &'a [u8]) -> Result<Option<&'a [u8]>, ()> {
    let mut it = headers.get_all(name);
    let first = it.next();
    if it.next().is_some() {
        return Err(());
    }
    Ok(first)
}

fn host_of(authority: &[u8]) -> &[u8] {
    authority.trim_ascii()
}

/// Checks the request head for FW-R20 ambiguities and returns the framing facts.
pub fn check_protocol(head: &RequestHead<'_>) -> Result<Framing, ProtocolIssue> {
    if !is_token(head.method) {
        return Err(ProtocolIssue::InvalidMethod);
    }
    let target = head.path_and_query;
    let options_star = target == b"*" && head.method == b"OPTIONS";
    if !options_star && target.first() != Some(&b'/') {
        return Err(ProtocolIssue::InvalidTarget);
    }
    if target
        .iter()
        .any(|b| *b <= 0x20 || *b == 0x7f || *b == b'#')
    {
        return Err(ProtocolIssue::InvalidTarget);
    }
    for pair in head.headers.iter() {
        if !is_token(&pair.name) {
            return Err(ProtocolIssue::InvalidHeaderName);
        }
        if pair.value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(ProtocolIssue::InvalidHeaderValue);
        }
    }
    if head
        .authority
        .iter()
        .any(|b| matches!(b, b'\r' | b'\n' | 0))
    {
        return Err(ProtocolIssue::InvalidHeaderValue);
    }
    let cl = single(head.headers, b"content-length")
        .map_err(|()| ProtocolIssue::DuplicateContentLength)?;
    let te = single(head.headers, b"transfer-encoding")
        .map_err(|()| ProtocolIssue::UnsupportedTransferEncoding)?;
    single(head.headers, b"content-type").map_err(|()| ProtocolIssue::DuplicateContentType)?;
    let host = single(head.headers, b"host").map_err(|()| ProtocolIssue::DuplicateHost)?;
    if let Some(host) = host {
        let authority = host_of(head.authority);
        if !authority.is_empty() && !host_of(host).eq_ignore_ascii_case(authority) {
            return Err(ProtocolIssue::HostAuthorityMismatch);
        }
    }
    let content_length = match cl {
        Some(v) => {
            let v = v.trim_ascii();
            if v.is_empty() || v.len() > 19 || !v.iter().all(u8::is_ascii_digit) {
                return Err(ProtocolIssue::InvalidContentLength);
            }
            let n = v
                .iter()
                .fold(0_u64, |acc, d| acc * 10 + u64::from(d - b'0'));
            Some(n)
        }
        None => None,
    };
    let chunked = match te {
        Some(v) => {
            if !v.trim_ascii().eq_ignore_ascii_case(b"chunked") {
                return Err(ProtocolIssue::UnsupportedTransferEncoding);
            }
            true
        }
        None => false,
    };
    if content_length.is_some() && te.is_some() {
        return Err(ProtocolIssue::ContentLengthWithTransferEncoding);
    }
    Ok(Framing {
        content_length,
        chunked,
    })
}

/// Checks header count and sizes. The request target counts as one header.
pub fn check_header_limits(
    head: &RequestHead<'_>,
    limits: &LimitsIr,
) -> Result<(), HeaderLimitIssue> {
    if head.headers.len() > limits.max_headers as usize {
        return Err(HeaderLimitIssue::Count);
    }
    let mut total: u64 = head.path_and_query.len() as u64 + head.authority.len() as u64;
    if head.path_and_query.len() as u64 > limits.max_header_bytes {
        return Err(HeaderLimitIssue::HeaderBytes);
    }
    for pair in head.headers.iter() {
        let one = pair.name.len() as u64 + pair.value.len() as u64;
        if one > limits.max_header_bytes {
            return Err(HeaderLimitIssue::HeaderBytes);
        }
        total = total.saturating_add(one);
    }
    if total > limits.max_total_header_bytes {
        return Err(HeaderLimitIssue::TotalBytes);
    }
    Ok(())
}
