//! Compression of responses.
//!
//! A response is compressed when the client accepts it, its media type is in the list, it is
//! long enough and not encoded yet, and `Cache-Control: no-transform` does not forbid it. What
//! the inspection sees is the response before that.
//!
//! The length of a compressed response tells something about its content, so one that mixes a
//! secret with text of the request can leak the secret (BREACH). A response that sets a cookie
//! or is marked `private` or `no-store` is therefore only compressed when
//! [`Compression::sensitive`] allows it.

use std::io::Write as _;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use brotli::CompressorWriter;
use bytes::{Buf, Bytes};
use flate2::write::GzEncoder;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode};
use http_body::{Body, Frame, SizeHint};

use crate::body::{BodyError, Layer, ReplyBody};
use crate::cache_control::CacheControl;
use crate::cors::add_vary;
use crate::framing::tokens;
use crate::inspect::{MemoryBudget, Reservation};
use crate::response::Reply;

/// Input for one step of the encoder.
const STEP: usize = 16 * 1024;
/// Steps without output before other tasks get their turn.
const STEPS: usize = 4;
/// Output that is passed on at once.
const ENOUGH: usize = 8 * 1024;
const BROTLI_WINDOW: u32 = 18;
const BROTLI_QUALITY: u32 = 4;
const GZIP_LEVEL: u32 = 5;

/// An encoding for responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentCoding {
    /// `br`
    Brotli,
    /// `gzip`
    Gzip,
}

impl ContentCoding {
    fn name(self) -> &'static str {
        match self {
            ContentCoding::Brotli => "br",
            ContentCoding::Gzip => "gzip",
        }
    }

    /// The memory of an encoder.
    fn memory(self) -> u64 {
        match self {
            ContentCoding::Brotli => 1536 * 1024,
            ContentCoding::Gzip => 400 * 1024,
        }
    }
}

/// Which responses of a rule are compressed, and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compression {
    /// The encodings to offer. The client's preference decides, then this order.
    pub encodings: Vec<ContentCoding>,
    /// Media types: `text/css`, `text/*`, or `*+json` for a suffix.
    pub types: Vec<String>,
    /// A response that is known to be shorter is left alone.
    pub min_bytes: u64,
    /// Also compresses responses that set cookies or are marked `private` or `no-store`. Only
    /// safe for a backend that never puts secrets next to text from the request.
    pub sensitive: bool,
}

impl Default for Compression {
    fn default() -> Self {
        let types = [
            "text/html",
            "text/css",
            "text/plain",
            "text/xml",
            "text/javascript",
            "application/javascript",
            "application/json",
            "application/xml",
            "application/wasm",
            "image/svg+xml",
            "*+json",
        ];
        Compression {
            encodings: vec![ContentCoding::Brotli, ContentCoding::Gzip],
            types: types.map(String::from).to_vec(),
            min_bytes: 1024,
            sensitive: false,
        }
    }
}

impl Compression {
    pub(crate) fn check(&self) -> Result<(), String> {
        if self.encodings.is_empty() {
            return Err("compression without an encoding".into());
        }
        let valid = |t: &String| match t.strip_prefix("*+") {
            Some(suffix) => !suffix.is_empty() && !suffix.contains(['*', '/']),
            None => t.split_once('/').is_some_and(|(a, b)| {
                !a.is_empty() && !a.contains('*') && !b.is_empty() && (b == "*" || !b.contains('*'))
            }),
        };
        match self.types.iter().find(|t| !valid(t)) {
            Some(t) => Err(format!("media type {t:?}")),
            None => Ok(()),
        }
    }

    fn covers(&self, headers: &HeaderMap) -> bool {
        let value = headers.get(header::CONTENT_TYPE);
        let value = value.and_then(|v| v.to_str().ok()).unwrap_or_default();
        let media = value.split(';').next().unwrap_or_default().trim();
        let media = media.to_ascii_lowercase();
        self.types.iter().any(|t| {
            let t = t.to_ascii_lowercase();
            if let Some(suffix) = t.strip_prefix('*') {
                media.ends_with(suffix)
            } else if let Some(prefix) = t.strip_suffix('*') {
                media.starts_with(prefix)
            } else {
                media == t
            }
        })
    }

    fn applies(&self, reply: &Reply) -> bool {
        let headers = &reply.headers;
        let encoded = tokens(headers, &header::CONTENT_ENCODING)
            .any(|t| !t.is_empty() && !t.eq_ignore_ascii_case("identity"));
        let control = CacheControl::read(headers);
        let sensitive =
            control.private || control.no_store || headers.contains_key(header::SET_COOKIE);
        !encoded
            && !matches!(
                reply.status,
                StatusCode::NO_CONTENT
                    | StatusCode::RESET_CONTENT
                    | StatusCode::PARTIAL_CONTENT
                    | StatusCode::NOT_MODIFIED
            )
            && !headers.contains_key(header::CONTENT_RANGE)
            && !control.no_transform
            && (self.sensitive || !sensitive)
            && reply.length.is_none_or(|n| n >= self.min_bytes)
            && self.covers(headers)
    }

    /// The encoding a client likes best.
    fn choose(&self, request: &HeaderMap) -> Option<ContentCoding> {
        let mut best = None;
        for coding in &self.encodings {
            let weight = weight(request, coding.name());
            if weight > best.map_or(0, |(w, _)| w) {
                best = Some((weight, *coding));
            }
        }
        best.map(|(_, coding)| coding)
    }

    /// Encodes the body of `reply` when both sides allow it, and describes the result.
    pub(crate) fn apply(
        &self,
        method: &Method,
        request: &HeaderMap,
        reply: &mut Reply,
        budget: &dyn MemoryBudget,
    ) {
        if reply.status == StatusCode::NOT_MODIFIED {
            // It may stand for a response that was compressed.
            if self.choose(request).is_some() {
                weaken(&mut reply.headers);
            }
            return add_vary(&mut reply.headers, "Accept-Encoding");
        }
        if *method == Method::CONNECT || !self.applies(reply) {
            return;
        }
        add_vary(&mut reply.headers, "Accept-Encoding");
        let Some(coding) = self.choose(request) else {
            return;
        };
        if !reply.head_only {
            if reply.body.is_end_stream() {
                return;
            }
            // Without memory the client gets the response as it is.
            let Some(memory) = budget.try_reserve(coding.memory()) else {
                return;
            };
            let body = std::mem::replace(&mut reply.body, ReplyBody::full(Bytes::new()));
            reply.body = ReplyBody::layer(Compressed {
                body,
                encoder: Some(Encoder::new(coding)),
                input: Bytes::new(),
                dirty: false,
                last: None,
                _memory: memory,
            });
        }
        reply.length = None;
        weaken(&mut reply.headers);
        for name in ["content-md5", "digest", "content-digest", "repr-digest"] {
            reply.headers.remove(name);
        }
        reply.headers.remove(header::ACCEPT_RANGES);
        let name = HeaderValue::from_static(coding.name());
        reply.headers.insert(header::CONTENT_ENCODING, name);
    }
}

/// The compressed body has other bytes than the one the tag was made for.
fn weaken(headers: &mut HeaderMap) {
    let Some(tag) = headers.get(header::ETAG) else {
        return;
    };
    if tag.as_bytes().starts_with(b"W/") {
        return;
    }
    let weak = HeaderValue::from_bytes(&[b"W/", tag.as_bytes()].concat());
    match weak {
        Ok(weak) => headers.insert(header::ETAG, weak),
        Err(_) => headers.remove(header::ETAG),
    };
}

/// The weight of an encoding in thousandths; 0 when it is not accepted.
fn weight(request: &HeaderMap, coding: &str) -> u16 {
    let name: HeaderName = header::ACCEPT_ENCODING;
    let mut any = 0;
    for item in tokens(request, &name) {
        let mut parts = item.split(';').map(str::trim);
        let token = parts.next().unwrap_or_default();
        let named = token.eq_ignore_ascii_case(coding);
        if !named && token != "*" {
            continue;
        }
        let weight = parts
            .find_map(|p| p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")))
            .map_or(Some(1.0), |q| q.parse::<f32>().ok())
            .filter(|q| (0.0..=1.0).contains(q));
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let weight = weight.map_or(0, |q| (q * 1000.0) as u16);
        if named {
            return weight;
        }
        any = weight;
    }
    any
}

enum Encoder {
    Brotli(Box<CompressorWriter<Vec<u8>>>),
    Gzip(GzEncoder<Vec<u8>>),
}

impl Encoder {
    fn new(coding: ContentCoding) -> Self {
        match coding {
            ContentCoding::Brotli => Encoder::Brotli(Box::new(CompressorWriter::new(
                Vec::new(),
                4096,
                BROTLI_QUALITY,
                BROTLI_WINDOW,
            ))),
            ContentCoding::Gzip => Encoder::Gzip(GzEncoder::new(
                Vec::new(),
                flate2::Compression::new(GZIP_LEVEL),
            )),
        }
    }

    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Encoder::Brotli(e) => e.write_all(data),
            Encoder::Gzip(e) => e.write_all(data),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Encoder::Brotli(e) => e.flush(),
            Encoder::Gzip(e) => e.flush(),
        }
    }

    fn output(&mut self) -> &mut Vec<u8> {
        match self {
            Encoder::Brotli(e) => e.get_mut(),
            Encoder::Gzip(e) => e.get_mut(),
        }
    }

    fn finish(self) -> std::io::Result<Vec<u8>> {
        match self {
            Encoder::Brotli(e) => Ok(e.into_inner()),
            Encoder::Gzip(e) => e.finish(),
        }
    }
}

/// A body on its way through an encoder. What the backend sent so far is flushed whenever it
/// pauses, so a response that comes in parts still arrives in parts.
struct Compressed {
    body: ReplyBody,
    /// Gone when the body has ended.
    encoder: Option<Encoder>,
    input: Bytes,
    /// The encoder holds data that was not flushed.
    dirty: bool,
    /// Trailers behind the last bytes.
    last: Option<HeaderMap>,
    _memory: Reservation,
}

impl Compressed {
    fn end(&mut self, trailers: Option<HeaderMap>) -> Result<Bytes, BodyError> {
        self.last = trailers;
        let encoder = self.encoder.take().ok_or(BodyError::Over)?;
        let rest = encoder.finish().map_err(|_| BodyError::Over)?;
        Ok(rest.into())
    }

    fn step(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, BodyError>> {
        let failed = |_| BodyError::Over;
        for _ in 0..STEPS {
            let Some(encoder) = &mut self.encoder else {
                return Poll::Ready(Err(BodyError::Over));
            };
            if self.input.has_remaining() {
                let n = self.input.len().min(STEP);
                encoder.write(&self.input[..n]).map_err(failed)?;
                self.input.advance(n);
                self.dirty = true;
            } else {
                match Pin::new(&mut self.body).poll_frame(cx) {
                    Poll::Pending if self.dirty => {
                        encoder.flush().map_err(failed)?;
                        self.dirty = false;
                        let out = std::mem::take(encoder.output());
                        if out.is_empty() {
                            return Poll::Pending;
                        }
                        return Poll::Ready(Ok(out.into()));
                    }
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(None) => return Poll::Ready(self.end(None)),
                    Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                    Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                        Ok(data) => self.input = data,
                        Err(frame) => {
                            return Poll::Ready(self.end(frame.into_trailers().ok()));
                        }
                    },
                }
            }
            if encoder.output().len() >= ENOUGH {
                return Poll::Ready(Ok(std::mem::take(encoder.output()).into()));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl Layer for Compressed {
    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        if self.encoder.is_none() {
            return Poll::Ready(self.last.take().map(|t| Ok(Frame::trailers(t))));
        }
        Poll::Ready(Some(ready!(self.step(cx)).map(Frame::data)))
    }

    fn is_end_stream(&self) -> bool {
        self.encoder.is_none() && self.last.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_client_chooses_the_encoding() {
        use ContentCoding::{Brotli, Gzip};
        let config = Compression::default();
        for (accept, want) in [
            ("gzip, br", Some(Brotli)),
            ("gzip;q=1, br;q=0.5", Some(Gzip)),
            ("br;q=0, *", Some(Gzip)),
            ("*;q=0.1", Some(Brotli)),
            ("GZIP ; q=0.001", Some(Gzip)),
            ("gzip;q=0", None),
            ("gzip;q=x", None),
            ("gzip;q=NaN", None),
            ("identity", None),
            ("", None),
        ] {
            let value = HeaderValue::from_static(accept);
            let request = HeaderMap::from_iter([(header::ACCEPT_ENCODING, value)]);
            assert_eq!(config.choose(&request), want, "{accept}");
        }
        assert_eq!(config.choose(&HeaderMap::new()), None);
    }

    #[test]
    fn media_types() {
        let config = Compression {
            types: vec!["text/*".into(), "*+json".into(), "Application/JSON".into()],
            ..Compression::default()
        };
        assert_eq!(config.check(), Ok(()));
        for (media, want) in [
            ("text/html; charset=utf-8", true),
            ("TEXT/css", true),
            ("application/json", true),
            ("application/problem+json", true),
            ("application/jsonp", false),
            ("image/png", false),
        ] {
            let value = HeaderValue::from_static(media);
            let headers = HeaderMap::from_iter([(header::CONTENT_TYPE, value)]);
            assert_eq!(config.covers(&headers), want, "{media}");
        }
        for bad in ["*", "text", "*/*", "text/", "te*/x", "*+", "text/a*"] {
            let config = Compression {
                types: vec![bad.into()],
                ..Compression::default()
            };
            assert!(config.check().is_err(), "{bad}");
        }
    }
}
