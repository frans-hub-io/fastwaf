//! Messages out of a body: gRPC framing, message compression, gRPC-Web text.

use std::io::Read;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fastwaf_core::{HeaderList, Reason};

/// Why a body was refused.
pub(super) type Refusal = (Reason, &'static str);

/// Takes one message and whether it was compressed.
pub(super) type Each<'a> = &'a mut dyn FnMut(&[u8], bool) -> Result<(), Refusal>;

/// Compression of a message whose frame is flagged compressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Coding {
    Identity,
    Gzip,
    Deflate,
    /// Named, but FastWAF cannot decode it.
    Unknown,
}

impl Coding {
    pub(super) fn from_header(headers: &HeaderList, name: &str) -> Self {
        let mut all = headers.get_all(name.as_bytes());
        match (all.next().map(<[u8]>::trim_ascii), all.next()) {
            (None, _) => Coding::Identity,
            (Some(v), None) if v.eq_ignore_ascii_case(b"identity") => Coding::Identity,
            (Some(v), None) if v.eq_ignore_ascii_case(b"gzip") => Coding::Gzip,
            (Some(v), None) if v.eq_ignore_ascii_case(b"deflate") => Coding::Deflate,
            _ => Coding::Unknown,
        }
    }

    /// A compressed message, at most `max` bytes long.
    pub(super) fn inflate(self, message: &[u8], max: usize) -> Result<Vec<u8>, Refusal> {
        let limit = max as u64 + 1;
        let mut out = Vec::new();
        let r = match self {
            Coding::Identity | Coding::Unknown => {
                return Err((Reason::ContentPolicy, "grpc.encoding"));
            }
            Coding::Gzip => flate2::read::MultiGzDecoder::new(message)
                .take(limit)
                .read_to_end(&mut out),
            Coding::Deflate => flate2::read::ZlibDecoder::new(message)
                .take(limit)
                .read_to_end(&mut out),
        };
        if r.is_err() {
            return Err((Reason::ParseError, "grpc.compression"));
        }
        if out.len() > max {
            return Err(TOO_LARGE);
        }
        Ok(out)
    }
}

pub(super) struct Frames {
    max: usize,
    coding: Coding,
    whole: bool,
    /// The unfinished frame, at most one message and its prefix.
    buf: Vec<u8>,
}

const PREFIX: usize = 5;
const TOO_LARGE: Refusal = (Reason::LimitExceeded, "grpc.messageSize");

impl Frames {
    pub(super) fn new(max: u32, coding: Coding, whole: bool) -> Self {
        Frames {
            max: usize::try_from(max).unwrap_or(usize::MAX),
            coding,
            whole,
            buf: Vec::new(),
        }
    }

    pub(super) fn framed(&self) -> bool {
        !self.whole
    }

    /// Passes every message that `data` completes to `each`, with whether it was compressed.
    pub(super) fn feed(
        &mut self,
        mut data: &[u8],
        end: bool,
        each: Each<'_>,
    ) -> Result<(), Refusal> {
        if self.whole {
            if data.len() > self.max - self.buf.len().min(self.max) {
                return Err(TOO_LARGE);
            }
            self.buf.extend_from_slice(data);
            return if end { each(&self.buf, false) } else { Ok(()) };
        }
        loop {
            if self.buf.len() < PREFIX {
                let n = (PREFIX - self.buf.len()).min(data.len());
                self.buf.extend_from_slice(&data[..n]);
                data = &data[n..];
                if self.buf.len() < PREFIX {
                    break;
                }
            }
            let flag = self.buf[0];
            let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]);
            if flag > 1 {
                return Err((Reason::ParseError, "grpc.frame"));
            }
            let len = usize::try_from(len).unwrap_or(usize::MAX);
            if len > self.max {
                return Err(TOO_LARGE);
            }
            let need = PREFIX + len - self.buf.len();
            let n = need.min(data.len());
            self.buf.extend_from_slice(&data[..n]);
            data = &data[n..];
            if n < need {
                break;
            }
            let message = &self.buf[PREFIX..];
            if flag == 1 {
                each(&self.coding.inflate(message, self.max)?, true)?;
            } else {
                each(message, false)?;
            }
            self.buf.clear();
        }
        if end && !self.buf.is_empty() {
            return Err((Reason::ParseError, "grpc.frame"));
        }
        Ok(())
    }
}

/// The base64 of gRPC-Web text: a sequence of padded pieces.
#[derive(Default)]
pub(super) struct Text {
    rest: Vec<u8>,
}

impl Text {
    /// `None` when the text is not base64.
    pub(super) fn decode(&mut self, data: &[u8], end: bool) -> Option<Vec<u8>> {
        self.rest.extend_from_slice(data);
        let whole = self.rest.len() / 4 * 4;
        if end && whole != self.rest.len() {
            return None;
        }
        let mut out = Vec::with_capacity(whole / 4 * 3);
        for quad in self.rest[..whole].as_chunks::<4>().0 {
            STANDARD.decode_vec(quad, &mut out).ok()?;
        }
        self.rest.drain(..whole);
        Some(out)
    }
}
