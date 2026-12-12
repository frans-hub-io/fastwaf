//! Request body decompression (step 6, FW-R30, FW-R34): `gzip`, `deflate` and `br`, streaming,
//! with an absolute output limit and a decompressed/compressed ratio limit.
//!
//! The decoder is push-based: each compressed chunk is decoded into a fixed 32 KiB buffer and
//! handed to the caller piece by piece, so memory per request stays bounded no matter how far a
//! chunk expands. Output beyond `maxBytes`, or beyond `maxRatio` × the compressed bytes seen so
//! far (outputs under [`RATIO_FLOOR`] bytes never trip the ratio), stops decoding. Corrupt,
//! truncated or trailing data is an error: a body that does not decode as declared is never
//! passed through.
//!
//! `deflate` is the zlib format (RFC 9110 §8.4.1.2); a raw deflate stream is accepted when the
//! first two bytes are not a valid zlib header, as some clients send it. One content coding per
//! request is supported (`identity` entries are ignored); stacked codings are refused.

use std::io::{self, Write};

use fastwaf_core::HeaderList;
use flate2::{Crc, Decompress, FlushDecompress, Status};

/// Outputs below this many bytes never fail the ratio check (small bodies compress well).
pub const RATIO_FLOOR: u64 = 64 * 1024;

const OUT_BUF: usize = 32 * 1024;
const BROTLI_SLICE: usize = 4 * 1024;

/// A supported content coding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coding {
    /// `gzip` / `x-gzip`.
    Gzip,
    /// `deflate` (zlib, or raw deflate).
    Deflate,
    /// `br`.
    Brotli,
}

/// Why the `content-encoding` header cannot be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsupportedEncoding;

/// Reads every `content-encoding` header. `Ok(None)` = identity.
pub fn parse_content_encoding(headers: &HeaderList) -> Result<Option<Coding>, UnsupportedEncoding> {
    let mut found: Option<Coding> = None;
    for value in headers.get_all(b"content-encoding") {
        for piece in value.split(|b| *b == b',') {
            let p = piece.trim_ascii();
            if p.is_empty() || p.eq_ignore_ascii_case(b"identity") {
                continue;
            }
            let c = if p.eq_ignore_ascii_case(b"gzip") || p.eq_ignore_ascii_case(b"x-gzip") {
                Coding::Gzip
            } else if p.eq_ignore_ascii_case(b"deflate") {
                Coding::Deflate
            } else if p.eq_ignore_ascii_case(b"br") {
                Coding::Brotli
            } else {
                return Err(UnsupportedEncoding);
            };
            if found.is_some() {
                return Err(UnsupportedEncoding);
            }
            found = Some(c);
        }
    }
    Ok(found)
}

/// Decoder limits (`bodyLimits.decompression`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeLimits {
    /// Largest decompressed size in bytes.
    pub max_bytes: u64,
    /// Largest decompressed / compressed ratio.
    pub max_ratio: u32,
}

/// Why decoding stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Output over `maxBytes`.
    TooLarge,
    /// Output over `maxRatio` × input.
    Ratio,
    /// The stream is not valid for its coding.
    Corrupt,
    /// The body ended before the stream did.
    Truncated,
    /// Bytes after the end of the compressed stream.
    TrailingData,
    /// The consumer asked to stop (its own error is already recorded).
    Stopped,
}

impl DecodeError {
    /// Stable code for the audit log.
    pub fn code(self) -> &'static str {
        match self {
            DecodeError::TooLarge => "body.decompressedTooLarge",
            DecodeError::Ratio => "body.decompressionRatio",
            DecodeError::Corrupt => "body.decompressionCorrupt",
            DecodeError::Truncated => "body.decompressionTruncated",
            DecodeError::TrailingData => "body.decompressionTrailingData",
            DecodeError::Stopped => "body.stopped",
        }
    }
}

/// Receives decoded bytes; `Err(())` stops decoding with [`DecodeError::Stopped`].
pub type Emit<'a> = dyn FnMut(&[u8]) -> Result<(), ()> + 'a;

#[derive(Clone, Copy, Debug)]
struct Meter {
    limits: DecodeLimits,
    total_in: u64,
    total_out: u64,
}

impl Meter {
    fn allowed(&self) -> u64 {
        let ratio = self
            .total_in
            .saturating_mul(u64::from(self.limits.max_ratio))
            .max(RATIO_FLOOR);
        ratio.min(self.limits.max_bytes)
    }

    fn add_out(&mut self, n: usize) -> Result<(), DecodeError> {
        self.total_out = self.total_out.saturating_add(n as u64);
        if self.total_out > self.limits.max_bytes {
            return Err(DecodeError::TooLarge);
        }
        if self.total_out > self.allowed() {
            return Err(DecodeError::Ratio);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GzHeaderStage {
    Fixed,
    XLen,
    Extra(u32),
    Name,
    Comment,
    HeaderCrc(u8),
}

struct GzHeader {
    fixed: [u8; 10],
    n: usize,
    flags: u8,
    xlen: [u8; 2],
    xn: usize,
    stage: GzHeaderStage,
}

const FHCRC: u8 = 0x02;
const FEXTRA: u8 = 0x04;
const FNAME: u8 = 0x08;
const FCOMMENT: u8 = 0x10;

impl GzHeader {
    fn new() -> Self {
        GzHeader {
            fixed: [0; 10],
            n: 0,
            flags: 0,
            xlen: [0; 2],
            xn: 0,
            stage: GzHeaderStage::Fixed,
        }
    }

    fn next_stage(&self, after: GzHeaderStage) -> Option<GzHeaderStage> {
        let order = [
            (GzHeaderStage::XLen, FEXTRA),
            (GzHeaderStage::Name, FNAME),
            (GzHeaderStage::Comment, FCOMMENT),
            (GzHeaderStage::HeaderCrc(2), FHCRC),
        ];
        let rank = |s: GzHeaderStage| match s {
            GzHeaderStage::Fixed => 0,
            GzHeaderStage::XLen | GzHeaderStage::Extra(_) => 1,
            GzHeaderStage::Name => 2,
            GzHeaderStage::Comment => 3,
            GzHeaderStage::HeaderCrc(_) => 4,
        };
        let r = rank(after);
        order
            .iter()
            .enumerate()
            .find(|(i, (_, flag))| i + 1 > r && self.flags & flag != 0)
            .map(|(_, (s, _))| *s)
    }

    /// Consumes header bytes; returns how many were used and whether the header is complete.
    fn feed(&mut self, input: &[u8]) -> Result<(usize, bool), DecodeError> {
        let mut i = 0;
        while i < input.len() {
            let b = input[i];
            match self.stage {
                GzHeaderStage::Fixed => {
                    self.fixed[self.n] = b;
                    self.n += 1;
                    i += 1;
                    if self.n == 10 {
                        if self.fixed[0] != 0x1f || self.fixed[1] != 0x8b || self.fixed[2] != 8 {
                            return Err(DecodeError::Corrupt);
                        }
                        self.flags = self.fixed[3];
                        if self.flags & 0xe0 != 0 {
                            return Err(DecodeError::Corrupt);
                        }
                        match self.next_stage(GzHeaderStage::Fixed) {
                            Some(s) => self.stage = s,
                            None => return Ok((i, true)),
                        }
                    }
                }
                GzHeaderStage::XLen => {
                    self.xlen[self.xn] = b;
                    self.xn += 1;
                    i += 1;
                    if self.xn == 2 {
                        let len = u32::from(u16::from_le_bytes(self.xlen));
                        if len > 0 {
                            self.stage = GzHeaderStage::Extra(len);
                        } else {
                            match self.next_stage(GzHeaderStage::XLen) {
                                Some(s) => self.stage = s,
                                None => return Ok((i, true)),
                            }
                        }
                    }
                }
                GzHeaderStage::Extra(left) => {
                    let take = (left as usize).min(input.len() - i);
                    i += take;
                    let left = left - take as u32;
                    if left > 0 {
                        self.stage = GzHeaderStage::Extra(left);
                    } else {
                        match self.next_stage(GzHeaderStage::XLen) {
                            Some(s) => self.stage = s,
                            None => return Ok((i, true)),
                        }
                    }
                }
                GzHeaderStage::Name | GzHeaderStage::Comment => {
                    let stage = self.stage;
                    match memchr::memchr(0, &input[i..]) {
                        Some(z) => {
                            i += z + 1;
                            match self.next_stage(stage) {
                                Some(s) => self.stage = s,
                                None => return Ok((i, true)),
                            }
                        }
                        None => i = input.len(),
                    }
                }
                GzHeaderStage::HeaderCrc(left) => {
                    i += 1;
                    if left > 1 {
                        self.stage = GzHeaderStage::HeaderCrc(left - 1);
                    } else {
                        return Ok((i, true));
                    }
                }
            }
        }
        Ok((i, false))
    }
}

enum Stage {
    GzHeader(Box<GzHeader>),
    DeflateDetect(Vec<u8>),
    Inflate {
        dec: Box<Decompress>,
        crc: Option<Crc>,
    },
    GzTrailer {
        crc: Crc,
        buf: [u8; 8],
        n: usize,
    },
    Brotli(Box<brotli::DecompressorWriter<BrotliSink>>),
    Done,
}

struct BrotliSink {
    buf: Vec<u8>,
    meter: Meter,
    error: Option<DecodeError>,
}

impl Write for BrotliSink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Err(e) = self.meter.add_out(data.len()) {
            self.error = Some(e);
            return Err(io::Error::other("decompression limit"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A streaming decoder for one request body.
pub struct Decoder {
    stage: Stage,
    meter: Meter,
    out: Vec<u8>,
}

impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoder")
            .field("total_in", &self.meter.total_in)
            .field("total_out", &self.meter.total_out)
            .finish()
    }
}

fn is_zlib_header(b0: u8, b1: u8) -> bool {
    b0 & 0x0f == 8 && (b0 >> 4) <= 7 && ((u16::from(b0) << 8) | u16::from(b1)) % 31 == 0
}

impl Decoder {
    /// A decoder for `coding`.
    pub fn new(coding: Coding, limits: DecodeLimits) -> Self {
        let meter = Meter {
            limits,
            total_in: 0,
            total_out: 0,
        };
        let stage = match coding {
            Coding::Gzip => Stage::GzHeader(Box::new(GzHeader::new())),
            Coding::Deflate => Stage::DeflateDetect(Vec::with_capacity(2)),
            Coding::Brotli => Stage::Brotli(Box::new(brotli::DecompressorWriter::new(
                BrotliSink {
                    buf: Vec::new(),
                    meter,
                    error: None,
                },
                OUT_BUF,
            ))),
        };
        Decoder {
            stage,
            meter,
            out: Vec::new(),
        }
    }

    /// Decompressed bytes so far.
    pub fn total_out(&self) -> u64 {
        self.meter.total_out
    }

    /// Compressed bytes so far.
    pub fn total_in(&self) -> u64 {
        self.meter.total_in
    }

    /// Decodes one compressed chunk, handing the output to `emit`.
    pub fn feed(&mut self, input: &[u8], emit: &mut Emit<'_>) -> Result<(), DecodeError> {
        self.meter.total_in = self.meter.total_in.saturating_add(input.len() as u64);
        let mut input = input;
        while !input.is_empty() {
            input = self.step(input, emit)?;
        }
        Ok(())
    }

    /// The body ended: flushes pending output and checks that the stream ended too.
    pub fn finish(&mut self, emit: &mut Emit<'_>) -> Result<(), DecodeError> {
        match std::mem::replace(&mut self.stage, Stage::Done) {
            Stage::Done => Ok(()),
            Stage::Inflate { mut dec, crc } => {
                let mut crc = crc;
                let gzip = crc.is_some();
                let ended = self.inflate_crc(&mut dec, &[], &mut crc, emit)?;
                match ended {
                    Some(_) if !gzip => Ok(()),
                    _ => Err(DecodeError::Truncated),
                }
            }
            Stage::Brotli(mut w) => {
                let closed = w.close();
                let sink = w.get_mut();
                if let Some(e) = sink.error {
                    return Err(e);
                }
                self.meter.total_out = sink.meter.total_out;
                emit(&sink.buf).map_err(|()| DecodeError::Stopped)?;
                sink.buf.clear();
                closed.map_err(|_| DecodeError::Truncated)
            }
            Stage::GzHeader(_) | Stage::DeflateDetect(_) | Stage::GzTrailer { .. } => {
                Err(DecodeError::Truncated)
            }
        }
    }

    /// Runs the inflater over `input` (an empty input finishes the stream) until the input is
    /// consumed and the output drained, updating the gzip CRC when there is one. Returns
    /// `Some(rest)` at the end of the deflate stream with the unconsumed input.
    fn inflate_crc<'i>(
        &mut self,
        dec: &mut Decompress,
        mut input: &'i [u8],
        crc: &mut Option<Crc>,
        emit: &mut Emit<'_>,
    ) -> Result<Option<&'i [u8]>, DecodeError> {
        if self.out.len() != OUT_BUF {
            self.out.resize(OUT_BUF, 0);
        }
        let flush = if input.is_empty() {
            FlushDecompress::Finish
        } else {
            FlushDecompress::None
        };
        loop {
            let before_in = dec.total_in();
            let before_out = dec.total_out();
            let status = dec
                .decompress(input, &mut self.out, flush)
                .map_err(|_| DecodeError::Corrupt)?;
            let consumed = usize::try_from(dec.total_in() - before_in).unwrap_or(usize::MAX);
            let produced = usize::try_from(dec.total_out() - before_out).unwrap_or(usize::MAX);
            input = input.get(consumed..).unwrap_or(&[]);
            if produced > 0 {
                let out = self.out.get(..produced).unwrap_or(&[]);
                self.meter.add_out(produced)?;
                if let Some(c) = crc.as_mut() {
                    c.update(out);
                }
                emit(out).map_err(|()| DecodeError::Stopped)?;
            }
            if status == Status::StreamEnd {
                return Ok(Some(input));
            }
            if consumed == 0 && produced == 0 {
                if input.is_empty() {
                    return Ok(None);
                }
                return Err(DecodeError::Corrupt);
            }
            if input.is_empty() && produced < OUT_BUF {
                return Ok(None);
            }
        }
    }

    fn step<'i>(&mut self, input: &'i [u8], emit: &mut Emit<'_>) -> Result<&'i [u8], DecodeError> {
        match std::mem::replace(&mut self.stage, Stage::Done) {
            Stage::Done => Err(DecodeError::TrailingData),
            Stage::GzHeader(mut h) => {
                let (used, complete) = h.feed(input)?;
                self.stage = if complete {
                    Stage::Inflate {
                        dec: Box::new(Decompress::new(false)),
                        crc: Some(Crc::new()),
                    }
                } else {
                    Stage::GzHeader(h)
                };
                Ok(input.get(used..).unwrap_or(&[]))
            }
            Stage::DeflateDetect(mut head) => {
                let take = (2 - head.len()).min(input.len());
                head.extend_from_slice(&input[..take]);
                let rest = &input[take..];
                if head.len() < 2 {
                    self.stage = Stage::DeflateDetect(head);
                    return Ok(rest);
                }
                let mut dec = Box::new(Decompress::new(is_zlib_header(head[0], head[1])));
                let mut none = None;
                match self.inflate_crc(&mut dec, &head, &mut none, emit)? {
                    Some(tail) if !tail.is_empty() => Err(DecodeError::TrailingData),
                    Some(_) => {
                        self.stage = Stage::Done;
                        Ok(rest)
                    }
                    None => {
                        self.stage = Stage::Inflate { dec, crc: None };
                        Ok(rest)
                    }
                }
            }
            Stage::Inflate { mut dec, crc } => {
                let mut crc = crc;
                match self.inflate_crc(&mut dec, input, &mut crc, emit)? {
                    Some(rest) => match crc {
                        Some(c) => {
                            self.stage = Stage::GzTrailer {
                                crc: c,
                                buf: [0; 8],
                                n: 0,
                            };
                            Ok(rest)
                        }
                        None if rest.is_empty() => Ok(rest),
                        None => Err(DecodeError::TrailingData),
                    },
                    None => {
                        self.stage = Stage::Inflate { dec, crc };
                        Ok(&[])
                    }
                }
            }
            Stage::GzTrailer {
                crc,
                mut buf,
                mut n,
            } => {
                let take = (8 - n).min(input.len());
                buf[n..n + take].copy_from_slice(&input[..take]);
                n += take;
                if n < 8 {
                    self.stage = Stage::GzTrailer { crc, buf, n };
                    return Ok(&input[take..]);
                }
                let want_crc = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let want_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
                if want_crc != crc.sum() || want_len != crc.amount() {
                    return Err(DecodeError::Corrupt);
                }
                Ok(&input[take..])
            }
            Stage::Brotli(mut w) => {
                w.get_mut().meter.total_in = self.meter.total_in;
                let mut rest = input;
                while !rest.is_empty() {
                    let (slice, tail) = rest.split_at(rest.len().min(BROTLI_SLICE));
                    let written = w.write(slice);
                    let sink = w.get_mut();
                    if let Some(e) = sink.error {
                        return Err(e);
                    }
                    self.meter.total_out = sink.meter.total_out;
                    emit(&sink.buf).map_err(|()| DecodeError::Stopped)?;
                    sink.buf.clear();
                    match written {
                        Ok(k) if k == slice.len() => {}
                        Ok(_) => return Err(DecodeError::TrailingData),
                        Err(_) => return Err(DecodeError::Corrupt),
                    }
                    rest = tail;
                }
                self.stage = Stage::Brotli(w);
                Ok(rest)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> DecodeLimits {
        DecodeLimits {
            max_bytes: 1 << 20,
            max_ratio: 100,
        }
    }

    fn decode(coding: Coding, data: &[u8], step: usize) -> Result<Vec<u8>, DecodeError> {
        let mut d = Decoder::new(coding, limits());
        let mut out = Vec::new();
        let mut emit = |b: &[u8]| -> Result<(), ()> {
            out.extend_from_slice(b);
            Ok(())
        };
        for c in data.chunks(step.max(1)) {
            d.feed(c, &mut emit)?;
        }
        d.finish(&mut emit)?;
        Ok(out)
    }

    #[test]
    fn gzip_header_fields_byte_by_byte() {
        let mut e = flate2::GzBuilder::new()
            .filename("name.json")
            .comment("a comment")
            .extra(vec![1, 2, 3, 4])
            .write(Vec::new(), flate2::Compression::best());
        e.write_all(b"{\"k\":\"value value value\"}").unwrap();
        let gz = e.finish().unwrap();
        for step in [1, 2, 3, 11, 1000] {
            assert_eq!(
                decode(Coding::Gzip, &gz, step).unwrap(),
                b"{\"k\":\"value value value\"}"
            );
        }
        assert_eq!(
            decode(Coding::Gzip, &gz[..5], 1),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            decode(Coding::Gzip, b"\x1f\x8c\x08\0\0\0\0\0\0\0", 3),
            Err(DecodeError::Corrupt)
        );
    }

    #[test]
    fn content_encoding_header() {
        let mut h = HeaderList::new();
        assert_eq!(parse_content_encoding(&h), Ok(None));
        h.push("content-encoding", "identity, GZIP");
        assert_eq!(parse_content_encoding(&h), Ok(Some(Coding::Gzip)));
        h.push("content-encoding", "br");
        assert_eq!(parse_content_encoding(&h), Err(UnsupportedEncoding));
    }

    #[test]
    fn random_input_never_panics() {
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        for coding in [Coding::Gzip, Coding::Deflate, Coding::Brotli] {
            for _ in 0..1500 {
                let len = (x % 200) as usize;
                let mut buf = Vec::with_capacity(len);
                if coding == Coding::Gzip && x.is_multiple_of(2) {
                    buf.extend_from_slice(&[0x1f, 0x8b, 8, (x % 32) as u8, 0, 0, 0, 0, 0, 3]);
                }
                for _ in 0..len {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    buf.push(x as u8);
                }
                let _ = decode(coding, &buf, (x % 7 + 1) as usize);
            }
        }
    }
}
