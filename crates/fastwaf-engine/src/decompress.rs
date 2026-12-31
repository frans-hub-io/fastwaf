//! Request body decompression (step 6, FW-R30, FW-R34): `gzip`, `deflate` and `br`, streaming,
//! with an absolute output limit and a decompressed/compressed ratio limit.
//!
//! The decoder is push-based: each compressed chunk is decoded into a fixed 32 KiB buffer and
//! handed to the caller piece by piece, so memory per request stays bounded no matter how far a
//! chunk expands. A caller that has to pass the output on takes it in portions with
//! [`Decoder::feed_some`]. Output beyond `maxBytes`, or beyond `maxRatio` × the compressed bytes seen so
//! far (outputs under [`RATIO_FLOOR`] bytes never trip the ratio), stops decoding. Corrupt,
//! truncated or trailing data is an error: a body that does not decode as declared is never
//! passed through.
//!
//! `deflate` is the zlib format (RFC 9110 §8.4.1.2); a raw deflate stream is accepted when the
//! first two bytes are not a valid zlib header, as some clients send it. One content coding per
//! request is supported (`identity` entries are ignored); stacked codings are refused.

use brotli::enc::StandardAlloc;
use brotli::{BrotliDecompressStream, BrotliResult, BrotliState};
use fastwaf_core::HeaderList;
use flate2::{Crc, Decompress, FlushDecompress, Status};

/// Outputs below this many bytes never fail the ratio check (small bodies compress well).
pub const RATIO_FLOOR: u64 = 64 * 1024;

const OUT_BUF: usize = 32 * 1024;
/// The state of an inflater: its window and tables.
const INFLATE_STATE: usize = 48 * 1024;
/// The tables of a brotli decoder, without its window.
const BROTLI_STATE: usize = 64 * 1024;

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
    Brotli(Box<Brotli>),
    Done,
}

type Brotli = BrotliState<StandardAlloc, StandardAlloc, StandardAlloc>;

/// What one step of a decoder came to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Went {
    /// The compressed stream ended.
    Ended,
    /// There may be more output for the same input.
    On,
    /// All input is used and its output is out.
    Hungry,
}

/// A streaming decoder for one body.
pub struct Decoder {
    stage: Stage,
    meter: Meter,
    /// Compressed bytes the decoder took; the meter also counts those it was offered.
    used: u64,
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
            Coding::Brotli => Stage::Brotli(Box::new(BrotliState::new(
                StandardAlloc::default(),
                StandardAlloc::default(),
                StandardAlloc::default(),
            ))),
        };
        Decoder {
            stage,
            meter,
            used: 0,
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

    /// Bytes of memory the decoder has in use.
    pub fn held(&self) -> u64 {
        let state = match &self.stage {
            Stage::Inflate { .. } => INFLATE_STATE,
            Stage::Brotli(b) => BROTLI_STATE + usize::try_from(b.ringbuffer_size).unwrap_or(0),
            _ => 0,
        };
        (state + self.out.len()) as u64
    }

    /// Decodes one compressed chunk, handing the output to `emit`.
    pub fn feed(&mut self, input: &[u8], emit: &mut Emit<'_>) -> Result<(), DecodeError> {
        let mut input = input;
        while self.feed_some(&mut input, usize::MAX, emit)? {}
        Ok(())
    }

    /// [`Decoder::feed`] that stops once `enough` bytes came out, with at most 32 KiB more.
    /// `input` becomes what is not decoded yet. True asks for another call with that rest, which
    /// may be empty.
    pub fn feed_some(
        &mut self,
        input: &mut &[u8],
        enough: usize,
        emit: &mut Emit<'_>,
    ) -> Result<bool, DecodeError> {
        let offered = self.used.saturating_add(input.len() as u64);
        self.meter.total_in = self.meter.total_in.max(offered);
        let until = self.meter.total_out.saturating_add(enough as u64);
        loop {
            let before = input.len();
            let went = self.step(input, emit);
            self.used += (before - input.len()) as u64;
            if went? == Went::Hungry {
                return Ok(false);
            }
            if self.meter.total_out >= until {
                return Ok(true);
            }
        }
    }

    /// The body ended: flushes pending output and checks that the stream ended too.
    pub fn finish(&mut self, emit: &mut Emit<'_>) -> Result<(), DecodeError> {
        let ended = match std::mem::replace(&mut self.stage, Stage::Done) {
            Stage::Done => true,
            Stage::Inflate { mut dec, mut crc } => {
                let flush = FlushDecompress::Finish;
                let gzip = crc.is_some();
                loop {
                    match self.inflate(&mut dec, &mut &[][..], &mut crc, flush, emit)? {
                        Went::On => {}
                        went => break went == Went::Ended && !gzip,
                    }
                }
            }
            Stage::Brotli(mut b) => loop {
                match self.unbrotli(&mut b, &mut &[][..], emit) {
                    Ok(Went::On) => {}
                    Ok(went) => break went == Went::Ended,
                    Err(DecodeError::Corrupt) => break false,
                    Err(e) => return Err(e),
                }
            },
            Stage::GzHeader(_) | Stage::DeflateDetect(_) | Stage::GzTrailer { .. } => false,
        };
        if ended {
            Ok(())
        } else {
            Err(DecodeError::Truncated)
        }
    }

    /// Hands the first `n` bytes of the output buffer on.
    fn put(&mut self, n: usize, emit: &mut Emit<'_>) -> Result<(), DecodeError> {
        if n == 0 {
            return Ok(());
        }
        self.meter.add_out(n)?;
        emit(self.out.get(..n).unwrap_or(&[])).map_err(|()| DecodeError::Stopped)
    }

    /// Fills the output buffer once, updating the gzip CRC when there is one.
    fn inflate(
        &mut self,
        dec: &mut Decompress,
        input: &mut &[u8],
        crc: &mut Option<Crc>,
        flush: FlushDecompress,
        emit: &mut Emit<'_>,
    ) -> Result<Went, DecodeError> {
        self.out.resize(OUT_BUF, 0);
        let before_in = dec.total_in();
        let before_out = dec.total_out();
        let status = dec
            .decompress(input, &mut self.out, flush)
            .map_err(|_| DecodeError::Corrupt)?;
        let consumed = usize::try_from(dec.total_in() - before_in).unwrap_or(usize::MAX);
        let produced = usize::try_from(dec.total_out() - before_out).unwrap_or(usize::MAX);
        *input = input.get(consumed..).unwrap_or(&[]);
        if let Some(c) = crc.as_mut() {
            c.update(self.out.get(..produced).unwrap_or(&[]));
        }
        self.put(produced, emit)?;
        if status == Status::StreamEnd {
            return Ok(Went::Ended);
        }
        if consumed == 0 && produced == 0 && !input.is_empty() {
            return Err(DecodeError::Corrupt);
        }
        if input.is_empty() && produced < OUT_BUF {
            return Ok(Went::Hungry);
        }
        Ok(Went::On)
    }

    /// Fills the output buffer once.
    fn unbrotli(
        &mut self,
        state: &mut Brotli,
        input: &mut &[u8],
        emit: &mut Emit<'_>,
    ) -> Result<Went, DecodeError> {
        self.out.resize(OUT_BUF, 0);
        let (mut left, mut used) = (input.len(), 0);
        let (mut room, mut produced, mut total) = (OUT_BUF, 0, 0);
        let result = BrotliDecompressStream(
            &mut left,
            &mut used,
            input,
            &mut room,
            &mut produced,
            &mut self.out,
            &mut total,
            state,
        );
        *input = input.get(used..).unwrap_or(&[]);
        self.put(produced, emit)?;
        match result {
            BrotliResult::ResultSuccess => Ok(Went::Ended),
            BrotliResult::NeedsMoreOutput => Ok(Went::On),
            BrotliResult::NeedsMoreInput => Ok(Went::Hungry),
            BrotliResult::ResultFailure => Err(DecodeError::Corrupt),
        }
    }

    fn step(&mut self, input: &mut &[u8], emit: &mut Emit<'_>) -> Result<Went, DecodeError> {
        let next = |input: &&[u8]| {
            if input.is_empty() {
                Went::Hungry
            } else {
                Went::On
            }
        };
        match std::mem::replace(&mut self.stage, Stage::Done) {
            Stage::Done if input.is_empty() => Ok(Went::Hungry),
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
                *input = input.get(used..).unwrap_or(&[]);
                Ok(next(input))
            }
            Stage::DeflateDetect(mut head) => {
                let take = (2 - head.len()).min(input.len());
                head.extend_from_slice(&input[..take]);
                *input = &input[take..];
                if head.len() < 2 {
                    self.stage = Stage::DeflateDetect(head);
                    return Ok(next(input));
                }
                let mut dec = Box::new(Decompress::new(is_zlib_header(head[0], head[1])));
                let mut head = &head[..];
                let flush = FlushDecompress::None;
                loop {
                    match self.inflate(&mut dec, &mut head, &mut None, flush, emit)? {
                        Went::On => {}
                        Went::Ended if !head.is_empty() => return Err(DecodeError::TrailingData),
                        Went::Ended => break,
                        Went::Hungry => {
                            self.stage = Stage::Inflate { dec, crc: None };
                            break;
                        }
                    }
                }
                Ok(next(input))
            }
            Stage::Inflate { mut dec, mut crc } => {
                let flush = FlushDecompress::None;
                let went = self.inflate(&mut dec, input, &mut crc, flush, emit)?;
                if went != Went::Ended {
                    self.stage = Stage::Inflate { dec, crc };
                    return Ok(went);
                }
                match crc {
                    Some(crc) => {
                        self.stage = Stage::GzTrailer {
                            crc,
                            buf: [0; 8],
                            n: 0,
                        };
                    }
                    None if input.is_empty() => {}
                    None => return Err(DecodeError::TrailingData),
                }
                Ok(next(input))
            }
            Stage::GzTrailer {
                crc,
                mut buf,
                mut n,
            } => {
                let take = (8 - n).min(input.len());
                buf[n..n + take].copy_from_slice(&input[..take]);
                n += take;
                *input = &input[take..];
                if n < 8 {
                    self.stage = Stage::GzTrailer { crc, buf, n };
                    return Ok(next(input));
                }
                let want_crc = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let want_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
                if want_crc != crc.sum() || want_len != crc.amount() {
                    return Err(DecodeError::Corrupt);
                }
                Ok(next(input))
            }
            Stage::Brotli(mut b) => {
                let went = self.unbrotli(&mut b, input, emit)?;
                if went != Went::Ended {
                    self.stage = Stage::Brotli(b);
                    return Ok(went);
                }
                Ok(next(input))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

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

    fn compress(coding: Coding, data: &[u8]) -> Vec<u8> {
        let level = flate2::Compression::best();
        match coding {
            Coding::Gzip => {
                let mut e = flate2::write::GzEncoder::new(Vec::new(), level);
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            Coding::Deflate => {
                let mut e = flate2::write::ZlibEncoder::new(Vec::new(), level);
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            Coding::Brotli => {
                let mut out = Vec::new();
                let mut e = brotli::CompressorWriter::new(&mut out, 4096, 9, 22);
                e.write_all(data).unwrap();
                drop(e);
                out
            }
        }
    }

    const ALL: [Coding; 3] = [Coding::Gzip, Coding::Deflate, Coding::Brotli];

    #[test]
    fn output_comes_in_portions() {
        let limits = DecodeLimits {
            max_bytes: u64::MAX,
            max_ratio: u32::MAX,
        };
        let line = b"{\"level\":\"info\",\"message\":\"request served\"}\n";
        let text: Vec<u8> = line.iter().copied().cycle().take(5_000_000).collect();
        for coding in ALL {
            for step in [7, 1000, usize::MAX] {
                let coded = compress(coding, &text);
                let mut d = Decoder::new(coding, limits);
                let mut out = Vec::new();
                for part in coded.chunks(step.min(coded.len())) {
                    let mut rest = part;
                    loop {
                        let before = out.len();
                        let mut emit = |b: &[u8]| -> Result<(), ()> {
                            assert!(b.len() <= OUT_BUF, "{coding:?}");
                            out.extend_from_slice(b);
                            Ok(())
                        };
                        let more = d.feed_some(&mut rest, 10_000, &mut emit).unwrap();
                        assert!(out.len() - before < 10_000 + OUT_BUF, "{coding:?}");
                        if !more {
                            break;
                        }
                    }
                    assert!(rest.is_empty());
                }
                assert!(d.held() < 9 << 20, "{coding:?}: {}", d.held());
                d.finish(&mut |_| Err(())).unwrap();
                assert_eq!(out, text, "{coding:?}");
                assert_eq!(d.total_in(), coded.len() as u64);
                assert_eq!(d.total_out(), text.len() as u64);
            }
        }
    }

    #[test]
    fn the_ends_of_a_stream_are_checked() {
        for coding in ALL {
            let coded = compress(coding, b"some text, some text, some text");
            for step in [1, 5, 1000] {
                let short = &coded[..coded.len() - 1];
                assert_eq!(decode(coding, short, step), Err(DecodeError::Truncated));
                let long = [&coded[..], b"x"].concat();
                assert_eq!(decode(coding, &long, step), Err(DecodeError::TrailingData));
            }
        }
    }

    #[test]
    fn the_limits_hold_within_one_chunk() {
        for coding in ALL {
            let coded = compress(coding, &vec![b'a'; 900_000]);
            assert_eq!(decode(coding, &coded, 1 << 20), Err(DecodeError::Ratio));
            let mut random = 1_u64;
            let noise: Vec<u8> = std::iter::repeat_with(|| {
                random = random
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                (random >> 60) as u8
            })
            .take(2 << 20)
            .collect();
            let coded = compress(coding, &noise);
            assert_eq!(decode(coding, &coded, 4 << 20), Err(DecodeError::TooLarge));
        }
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
