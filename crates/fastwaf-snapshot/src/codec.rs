//! Object transfer codec (contract §5.1, §5.2): one gzip stream per object, cut into chunks of
//! at most [`CHUNK_BYTES`], and the [`Reassembler`] that turns chunks back into verified bytes.
//!
//! The reassembler is sans-IO and never panics on input: it accepts exactly one object at a
//! time, chunks strictly in order (`offset` equals the compressed bytes received so far),
//! bounds the compressed and the decompressed size, and verifies the sha256 of the
//! uncompressed bytes before handing them out.

use std::collections::HashMap;
use std::io::{self, Write};

use fastwaf_core::{Digest, SnapshotError};
use flate2::Compression;
use flate2::write::{GzDecoder, GzEncoder};
use sha2::{Digest as _, Sha256};

use crate::manifest::MAX_OBJECT_BYTES;
use crate::proto::ObjectChunk;

/// Largest gRPC message on the `SnapshotSink` service, both directions.
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
/// Largest `ObjectChunk.data`.
pub const CHUNK_BYTES: usize = 1024 * 1024;
/// Default data-plane object cache budget (uncompressed bytes).
pub const DEFAULT_CACHE_BYTES: u64 = 512 * 1024 * 1024;
/// Most digests a `HelloAck.cached` lists.
pub const MAX_CACHED_DIGESTS: usize = 10_000;

/// Largest gzip stream accepted for an object of `size` uncompressed bytes (stored blocks add
/// 5 bytes per 64 KiB; the header and trailer are small).
pub fn compressed_bound(size: u64) -> u64 {
    size.saturating_add(size / 256).saturating_add(4096)
}

/// Gzip-compresses one object.
pub fn compress(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(
        Vec::with_capacity(bytes.len() / 4 + 64),
        Compression::new(6),
    );
    // Writing into a Vec cannot fail.
    let _ = encoder.write_all(bytes);
    encoder.finish().unwrap_or_default()
}

/// Cuts a compressed object into `ObjectChunk`s of at most [`CHUNK_BYTES`].
pub fn chunks<'a>(digest: &Digest, compressed: &'a [u8]) -> impl Iterator<Item = ObjectChunk> + 'a {
    let digest = digest.to_string();
    let count = compressed.len().div_ceil(CHUNK_BYTES).max(1);
    (0..count).map(move |i| {
        let start = i * CHUNK_BYTES;
        let end = (start + CHUNK_BYTES).min(compressed.len());
        ObjectChunk {
            digest: digest.clone(),
            offset: start as u64,
            data: compressed.get(start..end).unwrap_or_default().to_vec(),
            last: i + 1 == count,
        }
    })
}

/// The "object not available" answer to a `Fetch`: an empty last chunk at offset 0 (an empty
/// stream cannot be a gzip member, so it is unambiguous).
pub fn unavailable_chunk(digest: &Digest) -> ObjectChunk {
    ObjectChunk {
        digest: digest.to_string(),
        offset: 0,
        data: Vec::new(),
        last: true,
    }
}

/// Why a chunk was rejected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChunkError {
    /// `digest` is not `sha256:<64 hex>`.
    #[error("chunk digest {0:?} is not a digest")]
    BadDigest(String),
    /// The object was not requested, or is already complete.
    #[error("object {0} was not requested")]
    Unexpected(Digest),
    /// A chunk of another object arrived before the current one was complete.
    #[error("object {got} interleaved with incomplete {current}")]
    Interleaved {
        /// Object in progress.
        current: Digest,
        /// Object of the chunk.
        got: Digest,
    },
    /// The chunk offset is not the number of compressed bytes received so far.
    #[error("object {digest}: chunk at offset {got}, expected {expected}")]
    OutOfOrder {
        /// Object.
        digest: Digest,
        /// Expected offset.
        expected: u64,
        /// Offset of the chunk.
        got: u64,
    },
    /// The chunk carries more than [`CHUNK_BYTES`].
    #[error("object {digest}: chunk of {len} bytes exceeds {CHUNK_BYTES}")]
    Oversized {
        /// Object.
        digest: Digest,
        /// Chunk length.
        len: usize,
    },
    /// A non-final chunk without data.
    #[error("object {0}: empty chunk")]
    Empty(Digest),
    /// Compressed or uncompressed bytes exceed the object's bound.
    #[error("object {digest}: more than {limit} bytes")]
    TooLarge {
        /// Object.
        digest: Digest,
        /// Bound that was exceeded.
        limit: u64,
    },
    /// The gzip stream is invalid or truncated.
    #[error("object {digest}: gzip: {message}")]
    Corrupt {
        /// Object.
        digest: Digest,
        /// Decoder message.
        message: String,
    },
    /// Uncompressed size differs from the manifest.
    #[error("object {digest}: {got} bytes, manifest says {expected}")]
    SizeMismatch {
        /// Object.
        digest: Digest,
        /// Manifest size.
        expected: u64,
        /// Received size.
        got: u64,
    },
    /// sha256 of the uncompressed bytes differs from the digest.
    #[error("object {0}: digest mismatch")]
    DigestMismatch(Digest),
}

impl ChunkError {
    /// The object the error is about, if the chunk named a valid digest.
    pub fn object(&self) -> Option<Digest> {
        match self {
            ChunkError::BadDigest(_) => None,
            ChunkError::Unexpected(d)
            | ChunkError::Empty(d)
            | ChunkError::DigestMismatch(d)
            | ChunkError::Interleaved { got: d, .. }
            | ChunkError::OutOfOrder { digest: d, .. }
            | ChunkError::Oversized { digest: d, .. }
            | ChunkError::TooLarge { digest: d, .. }
            | ChunkError::Corrupt { digest: d, .. }
            | ChunkError::SizeMismatch { digest: d, .. } => Some(*d),
        }
    }

    /// As a [`SnapshotError`] for `Applied.errors`.
    pub fn to_snapshot_error(&self) -> SnapshotError {
        let object = self
            .object()
            .map_or_else(|| "chunk".to_owned(), |d| d.to_string());
        match self {
            ChunkError::DigestMismatch(_) => SnapshotError::Digest { object },
            ChunkError::TooLarge { .. }
            | ChunkError::Oversized { .. }
            | ChunkError::SizeMismatch { .. } => SnapshotError::Budget {
                message: self.to_string(),
            },
            ChunkError::Corrupt { .. } => SnapshotError::Decode {
                object,
                message: self.to_string(),
            },
            _ => SnapshotError::Format {
                message: self.to_string(),
            },
        }
    }
}

/// Outcome of a successfully processed chunk.
#[derive(Debug, PartialEq, Eq)]
pub enum Push {
    /// More chunks of the object are expected.
    Partial,
    /// The object is complete and verified.
    Complete(Digest, Vec<u8>),
    /// The peer does not have the object ([`unavailable_chunk`]).
    Unavailable(Digest),
}

/// Size expectation for a requested object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    /// Exactly this many uncompressed bytes (from the manifest).
    Exact(u64),
    /// At most this many (recovery by `Fetch`, size unknown).
    AtMost(u64),
}

impl Expect {
    fn limit(self) -> u64 {
        match self {
            Expect::Exact(n) | Expect::AtMost(n) => n.min(MAX_OBJECT_BYTES),
        }
    }
}

struct Sink {
    buf: Vec<u8>,
    limit: u64,
    overflow: bool,
    hasher: Sha256,
}

impl Write for Sink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len() as u64 + data.len() as u64 > self.limit {
            self.overflow = true;
            return Err(io::Error::other("object exceeds its size bound"));
        }
        self.hasher.update(data);
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct InProgress {
    digest: Digest,
    expect: Expect,
    received: u64,
    compressed_limit: u64,
    decoder: GzDecoder<Sink>,
}

/// Reassembles requested objects from chunks, one object at a time.
#[derive(Default)]
pub struct Reassembler {
    expected: HashMap<Digest, Expect>,
    current: Option<InProgress>,
}

impl std::fmt::Debug for Reassembler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reassembler")
            .field("expected", &self.expected.len())
            .field("current", &self.current.as_ref().map(|c| c.digest))
            .finish()
    }
}

impl Reassembler {
    /// An empty reassembler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests an object.
    pub fn expect(&mut self, digest: Digest, expect: Expect) {
        self.expected.insert(digest, expect);
    }

    /// Objects requested and not yet complete.
    pub fn outstanding(&self) -> usize {
        self.expected.len()
    }

    /// True when every requested object is complete.
    pub fn is_done(&self) -> bool {
        self.expected.is_empty()
    }

    /// Forgets every request and any partial object.
    pub fn clear(&mut self) {
        self.expected.clear();
        self.current = None;
    }

    /// Processes one chunk. On error the partial object is dropped and its request removed.
    pub fn push(&mut self, chunk: ObjectChunk) -> Result<Push, ChunkError> {
        let result = self.push_inner(chunk);
        if let Err(e) = &result {
            if let Some(d) = e.object()
                && !matches!(e, ChunkError::Interleaved { .. })
            {
                self.expected.remove(&d);
            }
            if let Some(current) = self.current.take() {
                self.expected.remove(&current.digest);
            }
        }
        result
    }

    fn push_inner(&mut self, chunk: ObjectChunk) -> Result<Push, ChunkError> {
        let digest: Digest = chunk
            .digest
            .parse()
            .map_err(|_| ChunkError::BadDigest(chunk.digest.chars().take(80).collect()))?;
        if chunk.data.len() > CHUNK_BYTES {
            return Err(ChunkError::Oversized {
                digest,
                len: chunk.data.len(),
            });
        }
        match &self.current {
            Some(current) if current.digest != digest => {
                return Err(ChunkError::Interleaved {
                    current: current.digest,
                    got: digest,
                });
            }
            Some(_) => {}
            None => {
                let expect = *self
                    .expected
                    .get(&digest)
                    .ok_or(ChunkError::Unexpected(digest))?;
                if chunk.offset != 0 {
                    return Err(ChunkError::OutOfOrder {
                        digest,
                        expected: 0,
                        got: chunk.offset,
                    });
                }
                if chunk.data.is_empty() && chunk.last {
                    self.expected.remove(&digest);
                    return Ok(Push::Unavailable(digest));
                }
                let limit = expect.limit();
                self.current = Some(InProgress {
                    digest,
                    expect,
                    received: 0,
                    compressed_limit: compressed_bound(limit),
                    decoder: GzDecoder::new(Sink {
                        buf: Vec::new(),
                        limit,
                        overflow: false,
                        hasher: Sha256::new(),
                    }),
                });
            }
        }
        let Some(current) = self.current.as_mut() else {
            return Err(ChunkError::Unexpected(digest));
        };
        if chunk.offset != current.received {
            return Err(ChunkError::OutOfOrder {
                digest,
                expected: current.received,
                got: chunk.offset,
            });
        }
        if chunk.data.is_empty() && !chunk.last {
            return Err(ChunkError::Empty(digest));
        }
        let received = current.received + chunk.data.len() as u64;
        if received > current.compressed_limit {
            return Err(ChunkError::TooLarge {
                digest,
                limit: current.compressed_limit,
            });
        }
        current.received = received;
        let limit = current.expect.limit();
        current.decoder.write_all(&chunk.data).map_err(|e| {
            if current.decoder.get_ref().overflow {
                ChunkError::TooLarge { digest, limit }
            } else {
                ChunkError::Corrupt {
                    digest,
                    message: e.to_string(),
                }
            }
        })?;
        if !chunk.last {
            return Ok(Push::Partial);
        }
        let Some(mut done) = self.current.take() else {
            return Err(ChunkError::Unexpected(digest));
        };
        self.expected.remove(&digest);
        let expect = done.expect;
        if let Err(e) = done.decoder.try_finish() {
            return Err(if done.decoder.get_ref().overflow {
                ChunkError::TooLarge { digest, limit }
            } else {
                ChunkError::Corrupt {
                    digest,
                    message: e.to_string(),
                }
            });
        }
        let sink = done.decoder.finish().map_err(|e| ChunkError::Corrupt {
            digest,
            message: e.to_string(),
        })?;
        let got = sink.buf.len() as u64;
        if let Expect::Exact(size) = expect
            && got != size
        {
            return Err(ChunkError::SizeMismatch {
                digest,
                expected: size,
                got,
            });
        }
        let actual: [u8; 32] = sink.hasher.finalize().into();
        if Digest::from_bytes(actual) != digest {
            return Err(ChunkError::DigestMismatch(digest));
        }
        Ok(Push::Complete(digest, sink.buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(n: usize) -> (Digest, Vec<u8>) {
        let bytes: Vec<u8> = (0..n).map(|i| (i * 7 % 251) as u8).collect();
        (Digest::sha256(&bytes), bytes)
    }

    fn feed(r: &mut Reassembler, chunks: Vec<ObjectChunk>) -> Result<Push, ChunkError> {
        let mut last = Ok(Push::Partial);
        for c in chunks {
            last = r.push(c);
            if last.is_err() {
                break;
            }
        }
        last
    }

    #[test]
    fn round_trip_multi_chunk() {
        for (d, bytes) in [object(3 * CHUNK_BYTES + 17), noise(3 * CHUNK_BYTES + 17)] {
            let z = compress(&bytes);
            let cs: Vec<_> = chunks(&d, &z).collect();
            assert!(cs.iter().all(|c| c.data.len() <= CHUNK_BYTES));
            let mut r = Reassembler::new();
            r.expect(d, Expect::Exact(bytes.len() as u64));
            assert_eq!(feed(&mut r, cs), Ok(Push::Complete(d, bytes)));
            assert!(r.is_done());
        }
    }

    fn noise(n: usize) -> (Digest, Vec<u8>) {
        let mut x: u32 = 1;
        let bytes: Vec<u8> = (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (x >> 16) as u8
            })
            .collect();
        (Digest::sha256(&bytes), bytes)
    }

    #[test]
    fn rejects_bad_sequences() {
        let (d, bytes) = noise(2 * CHUNK_BYTES);
        let z = compress(&bytes);
        let cs: Vec<_> = chunks(&d, &z).collect();
        let size = Expect::Exact(bytes.len() as u64);
        let fresh = || {
            let mut r = Reassembler::new();
            r.expect(d, size);
            r
        };

        let mut r = Reassembler::new();
        assert!(matches!(
            r.push(cs[0].clone()),
            Err(ChunkError::Unexpected(_))
        ));

        assert!(cs.len() > 1);
        {
            let mut r = fresh();
            assert!(matches!(
                r.push(cs[1].clone()),
                Err(ChunkError::OutOfOrder { .. })
            ));
            let mut r = fresh();
            r.push(cs[0].clone()).unwrap();
            assert!(matches!(
                r.push(cs[0].clone()),
                Err(ChunkError::OutOfOrder { .. })
            ));
            assert!(r.is_done(), "failed object is forgotten");
        }

        let mut r = fresh();
        let mut big = cs[0].clone();
        big.data = vec![0; CHUNK_BYTES + 1];
        assert!(matches!(r.push(big), Err(ChunkError::Oversized { .. })));

        let mut r = fresh();
        let mut bad = cs[0].clone();
        bad.digest = "sha256:zz".into();
        assert!(matches!(r.push(bad), Err(ChunkError::BadDigest(_))));

        let mut r = fresh();
        let mut truncated = cs.clone();
        truncated.pop();
        if let Some(l) = truncated.last_mut() {
            l.last = true;
        }
        assert!(matches!(
            feed(&mut r, truncated),
            Err(ChunkError::Corrupt { .. })
        ));

        let mut r = Reassembler::new();
        r.expect(d, Expect::Exact(bytes.len() as u64 - 1));
        assert!(matches!(
            feed(&mut r, cs.clone()),
            Err(ChunkError::TooLarge { .. })
        ));

        let mut r = Reassembler::new();
        r.expect(d, Expect::Exact(bytes.len() as u64 + 1));
        assert!(matches!(
            feed(&mut r, cs.clone()),
            Err(ChunkError::SizeMismatch { .. })
        ));

        let other = Digest::sha256(b"other");
        let mut r = Reassembler::new();
        r.expect(other, size);
        let wrong: Vec<_> = chunks(&other, &z).collect();
        assert_eq!(feed(&mut r, wrong), Err(ChunkError::DigestMismatch(other)));

        let mut r = fresh();
        r.expect(other, Expect::AtMost(10));
        r.push(cs[0].clone()).unwrap();
        assert!(matches!(
            r.push(unavailable_chunk(&other)),
            Err(ChunkError::Interleaved { .. })
        ));
        let mut r = Reassembler::new();
        r.expect(other, Expect::AtMost(10));
        assert_eq!(
            r.push(unavailable_chunk(&other)),
            Ok(Push::Unavailable(other))
        );
    }

    #[test]
    fn gzip_bomb_is_bounded() {
        let zeros = vec![0_u8; 8 * 1024 * 1024];
        let d = Digest::sha256(&zeros);
        let z = compress(&zeros);
        assert!(z.len() < CHUNK_BYTES);
        let mut r = Reassembler::new();
        r.expect(d, Expect::Exact(1024));
        assert!(matches!(
            feed(&mut r, chunks(&d, &z).collect()),
            Err(ChunkError::TooLarge { .. })
        ));
    }
}
