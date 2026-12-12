//! Property test: arbitrary chunk sequences (valid, mutated, reordered, duplicated, random)
//! never panic the reassembler, and nothing unverified reaches the object cache.

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use fastwaf_core::Digest;
use fastwaf_snapshot::cache::ObjectCache;
use fastwaf_snapshot::codec::{CHUNK_BYTES, Expect, Push, Reassembler, chunks, compress};
use fastwaf_snapshot::proto::ObjectChunk;
use proptest::prelude::*;

struct Object {
    digest: Digest,
    bytes: Vec<u8>,
    chunks: Vec<ObjectChunk>,
}

fn noise(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (x >> 16) as u8
        })
        .collect()
}

fn objects() -> &'static [Object; 3] {
    static O: OnceLock<[Object; 3]> = OnceLock::new();
    O.get_or_init(|| {
        let make = |bytes: Vec<u8>| {
            let digest = Digest::sha256(&bytes);
            let chunks = chunks(&digest, &compress(&bytes)).collect();
            Object {
                digest,
                bytes,
                chunks,
            }
        };
        [
            make(noise(10_000, 1)),
            make(noise(2 * CHUNK_BYTES + 300_000, 2)),
            make(br#"{"name":"crs","rules":[],"version":"0"}"#.to_vec()),
        ]
    })
}

#[derive(Clone, Debug)]
enum Op {
    Valid(usize, usize),
    Shift(usize, usize, i64),
    Flip(usize, usize, usize),
    Truncate(usize, usize, usize),
    ToggleLast(usize, usize),
    Relabel(usize, usize, usize),
    Garbage(usize, u64, Vec<u8>, bool),
    BadDigest(String),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0..3usize, 0..3usize).prop_map(|(o, i)| Op::Valid(o, i)),
        1 => (0..3usize, 0..3usize, -3i64..3).prop_map(|(o, i, d)| Op::Shift(o, i, d)),
        1 => (0..3usize, 0..3usize, any::<usize>()).prop_map(|(o, i, b)| Op::Flip(o, i, b)),
        1 => (0..3usize, 0..3usize, any::<usize>()).prop_map(|(o, i, n)| Op::Truncate(o, i, n)),
        1 => (0..3usize, 0..3usize).prop_map(|(o, i)| Op::ToggleLast(o, i)),
        1 => (0..3usize, 0..3usize, 0..3usize).prop_map(|(o, i, t)| Op::Relabel(o, i, t)),
        1 => (0..3usize, 0u64..4096, proptest::collection::vec(any::<u8>(), 0..64), any::<bool>())
            .prop_map(|(o, off, d, l)| Op::Garbage(o, off, d, l)),
        1 => ".{0,80}".prop_map(Op::BadDigest),
    ]
}

fn chunk(o: usize, i: usize) -> ObjectChunk {
    let cs = &objects()[o].chunks;
    cs[i % cs.len()].clone()
}

fn materialize(op: &Op) -> ObjectChunk {
    match op {
        Op::Valid(o, i) => chunk(*o, *i),
        Op::Shift(o, i, d) => {
            let mut c = chunk(*o, *i);
            c.offset = c.offset.saturating_add_signed(*d);
            c
        }
        Op::Flip(o, i, b) => {
            let mut c = chunk(*o, *i);
            if !c.data.is_empty() {
                let n = *b % c.data.len();
                c.data[n] ^= 0x41;
            }
            c
        }
        Op::Truncate(o, i, n) => {
            let mut c = chunk(*o, *i);
            let keep = *n % (c.data.len() + 1);
            c.data.truncate(keep);
            c
        }
        Op::ToggleLast(o, i) => {
            let mut c = chunk(*o, *i);
            c.last = !c.last;
            c
        }
        Op::Relabel(o, i, t) => {
            let mut c = chunk(*o, *i);
            c.digest = objects()[*t].digest.to_string();
            c
        }
        Op::Garbage(o, offset, data, last) => ObjectChunk {
            digest: objects()[*o].digest.to_string(),
            offset: *offset,
            data: data.clone(),
            last: *last,
        },
        Op::BadDigest(s) => ObjectChunk {
            digest: s.clone(),
            offset: 0,
            data: vec![1, 2, 3],
            last: true,
        },
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(192))]

    #[test]
    fn arbitrary_chunk_sequences_are_safe(ops in proptest::collection::vec(op(), 0..14), rearm in any::<bool>()) {
        let objs = objects();
        let mut r = Reassembler::new();
        let arm = |r: &mut Reassembler| {
            for o in objs.iter() {
                r.expect(o.digest, Expect::Exact(o.bytes.len() as u64));
            }
        };
        arm(&mut r);
        let mut cache = ObjectCache::new(8 * CHUNK_BYTES as u64);
        let pinned: HashSet<Digest> = objs.iter().map(|o| o.digest).collect();
        for (n, op) in ops.iter().enumerate() {
            match r.push(materialize(op)) {
                Ok(Push::Complete(d, bytes)) => {
                    let original = objs.iter().find(|o| o.digest == d);
                    prop_assert!(original.is_some(), "completed an object never requested");
                    prop_assert_eq!(Digest::sha256(&bytes), d);
                    prop_assert_eq!(&bytes, &original.map(|o| o.bytes.clone()).unwrap_or_default());
                    cache.insert(d, Arc::from(bytes), &pinned).unwrap();
                }
                Ok(Push::Partial | Push::Unavailable(_)) | Err(_) => {}
            }
            if rearm && n % 5 == 4 {
                arm(&mut r);
            }
        }
        for o in objs.iter() {
            if let Some(bytes) = cache.get(&o.digest) {
                prop_assert_eq!(Digest::sha256(&bytes), o.digest);
            }
        }
        prop_assert!(r.outstanding() <= objs.len());
    }
}

#[test]
fn in_order_delivery_of_every_object_completes() {
    let mut r = Reassembler::new();
    for o in objects() {
        r.expect(o.digest, Expect::Exact(o.bytes.len() as u64));
    }
    for o in objects() {
        let mut last = None;
        for c in &o.chunks {
            last = Some(r.push(c.clone()).unwrap());
        }
        assert_eq!(last, Some(Push::Complete(o.digest, o.bytes.clone())));
    }
    assert!(r.is_done());
}
