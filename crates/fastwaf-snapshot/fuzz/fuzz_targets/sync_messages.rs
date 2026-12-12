//! Fuzzes the `SnapshotSink` wire surface: arbitrary bytes decoded as length-delimited
//! `ControllerMessage`s and `DataPlaneMessage`s, offers parsed as manifests, and every chunk fed
//! into a reassembler. No panics, and a completed object always matches its digest.

#![no_main]

use fastwaf_core::Digest;
use fastwaf_snapshot::Manifest;
use fastwaf_snapshot::codec::{Expect, Push, Reassembler};
use fastwaf_snapshot::proto::controller_message::Msg as C;
use fastwaf_snapshot::proto::data_plane_message::Msg as D;
use fastwaf_snapshot::proto::{ControllerMessage, DataPlaneMessage, ObjectChunk};
use libfuzzer_sys::fuzz_target;
use prost::Message;

fn feed(r: &mut Reassembler, chunk: ObjectChunk) {
    if let Ok(Push::Complete(d, bytes)) = r.push(chunk) {
        assert_eq!(Digest::sha256(&bytes), d);
    }
}

fuzz_target!(|data: &[u8]| {
    let mut r = Reassembler::new();
    r.expect(Digest::sha256(b""), Expect::Exact(0));
    r.expect(Digest::sha256(b"{}"), Expect::Exact(2));
    r.expect(Digest::sha256(b"x"), Expect::AtMost(1 << 20));

    let mut rest = data;
    while !rest.is_empty() {
        let Ok(m) = ControllerMessage::decode_length_delimited(&mut rest) else {
            break;
        };
        match m.msg {
            Some(C::Offer(offer)) => {
                if let Ok(manifest) = Manifest::from_bytes(&offer.manifest_json) {
                    for o in &manifest.objects {
                        r.expect(o.digest, Expect::Exact(o.size));
                    }
                }
            }
            Some(C::Chunk(chunk)) => feed(&mut r, chunk),
            Some(C::Fetch(f)) => {
                for d in f.digests.iter().filter_map(|d| d.parse::<Digest>().ok()) {
                    r.expect(d, Expect::AtMost(1 << 20));
                }
            }
            Some(C::Hello(_) | C::Ping(_)) | None => {}
        }
    }

    if let Ok(m) = DataPlaneMessage::decode(data)
        && let Some(D::Chunk(chunk)) = m.msg
    {
        feed(&mut r, chunk);
    }
    let _ = Manifest::from_bytes(data);
});
