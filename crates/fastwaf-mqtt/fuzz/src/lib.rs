//! Support for the `fastwaf-mqtt` fuzz targets: a counting allocator (GW-8), read splits, and
//! the frame checks the targets assert (GW-4).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::BytesMut;
use fastwaf_mqtt::{Decoded, Decoder, Direction, Limits, Version};

/// Counts the bytes allocated (and grown by `realloc`) since the last [`reset`].
pub struct Counting;

static ALLOCATED: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATED.fetch_add(new_size.saturating_sub(layout.size()), Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Starts a new count.
pub fn reset() {
    ALLOCATED.store(0, Ordering::Relaxed);
}

/// Bytes allocated since [`reset`].
pub fn allocated() -> usize {
    ALLOCATED.load(Ordering::Relaxed)
}

/// GW-8: the per-frame allocation bound.
pub const FRAME_SLACK: usize = 4096;

/// Splits `data` into chunks whose sizes come from a small generator seeded by `seed`.
pub fn chunks(data: &[u8], seed: u8) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut state = u32::from(seed) | 1;
    let mut rest = data;
    while !rest.is_empty() {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let n = 1 + (state >> 16) as usize % 64;
        let n = n.min(rest.len());
        out.push(&rest[..n]);
        rest = &rest[n..];
    }
    out
}

/// Whether `b` is exactly one complete frame that a decoder in the given state accepts.
pub fn is_one_frame(b: &[u8], dir: Direction, v: Option<Version>, authenticated: bool) -> bool {
    let mut d = Decoder::new(dir, Limits::default());
    if let Some(v) = v {
        d.set_version(v);
    }
    if authenticated {
        d.set_authenticated();
    }
    let mut buf = BytesMut::from(b);
    matches!(d.decode(&mut buf), Ok(Decoded::Frame(_))) && buf.is_empty()
}

/// Whether `b` is one frame the gateway may write in `dir` for a session of version `v`:
/// CONNECT (client to broker) and CONNACK (broker to client) decode in the pre-auth state.
pub fn is_written_frame(b: &[u8], dir: Direction, v: Version) -> bool {
    match (dir, b.first().map(|x| x >> 4)) {
        (Direction::ClientToServer, Some(1)) => is_one_frame(b, dir, None, false),
        (Direction::ServerToClient, Some(2)) => is_one_frame(b, dir, Some(v), false),
        _ => is_one_frame(b, dir, Some(v), true),
    }
}
