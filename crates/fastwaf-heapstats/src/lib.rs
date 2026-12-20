//! A counting wrapper around mimalloc for diagnostics (not in the default build).
//!
//! The `fastwaf` binary uses [`Counting`] as its global allocator when it is built with its
//! `heap-stats` feature. [`Counting`] forwards every call to mimalloc and keeps the bytes and
//! the number of allocations that are live; the gateway proxy exports them as
//! `fastwaf_gw_heap_live_bytes` and `fastwaf_gw_heap_live_allocations`, so a soak can tell
//! growth of live data (a leak, or state that is kept) from memory the allocator or the kernel
//! holds on to (resident memory growing while live bytes stay flat). Allocations made outside
//! the Rust global allocator (C libraries with their own `malloc`) are not counted.
//!
//! This is the only place in the binary with `unsafe` code; it lives in its own crate so the
//! other crates keep `unsafe_code = "forbid"`.

use std::alloc::{GlobalAlloc, Layout};
use std::sync::atomic::{AtomicU64, Ordering};

static LIVE_BYTES: AtomicU64 = AtomicU64::new(0);
static LIVE_ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

/// mimalloc with live byte and allocation counters.
#[derive(Debug, Default)]
pub struct Counting;

fn added(bytes: usize) {
    LIVE_BYTES.fetch_add(bytes as u64, Ordering::Relaxed);
    LIVE_ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
}

fn removed(bytes: usize) {
    LIVE_BYTES.fetch_sub(bytes as u64, Ordering::Relaxed);
    LIVE_ALLOCATIONS.fetch_sub(1, Ordering::Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { mimalloc::MiMalloc.alloc(layout) };
        if !p.is_null() {
            added(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { mimalloc::MiMalloc.dealloc(ptr, layout) };
        removed(layout.size());
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { mimalloc::MiMalloc.alloc_zeroed(layout) };
        if !p.is_null() {
            added(layout.size());
        }
        p
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { mimalloc::MiMalloc.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            if new_size >= layout.size() {
                LIVE_BYTES.fetch_add((new_size - layout.size()) as u64, Ordering::Relaxed);
            } else {
                LIVE_BYTES.fetch_sub((layout.size() - new_size) as u64, Ordering::Relaxed);
            }
        }
        p
    }
}

/// Live bytes and live allocations now.
pub fn live() -> (u64, u64) {
    (
        LIVE_BYTES.load(Ordering::Relaxed),
        LIVE_ALLOCATIONS.load(Ordering::Relaxed),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_alloc_realloc_and_free() {
        let layout = Layout::from_size_align(1000, 8).unwrap();
        let a = Counting;
        let before = live();
        unsafe {
            let p = a.alloc(layout);
            assert!(!p.is_null());
            let p = a.realloc(p, layout, 3000);
            assert!(!p.is_null());
            let grown = Layout::from_size_align(3000, 8).unwrap();
            let after_realloc = live();
            assert!(after_realloc.0 >= before.0 + 3000);
            a.dealloc(p, grown);
        }
        let z = Layout::from_size_align(64, 8).unwrap();
        unsafe {
            let p = a.alloc_zeroed(z);
            assert!(!p.is_null());
            assert_eq!(*p, 0);
            a.dealloc(p, z);
        }
        assert_eq!(live(), before);
    }
}
