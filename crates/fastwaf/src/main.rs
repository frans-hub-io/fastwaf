//! `fastwaf` (Community).
//!
//! The binary uses mimalloc as its global allocator: the request path allocates many short-lived
//! buffers, and the static musl build would otherwise run on musl's allocator. With the
//! `heap-stats` feature it is wrapped in `fastwaf_heapstats::Counting`, whose live counters
//! the gateway proxy exports.

use std::process::ExitCode;

#[cfg(not(feature = "heap-stats"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(feature = "heap-stats")]
#[global_allocator]
static GLOBAL: fastwaf_heapstats::Counting = fastwaf_heapstats::Counting;

#[cfg(feature = "heap-stats")]
fn heap_stats() -> fastwaf_gw_proxy::metrics::HeapStats {
    let (live_bytes, live_allocations) = fastwaf_heapstats::live();
    fastwaf_gw_proxy::metrics::HeapStats {
        live_bytes,
        live_allocations,
    }
}

fn main() -> ExitCode {
    #[cfg(feature = "heap-stats")]
    fastwaf_gw_proxy::metrics::set_heap_probe(heap_stats);
    fastwaf::cli::main()
}
