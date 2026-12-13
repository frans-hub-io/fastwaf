//! `fastwaf` (Community).
//!
//! The binary uses mimalloc as its global allocator: the request path allocates many short-lived
//! buffers, and the static musl build would otherwise run on musl's allocator.

use std::process::ExitCode;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    fastwaf::cli::main()
}
