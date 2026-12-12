//! Imports a spec file and prints the IR as pretty JSON plus the diagnostics and counters.
//!
//! `cargo run -p fastwaf-openapi --example import_spec -- <file> [max-document-bytes]`

use std::time::Instant;

use fastwaf_openapi::{ImportOptions, import};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: import_spec <file> [max-document-bytes] [--quiet]");
        std::process::exit(2);
    };
    let mut options = ImportOptions::new("cli");
    let mut quiet = false;
    for a in args {
        if a == "--quiet" {
            quiet = true;
        } else if let Ok(n) = a.parse() {
            options.limits.max_document_bytes = n;
        }
    }
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{path}: {e}");
            std::process::exit(2);
        }
    };
    let started = Instant::now();
    match import(&bytes, &options) {
        Ok(imported) => {
            let elapsed = started.elapsed();
            if !quiet {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&imported.spec).unwrap_or_default()
                );
            }
            for d in &imported.diagnostics {
                eprintln!("{d}");
            }
            eprintln!("{:?} in {elapsed:?}", imported.stats);
        }
        Err(e) => {
            for d in &e.diagnostics {
                eprintln!("{d}");
            }
            std::process::exit(1);
        }
    }
}
