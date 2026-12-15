//! Fuzzes the CRS transpiler end to end on one rule file: no panics.

#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;

use fastwaf_crs::translate::Transpiler;
use libfuzzer_sys::fuzz_target;

fn dir() -> &'static PathBuf {
    static D: OnceLock<PathBuf> = OnceLock::new();
    D.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("fastwaf-crs-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(&d).expect("create work dir");
        d
    })
}

fuzz_target!(|data: &[u8]| {
    let d = dir();
    let file = d.join("REQUEST-942-FUZZ.conf");
    if std::fs::write(&file, data).is_err() {
        return;
    }
    let _ = Transpiler::new(d).run();
});
