//! Pages through the script scanner: no panics, the page stays as it is, how it is cut into
//! parts changes nothing, and a script after it is always found or hidden only in a script that
//! is reported itself.

#![no_main]

use std::sync::{Arc, LazyLock};

use fastwaf_core::PluginRegistry;
use fastwaf_engine::CompiledPolicy;
use fastwaf_ir::plugins::{PageScriptsIr, ids};
use fastwaf_ir::{ResponseBodyMode, ResponseIr};
use fastwaf_testkit::{object, policy, request, respond};
use libfuzzer_sys::fuzz_target;

static WAF: LazyLock<Arc<CompiledPolicy>> = LazyLock::new(|| {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::response::register(&mut r);
    let ir = PageScriptsIr {
        pages: vec!["/".into()],
        ..PageScriptsIr::default()
    };
    policy(&r, vec![object(ids::PAGE_SCRIPTS, &ir)], |p| {
        p.response = Some(ResponseIr::new(ResponseBodyMode::Streamed));
    })
});

fn found(parts: &[&[u8]]) -> Vec<String> {
    let (mut tx, _) = request(&WAF, "GET", "/", &[], None);
    let a = respond(&mut tx, 200, &[("content-type", "text/html")], parts);
    assert_eq!(a.body, parts.concat(), "the page changed");
    let fields = tx.findings().iter().filter_map(|f| f.field.clone());
    fields.collect()
}

fuzz_target!(|data: &[u8]| {
    let [piece, page @ ..] = data else {
        return;
    };
    let mut page = page.to_vec();
    page.extend_from_slice(b"<script src=//evil.example/x.js></script>");
    let whole = found(&[&page]);
    assert!(!whole.is_empty(), "the script is hidden");
    let parts: Vec<&[u8]> = page.chunks(usize::from(*piece) + 1).collect();
    assert_eq!(whole, found(&parts));
});
