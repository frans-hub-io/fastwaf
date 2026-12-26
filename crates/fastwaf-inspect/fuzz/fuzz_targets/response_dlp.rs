//! Response bodies through masking of card numbers, buffered and streamed: no panics, a masked
//! JSON body stays JSON, and masking a masked body changes nothing.

#![no_main]

use std::sync::{Arc, LazyLock};

use fastwaf_core::PluginRegistry;
use fastwaf_engine::CompiledPolicy;
use fastwaf_ir::plugins::{DlpActionIr, DlpDetectIr, DlpIr, DlpRuleIr, ids};
use fastwaf_ir::{ResponseBodyMode, ResponseIr};
use fastwaf_testkit::{Answer, object, policy, request, respond};
use libfuzzer_sys::fuzz_target;

fn waf(mode: ResponseBodyMode) -> Arc<CompiledPolicy> {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::response::register(&mut r);
    let ir = DlpIr {
        rules: vec![DlpRuleIr {
            name: "cards".into(),
            detect: DlpDetectIr::CardNumber,
            action: DlpActionIr::Mask { keep_last: 4 },
        }],
        leaks: None,
    };
    policy(&r, vec![object(ids::RESPONSE_DLP, &ir)], |p| {
        p.response = Some(ResponseIr::new(mode));
    })
}

static BUFFERED: LazyLock<Arc<CompiledPolicy>> = LazyLock::new(|| waf(ResponseBodyMode::Buffered));
static STREAMED: LazyLock<Arc<CompiledPolicy>> = LazyLock::new(|| waf(ResponseBodyMode::Streamed));

fn answer(policy: &Arc<CompiledPolicy>, media: &str, parts: &[&[u8]]) -> Answer {
    let (mut tx, _) = request(policy, "GET", "/", &[], None);
    respond(&mut tx, 200, &[("content-type", media)], parts)
}

fuzz_target!(|data: &[u8]| {
    let [selector, piece, body @ ..] = data else {
        return;
    };
    if body.is_empty() {
        return;
    }
    let media = ["application/json", "text/html", "text/plain"][usize::from(*selector) % 3];
    let first = answer(&BUFFERED, media, &[body]);
    if first.refused.is_none() {
        if media == "application/json" && serde_json::from_slice::<serde_json::Value>(body).is_ok()
        {
            serde_json::from_slice::<serde_json::Value>(&first.body).expect("still JSON");
        }
        if !first.body.is_empty() {
            let again = answer(&BUFFERED, media, &[&first.body]);
            assert_eq!(again.body, first.body, "masked twice");
        }
    }
    let parts: Vec<&[u8]> = body.chunks(usize::from(*piece) + 1).collect();
    let _ = answer(&STREAMED, media, &parts);
});
