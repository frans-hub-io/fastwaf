//! WebSocket messages through the engine: no panics, and one session keeps working through a
//! sequence of messages in both directions.

#![no_main]

use std::sync::{Arc, LazyLock};

use fastwaf_core::{Message, MessageDirection, MessageKind, PluginRegistry};
use fastwaf_engine::CompiledPolicy;
use fastwaf_ir::plugins::{WebSocketIr, ids};
use fastwaf_testkit::{begin, object, policy};
use libfuzzer_sys::fuzz_target;

static POLICY: LazyLock<Arc<CompiledPolicy>> = LazyLock::new(|| {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::traffic::register(&mut r);
    let ir = WebSocketIr {
        max_message_bytes: 65_536,
        max_messages_per_second: 0,
        binary: true,
        to_client: true,
        require_json: false,
    };
    policy(&r, vec![object(ids::WEBSOCKET, &ir)], |_| {})
});

fuzz_target!(|data: &[u8]| {
    let (tx, _) = begin(&POLICY, "GET", "/chat", &[("upgrade", "websocket")], true);
    let mut session = tx.message_inspection().expect("inspected");
    for part in data.split(|b| *b == 0xff).take(16) {
        let Some((&selector, data)) = part.split_first() else {
            continue;
        };
        let _ = session.message(&Message {
            direction: if selector & 1 == 0 {
                MessageDirection::ToBackend
            } else {
                MessageDirection::ToClient
            },
            kind: if selector & 2 == 0 {
                MessageKind::Text
            } else {
                MessageKind::Binary
            },
            data,
        });
    }
});
