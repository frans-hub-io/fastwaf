//! WebSocket messages through the engine.

use fastwaf_core::{Action, Message, MessageDirection, MessageKind, PluginRegistry, Reason};
use fastwaf_engine::{MessageInspection, MessageVerdict};
use fastwaf_ir::plugins::{WebSocketIr, ids};
use fastwaf_ir::{Mode, PolicyIr};
use fastwaf_testkit::{begin, object, policy};

fn open(ir: &WebSocketIr, tune: impl FnOnce(&mut PolicyIr)) -> MessageInspection {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::traffic::register(&mut r);
    let p = policy(&r, vec![object(ids::WEBSOCKET, ir)], tune);
    let (tx, _) = begin(&p, "GET", "/chat", &[("upgrade", "websocket")], true);
    tx.message_inspection().expect("inspected")
}

fn send(i: &mut MessageInspection, kind: MessageKind, data: &[u8]) -> MessageVerdict {
    i.message(&Message {
        direction: MessageDirection::ToBackend,
        kind,
        data,
    })
}

fn text(i: &mut MessageInspection, data: &str) -> MessageVerdict {
    send(i, MessageKind::Text, data.as_bytes())
}

const ATTACK: &str = "1' UNION SELECT password FROM users--";

#[test]
fn text_json_and_binary_are_scanned() {
    let mut i = open(&WebSocketIr::default(), |_| {});
    assert_eq!(text(&mut i, "hello").action, Action::Allow);
    let escaped = ATTACK
        .replace('\'', "\\u0027")
        .replace("UNION", "\\u0055NION");
    for m in [
        ATTACK.to_owned(),
        format!(r#"{{"q":["{escaped}"]}}"#),
        format!(r#"{{"q":"{escaped}","q":"x"}}"#),
        format!(r#"42/chat,["say","{escaped}"]"#),
    ] {
        let v = text(&mut i, &m);
        assert_eq!(
            (v.action, v.reason),
            (Action::Block, Reason::SignatureScore),
            "{m}"
        );
        assert_eq!(v.close_code(), 1008);
    }
    let v = send(
        &mut i,
        MessageKind::Binary,
        format!("\0\u{1}{ATTACK}").as_bytes(),
    );
    assert_eq!(v.action, Action::Block);
}

#[test]
fn limits_and_types() {
    let ir = WebSocketIr {
        max_message_bytes: 100,
        max_messages_per_second: 0,
        binary: false,
        to_client: false,
        require_json: true,
    };
    let mut i = open(&ir, |_| {});
    assert_eq!(text(&mut i, r#"{"a":1}"#).action, Action::Allow);
    assert_eq!(text(&mut i, "hello").detail, Some("websocket.json"));
    let v = send(&mut i, MessageKind::Text, b"\"\xff\"");
    assert_eq!((v.detail, v.close_code()), (Some("websocket.utf8"), 1007));
    let v = send(&mut i, MessageKind::Binary, b"\0");
    assert_eq!(v.detail, Some("websocket.binary"));
    let v = text(&mut i, &"a".repeat(101));
    assert_eq!((v.reason, v.close_code()), (Reason::BodyOversize, 1009));
    assert!(i.inspects(MessageDirection::ToBackend) && !i.inspects(MessageDirection::ToClient));
}

#[test]
fn the_client_has_a_message_rate() {
    let ir = WebSocketIr {
        max_messages_per_second: 3,
        ..WebSocketIr::default()
    };
    let mut i = open(&ir, |_| {});
    let refused = (0..6)
        .map(|_| text(&mut i, "hi"))
        .filter(|v| v.detail == Some("websocket.rate") && v.close_code() == 1013)
        .count();
    assert_eq!(refused, 3);
}

#[test]
fn monitor_mode_only_reports() {
    let mut i = open(&WebSocketIr::default(), |p| p.mode = Mode::Monitor);
    let v = text(&mut i, ATTACK);
    assert_eq!((v.action, v.would_be), (Action::Log, Some(Action::Block)));
    assert!(!v.findings.is_empty());
}

#[test]
fn escapes_do_not_hide_an_attack() {
    let mut i = open(&WebSocketIr::default(), |_| {});
    let escaped = ATTACK
        .replace('\'', "\\u0027")
        .replace("UNION", "\\u0055NION");
    for m in [
        format!(r#"{{"q":"{escaped}"}}"#),
        format!(r#"{{"q":"{escaped}","x":"\ud800"}}"#),
        format!(r#"{{"q":"{escaped}","x":1e999}}"#),
        format!("{}\"{escaped}\"{}", "[".repeat(200), "]".repeat(200)),
    ] {
        for kind in [MessageKind::Text, MessageKind::Binary] {
            let v = send(&mut i, kind, m.as_bytes());
            assert_eq!(v.reason, Reason::SignatureScore, "{kind:?} {m}");
        }
    }
}

#[test]
fn an_exclusion_covers_only_its_field_of_a_message() {
    let mut i = open(&WebSocketIr::default(), |p| {
        p.exclusions = vec![fastwaf_ir::ExclusionIr {
            name: "note".into(),
            comment: "free text".into(),
            rule_ids: vec![],
            tags: vec!["family/sqli".into()],
            operations: vec![],
            paths: vec![],
            fields: vec!["/body/message/note".into()],
        }];
    });
    let v = text(&mut i, &format!(r#"{{"note":"{ATTACK}","q":"x"}}"#));
    assert_ne!(v.action, Action::Block, "{:?}", v.findings);
    assert!(v.findings.iter().all(|f| f.excluded_by.is_some()));
    for m in [
        format!(r#"{{"note":"{ATTACK}","q":"{ATTACK}"}}"#),
        format!(r#"{{"q":"{ATTACK}","note":"{ATTACK}"}}"#),
    ] {
        assert_eq!(text(&mut i, &m).reason, Reason::SignatureScore, "{m}");
    }
}
