//! Response phases: delivery, edits and framing, content codings, the failure mode and what a
//! policy without a response processor does.

use std::io::Write;
use std::sync::Arc;
use std::time::Instant;

use fastwaf_core::{
    Action, AdapterKind, BodyChunk, CompileError, CompiledResponseProcessor, Feature, GatewayKind,
    HeaderList, InspectError, Mode, Phases, PluginContext, PluginRegistry, Reason, RequestHead,
    RequestId, ResponseChanges, ResponseHead, ResponseNeeds, ResponseOutput, ResponseProcessor,
    ResponseSession, Step, TxMeta, TxView,
};
use fastwaf_engine::{CompileLimits, CompiledPolicy, ObjectStore, Transaction, compile_policy};
use fastwaf_ir::{
    CanonicalJson, ExtensionIr, ExtensionRef, FailureMode, OversizeAction, PolicyIr,
    ResponseBodyMode, ResponseIr, RuleSet,
};

/// Replaces `secret` by `******`, refuses `forbidden`, fails on `boom`.
struct Words;
struct WordsSession;

impl ResponseProcessor for Words {
    fn id(&self) -> &'static str {
        "words"
    }
    fn feature(&self) -> Option<Feature> {
        None
    }
    fn compile(
        &self,
        _cx: &PluginContext<'_>,
    ) -> Result<Box<dyn CompiledResponseProcessor>, CompileError> {
        Ok(Box::new(Words))
    }
}

impl CompiledResponseProcessor for Words {
    fn needs(&self) -> ResponseNeeds {
        ResponseNeeds {
            body: true,
            edits: true,
        }
    }
    fn begin(&self) -> Box<dyn ResponseSession> {
        Box::new(WordsSession)
    }
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| i + from)
}

impl ResponseSession for WordsSession {
    fn on_headers(
        &mut self,
        head: &ResponseHead<'_>,
        _tx: &TxView<'_>,
        out: &mut ResponseOutput,
    ) -> Result<bool, InspectError> {
        if head.headers.first(b"x-forbidden").is_some() {
            out.deny(Reason::ResponseViolation, "words.header");
        }
        Ok(true)
    }
    fn on_body(
        &mut self,
        window: &[u8],
        end: bool,
        _tx: &TxView<'_>,
        out: &mut ResponseOutput,
    ) -> Result<(), InspectError> {
        if find(window, b"forbidden", 0).is_some() {
            out.deny(Reason::ResponseViolation, "words.forbidden");
        }
        if find(window, b"boom", 0).is_some() {
            return Err(InspectError::Internal);
        }
        let mut at = 0;
        while let Some(i) = find(window, b"secret", at) {
            assert!(out.replace(i..i + 6, &b"******"[..]));
            at = i + 6;
        }
        if !end {
            out.hold(8);
        }
        Ok(())
    }
}

fn policy(tune: impl FnOnce(&mut PolicyIr)) -> Arc<CompiledPolicy> {
    let mut objects = ObjectStore::new();
    let ext = ExtensionIr {
        plugin: "words".into(),
        version: 1,
        config: serde_json::json!({}),
    };
    let digest = ext.digest().expect("digest");
    objects.insert_extension(digest, ext);
    let rules = objects
        .add_rule_set(RuleSet {
            name: "none".into(),
            version: "1".into(),
            rules: Vec::new(),
        })
        .expect("rules");
    let mut ir = PolicyIr::with_defaults(rules);
    ir.mode = Mode::EnforceKnown;
    ir.extensions = vec![ExtensionRef {
        plugin: "words".into(),
        digest,
    }];
    ir.response = Some(ResponseIr::new(ResponseBodyMode::Buffered));
    tune(&mut ir);
    let mut registry = PluginRegistry::new();
    registry.response_processors.push(Arc::new(Words));
    compile_policy(&ir, &objects, &registry, &CompileLimits::default())
        .map(Arc::new)
        .expect("policy")
}

fn headers(pairs: &[(&str, &str)]) -> HeaderList {
    let mut h = HeaderList::new();
    for (k, v) in pairs {
        h.push(k.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    h
}

fn request(policy: Arc<CompiledPolicy>, method: &str) -> Transaction {
    let mut tx = Transaction::new(
        policy,
        TxMeta {
            request_id: RequestId::generate(),
            adapter: AdapterKind::Embedded,
            gateway: GatewayKind::Fastwaf,
            started: Instant::now(),
        },
    );
    let h = headers(&[("host", "www.example.com")]);
    let step = tx.on_request_headers(&RequestHead {
        method: method.as_bytes(),
        path_and_query: b"/",
        authority: b"www.example.com",
        scheme: b"https",
        headers: &h,
        client_ip: "203.0.113.5".parse().ok(),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: true,
    });
    assert!(matches!(step, Step::Done(_)));
    tx
}

fn respond(tx: &mut Transaction, status: u16, h: &[(&str, &str)]) -> (Step, ResponseChanges) {
    let h = headers(h);
    let step = tx.on_response_headers(&ResponseHead {
        status,
        headers: &h,
    });
    (step, tx.take_response_changes())
}

fn part(tx: &mut Transaction, data: &[u8], end: bool, last: bool) -> (Step, ResponseChanges) {
    let step = tx.on_response_body(BodyChunk {
        data,
        end_of_stream: end,
        last_delivery: last,
    });
    (step, tx.take_response_changes())
}

fn set(c: &ResponseChanges, name: &str) -> Option<String> {
    c.set_headers
        .iter()
        .find(|h| h.name.as_ref() == name.as_bytes())
        .map(|h| String::from_utf8_lossy(&h.value).into_owned())
}

const TEXT: (&str, &str) = ("content-type", "text/plain");

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).expect("gzip");
    e.finish().expect("gzip")
}

#[test]
fn a_buffered_edit_fixes_the_length_and_drops_the_coding() {
    let mut tx = request(policy(|_| {}), "GET");
    let body = gzip(b"a secret and a secret");
    let len = body.len().to_string();
    let (step, c) = respond(
        &mut tx,
        200,
        &[
            TEXT,
            ("content-encoding", "gzip"),
            ("content-length", &len),
            ("etag", "\"1\""),
        ],
    );
    assert!(matches!(step, Step::NeedBody));
    assert!(!c.streamed && c.is_empty());
    let (step, c) = part(&mut tx, &body, true, true);
    assert!(matches!(step, Step::Continue));
    assert_eq!(c.body.as_deref(), Some(&b"a ****** and a ******"[..]));
    assert_eq!(set(&c, "content-length").as_deref(), Some("21"));
    for name in ["content-encoding", "etag"] {
        assert!(c.remove_headers.iter().any(|h| h == name), "{name}");
    }
}

#[test]
fn an_unchanged_body_passes_as_sent() {
    let mut tx = request(policy(|_| {}), "GET");
    let (step, _) = respond(&mut tx, 200, &[TEXT, ("etag", "\"1\"")]);
    assert!(matches!(step, Step::NeedBody));
    let (step, c) = part(&mut tx, b"nothing here", true, true);
    assert!(matches!(step, Step::Continue));
    assert!(c.is_empty(), "{c:?}");
    assert_eq!(tx.verdict().map(|v| v.action), Some(Action::Allow));
}

#[test]
fn a_streamed_edit_finds_a_word_split_over_two_parts() {
    let p = policy(|ir| ir.response = Some(ResponseIr::new(ResponseBodyMode::Streamed)));
    let mut tx = request(p, "GET");
    let (step, c) = respond(&mut tx, 200, &[TEXT, ("content-length", "24")]);
    assert!(matches!(step, Step::NeedBody));
    assert!(c.streamed);
    assert!(c.remove_headers.iter().any(|h| h == "content-length"));
    let mut sent = Vec::new();
    for (data, end) in [
        (&b"before the sec"[..], false),
        (b"ret after", false),
        (b"", true),
    ] {
        let (step, c) = part(&mut tx, data, end, end);
        assert_eq!(matches!(step, Step::Continue), end);
        sent.extend_from_slice(&c.body.expect("rewritten part"));
    }
    assert_eq!(sent, b"before the ****** after");
}

#[test]
fn a_refusal_blocks_and_replaces_the_verdict() {
    let mut tx = request(policy(|_| {}), "GET");
    let (step, _) = respond(&mut tx, 200, &[TEXT]);
    assert!(matches!(step, Step::NeedBody));
    let (step, _) = part(&mut tx, b"forbidden", true, true);
    let Step::Done(v) = step else {
        panic!("no verdict")
    };
    assert_eq!(
        (v.action, v.reason),
        (Action::Block, Reason::ResponseViolation)
    );
    assert!(v.block.is_some());
    assert_eq!(tx.detail(), Some("words.forbidden"));
    assert!(tx.response_decided());
    let (step, _) = part(&mut tx, b"more", true, true);
    assert!(matches!(step, Step::Continue));

    let mut tx = request(policy(|_| {}), "GET");
    let (step, _) = respond(&mut tx, 200, &[TEXT, ("x-forbidden", "1")]);
    assert!(matches!(step, Step::Done(_)));
}

#[test]
fn monitor_mode_changes_nothing_and_logs() {
    for mode in [ResponseBodyMode::Buffered, ResponseBodyMode::Streamed] {
        let p = policy(|ir| {
            ir.mode = Mode::Monitor;
            ir.response = Some(ResponseIr::new(mode));
        });
        let mut tx = request(p, "GET");
        let (step, c) = respond(&mut tx, 200, &[TEXT]);
        assert!(matches!(step, Step::NeedBody));
        assert!(c.is_empty());
        let (step, c) = part(&mut tx, b"secret forbidden", true, true);
        assert!(matches!(step, Step::Continue));
        assert!(c.is_empty(), "{c:?}");
        let v = tx.verdict().expect("verdict");
        assert_eq!(
            (v.action, v.reason),
            (Action::Log, Reason::ResponseViolation)
        );
    }
}

#[test]
fn a_processor_failure_follows_the_failure_mode() {
    let run = |failure, mode| {
        let p = policy(|ir| {
            ir.failure_mode = failure;
            ir.response = Some(ResponseIr::new(mode));
        });
        let mut tx = request(p, "GET");
        respond(&mut tx, 200, &[TEXT]);
        part(&mut tx, b"boom", true, true)
    };
    let (step, _) = run(FailureMode::FailClosed, ResponseBodyMode::Buffered);
    assert!(matches!(step, Step::Done(v) if v.status == 503));
    let (step, c) = run(FailureMode::FailOpen, ResponseBodyMode::Buffered);
    assert!(matches!(step, Step::Continue) && c.body.is_none());
    let (step, c) = run(FailureMode::FailOpen, ResponseBodyMode::Streamed);
    assert!(matches!(step, Step::Continue));
    assert_eq!(c.body.as_deref(), Some(&b"boom"[..]));
}

#[test]
fn a_corrupt_coding_breaks_a_rewritten_stream_off_even_when_failing_open() {
    let p = policy(|ir| {
        ir.failure_mode = FailureMode::FailOpen;
        ir.response = Some(ResponseIr::new(ResponseBodyMode::Streamed));
    });
    let mut tx = request(p, "GET");
    let (step, _) = respond(&mut tx, 200, &[TEXT, ("content-encoding", "gzip")]);
    assert!(matches!(step, Step::NeedBody));
    let (step, _) = part(&mut tx, b"not gzip at all", false, false);
    assert!(
        matches!(step, Step::Done(v) if v.action == Action::Block),
        "corrupt"
    );
}

#[test]
fn a_long_body_follows_the_oversize_action() {
    let run = |action| {
        let p = policy(|ir| {
            let mut r = ResponseIr::new(ResponseBodyMode::Buffered);
            r.max_body_bytes = 1024;
            r.oversize_action = action;
            ir.response = Some(r);
        });
        let mut tx = request(p, "GET");
        respond(&mut tx, 200, &[TEXT]);
        let mut body = b"secret ".to_vec();
        body.resize(2000, b'x');
        part(&mut tx, &body, false, true)
    };
    let (step, _) = run(OversizeAction::Block);
    assert!(matches!(step, Step::Done(v) if v.reason == Reason::BodyOversize));
    let (step, c) = run(OversizeAction::AllowUninspected);
    assert!(matches!(step, Step::Continue));
    assert!(c.body.expect("edited start").starts_with(b"****** xxx"));
    assert!(c.remove_headers.iter().any(|h| h == "content-length"));
}

#[test]
fn responses_without_an_inspected_body_end_at_the_head() {
    for (method, status, media) in [
        ("HEAD", 200, "text/plain"),
        ("GET", 304, "text/plain"),
        ("GET", 200, "image/png"),
    ] {
        let mut tx = request(policy(|_| {}), method);
        let (step, c) = respond(&mut tx, status, &[("content-type", media)]);
        assert!(matches!(step, Step::Continue), "{method} {status} {media}");
        assert!(c.is_empty());
    }
}

#[test]
fn a_policy_without_a_processor_wants_no_response() {
    let p = policy(|ir| {
        ir.extensions.clear();
        ir.response = None;
    });
    assert!(!p.needs.response_headers && !p.needs.response_body && !p.keep_head);
    let mut tx = request(p, "GET");
    assert!(!tx.wants_response());
    let (step, c) = respond(&mut tx, 200, &[TEXT]);
    assert!(matches!(step, Step::Continue) && c.is_empty());
}

#[test]
fn a_body_processor_needs_an_explicit_delivery() {
    let mut objects = ObjectStore::new();
    let ext = ExtensionIr {
        plugin: "words".into(),
        version: 1,
        config: serde_json::json!({}),
    };
    let digest = ext.digest().expect("digest");
    objects.insert_extension(digest, ext);
    let rules = objects
        .add_rule_set(RuleSet {
            name: "none".into(),
            version: "1".into(),
            rules: Vec::new(),
        })
        .expect("rules");
    let mut ir = PolicyIr::with_defaults(rules);
    ir.extensions = vec![ExtensionRef {
        plugin: "words".into(),
        digest,
    }];
    let mut registry = PluginRegistry::new();
    registry.response_processors.push(Arc::new(Words));
    assert!(compile_policy(&ir, &objects, &registry, &CompileLimits::default()).is_err());
}
