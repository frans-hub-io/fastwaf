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
    let (tx, step) = request_of(policy, method, None);
    assert!(matches!(step, Step::Done(_)));
    tx
}

/// A request whose body of the type `body` follows.
fn request_of(
    policy: Arc<CompiledPolicy>,
    method: &str,
    body: Option<&str>,
) -> (Transaction, Step) {
    let mut tx = Transaction::new(
        policy,
        TxMeta {
            request_id: RequestId::generate(),
            adapter: AdapterKind::Embedded,
            gateway: GatewayKind::Fastwaf,
            started: Instant::now(),
        },
    );
    let mut h = vec![("host", "www.example.com")];
    h.extend(body.map(|kind| ("content-type", kind)));
    let h = headers(&h);
    let step = tx.on_request_headers(&RequestHead {
        method: method.as_bytes(),
        path_and_query: b"/",
        authority: b"www.example.com",
        scheme: b"https",
        headers: &h,
        client_ip: "203.0.113.5".parse().ok(),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: body.is_none(),
    });
    (tx, step)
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

/// Lines that compress about 60 to 1, behind text that does not compress.
fn growing(lines: usize) -> Vec<u8> {
    let mut x = 1_u64;
    let noise = std::iter::repeat_with(|| {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_"[(x >> 58) as usize]
    });
    let mut out: Vec<u8> = noise.take(200_000).collect();
    for i in 0..lines {
        let mark = if i == lines / 2 { "secret" } else { "public" };
        out.extend(format!("{{\"level\":\"info\",\"kind\":\"{mark}\",\"ok\":true}}\n").bytes());
    }
    out
}

fn coded(coding: &str, data: &[u8]) -> Vec<u8> {
    let level = flate2::Compression::best();
    match coding {
        "gzip" => {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), level);
            e.write_all(data).expect("gzip");
            e.finish().expect("gzip")
        }
        "deflate" => {
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), level);
            e.write_all(data).expect("deflate");
            e.finish().expect("deflate")
        }
        _ => {
            let mut out = Vec::new();
            let mut e = brotli::CompressorWriter::new(&mut out, 4096, 5, 18);
            e.write_all(data).expect("brotli");
            drop(e);
            out
        }
    }
}

#[test]
fn a_streamed_part_leaves_in_windows_however_far_it_expands() {
    let text = growing(200_000);
    let edited = String::from_utf8(text.clone())
        .expect("text")
        .replace("secret", "******");
    for coding in ["gzip", "deflate", "br"] {
        for size in [16 * 1024, usize::MAX] {
            let p = policy(|ir| {
                ir.response = Some(ResponseIr::new(ResponseBodyMode::Streamed));
                ir.timeouts.request_cpu_budget_ms = 20_000;
            });
            let mut tx = request(p, "GET");
            let (step, _) = respond(&mut tx, 200, &[TEXT, ("content-encoding", coding)]);
            assert!(matches!(step, Step::NeedBody));
            let body = coded(coding, &text);
            assert!(body.len() < text.len() / 20, "{coding}: {}", body.len());
            let mut out = Vec::new();
            let parts: Vec<&[u8]> = body.chunks(size.min(body.len())).collect();
            for (i, data) in parts.iter().enumerate() {
                let end = i + 1 == parts.len();
                let (mut step, mut c) = part(&mut tx, data, end, end);
                loop {
                    let piece = c.body.expect("rewritten");
                    assert!(piece.len() <= 64 * 1024 + 8, "{coding}: {}", piece.len());
                    out.extend_from_slice(&piece);
                    if !c.more {
                        break;
                    }
                    assert!(matches!(step, Step::NeedBody));
                    let left = data.len() as u64;
                    assert!(c.held < 600 * 1024 + 2 * left, "{coding}: {}", c.held);
                    (step, c) = part(&mut tx, b"", false, false);
                }
                assert_eq!(matches!(step, Step::Continue), end, "{coding}");
            }
            assert!(out == edited.as_bytes(), "{coding}: {} bytes", out.len());
        }
    }
}

#[test]
fn a_streamed_body_that_is_only_read_takes_one_call_a_part() {
    let p = policy(|ir| {
        ir.mode = Mode::Monitor;
        ir.response = Some(ResponseIr::new(ResponseBodyMode::Streamed));
        ir.timeouts.request_cpu_budget_ms = 20_000;
    });
    let mut tx = request(p, "GET");
    let (step, _) = respond(&mut tx, 200, &[TEXT, ("content-encoding", "gzip")]);
    assert!(matches!(step, Step::NeedBody));
    let mut text = growing(200_000);
    text.extend_from_slice(b"forbidden");
    let (step, c) = part(&mut tx, &gzip(&text), true, true);
    assert!(matches!(step, Step::Continue));
    assert!(c.is_empty() && !c.more);
    let v = tx.verdict().expect("verdict");
    assert_eq!(v.would_be, Some(Action::Block));
}

#[test]
fn the_pieces_of_a_part_share_its_cpu_budget() {
    let p = policy(|ir| {
        ir.response = Some(ResponseIr::new(ResponseBodyMode::Streamed));
        ir.timeouts.request_cpu_budget_ms = 20;
    });
    let mut tx = request(p, "GET");
    respond(&mut tx, 200, &[TEXT, ("content-encoding", "gzip")]);
    let body = gzip(&growing(2_000_000));
    let (mut step, mut c) = part(&mut tx, &body, true, true);
    while c.more {
        (step, c) = part(&mut tx, b"", false, false);
    }
    assert!(matches!(&step, Step::Done(v) if v.reason == Reason::BudgetExceeded));
}

#[test]
fn what_is_kept_of_a_request_body_is_known_and_freed() {
    let words = "some words ".repeat(30_000);
    let list = format!("[{}\"\"]", "\"ab\",".repeat(9_000));
    let nested = format!("{{\"note\":\"{words}");
    let form = format!("a=1&note={}", words.replace(' ', "+"));
    let part = "--b\r\ncontent-disposition: form-data; name=\"note\"\r\n\r\n";
    for (kind, text, end) in [
        ("application/x-www-form-urlencoded", form, ""),
        ("text/plain", words.clone(), ""),
        ("application/json", nested, "\"}"),
        ("application/json", list, ""),
        (
            "multipart/form-data; boundary=b",
            format!("{part}{words}"),
            "\r\n--b--\r\n",
        ),
    ] {
        let p = policy(|ir| {
            ir.body.mode = fastwaf_ir::BodyMode::Streamed;
            ir.timeouts.request_cpu_budget_ms = 20_000;
        });
        let (mut tx, step) = request_of(p, "POST", Some(kind));
        assert!(matches!(step, Step::NeedBody), "{kind}");
        assert!(tx.request_held() < 1024);
        for data in text.as_bytes().chunks(16 * 1024) {
            let step = tx.on_request_body(BodyChunk {
                data,
                end_of_stream: false,
                last_delivery: false,
            });
            assert!(matches!(step, Step::NeedBody), "{kind}");
        }
        assert!(tx.request_held() >= text.len() as u64, "{kind}");
        assert!(tx.request_held() < 2 << 20, "{kind}");
        let step = tx.on_request_body(BodyChunk {
            data: end.as_bytes(),
            end_of_stream: true,
            last_delivery: true,
        });
        assert!(matches!(step, Step::Done(_)), "{kind}");
        assert_eq!(tx.request_held(), 0);
        let names = tx.body_names(64, 128);
        respond(&mut tx, 200, &[TEXT]);
        assert_eq!(tx.body_names(64, 128), names, "{kind}");
    }
}

#[test]
fn a_large_part_without_a_coding_is_edited_in_one_answer() {
    let text = String::from_utf8(growing(20_000)).expect("text");
    let p = policy(|ir| {
        ir.response = Some(ResponseIr::new(ResponseBodyMode::Streamed));
        ir.timeouts.request_cpu_budget_ms = 20_000;
    });
    let mut tx = request(p, "GET");
    respond(&mut tx, 200, &[TEXT]);
    let (first, second) = text.split_at(text.find("secret").expect("secret") + 3);
    let (step, a) = part(&mut tx, first.as_bytes(), false, false);
    assert!(matches!(step, Step::NeedBody) && !a.more);
    let (step, b) = part(&mut tx, second.as_bytes(), true, true);
    assert!(matches!(step, Step::Continue) && !b.more);
    let out = [a.body.expect("body"), b.body.expect("body")].concat();
    assert!(out == text.replace("secret", "******").as_bytes());
}

#[test]
fn a_word_is_found_wherever_it_lies_in_a_buffered_body() {
    let p = policy(|ir| ir.timeouts.request_cpu_budget_ms = 20_000);
    for at in (32 * 1024 - 9..32 * 1024 + 9).chain(64 * 1024 - 9..64 * 1024 + 9) {
        let text = format!("{}secret{}", ".".repeat(at), "-".repeat(40_000));
        let mut tx = request(Arc::clone(&p), "GET");
        respond(&mut tx, 200, &[TEXT]);
        let (_, c) = part(&mut tx, text.as_bytes(), true, true);
        let want = text.replace("secret", "******");
        assert!(c.body.expect("edited") == want.as_bytes(), "{at}");
    }
}

#[test]
fn a_large_part_passes_whole_when_a_check_fails_open() {
    let text = format!("{}boom{}", "secret ".repeat(20_000), "-".repeat(100_000));
    for mode in [Mode::EnforceKnown, Mode::Monitor] {
        let p = policy(|ir| {
            ir.mode = mode;
            ir.failure_mode = FailureMode::FailOpen;
            ir.response = Some(ResponseIr::new(ResponseBodyMode::Streamed));
            ir.timeouts.request_cpu_budget_ms = 20_000;
        });
        let mut tx = request(p, "GET");
        respond(&mut tx, 200, &[TEXT]);
        let (step, c) = part(&mut tx, text.as_bytes(), true, true);
        assert!(matches!(step, Step::Continue), "{mode:?}");
        match c.body {
            Some(body) => {
                assert_eq!(mode, Mode::EnforceKnown);
                let body = String::from_utf8(body.to_vec()).expect("text");
                assert_eq!(body.replace("******", "secret"), text);
                assert!(body.starts_with("****** ******"));
            }
            None => assert_eq!(mode, Mode::Monitor),
        }
    }
}
