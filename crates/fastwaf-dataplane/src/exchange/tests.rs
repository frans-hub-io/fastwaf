use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fastwaf_core::{
    Action, AdapterKind, AuditBindingKind, BindingKey, BindingResolution, BodyChunk, Findings,
    GatewayKind, HeaderList, Mode, PendingOutcome, Phases, Reason, RequestHead, RequestId,
    ResponseHead, RouteKind, Step, StreamEnd, TxSummary,
};
use fastwaf_ir::{FailureMode, UnmappedAction};

use super::*;
use crate::config::{DataPlaneConfig, NoSnapshotAction};
use crate::mapping::Resolved;
use crate::testutil::{shared, snapshot_tuned, snapshot_with};

#[derive(Clone, Copy)]
enum Behaviour {
    PanicHeaders,
    SlowBody(Duration),
    NeedBody,
    /// Waits this long for a scan after the body.
    Scan(Duration),
}

struct FakeTx {
    behaviour: Behaviour,
    finished: Arc<AtomicUsize>,
    findings: Findings,
    limited: Vec<String>,
}

impl Phases for FakeTx {
    fn on_request_headers(&mut self, _head: &RequestHead<'_>) -> Step {
        match self.behaviour {
            Behaviour::PanicHeaders => panic!("engine bug"),
            _ => Step::NeedBody,
        }
    }
    fn on_request_body(&mut self, _chunk: BodyChunk<'_>) -> Step {
        if let Behaviour::SlowBody(d) = self.behaviour {
            std::thread::sleep(d);
        }
        if let Behaviour::Scan(d) = self.behaviour {
            return Step::Pending(fastwaf_core::Pending {
                work: Box::pin(async move {
                    tokio::time::sleep(d).await;
                    PendingOutcome::Guard(fastwaf_core::GuardDecision::Pass)
                }),
                deadline: far(),
                extends: true,
            });
        }
        Step::Done(Verdict::allow())
    }
    fn on_request_trailers(&mut self, _t: &HeaderList) -> Step {
        if let Behaviour::Scan(_) = self.behaviour {
            return Step::Pending(fastwaf_core::Pending {
                work: Box::pin(async { PendingOutcome::Guard(fastwaf_core::GuardDecision::Pass) }),
                deadline: far(),
                extends: true,
            });
        }
        Step::Continue
    }
    fn on_response_headers(&mut self, _h: &ResponseHead<'_>) -> Step {
        Step::Continue
    }
    fn on_response_body(&mut self, _c: BodyChunk<'_>) -> Step {
        Step::Continue
    }
    fn on_response_trailers(&mut self, _t: &HeaderList) -> Step {
        Step::Continue
    }
    fn resume(&mut self, o: PendingOutcome) -> Step {
        if matches!(o, PendingOutcome::Guard(_)) {
            return Step::Done(Verdict::allow());
        }
        Step::Continue
    }
    fn finish(self: Box<Self>, end: StreamEnd) -> TxSummary {
        self.finished.fetch_add(1, Ordering::SeqCst);
        TxSummary {
            request_id: RequestId::generate(),
            policy: None,
            action: Action::Allow,
            enforcement: Enforcement::Enforced,
            reason: Reason::Allowed,
            score: 0,
            duration: Duration::ZERO,
            end,
        }
    }
}

impl Inspect for FakeTx {
    fn findings(&self) -> &Findings {
        &self.findings
    }
    fn operation_id(&self) -> Option<&str> {
        None
    }
    fn canonical_path(&self) -> Option<&str> {
        Some("/fake")
    }
    fn query_names(&self) -> Vec<String> {
        Vec::new()
    }
    fn mode(&self) -> Mode {
        Mode::EnforceKnown
    }
    fn detail(&self) -> Option<&'static str> {
        None
    }
    fn backtrack_limited_rules(&self) -> Vec<String> {
        self.limited.clone()
    }
}

fn far() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn head<'a>(headers: &'a HeaderList, path: &'a [u8], eos: bool) -> RequestHead<'a> {
    RequestHead {
        method: b"GET",
        path_and_query: path,
        authority: b"www.example.com",
        scheme: b"http",
        headers,
        client_ip: Some("203.0.113.9".parse().expect("ip")),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: eos,
    }
}

fn fake(
    behaviour: Behaviour,
    failure: FailureMode,
) -> (Exchange, Arc<AtomicUsize>, Arc<crate::testutil::Capture>) {
    let (snap, p) = snapshot_with(UnmappedAction::Baseline, failure);
    let policy = snap.policy(&p.policy).cloned();
    let (shared, capture) = shared(DataPlaneConfig::default(), Some(snap));
    let snapshot = shared.snapshot();
    let finished = Arc::new(AtomicUsize::new(0));
    let ex = Exchange::with_phases(
        shared,
        AdapterKind::ExtProc,
        GatewayKind::EnvoyGateway,
        RequestId::generate(),
        snapshot,
        policy,
        Box::new(FakeTx {
            behaviour,
            finished: Arc::clone(&finished),
            findings: Findings::new(),
            limited: Vec::new(),
        }),
        Facts::default(),
    );
    (ex, finished, capture)
}

#[tokio::test]
async fn panic_fails_closed_and_is_counted() {
    let (mut ex, finished, capture) = fake(Behaviour::PanicHeaders, FailureMode::FailClosed);
    let h = HeaderList::new();
    let Step::Done(v) = ex.headers(&head(&h, b"/", true), far()).await else {
        panic!("expected a verdict");
    };
    assert_eq!(v.action, Action::Block);
    assert_eq!(v.status, 503);
    assert_eq!(v.reason, Reason::InternalError);
    let shared = Arc::clone(&ex.shared);
    ex.finish(StreamEnd::Completed);
    assert_eq!(
        finished.load(Ordering::SeqCst),
        0,
        "a panicked transaction is dropped"
    );
    let events = capture.wait(1).await;
    assert_eq!(events[0].decision.reason, Reason::InternalError);
    assert!(
        shared
            .metrics
            .encode()
            .contains("fastwaf_internal_errors_total{kind=\"panic\"} 1")
    );
}

#[tokio::test]
async fn panic_fails_open_when_the_policy_says_so() {
    let (mut ex, _, _) = fake(Behaviour::PanicHeaders, FailureMode::FailOpen);
    let h = HeaderList::new();
    let Step::Done(v) = ex.headers(&head(&h, b"/", true), far()).await else {
        panic!("expected a verdict");
    };
    assert_eq!(v.action, Action::Log);
    assert!(v.block.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_deadline_applies_the_failure_mode_and_finishes_in_background() {
    let (mut ex, finished, capture) = fake(
        Behaviour::SlowBody(Duration::from_millis(300)),
        FailureMode::FailClosed,
    );
    let h = HeaderList::new();
    assert!(matches!(
        ex.headers(&head(&h, b"/", false), far()).await,
        Step::NeedBody
    ));
    let started = Instant::now();
    let step = ex
        .body(
            vec![b'a'; 128 * 1024],
            true,
            true,
            Instant::now() + Duration::from_millis(30),
        )
        .await;
    assert!(
        started.elapsed() < Duration::from_millis(250),
        "answered before the slow call ended"
    );
    let Step::Done(v) = step else {
        panic!("expected a verdict");
    };
    assert_eq!(
        v.reason,
        Reason::BudgetExceeded,
        "a 30 ms window cannot hold the 50 ms CPU budget"
    );
    assert_eq!(v.status, 503);
    let shared = Arc::clone(&ex.shared);
    ex.finish(StreamEnd::Completed);
    let events = capture.wait(1).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision.reason, Reason::BudgetExceeded);
    let text = shared.metrics.encode();
    assert!(
        text.contains("fastwaf_internal_errors_total{kind=\"budget\"} 1"),
        "{text}"
    );
    assert!(!text.contains("fastwaf_shed_total{"), "{text}");
    assert_eq!(
        finished.load(Ordering::SeqCst),
        1,
        "finish runs exactly once"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backtrack_limit_hits_are_counted_and_noted_without_failing() {
    let (snap, p) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let policy = snap.policy(&p.policy).cloned();
    let mut cfg = DataPlaneConfig::default();
    cfg.test_mode.enabled = true;
    let (shared, capture) = shared(cfg, Some(snap));
    let snapshot = shared.snapshot();
    let mut ex = Exchange::with_phases(
        Arc::clone(&shared),
        AdapterKind::ExtProc,
        GatewayKind::EnvoyGateway,
        RequestId::generate(),
        snapshot,
        policy,
        Box::new(FakeTx {
            behaviour: Behaviour::NeedBody,
            finished: Arc::new(AtomicUsize::new(0)),
            findings: Findings::new(),
            limited: vec!["941310".to_owned()],
        }),
        Facts::default(),
    );
    let h = HeaderList::new();
    assert!(matches!(
        ex.headers(&head(&h, b"/", false), far()).await,
        Step::NeedBody
    ));
    let step = ex
        .body(
            b"x".to_vec(),
            true,
            true,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
    assert!(matches!(step, Step::Done(ref v) if v.action == Action::Allow));
    ex.finish(StreamEnd::Completed);
    let ev = capture.wait(1).await.remove(0);
    assert_eq!(ev.decision.reason, Reason::Allowed);
    assert_eq!(ev.notes, vec![AuditNote::backtrack_limit("941310")]);
    let line = crate::audit::audit_line(&ev, std::time::SystemTime::now()).expect("line");
    assert!(line.contains("\"ruleId\":\"941310\""), "{line}");
    assert!(!line.contains("\"rule\":\"941310\""), "{line}");
    let text = shared.metrics.encode();
    assert!(
        text.contains("fastwaf_rule_backtrack_limit_total{rule=\"941310\"} 1"),
        "{text}"
    );
    assert!(
        !text.contains("fastwaf_failure_mode_applied_total{"),
        "{text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_body_within_deadline_continues() {
    let (mut ex, finished, _) = fake(Behaviour::NeedBody, FailureMode::FailClosed);
    let h = HeaderList::new();
    assert!(matches!(
        ex.headers(&head(&h, b"/", false), far()).await,
        Step::NeedBody
    ));
    let step = ex
        .body(
            vec![b'a'; 128 * 1024],
            true,
            true,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
    assert!(matches!(step, Step::Done(ref v) if v.action == Action::Allow));
    ex.finish(StreamEnd::Completed);
    assert_eq!(finished.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn no_snapshot_gateway_leaves_ext_proc_and_ext_authz_to_the_gateway() {
    for adapter in [AdapterKind::ExtProc, AdapterKind::ExtAuthz] {
        let (shared, capture) = shared(DataPlaneConfig::default(), None);
        let ex = Exchange::begin(
            Arc::clone(&shared),
            adapter,
            None,
            None,
            RequestId::generate(),
            Facts::default(),
        );
        assert!(ex.gateway_decides());
        let v = ex.verdict().cloned().expect("decided at once");
        assert_eq!((v.action, v.reason), (Action::Log, Reason::NoSnapshot));
        assert!(v.block.is_none());
        ex.finish(StreamEnd::Completed);
        let ev = capture.wait(1).await.remove(0);
        assert_eq!(ev.notes, vec![AuditNote::gateway_fail_mode()]);
        assert_eq!(ev.decision.status, None);
        assert!(shared.metrics.encode().contains(
            "fastwaf_failure_mode_applied_total{policy=\"unmapped\",failure_mode=\"gateway\",reason=\"no_snapshot\"} 1"
        ));
    }
}

#[tokio::test]
async fn no_snapshot_action() {
    for (action, want) in [
        (NoSnapshotAction::Gateway, Action::Block),
        (NoSnapshotAction::FailClosed, Action::Block),
        (NoSnapshotAction::Allow, Action::Log),
    ] {
        let mut cfg = DataPlaneConfig::default();
        cfg.snapshot.no_snapshot_action = action;
        let (shared, capture) = shared(cfg, None);
        let mut ex = Exchange::begin(
            Arc::clone(&shared),
            AdapterKind::ForwardAuth,
            None,
            None,
            RequestId::generate(),
            Facts::default(),
        );
        let h = HeaderList::new();
        let Step::Done(v) = ex.headers(&head(&h, b"/", true), far()).await else {
            panic!("expected a verdict");
        };
        assert_eq!(v.action, want);
        assert_eq!(v.reason, Reason::NoSnapshot);
        if want == Action::Block {
            assert_eq!(v.status, 503);
        }
        assert_eq!(ex.gateway_decides(), action == NoSnapshotAction::Gateway);
        ex.finish(StreamEnd::Completed);
        let ev = capture.wait(1).await.remove(0);
        assert_eq!(ev.decision.reason, Reason::NoSnapshot);
        let text = shared.metrics.encode();
        assert!(text.contains("fastwaf_internal_errors_total{kind=\"no_snapshot\"} 1"));
        let mode = match action {
            NoSnapshotAction::Gateway => "gateway",
            _ => "failClosed",
        };
        assert!(
            text.contains(&format!(
                "fastwaf_failure_mode_applied_total{{policy=\"unmapped\",failure_mode=\"{mode}\",reason=\"no_snapshot\"}} 1"
            )),
            "{text}"
        );
    }
}

#[tokio::test]
async fn engine_block_produces_a_contract_audit_event() {
    let (snap, p) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let (shared, capture) = shared(DataPlaneConfig::default(), Some(snap));
    let snapshot = shared.snapshot();
    let resolved = Resolved {
        resolution: BindingResolution::Bound {
            key: BindingKey::Route {
                kind: RouteKind::HttpRoute,
                namespace: "demo".into(),
                name: "orders".into(),
                rule: None,
            },
            policy: p.policy,
        },
        gateway: GatewayKind::EnvoyGateway,
        forward_source: None,
        glue_kind: None,
        error: None,
        named: Some(BindingKey::Route {
            kind: RouteKind::HttpRoute,
            namespace: "demo".into(),
            name: "orders".into(),
            rule: Some(0),
        }),
        route_kind: None,
        gateway_ref: None,
    };
    let rid = RequestId::parse(b"4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18").expect("id");
    let mut headers = HeaderList::new();
    headers.push(
        "traceparent",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    );
    headers.push("content-type", "application/json; charset=utf-8");
    let path: &[u8] = b"/api/../api/orders?q=1%27%20or%201%3D1--&dryRun=1";
    let mut h = head(&headers, path, true);
    h.trace_parent = headers.first(b"traceparent");
    h.gateway_request_id = Some(rid.as_str().as_bytes());
    let facts = Facts::from_head(&h, false);
    let mut ex = Exchange::begin(
        Arc::clone(&shared),
        AdapterKind::ExtProc,
        snapshot,
        Some(&resolved),
        rid.clone(),
        facts,
    );
    let Step::Done(v) = ex.headers(&h, far()).await else {
        panic!("expected a verdict");
    };
    assert_eq!(v.action, Action::Block);
    assert_eq!(v.status, 403);
    ex.finish(StreamEnd::Completed);
    let ev = capture.wait(1).await.remove(0);
    assert_eq!(ev.request_id, rid);
    assert_eq!(ev.binding.kind, AuditBindingKind::Route);
    assert_eq!(
        ev.binding.reference.as_deref(),
        Some("httproute/demo/orders/rule/0")
    );
    assert_eq!(
        ev.trace_id.as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    assert_eq!(ev.request.path, "/api/orders");
    assert_eq!(
        ev.request.query_names,
        vec!["q".to_owned(), "dryRun".to_owned()]
    );
    assert_eq!(ev.request.content_type.as_deref(), Some("application/json"));
    let policy = ev.policy.as_ref().expect("policy");
    assert_eq!(policy.name, "demo/orders-api");
    assert_eq!(policy.snapshot.epoch, 1);
    let line = crate::audit::audit_line(&ev, std::time::SystemTime::now()).expect("line");
    assert!(line.contains("\"target\":\"audit\""));
    assert!(
        !line.contains("1=1") && !line.contains("%27"),
        "no values in the audit line"
    );
    assert!(!line.contains("x-crs-test"));
    let mut marked = ev.clone();
    marked.ftw_marker = Some("5a1c7e10-3b2d-4c8e-9f01-a2b3c4d5e6f7".into());
    let line = crate::audit::audit_line(&marked, std::time::SystemTime::now()).expect("line");
    assert!(
        line.contains("\"x-crs-test\":\"5a1c7e10-3b2d-4c8e-9f01-a2b3c4d5e6f7\""),
        "go-ftw reads the marker by header name: {line}"
    );
    assert!(line.contains("\"ftwMarker\":\"5a1c7e10-3b2d-4c8e-9f01-a2b3c4d5e6f7\""));
    let text = shared.metrics.encode();
    assert!(text.contains("fastwaf_requests_total{adapter=\"ext_proc\",gateway=\"envoy-gateway\",policy=\"demo/orders-api\",action=\"block\",reason=\"signature_score\",enforcement=\"enforced\"} 1"), "{text}");
    assert!(text.contains("fastwaf_rule_hits_total{rule=\"fw-100\""));
}

#[tokio::test]
async fn allows_are_not_audited_unless_sampled() {
    let (snap, _) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let (shared, capture) = shared(DataPlaneConfig::default(), Some(snap));
    let snapshot = shared.snapshot();
    let resolved = Resolved {
        resolution: BindingResolution::Unmapped {
            reason: fastwaf_core::UnmappedReason::NotBound,
        },
        gateway: GatewayKind::EnvoyGateway,
        forward_source: None,
        glue_kind: None,
        error: None,
        named: None,
        route_kind: None,
        gateway_ref: None,
    };
    let h = HeaderList::new();
    let hd = head(&h, b"/hello?x=world", true);
    let mut ex = Exchange::begin(
        Arc::clone(&shared),
        AdapterKind::ExtProc,
        snapshot,
        Some(&resolved),
        RequestId::generate(),
        Facts::from_head(&hd, false),
    );
    let Step::Done(v) = ex.headers(&hd, far()).await else {
        panic!("verdict");
    };
    assert_eq!(v.action, Action::Allow);
    ex.finish(StreamEnd::Completed);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(capture.events().is_empty());
    assert_eq!(
        capture.1.lock().unwrap().clone(),
        vec![(Action::Allow, Reason::Allowed, false)],
        "exporters observe every decision, unlogged allows included"
    );
    assert!(
        shared
            .metrics
            .encode()
            .contains("policy=\"unmapped\",action=\"allow\"")
    );
}

#[test]
fn allow_sampling_bounds() {
    let id = RequestId::generate();
    assert!(!sampled(&id, 0));
    assert!(sampled(&id, 1000));
    let hits = (0..2000)
        .filter(|_| sampled(&RequestId::generate(), 500))
        .count();
    assert!((700..1300).contains(&hits), "{hits}");
}

fn evaluation_cfg(
    max_concurrent: usize,
    max_queued: usize,
    queue_timeout_millis: u64,
) -> DataPlaneConfig {
    let mut cfg = DataPlaneConfig::default();
    cfg.evaluation.max_concurrent = max_concurrent;
    cfg.evaluation.max_queued = max_queued;
    cfg.evaluation.queue_timeout_millis = queue_timeout_millis;
    cfg
}

fn fake_on(
    shared: &Arc<Shared>,
    policy: Option<Arc<CompiledPolicy>>,
    behaviour: Behaviour,
) -> Exchange {
    Exchange::with_phases(
        Arc::clone(shared),
        AdapterKind::ExtProc,
        GatewayKind::EnvoyGateway,
        RequestId::generate(),
        shared.snapshot(),
        policy,
        Box::new(FakeTx {
            behaviour,
            finished: Arc::new(AtomicUsize::new(0)),
            findings: Findings::new(),
            limited: Vec::new(),
        }),
        Facts::default(),
    )
}

async fn until_metric(shared: &Shared, line: &str) {
    let start = Instant::now();
    while !shared.metrics.encode().contains(line) {
        assert!(start.elapsed() < Duration::from_secs(5), "never saw {line}");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contended_evaluations_queue_for_a_slot_instead_of_failing() {
    let (snap, p) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let policy = snap.policy(&p.policy).cloned();
    let mut cfg = evaluation_cfg(1, 16, 5_000);
    cfg.test_mode.enabled = true;
    let (shared, capture) = shared(cfg, Some(snap));
    assert!(shared.metrics.encode().contains("fastwaf_eval_slots 1"));
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let mut ex = fake_on(
            &shared,
            policy.clone(),
            Behaviour::SlowBody(Duration::from_millis(25)),
        );
        tasks.push(tokio::spawn(async move {
            let h = HeaderList::new();
            assert!(matches!(
                ex.headers(&head(&h, b"/", false), far()).await,
                Step::NeedBody
            ));
            let step = ex.body(vec![b'a'; 128 * 1024], true, true, far()).await;
            ex.finish(StreamEnd::Completed);
            step
        }));
    }
    for t in tasks {
        let step = t.await.expect("join");
        assert!(matches!(step, Step::Done(ref v) if v.action == Action::Allow));
    }
    assert!(
        started.elapsed() >= Duration::from_millis(140),
        "one slot runs the six 25 ms evaluations one after another"
    );
    let events = capture.wait(6).await;
    assert_eq!(events.len(), 6);
    assert!(events.iter().all(|e| e.decision.reason == Reason::Allowed));
    let text = shared.metrics.encode();
    assert!(text.contains("fastwaf_eval_in_flight 0"), "{text}");
    assert!(text.contains("fastwaf_eval_queued 0"), "{text}");
    assert!(!text.contains("fastwaf_eval_rejected_total{"), "{text}");
    assert!(
        !text.contains("fastwaf_eval_queue_wait_seconds_count 0"),
        "{text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_queue_and_queue_timeout_give_overloaded() {
    for failure in [FailureMode::FailClosed, FailureMode::FailOpen] {
        let (snap, p) = snapshot_with(UnmappedAction::Baseline, failure);
        let policy = snap.policy(&p.policy).cloned();
        let (shared, capture) = shared(evaluation_cfg(1, 1, 50), Some(snap));
        let h = HeaderList::new();
        let mut exs: Vec<Exchange> = Vec::new();
        for b in [
            Behaviour::SlowBody(Duration::from_millis(300)),
            Behaviour::NeedBody,
            Behaviour::NeedBody,
        ] {
            let mut ex = fake_on(&shared, policy.clone(), b);
            assert!(matches!(
                ex.headers(&head(&h, b"/", false), far()).await,
                Step::NeedBody
            ));
            exs.push(ex);
        }
        let mut c = exs.pop().expect("c");
        let mut b = exs.pop().expect("b");
        let mut a = exs.pop().expect("a");
        let holder = tokio::spawn(async move {
            let step = a.body(vec![b'a'; 128 * 1024], true, true, far()).await;
            a.finish(StreamEnd::Completed);
            step
        });
        until_metric(&shared, "fastwaf_eval_in_flight 1").await;
        let waiter = tokio::spawn(async move {
            let started = Instant::now();
            let step = b.body(b"x".to_vec(), true, true, far()).await;
            b.finish(StreamEnd::Completed);
            (step, started.elapsed())
        });
        until_metric(&shared, "fastwaf_eval_queued 1").await;
        let started = Instant::now();
        let full = c.body(b"x".to_vec(), true, true, far()).await;
        assert!(
            started.elapsed() < Duration::from_millis(40),
            "refused at once"
        );
        c.finish(StreamEnd::Completed);
        let (timed_out, waited) = waiter.await.expect("join");
        assert!(waited >= Duration::from_millis(45), "{waited:?}");
        assert!(waited < Duration::from_millis(250), "{waited:?}");
        for step in [full, timed_out] {
            let Step::Done(v) = step else {
                panic!("expected a verdict");
            };
            assert_eq!(v.reason, Reason::Overloaded);
            match failure {
                FailureMode::FailClosed => {
                    assert_eq!((v.action, v.status), (Action::Block, 503));
                }
                FailureMode::FailOpen => assert_eq!(v.action, Action::Log),
            }
        }
        let held = holder.await.expect("join");
        assert!(matches!(held, Step::Done(ref v) if v.action == Action::Allow));
        let events = capture.wait(2).await;
        assert_eq!(
            events
                .iter()
                .filter(|e| e.decision.reason == Reason::Overloaded)
                .count(),
            2
        );
        let text = shared.metrics.encode();
        for line in [
            "fastwaf_eval_rejected_total{cause=\"queue_full\"} 1",
            "fastwaf_eval_rejected_total{cause=\"queue_timeout\"} 1",
            "fastwaf_shed_total{adapter=\"ext_proc\"} 2",
            "fastwaf_eval_queue_wait_seconds_count 1",
            "fastwaf_eval_in_flight 0",
            "fastwaf_eval_queued 0",
            "reason=\"overloaded\"",
        ] {
            assert!(text.contains(line), "{line} in {text}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_slot_never_outlives_the_message_deadline() {
    let (snap, p) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let policy = snap.policy(&p.policy).cloned();
    let (shared, _capture) = shared(evaluation_cfg(1, 8, 5_000), Some(snap));
    let h = HeaderList::new();
    let mut a = fake_on(
        &shared,
        policy.clone(),
        Behaviour::SlowBody(Duration::from_millis(300)),
    );
    let mut b = fake_on(&shared, policy, Behaviour::NeedBody);
    for ex in [&mut a, &mut b] {
        assert!(matches!(
            ex.headers(&head(&h, b"/", false), far()).await,
            Step::NeedBody
        ));
    }
    let holder = tokio::spawn(async move {
        a.body(vec![b'a'; 128 * 1024], true, true, far()).await;
        a.finish(StreamEnd::Completed);
    });
    until_metric(&shared, "fastwaf_eval_in_flight 1").await;
    let started = Instant::now();
    let step = b
        .body(
            b"x".to_vec(),
            true,
            true,
            Instant::now() + Duration::from_millis(30),
        )
        .await;
    assert!(started.elapsed() < Duration::from_millis(200));
    assert!(matches!(step, Step::Done(ref v) if v.reason == Reason::Overloaded));
    b.finish(StreamEnd::Completed);
    holder.await.expect("join");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deadline_lost_to_the_slot_queue_is_overloaded_not_budget_exceeded() {
    let (snap, p) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let policy = snap.policy(&p.policy).cloned();
    assert_eq!(
        policy.as_ref().map(|p| p.ir.timeouts.request_cpu_budget_ms),
        Some(50)
    );
    let (shared, capture) = shared(evaluation_cfg(1, 8, 5_000), Some(snap));
    let h = HeaderList::new();
    let mut a = fake_on(
        &shared,
        policy.clone(),
        Behaviour::SlowBody(Duration::from_millis(80)),
    );
    let mut b = fake_on(
        &shared,
        policy,
        Behaviour::SlowBody(Duration::from_millis(100)),
    );
    for ex in [&mut a, &mut b] {
        assert!(matches!(
            ex.headers(&head(&h, b"/", false), far()).await,
            Step::NeedBody
        ));
    }
    let holder = tokio::spawn(async move {
        let step = a.body(vec![b'a'; 128 * 1024], true, true, far()).await;
        a.finish(StreamEnd::Completed);
        step
    });
    until_metric(&shared, "fastwaf_eval_in_flight 1").await;
    let step = b
        .body(
            vec![b'a'; 128 * 1024],
            true,
            true,
            Instant::now() + Duration::from_millis(100),
        )
        .await;
    let Step::Done(v) = step else {
        panic!("expected a verdict");
    };
    assert_eq!(
        v.reason,
        Reason::Overloaded,
        "the 100 ms window holds the 50 ms CPU budget; the time went to the queue"
    );
    assert_eq!((v.action, v.status), (Action::Block, 503));
    b.finish(StreamEnd::Completed);
    let held = holder.await.expect("join");
    assert!(matches!(held, Step::Done(ref v) if v.action == Action::Allow));
    let events = capture.wait(1).await;
    assert!(
        events
            .iter()
            .any(|e| e.decision.reason == Reason::Overloaded)
    );
    until_metric(&shared, "fastwaf_eval_in_flight 0").await;
    let text = shared.metrics.encode();
    for line in [
        "fastwaf_shed_total{adapter=\"ext_proc\"} 1",
        "fastwaf_eval_rejected_total{cause=\"deadline\"} 1",
        "reason=\"overloaded\"",
    ] {
        assert!(text.contains(line), "{line} in {text}");
    }
    assert!(
        !text.contains("fastwaf_internal_errors_total{kind=\"budget\"}"),
        "{text}"
    );
    assert!(!text.contains("reason=\"budget_exceeded\""), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_body_evaluations_count_as_blocking_pool_busy_time() {
    let (snap, p) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let policy = snap.policy(&p.policy).cloned();
    let (shared, _) = shared(evaluation_cfg(1, 16, 5_000), Some(snap));
    let busy = || shared.metrics.busy_blocking.get();
    assert!(busy() == 0.0);
    let mut small = fake_on(
        &shared,
        policy.clone(),
        Behaviour::SlowBody(Duration::from_millis(20)),
    );
    let h = HeaderList::new();
    small.headers(&head(&h, b"/", false), far()).await;
    small.body(vec![b'a'; 1024], true, true, far()).await;
    small.finish(StreamEnd::Completed);
    assert!(busy() == 0.0, "small bodies run on a runtime worker");
    let mut large = fake_on(
        &shared,
        policy,
        Behaviour::SlowBody(Duration::from_millis(30)),
    );
    large.headers(&head(&h, b"/", false), far()).await;
    let step = large.body(vec![b'a'; 128 * 1024], true, true, far()).await;
    assert!(matches!(step, Step::Done(ref v) if v.action == Action::Allow));
    large.finish(StreamEnd::Completed);
    assert!(busy() >= 0.025 && busy() < 1.0, "{}", busy());
    let text = shared.metrics.encode();
    assert!(
        text.contains("fastwaf_busy_seconds_total{pool=\"blocking\"} 0.0"),
        "{text}"
    );
}

fn orders_route(policy: fastwaf_core::Digest) -> Resolved {
    Resolved {
        resolution: BindingResolution::Bound {
            key: BindingKey::Route {
                kind: RouteKind::HttpRoute,
                namespace: "demo".into(),
                name: "orders".into(),
                rule: None,
            },
            policy,
        },
        gateway: GatewayKind::EnvoyGateway,
        forward_source: None,
        glue_kind: None,
        error: None,
        named: Some(BindingKey::Route {
            kind: RouteKind::HttpRoute,
            namespace: "demo".into(),
            name: "orders".into(),
            rule: Some(0),
        }),
        route_kind: None,
        gateway_ref: None,
    }
}

#[tokio::test]
async fn rate_limit_answers_429_with_retry_after_audit_context_and_metrics() {
    use fastwaf_core::{HardContext, RateLimitIr, RateLimitKey};
    let (snap, p) = snapshot_tuned(UnmappedAction::Baseline, FailureMode::FailClosed, |ir| {
        ir.rate_limits.push(RateLimitIr {
            name: "per-client".into(),
            key: RateLimitKey::ClientIp,
            requests: 2,
            period_ms: 60_000,
            burst: 2,
        });
        ir.rate_limits.push(RateLimitIr {
            name: "per-route".into(),
            key: RateLimitKey::Route,
            requests: 3,
            period_ms: 60_000,
            burst: 3,
        });
    });
    let (shared, capture) = shared(DataPlaneConfig::default(), Some(snap));
    let resolved = orders_route(p.policy);
    let headers = HeaderList::new();
    let run = |ip: &'static str| {
        let shared = Arc::clone(&shared);
        let resolved = resolved.clone();
        let headers = headers.clone();
        async move {
            let mut h = head(&headers, b"/api/orders/1", true);
            h.client_ip = Some(ip.parse().expect("ip"));
            let facts = Facts::from_head(&h, false);
            let mut ex = Exchange::begin(
                Arc::clone(&shared),
                AdapterKind::ExtProc,
                shared.snapshot(),
                Some(&resolved),
                RequestId::generate(),
                facts,
            );
            let Step::Done(v) = ex.headers(&h, far()).await else {
                panic!("expected a verdict");
            };
            ex.finish(StreamEnd::Completed);
            v
        }
    };
    assert_eq!(run("203.0.113.1").await.action, Action::Allow);
    assert_eq!(run("203.0.113.1").await.action, Action::Allow);
    let v = run("203.0.113.1").await;
    assert_eq!(
        (v.action, v.status, v.reason),
        (Action::Block, 429, Reason::RateLimited)
    );
    let retry = v
        .block
        .as_ref()
        .and_then(|b| b.headers.iter().find(|h| h.name.as_ref() == b"retry-after"))
        .map(|h| String::from_utf8_lossy(&h.value).into_owned());
    assert_eq!(retry.as_deref(), Some("30"));
    let ev = capture.wait(1).await.remove(0);
    let Some(HardContext::RateLimit(c)) = &ev.hard_context else {
        panic!("no hard context: {ev:?}");
    };
    assert_eq!(c.name, "per-client");
    assert_eq!(c.key_value, None);
    assert_eq!(c.observed, 3);
    let line = crate::audit::audit_line(&ev, std::time::SystemTime::now()).expect("line");
    assert!(
        line.contains(r#""hardContext":{"burst":2,"key":"clientIP","kind":"rateLimit","limit":2,"name":"per-client","observed":3,"retryAfterSeconds":30,"scope":"pod","windowSeconds":60.0}"#),
        "{line}"
    );

    assert_eq!(run("203.0.113.2").await.action, Action::Allow);
    let v = run("203.0.113.3").await;
    assert_eq!(
        v.reason,
        Reason::RateLimited,
        "the route used its 3 requests"
    );
    let events = capture.wait(2).await;
    let Some(HardContext::RateLimit(c)) = &events[1].hard_context else {
        panic!("no hard context");
    };
    assert_eq!(c.name, "per-route");
    assert_eq!(c.key_value.as_deref(), Some("httproute/demo/orders/rule/0"));
    let text = shared.metrics.encode();
    for line in [
        r#"fastwaf_rate_limited_total{policy="demo/orders-api",limit="per-client",binding="httproute/demo/orders/rule/0"} 1"#,
        r#"fastwaf_rate_limited_total{policy="demo/orders-api",limit="per-route",binding="httproute/demo/orders/rule/0"} 1"#,
        r#"fastwaf_requests_total{adapter="ext_proc",gateway="envoy-gateway",policy="demo/orders-api",action="block",reason="rate_limited",enforcement="enforced"} 2"#,
        "# TYPE fastwaf_rate_limit_keys gauge",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_may_take_longer_than_the_message_deadline() {
    let (mut ex, _, _) = fake(
        Behaviour::Scan(Duration::from_millis(200)),
        FailureMode::FailClosed,
    );
    let h = HeaderList::new();
    ex.headers(&head(&h, b"/", false), far()).await;
    for len in [10, 128 * 1024] {
        let soon = Instant::now() + Duration::from_millis(60);
        let step = ex.body(vec![b'a'; len], true, true, soon).await;
        let Step::Done(v) = step else {
            panic!("expected a verdict");
        };
        assert_eq!(v.reason, Reason::Allowed);
    }
}

/// A policy whose only rule takes many seconds on [`slow_body`], with a CPU budget that would
/// allow it, so that only the message deadline ends its evaluations.
fn slow_snapshot() -> (
    fastwaf_snapshot::EngineSnapshot,
    crate::testutil::TestPolicies,
) {
    let rules = "apiVersion: rules.fastwaf.franshub.io/v1\nkind: RuleSet\nmetadata: {name: slow, version: \"1\"}\nrules:\n  - id: wide\n    family: custom\n    severity: critical\n    targets: [body.freeText]\n    transforms: []\n    match: {rx: \"[ab][a-z]{3000}[0-9]\"}\n";
    let rules =
        fastwaf_rules::load_rule_set_yaml(rules.as_bytes(), &fastwaf_rules::LoadLimits::default())
            .expect("rules")
            .rule_set;
    crate::testutil::snapshot_plugins(
        UnmappedAction::Baseline,
        FailureMode::FailClosed,
        &fastwaf_core::PluginRegistry::new(),
        |b, ir| {
            ir.signatures.rule_set = b.add_rule_set(&rules).expect("rules");
            ir.timeouts.request_cpu_budget_ms = 600_000;
        },
    )
}

/// Text of `a` and `z` without a pattern in it, on which a wide regex keeps a different set of
/// positions alive at every byte. The digit is where the pattern cannot use it.
fn mixed(len: usize) -> String {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let letter = |_| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if x & 1 == 0 { 'a' } else { 'z' }
    };
    std::iter::once('9').chain((1..len).map(letter)).collect()
}

fn slow_body() -> Vec<u8> {
    format!("{{\"c\":\"{}\"}}", mixed(1000 * 1024)).into_bytes()
}

fn real_on(shared: &Arc<Shared>, policy: Option<Arc<CompiledPolicy>>) -> Exchange {
    let mut tx = Transaction::new(
        Arc::clone(policy.as_ref().expect("policy")),
        TxMeta {
            request_id: RequestId::generate(),
            adapter: AdapterKind::ExtProc,
            gateway: GatewayKind::EnvoyGateway,
            started: Instant::now(),
        },
    );
    tx.set_wall_ceiling(Duration::from_secs(600));
    Exchange::with_phases(
        Arc::clone(shared),
        AdapterKind::ExtProc,
        GatewayKind::EnvoyGateway,
        RequestId::generate(),
        shared.snapshot(),
        policy,
        Box::new(tx),
        Facts::default(),
    )
}

fn json_headers() -> HeaderList {
    let mut h = HeaderList::new();
    h.push(b"content-type".to_vec(), b"application/json".to_vec());
    h
}

/// Slow requests use every slot again and again; each gives its slot back soon after its
/// deadline, and clean requests are answered in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_evaluations_leave_room_for_a_clean_request() {
    let (snap, p) = slow_snapshot();
    let slow = snap.policy(&p.policy).cloned();
    let clean = snap.policy(&p.specific).cloned();
    let (shared, _capture) = shared(evaluation_cfg(2, 64, 10_000), Some(snap));
    let mut slow_tasks = Vec::new();
    for _ in 0..6 {
        let mut ex = real_on(&shared, slow.clone());
        slow_tasks.push(tokio::spawn(async move {
            let h = json_headers();
            let step = ex.headers(&head(&h, b"/", false), far()).await;
            assert!(matches!(step, Step::NeedBody));
            let deadline = Instant::now() + Duration::from_millis(150);
            let step = ex.body(slow_body(), true, true, deadline).await;
            ex.finish(StreamEnd::Completed);
            step
        }));
    }
    until_metric(&shared, "fastwaf_eval_in_flight 2").await;
    for _ in 0..5 {
        let mut ex = real_on(&shared, clean.clone());
        let h = json_headers();
        let deadline = Instant::now() + Duration::from_secs(10);
        ex.headers(&head(&h, b"/", false), deadline).await;
        let step = ex
            .body(b"{\"a\":\"hello\"}".to_vec(), true, true, deadline)
            .await;
        let Step::Done(v) = step else {
            panic!("no verdict");
        };
        assert_eq!(v.action, Action::Allow, "{v:?}");
        ex.finish(StreamEnd::Completed);
    }
    for t in slow_tasks {
        let Step::Done(v) = t.await.expect("join") else {
            panic!("no verdict");
        };
        assert_eq!(v.action, Action::Block, "{v:?}");
    }
    until_metric(&shared, "fastwaf_eval_in_flight 0").await;
}

/// The slot comes back also when the gateway drops the request while it is evaluated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_request_ends_its_evaluation() {
    let (snap, p) = slow_snapshot();
    let slow = snap.policy(&p.policy).cloned();
    let (shared, _capture) = shared(evaluation_cfg(1, 4, 1_000), Some(snap));
    let mut ex = real_on(&shared, slow);
    let task = tokio::spawn(async move {
        let h = json_headers();
        ex.headers(&head(&h, b"/", false), far()).await;
        let deadline = Instant::now() + Duration::from_secs(600);
        ex.body(slow_body(), true, true, deadline).await
    });
    until_metric(&shared, "fastwaf_eval_in_flight 1").await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(shared.metrics.encode().contains("fastwaf_eval_in_flight 1"));
    task.abort();
    until_metric(&shared, "fastwaf_eval_in_flight 0").await;
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut e, data).expect("gzip");
    e.finish().expect("gzip")
}

/// However a body arrives, its evaluation ends at the deadline and is in the audit log. Where it
/// can be long, the only thread of the runtime stays free for others.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn every_kind_of_body_ends_at_the_deadline() {
    let json = |len: usize| format!("{{\"c\":\"{}\"}}", mixed(len)).into_bytes();
    let long = json(300 * 1024);
    let packed = gzip(&long);
    assert!(packed.len() < BLOCKING_THRESHOLD, "{}", packed.len());
    let parts: Vec<Vec<u8>> = long.chunks(50 * 1024).map(<[u8]>::to_vec).collect();
    let cases = [
        ("compressed", "gzip", vec![packed], false, true),
        ("in parts", "identity", parts.clone(), false, true),
        ("ended by trailers", "identity", parts, true, true),
        ("short", "identity", vec![json(60 * 1024)], false, false),
    ];
    for (name, coding, parts, trailers, free) in cases {
        let (snap, p) = slow_snapshot();
        let slow = snap.policy(&p.policy).cloned();
        let clean = snap.policy(&p.specific).cloned();
        let (shared, capture) = shared(evaluation_cfg(2, 64, 10_000), Some(snap));
        let mut ex = real_on(&shared, slow);
        let task = tokio::spawn(async move {
            let mut h = json_headers();
            h.push(b"content-encoding".to_vec(), coding.as_bytes().to_vec());
            let mut step = ex.headers(&head(&h, b"/", false), far()).await;
            let started = Instant::now();
            let deadline = started + Duration::from_secs(1);
            let count = parts.len();
            for (i, part) in parts.into_iter().enumerate() {
                assert!(matches!(step, Step::NeedBody), "{name}");
                let end = i + 1 == count && !trailers;
                step = ex.body(part, end, end, deadline).await;
            }
            if trailers {
                step = ex.trailers(&HeaderList::new(), deadline).await;
            }
            let took = started.elapsed();
            ex.finish(StreamEnd::Completed);
            (step, took)
        });
        if free {
            until_metric(&shared, "fastwaf_eval_in_flight 1").await;
            let mut ex = real_on(&shared, clean);
            let h = json_headers();
            ex.headers(&head(&h, b"/", false), far()).await;
            let step = ex.body(b"{\"a\":\"b\"}".to_vec(), true, true, far()).await;
            assert!(matches!(step, Step::Done(v) if v.action == Action::Allow));
            assert!(!task.is_finished(), "{name}: answered beside it");
        }
        let (step, took) = task.await.expect("join");
        let Step::Done(v) = step else {
            panic!("{name}: no verdict");
        };
        assert_eq!(v.reason, Reason::BudgetExceeded, "{name}");
        assert!(took < Duration::from_secs(4), "{name}: {took:?}");
        let events = capture.wait(1).await;
        assert_eq!(events[0].decision.reason, Reason::BudgetExceeded, "{name}");
    }
}
