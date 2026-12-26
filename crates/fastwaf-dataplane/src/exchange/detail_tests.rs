//! Event detail v2 end to end through the exchange (contract §15.12.7, data plane).

use std::sync::Arc;
use std::time::{Duration, Instant};

use fastwaf_core::{
    Action, AdapterKind, AuditEvent, BindingKey, BindingResolution, GatewayKind, HardContext,
    HeaderList, RequestHead, RequestId, RouteKind, Step, StreamEnd,
};
use fastwaf_ir::{
    FailureMode, PolicyIr, StaticAction, StaticMatchIr, StaticRuleIr, UnmappedAction,
};

use super::*;
use crate::config::DataPlaneConfig;
use crate::mapping::Resolved;
use crate::testutil::{shared, snapshot_tuned};

fn far() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn route(policy: fastwaf_core::Digest) -> Resolved {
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

/// One request through the exchange; returns its verdict and its audit event.
async fn one(
    cfg: DataPlaneConfig,
    tune: impl FnOnce(&mut PolicyIr),
    method: &'static [u8],
    path: &'static [u8],
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (Verdict, AuditEvent) {
    let (snap, p) = snapshot_tuned(UnmappedAction::Baseline, FailureMode::FailClosed, tune);
    let (shared, capture) = shared(cfg, Some(snap));
    let mut h = HeaderList::new();
    for (n, v) in headers {
        h.push(n.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    let head = RequestHead {
        method,
        path_and_query: path,
        authority: b"shop.example.com",
        scheme: b"https",
        headers: &h,
        client_ip: Some("203.0.113.9".parse().expect("ip")),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: body.is_none(),
    };
    let facts = Facts::from_head(&head, false);
    let resolved = route(p.policy);
    let mut ex = Exchange::begin(
        Arc::clone(&shared),
        AdapterKind::ExtProc,
        shared.snapshot(),
        Some(&resolved),
        RequestId::generate(),
        facts,
    );
    let mut step = ex.headers(&head, far()).await;
    if let (Step::NeedBody, Some(b)) = (&step, body) {
        step = ex.body(b.to_vec(), true, true, far()).await;
    }
    let Step::Done(v) = step else {
        panic!("no verdict");
    };
    ex.finish(StreamEnd::Completed);
    let ev = capture.wait(1).await.remove(0);
    (v, ev)
}

fn line(ev: &AuditEvent) -> String {
    crate::audit::audit_line(ev, std::time::SystemTime::now()).expect("line")
}

fn one_decided(ev: &AuditEvent) {
    let outcome = |t: &str| t.split(':').nth(1).unwrap_or("").chars().next();
    let d: Vec<_> = ev
        .trace
        .iter()
        .filter(|t| outcome(t) == Some('d'))
        .collect();
    let e: Vec<_> = ev
        .trace
        .iter()
        .filter(|t| outcome(t) == Some('e'))
        .collect();
    assert_eq!(ev.trace.len(), 10, "{:?}", ev.trace);
    assert_eq!(
        d.len() + e.len(),
        1,
        "exactly one decided or failed step: {:?}",
        ev.trace
    );
    let by = ev.decided_by.expect("decidedBy");
    assert!(ev.trace.iter().any(|t| t.starts_with(&format!("{by}:"))));
}

const ATTACKS: &[&str] = &[
    "1' OR '1'='1",
    "<script>alert(1)</script>",
    "../../etc/passwd",
    "union select",
    "Bearer secret-token-value",
    "session-secret-cookie",
];

#[tokio::test]
async fn attack_events_carry_detail_and_no_request_values() {
    let body = br#"{"comment": "nice <script>alert(1)</script> and 1' OR '1'='1 -- x", "name": "../../etc/passwd"}"#;
    let (v, ev) = one(
        DataPlaneConfig::default(),
        |_| {},
        b"POST",
        b"/api/orders?q=1%27%20OR%20%271%27%3D%271&x=union%20select%201",
        &[
            ("user-agent", "Mozilla/5.0 <script>alert(1)</script>"),
            (
                "referer",
                "https://user:pw@shop.example.com/cart?token=abc#f",
            ),
            ("authorization", "Bearer secret-token-value"),
            ("cookie", "session=session-secret-cookie; theme=dark"),
            ("content-type", "application/json; charset=utf-8"),
            ("content-length", "104"),
            ("x-forwarded-for", "198.51.100.1, 198.51.100.2"),
        ],
        Some(body),
    )
    .await;
    assert_eq!(v.action, Action::Block);
    one_decided(&ev);
    assert_eq!(ev.decided_by, Some("sc"));
    let text = line(&ev);
    for a in ATTACKS {
        assert!(!text.contains(a), "{a} leaked: {text}");
    }
    assert!(!text.contains("token=abc") && !text.contains("pw@"));
    let h = ev.request.headers.as_ref().expect("headers");
    assert!(
        h.user_agent.is_none(),
        "an xss match in the user-agent withholds it"
    );
    assert_eq!(h.withheld[0].header, "user-agent");
    assert_eq!(h.referer.as_deref(), Some("https://shop.example.com/cart"));
    assert_eq!(h.xff_hops, Some(2));
    assert_eq!(
        h.content_type.as_deref(),
        Some("application/json; charset=utf-8")
    );
    assert!(
        ev.request
            .header_names
            .contains(&"authorization".to_owned())
    );
    assert_eq!(
        ev.request.cookie_names,
        vec!["session".to_owned(), "theme".to_owned()]
    );
    assert_eq!(
        ev.request.body_names,
        vec!["/comment".to_owned(), "/name".to_owned()]
    );
    let sizes = ev.request.sizes.as_ref().expect("sizes");
    assert_eq!(sizes.declared_body_bytes, Some(104));
    assert_eq!(sizes.body_bytes, body.len() as u64);
    assert!(!ev.rule_sets.is_empty());
    let metas: Vec<_> = ev
        .findings
        .iter()
        .filter_map(|f| f.match_meta.as_ref().map(|m| (f, m)))
        .collect();
    assert!(!metas.is_empty() && metas.len() <= crate::detail::MAX_MATCH_FINDINGS);
    let sqli = metas
        .iter()
        .find(|(f, m)| f.rule.as_deref() == Some("fw-100") && m.fingerprint.is_some())
        .expect("a sqli finding with a fingerprint");
    assert!(sqli.1.offset.is_some() && sqli.1.length.is_some());
    let xss = metas
        .iter()
        .find(|(_, m)| m.xss.is_some())
        .expect("an xss finding with its reason");
    assert_eq!(xss.1.xss.as_ref().unwrap().entry, "script");
    assert!(ev.findings.iter().all(|f| f.severity.is_some()));
    assert!(ev.payload.is_none(), "capture is off by default");
    assert!(
        text.len() <= crate::detail::MAX_EVENT_BYTES + 200,
        "{}",
        text.len()
    );
}

#[tokio::test]
async fn scanner_user_agent_is_kept() {
    let (_, ev) = one(
        DataPlaneConfig::default(),
        |_| {},
        b"GET",
        b"/api/orders",
        &[("user-agent", "sqlmap/1.8.2#stable (https://sqlmap.org)")],
        None,
    )
    .await;
    let h = ev.request.headers.as_ref().expect("headers");
    assert!(h.user_agent.as_deref().unwrap().starts_with("sqlmap/1.8.2"));
    assert!(h.withheld.is_empty());
    one_decided(&ev);
}

#[tokio::test]
async fn hard_reasons_carry_their_context() {
    let (v, ev) = one(
        DataPlaneConfig::default(),
        |ir| {
            ir.static_rules.push(StaticRuleIr {
                name: "block-range".into(),
                action: StaticAction::Deny,
                comment: "abuse report".into(),
                tags: Vec::new(),
                r#match: StaticMatchIr {
                    source_cidrs: vec!["203.0.113.0/27".parse().unwrap()],
                    ..StaticMatchIr::default()
                },
            });
        },
        b"GET",
        b"/api/orders",
        &[],
        None,
    )
    .await;
    assert_eq!(v.reason, fastwaf_core::Reason::StaticDeny);
    assert_eq!(ev.decided_by, Some("st"));
    one_decided(&ev);
    let Some(HardContext::Static(s)) = &ev.hard_context else {
        panic!("{:?}", ev.hard_context);
    };
    assert_eq!(s.name, "block-range");
    let m = s.matched.as_ref().unwrap();
    assert_eq!((m.kind, m.value.as_str()), ("cidr", "203.0.113.0/27"));
    assert_eq!(s.comment.as_deref(), Some("abuse report"));

    let (v, ev) = one(
        DataPlaneConfig::default(),
        |ir| ir.limits.max_headers = 2,
        b"GET",
        b"/api/orders",
        &[("a", "1"), ("b", "2"), ("c", "3")],
        None,
    )
    .await;
    assert_eq!(v.reason, fastwaf_core::Reason::HeaderLimit);
    assert_eq!(ev.decided_by, Some("lm"));
    let Some(HardContext::HeaderLimit(l)) = &ev.hard_context else {
        panic!("{:?}", ev.hard_context);
    };
    assert_eq!(
        (l.setting.as_str(), l.limit, l.actual),
        ("limits.maxHeaders", 2, 3)
    );

    let (v, ev) = one(
        DataPlaneConfig::default(),
        |ir| ir.body.max_body_bytes = 1024,
        b"POST",
        b"/api/orders",
        &[
            ("content-type", "application/json"),
            ("content-length", "4096"),
        ],
        Some(&[b' '; 4096]),
    )
    .await;
    assert_eq!(v.reason, fastwaf_core::Reason::BodyOversize);
    let Some(HardContext::BodyLimit(l)) = &ev.hard_context else {
        panic!("{:?}", ev.hard_context);
    };
    assert_eq!(
        (l.setting.as_str(), l.limit, l.actual, l.measured_by),
        (
            "bodyLimits.maxBodyBytes",
            1024,
            4096,
            Some("content-length")
        )
    );

    let (v, ev) = one(
        DataPlaneConfig::default(),
        |_| {},
        b"GET",
        b"/api/orders",
        &[("content-length", "1"), ("content-length", "2")],
        None,
    )
    .await;
    assert_eq!(v.reason, fastwaf_core::Reason::ProtocolViolation);
    let Some(HardContext::Protocol(p)) = &ev.hard_context else {
        panic!("{:?}", ev.hard_context);
    };
    assert_eq!(p.check, "duplicateContentLength");
    let text = line(&ev);
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["fields"]["hardContext"]["kind"], "protocol", "{text}");
    assert!(!text.contains(r#""hard":"#));
}

#[tokio::test]
async fn oversized_detail_is_capped_in_order() {
    let names: Vec<(String, String)> = (0..60)
        .map(|i| (format!("x-custom-header-number-{i:0>36}"), "1".to_owned()))
        .collect();
    let cookies: String = (0..32)
        .map(|i| format!("cookie-number-{i:0>48}=v"))
        .collect::<Vec<_>>()
        .join("; ");
    let mut body = String::from("{");
    for i in 0..64 {
        body.push_str(&format!("\"field-{i:0>110}\": \"a\","));
    }
    body.push_str("\"q\": \"1' OR '1'='1\"}");
    let body: &'static [u8] = Box::leak(body.into_bytes().into_boxed_slice());
    let mut headers: Vec<(&str, &str)> = names
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    headers.push(("cookie", cookies.as_str()));
    headers.push(("content-type", "application/json"));
    let (_, ev) = one(
        DataPlaneConfig::default(),
        |ir| ir.limits.max_headers = 200,
        b"POST",
        b"/api/orders",
        &headers,
        Some(body),
    )
    .await;
    assert!(ev.detail_truncated, "{}", line(&ev).len());
    assert!(ev.request.cookie_names.is_empty(), "cookie names go first");
    assert!(ev.request.header_names.len() <= 16);
    let fields = serde_json::to_vec(&ev).unwrap();
    assert!(
        fields.len() <= crate::detail::MAX_EVENT_BYTES,
        "{}",
        fields.len()
    );
}

#[tokio::test]
async fn sampled_allows_carry_a_trace_decided_at_the_decision_step() {
    let (v, ev) = one(
        DataPlaneConfig::default(),
        |ir| ir.audit.allow_sample_permille = 1000,
        b"GET",
        b"/api/orders?page=2",
        &[("user-agent", "Mozilla/5.0")],
        None,
    )
    .await;
    assert_eq!(v.action, Action::Allow);
    assert_eq!(ev.decided_by, Some("dc"));
    one_decided(&ev);
    assert!(ev.trace.iter().any(|t| t == "sg:p"), "{:?}", ev.trace);
    assert_eq!(
        ev.request.headers.as_ref().unwrap().user_agent.as_deref(),
        Some("Mozilla/5.0")
    );
}

#[tokio::test]
async fn payload_capture_seals_only_for_policies_that_opt_in_and_keeps_stdout_clean() {
    let cfg = DataPlaneConfig {
        payload_capture: crate::payload::PayloadCaptureConfig {
        enabled: true,
        keys: vec![crate::payload::RecipientKeyConfig {
            public_key: "BEihKLjuqUbmAdV2P9urk29-zdYcmNqFP2IfsdWlqdb6uOzOg7jw1pkuYUoRkoW9BNOMpm8268vyDoSNs0CWRFA".into(),
            label: "demo".into(),
        }],
        ..crate::payload::PayloadCaptureConfig::default()
        },
        ..DataPlaneConfig::default()
    };
    let (_, ev) = one(
        cfg.clone(),
        |_| {},
        b"GET",
        b"/api/orders?q=1%27%20OR%20%271%27%3D%271",
        &[],
        None,
    )
    .await;
    assert!(
        ev.payload.is_none(),
        "a policy that did not opt in captures nothing"
    );
    assert!(
        ev.findings
            .iter()
            .filter_map(|f| f.match_meta.as_ref())
            .all(|m| m.snippet.is_none())
    );
    let (_, ev) = one(
        cfg.clone(),
        |ir| {
            ir.payload_capture = Some(fastwaf_ir::PayloadCaptureIr {
                max_bytes: 128,
                max_snippets: 2,
                key_id: Some("0123456789abcdef".into()),
                never_fields: Vec::new(),
            });
        },
        b"GET",
        b"/api/orders?q=1%27%20OR%20%271%27%3D%271",
        &[],
        None,
    )
    .await;
    let p = ev.payload.as_ref().expect("payload");
    assert_eq!(
        (p.state, p.reason),
        ("not_captured", Some("no_key")),
        "the policy names a key this data plane does not hold"
    );
    let (_, ev) = one(
        cfg,
        |ir| {
            ir.payload_capture = Some(fastwaf_ir::PayloadCaptureIr {
                max_bytes: 128,
                max_snippets: 2,
                key_id: None,
                never_fields: Vec::new(),
            });
        },
        b"GET",
        b"/api/orders?q=1%27%20OR%20%271%27%3D%271",
        &[],
        None,
    )
    .await;
    let p = ev.payload.as_ref().expect("payload");
    assert_eq!(p.state, "captured");
    assert!(p.count >= 1 && p.envelopes.len() == p.count as usize);
    assert_eq!(p.envelopes[0].kid, "bbbfaab2fefa93bf");
    assert!(
        ev.findings
            .iter()
            .filter_map(|f| f.match_meta.as_ref())
            .all(|m| m.snippet.is_none())
    );
    let text = line(&ev);
    assert!(!text.contains("OR '1'"), "{text}");
}
