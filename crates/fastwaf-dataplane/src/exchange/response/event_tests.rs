//! The audit event of a request whose response is inspected.

use std::sync::Arc;
use std::time::{Duration, Instant};

use fastwaf_core::{
    Action, AdapterKind, AuditEvent, BindingKey, BindingResolution, GatewayKind, HeaderList, Mode,
    PluginRegistry, RequestHead, RequestId, RouteKind, Step, StreamEnd,
};
use fastwaf_ir::{ExtensionIr, ExtensionRef, FailureMode, ResponseBodyMode, ResponseIr};

use crate::config::DataPlaneConfig;
use crate::exchange::{Exchange, Facts};
use crate::mapping::Resolved;
use crate::testutil::{Words, shared, snapshot_plugins};

/// The event of a request with this body, with or without response inspection.
async fn event(inspected: bool, mode: Mode, kind: &str, body: &[u8]) -> AuditEvent {
    let mut registry = PluginRegistry::new();
    registry.response_processors.push(Arc::new(Words));
    let (snapshot, policies) = snapshot_plugins(
        fastwaf_ir::UnmappedAction::Baseline,
        FailureMode::FailClosed,
        &registry,
        |b, ir| {
            ir.mode = mode;
            ir.timeouts.request_cpu_budget_ms = 20_000;
            if inspected {
                let words = ExtensionIr {
                    plugin: "words".into(),
                    version: 1,
                    config: serde_json::json!({}),
                };
                ir.extensions.push(ExtensionRef {
                    plugin: "words".into(),
                    digest: b.add_extension(&words).expect("extension"),
                });
                ir.response = Some(ResponseIr::new(ResponseBodyMode::Streamed));
            }
        },
    );
    let mut cfg = DataPlaneConfig::default();
    cfg.test_mode.enabled = true;
    let (shared, capture) = shared(cfg, Some(snapshot));
    let mut headers = HeaderList::new();
    headers.push(&b"content-type"[..], kind.as_bytes().to_vec());
    let head = RequestHead {
        method: b"POST",
        path_and_query: b"/api/orders",
        authority: b"shop.example.com",
        scheme: b"https",
        headers: &headers,
        client_ip: Some("203.0.113.9".parse().expect("ip")),
        gateway_request_id: None,
        trace_parent: None,
        end_of_stream: false,
    };
    let route = BindingKey::Route {
        kind: RouteKind::HttpRoute,
        namespace: "demo".into(),
        name: "orders".into(),
        rule: None,
    };
    let resolved = Resolved {
        resolution: BindingResolution::Bound {
            key: route.clone(),
            policy: policies.policy,
        },
        gateway: GatewayKind::Fastwaf,
        forward_source: None,
        glue_kind: None,
        error: None,
        named: Some(route),
        route_kind: None,
        gateway_ref: None,
    };
    let mut ex = Exchange::begin(
        Arc::clone(&shared),
        AdapterKind::Embedded,
        shared.snapshot(),
        Some(&resolved),
        RequestId::generate(),
        Facts::from_head(&head, false),
    );
    let far = Instant::now() + Duration::from_secs(30);
    assert!(matches!(ex.headers(&head, far).await, Step::NeedBody));
    let step = ex.body(body.to_vec(), true, true, far).await;
    let Step::Done(verdict) = step else {
        panic!("{kind}: no verdict")
    };
    let passes = verdict.action != Action::Block;
    assert_eq!(ex.wants_response(), inspected && passes);
    ex.finish(StreamEnd::Completed);
    capture.wait(1).await.remove(0)
}

#[tokio::test]
async fn the_event_has_the_match_and_the_names_of_the_body() {
    let long = "n".repeat(300);
    let many: String = (0..400).map(|n| format!("&f{n}=x")).collect();
    let words = "1%27%20OR%20%271%27%3D%271";
    let cut = format!("/{}…", "n".repeat(124));
    let mut form = ["/a/0", "/a/1", &cut, &cut, "/"]
        .map(str::to_owned)
        .to_vec();
    form.extend((0..59).map(|n| format!("/f{n}")));
    let names = |n: &[&str]| n.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
    let bodies = [
        (
            "application/json",
            r#"{"b/c":["x","1' OR '1'='1"],"note":"some text","":"e"}"#.to_owned(),
            names(&["/b~1c/0", "/b~1c/1", "/note", "/"]),
        ),
        (
            "application/x-www-form-urlencoded",
            format!("a={words}&a=2&{long}=1&{long}=2&=3{many}"),
            form,
        ),
        (
            "multipart/form-data; boundary=b",
            "--b\r\ncontent-disposition: form-data; name=\"note\"\r\n\r\n1' OR '1'='1\r\n--b--\r\n"
                .to_owned(),
            names(&["/note"]),
        ),
        ("text/plain", "1' OR '1'='1".to_owned(), names(&[""])),
    ];
    for (kind, body, names) in &bodies {
        let mut told = Vec::new();
        for (inspected, mode) in [
            (false, Mode::EnforceKnown),
            (true, Mode::EnforceKnown),
            (false, Mode::Monitor),
            (true, Mode::Monitor),
        ] {
            let e = event(inspected, mode, kind, body.as_bytes()).await;
            assert_eq!(&e.request.body_names, names, "{kind}");
            assert!(
                e.findings.iter().any(|f| f.match_meta.is_some()),
                "{kind}: {:?}",
                e.findings
            );
            told.push(format!(
                "{:?}\n{:?}\n{:?}",
                e.findings, e.request, e.rule_sets
            ));
        }
        told.dedup();
        assert_eq!(told.len(), 1, "{kind}: {told:#?}");
    }
}
