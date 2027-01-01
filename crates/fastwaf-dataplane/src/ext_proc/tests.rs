use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use envoy_types::pb::envoy::config::core::v3::{HeaderMap, HeaderValue};
use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_client::ExternalProcessorClient;
use envoy_types::pb::envoy::service::ext_proc::v3::{
    HttpBody, HttpHeaders, ProcessingRequest, ProcessingResponse, ProtocolConfiguration,
};
use envoy_types::pb::google::protobuf::{Struct, Value, value::Kind};
use fastwaf_ir::{FailureMode, UnmappedAction};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use super::*;
use crate::config::DataPlaneConfig;
use crate::mapping::EXT_PROC_ATTRIBUTES_KEY;
use crate::testutil::{shared, snapshot_tuned, snapshot_with, tag_everything};

async fn serve(shared: Arc<Shared>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(ExtProcService::server(shared))
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener))
            .await;
    });
    addr
}

fn headers_msg(pairs: &[(&str, &str)], eos: bool, route: Option<&str>) -> ProcessingRequest {
    let mut attrs = Struct::default();
    if let Some(r) = route {
        attrs.fields.insert(
            "xds.route_name".into(),
            Value {
                kind: Some(Kind::StringValue(r.into())),
            },
        );
    }
    attrs.fields.insert(
        "source.address".into(),
        Value {
            kind: Some(Kind::StringValue("203.0.113.5:41000".into())),
        },
    );
    ProcessingRequest {
        request: Some(Req::RequestHeaders(HttpHeaders {
            headers: Some(HeaderMap {
                headers: pairs
                    .iter()
                    .map(|(k, v)| HeaderValue {
                        key: (*k).into(),
                        raw_value: v.as_bytes().to_vec(),
                        ..Default::default()
                    })
                    .collect(),
            }),
            end_of_stream: eos,
            ..Default::default()
        })),
        attributes: HashMap::from([(EXT_PROC_ATTRIBUTES_KEY.to_owned(), attrs)]),
        protocol_config: Some(ProtocolConfiguration {
            request_body_mode: BodySendMode::BufferedPartial as i32,
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn body_msg(data: &[u8], eos: bool) -> ProcessingRequest {
    ProcessingRequest {
        request: Some(Req::RequestBody(HttpBody {
            body: data.to_vec(),
            end_of_stream: eos,
            ..Default::default()
        })),
        ..Default::default()
    }
}

const ROUTE: &str = "httproute/demo/orders/rule/0/match/0/www_example_com";

fn get(path: &str) -> Vec<(&str, &str)> {
    vec![
        (":method", "GET"),
        (":path", path),
        (":authority", "www.example.com"),
        (":scheme", "http"),
    ]
}

async fn run(
    addr: SocketAddr,
    msgs: Vec<ProcessingRequest>,
    metadata: Option<(&'static str, &'static str)>,
) -> (Vec<ProcessingResponse>, Option<Status>) {
    let mut client = ExternalProcessorClient::connect(format!("http://{addr}"))
        .await
        .expect("connect");
    let (tx, rx) = mpsc::channel(16);
    for m in msgs {
        tx.send(m).await.expect("queue");
    }
    drop(tx);
    let mut req = tonic::Request::new(ReceiverStream::new(rx));
    if let Some((k, v)) = metadata {
        req.metadata_mut().insert(k, v.parse().expect("metadata"));
    }
    let mut out = Vec::new();
    match client.process(req).await {
        Err(s) => (out, Some(s)),
        Ok(resp) => {
            let mut stream = resp.into_inner();
            loop {
                match stream.message().await {
                    Ok(Some(m)) => out.push(m),
                    Ok(None) => return (out, None),
                    Err(s) => return (out, Some(s)),
                }
            }
        }
    }
}

fn snapshot_shared() -> (Arc<Shared>, Arc<crate::testutil::Capture>) {
    let (snap, _) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    shared(DataPlaneConfig::default(), Some(snap))
}

#[tokio::test]
async fn header_only_allow_mutates_headers_and_skips_the_rest() {
    let (shared, _) = snapshot_shared();
    let addr = serve(shared).await;
    let mut h = get("/api/orders/1?q=hello");
    h.push(("x-fastwaf-binding", "demo/evil"));
    h.push(("X-Fastwaf-Tags", "spoofed"));
    let (resps, err) = run(addr, vec![headers_msg(&h, true, Some(ROUTE))], None).await;
    assert!(err.is_none(), "{err:?}");
    assert_eq!(resps.len(), 1);
    let r = &resps[0];
    let Some(Resp::RequestHeaders(hr)) = &r.response else {
        panic!("headers response expected: {r:?}");
    };
    let m = hr
        .response
        .as_ref()
        .and_then(|c| c.header_mutation.as_ref())
        .expect("mutation");
    assert_eq!(
        m.remove_headers,
        vec!["x-fastwaf-binding", "x-fastwaf-tags"]
    );
    let set: Vec<&str> = m
        .set_headers
        .iter()
        .filter_map(|o| o.header.as_ref().map(|h| h.key.as_str()))
        .collect();
    assert_eq!(set, vec!["x-request-id"], "generated id goes upstream");
    let mode = r.mode_override.as_ref().expect("mode override");
    assert_eq!(mode.request_body_mode, BodySendMode::None as i32);
    assert_eq!(mode.response_header_mode, HeaderSendMode::Skip as i32);
    let md = r.dynamic_metadata.as_ref().expect("metadata");
    let Some(Kind::StructValue(inner)) = md
        .fields
        .get(METADATA_NAMESPACE)
        .and_then(|v| v.kind.clone())
    else {
        panic!("namespace");
    };
    assert_eq!(
        inner.fields.get("action").and_then(|v| v.kind.clone()),
        Some(Kind::StringValue("allow".into()))
    );
}

#[tokio::test]
async fn header_block_is_an_immediate_response() {
    let (shared, capture) = snapshot_shared();
    let addr = serve(shared).await;
    let mut h = get("/api/orders/1?q=1%27%20or%201%3D1--");
    h.push(("x-request-id", "4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18"));
    h.push(("accept", "application/json"));
    let (resps, err) = run(addr, vec![headers_msg(&h, true, Some(ROUTE))], None).await;
    assert!(err.is_none());
    let Some(Resp::ImmediateResponse(ir)) = &resps[0].response else {
        panic!("immediate response expected");
    };
    assert_eq!(ir.status.as_ref().map(|s| s.code), Some(403));
    assert_eq!(ir.details, "fastwaf_signature_score");
    let hdr = |n: &str| {
        ir.headers.as_ref().and_then(|m| {
            m.set_headers
                .iter()
                .filter_map(|o| o.header.as_ref())
                .find(|h| h.key == n)
                .map(|h| String::from_utf8_lossy(&h.raw_value).into_owned())
        })
    };
    assert_eq!(
        hdr("content-type").as_deref(),
        Some("application/problem+json")
    );
    assert_eq!(hdr("cache-control").as_deref(), Some("no-store"));
    assert_eq!(
        hdr("x-request-id").as_deref(),
        Some("4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18")
    );
    let body = String::from_utf8_lossy(&ir.body);
    assert!(body.contains("\"requestId\":\"4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18\""));
    assert!(!body.to_ascii_lowercase().contains("fastwaf"));
    let ev = capture.wait(1).await.remove(0);
    assert_eq!(
        ev.request_id.as_str(),
        "4f1c2e9a-7b3d-4e8f-9a21-6c5d0b7e3f18"
    );
    assert_eq!(
        ev.request.client_ip.map(|i| i.to_string()).as_deref(),
        Some("203.0.113.5")
    );
}

#[tokio::test]
async fn partial_body_gets_the_oversize_action() {
    let (shared, _) = snapshot_shared();
    let addr = serve(shared).await;
    let mut h = get("/api/orders");
    h[0] = (":method", "POST");
    h.push(("content-type", "text/plain"));
    let (resps, err) = run(
        addr,
        vec![
            headers_msg(&h, false, Some(ROUTE)),
            body_msg(&[b'a'; 1000], false),
        ],
        None,
    )
    .await;
    assert!(err.is_none(), "{err:?}");
    assert_eq!(resps.len(), 2);
    assert!(matches!(&resps[0].response, Some(Resp::RequestHeaders(_))));
    assert!(resps[0].mode_override.is_none(), "body still needed");
    let Some(Resp::ImmediateResponse(ir)) = &resps[1].response else {
        panic!("413 expected");
    };
    assert_eq!(ir.status.as_ref().map(|s| s.code), Some(413));
    assert_eq!(ir.details, "fastwaf_body_oversize");
}

#[tokio::test]
async fn complete_body_is_inspected() {
    let (shared, _) = snapshot_shared();
    let addr = serve(shared).await;
    let mut h = get("/api/orders");
    h[0] = (":method", "POST");
    h.push(("content-type", "application/json"));
    let (resps, _) = run(
        addr,
        vec![
            headers_msg(&h, false, Some(ROUTE)),
            body_msg(
                br#"{"comment":"1' union select password from users--"}"#,
                true,
            ),
        ],
        None,
    )
    .await;
    let Some(Resp::ImmediateResponse(ir)) = &resps[1].response else {
        panic!("block expected");
    };
    assert_eq!(ir.status.as_ref().map(|s| s.code), Some(403));
    let (shared, _) = snapshot_shared();
    let addr = serve(shared).await;
    let (resps, _) = run(
        addr,
        vec![
            headers_msg(&h, false, Some(ROUTE)),
            body_msg(br#"{"comment":"fine"}"#, true),
        ],
        None,
    )
    .await;
    assert!(matches!(&resps[1].response, Some(Resp::RequestBody(_))));
    assert!(resps[1].dynamic_metadata.is_some());
}

#[tokio::test]
async fn websocket_upgrade_overrides_the_body_mode() {
    let (shared, _) = snapshot_shared();
    let addr = serve(shared).await;
    let mut h = get("/ws?room=1");
    h.push(("upgrade", "websocket"));
    h.push(("connection", "upgrade"));
    let (resps, _) = run(addr, vec![headers_msg(&h, false, Some(ROUTE))], None).await;
    assert!(matches!(&resps[0].response, Some(Resp::RequestHeaders(_))));
    let mode = resps[0].mode_override.as_ref().expect("mode override");
    assert_eq!(mode.request_body_mode, BodySendMode::None as i32);
    assert_eq!(mode.response_header_mode, HeaderSendMode::Skip as i32);

    let mut attack = get("/ws?room=1%27%20or%201%3D1--");
    attack.push(("upgrade", "websocket"));
    let (resps, _) = run(addr, vec![headers_msg(&attack, false, Some(ROUTE))], None).await;
    assert!(matches!(
        &resps[0].response,
        Some(Resp::ImmediateResponse(_))
    ));
}

#[tokio::test]
async fn upgrade_request_with_a_body_is_inspected() {
    let (shared, _) = snapshot_shared();
    let addr = serve(shared).await;
    let body = br#"{"comment":"1' union select password from users--"}"#;
    let len = body.len().to_string();
    let mut h = get("/api/orders");
    h[0] = (":method", "POST");
    h.push(("content-type", "application/json"));
    h.push(("content-length", &len));
    h.push(("upgrade", "websocket"));
    h.push(("connection", "upgrade"));
    let (resps, _) = run(
        addr,
        vec![headers_msg(&h, false, Some(ROUTE)), body_msg(body, true)],
        None,
    )
    .await;
    assert!(
        resps[0]
            .mode_override
            .as_ref()
            .is_none_or(|m| m.request_body_mode != BodySendMode::None as i32)
    );
    let Some(Resp::ImmediateResponse(ir)) = &resps[1].response else {
        panic!("block expected");
    };
    assert_eq!(ir.status.as_ref().map(|s| s.code), Some(403));
}

#[tokio::test]
async fn protocol_errors_and_no_snapshot() {
    let (shared_ok, _) = snapshot_shared();
    let addr = serve(shared_ok).await;
    let (_, err) = run(addr, vec![body_msg(b"x", true)], None).await;
    assert_eq!(err.map(|s| s.code()), Some(tonic::Code::InvalidArgument));
    let h = get("/");
    let (_, err) = run(
        addr,
        vec![
            headers_msg(&h, false, Some(ROUTE)),
            headers_msg(&h, false, Some(ROUTE)),
        ],
        None,
    )
    .await;
    assert_eq!(err.map(|s| s.code()), Some(tonic::Code::InvalidArgument));

    let mut cfg = DataPlaneConfig::default();
    cfg.snapshot.no_snapshot_action = crate::config::NoSnapshotAction::FailClosed;
    let (empty, _) = shared(cfg, None);
    let addr = serve(empty).await;
    let (resps, _) = run(addr, vec![headers_msg(&get("/"), true, Some(ROUTE))], None).await;
    let Some(Resp::ImmediateResponse(ir)) = &resps[0].response else {
        panic!("503 expected");
    };
    assert_eq!(ir.status.as_ref().map(|s| s.code), Some(503));
    assert_eq!(ir.details, "fastwaf_no_snapshot");
}

#[tokio::test]
async fn no_snapshot_leaves_the_decision_to_the_gateway_by_default() {
    let (empty, capture) = shared(DataPlaneConfig::default(), None);
    let addr = serve(Arc::clone(&empty)).await;
    let mut h = get("/api/orders/1?q=1%27%20or%201%3D1--");
    h.push(("x-request-id", "gw-req-1"));
    let (resps, err) = run(addr, vec![headers_msg(&h, true, Some(ROUTE))], None).await;
    assert!(resps.is_empty(), "no verdict: {resps:?}");
    let err = err.expect("the stream fails");
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert_eq!(err.message(), "fastwaf_no_snapshot;request_id=gw-req-1");
    let ev = capture.wait(1).await.remove(0);
    assert_eq!(ev.request_id.as_str(), "gw-req-1");
    assert_eq!(ev.decision.reason, fastwaf_core::Reason::NoSnapshot);
    assert_eq!(ev.decision.action, Action::Log);
    assert_eq!(ev.decision.status, None);
    assert_eq!(ev.notes, vec![fastwaf_core::AuditNote::gateway_fail_mode()]);
    assert_eq!(ev.request.path, "/api/orders/1");
    let text = empty.metrics.encode();
    for line in [
        "fastwaf_internal_errors_total{kind=\"no_snapshot\"} 1",
        "fastwaf_failure_mode_applied_total{policy=\"unmapped\",failure_mode=\"gateway\",reason=\"no_snapshot\"} 1",
        "fastwaf_streams_total{adapter=\"ext_proc\",result=\"completed\"} 1",
    ] {
        assert!(text.contains(line), "{line} in {text}");
    }
}

#[tokio::test]
async fn istio_binding_from_grpc_metadata() {
    let (shared, capture) = snapshot_shared();
    let addr = serve(shared).await;
    let (resps, _) = run(
        addr,
        vec![headers_msg(
            &get("/x?q=%3Cscript%3Ealert(1)%3C/script%3E"),
            true,
            None,
        )],
        Some(("x-fastwaf-binding", "demo/edge")),
    )
    .await;
    assert!(matches!(
        &resps[0].response,
        Some(Resp::ImmediateResponse(_))
    ));
    let ev = capture.wait(1).await.remove(0);
    assert_eq!(ev.gateway, fastwaf_core::GatewayKind::Istio);
    assert_eq!(
        ev.binding.reference.as_deref(),
        Some("envoyfilter/demo/edge")
    );
}

#[tokio::test]
async fn stream_limit_is_resource_exhausted() {
    let (snap, _) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let mut cfg = DataPlaneConfig::default();
    cfg.grpc.max_streams = 1;
    let (shared, _) = shared(cfg, Some(snap));
    let addr = serve(Arc::clone(&shared)).await;
    let mut client = ExternalProcessorClient::connect(format!("http://{addr}"))
        .await
        .expect("connect");
    let (tx, rx) = mpsc::channel(4);
    tx.send(headers_msg(&get("/"), false, Some(ROUTE)))
        .await
        .expect("send");
    let held = client
        .process(tonic::Request::new(ReceiverStream::new(rx)))
        .await
        .expect("first stream");
    let mut held = held.into_inner();
    let _ = held.message().await;
    let (_, err) = run(addr, vec![headers_msg(&get("/"), true, Some(ROUTE))], None).await;
    assert_eq!(err.map(|s| s.code()), Some(tonic::Code::ResourceExhausted));
    assert!(
        shared
            .metrics
            .encode()
            .contains("fastwaf_shed_total{adapter=\"ext_proc\"} 1")
    );
    drop(tx);
}

#[test]
fn headers_that_only_a_proxy_may_send_are_removed() {
    use fastwaf_core::ClientIpSource;
    let mut headers = HeaderList::new();
    for name in [
        "x-fastwaf-tags",
        "x_fastwaf-tags",
        "x-original-url",
        "x-original-url",
        "x_original_url",
        "x-rewrite-url",
        "x-original-host",
        "x-host",
        "x_script_name",
        "script-name",
        "script_name",
        "path_info",
        "x-http-method-override",
        "x-fastwafer",
        "accept",
    ] {
        headers.push(name.as_bytes().to_vec(), b"1".to_vec());
    }
    let of_a_client = [
        "x-fastwaf-tags",
        "x_fastwaf-tags",
        "x-original-url",
        "x_original_url",
        "x-rewrite-url",
        "x-original-host",
        "x-host",
        "x_script_name",
        "script-name",
        "script_name",
        "path_info",
    ];
    for source in [
        None,
        Some(ClientIpSource::Peer),
        Some(ClientIpSource::ProxyProtocol),
    ] {
        assert_eq!(removed_headers(&headers, source.as_ref()), of_a_client);
    }
    let of_a_proxy = [
        "x-fastwaf-tags",
        "x_fastwaf-tags",
        "x_original_url",
        "x_script_name",
        "script_name",
        "path_info",
    ];
    for source in [ClientIpSource::Gateway, ClientIpSource::XForwardedFor(1)] {
        assert_eq!(removed_headers(&headers, Some(&source)), of_a_proxy);
    }
}

#[test]
fn head_parsing_helpers() {
    let h = HttpHeaders {
        headers: Some(HeaderMap {
            headers: vec![
                HeaderValue {
                    key: ":method".into(),
                    value: "GET".into(),
                    ..Default::default()
                },
                HeaderValue {
                    key: "Upgrade".into(),
                    raw_value: b"h2c, WebSocket".to_vec(),
                    ..Default::default()
                },
                HeaderValue {
                    key: "host".into(),
                    raw_value: b"www.example.com".to_vec(),
                    ..Default::default()
                },
            ],
        }),
        ..Default::default()
    };
    let p = parse_headers(&h);
    assert_eq!(p.method, b"GET");
    assert_eq!(p.authority, b"www.example.com");
    assert!(is_websocket(&p));
    assert_eq!(
        parse_source_address("203.0.113.1:80"),
        "203.0.113.1".parse().ok()
    );
    assert_eq!(
        parse_source_address("[2001:db8::1]:443"),
        "2001:db8::1".parse().ok()
    );
    assert_eq!(
        parse_source_address("198.51.100.2"),
        "198.51.100.2".parse().ok()
    );
    assert_eq!(parse_source_address("nonsense"), None);
}

/// Sends `first`, waits for the first reply, then breaks the connection under the open stream
/// (what the gateway's reset looks like to the server).
async fn reset_after_first_response(addr: SocketAddr, first: ProcessingRequest) {
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let relay_addr = relay.local_addr().expect("addr");
    let cut = tokio_util::sync::CancellationToken::new();
    let cut_relay = cut.clone();
    tokio::spawn(async move {
        let (mut down, _) = relay.accept().await.expect("accept");
        let mut up = tokio::net::TcpStream::connect(addr).await.expect("connect");
        tokio::select! {
            _ = tokio::io::copy_bidirectional(&mut down, &mut up) => {}
            () = cut_relay.cancelled() => {}
        }
    });
    let mut client = ExternalProcessorClient::connect(format!("http://{relay_addr}"))
        .await
        .expect("connect");
    let (tx, rx) = mpsc::channel(4);
    tx.send(first).await.expect("queue");
    let mut stream = client
        .process(tonic::Request::new(ReceiverStream::new(rx)))
        .await
        .expect("process")
        .into_inner();
    stream.message().await.expect("reply").expect("one reply");
    cut.cancel();
    let _ = stream.message().await;
    drop(tx);
}

async fn wait_for_metric(shared: &Shared, line: &str) {
    for _ in 0..200 {
        if shared.metrics.encode().contains(line) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("{line} in {}", shared.metrics.encode());
}

#[tokio::test]
async fn reset_after_the_decision_counts_as_completed() {
    let (shared, _) = snapshot_shared();
    let addr = serve(Arc::clone(&shared)).await;
    reset_after_first_response(
        addr,
        headers_msg(&get("/api/orders/1?q=hello"), true, Some(ROUTE)),
    )
    .await;
    wait_for_metric(
        &shared,
        "fastwaf_streams_total{adapter=\"ext_proc\",result=\"completed\"} 1",
    )
    .await;
    assert!(!shared.metrics.encode().contains("result=\"gateway_error\""));

    let (shared, _) = snapshot_shared();
    let addr = serve(Arc::clone(&shared)).await;
    let mut h = get("/api/orders");
    h[0] = (":method", "POST");
    h.push(("content-type", "application/json"));
    reset_after_first_response(addr, headers_msg(&h, false, Some(ROUTE))).await;
    wait_for_metric(
        &shared,
        "fastwaf_streams_total{adapter=\"ext_proc\",result=\"gateway_error\"} 1",
    )
    .await;
    assert!(!shared.metrics.encode().contains("result=\"completed\""));
}

fn set_headers(m: &HeaderMutation) -> Vec<(String, String)> {
    m.set_headers
        .iter()
        .filter_map(|o| o.header.as_ref())
        .map(|h| {
            (
                h.key.clone(),
                String::from_utf8_lossy(&h.raw_value).into_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn tag_rules_send_tags_upstream_and_replace_client_tags() {
    let (snap, _) = snapshot_tuned(
        UnmappedAction::Baseline,
        FailureMode::FailClosed,
        tag_everything,
    );
    let (shared, capture) = shared(DataPlaneConfig::default(), Some(snap));
    let addr = serve(shared).await;
    let mut h = get("/api/orders/1");
    h.push(("X-Fastwaf-Tags", "spoofed"));
    let (resps, err) = run(addr, vec![headers_msg(&h, true, Some(ROUTE))], None).await;
    assert!(err.is_none(), "{err:?}");
    let Some(Resp::RequestHeaders(hr)) = &resps[0].response else {
        panic!("headers response expected");
    };
    let m = hr
        .response
        .as_ref()
        .and_then(|c| c.header_mutation.as_ref())
        .expect("mutation");
    assert!(m.remove_headers.contains(&"x-fastwaf-tags".to_owned()));
    let tags: Vec<String> = set_headers(m)
        .into_iter()
        .filter(|(k, _)| k == TAGS_HEADER)
        .map(|(_, v)| v)
        .collect();
    assert_eq!(tags, ["office,trusted"]);
    let ev = capture.wait(1).await.remove(0);
    assert_eq!(ev.decision.action, Action::Tag);
    assert_eq!(ev.decision.tags, ["office", "trusted"]);
    let json = serde_json::to_value(&ev).unwrap();
    assert_eq!(json["decision"]["action"], "tag");
    assert_eq!(
        json["decision"]["tags"],
        serde_json::json!(["office", "trusted"])
    );

    let mut post = vec![
        (":method", "POST"),
        (":path", "/api/orders"),
        (":authority", "www.example.com"),
        (":scheme", "http"),
        ("content-type", "application/json"),
        ("x-fastwaf-tags", "spoofed"),
    ];
    post.push(("content-length", "7"));
    let (resps, err) = run(
        addr,
        vec![
            headers_msg(&post, false, Some(ROUTE)),
            body_msg(br#"{"a":1}"#, true),
        ],
        None,
    )
    .await;
    assert!(err.is_none(), "{err:?}");
    let Some(Resp::RequestHeaders(hr)) = &resps[0].response else {
        panic!("headers response expected");
    };
    let m = hr
        .response
        .as_ref()
        .and_then(|c| c.header_mutation.as_ref())
        .expect("mutation");
    assert!(m.remove_headers.contains(&"x-fastwaf-tags".to_owned()));
    assert!(
        set_headers(m).iter().all(|(k, _)| k != TAGS_HEADER),
        "not decided yet"
    );
    let Some(Resp::RequestBody(br)) = &resps[1].response else {
        panic!("body response expected: {:?}", resps[1]);
    };
    let m = br
        .response
        .as_ref()
        .and_then(|c| c.header_mutation.as_ref())
        .expect("mutation");
    assert_eq!(
        set_headers(m),
        [(TAGS_HEADER.to_owned(), "office,trusted".to_owned())]
    );
}
