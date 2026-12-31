use std::collections::HashMap;
use std::sync::Arc;

use envoy_types::pb::envoy::config::core::v3::{HeaderMap, HeaderValue};
use envoy_types::pb::envoy::service::auth::v3::attribute_context::{
    HttpRequest, Request as AttrRequest,
};
use envoy_types::pb::envoy::service::auth::v3::authorization_client::AuthorizationClient;
use envoy_types::pb::envoy::service::auth::v3::{AttributeContext, CheckRequest};
use fastwaf_ir::{FailureMode, UnmappedAction};

use super::*;
use crate::config::DataPlaneConfig;
use crate::mapping::EXT_AUTHZ_BINDING_KEY;
use crate::testutil::{shared, snapshot_tuned, snapshot_with, tag_everything};

async fn client(shared: Arc<Shared>) -> AuthorizationClient<tonic::transport::Channel> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(ExtAuthzService::server(shared))
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener))
            .await;
    });
    AuthorizationClient::connect(format!("http://{addr}"))
        .await
        .expect("connect")
}

fn check(path: &str, body: &[u8], binding: Option<&str>, headers: &[(&str, &str)]) -> CheckRequest {
    let mut ctx = HashMap::new();
    if let Some(b) = binding {
        ctx.insert(EXT_AUTHZ_BINDING_KEY.to_owned(), b.to_owned());
    }
    CheckRequest {
        attributes: Some(AttributeContext {
            request: Some(AttrRequest {
                http: Some(HttpRequest {
                    method: if body.is_empty() {
                        "GET".into()
                    } else {
                        "POST".into()
                    },
                    path: path.into(),
                    host: "www.example.com".into(),
                    scheme: "https".into(),
                    header_map: Some(HeaderMap {
                        headers: headers
                            .iter()
                            .map(|(k, v)| HeaderValue {
                                key: (*k).into(),
                                raw_value: v.as_bytes().to_vec(),
                                ..Default::default()
                            })
                            .collect(),
                    }),
                    raw_body: body.to_vec(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            context_extensions: ctx,
            ..Default::default()
        }),
    }
}

#[tokio::test]
async fn no_snapshot_fails_the_call_so_the_gateway_fail_mode_applies() {
    let (empty, capture) = shared(DataPlaneConfig::default(), None);
    let mut c = client(Arc::clone(&empty)).await;
    let err = c
        .check(check(
            "/api/orders/1",
            b"",
            Some("demo/orders"),
            &[("x-request-id", "gw-req-2")],
        ))
        .await
        .expect_err("a failed call, not a CheckResponse");
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert_eq!(err.message(), "fastwaf_no_snapshot;request_id=gw-req-2");
    let ev = capture.wait(1).await.remove(0);
    assert_eq!(ev.request_id.as_str(), "gw-req-2");
    assert_eq!(ev.decision.reason, Reason::NoSnapshot);
    assert_eq!(ev.notes, vec![fastwaf_core::AuditNote::gateway_fail_mode()]);
    assert!(empty.metrics.encode().contains(
        "fastwaf_failure_mode_applied_total{policy=\"unmapped\",failure_mode=\"gateway\",reason=\"no_snapshot\"} 1"
    ));

    let mut cfg = DataPlaneConfig::default();
    cfg.snapshot.no_snapshot_action = crate::config::NoSnapshotAction::FailClosed;
    let (closed, _) = shared(cfg, None);
    let r = client(closed)
        .await
        .check(check("/api/orders/1", b"", Some("demo/orders"), &[]))
        .await
        .expect("a CheckResponse")
        .into_inner();
    assert_eq!(r.status.map(|s| s.code), Some(RPC_PERMISSION_DENIED));
}

#[tokio::test]
async fn ext_authz_allow_block_partial() {
    let (snap, _) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let (shared, capture) = shared(DataPlaneConfig::default(), Some(snap));
    let mut c = client(shared).await;

    let r = c
        .check(check(
            "/api/orders/1?q=hi",
            b"",
            Some("demo/ea"),
            &[
                ("x-fastwaf-x", "1"),
                ("X_Fastwaf_Tags", "1"),
                ("x-original-url", "/a"),
                ("x_rewrite_url", "/a"),
                ("x-http-method-override", "PUT"),
            ],
        ))
        .await
        .expect("check")
        .into_inner();
    assert_eq!(r.status.as_ref().map(|s| s.code), Some(0));
    let Some(HttpResponse::OkResponse(ok)) = r.http_response else {
        panic!("ok response expected");
    };
    let mut removed = ok.headers_to_remove;
    removed.sort();
    assert_eq!(
        removed,
        [
            "x-fastwaf-x",
            "x-original-url",
            "x_fastwaf_tags",
            "x_rewrite_url"
        ]
    );
    assert!(ok.headers.iter().any(|h| {
        h.header
            .as_ref()
            .is_some_and(|h| h.key == REQUEST_ID_HEADER)
    }));

    let r = c
        .check(check(
            "/api/orders/1?q=1%27%20or%201%3D1--",
            b"",
            Some("demo/ea"),
            &[],
        ))
        .await
        .expect("check")
        .into_inner();
    assert_eq!(r.status.as_ref().map(|s| s.code), Some(7));
    let Some(HttpResponse::DeniedResponse(d)) = r.http_response else {
        panic!("denied expected");
    };
    assert_eq!(d.status.as_ref().map(|s| s.code), Some(403));
    assert!(d.body.contains("requestId"));
    let ev = capture.wait(1).await.remove(0);
    assert_eq!(
        ev.binding.reference.as_deref(),
        Some("externalauth/demo/ea")
    );
    assert_eq!(ev.adapter, AdapterKind::ExtAuthz);

    let r = c
        .check(check(
            "/api/orders",
            &[b'a'; 100],
            Some("demo/ea"),
            &[
                ("x-envoy-auth-partial-body", "true"),
                ("content-type", "text/plain"),
            ],
        ))
        .await
        .expect("check")
        .into_inner();
    let Some(HttpResponse::DeniedResponse(d)) = r.http_response else {
        panic!("partial body denied");
    };
    assert_eq!(d.status.as_ref().map(|s| s.code), Some(413));

    let r = c
        .check(check(
            "/x?q=%3Cscript%3Ealert(1)%3C/script%3E",
            b"",
            None,
            &[],
        ))
        .await
        .expect("check")
        .into_inner();
    assert_eq!(
        r.status.as_ref().map(|s| s.code),
        Some(7),
        "unmapped runs the baseline"
    );
}

#[tokio::test]
async fn tag_rules_send_tags_upstream_and_remove_client_tags() {
    let (snap, _) = snapshot_tuned(
        UnmappedAction::Baseline,
        FailureMode::FailClosed,
        tag_everything,
    );
    let (shared, _) = shared(DataPlaneConfig::default(), Some(snap));
    let r = client(shared)
        .await
        .check(check(
            "/api/orders/1",
            b"",
            Some("demo/ea"),
            &[("x-fastwaf-tags", "spoofed")],
        ))
        .await
        .expect("check")
        .into_inner();
    let Some(HttpResponse::OkResponse(ok)) = r.http_response else {
        panic!("ok response expected");
    };
    assert_eq!(ok.headers_to_remove, vec!["x-fastwaf-tags"]);
    let tags: Vec<String> = ok
        .headers
        .iter()
        .filter_map(|o| o.header.as_ref())
        .filter(|h| h.key == TAGS_HEADER)
        .map(|h| String::from_utf8_lossy(&h.raw_value).into_owned())
        .collect();
    assert_eq!(tags, ["office,trusted"]);
}

#[tokio::test]
async fn a_body_the_gateway_does_not_send_is_noted_and_counted() {
    let (snap, _) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let (shared, capture) = shared(DataPlaneConfig::default(), Some(snap));
    let metrics = Arc::clone(&shared);
    let mut c = client(shared).await;
    let mut req = check(
        "/api/orders",
        b"",
        Some("demo/ea"),
        &[
            ("content-type", "application/json"),
            ("content-length", "48"),
        ],
    );
    if let Some(http) = req
        .attributes
        .as_mut()
        .and_then(|a| a.request.as_mut())
        .and_then(|r| r.http.as_mut())
    {
        http.method = "POST".into();
    }
    let r = c.check(req).await.expect("check").into_inner();
    assert_eq!(r.status.as_ref().map(|s| s.code), Some(0));
    let ev = capture.wait(1).await.remove(0);
    assert_eq!(ev.decision.action, Action::Log);
    assert_eq!(
        ev.notes,
        vec![fastwaf_core::AuditNote::body_not_delivered()]
    );
    assert!(
        metrics
            .metrics
            .encode()
            .contains("fastwaf_body_not_delivered_total{adapter=\"ext_authz\"} 1")
    );
}
