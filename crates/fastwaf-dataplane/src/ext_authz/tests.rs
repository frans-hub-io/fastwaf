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
use crate::testutil::{shared, snapshot_with};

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
async fn ext_authz_allow_block_partial() {
    let (snap, _) = snapshot_with(UnmappedAction::Baseline, FailureMode::FailClosed);
    let (shared, capture) = shared(DataPlaneConfig::default(), Some(snap));
    let mut c = client(shared).await;

    let r = c
        .check(check(
            "/api/orders/1?q=hi",
            b"",
            Some("demo/ea"),
            &[("x-fastwaf-x", "1")],
        ))
        .await
        .expect("check")
        .into_inner();
    assert_eq!(r.status.as_ref().map(|s| s.code), Some(0));
    let Some(HttpResponse::OkResponse(ok)) = r.http_response else {
        panic!("ok response expected");
    };
    assert_eq!(ok.headers_to_remove, vec!["x-fastwaf-x"]);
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
