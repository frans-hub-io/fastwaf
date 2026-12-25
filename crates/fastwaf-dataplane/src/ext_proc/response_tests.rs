//! The response messages of an ext_proc stream.

use envoy_types::pb::envoy::config::core::v3::{HeaderMap, HeaderValue};
use envoy_types::pb::envoy::service::ext_proc::v3::{
    HttpBody, HttpHeaders, HttpTrailers, ProcessingRequest,
};
use fastwaf_ir::ResponseBodyMode;

use super::*;
use crate::config::DataPlaneConfig;
use crate::mapping::EXT_PROC_ATTRIBUTES_KEY;
use crate::testutil::{shared, words_snapshot};

struct Stream {
    shared: Arc<Shared>,
    st: StreamState,
}

fn map(pairs: &[(&str, &str)]) -> Option<HeaderMap> {
    Some(HeaderMap {
        headers: pairs
            .iter()
            .map(|(k, v)| HeaderValue {
                key: (*k).into(),
                raw_value: v.as_bytes().to_vec(),
                ..Default::default()
            })
            .collect(),
    })
}

impl Stream {
    async fn send(&mut self, request: Req) -> (bool, ProcessingResponse) {
        let mut attrs = Struct::default();
        attrs.fields.insert(
            "xds.route_name".into(),
            string_value("httproute/demo/orders/rule/0/match/0/www_example_com"),
        );
        let msg = ProcessingRequest {
            request: Some(request),
            attributes: std::collections::HashMap::from([(
                EXT_PROC_ATTRIBUTES_KEY.to_owned(),
                attrs,
            )]),
            ..Default::default()
        };
        let metadata = tonic::metadata::MetadataMap::new();
        match handle(&self.shared, &metadata, &mut self.st, msg).await {
            Outcome::Reply(r) => (false, *r),
            Outcome::ReplyAndClose(r) => (true, *r),
            Outcome::Error(s) | Outcome::Fail(s) => panic!("{s}"),
        }
    }

    async fn body(&mut self, data: &str, end: bool) -> (bool, ProcessingResponse) {
        self.send(Req::ResponseBody(HttpBody {
            body: data.as_bytes().to_vec(),
            end_of_stream: end,
            ..Default::default()
        }))
        .await
    }
}

/// A stream after the request and the response head.
async fn responding(mode: ResponseBodyMode) -> (Stream, ProcessingMode) {
    let (_, snapshot) = words_snapshot(mode);
    let (shared, _) = shared(DataPlaneConfig::default(), Some(snapshot));
    let mut s = Stream {
        shared,
        st: StreamState::default(),
    };
    let (_, r) = s
        .send(Req::RequestHeaders(HttpHeaders {
            headers: map(&[
                (":method", "GET"),
                (":path", "/orders"),
                (":authority", "www.example.com"),
                (":scheme", "http"),
            ]),
            end_of_stream: true,
            ..Default::default()
        }))
        .await;
    let first = r.mode_override.expect("mode");
    assert_eq!(first.response_header_mode, HeaderSendMode::Send as i32);
    assert_eq!(first.request_body_mode, BodySendMode::None as i32);
    let (closed, r) = s
        .send(Req::ResponseHeaders(HttpHeaders {
            headers: map(&[(":status", "200"), ("content-type", "text/plain")]),
            ..Default::default()
        }))
        .await;
    assert!(!closed);
    (s, r.mode_override.expect("mode"))
}

fn body_of(r: &ProcessingResponse) -> Option<Vec<u8>> {
    let Some(Resp::ResponseBody(b)) = &r.response else {
        panic!("{r:?}")
    };
    match b
        .response
        .as_ref()?
        .body_mutation
        .as_ref()?
        .mutation
        .clone()?
    {
        Mutation::Body(b) => Some(b),
        m => panic!("{m:?}"),
    }
}

#[tokio::test]
async fn a_buffered_response_body_is_edited() {
    let (mut s, mode) = responding(ResponseBodyMode::Buffered).await;
    assert_eq!(
        mode.response_body_mode,
        BodySendMode::BufferedPartial as i32
    );
    let (closed, r) = s.body("a secret", true).await;
    assert!(!closed);
    assert_eq!(body_of(&r).as_deref(), Some(&b"a ******"[..]));
}

#[tokio::test]
async fn a_streamed_response_is_broken_off_after_its_head() {
    let (mut s, mode) = responding(ResponseBodyMode::Streamed).await;
    assert_eq!(mode.response_body_mode, BodySendMode::Streamed as i32);
    let (closed, r) = s.body("fine so far, ", false).await;
    assert!(!closed);
    assert_eq!(body_of(&r).as_deref(), Some(&b"fine "[..]));
    let (closed, r) = s.body("forbidden", false).await;
    assert!(closed);
    assert!(matches!(r.response, Some(Resp::ImmediateResponse(_))));
}

#[tokio::test]
async fn trailers_cannot_carry_held_back_bytes() {
    let (mut s, _) = responding(ResponseBodyMode::Streamed).await;
    s.body("a tail", false).await;
    let (closed, _) = s
        .send(Req::ResponseTrailers(HttpTrailers {
            trailers: map(&[("x-checksum", "1")]),
        }))
        .await;
    assert!(closed);
}
