//! `envoy.service.ext_proc.v3.ExternalProcessor` (contract ADR-01, ADR-08, ADR-09, ADR-31, §3.2,
//! §7.1, §9.3, §10.3).
//!
//! One stream = one HTTP request = one [`Exchange`] on one `Arc<Snapshot>`. Request headers must
//! come first (else `INVALID_ARGUMENT`, and the gateway applies its fail mode). Blocks are
//! `ImmediateResponse`s (status, problem+json or HTML by `Accept`, `x-request-id`,
//! `cache-control: no-store`, `details` = `fastwaf_<reason>`, dynamic metadata under
//! `fastwaf.franshub.io`), after which the stream is closed. The headers response removes every
//! inbound `x-fastwaf-*` header, sets `x-request-id` when FastWAF generated it, and adds
//! `x-fastwaf-tags` for the Tag action; nothing else is mutated (no `:path`, `:authority`,
//! `host`, no route cache clearing). A request decided at the headers (no body, WebSocket
//! upgrade, policy without body inspection) gets `mode_override` with request body `NONE` and
//! response headers `SKIP`, so the body and WebSocket frames never reach the data plane.
//!
//! Without a snapshot and with `noSnapshotAction: gateway` the stream ends at the request
//! headers with gRPC `UNAVAILABLE` ([`no_snapshot_status`]): Envoy then applies the filter's
//! `failure_mode_allow` (the route's fail mode written by the glue), exactly as for an
//! unreachable data plane. The request is still counted and audited under its request id.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use envoy_types::pb::envoy::config::core::v3::header_value_option::HeaderAppendAction;
use envoy_types::pb::envoy::config::core::v3::{HeaderValue, HeaderValueOption};
use envoy_types::pb::envoy::extensions::filters::http::ext_proc::v3::ProcessingMode;
use envoy_types::pb::envoy::extensions::filters::http::ext_proc::v3::processing_mode::{
    BodySendMode, HeaderSendMode,
};
use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_server::{
    ExternalProcessor, ExternalProcessorServer,
};
use envoy_types::pb::envoy::service::ext_proc::v3::processing_request::Request as Req;
use envoy_types::pb::envoy::service::ext_proc::v3::processing_response::Response as Resp;
use envoy_types::pb::envoy::service::ext_proc::v3::{
    BodyResponse, CommonResponse, HeaderMutation, HeadersResponse, HttpBody, HttpHeaders,
    HttpTrailers, ImmediateResponse, ProcessingRequest, ProcessingResponse, TrailersResponse,
};
use envoy_types::pb::envoy::r#type::v3::HttpStatus;
use envoy_types::pb::google::protobuf::{Struct, Value, value::Kind};
use fastwaf_core::names::{
    IMMEDIATE_RESPONSE_DETAILS_PREFIX, METADATA_NAMESPACE, REQUEST_ID_HEADER,
    RESERVED_HEADER_PREFIX, TAGS_HEADER,
};
use fastwaf_core::{
    Action, AdapterKind, BindingResolution, GatewayKind, HeaderList, RequestHead, RequestId,
    RequestIdSource, Step, StreamEnd, Verdict,
};
use fastwaf_ir::BodyMode;
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use crate::client_ip::PeerKind;
use crate::exchange::{Exchange, Facts, no_snapshot_status};
use crate::mapping::{ExtProcContext, MappingInput, Resolved, attribute_str, resolve};
use crate::metrics::{ActiveGuard, AdapterLabels, ParserLabels, UnmappedLabels};
use crate::state::Shared;

/// The ext_proc gRPC service.
#[derive(Clone)]
pub struct ExtProcService {
    shared: Arc<Shared>,
}

impl ExtProcService {
    pub(crate) fn new(shared: Arc<Shared>) -> Self {
        ExtProcService { shared }
    }

    /// The tonic server with the configured message limits.
    pub(crate) fn server(shared: Arc<Shared>) -> ExternalProcessorServer<Self> {
        let max = shared.cfg.grpc.max_message_bytes;
        ExternalProcessorServer::new(Self::new(shared))
            .max_decoding_message_size(max)
            .max_encoding_message_size(max)
    }
}

/// Takes a stream slot or answers `RESOURCE_EXHAUSTED` (§10.1).
pub(crate) fn acquire(
    shared: &Shared,
    adapter: &'static str,
) -> Result<OwnedSemaphorePermit, Status> {
    Arc::clone(&shared.streams)
        .try_acquire_owned()
        .map_err(|_| {
            shared
                .metrics
                .shed
                .get_or_create(&AdapterLabels { adapter })
                .inc();
            Status::resource_exhausted("data plane stream limit reached")
        })
}

#[tonic::async_trait]
impl ExternalProcessor for ExtProcService {
    type ProcessStream = ReceiverStream<Result<ProcessingResponse, Status>>;

    async fn process(
        &self,
        request: Request<Streaming<ProcessingRequest>>,
    ) -> Result<Response<Self::ProcessStream>, Status> {
        let permit = acquire(&self.shared, AdapterKind::ExtProc.as_str())?;
        let metadata = request.metadata().clone();
        let inbound = request.into_inner();
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(run_stream(
            Arc::clone(&self.shared),
            metadata,
            inbound,
            tx,
            permit,
        ));
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

/// The inbound request line and headers of an ext_proc headers message.
#[derive(Debug, Default)]
pub struct ParsedHead {
    /// `:method`.
    pub method: Vec<u8>,
    /// `:path`.
    pub path: Vec<u8>,
    /// `:authority`.
    pub authority: Vec<u8>,
    /// `:scheme`.
    pub scheme: Vec<u8>,
    /// `:protocol` (HTTP/2 extended CONNECT).
    pub protocol: Option<Vec<u8>>,
    /// Headers without pseudo-headers.
    pub headers: HeaderList,
    /// Names of inbound `x-fastwaf-*` headers (removed upstream).
    pub reserved: Vec<String>,
}

fn header_bytes(h: &HeaderValue) -> &[u8] {
    if h.raw_value.is_empty() {
        h.value.as_bytes()
    } else {
        &h.raw_value
    }
}

/// Splits an ext_proc header map into the request line and headers.
pub fn parse_headers(h: &HttpHeaders) -> ParsedHead {
    let mut out = ParsedHead::default();
    let Some(map) = &h.headers else {
        return out;
    };
    for hv in &map.headers {
        let key = hv.key.to_ascii_lowercase();
        let value = header_bytes(hv);
        match key.as_str() {
            ":method" => out.method = value.to_vec(),
            ":path" => out.path = value.to_vec(),
            ":authority" => out.authority = value.to_vec(),
            ":scheme" => out.scheme = value.to_vec(),
            ":protocol" => out.protocol = Some(value.to_vec()),
            k if k.starts_with(':') => {}
            k => {
                if k.starts_with(RESERVED_HEADER_PREFIX) && !out.reserved.iter().any(|r| r == k) {
                    out.reserved.push(k.to_owned());
                }
                out.headers.push(key.clone().into_bytes(), value.to_vec());
            }
        }
    }
    if out.authority.is_empty()
        && let Some(host) = out.headers.first(b"host")
    {
        out.authority = host.to_vec();
    }
    out
}

/// A WebSocket upgrade: `upgrade: websocket` (HTTP/1.1) or `:protocol: websocket` (RFC 8441).
pub fn is_websocket(p: &ParsedHead) -> bool {
    let token = |v: &[u8]| {
        v.split(|c| *c == b',')
            .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"websocket"))
    };
    p.headers.get_all(b"upgrade").any(token) || p.protocol.as_deref().is_some_and(token)
}

/// A WebSocket handshake whose body is skipped: [`is_websocket`], method `GET` (HTTP/1.1
/// upgrade) or `CONNECT` (RFC 8441), and no request body announced (no `transfer-encoding`,
/// no `content-length` other than `0`). Any other request with an upgrade header has its body
/// inspected as usual.
pub fn is_bodyless_websocket(p: &ParsedHead) -> bool {
    let method_ok = matches!(p.method.as_slice(), b"GET" | b"CONNECT");
    let no_body = p.headers.first(b"transfer-encoding").is_none()
        && p.headers
            .get_all(b"content-length")
            .all(|v| v.trim_ascii() == b"0");
    is_websocket(p) && method_ok && no_body
}

/// Parses `source.address` (`ip:port`, `[v6]:port` or a bare IP).
pub fn parse_source_address(s: &str) -> Option<IpAddr> {
    s.parse::<SocketAddr>()
        .map(|a| a.ip())
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok())
}

fn header_option(name: &str, value: &[u8]) -> HeaderValueOption {
    HeaderValueOption {
        header: Some(HeaderValue {
            key: name.to_owned(),
            raw_value: value.to_vec(),
            ..Default::default()
        }),
        append_action: HeaderAppendAction::OverwriteIfExistsOrAdd as i32,
        ..Default::default()
    }
}

fn string_value(s: impl Into<String>) -> Value {
    Value {
        kind: Some(Kind::StringValue(s.into())),
    }
}

/// `dynamic_metadata` for a decision: `fastwaf.franshub.io: {requestId, action, reason, score}`
/// plus the verdict's gateway metadata.
pub fn dynamic_metadata(rid: &RequestId, v: &Verdict) -> Struct {
    let mut inner = Struct::default();
    for (k, val) in &v.gateway_metadata {
        inner.fields.insert(k.clone(), string_value(val.clone()));
    }
    inner
        .fields
        .insert("requestId".into(), string_value(rid.as_str()));
    inner
        .fields
        .insert("action".into(), string_value(v.action.as_str()));
    inner
        .fields
        .insert("reason".into(), string_value(v.reason.as_str()));
    inner.fields.insert(
        "score".into(),
        Value {
            kind: Some(Kind::NumberValue(f64::from(v.score))),
        },
    );
    let mut outer = Struct::default();
    outer.fields.insert(
        METADATA_NAMESPACE.into(),
        Value {
            kind: Some(Kind::StructValue(inner)),
        },
    );
    outer
}

/// The `ImmediateResponse` for a block verdict.
pub fn immediate_response(rid: &RequestId, v: &Verdict) -> Option<ProcessingResponse> {
    let block = v.block.as_ref()?;
    Some(ProcessingResponse {
        response: Some(Resp::ImmediateResponse(ImmediateResponse {
            status: Some(HttpStatus {
                code: i32::from(block.status),
            }),
            headers: Some(HeaderMutation {
                set_headers: block
                    .headers
                    .iter()
                    .map(|h| header_option(&String::from_utf8_lossy(&h.name), &h.value))
                    .collect(),
                remove_headers: Vec::new(),
            }),
            body: block.body.to_vec(),
            grpc_status: None,
            details: format!("{IMMEDIATE_RESPONSE_DETAILS_PREFIX}{}", v.reason.as_str()),
        })),
        dynamic_metadata: Some(dynamic_metadata(rid, v)),
        ..Default::default()
    })
}

fn skip_rest() -> ProcessingMode {
    ProcessingMode {
        request_header_mode: HeaderSendMode::Default as i32,
        response_header_mode: HeaderSendMode::Skip as i32,
        request_body_mode: BodySendMode::None as i32,
        response_body_mode: BodySendMode::None as i32,
        request_trailer_mode: HeaderSendMode::Default as i32,
        response_trailer_mode: HeaderSendMode::Default as i32,
    }
}

fn tags_value(v: &Verdict) -> Option<Vec<u8>> {
    (v.action != Action::Block && !v.tags.is_empty()).then(|| v.tags.join(",").into_bytes())
}

enum Outcome {
    Reply(Box<ProcessingResponse>),
    ReplyAndClose(Box<ProcessingResponse>),
    /// A protocol error from the gateway's side.
    Error(Status),
    /// The data plane fails the call on purpose so the gateway applies its fail mode.
    Fail(Status),
}

#[derive(Default)]
struct StreamState {
    ex: Option<Exchange>,
    decided: bool,
    streamed: bool,
    /// The gateway's processing mode sends no request body (`request_body_mode: NONE`).
    no_body: bool,
}

async fn run_stream(
    shared: Arc<Shared>,
    grpc_metadata: tonic::metadata::MetadataMap,
    mut inbound: Streaming<ProcessingRequest>,
    out: mpsc::Sender<Result<ProcessingResponse, Status>>,
    _permit: OwnedSemaphorePermit,
) {
    let _active = ActiveGuard::new(
        &shared.metrics.streams_active,
        AdapterKind::ExtProc.as_str(),
    );
    let mut st = StreamState::default();
    let end = loop {
        let msg = match inbound.message().await {
            Ok(Some(m)) => m,
            Ok(None) => {
                break if st.decided || st.ex.is_none() {
                    StreamEnd::Completed
                } else {
                    StreamEnd::ClientAborted
                };
            }
            // Envoy resets the stream once it has the decision instead of half-closing it.
            Err(_) if st.decided => break StreamEnd::Completed,
            Err(_) => break StreamEnd::GatewayError,
        };
        let observe = msg.observability_mode;
        match handle(&shared, &grpc_metadata, &mut st, msg).await {
            Outcome::Reply(r) => {
                if !observe && out.send(Ok(*r)).await.is_err() {
                    break StreamEnd::ClientAborted;
                }
            }
            Outcome::ReplyAndClose(r) => {
                if !observe {
                    let _ = out.send(Ok(*r)).await;
                }
                break StreamEnd::Completed;
            }
            Outcome::Error(status) => {
                let _ = out.send(Err(status)).await;
                break StreamEnd::GatewayError;
            }
            Outcome::Fail(status) => {
                let _ = out.send(Err(status)).await;
                break StreamEnd::Completed;
            }
        }
    };
    if let Some(ex) = st.ex.take() {
        ex.finish(end);
    }
}

fn reply(r: Resp, metadata: Option<Struct>, mode: Option<ProcessingMode>) -> Outcome {
    Outcome::Reply(Box::new(ProcessingResponse {
        response: Some(r),
        dynamic_metadata: metadata,
        mode_override: mode,
        ..Default::default()
    }))
}

fn common(mutation: Option<HeaderMutation>) -> Option<CommonResponse> {
    Some(CommonResponse {
        header_mutation: mutation,
        ..Default::default()
    })
}

async fn handle(
    shared: &Arc<Shared>,
    grpc_metadata: &tonic::metadata::MetadataMap,
    st: &mut StreamState,
    msg: ProcessingRequest,
) -> Outcome {
    let at = Instant::now();
    let ProcessingRequest {
        request,
        attributes,
        metadata_context,
        protocol_config,
        ..
    } = msg;
    let Some(request) = request else {
        return Outcome::Error(Status::invalid_argument("empty processing request"));
    };
    match request {
        Req::RequestHeaders(h) => {
            if st.ex.is_some() {
                return Outcome::Error(Status::invalid_argument("request headers sent twice"));
            }
            let ctx = ExtProcContext {
                attributes: &attributes,
                metadata_context: metadata_context.as_ref(),
                grpc_metadata,
            };
            if let Some(p) = &protocol_config {
                st.streamed = p.request_body_mode == BodySendMode::Streamed as i32;
                st.no_body = p.request_body_mode == BodySendMode::None as i32;
            }
            on_headers(shared, st, &h, ctx, at, protocol_config.is_some()).await
        }
        _ if st.ex.is_none() => {
            Outcome::Error(Status::invalid_argument("request headers must come first"))
        }
        Req::RequestBody(b) => on_body(st, b, at).await,
        Req::RequestTrailers(t) => on_trailers(st, &t, at).await,
        Req::ResponseHeaders(_) => reply(
            Resp::ResponseHeaders(HeadersResponse {
                response: common(None),
            }),
            None,
            None,
        ),
        Req::ResponseBody(_) => reply(
            Resp::ResponseBody(BodyResponse {
                response: common(None),
            }),
            None,
            None,
        ),
        Req::ResponseTrailers(_) => reply(
            Resp::ResponseTrailers(TrailersResponse::default()),
            None,
            None,
        ),
    }
}

pub(crate) fn note_resolution(shared: &Shared, r: &Resolved) {
    if let BindingResolution::Unmapped { reason } = &r.resolution {
        shared
            .metrics
            .unmapped
            .get_or_create(&UnmappedLabels {
                gateway: r.gateway.as_str(),
                reason: reason.as_str(),
            })
            .inc();
    }
    if let Some(e) = &r.error {
        shared
            .metrics
            .parse_errors
            .get_or_create(&ParserLabels {
                parser: "route_metadata",
                reason: e.reason(),
            })
            .inc();
        tracing::warn!(
            gateway = r.gateway.as_str(),
            reason = e.reason(),
            "gateway mapping data rejected"
        );
    }
}

async fn on_headers(
    shared: &Arc<Shared>,
    st: &mut StreamState,
    h: &HttpHeaders,
    ctx: ExtProcContext<'_>,
    at: Instant,
    has_protocol_config: bool,
) -> Outcome {
    let snapshot = shared.snapshot();
    let parsed = parse_headers(h);
    let resolved = snapshot
        .as_ref()
        .map(|s| resolve(&shared.adapters, &MappingInput::ExtProc(ctx), s));
    if let Some(r) = &resolved {
        note_resolution(shared, r);
    }
    let gateway_id = parsed.headers.first(REQUEST_ID_HEADER.as_bytes());
    let (rid, source) = RequestId::adopt_or_generate(gateway_id);
    let websocket = is_bodyless_websocket(&parsed);
    let peer = attribute_str(ctx.attributes, "source.address")
        .ok()
        .flatten()
        .and_then(parse_source_address);
    let client = shared.client_ip.resolve(
        resolved
            .as_ref()
            .map_or(GatewayKind::Unknown, |r| r.gateway),
        PeerKind::Envoy,
        peer,
        &parsed.headers,
    );
    let mut head = RequestHead {
        method: &parsed.method,
        path_and_query: &parsed.path,
        authority: &parsed.authority,
        scheme: &parsed.scheme,
        headers: &parsed.headers,
        client_ip: client.ip,
        gateway_request_id: gateway_id
            .filter(|v| v.len() <= RequestHead::MAX_GATEWAY_REQUEST_ID_LEN),
        trace_parent: parsed.headers.first(b"traceparent"),
        end_of_stream: h.end_of_stream,
    };
    let mut facts = Facts::from_head(&head, shared.cfg.test_mode.ftw_markers);
    facts.client_ip_source = client.source;
    facts.client_ip_shared_peer = client.shared_peer;
    let mut ex = Exchange::begin(
        Arc::clone(shared),
        AdapterKind::ExtProc,
        snapshot,
        resolved.as_ref(),
        rid.clone(),
        facts,
    );
    if ex.gateway_decides() {
        st.ex = Some(ex);
        return Outcome::Fail(no_snapshot_status(&rid));
    }
    if !has_protocol_config {
        st.streamed = ex
            .policy()
            .is_some_and(|p| p.ir.body.mode == BodyMode::Streamed);
    }
    let skip_body = websocket || !ex.needs_body();
    head.end_of_stream = h.end_of_stream || skip_body || st.no_body;
    let deadline = ex.message_deadline(at);
    let step = ex.headers(&head, deadline).await;
    let step = ex.settle(step, deadline).await;

    let mut set_headers = Vec::new();
    if source == RequestIdSource::Generated {
        set_headers.push(header_option(REQUEST_ID_HEADER, rid.as_str().as_bytes()));
    }
    let outcome = match &step {
        Step::Done(v) if v.action == Action::Block => match immediate_response(&rid, v) {
            Some(r) => Outcome::ReplyAndClose(Box::new(r)),
            None => Outcome::Error(Status::internal("block without a response")),
        },
        Step::Done(v) => {
            st.decided = true;
            if let Some(tags) = tags_value(v) {
                set_headers.push(header_option(TAGS_HEADER, &tags));
            }
            let mutation = HeaderMutation {
                set_headers,
                remove_headers: parsed.reserved.clone(),
            };
            reply(
                Resp::RequestHeaders(HeadersResponse {
                    response: common(Some(mutation)),
                }),
                Some(dynamic_metadata(&rid, v)),
                Some(skip_rest()),
            )
        }
        Step::Continue | Step::NeedBody | Step::Pending(_) => {
            let mutation = HeaderMutation {
                set_headers,
                remove_headers: parsed.reserved.clone(),
            };
            let mode = matches!(step, Step::Continue).then(skip_rest);
            reply(
                Resp::RequestHeaders(HeadersResponse {
                    response: common(Some(mutation)),
                }),
                None,
                mode,
            )
        }
    };
    st.ex = Some(ex);
    outcome
}

async fn on_body(st: &mut StreamState, b: HttpBody, at: Instant) -> Outcome {
    let continue_body = |mutation: Option<HeaderMutation>, md: Option<Struct>| {
        reply(
            Resp::RequestBody(BodyResponse {
                response: common(mutation),
            }),
            md,
            None,
        )
    };
    let Some(ex) = st.ex.as_mut() else {
        return Outcome::Error(Status::invalid_argument("request headers must come first"));
    };
    if st.decided {
        return continue_body(None, None);
    }
    let last_delivery = !st.streamed || b.end_of_stream;
    let deadline = ex.message_deadline(at);
    let step = ex
        .body(b.body, b.end_of_stream, last_delivery, deadline)
        .await;
    match &step {
        Step::Done(v) if v.action == Action::Block => {
            match immediate_response(ex.request_id(), v) {
                Some(r) => Outcome::ReplyAndClose(Box::new(r)),
                None => Outcome::Error(Status::internal("block without a response")),
            }
        }
        Step::Done(v) => {
            st.decided = true;
            let mutation = tags_value(v).map(|t| HeaderMutation {
                set_headers: vec![header_option(TAGS_HEADER, &t)],
                remove_headers: Vec::new(),
            });
            continue_body(mutation, Some(dynamic_metadata(ex.request_id(), v)))
        }
        _ => continue_body(None, None),
    }
}

async fn on_trailers(st: &mut StreamState, t: &HttpTrailers, at: Instant) -> Outcome {
    let Some(ex) = st.ex.as_mut() else {
        return Outcome::Error(Status::invalid_argument("request headers must come first"));
    };
    let done = reply(
        Resp::RequestTrailers(TrailersResponse::default()),
        None,
        None,
    );
    if st.decided {
        return done;
    }
    let mut list = HeaderList::new();
    if let Some(map) = &t.trailers {
        for hv in &map.headers {
            list.push(hv.key.clone().into_bytes(), header_bytes(hv).to_vec());
        }
    }
    let deadline = ex.message_deadline(at);
    match ex.trailers(&list, deadline).await {
        Step::Done(v) if v.action == Action::Block => match immediate_response(ex.request_id(), &v)
        {
            Some(r) => Outcome::ReplyAndClose(Box::new(r)),
            None => Outcome::Error(Status::internal("block without a response")),
        },
        Step::Done(v) => {
            st.decided = true;
            reply(
                Resp::RequestTrailers(TrailersResponse::default()),
                Some(dynamic_metadata(ex.request_id(), &v)),
                None,
            )
        }
        _ => done,
    }
}

#[cfg(test)]
mod tests;
