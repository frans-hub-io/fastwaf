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
//! response headers `SKIP`, so the body and WebSocket frames never reach the data plane. A gRPC
//! call to a GRPCRoute is answered the same way when nothing decodes its messages; when a decoder
//! does, `mode_override` streams the body and every part is decided before it goes on.
//!
//! Without a snapshot and with `noSnapshotAction: gateway` the stream ends at the request
//! headers with gRPC `UNAVAILABLE` ([`no_snapshot_status`]): Envoy then applies the filter's
//! `failure_mode_allow` (the route's fail mode written by the glue), exactly as for an
//! unreachable data plane. The request is still counted and audited under its request id.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use envoy_types::pb::envoy::config::core::v3::header_value_option::HeaderAppendAction;
use envoy_types::pb::envoy::config::core::v3::{HeaderMap, HeaderValue, HeaderValueOption};
use envoy_types::pb::envoy::extensions::filters::http::ext_proc::v3::ProcessingMode;
use envoy_types::pb::envoy::extensions::filters::http::ext_proc::v3::processing_mode::{
    BodySendMode, HeaderSendMode,
};
use envoy_types::pb::envoy::service::ext_proc::v3::body_mutation::Mutation;
use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_server::{
    ExternalProcessor, ExternalProcessorServer,
};
use envoy_types::pb::envoy::service::ext_proc::v3::processing_request::Request as Req;
use envoy_types::pb::envoy::service::ext_proc::v3::processing_response::Response as Resp;
use envoy_types::pb::envoy::service::ext_proc::v3::{
    BodyMutation, BodyResponse, CommonResponse, HeaderMutation, HeadersResponse, HttpBody,
    HttpHeaders, HttpTrailers, ImmediateResponse, ProcessingRequest, ProcessingResponse,
    TrailersResponse,
};
use envoy_types::pb::envoy::r#type::v3::HttpStatus;
use envoy_types::pb::google::protobuf::{Struct, Value, value::Kind};
use fastwaf_core::names::{
    IMMEDIATE_RESPONSE_DETAILS_PREFIX, METADATA_NAMESPACE, ORIGINAL_REQUEST_HEADERS,
    REQUEST_ID_HEADER, RESERVED_HEADER_PREFIX, TAGS_HEADER,
};
use fastwaf_core::{
    Action, AdapterKind, BindingResolution, ClientIpSource, GatewayKind, HeaderList, RequestHead,
    RequestId, RequestIdSource, ResponseChanges, ResponseHead, RouteKind, Step, StreamEnd, Verdict,
};
use fastwaf_ir::BodyMode;
use fastwaf_ir::plugins::ids::GRPC;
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
}

fn header_bytes(h: &HeaderValue) -> &[u8] {
    if h.raw_value.is_empty() {
        h.value.as_bytes()
    } else {
        &h.raw_value
    }
}

/// The headers of a client that must not reach the backend, named as they were sent: the
/// reserved ones, and [`ORIGINAL_REQUEST_HEADERS`] unless a trusted proxy is in front. A name
/// with `_` for `-` counts too, because some backends cannot tell them apart.
pub(crate) fn removed_headers(
    headers: &HeaderList,
    client: Option<&ClientIpSource>,
) -> Vec<String> {
    let behind_proxy = !matches!(
        client,
        None | Some(ClientIpSource::Peer | ClientIpSource::ProxyProtocol)
    );
    let mut out: Vec<String> = Vec::new();
    for h in headers.iter() {
        // Every name of the two lists begins with one of these.
        if !matches!(h.name.first(), Some(b'x' | b's' | b'p')) {
            continue;
        }
        let name = String::from_utf8_lossy(&h.name);
        let plain = name.replace('_', "-");
        let original = ORIGINAL_REQUEST_HEADERS.contains(&plain.as_str());
        if (plain.starts_with(RESERVED_HEADER_PREFIX)
            || original && !(behind_proxy && plain == name))
            && !out.iter().any(|n| *n == name)
        {
            out.push(name.into_owned());
        }
    }
    out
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
            _ => out.headers.push(key.into_bytes(), value.to_vec()),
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

/// The media type of a gRPC call: `application/grpc` or `application/grpc+<codec>`.
fn is_grpc_media(p: &ParsedHead) -> bool {
    p.headers.first(b"content-type").is_some_and(|v| {
        let essence = v.split(|b| *b == b';').next().unwrap_or(v).trim_ascii();
        essence.eq_ignore_ascii_case(b"application/grpc")
            || essence
                .get(..17)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"application/grpc+"))
    })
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

/// The processing mode of a request whose response is inspected: `request_body` for what is
/// left of the request, then the response head.
fn with_response(request_body: i32) -> ProcessingMode {
    ProcessingMode {
        response_header_mode: HeaderSendMode::Send as i32,
        request_body_mode: request_body,
        ..skip_rest()
    }
}

/// The processing mode from the response head on.
fn response_mode(body: BodySendMode) -> ProcessingMode {
    ProcessingMode {
        response_header_mode: HeaderSendMode::Default as i32,
        response_body_mode: body as i32,
        response_trailer_mode: if body == BodySendMode::None {
            HeaderSendMode::Skip as i32
        } else {
            HeaderSendMode::Send as i32
        },
        ..skip_rest()
    }
}

fn response_mutation(changes: &ResponseChanges) -> Option<HeaderMutation> {
    (!changes.set_headers.is_empty() || !changes.remove_headers.is_empty()).then(|| {
        HeaderMutation {
            set_headers: changes
                .set_headers
                .iter()
                .map(|h| header_option(&String::from_utf8_lossy(&h.name), &h.value))
                .collect(),
            remove_headers: changes.remove_headers.clone(),
        }
    })
}

fn header_list(map: Option<&HeaderMap>) -> HeaderList {
    let mut list = HeaderList::new();
    for hv in map.map(|m| m.headers.as_slice()).unwrap_or_default() {
        list.push(hv.key.clone().into_bytes(), header_bytes(hv).to_vec());
    }
    list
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
    /// The gateway's request body mode, kept when the response mode is overridden before the
    /// body.
    request_body_mode: Option<i32>,
    response: ResponseStage,
    response_streamed: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ResponseStage {
    /// Not inspected (any more).
    #[default]
    Off,
    /// The response head was asked for.
    Head,
    /// The body is inspected.
    Body,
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
                st.request_body_mode = Some(p.request_body_mode);
            }
            on_headers(shared, st, &h, ctx, at, protocol_config.is_some()).await
        }
        _ if st.ex.is_none() => {
            Outcome::Error(Status::invalid_argument("request headers must come first"))
        }
        Req::RequestBody(b) => on_body(st, b, at).await,
        Req::RequestTrailers(t) => on_trailers(st, &t, at).await,
        Req::ResponseHeaders(h) => on_response_headers(st, &h, at).await,
        Req::ResponseBody(b) => on_response_body(st, b, at).await,
        Req::ResponseTrailers(t) => on_response_trailers(st, &t, at).await,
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
    let client = shared.client_ip.resolve_at(
        resolved
            .as_ref()
            .map_or(GatewayKind::Unknown, |r| r.gateway),
        resolved.as_ref().and_then(|r| r.gateway_ref.as_ref()),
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
    let client_source = client.source.clone();
    facts.client_ip_source = client.source;
    facts.client_ip_shared_peer = client.shared_peer;
    // Only the route kind makes it a gRPC call: any other backend may ignore the content type.
    let grpc = resolved
        .as_ref()
        .is_some_and(|r| r.route_kind == Some(RouteKind::GrpcRoute))
        && is_grpc_media(&parsed);
    facts.message_parts = grpc;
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
    let decoded = ex
        .policy()
        .is_some_and(|p| p.ir.extensions.iter().any(|e| e.plugin == GRPC));
    let skip_body = websocket || !ex.needs_body() || (grpc && !decoded);
    head.end_of_stream = h.end_of_stream || skip_body || st.no_body;
    let deadline = ex.message_deadline(at);
    let step = ex.headers(&head, deadline).await;
    let step = ex.settle(step, deadline).await;

    let by_message = grpc && matches!(step, Step::NeedBody) && ex.reads_messages() && !st.streamed;
    if by_message {
        st.streamed = true;
        st.request_body_mode = Some(BodySendMode::Streamed as i32);
    }

    let inspect_response = ex.wants_response();
    let (more, set) = ex.response_request_headers(&parsed.headers);
    let mut remove_headers = removed_headers(&parsed.headers, client_source.as_ref());
    remove_headers.extend(more);
    let mut set_headers: Vec<HeaderValueOption> = set
        .iter()
        .map(|h| header_option(&String::from_utf8_lossy(&h.name), &h.value))
        .collect();
    if inspect_response {
        st.response = ResponseStage::Head;
    }
    let rest = || {
        if inspect_response {
            with_response(BodySendMode::None as i32)
        } else {
            skip_rest()
        }
    };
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
                remove_headers,
            };
            reply(
                Resp::RequestHeaders(HeadersResponse {
                    response: common(Some(mutation)),
                }),
                Some(dynamic_metadata(&rid, v)),
                Some(rest()),
            )
        }
        Step::Continue | Step::NeedBody | Step::Pending(_) => {
            let mutation = HeaderMutation {
                set_headers,
                remove_headers,
            };
            let mode = if matches!(step, Step::Continue) {
                Some(rest())
            } else {
                let body = st.request_body_mode.unwrap_or(if st.streamed {
                    BodySendMode::Streamed as i32
                } else {
                    BodySendMode::BufferedPartial as i32
                });
                if inspect_response {
                    Some(with_response(body))
                } else {
                    by_message.then(|| ProcessingMode {
                        request_body_mode: body,
                        ..skip_rest()
                    })
                }
            };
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
    let list = header_list(t.trailers.as_ref());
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
        Step::Pending(_) => Outcome::Error(Status::internal("trailers without a decision")),
        _ => done,
    }
}

fn refuse_response(ex: &Exchange, v: &Verdict) -> Outcome {
    match immediate_response(ex.request_id(), v) {
        Some(r) => Outcome::ReplyAndClose(Box::new(r)),
        None => Outcome::Error(Status::internal("block without a response")),
    }
}

async fn on_response_headers(st: &mut StreamState, h: &HttpHeaders, at: Instant) -> Outcome {
    let answer = |changes: &ResponseChanges, mode: Option<ProcessingMode>| {
        reply(
            Resp::ResponseHeaders(HeadersResponse {
                response: common(response_mutation(changes)),
            }),
            None,
            mode,
        )
    };
    let Some(ex) = st
        .ex
        .as_mut()
        .filter(|_| st.response == ResponseStage::Head)
    else {
        return answer(&ResponseChanges::default(), None);
    };
    let status = h
        .headers
        .iter()
        .flat_map(|m| &m.headers)
        .find(|hv| hv.key == ":status")
        .and_then(|hv| std::str::from_utf8(header_bytes(hv)).ok()?.parse().ok())
        .unwrap_or(0);
    let mut headers = HeaderList::new();
    for hv in h.headers.iter().flat_map(|m| &m.headers) {
        if !hv.key.starts_with(':') {
            headers.push(
                hv.key.to_ascii_lowercase().into_bytes(),
                header_bytes(hv).to_vec(),
            );
        }
    }
    let head = ResponseHead {
        status,
        headers: &headers,
    };
    let deadline = ex.message_deadline(at);
    let (step, changes) = ex.response_headers(&head, h.end_of_stream, deadline).await;
    match &step {
        Step::Done(v) if v.action == Action::Block => refuse_response(ex, v),
        Step::NeedBody => {
            st.response = ResponseStage::Body;
            st.response_streamed = changes.streamed;
            answer(
                &changes,
                Some(response_mode(if changes.streamed {
                    BodySendMode::Streamed
                } else {
                    BodySendMode::BufferedPartial
                })),
            )
        }
        _ => {
            st.response = ResponseStage::Off;
            answer(&changes, Some(response_mode(BodySendMode::None)))
        }
    }
}

async fn on_response_body(st: &mut StreamState, b: HttpBody, at: Instant) -> Outcome {
    let answer = |changes: ResponseChanges| {
        reply(
            Resp::ResponseBody(BodyResponse {
                response: Some(CommonResponse {
                    header_mutation: response_mutation(&changes),
                    body_mutation: changes.body.map(|b| BodyMutation {
                        mutation: Some(Mutation::Body(b.to_vec())),
                    }),
                    ..Default::default()
                }),
            }),
            None,
            None,
        )
    };
    let Some(ex) = st
        .ex
        .as_mut()
        .filter(|_| st.response == ResponseStage::Body)
    else {
        return answer(ResponseChanges::default());
    };
    let last_delivery = !st.response_streamed || b.end_of_stream;
    let deadline = ex.message_deadline(at);
    let (step, changes) = ex
        .response_body(b.body, b.end_of_stream, last_delivery, deadline)
        .await;
    match &step {
        Step::Done(v) if v.action == Action::Block => refuse_response(ex, v),
        Step::NeedBody => answer(changes),
        _ => {
            st.response = ResponseStage::Off;
            answer(changes)
        }
    }
}

/// Trailers. Envoy takes no body bytes any more, so when some of the body is still held back
/// the response is broken off.
async fn on_response_trailers(st: &mut StreamState, t: &HttpTrailers, at: Instant) -> Outcome {
    let answer = |changes: &ResponseChanges| {
        reply(
            Resp::ResponseTrailers(TrailersResponse {
                header_mutation: response_mutation(changes),
            }),
            None,
            None,
        )
    };
    let stage = std::mem::take(&mut st.response);
    let Some(ex) = st.ex.as_mut().filter(|_| stage != ResponseStage::Off) else {
        return answer(&ResponseChanges::default());
    };
    let deadline = ex.message_deadline(at);
    if stage == ResponseStage::Body {
        let (step, changes) = ex
            .response_body(Vec::<u8>::new(), true, true, deadline)
            .await;
        match &step {
            Step::Done(v) if v.action == Action::Block => return refuse_response(ex, v),
            _ if changes.body.is_some_and(|b| !b.is_empty()) => {
                let v = ex.response_undeliverable();
                return refuse_response(ex, &v);
            }
            _ => {}
        }
    }
    let list = header_list(t.trailers.as_ref());
    let (step, changes) = ex.response_trailers(&list, deadline).await;
    match &step {
        Step::Done(v) if v.action == Action::Block => refuse_response(ex, v),
        _ => answer(&changes),
    }
}

#[cfg(test)]
mod grpc_tests;
#[cfg(test)]
mod response_tests;
#[cfg(test)]
mod tests;
