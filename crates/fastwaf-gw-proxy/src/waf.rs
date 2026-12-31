//! The WAF engine behind the HTTP core's inspection hook: [`WafInspector`] turns a canonical
//! request into the engine's view of it and the engine's decision into the core's.
//!
//! The engine sees what the backend gets, plus the headers that the core takes out of the
//! canonical list because only the proxy writes them (`Host`, `Content-Length`, and `Upgrade`
//! of a WebSocket handshake). Any error means no decision, and the core refuses the request, or
//! the response when it is inspected. The failure mode of a policy is the engine's matter.

use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use fastwaf_core::names::REQUEST_ID_HEADER;
use fastwaf_core::{
    AuditRequest, BindingKey, BlockResponse, ClientIpSource, HeaderList, HeaderPair,
    MessageDirection, MessageKind, RequestId, RouteKind, StreamEnd,
};
use fastwaf_dataplane::embedded::{
    self, EmbeddedError, EmbeddedHead, EmbeddedWaf, HeadChanges, ResponseEdit,
};
use fastwaf_dataplane::exchange::{self, MessageStream};
use fastwaf_dataplane::live::{self, LiveEvent, LiveTap};
use fastwaf_http_core::{
    Answered, BodyDecision, BodyDelivery, ClientSource, DenyResponse, HeadDecision, HeaderChanges,
    HookFuture, Inspection, Inspector, MessageDecision, MessageInspection, Observer, OnFailure,
    RequestEnd, RequestHead, ResponseBodyDecision, ResponseDecision, ResponseDelivery,
    ResponseHead, ResponseTrailersDecision, WebSocketMessage,
};
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};

use crate::audit::GATEWAY;
use crate::http::RouteContext;

/// The id of a route in the HTTP core's route table.
pub fn route_id(kind: RouteKind, namespace: &str, name: &str) -> String {
    let kind = match kind {
        RouteKind::HttpRoute => "HTTPRoute",
        RouteKind::GrpcRoute => "GRPCRoute",
    };
    format!("{kind}/{namespace}/{name}")
}

/// The WAF bindings of a matched rule, the most specific first.
fn bindings(id: &str, rule: usize) -> Option<Vec<BindingKey>> {
    let mut parts = id.split('/');
    let (kind, namespace, name) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let kind = match kind {
        "HTTPRoute" => RouteKind::HttpRoute,
        "GRPCRoute" => RouteKind::GrpcRoute,
        _ => return None,
    };
    let rule = u32::try_from(rule).ok()?;
    Some(
        [Some(rule), None]
            .into_iter()
            .map(|rule| BindingKey::Route {
                kind,
                namespace: namespace.to_owned(),
                name: name.to_owned(),
                rule,
            })
            .collect(),
    )
}

/// Inspects every routed request with the in-process WAF.
pub struct WafInspector {
    waf: Arc<EmbeddedWaf>,
    live: LiveTap,
}

/// Reports answers to the live view, with the id and the route of an inspected request.
struct LiveAnswers {
    live: LiveTap,
    inspected: Option<(Arc<RequestHead>, Arc<OnceLock<RequestId>>)>,
}

impl Observer for LiveAnswers {
    fn answered(&self, answer: Answered) {
        let matched = self
            .inspected
            .as_ref()
            .and_then(|(h, _)| h.matched.as_ref());
        let refused = answer.reason.is_some()
            && (answer.status.is_client_error() || answer.status.is_server_error());
        self.live.send(LiveEvent {
            request_id: self
                .inspected
                .as_ref()
                .and_then(|(_, id)| id.get().cloned()),
            gateway: GATEWAY,
            binding: matched.map(|m| match m.route.split_once('/') {
                Some((kind, rest)) => format!("{}/{rest}/rule/{}", kind.to_lowercase(), m.rule),
                None => m.route.to_string(),
            }),
            client_ip: Some(answer.client),
            method: answer.method,
            host: answer.host,
            path: AuditRequest::truncate_path(&answer.path),
            action: if refused { "block" } else { "allow" },
            status: Some(answer.status.as_u16()),
            reason: answer.reason.unwrap_or("answered".into()),
            ..LiveEvent::now(live::RESPONSE)
        });
    }
}

impl WafInspector {
    /// An inspector on `waf` that reports answers to `live`.
    pub fn new(waf: Arc<EmbeddedWaf>, live: LiveTap) -> Self {
        WafInspector { waf, live }
    }
}

impl Inspector for WafInspector {
    fn start(&self, head: Arc<RequestHead>) -> Box<dyn Inspection> {
        Box::new(WafInspection {
            waf: Arc::clone(&self.waf),
            live: self.live.clone(),
            id: Arc::default(),
            head,
            running: None,
            response: false,
            messages: None,
            request_held: 0,
            response_held: 0,
        })
    }

    fn observer(&self) -> Option<Arc<dyn Observer>> {
        self.live.active().then(|| {
            Arc::new(LiveAnswers {
                live: self.live.clone(),
                inspected: None,
            }) as Arc<dyn Observer>
        })
    }
}

struct WafInspection {
    waf: Arc<EmbeddedWaf>,
    live: LiveTap,
    /// The request id, once the engine has given one.
    id: Arc<OnceLock<RequestId>>,
    head: Arc<RequestHead>,
    running: Option<embedded::Inspection>,
    /// The policy inspects the response.
    response: bool,
    messages: Option<MessageStream>,
    /// What the engine keeps of the request body.
    request_held: u64,
    /// What the engine keeps of the response body.
    response_held: u64,
}

impl WafInspection {
    fn running(&self) -> Result<&embedded::Inspection, EmbeddedError> {
        self.running.as_ref().ok_or(EmbeddedError::Lost)
    }
}

fn append(list: &mut HeaderList, headers: &HeaderMap) {
    for (name, value) in headers {
        list.push(
            Bytes::copy_from_slice(name.as_str().as_bytes()),
            Bytes::copy_from_slice(value.as_bytes()),
        );
    }
}

fn client_source(head: &RequestHead, proxied: bool) -> ClientIpSource {
    match &head.client_source {
        ClientSource::Peer if proxied => ClientIpSource::ProxyProtocol,
        ClientSource::Peer => ClientIpSource::Peer,
        ClientSource::XForwardedFor(n) => ClientIpSource::XForwardedFor(*n),
        ClientSource::Forwarded(n) => ClientIpSource::Forwarded(*n),
        ClientSource::Header(name) => ClientIpSource::Header(name.as_str().into()),
    }
}

/// A gRPC call to a GRPCRoute. Any other body there is inspected as usual.
fn is_grpc(head: &RequestHead) -> bool {
    let route = head.matched.as_ref().map_or("", |m| &m.route);
    let media = head.headers.get(CONTENT_TYPE).map(HeaderValue::as_bytes);
    route.starts_with("GRPCRoute/")
        && media.is_some_and(|v| {
            let essence = v.split(|b| *b == b';').next().unwrap_or(v).trim_ascii();
            essence.eq_ignore_ascii_case(b"application/grpc")
                || essence
                    .get(..17)
                    .is_some_and(|p| p.eq_ignore_ascii_case(b"application/grpc+"))
        })
}

fn engine_head(head: &RequestHead, proxied: bool) -> EmbeddedHead {
    let mut headers = HeaderList::new();
    headers.push(&b"host"[..], head.authority.clone().into_bytes());
    append(&mut headers, &head.headers);
    if let Some(n) = head.content_length {
        headers.push(&b"content-length"[..], n.to_string().into_bytes());
    }
    if head.websocket {
        headers.push(&b"upgrade"[..], &b"websocket"[..]);
    }
    EmbeddedHead {
        method: Bytes::copy_from_slice(head.method.as_str().as_bytes()),
        path_and_query: head.target().into(),
        authority: head.authority.clone().into(),
        scheme: Bytes::from_static(head.scheme.as_bytes()),
        headers,
        client_ip: Some(head.client),
        client_ip_source: Some(client_source(head, proxied)),
        client_ja4: head.tls_fingerprint.as_deref().and_then(|j| j.parse().ok()),
        end_of_stream: !head.body_inspectable,
        grpc: is_grpc(head),
    }
}

fn deny(block: &BlockResponse) -> Result<DenyResponse, http::Error> {
    let mut headers = HeaderMap::with_capacity(block.headers.len());
    for h in &block.headers {
        headers.append(
            HeaderName::from_bytes(&h.name)?,
            HeaderValue::from_bytes(&h.value)?,
        );
    }
    Ok(DenyResponse {
        status: StatusCode::from_u16(block.status)?,
        headers,
        body: block.body.clone(),
    })
}

fn tags(value: Option<Bytes>) -> Result<HeaderChanges, http::Error> {
    let mut out = HeaderChanges::default();
    if let Some(v) = value {
        out.set.push((
            HeaderName::from_static(HeadChanges::TAGS_HEADER),
            HeaderValue::from_maybe_shared(v)?,
        ));
    }
    Ok(out)
}

fn edit(out: &mut HeaderChanges, remove: &[String], set: &[HeaderPair]) -> Result<(), http::Error> {
    for name in remove {
        out.remove.push(HeaderName::from_bytes(name.as_bytes())?);
    }
    for h in set {
        out.set.push((
            HeaderName::from_bytes(&h.name)?,
            HeaderValue::from_bytes(&h.value)?,
        ));
    }
    Ok(())
}

/// The changes to a response, and whether its length is no longer known. The core writes the
/// length itself.
fn response_changes(changes: &ResponseEdit) -> Result<(HeaderChanges, bool), http::Error> {
    let mut out = HeaderChanges::default();
    edit(&mut out, &changes.remove, &changes.set)?;
    let before = out.remove.len();
    out.remove.retain(|n| n != CONTENT_LENGTH);
    out.set.retain(|(n, _)| n != CONTENT_LENGTH);
    let unknown = out.remove.len() < before;
    Ok((out, unknown))
}

fn head_changes(changes: HeadChanges, request_id: &str) -> Result<HeaderChanges, http::Error> {
    let mut out = tags(changes.tags)?;
    edit(&mut out, &changes.remove, &changes.set)?;
    out.set.push((
        HeaderName::from_static(REQUEST_ID_HEADER),
        HeaderValue::from_str(request_id)?,
    ));
    Ok(out)
}

fn body_decision(d: embedded::BodyDecision) -> Result<BodyDecision, http::Error> {
    Ok(match d {
        embedded::BodyDecision::Continue { .. } => BodyDecision::Continue,
        embedded::BodyDecision::Allow(t) => BodyDecision::Allow(tags(t)?),
        embedded::BodyDecision::Deny(b) => BodyDecision::Deny(deny(&b)?),
    })
}

impl Inspection for WafInspection {
    fn head(&mut self) -> HookFuture<'_, HeadDecision> {
        Box::pin(async move {
            let matched = self
                .head
                .matched
                .as_ref()
                .ok_or("request without a route")?;
            let keys = bindings(&matched.route, matched.rule).ok_or("unknown route id")?;
            let context = matched
                .context
                .as_ref()
                .and_then(|c| c.downcast_ref::<RouteContext>())
                .ok_or("route without its policies")?;
            let (running, decision) = self
                .waf
                .inspect_in(
                    Some(Arc::clone(&context.policies)),
                    context.observes(),
                    keys,
                    engine_head(&self.head, context.proxied),
                )
                .await?;
            let _ = self.id.set(running.request_id().clone());
            let id = running.request_id().as_str().to_owned();
            if let embedded::HeadDecision::Allow(c) | embedded::HeadDecision::NeedBody(c, _) =
                &decision
            {
                self.response = c.response;
            }
            if self.head.websocket && matches!(decision, embedded::HeadDecision::Allow(_)) {
                self.messages = running.messages().await?;
            }
            self.running = Some(running);
            Ok(match decision {
                embedded::HeadDecision::Allow(c) => HeadDecision::Allow(head_changes(c, &id)?),
                embedded::HeadDecision::NeedBody(c, delivery) => HeadDecision::InspectBody(
                    head_changes(c, &id)?,
                    match delivery {
                        embedded::BodyDelivery::Buffered { max_bytes } => {
                            BodyDelivery::Buffered { max_bytes }
                        }
                        embedded::BodyDelivery::Streamed if is_grpc(&self.head) => {
                            BodyDelivery::Duplex
                        }
                        embedded::BodyDelivery::Streamed => BodyDelivery::Streamed,
                    },
                ),
                embedded::HeadDecision::Deny(b) => HeadDecision::Deny(deny(&b)?),
            })
        })
    }

    fn body(&mut self, data: Bytes, end: bool) -> HookFuture<'_, BodyDecision> {
        Box::pin(async move {
            let running = self.running()?;
            let decision = running.body(data, end).await?;
            self.request_held = match &decision {
                embedded::BodyDecision::Continue { held } => *held,
                _ => 0,
            };
            Ok(body_decision(decision)?)
        })
    }

    fn request_held(&self) -> u64 {
        self.request_held
    }

    fn trailers(&mut self, trailers: HeaderMap) -> HookFuture<'_, BodyDecision> {
        Box::pin(async move {
            let running = self.running()?;
            let mut list = HeaderList::new();
            append(&mut list, &trailers);
            Ok(body_decision(running.trailers(list).await?)?)
        })
    }

    fn response(&self) -> Option<OnFailure> {
        self.response.then_some(OnFailure::Close)
    }

    fn response_head(&mut self, head: ResponseHead) -> HookFuture<'_, ResponseDecision> {
        Box::pin(async move {
            let mut list = HeaderList::new();
            append(&mut list, &head.headers);
            if let Some(n) = head.content_length {
                list.push(&b"content-length"[..], n.to_string().into_bytes());
            }
            let decision = self
                .running()?
                .response(head.status.as_u16(), list, !head.has_body)
                .await?;
            Ok(match decision {
                embedded::ResponseDecision::Allow(e) => {
                    ResponseDecision::Pass(response_changes(&e)?.0)
                }
                embedded::ResponseDecision::NeedBody(e, delivery) => {
                    let (changes, rewrite) = response_changes(&e)?;
                    let delivery = match delivery {
                        embedded::BodyDelivery::Buffered { max_bytes } => {
                            ResponseDelivery::Buffered { max_bytes }
                        }
                        embedded::BodyDelivery::Streamed => ResponseDelivery::Streamed {
                            max_bytes: u64::MAX,
                            rewrite,
                        },
                    };
                    ResponseDecision::InspectBody(changes, delivery)
                }
                embedded::ResponseDecision::Deny(b) => ResponseDecision::Deny(deny(&b)?),
            })
        })
    }

    fn response_body(&mut self, data: Bytes, end: bool) -> HookFuture<'_, ResponseBodyDecision> {
        Box::pin(async move {
            let decision = self.running()?.response_body(data, end).await?;
            self.response_held = match &decision {
                embedded::ResponseBodyDecision::Continue { held, .. } => *held,
                _ => 0,
            };
            Ok(match decision {
                embedded::ResponseBodyDecision::Continue {
                    with, more: true, ..
                } => ResponseBodyDecision::More(with.unwrap_or_default()),
                embedded::ResponseBodyDecision::Continue { with: None, .. } => {
                    ResponseBodyDecision::Continue
                }
                embedded::ResponseBodyDecision::Continue {
                    with: Some(with), ..
                } => ResponseBodyDecision::Substitute(with),
                embedded::ResponseBodyDecision::Allow(e, None) => {
                    ResponseBodyDecision::Pass(response_changes(&e)?.0)
                }
                embedded::ResponseBodyDecision::Allow(e, Some(with)) => {
                    ResponseBodyDecision::Replace(response_changes(&e)?.0, with)
                }
                embedded::ResponseBodyDecision::Deny(b) => ResponseBodyDecision::Deny(deny(&b)?),
            })
        })
    }

    fn response_held(&self) -> u64 {
        self.response_held
    }

    fn response_trailers(&mut self, t: HeaderMap) -> HookFuture<'_, ResponseTrailersDecision> {
        Box::pin(async move {
            let mut list = HeaderList::new();
            append(&mut list, &t);
            Ok(match self.running()?.response_trailers(list).await? {
                embedded::ResponseTrailersDecision::Allow { body, trailers, .. } => {
                    ResponseTrailersDecision::Pass {
                        before: body.unwrap_or_default(),
                        trailers: response_changes(&trailers)?.0,
                    }
                }
                embedded::ResponseTrailersDecision::Deny(b) => {
                    ResponseTrailersDecision::Deny(deny(&b)?)
                }
            })
        })
    }

    fn websocket(&self) -> Option<MessageInspection> {
        self.messages.as_ref().map(|m| MessageInspection {
            on_failure: OnFailure::Close,
            max_message_bytes: usize::try_from(m.max_message_bytes()).unwrap_or(usize::MAX),
        })
    }

    fn websocket_message(&mut self, m: WebSocketMessage) -> HookFuture<'_, MessageDecision> {
        Box::pin(async move {
            let stream = self.messages.as_mut().ok_or(EmbeddedError::Lost)?;
            let direction = match m.from_client {
                true => MessageDirection::ToBackend,
                false => MessageDirection::ToClient,
            };
            if !stream.inspects(direction) {
                return Ok(MessageDecision::Forward);
            }
            let kind = match m.text {
                true => MessageKind::Text,
                false => MessageKind::Binary,
            };
            let decision = if m.data.len() as u64 > stream.max_message_bytes() {
                stream.too_large().await
            } else {
                stream.message(direction, kind, m.data).await
            };
            Ok(match decision {
                exchange::MessageDecision::Forward => MessageDecision::Forward,
                exchange::MessageDecision::Close { code } => MessageDecision::Close {
                    code,
                    reason: String::new(),
                },
            })
        })
    }

    fn observer(&self) -> Option<Arc<dyn Observer>> {
        Some(Arc::new(LiveAnswers {
            live: self.live.clone(),
            inspected: Some((Arc::clone(&self.head), Arc::clone(&self.id))),
        }))
    }

    fn finish(self: Box<Self>, end: RequestEnd) {
        if let Some(running) = self.running {
            running.finish(match end {
                RequestEnd::Completed => StreamEnd::Completed,
                RequestEnd::ClientAborted => StreamEnd::ClientAborted,
                RequestEnd::GatewayError => StreamEnd::GatewayError,
                RequestEnd::Timeout => StreamEnd::Timeout,
            });
        }
    }
}
