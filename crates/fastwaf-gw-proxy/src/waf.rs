//! The WAF engine behind the HTTP core's inspection hook: [`WafInspector`] turns a canonical
//! request into the engine's view of it and the engine's decision into the core's.
//!
//! The engine sees what the backend gets, plus the headers that the core takes out of the
//! canonical list because only the proxy writes them (`Host`, `Content-Length`, and `Upgrade`
//! of a WebSocket handshake). Any error means no decision, and the core refuses the request.

use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use fastwaf_core::names::REQUEST_ID_HEADER;
use fastwaf_core::{BindingKey, BlockResponse, ClientIpSource, HeaderList, RouteKind, StreamEnd};
use fastwaf_dataplane::embedded::{self, EmbeddedError, EmbeddedHead, EmbeddedWaf, HeadChanges};
use fastwaf_http_core::{
    BodyDecision, BodyDelivery, DenyResponse, HeadDecision, HeaderChanges, HookFuture, Inspection,
    Inspector, RequestEnd, RequestHead,
};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};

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
}

impl WafInspector {
    /// An inspector on `waf`.
    pub fn new(waf: Arc<EmbeddedWaf>) -> Self {
        WafInspector { waf }
    }
}

impl Inspector for WafInspector {
    fn start(&self, head: Arc<RequestHead>) -> Box<dyn Inspection> {
        Box::new(WafInspection {
            waf: Arc::clone(&self.waf),
            head,
            running: None,
        })
    }
}

struct WafInspection {
    waf: Arc<EmbeddedWaf>,
    head: Arc<RequestHead>,
    running: Option<embedded::Inspection>,
}

/// How many hops left of the peer the client is in `X-Forwarded-For`, whose last entry is the
/// peer.
fn hops(head: &RequestHead) -> u8 {
    if head.client == head.peer.ip().to_canonical() {
        return 0;
    }
    let chain = head.header("x-forwarded-for").unwrap_or_default();
    let position = chain.rsplit(',').position(|e| {
        e.trim()
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical() == head.client)
    });
    position.map_or(1, |p| u8::try_from(p).unwrap_or(u8::MAX).max(1))
}

fn engine_head(head: &RequestHead) -> EmbeddedHead {
    let mut headers = HeaderList::new();
    headers.push(&b"host"[..], head.authority.clone().into_bytes());
    for (name, value) in &head.headers {
        headers.push(
            Bytes::copy_from_slice(name.as_str().as_bytes()),
            Bytes::copy_from_slice(value.as_bytes()),
        );
    }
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
        client_ip_source: Some(match hops(head) {
            0 => ClientIpSource::Peer,
            n => ClientIpSource::XForwardedFor(n),
        }),
        end_of_stream: !head.body_inspectable,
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

fn head_changes(changes: HeadChanges, request_id: &str) -> Result<HeaderChanges, http::Error> {
    let mut out = tags(changes.tags)?;
    for name in &changes.remove {
        out.remove.push(HeaderName::from_bytes(name.as_bytes())?);
    }
    out.set.push((
        HeaderName::from_static(REQUEST_ID_HEADER),
        HeaderValue::from_str(request_id)?,
    ));
    Ok(out)
}

fn body_decision(d: embedded::BodyDecision) -> Result<BodyDecision, http::Error> {
    Ok(match d {
        embedded::BodyDecision::Continue => BodyDecision::Continue,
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
                    engine_head(&self.head),
                )
                .await?;
            let id = running.request_id().as_str().to_owned();
            self.running = Some(running);
            Ok(match decision {
                embedded::HeadDecision::Allow(c) => HeadDecision::Allow(head_changes(c, &id)?),
                embedded::HeadDecision::NeedBody(c, delivery) => HeadDecision::InspectBody(
                    head_changes(c, &id)?,
                    match delivery {
                        embedded::BodyDelivery::Buffered { max_bytes } => {
                            BodyDelivery::Buffered { max_bytes }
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
            let running = self.running.as_ref().ok_or(EmbeddedError::Lost)?;
            Ok(body_decision(running.body(data, end).await?)?)
        })
    }

    fn trailers(&mut self, trailers: HeaderMap) -> HookFuture<'_, BodyDecision> {
        Box::pin(async move {
            let running = self.running.as_ref().ok_or(EmbeddedError::Lost)?;
            let mut list = HeaderList::new();
            for (name, value) in &trailers {
                list.push(
                    Bytes::copy_from_slice(name.as_str().as_bytes()),
                    Bytes::copy_from_slice(value.as_bytes()),
                );
            }
            Ok(body_decision(running.trailers(list).await?)?)
        })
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
