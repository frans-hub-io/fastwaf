//! HTTP forward-auth (contract §7.7, §7.8): Traefik `ForwardAuth` and Gateway API
//! `ExternalAuth` with `protocol: HTTP`.
//!
//! | Item | Behaviour |
//! |---|---|
//! | Routes | `ANY /v1/check/{namespace}/{name}` and `ANY /v1/check/{namespace}/{name}/{*original}` |
//! | Binding | glue entry `{namespace, name}` of gateway kind `traefik` or `external-auth`; none → 404 problem |
//! | `xForwardedHeaders` | `X-Forwarded-Method`, `-Uri`, `-Host`, `-Proto` and the last `X-Forwarded-For` hop (the gateway's peer, resolved further with `clientIp`, [`crate::client_ip`]); any missing or repeated → 400 problem; FastWAF generates the request id |
//! | `pathSuffix` | method of the call, path `/{original}` + query of the call, host from `Host`; `X-Forwarded-Uri` is never read; the gateway's `x-request-id` is adopted |
//! | Headers inspected | all others, minus the `X-Forwarded-*` set above (and, for `xForwardedHeaders`, the call's own `Host`, which names the data plane) |
//! | Body | as received, at most `http.maxBodyBytes`; more → the policy's oversize action |
//! | Allow / Log | `200`, empty body, `X-Request-Id`; Tag adds `X-Fastwaf-Tags` |
//! | Block | policy status + problem body |
//! | Internal failure | `failClosed` → 503 problem; `failOpen` → 200 (also when the call exceeds `http.requestTimeoutSeconds`) |
//!
//! Without a snapshot the installation's `noSnapshotAction` applies: `gateway` and `failClosed`
//! answer the 503 problem (under `gateway` the gateway decides what a 5xx means: Traefik returns
//! it to the client, it has no fail-open; Envoy's HTTP ext_authz treats it as a server error and
//! applies its `failure_mode_allow`), `allow` answers 200. The request line is read as far as
//! the call carries it (the binding's forward source is unknown without a snapshot: a call with
//! a path suffix is taken as `pathSuffix` and adopts the gateway's `x-request-id`, any other as
//! `xForwardedHeaders`), so the audit event names the request.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::any;
use fastwaf_core::names::{REQUEST_ID_HEADER, TAGS_HEADER};
use fastwaf_core::{
    Action, AdapterKind, BindingKey, BlockResponse, BodyFlavor, GatewayKind, HeaderList,
    RequestHead, RequestId, Step, StreamEnd, Verdict,
};
use fastwaf_ir::ForwardSource;
use tokio_stream::StreamExt;

use crate::client_ip::{PeerKind, Resolution};
use crate::exchange::{Exchange, Facts};
use crate::ext_proc::note_resolution;
use crate::mapping::{
    ForwardAuthAdapter, GatewayAdapter, GlueFilter, MappingInput, is_dns_label, is_dns_subdomain,
    lookup,
};
use crate::metrics::{ActiveGuard, StreamResultLabels};
use crate::state::Shared;

/// Path prefix of every check route.
pub const CHECK_PREFIX: &str = "/v1/check/";

const XF_METHOD: &str = "x-forwarded-method";
const XF_URI: &str = "x-forwarded-uri";
const XF_HOST: &str = "x-forwarded-host";
const XF_PROTO: &str = "x-forwarded-proto";
const XF_FOR: &str = "x-forwarded-for";
const XF_SET: [&str; 5] = [XF_METHOD, XF_URI, XF_HOST, XF_PROTO, XF_FOR];

/// The forward-auth router.
pub fn router(shared: Arc<Shared>) -> Router {
    Router::new()
        .route("/v1/check/{namespace}/{name}", any(check))
        .route("/v1/check/{namespace}/{name}/", any(check))
        .route("/v1/check/{namespace}/{name}/{*original}", any(check))
        .fallback(not_found)
        .with_state(shared)
}

/// The parts of the call path: namespace, name and the raw suffix (with its leading `/`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckPath<'a> {
    /// Namespace.
    pub namespace: &'a str,
    /// Name.
    pub name: &'a str,
    /// Raw `/{original}` (not decoded), when the suffix route was used.
    pub suffix: Option<&'a str>,
}

/// Splits a raw call path. Namespace and name must be a DNS label and subdomain written
/// literally (no percent-encoding).
pub fn parse_check_path(path: &str) -> Option<CheckPath<'_>> {
    let rest = path.strip_prefix(CHECK_PREFIX)?;
    let (namespace, rest) = rest.split_once('/')?;
    let (name, suffix) = match rest.find('/') {
        Some(i) => (&rest[..i], Some(&rest[i..])),
        None => (rest, None),
    };
    (is_dns_label(namespace) && is_dns_subdomain(name)).then_some(CheckPath {
        namespace,
        name,
        suffix,
    })
}

fn problem(status: u16, rid: &RequestId, accept: Option<&[u8]>) -> Response {
    let flavor = BodyFlavor::from_accept(accept);
    match BlockResponse::builtin(status, rid, flavor) {
        Ok(b) => block_response(&b),
        Err(_) => plain(StatusCode::BAD_REQUEST),
    }
}

fn plain(status: StatusCode) -> Response {
    let mut r = Response::new(Body::empty());
    *r.status_mut() = status;
    r
}

fn block_response(b: &BlockResponse) -> Response {
    let mut r = Response::new(Body::from(b.body.clone()));
    *r.status_mut() = StatusCode::from_u16(b.status).unwrap_or(StatusCode::FORBIDDEN);
    for h in &b.headers {
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(&h.name),
            HeaderValue::from_bytes(&h.value),
        ) {
            r.headers_mut().append(n, v);
        }
    }
    r
}

/// The response for a final verdict.
pub fn verdict_response(rid: &RequestId, v: &Verdict) -> Response {
    if v.action == Action::Block
        && let Some(b) = &v.block
    {
        return block_response(b);
    }
    let mut r = plain(StatusCode::OK);
    if let Ok(id) = HeaderValue::from_str(rid.as_str()) {
        r.headers_mut().insert(REQUEST_ID_HEADER, id);
    }
    if v.action != Action::Block
        && !v.tags.is_empty()
        && let Ok(t) = HeaderValue::from_str(&v.tags.join(","))
    {
        r.headers_mut().insert(TAGS_HEADER, t);
    }
    r
}

async fn not_found(req: Request) -> Response {
    let accept = req.headers().get("accept").map(|v| v.as_bytes().to_vec());
    problem(404, &RequestId::generate(), accept.as_deref())
}

fn single<'a>(h: &'a HeaderMap, name: &str) -> Result<&'a [u8], ()> {
    let mut it = h.get_all(name).iter();
    match (it.next(), it.next()) {
        (Some(v), None) if !v.is_empty() => Ok(v.as_bytes()),
        _ => Err(()),
    }
}

fn last_forwarded_for(h: &HeaderMap) -> Option<IpAddr> {
    let last = h
        .get_all(XF_FOR)
        .iter()
        .flat_map(|v| v.as_bytes().split(|c| *c == b','))
        .last()?;
    std::str::from_utf8(last).ok()?.trim().parse().ok()
}

/// The request line the policy inspects.
#[derive(Debug, PartialEq, Eq)]
pub struct ForwardedLine {
    /// Method.
    pub method: Vec<u8>,
    /// Path and query.
    pub path_and_query: Vec<u8>,
    /// Host.
    pub authority: Vec<u8>,
    /// Scheme.
    pub scheme: Vec<u8>,
    /// Client IP.
    pub client_ip: Option<IpAddr>,
}

/// The original request line from Traefik's `X-Forwarded-*` headers; `None` when one is missing,
/// repeated or invalid.
pub fn line_from_forwarded(h: &HeaderMap) -> Option<ForwardedLine> {
    let method = single(h, XF_METHOD).ok()?;
    let uri = single(h, XF_URI).ok()?;
    let host = single(h, XF_HOST).ok()?;
    let proto = single(h, XF_PROTO).ok()?;
    let client_ip = last_forwarded_for(h)?;
    if !method.iter().all(u8::is_ascii_alphabetic) || !uri.starts_with(b"/") {
        return None;
    }
    Some(ForwardedLine {
        method: method.to_vec(),
        path_and_query: uri.to_vec(),
        authority: host.to_vec(),
        scheme: proto.to_vec(),
        client_ip: Some(client_ip),
    })
}

/// The original request line for `pathSuffix` (`ExternalAuth`): never reads `X-Forwarded-Uri`.
pub fn line_from_suffix(
    method: &[u8],
    suffix: Option<&str>,
    query: Option<&str>,
    h: &HeaderMap,
) -> ForwardedLine {
    let mut path = suffix.unwrap_or("/").as_bytes().to_vec();
    if let Some(q) = query {
        path.push(b'?');
        path.extend_from_slice(q.as_bytes());
    }
    let scheme = match h.get(XF_PROTO).map(HeaderValue::as_bytes) {
        Some(b"https") => b"https".to_vec(),
        _ => b"http".to_vec(),
    };
    ForwardedLine {
        method: method.to_vec(),
        path_and_query: path,
        authority: h
            .get("host")
            .map(|v| v.as_bytes().to_vec())
            .unwrap_or_default(),
        scheme,
        client_ip: last_forwarded_for(h),
    }
}

/// Resolves the client address of a call (contract §7.9): the line's address is the gateway's
/// peer (the last `X-Forwarded-For` entry); it is replaced by the resolved client address.
fn resolve_client(
    shared: &Shared,
    gateway: GatewayKind,
    line: &mut ForwardedLine,
    h: &HeaderMap,
) -> Resolution {
    let r = shared
        .client_ip
        .resolve(gateway, PeerKind::ForwardAuth, line.client_ip, h);
    line.client_ip = r.ip;
    r
}

fn with_client(mut facts: Facts, r: Resolution) -> Facts {
    facts.client_ip_source = r.source;
    facts.client_ip_shared_peer = r.shared_peer;
    facts
}

fn header_list(h: &HeaderMap, drop_forwarded: bool) -> HeaderList {
    let mut list = HeaderList::new();
    for (name, value) in h {
        let n = name.as_str();
        if drop_forwarded && (XF_SET.contains(&n) || n == "host") {
            continue;
        }
        list.push(n.as_bytes().to_vec(), value.as_bytes().to_vec());
    }
    list
}

async fn read_body(body: Body, limit: u64) -> Result<(Vec<u8>, bool), ()> {
    let mut stream = body.into_data_stream();
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ())?;
        let room = usize::try_from(limit)
            .unwrap_or(usize::MAX)
            .saturating_sub(out.len());
        if chunk.len() > room {
            out.extend_from_slice(&chunk[..room]);
            return Ok((out, true));
        }
        out.extend_from_slice(&chunk);
    }
    Ok((out, false))
}

fn bad_request(shared: &Shared, rid: &RequestId, accept: Option<&[u8]>) -> Response {
    shared
        .metrics
        .streams_total
        .get_or_create(&StreamResultLabels {
            adapter: AdapterKind::ForwardAuth.as_str(),
            result: "bad_request",
        })
        .inc();
    problem(400, rid, accept)
}

async fn check(State(shared): State<Arc<Shared>>, req: Request) -> Response {
    let metrics = Arc::clone(&shared.metrics);
    let _active = ActiveGuard::new(&metrics.streams_active, AdapterKind::ForwardAuth.as_str());
    handle(shared, req).await
}

fn timed_out(shared: &Shared, ex: Exchange) -> Response {
    shared
        .metrics
        .streams_total
        .get_or_create(&StreamResultLabels {
            adapter: AdapterKind::ForwardAuth.as_str(),
            result: "timeout",
        })
        .inc();
    let v = ex.failure_verdict(fastwaf_core::Reason::BudgetExceeded);
    let rid = ex.request_id().clone();
    ex.finish(StreamEnd::Timeout);
    verdict_response(&rid, &v)
}

async fn handle(shared: Arc<Shared>, req: Request) -> Response {
    let (mut parts, body) = req.into_parts();
    let accept = parts.headers.get("accept").map(|v| v.as_bytes().to_vec());
    let path = parts.uri.path().to_owned();
    let Some(cp) = parse_check_path(&path) else {
        return problem(404, &RequestId::generate(), accept.as_deref());
    };
    let header_bytes: usize = parts
        .headers
        .iter()
        .map(|(n, v)| n.as_str().len() + v.len() + 4)
        .sum();
    if header_bytes > shared.cfg.http.max_header_bytes {
        return problem(431, &RequestId::generate(), accept.as_deref());
    }
    let snapshot = shared.snapshot();
    let input = MappingInput::ForwardAuth {
        namespace: cp.namespace,
        name: cp.name,
    };
    let resolved = match &snapshot {
        Some(s) => {
            let candidates = match ForwardAuthAdapter.binding_candidates(&input) {
                Ok(c) => c,
                Err(_) => return problem(404, &RequestId::generate(), accept.as_deref()),
            };
            let r = lookup(
                s,
                &candidates,
                GlueFilter::ForwardAuth {
                    prefer_suffix: cp.suffix.is_some(),
                },
                GatewayKind::Unknown,
            );
            if !matches!(
                r.resolution,
                fastwaf_core::BindingResolution::Bound {
                    key: BindingKey::Glue { .. },
                    ..
                }
            ) {
                note_resolution(&shared, &r);
                return problem(404, &RequestId::generate(), accept.as_deref());
            }
            Some(r)
        }
        None => {
            let suffix_call = cp.suffix.is_some();
            let gateway_id = parts
                .headers
                .get(REQUEST_ID_HEADER)
                .map(HeaderValue::as_bytes);
            let rid = if suffix_call {
                RequestId::adopt_or_generate(gateway_id).0
            } else {
                RequestId::generate()
            };
            let mut line = if suffix_call {
                Some(line_from_suffix(
                    parts.method.as_str().as_bytes(),
                    cp.suffix,
                    parts.uri.query(),
                    &parts.headers,
                ))
            } else {
                line_from_forwarded(&parts.headers)
            };
            let client = line
                .as_mut()
                .map(|l| resolve_client(&shared, GatewayKind::Unknown, l, &parts.headers));
            let headers = header_list(&parts.headers, !suffix_call);
            let facts = match (&line, client) {
                (Some(l), Some(client)) => with_client(
                    Facts::from_head(
                        &RequestHead {
                            method: &l.method,
                            path_and_query: &l.path_and_query,
                            authority: &l.authority,
                            scheme: &l.scheme,
                            headers: &headers,
                            client_ip: l.client_ip,
                            gateway_request_id: gateway_id.filter(|v| {
                                suffix_call && v.len() <= RequestHead::MAX_GATEWAY_REQUEST_ID_LEN
                            }),
                            trace_parent: headers.first(b"traceparent"),
                            end_of_stream: true,
                        },
                        shared.cfg.test_mode.ftw_markers,
                    ),
                    client,
                ),
                _ => Facts {
                    accept: accept.clone(),
                    method: parts.method.as_str().chars().take(32).collect(),
                    ..Facts::default()
                },
            };
            let ex = Exchange::begin(
                Arc::clone(&shared),
                AdapterKind::ForwardAuth,
                None,
                None,
                rid,
                facts,
            );
            let rid = ex.request_id().clone();
            let v = ex.verdict().cloned().unwrap_or_else(Verdict::allow);
            ex.finish(StreamEnd::Completed);
            return verdict_response(&rid, &v);
        }
    };
    let source = resolved
        .as_ref()
        .and_then(|r| {
            r.forward_source.or(match r.gateway {
                GatewayKind::ExternalAuth => Some(ForwardSource::PathSuffix),
                _ => None,
            })
        })
        .unwrap_or(ForwardSource::XForwardedHeaders);
    let gateway = resolved
        .as_ref()
        .map_or(GatewayKind::Unknown, |r| r.gateway);
    // Envoy says when it sent only the first part of the body. The length is that of the part.
    // From other gateways the header is the client's and says nothing.
    let cut = gateway == GatewayKind::ExternalAuth
        && parts
            .headers
            .get_all("x-envoy-auth-partial-body")
            .iter()
            .any(|v| v.as_bytes().eq_ignore_ascii_case(b"true"));
    if cut {
        parts.headers.remove("content-length");
    }
    let gateway_id = parts
        .headers
        .get(REQUEST_ID_HEADER)
        .map(HeaderValue::as_bytes);
    let rid = match source {
        ForwardSource::XForwardedHeaders => RequestId::generate(),
        ForwardSource::PathSuffix => RequestId::adopt_or_generate(gateway_id).0,
    };
    let mut line = match source {
        ForwardSource::XForwardedHeaders => match line_from_forwarded(&parts.headers) {
            Some(l) => l,
            None => return bad_request(&shared, &rid, accept.as_deref()),
        },
        ForwardSource::PathSuffix => line_from_suffix(
            parts.method.as_str().as_bytes(),
            cp.suffix,
            parts.uri.query(),
            &parts.headers,
        ),
    };
    let client = resolve_client(&shared, gateway, &mut line, &parts.headers);
    let headers = header_list(&parts.headers, source == ForwardSource::XForwardedHeaders);
    let at = Instant::now();
    let deadline = at + Duration::from_secs(shared.cfg.http.request_timeout_seconds);
    let body = tokio::time::timeout_at(
        tokio::time::Instant::from_std(deadline),
        read_body(body, shared.cfg.http.max_body_bytes),
    )
    .await;
    let (data, overflow, body_timed_out) = match body {
        Ok(Ok((d, o))) => (d, o || cut, false),
        Ok(Err(())) => return bad_request(&shared, &rid, accept.as_deref()),
        Err(_) => (Vec::new(), false, true),
    };
    let head = RequestHead {
        method: &line.method,
        path_and_query: &line.path_and_query,
        authority: &line.authority,
        scheme: &line.scheme,
        headers: &headers,
        client_ip: line.client_ip,
        gateway_request_id: gateway_id
            .filter(|v| v.len() <= RequestHead::MAX_GATEWAY_REQUEST_ID_LEN),
        trace_parent: headers.first(b"traceparent"),
        end_of_stream: data.is_empty() && !overflow,
    };
    let facts = with_client(
        Facts::from_head(&head, shared.cfg.test_mode.ftw_markers),
        client,
    );
    let mut ex = Exchange::begin(
        Arc::clone(&shared),
        AdapterKind::ForwardAuth,
        snapshot,
        resolved.as_ref(),
        rid.clone(),
        facts,
    );
    if body_timed_out && ex.verdict().is_none() {
        return timed_out(&shared, ex);
    }
    let deadline = deadline.min(ex.message_deadline(Instant::now()));
    let mut step = ex.headers(&head, deadline).await;
    step = ex.settle(step, deadline).await;
    if matches!(step, Step::NeedBody) {
        step = ex.body(data, !overflow, true, deadline).await;
    }
    let verdict = match step {
        Step::Done(v) => v,
        _ => ex.failure_verdict(fastwaf_core::Reason::InternalError),
    };
    let response = verdict_response(&rid, &verdict);
    ex.finish(StreamEnd::Completed);
    response
}

#[cfg(test)]
mod tests;
