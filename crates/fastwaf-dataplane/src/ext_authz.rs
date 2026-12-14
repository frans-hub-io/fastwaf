//! `envoy.service.auth.v3.Authorization` (contract ADR-01 third adapter, §7.1): request-only.
//!
//! The binding comes from `context_extensions["fastwaf.franshub.io/binding"]` (`<ns>/<name>`,
//! set in the gateway's per-route ext_authz config); without it the request runs the unmapped
//! action. Headers come from `header_map` (raw values) or `headers`; the body from `raw_body` or
//! `body`, and Envoy's `x-envoy-auth-partial-body: true` marks a truncated body, which gets the
//! policy's oversize action. Allow answers `OK` with `x-request-id` (when generated) and
//! `x-fastwaf-tags` (Tag), and removes inbound `x-fastwaf-*` headers; block answers
//! `PERMISSION_DENIED` with the block status, headers and body.
//!
//! Without a snapshot and with `noSnapshotAction: gateway` the call itself fails with gRPC
//! `UNAVAILABLE` ([`no_snapshot_status`]). Envoy treats a failed call as an authorization
//! error and applies `failure_mode_allow` (or answers `status_on_error`, 403 by default); a
//! `CheckResponse` carrying a non-OK code would be a deny regardless of the fail mode.

use std::sync::Arc;
use std::time::{Duration, Instant};

use envoy_types::pb::envoy::config::core::v3::address::Address;
use envoy_types::pb::envoy::config::core::v3::header_value_option::HeaderAppendAction;
use envoy_types::pb::envoy::config::core::v3::{HeaderValue, HeaderValueOption};
use envoy_types::pb::envoy::service::auth::v3::authorization_server::{
    Authorization, AuthorizationServer,
};
use envoy_types::pb::envoy::service::auth::v3::check_response::HttpResponse;
use envoy_types::pb::envoy::service::auth::v3::{
    CheckRequest, CheckResponse, DeniedHttpResponse, OkHttpResponse,
};
use envoy_types::pb::envoy::r#type::v3::HttpStatus;
use envoy_types::pb::google::rpc;
use fastwaf_core::names::{REQUEST_ID_HEADER, RESERVED_HEADER_PREFIX, TAGS_HEADER};
use fastwaf_core::{
    Action, AdapterKind, GatewayKind, HeaderList, Reason, RequestHead, RequestId, RequestIdSource,
    Step, StreamEnd, Verdict,
};
use tonic::{Request, Response, Status};

use crate::client_ip::PeerKind;
use crate::exchange::{Exchange, Facts, no_snapshot_status};
use crate::ext_proc::{acquire, dynamic_metadata, note_resolution};
use crate::mapping::{ExtAuthzAdapter, MappingInput, resolve};
use crate::metrics::ActiveGuard;
use crate::state::Shared;

/// gRPC status codes used in `CheckResponse.status`.
const RPC_OK: i32 = 0;
const RPC_PERMISSION_DENIED: i32 = 7;

/// The ext_authz gRPC service.
#[derive(Clone)]
pub struct ExtAuthzService {
    shared: Arc<Shared>,
}

impl ExtAuthzService {
    /// The tonic server with the configured message limits.
    pub(crate) fn server(shared: Arc<Shared>) -> AuthorizationServer<Self> {
        let max = shared.cfg.grpc.max_message_bytes;
        AuthorizationServer::new(ExtAuthzService { shared })
            .max_decoding_message_size(max)
            .max_encoding_message_size(max)
    }
}

fn option(name: &str, value: &[u8]) -> HeaderValueOption {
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

/// The `CheckResponse` for a verdict.
pub fn check_response(
    rid: &RequestId,
    generated: bool,
    reserved: Vec<String>,
    v: &Verdict,
) -> CheckResponse {
    let metadata = Some(dynamic_metadata(rid, v));
    if v.action == Action::Block
        && let Some(b) = &v.block
    {
        return CheckResponse {
            status: Some(rpc::Status {
                code: RPC_PERMISSION_DENIED,
                ..Default::default()
            }),
            dynamic_metadata: metadata,
            http_response: Some(HttpResponse::DeniedResponse(DeniedHttpResponse {
                status: Some(HttpStatus {
                    code: i32::from(b.status),
                }),
                headers: b
                    .headers
                    .iter()
                    .map(|h| option(&String::from_utf8_lossy(&h.name), &h.value))
                    .collect(),
                body: String::from_utf8_lossy(&b.body).into_owned(),
            })),
        };
    }
    let mut headers = Vec::new();
    if generated {
        headers.push(option(REQUEST_ID_HEADER, rid.as_str().as_bytes()));
    }
    if v.action != Action::Block && !v.tags.is_empty() {
        headers.push(option(TAGS_HEADER, v.tags.join(",").as_bytes()));
    }
    CheckResponse {
        status: Some(rpc::Status {
            code: RPC_OK,
            ..Default::default()
        }),
        dynamic_metadata: metadata,
        http_response: Some(HttpResponse::OkResponse(OkHttpResponse {
            headers,
            headers_to_remove: reserved,
            ..Default::default()
        })),
    }
}

#[tonic::async_trait]
impl Authorization for ExtAuthzService {
    async fn check(
        &self,
        request: Request<CheckRequest>,
    ) -> Result<Response<CheckResponse>, Status> {
        let _permit = acquire(&self.shared, AdapterKind::ExtAuthz.as_str())?;
        let _active = ActiveGuard::new(
            &self.shared.metrics.streams_active,
            AdapterKind::ExtAuthz.as_str(),
        );
        let shared = Arc::clone(&self.shared);
        let attrs = request.into_inner().attributes.unwrap_or_default();
        let http = attrs
            .request
            .as_ref()
            .and_then(|r| r.http.as_ref())
            .ok_or_else(|| Status::invalid_argument("check request without HTTP attributes"))?;
        let mut headers = HeaderList::new();
        let mut reserved: Vec<String> = Vec::new();
        let mut push = |k: &str, v: &[u8], headers: &mut HeaderList| {
            let key = k.to_ascii_lowercase();
            if key.starts_with(':') {
                return;
            }
            if key.starts_with(RESERVED_HEADER_PREFIX) && !reserved.contains(&key) {
                reserved.push(key.clone());
            }
            headers.push(key.into_bytes(), v.to_vec());
        };
        match &http.header_map {
            Some(map) => {
                for hv in &map.headers {
                    let v = if hv.raw_value.is_empty() {
                        hv.value.as_bytes()
                    } else {
                        &hv.raw_value
                    };
                    push(&hv.key, v, &mut headers);
                }
            }
            None => {
                let mut keys: Vec<&String> = http.headers.keys().collect();
                keys.sort();
                for k in keys {
                    if let Some(v) = http.headers.get(k) {
                        push(k, v.as_bytes(), &mut headers);
                    }
                }
            }
        }
        let body: Vec<u8> = if http.raw_body.is_empty() {
            http.body.as_bytes().to_vec()
        } else {
            http.raw_body.clone()
        };
        let partial = headers
            .first(b"x-envoy-auth-partial-body")
            .is_some_and(|v| v.eq_ignore_ascii_case(b"true"));
        let peer = attrs
            .source
            .as_ref()
            .and_then(|p| p.address.as_ref())
            .and_then(|a| a.address.as_ref())
            .and_then(|a| match a {
                Address::SocketAddress(s) => s.address.parse().ok(),
                _ => None,
            });
        let snapshot = shared.snapshot();
        let resolved = snapshot.as_ref().map(|s| {
            resolve(
                &[Arc::new(ExtAuthzAdapter)],
                &MappingInput::ExtAuthz {
                    context_extensions: &attrs.context_extensions,
                },
                s,
            )
        });
        if let Some(r) = &resolved {
            note_resolution(&shared, r);
        }
        let client = shared.client_ip.resolve(
            resolved
                .as_ref()
                .map_or(GatewayKind::Unknown, |r| r.gateway),
            PeerKind::Envoy,
            peer,
            &headers,
        );
        let gateway_id = headers
            .first(REQUEST_ID_HEADER.as_bytes())
            .map(<[u8]>::to_vec);
        let (rid, source) = RequestId::adopt_or_generate(gateway_id.as_deref());
        let head = RequestHead {
            method: http.method.as_bytes(),
            path_and_query: http.path.as_bytes(),
            authority: http.host.as_bytes(),
            scheme: http.scheme.as_bytes(),
            headers: &headers,
            client_ip: client.ip,
            gateway_request_id: gateway_id
                .as_deref()
                .filter(|v| v.len() <= RequestHead::MAX_GATEWAY_REQUEST_ID_LEN),
            trace_parent: headers.first(b"traceparent"),
            end_of_stream: body.is_empty() && !partial,
        };
        let mut facts = Facts::from_head(&head, shared.cfg.test_mode.ftw_markers);
        facts.client_ip_source = client.source;
        facts.client_ip_shared_peer = client.shared_peer;
        let mut ex = Exchange::begin(
            Arc::clone(&shared),
            AdapterKind::ExtAuthz,
            snapshot,
            resolved.as_ref(),
            rid.clone(),
            facts,
        );
        if ex.gateway_decides() {
            ex.finish(StreamEnd::Completed);
            return Err(no_snapshot_status(&rid));
        }
        let at = Instant::now();
        let deadline = ex.message_deadline(at).max(at + Duration::from_millis(1));
        let mut step = ex.headers(&head, deadline).await;
        step = ex.settle(step, deadline).await;
        if matches!(step, Step::NeedBody) {
            step = ex.body(body, !partial, true, deadline).await;
        }
        let verdict = match step {
            Step::Done(v) => v,
            _ => ex.failure_verdict(Reason::InternalError),
        };
        let resp = check_response(
            &rid,
            source == RequestIdSource::Generated,
            reserved,
            &verdict,
        );
        ex.finish(StreamEnd::Completed);
        Ok(Response::new(resp))
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod overhead;
