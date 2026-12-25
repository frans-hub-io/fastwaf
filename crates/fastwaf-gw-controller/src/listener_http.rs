//! `spec.http` of a `FastWafListenerPolicy`: the HTTP settings of `HTTP` and `HTTPS` listeners.

use fastwaf_gw_model::http::{ClientAddressHeader, HttpListenerIr, ParsingRelaxation};
use serde::Deserialize;
use serde_json::Value;

use crate::tenancy::LimitMaxima;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HttpSpec {
    #[serde(default)]
    timeouts: TimeoutsSpec,
    #[serde(default)]
    http2: Http2Spec,
    #[serde(default)]
    headers: HeadersSpec,
    relaxations: Option<Vec<RelaxationSpec>>,
    #[serde(default)]
    client_address: ClientAddressSpec,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TimeoutsSpec {
    request_header_ms: Option<u32>,
    body_idle_ms: Option<u32>,
    keep_alive_ms: Option<u32>,
    request_ms: Option<u32>,
    backend_request_ms: Option<u32>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Http2Spec {
    max_concurrent_streams: Option<u32>,
    stream_window_bytes: Option<u32>,
    connection_window_bytes: Option<u32>,
    max_frame_bytes: Option<u32>,
    max_pending_resets: Option<u32>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HeadersSpec {
    max_count: Option<u32>,
    max_bytes: Option<u32>,
    max_request_line_bytes: Option<u32>,
}

#[derive(Clone, Copy, Deserialize)]
enum RelaxationSpec {
    ChunkExtensions,
    FoldedHeaders,
    RepeatedContentLength,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClientAddressSpec {
    proxy_protocol: Option<bool>,
    trusted_proxies: Option<Vec<String>>,
    header: Option<HeaderSpec>,
    custom_header: Option<String>,
    trusted_hops: Option<u8>,
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
enum HeaderSpec {
    None,
    XForwardedFor,
    Forwarded,
    XRealIp,
    Custom,
}

fn set<T: Copy>(field: &mut T, value: Option<T>) {
    if let Some(v) = value {
        *field = v;
    }
}

/// The HTTP settings of a listener without a policy: the defaults, lowered to the maxima.
pub(crate) fn defaults(maxima: &LimitMaxima) -> HttpListenerIr {
    let mut out = HttpListenerIr::default();
    let h = &mut out.http2;
    for (field, max) in [
        (
            &mut h.max_concurrent_streams,
            maxima.http2_max_concurrent_streams,
        ),
        (&mut h.stream_window_bytes, maxima.http2_stream_window_bytes),
        (
            &mut h.connection_window_bytes,
            maxima.http2_connection_window_bytes,
        ),
        (&mut h.max_frame_bytes, maxima.http2_max_frame_bytes),
        (&mut out.headers.max_bytes, maxima.http_header_bytes),
    ] {
        *field = (*field).min(max);
    }
    out
}

/// `base` with the fields `spec` sets. A result that is not valid or above the platform maxima
/// is refused.
pub(crate) fn apply(
    base: &HttpListenerIr,
    maxima: &LimitMaxima,
    spec: &Value,
) -> Result<HttpListenerIr, String> {
    if spec.is_null() {
        return Ok(base.clone());
    }
    let spec: HttpSpec =
        serde_json::from_value(spec.clone()).map_err(|e| format!("spec.http: {e}"))?;
    let mut out = base.clone();
    let t = &mut out.timeouts;
    set(&mut t.request_header_ms, spec.timeouts.request_header_ms);
    set(&mut t.body_idle_ms, spec.timeouts.body_idle_ms);
    set(&mut t.keep_alive_ms, spec.timeouts.keep_alive_ms);
    set(&mut t.request_ms, spec.timeouts.request_ms);
    set(&mut t.backend_request_ms, spec.timeouts.backend_request_ms);
    let h = &mut out.http2;
    set(
        &mut h.max_concurrent_streams,
        spec.http2.max_concurrent_streams,
    );
    set(&mut h.stream_window_bytes, spec.http2.stream_window_bytes);
    set(
        &mut h.connection_window_bytes,
        spec.http2.connection_window_bytes,
    );
    set(&mut h.max_frame_bytes, spec.http2.max_frame_bytes);
    set(&mut h.max_pending_resets, spec.http2.max_pending_resets);
    let l = &mut out.headers;
    set(&mut l.max_count, spec.headers.max_count);
    set(&mut l.max_bytes, spec.headers.max_bytes);
    set(
        &mut l.max_request_line_bytes,
        spec.headers.max_request_line_bytes,
    );
    if let Some(list) = spec.relaxations {
        out.relaxations = list
            .into_iter()
            .map(|r| match r {
                RelaxationSpec::ChunkExtensions => ParsingRelaxation::ChunkExtensions,
                RelaxationSpec::FoldedHeaders => ParsingRelaxation::FoldedHeaders,
                RelaxationSpec::RepeatedContentLength => ParsingRelaxation::RepeatedContentLength,
            })
            .collect();
        out.relaxations.sort();
        out.relaxations.dedup();
    }
    let from = spec.client_address;
    let c = &mut out.client_address;
    set(&mut c.proxy_protocol, from.proxy_protocol);
    set(&mut c.trusted_hops, from.trusted_hops);
    if let Some(list) = from.trusted_proxies {
        c.trusted_proxies = list
            .iter()
            .map(|n| {
                n.parse().map_err(|_| {
                    format!("spec.http.clientAddress.trustedProxies: {n:?} is not a CIDR")
                })
            })
            .collect::<Result<_, _>>()?;
    }
    if from.custom_header.is_some() != (from.header == Some(HeaderSpec::Custom)) {
        return Err(
            "spec.http.clientAddress.customHeader is required with header Custom and not allowed without it"
                .into(),
        );
    }
    match from.header {
        None => {}
        Some(HeaderSpec::None) => c.header = None,
        Some(HeaderSpec::XForwardedFor) => c.header = Some(ClientAddressHeader::XForwardedFor),
        Some(HeaderSpec::Forwarded) => c.header = Some(ClientAddressHeader::Forwarded),
        Some(HeaderSpec::XRealIp) => c.header = Some(ClientAddressHeader::XRealIp),
        Some(HeaderSpec::Custom) => {
            c.header = Some(ClientAddressHeader::Custom {
                name: from.custom_header.unwrap_or_default().to_ascii_lowercase(),
            });
        }
    }
    let problems = out.problems();
    if !problems.is_empty() {
        return Err(format!(
            "the merged HTTP settings are not valid: {}",
            problems.join("; ")
        ));
    }
    let over = maxima.http_exceeded(&out);
    if !over.is_empty() {
        return Err(over.join("; "));
    }
    Ok(out)
}

/// The strict parsing rules `http` gives up, for status messages.
pub(crate) fn relaxed(http: &HttpListenerIr) -> Option<String> {
    let names: Vec<&str> = http
        .relaxations
        .iter()
        .map(|r| match r {
            ParsingRelaxation::ChunkExtensions => "ChunkExtensions",
            ParsingRelaxation::FoldedHeaders => "FoldedHeaders",
            ParsingRelaxation::RepeatedContentLength => "RepeatedContentLength",
        })
        .collect();
    (!names.is_empty()).then(|| format!("strict HTTP parsing is relaxed: {}", names.join(", ")))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn fields_are_merged_and_checked() {
        let maxima = LimitMaxima::default();
        let base = defaults(&maxima);
        let gateway = apply(
            &base,
            &maxima,
            &json!({
                "timeouts": {"requestMs": 60000},
                "clientAddress": {
                    "proxyProtocol": true, "trustedProxies": ["198.51.100.0/24"],
                    "header": "XForwardedFor", "trustedHops": 1
                },
                "relaxations": ["FoldedHeaders", "ChunkExtensions"]
            }),
        )
        .unwrap();
        assert_eq!(gateway.timeouts.request_ms, 60_000);
        assert_eq!(gateway.timeouts.body_idle_ms, base.timeouts.body_idle_ms);
        assert_eq!(
            relaxed(&gateway).unwrap(),
            "strict HTTP parsing is relaxed: ChunkExtensions, FoldedHeaders"
        );
        let listener = apply(
            &gateway,
            &maxima,
            &json!({"relaxations": [], "clientAddress": {"header": "Custom", "customHeader": "X-Client"}}),
        )
        .unwrap();
        assert!(listener.client_address.proxy_protocol);
        assert_eq!(
            listener.client_address.header,
            Some(ClientAddressHeader::Custom {
                name: "x-client".into()
            })
        );
        assert_eq!(relaxed(&listener), None);
        for bad in [
            json!({"unknown": 1}),
            json!({"relaxations": ["BareLineFeed"]}),
            json!({"clientAddress": {"proxyProtocol": true}}),
            json!({"clientAddress": {"trustedProxies": ["0.0.0.0/0"]}}),
            json!({"clientAddress": {"customHeader": "x-client"}}),
            json!({"timeouts": {"requestMs": 1, "backendRequestMs": 2}}),
        ] {
            assert!(apply(&base, &maxima, &bad).is_err(), "{bad}");
        }
        let low = LimitMaxima {
            http2_max_concurrent_streams: 50,
            ..LimitMaxima::default()
        };
        assert_eq!(defaults(&low).http2.max_concurrent_streams, 50);
        let e = apply(
            &defaults(&low),
            &low,
            &json!({"http2": {"maxConcurrentStreams": 60}}),
        )
        .unwrap_err();
        assert!(e.contains("above the platform maximum 50"), "{e}");
    }
}
