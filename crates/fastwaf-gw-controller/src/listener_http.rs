//! `spec.http` of a `FastWafListenerPolicy`: the HTTP settings of `HTTP` and `HTTPS` listeners.

use fastwaf_gw_model::http::{
    ClientAddressHeader, Http3Ir, HttpListenerIr, ListenerCacheIr, ParsingRelaxation,
};
use fastwaf_gw_model::ir::L4Protocol;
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
    cache: Option<CacheSpec>,
    web_socket_over_http2: Option<bool>,
    http3: Option<Http3Spec>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TimeoutsSpec {
    #[serde(default, deserialize_with = "crate::duration::millis")]
    request_header: Option<u32>,
    #[serde(default, deserialize_with = "crate::duration::millis")]
    body_idle: Option<u32>,
    #[serde(default, deserialize_with = "crate::duration::millis")]
    keep_alive: Option<u32>,
    #[serde(default, deserialize_with = "crate::duration::millis")]
    request: Option<u32>,
    #[serde(default, deserialize_with = "crate::duration::millis")]
    backend_request: Option<u32>,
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
    #[serde(rename = "XRealIP")]
    XRealIp,
    Custom,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CacheSpec {
    enabled: Option<bool>,
    max_bytes: Option<u64>,
    max_entry_bytes: Option<u32>,
    #[serde(
        rename = "maxTTL",
        default,
        deserialize_with = "crate::duration::seconds"
    )]
    max_ttl: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Http3Spec {
    enabled: Option<bool>,
    max_connections: Option<u32>,
    max_concurrent_streams: Option<u32>,
    advertised_port: Option<u16>,
    #[serde(default, deserialize_with = "crate::duration::seconds")]
    advertised_for: Option<u32>,
}

fn cache(base: Option<&ListenerCacheIr>, maxima: &LimitMaxima, s: &CacheSpec) -> ListenerCacheIr {
    let mut out = base.cloned().unwrap_or_else(|| {
        let mut c = ListenerCacheIr::default();
        c.max_bytes = c.max_bytes.min(maxima.http_cache_bytes.into());
        c
    });
    set(&mut out.max_bytes, s.max_bytes);
    if s.max_entry_bytes.is_none() {
        let whole = u32::try_from(out.max_bytes).unwrap_or(u32::MAX);
        out.max_entry_bytes = out.max_entry_bytes.min(whole);
    }
    set(&mut out.max_entry_bytes, s.max_entry_bytes);
    set(&mut out.max_ttl_seconds, s.max_ttl);
    out
}

fn http3(base: Option<&Http3Ir>, maxima: &LimitMaxima, s: &Http3Spec) -> Http3Ir {
    let mut out = base.cloned().unwrap_or_else(|| {
        let mut h = Http3Ir::default();
        h.max_connections = h.max_connections.min(maxima.http3_max_connections);
        h.max_concurrent_streams = h
            .max_concurrent_streams
            .min(maxima.http2_max_concurrent_streams);
        h
    });
    set(&mut out.max_connections, s.max_connections);
    set(&mut out.max_concurrent_streams, s.max_concurrent_streams);
    set(&mut out.advertised_seconds, s.advertised_for);
    if s.advertised_port.is_some() {
        out.advertised_port = s.advertised_port;
    }
    out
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
/// is refused. Only `HTTPS` listeners have HTTP/3.
pub(crate) fn apply(
    base: &HttpListenerIr,
    maxima: &LimitMaxima,
    spec: &Value,
    protocol: L4Protocol,
) -> Result<HttpListenerIr, String> {
    if spec.is_null() {
        return Ok(base.clone());
    }
    let spec: HttpSpec =
        serde_json::from_value(spec.clone()).map_err(|e| format!("spec.http: {e}"))?;
    let mut out = base.clone();
    let t = &mut out.timeouts;
    set(&mut t.request_header_ms, spec.timeouts.request_header);
    set(&mut t.body_idle_ms, spec.timeouts.body_idle);
    set(&mut t.keep_alive_ms, spec.timeouts.keep_alive);
    set(&mut t.request_ms, spec.timeouts.request);
    set(&mut t.backend_request_ms, spec.timeouts.backend_request);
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
    set(&mut out.web_socket_over_http2, spec.web_socket_over_http2);
    if let Some(s) = &spec.cache {
        let on = s.enabled.unwrap_or(true);
        out.cache = on.then(|| cache(out.cache.as_ref(), maxima, s));
    }
    if let Some(s) = &spec.http3 {
        let on = s.enabled.unwrap_or(true) && protocol == L4Protocol::Https;
        out.http3 = on.then(|| http3(out.http3.as_ref(), maxima, s));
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
                "timeouts": {"request": "1m"},
                "clientAddress": {
                    "proxyProtocol": true, "trustedProxies": ["198.51.100.0/24"],
                    "header": "XForwardedFor", "trustedHops": 1
                },
                "relaxations": ["FoldedHeaders", "ChunkExtensions"]
            }),
            L4Protocol::Http,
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
            L4Protocol::Http,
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
            json!({"timeouts": {"request": "1ms", "backendRequest": "2ms"}}),
            json!({"cache": {"maxBytes": 0}}),
            json!({"cache": {"maxBytes": 1000, "maxEntryBytes": 1001}}),
            json!({"http3": {"maxConnections": 0}}),
            json!({"http3": {}, "clientAddress": {"proxyProtocol": true, "trustedProxies": ["198.51.100.0/24"]}}),
        ] {
            assert!(
                apply(&base, &maxima, &bad, L4Protocol::Https).is_err(),
                "{bad}"
            );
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
            L4Protocol::Http,
        )
        .unwrap_err();
        assert!(e.contains("above the platform maximum 50"), "{e}");
    }

    #[test]
    fn optional_parts_are_merged_and_can_be_turned_off() {
        let maxima = LimitMaxima {
            http_cache_bytes: 500_000,
            http3_max_connections: 200,
            ..LimitMaxima::default()
        };
        let set =
            |base: &HttpListenerIr, spec: Value, protocol| apply(base, &maxima, &spec, protocol);
        let spec = json!({"cache": {"maxTTL": "60s"}, "http3": {}, "webSocketOverHttp2": true});
        let gateway = set(&defaults(&maxima), spec.clone(), L4Protocol::Https).unwrap();
        let c = gateway.cache.as_ref().unwrap();
        assert_eq!(
            (c.max_bytes, c.max_entry_bytes, c.max_ttl_seconds),
            (500_000, 500_000, 60)
        );
        assert_eq!(gateway.http3.as_ref().unwrap().max_connections, 200);
        assert!(gateway.web_socket_over_http2);
        let clear = set(&defaults(&maxima), spec, L4Protocol::Http).unwrap();
        assert!(clear.http3.is_none() && clear.cache.is_some());

        let more = json!({"cache": {"maxBytes": 1000}, "http3": {"advertisedPort": 443}});
        let listener = set(&gateway, more, L4Protocol::Https).unwrap();
        let c = listener.cache.as_ref().unwrap();
        assert_eq!((c.max_entry_bytes, c.max_ttl_seconds), (1000, 60));
        assert_eq!(listener.http3.unwrap().advertised_port, Some(443));
        let none = json!({"cache": {"enabled": false}, "http3": {"enabled": false}});
        let off = set(&gateway, none, L4Protocol::Https).unwrap();
        assert!(off.cache.is_none() && off.http3.is_none());

        for (spec, field) in [
            (
                json!({"cache": {"maxBytes": 500_001}}),
                "http.cache.maxBytes",
            ),
            (
                json!({"http3": {"maxConnections": 201}}),
                "http.http3.maxConnections",
            ),
        ] {
            let e = set(&gateway, spec, L4Protocol::Https).unwrap_err();
            assert!(e.contains(field) && e.contains("above the platform"), "{e}");
        }
    }
}
