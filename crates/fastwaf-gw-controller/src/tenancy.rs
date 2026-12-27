//! Platform settings that bound what tenants can make the controller provision and publish
//! (contract amendments A24-C to A28-C): which namespaces may own Gateways of our classes and
//! how many, per-namespace route and per-route backend budgets, the object budget of one
//! Gateway's snapshot, which endpoints a backend Service may have, and the maxima of what a
//! `FastWafListenerPolicy` and a `FastWafProxyConfig` may set.
//!
//! The chart passes them as JSON in `FASTWAF_GATEWAY_TENANCY` and
//! `FASTWAF_GATEWAY_LIMIT_MAXIMA`; absent fields take the defaults below.

use std::collections::BTreeMap;

use fastwaf_gw_model::http::{
    FetchIr, HttpListenerIr, MAX_CONCURRENT_STREAMS, MAX_HEADER_BYTES, MAX_HTTP2_FRAME,
    MAX_HTTP2_WINDOW, MAX_HTTP3_CONNECTIONS,
};
use fastwaf_gw_model::ir::{
    DEFAULT_SOCKET_BUFFER_BYTES, ListenerLimitsIr, MAX_LISTENER_CONNECTIONS, MAX_UDP_DATAGRAM,
    MAX_UDP_IDLE_MS, MAX_UDP_SESSIONS, UdpDefaultsIr,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::LabelSelector;
use crate::params;

/// Namespace label that admits Gateways of the GatewayClass named by its value, when no
/// namespace selector is configured.
pub const CLASS_LABEL: &str = "fastwaf.franshub.io/gateway-class";
/// Label of the EndpointSlices the Kubernetes EndpointSlice controller manages.
pub const MANAGED_BY_LABEL: &str = "endpointslice.kubernetes.io/managed-by";
/// Value of [`MANAGED_BY_LABEL`] on slices of the EndpointSlice controller.
pub const ENDPOINTSLICE_CONTROLLER: &str = "endpointslice-controller.k8s.io";
/// Label that names the Service of an EndpointSlice.
pub const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

/// Who may own Gateways of our classes and what one Gateway may hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct TenancyConfig {
    /// Gateways are accepted in every namespace.
    pub all_namespaces: bool,
    /// Namespaces whose Gateways are accepted, in addition to the selector.
    pub namespaces: Vec<String>,
    /// Label selector of the namespaces whose Gateways are accepted. Unset or empty: namespaces
    /// labelled [`CLASS_LABEL`] with the Gateway's class name.
    pub namespace_selector: Option<Value>,
    /// Accepted Gateways of our classes per namespace; the oldest win.
    pub max_gateways_per_namespace: u32,
    /// Routes of one namespace attached to one Gateway; the oldest win.
    pub max_routes_per_namespace: u32,
    /// backendRefs of one route; for an HTTPRoute or GRPCRoute the different Service ports
    /// they name.
    pub max_backend_refs_per_route: u32,
    /// Objects of one Gateway's snapshot; routes that would go above it are not attached, the
    /// youngest first.
    pub max_snapshot_objects: u32,
    /// Backend Services may have EndpointSlices that the EndpointSlice controller does not
    /// manage, and need no selector.
    pub allow_unmanaged_endpoints: bool,
    /// The most a `FastWafProxyConfig` may ask for.
    pub proxy_maxima: ProxyMaxima,
    /// Ranges, besides public addresses, in which the identity providers and key sets of
    /// `FastWafRoutePolicy` objects may be.
    #[serde(rename = "identityProviderCIDRs")]
    pub identity_provider_cidrs: Vec<IpNet>,
}

/// The platform's ceilings for a `FastWafProxyConfig`. They bound what such an object sets, not
/// the defaults of the controller's own settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ProxyMaxima {
    /// Proxies of one Gateway.
    pub replicas: i32,
    /// CPU limit of one proxy; unset or empty is no maximum.
    pub cpu: Option<String>,
    /// Memory limit of one proxy; unset or empty is no maximum.
    pub memory: Option<String>,
    /// Service types that may be chosen besides the configured one.
    pub service_types: Vec<String>,
}

impl Default for ProxyMaxima {
    fn default() -> Self {
        ProxyMaxima {
            replicas: 10,
            cpu: Some("4".into()),
            memory: Some("4Gi".into()),
            service_types: vec!["ClusterIP".into()],
        }
    }
}

impl ProxyMaxima {
    fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.replicas < 1 {
            out.push("proxyMaxima.replicas must be at least 1".into());
        }
        for (name, q) in [("cpu", &self.cpu), ("memory", &self.memory)] {
            if let Some(q) = q.as_deref().filter(|q| !q.is_empty())
                && params::milli(q).is_none()
            {
                out.push(format!("proxyMaxima.{name} {q:?} is not a quantity"));
            }
        }
        if let Some(t) = self
            .service_types
            .iter()
            .find(|t| !params::SERVICE_TYPES.contains(&t.as_str()))
        {
            out.push(format!("proxyMaxima.serviceTypes: {t:?} is not known"));
        }
        out
    }
}

impl Default for TenancyConfig {
    fn default() -> Self {
        TenancyConfig {
            all_namespaces: false,
            namespaces: Vec::new(),
            namespace_selector: None,
            max_gateways_per_namespace: 8,
            max_routes_per_namespace: 64,
            max_backend_refs_per_route: 16,
            max_snapshot_objects: 4096,
            allow_unmanaged_endpoints: false,
            proxy_maxima: ProxyMaxima::default(),
            identity_provider_cidrs: Vec::new(),
        }
    }
}

impl TenancyConfig {
    /// Problems with the settings; the controller refuses to start with any.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (name, v) in [
            ("maxGatewaysPerNamespace", self.max_gateways_per_namespace),
            ("maxRoutesPerNamespace", self.max_routes_per_namespace),
            ("maxBackendRefsPerRoute", self.max_backend_refs_per_route),
        ] {
            if v == 0 {
                out.push(format!("{name} must be at least 1"));
            }
        }
        let max = u32::try_from(fastwaf_snapshot::MAX_OBJECTS).unwrap_or(u32::MAX);
        if self.max_snapshot_objects < 16 || self.max_snapshot_objects > max {
            out.push(format!("maxSnapshotObjects must be between 16 and {max}"));
        }
        if let Some(s) = &self.namespace_selector
            && !s.is_object()
        {
            out.push("namespaceSelector must be a label selector object".into());
        }
        out.extend(self.proxy_maxima.problems());
        out
    }

    /// Where the proxies may send their own requests.
    pub(crate) fn fetch(&self) -> FetchIr {
        FetchIr {
            allowed_cidrs: self.identity_provider_cidrs.clone(),
        }
    }

    /// Whether Gateways of `class` are accepted in `namespace` with `labels`.
    pub fn namespace_allowed(
        &self,
        namespace: &str,
        labels: Option<&BTreeMap<String, String>>,
        class: &str,
    ) -> bool {
        if self.all_namespaces || self.namespaces.iter().any(|n| n == namespace) {
            return true;
        }
        let Some(labels) = labels else {
            return false;
        };
        match self.selector() {
            Some(sel) => sel.matches(labels),
            None => labels.get(CLASS_LABEL).is_some_and(|v| v == class),
        }
    }

    fn selector(&self) -> Option<LabelSelector> {
        let s = self.namespace_selector.as_ref()?;
        let sel = LabelSelector::from_json(s);
        (!(sel.match_labels.is_empty() && sel.match_expressions.is_empty())).then_some(sel)
    }

    /// How the accepted namespaces are chosen, for status messages.
    pub fn describe(&self, class: &str) -> String {
        match self.selector() {
            _ if self.all_namespaces => "every namespace".into(),
            Some(_) => "namespaces listed in or selected by the controller's settings".into(),
            None => format!(
                "namespaces labelled {CLASS_LABEL}={class} or listed in the controller's settings"
            ),
        }
    }
}

/// The highest values a `FastWafListenerPolicy` may set (the limits are tenant settings; these
/// are the platform's ceilings). A policy above any of them is `Invalid` and not applied.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct LimitMaxima {
    /// `limits.maxConnections`.
    pub max_connections: u32,
    /// `limits.maxConnectionsPerSource`.
    pub max_connections_per_source: u32,
    /// `limits.idleTimeoutMs`.
    pub idle_timeout_ms: u32,
    /// `limits.writeStallTimeoutMs`.
    pub write_stall_timeout_ms: u32,
    /// `udp.maxSessions`.
    pub udp_max_sessions: u32,
    /// `udp.maxSessionsPerSource`.
    pub udp_max_sessions_per_source: u32,
    /// `udp.idleTimeoutMs`.
    pub udp_idle_timeout_ms: u32,
    /// `udp.maxDatagramBytes`.
    pub udp_max_datagram_bytes: u32,
    /// `udp.replyRatio`.
    pub udp_reply_ratio: u32,
    /// `udp.replyAllowanceBytes`.
    pub udp_reply_allowance_bytes: u32,
    /// `limits.socketBufferBytes`.
    pub socket_buffer_bytes: u32,
    /// `limits.maxSilentConnectionsPerSource`.
    pub max_silent_connections_per_source: u32,
    /// `limits.maxMemoryPercentPerSource`.
    pub max_memory_percent_per_source: u32,
    /// `udp.maxUnconfirmedSessions` (also when it follows from `udp.maxSessions`).
    pub udp_max_unconfirmed_sessions: u32,
    /// `http.http2.maxConcurrentStreams`.
    pub http2_max_concurrent_streams: u32,
    /// `http.http2.streamWindowBytes`.
    pub http2_stream_window_bytes: u32,
    /// `http.http2.connectionWindowBytes`.
    pub http2_connection_window_bytes: u32,
    /// `http.http2.maxFrameBytes`.
    pub http2_max_frame_bytes: u32,
    /// `http.headers.maxBytes`.
    pub http_header_bytes: u32,
    /// `http.cache.maxBytes`.
    pub http_cache_bytes: u32,
    /// `http.http3.maxConnections`; `http.http3.maxConcurrentStreams` has the maximum of
    /// HTTP/2.
    pub http3_max_connections: u32,
}

impl Default for LimitMaxima {
    fn default() -> Self {
        let udp = UdpDefaultsIr::default();
        LimitMaxima {
            max_connections: MAX_LISTENER_CONNECTIONS,
            max_connections_per_source: MAX_LISTENER_CONNECTIONS,
            idle_timeout_ms: 86_400_000,
            write_stall_timeout_ms: 600_000,
            udp_max_sessions: MAX_UDP_SESSIONS,
            udp_max_sessions_per_source: MAX_UDP_SESSIONS,
            udp_idle_timeout_ms: MAX_UDP_IDLE_MS,
            udp_max_datagram_bytes: MAX_UDP_DATAGRAM,
            udp_reply_ratio: udp.reply_ratio,
            udp_reply_allowance_bytes: udp.reply_allowance,
            socket_buffer_bytes: DEFAULT_SOCKET_BUFFER_BYTES,
            max_silent_connections_per_source: MAX_LISTENER_CONNECTIONS,
            max_memory_percent_per_source: 100,
            udp_max_unconfirmed_sessions: MAX_UDP_SESSIONS,
            http2_max_concurrent_streams: MAX_CONCURRENT_STREAMS,
            http2_stream_window_bytes: MAX_HTTP2_WINDOW,
            http2_connection_window_bytes: MAX_HTTP2_WINDOW,
            http2_max_frame_bytes: MAX_HTTP2_FRAME,
            http_header_bytes: MAX_HEADER_BYTES,
            http_cache_bytes: 1 << 30,
            http3_max_connections: MAX_HTTP3_CONNECTIONS,
        }
    }
}

fn over(out: &mut Vec<String>, field: &str, value: u32, max: u32) {
    if value > max {
        out.push(format!(
            "{field} {value} is above the platform maximum {max}"
        ));
    }
}

impl LimitMaxima {
    /// Fields of `limits` (and its UDP settings, falling back to `udp`) above the maxima.
    pub fn exceeded(&self, limits: &ListenerLimitsIr, udp: &UdpDefaultsIr) -> Vec<String> {
        let mut out = Vec::new();
        over(
            &mut out,
            "maxConnections",
            limits.max_connections,
            self.max_connections,
        );
        over(
            &mut out,
            "maxConnectionsPerSource",
            limits.max_connections_per_source,
            self.max_connections_per_source,
        );
        over(
            &mut out,
            "idleTimeoutMs",
            limits.idle_timeout_ms,
            self.idle_timeout_ms,
        );
        over(
            &mut out,
            "writeStallTimeoutMs",
            limits.write_stall_ms,
            self.write_stall_timeout_ms,
        );
        let u = limits.udp.as_ref().unwrap_or(udp);
        over(
            &mut out,
            "udp.maxSessions",
            u.max_sessions,
            self.udp_max_sessions,
        );
        over(
            &mut out,
            "udp.maxSessionsPerSource",
            u.max_sessions_per_source,
            self.udp_max_sessions_per_source,
        );
        over(
            &mut out,
            "udp.idleTimeoutMs",
            u.idle_ms,
            self.udp_idle_timeout_ms,
        );
        over(
            &mut out,
            "udp.maxDatagramBytes",
            u.max_datagram,
            self.udp_max_datagram_bytes,
        );
        over(
            &mut out,
            "udp.replyRatio",
            u.reply_ratio,
            self.udp_reply_ratio,
        );
        over(
            &mut out,
            "udp.replyAllowanceBytes",
            u.reply_allowance,
            self.udp_reply_allowance_bytes,
        );
        over(
            &mut out,
            "udp.maxUnconfirmedSessions",
            u.unconfirmed_cap(),
            self.udp_max_unconfirmed_sessions,
        );
        if let Some(b) = limits.socket_buffer_bytes {
            over(&mut out, "socketBufferBytes", b, self.socket_buffer_bytes);
        }
        over(
            &mut out,
            "maxSilentConnectionsPerSource",
            limits.silent_per_source(),
            self.max_silent_connections_per_source,
        );
        over(
            &mut out,
            "maxMemoryPercentPerSource",
            limits.memory_percent_per_source().into(),
            self.max_memory_percent_per_source,
        );
        out
    }

    /// Fields of `http` above the maxima.
    pub fn http_exceeded(&self, http: &HttpListenerIr) -> Vec<String> {
        let mut out = Vec::new();
        let h = &http.http2;
        for (field, value, max) in [
            (
                "http.http2.maxConcurrentStreams",
                h.max_concurrent_streams,
                self.http2_max_concurrent_streams,
            ),
            (
                "http.http2.streamWindowBytes",
                h.stream_window_bytes,
                self.http2_stream_window_bytes,
            ),
            (
                "http.http2.connectionWindowBytes",
                h.connection_window_bytes,
                self.http2_connection_window_bytes,
            ),
            (
                "http.http2.maxFrameBytes",
                h.max_frame_bytes,
                self.http2_max_frame_bytes,
            ),
            (
                "http.headers.maxBytes",
                http.headers.max_bytes,
                self.http_header_bytes,
            ),
        ] {
            over(&mut out, field, value, max);
        }
        if let Some(c) = &http.cache {
            let bytes = u32::try_from(c.max_bytes).unwrap_or(u32::MAX);
            over(
                &mut out,
                "http.cache.maxBytes",
                bytes,
                self.http_cache_bytes,
            );
        }
        if let Some(h) = &http.http3 {
            for (field, value, max) in [
                (
                    "http.http3.maxConnections",
                    h.max_connections,
                    self.http3_max_connections,
                ),
                (
                    "http.http3.maxConcurrentStreams",
                    h.max_concurrent_streams,
                    self.http2_max_concurrent_streams,
                ),
            ] {
                over(&mut out, field, value, max);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_default_admits_only_namespaces_labelled_for_the_class() {
        let t = TenancyConfig::default();
        assert!(t.problems().is_empty());
        let labelled = BTreeMap::from([(CLASS_LABEL.to_owned(), "fastwaf".to_owned())]);
        assert!(t.namespace_allowed("a", Some(&labelled), "fastwaf"));
        assert!(!t.namespace_allowed("a", Some(&labelled), "other"));
        assert!(!t.namespace_allowed("a", Some(&BTreeMap::new()), "fastwaf"));
        assert!(!t.namespace_allowed("a", None, "fastwaf"));
        let listed = TenancyConfig {
            namespaces: vec!["a".into()],
            ..TenancyConfig::default()
        };
        assert!(listed.namespace_allowed("a", None, "fastwaf"));
        assert!(!listed.namespace_allowed("b", Some(&BTreeMap::new()), "fastwaf"));
        let selected = TenancyConfig {
            namespace_selector: Some(json!({"matchLabels": {"team": "iot"}})),
            ..TenancyConfig::default()
        };
        let iot = BTreeMap::from([("team".to_owned(), "iot".to_owned())]);
        assert!(selected.namespace_allowed("x", Some(&iot), "fastwaf"));
        assert!(!selected.namespace_allowed("x", Some(&labelled), "fastwaf"));
        let empty = TenancyConfig {
            namespace_selector: Some(json!({})),
            ..TenancyConfig::default()
        };
        assert!(
            !empty.namespace_allowed("x", Some(&iot), "fastwaf"),
            "an empty selector is the default"
        );
        assert!(empty.namespace_allowed("x", Some(&labelled), "fastwaf"));
        let all = TenancyConfig {
            all_namespaces: true,
            ..TenancyConfig::default()
        };
        assert!(all.namespace_allowed("x", None, "fastwaf"));
    }

    #[test]
    fn settings_parse_from_json_and_are_checked() {
        let t: TenancyConfig =
            serde_json::from_value(json!({"maxGatewaysPerNamespace": 2, "namespaces": ["a"]}))
                .unwrap();
        assert_eq!(t.max_gateways_per_namespace, 2);
        assert_eq!(t.max_routes_per_namespace, 64);
        assert!(serde_json::from_value::<TenancyConfig>(json!({"unknown": 1})).is_err());
        let bad = TenancyConfig {
            max_routes_per_namespace: 0,
            max_snapshot_objects: 20_000,
            namespace_selector: Some(json!("x")),
            ..TenancyConfig::default()
        };
        assert_eq!(bad.problems().len(), 3, "{:?}", bad.problems());
    }

    /// With `FASTWAF_GATEWAY_CHART_RENDER` (see `rbac::tests::chart_renders_the_generated_rbac`),
    /// checks that the controller can read the tenancy settings and maxima the chart renders.
    #[test]
    fn chart_renders_tenancy_and_maxima_the_controller_reads() {
        let Ok(path) = std::env::var("FASTWAF_GATEWAY_CHART_RENDER") else {
            return;
        };
        let text = std::fs::read_to_string(&path).unwrap();
        let docs: Vec<Value> = serde_saphyr::from_str_multiple(&text).unwrap();
        let deployment = docs
            .iter()
            .find(|d| d["kind"] == "Deployment" && d["metadata"]["name"] == "fastwaf-controller")
            .expect("controller Deployment");
        let env = deployment["spec"]["template"]["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap();
        let value = |name: &str| {
            env.iter()
                .find(|e| e["name"] == name)
                .and_then(|e| e["value"].as_str())
                .unwrap_or_else(|| panic!("{name} not rendered"))
                .to_owned()
        };
        let t: TenancyConfig = serde_json::from_str(&value("FASTWAF_GATEWAY_TENANCY")).unwrap();
        assert_eq!(t, TenancyConfig::default());
        let m: LimitMaxima = serde_json::from_str(&value("FASTWAF_GATEWAY_LIMIT_MAXIMA")).unwrap();
        assert_eq!(m, LimitMaxima::default());
    }

    #[test]
    fn maxima_report_every_field_above_them() {
        let m = LimitMaxima::default();
        let limits = ListenerLimitsIr::default();
        let udp = UdpDefaultsIr::default();
        assert!(m.exceeded(&limits, &udp).is_empty());
        let mut loud = udp.clone();
        loud.reply_ratio = 50;
        loud.reply_allowance = 1 << 20;
        let e = m.exceeded(&limits, &loud);
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e[0].contains("udp.replyRatio 50 is above the platform maximum 3"));
        let mut own = limits.clone();
        own.udp = Some(loud);
        own.max_connections = 10;
        let tight = LimitMaxima {
            max_connections: 5,
            ..LimitMaxima::default()
        };
        assert_eq!(tight.exceeded(&own, &udp).len(), 3);
    }

    #[test]
    fn maxima_cover_socket_buffers_silent_connections_and_unconfirmed_udp() {
        let m = LimitMaxima::default();
        let udp = UdpDefaultsIr::default();
        let big = ListenerLimitsIr {
            socket_buffer_bytes: Some(65_536),
            max_silent_per_source: Some(500),
            ..ListenerLimitsIr::default()
        };
        let e = m.exceeded(&big, &udp);
        assert_eq!(
            e,
            vec!["socketBufferBytes 65536 is above the platform maximum 32768"]
        );
        let small = ListenerLimitsIr {
            socket_buffer_bytes: Some(8_192),
            ..ListenerLimitsIr::default()
        };
        assert!(
            m.exceeded(&small, &udp).is_empty(),
            "lowering is always allowed"
        );
        let tight = LimitMaxima {
            max_silent_connections_per_source: 100,
            udp_max_unconfirmed_sessions: 1_000,
            ..LimitMaxima::default()
        };
        let e = tight.exceeded(&big, &udp);
        assert_eq!(e.len(), 3, "{e:?}");
        assert!(
            e.iter()
                .any(|x| x == "udp.maxUnconfirmedSessions 2500 is above the platform maximum 1000")
        );
        assert!(e.iter().any(|x| x == "maxSilentConnectionsPerSource 500 is above the platform maximum 100"));
        let mut own_udp = udp.clone();
        own_udp.max_unconfirmed_sessions = Some(1_000);
        let fits = ListenerLimitsIr {
            udp: Some(own_udp),
            ..ListenerLimitsIr::default()
        };
        assert!(tight.exceeded(&fits, &udp).is_empty());
    }
}
