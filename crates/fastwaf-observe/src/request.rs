//! The data plane's request span: one per inspected request, a child of the gateway's
//! `traceparent` when the request carries one.
//!
//! Cheap on the hot path: with trace export off, [`RequestSpan::start`] is one atomic load and
//! returns `None`; with it on, an unsampled request gets a non-recording span, and attributes
//! are built only through [`RequestSpan::record`], which skips its closure unless the span
//! records.

use std::borrow::Cow;

use opentelemetry::trace::{
    SpanContext, SpanId, SpanKind, Status, TraceContextExt, TraceFlags, TraceId, TraceState, Tracer,
};
use opentelemetry::{Context, ContextGuard, KeyValue};
use opentelemetry_sdk::trace::{SdkTracer, Span};

/// Name of the request span.
pub const REQUEST_SPAN_NAME: &str = "fastwaf.inspect";

/// The trace context of an incoming W3C `traceparent` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanParent {
    trace_id: [u8; 16],
    span_id: [u8; 8],
    flags: u8,
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

fn hex_into(src: &[u8], out: &mut [u8]) -> bool {
    if src.len() != out.len() * 2 {
        return false;
    }
    for (i, [h, l]) in src.as_chunks::<2>().0.iter().enumerate() {
        match (hex_nibble(*h), hex_nibble(*l)) {
            (Some(h), Some(l)) => out[i] = (h << 4) | l,
            _ => return false,
        }
    }
    true
}

impl SpanParent {
    /// Parses a `traceparent` value (W3C Trace Context level 1: lowercase hex, version `ff`
    /// and all-zero ids invalid, version `00` exactly four fields, later versions may add
    /// fields). No allocation.
    pub fn parse(v: &[u8]) -> Option<Self> {
        let v = v.trim_ascii();
        if v.len() < 55 || v[2] != b'-' || v[35] != b'-' || v[52] != b'-' {
            return None;
        }
        let mut version = [0u8; 1];
        if !hex_into(&v[0..2], &mut version) || version[0] == 0xff {
            return None;
        }
        if version[0] == 0 && v.len() != 55 {
            return None;
        }
        if v.len() > 55 && v[55] != b'-' {
            return None;
        }
        let mut p = SpanParent {
            trace_id: [0; 16],
            span_id: [0; 8],
            flags: 0,
        };
        let mut flags = [0u8; 1];
        if !hex_into(&v[3..35], &mut p.trace_id)
            || !hex_into(&v[36..52], &mut p.span_id)
            || !hex_into(&v[53..55], &mut flags)
            || p.trace_id == [0; 16]
            || p.span_id == [0; 8]
        {
            return None;
        }
        p.flags = flags[0];
        Some(p)
    }

    /// The remote span context.
    pub fn span_context(&self) -> SpanContext {
        SpanContext::new(
            TraceId::from_bytes(self.trace_id),
            SpanId::from_bytes(self.span_id),
            TraceFlags::new(self.flags & 1),
            true,
            TraceState::NONE,
        )
    }

    /// The trace id.
    pub fn trace_id(&self) -> TraceId {
        TraceId::from_bytes(self.trace_id)
    }

    /// The sampled flag.
    pub fn sampled(&self) -> bool {
        self.flags & 1 == 1
    }
}

/// Attributes of a finished request, borrowed from the data plane's record of it. Only
/// values that the audit log may also carry: no header values, query values, cookies or
/// bodies.
#[derive(Debug, Default)]
pub struct RequestAttributes<'a> {
    /// FastWAF request id.
    pub request_id: &'a str,
    /// `ext_proc`, `ext_authz` or `forward_auth`.
    pub adapter: &'static str,
    /// Gateway kind.
    pub gateway: &'static str,
    /// HTTP method.
    pub method: &'a str,
    /// Host (`:authority`).
    pub host: &'a str,
    /// Route template of the matched OpenAPI operation.
    pub route: Option<&'a str>,
    /// Binding reference (`httproute/<ns>/<name>[/rule/<n>]` and the like).
    pub binding: Option<&'a str>,
    /// Policy (`<namespace>/<name>`).
    pub policy: Option<&'a str>,
    /// `allow`, `block`, ...
    pub action: &'static str,
    /// Decision reason code.
    pub reason: &'static str,
    /// `enforced`, `monitor` or `shadow`.
    pub enforcement: &'static str,
    /// Anomaly score.
    pub score: u32,
    /// Status of a block response.
    pub status: Option<u16>,
    /// The pipeline step that decided.
    pub decided_by: Option<&'static str>,
    /// Ids of the counted rules that matched, for a block.
    pub rule_ids: Vec<&'a str>,
    /// Body bytes inspected.
    pub body_bytes: u64,
    /// WAF time in microseconds.
    pub waf_time_us: u64,
    /// How the request stream ended.
    pub stream_end: &'static str,
    /// Failure-mode reason: sets the span status to error.
    pub failure: bool,
}

/// Most rule ids on a span.
pub const MAX_RULE_IDS: usize = 16;
/// Most bytes of a string attribute.
pub const MAX_ATTRIBUTE_BYTES: usize = 256;

fn text(v: &str) -> opentelemetry::Value {
    let clean = !v.chars().any(char::is_control);
    if v.len() <= MAX_ATTRIBUTE_BYTES && clean {
        return opentelemetry::Value::String(v.to_owned().into());
    }
    let mut s: String = v
        .chars()
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect();
    if s.len() > MAX_ATTRIBUTE_BYTES {
        let mut end = MAX_ATTRIBUTE_BYTES - '…'.len_utf8();
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push('…');
    }
    opentelemetry::Value::String(s.into())
}

impl RequestAttributes<'_> {
    /// The span attributes.
    pub fn key_values(&self) -> Vec<KeyValue> {
        let mut kv = Vec::with_capacity(20);
        let s = |k: &'static str, v: &'static str| KeyValue::new(k, v);
        kv.push(KeyValue::new("fastwaf.request_id", text(self.request_id)));
        kv.push(s("fastwaf.adapter", self.adapter));
        kv.push(s("fastwaf.gateway", self.gateway));
        if !self.method.is_empty() {
            kv.push(KeyValue::new("http.request.method", text(self.method)));
        }
        if !self.host.is_empty() {
            kv.push(KeyValue::new("server.address", text(self.host)));
        }
        if let Some(r) = self.route {
            kv.push(KeyValue::new("http.route", text(r)));
        }
        if let Some(b) = self.binding {
            kv.push(KeyValue::new("fastwaf.binding", text(b)));
        }
        if let Some(p) = self.policy {
            kv.push(KeyValue::new("fastwaf.policy", text(p)));
        }
        kv.push(s("fastwaf.decision.action", self.action));
        kv.push(s("fastwaf.decision.reason", self.reason));
        kv.push(s("fastwaf.decision.enforcement", self.enforcement));
        kv.push(KeyValue::new(
            "fastwaf.decision.score",
            i64::from(self.score),
        ));
        if let Some(st) = self.status {
            kv.push(KeyValue::new("fastwaf.decision.status", i64::from(st)));
        }
        if let Some(d) = self.decided_by {
            kv.push(s("fastwaf.decided_by", d));
        }
        if !self.rule_ids.is_empty() {
            let ids: Vec<opentelemetry::StringValue> = self
                .rule_ids
                .iter()
                .take(MAX_RULE_IDS)
                .map(|r| match text(r) {
                    opentelemetry::Value::String(sv) => sv,
                    _ => opentelemetry::StringValue::from(""),
                })
                .collect();
            kv.push(KeyValue::new(
                "fastwaf.rule_ids",
                opentelemetry::Value::Array(ids.into()),
            ));
        }
        kv.push(KeyValue::new(
            "fastwaf.body_bytes",
            i64::try_from(self.body_bytes).unwrap_or(i64::MAX),
        ));
        kv.push(KeyValue::new(
            "fastwaf.waf_time_us",
            i64::try_from(self.waf_time_us).unwrap_or(i64::MAX),
        ));
        kv.push(s("fastwaf.stream_end", self.stream_end));
        kv
    }
}

/// One request's span.
#[derive(Debug)]
pub struct RequestSpan {
    span: Span,
}

impl RequestSpan {
    /// Starts the request span under `parent` when trace export is on.
    /// Boxed, so a request carries one pointer whether export is on or off.
    #[inline]
    pub fn start(parent: Option<&SpanParent>) -> Option<Box<Self>> {
        let tracer = crate::tracer()?;
        Some(Box::new(Self::start_with(tracer, parent)))
    }

    /// Starts the request span on `tracer`.
    pub fn start_with(tracer: &SdkTracer, parent: Option<&SpanParent>) -> Self {
        let cx = match parent {
            Some(p) => Context::new().with_remote_span_context(p.span_context()),
            None => Context::new(),
        };
        let span = tracer
            .span_builder(Cow::Borrowed(REQUEST_SPAN_NAME))
            .with_kind(SpanKind::Server)
            .start_with_context(tracer, &cx);
        RequestSpan { span }
    }

    /// True when the span is sampled and will be exported.
    #[inline]
    pub fn is_recording(&self) -> bool {
        opentelemetry::trace::Span::is_recording(&self.span)
    }

    /// The span's context (trace id, span id).
    pub fn span_context(&self) -> &SpanContext {
        opentelemetry::trace::Span::span_context(&self.span)
    }

    /// Sets the attributes from `attrs`, called only when the span records.
    pub fn record<'a>(&mut self, attrs: impl FnOnce() -> RequestAttributes<'a>) {
        if !self.is_recording() {
            return;
        }
        let a = attrs();
        let failure = a.failure.then_some(a.reason);
        opentelemetry::trace::Span::set_attributes(&mut self.span, a.key_values());
        if let Some(reason) = failure {
            opentelemetry::trace::Span::set_status(
                &mut self.span,
                Status::Error {
                    description: Cow::Borrowed(reason),
                },
            );
        }
    }

    /// Ends the span now (dropping it does the same).
    pub fn end(mut self) {
        opentelemetry::trace::Span::end(&mut self.span);
    }
}

/// Makes the request's trace context current on this thread until the guard drops, so log
/// records emitted meanwhile (the audit event, `tracing` events) carry its trace and span ids:
/// the request span's when there is one, else the gateway's `traceparent`. `None` when log
/// export is off or there is no trace context.
pub fn enter_log_context(
    span: Option<&RequestSpan>,
    parent: Option<&SpanParent>,
) -> Option<ContextGuard> {
    if !crate::logs_active() {
        return None;
    }
    let sc = match (span, parent) {
        (Some(s), _) if s.span_context().is_valid() => s.span_context().clone(),
        (_, Some(p)) => p.span_context(),
        _ => return None,
    };
    Some(Context::new().with_remote_span_context(sc).attach())
}

#[cfg(test)]
mod tests {
    use opentelemetry::trace::TracerProvider;
    use opentelemetry_sdk::trace::{InMemorySpanExporter, Sampler, SdkTracerProvider};

    use super::*;

    const TP: &[u8] = b"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";

    #[test]
    fn traceparent_parsing() {
        let p = SpanParent::parse(TP).unwrap();
        assert_eq!(p.trace_id().to_string(), "0af7651916cd43dd8448eb211c80319c");
        assert!(p.sampled());
        let sc = p.span_context();
        assert!(sc.is_remote() && sc.is_valid() && sc.is_sampled());
        assert_eq!(sc.span_id().to_string(), "b7ad6b7169203331");
        assert!(
            !SpanParent::parse(b"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00")
                .unwrap()
                .sampled()
        );
        assert!(
            SpanParent::parse(b"01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01-later")
                .is_some()
        );
        for bad in [
            &b"00-00000000000000000000000000000000-b7ad6b7169203331-01"[..],
            b"00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01",
            b"ff-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            b"00-0AF7651916CD43DD8448EB211C80319C-b7ad6b7169203331-01",
            b"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01-extra",
            b"01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01x",
            b"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-zz",
            b"00_0af7651916cd43dd8448eb211c80319c_b7ad6b7169203331_01",
            b"garbage",
            b"",
        ] {
            assert!(SpanParent::parse(bad).is_none(), "{bad:?}");
        }
    }

    fn provider(sampler: Sampler) -> (SdkTracerProvider, InMemorySpanExporter) {
        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_sampler(sampler)
            .with_simple_exporter(exporter.clone())
            .build();
        (provider, exporter)
    }

    #[test]
    fn the_request_span_is_a_child_of_the_gateway_span() {
        let (provider, exporter) = provider(Sampler::ParentBased(Box::new(Sampler::AlwaysOn)));
        let tracer = provider.tracer("fastwaf");
        let parent = SpanParent::parse(TP).unwrap();
        let mut span = RequestSpan::start_with(&tracer, Some(&parent));
        assert!(span.is_recording());
        span.record(|| RequestAttributes {
            request_id: "r-1",
            adapter: "ext_proc",
            gateway: "envoy-gateway",
            method: "GET",
            host: "shop.example.com",
            route: Some("/api/orders/{id}"),
            binding: Some("httproute/shop/orders"),
            policy: Some("shop/orders-api"),
            action: "block",
            reason: "signature_score",
            enforcement: "enforced",
            score: 5,
            status: Some(403),
            decided_by: Some("sig"),
            rule_ids: vec!["942100", "941100"],
            body_bytes: 12,
            waf_time_us: 340,
            stream_end: "completed",
            failure: false,
        });
        span.end();
        let spans = exporter.get_finished_spans().unwrap();
        assert_eq!(spans.len(), 1);
        let s = &spans[0];
        assert_eq!(s.name, REQUEST_SPAN_NAME);
        assert_eq!(s.span_kind, SpanKind::Server);
        assert_eq!(s.span_context.trace_id(), parent.trace_id());
        assert_eq!(s.parent_span_id.to_string(), "b7ad6b7169203331");
        assert!(s.parent_span_is_remote);
        let get = |k: &str| {
            s.attributes
                .iter()
                .find(|kv| kv.key.as_str() == k)
                .map(|kv| kv.value.to_string())
        };
        assert_eq!(get("fastwaf.decision.action").as_deref(), Some("block"));
        assert_eq!(get("fastwaf.policy").as_deref(), Some("shop/orders-api"));
        assert_eq!(get("fastwaf.decided_by").as_deref(), Some("sig"));
        assert_eq!(get("fastwaf.decision.status").as_deref(), Some("403"));
        assert_eq!(get("http.route").as_deref(), Some("/api/orders/{id}"));
        assert_eq!(
            get("fastwaf.rule_ids").as_deref(),
            Some(r#"["942100","941100"]"#)
        );
        assert_eq!(get("fastwaf.waf_time_us").as_deref(), Some("340"));
        assert_eq!(s.status, Status::Unset);
    }

    #[test]
    fn an_unsampled_parent_gives_a_non_recording_span_and_no_attribute_work() {
        let (provider, exporter) = provider(Sampler::ParentBased(Box::new(Sampler::AlwaysOn)));
        let tracer = provider.tracer("fastwaf");
        let parent =
            SpanParent::parse(b"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00").unwrap();
        let mut span = RequestSpan::start_with(&tracer, Some(&parent));
        assert!(!span.is_recording());
        assert_eq!(span.span_context().trace_id(), parent.trace_id());
        span.record(|| panic!("attributes must not be built for an unsampled span"));
        span.end();
        assert!(exporter.get_finished_spans().unwrap().is_empty());
    }

    #[test]
    fn root_spans_follow_the_root_sampler_and_failures_set_the_status() {
        let (provider, exporter) = provider(Sampler::ParentBased(Box::new(Sampler::AlwaysOn)));
        let tracer = provider.tracer("fastwaf");
        let mut span = RequestSpan::start_with(&tracer, None);
        assert!(span.is_recording());
        span.record(|| RequestAttributes {
            action: "block",
            reason: "timeout",
            failure: true,
            ..RequestAttributes::default()
        });
        drop(span);
        let spans = exporter.get_finished_spans().unwrap();
        assert_eq!(spans.len(), 1, "dropping ends the span");
        assert_eq!(spans[0].parent_span_id, SpanId::INVALID);
        assert_eq!(
            spans[0].status,
            Status::Error {
                description: "timeout".into()
            }
        );
        let (provider, _) = provider_off();
        assert!(!RequestSpan::start_with(&provider.tracer("f"), None).is_recording());
    }

    fn provider_off() -> (SdkTracerProvider, InMemorySpanExporter) {
        provider(Sampler::ParentBased(Box::new(Sampler::AlwaysOff)))
    }

    #[test]
    fn attributes_are_bounded_and_without_control_characters() {
        let long = "h".repeat(1000);
        let a = RequestAttributes {
            host: &long,
            method: "GE\nT",
            rule_ids: (0..40).map(|_| "r").collect(),
            ..RequestAttributes::default()
        };
        let kv = a.key_values();
        let get = |k: &str| {
            kv.iter()
                .find(|kv| kv.key.as_str() == k)
                .unwrap()
                .value
                .to_string()
        };
        assert!(get("server.address").len() <= MAX_ATTRIBUTE_BYTES);
        assert!(get("server.address").ends_with('…'));
        assert_eq!(get("http.request.method"), "GE\u{FFFD}T");
        assert_eq!(get("fastwaf.rule_ids").matches('r').count(), MAX_RULE_IDS);
        assert!(
            kv.iter()
                .all(|kv| kv.key.as_str() != "fastwaf.decision.status")
        );
    }

    #[test]
    fn without_trace_export_nothing_starts() {
        assert!(RequestSpan::start(SpanParent::parse(TP).as_ref()).is_none());
        assert!(enter_log_context(None, SpanParent::parse(TP).as_ref()).is_none());
    }
}
