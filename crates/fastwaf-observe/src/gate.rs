//! Bounded export queues. The SDK batch processors already drop when their queue is full, but
//! do not expose a count; a [`Gate`] in front of each one bounds the items handed over and not
//! yet exported, counts what it refuses in `fastwaf_otlp_dropped_total{reason="queue_full"}`,
//! and the exporter wrapper counts items of failed exports (`reason="export_failed"`). The SDK
//! queue is at least as large as the gate, so the SDK itself never drops.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use opentelemetry::Context;
use opentelemetry::InstrumentationScope;
use opentelemetry::logs::Severity;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::{LogBatch, LogExporter, LogProcessor, SdkLogRecord};
use opentelemetry_sdk::trace::{Span, SpanData, SpanExporter, SpanProcessor};
use prometheus_client::metrics::counter::Counter;

/// Admission to one signal's export queue.
#[derive(Debug)]
pub struct Gate {
    pending: AtomicUsize,
    capacity: usize,
    queue_full: Counter,
    export_failed: Counter,
}

impl Gate {
    /// A gate of `capacity` items counting into the two counters.
    pub fn new(capacity: usize, queue_full: Counter, export_failed: Counter) -> Arc<Self> {
        Arc::new(Gate {
            pending: AtomicUsize::new(0),
            capacity: capacity.max(1),
            queue_full,
            export_failed,
        })
    }

    /// Takes a place for one item; `false` (and counted) when the queue is full.
    pub fn admit(&self) -> bool {
        let taken = self
            .pending
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.capacity).then_some(n + 1)
            })
            .is_ok();
        if !taken {
            self.queue_full.inc();
        }
        taken
    }

    /// Frees `n` places after an export of `n` items ended, `ok` or not.
    pub fn exported(&self, n: usize, ok: bool) {
        let _ = self
            .pending
            .try_update(Ordering::AcqRel, Ordering::Acquire, |p| {
                Some(p.saturating_sub(n))
            });
        if !ok {
            self.export_failed.inc_by(n as u64);
        }
    }

    /// Items admitted and not yet exported.
    pub fn pending(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }
}

/// A span processor admitting sampled spans through a [`Gate`] before `inner`.
#[derive(Debug)]
pub struct GatedSpanProcessor<P> {
    inner: P,
    gate: Arc<Gate>,
}

impl<P> GatedSpanProcessor<P> {
    /// Wraps `inner`.
    pub fn new(inner: P, gate: Arc<Gate>) -> Self {
        Self { inner, gate }
    }
}

impl<P: SpanProcessor> SpanProcessor for GatedSpanProcessor<P> {
    fn on_start(&self, span: &mut Span, cx: &Context) {
        self.inner.on_start(span, cx);
    }

    fn on_end(&self, span: SpanData) {
        if !span.span_context.is_sampled() {
            return;
        }
        if self.gate.admit() {
            self.inner.on_end(span);
        }
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

/// A span exporter releasing [`Gate`] places when an export ends.
pub struct CountingSpanExporter<E> {
    inner: E,
    gate: Arc<Gate>,
}

impl<E> CountingSpanExporter<E> {
    /// Wraps `inner`.
    pub fn new(inner: E, gate: Arc<Gate>) -> Self {
        Self { inner, gate }
    }
}

impl<E> fmt::Debug for CountingSpanExporter<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CountingSpanExporter")
            .field("gate", &self.gate)
            .finish_non_exhaustive()
    }
}

impl<E: SpanExporter> SpanExporter for CountingSpanExporter<E> {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        let n = batch.len();
        let r = self.inner.export(batch).await;
        self.gate.exported(n, r.is_ok());
        r
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

/// A log processor admitting records through a [`Gate`] before `inner`.
#[derive(Debug)]
pub struct GatedLogProcessor<P> {
    inner: P,
    gate: Arc<Gate>,
}

impl<P> GatedLogProcessor<P> {
    /// Wraps `inner`.
    pub fn new(inner: P, gate: Arc<Gate>) -> Self {
        Self { inner, gate }
    }
}

impl<P: LogProcessor> LogProcessor for GatedLogProcessor<P> {
    fn emit(&self, data: &mut SdkLogRecord, instrumentation: &InstrumentationScope) {
        if self.gate.admit() {
            self.inner.emit(data, instrumentation);
        }
    }

    fn event_enabled(&self, level: Severity, target: &str, name: Option<&str>) -> bool {
        self.inner.event_enabled(level, target, name)
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

/// A log exporter releasing [`Gate`] places when an export ends.
pub struct CountingLogExporter<E> {
    inner: E,
    gate: Arc<Gate>,
}

impl<E> CountingLogExporter<E> {
    /// Wraps `inner`.
    pub fn new(inner: E, gate: Arc<Gate>) -> Self {
        Self { inner, gate }
    }
}

impl<E> fmt::Debug for CountingLogExporter<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CountingLogExporter")
            .field("gate", &self.gate)
            .finish_non_exhaustive()
    }
}

impl<E: LogExporter> LogExporter for CountingLogExporter<E> {
    async fn export(&self, batch: LogBatch<'_>) -> OTelSdkResult {
        let n = batch.iter().count();
        let r = self.inner.export(batch).await;
        self.gate.exported(n, r.is_ok());
        r
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn event_enabled(&self, level: Severity, target: &str, name: Option<&str>) -> bool {
        self.inner.event_enabled(level, target, name)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc;

    use opentelemetry::trace::{Tracer, TracerProvider};
    use opentelemetry_sdk::error::OTelSdkError;
    use opentelemetry_sdk::trace::{BatchConfigBuilder, BatchSpanProcessor, SdkTracerProvider};

    use super::*;

    /// Holds every export until released, then fails or succeeds.
    #[derive(Debug, Clone)]
    struct Stuck {
        release: Arc<Mutex<mpsc::Receiver<bool>>>,
        seen: Arc<AtomicUsize>,
    }

    impl SpanExporter for Stuck {
        async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
            self.seen.fetch_add(batch.len(), Ordering::SeqCst);
            let ok = self
                .release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .unwrap_or(true);
            if ok {
                Ok(())
            } else {
                Err(OTelSdkError::InternalFailure("collector down".into()))
            }
        }
    }

    #[test]
    fn a_full_queue_drops_and_counts_instead_of_blocking() {
        let queue_full = Counter::default();
        let export_failed = Counter::default();
        let gate = Gate::new(4, queue_full.clone(), export_failed.clone());
        let (tx, rx) = mpsc::channel();
        let seen = Arc::new(AtomicUsize::new(0));
        let exporter = CountingSpanExporter::new(
            Stuck {
                release: Arc::new(Mutex::new(rx)),
                seen: Arc::clone(&seen),
            },
            Arc::clone(&gate),
        );
        let batch = BatchSpanProcessor::builder(exporter)
            .with_batch_config(
                BatchConfigBuilder::default()
                    .with_max_queue_size(4)
                    .with_max_export_batch_size(2)
                    .with_scheduled_delay(Duration::from_millis(10))
                    .build(),
            )
            .build();
        let provider = SdkTracerProvider::builder()
            .with_span_processor(GatedSpanProcessor::new(batch, Arc::clone(&gate)))
            .build();
        let tracer = provider.tracer("test");
        let started = std::time::Instant::now();
        for _ in 0..100 {
            tracer.in_span("request", |_| {});
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "ending spans must not wait for the exporter"
        );
        assert_eq!(gate.pending(), 4);
        assert_eq!(queue_full.get(), 96);
        tx.send(false).unwrap();
        for _ in 0..8 {
            let _ = tx.send(true);
        }
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while gate.pending() > 0 && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(gate.pending(), 0);
        assert_eq!(export_failed.get(), 2);
        assert_eq!(seen.load(Ordering::SeqCst), 4);
        tracer.in_span("after", |_| {});
        assert_eq!(queue_full.get(), 96, "places are free again");
        drop(tx);
        let _ = provider.shutdown();
    }

    #[test]
    fn unsampled_spans_take_no_place() {
        let gate = Gate::new(1, Counter::default(), Counter::default());
        let exporter = CountingSpanExporter::new(
            opentelemetry_sdk::trace::InMemorySpanExporter::default(),
            Arc::clone(&gate),
        );
        let provider = SdkTracerProvider::builder()
            .with_sampler(opentelemetry_sdk::trace::Sampler::AlwaysOff)
            .with_span_processor(GatedSpanProcessor::new(
                BatchSpanProcessor::builder(exporter).build(),
                Arc::clone(&gate),
            ))
            .build();
        provider.tracer("t").in_span("x", |_| {});
        assert_eq!(gate.pending(), 0);
        let _ = provider.shutdown();
    }
}
