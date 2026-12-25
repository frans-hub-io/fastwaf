//! The WAF inside a proxy process: the same request lifecycle as the network adapters
//! ([`crate::exchange`]) behind a direct call, for FastWAF's own HTTP proxy.
//!
//! [`EmbeddedWaf`] owns a runtime of its own. Every inspection runs there, so rule evaluation
//! never occupies the proxy's I/O threads. The proxy names the route it matched itself; nothing
//! in the request can choose the policy.
//!
//! The caller forwards a request only after [`HeadDecision::Allow`] or [`BodyDecision::Allow`]
//! (or, for a streamed body, forwards each part after [`BodyDecision::Continue`]). Every error
//! ([`EmbeddedError`]) means no decision, and the request must be refused.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use fastwaf_core::names::{RESERVED_HEADER_PREFIX, TAGS_HEADER};
use fastwaf_core::{
    Action, AdapterKind, BindingKey, BlockResponse, ClientIpSource, GatewayKind, HeaderList,
    PluginRegistry, RequestHead, RequestId, Step, StreamEnd, Verdict,
};
use fastwaf_ir::BodyMode;
use fastwaf_snapshot::{EngineSnapshot, EngineStore};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::audit::AuditSink;
use crate::client_ip::{ClientIpResolver, ClientIpStats};
use crate::config::DataPlaneConfig;
use crate::exchange::{Exchange, Facts};
use crate::ext_proc::{ParsedHead, is_bodyless_websocket, note_resolution};
use crate::limiter::EvalLimiter;
use crate::mapping::{GlueFilter, lookup};
use crate::metrics::{ActiveGuard, AdapterLabels, Metrics};
use crate::source::SnapshotApplier;
use crate::state::{Readiness, Shared};

/// Worker threads beyond the evaluation slots, for the bookkeeping between evaluations.
const EXTRA_WORKERS: usize = 1;

/// Queued commands of one request: a call the proxy gave up on, and the end of the request.
const COMMANDS: usize = 2;

/// Why an inspection gave no decision. The request must be refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EmbeddedError {
    /// The limit of concurrent inspections is reached.
    #[error("too many concurrent inspections")]
    Overloaded,
    /// The inspection ended without an answer.
    #[error("the inspection ended without an answer")]
    Lost,
}

/// A request head as the proxy will forward it.
#[derive(Clone, Debug)]
pub struct EmbeddedHead {
    /// Method.
    pub method: Bytes,
    /// Canonical path and query: the same bytes the backend receives.
    pub path_and_query: Bytes,
    /// Authority.
    pub authority: Bytes,
    /// Scheme.
    pub scheme: Bytes,
    /// Headers without pseudo-headers.
    pub headers: HeaderList,
    /// Client address resolved by the proxy.
    pub client_ip: Option<IpAddr>,
    /// Where the client address came from.
    pub client_ip_source: Option<ClientIpSource>,
    /// No body follows.
    pub end_of_stream: bool,
}

/// How the proxy must deliver the body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyDelivery {
    /// Hold the body back, and pass it in one [`Inspection::body`] call once it is complete or
    /// longer than `max_bytes`.
    Buffered {
        /// The policy's body limit.
        max_bytes: u64,
    },
    /// Pass every part as it arrives, and forward it after [`BodyDecision::Continue`].
    Streamed,
}

/// Header changes for the forwarded request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeadChanges {
    /// Headers to remove.
    pub remove: Vec<String>,
    /// The value of the tags header, when the policy tagged the request.
    pub tags: Option<Bytes>,
}

impl HeadChanges {
    /// The name of the header that carries [`Self::tags`].
    pub const TAGS_HEADER: &'static str = TAGS_HEADER;
}

/// Decision at the request head.
#[derive(Clone, Debug)]
pub enum HeadDecision {
    /// Forward the request; its body needs no inspection.
    Allow(HeadChanges),
    /// The body decides.
    NeedBody(HeadChanges, BodyDelivery),
    /// Answer with this response and forward nothing.
    Deny(BlockResponse),
}

/// Decision after a body part or the trailers.
#[derive(Clone, Debug)]
pub enum BodyDecision {
    /// No final decision yet.
    Continue,
    /// Forward the request without further inspection, with the tags header when present.
    Allow(Option<Bytes>),
    /// Answer with this response and stop forwarding.
    Deny(BlockResponse),
}

enum Command {
    Body {
        data: Bytes,
        end_of_stream: bool,
        at: Instant,
        reply: oneshot::Sender<BodyDecision>,
    },
    Trailers {
        trailers: HeaderList,
        at: Instant,
        reply: oneshot::Sender<BodyDecision>,
    },
    Finish(StreamEnd),
}

/// One request under inspection. Dropping it without [`Self::finish`] records a client abort.
pub struct Inspection {
    commands: mpsc::Sender<Command>,
    request_id: RequestId,
}

impl Inspection {
    /// The generated request id.
    pub fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// Passes a body part ([`BodyDelivery`]).
    pub async fn body(
        &self,
        data: Bytes,
        end_of_stream: bool,
    ) -> Result<BodyDecision, EmbeddedError> {
        let (reply, answer) = oneshot::channel();
        self.ask(
            Command::Body {
                data,
                end_of_stream,
                at: Instant::now(),
                reply,
            },
            answer,
        )
        .await
    }

    /// Passes the request trailers.
    pub async fn trailers(&self, trailers: HeaderList) -> Result<BodyDecision, EmbeddedError> {
        let (reply, answer) = oneshot::channel();
        self.ask(
            Command::Trailers {
                trailers,
                at: Instant::now(),
                reply,
            },
            answer,
        )
        .await
    }

    async fn ask(
        &self,
        command: Command,
        answer: oneshot::Receiver<BodyDecision>,
    ) -> Result<BodyDecision, EmbeddedError> {
        self.commands
            .send(command)
            .await
            .map_err(|_| EmbeddedError::Lost)?;
        answer.await.map_err(|_| EmbeddedError::Lost)
    }

    /// Ends the request: metrics and the audit event follow. Never blocks.
    pub fn finish(self, end: StreamEnd) {
        let _ = self.commands.try_send(Command::Finish(end));
    }
}

/// The WAF of one proxy process.
pub struct EmbeddedWaf {
    shared: Arc<Shared>,
    applier: SnapshotApplier,
    runtime: Option<tokio::runtime::Runtime>,
}

impl EmbeddedWaf {
    /// Builds the WAF without any listener or snapshot source. Snapshots are applied with
    /// [`Self::applier`]; until the first one every request is refused.
    pub fn new(registry: PluginRegistry, cfg: DataPlaneConfig) -> anyhow::Result<Self> {
        cfg.validate()?;
        fastwaf_engine::ratelimit::set_max_keys_per_limit(cfg.rate_limits.max_keys_per_limit);
        fastwaf_engine::ratelimit::set_process_max_keys(cfg.rate_limits.max_keys);
        let metrics = Arc::new(Metrics::new(crate::edition(&registry)));
        let store = Arc::new(EngineStore::new());
        let limiter = EvalLimiter::from_config(&cfg.evaluation);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .thread_name("fastwaf-waf")
            .worker_threads(limiter.slots() + EXTRA_WORKERS)
            .enable_all()
            .build()?;
        let audit = {
            let _in_runtime = runtime.enter();
            AuditSink::new(
                cfg.audit.stdout,
                registry.exporters.clone(),
                Arc::clone(&metrics),
            )
            .with_payload_envelopes(cfg.audit.payload_envelopes)
        };
        let payload = crate::payload::PayloadCapturer::new(&cfg.payload_capture)
            .map_err(|m| anyhow::anyhow!("payloadCapture: {m}"))?
            .map(Arc::new);
        let applier = SnapshotApplier::new(Arc::clone(&store), Arc::clone(&metrics), registry);
        let shared = Arc::new(Shared {
            streams: Arc::new(Semaphore::new(cfg.grpc.max_streams)),
            client_ip: ClientIpResolver::from_config(&cfg.client_ip),
            client_ip_stats: Arc::new(ClientIpStats::default()),
            limiter,
            cfg,
            store,
            metrics,
            audit,
            adapters: Vec::new(),
            readiness: Readiness::default(),
            payload,
        });
        shared
            .metrics
            .eval_slots
            .set(i64::try_from(shared.limiter.slots()).unwrap_or(i64::MAX));
        shared.metrics.cpus.set(crate::limiter::cpu_capacity());
        Ok(EmbeddedWaf {
            shared,
            applier,
            runtime: Some(runtime),
        })
    }

    /// Applies snapshots.
    pub fn applier(&self) -> SnapshotApplier {
        self.applier.clone()
    }

    /// Whether a snapshot is applied.
    pub fn ready(&self) -> bool {
        self.shared.store.has_snapshot()
    }

    /// The WAF metrics in OpenMetrics text.
    pub fn encode_metrics(&self) -> String {
        self.shared.metrics.encode()
    }

    /// Flushes the audit exporters.
    pub async fn drain(&self, within: Duration) {
        self.shared.audit.drain(Instant::now() + within).await;
    }

    /// Inspects a request head. `candidates` are the bindings of the route the proxy matched,
    /// the most specific first.
    pub async fn inspect(
        &self,
        candidates: Vec<BindingKey>,
        head: EmbeddedHead,
    ) -> Result<(Inspection, HeadDecision), EmbeddedError> {
        self.inspect_in(self.shared.snapshot(), false, candidates, head)
            .await
    }

    /// [`Self::inspect`] with the policies of `snapshot`, the one that belongs to the routes
    /// the proxy matched with, whatever has been applied since. With `observe`, a policy that
    /// enforces only records what it would have blocked.
    pub async fn inspect_in(
        &self,
        snapshot: Option<Arc<EngineSnapshot>>,
        observe: bool,
        candidates: Vec<BindingKey>,
        head: EmbeddedHead,
    ) -> Result<(Inspection, HeadDecision), EmbeddedError> {
        let at = Instant::now();
        let runtime = self.runtime.as_ref().ok_or(EmbeddedError::Lost)?;
        let permit = Arc::clone(&self.shared.streams)
            .try_acquire_owned()
            .map_err(|_| {
                self.shared
                    .metrics
                    .shed
                    .get_or_create(&AdapterLabels {
                        adapter: AdapterKind::Embedded.as_str(),
                    })
                    .inc();
                EmbeddedError::Overloaded
            })?;
        let request_id = RequestId::generate();
        let (commands, inbox) = mpsc::channel(COMMANDS);
        let (reply, answer) = oneshot::channel();
        runtime.spawn(run(
            Arc::clone(&self.shared),
            (snapshot, observe),
            candidates,
            head,
            request_id.clone(),
            at,
            reply,
            inbox,
            permit,
        ));
        let decision = answer.await.map_err(|_| EmbeddedError::Lost)?;
        Ok((
            Inspection {
                commands,
                request_id,
            },
            decision,
        ))
    }
}

impl Drop for EmbeddedWaf {
    fn drop(&mut self) {
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_background();
        }
    }
}

fn tags(v: &Verdict) -> Option<Bytes> {
    (!v.tags.is_empty()).then(|| Bytes::from(v.tags.join(",")))
}

/// The response of a blocking verdict. A block without a response cannot be answered as the
/// policy asks, so the caller gets no decision and refuses the request itself.
fn body_decision(step: &Step) -> Option<BodyDecision> {
    match step {
        Step::Done(v) if v.action == Action::Block => v.block.clone().map(BodyDecision::Deny),
        Step::Done(v) => Some(BodyDecision::Allow(tags(v))),
        _ => Some(BodyDecision::Continue),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run(
    shared: Arc<Shared>,
    (snapshot, observe): (Option<Arc<EngineSnapshot>>, bool),
    candidates: Vec<BindingKey>,
    head: EmbeddedHead,
    request_id: RequestId,
    at: Instant,
    reply: oneshot::Sender<HeadDecision>,
    mut inbox: mpsc::Receiver<Command>,
    _permit: OwnedSemaphorePermit,
) {
    let _active = ActiveGuard::new(
        &shared.metrics.streams_active,
        AdapterKind::Embedded.as_str(),
    );
    let resolved = snapshot
        .as_ref()
        .map(|s| lookup(s, &candidates, GlueFilter::Any, GatewayKind::Fastwaf));
    if let Some(r) = &resolved {
        note_resolution(&shared, r);
    }
    let parsed = ParsedHead {
        method: head.method.to_vec(),
        headers: head.headers,
        ..ParsedHead::default()
    };
    let websocket = is_bodyless_websocket(&parsed);
    let mut remove: Vec<String> = Vec::new();
    for h in parsed.headers.iter() {
        let name = String::from_utf8_lossy(&h.name);
        if name.starts_with(RESERVED_HEADER_PREFIX) && !remove.iter().any(|r| *r == name) {
            remove.push(name.into_owned());
        }
    }
    let mut request = RequestHead {
        method: &head.method,
        path_and_query: &head.path_and_query,
        authority: &head.authority,
        scheme: &head.scheme,
        headers: &parsed.headers,
        client_ip: head.client_ip,
        gateway_request_id: None,
        trace_parent: parsed.headers.first(b"traceparent"),
        end_of_stream: head.end_of_stream,
    };
    let mut facts = Facts::from_head(&request, shared.cfg.test_mode.ftw_markers);
    facts.client_ip_source = head.client_ip_source;
    facts.observe = observe;
    let mut ex = Exchange::begin(
        Arc::clone(&shared),
        AdapterKind::Embedded,
        snapshot,
        resolved.as_ref(),
        request_id,
        facts,
    );
    let (streamed, max_bytes) = ex.policy().map_or((false, 0), |p| {
        (
            p.ir.body.mode == BodyMode::Streamed,
            p.ir.body.max_body_bytes,
        )
    });
    request.end_of_stream = head.end_of_stream || websocket || !ex.needs_body();
    let deadline = ex.message_deadline(at);
    let step = ex.headers(&request, deadline).await;
    let step = ex.settle(step, deadline).await;
    let mut changes = HeadChanges { remove, tags: None };
    let mut decided = true;
    let decision = match &step {
        Step::Done(v) if v.action == Action::Block => v.block.clone().map(HeadDecision::Deny),
        Step::Done(v) => {
            changes.tags = tags(v);
            Some(HeadDecision::Allow(changes))
        }
        Step::NeedBody if !request.end_of_stream => {
            decided = false;
            Some(HeadDecision::NeedBody(
                changes,
                if streamed {
                    BodyDelivery::Streamed
                } else {
                    BodyDelivery::Buffered { max_bytes }
                },
            ))
        }
        Step::Continue => Some(HeadDecision::Allow(changes)),
        Step::NeedBody | Step::Pending(_) => None,
    };
    let Some(decision) = decision else {
        ex.finish(StreamEnd::GatewayError);
        return;
    };
    if reply.send(decision).is_err() {
        ex.finish(StreamEnd::ClientAborted);
        return;
    }
    let end = loop {
        let Some(command) = inbox.recv().await else {
            break if decided {
                StreamEnd::Completed
            } else {
                StreamEnd::ClientAborted
            };
        };
        let (step, reply, last) = match command {
            Command::Finish(end) => break end,
            Command::Body { reply, .. } | Command::Trailers { reply, .. } if decided => {
                let _ = reply.send(BodyDecision::Allow(None));
                continue;
            }
            Command::Body {
                data,
                end_of_stream,
                at,
                reply,
            } => {
                let deadline = ex.message_deadline(at);
                let last = !streamed || end_of_stream;
                let step = ex.body(data, end_of_stream, last, deadline).await;
                (step, reply, last)
            }
            Command::Trailers {
                trailers,
                at,
                reply,
            } => {
                let deadline = ex.message_deadline(at);
                (ex.trailers(&trailers, deadline).await, reply, true)
            }
        };
        decided = matches!(step, Step::Done(_));
        if last && !decided {
            break StreamEnd::GatewayError;
        }
        let Some(decision) = body_decision(&step) else {
            break StreamEnd::GatewayError;
        };
        let _ = reply.send(decision);
    };
    ex.finish(end);
}

#[cfg(test)]
mod tests;
