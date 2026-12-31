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
//!
//! After an upgrade to WebSocket the caller asks [`Inspection::messages`] and passes every
//! complete message to the [`MessageStream`] before it forwards it.
//!
//! When [`HeadChanges::response`] is set the caller also passes the response:
//! [`Inspection::response`], then the body as [`ResponseDecision::NeedBody`] asks, then the
//! trailers, and applies what comes back. An error there means the response must not be sent,
//! or, after its head was sent, must be broken off.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use fastwaf_core::names::{RESERVED_HEADER_PREFIX, TAGS_HEADER};
use fastwaf_core::{
    Action, AdapterKind, BindingKey, BlockResponse, ClientIpSource, GatewayKind, HeaderList,
    HeaderPair, PluginRegistry, RequestHead, RequestId, ResponseChanges, ResponseHead, Step,
    StreamEnd, Verdict,
};
use fastwaf_ir::BodyMode;
use fastwaf_ir::plugins::ids::GRPC;
use fastwaf_snapshot::{EngineSnapshot, EngineStore, PeerExtra};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::audit::AuditSink;
use crate::client_ip::{ClientIpResolver, ClientIpStats};
use crate::config::DataPlaneConfig;
use crate::exchange::{Exchange, Facts, MessageStream};
use crate::ext_proc::{ParsedHead, is_bodyless_websocket, note_resolution};
use crate::limiter::EvalLimiter;
use crate::mapping::{GlueFilter, lookup};
use crate::metrics::{ActiveGuard, AdapterLabels, Metrics};
use crate::peer::{PeerService, listener_extras};
use crate::runtime::RuntimeApplier;
use crate::sink::PodIdentity;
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
    /// JA4 fingerprint of the TLS client.
    pub client_ja4: Option<fastwaf_core::Ja4>,
    /// No body follows.
    pub end_of_stream: bool,
    /// The body is a gRPC stream of a gRPC route, which cannot be held back: it is passed
    /// message by message where the policy decodes gRPC, and not inspected otherwise.
    pub grpc: bool,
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
    /// Headers to set, replacing every value of the same name.
    pub set: Vec<HeaderPair>,
    /// The policy inspects the response: pass it with [`Inspection::response`]. Without it
    /// nothing is kept for the response.
    pub response: bool,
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
    Continue {
        /// Bytes of the body the WAF keeps until the next part.
        held: u64,
    },
    /// Forward the request without further inspection, with the tags header when present.
    Allow(Option<Bytes>),
    /// Answer with this response and stop forwarding.
    Deny(BlockResponse),
}

/// Header changes for the response, or its trailers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResponseEdit {
    /// Headers to remove; applied first.
    pub remove: Vec<String>,
    /// Headers to set, replacing every value of the same name.
    pub set: Vec<HeaderPair>,
}

impl ResponseEdit {
    fn take(changes: &mut ResponseChanges) -> Self {
        ResponseEdit {
            remove: std::mem::take(&mut changes.remove_headers),
            set: std::mem::take(&mut changes.set_headers),
        }
    }
}

/// Decision at the response head.
#[derive(Clone, Debug)]
pub enum ResponseDecision {
    /// Send the response on with these header changes; its body needs no inspection.
    Allow(ResponseEdit),
    /// The body is inspected. With [`BodyDelivery::Streamed`] the head leaves now with these
    /// changes; with [`BodyDelivery::Buffered`] head and body are held back, and these changes
    /// apply together with the ones of the body decision.
    NeedBody(ResponseEdit, BodyDelivery),
    /// Answer with this response instead.
    Deny(BlockResponse),
}

/// Decision after a response body part.
#[derive(Clone, Debug)]
pub enum ResponseBodyDecision {
    /// Streamed: go on with the next part.
    Continue {
        /// Send this instead of the part; `None` sends the part as it is.
        with: Option<Bytes>,
        /// The part became more than this: send it, then pass an empty part for the next piece.
        more: bool,
        /// Bytes the engine keeps for the body until the next call.
        held: u64,
    },
    /// The inspection of the body ended: send this instead of the part, or of the whole
    /// buffered body, and the rest of the body without passing it. The edit applies to a
    /// head that was held back.
    Allow(ResponseEdit, Option<Bytes>),
    /// Answer with this response when the head was held back, otherwise break the response
    /// off (reset the stream, close the connection) so that the client sees it is incomplete.
    Deny(BlockResponse),
}

/// Decision after the response trailers.
#[derive(Clone, Debug)]
pub enum ResponseTrailersDecision {
    /// Send `body` first (what was still held back of a streamed body, or the replacement of a
    /// buffered one, whose head takes `head`), then the trailers with the changes.
    Allow {
        /// Changes to a head that was held back.
        head: ResponseEdit,
        /// Body bytes to send before the trailers.
        body: Option<Bytes>,
        /// Changes to the trailers.
        trailers: ResponseEdit,
    },
    /// As [`ResponseBodyDecision::Deny`].
    Deny(BlockResponse),
}

enum Command {
    Response {
        status: u16,
        headers: HeaderList,
        end_of_stream: bool,
        at: Instant,
        reply: oneshot::Sender<ResponseDecision>,
    },
    ResponseBody {
        data: Bytes,
        end_of_stream: bool,
        at: Instant,
        reply: oneshot::Sender<ResponseBodyDecision>,
    },
    ResponseTrailers {
        trailers: HeaderList,
        at: Instant,
        reply: oneshot::Sender<ResponseTrailersDecision>,
    },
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
    Messages {
        reply: oneshot::Sender<Option<MessageStream>>,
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

    /// Passes the response head (an interim `1xx` head is not passed). `end_of_stream`: no body
    /// follows.
    pub async fn response(
        &self,
        status: u16,
        headers: HeaderList,
        end_of_stream: bool,
    ) -> Result<ResponseDecision, EmbeddedError> {
        let (reply, answer) = oneshot::channel();
        self.ask(
            Command::Response {
                status,
                headers,
                end_of_stream,
                at: Instant::now(),
                reply,
            },
            answer,
        )
        .await
    }

    /// Passes a response body part as [`ResponseDecision::NeedBody`] asked for it. A buffered
    /// body is passed in one call, complete (`end_of_stream`) or as soon as it is longer than
    /// `max_bytes`.
    pub async fn response_body(
        &self,
        data: Bytes,
        end_of_stream: bool,
    ) -> Result<ResponseBodyDecision, EmbeddedError> {
        let (reply, answer) = oneshot::channel();
        self.ask(
            Command::ResponseBody {
                data,
                end_of_stream,
                at: Instant::now(),
                reply,
            },
            answer,
        )
        .await
    }

    /// Passes the response trailers. They end the body: no part with `end_of_stream` is needed
    /// before them.
    pub async fn response_trailers(
        &self,
        trailers: HeaderList,
    ) -> Result<ResponseTrailersDecision, EmbeddedError> {
        let (reply, answer) = oneshot::channel();
        self.ask(
            Command::ResponseTrailers {
                trailers,
                at: Instant::now(),
                reply,
            },
            answer,
        )
        .await
    }

    /// The message inspection of a connection that this request upgraded; asked for after the
    /// backend answered `101`. `None`: forward the connection as bytes. The stream lives on
    /// after [`Self::finish`].
    pub async fn messages(&self) -> Result<Option<MessageStream>, EmbeddedError> {
        let (reply, answer) = oneshot::channel();
        self.ask(Command::Messages { reply }, answer).await
    }

    async fn ask<T>(
        &self,
        command: Command,
        answer: oneshot::Receiver<T>,
    ) -> Result<T, EmbeddedError> {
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
    services: Vec<Arc<dyn PeerService>>,
    edition: &'static str,
    process_start: SystemTime,
}

impl EmbeddedWaf {
    /// Builds the WAF without any listener or snapshot source. Snapshots are applied with
    /// [`Self::applier`]; until the first one every request is refused.
    pub fn new(registry: PluginRegistry, cfg: DataPlaneConfig) -> anyhow::Result<Self> {
        Self::with_services(registry, Vec::new(), cfg)
    }

    /// [`Self::new`] with plugin services, which the proxy serves on its internal listener
    /// ([`Self::listener_extras`]).
    pub fn with_services(
        registry: PluginRegistry,
        services: Vec<Arc<dyn PeerService>>,
        cfg: DataPlaneConfig,
    ) -> anyhow::Result<Self> {
        Self::with_live(registry, services, cfg, crate::live::LiveTap::default())
    }

    /// [`Self::with_services`] that offers its decisions to the watchers of `live`.
    pub fn with_live(
        mut registry: PluginRegistry,
        services: Vec<Arc<dyn PeerService>>,
        cfg: DataPlaneConfig,
        live: crate::live::LiveTap,
    ) -> anyhow::Result<Self> {
        cfg.validate()?;
        let edition = crate::check_plugins(&registry, &services, &cfg)?;
        fastwaf_engine::ratelimit::set_max_keys_per_limit(cfg.rate_limits.max_keys_per_limit);
        fastwaf_engine::ratelimit::set_process_max_keys(cfg.rate_limits.max_keys);
        let mut metrics = Metrics::new(edition);
        for s in &services {
            s.register_metrics(metrics.registry_mut());
        }
        let metrics = Arc::new(metrics);
        let store = Arc::new(EngineStore::new());
        let limiter = EvalLimiter::from_config(&cfg.evaluation);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .thread_name("fastwaf-waf")
            .worker_threads(limiter.slots() + EXTRA_WORKERS)
            .enable_all()
            .build()?;
        registry.secrets = Some({
            let _in_runtime = runtime.enter();
            crate::webhooks::WebhookSecrets::start(&cfg.webhooks)
        });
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
        let shared = Arc::new(Shared {
            streams: Arc::new(Semaphore::new(cfg.grpc.max_streams)),
            client_ip: ClientIpResolver::from_config(&cfg.client_ip),
            client_ip_stats: Arc::new(ClientIpStats::default()),
            challenge: Arc::new(cfg.challenge.keys()?),
            scanner: Arc::new(crate::scan::Scanner::new(
                &cfg.file_scan,
                Arc::clone(&metrics),
            )),
            geo: {
                let _in_runtime = runtime.enter();
                crate::geo::GeoDatabases::start(&cfg.geo, Arc::clone(&metrics))
            },
            limiter,
            cfg,
            store,
            metrics,
            audit,
            adapters: Vec::new(),
            readiness: Readiness::default(),
            payload,
            live,
        });
        let applier = SnapshotApplier::new(
            Arc::clone(&shared.store),
            Arc::clone(&shared.metrics),
            registry,
        )
        .with_runtime(Arc::new(RuntimeApplier::new(Arc::clone(&shared))));
        shared
            .metrics
            .eval_slots
            .set(i64::try_from(shared.limiter.slots()).unwrap_or(i64::MAX));
        shared.metrics.cpus.set(crate::limiter::cpu_capacity());
        Ok(EmbeddedWaf {
            shared,
            applier,
            runtime: Some(runtime),
            services,
            edition,
            process_start: SystemTime::now(),
        })
    }

    /// What the proxy's internal listener serves for the plugin services.
    pub fn listener_extras(&self, pod: &PodIdentity) -> Vec<PeerExtra> {
        listener_extras(
            &self.services,
            pod,
            self.process_start,
            self.edition,
            self.applier.registry(),
            &self.shared.store,
            &self.shared.metrics,
            &self.shared.cfg,
            &self.shared.live,
        )
    }

    /// Applies snapshots.
    pub fn applier(&self) -> SnapshotApplier {
        self.applier.clone()
    }

    /// Country and network of an address.
    pub fn client_geo(&self, ip: std::net::IpAddr) -> fastwaf_core::ClientGeo {
        self.shared.geo.lookup(Some(ip))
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
fn body_decision(step: &Step, held: u64) -> Option<BodyDecision> {
    match step {
        Step::Done(v) if v.action == Action::Block => v.block.clone().map(BodyDecision::Deny),
        Step::Done(v) => Some(BodyDecision::Allow(tags(v))),
        _ => Some(BodyDecision::Continue { held }),
    }
}

/// The response of one request.
#[derive(Default)]
struct ResponseSide {
    streamed: bool,
    /// The body is still inspected.
    open: bool,
    /// The time that is left for the pieces of a part. The time in which the client takes a
    /// piece does not count.
    left: Option<Duration>,
}

impl ResponseSide {
    /// Answers a response command; false when there is no answer.
    async fn answer(&mut self, ex: &mut Exchange, command: Command) -> bool {
        match command {
            Command::Response {
                status,
                headers,
                end_of_stream,
                at,
                reply,
            } => {
                let deadline = ex.message_deadline(at);
                let head = ResponseHead {
                    status,
                    headers: &headers,
                };
                let (step, mut changes) = ex.response_headers(&head, end_of_stream, deadline).await;
                let decision = match step {
                    Step::Done(v) if v.action == Action::Block => {
                        v.block.map(ResponseDecision::Deny)
                    }
                    Step::NeedBody => {
                        self.open = true;
                        self.streamed = changes.streamed;
                        let delivery = if self.streamed {
                            BodyDelivery::Streamed
                        } else {
                            BodyDelivery::Buffered {
                                max_bytes: ex
                                    .policy()
                                    .and_then(|p| p.ir.response.as_ref())
                                    .map_or(0, |r| r.max_body_bytes),
                            }
                        };
                        Some(ResponseDecision::NeedBody(
                            ResponseEdit::take(&mut changes),
                            delivery,
                        ))
                    }
                    _ => Some(ResponseDecision::Allow(ResponseEdit::take(&mut changes))),
                };
                decision.is_some_and(|d| {
                    let _ = reply.send(d);
                    true
                })
            }
            Command::ResponseBody {
                data,
                end_of_stream,
                at,
                reply,
            } => {
                let deadline = ex.message_deadline(at);
                let decision = self
                    .body(ex, data, end_of_stream, deadline)
                    .await
                    .map(|d| reply.send(d));
                decision.is_some()
            }
            Command::ResponseTrailers {
                trailers,
                at,
                reply,
            } => {
                let deadline = ex.message_deadline(at);
                let (head, body) = if self.open {
                    match self.body(ex, Bytes::new(), true, deadline).await {
                        Some(ResponseBodyDecision::Allow(edit, body)) => (edit, body),
                        Some(ResponseBodyDecision::Deny(r)) => {
                            let _ = reply.send(ResponseTrailersDecision::Deny(r));
                            return true;
                        }
                        _ => return false,
                    }
                } else {
                    (ResponseEdit::default(), None)
                };
                let (step, mut changes) = ex.response_trailers(&trailers, deadline).await;
                let decision = match step {
                    Step::Done(v) if v.action == Action::Block => {
                        v.block.map(ResponseTrailersDecision::Deny)
                    }
                    _ => Some(ResponseTrailersDecision::Allow {
                        head,
                        body,
                        trailers: ResponseEdit::take(&mut changes),
                    }),
                };
                decision.is_some_and(|d| {
                    let _ = reply.send(d);
                    true
                })
            }
            _ => false,
        }
    }

    async fn body(
        &mut self,
        ex: &mut Exchange,
        data: Bytes,
        end_of_stream: bool,
        deadline: Instant,
    ) -> Option<ResponseBodyDecision> {
        if !self.open {
            return Some(ResponseBodyDecision::Allow(ResponseEdit::default(), None));
        }
        let last = end_of_stream || !self.streamed;
        let started = Instant::now();
        let deadline = match self.left.take() {
            Some(left) => started + left,
            None => deadline,
        };
        let (step, mut changes) = ex.response_piece(data, end_of_stream, last, deadline).await;
        let edit = ResponseEdit::take(&mut changes);
        let decision = match step {
            Step::Done(v) if v.action == Action::Block => v.block.map(ResponseBodyDecision::Deny),
            Step::NeedBody if last && !changes.more => None,
            Step::NeedBody => {
                let left = deadline.saturating_duration_since(Instant::now());
                self.left = changes.more.then_some(left);
                return Some(ResponseBodyDecision::Continue {
                    with: changes.body,
                    more: changes.more,
                    held: changes.held,
                });
            }
            _ => Some(ResponseBodyDecision::Allow(edit, changes.body)),
        };
        self.open = false;
        decision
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
    facts.client_ja4 = head.client_ja4;
    facts.observe = observe;
    facts.message_parts = head.grpc;
    let mut ex = Exchange::begin(
        Arc::clone(&shared),
        AdapterKind::Embedded,
        snapshot,
        resolved.as_ref(),
        request_id,
        facts,
    );
    let messages = head.grpc
        && ex
            .policy()
            .is_some_and(|p| p.ir.extensions.iter().any(|e| e.plugin == GRPC));
    let (streamed, max_bytes) = ex.policy().map_or((false, 0), |p| {
        (
            messages || p.ir.body.mode == BodyMode::Streamed,
            p.ir.body.max_body_bytes,
        )
    });
    request.end_of_stream =
        head.end_of_stream || websocket || !ex.needs_body() || (head.grpc && !messages);
    let deadline = ex.message_deadline(at);
    let step = ex.headers(&request, deadline).await;
    let step = ex.settle(step, deadline).await;
    let response = ex.wants_response();
    let (more, set) = ex.response_request_headers(&parsed.headers);
    remove.extend(more);
    let mut changes = HeadChanges {
        remove,
        tags: None,
        set,
        response,
    };
    let mut response_side = ResponseSide::default();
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
            Command::Messages { reply } => {
                let _ = reply.send(if decided { ex.messages() } else { None });
                continue;
            }
            command @ (Command::Response { .. }
            | Command::ResponseBody { .. }
            | Command::ResponseTrailers { .. }) => {
                if response_side.answer(&mut ex, command).await {
                    continue;
                }
                break StreamEnd::GatewayError;
            }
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
        let Some(decision) = body_decision(&step, ex.request_held()) else {
            break StreamEnd::GatewayError;
        };
        let _ = reply.send(decision);
    };
    ex.finish(end);
}

#[cfg(test)]
mod grpc_tests;
#[cfg(test)]
mod message_tests;
#[cfg(test)]
mod response_tests;
#[cfg(test)]
mod tests;
