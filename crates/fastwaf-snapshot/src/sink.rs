//! Data-plane side of `fastwaf.snapshot.v1.SnapshotSink/Sync` (contract §5.2, §5.3, §5.5) and
//! the [`SinkSource`] hook the data plane reads snapshots and readiness from.
//!
//! Per stream:
//!
//! 1. The client certificate must carry the configured controller SAN (`UNAUTHENTICATED`
//!    without a certificate, `PERMISSION_DENIED` with another name). The SAN is the
//!    controller identity; a new stream of the same identity replaces the old one (the old
//!    one ends with `ABORTED`).
//! 2. The first message must be `Hello` (else `INVALID_ARGUMENT`). An epoch lower than the
//!    highest epoch seen (from earlier `Hello`s and the applied snapshot), or more than
//!    [`MAX_EPOCH_STEP`] above it, is refused with `FAILED_PRECONDITION`. The pod answers
//!    `HelloAck`. The stream ends with `UNAUTHENTICATED` when the client certificate reaches its
//!    `notAfter`, and with `UNAVAILABLE` when [`SnapshotSinkService::close_streams`] closes it
//!    (the client CA changed). A stream still waiting for its `Hello` when `close_streams` runs
//!    is refused with `UNAVAILABLE` once the `Hello` arrives, before its epoch is recorded.
//! 3. `Offer`: the manifest is verified (§5.3 step 1) and admitted by `(epoch, sequence)`.
//!    A manifest equal to the current one gets `Need{}` and `Applied{ok}` (no-op); a refused
//!    one gets `Applied{ok: false}` without `Need`; otherwise the pod answers `Need` with the
//!    digests missing from its object cache. A new `Offer` abandons a pending one.
//! 4. `ObjectChunk`s of needed objects are reassembled ([`crate::codec::Reassembler`]); any
//!    chunk error fails the offer with `Applied{ok: false}`. Chunks without a pending offer are
//!    ignored (late chunks of a failed offer).
//! 5. When every object is present, the snapshot is built in `spawn_blocking`, one apply at a
//!    time per pod, and swapped into the [`EngineStore`]; the pod answers `Applied`.
//! 6. `Fetch` returns cached objects as chunks; an object not cached is answered with an
//!    empty last chunk ([`crate::codec::unavailable_chunk`]). `Ping` gets `Pong` (filled by
//!    [`SinkConfig::pong`]).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use fastwaf_core::{Digest, PluginRegistry, SnapshotError};
use fastwaf_engine::CompileLimits;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::codegen::BoxFuture;
use tonic::{Request, Response, Status, Streaming};

use crate::apply::{MAX_APPLY_ERRORS, ObjectBytes, apply_error, apply_error_code, build_snapshot};
use crate::cache::ObjectCache;
use crate::codec::{
    DEFAULT_CACHE_BYTES, Expect, Push, Reassembler, chunks, compress, unavailable_chunk,
};
use crate::engine::{EngineSnapshot, EngineStore};
use crate::manifest::{MAX_OBJECTS, Manifest, SUPPORTED_MANIFEST_FORMATS};
use crate::proto::controller_message::Msg as In;
use crate::proto::data_plane_message::Msg as Out;
use crate::proto::snapshot_sink_server::{SnapshotSink, SyncStream};
use crate::proto::{
    Applied, ApplyError, ControllerMessage, Current, DataPlaneMessage, HelloAck, Need, Offer,
    Plugin, Pong,
};
use crate::store::Admission;
use crate::tls::{not_after, san_matches};

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// How long a new stream may take to send `Hello`.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest step above the highest epoch a pod has seen that a `Hello` may take. Epochs grow
/// by one per leadership change; a pod that has seen epoch `n` refuses `Hello`s above
/// `n + MAX_EPOCH_STEP` until it restarts (a restarted pod accepts any first epoch).
pub const MAX_EPOCH_STEP: u64 = 1024;
const OUTBOUND_QUEUE: usize = 32;

/// One apply outcome, reported to [`SinkConfig::observer`] (metrics such as
/// `fastwaf_snapshot_apply_total{result}` and apply duration).
#[derive(Clone, Debug)]
pub struct ApplyEvent {
    /// Offered manifest digest (`None` when the manifest did not decode).
    pub manifest: Option<Digest>,
    /// The snapshot is current (applied, or a no-op).
    pub ok: bool,
    /// Already current, nothing was built.
    pub noop: bool,
    /// Time spent building and swapping (zero for delivery failures and no-ops).
    pub elapsed: Duration,
    /// The new snapshot after a successful apply.
    pub snapshot: Option<Arc<EngineSnapshot>>,
    /// Errors reported in `Applied`.
    pub errors: Vec<ApplyError>,
}

/// Callback for apply outcomes. Runs on the stream task; keep it short.
pub type ApplyObserver = Arc<dyn Fn(&ApplyEvent) + Send + Sync>;

/// Builds the `Pong` answer (the pod's observations). Runs on the stream task; keep it short.
pub type PongSource = Arc<dyn Fn() -> Pong + Send + Sync>;

/// Data-plane identity and limits for the sink.
#[derive(Clone)]
pub struct SinkConfig {
    /// `POD_NAME`.
    pub pod_name: String,
    /// `POD_UID`.
    pub pod_uid: String,
    /// Data-plane version.
    pub version: String,
    /// `community` or `enterprise`.
    pub edition: String,
    /// Required client certificate SAN (`tls.snapshot.controllerSan`).
    pub controller_san: String,
    /// Object cache budget in bytes (`snapshot.objectCacheBytes`, default 512 MiB).
    pub cache_bytes: u64,
    /// Registered plugins (advertised in `HelloAck`, checked on apply).
    pub registry: PluginRegistry,
    /// Compile limits.
    pub compile_limits: CompileLimits,
    /// Called after every offer outcome (apply, no-op, refusal, delivery failure).
    pub observer: Option<ApplyObserver>,
    /// Fills `Pong` answers; `None` answers an empty `Pong`.
    pub pong: Option<PongSource>,
}

impl std::fmt::Debug for SinkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkConfig")
            .field("pod_name", &self.pod_name)
            .field("pod_uid", &self.pod_uid)
            .field("version", &self.version)
            .field("edition", &self.edition)
            .field("controller_san", &self.controller_san)
            .field("cache_bytes", &self.cache_bytes)
            .field("registry", &self.registry)
            .field("observer", &self.observer.is_some())
            .field("pong", &self.pong.is_some())
            .finish_non_exhaustive()
    }
}

impl SinkConfig {
    /// Defaults for a pod: Community edition, crate version, 512 MiB cache.
    pub fn new(
        pod_name: impl Into<String>,
        pod_uid: impl Into<String>,
        controller_san: impl Into<String>,
    ) -> Self {
        SinkConfig {
            pod_name: pod_name.into(),
            pod_uid: pod_uid.into(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            edition: "community".to_owned(),
            controller_san: controller_san.into(),
            cache_bytes: DEFAULT_CACHE_BYTES,
            registry: PluginRegistry::new(),
            compile_limits: CompileLimits::default(),
            observer: None,
            pong: None,
        }
    }
}

/// Counters for metrics and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SinkStats {
    /// Streams accepted (after `Hello`).
    pub streams: u64,
    /// Streams replaced by a newer one of the same identity.
    pub replaced: u64,
    /// Streams refused (auth, missing `Hello`, stale epoch, epoch step too large).
    pub refused: u64,
    /// `Hello`s refused because the epoch was more than [`MAX_EPOCH_STEP`] above the highest
    /// epoch seen.
    pub epoch_jumps: u64,
    /// Streams closed by [`SnapshotSinkService::close_streams`] or at the client
    /// certificate's `notAfter`.
    pub closed: u64,
    /// Offers received.
    pub offers: u64,
    /// Offers that were no-ops (same digest as current).
    pub noops: u64,
    /// Objects received and verified.
    pub objects_received: u64,
    /// Compressed bytes received in chunks.
    pub chunk_bytes: u64,
    /// Chunks ignored because no offer was pending.
    pub ignored_chunks: u64,
    /// Successful applies.
    pub applied_ok: u64,
    /// Failed offers (delivery, verification or compile).
    pub applied_error: u64,
    /// Objects served to `Fetch`.
    pub fetched: u64,
}

#[derive(Default)]
struct Counters {
    streams: AtomicU64,
    replaced: AtomicU64,
    refused: AtomicU64,
    epoch_jumps: AtomicU64,
    closed: AtomicU64,
    offers: AtomicU64,
    noops: AtomicU64,
    objects_received: AtomicU64,
    chunk_bytes: AtomicU64,
    ignored_chunks: AtomicU64,
    applied_ok: AtomicU64,
    applied_error: AtomicU64,
    fetched: AtomicU64,
}

fn bump(c: &AtomicU64, n: u64) {
    c.fetch_add(n, Ordering::Relaxed);
}

struct StreamSlot {
    id: u64,
    token: CancellationToken,
}

struct Shared {
    config: SinkConfig,
    store: Arc<EngineStore>,
    cache: Mutex<ObjectCache>,
    apply_lock: tokio::sync::Mutex<()>,
    streams: Mutex<HashMap<String, StreamSlot>>,
    /// Incremented by [`SnapshotSinkService::close_streams`] under the `streams` lock: a
    /// stream authorized before a change is refused when it registers after it.
    stream_generation: AtomicU64,
    next_stream: AtomicU64,
    max_epoch: Mutex<u64>,
    ready: watch::Sender<bool>,
    root: CancellationToken,
    counters: Counters,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The data-plane `SnapshotSink` service. Cheap to clone; clones share state.
#[derive(Clone)]
pub struct SnapshotSinkService {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for SnapshotSinkService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotSinkService")
            .field("pod", &self.shared.config.pod_name)
            .finish_non_exhaustive()
    }
}

/// What the data plane reads: the current snapshot and readiness (§5.3 readiness: true after
/// the first successful apply).
///
/// Plugging the push path into `fastwaf-dataplane` (whose seam is
/// `trait SnapshotSource { fn run(self: Box<Self>, applier: SnapshotApplier, shutdown:
/// CancellationToken) -> BoxFut<'static, anyhow::Result<()>> }`): an adapter there implements
/// `run` as
///
/// 1. `SnapshotSinkService::with_store(config, Arc::clone(applier.store()))`, so the sink swaps
///    snapshots into the store the request path already loads from, with
///    `config.registry = applier.registry().clone()` and `config.observer` feeding the
///    data plane's apply metrics ([`ApplyEvent`]);
/// 2. [`crate::tls::serve_sink`] on the `listen.snapshot` listener (9444) with
///    `tls.snapshot.{certFile,keyFile,caFile}` and `controllerSan`;
/// 3. `shutdown.cancelled().await`, then [`crate::tls::SinkServer::shutdown`].
///
/// `/readyz` reads [`SinkSource::is_ready`] (or `store.has_snapshot()`); a request calls
/// [`SinkSource::load`] once and keeps the `Arc` to the end.
#[derive(Clone)]
pub struct SinkSource {
    store: Arc<EngineStore>,
    ready: watch::Receiver<bool>,
}

impl std::fmt::Debug for SinkSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SinkSource")
            .field("ready", &self.is_ready())
            .field("stats", &self.store.stats())
            .finish()
    }
}

impl SinkSource {
    /// The current snapshot (`None` before the first apply: answer with `noSnapshotAction`).
    pub fn load(&self) -> Option<Arc<EngineSnapshot>> {
        self.store.load()
    }

    /// The store itself.
    pub fn store(&self) -> &Arc<EngineStore> {
        &self.store
    }

    /// True after the first successful apply.
    pub fn is_ready(&self) -> bool {
        *self.ready.borrow()
    }

    /// Resolves after the first successful apply.
    pub async fn wait_ready(&self) {
        let mut rx = self.ready.clone();
        let _ = rx.wait_for(|r| *r).await;
    }

    /// A receiver that changes on readiness.
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.ready.clone()
    }
}

impl SnapshotSinkService {
    /// A sink with a fresh store and cache.
    pub fn new(config: SinkConfig) -> Self {
        Self::with_store(config, Arc::new(EngineStore::new()))
    }

    /// A sink over an existing store (readiness starts true if the store has a snapshot).
    pub fn with_store(config: SinkConfig, store: Arc<EngineStore>) -> Self {
        let (ready, _) = watch::channel(store.has_snapshot());
        let max_epoch = store.load().map_or(0, |s| s.manifest.epoch);
        SnapshotSinkService {
            shared: Arc::new(Shared {
                cache: Mutex::new(ObjectCache::new(config.cache_bytes)),
                config,
                store,
                apply_lock: tokio::sync::Mutex::new(()),
                streams: Mutex::new(HashMap::new()),
                stream_generation: AtomicU64::new(0),
                next_stream: AtomicU64::new(1),
                max_epoch: Mutex::new(max_epoch),
                ready,
                root: CancellationToken::new(),
                counters: Counters::default(),
            }),
        }
    }

    /// The hook for the data plane.
    pub fn source(&self) -> SinkSource {
        SinkSource {
            store: Arc::clone(&self.shared.store),
            ready: self.shared.ready.subscribe(),
        }
    }

    /// The store.
    pub fn store(&self) -> &Arc<EngineStore> {
        &self.shared.store
    }

    /// Digests in the object cache.
    pub fn cached(&self) -> Vec<Digest> {
        lock(&self.shared.cache).advertised()
    }

    /// Bytes in the object cache.
    pub fn cache_bytes(&self) -> u64 {
        lock(&self.shared.cache).used()
    }

    /// The controller SAN this sink requires.
    pub fn controller_san(&self) -> &str {
        &self.shared.config.controller_san
    }

    /// Number of open `Sync` streams.
    pub fn open_streams(&self) -> usize {
        lock(&self.shared.streams).len()
    }

    /// Counters.
    pub fn stats(&self) -> SinkStats {
        let c = &self.shared.counters;
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        SinkStats {
            streams: get(&c.streams),
            replaced: get(&c.replaced),
            refused: get(&c.refused),
            epoch_jumps: get(&c.epoch_jumps),
            closed: get(&c.closed),
            offers: get(&c.offers),
            noops: get(&c.noops),
            objects_received: get(&c.objects_received),
            chunk_bytes: get(&c.chunk_bytes),
            ignored_chunks: get(&c.ignored_chunks),
            applied_ok: get(&c.applied_ok),
            applied_error: get(&c.applied_error),
            fetched: get(&c.fetched),
        }
    }

    /// Ends every open stream with `UNAVAILABLE` and refuses new ones (shutdown).
    pub fn close_all(&self) {
        self.shared.root.cancel();
    }

    /// Ends every open stream with `UNAVAILABLE` and keeps accepting new ones (the client CA
    /// changed: the controller reconnects and is verified against the new CA). Streams that
    /// were authorized but still wait for `Hello` are refused when it arrives. Returns the
    /// number of streams closed.
    pub fn close_streams(&self) -> usize {
        let slots: Vec<StreamSlot> = {
            let mut streams = lock(&self.shared.streams);
            self.shared.stream_generation.fetch_add(1, Ordering::SeqCst);
            streams.drain().map(|(_, s)| s).collect()
        };
        for s in &slots {
            s.token.cancel();
        }
        bump(&self.shared.counters.closed, slots.len() as u64);
        slots.len()
    }
}

/// The client identity and the `notAfter` of its certificate (seconds since the epoch).
fn authorize<T>(request: &Request<T>, expected: &str) -> Result<(String, Option<i64>), Status> {
    let certs = request
        .peer_certs()
        .ok_or_else(|| Status::unauthenticated("a client certificate is required"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| Status::unauthenticated("a client certificate is required"))?;
    if san_matches(leaf.as_ref(), expected) {
        Ok((expected.to_ascii_lowercase(), not_after(leaf.as_ref())))
    } else {
        Err(Status::permission_denied(
            "client certificate does not carry the controller SAN",
        ))
    }
}

impl SnapshotSink for SnapshotSinkService {
    fn sync(
        &self,
        request: Request<Streaming<ControllerMessage>>,
    ) -> BoxFuture<Response<SyncStream>, Status> {
        let shared = Arc::clone(&self.shared);
        Box::pin(async move {
            let refused = |s: Status| {
                bump(&shared.counters.refused, 1);
                s
            };
            if shared.root.is_cancelled() {
                return Err(refused(Status::unavailable("data plane shutting down")));
            }
            let (identity, expires) =
                authorize(&request, &shared.config.controller_san).map_err(refused)?;
            let generation = shared.stream_generation.load(Ordering::SeqCst);
            let mut inbound = request.into_inner();
            let hello = match tokio::time::timeout(HELLO_TIMEOUT, inbound.message()).await {
                Ok(Ok(Some(ControllerMessage {
                    msg: Some(In::Hello(h)),
                }))) => h,
                Ok(Err(status)) => return Err(refused(status)),
                Err(_) => return Err(refused(Status::deadline_exceeded("no Hello"))),
                Ok(Ok(_)) => {
                    return Err(refused(Status::invalid_argument(
                        "the first message must be Hello",
                    )));
                }
            };
            let mut streams = lock(&shared.streams);
            if shared.stream_generation.load(Ordering::SeqCst) != generation {
                return Err(refused(Status::unavailable(
                    "the client CA changed while the stream waited for Hello; reconnect",
                )));
            }
            {
                let mut max = lock(&shared.max_epoch);
                let applied = shared.store.load().map_or(0, |s| s.manifest.epoch);
                let floor = (*max).max(applied);
                if hello.epoch < floor {
                    return Err(refused(Status::failed_precondition(format!(
                        "epoch {} is older than epoch {floor}",
                        hello.epoch
                    ))));
                }
                if floor > 0 && hello.epoch - floor > MAX_EPOCH_STEP {
                    bump(&shared.counters.epoch_jumps, 1);
                    tracing::warn!(
                        epoch = hello.epoch,
                        highest = floor,
                        "Hello refused: epoch is more than {MAX_EPOCH_STEP} above the highest epoch seen"
                    );
                    return Err(refused(Status::failed_precondition(format!(
                        "epoch {} is more than {MAX_EPOCH_STEP} above epoch {floor}",
                        hello.epoch
                    ))));
                }
                *max = hello.epoch;
            }
            let id = shared.next_stream.fetch_add(1, Ordering::Relaxed);
            let token = shared.root.child_token();
            if let Some(old) = streams.insert(
                identity.clone(),
                StreamSlot {
                    id,
                    token: token.clone(),
                },
            ) {
                old.token.cancel();
                bump(&shared.counters.replaced, 1);
            }
            drop(streams);
            bump(&shared.counters.streams, 1);
            let (tx, rx) = mpsc::channel(OUTBOUND_QUEUE);
            let ack = hello_ack(&shared);
            let _ = tx.try_send(Ok(DataPlaneMessage::new(Out::HelloAck(ack))));
            let session = Session {
                shared: Arc::clone(&shared),
                epoch: hello.epoch,
                tx,
                pending: None,
                reassembler: Reassembler::new(),
            };
            let deadline = expires.and_then(|t| {
                let left = t.saturating_sub(unix_now()).max(0).unsigned_abs();
                tokio::time::Instant::now().checked_add(Duration::from_secs(left))
            });
            tokio::spawn(session.run(inbound, token, identity, id, deadline));
            Ok(Response::new(
                Box::pin(ReceiverStream::new(rx)) as SyncStream
            ))
        })
    }
}

fn hello_ack(shared: &Shared) -> HelloAck {
    let cached = lock(&shared.cache)
        .advertised()
        .into_iter()
        .map(|d| d.to_string())
        .collect();
    HelloAck {
        pod_name: shared.config.pod_name.clone(),
        pod_uid: shared.config.pod_uid.clone(),
        version: shared.config.version.clone(),
        edition: shared.config.edition.clone(),
        plugins: shared
            .config
            .registry
            .plugin_ids()
            .into_iter()
            .map(|p| Plugin {
                id: p.id,
                version: p.version,
                feature: p.feature.map(|f| f.as_str().to_owned()).unwrap_or_default(),
            })
            .collect(),
        formats: SUPPORTED_MANIFEST_FORMATS.to_vec(),
        current: shared.store.load().map(|s| Current {
            epoch: s.manifest.epoch,
            sequence: s.manifest.sequence,
            digest: s.manifest.digest.to_string(),
        }),
        cached,
    }
}

struct Pending {
    manifest: Manifest,
    objects: ObjectBytes,
    pinned: HashSet<Digest>,
}

struct Session {
    shared: Arc<Shared>,
    epoch: u64,
    tx: mpsc::Sender<Result<DataPlaneMessage, Status>>,
    pending: Option<Pending>,
    reassembler: Reassembler,
}

enum Flow {
    Continue,
    End(Option<Status>),
}

fn applied(manifest: Option<&Manifest>, ok: bool, errors: Vec<ApplyError>) -> Out {
    Out::Applied(Applied {
        epoch: manifest.map_or(0, |m| m.epoch),
        sequence: manifest.map_or(0, |m| m.sequence),
        digest: manifest.map(|m| m.digest.to_string()).unwrap_or_default(),
        ok,
        errors,
    })
}

impl Session {
    async fn run(
        mut self,
        mut inbound: Streaming<ControllerMessage>,
        token: CancellationToken,
        identity: String,
        id: u64,
        deadline: Option<tokio::time::Instant>,
    ) {
        let expiry = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(expiry);
        let end = loop {
            let message = tokio::select! {
                () = token.cancelled() => {
                    let replaced = lock(&self.shared.streams)
                        .get(&identity)
                        .is_some_and(|s| s.id != id);
                    break Some(if self.shared.root.is_cancelled() {
                        Status::unavailable("data plane shutting down")
                    } else if replaced {
                        Status::aborted("replaced by a newer stream")
                    } else {
                        Status::unavailable("stream closed after a TLS change; reconnect")
                    });
                }
                () = &mut expiry => {
                    bump(&self.shared.counters.closed, 1);
                    break Some(Status::unauthenticated("client certificate expired"));
                }
                m = inbound.message() => m,
            };
            let message = match message {
                Ok(Some(m)) => m,
                Ok(None) => break None,
                Err(status) => {
                    tracing::debug!(%status, "snapshot stream failed");
                    break None;
                }
            };
            match self.handle(message).await {
                Flow::Continue => {}
                Flow::End(status) => break status,
            }
        };
        if let Some(status) = end {
            let _ = self.tx.send(Err(status)).await;
        }
        let mut streams = lock(&self.shared.streams);
        if streams.get(&identity).is_some_and(|s| s.id == id) {
            streams.remove(&identity);
        }
    }

    async fn send(&self, msg: Out) -> Flow {
        match self.tx.send(Ok(DataPlaneMessage::new(msg))).await {
            Ok(()) => Flow::Continue,
            Err(_) => Flow::End(None),
        }
    }

    async fn handle(&mut self, message: ControllerMessage) -> Flow {
        match message.msg {
            Some(In::Offer(offer)) => self.offer(offer).await,
            Some(In::Chunk(chunk)) => {
                let Some(pending) = self.pending.as_mut() else {
                    bump(&self.shared.counters.ignored_chunks, 1);
                    return Flow::Continue;
                };
                bump(&self.shared.counters.chunk_bytes, chunk.data.len() as u64);
                match self.reassembler.push(chunk) {
                    Ok(Push::Partial) => Flow::Continue,
                    Ok(Push::Complete(digest, bytes)) => {
                        bump(&self.shared.counters.objects_received, 1);
                        let bytes: Arc<[u8]> = bytes.into();
                        let inserted = lock(&self.shared.cache).insert(
                            digest,
                            Arc::clone(&bytes),
                            &pending.pinned,
                        );
                        pending.objects.insert(digest, bytes);
                        if let Err(e) = inserted {
                            return self.fail(vec![apply_error(&e)]).await;
                        }
                        if self.reassembler.is_done() {
                            self.apply().await
                        } else {
                            Flow::Continue
                        }
                    }
                    Ok(Push::Unavailable(digest)) => {
                        self.fail(vec![apply_error_code(
                            digest.to_string(),
                            "protocol",
                            "controller sent an empty object",
                        )])
                        .await
                    }
                    Err(e) => self.fail(vec![apply_error(&e.to_snapshot_error())]).await,
                }
            }
            Some(In::Fetch(fetch)) => {
                for text in fetch.digests.iter().take(MAX_OBJECTS) {
                    let Ok(digest) = text.parse::<Digest>() else {
                        continue;
                    };
                    let bytes = lock(&self.shared.cache).get(&digest);
                    let flow = match bytes {
                        None => self.send(Out::Chunk(unavailable_chunk(&digest))).await,
                        Some(bytes) => {
                            bump(&self.shared.counters.fetched, 1);
                            let compressed =
                                tokio::task::spawn_blocking(move || compress(&bytes)).await;
                            let Ok(compressed) = compressed else {
                                return Flow::End(Some(Status::internal("compression failed")));
                            };
                            let mut flow = Flow::Continue;
                            for chunk in chunks(&digest, &compressed) {
                                flow = self.send(Out::Chunk(chunk)).await;
                                if matches!(flow, Flow::End(_)) {
                                    break;
                                }
                            }
                            flow
                        }
                    };
                    if matches!(flow, Flow::End(_)) {
                        return flow;
                    }
                }
                Flow::Continue
            }
            Some(In::Ping(_)) => {
                let pong = self
                    .shared
                    .config
                    .pong
                    .as_ref()
                    .map(|f| f())
                    .unwrap_or_default();
                self.send(Out::Pong(pong)).await
            }
            Some(In::Hello(_)) => Flow::End(Some(Status::invalid_argument("Hello sent twice"))),
            None => Flow::End(Some(Status::invalid_argument("empty message"))),
        }
    }

    fn observe(&self, event: ApplyEvent) {
        if let Some(observer) = &self.shared.config.observer {
            observer(&event);
        }
    }

    async fn fail(&mut self, errors: Vec<ApplyError>) -> Flow {
        bump(&self.shared.counters.applied_error, 1);
        self.reassembler.clear();
        let pending = self.pending.take();
        let manifest = pending.as_ref().map(|p| &p.manifest);
        self.observe(ApplyEvent {
            manifest: manifest.map(|m| m.digest),
            ok: false,
            noop: false,
            elapsed: Duration::ZERO,
            snapshot: None,
            errors: errors.clone(),
        });
        self.send(applied(manifest, false, errors)).await
    }

    async fn offer(&mut self, offer: Offer) -> Flow {
        bump(&self.shared.counters.offers, 1);
        self.reassembler.clear();
        self.pending = None;
        let manifest = match Manifest::from_bytes(&offer.manifest_json) {
            Ok(m) => m,
            Err(e) => return self.fail(vec![apply_error(&e)]).await,
        };
        if *lock(&self.shared.max_epoch) > self.epoch {
            return Flow::End(Some(Status::failed_precondition(
                "a newer controller epoch has connected",
            )));
        }
        if manifest.epoch != self.epoch {
            self.pending = Some(Pending {
                manifest,
                objects: HashMap::new(),
                pinned: HashSet::new(),
            });
            let message = format!(
                "manifest epoch differs from the stream epoch {}",
                self.epoch
            );
            return self
                .fail(vec![apply_error_code("manifest", "stale", message)])
                .await;
        }
        match self.shared.store.admission(&manifest) {
            Admission::NoOp => {
                bump(&self.shared.counters.noops, 1);
                self.observe(ApplyEvent {
                    manifest: Some(manifest.digest),
                    ok: true,
                    noop: true,
                    elapsed: Duration::ZERO,
                    snapshot: None,
                    errors: Vec::new(),
                });
                if let Flow::End(s) = self.send(Out::Need(Need::default())).await {
                    return Flow::End(s);
                }
                return self.send(applied(Some(&manifest), true, Vec::new())).await;
            }
            Admission::Stale => {
                let current = self.shared.store.load().map(|s| s.manifest.position());
                self.pending = Some(Pending {
                    manifest,
                    objects: HashMap::new(),
                    pinned: HashSet::new(),
                });
                let message = format!("not newer than the current snapshot {current:?}");
                return self
                    .fail(vec![apply_error_code("manifest", "stale", message)])
                    .await;
            }
            Admission::Apply => {}
        }
        let mut objects = HashMap::new();
        let mut need = Vec::new();
        {
            let cache = lock(&self.shared.cache);
            for o in &manifest.objects {
                match cache.get(&o.digest) {
                    Some(bytes) => {
                        objects.insert(o.digest, bytes);
                    }
                    None => {
                        need.push(o.digest);
                        self.reassembler.expect(o.digest, Expect::Exact(o.size));
                    }
                }
            }
        }
        let pinned = manifest.objects.iter().map(|o| o.digest).collect();
        self.pending = Some(Pending {
            manifest,
            objects,
            pinned,
        });
        let digests = need.iter().map(ToString::to_string).collect();
        if let Flow::End(s) = self.send(Out::Need(Need { digests })).await {
            return Flow::End(s);
        }
        if need.is_empty() {
            self.apply().await
        } else {
            Flow::Continue
        }
    }

    async fn apply(&mut self) -> Flow {
        let Some(pending) = self.pending.take() else {
            return Flow::Continue;
        };
        self.reassembler.clear();
        let manifest = pending.manifest.clone();
        let started = std::time::Instant::now();
        let outcome = apply_pending(Arc::clone(&self.shared), pending).await;
        let elapsed = started.elapsed();
        let (ok, noop, snapshot, errors) = match outcome {
            Ok(Some(snapshot)) => (true, false, Some(snapshot), Vec::new()),
            Ok(None) => (true, true, None, Vec::new()),
            Err(errors) => (false, false, None, errors),
        };
        let counter = match (ok, noop) {
            (true, false) => &self.shared.counters.applied_ok,
            (true, true) => &self.shared.counters.noops,
            _ => &self.shared.counters.applied_error,
        };
        bump(counter, 1);
        if !ok {
            tracing::warn!(
                digest = %manifest.digest,
                errors = errors.len(),
                "snapshot apply failed; keeping the last good snapshot"
            );
        }
        self.observe(ApplyEvent {
            manifest: Some(manifest.digest),
            ok,
            noop,
            elapsed,
            snapshot,
            errors: errors.clone(),
        });
        self.send(applied(Some(&manifest), ok, errors)).await
    }
}

/// Applies a complete offer, one at a time per pod. `Ok(None)` = no-op (already current).
async fn apply_pending(
    shared: Arc<Shared>,
    pending: Pending,
) -> Result<Option<Arc<EngineSnapshot>>, Vec<ApplyError>> {
    let _guard = shared.apply_lock.lock().await;
    let manifest = pending.manifest;
    if manifest.epoch < *lock(&shared.max_epoch) {
        return Err(vec![apply_error_code(
            "manifest",
            "stale",
            "a controller with a newer epoch connected",
        )]);
    }
    match shared.store.admission(&manifest) {
        Admission::Apply => {}
        Admission::NoOp => return Ok(None),
        Admission::Stale => {
            return Err(vec![apply_error_code(
                "manifest",
                "stale",
                "a newer snapshot was applied",
            )]);
        }
    }
    let store = Arc::clone(&shared.store);
    let registry = shared.config.registry.clone();
    let limits = shared.config.compile_limits.clone();
    let objects = pending.objects;
    let target = manifest.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut all = Vec::new();
        let outcome = store.apply(|current| {
            if let Some(c) = current
                && c.manifest.position() >= target.position()
            {
                return Err(SnapshotError::Format {
                    message: "stale: a newer snapshot was applied".into(),
                });
            }
            build_snapshot(&target, &objects, current, &registry, &limits).map_err(|errors| {
                let first = errors.first().cloned().unwrap_or(SnapshotError::Format {
                    message: "apply failed".into(),
                });
                all = errors;
                first
            })
        });
        (outcome, all)
    })
    .await;
    match result {
        Ok((Ok(snapshot), _)) => {
            lock(&shared.cache).set_current(manifest.objects.iter().map(|o| o.digest));
            shared.ready.send_replace(true);
            tracing::info!(
                epoch = manifest.epoch,
                sequence = manifest.sequence,
                digest = %manifest.digest,
                "snapshot applied"
            );
            Ok(Some(snapshot))
        }
        Ok((Err(first), all)) => {
            let list = if all.is_empty() { vec![first] } else { all };
            Err(list
                .iter()
                .take(MAX_APPLY_ERRORS)
                .map(apply_error)
                .collect())
        }
        Err(_) => Err(vec![apply_error_code(
            "manifest",
            "internal",
            "snapshot build panicked",
        )]),
    }
}
