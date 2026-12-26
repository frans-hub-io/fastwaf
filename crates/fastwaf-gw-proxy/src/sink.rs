//! The gateway snapshot sink on 9444 (contract §3.4, §3.5).
//!
//! It implements `fastwaf.snapshot.v1.SnapshotSink/Sync` itself and is served through
//! `fastwaf_snapshot::serve_peer` as a `PeerExtra` with `SYNC_PATH` allowed for the
//! controller identity, so the wire protocol, mTLS and the controller-SAN check are the
//! existing ones. The stream rules follow the WAF sink (`fastwaf_snapshot::sink`): `Hello`
//! first, epoch floor and step, one stream per controller identity, which ends when the
//! controller's certificate expires, `Offer` with admission by
//! `(epoch, sequence)` and the digest no-op, `Need`, chunks, `Applied`, `Fetch`, `Ping`.
//!
//! Differences:
//!
//! - manifests are gateway manifests ([`Manifest::from_gateway_bytes`], formats `[2]`);
//! - secret objects (`GW_TLS_CERT`, `GW_OIDC_CREDENTIALS`) go to the [`KeyStore`], never into the object cache; they are never
//!   advertised in `HelloAck.cached` and a `Fetch` for one gets an unavailable chunk (GW-18);
//! - the snapshot is built with [`build_gateway_snapshot`] in `spawn_blocking`;
//! - after a swap the listener manager rebinds (never on the apply thread), and its bind
//!   failures are reported in `Applied.errors` with code `bind` while `ok` stays true (the
//!   snapshot is current; the other listeners serve);
//! - when the bind failures change without a new snapshot (a bind retry succeeded, or a stream
//!   opened while a listener is not bound), a stream with no offer pending sends `Applied`
//!   with `ok: true` for the current manifest and the current failures, unasked; the pusher
//!   replaces the pod's warnings with them when the digest is the pod's current one
//!   (contract amendment A16-P). A no-op offer answers with the current failures too;
//! - with a configured [`GatewayIdentity`], a snapshot whose `GW_SETTINGS.gateway` names another
//!   Gateway (namespace, name or uid), or an older generation of this one, is refused with code
//!   `gateway` and the listener keys it brought are dropped (contract amendment A23-C).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastwaf_core::{Digest, SnapshotError};
use fastwaf_gw_model::apply::{ObjectBytes, SecretMap, build_gateway_snapshot};
use fastwaf_gw_model::ir::GwSettingsIr;
use fastwaf_gw_model::{GatewaySnapshot, GatewayStore};
use fastwaf_snapshot::apply::{MAX_APPLY_ERRORS, apply_error, apply_error_code};
use fastwaf_snapshot::cache::ObjectCache;
use fastwaf_snapshot::codec::{
    DEFAULT_CACHE_BYTES, Expect, Push, Reassembler, chunks, compress, unavailable_chunk,
};
use fastwaf_snapshot::proto::controller_message::Msg as In;
use fastwaf_snapshot::proto::data_plane_message::Msg as Out;
use fastwaf_snapshot::proto::snapshot_sink_server::{SnapshotSink, SyncStream};
use fastwaf_snapshot::proto::{
    Applied, ApplyError, ControllerMessage, Current, DataPlaneMessage, HelloAck, Need, Offer, Pong,
};
use fastwaf_snapshot::{
    Admission, MAX_EPOCH_STEP, MAX_OBJECTS, Manifest, ObjectKind,
    SUPPORTED_GATEWAY_MANIFEST_FORMATS,
};
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use tonic::codegen::BoxFuture;
use tonic::{Request, Response, Status, Streaming};

use crate::audit::now_ms;
use crate::conn::lock;
use crate::http::HttpRuntime;
use crate::keystore::KeyStore;
use crate::listeners::clock_reaches;
use crate::metrics::{Metrics, l1};

/// How long a new stream may take to send `Hello`.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(30);
const OUTBOUND_QUEUE: usize = 32;

/// Runs after a successful swap; returns the listener bind failures.
pub type AfterApply =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Vec<ApplyError>> + Send>> + Send + Sync>;

/// The Gateway a proxy serves (`FASTWAF_GATEWAY_NAMESPACE`, `FASTWAF_GATEWAY_NAME`,
/// `FASTWAF_GATEWAY_UID`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GatewayIdentity {
    /// Namespace.
    pub namespace: String,
    /// Name.
    pub name: String,
    /// `metadata.uid`.
    pub uid: String,
}

impl GatewayIdentity {
    /// Refuses `settings` when it names another Gateway, or an older generation than the
    /// snapshot in force.
    pub fn check(
        &self,
        settings: &GwSettingsIr,
        current: Option<&GwSettingsIr>,
    ) -> Result<(), ApplyError> {
        let g = &settings.gateway;
        if g.namespace != self.namespace || g.name != self.name || g.uid != self.uid {
            return Err(apply_error_code(
                "manifest",
                "gateway",
                format!(
                    "the snapshot is for Gateway {}/{} (uid {}); this proxy serves Gateway {}/{} (uid {})",
                    g.namespace, g.name, g.uid, self.namespace, self.name, self.uid
                ),
            ));
        }
        if let Some(c) = current
            && c.gateway.uid == g.uid
            && g.generation < c.gateway.generation
        {
            return Err(apply_error_code(
                "manifest",
                "gateway",
                format!(
                    "the snapshot is for generation {} of the Gateway; generation {} is in force",
                    g.generation, c.gateway.generation
                ),
            ));
        }
        Ok(())
    }
}

/// Sink settings.
#[derive(Clone)]
pub struct GatewaySinkConfig {
    /// `POD_NAME`.
    pub pod_name: String,
    /// `POD_UID`.
    pub pod_uid: String,
    /// Required controller SAN.
    pub controller_san: String,
    /// Object cache budget.
    pub cache_bytes: u64,
    /// Called after each successful swap (the listener manager).
    pub after_apply: Option<AfterApply>,
    /// The current listener bind failures (the listener manager), reported in `Applied`.
    pub warnings: Option<watch::Receiver<Vec<ApplyError>>>,
    /// The Gateway this proxy serves; snapshots of any other Gateway are refused. `None` only in
    /// tests.
    pub gateway: Option<GatewayIdentity>,
    /// Serves the HTTP part of a snapshot; without it a snapshot with an HTTP listener is
    /// refused.
    pub http: Option<Arc<HttpRuntime>>,
}

impl std::fmt::Debug for GatewaySinkConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewaySinkConfig")
            .field("pod_name", &self.pod_name)
            .field("controller_san", &self.controller_san)
            .field("gateway", &self.gateway)
            .finish_non_exhaustive()
    }
}

impl GatewaySinkConfig {
    /// Defaults: 512 MiB object cache, no hook.
    pub fn new(
        pod_name: impl Into<String>,
        pod_uid: impl Into<String>,
        controller_san: impl Into<String>,
    ) -> Self {
        GatewaySinkConfig {
            pod_name: pod_name.into(),
            pod_uid: pod_uid.into(),
            controller_san: controller_san.into(),
            cache_bytes: DEFAULT_CACHE_BYTES,
            after_apply: None,
            warnings: None,
            gateway: None,
            http: None,
        }
    }
}

/// Builds a gateway snapshot and hands its HTTP part to `http`.
pub(crate) fn build(
    manifest: &Manifest,
    objects: &ObjectBytes,
    secrets: &SecretMap,
    current: Option<&GatewaySnapshot>,
    http: Option<&HttpRuntime>,
) -> Result<GatewaySnapshot, Vec<SnapshotError>> {
    let snapshot = build_gateway_snapshot(manifest, objects, secrets, current)?;
    match http {
        Some(http) => http.install(&snapshot, objects)?,
        None if snapshot.waf.is_some() => {
            return Err(vec![SnapshotError::Format {
                message: "this proxy serves no HTTP".into(),
            }]);
        }
        None => {}
    }
    Ok(snapshot)
}

/// Counters for metrics and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GatewaySinkStats {
    /// Streams accepted.
    pub streams: u64,
    /// Streams refused.
    pub refused: u64,
    /// Offers.
    pub offers: u64,
    /// No-op offers.
    pub noops: u64,
    /// Successful applies.
    pub applied_ok: u64,
    /// Failed offers.
    pub applied_error: u64,
    /// Secret objects received (into the key store).
    pub secrets_received: u64,
    /// `Fetch` answers with an unavailable chunk.
    pub fetch_unavailable: u64,
}

#[derive(Default)]
struct Counters {
    streams: AtomicU64,
    refused: AtomicU64,
    offers: AtomicU64,
    noops: AtomicU64,
    applied_ok: AtomicU64,
    applied_error: AtomicU64,
    secrets_received: AtomicU64,
    fetch_unavailable: AtomicU64,
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

struct Shared {
    config: GatewaySinkConfig,
    store: Arc<GatewayStore>,
    keys: Arc<KeyStore>,
    metrics: Arc<Metrics>,
    cache: Mutex<ObjectCache>,
    current_objects: Mutex<HashSet<Digest>>,
    apply_lock: tokio::sync::Mutex<()>,
    streams: Mutex<HashMap<String, (u64, CancellationToken)>>,
    stream_generation: AtomicU64,
    next_stream: AtomicU64,
    max_epoch: Mutex<u64>,
    last_apply_ms: AtomicU64,
    last_confirmed_ms: AtomicU64,
    root: CancellationToken,
    counters: Counters,
}

/// The gateway `SnapshotSink`. Cheap to clone; clones share state.
#[derive(Clone)]
pub struct GatewaySink {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for GatewaySink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewaySink")
            .field("pod", &self.shared.config.pod_name)
            .finish_non_exhaustive()
    }
}

impl GatewaySink {
    /// A sink over `store` and `keys`.
    pub fn new(
        config: GatewaySinkConfig,
        store: Arc<GatewayStore>,
        keys: Arc<KeyStore>,
        metrics: Arc<Metrics>,
    ) -> Self {
        let max_epoch = store.load().map_or(0, |s| s.manifest.epoch);
        GatewaySink {
            shared: Arc::new(Shared {
                cache: Mutex::new(ObjectCache::new(config.cache_bytes)),
                current_objects: Mutex::new(HashSet::new()),
                config,
                store,
                keys,
                metrics,
                apply_lock: tokio::sync::Mutex::new(()),
                streams: Mutex::new(HashMap::new()),
                stream_generation: AtomicU64::new(0),
                next_stream: AtomicU64::new(1),
                max_epoch: Mutex::new(max_epoch),
                last_apply_ms: AtomicU64::new(0),
                last_confirmed_ms: AtomicU64::new(0),
                root: CancellationToken::new(),
                counters: Counters::default(),
            }),
        }
    }

    /// Counters.
    pub fn stats(&self) -> GatewaySinkStats {
        let c = &self.shared.counters;
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        GatewaySinkStats {
            streams: g(&c.streams),
            refused: g(&c.refused),
            offers: g(&c.offers),
            noops: g(&c.noops),
            applied_ok: g(&c.applied_ok),
            applied_error: g(&c.applied_error),
            secrets_received: g(&c.secrets_received),
            fetch_unavailable: g(&c.fetch_unavailable),
        }
    }

    /// Bytes and objects in the object cache.
    pub fn cache_usage(&self) -> (u64, usize) {
        let cache = lock(&self.shared.cache);
        (cache.used(), cache.len())
    }

    /// Digests in the object cache (what `HelloAck.cached` advertises).
    pub fn cached(&self) -> Vec<Digest> {
        lock(&self.shared.cache).advertised()
    }

    /// Open `Sync` streams.
    pub fn open_streams(&self) -> usize {
        lock(&self.shared.streams).len()
    }

    /// Unix milliseconds of the last successful apply (0 before).
    pub fn last_apply_ms(&self) -> u64 {
        self.shared.last_apply_ms.load(Ordering::Acquire)
    }

    /// Unix milliseconds at which a controller last confirmed that the current snapshot is its
    /// latest one (0 before the first apply): a successful apply, a no-op offer of the current
    /// digest, or a ping on a stream whose last offer was applied. `fastwaf_gw_snapshot_age_seconds`
    /// counts from here, so it grows only while no controller stream confirms the snapshot
    /// (GW-22), not while the configuration simply does not change.
    pub fn last_confirmed_ms(&self) -> u64 {
        self.shared.last_confirmed_ms.load(Ordering::Acquire)
    }

    /// Ends every stream and refuses new ones (shutdown).
    pub fn close_all(&self) {
        self.shared.root.cancel();
    }

    /// Ends every open stream (the controller CA changed); new streams are accepted.
    pub fn close_streams(&self) -> usize {
        let slots: Vec<_> = {
            let mut s = lock(&self.shared.streams);
            self.shared.stream_generation.fetch_add(1, Ordering::SeqCst);
            s.drain().map(|(_, v)| v).collect()
        };
        for (_, t) in &slots {
            t.cancel();
        }
        slots.len()
    }
}

/// The controller's identity and the end of its certificate, in unix seconds.
fn authorize<T>(request: &Request<T>, expected: &str) -> Result<(String, Option<i64>), Status> {
    let certs = request
        .peer_certs()
        .ok_or_else(|| Status::unauthenticated("a client certificate is required"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| Status::unauthenticated("a client certificate is required"))?;
    if fastwaf_snapshot::tls::san_matches(leaf.as_ref(), expected) {
        Ok((
            expected.to_ascii_lowercase(),
            fastwaf_snapshot::tls::not_after(leaf.as_ref()),
        ))
    } else {
        Err(Status::permission_denied(
            "client certificate does not carry the controller SAN",
        ))
    }
}

fn hello_ack(shared: &Shared) -> HelloAck {
    HelloAck {
        pod_name: shared.config.pod_name.clone(),
        pod_uid: shared.config.pod_uid.clone(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        edition: "community".to_owned(),
        plugins: Vec::new(),
        formats: SUPPORTED_GATEWAY_MANIFEST_FORMATS.to_vec(),
        current: shared.store.load().map(|s| Current {
            epoch: s.manifest.epoch,
            sequence: s.manifest.sequence,
            digest: s.manifest.digest.to_string(),
        }),
        cached: lock(&shared.cache)
            .advertised()
            .into_iter()
            .map(|d| d.to_string())
            .collect(),
    }
}

impl SnapshotSink for GatewaySink {
    fn sync(
        &self,
        request: Request<Streaming<ControllerMessage>>,
    ) -> BoxFuture<Response<SyncStream>, Status> {
        let shared = Arc::clone(&self.shared);
        Box::pin(async move {
            let refused = |s: Status| {
                bump(&shared.counters.refused);
                s
            };
            if shared.root.is_cancelled() {
                return Err(refused(Status::unavailable("proxy shutting down")));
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
                    "the client CA changed; reconnect",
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
                    return Err(refused(Status::failed_precondition(format!(
                        "epoch {} is more than {MAX_EPOCH_STEP} above epoch {floor}",
                        hello.epoch
                    ))));
                }
                *max = hello.epoch;
            }
            let id = shared.next_stream.fetch_add(1, Ordering::Relaxed);
            let token = shared.root.child_token();
            if let Some((_, old)) = streams.insert(identity.clone(), (id, token.clone())) {
                old.cancel();
            }
            drop(streams);
            bump(&shared.counters.streams);
            let (tx, rx) = mpsc::channel(OUTBOUND_QUEUE);
            let _ = tx.try_send(Ok(DataPlaneMessage::new(Out::HelloAck(hello_ack(&shared)))));
            let mut warnings = shared.config.warnings.clone();
            if let Some(w) = warnings.as_mut() {
                w.mark_changed();
            }
            let stream = Stream {
                warnings,
                sent_warnings: Vec::new(),
                shared: Arc::clone(&shared),
                epoch: hello.epoch,
                tx,
                pending: None,
                in_sync: false,
                reassembler: Reassembler::new(),
            };
            tokio::spawn(stream.run(inbound, token, identity, id, expires));
            Ok(Response::new(
                Box::pin(ReceiverStream::new(rx)) as SyncStream
            ))
        })
    }
}

struct Pending {
    manifest: Manifest,
    objects: ObjectBytes,
    secrets: HashMap<Digest, ObjectKind>,
    pinned: HashSet<Digest>,
}

struct Stream {
    shared: Arc<Shared>,
    epoch: u64,
    tx: mpsc::Sender<Result<DataPlaneMessage, Status>>,
    pending: Option<Pending>,
    /// The stream's last offer was applied (or was a no-op) and nothing is pending.
    in_sync: bool,
    reassembler: Reassembler,
    warnings: Option<watch::Receiver<Vec<ApplyError>>>,
    /// The bind failures this stream last reported in an `Applied`.
    sent_warnings: Vec<ApplyError>,
}

enum Event {
    Message(Result<Option<ControllerMessage>, Status>),
    Warnings,
}

async fn warnings_changed(rx: &mut Option<watch::Receiver<Vec<ApplyError>>>) {
    if let Some(r) = rx
        && r.changed().await.is_ok()
    {
        return;
    }
    std::future::pending::<()>().await;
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

impl Stream {
    async fn run(
        mut self,
        mut inbound: Streaming<ControllerMessage>,
        token: CancellationToken,
        identity: String,
        id: u64,
        expires: Option<i64>,
    ) {
        let expiry = async {
            match expires {
                Some(t) => clock_reaches(t.max(0).unsigned_abs().saturating_mul(1000)).await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(expiry);
        let end = loop {
            let event = tokio::select! {
                () = token.cancelled() => {
                    break Some(if self.shared.root.is_cancelled() {
                        Status::unavailable("proxy shutting down")
                    } else {
                        Status::aborted("replaced by a newer stream, or the client CA changed")
                    });
                }
                () = &mut expiry => {
                    break Some(Status::unauthenticated("the controller's certificate expired"));
                }
                m = inbound.message() => Event::Message(m),
                () = warnings_changed(&mut self.warnings) => Event::Warnings,
            };
            let message = match event {
                Event::Warnings => {
                    if let Flow::End(status) = self.report_warnings().await {
                        break status;
                    }
                    continue;
                }
                Event::Message(m) => m,
            };
            let message = match message {
                Ok(Some(m)) => m,
                Ok(None) | Err(_) => break None,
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
        if streams.get(&identity).is_some_and(|(s, _)| *s == id) {
            streams.remove(&identity);
        }
    }

    /// The current bind failures.
    fn current_warnings(&self) -> Vec<ApplyError> {
        self.warnings
            .as_ref()
            .map(|r| r.borrow().clone())
            .unwrap_or_default()
    }

    /// Sends `Applied` with `ok: true` for the current manifest when the bind failures differ
    /// from the ones this stream last reported and no offer is pending.
    async fn report_warnings(&mut self) -> Flow {
        if self.pending.is_some() {
            return Flow::Continue;
        }
        let Some(snapshot) = self.shared.store.load() else {
            return Flow::Continue;
        };
        let now = self.current_warnings();
        if now == self.sent_warnings {
            return Flow::Continue;
        }
        self.sent_warnings.clone_from(&now);
        self.send(applied(Some(&snapshot.manifest), true, now))
            .await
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
                    return Flow::Continue;
                };
                match self.reassembler.push(chunk) {
                    Ok(Push::Partial) => Flow::Continue,
                    Ok(Push::Complete(digest, bytes)) => {
                        if let Some(kind) = pending.secrets.get(&digest).copied() {
                            bump(&self.shared.counters.secrets_received);
                            if let Err(e) = self.shared.keys.insert_object(kind, digest, bytes) {
                                return self.fail(vec![apply_error(&e)]).await;
                            }
                        } else {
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
                            if digest == pending.manifest.settings
                                && let Err(e) = self
                                    .shared
                                    .check_gateway(&pending.manifest, &pending.objects)
                            {
                                self.shared.keys.discard_uncommitted();
                                return self.fail(vec![e]).await;
                            }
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
                    let bytes = if self.shared.keys.contains(&digest) {
                        None
                    } else {
                        lock(&self.shared.cache).get(&digest)
                    };
                    let flow = match bytes {
                        None => {
                            bump(&self.shared.counters.fetch_unavailable);
                            self.send(Out::Chunk(unavailable_chunk(&digest))).await
                        }
                        Some(bytes) => {
                            let Ok(compressed) =
                                tokio::task::spawn_blocking(move || compress(&bytes)).await
                            else {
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
                if self.in_sync
                    && self.pending.is_none()
                    && self.shared.last_apply_ms.load(Ordering::Acquire) > 0
                {
                    self.shared.confirm();
                }
                self.send(Out::Pong(Pong::default())).await
            }
            Some(In::Hello(_)) => Flow::End(Some(Status::invalid_argument("Hello sent twice"))),
            None => Flow::End(Some(Status::invalid_argument("empty message"))),
        }
    }

    async fn fail(&mut self, errors: Vec<ApplyError>) -> Flow {
        self.in_sync = false;
        bump(&self.shared.counters.applied_error);
        self.shared
            .metrics
            .apply
            .get_or_create(&l1("result", "error"))
            .inc();
        self.reassembler.clear();
        let pending = self.pending.take();
        self.send(applied(
            pending.as_ref().map(|p| &p.manifest),
            false,
            errors,
        ))
        .await
    }

    async fn offer(&mut self, offer: Offer) -> Flow {
        bump(&self.shared.counters.offers);
        self.reassembler.clear();
        self.pending = None;
        self.in_sync = false;
        let manifest = match Manifest::from_gateway_bytes(&offer.manifest_json) {
            Ok(m) => m,
            Err(e) => return self.fail(vec![apply_error(&e)]).await,
        };
        if *lock(&self.shared.max_epoch) > self.epoch {
            return Flow::End(Some(Status::failed_precondition(
                "a newer controller epoch has connected",
            )));
        }
        let stale = |manifest: Manifest, message: String| {
            Pending {
                manifest,
                objects: HashMap::new(),
                secrets: HashMap::new(),
                pinned: HashSet::new(),
            }
            .with_error(message)
        };
        if manifest.epoch != self.epoch {
            let (p, e) = stale(
                manifest,
                format!(
                    "manifest epoch differs from the stream epoch {}",
                    self.epoch
                ),
            );
            self.pending = Some(p);
            return self.fail(vec![e]).await;
        }
        match self.shared.store.admission(&manifest) {
            Admission::NoOp => {
                self.in_sync = true;
                self.shared.confirm();
                bump(&self.shared.counters.noops);
                self.shared
                    .metrics
                    .apply
                    .get_or_create(&l1("result", "noop"))
                    .inc();
                if let Flow::End(s) = self.send(Out::Need(Need::default())).await {
                    return Flow::End(s);
                }
                let warnings = self.current_warnings();
                self.sent_warnings.clone_from(&warnings);
                return self.send(applied(Some(&manifest), true, warnings)).await;
            }
            Admission::Stale => {
                let (p, e) = stale(manifest, "not newer than the current snapshot".into());
                self.pending = Some(p);
                return self.fail(vec![e]).await;
            }
            Admission::Apply => {}
        }
        let mut objects = HashMap::new();
        let mut secrets = HashMap::new();
        let mut need = Vec::new();
        {
            let cache = lock(&self.shared.cache);
            for o in &manifest.objects {
                if o.kind.is_secret() {
                    secrets.insert(o.digest, o.kind);
                    if !self.shared.keys.contains(&o.digest) {
                        need.push(o.digest);
                        self.reassembler.expect(o.digest, Expect::Exact(o.size));
                    }
                    continue;
                }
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
        let pinned = manifest
            .objects
            .iter()
            .filter(|o| !o.kind.is_secret())
            .map(|o| o.digest)
            .collect();
        if let Err(e) = self.shared.check_gateway(&manifest, &objects) {
            self.reassembler.clear();
            self.pending = Some(Pending {
                manifest,
                objects: HashMap::new(),
                secrets: HashMap::new(),
                pinned: HashSet::new(),
            });
            return self.fail(vec![e]).await;
        }
        self.pending = Some(Pending {
            manifest,
            objects,
            secrets,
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
        let outcome = apply_pending(Arc::clone(&self.shared), pending).await;
        match outcome {
            Ok(bind_errors) => {
                self.in_sync = true;
                bump(&self.shared.counters.applied_ok);
                self.shared
                    .metrics
                    .apply
                    .get_or_create(&l1("result", "ok"))
                    .inc();
                self.sent_warnings.clone_from(&bind_errors);
                self.send(applied(Some(&manifest), true, bind_errors)).await
            }
            Err(errors) => {
                tracing::warn!(digest = %manifest.digest, errors = errors.len(), "gateway snapshot apply failed; keeping the last good snapshot");
                bump(&self.shared.counters.applied_error);
                self.shared
                    .metrics
                    .apply
                    .get_or_create(&l1("result", "error"))
                    .inc();
                self.send(applied(Some(&manifest), false, errors)).await
            }
        }
    }
}

impl Shared {
    fn confirm(&self) {
        self.last_confirmed_ms.store(now_ms(), Ordering::Release);
    }

    /// Checks the Gateway identity of a pending snapshot once its `GW_SETTINGS` object is
    /// present. `Ok` when no identity is configured or the object has not arrived yet.
    fn check_gateway(&self, manifest: &Manifest, objects: &ObjectBytes) -> Result<(), ApplyError> {
        let Some(expected) = &self.config.gateway else {
            return Ok(());
        };
        let Some(bytes) = objects.get(&manifest.settings) else {
            return Ok(());
        };
        let settings: GwSettingsIr = serde_json::from_slice(bytes).map_err(|e| {
            apply_error_code(
                manifest.settings.to_string(),
                "decode",
                format!("GW_SETTINGS does not decode: {e}"),
            )
        })?;
        let current = self.store.load();
        expected.check(&settings, current.as_deref().map(|s| &*s.settings))
    }
}

impl Pending {
    fn with_error(self, message: String) -> (Self, ApplyError) {
        (self, apply_error_code("manifest", "stale", message))
    }
}

/// Keeps only the objects of the current and the previous manifest in the object cache. The
/// shared cache evicts only when its byte budget (512 MiB) is full, and gateway objects are
/// superseded all the time (every certificate rotation, route or endpoint change makes new
/// ones), so without this the superseded objects would stay for the life of the pod. A
/// controller that offers an older object again sends it again. Objects of an offer still being
/// transferred are safe: the pending offer holds its own copies.
fn keep_two_manifests(
    cache: &mut ObjectCache,
    previous: &HashSet<Digest>,
    current: &HashSet<Digest>,
) {
    let keep: Vec<(Digest, Arc<[u8]>)> = previous
        .union(current)
        .filter_map(|d| cache.get(d).map(|b| (*d, b)))
        .collect();
    if keep.len() == cache.len() {
        return;
    }
    let mut fresh = ObjectCache::new(cache.budget());
    let none = HashSet::new();
    for (d, bytes) in keep {
        let _ = fresh.insert(d, bytes, &none);
    }
    fresh.set_current(previous.iter().copied());
    fresh.set_current(current.iter().copied());
    *cache = fresh;
}

async fn apply_pending(
    shared: Arc<Shared>,
    pending: Pending,
) -> Result<Vec<ApplyError>, Vec<ApplyError>> {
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
        Admission::NoOp => return Ok(Vec::new()),
        Admission::Stale => {
            return Err(vec![apply_error_code(
                "manifest",
                "stale",
                "a newer snapshot was applied",
            )]);
        }
    }
    if let Err(e) = shared.check_gateway(&manifest, &pending.objects) {
        shared.keys.discard_uncommitted();
        return Err(vec![e]);
    }
    let secrets = shared.keys.secrets_for(&manifest);
    let store = Arc::clone(&shared.store);
    let objects = pending.objects;
    let target = manifest.clone();
    let http = shared.config.http.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut all = Vec::new();
        let outcome = store.apply(|current| {
            build(&target, &objects, &secrets, current, http.as_deref()).map_err(|errors| {
                let first =
                    errors
                        .first()
                        .cloned()
                        .unwrap_or(fastwaf_core::SnapshotError::Format {
                            message: "apply failed".into(),
                        });
                all = errors;
                first
            })
        });
        (outcome.map(|_| ()), all)
    })
    .await;
    match result {
        Ok((Ok(()), _)) => {
            let current: HashSet<Digest> = manifest
                .objects
                .iter()
                .filter(|o| !o.kind.is_secret())
                .map(|o| o.digest)
                .collect();
            {
                let mut cache = lock(&shared.cache);
                cache.set_current(current.iter().copied());
                let previous =
                    std::mem::replace(&mut *lock(&shared.current_objects), current.clone());
                keep_two_manifests(&mut cache, &previous, &current);
            }
            shared.keys.commit(&manifest);
            shared.last_apply_ms.store(now_ms(), Ordering::Release);
            shared.confirm();
            tracing::info!(epoch = manifest.epoch, sequence = manifest.sequence, digest = %manifest.digest, "gateway snapshot applied");
            let hook = shared.config.after_apply.clone();
            drop(_guard);
            Ok(match hook {
                Some(f) => f().await,
                None => Vec::new(),
            })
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
