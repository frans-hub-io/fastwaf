//! Controller side of `SnapshotSink.Sync` (contract §5.2, §5.4, §5.5): one stream per
//! data-plane pod, the latest published snapshot pushed to each, per-pod applied state for the
//! `Programmed` condition, reconnect with exponential backoff, and recovery by `Fetch`.
//!
//! The caller (the leader's reconcile loop) owns Pod discovery: it passes the current pod
//! endpoints to [`SnapshotPusher::set_pods`] and the latest snapshot to
//! [`SnapshotPusher::publish`]. Each pod task connects with [`ClientTls`], sends `Hello`, reads
//! `HelloAck`, and offers the published manifest whenever the pod's current digest differs
//! from it; it answers `Need` with gzip chunks of the requested objects and records `Applied`.
//! A manifest a pod failed to apply is not offered to it again on the same stream; a new
//! publish or a reconnect retries.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use fastwaf_core::{Digest, SnapshotError};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;

use crate::codec::{Expect, MAX_MESSAGE_BYTES, Push, Reassembler, chunks, compress};
use crate::manifest::{MAX_OBJECT_BYTES, Manifest, SUPPORTED_MANIFEST_FORMATS};
use crate::proto::controller_message::Msg as Out;
use crate::proto::data_plane_message::Msg as In;
use crate::proto::snapshot_sink_client::SnapshotSinkClient;
use crate::proto::{
    ApplyError, ClientIpObservation, ControllerMessage, DataPlaneMessage, Fetch, Hello, HelloAck,
    Offer, Ping,
};
use crate::tls::ClientTls;

/// Pusher settings.
#[derive(Clone, Debug)]
pub struct PusherConfig {
    /// Leader epoch (Lease `leaseTransitions` at acquisition).
    pub epoch: u64,
    /// Controller version.
    pub controller_version: String,
    /// Formats this controller writes.
    pub formats: Vec<u32>,
    /// Ping interval (15 s).
    pub ping_interval: Duration,
    /// First reconnect delay.
    pub backoff_initial: Duration,
    /// Largest reconnect delay.
    pub backoff_max: Duration,
    /// How long to wait for `HelloAck` and `Need`.
    pub response_timeout: Duration,
    /// How long to wait for `Applied` after the last object was sent.
    pub apply_timeout: Duration,
    /// How long one pod may take to answer a `Fetch`.
    pub fetch_timeout: Duration,
}

impl PusherConfig {
    /// Defaults for an epoch.
    pub fn new(epoch: u64) -> Self {
        PusherConfig {
            epoch,
            controller_version: env!("CARGO_PKG_VERSION").to_owned(),
            formats: SUPPORTED_MANIFEST_FORMATS.to_vec(),
            ping_interval: Duration::from_secs(15),
            backoff_initial: Duration::from_millis(200),
            backoff_max: Duration::from_secs(30),
            response_timeout: Duration::from_secs(30),
            apply_timeout: Duration::from_secs(600),
            fetch_timeout: Duration::from_secs(60),
        }
    }
}

/// A data-plane pod to keep a stream with.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PodEndpoint {
    /// Key (pod name or uid), unique per pod.
    pub name: String,
    /// Pod IP and snapshot port (9444).
    pub addr: SocketAddr,
}

/// Why a snapshot cannot be published.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    /// The manifest does not verify.
    #[error("invalid manifest: {0}")]
    Manifest(#[from] SnapshotError),
    /// Objects listed in the manifest are not in the object map (recover them with
    /// [`SnapshotPusher::fetch`], or report `EnterpriseStateLost`).
    #[error("{} objects missing", .0.len())]
    Missing(Vec<Digest>),
    /// Object bytes do not match their digest or size.
    #[error("object {0} does not match its digest or size")]
    Mismatch(Digest),
}

/// What a pod said in `HelloAck`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PodInfo {
    /// Pod name.
    pub pod_name: String,
    /// Pod uid.
    pub pod_uid: String,
    /// Data-plane version.
    pub version: String,
    /// Edition.
    pub edition: String,
    /// Plugin ids.
    pub plugins: Vec<String>,
    /// Formats the pod reads.
    pub formats: Vec<u32>,
    /// Cached object digests.
    pub cached: HashSet<Digest>,
}

/// A failed apply on a pod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyFailure {
    /// Manifest digest that failed (`None` when the pod could not read it).
    pub manifest: Option<Digest>,
    /// Errors the pod reported.
    pub errors: Vec<ApplyError>,
}

/// Observable state of one pod.
#[derive(Clone, Debug, Default)]
pub struct PodStatus {
    /// Endpoint key.
    pub name: String,
    /// Stream open (after `HelloAck`).
    pub connected: bool,
    /// Last `HelloAck`.
    pub info: Option<PodInfo>,
    /// Manifest the pod currently serves, as far as this controller knows.
    pub current: Option<(u64, u64, Digest)>,
    /// Objects of `current`, when this controller published it.
    pub objects: HashSet<Digest>,
    /// Last failed apply, cleared by a successful one.
    pub failure: Option<ApplyFailure>,
    /// Errors that came with the last successful apply (gateway pods: listeners not bound).
    pub warnings: Vec<ApplyError>,
    /// Last connection or protocol error.
    pub last_error: Option<String>,
    /// Successful `HelloAck`s.
    pub connects: u64,
    /// Offers sent.
    pub offers: u64,
    /// Objects sent in answer to `Need`.
    pub objects_sent: u64,
    /// Digests the pod asked for in its last `Need`.
    pub last_need: Vec<Digest>,
    /// Client-address observations of the pod's last `Pong` (its observation window), with
    /// the time they arrived (readers ignore old ones: the pod answers a `Ping` every
    /// [`PusherConfig::ping_interval`]).
    pub client_ip: Option<(Instant, Vec<ClientIpObservation>)>,
}

/// `Programmed` for one policy contribution (§5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Programmed {
    /// Every pod applied a manifest containing the contribution.
    Programmed,
    /// Some pods have not applied it yet.
    Pending {
        /// Pods without it.
        pods: Vec<String>,
    },
    /// Pods whose last apply failed (`ApplyFailed`).
    ApplyFailed {
        /// Number of failed pods.
        count: usize,
        /// Code of the first error of the first failed pod.
        first_error: String,
    },
    /// No data-plane pod (`NoDataPlane`).
    NoDataPlane,
}

/// The published snapshot as the pod tasks see it.
struct Published {
    manifest: Manifest,
    manifest_json: Vec<u8>,
    compressed: HashMap<Digest, Arc<Vec<u8>>>,
    objects: HashSet<Digest>,
}

type FetchReply = oneshot::Sender<HashMap<Digest, Arc<[u8]>>>;

enum Command {
    Fetch(Vec<Digest>, FetchReply),
}

struct PodHandle {
    addr: SocketAddr,
    commands: mpsc::Sender<Command>,
    task: JoinHandle<()>,
    status: Arc<Mutex<PodStatus>>,
}

struct Inner {
    config: PusherConfig,
    tls: ClientTls,
    desired: watch::Sender<Option<Arc<Published>>>,
    pods: Mutex<HashMap<String, PodHandle>>,
    stop: CancellationToken,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Pushes snapshots to data-plane pods. Dropping it stops every pod task.
pub struct SnapshotPusher {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for SnapshotPusher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotPusher")
            .field("epoch", &self.inner.config.epoch)
            .finish_non_exhaustive()
    }
}

impl Drop for SnapshotPusher {
    fn drop(&mut self) {
        self.inner.stop.cancel();
        for (_, pod) in lock(&self.inner.pods).drain() {
            pod.task.abort();
        }
    }
}

impl SnapshotPusher {
    /// A pusher without pods or snapshot.
    pub fn new(config: PusherConfig, tls: ClientTls) -> Self {
        let (desired, _) = watch::channel(None);
        SnapshotPusher {
            inner: Arc::new(Inner {
                config,
                tls,
                desired,
                pods: Mutex::new(HashMap::new()),
                stop: CancellationToken::new(),
            }),
        }
    }

    /// The configured epoch.
    pub fn epoch(&self) -> u64 {
        self.inner.config.epoch
    }

    /// Replaces the pod set: new pods get a stream, removed pods are disconnected, a pod whose
    /// address changed is reconnected.
    pub fn set_pods(&self, pods: impl IntoIterator<Item = PodEndpoint>) {
        let wanted: HashMap<String, SocketAddr> =
            pods.into_iter().map(|p| (p.name, p.addr)).collect();
        let mut current = lock(&self.inner.pods);
        current.retain(|name, handle| {
            let keep = wanted.get(name) == Some(&handle.addr);
            if !keep {
                handle.task.abort();
            }
            keep
        });
        for (name, addr) in wanted {
            if current.contains_key(&name) {
                continue;
            }
            let status = Arc::new(Mutex::new(PodStatus {
                name: name.clone(),
                ..PodStatus::default()
            }));
            let (commands, rx) = mpsc::channel(8);
            let task = tokio::spawn(pod_task(
                Arc::clone(&self.inner),
                addr,
                Arc::clone(&status),
                rx,
            ));
            current.insert(
                name,
                PodHandle {
                    addr,
                    commands,
                    task,
                    status,
                },
            );
        }
    }

    /// Publishes a snapshot: every object of the manifest must be in `objects` (uncompressed
    /// canonical bytes) with the listed digest and size. Compression runs on a blocking
    /// thread; objects already compressed for the previous publish are reused.
    pub async fn publish(
        &self,
        manifest: Manifest,
        objects: &HashMap<Digest, Arc<[u8]>>,
    ) -> Result<(), PublishError> {
        manifest.verify_any()?;
        let missing: Vec<Digest> = manifest
            .objects
            .iter()
            .filter(|o| !objects.contains_key(&o.digest))
            .map(|o| o.digest)
            .collect();
        if !missing.is_empty() {
            return Err(PublishError::Missing(missing));
        }
        let previous = self.inner.desired.borrow().clone();
        let mut compressed = HashMap::new();
        let mut todo = Vec::new();
        for o in &manifest.objects {
            let bytes = objects
                .get(&o.digest)
                .cloned()
                .unwrap_or_else(|| Arc::from(&[][..]));
            if bytes.len() as u64 != o.size {
                return Err(PublishError::Mismatch(o.digest));
            }
            match previous.as_ref().and_then(|p| p.compressed.get(&o.digest)) {
                Some(z) => {
                    compressed.insert(o.digest, Arc::clone(z));
                }
                None => todo.push((o.digest, bytes)),
            }
        }
        let fresh = tokio::task::spawn_blocking(move || {
            todo.into_iter()
                .map(|(d, bytes)| {
                    if Digest::sha256(&bytes) == d {
                        Ok((d, Arc::new(compress(&bytes))))
                    } else {
                        Err(PublishError::Mismatch(d))
                    }
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .await
        .map_err(|_| {
            PublishError::Manifest(SnapshotError::Format {
                message: "compression task failed".into(),
            })
        })??;
        compressed.extend(fresh);
        let manifest_json = manifest
            .to_canonical_bytes()
            .map_err(|e| SnapshotError::Decode {
                object: "manifest".into(),
                message: e.to_string(),
            })?;
        let objects = manifest.objects.iter().map(|o| o.digest).collect();
        self.inner.desired.send_replace(Some(Arc::new(Published {
            manifest,
            manifest_json,
            compressed,
            objects,
        })));
        Ok(())
    }

    /// The published manifest.
    pub fn published(&self) -> Option<Manifest> {
        self.inner
            .desired
            .borrow()
            .as_ref()
            .map(|p| p.manifest.clone())
    }

    /// Status of every configured pod, sorted by name.
    pub fn pods(&self) -> Vec<PodStatus> {
        let mut out: Vec<PodStatus> = lock(&self.inner.pods)
            .values()
            .map(|p| lock(&p.status).clone())
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// `Programmed` for a policy contribution: the `POLICY` object digest that carries it
    /// (§5.4). Every configured pod counts; the caller configures the pods that are Ready or
    /// have a stream.
    pub fn status(&self, contribution: &Digest) -> Programmed {
        let pods = self.pods();
        if pods.is_empty() {
            return Programmed::NoDataPlane;
        }
        let failed: Vec<&PodStatus> = pods.iter().filter(|p| p.failure.is_some()).collect();
        if let Some(first) = failed.first() {
            let first_error = first
                .failure
                .as_ref()
                .and_then(|f| f.errors.first())
                .map(|e| e.code.clone())
                .unwrap_or_default();
            return Programmed::ApplyFailed {
                count: failed.len(),
                first_error,
            };
        }
        let pending: Vec<String> = pods
            .iter()
            .filter(|p| !p.objects.contains(contribution))
            .map(|p| p.name.clone())
            .collect();
        if pending.is_empty() {
            Programmed::Programmed
        } else {
            Programmed::Pending { pods: pending }
        }
    }

    /// True when [`SnapshotPusher::status`] is `Programmed`.
    pub fn programmed(&self, contribution: &Digest) -> bool {
        self.status(contribution) == Programmed::Programmed
    }

    /// Recovers objects from pods that report them in `HelloAck.cached` (§5.5). Returns the
    /// objects found (verified); the rest is lost unless rebuilt.
    pub async fn fetch(&self, digests: &[Digest]) -> HashMap<Digest, Arc<[u8]>> {
        let mut remaining: HashSet<Digest> = digests.iter().copied().collect();
        let mut found = HashMap::new();
        let candidates: Vec<(mpsc::Sender<Command>, HashSet<Digest>)> = lock(&self.inner.pods)
            .values()
            .filter_map(|p| {
                let s = lock(&p.status);
                let cached = s.info.as_ref()?.cached.clone();
                s.connected.then(|| (p.commands.clone(), cached))
            })
            .collect();
        for (commands, cached) in candidates {
            let ask: Vec<Digest> = remaining.intersection(&cached).copied().collect();
            if ask.is_empty() {
                continue;
            }
            let (reply, rx) = oneshot::channel();
            if commands.send(Command::Fetch(ask, reply)).await.is_err() {
                continue;
            }
            if let Ok(Ok(got)) = tokio::time::timeout(self.inner.config.fetch_timeout, rx).await {
                for (d, bytes) in got {
                    remaining.remove(&d);
                    found.insert(d, bytes);
                }
            }
            if remaining.is_empty() {
                break;
            }
        }
        found
    }
}

#[derive(Debug)]
enum SessionEnd {
    Closed,
    Error(String),
}

async fn pod_task(
    inner: Arc<Inner>,
    addr: SocketAddr,
    status: Arc<Mutex<PodStatus>>,
    mut commands: mpsc::Receiver<Command>,
) {
    let mut backoff = inner.config.backoff_initial;
    loop {
        if inner.stop.is_cancelled() {
            return;
        }
        let end = session(&inner, addr, &status, &mut commands).await;
        let reached_ack = {
            let mut s = lock(&status);
            let reached = s.connected;
            s.connected = false;
            if let SessionEnd::Error(e) = &end {
                s.last_error = Some(e.clone());
            }
            reached
        };
        if let SessionEnd::Error(e) = &end {
            tracing::debug!(%addr, error = %e, "snapshot stream ended");
        }
        if reached_ack {
            backoff = inner.config.backoff_initial;
        }
        tokio::select! {
            () = inner.stop.cancelled() => return,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(inner.config.backoff_max);
    }
}

struct InFlight {
    published: Arc<Published>,
    awaiting_need: bool,
    since: Instant,
}

struct FetchJob {
    reassembler: Reassembler,
    found: HashMap<Digest, Arc<[u8]>>,
    reply: FetchReply,
    since: Instant,
}

fn err(message: impl Into<String>) -> SessionEnd {
    SessionEnd::Error(message.into())
}

async fn session(
    inner: &Arc<Inner>,
    addr: SocketAddr,
    status: &Arc<Mutex<PodStatus>>,
    commands: &mut mpsc::Receiver<Command>,
) -> SessionEnd {
    let config = &inner.config;
    let endpoint = match inner.tls.endpoint(addr) {
        Ok(e) => e,
        Err(e) => return err(e.to_string()),
    };
    let channel = match endpoint.connect().await {
        Ok(c) => c,
        Err(e) => return err(format!("connect: {e}")),
    };
    let mut client = SnapshotSinkClient::new(channel)
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    let (tx, rx) = mpsc::channel::<ControllerMessage>(16);
    let hello = Hello {
        epoch: config.epoch,
        controller_version: config.controller_version.clone(),
        formats: config.formats.clone(),
    };
    if tx
        .send(ControllerMessage::new(Out::Hello(hello)))
        .await
        .is_err()
    {
        return err("stream closed");
    }
    let response = match tokio::time::timeout(
        config.response_timeout,
        client.sync(ReceiverStream::new(rx)),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(status)) => {
            return SessionEnd::Error(format!("{:?}: {}", status.code(), status.message()));
        }
        Err(_) => return err("no response headers"),
    };
    let mut inbound = response.into_inner();
    let ack = match tokio::time::timeout(config.response_timeout, inbound.message()).await {
        Ok(Ok(Some(DataPlaneMessage {
            msg: Some(In::HelloAck(ack)),
        }))) => ack,
        Ok(Err(status)) => {
            return SessionEnd::Error(format!("{:?}: {}", status.code(), status.message()));
        }
        Ok(Ok(_)) => return err("expected HelloAck"),
        Err(_) => return err("no HelloAck"),
    };
    let common = config
        .formats
        .iter()
        .filter(|f| ack.formats.contains(f))
        .max()
        .copied();
    let mut pod_current = ack
        .current
        .as_ref()
        .and_then(|c| c.digest.parse::<Digest>().ok());
    {
        let mut s = lock(status);
        record_hello(&mut s, &ack);
        s.connected = true;
        s.connects += 1;
        s.last_error = None;
        let desired = inner.desired.borrow().clone();
        let known = s.current.as_ref().map(|c| c.2);
        match (desired.as_ref(), pod_current) {
            (Some(p), Some(cur)) if p.manifest.digest == cur => s.objects = p.objects.clone(),
            (_, Some(cur)) if known == Some(cur) => {}
            _ => s.objects.clear(),
        }
        s.current = ack
            .current
            .as_ref()
            .zip(pod_current)
            .map(|(c, d)| (c.epoch, c.sequence, d));
    }
    let Some(common) = common else {
        return err(format!("no common format: pod reads {:?}", ack.formats));
    };

    let mut desired_rx = inner.desired.subscribe();
    let mut in_flight: Option<InFlight> = None;
    let mut failed_digest: Option<Digest> = None;
    let mut fetch: Option<FetchJob> = None;
    let mut queued: Vec<(Vec<Digest>, FetchReply)> = Vec::new();
    let mut ping = tokio::time::interval(config.ping_interval);
    ping.tick().await;
    let mut last_rx = Instant::now();

    loop {
        if in_flight.is_none() {
            let desired = desired_rx.borrow_and_update().clone();
            if let Some(p) = desired
                && pod_current != Some(p.manifest.digest)
                && failed_digest != Some(p.manifest.digest)
            {
                if p.manifest.format > common {
                    lock(status).last_error = Some(format!(
                        "pod does not read manifest format {}",
                        p.manifest.format
                    ));
                } else {
                    let offer = Offer {
                        manifest_json: p.manifest_json.clone(),
                    };
                    if tx
                        .send(ControllerMessage::new(Out::Offer(offer)))
                        .await
                        .is_err()
                    {
                        return err("stream closed");
                    }
                    lock(status).offers += 1;
                    in_flight = Some(InFlight {
                        published: p,
                        awaiting_need: true,
                        since: Instant::now(),
                    });
                }
            }
        }
        if fetch.is_none() && !queued.is_empty() {
            let (digests, reply) = queued.remove(0);
            let mut reassembler = Reassembler::new();
            for d in &digests {
                reassembler.expect(*d, Expect::AtMost(MAX_OBJECT_BYTES));
            }
            let msg = Fetch {
                digests: digests.iter().map(ToString::to_string).collect(),
            };
            if tx
                .send(ControllerMessage::new(Out::Fetch(msg)))
                .await
                .is_err()
            {
                return err("stream closed");
            }
            fetch = Some(FetchJob {
                reassembler,
                found: HashMap::new(),
                reply,
                since: Instant::now(),
            });
        }

        let message = tokio::select! {
            () = inner.stop.cancelled() => return SessionEnd::Closed,
            changed = desired_rx.changed() => {
                if changed.is_err() {
                    return SessionEnd::Closed;
                }
                if in_flight.is_none() {
                    failed_digest = None;
                }
                continue;
            }
            cmd = commands.recv() => {
                match cmd {
                    Some(Command::Fetch(digests, reply)) => queued.push((digests, reply)),
                    None => return SessionEnd::Closed,
                }
                continue;
            }
            _ = ping.tick() => {
                if tx.send(ControllerMessage::new(Out::Ping(Ping {}))).await.is_err() {
                    return err("stream closed");
                }
                let now = Instant::now();
                if let Some(f) = &in_flight {
                    let limit = if f.awaiting_need { config.response_timeout } else { config.apply_timeout };
                    if now.duration_since(f.since) > limit {
                        return err("pod did not answer the offer in time");
                    }
                } else if now.duration_since(last_rx) > config.ping_interval * 3 + config.response_timeout {
                    return err("pod stopped answering pings");
                }
                if fetch.as_ref().is_some_and(|f| now.duration_since(f.since) > config.fetch_timeout) {
                    fetch = None;
                }
                continue;
            }
            m = inbound.message() => m,
        };
        let message = match message {
            Ok(Some(m)) => m,
            Ok(None) => return SessionEnd::Closed,
            Err(status) => {
                return SessionEnd::Error(format!("{:?}: {}", status.code(), status.message()));
            }
        };
        last_rx = Instant::now();
        match message.msg {
            Some(In::Need(need)) => {
                let Some(f) = in_flight.as_mut().filter(|f| f.awaiting_need) else {
                    return err("unexpected Need");
                };
                let mut digests = Vec::new();
                let mut seen = std::collections::HashSet::new();
                for text in &need.digests {
                    match text.parse::<Digest>() {
                        Ok(d) if f.published.compressed.contains_key(&d) => {
                            if seen.insert(d) {
                                digests.push(d);
                            }
                        }
                        _ => return err(format!("pod needs unknown object {text:?}")),
                    }
                }
                lock(status).last_need = digests.clone();
                let published = Arc::clone(&f.published);
                f.awaiting_need = false;
                f.since = Instant::now();
                for d in &digests {
                    let Some(z) = published.compressed.get(d) else {
                        continue;
                    };
                    for chunk in chunks(d, z) {
                        if tx
                            .send(ControllerMessage::new(Out::Chunk(chunk)))
                            .await
                            .is_err()
                        {
                            return err("stream closed");
                        }
                    }
                    lock(status).objects_sent += 1;
                }
                if let Some(f) = in_flight.as_mut() {
                    f.since = Instant::now();
                }
            }
            Some(In::Applied(a)) => {
                let Some(f) = in_flight.take() else {
                    if a.ok && pod_current.is_some_and(|d| a.digest == d.to_string()) {
                        lock(status).warnings = a.errors;
                    }
                    continue;
                };
                let digest = a.digest.parse::<Digest>().ok();
                if digest.is_some() && digest != Some(f.published.manifest.digest) {
                    in_flight = Some(f);
                    continue;
                }
                let mut s = lock(status);
                if a.ok {
                    let m = &f.published.manifest;
                    pod_current = Some(m.digest);
                    s.current = Some((m.epoch, m.sequence, m.digest));
                    s.objects = f.published.objects.clone();
                    s.failure = None;
                    s.warnings = a.errors;
                    if let Some(info) = s.info.as_mut() {
                        info.cached.extend(f.published.objects.iter().copied());
                    }
                } else {
                    failed_digest = Some(f.published.manifest.digest);
                    s.failure = Some(ApplyFailure {
                        manifest: digest,
                        errors: a.errors,
                    });
                }
            }
            Some(In::Chunk(chunk)) => {
                let Some(job) = fetch.as_mut() else {
                    continue;
                };
                match job.reassembler.push(chunk) {
                    Ok(Push::Complete(d, bytes)) => {
                        job.found.insert(d, bytes.into());
                    }
                    Ok(Push::Partial | Push::Unavailable(_)) => {}
                    Err(e) => tracing::warn!(%addr, error = %e, "fetched object rejected"),
                }
                if job.reassembler.is_done()
                    && let Some(job) = fetch.take()
                {
                    let _ = job.reply.send(job.found);
                }
            }
            Some(In::Pong(p)) => {
                lock(status).client_ip = Some((Instant::now(), p.client_ip));
            }
            Some(In::HelloAck(_)) | None => return err("unexpected message"),
        }
    }
}

fn record_hello(s: &mut PodStatus, ack: &HelloAck) {
    s.info = Some(PodInfo {
        pod_name: ack.pod_name.clone(),
        pod_uid: ack.pod_uid.clone(),
        version: ack.version.clone(),
        edition: ack.edition.clone(),
        plugins: ack.plugins.iter().map(|p| p.id.clone()).collect(),
        formats: ack.formats.clone(),
        cached: ack.cached.iter().filter_map(|c| c.parse().ok()).collect(),
    });
}
