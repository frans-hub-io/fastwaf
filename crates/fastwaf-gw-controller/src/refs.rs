//! Objects that listeners and `BackendTLSPolicy` objects reference and the controller reads by
//! name (contract amendments A27-C, A37-C and A38-C to A40-C): certificate Secrets and CA
//! ConfigMaps. None is listed or watched.
//!
//! - Only accepted Gateways cause reads, and one Gateway may name at most
//!   [`MAX_GATEWAY_REFS`] distinct objects ([`gateway_refs`]) and its routes lead to at most
//!   as many CA ConfigMaps of backends ([`backend_cas`]).
//! - Each namespace has its own data budget ([`RefCache`]), which does not
//!   depend on what other namespaces use.
//! - A pass reads at most [`READS_PER_PASS`] objects of a kind and ends after
//!   [`PASS_DEADLINE`]. Reads start in a fixed order: the namespace that has waited longest
//!   first, one object of each in turn, and objects never tried before those tried. A read that
//!   hangs gives its place back after [`READ_TIMEOUT`], and one that did not start keeps its
//!   place for the next pass, so every object is read however many others hang.
//! - An object whose last read had no answer in time is read again in one of [`SLOW_READS`]
//!   places of their own, with more time after every such failure. These reads go on between
//!   passes and no pass waits for them; the next pass stores what they brought.
//! - An object is checked and stored, or dropped, before another read takes its place, so at
//!   most [`PARALLEL_READS`] and [`SLOW_READS`] unchecked objects of a kind are in memory.
//! - An object is parsed once per version; every listener shares the result.
//! - "Not read yet" and "the read failed" are states of their own ([`RefCache::unread`]), apart
//!   from "does not exist".

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use fastwaf_core::Digest;
use k8s_openapi::api::core::v1::{ConfigMap, Secret};
use kube::{Client, Resource, ResourceExt};
use rustls::pki_types::CertificateDer;
use serde::de::DeserializeOwned;
use tokio::task::{self, JoinSet};
use tokio::time::Instant;

use crate::certs::{self, ListenerCert, LoginSecret};
use crate::http::backend_cas;
use crate::model::{CaConfigMapView, CertRef, FrontendValidation, GatewayView, SecretView};
use crate::plan::{GwWorld, NsName, refusal};
use crate::route_policy::login_secrets;

/// Distinct certificate Secrets and client CA ConfigMaps one Gateway may reference.
pub const MAX_GATEWAY_REFS: usize = 128;
/// An object that was read is read again after this long.
const REFRESH: Duration = Duration::from_secs(30);
/// An object that was missing or whose read failed is read again after this long.
const RETRY: Duration = Duration::from_secs(5);
/// Objects of one kind read per pass at most; the rest wait for the next pass.
const READS_PER_PASS: usize = 128;
/// Objects of one kind being read, or read and not checked yet, at once.
const PARALLEL_READS: usize = 8;
/// The reads of one pass end after this long. No read starts that could take longer.
const PASS_DEADLINE: Duration = Duration::from_secs(3);
/// A read without an answer after this long has failed.
const READ_TIMEOUT: Duration = Duration::from_secs(1);
/// Reads of one kind in flight for objects whose last read had no answer in time.
const SLOW_READS: usize = 4;
/// The time such a read gets at most; it doubles from [`READ_TIMEOUT`] with every failure.
const SLOW_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// The error of a read without an answer in time.
const NO_ANSWER: &str = "the API server did not answer in time";
/// Failed reads in a row after which an object read before is reported as outdated.
const OUTDATED_AFTER: u32 = 3;

/// An object the controller holds.
#[derive(Debug)]
pub struct Loaded<T> {
    /// The parsed data, shared by every listener that references it, or why it is not usable.
    pub data: Result<Arc<T>, String>,
    /// Why `data` may be older than the object in the cluster.
    pub outdated: Option<String>,
}

impl<T> Clone for Loaded<T> {
    fn clone(&self) -> Self {
        Loaded {
            data: self.data.clone(),
            outdated: self.outdated.clone(),
        }
    }
}

impl<T> Loaded<T> {
    /// Current data.
    pub fn new(data: Result<T, String>) -> Self {
        Loaded {
            data: data.map(Arc::new),
            outdated: None,
        }
    }
}

/// True for a name an object can have (a DNS subdomain). Gateway API does not check the names
/// in references.
pub fn is_object_name(name: &str) -> bool {
    let alnum = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let bytes = name.as_bytes();
    name.len() <= 253
        && alnum(bytes.first())
        && alnum(bytes.last())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
}

/// What one Gateway's listeners reference and the controller may read.
#[derive(Debug, Default)]
pub struct GatewayRefs {
    /// Certificate Secrets, in listener order.
    pub certificates: Vec<NsName>,
    /// Client CA ConfigMaps, in listener order.
    pub client_cas: Vec<NsName>,
    /// Listeners (by index) whose references would exceed [`MAX_GATEWAY_REFS`]; none of their
    /// references is read for them.
    pub over: BTreeSet<usize>,
}

/// The objects the listeners of `gw` reference, up to [`MAX_GATEWAY_REFS`] distinct ones.
/// Listeners are counted in spec order.
pub fn gateway_refs(world: &GwWorld, gw: &GatewayView) -> GatewayRefs {
    let ns = &gw.meta.key.namespace;
    let mut out = GatewayRefs::default();
    if !world.gateway_namespaces.contains(ns) {
        return out;
    }
    let readable =
        |r: &CertRef, kind: &str| r.group.is_empty() && r.kind == kind && r.namespace == *ns;
    let mut seen: BTreeSet<(bool, &str)> = BTreeSet::new();
    for (i, l) in gw.listeners.iter().enumerate() {
        let terminates = matches!(l.protocol.as_str(), "TLS" | "HTTPS")
            && l.tls.as_ref().is_none_or(|t| t.mode == "Terminate");
        if !terminates {
            continue;
        }
        let certs = l
            .tls
            .iter()
            .flat_map(|t| t.certificate_refs.iter())
            .filter(|r| readable(r, "Secret"))
            .map(|r| (false, r.name.as_str()));
        let cas = gw
            .frontend
            .for_port(l.port)
            .into_iter()
            .flat_map(|v: &FrontendValidation| v.ca_refs.iter())
            .filter(|r| readable(r, "ConfigMap"))
            .map(|r| (true, r.name.as_str()));
        let mut new: Vec<(bool, &str)> = Vec::new();
        for r in certs.chain(cas) {
            if is_object_name(r.1) && !seen.contains(&r) && !new.contains(&r) {
                new.push(r);
                if seen.len() + new.len() > MAX_GATEWAY_REFS {
                    break;
                }
            }
        }
        if seen.len() + new.len() > MAX_GATEWAY_REFS {
            out.over.insert(i);
            continue;
        }
        for (ca, name) in new {
            seen.insert((ca, name));
            let key = NsName::new(ns.clone(), name);
            if ca {
                out.client_cas.push(key);
            } else {
                out.certificates.push(key);
            }
        }
    }
    out
}

/// The objects to read for every Gateway the controller serves, those of older Gateways first.
#[derive(Debug, Default)]
pub(crate) struct Wanted {
    /// Certificate Secrets.
    pub(crate) certificates: Vec<NsName>,
    /// CA ConfigMaps, of clients and of backends.
    pub(crate) cas: Vec<NsName>,
    /// Secrets of logins.
    pub(crate) logins: Vec<NsName>,
}

/// What the Gateways reference. Refused Gateways cause no reads, unless their data plane stays
/// as it is.
pub(crate) fn wanted(world: &GwWorld) -> Wanted {
    let mut gateways: Vec<&GatewayView> = world
        .our_gateways()
        .iter()
        .filter_map(|k| world.gateways.get(k))
        .filter(|gw| refusal(world, gw).is_none_or(|r| r.hold))
        .collect();
    gateways.sort_by(|a, b| a.meta.age_key().cmp(&b.meta.age_key()));
    let mut out = Wanted::default();
    let (mut seen_certificates, mut seen_cas) = (BTreeSet::new(), BTreeSet::new());
    let mut seen_logins = BTreeSet::new();
    for gw in gateways {
        let refs = gateway_refs(world, gw);
        for k in refs.certificates {
            if seen_certificates.insert(k.clone()) {
                out.certificates.push(k);
            }
        }
        for k in refs.client_cas.into_iter().chain(backend_cas(world, gw).0) {
            if seen_cas.insert(k.clone()) {
                out.cas.push(k);
            }
        }
        for k in login_secrets(world, gw).0 {
            if seen_logins.insert(k.clone()) {
                out.logins.push(k);
            }
        }
    }
    out
}

/// An object kind read by name.
pub(crate) trait Referenced: 'static {
    /// The Kubernetes object.
    type Object: Clone
        + Debug
        + DeserializeOwned
        + Send
        + Resource<Scope = k8s_openapi::NamespaceResourceScope, DynamicType = ()>;
    /// What the listeners use.
    type Data: Send + Sync;
    /// Bytes of data kept over all namespaces of `gateway.namespaces`.
    const TOTAL_BYTES: usize;
    /// Most bytes of data kept for one namespace.
    const NAMESPACE_BYTES: usize;
    /// Bytes of data one namespace can always use, whatever the number of namespaces.
    const NAMESPACE_MIN_BYTES: usize;
    /// Largest object whose data is parsed.
    const MAX_OBJECT_BYTES: usize;
    /// What the data is, for messages.
    const WHAT: &'static str;

    /// Bytes of data that count against the budget.
    fn size(object: &Self::Object) -> usize;
    /// Parses the object. `salt_key` is the key of the current leadership.
    fn parse(key: &NsName, object: Self::Object, salt_key: &[u8]) -> Result<Self::Data, String>;
    /// Overwrites data that is not used.
    fn discard(_object: Self::Object) {}
}

/// Listener certificate Secrets.
#[derive(Debug)]
pub(crate) struct Certificates;

fn zero_data(s: &mut Secret) {
    for v in s.data.iter_mut().flat_map(|d| d.values_mut()) {
        zeroize::Zeroize::zeroize(&mut v.0);
    }
}

/// The view of a Secret read by name, keeping its data only when it is at most
/// `MAX_SECRET_BYTES`. The Secret's own data is zeroed.
pub(crate) fn secret_view(key: &NsName, mut s: Secret) -> SecretView {
    let size = Certificates::size(&s);
    let mut view = SecretView {
        key: key.clone(),
        uid: s.uid().unwrap_or_default(),
        resource_version: s.resource_version().unwrap_or_default(),
        type_: s.type_.clone().unwrap_or_default(),
        cert_pem: Vec::new(),
        key_pem: Vec::new(),
        problem: None,
    };
    if size > certs::MAX_SECRET_BYTES {
        view.problem = Some(format!(
            "Secret is larger than {} bytes",
            certs::MAX_SECRET_BYTES
        ));
    } else if view.type_ == "kubernetes.io/tls"
        && let Some(data) = &s.data
    {
        view.cert_pem = data.get("tls.crt").map(|b| b.0.clone()).unwrap_or_default();
        view.key_pem = data.get("tls.key").map(|b| b.0.clone()).unwrap_or_default();
    }
    zero_data(&mut s);
    view
}

impl Referenced for Certificates {
    type Object = Secret;
    type Data = ListenerCert;
    const TOTAL_BYTES: usize = 32 * 1024 * 1024;
    const NAMESPACE_BYTES: usize = 2 * 1024 * 1024;
    const NAMESPACE_MIN_BYTES: usize = 256 * 1024;
    const MAX_OBJECT_BYTES: usize = certs::MAX_SECRET_BYTES;
    const WHAT: &'static str = "certificate";

    fn size(object: &Secret) -> usize {
        object
            .data
            .iter()
            .flat_map(|d| d.values())
            .map(|b| b.0.len())
            .sum()
    }

    fn parse(key: &NsName, object: Secret, salt_key: &[u8]) -> Result<ListenerCert, String> {
        certs::certificate(&secret_view(key, object), salt_key).map(ListenerCert::new)
    }

    fn discard(mut object: Secret) {
        zero_data(&mut object);
    }
}

/// Secrets of logins.
#[derive(Debug)]
pub(crate) struct Logins;

impl Referenced for Logins {
    type Object = Secret;
    type Data = LoginSecret;
    const TOTAL_BYTES: usize = 4 * 1024 * 1024;
    const NAMESPACE_BYTES: usize = 512 * 1024;
    const NAMESPACE_MIN_BYTES: usize = 64 * 1024;
    const MAX_OBJECT_BYTES: usize = certs::MAX_LOGIN_SECRET_BYTES;
    const WHAT: &'static str = "login";

    fn size(object: &Secret) -> usize {
        Certificates::size(object)
    }

    fn parse(_: &NsName, mut object: Secret, salt_key: &[u8]) -> Result<LoginSecret, String> {
        let out = certs::login_secret(&object, salt_key);
        zero_data(&mut object);
        out
    }

    fn discard(mut object: Secret) {
        zero_data(&mut object);
    }
}

/// Client CA ConfigMaps.
#[derive(Debug)]
pub(crate) struct ClientCas;

/// The view of a client CA ConfigMap read by name, keeping `ca.crt` only when it is at most
/// `MAX_CA_BYTES`. Other keys are never kept.
pub(crate) fn ca_view(key: &NsName, mut c: ConfigMap) -> CaConfigMapView {
    let ca = c.data.take().and_then(|mut d| d.remove("ca.crt"));
    let problem = (ca.as_ref().map_or(0, String::len) > certs::MAX_CA_BYTES)
        .then(|| format!("ca.crt is larger than {} bytes", certs::MAX_CA_BYTES));
    CaConfigMapView {
        key: key.clone(),
        ca_pem: ca.filter(|_| problem.is_none()),
        problem,
    }
}

impl Referenced for ClientCas {
    type Object = ConfigMap;
    type Data = Vec<CertificateDer<'static>>;
    const TOTAL_BYTES: usize = 8 * 1024 * 1024;
    const NAMESPACE_BYTES: usize = 512 * 1024;
    const NAMESPACE_MIN_BYTES: usize = certs::MAX_CA_BYTES;
    const MAX_OBJECT_BYTES: usize = certs::MAX_CA_BYTES;
    const WHAT: &'static str = "client CA";

    fn size(object: &ConfigMap) -> usize {
        object
            .data
            .as_ref()
            .and_then(|d| d.get("ca.crt"))
            .map_or(0, String::len)
    }

    fn parse(key: &NsName, object: ConfigMap, _salt_key: &[u8]) -> Result<Self::Data, String> {
        certs::client_ca(&ca_view(key, object))
    }
}

enum State<T> {
    /// Never read successfully.
    Unread,
    /// The last read found no such object.
    Missing,
    /// Parsed; `bytes` count against the namespace's budget.
    Held { loaded: Loaded<T>, bytes: usize },
    /// Read, but there was no room for its data.
    NoRoom(Loaded<T>),
}

struct Entry<T> {
    state: State<T>,
    /// uid and resourceVersion of the object in `state`.
    version: (String, String),
    /// When the last read ended; `None` before the first one.
    fetched: Option<Instant>,
    /// Failed reads since the last good one, and the last error.
    failures: u32,
    error: String,
    /// Reads without an answer in time since the last answer.
    timeouts: u32,
    /// The read in flight that does not belong to a pass. Only its answer counts, not one to an
    /// older read of a reference that was removed and added again.
    reading: Option<task::Id>,
}

impl<T> Default for Entry<T> {
    fn default() -> Self {
        Entry {
            state: State::Unread,
            version: Default::default(),
            fetched: None,
            failures: 0,
            error: String::new(),
            timeouts: 0,
            reading: None,
        }
    }
}

impl<T> Entry<T> {
    fn bytes(&self) -> usize {
        match &self.state {
            State::Held { bytes, .. } => *bytes,
            _ => 0,
        }
    }

    fn due(&self, now: Instant) -> bool {
        let every = match &self.state {
            State::Held { .. } | State::NoRoom(_) if self.failures == 0 => REFRESH,
            _ => RETRY,
        };
        self.fetched
            .is_none_or(|t| now.saturating_duration_since(t) >= every)
    }
}

/// The key of a read and its answer; `None` when there was none in time.
type Read<T> = (NsName, Option<Result<Option<T>, String>>);

/// The objects of one kind that the served Gateways reference.
pub(crate) struct RefCache<R: Referenced> {
    entries: BTreeMap<NsName, Entry<R::Data>>,
    /// Bytes of data kept for each namespace at most: an equal share of
    /// [`Referenced::TOTAL_BYTES`] within fixed bounds. It depends only on the controller's
    /// settings, so one namespace never takes room from another.
    namespace_bytes: usize,
    salt_key: Vec<u8>,
    /// The read that was last started for each namespace, counted from 1, apart for the reads
    /// in `slow`.
    last_read: BTreeMap<(bool, String), u64>,
    reads: u64,
    /// Reads that go on between passes.
    slow: JoinSet<Read<R::Object>>,
    #[cfg(test)]
    parsed: u64,
}

impl<R: Referenced> RefCache<R> {
    /// An empty cache for a controller that may read in `namespaces` namespaces. Certificates
    /// are salted with `salt_key`.
    pub(crate) fn new(namespaces: usize, salt_key: Vec<u8>) -> Self {
        RefCache {
            entries: BTreeMap::new(),
            namespace_bytes: (R::TOTAL_BYTES / namespaces.max(1))
                .clamp(R::NAMESPACE_MIN_BYTES, R::NAMESPACE_BYTES),
            salt_key,
            last_read: BTreeMap::new(),
            reads: 0,
            slow: JoinSet::new(),
            #[cfg(test)]
            parsed: 0,
        }
    }

    fn used(&self, namespace: &str) -> usize {
        self.entries
            .iter()
            .filter(|(k, _)| k.namespace == namespace)
            .map(|(_, e)| e.bytes())
            .sum()
    }

    /// Records a read that succeeded: the object, or `None` when it does not exist. Data that
    /// does not fit in the namespace's budget is refused; it never replaces usable data that is
    /// held.
    fn store(&mut self, key: &NsName, object: Option<R::Object>, at: Instant) {
        let others = self.used(&key.namespace) - self.entries.get(key).map_or(0, Entry::bytes);
        let limit = self.namespace_bytes;
        let entry = self.entries.entry(key.clone()).or_default();
        entry.fetched = Some(at);
        entry.failures = 0;
        entry.timeouts = 0;
        entry.error.clear();
        let Some(object) = object else {
            entry.state = State::Missing;
            entry.version = Default::default();
            return;
        };
        let version = (
            object.uid().unwrap_or_default(),
            object.resource_version().unwrap_or_default(),
        );
        if let State::Held { loaded, .. } = &mut entry.state
            && entry.version == version
        {
            loaded.outdated = None;
            R::discard(object);
            return;
        }
        let size = R::size(&object);
        if size <= R::MAX_OBJECT_BYTES && others + size > limit {
            R::discard(object);
            let why = format!(
                "the {limit} bytes of {} data the controller keeps for namespace {} are used up; reduce the number of distinct objects its Gateways reference",
                R::WHAT,
                key.namespace
            );
            match &mut entry.state {
                State::Held { loaded, .. } if loaded.data.is_ok() => {
                    loaded.outdated = Some(format!(
                        "the new version is not used, the version read before still is: {why}"
                    ));
                }
                state => {
                    *state = State::NoRoom(Loaded {
                        data: Err(why),
                        outdated: None,
                    });
                }
            }
            return;
        }
        #[cfg(test)]
        {
            self.parsed += 1;
        }
        let loaded = Loaded::new(R::parse(key, object, &self.salt_key));
        let bytes = if loaded.data.is_ok() { size } else { 0 };
        entry.version = version;
        entry.state = State::Held { loaded, bytes };
    }

    /// Records a failed read: what was read before stays in use, and the object is read again
    /// soon.
    fn failed(&mut self, key: &NsName, error: String, at: Instant) {
        let entry = self.entries.entry(key.clone()).or_default();
        entry.fetched = Some(at);
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= OUTDATED_AFTER
            && let State::Held { loaded, .. } = &mut entry.state
        {
            loaded.outdated = Some(format!(
                "it cannot be read again ({error}); the version read before is still used"
            ));
        }
        entry.error = error;
    }

    /// Records the end of a read.
    fn done(&mut self, key: &NsName, answer: Option<Result<Option<R::Object>, String>>) {
        let at = Instant::now();
        let timeouts = self.entries.get(key).map_or(0, |e| e.timeouts);
        let timeouts = match answer {
            Some(Ok(object)) => return self.store(key, object, at),
            Some(Err(e)) => {
                self.failed(key, e, at);
                0
            }
            None => {
                self.failed(key, NO_ANSWER.into(), at);
                timeouts.saturating_add(1)
            }
        };
        if let Some(e) = self.entries.get_mut(key) {
            e.timeouts = timeouts;
        }
    }

    /// Starts the read of `key` in `reads`.
    fn start<Fut>(
        &mut self,
        reads: &mut JoinSet<Read<R::Object>>,
        key: NsName,
        slow: bool,
        job: Fut,
    ) -> task::Id
    where
        Fut: Future<Output = Result<Option<R::Object>, String>> + Send + 'static,
    {
        self.reads += 1;
        self.last_read
            .insert((slow, key.namespace.clone()), self.reads);
        let timeouts = self.entries.get(&key).map_or(0, |e| e.timeouts);
        let time = (READ_TIMEOUT * 2_u32.pow(timeouts.min(8))).min(SLOW_READ_TIMEOUT);
        reads
            .spawn(async move { (key, tokio::time::timeout(time, job).await.ok()) })
            .id()
    }

    /// The keys of `wanted` to read now, in order, at most [`READS_PER_PASS`]: one from every
    /// namespace in turn, starting with the namespace whose last read is longest ago, and within
    /// a namespace first those never tried, in the given order, then the longest waiting. Also
    /// whether keys that were never tried are left out. Either the keys whose last read had no
    /// answer in time (`slow`) or the others.
    fn due(&self, wanted: &[NsName], now: Instant, slow: bool) -> (Vec<NsName>, bool) {
        /// When the object was last read, its place in `wanted`, and its key.
        type Waiting<'k> = (Option<Instant>, usize, &'k NsName);
        let mut queues: BTreeMap<&str, Vec<Waiting<'_>>> = BTreeMap::new();
        for (i, k) in wanted.iter().enumerate() {
            let fetched = match self.entries.get(k) {
                Some(e) if e.reading.is_some() || !e.due(now) => continue,
                e if e.is_some_and(|e| e.timeouts > 0) != slow => continue,
                Some(e) => e.fetched,
                None => None,
            };
            queues
                .entry(&k.namespace)
                .or_default()
                .push((fetched, i, k));
        }
        let mut queues: Vec<_> = queues.into_iter().collect();
        queues.sort_by_key(|(ns, _)| {
            let last = self.last_read.get(&(slow, (*ns).to_owned()));
            last.copied().unwrap_or(0)
        });
        let mut queues: Vec<_> = queues
            .into_iter()
            .map(|(_, mut q)| {
                q.sort();
                q.into_iter()
            })
            .collect();
        let mut out = Vec::new();
        while out.len() < READS_PER_PASS {
            let before = out.len();
            for q in &mut queues {
                if out.len() < READS_PER_PASS
                    && let Some((_, _, k)) = q.next()
                {
                    out.push(k.clone());
                }
            }
            if out.len() == before {
                break;
            }
        }
        let left = queues
            .iter_mut()
            .any(|q| q.any(|(fetched, _, _)| fetched.is_none()));
        (out, left)
    }

    /// Reads the objects of `wanted` that are due with `read` and forgets the others. Returns
    /// whether some were not tried, so the next pass should not wait.
    pub(crate) async fn refresh<F, Fut>(&mut self, wanted: &[NsName], read: F) -> bool
    where
        F: Fn(NsName) -> Fut,
        Fut: Future<Output = Result<Option<R::Object>, String>> + Send + 'static,
    {
        let keep: BTreeSet<&NsName> = wanted.iter().collect();
        self.entries.retain(|k, _| keep.contains(k));
        let namespaces: BTreeSet<&str> = wanted.iter().map(|k| k.namespace.as_str()).collect();
        self.last_read
            .retain(|(_, n), _| namespaces.contains(n.as_str()));
        let mut slow = std::mem::take(&mut self.slow);
        while let Some(read) = slow.try_join_next_with_id() {
            let (id, answer) = match read {
                Ok((id, (_, answer))) => (id, answer),
                Err(e) => {
                    tracing::error!(error = %e, "a read ended without a result");
                    (e.id(), None)
                }
            };
            let of = self.entries.iter_mut().find(|(_, e)| e.reading == Some(id));
            if let Some((key, e)) = of {
                e.reading = None;
                let key = key.clone();
                self.done(&key, answer);
            } else if let Some(Ok(Some(object))) = answer {
                R::discard(object);
            }
        }
        let free = SLOW_READS.saturating_sub(slow.len());
        for key in self
            .due(wanted, Instant::now(), true)
            .0
            .into_iter()
            .take(free)
        {
            let job = read(key.clone());
            let id = self.start(&mut slow, key.clone(), true, job);
            if let Some(e) = self.entries.get_mut(&key) {
                e.reading = Some(id);
            }
        }
        self.slow = slow;
        let (due, left) = self.due(wanted, Instant::now(), false);
        let last_start = Instant::now() + (PASS_DEADLINE - READ_TIMEOUT);
        let mut waiting = due.into_iter().peekable();
        let mut reads = JoinSet::new();
        loop {
            while reads.len() < PARALLEL_READS
                && Instant::now() <= last_start
                && let Some(key) = waiting.next()
            {
                let job = read(key.clone());
                self.start(&mut reads, key, false, job);
            }
            match reads.join_next().await {
                Some(Ok((key, answer))) => self.done(&key, answer),
                Some(Err(e)) => tracing::error!(error = %e, "a read ended without a result"),
                None => break,
            }
        }
        left || waiting.peek().is_some()
    }

    /// [`RefCache::refresh`] from the API server.
    pub(crate) async fn refresh_from(&mut self, client: &Client, wanted: &[NsName]) -> bool {
        self.refresh(wanted, |key| {
            let api: kube::Api<R::Object> = kube::Api::namespaced(client.clone(), &key.namespace);
            async move {
                api.get_opt(&key.name).await.map_err(|e| {
                    let kind = R::Object::kind(&());
                    tracing::debug!(object = %key, %kind, error = %e, "cannot read a referenced object");
                    read_error(&e)
                })
            }
        })
        .await
    }

    /// The objects held.
    pub(crate) fn loaded(&self) -> BTreeMap<NsName, Loaded<R::Data>> {
        self.entries
            .iter()
            .filter_map(|(k, e)| match &e.state {
                State::Held { loaded, .. } | State::NoRoom(loaded) => {
                    Some((k.clone(), loaded.clone()))
                }
                State::Unread | State::Missing => None,
            })
            .collect()
    }

    /// The keys of `wanted` that were never read, and why.
    pub(crate) fn unread(&self, wanted: &[NsName]) -> BTreeMap<NsName, String> {
        wanted
            .iter()
            .filter_map(|k| match self.entries.get(k) {
                None => Some((k.clone(), "not read yet".to_owned())),
                Some(e) => matches!(e.state, State::Unread)
                    .then(|| (k.clone(), format!("cannot be read: {}", e.error))),
            })
            .collect()
    }
}

/// A failed API call, for status messages.
pub(crate) fn read_error(e: &kube::Error) -> String {
    match e {
        kube::Error::Api(s) => format!("the API server answered {} {}", s.code, s.reason),
        _ => "the API server did not answer".into(),
    }
}

/// The digest of an object shared by several listeners, computed once per plan.
#[derive(Default)]
pub(crate) struct SharedDigests(HashMap<usize, Digest>);

impl SharedDigests {
    /// The digest of `object`, from `add` the first time.
    pub(crate) fn get<T, E>(
        &mut self,
        object: &Arc<T>,
        add: impl FnOnce(&T) -> Result<Digest, E>,
    ) -> Result<Digest, E> {
        let id = Arc::as_ptr(object).addr();
        if let Some(d) = self.0.get(&id) {
            return Ok(*d);
        }
        let d = add(object)?;
        self.0.insert(id, d);
        Ok(d)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::certs::tests::test_ca;

    type Certs = RefCache<Certificates>;
    type Cas = RefCache<ClientCas>;

    fn object(ns: &str, name: &str, version: &str) -> kube::core::ObjectMeta {
        kube::core::ObjectMeta {
            name: Some(name.into()),
            namespace: Some(ns.into()),
            uid: Some(format!("uid-{name}")),
            resource_version: Some(version.into()),
            ..Default::default()
        }
    }

    /// A usable certificate Secret with `bytes` bytes of data.
    fn tls_secret(ns: &str, name: &str, version: &str, bytes: usize) -> Secret {
        let key = test_ca("server.key");
        let mut crt = test_ca("server.crt");
        crt.push_str(&"#".repeat(bytes - key.len() - crt.len()));
        Secret {
            metadata: object(ns, name, version),
            type_: Some("kubernetes.io/tls".into()),
            data: Some(BTreeMap::from([
                (
                    "tls.crt".to_owned(),
                    k8s_openapi::ByteString(crt.into_bytes()),
                ),
                (
                    "tls.key".to_owned(),
                    k8s_openapi::ByteString(key.into_bytes()),
                ),
            ])),
            ..Default::default()
        }
    }

    fn ca_config_map(ns: &str, name: &str, bytes: usize) -> ConfigMap {
        let mut ca = test_ca("ca.crt");
        ca.push_str(&"#".repeat(bytes.saturating_sub(ca.len())));
        ConfigMap {
            metadata: object(ns, name, "1"),
            data: Some(BTreeMap::from([
                ("ca.crt".to_owned(), ca),
                ("other".to_owned(), "o".repeat(1000)),
            ])),
            ..Default::default()
        }
    }

    fn keys(ns: &str, prefix: &str, n: usize) -> Vec<NsName> {
        (0..n)
            .map(|i| NsName::new(ns, format!("{prefix}-{i}")))
            .collect()
    }

    fn problems<T>(loaded: &BTreeMap<NsName, Loaded<T>>, text: &str) -> usize {
        loaded
            .values()
            .filter(|l| l.data.as_ref().is_err_and(|e| e.contains(text)))
            .count()
    }

    async fn never<T>(key: NsName) -> Result<Option<T>, String> {
        panic!("{key} is read again too early")
    }

    #[tokio::test]
    async fn certificate_data_held_is_bounded_with_many_large_secrets() {
        let mut cache = Certs::new(1, b"salt".to_vec());
        let at = Instant::now();
        for k in keys("app", "big", 200) {
            let s = tls_secret("app", &k.name, "1", 1024 * 1024);
            cache.store(&k, Some(s), at);
        }
        assert_eq!(cache.used("app"), 0, "Secrets above 64 KiB keep no data");
        assert_eq!(problems(&cache.loaded(), "larger"), 200);
        let each = 60 * 1024;
        let fit = cache.namespace_bytes / each;
        for k in keys("app", "s", fit + 100) {
            cache.store(&k, Some(tls_secret("app", &k.name, "1", each)), at);
        }
        assert_eq!(cache.used("app"), fit * each);
        assert_eq!(problems(&cache.loaded(), "are used up"), 100);
        let wanted = keys("app", "s", 10);
        assert!(!cache.refresh(&wanted, never).await);
        assert_eq!(cache.loaded().len(), 10);
        assert_eq!(cache.used("app"), 10 * each);
        cache.failed(&wanted[1], "x".into(), at);
        assert_eq!(
            cache.loaded().len(),
            10,
            "a failed read keeps what was read before"
        );
        let (due, left) = cache.due(&keys("new", "n", 200), at, false);
        assert_eq!(
            (due.len(), left),
            (READS_PER_PASS, true),
            "reads per pass are limited for Secrets never read, too"
        );
        cache.store(&wanted[0], None, at);
        assert_eq!(
            cache.loaded().len(),
            9,
            "a Secret that is gone drops its data"
        );
        let mut opaque = tls_secret("app", "o", "1", 10_000);
        opaque.type_ = Some("Opaque".into());
        let v = secret_view(&NsName::new("app", "o"), opaque);
        assert!(v.cert_pem.is_empty() && v.key_pem.is_empty());
    }

    #[test]
    fn client_ca_data_held_is_bounded_and_survives_failed_reads() {
        let mut cache = Cas::new(1, Vec::new());
        let at = Instant::now();
        let max = certs::MAX_CA_BYTES;
        let big = NsName::new("app", "big");
        cache.store(&big, Some(ca_config_map("app", "big", max + 1)), at);
        assert_eq!(cache.used("app"), 0);
        assert_eq!(problems(&cache.loaded(), "larger"), 1);
        let all = keys("app", "ca", cache.namespace_bytes / max + 5);
        for k in &all {
            cache.store(k, Some(ca_config_map("app", &k.name, max)), at);
        }
        assert_eq!(cache.used("app"), cache.namespace_bytes);
        assert_eq!(problems(&cache.loaded(), "are used up"), 5);
        cache.failed(&all[0], "x".into(), at);
        assert!(cache.loaded()[&all[0]].data.is_ok());
        cache.store(&all[0], None, at);
        assert!(!cache.loaded().contains_key(&all[0]));
        let mut empty = ca_config_map("app", "empty", 0);
        empty.data = None;
        let v = ca_view(&NsName::new("app", "empty"), empty);
        assert_eq!((v.ca_pem, v.problem), (None, None));
    }

    #[test]
    fn one_namespace_cannot_use_up_the_certificate_budget_of_another() {
        let mut cache = Certs::new(2, b"salt".to_vec());
        let at = Instant::now();
        let each = 60 * 1024;
        for k in keys("busy", "s", Certificates::TOTAL_BYTES / each + 1) {
            cache.store(&k, Some(tls_secret("busy", &k.name, "1", each)), at);
        }
        let quiet = NsName::new("quiet", "cert");
        for (version, bytes) in [("1", 10_000), ("2", 60_000)] {
            cache.store(
                &quiet,
                Some(tls_secret("quiet", "cert", version, bytes)),
                at,
            );
            let l = &cache.loaded()[&quiet];
            assert!(l.data.is_ok() && l.outdated.is_none(), "{l:?}");
        }
        for n in [1, 20, 10_000] {
            let c = Certs::new(n, Vec::new());
            assert!(
                (Certificates::NAMESPACE_MIN_BYTES..=Certificates::NAMESPACE_BYTES)
                    .contains(&c.namespace_bytes)
            );
        }
    }

    #[test]
    fn a_new_version_without_room_keeps_the_version_in_use() {
        let mut cache = Certs::new(1, b"salt".to_vec());
        let at = Instant::now();
        let each = 60 * 1024;
        let all = keys("app", "s", cache.namespace_bytes / each + 1);
        let (small, others) = all.split_last().unwrap();
        for k in others {
            cache.store(k, Some(tls_secret("app", &k.name, "1", each)), at);
        }
        cache.store(small, Some(tls_secret("app", &small.name, "1", 5_000)), at);
        let before = cache.loaded()[small].data.clone().unwrap();
        cache.store(small, Some(tls_secret("app", &small.name, "2", each)), at);
        let l = &cache.loaded()[small];
        assert!(Arc::ptr_eq(&before, l.data.as_ref().unwrap()));
        assert!(
            l.outdated.as_ref().unwrap().contains("are used up"),
            "{l:?}"
        );
        let mut broken = tls_secret("app", &small.name, "3", 5_000);
        broken.data.as_mut().unwrap().remove("tls.key");
        cache.store(small, Some(broken), at);
        assert!(
            cache.loaded()[small].data.is_err(),
            "a version that fits is always taken, usable or not"
        );
    }

    #[test]
    fn an_object_is_parsed_once_per_version() {
        let mut cache = Certs::new(1, b"salt".to_vec());
        let k = NsName::new("app", "c");
        for version in ["1", "1", "1", "2", "2"] {
            let s = tls_secret("app", "c", version, 5_000);
            cache.store(&k, Some(s), Instant::now());
        }
        assert_eq!(cache.parsed, 2);
    }

    #[tokio::test]
    async fn reads_are_shared_out_between_namespaces() {
        let cache = Certs::new(1, Vec::new());
        let at = Instant::now();
        let mut wanted = keys("busy", "s", 1000);
        let quiet = NsName::new("quiet", "cert");
        wanted.push(quiet.clone());
        let (due, _) = cache.due(&wanted, at, false);
        assert!(due.len() == READS_PER_PASS && due.contains(&quiet));

        let mut cache = Certs::new(1, Vec::new());
        cache.store(&wanted[1], None, at);
        cache.store(&wanted[2], None, at);
        cache.failed(&wanted[0], "x".into(), at + REFRESH);
        let (due, _) = cache.due(&wanted[..4], at + REFRESH + RETRY, false);
        let order: Vec<&NsName> = [3, 1, 2, 0].into_iter().map(|i| &wanted[i]).collect();
        assert_eq!(
            due.iter().collect::<Vec<_>>(),
            order,
            "never tried first, then the longest waiting"
        );

        let mut cache = Certs::new(1, Vec::new());
        let one_each: Vec<NsName> = (0..200)
            .map(|i| NsName::new(format!("ns-{i}"), "cert"))
            .collect();
        for _ in 0..2 {
            cache.refresh(&one_each, |_| async { Ok(None) }).await;
        }
        assert!(cache.unread(&one_each).is_empty(), "all read in two passes");
    }

    #[test]
    fn unread_failed_and_missing_are_different() {
        let mut cache = Certs::new(1, b"salt".to_vec());
        let at = Instant::now();
        let k = keys("app", "k", 4);
        cache.failed(&k[1], "the API server answered 403 Forbidden".into(), at);
        cache.store(&k[2], None, at);
        cache.store(&k[3], Some(tls_secret("app", "k-3", "1", 5_000)), at);
        let unread = cache.unread(&k);
        assert_eq!(unread.len(), 2);
        assert_eq!(unread[&k[0]], "not read yet");
        assert!(unread[&k[1]].contains("403"));
        assert_eq!(cache.loaded().keys().collect::<Vec<_>>(), [&k[3]]);
        for _ in 0..OUTDATED_AFTER {
            cache.failed(&k[2], "x".into(), at);
            cache.failed(&k[3], "x".into(), at);
        }
        assert_eq!(cache.unread(&k).len(), 2, "k-2 is known not to exist");
        let l = &cache.loaded()[&k[3]];
        assert!(l.data.is_ok() && l.outdated.is_some());
        assert!(
            cache.due(&k[3..], at + RETRY, false).0.contains(&k[3]),
            "a failed read is repeated sooner"
        );
    }

    #[test]
    fn only_possible_object_names_are_read() {
        for good in ["a", "cert-1", "a.example.com"] {
            assert!(is_object_name(good), "{good}");
        }
        for bad in ["", "a/b", "..", "-a", "a-", "A", "a?x=1", "a%2fb"] {
            assert!(!is_object_name(bad), "{bad}");
        }
        assert!(!is_object_name(&"a".repeat(254)));
    }

    /// Counts the objects that were read and are not parsed yet.
    struct Counted;
    static WAITING: AtomicUsize = AtomicUsize::new(0);
    static MOST: AtomicUsize = AtomicUsize::new(0);

    impl Referenced for Counted {
        type Object = ConfigMap;
        type Data = ();
        const TOTAL_BYTES: usize = 1024;
        const NAMESPACE_BYTES: usize = 1024;
        const NAMESPACE_MIN_BYTES: usize = 1024;
        const MAX_OBJECT_BYTES: usize = 1024;
        const WHAT: &'static str = "test";

        fn size(_: &ConfigMap) -> usize {
            0
        }

        fn parse(_: &NsName, _: ConfigMap, _: &[u8]) -> Result<(), String> {
            WAITING.fetch_sub(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn few_objects_wait_to_be_checked_at_a_time() {
        let mut cache: RefCache<Counted> = RefCache::new(1, Vec::new());
        let wanted = keys("app", "k", READS_PER_PASS);
        cache
            .refresh(&wanted, |k| async move {
                tokio::task::yield_now().await;
                MOST.fetch_max(WAITING.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                Ok(Some(ca_config_map("app", &k.name, 0)))
            })
            .await;
        assert_eq!(cache.loaded().len(), READS_PER_PASS);
        let most = MOST.load(Ordering::SeqCst);
        assert!(most <= PARALLEL_READS, "{most} objects at once");
    }

    /// Passes until `healthy`, the only key that is ever answered, is read.
    async fn passes_until_read(wanted: &[NsName], healthy: &NsName) -> usize {
        let mut cache = Cas::new(1, Vec::new());
        for pass in 1..=wanted.len() {
            let start = Instant::now();
            let left = cache
                .refresh(wanted, |k| {
                    let answer = (k == *healthy).then(|| ca_config_map("app", &k.name, 0));
                    async move {
                        match answer {
                            Some(o) => Ok(Some(o)),
                            None => std::future::pending().await,
                        }
                    }
                })
                .await;
            assert!(start.elapsed() <= PASS_DEADLINE, "{:?}", start.elapsed());
            if cache.loaded().contains_key(healthy) {
                return pass;
            }
            assert!(left, "the next pass must not wait");
            assert_eq!(
                cache.unread(wanted)[healthy],
                "not read yet",
                "a read that never started has not failed"
            );
        }
        panic!("never read");
    }

    #[tokio::test(start_paused = true)]
    async fn reads_that_hang_do_not_keep_later_ones_from_starting() {
        let healthy = NsName::new("app", "healthy");
        let mut wanted = keys("app", "hangs", 60);
        wanted.push(healthy.clone());
        let same = passes_until_read(&wanted, &healthy).await;

        let healthy = NsName::new("z", "healthy");
        let mut wanted: Vec<NsName> = (0..60)
            .flat_map(|i| keys(&format!("ns-{i:02}"), "hangs", 3))
            .collect();
        wanted.push(healthy.clone());
        let across = passes_until_read(&wanted, &healthy).await;
        assert!(same <= 4 && across <= 4, "{same} and {across} passes");
    }

    #[tokio::test(start_paused = true)]
    async fn an_api_server_that_is_slow_is_waited_for() {
        let mut cache = Cas::new(1, Vec::new());
        let hangs = keys("a-hangs", "k", 40);
        let slow = keys("slow", "k", 6);
        let healthy = NsName::new("z", "healthy");
        let mut wanted = [hangs, slow.clone()].concat();
        wanted.push(healthy.clone());
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(120) {
            let pass = Instant::now();
            cache
                .refresh(&wanted, |k| async move {
                    match k.namespace.as_str() {
                        "a-hangs" => std::future::pending().await,
                        "slow" => tokio::time::sleep(Duration::from_millis(1500)).await,
                        _ => {}
                    }
                    Ok(Some(ca_config_map(&k.namespace, &k.name, 0)))
                })
                .await;
            assert!(pass.elapsed() <= PASS_DEADLINE, "{:?}", pass.elapsed());
            assert!(cache.loaded().contains_key(&healthy), "never held up");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let loaded = cache.loaded();
        assert!(
            slow.iter().all(|k| loaded.contains_key(k)),
            "{}",
            loaded.len()
        );
    }

    /// A cache whose next read of `key` is one that goes on between passes.
    fn expect_slow(cache: &mut Cas, key: &NsName) {
        let entry = Entry {
            timeouts: 4,
            ..Entry::default()
        };
        cache.entries.insert(key.clone(), entry);
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_for_a_reference_that_was_removed_is_not_used() {
        let k = NsName::new("app", "k");
        let wanted = std::slice::from_ref(&k);
        let mut cache = Cas::new(1, Vec::new());
        let read = |uid: &'static str, ms: u64| {
            move |k: NsName| async move {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                let mut c = ca_config_map("app", &k.name, 0);
                c.metadata.uid = Some(uid.into());
                Ok(Some(c))
            }
        };
        expect_slow(&mut cache, &k);
        cache.refresh(wanted, read("old", 8000)).await;
        cache.refresh(&[], read("none", 0)).await;
        expect_slow(&mut cache, &k);
        cache.refresh(wanted, read("new", 9000)).await;
        tokio::time::sleep(Duration::from_millis(8500)).await;
        cache.refresh(wanted, read("none", 0)).await;
        assert!(cache.loaded().is_empty(), "the older answer is dropped");
        tokio::time::sleep(Duration::from_secs(1)).await;
        cache.refresh(wanted, read("none", 0)).await;
        assert_eq!(cache.entries[&k].version.0, "new");
    }

    #[tokio::test(start_paused = true)]
    async fn an_object_is_read_again_after_a_read_without_a_result() {
        let k = NsName::new("app", "k");
        let wanted = std::slice::from_ref(&k);
        let mut cache = Cas::new(1, Vec::new());
        expect_slow(&mut cache, &k);
        cache
            .refresh(wanted, |_| async { panic!("ends without a result") })
            .await;
        for _ in 0..3 {
            tokio::time::sleep(RETRY).await;
            cache
                .refresh(wanted, |k| async move {
                    Ok(Some(ca_config_map("app", &k.name, 0)))
                })
                .await;
        }
        assert!(cache.loaded().contains_key(&k));
    }
}
