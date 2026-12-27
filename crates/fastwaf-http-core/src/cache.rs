//! A shared cache for responses (RFC 9111).
//!
//! It serves `GET` and `HEAD` for rules with a [`CacheRule`] on listeners with a
//! [`ListenerCache`]. Every request is routed and inspected before the cache is asked, and a
//! response from the cache is inspected and changed by the rule like one from the backend.
//!
//! What is stored:
//!
//! - complete responses to `GET` with an explicit lifetime (`s-maxage`, `max-age` or `Expires`).
//!   The proxy guesses none, so a path that looks like a file changes nothing;
//! - never with `Set-Cookie`, `private`, `no-store`, `no-cache` or `Vary: *`;
//! - for requests with `Authorization`, a cookie or verified claims only when the response is
//!   marked `public`. Such requests also only get responses marked so.
//!
//! The key is the listener, scheme, authority, normalised path and query, route and rule, the
//! forwarded scheme and host, [`CacheRule::key_headers`] and what `Vary` names. A request with
//! any other header the proxy does not know goes past the cache, because the backend might
//! answer it differently without saying so; [`CacheRule::ignore_headers`] lists exceptions.
//! Requests with a body, a range or a precondition other than `If-None-Match` and
//! `If-Modified-Since` go past it too.
//!
//! A stale response is dropped, not validated. `no-store` of a request is respected, its other
//! directives are not, so that clients cannot make the backend work. An unsafe method that
//! succeeds removes the stored responses of its URI.

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode};
use http_body::{Body, Frame, SizeHint};
use tokio::time::Instant;

use crate::body::{BodyError, Layer, ReplyBody};
use crate::cache_control::CacheControl;
use crate::canonical::RequestHead;
use crate::framing::tokens;
use crate::headers::head_size;
use crate::inspect::{Buffer, MemoryBudget, Reservation};
use crate::response::Reply;
use crate::routes::Selected;

/// Responses for one URI, over all routes and variants.
const MAX_VARIANTS: usize = 16;
/// About what the maps take for one response.
const ENTRY: usize = 512;
const EPOCHS: usize = 256;

/// Request headers that may be there without a trace in the key. `sec-` headers belong to them.
const KNOWN: [&str; 21] = [
    "accept",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "authorization",
    "cache-control",
    "cookie",
    "dnt",
    "if-modified-since",
    "if-none-match",
    "origin",
    "pragma",
    "priority",
    "referer",
    "save-data",
    "traceparent",
    "tracestate",
    "upgrade-insecure-requests",
    "user-agent",
    "x-forwarded-for",
    "x-request-id",
];

/// Limits of a [`ResponseCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheOptions {
    /// All stored responses together.
    pub max_bytes: u64,
    /// The longest body that is stored.
    pub max_entry_bytes: usize,
    /// The longest time a response is used, whatever the backend allows.
    pub max_ttl: Duration,
}

impl Default for CacheOptions {
    fn default() -> Self {
        CacheOptions {
            max_bytes: 64 * 1024 * 1024,
            max_entry_bytes: 1024 * 1024,
            max_ttl: Duration::from_secs(24 * 3600),
        }
    }
}

/// Counts of a [`ResponseCache`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Requests answered from the cache.
    pub hits: u64,
    /// Requests that looked for a response and found none.
    pub misses: u64,
    /// Responses stored.
    pub stored: u64,
    /// Responses removed to make room.
    pub evicted: u64,
    /// The memory in use.
    pub bytes: u64,
}

/// The memory of stored responses. It can outlive any [`RouteTable`](crate::RouteTable) and
/// serve several listeners.
pub struct ResponseCache {
    options: CacheOptions,
    used: Arc<AtomicU64>,
    state: Mutex<State>,
    /// Counts removals per group of URIs, so that a response that was on its way then is not
    /// stored after them.
    epochs: Box<[AtomicU64]>,
    hasher: RandomState,
    hits: AtomicU64,
    misses: AtomicU64,
    stored: AtomicU64,
    evicted: AtomicU64,
    _memory: Reservation,
}

impl std::fmt::Debug for ResponseCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ResponseCache").field(&self.stats()).finish()
    }
}

/// A cache for the requests of one listener.
#[derive(Clone, Debug)]
pub struct ListenerCache {
    /// Where the responses are.
    pub cache: Arc<ResponseCache>,
    /// A name for the listener that no other one with the same cache has. Responses are never
    /// shared between listeners.
    pub listener: Arc<str>,
}

/// Turns the cache on for a rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheRule {
    /// Request headers that are part of the key.
    pub key_headers: Vec<HeaderName>,
    /// Request headers that never change a response, for instance those a proxy in front adds.
    pub ignore_headers: Vec<HeaderName>,
}

#[derive(Debug, PartialEq, Eq, Hash)]
struct Uri {
    listener: Arc<str>,
    scheme: &'static str,
    authority: String,
    target: String,
}

impl Uri {
    fn new(cache: &ListenerCache, head: &RequestHead) -> Self {
        Uri {
            listener: Arc::clone(&cache.listener),
            scheme: head.scheme,
            authority: head.authority.clone(),
            target: head.target(),
        }
    }
}

#[derive(Default)]
struct State {
    uris: HashMap<Arc<Uri>, Vec<Slot>>,
    /// The URI of each slot by its tick, the longest unused first.
    order: BTreeMap<u64, Arc<Uri>>,
    tick: u64,
}

struct Slot {
    tick: u64,
    entry: Arc<Entry>,
}

struct Entry {
    route: Arc<str>,
    rule: usize,
    keyed: Vec<Vec<u8>>,
    vary: Vec<(HeaderName, Vec<u8>)>,
    public: bool,
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    born: Instant,
    age: Duration,
    lifetime: Duration,
}

impl Entry {
    fn is_fresh(&self) -> bool {
        self.born.elapsed() < self.lifetime
    }
}

/// Gives the memory back when the last user of the bytes is gone, also after an eviction.
struct Share {
    data: Vec<u8>,
    size: u64,
    used: Arc<AtomicU64>,
}

impl AsRef<[u8]> for Share {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.used.fetch_sub(self.size, Ordering::AcqRel);
    }
}

impl State {
    fn remove_oldest(&mut self) -> bool {
        let Some((tick, uri)) = self.order.pop_first() else {
            return false;
        };
        if let Some(slots) = self.uris.get_mut(&uri) {
            slots.retain(|s| s.tick != tick);
            if slots.is_empty() {
                self.uris.remove(&uri);
            }
        }
        true
    }

    fn remove(&mut self, uri: &Uri, unwanted: impl Fn(&Entry) -> bool) {
        let Some(slots) = self.uris.get_mut(uri) else {
            return;
        };
        let order = &mut self.order;
        slots.retain(|s| {
            let keep = !unwanted(&s.entry);
            if !keep {
                order.remove(&s.tick);
            }
            keep
        });
        if slots.is_empty() {
            self.uris.remove(uri);
        }
    }
}

impl ResponseCache {
    /// An empty cache; `None` when `budget` does not have [`CacheOptions::max_bytes`], which
    /// stay reserved as long as the cache lives.
    pub fn new(options: CacheOptions, budget: &dyn MemoryBudget) -> Option<Arc<Self>> {
        Some(Arc::new(ResponseCache {
            _memory: budget.try_reserve(options.max_bytes)?,
            options,
            used: Arc::default(),
            state: Mutex::default(),
            epochs: (0..EPOCHS).map(|_| AtomicU64::new(0)).collect(),
            hasher: RandomState::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            stored: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
        }))
    }

    /// Removes every response.
    pub fn clear(&self) {
        for epoch in &self.epochs {
            epoch.fetch_add(1, Ordering::SeqCst);
        }
        let old = std::mem::take(&mut *self.state());
        drop(old);
    }

    /// Counts, for metrics.
    pub fn stats(&self) -> CacheStats {
        let read = |c: &AtomicU64| c.load(Ordering::Relaxed);
        CacheStats {
            hits: read(&self.hits),
            misses: read(&self.misses),
            stored: read(&self.stored),
            evicted: read(&self.evicted),
            bytes: read(&self.used),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[allow(clippy::cast_possible_truncation)]
    fn epoch(&self, uri: &Uri) -> &AtomicU64 {
        &self.epochs[self.hasher.hash_one(uri) as usize % EPOCHS]
    }

    fn invalidate(&self, uri: &Uri) {
        self.epoch(uri).fetch_add(1, Ordering::SeqCst);
        self.state().remove(uri, |_| true);
    }

    fn insert(&self, lookup: &Lookup, mut entry: Entry, body: &[u8]) {
        let uri = &lookup.uri;
        let vary = entry.vary.iter().map(|(_, v)| v.len() + ENTRY / 4);
        let keyed = entry.keyed.iter().map(Vec::len);
        let size = head_size(&entry.headers, uri.target.len() + uri.authority.len())
            + vary.chain(keyed).sum::<usize>()
            + body.len()
            + ENTRY;
        let size = size as u64;
        if size > self.options.max_bytes {
            return;
        }
        let mut state = self.state();
        if self.epoch(uri).load(Ordering::SeqCst) != lookup.epoch {
            return;
        }
        state.remove(uri, |e| {
            !e.is_fresh()
                || e.route == entry.route
                    && e.rule == entry.rule
                    && e.keyed == entry.keyed
                    && e.vary == entry.vary
        });
        while self.used.load(Ordering::Acquire) + size > self.options.max_bytes
            || state.uris.get(uri).is_some_and(|s| s.len() >= MAX_VARIANTS)
        {
            // Bytes of removed responses count until their last reader is done.
            let full = state.uris.get(uri).filter(|s| s.len() >= MAX_VARIANTS);
            if let Some(oldest) = full.and_then(|s| s.iter().map(|s| s.tick).min()) {
                state.order.remove(&oldest);
                if let Some(slots) = state.uris.get_mut(uri) {
                    slots.retain(|s| s.tick != oldest);
                }
            } else if !state.remove_oldest() {
                return;
            }
            self.evicted.fetch_add(1, Ordering::Relaxed);
        }
        self.used.fetch_add(size, Ordering::AcqRel);
        entry.body = Bytes::from_owner(Share {
            data: body.to_vec(),
            size,
            used: Arc::clone(&self.used),
        });
        state.tick += 1;
        let tick = state.tick;
        state.order.insert(tick, Arc::clone(uri));
        let slots = state.uris.entry(Arc::clone(uri)).or_default();
        slots.push(Slot {
            tick,
            entry: Arc::new(entry),
        });
        self.stored.fetch_add(1, Ordering::Relaxed);
    }

    fn find(&self, uri: &Arc<Uri>, matches: impl Fn(&Entry) -> bool) -> Option<Arc<Entry>> {
        let mut state = self.state();
        state.remove(uri, |e| !e.is_fresh());
        let state = &mut *state;
        let slots = state.uris.get_mut(uri)?;
        let slot = slots.iter_mut().rev().find(|s| matches(&s.entry))?;
        state.order.remove(&slot.tick);
        state.tick += 1;
        slot.tick = state.tick;
        state.order.insert(state.tick, Arc::clone(uri));
        Some(Arc::clone(&slot.entry))
    }
}

/// Removes what is stored for the URI of a request that changed it.
pub(crate) fn invalidate(cache: &ListenerCache, head: &RequestHead, status: StatusCode) {
    let safe = matches!(
        head.method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE
    );
    if !safe && (status.is_success() || status.is_redirection()) {
        cache.cache.invalidate(&Uri::new(cache, head));
    }
}

fn joined(headers: &HeaderMap, name: &HeaderName) -> Vec<u8> {
    let mut out = Vec::new();
    for value in headers.get_all(name) {
        // No header value contains a line break.
        out.extend_from_slice(value.as_bytes());
        out.push(b'\n');
    }
    if *name == header::ACCEPT_ENCODING {
        out.retain(|b| !matches!(b, b' ' | b'\t'));
        out.make_ascii_lowercase();
    }
    out
}

/// A request the cache may answer, and whose response it may keep.
pub(crate) struct Lookup {
    cache: Arc<ResponseCache>,
    uri: Arc<Uri>,
    route: Arc<str>,
    rule: usize,
    keyed: Vec<Vec<u8>>,
    /// The request as the backend would get it, before the changes of the rule.
    headers: HeaderMap,
    credentials: bool,
    epoch: u64,
    asked: Instant,
}

impl Lookup {
    pub(crate) fn new(
        cache: &ListenerCache,
        rule: &CacheRule,
        selected: &Selected,
        head: &RequestHead,
        headers: &HeaderMap,
        personal: bool,
    ) -> Option<Self> {
        if !matches!(head.method, Method::GET | Method::HEAD)
            || head.has_body
            || head.websocket
            || CacheControl::read(headers).no_store
        {
            return None;
        }
        let mut forwarded = Vec::new();
        for name in headers.keys() {
            let text = name.as_str();
            if rule.key_headers.contains(name) || rule.ignore_headers.contains(name) {
                continue;
            }
            if text.starts_with("x-forwarded-") && text != "x-forwarded-for" {
                let mut value = text.as_bytes().to_vec();
                value.push(b':');
                value.extend(joined(headers, name));
                forwarded.push(value);
            } else if !KNOWN.contains(&text) && !text.starts_with("sec-") {
                return None;
            }
        }
        forwarded.sort_unstable();
        let mut keyed: Vec<_> = rule
            .key_headers
            .iter()
            .map(|n| joined(headers, n))
            .collect();
        keyed.append(&mut forwarded);
        let matched = selected.matched();
        let uri = Arc::new(Uri::new(cache, head));
        let cache = Arc::clone(&cache.cache);
        Some(Lookup {
            epoch: cache.epoch(&uri).load(Ordering::SeqCst),
            cache,
            uri,
            route: matched.route,
            rule: matched.rule,
            keyed,
            headers: headers.clone(),
            credentials: personal
                || head.authentication.claims().is_some()
                || headers.contains_key(header::AUTHORIZATION)
                || headers.contains_key(header::COOKIE),
            asked: Instant::now(),
        })
    }

    pub(crate) fn find(&self, head_only: bool) -> Option<Reply> {
        let found = self.cache.find(&self.uri, |e| {
            e.route == self.route
                && e.rule == self.rule
                && e.keyed == self.keyed
                && (e.public || !self.credentials)
                && e.vary.iter().all(|(n, v)| joined(&self.headers, n) == *v)
        });
        let counter = if found.is_some() {
            &self.cache.hits
        } else {
            &self.cache.misses
        };
        counter.fetch_add(1, Ordering::Relaxed);
        let entry = found?;
        let age = (entry.age + entry.born.elapsed()).as_secs();
        let mut headers = entry.headers.clone();
        headers.insert(header::AGE, age.into());
        if entry.status == StatusCode::OK && not_modified(&self.headers, &headers) {
            for name in [
                header::CONTENT_TYPE,
                header::CONTENT_ENCODING,
                header::CONTENT_LANGUAGE,
                header::ACCEPT_RANGES,
            ] {
                headers.remove(name);
            }
            return Some(Reply {
                status: StatusCode::NOT_MODIFIED,
                headers,
                length: None,
                head_only,
                body: ReplyBody::full(Bytes::new()),
            });
        }
        let body = if head_only {
            Bytes::new()
        } else {
            entry.body.clone()
        };
        Some(Reply {
            status: entry.status,
            headers,
            length: Some(entry.body.len() as u64),
            head_only,
            body: ReplyBody::full(body),
        })
    }

    /// Keeps a copy of a response the client is about to get, when it may be stored. `delimited`
    /// says that its end can be told from a broken connection.
    pub(crate) fn fill(self, reply: &mut Reply, delimited: bool, budget: &Arc<dyn MemoryBudget>) {
        let most = self.cache.options.max_entry_bytes;
        if reply.head_only || !delimited || reply.length.is_some_and(|n| n > most as u64) {
            return;
        }
        let Some(entry) = self.entry(reply) else {
            return;
        };
        if reply.body.is_end_stream() {
            return self.cache.insert(&self, entry, b"");
        }
        let expected = reply.length.and_then(|n| usize::try_from(n).ok());
        let body = std::mem::replace(&mut reply.body, ReplyBody::full(Bytes::new()));
        reply.body = ReplyBody::layer(Filling {
            body,
            store: Some(Box::new(Store {
                lookup: self,
                entry,
                buffer: Buffer::growing(expected.unwrap_or(most)),
                budget: Arc::clone(budget),
            })),
        });
    }

    fn entry(&self, reply: &Reply) -> Option<Entry> {
        let headers = &reply.headers;
        let control = CacheControl::read(headers);
        if !matches!(
            reply.status.as_u16(),
            200 | 203 | 300 | 301 | 308 | 404 | 410
        ) || control.no_store
            || control.no_cache
            || control.private
            || self.credentials && !control.public
            || headers.contains_key(header::SET_COOKIE)
            || headers.contains_key(header::CONTENT_RANGE)
            || headers.contains_key(header::TRAILER)
        {
            return None;
        }
        let mut vary = Vec::new();
        for name in tokens(headers, &header::VARY).filter(|n| !n.is_empty()) {
            // `*` is no header name.
            let name = HeaderName::from_bytes(name.as_bytes())
                .ok()
                .filter(|n| n != "*")?;
            if !vary.iter().any(|(n, _)| *n == name) {
                let value = joined(&self.headers, &name);
                vary.push((name, value));
            }
        }
        if vary.len() > MAX_VARIANTS {
            return None;
        }
        // An answer made for one origin that does not say so.
        let allowed = headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN);
        if self.headers.contains_key(header::ORIGIN)
            && allowed.is_some_and(|v| v != "*")
            && !vary.iter().any(|(n, _)| *n == header::ORIGIN)
        {
            return None;
        }

        let now = SystemTime::now();
        let date = date(headers, &header::DATE);
        let lifetime = match control.s_maxage.or(control.max_age) {
            Some(seconds) => Duration::from_secs(seconds),
            None => date_expires(headers, date.unwrap_or(now))?,
        };
        let claimed = headers.get(header::AGE);
        let claimed = claimed.map_or(Some(0), |v| v.to_str().ok()?.parse().ok())?;
        let claimed = Duration::from_secs(claimed).checked_add(self.asked.elapsed())?;
        let apparent = date.and_then(|d| now.duration_since(d).ok());
        let age = claimed.max(apparent.unwrap_or_default());
        let left = lifetime.checked_sub(age).filter(|l| !l.is_zero())?;
        let mut kept = headers.clone();
        kept.remove(header::AGE);
        if date.is_none() {
            let value = httpdate::fmt_http_date(now);
            kept.insert(header::DATE, HeaderValue::from_str(&value).ok()?);
        }
        Some(Entry {
            route: Arc::clone(&self.route),
            rule: self.rule,
            keyed: self.keyed.clone(),
            vary,
            public: control.public,
            status: reply.status,
            headers: kept,
            body: Bytes::new(),
            born: Instant::now(),
            age,
            lifetime: left.min(self.cache.options.max_ttl),
        })
    }
}

fn date(headers: &HeaderMap, name: &HeaderName) -> Option<SystemTime> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().filter(|_| values.next().is_none())?;
    httpdate::parse_http_date(value.to_str().ok()?).ok()
}

/// The lifetime `Expires` gives.
fn date_expires(headers: &HeaderMap, date: SystemTime) -> Option<Duration> {
    self::date(headers, &header::EXPIRES)?
        .duration_since(date)
        .ok()
}

/// Whether the client has the stored response already.
fn not_modified(request: &HeaderMap, stored: &HeaderMap) -> bool {
    fn opaque(tag: &str) -> &str {
        tag.strip_prefix("W/").unwrap_or(tag)
    }
    if request.contains_key(header::IF_NONE_MATCH) {
        let tag = stored.get(header::ETAG).and_then(|v| v.to_str().ok());
        // A tag with a comma in it is not found, which only costs the body.
        return tokens(request, &header::IF_NONE_MATCH)
            .any(|t| t == "*" || tag.is_some_and(|tag| opaque(t) == opaque(tag)));
    }
    let since = date(request, &header::IF_MODIFIED_SINCE);
    let modified = date(stored, &header::LAST_MODIFIED);
    since.zip(modified).is_some_and(|(s, m)| m <= s)
}

struct Store {
    lookup: Lookup,
    entry: Entry,
    buffer: Buffer,
    budget: Arc<dyn MemoryBudget>,
}

/// Copies a response body on its way to the client and stores it when it is complete.
struct Filling {
    body: ReplyBody,
    store: Option<Box<Store>>,
}

impl Layer for Filling {
    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let frame = ready!(Pin::new(&mut self.body).poll_frame(cx));
        let Some(store) = &mut self.store else {
            return Poll::Ready(frame);
        };
        let fits = match &frame {
            None => true,
            Some(Ok(f)) => f.data_ref().is_some_and(|data| {
                let most = store.lookup.cache.options.max_entry_bytes;
                store.buffer.len() + data.len() <= most
                    && store.buffer.push(data, &*store.budget).is_ok()
            }),
            Some(Err(_)) => false,
        };
        if !fits {
            self.store = None;
        } else if (frame.is_none() || self.body.is_end_stream())
            && let Some(store) = self.store.take()
        {
            let Store {
                lookup,
                entry,
                buffer,
                ..
            } = *store;
            lookup.cache.insert(&lookup, entry, &buffer.finish());
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}
