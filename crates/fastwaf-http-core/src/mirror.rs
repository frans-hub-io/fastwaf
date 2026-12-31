//! The `RequestMirror` filter: copies of allowed requests for another backend.
//!
//! A copy is made of the request as the backend gets it, header changes and rewrite of the rule
//! included, and is sent once the inspection has allowed the whole request, body included. It
//! runs on its own: the request it was made from never waits for it, and its response is read
//! and dropped. What cannot be copied within the limits is not mirrored at all: a body longer
//! than [`MirrorOptions::max_body_bytes`], a request beyond [`MirrorOptions::max_concurrent`],
//! or one there is no memory for. A mirror never gets a part of a body. WebSocket handshakes and
//! requests the proxy answers itself are not mirrored.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::HeaderMap;
use http_body::Frame;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::body::{ForwardBody, Rest};
use crate::canonical::RequestHead;
use crate::headers::head_size;
use crate::inspect::{Buffer, ClientMemory, MemoryBudget as _, Reservation};
use crate::proxy::Inner;
use crate::routes::Selected;
use crate::upstream::{Answer, Backend, Outgoing};

/// The most of a mirror's response that is read, so that its connection can be used again.
const MAX_DISCARDED: u64 = 1024 * 1024;

/// `requestMirror` of an `HTTPRoute` or `GRPCRoute` filter.
#[derive(Clone, Debug)]
pub struct Mirror {
    /// Where the copies go.
    pub backend: Arc<Backend>,
    /// Of `denominator` requests, this many are mirrored. `percent: 5` is 5 of 100, and without
    /// `percent` and `fraction` it is 1 of 1.
    pub numerator: u32,
    /// Not 0 and not less than `numerator`.
    pub denominator: u32,
}

/// Limits of all mirrored requests of a [`Proxy`](crate::Proxy) together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MirrorOptions {
    /// Mirrored requests at a time, those whose body is still being read included.
    pub max_concurrent: usize,
    /// The longest body that is mirrored. Copies are charged to the
    /// [`MemoryBudget`](crate::MemoryBudget).
    pub max_body_bytes: usize,
    /// Time for one mirrored request, connection and response included.
    pub timeout: Duration,
}

impl Default for MirrorOptions {
    fn default() -> Self {
        MirrorOptions {
            max_concurrent: 100,
            max_body_bytes: 64 * 1024,
            timeout: Duration::from_secs(10),
        }
    }
}

/// What became of the requests that a filter chose for mirroring.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MirrorStats {
    /// The mirror answered.
    pub answered: u64,
    /// The mirror did not answer in time or at all.
    pub failed: u64,
    /// Not sent because of [`MirrorOptions::max_concurrent`] or a lack of memory.
    pub skipped_busy: u64,
    /// Not sent because of [`MirrorOptions::max_body_bytes`].
    pub skipped_too_large: u64,
    /// Not sent because the request was refused or broke off before its body was complete.
    pub abandoned: u64,
}

pub(crate) struct Mirrors {
    pub(crate) options: MirrorOptions,
    permits: Arc<Semaphore>,
    answered: AtomicU64,
    failed: AtomicU64,
    busy: AtomicU64,
    too_large: AtomicU64,
    abandoned: AtomicU64,
}

fn count(counter: &AtomicU64, n: usize) {
    counter.fetch_add(n as u64, Ordering::Relaxed);
}

impl Mirrors {
    pub(crate) fn new(options: MirrorOptions) -> Self {
        Mirrors {
            permits: Arc::new(Semaphore::new(
                options.max_concurrent.min(Semaphore::MAX_PERMITS),
            )),
            options,
            answered: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            busy: AtomicU64::new(0),
            too_large: AtomicU64::new(0),
            abandoned: AtomicU64::new(0),
        }
    }

    pub(crate) fn stats(&self) -> MirrorStats {
        let read = |c: &AtomicU64| c.load(Ordering::Relaxed);
        MirrorStats {
            answered: read(&self.answered),
            failed: read(&self.failed),
            skipped_busy: read(&self.busy),
            skipped_too_large: read(&self.too_large),
            abandoned: read(&self.abandoned),
        }
    }
}

/// One copy that waits for its body.
struct Shot {
    backend: Arc<Backend>,
    _permit: OwnedSemaphorePermit,
    _memory: Reservation,
}

/// The copies of one request.
struct Volley {
    proxy: Arc<Inner>,
    head: Arc<RequestHead>,
    headers: HeaderMap,
    selected: Selected,
    shots: Vec<Shot>,
}

impl Volley {
    /// Sends the copies, each in a task of its own.
    fn fire(self, body: &Bytes, trailers: Option<&HeaderMap>) {
        for shot in self.shots {
            let rest = trailers.map_or(Rest::End, |t| Rest::Trailers(t.clone()));
            let first = Some(body.clone()).filter(|b| !b.is_empty());
            let body = ForwardBody::new(first, rest, Some(body.len() as u64));
            let outgoing = Outgoing {
                head: Arc::clone(&self.head),
                headers: self.headers.clone(),
                body,
                state: Arc::default(),
            };
            let proxy = Arc::clone(&self.proxy);
            let selected = self.selected.clone();
            tokio::spawn(async move {
                // The whole value, with the permit and the memory, lives as long as the task.
                let shot = shot;
                let limit = proxy.mirrors.options.timeout;
                let sent = send(&proxy, outgoing, &selected, &shot.backend);
                let counter = match tokio::time::timeout(limit, sent).await {
                    Ok(true) => &proxy.mirrors.answered,
                    _ => &proxy.mirrors.failed,
                };
                count(counter, 1);
            });
        }
    }
}

async fn send(proxy: &Inner, request: Outgoing, selected: &Selected, backend: &Backend) -> bool {
    let sent = proxy
        .upstream
        .send(request, selected, None, backend, None)
        .await;
    let Ok((Answer::Response(response), _)) = sent else {
        return false;
    };
    let mut body = response.into_body();
    let mut left = MAX_DISCARDED;
    while let Some(Ok(frame)) = std::future::poll_fn(|cx| body.poll_next(cx)).await {
        let n = frame.data_ref().map_or(0, |d| d.len() as u64);
        match left.checked_sub(n) {
            Some(rest) => left = rest,
            None => break,
        }
    }
    true
}

/// Copies a body that is still on its way, and sends the mirrored requests when it is complete.
pub(crate) struct Tap {
    volley: Option<Volley>,
    memory: ClientMemory,
    buffer: Buffer,
    trailers: Option<HeaderMap>,
}

impl Tap {
    fn give_up(&mut self, counter: impl FnOnce(&Mirrors) -> &AtomicU64) {
        if let Some(v) = self.volley.take() {
            count(counter(&v.proxy.mirrors), v.shots.len());
        }
    }

    pub(crate) fn see(&mut self, frame: &Frame<Bytes>) {
        let Some(volley) = &self.volley else {
            return;
        };
        if let Some(data) = frame.data_ref() {
            if self.buffer.len() + data.len() > volley.proxy.mirrors.options.max_body_bytes {
                self.give_up(|m| &m.too_large);
            } else if self.buffer.push(data, &self.memory).is_err() {
                self.give_up(|m| &m.busy);
            }
        } else {
            self.trailers = frame.trailers_ref().cloned();
        }
    }

    pub(crate) fn complete(mut self) {
        if let Some(volley) = self.volley.take() {
            let buffer = std::mem::take(&mut self.buffer);
            volley.fire(&buffer.finish(), self.trailers.as_ref());
        }
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        self.give_up(|m| &m.abandoned);
    }
}

/// Starts mirroring an allowed request: at once when its body is already there, otherwise when
/// the last byte of it has gone to the backend.
pub(crate) fn start(
    proxy: &Arc<Inner>,
    selected: &Selected,
    request: &mut Outgoing,
    memory: &ClientMemory,
) {
    let mirrors = &proxy.mirrors;
    let chosen = selected.rule.mirrors.iter().filter(|m| {
        let at = proxy.picker.next() % u64::from(m.denominator);
        at < u64::from(m.numerator)
    });
    let chosen: Vec<_> = chosen.map(|m| Arc::clone(&m.backend)).collect();
    if chosen.is_empty() || request.head.websocket {
        return;
    }
    let most = mirrors.options.max_body_bytes;
    if request.body.length().is_some_and(|n| n > most as u64) {
        return count(&mirrors.too_large, chosen.len());
    }
    let target = request.head.path.len() + request.head.query.as_ref().map_or(0, String::len);
    let size = head_size(&request.headers, target) as u64;
    let mut shots = Vec::new();
    for backend in chosen {
        let permit = Arc::clone(&mirrors.permits).try_acquire_owned().ok();
        let Some((permit, memory)) = permit.zip(memory.try_reserve(size)) else {
            count(&mirrors.busy, 1);
            continue;
        };
        shots.push(Shot {
            backend,
            _permit: permit,
            _memory: memory,
        });
    }
    if shots.is_empty() {
        return;
    }
    let volley = Volley {
        proxy: Arc::clone(proxy),
        head: Arc::clone(&request.head),
        headers: request.headers.clone(),
        selected: selected.clone(),
        shots,
    };
    if let Some((body, trailers)) = request.body.whole() {
        return volley.fire(&body, trailers);
    }
    let expected = request.body.length().and_then(|n| usize::try_from(n).ok());
    match Buffer::new(expected.unwrap_or(most), memory) {
        Ok(buffer) => request.body.tap(Tap {
            volley: Some(volley),
            memory: memory.clone(),
            buffer,
            trailers: None,
        }),
        Err(_) => count(&mirrors.busy, volley.shots.len()),
    }
}
