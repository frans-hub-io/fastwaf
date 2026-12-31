//! The proxy: configuration, and the path of one request through it.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Response, StatusCode, Version};
use http_body::Body as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::body::{BodyError, ClientBody, ReplyBody, Stall};
use crate::cache::{self, ListenerCache, Lookup};
use crate::canonical::{
    ConnectionInfo, RawRequest, RequestHead, SourceFilter, address, canonicalize, is_grpc,
};
use crate::client_addr::{ClientAddrOptions, ClientAddressSource};
use crate::framing::{FramingOptions, HeadLimits, Reject};
use crate::h2::{Http2Options, MIN_FRAME_SIZE};
use crate::headers::strip_hop_by_hop;
use crate::http3::AltSvc;
use crate::inspect::{
    ClientMemory, DenyResponse, Ending, HookFailure, Inspector, MemoryBudget, Refused, RequestEnd,
    Reservation, open, wants,
};
use crate::jwt::{self, Authentication};
use crate::mirror::{self, MirrorStats, Mirrors};
use crate::observe::{self, Watch};
use crate::path::PathOptions;
use crate::response::{Inspecting, Reply};
use crate::routes::{Auth, BackendTarget, BodyMode, Picker, RouteTable, Selected, WeightedBackend};
use crate::scopes::{HostScope, ScopeError, Scopes};
use crate::tunnel::Tunnel;
use crate::upstream::{Answer, BackendProtocol, Connector, SendError, Upstream, UpstreamOptions};
use crate::websocket::{self, Hook, Messages, WebSocketOptions};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Time limits of a listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// From the first byte of a request head to its end.
    pub head: Duration,
    /// Without a request.
    pub idle: Duration,
    /// Without progress inside a request, a response or a tunnel.
    pub stream_idle: Duration,
    /// Without progress inside a request body; `stream_idle` when absent.
    pub body_idle: Option<Duration>,
    /// While the client takes nothing of a response that waits for it; `stream_idle` when
    /// absent.
    pub write_stall: Option<Duration>,
    /// For each answer of the inspection.
    pub inspect: Duration,
    /// For the whole request, when the rule sets none.
    pub request: Option<Duration>,
    /// For requests in progress after the drain started.
    pub drain: Duration,
}

impl Timeouts {
    pub(crate) fn write_stall(&self) -> Duration {
        self.write_stall.unwrap_or(self.stream_idle)
    }
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            head: Duration::from_secs(10),
            idle: Duration::from_secs(60),
            stream_idle: Duration::from_secs(300),
            body_idle: None,
            write_stall: None,
            inspect: Duration::from_secs(5),
            request: None,
            drain: Duration::from_secs(30),
        }
    }
}

/// Settings of a listener. The defaults are strict.
#[derive(Clone, Debug, Default)]
pub struct ListenerOptions {
    /// Relaxations of the HTTP/1.1 framing filter.
    pub framing: FramingOptions,
    /// Bounds of request heads.
    pub limits: HeadLimits,
    /// Path normalisation.
    pub path: PathOptions,
    /// Time limits.
    pub timeouts: Timeouts,
    /// HTTP/2 limits.
    pub http2: Http2Options,
    /// Whose forwarding header is believed, and which one.
    pub client_addr: ClientAddrOptions,
    /// Whose requests are answered; others get 403. `None` answers every client.
    pub sources: Option<SourceFilter>,
    /// The share of the [`MemoryBudget`] that the requests of one client may hold, in percent;
    /// `None` sets no limit. Requests that a trusted proxy sends count for the clients it names.
    pub client_memory_percent: Option<u8>,
    /// Answers an HTTP/1.1 client that closed its sending side after the request. Otherwise
    /// that counts as leaving, and the request is given up at once.
    pub allow_half_close: bool,
    /// Stored responses, for rules with a [`Filter::Cache`](crate::Filter::Cache).
    pub cache: Option<ListenerCache>,
    /// Offers HTTP/3 to clients of this listener that come over TCP and TLS.
    pub alt_svc: Option<AltSvc>,
}

/// A listener: its settings and its current routes.
///
/// Several listeners of the Gateway API that share a port are one `Listener` with a
/// [`HostScope`] each. What applies before the host of a request is known comes from the
/// options given to [`Listener::new`]: framing, limits and timeout of the head, the idle and
/// drain limits of the connection, and HTTP/2.
#[derive(Debug)]
pub struct Listener {
    pub(crate) options: Arc<ListenerOptions>,
    scopes: ArcSwap<Scopes>,
}

impl Listener {
    /// A listener with its first routes.
    pub fn new(options: ListenerOptions, routes: RouteTable) -> Arc<Self> {
        let options = Arc::new(options);
        Arc::new(Listener {
            scopes: ArcSwap::from_pointee(Scopes::one(Arc::clone(&options), routes)),
            options,
        })
    }

    /// Serves every host with `routes` and the listener's own options, in place of the routes
    /// or scopes before; requests in progress keep theirs.
    pub fn set_routes(&self, routes: RouteTable) {
        let scopes = Scopes::one(Arc::clone(&self.options), routes);
        self.scopes.store(Arc::new(scopes));
    }

    /// Replaces the routes or scopes in one step; requests in progress keep theirs. On an
    /// error nothing changes. A request belongs to one scope: the one with its exact host, else
    /// the one with the longest wildcard, else the one without a hostname. Only the routes of
    /// that scope are searched, and without a scope the answer is 404.
    pub fn set_scopes(&self, scopes: Vec<HostScope>) -> Result<(), ScopeError> {
        self.scopes.store(Arc::new(Scopes::compile(scopes)?));
        Ok(())
    }

    /// The most memory one connection takes outside the [`MemoryBudget`], for the caller's
    /// reservation per connection: heads and copy buffers, without TLS. The streams of an
    /// HTTP/2 connection and its window are not part of it: each stream reserves its own share
    /// of the budget. The caller counts it for the client, see [`Proxy::count_connection`].
    pub fn connection_reserve(&self, http2: bool) -> u64 {
        let head = 2 * self.options.limits.max_bytes as u64;
        if http2 {
            2 * u64::from(self.options.http2.max_frame_size.max(MIN_FRAME_SIZE)) + head
        } else {
            head + 4 * 64 * 1024
        }
    }
}

/// The protocol of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// HTTP/1.1, or HTTP/2 when the connection starts with its preface. For connections
    /// without ALPN.
    Detect,
    /// HTTP/1.1 (ALPN `http/1.1`).
    Http1,
    /// HTTP/2 (ALPN `h2`).
    Http2,
}

/// What a connection did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnectionSummary {
    /// Accepted request heads.
    pub requests: u64,
    /// The refusal that ended an HTTP/1.1 connection.
    pub reject: Option<Reject>,
}

pub(crate) struct Inner {
    inspector: Arc<dyn Inspector>,
    pub(crate) budget: Arc<dyn MemoryBudget>,
    pub(crate) upstream: Upstream,
    pub(crate) picker: Picker,
    pub(crate) mirrors: Mirrors,
}

/// The HTTP reverse proxy: backends, inspection and memory budget for any number of
/// connections. Clones share everything.
#[derive(Clone)]
pub struct Proxy(Arc<Inner>);

pub(crate) enum Outcome {
    Reply(Response<ReplyBody>),
    Tunnel(Response<()>, Tunnel),
}

impl Proxy {
    /// A proxy. Every routed request goes through `inspector`.
    pub fn new(
        inspector: Arc<dyn Inspector>,
        budget: Arc<dyn MemoryBudget>,
        connector: Arc<dyn Connector>,
        upstream: UpstreamOptions,
    ) -> Self {
        Proxy(Arc::new(Inner {
            inspector,
            budget,
            mirrors: Mirrors::new(upstream.mirror),
            upstream: Upstream::new(upstream, connector),
            picker: Picker::new(),
        }))
    }

    /// Counts of mirrored requests, for metrics.
    pub fn mirror_stats(&self) -> MirrorStats {
        self.0.mirrors.stats()
    }

    /// Serves one accepted connection, after TLS, until it is closed.
    ///
    /// Cancelling `drain` ends keep-alive, sends `GOAWAY` and gives requests in progress
    /// [`Timeouts::drain`] to finish. Dropping the future closes the connection at once and
    /// ends everything that works for it.
    pub async fn serve<S>(
        &self,
        mut io: S,
        conn: ConnectionInfo,
        protocol: Protocol,
        listener: Arc<Listener>,
        drain: CancellationToken,
    ) -> ConnectionSummary
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let mut early = BytesMut::new();
        let http2 = match protocol {
            Protocol::Http1 => false,
            Protocol::Http2 => true,
            Protocol::Detect => {
                let detect = is_http2(&mut io, &mut early);
                tokio::select! {
                    found = tokio::time::timeout(listener.options.timeouts.head, detect) => {
                        match found {
                            Ok(Some(http2)) => http2,
                            // Nothing usable came in time; what came may still be a slow head.
                            Err(_) if !early.is_empty() => false,
                            _ => return ConnectionSummary::default(),
                        }
                    }
                    () = drain.cancelled() => return ConnectionSummary::default(),
                }
            }
        };
        let conn = Arc::new(conn);
        if http2 {
            let io = Replay { early, io };
            let requests = crate::h2::serve(self.clone(), listener, conn, io, &drain).await;
            ConnectionSummary {
                requests,
                reject: None,
            }
        } else {
            let (requests, reject) =
                crate::h1::serve(self.clone(), listener, conn, io, early, &drain).await;
            ConnectionSummary { requests, reject }
        }
    }

    /// The memory for `client`, which may hold `percent` of it.
    pub(crate) fn memory_of(&self, percent: Option<u8>, client: IpAddr) -> ClientMemory {
        ClientMemory {
            budget: Arc::clone(&self.0.budget),
            client,
            percent,
        }
    }

    /// The memory for a stream of `peer` whose head is not read yet.
    pub(crate) fn memory_of_peer(&self, options: &ListenerOptions, peer: IpAddr) -> ClientMemory {
        let mut memory = self.memory_of(options.client_memory_percent, peer);
        if options.client_addr.trusts(peer.to_canonical(), 1) {
            memory.percent = None;
        }
        memory
    }

    /// Counts `bytes`, which the caller has reserved for a connection of `peer`, as memory of
    /// that client; `None` when the client then holds more than its share
    /// ([`ListenerOptions::client_memory_percent`]). A trusted proxy has no share of its own.
    pub fn count_connection(
        &self,
        listener: &Listener,
        peer: IpAddr,
        bytes: u64,
    ) -> Option<Reservation> {
        self.memory_of_peer(&listener.options, peer).count(bytes)
    }

    /// The limit of a client that takes nothing.
    pub(crate) fn stall(&self, limit: Duration) -> Stall {
        Stall::new(limit, Arc::clone(&self.0.budget))
    }

    /// The answer to a request there is no memory for.
    pub(crate) fn overloaded(
        &self,
        conn: &ConnectionInfo,
        request: (&Method, &http::Uri),
        headers: &HeaderMap,
    ) -> Response<ReplyBody> {
        let status = StatusCode::SERVICE_UNAVAILABLE;
        self.unread(conn, Some(request), status, "no_memory");
        let shape = Shape {
            grpc: is_grpc(headers),
            head_only: true,
        };
        shape.status(status)
    }

    pub(crate) fn reject(&self, reject: Reject) -> Response<ReplyBody> {
        plain(reject.status())
    }

    /// [`Proxy::reject`] for a request that ends before [`Proxy::handle`].
    pub(crate) fn reject_unread(
        &self,
        conn: &ConnectionInfo,
        request: Option<(&Method, &http::Uri)>,
        reject: Reject,
    ) -> Response<ReplyBody> {
        self.unread(conn, request, reject.status(), reject);
        self.reject(reject)
    }

    pub(crate) fn refuse(
        &self,
        conn: &ConnectionInfo,
        request: (&Method, &http::Uri),
        status: StatusCode,
        reason: &'static str,
    ) -> Response<ReplyBody> {
        self.unread(conn, Some(request), status, reason);
        plain(status)
    }

    fn unread(
        &self,
        conn: &ConnectionInfo,
        request: Option<(&Method, &http::Uri)>,
        status: StatusCode,
        reason: impl std::fmt::Display,
    ) {
        observe::unread(self.0.inspector.observer(), conn, request, status, reason);
    }

    pub(crate) async fn handle(
        &self,
        listener: &Listener,
        conn: &ConnectionInfo,
        raw: RawRequest,
        body: ClientBody,
    ) -> Outcome {
        let offer = listener.options.alt_svc.as_ref();
        let offer = offer.filter(|_| conn.tls && raw.version != Version::HTTP_3);
        let mut watch = Watch::new(self.0.inspector.observer(), conn, &raw);
        let mut outcome = self.route(listener, conn, raw, body, &mut watch).await;
        watch.answered(match &outcome {
            Outcome::Reply(response) => response.status(),
            Outcome::Tunnel(response, _) => response.status(),
        });
        if let (Some(offer), Outcome::Reply(response)) = (offer, &mut outcome)
            && response.status() != StatusCode::MISDIRECTED_REQUEST
            && let Some(value) = offer.header()
        {
            // In place of one from the backend, which cannot know this port.
            response.headers_mut().insert(header::ALT_SVC, value);
        }
        outcome
    }

    async fn route(
        &self,
        listener: &Listener,
        conn: &ConnectionInfo,
        raw: RawRequest,
        mut body: ClientBody,
        watch: &mut Watch,
    ) -> Outcome {
        let started = Instant::now();
        let shape = Shape {
            grpc: is_grpc(&raw.headers),
            head_only: raw.method == Method::HEAD,
        };
        let fail = |watch: &mut Watch, status, reason| {
            watch.note(reason);
            Outcome::Reply(shape.status(status))
        };
        let request = match address(raw) {
            Ok(request) => request,
            Err(reject) => {
                watch.note_with(|| reject.to_string());
                return Outcome::Reply(self.reject(reject));
            }
        };
        if let Some(allowed) = &conn.tls_scope
            && !allowed.allows(&request.host)
        {
            return fail(watch, StatusCode::MISDIRECTED_REQUEST, "host_not_for_tls");
        }
        let Some(scope) = listener.scopes.load().find(&request.host) else {
            return fail(watch, StatusCode::NOT_FOUND, "no_route");
        };
        let options = &*scope.options;
        if let Some(sources) = &options.sources
            && !sources.allows(conn.peer.ip())
        {
            return fail(watch, StatusCode::FORBIDDEN, "source_denied");
        }
        let stream_idle = options.timeouts.stream_idle;
        body.set_idle(options.timeouts.body_idle.unwrap_or(stream_idle));
        let mut head = match canonicalize(request, conn, options.path, &options.client_addr) {
            Ok(head) => head,
            Err(reject) => {
                watch.note_with(|| reject.to_string());
                return Outcome::Reply(self.reject(reject));
            }
        };

        let memory = self.memory_of(options.client_memory_percent, head.client);
        let own = &listener.options;
        // The connection of a trusted proxy counts for nobody, so its request does for the
        // client it names.
        let named = own.client_addr.trusts(conn.peer.ip().to_canonical(), 1);
        let held = if named {
            let bytes = match head.version {
                Version::HTTP_2 | Version::HTTP_3 => own.http2.max_send_buffer as u64,
                _ => listener.connection_reserve(false),
            };
            let Some(held) = memory.count(bytes) else {
                return fail(watch, StatusCode::SERVICE_UNAVAILABLE, "no_memory");
            };
            Some(held)
        } else {
            None
        };

        let preflight = scope.routes.preflight(&head);
        let answered = preflight.is_some();
        let Some(selected) = preflight.or_else(|| scope.routes.select(&head)) else {
            return fail(watch, StatusCode::NOT_FOUND, "no_route");
        };
        let rule = Arc::clone(&selected.rule);
        scope.routes.hide_logins(&rule, &mut head);
        let mut guarded = Vec::new();
        if let ClientAddressSource::Single(name) = &options.client_addr.header {
            guarded.push(name.clone());
        }
        match &rule.auth {
            Some(Auth::Jwt(jwt)) => {
                guarded.extend(jwt.claim_headers.iter().map(|c| c.header.clone()))
            }
            Some(Auth::Oidc(login)) => {
                guarded.extend(login.claim_headers().iter().map(|c| c.header.clone()));
            }
            Some(Auth::Basic(basic)) => guarded.extend(basic.user_header.clone()),
            Some(Auth::External(external)) => {
                guarded.extend(external.response_headers.iter().cloned());
            }
            None => {}
        }
        body.guard_trailers(guarded);
        if !answered && let Some((status, headers)) = selected.redirect(&head, conn) {
            let mut response = plain(status);
            *response.headers_mut() = headers;
            if let Some(cors) = &rule.cors {
                cors.apply(&head.headers, response.headers_mut());
            }
            watch.note("redirect");
            return Outcome::Reply(response);
        }
        let affinity = rule.affinity.as_ref().filter(|_| !answered);
        let kept = affinity.and_then(|a| a.find(&head.headers, &rule.backends));
        let target = if answered {
            None
        } else {
            let reference = match kept {
                Some((reference, _)) => Some(reference),
                None => selected.pick(self.0.picker.next()),
            };
            let Some(reference) = reference else {
                return fail(watch, StatusCode::INTERNAL_SERVER_ERROR, "backend_invalid");
            };
            let backend = match &reference.target {
                BackendTarget::Invalid => {
                    return fail(watch, StatusCode::INTERNAL_SERVER_ERROR, "backend_invalid");
                }
                BackendTarget::Backend(b) if !b.has_endpoints() => {
                    return fail(watch, StatusCode::SERVICE_UNAVAILABLE, "no_backend");
                }
                BackendTarget::Backend(b) => b,
            };
            if head.websocket && backend.protocol() == BackendProtocol::Http2 {
                return fail(watch, StatusCode::BAD_GATEWAY, "websocket_over_http2");
            }
            Some((reference, backend))
        };

        head.matched = Some(selected.matched());
        head.body_inspectable = head.has_body && matches!(rule.body, BodyMode::Inspect { .. });
        let timeouts = rule.timeouts;
        let deadline = timeouts.request.or(options.timeouts.request);
        let deadline = deadline.and_then(|t| started.checked_add(t));
        let mut body_mode = rule.body;
        let mut visit = None;
        let claims = match &rule.auth {
            Some(auth @ (Auth::Jwt(_) | Auth::Oidc(_))) if !answered => Some(auth),
            _ => None,
        };
        if let Some(auth) = claims {
            let (found, claim_headers) = match auth {
                Auth::Jwt(jwt) => {
                    let found = by(deadline, jwt.authenticate(&head.headers)).await;
                    let Some(found) = found else {
                        watch.note("timeout");
                        return Outcome::Reply(shape.timeout());
                    };
                    (found, &jwt.claim_headers[..])
                }
                Auth::Oidc(login) => {
                    let (next, found) = login.visit(&head);
                    visit = Some((login, next));
                    (found, login.claim_headers())
                }
                Auth::Basic(_) | Auth::External(_) => (Authentication::None, &[][..]),
            };
            jwt::write_claims(claim_headers, found.claims(), &mut head.headers);
            if found.claims().is_none()
                && (visit.is_some() || matches!(found, Authentication::Failed(_)))
            {
                // The backend will not get this request, so its body is not worth reading.
                body_mode = BodyMode::Stream;
                head.body_inspectable = false;
            }
            head.authentication = found;
        }
        let head = Arc::new(head);

        let opened = open(
            &*self.0.inspector,
            Arc::clone(&head),
            options.timeouts.inspect,
        );
        let (opened, mut ending) = match opened {
            Ok(v) => v,
            Err(refused) => {
                watch.note("inspection_failed");
                return Outcome::Reply(shape.refused(refused).0);
            }
        };
        watch.routed(head.client, || opened.observer());
        let state = body.state();
        let inspected = opened.run(body, body_mode, &memory);
        let approved = match by(deadline, inspected).await {
            Some(Ok(approved)) => approved,
            Some(Err(refused)) => {
                match &refused {
                    Refused::Deny(_) => watch.forget(),
                    other => watch.note(other.reason()),
                }
                let (response, end) = shape.refused(refused);
                ending.set(end);
                return Outcome::Reply(finish(response, ending));
            }
            None => {
                watch.note("timeout");
                ending.set(RequestEnd::Timeout);
                return Outcome::Reply(finish(shape.timeout(), ending));
            }
        };

        let mut admitted = None;
        let mut user = None;
        let mut allowed = None;
        let refusal = match (visit, &head.authentication) {
            (Some((login, visit)), _) => match by(deadline, login.proceed(visit, &head)).await {
                Some(Ok(a)) => {
                    admitted = Some((login, a));
                    None
                }
                Some(Err(answer)) => Some(*answer),
                None => {
                    watch.note("timeout");
                    ending.set(RequestEnd::Timeout);
                    return Outcome::Reply(finish(shape.timeout(), ending));
                }
            },
            (None, Authentication::Failed(error)) => Some(jwt::refusal(*error)),
            (None, _) => {
                let asked = async {
                    match rule.auth.as_ref().filter(|_| !answered) {
                        Some(Auth::Basic(basic)) => {
                            user = Some((basic, basic.check(&head.headers).await?));
                        }
                        Some(Auth::External(external)) => {
                            let found = external.check(&self.0.upstream, &head).await?;
                            allowed = Some((external, found));
                        }
                        _ => {}
                    }
                    Ok::<_, Box<DenyResponse>>(())
                };
                match by(deadline, asked).await {
                    Some(answer) => answer.err().map(|a| *a),
                    None => {
                        watch.note("timeout");
                        ending.set(RequestEnd::Timeout);
                        return Outcome::Reply(finish(shape.timeout(), ending));
                    }
                }
            }
        };
        if let Some(refusal) = refusal {
            watch.note("authentication");
            let mut response = shape.respond(refusal, None);
            if let Some(cors) = &rule.cors {
                cors.apply(&head.headers, response.headers_mut());
            }
            return Outcome::Reply(finish(response, ending));
        }
        let Some((reference, backend)) = target else {
            watch.note("cors");
            let answer = rule.cors.as_ref().map(|c| c.answer(&head.headers));
            let (status, headers) = answer.unwrap_or_default();
            let mut response = plain(status);
            *response.headers_mut() = headers;
            return Outcome::Reply(finish(response, ending));
        };
        let backend_deadline = timeouts
            .backend_request
            .and_then(|t| Instant::now().checked_add(t));
        let deadline = match (deadline, backend_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        // A body still arriving has its own idle limit; the backend's starts after it.
        let quiet = async {
            loop {
                let sent = state.is_complete();
                tokio::time::sleep(stream_idle).await;
                if sent {
                    return;
                }
            }
        };
        let mut outgoing = approved.into_outgoing();
        if let Some(Auth::Jwt(jwt)) = &rule.auth {
            jwt.hide_token(&mut outgoing.headers);
        }
        let mut cookies = Vec::new();
        if let Some((login, admitted)) = admitted {
            login.admit(&admitted, &mut outgoing.headers);
            cookies = admitted.cookies;
        }
        // What only this user may see must not come from the cache for another one.
        let personal = user.is_some() || allowed.is_some();
        if let Some((basic, name)) = user {
            basic.admit(&name, &mut outgoing.headers);
        }
        if let Some((external, allowed)) = allowed {
            external.admit(&allowed, &mut outgoing.headers);
            cookies = allowed.cookies;
        }
        if let Some(affinity) = affinity {
            affinity.hide(&mut outgoing.headers);
        }
        let mut messages = None;
        if head.websocket {
            let session = ending.session();
            let timeout = options.timeouts.inspect;
            let hook = match wants(session, timeout, |i| i.websocket()).await {
                Ok(wanted) => wanted.map(|wanted| Hook {
                    session: Arc::clone(session),
                    timeout,
                    on_failure: wanted.on_failure,
                    max_message_bytes: wanted.max_message_bytes,
                }),
                Err(refused) => {
                    watch.note(refused.reason());
                    let (response, end) = shape.refused(refused);
                    ending.set(end);
                    return Outcome::Reply(finish(response, ending));
                }
            };
            if hook.is_some() || rule.websocket.is_some() {
                let extensions = header::SEC_WEBSOCKET_EXTENSIONS;
                outgoing.headers.remove(extensions);
                let sizes = rule.websocket.unwrap_or_else(|| {
                    let wanted = hook.as_ref().map_or(0, |h| h.max_message_bytes);
                    let d = WebSocketOptions::default();
                    WebSocketOptions {
                        max_frame_bytes: d.max_frame_bytes.max(wanted),
                        max_message_bytes: d.max_message_bytes.max(wanted),
                    }
                });
                messages = Some(Messages {
                    options: sizes,
                    hook,
                    budget: Arc::new(memory.clone()),
                });
            }
        }
        let mut way = Way {
            options,
            selected: &selected,
            reference,
            head: &head,
            shape,
            write_stall: options.timeouts.write_stall(),
            cookies,
            memory: &memory,
            held,
        };
        let lookup = options.cache.as_ref().zip(rule.cache.as_ref());
        let lookup = lookup.and_then(|(cache, rule)| {
            Lookup::new(cache, rule, &selected, &head, &outgoing.headers, personal)
        });
        if let Some(reply) = lookup.as_ref().and_then(|l| l.find(shape.head_only)) {
            watch.note("cache");
            return way.deliver(self, reply, ending).await;
        }
        if !rule.mirrors.is_empty() {
            mirror::start(&self.0, &selected, &mut outgoing, &memory);
        }
        let upstream = &self.0.upstream;
        let sent = upstream.send(
            outgoing,
            &selected,
            Some(reference),
            backend,
            kept.map(|(_, addr)| addr),
        );
        let sent = async {
            tokio::select! {
                answer = sent => Some(answer),
                () = quiet => None,
            }
        };
        let answer = match by(deadline, sent).await.flatten() {
            None => {
                watch.note("backend_timeout");
                ending.set(RequestEnd::Timeout);
                return Outcome::Reply(finish(shape.timeout(), ending));
            }
            Some(Err(error)) => {
                let refused = state.take_refused();
                watch.note(match (&refused, &error) {
                    (Some(refused), _) => refused.reason(),
                    (None, SendError::Client(_)) => "request_body",
                    (None, SendError::NoEndpoints | SendError::Connect) => "backend_unreachable",
                    (None, SendError::Backend) => "backend_failed",
                });
                let (response, end) = match (refused, error) {
                    (Some(refused), _) => shape.refused(refused),
                    (None, SendError::Client(e)) => shape.refused(Refused::Body(e)),
                    (None, SendError::NoEndpoints | SendError::Connect) => (
                        shape.status(StatusCode::SERVICE_UNAVAILABLE),
                        RequestEnd::GatewayError,
                    ),
                    (None, SendError::Backend) => (
                        shape.status(StatusCode::BAD_GATEWAY),
                        RequestEnd::GatewayError,
                    ),
                };
                ending.set(end);
                return Outcome::Reply(finish(response, ending));
            }
            Some(Ok((answer, addr))) => {
                if let Some(affinity) = affinity
                    && kept.is_none_or(|(_, first)| first != addr)
                {
                    way.cookies.extend(affinity.cookie(addr, conn.tls));
                }
                answer
            }
        };
        match answer {
            Answer::Upgraded(mut response, upgraded) => {
                let checked = messages.is_some() || head.version != Version::HTTP_11;
                let extended = messages.is_some()
                    && response
                        .headers()
                        .contains_key(header::SEC_WEBSOCKET_EXTENSIONS);
                if extended || checked && !websocket::accepted(&head.headers, response.headers()) {
                    ending.set(RequestEnd::GatewayError);
                    let response = shape.status(StatusCode::BAD_GATEWAY);
                    return Outcome::Reply(finish(response, ending));
                }
                clean_response(response.headers_mut());
                let reply = Reply {
                    status: response.status(),
                    headers: std::mem::take(response.headers_mut()),
                    length: None,
                    head_only: false,
                    body: ReplyBody::full(Bytes::new()),
                };
                match self
                    .inspect_response(options, &memory, &ending, reply)
                    .await
                {
                    Ok(reply) => *response.headers_mut() = reply.headers,
                    Err(refused) => {
                        let (response, end) = shape.refused(refused);
                        ending.set(end);
                        return Outcome::Reply(finish(response, ending));
                    }
                }
                selected.response_headers(Some(reference), response.headers_mut());
                way.add_cookies(response.headers_mut());
                let tunnel = Tunnel {
                    backend: upgraded,
                    ending,
                    idle: stream_idle,
                    messages,
                    _held: way.held.take(),
                };
                Outcome::Tunnel(response, tunnel)
            }
            Answer::Response(response) => {
                let (mut parts, body) = response.into_parts();
                let length = crate::framing::content_length(&parts.headers, false);
                let length = length.ok().flatten();
                let delimited = length.is_some()
                    || parts.version == Version::HTTP_2
                    || parts.headers.contains_key(header::TRANSFER_ENCODING);
                clean_response(&mut parts.headers);
                // Of an HTTP/1.1 connection the caller has reserved this already.
                let waits = match head.version {
                    Version::HTTP_2 | Version::HTTP_3 => body.read_ahead(),
                    _ => 0,
                };
                let Some(ahead) = memory.try_reserve(waits) else {
                    watch.note("no_memory");
                    ending.set(RequestEnd::GatewayError);
                    let response = shape.status(StatusCode::SERVICE_UNAVAILABLE);
                    return Outcome::Reply(finish(response, ending));
                };
                let mut reply = Reply {
                    status: parts.status,
                    headers: parts.headers,
                    length,
                    head_only: shape.head_only,
                    body: ReplyBody::backend(body, stream_idle, deadline),
                };
                reply.body.held.push(ahead);
                if let Some(cache) = &options.cache {
                    cache::invalidate(cache, &head, reply.status);
                }
                if let Some(lookup) = lookup {
                    lookup.fill(&mut reply, delimited, &memory);
                }
                way.deliver(self, reply, ending).await
            }
        }
    }

    async fn inspect_response(
        &self,
        options: &ListenerOptions,
        memory: &ClientMemory,
        ending: &Ending,
        reply: Reply,
    ) -> Result<Reply, Refused> {
        let timeout = options.timeouts.inspect;
        let session = ending.session();
        let Some(on_failure) = wants(session, timeout, |i| i.response()).await? else {
            return Ok(reply);
        };
        let inspecting = Inspecting {
            session,
            timeout,
            on_failure,
            budget: memory,
        };
        inspecting.run(reply).await
    }
}

/// What the way of a response back to the client depends on.
struct Way<'a> {
    options: &'a ListenerOptions,
    selected: &'a Selected,
    reference: &'a WeightedBackend,
    head: &'a RequestHead,
    shape: Shape,
    write_stall: Duration,
    /// Cookies of the proxy itself.
    cookies: Vec<HeaderValue>,
    memory: &'a ClientMemory,
    /// Memory of the exchange as a whole.
    held: Option<Reservation>,
}

impl Way<'_> {
    /// Adds the proxy's cookies. No cache may keep a response with them.
    fn add_cookies(&self, headers: &mut HeaderMap) {
        if self.cookies.is_empty() {
            return;
        }
        let no_store = HeaderValue::from_static("no-store");
        headers.insert(header::CACHE_CONTROL, no_store);
        for cookie in &self.cookies {
            headers.append(header::SET_COOKIE, cookie.clone());
        }
    }

    /// Inspects a response and applies the rule to it.
    async fn deliver(mut self, proxy: &Proxy, reply: Reply, mut ending: Ending) -> Outcome {
        let rule = &self.selected.rule;
        let inspected = proxy.inspect_response(self.options, self.memory, &ending, reply);
        let mut reply = match inspected.await {
            Ok(reply) => reply,
            Err(refused) => {
                let (response, end) = self.shape.refused(refused);
                ending.set(end);
                return Outcome::Reply(finish(response, ending));
            }
        };
        let request = &self.head.headers;
        let selected = self.selected;
        selected.response_headers(Some(self.reference), &mut reply.headers);
        if let Some(cors) = &rule.cors {
            cors.apply(request, &mut reply.headers);
        }
        if let Some(compression) = &rule.compression {
            compression.apply(&self.head.method, request, &mut reply, self.memory);
        }
        if let Some(length) = reply.length.filter(|_| self.shape.head_only) {
            reply.headers.insert(header::CONTENT_LENGTH, length.into());
        }
        self.add_cookies(&mut reply.headers);
        reply.body.stall = Some(self.write_stall);
        reply.body.held.extend(self.held.take());
        let mut response = Response::new(reply.body.ending(Some(ending)));
        *response.status_mut() = reply.status;
        *response.headers_mut() = reply.headers;
        Outcome::Reply(response)
    }
}

async fn by<F: Future>(deadline: Option<Instant>, future: F) -> Option<F::Output> {
    match deadline {
        Some(at) => tokio::time::timeout_at(at, future).await.ok(),
        None => Some(future.await),
    }
}

fn plain(status: StatusCode) -> Response<ReplyBody> {
    let mut response = Response::new(ReplyBody::full(Bytes::new()));
    *response.status_mut() = status;
    response
}

fn finish(response: Response<ReplyBody>, ending: Ending) -> Response<ReplyBody> {
    response.map(|body| body.ending(Some(ending)))
}

fn clean_response(headers: &mut HeaderMap) {
    // A backend that names an end-to-end header in `Connection` loses only the standard ones.
    if strip_hop_by_hop(headers).is_err() {
        headers.remove(header::CONNECTION);
        let _ = strip_hop_by_hop(headers);
    }
    headers.remove(header::CONTENT_LENGTH);
}

/// How the proxy's own responses to a request look.
#[derive(Clone, Copy)]
struct Shape {
    grpc: bool,
    head_only: bool,
}

impl Shape {
    fn status(self, status: StatusCode) -> Response<ReplyBody> {
        self.respond(DenyResponse::new(status), None)
    }

    fn timeout(self) -> Response<ReplyBody> {
        self.respond(DenyResponse::new(StatusCode::GATEWAY_TIMEOUT), Some(4))
    }

    /// A gRPC client gets the matching `grpc-status` in an HTTP 200, any other the response
    /// itself.
    fn respond(self, deny: DenyResponse, grpc_status: Option<u16>) -> Response<ReplyBody> {
        let mut headers = deny.headers;
        clean_response(&mut headers);
        headers.remove(header::TRAILER);
        if self.grpc {
            let code = grpc_status.unwrap_or(match deny.status.as_u16() {
                400 => 13,
                401 => 16,
                403 => 7,
                404 => 12,
                429 | 500 | 502 | 503 | 504 => 14,
                _ => 2,
            });
            let mut response = plain(StatusCode::OK);
            let grpc = HeaderValue::from_static("application/grpc");
            headers.insert(header::CONTENT_TYPE, grpc);
            headers.insert("grpc-status", code.into());
            *response.headers_mut() = headers;
            return response;
        }
        let body = if self.head_only {
            Bytes::new()
        } else {
            deny.body
        };
        let mut response = Response::new(ReplyBody::full(body));
        *response.status_mut() = if deny.status.is_informational() {
            StatusCode::FORBIDDEN
        } else {
            deny.status
        };
        *response.headers_mut() = headers;
        debug_assert!(response.body().size_hint().exact().is_some());
        response
    }

    fn refused(self, refused: Refused) -> (Response<ReplyBody>, RequestEnd) {
        let failed = RequestEnd::GatewayError;
        let (status, end) = match refused {
            Refused::Deny(response) => {
                return (self.respond(*response, None), RequestEnd::Completed);
            }
            Refused::Hook(HookFailure::Timeout) => {
                (StatusCode::SERVICE_UNAVAILABLE, RequestEnd::Timeout)
            }
            Refused::Hook(_) | Refused::NoMemory => (StatusCode::SERVICE_UNAVAILABLE, failed),
            Refused::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, RequestEnd::Completed),
            Refused::Body(BodyError::Rejected(reject)) => (reject.status(), RequestEnd::Completed),
            Refused::Body(BodyError::Idle | BodyError::Deadline) => {
                (StatusCode::REQUEST_TIMEOUT, RequestEnd::Timeout)
            }
            Refused::Body(BodyError::Aborted) => {
                (StatusCode::BAD_REQUEST, RequestEnd::ClientAborted)
            }
            Refused::Backend(BodyError::Idle | BodyError::Deadline) => {
                return (self.timeout(), RequestEnd::Timeout);
            }
            Refused::Body(_) | Refused::Backend(_) => (StatusCode::BAD_GATEWAY, failed),
        };
        (self.status(status), end)
    }
}

/// Reads until the start of the connection differs from the HTTP/2 preface or matches all of
/// it; `None` when the client leaves first.
async fn is_http2<S: AsyncRead + Unpin>(io: &mut S, early: &mut BytesMut) -> Option<bool> {
    loop {
        let n = early.len().min(PREFACE.len());
        if early[..n] != PREFACE[..n] {
            return Some(false);
        }
        if n == PREFACE.len() {
            return Some(true);
        }
        if io.read_buf(early).await.ok()? == 0 {
            return None;
        }
    }
}

/// A stream that first returns bytes already read from it.
struct Replay<S> {
    early: BytesMut,
    io: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Replay<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let me = self.get_mut();
        if me.early.is_empty() {
            return std::pin::Pin::new(&mut me.io).poll_read(cx, buf);
        }
        let n = me.early.len().min(buf.remaining());
        buf.put_slice(&me.early.split_to(n));
        std::task::Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Replay<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}
