//! HTTP/3 of the `HTTPS` listeners with `http3`: one UDP socket for each port, next to the TCP
//! one.
//!
//! A connection passes the rules of a TCP one: the CIDR lists, the rate and the caps for
//! connections and handshakes (counted apart from those of TCP), the pod budget, the listener
//! its SNI selects, and that listener's client authentication. It has an entry in the
//! connection table, so it drains, is evicted and is checked again after a snapshot like any
//! other. Three things differ:
//!
//! - the address of a first packet may be forged. A client proves it first when its address has
//!   a connection already, would be refused, or is subject to a rate, so that nobody can use up
//!   what belongs to another address;
//! - when the pod budget is spent the connection is refused at once; the client then uses TCP;
//! - sessions are not resumed, and a changed certificate drains the connections made with the
//!   old one.
//!
//! The certificates and client rules come from the current snapshot at each handshake, so a
//! change does not bind the socket again.

use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use fastwaf_gw_model::ListenerId;
use fastwaf_gw_model::ir::ClientAuth;
use fastwaf_http_core::{
    Http3Options, QuicAdmission, QuicDecision, QuicGuest, QuicLimits, QuicPeer, QuicSite, TlsScope,
};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use tokio_util::sync::CancellationToken;

use crate::Ctx;
use crate::budget::SourceReservation;
use crate::conn::{
    BindKey, CLIENT_CERT_EXPIRED, ConnInfo, ListenerState, Refusal, SourceSlot, source_key,
};
use crate::listeners::{
    Admitted, CLOSE_GRACE, admit, client_cert_expired, close_at_expiry, first_on,
    hold_peer_for_recheck, override_audit, refuse, refused_on, take_slot, unix_now,
};
use crate::metrics::l2;
use crate::mqtt::{ClientAuthState, PeerTls};
use crate::tls::{
    CLIENT_AUTH_HANDSHAKE_RESERVE, HandshakeResult, TLS_CONN_RESERVE, client_chain_reserve,
};

/// Serves HTTP/3 on `socket` until `stop`. The connections of that moment stay until they end.
pub(crate) async fn serve(
    socket: UdpSocket,
    key: BindKey,
    state: Arc<ListenerState>,
    ctx: Arc<Ctx>,
    stop: CancellationToken,
) {
    let Some(proxy) = ctx.http.proxy().cloned() else {
        tracing::error!(port = key.port, "HTTP/3 without an HTTP part");
        return;
    };
    let limits = QuicLimits {
        // The door counts them against the current snapshot.
        max_connections: usize::MAX,
        ..QuicLimits::default()
    };
    let door = Arc::new(Door {
        provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        key,
        state,
        ctx,
    });
    if let Err(error) = proxy.serve_quic(socket, limits, door, stop).await {
        tracing::error!(port = key.port, %error, "HTTP/3 stopped");
    }
}

struct Door {
    key: BindKey,
    state: Arc<ListenerState>,
    ctx: Arc<Ctx>,
    provider: Arc<CryptoProvider>,
}

impl QuicAdmission for Door {
    fn accept(&self, peer: SocketAddr, validated: bool) -> QuicDecision {
        let refused = QuicDecision::Refuse;
        let ctx = &self.ctx;
        let Some(snap) = ctx.store.load() else {
            return refused;
        };
        let Some((first, _)) = first_on(&snap, self.key) else {
            return refused;
        };
        let ip = peer.ip().to_canonical();
        let source = source_key(ip);
        if !validated
            && (self.state.holds(source)
                || first.ir.limits.conn_rate_per_source.is_some()
                || refused_on(ctx, &snap, self.key, ip).is_some())
        {
            return QuicDecision::Retry;
        }
        let tls = &snap.settings.tls;
        let Ok(turn) =
            self.state
                .take_handshake(tls.max_handshakes, tls.max_handshakes_per_source, source)
        else {
            handshake(ctx, &first.ir.name, HandshakeResult::Limited);
            return refused;
        };
        let Some(mut slot) = take_slot(ctx, &snap, self.key, &self.state, peer) else {
            return refused;
        };
        let http3 = || {
            let on = self.key.listeners(&snap);
            on.filter_map(|l| l.ir.http.as_ref()?.http3.as_ref())
        };
        let most = http3().map(|h| h.max_connections).max().unwrap_or(0);
        slot.full |= self.state.open() > most;
        let asks = self.key.listeners(&snap).any(|l| {
            let tls = l.ir.tls.as_ref();
            tls.is_some_and(|t| t.client_auth != ClientAuth::None)
        });
        let bytes = TLS_CONN_RESERVE
            + if asks {
                CLIENT_AUTH_HANDSHAKE_RESERVE
            } else {
                0
            };
        let limits = self.key.listeners(&snap).map(|l| &l.ir.limits);
        let percent = limits.map(|l| l.memory_percent_per_source()).max();
        // The core counts the windows and the streams.
        let Some(share) = ctx.budget.count_for(ip, percent.unwrap_or(100), bytes) else {
            refuse(ctx, &first.ir.name, ip, Refusal::Admission);
            return refused;
        };
        let Some(adm) = admit(ctx, &snap, slot, ctx.budget.try_reserve(bytes)) else {
            return refused;
        };
        // The name the client asks for comes later.
        let streams = http3().map(|h| h.max_concurrent_streams).min();
        let options = Http3Options {
            handshake_timeout: Duration::from_millis(u64::from(tls.handshake_ms)),
            max_concurrent_streams: streams.unwrap_or(1),
            client_memory_percent: percent,
            ..Http3Options::default()
        };
        let conn = Arc::clone(&adm.guard.conn);
        let choice = Arc::new(Choice {
            ctx: Arc::clone(ctx),
            conn: Arc::clone(&conn),
            shared: adm.shared,
            chosen: OnceLock::new(),
            failed: Mutex::new(None),
        });
        let Ok(tls) = server_config(&self.provider, &choice) else {
            return refused;
        };
        let arrival = Arrival {
            choice,
            visit: Some(Visit {
                ctx: Arc::clone(ctx),
                adm,
                _share: share,
                label: "tls",
                watch: None,
            }),
        };
        QuicDecision::Serve(Box::new(QuicGuest {
            tls,
            options,
            drain: conn.drain.clone(),
            kill: conn.kill.clone(),
            ready: Box::new(move |peer| arrival.ready(turn, peer)),
        }))
    }
}

fn server_config(
    provider: &Arc<CryptoProvider>,
    choice: &Arc<Choice>,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let mut config = ServerConfig::builder_with_provider(Arc::clone(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::clone(choice) as _)
        .with_cert_resolver(Arc::clone(choice) as _);
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

fn handshake(ctx: &Ctx, listener: &str, r: HandshakeResult) {
    ctx.metrics
        .handshakes
        .get_or_create(&l2("listener", listener, "result", r.as_str()))
        .inc();
}

/// The listener of a connection.
struct Chosen {
    id: ListenerId,
    config: Arc<ServerConfig>,
    verifier: Option<Arc<dyn ClientCertVerifier>>,
    client_auth: ClientAuthState,
}

/// Selects the listener by the name in the ClientHello and then acts for it.
struct Choice {
    ctx: Arc<Ctx>,
    conn: Arc<ConnInfo>,
    shared: bool,
    chosen: OnceLock<Result<Chosen, &'static str>>,
    failed: Mutex<Option<HandshakeResult>>,
}

impl std::fmt::Debug for Choice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Choice").finish_non_exhaustive()
    }
}

impl Choice {
    fn choose(&self, name: Option<&str>) -> Result<Chosen, &'static str> {
        let (ctx, conn) = (&self.ctx, &self.conn);
        let snap = ctx.store.load().ok_or("no_route")?;
        let l = snap
            .tls_listener_for(conn.key.port, name)
            .filter(|l| conn.key.serves(&l.ir))
            .ok_or("sni")?;
        if let Some(why) = ctx.refusal(&l.ir.limits, conn.source) {
            ctx.refuse_source("tcp", &l.ir.name, conn.source, why);
            return Err("denied");
        }
        let (Some(tls), Some(config)) = (&l.ir.tls, &l.tls) else {
            return Err("tls");
        };
        if self.shared {
            conn.set_listener(l.ir.id, &l.ir.name);
            override_audit(ctx, &l.ir.name, l.ir.current_mode(), conn.source);
            ctx.log_source(&l.ir.limits, &l.ir.name, conn.source);
        }
        conn.set_certificates(tls.certificates.clone());
        Ok(Chosen {
            id: l.ir.id,
            config: Arc::clone(config),
            verifier: l.client_verifier.clone(),
            client_auth: ClientAuthState::of(tls),
        })
    }

    fn chosen(&self) -> Option<&Chosen> {
        self.chosen.get()?.as_ref().ok()
    }

    fn verifier(&self) -> Option<&Arc<dyn ClientCertVerifier>> {
        self.chosen()?.verifier.as_ref()
    }

    fn fail(&self, r: HandshakeResult) {
        *crate::conn::lock(&self.failed) = Some(r);
    }
}

impl ResolvesServerCert for Choice {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // It is asked again when the client had to send another ClientHello.
        let chosen = self.chosen.get_or_init(|| self.choose(hello.server_name()));
        chosen.as_ref().ok()?.config.cert_resolver.resolve(hello)
    }
}

impl ClientCertVerifier for Choice {
    fn offer_client_auth(&self) -> bool {
        self.verifier().is_some_and(|v| v.offer_client_auth())
    }

    fn client_auth_mandatory(&self) -> bool {
        self.verifier().is_some_and(|v| v.client_auth_mandatory())
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.verifier().map_or(&[], |v| v.root_hint_subjects())
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let Some(v) = self.verifier() else {
            return Err(rustls::Error::NoCertificatesPresented);
        };
        v.verify_client_cert(end_entity, intermediates, now)
            .inspect_err(|e| {
                self.fail(HandshakeResult::from_error(&std::io::Error::other(
                    e.clone(),
                )));
            })
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier()
            .ok_or(rustls::Error::NoCertificatesPresented)?
            .verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier()
            .ok_or(rustls::Error::NoCertificatesPresented)?
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier()
            .map(|v| v.supported_verify_schemes())
            .unwrap_or_default()
    }
}

/// A connection during its handshake.
struct Arrival {
    choice: Arc<Choice>,
    visit: Option<Visit>,
}

impl Arrival {
    fn ready(mut self, turn: SourceSlot, peer: QuicPeer) -> Option<QuicSite> {
        drop(turn);
        let mut visit = self.visit.take()?;
        let conn = Arc::clone(&visit.adm.guard.conn);
        conn.mark_spoke();
        conn.touch();
        match self.checked(&mut visit, peer) {
            Ok(site) => Some(site(visit)),
            Err(label) => {
                visit.label = label;
                None
            }
        }
    }

    /// The rules for the client's certificate, as for a TCP connection.
    fn checked(
        &self,
        visit: &mut Visit,
        peer: QuicPeer,
    ) -> Result<impl FnOnce(Visit) -> QuicSite + use<>, &'static str> {
        let ctx = Arc::clone(&visit.ctx);
        let conn = Arc::clone(&visit.adm.guard.conn);
        let chosen = self.choice.chosen().ok_or("tls")?;
        let result = |r| handshake(&ctx, &visit.adm.name, r);
        let chain = peer.certificates;
        let mut expires = None;
        let mut names = 0;
        if let Some(leaf) = chain.first() {
            expires = crate::certid::not_after(leaf).filter(|t| unix_now() <= *t);
            if expires.is_none() {
                result(HandshakeResult::Expired);
                client_cert_expired(&ctx, &conn, "refuse");
                return Err(CLIENT_CERT_EXPIRED);
            }
            names = crate::certid::names_kept(leaf).ok_or_else(|| {
                result(HandshakeResult::CertNamesTooMany);
                "client_cert"
            })?;
            let allowed = &chosen.client_auth.client_sans;
            let sans = fastwaf_snapshot::tls::dns_sans(leaf);
            let any = |s: &String| allowed.iter().any(|a| a.eq_ignore_ascii_case(s));
            if !allowed.is_empty() && !sans.iter().any(any) {
                result(HandshakeResult::SanMismatch);
                return Err("client_san");
            }
        }
        result(HandshakeResult::Ok);
        let kept = TLS_CONN_RESERVE + client_chain_reserve(&chain, names);
        visit.adm.reservation.shrink_to(kept);
        let verified = chosen.client_auth.clone();
        let peer = PeerTls { chain, verified };
        if !hold_peer_for_recheck(&ctx.store, &ctx.audit, &conn, Some(peer)) {
            return Err("client_cert");
        }
        let own = chosen.id;
        let listener = ctx.http.on_listener(own).ok_or("no_route")?;
        Ok(move |mut visit: Visit| {
            visit.label = "closed";
            visit.watch = Some(watch(&ctx, &conn, expires));
            let port = conn.key.port;
            let name = conn.listener_name();
            let bytes = |direction| {
                let labels = l2("listener", name.clone(), "direction", direction);
                ctx.metrics.bytes.get_or_create(&labels).clone()
            };
            let (up, down) = (bytes("up"), bytes("down"));
            let store = Arc::clone(&ctx);
            QuicSite {
                listener,
                tls_scope: Some(TlsScope::new(move |host: &str| {
                    store.store.load().is_some_and(|s| {
                        s.tls_listener_for(port, Some(host))
                            .is_some_and(|l| l.ir.id == own)
                    })
                })),
                traffic: Some(Arc::new(move |received, sent| {
                    up.inc_by(received);
                    down.inc_by(sent);
                    if received + sent > 0 {
                        conn.touch();
                    }
                })),
                held: Box::new(visit),
            }
        })
    }
}

impl Drop for Arrival {
    fn drop(&mut self) {
        let Some(visit) = &mut self.visit else {
            return;
        };
        if let Some(Err(label)) = self.choice.chosen.get() {
            visit.label = label;
        }
        let failed = *crate::conn::lock(&self.choice.failed);
        let result = if visit.adm.guard.conn.kill.is_cancelled() {
            HandshakeResult::Evicted
        } else {
            failed.unwrap_or(HandshakeResult::Io)
        };
        handshake(&visit.ctx, &visit.adm.name, result);
    }
}

/// Closes a connection when its client certificate expires, and one that was asked to close
/// and does not.
fn watch(ctx: &Arc<Ctx>, conn: &Arc<ConnInfo>, expires: Option<i64>) -> tokio::task::AbortHandle {
    let (ctx, conn) = (Arc::clone(ctx), Arc::clone(conn));
    let task = tokio::spawn(async move {
        let grace = || {
            let flush = ctx.store.load().map_or(0, |s| s.settings.drain.flush_ms);
            Duration::from_millis(u64::from(flush)) + CLOSE_GRACE
        };
        tokio::select! {
            never = close_at_expiry(&ctx, &conn, expires) => match never {},
            () = conn.overdue(grace) => conn.kill.cancel(),
        }
    });
    task.abort_handle()
}

/// An admitted connection; counts its close.
struct Visit {
    ctx: Arc<Ctx>,
    adm: Admitted,
    _share: SourceReservation,
    label: &'static str,
    watch: Option<tokio::task::AbortHandle>,
}

impl Drop for Visit {
    fn drop(&mut self) {
        if let Some(watch) = &self.watch {
            watch.abort();
        }
        let conn = &self.adm.guard.conn;
        let label = match conn.close_reason() {
            Some(reason) => reason,
            None if conn.kill.is_cancelled() => "evicted",
            None if conn.drain.is_cancelled() => "drain",
            None => self.label,
        };
        self.ctx.metrics.close(&conn.listener_name(), label);
    }
}
