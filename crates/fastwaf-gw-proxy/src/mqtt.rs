//! The MQTT host: an adapter from `fastwaf_mqtt::Subject` to the gateway policy
//! (`fastwaf_gw_model::MessageCtx`), and the loop that drives a `fastwaf_mqtt::Session`
//! between a client and a broker (contract §4.1, §4.2).
//!
//! [`SnapshotJudge`] implements `fastwaf_mqtt::Judge` with one `GatewayStore::load()` per call
//! (GW-1) and maps the outcome:
//!
//! | `Outcome` | `Verdict` |
//! |---|---|
//! | `enforced == false` | `Allow` |
//! | `Allow` | `Allow` |
//! | `Deny` or `RateLimited` | `Deny` |
//! | `CloseSession` | `Close` |
//!
//! [`serve`] drives the session: it decodes with `Session::decoder`, feeds frames to
//! `Session::process`, writes the returned actions in order, runs `Session::on_deadline` at
//! `Session::next_deadline`, and on a staged drain writes `Session::goodbye` (MQTT 5
//! DISCONNECT 0x8B). On an error it writes `Session::goodbye_for(&err)`: a CONNACK refusal
//! before the broker's CONNACK, a DISCONNECT after it. It never writes bytes that did not come
//! back as an action (GW-4). The session is created when the transport is established (TCP,
//! or TLS when terminated), so `connect_timeout` counts from there (GW-7).
//!
//! The broker is dialled only after the client's CONNECT has been read and accepted by the
//! session (a CONNECT the policy refuses never reaches a broker); when the dial fails the client
//! gets CONNACK Server unavailable (amendment A14).
//!
//! When the proxy itself ends a session after its CONNECT reached the broker (a revoked
//! identity, a client certificate that expired or no longer verifies, a refused MQTT 3.1.1
//! QoS 1 or 2 PUBLISH, a protocol error), it writes `Session::server_goodbye` (DISCONNECT 0x00)
//! to the broker before closing, so the broker discards the client's Will. A staged drain, a
//! timeout and a lost connection close the broker side without it. When the client certificate
//! expired, the goodbye of the drain carries reason 0x87 instead of 0x8B; when an idle session
//! makes room on a full listener, 0x89.
//!
//! The idle timeout of the listener counts bytes in either direction; once the client has a
//! Keep Alive, the timeout is at least one and a half Keep Alive periods.
//!
//! Memory (GW-9, GW-10): a direction does not read again until the actions of its last frames
//! are written (GW-11). The read buffer of a direction grows to the declared frame length only
//! after the growth is reserved from the pod budget. The session state (topic alias tables,
//! pending SUBSCRIBEs, refused QoS 2 ids, client packets held until the CONNACK,
//! `Session::state_bytes`) is reserved from the pod budget as it grows, in 4 KiB steps; growth
//! that cannot be reserved pauses the connection until bytes are free or `readStallMs`
//! passes, then closes it with `budget`. Held packets also stay in the connection's live
//! accounting until the CONNACK releases them (GW-7, amendment A10).
//!
//! Reload matrix, MQTT rows: every message is judged against the snapshot current at that
//! moment (GW-1), so a policy change, an `observe` override set or cleared, and a revoked
//! client id apply at the next message without closing other connections. A `passthrough`
//! override switches the connection to raw forwarding at the next frame boundary; clearing it
//! leaves the connection raw. On a TLS-terminated connection, a change of the listener's
//! client CA, `clientSans` or client authentication makes the next message re-check the
//! stored peer chain against the new verifier; a chain that no longer passes closes the
//! session with `Verdict::Close` (MQTT 5 DISCONNECT 0x87). A connection switched to raw
//! forwarding hands its peer chain to the connection, which is then re-checked at apply like
//! any raw TLS connection ([`crate::listeners::hold_peer_for_recheck`]).

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::BytesMut;
use fastwaf_core::Digest;
use fastwaf_gw_model::ir::{ClientAuth, ListenerMode, ListenerTlsIr, MqttLimitsIr};
use fastwaf_gw_model::{
    CompiledListener, ConnCtx, Decision, GatewayStore, ListenerId, MessageCtx, Operation, Outcome,
    RouteId,
};
use fastwaf_mqtt::{
    Action, Decoded, Direction, Judge, Limits, MqttError, QoS, Session, SessionView, Subject,
    Verdict,
};
use prometheus_client::metrics::counter::Counter;
use rustls::pki_types::{CertificateDer, UnixTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::audit::{Audit, AuditEvent};
use crate::budget::{Budget, Reservation};
use crate::conn::{CLIENT_CERT_EXPIRED, CapacityShare, ConnInfo, EVICTED_IDLE};
use crate::forward::{FwdSettings, SMALL_BUF, forward, write_all_stall};
use fastwaf_gw_model::policy::PeerCert;
use fastwaf_mqtt::CloseReason;

/// The codec limits of a route.
pub fn limits(ir: &MqttLimitsIr) -> Limits {
    Limits {
        max_packet_pre_auth: ir.max_packet_pre_auth,
        max_packet: ir.max_packet,
        max_topic_len: ir.max_topic_len,
        max_topic_levels: ir.max_topic_levels,
        max_client_id_len: ir.max_client_id_len,
        max_properties: ir.max_properties,
        max_user_properties: ir.max_user_properties,
        max_property_bytes: ir.max_property_bytes,
        max_filters_per_subscribe: ir.max_filters_per_subscribe,
        max_topic_aliases: ir.max_topic_aliases,
        max_inflight: ir.max_inflight,
        max_auth_steps: ir.max_auth_steps,
        connect_timeout_ms: ir.connect_timeout_ms,
        max_pre_connack_bytes: ir.max_pre_connack_bytes,
        max_pre_connack_packets: ir.max_pre_connack_packets,
    }
}

fn qos(q: QoS) -> u8 {
    q as u8
}

/// The policy messages a subject stands for: a CONNECT is judged as `Connect` and, with a
/// Will, as `Will`; a PUBLISH as `Publish` (client to broker) or `Deliver` (broker to client);
/// a SUBSCRIBE filter as `Subscribe`.
pub fn messages<'a>(subject: &Subject<'a>) -> Vec<MessageCtx<'a>> {
    match *subject {
        Subject::Connect { will, .. } => {
            let mut v = vec![MessageCtx {
                op: Operation::Connect,
                topic: "",
                qos: 0,
                retain: false,
                payload_len: 0,
            }];
            if let Some(w) = will {
                v.push(MessageCtx {
                    op: Operation::Will,
                    topic: w.topic,
                    qos: qos(w.qos),
                    retain: w.retain,
                    payload_len: w.payload_len,
                });
            }
            v
        }
        Subject::Publish {
            dir,
            topic,
            qos: q,
            retain,
            payload_len,
        } => vec![MessageCtx {
            op: match dir {
                Direction::ClientToServer => Operation::Publish,
                Direction::ServerToClient => Operation::Deliver,
            },
            topic,
            qos: qos(q),
            retain,
            payload_len,
        }],
        Subject::Subscribe { filter, qos: q } => vec![MessageCtx {
            op: Operation::Subscribe,
            topic: filter,
            qos: qos(q),
            retain: false,
            payload_len: 0,
        }],
    }
}

/// The verdict for one outcome (table above).
pub fn verdict(outcome: &Outcome) -> Verdict {
    if !outcome.enforced {
        return Verdict::Allow;
    }
    match outcome.decision {
        Decision::Allow => Verdict::Allow,
        Decision::Deny { .. } | Decision::RateLimited { .. } => Verdict::Deny,
        Decision::CloseSession { .. } => Verdict::Close,
    }
}

/// Combines the verdicts of one subject: any `Close` closes, else any `Deny` denies.
pub fn combine(verdicts: impl IntoIterator<Item = Verdict>) -> Verdict {
    verdicts
        .into_iter()
        .fold(Verdict::Allow, |acc, v| match (acc, v) {
            (Verdict::Close, _) | (_, Verdict::Close) => Verdict::Close,
            (Verdict::Deny, _) | (_, Verdict::Deny) => Verdict::Deny,
            _ => Verdict::Allow,
        })
}

fn op_label(op: Operation) -> &'static str {
    match op {
        Operation::Connect => "connect",
        Operation::Will => "will",
        Operation::Publish => "publish",
        Operation::Deliver => "deliver",
        Operation::Subscribe => "subscribe",
    }
}

fn decision_label(d: &Decision) -> &'static str {
    match d {
        Decision::Allow => "allow",
        Decision::Deny { .. } => "deny",
        Decision::RateLimited { .. } => "rate_limited",
        Decision::CloseSession { .. } => "close",
    }
}

/// The client authentication a Terminate listener had when a connection was accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientAuthState {
    /// `GW_CLIENT_CA` digest.
    pub client_ca: Option<Digest>,
    /// Allowed client certificate DNS SANs (empty: any).
    pub client_sans: Vec<String>,
    /// None, Optional or Required.
    pub client_auth: ClientAuth,
}

impl ClientAuthState {
    /// The client authentication of a listener's TLS settings.
    pub fn of(tls: &ListenerTlsIr) -> Self {
        ClientAuthState {
            client_ca: tls.client_ca,
            client_sans: tls.client_sans.clone(),
            client_auth: tls.client_auth,
        }
    }

    fn matches(&self, tls: &ListenerTlsIr) -> bool {
        self.client_ca == tls.client_ca
            && self.client_auth == tls.client_auth
            && self.client_sans == tls.client_sans
    }
}

/// The verified client of a TLS-terminated connection: the peer chain the handshake checked
/// and the client authentication it was checked against. After the listener's client CA or
/// `clientSans` change, the chain is checked again at the next message (reload matrix).
#[derive(Clone, Debug)]
pub struct PeerTls {
    /// Peer chain, leaf first; empty when the client sent no certificate.
    pub chain: Vec<CertificateDer<'static>>,
    /// The client authentication the chain was last verified against.
    pub verified: ClientAuthState,
}

impl PeerTls {
    /// Re-checks the chain when the client authentication of `listener` changed since it was
    /// last verified, and records the new state when it passes; `false` when it no longer
    /// passes.
    pub fn still_valid(&mut self, listener: &CompiledListener) -> bool {
        let Some(tls) = &listener.ir.tls else {
            return true;
        };
        if self.verified.matches(tls) {
            return true;
        }
        if chain_still_verifies(&self.chain, listener) {
            self.verified = ClientAuthState::of(tls);
            return true;
        }
        false
    }
}

/// Whether `chain` passes the client authentication of `listener` now.
pub fn chain_still_verifies(
    chain: &[CertificateDer<'static>],
    listener: &CompiledListener,
) -> bool {
    let Some(tls) = &listener.ir.tls else {
        return true;
    };
    if tls.client_auth == ClientAuth::None {
        return true;
    }
    let Some((leaf, intermediates)) = chain.split_first() else {
        return tls.client_auth == ClientAuth::Optional;
    };
    let Some(verifier) = &listener.client_verifier else {
        return false;
    };
    if verifier
        .verify_client_cert(leaf, intermediates, UnixTime::now())
        .is_err()
    {
        return false;
    }
    if tls.client_sans.is_empty() {
        return true;
    }
    let sans = fastwaf_snapshot::tls::dns_sans(leaf);
    sans.iter()
        .any(|s| tls.client_sans.iter().any(|a| a.eq_ignore_ascii_case(s)))
}

/// The policy hook of one MQTT connection.
pub struct SnapshotJudge {
    /// The store loaded at every decision.
    pub store: Arc<GatewayStore>,
    /// Listener of the connection.
    pub listener: ListenerId,
    /// Listener name (audit).
    pub listener_name: String,
    /// Route of the connection.
    pub route: RouteId,
    /// Peer address.
    pub source: IpAddr,
    /// Verified client certificate SANs.
    pub tls_peer_sans: Vec<String>,
    /// Audit output.
    pub audit: Audit,
    /// Clock origin for `now_ms`.
    pub epoch: Instant,
    /// The verified client of a TLS-terminated connection.
    pub peer: Option<PeerTls>,
    /// Names of the verified client certificate (identity binding).
    pub peer_cert: Option<PeerCert>,
}

impl SnapshotJudge {
    /// The connection's listener mode in the current snapshot, on the system clock (an
    /// override past its `overrideUntil` is `ENFORCE`).
    pub fn mode(&self) -> Option<ListenerMode> {
        self.store
            .load()
            .and_then(|s| s.listener(self.listener).map(|l| l.ir.current_mode()))
    }

    /// Re-checks the stored peer chain when the listener's client authentication changed
    /// since it was last verified; `false` when it no longer passes.
    fn peer_still_valid(&mut self, listener: Option<&CompiledListener>) -> bool {
        let (Some(peer), Some(listener)) = (&mut self.peer, listener) else {
            return true;
        };
        peer.still_valid(listener)
    }
}

impl std::fmt::Debug for SnapshotJudge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotJudge")
            .field("listener", &self.listener)
            .field("route", &self.route)
            .finish_non_exhaustive()
    }
}

impl Judge for SnapshotJudge {
    fn judge(&mut self, session: &SessionView<'_>, subject: &Subject<'_>) -> Verdict {
        let Some(snapshot) = self.store.load() else {
            return Verdict::Close;
        };
        if !self.peer_still_valid(snapshot.listener(self.listener)) {
            self.audit.emit(AuditEvent {
                kind: "client_cert_recheck",
                listener: self.listener_name.clone(),
                route: Some(self.route.0),
                source: Some(self.source),
                mode: Some("close"),
                client_id: session.client_id.map(str::to_owned),
                enforced: Some(true),
                ..AuditEvent::default()
            });
            return Verdict::Close;
        }
        let (client_id, username) = match *subject {
            Subject::Connect {
                client_id,
                username,
                ..
            } => (Some(client_id), username),
            _ => (session.client_id, session.username),
        };
        let conn = ConnCtx {
            listener: self.listener,
            route: self.route,
            source: self.source,
            tls_peer_sans: &self.tls_peer_sans,
            client_id,
            username,
            authenticated: session.authenticated,
            peer_cert: self.peer_cert.as_ref(),
        };
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut out = Vec::with_capacity(2);
        for msg in messages(subject) {
            let outcome = snapshot.decide(&conn, &msg, now_ms);
            self.audit.mqtt(
                &self.listener_name,
                self.source,
                snapshot.route(self.route).map(|r| &r.ir),
                op_label(msg.op),
                msg.topic,
                decision_label(&outcome.decision),
                outcome.enforced,
            );
            if outcome.audit {
                self.audit.emit(AuditEvent {
                    kind: "mqtt_decision",
                    listener: self.listener_name.clone(),
                    route: Some(self.route.0),
                    source: Some(self.source),
                    mode: Some(decision_label(&outcome.decision)),
                    op: Some(op_label(msg.op)),
                    topic: (!msg.topic.is_empty()).then(|| msg.topic.to_owned()),
                    client_id: client_id.map(str::to_owned),
                    enforced: Some(outcome.enforced),
                    ..AuditEvent::default()
                });
            }
            out.push(verdict(&outcome));
        }
        combine(out)
    }
}

/// Close-reason label of an MQTT connection.
pub type CloseLabel = &'static str;

/// MQTT 5 DISCONNECT reason Not authorized.
const NOT_AUTHORIZED: u8 = 0x87;
/// MQTT 5 DISCONNECT reason Server busy.
const SERVER_BUSY: u8 = 0x89;

/// Granularity of the session-state reservation.
const STATE_STEP: u64 = 4 * 1024;

/// The pod-budget reservation that covers the session state (topic aliases, pending
/// SUBSCRIBEs, refused QoS 2 ids), grown after each frame that enlarged it (GW-9, GW-10).
struct StateBudget {
    held: Option<Reservation>,
}

impl StateBudget {
    /// Makes the reservation cover `session.state_bytes()`. Growth that cannot be reserved
    /// pauses the connection (nothing is read) until bytes are free or `read_stall` passes.
    async fn cover(
        &mut self,
        session: &Session,
        budget: &Arc<Budget>,
        s: FwdSettings,
    ) -> Result<(), CloseLabel> {
        let want = (session.state_bytes() as u64).div_ceil(STATE_STEP) * STATE_STEP;
        let held = self.held.as_ref().map_or(0, Reservation::bytes);
        if want > held {
            let extra = want - held;
            let r = match budget.try_reserve(extra) {
                Some(r) => r,
                None => budget
                    .reserve_wait(extra, s.read_stall)
                    .await
                    .ok_or("budget")?,
            };
            match &mut self.held {
                Some(h) => h.merge(r),
                None => self.held = Some(r),
            }
        } else if let Some(h) = &mut self.held
            && held > want + 4 * STATE_STEP
        {
            h.shrink_to(want);
        }
        Ok(())
    }

    fn bytes(&self) -> u64 {
        self.held.as_ref().map_or(0, Reservation::bytes)
    }
}

/// Whether the proxy ends the session itself for `reason`, so the broker gets
/// `Session::server_goodbye` and discards the Will.
fn proxy_decided(reason: CloseReason) -> bool {
    matches!(
        reason,
        CloseReason::Revoked | CloseReason::DeniedNoNack | CloseReason::Protocol
    )
}

/// Writes `bye` to the broker within `flush`, before a close the proxy decided.
async fn bye_upstream<U: AsyncWrite + Unpin>(
    upstream: &mut U,
    bye: Option<bytes::Bytes>,
    conn: &ConnInfo,
    s: FwdSettings,
) {
    if let Some(b) = bye {
        conn.add_buffered(b.len() as u64);
        let _ = write_all_stall(upstream, &b, s.flush, conn).await;
    }
}

async fn run_actions<C, U>(
    actions: Vec<Action>,
    client: &mut C,
    upstream: &mut U,
    server_bye: Option<bytes::Bytes>,
    conn: &ConnInfo,
    s: FwdSettings,
) -> Result<(), CloseLabel>
where
    C: AsyncWrite + Unpin,
    U: AsyncWrite + Unpin,
{
    for a in actions {
        match a {
            Action::ToServer(b) => {
                conn.add_buffered(b.len() as u64);
                write_all_stall(upstream, &b, s.write_stall, conn)
                    .await
                    .map_err(|e| e.label())?;
            }
            Action::ToClient(b) => {
                conn.add_buffered(b.len() as u64);
                write_all_stall(client, &b, s.write_stall, conn)
                    .await
                    .map_err(|e| e.label())?;
            }
            Action::Close { to_client, reason } => {
                if let Some(b) = to_client {
                    conn.add_buffered(b.len() as u64);
                    let _ = write_all_stall(client, &b, s.flush, conn).await;
                }
                if proxy_decided(reason) {
                    bye_upstream(upstream, server_bye, conn, s).await;
                }
                return Err(reason.label());
            }
        }
    }
    Ok(())
}

/// One direction's read buffer with its budget reservation above [`SMALL_BUF`].
struct DirBuf {
    buf: BytesMut,
    grown: Option<Reservation>,
    allocated: usize,
}

impl DirBuf {
    fn new() -> Self {
        let buf = BytesMut::with_capacity(SMALL_BUF);
        let allocated = buf.capacity();
        DirBuf {
            buf,
            grown: None,
            allocated,
        }
    }

    /// The largest capacity the buffer showed since it was last allocated fresh: frames split
    /// off the front shrink the visible capacity while the allocation stays.
    fn allocated(&mut self) -> usize {
        self.allocated = self.allocated.max(self.buf.capacity());
        self.allocated
    }

    /// Makes room for a frame of `total` bytes, reserving the growth first.
    async fn ensure(
        &mut self,
        total: usize,
        budget: &Arc<Budget>,
        s: FwdSettings,
    ) -> Result<(), CloseLabel> {
        let held = SMALL_BUF
            + self
                .grown
                .as_ref()
                .map_or(0, |r| usize::try_from(r.bytes()).unwrap_or(0));
        if total > held {
            let extra = (total - SMALL_BUF) as u64;
            let r = match budget.try_reserve(extra) {
                Some(r) => r,
                None => budget
                    .reserve_wait(extra, s.read_stall)
                    .await
                    .ok_or("budget")?,
            };
            self.grown = Some(r);
        }
        self.buf
            .reserve(total.saturating_sub(self.buf.len()).max(1));
        Ok(())
    }

    fn shrink(&mut self) {
        if self.buf.is_empty() && self.grown.is_some() {
            self.grown = None;
            self.buf = BytesMut::with_capacity(SMALL_BUF);
            self.allocated = self.buf.capacity();
        }
    }
}

/// What a burst of frames ended with.
enum Step {
    /// Every whole frame was handled; read more.
    More,
    /// The listener is under a `passthrough` override now: forward raw from here on.
    Raw,
}

/// Feeds every whole frame in `dbuf` to the session and writes the actions. Before each
/// frame (a frame boundary) the listener mode is read from the current snapshot: a
/// `passthrough` override switches the connection to raw forwarding (reload matrix).
#[allow(clippy::too_many_arguments)]
async fn drain_frames<C, U>(
    dir: Direction,
    dbuf: &mut DirBuf,
    session: &mut Session,
    judge: &mut SnapshotJudge,
    state: &mut StateBudget,
    client: &mut C,
    upstream: &mut U,
    conn: &ConnInfo,
    budget: &Arc<Budget>,
    s: FwdSettings,
) -> Result<Step, CloseLabel>
where
    C: AsyncWrite + Unpin,
    U: AsyncWrite + Unpin,
{
    loop {
        if dbuf.buf.is_empty() {
            dbuf.shrink();
            return Ok(Step::More);
        }
        if judge.mode() == Some(ListenerMode::Passthrough) {
            return Ok(Step::Raw);
        }
        let decoded = session.decoder(dir).decode(&mut dbuf.buf);
        match decoded {
            Ok(Decoded::Frame(frame)) => {
                let held = session.held_bytes() as u64;
                conn.sub_buffered(frame.raw.len() as u64);
                let result = session.process(dir, frame, Instant::now(), judge);
                let now_held = session.held_bytes() as u64;
                if now_held > held {
                    conn.add_buffered(now_held - held);
                } else {
                    conn.sub_buffered(held - now_held);
                }
                let actions = match result {
                    Ok(a) => a,
                    Err(e) => {
                        return Err(goodbye(session, &e, client, Some(upstream), conn, s).await);
                    }
                };
                let bye = session.server_goodbye();
                run_actions(actions, client, upstream, bye, conn, s).await?;
                state.cover(session, budget, s).await?;
            }
            Ok(Decoded::NeedMore { total }) => {
                dbuf.ensure(total, budget, s).await?;
                return Ok(Step::More);
            }
            Err(e) => return Err(goodbye(session, &e, client, Some(upstream), conn, s).await),
        }
    }
}

/// Sends the session's goodbye for `err` (a CONNACK refusal before the broker's CONNACK, a
/// DISCONNECT after it) and returns the close label. A protocol error (not a timeout) also
/// sends `Session::server_goodbye` to the broker, when there is one.
async fn goodbye<C: AsyncWrite + Unpin, U: AsyncWrite + Unpin>(
    session: &Session,
    err: &MqttError,
    client: &mut C,
    upstream: Option<&mut U>,
    conn: &ConnInfo,
    s: FwdSettings,
) -> CloseLabel {
    if let Some(bye) = session.goodbye_for(err) {
        conn.add_buffered(bye.len() as u64);
        let _ = write_all_stall(client, &bye, s.flush, conn).await;
    }
    let timeout = matches!(err, MqttError::Timeout(_));
    if !timeout && let Some(up) = upstream {
        bye_upstream(up, session.server_goodbye(), conn, s).await;
    }
    if timeout { "timeout" } else { "protocol" }
}

/// The goodbye of a drain: DISCONNECT 0x8B to an MQTT 5 client, or 0x89 when the session was
/// idle and makes room on a full listener. When its client certificate expired it gets 0x87, and
/// the broker gets `Session::server_goodbye`, as when a certificate no longer verifies.
async fn drain_goodbye<C, U>(
    session: &mut Session,
    client: &mut C,
    upstream: &mut U,
    conn: &ConnInfo,
    s: FwdSettings,
) where
    C: AsyncWrite + Unpin,
    U: AsyncWrite + Unpin,
{
    let server_bye = session.server_goodbye();
    let actions = session.goodbye();
    let actions = match conn.close_reason() {
        Some(CLIENT_CERT_EXPIRED) => {
            bye_upstream(upstream, server_bye, conn, s).await;
            with_reason(actions, NOT_AUTHORIZED)
        }
        Some(EVICTED_IDLE) => with_reason(actions, SERVER_BUSY),
        _ => actions,
    };
    let _ = run_actions(actions, client, upstream, None, conn, s).await;
}

/// `actions` with the reason code of every DISCONNECT for the client replaced by `code`.
fn with_reason(actions: Vec<Action>, code: u8) -> Vec<Action> {
    actions
        .into_iter()
        .map(|a| match a {
            Action::Close {
                to_client: Some(_),
                reason,
            } => Action::Close {
                to_client: Some(bytes::Bytes::copy_from_slice(&[0xE0, 0x01, code])),
                reason,
            },
            a => a,
        })
        .collect()
}

/// Answers a client whose broker could not be dialled, or closed or failed before its CONNACK
/// (amendment A14): the session's CONNACK with Server unavailable (MQTT 5 0x88, MQTT 3.1.1
/// return code 3) is written and the write side is shut down. Nothing is written when the
/// session has not seen a CONNECT or is past its CONNACK.
async fn server_unavailable<W>(session: &mut Session, cw: &mut W, conn: &ConnInfo, s: FwdSettings)
where
    W: AsyncWrite + Unpin,
{
    if let Some(bye) = session.server_unavailable(None) {
        conn.add_buffered(bye.len() as u64);
        if write_all_stall(cw, &bye, s.flush, conn).await.is_ok() {
            let _ = tokio::time::timeout(s.flush, cw.shutdown()).await;
        }
    }
}

/// Byte counters of a connection, for the raw handoff.
#[derive(Clone, Copy, Debug)]
pub struct Counters<'a> {
    /// Client to upstream.
    pub up: &'a Counter,
    /// Upstream to client.
    pub down: &'a Counter,
}

/// What the wait for the client's CONNECT ended with.
enum First {
    /// The CONNECT was accepted; these actions forward it.
    Connect(Vec<Action>),
    /// The listener is under a `passthrough` override: forward raw from the first byte.
    Raw,
}

/// Reads the client's first frame and passes it to the session, until the session forwards a
/// CONNECT. Every other outcome ends the connection with its label.
#[allow(clippy::too_many_arguments)]
async fn await_connect<R, W>(
    cr: &mut R,
    cw: &mut W,
    cbuf: &mut DirBuf,
    session: &mut Session,
    judge: &mut SnapshotJudge,
    conn: &ConnInfo,
    budget: &Arc<Budget>,
    s: FwdSettings,
    up: &Counter,
) -> Result<First, CloseLabel>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut none = tokio::io::sink();
    loop {
        if !cbuf.buf.is_empty() {
            if judge.mode() == Some(ListenerMode::Passthrough) {
                return Ok(First::Raw);
            }
            match session
                .decoder(Direction::ClientToServer)
                .decode(&mut cbuf.buf)
            {
                Ok(Decoded::Frame(frame)) => {
                    conn.sub_buffered(frame.raw.len() as u64);
                    let actions = match session.process(
                        Direction::ClientToServer,
                        frame,
                        Instant::now(),
                        judge,
                    ) {
                        Ok(a) => a,
                        Err(e) => {
                            return Err(goodbye(
                                session,
                                &e,
                                cw,
                                None::<&mut tokio::io::Sink>,
                                conn,
                                s,
                            )
                            .await);
                        }
                    };
                    if actions.iter().any(|a| matches!(a, Action::Close { .. })) {
                        return Err(run_actions(actions, cw, &mut none, None, conn, s)
                            .await
                            .err()
                            .unwrap_or("protocol"));
                    }
                    return Ok(First::Connect(actions));
                }
                Ok(Decoded::NeedMore { total }) => cbuf.ensure(total, budget, s).await?,
                Err(e) => {
                    return Err(
                        goodbye(session, &e, cw, None::<&mut tokio::io::Sink>, conn, s).await,
                    );
                }
            }
        }
        let deadline = session.next_deadline();
        let sleep = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = conn.kill.cancelled() => return Err("evicted"),
            () = conn.drain.cancelled() => return Err("drain"),
            () = sleep => {
                if let Err(e) = session.on_deadline(Instant::now()) {
                    return Err(goodbye(session, &e, cw, None::<&mut tokio::io::Sink>, conn, s).await);
                }
            }
            r = cr.read_buf(&mut cbuf.buf) => match r {
                Ok(0) => return Err("client"),
                Ok(n) => {
                    conn.touch();
                    conn.mark_spoke();
                    conn.add_buffered(n as u64);
                    up.inc_by(n as u64);
                }
                Err(_) => return Err("error"),
            },
        }
    }
}

/// Dials the broker with `dial`, ended early by an eviction or a drain.
async fn dial_broker<U, D, F>(dial: D, conn: &ConnInfo) -> Result<U, CloseLabel>
where
    D: FnOnce() -> F,
    F: Future<Output = Result<U, CloseLabel>>,
{
    tokio::select! {
        () = conn.kill.cancelled() => Err("evicted"),
        () = conn.drain.cancelled() => Err("drain"),
        r = dial() => r,
    }
}

/// Drives `session` between `client` and a broker until either side closes, the session
/// closes, a limit hits, the connection is drained or evicted. Returns the close label.
///
/// The broker is dialled with `dial` once the client's CONNECT has been accepted by the
/// session; when that fails, the client gets CONNACK Server unavailable and the connection
/// closes with the dial's label.
///
/// When the listener comes under a `passthrough` override, the connection switches to raw
/// forwarding at the next frame boundary: the bytes already read but not yet decoded are
/// written on as they are, and [`forward`] takes over.
#[allow(clippy::too_many_arguments)]
pub async fn serve<C, U, D, F>(
    client: C,
    dial: D,
    mut session: Session,
    mut judge: SnapshotJudge,
    conn: &Arc<ConnInfo>,
    budget: &Arc<Budget>,
    s: FwdSettings,
    counters: Counters<'_>,
) -> CloseLabel
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
    D: FnOnce() -> F,
    F: Future<Output = Result<U, CloseLabel>>,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let mut cbuf = DirBuf::new();
    let mut share = CapacityShare::new(conn, cbuf.allocated() as u64);
    let first = await_connect(
        &mut cr,
        &mut cw,
        &mut cbuf,
        &mut session,
        &mut judge,
        conn,
        budget,
        s,
        counters.up,
    )
    .await;
    share.set(cbuf.allocated() as u64);
    let first = match first {
        Ok(f) => f,
        Err(label) => return label,
    };
    let upstream = match dial_broker(dial, conn).await {
        Ok(u) => u,
        Err(label) => {
            if matches!(first, First::Connect(_)) {
                server_unavailable(&mut session, &mut cw, conn, s).await;
            }
            return label;
        }
    };
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let mut ubuf = DirBuf::new();
    let mut state = StateBudget { held: None };
    share.set((cbuf.allocated() + ubuf.allocated()) as u64);
    let step = match first {
        First::Raw => Step::Raw,
        First::Connect(actions) => {
            let bye = session.server_goodbye();
            let mut sent = run_actions(actions, &mut cw, &mut uw, bye, conn, s).await;
            if sent.is_err() {
                server_unavailable(&mut session, &mut cw, conn, s).await;
                sent = Err("upstream");
            }
            let started = match sent {
                Ok(()) => {
                    drain_frames(
                        Direction::ClientToServer,
                        &mut cbuf,
                        &mut session,
                        &mut judge,
                        &mut state,
                        &mut cw,
                        &mut uw,
                        conn,
                        budget,
                        s,
                    )
                    .await
                }
                Err(label) => Err(label),
            };
            match started {
                Ok(Step::Raw) => Step::Raw,
                Ok(Step::More) => loop {
                    let deadline = session.next_deadline();
                    let sleep = async {
                        match deadline {
                            Some(d) => {
                                tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await
                            }
                            None => std::future::pending().await,
                        }
                    };
                    let idle_ms = u64::try_from(s.idle.as_millis())
                        .unwrap_or(u64::MAX)
                        .max(u64::from(session.keep_alive()) * 1500);
                    let res = tokio::select! {
                        () = conn.kill.cancelled() => return "evicted",
                        () = conn.drain.cancelled() => {
                            let _ = tokio::time::timeout(
                                s.flush,
                                drain_goodbye(&mut session, &mut cw, &mut uw, conn, s),
                            )
                            .await;
                            return "drain";
                        }
                        () = sleep => {
                            match session.on_deadline(Instant::now()) {
                                Ok(actions) => run_actions(actions, &mut cw, &mut uw, None, conn, s).await.map(|()| Step::More),
                                Err(e) => Err(goodbye(&session, &e, &mut cw, Some(&mut uw), conn, s).await),
                            }
                        }
                        () = tokio::time::sleep(std::time::Duration::from_millis(idle_ms.clamp(10, 1000))) => {
                            if conn.idle_ms() >= idle_ms {
                                return "idle";
                            }
                            Ok(Step::More)
                        }
                        r = cr.read_buf(&mut cbuf.buf) => {
                            match r {
                                Ok(0) => return "client",
                                Ok(n) => {
                                    conn.touch();
                                    conn.mark_spoke();
                                    conn.add_buffered(n as u64);
                                    counters.up.inc_by(n as u64);
                                    drain_frames(Direction::ClientToServer, &mut cbuf, &mut session, &mut judge, &mut state, &mut cw, &mut uw, conn, budget, s).await
                                }
                                Err(_) => return "error",
                            }
                        }
                        r = ur.read_buf(&mut ubuf.buf) => {
                            match r {
                                Ok(0) => {
                                    server_unavailable(&mut session, &mut cw, conn, s).await;
                                    return "upstream";
                                }
                                Ok(n) => {
                                    conn.touch();
                                    conn.mark_spoke();
                                    conn.add_buffered(n as u64);
                                    counters.down.inc_by(n as u64);
                                    drain_frames(Direction::ServerToClient, &mut ubuf, &mut session, &mut judge, &mut state, &mut cw, &mut uw, conn, budget, s).await
                                }
                                Err(_) => {
                                    let before_connack = !session.view().authenticated;
                                    server_unavailable(&mut session, &mut cw, conn, s).await;
                                    return if before_connack { "upstream" } else { "error" };
                                }
                            }
                        }
                    };
                    share.set((cbuf.allocated() + ubuf.allocated()) as u64);
                    conn.set_state_bytes(session.state_bytes() as u64);
                    match res {
                        Ok(Step::More) => {}
                        Ok(Step::Raw) => break Step::Raw,
                        Err(label) => return label,
                    }
                },
                Err(label) => return label,
            }
        }
    };
    debug_assert!(matches!(step, Step::Raw));
    tracing::info!(
        listener = %judge.listener_name,
        state_bytes = state.bytes(),
        "passthrough override: the MQTT connection is forwarded raw from this frame boundary"
    );
    drop(state);
    conn.set_state_bytes(0);
    conn.set_raw_on_parsed();
    let rest_up = std::mem::take(&mut cbuf.buf);
    let rest_down = std::mem::take(&mut ubuf.buf);
    drop(session);
    if !crate::listeners::hold_peer_for_recheck(&judge.store, &judge.audit, conn, judge.peer.take())
    {
        return "client_cert";
    }
    if !rest_up.is_empty()
        && let Err(e) = write_all_stall(&mut uw, &rest_up, s.write_stall, conn).await
    {
        return e.label();
    }
    if !rest_down.is_empty()
        && let Err(e) = write_all_stall(&mut cw, &rest_down, s.write_stall, conn).await
    {
        return e.label();
    }
    drop((rest_up, rest_down, cbuf, ubuf, share));
    let client = cr.unsplit(cw);
    let upstream = ur.unsplit(uw);
    forward(
        client,
        upstream,
        conn,
        budget,
        s,
        counters.up,
        counters.down,
    )
    .await
    .label()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastwaf_gw_model::DenyReason;
    use fastwaf_mqtt::{Version, WillView};

    fn outcome(decision: Decision, enforced: bool) -> Outcome {
        Outcome {
            decision,
            enforced,
            audit: false,
        }
    }

    #[test]
    fn outcome_to_verdict_table() {
        let deny = Decision::Deny {
            rule: None,
            reason: DenyReason::TopicNotAllowed,
        };
        assert_eq!(verdict(&outcome(Decision::Allow, true)), Verdict::Allow);
        assert_eq!(verdict(&outcome(deny.clone(), true)), Verdict::Deny);
        assert_eq!(verdict(&outcome(deny, false)), Verdict::Allow);
        assert_eq!(
            verdict(&outcome(Decision::RateLimited { retry_after_ms: 5 }, true)),
            Verdict::Deny
        );
        let close = Decision::CloseSession {
            reason: DenyReason::RouteGone,
        };
        assert_eq!(verdict(&outcome(close.clone(), true)), Verdict::Close);
        assert_eq!(verdict(&outcome(close, false)), Verdict::Allow);
    }

    #[test]
    fn subjects_map_to_messages() {
        let connect = Subject::Connect {
            client_id: "c1",
            username: None,
            version: Version::V5,
            clean_start: true,
            keep_alive: 30,
            will: Some(WillView {
                topic: "w/t",
                qos: QoS::AtLeastOnce,
                retain: true,
                payload_len: 3,
            }),
        };
        let m = messages(&connect);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].op, Operation::Connect);
        assert_eq!(
            (m[1].op, m[1].topic, m[1].qos, m[1].retain),
            (Operation::Will, "w/t", 1, true)
        );
        let deliver = Subject::Publish {
            dir: Direction::ServerToClient,
            topic: "t/a",
            qos: QoS::ExactlyOnce,
            retain: false,
            payload_len: 9,
        };
        let m = messages(&deliver);
        assert_eq!(
            (m[0].op, m[0].qos, m[0].payload_len),
            (Operation::Deliver, 2, 9)
        );
        let sub = Subject::Subscribe {
            filter: "t/#",
            qos: QoS::AtMostOnce,
        };
        assert_eq!(messages(&sub)[0].op, Operation::Subscribe);
    }

    #[test]
    fn close_beats_deny_beats_allow() {
        assert_eq!(combine([Verdict::Allow, Verdict::Deny]), Verdict::Deny);
        assert_eq!(combine([Verdict::Deny, Verdict::Close]), Verdict::Close);
        assert_eq!(combine([Verdict::Allow]), Verdict::Allow);
    }

    #[test]
    fn judge_without_snapshot_closes() {
        let mut judge = SnapshotJudge {
            store: Arc::new(GatewayStore::new()),
            listener: ListenerId(1),
            listener_name: "mqtt".into(),
            route: RouteId(1),
            source: "198.51.100.1".parse().unwrap(),
            tls_peer_sans: Vec::new(),
            audit: Audit::with(
                Arc::new(|_| {}),
                Arc::new(crate::metrics::Metrics::default()),
            ),
            epoch: Instant::now(),
            peer: None,
            peer_cert: None,
        };
        let view = SessionView {
            version: None,
            client_id: None,
            username: None,
            authenticated: false,
        };
        let sub = Subject::Subscribe {
            filter: "t",
            qos: QoS::AtMostOnce,
        };
        assert_eq!(judge.judge(&view, &sub), Verdict::Close);
    }
}
