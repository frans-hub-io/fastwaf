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
//! [`serve`] uses only the frozen `Session` API: it decodes with `Session::decoder`, feeds
//! frames to `Session::process`, writes the returned actions in order, runs
//! `Session::on_deadline` at `Session::next_deadline`, and on a staged drain writes
//! `Session::goodbye`. It never writes bytes that did not come back as an action (GW-4).
//! Backpressure is the same as raw forwarding: a direction does not read again until the
//! actions of its last frames are written (GW-11). The read buffer of a direction grows to
//! the declared frame length only after the growth is reserved from the pod budget (GW-10).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::BytesMut;
use fastwaf_gw_model::ir::MqttLimitsIr;
use fastwaf_gw_model::{
    ConnCtx, Decision, GatewayStore, ListenerId, MessageCtx, Operation, Outcome, RouteId,
};
use fastwaf_mqtt::{
    Action, Decoded, Direction, Judge, Limits, QoS, Session, SessionView, Subject, Verdict,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

use crate::audit::{Audit, AuditEvent};
use crate::budget::{Budget, Reservation};
use crate::conn::ConnInfo;
use crate::forward::{FwdSettings, SMALL_BUF, write_all_stall};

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
        };
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut out = Vec::with_capacity(2);
        for msg in messages(subject) {
            let outcome = snapshot.decide(&conn, &msg, now_ms);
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

async fn run_actions<C, U>(
    actions: Vec<Action>,
    client: &mut C,
    upstream: &mut U,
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
}

impl DirBuf {
    fn new() -> Self {
        DirBuf {
            buf: BytesMut::with_capacity(SMALL_BUF),
            grown: None,
        }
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
        }
    }
}

/// Feeds every whole frame in `dbuf` to the session and writes the actions.
#[allow(clippy::too_many_arguments)]
async fn drain_frames<C, U>(
    dir: Direction,
    dbuf: &mut DirBuf,
    session: &mut Session,
    judge: &mut SnapshotJudge,
    client: &mut C,
    upstream: &mut U,
    conn: &ConnInfo,
    budget: &Arc<Budget>,
    s: FwdSettings,
) -> Result<(), CloseLabel>
where
    C: AsyncWrite + Unpin,
    U: AsyncWrite + Unpin,
{
    loop {
        let decoded = session.decoder(dir).decode(&mut dbuf.buf);
        match decoded {
            Ok(Decoded::Frame(frame)) => {
                let actions = match session.process(dir, frame, Instant::now(), judge) {
                    Ok(a) => a,
                    Err(e) => {
                        if let Some(bye) = e.goodbye(session.view().version) {
                            conn.add_buffered(bye.len() as u64);
                            let _ = write_all_stall(client, &bye, s.flush, conn).await;
                        }
                        return Err("protocol");
                    }
                };
                run_actions(actions, client, upstream, conn, s).await?;
            }
            Ok(Decoded::NeedMore { total }) => {
                dbuf.ensure(total, budget, s).await?;
                dbuf.shrink();
                return Ok(());
            }
            Err(e) => {
                if let Some(bye) = e.goodbye(session.view().version) {
                    conn.add_buffered(bye.len() as u64);
                    let _ = write_all_stall(client, &bye, s.flush, conn).await;
                }
                return Err("protocol");
            }
        }
    }
}

/// Drives `session` between `client` and `upstream` until either side closes, the session
/// closes, a limit hits, the connection is drained or evicted. Returns the close label.
pub async fn serve<C, U>(
    client: C,
    upstream: U,
    mut session: Session,
    mut judge: SnapshotJudge,
    conn: &Arc<ConnInfo>,
    budget: &Arc<Budget>,
    s: FwdSettings,
) -> CloseLabel
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let mut cbuf = DirBuf::new();
    let mut ubuf = DirBuf::new();
    let idle_ms = u64::try_from(s.idle.as_millis()).unwrap_or(u64::MAX);
    loop {
        let deadline = session.next_deadline();
        let sleep = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = conn.kill.cancelled() => return "evicted",
            () = conn.drain.cancelled() => {
                let actions = session.goodbye();
                let flush = s.flush;
                let _ = tokio::time::timeout(flush, run_actions(actions, &mut cw, &mut uw, conn, s)).await;
                return "drain";
            }
            () = sleep => {
                match session.on_deadline(Instant::now()) {
                    Ok(actions) => {
                        if let Err(label) = run_actions(actions, &mut cw, &mut uw, conn, s).await {
                            return label;
                        }
                    }
                    Err(e) => {
                        if let Some(bye) = e.goodbye(session.view().version) {
                            let _ = write_all_stall(&mut cw, &bye, s.flush, conn).await;
                        }
                        return "timeout";
                    }
                }
            }
            () = tokio::time::sleep(std::time::Duration::from_millis(idle_ms.clamp(10, 1000))) => {
                if conn.idle_ms() >= idle_ms {
                    return "idle";
                }
            }
            r = cr.read_buf(&mut cbuf.buf) => {
                match r {
                    Ok(0) => return "client",
                    Ok(n) => {
                        conn.touch();
                        conn.mark_spoke();
                        conn.add_buffered(n as u64);
                        let res = drain_frames(Direction::ClientToServer, &mut cbuf, &mut session, &mut judge, &mut cw, &mut uw, conn, budget, s).await;
                        conn.sub_buffered(n as u64);
                        if let Err(label) = res {
                            return label;
                        }
                    }
                    Err(_) => return "error",
                }
            }
            r = ur.read_buf(&mut ubuf.buf) => {
                match r {
                    Ok(0) => return "upstream",
                    Ok(n) => {
                        conn.touch();
                        conn.add_buffered(n as u64);
                        let res = drain_frames(Direction::ServerToClient, &mut ubuf, &mut session, &mut judge, &mut cw, &mut uw, conn, budget, s).await;
                        conn.sub_buffered(n as u64);
                        if let Err(label) = res {
                            return label;
                        }
                    }
                    Err(_) => return "error",
                }
            }
        }
    }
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
