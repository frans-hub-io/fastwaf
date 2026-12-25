#![allow(missing_docs)]

//! The MQTT host against a broker-shaped peer: the MQTT rows of the reload matrix (GW-1, GW-2),
//! the staged-drain goodbye (GW-12), the client re-check after a client CA change, the
//! connect timeout (GW-7) and the session state charged to the pod budget (GW-9).
//!
//! The broker is an in-test responder built on `fastwaf_mqtt`'s own decoder and encoder: it
//! answers CONNECT, SUBSCRIBE, PUBLISH (QoS 0, 1, 2), PINGREQ, and delivers each PUBLISH to the
//! matching subscriptions at QoS 0.

mod common;
#[path = "common/pki.rs"]
mod pki;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use common::*;
use fastwaf_gw_model::ir::{
    AuditIr, CertField, ClientAuth, ClientRulesIr, IdentityIr, L4Protocol, ListenerMode,
    MqttLimitsIr, MqttPolicyIr, PolicyAction, RouteKindIr, TopicOperation, TopicRuleIr,
};
use fastwaf_mqtt::{
    ConnAck, Connect, Decoded, Decoder, Direction, Disconnect, Limits, MqttStr, Packet, Properties,
    PubResp, Publish, QoS, SubAck, Subscribe, SubscriptionFilter, SubscriptionOptions, Version,
    encode,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const DISCONNECT_NOT_AUTHORIZED: u8 = 0x87;
const DISCONNECT_SHUTTING_DOWN: u8 = 0x8B;
const DISCONNECT_SERVER_BUSY: u8 = 0x89;
const QUIET: Duration = Duration::from_millis(300);

fn s(v: &str) -> MqttStr {
    MqttStr::new(Bytes::copy_from_slice(v.as_bytes())).unwrap()
}

fn enc(p: &Packet, v: Version) -> Bytes {
    let mut out = BytesMut::new();
    encode(p, v, &mut out).unwrap();
    out.freeze()
}

fn ack(id: u16, reason: u8) -> PubResp {
    PubResp {
        packet_id: id,
        reason_code: reason,
        properties: Properties::default(),
    }
}

fn filter_matches(filter: &str, topic: &str) -> bool {
    if filter == "#" {
        return true;
    }
    match filter.strip_suffix("/#") {
        Some(prefix) => topic == prefix || topic.starts_with(&format!("{prefix}/")),
        None => filter == topic,
    }
}

/// What the broker saw.
#[derive(Default)]
struct BrokerState {
    connects: AtomicUsize,
    disconnects: AtomicUsize,
    published: Mutex<Vec<String>>,
    subs: Mutex<Vec<(String, mpsc::UnboundedSender<Bytes>, Version)>>,
}

impl BrokerState {
    fn published(&self, topic: &str) -> usize {
        self.published
            .lock()
            .unwrap()
            .iter()
            .filter(|t| *t == topic)
            .count()
    }
}

struct Broker {
    addr: SocketAddr,
    state: Arc<BrokerState>,
}

async fn broker() -> Broker {
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    let state = Arc::new(BrokerState::default());
    let st = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(broker_conn(stream, Arc::clone(&st)));
        }
    });
    Broker { addr, state }
}

async fn broker_conn(stream: tokio::net::TcpStream, st: Arc<BrokerState>) {
    let (mut r, mut w) = stream.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Bytes>();
    tokio::spawn(async move {
        while let Some(b) = rx.recv().await {
            if w.write_all(&b).await.is_err() {
                return;
            }
        }
    });
    let mut dec = Decoder::new(Direction::ClientToServer, Limits::default());
    let mut buf = BytesMut::with_capacity(4096);
    let mut v = Version::V5;
    let mut alias_topics: std::collections::HashMap<u16, String> = Default::default();
    loop {
        let frame = match dec.decode(&mut buf) {
            Ok(Decoded::Frame(f)) => f,
            Ok(Decoded::NeedMore { .. }) => match r.read_buf(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => continue,
            },
            Err(_) => return,
        };
        let reply = match frame.packet {
            Packet::Connect(c) => {
                v = c.version;
                dec.set_authenticated();
                st.connects.fetch_add(1, Ordering::SeqCst);
                if c.client_id.as_str().starts_with("slow") {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                let mut properties = Properties::default();
                if v == Version::V5 {
                    properties.topic_alias_maximum = Some(64);
                }
                Some(Packet::ConnAck(ConnAck {
                    session_present: false,
                    reason_code: 0,
                    properties,
                }))
            }
            Packet::Subscribe(sub) => {
                let mut codes = Vec::new();
                for f in &sub.filters {
                    st.subs
                        .lock()
                        .unwrap()
                        .push((f.filter.as_str().to_owned(), tx.clone(), v));
                    codes.push((f.options.qos as u8).min(1));
                }
                Some(Packet::SubAck(SubAck {
                    packet_id: sub.packet_id,
                    properties: Properties::default(),
                    reason_codes: codes,
                }))
            }
            Packet::Publish(p) => {
                let mut topic = p.topic.as_str().to_owned();
                if let Some(a) = p.properties.topic_alias {
                    if topic.is_empty() {
                        topic = alias_topics.get(&a).cloned().unwrap_or_default();
                    } else {
                        alias_topics.insert(a, topic.clone());
                    }
                }
                st.published.lock().unwrap().push(topic.clone());
                let subs: Vec<_> = st
                    .subs
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(f, _, _)| filter_matches(f, &topic))
                    .map(|(_, t, sv)| (t.clone(), *sv))
                    .collect();
                for (to, sv) in subs {
                    let out = Packet::Publish(Publish {
                        dup: false,
                        qos: QoS::AtMostOnce,
                        retain: false,
                        topic: s(&topic),
                        packet_id: None,
                        properties: Properties::default(),
                        payload: p.payload.clone(),
                    });
                    let _ = to.send(enc(&out, sv));
                }
                match (p.qos, p.packet_id) {
                    (QoS::AtLeastOnce, Some(id)) => Some(Packet::PubAck(ack(id, 0))),
                    (QoS::ExactlyOnce, Some(id)) => Some(Packet::PubRec(ack(id, 0))),
                    _ => None,
                }
            }
            Packet::PubRel(r) => Some(Packet::PubComp(ack(r.packet_id, 0))),
            Packet::PingReq => Some(Packet::PingResp),
            Packet::Disconnect(_) => {
                st.disconnects.fetch_add(1, Ordering::SeqCst);
                return;
            }
            _ => None,
        };
        if let Some(p) = reply
            && tx.send(enc(&p, v)).is_err()
        {
            return;
        }
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum Rx {
    Packet(Packet),
    Closed,
    Quiet,
}

struct Client {
    io: Box<dyn Io>,
    dec: Decoder,
    buf: BytesMut,
    v: Version,
}

impl Client {
    async fn tcp(port: u16, v: Version, id: &str) -> Client {
        let mut c = Client::raw(Box::new(connect(port).await), v);
        c.connect(id).await;
        c
    }

    fn raw(io: Box<dyn Io>, v: Version) -> Client {
        let mut dec = Decoder::new(Direction::ServerToClient, Limits::default());
        dec.set_version(v);
        Client {
            io,
            dec,
            buf: BytesMut::new(),
            v,
        }
    }

    async fn connect(&mut self, id: &str) {
        self.send(&Packet::Connect(Connect {
            version: self.v,
            clean_start: true,
            keep_alive: 60,
            properties: Properties::default(),
            client_id: s(id),
            will: None,
            username: None,
            password: None,
        }))
        .await;
        match self.recv(Duration::from_secs(3)).await {
            Rx::Packet(Packet::ConnAck(a)) => assert_eq!(a.reason_code, 0, "CONNACK"),
            other => panic!("expected CONNACK, got {other:?}"),
        }
        self.dec.set_authenticated();
    }

    async fn send(&mut self, p: &Packet) {
        self.io.write_all(&enc(p, self.v)).await.unwrap();
    }

    async fn recv(&mut self, within: Duration) -> Rx {
        let until = tokio::time::Instant::now() + within;
        loop {
            match self.dec.decode(&mut self.buf) {
                Ok(Decoded::Frame(f)) => return Rx::Packet(f.packet),
                Ok(Decoded::NeedMore { .. }) => {}
                Err(e) => panic!("client decode: {e}"),
            }
            match tokio::time::timeout_at(until, self.io.read_buf(&mut self.buf)).await {
                Err(_) => return Rx::Quiet,
                Ok(Ok(0) | Err(_)) => return Rx::Closed,
                Ok(Ok(_)) => {}
            }
        }
    }

    async fn publish(&mut self, topic: &str, qos: QoS, id: u16) {
        self.publish_with(topic, qos, id, None).await;
    }

    async fn publish_with(&mut self, topic: &str, qos: QoS, id: u16, alias: Option<u16>) {
        let properties = Properties {
            topic_alias: alias,
            ..Properties::default()
        };
        self.send(&Packet::Publish(Publish {
            dup: false,
            qos,
            retain: false,
            topic: s(topic),
            packet_id: (qos != QoS::AtMostOnce).then_some(id),
            properties,
            payload: Bytes::from_static(b"payload"),
        }))
        .await;
    }

    /// Publishes at QoS 1 and returns the PUBACK reason code.
    async fn publish_acked(&mut self, topic: &str, id: u16) -> u8 {
        self.publish(topic, QoS::AtLeastOnce, id).await;
        match self.recv(Duration::from_secs(3)).await {
            Rx::Packet(Packet::PubAck(a)) => {
                assert_eq!(a.packet_id, id);
                a.reason_code
            }
            other => panic!("expected PUBACK, got {other:?}"),
        }
    }

    async fn subscribe(&mut self, filter: &str) {
        self.send(&Packet::Subscribe(Subscribe {
            packet_id: 1,
            properties: Properties::default(),
            filters: vec![SubscriptionFilter {
                filter: s(filter),
                options: SubscriptionOptions {
                    qos: QoS::AtMostOnce,
                    no_local: false,
                    retain_as_published: false,
                    retain_handling: 0,
                },
            }],
        }))
        .await;
        match self.recv(Duration::from_secs(3)).await {
            Rx::Packet(Packet::SubAck(a)) => assert_eq!(a.reason_codes, vec![0]),
            other => panic!("expected SUBACK, got {other:?}"),
        }
    }

    async fn ping(&mut self) -> bool {
        self.send(&Packet::PingReq).await;
        matches!(
            self.recv(Duration::from_secs(3)).await,
            Rx::Packet(Packet::PingResp)
        )
    }

    /// The next delivered topic, or `None` when nothing comes within `within`.
    async fn delivered(&mut self, within: Duration) -> Option<String> {
        match self.recv(within).await {
            Rx::Packet(Packet::Publish(p)) => Some(p.topic.as_str().to_owned()),
            Rx::Quiet => None,
            other => panic!("expected PUBLISH or nothing, got {other:?}"),
        }
    }

    /// Reads until the proxy closes; returns the DISCONNECT reason code seen first, if any.
    async fn closed_with(&mut self, within: Duration) -> Option<Option<u8>> {
        let until = tokio::time::Instant::now() + within;
        let mut reason = None;
        loop {
            let left = until.saturating_duration_since(tokio::time::Instant::now());
            match self.recv(left).await {
                Rx::Closed => return Some(reason),
                Rx::Quiet => return None,
                Rx::Packet(Packet::Disconnect(Disconnect { reason_code, .. })) => {
                    reason.get_or_insert(reason_code);
                }
                Rx::Packet(_) => {}
            }
        }
    }
}

fn allow_all() -> MqttPolicyIr {
    MqttPolicyIr {
        default: PolicyAction::Allow,
        clients: ClientRulesIr::default(),
        rules: Vec::new(),
        max_qos: 2,
        allow_retain: true,
        rate_limits: Vec::new(),
        audit: AuditIr::default(),
        identity: None,
    }
}

fn deny_topic(topic: &str) -> MqttPolicyIr {
    MqttPolicyIr {
        rules: vec![TopicRuleIr {
            name: "deny-topic".into(),
            action: PolicyAction::Deny,
            operations: vec![TopicOperation::Publish, TopicOperation::Deliver],
            topics: vec![topic.into()],
            clients: None,
        }],
        ..allow_all()
    }
}

/// One TCP listener `mqtt` with one MQTT route to the broker.
fn mqtt_world(broker: SocketAddr, port: u16, policy: MqttPolicyIr) -> World {
    let mut w = World::new();
    let e = w.endpoints("broker", broker);
    w.listener(1, "mqtt", port, L4Protocol::Tcp);
    w.route(1, RouteKindIr::Tcp, &[1], &[(e, 1)], &[]);
    let d = w.policy(policy);
    w.inspect_mqtt(1, d, MqttLimitsIr::default());
    w
}

fn set_policy(w: &mut World, policy: MqttPolicyIr) {
    let d = w.policy(policy);
    w.inspect_mqtt(1, d, MqttLimitsIr::default());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gw1_policy_change_applies_at_the_next_message_v5() {
    let (proxy, _) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, allow_all());
    w.apply(&proxy).await;
    let mut sub = Client::tcp(port, Version::V5, "sub").await;
    sub.subscribe("t/#").await;
    let mut publ = Client::tcp(port, Version::V5, "pub").await;
    assert_eq!(publ.publish_acked("t/a", 1).await, 0);
    assert_eq!(sub.delivered(QUIET).await.as_deref(), Some("t/a"));

    set_policy(&mut w, deny_topic("t/a"));
    w.apply(&proxy).await;
    let t = Instant::now();
    assert_eq!(
        publ.publish_acked("t/a", 2).await,
        DISCONNECT_NOT_AUTHORIZED,
        "the first PUBLISH after the swap is judged by the new policy"
    );
    eprintln!(
        "NUMBERS gw1: denied PUBACK {} us after the swap",
        t.elapsed().as_micros()
    );
    assert_eq!(sub.delivered(QUIET).await, None, "nothing reaches t/a");
    assert_eq!(b.state.published("t/a"), 1);
    assert_eq!(publ.publish_acked("t/b", 3).await, 0, "same socket");
    assert_eq!(sub.delivered(QUIET).await.as_deref(), Some("t/b"));
    assert_eq!(proxy.ctx.metrics.closed_total("mqtt"), 0);
    assert_eq!(b.state.connects.load(Ordering::SeqCst), 2, "no reconnect");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gw1_policy_change_drops_v311_qos0_without_closing() {
    let (proxy, _) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, allow_all());
    w.apply(&proxy).await;
    let mut sub = Client::tcp(port, Version::V311, "sub").await;
    sub.subscribe("t/#").await;
    let mut publ = Client::tcp(port, Version::V311, "pub").await;
    publ.publish("t/a", QoS::AtMostOnce, 0).await;
    assert_eq!(sub.delivered(QUIET).await.as_deref(), Some("t/a"));
    set_policy(&mut w, deny_topic("t/a"));
    w.apply(&proxy).await;
    publ.publish("t/a", QoS::AtMostOnce, 0).await;
    assert_eq!(sub.delivered(QUIET).await, None);
    assert!(publ.ping().await, "the 3.1.1 connection stays open");
    assert_eq!(b.state.published("t/a"), 1);
    assert_eq!(proxy.ctx.metrics.closed_total("mqtt"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoked_client_id_is_closed_at_its_next_message() {
    let (proxy, _) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, allow_all());
    w.apply(&proxy).await;
    let mut v5 = Client::tcp(port, Version::V5, "dev-1").await;
    let mut v311 = Client::tcp(port, Version::V311, "dev-2").await;
    let mut other = Client::tcp(port, Version::V5, "dev-3").await;
    let mut cfg = allow_all();
    cfg.clients.deny_ids = vec!["dev-1".into(), "dev-2".into()];
    set_policy(&mut w, cfg);
    w.apply(&proxy).await;
    assert!(
        matches!(v5.recv(QUIET).await, Rx::Quiet),
        "nothing happens before the next message"
    );
    v5.publish("t/a", QoS::AtLeastOnce, 1).await;
    assert_eq!(
        v5.closed_with(Duration::from_secs(3)).await,
        Some(Some(DISCONNECT_NOT_AUTHORIZED))
    );
    v311.publish("t/a", QoS::AtMostOnce, 0).await;
    assert_eq!(
        v311.closed_with(Duration::from_secs(3)).await,
        Some(None),
        "MQTT 3.1.1 has no DISCONNECT from the server"
    );
    assert_eq!(other.publish_acked("t/a", 1).await, 0);
    let m = &proxy.ctx.metrics;
    eventually("revoked labels", Duration::from_secs(2), || {
        m.closed_value("mqtt", "revoked") == 2
    })
    .await;
    eventually("the close is counted", Duration::from_secs(1), || {
        m.closed_total("mqtt") == 2
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observe_override_set_and_cleared_apply_at_the_next_message() {
    let (proxy, log) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, deny_topic("t/a"));
    w.apply(&proxy).await;
    let mut c = Client::tcp(port, Version::V5, "c").await;
    assert_eq!(c.publish_acked("t/a", 1).await, DISCONNECT_NOT_AUTHORIZED);
    let l = w.listener_mut(1);
    l.mode = ListenerMode::Observe;
    l.override_until = Some(4_000_000_000);
    w.apply(&proxy).await;
    assert_eq!(c.publish_acked("t/a", 2).await, 0, "observe: logged only");
    assert_eq!(b.state.published("t/a"), 1);
    let logged = log
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == "mqtt_decision" && e.enforced == Some(false))
        .count();
    assert_eq!(logged, 1);
    let l = w.listener_mut(1);
    l.mode = ListenerMode::Enforce;
    l.override_until = None;
    w.apply(&proxy).await;
    assert_eq!(c.publish_acked("t/a", 3).await, DISCONNECT_NOT_AUTHORIZED);
    assert_eq!(proxy.ctx.metrics.closed_total("mqtt"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn passthrough_override_switches_to_raw_at_the_next_frame_and_is_drained_when_cleared() {
    let (proxy, log) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, deny_topic("t/a"));
    w.apply(&proxy).await;
    let mut c = Client::tcp(port, Version::V5, "c").await;
    assert_eq!(c.publish_acked("t/a", 1).await, DISCONNECT_NOT_AUTHORIZED);
    let l = w.listener_mut(1);
    l.mode = ListenerMode::Passthrough;
    l.override_until = Some(4_000_000_000);
    w.apply(&proxy).await;
    assert_eq!(
        c.publish_acked("t/a", 2).await,
        0,
        "raw: the broker answers"
    );
    assert_eq!(b.state.published("t/a"), 1);
    let l = w.listener_mut(1);
    l.mode = ListenerMode::Enforce;
    l.override_until = None;
    w.apply(&proxy).await;
    assert_eq!(
        c.closed_with(Duration::from_secs(3)).await,
        Some(None),
        "a raw stream has no frame boundary: it is drained so the client reconnects parsed"
    );
    let mut fresh = Client::tcp(port, Version::V5, "fresh").await;
    assert_eq!(
        fresh.publish_acked("t/a", 1).await,
        DISCONNECT_NOT_AUTHORIZED,
        "new connections are parsed again"
    );
    assert_eq!(b.state.published("t/a"), 1);
    let m = &proxy.ctx.metrics;
    eventually("drain label", Duration::from_secs(2), || {
        m.closed_value("mqtt", "drain") == 1
    })
    .await;
    eventually("the close is counted", Duration::from_secs(1), || {
        m.closed_total("mqtt") == 1
    })
    .await;
    let drained: Vec<_> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == "drain_close")
        .map(|e| e.reason.clone())
        .collect();
    assert_eq!(drained, vec![Some("override_end".to_owned())]);
}

fn override_gauge(proxy: &fastwaf_gw_proxy::Proxy, mode: &str) -> Option<i64> {
    let needle = format!("fastwaf_gw_override_active{{listener=\"mqtt\",mode=\"{mode}\"}} ");
    proxy
        .ctx
        .metrics
        .render()
        .lines()
        .find_map(|l| l.strip_prefix(needle.as_str()).and_then(|v| v.parse().ok()))
}

fn expired_events(log: &AuditLog) -> Vec<(String, Option<&'static str>)> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == "override_expired")
        .map(|e| (e.listener.clone(), e.mode))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_observe_override_expires_on_the_proxy_clock_without_a_controller() {
    let (proxy, log) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, deny_topic("t/a"));
    let until = fastwaf_gw_model::ir::unix_now() + 2;
    let l = w.listener_mut(1);
    l.mode = ListenerMode::Observe;
    l.override_until = Some(until);
    w.apply(&proxy).await;
    let mut c = Client::tcp(port, Version::V5, "c").await;
    assert_eq!(c.publish_acked("t/a", 1).await, 0, "observe: logged only");
    eventually("override_connection", Duration::from_secs(5), || {
        audit_count(&log, "override_connection") == 1
    })
    .await;
    assert_eq!(override_gauge(&proxy, "OBSERVE"), Some(1));
    assert!(expired_events(&log).is_empty());
    eventually("override_expired", Duration::from_secs(5), || {
        !expired_events(&log).is_empty()
    })
    .await;
    assert!(fastwaf_gw_model::ir::unix_now() >= until);
    assert_eq!(
        expired_events(&log),
        vec![("mqtt".to_owned(), Some("OBSERVE"))]
    );
    assert_eq!(override_gauge(&proxy, "OBSERVE"), Some(0));
    assert_eq!(
        c.publish_acked("t/a", 2).await,
        DISCONNECT_NOT_AUTHORIZED,
        "the open session enforces at its next message"
    );
    let mut fresh = Client::tcp(port, Version::V5, "fresh").await;
    assert_eq!(
        fresh.publish_acked("t/a", 1).await,
        DISCONNECT_NOT_AUTHORIZED
    );
    assert_eq!(
        audit_count(&log, "override_connection"),
        1,
        "no override audit for a connection accepted after the expiry"
    );
    assert_eq!(b.state.published("t/a"), 1);
    w.apply(&proxy).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        expired_events(&log).len(),
        1,
        "the same expired override in a later snapshot is not reported again"
    );
    assert_eq!(override_gauge(&proxy, "OBSERVE"), Some(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passthrough_override_expires_on_the_proxy_clock_and_timers_follow_snapshots() {
    let (proxy, log) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, deny_topic("t/a"));
    let l = w.listener_mut(1);
    l.mode = ListenerMode::Passthrough;
    l.override_until = Some(fastwaf_gw_model::ir::unix_now() + 30);
    w.apply(&proxy).await;
    let l = w.listener_mut(1);
    l.override_until = Some(fastwaf_gw_model::ir::unix_now() + 2);
    w.apply(&proxy).await;
    let mut raw = Client::tcp(port, Version::V5, "raw").await;
    assert_eq!(
        raw.publish_acked("t/a", 1).await,
        0,
        "raw: the broker answers"
    );
    assert_eq!(override_gauge(&proxy, "PASSTHROUGH"), Some(1));
    eventually("override_expired", Duration::from_secs(5), || {
        !expired_events(&log).is_empty()
    })
    .await;
    assert_eq!(
        expired_events(&log),
        vec![("mqtt".to_owned(), Some("PASSTHROUGH"))],
        "the replaced timer of the first snapshot never fires"
    );
    assert_eq!(override_gauge(&proxy, "PASSTHROUGH"), Some(0));
    assert_eq!(
        raw.closed_with(Duration::from_secs(3)).await,
        Some(None),
        "the raw stream is drained when the override expires"
    );
    assert_eq!(
        audit_count(&log, "drain_close"),
        1,
        "one drain for the raw connection"
    );
    let mut fresh = Client::tcp(port, Version::V5, "fresh").await;
    assert_eq!(
        fresh.publish_acked("t/a", 1).await,
        DISCONNECT_NOT_AUTHORIZED,
        "new connections are parsed and enforced"
    );
    assert_eq!(b.state.published("t/a"), 1);
    let l = w.listener_mut(1);
    l.override_until = Some(fastwaf_gw_model::ir::unix_now() + 2);
    w.apply(&proxy).await;
    assert_eq!(override_gauge(&proxy, "PASSTHROUGH"), Some(1));
    let l = w.listener_mut(1);
    l.mode = ListenerMode::Enforce;
    l.override_until = None;
    w.apply(&proxy).await;
    assert_eq!(override_gauge(&proxy, "PASSTHROUGH"), Some(0));
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(
        expired_events(&log).len(),
        1,
        "an override cleared by the controller before its end is not reported as expired"
    );
    eventually("the close is counted", Duration::from_secs(1), || {
        proxy.ctx.metrics.closed_value("mqtt", "drain") == 1
    })
    .await;
    eventually("the close is counted", Duration::from_secs(1), || {
        proxy.ctx.metrics.closed_total("mqtt") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_sends_disconnect_0x8b_to_v5_and_closes_v311() {
    let (proxy, log) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, allow_all());
    w.settings.drain.accept_grace_ms = 100;
    w.settings.drain.window_ms = 1000;
    w.apply(&proxy).await;
    let mut v5 = Client::tcp(port, Version::V5, "v5").await;
    let mut v311 = Client::tcp(port, Version::V311, "v311").await;
    let p = proxy.clone();
    let shutdown = tokio::spawn(async move { p.shutdown().await });
    assert_eq!(
        v5.closed_with(Duration::from_secs(4)).await,
        Some(Some(DISCONNECT_SHUTTING_DOWN))
    );
    assert_eq!(v311.closed_with(Duration::from_secs(4)).await, Some(None));
    shutdown.await.unwrap();
    let m = &proxy.ctx.metrics;
    eventually("drain labels", Duration::from_secs(2), || {
        m.closed_value("mqtt", "drain") == 2
    })
    .await;
    assert_eq!(
        b.state.disconnects.load(Ordering::SeqCst),
        0,
        "the broker sees a network loss, so it applies the Will"
    );
    eventually("drain_close", Duration::from_secs(5), || {
        audit_count(&log, "drain_close") == 2
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_removed_drains_mqtt_sessions_with_0x8b() {
    let (proxy, _) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, allow_all());
    w.apply(&proxy).await;
    let mut c = Client::tcp(port, Version::V5, "c").await;
    w.remove_route(1);
    w.apply(&proxy).await;
    assert_eq!(
        c.closed_with(Duration::from_secs(4)).await,
        Some(Some(DISCONNECT_SHUTTING_DOWN))
    );
    let m = &proxy.ctx.metrics;
    eventually("drain label", Duration::from_secs(2), || {
        m.closed_value("mqtt", "drain") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_ca_change_rechecks_the_session_at_its_next_message() {
    let (proxy, log) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("broker", b.addr);
    let cert = w.cert("a");
    let ca1 = w.client_ca("client-ca");
    w.listener(1, "mqtts", port, L4Protocol::Tls);
    w.terminate(1, vec![cert]);
    {
        let tls = w.listener_mut(1).tls.as_mut().unwrap();
        tls.client_ca = Some(ca1);
        tls.client_auth = ClientAuth::Required;
    }
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    let d = w.policy(allow_all());
    w.inspect_mqtt(1, d, MqttLimitsIr::default());
    w.apply(&proxy).await;
    let tls = tls_connect(port, "a.example.com", client_config(Some("client")))
        .await
        .unwrap();
    let mut c = Client::raw(Box::new(tls), Version::V5);
    c.connect("device1").await;
    assert_eq!(c.publish_acked("t/a", 1).await, 0);

    w.listener_mut(1).tls.as_mut().unwrap().client_sans = vec!["device1.example.com".into()];
    w.apply(&proxy).await;
    assert_eq!(
        c.publish_acked("t/a", 2).await,
        0,
        "the stored chain still passes the new clientSans"
    );

    let ca2 = w.client_ca("client-ca2");
    {
        let tls = w.listener_mut(1).tls.as_mut().unwrap();
        tls.client_ca = Some(ca2);
        tls.client_sans = Vec::new();
    }
    w.apply(&proxy).await;
    assert!(
        matches!(c.recv(QUIET).await, Rx::Quiet),
        "no close before a message"
    );
    c.publish("t/a", QoS::AtLeastOnce, 3).await;
    assert_eq!(
        c.closed_with(Duration::from_secs(3)).await,
        Some(Some(DISCONNECT_NOT_AUTHORIZED)),
        "the chain no longer verifies: goodbye and close"
    );
    eventually("client_cert_recheck", Duration::from_secs(5), || {
        audit_count(&log, "client_cert_recheck") == 1
    })
    .await;
    assert_eq!(b.state.published("t/a"), 2);
    let tls = tls_connect(port, "a.example.com", client_config(Some("client2")))
        .await
        .unwrap();
    let mut fresh = Client::raw(Box::new(tls), Version::V5);
    fresh.connect("device2").await;
    assert_eq!(fresh.publish_acked("t/a", 1).await, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tls_session_switched_to_raw_is_rechecked_at_apply() {
    let (proxy, log) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = World::new();
    let e = w.endpoints("broker", b.addr);
    let cert = w.cert("a");
    let ca1 = w.client_ca("client-ca");
    w.listener(1, "mqtts", port, L4Protocol::Tls);
    w.terminate(1, vec![cert]);
    {
        let tls = w.listener_mut(1).tls.as_mut().unwrap();
        tls.client_ca = Some(ca1);
        tls.client_auth = ClientAuth::Required;
    }
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    let d = w.policy(allow_all());
    w.inspect_mqtt(1, d, MqttLimitsIr::default());
    w.apply(&proxy).await;
    let tls = tls_connect(port, "a.example.com", client_config(Some("client")))
        .await
        .unwrap();
    let mut c = Client::raw(Box::new(tls), Version::V5);
    c.connect("device1").await;
    assert_eq!(c.publish_acked("t/a", 1).await, 0);
    let l = w.listener_mut(1);
    l.mode = ListenerMode::Passthrough;
    l.override_until = Some(4_000_000_000);
    w.apply(&proxy).await;
    assert_eq!(c.publish_acked("t/a", 2).await, 0, "raw from here on");
    let ca2 = w.client_ca("client-ca2");
    w.listener_mut(1).tls.as_mut().unwrap().client_ca = Some(ca2);
    w.apply(&proxy).await;
    assert_eq!(
        c.closed_with(Duration::from_secs(2)).await,
        Some(None),
        "a raw stream gets no goodbye: closed at apply"
    );
    let m = &proxy.ctx.metrics;
    eventually("close counted", Duration::from_secs(2), || {
        m.closed_value("mqtts", "client_cert") == 1
    })
    .await;
    eventually("client_cert_recheck", Duration::from_secs(5), || {
        audit_count(&log, "client_cert_recheck") == 1
    })
    .await;
    assert_eq!(b.state.published("t/a"), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_timeout_counts_from_the_transport() {
    let (proxy, _) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, allow_all());
    let limits = MqttLimitsIr {
        connect_timeout_ms: 300,
        ..MqttLimitsIr::default()
    };
    let d = w.policy(allow_all());
    w.inspect_mqtt(1, d, limits);
    w.apply(&proxy).await;
    let mut silent = connect(port).await;
    let took = closed_within(&mut silent, Duration::from_secs(3))
        .await
        .expect("closed");
    eprintln!(
        "NUMBERS connect_timeout: silent client closed after {} ms (timeout 300 ms)",
        took.as_millis()
    );
    assert!(took >= Duration::from_millis(280) && took < Duration::from_millis(1500));
    let m = &proxy.ctx.metrics;
    eventually("timeout label", Duration::from_secs(2), || {
        m.closed_value("mqtt", "timeout") == 1
    })
    .await;
    assert_eq!(b.state.connects.load(Ordering::SeqCst), 0);
}

fn v5_connect(id: &str) -> Packet {
    Packet::Connect(Connect {
        version: Version::V5,
        clean_start: true,
        keep_alive: 60,
        properties: Properties::default(),
        client_id: s(id),
        will: None,
        username: None,
        password: None,
    })
}

fn one_write(packets: &[Packet]) -> BytesMut {
    let mut bytes = BytesMut::new();
    for p in packets {
        encode(p, Version::V5, &mut bytes).unwrap();
    }
    bytes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn error_before_connack_gets_a_connack_refusal() {
    let (proxy, _) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, allow_all());
    w.apply(&proxy).await;
    let mut c = Client::raw(Box::new(connect(port).await), Version::V5);
    let bytes = one_write(&[v5_connect("slow-client"), v5_connect("slow-client")]);
    c.io.write_all(&bytes).await.unwrap();
    match c.recv(Duration::from_secs(3)).await {
        Rx::Packet(Packet::ConnAck(a)) => assert_eq!(a.reason_code, 0x82, "protocol error"),
        other => panic!("expected a CONNACK refusal, got {other:?}"),
    }
    assert!(matches!(c.recv(Duration::from_secs(3)).await, Rx::Closed));
    let m = &proxy.ctx.metrics;
    eventually("protocol label", Duration::from_secs(2), || {
        m.closed_value("mqtt", "protocol") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gw7_a10_pipelined_connect_subscribe_publish_in_one_write() {
    let (proxy, _) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, deny_topic("deny/x"));
    w.apply(&proxy).await;
    let mut c = Client::raw(Box::new(connect(port).await), Version::V5);
    let sub = Packet::Subscribe(Subscribe {
        packet_id: 1,
        properties: Properties::default(),
        filters: vec![SubscriptionFilter {
            filter: s("t/#"),
            options: SubscriptionOptions {
                qos: QoS::AtMostOnce,
                no_local: false,
                retain_as_published: false,
                retain_handling: 0,
            },
        }],
    });
    let publish = |topic: &str, id: u16| {
        Packet::Publish(Publish {
            dup: false,
            qos: QoS::AtLeastOnce,
            retain: false,
            topic: s(topic),
            packet_id: Some(id),
            properties: Properties::default(),
            payload: Bytes::from_static(b"payload"),
        })
    };
    let bytes = one_write(&[
        v5_connect("slow-pipelined"),
        sub,
        publish("deny/x", 7),
        publish("t/a", 8),
    ]);
    let t = Instant::now();
    c.io.write_all(&bytes).await.unwrap();
    match c.recv(Duration::from_secs(3)).await {
        Rx::Packet(Packet::ConnAck(a)) => assert_eq!(a.reason_code, 0, "CONNACK first"),
        other => panic!("expected CONNACK, got {other:?}"),
    }
    let connack_ms = t.elapsed().as_millis();
    c.dec.set_authenticated();
    let (mut suback, mut denied, mut acked, mut delivered) = (None, None, None, None);
    while suback.is_none() || denied.is_none() || acked.is_none() || delivered.is_none() {
        match c.recv(Duration::from_secs(3)).await {
            Rx::Packet(Packet::SubAck(a)) => suback = Some(a.reason_codes),
            Rx::Packet(Packet::PubAck(a)) if a.packet_id == 7 => denied = Some(a.reason_code),
            Rx::Packet(Packet::PubAck(a)) if a.packet_id == 8 => acked = Some(a.reason_code),
            Rx::Packet(Packet::Publish(p)) => delivered = Some(p.topic.as_str().to_owned()),
            other => panic!("unexpected {other:?}"),
        }
    }
    eprintln!(
        "NUMBERS pipelined: CONNACK after {connack_ms} ms (broker delay 500 ms), held SUBSCRIBE and two PUBLISH answered after it"
    );
    assert!(connack_ms >= 450, "the broker answered the CONNECT first");
    assert_eq!(suback, Some(vec![0]));
    assert_eq!(
        denied,
        Some(DISCONNECT_NOT_AUTHORIZED),
        "policy applies to a held PUBLISH"
    );
    assert_eq!(acked, Some(0));
    assert_eq!(delivered.as_deref(), Some("t/a"));
    assert_eq!(b.state.published("deny/x"), 0);
    assert_eq!(b.state.published("t/a"), 1);
    assert!(c.ping().await, "the session stays open");
    assert_eq!(proxy.ctx.metrics.closed_total("mqtt"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gw7_a10_pre_connack_cap_overflow_closes() {
    let (proxy, _) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, allow_all());
    w.apply(&proxy).await;
    let mut c = Client::raw(Box::new(connect(port).await), Version::V5);
    let mut packets = vec![v5_connect("slow-flood")];
    packets.extend(std::iter::repeat_n(Packet::PingReq, 33));
    c.io.write_all(&one_write(&packets)).await.unwrap();
    match c.recv(Duration::from_secs(3)).await {
        Rx::Packet(Packet::ConnAck(a)) => assert_eq!(a.reason_code, 0x97, "quota exceeded"),
        other => panic!("expected a CONNACK refusal, got {other:?}"),
    }
    assert!(matches!(c.recv(Duration::from_secs(3)).await, Rx::Closed));
    let m = &proxy.ctx.metrics;
    eventually("protocol label", Duration::from_secs(2), || {
        m.closed_value("mqtt", "protocol") == 1
    })
    .await;
    eventually("budget released", Duration::from_secs(3), || {
        proxy.ctx.budget.used() == 0
    })
    .await;
    eventually(
        "the CONNECT reached the broker",
        Duration::from_secs(2),
        || b.state.connects.load(Ordering::SeqCst) == 1,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn topic_alias_tables_are_charged_to_the_pod_budget() {
    let (proxy, _) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, allow_all());
    w.apply(&proxy).await;
    let mut c = Client::tcp(port, Version::V5, "aliases").await;
    assert!(c.ping().await);
    let before = proxy.ctx.budget.used();
    let reserve = u64::from(w.settings.budget.conn_reserve_bytes);
    for alias in 1..=64_u16 {
        let topic = format!("t/{alias:04}/{}", "x".repeat(1000));
        c.publish_with(&topic, QoS::AtMostOnce, 0, Some(alias))
            .await;
    }
    assert!(c.ping().await);
    let during = proxy.ctx.budget.used();
    eprintln!(
        "NUMBERS alias state: budget reserved {before} B before, {during} B with 64 aliases of 1 KiB (connection reserve {reserve} B)"
    );
    assert!(
        during >= before + 64 * 1000,
        "alias tables are reserved: {before} -> {during}"
    );
    assert_eq!(b.state.published.lock().unwrap().len(), 64);
    drop(c);
    eventually("budget released", Duration::from_secs(3), || {
        proxy.ctx.budget.used() == 0
    })
    .await;
}

/// A broker-shaped peer that accepts and closes: right away, or after it has read the CONNECT.
async fn dead_broker(read_connect: bool) -> SocketAddr {
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut dec = Decoder::new(Direction::ClientToServer, Limits::default());
                let mut buf = BytesMut::new();
                if read_connect {
                    while let Ok(Decoded::NeedMore { .. }) = dec.decode(&mut buf) {
                        if matches!(stream.read_buf(&mut buf).await, Ok(0) | Err(_)) {
                            break;
                        }
                    }
                }
                drop(stream);
            });
        }
    });
    addr
}

fn connect_packet(v: Version, id: &str) -> Packet {
    Packet::Connect(Connect {
        version: v,
        clean_start: true,
        keep_alive: 60,
        properties: Properties::default(),
        client_id: s(id),
        will: None,
        username: None,
        password: None,
    })
}

/// Connects, waits `delay`, sends CONNECT; returns the CONNACK reason code, after checking
/// that the proxy closes right after it.
async fn refused_connack(port: u16, v: Version, delay: Duration) -> u8 {
    let mut c = Client::raw(Box::new(connect(port).await), v);
    tokio::time::sleep(delay).await;
    c.send(&connect_packet(v, "c")).await;
    let code = match c.recv(Duration::from_secs(5)).await {
        Rx::Packet(Packet::ConnAck(a)) => a.reason_code,
        other => panic!("expected a CONNACK, got {other:?}"),
    };
    assert!(
        matches!(c.recv(Duration::from_secs(3)).await, Rx::Closed),
        "closed after the CONNACK"
    );
    code
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a14_failed_dial_answers_connack_server_unavailable() {
    let (proxy, _) = start_proxy();
    let nothing = SocketAddr::new(LOCAL, free_port());
    let port = free_port();
    let mut w = mqtt_world(nothing, port, allow_all());
    let limits = MqttLimitsIr {
        connect_timeout_ms: 400,
        ..MqttLimitsIr::default()
    };
    let d = w.policy(allow_all());
    w.inspect_mqtt(1, d, limits);
    w.apply(&proxy).await;
    assert_eq!(
        refused_connack(port, Version::V5, Duration::ZERO).await,
        0x88
    );
    assert_eq!(
        refused_connack(port, Version::V311, Duration::from_millis(100)).await,
        3,
        "MQTT 3.1.1 return code 3, Server unavailable"
    );
    let mut silent = connect(port).await;
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), silent.read_to_end(&mut got))
        .await
        .expect("closed after the connect timeout");
    assert!(got.is_empty(), "no frame for a client that sent no CONNECT");
    let m = &proxy.ctx.metrics;
    eventually("upstream_unavailable label", Duration::from_secs(2), || {
        m.closed_value("mqtt", "upstream_unavailable") == 2
            && m.closed_value("mqtt", "timeout") == 1
    })
    .await;
    eventually("the close is counted", Duration::from_secs(1), || {
        m.closed_total("mqtt") == 3
    })
    .await;
    eventually("buffers released", Duration::from_secs(2), || {
        proxy.ctx.conns.is_empty() && proxy.ctx.conns.capacity_totals() == (0, 0)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a14_upstream_closing_before_its_connack_answers_connack_server_unavailable() {
    let (proxy, _) = start_proxy();
    let after_connect = dead_broker(true).await;
    let port = free_port();
    let mut w = mqtt_world(after_connect, port, allow_all());
    w.apply(&proxy).await;
    assert_eq!(
        refused_connack(port, Version::V5, Duration::ZERO).await,
        0x88
    );
    assert_eq!(
        refused_connack(port, Version::V311, Duration::ZERO).await,
        3
    );
    let m = &proxy.ctx.metrics;
    eventually("upstream label", Duration::from_secs(2), || {
        m.closed_value("mqtt", "upstream") == 2
    })
    .await;
    eventually("the close is counted", Duration::from_secs(1), || {
        m.closed_total("mqtt") == 2
    })
    .await;

    let (proxy, _) = start_proxy();
    let at_once = dead_broker(false).await;
    let port = free_port();
    let mut w = mqtt_world(at_once, port, allow_all());
    w.apply(&proxy).await;
    assert_eq!(
        refused_connack(port, Version::V5, Duration::from_millis(300)).await,
        0x88,
        "the broker closed before the client sent its CONNECT"
    );
    let m = &proxy.ctx.metrics;
    eventually("upstream label", Duration::from_secs(2), || {
        m.closed_value("mqtt", "upstream") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_broker_is_dialled_only_after_an_accepted_connect() {
    let (proxy, _) = start_proxy();
    let be = backend(None).await;
    let port = free_port();
    let mut policy = allow_all();
    policy.clients.allow_ids = vec!["ok-*".into()];
    let mut w = mqtt_world(be.addr, port, policy);
    w.apply(&proxy).await;
    let silent = connect(port).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        be.accepted.load(Ordering::SeqCst),
        0,
        "nothing dialled at accept"
    );
    let mut refused = Client::raw(Box::new(connect(port).await), Version::V5);
    refused.send(&connect_packet(Version::V5, "intruder")).await;
    match refused.recv(Duration::from_secs(3)).await {
        Rx::Packet(Packet::ConnAck(a)) => assert_eq!(a.reason_code, DISCONNECT_NOT_AUTHORIZED),
        other => panic!("expected a CONNACK refusal, got {other:?}"),
    }
    assert_eq!(
        be.accepted.load(Ordering::SeqCst),
        0,
        "a refused CONNECT never reaches a broker"
    );
    let mut ok = Client::raw(Box::new(connect(port).await), Version::V5);
    ok.send(&connect_packet(Version::V5, "ok-1")).await;
    eventually("one dial", Duration::from_secs(2), || {
        be.accepted.load(Ordering::SeqCst) == 1
    })
    .await;
    drop(silent);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closes_the_proxy_decides_send_disconnect_to_the_broker() {
    let (proxy, _) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, deny_topic("t/denied"));
    w.apply(&proxy).await;
    let disconnects = || b.state.disconnects.load(Ordering::SeqCst);
    let mut v5 = Client::tcp(port, Version::V5, "dev-1").await;
    let mut v311 = Client::tcp(port, Version::V311, "dev-2").await;
    let mut bad = Client::tcp(port, Version::V5, "dev-3").await;
    let mut cfg = deny_topic("t/denied");
    cfg.clients.deny_ids = vec!["dev-1".into()];
    set_policy(&mut w, cfg);
    w.apply(&proxy).await;
    v5.publish("t/a", QoS::AtLeastOnce, 1).await;
    assert_eq!(
        v5.closed_with(Duration::from_secs(3)).await,
        Some(Some(DISCONNECT_NOT_AUTHORIZED))
    );
    eventually("revocation", Duration::from_secs(2), || disconnects() == 1).await;
    v311.publish("t/denied", QoS::AtLeastOnce, 1).await;
    assert_eq!(v311.closed_with(Duration::from_secs(3)).await, Some(None));
    eventually("refused 3.1.1 QoS 1", Duration::from_secs(2), || {
        disconnects() == 2
    })
    .await;
    bad.io
        .write_all(&[0x30, 0x03, 0x00, 0x01, b'#'])
        .await
        .unwrap();
    assert!(bad.closed_with(Duration::from_secs(3)).await.is_some());
    eventually("protocol error", Duration::from_secs(2), || {
        disconnects() == 3
    })
    .await;
    let m = &proxy.ctx.metrics;
    eventually("the close is counted", Duration::from_secs(1), || {
        m.closed_value("mqtt", "revoked") == 1
    })
    .await;
    eventually("the close is counted", Duration::from_secs(1), || {
        m.closed_value("mqtt", "denied_no_nack") == 1
    })
    .await;
    eventually("the close is counted", Duration::from_secs(1), || {
        m.closed_value("mqtt", "protocol") == 1
    })
    .await;
}

fn mtls_world(broker: SocketAddr, port: u16, policy: MqttPolicyIr) -> World {
    let mut w = World::new();
    let e = w.endpoints("broker", broker);
    let cert = w.cert("a");
    let ca = w.client_ca("client-ca3");
    w.listener(1, "mqtts", port, L4Protocol::Tls);
    w.terminate(1, vec![cert]);
    {
        let tls = w.listener_mut(1).tls.as_mut().unwrap();
        tls.client_ca = Some(ca);
        tls.client_auth = ClientAuth::Required;
    }
    w.route(1, RouteKindIr::Tls, &[1], &[(e, 1)], &[]);
    let d = w.policy(policy);
    w.inspect_mqtt(1, d, MqttLimitsIr::default());
    w
}

async fn mtls_client(port: u16, cert: &str) -> Client {
    let tls = tls_connect(port, "a.example.com", client_config(Some(cert)))
        .await
        .unwrap();
    Client::raw(Box::new(tls), Version::V5)
}

async fn connack(c: &mut Client, id: &str) -> u8 {
    c.send(&connect_packet(Version::V5, id)).await;
    match c.recv(Duration::from_secs(3)).await {
        Rx::Packet(Packet::ConnAck(a)) => {
            c.dec.set_authenticated();
            a.reason_code
        }
        other => panic!("expected a CONNACK, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_binding_ties_the_client_id_to_the_client_certificate() {
    let (proxy, log) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let policy = MqttPolicyIr {
        default: PolicyAction::Deny,
        rules: vec![TopicRuleIr {
            name: "own".into(),
            action: PolicyAction::Allow,
            operations: vec![TopicOperation::Publish],
            topics: vec!["devices/%cn/#".into()],
            clients: None,
        }],
        identity: Some(IdentityIr {
            source: CertField::Dns,
            bind_client_id: true,
            bind_username: false,
            allow: Vec::new(),
            deny: Vec::new(),
        }),
        ..allow_all()
    };
    let mut w = mtls_world(b.addr, port, policy.clone());
    w.apply(&proxy).await;
    let mut dev3 = mtls_client(port, "client3").await;
    assert_eq!(connack(&mut dev3, "device3.example.com").await, 0);
    assert_eq!(
        dev3.publish_acked("devices/device3.example.com/t", 1).await,
        0
    );
    assert_eq!(
        dev3.publish_acked("devices/device4.example.com/t", 2).await,
        DISCONNECT_NOT_AUTHORIZED
    );
    let mut impostor = mtls_client(port, "client4").await;
    assert_eq!(
        connack(&mut impostor, "device3.example.com").await,
        DISCONNECT_NOT_AUTHORIZED,
        "another certificate cannot take the client id"
    );
    assert_eq!(b.state.connects.load(Ordering::SeqCst), 1);

    let mut revoke = policy.clone();
    revoke.identity.as_mut().unwrap().source = CertField::Uri;
    revoke.identity.as_mut().unwrap().bind_client_id = false;
    revoke.identity.as_mut().unwrap().deny = vec!["spiffe://example.com/device/3".into()];
    set_policy(&mut w, revoke);
    w.apply(&proxy).await;
    dev3.publish("devices/x/t", QoS::AtLeastOnce, 3).await;
    assert_eq!(
        dev3.closed_with(Duration::from_secs(3)).await,
        Some(Some(DISCONNECT_NOT_AUTHORIZED)),
        "revoked by certificate identity at its next message"
    );
    let mut again = mtls_client(port, "client3").await;
    assert_eq!(
        connack(&mut again, "a-new-client-id").await,
        DISCONNECT_NOT_AUTHORIZED,
        "a new client id does not evade the revocation"
    );
    let mut dev4 = mtls_client(port, "client4").await;
    assert_eq!(connack(&mut dev4, "anything").await, 0);
    assert_eq!(
        dev4.publish_acked("devices/spiffe:/x", 1).await,
        DISCONNECT_NOT_AUTHORIZED,
        "a URI identity with '/' is never a %cn level"
    );
    assert!(audit_count(&log, "mqtt_decision") >= 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_ends_when_its_client_certificate_expires() {
    let (proxy, log) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let ca = pki::ClientPki::new();
    let mut w = mtls_world(b.addr, port, allow_all());
    let digest = ca.add_to(&mut w);
    w.listener_mut(1).tls.as_mut().unwrap().client_ca = Some(digest);
    w.apply(&proxy).await;
    let until = pki::now_s() + 3;
    let config = ca.issue("device", until).config(&[&rustls::version::TLS13]);
    let mut open = Vec::new();
    for (id, v) in [("dev-5", Version::V5), ("dev-311", Version::V311)] {
        let tls = tls_connect(port, "a.example.com", Arc::clone(&config))
            .await
            .unwrap();
        let mut c = Client::raw(Box::new(tls), v);
        c.connect(id).await;
        open.push(c);
    }
    assert_eq!(open[0].publish_acked("t/a", 1).await, 0);
    assert_eq!(
        open[0].closed_with(Duration::from_secs(5)).await,
        Some(Some(DISCONNECT_NOT_AUTHORIZED))
    );
    assert!(pki::now_s() > until);
    assert_eq!(
        open[1].closed_with(Duration::from_secs(2)).await,
        Some(None)
    );
    let m = &proxy.ctx.metrics;
    eventually("closes counted", Duration::from_secs(2), || {
        m.closed_value("mqtts", "client_cert_expired") == 2
    })
    .await;
    eventually("client_cert_expired", Duration::from_secs(5), || {
        audit_count(&log, "client_cert_expired") == 2
    })
    .await;
    eventually(
        "the broker discards the Will",
        Duration::from_secs(2),
        || b.state.disconnects.load(Ordering::SeqCst) == 2,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_session_closed_for_a_new_one_gets_a_disconnect() {
    let (proxy, _) = start_proxy();
    let b = broker().await;
    let port = free_port();
    let mut w = mqtt_world(b.addr, port, allow_all());
    w.listener_mut(1).limits.max_connections = 2;
    w.listener_mut(1).limits.max_connections_per_source = 2;
    w.listener_mut(1).limits.idle_timeout_ms = 2_000;
    w.apply(&proxy).await;
    let mut v5 = Client::tcp(port, Version::V5, "v5").await;
    let mut v311 = Client::tcp(port, Version::V311, "v311").await;
    assert!(v5.ping().await);
    assert!(v311.ping().await);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let mut first = Client::raw(Box::new(connect_from(2, port).await), Version::V5);
    first.connect("new-1").await;
    assert_eq!(
        v5.closed_with(Duration::from_secs(2)).await,
        Some(Some(DISCONNECT_SERVER_BUSY))
    );
    let mut second = Client::raw(Box::new(connect_from(3, port).await), Version::V5);
    second.connect("new-2").await;
    assert_eq!(v311.closed_with(Duration::from_secs(2)).await, Some(None));
    assert!(first.ping().await);
    assert!(second.ping().await);
    let m = &proxy.ctx.metrics;
    eventually("closes counted", Duration::from_secs(2), || {
        m.closed_value("mqtt", "evicted_idle") == 2
    })
    .await;
    assert_eq!(
        b.state.disconnects.load(Ordering::SeqCst),
        0,
        "the broker sees a network loss, so it applies the Will"
    );
}

/// The client reads nothing, so the proxy's DISCONNECT to it stalls. The broker is slow: what it
/// gets is still in the proxy's socket when the connection ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_does_not_read_does_not_cost_the_broker_its_disconnect() {
    use fastwaf_gw_proxy::memguard::Socket;
    const PIPE: usize = 256;
    let (proxy, _) = start_proxy();
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    sock.bind((LOCAL, 0).into()).unwrap();
    let addr = sock.local_addr().unwrap();
    let l = sock.listen(1).unwrap();
    let mut w = mqtt_world(addr, free_port(), allow_all());
    w.apply(&proxy).await;
    let (ended, wait) = tokio::sync::oneshot::channel::<()>();
    let (fill, filled) = tokio::sync::oneshot::channel::<()>();
    let broker = tokio::spawn(async move {
        let (mut io, _) = l.accept().await.unwrap();
        let mut first = [0_u8; 512];
        assert!(io.read(&mut first).await.unwrap() > 0);
        let connack = Packet::ConnAck(ConnAck {
            session_present: false,
            reason_code: 0,
            properties: Properties::default(),
        });
        io.write_all(&enc(&connack, Version::V5)).await.unwrap();
        filled.await.unwrap();
        let mut publish = vec![0x30, 0xFD, 0x01, 0, 3, b't', b'/', b'b', 0];
        publish.resize(PIPE, 7);
        io.write_all(&publish).await.unwrap();
        wait.await.unwrap();
        let mut rest = Vec::new();
        let r = io.read_to_end(&mut rest).await;
        (r.map_err(|e| e.kind()), rest)
    });

    let conn = proxy.ctx.conns.register(
        fastwaf_gw_proxy::conn::BindKey {
            port: 1,
            protocol: L4Protocol::Tcp,
        },
        (fastwaf_gw_model::ListenerId(1), "mqtt"),
        LOCAL,
        &proxy.ctx.metrics,
    );
    let judge = fastwaf_gw_proxy::mqtt::SnapshotJudge {
        store: Arc::clone(&proxy.ctx.store),
        listener: fastwaf_gw_model::ListenerId(1),
        listener_name: "mqtt".into(),
        route: fastwaf_gw_model::RouteId(1),
        source: LOCAL,
        tls_peer_sans: Vec::new(),
        audit: proxy.ctx.audit.clone(),
        epoch: proxy.ctx.epoch,
        peer: None,
        peer_cert: None,
    };
    let settings = fastwaf_gw_proxy::forward::FwdSettings {
        idle: Duration::from_secs(60),
        write_stall: Duration::from_secs(20),
        read_stall: Duration::from_secs(20),
        flush: Duration::from_millis(1_200),
    };
    let (client, io) = tokio::io::duplex(PIPE);
    let info = Arc::clone(&conn.conn);
    let ctx = Arc::clone(&proxy.ctx);
    let down = prometheus_client::metrics::counter::Counter::default();
    let count = down.clone();
    let served = tokio::spawn(async move {
        let dial = || async {
            let up = tokio::net::TcpStream::connect(addr).await.unwrap();
            socket2::SockRef::from(&up)
                .set_send_buffer_size(1 << 20)
                .unwrap();
            Ok::<_, &'static str>(Socket::new(up, &info))
        };
        fastwaf_gw_proxy::mqtt::serve(
            io,
            dial,
            fastwaf_mqtt::Session::new(Limits::default(), Instant::now()),
            judge,
            &info,
            &ctx.budget,
            settings,
            fastwaf_gw_proxy::mqtt::Counters {
                up: &Default::default(),
                down: &count,
            },
        )
        .await
    });
    let mut c = Client::raw(Box::new(client), Version::V5);
    c.connect("dev-1").await;
    let payload = Bytes::from(vec![7_u8; 1_000]);
    for _ in 0..150 {
        let p = Packet::Publish(Publish {
            dup: false,
            qos: QoS::AtMostOnce,
            retain: false,
            topic: s("t/a"),
            packet_id: None,
            properties: Properties::default(),
            payload: payload.clone(),
        });
        c.send(&p).await;
    }
    let before = down.get();
    fill.send(()).unwrap();
    eventually("the client's pipe is full", Duration::from_secs(5), || {
        down.get() == before + PIPE as u64
    })
    .await;
    c.io.write_all(&[0x30, 0x03, 0x00, 0x01, b'#'])
        .await
        .unwrap();
    assert_eq!(served.await.unwrap(), "protocol");
    ended.send(()).unwrap();
    let (r, rest) = broker.await.unwrap();
    assert!(r.is_ok(), "the broker's side is closed in order: {r:?}");
    assert!(rest.len() > 150_000);
    assert!(rest.ends_with(&[0xE0, 0x00]), "DISCONNECT comes last");
}
