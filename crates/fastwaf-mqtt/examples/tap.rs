//! A minimal blocking MQTT tap for interoperability checks: it accepts clients, dials the
//! broker, and passes both directions through a [`Session`], printing one line per frame and
//! per action. Topics that start with `denied/` are refused, everything else is allowed.
//!
//! `cargo run -p fastwaf-mqtt --example tap -- <listen> <broker>`, for example
//! `127.0.0.1:18830 203.0.113.5:1883`. Not a product component: no TLS, no limits, no metrics.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::BytesMut;
use fastwaf_mqtt::{
    Action, Decoded, Direction, Judge, Limits, Packet, Session, SessionView, Subject, Verdict,
};

struct DenyPrefix;

impl Judge for DenyPrefix {
    fn judge(&mut self, _: &SessionView<'_>, subject: &Subject<'_>) -> Verdict {
        let topic = match subject {
            Subject::Connect { will, .. } => will.map_or("", |w| w.topic),
            Subject::Publish { topic, .. } => topic,
            Subject::Subscribe { filter, .. } => filter,
        };
        if topic.starts_with("denied/") {
            Verdict::Deny
        } else {
            Verdict::Allow
        }
    }
}

fn describe(p: &Packet) -> String {
    match p {
        Packet::Connect(c) => format!(
            "CONNECT version={:?} client={} clean={} keepalive={} will={} will_qos={} will_retain={} user={}",
            c.version,
            c.client_id.as_str(),
            c.clean_start,
            c.keep_alive,
            c.will.as_ref().map_or("-", |w| w.topic.as_str()),
            c.will.as_ref().map_or(0, |w| w.qos as u8),
            c.will.as_ref().is_some_and(|w| w.retain),
            c.username.is_some()
        ),
        Packet::ConnAck(a) => format!(
            "CONNACK reason={:#04x} topic_alias_max={:?}",
            a.reason_code, a.properties.topic_alias_maximum
        ),
        Packet::Publish(x) => format!(
            "PUBLISH topic={} qos={} retain={} dup={} id={:?} alias={:?} bytes={}",
            if x.topic.as_str().is_empty() {
                "-"
            } else {
                x.topic.as_str()
            },
            x.qos as u8,
            x.retain,
            x.dup,
            x.packet_id,
            x.properties.topic_alias,
            x.payload.len()
        ),
        Packet::PubAck(r) => format!("PUBACK id={} reason={:#04x}", r.packet_id, r.reason_code),
        Packet::PubRec(r) => format!("PUBREC id={} reason={:#04x}", r.packet_id, r.reason_code),
        Packet::PubRel(r) => format!("PUBREL id={} reason={:#04x}", r.packet_id, r.reason_code),
        Packet::PubComp(r) => format!("PUBCOMP id={} reason={:#04x}", r.packet_id, r.reason_code),
        Packet::Subscribe(s) => format!(
            "SUBSCRIBE id={} filters={}",
            s.packet_id,
            s.filters
                .iter()
                .map(|f| format!("{}@{}", f.filter.as_str(), f.options.qos as u8))
                .collect::<Vec<_>>()
                .join(",")
        ),
        Packet::SubAck(s) => format!("SUBACK id={} codes={:x?}", s.packet_id, s.reason_codes),
        Packet::Unsubscribe(u) => format!("UNSUBSCRIBE id={}", u.packet_id),
        Packet::UnsubAck(u) => format!("UNSUBACK id={}", u.packet_id),
        Packet::PingReq => "PINGREQ".into(),
        Packet::PingResp => "PINGRESP".into(),
        Packet::Disconnect(d) => format!("DISCONNECT reason={:#04x}", d.reason_code),
        Packet::Auth(a) => format!("AUTH reason={:#04x}", a.reason_code),
    }
}

struct Conn {
    id: u64,
    session: Mutex<Session>,
    client: TcpStream,
    server: TcpStream,
}

impl Conn {
    fn close(&self) {
        let _ = self.client.shutdown(Shutdown::Both);
        let _ = self.server.shutdown(Shutdown::Both);
    }

    fn pump(&self, dir: Direction) {
        let (mut from, tag) = match dir {
            Direction::ClientToServer => (&self.client, "c2s"),
            Direction::ServerToClient => (&self.server, "s2c"),
        };
        let mut buf = BytesMut::new();
        let mut chunk = [0u8; 16 * 1024];
        let mut judge = DenyPrefix;
        loop {
            let n = match from.read(&mut chunk) {
                Ok(0) | Err(_) => {
                    println!("EOF conn={} dir={tag}", self.id);
                    self.close();
                    return;
                }
                Ok(n) => n,
            };
            buf.extend_from_slice(&chunk[..n]);
            let mut session = self.session.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                let frame = match session.decoder(dir).decode(&mut buf) {
                    Ok(Decoded::NeedMore { .. }) => break,
                    Ok(Decoded::Frame(f)) => f,
                    Err(e) => {
                        println!("ERROR conn={} dir={tag} {e}", self.id);
                        if let Some(b) = session.goodbye_for(&e) {
                            let _ = (&self.client).write_all(&b);
                        }
                        self.close();
                        return;
                    }
                };
                println!(
                    "FRAME conn={} dir={tag} {}",
                    self.id,
                    describe(&frame.packet)
                );
                match session.process(dir, frame, Instant::now(), &mut judge) {
                    Ok(actions) => {
                        for a in actions {
                            match a {
                                Action::ToServer(b) => {
                                    println!("WRITE conn={} to=server bytes={}", self.id, b.len());
                                    let _ = (&self.server).write_all(&b);
                                }
                                Action::ToClient(b) => {
                                    println!("WRITE conn={} to=client bytes={}", self.id, b.len());
                                    let _ = (&self.client).write_all(&b);
                                }
                                Action::Close { to_client, reason } => {
                                    println!("CLOSE conn={} reason={}", self.id, reason.label());
                                    if let Some(b) = to_client {
                                        let _ = (&self.client).write_all(&b);
                                    }
                                    self.close();
                                    return;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        println!("ERROR conn={} dir={tag} {e}", self.id);
                        if let Some(b) = session.goodbye_for(&e) {
                            let _ = (&self.client).write_all(&b);
                        }
                        self.close();
                        return;
                    }
                }
            }
        }
    }
}

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let listen = args.next().unwrap_or_else(|| "127.0.0.1:18830".into());
    let broker = args.next().unwrap_or_else(|| "127.0.0.1:1883".into());
    let listener = TcpListener::bind(&listen)?;
    println!("READY listen={listen} broker={broker}");
    let ids = AtomicU64::new(1);
    for client in listener.incoming() {
        let client = client?;
        let server = match TcpStream::connect(&broker) {
            Ok(s) => s,
            Err(e) => {
                println!("DIAL failed: {e}");
                continue;
            }
        };
        let conn = Arc::new(Conn {
            id: ids.fetch_add(1, Ordering::Relaxed),
            session: Mutex::new(Session::new(Limits::default(), Instant::now())),
            client,
            server,
        });
        for dir in [Direction::ClientToServer, Direction::ServerToClient] {
            let c = Arc::clone(&conn);
            std::thread::spawn(move || c.pump(dir));
        }
    }
    Ok(())
}
