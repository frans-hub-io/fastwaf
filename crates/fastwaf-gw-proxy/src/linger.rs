//! The end of a connection: data the peer has not taken yet.
//!
//! After an orderly close the kernel keeps unsent data for minutes when the peer does not read
//! it, and nothing counts that memory. So the proxy closes a socket itself only when its send
//! queue is empty. [`crate::memguard::Socket`] sends the FIN when it is dropped and hands the
//! stream to its connection; [`finish`] then keeps the connection, with its slot, its
//! reservation and its place in the table, until the peer has acknowledged everything. A
//! peer that takes nothing for `writeStallMs`, or less than [`MIN_RATE`] on average after
//! that time, is reset. When everything has arrived already, the connection ends at once.
//!
//! The kernel tells the length of a send queue over a `sock_diag` netlink socket ([`Probe`]).
//! Where it does not, the socket is closed in order with a `TCP_USER_TIMEOUT` of
//! [`BLIND_TIMEOUT`].

use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::conn::{ConnInfo, lock};

/// Bytes per second a peer must take on average, beside the time a write may stall.
pub const MIN_RATE: u32 = 1024;
/// Longest time a connection is kept for its unsent data.
pub const MAX: Duration = Duration::from_secs(300);
/// The same for one the proxy decided to close (to make room, or because its certificate expired);
/// it had `flushMs` before.
pub const MAX_DECIDED: Duration = Duration::from_secs(1);
/// After this time the connection is the first to make room, and the first the memory guard
/// closes. The last data of most connections has arrived by then.
pub const GRACE: Duration = Duration::from_secs(1);
/// `TCP_USER_TIMEOUT` of a socket whose send queue cannot be read.
pub const BLIND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PAUSE: Duration = Duration::from_millis(250);

/// How the wait for the peer ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// Everything was sent.
    Sent,
    /// A peer was too slow and was reset.
    Stalled,
    /// The connection was closed for another one or by the memory guard.
    Killed,
}

const AF_NETLINK: i32 = 16;
const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const ENOENT: i32 = 2;
const HEADER: usize = 16;

/// Reads the length of send queues.
#[derive(Debug, Default)]
pub struct Probe(Mutex<(Option<Socket>, u32)>);

/// `inet_diag_req_v2` for one TCP socket, with its netlink header.
fn request(local: SocketAddr, peer: SocketAddr, seq: u32) -> Vec<u8> {
    let (family, scope) = match peer {
        SocketAddr::V4(_) => (2, 0),
        SocketAddr::V6(v6) => (10, v6.scope_id()),
    };
    let mut m = Vec::with_capacity(72);
    m.extend(72_u32.to_ne_bytes());
    m.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    m.extend(1_u16.to_ne_bytes());
    m.extend(seq.to_ne_bytes());
    m.extend([0; 4]);
    m.extend([family, 6, 0, 0]);
    m.extend(u32::MAX.to_ne_bytes());
    m.extend(local.port().to_be_bytes());
    m.extend(peer.port().to_be_bytes());
    for ip in [local.ip(), peer.ip()] {
        let mut bytes = [0; 16];
        match ip {
            IpAddr::V4(v4) => bytes[..4].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) => bytes = v6.octets(),
        }
        m.extend(bytes);
    }
    m.extend(scope.to_ne_bytes());
    m.extend([0xFF; 8]);
    m
}

/// The queue in an answer: `None` when it has none.
fn queued(answer: &[u8]) -> Option<u32> {
    let word = |at: usize| {
        let b = answer.get(at..at + 4)?;
        Some(u32::from_ne_bytes(b.try_into().ok()?))
    };
    match u16::from_ne_bytes(answer.get(4..6)?.try_into().ok()?) {
        NLMSG_ERROR => (word(HEADER)? == (-ENOENT).cast_unsigned()).then_some(0),
        SOCK_DIAG_BY_FAMILY => match answer.get(HEADER + 1)? {
            // FIN_WAIT2, TIME_WAIT, CLOSE; LISTEN: the socket itself is gone.
            5 | 6 | 7 | 10 => Some(0),
            _ => word(HEADER + 60),
        },
        _ => None,
    }
}

impl Probe {
    /// Bytes the peer has not acknowledged, a FIN counted as one; `None` when the kernel does
    /// not tell.
    pub fn unsent(&self, stream: &TcpStream) -> Option<u32> {
        let (Ok(local), Ok(peer)) = (stream.local_addr(), stream.peer_addr()) else {
            return Some(0);
        };
        let mut slot = lock(&self.0);
        let (sock, seq) = &mut *slot;
        *seq = seq.wrapping_add(1);
        let answer = Self::ask(sock, &request(local, peer, *seq), *seq);
        if answer.is_none() {
            *sock = None;
        }
        answer
    }

    fn ask(sock: &mut Option<Socket>, request: &[u8], seq: u32) -> Option<u32> {
        if sock.is_none() {
            let kind = Type::DGRAM.nonblocking().cloexec();
            let protocol = Protocol::from(NETLINK_SOCK_DIAG);
            *sock = Socket::new(Domain::from(AF_NETLINK), kind, Some(protocol)).ok();
        }
        let sock = sock.as_mut()?;
        sock.send(request).ok()?;
        let mut answer = [0; 1024];
        loop {
            let n = sock.read(&mut answer).ok()?;
            let answer = answer.get(..n)?;
            if answer.get(8..12)? == seq.to_ne_bytes() {
                return queued(answer);
            }
        }
    }
}

/// Closes `stream` with a reset; unsent data is dropped.
pub fn reset(stream: TcpStream) {
    let _ = SockRef::from(&stream).set_linger(Some(Duration::ZERO));
}

struct Left {
    stream: TcpStream,
    queued: u32,
    moved: Instant,
    until: Instant,
}

/// Waits until the peers of `conn`'s closed sockets have taken their data; each has at most
/// `stall` without taking any.
pub async fn finish(probe: &Probe, conn: &Arc<ConnInfo>, stall: Duration) -> Ended {
    let start = Instant::now();
    let decided = conn.close_reason().is_some();
    let mut ended = Ended::Sent;
    let mut left = Vec::new();
    for stream in conn.take_sockets() {
        match probe.unsent(&stream) {
            Some(0 | 1) => {}
            Some(queued) => {
                let slow = Duration::from_secs(u64::from(queued / MIN_RATE));
                let most = if decided { MAX_DECIDED } else { MAX };
                left.push(Left {
                    stream,
                    queued,
                    moved: start,
                    until: start + (stall + slow).min(most),
                });
            }
            None => close_blind(&stream),
        }
    }
    if left.is_empty() {
        return ended;
    }
    conn.leave();
    let mut pause = Duration::from_millis(1);
    let mut offered = false;
    while !left.is_empty() {
        tokio::select! {
            biased;
            () = conn.kill.cancelled() => {
                left.into_iter().for_each(|l| reset(l.stream));
                return Ended::Killed;
            }
            () = tokio::time::sleep(pause) => {}
        }
        pause = (pause * 2).min(MAX_PAUSE);
        let now = Instant::now();
        if !offered && now - start >= GRACE {
            conn.offer();
            offered = true;
        }
        let mut waiting = Vec::with_capacity(left.len());
        for mut l in left {
            match probe.unsent(&l.stream) {
                Some(0 | 1) => continue,
                Some(n) if n < l.queued => (l.queued, l.moved) = (n, now),
                Some(_) => {}
                None => {
                    close_blind(&l.stream);
                    continue;
                }
            }
            if now >= l.until || now - l.moved >= stall {
                reset(l.stream);
                ended = Ended::Stalled;
            } else {
                waiting.push(l);
            }
        }
        left = waiting;
    }
    ended
}

fn close_blind(stream: &TcpStream) {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        tracing::warn!("no sock_diag: closed connections with unsent data are not counted");
    });
    #[cfg(target_os = "linux")]
    let _ = SockRef::from(stream).set_tcp_user_timeout(Some(BLIND_TIMEOUT));
    #[cfg(not(target_os = "linux"))]
    let _ = stream;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn the_probe_reads_a_send_queue() {
        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let probe = Probe::default();
            let ip: IpAddr = ip.parse().unwrap();
            let sock = if ip.is_ipv4() {
                tokio::net::TcpSocket::new_v4().unwrap()
            } else {
                tokio::net::TcpSocket::new_v6().unwrap()
            };
            sock.set_recv_buffer_size(4096).unwrap();
            if sock.bind((ip, 0).into()).is_err() {
                continue;
            }
            let l = sock.listen(1).unwrap();
            let mut client = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let (mut server, _) = l.accept().await.unwrap();
            assert_eq!(probe.unsent(&client), Some(0), "{ip}");
            client.write_all(&[7; 20_000]).await.unwrap();
            let n = probe.unsent(&client).unwrap();
            assert!((10_000..=20_000).contains(&n), "{ip}: {n}");
            client.shutdown().await.unwrap();
            let mut all = Vec::new();
            server.read_to_end(&mut all).await.unwrap();
            assert_eq!(all.len(), 20_000);
            for _ in 0..100 {
                if probe.unsent(&client) == Some(0) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(probe.unsent(&client), Some(0), "{ip}");
            drop(server);
        }
    }

    #[test]
    fn an_answer_without_a_queue_is_unknown() {
        let mut error = vec![0; 20];
        error[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        error[16..20].copy_from_slice(&(-ENOENT).to_ne_bytes());
        assert_eq!(queued(&error), Some(0), "no such socket");
        error[16..20].copy_from_slice(&(-1_i32).to_ne_bytes());
        assert_eq!(queued(&error), None);
        assert_eq!(queued(&[]), None);
        assert_eq!(queued(&[0; 200]), None);
    }
}
