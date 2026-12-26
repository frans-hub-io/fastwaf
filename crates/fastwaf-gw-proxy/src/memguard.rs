//! The memory guard: keeps the container's real memory use below its limit.
//!
//! The budget ([`crate::budget`]) counts what the proxy reserves. Kernel memory of the sockets is
//! not in it, and data that fits a send buffer never blocks a write, so the proxy cannot see it.
//! The guard reads `memory.current`, `memory.max` and `memory.stat` of the container's cgroup
//! (v2) every [`TICK`]. Use is `memory.current` without the page cache, which the kernel can
//! reclaim. Without these files or without a limit, [`MISSES`] times in a row, the guard is off.
//!
//! - **Hold**, from [`HOLD_PERCENT`] of the limit until below [`RELEASE_PERCENT`]: the budget
//!   counts as spent ([`Budget::hold`]), except for heap that is there already
//!   ([`Guard::reusable`]).
//! - **Shed**, from [`SHED_PERCENT`] until below [`HOLD_PERCENT`]: nothing new is reserved, and
//!   connections are closed with a reset ([`MEMORY`], [`Socket`]), at most [`MAX_CLOSES`] per
//!   tick, in the order of [`ConnTable::shed`]. What was closed in the last two ticks counts as
//!   freed, so that memory which shows up late is not asked for twice. Below [`SHED_PERCENT`],
//!   when only connections that move data are next, Shed ends in Hold.
//!
//! The allocator keeps freed heap memory for new connections and does not return it, so a close
//! frees only kernel memory at once. The guard therefore estimates a connection by the memory
//! outside the heap, less [`UDP_SESSION_KERNEL`] for each UDP session, which it does not close,
//! and by no more than the buffers of its sockets can hold. When there is more memory than the
//! open connections can hold, they are not the cause: only those that hold unsent data go then
//! ([`Closes::quiet`] is 0), and without any the guard only holds. It does not try to get below the memory that no close can free plus the distance between the two
//! marks, and there is no Shed while closes could free less than [`WORTH_PERCENT`] of the limit.
//!
//! [`ConnTable::shed`]: crate::conn::ConnTable::shed

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use fastwaf_gw_model::CompiledListener;

use crate::Ctx;
use crate::conn::{BLOCKED_MS, ConnInfo, MEMORY};
use crate::metrics::l1;

/// Where a container sees its own cgroup.
pub const CGROUP: &str = "/sys/fs/cgroup";
/// Time between two readings.
pub const TICK: Duration = Duration::from_millis(250);
/// The budget counts as spent from this share of the limit.
pub const HOLD_PERCENT: u64 = 80;
/// It no longer does below this one.
pub const RELEASE_PERCENT: u64 = 75;
/// Connections are closed above this share of the limit.
pub const SHED_PERCENT: u64 = 87;
/// Closes help when they can free at least this share of the limit.
pub const WORTH_PERCENT: u64 = 3;
/// From the second mark on, so much may be reserved in all out of heap that is there already.
pub const REUSE_PERCENT: u64 = 5;
/// Failed readings in a row until the guard is off.
pub const MISSES: u32 = 5;
/// Kernel memory of a UDP session.
pub const UDP_SESSION_KERNEL: u64 = 4 * 1024;
/// Kernel memory of a connection beside its buffers.
pub const SOCKETS_KERNEL: u64 = 16 * 1024;
/// Most connections closed per tick.
pub const MAX_CLOSES: usize = 512;

/// One reading, in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sample {
    /// `memory.current` without the page cache.
    pub used: u64,
    /// `memory.max`.
    pub limit: u64,
    /// `anon` of `memory.stat`: the heap, also the part the allocator keeps for later.
    pub anon: u64,
}

impl Sample {
    /// Reads the files in `dir`; `None` when one is missing or there is no limit.
    pub fn read(dir: &Path) -> Option<Self> {
        let text = |name: &str| std::fs::read_to_string(dir.join(name)).ok();
        let stat = text("memory.stat")?;
        let field = |name: &str| {
            stat.lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.parse::<u64>().ok())
        };
        let current: u64 = text("memory.current")?.trim().parse().ok()?;
        let cache = field("active_file")?.saturating_add(field("inactive_file")?);
        Some(Sample {
            used: current.saturating_sub(cache),
            limit: text("memory.max")?.trim().parse().ok()?,
            anon: field("anon")?,
        })
    }
}

/// What the guard does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    /// Nothing.
    #[default]
    Normal,
    /// The budget counts as spent.
    Hold,
    /// Connections are closed too.
    Shed,
}

/// The guard's memory between two readings.
#[derive(Debug, Default)]
pub struct Guard {
    state: State,
    closed: [u64; 2],
    /// What closing one connection frees, by the last reading.
    each: u64,
    /// Shed goes on only while there is something to close.
    optional: bool,
}

/// What is open at a reading.
#[derive(Clone, Copy, Debug)]
pub struct Open {
    /// TCP and TLS connections.
    pub conns: usize,
    /// UDP sessions.
    pub udp: usize,
    /// Most kernel memory of one connection.
    pub most: u64,
}

impl Open {
    /// `conns` connections with buffers of any size.
    pub fn of(conns: usize) -> Self {
        Open {
            conns,
            udp: 0,
            most: u64::MAX,
        }
    }

    /// The most kernel memory of a connection whose two sockets have buffers of
    /// `socket_buffer` bytes; the kernel uses twice that per buffer, and at times some more, so
    /// this is half as much again.
    pub fn most(socket_buffer: u32) -> u64 {
        4 * 3 * u64::from(socket_buffer) + SOCKETS_KERNEL
    }
}

/// How many connections to close.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Closes {
    /// To get below the first mark: connections that hold unsent data.
    pub any: usize,
    /// Of these: also silent and idle ones.
    pub quiet: usize,
    /// Of these, to get below the second mark: any connection.
    pub active: usize,
}

impl Guard {
    /// The state after the last [`Guard::step`].
    pub fn state(&self) -> State {
        self.state
    }

    /// Takes a reading; [`Guard::closed`] follows.
    pub fn step(&mut self, m: Sample, open: Open) -> Closes {
        let mark = |percent| m.limit / 100 * percent;
        let kernel = m.used.saturating_sub(m.anon);
        let conns = kernel.saturating_sub(open.udp as u64 * UDP_SESSION_KERNEL);
        let share = conns.checked_div(open.conns as u64).unwrap_or(0);
        let each = share.min(open.most);
        let explained = share == each;
        let fixed = m.used - each * open.conns as u64;
        let hold = mark(HOLD_PERCENT);
        let shed = mark(SHED_PERCENT).max(fixed + mark(WORTH_PERCENT));
        let target = (fixed + mark(SHED_PERCENT - HOLD_PERCENT)).clamp(hold, shed);
        self.each = each.max(1);
        self.optional = false;
        self.state = if m.used > shed || (self.state == State::Shed && m.used >= target) {
            State::Shed
        } else if m.used >= hold || (self.state != State::Normal && m.used >= mark(RELEASE_PERCENT))
        {
            State::Hold
        } else {
            State::Normal
        };
        if self.state != State::Shed {
            return Closes::default();
        }
        let expected = m.used.saturating_sub(self.closed.iter().sum());
        let above = |mark| {
            let n = expected.saturating_sub(mark).div_ceil(self.each);
            usize::try_from(n).map_or(MAX_CLOSES, |n| n.min(MAX_CLOSES))
        };
        let closes = Closes {
            any: above(target),
            quiet: if explained { above(target) } else { 0 },
            active: if explained { above(shed) } else { 0 },
        };
        self.optional = (m.used <= shed || !explained) && closes.any > 0;
        closes
    }

    /// Records that `n` connections were closed after the last step.
    pub fn closed(&mut self, n: usize) {
        self.closed = [self.each * n as u64, self.closed[0]];
        if self.optional && n == 0 {
            self.state = State::Hold;
        }
    }

    /// Up to how much may be reserved in Hold because the heap has grown by `heap` bytes and
    /// keeps them, with `reserved` bytes reserved now. Reservations that do not find a place in
    /// that memory make the heap grow, so below the second mark they may only fill the distance
    /// to it, and from there on all of them together are at most [`REUSE_PERCENT`] of the limit.
    pub fn reusable(m: Sample, heap: u64, reserved: u64) -> u64 {
        let mark = |percent| m.limit / 100 * percent;
        heap.min(match mark(SHED_PERCENT).checked_sub(m.used) {
            Some(room) if room > 0 => reserved.saturating_add(room),
            _ => mark(REUSE_PERCENT),
        })
    }
}

/// Runs the guard on the cgroup in `dir`, until the task is dropped.
pub async fn run(ctx: Arc<Ctx>, dir: PathBuf) {
    let mut guard = Guard::default();
    let mut on: Option<bool> = None;
    let mut base = None;
    let mut misses = 0;
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let gauge = |kind, v: u64| {
        ctx.metrics
            .memory_guard_bytes
            .get_or_create(&l1("kind", kind))
            .set(i64::try_from(v).unwrap_or(i64::MAX));
    };
    loop {
        tick.tick().await;
        let Some(m) = Sample::read(&dir) else {
            misses += 1;
            if on != Some(false) && misses >= MISSES {
                tracing::warn!(dir = %dir.display(), "memory guard off: no cgroup v2 memory files, or no memory limit");
                on = Some(false);
                guard = Guard::default();
                ctx.conns.tight.store(false, Ordering::Release);
                ctx.budget.release_hold();
                ctx.metrics.memory_guard_state.set(-1);
            }
            continue;
        };
        misses = 0;
        if on != Some(true) {
            tracing::info!(limit = m.limit, "memory guard on");
            on = Some(true);
        }
        gauge("usage", m.used);
        gauge("limit", m.limit);
        let open = Open {
            conns: ctx.conns.len(),
            udp: ctx.conns.udp.load(Ordering::Acquire),
            most: ctx.store.load().map_or(u64::MAX, |s| {
                let default = s.settings.budget.socket_buffer();
                let of = |l: &CompiledListener| l.ir.limits.socket_buffer(&s.settings.budget);
                // Open connections keep the buffers of the snapshot they started with.
                let had = ctx.conns.largest_buffer.load(Ordering::Relaxed);
                Open::most(s.listeners.iter().map(of).fold(default.max(had), u32::max))
            }),
        };
        let before = guard.state();
        let closes = guard.step(m, open);
        if guard.state() == State::Shed {
            ctx.budget.refuse();
        }
        let closed = ctx.conns.shed(closes, ctx.conns.now_ms());
        guard.closed(closed.len());
        let state = guard.state();
        if state != before {
            tracing::info!(
                usage = m.used,
                limit = m.limit,
                open = open.conns,
                ?state,
                "memory guard"
            );
        }
        ctx.metrics.memory_guard_state.set(state as i64);
        ctx.conns
            .tight
            .store(state != State::Normal, Ordering::Release);
        let heap = m.anon.saturating_sub(*base.get_or_insert(m.anon));
        match state {
            State::Normal => ctx.budget.release_hold(),
            State::Hold => ctx.budget.hold(Guard::reusable(m, heap, ctx.budget.used())),
            State::Shed => {}
        }
        for c in &closed {
            ctx.audit
                .evicted(&c.listener_name(), c.route(), c.source, MEMORY);
        }
    }
}

/// A TCP socket of a connection. It is reset when it is dropped if the connection asks for it
/// ([`ConnInfo::reset_on_close`]), or when the connection ended with a stalled write
/// ([`ConnInfo::is_stalled`]) and this is the socket whose peer does not read. The other one is
/// closed in order, so its peer gets what was written: the FIN is sent, and the connection keeps
/// the stream until the peer has taken the data ([`crate::linger`]).
#[derive(Debug)]
pub struct Socket {
    /// `None` only while it is dropped.
    stream: Option<TcpStream>,
    conn: Arc<ConnInfo>,
    /// Since when a write waits for the peer.
    waiting: Option<Instant>,
}

impl Socket {
    /// `stream` as a socket of `conn`.
    pub fn new(stream: TcpStream, conn: &Arc<ConnInfo>) -> Self {
        Socket {
            stream: Some(stream),
            conn: Arc::clone(conn),
            waiting: None,
        }
    }

    /// Reads without taking the data out ([`TcpStream::peek`]).
    pub async fn peek(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &self.stream {
            Some(s) => s.peek(buf).await,
            None => Err(gone()),
        }
    }

    /// The address of the peer.
    pub fn peer_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.stream.as_ref().ok_or_else(gone)?.peer_addr()
    }

    fn stream(&mut self) -> std::io::Result<Pin<&mut TcpStream>> {
        self.stream.as_mut().map(Pin::new).ok_or_else(gone)
    }
}

fn gone() -> std::io::Error {
    std::io::ErrorKind::NotConnected.into()
}

impl Drop for Socket {
    fn drop(&mut self) {
        let Some(stream) = self.stream.take() else {
            return;
        };
        let half = Duration::from_millis(BLOCKED_MS / 2);
        let unread = self.waiting.is_some_and(|since| since.elapsed() >= half);
        if self.conn.is_reset() || (self.conn.is_stalled() && unread) {
            crate::linger::reset(stream);
        } else {
            let _ = socket2::SockRef::from(&stream).shutdown(std::net::Shutdown::Write);
            self.conn.keep_socket(stream);
        }
    }
}

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().stream()?.poll_read(cx, buf)
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let r = this.stream()?.poll_write(cx, buf);
        if r.is_pending() {
            this.waiting.get_or_insert_with(Instant::now);
        } else {
            this.waiting = None;
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.get_mut().stream()?.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.get_mut().stream()?.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn at(used: u64, anon: u64) -> Sample {
        Sample {
            used: used * MIB,
            limit: 1000 * MIB,
            anon: anon * MIB,
        }
    }

    #[test]
    fn the_marks_have_hysteresis() {
        let mut g = Guard::default();
        for (used, state) in [
            (799, State::Normal),
            (800, State::Hold),
            (869, State::Hold),
            (751, State::Hold),
            (749, State::Normal),
            (799, State::Normal),
            (870, State::Hold),
            (871, State::Shed),
            (801, State::Shed),
            (799, State::Hold),
            (869, State::Hold),
            (749, State::Normal),
        ] {
            g.step(at(used, 500), Open::of(100));
            assert_eq!(g.state(), state, "at {used}");
        }
    }

    #[test]
    fn closes_what_is_needed_once_when_memory_shows_up_late() {
        let mut g = Guard::default();
        let open = 8_000;
        let m = at(900, 500);
        let mut total = 0;
        for _ in 0..3 {
            let n = g.step(m, Open::of(open)).any;
            assert!(n <= MAX_CLOSES);
            total += n;
            g.closed(n);
        }
        assert_eq!(total, 3 * MAX_CLOSES, "100 MiB at 50 KiB each: 2000");
        let mut g = Guard::default();
        let m = at(880, 368);
        let first = g.step(m, Open::of(1_024)).any;
        assert_eq!(first, 160, "80 MiB at 0.5 MiB each");
        g.closed(first);
        for _ in 0..2 {
            assert_eq!(g.step(m, Open::of(860)).any, 0, "nothing freed yet");
            g.closed(0);
        }
        assert!(g.step(m, Open::of(860)).any > 0, "it was not freed");
    }

    #[test]
    fn active_connections_are_for_the_second_mark_only() {
        let mut g = Guard::default();
        let c = g.step(at(880, 368), Open::of(1_024));
        assert_eq!((c.any, c.active), (160, 20));
        g.closed(0);
        let c = g.step(at(860, 348), Open::of(1_024));
        assert_eq!((c.any, c.active), (120, 0));
        g.closed(1);
        assert_eq!(g.state(), State::Shed);
        g.closed(0);
        assert_eq!(g.state(), State::Hold, "nothing else is left to close");
        assert_eq!(g.step(at(860, 348), Open::of(1_024)), Closes::default());
    }

    #[test]
    fn a_heap_near_the_marks_does_not_close_every_connection() {
        let mut g = Guard::default();
        g.step(at(880, 810), Open::of(1_000));
        assert_eq!(g.state(), State::Shed);
        g.step(at(860, 810), Open::of(1_000));
        assert_eq!(g.state(), State::Hold);
    }

    #[test]
    fn no_shed_when_closing_cannot_help() {
        let most = Open::most(32 * 1024);
        let shed = |m, conns, udp| {
            let mut g = Guard::default();
            g.step(m, Open { conns, udp, most });
            g.state() == State::Shed
        };
        assert!(!shed(at(880, 880), 0, 0), "no connection");
        assert!(!shed(at(990, 300), 0, 500), "UDP sessions only");
        assert!(!shed(at(909, 880), 1_000, 0), "29 MiB could be freed");
        assert!(shed(at(911, 880), 1_000, 0));
        assert!(!shed(at(880, 600), 50, 0), "50 connections cannot hold it");
        assert!(shed(at(880, 600), 500, 0));
        assert!(!shed(at(880, 800), 500, 14_000), "most of it is UDP");
        let mut g = Guard::default();
        let open = Open {
            conns: 1_024,
            udp: 256,
            most: u64::MAX,
        };
        assert_eq!(g.step(at(881, 368), open).any, 162, "0.5 MiB each");
    }

    #[test]
    fn memory_the_connections_cannot_hold_closes_only_those_with_unsent_data() {
        let mut g = Guard::default();
        let open = |conns| Open {
            conns,
            udp: 0,
            most: Open::most(32 * 1024),
        };
        let c = g.step(at(890, 400), open(1_000));
        assert_eq!(g.state(), State::Shed);
        assert!(c.any > 0);
        assert_eq!((c.quiet, c.active), (0, 0));
        g.closed(0);
        assert_eq!(g.state(), State::Hold, "nothing to gain");
        let c = g.step(at(890, 400), open(2_000));
        assert!(c.quiet == c.any && c.active > 0, "they can hold it");
    }

    #[test]
    fn reused_heap_does_not_pass_the_second_mark_step_by_step() {
        let of = |used, heap, reserved| {
            Guard::reusable(at(used, used), heap * MIB, reserved * MIB) / MIB
        };
        assert_eq!(of(800, 600, 100), 170, "the distance to the mark");
        assert_eq!(of(800, 150, 100), 150, "no more than there is");
        assert_eq!(of(869, 860, 500), 501);
        assert_eq!(of(870, 860, 0), 50);
        assert_eq!(of(870, 860, 500), 50, "that much is reserved already");
        let (mut used, mut reserved) = (800, 0);
        for _ in 0..100 {
            let more = of(used, used, reserved).saturating_sub(reserved);
            reserved += more;
            used += more;
        }
        assert_eq!(used, 870, "a heap that reuses nothing");
    }

    #[test]
    fn reads_the_files_of_a_cgroup() {
        let dir = std::env::temp_dir().join(format!("memguard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
        assert_eq!(Sample::read(&dir), None);
        write("memory.current", "1000\n");
        write("memory.max", "max\n");
        write(
            "memory.stat",
            "anon 600\nfile 90\nanon_thp 5\ninactive_file 30\nactive_file 20\n",
        );
        assert_eq!(Sample::read(&dir), None, "no limit");
        write("memory.max", "2000\n");
        assert_eq!(
            Sample::read(&dir),
            Some(Sample {
                used: 950,
                limit: 2000,
                anon: 600
            })
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
