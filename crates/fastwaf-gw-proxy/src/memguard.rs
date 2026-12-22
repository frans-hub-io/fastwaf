//! The memory guard: keeps the container's real memory use below its limit.
//!
//! The budget ([`crate::budget`]) counts what the proxy reserves. Kernel memory of the sockets is
//! not in it, and data that fits a send buffer never blocks a write, so the proxy cannot see it.
//! The guard reads `memory.current`, `memory.max` and `memory.stat` of the container's cgroup
//! (v2) every [`TICK`]. Use is `memory.current` without the page cache, which the kernel can
//! reclaim. Without these files or without a limit the guard is off.
//!
//! - **Hold**, from [`HOLD_PERCENT`] of the limit until below [`RELEASE_PERCENT`]: the budget
//!   counts as spent ([`Budget::hold`]).
//! - **Shed**, from [`SHED_PERCENT`] until below [`HOLD_PERCENT`]: nothing new is reserved, and
//!   connections are closed with a reset ([`MEMORY`], [`Socket`]), at most [`MAX_CLOSES`] per
//!   tick, in the order of [`ConnTable::shed`]. What was closed in the last two ticks counts as
//!   freed, so that memory which shows up late is not asked for twice.
//!
//! The allocator keeps freed heap memory for new connections and does not return it, so a close
//! frees only kernel memory at once. The guard therefore estimates a connection by the memory
//! outside the heap, lets reservations use the heap that is already there, and does not try to
//! get below the heap plus the distance between the two marks.
//!
//! [`ConnTable::shed`]: crate::conn::ConnTable::shed

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::Ctx;
use crate::conn::{ConnInfo, MEMORY};
use crate::metrics::l1;

/// Where a container sees its own cgroup.
pub const CGROUP: &str = "/sys/fs/cgroup";
/// Time between two readings.
pub const TICK: Duration = Duration::from_millis(250);
/// The budget counts as spent from this share of the limit.
pub const HOLD_PERCENT: u64 = 80;
/// It no longer does below this one.
pub const RELEASE_PERCENT: u64 = 75;
/// Connections are closed from this share of the limit.
pub const SHED_PERCENT: u64 = 87;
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
}

/// How many connections to close.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Closes {
    /// To get below the first mark: connections that hold memory without moving data.
    pub any: usize,
    /// Of these, to get below the second mark: any connection.
    pub active: usize,
}

impl Guard {
    /// The state after the last [`Guard::step`].
    pub fn state(&self) -> State {
        self.state
    }

    /// Takes a reading with `open` connections; [`Guard::closed`] follows.
    pub fn step(&mut self, m: Sample, open: usize) -> Closes {
        let mark = |percent| m.limit / 100 * percent;
        let (hold, shed) = (mark(HOLD_PERCENT), mark(SHED_PERCENT));
        let target = (m.anon + (shed - hold)).clamp(hold, shed);
        self.state = if m.used >= shed || (self.state == State::Shed && m.used >= target) {
            State::Shed
        } else if m.used >= hold || (self.state != State::Normal && m.used >= mark(RELEASE_PERCENT))
        {
            State::Hold
        } else {
            State::Normal
        };
        if self.state != State::Shed || open == 0 {
            return Closes::default();
        }
        let each = Self::each(m, open);
        let expected = m.used.saturating_sub(self.closed.iter().sum());
        let above = |mark| {
            let n = expected.saturating_sub(mark).div_ceil(each);
            usize::try_from(n).map_or(MAX_CLOSES, |n| n.min(MAX_CLOSES))
        };
        Closes {
            any: above(target),
            active: above(shed),
        }
    }

    /// Records that `n` connections were closed after the last step.
    pub fn closed(&mut self, m: Sample, open: usize, n: usize) {
        self.closed = [Self::each(m, open) * n as u64, self.closed[0]];
    }

    fn each(m: Sample, open: usize) -> u64 {
        (m.used.saturating_sub(m.anon) / open.max(1) as u64).max(1)
    }
}

/// Runs the guard on the cgroup in `dir`, until the task is dropped.
pub async fn run(ctx: Arc<Ctx>, dir: PathBuf) {
    let mut guard = Guard::default();
    let mut on: Option<bool> = None;
    let mut base = None;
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
            if on != Some(false) {
                tracing::warn!(dir = %dir.display(), "memory guard off: no cgroup v2 memory files, or no memory limit");
                on = Some(false);
                guard = Guard::default();
                ctx.conns.tight.store(false, Ordering::Release);
                ctx.budget.release_hold();
                ctx.metrics.memory_guard_state.set(-1);
            }
            continue;
        };
        if on != Some(true) {
            tracing::info!(limit = m.limit, "memory guard on");
            on = Some(true);
        }
        gauge("usage", m.used);
        gauge("limit", m.limit);
        let open = ctx.conns.len();
        let before = guard.state();
        let closes = guard.step(m, open);
        let state = guard.state();
        if state != before {
            tracing::info!(
                usage = m.used,
                limit = m.limit,
                open,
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
            State::Hold => ctx.budget.hold(heap),
            State::Shed => ctx.budget.refuse(),
        }
        let closed = ctx.conns.shed(closes, ctx.conns.now_ms());
        for c in &closed {
            ctx.audit
                .evicted(&c.listener_name(), c.route(), c.source, MEMORY);
        }
        guard.closed(m, open, closed.len());
    }
}

/// A TCP socket of a connection, reset when it is dropped if the connection asks for it
/// ([`ConnInfo::reset_on_close`]).
#[derive(Debug)]
pub struct Socket {
    stream: TcpStream,
    conn: Arc<ConnInfo>,
}

impl Socket {
    /// `stream` as a socket of `conn`.
    pub fn new(stream: TcpStream, conn: &Arc<ConnInfo>) -> Self {
        Socket {
            stream,
            conn: Arc::clone(conn),
        }
    }

    /// The stream.
    pub fn get_ref(&self) -> &TcpStream {
        &self.stream
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if self.conn.is_reset() {
            let _ = socket2::SockRef::from(&self.stream).set_linger(Some(Duration::ZERO));
        }
    }
}

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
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
            (870, State::Shed),
            (801, State::Shed),
            (799, State::Hold),
            (869, State::Hold),
            (749, State::Normal),
        ] {
            g.step(at(used, 500), 100);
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
            let n = g.step(m, open).any;
            assert!(n <= MAX_CLOSES);
            total += n;
            g.closed(m, open, n);
        }
        assert_eq!(total, 3 * MAX_CLOSES, "100 MiB at 50 KiB each: 2000");
        let mut g = Guard::default();
        let m = at(880, 368);
        let first = g.step(m, 1_024).any;
        assert_eq!(first, 160, "80 MiB at 0.5 MiB each");
        g.closed(m, 1_024, first);
        for _ in 0..2 {
            assert_eq!(g.step(m, 860).any, 0, "nothing freed yet");
            g.closed(m, 860, 0);
        }
        assert!(g.step(m, 860).any > 0, "it was not freed");
    }

    #[test]
    fn active_connections_are_for_the_second_mark_only() {
        let mut g = Guard::default();
        let c = g.step(at(880, 368), 1_024);
        assert_eq!((c.any, c.active), (160, 20));
        g.closed(at(880, 368), 1_024, 0);
        let c = g.step(at(860, 348), 1_024);
        assert_eq!((c.any, c.active), (120, 0));
    }

    #[test]
    fn a_heap_near_the_marks_does_not_close_every_connection() {
        let mut g = Guard::default();
        g.step(at(880, 810), 1_000);
        assert_eq!(g.state(), State::Shed);
        g.step(at(860, 810), 1_000);
        assert_eq!(g.state(), State::Hold);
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
