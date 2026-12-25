//! Bounded concurrent evaluations (`evaluation` in the configuration).
//!
//! At most `slots` evaluation segments run at once, one per CPU available to the pod by
//! default, so a request's evaluation does not time-slice with others and its latency stays
//! close to its own CPU time. Further segments wait in a FIFO queue of at most `max_queued`
//! entries for at most the queue timeout (or the caller's deadline, whichever comes first).
//! A full queue or an expired wait is a [`Rejected`], which the exchange turns into
//! `overloaded` under the policy's failure mode.

use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fastwaf_core::names::labels;
use prometheus_client::metrics::gauge::Gauge;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::EvaluationConfig;
use crate::metrics::{CauseLabels, Metrics};

/// Why a segment got no slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejected {
    /// `max_queued` segments were already waiting.
    QueueFull,
    /// The wait passed the queue timeout or the caller's deadline.
    QueueTimeout,
}

impl Rejected {
    /// The `cause` label of `fastwaf_eval_rejected_total`.
    pub fn cause(self) -> &'static str {
        match self {
            Rejected::QueueFull => labels::EVAL_QUEUE_FULL,
            Rejected::QueueTimeout => labels::EVAL_QUEUE_TIMEOUT,
        }
    }
}

/// A held evaluation slot; released on drop (also when moved into a blocking task that
/// outlives the request).
#[derive(Debug)]
pub struct Slot {
    _permit: OwnedSemaphorePermit,
    in_flight: Gauge,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.in_flight.dec();
    }
}

/// The evaluation limiter of one data-plane process.
#[derive(Debug)]
pub struct EvalLimiter {
    sem: Arc<Semaphore>,
    slots: usize,
    max_queued: usize,
    /// Milliseconds.
    queue_timeout: AtomicU64,
    /// Milliseconds.
    wall_ceiling: AtomicU64,
    queued: AtomicUsize,
}

struct QueuedGuard<'a> {
    queued: &'a AtomicUsize,
    gauge: &'a Gauge,
}

impl Drop for QueuedGuard<'_> {
    fn drop(&mut self) {
        self.queued.fetch_sub(1, Ordering::AcqRel);
        self.gauge.dec();
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

impl EvalLimiter {
    /// A limiter with `slots` (at least 1) concurrent segments.
    pub fn new(slots: usize, max_queued: usize, queue_timeout: Duration) -> Self {
        let slots = slots.max(1);
        EvalLimiter {
            sem: Arc::new(Semaphore::new(slots)),
            slots,
            max_queued,
            queue_timeout: AtomicU64::new(millis(queue_timeout)),
            wall_ceiling: AtomicU64::new(EvaluationConfig::default().wall_ceiling_millis),
            queued: AtomicUsize::new(0),
        }
    }

    /// From the configuration; `maxConcurrent: 0` uses [`available_cpus`].
    pub fn from_config(cfg: &EvaluationConfig) -> Self {
        let slots = if cfg.max_concurrent == 0 {
            available_cpus()
        } else {
            cfg.max_concurrent
        };
        let limiter = Self::new(
            slots,
            cfg.max_queued,
            Duration::from_millis(cfg.queue_timeout_millis),
        );
        limiter.set_times(cfg.queue_timeout_millis, cfg.wall_ceiling_millis);
        limiter
    }

    /// Replaces the queue timeout and the wall-clock ceiling (milliseconds).
    pub fn set_times(&self, queue_timeout_millis: u64, wall_ceiling_millis: u64) {
        self.queue_timeout
            .store(queue_timeout_millis, Ordering::Relaxed);
        self.wall_ceiling
            .store(wall_ceiling_millis, Ordering::Relaxed);
    }

    /// Longest wait for a slot.
    pub fn queue_timeout(&self) -> Duration {
        Duration::from_millis(self.queue_timeout.load(Ordering::Relaxed))
    }

    /// Wall-clock ceiling of one request's evaluation.
    pub fn wall_ceiling(&self) -> Duration {
        Duration::from_millis(self.wall_ceiling.load(Ordering::Relaxed))
    }

    /// Concurrent segments allowed.
    pub fn slots(&self) -> usize {
        self.slots
    }

    /// Waits for a slot until the queue timeout or `deadline`, whichever comes first.
    pub async fn acquire(&self, deadline: Instant, metrics: &Metrics) -> Result<Slot, Rejected> {
        let slot = |permit| {
            metrics.eval_in_flight.inc();
            Slot {
                _permit: permit,
                in_flight: metrics.eval_in_flight.clone(),
            }
        };
        if let Ok(p) = Arc::clone(&self.sem).try_acquire_owned() {
            return Ok(slot(p));
        }
        let rejected = |r: Rejected| {
            metrics
                .eval_rejected
                .get_or_create(&CauseLabels { cause: r.cause() })
                .inc();
            Err(r)
        };
        if self.queued.fetch_add(1, Ordering::AcqRel) >= self.max_queued {
            self.queued.fetch_sub(1, Ordering::AcqRel);
            return rejected(Rejected::QueueFull);
        }
        metrics.eval_queued.inc();
        let _guard = QueuedGuard {
            queued: &self.queued,
            gauge: &metrics.eval_queued,
        };
        let started = Instant::now();
        let until = deadline.min(started + self.queue_timeout());
        let r = tokio::time::timeout_at(
            tokio::time::Instant::from_std(until),
            Arc::clone(&self.sem).acquire_owned(),
        )
        .await;
        metrics
            .eval_queue_wait
            .observe(started.elapsed().as_secs_f64());
        match r {
            Ok(Ok(p)) => Ok(slot(p)),
            _ => rejected(Rejected::QueueTimeout),
        }
    }

    /// How long a segment arriving now would wait for a slot, at most `limit`: takes a slot in
    /// FIFO order like [`Self::acquire`] and releases it at once. Used by the admission-delay
    /// probe ([`crate::saturation`]); it neither counts in the `fastwaf_eval_*` metrics nor
    /// observes `maxQueued`.
    pub async fn probe_wait(&self, limit: Duration) -> Duration {
        if self.sem.try_acquire().is_ok() {
            return Duration::ZERO;
        }
        let started = Instant::now();
        let _ = tokio::time::timeout(limit, self.sem.acquire()).await;
        started.elapsed()
    }
}

/// CPU capacity of this process in CPUs: the cgroup v2 `cpu.max` quota as a fraction (the
/// smallest along the cgroup path), else [`std::thread::available_parallelism`]. The
/// denominator of the saturation ratio (`fastwaf_cpus`).
pub fn cpu_capacity() -> f64 {
    let parallel = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|c| cgroup_v2_path(&c).map(str::to_owned))
        .and_then(|rel| cgroup_quota_exact(Path::new("/sys/fs/cgroup"), &rel))
        .unwrap_or(parallel as f64)
}

/// CPUs available to this process: the cgroup v2 `cpu.max` quota rounded up (the smallest
/// along the cgroup path), capped by [`std::thread::available_parallelism`], at least 1.
pub fn available_cpus() -> usize {
    let parallel = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let quota = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|c| cgroup_v2_path(&c).map(str::to_owned))
        .and_then(|rel| cgroup_quota(Path::new("/sys/fs/cgroup"), &rel));
    quota.map_or(parallel, |q| q.min(parallel)).max(1)
}

/// The cgroup v2 path from `/proc/self/cgroup` (the `0::` line).
pub fn cgroup_v2_path(proc_cgroup: &str) -> Option<&str> {
    proc_cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::trim)
}

/// The smallest `cpu.max` quota in CPUs (rounded up) from `root/rel` up to `root`.
pub fn cgroup_quota(root: &Path, rel: &str) -> Option<usize> {
    smallest_cpu_max(root, rel, parse_cpu_max)
}

/// The smallest `cpu.max` quota in CPUs as a fraction from `root/rel` up to `root`.
pub fn cgroup_quota_exact(root: &Path, rel: &str) -> Option<f64> {
    smallest_cpu_max(root, rel, parse_cpu_max_exact)
}

fn smallest_cpu_max<T: PartialOrd + Copy>(
    root: &Path,
    rel: &str,
    parse: fn(&str) -> Option<T>,
) -> Option<T> {
    let mut dir = root.join(rel.trim_start_matches('/'));
    let mut best: Option<T> = None;
    loop {
        if let Some(q) = std::fs::read_to_string(dir.join("cpu.max"))
            .ok()
            .and_then(|s| parse(&s))
        {
            best = Some(best.map_or(q, |b| if q < b { q } else { b }));
        }
        if dir == root || !dir.pop() || !dir.starts_with(root) {
            break;
        }
    }
    best
}

fn cpu_max_fields(s: &str) -> Option<(u64, u64)> {
    let mut it = s.split_whitespace();
    let quota: u64 = it.next()?.parse().ok()?;
    let period: u64 = it.next().map_or(Some(100_000), |p| p.parse().ok())?;
    (quota != 0 && period != 0).then_some((quota, period))
}

/// `cpu.max` (`"<quota> <period>"` or `"max <period>"`) as CPUs rounded up; `None` without a
/// quota.
pub fn parse_cpu_max(s: &str) -> Option<usize> {
    let (quota, period) = cpu_max_fields(s)?;
    usize::try_from(quota.div_ceil(period)).ok()
}

/// `cpu.max` as CPUs, fractional (`"50000 100000"` is 0.5); `None` without a quota.
pub fn parse_cpu_max_exact(s: &str) -> Option<f64> {
    let (quota, period) = cpu_max_fields(s)?;
    Some(quota as f64 / period as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let p =
                std::env::temp_dir().join(format!("fastwaf-cgroup-{}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&p).expect("tmp");
            TempDir(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn cpu_max_parsing() {
        assert_eq!(parse_cpu_max("max 100000\n"), None);
        assert_eq!(parse_cpu_max("100000 100000\n"), Some(1));
        assert_eq!(parse_cpu_max("150000 100000"), Some(2));
        assert_eq!(parse_cpu_max("50000 100000"), Some(1));
        assert_eq!(parse_cpu_max("400000 100000"), Some(4));
        assert_eq!(parse_cpu_max(""), None);
        assert_eq!(parse_cpu_max("0 100000"), None);
        assert_eq!(parse_cpu_max("x 100000"), None);
        assert_eq!(parse_cpu_max_exact("50000 100000"), Some(0.5));
        assert_eq!(parse_cpu_max_exact("150000 100000\n"), Some(1.5));
        assert_eq!(parse_cpu_max_exact("max 100000"), None);
        assert_eq!(parse_cpu_max_exact("0 100000"), None);
    }

    #[test]
    fn cgroup_path_and_nested_quota() {
        assert_eq!(
            cgroup_v2_path("12:cpu:/x\n0::/kubepods/pod1/c1\n"),
            Some("/kubepods/pod1/c1")
        );
        assert_eq!(cgroup_v2_path("1:name=systemd:/\n"), None);
        let root = TempDir::new();
        let pod = root.path().join("kubepods/pod1");
        let c1 = pod.join("c1");
        std::fs::create_dir_all(&c1).expect("dirs");
        std::fs::write(root.path().join("cpu.max"), "max 100000\n").expect("w");
        std::fs::write(pod.join("cpu.max"), "300000 100000\n").expect("w");
        std::fs::write(c1.join("cpu.max"), "max 100000\n").expect("w");
        assert_eq!(cgroup_quota(root.path(), "/kubepods/pod1/c1"), Some(3));
        std::fs::write(c1.join("cpu.max"), "100000 100000\n").expect("w");
        assert_eq!(cgroup_quota(root.path(), "/kubepods/pod1/c1"), Some(1));
        assert_eq!(cgroup_quota(root.path(), "/"), None);
        std::fs::write(c1.join("cpu.max"), "50000 100000\n").expect("w");
        assert_eq!(cgroup_quota(root.path(), "/kubepods/pod1/c1"), Some(1));
        assert_eq!(
            cgroup_quota_exact(root.path(), "/kubepods/pod1/c1"),
            Some(0.5)
        );
        std::fs::write(c1.join("cpu.max"), "max 100000\n").expect("w");
        assert_eq!(
            cgroup_quota_exact(root.path(), "/kubepods/pod1/c1"),
            Some(3.0)
        );
        assert!(available_cpus() >= 1);
        assert!(cpu_capacity() > 0.0);
    }

    #[tokio::test]
    async fn probe_waits_in_line_without_counting() {
        let metrics = Metrics::new("community");
        let lim = Arc::new(EvalLimiter::new(1, 0, Duration::from_secs(5)));
        assert_eq!(lim.probe_wait(Duration::from_secs(1)).await, Duration::ZERO);
        let far = Instant::now() + Duration::from_secs(10);
        let held = lim.acquire(far, &metrics).await.expect("slot");
        let waited = lim.probe_wait(Duration::from_millis(30)).await;
        assert!(waited >= Duration::from_millis(25), "{waited:?}");
        let probe = {
            let lim = Arc::clone(&lim);
            tokio::spawn(async move { lim.probe_wait(Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(held);
        let waited = probe.await.expect("join");
        assert!(
            waited >= Duration::from_millis(15) && waited < Duration::from_secs(4),
            "{waited:?}"
        );
        let text = metrics.encode();
        assert!(text.contains("fastwaf_eval_queued 0"), "{text}");
        assert!(text.contains("fastwaf_eval_in_flight 0"), "{text}");
        assert!(!text.contains("fastwaf_eval_rejected_total{"), "{text}");
        lim.acquire(far, &metrics)
            .await
            .expect("the probe released its slot");
    }

    #[tokio::test]
    async fn slots_queue_full_and_timeout() {
        let metrics = Metrics::new("community");
        let lim = EvalLimiter::new(1, 1, Duration::from_millis(40));
        let far = Instant::now() + Duration::from_secs(10);
        let held = lim.acquire(far, &metrics).await.expect("first slot");
        assert!(metrics.encode().contains("fastwaf_eval_in_flight 1"));
        let lim = Arc::new(lim);
        let waiter = {
            let lim = Arc::clone(&lim);
            let metrics = Metrics::new("community");
            tokio::spawn(async move {
                let started = Instant::now();
                let r = lim.acquire(far, &metrics).await.map(drop);
                (r, started.elapsed())
            })
        };
        while lim.queued.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            lim.acquire(far, &metrics).await.map(drop),
            Err(Rejected::QueueFull)
        );
        let (r, waited) = waiter.await.expect("join");
        assert_eq!(r, Err(Rejected::QueueTimeout));
        assert!(waited >= Duration::from_millis(35), "{waited:?}");
        let short = Instant::now() + Duration::from_millis(5);
        let started = Instant::now();
        assert_eq!(
            lim.acquire(short, &metrics).await.map(drop),
            Err(Rejected::QueueTimeout)
        );
        assert!(
            started.elapsed() < Duration::from_millis(35),
            "the caller's deadline bounds the wait"
        );
        drop(held);
        let text = metrics.encode();
        assert!(text.contains("fastwaf_eval_in_flight 0"), "{text}");
        assert!(text.contains("fastwaf_eval_queued 0"), "{text}");
        assert!(
            text.contains("fastwaf_eval_rejected_total{cause=\"queue_full\"} 1"),
            "{text}"
        );
        assert!(
            text.contains("fastwaf_eval_rejected_total{cause=\"queue_timeout\"} 1"),
            "{text}"
        );
        assert!(
            text.contains("fastwaf_eval_queue_wait_seconds_count 1"),
            "{text}"
        );
        lim.acquire(far, &metrics).await.expect("free again");
    }

    #[tokio::test]
    async fn queued_segments_get_slots_in_order() {
        let metrics = Arc::new(Metrics::new("community"));
        let lim = Arc::new(EvalLimiter::new(1, 8, Duration::from_secs(5)));
        let far = Instant::now() + Duration::from_secs(10);
        let held = lim.acquire(far, &metrics).await.expect("slot");
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for i in 0..4 {
            let (l, m, order) = (Arc::clone(&lim), Arc::clone(&metrics), Arc::clone(&order));
            tasks.push(tokio::spawn(async move {
                let s = l.acquire(far, &m).await.expect("queued slot");
                order.lock().expect("lock").push(i);
                drop(s);
            }));
            while lim.queued.load(Ordering::Acquire) <= i {
                tokio::task::yield_now().await;
            }
        }
        assert!(metrics.encode().contains("fastwaf_eval_queued 4"));
        drop(held);
        for t in tasks {
            t.await.expect("join");
        }
        assert_eq!(*order.lock().expect("lock"), vec![0, 1, 2, 3]);
    }
}
