//! Saturation signals for autoscaling (docs/operations/sizing.md, "Autoscaling").
//!
//! Overload of a data-plane pod shows first as waiting, not as rejected work: with one CPU there
//! is one runtime worker and one evaluation slot, so an evaluation never queues for a slot and a
//! request waits instead in the socket and runtime queues before the data plane sees it. Two
//! signals cover every pod size:
//!
//! - `fastwaf_busy_seconds_total` / `fastwaf_cpus`, the saturation ratio: wall time the runtime
//!   workers spent running tasks (Tokio's own counter, no cost on the request path) plus the
//!   time large-body evaluations spent on the blocking pool, per CPU of the pod. It grows in
//!   proportion to load until the pod is saturated, which is what proportional autoscaling needs.
//! - `fastwaf_admission_delay_seconds`, sampled by the probe in this module: every
//!   [`PROBE_INTERVAL`] a thread outside the runtime wakes a task and records how long the task
//!   waited for a worker and then for an evaluation slot (taken in FIFO order and released at
//!   once). A newly woken task takes the same path through the scheduler as a request whose
//!   bytes just arrived, so the sample is the delay such a request would see before its
//!   evaluation starts.

use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use crate::state::Shared;

/// Time between two admission-delay samples.
pub const PROBE_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Default)]
struct Shot {
    armed_at: Mutex<Option<Instant>>,
    notify: Notify,
    stop: AtomicBool,
}

/// The running admission-delay probe; [`AdmissionProbe::stop`] ends it.
pub struct AdmissionProbe {
    shot: Arc<Shot>,
    task: tokio::task::JoinHandle<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl AdmissionProbe {
    /// Starts the probe on the current runtime.
    pub fn start(shared: Arc<Shared>) -> Self {
        Self::start_every(shared, PROBE_INTERVAL)
    }

    /// [`AdmissionProbe::start`] with another interval (tests).
    pub fn start_every(shared: Arc<Shared>, interval: Duration) -> Self {
        let shot = Arc::new(Shot::default());
        let task = tokio::spawn(sample(shared, Arc::clone(&shot)));
        let ticker = Arc::clone(&shot);
        let thread = std::thread::Builder::new()
            .name("fastwaf-probe".into())
            .spawn(move || tick(&ticker, interval))
            .map_err(|e| tracing::warn!(error = %e, "admission-delay probe not started"))
            .ok();
        AdmissionProbe { shot, task, thread }
    }

    /// Stops the probe and waits for its thread.
    pub fn stop(mut self) {
        self.shot.stop.store(true, Ordering::Release);
        self.task.abort();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for AdmissionProbe {
    fn drop(&mut self) {
        self.shot.stop.store(true, Ordering::Release);
        self.task.abort();
    }
}

/// Arms a sample every `interval` unless the previous one is still running.
fn tick(shot: &Shot, interval: Duration) {
    while !shot.stop.load(Ordering::Acquire) {
        std::thread::sleep(interval);
        let Ok(mut armed) = shot.armed_at.lock() else {
            return;
        };
        if armed.is_none() {
            *armed = Some(Instant::now());
            drop(armed);
            shot.notify.notify_one();
        }
    }
}

async fn sample(shared: Arc<Shared>, shot: Arc<Shot>) {
    let limit = Duration::from_millis(shared.cfg.evaluation.queue_timeout_millis);
    loop {
        let mut woken = pin!(shot.notify.notified());
        woken.as_mut().enable();
        match shot.armed_at.lock() {
            Ok(mut armed) => *armed = None,
            Err(_) => return,
        }
        woken.await;
        if shot.stop.load(Ordering::Acquire) {
            return;
        }
        let Some(at) = shot.armed_at.lock().ok().and_then(|a| *a) else {
            continue;
        };
        let scheduled = at.elapsed();
        let slot = shared.limiter.probe_wait(limit).await;
        shared
            .metrics
            .admission_delay
            .observe((scheduled + slot).as_secs_f64());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DataPlaneConfig;
    use crate::testutil::shared;

    fn bucket(text: &str, le: &str) -> u64 {
        let key = format!("fastwaf_admission_delay_seconds_bucket{{le=\"{le}\"}} ");
        text.lines()
            .find_map(|l| l.strip_prefix(key.as_str()))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }

    fn count(text: &str) -> u64 {
        text.lines()
            .find_map(|l| l.strip_prefix("fastwaf_admission_delay_seconds_count "))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }

    async fn until_samples(shared: &Shared, n: u64) -> String {
        let start = Instant::now();
        loop {
            let text = shared.metrics.encode();
            if count(&text) >= n {
                return text;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "{text}");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn idle_pod_admits_at_once() {
        let (shared, _) = shared(DataPlaneConfig::default(), None);
        let probe = AdmissionProbe::start_every(Arc::clone(&shared), Duration::from_millis(2));
        let text = until_samples(&shared, 20).await;
        probe.stop();
        let n = count(&text);
        assert!(
            bucket(&text, "0.005") * 10 >= n * 9,
            "an idle runtime runs the probe within 5 ms: {text}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_busy_only_worker_shows_as_admission_delay_without_a_queued_evaluation() {
        let (shared, _) = shared(DataPlaneConfig::default(), None);
        let probe = AdmissionProbe::start_every(Arc::clone(&shared), Duration::from_millis(2));
        until_samples(&shared, 3).await;
        for _ in 0..3 {
            std::thread::sleep(Duration::from_millis(40));
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let text = until_samples(&shared, 6).await;
        probe.stop();
        assert!(
            count(&text) - bucket(&text, "0.025") >= 2,
            "the probe waited behind work holding the only worker: {text}"
        );
        assert!(text.contains("fastwaf_eval_queued 0"), "{text}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_slot_shows_as_admission_delay() {
        let mut cfg = DataPlaneConfig::default();
        cfg.evaluation.max_concurrent = 1;
        let (shared, _) = shared(cfg, None);
        let far = Instant::now() + Duration::from_secs(10);
        let held = shared
            .limiter
            .acquire(far, &shared.metrics)
            .await
            .expect("slot");
        let probe = AdmissionProbe::start_every(Arc::clone(&shared), Duration::from_millis(2));
        tokio::time::sleep(Duration::from_millis(60)).await;
        drop(held);
        let text = until_samples(&shared, 2).await;
        probe.stop();
        assert!(
            count(&text) > bucket(&text, "0.025"),
            "the first sample waited for the held slot: {text}"
        );
    }

    /// CPU time of every thread of the process in nanoseconds (`/proc/self/task/*/schedstat`).
    fn process_cpu() -> Duration {
        let nanos: u64 = std::fs::read_dir("/proc/self/task")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|t| std::fs::read_to_string(t.path().join("schedstat")).ok())
            .filter_map(|s| s.split_whitespace().next()?.parse::<u64>().ok())
            .sum();
        Duration::from_nanos(nanos)
    }

    /// Cost of the saturation signals on a one-worker runtime (Linux, release build):
    /// `cargo test --release -p fastwaf-dataplane --lib saturation::tests::overhead -- --ignored --nocapture --test-threads=1`
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    #[ignore = "measurement, run by hand in release"]
    async fn overhead() {
        let secs = std::env::var("FASTWAF_OVERHEAD_SECONDS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10u64);
        let (shared, _) = shared(DataPlaneConfig::default(), None);
        let cpu0 = process_cpu();
        tokio::time::sleep(Duration::from_secs(secs)).await;
        let idle_cpu = process_cpu() - cpu0;
        let probe = AdmissionProbe::start(Arc::clone(&shared));
        let cpu0 = process_cpu();
        tokio::time::sleep(Duration::from_secs(secs)).await;
        let probe_cpu = process_cpu() - cpu0;
        probe.stop();
        let samples = count(&shared.metrics.encode());
        println!(
            "idle probe: {samples} samples in {secs} s, process CPU {probe_cpu:?} with the probe, {idle_cpu:?} without; {:.1} us CPU per sample, {:.3} % of one CPU",
            (probe_cpu.as_secs_f64() - idle_cpu.as_secs_f64()) * 1e6 / samples.max(1) as f64,
            (probe_cpu.as_secs_f64() - idle_cpu.as_secs_f64()) * 100.0 / secs as f64
        );

        let work = |shared: Arc<Shared>, secs: u64| async move {
            let until = Instant::now() + Duration::from_secs(secs);
            let cpu0 = process_cpu();
            let mut done = 0u64;
            while Instant::now() < until {
                let mut x = done;
                for _ in 0..20_000 {
                    x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
                }
                done += 1;
                tokio::task::yield_now().await;
            }
            drop(shared);
            (done, process_cpu() - cpu0)
        };
        let mut rows = Vec::new();
        for round in 0..10 {
            let on = round % 2 == 1;
            let probe = on.then(|| AdmissionProbe::start(Arc::clone(&shared)));
            let (done, cpu) = tokio::spawn(work(Arc::clone(&shared), secs / 2))
                .await
                .expect("work");
            if let Some(p) = probe {
                p.stop();
            }
            let per_cpu = done as f64 / cpu.as_secs_f64().max(0.001);
            println!(
                "saturated worker, probe {}: {done} units, {per_cpu:.0} units per CPU second",
                if on { "on" } else { "off" }
            );
            rows.push((on, per_cpu));
        }
        let median = |on: bool| {
            let mut v: Vec<f64> = rows.iter().filter(|r| r.0 == on).map(|r| r.1).collect();
            v.sort_by(f64::total_cmp);
            v[v.len() / 2]
        };
        println!(
            "saturated worker: work per CPU second, probe on/off (medians) = {:.4}",
            median(true) / median(false)
        );

        let busy = shared.metrics.busy_blocking.clone();
        let n = 10_000_000u32;
        let started = Instant::now();
        for _ in 0..n {
            let running = Instant::now();
            std::hint::black_box(&running);
            busy.inc_by(running.elapsed().as_secs_f64());
        }
        println!(
            "blocking-pool accounting: {:.1} ns per evaluation",
            started.elapsed().as_nanos() as f64 / f64::from(n)
        );
        let started = Instant::now();
        for _ in 0..1000 {
            std::hint::black_box(shared.metrics.encode());
        }
        println!(
            "encode with runtime refresh: {:.1} us per scrape",
            started.elapsed().as_secs_f64() * 1e3
        );
    }
}
