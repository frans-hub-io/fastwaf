//! The calling thread's CPU clock, used to charge a request the CPU time its own evaluation
//! consumed rather than the wall time, which includes other threads' work when evaluations
//! share a CPU quota.

use std::time::Duration;

/// CPU time consumed by the calling thread so far (`CLOCK_THREAD_CPUTIME_ID`), or `None`
/// where the platform has no per-thread CPU clock (callers then fall back to wall time).
///
/// The value is only meaningful as a difference of two readings on the same thread, and one
/// reading costs about one system call, so read it at segment boundaries, not per operation.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn thread_cpu_time() -> Option<Duration> {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    let secs = u64::try_from(t.tv_sec).ok()?;
    let nanos = u32::try_from(t.tv_nsec).ok()?;
    Some(Duration::new(secs, nanos))
}

/// CPU time consumed by the calling thread so far, or `None` where the platform has no
/// per-thread CPU clock (callers then fall back to wall time).
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn thread_cpu_time() -> Option<Duration> {
    None
}

#[cfg(test)]
mod tests {
    use super::thread_cpu_time;
    use std::time::{Duration, Instant};

    #[test]
    fn advances_with_work_and_not_with_sleep() {
        let Some(a) = thread_cpu_time() else {
            return;
        };
        std::thread::sleep(Duration::from_millis(30));
        let b = thread_cpu_time().expect("clock");
        assert!(
            b - a < Duration::from_millis(15),
            "sleep is not CPU: {:?}",
            b - a
        );
        let start = Instant::now();
        let mut x = 0u64;
        while start.elapsed() < Duration::from_millis(30) {
            x = std::hint::black_box(x.wrapping_add(1));
        }
        let c = thread_cpu_time().expect("clock");
        assert!(
            c - b >= Duration::from_millis(10),
            "spin is CPU: {:?}",
            c - b
        );
    }
}
