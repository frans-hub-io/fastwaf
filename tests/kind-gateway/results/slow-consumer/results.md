# Slow-consumer gate

Cluster `fastwaf-gw-gates` (kind, one node), image `fastwaf:gw-gates-987b2c0`, started 2026-12-20T01:55:22.607Z, finished 2026-12-20T01:59:37.506Z.

| Check | Measured | Threshold | Result |
|---|---|---|---|
| N=1: largest per-connection buffered bytes (peak since pod start) | 65547 B | <= 1349632 B (GW-9 bound) | PASS |
| N=1: largest live per-connection buffered bytes seen in a sample | 32685 B | <= 1349632 B | PASS |
| N=1: pod RSS growth (sum of both pods) | 0.0 MiB | <= 1.4 MiB (N x bound + 10 %) | PASS |
| N=1: stalled connections closed with reason stalled | 1 of 1 | 1 of 1 | PASS |
| N=1: first stalled close after the publisher started | 33.1 s | >= 30 s (write_stall_timeout) | PASS |
| N=1: all stalled connections closed after the publisher started | 33.1 s | recorded | PASS |
| N=1: probe latency through the proxy, p99 while the publisher runs vs baseline | 0.39 ms vs 0.38 ms (p50 0.21 vs 0.21; 909 samples) | <= 0.75 ms (2 x baseline) | PASS |
| N=1: 64 KiB messages published | 320 | recorded | PASS |
| N=1: same probe directly to the broker (no proxy), p99 while the publisher runs vs baseline | 0.33 ms vs 0.30 ms (p50 0.18 vs 0.19) | recorded (diagnostic) | PASS |
| N=1: broker container memory, before / peak | 4 / 26 MiB | recorded (diagnostic) | PASS |
| N=100: largest per-connection buffered bytes (peak since pod start) | 65547 B | <= 1349632 B (GW-9 bound) | PASS |
| N=100: largest live per-connection buffered bytes seen in a sample | 32685 B | <= 1349632 B | PASS |
| N=100: pod RSS growth (sum of both pods) | 0.8 MiB | <= 141.6 MiB (N x bound + 10 %) | PASS |
| N=100: stalled connections closed with reason stalled | 100 of 100 | 100 of 100 | PASS |
| N=100: first stalled close after the publisher started | 33.1 s | >= 30 s (write_stall_timeout) | PASS |
| N=100: all stalled connections closed after the publisher started | 33.1 s | recorded | PASS |
| N=100: probe latency through the proxy, p99 while the publisher runs vs baseline | 3.71 ms vs 0.38 ms (p50 0.21 vs 0.21; 911 samples) | <= 0.75 ms (2 x baseline) | FAIL |
| N=100: 64 KiB messages published | 320 | recorded | PASS |
| N=100: same probe directly to the broker (no proxy), p99 while the publisher runs vs baseline | 2.06 ms vs 0.35 ms (p50 0.18 vs 0.19) | recorded (diagnostic) | PASS |
| N=100: broker container memory, before / peak | 7 / 1860 MiB | recorded (diagnostic) | PASS |

## Notes

- Each run: 20 s baseline with only the latency probe, then N raw MQTT 3.1.1 clients CONNECT, read the CONNACK, SUBSCRIBE big/# and never read again; one publisher sends 64 KiB QoS 0 messages to big/x at 1 MiB/s for 20 s; then 75 s more for the write-stall timeout. All clients run in the harness pod and connect to the Gateway Service ClusterIP (TCP listener, MQTT parsed, 2 proxy replicas); Mosquitto 2.1.0 behind it.
- GW-9 bound for a parsed connection (amendment A6): reserve 32 KiB + session state at most 262 KiB + 2 x max_packet 256 KiB + 2 x out_cap 256 KiB = 1 350 656 B. RSS growth is the sum over both proxy pods of (peak RSS during the load) - (RSS at the end of the baseline); its threshold is N x bound + 10 %.
- Probe latency: one client publishes QoS 0 to lat/p every 20 ms and reads its own messages back through the proxy and the broker; the gated p99 is taken while the publisher runs, against the p99 of the 20 s baseline. A second probe does the same directly against the broker Service (no proxy), as a diagnostic, and the broker container's cgroup memory is sampled every 2 s.
- RSS is resident pages from /proc/self/statm, which include file-backed pages of the binary; under node memory pressure the kernel reclaims those, so a falling RSS during the load does not by itself show that the anonymous memory stayed flat. The per-connection accounting rows are the direct GW-9 evidence.
- Raw samples (metrics of both pods every second) are in run-<N>.json.
- Why the N=100 latency row fails: the threshold is end-to-end latency through one single-threaded Mosquitto that, with 100 stalled subscribers, buffers the 1 MiB/s fan-out for each of them (its container memory went from 7 MiB to 1 860 MiB in 20 s). The same probe without the proxy went from p99 0.35 ms to 2.06 ms (5.9 x), so the broker alone exceeds 2 x baseline; through the proxy p99 went from 0.38 ms to 3.71 ms, about 1.7 ms above the direct path. The proxy pods were not CPU-throttled (cAdvisor `container_cpu_cfs_throttled_periods_total` 0); the kind node and the broker share the laptop with the fuzz job. The threshold is kept and the row stays FAIL; the lab run should put the broker on its own node and report the proxy-added latency (through-proxy minus direct) next to it.
- The per-connection bound and the stall close hold: the largest live accounting of any connection was 32 685 B (a 64 KiB frame partly written), against a bound of 1 349 632 B, and all 100 stalled connections were closed with reason `stalled` 33.1 s after the publisher started (write-stall timeout 30 s plus the time to fill the socket buffers).
