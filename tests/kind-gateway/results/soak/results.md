# Soak gate (laptop scale)

Cluster `fastwaf-gw-gates` (kind, one node), image `fastwaf:gw-gates-987b2c0`, started 2026-12-20T02:26:33.433Z, finished 2026-12-20T03:27:53.933Z.

| Check | Measured | Threshold | Result |
|---|---|---|---|
| sessions open on the proxies at the start | 2000 | >= 2000 | PASS |
| pod dlmtk: RSS from minute 15 (min / mean / max) | 47.9 / 48.3 / 51.5 MiB | recorded | PASS |
| pod dlmtk: largest RSS deviation from the mean after warm-up | 6.54 % | <= 5 % | FAIL |
| pod dlmtk: RSS least-squares slope after warm-up | -4.48 % per hour | < 1 % per hour | PASS |
| pod dlmtk: sessions closed with a reason other than client during the soak | 0 | 0 | PASS |
| pod dlmtk: snapshot applies ok / errors during the soak | 708 / 0 | errors 0 | PASS |
| pod dlmtk: close reasons at the end (cumulative) | {"revoked": 2, "denied": 2, "client": 734, "error": 200} | recorded | PASS |
| pod rggsv: RSS from minute 15 (min / mean / max) | 58.4 / 58.6 / 59.1 MiB | recorded | PASS |
| pod rggsv: largest RSS deviation from the mean after warm-up | 0.81 % | <= 5 % | PASS |
| pod rggsv: RSS least-squares slope after warm-up | -1.93 % per hour | < 1 % per hour | PASS |
| pod rggsv: sessions closed with a reason other than client during the soak | 0 | 0 | PASS |
| pod rggsv: snapshot applies ok / errors during the soak | 708 / 0 | errors 0 | PASS |
| pod rggsv: close reasons at the end (cumulative) | {"error": 200, "client": 1884, "denied": 2, "stalled": 100, "upstream": 57, "protocol": 47} | recorded | PASS |
| broker-side disconnects of bench sessions during the soak | 0 | 0 | PASS |
| bench reconnects and connect failures (emqtt-bench counters) | 0 | 0 | PASS |
| bench pods running at the end without restarts | 12 of 12 | all | PASS |
| policy patches by the toggler (a patch, then 5 s; mean period) | 714 (5.0 s) | recorded (contract: every 5 s) | PASS |
| certificate rotations (every 15 min, the first at minute 15) | 3 | >= 3 in 60 min | PASS |

## Notes

- Load: emqtt-bench 0.4.25 in 12 pods: 4 x 150 subscribers (soak/%i, QoS 1), 4 x 150 publishers (1 message/s each, 256 B, QoS 1, to soak/%i, so each message has one subscriber), 2 x 200 idle sessions on the TCP listener and 2 x 200 idle sessions on the TLS Terminate listener (SNI mqtt.example.com); pods 0 and 2 of each kind use MQTT 5, 1 and 3 MQTT 3.1.1. All through the Gateway Service ClusterIP to 2 proxy replicas and Mosquitto 2.1.0.
- Policy toggler: every 5 s the FastWafBrokerPolicy's unrelated rule switches between unrelated/0 and unrelated/1 (714 patches); the listener certificate Secret was replaced every 15 min (3 rotations).
- Sampling every 30 s (`samples.jsonl`): process RSS from /proc/self/statm, closes by reason, apply results. The RSS rows use the samples from minute 15 on; the slope is a least-squares fit, relative to the mean.
- Why pod dlmtk fails the RSS deviation row: its RSS stepped from 33.7 to 49.4 MiB at minute 7 (no harness event then; the policy toggler had applied about 80 snapshots), rose to 51.5 MiB at minute 16 right after the first certificate rotation (minute 15.0), fell back to 48.4 MiB by minute 20 and stayed between 47.9 and 48.5 MiB to the end. The minute-15 window starts on that transient, so the largest deviation is 6.5 % (threshold 5 %) and the slope is negative (-4.5 % per hour); without the first 5 minutes of the window the deviation is under 1.5 %. The threshold is kept and the row stays FAIL. The other pod stayed within 0.8 %. Nothing points to a leak; the lab soak (4 h) should start its window after the first rotation or run longer before it.
- The certificate-rotation row counts the 15-minute marks at least one toggler period before the end; the fourth rotation would have fallen on the last second of the hour.
- A first soak attempt was stopped after a few minutes: a parallel cargo build pushed the Docker VM to about 1 GB of free memory and the node OOM killer took one bench pod. This run had no build next to it; the bench pods got memory requests and limits.
