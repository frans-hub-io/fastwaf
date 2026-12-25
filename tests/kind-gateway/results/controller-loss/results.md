# Controller-loss gate

Cluster `fastwaf-gw-gates` (kind, one node), image `fastwaf:gw-gates-987b2c0`, started 2026-12-20T02:00:01.091Z, finished 2026-12-20T02:15:04.012Z.

| Check | Measured | Threshold | Result |
|---|---|---|---|
| controller down (scale 0 to the first Ready controller pod) | 661 s | >= 600 s | PASS |
| surviving proxy pod: samples not Ready during the outage | 0 of 66 | 0 | PASS |
| surviving proxy pod: samples with fewer than 2 bound listeners during the outage | 0 | 0 | PASS |
| probe sessions closed by the broker pod deletion | 100 | recorded | PASS |
| probe sessions drained (DISCONNECT 0x8B) by the deleted proxy pod | 54 | recorded | PASS |
| probe sessions closed for any other reason during the outage | 0 | 0 (Ready pods keep their sessions) | PASS |
| broker-churn sessions reconnected through the ClusterIP | 100 of 100 | all | PASS |
| longest close-to-reconnect gap after the broker pod deletion | 2.0 s | <= 10 s | PASS |
| drained sessions reconnected to the surviving pod | 54 of 54 | all | PASS |
| PUBACKs for cl/x after the policy patch while the controller was down: denied (0x87) | 0 of 899 | 0 (no effect until the controller is back) | PASS |
| first denied PUBLISH after the controller pods were Ready | 0.2 s | <= 10 s | PASS |
| first denied PUBLISH after the scale-up command | 1.1 s | recorded | PASS |
| restarted pod: samples Ready before the controller returned | 0 of 39 | 0 | PASS |
| restarted pod: samples with a bound listener before the controller returned | 0 | 0 | PASS |
| restarted pod: metrics scraped while not Ready (readiness gauge 0) | 39 | 39 | PASS |
| restarted pod Ready after the controller pods were Ready | 3 s | recorded (10 s sampling) | PASS |
| surviving pod snapshot age at the end of the outage | 662 s | > 600 s (grows while no controller confirms) | PASS |
| surviving pod snapshot age before the outage (controller up, no change) | 12 s | < 60 s (pings confirm the snapshot) | PASS |
| surviving pod snapshot age 30 s after the controller is back | 13 s | < 60 s | PASS |
| first sample of the surviving pod's age above 600 s, after the controller went down | 580 s | recorded | PASS |
| promtool test rules: FastWafGatewaySnapshotStale on the surviving pod's sampled snapshot age (fires at the first sample above 600 s, not before) | exit 0 | exit 0 | PASS |

## Notes

- The gateway controller Deployment was scaled to 0 for about 660 s (the age alert needs more than 600 s since the last confirmation). Meanwhile, as in the contract: the broker pod was deleted (t+60 s), the broker was scaled from 1 to 2 (t+150 s), the FastWafBrokerPolicy got a deny rule for cl/x (t+210 s), and one proxy pod was deleted (t+270 s). Timeline in `timeline.txt` (unix ms).
- Load: 100 raw MQTT 5 sessions (`mqtt_fleet.py`, reconnect 1 s after a close) and one Paho MQTT 5 publisher sending QoS 1 to cl/x every 500 ms, all through the Gateway Service ClusterIP. Pods were sampled every 10 s (`samples.jsonl`: Kubernetes Ready condition and proxy metrics).
- The promtool test (`promtool-test.yaml`) feeds the surviving pod's sampled `fastwaf_gw_snapshot_age_seconds` values (one every 10 s) into the chart's rule (`promtool-rules.yaml`), with prom/prometheus v3.5.0.
- Harness defect found after the run: `kubectl wait` for the controller pods returned 0.9 s after the scale-up command, before the new pods existed, so `controller_ready` in `timeline.txt` marks the scale-up rather than Ready pods. The rows measured from it are therefore conservative: the patched policy denied the first PUBLISH 1.1 s after the scale-up command, which bounds the time after the controller was actually back. `controller-loss.sh` now waits for the pods to exist first.
