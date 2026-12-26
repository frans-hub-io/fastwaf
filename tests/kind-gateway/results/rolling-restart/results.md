# Rolling-restart gate

Cluster `fastwaf-gw-gates` (kind, one node), image `fastwaf:gw-gates-987b2c0`, started 2026-12-20T01:29:32.459Z, finished 2026-12-20T01:34:38.693Z.

| Check | Measured | Threshold | Result |
|---|---|---|---|
| pod 2f8hs: sessions closed by the staged drain | 1006 | recorded | PASS |
| pod 2f8hs: most sessions closed in one second | 34 (3.4 % of 1006) | <= 10 % of the pod's sessions | PASS |
| pod 2f8hs: drain spread (first to last close) | 29.0 s | <= 30 s window | PASS |
| pod kvqwn: sessions closed by the staged drain | 994 | recorded | PASS |
| pod kvqwn: most sessions closed in one second | 34 (3.4 % of 994) | <= 10 % of the pod's sessions | PASS |
| pod kvqwn: drain spread (first to last close) | 29.0 s | <= 30 s window | PASS |
| broker CONNECTs in the busiest second during the restart | 75 (3.8 % of 2000) | <= 15 % of all sessions | PASS |
| clients of the restarted pods that reconnected | 2000 of 2000 | all | PASS |
| latest reconnect after the start of its pod's drain (1 s resolution, rounded up) | 34.7 s | <= 40 s (window + 10 s) | PASS |
| longest gap between a client's close and its reconnect at the broker | 5 s | recorded (emqtt-bench reconnects after about 5 s, the probe after 1 s) | PASS |
| MQTT 5 probe sessions closed during the restart | 200 | recorded | PASS |
| MQTT 5 probe closes without DISCONNECT 0x8B first | 0 | 0 | PASS |
| MQTT 5 probe reconnect attempts refused | 0 | recorded | PASS |
| sessions open on the proxies: before / 60 s after the rollout | 2000 / 2000 | after >= before | PASS |

## Notes

- Sessions open on the proxies before the restart: 2000 (9 emqtt-bench 0.4.25 pods x 200: 4 with MQTT 5, 5 with MQTT 3.1.1, reconnect on; 200 raw MQTT 5 probe sessions from the harness pod, reconnect 1 s after a close).
- `kubectl rollout restart` of the 2-replica proxy Deployment (maxSurge 1, maxUnavailable 0, drain window 30 s, accept grace 5 s). Rollout took 2 s.
- Per-second closes come from the old pods' `drain_close` audit events; broker CONNECTs per second from Mosquitto's `New client connected` lines (1 s timestamps); reconnect times per client from Mosquitto's close and connect lines, measured from the start of the drain on the client's old proxy pod (its first `drain_close`).
- Analysis summary: `analysis.json`; per-second series: `per-second.tsv`.
- With maxSurge 1 and maxUnavailable 0, the Deployment counts a draining pod as gone, so both old pods were terminated within seconds of each other and drained at the same time; the broker therefore saw both pods' reconnects (75 in the busiest second, 3.8 % of the sessions).
- emqtt-bench reconnects 5 s after a close; each of the 9 bench pods reported reconnect_succ 200 (all its clients reconnected). This run overlapped the second conformance run B (other Gateways, other pods).
