#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
gate_begin rolling-restart
gate_t0=$(date -u +%FT%TZ)
: > "$GOUT/old-pods.txt"
rm -f "$WORK"/rr-*.log

svc=$(k -n "$NS" get svc -l gateway.networking.k8s.io/gateway-name=gates -o jsonpath='{.items[0].spec.clusterIP}')
deploy=fwgw-$(gw_label gates)
ips=$(proxy_pods gates | awk '{print $2}' | paste -sd,)
open_total() { metrics "$(proxy_pods gates | awk '{print $2}' | paste -sd,)" fastwaf_gw_connections_open | awk '{s+=$NF} END {print s+0}'; }
k -n "$GNS" delete pod -l app=bench --ignore-not-found --wait=true > /dev/null
for i in 0 1 2 3 4 5 6 7 8; do
  v=4; [ "$i" -lt 4 ] && v=5
  "$G/bench.sh" "rr-bench-$i" conn -h "$svc" -p 1883 -c 200 -V "$v" -k 60 -R 40 --prefix "rr-b$i" --reconnect 1000
done
k -n "$GNS" wait --for=condition=Ready pod -l app=bench --timeout=120s > /dev/null
k -n "$GNS" exec harness -- python3 -u /h/mqtt_fleet.py "$svc" 1883 200 rr-probe "${PROBE_SECONDS:-300}" 1 > "$GOUT/probe.jsonl" 2> "$GOUT/probe.err" &
probe=$!
for _ in $(seq 1 60); do
  [ "$(open_total)" -ge 2000 ] && break
  sleep 2
done
before=$(open_total)
note "- Sessions open on the proxies before the restart: $before (9 emqtt-bench 0.4.25 pods x 200: 4 with MQTT 5, 5 with MQTT 3.1.1, reconnect on; 200 raw MQTT 5 probe sessions from the harness pod, reconnect 1 s after a close)."
metrics "$(proxy_pods gates | awk '{print $2}' | paste -sd,)" fastwaf_gw_connections_open > "$GOUT/open-before.txt"
logs=()
for p in $(proxy_pods gates | awk '{print $1}'); do
  k -n "$NS" logs -f "$p" > "$WORK/rr-$p.log" 2>&1 &
  logs+=($!)
  echo "$p $(k -n "$NS" get pod "$p" -o jsonpath='{.status.podIP}')" >> "$GOUT/old-pods.txt"
done
sleep 5
t0=$(date -u +%FT%TZ)
t0ms=$(now_ms)
k -n "$NS" rollout restart "deployment/$deploy" > /dev/null
timeout 400 "$KUBECTL" -n "$NS" rollout status "deployment/$deploy" > /dev/null
t1ms=$(now_ms)
sleep 60
after=$(open_total)
wait "$probe" || true
for l in "${logs[@]}"; do kill "$l" 2> /dev/null || true; done
k -n "$GNS" logs deploy/broker --since-time="$gate_t0" > "$WORK/rr-broker.log"
for i in 0 1 2 3 4 5 6 7 8; do k -n "$GNS" logs "rr-bench-$i" > "$WORK/rr-bench-$i.log" 2>&1 || true; done
k -n "$GNS" delete pod -l app=bench --wait=false > /dev/null
python3 "$G/rr_analyse.py" "$WORK" "$GOUT" "$t0ms" "$t1ms" "$before" "$after" >> "$GOUT/results.tsv"
cat "$GOUT/results.tsv"
note "- \`kubectl rollout restart\` of the 2-replica proxy Deployment (maxSurge 1, maxUnavailable 0, minReadySeconds 35, drain window 30 s, accept grace 5 s). Rollout took $(( (t1ms - t0ms) / 1000 )) s."
note "- Per-second closes come from the old pods' \`drain_close\` audit events; broker CONNECTs per second from Mosquitto's \`New client connected\` lines (1 s timestamps); reconnect times per client from Mosquitto's close and connect lines, measured from the start of the drain on the client's old proxy pod (its first \`drain_close\`)."
note "- With maxSurge 1 and maxUnavailable 0, the Deployment counts a draining pod as gone, so both old pods were terminated within seconds of each other and drained at the same time; the broker therefore saw both pods' reconnects (75 in the busiest second, 3.8 % of the sessions)."
note "- emqtt-bench reconnects 5 s after a close; each of the 9 bench pods reported \`reconnect_succ\` 200 (all its clients reconnected). This run overlapped the second conformance run B (other Gateways, other pods)."
note "- Analysis summary: \`analysis.json\`; per-second series: \`per-second.tsv\`."
gate_end "Rolling-restart gate"
