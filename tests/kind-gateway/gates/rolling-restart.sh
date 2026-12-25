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
pods=${RR_PODS:-9}
conns=${RR_CONNS:-200}
v5pods=${RR_V5_PODS:-4}
probes=${RR_PROBES:-200}
want=$(( pods * conns + probes ))
k -n "$GNS" delete pod -l app=bench --ignore-not-found --wait=true > /dev/null
for i in $(seq 0 $(( pods - 1 ))); do
  v=4; [ "$i" -lt "$v5pods" ] && v=5
  "$G/bench.sh" "rr-bench-$i" conn -h "$svc" -p 1883 -c "$conns" -V "$v" -k 60 -R "${RR_RATE:-40}" --prefix "rr-b$i" --reconnect 1000
done
k -n "$GNS" wait --for=condition=Ready pod -l app=bench --timeout=300s > /dev/null
k -n "$GNS" exec harness -- python3 -u /h/mqtt_fleet.py "$svc" 1883 "$probes" rr-probe "${PROBE_SECONDS:-300}" 1 > "$GOUT/probe.jsonl" 2> "$GOUT/probe.err" &
probe=$!
for _ in $(seq 1 "${RR_CONNECT_WAIT_TRIES:-60}"); do
  [ "$(open_total)" -ge "$want" ] && break
  sleep 2
done
before=$(open_total)
note "- Sessions open on the proxies before the restart: $before of $want ($pods emqtt-bench 0.4.25 pods x $conns: $v5pods with MQTT 5, $(( pods - v5pods )) with MQTT 3.1.1, reconnect on; $probes raw MQTT 5 probe sessions from the harness pod, reconnect 1 s after a close)."
metrics "$(proxy_pods gates | awk '{print $2}' | paste -sd,)" fastwaf_gw_connections_open > "$GOUT/open-before.txt"
logs=()
for p in $(proxy_pods gates | awk '{print $1}'); do
  ( while k -n "$NS" get pod "$p" > /dev/null 2>&1; do k -n "$NS" logs -f --timestamps "$p" 2> /dev/null || true; sleep 1; done ) > "$WORK/rr-$p.log" &
  logs+=($!)
  echo "$p $(k -n "$NS" get pod "$p" -o jsonpath='{.status.podIP}')" >> "$GOUT/old-pods.txt"
done
k -n "$GNS" logs -f deploy/broker --since-time="$gate_t0" > "$WORK/rr-broker.log" 2> /dev/null &
logs+=($!)
sleep 5
t0=$(date -u +%FT%TZ)
t0ms=$(now_ms)
k -n "$NS" rollout restart "deployment/$deploy" > /dev/null
timeout "${RR_ROLLOUT_TIMEOUT:-400}" "$KUBECTL" -n "$NS" rollout status "deployment/$deploy" > /dev/null
t1ms=$(now_ms)
printf 'rollout_start %s\nrollout_end %s\n' "$t0ms" "$t1ms" > "$GOUT/timeline.txt"
sleep 60
after=$(open_total)
wait "$probe" || true
for l in "${logs[@]}"; do kill "$l" 2> /dev/null || true; done
for i in $(seq 0 $(( pods - 1 ))); do k -n "$GNS" logs "rr-bench-$i" > "$WORK/rr-bench-$i.log" 2>&1 || true; done
k -n "$GNS" delete pod -l app=bench --wait=false > /dev/null
python3 "$G/rr_analyse.py" "$WORK" "$GOUT" "$t0ms" "$t1ms" "$before" "$after" >> "$GOUT/results.tsv"
cat "$GOUT/results.tsv"
note "- \`kubectl rollout restart\` of the 2-replica proxy Deployment (maxSurge 1, maxUnavailable 0, minReadySeconds $(k -n "$NS" get "deployment/$deploy" -o jsonpath='{.spec.minReadySeconds}'), drain window 30 s, accept grace 5 s). Rollout took $(( (t1ms - t0ms) / 1000 )) s."
note "- Per-second closes come from the old pods' \`drain_close\` audit events; broker CONNECTs per second from Mosquitto's \`New client connected\` lines (1 s timestamps); reconnect times per client from Mosquitto's close and connect lines, measured from the start of the drain on the client's old proxy pod (its first \`drain_close\`)."
note "- Drain timing of the two old pods (overlap or serialisation by minReadySeconds) is in the rows above; per-bench-pod emqtt-bench counters are in \`analysis.json\`."
note "- Analysis summary: \`analysis.json\`; per-second series: \`per-second.tsv\`."
gate_end "Rolling-restart gate"
