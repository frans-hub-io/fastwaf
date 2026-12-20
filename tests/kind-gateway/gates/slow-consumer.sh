#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
gate_begin slow-consumer

svc=$(k -n "$NS" get svc -l gateway.networking.k8s.io/gateway-name=gates -o jsonpath='{.items[0].spec.clusterIP}')
ips=$(proxy_pods gates | awk '{print $2}' | paste -sd,)
broker=$(k -n "$GNS" get svc broker -o jsonpath='{.spec.clusterIP}')
bpod=$(k -n "$GNS" get pods -l app=broker -o jsonpath='{.items[0].metadata.name}')
for n in ${STALLED:-1 100}; do
  ( while true; do echo "$(now_ms) $(k -n "$GNS" exec "$bpod" -- cat /sys/fs/cgroup/memory.current 2>/dev/null)"; sleep 2; done ) > "$GOUT/broker-memory-$n.txt" &
  bm=$!
  hx python3 -u /h/slow_consumer.py "$svc" 1883 "$n" "$ips" "${PUBLISH_SECONDS:-20}" "$broker" > "$GOUT/run-$n.json" 2> "$GOUT/run-$n.err"
  kill "$bm" 2> /dev/null || true
  python3 "$G/slow_consumer_analyse.py" "$GOUT/run-$n.json" "$GOUT/broker-memory-$n.txt" >> "$GOUT/results.tsv"
  sleep 10
done
cat "$GOUT/results.tsv"
note "- Each run: 20 s baseline with only the latency probe, then N raw MQTT 3.1.1 clients CONNECT, read the CONNACK, SUBSCRIBE big/# and never read again; one publisher sends 64 KiB QoS 0 messages to big/x at 1 MiB/s for ${PUBLISH_SECONDS:-20} s; then 75 s more for the write-stall timeout. All clients run in the harness pod and connect to the Gateway Service ClusterIP (TCP listener, MQTT parsed, 2 proxy replicas); Mosquitto 2.1.0 behind it."
note "- GW-9 bound for a parsed connection (amendment A6): reserve 32 KiB + session state at most 262 KiB + 2 x max_packet 256 KiB + 2 x out_cap 256 KiB = 1 350 656 B. RSS growth is the sum over both proxy pods of (peak RSS during the load) - (RSS at the end of the baseline); its threshold is N x bound + 10 %."
note "- Probe latency: one client publishes QoS 0 to lat/p every 20 ms and reads its own messages back through the proxy and the broker; the gated p99 is taken while the publisher runs, against the p99 of the 20 s baseline. A second probe does the same directly against the broker Service (no proxy), as a diagnostic, and the broker container's cgroup memory is sampled every 2 s."
note "- RSS is resident pages from /proc/self/statm, which include file-backed pages of the binary; under node memory pressure the kernel reclaims those, so a falling RSS during the load does not by itself show that the anonymous memory stayed flat. The per-connection accounting rows are the direct GW-9 evidence."
note "- Raw samples (metrics of both pods every second) are in run-<N>.json."
gate_end "Slow-consumer gate"
