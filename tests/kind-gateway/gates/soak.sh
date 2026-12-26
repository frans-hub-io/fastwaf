#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
gate_begin soak

SOAK_S=${SOAK_SECONDS:-3600}
ROT_MS=$(( ${SOAK_ROTATE_SECONDS:-900} * 1000 ))
SAMPLE_S=${SOAK_SAMPLE_SECONDS:-30}
svc=$(k -n "$NS" get svc -l gateway.networking.k8s.io/gateway-name=gates -o jsonpath='{.items[0].spec.clusterIP}')
label=fastwaf.franshub.io/gateway=$(gw_label gates)
load=${SOAK_LOAD:-bench}
pairs=${SOAK_PAIRS:-4}
per=${SOAK_PER_POD:-150}
idle_pods=${SOAK_IDLE_PODS:-2}
idle=${SOAK_IDLE_PER_POD:-200}
rate=${SOAK_RATE:-30}
if [ "$load" = fleet ]; then
  "$G/sync-harness.sh"
  hx sh -c 'rm -f /h/fleet-*.jsonl /h/fleet-*.err'
  fleet_s=$(( SOAK_S + 900 ))
  subs=$(( pairs * per ))
  if [ -n "${SOAK_PER_SOURCE:-}" ]; then
    printf '%s\n' "apiVersion: fastwaf.franshub.io/v1alpha1" "kind: FastWafListenerPolicy" "metadata:" "  name: soak-per-source" "  namespace: $GNS" "spec:" "  targetRefs:" "    - kind: Gateway" "      name: gates" "  limits:" "    maxConnectionsPerSource: $SOAK_PER_SOURCE" | k apply -f - > /dev/null
    for _ in $(seq 1 60); do
      [ "$(k -n "$GNS" get fastwaflistenerpolicy soak-per-source -o jsonpath='{.status.conditions[?(@.type=="Accepted")].status}')" = True ] && break
      sleep 2
    done
    sleep 10
    note "- A FastWafListenerPolicy \`soak-per-source\` on the Gateway raised \`maxConnectionsPerSource\` to $SOAK_PER_SOURCE per pod, because every load session comes from the harness pod (status Accepted=$(k -n "$GNS" get fastwaflistenerpolicy soak-per-source -o jsonpath='{.status.conditions[?(@.type=="Accepted")].status}'))."
  fi
  tls_n=$(( idle_pods * idle ))
  for spec in "sub $subs" "pub $subs" "idle $(( idle_pods * idle ))"; do
    set -- $spec
    hx sh -c "nohup python3 -u /h/soak_fleet.py $svc $fleet_s $1 $2 0 $rate > /h/fleet-$1.jsonl 2> /h/fleet-$1.err &"
    [ "$1" = sub ] && sleep $(( 15 + subs / rate ))
  done
  sleep $(( 60 + subs / rate ))
  tls_probe() { metrics "$(proxy_pods gates | awk '{print $2}' | paste -sd,)" fastwaf_gw_process_anon_rss_bytes fastwaf_gw_process_resident_memory_bytes fastwaf_gw_budget_bytes fastwaf_gw_connections_open fastwaf_gw_heap_live_bytes > "$GOUT/$1"; }
  tls_probe tls-before.txt
  hx sh -c "nohup python3 -u /h/soak_fleet.py $svc $fleet_s idle-tls $tls_n 0 $rate > /h/fleet-idle-tls.jsonl 2> /h/fleet-idle-tls.err &"
  sleep $(( 90 + tls_n / rate ))
  tls_probe tls-after.txt
else
k -n "$GNS" delete pod -l app=bench --ignore-not-found --wait=true > /dev/null
export BENCH_RUN=soak
for i in $(seq 0 $(( pairs - 1 ))); do
  v=4; [ $((i % 2)) = 0 ] && v=5
  "$G/bench.sh" "soak-sub-$i" sub -h "$svc" -p 1883 -c "$per" -n $((i * per)) -V "$v" -k 60 -R "$rate" -q 1 -t 'soak/%i' --prefix "soak-sub-$i" --reconnect 1000
done
sleep $(( 15 + per / rate ))
for i in $(seq 0 $(( pairs - 1 ))); do
  v=4; [ $((i % 2)) = 0 ] && v=5
  "$G/bench.sh" "soak-pub-$i" pub -h "$svc" -p 1883 -c "$per" -n $((i * per)) -V "$v" -k 60 -R "$rate" -q 1 -I 1000 -s 256 -t 'soak/%i' --prefix "soak-pub-$i" --reconnect 1000
done
for i in $(seq 0 $(( idle_pods - 1 ))); do
  v=4; [ $((i % 2)) = 0 ] && v=5
  "$G/bench.sh" "soak-conn-$i" conn -h "$svc" -p 1883 -c "$idle" -V "$v" -k 60 -R "$rate" --prefix "soak-conn-$i" --reconnect 1000
done
for i in $(seq "$idle_pods" $(( 2 * idle_pods - 1 ))); do
  v=4; [ $((i % 2)) = 0 ] && v=5
  HOST_ALIAS_IP=$svc "$G/bench.sh" "soak-conn-$i" conn -h mqtt.example.com -p 8883 -S -c "$idle" -V "$v" -k 60 -R "$rate" --prefix "soak-conn-$i" --reconnect 1000
done
k -n "$GNS" wait --for=condition=Ready pod -l run=soak --timeout=300s > /dev/null
sleep $(( 60 + idle / rate ))
fi
if [ "$CLUSTER_MODE" = kind ]; then
  for f in enabled defrag khugepaged/max_ptes_none; do echo "$f $("$DOCKER" exec "$CLUSTER-control-plane" cat "/sys/kernel/mm/transparent_hugepage/$f" 2>/dev/null)"; done > "$GOUT/node-thp.txt"
fi
open=$(metrics "$(proxy_pods gates | awk '{print $2}' | paste -sd,)" fastwaf_gw_connections_open | awk '{s+=$NF} END {print s+0}')
t0=$(date -u +%FT%TZ)
t0ms=$(now_ms)
echo "soak_start $t0ms" > "$GOUT/timeline.txt"
rm -f "$GOUT/samples.jsonl"
python3 "$G/sampler.py" "$GOUT/samples.jsonl" "$SAMPLE_S" "$SOAK_S" "$label" &
sampler=$!
( since=$t0; while true; do k -n "$GNS" logs -f deploy/broker --since-time="$since" 2> /dev/null || true; since=$(date -u +%FT%TZ); sleep 1; done ) > "$WORK/soak-broker.log" &
broker_log=$!
trap 'kill "$broker_log" 2> /dev/null || true' EXIT
end=$(( t0ms + SOAK_S * 1000 ))
toggles=0
rotations=0
next_rot=$(( t0ms + ROT_MS ))
while [ "$(now_ms)" -lt "$end" ]; do
  topic=unrelated/$((toggles % 2))
  k -n "$GNS" patch fastwafbrokerpolicy gates --type=json -p "[{\"op\":\"replace\",\"path\":\"/spec/mqtt/rules/1/topics\",\"value\":[\"$topic\"]}]" > /dev/null 2>> "$GOUT/toggler.err" && toggles=$((toggles + 1))
  if [ "$(now_ms)" -ge "$next_rot" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=mqtt.example.com" \
      -addext "subjectAltName=DNS:mqtt.example.com" -keyout "$WORK/soak.key" -out "$WORK/soak.crt" 2>/dev/null
    if k -n "$GNS" create secret tls gates-cert --cert "$WORK/soak.crt" --key "$WORK/soak.key" --dry-run=client -o yaml 2>> "$GOUT/rotation.err" | k apply -f - > /dev/null 2>> "$GOUT/rotation.err"; then
      rotations=$((rotations + 1))
      echo "cert_rotation $(now_ms)" >> "$GOUT/timeline.txt"
      next_rot=$(( next_rot + ROT_MS ))
    fi
  fi
  sleep 5
done
echo "soak_end $(now_ms)" >> "$GOUT/timeline.txt"
wait "$sampler" || true
kill "$broker_log" 2> /dev/null || true
if [ "$load" = fleet ]; then
  for r in sub pub idle idle-tls; do retry 5 hx cat "/h/fleet-$r.jsonl" > "$GOUT/fleet-$r.jsonl" || true; hx cat "/h/fleet-$r.err" > "$GOUT/fleet-$r.err" 2>/dev/null || true; done
  hx pkill -f soak_fleet.py || true
  [ -z "${SOAK_PER_SOURCE:-}" ] || k -n "$GNS" delete fastwaflistenerpolicy soak-per-source --ignore-not-found > /dev/null
  : > "$GOUT/bench-pods.txt"
else
  for p in $(k -n "$GNS" get pods -l run=soak -o name); do k -n "$GNS" logs "$p" > "$WORK/soak-${p#pod/}.log" 2>&1 || true; done
  k -n "$GNS" get pods -l run=soak -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.phase}{" "}{.status.containerStatuses[0].restartCount}{"\n"}{end}' > "$GOUT/bench-pods.txt"
fi
SOAK_SAMPLE_S=$SAMPLE_S SOAK_ROTATE_MS=$ROT_MS SOAK_MIN_SESSIONS=${SOAK_MIN_SESSIONS:-2000} python3 "$G/soak_analyse.py" "$GOUT" "$WORK" "$open" "$toggles" "$rotations" >> "$GOUT/results.tsv"
[ "$load" = fleet ] || k -n "$GNS" delete pod -l run=soak --wait=false > /dev/null
cat "$GOUT/results.tsv"
if [ "$load" = fleet ]; then
  note "- Load: \`soak_fleet.py\` (raw MQTT clients, asyncio) in four processes in the harness pod: $(( pairs * per )) subscribers (soak/<i>, QoS 1), $(( pairs * per )) publishers (1 message/s each, 256 B, QoS 1, to soak/<i>, so each message has one subscriber), $(( idle_pods * idle )) idle sessions on the TCP listener and $(( idle_pods * idle )) sessions on the TLS Terminate listener (SNI mqtt.example.com) that each send and receive one 17 KiB message after connecting (one full-size TLS record each way) and then stay idle; even-numbered sessions use MQTT 5, odd-numbered MQTT 3.1.1; a closed session reconnects after 1 s. All through the Gateway Service ClusterIP to 2 proxy replicas and Mosquitto 2.1.0."
else
note "- Load: emqtt-bench 0.4.25 in $(( 2 * pairs + 2 * idle_pods )) pods: $pairs x $per subscribers (soak/%i, QoS 1), $pairs x $per publishers (1 message/s each, 256 B, QoS 1, to soak/%i, so each message has one subscriber), $idle_pods x $idle idle sessions on the TCP listener and $idle_pods x $idle idle sessions on the TLS Terminate listener (SNI mqtt.example.com); even-numbered pods of each kind use MQTT 5, odd-numbered MQTT 3.1.1. All through the Gateway Service ClusterIP to 2 proxy replicas and Mosquitto 2.1.0."
fi
[ ! -s "$GOUT/tls-after.txt" ] || note "- TLS per-connection probe (A21): proxy metrics were read before the TLS sessions started and again 90 s after their ramp (\`tls-before.txt\`, \`tls-after.txt\`); the per-connection figures divide each pod's change of anonymous RSS and of the budget reservation by its change of open connections on the TLS listener. No other load changed in between."
note "- Policy toggler: every 5 s the FastWafBrokerPolicy's unrelated rule switches between unrelated/0 and unrelated/1 ($toggles patches); the listener certificate Secret was replaced every $(( ROT_MS / 1000 )) s ($rotations rotations)."
note "- Sampling every $SAMPLE_S s (\`samples.jsonl\`): process RSS and anonymous RSS (resident minus shared) from /proc/self/statm, anonymous memory in transparent huge pages, live heap bytes (when the image has the heap-stats feature), read-buffer capacity, MQTT session state, object cache, closes by reason, apply results. The flatness rows use anonymous RSS when the proxy exports \`fastwaf_gw_process_anon_rss_bytes\` (total RSS otherwise, which includes file-backed pages the kernel may reclaim), from minute 15 on; the slope is a least-squares fit, relative to the mean."
gate_end "${SOAK_TITLE:-Soak gate (laptop scale)}"
