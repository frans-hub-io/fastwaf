#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
gate_begin socket-memory
[ "$CLUSTER_MODE" = kind ] || { echo "socket-memory needs CLUSTER_MODE=kind (it reads the node's cgroups)" >&2; exit 2; }
N=${READERS:-10000}
SECS=${READ_SECONDS:-150}
gw=socket-memory
"$G/sync-harness.sh"
harness_image=$(k -n "$GNS" get pod harness -o jsonpath='{.spec.containers[0].image}')
k apply -f - > /dev/null <<Y
apiVersion: v1
kind: Pod
metadata:
  name: firehose
  namespace: $GNS
  labels: {app: firehose}
spec:
  containers:
    - name: firehose
      image: $harness_image
      imagePullPolicy: ${IMAGE_PULL_POLICY:-IfNotPresent}
      command: [sleep, "86400"]
---
apiVersion: v1
kind: Service
metadata:
  name: firehose
  namespace: $GNS
spec:
  selector: {app: firehose}
  ports: [{port: 9000, targetPort: 9000}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: $gw
  namespace: $GNS
spec:
  gatewayClassName: $CLASS
  listeners: [{name: raw, protocol: TCP, port: 1900}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: TCPRoute
metadata:
  name: firehose
  namespace: $GNS
spec:
  parentRefs: [{name: $gw}]
  rules: [{backendRefs: [{name: firehose, port: 9000}]}]
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafListenerPolicy
metadata:
  name: socket-memory
  namespace: $GNS
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: $gw}]
  limits: {maxConnectionsPerSource: 10000, maxSilentConnectionsPerSource: 10000}
Y
cleanup() {
  [ -z "${sampler:-}" ] || kill "$sampler" 2> /dev/null || true
  k -n "$GNS" delete fastwaflistenerpolicy socket-memory --ignore-not-found > /dev/null || true
  k -n "$GNS" delete gateway "$gw" --ignore-not-found > /dev/null || true
  k -n "$GNS" delete tcproute firehose --ignore-not-found > /dev/null || true
  k -n "$GNS" delete service firehose --ignore-not-found > /dev/null || true
  k -n "$GNS" delete pod firehose --ignore-not-found --wait=false > /dev/null || true
}
trap cleanup EXIT
k -n "$GNS" wait --for=condition=Ready pod/firehose --timeout=120s > /dev/null
k -n "$GNS" cp "$G/slow_readers.py" firehose:/tmp/slow_readers.py
k -n "$GNS" exec firehose -- sh -c 'ulimit -n 65536 2>/dev/null; nohup python3 -u /tmp/slow_readers.py serve 9000 > /tmp/serve.log 2>&1 &'
wait_programmed "$gw" 180
sleep 5
read -r pod ip < <(proxy_pods "$gw" | head -1)
port=$(k -n "$NS" get svc -l gateway.networking.k8s.io/gateway-name="$gw" -o jsonpath='{.items[0].spec.ports[0].targetPort}')
uid=$(k -n "$NS" get pod "$pod" -o jsonpath='{.metadata.uid}' | tr - _)
cg=$("$DOCKER" exec "$CLUSTER-control-plane" sh -c "find /sys/fs/cgroup -type d -name '*pod$uid.slice' | head -1")
limit=$("$DOCKER" exec "$CLUSTER-control-plane" cat "$cg/memory.max")
restarts() { k -n "$NS" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].restartCount}'; }
guard() { metrics "$ip" fastwaf_gw_memory_guard_state fastwaf_gw_memory_guard_bytes fastwaf_gw_sessions_closed_total fastwaf_gw_budget_bytes 2> /dev/null || true; }
r0=$(restarts)
"$DOCKER" exec "$CLUSTER-control-plane" sh -c "while [ -d $cg ]; do echo \$(date +%s%3N) current \$(cat $cg/memory.current) \$(grep -E '^(anon|sock|kernel) ' $cg/memory.stat); sleep 1; done" > "$GOUT/cgroup.txt" 2> /dev/null &
sampler=$!
sleep 5
k -n "$GNS" exec harness -- sh -c "ulimit -n 65536 2>/dev/null; python3 -u /h/slow_readers.py read $ip $port $N $SECS" > "$GOUT/readers.jsonl" 2> "$GOUT/readers.err" || true
"$DOCKER" run --rm --network host --entrypoint cat fwgw-gates/harness:pinned /proc/sys/net/ipv4/tcp_mem > "$GOUT/node-tcp.txt" || true
"$DOCKER" exec "$CLUSTER-control-plane" cat /proc/net/sockstat >> "$GOUT/node-tcp.txt" || true
guard > "$GOUT/metrics-load.txt"
sleep "${AFTER_SECONDS:-60}"
guard > "$GOUT/metrics-after.txt"
k -n "$GNS" exec harness -- sh -c "python3 -u /h/slow_readers.py read $ip $port 20 8 500 65536" > "$GOUT/after.jsonl" 2> "$GOUT/after.err" || true
r1=$(restarts)
last=$(k -n "$NS" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].lastState.terminated.reason}')
kill "$sampler" 2> /dev/null || true
python3 "$G/socket_memory_analyse.py" "$GOUT" "$limit" "$N" "$r0" "$r1" "$last" | tee "$GOUT/results.tsv"
note "- $N connections from the harness pod straight to one proxy pod, over a TCP route without inspection. The backend always has data to send; every client has a 4 KiB receive buffer and reads 1 KiB a second for $SECS s. A FastWafListenerPolicy raises the per-source caps, because all connections come from one address; every other limit is the chart default."
note "- The proxy pod's cgroup is sampled every second on the node (\`cgroup.txt\`): \`memory.current\` includes the kernel's socket buffers. \`node-tcp.txt\` has the node's \`tcp_mem\` limits, which also bound the buffers of all sockets together. After the load the gate waits 60 s and opens 20 new connections (\`after.jsonl\`); \`metrics-*.txt\` has the memory guard's metrics."
gate_end "Socket-memory gate"
