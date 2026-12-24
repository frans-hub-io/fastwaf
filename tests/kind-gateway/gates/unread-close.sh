#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
gate_begin unread-close
[ "$CLUSTER_MODE" = kind ] || { echo "unread-close needs CLUSTER_MODE=kind (it reads the node's cgroups)" >&2; exit 2; }
RATE=${LEAVE_RATE:-100}
N=${ORDINARY:-200}
SECS=${LEAVE_SECONDS:-240}
gw=unread-close
"$G/sync-harness.sh"
harness_image=$(k -n "$GNS" get pod harness -o jsonpath='{.spec.containers[0].image}')
k apply -f - > /dev/null <<Y
apiVersion: v1
kind: Pod
metadata:
  name: answers
  namespace: $GNS
  labels: {app: answers}
spec:
  containers:
    - name: answers
      image: $harness_image
      imagePullPolicy: ${IMAGE_PULL_POLICY:-IfNotPresent}
      command: [sleep, "86400"]
---
apiVersion: v1
kind: Pod
metadata:
  name: ordinary
  namespace: $GNS
spec:
  containers:
    - name: ordinary
      image: $harness_image
      imagePullPolicy: ${IMAGE_PULL_POLICY:-IfNotPresent}
      command: [sleep, "86400"]
---
apiVersion: v1
kind: Service
metadata:
  name: answers
  namespace: $GNS
spec:
  selector: {app: answers}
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
  name: answers
  namespace: $GNS
spec:
  parentRefs: [{name: $gw}]
  rules: [{backendRefs: [{name: answers, port: 9000}]}]
Y
cleanup() {
  [ -z "${sampler:-}" ] || kill "$sampler" 2> /dev/null || true
  k -n "$GNS" delete gateway "$gw" --ignore-not-found > /dev/null || true
  k -n "$GNS" delete tcproute answers --ignore-not-found > /dev/null || true
  k -n "$GNS" delete service answers --ignore-not-found > /dev/null || true
  k -n "$GNS" delete pod answers ordinary --ignore-not-found --wait=false > /dev/null || true
}
trap cleanup EXIT
k -n "$GNS" wait --for=condition=Ready pod/answers pod/ordinary --timeout=120s > /dev/null
for p in answers ordinary; do k -n "$GNS" cp "$G/unread_close.py" "$p:/tmp/unread_close.py"; done
k -n "$GNS" exec answers -- sh -c 'ulimit -n 65536 2>/dev/null; nohup python3 -u /tmp/unread_close.py serve 9000 > /tmp/serve.log 2>&1 &'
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
"$DOCKER" exec "$CLUSTER-control-plane" sh -c "while [ -d $cg ]; do echo \$(date +%s%3N) current \$(cat $cg/memory.current) \$(grep -E '^(anon|sock|kernel) ' $cg/memory.stat) \$(grep '^TCP:' /proc/net/sockstat | grep -o 'orphan [0-9]*'); sleep 1; done" > "$GOUT/cgroup.txt" 2> /dev/null &
sampler=$!
k -n "$GNS" exec ordinary -- python3 -u /tmp/unread_close.py ordinary "$ip" "$port" "$N" "$((SECS + 30))" > "$GOUT/ordinary.jsonl" 2> "$GOUT/ordinary.err" &
near=$!
sleep 10
k -n "$GNS" exec harness -- sh -c "ulimit -n 65536 2>/dev/null; python3 -u /h/unread_close.py leave $ip $port $RATE $SECS" > "$GOUT/leave.jsonl" 2> "$GOUT/leave.err" &
load=$!
sleep "$((SECS * 4 / 5))"
guard > "$GOUT/metrics-load.txt"
wait "$load" || true
guard > "$GOUT/metrics-after.txt"
wait "$near" || true
"$DOCKER" exec "$CLUSTER-control-plane" cat /proc/net/sockstat > "$GOUT/node-tcp.txt" || true
r1=$(restarts)
kill "$sampler" 2> /dev/null || true
python3 "$G/unread_close_analyse.py" "$GOUT" "$limit" "$N" "$r0" "$r1" | tee "$GOUT/results.tsv"
note "- One client opens $RATE connections a second for $SECS s straight to one proxy pod, over a TCP route without inspection and with the chart's default limits. Each asks for 50 KiB, ends its own side and reads nothing. $N ordinary connections from another pod exchange a line every second, and one download a second runs on a new connection."
note "- The proxy pod's cgroup is sampled every second on the node (\`cgroup.txt\`), with the number of sockets on the node that no process holds any more. \`metrics-load.txt\` has the proxy's metrics after four fifths of the load, \`metrics-after.txt\` right after it."
gate_end "Unread-close gate"
