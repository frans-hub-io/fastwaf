#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
k8s=$here/../k8s
bin=${SPIKE_BIN:?set SPIKE_BIN to a directory with envoy and fortio}
waf=${SPIKE_WAF:?set SPIKE_WAF to the fastwaf-spike binary}
kgw=${SPIKE_KGATEWAY:?set SPIKE_KGATEWAY to the kgateway controller binary}
envtest=${SPIKE_ENVTEST:?set SPIKE_ENVTEST to a directory with etcd, kube-apiserver, kubectl}
crds=${SPIKE_CRDS:?set SPIKE_CRDS to a directory with Gateway API and kgateway CRD files}
ip=${SPIKE_HOST_IP:?set SPIKE_HOST_IP to a non-loopback address of this host}
out=${SPIKE_OUT:-$here/out-kg}
kube=$out/kube

mkdir -p "$out"
pids=()
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  for f in "$kube/apiserver.pid" "$kube/etcd.pid"; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true; done
}
trap cleanup EXIT

SPIKE_KUBE_DIR=$kube "$here/kube-up.sh"
export KUBECONFIG=$kube/kubeconfig
k() { "$envtest/kubectl" "$@"; }
for f in "$crds"/*.yaml; do k apply --server-side -f "$f" >/dev/null; done
k create namespace demo >/dev/null
k create namespace kgateway-system >/dev/null

sed "s/10\.244\.0\.1[01]/$ip/" >"$out/svc.yaml" <<'YAML'
apiVersion: v1
kind: Service
metadata: {name: backend, namespace: demo}
spec:
  ports: [{name: http, port: 3000, targetPort: 3000, protocol: TCP}]
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: backend-1, namespace: demo, labels: {kubernetes.io/service-name: backend}}
addressType: IPv4
ports: [{name: http, port: 3000, protocol: TCP}]
endpoints: [{addresses: ["10.244.0.10"], conditions: {ready: true}}]
---
apiVersion: v1
kind: Service
metadata: {name: fastwaf-spike, namespace: demo}
spec:
  ports: [{name: grpc, port: 9002, targetPort: 9002, protocol: TCP, appProtocol: kubernetes.io/h2c}]
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: fastwaf-spike-1, namespace: demo, labels: {kubernetes.io/service-name: fastwaf-spike}}
addressType: IPv4
ports: [{name: grpc, port: 9002, protocol: TCP, appProtocol: kubernetes.io/h2c}]
endpoints: [{addresses: ["10.244.0.11"], conditions: {ready: true}}]
YAML
k apply -f "$out/svc.yaml" >/dev/null
sed 's/port: 80$/port: 10030/' "$k8s/kg-route.yaml" | k apply -f - >/dev/null
k apply -f "$k8s/kg-policy.yaml" >/dev/null

POD_NAMESPACE=kgateway-system KGW_XDS_SERVICE_NAME=kgateway KGW_XDS_SERVICE_PORT=9977 KGW_LOG_LEVEL=info GOMAXPROCS=2 \
  taskset -c 1,2 "$kgw" >"$out/kgateway.log" 2>&1 &
pids+=($!)
for _ in $(seq 120); do k -n demo get cm kg >/dev/null 2>&1 && break; sleep 0.5; done

labels=$(k -n demo get deploy kg -o jsonpath='{.spec.template.metadata.labels}')
printf '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"kg-local","namespace":"demo","labels":%s},"spec":{"serviceAccountName":"kg","containers":[{"name":"proxy","image":"example.invalid/none"}]}}' "$labels" | k apply -f - >/dev/null
k -n demo patch pod kg-local --subresource=status --type=merge \
  -p "{\"status\":{\"phase\":\"Running\",\"podIP\":\"$ip\",\"podIPs\":[{\"ip\":\"$ip\"}],\"conditions\":[{\"type\":\"Ready\",\"status\":\"True\"}]}}" >/dev/null
k -n demo create token kg --audience kgateway --duration 12h --bound-object-kind Pod --bound-object-name kg-local >"$out/xds-token"
printf '{"resources":[{"@type":"type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret","name":"xds-jwt-token","generic_secret":{"secret":{"filename":"%s"}}}]}\n' "$out/xds-token" >"$out/sds.json"
k -n demo get cm kg -o jsonpath='{.data.envoy\.yaml}' \
  | sed "s|/etc/envoy/xds_service_account_token.json|$out/sds.json|; s|kgateway.kgateway-system.svc.cluster.local.|127.0.0.1|" >"$out/envoy.yaml"

taskset -c 0 "$bin/fortio" server -http-port "$ip:3000" -grpc-port disabled -redirect-port disabled >"$out/backend.log" 2>&1 &
pids+=($!)
taskset -c 2,3 "$waf" >"$out/spike.log" 2>&1 &
pids+=($!)
taskset -c 4,5 "$bin/envoy" -c "$out/envoy.yaml" --service-node kg-local.demo --service-cluster kg.demo --concurrency 2 \
  --log-level warn --base-id 7 >"$out/envoy.log" 2>&1 &
pids+=($!)
for _ in $(seq 120); do [ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: www.example.com' http://127.0.0.1:10030/)" = 200 ] && break; sleep 0.5; done

curl -s "127.0.0.1:19000/config_dump?include_eds" >"$out/config_dump.json"
. "$here/checks.sh"
big="$out/big900k.txt"; head -c 900000 /dev/zero | tr '\0' a >"$big"
bigatk="$out/big900k-attack.txt"; { cat "$big"; printf ' union select 1'; } >"$bigatk"
huge="$out/big2m.txt"; head -c 2097152 /dev/zero | tr '\0' a >"$huge"
p64="${SPIKE_P64:?set SPIKE_P64 to the 64 KiB JSON payload from run-local.sh}"
checks kgateway-generated http://127.0.0.1:10030 www.example.com | tee "$out/checks.txt"

maxqps() {
  taskset -c 8,9 "$bin/fortio" load -quiet -qps 0 -c 8 -t 10s -p "50,99" -json "$out/$1.json" "${@:2}" >/dev/null 2>&1
  python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));p={x["Percentile"]:x["Value"]*1000 for x in d["DurationHistogram"]["Percentiles"]};print(sys.argv[2],round(d["ActualQPS"]),"p50",round(p[50],3),"p99",round(p[99],3),d["RetCodes"])' "$out/$1.json" "$1"
}
{
  maxqps kg-default-get -H 'Host: www.example.com' http://127.0.0.1:10030/
  maxqps kg-default-post64k -H 'Host: www.example.com' -payload-file "$p64" -content-type application/json http://127.0.0.1:10030/
  k -n demo patch gatewayextension fastwaf-spike --type=merge -p '{"spec":{"extProc":{"processingMode":{"requestBodyMode":"BUFFERED","responseHeaderMode":"SKIP"}}}}' >/dev/null
  sleep 5
  maxqps kg-skip-get -H 'Host: www.example.com' http://127.0.0.1:10030/
  maxqps kg-skip-post64k -H 'Host: www.example.com' -payload-file "$p64" -content-type application/json http://127.0.0.1:10030/
} | tee "$out/maxqps.txt"

kill "${pids[2]}"
{
  echo "WAF down, failOpen false: GET /attack -> $(code -H 'Host: www.example.com' http://127.0.0.1:10030/attack)"
  k -n demo patch gatewayextension fastwaf-spike --type=json -p '[{"op":"remove","path":"/spec/extProc/failOpen"}]' >/dev/null
  sleep 5
  echo "WAF down, failOpen omitted: GET /attack -> $(code -H 'Host: www.example.com' http://127.0.0.1:10030/attack)"
} | tee -a "$out/checks.txt"
