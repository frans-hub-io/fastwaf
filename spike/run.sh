#!/usr/bin/env bash
set -euo pipefail

gw=${1:?usage: run.sh eg|kg|traefik}
here=$(cd "$(dirname "$0")" && pwd)
out=${SPIKE_OUT:-$PWD/spike-out}/$gw
mkdir -p "$out"

gateway_api_version=v1.7.0
eg_version=v1.10.0
kg_version=v2.5.2
traefik_chart=42.4.3
fortio_image=fortio/fortio:1.77.0
qps=${SPIKE_QPS:-400}
conc=${SPIKE_CONC:-8}
duration=${SPIKE_DURATION:-30s}
runs=${SPIKE_RUNS:-2}
host=www.example.com

step() { echo "=== $*"; }

in_curl() { kubectl exec -i -n demo curl -- curl -sS --max-time 20 "$@"; }

code_of() { in_curl -o /dev/null -w '%{http_code}' -H "Host: $host" "$@" || echo "curl-failed"; }

wait_code() {
  local want=$1 path=$2 i got=""
  for i in $(seq 1 90); do
    got=$(code_of "$url$path")
    if [ "$got" = "$want" ]; then
      echo "got $want for $path after $i tries"
      return 0
    fi
    sleep 2
  done
  echo "::error::expected $want for $path, last $got"
  return 1
}

step "kind cluster"
kind create cluster --name spike --wait 180s
kind load docker-image fastwaf-spike:ci --name spike

step "install $gw"
case "$gw" in
  eg)
    helm install eg oci://docker.io/envoyproxy/gateway-helm --version "$eg_version" \
      -n envoy-gateway-system --create-namespace --wait --timeout 6m
    kubectl apply -f "$here/k8s/common.yaml"
    kubectl apply -f "$here/k8s/eg-route.yaml"
    kubectl wait -n demo gateway/eg --for=condition=Programmed --timeout=300s
    svc=$(kubectl get svc -n envoy-gateway-system \
      -l gateway.envoyproxy.io/owning-gateway-name=eg,gateway.envoyproxy.io/owning-gateway-namespace=demo \
      -o jsonpath='{.items[0].metadata.name}')
    url=http://$svc.envoy-gateway-system.svc:80
    ;;
  kg)
    kubectl apply --server-side -f "https://github.com/kubernetes-sigs/gateway-api/releases/download/$gateway_api_version/standard-install.yaml"
    helm install kgateway-crds oci://cr.kgateway.dev/kgateway-dev/charts/kgateway-crds --version "$kg_version" \
      -n kgateway-system --create-namespace --wait --timeout 6m
    helm install kgateway oci://cr.kgateway.dev/kgateway-dev/charts/kgateway --version "$kg_version" \
      -n kgateway-system --wait --timeout 6m
    kubectl apply -f "$here/k8s/common.yaml"
    kubectl apply -f "$here/k8s/kg-route.yaml"
    kubectl wait -n demo gateway/kg --for=condition=Programmed --timeout=300s
    url=http://kg.demo.svc:80
    ;;
  traefik)
    kubectl apply --server-side -f "https://github.com/kubernetes-sigs/gateway-api/releases/download/$gateway_api_version/standard-install.yaml"
    helm repo add traefik https://traefik.github.io/charts
    helm install traefik traefik/traefik --version "$traefik_chart" -n traefik --create-namespace \
      -f "$here/k8s/traefik-values.yaml" --wait --timeout 6m
    kubectl apply -f "$here/k8s/common.yaml"
    kubectl apply -f "$here/k8s/traefik-route.yaml"
    url=http://traefik.traefik.svc:80
    ;;
  *)
    echo "unknown gateway $gw" >&2
    exit 2
    ;;
esac
echo "gateway url: $url"

kubectl -n demo wait deploy --all --for=condition=Available --timeout=300s
kubectl -n demo wait pod/curl --for=condition=Ready --timeout=300s

python3 - "$out/p64k.json" <<'PY'
import json, sys
items, i = [], 0
while len(json.dumps({"items": items})) < 65536 - 200:
    items.append({"id": i, "name": f"item-{i}", "note": "plain text description of the item"})
    i += 1
open(sys.argv[1], "w").write(json.dumps({"items": items}))
PY
kubectl create configmap payload -n demo --from-file=p64k.json="$out/p64k.json"

wait_code 200 /

bench() {
  local name=$1 i
  shift
  for i in $(seq 1 "$runs"); do
    local job="fortio-$name-$i"
    local args=("load" "-qps" "$qps" "-c" "$conc" "-t" "$duration" "-H" "Host: $host" "$@")
    {
      cat <<YAML
apiVersion: batch/v1
kind: Job
metadata:
  name: $job
  namespace: demo
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      containers:
        - name: fortio
          image: $fortio_image
          volumeMounts:
            - name: payload
              mountPath: /payload
          args:
YAML
      for a in "${args[@]}"; do printf '            - %s\n' "$(printf '%s' "$a" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')"; done
      cat <<YAML
      volumes:
        - name: payload
          configMap:
            name: payload
YAML
    } | kubectl apply -f -
    kubectl wait -n demo "job/$job" --for=condition=complete --timeout=600s
    kubectl logs -n demo "job/$job" > "$out/bench-$name-$i.txt" 2>&1
  done
}

step "baseline"
bench base-get "$url/"
bench base-post64k -payload-file /payload/p64k.json -content-type application/json "$url/"

step "policy"
kubectl apply -f "$here/k8s/$gw-policy.yaml"
wait_code 403 /attack
wait_code 200 /
echo "default gateway buffer: POST 64KiB clean -> $(code_of -X POST -H 'content-type: application/json' --data-binary @/dev/stdin "$url/" < "$out/p64k.json")" | tee "$out/checks-default-buffer.txt"
if [ "$gw" = eg ]; then
  kubectl apply -f "$here/k8s/eg-buffer.yaml"
  for i in $(seq 1 60); do
    c=$(code_of -X POST -H 'content-type: application/json' --data-binary @/dev/stdin "$url/" < "$out/p64k.json")
    [ "$c" = 200 ] && break
    sleep 2
  done
  echo "with ClientTrafficPolicy bufferLimit 2Mi: POST 64KiB clean -> $c" | tee -a "$out/checks-default-buffer.txt"
fi

bench waf-get "$url/"
bench waf-post64k -payload-file /payload/p64k.json -content-type application/json "$url/"

step "checks"
{
  echo "GET / -> $(code_of "$url/")"
  echo "GET /attack -> $(code_of "$url/attack")"
  echo "GET /attack body: $(in_curl -H "Host: $host" "$url/attack" || true)"
  echo "GET /attack content-type: $(in_curl -o /dev/null -w '%{content_type}' -H "Host: $host" "$url/attack" || true)"
  echo "POST sqli body -> $(code_of -X POST -H 'content-type: application/json' --data "{\"q\":\"1' or 1=1\"}" "$url/")"
  echo "POST 64KiB clean -> $(code_of -X POST -H 'content-type: application/json' --data-binary @/dev/stdin "$url/" < "$out/p64k.json")"
  big=$(head -c 900000 /dev/zero | tr '\0' a)
  echo "POST 900KB clean -> $(printf '%s' "$big" | kubectl exec -i -n demo curl -- curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -H "Host: $host" -H 'content-type: text/plain' --data-binary @- "$url/" || echo failed)"
  echo "POST 900KB with attack at the end -> $( (printf '%s' "$big"; printf ' union select 1') | kubectl exec -i -n demo curl -- curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -H "Host: $host" -H 'content-type: text/plain' --data-binary @- "$url/" || echo failed)"
  echo "POST 2MiB clean -> $(head -c 2097152 /dev/zero | tr '\0' a | kubectl exec -i -n demo curl -- curl -sS --max-time 30 -o /dev/null -w '%{http_code}' -H "Host: $host" -H 'content-type: text/plain' --data-binary @- "$url/" || echo failed)"
  echo "spoofed route header GET /attack -> $(code_of -H 'x-envoy-original-path: /ok' "$url/attack")"
} | tee "$out/checks.txt"

step "fail mode: WAF scaled to zero"
kubectl -n demo scale deploy/fastwaf-spike --replicas=0
kubectl -n demo wait pod -l app=fastwaf-spike --for=delete --timeout=120s || true
sleep 5
{
  echo "WAF down: GET / -> $(code_of "$url/")"
  echo "WAF down: GET /attack -> $(code_of "$url/attack")"
} | tee -a "$out/checks.txt"
kubectl -n demo scale deploy/fastwaf-spike --replicas=1
kubectl -n demo wait deploy/fastwaf-spike --for=condition=Available --timeout=180s

kubectl logs -n demo deploy/fastwaf-spike --tail=-1 > "$out/spike.log" || true
kubectl get -n demo -o yaml httproute,gateway > "$out/routes.yaml" || true
case "$gw" in
  eg) kubectl get -n demo envoyextensionpolicy -o yaml > "$out/policy-status.yaml" || true ;;
  kg) kubectl get -n demo trafficpolicy,gatewayextension -o yaml > "$out/policy-status.yaml" || true ;;
  traefik) kubectl get -n demo middleware -o yaml > "$out/policy-status.yaml" || true ;;
esac

python3 - "$out" "$gw" <<'PY'
import glob, os, re, sys
out, gw = sys.argv[1], sys.argv[2]
rows = []
for f in sorted(glob.glob(os.path.join(out, "bench-*.txt"))):
    t = open(f).read()
    def pct(p):
        m = re.search(r"# target %s%% ([0-9.e-]+)" % re.escape(p), t)
        return f"{float(m.group(1))*1000:.2f}" if m else "?"
    codes = ", ".join(f"{c}:{n}" for c, n in re.findall(r"Code (-?\d+) : (\d+)", t))
    qps = re.search(r"All done \d+ calls .*? ([0-9.]+) qps", t)
    rows.append(f"| {os.path.basename(f)[6:-4]} | {pct('50')} | {pct('90')} | {pct('99')} | {pct('99.9')} | {qps.group(1) if qps else '?'} | {codes} |")
with open(os.path.join(out, "summary.md"), "w") as s:
    s.write(f"# {gw}\n\n| run | p50 ms | p90 ms | p99 ms | p99.9 ms | qps | codes |\n|---|---|---|---|---|---|---|\n")
    s.write("\n".join(rows) + "\n\n## checks\n\n```\n" + open(os.path.join(out, "checks.txt")).read() + "```\n")
print(open(os.path.join(out, "summary.md")).read())
PY
