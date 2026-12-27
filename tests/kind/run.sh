#!/usr/bin/env bash
set -euo pipefail

gw=${1:?usage: run.sh eg|kgateway|istio|traefik}
case "$gw" in
  eg|kgateway|istio|traefik) ;;
  *) echo "unknown gateway $gw (eg, kgateway, istio, traefik)" >&2; exit 2 ;;
esac

here=$(cd "$(dirname "$0")" && pwd)
repo=${REPO_ROOT:-$(cd "$here/../.." && pwd)}
m=$here/manifests

KIND=${KIND:-kind}
KUBECTL=${KUBECTL:-kubectl}
HELM=${HELM:-helm}
DOCKER=${DOCKER:-docker}
BUILDX=${BUILDX:-docker buildx}
PYTHON=${PYTHON:-python3}
CURL=${CURL:-curl}
TARGET_ARCH=${TARGET_ARCH:-$(uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')}
FASTWAF_IMAGE=${FASTWAF_IMAGE:-fastwaf:kind}
BUILD_IMAGE=${BUILD_IMAGE:-1}
FASTWAF_BINARY=${FASTWAF_BINARY:-}
KEEP_CLUSTER=${KEEP_CLUSTER:-0}
gateway_tls=${GATEWAY_TLS:-0}
tls_client_auth=${GATEWAY_TLS_CLIENT_AUTH:-}
if [ -z "$tls_client_auth" ]; then
  case "$gw" in
    eg) tls_client_auth=none ;;
    *) tls_client_auth=required ;;
  esac
fi
LATENCY_QPS=${LATENCY_QPS:-200}
LATENCY_DURATION=${LATENCY_DURATION:-30s}
LATENCY_CONNECTIONS=${LATENCY_CONNECTIONS:-8}

gateway_api_version=v1.7.0
eg_version=v1.10.0
kgateway_version=v2.5.2
istio_version=1.32.0
traefik_chart_version=42.4.3
ISTIO_CHARTS_DIR=${ISTIO_CHARTS_DIR:-}
echo_image=${ECHO_IMAGE:-registry.k8s.io/gateway-api/conformance/echo-basic:v0.2.0@sha256:2e9146b0550f20c9082b1f8490729104ea0120bb0a41763bd02307db93028f20}
curl_image=${CURL_IMAGE:-docker.io/curlimages/curl:8.23.0@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93}
fortio_image=${FORTIO_IMAGE:-docker.io/fortio/fortio:1.77.0@sha256:516a4d9369652532ce85c1a7bb7893478fb8deb8f984df01d0a7cd7bcc3afeec}
host=www.example.com
other_host=other.example.com

cluster=fastwaf-$gw
kind_kubeconfig_flag=--internal
if [ "${KIND_EXTERNAL_KUBECONFIG:-0}" = 1 ]; then
  kind_kubeconfig_flag=
fi
out=$(mkdir -p "${OUT_DIR:-$PWD/kind-results}/$gw" && cd "${OUT_DIR:-$PWD/kind-results}/$gw" && pwd)
ev=$out/evidence
work=${WORK_DIR:-}
if [ -z "$work" ]; then
  work=$(mktemp -d)
fi
mkdir -p "$ev" "$work"
kubeconfig=$work/kubeconfig
results=$out/results.tsv
: > "$results"
: > "$out/latency.tsv"

k() { "$KUBECTL" --kubeconfig "$kubeconfig" "$@"; }
h() { "$HELM" --kubeconfig "$kubeconfig" "$@"; }
step() { printf '\n=== %s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
note() { printf '%s\n' "$*" | tee -a "$out/notes.txt"; }

RETRY_ATTEMPTS=${RETRY_ATTEMPTS:-6}
RETRY_DELAY=${RETRY_DELAY:-5}

retry() {
  local attempt=1 delay=$RETRY_DELAY rc=0
  while :; do
    rc=0
    "$@" || rc=$?
    if [ "$rc" -eq 0 ]; then
      return 0
    fi
    if [ "$attempt" -ge "$RETRY_ATTEMPTS" ]; then
      printf 'retry: %s failed with exit %s after %s attempts\n' "$1" "$rc" "$attempt" >&2
      return "$rc"
    fi
    printf 'retry: %s failed with exit %s (attempt %s of %s), waiting %ss\n' "$1" "$rc" "$attempt" "$RETRY_ATTEMPTS" "$delay" >&2
    sleep "$delay"
    attempt=$((attempt + 1))
    delay=$((delay * 2))
  done
}

record() {
  local id=$1 scenario=$2 expected=$3 observed=$4 verdict=$5
  printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$scenario" "$expected" "$observed" "$verdict" >> "$results"
  printf '  [%s] %s: expected %s, observed %s\n' "$verdict" "$id" "$expected" "$observed"
}

verdict() { if [ "$1" = "$2" ]; then echo PASS; else echo FAIL; fi; }

cleanup() {
  local rc=$?
  set +e
  if [ -s "$kubeconfig" ]; then
    collect_logs > /dev/null 2>&1
  fi
  render_results
  if [ "$KEEP_CLUSTER" = 1 ]; then
    echo "KEEP_CLUSTER=1: cluster $cluster kept (kubeconfig $kubeconfig)"
  else
    KUBECONFIG=$work/kind-kubeconfig "$KIND" delete cluster --name "$cluster" > /dev/null 2>&1
    echo "cluster $cluster deleted"
  fi
  exit $rc
}

collect_logs() {
  mkdir -p "$out/logs"
  k logs -n fastwaf-system -l app.kubernetes.io/component=dataplane --tail=-1 --prefix > "$out/logs/dataplane.log" 2>&1
  k logs -n fastwaf-system -l app.kubernetes.io/component=controller --tail=-1 --prefix > "$out/logs/controller.log" 2>&1
  k get pods -A -o wide > "$out/logs/pods.txt" 2>&1
  k get fastwafpolicies -A -o yaml > "$out/logs/policies.yaml" 2>&1
  k get gateways,httproutes -A -o yaml > "$out/logs/gateway-api.yaml" 2>&1
  k get events -A --sort-by=.lastTimestamp > "$out/logs/events.txt" 2>&1
}

render_results() {
  "$PYTHON" - "$results" "$out/latency.tsv" "$out/results.md" "$gw" <<'PY'
import sys
res, lat, md, gw = sys.argv[1:5]
rows = [l.rstrip("\n").split("\t") for l in open(res) if l.strip()]
lrows = [l.rstrip("\n").split("\t") for l in open(lat) if l.strip()]
counts = {}
for r in rows:
    counts[r[4]] = counts.get(r[4], 0) + 1
with open(md, "w") as f:
    f.write(f"# FastWAF kind matrix: {gw}\n\n")
    f.write(", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) + "\n\n")
    f.write("| id | scenario | expected | observed | result |\n|---|---|---|---|---|\n")
    for r in rows:
        cells = [c.replace("|", "\\|") for c in (r + [""] * 5)[:5]]
        f.write("| " + " | ".join(cells) + " |\n")
    if lrows:
        f.write("\n## Latency smoke (fortio, not FW-T1)\n\n| run | qps target | qps actual | p50 ms | p90 ms | p99 ms | codes |\n|---|---|---|---|---|---|---|\n")
        for r in lrows:
            f.write("| " + " | ".join(r) + " |\n")
PY
}

trap cleanup EXIT

creq() {
  local name=$1
  shift
  k exec -n shop curl -- sh -c '
    code=$(curl -sS --max-time 30 -D /tmp/h -o /tmp/b -w "%{http_code}" "$@" 2>/tmp/e) || true
    echo "status: ${code:-000}"
    cat /tmp/e
    echo "--- headers"
    cat /tmp/h 2>/dev/null
    echo "--- body"
    head -c 3000 /tmp/b 2>/dev/null
    echo
    rm -f /tmp/h /tmp/b /tmp/e' sh "$@" > "$ev/$name.txt" 2>&1 || true
  sed -n 's/^status: //p' "$ev/$name.txt" | head -1
}

cbig() {
  local name=$1 size=$2 tail=$3
  shift 3
  k exec -n shop curl -- sh -c '
    size=$1 tail=$2
    shift 2
    code=$( (head -c "$size" /dev/zero | tr "\0" a; printf "%s" "$tail") | curl -sS --max-time 60 -D /tmp/h -o /tmp/b -w "%{http_code}" --data-binary @- "$@" 2>/tmp/e) || true
    echo "status: ${code:-000}"
    cat /tmp/e
    echo "--- headers"
    cat /tmp/h 2>/dev/null
    echo "--- body"
    head -c 3000 /tmp/b 2>/dev/null
    echo
    rm -f /tmp/h /tmp/b /tmp/e' sh "$size" "$tail" "$@" > "$ev/$name.txt" 2>&1 || true
  sed -n 's/^status: //p' "$ev/$name.txt" | head -1
}

hdr() { awk -v n="$(printf '%s' "$2" | tr 'A-Z' 'a-z')" 'BEGIN{IGNORECASE=1} /^--- headers/{h=1;next} /^--- body/{h=0} h{split($0,a,":"); if (tolower(a[1])==n){sub(/^[^:]*:[ ]*/,""); gsub(/\r/,""); v=$0}} END{print v}' "$ev/$1.txt"; }
body_rid() { sed -n '/^--- body/,$p' "$ev/$1.txt" | grep -o '"requestId":"[^"]*"' | head -1 | sed 's/.*:"\(.*\)"/\1/' || true; }
echo_header() {
  "$PYTHON" - "$ev/$1.txt" "$2" <<'PY' 2>/dev/null || true
import json, sys
text = open(sys.argv[1], errors="replace").read()
body = text.split("--- body\n", 1)[1] if "--- body\n" in text else ""
try:
    headers = json.loads(body).get("headers", {})
except Exception:
    sys.exit(0)
want = sys.argv[2].lower()
vals = [v for k, vs in headers.items() if k.lower() == want for v in vs]
print(",".join(vals))
PY
}
body_has() { sed -n '/^--- body/,$p' "$ev/$1.txt" | grep -qi -- "$2"; }
code() { creq "$@"; }

dp_logs() { k logs -n fastwaf-system -l app.kubernetes.io/component=dataplane --tail=-1 --prefix 2>/dev/null; }

audit_has() {
  local rid=$1 i
  [ -n "$rid" ] || return 1
  for i in 1 2 3 4 5; do
    if dp_logs | grep -F "\"audit\"" | grep -qF "$rid"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

audit_line() { [ -n "$1" ] || return 0; dp_logs | grep -F "\"audit\"" | grep -F "$1" | head -1 | sed 's/^\[[^]]*\] //' || true; }

wait_code() {
  local want=$1 tries=$2 name=$3
  shift 3
  local i got=""
  for i in $(seq 1 "$tries"); do
    got=$(creq "$name" "$@")
    if [ "$got" = "$want" ]; then
      echo "$got"
      return 0
    fi
    sleep 2
  done
  echo "$got"
  return 1
}

url_for() { printf 'http://%s%s' "$gw_addr" "$1"; }

block_checks() {
  local id=$1 desc=$2 name=$3 st=$4
  local ct rid brid audit=no
  ct=$(hdr "$name" content-type)
  rid=$(hdr "$name" x-request-id)
  brid=$(body_rid "$name")
  if audit_has "$brid"; then
    audit=yes
    audit_line "$brid" > "$ev/$name.audit.json"
  fi
  record "$id" "$desc" "403 problem+json, same request id in header, body and audit" \
    "$st, content-type ${ct:-none}, header id ${rid:-none}, body id ${brid:-none}, audit ${audit}" \
    "$( [ "$st" = 403 ] && [ "${ct%%;*}" = application/problem+json ] && [ -n "$brid" ] && [ "$rid" = "$brid" ] && [ $audit = yes ] && echo PASS || echo FAIL)"
}

fortio_load() {
  local name=$1 qps=$2 dur=$3 conns=$4 path=$5
  shift 5
  k exec -n shop loadgen -- fortio load -qps "$qps" -t "$dur" -c "$conns" -H "Host: $host" -json - "$@" "$(url_for "$path")" \
    > "$ev/fortio-$name.json" 2> "$ev/fortio-$name.log" || true
}

fortio_summary() {
  "$PYTHON" - "$ev/fortio-$1.json" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print("parse-error\t\t\t\t\t" + str(e)); sys.exit(0)
p = {x["Percentile"]: x["Value"] * 1000 for x in d["DurationHistogram"].get("Percentiles", [])}
codes = d.get("RetCodes", {})
total = sum(codes.values())
bad = total - codes.get("200", 0)
print(f'{d["RequestedQPS"]}\t{d["ActualQPS"]:.1f}\t{p.get(50, 0):.2f}\t{p.get(90, 0):.2f}\t{p.get(99, 0):.2f}\t' + " ".join(f"{k}:{v}" for k, v in sorted(codes.items())) + f"\t{total}\t{bad}")
PY
}

latency() {
  local name=$1 s
  step "latency smoke: $name"
  fortio_load "lat-$name" "$LATENCY_QPS" "$LATENCY_DURATION" "$LATENCY_CONNECTIONS" /get
  s=$(fortio_summary "lat-$name")
  printf '%s\t%s\n' "$name" "$(printf '%s' "$s" | cut -f1-6)" >> "$out/latency.tsv"
  echo "  $name: $(printf '%s' "$s" | cut -f1-6)"
}

dp_ready_count() { k get deploy -n fastwaf-system fastwaf-dataplane -o jsonpath='{.status.readyReplicas}' 2>/dev/null || true; }

policy_cond() { k get fastwafpolicy -n shop "$1" -o jsonpath="{.status.ancestors[0].conditions[?(@.type==\"$2\")].status}" 2>/dev/null || true; }

wait_policy() {
  local name=$1 i a p
  for i in $(seq 1 90); do
    a=$(policy_cond "$name" Accepted)
    p=$(policy_cond "$name" fastwaf.franshub.io/Programmed)
    if [ "$a" = True ] && [ "$p" = True ]; then
      return 0
    fi
    sleep 2
  done
  k get fastwafpolicy -n shop "$name" -o yaml > "$ev/policy-$name-not-ready.yaml" 2>&1 || true
  return 1
}

glue_objects() {
  local kinds
  case "$gw" in
    eg) kinds=envoyextensionpolicies.gateway.envoyproxy.io,clienttrafficpolicies.gateway.envoyproxy.io,backendtrafficpolicies.gateway.envoyproxy.io ;;
    kgateway) kinds=gatewayextensions.gateway.kgateway.dev,trafficpolicies.gateway.kgateway.dev,listenerpolicies.gateway.kgateway.dev,backendconfigpolicies.gateway.kgateway.dev ;;
    istio) kinds=envoyfilters.networking.istio.io,destinationrules.networking.istio.io ;;
    traefik) kinds=middlewares.traefik.io ;;
  esac
  k get "$kinds,referencegrants.gateway.networking.k8s.io" -A -l app.kubernetes.io/managed-by=fastwaf "$@" 2>/dev/null || true
}

ws_check() {
  local name=$1 path=$2
  k exec -n shop curl -- sh -c '
    addr=$1 hst=$2 path=$3
    hostpart=${addr%:*}
    port=${addr##*:}
    { printf "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nOrigin: http://%s\r\n\r\n" "$path" "$hst" "$hst"
      sleep 1
      printf "\201\210\001\002\003\004\151\147\157\150\156\042\164\167"
      sleep 2
    } | nc "$hostpart" "$port" | cat -v | head -c 2000' sh "$gw_addr" "$host" "$path" > "$ev/$name.txt" 2>&1 || true
}

kill_one_dataplane() {
  local pod cid node
  pod=$(k get pods -n fastwaf-system -l app.kubernetes.io/component=dataplane -o jsonpath='{.items[0].metadata.name}')
  cid=$(k get pod -n fastwaf-system "$pod" -o jsonpath='{.status.containerStatuses[0].containerID}' | sed 's|.*://||')
  node=$(k get pod -n fastwaf-system "$pod" -o jsonpath='{.spec.nodeName}')
  echo "killing data-plane container of $pod on $node"
  "$DOCKER" exec "$node" crictl stop --timeout 0 "$cid" > /dev/null
}

client_ip_check() {
  local st brid line ip src
  st=$(code client-ip-spoof -H "Host: $host" -H 'Accept: application/json' -H 'X-Forwarded-For: 198.51.100.77' "$sqli_q")
  brid=$(body_rid client-ip-spoof)
  audit_has "$brid" || true
  line=$(audit_line "$brid")
  printf '%s\n' "$line" > "$ev/client-ip-spoof.audit.json"
  ip=$(printf '%s' "$line" | grep -o '"clientIp":"[^"]*"' | head -1 | sed 's/.*:"\(.*\)"/\1/')
  src=$(printf '%s' "$line" | grep -o '"clientIpSource":"[^"]*"' | head -1 | sed 's/.*:"\(.*\)"/\1/')
  record client-ip-spoof "spoofed X-Forwarded-For 198.51.100.77 is not the client address (default config)" \
    "403, clientIp != 198.51.100.77, clientIpSource peer" "$st, clientIp ${ip:-none}, clientIpSource ${src:-none}" \
    "$( [ "$st" = 403 ] && [ -n "$ip" ] && [ "$ip" != 198.51.100.77 ] && [ "$src" = peer ] && echo PASS || echo FAIL)"
}

rate_limit_check() {
  local over spoof retry other n
  k patch fastwafpolicy -n shop web --type merge -p '{"spec":{"defaults":{"rateLimits":[{"name":"kind-per-client","key":"clientIP","requests":5,"period":"60s","burst":5}]}}}' > /dev/null
  wait_policy web || true
  sleep 8
  over=$(k exec -n shop curl -- sh -c '
    i=0; n=0
    while [ $i -lt 40 ]; do
      c=$(curl -sS --max-time 10 -o /dev/null -D /tmp/rl.h -w "%{http_code}" -H "Host: $1" "$2")
      [ "$c" = 429 ] && n=$((n+1)) && cp /tmp/rl.h /tmp/rl.429
      i=$((i+1))
    done
    echo "$n"
    grep -i "^retry-after" /tmp/rl.429 | tr -d "\r"' sh "$host" "$(url_for /get)" 2>"$ev/rate-limit.err")
  printf '%s\n' "$over" > "$ev/rate-limit.txt"
  n=$(printf '%s' "$over" | head -1)
  retry=$(printf '%s' "$over" | sed -n 2p)
  record rate-limit "local rate limit (5 per 60 s per client, burst 5, two pods): 429 with Retry-After after the quota" ">= 20 of 40 are 429, Retry-After present" "${n:-0} of 40 are 429, ${retry:-no Retry-After}" \
    "$( [ "${n:-0}" -ge 20 ] && [ -n "$retry" ] && echo PASS || echo FAIL)"
  spoof=$(k exec -n shop curl -- sh -c '
    i=0; n=0
    while [ $i -lt 10 ]; do
      c=$(curl -sS --max-time 10 -o /dev/null -w "%{http_code}" -H "Host: $1" -H "X-Forwarded-For: 203.0.113.$((i+1))" "$2")
      [ "$c" = 429 ] && n=$((n+1))
      i=$((i+1))
    done
    echo "$n"' sh "$host" "$(url_for /get)" 2>/dev/null)
  record rate-limit-spoof "a spoofed X-Forwarded-For does not give a fresh rate-limit key" "10 of 10 are 429" "${spoof:-0} of 10 are 429" "$( [ "${spoof:-0}" = 10 ] && echo PASS || echo FAIL)"
  k exec -n shop loadgen -- fortio load -n 1 -c 1 -qps -1 -quiet -json - -H "Host: $host" "$(url_for /get)" > "$ev/rate-limit-other.json" 2>/dev/null
  other=$(tr -d ' \n' < "$ev/rate-limit-other.json" | grep -o '"RetCodes":{[^}]*}')
  record rate-limit-other "another client address (the load generator pod) is not limited" "RetCodes 200:1" "${other:-none}" "$(printf '%s' "$other" | grep -q '"200":1' && echo PASS || echo FAIL)"
  k patch fastwafpolicy -n shop web --type merge -p '{"spec":{"defaults":{"rateLimits":null}}}' > /dev/null
  wait_policy web || true
  got=$(wait_code 200 60 rate-limit-off -H "Host: $host" "$(url_for /get)") || true
  record rate-limit-removed "requests pass again after the limit is removed" 200 "$got" "$(verdict "$got" 200)"
}

gt_probe_ns() {
  case "$gw" in
    eg) echo envoy-gateway-system ;;
    traefik) echo traefik ;;
    *) echo shop ;;
  esac
}

gt_probe_labels() {
  case "$gw" in
    eg) echo 'app.kubernetes.io/managed-by: envoy-gateway' ;;
    traefik) echo 'app.kubernetes.io/name: traefik' ;;
    *) echo 'gateway.networking.k8s.io/gateway-name: probe' ;;
  esac
}

gt_probe() {
  local name=$1
  shift
  k exec -n "$gt_ns" tlsprobe -- sh -c '
    code=$(curl -sS --max-time 15 -o /dev/null -w "%{http_code}" "$@" 2>/tmp/e)
    rc=$?
    echo "status: ${code:-000}"
    echo "curl-exit: $rc"
    cat /tmp/e' sh "$@" > "$ev/$name.txt" 2>&1 || true
  sed -n 's/^status: //p' "$ev/$name.txt" | head -1
}

gt_counter() {
  local result=$1 total=0 v f
  for f in "$ev"/gt-metrics-*.txt; do
    v=$(grep '^fastwaf_gateway_tls_handshakes_total{' "$f" | grep "result=\"$result\"" | awk '{s+=$NF} END{print s+0}')
    total=$(( total + ${v%.*} ))
  done
  echo "$total"
}

gateway_tls_checks() {
  local svc=fastwaf-dataplane.fastwaf-system.svc pods pod base st curl_exit
  gt_ns=$(gt_probe_ns)
  step "gateway TLS (mTLS gateway to data plane)"
  for key in tls.crt tls.key ca.crt; do
    k get secret -n fastwaf-system fastwaf-gateway-client -o jsonpath="{.data.${key//./\\.}}" | base64 -d > "$work/gt-$key"
  done
  k create secret generic tlsprobe -n "$gt_ns" --from-file=tls.crt="$work/gt-tls.crt" --from-file=tls.key="$work/gt-tls.key" \
    --from-file=ca.crt="$work/gt-ca.crt" > /dev/null
  k apply -f - > /dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: tlsprobe
  namespace: $gt_ns
  labels:
    $(gt_probe_labels)
spec:
  terminationGracePeriodSeconds: 1
  containers:
    - name: curl
      image: $curl_image
      command: ["sleep", "infinity"]
      volumeMounts:
        - name: client
          mountPath: /client
          readOnly: true
  volumes:
    - name: client
      secret:
        secretName: tlsprobe
EOF
  k wait -n "$gt_ns" pod/tlsprobe --for=condition=Ready --timeout=120s > /dev/null || true

  base=https://$svc:8081/healthz
  st=$(gt_probe gt-mtls-ok --cacert /client/ca.crt --cert /client/tls.crt --key /client/tls.key "$base")
  record gt-mtls-ok "client with the gateway client certificate completes the handshake on 8081" "any HTTP status" "$st" "$( [ -n "$st" ] && [ "$st" != 000 ] && echo PASS || echo FAIL)"

  st=$(gt_probe gt-no-client-cert --cacert /client/ca.crt "$base")
  curl_exit=$(sed -n 's/^curl-exit: //p' "$ev/gt-no-client-cert.txt" | head -1)
  if [ "$tls_client_auth" = none ]; then
    record gt-no-client-cert "clientAuth none: server-authenticated TLS on 8081 completes without a client certificate" "any HTTP status" "$st, curl exit ${curl_exit:-none}" \
      "$( [ -n "$st" ] && [ "$st" != 000 ] && echo PASS || echo FAIL)"
  else
    record gt-no-client-cert "client without a client certificate is refused on 8081 (TLS error)" "000, curl exit != 0" "$st, curl exit ${curl_exit:-none}" \
      "$( [ "$st" = 000 ] && [ -n "$curl_exit" ] && [ "$curl_exit" != 0 ] && echo PASS || echo FAIL)"
  fi

  st=$(gt_probe gt-plaintext-8081 "http://$svc:8081/healthz")
  curl_exit=$(sed -n 's/^curl-exit: //p' "$ev/gt-plaintext-8081.txt" | head -1)
  record gt-plaintext-8081 "plain-text request to 8081 is refused" "000, curl exit != 0" "$st, curl exit ${curl_exit:-none}" \
    "$( [ "$st" = 000 ] && [ -n "$curl_exit" ] && [ "$curl_exit" != 0 ] && echo PASS || echo FAIL)"

  st=$(gt_probe gt-plaintext-9002 --http2-prior-knowledge "http://$svc:9002/")
  curl_exit=$(sed -n 's/^curl-exit: //p' "$ev/gt-plaintext-9002.txt" | head -1)
  record gt-plaintext-9002 "plain-text HTTP/2 connection to 9002 is refused" "000, curl exit != 0" "$st, curl exit ${curl_exit:-none}" \
    "$( [ "$st" = 000 ] && [ -n "$curl_exit" ] && [ "$curl_exit" != 0 ] && echo PASS || echo FAIL)"

  st=$(gt_probe gt-no-client-cert-9002 --cacert /client/ca.crt --http2 "https://$svc:9002/")
  curl_exit=$(sed -n 's/^curl-exit: //p' "$ev/gt-no-client-cert-9002.txt" | head -1)
  if [ "$tls_client_auth" = none ]; then
    record gt-no-client-cert-9002 "clientAuth none: server-authenticated TLS on 9002 completes without a client certificate" "TLS handshake completes (HTTP status or HTTP/2 error)" "$st, curl exit ${curl_exit:-none}" \
      "$( [ "${curl_exit:-0}" != 35 ] && [ "${curl_exit:-0}" != 55 ] && [ "${curl_exit:-0}" != 60 ] && echo PASS || echo FAIL)"
  else
    record gt-no-client-cert-9002 "client without a client certificate is refused on 9002" "000, curl exit != 0" "$st, curl exit ${curl_exit:-none}" \
      "$( [ "$st" = 000 ] && [ -n "$curl_exit" ] && [ "$curl_exit" != 0 ] && echo PASS || echo FAIL)"
  fi

  rm -f "$ev"/gt-metrics-*.txt
  pods=$(k get pods -n fastwaf-system -l app.kubernetes.io/component=dataplane -o jsonpath='{.items[*].metadata.name}')
  for pod in $pods; do
    admin_dump fastwaf-system "$pod" 9090 /metrics "$ev/gt-metrics-$pod.txt"
  done
  record gt-metrics-ok "TLS handshakes counted (the gateway reaches the data plane over TLS)" "result=ok > 0" \
    "ok $(gt_counter ok)" "$( [ "$(gt_counter ok)" -gt 0 ] && echo PASS || echo FAIL)"
  if [ "$tls_client_auth" = none ]; then
    record gt-metrics-refused "refused plain-text connections counted" "plaintext > 0" \
      "plaintext $(gt_counter plaintext)" "$( [ "$(gt_counter plaintext)" -gt 0 ] && echo PASS || echo FAIL)"
  else
    record gt-metrics-refused "refused connections counted by reason" "no_client_cert > 0 and plaintext > 0" \
      "no_client_cert $(gt_counter no_client_cert), plaintext $(gt_counter plaintext)" \
      "$( [ "$(gt_counter no_client_cert)" -gt 0 ] && [ "$(gt_counter plaintext)" -gt 0 ] && echo PASS || echo FAIL)"
  fi
  record gt-inspected "traffic is still inspected over TLS (clean allowed, SQLi blocked)" "allow PASS, sqli-query PASS" \
    "allow $(awk -F'\t' '$1=="allow"{print $5}' "$results"), sqli-query $(awk -F'\t' '$1=="sqli-query"{print $5}' "$results")" \
    "$( [ "$(awk -F'\t' '$1=="allow"{print $5}' "$results")" = PASS ] && [ "$(awk -F'\t' '$1=="sqli-query"{print $5}' "$results")" = PASS ] && echo PASS || echo FAIL)"
  k delete pod -n "$gt_ns" tlsprobe --wait=false > /dev/null || true
  k delete secret -n "$gt_ns" tlsprobe > /dev/null || true
}

source "$here/gateways.sh"
"gw_vars_$gw"
sqli_q_path="/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--"

if [ "${REUSE_CLUSTER:-0}" = 1 ]; then
  "$KIND" get kubeconfig $kind_kubeconfig_flag --name "$cluster" > "$kubeconfig"
  gw_addr=$("gw_addr_$gw")
  sqli_q="$(url_for "$sqli_q_path")"
else

step "build or load the FastWAF image ($FASTWAF_IMAGE)"
if [ "$BUILD_IMAGE" = 1 ]; then
  if [ -n "$FASTWAF_BINARY" ]; then
    mkdir -p "$repo/dist/$TARGET_ARCH"
    cp "$FASTWAF_BINARY" "$repo/dist/$TARGET_ARCH/fastwaf"
  fi
  if [ ! -x "$repo/dist/$TARGET_ARCH/fastwaf" ]; then
    echo "no dist/$TARGET_ARCH/fastwaf: run scripts/build-binaries.sh or set FASTWAF_BINARY" >&2
    exit 1
  fi
  retry $BUILDX build --load --platform "linux/$TARGET_ARCH" --build-arg BINARY_SOURCE=prebuilt -t "$FASTWAF_IMAGE" "$repo" > "$work/image-build.log" 2>&1
fi
"$DOCKER" image inspect "$FASTWAF_IMAGE" --format '{{.Id}} {{.Architecture}}' | tee "$out/image.txt"

step "kind cluster $cluster"
kind_create_cluster() {
  KUBECONFIG=$work/kind-kubeconfig "$KIND" delete cluster --name "$cluster" > /dev/null 2>&1 || true
  KUBECONFIG=$work/kind-kubeconfig "$KIND" create cluster --name "$cluster" --wait 180s
}
retry kind_create_cluster
"$KIND" get kubeconfig $kind_kubeconfig_flag --name "$cluster" > "$kubeconfig"
"$KIND" load docker-image "$FASTWAF_IMAGE" --name "$cluster"
k version -o json | "$PYTHON" -c 'import json,sys; print("kubernetes", json.load(sys.stdin)["serverVersion"]["gitVersion"])' | tee "$out/versions.txt"

step "Gateway API $gateway_api_version CRDs"
retry "$CURL" -fsSL --max-time 120 -o "$work/gateway-api.yaml" "https://github.com/kubernetes-sigs/gateway-api/releases/download/$gateway_api_version/standard-install.yaml"
k apply --server-side -f "$work/gateway-api.yaml" > /dev/null

step "install $gw"
"gw_install_$gw"
sed -e "s|ECHO_IMAGE|$echo_image|" -e "s|CURL_IMAGE|$curl_image|" -e "s|FORTIO_IMAGE|$fortio_image|" "$m/base.yaml" | k apply -f - > /dev/null
k apply -f "$work/gateway.yaml"
k apply -f "$m/routes.yaml"
k wait -n shop gateway/edge --for=condition=Programmed --timeout=300s
k -n shop wait deploy/echo --for=condition=Available --timeout=300s
k -n shop wait pod/curl pod/loadgen --for=condition=Ready --timeout=300s
gw_addr=$("gw_addr_$gw")
echo "gateway address: $gw_addr" | tee -a "$out/versions.txt"
wait_code 200 90 warmup -H "Host: $host" "$(url_for /get)" > /dev/null

step "FastWAF chart (Community)"
gt_args=()
if [ "$gateway_tls" = 1 ]; then
  gt_args=(--set tls.gateway.enabled=true --set tls.gateway.mode=helm --set "tls.gateway.clientAuth=$tls_client_auth")
  case "$gw" in
    eg) gt_args+=(--set tls.gateway.envoyGateway.backend=true) ;;
    istio) gt_args+=(--set 'tls.gateway.clientSecretNamespaces={shop}' --set 'tls.gateway.istio.gatewayServiceAccounts[0].name=edge-istio' --set 'tls.gateway.istio.gatewayServiceAccounts[0].namespace=shop' --set 'tls.gateway.istio.gatewayServiceAccounts[1].name=aux-istio' --set 'tls.gateway.istio.gatewayServiceAccounts[1].namespace=shop') ;;
    traefik) gt_args+=(--set 'tls.gateway.clientSecretNamespaces={shop}') ;;
  esac
fi
h install fastwaf "$repo/deploy/helm/fastwaf" -n fastwaf-system --create-namespace \
  -f "$m/fastwaf-values.yaml" --set "image.repository=${FASTWAF_IMAGE%:*}" --set "image.tag=${FASTWAF_IMAGE##*:}" \
  --set-json "networkPolicy.gatewaySelectors=$(gw_selectors_$gw)" \
  ${gt_args[@]+"${gt_args[@]}"} ${FASTWAF_HELM_ARGS:-} --wait --timeout 5m > "$ev/helm-install.txt"
k get pods -n fastwaf-system -o wide | tee "$ev/fastwaf-pods.txt"

latency without-policy

step "FastWafPolicy"
sed -e "s|TARGET_KIND|$policy_target_kind|" -e "s|TARGET_NAME|$policy_target_name|" "$m/policy.yaml" > "$work/policy.yaml"
k apply -f "$work/policy.yaml"
t0=$(date +%s)
${after_policy_hook:-true}
if wait_policy web; then
  record status "policy Accepted and Programmed" "True/True" "True/True after $(( $(date +%s) - t0 ))s" PASS
else
  record status "policy Accepted and Programmed" "True/True" "$(policy_cond web Accepted)/$(policy_cond web fastwaf.franshub.io/Programmed)" FAIL
fi
k get fastwafpolicy -n shop web -o yaml > "$ev/policy-status.yaml"
glue_objects -o yaml > "$ev/glue.yaml"
glue_objects | tee "$ev/glue-list.txt"
sqli_q="$(url_for "$sqli_q_path")"
got=$(wait_code 403 60 propagate -H "Host: $host" -H 'Accept: application/json' "$sqli_q") || true
record propagate "glue reaches the data path" 403 "$got after $(( $(date +%s) - t0 ))s" "$(verdict "$got" 403)"

latency with-policy

fi

step "scenarios"
set +e +o pipefail
st=$(code allow -H "Host: $host" "$(url_for /get?item=book)")
rid=$(hdr allow x-request-id)
backend_rid=$(echo_header allow X-Request-Id)
record allow "clean GET" 200 "$st" "$(verdict "$st" 200)"
if [ -n "$rid" ] && [ "$rid" = "$backend_rid" ]; then rv=PASS; else rv=$allow_rid_expect_verdict; fi
record allow-rid "x-request-id on an allowed response equals the backend's" "$allow_rid_expect" "client ${rid:-none}, backend ${backend_rid:-none}" "$rv"

st=$(code sqli-query -H "Host: $host" -H 'Accept: application/json' "$sqli_q")
block_checks sqli-query "SQLi in the query" sqli-query "$st"

st=$(code sqli-body -H "Host: $host" -H 'Accept: application/json' -H 'Content-Type: application/json' \
  --data '{"comment":"1'"'"' UNION SELECT password FROM users--"}' "$(url_for /comments)")
block_checks sqli-body "SQLi in a JSON body" sqli-body "$st"

st=$(code html-block -H "Host: $host" -H 'Accept: text/html' "$sqli_q")
ct=$(hdr html-block content-type)
record html-block "browser block page (Accept text/html)" "403 text/html" "$st ${ct%%;*}" "$( [ "$st" = 403 ] && [ "${ct%%;*}" = text/html ] && echo PASS || echo FAIL)"

st=$(code client-rid -H "Host: $host" -H 'Accept: application/json' -H 'X-Request-Id: client-chosen-id-0001' "$sqli_q")
brid=$(body_rid client-rid)
record client-rid "client-sent x-request-id is not adopted at the edge" "id != client-chosen-id-0001" "$st, body id ${brid:-none}" "$( [ -n "$brid" ] && [ "$brid" != client-chosen-id-0001 ] && echo PASS || echo "$client_rid_verdict")"

st=$(code openapi-ok -H "Host: $host" -H 'Content-Type: application/json' --data '{"item":"book","qty":2}' "$(url_for /api/orders)")
record openapi-ok "OpenAPI-conforming POST /api/orders" 200 "$st" "$(verdict "$st" 200)"
st=$(code openapi-type -H "Host: $host" -H 'Accept: application/json' -H 'Content-Type: application/json' --data '{"item":"book","qty":"many"}' "$(url_for /api/orders)")
record openapi-type "OpenAPI violation: qty not an integer" 403 "$st" "$(verdict "$st" 403)"
st=$(code openapi-unknown -H "Host: $host" -H 'Accept: application/json' "$(url_for /api/unknown)")
record openapi-unknown "undefined endpoint under /api in enforce-known: signatures only (FW-R13)" 200 "$st" "$(verdict "$st" 200)"
st=$(code openapi-query -H "Host: $host" -H 'Accept: application/json' "$(url_for '/api/orders?limit=abc')")
record openapi-query "OpenAPI violation: limit=abc" 403 "$st" "$(verdict "$st" 403)"

st=$(cbig body-small 60000 "" -H "Host: $host" -H 'Content-Type: text/plain' "$(url_for /upload)")
record body-under "60 KB body (limit 64 KiB)" 200 "$st" "$(verdict "$st" 200)"
st=$(cbig body-over 102400 "" -H "Host: $host" -H 'Accept: application/json' -H 'Content-Type: text/plain' "$(url_for /upload)")
ct=$(hdr body-over content-type)
record body-over "100 KiB body (limit 64 KiB)" "$body_over_expect" "$st ${ct%%;*}" "$(verdict "$st" "$body_over_expect")"
st=$(cbig body-buffer 2097152 "" -H "Host: $host" -H 'Accept: application/json' -H 'Content-Type: text/plain' "$(url_for /upload)")
ct=$(hdr body-buffer content-type)
record body-buffer "2 MiB body (above the gateway buffer)" "$body_buffer_expect" "$st ${ct%%;*}" "$(verdict "$st" "$body_buffer_expect")"
st=$(cbig body-tail-attack 60000 "&comment=1' UNION SELECT password FROM users--" -H "Host: $host" -H 'Accept: application/json' -H 'Content-Type: application/x-www-form-urlencoded' "$(url_for /upload)")
record body-tail-attack "SQLi in the last form field of a 60 KB body" 403 "$st" "$(verdict "$st" 403)"

k exec -n shop curl -- sh -c 'i=0; printf "{\"html\":\""; while [ $i -lt 20 ]; do printf "<p>Some <b>rich</b> text with a <a href=https://example.com/x>link</a>.</p>"; i=$((i+1)); done; printf "\"}"' > "$work/html-body.json"
st=$(k exec -i -n shop curl -- curl -sS -o /dev/null -w '%{http_code}' --max-time 30 -H "Host: $host" -H 'Content-Type: application/json' --data-binary @- "$(url_for /comments)" < "$work/html-body.json")
record body-html-field "benign 1.5 KB HTML string in a JSON field" 200 "$st" "$(verdict "$st" 200)"

ws_check websocket /ws
if grep -q ' 101 ' "$ev/websocket.txt" && grep -q 'hello ws' "$ev/websocket.txt"; then wsv=PASS; else wsv=FAIL; fi
record websocket "WebSocket upgrade and one echoed frame through the WAF (mode override)" "101 + echo" "$(head -1 "$ev/websocket.txt" | tr -d '\r'), echo $(grep -c 'hello ws' "$ev/websocket.txt" || true)" "$wsv"
ws_check websocket-attack "/ws?q=1%27%20UNION%20SELECT%20password%20FROM%20users--"
record websocket-attack "WebSocket handshake carrying SQLi blocked by FastWAF" "403 problem+json" "$(head -1 "$ev/websocket-attack.txt" | tr -d '\r') $(grep -io 'content-type: [a-z/+]*' "$ev/websocket-attack.txt" | head -1)" "$(grep -q ' 403 ' "$ev/websocket-attack.txt" && grep -qi 'problem+json' "$ev/websocket-attack.txt" && echo PASS || echo FAIL)"

client_ip_check
if [ "$gateway_tls" = 1 ]; then
  gateway_tls_checks
fi
rate_limit_check

step "gateway-specific checks ($gw)"
"gw_checks_$gw"

step "unmapped route"
"gw_unmapped_$gw"

step "one of two data-plane replicas killed under light load"
fortio_load kill 20 40s 2 /get &
lp=$!
sleep 10
kill_one_dataplane
wait "$lp" || true
s=$(fortio_summary kill)
total=$(printf '%s' "$s" | cut -f7)
bad=$(printf '%s' "$s" | cut -f8)
record kill-one "20 qps for 40 s, one data-plane container SIGKILLed" "few errors (in-flight only)" "$bad of $total non-200 ($(printf '%s' "$s" | cut -f6))" "$( [ -n "$bad" ] && [ "$bad" -le $(( total / 20 )) ] && echo PASS || echo FAIL)"
k -n fastwaf-system rollout status deploy/fastwaf-dataplane --timeout=180s > /dev/null || true
for i in $(seq 1 60); do [ "$(dp_ready_count)" = 2 ] && break; sleep 2; done

step "policy update under load"
fortio_load update 50 40s 4 /get &
lp=$!
sleep 5
t0=$(date +%s)
k patch fastwafpolicy -n shop web --type merge -p '{"spec":{"defaults":{"staticRules":[{"name":"deny-blocked","action":"Block","comment":"kind matrix update check","match":{"paths":[{"type":"PathPrefix","value":"/blocked"}]}}]}}}' > /dev/null
got=$(wait_code 403 30 update-effective -H "Host: $host" -H 'Accept: application/json' "$(url_for /blocked/x)") || true
dt=$(( $(date +%s) - t0 ))
wait "$lp" || true
s=$(fortio_summary update)
record update "policy update applies (static deny /blocked)" 403 "$got after ${dt}s" "$(verdict "$got" 403)"
record update-drops "no dropped requests during the update (50 qps, 40 s)" "0 non-200" "$(printf '%s' "$s" | cut -f8) of $(printf '%s' "$s" | cut -f7) non-200" "$( [ "$(printf '%s' "$s" | cut -f8)" = 0 ] && echo PASS || echo FAIL)"
wait_policy web || true

step "fail closed: data plane scaled to zero"
k scale deploy -n fastwaf-system fastwaf-dataplane --replicas=0 > /dev/null
k wait pod -n fastwaf-system -l app.kubernetes.io/component=dataplane --for=delete --timeout=120s > /dev/null || true
sleep 5
st=$(code down-clean -H "Host: $host" -H 'Accept: application/json' "$(url_for /get)")
record fail-closed "clean GET with no data plane" 5xx "$st" "$(case "$st" in 5??) echo PASS ;; *) echo FAIL ;; esac)"
st=$(code down-attack -H "Host: $host" -H 'Accept: application/json' "$sqli_q")
record fail-closed-attack "SQLi with no data plane" 5xx "$st" "$(case "$st" in 5??) echo PASS ;; *) echo FAIL ;; esac)"
rid=$(hdr down-clean x-request-id)
brid=$(body_rid down-clean)
record local-5xx-rid "gateway-local 5xx carries the request id (header and body)" "$local_5xx_expect" "header ${rid:-none}, body ${brid:-none}, content-type $(hdr down-clean content-type)" "$( [ -n "$rid" ] && [ "$rid" = "$brid" ] && echo PASS || echo "$local_5xx_verdict")"
k scale deploy -n fastwaf-system fastwaf-dataplane --replicas=2 > /dev/null
k -n fastwaf-system rollout status deploy/fastwaf-dataplane --timeout=180s > /dev/null
got=$(wait_code 403 60 recovered -H "Host: $host" -H 'Accept: application/json' "$sqli_q") || true
record recovered "protection back after scale-up" 403 "$got" "$(verdict "$got" 403)"

step "G2: FastWafPolicyAffected on the Gateway"
g2_check

step "policy delete removes glue"
k delete fastwafpolicy -n shop web > /dev/null
for i in $(seq 1 60); do
  left=$(glue_objects -o name | grep -v 'referencegrant.*manual' || true)
  [ -z "$left" ] && break
  sleep 2
done
glue_objects > "$ev/glue-after-delete.txt"
record delete-glue "glue objects removed after policy delete" none "$(printf '%s' "${left:-none}" | tr '\n' ' ')" "$( [ -z "$left" ] && echo PASS || echo FAIL)"
${before_delete_traffic_hook:-true}
got=$(wait_code 200 30 after-delete -H "Host: $host" "$sqli_q") || true
record delete-traffic "SQLi passes once the policy is gone (no WAF)" 200 "$got" "$(verdict "$got" 200)"
cond=$(k get gateway -n shop edge -o jsonpath='{.status.conditions[?(@.type=="fastwaf.franshub.io/FastWafPolicyAffected")].status}' 2>/dev/null || true)
record delete-affected "FastWafPolicyAffected removed from the Gateway" none "${cond:-none}" "$( [ -z "$cond" ] && echo PASS || echo FAIL)"

${final_hook:-true}

step "done"
fails=$(awk -F'\t' '$5=="FAIL"' "$results" | wc -l | tr -d ' ')
echo "results: $out/results.md ($fails failed)"
