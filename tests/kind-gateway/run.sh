#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
chart=$repo/deploy/helm/fastwaf

KIND=${KIND:-kind}
KUBECTL=${KUBECTL:-kubectl}
HELM=${HELM:-helm}
DOCKER=${DOCKER:-docker}
CLUSTER=${CLUSTER:-fastwaf-gw-c}
IMAGE=${FASTWAF_IMAGE:?set FASTWAF_IMAGE to a locally built fastwaf image (repository:tag)}
GO_IMAGE=${GO_IMAGE:-golang:1.27-bookworm}
GO_CACHE_VOLUME=${GO_CACHE_VOLUME:-fastwaf-gw-c-gocache}
LOCK=${KIND_LOCK:-}
OUT=${OUT_DIR:-$here/results}
RUNS=${RUNS:-smoke a b}
GATEWAY_API_VERSION=v1.7.1
GATEWAY_API_SHA256=cf9ea2a1d53aec68bacc6cc47985cdd8143b6fb217ef6e6944693555acb67f54
GATEWAY_API_FILE=${GATEWAY_API_FILE:-}
NS=fastwaf-system
SMOKE=fwgw-smoke

mkdir -p "$OUT"
work=$(mktemp -d)
results=$OUT/results.tsv
: > "$results"

if [ -n "$LOCK" ]; then
  exec 9>"$LOCK"
  flock 9
fi

cleanup() {
  if [ "${KEEP_CLUSTER:-0}" != 1 ]; then
    "$KIND" delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

row() { printf '%s\t%s\t%s\t%s\n' "$1" "${2:-<empty>}" "${3:-<empty>}" "$4" >> "$results"; echo "$4 $1: $2"; }
check() {
  local name=$1 got=$2 want=$3
  if [ "$got" = "$want" ]; then row "$name" "$got" "$want" PASS; else row "$name" "$got" "$want" FAIL; fi
}
jp() { "$KUBECTL" get "$@" 2>/dev/null || true; }
cond() { jp "$1" -n "$2" "$3" -o "jsonpath={.status.conditions[?(@.type==\"$4\")].$5}"; }
lcond() { jp gateway -n "$1" "$2" -o "jsonpath={.status.listeners[?(@.name==\"$3\")].conditions[?(@.type==\"$4\")].$5}"; }
rcond() { jp "$1" -n "$2" "$3" -o "jsonpath={.status.parents[0].conditions[?(@.type==\"$4\")].$5}"; }
wait_for() {
  local want=$2 tries=$3 got=""
  shift 3
  for _ in $(seq 1 "$tries"); do
    got=$("$@")
    [ "$got" = "$want" ] && break
    sleep 2
  done
  echo "$got"
}

if "$KIND" get clusters 2>/dev/null | grep -qx "$CLUSTER"; then "$KIND" delete cluster --name "$CLUSTER"; fi
timeout 600 "$KIND" create cluster --name "$CLUSTER" --wait 180s
"$KIND" get kubeconfig --internal --name "$CLUSTER" > "$work/kubeconfig"
export KUBECONFIG=$work/kubeconfig
"$KUBECTL" version -o json | sed -n 's/.*"gitVersion": "\(.*\)".*/server \1/p' | tail -1 | tee "$OUT/cluster.txt"

if [ -z "$GATEWAY_API_FILE" ]; then
  GATEWAY_API_FILE=$work/standard-install.yaml
  curl -fsSL -o "$GATEWAY_API_FILE" "https://github.com/kubernetes-sigs/gateway-api/releases/download/$GATEWAY_API_VERSION/standard-install.yaml"
fi
echo "$GATEWAY_API_SHA256  $GATEWAY_API_FILE" | sha256sum -c - >/dev/null
timeout 300 "$KUBECTL" apply --server-side -f "$GATEWAY_API_FILE" > /dev/null
"$KUBECTL" wait --for condition=Established --timeout 120s crd/gateways.gateway.networking.k8s.io crd/tlsroutes.gateway.networking.k8s.io crd/tcproutes.gateway.networking.k8s.io crd/udproutes.gateway.networking.k8s.io > /dev/null

timeout 600 "$KIND" load docker-image "$IMAGE" --name "$CLUSTER" > /dev/null
repository=${IMAGE%:*}
tag=${IMAGE##*:}

gw_namespaces=(gateway-conformance-infra gateway-conformance-app-backend gateway-conformance-web-backend "$SMOKE")
for n in "$NS" "${gw_namespaces[@]}"; do "$KUBECTL" create namespace "$n" --dry-run=client -o yaml | "$KUBECTL" apply -f - > /dev/null; done
only=()
for t in "$chart"/templates/gateway-*.yaml; do
  case "$(basename "$t")" in
    gateway-backend.yaml|gateway-monitoring.yaml) ;;
    *) only+=(--show-only "templates/$(basename "$t")") ;;
  esac
done
nslist=$(IFS=,; echo "${gw_namespaces[*]}")
"$HELM" template fastwaf "$chart" --namespace "$NS" \
  --set gateway.enabled=true --set "gateway.namespaces={$nslist}" \
  --set "gateway.tenancy.namespaces={$nslist}" --set gateway.tenancy.maxGatewaysPerNamespace=64 \
  --set image.repository="$repository" --set image.tag="$tag" --set image.pullPolicy=Never \
  --set gateway.proxy.replicas=1 --set gateway.proxy.serviceType=ClusterIP \
  --set-json 'networkPolicy.gatewaySelectors=[{"podSelector":{"matchLabels":{"app":"none"}}}]' \
  "${only[@]}" > "$work/gateway.yaml"
"$KUBECTL" apply --server-side -f "$work/gateway.yaml" > /dev/null
if timeout 300 "$KUBECTL" -n "$NS" rollout status deployment/fastwaf-gateway-controller > /dev/null; then
  row "controller rollout (2 replicas)" ready ready PASS
else
  row "controller rollout (2 replicas)" "not ready" ready FAIL
fi
holder=""
for _ in $(seq 1 30); do
  holder=$(jp lease -n "$NS" fastwaf-gateway-controller -o 'jsonpath={.spec.holderIdentity}')
  [ -n "$holder" ] && break
  sleep 2
done
[ -n "$holder" ] && row "leader lease held" yes yes PASS || row "leader lease held" no yes FAIL

check "GatewayClass Accepted" "$(wait_for class True 60 cond gatewayclass "" fastwaf Accepted status)" True
check "GatewayClass SupportedVersion" "$(cond gatewayclass "" fastwaf SupportedVersion status)" True
check "GatewayClass supportedFeatures" "$(jp gatewayclass fastwaf -o 'jsonpath={.status.supportedFeatures[*].name}')" "Gateway ReferenceGrant TCPRoute TLSRoute TLSRouteModeMixed TLSRouteModeTerminate UDPRoute"

if [[ " $RUNS " == *" smoke "* ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=mqtt.example.com" \
    -addext "subjectAltName=DNS:mqtt.example.com" -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
  "$KUBECTL" -n "$SMOKE" create secret tls broker-cert --cert "$work/tls.crt" --key "$work/tls.key" > /dev/null
  "$KUBECTL" apply -f "$here/manifests/smoke.yaml" > /dev/null
  g=(gateway -n "$SMOKE" smoke)
  check "smoke Gateway Accepted" "$(wait_for gw True 60 cond gateway "$SMOKE" smoke Accepted status)" True
  check "smoke Gateway Accepted reason (HTTP listener present)" "$(cond gateway "$SMOKE" smoke Accepted reason)" ListenersNotValid
  check "listener http Accepted reason" "$(lcond "$SMOKE" smoke http Accepted reason)" UnsupportedProtocol
  check "listener mqtt-tls ResolvedRefs" "$(lcond "$SMOKE" smoke mqtt-tls ResolvedRefs status)" True
  check "listener bad-cert ResolvedRefs reason" "$(lcond "$SMOKE" smoke bad-cert ResolvedRefs reason)" InvalidCertificateRef
  check "listener mqtt attachedRoutes" "$(wait_for att 2 30 jp "${g[@]}" -o 'jsonpath={.status.listeners[?(@.name=="mqtt")].attachedRoutes}')" 2
  check "listener coap supportedKinds" "$(jp "${g[@]}" -o 'jsonpath={.status.listeners[?(@.name=="coap")].supportedKinds[*].kind}')" UDPRoute
  check "TCPRoute mqtt Accepted" "$(wait_for r True 30 rcond tcproute "$SMOKE" mqtt Accepted status)" True
  check "TCPRoute mqtt ResolvedRefs" "$(rcond tcproute "$SMOKE" mqtt ResolvedRefs status)" True
  check "TCPRoute missing-backend ResolvedRefs reason" "$(rcond tcproute "$SMOKE" missing-backend ResolvedRefs reason)" BackendNotFound
  check "TLSRoute mqtt-tls Accepted" "$(rcond tlsroute "$SMOKE" mqtt-tls Accepted status)" True
  check "TLSRoute wrong-host Accepted reason" "$(rcond tlsroute "$SMOKE" wrong-host Accepted reason)" NoMatchingListenerHostname
  check "UDPRoute coap Accepted" "$(rcond udproute "$SMOKE" coap Accepted status)" True
  name=$(jp deployments -n "$NS" -l app.kubernetes.io/managed-by=fastwaf-gateway -o 'jsonpath={.items[*].metadata.name}')
  check "provisioned Deployment" "$(echo "$name" | grep -cE '^fwgw-[0-9a-f]{58}$' || true)" 1
  for kind in service networkpolicy; do
    check "provisioned $kind" "$(jp "$kind" -n "$NS" "$name" -o 'jsonpath={.metadata.name}')" "$name"
  done
  check "provisioned PDB (1 replica: none)" "$(jp pdb -n "$NS" "$name" -o name | wc -l | tr -d ' ')" 0
  check "proxy pod token automount" "$(jp deployment -n "$NS" "$name" -o 'jsonpath={.spec.template.spec.automountServiceAccountToken}')" false
  check "proxy terminationGracePeriodSeconds" "$(jp deployment -n "$NS" "$name" -o 'jsonpath={.spec.template.spec.terminationGracePeriodSeconds}')" 50
  check "proxy readOnlyRootFilesystem" "$(jp deployment -n "$NS" "$name" -o 'jsonpath={.spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem}')" true
  check "Service ports" "$(jp service -n "$NS" "$name" -o 'jsonpath={.spec.ports[*].name}')" "tcp-1883 udp-5683 tcp-8883 tcp-9443"
  check "NetworkPolicy egress namespaces" "$(jp networkpolicy -n "$NS" "$name" -o 'jsonpath={.spec.egress[*].to[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name}')" "$SMOKE $SMOKE"
  check "status.addresses (ClusterIP)" "$(wait_for addr IPAddress 30 jp "${g[@]}" -o 'jsonpath={.status.addresses[0].type}')" IPAddress
  check "Gateway Programmed reason (status-only build: proxy not Ready)" "$(wait_for p Pending 30 cond gateway "$SMOKE" smoke Programmed reason)" Pending
  check "observedGeneration current" "$(cond gateway "$SMOKE" smoke Accepted observedGeneration)" "$(jp "${g[@]}" -o 'jsonpath={.metadata.generation}')"
  "$KUBECTL" -n "$SMOKE" get gateway smoke -o yaml > "$OUT/smoke-gateway.yaml"
  for r in tcproute/mqtt tcproute/missing-backend tlsroute/mqtt-tls tlsroute/wrong-host udproute/coap; do
    "$KUBECTL" -n "$SMOKE" get "$r" -o jsonpath='{.status}' > "$OUT/smoke-$(echo "$r" | tr / -).json"
    echo >> "$OUT/smoke-$(echo "$r" | tr / -).json"
  done
  "$KUBECTL" -n "$NS" get deployment,service,networkpolicy -l app.kubernetes.io/managed-by=fastwaf-gateway -o yaml > "$OUT/smoke-provisioned.yaml"
  "$KUBECTL" -n "$NS" logs -l app.kubernetes.io/component=gateway-controller --tail=-1 --prefix > "$work/controller.log" 2>&1 || true
  check "controller logs without key material" "$(grep -c 'PRIVATE KEY' "$work/controller.log" || true)" 0
  "$KUBECTL" -n "$SMOKE" delete gateway smoke --wait=true > /dev/null
  gone=$(wait_for gc "" 30 jp deployments,services,networkpolicies -n "$NS" -l app.kubernetes.io/managed-by=fastwaf-gateway -o name)
  check "objects of a deleted Gateway removed" "$(printf '%s' "$gone" | grep -c . || true)" 0
  check "route status of a deleted Gateway removed" "$(wait_for rs "" 15 jp tcproute -n "$SMOKE" mqtt -o 'jsonpath={.status.parents[*].controllerName}')" ""
  "$KUBECTL" delete namespace "$SMOKE" --wait=false > /dev/null
fi

conformance() {
  local run=$1 pkg=$2 testname=$3 cname="fwgw-conformance-$1"
  shift 3
  "$DOCKER" rm -f "$cname" > /dev/null 2>&1 || true
  "$DOCKER" create --name "$cname" --network kind -v "$GO_CACHE_VOLUME:/go" -w /src \
    -e KUBECONFIG=/src/kubeconfig -e GOFLAGS=-mod=mod "$GO_IMAGE" \
    sh -c "mkdir -p /out && go test $pkg -run '^$testname\$' -count=1 -v -timeout 40m -args --gateway-class=fastwaf --conformance-profiles=GATEWAY-TLS,GATEWAY-TCP,GATEWAY-UDP --report-output=/out/report-$run.yaml --organization=FransHub --project=fastwaf-gateway --url=https://github.com/frans-hub-io/fastwaf --version=spike-1 --contact=https://github.com/frans-hub-io/fastwaf/issues --cleanup-base-resources=false $*" > /dev/null
  "$DOCKER" cp "$here/conformance/." "$cname:/src" > /dev/null 2>&1
  "$DOCKER" cp "$work/kubeconfig" "$cname:/src/kubeconfig" > /dev/null 2>&1
  local rc=0
  timeout 3000 "$DOCKER" start -a "$cname" > "$OUT/conformance-$run.log" 2>&1 || rc=$?
  "$DOCKER" cp "$cname:/out/report-$run.yaml" "$OUT/report-$run.yaml" > /dev/null 2>&1 || true
  "$DOCKER" rm -f "$cname" > /dev/null
  echo "$rc"
}

summarise() {
  local run=$1 log=$OUT/conformance-$1.log
  {
    echo "exit: $2"
    grep -E 'Test Setup:|not Accepted yet|not Programmed yet|NamespacesMustBeReady|timed out|context deadline|^(--- |=== RUN|ok |FAIL|PASS)' "$log" \
      | sed -E 's/[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z: //' | sort | uniq -c | sort -rn | head -40 || true
  } > "$OUT/conformance-$run-summary.txt"
  "$KUBECTL" get gateways -n gateway-conformance-infra -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status.conditions[?(@.type=="Accepted")].status}{"/"}{.status.conditions[?(@.type=="Accepted")].reason}{"\t"}{.status.conditions[?(@.type=="Programmed")].status}{"/"}{.status.conditions[?(@.type=="Programmed")].reason}{"\n"}{end}' > "$OUT/conformance-$run-gateways.tsv" 2>/dev/null || true
}

if [[ " $RUNS " == *" a "* ]]; then
  rc=$(conformance a sigs.k8s.io/gateway-api/conformance TestConformance)
  summarise a "$rc"
  stalled=no
  grep -q 'Gateway not Accepted yet' "$OUT/conformance-a.log" && stalled=yes
  row "run A (unmodified suite): stalls in Setup" "$stalled (exit $rc)" "yes (expected)" "$([ "$stalled" = yes ] && echo PASS || echo FAIL)"
  while IFS=$'\t' read -r gname acc prog; do
    row "run A base Gateway $gname Accepted/Programmed" "$acc $prog" "False/ListenersNotValid (HTTP and HTTPS only)" INFO
  done < "$OUT/conformance-a-gateways.tsv"
fi

if [[ " $RUNS " == *" b "* ]]; then
  rc=$(conformance b . TestRunB)
  summarise b "$rc"
  row "run B dry (status-only build, modified base, skip list)" "exit $rc" "recorded, not gated before track B's proxy" INFO
  while IFS=$'\t' read -r gname acc prog; do
    row "run B base Gateway $gname Accepted/Programmed" "$acc $prog" "True, then Programmed once a proxy is Ready" INFO
  done < "$OUT/conformance-b-gateways.tsv"
fi

{
  echo "# Gateway controller kind run ($CLUSTER)"
  echo
  echo "Image: \`$IMAGE\`. Gateway API $GATEWAY_API_VERSION standard CRDs. $(cat "$OUT/cluster.txt")."
  echo
  echo "| Check | Measured | Threshold | Result |"
  echo "|---|---|---|---|"
  while IFS=$'\t' read -r name got want res; do
    echo "| $name | \`$got\` | \`$want\` | $res |"
  done < "$results"
} > "$OUT/results.md"
fails=$(grep -c $'\tFAIL$' "$results" || true)
echo "results: $OUT/results.md ($fails failed)"
[ "$fails" = 0 ]
