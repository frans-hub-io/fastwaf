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
RUNS=${RUNS:-smoke conformance}
CPK_IMAGE=${CPK_IMAGE:-registry.k8s.io/cloud-provider-kind/cloud-controller-manager:v0.7.0@sha256:59d395103583174dfd5c653e08391d21dc66ea759f70a234e3f0cc87b1adedcd}
CPK=fwgw-cloud-provider-kind
GATEWAY_API_VERSION=v1.7.1
GATEWAY_API_SHA256=cf9ea2a1d53aec68bacc6cc47985cdd8143b6fb217ef6e6944693555acb67f54
GATEWAY_API_FILE=${GATEWAY_API_FILE:-}
NS=fastwaf-system
SMOKE=fwgw-smoke
NOT_CONFORMANT=${NOT_CONFORMANT-"
  GatewaySecretReferenceGrantAllInNamespace
  GatewaySecretReferenceGrantSpecific
  UDPRoute
  UDPRouteMultipleRoutesAttachment
  UDPRouteParentRefAttachAllListeners
  UDPRouteParentRefPortAndSectionName
  UDPRouteReferenceGrant
  UDPRouteWeightedRouting
"}
WAITS_FOR_ALL_GATEWAYS=GatewayObservedGenerationBump

mkdir -p "$OUT"
work=$(mktemp -d)
results=$OUT/results.tsv
: > "$results"

if [ -n "$LOCK" ]; then
  exec 9>"$LOCK"
  flock 9
fi

cleanup() {
  if [ -s "$work/kubeconfig" ]; then
    mkdir -p "$OUT/logs"
    "$KUBECTL" -n "$NS" logs -l app.kubernetes.io/component=controller --tail=-1 --prefix > "$OUT/logs/controller.log" 2>&1 || true
    "$KUBECTL" -n "$NS" logs -l app.kubernetes.io/component=gateway-proxy --tail=2000 --prefix > "$OUT/logs/proxies.log" 2>&1 || true
    "$KUBECTL" get pods -A -o wide > "$OUT/logs/pods.txt" 2>&1 || true
    "$KUBECTL" get events -A --sort-by=.lastTimestamp > "$OUT/logs/events.txt" 2>&1 || true
    "$KUBECTL" get gateways,httproutes,grpcroutes,fastwafpolicies -A -o yaml > "$OUT/logs/objects.yaml" 2>&1 || true
  fi
  if [ "${KEEP_CLUSTER:-0}" != 1 ]; then
    "$DOCKER" rm -f "$CPK" > /dev/null 2>&1 || true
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
"$KIND" get kubeconfig --internal --name "$CLUSTER" > "$work/kubeconfig.internal"
if [ "${KIND_EXTERNAL_KUBECONFIG:-0}" = 1 ]; then
  "$KIND" get kubeconfig --name "$CLUSTER" > "$work/kubeconfig"
else
  cp "$work/kubeconfig.internal" "$work/kubeconfig"
fi
"$DOCKER" rm -f "$CPK" > /dev/null 2>&1 || true
"$DOCKER" run -d --name "$CPK" --network kind -v /var/run/docker.sock:/var/run/docker.sock "$CPK_IMAGE" > /dev/null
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
nslist=$(IFS=,; echo "${gw_namespaces[*]}")
"$HELM" upgrade --install fastwaf "$chart" --namespace "$NS" --timeout 5m \
  --set dataplane.enabled=false \
  --set gateway.enabled=true --set "gateway.namespaces={$nslist}" \
  --set "gateway.tenancy.namespaces={$nslist}" --set gateway.tenancy.maxGatewaysPerNamespace=64 \
  --set gateway.tenancy.allowUnmanagedEndpoints=true \
  --set image.repository="$repository" --set image.tag="$tag" --set image.pullPolicy=Never \
  --set gateway.proxy.replicas=1 --set gateway.proxy.serviceType=LoadBalancer \
  --set gateway.proxy.resources.requests.cpu=20m > /dev/null
if timeout 300 "$KUBECTL" -n "$NS" rollout status deployment/fastwaf-controller > /dev/null; then
  row "controller rollout (2 replicas)" ready ready PASS
else
  row "controller rollout (2 replicas)" "not ready" ready FAIL
fi
holder=""
for _ in $(seq 1 30); do
  holder=$(jp lease -n "$NS" fastwaf-controller -o 'jsonpath={.spec.holderIdentity}')
  [ -n "$holder" ] && break
  sleep 2
done
[ -n "$holder" ] && row "leader lease held" yes yes PASS || row "leader lease held" no yes FAIL

check "GatewayClass Accepted" "$(wait_for class True 60 cond gatewayclass "" fastwaf Accepted status)" True
check "GatewayClass SupportedVersion" "$(cond gatewayclass "" fastwaf SupportedVersion status)" True
features=$(jp gatewayclass fastwaf -o 'jsonpath={.status.supportedFeatures[*].name}')
for f in GRPCRoute HTTPRoute TCPRoute TLSRoute UDPRoute; do
  check "GatewayClass supports $f" "$(echo "$features" | tr ' ' '\n' | grep -cx "$f" || true)" 1
done

if [[ " $RUNS " == *" smoke "* ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=mqtt.example.com" \
    -addext "subjectAltName=DNS:mqtt.example.com" -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
  "$KUBECTL" -n "$SMOKE" create secret tls broker-cert --cert "$work/tls.crt" --key "$work/tls.key" > /dev/null
  "$KUBECTL" apply -f "$here/manifests/smoke.yaml" > /dev/null
  g=(gateway -n "$SMOKE" smoke)
  check "smoke Gateway Accepted" "$(wait_for gw True 60 cond gateway "$SMOKE" smoke Accepted status)" True
  check "smoke Gateway Accepted reason (bad-cert listener)" "$(cond gateway "$SMOKE" smoke Accepted reason)" Accepted
  check "listener http Accepted" "$(lcond "$SMOKE" smoke http Accepted status)" True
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
  check "Service ports" "$(jp service -n "$NS" "$name" -o 'jsonpath={.spec.ports[*].name}')" "tcp-80 tcp-1883 udp-5683 tcp-8883 tcp-8884 tcp-9443"
  check "status.addresses" "$(wait_for addr IPAddress 60 jp "${g[@]}" -o 'jsonpath={.status.addresses[0].type}')" IPAddress
  check "Gateway Programmed" "$(wait_for p True 60 cond gateway "$SMOKE" smoke Programmed status)" True
  check "HTTPRoute web ResolvedRefs" "$(wait_for r True 30 rcond httproute "$SMOKE" web ResolvedRefs status)" True
  "$KUBECTL" -n "$SMOKE" rollout status deployment/web --timeout=180s > /dev/null || true
  "$KUBECTL" -n "$SMOKE" wait --for=condition=Ready pod/curl --timeout=180s > /dev/null || true
  http() { "$KUBECTL" -n "$SMOKE" exec curl -- curl -s -o /dev/null -m 10 -w '%{http_code}' -H 'Host: www.example.com' "http://$name.$NS.svc$1" 2>/dev/null || true; }
  attack="?id=1%27%20OR%20%271%27%3D%271"
  check "HTTP request" "$(wait_for h 200 30 http /orders)" 200
  check "HTTP request to a headless Service" "$(wait_for h 200 30 http /headless)" 200
  check "SQL injection with the policy" "$(wait_for h 403 60 http "/orders$attack")" 403
  check "FastWafPolicy Programmed" "$(wait_for pol True 30 jp fastwafpolicy -n "$SMOKE" web -o 'jsonpath={.status.ancestors[0].conditions[?(@.type=="fastwaf.franshub.io/Programmed")].status}')" True
  "$KUBECTL" -n "$SMOKE" get fastwafpolicy web -o yaml > "$OUT/smoke-policy.yaml"
  check "observedGeneration current" "$(cond gateway "$SMOKE" smoke Accepted observedGeneration)" "$(jp "${g[@]}" -o 'jsonpath={.metadata.generation}')"
  "$KUBECTL" -n "$SMOKE" get gateway smoke -o yaml > "$OUT/smoke-gateway.yaml"
  for r in tcproute/mqtt tcproute/missing-backend tlsroute/mqtt-tls tlsroute/wrong-host udproute/coap; do
    "$KUBECTL" -n "$SMOKE" get "$r" -o jsonpath='{.status}' > "$OUT/smoke-$(echo "$r" | tr / -).json"
    echo >> "$OUT/smoke-$(echo "$r" | tr / -).json"
  done
  "$KUBECTL" -n "$NS" get deployment,service,networkpolicy -l app.kubernetes.io/managed-by=fastwaf-gateway -o yaml > "$OUT/smoke-provisioned.yaml"
  "$KUBECTL" -n "$NS" logs -l app.kubernetes.io/component=controller --tail=-1 --prefix > "$work/controller.log" 2>&1 || true
  check "controller logs without key material" "$(grep -c 'PRIVATE KEY' "$work/controller.log" || true)" 0
  "$KUBECTL" -n "$SMOKE" delete gateway smoke --wait=true > /dev/null
  gone=$(wait_for gc "" 30 jp deployments,services,networkpolicies -n "$NS" -l app.kubernetes.io/managed-by=fastwaf-gateway -o name)
  check "objects of a deleted Gateway removed" "$(printf '%s' "$gone" | grep -c . || true)" 0
  check "route status of a deleted Gateway removed" "$(wait_for rs "" 15 jp tcproute -n "$SMOKE" mqtt -o 'jsonpath={.status.parents[*].controllerName}')" ""
  "$KUBECTL" delete namespace "$SMOKE" --wait=false > /dev/null
fi

if [[ " $RUNS " == *" conformance "* ]]; then
  conformance() {
    local out=$1 cname=fwgw-conformance
    shift
    "$DOCKER" rm -f "$cname" > /dev/null 2>&1 || true
    "$DOCKER" create --name "$cname" --network kind -v "$GO_CACHE_VOLUME:/go" -w /src \
      -e KUBECONFIG=/src/kubeconfig -e GOFLAGS=-mod=mod "$GO_IMAGE" \
      sh -c "mkdir -p /out && go test sigs.k8s.io/gateway-api/conformance -run '^TestConformance\$' -count=1 -v -timeout 80m -args --gateway-class=fastwaf --conformance-profiles=GATEWAY-HTTP,GATEWAY-GRPC,GATEWAY-TLS,GATEWAY-TCP,GATEWAY-UDP --report-output=/out/report.yaml --organization=FransHub --project=fastwaf-gateway --url=https://github.com/frans-hub-io/fastwaf --version=${CONFORMANCE_VERSION:-dev} --contact=https://github.com/frans-hub-io/fastwaf/issues --cleanup-base-resources=false ${CONFORMANCE_ARGS:-} $*" > /dev/null
    "$DOCKER" cp "$here/conformance/." "$cname:/src" > /dev/null
    "$DOCKER" cp "$work/kubeconfig.internal" "$cname:/src/kubeconfig" > /dev/null
    timeout 5400 "$DOCKER" start -a "$cname" > "$OUT/$out.log" 2>&1 || true
    "$DOCKER" cp "$cname:/out/report.yaml" "$OUT/$out-report.yaml" > /dev/null 2>&1 || true
    "$DOCKER" rm -f "$cname" > /dev/null
    grep -E '^ *--- (PASS|FAIL|SKIP)' "$OUT/$out.log" > "$OUT/$out-tests.txt" || true
  }
  conformance conformance
  mv "$OUT/conformance-report.yaml" "$OUT/report.yaml" 2> /dev/null || true
  row "conformance tests passed" "$(grep -cE '^    --- PASS' "$OUT/conformance-tests.txt" || true)" "recorded" INFO
  failed=$(sed -nE 's/^    --- FAIL: TestConformance\/([^ ]+).*/\1/p' "$OUT/conformance-tests.txt" | sort | tr '\n' ' ' | sed 's/ $//')
  if [[ " $failed " == *" $WAITS_FOR_ALL_GATEWAYS "* ]]; then
    row "$WAITS_FOR_ALL_GATEWAYS next to other tests" "failed" "repeated alone" INFO
    conformance conformance-alone "--run-test=$WAITS_FOR_ALL_GATEWAYS"
    if grep -q "^    --- PASS: TestConformance/$WAITS_FOR_ALL_GATEWAYS " "$OUT/conformance-alone-tests.txt"; then
      row "$WAITS_FOR_ALL_GATEWAYS alone" "passed" "passed" PASS
      failed=$(tr ' ' '\n' <<< "$failed" | sed "/^$WAITS_FOR_ALL_GATEWAYS\$/d" | tr '\n' ' ' | sed 's/ $//')
    fi
  fi
  check "conformance tests failed" "$failed" "$(tr -s ' \n' '\n' <<< "$NOT_CONFORMANT" | sed '/^$/d' | sort | tr '\n' ' ' | sed 's/ $//')"
  check "conformance suite finished" "$(grep -c '^--- \(PASS\|FAIL\): TestConformance ' "$OUT/conformance.log" || true)" 1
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
exit "$((fails > 0))"
