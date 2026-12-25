#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"

IMAGE=${FASTWAF_IMAGE:?set FASTWAF_IMAGE}
BROKER_IMAGE=${BROKER_IMAGE:-eclipse-mosquitto:2.1.0-alpine@sha256:b4b46a35b99c198070cf2d2724909c7a2aa583236316a3e1680353164a843040}
HARNESS_IMAGE=${HARNESS_IMAGE:-python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e}
BENCH_IMAGE=${BENCH_IMAGE:-emqx/emqtt-bench:0.4.25@sha256:82934010295ec2a1662c8ea2fb7be92b58ad259ef5c7aa5a9176f926300a2d0e}
CPK_IMAGE=${CPK_IMAGE:-registry.k8s.io/cloud-provider-kind/cloud-controller-manager:v0.7.0@sha256:59d395103583174dfd5c653e08391d21dc66ea759f70a234e3f0cc87b1adedcd}
PAHO_WHEEL=${PAHO_WHEEL:-}
PAHO_SHA256=6db9ba9b34ed5bc6b6e3812718c7e06e2fd7444540df2455d2c51bd58808feee
SERVICE_TYPE=${SERVICE_TYPE:-LoadBalancer}
PROXY_REPLICAS=${PROXY_REPLICAS:-2}
CONTROLLER_REPLICAS=${CONTROLLER_REPLICAS:-2}
GATEWAY_API_VERSION=v1.7.1
GATEWAY_API_SHA256=cf9ea2a1d53aec68bacc6cc47985cdd8143b6fb217ef6e6944693555acb67f54

[ -z "$PAHO_WHEEL" ] || echo "$PAHO_SHA256  $PAHO_WHEEL" | sha256sum -c - > /dev/null
if [ "$CLUSTER_MODE" = kind ]; then
if "$KIND" get clusters 2>/dev/null | grep -qx "$CLUSTER"; then "$KIND" delete cluster --name "$CLUSTER"; fi
timeout 600 "$KIND" create cluster --name "$CLUSTER" --wait 180s
"$KIND" get kubeconfig --internal --name "$CLUSTER" > "$KUBECONFIG"
k version -o json | sed -n 's/.*"gitVersion": "\(.*\)".*/\1/p' | tail -1 > "$WORK/server-version"

if [ "$SERVICE_TYPE" = LoadBalancer ]; then
  "$DOCKER" rm -f fwgw-cloud-provider-kind > /dev/null 2>&1 || true
  "$DOCKER" run -d --name fwgw-cloud-provider-kind --network kind -v /var/run/docker.sock:/var/run/docker.sock "$CPK_IMAGE" > /dev/null
fi

f=$WORK/standard-install.yaml
[ -s "$f" ] || curl -fsSL -o "$f" "https://github.com/kubernetes-sigs/gateway-api/releases/download/$GATEWAY_API_VERSION/standard-install.yaml"
echo "$GATEWAY_API_SHA256  $f" | sha256sum -c - > /dev/null
timeout 300 "$KUBECTL" apply --server-side -f "$f" > /dev/null
k wait --for condition=Established --timeout 120s crd/gateways.gateway.networking.k8s.io crd/tlsroutes.gateway.networking.k8s.io crd/tcproutes.gateway.networking.k8s.io crd/udproutes.gateway.networking.k8s.io > /dev/null

for i in "$IMAGE" "$BROKER_IMAGE" "$HARNESS_IMAGE" "$BENCH_IMAGE"; do
  "$DOCKER" image inspect "$i" > /dev/null 2>&1 || "$DOCKER" pull -q "$i" > /dev/null
done
"$DOCKER" tag "$BROKER_IMAGE" fwgw-gates/broker:pinned
"$DOCKER" tag "$HARNESS_IMAGE" fwgw-gates/harness:pinned
"$DOCKER" tag "$BENCH_IMAGE" fwgw-gates/bench:pinned
timeout 900 "$KIND" load docker-image "$IMAGE" fwgw-gates/broker:pinned fwgw-gates/harness:pinned fwgw-gates/bench:pinned --name "$CLUSTER" > /dev/null
BROKER_REF=fwgw-gates/broker:pinned
HARNESS_REF=fwgw-gates/harness:pinned
IMAGE_PULL_POLICY=Never
gw_namespaces=(gateway-conformance-infra gateway-conformance-app-backend gateway-conformance-web-backend "$GNS")
for n in "$NS" "${gw_namespaces[@]}"; do k create namespace "$n" --dry-run=client -o yaml | k apply -f - > /dev/null; done
else
BROKER_REF=$BROKER_IMAGE
HARNESS_REF=$HARNESS_IMAGE
IMAGE_PULL_POLICY=${IMAGE_PULL_POLICY:-IfNotPresent}
gw_namespaces=("$GNS")
for n in "$NS" "$GNS"; do k get namespace "$n" > /dev/null || { echo "namespace $n must exist for CLUSTER_MODE=$CLUSTER_MODE" >&2; exit 1; }; done
k version -o json | sed -n 's/.*"gitVersion": "\(.*\)".*/\1/p' | tail -1 > "$WORK/server-version"
fi
export IMAGE_PULL_POLICY

affinity() { printf '{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"In","values":["%s"]}]}]}}}' "$1"; }
placement=()
[ -z "${PROXY_NODE:-}" ] || placement+=(--set-json "gateway.proxy.affinity=$(affinity "$PROXY_NODE")")
[ -z "${LOAD_NODE:-}" ] || placement+=(--set-json "gateway.controller.affinity=$(affinity "$LOAD_NODE")")
[ -z "${PULL_SECRET:-}" ] || placement+=(--set-json "imagePullSecrets=[{\"name\":\"$PULL_SECRET\"}]")
chart=$REPO/deploy/helm/fastwaf
only=()
for t in "$chart"/templates/gateway-*.yaml; do
  case "$(basename "$t")" in
    gateway-backend.yaml|gateway-monitoring.yaml) ;;
    *) only+=(--show-only "templates/$(basename "$t")") ;;
  esac
done
nslist=$(IFS=,; echo "${gw_namespaces[*]}")
for n in "${gw_namespaces[@]}"; do k label namespace "$n" "fastwaf.franshub.io/gateway-class=$CLASS" --overwrite > /dev/null; done
listed=()
for n in "${gw_namespaces[@]}"; do [ "$n" = "$GNS" ] || listed+=("$n"); done
tenancy=(--set gateway.tenancy.maxGatewaysPerNamespace=64)
[ "${#listed[@]}" = 0 ] || tenancy+=(--set "gateway.tenancy.namespaces={$(IFS=,; echo "${listed[*]}")}")
read -ra chart_extra <<< "${CHART_EXTRA_ARGS:-}"
"$HELM" template fastwaf "$chart" --namespace "$NS" \
  --set gateway.enabled=true --set "gateway.namespaces={$nslist}" \
  "${tenancy[@]}" \
  --set image.repository="${IMAGE%:*}" --set image.tag="${IMAGE##*:}" --set image.pullPolicy="$IMAGE_PULL_POLICY" \
  --set gateway.className="$CLASS" --set gateway.controller.replicas="$CONTROLLER_REPLICAS" \
  --set gateway.proxy.replicas="$PROXY_REPLICAS" --set gateway.proxy.serviceType="$SERVICE_TYPE" \
  --set-json "gateway.networkPolicy.monitoringSelectors=[{\"namespaceSelector\":{\"matchLabels\":{\"kubernetes.io/metadata.name\":\"$GNS\"}},\"podSelector\":{\"matchLabels\":{\"app\":\"harness\"}}}]" \
  --set-json 'networkPolicy.gatewaySelectors=[{"podSelector":{"matchLabels":{"app":"none"}}}]' \
  "${placement[@]}" "${chart_extra[@]}" "${only[@]}" > "$WORK/gateway.yaml"
k apply --server-side -f "$WORK/gateway.yaml" > /dev/null
timeout 300 "$KUBECTL" -n "$NS" rollout status deployment/fastwaf-gateway-controller > /dev/null

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=mqtt.example.com" \
  -addext "subjectAltName=DNS:mqtt.example.com" -keyout "$WORK/tls.key" -out "$WORK/tls.crt" 2>/dev/null
k -n "$GNS" create secret tls gates-cert --cert "$WORK/tls.crt" --key "$WORK/tls.key" --dry-run=client -o yaml | k apply -f - > /dev/null
sed -e "s#BROKER_IMAGE#$BROKER_REF#" -e "s#HARNESS_IMAGE#$HARNESS_REF#" "$H/manifests/gates.yaml" \
  | k create --dry-run=client -o json -f - | python3 "$G/podspec.py" > "$WORK/gates.json"
k apply -f "$WORK/gates.json" > /dev/null
k -n "$GNS" wait --for=condition=Ready pod/harness --timeout=180s > /dev/null
k -n "$GNS" rollout status deploy/broker --timeout=180s > /dev/null
if [ -n "$PAHO_WHEEL" ]; then
  k -n "$GNS" cp "$PAHO_WHEEL" "harness:/tmp/$(basename "$PAHO_WHEEL")"
  hx pip install -q --no-index --user "/tmp/$(basename "$PAHO_WHEEL")"
fi
"$G/sync-harness.sh"
if wait_programmed gates 180; then echo "gateway gates Programmed"; else echo "gateway gates not Programmed" >&2; exit 1; fi
k -n "$GNS" get gateway gates -o jsonpath='{.status.addresses}'; echo
