#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
IMAGE=${1:?image}
k -n "$NS" set env deployment/fastwaf-gateway-controller FASTWAF_GATEWAY_PROXY_IMAGE="$IMAGE" > /dev/null
k -n "$NS" set image deployment/fastwaf-gateway-controller controller="$IMAGE" > /dev/null
timeout 300 "$KUBECTL" -n "$NS" rollout status deployment/fastwaf-gateway-controller > /dev/null
for d in $(k -n "$NS" get deploy -l app.kubernetes.io/managed-by=fastwaf-gateway -o name); do
  for _ in $(seq 1 60); do
    [ "$(k -n "$NS" get "$d" -o jsonpath='{.spec.template.spec.containers[0].image}')" = "$IMAGE" ] && break
    sleep 2
  done
  timeout 300 "$KUBECTL" -n "$NS" rollout status "$d" > /dev/null
done
echo "image $IMAGE rolled out"
