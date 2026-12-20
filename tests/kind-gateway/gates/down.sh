#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
if [ "$CLUSTER_MODE" = kind ]; then
  "$KIND" delete cluster --name "$CLUSTER" > /dev/null 2>&1 || true
  "$DOCKER" rm -f fwgw-cloud-provider-kind > /dev/null 2>&1 || true
  for c in $("$DOCKER" ps -a --format '{{.Names}}' | grep '^kindccm-' || true); do "$DOCKER" rm -f "$c" > /dev/null 2>&1 || true; done
  echo "cluster $CLUSTER deleted"
  exit 0
fi
k -n "$GNS" delete pod -l app=bench --ignore-not-found --wait=true > /dev/null
k -n "$GNS" delete gateway --all --wait=true > /dev/null
for _ in $(seq 1 60); do
  [ -z "$(k -n "$NS" get deploy -l app.kubernetes.io/managed-by=fastwaf-gateway -o name)" ] && break
  sleep 2
done
[ ! -s "$WORK/gates.json" ] || k delete -f "$WORK/gates.json" --ignore-not-found --wait=true > /dev/null
k -n "$GNS" delete secret gates-cert --ignore-not-found > /dev/null
[ ! -s "$WORK/gateway.yaml" ] || k delete -f "$WORK/gateway.yaml" --ignore-not-found --wait=true > /dev/null
echo "gate objects and gateway chart objects deleted from $NS and $GNS"
