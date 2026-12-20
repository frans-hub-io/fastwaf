#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
"$KIND" delete cluster --name "$CLUSTER" > /dev/null 2>&1 || true
"$DOCKER" rm -f fwgw-cloud-provider-kind > /dev/null 2>&1 || true
for c in $("$DOCKER" ps -a --format '{{.Names}}' | grep '^kindccm-' || true); do "$DOCKER" rm -f "$c" > /dev/null 2>&1 || true; done
echo "cluster $CLUSTER deleted"
