#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"

name=${1:?name}
shift
k -n "$GNS" delete pod "$name" --ignore-not-found --wait=true > /dev/null
python3 - "$name" "${BENCH_RUN:-bench}" "${HOST_ALIAS_IP:-}" "$@" <<'PY' | k apply -f - > /dev/null
import json
import sys

name, run, alias, args = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
spec = {
    "terminationGracePeriodSeconds": 1,
    "restartPolicy": "Never",
    "containers": [{
        "name": "bench",
        "image": "fwgw-gates/bench:pinned",
        "imagePullPolicy": "Never",
        "args": args,
        "resources": {"requests": {"cpu": "50m", "memory": "192Mi"}, "limits": {"memory": "1Gi"}},
    }],
}
if alias:
    spec["hostAliases"] = [{"ip": alias, "hostnames": ["mqtt.example.com"]}]
print(json.dumps({"apiVersion": "v1", "kind": "Pod",
                  "metadata": {"name": name, "namespace": "fwgw-gates", "labels": {"app": "bench", "run": run}},
                  "spec": spec}))
PY
