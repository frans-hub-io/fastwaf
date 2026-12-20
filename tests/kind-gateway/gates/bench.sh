#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"

name=${1:?name}
shift
k -n "$GNS" delete pod "$name" --ignore-not-found --wait=true > /dev/null
python3 - "$name" "${BENCH_RUN:-bench}" "${HOST_ALIAS_IP:-}" "$@" <<'PY' | python3 "$G/podspec.py" | k apply -f - > /dev/null
import json
import os
import sys

name, run, alias, args = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
resources = {
    "requests": {"cpu": os.environ.get("BENCH_CPU_REQUEST", "50m"), "memory": os.environ.get("BENCH_MEMORY_REQUEST", "192Mi")},
    "limits": {"cpu": os.environ.get("BENCH_CPU_LIMIT", "2"), "memory": os.environ.get("BENCH_MEMORY_LIMIT", "1Gi")},
}
probe = {"exec": {"command": ["/usr/bin/true"]}, "periodSeconds": 30}
spec = {
    "terminationGracePeriodSeconds": 1,
    "restartPolicy": "Never",
    "serviceAccountName": "gates",
    "automountServiceAccountToken": False,
    "securityContext": {"runAsNonRoot": True, "runAsUser": 65534, "runAsGroup": 65534,
                        "seccompProfile": {"type": "RuntimeDefault"}},
    "containers": [{
        "name": "bench",
        "image": os.environ.get("BENCH_REF", "fwgw-gates/bench:pinned"),
        "imagePullPolicy": "Never",
        "args": args,
        "env": [{"name": "HOME", "value": "/tmp"}],
        "resources": resources,
        "readinessProbe": probe,
        "livenessProbe": probe,
        "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
        "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
    }],
    "volumes": [{"name": "tmp", "emptyDir": {}}],
}
if alias:
    spec["hostAliases"] = [{"ip": alias, "hostnames": ["mqtt.example.com"]}]
print(json.dumps({"apiVersion": "v1", "kind": "Pod",
                  "metadata": {"name": name, "labels": {"app": "bench", "run": run}},
                  "spec": spec}))
PY
