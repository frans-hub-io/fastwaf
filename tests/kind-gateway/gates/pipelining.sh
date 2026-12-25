#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
gate_begin pipelining

svc=$(k -n "$NS" get svc -l gateway.networking.k8s.io/gateway-name=gates -o jsonpath='{.items[0].spec.clusterIP}')
"$G/sync-harness.sh"
hx python3 -u /h/pipelining.py "$svc" "${ROUNDS:-20}" > "$GOUT/rows.tsv" 2> "$GOUT/run.err" || true
cat "$GOUT/rows.tsv" >> "$GOUT/results.tsv"
cat "$GOUT/results.tsv"
note "- Each round is one new connection from the harness pod to the Gateway Service ClusterIP (2 proxy replicas, Mosquitto behind them) that writes CONNECT, SUBSCRIBE, an allowed QoS 1 PUBLISH and a denied PUBLISH in one write before any answer (amendment A10). ${ROUNDS:-20} rounds per variant."
gate_end "Pipelining check"
