#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bin=${SPIKE_BIN:?set SPIKE_BIN to a directory with envoy and traefik}
waf=${SPIKE_WAF:?set SPIKE_WAF to the fastwaf-spike binary}
out=${SPIKE_OUT:-$here/out-ws}
count=${SPIKE_WS_MESSAGES:-10}

mkdir -p "$out"
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

node "$here/ws.mjs" server 127.0.0.1:8090 >"$out/ws-backend.log" 2>&1 &
pids+=($!)
SPIKE_WS_OVERRIDE=1 SPIKE_LOG_LIMIT=100000 "$waf" >"$out/spike.log" 2>&1 &
pids+=($!)
"$bin/envoy" -c "$here/envoy-ws.yaml" --base-id 11 --concurrency 1 --log-level warn >"$out/envoy.log" 2>&1 &
pids+=($!)
"$bin/traefik" --entryPoints.base.address=127.0.0.1:10110 --entryPoints.waf.address=127.0.0.1:10111 \
  --providers.file.filename="$here/traefik-ws-dynamic.yaml" --log.level=WARN >"$out/traefik.log" 2>&1 &
pids+=($!)
for port in 8090 9911 10100 10110 10111; do
  for _ in $(seq 100); do curl -s -o /dev/null "http://127.0.0.1:$port/" && break; sleep 0.1; done
done

run() {
  local name=$1 url=$2
  local before after
  before=$(grep -c "request_body" "$out/spike.log" || true)
  local res
  res=$(node "$here/ws.mjs" client "$url" "$count")
  sleep 0.5
  after=$(grep -c "request_body" "$out/spike.log" || true)
  echo "$name $res ext_proc_body_messages=$((after - before))"
}

{
  run envoy-no-waf ws://127.0.0.1:10100/chat
  run envoy-body-none ws://127.0.0.1:10101/chat
  run envoy-buffered ws://127.0.0.1:10102/chat
  run envoy-buffered-partial ws://127.0.0.1:10103/chat
  run envoy-streamed ws://127.0.0.1:10104/chat
  run envoy-partial-with-override ws://127.0.0.1:10105/chat
  run envoy-handshake-attack-path ws://127.0.0.1:10101/attack
  run traefik-no-waf ws://127.0.0.1:10110/chat
  run traefik-forwardauth ws://127.0.0.1:10111/chat
  run traefik-handshake-attack-path ws://127.0.0.1:10111/attack
} | tee "$out/ws-results.txt"
grep -c "mode_override" "$out/spike.log" | sed 's/^/mode_override responses: /' | tee -a "$out/ws-results.txt"
