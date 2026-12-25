#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
name="${MQTT_INTEROP_CONTAINER:-fastwaf-gw-a-mosquitto}"
image="${MQTT_INTEROP_IMAGE:-eclipse-mosquitto@sha256:fa12172a051310efe5bcb7a6a11b77bd5faacb82cbacd7742aa758bf024fd8e4}"
network="${MQTT_INTEROP_NETWORK:-kind}"
port="${MQTT_INTEROP_TAP_PORT:-18830}"
work="$(mktemp -d)"
tap_pid=""
cleanup() {
  if [ -n "$tap_pid" ]; then kill "$tap_pid" 2>/dev/null || true; wait "$tap_pid" 2>/dev/null || true; fi
  docker rm -f "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker rm -f "$name" >/dev/null 2>&1 || true
docker run -d --name "$name" --network "$network" "$image" mosquitto -c /mosquitto-no-auth.conf -v >/dev/null
broker_ip="$(docker inspect "$name" --format "{{(index .NetworkSettings.Networks \"$network\").IPAddress}}")"
docker exec "$name" mosquitto -h 2>&1 | head -1 || true
if [ -z "${MQTT_INTEROP_SKIP_BUILD:-}" ]; then cargo build --release -p fastwaf-mqtt --example tap --manifest-path "$root/Cargo.toml"; fi
timeout 300 "$root/target/release/examples/tap" "127.0.0.1:$port" "$broker_ip:1883" > "$work/tap.log" 2>&1 &
tap_pid=$!
for _ in $(seq 1 50); do grep -q READY "$work/tap.log" && break; sleep 0.1; done
for _ in $(seq 1 50); do docker logs "$name" 2>&1 | grep -q "Opening ipv4 listen socket on port 1883" && break; sleep 0.1; done
status=0
timeout 120 python3 "$here/scenarios.py" 127.0.0.1 "$port" "$work/tap.log" || status=$?
echo "tap log: $(wc -l < "$work/tap.log") lines, $(grep -c '^FRAME' "$work/tap.log") frames, $(grep -c '^ERROR' "$work/tap.log" || true) errors"
cp "$work/tap.log" "${MQTT_INTEROP_LOG:-$work/tap.log.keep}"
exit "$status"
