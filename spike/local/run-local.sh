#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
bin=${SPIKE_BIN:?set SPIKE_BIN to a directory with envoy, fortio, traefik}
waf=${SPIKE_WAF:?set SPIKE_WAF to the fastwaf-spike binary}
out=${SPIKE_OUT:-$here/out}
qps=${SPIKE_QPS:-400}
conc=${SPIKE_CONC:-8}
duration=${SPIKE_DURATION:-30s}
runs=${SPIKE_RUNS:-2}

mkdir -p "$out"
rm -f "$out"/*.json "$out"/*.txt "$out"/*.log "$out"/summary.md
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT

start_waf() {
  taskset -c 2,3 "$waf" >>"$out/spike.log" 2>&1 &
  waf_pid=$!
  pids+=("$waf_pid")
  for _ in $(seq 50); do curl -sf -o /dev/null http://127.0.0.1:8081/healthz && return 0; sleep 0.1; done
  echo "waf did not start" >&2; exit 1
}

taskset -c 0 "$bin/fortio" server -http-port 127.0.0.1:8080 -grpc-port disabled -redirect-port disabled >"$out/backend.log" 2>&1 &
pids+=($!)
start_waf
taskset -c 4,5 "$bin/envoy" -c "$here/envoy.yaml" --concurrency 2 --log-level warn >"$out/envoy.log" 2>&1 &
pids+=($!)
GOMAXPROCS=2 taskset -c 6,7 "$bin/traefik" --entryPoints.base.address=127.0.0.1:10010 --entryPoints.waf.address=127.0.0.1:10011 \
  --providers.file.filename="$here/traefik-dynamic.yaml" --log.level=WARN >"$out/traefik.log" 2>&1 &
pids+=($!)
eg_ports=()
if [ -n "${SPIKE_EG_DIR:-}" ]; then
  taskset -c 4,5 "$bin/envoy" -c "$SPIKE_EG_DIR/eg-default.json" --base-id 1 --concurrency 2 --log-level warn >"$out/envoy-eg-default.log" 2>&1 &
  pids+=($!)
  taskset -c 4,5 "$bin/envoy" -c "$SPIKE_EG_DIR/eg-buffer.json" --base-id 2 --concurrency 2 --log-level warn >"$out/envoy-eg-buffer.log" 2>&1 &
  pids+=($!)
  eg_ports=(10020 10021)
fi

for port in 8080 10000 10001 10010 10011 "${eg_ports[@]}"; do
  for _ in $(seq 100); do curl -s -o /dev/null "http://127.0.0.1:$port/" && break; sleep 0.1; done
done

python3 - "$out/p64k.json" <<'PY'
import json, sys
items, n = [], 0
while True:
    items.append({"id": n, "name": "item-%05d" % n, "tags": ["a", "b", "c"], "note": "x" * 40})
    body = json.dumps({"items": items, "pad": ""})
    if len(body) > 65536 - 200:
        break
    n += 1
doc = {"items": items, "pad": ""}
doc["pad"] = "p" * (65536 - len(json.dumps(doc)))
open(sys.argv[1], "w").write(json.dumps(doc))
PY

. "$here/checks.sh"
big="$out/big900k.txt"; head -c 900000 /dev/zero | tr '\0' a >"$big"
bigatk="$out/big900k-attack.txt"; { cat "$big"; printf ' union select 1'; } >"$bigatk"
huge="$out/big2m.txt"; head -c 2097152 /dev/zero | tr '\0' a >"$huge"
p64="$out/p64k.json"

{
  checks envoy-buffered-1MiB http://127.0.0.1:10001
  checks envoy-buffered-32KiB http://127.0.0.1:10002
  checks envoy-buffered-partial-32KiB http://127.0.0.1:10003
  checks traefik-forwardauth http://127.0.0.1:10011
  if [ ${#eg_ports[@]} -gt 0 ]; then
    checks eg-generated-default http://127.0.0.1:10020 www.example.com
    checks eg-generated-bufferlimit-2Mi http://127.0.0.1:10021 www.example.com
  fi
} | tee "$out/checks.txt"

bench() {
  local name=$1 i=$2; shift 2
  taskset -c 8,9 "$bin/fortio" load -quiet -qps "$qps" -c "$conc" -t "$duration" -p "50,90,99,99.9" -json "$out/$name-$i.json" "$@" >/dev/null 2>>"$out/fortio.log"
}

post=(-payload-file "$p64" -content-type application/json)
for i in $(seq "$runs"); do
  bench envoy-base-get "$i" http://127.0.0.1:10000/
  bench envoy-waf-get "$i" http://127.0.0.1:10001/
  bench envoy-base-post64k "$i" "${post[@]}" http://127.0.0.1:10000/
  bench envoy-waf-post64k "$i" "${post[@]}" http://127.0.0.1:10001/
  bench traefik-base-get "$i" http://127.0.0.1:10010/
  bench traefik-waf-get "$i" http://127.0.0.1:10011/
  bench traefik-base-post64k "$i" "${post[@]}" http://127.0.0.1:10010/
  bench traefik-waf-post64k "$i" "${post[@]}" http://127.0.0.1:10011/
  if [ ${#eg_ports[@]} -gt 0 ]; then
    bench eg-waf-get "$i" -H "Host: www.example.com" http://127.0.0.1:10021/
    bench eg-waf-post64k "$i" -H "Host: www.example.com" "${post[@]}" http://127.0.0.1:10021/
  fi
done

kill "$waf_pid"; wait "$waf_pid" 2>/dev/null || true
{
  echo "== fail mode: waf process stopped"
  echo "envoy GET / -> $(code http://127.0.0.1:10001/)"
  echo "envoy GET /attack -> $(code http://127.0.0.1:10001/attack)"
  echo "traefik GET / -> $(code http://127.0.0.1:10011/)"
  echo "traefik GET /attack -> $(code http://127.0.0.1:10011/attack)"
  if [ ${#eg_ports[@]} -gt 0 ]; then
    echo "eg-generated GET / -> $(code -H 'Host: www.example.com' http://127.0.0.1:10021/)"
  fi
} | tee -a "$out/checks.txt"
start_waf
for _ in $(seq 50); do [ "$(code http://127.0.0.1:10001/)" = 200 ] && break; sleep 0.2; done
echo "after restart: envoy GET / -> $(code http://127.0.0.1:10001/), traefik GET / -> $(code http://127.0.0.1:10011/)" | tee -a "$out/checks.txt"

python3 - "$out" <<'PY' | tee "$out/summary.md"
import glob, json, os, sys
out = sys.argv[1]
import statistics
rows = {}
print("| run | qps | p50 ms | p90 ms | p99 ms | p99.9 ms | codes |")
print("|---|---|---|---|---|---|---|")
for f in sorted(glob.glob(os.path.join(out, "*-[0-9]*.json"))):
    d = json.load(open(f))
    p = {x["Percentile"]: x["Value"] * 1000 for x in d["DurationHistogram"]["Percentiles"]}
    codes = ",".join(f"{k}:{v}" for k, v in sorted(d.get("RetCodes", {}).items()))
    name = os.path.basename(f)[:-5]
    rows.setdefault(name.rsplit("-", 1)[0], []).append(p)
    print(f"| {name} | {d['ActualQPS']:.0f} | {p[50]:.3f} | {p[90]:.3f} | {p[99]:.3f} | {p[99.9]:.3f} | {codes} |")
print()
print("| scenario | runs | median p50 ms | median p99 ms | min p50 ms | min p99 ms |")
print("|---|---|---|---|---|---|")
for k, v in sorted(rows.items()):
    print(f"| {k} | {len(v)} | {statistics.median(x[50] for x in v):.3f} | {statistics.median(x[99] for x in v):.3f} | {min(x[50] for x in v):.3f} | {min(x[99] for x in v):.3f} |")
PY
