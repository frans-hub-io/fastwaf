#!/usr/bin/env bash
set -euo pipefail

need() {
  if [ -z "${!1:-}" ]; then
    echo "run.sh: $1 is required ($2)" >&2
    exit 2
  fi
}

need FASTWAF_BIN "fastwaf binary"
need FASTWAF_ENVOY_BIN "Envoy 1.40.x binary"
need FTW_BIN "go-ftw binary"
need CRS_TESTS_DIR "CRS tests/regression/tests directory"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
PYTHON="${PYTHON:-python3}"
DETECTION_PL="${FTW_DETECTION_PL:-4}"
BLOCKING_PL="${FTW_BLOCKING_PL:-4}"
OVERRIDES="${FTW_OVERRIDES:-$REPO/rules/crs/v4.31.0/ftw-overrides.yaml}"
OUT="${FTW_OUT_DIR:-$(mktemp -d)}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

for b in "$FASTWAF_BIN" "$FASTWAF_ENVOY_BIN" "$FTW_BIN"; do
  [ -x "$b" ] || { echo "run.sh: $b is not executable" >&2; exit 2; }
done
[ -d "$CRS_TESTS_DIR" ] || { echo "run.sh: $CRS_TESTS_DIR is not a directory" >&2; exit 2; }

PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do
    kill "$p" 2>/dev/null || true
  done
  for p in "${PIDS[@]}"; do
    wait "$p" 2>/dev/null || true
  done
}
trap cleanup EXIT INT TERM

read -r P_LISTENER P_ENVOY_ADMIN P_GRPC P_HTTP P_ADMIN < <("$PYTHON" -I -c '
import socket
socks = [socket.socket() for _ in range(5)]
for s in socks:
    s.bind(("127.0.0.1", 0))
print(" ".join(str(s.getsockname()[1]) for s in socks))
for s in socks:
    s.close()
')

cat > "$OUT/policy.yaml" <<EOF
policy:
  name: ftw/crs
  mode: enforce-known
  failureMode: failClosed
  ruleSet: crs-v4.31.0
  detectionParanoia: $DETECTION_PL
  blockingParanoia: $BLOCKING_PL
bindings:
  routes:
    - {kind: HTTPRoute, namespace: ftw, name: crs}
unmapped: {action: baseline}
testMode: {enabled: true, ftwMarkers: true}
EOF

"$FASTWAF_BIN" snapshot build --policy "$OUT/policy.yaml" --out "$OUT/snapshot" > "$OUT/snapshot.json"

cat > "$OUT/dataplane.yaml" <<EOF
listen: {grpc: 127.0.0.1:$P_GRPC, http: 127.0.0.1:$P_HTTP, admin: 127.0.0.1:$P_ADMIN}
snapshot: {source: dir, dir: $OUT/snapshot, pollMillis: 1000}
audit: {stdout: true}
testMode: {enabled: true, ftwMarkers: true}
shutdown: {drainSeconds: 0}
logFormat: json
EOF

"$PYTHON" -I "$HERE/echo.py" "$OUT/echo.port" &
PIDS+=("$!")

: > "$OUT/waf.log"
FASTWAF_CONFIG="$OUT/dataplane.yaml" "$FASTWAF_BIN" dataplane \
  > >(awk '{ gsub(/"ftwMarker":/, "\"x-crs-test\":"); print; fflush() }' >> "$OUT/waf.log") \
  2> "$OUT/dataplane.err" &
PIDS+=("$!")

wait_http() {
  local url="$1" what="$2"
  for _ in $(seq 1 150); do
    if curl -fsS -o /dev/null "$url" 2>/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  echo "run.sh: $what did not become ready ($url)" >&2
  exit 1
}

for _ in $(seq 1 50); do
  [ -s "$OUT/echo.port" ] && break
  sleep 0.1
done
[ -s "$OUT/echo.port" ] || { echo "run.sh: echo backend did not start" >&2; exit 1; }
P_BACKEND="$(cat "$OUT/echo.port")"
wait_http "http://127.0.0.1:$P_ADMIN/readyz" "data plane"

FILTER="envoy.filters.http.ext_proc/envoyextensionpolicy/ftw/fastwaf/extproc/0"
EXTPROC_CLUSTER="envoyextensionpolicy/ftw/fastwaf/extproc/0"
cat > "$OUT/envoy.yaml" <<EOF
admin:
  address:
    socket_address: {address: 127.0.0.1, port_value: $P_ENVOY_ADMIN}
static_resources:
  listeners:
    - name: ftw
      per_connection_buffer_limit_bytes: 32768
      address:
        socket_address: {address: 127.0.0.1, port_value: $P_LISTENER}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ftw
                normalize_path: true
                merge_slashes: true
                path_with_escaped_slashes_action: UNESCAPE_AND_REDIRECT
                use_remote_address: true
                common_http_protocol_options: {headers_with_underscores_action: REJECT_REQUEST}
                route_config:
                  name: ftw
                  virtual_hosts:
                    - name: ftw
                      domains: ["*"]
                      routes:
                        - name: "httproute/ftw/crs/rule/0/match/0/localhost"
                          match: {prefix: "/"}
                          route:
                            cluster: backend
                          typed_per_filter_config:
                            "$FILTER":
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              config: {}
                http_filters:
                  - name: "$FILTER"
                    disabled: true
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
                      grpc_service:
                        envoy_grpc: {cluster_name: "$EXTPROC_CLUSTER", authority: "fastwaf-dataplane.fastwaf-system:9002"}
                        timeout: 10s
                      failure_mode_allow: false
                      message_timeout: 1s
                      allow_mode_override: true
                      request_attributes: [xds.route_name, source.address]
                      processing_mode:
                        request_header_mode: SEND
                        response_header_mode: SKIP
                        request_body_mode: BUFFERED_PARTIAL
                        response_body_mode: NONE
                        request_trailer_mode: SKIP
                        response_trailer_mode: SKIP
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
                      suppress_envoy_headers: true
  clusters:
    - name: backend
      type: STATIC
      connect_timeout: 1s
      per_connection_buffer_limit_bytes: 32768
      load_assignment:
        cluster_name: backend
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {address: 127.0.0.1, port_value: $P_BACKEND}
    - name: "$EXTPROC_CLUSTER"
      type: STATIC
      connect_timeout: 1s
      per_connection_buffer_limit_bytes: 32768
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options: {}
      load_assignment:
        cluster_name: "$EXTPROC_CLUSTER"
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {address: 127.0.0.1, port_value: $P_GRPC}
EOF

"$FASTWAF_ENVOY_BIN" -c "$OUT/envoy.yaml" --log-level warn --base-id "$P_ENVOY_ADMIN" \
  > "$OUT/envoy.log" 2>&1 &
PIDS+=("$!")
wait_http "http://127.0.0.1:$P_ENVOY_ADMIN/ready" "Envoy"
wait_http "http://127.0.0.1:$P_LISTENER/status/200" "Envoy listener"

cat > "$OUT/ftw.yaml" <<EOF
logfile: $OUT/waf.log
logmarkerheadername: X-CRS-Test
custom_log_id_regex: '"rule":"(\d+)'
maxmarkerretries: 20
maxmarkerloglines: 2000
testoverride:
  input:
    dest_addr: 127.0.0.1
    port: $P_LISTENER
    protocol: http
  ignore:
    '^(959100|980170)-[0-9]+\$': "response-side retry_once tests; a second failure aborts the whole go-ftw run"
EOF

FTW_ARGS=(run --config "$OUT/ftw.yaml" -d "$CRS_TESTS_DIR" -o json -f "$OUT/ftw-results.json" --report-triggered-rules --read-timeout 10s)
if [ -n "${FTW_INCLUDE:-}" ]; then
  FTW_ARGS+=(-i "$FTW_INCLUDE")
fi
if [ -n "${FTW_EXCLUDE:-}" ]; then
  FTW_ARGS+=(-e "$FTW_EXCLUDE")
fi
set +e
"$FTW_BIN" "${FTW_ARGS[@]}" > "$OUT/ftw.stdout" 2> "$OUT/ftw.stderr"
FTW_STATUS=$?
set -e

if [ -n "${FASTWAF_CRS_BIN:-}" ]; then
  "$FASTWAF_CRS_BIN" ftw-report --tests "$CRS_TESTS_DIR" --results "$OUT/ftw-results.json" \
    --overrides "$OVERRIDES" > "$OUT/summary.txt"
  cat "$OUT/summary.txt"
fi
echo "go-ftw exit status $FTW_STATUS; results in $OUT"
