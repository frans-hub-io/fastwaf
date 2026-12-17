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
need WCP_DATA_DIR "directory with legitimate.zip and malicious.zip"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"
POLICY="${FP_POLICY:-$HERE/policy-default-profile.yaml}"
WORKERS="${FP_WORKERS:-4}"
SETS="${FP_SETS:-legitimate malicious}"
VHOST=fp.example.com
OUT="${FP_OUT_DIR:-$(mktemp -d)}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

for b in "$FASTWAF_BIN" "$FASTWAF_ENVOY_BIN"; do
  [ -x "$b" ] || { echo "run.sh: $b is not executable" >&2; exit 2; }
done
for s in $SETS; do
  [ -f "$WCP_DATA_DIR/$s.zip" ] || { echo "run.sh: $WCP_DATA_DIR/$s.zip is missing" >&2; exit 2; }
done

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

cp "$POLICY" "$OUT/policy.yaml"
"$FASTWAF_BIN" version > "$OUT/fastwaf-version.txt"
"$FASTWAF_BIN" snapshot build --policy "$OUT/policy.yaml" --out "$OUT/snapshot" > "$OUT/snapshot.json"

cat > "$OUT/dataplane.yaml" <<EOF
listen: {grpc: 127.0.0.1:$P_GRPC, http: 127.0.0.1:$P_HTTP, admin: 127.0.0.1:$P_ADMIN}
snapshot: {source: dir, dir: $OUT/snapshot, pollMillis: 1000}
audit: {stdout: true}
shutdown: {drainSeconds: 0}
logFormat: json
EOF

"$PYTHON" -I "$HERE/echo.py" "$OUT/echo.port" &
PIDS+=("$!")

: > "$OUT/waf.log"
FASTWAF_CONFIG="$OUT/dataplane.yaml" "$FASTWAF_BIN" dataplane >> "$OUT/waf.log" 2> "$OUT/dataplane.err" &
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

FILTER="envoy.filters.http.ext_proc/envoyextensionpolicy/fp/fastwaf/extproc/0"
EXTPROC_CLUSTER="envoyextensionpolicy/fp/fastwaf/extproc/0"
BUFFER=2097152
cat > "$OUT/envoy.yaml" <<EOF
admin:
  address:
    socket_address: {address: 127.0.0.1, port_value: $P_ENVOY_ADMIN}
static_resources:
  listeners:
    - name: fp
      per_connection_buffer_limit_bytes: $BUFFER
      address:
        socket_address: {address: 127.0.0.1, port_value: $P_LISTENER}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: fp
                normalize_path: true
                merge_slashes: true
                path_with_escaped_slashes_action: UNESCAPE_AND_REDIRECT
                use_remote_address: true
                common_http_protocol_options: {headers_with_underscores_action: REJECT_REQUEST}
                route_config:
                  name: fp
                  virtual_hosts:
                    - name: fp
                      domains: ["*"]
                      routes:
                        - name: "httproute/fp/fp/rule/0/match/0/$VHOST"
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
      per_connection_buffer_limit_bytes: $BUFFER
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
      per_connection_buffer_limit_bytes: $BUFFER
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

"$FASTWAF_ENVOY_BIN" -c "$OUT/envoy.yaml" --log-level warn --base-id "$P_ENVOY_ADMIN" > "$OUT/envoy.log" 2>&1 &
PIDS+=("$!")
wait_http "http://127.0.0.1:$P_ENVOY_ADMIN/ready" "Envoy"
wait_http "http://127.0.0.1:$P_LISTENER/status/200" "Envoy listener"
echo "stack ready: gateway 127.0.0.1:$P_LISTENER, out $OUT"

for s in $SETS; do
  case "$s" in
    legitimate) prefix=Legitimate/ ;;
    malicious) prefix=Malicious/ ;;
    *) echo "run.sh: unknown set $s" >&2; exit 2 ;;
  esac
  curl -s "http://127.0.0.1:$P_ADMIN/metrics" | grep '^fastwaf_requests_total' > "$OUT/$s-requests-total-before.txt" || true
  "$PYTHON" -I "$HERE/wcp-send.py" "$WCP_DATA_DIR/$s.zip" "$prefix" 127.0.0.1 "$P_LISTENER" "$VHOST" "$OUT/$s" "$WORKERS" \
    > "$OUT/$s-send.log" 2>&1
  curl -s "http://127.0.0.1:$P_ADMIN/metrics" | grep '^fastwaf_requests_total' > "$OUT/$s-requests-total-after.txt" || true
  if [ "$s" = legitimate ]; then
    "$PYTHON" -I "$HERE/summary.py" legitimate "$WCP_DATA_DIR/$s.zip" "$OUT/$s" | tee "$OUT/$s-summary.txt"
  else
    "$PYTHON" -I "$HERE/summary.py" malicious "$OUT/$s" | tee "$OUT/$s-summary.txt"
  fi
done
echo "results in $OUT"
