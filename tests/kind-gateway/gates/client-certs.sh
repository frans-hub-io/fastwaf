#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
gate_begin client-certs
c=$WORK/client-certs
rm -rf "$c"; mkdir -p "$c"
[ -s "$WORK/tls.crt" ] || k -n "$GNS" get secret gates-cert -o jsonpath='{.data.tls\.crt}' | base64 -d > "$WORK/tls.crt"
new_ca() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$1" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" -keyout "$c/$1.key" -out "$c/$1.crt" 2> /dev/null
}
new_client() {
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" -keyout "$c/$1.key" -out "$c/$1.csr" 2> /dev/null
  printf 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\n' > "$c/$1.ext"
  openssl x509 -req -in "$c/$1.csr" -CA "$c/$3.crt" -CAkey "$c/$3.key" -CAcreateserial -days 2 -extfile "$c/$1.ext" -out "$c/$1.crt" 2> /dev/null
}
new_ca ca-1
new_ca ca-2
new_client one device-1 ca-1
new_client two device-1 ca-2
hx mkdir -p /tmp/cc
for f in one.crt one.key two.crt two.key; do k -n "$GNS" cp "$c/$f" "harness:/tmp/cc/$f"; done
k -n "$GNS" cp "$WORK/tls.crt" harness:/tmp/cc/server.crt

trust() { k -n "$GNS" create configmap client-ca --from-file=ca.crt="$1" --dry-run=client -o yaml | k apply -f - > /dev/null; }
cleanup() {
  k -n "$GNS" delete gateway/client-certs tlsroute/client-certs fastwafbrokerpolicy/client-certs configmap/client-ca --ignore-not-found --wait=false > /dev/null 2>&1 || true
}
trap cleanup EXIT
trust "$c/ca-1.crt"
k apply -f - > /dev/null <<EOF
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: client-certs
  namespace: $GNS
spec:
  gatewayClassName: $CLASS
  tls:
    frontend:
      default:
        validation:
          caCertificateRefs:
            - group: ""
              kind: ConfigMap
              name: client-ca
  listeners:
    - name: mqtts
      port: 8883
      protocol: TLS
      hostname: mqtt.example.com
      tls:
        mode: Terminate
        certificateRefs:
          - name: gates-cert
---
apiVersion: gateway.networking.k8s.io/v1
kind: TLSRoute
metadata:
  name: client-certs
  namespace: $GNS
spec:
  parentRefs:
    - name: client-certs
  hostnames:
    - mqtt.example.com
  rules:
    - backendRefs:
        - name: broker
          port: 1883
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafBrokerPolicy
metadata:
  name: client-certs
  namespace: $GNS
spec:
  targetRefs:
    - kind: TLSRoute
      name: client-certs
  mqtt:
    default: DENY
    identity:
      source: CN
      bindClientId: true
    rules:
      - name: allow-test-topics
        action: ALLOW
        operations: [PUBLISH, SUBSCRIBE, DELIVER]
        topics: ["t/#"]
EOF
wait_programmed client-certs 180 || { row "Gateway with client certificate validation is programmed" no yes FAIL; gate_end "Client certificate gate"; exit 1; }
svc=$(k -n "$NS" get svc -l gateway.networking.k8s.io/gateway-name=client-certs -o jsonpath='{.items[0].spec.clusterIP}')

attempt() { hx python3 /h/client_certs.py try "$svc" --ca /tmp/cc/server.crt "$@"; }
expect() {
  local name=$1 want=$2 got res=FAIL
  shift 2
  got=$(attempt "$@")
  [ "$got" = "$want" ] && res=PASS
  row "$name" "$got" "$want" "$res"
}
until_result() {
  local want=$1 i
  shift
  for i in $(seq 1 90); do
    [ "$(attempt "$@")" = "$want" ] && return 0
    sleep 1
  done
  return 1
}
closes_after() {
  local name=$1 change=$2 out=$WORK/client-certs-hold.txt t0 at pid
  : > "$out"
  hx python3 /h/client_certs.py hold "$svc" --ca /tmp/cc/server.crt --cert /tmp/cc/one --seconds 90 > "$out" &
  pid=$!
  for _ in $(seq 1 40); do grep -q open "$out" && break; sleep 0.25; done
  sleep 2
  if ! grep -qx open "$out" || grep -q closed "$out"; then row "$name" "not open before the change" closed FAIL; wait "$pid" || true; return; fi
  t0=$(now_ms)
  "$change"
  wait "$pid" || true
  at=$(sed -n 's/^closed //p' "$out")
  if [ -n "$at" ]; then row "$name" "closed after $((at - t0)) ms" "closed within 90 s" PASS; else row "$name" "$(tail -1 "$out")" "closed within 90 s" FAIL; fi
}
patch_policy() { k -n "$GNS" patch fastwafbrokerpolicy client-certs --type=json -p "$1" > /dev/null; }
revoke() { patch_policy '[{"op":"add","path":"/spec/mqtt/identity/deny","value":["device-1"]}]'; }
replace_ca() { trust "$c/ca-2.crt"; }

expect "client without a certificate" refused
expect "certificate of the trusted CA" connack=0 --cert /tmp/cc/one
expect "certificate of another CA" refused --cert /tmp/cc/two
expect "client id that is not the certificate's CN" connack=5 --cert /tmp/cc/one --client-id device-2
closes_after "open session after its identity is denied" revoke
expect "reconnect of the denied identity" connack=5 --cert /tmp/cc/one
patch_policy '[{"op":"remove","path":"/spec/mqtt/identity/deny"}]'
until_result connack=0 --cert /tmp/cc/one || true
closes_after "open session after its CA is replaced" replace_ca
expect "certificate of the replaced CA" refused --cert /tmp/cc/one
expect "certificate of the new CA" connack=0 --cert /tmp/cc/two

k -n "$GNS" delete configmap client-ca > /dev/null
reason=""
for _ in $(seq 1 90); do
  reason=$(k -n "$GNS" get gateway client-certs -o jsonpath='{.status.listeners[0].conditions[?(@.type=="ResolvedRefs")].reason}')
  [ "$reason" = InvalidCACertificateRef ] && break
  sleep 1
done
res=FAIL; [ "$reason" = InvalidCACertificateRef ] && res=PASS
row "listener status after the CA ConfigMap is deleted" "$reason" InvalidCACertificateRef "$res"
sleep 5
expect "any client after the CA ConfigMap is deleted" refused --cert /tmp/cc/two
note "- Clients: Python \`ssl\` in the harness pod against the Gateway Service ClusterIP, TLS server name mqtt.example.com, raw MQTT 3.1.1 CONNECT. Certificates are created for the run and valid for 2 days."
note "- The controller reads client CA ConfigMaps every 30 s, so a CA change takes up to about 30 s plus the snapshot push."
gate_end "Client certificate gate"
