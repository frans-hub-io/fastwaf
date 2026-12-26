policy_target_kind=HTTPRoute
policy_target_name=web
allow_rid_expect="observe"
allow_rid_expect_verdict=INFO
client_rid_verdict=FAIL
body_over_expect=413
body_buffer_expect=413
local_5xx_expect="observe"
local_5xx_verdict=INFO

admin_dump() {
  local ns=$1 pod=$2 port=$3 path=$4 file=$5 lport pf i
  lport=$(( 20000 + RANDOM % 20000 ))
  k port-forward -n "$ns" "pod/$pod" "$lport:$port" > "$work/pf.log" 2>&1 &
  pf=$!
  for i in $(seq 1 20); do
    if "$CURL" -s -o /dev/null "http://127.0.0.1:$lport/ready" 2>/dev/null; then break; fi
    sleep 0.5
  done
  "$CURL" -s --max-time 30 "http://127.0.0.1:$lport$path" > "$file" || true
  kill "$pf" 2>/dev/null || true
  wait "$pf" 2>/dev/null || true
}

route_names() {
  "$PYTHON" - "$1" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
names = set()
def walk(o):
    if isinstance(o, dict):
        rc = o.get("route_config")
        if isinstance(rc, dict):
            for vh in rc.get("virtual_hosts", []):
                for r in vh.get("routes", []):
                    names.add(r.get("name", ""))
        for v in o.values():
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)
walk(d)
for n in sorted(names):
    print(n)
PY
}

buffer_limits() {
  "$PYTHON" - "$1" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
out = set()
def walk(o):
    if isinstance(o, dict):
        if "per_connection_buffer_limit_bytes" in o and "name" in o:
            out.add(f'{o["name"]}={o["per_connection_buffer_limit_bytes"]}')
        for v in o.values():
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)
walk(d)
print(" ".join(sorted(out)))
PY
}

cluster_health() {
  "$PYTHON" - "$1" "$2" <<'PY' 2>/dev/null || true
import json, sys
d = json.load(open(sys.argv[1]))
needle = sys.argv[2]
out = set()
def walk(o):
    if isinstance(o, dict):
        n = str(o.get("name", ""))
        if needle in n and ("health_checks" in o or "outlier_detection" in o):
            out.add(f"{n}: health_checks={len(o.get('health_checks', []))} outlier={'outlier_detection' in o}")
        for v in o.values():
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)
walk(d)
print("; ".join(sorted(out)))
PY
}

grant_need_check() {
  local id=$1 kind=$2 got cond
  k scale deploy -n fastwaf-system fastwaf-controller --replicas=0 > /dev/null
  k wait pod -n fastwaf-system -l app.kubernetes.io/component=controller --for=delete --timeout=120s > /dev/null || true
  k get referencegrant -n fastwaf-system fastwaf-glue -o yaml > "$ev/$id-grant.yaml" 2>&1 || true
  k delete referencegrant -n fastwaf-system fastwaf-glue --ignore-not-found > /dev/null
  sleep 20
  k get "$kind" -n shop fastwaf-web -o yaml > "$ev/$id-without-grant.yaml" 2>&1 || true
  got=$(code "$id-without-grant" -H "Host: $host" -H 'Accept: application/json' "$sqli_q")
  cond=$(grep -E 'reason:|message:' "$ev/$id-without-grant.yaml" | tr -s ' ' | head -6 | tr '\n' ' ')
  record "$id" "cross-namespace data-plane backend without the ReferenceGrant" "observe" "SQLi -> $got; status: ${cond:-none}" INFO
  k scale deploy -n fastwaf-system fastwaf-controller --replicas=2 > /dev/null
  k -n fastwaf-system rollout status deploy/fastwaf-controller --timeout=180s > /dev/null
  local i grant=missing
  for i in $(seq 1 45); do
    if k get referencegrant -n fastwaf-system fastwaf-glue > /dev/null 2>&1; then grant=present; break; fi
    sleep 2
  done
  got=$(wait_code 403 60 "$id-restored" -H "Host: $host" -H 'Accept: application/json' "$sqli_q") || true
  record "$id-restored" "controller recreates the ReferenceGrant and protection returns" "403, grant present" "$got, grant $grant" "$( [ "$got" = 403 ] && [ $grant = present ] && echo PASS || echo FAIL)"
}

g2_check() {
  local c1 c2 msg
  c1=$(k get gateway -n shop edge -o jsonpath='{.status.conditions[?(@.type=="fastwaf.franshub.io/FastWafPolicyAffected")].status}' 2>/dev/null || true)
  k get gateway -n shop edge -o yaml > "$ev/g2-before.yaml"
  k patch gateway -n shop edge --type json -p '[{"op":"add","path":"/spec/listeners/-","value":{"name":"extra","protocol":"HTTP","port":8088,"allowedRoutes":{"namespaces":{"from":"Same"}}}}]' > /dev/null
  sleep 15
  k annotate gateway -n shop edge fastwaf.example.com/touch="$(date +%s)" --overwrite > /dev/null
  sleep 15
  k get gateway -n shop edge -o yaml > "$ev/g2-after.yaml"
  c2=$(k get gateway -n shop edge -o jsonpath='{.status.conditions[?(@.type=="fastwaf.franshub.io/FastWafPolicyAffected")].status}' 2>/dev/null || true)
  msg=$(k get gateway -n shop edge -o jsonpath='{.status.conditions[?(@.type=="fastwaf.franshub.io/FastWafPolicyAffected")].message}' 2>/dev/null || true)
  record g2 "FastWafPolicyAffected survives the gateway controller's status writes (listener added)" "True before and after" "before ${c1:-missing}, after ${c2:-missing} (${msg:-no message})" "$( [ "$c1" = True ] && [ "$c2" = True ] && echo PASS || echo FAIL)"
  k get gateway -n shop edge -o json | "$PYTHON" -c '
import json, sys
g = json.load(sys.stdin)
for f in g["metadata"].get("managedFields", []):
    if f.get("subresource") == "status":
        print(f.get("manager"), f.get("operation"))' > "$ev/g2-managers.txt" 2>&1 || true
  k patch gateway -n shop edge --type json -p '[{"op":"remove","path":"/spec/listeners/1"}]' > /dev/null || true
}

gw_install_eg() {
  retry h pull oci://docker.io/envoyproxy/gateway-helm --version "$eg_version" -d "$work" > /dev/null
  tar -xzf "$work/gateway-helm-$eg_version.tgz" -C "$work"
  k apply --server-side -f "$work/gateway-helm/charts/crds/crds/generated/" > /dev/null
  local eg_args=()
  if [ "$gateway_tls" = 1 ]; then
    eg_args=(--set config.envoyGateway.extensionApis.enableBackend=true)
  fi
  h install eg "$work/gateway-helm" -n envoy-gateway-system --create-namespace --skip-crds \
    --set crds.enabled=false ${eg_args[@]+"${eg_args[@]}"} --wait --timeout 6m > /dev/null
  echo "envoy-gateway $eg_version" >> "$out/versions.txt"
  cp "$m/eg/gateway.yaml" "$work/gateway.yaml"
}

gw_vars_eg() {
  final_hook=x1_check
  allow_rid_expect="present and equal (late response header, E5)"
  allow_rid_expect_verdict=FAIL
  local_5xx_expect="id in header and body (responseOverride source Local, E5)"
  local_5xx_verdict=FAIL
}

eg_proxy_pod() { k get pods -n envoy-gateway-system -l gateway.envoyproxy.io/owning-gateway-name=edge,gateway.envoyproxy.io/owning-gateway-namespace=shop -o jsonpath='{.items[0].metadata.name}'; }

gw_addr_eg() {
  local svc
  svc=$(k get svc -n envoy-gateway-system -l gateway.envoyproxy.io/owning-gateway-name=edge,gateway.envoyproxy.io/owning-gateway-namespace=shop -o jsonpath='{.items[0].metadata.name}')
  printf '%s.envoy-gateway-system.svc:80' "$svc"
}

gw_selectors_eg() {
  printf '%s' '[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"envoy-gateway-system"}},"podSelector":{"matchLabels":{"app.kubernetes.io/managed-by":"envoy-gateway"}}}]'
}

gw_checks_eg() {
  local pod names buf hc
  pod=$(eg_proxy_pod)
  k apply -f "$m/eg/grpcroute.yaml" > /dev/null
  sleep 10
  admin_dump envoy-gateway-system "$pod" 19000 "/config_dump?include_eds" "$ev/eg-config-dump.json"
  route_names "$ev/eg-config-dump.json" > "$ev/eg-route-names.txt"
  names=$(tr '\n' ' ' < "$ev/eg-route-names.txt")
  record e4-route-name "EG xds.route_name for HTTPRoute and GRPCRoute (E4)" "httproute/<ns>/<name>/rule/<i>/match/<j>/<host>, grpcroute/..." "$names" "$(grep -q '^httproute/shop/web/rule/0/match/' "$ev/eg-route-names.txt" && grep -q '^grpcroute/shop/grpc/rule/0/match/' "$ev/eg-route-names.txt" && echo PASS || echo FAIL)"
  buf=$(buffer_limits "$ev/eg-config-dump.json")
  record eg-buffer "EG listener buffer from the generated ClientTrafficPolicy" "> 64Ki + 1Mi" "${buf:-none}" "$(printf '%s' "$buf" | grep -q '=1114112' && echo PASS || echo INFO)"
  grep -o '"allow_mode_override": *[a-z]*' "$ev/eg-config-dump.json" | sort | uniq -c > "$ev/e1-mode-override.txt" || true
  record e1 "EG allowModeOverride reaches Envoy (E1) and WebSocket works" "allow_mode_override true + websocket PASS" "$(tr -s ' \n' ' ' < "$ev/e1-mode-override.txt"), websocket $(awk -F'\t' '$1=="websocket"{print $5}' "$results")" "$(grep -q 'true' "$ev/e1-mode-override.txt" && awk -F'\t' '$1=="websocket"{print $5}' "$results" | grep -q PASS && echo PASS || echo FAIL)"
  hc=$(cluster_health "$ev/eg-config-dump.json" fastwaf)
  admin_dump envoy-gateway-system "$pod" 19000 "/clusters" "$ev/eg-clusters.txt"
  record eg-health "data-plane cluster has active health check and outlier detection (FW-R1b)" "configured, hosts healthy" "${hc:-none}; $(grep -i 'fastwaf' "$ev/eg-clusters.txt" | grep -E 'health_flags' | tr '\n' ' ' | head -c 400)" "$( [ "$gateway_tls" = 1 ] && echo INFO || { [ -n "$hc" ] && ! grep -i fastwaf "$ev/eg-clusters.txt" | grep 'health_flags' | grep -qv 'healthy' && echo PASS || echo FAIL; })"
  grant_need_check e4-grant envoyextensionpolicy
  e3_check
  e4_grpc_check
}

e4_grpc_check() {
  local st line acc
  k apply -f "$m/eg/policy-grpc.yaml" > /dev/null
  wait_policy grpc || true
  k get fastwafpolicy -n shop grpc -o yaml > "$ev/e4-grpc-policy.yaml" 2>&1
  acc="$(policy_cond grpc Accepted)/$(policy_cond grpc fastwaf.franshub.io/Programmed)"
  local i gs=""
  for i in $(seq 1 30); do
    st=$(code e4-grpc-deny --http2-prior-knowledge -X POST -H "Host: grpc.example.com" -H 'Content-Type: application/grpc' -H 'TE: trailers' --data-binary '' "$(url_for /admin.v1.Admin/Reset)")
    gs=$(hdr e4-grpc-deny grpc-status)
    if [ "$st" = 403 ] || [ "$gs" = 7 ]; then break; fi
    sleep 2
  done
  st="$st grpc-status ${gs:-none}"
  line=$(audit_line "$(hdr e4-grpc-deny x-request-id)")
  printf '%s\n' "$line" > "$ev/e4-grpc-deny.audit.json"
  record e4-grpc "GRPCRoute policy on EG: static deny reaches the data plane, binding by grpcroute route name (E4)" "Accepted/Programmed True, denied (403 or grpc-status 7), binding grpcroute/shop/grpc/rule/0" "$acc, $st, audit $(printf '%s' "$line" | grep -o '"binding":{[^}]*}' | head -1)" "$( [ "$acc" = True/True ] && printf '%s' "$line" | grep -q 'grpcroute/shop/grpc' && echo PASS || echo FAIL)"
  k delete -f "$m/eg/policy-grpc.yaml" > /dev/null
}

e3_check() {
  local st rid line mode
  k patch fastwafpolicy -n shop web --type merge -p '{"spec":{"defaults":{"mode":"monitor","shadow":true}}}' > /dev/null
  wait_policy web || true
  sleep 5
  st=$(wait_code 200 30 e3-shadow -H "Host: $host" -H 'Accept: application/json' "$sqli_q") || true
  rid=$(hdr e3-shadow x-request-id)
  local i
  line=""
  for i in $(seq 1 20); do
    line=$(audit_line "$rid")
    [ -n "$line" ] && break
    sleep 1
  done
  printf '%s\n' "$line" > "$ev/e3-shadow.audit.json"
  mode=$(k get envoyextensionpolicy -n shop fastwaf-web -o jsonpath='{.spec.extProc[0].shadowMode} {.spec.extProc[0].processingMode.request.body}')
  record e3 "EG shadowMode (E3): monitor + shadow lets SQLi through and still audits it" "200, audit wouldBe block, shadowMode true Streamed" "$st, glue ${mode:-none}, audit $(printf '%s' "$line" | grep -o '"decision":{[^}]*}' | head -1)" "$( [ "$st" = 200 ] && printf '%s' "$mode" | grep -q 'true Streamed' && printf '%s' "$line" | grep -q '"wouldBe":"block"' && echo PASS || echo FAIL)"
  k patch fastwafpolicy -n shop web --type merge -p '{"spec":{"defaults":{"mode":"enforce-known","shadow":null}}}' > /dev/null
  wait_policy web || true
  wait_code 403 30 e3-restored -H "Host: $host" -H 'Accept: application/json' "$sqli_q" > /dev/null || true
}

x1_check() {
  local st
  k delete validatingadmissionpolicybinding,validatingadmissionpolicy safe-upgrades.gateway.networking.k8s.io --ignore-not-found > /dev/null 2>&1
  retry "$CURL" -fsSL --max-time 120 -o "$work/gateway-api-experimental-all.yaml" "https://github.com/kubernetes-sigs/gateway-api/releases/download/$gateway_api_version/experimental-install.yaml"
  "$PYTHON" -c '
import re, sys
docs = re.split(r"(?m)^---[ \t]*$", open(sys.argv[1]).read())
print("\n---\n".join(d for d in docs if re.search(r"(?m)^kind: CustomResourceDefinition", d)))' "$work/gateway-api-experimental-all.yaml" > "$work/gateway-api-experimental.yaml"
  k apply --server-side --force-conflicts -f "$work/gateway-api-experimental.yaml" > "$ev/x1-crds.txt" 2>&1 || {
    record x1 "ExternalAuth (experimental CRDs)" observe "experimental CRDs not applied" INFO
    return 0
  }
  k rollout restart deploy -n envoy-gateway-system envoy-gateway > /dev/null
  k rollout status deploy -n envoy-gateway-system envoy-gateway --timeout=180s > /dev/null
  k apply -f "$m/eg/externalauth.yaml" > /dev/null
  local acc i
  for i in $(seq 1 60); do
    acc=$(k get httproute -n shop extauth -o jsonpath='{.status.parents[0].conditions[?(@.type=="Accepted")].status}/{.status.parents[0].conditions[?(@.type=="Accepted")].reason}: {.status.parents[0].conditions[?(@.type=="Accepted")].message}' 2>/dev/null)
    [ "${acc%%/*}" = True ] || [ "${acc%%/*}" = False ] && break
    sleep 2
  done
  sleep 3
  k get httproute -n shop extauth -o yaml > "$ev/x1-route.yaml" 2>&1 || true
  st=$(code x1-allow -H "Host: ext.example.com" "$(url_for /get?item=book)")
  record x1 "Gateway API ExternalAuth (HTTP, forwardBody.maxSize 65535) on EG (X1)" observe "route Accepted ${acc:-none}; clean GET -> $st" "$(printf '%s' "$acc" | grep -q '^True' && echo INFO || echo INFO)"
  if printf '%s' "$acc" | grep -q '^True'; then
    st=$(code x1-attack -H "Host: ext.example.com" -H 'Accept: application/json' "$(url_for "$sqli_q_path")")
    local brid path
    brid=$(body_rid x1-attack)
    path=$(audit_line "$brid" | grep -o '"path":"[^"]*"' | head -1)
    record x1-attack "ExternalAuth: SQLi blocked, original path appended to the prefix" "403, audit path /search" "$st, audit ${path:-none}" "$( [ "$st" = 403 ] && [ "$path" = '"path":"/search"' ] && echo PASS || echo FAIL)"
  fi
  k delete -f "$m/eg/externalauth.yaml" --ignore-not-found > /dev/null
}

gw_unmapped_eg() {
  if [ "$gateway_tls" = 1 ]; then
    "$PYTHON" - "$m/eg/manual-glue.yaml" <<'PY' | k apply -f - > /dev/null
import sys
t = open(sys.argv[1]).read()
t = t.replace("        - name: fastwaf-dataplane\n          namespace: fastwaf-system\n          port: 9002\n",
              "        - group: gateway.envoyproxy.io\n          kind: Backend\n          name: fastwaf-dataplane\n          namespace: fastwaf-system\n")
t = t.replace("    - group: \"\"\n      kind: Service\n      name: fastwaf-dataplane\n",
              "    - group: \"\"\n      kind: Service\n      name: fastwaf-dataplane\n    - group: gateway.envoyproxy.io\n      kind: Backend\n      name: fastwaf-dataplane\n")
sys.stdout.write(t)
PY
  else
    k apply -f "$m/eg/manual-glue.yaml" > /dev/null
  fi
  unmapped_common
}

unmapped_common() {
  local uhost=${1:-$other_host} st brid line
  st=$(wait_code 403 60 unmapped-attack -H "Host: $uhost" -H 'Accept: application/json' "$(url_for "$sqli_q_path")") || true
  brid=$(body_rid unmapped-attack)
  line=$(audit_line "$brid")
  printf '%s\n' "$line" > "$ev/unmapped-attack.audit.json"
  record unmapped-attack "unmapped route runs the baseline (CRS PL1)" "403, audit binding unmapped" "$st, audit binding $(printf '%s' "$line" | grep -o '"binding":{[^}]*}' | head -1)" "$( [ "$st" = 403 ] && printf '%s' "$line" | grep -q '"binding":{[^}]*unmapped' && echo PASS || echo FAIL)"
  st=$(cbig unmapped-body 102400 "" -H "Host: $uhost" -H 'Content-Type: text/plain' "$(url_for /upload)")
  record unmapped-body "unmapped route: 100 KiB body allowed (baseline 1 MiB, not the policy's 64 KiB)" 200 "$st" "$(verdict "$st" 200)"
  st=$(code unmapped-openapi -H "Host: $uhost" "$(url_for /api/unknown)")
  record unmapped-openapi "unmapped route: no OpenAPI enforcement" 200 "$st" "$(verdict "$st" 200)"
}

gw_install_kgateway() {
  mkdir -p "$work/kgateway-crds-chart" "$work/kgateway-chart"
  retry h pull oci://cr.kgateway.dev/kgateway-dev/charts/kgateway-crds --version "$kgateway_version" -d "$work/kgateway-crds-chart" > /dev/null
  retry h pull oci://cr.kgateway.dev/kgateway-dev/charts/kgateway --version "$kgateway_version" -d "$work/kgateway-chart" > /dev/null
  h install kgateway-crds "$work"/kgateway-crds-chart/kgateway-crds-*.tgz \
    -n kgateway-system --create-namespace --wait --timeout 6m > /dev/null
  h install kgateway "$work"/kgateway-chart/kgateway-*.tgz \
    -n kgateway-system --wait --timeout 6m > /dev/null
  echo "kgateway $kgateway_version" >> "$out/versions.txt"
  cp "$m/kgateway/gateway.yaml" "$work/gateway.yaml"
}

gw_vars_kgateway() { :; }

proxy_pod_in_shop() { k get pods -n shop -l "gateway.networking.k8s.io/gateway-name=${1:-edge}" -o jsonpath='{.items[0].metadata.name}'; }

gw_addr_kgateway() { printf 'edge.shop.svc:80'; }

gw_selectors_kgateway() {
  printf '%s' '[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"shop"}},"podSelector":{"matchExpressions":[{"key":"gateway.networking.k8s.io/gateway-name","operator":"Exists"}]}}]'
}

gw_checks_kgateway() {
  local pod buf line st
  pod=$(proxy_pod_in_shop edge)
  grant_need_check k2-grant gatewayextension
  k apply -f "$m/kgateway/manual-glue.yaml" > /dev/null
  sleep 10
  admin_dump shop "$pod" 19000 "/config_dump?include_eds" "$ev/kg-config-dump.json"
  route_names "$ev/kg-config-dump.json" > "$ev/kg-route-names.txt"
  buf=$(buffer_limits "$ev/kg-config-dump.json")
  record kg-buffer "kgateway listener buffer from the generated ListenerPolicy (K4)" "1114112 (64Ki + 1Mi)" "${buf:-none}" "$(printf '%s' "$buf" | grep -q '=1114112' && echo PASS || echo FAIL)"
  "$PYTHON" - "$ev/kg-config-dump.json" > "$ev/kg-ext-proc.txt" <<'PY' || true
import json, sys
d = json.load(open(sys.argv[1]))
seen = []
def walk(o, path):
    if isinstance(o, dict):
        t = o.get("@type", "")
        if t.endswith("ext_proc.v3.ExternalProcessor") or t.endswith("ext_proc.v3.ExtProcPerRoute"):
            seen.append(json.dumps(o, sort_keys=True))
        for k, v in o.items():
            walk(v, path + [k])
    elif isinstance(o, list):
        for v in o:
            walk(v, path)
walk(d, [])
for s in sorted(set(seen)):
    print(s)
PY
  line=$(grep -o '"request_attributes": \[[^]]*\]' "$ev/kg-ext-proc.txt" | sort -u | tr '\n' ' ')
  record k1 "kgateway route metadata channel (K1)" "xds.route_metadata attribute requested; metadata_context not forwarded" "attributes ${line:-none}; metadata_options $(grep -c 'metadata_options' "$ev/kg-ext-proc.txt" || true); mapping $(awk -F'\t' '$1=="sqli-query"{print $5}' "$results")" "$(printf '%s' "$line" | grep -q 'xds.route_metadata' && awk -F'\t' '$1=="sqli-query"{print $5}' "$results" | grep -q PASS && echo PASS || echo FAIL)"
  brid=$(body_rid sqli-query)
  record k1-binding "kgateway audit binding of a mapped request" "glue shop/fastwaf-web" "$(audit_line "$brid" | grep -o '"binding":{[^}]*}' | head -1)" "$(audit_line "$brid" | grep -o '"binding":{[^}]*}' | grep -q 'fastwaf-web' && echo PASS || echo FAIL)"
  record k5 "kgateway grpcService.authority reaches Envoy (K5)" "authority manual-other.shop.fastwaf in grpc_service" "$(grep -o '"authority": *"[^"]*"' "$ev/kg-config-dump.json" | sort -u | tr '\n' ' ')" "$(grep -q '"authority": *"manual-other.shop.fastwaf"' "$ev/kg-config-dump.json" && echo PASS || echo FAIL)"
  cluster_health "$ev/kg-config-dump.json" fastwaf-dataplane > "$ev/kg-health.txt"
  record kg-health "data-plane cluster outlier detection from BackendConfigPolicy (FW-R1b)" "outlier_detection on the data-plane cluster" "$(head -c 300 "$ev/kg-health.txt" | tr '\n' ' ')" "$(grep -q 'outlier=True' "$ev/kg-health.txt" && echo PASS || echo FAIL)"
  st=$(wait_code 403 30 k3-rule-a -H "Host: sections.example.com" -H 'Accept: application/json' "$(url_for "/a?q=1%27%20UNION%20SELECT%20password%20FROM%20users--")") || true
  local st2
  st2=$(code k3-rule-b -H "Host: sections.example.com" -H 'Accept: application/json' "$(url_for "/b?q=1%27%20UNION%20SELECT%20password%20FROM%20users--")")
  record k3 "kgateway TrafficPolicy sectionName selects one route rule (K3)" "rule a 403, rule b 200" "rule a $st, rule b $st2" "$( [ "$st" = 403 ] && [ "$st2" = 200 ] && echo PASS || echo FAIL)"
}

gw_unmapped_kgateway() {
  unmapped_common
}

gw_install_istio() {
  if [ -z "$ISTIO_CHARTS_DIR" ]; then
    retry "$CURL" -fsSL --max-time 300 -o "$work/istio.tgz" "https://github.com/istio/istio/releases/download/$istio_version/istio-$istio_version-linux-$TARGET_ARCH.tar.gz"
    retry "$CURL" -fsSL --max-time 60 -o "$work/istio.tgz.sha256" "https://github.com/istio/istio/releases/download/$istio_version/istio-$istio_version-linux-$TARGET_ARCH.tar.gz.sha256"
    (cd "$work" && echo "$(cut -d' ' -f1 istio.tgz.sha256)  istio.tgz" | sha256sum -c - > /dev/null)
    tar -xzf "$work/istio.tgz" -C "$work"
    ISTIO_CHARTS_DIR=$work/istio-$istio_version/manifests/charts
  fi
  h install istio-base "$ISTIO_CHARTS_DIR/base" -n istio-system --create-namespace --set defaultRevision=default --wait --timeout 6m > /dev/null
  h install istiod "$ISTIO_CHARTS_DIR/istio-control/istio-discovery" -n istio-system --wait --timeout 6m > /dev/null
  echo "istio $istio_version" >> "$out/versions.txt"
  cp "$m/istio/gateway.yaml" "$work/gateway.yaml"
}

gw_vars_istio() {
  policy_target_kind=Gateway
  policy_target_name=edge
}

gw_addr_istio() { printf 'edge-istio.shop.svc:80'; }

gw_selectors_istio() { gw_selectors_kgateway; }

gw_checks_istio() {
  local pod buf st
  pod=$(proxy_pod_in_shop edge)
  admin_dump shop "$pod" 15000 "/config_dump?include_eds" "$ev/istio-config-dump.json"
  route_names "$ev/istio-config-dump.json" > "$ev/istio-route-names.txt"
  record i1-route-names "Istio route names for HTTPRoute rules named main in routes web and other (I1)" observe "$(tr '\n' ' ' < "$ev/istio-route-names.txt")" INFO
  buf=$(buffer_limits "$ev/istio-config-dump.json")
  record i1-buffer "Istio listener buffer after the EnvoyFilter LISTENER merge" "1114112 (64Ki + 1Mi)" "${buf:-none}" "$(printf '%s' "$buf" | grep -q '=1114112' && echo PASS || echo FAIL)"
  record i1-binding "Istio EnvoyFilter binding (x-fastwaf-binding initial metadata, one EnvoyFilter per Gateway)" "glue envoyfilter/shop/fastwaf-edge" "$(audit_line "$(body_rid sqli-query)" | grep -o '"binding":{[^}]*}' | head -1)" "$(audit_line "$(body_rid sqli-query)" | grep -o '"binding":{[^}]*}' | grep -q 'envoyfilter/shop/fastwaf-edge' && echo PASS || echo FAIL)"
  grep -o '"initial_metadata": *\[[^]]*\]' "$ev/istio-config-dump.json" | sort -u > "$ev/istio-initial-metadata.txt" || true
  cluster_health "$ev/istio-config-dump.json" "9002||fastwaf-dataplane" > "$ev/istio-health.txt"
  record istio-health "data-plane cluster outlier detection from DestinationRule (FW-R1b)" "outlier_detection on the 9002 cluster" "$(head -c 300 "$ev/istio-health.txt" | tr '\n' ' ')" "$(grep -q 'outlier=True' "$ev/istio-health.txt" && echo PASS || echo FAIL)"
  sed -e "s|TARGET_KIND|HTTPRoute|" -e "s|TARGET_NAME|other|" -e "s|name: web$|name: route-level|" "$m/policy.yaml" | k apply -f - > /dev/null
  sleep 10
  k get fastwafpolicy -n shop route-level -o yaml > "$ev/istio-route-level.yaml"
  record istio-route-level "route-level policy on Istio is programmed; its rule has the same name as a rule of another host" "Programmed True" "$(k get fastwafpolicy -n shop route-level -o jsonpath='{range .status.ancestors[0].conditions[*]}{.type}={.status}/{.reason} {end}')" "$(k get fastwafpolicy -n shop route-level -o jsonpath='{range .status.ancestors[0].conditions[*]}{.type}={.status} {end}' | grep -q 'Programmed=True' && echo PASS || echo FAIL)"
  k delete fastwafpolicy -n shop route-level > /dev/null
}

gw_unmapped_istio() {
  local saved=$gw_addr
  k apply -f "$m/istio/manual-glue.yaml" > /dev/null
  k wait -n shop gateway/aux --for=condition=Programmed --timeout=300s > /dev/null
  k -n shop wait deploy/aux-istio --for=condition=Available --timeout=300s > /dev/null
  gw_addr=aux-istio.shop.svc:80
  unmapped_common aux.example.com
  gw_addr=$saved
  admin_dump shop "$(proxy_pod_in_shop aux)" 15000 "/config_dump?resource=dynamic_route_configs" "$ev/istio-aux-routes.json"
  record i1-unnamed-rule "Istio route name for an HTTPRoute rule without a name (I1)" observe "$(route_names "$ev/istio-aux-routes.json" | tr '\n' ' ')" INFO
}

gw_install_traefik() {
  retry h pull traefik --repo https://traefik.github.io/charts --version "$traefik_chart_version" -d "$work" > /dev/null
  h install traefik "$work/traefik-$traefik_chart_version.tgz" \
    -n traefik --create-namespace -f "$m/traefik/values.yaml" --wait --timeout 6m > /dev/null
  echo "traefik chart $traefik_chart_version" >> "$out/versions.txt"
  k get deploy -n traefik traefik -o jsonpath='{.spec.template.spec.containers[0].image}' >> "$out/versions.txt"
  echo >> "$out/versions.txt"
  cp "$m/traefik/gateway.yaml" "$work/gateway.yaml"
}

gw_vars_traefik() {
  body_over_expect=401
  body_buffer_expect=401
  after_policy_hook=traefik_attach
  before_delete_traffic_hook=traefik_detach
}

traefik_detach() {
  local st
  st=$(code delete-dangling -H "Host: $host" "$sqli_q")
  record delete-dangling "manual mode: route still references the deleted Middleware" observe "$st" INFO
  k apply -f "$m/routes.yaml" > /dev/null
}

traefik_attach() {
  local i
  for i in $(seq 1 60); do
    k get middleware -n shop fastwaf-web > /dev/null 2>&1 && break
    sleep 2
  done
  k get fastwafpolicy -n shop web -o yaml > "$ev/policy-before-attach.yaml" 2>&1
  k apply -f "$m/traefik/routes-attached.yaml" > /dev/null
}

gw_addr_traefik() { printf 'traefik.traefik.svc:80'; }

gw_selectors_traefik() {
  printf '%s' '[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"traefik"}},"podSelector":{"matchLabels":{"app.kubernetes.io/name":"traefik"}}}]'
}

gw_checks_traefik() {
  local st seen
  k get middleware -n shop fastwaf-web -o yaml > "$ev/traefik-middleware.yaml" 2>&1 || true
  st=$(code t1-tags -H "Host: $host" -H 'X-Fastwaf-Tags: injected-by-client' "$(url_for /get)")
  seen=$(echo_header t1-tags X-Fastwaf-Tags)
  record t1-tags "client-sent X-Fastwaf-Tags never reaches the backend (T1)" "absent at the backend" "$st, backend saw ${seen:-nothing}" "$( [ "$st" = 200 ] && ! printf '%s' "$seen" | grep -q injected && echo PASS || echo FAIL)"
  st=$(code t1-rid -H "Host: $host" -H 'X-Request-Id: client-chosen-id-0002' "$(url_for /get)")
  seen=$(echo_header t1-rid X-Request-Id)
  record t1-rid "client-sent X-Request-Id replaced by the FastWAF id (authResponseHeaders)" "backend sees one FastWAF id" "$st, backend saw ${seen:-nothing}" "$( [ "$st" = 200 ] && [ -n "$seen" ] && ! printf '%s' "$seen" | grep -q client-chosen && echo PASS || echo FAIL)"
  k apply -f "$m/traefik/policy-headers.yaml" > /dev/null
  wait_policy headers || true
  k get middleware -n shop fastwaf-headers -o yaml > "$ev/traefik-middleware-headers.yaml" 2>&1 || true
  record t-headers-only "headers-only Middleware for a policy without body rules" "no forwardBody" "$(grep -E 'forwardBody|maxBodySize' "$ev/traefik-middleware-headers.yaml" | tr -s ' \n' ' ' || true)" "$( [ -s "$ev/traefik-middleware-headers.yaml" ] && ! grep -q forwardBody "$ev/traefik-middleware-headers.yaml" && echo PASS || echo FAIL)"
  st=$(wait_code 403 30 t-headers-deny -H "Host: $other_host" -H 'Accept: application/json' "$(url_for /admin)") || true
  record t-headers-deny "headers-only policy still enforces header rules (static deny /admin)" 403 "$st" "$(verdict "$st" 403)"
  st=$(cbig t-headers-body 102400 "' UNION SELECT password FROM users--" -H "Host: $other_host" -H 'Content-Type: text/plain' "$(url_for /upload)")
  record t-headers-body "headers-only route: body not forwarded (100 KiB with SQLi passes)" 200 "$st" "$(verdict "$st" 200)"
  k delete fastwafpolicy -n shop headers > /dev/null
}

gw_unmapped_traefik() {
  local st
  if [ "$gateway_tls" = 1 ]; then
    sed -e 's|address: http://|address: https://|' \
      -e 's|^    trustForwardHeader: false|    trustForwardHeader: false\n    tls:\n      caSecret: fastwaf-gateway-client\n      certSecret: fastwaf-gateway-client|' \
      "$m/traefik/manual-glue.yaml" | k apply -f - > /dev/null
  else
    k apply -f "$m/traefik/manual-glue.yaml" > /dev/null
  fi
  local i
  for i in $(seq 1 45); do
    st=$(code unmapped-traefik -H "Host: stray.example.com" -H 'Accept: application/json' "$(url_for /get)")
    hdr unmapped-traefik content-type | grep -q problem && break
    sleep 2
  done
  record unmapped-traefik "forward-auth to an unknown glue path answers 404 problem (misconfiguration)" "404 problem+json" "$st $(hdr unmapped-traefik content-type)" "$( [ "$st" = 404 ] && hdr unmapped-traefik content-type | grep -q problem && echo PASS || echo FAIL)"
}
