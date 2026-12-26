#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
chart=$repo/deploy/helm/fastwaf
HELM=${HELM:-helm}
read -ra cargo <<< "${CARGO:-cargo}"
ns=${CHART_NAMESPACE:-fastwaf-system}
work=${WORK_DIR:-$(mktemp -d)}
mkdir -p "$work"

fail() { echo "FAIL: $*" >&2; exit 1; }

common=(--namespace "$ns" --set-json 'networkPolicy.gatewaySelectors=[{"podSelector":{"matchLabels":{"app":"gw"}}}]')
only=()
for t in "$chart"/templates/gateway-*.yaml "$chart"/templates/{controller-deployment,availability,networkpolicies}.yaml; do
  case "$(basename "$t")" in
    gateway-backend.yaml|gateway-monitoring.yaml) ;;
    *) only+=(--show-only "templates/$(basename "$t")") ;;
  esac
done

"$HELM" template fastwaf "$chart" "${common[@]}" > "$work/off.yaml"
if grep -q 'fastwaf-gateway-\|fastwafbrokerpolicies\|gateway-admin' "$work/off.yaml"; then
  fail "gateway objects rendered with gateway.enabled=false"
fi
echo "off: no gateway objects"

if "$HELM" template fastwaf "$chart" "${common[@]}" --set gateway.enabled=true "${only[@]}" > /dev/null 2> "$work/no-ns.err"; then
  fail "gateway.enabled without gateway.namespaces rendered"
fi
grep -q 'gateway.namespaces must list' "$work/no-ns.err" || fail "missing gateway.namespaces error"
echo "on without namespaces: refused"

"$HELM" lint --strict "$chart" "${common[@]}" --set gateway.enabled=true --set 'gateway.namespaces={app,iot}' > "$work/lint.log"
echo "lint: ok"

"$HELM" template fastwaf "$chart" "${common[@]}" --set gateway.enabled=true --set 'gateway.namespaces={iot,app}' "${only[@]}" > "$work/on.yaml"
for kind in Deployment PodDisruptionBudget NetworkPolicy GatewayClass ServiceAccount ClusterRole ClusterRoleBinding Role RoleBinding Secret CustomResourceDefinition; do
  grep -q "^kind: $kind\$" "$work/on.yaml" || fail "no $kind rendered"
done
[ "$(grep -c '^kind: CustomResourceDefinition$' "$work/on.yaml")" = 5 ] || fail "expected 5 gateway CRDs"
for crd in fastwafbrokerpolicies fastwaflistenerpolicies fastwaflisteneroverrides fastwafroutepolicies fastwafproxyconfigs; do
  grep -q "name: $crd.fastwaf.franshub.io\$" "$work/on.yaml" || fail "CRD $crd not rendered"
done
grep -q 'controllerName: fastwaf.franshub.io/gateway' "$work/on.yaml" || fail "GatewayClass controllerName"
echo "on: $(grep -c '^kind:' "$work/on.yaml") objects"

"$HELM" template fastwaf "$chart" "${common[@]}" --set gateway.enabled=true --set 'gateway.namespaces={app}' --set gateway.crds.install=false --set controller.replicas=1 > "$work/min.yaml"
if grep -q 'name: fastwafbrokerpolicies.fastwaf.franshub.io' "$work/min.yaml"; then
  fail "gateway CRDs rendered with gateway.crds.install=false"
fi
if grep -A3 '^kind: PodDisruptionBudget$' "$work/min.yaml" | grep -q 'name: fastwaf-controller$'; then
  fail "controller PDB rendered with one replica"
fi
echo "min: $(grep -c '^kind:' "$work/min.yaml") objects"

"$HELM" template fastwaf "$chart" "${common[@]}" --set gateway.enabled=true --set 'gateway.namespaces={app}' --set metrics.prometheusRule.enabled=true \
  --set gateway.alerts.snapshotStaleSeconds=900 --set gateway.alerts.overrideActiveFor=2h --show-only templates/gateway-monitoring.yaml > "$work/alerts.yaml"
for alert in FastWafGatewaySnapshotStale FastWafGatewayCertificateExpiring FastWafGatewayListenerOverride FastWafGatewayMemoryPressure FastWafGatewayMemoryGuardOff; do
  grep -q "alert: $alert\$" "$work/alerts.yaml" || fail "no $alert alert rendered"
done
grep -q 'fastwaf_gw_snapshot_age_seconds{namespace="'"$ns"'"}) > 900$' "$work/alerts.yaml" || fail "gateway.alerts.snapshotStaleSeconds is not used"
grep -A1 'fastwaf_gw_override_active{namespace="'"$ns"'", gateway!=""}) > 0$' "$work/alerts.yaml" | grep -q 'for: 2h$' || fail "gateway.alerts.overrideActiveFor is not used"
if "$HELM" template fastwaf "$chart" "${common[@]}" --set metrics.prometheusRule.enabled=true | grep -q 'FastWafGatewaySnapshotStale'; then
  fail "gateway alerts rendered with gateway.enabled=false"
fi
echo "alerts: gateway rules rendered with prometheusRule.enabled"

for arg in --max-connections=10000 --max-connections-per-source=256 --udp-max-sessions=10000 --udp-max-sessions-per-source=64 --udp-idle-timeout-ms=30000 --udp-max-unconfirmed-sessions=0 --socket-buffer-bytes=32768 --max-silent-connections-per-source=16; do
  grep -q -- "- $arg\$" "$work/on.yaml" || fail "default limit flag $arg not rendered"
done
"$HELM" template fastwaf "$chart" "${common[@]}" --set gateway.enabled=true --set 'gateway.namespaces={app}' \
  --set gateway.proxy.limits.maxConnections=1000000 --set gateway.proxy.limits.maxConnectionsPerSource=5000 \
  --set gateway.proxy.limits.udpMaxSessionsPerSource=2500 --set gateway.proxy.limits.udpIdleTimeoutMs=120000 \
  --set gateway.proxy.limits.udpMaxUnconfirmedSessions=500 --set gateway.proxy.limits.socketBufferBytes=16384 \
  --set gateway.proxy.limits.maxSilentConnectionsPerSource=64 \
  --show-only templates/controller-deployment.yaml > "$work/limits.yaml"
for arg in --max-connections=1000000 --max-connections-per-source=5000 --udp-max-sessions=10000 --udp-max-sessions-per-source=2500 --udp-idle-timeout-ms=120000 --udp-max-unconfirmed-sessions=500 --socket-buffer-bytes=16384 --max-silent-connections-per-source=64; do
  grep -q -- "- $arg\$" "$work/limits.yaml" || fail "limit flag $arg not rendered"
done
reject_limits() {
  local what=$1
  shift
  if "$HELM" template fastwaf "$chart" "${common[@]}" --set gateway.enabled=true --set 'gateway.namespaces={app}' "$@" > /dev/null 2>&1; then
    fail "gateway.proxy.limits accepted: $what"
  fi
}
reject_limits "maxConnections 0" --set gateway.proxy.limits.maxConnections=0
reject_limits "maxConnections above 1000000" --set gateway.proxy.limits.maxConnections=1000001
reject_limits "maxConnectionsPerSource 0" --set gateway.proxy.limits.maxConnectionsPerSource=0
reject_limits "maxConnectionsPerSource above maxConnections" --set gateway.proxy.limits.maxConnections=100 --set gateway.proxy.limits.maxConnectionsPerSource=101
reject_limits "udpMaxSessions 0" --set gateway.proxy.limits.udpMaxSessions=0
reject_limits "udpMaxSessionsPerSource above udpMaxSessions" --set gateway.proxy.limits.udpMaxSessions=10 --set gateway.proxy.limits.udpMaxSessionsPerSource=11
reject_limits "udpIdleTimeoutMs below 1000" --set gateway.proxy.limits.udpIdleTimeoutMs=999
reject_limits "udpIdleTimeoutMs above 3600000" --set gateway.proxy.limits.udpIdleTimeoutMs=3600001
reject_limits "unknown limit" --set gateway.proxy.limits.maxStreams=1
reject_limits "class name with upper case" --set gateway.className=FastWAF
reject_limits "namespace that is not a DNS label" --set 'gateway.namespaces={App}'
reject_limits "override alert duration" --set gateway.alerts.overrideActiveFor=soon
reject_limits "default above the platform maximum" --set gateway.proxy.limits.maxConnections=5000 --set gateway.proxy.limitMaxima.maxConnections=4000
reject_limits "UDP reply ratio maximum above 100" --set gateway.proxy.limitMaxima.udpReplyRatio=101
reject_limits "socket buffer above the platform maximum" --set gateway.proxy.limits.socketBufferBytes=65536
reject_limits "socket buffer below 4096" --set gateway.proxy.limits.socketBufferBytes=4095
reject_limits "silent connections per source 0" --set gateway.proxy.limits.maxSilentConnectionsPerSource=0
reject_limits "silent connections per source above the platform maximum" --set gateway.proxy.limits.maxSilentConnectionsPerSource=200 --set gateway.proxy.limitMaxima.maxSilentConnectionsPerSource=100
reject_limits "unconfirmed UDP sessions above udpMaxSessions" --set gateway.proxy.limits.udpMaxSessions=10 --set gateway.proxy.limits.udpMaxSessionsPerSource=10 --set gateway.proxy.limits.udpMaxUnconfirmedSessions=11
reject_limits "unknown tenancy key" --set gateway.tenancy.maxListeners=1
reject_limits "proxy maxima without a replica" --set gateway.tenancy.proxyMaxima.replicas=0
reject_limits "HTTP/2 window maximum below the protocol minimum" --set gateway.proxy.limitMaxima.http2StreamWindowBytes=1
reject_limits "no Gateways per namespace" --set gateway.tenancy.maxGatewaysPerNamespace=0
reject_limits "controller Secret without the CA Secret" --set gateway.tls.existingSecrets.controller=own-ctl
reject_limits "proxy Secret is gone" --set gateway.tls.existingSecrets.proxy=own-proxy
reject_limits "proxy certificate renewal window not shorter than its validity" --set gateway.tls.proxyCertificates.validityDays=30 --set gateway.tls.proxyCertificates.renewBeforeDays=30
echo "limits: flags rendered, out-of-bounds values refused"

grep -q 'name: fastwaf-gateway-mtls-ca$' "$work/on.yaml" || fail "no gateway CA Secret rendered"
if grep -q 'fastwaf-gateway-proxy-tls\|FASTWAF_GATEWAY_PROXY_TLS_SECRET' "$work/on.yaml"; then
  fail "a shared proxy certificate is still rendered"
fi
grep -A1 'name: FASTWAF_GATEWAY_TENANCY$' "$work/on.yaml" | grep -qF '\"allNamespaces\":false' || fail "default tenancy not passed to the controller"
grep -A1 'name: FASTWAF_GATEWAY_LIMIT_MAXIMA$' "$work/on.yaml" | grep -qF '\"udpReplyRatio\":3' || fail "default limit maxima not passed to the controller"
grep -A1 'name: FASTWAF_GATEWAY_TENANCY$' "$work/on.yaml" | grep -qF '\"proxyMaxima\":{\"cpu\":\"4\",\"memory\":\"4Gi\",\"replicas\":10,\"serviceTypes\":[\"ClusterIP\"]}' || fail "default proxy maxima not passed to the controller"
grep -A1 'name: FASTWAF_GATEWAY_LIMIT_MAXIMA$' "$work/on.yaml" | grep -qF '\"socketBufferBytes\":32768' || fail "socket buffer maximum not passed to the controller"
"$HELM" template fastwaf "$chart" "${common[@]}" --set gateway.enabled=true --set 'gateway.namespaces={app}' \
  --set gateway.tenancy.allNamespaces=true --set 'gateway.tenancy.namespaces={b,a}' --set-json 'gateway.tenancy.namespaceSelector={"matchLabels":{"team":"iot"}}' \
  --set gateway.tls.existingSecrets.controller=own-ctl --set gateway.tls.existingSecrets.ca=own-ca \
  --show-only templates/controller-deployment.yaml > "$work/tenancy.yaml"
grep -A1 'name: FASTWAF_GATEWAY_TENANCY$' "$work/tenancy.yaml" | grep -qF '\"allNamespaces\":true' || fail "tenancy.allNamespaces not passed"
grep -A1 'name: FASTWAF_GATEWAY_TENANCY$' "$work/tenancy.yaml" | grep -qF '\"namespaceSelector\":{\"matchLabels\":{\"team\":\"iot\"}}' || fail "tenancy.namespaceSelector not passed"
grep -A1 'name: FASTWAF_GATEWAY_TENANCY$' "$work/tenancy.yaml" | grep -qF '\"namespaces\":[\"a\",\"b\"]' || fail "tenancy.namespaces not passed"
grep -q 'secretName: own-ca$' "$work/tenancy.yaml" || fail "existing CA Secret not mounted"
if grep -q 'parametersRef:' "$work/on.yaml"; then
  fail "GatewayClass names a FastWafProxyConfig by default"
fi
"$HELM" template fastwaf "$chart" "${common[@]}" --set gateway.enabled=true --set 'gateway.namespaces={app}' \
  --set gateway.parametersRef.name=proxies --show-only templates/gateway-class.yaml > "$work/class.yaml"
grep -A4 'parametersRef:$' "$work/class.yaml" | grep -q "namespace: $ns\$" || fail "gateway.parametersRef not rendered"
echo "tenancy: settings, CA Secret and maxima passed to the controller"

grep -A6 '^kind: ServiceAccount$' "$work/on.yaml" | grep -q 'name: fastwaf-gateway-proxy$' || fail "no proxy ServiceAccount rendered"
grep -A1 'name: FASTWAF_GATEWAY_PROXY_SERVICE_ACCOUNT$' "$work/on.yaml" | grep -q 'value: fastwaf-gateway-proxy$' || fail "proxy ServiceAccount not passed to the controller"
grep -A1 'name: FASTWAF_GATEWAY_PROXY_SCHEDULING$' "$work/on.yaml" | grep -qF 'value: "{\"affinity\":{},\"nodeSelector\":{},\"tolerations\":[]}"' || fail "default proxy scheduling"
"$HELM" template fastwaf "$chart" "${common[@]}" --set gateway.enabled=true --set 'gateway.namespaces={app}' \
  --set gateway.proxy.nodeSelector.pool=edge --set-json 'gateway.proxy.tolerations=[{"key":"edge","operator":"Exists"}]' \
  --show-only templates/controller-deployment.yaml > "$work/scheduling.yaml"
grep -A1 'name: FASTWAF_GATEWAY_PROXY_SCHEDULING$' "$work/scheduling.yaml" | grep -qF '\"nodeSelector\":{\"pool\":\"edge\"},\"tolerations\":[{\"key\":\"edge\",\"operator\":\"Exists\"}]' || fail "proxy scheduling values not passed to the controller"
reject_limits "proxy nodeSelector with a non-string value" --set-json 'gateway.proxy.nodeSelector={"pool":1}'
echo "proxy: ServiceAccount and scheduling passed to the controller"

notes=$work/notes-chart
rm -rf "$notes"
cp -r "$chart" "$notes"
cp "$notes/templates/NOTES.txt" "$notes/files/notes.txt"
printf 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: notes\ndata:\n  notes: {{ tpl (.Files.Get "files/notes.txt") . | quote }}\n' > "$notes/templates/notes-render.yaml"
"$HELM" template fastwaf "$notes" "${common[@]}" --set gateway.enabled=true --set 'gateway.namespaces={iot,app}' --show-only templates/notes-render.yaml > "$work/notes-on.yaml"
for text in 'FastWAF Gateway' 'GatewayClass: fastwaf' 'only in: app, iot' 'fastwaf-gateway-override-editor' 'FastWafListenerPolicy'; do
  grep -qF "$text" "$work/notes-on.yaml" || fail "NOTES.txt in gateway mode lacks: $text"
done
"$HELM" template fastwaf "$notes" "${common[@]}" --show-only templates/notes-render.yaml > "$work/notes-off.yaml"
if grep -q 'FastWAF Gateway' "$work/notes-off.yaml"; then
  fail "NOTES.txt mentions the gateway with gateway.enabled=false"
fi
echo "notes: gateway section rendered only when enabled"

(cd "$repo" && FASTWAF_GATEWAY_CHART_RENDER="$work/on.yaml" FASTWAF_GATEWAY_CHART_NAMESPACES=app,iot FASTWAF_GATEWAY_CHART_RELEASE_NAMESPACE="$ns" \
  "${cargo[@]}" test -q -p fastwaf-gw-controller --lib chart_renders_ > "$work/rbac.log" 2>&1) || { cat "$work/rbac.log" >&2; fail "chart RBAC or controller settings differ from the generator"; }
echo "rbac: chart equals the generator; the controller reads the rendered settings"
echo "gateway chart check passed"
