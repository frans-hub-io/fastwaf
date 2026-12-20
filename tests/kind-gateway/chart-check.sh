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
for t in "$chart"/templates/gateway-*.yaml; do
  case "$(basename "$t")" in
    gateway-backend.yaml|gateway-monitoring.yaml) ;;
    *) only+=(--show-only "templates/$(basename "$t")") ;;
  esac
done

"$HELM" template fastwaf "$chart" "${common[@]}" > "$work/off.yaml"
if grep -q 'fastwaf-gateway-controller\|fastwafbrokerpolicies' "$work/off.yaml"; then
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
[ "$(grep -c '^kind: CustomResourceDefinition$' "$work/on.yaml")" = 2 ] || fail "expected 2 gateway CRDs"
grep -q 'controllerName: fastwaf.franshub.io/gateway' "$work/on.yaml" || fail "GatewayClass controllerName"
echo "on: $(grep -c '^kind:' "$work/on.yaml") objects"

"$HELM" template fastwaf "$chart" "${common[@]}" --set gateway.enabled=true --set 'gateway.namespaces={app}' --set gateway.crds.install=false --set gateway.controller.replicas=1 > "$work/min.yaml"
if grep -q 'name: fastwafbrokerpolicies.fastwaf.franshub.io' "$work/min.yaml"; then
  fail "gateway CRDs rendered with gateway.crds.install=false"
fi
if grep -A3 '^kind: PodDisruptionBudget$' "$work/min.yaml" | grep -q 'name: fastwaf-gateway-controller$'; then
  fail "controller PDB rendered with one replica"
fi
echo "min: $(grep -c '^kind:' "$work/min.yaml") objects"

"$HELM" template fastwaf "$chart" "${common[@]}" --set gateway.enabled=true --set 'gateway.namespaces={app}' --set metrics.prometheusRule.enabled=true \
  --set gateway.alerts.snapshotStaleSeconds=900 --show-only templates/gateway-monitoring.yaml > "$work/alerts.yaml"
for alert in FastWafGatewaySnapshotStale FastWafGatewayCertificateExpiring; do
  grep -q "alert: $alert\$" "$work/alerts.yaml" || fail "no $alert alert rendered"
done
grep -q 'fastwaf_gw_snapshot_age_seconds{namespace="'"$ns"'"}) > 900$' "$work/alerts.yaml" || fail "gateway.alerts.snapshotStaleSeconds is not used"
if "$HELM" template fastwaf "$chart" "${common[@]}" --set metrics.prometheusRule.enabled=true | grep -q 'FastWafGatewaySnapshotStale'; then
  fail "gateway alerts rendered with gateway.enabled=false"
fi
echo "alerts: gateway rules rendered with prometheusRule.enabled"

(cd "$repo" && FASTWAF_GATEWAY_CHART_RENDER="$work/on.yaml" FASTWAF_GATEWAY_CHART_NAMESPACES=app,iot FASTWAF_GATEWAY_CHART_RELEASE_NAMESPACE="$ns" \
  "${cargo[@]}" test -q -p fastwaf-gw-controller --lib rbac::tests::chart_renders_the_generated_rbac > "$work/rbac.log" 2>&1) || { cat "$work/rbac.log" >&2; fail "chart RBAC differs from the generator"; }
echo "rbac: chart equals the generator"
echo "gateway chart check passed"
