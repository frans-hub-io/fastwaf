#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
chart="$root/deploy/helm/fastwaf"
helm="${HELM:-helm}"
kubeconform="${KUBECONFORM:-kubeconform}"
python="${PYTHON:-python3}"
k8s_version="${K8S_VERSION:-1.35.0}"
namespace="${CHART_NAMESPACE:-fastwaf-system}"
work="${WORK_DIR:-}"
if [ -z "$work" ]; then
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
fi
k8s_schemas="${K8S_SCHEMA_DIR:-$work/k8s-schemas}"
crd_schemas="${CRD_SCHEMA_DIR:-$work/crd-schemas}"
schema_repo="https://raw.githubusercontent.com/yannh/kubernetes-json-schema"
schema_commit="${K8S_SCHEMA_COMMIT:-8f3a9bddccbbf525cf0ec3580f752659011e1fa8}"
k8s_kinds="deployment-apps-v1 service-v1 serviceaccount-v1 configmap-v1 secret-v1 clusterrole-rbac-v1 clusterrolebinding-rbac-v1 role-rbac-v1 rolebinding-rbac-v1 networkpolicy-networking-v1 poddisruptionbudget-policy-v1 horizontalpodautoscaler-autoscaling-v2 namespace-v1 job-batch-v1 cronjob-batch-v1 statefulset-apps-v1"
k8s_local_kinds="customresourcedefinition-apiextensions-v1 _definitions"
crd_sources=(
  "cert-manager.crds.yaml|https://github.com/cert-manager/cert-manager/releases/download/v1.21.3/cert-manager.crds.yaml|29810b2a84c8ee0731a79679ee1dfd7e93cd750eb0244542eec47fa8700f2749"
  "monitoring-servicemonitors.yaml|https://raw.githubusercontent.com/prometheus-operator/prometheus-operator/v0.95.2/example/prometheus-operator-crd/monitoring.coreos.com_servicemonitors.yaml|373fabaf6f5b68c5a155fa94486d4e8a2863c4aa6478b066a62d0767cd86ab1f"
  "monitoring-prometheusrules.yaml|https://raw.githubusercontent.com/prometheus-operator/prometheus-operator/v0.95.2/example/prometheus-operator-crd/monitoring.coreos.com_prometheusrules.yaml|76c6ed5e3e4fb1fd500506e21d33c6753e912e4380aef8f29960702d59ec81eb"
  "gateway-api-standard.yaml|https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml|4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1"
  "keda-crds.yaml|https://github.com/kedacore/keda/releases/download/v2.21.1/keda-2.21.1-crds.yaml|a4da97cdcb2ed132de343221aea13e505f0e5151e063840b0eca775cd4e17cfb"
)
eg_crds_url="https://github.com/envoyproxy/gateway/releases/download/v1.10.0/envoy-gateway-crds.yaml"
eg_crds_sum="c3cdee42c9224968d2d3174da16cdb3260711b15355be651fe7b25031e4006b5"
capabilities=(--api-versions cert-manager.io/v1/Certificate --api-versions cert-manager.io/v1/Issuer --api-versions monitoring.coreos.com/v1/ServiceMonitor --api-versions monitoring.coreos.com/v1/PrometheusRule)
render=(template fastwaf "$chart" --namespace "$namespace" --kube-version "$k8s_version")

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "== CRD sync"
"$root/scripts/sync-chart-crds.sh" --check

echo "== rule feed key"
cmp "$root/rules/feed.pub" "$chart/files/feed.pub" || fail "deploy/helm/fastwaf/files/feed.pub is not rules/feed.pub"

echo "== helm lint"
"$helm" lint --strict "$chart" --kube-version "$k8s_version" --namespace "$namespace"
for values in "$chart"/ci/*-values.yaml; do
  "$helm" lint --strict "$chart" --kube-version "$k8s_version" --namespace "$namespace" -f "$values" >/dev/null \
    || fail "helm lint with $(basename "$values")"
  echo "lint ok: $(basename "$values")"
done

echo "== helm template"
out="$work/rendered"
mkdir -p "$out"
for values in "$chart"/ci/*-values.yaml; do
  name="$(basename "$values" -values.yaml)"
  "$helm" "${render[@]}" -f "$values" > "$out/$name.yaml"
  echo "rendered $name: $(grep -c '^kind:' "$out/$name.yaml") objects"
done
"$helm" "${render[@]}" "${capabilities[@]}" -f "$chart/ci/default-values.yaml" > "$out/auto-cert-manager.yaml"
grep -q '^kind: Certificate$' "$out/auto-cert-manager.yaml" || fail "tls.internal.mode auto did not pick cert-manager"
grep -q '^kind: Secret$' "$out/default.yaml" || fail "tls.internal.mode auto without cert-manager did not render Helm certificates"
echo "rendered auto-cert-manager: $(grep -c '^kind:' "$out/auto-cert-manager.yaml") objects"
"$helm" "${render[@]}" -f "$chart/ci/cert-manager-values.yaml" --set tls.internal.certManager.issuerRef.name=org-ca \
  --set tls.internal.certManager.issuerRef.kind=ClusterIssuer > "$out/cert-manager-issuer.yaml"
grep -q 'name: org-ca' "$out/cert-manager-issuer.yaml" || fail "certManager.issuerRef is not used for the data-plane certificate"
echo "rendered cert-manager-issuer: $(grep -c '^kind:' "$out/cert-manager-issuer.yaml") objects"

echo "== one controller version at a time"
strategy="$("$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" --show-only templates/controller-deployment.yaml | grep -A4 '^  strategy:$')"
{ grep -q '^      maxUnavailable: 100%$' <<<"$strategy" && grep -q '^      maxSurge: 0$' <<<"$strategy"; } || fail "the old controller is not stopped before the new one starts"

echo "== rights only for the gateways in use"
declare -A glue_kinds=([envoyGateway]=envoyextensionpolicies [kgateway]=gatewayextensions [istio]=envoyfilters [traefik]=middlewares)
for used in "${!glue_kinds[@]}"; do
  switches=()
  for kind in "${!glue_kinds[@]}"; do
    [ "$kind" = "$used" ] || switches+=(--set-string "controller.config.gateways.$kind=off")
  done
  "$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" "${switches[@]}" --show-only templates/controller-rbac.yaml > "$work/rbac-$used.yaml"
  for kind in "${!glue_kinds[@]}"; do
    if grep -q "${glue_kinds[$kind]}" "$work/rbac-$used.yaml"; then granted=yes; else granted=no; fi
    if [ "$kind" = "$used" ]; then expected=yes; else expected=no; fi
    [ "$granted" = "$expected" ] || fail "with only $used on, write access to ${glue_kinds[$kind]} is $granted"
  done
done

echo "== payload capture (Enterprise)"
[ "$(grep -c '"payloadCapture": {' "$out/enterprise.yaml")" = 2 ] || fail "payloadCapture is not rendered into both the controller and the data-plane configuration"
grep -q '"perPodPerSecond": 3' "$out/enterprise.yaml" || fail "payloadCapture.perPodPerSecond is not passed to the data plane"
grep -q '"namespaces": \[' "$out/enterprise.yaml" || fail "payloadCapture key namespaces are not passed to the controller"
if grep -q '"payloadCapture"' "$out/default.yaml"; then fail "payloadCapture is rendered without edition enterprise and payloadCapture.enabled"; fi

echo "== address databases"
grep -q '"networkDatabase": "/etc/fastwaf/geo/networks/asn.mmdb"' "$out/enterprise.yaml" || fail "geo databases are not passed to the data plane"
grep -q 'claimName: address-databases' "$out/enterprise.yaml" || fail "geo.volume is not mounted"
if "$helm" "${render[@]}" --set geo.countryDatabase=country.mmdb >/dev/null 2>&1; then fail "accepted: a geo database without a volume"; fi

echo "== webhook secrets"
"$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" --set 'webhooks.secrets={shop-webhooks}' > "$out/webhooks.yaml"
[ "$(grep -c 'mountPath: /etc/fastwaf/webhooks/shop-webhooks' "$out/webhooks.yaml")" -ge 1 ] || fail "webhooks.secrets is not mounted"
grep -q '"directory": "/etc/fastwaf/webhooks"' "$out/webhooks.yaml" || fail "webhooks.secrets is not passed to the data plane"
grep -q '"webhookSecrets": \[' "$out/webhooks.yaml" || fail "webhooks.secrets is not passed to the controller"

echo "== shared rate limits (Enterprise)"
grep -q '"passwordFile": "/etc/fastwaf/valkey/password"' "$out/enterprise.yaml" || fail "the Valkey password file is not passed to the data plane"
grep -q '"sharedDataPlane": true' "$out/enterprise.yaml" || fail "the controller is not told about the shared store"
grep -q 'cidr: 198.51.100.20/32' "$out/enterprise.yaml" || fail "networkPolicy.valkeyEgress is not used"
if grep -q 'valkey' "$out/default.yaml"; then fail "Valkey settings are rendered without dataplane.distributedRateLimits.enabled"; fi
reject_valkey() {
  local why="$1"
  shift
  if "$helm" "${render[@]}" -f "$chart/ci/enterprise-values.yaml" "$@" >/dev/null 2>&1; then
    fail "accepted: $why"
  fi
  echo "rejected: $why"
}
reject_valkey "a store without its URL" --set dataplane.distributedRateLimits.url=
reject_valkey "credentials in the store URL" --set dataplane.distributedRateLimits.url=redis://a:b@valkey.example.com
reject_valkey "a store without a key Secret" --set dataplane.distributedRateLimits.keySecret=null
reject_valkey "a store without its egress rule" --set networkPolicy.valkeyEgress=null
reject_valkey "a store in Community" --set edition=community --set license.existingSecret=

echo "== console (Enterprise)"
if grep -q 'fastwaf-console' "$out/default.yaml" "$out/enterprise.yaml"; then fail "the console is rendered without console.enabled"; fi
console_out="$work/console"
mkdir -p "$console_out"
c="$out/console.yaml"
grep -q '^kind: Deployment$' "$c" || fail "console fixture rendered no Deployment"
grep -A1 -- '- console$' "$c" | grep -q -- '- serve$' || fail "the console Deployment does not run fastwaf console serve"
grep -q 'helm.sh/hook: pre-install,pre-upgrade' "$c" || fail "the migration Job is not a pre-install/pre-upgrade hook"
grep -A1 -- '- console$' "$c" | grep -q -- '- migrate$' || fail "the migration Job does not run fastwaf console migrate"
grep -q 'resourceNames: \[fastwaf-entitlements, fastwaf-feed-state\]' "$c" || fail "the console Role does not name the entitlements and the feed state ConfigMap"
grep -q '^  name: fastwaf-dataplane-console$' "$c" || fail "no data-plane NetworkPolicy for the console on 9444"
grep -q '"decision-stream": {' "$c" || fail "the console does not turn on the data-plane decision stream"
grep -q '"payloadBytesPerMinute": 1048576' "$c" || fail "console.ingest.payloadBytesPerMinute is not passed to the collector in bytes"
grep -q '"ringBytes": 16777216' "$c" || fail "console.ingest.ringBytes is not passed to the decision stream in bytes"
grep -q '"san": "fastwaf-console-collector.fastwaf-console.svc"' "$c" || fail "the data plane does not accept the console collector SAN"
grep -q 'mountPath: /etc/fastwaf/console-ca' "$c" || fail "the data plane does not mount the console CA"
if grep -q 'decision-stream\|console-ca' "$out/enterprise.yaml"; then fail "the decision stream or the console CA is rendered without the console"; fi
grep -q '"engine": "greptimedb"' "$c" || fail "store.events.engine greptimedb is not rendered"
grep -q 'image: docker.io/franshub/fastwaf-enterprise:0.5.1@sha256:1111' "$c" || fail "console.image.tag/digest are not used"
grep -q '^kind: HTTPRoute$' "$c" || fail "console.route did not render an HTTPRoute"
t="$out/console-trial.yaml"
grep -q '^kind: StatefulSet$' "$t" || fail "the trial database is not rendered"
grep -q -- '- name: PGUSER$' "$t" || fail "the trial database probes do not connect as the trial login (pg_isready would log a missing role on every probe)"
grep -q '^kind: Namespace$' "$t" || fail "console.createNamespace did not render the Namespace"
if grep -q '^kind: Job$' "$t"; then fail "the trial database renders a migration Job (it migrates in an init container)"; fi
if grep -q '"events":.*"engine"' "$t"; then fail "store.events is rendered for the PostgreSQL engine"; fi
grep -q '^      serviceAccountName: fastwaf-console-db$' "$t" || fail "the trial database pod has no dedicated serviceAccountName"
grep -q -- '^  name: fastwaf-console-db$' "$t" || fail "the trial database ServiceAccount is not rendered"
grep -q '^      automountServiceAccountToken: false$' "$t" || fail "the trial database pod mounts a ServiceAccount token"
"$helm" "${render[@]}" -f "$chart/ci/console-trial-values.yaml" --set console.database.trial.serviceAccount.name=pg-trial \
  --set 'console.database.trial.serviceAccount.annotations.example\.com/role=db' > "$console_out/trial-sa-name.yaml"
grep -q '^      serviceAccountName: pg-trial$' "$console_out/trial-sa-name.yaml" || fail "console.database.trial.serviceAccount.name is not used by the pod"
grep -q '^  name: pg-trial$' "$console_out/trial-sa-name.yaml" || fail "console.database.trial.serviceAccount.name is not used for the ServiceAccount"
grep -q 'example.com/role: db' "$console_out/trial-sa-name.yaml" || fail "console.database.trial.serviceAccount.annotations are not rendered"
"$helm" "${render[@]}" -f "$chart/ci/console-trial-values.yaml" --set console.database.trial.serviceAccount.create=false \
  --set console.database.trial.serviceAccount.name=existing-pg > "$console_out/trial-sa-existing.yaml"
grep -q '^      serviceAccountName: existing-pg$' "$console_out/trial-sa-existing.yaml" || fail "an existing trial database ServiceAccount is not used"
[ "$(grep -c '^kind: ServiceAccount$' "$console_out/trial-sa-existing.yaml")" -eq "$(($(grep -c '^kind: ServiceAccount$' "$t") - 1))" ] || fail "serviceAccount.create=false still renders the trial database ServiceAccount"
"$helm" "${render[@]}" -f "$chart/ci/console-values.yaml" --set tls.internal.mode=helm --set console.tls.dataPlaneCaBundle= > "$console_out/first-install-helm.yaml"
"$python" "$root/scripts/chart-console-collector-check.py" "$console_out/first-install-helm.yaml" || fail "the console collector is not configured on a first install with tls.internal.mode helm"
"$helm" "${render[@]}" "${capabilities[@]}" -f "$chart/ci/console-values.yaml" --set console.tls.mode=auto > "$out/console-cert-manager.yaml"
grep -q '^  name: fastwaf-console-ca$' "$out/console-cert-manager.yaml" || fail "console.tls.mode auto did not pick cert-manager"
grep -q 'secretName: fastwaf-console-ca' "$out/console-cert-manager.yaml" || fail "the console CA Issuer is not rendered"
"$helm" "${render[@]}" -f "$chart/ci/console-values.yaml" --set console.createNamespace=true > "$console_out/create-ns.yaml"
grep -q 'helm.sh/hook: post-install,post-upgrade' "$console_out/create-ns.yaml" || fail "the migration hook does not wait for a namespace the release creates"
reject_console() {
  local why="$1"
  shift
  if "$helm" "${render[@]}" -f "$chart/ci/console-values.yaml" "$@" >/dev/null 2>&1; then
    fail "accepted: $why"
  fi
  echo "rejected: $why"
}
reject_console "console on community" --set edition=community --set license.existingSecret=
reject_console "console without clusterName" --set console.clusterName=
reject_console "console image of another minor" --set console.image.tag=0.1.0
reject_console "console in the release namespace" --set console.namespace=fastwaf-system
reject_console "console without a sign-in method" --set console.oidc.issuerUrl=
reject_console "console OIDC without publicUrl" --set console.publicUrl=
reject_console "console database without the owner login" --set console.database.external.existingSecrets.owner=
reject_console "trial database ServiceAccount that is neither created nor named" --set console.database.mode=trial \
  --set console.database.trial.existingSecret=db --set console.database.events.engine=postgres --set console.database.trial.serviceAccount.create=false
reject_console "trial database with GreptimeDB" --set console.database.mode=trial --set console.database.trial.existingSecret=db
reject_console "GreptimeDB without endpoints" --set console.database.events.greptimedb.sqlEndpoint=
reject_console "GreptimeDB with some logins only" --set console.database.events.greptimedb.existingSecrets.api=
reject_console "console tls existing without a CA bundle" --set console.tls.mode=existing --set console.tls.existingSecret=x
reject_console "console route without parentRefs" --set 'console.route.parentRefs=null'
reject_console "console network policy without ingressFrom" --set 'console.networkPolicy.ingressFrom=null'
reject_console "unknown console key" --set console.unknown=1
reject_console "console events retention above 90 days" --set console.events.retentionDays=120
reject_console "decision stream ring size that is not whole bytes" --set-string console.ingest.ringBytes=1.5Mi
echo "console ok: off by default, Deployment, hook Job, RBAC by name, 9444 policy, decision stream, engines, trial, cert-manager"

echo "== monitoring"
monitoring_args=(--set metrics.serviceMonitor.enabled=true --set metrics.prometheusRule.enabled=true --set metrics.dashboard.configMap=true)
"$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" "${monitoring_args[@]}" > "$out/monitoring-community.yaml"
grep -q '^kind: ServiceMonitor$' "$out/monitoring-community.yaml" || fail "metrics.serviceMonitor.enabled did not render a ServiceMonitor"
grep -q '^  name: fastwaf-dashboard$' "$out/monitoring-community.yaml" || fail "metrics.dashboard.configMap did not render the dashboard ConfigMap"
"$python" "$root/scripts/chart-alerts-check.py" "$out/monitoring-community.yaml" || fail "alert rules (community)"
"$helm" "${render[@]}" -f "$chart/ci/enterprise-values.yaml" "${monitoring_args[@]}" > "$out/monitoring-enterprise.yaml"
"$python" "$root/scripts/chart-alerts-check.py" "$out/monitoring-enterprise.yaml" --enterprise || fail "alert rules (enterprise)"
if grep -q 'FastWafLicenseExpiring' "$out/monitoring-community.yaml"; then fail "the license alert is rendered on community"; fi
grep -q 'pod=~"fastwaf-dataplane-.+", container="dataplane"' "$out/monitoring-community.yaml" || fail "the memory alert is not restricted to the data-plane container"
grep -q '> 0.85$' "$out/monitoring-community.yaml" || fail "the memory alert ratio does not default to 0.85"
"$helm" "${render[@]}" -f "$chart/ci/enterprise-values.yaml" "${monitoring_args[@]}" --namespace shop-waf \
  --set metrics.prometheusRule.memoryHighRatio=0.9 --set metrics.prometheusRule.memoryHighFor=7m \
  --set metrics.prometheusRule.policyNotProgrammedFor=40m --set metrics.prometheusRule.licenseExpiringFor=3h \
  --set metrics.prometheusRule.licenseExpiringDays=14 > "$work/monitoring-custom.yaml"
"$python" "$root/scripts/chart-alerts-check.py" "$work/monitoring-custom.yaml" --enterprise || fail "alert rules (custom values)"
grep -q '> 0.9$' "$work/monitoring-custom.yaml" || fail "metrics.prometheusRule.memoryHighRatio is not used"
grep -q 'namespace="shop-waf", pod=~"fastwaf-dataplane-.+"' "$work/monitoring-custom.yaml" || fail "the memory alert is not restricted to the release namespace"
[ "$(grep -c '^          for: 7m$' "$work/monitoring-custom.yaml")" = 1 ] || fail "metrics.prometheusRule.memoryHighFor is not used"
[ "$(grep -c '^          for: 40m$' "$work/monitoring-custom.yaml")" = 1 ] || fail "metrics.prometheusRule.policyNotProgrammedFor is not used"
[ "$(grep -c '^          for: 3h$' "$work/monitoring-custom.yaml")" = 1 ] || fail "metrics.prometheusRule.licenseExpiringFor is not used"
grep -q '< 1209600$' "$work/monitoring-custom.yaml" || fail "metrics.prometheusRule.licenseExpiringDays is not used"
reject_monitoring() {
  local why="$1"
  shift
  if "$helm" "${render[@]}" -f "$chart/ci/enterprise-values.yaml" "${monitoring_args[@]}" "$@" >/dev/null 2>&1; then
    fail "accepted: $why"
  fi
  echo "rejected: $why"
}
reject_monitoring "memory ratio above 1" --set metrics.prometheusRule.memoryHighRatio=1.5
reject_monitoring "memory ratio 0" --set metrics.prometheusRule.memoryHighRatio=0
reject_monitoring "license window of 0 days" --set metrics.prometheusRule.licenseExpiringDays=0
reject_monitoring "alert duration that is not a duration" --set metrics.prometheusRule.policyNotProgrammedFor=soon
reject_monitoring "unknown prometheusRule key" --set metrics.prometheusRule.unknown=1
echo "monitoring ok: ServiceMonitor, dashboard, alert rules and their values, community without the license alert"

echo "== FastWAF objects"
for crd in fastwafpolicies fastwafapispecs fastwafrulesets fastwafinstallations; do
  grep -q "^  name: $crd.fastwaf.franshub.io$" "$out/default.yaml" || fail "the CRD $crd is not rendered by default"
done
packs_out="$work/cve-packs"
mkdir -p "$packs_out"
config_render() {
  "$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" "$@" --show-only templates/configmaps.yaml > "$packs_out/config.yaml"
}
config_render
grep -q '"default": "on"' "$packs_out/config.yaml" || fail "the CVE rule packs do not apply by default"
grep -q '"source": "builtin"' "$packs_out/config.yaml" || fail "the controller does not install the CVE rule packs by default"
for f in "$root"/rules/cve/*.yaml; do
  name="$(basename "$f" .yaml)"
  grep -q "^          \"$name\": {$" "$packs_out/config.yaml" || fail "cvePacks.packs has no entry for the pack $name"
done
config_render --set cvePacks.packs.strapi.action=Log --set cvePacks.packs.drupal.enabled=false
grep -q '"action": "Log"' "$packs_out/config.yaml" || fail "cvePacks.packs.strapi.action=Log does not reach the controller"
grep -q '"enabled": false' "$packs_out/config.yaml" || fail "cvePacks.packs.drupal.enabled=false does not reach the controller"
for off in cvePacks.default=false cvePacks.install=false; do
  config_render --set "$off"
  grep -q '"default": "off"' "$packs_out/config.yaml" || fail "$off did not turn the default packs off"
done
grep -q '"source": "external"' "$packs_out/config.yaml" || fail "cvePacks.install=false still installs packs"
config_render --set cvePacks.source=external
grep -q '"default": "on"' "$packs_out/config.yaml" || fail "external packs do not apply by default"
grep -q '"source": "external"' "$packs_out/config.yaml" || fail "cvePacks.source=external does not reach the controller"
"$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" \
  --set 'cvePacks.referenceGrantNamespaces={shop}' --show-only templates/cve-packs.yaml > "$packs_out/grant.yaml"
grep -q '^kind: ReferenceGrant$' "$packs_out/grant.yaml" || fail "cvePacks.referenceGrantNamespaces did not render a ReferenceGrant"
grep -q '^      kind: FastWafRuleSet$' "$packs_out/grant.yaml" || fail "the ReferenceGrant does not name FastWafRuleSet"
config_render --set dataplane.config.evaluation.queueTimeoutMillis=250 --set dataplane.config.audit.stdout=false \
  --set dataplane.config.clientIp.trustedHops=1 --set dataplane.config.clientIp.gateways.istio.trustedHops=2
for want in '"queueTimeoutMillis": 250' '"auditStdout": false' '"clientIpDefault": {' '"clientIpGateways": {'; do
  grep -qF "$want" "$packs_out/config.yaml" || fail "the data-plane defaults do not reach the controller ($want)"
done
"$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" --show-only templates/controller-rbac.yaml > "$packs_out/rbac.yaml"
if grep -A1 'resources: \[httproutes\]' "$packs_out/rbac.yaml" | grep -q patch; then fail "the controller may patch HTTPRoutes by default"; fi
"$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" --set controller.allowRoutePatch=true --show-only templates/controller-rbac.yaml > "$packs_out/rbac-patch.yaml"
grep -A1 'resources: \[httproutes\]' "$packs_out/rbac-patch.yaml" | grep -q patch || fail "controller.allowRoutePatch does not grant the HTTPRoute patch"
"$python" - "$out"/*.yaml <<'PY' || fail "a role writes FastWafInstallation objects"
import re
import sys

for path in sys.argv[1:]:
    for doc in re.split(r"(?m)^---\s*$", open(path, encoding="utf-8").read()):
        if not re.search(r"(?m)^kind: (Cluster)?Role$", doc):
            continue
        for rule in re.split(r"(?m)^  - apiGroups:", doc)[1:]:
            resources = re.search(r"resources: \[(.*?)\]", rule, re.S)
            names = [r.strip() for r in resources.group(1).split(",")] if resources else []
            verbs = set(re.findall(r"[a-z]+", rule.split("verbs:")[1])) if "verbs:" in rule else set()
            if ("fastwafinstallations" in names or "'*'" in rule) and verbs - {"get", "list", "watch"}:
                sys.exit(f"{path}: {rule}")
PY
echo "objects ok: four CRDs, packs installed by the controller, stages, opt-out, external, ReferenceGrant, defaults, route patch right"

echo "== rule feed"
feed_out="$work/feed"
mkdir -p "$feed_out"
feed_render() {
  local name="$1"
  shift
  "$helm" "${render[@]}" "$@" > "$feed_out/$name.yaml"
}
feed_is_on() { grep -q '^          "enabled": true,$' <(grep -A1 '^        "feed": {$' "$feed_out/$1.yaml") && grep -q '^kind: CronJob$' "$feed_out/$1.yaml"; }
feed_is_off() { ! grep -q 'fastwaf-feed' "$feed_out/$1.yaml" && ! grep -q '^        "feed": {$' "$feed_out/$1.yaml"; }
default_values=(-f "$chart/ci/default-values.yaml")
feed_render on "${default_values[@]}"
feed_is_on on || fail "the rule feed is not on by default"
grep -q '^      oci: ghcr.io/frans-hub-io/fastwaf-feed:stable$' "$feed_out/on.yaml" || fail "the default source is not the FransHub feed"
while read -r line; do
  grep -qF "    $line" "$feed_out/on.yaml" || fail "the shipped key is not used"
done < "$root/rules/feed.pub"
feed_render enterprise-default "${default_values[@]}" --set edition=enterprise
feed_is_on enterprise-default || fail "the rule feed is not on by default with edition enterprise"
for off in feed.enabled=false cvePacks.install=false cvePacks.source=external feed.virtualPatches.enabled=false; do
  feed_render off "${default_values[@]}" --set "$off"
  feed_is_off off || fail "$off did not turn the rule feed off"
done
feed_render external "${default_values[@]}" --set cvePacks.source=external --set feed.enabled=true
feed_is_on external || fail "feed.enabled=true with external packs does not render the feed"
grep -q '^      builtinFirst: true$' "$feed_out/on.yaml" || fail "the rule feed does not wait for the built-in packs"
grep -q '^      builtinFirst: false$' "$feed_out/external.yaml" || fail "the rule feed waits for a controller that writes no packs"
feed_render reputation "${default_values[@]}" --set feed.ipReputation.enabled=true
grep -q '^    entitlementsFile: ' "$feed_out/reputation.yaml" || fail "IP reputation cannot read the entitlements"
if grep -q 'entitlementsFile' "$feed_out/on.yaml"; then fail "the packs read the entitlements"; fi
schedule_of() { "$helm" template "$1" "$chart" --namespace "$2" --kube-version "$k8s_version" "${default_values[@]}" --show-only templates/feed.yaml | grep '^  schedule:'; }
[ "$(schedule_of a shop)" = "$(schedule_of a shop)" ] || fail "the schedule of the rule feed changes between renders"
declare -A schedules=()
for name in a b c d e f g h; do
  line="$(schedule_of "$name" shop)"
  grep -Eq '^  schedule: "[0-9]+ [0-9]+,[0-9]+,[0-9]+,[0-9]+ \* \* \*"$' <<<"$line" || fail "the schedule of the rule feed is not every six hours: $line"
  schedules["$line"]=1
done
[ "${#schedules[@]}" -ge 6 ] || fail "releases check the rule feed at the same time"
feed_render secret "${default_values[@]}" --set feed.source.credentials=true --set-string feed.source.existingSecret=123
grep -q '^ *secretName: "123"$' "$feed_out/secret.yaml" || fail "the Secret of the rule feed is not rendered as a string"
for key in feed.source.existingSecret otel.tls.existingSecret otel.headers.existingSecret challenge.existingSecret \
  tls.internal.existingSecrets.controller gateway.tls.existingSecrets.ca; do
  if "$helm" "${render[@]}" "${default_values[@]}" --set-string "$key=Not a name" > /dev/null 2> "$feed_out/error.txt"; then
    fail "$key accepts a name that no Secret can have"
  fi
  grep -qi 'pattern' "$feed_out/error.txt" || fail "$key is not refused by the schema"
done
if "$helm" "${render[@]}" "${default_values[@]}" --set feed.enabled=true --set feed.virtualPatches.enabled=false >/dev/null 2>&1; then
  fail "a rule feed without anything to install is accepted"
fi
echo "rule feed ok: on by default, off switches, key, schedule"

echo "== gateway TLS"
gw_out="$work/gateway-tls"
mkdir -p "$gw_out"
gw_render() {
  local name="$1"
  shift
  "$helm" "${render[@]}" "$@" > "$gw_out/$name.yaml"
}
gw_check() {
  local file="$1"
  shift
  "$python" "$root/scripts/chart-gateway-tls-check.py" "$file" "$@" || fail "gateway TLS assertions ($(basename "$file"))"
}
gw_render off -f "$chart/ci/default-values.yaml"
gw_check "$gw_out/off.yaml" off
gw_render helm -f "$chart/ci/gateway-tls-values.yaml"
gw_check "$gw_out/helm.yaml" on --mode helm --client-namespaces fastwaf-system,istio-ingress,shop --backend yes --client-auth required --listeners grpc,http
gw_render helm-auto -f "$chart/ci/gateway-tls-values.yaml" --set tls.gateway.mode=auto --set tls.gateway.envoyGateway.backend=auto
gw_check "$gw_out/helm-auto.yaml" on --mode helm --client-namespaces fastwaf-system,istio-ingress,shop --backend no --client-auth required --listeners grpc,http
gw_render helm-auto-eg -f "$chart/ci/gateway-tls-values.yaml" --set tls.gateway.mode=auto --set tls.gateway.envoyGateway.backend=auto \
  --api-versions gateway.envoyproxy.io/v1alpha1/Backend
gw_check "$gw_out/helm-auto-eg.yaml" on --mode helm --client-namespaces fastwaf-system,istio-ingress,shop --backend yes --client-auth required --listeners grpc,http
gw_render helm-no-backend -f "$chart/ci/gateway-tls-values.yaml" --set tls.gateway.envoyGateway.backend=false \
  --api-versions gateway.envoyproxy.io/v1alpha1/Backend
gw_check "$gw_out/helm-no-backend.yaml" on --mode helm --client-namespaces fastwaf-system,istio-ingress,shop --backend no --client-auth required --listeners grpc,http
gw_render auto-cert-manager -f "$chart/ci/gateway-tls-values.yaml" --set tls.gateway.mode=auto --set tls.gateway.clientSecretNamespaces=null \
  "${capabilities[@]}"
gw_check "$gw_out/auto-cert-manager.yaml" on --mode certManager --client-namespaces fastwaf-system --backend yes --client-auth required --listeners grpc,http --own-ca
gw_render cert-manager -f "$chart/ci/gateway-tls-cert-manager-values.yaml"
gw_check "$gw_out/cert-manager.yaml" on --mode certManager --client-namespaces fastwaf-system,shop --backend no --client-auth optional --listeners http --issuer ClusterIssuer/org-ca
gw_render cert-manager-own-ca -f "$chart/ci/gateway-tls-cert-manager-values.yaml" --set tls.gateway.certManager.issuerRef=null \
  --set tls.gateway.clientSecretNamespaces=null --set tls.gateway.clientAuth=required --set 'tls.gateway.listeners={grpc,http}'
gw_check "$gw_out/cert-manager-own-ca.yaml" on --mode certManager --client-namespaces fastwaf-system --backend no --client-auth required --listeners grpc,http --own-ca
gw_render existing -f "$chart/ci/gateway-tls-existing-values.yaml"
gw_check "$gw_out/existing.yaml" on --mode existingSecret --existing org-fastwaf-gateway-server --backend no --client-auth none --listeners grpc,http --istio-mode istioMutual
"$python" "$root/scripts/chart-gateway-tls-check.py" --same-kind NetworkPolicy "$gw_out/off.yaml" "$gw_out/helm.yaml" "$gw_out/existing.yaml" \
  || fail "gateway TLS changed the NetworkPolicy"
echo "gateway TLS ok: off, helm, auto, auto with the Backend API, certManager, own CA, existingSecret, NetworkPolicy unchanged"
echo "== data-plane autoscaling"
as_out="$work/autoscaling"
mkdir -p "$as_out"
as_render() { "$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" --show-only templates/dataplane-autoscaling.yaml "$@"; }
as_render > "$as_out/default.yaml"
grep -q '^kind: HorizontalPodAutoscaler$' "$as_out/default.yaml" || fail "autoscaling is not on by default"
grep -q '^  minReplicas: 2$' "$as_out/default.yaml" || fail "the default HPA does not keep two replicas"
grep -q 'name: cpu$' "$as_out/default.yaml" || fail "the default HPA does not scale on CPU"
grep -q 'stabilizationWindowSeconds: 300' "$as_out/default.yaml" || fail "the default HPA scales down without a stabilization window"
if "$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" --show-only templates/dataplane-deployment.yaml | grep -q '^  replicas:'; then
  fail "the data-plane Deployment sets replicas while an autoscaler owns them"
fi
as_render -f "$chart/ci/keda-values.yaml" > "$as_out/keda.yaml"
grep -q '^kind: ScaledObject$' "$as_out/keda.yaml" || fail "mode keda did not render a ScaledObject"
if grep -q '^kind: HorizontalPodAutoscaler$' "$as_out/keda.yaml"; then fail "mode keda also rendered an HPA"; fi
grep -q 'sum(rate(fastwaf_busy_seconds_total{namespace=\\"fastwaf-system\\",pod=~\\"fastwaf-dataplane-.+\\"}\[30s\])) / avg(fastwaf_cpus' "$as_out/keda.yaml" \
  || fail "mode keda does not scale on the saturation ratio of the data-plane pods"
grep -q '\* clamp(histogram_quantile(0.95, sum by (le) (rate(fastwaf_admission_delay_seconds_bucket{[^}]*}\[30s\]))) / 0.01, 1, 2)' "$as_out/keda.yaml" \
  || fail "mode keda does not boost the saturation by the admission delay above its target"
[ "$(grep -c 'type: prometheus$' "$as_out/keda.yaml")" -eq 2 ] || fail "mode keda renders other than the saturation and the enabled WAF-time triggers"
grep -q 'fastwaf_request_duration_seconds_bucket' "$as_out/keda.yaml" || fail "the WAF-time trigger is not rendered when enabled"
grep -q 'behavior: currentReplicasIfHigher' "$as_out/keda.yaml" || fail "mode keda has no fallback"
if grep -A1 'horizontalPodAutoscalerConfig:' "$as_out/keda.yaml" | grep -q 'name:'; then
  fail "the KEDA HPA takes the chart HPA's name: switching from keda to cpu would let KEDA delete the new HPA"
fi
grep -q 'type: cpu$' "$as_out/keda.yaml" || fail "cpuBackstop did not add a CPU trigger"
as_render -f "$chart/ci/keda-values.yaml" --set dataplane.autoscaling.cpuBackstop=false \
  --set dataplane.autoscaling.admissionDelay.enabled=false > "$as_out/keda-saturation-only.yaml"
if grep -q -e 'type: cpu$' -e 'admission_delay' "$as_out/keda-saturation-only.yaml"; then
  fail "disabled KEDA triggers are still rendered"
fi
as_render -f "$chart/ci/prometheus-adapter-values.yaml" > "$as_out/adapter.yaml"
grep -q 'name: fastwaf_saturation$' "$as_out/adapter.yaml" || fail "mode prometheusAdapter does not use the saturation metric"
grep -q 'averageValue: 700m$' "$as_out/adapter.yaml" || fail "mode prometheusAdapter does not target saturation 0.7"
[ "$(grep -c '^    - type: Pods$' "$as_out/adapter.yaml")" -eq 1 ] || fail "mode prometheusAdapter renders other than one Pods metric"
if grep -q 'name: cpu$' "$as_out/adapter.yaml"; then fail "mode prometheusAdapter scales on CPU without cpuBackstop"; fi
"$helm" "${render[@]}" -f "$chart/ci/minimal-values.yaml" --show-only templates/dataplane-deployment.yaml | grep -q '^  replicas: 1$' \
  || fail "autoscaling.enabled=false does not restore dataplane.replicas"
echo "autoscaling ok: cpu by default, keda, prometheusAdapter, disabled"

echo "== gateway mode"
gm_out="$work/gateway-mode"
mkdir -p "$gm_out"
gw_on=(--set gateway.enabled=true --set 'gateway.namespaces={app}')
gw_only=("${gw_on[@]}" --set dataplane.enabled=false)
gm_render() {
  local name="$1"
  shift
  "$helm" "${render[@]}" "$@" > "$gm_out/$name.yaml"
}
gm_render both -f "$chart/ci/default-values.yaml" "${gw_on[@]}"
gm_render only "${gw_only[@]}"
gm_render only-default-network-policy "${gw_only[@]}" --set metrics.serviceMonitor.enabled=true --set 'networkPolicy.metricsFrom[0].podSelector.matchLabels.app=prometheus'
gm_render only-enterprise -f "$chart/ci/default-values.yaml" "${gw_only[@]}" --set edition=enterprise --set networkPolicy.gatewaySelectors=null
"$python" "$root/scripts/chart-policy-check.py" "$gm_out/both.yaml" || fail "gateway with the data plane"
"$python" "$root/scripts/chart-policy-check.py" --gateway-only "$gm_out"/only*.yaml || fail "gateway without the data plane"
for f in "$gm_out/both.yaml" "$gm_out/only.yaml"; do
  grep -q -- '- --gateway-namespace=app$' "$f" || fail "the controller does not get the gateway namespaces ($(basename "$f"))"
  grep -q 'app.kubernetes.io/component\\":\\"controller' "$f" || fail "the proxies do not admit the controller pods ($(basename "$f"))"
  grep -q 'app.kubernetes.io/name: fastwaf-gateway-proxy$' "$f" || fail "the controller NetworkPolicy has no egress to the gateway proxies ($(basename "$f"))"
done
[ "$(grep -c '^kind: Deployment$' "$gm_out/both.yaml")" = 2 ] || fail "gateway with the data plane does not render exactly the controller and data-plane Deployments"
[ "$(grep -c '^kind: Deployment$' "$gm_out/only.yaml")" = 1 ] || fail "gateway without the data plane does not render exactly the controller Deployment"
if grep -q '^kind: HorizontalPodAutoscaler$' "$gm_out/only.yaml"; then fail "an autoscaler is rendered without the data plane"; fi
for kind in envoyGateway kgateway istio traefik; do
  grep -A5 '"gateways": {' "$gm_out/only.yaml" | grep -q "\"$kind\": \"off\"" || fail "the $kind integration is not off without the data plane"
done
if grep -q 'envoyextensionpolicies\|trafficpolicies\|envoyfilters\|middlewares' "$gm_out/only.yaml"; then fail "glue rights are granted without the data plane"; fi
s="$gm_out/only-default-network-policy.yaml"
grep -q '^        - port: 9091$' "$s" || fail "the controller NetworkPolicy does not admit metrics scrapes on 9091"
grep -q '^    - port: gateway-admin$' "$s" || fail "the ServiceMonitor does not scrape the gateway controller"
"$helm" "${render[@]}" "${gw_only[@]}" --set metrics.prometheusRule.enabled=true --show-only templates/monitoring.yaml > "$gm_out/alerts-only.yaml"
"$python" "$root/scripts/chart-alerts-check.py" "$gm_out/alerts-only.yaml" --gateway-only || fail "alert rules without the data plane"
gm_render plugins -f "$chart/ci/enterprise-values.yaml" -f "$chart/ci/console-values.yaml" "${gw_on[@]}"
gm_render plugins-only -f "$chart/ci/enterprise-values.yaml" -f "$chart/ci/console-values.yaml" "${gw_only[@]}" \
  --set tls.gateway.enabled=false --set dataplane.autoscaling.enabled=false \
  --set controller.allowRoutePatch=false --set controller.config.traefik.routeAttachment=manual \
  --set controller.config.gateways.envoyGateway=auto --set controller.config.gateways.kgateway=auto \
  --set controller.config.gateways.istio=auto --set controller.config.gateways.traefik=auto
"$python" "$root/scripts/chart-gateway-plugins-check.py" "$gm_out/plugins.yaml" "$gm_out/plugins-only.yaml" || fail "plugins of the gateway proxies"
reject_gateway() {
  local why="$1" message="$2"
  shift 2
  if "$helm" "${render[@]}" "$@" >/dev/null 2>"$gm_out/reject.err"; then
    fail "accepted: $why"
  fi
  grep -qF "$message" "$gm_out/reject.err" || fail "refused for another reason: $why"
  echo "rejected: $why"
}
reject_gateway "no data plane and no gateway" "dataplane.enabled=false needs gateway.enabled=true" --set dataplane.enabled=false
reject_gateway "gateway TLS without the data plane" "tls.gateway.enabled needs dataplane.enabled=true" "${gw_only[@]}" --set tls.gateway.enabled=true
reject_gateway "route patching without the data plane" "controller.allowRoutePatch needs dataplane.enabled=true" "${gw_only[@]}" --set controller.allowRoutePatch=true
reject_gateway "a gateway integration without the data plane" "controller.config.gateways.istio=on needs dataplane.enabled=true" "${gw_only[@]}" --set controller.config.gateways.istio=on
reject_gateway "Traefik patch mode without the data plane" "routeAttachment=patch needs dataplane.enabled=true" "${gw_only[@]}" --set controller.config.traefik.routeAttachment=patch
reject_gateway "removed gateway.controller values" "controller" "${gw_on[@]}" --set gateway.controller.replicas=1
echo "gateway mode ok: one controller, with and without the data plane"

echo "== values that must be rejected"
reject() {
  local why="$1"
  shift
  if "$helm" "${render[@]}" "$@" >/dev/null 2>&1; then
    fail "accepted: $why"
  fi
  echo "rejected: $why"
}
reject "unknown edition" --set edition=free
reject "gateway TLS existingSecret mode without a Secret name" -f "$chart/ci/default-values.yaml" --set tls.gateway.enabled=true --set tls.gateway.mode=existingSecret
reject "gateway TLS existingSecret mode with extra client namespaces" -f "$chart/ci/gateway-tls-existing-values.yaml" --set 'tls.gateway.clientSecretNamespaces={shop}'
reject "gateway TLS certManager mode, extra namespace, no ClusterIssuer" -f "$chart/ci/default-values.yaml" --set tls.gateway.enabled=true \
  --set tls.gateway.mode=certManager --set 'tls.gateway.clientSecretNamespaces={shop}'
reject "gateway TLS certManager mode, extra namespace, namespaced Issuer" -f "$chart/ci/default-values.yaml" --set tls.gateway.enabled=true \
  --set tls.gateway.mode=certManager --set 'tls.gateway.clientSecretNamespaces={shop}' --set tls.gateway.certManager.issuerRef.name=org-ca \
  --set tls.gateway.certManager.issuerRef.kind=Issuer
reject "gateway TLS unknown mode" -f "$chart/ci/default-values.yaml" --set tls.gateway.enabled=true --set tls.gateway.mode=manual
reject "gateway TLS unknown clientAuth" -f "$chart/ci/default-values.yaml" --set tls.gateway.enabled=true --set tls.gateway.clientAuth=maybe
reject "gateway TLS unknown listener" -f "$chart/ci/default-values.yaml" --set tls.gateway.enabled=true --set 'tls.gateway.listeners={grpc,admin}'
reject "gateway TLS without listeners" -f "$chart/ci/default-values.yaml" --set tls.gateway.enabled=true --set 'tls.gateway.listeners={}'
reject "gateway TLS invalid client namespace" -f "$chart/ci/default-values.yaml" --set tls.gateway.enabled=true --set 'tls.gateway.clientSecretNamespaces={Not_A_Namespace}'
reject "gateway TLS unknown Istio mode" -f "$chart/ci/default-values.yaml" --set tls.gateway.enabled=true --set tls.gateway.istio.mode=permissive
reject "gateway TLS Envoy Gateway Backend without the gRPC listener" -f "$chart/ci/default-values.yaml" --set tls.gateway.enabled=true \
  --set 'tls.gateway.listeners={http}' --set tls.gateway.envoyGateway.backend=true
reject "gateway TLS Istio gateway ServiceAccount without a namespace" -f "$chart/ci/default-values.yaml" --set tls.gateway.enabled=true \
  --set 'tls.gateway.istio.gatewayServiceAccounts[0].name=edge-istio'
reject "gateway TLS unknown key" -f "$chart/ci/default-values.yaml" --set tls.gateway.verifyClient=true
reject "client IP trusted hops above 16" --set dataplane.config.clientIp.trustedHops=17
reject "client IP unknown header mode" --set dataplane.config.clientIp.header=trueClientIp
reject "client IP trusted proxy that is not a CIDR" --set 'dataplane.config.clientIp.trustedProxies={proxy.example.com}'
reject "client IP unknown gateway kind" --set dataplane.config.clientIp.gateways.nginx.trustedHops=1
reject "client IP per-gateway nested gateways" --set dataplane.config.clientIp.gateways.istio.gateways.istio.trustedHops=1
reject "data-plane TLS override" --set dataplane.config.tls.gateway.enabled=false
reject "unknown controller config key" --set controller.config.unknown=1
reject "unknown top-level key" --set unknownKey=1
reject "gRPC message limit below the body maximum" --set dataplane.config.grpc.maxMessageBytes=1048576
reject "data-plane listen override" --set dataplane.config.listen.grpc=0.0.0.0:1
reject "existingSecrets mode without names" --set tls.internal.mode=existingSecrets
reject "license on community" --set license.existingSecret=fastwaf-license
reject "image tag latest" --set image.tag=latest
reject "network policy without gateway selectors" --set networkPolicy.enabled=true
reject "rule feed switch neither auto, on nor off" -f "$chart/ci/default-values.yaml" --set feed.enabled=maybe
reject "rule feed schedule that is not a cron expression" -f "$chart/ci/default-values.yaml" --set feed.schedule=hourly
reject "CVE pack action Allow" -f "$chart/ci/default-values.yaml" --set cvePacks.packs.strapi.action=Allow
reject "unknown CVE pack" -f "$chart/ci/default-values.yaml" --set cvePacks.packs.unknown.enabled=true
reject "removed CVE pack ConfigMap name" -f "$chart/ci/default-values.yaml" --set cvePacks.configMapName=packs
reject "CVE pack source neither builtin nor external" -f "$chart/ci/default-values.yaml" --set cvePacks.source=other
reject "CVE pack default neither on nor off" -f "$chart/ci/default-values.yaml" --set cvePacks.default=maybe
reject "glue namespaces without watch namespaces" --set 'controller.config.glueNamespaces={infra}'
reject "tenant body ceiling above 16Mi" --set controller.config.maxTenantBodyBytes=33554432
reject "shared file directory with a slash" --set 'controller.config.sources.fileSourcesSharedDirs={a/b}'
reject "unknown autoscaling mode" --set dataplane.autoscaling.mode=latency
reject "autoscaling mode keda without a Prometheus address" --set dataplane.autoscaling.mode=keda
reject "autoscaling minReplicas above maxReplicas" --set dataplane.autoscaling.minReplicas=5 --set dataplane.autoscaling.maxReplicas=3
reject "autoscaling mode cpu without a resource target" --set dataplane.autoscaling.targetCPUUtilizationPercentage=0
reject "a KEDA-only trigger outside mode keda" --set dataplane.autoscaling.mode=prometheusAdapter --set dataplane.autoscaling.wafTime.enabled=true
reject "saturation target 0" --set dataplane.autoscaling.saturation.target=0
reject "admission-delay quantile 1" --set dataplane.autoscaling.admissionDelay.quantile=1
reject "autoscaling window in hours" --set dataplane.autoscaling.window=1h

echo "== security defaults"
"$python" "$root/scripts/chart-policy-check.py" "$out"/*.yaml "$gw_out"/*.yaml

echo "== controller RBAC equals the generated deploy/rbac"
rbac_values="$work/rbac-values"
mkdir -p "$rbac_values"
cat > "$rbac_values/enterprise-cluster-wide.yaml" <<'YAML'
controller:
  config:
    watchNamespaces: []
    gateways:
      envoyGateway: auto
      kgateway: auto
      istio: auto
      traefik: auto
    traefik:
      routeAttachment: manual
YAML
cat > "$rbac_values/enterprise-sources.yaml" <<'YAML'
controller:
  config:
    sources:
      remote:
        credentialSecrets: [spec-registry, spec-git]
YAML
cat > "$rbac_values/watch-namespaces.yaml" <<'YAML'
controller:
  config:
    watchNamespaces: [shop, infra]
YAML
cat > "$rbac_values/glue-namespaces.yaml" <<'YAML'
controller:
  config:
    watchNamespaces: [shop, infra, istio-system]
    glueNamespaces: [infra, istio-system]
YAML
check_rbac() {
  local name="$1" generated="$2"
  shift 2
  "$helm" "${render[@]}" "$@" > "$out/rbac-$name.yaml"
  "$python" "$root/scripts/chart-rbac-check.py" "$out/rbac-$name.yaml" "$root/deploy/rbac/$generated" \
    || fail "chart RBAC differs from deploy/rbac/$generated ($name)"
  echo "rbac ok: $name"
}
check_rbac default controller-cluster-wide.yaml -f "$chart/ci/default-values.yaml" --set feed.enabled=false
check_rbac enterprise controller-license-secret.yaml -f "$chart/ci/enterprise-values.yaml" -f "$rbac_values/enterprise-cluster-wide.yaml" --set feed.enabled=false
check_rbac enterprise-sources controller-source-secrets.yaml -f "$chart/ci/enterprise-values.yaml" -f "$rbac_values/enterprise-cluster-wide.yaml" -f "$rbac_values/enterprise-sources.yaml" --set feed.enabled=false
check_rbac watch-namespaces controller-watch-namespaces.yaml -f "$chart/ci/default-values.yaml" -f "$rbac_values/watch-namespaces.yaml" --set feed.enabled=false
check_rbac glue-namespaces controller-glue-namespaces.yaml -f "$chart/ci/default-values.yaml" -f "$rbac_values/glue-namespaces.yaml" --set feed.enabled=false

echo "== schemas"
mkdir -p "$k8s_schemas/v$k8s_version-standalone-strict"
for kind in $k8s_kinds; do
  [ -s "$k8s_schemas/v$k8s_version-standalone-strict/$kind.json" ] && continue
  curl -fsSL --retry 3 -o "$k8s_schemas/v$k8s_version-standalone-strict/$kind.json" \
    "$schema_repo/$schema_commit/v$k8s_version-standalone-strict/$kind.json"
done
for kind in $k8s_local_kinds; do
  [ -s "$k8s_schemas/v$k8s_version-standalone-strict/$kind.json" ] && continue
  curl -fsSL --retry 3 -o "$k8s_schemas/v$k8s_version-standalone-strict/$kind.json" \
    "$schema_repo/$schema_commit/v$k8s_version-local/$kind.json"
done
if [ ! -d "$crd_schemas/cert-manager.io" ] || [ ! -d "$crd_schemas/gateway.networking.k8s.io" ] || [ ! -d "$crd_schemas/keda.sh" ]; then
  src="$work/crd-sources"
  mkdir -p "$src" "$crd_schemas"
  for entry in "${crd_sources[@]}"; do
    IFS='|' read -r file url sum <<<"$entry"
    curl -fsSL --retry 3 -o "$src/$file" "$url"
    echo "$sum  $src/$file" | sha256sum -c --quiet - || fail "$file checksum"
  done
  "$python" "$root/scripts/crd-schemas/crd2jsonschema.py" convert "$crd_schemas" "$src"/*.yaml "$chart"/files/crds/*.yaml >/dev/null
fi

if [ ! -f "$crd_schemas/gateway.envoyproxy.io/Backend_v1alpha1.json" ]; then
  src="$work/crd-sources"
  mkdir -p "$src" "$crd_schemas"
  if [ ! -f "$src/envoy-gateway-crds.yaml" ]; then
    curl -fsSL --retry 3 -o "$src/envoy-gateway-crds.yaml" "$eg_crds_url"
  fi
  echo "$eg_crds_sum  $src/envoy-gateway-crds.yaml" | sha256sum -c --quiet - || fail "envoy-gateway-crds.yaml checksum"
  "$python" "$root/scripts/crd-schemas/crd2jsonschema.py" convert "$crd_schemas" "$src/envoy-gateway-crds.yaml" >/dev/null
fi

echo "== kubeconform (Kubernetes $k8s_version, strict)"
"$kubeconform" -strict -summary -kubernetes-version "$k8s_version" \
  -schema-location "$k8s_schemas/{{ .NormalizedKubernetesVersion }}-standalone{{ .StrictSuffix }}/{{ .ResourceKind }}{{ .KindSuffix }}.json" \
  -schema-location "$crd_schemas/{{ .Group }}/{{ .ResourceKind }}_{{ .ResourceAPIVersion }}.json" \
  "$out"/*.yaml "$gm_out"/both.yaml "$gm_out"/only*.yaml

echo "chart check passed"
