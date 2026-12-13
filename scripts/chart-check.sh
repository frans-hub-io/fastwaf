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
k8s_kinds="deployment-apps-v1 service-v1 serviceaccount-v1 configmap-v1 secret-v1 clusterrole-rbac-v1 clusterrolebinding-rbac-v1 role-rbac-v1 rolebinding-rbac-v1 networkpolicy-networking-v1 poddisruptionbudget-policy-v1 horizontalpodautoscaler-autoscaling-v2 namespace-v1 job-batch-v1 statefulset-apps-v1"
k8s_local_kinds="customresourcedefinition-apiextensions-v1 _definitions"
crd_sources=(
  "cert-manager.crds.yaml|https://github.com/cert-manager/cert-manager/releases/download/v1.21.3/cert-manager.crds.yaml|29810b2a84c8ee0731a79679ee1dfd7e93cd750eb0244542eec47fa8700f2749"
  "monitoring-servicemonitors.yaml|https://raw.githubusercontent.com/prometheus-operator/prometheus-operator/v0.95.2/example/prometheus-operator-crd/monitoring.coreos.com_servicemonitors.yaml|373fabaf6f5b68c5a155fa94486d4e8a2863c4aa6478b066a62d0767cd86ab1f"
  "monitoring-prometheusrules.yaml|https://raw.githubusercontent.com/prometheus-operator/prometheus-operator/v0.95.2/example/prometheus-operator-crd/monitoring.coreos.com_prometheusrules.yaml|76c6ed5e3e4fb1fd500506e21d33c6753e912e4380aef8f29960702d59ec81eb"
  "gateway-api-standard.yaml|https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml|4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1"
)
capabilities=(--api-versions cert-manager.io/v1/Certificate --api-versions cert-manager.io/v1/Issuer --api-versions monitoring.coreos.com/v1/ServiceMonitor --api-versions monitoring.coreos.com/v1/PrometheusRule)
render=(template fastwaf "$chart" --namespace "$namespace" --kube-version "$k8s_version")

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "== CRD sync"
"$root/scripts/sync-chart-crds.sh" --check

echo "== CVE rule pack sync"
"$root/scripts/sync-chart-packs.sh" --check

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

echo "== console (Enterprise)"
if grep -q 'fastwaf-console' "$out/default.yaml" "$out/enterprise.yaml"; then fail "the console is rendered without console.enabled"; fi
console_out="$work/console"
mkdir -p "$console_out"
c="$out/console.yaml"
grep -q '^kind: Deployment$' "$c" || fail "console fixture rendered no Deployment"
grep -A1 -- '- console$' "$c" | grep -q -- '- serve$' || fail "the console Deployment does not run fastwaf console serve"
grep -q 'helm.sh/hook: pre-install,pre-upgrade' "$c" || fail "the migration Job is not a pre-install/pre-upgrade hook"
grep -A1 -- '- console$' "$c" | grep -q -- '- migrate$' || fail "the migration Job does not run fastwaf console migrate"
grep -q 'resourceNames: \[fastwaf-entitlements\]' "$c" || fail "the console Role does not name the entitlements ConfigMap"
grep -q '^  name: fastwaf-dataplane-console$' "$c" || fail "no data-plane NetworkPolicy for the console on 9444"
grep -q '"engine": "greptimedb"' "$c" || fail "store.events.engine greptimedb is not rendered"
grep -q 'image: docker.io/franshub/fastwaf-enterprise:0.1.1@sha256:1111' "$c" || fail "console.image.tag/digest are not used"
grep -q '^kind: HTTPRoute$' "$c" || fail "console.route did not render an HTTPRoute"
t="$out/console-trial.yaml"
grep -q '^kind: StatefulSet$' "$t" || fail "the trial database is not rendered"
grep -q '^kind: Namespace$' "$t" || fail "console.createNamespace did not render the Namespace"
if grep -q '^kind: Job$' "$t"; then fail "the trial database renders a migration Job (it migrates in an init container)"; fi
if grep -q '"events":.*"engine"' "$t"; then fail "store.events is rendered for the PostgreSQL engine"; fi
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
reject_console "console image of another minor" --set console.image.tag=0.2.0
reject_console "console in the release namespace" --set console.namespace=fastwaf-system
reject_console "console without a sign-in method" --set console.oidc.issuerUrl=
reject_console "console OIDC without publicUrl" --set console.publicUrl=
reject_console "console database without the owner login" --set console.database.external.existingSecrets.owner=
reject_console "trial database with GreptimeDB" --set console.database.mode=trial --set console.database.trial.existingSecret=db
reject_console "GreptimeDB without endpoints" --set console.database.events.greptimedb.sqlEndpoint=
reject_console "GreptimeDB with some logins only" --set console.database.events.greptimedb.existingSecrets.api=
reject_console "console tls existing without a CA bundle" --set console.tls.mode=existing --set console.tls.existingSecret=x
reject_console "console route without parentRefs" --set 'console.route.parentRefs=null'
reject_console "console network policy without ingressFrom" --set 'console.networkPolicy.ingressFrom=null'
reject_console "unknown console key" --set console.unknown=1
reject_console "console events retention above 90 days" --set console.events.retentionDays=120
echo "console ok: off by default, Deployment, hook Job, RBAC by name, 9444 policy, engines, trial, cert-manager"

echo "== CVE rule packs"
grep -q '^  name: fastwaf-cve-packs$' "$out/default.yaml" || fail "the CVE rule pack ConfigMap is not rendered by default"
shipped_packs=()
shipped_count=0
for f in "$root"/rules/cve/*.yaml; do
  name="$(basename "$f" .yaml)"
  shipped_packs+=("$name")
  grep -q "^  $name.yaml: |\$" "$out/default.yaml" || fail "the shipped $name pack is not in the ConfigMap by default"
  shipped_count=$((shipped_count + $(grep -c '^    stage: count$' "$f" || true)))
done
default_count="$(grep -o 'stage: count' "$out/default.yaml" | wc -l | tr -d ' ')"
[ "$default_count" -eq "$shipped_count" ] || fail "default packs do not keep the shipped stages ($default_count count rules rendered, $shipped_count shipped)"
packs_out="$work/cve-packs"
mkdir -p "$packs_out"
strapi_rules="$(grep -c '^  - id: ' "$root/rules/cve/strapi.yaml")"
"$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" --set cvePacks.packs.strapi.stage=count \
  --set 'cvePacks.referenceGrantNamespaces={shop}' --show-only templates/cve-packs.yaml > "$packs_out/count.yaml"
count_count="$(grep -o 'stage: count' "$packs_out/count.yaml" | wc -l | tr -d ' ')"
[ "$count_count" -eq $((shipped_count + strapi_rules)) ] || fail "cvePacks.packs.strapi.stage=count did not rewrite the rules"
grep -q '^kind: ReferenceGrant$' "$packs_out/count.yaml" || fail "cvePacks.referenceGrantNamespaces did not render a ReferenceGrant"
"$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" --set cvePacks.packs.strapi.enabled=false \
  --show-only templates/cve-packs.yaml > "$packs_out/one-off.yaml"
if grep -q '^  strapi.yaml: |$' "$packs_out/one-off.yaml"; then fail "a disabled pack is still rendered"; fi
none_args=()
for name in "${shipped_packs[@]}"; do none_args+=(--set "cvePacks.packs.$name.enabled=false"); done
"$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" "${none_args[@]}" \
  --show-only templates/cve-packs.yaml > "$packs_out/none.yaml"
grep -q '^data: {}$' "$packs_out/none.yaml" || fail "disabled packs are still rendered"
"$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" --show-only templates/configmaps.yaml > "$packs_out/config-on.yaml"
grep -q '"default": "on"' "$packs_out/config-on.yaml" || fail "the shipped packs do not apply by default"
grep -q '"configMap": "fastwaf-cve-packs"' "$packs_out/config-on.yaml" || fail "the controller does not read the pack ConfigMap"
for off in cvePacks.default=false cvePacks.install=false; do
  "$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" --set "$off" --show-only templates/configmaps.yaml > "$packs_out/config-off.yaml"
  grep -q '"default": "off"' "$packs_out/config-off.yaml" || fail "$off did not turn the default packs off"
done
"$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" --set cvePacks.source=external \
  --set 'cvePacks.referenceGrantNamespaces={shop}' --show-only templates/cve-packs.yaml > "$packs_out/external.yaml"
if grep -q '^kind: ConfigMap$' "$packs_out/external.yaml"; then fail "cvePacks.source=external still renders the ConfigMap"; fi
grep -q '^kind: ReferenceGrant$' "$packs_out/external.yaml" || fail "cvePacks.source=external lost the ReferenceGrant"
"$helm" "${render[@]}" -f "$chart/ci/default-values.yaml" --set cvePacks.source=external --show-only templates/configmaps.yaml > "$packs_out/config-external.yaml"
grep -q '"default": "on"' "$packs_out/config-external.yaml" || fail "external packs do not apply by default"
grep -q '"configMap": "fastwaf-cve-packs"' "$packs_out/config-external.yaml" || fail "the controller does not read the external pack ConfigMap"
echo "packs ok: default block, applied by default, count rewrite, ReferenceGrant, disabled, opt-out, external"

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
reject "gateway TLS (not in 0.1)" --set tls.gateway.enabled=true
reject "unknown controller config key" --set controller.config.unknown=1
reject "unknown top-level key" --set unknownKey=1
reject "gRPC message limit below the body maximum" --set dataplane.config.grpc.maxMessageBytes=1048576
reject "data-plane listen override" --set dataplane.config.listen.grpc=0.0.0.0:1
reject "existingSecrets mode without names" --set tls.internal.mode=existingSecrets
reject "license on community" --set license.existingSecret=fastwaf-license
reject "image tag latest" --set image.tag=latest
reject "network policy without gateway selectors" --set networkPolicy.enabled=true
reject "CVE pack stage allow" -f "$chart/ci/default-values.yaml" --set cvePacks.packs.strapi.stage=allow
reject "CVE pack without a shipped file" -f "$chart/ci/default-values.yaml" --set cvePacks.packs.unknown.enabled=true
reject "CVE pack source neither chart nor external" -f "$chart/ci/default-values.yaml" --set cvePacks.source=other
reject "CVE pack default neither on nor off" -f "$chart/ci/default-values.yaml" --set cvePacks.default=maybe
reject "glue namespaces without watch namespaces" --set 'controller.config.glueNamespaces={infra}'
reject "tenant body ceiling above 16Mi" --set controller.config.maxTenantBodyBytes=33554432
reject "shared file directory with a slash" --set 'controller.config.sources.fileSourcesSharedDirs={a/b}'

echo "== security defaults"
"$python" "$root/scripts/chart-policy-check.py" "$out"/*.yaml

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
check_rbac default controller-cluster-wide.yaml -f "$chart/ci/default-values.yaml"
check_rbac enterprise controller-license-secret.yaml -f "$chart/ci/enterprise-values.yaml" -f "$rbac_values/enterprise-cluster-wide.yaml"
check_rbac enterprise-sources controller-source-secrets.yaml -f "$chart/ci/enterprise-values.yaml" -f "$rbac_values/enterprise-cluster-wide.yaml" -f "$rbac_values/enterprise-sources.yaml"
check_rbac watch-namespaces controller-watch-namespaces.yaml -f "$chart/ci/default-values.yaml" -f "$rbac_values/watch-namespaces.yaml"
check_rbac glue-namespaces controller-glue-namespaces.yaml -f "$chart/ci/default-values.yaml" -f "$rbac_values/glue-namespaces.yaml"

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
if [ ! -d "$crd_schemas/cert-manager.io" ] || [ ! -d "$crd_schemas/gateway.networking.k8s.io" ]; then
  src="$work/crd-sources"
  mkdir -p "$src" "$crd_schemas"
  for entry in "${crd_sources[@]}"; do
    IFS='|' read -r file url sum <<<"$entry"
    curl -fsSL --retry 3 -o "$src/$file" "$url"
    echo "$sum  $src/$file" | sha256sum -c --quiet - || fail "$file checksum"
  done
  "$python" "$root/scripts/crd-schemas/crd2jsonschema.py" convert "$crd_schemas" "$src"/*.yaml "$chart"/files/crds/*.yaml >/dev/null
fi

echo "== kubeconform (Kubernetes $k8s_version, strict)"
"$kubeconform" -strict -summary -kubernetes-version "$k8s_version" \
  -schema-location "$k8s_schemas/{{ .NormalizedKubernetesVersion }}-standalone{{ .StrictSuffix }}/{{ .ResourceKind }}{{ .KindSuffix }}.json" \
  -schema-location "$crd_schemas/{{ .Group }}/{{ .ResourceKind }}_{{ .ResourceAPIVersion }}.json" \
  "$out"/*.yaml

echo "chart check passed"
