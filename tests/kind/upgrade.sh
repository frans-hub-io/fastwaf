#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=${REPO_ROOT:-$(cd "$here/../.." && pwd)}
from=${FROM_VERSION:-0.5.1}
chart=${FROM_CHART:-oci://ghcr.io/frans-hub-io/charts/fastwaf}
image=${FASTWAF_IMAGE:-fastwaf.local/fastwaf:kind}
cluster=fastwaf-upgrade
ns=fastwaf-system
out=${OUT_DIR:-$PWD/kind-results}/upgrade
work=$(mktemp -d)
mkdir -p "$out"
out=$(cd "$out" && pwd)
kubeconfig=$work/kubeconfig
results=$out/results.tsv
: > "$results"

k() { kubectl --kubeconfig "$kubeconfig" -n "$ns" "$@"; }
h() { helm --kubeconfig "$kubeconfig" -n "$ns" "$@"; }
step() { printf '\n=== %s %s\n' "$(date -u +%H:%M:%S)" "$*"; }

check() {
  local verdict=FAIL
  if [ "$2" = "$3" ]; then verdict=PASS; fi
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$verdict" >> "$results"
  printf '  [%s] %s: expected %s, observed %s\n' "$verdict" "$1" "$2" "$3"
}

cleanup() {
  local rc=$?
  set +e
  k get pods,jobs,cronjobs -o wide > "$out/objects.txt" 2>&1
  k get fastwafrulesets -o yaml > "$out/rule-sets.yaml" 2>&1
  k logs deploy/fastwaf-controller --tail=-1 > "$out/controller.log" 2>&1
  k logs -l app.kubernetes.io/component=feed --tail=-1 --prefix > "$out/feed.log" 2>&1
  k get configmap fastwaf-feed-state -o jsonpath='{.data.state\.json}' > "$out/state.json" 2>&1
  if [ "${KEEP_CLUSTER:-0}" != 1 ]; then
    kind delete cluster --name "$cluster" > /dev/null 2>&1
  fi
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT

owners() { k get fastwafrulesets -o jsonpath='{range .items[*]}{.metadata.name}{"="}{.metadata.labels.app\.kubernetes\.io/managed-by}{"\n"}{end}' | sort; }
names() { owners | sed 's/=.*//' | paste -sd' ' -; }
names_of() { owners | sed -n "s/=$1\$//p" | paste -sd' ' -; }
owned_by() { owners | grep -c "=$1\$" || true; }

blocking() {
  k get fastwafrulesets -o json | python3 -c '
import json, sys
for o in json.load(sys.stdin)["items"]:
    for r in o["spec"].get("rules", []):
        if r.get("stage") != "count":
            print(o["metadata"]["name"] + "/" + r["id"])' | sort
}

state() {
  k get configmap fastwaf-feed-state -o jsonpath='{.data.state\.json}' | python3 -c '
import json, sys
s = json.load(sys.stdin)
print(eval(sys.argv[1], {"s": s, "len": len, "bool": bool}))' "$1"
}

until_true() {
  for _ in $(seq 1 60); do
    if "$@" > /dev/null 2>&1; then return 0; fi
    sleep 2
  done
  echo "timed out: $*" >&2
  return 1
}

feed_check() {
  k create job "$1" --from=cronjob/fastwaf-feed > /dev/null
  k wait --for=condition=complete "job/$1" --timeout=300s > /dev/null && echo complete || echo not-complete
}

upgrade() {
  h upgrade fastwaf "$repo/deploy/helm/fastwaf" --reset-then-reuse-values \
    --set image.repository="${image%:*}" --set image.tag="${image##*:}" --set image.pullPolicy=Never \
    --wait --timeout 5m "$@" > /dev/null
}

# Packs of this version that are not in the list on stdin. The feed may already have newer packs.
missing() { comm -23 <(basename -s .yaml "$repo"/rules/cve/*.yaml | sort) <(tr ' ' '\n' | sort) | paste -sd' ' -; }

has_packs() { [ "$(owned_by "$1")" -ge "$2" ]; }
all_packs() { [ -z "$(names | missing)" ]; }
has_pack() { k get fastwafruleset "$1"; }

step "cluster"
kind create cluster --name "$cluster" --kubeconfig "$kubeconfig" --wait 120s
kind load docker-image "$image" --name "$cluster"
"$repo/scripts/ci/retry.sh" kubectl --kubeconfig "$kubeconfig" apply --server-side -f \
  https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml > /dev/null

step "FastWAF $from"
cat > "$work/values.yaml" <<'V'
controller:
  replicas: 1
dataplane:
  replicas: 1
  autoscaling:
    enabled: false
  resources:
    requests:
      cpu: 100m
      memory: 128Mi
networkPolicy:
  gatewaySelectors:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: envoy-gateway-system
V
h install fastwaf "$chart" --version "$from" --create-namespace -f "$work/values.yaml" --wait --timeout 5m > /dev/null
until_true has_packs fastwaf-controller 1
sleep 10
packs=$(names)
blocking > "$work/before"
k get fastwafrulesets -o yaml > "$out/rule-sets-before.yaml"
echo "packs of $from: $packs"

step "upgrade"
upgrade
check "the feed is on after the upgrade" cronjob.batch/fastwaf-feed "$(k get cronjob fastwaf-feed -o name)"
until_true all_packs || true
check "packs missing after the upgrade" "" "$(names | missing)"
blocking > "$work/after"
check "rules that block no longer do" "" "$(comm -23 "$work/before" "$work/after" | paste -sd' ' -)"

step "first check of the feed"
check "the Job" complete "$(feed_check first)"
check "problems in the state" "[]" "$(state 's["problems"]')"
check "a feed was accepted" True "$(state 's["sequence"] > 0')"
check "packs the feed did not take over" "" "$(names_of fastwaf-feed | missing)"
blocking > "$work/feed"
check "rules that block no longer do after the takeover" "" "$(comm -23 "$work/before" "$work/feed" | paste -sd' ' -)"
sequence=$(state 's["sequence"]')
sleep 20
check "packs the controller took back from the feed" "" "$(names_of fastwaf-feed | missing)"

step "a source that cannot be reached"
upgrade --set feed.source.url=https://feed.invalid/feed.json
check "the state survives an upgrade" "$sequence" "$(state 's["sequence"]')"
check "the Job completes" complete "$(feed_check unreachable)"
check "the problem is in the state" True "$(state 'len(s["problems"]) > 0')"
blocking > "$work/unreachable"
check "rules that block no longer do without a feed" "" "$(comm -23 "$work/before" "$work/unreachable" | paste -sd' ' -)"

step "a deleted pack"
first=${packs%% *}
k delete fastwafruleset "$first" > /dev/null
until_true has_pack "$first"
check "packs missing after one was deleted" "" "$(names | missing)"

step "feed off"
upgrade --set feed.source.url= --set feed.enabled=false
check "the CronJob is gone" "" "$(k get cronjob fastwaf-feed -o name --ignore-not-found)"
check "packs missing with the feed off" "" "$(names | missing)"
blocking > "$work/off"
check "rules that block no longer do with the feed off" "" "$(comm -23 "$work/before" "$work/off" | paste -sd' ' -)"

step "back to $from"
h upgrade fastwaf "$chart" --version "$from" --reset-values -f "$work/values.yaml" --wait --timeout 5m > /dev/null
check "all packs stay after the downgrade" "$packs" "$(names)"
blocking > "$work/back"
check "rules that block no longer do after the downgrade" "" "$(comm -23 "$work/before" "$work/back" | paste -sd' ' -)"

{
  printf '# FastWAF upgrade from %s\n\n| check | expected | observed | result |\n|---|---|---|---|\n' "$from"
  sed -e 's/|/\\|/g' -e 's/\t/ | /g' -e 's/^/| /' -e 's/$/ |/' "$results"
} > "$out/results.md"
if grep -P '\tFAIL$' "$results"; then
  exit 1
fi
echo "all checks passed"
