#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
bin="${BIN_DIR:?BIN_DIR is the directory with etcd, kube-apiserver and kubectl}"
fastwaf="${FASTWAF:?FASTWAF is the fastwaf binary}"
gateway_api="${GATEWAY_API:?GATEWAY_API is the file with the Gateway API definitions}"
from="${FROM_TAG:-v0.4.0}"
port="${API_PORT:-16443}"
etcd_port="${ETCD_PORT:-23790}"
work="$(mktemp -d)"
pids=()

finish() {
  code=$?
  if [ "$code" -ne 0 ]; then
    tail -n 20 "$work"/*.log 2>/dev/null || true
  fi
  for p in "${pids[@]}"; do kill -9 "$p" 2>/dev/null || true; done
  for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done
  rm -rf "${work:?}"
  exit "$code"
}
trap finish EXIT

fail() {
  echo "FAIL $*" >&2
  exit 1
}

pass() {
  echo "ok   $*"
}

cd "$root"
git rev-parse -q --verify "refs/tags/$from" > /dev/null || git fetch -q --depth 1 origin "refs/tags/$from:refs/tags/$from"
git archive "$from" deploy/crds | tar -x -C "$work"

cd "$work"
openssl genrsa -out sa.key 2048 2> /dev/null
token="$(openssl rand -hex 16)"
echo "$token,admin,1,system:masters" > tokens.csv
"$bin/etcd" --data-dir "$work/etcd" --unsafe-no-fsync --listen-client-urls "http://127.0.0.1:$etcd_port" \
  --advertise-client-urls "http://127.0.0.1:$etcd_port" --listen-peer-urls "http://127.0.0.1:$((etcd_port + 1))" > etcd.log 2>&1 &
pids+=("$!")
"$bin/kube-apiserver" --etcd-servers="http://127.0.0.1:$etcd_port" --secure-port="$port" --bind-address=127.0.0.1 \
  --cert-dir="$work/certs" --service-account-issuer=https://kubernetes.default.svc --service-account-key-file=sa.key \
  --service-account-signing-key-file=sa.key --token-auth-file=tokens.csv --authorization-mode=RBAC \
  --service-cluster-ip-range=10.96.0.0/16 --disable-admission-plugins=ServiceAccount > apiserver.log 2>&1 &
pids+=("$!")

cat > kubeconfig <<Y
apiVersion: v1
kind: Config
clusters: [{name: x, cluster: {server: "https://127.0.0.1:$port", insecure-skip-tls-verify: true}}]
users: [{name: x, user: {token: $token}}]
contexts: [{name: x, context: {cluster: x, user: x}}]
current-context: x
Y
export KUBECONFIG="$work/kubeconfig"
cache=1
k() { timeout 60 "$bin/kubectl" --cache-dir "$work/cache-$cache" "$@"; }
for _ in $(seq 90); do
  if k get --raw /readyz > /dev/null 2>&1; then break; fi
  sleep 1
done
k get --raw /readyz > /dev/null || fail "the API server did not start"

established() {
  k wait --for=condition=Established --timeout=60s crd fastwafpolicies.fastwaf.franshub.io fastwaflistenerpolicies.fastwaf.franshub.io > /dev/null
  cache=$((cache + 1))
}
uid() { k get "$1" -n shop -o 'jsonpath={.metadata.uid}'; }

k apply --server-side -f deploy/crds > /dev/null
established
k apply --server-side -f "$gateway_api" > /dev/null
k create namespace shop > /dev/null
k create namespace fastwaf-system > /dev/null
for _ in $(seq 20); do
  if k apply -f "$here/old.yaml" > apply.log 2>&1; then break; fi
  sleep 1
done
k patch fastwafpolicies orders -n shop --subresource=status --type=merge -p \
  '{"status":{"observedGeneration":1,"virtualPatchPacks":[{"pack":"strapi","source":"default","version":"1","product":"Strapi","digest":"sha256:bb","rules":4,"disabledRules":0,"reviewDue":0}]}}' > /dev/null
before="$(uid fastwafpolicies/orders) $(uid fastwaflistenerpolicies/edge)"
k get fastwafpolicies,fastwaflistenerpolicies,fastwafrulesets -A -o yaml > old.yaml

if "$fastwaf" migrate v1beta1 --file old.yaml --out new.yaml 2> report.log; then fail "a path that is no longer possible is not reported"; fi
grep -q 'exemptPaths' report.log || fail "the report does not name the path: $(cat report.log)"
sed -i 's|/pay\*|/pay/*|' new.yaml
grep -q 'fastwaf.franshub.io/v1beta1' new.yaml || fail "the converted file has no v1beta1 object"
pass "the exported objects are converted"

k apply --server-side --force-conflicts -f "$root/deploy/crds" > /dev/null
sleep 3
established
[ "$(k get fastwafpolicies.v1alpha1.fastwaf.franshub.io orders -n shop -o 'jsonpath={.spec.defaults.mode}')" = enforce-known ] \
  || fail "the old object cannot be read"
pass "the new definitions are accepted and the old objects can be read"

sed 's/requests: 5/requests: 6/' "$here/old.yaml" > changed.yaml
if k apply -f changed.yaml > refused.log 2>&1; then fail "a v1alpha1 write was accepted"; fi
grep -q 'fastwaf migrate v1beta1' refused.log || fail "the refusal does not name the command: $(cat refused.log)"
pass "a write in the old version is refused with the command to use"

printf 'listen:\n  admin: 127.0.0.1:0\n' > controller.yaml
controller() {
  POD_NAME=c-0 POD_NAMESPACE=fastwaf-system FASTWAF_LOG=info timeout -s KILL 20 "$fastwaf" "$@" > controller.log 2>&1 || true
}
gateway=(gateway controller --config controller.yaml --gateway-namespace shop --proxy-image example.com/fastwaf:test)

controller controller --config controller.yaml
grep -q 'shop/orders' controller.log || fail "the controller does not name the object that was not converted"
k get events -n fastwaf-system --field-selector reason=WaitingForConversion -o yaml | grep -q 'shop/orders' || fail "no Event names the object"
pass "the controller names an object it cannot read"

python3 - new.yaml <<'P'
import sys

docs = open(sys.argv[1]).read().split("\n---\n")
for name in ("orders", "renamed", "paths", "edge"):
    found = [d for d in docs if f"\n  name: {name}\n" in "\n" + d]
    assert len(found) == 1, name
    open(f"new-{name}.yaml", "w").write(found[0])
P
k replace -f new-orders.yaml > /dev/null
[ "$(k get fastwafpolicies orders -n shop -o 'jsonpath={.status.virtualPatchPacks[0].pack}')" = strapi ] || fail "the status was lost"
controller controller --config controller.yaml
grep -q 'FastWafPolicy shop/renamed' controller.log || fail "a policy that would lose a renamed field is not named"
pass "the controller names a policy that would lose a renamed field"

k replace -f new-renamed.yaml > /dev/null
controller controller --config controller.yaml
grep -q 'FastWafPolicy shop/paths (spec.defaults.csrf.exemptPaths\[0\])' controller.log || fail "a policy with a value that is no longer possible is not named"
pass "the controller names a policy with a value that is no longer possible"
grep -q 'FastWafRuleSet shop/strapi' controller.log || fail "a rule set of a tenant is not named"
if grep -q 'FastWafRuleSet fastwaf-system/strapi' controller.log; then fail "a rule set that FastWAF installed waits for a person"; fi
[ "$(k get fastwafrulesets strapi -n fastwaf-system -o 'jsonpath={.spec.type}')" = VirtualPatches ] || fail "the installed rule set was not replaced"
[ "$(k get fastwafrulesets strapi -n shop -o 'jsonpath={.spec.type}')" = virtualPatches ] || fail "the rule set of a tenant was changed"
pass "the controller replaces the rule sets that FastWAF installed, and no other"

k replace -f new-paths.yaml > /dev/null
controller "${gateway[@]}"
grep -q 'FastWafListenerPolicy shop/edge' controller.log || fail "a listener policy that would lose its address list is not named"
pass "the gateway controller names a listener policy that would lose its address list"

k replace -f new.yaml > /dev/null
[ "$before" = "$(uid fastwafpolicies/orders) $(uid fastwaflistenerpolicies/edge)" ] || fail "the objects were created anew"
[ "$(k get fastwafpolicies orders -n shop -o 'jsonpath={.spec.defaults.mode}')" = EnforceKnown ] || fail "the new spelling is not stored"
k apply -f new.yaml > /dev/null 2>&1 || fail "the converted objects cannot be applied again"
pass "the objects are replaced in place"
controller "${gateway[@]}"
if grep -q 'format of 0.4' controller.log; then fail "a converted object is taken for an old one"; fi
pass "nothing is held back once every object is converted"
