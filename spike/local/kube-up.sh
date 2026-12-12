#!/usr/bin/env bash
set -euo pipefail

envtest=${SPIKE_ENVTEST:?set SPIKE_ENVTEST to a directory with etcd, kube-apiserver, kubectl}
dir=${SPIKE_KUBE_DIR:?set SPIKE_KUBE_DIR to a work directory}
cpus=${SPIKE_KUBE_CPUS:-1}

mkdir -p "$dir/etcd" "$dir/certs"
[ -f "$dir/sa.key" ] || openssl genrsa -out "$dir/sa.key" 2048 2>/dev/null
openssl rsa -in "$dir/sa.key" -pubout -out "$dir/sa.pub" 2>/dev/null
token=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
echo "$token,spike-admin,spike-admin,system:masters" >"$dir/tokens.csv"

taskset -c "$cpus" "$envtest/etcd" --data-dir "$dir/etcd" --listen-client-urls http://127.0.0.1:12379 \
  --advertise-client-urls http://127.0.0.1:12379 --listen-peer-urls http://127.0.0.1:12380 >"$dir/etcd.log" 2>&1 &
echo $! >"$dir/etcd.pid"

taskset -c "$cpus" "$envtest/kube-apiserver" --etcd-servers=http://127.0.0.1:12379 --cert-dir="$dir/certs" \
  --secure-port=16443 --bind-address=127.0.0.1 --advertise-address=127.0.0.1 \
  --service-cluster-ip-range=10.96.0.0/16 --service-account-issuer=https://kubernetes.default.svc \
  --service-account-key-file="$dir/sa.pub" --service-account-signing-key-file="$dir/sa.key" \
  --token-auth-file="$dir/tokens.csv" --authorization-mode=RBAC --endpoint-reconciler-type=none >"$dir/apiserver.log" 2>&1 &
echo $! >"$dir/apiserver.pid"

cat >"$dir/kubeconfig" <<YAML
apiVersion: v1
kind: Config
clusters:
  - name: spike
    cluster:
      server: https://127.0.0.1:16443
      certificate-authority: $dir/certs/apiserver.crt
users:
  - name: spike-admin
    user:
      token: $token
contexts:
  - name: spike
    context: {cluster: spike, user: spike-admin}
current-context: spike
YAML

for _ in $(seq 120); do
  KUBECONFIG="$dir/kubeconfig" "$envtest/kubectl" get --raw /readyz >/dev/null 2>&1 && { echo "apiserver ready"; exit 0; }
  sleep 0.5
done
echo "apiserver did not become ready" >&2
tail -20 "$dir/apiserver.log" >&2
exit 1
