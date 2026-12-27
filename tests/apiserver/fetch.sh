#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
dir="${1:?usage: fetch.sh <directory>}"
fetch="$root/scripts/ci/fetch.sh"
arch="${TARGET_ARCH:-amd64}"

case "$arch" in
  amd64) sum=1d1c453633b72c161a5d5a886cde7ac850be1a2ac796a9e1d4ffacacc64868295bdd2d57aa66cd0c158f5ce510f5dfe3fbc61ac21bd3dcfb875bd70658aa663a ;;
  arm64) sum=ae6a670502988200b0131c943758cfd3d3a58cf4e6247ef7f0e6a6467f1cd9a333c802e86101f0446b1b92a0e327387224e1e44fe1a4693da0929c6e529cfe9a ;;
  *) echo "unsupported architecture $arch" >&2; exit 2 ;;
esac

mkdir -p "$dir/crds" "$dir/bin"
"$fetch" sha512 "$sum" "$dir/envtest-$arch.tar.gz" \
  "https://github.com/kubernetes-sigs/controller-tools/releases/download/envtest-v1.37.0/envtest-v1.37.0-linux-$arch.tar.gz"
tar -xzf "$dir/envtest-$arch.tar.gz" -C "$dir/bin" --strip-components=2

while read -r sum name url; do
  "$fetch" sha256 "$sum" "$dir/crds/$name" "$url"
done <<'LIST'
4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1 1-gateway-api.yaml https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
e6d2d3407717f54b579b22ad4d164b6863895b3524f21250b0da0c1ff9a05d53 2-gateway-api-experimental.yaml https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/experimental-install.yaml
c3cdee42c9224968d2d3174da16cdb3260711b15355be651fe7b25031e4006b5 3-envoy-gateway.yaml https://github.com/envoyproxy/gateway/releases/download/v1.10.0/envoy-gateway-crds.yaml
b1eff9d945f4f3ecfe2d4c17af201f91a11227da82e1a35fa8261790ed734e1f 4-kgateway-gatewayextensions.yaml https://raw.githubusercontent.com/kgateway-dev/kgateway/v2.5.2/install/helm/kgateway-crds/templates/gateway.kgateway.dev_gatewayextensions.yaml
1a14631845149da52913e77300a0c9a0a3c273c6e577f28c137aaa6a6dbddef5 4-kgateway-trafficpolicies.yaml https://raw.githubusercontent.com/kgateway-dev/kgateway/v2.5.2/install/helm/kgateway-crds/templates/gateway.kgateway.dev_trafficpolicies.yaml
f0a67d03634c08f37131373f5d6e48df402af8e80eb4e3712012369e4e6164d3 4-kgateway-listenerpolicies.yaml https://raw.githubusercontent.com/kgateway-dev/kgateway/v2.5.2/install/helm/kgateway-crds/templates/gateway.kgateway.dev_listenerpolicies.yaml
eb060cdd96d3f26b059e892126e66c68dc2ff94444f76a82e4d4c30517f8a9ff 4-kgateway-backendconfigpolicies.yaml https://raw.githubusercontent.com/kgateway-dev/kgateway/v2.5.2/install/helm/kgateway-crds/templates/gateway.kgateway.dev_backendconfigpolicies.yaml
c65d3908ee5eefea7cb5f3baad2622455fd7b483e920ee428500b44da73f2601 5-istio.yaml https://raw.githubusercontent.com/istio/istio/1.32.0/manifests/charts/base/files/crd-all.gen.yaml
ecbe44ea9b011cda1b562716175b882d59cf6561fe6d3e5832df7ee072687d17 6-traefik.yaml https://raw.githubusercontent.com/traefik/traefik/v3.7.20/docs/content/reference/dynamic-configuration/kubernetes-crd-definition-v1.yml
LIST
