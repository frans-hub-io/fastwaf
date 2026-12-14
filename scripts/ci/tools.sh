#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bin_dir="${TOOLS_BIN:-$HOME/.local/bin}"
cache_dir="${TOOLS_CACHE:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/tools-cache}"

spec() {
  case "$1" in
    cargo-deny) echo "tar|https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.2/cargo-deny-0.22.2-x86_64-unknown-linux-musl.tar.gz|9f831cfb5d03a5093c0810091a7bd3b5e4724a1288cbe5718d8ce8cef2590adf|cargo-deny-0.22.2-x86_64-unknown-linux-musl/cargo-deny|cargo-deny" ;;
    cargo-vet) echo "tar|https://github.com/mozilla/cargo-vet/releases/download/v0.10.4/cargo-vet-x86_64-unknown-linux-gnu.tar.xz|e367f8ac156208711511274abab0c309e19ed0f11ef2bbe8a7b0294f824cb032|cargo-vet-x86_64-unknown-linux-gnu/cargo-vet|cargo-vet" ;;
    cargo-auditable) echo "tar|https://github.com/rust-secure-code/cargo-auditable/releases/download/v0.7.4/cargo-auditable-x86_64-unknown-linux-musl.tar.xz|4a4f0c124543c065f03d89aee26550305143c6e4af3e46270dbabefeb79895d2|cargo-auditable-x86_64-unknown-linux-musl/cargo-auditable|cargo-auditable" ;;
    cargo-audit) echo "tar|https://github.com/rustsec/rustsec/releases/download/cargo-audit%2Fv0.23.0/cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz|4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811|cargo-audit-x86_64-unknown-linux-musl-v0.23.0/cargo-audit|cargo-audit" ;;
    cargo-zigbuild) echo "tar|https://github.com/rust-cross/cargo-zigbuild/releases/download/v0.24.1/cargo-zigbuild-x86_64-unknown-linux-musl.tar.xz|f09b180a517af0e4dd4bffc921bb88e5ab705452a9dd948c61e489b3020c68c2|cargo-zigbuild-x86_64-unknown-linux-musl/cargo-zigbuild|cargo-zigbuild" ;;
    zig) echo "zig|https://ziglang.org/download/0.17.1/zig-x86_64-linux-0.17.1.tar.xz|3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a||zig" ;;
    kubeconform) echo "tar|https://github.com/yannh/kubeconform/releases/download/v0.8.0/kubeconform-linux-amd64.tar.gz|9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883|kubeconform|kubeconform" ;;
    go-ftw) echo "tar|https://github.com/coreruleset/go-ftw/releases/download/v2.7.0/ftw_2.7.0_linux_amd64.tar.gz|c2dfdbe87b3aa6d939a8718c7630deeee6b437b442acd82b4b5b2421fdaacbe8|ftw|ftw" ;;
    envoy) echo "raw|https://github.com/envoyproxy/envoy/releases/download/v1.40.2/envoy-1.40.2-linux-x86_64|1d64506e25c1844f146162ddb2ece7010fa4e784faddb40a079021491f1f03cc||envoy" ;;
    traefik) echo "tar|https://github.com/traefik/traefik/releases/download/v3.7.20/traefik_v3.7.20_linux_amd64.tar.gz|389736d8b121d4d41e044294df03ba4d8fe4ea3744e38ae270c10fbdaab8e10a|traefik|traefik" ;;
    kind) echo "raw|https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64|aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d||kind" ;;
    actionlint) echo "tar|https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz|8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8|actionlint|actionlint" ;;
    oras) echo "tar|https://github.com/oras-project/oras/releases/download/v1.4.0/oras_1.4.0_linux_amd64.tar.gz|d8e1dce2fd8ce996f1d901845b688eb0cf505a6082897606f053825bb47935d1|oras|oras" ;;
    *) return 1 ;;
  esac
}

install_tool() {
  local name="$1" line kind url sum member bin file tmp dest
  line="$(spec "$name")" || { echo "unknown tool: $name" >&2; exit 2; }
  IFS='|' read -r kind url sum member bin <<<"$line"
  file="$cache_dir/$(basename "$url")"
  "$here/fetch.sh" sha256 "$sum" "$file" "$url"
  case "$kind" in
    raw)
      install -m 0755 "$file" "$bin_dir/$bin"
      ;;
    tar)
      tmp="$(mktemp -d)"
      tar -xf "$file" -C "$tmp" "$member"
      install -m 0755 "$tmp/$member" "$bin_dir/$bin"
      rm -rf "$tmp"
      ;;
    zig)
      dest="${ZIG_DIR:-$HOME/.local/zig}"
      rm -rf "$dest"
      mkdir -p "$dest"
      tar -xf "$file" -C "$dest" --strip-components=1
      ln -sf "$dest/zig" "$bin_dir/$bin"
      ;;
  esac
  echo "installed $name"
}

if [ "$#" -eq 0 ]; then
  echo "usage: tools.sh <tool>..." >&2
  exit 2
fi

mkdir -p "$bin_dir" "$cache_dir"
for tool in "$@"; do
  install_tool "$tool"
done

if [ -n "${GITHUB_PATH:-}" ]; then
  echo "$bin_dir" >> "$GITHUB_PATH"
fi
