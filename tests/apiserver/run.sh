#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="${WORK_DIR:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/fastwaf-apiserver}"
"$root/tests/apiserver/fetch.sh" "$work"
cd "$root"

FASTWAF_TEST_CRDS="$(find "$work/crds" -name '*.yaml' | sort | paste -sd: -)"
FASTWAF_TEST_HOST_IP="${FASTWAF_TEST_HOST_IP:-$(hostname -I | cut -d' ' -f1)}"
export FASTWAF_TEST_CRDS FASTWAF_TEST_HOST_IP
export FASTWAF_ENVTEST_DIR="$work/bin"
export FASTWAF_GATEWAY_API_CRDS="$work/crds/1-gateway-api.yaml"
export RUST_LOG="${RUST_LOG:-warn}"

for crate in fastwaf-gw-controller fastwaf-controller; do
  echo "== $crate"
  cargo test --locked -p "$crate" --test envtest --no-run
  timeout -k 10 1200 cargo test --locked -p "$crate" --test envtest -- --nocapture < /dev/null
done

echo "== upgrade from 0.4"
cargo build --locked -p fastwaf --bin fastwaf
target_dir="$(cargo metadata --locked --no-deps --format-version 1 | python3 -c 'import json,sys;print(json.load(sys.stdin)["target_directory"])')"
BIN_DIR="$work/bin" GATEWAY_API="$work/crds/1-gateway-api.yaml" FASTWAF="$target_dir/debug/fastwaf" "$root/tests/apiserver/upgrade/run.sh"
