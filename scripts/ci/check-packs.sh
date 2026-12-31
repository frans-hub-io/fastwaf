#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

cargo test --locked -p fastwaf-rules --lib --test pack --test catalog
cargo test --locked -p fastwaf-engine --test cve_packs
cargo test --locked -p fastwaf --test rules_gate

shopt -s nullglob
args=()
for pack in rules/cve/*.yaml; do
  args+=(--pack "$pack" --samples "rules/cve/samples/$(basename "$pack")")
done
if [ "${#args[@]}" -eq 0 ]; then
  echo "no CVE rule packs in rules/cve" >&2
  exit 1
fi
for corpus in crates/fastwaf/tests/fixtures/gate/corpus/*/; do
  args+=(--corpus "$corpus")
done
cargo run --locked -p fastwaf -- rules gate "${args[@]}"
