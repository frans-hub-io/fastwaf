#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
package="${1:-fastwaf}"
tree="${CARGO_TREE_FILE:-}"

if [ -z "$tree" ]; then
  tree="$(mktemp)"
  trap 'rm -f "$tree"' EXIT
  (cd "$root" && cargo tree --locked -e normal -p "$package" --prefix none --no-dedupe) > "$tree"
fi

status=0
while IFS= read -r line; do
  [ -n "$line" ] || continue
  name="${line%% *}"
  case "$name" in
    *enterprise*|*-ee|*-ee-*)
      echo "enterprise crate in the dependency tree: $line" >&2
      status=1
      continue
      ;;
  esac
  if [[ "$line" =~ ^[A-Za-z0-9_-]+\ v[0-9][^\ ]*(\ \(\*\))?(\ \(proc-macro\))?$ ]]; then
    continue
  fi
  if [[ "$line" =~ ^fastwaf[A-Za-z0-9_-]*\ v[0-9][^\ ]*\ \(${root}/crates/[A-Za-z0-9_-]+\)(\ \(\*\))?$ ]]; then
    continue
  fi
  echo "unexpected dependency source: $line" >&2
  status=1
done < "$tree"

if [ "$status" -eq 0 ]; then
  echo "dependency tree of $package: only crates.io crates and in-repo crates"
fi
exit "$status"
