#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
pins="$root/scripts/ci/pins.md"
status=0

while IFS= read -r ref; do
  case "$ref" in
    ./*) continue ;;
  esac
  if ! [[ "$ref" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$ ]]; then
    echo "not pinned by a full commit SHA: $ref" >&2
    status=1
    continue
  fi
  sha="${ref##*@}"
  if ! grep -q "$sha" "$pins"; then
    echo "missing from scripts/ci/pins.md: $ref" >&2
    status=1
  fi
done < <(grep -rhoE '^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*[^[:space:]]+' "$root/.github/workflows" | sed -E 's/^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*//' | sort -u)

if grep -rnE 'secrets\.[A-Za-z_]+' "$root/.github/workflows" | grep -E 'echo|printf|set -x' >&2; then
  echo "a secret is used on a line that prints" >&2
  status=1
fi

if [ "$status" -eq 0 ]; then
  echo "all actions are pinned and listed in scripts/ci/pins.md"
fi
exit "$status"
