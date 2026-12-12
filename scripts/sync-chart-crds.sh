#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
src="$root/deploy/crds"
dst="$root/deploy/helm/fastwaf/files/crds"
mode="${1:-sync}"

case "$mode" in
  sync)
    mkdir -p "$dst"
    rm -f "$dst"/*.yaml
    cp "$src"/*.yaml "$dst"/
    echo "copied $(ls "$src"/*.yaml | wc -l) CRD file(s) into $dst"
    ;;
  --check)
    if ! diff -r "$src" "$dst" >/dev/null; then
      diff -r "$src" "$dst" | head -20 >&2
      echo "chart CRDs differ from deploy/crds; run scripts/sync-chart-crds.sh" >&2
      exit 1
    fi
    echo "chart CRDs match deploy/crds"
    ;;
  *)
    echo "usage: $0 [--check]" >&2
    exit 2
    ;;
esac
