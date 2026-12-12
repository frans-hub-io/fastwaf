#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
src="$root/rules/cve"
dst="$root/deploy/helm/fastwaf/files/cve"
mode="${1:-sync}"

case "$mode" in
  sync)
    mkdir -p "$dst"
    rm -f "$dst"/*.yaml
    cp "$src"/*.yaml "$dst"/
    echo "copied $(ls "$src"/*.yaml | wc -l) CVE rule pack(s) into $dst"
    ;;
  --check)
    if ! diff -r -x samples "$src" "$dst" >/dev/null; then
      diff -r -x samples "$src" "$dst" | head -20 >&2
      echo "chart CVE rule packs differ from rules/cve; run scripts/sync-chart-packs.sh" >&2
      exit 1
    fi
    echo "chart CVE rule packs match rules/cve"
    ;;
  *)
    echo "usage: $0 [--check]" >&2
    exit 2
    ;;
esac
