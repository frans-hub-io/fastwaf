#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
version="${1:?usage: package-rules.sh VERSION OUT_DIR}"
out="${2:?usage: package-rules.sh VERSION OUT_DIR}"
version="${version#v}"
name="fastwaf-rules-$version"
archive="$name.tar.gz"

mkdir -p "$out"
out="$(cd "$out" && pwd)"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

mkdir -p "$stage/$name/cve" "$stage/$name/crs"
shopt -s nullglob
packs=("$root"/rules/cve/*.yaml)
if [ "${#packs[@]}" -eq 0 ]; then
  echo "no CVE rule packs in rules/cve" >&2
  exit 1
fi
cp "${packs[@]}" "$stage/$name/cve/"
for notice in "$root"/rules/crs/*/NOTICE; do
  set_name="$(basename "$(dirname "$notice")")"
  cp "$notice" "$stage/$name/crs/NOTICE-$set_name"
done
if [ -z "$(ls "$stage/$name/crs")" ]; then
  echo "no CRS NOTICE file under rules/crs" >&2
  exit 1
fi
if [ ! -s "$root/rules/catalog.json" ]; then
  echo "no rule catalog rules/catalog.json; run cargo run -p fastwaf-crs -- catalog" >&2
  exit 1
fi
cp "$root/rules/catalog.json" "$stage/$name/catalog.json"
cp "$root/LICENSE" "$stage/$name/LICENSE"

(
  cd "$stage"
  tar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner -cf - "$name" | gzip -n -9 > "$out/$archive"
)
(
  cd "$out"
  sha256sum "$archive" > "$archive.sha256"
)
echo "$out/$archive"
