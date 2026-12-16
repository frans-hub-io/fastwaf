#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="${1:?usage: sbom-attest.sh REPOSITORY DIGEST OUT_DIR}"
digest="${2:?usage: sbom-attest.sh REPOSITORY DIGEST OUT_DIR}"
out="${3:?usage: sbom-attest.sh REPOSITORY DIGEST OUT_DIR}"
retry="$here/retry.sh"

mkdir -p "$out"
manifests="$(docker buildx imagetools inspect "$repo@$digest" --format '{{json .Manifest}}' | python3 -I -c '
import json
import sys

manifest = json.load(sys.stdin)
for entry in manifest.get("manifests", []):
    platform = entry.get("platform", {})
    arch = platform.get("architecture")
    if platform.get("os") == "linux" and arch and arch != "unknown":
        print(arch, entry["digest"])
')"
if [ -z "$manifests" ]; then
  echo "no linux platform manifests found in $repo@$digest" >&2
  exit 1
fi

while read -r arch platform_digest; do
  base="$out/sbom-image-$arch"
  syft scan "registry:$repo@$platform_digest" -o "spdx-json=$base.spdx.json" -o "cyclonedx-json=$base.cdx.json"
  python3 -I "$here/sbom-no-enterprise.py" "$base.spdx.json"
  "$retry" cosign attest --yes --type spdxjson --predicate "$base.spdx.json" "$repo@$platform_digest"
  "$retry" cosign attest --yes --type cyclonedx --predicate "$base.cdx.json" "$repo@$platform_digest"
  echo "attested SBOMs for $repo@$platform_digest ($arch)"
done <<<"$manifests"
