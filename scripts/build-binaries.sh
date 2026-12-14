#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
archs="${ARCHS:-amd64 arm64}"
dist="${DIST_DIR:-$root/dist}"
target_dir="${CARGO_TARGET_DIR:-$root/target}"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
features="${FASTWAF_FEATURES:-}"
auditable="${FASTWAF_AUDITABLE:-auto}"

export CARGO_TARGET_DIR="$target_dir"
export CARGO_PROFILE_RELEASE_STRIP="${CARGO_PROFILE_RELEASE_STRIP:-symbols}"
export CARGO_PROFILE_RELEASE_DEBUG="${CARGO_PROFILE_RELEASE_DEBUG:-0}"
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$root=/build/fastwaf --remap-path-prefix=$cargo_home=/build/cargo --remap-path-prefix=$target_dir=/build/target"

command -v cargo-zigbuild >/dev/null || { echo "cargo-zigbuild not found on PATH" >&2; exit 2; }
command -v zig >/dev/null || { echo "zig not found on PATH" >&2; exit 2; }
case "$auditable" in
  auto) if command -v cargo-auditable >/dev/null; then auditable=1; else auditable=0; fi ;;
  1) command -v cargo-auditable >/dev/null || { echo "cargo-auditable not found on PATH (FASTWAF_AUDITABLE=1)" >&2; exit 2; } ;;
  0) ;;
  *) echo "FASTWAF_AUDITABLE must be auto, 1 or 0" >&2; exit 2 ;;
esac

for arch in $archs; do
  case "$arch" in
    amd64) triple=x86_64-unknown-linux-musl ;;
    arm64) triple=aarch64-unknown-linux-musl ;;
    *) echo "unsupported arch: $arch (amd64, arm64)" >&2; exit 2 ;;
  esac
  args=(zigbuild --locked --release -p fastwaf --bin fastwaf --target "$triple")
  if [ "$auditable" = 1 ]; then
    args=(auditable "${args[@]}")
  fi
  if [ -n "$features" ]; then
    args+=(--features "$features")
  fi
  echo "building $arch ($triple)"
  (cd "$root" && cargo "${args[@]}")
  bin="$target_dir/$triple/release/fastwaf"
  for leak in "$root/crates/" "$cargo_home/registry/" "$target_dir/"; do
    if grep -a -q -F "$leak" "$bin"; then
      echo "$bin contains the local path $leak" >&2
      exit 1
    fi
  done
  if [ "$auditable" = 1 ] && command -v readelf >/dev/null && ! readelf -S "$bin" | grep -q '\.dep-v0'; then
    echo "$bin has no embedded dependency list (.dep-v0)" >&2
    exit 1
  fi
  if command -v readelf >/dev/null && readelf -l "$bin" | grep -q 'INTERP'; then
    echo "$bin is dynamically linked" >&2
    exit 1
  fi
  install -d "$dist/$arch"
  install -m 0755 "$bin" "$dist/$arch/fastwaf"
  sha256sum "$dist/$arch/fastwaf"
done
