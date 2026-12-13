#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
channel="$(sed -n 's/^channel *= *"\(.*\)"$/\1/p' "$root/rust-toolchain.toml")"
if [ -z "$channel" ]; then
  echo "no channel in rust-toolchain.toml" >&2
  exit 1
fi

args=(toolchain install "$channel" --profile minimal --component rustfmt --component clippy --no-self-update)
for target in "$@"; do
  args+=(--target "$target")
done
rustup "${args[@]}"
rustup default "$channel"
rustc --version
cargo --version
