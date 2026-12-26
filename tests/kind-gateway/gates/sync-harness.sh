#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
hx mkdir -p /h
for f in "$G"/*.py; do k -n "$GNS" cp "$f" "harness:/h/$(basename "$f")"; done
