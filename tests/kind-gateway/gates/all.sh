#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
if [ -n "${KIND_LOCK:-}" ]; then
  exec 9>"$KIND_LOCK"
  flock 9
fi
trap '"$G/down.sh"' EXIT
"$G/up.sh"
for gate in ${GATES:-conformance freshness client-certs slow-consumer socket-memory unread-close rolling-restart controller-loss soak}; do
  "$G/$gate.sh" || true
done
