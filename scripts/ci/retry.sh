#!/usr/bin/env bash
set -uo pipefail

attempts="${RETRY_ATTEMPTS:-6}"
delay="${RETRY_DELAY:-5}"
if [ "$#" -eq 0 ]; then
  echo "usage: retry.sh COMMAND [ARG]..." >&2
  exit 2
fi
for attempt in $(seq 1 "$attempts"); do
  if "$@"; then
    exit 0
  fi
  if [ "$attempt" -lt "$attempts" ]; then
    echo "attempt $attempt of $attempts failed, retrying in ${delay}s" >&2
    sleep "$delay"
    delay=$((delay * 2))
  fi
done
echo "failed after $attempts attempts: $1" >&2
exit 1
