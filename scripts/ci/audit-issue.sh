#!/usr/bin/env bash
set -euo pipefail

state="${1:?usage: audit-issue.sh ok|failed REPORT_FILE}"
report="${2:?usage: audit-issue.sh ok|failed REPORT_FILE}"
title="Scheduled supply-chain check failed"
label="supply-chain"
repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
run_url="${GITHUB_SERVER_URL:-https://github.com}/$repo/actions/runs/${GITHUB_RUN_ID:-0}"

number="$(gh issue list --repo "$repo" --state open --label "$label" --search "\"$title\" in:title" --json number --jq '.[0].number // empty')"

case "$state" in
  ok)
    if [ -n "$number" ]; then
      gh issue close "$number" --repo "$repo" --comment "The scheduled check passes again ($run_url)."
    fi
    ;;
  failed)
    body="$(mktemp)"
    trap 'rm -f "$body"' EXIT
    {
      echo "The daily dependency check failed on the default branch."
      echo
      echo "Run: $run_url"
      echo "Updated: $(date -u +%Y-%m-%dT%H:%MZ)"
      echo
      echo '```'
      tail -c 50000 "$report"
      echo '```'
    } > "$body"
    if [ -n "$number" ]; then
      gh issue edit "$number" --repo "$repo" --body-file "$body"
    else
      gh label create "$label" --repo "$repo" --color B60205 --description "Dependency advisories and policy failures" 2>/dev/null || true
      gh issue create --repo "$repo" --title "$title" --label "$label" --body-file "$body"
    fi
    ;;
  *)
    echo "state must be ok or failed" >&2
    exit 2
    ;;
esac
