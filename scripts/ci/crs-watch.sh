#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mode="${1:?usage: crs-watch.sh check|pr OUT_DIR}"
out="${2:?usage: crs-watch.sh check|pr OUT_DIR}"
repo="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
upstream="coreruleset/coreruleset"

emit() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    echo "$1=$2" >> "$GITHUB_OUTPUT"
  fi
  echo "$1=$2"
}

check() {
  local current latest src commit ftw_status summary
  current="$(find "$root/rules/crs" -mindepth 1 -maxdepth 1 -type d -name 'v[0-9]*' -printf '%f\n' | sort -V | tail -n 1)"
  latest="$(gh api "repos/$upstream/releases/latest" --jq .tag_name)"
  [[ "$latest" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "unexpected CRS tag: $latest" >&2; exit 1; }
  echo "current rule set: $current, latest CRS release: $latest"
  emit tag "$latest"
  if [ "$(printf '%s\n%s\n' "$current" "$latest" | sort -V | tail -n 1)" = "$current" ]; then
    emit changed false
    return 0
  fi
  if gh api "repos/$repo/branches/crs/$latest" > /dev/null 2>&1; then
    echo "branch crs/$latest already exists; nothing to do"
    emit changed false
    return 0
  fi

  mkdir -p "$out"
  echo "$latest" > "$out/tag"
  src="${CRS_SRC_DIR:-$(mktemp -d)}"
  git clone --quiet --depth 1 --branch "$latest" "https://github.com/$upstream.git" "$src"
  commit="$(git -C "$src" rev-parse HEAD)"

  (cd "$root" && cargo build --release --locked -p fastwaf -p fastwaf-crs)
  "$root/target/release/fastwaf-crs" transpile "$src/rules" \
    --out "$out/candidate/rules/crs/$latest" \
    --crs-version "${latest#v}" --crs-commit "$commit" --fw-revision 1 > "$out/transpile.txt"

  ftw_status=0
  FASTWAF_BIN="$root/target/release/fastwaf" \
  FASTWAF_CRS_BIN="$root/target/release/fastwaf-crs" \
  FASTWAF_ENVOY_BIN="${FASTWAF_ENVOY_BIN:-$HOME/.local/bin/envoy}" \
  FTW_BIN="${FTW_BIN:-$HOME/.local/bin/ftw}" \
  CRS_TESTS_DIR="$src/tests/regression/tests" \
  FTW_OUT_DIR="$out/ftw" \
    "$root/scripts/ftw/run.sh" > "$out/ftw-run.txt" 2>&1 || ftw_status=$?

  summary="$out/summary.md"
  {
    echo "OWASP CRS $latest (commit \`$commit\`) is released; the repository carries $current."
    echo
    echo "This pull request adds the transpiled rule set \`rules/crs/$latest\` and nothing else."
    echo "It is not wired into the build yet: the embedded rule set stays $current until a person reviews the changes."
    echo
    echo "## Transpiler output"
    echo
    echo '```'
    tail -n 80 "$out/transpile.txt"
    echo '```'
    echo
    echo "## go-ftw: CRS $latest regression tests against the embedded $current rule set (exit $ftw_status)"
    echo
    echo "Expected failures are the ones listed for $current, so new CRS tests and rules show up as extra failures."
    echo
    echo '```'
    if [ -s "$out/ftw/summary.txt" ]; then
      head -c 30000 "$out/ftw/summary.txt"
    else
      tail -n 60 "$out/ftw-run.txt"
    fi
    echo '```'
    echo
    echo "Run: ${GITHUB_SERVER_URL:-https://github.com}/$repo/actions/runs/${GITHUB_RUN_ID:-0}"
  } > "$summary"
  emit changed true
}

pr() {
  local tag branch candidate outside
  tag="$(cat "$out/tag")"
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "unexpected CRS tag in the artifact" >&2; exit 1; }
  branch="crs/$tag"
  candidate="$out/candidate/rules/crs/$tag"
  if [ ! -d "$candidate" ] || [ -L "$candidate" ]; then
    echo "no candidate for $tag in $out" >&2
    exit 1
  fi
  if [ -n "$(find "$candidate" ! -type f ! -type d -print -quit)" ]; then
    echo "the candidate holds something other than files and directories" >&2
    exit 1
  fi
  cd "$root"
  [ ! -e "rules/crs/$tag" ] || { echo "rules/crs/$tag already exists" >&2; exit 1; }
  git switch -c "$branch"
  cp -r "$candidate" rules/crs/
  git add "rules/crs/$tag"
  outside="$(git diff --cached --name-only | grep -v "^rules/crs/$tag/" || true)"
  [ -z "$outside" ] || { echo "staged paths outside rules/crs/$tag" >&2; exit 1; }
  git -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
    commit --quiet -m "Add transpiled CRS $tag rule set"
  git push origin "$branch"
  gh pr create --repo "$repo" --base main --head "$branch" --title "CRS $tag: transpiled rule set candidate" --body-file "$out/summary.md"
}

case "$mode" in
  check) check ;;
  pr) pr ;;
  *) echo "mode must be check or pr" >&2; exit 2 ;;
esac
