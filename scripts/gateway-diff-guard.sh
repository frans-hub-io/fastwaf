#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
base_ref="${1:-}"
if [ -z "$base_ref" ]; then
  if git rev-parse -q --verify origin/main >/dev/null; then
    base_ref=origin/main
  else
    base_ref=main
  fi
fi

base="$(git merge-base "$base_ref" HEAD)"
status=0

fail() {
  echo "GW-24: $1" >&2
  status=1
}

changed() {
  {
    git diff --name-only "$base" -- "$@"
    git ls-files --others --exclude-standard -- "$@"
  } | sort -u
}

body() {
  git diff -U0 "$base" -- "$1" | grep -E '^[+-]' | grep -Ev '^(\+\+\+|---) ' || true
}

for crate in core ir engine rules crs libinjection openapi glue controller observe memcheck; do
  files="$(changed "crates/fastwaf-$crate")"
  if [ -n "$files" ]; then
    fail "crates/fastwaf-$crate must not change against $base_ref:"
    echo "$files" >&2
  fi
done

dataplane="$(changed crates/fastwaf-dataplane | grep -vx 'crates/fastwaf-dataplane/src/metrics.rs' || true)"
if [ -n "$dataplane" ]; then
  fail "crates/fastwaf-dataplane may change only in src/metrics.rs:"
  echo "$dataplane" >&2
fi
expected_arm='+ObjectKind::GwSettings
+|ObjectKind::GwTopology
+|ObjectKind::GwEndpoints
+|ObjectKind::GwPolicy
+|ObjectKind::GwClientCa
+|ObjectKind::GwTlsCert=>"gateway",'
metrics="$(body crates/fastwaf-dataplane/src/metrics.rs | tr -d ' \t')"
if [ -n "$metrics" ] && [ "$metrics" != "$expected_arm" ]; then
  fail "crates/fastwaf-dataplane/src/metrics.rs may only gain the gateway arm of kind_label; diff is:"
  echo "$metrics" >&2
fi
if [ -n "$metrics" ] && ! git diff -U0 "$base" -- crates/fastwaf-dataplane/src/metrics.rs | grep -q '^@@.*fn kind_label'; then
  fail "the gateway arm of crates/fastwaf-dataplane/src/metrics.rs is not inside kind_label"
fi

snapshot="$(changed crates/fastwaf-snapshot | grep -vxE 'crates/fastwaf-snapshot/(src/manifest\.rs|src/pusher\.rs|src/lib\.rs|tests/gateway_format\.rs)' || true)"
if [ -n "$snapshot" ]; then
  fail "crates/fastwaf-snapshot may change only in manifest.rs, pusher.rs, lib.rs and tests/gateway_format.rs:"
  echo "$snapshot" >&2
fi
pusher="$(body crates/fastwaf-snapshot/src/pusher.rs | tr -d ' \t')"
expected_pusher='+///Errorsthatcamewiththelastsuccessfulapply(gatewaypods:listenersnotbound).
+pubwarnings:Vec<ApplyError>,
-manifest.verify()?;
+manifest.verify_any()?;
+ifa.ok&&pod_current.is_some_and(|d|a.digest==d.to_string()){
+lock(status).warnings=a.errors;
+}
+s.warnings=a.errors;'
if [ -n "$pusher" ] && [ "$pusher" != "$expected_pusher" ]; then
  fail "crates/fastwaf-snapshot/src/pusher.rs may only switch publish to verify_any and keep the errors of a successful apply, or of an unasked Applied for the pod's current manifest, in PodStatus.warnings; diff is:"
  echo "$pusher" >&2
fi
lib_lines="$(body crates/fastwaf-snapshot/src/lib.rs)"
if [ -n "$lib_lines" ] && echo "$lib_lines" | grep -Evq '^[+-][[:space:]]*(pub use manifest::\{|[A-Za-z_, ]+,?|\};)[[:space:]]*$'; then
  fail "crates/fastwaf-snapshot/src/lib.rs may only change the manifest re-exports; diff is:"
  echo "$lib_lines" >&2
fi

if [ "$status" -eq 0 ]; then
  echo "GW-24: the WAF crates match $base_ref except for the listed gateway lines"
fi
exit "$status"
