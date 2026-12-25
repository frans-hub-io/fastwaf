#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"

run=${1:?a, b or a run name}
pkg=${2:?go package}
testname=${3:?test name}
shift 3
GO_IMAGE=${GO_IMAGE:-golang:1.27-bookworm}
GO_CACHE_VOLUME=${GO_CACHE_VOLUME:-fastwaf-gw-c-gocache}
out=$RES/conformance
mkdir -p "$out"
cname=fwgw-conformance-$run
"$DOCKER" rm -f "$cname" > /dev/null 2>&1 || true
"$DOCKER" create --name "$cname" --network kind -v "$GO_CACHE_VOLUME:/go" -w /src \
  -e KUBECONFIG=/src/kubeconfig -e GOFLAGS=-mod=mod "$GO_IMAGE" \
  sh -c "mkdir -p /out && go test $pkg -run '^$testname\$' -count=1 -v -timeout 60m -args --gateway-class=fastwaf --conformance-profiles=GATEWAY-TLS,GATEWAY-TCP,GATEWAY-UDP --report-output=/out/report-$run.yaml --organization=FransHub --project=fastwaf-gateway --url=https://github.com/frans-hub-io/fastwaf --version=${CONFORMANCE_VERSION:-spike-1} --contact=https://github.com/frans-hub-io/fastwaf/issues --cleanup-base-resources=false $*" > /dev/null
"$DOCKER" cp "$H/conformance/." "$cname:/src" > /dev/null 2>&1
"$DOCKER" cp "$KUBECONFIG" "$cname:/src/kubeconfig" > /dev/null 2>&1
rc=0
timeout 4000 "$DOCKER" start -a "$cname" > "$WORK/conformance-$run.log" 2>&1 || rc=$?
"$DOCKER" cp "$cname:/out/report-$run.yaml" "$out/report-$run.yaml" > /dev/null 2>&1 || true
"$DOCKER" rm -f "$cname" > /dev/null
k get gateways -n gateway-conformance-infra -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status.conditions[?(@.type=="Accepted")].status}{"/"}{.status.conditions[?(@.type=="Accepted")].reason}{"\t"}{.status.conditions[?(@.type=="Programmed")].status}{"/"}{.status.conditions[?(@.type=="Programmed")].reason}{"\n"}{end}' > "$out/run-$run-gateways.tsv" 2>/dev/null || true
grep -E '^\s*--- (PASS|FAIL|SKIP)' "$WORK/conformance-$run.log" > "$out/run-$run-tests.txt" || true
echo "$rc" > "$out/run-$run-exit.txt"
echo "run $run exit $rc"
