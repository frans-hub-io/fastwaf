#!/usr/bin/env bash
set -euo pipefail

G=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
H=$(cd "$G/.." && pwd)
REPO=$(cd "$H/../.." && pwd)
KIND=${KIND:-kind}
KUBECTL=${KUBECTL:-kubectl}
HELM=${HELM:-helm}
DOCKER=${DOCKER:-docker}
CLUSTER=${CLUSTER:-fastwaf-gw-gates}
CLUSTER_MODE=${CLUSTER_MODE:-kind}
WORK=${WORK_DIR:?set WORK_DIR to a scratch directory that lives as long as the cluster}
RES=${RESULTS_DIR:-$H/results}
NS=${CONTROLLER_NAMESPACE:-fastwaf-system}
GNS=${GATES_NAMESPACE:-fwgw-gates}
CLASS=${GATEWAY_CLASS:-fastwaf}
export FWGW_NS=$NS FWGW_GNS=$GNS
if [ "$CLUSTER_MODE" = kind ]; then
  export KUBECONFIG=$WORK/kubeconfig
else
  : "${KUBECONFIG:?set KUBECONFIG for CLUSTER_MODE=$CLUSTER_MODE}"
  export KUBECONFIG
fi
mkdir -p "$WORK" "$RES"

k() { "$KUBECTL" "$@"; }
hx() { "$KUBECTL" -n "$GNS" exec harness -- "$@"; }
hxi() { "$KUBECTL" -n "$GNS" exec -i harness -- "$@"; }
now_ms() { date +%s%3N; }
utc() { date -u +%FT%T.%3NZ; }

gate_begin() {
  GATE=$1
  GOUT=$RES/$GATE
  mkdir -p "$GOUT"
  : > "$GOUT/results.tsv"
  : > "$GOUT/notes.md"
  GATE_START=$(utc)
}

row() {
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$GOUT/results.tsv"
  echo "$4 | $1 | $2 | $3"
}

judge() {
  local name=$1 got=$2 op=$3 want=$4 res=FAIL
  if python3 -c "import sys; g=float(sys.argv[1]); w=float(sys.argv[3]); sys.exit(0 if {'<=':g<=w,'<':g<w,'>=':g>=w,'>':g>w,'==':g==w}[sys.argv[2]] else 1)" "$got" "$op" "$want"; then res=PASS; fi
  row "$name" "$got" "$op $want" "$res"
}

note() { printf '%s\n' "$*" >> "$GOUT/notes.md"; }

retry() {
  local n=$1 i
  shift
  for i in $(seq 1 "$n"); do
    "$@" && return 0
    sleep 5
  done
  return 1
}

gate_end() {
  local title=$1
  {
    echo "# $title"
    echo
    if [ "$CLUSTER_MODE" = kind ]; then
      echo "Cluster \`$CLUSTER\` (kind, one node), image \`${FASTWAF_IMAGE:-unknown}\`, started $GATE_START, finished $(utc)."
    else
      echo "Cluster \`$CLUSTER\` ($CLUSTER_MODE), image \`${FASTWAF_IMAGE:-unknown}\`, started $GATE_START, finished $(utc)."
    fi
    echo
    echo "| Check | Measured | Threshold | Result |"
    echo "|---|---|---|---|"
    while IFS=$'\t' read -r n g w r; do
      echo "| $n | $g | $w | $r |"
    done < "$GOUT/results.tsv"
    if [ -s "$GOUT/notes.md" ]; then
      echo
      echo "## Notes"
      echo
      cat "$GOUT/notes.md"
    fi
  } > "$GOUT/results.md"
  rm -f "$GOUT/notes.md"
  local f
  f=$(grep -c $'\tFAIL$' "$GOUT/results.tsv" || true)
  echo "$GATE: $f failed, $GOUT/results.md"
}

gw_label() { k -n "$NS" get deploy -l gateway.networking.k8s.io/gateway-name="$1",gateway.networking.k8s.io/gateway-namespace="${2:-$GNS}" -o jsonpath='{.items[0].metadata.labels.fastwaf\.franshub\.io/gateway}'; }
proxy_pods() { k -n "$NS" get pods -l fastwaf.franshub.io/gateway="$(gw_label "${1:-gates}")" --field-selector=status.phase=Running -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.podIP}{"\n"}{end}'; }
metrics() { hx python3 /h/metrics.py "$@"; }
gw_cond() { k -n "${3:-$GNS}" get gateway "$1" -o jsonpath="{.status.conditions[?(@.type==\"$2\")].status}"; }
wait_programmed() {
  local gw=$1 tries=${2:-90} gen obs st
  for _ in $(seq 1 "$tries"); do
    gen=$(k -n "$GNS" get gateway "$gw" -o jsonpath='{.metadata.generation}')
    st=$(k -n "$GNS" get gateway "$gw" -o jsonpath='{.status.conditions[?(@.type=="Programmed")].status}')
    obs=$(k -n "$GNS" get gateway "$gw" -o jsonpath='{.status.conditions[?(@.type=="Programmed")].observedGeneration}')
    [ "$st" = True ] && [ "$obs" = "$gen" ] && return 0
    sleep 1
  done
  return 1
}
