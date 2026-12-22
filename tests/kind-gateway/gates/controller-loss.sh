#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
gate_begin controller-loss

DOWN_S=${DOWN_SECONDS:-660}
PROM_IMAGE=${PROM_IMAGE:-prom/prometheus:v3.5.0@sha256:63805ebb8d2b3920190daf1cb14a60871b16fd38bed42b857a3182bc621f4996}
svc=$(k -n "$NS" get svc -l gateway.networking.k8s.io/gateway-name=gates -o jsonpath='{.items[0].spec.clusterIP}')
label=fastwaf.franshub.io/gateway=$(gw_label gates)
tl=$GOUT/timeline.txt
: > "$tl"
mark() { echo "$1 $(now_ms)" >> "$tl"; }
total=$((DOWN_S + 240))
rm -f "$GOUT/samples.jsonl"
python3 "$G/sampler.py" "$GOUT/samples.jsonl" 10 "$total" "$label" &
sampler=$!
k -n "$GNS" exec harness -- python3 -u /h/mqtt_fleet.py "$svc" 1883 100 cl-probe "$total" 1 > "$GOUT/probe.jsonl" 2> "$GOUT/probe.err" &
probe=$!
k -n "$GNS" exec harness -- python3 -u /h/publisher.py "$svc" 1883 cl-pub cl/x 0.5 "$total" > "$GOUT/publisher.jsonl" 2> "$GOUT/publisher.err" &
pub=$!
ov_rows=$GOUT/override-rows.tsv
: > "$ov_rows"
if [ "${OVERRIDE_CHECK:-1}" = 1 ]; then
  ov_until=$(( $(date +%s) + ${OVERRIDE_EXPIRE_AFTER:-180} ))
  ov_at=$(date -u -d "@$ov_until" +%FT%TZ)
  echo "override_until $(( ov_until * 1000 ))" >> "$tl"
  printf '%s\n' "apiVersion: fastwaf.franshub.io/v1alpha1" "kind: FastWafListenerOverride" "metadata:" "  name: cl-observe" "  namespace: $GNS" "spec:" "  targetRef:" "    kind: Gateway" "    name: gates" "    sectionName: mqtt" "  mode: Observe" "  expiresAt: \"$ov_at\"" "  reason: controller-loss gate, override that ends during the outage" | k apply -f - > /dev/null
  k -n "$GNS" exec harness -- python3 -u /h/publisher.py "$svc" 1883 cl-ov ov/x 0.5 "$total" > "$GOUT/override-publisher.jsonl" 2> "$GOUT/override-publisher.err" &
  ovpub=$!
fi
sleep 45
if [ "${OVERRIDE_CHECK:-1}" = 1 ]; then
  ov_ips=$(proxy_pods gates | awk '{print $2}' | paste -sd,)
  for _ in $(seq 1 30); do
    [ "$(metrics "$ov_ips" fastwaf_gw_override_active | grep -cE 'OBSERVE.* 1$')" -ge 2 ] && break
    sleep 2
  done
  metrics "$ov_ips" fastwaf_gw_override_active > "$GOUT/override-gauge-before.txt"
  k -n "$GNS" get fastwaflisteneroverride cl-observe -o jsonpath='{.status.conditions[?(@.type=="Accepted")].status}{"/"}{.status.conditions[?(@.type=="Accepted")].reason}{"\n"}' > "$GOUT/override-status-before.txt"
fi
before_pods=$(k -n "$NS" get pods -l "$label" -o jsonpath='{.items[*].metadata.name}')
echo "$before_pods" > "$GOUT/pods-before.txt"
mark controller_down_start
k -n "$NS" scale deploy/fastwaf-gateway-controller --replicas=0 > /dev/null
k -n "$NS" wait --for=delete pod -l app.kubernetes.io/component=gateway-controller --timeout=120s > /dev/null 2>&1 || true
mark controller_down
sleep 60
mark broker_delete
k -n "$GNS" delete pod -l app=broker --wait=false > /dev/null
sleep 90
mark broker_scale_2
k -n "$GNS" scale deploy/broker --replicas=2 > /dev/null
sleep 60
mark policy_patch
k -n "$GNS" patch fastwafbrokerpolicy gates --type=json -p '[{"op":"add","path":"/spec/mqtt/rules/-","value":{"name":"deny-cl-x","action":"DENY","operations":["PUBLISH"],"topics":["cl/x"]}}]' > /dev/null
sleep 60
victim=$(echo "$before_pods" | tr ' ' '\n' | head -1)
echo "$victim" > "$GOUT/restarted-pod.txt"
for p in $before_pods; do k -n "$NS" logs "$p" > "$GOUT/proxy-$p.log" 2>&1 || true; done
mark proxy_delete
k -n "$NS" delete pod "$victim" --wait=false > /dev/null
now=$(now_ms)
start=$(awk '$1=="controller_down" {print $2}' "$tl")
rest=$(( DOWN_S - (now - start) / 1000 ))
[ "$rest" -gt 0 ] && sleep "$rest"
k -n "$NS" get pods -l "$label" -o wide > "$GOUT/pods-before-recovery.txt"
mark controller_up_start
k -n "$NS" scale deploy/fastwaf-gateway-controller --replicas=2 > /dev/null
for _ in $(seq 1 120); do
  [ -n "$(k -n "$NS" get pods -l app.kubernetes.io/component=gateway-controller -o name 2>/dev/null)" ] && break
  sleep 0.5
done
k -n "$NS" wait --for=condition=Ready pod -l app.kubernetes.io/component=gateway-controller --timeout=180s > /dev/null || true
mark controller_ready
for _ in $(seq 1 120); do
  h=$(k -n "$NS" get lease fastwaf-gateway-controller -o jsonpath='{.spec.holderIdentity}' 2>/dev/null || true)
  if [ -n "$h" ] && k -n "$NS" get pod "$h" > /dev/null 2>&1; then mark controller_leader; break; fi
  sleep 1
done
wait "$pub" || true
[ -z "${ovpub:-}" ] || wait "$ovpub" || true
wait "$probe" || true
wait "$sampler" || true
k -n "$GNS" patch fastwafbrokerpolicy gates --type=json -p '[{"op":"remove","path":"/spec/mqtt/rules/2"}]' > /dev/null
k -n "$GNS" scale deploy/broker --replicas=1 > /dev/null
k -n "$NS" get pods -l "$label" -o wide > "$GOUT/pods-after.txt"

if [ "${OVERRIDE_CHECK:-1}" = 1 ]; then
  for p in $before_pods; do k -n "$NS" logs "$p" > "$GOUT/proxy-$p.after.log" 2>/dev/null && mv "$GOUT/proxy-$p.after.log" "$GOUT/proxy-$p.log" || rm -f "$GOUT/proxy-$p.after.log"; done
  for _ in $(seq 1 30); do
    [ "$(k -n "$GNS" get fastwaflisteneroverride cl-observe -o jsonpath='{.status.conditions[?(@.type=="Accepted")].reason}')" = Expired ] && break
    sleep 2
  done
  k -n "$GNS" get fastwaflisteneroverride cl-observe -o jsonpath='{.status.conditions[?(@.type=="Accepted")].status}{"/"}{.status.conditions[?(@.type=="Accepted")].reason}{"\n"}' > "$GOUT/override-status-after.txt"
  k -n "$GNS" get events --field-selector involvedObject.name=cl-observe -o jsonpath='{range .items[*]}{.type}{" "}{.reason}{" "}{.lastTimestamp}{"\n"}{end}' > "$GOUT/override-events.txt" 2>/dev/null || true
  k -n "$GNS" delete fastwaflisteneroverride cl-observe --ignore-not-found > /dev/null
  python3 "$G/cl_override_analyse.py" "$GOUT" > "$ov_rows"
fi
python3 "$G/cl_analyse.py" "$GOUT" > "$GOUT/rows.tsv"
cat "$ov_rows" >> "$GOUT/rows.tsv"
cat "$GOUT/rows.tsv" >> "$GOUT/results.tsv"

rules=$WORK/gw-rules.yaml
"$HELM" template fastwaf "$REPO/deploy/helm/fastwaf" --namespace "$NS" --set gateway.enabled=true --set "gateway.namespaces={$GNS}" \
  --set metrics.prometheusRule.enabled=true --set networkPolicy.enabled=false --show-only templates/gateway-monitoring.yaml \
  | python3 -c 'import sys, yaml; d = yaml.safe_load(sys.stdin); print(yaml.safe_dump({"groups": d["spec"]["groups"]}, sort_keys=False))' > "$rules"
cp "$rules" "$GOUT/promtool-rules.yaml"
c=fwgw-promtool
"$DOCKER" rm -f "$c" > /dev/null 2>&1 || true
"$DOCKER" create --name "$c" --entrypoint /bin/promtool -w /w "$PROM_IMAGE" test rules promtool-test.yaml > /dev/null
"$DOCKER" cp "$GOUT/promtool-rules.yaml" "$c:/w/promtool-rules.yaml" > /dev/null
"$DOCKER" cp "$GOUT/promtool-test.yaml" "$c:/w/promtool-test.yaml" > /dev/null
rc=0
"$DOCKER" start -a "$c" > "$GOUT/promtool.log" 2>&1 || rc=$?
"$DOCKER" rm -f "$c" > /dev/null
if [ "$rc" = 0 ]; then res=PASS; else res=FAIL; fi
row "promtool test rules: FastWafGatewaySnapshotStale on the surviving pod's sampled snapshot age (fires at the first sample above 600 s, not before)" "exit $rc" "exit 0" "$res"
note "- The gateway controller Deployment was scaled to 0 for about $DOWN_S s (the age alert needs more than 600 s since the last confirmation). Meanwhile, as in the contract: the broker pod was deleted (t+60 s), the broker was scaled from 1 to 2 (t+150 s), the FastWafBrokerPolicy got a deny rule for cl/x (t+210 s), and one proxy pod was deleted (t+270 s). Timeline in \`timeline.txt\` (unix ms)."
note "- Load: 100 raw MQTT 5 sessions (\`mqtt_fleet.py\`, reconnect 1 s after a close) and one Paho MQTT 5 publisher sending QoS 1 to cl/x every 500 ms, all through the Gateway Service ClusterIP. Pods were sampled every 10 s (\`samples.jsonl\`: Kubernetes Ready condition and proxy metrics)."
[ "${OVERRIDE_CHECK:-1}" != 1 ] || note "- Override expiry during the outage (A20): before the outage a FastWafListenerOverride \`cl-observe\` put the TCP listener in Observe with \`expiresAt\` about $(( ${OVERRIDE_EXPIRE_AFTER:-180} - 60 )) s after the controller went down; a second Paho MQTT 5 publisher sent QoS 1 to ov/x (denied by the policy's default) every 500 ms (\`override-publisher.jsonl\`). Proxy audit events and logs: \`proxy-<pod>.log\` (the restarted pod's log taken just before its deletion)."
note "- The promtool test (\`promtool-test.yaml\`) feeds the surviving pod's sampled \`fastwaf_gw_snapshot_age_seconds\` values (one every 10 s) into the chart's rule (\`promtool-rules.yaml\`), with prom/prometheus v3.5.0."
gate_end "Controller-loss gate"
