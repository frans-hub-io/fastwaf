#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "$0")/lib.sh"
gate_begin freshness
rm -f "$GOUT"/fwgw-*.log "$GOUT"/events.jsonl

svc=$(k -n "$NS" get svc -l gateway.networking.k8s.io/gateway-name=gates -o jsonpath='{.items[0].spec.clusterIP}')
pods=$(proxy_pods gates | awk '{print $1}')
ips=$(proxy_pods gates | awk '{print $2}' | paste -sd,)
closed() { metrics "$ips" fastwaf_gw_sessions_closed_total | { grep -v 'reason="client"' || true; } | awk '{s+=$NF} END {print s+0}'; }
policy() { k -n "$GNS" patch fastwafbrokerpolicy gates --type=json -p "$1" > /dev/null; echo "$(now_ms)"; }
deny_ta='[{"op":"add","path":"/spec/mqtt/rules/-","value":{"name":"deny-t-a","action":"DENY","operations":["PUBLISH"],"topics":["t/a"]}}]'
undeny_ta='[{"op":"remove","path":"/spec/mqtt/rules/2"}]'
revoke='[{"op":"replace","path":"/spec/mqtt/clients/denyIds","value":["fresh-revoke"]}]'
unrevoke='[{"op":"replace","path":"/spec/mqtt/clients/denyIds","value":[]}]'
bind_identity='[{"op":"add","path":"/spec/mqtt/identity","value":{"source":"CN","bindClientId":true}}]'
unbind_identity='[{"op":"remove","path":"/spec/mqtt/identity"}]'

wait_apply() {
  local since=$1 p n
  for _ in $(seq 1 60); do
    n=0
    for p in $pods; do
      if k -n "$NS" logs "$p" --since=5m 2>/dev/null | grep '"gateway snapshot applied"' | python3 "$G/logtime.py" --after "$since" | grep -q .; then n=$((n+1)); fi
    done
    [ "$n" = "$(echo "$pods" | wc -w)" ] && return 0
    sleep 0.5
  done
  return 1
}
programmed_after() {
  local since=$1
  for _ in $(seq 1 60); do
    if [ "$(gw_cond gates Programmed)" = True ]; then echo $(( $(now_ms) - since )); return 0; fi
    sleep 0.2
  done
  echo -1
}

ev=$GOUT/events.jsonl
fifo=$WORK/freshness.fifo
rm -f "$fifo"; mkfifo "$fifo"
before=$(closed)
t0=$(now_ms)
k -n "$GNS" exec -i harness -- python3 -u /h/freshness.py "$svc" 1883 < "$fifo" > "$ev" 2> "$GOUT/client.err" &
cpid=$!
exec 7> "$fifo"
echo start >&7
sleep 5
p1=$(policy "$deny_ta"); wait_apply "$p1"; prog1=$(programmed_after "$p1")
sleep 4
p1b=$(policy "$undeny_ta"); wait_apply "$p1b"
echo v311 >&7
sleep 5
p2=$(policy "$deny_ta"); wait_apply "$p2"; prog2=$(programmed_after "$p2")
sleep 12
p2b=$(policy "$undeny_ta"); wait_apply "$p2b"
mid=$(closed)
echo revoke >&7
sleep 5
p3=$(policy "$revoke"); wait_apply "$p3"
sleep 4
after=$(closed)
p3b=$(policy "$unrevoke"); wait_apply "$p3b"
echo identity >&7
sleep 5
p4=$(policy "$bind_identity"); wait_apply "$p4"; prog4=$(programmed_after "$p4")
sleep 4
p4b=$(policy "$unbind_identity"); wait_apply "$p4b"
echo end >&7
exec 7>&-
wait "$cpid" || true
retry 5 k -n "$GNS" logs deploy/broker --since-time="$(date -u -d @$((t0/1000 - 5)) +%FT%TZ)" > "$GOUT/broker.txt" 2>&1 || true
for p in $pods; do k -n "$NS" logs "$p" --since-time="$(date -u -d @$((t0/1000 - 5)) +%FT%TZ)" > "$GOUT/$p.log" 2>&1 || true; done
printf '%s\n' "deny_v5 $p1" "allow_v5 $p1b" "deny_v311 $p2" "allow_v311 $p2b" "revoke $p3" "unrevoke $p3b" "identity $p4" "unidentity $p4b" > "$GOUT/patches.txt"
FRESH_PROG_IDENTITY=$prog4 python3 "$G/freshness_analyse.py" "$GOUT" "$before" "$mid" "$after" "$prog1" "$prog2" >> "$GOUT/results.tsv"
cat "$GOUT/results.tsv"
note "- Clients: Eclipse Paho Python 2.1.0 in the harness pod, connected to the Gateway Service ClusterIP (TCP listener, MQTT parsed, 2 proxy replicas). The analysed pod is the one whose audit log carries the client's denial; its \`gateway snapshot applied\` log line is the apply event."
note "- Phases: MQTT 5 QoS 1 to t/a every 100 ms, deny rule added; MQTT 3.1.1 QoS 0 to t/a every 100 ms, deny rule added (keep-alive 5 s, so PINGREQ/PINGRESP proves the connection stayed open for 12 s); client id \`fresh-revoke\` added to denyIds while it publishes to t/b."
note "- paho-mqtt 2.1.0 parses a DISCONNECT reason code only when the remaining length is above 2; the proxy (like Mosquitto) sends the reason code alone (remaining length 1, valid MQTT 5), so the harness reads the reason byte from the raw packet."
note "- After the revoke, paho reconnects on its own; those CONNECTs are refused with CONNACK 0x87, which is why the proxy counts more than one close."
note "- The revoked client carries a QoS 1 Will on t/will/fresh-revoke, which the subscriber (t/#) would receive if the broker published it. Amendment A33-P: on this close the proxy writes DISCONNECT 0x00 to the broker first, so the broker discards the Will; Mosquitto logs a DISCONNECT as \"disconnected\" and a bare close as \"closed its connection\" (\`broker.txt\`)."
note "- Identity binding (A34-P): Gateway listeners do not verify client certificates in this release (the controller writes no client CA into the snapshot, and Gateway API frontend client certificate validation is not implemented), so a revoked certificate identity cannot be exercised on a cluster. The gate instead adds \`spec.mqtt.identity\` (source CN, bindClientId) to the policy while client fresh-id (no client certificate) publishes to t/c, and records the fail-closed outcome: its next message closes it and its reconnects are refused. The revoked-certificate case is covered in-process by \`fastwaf-gw-proxy\` \`tests/mqtt.rs\` \`identity_binding_ties_the_client_id_to_the_client_certificate\` and the \`fastwaf-gw-model\` policy tests."
note "- Events: \`events.jsonl\`; proxy logs (addresses replaced by documentation addresses with \`redact.py\`): \`fwgw-*.log\`."
gate_end "Policy freshness gate"
