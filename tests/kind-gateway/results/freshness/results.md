# Policy freshness gate

Cluster `fastwaf-gw-gates` (kind, one node), image `fastwaf:gw-gates-987b2c0`, started 2026-12-20T02:16:17.056Z, finished 2026-12-20T02:16:57.862Z.

| Check | Measured | Threshold | Result |
|---|---|---|---|
| MQTT 5 QoS 1: apply latency (policy patch to the pod's apply event), ms | 210 | recorded | PASS |
| MQTT 5 QoS 1: messages delivered to the subscriber before the patch | 34 | > 0 (baseline) | PASS |
| MQTT 5 QoS 1: PUBACK reason of the first PUBLISH sent after the apply | 0x87 | 0x87 | PASS |
| MQTT 5 QoS 1: PUBLISHes sent after the apply that passed undenied | 0 | <= 1 | PASS |
| MQTT 5 QoS 1: PUBLISHes sent after the apply answered with PUBACK 0x87 | 45 of 45 | all but <= 1 | PASS |
| MQTT 5 QoS 1: messages on t/a delivered to the subscriber after the apply | 0 | 0 | PASS |
| MQTT 5 QoS 1: client connects (reconnect callbacks) / local ports | 1 / 1 | 1 / 1 | PASS |
| MQTT 5 QoS 1: server-side closes of the client before the phase ended | 0 | 0 | PASS |
| MQTT 3.1.1 QoS 0: apply latency (policy patch to the pod's apply event), ms | 210 | recorded | PASS |
| MQTT 3.1.1 QoS 0: messages delivered to the subscriber before the patch | 42 | > 0 (baseline) | PASS |
| MQTT 3.1.1 QoS 0: QoS 0 PUBLISHes sent after the apply | 125 | > 0 | PASS |
| MQTT 3.1.1 QoS 0: messages on t/a delivered to the subscriber after the apply | 0 | 0 | PASS |
| MQTT 3.1.1 QoS 0: client connects (reconnect callbacks) / local ports | 1 / 1 | 1 / 1 | PASS |
| MQTT 3.1.1 QoS 0: server-side closes of the client before the phase ended | 0 | 0 | PASS |
| sessions closed by the proxy (any reason but client) during both deny phases | 0 | 0 | PASS |
| Programmed=True observed after the MQTT 5 patch, ms (controller status poll) | 709 | recorded | PASS |
| Programmed=True observed after the MQTT 3.1.1 patch, ms | 705 | recorded | PASS |
| revoked client id: reason code of the server's DISCONNECT (raw packet) | 0x87 | 0x87 | PASS |
| revoked client id: PUBLISHes sent between the apply and the close | 0 | <= 1 (closed at its next message) | PASS |
| revoked client id: close after the pod's apply event, ms | 5 | recorded (publish interval 100 ms) | PASS |
| revoked client id: closes counted by the proxy (non-client reasons) | 3 | >= 1 | PASS |

## Notes

- Clients: Eclipse Paho Python 2.1.0 in the harness pod, connected to the Gateway Service ClusterIP (TCP listener, MQTT parsed, 2 proxy replicas). The analysed pod is the one whose audit log carries the client's denial; its `gateway snapshot applied` log line is the apply event.
- Phases: MQTT 5 QoS 1 to t/a every 100 ms, deny rule added; MQTT 3.1.1 QoS 0 to t/a every 100 ms, deny rule added (keep-alive 5 s, so PINGREQ/PINGRESP proves the connection stayed open for 12 s); client id `fresh-revoke` added to denyIds while it publishes to t/b.
- paho-mqtt 2.1.0 parses a DISCONNECT reason code only when the remaining length is above 2; the proxy (like Mosquitto) sends the reason code alone (remaining length 1, valid MQTT 5), so the harness reads the reason byte from the raw packet.
- After the revoke, paho reconnects on its own; those CONNECTs are refused with CONNACK 0x87, which is why the proxy counts more than one close.
- Events: `events.jsonl`; proxy logs (addresses replaced by documentation addresses with `redact.py`): `fwgw-*.log`.
