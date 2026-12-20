# Policy freshness

The proxy decides every MQTT message against the snapshot that is current when the message arrives, not the one that
was current when the connection opened. A policy change reaches open sessions at their next message, without
reconnecting them.

## What a change does

| Change | New connections | Open connections |
|---|---|---|
| Listener added | port bound | untouched |
| Listener removed, or its port or protocol changed | old port unbound, new port bound | the removed listener's connections go through the [staged drain](operations/rollout.md#staged-drain); other ports untouched |
| Listener certificate changed | new certificate on the next handshake | keep the certificate they negotiated |
| Route added, backends or weights changed | use the new route table | keep their upstream connection |
| Route removed, its backend Service removed, or the route no longer attaches | refused | staged drain |
| `FastWafBrokerPolicy` changed (rules, client lists, QoS, retain, rates) | new policy | judged by the new policy at their **next message** |
| Override `Observe` set or cleared | applies | next message |
| Override `Passthrough` set | raw forwarding | switch to raw forwarding at the next frame boundary |
| Override `Passthrough` cleared | parsed | stay raw until they end (a raw stream has no known frame boundary) |
| `FastWafListenerPolicy` or chart limits changed | new limits | keep the slot and memory they already hold; a lower limit never evicts |

A changed policy starts with fresh rate-limit counters. An unchanged policy keeps them across snapshots.

## How fast

A change takes one controller reconcile (watch events, at least every 2 seconds) and one push. The Gateway's
`Programmed` condition turns `True` again when a Ready proxy pod has applied the new snapshot; from then on every
message is judged by the new policy. Client identities that are no longer allowed are closed at their next message
(MQTT 5: DISCONNECT 0x87 Not authorized).

Overrides expire on each proxy's clock: when `expiresAt` passes, the proxy enforces on that listener without waiting
for a new snapshot, and writes an `override_expired` audit event. The controller re-plans every Gateway at least every
2 seconds and then pushes a snapshot without the override. An open session under an expired `Observe` override is
enforced at its next message; a session forwarded raw under `Passthrough` stays raw until it ends, as when the
override is deleted.

## Example: deny a topic while a client publishes

```sh
kubectl -n iot patch fastwafbrokerpolicy telemetry --type=json \
  -p '[{"op":"add","path":"/spec/mqtt/rules/-","value":{"name":"no-firmware","action":"DENY","operations":["PUBLISH"],"topics":["sensors/+/firmware"]}}]'
```

Once a proxy pod has applied the change (a few seconds), the next QoS 1 publish to `sensors/dev1/firmware` from an MQTT 5 client gets PUBACK 0x87 (Not authorized); the
client's connection stays open and its other topics keep working.
