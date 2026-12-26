# FastWafBrokerPolicy reference

| Property | Value |
|---|---|
| API group and version | `fastwaf.franshub.io/v1alpha1` |
| Kind | `FastWafBrokerPolicy` (plural `fastwafbrokerpolicies`, short name `fwbp`) |
| Scope | Namespaced |
| Categories | `gateway-api`, `fastwaf` |
| CRD label | `gateway.networking.k8s.io/policy: direct` |
| `kubectl get` columns | Default, Accepted, Reason, Age |

`FastWafBrokerPolicy` is a direct policy: it applies to the routes it names, in its own namespace. It sets the MQTT
rules the gateway enforces on those routes. Routes behind a TLS `Passthrough` listener and `UDPRoute`s cannot be
inspected. A `TLSRoute` attached to listeners of both TLS modes is inspected on its `Terminate` listeners and forwarded
encrypted, without inspection, on its `Passthrough` listeners; the policy then stays `Accepted=True` and its message names
the part that is not inspected. To allow only inspected traffic, set `sectionName` in the route's `parentRefs`.

Supported brokers are Eclipse Mosquitto and EMQX. Brokers that give other `$` topic prefixes a meaning are not
supported.

## spec

| Field | Type | Required | Default | Constraints | Description |
|---|---|---|---|---|---|
| `targetRefs` | []object | yes | | minItems 1; maxItems 16; unique by kind and name | Routes in the policy's namespace. |
| `targetRefs[].group` | string | | `gateway.networking.k8s.io` | that value only | |
| `targetRefs[].kind` | string | yes | | `TCPRoute` or `TLSRoute` | |
| `targetRefs[].name` | string | yes | | DNS subdomain, maxLength 253 | Route name. |
| `mqtt` | object | | | | The MQTT policy. Without it every topic operation is denied. |

## spec.mqtt

| Field | Type | Default | Constraints | Description |
|---|---|---|---|---|
| `default` | string | `DENY` | `ALLOW` or `DENY` | Decision for a topic operation no rule matches. |
| `clients.allowIds` | []string | `[]` | maxItems 256; each maxLength 256, `*` only as the last character | When not empty, only these client ids may connect. |
| `clients.denyIds` | []string | `[]` | as above | Client ids that may not connect. |
| `clients.allowUsernames` | []string | `[]` | as above | When not empty, only these usernames may connect. |
| `clients.denyUsernames` | []string | `[]` | as above | Usernames that may not connect. |
| `rules` | []object | `[]` | maxItems 1000; unique by `name` | Topic rules. |
| `rules[].name` | string | | required; maxLength 128 | Written to audit events. |
| `rules[].action` | string | | required; `ALLOW` or `DENY` | |
| `rules[].operations` | []string | | required; 1 to 4 of `PUBLISH`, `SUBSCRIBE`, `DELIVER`, `WILL`, no repeats | `PUBLISH`: client to broker. `SUBSCRIBE`: the filters of a SUBSCRIBE. `DELIVER`: broker to client. `WILL`: the Will topic of a CONNECT. |
| `rules[].topics` | []string | | required; 1 to 64, no repeats; see [topic filters](#topic-filters) | |
| `rules[].clients` | []string | every client | maxItems 256; `*` only as the last character | Client ids the rule applies to. A `DENY` rule limited to clients also applies when the client id is not known yet. |
| `maxQos` | integer | `2` | 0 to 2 | Highest QoS on PUBLISH, SUBSCRIBE and the Will. |
| `allowRetain` | boolean | `true` | | Whether retained messages are allowed. |
| `identity` | object | none | see [spec.mqtt.identity](#specmqttidentity) | Binds the client to the name in its verified client certificate. |
| `rateLimits` | []object | `[]` | maxItems 16; unique by `name` | Publish rate limits, counted per PUBLISH, per proxy pod. |
| `rateLimits[].name` | string | | required; maxLength 128 | |
| `rateLimits[].key` | string | | required; `CLIENT_ID` or `SOURCE_IP` | Per client id, or per source address (IPv6 per /64). A client chooses its client id, so `CLIENT_ID` limits hold only for clients that keep theirs; with [`identity`](#specmqttidentity) set they count per certificate identity instead. |
| `rateLimits[].requests` | integer | | required; at least 1 | Publishes per period. |
| `rateLimits[].periodMs` | integer | | required; 1 to 86 400 000 | Period in milliseconds. |
| `rateLimits[].burst` | integer | `requests` | at least 1 | Publishes allowed at once. |
| `audit.allows` | boolean | `false` | | Audit allowed operations too. Denials are always audited. |
| `audit.samplePermille` | integer | `0` | 0 to 1000 | Share of allowed operations audited, per mille. |

## spec.mqtt.identity

`identity` ties what the client sends in CONNECT to the name in its client certificate. Without it, client ids and
usernames are whatever the client claims.

| Field | Type | Default | Constraints | Description |
|---|---|---|---|---|
| `source` | string | | required; `CN`, `DNS` or `URI` | The certificate field that names the client: the subject common name, a DNS subject alternative name, or a URI subject alternative name. |
| `bindClientId` | boolean | `false` | | The CONNECT client id must equal a value of `source`. |
| `bindUsername` | boolean | `false` | | The CONNECT username must equal a value of `source`. |
| `allow` | []string | `[]` | maxItems 256; each maxLength 1024, `*` only as the last character | When not empty, a value of `source` must match one of these. |
| `deny` | []string | `[]` | as above | A client with a value of `source` that matches one is refused at CONNECT and closed at its next message. |

Patterns are exact, or a prefix ending in `*`.

- The certificate must be verified by the listener. `identity` needs a TLS listener that terminates TLS and verifies
  client certificates. A client without a verified client certificate, or whose certificate has no value in `source`,
  is refused: CONNECT gets CONNACK 0x87 Not authorized (MQTT 3.1.1: return code 5), and a later message closes the
  session. On a listener that does not verify client certificates, every client is refused. Set
  `spec.tls.frontend` on the Gateway to verify them, see
  [Client certificates](../operations/certificates.md#client-certificates).
- The identity of a client is the value of `source` that equals its client id (with `bindClientId`), else its username
  (with `bindUsername`), else the first value in the certificate.
- Every message checks the binding, `allow` and `deny` again. A client that reconnects with another client id keeps
  the same certificate identity, so a `deny` on that identity still applies. Revoking an identity closes its open
  sessions at their next message.
- `%cn` in a rule topic stands for the identity; see [topic filters](#topic-filters).
- `CLIENT_ID` rate limits count per certificate identity instead of per client id as sent.

```yaml
spec:
  mqtt:
    identity:
      source: CN
      bindClientId: true
      deny: ["dev-lost-*"]
    rules:
      - name: devices-own-topics
        action: ALLOW
        operations: [PUBLISH, SUBSCRIBE, DELIVER, WILL]
        topics: ["sensors/%cn/#"]
```

## How a decision is made

1. CONNECT: with `identity`, the client must have a verified certificate identity that passes the binding, `allow`
   and `deny`. The client id must not match `denyIds` and, when `allowIds` is not empty, must match it; the same for
   usernames. The Will topic is checked as a `WILL` operation.
2. A topic operation: a matching `DENY` rule denies; otherwise a matching `ALLOW` rule allows; otherwise `default`.
3. QoS above `maxQos`, or a retained message with `allowRetain: false`, is denied.
4. A rate limit that is spent denies the PUBLISH.

What a denial does to the client is in [Fail closed](../fail-closed.md#policy-decisions).

When several policies target one route, the oldest applies; the others report `Accepted=False` with reason
`Conflicted`. A policy change applies to open sessions at their next message ([Policy freshness](../policy-freshness.md)).

### Topic filters

Rule topics are MQTT topic filters with wildcards and variables:

- `+` matches one level, `#` matches the remaining levels; each must be a whole level, `#` only the last one;
- `%c` is the client id, `%u` the username and `%cn` the [certificate identity](#specmqttidentity); each must be a
  whole level. When the value cannot be one level (it is absent or empty, or contains `/`, `+` or `#`), the variable
  never matches in an `ALLOW` rule and matches like `+` in a `DENY` rule, so the rule fails closed;
- at most 64 levels and 1024 bytes;
- a filter matches the topic a client publishes to, or the filter it subscribes to. The proxy judges the topic a
  message stands for, so write filters without broker prefixes: `sensors/#` matches a subscription to
  `$share/workers/sensors/#` or `$queue/sensors/#`, a publish to the EMQX topic `$delayed/30/sensors/dev1` is judged
  as `sensors/dev1`, and a subscription to `$exclusive/sensors/#` is judged as `sensors/#`. A rule filter that starts
  with `$share/`, `$queue/`, `$delayed/` or `$exclusive/` is refused;
- topics starting with `$` (such as `$SYS/#`) are not matched by a leading `+` or `#`, as in MQTT;
- a topic or filter whose first level starts with `$` is denied, whatever `default` says, unless some rule of the
  policy (of any operation and action) names that first level literally. For example, a subscription to
  `$SYS/#` is denied until some rule lists a filter whose first level is `$SYS`; then the rules and `default` decide as
  for any other topic.

## Validation

The API server refuses a policy when a field breaks the constraints above, including:

| Rule | Message |
|---|---|
| a topic filter with `#` before the last level, a wildcard or `%c`/`%u`/`%cn` inside a level, or more than 64 levels | `should match` the topic filter pattern |
| a topic filter starting with `$share/`, `$queue/`, `$delayed/` or `$exclusive/` | write the filter without its $share/<group>/, $queue/, $delayed/<seconds>/ or $exclusive/ prefix |
| a client id or username with `*` other than at the end | `should match` the client pattern |
| two rules or two rate limits with the same `name` | `Duplicate value` |
| a rate limit with `requests`, `periodMs` or `burst` of 0 | `should be greater than or equal to 1` |
| two `targetRefs` with the same kind and name | targetRefs must be unique by kind and name |

A policy that passes the API server but fails the controller's compilation (for example an invalid `identity` pattern)
reports `Accepted=False` with reason `Invalid` and the field path; its routes then deny every topic operation until it is fixed.

## status

```yaml
status:
  conditions:
    - type: Accepted
      status: "True"
      reason: Accepted
      message: inspects TCPRoute iot/broker on Gateway iot/edge
      observedGeneration: 3
      lastTransitionTime: "2026-12-20T10:00:00Z"
```

| Reason | Status | Meaning |
|---|---|---|
| `Accepted` | True | the policy inspects at least one target route; the message names them, and any target it does not apply to |
| `Invalid` | False | the policy does not compile; the message has the field path. Its routes deny every topic operation |
| `Conflicted` | False | an older policy already applies to every target |
| `NotInspectable` | False | every target is served by a TLS `Passthrough` listener |
| `TargetNotFound` | False | no target route is attached to a programmed listener of a FastWAF Gateway |

Each inspected route also carries `fastwaf.franshub.io/PolicyAttached` in its `status.parents[]` entry for the
FastWAF Gateway: `True` (`Attached`), or `False` with `AppProtocol` (parsed only because of `appProtocol: mqtt`) or
`Invalid`. See [Conditions and reasons](conditions.md).

## Example

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafBrokerPolicy
metadata:
  name: telemetry
  namespace: iot
spec:
  targetRefs:
    - kind: TCPRoute
      name: broker
  mqtt:
    default: DENY
    clients:
      allowIds: ["dev*", "backend-*"]
      denyIds: ["dev-lost-0042"]
    maxQos: 1
    allowRetain: false
    rules:
      - name: devices-own-topics
        action: ALLOW
        operations: [PUBLISH, SUBSCRIBE, DELIVER, WILL]
        topics: ["sensors/%c/#"]
      - name: backend-reads-all
        action: ALLOW
        operations: [SUBSCRIBE, DELIVER]
        topics: ["sensors/#"]
        clients: ["backend-*"]
      - name: no-firmware-from-devices
        action: DENY
        operations: [PUBLISH]
        topics: ["sensors/+/firmware/#"]
    rateLimits:
      - name: per-device
        key: CLIENT_ID
        requests: 10
        periodMs: 1000
        burst: 20
    audit:
      allows: true
      samplePermille: 10
```
