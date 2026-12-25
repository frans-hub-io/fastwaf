# FastWafListenerOverride reference

| Property | Value |
|---|---|
| API group and version | `fastwaf.franshub.io/v1alpha1` |
| Kind | `FastWafListenerOverride` (plural `fastwaflisteneroverrides`, short name `fwlo`) |
| Scope | Namespaced |
| Categories | `fastwaf` |
| `kubectl get` columns | Gateway, Listener, Mode, Expires, Accepted, Reason, Age |

Every listener runs in `Enforce` mode. A `FastWafListenerOverride` switches one listener to a bypass mode for a
limited time, for example while a broker migration needs traffic the policy would deny:

| Mode | Effect |
|---|---|
| `Observe` | Frames are still decoded and checked ([framing rules](../fail-closed.md#framing) close the connection as before). Policy denials are written to the audit log with `"enforced": false` and not applied. |
| `Passthrough` | No parsing: bytes are forwarded as they are. L4 limits (CIDR lists, connection caps and rates, timeouts) still apply. |

Neither mode is a default, and no other object can set one.

## Who may create overrides

The chart binds no role to this kind. It installs the ClusterRole `fastwaf-gateway-override-editor` (all verbs on
`fastwaflisteneroverrides`) for you to bind, per namespace, to the people who may bypass inspection:

```sh
kubectl -n iot create rolebinding gateway-override-editors \
  --clusterrole=fastwaf-gateway-override-editor --group=platform-admins
```

## spec

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `targetRef.group` | string | | `gateway.networking.k8s.io` (default) | |
| `targetRef.kind` | string | yes | `Gateway` | |
| `targetRef.name` | string | yes | DNS subdomain, maxLength 253 | A Gateway in the override's namespace. |
| `targetRef.sectionName` | string | yes | DNS subdomain, maxLength 253 | The listener. |
| `mode` | string | yes | `Observe` or `Passthrough` | |
| `expiresAt` | string | yes | RFC 3339 date-time; at most 7 days after the override's creation | End of the override. |
| `reason` | string | yes | 1 to 1024 characters, not only spaces | Why; written to the Gateway's events. |

The 7 days count from `metadata.creationTimestamp`. To extend an override past that, create a new one with a new
reason; an override whose `expiresAt` is moved further than that reports `Invalid` and does not apply.

## While an override is in force

- The listener in the Gateway's `status.listeners[]` has the condition `fastwaf.franshub.io/Override=True` with
  reason `OverrideActive`; the message names the mode, the end and the override.
- The Gateway gets a Warning event with reason `ListenerOverride` and the override's `reason`.
- The controller exports `fastwaf_gw_override_active{gateway, listener, mode} 1`, and the chart's
  `FastWafGatewayListenerOverride` alert fires after `gateway.alerts.overrideActiveFor` (default 1 h).
- The proxy writes an audit event `override_connection` for every connection it accepts on the listener, with the
  mode.

When `expiresAt` passes, every proxy enforces on the listener again on its own clock, sets its
`fastwaf_gw_override_active` series to 0 and writes an `override_expired` audit event, also while no controller is
running. The controller then pushes a snapshot without the override within a few seconds; the condition goes away, the
override reports `Expired`, and an `OverrideExpired` Warning event is written on the override. Delete the override to
end it earlier. See also [Controller loss](../operations/controller-loss.md).

What a mode change does to open connections is in [Policy freshness](../policy-freshness.md).

## status

| Reason | Status | Meaning |
|---|---|---|
| `Accepted` | True | the override is in force now |
| `Expired` | False | `expiresAt` has passed |
| `Invalid` | False | `expiresAt` is more than 7 days after creation, the reason is empty, or the mode is unknown |
| `Conflicted` | False | an older override already applies to the listener |
| `TargetNotFound` | False | the Gateway or listener does not exist, or the listener is not programmed |

## Example

```yaml
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafListenerOverride
metadata:
  name: broker-migration
  namespace: iot
spec:
  targetRef:
    kind: Gateway
    name: edge
    sectionName: mqtt
  mode: Observe
  expiresAt: "2026-12-22T18:00:00Z"
  reason: Moving the fleet to the new broker; topic rules are being rewritten, see change CHG-1042
```

```sh
kubectl -n iot get fastwaflisteneroverrides
kubectl -n iot get gateway edge -o jsonpath='{range .status.listeners[*]}{.name}: {.conditions[?(@.type=="fastwaf.franshub.io/Override")].message}{"\n"}{end}'
```
