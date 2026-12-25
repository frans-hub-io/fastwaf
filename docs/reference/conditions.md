# Conditions and reasons

The controller reports the state of a policy per ancestor (the Gateway the policy applies through) in
`status.ancestors[].conditions`, following Gateway API policy conventions (at most 16 ancestors; more are
reported with a warning).

```sh
kubectl -n shop get fastwafpolicy orders-api -o jsonpath='{range .status.ancestors[*].conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
```

## Condition types

| Type | Status | Reasons |
|---|---|---|
| `Accepted` | True | `Accepted` |
| `Accepted` | False | `Conflicted`, `Invalid`, `TargetNotFound`, `LicenseRequired` |
| `fastwaf.franshub.io/ResolvedRefs` | True | `ResolvedRefs` |
| `fastwaf.franshub.io/ResolvedRefs` | False | `RefNotFound`, `RefNotPermitted`, `SourceFetchFailed`, `SpecInvalid` |
| `fastwaf.franshub.io/Programmed` | True | `Programmed` |
| `fastwaf.franshub.io/Programmed` | False | `Pending`, `ApplyFailed`, `NoDataPlane`, `GatewayUnsupported`, `GlueConflict`, `BufferLimitTooSmall`, `ExtensionRefMissing`, `AmbiguousRoute`, `DataPlaneMissingPlugin`, `FieldUnsupported`, `EnterpriseStateLost` |
| `fastwaf.franshub.io/Licensed` (only on policies that use Enterprise fields) | True | `Licensed`, `LicenseExpiring`, `LicenseGracePeriod` |
| `fastwaf.franshub.io/Licensed` | False | `LicenseRequired`, `LicenseExpired`, `LicenseInvalid`, `LicenseNotYetValid` |
| `fastwaf.franshub.io/VirtualPatchPacks` (on policies with `virtualPatchRefs`, and on every policy while installed packs apply by default) | True | `Enabled`, `ReviewDue`, `AllDisabled` |
| `fastwaf.franshub.io/ClientIP` (present only while a binding of the policy looks like it has a shared peer) | False | `ProxyHeadersIgnored` |
| `fastwaf.franshub.io/GatewayFailMode` (only on Gateway ancestors where a gateway extension that FastWAF did not write sends the policy's traffic to the data plane fail-open) | False | `GatewayFailOpen` |
| `fastwaf.franshub.io/RoutePolicies` (only on Gateway ancestors of a Gateway or listener policy that serves routes without their route-level policy, because the merge failed) | False | `TenantMergeFailed` |

`Programmed=True` means every data-plane pod that is Ready (or has a stream from the controller) has applied a snapshot that
contains the current policy. The message says how many pods are at which sequence.

## Reasons explained

| Reason | Meaning | What to do |
|---|---|---|
| `Conflicted` | another, older policy targets the same object at the same level | merge the policies or change targets; see [Policy merging](../concepts/merging.md) |
| `Invalid` | the policy failed validation after merging, or the OpenAPI document failed import; the message has the field path or diagnostic code | fix the field; the previous generation, if any, keeps running. When only the merge with a Gateway or listener policy fails, the route uses those policies without this one (see `TenantMergeFailed`) |
| `TargetNotFound` | a target does not exist (or is in another namespace) | create the target or fix `targetRefs` |
| `LicenseRequired` | the policy uses an Enterprise field without entitlement, or changed one while the license is frozen | see [Editions](../editions.md) |
| `RefNotFound`, `RefNotPermitted` | a `FastWafApiSpec`, rule set or CVE rule pack reference is missing, or a cross-namespace reference lacks a `ReferenceGrant` | create the object the message names, or the grant; a policy that was served before keeps protecting with its last good documents |
| `SourceFetchFailed`, `SpecInvalid` | the OpenAPI source could not be read, or its content could not be imported, or a CVE rule pack was rejected (the last good pack keeps applying) | check `status.warnings`; limits: [positive model](../concepts/positive-model.md) |
| (warning `policy.sourceStale`, condition unchanged) | an Enterprise remote source (`url`, `git`, `oci`) failed to fetch, verify or match its pin; its last good document keeps serving | check `status.openapi[].lastError`; see [remote sources](../concepts/remote-sources.md#refresh-failures-and-status) |
| (warning `policy.featureInactive`, condition unchanged) | an Enterprise block lacks a setting it needs, for example `responseInspection.validation` without an OpenAPI document; it does nothing, the rest of the policy is in force | add what the message names |
| `Pending` | the snapshot is not yet applied everywhere | wait; if it persists, check `fastwaf_controller_dataplanes` |
| `ApplyFailed` | one or more data-plane pods rejected the snapshot; the message gives the count and the first error code | data-plane logs; the pods keep the last good snapshot |
| `NoDataPlane` | there is no data-plane pod | check the Deployment and the pod selector |
| `GatewayUnsupported` | the gateway cannot express the target, or no FastWAF integration serves the Gateway (unknown `controllerName`, or the integration is off) | use a supported target, see [Gateways](../gateways/index.md) |
| `GlueConflict` | a generated object clashes with one that is not owned by FastWAF | rename or remove the foreign object |
| `BufferLimitTooSmall` | your own listener or connection buffer policy is smaller than the body limit, or a route-level policy sets a `maxBodyBytes` above the Gateway's ceiling (the Gateway policy's `overrides.bodyLimits.maxBodyBytes`, else the controller's `maxTenantBodyBytes`) | raise your buffer to `maxBodyBytes` + 1 MiB; for the ceiling, lower the route's limit or ask the Gateway owner to raise it |
| `ExtensionRefMissing` | Traefik, manual attachment: a route lacks the middleware filter | add the `ExtensionRef` filter or use `patch` mode |
| `AmbiguousRoute` | the route is attached to several parents (Gateways or listeners) whose Gateway or listener policies set conflicting `overrides`; FastWAF denies the route's requests (static rule `fastwaf-conflicting-overrides`). Reported on the route-level policies or, when the route has none, on the Gateway and listener policies in the route's namespace; owner policies in other namespaces get a warning. On Istio also: two rules on one listener and host have the same name and different policies; their requests are denied (static rule `fastwaf-ambiguous-route-name`), or only logged when none of the policies blocks | make the `overrides` agree, or attach the route to fewer parents; see [Routes with several parents](../concepts/merging.md#routes-with-several-parents). On Istio give the rules different names; see [Istio](../gateways/istio.md#route-level-policies) |
| `DataPlaneMissingPlugin` | the policy needs a plugin that the data-plane image does not have | use the matching image edition |
| `FieldUnsupported` | the message names a policy field that has no effect on the Gateway kind in the message, because that gateway does not pass responses or WebSocket messages to FastWAF; the other settings of the policy are in force | remove the field from the policies of this Gateway, or use a gateway that supports it, see [Response inspection](../guides/response-inspection.md#gateways) |
| `Enabled` | the CVE rule packs in the message apply | nothing |
| `ReviewDue` | a CVE rule pack rule is past its `reviewBy` date; it keeps applying | update the pack (chart upgrade or a newer `FastWafRuleSet`) |
| `AllDisabled` | every referenced CVE rule pack is in `virtualPatchOverrides.disabledPacks` | remove the reference or the override |
| `GatewayFailOpen` | a kgateway `GatewayExtension` that FastWAF did not write sends this policy's traffic to the data plane with `failOpen: true` while the policy is `failClosed`, or without `failOpen` (kgateway's default is `true`); requests pass uninspected while the data plane is unreachable or a pod has no snapshot. The message names the extension and its `TrafficPolicy`; `Programmed` is not affected | set `failOpen: false` in the extension, or remove it and let the controller write the glue; see [kgateway](../gateways/kgateway.md#your-own-gatewayextensions) |
| `ProxyHeadersIgnored` | most requests of a binding come from a private peer address shared by many users (a load balancer) and carry forwarding headers that FastWAF did not use, so rate limits and CIDR rules see one client. The condition is present only while this holds, and `status.warnings` has the entry `clientIp.sharedPeer` with the binding and the counts. `Programmed` is not affected | configure the gateway's client IP detection or `clientIp.trustedProxies`; see [Client IP](../concepts/client-ip.md#shared-peer-warning) |
| `TenantMergeFailed` | a route-level policy does not merge with this Gateway or listener policy (for example the merged `rateLimits` list exceeds 16 entries, or `shadow: true` meets an enforcing `overrides.mode`). The route keeps this policy's settings without the route-level policy, which reports `Invalid` with the merge error. The message names up to five routes; `Programmed` is not affected | ask the route owner to fix the policy; see [Policy merging](../concepts/merging.md#re-validation) |
| `EnterpriseStateLost` | Enterprise state needed to keep applying a frozen subset could not be recovered | contact support; protection is not downgraded silently |

## Rejected and serving generations

When generation M of a policy is rejected and generation N keeps running, `Accepted` reports `observedGeneration: M`
(False), and `Programmed` reports `observedGeneration: N` with the message `serving generation N`.

## Conditions on targets

With `controller.config.targetConditions: true` (default) the controller sets
`fastwaf.franshub.io/FastWafPolicyAffected=True` (reason `Affected`) on the Gateway's `status.conditions`. Route
objects are not annotated this way.
