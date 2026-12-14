# Policy merging

`FastWafPolicy` is a Gateway API inherited policy (GEP-713). Policies can attach at four levels and the
controller merges them per route rule.

## Levels

Gateway, listener (a Gateway target with `sectionName`), route (`HTTPRoute` or `GRPCRoute`), and route rule (a
route target with `sectionName` naming the rule).

Each policy has `defaults` and `overrides`. The effective settings of a route rule R of route Rt attached to listener L
of Gateway G are, from the weakest to the strongest:

```
built-in  <  G.defaults  <  L.defaults  <  Rt.defaults  <  R.defaults
          <  R.overrides  <  Rt.overrides  <  L.overrides  <  G.overrides
```

More specific `defaults` win over less specific ones; `overrides` win in the opposite order, so the Gateway owner can
force a setting (for example `failureMode: failClosed`) that no route policy can change.

## How fields combine

| Field kind | Rule |
|---|---|
| scalars (`mode`, `failureMode`, `virtualPatchDefaults`, thresholds, limits) | replace |
| objects (`bodyLimits`, `limits`, `signatures`, `timeouts`, `audit`, `blockResponse`, `openapi.violationScores`) | merged field by field |
| `openapi.sources` | the whole list is replaced (specifications are a unit) |
| `staticRules`, `virtualPatches`, `virtualPatchRefs`, `rateLimits`, `signatures.ruleSetRefs` | concatenated, keyed by `name`, `id` or `pack`; a more specific level replaces an item with the same key |
| `virtualPatchOverrides.disabledPacks`, `virtualPatchOverrides.disabledRules`, `virtualPatchOverrides.enforcedPacks` | each list replaced as a whole; Gateway `overrides` win; a pack in the merged `enforcedPacks` applies in full whatever the other two lists and `virtualPatchDefaults` say |
| `exclusions` | concatenated; keyed by attachment level and position |
| `signatures.disabledRules`, `signatures.families` | union, and key by key (a Gateway policy cannot turn back on a signature rule that a route policy turned off) |

## Conflicts

Several policies at the same level and target: the oldest `creationTimestamp` wins (ties by `namespace/name`); the
others get `Accepted=False` with reason `Conflicted` for that ancestor.

A route attached to several Gateways whose merges differ: the data plane is not told through which Gateway a
request arrived, so the merge of the first parent (sorted by namespace, name, section) is used, and the other
ancestors report `Programmed=False` with reason `AmbiguousRoute`.

## Where policies live

A policy targets objects in its own namespace. A policy in a route's namespace controls that route; a Gateway-level
policy normally lives next to the Gateway and is managed by the platform team. Use `overrides` for settings the
platform team must be able to enforce. Each field is merged on its own: to keep a CVE rule pack on for every route,
name it in `overrides.virtualPatchOverrides.enforcedPacks` and set `overrides.mode` as well (see [CVE rule
packs](cve-packs.md#keep-packs-on-for-every-route)). In the same way, `overrides.mode: strict` does not stop a route
policy from setting `openapi.violationActions` of a class to `log` or `ignore`: to enforce the positive model on every
route, pin `overrides.openapi.violationActions` for every violation class as well (see [Per-class
actions](positive-model.md#per-class-actions-enterprise)).

## Re-validation

The API server validates each policy with CEL rules. The controller validates again after merging (CEL cannot see
the merged result), and reports `Invalid` with the field path. For example `shadow: true` requires `mode: monitor` in
the merged result, and the merged `rateLimits` list may hold at most 16 entries, the Gateway owner's included.

When the merge fails, the most specific policies of the chain are left out one level at a time (route rule, then
route) until the merge succeeds. A route-level policy that does not merge with the Gateway or listener policy therefore
never takes the route out of the owner's settings: the route keeps the Gateway and listener `defaults` and `overrides`
(and is never treated as unmapped), the route-level policy reports `Accepted=False` with reason `Invalid` and the
merge error, and the Gateway or listener policy reports `fastwaf.franshub.io/RoutePolicies=False` with reason
`TenantMergeFailed`, naming the route and the policy that was left out.
